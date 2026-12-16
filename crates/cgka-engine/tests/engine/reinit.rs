//! Default-feature engine tests for `marmot.group.reinit.v1` (`0x8010`) and
//! RFC 9420 §11.2 group reinitialization invariants:
//! - `0x800e` device-group exclusion (`authorization_failed` across all entrypoints).
//! - Core `ReInit` proposal and Commit validation against `G_old`.
//! - `kind 462` / `kind 463` canonical binary / base64 codecs and carrier hygiene.
//! - `(leaf_index, incarnation_start_epoch)` tracking, offer eviction, removal erasure,
//!   `WelcomeRoute` isolation, and abandonment deadline / explicit dismissal cleanup.

use std::collections::BTreeSet;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use cgka_engine::account_identity_proof::account_identity_proof_component;
use cgka_engine::canonicalization::{ConvergenceStatus, DroppedMessageReason};
use cgka_engine::commit_class::{CommitAuthorityError, authorize_staged_commit};
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
use cgka_engine::reinit::{
    KIND_REINIT_KEY_PACKAGE_OFFER, KIND_REINIT_KEY_PACKAGE_REQUEST, ReInitKeyPackageOfferV1,
    ReInitKeyPackageRequestV1,
};
use cgka_engine::{Ciphersuite, DEFAULT_CIPHERSUITE, Engine, EngineBuilder};
use cgka_traits::MarmotAppEvent;
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, APP_COMPONENTS_COMPONENT_ID, AppComponentData,
    DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1, DeviceRosterOperationV1, DeviceRosterUpdateV1,
    DeviceRosterV1, GROUP_REINIT_COMPONENT_ID, GroupReInitOriginV1, NOSTR_ROUTING_COMPONENT_ID,
    NostrRoutingV1, REINIT_LEAF_PROOF_SIGN_LABEL, REINIT_MAX_OFFER_LIFETIME_SECS,
    REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS, ReInitLeafProofV1, SAFE_AAD_COMPONENT_ID,
    default_group_components, encode_components_list, encode_device_roster_update_v1,
    encode_device_roster_v1, encode_group_reinit_origin_v1, encode_nostr_routing_v1,
    encode_reinit_leaf_proof_v1,
};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{CgkaEngine as _, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group::{
    ProtocolProfile, ReInitTombstone, ReceivedReInitOffer, RedactedSecretBlob,
};
use cgka_traits::ingest::{
    InboundResourceLimit, IngestOutcome, InputRejectionCategory, PeeledContent, PeeledMessage,
    ProposalRejectionCategory,
};
use cgka_traits::maintenance::{OsEntropy, SystemWallClock, WallClock};
use cgka_traits::peeler::{PreparedGroupMessage, TransportPeeler};
use cgka_traits::storage::{
    DeviceGroupWelcomeExpectation, GroupStorage as _, MessageStorage as _, PrivateKeyPackageKind,
    StorageProvider as _,
};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::extensions::{
    AppDataDictionary, AppDataDictionaryExtension, Extension, ExtensionType, Extensions,
    RequiredCapabilitiesExtension,
};
use openmls::group::MlsGroup;
use openmls::messages::proposals::{
    AppDataUpdateOperation, AppEphemeralProposal, Proposal, ProposalType, ReInitProposal,
};
use openmls::prelude::{KeyPackage as MlsKeyPackage, LeafNode, Lifetime, ProtocolVersion};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::support;
use support::raw_inbox::{join_raw, seal_and_bind};

const PQ_SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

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

    fn set(&self, ts: u64) {
        self.0.store(ts, Ordering::SeqCst);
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
        _ctx: &cgka_traits::group_context::GroupContextSnapshot,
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
        ctx: &cgka_traits::group_context::GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(TransportMessage {
            id: sha256_id(&payload.ciphertext),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: Vec::new(),
            source: TransportSource("reinit-mock".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: ctx.transport_group_id().unwrap_or_default().to_vec(),
            },
        })
    }
}

fn build_client_with_registry(
    seed: &[u8],
    supported_components: Vec<u16>,
    registry: FeatureRegistry,
    clock: FixedClock,
) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = EngineBuilder::new(storage.clone())
        .identity(pad32(seed))
        .account_identity_proof_signer(support::proof_signer(seed))
        .protocol_profile(ProtocolProfile::Current)
        .feature_registry(registry)
        .supported_app_components(supported_components)
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    (engine, storage)
}

fn build_client(
    seed: &[u8],
    supported_components: Vec<u16>,
    clock: FixedClock,
) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    build_client_with_registry(seed, supported_components, FeatureRegistry::new(), clock)
}

fn app_ephemeral_registry() -> FeatureRegistry {
    let mut registry = FeatureRegistry::new();
    registry.register(
        Feature("test-app-ephemeral"),
        CapabilityRequirement {
            requires: Capability::Proposal(u16::from(ProposalType::AppEphemeral)),
            level: RequirementLevel::Optional,
            description: "allow OpenMLS AppEphemeral capability in tests",
        },
    );
    registry
}

fn assert_commit_rejected_by_convergence(
    receiver: &mut Engine<SqliteAccountStorage>,
    gid: &GroupId,
    sender_group: &MlsGroup,
    commit_bytes: Vec<u8>,
) {
    let before_epoch = receiver.group_context(gid).unwrap().epoch();
    let outcome = receiver
        .ingest(wrap_raw_mls(sender_group, commit_bytes))
        .unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Buffered { .. }),
        "expected Buffered commit before convergence, got {outcome:?}"
    );
    let pass = receiver
        .converge_stored_openmls_messages_at(gid, u64::MAX)
        .unwrap();
    assert_eq!(pass.selected_tip, None);
    assert!(
        pass.dropped_messages
            .iter()
            .any(|d| d.reason == DroppedMessageReason::InvalidAgainstCandidateState),
        "expected invalid commit to be dropped, got {:?}",
        pass.dropped_messages
    );
    assert_eq!(receiver.group_context(gid).unwrap().epoch(), before_epoch);
    assert!(receiver.reinit_tombstone(gid).unwrap().is_none());
}

fn deliver_and_settle_commit(
    peer: &mut Engine<SqliteAccountStorage>,
    gid: &GroupId,
    commit_msg: TransportMessage,
) {
    let outcome = peer.ingest(commit_msg).unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Buffered { .. }),
        "expected Buffered commit, got {outcome:?}"
    );
    let convergence = peer
        .converge_stored_openmls_messages_at(gid, u64::MAX)
        .unwrap();
    assert_eq!(convergence.convergence_status, ConvergenceStatus::Settled);
}

fn non_device_components(include_reinit: bool) -> Vec<u16> {
    let mut ids = default_group_components();
    ids.insert(NOSTR_ROUTING_COMPONENT_ID);
    if include_reinit {
        ids.insert(GROUP_REINIT_COMPONENT_ID);
    }
    ids.into_iter().collect()
}

fn device_group_components() -> Vec<u16> {
    let mut ids = default_group_components();
    ids.insert(ACCOUNT_DEVICES_COMPONENT_ID);
    ids.insert(DEVICE_ROSTER_COMPONENT_ID);
    ids.insert(GROUP_REINIT_COMPONENT_ID);
    ids.into_iter().collect()
}

fn load_mls_group(storage: &SqliteAccountStorage, group_id: &GroupId) -> MlsGroup {
    let crypto = new_crypto();
    let provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&crypto, storage.mls_storage());
    MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .unwrap()
    .expect("MlsGroup exists")
}

fn signer_for(
    storage: &SqliteAccountStorage,
    mls_group: &MlsGroup,
    ciphersuite: Ciphersuite,
) -> SignatureKeyPair {
    let pk = mls_group.own_leaf().unwrap().signature_key().as_slice();
    SignatureKeyPair::read(storage.mls_storage(), pk, ciphersuite.signature_algorithm())
        .expect("own leaf SignatureKeyPair present")
}

fn wrap_raw_mls(group: &MlsGroup, msg_bytes: Vec<u8>) -> TransportMessage {
    let route_id = group
        .extensions()
        .app_data_dictionary()
        .and_then(|d| d.dictionary().get(&NOSTR_ROUTING_COMPONENT_ID))
        .and_then(|b| cgka_traits::app_components::decode_nostr_routing_v1(b).ok())
        .map(|r| r.nostr_group_id.to_vec())
        .unwrap_or_else(|| group.group_id().as_slice().to_vec());
    TransportMessage {
        id: sha256_id(&msg_bytes),
        payload: msg_bytes,
        timestamp: Timestamp(0),
        causal_deps: Vec::new(),
        source: TransportSource("raw-craft".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: route_id,
        },
    }
}

fn validate_kp_ref(kp_wire: &cgka_traits::engine::KeyPackage) -> Vec<u8> {
    let msg_in = openmls::prelude::MlsMessageIn::tls_deserialize_exact(kp_wire.bytes()).unwrap();
    let openmls::prelude::MlsMessageBodyIn::KeyPackage(kp_in) = msg_in.extract() else {
        panic!("expected KeyPackage");
    };
    kp_in
        .validate(&new_crypto(), ProtocolVersion::Mls10)
        .unwrap()
        .hash_ref(&new_crypto())
        .unwrap()
        .as_slice()
        .to_vec()
}

fn create_two_member_non_device_group_with_registry(
    now_secs: u64,
    include_reinit_for_bob: bool,
    with_nostr_routing: bool,
    registry: FeatureRegistry,
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
) {
    let (mut alice, alice_storage) = build_client_with_registry(
        b"reinit-alice",
        non_device_components(true),
        registry.clone(),
        FixedClock::at(now_secs),
    );
    let (mut bob, bob_storage) = build_client_with_registry(
        b"reinit-bob",
        non_device_components(include_reinit_for_bob),
        registry,
        FixedClock::at(now_secs),
    );
    let bob_kp = bob.fresh_key_package().unwrap();

    let mut app_components = Vec::new();
    if with_nostr_routing {
        let routing = NostrRoutingV1::new([0x31; 32], vec!["wss://relay.one".to_owned()]).unwrap();
        app_components.push(AppComponentData {
            component_id: NOSTR_ROUTING_COMPONENT_ID,
            data: encode_nostr_routing_v1(&routing).unwrap(),
        });
    }

    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "ReInit Group".into(),
            description: "Before upgrade".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components,
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_welcomes = seal_and_bind(&mut alice, &welcomes);
    let bob_gid = join_raw(&mut bob, wire_welcomes.into_iter().next().unwrap()).unwrap();
    assert_eq!(bob_gid, gid);
    (alice, alice_storage, bob, bob_storage, gid)
}

fn create_two_member_non_device_group(
    now_secs: u64,
    include_reinit_for_bob: bool,
    with_nostr_routing: bool,
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
) {
    create_two_member_non_device_group_with_registry(
        now_secs,
        include_reinit_for_bob,
        with_nostr_routing,
        FeatureRegistry::new(),
    )
}

fn build_valid_reinit_proposal_for_group(
    parent: &MlsGroup,
    new_group_id: GroupId,
    target_suite: Ciphersuite,
    new_route: [u8; 32],
    relays: Vec<String>,
    creator_pk: Vec<u8>,
) -> ReInitProposal {
    let old_req_caps = parent
        .extensions()
        .required_capabilities()
        .expect("current profile requires RequiredCapabilities");
    let mut exts: Vec<ExtensionType> = old_req_caps.extension_types().to_vec();
    if !exts.contains(&ExtensionType::AppDataDictionary) {
        exts.push(ExtensionType::AppDataDictionary);
    }
    let props: Vec<ProposalType> = old_req_caps.proposal_types().to_vec();
    let creds = old_req_caps.credential_types().to_vec();

    let mut dict = parent
        .extensions()
        .app_data_dictionary()
        .expect("app_data_dictionary")
        .dictionary()
        .clone();
    let mut required_ids: BTreeSet<u16> = cgka_traits::app_components::decode_components_list(
        dict.get(&APP_COMPONENTS_COMPONENT_ID).unwrap(),
    )
    .unwrap()
    .into_iter()
    .collect();
    required_ids.insert(GROUP_REINIT_COMPONENT_ID);
    dict.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&required_ids),
    );
    if dict.contains(&NOSTR_ROUTING_COMPONENT_ID) {
        let encoded_routing =
            encode_nostr_routing_v1(&NostrRoutingV1::new(new_route, relays).unwrap()).unwrap();
        dict.insert(NOSTR_ROUTING_COMPONENT_ID, encoded_routing);
    }
    let origin_bytes = encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
        old_group_id: parent.group_id().as_slice().to_vec(),
        old_group_epoch: parent.epoch().as_u64() + 1,
        primary_creator_signature_key: creator_pk,
    })
    .unwrap();
    dict.insert(GROUP_REINIT_COMPONENT_ID, origin_bytes);

    let extensions = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&exts, &props, &creds)),
        Extension::AppDataDictionary(AppDataDictionaryExtension::new(dict)),
    ])
    .unwrap();

    ReInitProposal::new(
        openmls::group::GroupId::from_slice(new_group_id.as_slice()),
        ProtocolVersion::Mls10,
        target_suite,
        extensions,
    )
}

#[test]
fn device_group_rejects_all_reinit_surfaces_with_authorization_failed() {
    let now_secs = SystemWallClock.now().0;
    let clock = FixedClock::at(now_secs);
    let (mut alice, alice_storage) = build_client_with_registry(
        b"device-alice",
        device_group_components(),
        app_ephemeral_registry(),
        clock.clone(),
    );
    let mut roster = DeviceRosterV1::default();
    let mut own_entry = DeviceEntryV1 {
        label: "alice-phone".into(),
        client: "test".into(),
        ..DeviceEntryV1::default()
    };
    own_entry.tag_signature_key = Some(alice.own_signature_key());
    roster.devices.insert([0x01; 32], own_entry);
    roster.leaf_tag_key = [0x44; 32].into();

    let (gid, _) = alice
        .create_group(CreateGroupRequest {
            name: String::new(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![AppComponentData {
                component_id: DEVICE_ROSTER_COMPONENT_ID,
                data: encode_device_roster_v1(&roster).unwrap(),
            }],
            initial_admins: vec![],
        })
        .unwrap();

    assert!(matches!(
        alice.reinit_readiness(&gid, DEFAULT_CIPHERSUITE),
        Err(EngineError::ReInitAuthorizationFailed(
            "reinit_disallowed_on_device_group"
        ))
    ));
    assert!(matches!(
        alice.reinit_readiness(&gid, PQ_SUITE),
        Err(EngineError::ReInitAuthorizationFailed(
            "reinit_disallowed_on_device_group"
        ))
    ));
    assert!(matches!(
        alice.send_reinit_key_package_request(&gid, PQ_SUITE, None),
        Err(EngineError::ReInitAuthorizationFailed(
            "reinit_disallowed_on_device_group"
        ))
    ));
    assert!(matches!(
        alice.prepare_reinit_commit(&gid, PQ_SUITE, None),
        Err(EngineError::ReInitAuthorizationFailed(
            "reinit_disallowed_on_device_group"
        ))
    ));

    let req_event = MarmotAppEvent::new(
        hex::encode(alice.self_id().as_slice()),
        now_secs,
        KIND_REINIT_KEY_PACKAGE_REQUEST,
        Vec::new(),
        ReInitKeyPackageRequestV1::new(u16::from(PQ_SUITE), "a".repeat(64))
            .unwrap()
            .encode()
            .unwrap(),
    );
    assert!(matches!(
        alice.handle_inbound_reinit_request(&gid, 0, &alice.self_id(), &req_event),
        Err(EngineError::ReInitAuthorizationFailed(
            "reinit_disallowed_on_device_group"
        ))
    ));

    // Craft an offer pointing at slot 0 in `0x800e` to test `send_reinit_key_package_offer`.
    let mls = load_mls_group(&alice_storage, &gid);
    let kp_bytes = alice.fresh_key_package().unwrap().bytes().to_vec();
    let bad_offer_b64 = ReInitKeyPackageOfferV1 {
        target_ciphersuite: u16::from(PQ_SUITE),
        sender_leaf_index: 0,
        sending_epoch: mls.epoch().as_u64(),
        key_package: kp_bytes,
    }
    .encode_base64()
    .unwrap();
    assert!(matches!(
        alice.send_reinit_key_package_offer(&gid, bad_offer_b64),
        Err(EngineError::ReInitAuthorizationFailed(
            "reinit_disallowed_on_device_group"
        ))
    ));

    // Build a 2-device `0x800e` group to test inbound kind 462, kind 463, ReInit Commit/Proposal,
    // AppDataUpdate[0x8010], AppEphemeral[0x8010], and SafeAAD[0x8010] over the wire ingest seam.
    let (mut dev2, _dev2_storage) = build_client_with_registry(
        b"device-alice",
        device_group_components(),
        app_ephemeral_registry(),
        clock,
    );
    let mut dev1_b = alice;
    let dev2_kp = dev2.fresh_key_package().unwrap();
    let dev2_meta = cgka_engine::key_package::key_package_metadata(&dev2_kp).unwrap();
    let chosen_dev_gid = GroupId::new(vec![0x7d; 16]);
    dev2.expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
        group_id: chosen_dev_gid.clone(),
        sender_signature_key: dev1_b.own_signature_key(),
        key_package_ref: validate_kp_ref(&dev2_kp),
        expires_at: u64::MAX,
    })
    .unwrap();

    let mut two_dev_roster = DeviceRosterV1::default();
    let mut e1 = DeviceEntryV1 {
        label: "dev1".into(),
        client: "test".into(),
        ..DeviceEntryV1::default()
    };
    e1.tag_signature_key = Some(dev1_b.own_signature_key());
    two_dev_roster.devices.insert([0x11; 32], e1);
    two_dev_roster.leaf_tag_key = [0x55; 32].into();
    let e2 = DeviceEntryV1 {
        label: "dev2".into(),
        client: "test".into(),
        announced_key_package: Some(validate_kp_ref(&dev2_kp)),
        tag_signature_key: Some(dev2_meta.leaf_signature_key),
        ..DeviceEntryV1::default()
    };
    let set_dev2 = encode_device_roster_update_v1(
        &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice([0x22; 32], e2)])
            .unwrap(),
    )
    .unwrap();
    let (_, created2) = dev1_b
        .create_group_with_chosen_id_and_audit_context(
            CreateGroupRequest {
                name: String::new(),
                description: String::new(),
                members: vec![dev2_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: DEVICE_ROSTER_COMPONENT_ID,
                    data: encode_device_roster_v1(&two_dev_roster).unwrap(),
                }],
                initial_admins: vec![],
            },
            chosen_dev_gid.clone(),
            Some(set_dev2),
            Timestamp(u64::MAX),
            None,
        )
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created2 else {
        panic!("expected FoundingGroupCreated");
    };
    let wires = seal_and_bind(&mut dev1_b, &welcomes);
    assert_eq!(
        join_raw(&mut dev2, wires[0].clone()).unwrap(),
        chosen_dev_gid
    );

    let mut raw_dev1 = load_mls_group(&alice_storage, &chosen_dev_gid);
    let dev1_signer = signer_for(&alice_storage, &raw_dev1, DEFAULT_CIPHERSUITE);
    let dev1_crypto = new_crypto();
    let dev1_provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&dev1_crypto, alice_storage.mls_storage());

    let k462_bytes = req_event.encode().unwrap();
    let k462_out = raw_dev1
        .create_message(&dev1_provider, &dev1_signer, &k462_bytes)
        .unwrap();
    assert!(matches!(
        dev2.ingest(wrap_raw_mls(
            &raw_dev1,
            k462_out.tls_serialize_detached().unwrap()
        ))
        .unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::AuthorizationFailed,
        }
    ));

    let k463_event = MarmotAppEvent::new(
        hex::encode(dev1_b.self_id().as_slice()),
        now_secs,
        KIND_REINIT_KEY_PACKAGE_OFFER,
        Vec::new(),
        ReInitKeyPackageOfferV1 {
            target_ciphersuite: u16::from(PQ_SUITE),
            sender_leaf_index: 0,
            sending_epoch: raw_dev1.epoch().as_u64(),
            key_package: vec![0xaa; 32],
        }
        .encode_base64()
        .unwrap(),
    );
    let k463_out = raw_dev1
        .create_message(&dev1_provider, &dev1_signer, &k463_event.encode().unwrap())
        .unwrap();
    assert!(matches!(
        dev2.ingest(wrap_raw_mls(
            &raw_dev1,
            k463_out.tls_serialize_detached().unwrap()
        ))
        .unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::AuthorizationFailed,
        }
    ));

    let bogus_reinit = build_valid_reinit_proposal_for_group(
        &raw_dev1,
        GroupId::new(vec![0x99; 16]),
        PQ_SUITE,
        [0x88; 32],
        vec![],
        vec![0x11; 32],
    );
    let (standalone_prop, _) = raw_dev1
        .propose_reinit(&dev1_provider, bogus_reinit.clone(), &dev1_signer)
        .unwrap();
    assert!(matches!(
        dev2.ingest(wrap_raw_mls(
            &raw_dev1,
            standalone_prop.tls_serialize_detached().unwrap()
        ))
        .unwrap(),
        IngestOutcome::Rejected {
            category: ProposalRejectionCategory::AuthorizationFailed,
            ..
        }
    ));
    raw_dev1
        .clear_pending_proposals(dev1_provider.storage())
        .unwrap();

    // Commit carrying `AppEphemeral[0x8010]` targeting `0x800e` must be rejected with AuthorizationFailed.
    let eph_bundle = raw_dev1
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(false)
        .add_proposal(Proposal::AppEphemeral(Box::new(AppEphemeralProposal::new(
            GROUP_REINIT_COMPONENT_ID,
            vec![1, 2, 3],
        ))))
        .load_psks(dev1_provider.storage())
        .unwrap()
        .build(dev1_provider.crypto(), &dev1_signer, |_| true)
        .unwrap()
        .stage_commit(&dev1_provider)
        .unwrap();
    let eph_auth = authorize_staged_commit(
        &raw_dev1,
        &chosen_dev_gid,
        Some(raw_dev1.own_leaf_index()),
        Some(&dev1_b.self_id()),
        raw_dev1.pending_commit().unwrap(),
    );
    assert!(matches!(
        eph_auth,
        Err(CommitAuthorityError::Proposal(
            ProposalRejectionCategory::AuthorizationFailed
        ))
    ));
    let (eph_commit, _, _) = eph_bundle.into_messages();
    raw_dev1
        .clear_pending_commit(dev1_provider.storage())
        .unwrap();
    assert_commit_rejected_by_convergence(
        &mut dev2,
        &chosen_dev_gid,
        &raw_dev1,
        eph_commit.tls_serialize_detached().unwrap(),
    );

    let (app_data_prop, _) = raw_dev1
        .propose_app_data_update(
            &dev1_provider,
            &dev1_signer,
            GROUP_REINIT_COMPONENT_ID,
            AppDataUpdateOperation::Update(vec![1, 2, 3].into()),
        )
        .unwrap();
    assert!(matches!(
        dev2.ingest(wrap_raw_mls(
            &raw_dev1,
            app_data_prop.tls_serialize_detached().unwrap()
        ))
        .unwrap(),
        IngestOutcome::Rejected {
            category: ProposalRejectionCategory::AuthorizationFailed,
            ..
        }
    ));
    raw_dev1
        .clear_pending_proposals(dev1_provider.storage())
        .unwrap();

    let (safe_aad_prop, _) = raw_dev1
        .propose_app_data_update(
            &dev1_provider,
            &dev1_signer,
            SAFE_AAD_COMPONENT_ID,
            AppDataUpdateOperation::Update(
                encode_components_list(&BTreeSet::from([GROUP_REINIT_COMPONENT_ID])).into(),
            ),
        )
        .unwrap();
    assert!(matches!(
        dev2.ingest(wrap_raw_mls(
            &raw_dev1,
            safe_aad_prop.tls_serialize_detached().unwrap()
        ))
        .unwrap(),
        IngestOutcome::Rejected {
            category: ProposalRejectionCategory::InvalidEncoding,
            ..
        }
    ));
    raw_dev1
        .clear_pending_proposals(dev1_provider.storage())
        .unwrap();

    let commit_bundle = raw_dev1
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(false)
        .add_proposal(Proposal::re_init(bogus_reinit))
        .load_psks(dev1_provider.storage())
        .unwrap()
        .build(dev1_provider.crypto(), &dev1_signer, |_| true)
        .unwrap()
        .stage_commit(&dev1_provider)
        .unwrap();
    let reinit_auth = authorize_staged_commit(
        &raw_dev1,
        &chosen_dev_gid,
        Some(raw_dev1.own_leaf_index()),
        Some(&dev1_b.self_id()),
        raw_dev1.pending_commit().unwrap(),
    );
    assert!(matches!(
        reinit_auth,
        Err(CommitAuthorityError::Proposal(
            ProposalRejectionCategory::AuthorizationFailed
        ))
    ));
    let (commit_out, _, _) = commit_bundle.into_messages();
    assert_commit_rejected_by_convergence(
        &mut dev2,
        &chosen_dev_gid,
        &raw_dev1,
        commit_out.tls_serialize_detached().unwrap(),
    );
}

// Proposes ReInits to `PQ_SUITE`, which ranks as an upgrade only where this
// build operates it; the ordering itself is owned by `reinit.rs`'s unit tests.
#[cfg(feature = "pq-ciphersuites-experimental")]
#[test]
fn ciphersuite_upgrade_ordering_and_structural_reinit_commit_guards() {
    let now_secs = SystemWallClock.now().0;
    let (mut alice, alice_storage, mut bob, bob_storage, gid) =
        create_two_member_non_device_group(now_secs, true, true);

    assert!(matches!(
        alice.send_reinit_key_package_request(&gid, DEFAULT_CIPHERSUITE, None),
        Err(EngineError::ReInitAuthorizationFailed(
            "reinit_ciphersuite_not_allowed_upgrade"
        ))
    ));
    assert!(matches!(
        alice.prepare_reinit_commit(&gid, DEFAULT_CIPHERSUITE, None),
        Err(EngineError::ReInitAuthorizationFailed(
            "reinit_ciphersuite_not_allowed_upgrade"
        ))
    ));

    let alice_mls = load_mls_group(&alice_storage, &gid);
    let alice_signer = signer_for(&alice_storage, &alice_mls, DEFAULT_CIPHERSUITE);
    let alice_crypto = new_crypto();
    let alice_provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&alice_crypto, alice_storage.mls_storage());

    // 1. Standalone / by-reference `ReInit` proposal must be rejected with AuthorizationFailed.
    let valid_shaped_proposal = build_valid_reinit_proposal_for_group(
        &alice_mls,
        GroupId::new(vec![0x51; 16]),
        PQ_SUITE,
        [0x52; 32],
        vec!["wss://relay.one".to_owned()],
        vec![0x77; 1952],
    );
    let mut alice_mut = load_mls_group(&alice_storage, &gid);
    let (by_ref_prop, _) = alice_mut
        .propose_reinit(
            &alice_provider,
            valid_shaped_proposal.clone(),
            &alice_signer,
        )
        .unwrap();
    assert!(matches!(
        bob.ingest(wrap_raw_mls(
            &alice_mut,
            by_ref_prop.tls_serialize_detached().unwrap()
        ))
        .unwrap(),
        IngestOutcome::Rejected {
            category: ProposalRejectionCategory::AuthorizationFailed,
            ..
        }
    ));
    alice_mut
        .clear_pending_proposals(alice_provider.storage())
        .unwrap();

    // 2. Non-admin Bob crafting an inline `ReInit` Commit must be rejected by admin Alice.
    let mut bob_mut = load_mls_group(&bob_storage, &gid);
    let bob_signer = signer_for(&bob_storage, &bob_mut, DEFAULT_CIPHERSUITE);
    let bob_crypto = new_crypto();
    let bob_provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&bob_crypto, bob_storage.mls_storage());
    let bob_commit = bob_mut
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(false)
        .add_proposal(Proposal::re_init(valid_shaped_proposal.clone()))
        .load_psks(bob_provider.storage())
        .unwrap()
        .build(bob_provider.crypto(), &bob_signer, |_| true)
        .unwrap()
        .stage_commit(&bob_provider)
        .unwrap();
    let bob_auth = authorize_staged_commit(
        &bob_mut,
        &gid,
        Some(bob_mut.own_leaf_index()),
        Some(&bob.self_id()),
        bob_mut.pending_commit().unwrap(),
    );
    assert!(matches!(
        bob_auth,
        Err(CommitAuthorityError::Proposal(
            ProposalRejectionCategory::AuthorizationFailed
        )) | Err(CommitAuthorityError::NotAdmin)
    ));
    let (bob_commit_out, _, _) = bob_commit.into_messages();
    bob_mut
        .clear_pending_commit(bob_provider.storage())
        .unwrap();
    assert_commit_rejected_by_convergence(
        &mut alice,
        &gid,
        &bob_mut,
        bob_commit_out.tls_serialize_detached().unwrap(),
    );

    let send_alice_commit_assert_unauthorized =
        |bob_eng: &mut Engine<SqliteAccountStorage>,
         reinit_prop: ReInitProposal,
         force_update: bool| {
            let mut g = load_mls_group(&alice_storage, &gid);
            let bundle = g
                .commit_builder()
                .consume_proposal_store(false)
                .force_self_update(force_update)
                .add_proposal(Proposal::re_init(reinit_prop))
                .load_psks(alice_provider.storage())
                .unwrap()
                .build(alice_provider.crypto(), &alice_signer, |_| true)
                .unwrap()
                .stage_commit(&alice_provider)
                .unwrap();
            let auth = authorize_staged_commit(
                &g,
                &gid,
                Some(g.own_leaf_index()),
                Some(&alice.self_id()),
                g.pending_commit().unwrap(),
            );
            assert!(
                matches!(
                    auth,
                    Err(CommitAuthorityError::Proposal(
                        ProposalRejectionCategory::AuthorizationFailed
                    ))
                ),
                "expected AuthorizationFailed, got {auth:?}"
            );
            let (msg, _, _) = bundle.into_messages();
            g.clear_pending_commit(alice_provider.storage()).unwrap();
            assert_commit_rejected_by_convergence(
                bob_eng,
                &gid,
                &g,
                msg.tls_serialize_detached().unwrap(),
            );
        };

    // 3a. Inline commit with update path is rejected.
    send_alice_commit_assert_unauthorized(&mut bob, valid_shaped_proposal, true);

    // 3b. Same-ciphersuite 0x0001 -> 0x0001 rejected.
    let same_suite = build_valid_reinit_proposal_for_group(
        &alice_mls,
        GroupId::new(vec![0x53; 16]),
        DEFAULT_CIPHERSUITE,
        [0x54; 32],
        vec!["wss://relay.one".to_owned()],
        alice.own_signature_key(),
    );
    send_alice_commit_assert_unauthorized(&mut bob, same_suite, false);

    // 3c. ReInit with `new_group_id == old_group_id` rejected.
    let same_gid = build_valid_reinit_proposal_for_group(
        &alice_mls,
        gid.clone(),
        PQ_SUITE,
        [0x55; 32],
        vec!["wss://relay.one".to_owned()],
        vec![0x77; 1952],
    );
    send_alice_commit_assert_unauthorized(&mut bob, same_gid, false);

    // 3d. ReInit that fails to rotate `nostr_group_id` (`[0x31; 32]`) rejected.
    let unrotated_route = build_valid_reinit_proposal_for_group(
        &alice_mls,
        GroupId::new(vec![0x56; 16]),
        PQ_SUITE,
        [0x31; 32],
        vec!["wss://relay.one".to_owned()],
        vec![0x77; 1952],
    );
    send_alice_commit_assert_unauthorized(&mut bob, unrotated_route, false);

    // 3e. ReInit with invalid `0x8004` routing payload (empty relay list) rejected as invalid.
    let invalid_relays = {
        let mut dict = alice_mls
            .extensions()
            .app_data_dictionary()
            .unwrap()
            .dictionary()
            .clone();
        let mut required_ids: BTreeSet<u16> = cgka_traits::app_components::decode_components_list(
            dict.get(&APP_COMPONENTS_COMPONENT_ID).unwrap(),
        )
        .unwrap()
        .into_iter()
        .collect();
        required_ids.insert(GROUP_REINIT_COMPONENT_ID);
        dict.insert(
            APP_COMPONENTS_COMPONENT_ID,
            encode_components_list(&required_ids),
        );
        // Version 1, 32-byte rotated route, 0 relays — violates `decode_nostr_routing_v1`.
        let mut bad_routing = vec![1u8];
        bad_routing.extend_from_slice(&[0x58; 32]);
        bad_routing.push(0);
        dict.insert(NOSTR_ROUTING_COMPONENT_ID, bad_routing);
        dict.insert(
            GROUP_REINIT_COMPONENT_ID,
            encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
                old_group_id: gid.as_slice().to_vec(),
                old_group_epoch: alice_mls.epoch().as_u64() + 1,
                primary_creator_signature_key: vec![0x77; 1952],
            })
            .unwrap(),
        );
        let old_rc = alice_mls.extensions().required_capabilities().unwrap();
        let mut exts = old_rc.extension_types().to_vec();
        if !exts.contains(&ExtensionType::AppDataDictionary) {
            exts.push(ExtensionType::AppDataDictionary);
        }
        ReInitProposal::new(
            openmls::group::GroupId::from_slice(&[0x57; 16]),
            ProtocolVersion::Mls10,
            PQ_SUITE,
            Extensions::from_vec(vec![
                Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                    &exts,
                    old_rc.proposal_types(),
                    old_rc.credential_types(),
                )),
                Extension::AppDataDictionary(AppDataDictionaryExtension::new(dict)),
            ])
            .unwrap(),
        )
    };
    {
        let mut g = load_mls_group(&alice_storage, &gid);
        let bundle = g
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(false)
            .add_proposal(Proposal::re_init(invalid_relays))
            .load_psks(alice_provider.storage())
            .unwrap()
            .build(alice_provider.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(&alice_provider)
            .unwrap();
        let auth = authorize_staged_commit(
            &g,
            &gid,
            Some(g.own_leaf_index()),
            Some(&alice.self_id()),
            g.pending_commit().unwrap(),
        );
        assert!(
            matches!(
                auth,
                Err(CommitAuthorityError::Proposal(
                    ProposalRejectionCategory::InvalidEncoding
                ))
            ),
            "expected InvalidEncoding for empty 0x8004 relay list, got {auth:?}"
        );
        let (msg, _, _) = bundle.into_messages();
        g.clear_pending_commit(alice_provider.storage()).unwrap();
        assert_commit_rejected_by_convergence(
            &mut bob,
            &gid,
            &g,
            msg.tls_serialize_detached().unwrap(),
        );
    }

    // 3f. ReInit missing `0x8010` from required components rejected.
    let dict_no_reinit_req = {
        let mut dict = alice_mls
            .extensions()
            .app_data_dictionary()
            .unwrap()
            .dictionary()
            .clone();
        dict.insert(
            GROUP_REINIT_COMPONENT_ID,
            encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
                old_group_id: gid.as_slice().to_vec(),
                old_group_epoch: alice_mls.epoch().as_u64() + 1,
                primary_creator_signature_key: vec![0x77; 1952],
            })
            .unwrap(),
        );
        dict
    };
    let old_rc = alice_mls.extensions().required_capabilities().unwrap();
    let missing_8010_req = ReInitProposal::new(
        openmls::group::GroupId::from_slice(&[0x59; 16]),
        ProtocolVersion::Mls10,
        PQ_SUITE,
        Extensions::from_vec(vec![
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                old_rc.extension_types(),
                old_rc.proposal_types(),
                old_rc.credential_types(),
            )),
            Extension::AppDataDictionary(AppDataDictionaryExtension::new(dict_no_reinit_req)),
        ])
        .unwrap(),
    );
    send_alice_commit_assert_unauthorized(&mut bob, missing_8010_req, false);
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[test]
fn admin_reinit_allows_routing_relay_migration_while_rejecting_non_admin() {
    let now_secs = SystemWallClock.now().0;
    let build_pq_capable = |seed: &[u8]| {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let engine = EngineBuilder::new(storage.clone())
            .identity(pad32(seed))
            .account_identity_proof_signer(support::proof_signer(seed))
            .protocol_profile(ProtocolProfile::Current)
            .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
            .supported_app_components(non_device_components(true))
            .maintenance_sources(Arc::new(FixedClock::at(now_secs)), Arc::new(OsEntropy))
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap();
        (engine, storage)
    };
    let (mut alice, alice_storage) = build_pq_capable(b"reinit-relay-alice");
    let (mut bob, bob_storage) = build_pq_capable(b"reinit-relay-bob");
    let bob_kp = bob.fresh_key_package().unwrap();
    let routing = NostrRoutingV1::new([0x31; 32], vec!["wss://relay.one".to_owned()]).unwrap();
    let (gid, created) = alice
        .create_group_with_ciphersuite(
            CreateGroupRequest {
                name: "ReInit Relay Group".into(),
                description: "Before relay migration".into(),
                members: vec![bob_kp],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: encode_nostr_routing_v1(&routing).unwrap(),
                }],
                initial_admins: vec![],
            },
            DEFAULT_CIPHERSUITE,
        )
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let wire_welcomes = seal_and_bind(&mut alice, &welcomes);
    assert_eq!(
        join_raw(&mut bob, wire_welcomes.into_iter().next().unwrap()).unwrap(),
        gid
    );

    let alice_mls = load_mls_group(&alice_storage, &gid);
    let alice_signer = signer_for(&alice_storage, &alice_mls, DEFAULT_CIPHERSUITE);
    let alice_crypto = new_crypto();
    let alice_provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&alice_crypto, alice_storage.mls_storage());

    let new_gid = GroupId::new(vec![0x61; 16]);
    let migrated_relays = vec!["wss://relay.three".to_owned(), "wss://relay.two".to_owned()];
    let (_pq_sk, pq_creator_pk) = openmls_traits::crypto::OpenMlsCrypto::signature_key_gen(
        &new_crypto(),
        PQ_SUITE.signature_algorithm(),
    )
    .unwrap();
    let migrated_proposal = build_valid_reinit_proposal_for_group(
        &alice_mls,
        new_gid.clone(),
        PQ_SUITE,
        [0x62; 32],
        migrated_relays.clone(),
        pq_creator_pk,
    );

    // Non-admin Bob proposing the same relay-migrating ReInit is rejected.
    let mut bob_mut = load_mls_group(&bob_storage, &gid);
    let bob_signer = signer_for(&bob_storage, &bob_mut, DEFAULT_CIPHERSUITE);
    let bob_crypto = new_crypto();
    let bob_provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&bob_crypto, bob_storage.mls_storage());
    let bob_commit = bob_mut
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(false)
        .add_proposal(Proposal::re_init(migrated_proposal.clone()))
        .load_psks(bob_provider.storage())
        .unwrap()
        .build(bob_provider.crypto(), &bob_signer, |_| true)
        .unwrap()
        .stage_commit(&bob_provider)
        .unwrap();
    let bob_auth = authorize_staged_commit(
        &bob_mut,
        &gid,
        Some(bob_mut.own_leaf_index()),
        Some(&bob.self_id()),
        bob_mut.pending_commit().unwrap(),
    );
    assert!(matches!(
        bob_auth,
        Err(CommitAuthorityError::Proposal(
            ProposalRejectionCategory::AuthorizationFailed
        )) | Err(CommitAuthorityError::NotAdmin)
    ));
    let (bob_commit_out, _, _) = bob_commit.into_messages();
    bob_mut
        .clear_pending_commit(bob_provider.storage())
        .unwrap();
    assert_commit_rejected_by_convergence(
        &mut alice,
        &gid,
        &bob_mut,
        bob_commit_out.tls_serialize_detached().unwrap(),
    );

    // Active admin Alice migrating relays on ReInit with a rotated nostr_group_id
    // is authorized and converges cleanly on Bob.
    let mut alice_mut = load_mls_group(&alice_storage, &gid);
    let alice_bundle = alice_mut
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(false)
        .add_proposal(Proposal::re_init(migrated_proposal))
        .load_psks(alice_provider.storage())
        .unwrap()
        .build(alice_provider.crypto(), &alice_signer, |_| true)
        .unwrap()
        .stage_commit(&alice_provider)
        .unwrap();
    let alice_auth = authorize_staged_commit(
        &alice_mut,
        &gid,
        Some(alice_mut.own_leaf_index()),
        Some(&alice.self_id()),
        alice_mut.pending_commit().unwrap(),
    );
    assert!(
        alice_auth.is_ok(),
        "active admin ReInit migrating 0x8004 relays must be authorized, got {alice_auth:?}"
    );
    let (alice_commit_out, _, _) = alice_bundle.into_messages();
    alice_mut
        .clear_pending_commit(alice_provider.storage())
        .unwrap();

    deliver_and_settle_commit(
        &mut bob,
        &gid,
        wrap_raw_mls(
            &alice_mut,
            alice_commit_out.tls_serialize_detached().unwrap(),
        ),
    );
    let tombstone = bob
        .reinit_tombstone(&gid)
        .unwrap()
        .expect("Bob must record ReInit tombstone after accepting relay-migrating ReInit");
    assert_eq!(tombstone.new_group_id, new_gid);
    assert_eq!(tombstone.new_ciphersuite, u16::from(PQ_SUITE));
    let new_exts = Extensions::<openmls::prelude::GroupContext>::tls_deserialize_exact(
        &tombstone.new_extensions_tls,
    )
    .unwrap();
    let new_routing_bytes = new_exts
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .get(&NOSTR_ROUTING_COMPONENT_ID)
        .unwrap();
    let new_routing =
        cgka_traits::app_components::decode_nostr_routing_v1(new_routing_bytes).unwrap();
    assert_eq!(new_routing.nostr_group_id, [0x62; 32]);
    assert_eq!(new_routing.relays, migrated_relays);
}

#[test]
fn reinit_carrier_hygiene_rejects_safe_aad_group_info_ordinary_kp_and_app_ephemeral() {
    let now_secs = SystemWallClock.now().0;
    let (alice, alice_storage, mut bob, _bob_storage, gid) =
        create_two_member_non_device_group_with_registry(
            now_secs,
            true,
            true,
            app_ephemeral_registry(),
        );

    // 1. `kind 463` alignment & strict RFC 4648 base64 checks.
    let offer = ReInitKeyPackageOfferV1 {
        target_ciphersuite: u16::from(PQ_SUITE),
        sender_leaf_index: 1,
        sending_epoch: 1,
        key_package: vec![0x42; 500],
    };
    let bin = offer.encode_binary().unwrap();
    assert_eq!(bin.len() % 2048, 0);
    let mut bad_pad = bin;
    *bad_pad.last_mut().unwrap() = 0x01;
    assert!(ReInitKeyPackageOfferV1::decode_binary(&bad_pad).is_err());

    let b64 = offer.encode_base64().unwrap();
    assert!(ReInitKeyPackageOfferV1::decode_base64(&b64).is_ok());
    assert!(ReInitKeyPackageOfferV1::decode_base64(&format!("{b64}\n")).is_err());

    // 2. `AppEphemeral[0x8010]` on non-device group rejected as InvalidEncoding.
    let mut raw_alice = load_mls_group(&alice_storage, &gid);
    let alice_signer = signer_for(&alice_storage, &raw_alice, DEFAULT_CIPHERSUITE);
    let alice_crypto = new_crypto();
    let alice_provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&alice_crypto, alice_storage.mls_storage());
    let eph_bundle = raw_alice
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(false)
        .add_proposal(Proposal::AppEphemeral(Box::new(AppEphemeralProposal::new(
            GROUP_REINIT_COMPONENT_ID,
            vec![1, 2, 3],
        ))))
        .load_psks(alice_provider.storage())
        .unwrap()
        .build(alice_provider.crypto(), &alice_signer, |_| true)
        .unwrap()
        .stage_commit(&alice_provider)
        .unwrap();
    let eph_auth = authorize_staged_commit(
        &raw_alice,
        &gid,
        Some(raw_alice.own_leaf_index()),
        Some(&alice.self_id()),
        raw_alice.pending_commit().unwrap(),
    );
    assert!(matches!(
        eph_auth,
        Err(CommitAuthorityError::Proposal(
            ProposalRejectionCategory::InvalidEncoding
        ))
    ));
    let (eph_commit, _, _) = eph_bundle.into_messages();
    raw_alice
        .clear_pending_commit(alice_provider.storage())
        .unwrap();
    assert_commit_rejected_by_convergence(
        &mut bob,
        &gid,
        &raw_alice,
        eph_commit.tls_serialize_detached().unwrap(),
    );

    // 3. `SafeAAD[0x8010]` in AppDataUpdate rejected as AuthorizationFailed.
    let mut safe_aad_ids = BTreeSet::new();
    safe_aad_ids.insert(GROUP_REINIT_COMPONENT_ID);
    let (aad_prop, _) = raw_alice
        .propose_app_data_update(
            &alice_provider,
            &alice_signer,
            SAFE_AAD_COMPONENT_ID,
            AppDataUpdateOperation::Update(encode_components_list(&safe_aad_ids).into()),
        )
        .unwrap();
    assert!(matches!(
        bob.ingest(wrap_raw_mls(
            &raw_alice,
            aad_prop.tls_serialize_detached().unwrap()
        ))
        .unwrap(),
        IngestOutcome::Rejected {
            category: ProposalRejectionCategory::InvalidEncoding,
            ..
        }
    ));
    raw_alice
        .clear_pending_proposals(alice_provider.storage())
        .unwrap();

    // 4. Ordinary KeyPackage carrying `LeafNode` `0x8010` `ReInitLeafProofV1` must be rejected by
    //    `cgka_engine::key_package_metadata`.
    let raw_kp_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let kp_crypto = new_crypto();
    let provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&kp_crypto, raw_kp_storage.mls_storage());
    let signer = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm()).unwrap();
    let member_id = MemberId::new(pad32(b"craft-kp"));
    let proof_signer = support::proof_signer(b"craft-kp");
    let proof_component = account_identity_proof_component(
        member_id.as_slice(),
        signer.public(),
        DEFAULT_CIPHERSUITE,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
        now_secs,
        proof_signer.as_ref(),
    )
    .unwrap();
    let mut dict = AppDataDictionary::new();
    let mut comps = BTreeSet::new();
    comps.insert(APP_COMPONENTS_COMPONENT_ID);
    comps.insert(cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    comps.insert(GROUP_REINIT_COMPONENT_ID);
    dict.insert(APP_COMPONENTS_COMPONENT_ID, encode_components_list(&comps));
    dict.insert(
        cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        proof_component,
    );
    dict.insert(
        GROUP_REINIT_COMPONENT_ID,
        encode_reinit_leaf_proof_v1(&ReInitLeafProofV1 {
            old_leaf_index: 0,
            predecessor_signature: vec![0xab; 64],
        })
        .unwrap(),
    );
    let cred = openmls::prelude::CredentialWithKey {
        credential: openmls::prelude::BasicCredential::new(member_id.into_bytes()).into(),
        signature_key: signer.public().into(),
    };
    let leaf_exts: Extensions<LeafNode> = Extensions::from_vec(vec![Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(dict),
    )])
    .unwrap();
    let kp_bundle = MlsKeyPackage::builder()
        .key_package_lifetime(Lifetime::new(3600))
        .leaf_node_extensions(leaf_exts)
        .build(DEFAULT_CIPHERSUITE, &provider, &signer, cred)
        .unwrap();
    let kp_out: openmls::prelude::MlsMessageOut = kp_bundle.key_package().clone().into();
    let kp_wire = cgka_traits::engine::KeyPackage::new(kp_out.tls_serialize_detached().unwrap())
        .with_protocol_profile(ProtocolProfile::Current);
    assert!(cgka_engine::key_package_metadata(&kp_wire).is_err());

    // 5. Proposal mutating `GroupContext` `0x8010` via AppDataUpdate rejected.
    let (ctx_reinit_prop, _) = raw_alice
        .propose_app_data_update(
            &alice_provider,
            &alice_signer,
            GROUP_REINIT_COMPONENT_ID,
            AppDataUpdateOperation::Update(vec![1, 2, 3].into()),
        )
        .unwrap();
    assert!(matches!(
        bob.ingest(wrap_raw_mls(
            &raw_alice,
            ctx_reinit_prop.tls_serialize_detached().unwrap()
        ))
        .unwrap(),
        IngestOutcome::Rejected {
            category: ProposalRejectionCategory::AuthorizationFailed,
            ..
        }
    ));
    let _ = REINIT_LEAF_PROOF_SIGN_LABEL;
    let _ = alice.reinit_readiness(&gid, PQ_SUITE);
}

#[test]
fn leaf_incarnations_initialize_persist_across_update_and_clear_offers_on_removal_and_readd() {
    let now_secs = SystemWallClock.now().0;
    let (mut alice, alice_storage, mut bob, bob_storage, gid) =
        create_two_member_non_device_group(now_secs, true, true);

    let alice_rec = alice_storage.get_group(&gid).unwrap();
    let bob_rec = bob_storage.get_group(&gid).unwrap();
    assert_eq!(alice_rec.leaf_incarnations.get(&0), Some(&EpochId(1)));
    assert_eq!(alice_rec.leaf_incarnations.get(&1), Some(&EpochId(1)));
    assert_eq!(bob_rec.join_epoch, EpochId(1));
    assert_eq!(bob_rec.leaf_incarnations.get(&0), Some(&EpochId(1)));
    assert_eq!(bob_rec.leaf_incarnations.get(&1), Some(&EpochId(1)));

    // Seed an incoming `ReceivedReInitOffer` for Bob at leaf 1, then rotate Alice (`SelfUpdate`)
    // keeping Bob's incarnation at 0 while Alice's own rotation preserves `leaf_incarnations[&0] == 0`.
    let mut seeded = alice_storage.get_group(&gid).unwrap();
    let bob_old_pk = load_mls_group(&bob_storage, &gid)
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    seeded.reinit_offers.push(ReceivedReInitOffer {
        sender_leaf_index: 1,
        account_identity: bob.self_id(),
        target_ciphersuite: u16::from(PQ_SUITE),
        old_leaf_signature_key: bob_old_pk,
        sending_epoch: 1,
        created_at: now_secs,
        key_package_ref: vec![0xaa; 32],
        key_package_bytes: vec![0xbb; 64],
        not_before: now_secs,
        not_after: now_secs + REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS + 100,
    });
    alice_storage.put_group_keeping_roster(&seeded).unwrap();

    let SendResult::GroupEvolution { msg, pending, .. } = alice
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    alice.confirm_published(pending).unwrap();
    deliver_and_settle_commit(&mut bob, &gid, msg);
    let alice_after_self = alice_storage.get_group(&gid).unwrap();
    assert_eq!(alice_after_self.epoch, EpochId(2));
    assert_eq!(
        alice_after_self.leaf_incarnations.get(&0),
        Some(&EpochId(1))
    );
    assert_eq!(
        alice_after_self.leaf_incarnations.get(&1),
        Some(&EpochId(1))
    );

    // Now Alice removes Bob (`RemoveMembers`): Bob's offer is evicted on removal, and his local
    // ReInitOffer PrivateKeyPackage (if any) is deleted on self-eviction.
    let bob_id = bob.self_id();
    bob_storage
        .private_key_package_storage()
        .unwrap()
        .put_issued_private_key_package(&cgka_traits::storage::IssuedPrivateKeyPackage {
            key_package_ref: vec![0xcd; 32],
            recipient_slot: [0u8; 32],
            not_before: now_secs,
            not_after: now_secs + REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS + 100,
            key_package: vec![0xef; 32],
            issued_at: now_secs,
            hand_off_queued: true,
            counted: true,
            request_id: None,
            kind: PrivateKeyPackageKind::ReInitOffer {
                old_group_id: gid.clone(),
                old_leaf_index: 1,
                old_leaf_signature_key: vec![0x44; 32],
                target_ciphersuite: u16::from(PQ_SUITE),
                answered_request_ids: vec![],
            },
        })
        .unwrap();

    let SendResult::GroupEvolution {
        msg: rem_msg,
        pending: rem_pending,
        ..
    } = alice
        .send(SendIntent::RemoveMembers {
            group_id: gid.clone(),
            members: vec![bob_id],
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    alice.confirm_published(rem_pending).unwrap();
    let alice_after_rem = alice_storage.get_group(&gid).unwrap();
    assert!(!alice_after_rem.leaf_incarnations.contains_key(&1));
    assert!(alice_after_rem.reinit_offers.is_empty());

    deliver_and_settle_commit(&mut bob, &gid, rem_msg);
    assert!(
        bob_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap()
            .is_empty(),
        "self-eviction must erase local ReInitOffer PrivateKeyPackage records"
    );

    // Re-add Carol into the freed slot 1: `leaf_incarnations[&1]` becomes `resulting_epoch == 4`.
    let (mut carol, _carol_storage) = build_client(
        b"reinit-carol",
        non_device_components(true),
        FixedClock::at(now_secs),
    );
    let carol_kp = carol.fresh_key_package().unwrap();
    let SendResult::GroupEvolution {
        welcomes: carol_welcomes,
        pending: add_pending,
        ..
    } = alice
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .unwrap()
    else {
        panic!("expected GroupEvolution");
    };
    alice.confirm_published(add_pending).unwrap();
    let alice_after_add = alice_storage.get_group(&gid).unwrap();
    assert_eq!(alice_after_add.epoch, EpochId(4));
    assert_eq!(alice_after_add.leaf_incarnations.get(&0), Some(&EpochId(1)));
    assert_eq!(alice_after_add.leaf_incarnations.get(&1), Some(&EpochId(4)));

    let carol_wires = seal_and_bind(&mut alice, &carol_welcomes);
    assert_eq!(join_raw(&mut carol, carol_wires[0].clone()).unwrap(), gid);
}

#[test]
fn abandonment_sweep_dismissal_and_welcome_route_separation() {
    let now_secs = SystemWallClock.now().0;
    let clock = FixedClock::at(now_secs);
    let (mut bob, bob_storage) =
        build_client(b"abandon-bob", non_device_components(true), clock.clone());

    let old_gid = GroupId::new(vec![0x61; 16]);
    let new_gid = GroupId::new(vec![0x62; 16]);
    let offer_not_after = now_secs + 1_000;
    let deadline = (now_secs + REINIT_MAX_OFFER_LIFETIME_SECS).min(offer_not_after);
    let mut old_group = cgka_traits::group::Group {
        id: old_gid.clone(),
        name: "Old".into(),
        description: String::new(),
        epoch: EpochId(2),
        members: vec![],
        required_capabilities: Default::default(),
        protocol_profile: ProtocolProfile::Current,
        removed: false,
        unrecoverable: false,
        disbanded: None,
        join_epoch: EpochId(0),
        local_copy_install_epoch: EpochId(0),
        self_removed_sibling_slots: Default::default(),
        local_copy_welcome_created_at: None,
        local_copy_welcome_created_at_is_lower_bound: false,
        device_roster_departures: Vec::new(),
        leaf_incarnations: Default::default(),
        reinit_offers: Vec::new(),
        reinitialized: Some(ReInitTombstone {
            old_group_epoch: EpochId(2),
            old_ciphersuite: u16::from(DEFAULT_CIPHERSUITE),
            new_group_id: new_gid,
            new_version: 1,
            new_ciphersuite: u16::from(PQ_SUITE),
            new_extensions_tls: Vec::new(),
            primary_creator: bob.self_id(),
            old_creator_leaf_index: 0,
            primary_creator_signature_key: vec![0x33; 32],
            local_was_committer_leaf: false,
            old_leaf_keys: Vec::new(),
            former_members: Vec::new(),
            origin_commit_id: None,
            commit_digest: [0u8; 32],
            openmls_reinit_info: Some(RedactedSecretBlob::new(vec![1, 2, 3])),
            resumption_psk_erased: false,
            staged_creator_offers: None,
            settled_at: now_secs,
            abandonment_deadline: deadline,
            dismissed: false,
            announced: true,
            accepted_reinit_welcomes: Vec::new(),
        }),
        reinit_origin: None,
    };
    bob_storage.put_group_keeping_roster(&old_group).unwrap();

    bob_storage
        .private_key_package_storage()
        .unwrap()
        .put_issued_private_key_package(&cgka_traits::storage::IssuedPrivateKeyPackage {
            key_package_ref: vec![0x91; 32],
            recipient_slot: [0u8; 32],
            not_before: now_secs.saturating_sub(10),
            not_after: offer_not_after,
            key_package: vec![0xaa; 32],
            issued_at: now_secs,
            hand_off_queued: true,
            counted: true,
            request_id: None,
            kind: PrivateKeyPackageKind::ReInitOffer {
                old_group_id: old_gid.clone(),
                old_leaf_index: 1,
                old_leaf_signature_key: vec![0x44; 32],
                target_ciphersuite: u16::from(PQ_SUITE),
                answered_request_ids: vec!["a".repeat(64)],
            },
        })
        .unwrap();

    assert!(bob.sweep_expired_reinit_predecessors().unwrap().is_empty());
    let scrubbed_before = bob.reinit_tombstone(&old_gid).unwrap().unwrap();
    assert!(scrubbed_before.openmls_reinit_info.is_none());
    assert!(scrubbed_before.staged_creator_offers.is_none());
    let scrubbed_rec = bob.group_record(&old_gid).unwrap();
    let rec_tomb = scrubbed_rec.reinitialized.as_ref().unwrap();
    assert!(rec_tomb.openmls_reinit_info.is_none());
    assert!(rec_tomb.staged_creator_offers.is_none());
    assert!(
        bob_storage
            .get_group(&old_gid)
            .unwrap()
            .reinitialized
            .unwrap()
            .openmls_reinit_info
            .is_some()
    );
    assert!(bob.issued_private_key_packages().unwrap().is_empty());

    clock.set(deadline);
    let swept = bob.sweep_expired_reinit_predecessors().unwrap();
    assert_eq!(swept, vec![old_gid.clone()]);
    let after_sweep = bob.reinit_tombstone(&old_gid).unwrap().unwrap();
    assert!(after_sweep.resumption_psk_erased);
    assert!(after_sweep.openmls_reinit_info.is_none());
    assert!(
        bob_storage
            .get_group(&old_gid)
            .unwrap()
            .reinitialized
            .unwrap()
            .openmls_reinit_info
            .is_none()
    );
    assert!(
        bob_storage
            .private_key_package_storage()
            .unwrap()
            .list_issued_private_key_packages()
            .unwrap()
            .is_empty()
    );

    let old_gid2 = GroupId::new(vec![0x63; 16]);
    old_group.id = old_gid2.clone();
    old_group.reinitialized.as_mut().unwrap().new_group_id = GroupId::new(vec![0x64; 16]);
    bob_storage.put_group_keeping_roster(&old_group).unwrap();
    bob.dismiss_reinit_predecessor(&old_gid2).unwrap();
    let dismissed = bob.reinit_tombstone(&old_gid2).unwrap().unwrap();
    assert!(dismissed.dismissed);
    assert!(dismissed.resumption_psk_erased);
    assert!(dismissed.openmls_reinit_info.is_none());

    // Strict WelcomeRoute separation: ordinary `e`-tag Welcome cannot consume a `ReInitOffer` key_package_ref,
    // and `i`-tag `ReInitOffer` Welcome cannot consume a regular KeyPackage.
    let (mut alice, _alice_storage) = build_client(
        b"route-alice",
        non_device_components(true),
        FixedClock::at(now_secs),
    );
    let (mut charlie, charlie_storage) = build_client(
        b"route-charlie",
        non_device_components(true),
        FixedClock::at(now_secs),
    );
    let charlie_kp = charlie.fresh_key_package().unwrap();
    let charlie_kp_ref = validate_kp_ref(&charlie_kp);
    let charlie_kp_in =
        match openmls::prelude::MlsMessageIn::tls_deserialize_exact(charlie_kp.bytes())
            .unwrap()
            .extract()
        {
            openmls::prelude::MlsMessageBodyIn::KeyPackage(kp) => kp,
            _ => unreachable!(),
        };

    let (_, created) = alice
        .create_group(CreateGroupRequest {
            name: "Route Test".into(),
            description: String::new(),
            members: vec![charlie_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let welcome = &welcomes[0];
    let sealed_i_tag = TransportMessage {
        id: sha256_id(&welcome.payload.ciphertext),
        payload: welcome.payload.ciphertext.clone(),
        timestamp: Timestamp(now_secs),
        causal_deps: Vec::new(),
        source: TransportSource("route-test".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: charlie.self_id(),
        },
    };
    let err = charlie
        .join_welcome(
            sealed_i_tag.clone(),
            PeeledMessage {
                id: sealed_i_tag.id.clone(),
                group_id: None,
                sender: Some(alice.self_id()),
                content: PeeledContent::Welcome {
                    created_at: Some(Timestamp(now_secs)),
                    bytes: welcome.payload.ciphertext.clone(),
                    key_package_event_id: None,
                    key_package_ref: Some(charlie_kp_ref),
                    ratchet_tree_reference: None,
                    pq_welcome: None,
                },
                origin: sealed_i_tag,
            },
        )
        .unwrap_err();
    assert!(matches!(err, EngineError::ReInitPredecessorMismatch));
    let charlie_crypto = new_crypto();
    let provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&charlie_crypto, charlie_storage.mls_storage());
    let kp_still_there: Option<openmls::prelude::KeyPackageBundle> =
        OpenMlsStorageProvider::key_package(
            provider.storage(),
            &charlie_kp_in
                .validate(&new_crypto(), ProtocolVersion::Mls10)
                .unwrap()
                .hash_ref(&new_crypto())
                .unwrap(),
        )
        .unwrap();
    assert!(kp_still_there.is_some());

    // Conversely, marking a record as `PrivateKeyPackageKind::ReInitOffer` and trying to join via
    // `e`-tag (`key_package_event_id: Some`, `key_package_ref: None`) is also rejected!
    let kp2 = charlie.fresh_key_package().unwrap();
    let kp2_ref = validate_kp_ref(&kp2);
    charlie_storage
        .private_key_package_storage()
        .unwrap()
        .put_issued_private_key_package(&cgka_traits::storage::IssuedPrivateKeyPackage {
            key_package_ref: kp2_ref,
            recipient_slot: [0u8; 32],
            not_before: now_secs.saturating_sub(10),
            not_after: now_secs + 3600,
            key_package: kp2.bytes().to_vec(),
            issued_at: now_secs,
            hand_off_queued: true,
            counted: true,
            request_id: None,
            kind: PrivateKeyPackageKind::ReInitOffer {
                old_group_id: old_gid,
                old_leaf_index: 1,
                old_leaf_signature_key: vec![0x44; 32],
                target_ciphersuite: u16::from(PQ_SUITE),
                answered_request_ids: vec![],
            },
        })
        .unwrap();
    let (_, created2) = alice
        .create_group(CreateGroupRequest {
            name: "Route Test 2".into(),
            description: String::new(),
            members: vec![kp2],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes: w2 } = created2 else {
        panic!("expected FoundingGroupCreated");
    };
    let e_msg = TransportMessage {
        id: sha256_id(&w2[0].payload.ciphertext),
        payload: w2[0].payload.ciphertext.clone(),
        timestamp: Timestamp(now_secs),
        causal_deps: Vec::new(),
        source: TransportSource("route-test".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: charlie.self_id(),
        },
    };
    let err2 = charlie
        .join_welcome(
            e_msg.clone(),
            PeeledMessage {
                id: e_msg.id.clone(),
                group_id: None,
                sender: Some(alice.self_id()),
                content: PeeledContent::Welcome {
                    created_at: Some(Timestamp(now_secs)),
                    bytes: w2[0].payload.ciphertext.clone(),
                    key_package_event_id: Some(MessageId::new(vec![0x12; 32])),
                    key_package_ref: None,
                    ratchet_tree_reference: None,
                    pq_welcome: None,
                },
                origin: e_msg,
            },
        )
        .unwrap_err();
    assert!(matches!(err2, EngineError::ReInitPredecessorMismatch));
}

#[test]
fn reinit_deferred_cap_no_eviction_and_hydrate_abandonment_sweep() {
    use cgka_traits::maintenance::{GroupMaintenanceState, ReInitCandidate};
    use cgka_traits::storage::WelcomeStorage as _;
    use std::collections::HashSet;

    let now_secs = SystemWallClock.now().0;
    let clock = FixedClock::at(now_secs);
    let (mut alice, _alice_storage) =
        build_client(b"cap-alice", non_device_components(true), clock.clone());

    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.sqlite");
    let db_key = storage_sqlite::SqlCipherKey::raw([0x42; 32]);
    let open_bob = |path: &std::path::Path, clk: FixedClock| {
        let storage = SqliteAccountStorage::open_encrypted(path, &db_key).unwrap();
        let engine = EngineBuilder::new(storage.clone())
            .identity(pad32(b"cap-bob"))
            .account_identity_proof_signer(support::proof_signer(b"cap-bob"))
            .protocol_profile(ProtocolProfile::Current)
            .supported_app_components(non_device_components(true))
            .maintenance_sources(Arc::new(clk), Arc::new(OsEntropy))
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap();
        (engine, storage)
    };
    let (mut bob, mut bob_storage) = open_bob(&bob_db, clock.clone());
    bob.hydrate_stable_groups_from_storage().unwrap();

    let bob_kp = bob.fresh_key_package().unwrap();
    let routing = NostrRoutingV1::new([0x65; 32], vec!["wss://relay.cap".to_owned()]).unwrap();
    let (old_gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "Cap Old".into(),
            description: String::new(),
            members: vec![bob_kp],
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
    let wire = seal_and_bind(&mut alice, &welcomes)
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(join_raw(&mut bob, wire).unwrap(), old_gid);

    // Persist an unsettled `ReInitCandidate` targeting `new_gid` and re-hydrate `bob` so both
    // `reinit_guards` hydration recovery (`stored_group_ids`) and external Welcome deferral are
    // exercised across a restart.
    let new_gid = GroupId::new(vec![0x99; 16]);
    let synthetic_pending_id = sha256_id(b"pending-reinit-candidate");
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
            commit_id: synthetic_pending_id.clone(),
            content_commit_id: synthetic_pending_id,
            commit_digest: [0u8; 32],
            actor: alice.self_id(),
            old_creator_leaf_index: 0,
            local_was_committer_leaf: false,
            proposal_tls: Vec::new(),
            new_group_id: new_gid.clone(),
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
    (bob, bob_storage) = open_bob(&bob_db, clock.clone());
    bob.hydrate_stable_groups_from_storage().unwrap();

    // Deliver 10 distinct external non-`ReInit` Welcomes targeting `new_gid`: the first 8 defer
    // (`IngestOutcome::Buffered`), and the 9th/10th refuse at capacity with
    // `IngestOutcome::ResourceRefused { resource: TransportDeferredCapacity }` without writing
    // ingress dedup markers or evicting the original 8 entries.
    let mut first_eight_ids = HashSet::new();
    for i in 0u8..10u8 {
        let seed = format!("ext-sender-{i}");
        let (mut ext, _) =
            build_client(seed.as_bytes(), non_device_components(true), clock.clone());
        let kp = bob.fresh_key_package().unwrap();
        let routing_ext =
            NostrRoutingV1::new([0x80 + i; 32], vec!["wss://relay.ext".to_owned()]).unwrap();
        let (_, created_ext) = ext
            .create_group_with_chosen_id_and_audit_context(
                CreateGroupRequest {
                    name: format!("Ext {i}"),
                    description: String::new(),
                    members: vec![kp],
                    required_features: vec![],
                    app_components: vec![AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: encode_nostr_routing_v1(&routing_ext).unwrap(),
                    }],
                    initial_admins: vec![],
                },
                new_gid.clone(),
                None,
                Timestamp(u64::MAX),
                None,
            )
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes: ext_w } = created_ext else {
            panic!("expected FoundingGroupCreated");
        };
        let mut msg = seal_and_bind(&mut ext, &ext_w).into_iter().next().unwrap();
        msg.timestamp = Timestamp(now_secs);
        let msg_id = msg.id.clone();
        if i < 8 {
            first_eight_ids.insert(msg_id.clone());
        }
        let outcome = support::raw_inbox::ingest_raw(&mut bob, msg).unwrap();
        if i < 8 {
            assert!(
                matches!(outcome, IngestOutcome::Buffered { ref group_id, .. } if group_id == &old_gid),
                "expected deferred Buffered for welcome {i}, got {outcome:?}"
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
                "expected ResourceRefused(TransportDeferredCapacity) for welcome {i}, got {outcome:?}"
            );
            assert!(
                !bob_storage.has_ingress_dedup_marker(&msg_id).unwrap(),
                "capacity refusal must not write a terminal ingress dedup marker"
            );
        }
    }

    let stored_ids: HashSet<MessageId> = bob_storage
        .list_welcomes()
        .unwrap()
        .into_iter()
        .map(|w| w.message_id)
        .collect();
    assert_eq!(stored_ids.len(), 8);
    assert_eq!(stored_ids, first_eight_ids);

    // Transition `old_gid` to a durable settled `Reinitialized` tombstone (with live
    // `openmls_reinit_info` and future `abandonment_deadline`) while the 8 deferred external
    // Welcomes remain pending, then reopen BEFORE `deadline`:
    // - `hydrate_stable_groups_from_storage()` stays MLS-free (all 8 deferred Welcomes stay);
    // - `hydrate_all_stored_groups()` drains all 8 deferred Welcomes via `ReInitPredecessorMismatch`
    //   while keeping the PSK un-erased until `deadline`.
    let deadline = now_secs + 1_000;
    let mut settled_group = bob_storage.get_group(&old_gid).unwrap();
    settled_group.reinitialized = Some(ReInitTombstone {
        old_group_epoch: EpochId(2),
        old_ciphersuite: u16::from(DEFAULT_CIPHERSUITE),
        new_group_id: new_gid.clone(),
        new_version: 1,
        new_ciphersuite: u16::from(PQ_SUITE),
        new_extensions_tls: Vec::new(),
        primary_creator: alice.self_id(),
        old_creator_leaf_index: 0,
        primary_creator_signature_key: vec![0x77; 1952],
        local_was_committer_leaf: false,
        old_leaf_keys: Vec::new(),
        former_members: Vec::new(),
        origin_commit_id: None,
        commit_digest: [0u8; 32],
        openmls_reinit_info: Some(RedactedSecretBlob::new(vec![1, 2, 3])),
        resumption_psk_erased: false,
        staged_creator_offers: None,
        settled_at: now_secs,
        abandonment_deadline: deadline,
        dismissed: false,
        announced: true,
        accepted_reinit_welcomes: Vec::new(),
    });
    bob_storage
        .put_group_keeping_roster(&settled_group)
        .unwrap();

    drop(bob);
    drop(bob_storage);
    (bob, bob_storage) = open_bob(&bob_db, clock.clone());
    bob.hydrate_stable_groups_from_storage().unwrap();
    assert_eq!(
        bob_storage.list_welcomes().unwrap().len(),
        8,
        "cheap open seed pass must remain MLS-free and leave deferred Welcomes for full hydration"
    );
    bob.hydrate_all_stored_groups().unwrap();
    assert!(bob_storage.list_welcomes().unwrap().is_empty());
    let before_deadline = bob_storage
        .get_group(&old_gid)
        .unwrap()
        .reinitialized
        .unwrap();
    assert!(!before_deadline.resumption_psk_erased);
    assert!(before_deadline.openmls_reinit_info.is_some());

    // Reopen AT `deadline`: `hydrate_stable_groups_from_storage()` must automatically sweep
    // the expired tombstone and erase its stored `openmls_reinit_info`.
    drop(bob);
    drop(bob_storage);
    clock.set(deadline);
    let (mut bob_reopened, bob_reopened_storage) = open_bob(&bob_db, clock);
    bob_reopened.hydrate_stable_groups_from_storage().unwrap();

    let after_reopen = bob_reopened
        .reinit_tombstone(&old_gid)
        .unwrap()
        .expect("tombstone retained");
    assert!(after_reopen.resumption_psk_erased);
    assert!(after_reopen.openmls_reinit_info.is_none());
    assert!(
        bob_reopened_storage
            .get_group(&old_gid)
            .unwrap()
            .reinitialized
            .unwrap()
            .openmls_reinit_info
            .is_none()
    );
    assert!(bob_reopened_storage.list_welcomes().unwrap().is_empty());
}

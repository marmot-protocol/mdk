//! Default-feature engine tests for `marmot.group.reinit.v1` (`0x8010`) and
//! RFC 9420 §11.2 group reinitialization invariants:
//! - `0x800e` device-group exclusion (`authorization_failed` across all entrypoints).
//! - Core `ReInit` proposal and Commit validation against `G_old`.
//! - `kind 462` / `kind 463` canonical binary / base64 codecs and carrier hygiene.
//! - `(leaf_index, incarnation_start_epoch)` tracking, offer eviction, removal erasure,
//!   `WelcomeRoute` isolation, and abandonment deadline / explicit dismissal cleanup.

use crate::fault_storage::open_observer;
use crate::support::{FixedClock, MockPeeler, pad32, sha256_id};
use crate::support::{group_request, in_suite, under_id};
use std::collections::BTreeSet;
use std::sync::Arc;

use cgka_engine::account_identity_proof::account_identity_proof_component;
use cgka_engine::canonicalization::DroppedMessageReason;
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
    ACCOUNT_DEVICES_COMPONENT_ID, APP_COMPONENTS_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID,
    DeviceEntryV1, GROUP_REINIT_COMPONENT_ID, GroupReInitOriginV1, NOSTR_ROUTING_COMPONENT_ID,
    NostrRoutingV1, REINIT_MAX_OFFER_LIFETIME_SECS, REINIT_MIN_OFFER_REMAINING_LIFETIME_SECS,
    ReInitLeafProofV1, SAFE_AAD_COMPONENT_ID, default_group_components, encode_components_list,
    encode_group_reinit_origin_v1, encode_nostr_routing_v1, encode_reinit_leaf_proof_v1,
};

use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{CgkaEngine as _, CreateGroupRequest, SendIntent, SendResult};
use cgka_traits::error::EngineError;
use cgka_traits::group::{
    ProtocolProfile, ReInitTombstone, ReceivedReInitOffer, RedactedSecretBlob,
};
use cgka_traits::ingest::{
    InboundResourceLimit, IngestOutcome, InputRejectionCategory, PeeledContent, PeeledMessage,
    ProposalRejectionCategory,
};
use cgka_traits::maintenance::{OsEntropy, SystemWallClock, WallClock};
use cgka_traits::storage::{
    DeviceGroupWelcomeExpectation, GroupStorage as _, MessageStorage as _, PrivateKeyPackageKind,
    StorageProvider as _,
};
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use openmls::extensions::{
    AppDataDictionary, AppDataDictionaryExtension, Extension, ExtensionType, Extensions,
    RequiredCapabilitiesExtension,
};
use openmls::group::MlsGroup;
use openmls::messages::proposals::{
    AppDataUpdateOperation, AppEphemeralProposal, Proposal, ProposalType, ReInitProposal,
};
use openmls::prelude::{
    KeyPackage as MlsKeyPackage, LeafNode, Lifetime, MlsMessageIn, ProcessedMessageContent,
    ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
use storage_sqlite::SqliteAccountStorage;
use tls_codec::Deserialize as _;
use tls_codec::Serialize as _;

use crate::support;
use support::raw_inbox::{join_raw, seal_and_bind};

use super::{
    PQ_SUITE, deliver_and_settle_commit, device_group, external_welcome, found_and_join,
    key_package_ref_of, load_mls_group, publish_self_update, reinit_components, routed_group,
    set_device, single_device_roster, store_reinit_candidate, stored_private_packages,
};

const PEELER: MockPeeler = MockPeeler::with_source("reinit-mock")
    .routed()
    .with_id(sha256_id);

#[track_caller]
fn assert_device_reinit_denied<T: std::fmt::Debug>(result: Result<T, EngineError>) {
    assert!(
        matches!(
            result,
            Err(EngineError::ReInitAuthorizationFailed(
                "reinit_disallowed_on_device_group"
            ))
        ),
        "expected reinit_disallowed_on_device_group, got {result:?}"
    );
}

fn reinit_client_builder(
    seed: &[u8],
    storage: &SqliteAccountStorage,
    clock: FixedClock,
) -> EngineBuilder<SqliteAccountStorage> {
    support::signed_builder(storage.clone(), seed)
        .protocol_profile(ProtocolProfile::Current)
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(PEELER))
}

fn build_client_with_registry(
    seed: &[u8],
    supported_components: BTreeSet<u16>,
    registry: FeatureRegistry,
    clock: FixedClock,
) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = reinit_client_builder(seed, &storage, clock)
        .feature_registry(registry)
        .supported_app_components(supported_components)
        .build()
        .unwrap();
    (engine, storage)
}

fn build_client(
    seed: &[u8],
    clock: FixedClock,
) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    build_client_with_registry(seed, reinit_components(), FeatureRegistry::new(), clock)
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

fn device_group_components() -> BTreeSet<u16> {
    let mut ids = default_group_components();
    ids.insert(ACCOUNT_DEVICES_COMPONENT_ID);
    ids.insert(DEVICE_ROSTER_COMPONENT_ID);
    ids.insert(GROUP_REINIT_COMPONENT_ID);
    ids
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

fn create_two_member_non_device_group(
    now_secs: u64,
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
        reinit_components(),
        registry.clone(),
        FixedClock::at(now_secs),
    );
    let (mut bob, bob_storage) = build_client_with_registry(
        b"reinit-bob",
        reinit_components(),
        registry,
        FixedClock::at(now_secs),
    );
    let bob_kp = bob.fresh_key_package().unwrap();

    let request = CreateGroupRequest {
        description: "Before upgrade".into(),
        ..routed_group("ReInit Group", vec![bob_kp], [0x31; 32], "wss://relay.one")
    };
    let gid = found_and_join(&mut alice, request, [&mut bob]);

    (alice, alice_storage, bob, bob_storage, gid)
}

fn build_valid_reinit_proposal_for_group(
    parent: &MlsGroup,
    new_group_id: GroupId,
    target_suite: Ciphersuite,
    new_route: [u8; 32],
    relays: Vec<String>,
    creator_pk: Vec<u8>,
) -> ReInitProposal {
    let mut dict = reinit_dictionary(parent, creator_pk);
    if dict.contains(&NOSTR_ROUTING_COMPONENT_ID) {
        let encoded_routing =
            encode_nostr_routing_v1(&NostrRoutingV1::new(new_route, relays).unwrap()).unwrap();
        dict.insert(NOSTR_ROUTING_COMPONENT_ID, encoded_routing);
    }
    reinit_with_dictionary(parent, new_group_id, target_suite, dict)
}

fn reinit_dictionary(parent: &MlsGroup, creator_pk: Vec<u8>) -> AppDataDictionary {
    let mut dict = parent
        .extensions()
        .app_data_dictionary()
        .expect("app_data_dictionary")
        .dictionary()
        .clone();
    let mut required_ids = cgka_traits::app_components::decode_components_list(
        dict.get(&APP_COMPONENTS_COMPONENT_ID).unwrap(),
    )
    .unwrap();
    required_ids.insert(GROUP_REINIT_COMPONENT_ID);
    dict.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&required_ids),
    );
    let origin_bytes = encode_group_reinit_origin_v1(&GroupReInitOriginV1 {
        old_group_id: parent.group_id().as_slice().to_vec(),
        old_group_epoch: parent.epoch().as_u64() + 1,
        primary_creator_signature_key: creator_pk,
    })
    .unwrap();
    dict.insert(GROUP_REINIT_COMPONENT_ID, origin_bytes);
    dict
}

fn reinit_with_dictionary(
    parent: &MlsGroup,
    new_group_id: GroupId,
    target_suite: Ciphersuite,
    dict: AppDataDictionary,
) -> ReInitProposal {
    let old_req_caps = parent
        .extensions()
        .required_capabilities()
        .expect("current profile requires RequiredCapabilities");
    let mut exts = old_req_caps.extension_types().to_vec();
    if !exts.contains(&ExtensionType::AppDataDictionary) {
        exts.push(ExtensionType::AppDataDictionary);
    }

    let extensions = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &exts,
            old_req_caps.proposal_types(),
            old_req_caps.credential_types(),
        )),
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
    let roster = single_device_roster(
        [0x44; 32],
        [0x01; 32],
        DeviceEntryV1 {
            label: "alice-phone".into(),
            client: "test".into(),
            tag_signature_key: Some(alice.own_signature_key()),
            ..DeviceEntryV1::default()
        },
    );

    let (gid, _) = alice
        .create_group(device_group("", vec![], &roster))
        .unwrap();

    assert_device_reinit_denied(alice.reinit_readiness(&gid, DEFAULT_CIPHERSUITE));
    assert_device_reinit_denied(alice.reinit_readiness(&gid, PQ_SUITE));
    assert_device_reinit_denied(alice.send_reinit_key_package_request(&gid, PQ_SUITE, None));
    assert_device_reinit_denied(alice.prepare_reinit_commit(&gid, PQ_SUITE, None));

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
    assert_device_reinit_denied(alice.handle_inbound_reinit_request(
        &gid,
        0,
        &alice.self_id(),
        &req_event,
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
    assert_device_reinit_denied(alice.send_reinit_key_package_offer(&gid, bad_offer_b64));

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
    let dev2_ref = key_package_ref_of(&dev2_kp).as_slice().to_vec();
    dev2.expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
        group_id: chosen_dev_gid.clone(),
        sender_signature_key: dev1_b.own_signature_key(),
        key_package_ref: dev2_ref.clone(),
        expires_at: u64::MAX,
    })
    .unwrap();

    let two_dev_roster = single_device_roster(
        [0x55; 32],
        [0x11; 32],
        DeviceEntryV1 {
            label: "dev1".into(),
            client: "test".into(),
            tag_signature_key: Some(dev1_b.own_signature_key()),
            ..DeviceEntryV1::default()
        },
    );

    let e2 = DeviceEntryV1 {
        label: "dev2".into(),
        client: "test".into(),
        announced_key_package: Some(dev2_ref),
        tag_signature_key: Some(dev2_meta.leaf_signature_key),
        ..DeviceEntryV1::default()
    };
    let set_dev2 = set_device([0x22; 32], e2);
    let (_, created2) = dev1_b
        .create_group_with_options(
            device_group("", vec![dev2_kp], &two_dev_roster),
            under_id(chosen_dev_gid.clone(), Some(set_dev2), Timestamp(u64::MAX)),
            None,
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

fn assert_non_admin_reinit_rejected(
    admin: &mut Engine<SqliteAccountStorage>,
    gid: &GroupId,
    storage: &SqliteAccountStorage,
    member: MemberId,
    proposal: ReInitProposal,
) {
    let mut group = load_mls_group(storage, gid);
    let signer = signer_for(storage, &group, DEFAULT_CIPHERSUITE);
    let crypto = new_crypto();
    let provider: EngineOpenMlsProvider<'_, SqliteAccountStorage> =
        EngineOpenMlsProvider::new(&crypto, storage.mls_storage());
    let commit = group
        .commit_builder()
        .consume_proposal_store(false)
        .force_self_update(false)
        .add_proposal(Proposal::re_init(proposal))
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&provider)
        .unwrap();
    let auth = authorize_staged_commit(
        &group,
        gid,
        Some(group.own_leaf_index()),
        Some(&member),
        group.pending_commit().unwrap(),
    );
    assert!(matches!(
        auth,
        Err(CommitAuthorityError::Proposal(
            ProposalRejectionCategory::AuthorizationFailed
        )) | Err(CommitAuthorityError::NotAdmin)
    ));
    let (commit_out, _, _) = commit.into_messages();
    group.clear_pending_commit(provider.storage()).unwrap();
    assert_commit_rejected_by_convergence(
        admin,
        gid,
        &group,
        commit_out.tls_serialize_detached().unwrap(),
    );
}

// Proposes ReInits to `PQ_SUITE`, which ranks as an upgrade only where this
// build operates it; the ordering itself is owned by `reinit.rs`'s unit tests.
#[test]
fn ciphersuite_upgrade_ordering_and_structural_reinit_commit_guards() {
    let now_secs = SystemWallClock.now().0;
    let (mut alice, alice_storage, mut bob, bob_storage, gid) =
        create_two_member_non_device_group(now_secs, FeatureRegistry::new());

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
    assert_non_admin_reinit_rejected(
        &mut alice,
        &gid,
        &bob_storage,
        bob.self_id(),
        valid_shaped_proposal.clone(),
    );

    let assert_alice_commit_rejected =
        |bob_eng: &mut Engine<SqliteAccountStorage>,
         reinit_prop: ReInitProposal,
         force_update: bool,
         expected: ProposalRejectionCategory| {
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
                matches!(auth, Err(CommitAuthorityError::Proposal(actual)) if actual == expected),
                "expected {expected:?}, got {auth:?}"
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
    assert_alice_commit_rejected(
        &mut bob,
        valid_shaped_proposal,
        true,
        ProposalRejectionCategory::AuthorizationFailed,
    );

    // 3b. Same-ciphersuite 0x0001 -> 0x0001 rejected.
    let same_suite = build_valid_reinit_proposal_for_group(
        &alice_mls,
        GroupId::new(vec![0x53; 16]),
        DEFAULT_CIPHERSUITE,
        [0x54; 32],
        vec!["wss://relay.one".to_owned()],
        alice.own_signature_key(),
    );
    assert_alice_commit_rejected(
        &mut bob,
        same_suite,
        false,
        ProposalRejectionCategory::AuthorizationFailed,
    );

    // 3c. ReInit with `new_group_id == old_group_id` rejected.
    let same_gid = build_valid_reinit_proposal_for_group(
        &alice_mls,
        gid.clone(),
        PQ_SUITE,
        [0x55; 32],
        vec!["wss://relay.one".to_owned()],
        vec![0x77; 1952],
    );
    assert_alice_commit_rejected(
        &mut bob,
        same_gid,
        false,
        ProposalRejectionCategory::AuthorizationFailed,
    );

    // 3d. ReInit that fails to rotate `nostr_group_id` (`[0x31; 32]`) rejected.
    let unrotated_route = build_valid_reinit_proposal_for_group(
        &alice_mls,
        GroupId::new(vec![0x56; 16]),
        PQ_SUITE,
        [0x31; 32],
        vec!["wss://relay.one".to_owned()],
        vec![0x77; 1952],
    );
    assert_alice_commit_rejected(
        &mut bob,
        unrotated_route,
        false,
        ProposalRejectionCategory::AuthorizationFailed,
    );

    // 3e. ReInit with invalid `0x8004` routing payload (empty relay list) rejected as invalid.
    let invalid_relays = {
        let mut dict = reinit_dictionary(&alice_mls, vec![0x77; 1952]);
        // Version 1, 32-byte rotated route, 0 relays — violates `decode_nostr_routing_v1`.
        let mut bad_routing = vec![1u8];
        bad_routing.extend_from_slice(&[0x58; 32]);
        bad_routing.push(0);
        dict.insert(NOSTR_ROUTING_COMPONENT_ID, bad_routing);
        reinit_with_dictionary(&alice_mls, GroupId::new(vec![0x57; 16]), PQ_SUITE, dict)
    };
    assert_alice_commit_rejected(
        &mut bob,
        invalid_relays,
        false,
        ProposalRejectionCategory::InvalidEncoding,
    );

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
    assert_alice_commit_rejected(
        &mut bob,
        missing_8010_req,
        false,
        ProposalRejectionCategory::AuthorizationFailed,
    );
}

#[test]
fn admin_reinit_allows_routing_relay_migration_while_rejecting_non_admin() {
    let now_secs = SystemWallClock.now().0;
    let build_pq_capable = |seed: &[u8]| {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let engine = reinit_client_builder(seed, &storage, FixedClock::at(now_secs))
            .supported_ciphersuites([DEFAULT_CIPHERSUITE, PQ_SUITE])
            .supported_app_components(reinit_components())
            .build()
            .unwrap();
        (engine, storage)
    };
    let (mut alice, alice_storage) = build_pq_capable(b"reinit-relay-alice");
    let (mut bob, bob_storage) = build_pq_capable(b"reinit-relay-bob");
    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, created) = alice
        .create_group_with_options(
            CreateGroupRequest {
                description: "Before relay migration".into(),
                ..routed_group(
                    "ReInit Relay Group",
                    vec![bob_kp],
                    [0x31; 32],
                    "wss://relay.one",
                )
            },
            in_suite(DEFAULT_CIPHERSUITE),
            None,
            None,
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
    assert_non_admin_reinit_rejected(
        &mut alice,
        &gid,
        &bob_storage,
        bob.self_id(),
        migrated_proposal.clone(),
    );

    // The same ReInit committed by reference is refused, even from its admin:
    // a ReInit must be inline.
    let mut alice_mut = load_mls_group(&alice_storage, &gid);
    alice_mut
        .propose_reinit(&alice_provider, migrated_proposal.clone(), &alice_signer)
        .unwrap();
    alice_mut
        .commit_builder()
        .force_self_update(false)
        .load_psks(alice_provider.storage())
        .unwrap()
        .build(alice_provider.crypto(), &alice_signer, |_| true)
        .unwrap()
        .stage_commit(&alice_provider)
        .unwrap();
    let by_reference = authorize_staged_commit(
        &alice_mut,
        &gid,
        Some(alice_mut.own_leaf_index()),
        Some(&alice.self_id()),
        alice_mut.pending_commit().unwrap(),
    );
    assert!(
        matches!(
            by_reference,
            Err(CommitAuthorityError::Proposal(
                ProposalRejectionCategory::AuthorizationFailed
            ))
        ),
        "{by_reference:?}"
    );
    alice_mut
        .clear_pending_commit(alice_provider.storage())
        .unwrap();
    alice_mut
        .clear_pending_proposals(alice_provider.storage())
        .unwrap();

    // Active admin Alice migrating relays on ReInit with a rotated nostr_group_id
    // is authorized and converges cleanly on Bob.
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
        create_two_member_non_device_group(now_secs, app_ephemeral_registry());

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
    assert_eq!(ReInitKeyPackageOfferV1::decode_base64(&b64).unwrap(), offer);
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
    assert!(
        matches!(cgka_engine::key_package_metadata(&kp_wire), Err(EngineError::Serialize(reason)) if reason == "ordinary KeyPackage cannot carry LeafNode 0x8010 reinit proof")
    );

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
    let readiness = alice.reinit_readiness(&gid, PQ_SUITE).unwrap();
    assert_eq!(readiness.total_leaves, 2);
    assert_eq!(readiness.offer_required_leaves, 1);
    assert_eq!(readiness.offer_ready_leaves, 0);
    assert!(!readiness.all_offers_ready);

    // 6. An Add carrying `0x8010`, in its KeyPackage or in its leaf, is invalid: only a
    //    `kind 463` offer may carry a leaf proof.
    let (mut carol, carol_storage) = build_client_with_registry(
        b"reinit-carol",
        reinit_components(),
        app_ephemeral_registry(),
        FixedClock::at(now_secs),
    );
    let carol_wire = carol.fresh_key_package().unwrap();
    let carol_kp = super::parse_mls_key_package(&carol_wire);
    let leaf_proof = encode_reinit_leaf_proof_v1(&ReInitLeafProofV1 {
        old_leaf_index: 1,
        predecessor_signature: vec![0xab; 64],
    })
    .unwrap();
    let clean_leaf = carol_kp.leaf_node().extensions().clone();
    let mut leaf_dict = clean_leaf
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .clone();
    leaf_dict.insert(GROUP_REINIT_COMPONENT_ID, leaf_proof.clone());
    let mut marked_leaf = clean_leaf.clone();
    marked_leaf
        .add_or_replace(Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(leaf_dict),
        ))
        .unwrap();
    let mut kp_dict = AppDataDictionary::new();
    kp_dict.insert(GROUP_REINIT_COMPONENT_ID, leaf_proof);
    let marked_kp = Extensions::from_vec(vec![Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(kp_dict),
    )])
    .unwrap();
    for (label, leaf_extensions, kp_extensions, valid) in [
        ("leaf", marked_leaf, None, false),
        ("KeyPackage", clean_leaf.clone(), Some(marked_kp), false),
        ("nothing", clean_leaf, None, true),
    ] {
        let kp = crate::account_identity_proof_v3::rebuild_kp_with_extensions(
            &carol_storage,
            &carol.self_id(),
            &carol_wire,
            leaf_extensions,
            kp_extensions,
        );
        let (add, _) = raw_alice
            .propose_add_member(
                &alice_provider,
                &alice_signer,
                &super::parse_mls_key_package(&kp),
            )
            .unwrap();
        raw_alice
            .clear_pending_proposals(alice_provider.storage())
            .unwrap();
        let outcome = bob
            .ingest(wrap_raw_mls(
                &raw_alice,
                add.tls_serialize_detached().unwrap(),
            ))
            .unwrap();
        let expected = if valid {
            matches!(outcome, IngestOutcome::Processed)
        } else {
            matches!(
                outcome,
                IngestOutcome::Rejected {
                    category: ProposalRejectionCategory::InvalidEncoding,
                    ..
                }
            )
        };
        assert!(expected, "0x8010 in {label}: {outcome:?}");
    }

    // 7. A Welcome whose GroupInfo carries `0x8010` is refused.
    for forbidden in [true, false] {
        let mut dictionary = AppDataDictionary::new();
        if forbidden {
            dictionary.insert(GROUP_REINIT_COMPONENT_ID, vec![1, 2, 3]);
        }
        let bundle = raw_alice
            .commit_builder()
            .consume_proposal_store(false)
            .propose_adds(std::iter::once(carol_kp.clone()))
            .load_psks(alice_provider.storage())
            .unwrap()
            .create_group_info_with_extensions(vec![Extension::AppDataDictionary(
                AppDataDictionaryExtension::new(dictionary),
            )])
            .unwrap()
            .build(alice_provider.crypto(), &alice_signer, |_| true)
            .unwrap()
            .stage_commit(&alice_provider)
            .unwrap();
        let bytes = bundle
            .into_welcome_msg()
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        raw_alice
            .clear_pending_commit(alice_provider.storage())
            .unwrap();
        let wire =
            support::raw_inbox::raw_welcome_message(sha256_id(&bytes), bytes, carol.self_id());
        let result = join_raw(&mut carol, wire);
        if forbidden {
            assert!(
                matches!(result, Err(EngineError::InvalidWelcome)),
                "{result:?}"
            );
        } else {
            assert_eq!(result.unwrap(), gid);
        }
    }
}

#[test]
fn leaf_incarnations_initialize_persist_across_update_and_clear_offers_on_removal_and_readd() {
    let now_secs = SystemWallClock.now().0;
    let (mut alice, alice_storage, mut bob, bob_storage, gid) =
        create_two_member_non_device_group(now_secs, FeatureRegistry::new());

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

    let msg = publish_self_update(&mut alice, &gid);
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
        stored_private_packages(&bob_storage).is_empty(),
        "self-eviction must erase local ReInitOffer PrivateKeyPackage records"
    );

    // Re-add Carol into the freed slot 1: `leaf_incarnations[&1]` becomes `resulting_epoch == 4`.
    let (mut carol, _carol_storage) = build_client(b"reinit-carol", FixedClock::at(now_secs));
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

/// One Commit can take a member's leave request and fill that member's slot
/// again. The slot then holds a new leaf, whose incarnation starts at that
/// Commit: peers that kept the old start would take the newcomer's key for a
/// change to the departed member's leaf.
#[test]
fn a_leaf_added_where_a_member_left_starts_its_own_incarnation() {
    let client = |seed: &[u8]| {
        build_client_with_registry(
            seed,
            reinit_components(),
            support::selfremove_registry(),
            FixedClock::at(SystemWallClock.now().0),
        )
    };
    let (mut alice, alice_storage) = client(b"reinit-alice");
    let (mut bob, bob_storage) = client(b"reinit-bob");
    let (mut carol, carol_storage) = client(b"reinit-carol");
    let (mut dave, _) = client(b"reinit-dave");
    let members = vec![
        bob.fresh_key_package().unwrap(),
        carol.fresh_key_package().unwrap(),
    ];
    let request = routed_group("Refilled slot", members, [0x32; 32], "wss://relay.one");
    let gid = found_and_join(&mut alice, request, [&mut bob, &mut carol]);
    let started_at = |storage: &SqliteAccountStorage| {
        let incarnations = storage.get_group(&gid).unwrap().leaf_incarnations;
        incarnations.into_values().collect::<Vec<_>>()
    };
    assert_eq!(started_at(&carol_storage), [EpochId(1); 3]);

    let crypto = new_crypto();
    let mut raw_bob = load_mls_group(&bob_storage, &gid);
    let bob_leaf = raw_bob.own_leaf_index();
    let leave = raw_bob
        .leave_group_via_self_remove(
            &EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, bob_storage.mls_storage()),
            &signer_for(&bob_storage, &raw_bob, DEFAULT_CIPHERSUITE),
        )
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let outcome = carol.ingest(wrap_raw_mls(&raw_bob, leave.clone())).unwrap();
    assert!(matches!(outcome, IngestOutcome::Processed), "{outcome:?}");

    // The engine commits a leave request alone, so another client's Commit
    // is built by hand.
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mut raw_alice = load_mls_group(&alice_storage, &gid);
    let signer = signer_for(&alice_storage, &raw_alice, DEFAULT_CIPHERSUITE);
    let leave = MlsMessageIn::tls_deserialize_exact(leave.as_slice())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let ProcessedMessageContent::ProposalMessage(leave) = raw_alice
        .process_message(&provider, leave)
        .unwrap()
        .into_content()
    else {
        panic!("expected a proposal");
    };
    raw_alice
        .store_pending_proposal(provider.storage(), *leave)
        .unwrap();
    let dave_kp = super::parse_mls_key_package(&dave.fresh_key_package().unwrap());
    let commit = raw_alice
        .commit_builder()
        .propose_adds([dave_kp])
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&provider)
        .unwrap()
        .into_commit()
        .tls_serialize_detached()
        .unwrap();
    deliver_and_settle_commit(&mut carol, &gid, wrap_raw_mls(&raw_alice, commit));

    let refilled = load_mls_group(&carol_storage, &gid);
    let newcomer = refilled.member_at(bob_leaf).expect("the slot is filled");
    assert_eq!(
        newcomer.credential.serialized_content(),
        dave.self_id().as_slice()
    );
    assert_eq!(
        started_at(&carol_storage),
        [EpochId(1), EpochId(2), EpochId(1)]
    );
}

fn settled_tombstone(
    new_group_id: GroupId,
    primary_creator: MemberId,
    primary_creator_signature_key: Vec<u8>,
    settled_at: u64,
    abandonment_deadline: u64,
) -> ReInitTombstone {
    ReInitTombstone {
        old_group_epoch: EpochId(2),
        old_ciphersuite: u16::from(DEFAULT_CIPHERSUITE),
        new_group_id,
        new_version: 1,
        new_ciphersuite: u16::from(PQ_SUITE),
        new_extensions_tls: Vec::new(),
        primary_creator,
        old_creator_leaf_index: 0,
        primary_creator_signature_key,
        local_was_committer_leaf: false,
        old_leaf_keys: Vec::new(),
        former_members: Vec::new(),
        origin_commit_id: None,
        commit_digest: [0u8; 32],
        openmls_reinit_info: Some(RedactedSecretBlob::new(vec![1, 2, 3])),
        resumption_psk_erased: false,
        staged_creator_offers: None,
        settled_at,
        abandonment_deadline,
        dismissed: false,
        announced: true,
        accepted_reinit_welcomes: Vec::new(),
    }
}

#[test]
fn abandonment_sweep_dismissal_and_welcome_route_separation() {
    let now_secs = SystemWallClock.now().0;
    let clock = FixedClock::at(now_secs);
    let (mut bob, bob_storage) = build_client(b"abandon-bob", clock.clone());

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
        reinitialized: Some(settled_tombstone(
            new_gid,
            bob.self_id(),
            vec![0x33; 32],
            now_secs,
            deadline,
        )),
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
    // Another device of this account committed the ReInit, so Phase 2 is its.
    assert!(matches!(
        bob.complete_reinit_phase2(&old_gid),
        Err(EngineError::ReInitAuthorizationFailed(
            "reinit_phase2_only_primary_creator"
        ))
    ));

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
    assert!(stored_private_packages(&bob_storage).is_empty());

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
    let (mut alice, _alice_storage) = build_client(b"route-alice", FixedClock::at(now_secs));
    let (mut charlie, charlie_storage) = build_client(b"route-charlie", FixedClock::at(now_secs));
    let charlie_kp = charlie.fresh_key_package().unwrap();
    let charlie_kp_ref = key_package_ref_of(&charlie_kp);
    let route_welcome = |welcome: &cgka_traits::OutboundWelcome,
                         recipient: MemberId,
                         sender: MemberId,
                         key_package_event_id: Option<MessageId>,
                         key_package_ref: Option<Vec<u8>>| {
        let msg = TransportMessage {
            id: sha256_id(&welcome.payload.ciphertext),
            payload: welcome.payload.ciphertext.clone(),
            timestamp: Timestamp(now_secs),
            causal_deps: Vec::new(),
            source: TransportSource("route-test".into()),
            envelope: TransportEnvelope::Welcome { recipient },
        };
        let peeled = PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: Some(sender),
            content: PeeledContent::Welcome {
                created_at: Some(msg.timestamp),
                bytes: msg.payload.clone(),
                key_package_event_id,
                key_package_ref,
                ratchet_tree_reference: None,
                pq_welcome: None,
            },
            origin: msg.clone(),
        };
        (msg, peeled)
    };

    let (_, created) = alice
        .create_group(group_request("Route Test", vec![charlie_kp]))
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("expected FoundingGroupCreated");
    };
    let (msg, peeled) = route_welcome(
        &welcomes[0],
        charlie.self_id(),
        alice.self_id(),
        None,
        Some(charlie_kp_ref.as_slice().to_vec()),
    );
    let err = charlie.join_welcome(msg, peeled).unwrap_err();
    assert!(matches!(err, EngineError::ReInitPredecessorMismatch));
    let kp_still_there: Option<openmls::prelude::KeyPackageBundle> =
        OpenMlsStorageProvider::key_package(charlie_storage.mls_storage(), &charlie_kp_ref)
            .unwrap();
    assert!(kp_still_there.is_some());

    // Conversely, marking a record as `PrivateKeyPackageKind::ReInitOffer` and trying to join via
    // `e`-tag (`key_package_event_id: Some`, `key_package_ref: None`) is also rejected!
    let kp2 = charlie.fresh_key_package().unwrap();
    let kp2_ref = key_package_ref_of(&kp2).as_slice().to_vec();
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
        .create_group(group_request("Route Test 2", vec![kp2]))
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes: w2 } = created2 else {
        panic!("expected FoundingGroupCreated");
    };
    let (msg, peeled) = route_welcome(
        &w2[0],
        charlie.self_id(),
        alice.self_id(),
        Some(MessageId::new(vec![0x12; 32])),
        None,
    );
    let err2 = charlie.join_welcome(msg, peeled).unwrap_err();
    assert!(matches!(err2, EngineError::ReInitPredecessorMismatch));
}

#[test]
fn reinit_deferred_cap_no_eviction_and_hydrate_abandonment_sweep() {
    use cgka_traits::storage::WelcomeStorage as _;
    use std::collections::HashSet;

    let now_secs = SystemWallClock.now().0;
    let clock = FixedClock::at(now_secs);
    let (mut alice, _alice_storage) = build_client(b"cap-alice", clock.clone());

    let dir = tempfile::tempdir().unwrap();
    let bob_db = dir.path().join("bob.sqlite");
    let db_key = storage_sqlite::SqlCipherKey::raw([0x42; 32]);
    let open_bob = |path: &std::path::Path, clk: FixedClock| {
        let storage = SqliteAccountStorage::open_encrypted(path, &db_key).unwrap();
        let engine = reinit_client_builder(b"cap-bob", &storage, clk)
            .supported_app_components(reinit_components())
            .build()
            .unwrap();
        (engine, storage)
    };
    let (mut bob, mut bob_storage) = open_bob(&bob_db, clock.clone());
    bob.hydrate_stable_groups_from_storage().unwrap();

    let bob_kp = bob.fresh_key_package().unwrap();
    let old_gid = found_and_join(
        &mut alice,
        routed_group("Cap Old", vec![bob_kp], [0x65; 32], "wss://relay.cap"),
        [&mut bob],
    );

    // Persist an unsettled `ReInitCandidate` targeting `new_gid` and re-hydrate `bob` so both
    // `reinit_guards` hydration recovery (`stored_group_ids`) and external Welcome deferral are
    // exercised across a restart.
    let new_gid = GroupId::new(vec![0x99; 16]);
    store_reinit_candidate(
        &bob_storage,
        &old_gid,
        new_gid.clone(),
        alice.self_id(),
        sha256_id(b"pending-reinit-candidate"),
    );
    drop(bob);
    drop(bob_storage);
    (bob, bob_storage) = open_bob(&bob_db, clock.clone());
    bob.hydrate_stable_groups_from_storage().unwrap();
    assert!(bob.reinitializing_in_progress(&old_gid).unwrap());

    // Deliver 10 distinct external non-`ReInit` Welcomes targeting `new_gid`: the first 8 defer
    // (`IngestOutcome::Buffered`), and the 9th/10th refuse at capacity with
    // `IngestOutcome::ResourceRefused { resource: TransportDeferredCapacity }` without writing
    // ingress dedup markers or evicting the original 8 entries.
    let mut first_eight_ids = HashSet::new();
    for i in 0u8..10u8 {
        let seed = format!("ext-sender-{i}");
        let (mut ext, _) = build_client(seed.as_bytes(), clock.clone());
        let kp = bob.fresh_key_package().unwrap();
        let msg = external_welcome(
            &mut ext,
            routed_group(
                format!("Ext {i}"),
                vec![kp],
                [0x80 + i; 32],
                "wss://relay.ext",
            ),
            &new_gid,
            now_secs,
        );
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
    settled_group.reinitialized = Some(settled_tombstone(
        new_gid.clone(),
        alice.self_id(),
        vec![0x77; 1952],
        now_secs,
        deadline,
    ));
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

/// Bob, a member of `new_gid`, with three invites into it waiting on the
/// unsettled ReInit of `old_gid` to it. Two of them carry the same Welcome.
struct WaitingInvites {
    bob: Engine<SqliteAccountStorage>,
    storage: SqliteAccountStorage,
    /// A second connection to the database of `storage`, which `_directory` holds.
    observer: rusqlite::Connection,
    _directory: tempfile::TempDir,
    clock: FixedClock,
    old_gid: GroupId,
    waiting_since: u64,
}

fn waiting_invites() -> WaitingInvites {
    let waiting_since = SystemWallClock.now().0;
    let clock = FixedClock::at(waiting_since);
    let (mut alice, _) = build_client(b"wait-alice", clock.clone());
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("bob.sqlite");
    let key = storage_sqlite::SqlCipherKey::raw([0x42; 32]);
    let storage = SqliteAccountStorage::open_encrypted(&database, &key).unwrap();
    let open_bob = || {
        reinit_client_builder(b"wait-bob", &storage, clock.clone())
            .supported_app_components(reinit_components())
            .build()
            .unwrap()
    };
    let mut bob = open_bob();
    let [old_gid, new_gid] = [("Old", 0x71), ("New", 0x72)].map(|(name, route)| {
        let key_package = bob.fresh_key_package().unwrap();
        found_and_join(
            &mut alice,
            routed_group(name, vec![key_package], [route; 32], "wss://relay.wait"),
            [&mut bob],
        )
    });
    store_reinit_candidate(
        &storage,
        &old_gid,
        new_gid.clone(),
        alice.self_id(),
        sha256_id(b"waiting-candidate"),
    );
    drop(bob);
    let mut bob = open_bob();
    bob.hydrate_all_stored_groups().unwrap();

    let [first, second] = [0x81, 0x82].map(|tag| {
        let (mut inviter, _) = build_client(&[tag], clock.clone());
        let key_package = bob.fresh_key_package().unwrap();
        external_welcome(
            &mut inviter,
            routed_group("Invite", vec![key_package], [tag; 32], "wss://relay.wait"),
            &new_gid,
            waiting_since,
        )
    });
    let redelivered = TransportMessage {
        id: sha256_id(b"redelivered"),
        ..first.clone()
    };
    for invite in [first, redelivered, second] {
        let outcome = support::raw_inbox::ingest_raw(&mut bob, invite).unwrap();
        assert!(
            matches!(outcome, IngestOutcome::Buffered { .. }),
            "{outcome:?}"
        );
    }
    WaitingInvites {
        bob,
        storage,
        observer: open_observer(&database, &key),
        _directory: directory,
        clock,
        old_gid,
        waiting_since,
    }
}

#[test]
fn an_invite_waiting_on_a_reinit_is_kept_until_its_offer_lifetime_ends() {
    use cgka_traits::storage::WelcomeStorage as _;

    let WaitingInvites {
        mut bob,
        storage,
        clock,
        waiting_since,
        _directory,
        ..
    } = waiting_invites();
    for (past_lifetime, still_waiting) in [(0, 3), (1, 0)] {
        clock.set(waiting_since + REINIT_MAX_OFFER_LIFETIME_SECS + past_lifetime);
        assert_eq!(bob.reevaluate_pending_reinit_welcomes().unwrap(), 0);
        assert_eq!(storage.list_welcomes().unwrap().len(), still_waiting);
    }
}

/// Once nothing blocks them, invites into a group this device is already in
/// ask the user to rejoin: once per Welcome, however often it was delivered.
#[test]
fn invites_waiting_on_a_reinit_become_one_rejoin_offer_each() {
    use cgka_traits::storage::WelcomeStorage as _;

    let WaitingInvites {
        mut bob,
        storage,
        old_gid,
        _directory,
        ..
    } = waiting_invites();
    let maintenance = storage.maintenance_storage().unwrap();
    let mut state = maintenance.group_maintenance(&old_gid).unwrap().unwrap();
    state.reinit_candidates.clear();
    maintenance.put_group_maintenance(&state).unwrap();

    assert_eq!(bob.reevaluate_pending_reinit_welcomes().unwrap(), 0);
    let offers = storage.list_welcomes().unwrap();
    assert_eq!(offers.len(), 2);
    assert!(offers.iter().all(|offer| offer.rejoin.is_some()));
}

/// A dismissed ReInit is durable before the invites that waited on it are tried
/// again. Invites that cannot be read then are no failure of the dismissal.
#[test]
fn a_reinit_is_dismissed_although_its_waiting_invites_cannot_be_read() {
    use cgka_traits::storage::WelcomeStorage as _;

    let WaitingInvites {
        mut bob,
        storage,
        observer,
        old_gid,
        waiting_since,
        _directory,
        ..
    } = waiting_invites();
    let mut group = storage.get_group(&old_gid).unwrap();
    group.reinitialized = Some(settled_tombstone(
        GroupId::new(vec![0x72; 16]),
        bob.self_id(),
        vec![0x77; 32],
        waiting_since,
        waiting_since + 1_000,
    ));
    storage.put_group_keeping_roster(&group).unwrap();

    // A record is a BLOB. Text in its place makes every read of the list fail.
    observer
        .execute_batch("UPDATE cgka_welcomes SET record = CAST(record AS TEXT)")
        .unwrap();
    assert!(storage.list_welcomes().is_err());
    bob.dismiss_reinit_predecessor(&old_gid)
        .expect("the dismissal itself is done");
    assert!(bob.reinit_tombstone(&old_gid).unwrap().unwrap().dismissed);

    observer
        .execute_batch("UPDATE cgka_welcomes SET record = CAST(record AS BLOB)")
        .unwrap();
    assert_eq!(storage.list_welcomes().unwrap().len(), 3);
}

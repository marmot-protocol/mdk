//! Capability negotiation, cache population, and upgrade discovery.

#![expect(
    clippy::disallowed_methods,
    reason = "tests read stored records and OpenMLS state directly to assert what the engine persisted"
)]

use cgka_engine::Engine;
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_traits::EngineError;
use cgka_traits::app_components::{
    AppComponentData, GROUP_ADMIN_POLICY_COMPONENT_ID, GROUP_PROFILE_COMPONENT_ID,
    default_group_components,
};
use cgka_traits::capabilities::{
    Capability, CapabilityRequirement, Feature, FeatureStatus, RequirementLevel,
};
use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, KeyPackage, SendIntent, SendResult};
use cgka_traits::storage::GroupStorage;
use cgka_traits::transport::TransportMessage;
use cgka_traits::types::{GroupId, MemberId};
use storage_sqlite::SqliteAccountStorage;

#[path = "capabilities/leaf_advertisement.rs"]
mod leaf_advertisement;

use crate::support::raw_inbox::join_raw;
use fixtures::{
    apply, builder, confirm_legacy_group, create_legacy_group, group_request, memory, mock_peeler,
    publish, publish_invite, routed, self_remove_registry,
};

pub(super) mod fixtures {
    use crate::support::{proof_signer, raw_inbox::seal_and_bind};
    use cgka_engine::canonicalization::ConvergenceStatus;
    use cgka_engine::feature_registry::FeatureRegistry;
    use cgka_engine::{DEFAULT_CIPHERSUITE, Engine, EngineBuilder};
    use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
    use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, KeyPackage, SendIntent, SendResult};
    use cgka_traits::engine_state::PendingStateRef;
    use cgka_traits::error::PeelerError;
    use cgka_traits::group::ProtocolProfile;
    use cgka_traits::group_context::GroupContextSnapshot;
    use cgka_traits::ingest::{PeeledContent, PeeledMessage};
    use cgka_traits::peeler::{PreparedGroupMessage, TransportPeeler};
    use cgka_traits::storage::{AccountDeviceSignerStorage, StorageProvider};
    use cgka_traits::transport::{
        EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
    };
    use cgka_traits::types::{GroupId, MemberId, MessageId};
    use openmls::group::MlsGroup;
    use openmls_basic_credential::SignatureKeyPair;
    use storage_sqlite::SqliteAccountStorage;

    pub fn pad32(name: &[u8]) -> Vec<u8> {
        // Marmot credential identities MUST be a valid 32-byte x-only secp256k1
        // public key (spec/foundation/identity.md). Derive one deterministically
        // from the ergonomic label so admin/member tracking stays stable across a
        // run while the engine accepts the identity.
        use k256::schnorr::SigningKey;
        use sha2::{Digest, Sha256};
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

    pub fn hash_id(bytes: &[u8]) -> MessageId {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        bytes.hash(&mut h);
        MessageId::new(h.finish().to_be_bytes().to_vec())
    }

    pub fn peel(msg: &TransportMessage) -> PeeledMessage {
        PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::MlsMessage {
                bytes: msg.payload.clone(),
            },
            origin: msg.clone(),
        }
    }

    pub struct MockPeeler<F>(pub F);

    impl<F: Fn(&[u8]) -> MessageId + Send + Sync> TransportPeeler for MockPeeler<F> {
        fn peel_group_message(
            &self,
            prepared: &PreparedGroupMessage<'_>,
            _ctx: &GroupContextSnapshot,
        ) -> Result<PeeledMessage, PeelerError> {
            Ok(peel(prepared.message))
        }

        fn wrap_group_message(
            &self,
            payload: &EncryptedPayload,
            _ctx: &GroupContextSnapshot,
        ) -> Result<TransportMessage, PeelerError> {
            Ok(TransportMessage {
                id: (self.0)(&payload.ciphertext),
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

    pub fn mock_peeler() -> Box<dyn TransportPeeler> {
        Box::new(MockPeeler(hash_id))
    }

    pub fn raw_message(payload: Vec<u8>, group_id: &GroupId, source: &str) -> TransportMessage {
        TransportMessage {
            id: hash_id(&payload),
            payload,
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource(source.into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
        }
    }

    pub fn routed(msg: TransportMessage, group_id: &GroupId) -> TransportMessage {
        TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        }
    }

    pub fn self_remove_registry() -> FeatureRegistry {
        let mut r = FeatureRegistry::new();
        r.register(
            Feature("self-remove"),
            CapabilityRequirement {
                requires: Capability::Proposal(10),
                level: RequirementLevel::Required,
                description: "MIP-03",
            },
        );
        r
    }

    pub fn memory() -> SqliteAccountStorage {
        SqliteAccountStorage::in_memory_for_test().unwrap()
    }

    pub fn builder(
        id: &[u8],
        storage: SqliteAccountStorage,
        registry: FeatureRegistry,
        peeler: Box<dyn TransportPeeler>,
    ) -> EngineBuilder<SqliteAccountStorage> {
        EngineBuilder::new(storage)
            .identity(pad32(id))
            .account_identity_proof_signer(proof_signer(id))
            .feature_registry(registry)
            .peeler(peeler)
    }

    pub fn legacy_builder(
        id: &[u8],
        storage: SqliteAccountStorage,
    ) -> EngineBuilder<SqliteAccountStorage> {
        builder(id, storage, self_remove_registry(), mock_peeler()).legacy_compatibility_profile()
    }

    pub fn current_builder(
        id: &[u8],
        storage: SqliteAccountStorage,
    ) -> EngineBuilder<SqliteAccountStorage> {
        builder(id, storage, self_remove_registry(), mock_peeler())
            .protocol_profile(ProtocolProfile::Current)
    }

    pub fn legacy(id: &[u8]) -> Engine<SqliteAccountStorage> {
        legacy_builder(id, memory()).build().unwrap()
    }

    pub fn current(id: &[u8]) -> Engine<SqliteAccountStorage> {
        current_builder(id, memory()).build().unwrap()
    }

    pub fn legacy_with_storage(id: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
        let storage = memory();
        (
            legacy_builder(id, storage.clone()).build().unwrap(),
            storage,
        )
    }

    pub fn current_with_storage(id: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
        let storage = memory();
        (
            current_builder(id, storage.clone()).build().unwrap(),
            storage,
        )
    }

    pub fn group_request(name: &str, members: Vec<KeyPackage>) -> CreateGroupRequest {
        CreateGroupRequest {
            name: name.into(),
            description: String::new(),
            members,
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        }
    }

    pub fn create_legacy_group(
        creator: &mut Engine<SqliteAccountStorage>,
        request: CreateGroupRequest,
    ) -> (GroupId, Vec<TransportMessage>) {
        let (gid, created) = creator.create_group(request).unwrap();
        let SendResult::GroupCreated { pending, welcomes } = created else {
            panic!("expected GroupCreated, got {created:?}");
        };
        let welcomes = seal_and_bind(creator, &welcomes);
        creator.confirm_published(pending).unwrap();
        (gid, welcomes)
    }

    pub fn confirm_legacy_group(
        creator: &mut Engine<SqliteAccountStorage>,
        request: CreateGroupRequest,
    ) -> GroupId {
        let (gid, created) = creator.create_group(request).unwrap();
        let SendResult::GroupCreated { pending, .. } = created else {
            panic!("expected GroupCreated, got {created:?}");
        };
        creator.confirm_published(pending).unwrap();
        gid
    }

    pub fn found_group(
        creator: &mut Engine<SqliteAccountStorage>,
        request: CreateGroupRequest,
    ) -> (GroupId, Vec<TransportMessage>) {
        let (gid, created) = creator.create_group(request).unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("expected FoundingGroupCreated, got {created:?}");
        };
        (gid, seal_and_bind(creator, &welcomes))
    }

    pub fn stage(
        sender: &mut Engine<SqliteAccountStorage>,
        intent: SendIntent,
    ) -> (TransportMessage, PendingStateRef) {
        match sender.send(intent).unwrap() {
            SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
            other => panic!("expected GroupEvolution, got {other:?}"),
        }
    }

    pub fn publish(
        sender: &mut Engine<SqliteAccountStorage>,
        intent: SendIntent,
    ) -> TransportMessage {
        let (msg, pending) = stage(sender, intent);
        sender.confirm_published(pending).unwrap();
        msg
    }

    pub fn publish_invite(
        sender: &mut Engine<SqliteAccountStorage>,
        gid: &GroupId,
        kp: KeyPackage,
    ) -> (TransportMessage, Vec<TransportMessage>) {
        let invite = sender
            .send(SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: vec![kp],
                initial_admins: vec![],
            })
            .unwrap();
        let SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } = invite
        else {
            panic!("expected GroupEvolution, got {invite:?}");
        };
        let welcomes = seal_and_bind(sender, &welcomes);
        sender.confirm_published(pending).unwrap();
        (msg, welcomes)
    }

    pub fn apply(engine: &mut Engine<SqliteAccountStorage>, group_id: &GroupId) {
        let result = engine
            .converge_stored_openmls_messages_at(group_id, 1_000_000)
            .expect("buffered commit converges");
        assert_eq!(result.convergence_status, ConvergenceStatus::Settled);
    }

    pub fn read_signer(storage: &SqliteAccountStorage, key: &[u8]) -> SignatureKeyPair {
        SignatureKeyPair::read(
            storage.mls_storage(),
            key,
            DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .expect("signer present")
    }

    pub fn account_signer(storage: &SqliteAccountStorage, member: &MemberId) -> SignatureKeyPair {
        let binding = storage
            .account_device_signer(member)
            .expect("signer binding")
            .expect("signer binding present");
        read_signer(storage, &binding.mls_signature_public_key)
    }

    pub fn load_group_and_signer(
        storage: &SqliteAccountStorage,
        member: &MemberId,
        group_id: &GroupId,
    ) -> (MlsGroup, SignatureKeyPair) {
        let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
        let group = MlsGroup::load(storage.mls_storage(), &mls_gid)
            .expect("load group")
            .expect("group present");
        (group, account_signer(storage, member))
    }
}

const REACTIONS_PROPOSAL: u16 = 0xFF01;
const TEST_APP_COMPONENT: u16 = 0x8101;

fn reactions_registry() -> FeatureRegistry {
    let mut r = self_remove_registry();
    r.register(
        Feature("reactions"),
        CapabilityRequirement {
            requires: Capability::Proposal(REACTIONS_PROPOSAL),
            level: RequirementLevel::Optional,
            description: "emoji reactions",
        },
    );
    r
}

fn component_registry() -> FeatureRegistry {
    let mut r = self_remove_registry();
    r.register(
        Feature("test-app-component"),
        CapabilityRequirement {
            requires: Capability::AppComponent(TEST_APP_COMPONENT),
            level: RequirementLevel::Optional,
            description: "test app component",
        },
    );
    r
}

fn build_client(id: &[u8], registry: FeatureRegistry) -> Engine<SqliteAccountStorage> {
    builder(id, memory(), registry, mock_peeler())
        .legacy_compatibility_profile()
        .build()
        .unwrap()
}

fn legacy_with_components(
    id: &[u8],
    registry: FeatureRegistry,
    components: impl IntoIterator<Item = u16>,
) -> Engine<SqliteAccountStorage> {
    legacy_on(id, memory(), registry, components)
}

fn legacy_on(
    id: &[u8],
    storage: SqliteAccountStorage,
    registry: FeatureRegistry,
    components: impl IntoIterator<Item = u16>,
) -> Engine<SqliteAccountStorage> {
    builder(id, storage, registry, mock_peeler())
        .legacy_compatibility_profile()
        .supported_app_components(components)
        .build()
        .unwrap()
}

#[test]
fn group_creation_retains_non_negotiable_mandatory_components() {
    // Engine-owned components (profile + admin policy) are non-negotiable at
    // creation (mdk#746). Even when an invitee advertises exactly the mandatory
    // set — a subset of the creator's broader support — the created group still
    // requires both; they can no longer be intersected out (which would leave an
    // empty admin set and frozen membership). A NON-mandatory component the
    // creator merely supports but does not require is not forced in.
    let mut alice_supported = default_group_components();
    alice_supported.insert(TEST_APP_COMPONENT);
    let mut alice = legacy_with_components(b"alice", FeatureRegistry::new(), alice_supported);
    let mut bob =
        legacy_with_components(b"bob", FeatureRegistry::new(), default_group_components());
    let bob_kp = bob.fresh_key_package().unwrap();

    let constructable = alice
        .constructable_capabilities(std::slice::from_ref(&bob_kp))
        .unwrap();
    assert!(
        constructable
            .app_components
            .contains(GROUP_PROFILE_COMPONENT_ID)
    );
    assert!(
        constructable
            .app_components
            .contains(GROUP_ADMIN_POLICY_COMPONENT_ID)
    );

    let (group_id, _result) = alice
        .create_group(CreateGroupRequest {
            description: "intersection".into(),
            ..group_request("components", vec![bob_kp])
        })
        .unwrap();

    let group = alice.group_record(&group_id).unwrap();
    assert!(
        group
            .required_capabilities
            .app_components
            .contains(GROUP_PROFILE_COMPONENT_ID)
    );
    assert!(
        group
            .required_capabilities
            .app_components
            .contains(GROUP_ADMIN_POLICY_COMPONENT_ID)
    );
    assert!(
        !group
            .required_capabilities
            .app_components
            .contains(TEST_APP_COMPONENT)
    );
}

#[test]
fn constructable_capabilities_include_creator_support() {
    let alice =
        legacy_with_components(b"alice", FeatureRegistry::new(), default_group_components());
    let mut bob_supported = default_group_components();
    bob_supported.insert(TEST_APP_COMPONENT);
    let mut bob = legacy_with_components(b"bob", FeatureRegistry::new(), bob_supported);
    let bob_kp = bob.fresh_key_package().unwrap();

    let constructable = alice
        .constructable_capabilities(std::slice::from_ref(&bob_kp))
        .unwrap();

    assert!(
        !constructable.app_components.contains(TEST_APP_COMPONENT),
        "an invitee cannot make a component constructable when the creator lacks support"
    );
}

#[test]
fn optional_initial_component_state_is_not_a_membership_requirement() {
    let mut alice_supported = default_group_components();
    alice_supported.insert(TEST_APP_COMPONENT);
    let mut alice = legacy_with_components(b"alice", FeatureRegistry::new(), alice_supported);
    let mut bob =
        legacy_with_components(b"bob", FeatureRegistry::new(), default_group_components());
    let bob_kp = bob.fresh_key_package().unwrap();
    let state = vec![0x01, 0x02, 0x03];

    let (group_id, _) = alice
        .create_group_with_optional_app_components(
            group_request("optional-state", vec![bob_kp]),
            vec![AppComponentData {
                component_id: TEST_APP_COMPONENT,
                data: state.clone(),
            }],
        )
        .expect("an invitee need not support optional initial state");

    let group = alice.group_record(&group_id).unwrap();
    assert!(
        !group
            .required_capabilities
            .app_components
            .contains(TEST_APP_COMPONENT)
    );
    assert_eq!(
        alice.app_component(&group_id, TEST_APP_COMPONENT).unwrap(),
        Some(state)
    );
}

#[test]
fn batched_app_components_match_per_id_reads() {
    const ABSENT_COMPONENT: u16 = 0x8102;
    let mut supported = default_group_components();
    supported.insert(TEST_APP_COMPONENT);
    let mut alice = legacy_with_components(b"alice", FeatureRegistry::new(), supported);
    let state = vec![0x01, 0x02, 0x03];

    let (group_id, _) = alice
        .create_group_with_optional_app_components(
            group_request("batched-reads", vec![]),
            vec![AppComponentData {
                component_id: TEST_APP_COMPONENT,
                data: state.clone(),
            }],
        )
        .unwrap();

    let ids = [
        TEST_APP_COMPONENT,
        ABSENT_COMPONENT,
        GROUP_PROFILE_COMPONENT_ID,
    ];
    let batched = alice.app_components(&group_id, &ids).unwrap();
    let individual: Vec<_> = ids
        .iter()
        .map(|id| alice.app_component(&group_id, *id).unwrap())
        .collect();
    assert_eq!(batched, individual);
    assert!(batched[0].is_some());
    assert!(batched[1].is_none());
    assert_eq!(batched[0], Some(state));
    let mut profile = vec![13];
    profile.extend_from_slice(b"batched-reads");
    profile.push(0);
    assert_eq!(batched[2], Some(profile));

    let unknown = cgka_traits::GroupId::new(vec![0xAB; 16]);
    assert!(matches!(
        alice.app_components(&unknown, &ids),
        Err(EngineError::UnknownGroup(_))
    ));
}

#[test]
fn group_creation_rejects_component_duplicated_across_required_and_optional_state() {
    let mut supported = default_group_components();
    supported.insert(TEST_APP_COMPONENT);
    let storage = memory();
    let mut alice = legacy_on(b"alice", storage.clone(), FeatureRegistry::new(), supported);

    let error = alice
        .create_group_with_optional_app_components(
            CreateGroupRequest {
                app_components: vec![AppComponentData {
                    component_id: TEST_APP_COMPONENT,
                    data: vec![0x01],
                }],
                ..group_request("duplicate-component-state", vec![])
            },
            vec![AppComponentData {
                component_id: TEST_APP_COMPONENT,
                data: vec![0x02],
            }],
        )
        .expect_err("a component cannot appear in both initial-state lists");

    assert!(
        matches!(error, EngineError::Other(ref message) if message == "group creation request contains duplicate app components"),
        "expected duplicate-component rejection, got {error:?}"
    );
    let error = alice
        .create_group(CreateGroupRequest {
            app_components: vec![
                AppComponentData {
                    component_id: TEST_APP_COMPONENT,
                    data: vec![1],
                },
                AppComponentData {
                    component_id: TEST_APP_COMPONENT,
                    data: vec![2],
                },
            ],
            ..group_request("duplicate-required-state", vec![])
        })
        .unwrap_err();
    assert!(
        matches!(error, EngineError::Other(reason) if reason == "group creation request contains duplicate app components")
    );
    assert!(storage.list_groups().unwrap().is_empty());
}

#[test]
fn upgrade_group_capabilities_rejects_app_component_without_group_state() {
    let mut supported = default_group_components();
    supported.insert(TEST_APP_COMPONENT);
    let storage = memory();
    let mut alice = legacy_on(
        b"alice",
        storage.clone(),
        component_registry(),
        supported.clone(),
    );
    let mut bob = legacy_with_components(b"bob", component_registry(), supported);
    let bob_kp = bob.fresh_key_package().unwrap();
    let group_id =
        confirm_legacy_group(&mut alice, group_request("component-upgrade", vec![bob_kp]));

    assert!(matches!(
        alice
            .feature_status(&group_id, &Feature("test-app-component"))
            .unwrap(),
        FeatureStatus::Upgradeable
    ));
    assert!(
        !alice
            .group_record(&group_id)
            .unwrap()
            .required_capabilities
            .app_components
            .contains(TEST_APP_COMPONENT)
    );

    let error = alice
        .upgrade_group_capabilities(&group_id)
        .expect_err("a required GroupContext component must have resulting state");
    assert!(
        error
            .to_string()
            .contains("drops required app component 0x8101")
    );

    // Inspect persisted MLS state before any public read or send can repair
    // an orphan pending commit. A later successful send alone can mask it.
    {
        use cgka_traits::storage::StorageProvider as _;
        use openmls_traits::OpenMlsProvider as _;
        let crypto = cgka_engine::provider::new_crypto();
        let provider = cgka_engine::provider::EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            storage.mls_storage(),
        );
        let group = openmls::group::MlsGroup::load(
            provider.storage(),
            &openmls::group::GroupId::from_slice(group_id.as_slice()),
        )
        .unwrap()
        .unwrap();
        assert!(
            group.pending_commit().is_none(),
            "a refused upgrade must leave no staged MLS commit before recovery"
        );
    }

    assert!(matches!(
        alice
            .feature_status(&group_id, &Feature("test-app-component"))
            .unwrap(),
        FeatureStatus::Upgradeable
    ));
    assert!(
        !alice
            .group_record(&group_id)
            .unwrap()
            .required_capabilities
            .app_components
            .contains(TEST_APP_COMPONENT)
    );
    let epoch = alice.epoch(&group_id).unwrap();
    publish(
        &mut alice,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    );
    assert_eq!(alice.epoch(&group_id).unwrap().0, epoch.0 + 1);
}

#[test]
fn create_group_requested_optional_feature_becomes_required() {
    let mut alice = build_client(b"alice", reactions_registry());
    let mut bob = build_client(b"bob", reactions_registry());
    let bob_kp = bob.fresh_key_package().unwrap();

    let (group_id, _result) = alice
        .create_group(CreateGroupRequest {
            required_features: vec![Feature("reactions")],
            ..group_request("x", vec![bob_kp])
        })
        .unwrap();

    let status = alice
        .feature_status(&group_id, &Feature("reactions"))
        .unwrap();
    assert!(matches!(status, FeatureStatus::Available));
}

#[test]
fn create_group_rejects_invitee_missing_requested_optional_feature() {
    let mut alice = build_client(b"alice", reactions_registry());
    let mut bob = build_client(b"bob", self_remove_registry());
    let bob_kp = bob.fresh_key_package().unwrap();

    let err = alice
        .create_group(CreateGroupRequest {
            required_features: vec![Feature("reactions")],
            ..group_request("x", vec![bob_kp])
        })
        .expect_err("bob lacks reactions");

    assert!(matches!(
        err,
        cgka_traits::EngineError::MissingRequiredCapabilities { .. }
    ));
}

#[test]
fn upgradeable_capabilities_lists_universally_supported() {
    let mut alice = build_client(b"alice", reactions_registry());
    let mut bob = build_client(b"bob", reactions_registry());
    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, _) = alice.create_group(group_request("", vec![bob_kp])).unwrap();
    let up = alice.upgradeable_capabilities(&group_id).unwrap();
    assert!(up.proposals.contains(&REACTIONS_PROPOSAL));
    // self-remove is `Required` level in the registry, so
    // `required_capabilities_extension_for_features` added it to the group's
    // RequiredCapabilities at creation. Already-required caps are excluded
    // from upgradeable (they're already Available).
    assert!(
        !up.proposals.contains(&10),
        "self-remove is already Required → should not be in upgradeable"
    );
    // Confirm the flip side.
    let status = alice
        .feature_status(&group_id, &Feature("self-remove"))
        .unwrap();
    assert!(matches!(status, FeatureStatus::Available));
}

// Capability matrix coverage.

#[test]
fn transport_required_when_transport_inactive_behaves_like_optional() {
    // The engine layer passes `active_transports: []` to
    // `required_capabilities_extension_for_features`, so TransportRequired features are
    // NOT auto-promoted to RequiredCapabilities at engine layer (they're
    // promoted by transport adapters via `group_extension`). Verify the
    // engine reports them as Upgradeable (universal support) rather than
    // Available.
    let mut r = FeatureRegistry::new();
    r.register(
        Feature("nostr-transport"),
        CapabilityRequirement {
            requires: Capability::Extension(0xF2EB),
            level: RequirementLevel::TransportRequired {
                transport: cgka_traits::capabilities::TransportKind::Nostr,
            },
            description: "nostr metadata",
        },
    );
    let mut alice = build_client(b"a", r.clone());
    let mut bob = build_client(b"b", r);
    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, _) = alice.create_group(group_request("", vec![bob_kp])).unwrap();
    // Both members advertise the extension; transport not active → not
    // Required. So feature_status is Upgradeable.
    let st = alice
        .feature_status(&group_id, &Feature("nostr-transport"))
        .unwrap();
    assert!(matches!(st, FeatureStatus::Upgradeable), "got: {st:?}");
    assert!(
        !alice
            .upgradeable_capabilities(&group_id)
            .unwrap()
            .extensions
            .contains(&0xF2EB)
    );
}

// Exhaustive capability matrix.
//
// Cover a 3 x 3 x 4 matrix:
//   `RequirementLevel` ∈ {Required, Optional, TransportRequired}
//   × coverage          ∈ {Universal, Partial, None}
//   × member count      ∈ {1, 2, 3, 4}
//
// Many cells are degenerate by construction:
//   - `Required + Partial/None`: invite is rejected at the engine boundary
//     with `MissingRequiredCapabilities`, so `feature_status` is never
//     queried. We assert the rejection itself in those cells.
//   - `Required + member_count=1`: solo creator advertises everything;
//     `Universal` is the only meaningful coverage. The reject cells are
//     skipped (no invitee to reject).
//   - `TransportRequired + *`: the engine layer always passes
//     `active_transports: []`, so TransportRequired behaves like Optional.
//     Coverage cells map identically: Universal → Upgradeable, Partial /
//     None → Unavailable.
//
// All 36 nominal cells are walked below; degenerate ones get the
// appropriate assertion (rejection vs. status check) without exiting the
// loop, so a single test failure pinpoints the exact cell that diverged.

#[derive(Clone, Copy, Debug)]
enum Coverage {
    Universal,
    Partial,
    None,
}

#[derive(Clone, Copy, Debug)]
enum Level {
    Required,
    Optional,
    TransportRequired,
}

const FEATURE_UNDER_TEST: Feature = Feature("matrix-feat");
const FEATURE_CAP_PROPOSAL: u16 = 0xF301;

fn registry_for(level: Level, supports_feat: bool) -> FeatureRegistry {
    let mut r = self_remove_registry();
    if supports_feat {
        r.register(
            FEATURE_UNDER_TEST,
            CapabilityRequirement {
                requires: Capability::Proposal(FEATURE_CAP_PROPOSAL),
                level: match level {
                    Level::Required => RequirementLevel::Required,
                    Level::Optional => RequirementLevel::Optional,
                    Level::TransportRequired => RequirementLevel::TransportRequired {
                        transport: cgka_traits::capabilities::TransportKind::Nostr,
                    },
                },
                description: "matrix",
            },
        );
    }
    r
}

/// Build N invitee KeyPackages. `coverage` controls how many of them
/// advertise the feature under test.
fn invitee_kps(n_invitees: usize, feature_level: Level, coverage: Coverage) -> Vec<KeyPackage> {
    let mut out = Vec::with_capacity(n_invitees);
    for i in 0..n_invitees {
        let supports = match coverage {
            Coverage::Universal => true,
            Coverage::Partial => i != 0,
            Coverage::None => false,
        };
        let id = format!("invitee-{i}");
        let mut client = build_client(id.as_bytes(), registry_for(feature_level, supports));
        out.push(client.fresh_key_package().unwrap());
    }
    out
}

#[test]
fn capability_matrix_36_cells() {
    use Coverage::*;
    use Level::*;

    let levels = [Required, Optional, TransportRequired];
    let coverages = [Universal, Partial, None];
    let member_counts = [1usize, 2, 3, 4];

    for level in &levels {
        for coverage in &coverages {
            for &n in &member_counts {
                let n_invitees = n - 1;

                // Creator always advertises the feature regardless of
                // coverage (so creator can be Required-eligible).
                let mut alice = build_client(b"alice", registry_for(*level, true));
                let kps = invitee_kps(n_invitees, *level, *coverage);

                let create_res = alice.create_group(group_request("matrix", kps));

                let cell = format!("level={level:?} coverage={coverage:?} n={n}");

                match (level, coverage, n) {
                    // Required + missing coverage on at least one invitee →
                    // creation must fail with MissingRequiredCapabilities.
                    (Required, Partial, n) | (Required, None, n) if n > 1 => {
                        let err = match create_res {
                            Err(e) => e,
                            Ok(_) => panic!("{cell}: should reject at create_group"),
                        };
                        assert!(
                            matches!(
                                err,
                                cgka_traits::EngineError::MissingRequiredCapabilities { .. }
                            ),
                            "{cell}: expected MissingRequiredCapabilities, got {err:?}"
                        );
                        continue;
                    }
                    // Required at solo OR Universal coverage → group lands.
                    // Optional / TransportRequired → group always lands
                    // regardless of coverage.
                    _ => {
                        let (group_id, _send_result) = match create_res {
                            Ok(t) => t,
                            Err(e) => panic!("{cell}: should create, got {e:?}"),
                        };

                        let st = match alice.feature_status(&group_id, &FEATURE_UNDER_TEST) {
                            Ok(s) => s,
                            Err(e) => panic!("{cell}: feature_status failed: {e:?}"),
                        };

                        let expected: &str = match (level, coverage, n) {
                            // Required, n=1 (solo): always lands; creator
                            // supports the feature.
                            (Required, _, 1) => "Available",
                            // Required, Universal coverage: lands at Available.
                            (Required, Universal, _) => "Available",
                            // Required + Partial/None at n>1 was filtered
                            // by the outer `continue`; not reachable here.
                            (Required, Partial, _) | (Required, None, _) => unreachable!(
                                "Required+Partial/None at n>1 should have rejected at create"
                            ),
                            // Optional: Universal or solo → Upgradeable;
                            // anything else → Unavailable.
                            (Optional, Universal, _) | (Optional, _, 1) => "Upgradeable",
                            (Optional, _, _) => "Unavailable",
                            // TransportRequired (transport inactive at
                            // engine layer) behaves like Optional.
                            (TransportRequired, Universal, _) | (TransportRequired, _, 1) => {
                                "Upgradeable"
                            }
                            (TransportRequired, _, _) => "Unavailable",
                        };

                        let actual = match &st {
                            FeatureStatus::Available => "Available",
                            FeatureStatus::Upgradeable => "Upgradeable",
                            FeatureStatus::Unavailable { missing } => {
                                assert!(
                                    missing.proposals.contains(&FEATURE_CAP_PROPOSAL),
                                    "{cell}: Unavailable missing set should name the cap"
                                );
                                "Unavailable"
                            }
                        };
                        assert_eq!(
                            actual, expected,
                            "{cell}: feature_status mismatch (got {st:?})"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn upgrade_group_capabilities_promotes_optional_to_required() {
    // Both alice and bob support reactions; the feature is Optional.
    // After upgrade, reactions becomes part of the group's RequiredCaps,
    // so feature_status returns Available instead of Upgradeable.
    let mut registry = reactions_registry();
    registry.register(
        Feature("optional-extension"),
        CapabilityRequirement {
            requires: Capability::Extension(0xf211),
            level: RequirementLevel::Optional,
            description: "optional test extension",
        },
    );
    let mut alice = build_client(b"alice", registry.clone());
    let mut bob = build_client(b"bob", registry);
    let bob_kp = bob.fresh_key_package().unwrap();
    let (group_id, mut welcomes) =
        create_legacy_group(&mut alice, group_request("u", vec![bob_kp]));
    join_raw(&mut bob, welcomes.remove(0)).unwrap();
    assert!(matches!(
        alice
            .feature_status(&group_id, &Feature("optional-extension"))
            .unwrap(),
        FeatureStatus::Upgradeable
    ));

    // Pre-upgrade: reactions is Upgradeable.
    assert!(matches!(
        alice
            .feature_status(&group_id, &Feature("reactions"))
            .unwrap(),
        FeatureStatus::Upgradeable
    ));

    // Upgrade.
    let res = alice
        .upgrade_group_capabilities(&group_id)
        .expect("upgrade");
    let (pending, commit) = match res {
        cgka_traits::engine::SendResult::GroupEvolution {
            pending,
            welcomes,
            msg,
        } => {
            assert!(welcomes.is_empty(), "GCE upgrade has no welcomes");
            (pending, msg)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    let error = alice.upgrade_group_capabilities(&group_id).unwrap_err();
    assert!(matches!(error, EngineError::InvalidTransition(transition)
        if transition.from == "PendingPublish" && transition.to == "Upgrade" && transition.reason == "upgrade requires Stable"));
    alice.confirm_published(pending).unwrap();
    bob.ingest(commit).unwrap();
    apply(&mut bob, &group_id);
    for engine in [&alice, &bob] {
        let required = engine
            .group_record(&group_id)
            .unwrap()
            .required_capabilities;
        assert!(required.extensions.contains(&0xf211));
        assert!(required.proposals.contains(&REACTIONS_PROPOSAL));
        assert!(matches!(
            engine
                .feature_status(&group_id, &Feature("optional-extension"))
                .unwrap(),
            FeatureStatus::Available
        ));
    }

    // Post-upgrade: reactions is Available.
    assert!(matches!(
        alice
            .feature_status(&group_id, &Feature("reactions"))
            .unwrap(),
        FeatureStatus::Available
    ));
}

#[test]
fn non_admin_cannot_upgrade_group_capabilities() {
    let mut alice = build_client(b"alice", reactions_registry());
    let mut bob = build_client(b"bob", reactions_registry());
    let bob_kp = bob.fresh_key_package().unwrap();
    let (_, mut welcomes) = create_legacy_group(&mut alice, group_request("u", vec![bob_kp]));
    let group_id = join_raw(&mut bob, welcomes.remove(0)).unwrap();

    let err = bob.upgrade_group_capabilities(&group_id).err().unwrap();

    assert!(matches!(err, EngineError::NotGroupAdmin { .. }));
}

// ── B1 regression: convergence-side capability upgrade ────────────────────

/// When a capability upgrade commit lands on the recipient via the
/// convergence path (not via `confirm_published`), the recipient's
/// Marmot record must be refreshed with the post-merge
/// `RequiredCapabilities`. Before this fix the convergence path only
/// refreshed `epoch` and `members`, so `feature_status` would still
/// report the upgraded capability as `Upgradeable` even though MLS
/// truth said `Available`.
#[test]
fn convergence_refreshes_recipient_required_capabilities_on_upgrade() {
    let mut alice = build_client(b"alice", reactions_registry());
    let bob_storage = memory();
    let mut bob = builder(
        b"bob",
        bob_storage.clone(),
        reactions_registry(),
        mock_peeler(),
    )
    .legacy_compatibility_profile()
    .build()
    .unwrap();
    let bob_kp = bob.fresh_key_package().unwrap();
    let (gid, mut welcomes) = create_legacy_group(&mut alice, group_request("g", vec![bob_kp]));
    join_raw(&mut bob, welcomes.remove(0)).unwrap();

    // Reactions is Optional and not required pre-upgrade.
    let bob_pre = bob_storage.get_group(&gid).unwrap();
    assert!(
        !bob_pre.required_capabilities.proposals.contains(&0xFF01),
        "reactions must NOT be required pre-upgrade"
    );

    // Alice upgrades the group's capabilities.
    let upgrade = alice.upgrade_group_capabilities(&gid).unwrap();
    let (commit, alice_pending) = match upgrade {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        _ => unreachable!(),
    };
    alice.confirm_published(alice_pending).unwrap();

    // Bob ingests via convergence — NOT via confirm.
    bob.ingest(routed(commit, &gid)).unwrap();
    apply(&mut bob, &gid);

    // Bob's Marmot record now reflects the upgraded RequiredCapabilities.
    // Pre-fix: `required_capabilities` was stale; reactions still missing.
    let bob_post = bob_storage.get_group(&gid).unwrap();
    assert!(
        bob_post.required_capabilities.proposals.contains(&0xFF01),
        "convergence MUST refresh recipient required_capabilities; got {:?}",
        bob_post.required_capabilities
    );

    // And `feature_status` follows: reactions is Available now.
    let status = bob.feature_status(&gid, &Feature("reactions")).unwrap();
    assert!(
        matches!(status, FeatureStatus::Available),
        "feature_status should report Available after convergence-applied upgrade, got: {status:?}"
    );
}

// ── Agent-text-stream `required_member_roles` enforcement (#177) ──────────────

use cgka_traits::agent_text_stream::{
    AGENT_TEXT_STREAM_QUIC_COMPONENT_ID, AGENT_TEXT_STREAM_QUIC_FANOUT_CAPABILITY,
    AGENT_TEXT_STREAM_QUIC_FANOUT_FEATURE, AGENT_TEXT_STREAM_QUIC_RECEIVE_CAPABILITY,
    AGENT_TEXT_STREAM_QUIC_RECEIVE_FEATURE, AGENT_TEXT_STREAM_QUIC_SEND_CAPABILITY,
    AGENT_TEXT_STREAM_QUIC_SEND_FEATURE, AgentTextStreamQuicPolicyV1,
};

/// Registry whose member advertises every agent-text-stream role capability, so
/// a KeyPackage minted with it carries the `receive`/`send`/`fanout` backing
/// extension types.
fn registry_with_agent_stream_roles() -> FeatureRegistry {
    let mut r = self_remove_registry();
    for (feature, capability) in [
        (
            AGENT_TEXT_STREAM_QUIC_RECEIVE_FEATURE,
            AGENT_TEXT_STREAM_QUIC_RECEIVE_CAPABILITY,
        ),
        (
            AGENT_TEXT_STREAM_QUIC_SEND_FEATURE,
            AGENT_TEXT_STREAM_QUIC_SEND_CAPABILITY,
        ),
        (
            AGENT_TEXT_STREAM_QUIC_FANOUT_FEATURE,
            AGENT_TEXT_STREAM_QUIC_FANOUT_CAPABILITY,
        ),
    ] {
        r.register(
            feature,
            CapabilityRequirement {
                requires: capability,
                level: RequirementLevel::Optional,
                description: "agent text stream role",
            },
        );
    }
    r
}

fn stream_request(member: KeyPackage) -> CreateGroupRequest {
    let app_components = vec![
        AgentTextStreamQuicPolicyV1::user_to_agent_default()
            .to_app_component_data()
            .expect("default agent stream policy encodes"),
    ];
    CreateGroupRequest {
        app_components,
        ..group_request("agent-stream", vec![member])
    }
}

/// Supported component ids for an agent-stream participant: the default group
/// components (so admin-policy/profile work normally) plus `0x8006`. This
/// isolates the role-capability check — every client here understands the
/// component; the test varies only whether they advertise the role capability.
fn stream_client(id: &[u8], registry: FeatureRegistry) -> Engine<SqliteAccountStorage> {
    stream_client_on(id, memory(), registry)
}

fn stream_client_on(
    id: &[u8],
    storage: SqliteAccountStorage,
    registry: FeatureRegistry,
) -> Engine<SqliteAccountStorage> {
    let mut ids = default_group_components();
    ids.insert(AGENT_TEXT_STREAM_QUIC_COMPONENT_ID);
    legacy_on(id, storage, registry, ids)
}

/// A group carrying the agent-text-stream-QUIC component with
/// `required_member_roles = receive` MUST reject an invitee whose KeyPackage
/// supports the `0x8006` component but does NOT advertise the `receive` role
/// capability, while accepting one that does (#177,
/// agent-text-stream-quic-v1.md).
#[test]
fn create_group_rejects_invitee_missing_required_role_capability() {
    // Alice supports the component and advertises every role.
    let mut alice = stream_client(b"alice", registry_with_agent_stream_roles());
    // Bob supports the component but does NOT advertise any role capability
    // (registry without the role features), so his KeyPackage lacks `receive`.
    let mut bob = stream_client(b"bob", self_remove_registry());
    let bob_kp = bob.fresh_key_package().unwrap();

    let request = stream_request(bob_kp.clone());
    let requirements = alice.create_key_package_requirements(&request).unwrap();
    assert!(
        !requirements
            .supports_metadata(&cgka_engine::key_package::key_package_metadata(&bob_kp).unwrap())
    );
    assert!(matches!(
        requirements.validate(&bob_kp),
        Err(EngineError::MissingRequiredCapabilities { .. })
    ));
    let err = alice
        .create_group(request)
        .expect_err("bob lacks the required receive role capability");
    assert!(
        matches!(err, EngineError::MissingRequiredCapabilities { .. }),
        "expected MissingRequiredCapabilities, got {err:?}"
    );

    // Carol supports the component AND advertises every role: accepted.
    let mut carol = stream_client(b"carol", registry_with_agent_stream_roles());
    let carol_kp = carol.fresh_key_package().unwrap();
    assert!(
        requirements
            .supports_metadata(&cgka_engine::key_package::key_package_metadata(&carol_kp).unwrap())
    );
    let created = alice.create_group(stream_request(carol_kp));
    assert!(
        created.is_ok(),
        "carol advertises the receive role and must be accepted, got {created:?}"
    );
}

/// Inviting into an existing group whose policy requires the `receive` role MUST
/// reject an invitee KeyPackage that does not advertise it (#177).
#[test]
fn invite_rejects_member_missing_required_role_capability() {
    let mut alice = stream_client(b"alice", registry_with_agent_stream_roles());
    let mut carol = stream_client(b"carol", registry_with_agent_stream_roles());
    let carol_kp = carol.fresh_key_package().unwrap();

    // Create the group with the role-requiring component and one valid member.
    let (group_id, created) = alice
        .create_group(stream_request(carol_kp))
        .expect("group with valid initial member creates");
    if let SendResult::GroupCreated { pending, .. } = created {
        alice.confirm_published(pending).unwrap();
    }

    // Bob supports the component but advertises no role capability.
    let mut bob = stream_client(b"bob", self_remove_registry());
    let bob_kp = bob.fresh_key_package().unwrap();

    let requirements = alice.invite_key_package_requirements(&group_id).unwrap();
    assert!(
        !requirements
            .supports_metadata(&cgka_engine::key_package::key_package_metadata(&bob_kp).unwrap())
    );
    assert!(matches!(
        requirements.validate(&bob_kp),
        Err(EngineError::MissingRequiredCapabilities { .. })
    ));

    let err = alice
        .send(SendIntent::Invite {
            group_id,
            key_packages: vec![bob_kp],

            initial_admins: vec![],
        })
        .expect_err("bob lacks the required receive role capability at invite");
    assert!(
        matches!(err, EngineError::MissingRequiredCapabilities { .. }),
        "expected MissingRequiredCapabilities at invite, got {err:?}"
    );
}

/// Join-time self-check (#177, agent-text-stream-quic-v1.md): a joiner that does
/// not advertise every required role capability MUST NOT join, even if a welcome
/// was produced for an (over-broad/stale) KeyPackage that did. Modeled by
/// minting bob's KeyPackage with the role-advertising registry, then rebuilding
/// bob on the same storage with a downgraded registry that no longer advertises
/// the receive role before consuming the welcome.
#[test]
fn join_welcome_self_check_rejects_local_member_missing_required_role() {
    let mut alice = stream_client(b"alice", registry_with_agent_stream_roles());
    let bob_storage = memory();
    let mut bob = stream_client_on(
        b"bob",
        bob_storage.clone(),
        registry_with_agent_stream_roles(),
    );
    let bob_kp = bob.fresh_key_package().unwrap();

    let (_, mut welcomes) = create_legacy_group(&mut alice, stream_request(bob_kp));
    let welcome = welcomes.remove(0);
    drop(bob);

    // Rebuild bob on the same storage (same identity + KeyPackage key material)
    // but with a registry that no longer advertises any agent-stream role, so
    // his runtime support lacks the receive role the group requires.
    let mut downgraded_bob = stream_client_on(b"bob", bob_storage, self_remove_registry());
    let err = join_raw(&mut downgraded_bob, welcome)
        .expect_err("downgraded bob no longer advertises the required receive role");
    assert!(
        matches!(err, EngineError::MissingRequiredCapabilities { .. }),
        "expected MissingRequiredCapabilities at join self-check, got {err:?}"
    );
}

// ── Several leaves per account (mdk#2628 D10) ──────────────────────────────
//
// Capability answers count every current leaf, so one device of an account
// that lacks a capability withholds it from the group even while a sibling
// device of the same account advertises it.

const TEST_COMPONENT_FEATURE: Feature = Feature("test-app-component");

/// A current-profile device of `account`. Devices built from one label share
/// the account identity and differ in their MLS signature keys.
fn device_on(
    account: &[u8],
    storage: SqliteAccountStorage,
    supports_test_component: bool,
) -> Engine<SqliteAccountStorage> {
    let mut supported = default_group_components();
    if supports_test_component {
        supported.insert(TEST_APP_COMPONENT);
    }
    let mut engine = builder(account, storage, component_registry(), mock_peeler())
        .supported_app_components(supported)
        .build()
        .unwrap();
    engine.hydrate_stable_groups_from_storage().unwrap();
    engine
}

/// Rebuild `device` on its own storage, as a restart does, and hydrate
/// `group_id` fully.
fn restart(
    account: &[u8],
    storage: &SqliteAccountStorage,
    supports_test_component: bool,
    group_id: &GroupId,
) -> Engine<SqliteAccountStorage> {
    let mut engine = device_on(account, storage.clone(), supports_test_component);
    engine.ensure_hydrated(group_id).unwrap();
    engine
}

/// Every engine reports the test component the same way: upgradeable and
/// offered when `available`, otherwise unavailable and not offered.
fn assert_test_component(
    engines: &[&Engine<SqliteAccountStorage>],
    group_id: &GroupId,
    available: bool,
) {
    for (index, engine) in engines.iter().enumerate() {
        let status = engine
            .feature_status(group_id, &TEST_COMPONENT_FEATURE)
            .unwrap();
        let offered = engine
            .upgradeable_capabilities(group_id)
            .unwrap()
            .app_components
            .contains(TEST_APP_COMPONENT);
        if available {
            assert!(
                matches!(status, FeatureStatus::Upgradeable) && offered,
                "engine {index}: expected upgradeable, got {status:?} (offered: {offered})"
            );
        } else {
            assert!(
                matches!(&status, FeatureStatus::Unavailable { missing }
                    if missing.app_components.contains(TEST_APP_COMPONENT))
                    && !offered,
                "engine {index}: expected unavailable, got {status:?} (offered: {offered})"
            );
        }
    }
}

/// Alice and carol are co-admins; bob's account holds two leaves, and only
/// `bob` supports the test component, not `bob_sibling`.
struct MixedDeviceGroup {
    alice: Engine<SqliteAccountStorage>,
    alice_storage: SqliteAccountStorage,
    carol: Engine<SqliteAccountStorage>,
    carol_storage: SqliteAccountStorage,
    bob: Engine<SqliteAccountStorage>,
    bob_sibling: Engine<SqliteAccountStorage>,
    bob_sibling_storage: SqliteAccountStorage,
    group_id: GroupId,
}

fn mixed_device_group() -> MixedDeviceGroup {
    let alice_storage = memory();
    let mut alice = device_on(b"alice", alice_storage.clone(), true);
    let carol_storage = memory();
    let mut carol = device_on(b"carol", carol_storage.clone(), true);
    let mut bob = device_on(b"bob", memory(), true);
    let bob_sibling_storage = memory();
    let mut bob_sibling = device_on(b"bob", bob_sibling_storage.clone(), false);

    // One invitee per Welcome: the mock peeler names a Welcome by its bytes.
    let carol_kp = carol.fresh_key_package().unwrap();
    let request = CreateGroupRequest {
        initial_admins: vec![carol.self_id()],
        ..group_request("mixed devices", vec![carol_kp])
    };
    let (group_id, mut welcomes) = fixtures::found_group(&mut alice, request);
    join_raw(&mut carol, welcomes.remove(0)).unwrap();
    assert_test_component(&[&alice, &carol], &group_id, true);

    // The lacking device joins first, so its account's last-added leaf
    // advertises the component.
    let mut joined = vec![&mut carol];
    for device in [&mut bob_sibling, &mut bob] {
        let (msg, mut welcomes) =
            publish_invite(&mut alice, &group_id, device.fresh_key_package().unwrap());
        join_raw(device, welcomes.remove(0)).unwrap();
        for member in &mut joined {
            member.ingest(routed(msg.clone(), &group_id)).unwrap();
            apply(member, &group_id);
        }
        joined.push(device);
    }
    drop(joined);
    MixedDeviceGroup {
        alice,
        alice_storage,
        carol,
        carol_storage,
        bob,
        bob_sibling,
        bob_sibling_storage,
        group_id,
    }
}

/// One device of bob's account lacks the component, so no member reports it
/// as supported by every member or offers it, the admin's upgrade is refused
/// before it stages a commit, and restarts keep that answer. Once the lacking
/// device re-advertises its leaf with the component, every member offers it.
#[test]
fn a_device_that_lacks_a_capability_withholds_it_until_its_leaf_advertises_it() {
    let MixedDeviceGroup {
        mut alice,
        alice_storage,
        mut carol,
        carol_storage,
        mut bob,
        bob_sibling,
        bob_sibling_storage,
        group_id,
    } = mixed_device_group();
    assert_test_component(&[&alice, &carol, &bob, &bob_sibling], &group_id, false);

    let epoch = alice.epoch(&group_id).unwrap();
    let error = alice
        .upgrade_group_capabilities(&group_id)
        .expect_err("nothing is upgradeable while one leaf lacks the component");
    assert!(
        error.to_string().contains("no upgradeable capabilities"),
        "{error}"
    );
    assert_eq!(alice.epoch(&group_id).unwrap(), epoch);

    // The answer comes from authenticated state: a restarted committer and a
    // restarted receiver compute it again after hydration.
    drop(alice);
    drop(carol);
    alice = restart(b"alice", &alice_storage, true, &group_id);
    carol = restart(b"carol", &carol_storage, true, &group_id);
    assert_test_component(&[&alice, &carol], &group_id, false);

    // The lacking device upgrades, restarts, and replaces its leaf.
    drop(bob_sibling);
    let mut bob_sibling = restart(b"bob", &bob_sibling_storage, true, &group_id);
    let msg = publish(
        &mut bob_sibling,
        SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        },
    );
    for member in [&mut alice, &mut carol, &mut bob] {
        member.ingest(routed(msg.clone(), &group_id)).unwrap();
        apply(member, &group_id);
    }
    assert_test_component(&[&alice, &carol, &bob, &bob_sibling], &group_id, true);

    drop(carol);
    let carol = restart(b"carol", &carol_storage, true, &group_id);
    assert_test_component(&[&carol], &group_id, true);
}

/// Removing only the lacking device's leaf makes the component available,
/// while bob's account stays a member through its other device.
#[test]
fn removing_the_device_that_lacks_a_capability_makes_it_available() {
    let MixedDeviceGroup {
        mut alice,
        alice_storage,
        carol,
        carol_storage,
        mut bob,
        bob_sibling,
        group_id,
        ..
    } = mixed_device_group();
    let bob_id = bob.self_id();
    let sibling_leaf = bob_sibling.own_leaf_index(&group_id).unwrap();
    let remove = raw_remove_leaf_commit(&carol_storage, &carol.self_id(), &group_id, sibling_leaf);
    for member in [&mut alice, &mut bob] {
        member.ingest(remove.clone()).unwrap();
        apply(member, &group_id);
        assert!(
            member
                .members(&group_id)
                .unwrap()
                .iter()
                .any(|m| m.id == bob_id)
        );
    }
    assert_test_component(&[&alice, &bob], &group_id, true);

    drop(alice);
    let alice = restart(b"alice", &alice_storage, true, &group_id);
    assert_test_component(&[&alice], &group_id, true);
}

/// Carol's raw OpenMLS Remove of one leaf: MDK has no intent that removes a
/// single device of an account.
fn raw_remove_leaf_commit(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
    leaf: u32,
) -> TransportMessage {
    use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
    use cgka_traits::storage::StorageProvider;
    use tls_codec::Serialize as _;

    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let (mut mls_group, signer) = fixtures::load_group_and_signer(storage, sender, group_id);
    let (commit, _welcome, _group_info) = mls_group
        .remove_members(
            &provider,
            &signer,
            &[openmls::prelude::LeafNodeIndex::new(leaf)],
        )
        .unwrap();
    let payload = commit.tls_serialize_detached().unwrap();
    fixtures::raw_message(payload, group_id, "raw-openmls-leaf-remove")
}

/// While an invite is pending, the leaf it adds counts, as the invitee counts
/// in `members()`; a failed publish drops it again.
#[test]
fn a_pending_invite_counts_the_leaf_it_adds_until_its_publish_fails() {
    let mut alice = device_on(b"alice", memory(), true);
    let mut carol = device_on(b"carol", memory(), true);
    let mut dave = device_on(b"dave", memory(), false);
    let (group_id, _) = alice
        .create_group(group_request(
            "pending invite",
            vec![carol.fresh_key_package().unwrap()],
        ))
        .unwrap();
    assert_test_component(&[&alice], &group_id, true);

    let SendResult::GroupEvolution { pending, .. } = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![dave.fresh_key_package().unwrap()],
            initial_admins: vec![],
        })
        .unwrap()
    else {
        panic!("invite commit")
    };
    assert_test_component(&[&alice], &group_id, false);

    alice.publish_failed(pending).unwrap();
    assert_test_component(&[&alice], &group_id, true);
}

/// Every KeyPackage passed in bounds what a new group can require, including
/// several of one account: bob's second device lacks the component.
#[test]
fn every_key_package_of_an_account_bounds_what_a_new_group_can_require() {
    let mut alice = device_on(b"alice", memory(), true);
    let mut bob = device_on(b"bob", memory(), true);
    let mut bob_sibling = device_on(b"bob", memory(), false);
    let bob_kp = bob.fresh_key_package().unwrap();
    let bob_sibling_kp = bob_sibling.fresh_key_package().unwrap();

    assert!(
        alice
            .constructable_capabilities(std::slice::from_ref(&bob_kp))
            .unwrap()
            .app_components
            .contains(TEST_APP_COMPONENT)
    );
    let both = vec![bob_kp, bob_sibling_kp];
    assert!(
        !alice
            .constructable_capabilities(&both)
            .unwrap()
            .app_components
            .contains(TEST_APP_COMPONENT)
    );

    let error = alice
        .create_group(CreateGroupRequest {
            required_features: vec![TEST_COMPONENT_FEATURE],
            ..group_request("requires the component", both)
        })
        .expect_err("bob's second device cannot process the component");
    assert!(
        matches!(error, EngineError::MissingRequiredCapabilities { .. }),
        "{error:?}"
    );
}

#[test]
fn account_devices_becomes_eligible_only_for_explicit_activation() {
    use cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID;
    let storage = memory();
    let open = |supports: bool| {
        let mut supported = default_group_components();
        if supports {
            supported.insert(ACCOUNT_DEVICES_COMPONENT_ID);
        }
        let mut registry = FeatureRegistry::new();
        registry.register(
            Feature("account-devices"),
            CapabilityRequirement {
                requires: Capability::AppComponent(ACCOUNT_DEVICES_COMPONENT_ID),
                level: RequirementLevel::Optional,
                description: "explicit activation",
            },
        );
        let mut engine = builder(
            b"explicit-activation",
            storage.clone(),
            registry,
            mock_peeler(),
        )
        .supported_app_components(supported)
        .build()
        .unwrap();
        engine.hydrate_all_stored_groups().unwrap();
        engine
    };
    let mut engine = open(false);
    let (gid, created) = engine
        .create_group(group_request("old supported set", vec![]))
        .unwrap();
    assert!(matches!(created, SendResult::FoundingGroupCreated { .. }));
    assert!(
        !engine
            .group_record(&gid)
            .unwrap()
            .required_capabilities
            .app_components
            .contains(ACCOUNT_DEVICES_COMPONENT_ID)
    );
    drop(engine);
    let mut engine = open(true);
    assert!(
        engine
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .contains(ACCOUNT_DEVICES_COMPONENT_ID)
    );
    publish(
        &mut engine,
        SendIntent::SelfUpdate {
            group_id: gid.clone(),
        },
    );
    assert!(
        engine
            .own_leaf_missing_app_components(&gid)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        engine
            .feature_status(&gid, &Feature("account-devices"))
            .unwrap(),
        FeatureStatus::Upgradeable
    ));
    assert!(
        !engine
            .upgradeable_capabilities(&gid)
            .unwrap()
            .app_components
            .contains(ACCOUNT_DEVICES_COMPONENT_ID)
    );
    let before = engine.group_record(&gid).unwrap();
    assert!(matches!(engine.upgrade_group_capabilities(&gid),
        Err(EngineError::Other(reason)) if reason == "no upgradeable capabilities to apply"));
    let after = engine.group_record(&gid).unwrap();
    assert_eq!(after.epoch, before.epoch);
    assert_eq!(after.required_capabilities, before.required_capabilities);
}

/// Metadata filtering expands implicit MLS support without accepting explicit
/// default advertisements, and retains the requirement owner's profile/suite.
#[test]
fn key_package_metadata_filter_keeps_implicit_defaults_profile_and_suite() {
    let mut registry = self_remove_registry();
    for (feature, requires) in [
        (Feature("implicit-extension"), Capability::Extension(1)),
        (Feature("implicit-proposal"), Capability::Proposal(1)),
    ] {
        registry.register(
            feature,
            CapabilityRequirement {
                requires,
                level: RequirementLevel::Required,
                description: "implicit MLS default",
            },
        );
    }
    let mut alice = legacy_with_components(b"alice", registry, default_group_components());
    let package = alice.fresh_key_package().unwrap();
    let requirements = alice
        .create_key_package_requirements(&group_request("defaults", vec![]))
        .unwrap();
    let metadata = cgka_engine::key_package::key_package_metadata(&package).unwrap();
    assert!(!metadata.mls_extensions.contains(&1));
    assert!(!metadata.mls_proposals.contains(&1));
    requirements.validate(&package).unwrap();
    assert!(requirements.supports_metadata(&metadata));
    let mut refused = vec![metadata.clone(); 4];
    refused[0].protocol_profile = cgka_traits::group::ProtocolProfile::Current;
    refused[1].ciphersuite = 0x0003;
    refused[2].mls_extensions.push(1);
    refused[3].mls_proposals.push(1);
    for metadata in refused {
        assert!(!requirements.supports_metadata(&metadata));
    }
}

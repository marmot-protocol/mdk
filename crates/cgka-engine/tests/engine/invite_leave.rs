//! Invite and MIP-03 SelfRemove round trips.

// Tests read stored records and OpenMLS state directly (see the crate clippy.toml).
#![allow(clippy::disallowed_methods)]

use cgka_engine::canonicalization::ConvergenceStatus;
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::provider::EngineOpenMlsProvider;
use cgka_engine::{ConvergenceClock, DEFAULT_CIPHERSUITE, Engine, EngineBuilder};
use cgka_traits::EngineError;
use cgka_traits::app_components::GROUP_ADMIN_POLICY_COMPONENT_ID;
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{
    CgkaEngine, CreateGroupRequest, KeyPackage, OutboundWelcome, SendIntent, SendResult,
};
use cgka_traits::error::PeelerError;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{IngestOutcome, LocalIngestState, PeeledContent, PeeledMessage};
use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
use cgka_traits::peeler::TransportPeeler;
use cgka_traits::storage::{
    AccountDeviceSignerStorage, ConvergencePassStorage, GroupStorage, LeaveBlockReason,
    LeaveRequestStorage, MessageStorage, OutboundIntentStorage, StorageProvider,
};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use openmls::component::ComponentData;
use openmls::group::MlsGroup;
use openmls::messages::proposals::{AppDataUpdateOperation, AppDataUpdateProposal, Proposal};
use openmls::prelude::{
    BasicCredential, LeafNodeParameters, MlsMessageBodyIn, MlsMessageIn, MlsMessageOut,
    ProcessedMessageContent, ProtocolMessage, ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
use sha2::Digest as _;
use storage_sqlite::SqliteAccountStorage;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::support;
use support::committed_roster::checked_committed_roster;
use support::proof_signer;
use support::raw_inbox::{join_raw, raw_seal, raw_unseal, seal_and_bind};

#[path = "invite_leave/admin_leave.rs"]
mod admin_leave;
#[path = "invite_leave/recovery_batch.rs"]
mod recovery_batch;

async fn advance_selfremove_auto_commit(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    clock: &cgka_engine::ManualConvergenceClock,
) {
    let due = engine
        .scheduled_self_remove_auto_commit_delay_ms(group_id)
        .unwrap()
        .expect("real scheduler deadline");
    clock.advance_ms(due);
    assert_eq!(
        engine
            .scheduled_self_remove_auto_commit_delay_ms(group_id)
            .unwrap(),
        Some(0)
    );
    let results = engine.advance_convergence(group_id).await.unwrap();
    assert!(
        results.is_empty(),
        "SelfRemove auto-commit should drain through auto-publish, got {results:?}"
    );
}

/// True if `events` contains a `GroupStateChanged` departure (removed or left)
/// for `member` across generic removal/recovery flows. SelfRemove attribution
/// and target parity are checked strictly in `selfremove_full_flow_with_auto_commit`.
fn emits_departure_of(events: &[cgka_traits::engine::GroupEvent], member: &MemberId) -> bool {
    events.iter().any(|event| {
        matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupStateChanged {
                change:
                    cgka_traits::engine::GroupStateChange::MemberRemoved { member: m }
                    | cgka_traits::engine::GroupStateChange::MemberLeft { member: m },
                ..
            } if m == member
        )
    })
}

/// Strict matcher for an admin-driven removal: only `MemberRemoved` (never
/// `MemberLeft`), so a misclassified self-leave can't pass an admin-remove test.
fn emits_removed_of(events: &[cgka_traits::engine::GroupEvent], member: &MemberId) -> bool {
    events.iter().any(|event| {
        matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupStateChanged {
                change: cgka_traits::engine::GroupStateChange::MemberRemoved { member: m },
                ..
            } if m == member
        )
    })
}

fn pad32(name: &[u8]) -> Vec<u8> {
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

struct MockPeeler;

fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
}

fn content_id(msg: &TransportMessage) -> MessageId {
    use sha2::{Digest, Sha256};

    MessageId::new(Sha256::digest(&msg.payload).to_vec())
}

fn take_welcome_for(
    welcomes: &mut Vec<TransportMessage>,
    recipient: &MemberId,
) -> TransportMessage {
    let index = welcomes
        .iter()
        .position(|welcome| {
            matches!(
                &welcome.envelope,
                TransportEnvelope::Welcome { recipient: target } if target == recipient
            )
        })
        .expect("welcome for recipient");
    welcomes.remove(index)
}

/// Encode a `marmot.group.admin-policy.v1` state from raw 32-byte account keys,
/// sorted + deduped per the component rules. Mirrors the same-named helper in
/// `tests/update_group_data.rs`; kept file-local so this test file stays
/// self-contained like the others.
fn encode_admin_policy_for_test(admins: &[Vec<u8>]) -> Vec<u8> {
    let mut admins = admins.to_vec();
    admins.sort();
    admins.dedup();
    let mut admin_bytes = Vec::with_capacity(admins.len() * 32);
    for admin in admins {
        assert_eq!(admin.len(), 32);
        admin_bytes.extend_from_slice(&admin);
    }
    let mut out = Vec::new();
    cgka_traits::app_components::encode_quic_varint(admin_bytes.len() as u64, &mut out).unwrap();
    out.extend_from_slice(&admin_bytes);
    out
}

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
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(TransportMessage {
            id: hash_id(&payload.ciphertext),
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

/// What a Nostr gift wrap authenticates about one Welcome delivery: the
/// seal's signer and the rumor's `created_at`. A test seals each delivery it
/// makes; [`WelcomeSeals::unseal`] surfaces those and, like a raw unseal,
/// nothing for any other delivery.
#[derive(Default)]
struct WelcomeSeals(std::collections::HashMap<MessageId, (MemberId, Timestamp)>);

impl WelcomeSeals {
    /// A new delivery of `welcome`'s bytes to `recipient`, sealed by `sender`
    /// at `created_at`.
    fn deliver(
        &mut self,
        welcome: &TransportMessage,
        recipient: &MemberId,
        sender: MemberId,
        created_at: Timestamp,
    ) -> TransportMessage {
        let delivery = TransportMessage {
            id: MessageId::new(rand::random::<[u8; 32]>().to_vec()),
            envelope: TransportEnvelope::Welcome {
                recipient: recipient.clone(),
            },
            ..welcome.clone()
        };
        self.0.insert(delivery.id.clone(), (sender, created_at));
        delivery
    }

    /// Open `msg` as the account inbox would: the seal's signer and time for
    /// a delivery made by [`WelcomeSeals::deliver`], and no sender or
    /// authenticated time for any other delivery. The outer timestamp never
    /// stands in for the inner one.
    fn unseal(&self, msg: &TransportMessage) -> PeeledMessage {
        let mut peeled = raw_unseal(msg);
        let sealed = self.0.get(&msg.id);
        if let PeeledContent::Welcome { created_at, .. } = &mut peeled.content {
            *created_at = sealed.map(|(_, sealed_at)| *sealed_at);
        }
        peeled.sender = sealed.map(|(sender, _)| sender.clone());
        peeled
    }

    /// Ingest `msg`, unsealing an inbox delivery with [`WelcomeSeals::unseal`].
    async fn ingest(
        &self,
        engine: &mut Engine<SqliteAccountStorage>,
        msg: TransportMessage,
    ) -> Result<IngestOutcome, EngineError> {
        match engine.ingest(msg.clone()).await? {
            IngestOutcome::InboxSealed => {
                let unsealed = self.unseal(&msg);
                engine.ingest_unsealed(msg, Ok(unsealed)).await
            }
            outcome => Ok(outcome),
        }
    }

    /// Join `msg`, unsealed with [`WelcomeSeals::unseal`].
    async fn join(
        &self,
        engine: &mut Engine<SqliteAccountStorage>,
        msg: TransportMessage,
    ) -> Result<GroupId, EngineError> {
        let unsealed = self.unseal(&msg);
        engine.join_welcome(msg, unsealed).await
    }
}

async fn retry_raw_rejoins(engine: &mut Engine<SqliteAccountStorage>) -> Result<bool, EngineError> {
    let mut retry = engine.rejoin_retry()?;
    let mut joined = false;
    while let Some(offer) = retry.next_offer()? {
        let unsealed = raw_unseal(offer.welcome());
        joined |= offer.apply(Ok(unsealed)).await?;
    }
    Ok(joined)
}

fn selfremove_registry() -> FeatureRegistry {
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

fn build_client(id: &[u8]) -> Engine<SqliteAccountStorage> {
    build_with_storage(id).0
}

fn build_client_on_storage(
    id: &[u8],
    storage: SqliteAccountStorage,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(id))
        .account_identity_proof_signer(proof_signer(id))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap()
}

fn build_with_storage(id: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = build_client_on_storage(id, storage.clone());
    (engine, storage)
}
fn build_clock_client(
    id: &[u8],
    storage: SqliteAccountStorage,
    clock: &cgka_engine::ManualConvergenceClock,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .legacy_compatibility_profile()
        .identity(pad32(id))
        .account_identity_proof_signer(proof_signer(id))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .convergence_clock(std::sync::Arc::new(clock.clone()))
        .build()
        .unwrap()
}

fn load_group_and_signer(
    storage: &SqliteAccountStorage,
    member: &MemberId,
    group_id: &GroupId,
) -> (MlsGroup, SignatureKeyPair) {
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .expect("load group")
        .expect("group present");
    let binding = storage
        .account_device_signer(member)
        .expect("signer binding")
        .expect("signer binding present");
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .expect("MLS signer present");
    (mls_group, signer)
}

fn proposal_transport(message: MlsMessageOut, group_id: &GroupId) -> TransportMessage {
    let payload = message
        .tls_serialize_detached()
        .expect("serialize proposal MLSMessage");
    TransportMessage {
        id: MessageId::new(sha2::Sha256::digest(&payload).to_vec()),
        payload,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("raw-proposal".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    }
}

fn raw_self_remove_proposal(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
    aad: &[u8],
) -> TransportMessage {
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let (mut group, signer) = load_group_and_signer(storage, sender, group_id);
    group.set_aad(aad.to_vec());
    let message = group
        .leave_group_via_self_remove(&provider, &signer)
        .expect("build SelfRemove proposal");
    proposal_transport(message, group_id)
}

fn raw_self_update_proposal(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
) -> TransportMessage {
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let (mut group, signer) = load_group_and_signer(storage, sender, group_id);
    let (message, _) = group
        .propose_self_update(&provider, &signer, LeafNodeParameters::default())
        .expect("build self-update proposal");
    proposal_transport(message, group_id)
}

fn proposal_reference_for(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    proposal: &TransportMessage,
) -> Vec<u8> {
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut group = MlsGroup::load(provider.storage(), &mls_gid)
        .expect("load observer group")
        .expect("observer group present");
    let message = MlsMessageIn::tls_deserialize_exact(proposal.payload.as_slice())
        .expect("deserialize proposal");
    let protocol: ProtocolMessage = match message.extract() {
        MlsMessageBodyIn::PrivateMessage(private) => private.into(),
        MlsMessageBodyIn::PublicMessage(public) => public.into(),
        other => panic!("expected handshake message, got {other:?}"),
    };
    let processed = group
        .process_message(&provider, protocol)
        .expect("process proposal");
    let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
        panic!("expected queued proposal");
    };
    queued
        .proposal_reference_ref()
        .tls_serialize_detached()
        .expect("serialize proposal ref")
}

fn clone_key_package_for_invite(kp: &KeyPackage) -> openmls::prelude::KeyPackage {
    let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes())
        .expect("deserialize KeyPackage MLS message");
    let kp_in = match msg.extract() {
        MlsMessageBodyIn::KeyPackage(kp) => kp,
        _ => panic!("expected MLS KeyPackage message"),
    };
    let crypto = cgka_engine::provider::new_crypto();
    kp_in
        .validate(&crypto, ProtocolVersion::Mls10)
        .expect("validate KeyPackage")
}

fn welcome_from_existing_non_admin(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
    invitee_key_package: &KeyPackage,
) -> TransportMessage {
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .expect("load attacker's MLS group")
        .expect("attacker joined group");
    let binding = storage
        .account_device_signer(sender)
        .expect("load signer binding")
        .expect("signer binding exists");
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .expect("MLS signer exists");
    let invitee = clone_key_package_for_invite(invitee_key_package);
    let recipient = BasicCredential::try_from(invitee.leaf_node().credential().clone())
        .expect("invitee uses BasicCredential");
    let (_commit_out, welcome_out, _group_info) = mls_group
        .add_members(&provider, &signer, &[invitee])
        .expect("non-admin can build raw OpenMLS Add+Welcome fork");
    let welcome_bytes = welcome_out
        .tls_serialize_detached()
        .expect("serialize malicious Welcome");

    TransportMessage {
        id: hash_id(&welcome_bytes),
        payload: welcome_bytes,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("malicious-openmls".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: MemberId::new(recipient.identity().to_vec()),
        },
    }
}

fn add_proposal_from_member(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
    invitee_key_package: &KeyPackage,
) -> TransportMessage {
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .expect("load proposal sender's MLS group")
        .expect("proposal sender joined group");
    let binding = storage
        .account_device_signer(sender)
        .expect("load signer binding")
        .expect("signer binding exists");
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .expect("MLS signer exists");
    let invitee = clone_key_package_for_invite(invitee_key_package);
    let (proposal, _) = mls_group
        .propose_add_member(&provider, &signer, &invitee)
        .expect("member can build a standalone Add proposal");
    let payload = proposal
        .tls_serialize_detached()
        .expect("serialize standalone Add proposal");
    TransportMessage {
        id: hash_id(&payload),
        payload,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("standalone-add".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    }
}

/// Like [`welcome_from_existing_non_admin`], but the malicious non-admin's
/// forked commit *also* rewrites the admin policy in the same commit so the
/// forger lands in `admins`. The one-shot `add_members` the sibling helper uses
/// cannot carry an extra proposal, so this builds `Add` + `AppDataUpdate` in a
/// single commit through the OpenMLS commit builder (same mechanics as
/// `tests/update_group_data.rs`). The Welcome it produces embeds the fork's
/// self-authored admin set, so the join-time `require_admin` check validates the
/// author against an admin set the author controls.
fn welcome_from_fork_with_self_promoted_admin(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
    invitee_key_package: &KeyPackage,
    forged_admin_policy: Vec<u8>,
) -> TransportMessage {
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .expect("load attacker's MLS group")
        .expect("attacker joined group");
    let binding = storage
        .account_device_signer(sender)
        .expect("load signer binding")
        .expect("signer binding exists");
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .expect("MLS signer exists");
    let invitee = clone_key_package_for_invite(invitee_key_package);
    // Capture the recipient identity before `propose_adds` consumes the KP.
    let recipient = BasicCredential::try_from(invitee.leaf_node().credential().clone())
        .expect("invitee uses BasicCredential");
    let recipient_id = MemberId::new(recipient.identity().to_vec());

    // One commit: Add(invitee) + AppDataUpdate(admin-policy -> includes forger).
    let admin_update = Proposal::AppDataUpdate(Box::new(AppDataUpdateProposal::update(
        GROUP_ADMIN_POLICY_COMPONENT_ID,
        forged_admin_policy,
    )));
    let mut builder = mls_group
        .commit_builder()
        .propose_adds(std::iter::once(invitee))
        .add_proposal(admin_update)
        .load_psks(provider.storage())
        .expect("load PSKs");
    let mut app_data = builder.app_data_dictionary_updater();
    for proposal in builder.app_data_update_proposals() {
        if let AppDataUpdateOperation::Update(data) = proposal.operation() {
            app_data.set(ComponentData::from_parts(
                proposal.component_id(),
                data.clone(),
            ));
        }
    }
    builder.with_app_data_dictionary_updates(app_data.changes());
    let commit_bundle = builder
        .build(provider.rand(), provider.crypto(), &signer, |_| true)
        .expect("non-admin can build Add+AppDataUpdate fork")
        .stage_commit(&provider)
        .expect("stage malicious Add+AppDataUpdate fork");
    let welcome_msg = commit_bundle
        .into_welcome_msg()
        .expect("an Add commit produces a Welcome");
    let welcome_bytes = welcome_msg
        .tls_serialize_detached()
        .expect("serialize malicious Welcome");

    TransportMessage {
        id: hash_id(&welcome_bytes),
        payload: welcome_bytes,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("malicious-openmls".into()),
        envelope: TransportEnvelope::Welcome {
            recipient: recipient_id,
        },
    }
}

fn app_payload_for(engine: &Engine<SqliteAccountStorage>, payload: impl AsRef<[u8]>) -> Vec<u8> {
    let content = String::from_utf8(payload.as_ref().to_vec()).expect("test app payload is utf8");
    MarmotAppEvent::new(
        hex::encode(engine.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        content,
    )
    .encode()
    .expect("test app event encodes")
}

fn try_build_raw_identity_client(id: &[u8]) -> Result<Engine<SqliteAccountStorage>, EngineError> {
    EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(id.to_vec())
        .account_identity_proof_signer(proof_signer(b"raw-identity"))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
}

fn converge_buffered_commit(engine: &mut Engine<SqliteAccountStorage>, group_id: &GroupId) {
    let result = engine
        .converge_stored_openmls_messages_at(group_id, 1_000_000)
        .expect("buffered commit converges");
    assert_eq!(result.convergence_status, ConvergenceStatus::Settled);
}

// ── Invite ──────────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum RejoinFixture {
    Admin,
    Member,
    AccountDevicesMember,
}

async fn member_recovery_fixture() -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    Engine<SqliteAccountStorage>,
    Engine<SqliteAccountStorage>,
    GroupId,
    SqliteAccountStorage,
) {
    rejoin_fixture(RejoinFixture::Admin).await
}

async fn rejoin_fixture(
    mode: RejoinFixture,
) -> (
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    Engine<SqliteAccountStorage>,
    Engine<SqliteAccountStorage>,
    GroupId,
    SqliteAccountStorage,
) {
    let client = |label: &[u8]| {
        let storage = SqliteAccountStorage::in_memory().unwrap();
        let mut supported: Vec<_> = cgka_traits::app_components::default_group_components()
            .into_iter()
            .collect();
        if matches!(mode, RejoinFixture::AccountDevicesMember) {
            supported.push(cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID);
        }
        let engine = EngineBuilder::new(storage.clone())
            .identity(pad32(label))
            .account_identity_proof_signer(proof_signer(label))
            .feature_registry(selfremove_registry())
            .supported_app_components(supported)
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap();
        (engine, storage)
    };
    let (mut admin, storage) = client(b"recovery-admin");
    let (mut target, target_storage) = client(b"recovery-member");
    let (mut sibling, _) = client(b"recovery-member");
    let target_kp = target.fresh_key_package().await.unwrap();
    let sibling_kp = sibling.fresh_key_package().await.unwrap();
    let (group_id, created) = admin
        .create_group(CreateGroupRequest {
            name: "member recovery".into(),
            description: String::new(),
            members: vec![target_kp, sibling_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: if matches!(mode, RejoinFixture::Admin) {
                vec![target.self_id()]
            } else {
                vec![]
            },
        })
        .await
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("current profile founding group")
    };
    let mut welcomes = seal_and_bind(&mut admin, &welcomes);
    join_raw(&mut target, welcomes.remove(0)).await.unwrap();
    join_raw(&mut sibling, welcomes.remove(0)).await.unwrap();
    for (_, welcome) in admin.outstanding_sent_welcomes().unwrap() {
        admin.mark_sent_welcome_delivered(&welcome.id).unwrap();
    }
    (admin, storage, target, sibling, group_id, target_storage)
}

fn signed_member_recovery(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    coordinator: &MemberId,
    member: &MemberId,
    source: cgka_traits::group_recovery::GroupRecoverySource,
    key_package: KeyPackage,
) -> cgka_traits::group_recovery::GroupMemberRecovery {
    use openmls_traits::signatures::Signer as _;
    let request_id = [7; 32];
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let (_, signer) = load_group_and_signer(storage, member, group_id);
    let payload = cgka_traits::group_recovery::group_recovery_grant_bytes(
        group_id,
        coordinator,
        &request_id,
        expires_at,
        &source,
        &key_package,
    )
    .unwrap();
    cgka_traits::group_recovery::GroupMemberRecovery {
        member: member.clone(),
        source,
        key_package,
        request_id,
        expires_at,
        device_signature: signer.sign(&payload).unwrap(),
    }
}

#[tokio::test]
async fn member_recovery_keeps_roles() {
    let (mut admin, storage, mut target, mut sibling, group_id, target_storage) =
        member_recovery_fixture().await;
    let old_leaf = target.own_leaf_index(&group_id).unwrap();
    let sibling_leaf = sibling.own_leaf_index(&group_id).unwrap();
    assert_ne!(old_leaf, sibling_leaf);
    let sibling_before = admin
        .group_recovery_source(
            &group_id,
            &sibling.self_id(),
            &sibling.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    let source = admin
        .group_recovery_source(
            &group_id,
            &target.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    let admins = admin.admin_pubkeys(&group_id).unwrap();
    let SendResult::GroupEvolution {
        msg,
        pending,
        welcomes,
    } = admin
        .send(SendIntent::RecoverMembers {
            group_id: group_id.clone(),
            members: vec![signed_member_recovery(
                &target_storage,
                &group_id,
                &admin.self_id(),
                &target.self_id(),
                source,
                target.fresh_key_package().await.unwrap(),
            )],
        })
        .await
        .unwrap()
    else {
        panic!("recovery evolution")
    };
    let welcomes = seal_and_bind(&mut admin, &welcomes);
    assert_eq!(welcomes.len(), 1);
    let (staged, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
    let commit = staged.pending_commit().unwrap();
    assert_eq!(
        commit
            .remove_proposals()
            .map(|proposal| proposal.remove_proposal().removed().u32())
            .collect::<Vec<_>>(),
        vec![old_leaf]
    );
    assert_eq!(commit.add_proposals().count(), 1);
    assert!(
        admin.outstanding_sent_welcomes().unwrap().is_empty(),
        "no releasable Welcome before confirmation"
    );
    admin.confirm_published(pending).await.unwrap();
    let delivered = admin.outstanding_sent_welcomes().unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].1.id, welcomes[0].id);
    assert_eq!(admin.admin_pubkeys(&group_id).unwrap(), admins);
    let sibling_after = admin
        .group_recovery_source(
            &group_id,
            &sibling.self_id(),
            &sibling.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    assert_eq!(sibling_after.leaf_hash, sibling_before.leaf_hash);
    assert_eq!(admin.members(&group_id).unwrap().len(), 3);
    sibling.ingest(msg).await.unwrap();
    converge_buffered_commit(&mut sibling, &group_id);
    let chat = post_eviction_app_message(&mut admin, &group_id, b"healthy sibling decrypts").await;
    let received = sibling.ingest(chat).await.unwrap();
    assert!(matches!(received, IngestOutcome::Processed), "{received:?}");
    assert_eq!(sibling.own_leaf_index(&group_id).unwrap(), sibling_leaf);
}

#[tokio::test]
async fn member_recovery_sibling_admin() {
    let (mut observer, observer_storage, mut target, mut coordinator, group_id, target_storage) =
        member_recovery_fixture().await;
    assert_eq!(coordinator.self_id(), target.self_id());
    let target_leaf = target.own_leaf_index(&group_id).unwrap();
    let coordinator_leaf = coordinator.own_leaf_index(&group_id).unwrap();
    assert_ne!(target_leaf, coordinator_leaf);
    assert!(matches!(
        coordinator.group_recovery_source(
            &group_id,
            &coordinator.self_id(),
            &coordinator.own_recovery_key_hash(&group_id).unwrap()
        ),
        Err(EngineError::UnknownMember { .. })
    ));
    let source = coordinator
        .group_recovery_source(
            &group_id,
            &target.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    let admins = coordinator.admin_pubkeys(&group_id).unwrap();
    let fresh = target.fresh_key_package().await.unwrap();
    let parsed_fresh = clone_key_package_for_invite(&fresh);
    let fresh_leaf = parsed_fresh.leaf_node().tls_serialize_detached().unwrap();
    let SendResult::GroupEvolution {
        msg,
        pending,
        welcomes,
    } = coordinator
        .send(SendIntent::RecoverMembers {
            group_id: group_id.clone(),
            members: vec![signed_member_recovery(
                &target_storage,
                &group_id,
                &coordinator.self_id(),
                &target.self_id(),
                source,
                fresh,
            )],
        })
        .await
        .unwrap()
    else {
        panic!("sibling recovery evolution")
    };
    assert_eq!(welcomes.len(), 1);
    coordinator.confirm_published(pending).await.unwrap();
    assert_eq!(
        coordinator.own_leaf_index(&group_id).unwrap(),
        coordinator_leaf
    );
    assert_eq!(coordinator.admin_pubkeys(&group_id).unwrap(), admins);
    observer.ingest(msg).await.unwrap();
    converge_buffered_commit(&mut observer, &group_id);
    assert_eq!(observer.members(&group_id).unwrap().len(), 3);
    let (observed, _) = load_group_and_signer(&observer_storage, &observer.self_id(), &group_id);
    let replacement_index = observed
        .members()
        .find(|member| {
            member.signature_key.as_slice() == parsed_fresh.leaf_node().signature_key().as_slice()
        })
        .unwrap()
        .index
        .u32();
    let replacement = observer
        .group_recovery_source(
            &group_id,
            &target.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    assert_eq!(replacement.leaf_index, replacement_index);
    assert_eq!(
        replacement.leaf_hash.as_slice(),
        sha2::Sha256::digest(fresh_leaf).as_slice()
    );
    assert!(
        observer
            .group_recovery_source(
                &group_id,
                &coordinator.self_id(),
                &coordinator.own_recovery_key_hash(&group_id).unwrap()
            )
            .is_ok()
    );
    let chat =
        post_eviction_app_message(&mut coordinator, &group_id, b"coordinator sibling survives")
            .await;
    assert!(matches!(
        observer.ingest(chat).await.unwrap(),
        IngestOutcome::Processed
    ));
    assert!(matches!(
        coordinator.group_recovery_source(
            &group_id,
            &coordinator.self_id(),
            &coordinator.own_recovery_key_hash(&group_id).unwrap()
        ),
        Err(EngineError::UnknownMember { .. })
    ));
}

#[tokio::test]
async fn rejoin_non_admin_sibling() {
    use cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID;
    let (mut admin, _, mut target, mut sibling, group_id, target_storage) =
        rejoin_fixture(RejoinFixture::AccountDevicesMember).await;
    assert_eq!(sibling.self_id(), target.self_id());
    let admins = sibling.admin_pubkeys(&group_id).unwrap();
    assert!(
        !admins
            .iter()
            .any(|admin| admin.as_slice() == sibling.self_id().as_slice())
    );
    assert!(
        sibling
            .group_record(&group_id)
            .unwrap()
            .required_capabilities
            .app_components
            .contains(ACCOUNT_DEVICES_COMPONENT_ID)
    );
    let target_key = target.own_recovery_key_hash(&group_id).unwrap();
    let source = sibling
        .group_recovery_source(&group_id, &target.self_id(), &target_key)
        .expect("required account-devices authorizes a healthy non-admin sibling");
    let sibling_leaf = sibling.own_leaf_index(&group_id).unwrap();
    let sibling_key = sibling.own_recovery_key_hash(&group_id).unwrap();
    assert!(matches!(
        sibling.group_recovery_source(
            &group_id,
            &sibling.self_id(),
            &sibling.own_recovery_key_hash(&group_id).unwrap()
        ),
        Err(EngineError::UnknownMember { .. })
    ));
    let fresh = target.fresh_key_package().await.unwrap();
    let parsed = clone_key_package_for_invite(&fresh);
    let leaf = parsed.leaf_node();
    let component_bytes = leaf
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .get(&cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID)
        .unwrap();
    let mut supported = cgka_traits::capabilities::GroupCapabilities {
        proposals: leaf
            .capabilities()
            .proposals()
            .iter()
            .map(|proposal| u16::from(*proposal))
            .collect(),
        extensions: leaf
            .capabilities()
            .extensions()
            .iter()
            .map(|extension| u16::from(*extension))
            .collect(),
        app_components: cgka_traits::app_components::AppComponentSet::from(
            cgka_traits::app_components::decode_components_list(component_bytes).unwrap(),
        ),
    };
    // RFC 9420 defaults are implicit, not advertised in signed Capabilities.
    supported.proposals.extend(1..=7);
    supported.extensions.extend(1..=5);
    assert!(
        supported
            .app_components
            .contains(ACCOUNT_DEVICES_COMPONENT_ID)
    );
    assert!(
        sibling
            .group_record(&group_id)
            .unwrap()
            .required_capabilities
            .missing_from(&supported)
            .is_empty(),
        "replacement KeyPackage must support every required primitive and component"
    );
    let grant = signed_member_recovery(
        &target_storage,
        &group_id,
        &sibling.self_id(),
        &target.self_id(),
        source,
        fresh,
    );
    let mut tampered = grant.clone();
    tampered.device_signature[0] ^= 1;
    assert!(matches!(
        sibling.validate_member_recovery(&group_id, &tampered),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    sibling.validate_member_recovery(&group_id, &grant).unwrap();
    let SendResult::GroupEvolution {
        msg,
        pending,
        welcomes,
    } = sibling
        .send(SendIntent::RecoverMembers {
            group_id: group_id.clone(),
            members: vec![grant],
        })
        .await
        .expect("same-account atomic remove+add stages without admin authority")
    else {
        panic!("sibling recovery evolution")
    };
    let mut welcomes = seal_and_bind(&mut sibling, &welcomes);
    assert_eq!(welcomes.len(), 1);
    assert!(sibling.outstanding_sent_welcomes().unwrap().is_empty());
    sibling.confirm_published(pending).await.unwrap();
    assert_eq!(sibling.own_leaf_index(&group_id).unwrap(), sibling_leaf);
    assert_eq!(
        sibling.own_recovery_key_hash(&group_id).unwrap(),
        sibling_key
    );
    assert_eq!(sibling.admin_pubkeys(&group_id).unwrap(), admins);
    admin.ingest(msg).await.unwrap();
    converge_buffered_commit(&mut admin, &group_id);
    // Reopen a genuinely halted target: the coordinator never attests this
    // local condition, and the replacement Welcome alone clears it.
    let target_id = target.self_id();
    drop(target);
    let mut halted = target_storage.get_group(&group_id).unwrap();
    halted.unrecoverable = true;
    target_storage.put_group(&halted).unwrap();
    let mut supported: Vec<_> = cgka_traits::app_components::default_group_components()
        .into_iter()
        .collect();
    supported.push(ACCOUNT_DEVICES_COMPONENT_ID);
    let mut target = EngineBuilder::new(target_storage.clone())
        .identity(target_id.as_slice().to_vec())
        .account_identity_proof_signer(proof_signer(b"recovery-member"))
        .feature_registry(selfremove_registry())
        .supported_app_components(supported)
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    target.hydrate_all_stored_groups().unwrap();
    join_raw(&mut target, welcomes.remove(0)).await.unwrap();
    assert!(!target.group_record(&group_id).unwrap().unrecoverable);
    assert_eq!(target.admin_pubkeys(&group_id).unwrap(), admins);
    assert_eq!(target.members(&group_id).unwrap().len(), 3);
    let chat =
        post_eviction_app_message(&mut sibling, &group_id, b"repaired sibling decrypts").await;
    assert!(matches!(
        target.ingest(chat.clone()).await.unwrap(),
        IngestOutcome::Processed
    ));
    assert!(matches!(
        admin.ingest(chat).await.unwrap(),
        IngestOutcome::Processed
    ));
}

#[tokio::test]
async fn rejoin_sibling_authority_scope() {
    for mode in [RejoinFixture::Member, RejoinFixture::AccountDevicesMember] {
        let required = matches!(mode, RejoinFixture::AccountDevicesMember);
        let (mut admin, storage, mut target, mut sibling, group_id, target_storage) =
            rejoin_fixture(mode).await;
        let admin_key = admin.own_recovery_key_hash(&group_id).unwrap();
        assert!(matches!(
            sibling.group_recovery_source(&group_id, &admin.self_id(), &admin_key),
            Err(EngineError::NotGroupAdmin { .. })
        ));
        let source = target.group_recovery_source(
            &group_id,
            &sibling.self_id(),
            &sibling.own_recovery_key_hash(&group_id).unwrap(),
        );
        if !required {
            assert!(matches!(source, Err(EngineError::NotGroupAdmin { .. })));
        }
        // Use an admin-derived source with the selected sibling's key hash so
        // direct validation/send cannot bypass the source-query authority gate.
        let mut source = admin
            .group_recovery_source(
                &group_id,
                &target.self_id(),
                &target.own_recovery_key_hash(&group_id).unwrap(),
            )
            .unwrap();
        source.coordinator_key_hash = sibling.own_recovery_key_hash(&group_id).unwrap();
        let grant = signed_member_recovery(
            &target_storage,
            &group_id,
            &sibling.self_id(),
            &target.self_id(),
            source,
            target.fresh_key_package().await.unwrap(),
        );
        if !required {
            assert!(matches!(
                sibling
                    .send(SendIntent::RecoverMembers {
                        group_id: group_id.clone(),
                        members: vec![grant]
                    })
                    .await,
                Err(EngineError::NotGroupAdmin { .. })
            ));
        }
        // A valid cross-account target proof still cannot grant admin authority.
        let (group, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
        let leaf = group.own_leaf_node().unwrap();
        let source = cgka_traits::group_recovery::GroupRecoverySource {
            epoch: cgka_traits::EpochId(group.epoch().as_u64()),
            epoch_authenticator_hash: sha2::Sha256::digest(group.epoch_authenticator().as_slice())
                .into(),
            leaf_index: group.own_leaf_index().u32(),
            leaf_hash: sha2::Sha256::digest(leaf.tls_serialize_detached().unwrap()).into(),
            device_key_hash: admin_key,
            coordinator_key_hash: sibling.own_recovery_key_hash(&group_id).unwrap(),
        };
        let cross = signed_member_recovery(
            &storage,
            &group_id,
            &sibling.self_id(),
            &admin.self_id(),
            source,
            admin.fresh_key_package().await.unwrap(),
        );
        assert!(matches!(
            sibling
                .send(SendIntent::RecoverMembers {
                    group_id: group_id.clone(),
                    members: vec![cross]
                })
                .await,
            Err(EngineError::NotGroupAdmin { .. })
        ));
    }
}

#[tokio::test]
async fn member_recovery_fail_releases() {
    let (mut admin, _, mut target, _, group_id, target_storage) = member_recovery_fixture().await;
    let before = admin
        .group_recovery_source(
            &group_id,
            &target.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    let SendResult::GroupEvolution { msg, pending, .. } = target
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    else {
        panic!("ordinary leaf update")
    };
    target.confirm_published(pending).await.unwrap();
    admin.ingest(msg).await.unwrap();
    converge_buffered_commit(&mut admin, &group_id);
    let source = admin
        .group_recovery_source(
            &group_id,
            &target.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    assert_ne!(source.leaf_hash, before.leaf_hash);
    assert_eq!(source.device_key_hash, before.device_key_hash);
    assert_eq!(
        source.device_key_hash,
        target.own_recovery_key_hash(&group_id).unwrap()
    );
    let fresh = target.fresh_key_package().await.unwrap();
    let SendResult::GroupEvolution { pending, .. } = admin
        .send(SendIntent::RecoverMembers {
            group_id: group_id.clone(),
            members: vec![signed_member_recovery(
                &target_storage,
                &group_id,
                &admin.self_id(),
                &target.self_id(),
                source,
                fresh,
            )],
        })
        .await
        .unwrap()
    else {
        panic!("recovery after ordinary leaf update")
    };
    admin.publish_failed(pending).await.unwrap();
}

#[tokio::test]
async fn member_recovery_reused_leaf() {
    let (mut admin, storage, mut removed, _, group_id, target_storage) =
        member_recovery_fixture().await;
    let old_index = removed.own_leaf_index(&group_id).unwrap();
    let old_device = removed.own_recovery_key_hash(&group_id).unwrap();
    let SendResult::GroupEvolution { pending, .. } = admin
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![removed.self_id()],
        })
        .await
        .unwrap()
    else {
        panic!("remove offline device account")
    };
    admin.confirm_published(pending).await.unwrap();
    // A newly installed device has the same account credential but a distinct
    // durable MLS signing key. Its Add reuses the removed device's blank index.
    let mut replacement = EngineBuilder::new(SqliteAccountStorage::in_memory().unwrap())
        .identity(pad32(b"recovery-member"))
        .account_identity_proof_signer(proof_signer(b"recovery-member"))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    assert_eq!(replacement.self_id(), removed.self_id());
    let replacement_kp = replacement.fresh_key_package().await.unwrap();
    let SendResult::GroupEvolution {
        pending, welcomes, ..
    } = admin
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![replacement_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    else {
        panic!("invite replacement device")
    };
    let mut welcomes = seal_and_bind(&mut admin, &welcomes);
    admin.confirm_published(pending).await.unwrap();
    join_raw(&mut replacement, welcomes.remove(0))
        .await
        .unwrap();
    assert_eq!(replacement.own_leaf_index(&group_id).unwrap(), old_index);
    assert!(matches!(
        admin.group_recovery_source(&group_id, &removed.self_id(), &old_device),
        Err(EngineError::UnknownMember { .. })
    ));
    let source = admin
        .group_recovery_source(
            &group_id,
            &removed.self_id(),
            &replacement.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    assert_eq!(
        source.device_key_hash,
        replacement.own_recovery_key_hash(&group_id).unwrap()
    );
    assert_ne!(source.device_key_hash, old_device);
    let before = storage.get_group(&group_id).unwrap();
    let old_package = removed.fresh_key_package().await.unwrap();
    assert!(matches!(
        admin
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![signed_member_recovery(
                    &target_storage,
                    &group_id,
                    &admin.self_id(),
                    &removed.self_id(),
                    source.clone(),
                    old_package,
                )],
            })
            .await,
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    assert_eq!(storage.get_group(&group_id).unwrap(), before);
    assert_eq!(
        admin
            .group_recovery_source(
                &group_id,
                &replacement.self_id(),
                &replacement.own_recovery_key_hash(&group_id).unwrap()
            )
            .unwrap(),
        source
    );
    let (group, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
    assert!(group.pending_commit().is_none());
    let chat = post_eviction_app_message(
        &mut replacement,
        &group_id,
        b"healthy replacement survives old device request",
    )
    .await;
    assert!(matches!(
        admin.ingest(chat).await.unwrap(),
        IngestOutcome::Processed
    ));
}

#[tokio::test]
async fn member_recovery_needs_proof() {
    use cgka_traits::group_recovery::{GroupRecoveryBody, GroupRecoveryMessage};
    let (mut admin, storage, mut claimant, mut healthy, group_id, claimant_storage) =
        member_recovery_fixture().await;
    let source = admin
        .group_recovery_source(
            &group_id,
            &healthy.self_id(),
            &healthy.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    let public_package = healthy.fresh_key_package().await.unwrap();
    // The claimant holds the same account credential and can fetch this public
    // package, but cannot make a nonce-bound proof with the healthy leaf key.
    let forged = signed_member_recovery(
        &claimant_storage,
        &group_id,
        &admin.self_id(),
        &claimant.self_id(),
        source,
        public_package,
    );
    let before = storage.get_group(&group_id).unwrap();
    assert!(matches!(
        admin.validate_member_recovery(&group_id, &forged),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    assert!(matches!(
        admin
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![forged]
            })
            .await,
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    assert_eq!(storage.get_group(&group_id).unwrap(), before);
    let source = admin
        .group_recovery_source(
            &group_id,
            &claimant.self_id(),
            &claimant.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    let fresh = claimant.fresh_key_package().await.unwrap();
    let valid = signed_member_recovery(
        &claimant_storage,
        &group_id,
        &admin.self_id(),
        &claimant.self_id(),
        source,
        fresh,
    );
    admin.validate_member_recovery(&group_id, &valid).unwrap();
    let unsigned = GroupRecoveryMessage {
        group_id: group_id.clone(),
        request_id: valid.request_id,
        expires_at: valid.expires_at,
        body: GroupRecoveryBody::Grant {
            source: valid.source.clone(),
            key_package: valid.key_package.clone(),
            device_signature: vec![],
        },
    };
    let refusal = claimant
        .sign_group_recovery(&group_id, &admin.self_id(), &unsigned)
        .expect_err("usable copies never sign automatic recovery");
    assert!(!refusal.is_transient());
    assert!(matches!(
        refusal,
        EngineError::GroupRecoverySourceMismatch { .. }
    ));
    // The durable halt can commit before a failed read realizes its native flag.
    let mut halted = claimant_storage.get_group(&group_id).unwrap();
    halted.unrecoverable = true;
    claimant_storage.put_group(&halted).unwrap();
    let unsettled = claimant
        .sign_group_recovery(&group_id, &admin.self_id(), &unsigned)
        .unwrap_err();
    assert!(unsettled.is_transient());
    assert!(matches!(
        unsettled,
        EngineError::GroupRecoveryUnsettled { .. }
    ));
    for mutation in 0..3 {
        let mut replay = valid.clone();
        match mutation {
            0 => replay.request_id[0] ^= 1,
            1 => replay.expires_at += 1,
            _ => replay.device_signature[0] ^= 1,
        }
        assert!(matches!(
            admin.validate_member_recovery(&group_id, &replay),
            Err(EngineError::GroupRecoverySourceMismatch { .. })
        ));
    }
    let wrong_coordinator = signed_member_recovery(
        &claimant_storage,
        &group_id,
        &healthy.self_id(),
        &claimant.self_id(),
        valid.source.clone(),
        valid.key_package.clone(),
    );
    assert!(matches!(
        admin.validate_member_recovery(&group_id, &wrong_coordinator),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    let mut expired = valid;
    expired.expires_at = 1;
    assert!(matches!(
        admin.validate_member_recovery(&group_id, &expired),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
}

#[tokio::test]
async fn recovery_halted_coordinator() {
    let (admin, storage, target, _, group_id, _) = member_recovery_fixture().await;
    let device_key = target.own_recovery_key_hash(&group_id).unwrap();
    admin
        .group_recovery_source(&group_id, &target.self_id(), &device_key)
        .unwrap();
    drop(admin);
    let mut record = storage.get_group(&group_id).unwrap();
    record.unrecoverable = true;
    storage.put_group(&record).unwrap();
    let mut admin = EngineBuilder::new(storage.clone())
        .identity(pad32(b"recovery-admin"))
        .account_identity_proof_signer(proof_signer(b"recovery-admin"))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    admin.hydrate_all_stored_groups().unwrap();
    let refusal = admin
        .group_recovery_source(&group_id, &target.self_id(), &device_key)
        .unwrap_err();
    assert!(!refusal.is_transient());
    assert!(matches!(
        refusal,
        EngineError::GroupUnrecoverableRepairRequired { .. }
    ));
    assert_eq!(storage.get_group(&group_id).unwrap(), record);
}

#[tokio::test]
async fn recovery_removed_coordinator() {
    let (mut admin, storage, mut target, _, group_id, target_storage) =
        member_recovery_fixture().await;
    let device_key = target.own_recovery_key_hash(&group_id).unwrap();
    let source = admin
        .group_recovery_source(&group_id, &target.self_id(), &device_key)
        .unwrap();
    let grant = signed_member_recovery(
        &target_storage,
        &group_id,
        &admin.self_id(),
        &target.self_id(),
        source,
        target.fresh_key_package().await.unwrap(),
    );
    let SendResult::GroupEvolution { msg, pending, .. } = target
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![admin.self_id()],
        })
        .await
        .unwrap()
    else {
        panic!("remove coordinator")
    };
    target.confirm_published(pending).await.unwrap();
    admin.ingest(msg).await.unwrap();
    converge_buffered_commit(&mut admin, &group_id);
    let record = storage.get_group(&group_id).unwrap();
    assert!(record.removed);
    let refusal = admin
        .group_recovery_source(&group_id, &target.self_id(), &device_key)
        .unwrap_err();
    assert!(!refusal.is_transient());
    assert!(matches!(refusal, EngineError::NotAMember { .. }));
    let refusal = admin
        .send(SendIntent::RecoverMembers {
            group_id: group_id.clone(),
            members: vec![grant],
        })
        .await
        .unwrap_err();
    assert!(!refusal.is_transient());
    assert!(matches!(refusal, EngineError::NotAMember { .. }));
    assert_eq!(storage.get_group(&group_id).unwrap(), record);
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn recovery_binds_coordinator() {
    let (mut target, target_storage, coordinator, mut sibling, group_id, _) =
        member_recovery_fixture().await;
    assert_eq!(coordinator.self_id(), sibling.self_id());
    let target_key = target.own_recovery_key_hash(&group_id).unwrap();
    let source = coordinator
        .group_recovery_source(&group_id, &target.self_id(), &target_key)
        .unwrap();
    let grant = signed_member_recovery(
        &target_storage,
        &group_id,
        &coordinator.self_id(),
        &target.self_id(),
        source,
        target.fresh_key_package().await.unwrap(),
    );
    coordinator
        .validate_member_recovery(&group_id, &grant)
        .unwrap();
    assert!(matches!(
        sibling.validate_member_recovery(&group_id, &grant),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    let sibling_source = sibling
        .group_recovery_source(&group_id, &target.self_id(), &target_key)
        .unwrap();
    let mut retargeted = grant.clone();
    retargeted.source = sibling_source.clone();
    assert!(matches!(
        sibling.validate_member_recovery(&group_id, &retargeted),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    assert!(matches!(
        sibling
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![grant],
            })
            .await,
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    let sibling_grant = signed_member_recovery(
        &target_storage,
        &group_id,
        &sibling.self_id(),
        &target.self_id(),
        sibling_source,
        target.fresh_key_package().await.unwrap(),
    );
    sibling
        .validate_member_recovery(&group_id, &sibling_grant)
        .unwrap();
    assert!(matches!(
        coordinator.validate_member_recovery(&group_id, &sibling_grant),
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
}

#[tokio::test]
async fn recovery_departure_refusal() {
    use cgka_traits::storage::{DisbandRequest, DisbandRequestStatus, DisbandRequestStorage as _};

    for disband in [false, true] {
        let (mut admin, storage, mut target, _, group_id, target_storage) =
            member_recovery_fixture().await;
        let target_key = target.own_recovery_key_hash(&group_id).unwrap();
        let source = admin
            .group_recovery_source(&group_id, &target.self_id(), &target_key)
            .unwrap();
        let grant = signed_member_recovery(
            &target_storage,
            &group_id,
            &admin.self_id(),
            &target.self_id(),
            source,
            target.fresh_key_package().await.unwrap(),
        );
        if disband {
            storage
                .put_disband_request(&DisbandRequest {
                    group_id: group_id.clone(),
                    requested_at_ms: 1,
                    status: DisbandRequestStatus::Pending,
                    last_prepared_epoch: None,
                })
                .unwrap();
        } else {
            storage
                .put_leave_request(&cgka_traits::storage::LeaveRequest {
                    group_id: group_id.clone(),
                    requested_at_ms: 1,
                    last_proposed_epoch: None,
                    blocked: None,
                })
                .unwrap();
        }
        let record = storage.get_group(&group_id).unwrap();
        let snapshots = storage.list_group_snapshots(&group_id).unwrap();
        let state = admin.epoch_state(&group_id).unwrap();
        for refusal in [
            admin
                .group_recovery_source(&group_id, &target.self_id(), &target_key)
                .unwrap_err(),
            admin
                .validate_member_recovery(&group_id, &grant)
                .unwrap_err(),
            admin
                .send(SendIntent::RecoverMembers {
                    group_id: group_id.clone(),
                    members: vec![grant],
                })
                .await
                .unwrap_err(),
        ] {
            assert!(refusal.is_transient(), "{refusal:?}");
            assert!(matches!(
                refusal,
                EngineError::GroupRecoveryUnsettled { .. }
            ));
        }
        // Ordinary membership changes retain their existing departure refusal.
        assert!(matches!(
            admin
                .send(SendIntent::Invite {
                    group_id: group_id.clone(),
                    key_packages: vec![target.fresh_key_package().await.unwrap()],
                    initial_admins: vec![],
                })
                .await,
            Err(EngineError::InvalidTransition(_))
        ));
        assert_eq!(storage.get_group(&group_id).unwrap(), record);
        assert_eq!(storage.list_group_snapshots(&group_id).unwrap(), snapshots);
        assert_eq!(admin.epoch_state(&group_id).unwrap(), state);
        assert!(
            storage
                .list_queued_outbound_intents(&group_id)
                .unwrap()
                .is_empty()
        );
        assert!(admin.outstanding_sent_welcomes().unwrap().is_empty());
        let (native, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
        assert!(native.pending_commit().is_none());
    }
}

#[tokio::test]
#[cfg(feature = "test-policy-overrides")]
async fn recovery_device_group_refusal() {
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, AppComponentData, DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1,
        DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1,
        encode_device_roster_update_v1, encode_device_roster_v1,
    };
    use cgka_traits::storage::DeviceGroupWelcomeExpectation;

    let client = || {
        let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
        let mut supported: Vec<_> = cgka_traits::app_components::default_group_components()
            .into_iter()
            .collect();
        supported.extend([ACCOUNT_DEVICES_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID]);
        let engine = EngineBuilder::new(storage.clone())
            .identity(pad32(b"recovery-device-account"))
            .account_identity_proof_signer(proof_signer(b"recovery-device-account"))
            .feature_registry(selfremove_registry())
            .supported_app_components(supported)
            .peeler(Box::new(MockPeeler))
            .build()
            .unwrap();
        (engine, storage)
    };
    let (mut admin, storage) = client();
    let (mut target, target_storage) = client();
    let key_package = target.fresh_key_package().await.unwrap();
    let metadata = cgka_engine::key_package::key_package_metadata(&key_package).unwrap();
    let key_package_ref = hex::decode(&metadata.key_package_ref_hex).unwrap();
    let chosen = GroupId::new(vec![0x42; 16]);
    target
        .expect_device_group_welcome(&DeviceGroupWelcomeExpectation {
            group_id: chosen.clone(),
            sender_signature_key: admin.own_signature_key(),
            key_package_ref: key_package_ref.clone(),
            expires_at: u64::MAX,
        })
        .unwrap();
    let roster = DeviceRosterV1 {
        leaf_tag_key: [0x33; 32].into(),
        devices: [([1; 32], DeviceEntryV1::default())].into_iter().collect(),
        ..DeviceRosterV1::default()
    };
    let update = DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
        [2; 32],
        DeviceEntryV1 {
            announced_key_package: Some(key_package_ref),
            tag_signature_key: Some(metadata.leaf_signature_key),
            ..DeviceEntryV1::default()
        },
    )])
    .unwrap();
    let (group_id, created) = admin
        .create_group_with_chosen_id_and_audit_context(
            CreateGroupRequest {
                name: "device recovery refusal".into(),
                description: String::new(),
                members: vec![key_package],
                required_features: vec![],
                app_components: vec![AppComponentData {
                    component_id: DEVICE_ROSTER_COMPONENT_ID,
                    data: encode_device_roster_v1(&roster).unwrap(),
                }],
                initial_admins: vec![],
            },
            chosen,
            Some(encode_device_roster_update_v1(&update).unwrap()),
            Timestamp(u64::MAX),
            None,
        )
        .await
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("current device group")
    };
    let mut welcomes = seal_and_bind(&mut admin, &welcomes);
    join_raw(&mut target, welcomes.remove(0)).await.unwrap();
    for (_, welcome) in admin.outstanding_sent_welcomes().unwrap() {
        admin.mark_sent_welcome_delivered(&welcome.id).unwrap();
    }
    // Capture the real target leaf without using the eligibility API under test.
    let (native, _) = load_group_and_signer(&target_storage, &target.self_id(), &group_id);
    let leaf = native.own_leaf_node().unwrap();
    let target_key = target.own_recovery_key_hash(&group_id).unwrap();
    let source = cgka_traits::group_recovery::GroupRecoverySource {
        epoch: cgka_traits::EpochId(native.epoch().as_u64()),
        epoch_authenticator_hash: sha2::Sha256::digest(native.epoch_authenticator().as_slice())
            .into(),
        leaf_index: native.own_leaf_index().u32(),
        leaf_hash: sha2::Sha256::digest(leaf.tls_serialize_detached().unwrap()).into(),
        device_key_hash: target_key,
        coordinator_key_hash: admin.own_recovery_key_hash(&group_id).unwrap(),
    };
    let grant = signed_member_recovery(
        &target_storage,
        &group_id,
        &admin.self_id(),
        &target.self_id(),
        source,
        target.fresh_key_package().await.unwrap(),
    );
    let record = storage.get_group(&group_id).unwrap();
    let snapshots = storage.list_group_snapshots(&group_id).unwrap();
    let state = admin.epoch_state(&group_id).unwrap();
    let send_refusal = admin
        .send(SendIntent::RecoverMembers {
            group_id: group_id.clone(),
            members: vec![grant.clone()],
        })
        .await
        .unwrap_err();
    assert!(!send_refusal.is_transient());
    assert!(matches!(
        send_refusal,
        EngineError::GroupRecoverySourceMismatch { .. }
    ));
    for refusal in [
        admin
            .group_recovery_source(&group_id, &target.self_id(), &target_key)
            .unwrap_err(),
        admin
            .validate_member_recovery(&group_id, &grant)
            .unwrap_err(),
    ] {
        assert!(!refusal.is_transient());
        assert!(matches!(
            refusal,
            EngineError::GroupRecoverySourceMismatch { .. }
        ));
    }
    assert!(matches!(
        admin.send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![target.fresh_key_package().await.unwrap()],
            initial_admins: vec![],
        }).await,
        Err(EngineError::InvalidTransition(transition)) if transition.from == "DeviceGroup"
    ));
    assert_eq!(storage.get_group(&group_id).unwrap(), record);
    assert_eq!(storage.list_group_snapshots(&group_id).unwrap(), snapshots);
    assert_eq!(admin.epoch_state(&group_id).unwrap(), state);
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
    assert!(admin.outstanding_sent_welcomes().unwrap().is_empty());
    let (native, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
    assert!(native.pending_commit().is_none());
}

#[tokio::test]
async fn recovery_legacy_coordinator() {
    let (mut admin, storage) = build_with_storage(b"recovery-legacy-admin");
    let (mut target, target_storage) = build_with_storage(b"recovery-legacy-target");
    let (group_id, created) = admin
        .create_group(CreateGroupRequest {
            name: "legacy recovery coordinator".into(),
            description: String::new(),
            members: vec![target.fresh_key_package().await.unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![target.self_id()],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { welcomes, pending } = created else {
        panic!("legacy group")
    };
    let mut welcomes = seal_and_bind(&mut admin, &welcomes);
    admin.confirm_published(pending).await.unwrap();
    join_raw(&mut target, welcomes.remove(0)).await.unwrap();
    let target_key = target.own_recovery_key_hash(&group_id).unwrap();
    let source = admin
        .group_recovery_source(&group_id, &target.self_id(), &target_key)
        .unwrap();
    let grant = signed_member_recovery(
        &target_storage,
        &group_id,
        &admin.self_id(),
        &target.self_id(),
        source,
        target.fresh_key_package().await.unwrap(),
    );
    drop(admin);
    let mut admin = EngineBuilder::new(storage.clone())
        .identity(pad32(b"recovery-legacy-admin"))
        .account_identity_proof_signer(proof_signer(b"recovery-legacy-admin"))
        .feature_registry(selfremove_registry())
        .protocol_profile(ProtocolProfile::Current)
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    admin.hydrate_all_stored_groups().unwrap();
    let record = storage.get_group(&group_id).unwrap();
    let snapshots = storage.list_group_snapshots(&group_id).unwrap();
    for refusal in [
        admin
            .group_recovery_source(&group_id, &target.self_id(), &target_key)
            .unwrap_err(),
        admin
            .validate_member_recovery(&group_id, &grant)
            .unwrap_err(),
        admin
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![grant.clone()],
            })
            .await
            .unwrap_err(),
    ] {
        assert!(!refusal.is_transient(), "{refusal:?}");
        assert!(matches!(
            refusal,
            EngineError::GroupRecoverySourceMismatch { .. }
        ));
    }
    assert!(matches!(
        admin.send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![target.fresh_key_package().await.unwrap()],
            initial_admins: vec![],
        }).await,
        Err(EngineError::InvalidTransition(transition))
            if transition.from == "LegacyProfile" && transition.to == "Invite"
    ));
    assert_eq!(storage.get_group(&group_id).unwrap(), record);
    assert_eq!(storage.list_group_snapshots(&group_id).unwrap(), snapshots);
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
    let (native, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
    assert!(native.pending_commit().is_none());
    let SendResult::GroupEvolution { msg, pending, .. } = target
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![admin.self_id()],
        })
        .await
        .unwrap()
    else {
        panic!("remove legacy coordinator")
    };
    target.confirm_published(pending).await.unwrap();
    admin.ingest(msg).await.unwrap();
    converge_buffered_commit(&mut admin, &group_id);
    assert!(storage.get_group(&group_id).unwrap().removed);
    assert!(matches!(
        admin.group_recovery_source(&group_id, &target.self_id(), &target_key),
        Err(EngineError::NotAMember { .. })
    ));
    assert!(matches!(
        admin
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![grant],
            })
            .await,
        Err(EngineError::NotAMember { .. })
    ));
}

#[tokio::test]
async fn member_recovery_refuses_stale() {
    let (mut admin, storage, mut target, sibling, group_id, target_storage) =
        member_recovery_fixture().await;
    let source = admin
        .group_recovery_source(
            &group_id,
            &target.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    let epoch = admin.epoch(&group_id).unwrap();
    assert!(
        admin
            .group_recovery_source(
                &group_id,
                &admin.self_id(),
                &admin.own_recovery_key_hash(&group_id).unwrap()
            )
            .is_err()
    );
    assert!(
        target
            .group_recovery_source(
                &group_id,
                &target.self_id(),
                &sibling.own_recovery_key_hash(&group_id).unwrap()
            )
            .is_ok(),
        "a healthy admin can recover another leaf of its account"
    );
    let mut outsider = EngineBuilder::new(SqliteAccountStorage::in_memory().unwrap())
        .identity(pad32(b"recovery-outsider"))
        .account_identity_proof_signer(proof_signer(b"recovery-outsider"))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let foreign = outsider.fresh_key_package().await.unwrap();
    assert_eq!(foreign.protocol_profile, ProtocolProfile::Current);
    assert!(
        admin
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![signed_member_recovery(
                    &target_storage,
                    &group_id,
                    &admin.self_id(),
                    &target.self_id(),
                    source.clone(),
                    foreign,
                )]
            })
            .await
            .is_err()
    );
    assert_eq!(admin.epoch(&group_id).unwrap(), epoch);
    let mut altered = source.clone();
    altered.leaf_hash[0] ^= 1;
    let fresh = target.fresh_key_package().await.unwrap();
    assert!(matches!(
        admin
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![signed_member_recovery(
                    &target_storage,
                    &group_id,
                    &admin.self_id(),
                    &target.self_id(),
                    altered,
                    fresh.clone(),
                )]
            })
            .await,
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    let mut altered = source.clone();
    altered.epoch_authenticator_hash[0] ^= 1;
    assert!(matches!(
        admin
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![signed_member_recovery(
                    &target_storage,
                    &group_id,
                    &admin.self_id(),
                    &target.self_id(),
                    altered,
                    fresh.clone(),
                )]
            })
            .await,
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    let SendResult::GroupEvolution { pending, .. } = admin
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    else {
        panic!("self update")
    };
    let unsettled = admin
        .group_recovery_source(
            &group_id,
            &target.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap_err();
    assert!(unsettled.is_transient());
    assert!(matches!(
        unsettled,
        EngineError::GroupRecoveryUnsettled { .. }
    ));
    let unsettled = admin
        .send(SendIntent::RecoverMembers {
            group_id: group_id.clone(),
            members: vec![signed_member_recovery(
                &target_storage,
                &group_id,
                &admin.self_id(),
                &target.self_id(),
                source.clone(),
                fresh.clone(),
            )],
        })
        .await
        .unwrap_err();
    assert!(unsettled.is_transient());
    assert!(matches!(
        unsettled,
        EngineError::GroupRecoveryUnsettled { .. }
    ));
    assert!(
        storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty()
    );
    admin.confirm_published(pending).await.unwrap();
    assert!(matches!(
        admin
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![signed_member_recovery(
                    &target_storage,
                    &group_id,
                    &admin.self_id(),
                    &target.self_id(),
                    source,
                    fresh.clone(),
                )]
            })
            .await,
        Err(EngineError::GroupRecoverySourceMismatch { .. })
    ));
    let current = admin
        .group_recovery_source(
            &group_id,
            &target.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    let SendResult::GroupEvolution { pending, .. } = admin
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![target.self_id()],
        })
        .await
        .unwrap()
    else {
        panic!("remove account")
    };
    admin.confirm_published(pending).await.unwrap();
    assert!(
        admin
            .group_recovery_source(
                &group_id,
                &target.self_id(),
                &target.own_recovery_key_hash(&group_id).unwrap()
            )
            .is_err()
    );
    assert!(
        admin
            .send(SendIntent::RecoverMembers {
                group_id: group_id.clone(),
                members: vec![signed_member_recovery(
                    &target_storage,
                    &group_id,
                    &admin.self_id(),
                    &target.self_id(),
                    current,
                    fresh,
                )]
            })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn member_recovery_admin_source() {
    let (mut admin, _, mut target, sibling, group_id, _) = member_recovery_fixture().await;
    let admin_leaf = admin.own_leaf_index(&group_id).unwrap();
    assert!(matches!(
        admin.group_recovery_source(
            &group_id,
            &admin.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap()
        ),
        Err(EngineError::UnknownMember { .. })
    ));
    assert!(matches!(
        admin.group_recovery_source(
            &group_id,
            &target.self_id(),
            &admin.own_recovery_key_hash(&group_id).unwrap()
        ),
        Err(EngineError::UnknownMember { .. })
    ));
    let SendResult::GroupEvolution { msg, pending, .. } = admin
        .send(SendIntent::UpdateAppComponents {
            group_id: group_id.clone(),
            updates: vec![cgka_traits::app_components::AppComponentData {
                component_id: GROUP_ADMIN_POLICY_COMPONENT_ID,
                data: encode_admin_policy_for_test(&[admin.self_id().as_slice().to_vec()]),
            }],
        })
        .await
        .unwrap()
    else {
        panic!("admin demotion evolution")
    };
    admin.confirm_published(pending).await.unwrap();
    target.ingest(msg).await.unwrap();
    converge_buffered_commit(&mut target, &group_id);
    assert!(matches!(
        target.group_recovery_source(
            &group_id,
            &admin.self_id(),
            &admin.own_recovery_key_hash(&group_id).unwrap()
        ),
        Err(EngineError::NotGroupAdmin { .. })
    ));
    assert_ne!(sibling.own_leaf_index(&group_id).unwrap(), admin_leaf);
}

#[tokio::test]
async fn member_recovery_failed_send() {
    let (mut admin, storage, mut target, _, group_id, target_storage) =
        member_recovery_fixture().await;
    let source = admin
        .group_recovery_source(
            &group_id,
            &target.self_id(),
            &target.own_recovery_key_hash(&group_id).unwrap(),
        )
        .unwrap();
    let members = admin.members(&group_id).unwrap();
    let fresh = target.fresh_key_package().await.unwrap();
    let intent = SendIntent::RecoverMembers {
        group_id: group_id.clone(),
        members: vec![signed_member_recovery(
            &target_storage,
            &group_id,
            &admin.self_id(),
            &target.self_id(),
            source.clone(),
            fresh,
        )],
    };
    let SendResult::GroupEvolution { pending, .. } = admin.send(intent).await.unwrap() else {
        panic!("recovery evolution")
    };
    admin.publish_failed(pending).await.unwrap();
    assert_eq!(admin.members(&group_id).unwrap(), members);
    assert_eq!(admin.epoch(&group_id).unwrap(), source.epoch);
    assert_eq!(
        admin
            .group_recovery_source(
                &group_id,
                &target.self_id(),
                &target.own_recovery_key_hash(&group_id).unwrap()
            )
            .unwrap(),
        source
    );
    assert!(admin.outstanding_sent_welcomes().unwrap().is_empty());
    let (group, _) = load_group_and_signer(&storage, &admin.self_id(), &group_id);
    assert!(group.pending_commit().is_none());
    assert!(
        storage
            .list_own_commit_intents(Some(&group_id))
            .unwrap()
            .is_empty(),
        "recovery grants must not be blindly reissued"
    );
}

/// Account activity ignores sibling-only changes; device effects still terminate the departing copy.
#[tokio::test]
async fn sibling_device_membership_preserves_activity_targets() {
    use cgka_traits::engine::{GroupEvent, GroupStateChange};

    for voluntary_leave in [false, true] {
        let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
        // Use current-profile proofs and independent stores: duplicate signature
        // keys are forbidden, but distinct devices may authenticate the same account.
        let current_device = |label: &[u8]| {
            EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
                .identity(pad32(label))
                .account_identity_proof_signer(proof_signer(label))
                .feature_registry(selfremove_registry())
                .peeler(Box::new(MockPeeler))
                .convergence_clock(std::sync::Arc::new(clock.clone()))
                .build()
                .unwrap()
        };
        let mut alice = current_device(b"alice");
        let mut bob = current_device(b"bob");
        let mut bob_sibling = current_device(b"bob");
        assert_eq!(bob.self_id(), bob_sibling.self_id());
        let bob_kp = bob.fresh_key_package().await.unwrap();
        let (group_id, created) = alice
            .create_group(CreateGroupRequest {
                name: "siblings".into(),
                description: "".into(),
                members: vec![bob_kp],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            panic!("current-profile founding group")
        };
        let mut welcomes = seal_and_bind(&mut alice, &welcomes);
        join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
        alice.drain_events();
        bob.drain_events();

        let target = |events: Vec<GroupEvent>, expected: &GroupStateChange, actor: &MemberId| {
            let rows: Vec<_> = events
                .iter()
                .filter_map(|event| match event {
                    GroupEvent::GroupStateChanged {
                        group_id: event_group,
                        epoch,
                        actor: event_actor,
                        change,
                        origin_commit_id,
                    } if change == expected => {
                        assert_eq!(event_group, &group_id);
                        assert_eq!(event_actor.as_ref(), Some(actor));
                        assert!(origin_commit_id.is_some());
                        Some(
                            cgka_traits::app_event::group_system_canonical_id(
                                event_group,
                                epoch.0,
                                event_actor.as_ref(),
                                change,
                            )
                            .unwrap(),
                        )
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(rows.len(), 1, "one shared activity: {events:?}");
            rows.into_iter().next().unwrap()
        };
        let kp = bob_sibling.fresh_key_package().await.unwrap();
        let SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } = alice
            .send(SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![kp],
                initial_admins: vec![],
            })
            .await
            .unwrap()
        else {
            panic!("sibling-device invitation")
        };
        let mut welcomes = seal_and_bind(&mut alice, &welcomes);
        alice.confirm_published(pending).await.unwrap();
        join_raw(&mut bob_sibling, welcomes.remove(0))
            .await
            .unwrap();
        bob.ingest(route_group_commit(msg, &group_id))
            .await
            .unwrap();
        converge_buffered_commit(&mut bob, &group_id);
        let added = GroupStateChange::MemberAdded {
            member: bob.self_id(),
        };
        for events in [alice.drain_events(), bob.drain_events()] {
            assert!(!events.iter().any(|event| matches!(event, GroupEvent::GroupStateChanged { change, .. } if change == &added)), "a sibling invitation is not an account arrival: {events:?}");
        }

        if !voluntary_leave {
            let SendResult::GroupEvolution { msg, pending, .. } = alice
                .send(SendIntent::RemoveMembers {
                    group_id: group_id.clone(),
                    members: vec![bob.self_id()],
                })
                .await
                .unwrap()
            else {
                panic!("remove both account leaves")
            };
            alice.confirm_published(pending).await.unwrap();
            bob.ingest(route_group_commit(msg, &group_id))
                .await
                .unwrap();
            converge_buffered_commit(&mut bob, &group_id);
            let removed = GroupStateChange::MemberRemoved {
                member: bob.self_id(),
            };
            assert_eq!(
                target(alice.drain_events(), &removed, &alice.self_id()),
                target(bob.drain_events(), &removed, &alice.self_id()),
            );
            continue;
        }

        bob_sibling.drain_events();
        let SendResult::Proposal { msg } = bob_sibling
            .send(SendIntent::Leave {
                group_id: group_id.clone(),
            })
            .await
            .unwrap()
        else {
            panic!("sibling-device SelfRemove")
        };
        let proposal = route_group_commit(msg, &group_id);
        bob.ingest(proposal.clone()).await.unwrap();
        alice.ingest(proposal).await.unwrap();
        advance_selfremove_auto_commit(&mut alice, &group_id, &clock).await;
        let mut publications = alice.drain_auto_publish();
        assert_eq!(publications.len(), 1);
        let publication = publications.remove(0);
        assert!(
            alice
                .members(&group_id)
                .unwrap()
                .iter()
                .any(|member| member.id == bob.self_id()),
            "pending sibling SelfRemove keeps the account's surviving leaf"
        );
        alice.confirm_published(publication.pending).await.unwrap();
        bob_sibling
            .ingest(route_group_commit(publication.msg.clone(), &group_id))
            .await
            .unwrap();
        converge_buffered_commit(&mut bob_sibling, &group_id);
        assert!(bob_sibling.group_record(&group_id).unwrap().removed);
        assert!(
            bob_sibling
                .drain_events()
                .iter()
                .any(|event| matches!(event, GroupEvent::LocalGroupCopyTerminated { .. }))
        );
        bob.ingest(route_group_commit(publication.msg, &group_id))
            .await
            .unwrap();
        converge_buffered_commit(&mut bob, &group_id);
        let left = GroupStateChange::MemberLeft {
            member: bob.self_id(),
        };
        for events in [alice.drain_events(), bob.drain_events()] {
            assert!(!events.iter().any(|event| matches!(event, GroupEvent::GroupStateChanged { change, .. } if change == &left)), "a sibling departure is not an account departure: {events:?}");
        }
        // The departure names the account, while its other device remains a member.
        let members = bob.members(&group_id).unwrap();
        assert_eq!(members.len(), 2);
        assert!(members.iter().any(|member| member.id == bob.self_id()));
    }
}

fn current_device_on(label: &[u8], storage: SqliteAccountStorage) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .identity(pad32(label))
        .account_identity_proof_signer(proof_signer(label))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap()
}

/// A group in which bob's account holds two leaves: `bob` and `bob_sibling`
/// are distinct devices of that account. Carol is a co-admin whose storage
/// authors the single-leaf Remove MDK has no intent for.
struct TwoDeviceAccountGroup {
    alice: Engine<SqliteAccountStorage>,
    bob: Engine<SqliteAccountStorage>,
    bob_sibling: Engine<SqliteAccountStorage>,
    bob_sibling_storage: SqliteAccountStorage,
    carol: Engine<SqliteAccountStorage>,
    carol_storage: SqliteAccountStorage,
    group_id: GroupId,
}

async fn two_device_account_group() -> TwoDeviceAccountGroup {
    let mut alice = current_device_on(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
    );
    let mut bob = current_device_on(b"bob", SqliteAccountStorage::in_memory_for_test().unwrap());
    let bob_sibling_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob_sibling = current_device_on(b"bob", bob_sibling_storage.clone());
    let carol_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut carol = current_device_on(b"carol", carol_storage.clone());
    // One invitee per Welcome: the mock peeler names a Welcome by its bytes.
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "two-device account".into(),
            description: "".into(),
            members: vec![carol.fresh_key_package().await.unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![carol.self_id()],
        })
        .await
        .unwrap();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("current-profile founding group")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    join_raw(&mut carol, welcomes.remove(0)).await.unwrap();

    let mut joined = vec![&mut carol];
    for device in [&mut bob, &mut bob_sibling] {
        let SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } = alice
            .send(SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![device.fresh_key_package().await.unwrap()],
                initial_admins: vec![],
            })
            .await
            .unwrap()
        else {
            panic!("device invitation")
        };
        let mut welcomes = seal_and_bind(&mut alice, &welcomes);
        alice.confirm_published(pending).await.unwrap();
        join_raw(device, welcomes.remove(0)).await.unwrap();
        for member in &mut joined {
            member
                .ingest(route_group_commit(msg.clone(), &group_id))
                .await
                .unwrap();
            converge_buffered_commit(member, &group_id);
        }
        joined.push(device);
    }
    drop(joined);
    for device in [&mut alice, &mut bob, &mut bob_sibling, &mut carol] {
        assert_eq!(device.members(&group_id).unwrap().len(), 4);
        device.drain_events();
    }
    TwoDeviceAccountGroup {
        alice,
        bob,
        bob_sibling,
        bob_sibling_storage,
        carol,
        carol_storage,
        group_id,
    }
}

/// Raw OpenMLS Remove of exactly `leaves`, which may be part of an account.
fn raw_remove_leaves_commit(
    storage: &SqliteAccountStorage,
    sender: &MemberId,
    group_id: &GroupId,
    leaves: &[u32],
) -> TransportMessage {
    let (mut mls_group, signer) = load_group_and_signer(storage, sender, group_id);
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let leaves: Vec<_> = leaves
        .iter()
        .copied()
        .map(openmls::prelude::LeafNodeIndex::new)
        .collect();
    let (commit, _welcome, _group_info) = mls_group
        .remove_members(&provider, &signer, &leaves)
        .expect("raw OpenMLS leaf remove commit");
    let payload = commit
        .tls_serialize_detached()
        .expect("serialize raw remove commit");
    TransportMessage {
        id: hash_id(&payload),
        payload,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("raw-openmls-leaf-remove".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
    }
}

/// Carol removes only `bob_sibling`'s leaf; alice, bob and the removed device apply it.
async fn remove_sibling_leaf(fixture: &mut TwoDeviceAccountGroup) -> u32 {
    let group_id = fixture.group_id.clone();
    let sibling_leaf = fixture.bob_sibling.own_leaf_index(&group_id).unwrap();
    assert_ne!(sibling_leaf, fixture.bob.own_leaf_index(&group_id).unwrap());
    let commit = raw_remove_leaves_commit(
        &fixture.carol_storage,
        &fixture.carol.self_id(),
        &group_id,
        &[sibling_leaf],
    );
    for device in [
        &mut fixture.alice,
        &mut fixture.bob,
        &mut fixture.bob_sibling,
    ] {
        device.ingest(commit.clone()).await.unwrap();
        converge_buffered_commit(device, &group_id);
    }
    sibling_leaf
}

/// `account_listed`: whether the removal left another leaf of the account,
/// which the removed copy still lists (mdk#2628 D62).
fn realized_removal(
    engine: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    account_listed: bool,
) {
    use cgka_traits::engine::GroupEvent;

    assert!(engine.group_record(group_id).unwrap().removed);
    let events = engine.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            GroupEvent::LocalGroupCopyTerminated {
                voluntary: false,
                ..
            }
        )),
        "the removed device terminates its copy: {events:?}"
    );
    let facts = engine.group_authority(group_id).unwrap().facts;
    assert!(!facts.is_member);
    assert_eq!(facts.account_listed, account_listed);
}

/// An admin's Remove of one of an account's two leaves is a device removal:
/// that device realizes it, its sibling stays a member and reports no
/// departure, and other members still see the account.
#[tokio::test]
async fn removing_one_device_leaf_terminates_only_that_device() {
    use cgka_traits::engine::GroupEvent;

    let mut fixture = two_device_account_group().await;
    let sibling_leaf = remove_sibling_leaf(&mut fixture).await;
    let TwoDeviceAccountGroup {
        mut alice,
        mut bob,
        mut bob_sibling,
        group_id,
        ..
    } = fixture;
    let bob_id = bob.self_id();

    realized_removal(&mut bob_sibling, &group_id, true);

    let bob_events = bob.drain_events();
    assert!(
        !emits_departure_of(&bob_events, &bob_id),
        "a device removal is not an account departure: {bob_events:?}"
    );
    assert!(
        !bob_events
            .iter()
            .any(|event| matches!(event, GroupEvent::LocalGroupCopyTerminated { .. })),
        "the sibling's removal leaves this copy alone: {bob_events:?}"
    );
    let facts = bob.group_authority(&group_id).unwrap().facts;
    assert!(facts.is_member && !facts.removed);
    assert!(
        bob.canonical_group_membership(&group_id)
            .unwrap()
            .local_leaf_active
    );

    let alice_events = alice.drain_events();
    assert!(!emits_departure_of(&alice_events, &bob_id));
    assert!(
        alice_events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupMemberLeavesRemoved { leaves, departed_members, .. }
                if leaves.iter().map(|leaf| leaf.leaf_index).eq([sibling_leaf])
                    && departed_members.is_empty()
        )),
        "one device destination left, no account did: {alice_events:?}"
    );
    for engine in [&alice, &bob] {
        let members = engine.members(&group_id).unwrap();
        assert_eq!(members.len(), 3);
        assert!(members.iter().any(|member| member.id == bob_id));
    }

    // The surviving device keeps sending to the group.
    let routed = post_eviction_app_message(&mut bob, &group_id, b"still here").await;
    alice.ingest(routed).await.unwrap();
    assert!(alice.drain_events().iter().any(|event| matches!(
        event,
        GroupEvent::MessageReceived { sender, .. } if sender == &bob_id
    )));
}

/// A removed device whose account still has a leaf joins a re-add Welcome
/// directly: its discarded copy has no active leaf, so the Welcome is not a
/// rival branch needing the recipient's confirmation.
#[tokio::test]
async fn removed_device_rejoins_without_confirmation_while_its_sibling_stays() {
    let mut fixture = two_device_account_group().await;
    remove_sibling_leaf(&mut fixture).await;
    let TwoDeviceAccountGroup {
        mut alice,
        mut bob_sibling,
        group_id,
        ..
    } = fixture;
    realized_removal(&mut bob_sibling, &group_id, true);

    let SendResult::GroupEvolution {
        pending, welcomes, ..
    } = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_sibling.fresh_key_package().await.unwrap()],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    else {
        panic!("re-add the removed device")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    assert_eq!(
        join_raw(&mut bob_sibling, welcomes.remove(0))
            .await
            .unwrap(),
        group_id
    );
    assert!(!bob_sibling.group_record(&group_id).unwrap().removed);
    assert!(
        bob_sibling
            .group_authority(&group_id)
            .unwrap()
            .facts
            .is_member
    );
}

/// A removed device's copy keeps no leave request through its account's
/// surviving leaf: once its removal is realized, reopening drops the request.
/// Before realization (the silent-eviction window) the request stays, as it
/// does for an account with one device, so realization can still attribute
/// the departure as a leave.
#[tokio::test]
async fn removed_device_copy_drops_its_leave_request_through_its_sibling_leaf() {
    let mut fixture = two_device_account_group().await;
    remove_sibling_leaf(&mut fixture).await;
    let TwoDeviceAccountGroup {
        bob,
        mut bob_sibling,
        bob_sibling_storage,
        group_id,
        ..
    } = fixture;
    realized_removal(&mut bob_sibling, &group_id, true);
    drop(bob_sibling);
    let realized = bob_sibling_storage.get_group(&group_id).unwrap();
    assert!(
        realized
            .members
            .iter()
            .any(|member| member.id == bob.self_id()),
        "the sibling's leaf keeps the account on the removed copy's roster"
    );

    let reopen_with_leave_request = |removed: bool| {
        let mut record = realized.clone();
        record.removed = removed;
        bob_sibling_storage.put_group(&record).unwrap();
        bob_sibling_storage
            .put_leave_request(&cgka_traits::storage::LeaveRequest {
                group_id: group_id.clone(),
                requested_at_ms: 1,
                last_proposed_epoch: None,
                blocked: None,
            })
            .unwrap();
        current_device_on(b"bob", bob_sibling_storage.clone())
            .hydrate_all_stored_groups()
            .unwrap();
        bob_sibling_storage.leave_request(&group_id).unwrap()
    };
    assert!(
        reopen_with_leave_request(false).is_some(),
        "realization still owes the silent-eviction copy its leave"
    );
    assert!(
        reopen_with_leave_request(true).is_none(),
        "a realized removal drops a leave request this device can never send"
    );
}

/// Removing an account removes every one of its leaves in one Commit, and
/// each of its devices realizes the removal.
#[tokio::test]
async fn removing_an_account_removes_every_device_leaf_in_one_commit() {
    use cgka_traits::engine::GroupEvent;

    let TwoDeviceAccountGroup {
        mut alice,
        mut bob,
        mut bob_sibling,
        mut carol,
        group_id,
        ..
    } = two_device_account_group().await;
    let bob_id = bob.self_id();
    let mut bob_leaves = vec![
        bob.own_leaf_index(&group_id).unwrap(),
        bob_sibling.own_leaf_index(&group_id).unwrap(),
    ];
    bob_leaves.sort_unstable();

    let SendResult::GroupEvolution { msg, pending, .. } = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob_id.clone()],
        })
        .await
        .unwrap()
    else {
        panic!("remove the account")
    };
    alice.confirm_published(pending).await.unwrap();
    let account_removal = |events: &[GroupEvent]| {
        events.iter().any(|event| matches!(
            event,
            GroupEvent::GroupMemberLeavesRemoved { leaves, departed_members, .. }
                if {
                    let mut removed: Vec<_> = leaves.iter().map(|leaf| leaf.leaf_index).collect();
                    removed.sort_unstable();
                    removed == bob_leaves && departed_members == &vec![bob_id.clone()]
                }
        )) && emits_removed_of(events, &bob_id)
    };
    let alice_events = alice.drain_events();
    assert!(account_removal(&alice_events), "{alice_events:?}");
    assert!(
        !alice
            .members(&group_id)
            .unwrap()
            .iter()
            .any(|member| member.id == bob_id)
    );

    let routed = route_group_commit(msg, &group_id);
    carol.ingest(routed.clone()).await.unwrap();
    converge_buffered_commit(&mut carol, &group_id);
    let carol_events = carol.drain_events();
    assert!(account_removal(&carol_events), "{carol_events:?}");
    for device in [&mut bob, &mut bob_sibling] {
        device.ingest(routed.clone()).await.unwrap();
        converge_buffered_commit(device, &group_id);
        realized_removal(device, &group_id, false);
    }
}

#[tokio::test]
async fn invite_adds_third_member_and_advances_epoch() {
    let (mut alice, alice_storage) = build_with_storage(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let (mut carol, carol_storage) = build_with_storage(b"carol");

    // Create a(lice)+b(ob) group.
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create_result) = alice
        .create_group(CreateGroupRequest {
            name: "test".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    let pending = match &create_result {
        SendResult::GroupCreated { pending, .. } => *pending,
        _ => unreachable!(),
    };
    let welcome_for_bob = match create_result {
        SendResult::GroupCreated { welcomes, .. } => seal_and_bind(&mut alice, &welcomes).remove(0),
        _ => unreachable!(),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    let joined = checked_committed_roster(&bob, &bob_storage, &group_id);
    assert_eq!(joined.members.ids().len(), 2);

    // Now alice invites carol.
    let carol_kp = carol.fresh_key_package().await.unwrap();
    let invite_result = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    let (commit, carol_welcome, inv_pending) = match invite_result {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
        } => (msg, seal_and_bind(&mut alice, &welcomes).remove(0), pending),
        _ => panic!("expected GroupEvolution"),
    };
    assert_eq!(alice.epoch(&group_id).unwrap().0, 2);

    // Alice confirms.
    alice.confirm_published(inv_pending).await.unwrap();

    // Carol joins.
    join_raw(&mut carol, carol_welcome).await.unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap().0, 2);

    // Bob ingests the commit → epoch advances; MemberAdded fires.
    let routed_commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    assert_eq!(bob.epoch(&group_id).unwrap().0, 2);
    let applied = checked_committed_roster(&bob, &bob_storage, &group_id);
    assert!(applied.revision > joined.revision);

    let events = bob.drain_events();
    let has_epoch_change = events.iter().any(|e| {
        matches!(
            e,
            cgka_traits::engine::GroupEvent::EpochChanged {
                from: cgka_traits::EpochId(1),
                to: cgka_traits::EpochId(2),
                ..
            }
        )
    });
    assert!(
        has_epoch_change,
        "bob should see EpochChanged; events: {events:?}"
    );

    // All three engines converge.
    assert_eq!(alice.members(&group_id).unwrap().len(), 3);
    assert_eq!(bob.members(&group_id).unwrap().len(), 3);
    assert_eq!(carol.members(&group_id).unwrap().len(), 3);
    for (engine, storage) in [
        (&alice, &alice_storage),
        (&bob, &bob_storage),
        (&carol, &carol_storage),
    ] {
        let roster = checked_committed_roster(engine, storage, &group_id);
        assert_eq!(roster.members.ids().len(), 3);
    }
}

/// Inviting several devices of one account projects one roster entry per added
/// leaf while the Commit awaits publication, the same roster as after confirm.
#[tokio::test]
async fn invite_of_several_devices_projects_every_leaf_while_pending() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol_phone = build_client(b"carol");
    let mut carol_laptop = build_client(b"carol");
    let (group_id, create_result) = alice
        .create_group(CreateGroupRequest {
            name: "test".into(),
            description: "".into(),
            members: vec![bob.fresh_key_package().await.unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = create_result else {
        panic!("expected GroupCreated")
    };
    alice.confirm_published(pending).await.unwrap();

    let invite_result = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![
                carol_phone.fresh_key_package().await.unwrap(),
                carol_laptop.fresh_key_package().await.unwrap(),
            ],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupEvolution {
        welcomes, pending, ..
    } = invite_result
    else {
        panic!("expected GroupEvolution")
    };
    assert_eq!(welcomes.len(), 2);
    let carol = MemberId::new(pad32(b"carol"));
    let carol_leaves = |engine: &Engine<SqliteAccountStorage>| {
        engine
            .members(&group_id)
            .unwrap()
            .iter()
            .filter(|member| member.id == carol)
            .map(|member| member.credential.clone())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let pending_leaves = carol_leaves(&alice);
    assert_eq!(pending_leaves.len(), 2);
    assert_eq!(alice.members(&group_id).unwrap().len(), 4);

    alice.confirm_published(pending).await.unwrap();
    assert_eq!(carol_leaves(&alice), pending_leaves);
    assert_eq!(alice.members(&group_id).unwrap().len(), 4);
}

/// An invite leaves out packages from devices already in the group, and a
/// second package from one device, instead of failing the Commit on their
/// repeated signature keys. An invite with nothing left to add still fails.
#[tokio::test]
async fn invite_adds_only_devices_not_already_in_the_group() {
    let mut alice = build_client(b"alice");
    let mut bob_phone = build_client(b"bob");
    let mut bob_laptop = build_client(b"bob");
    let (group_id, create_result) = alice
        .create_group(CreateGroupRequest {
            name: "test".into(),
            description: "".into(),
            members: vec![bob_phone.fresh_key_package().await.unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, .. } = create_result else {
        panic!("expected GroupCreated")
    };
    alice.confirm_published(pending).await.unwrap();
    let epoch = alice.epoch(&group_id).unwrap();

    let nothing_to_add = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_phone.fresh_key_package().await.unwrap()],
            initial_admins: vec![],
        })
        .await;
    assert!(
        matches!(nothing_to_add, Err(EngineError::Other(ref reason)) if reason == "the invite adds no device: each one is already in the group"),
        "got {nothing_to_add:?}"
    );
    assert_eq!(alice.epoch(&group_id).unwrap(), epoch);
    assert_eq!(alice.members(&group_id).unwrap().len(), 2);

    let laptop_key_package = bob_laptop.fresh_key_package().await.unwrap();
    let invite_result = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![
                bob_phone.fresh_key_package().await.unwrap(),
                laptop_key_package.clone(),
                bob_laptop.fresh_key_package().await.unwrap(),
            ],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupEvolution {
        welcomes, pending, ..
    } = invite_result
    else {
        panic!("expected GroupEvolution")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    assert_eq!(welcomes.len(), 1);
    alice.confirm_published(pending).await.unwrap();
    assert_eq!(alice.members(&group_id).unwrap().len(), 3);
    join_raw(&mut bob_laptop, welcomes.remove(0)).await.unwrap();
    assert_eq!(bob_laptop.members(&group_id).unwrap().len(), 3);
}

/// mdk#1298: inviting a member as admin is one GroupEvolution, one epoch
/// bump, and the invitee is an admin after confirm — not invite then promote.
#[tokio::test]
async fn invite_with_initial_admin_grants_admin_in_the_invite_commit() {
    let mut alice = build_client(b"invite-admin-alice");
    let mut bob = build_client(b"invite-admin-bob");
    let mut carol = build_client(b"invite-admin-carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create_result) = alice
        .create_group(CreateGroupRequest {
            name: "invite-with-admin".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, create_pending) = match create_result {
        SendResult::GroupCreated { welcomes, pending } => {
            (seal_and_bind(&mut alice, &welcomes).remove(0), pending)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    alice.confirm_published(create_pending).await.unwrap();
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    let epoch_before_invite = alice.epoch(&group_id).unwrap();
    let alice_admin: [u8; 32] = alice
        .self_id()
        .as_slice()
        .try_into()
        .expect("alice identity is 32 bytes");
    assert_eq!(alice.admin_pubkeys(&group_id).unwrap(), vec![alice_admin]);

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let invite_result = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![carol.self_id()],
        })
        .await
        .unwrap();
    let (commit, carol_welcome, inv_pending) = match invite_result {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
        } => (msg, seal_and_bind(&mut alice, &welcomes).remove(0), pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    assert_eq!(
        alice.epoch(&group_id).unwrap().0,
        epoch_before_invite.0.saturating_add(1),
        "invite-with-admin must be a single epoch transition"
    );

    alice.confirm_published(inv_pending).await.unwrap();
    let carol_admin: [u8; 32] = carol
        .self_id()
        .as_slice()
        .try_into()
        .expect("carol identity is 32 bytes");
    let mut expected_admins = vec![alice_admin, carol_admin];
    expected_admins.sort();
    let mut alice_admins = alice.admin_pubkeys(&group_id).unwrap();
    alice_admins.sort();
    assert_eq!(
        alice_admins, expected_admins,
        "carol must be an admin after the invite commit confirms"
    );
    let events = alice.drain_events();
    assert!(
        events.iter().any(|event| {
            matches!(
                event,
                cgka_traits::engine::GroupEvent::GroupStateChanged {
                    change: cgka_traits::engine::GroupStateChange::AdminAdded { member },
                    ..
                } if member == &carol.self_id()
            )
        }),
        "confirm should emit AdminAdded for the invited admin; events: {events:?}"
    );

    join_raw(&mut carol, carol_welcome).await.unwrap();
    let mut carol_admins = carol.admin_pubkeys(&group_id).unwrap();
    carol_admins.sort();
    assert_eq!(carol_admins, expected_admins);

    let routed_commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap()
    );
    let mut bob_admins = bob.admin_pubkeys(&group_id).unwrap();
    bob_admins.sort();
    assert_eq!(bob_admins, expected_admins);
    assert_eq!(alice.members(&group_id).unwrap().len(), 3);
    assert_eq!(bob.members(&group_id).unwrap().len(), 3);
    assert_eq!(carol.members(&group_id).unwrap().len(), 3);
}

#[tokio::test]
async fn invite_rejects_initial_admin_who_is_not_an_invitee() {
    let mut alice = build_client(b"invite-admin-reject-alice");
    let mut bob = build_client(b"invite-admin-reject-bob");
    let mut carol = build_client(b"invite-admin-reject-carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create_result) = alice
        .create_group(CreateGroupRequest {
            name: "invite-admin-reject".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let pending = match create_result {
        SendResult::GroupCreated { pending, .. } => pending,
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let err = alice
        .send(SendIntent::Invite {
            group_id,
            key_packages: vec![carol_kp],
            initial_admins: vec![bob.self_id()],
        })
        .await
        .expect_err("existing member who is not an invitee cannot be an invite initial admin");
    assert!(
        matches!(err, EngineError::Other(ref message) if message.contains("invited members")),
        "expected invited-members coupling error, got {err:?}"
    );
}

#[tokio::test]
async fn strict_cutover_rejects_inbound_adds_to_legacy_groups_during_convergence() {
    let mut alice = build_client(b"strict-inbound-alice");
    let (mut bob, bob_storage) = build_with_storage(b"strict-inbound-bob");
    let mut carol = build_client(b"strict-inbound-carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "frozen legacy membership".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome, pending) = match created {
        SendResult::GroupCreated { welcomes, pending } => {
            (seal_and_bind(&mut alice, &welcomes).remove(0), pending)
        }
        other => panic!("expected legacy GroupCreated, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcome).await.unwrap();
    drop(bob);

    let mut bob = EngineBuilder::new(bob_storage)
        .identity(pad32(b"strict-inbound-bob"))
        .account_identity_proof_signer(proof_signer(b"strict-inbound-bob"))
        .feature_registry(selfremove_registry())
        .protocol_profile(ProtocolProfile::Current)
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    bob.hydrate_all_stored_groups().unwrap();
    assert_eq!(
        bob.group_record(&group_id).unwrap().protocol_profile,
        ProtocolProfile::Legacy
    );
    let frozen_epoch = bob.epoch(&group_id).unwrap();
    let frozen_members = bob.members(&group_id).unwrap();
    let precursor = alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("legacy update before Add".into()),
            description: None,
        })
        .await
        .expect("non-membership changes remain allowed in a legacy group");
    let (precursor_commit, precursor_pending) = match precursor {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected precursor GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(precursor_pending).await.unwrap();

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let invited = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (commit, pending) = match invited {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected legacy GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();

    let routed_commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Buffered { .. }),
        "expected buffered legacy Add commit, got {outcome:?}"
    );
    let routed_precursor = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..precursor_commit
    };
    let outcome = bob.ingest(routed_precursor).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));

    let convergence = bob
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("strict cutover should reject the branch without failing convergence");
    assert_eq!(convergence.convergence_status, ConvergenceStatus::Settled);
    assert_eq!(
        bob.epoch(&group_id).unwrap().0,
        frozen_epoch.0.saturating_add(1)
    );
    assert_eq!(bob.members(&group_id).unwrap(), frozen_members);
    assert!(
        convergence
            .dropped_messages
            .iter()
            .any(|drop| {
                drop.kind == cgka_engine::canonicalization::MessageKind::Commit
                    && drop.reason
                        == cgka_engine::canonicalization::DroppedMessageReason::InvalidAgainstCandidateState
            }),
        "legacy Add commit must be terminally rejected: {convergence:?}"
    );
}

#[tokio::test]
async fn strict_cutover_add_replay_retires_raw_and_content_rows() {
    let (mut alice, alice_storage) = build_with_storage(b"strict-replay-alice");
    let (mut bob, bob_storage) = build_with_storage(b"strict-replay-bob");
    let mut carol = build_client(b"strict-replay-carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "frozen replay membership".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id().clone()],
        })
        .await
        .unwrap();
    let (welcome, create_pending) = match created {
        SendResult::GroupCreated { welcomes, pending } => {
            (seal_and_bind(&mut alice, &welcomes).remove(0), pending)
        }
        other => panic!("expected legacy GroupCreated, got {other:?}"),
    };
    alice.confirm_published(create_pending).await.unwrap();
    join_raw(&mut bob, welcome).await.unwrap();
    drop(bob);

    let mut bob = EngineBuilder::new(bob_storage.clone())
        .identity(pad32(b"strict-replay-bob"))
        .account_identity_proof_signer(proof_signer(b"strict-replay-bob"))
        .feature_registry(selfremove_registry())
        .protocol_profile(ProtocolProfile::Current)
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    bob.hydrate_all_stored_groups().unwrap();

    let local_pending = match bob
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("pending local change".into()),
            description: None,
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        other => panic!("expected pending non-membership update, got {other:?}"),
    };

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let add_proposal =
        add_proposal_from_member(&alice_storage, &alice.self_id(), &group_id, &carol_kp);
    let raw_id = add_proposal.id.clone();
    let content_id = content_id(&add_proposal);

    let buffered = bob.ingest(add_proposal).await.unwrap();
    assert!(matches!(buffered, IngestOutcome::Buffered { .. }));
    assert_eq!(
        bob_storage.get_message(&raw_id).unwrap().state,
        MessageState::Retryable
    );

    bob.publish_failed(local_pending).await.unwrap();
    assert_eq!(
        bob_storage.get_message(&raw_id).unwrap().state,
        MessageState::Failed,
        "strict-cutover replay must retire the raw transport row"
    );
    assert_eq!(
        bob_storage.get_message(&content_id).unwrap().state,
        MessageState::Failed,
        "strict-cutover replay must terminalize the content-derived row"
    );
    assert_eq!(bob.members(&group_id).unwrap().len(), 2);
}

#[tokio::test]
async fn strict_cutover_replay_rejects_standalone_legacy_add_proposal_with_direct_parity() {
    let (mut alice, alice_storage) = build_with_storage(b"strict-standalone-alice");
    let (mut bob, bob_storage) = build_with_storage(b"strict-standalone-bob");
    let mut carol = build_client(b"strict-standalone-carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "strict standalone replay parity".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id().clone()],
        })
        .await
        .unwrap();
    let (welcome, create_pending) = match created {
        SendResult::GroupCreated { welcomes, pending } => {
            (seal_and_bind(&mut alice, &welcomes).remove(0), pending)
        }
        other => panic!("expected legacy GroupCreated, got {other:?}"),
    };
    alice.confirm_published(create_pending).await.unwrap();
    join_raw(&mut bob, welcome).await.unwrap();
    drop(bob);

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let add_proposal =
        add_proposal_from_member(&alice_storage, &alice.self_id(), &group_id, &carol_kp);
    let proposal_epoch = bob_storage.get_group(&group_id).unwrap().epoch;
    let proposal_hex = hex::encode(add_proposal.id.as_slice());
    bob_storage
        .put_message(&MessageRecord {
            id: add_proposal.id.clone(),
            group_id: group_id.clone(),
            epoch: proposal_epoch,
            state: MessageState::ConvergenceDeferred,
            payload: StoredMessagePayload::openmls_wire(add_proposal.clone())
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();

    let audit_dir = tempfile::TempDir::new().unwrap();
    let audit_path = audit_dir.path().join("audit.jsonl");
    let recorder =
        marmot_forensics::JsonlRecorder::open(&audit_path, "bob-standalone-parity".into()).unwrap();
    let mut bob = EngineBuilder::new(bob_storage.clone())
        .identity(pad32(b"strict-standalone-bob"))
        .account_identity_proof_signer(proof_signer(b"strict-standalone-bob"))
        .feature_registry(selfremove_registry())
        .protocol_profile(ProtocolProfile::Current)
        .peeler(Box::new(MockPeeler))
        .recorder(Box::new(recorder))
        .build()
        .unwrap();
    bob.hydrate_all_stored_groups().unwrap();

    // Advance Alice 1 -> 2 (`c1`, withheld from Bob) and 2 -> 3 (`c2`, delivered to Bob) so
    // Bob opens a genuine convergence pass starting at epoch 1 where no epoch-1 commit exists
    // (`seen_paths.len() == 1`), exercising standalone proposal screening at `starting_epoch`.
    let c1_pending = match alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("withheld epoch 1->2".into()),
            description: None,
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        other => panic!("expected withheld GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(c1_pending).await.unwrap();
    let (c2, c2_pending) = match alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("delivered epoch 2->3".into()),
            description: None,
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => (
            TransportMessage {
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: group_id.as_slice().to_vec(),
                },
                ..msg
            },
            pending,
        ),
        other => panic!("expected delivered GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(c2_pending).await.unwrap();
    assert!(matches!(
        bob.ingest(c2).await.unwrap(),
        IngestOutcome::Buffered { .. }
    ));

    let convergence = bob
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .expect("standalone legacy Add replay must reject cleanly under strict cutover");
    assert!(
        convergence.dropped_messages.iter().any(|drop| {
            drop.message_id == proposal_hex
                && drop.kind == cgka_engine::canonicalization::MessageKind::Proposal
                && drop.reason
                    == cgka_engine::canonicalization::DroppedMessageReason::UnsupportedPolicy
                && drop.rejection_category
                    == Some(cgka_traits::ingest::ProposalRejectionCategory::UnsupportedProposal)
        }),
        "expected typed UnsupportedProposal drop in convergence result: {convergence:?}"
    );
    assert_eq!(
        bob_storage.get_message(&add_proposal.id).unwrap().state,
        MessageState::Failed,
        "standalone strict-cutover Add proposal must terminalize as Failed (matching direct ingest)"
    );
    assert_eq!(bob.members(&group_id).unwrap().len(), 2);

    drop(bob);
    let audit_events: Vec<marmot_forensics::AuditEvent> = std::fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        audit_events.iter().any(|event| matches!(
            &event.kind,
            marmot_forensics::AuditEventKind::Rejection { msg_id, reason }
                if msg_id == &proposal_hex && reason == "unsupported_proposal"
        )),
        "expected audit Rejection(unsupported_proposal) for standalone Add replay: {audit_events:?}"
    );
}

#[tokio::test]
async fn strict_cutover_rejected_legacy_add_proposal_does_not_poison_valid_sibling_commit() {
    let (mut alice, alice_storage) = build_with_storage(b"strict-sibling-alice");
    let (mut bob, bob_storage) = build_with_storage(b"strict-sibling-bob");
    let (mut dave, _dave_storage) = build_with_storage(b"strict-sibling-dave");
    let mut carol = build_client(b"strict-sibling-carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let dave_kp = dave.fresh_key_package().await.unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "sibling commit survival".into(),
            description: String::new(),
            members: vec![bob_kp, dave_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id().clone(), dave.self_id().clone()],
        })
        .await
        .unwrap();
    let (welcome_bob, welcome_dave, create_pending) = match created {
        SendResult::GroupCreated { welcomes, pending } => {
            let mut sealed = seal_and_bind(&mut alice, &welcomes);
            (sealed.remove(0), sealed.remove(0), pending)
        }
        other => panic!("expected legacy GroupCreated, got {other:?}"),
    };
    alice.confirm_published(create_pending).await.unwrap();
    join_raw(&mut bob, welcome_bob).await.unwrap();
    join_raw(&mut dave, welcome_dave).await.unwrap();

    // Advance all three members from epoch 1 to epoch 2 on Legacy first, then upgrade Bob to
    // strict-cutover Current profile.
    let (c_pre, pre_pending) = match alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("precursor".into()),
            description: None,
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => (
            TransportMessage {
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: group_id.as_slice().to_vec(),
                },
                ..msg
            },
            pending,
        ),
        other => panic!("expected precursor GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(pre_pending).await.unwrap();
    for peer in [&mut bob, &mut dave] {
        assert!(matches!(
            peer.ingest(c_pre.clone()).await.unwrap(),
            IngestOutcome::Buffered { .. }
        ));
        peer.converge_stored_openmls_messages_at(&group_id, 1_000_000)
            .unwrap();
        assert_eq!(
            peer.epoch(&group_id).unwrap(),
            alice.epoch(&group_id).unwrap()
        );
    }
    bob.drain_events();
    drop(bob);

    // At epoch 2: Alice builds a standalone legacy Add proposal for Carol (which sits in Bob's
    // convergence store across the strict-cutover upgrade). Meanwhile Dave publishes valid
    // sibling commit `c_valid` (2 -> 3) and sends an epoch-3 application message (forcing
    // `!can_reuse_materialized` second-pass materialization).
    let carol_kp = carol.fresh_key_package().await.unwrap();
    let add_proposal =
        add_proposal_from_member(&alice_storage, &alice.self_id(), &group_id, &carol_kp);
    let add_proposal_epoch = bob_storage.get_group(&group_id).unwrap().epoch;
    let add_proposal_hex = hex::encode(add_proposal.id.as_slice());
    bob_storage
        .put_message(&MessageRecord {
            id: add_proposal.id.clone(),
            group_id: group_id.clone(),
            epoch: add_proposal_epoch,
            state: MessageState::ConvergenceDeferred,
            payload: StoredMessagePayload::openmls_wire(add_proposal.clone())
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();

    let audit_dir = tempfile::TempDir::new().unwrap();
    let audit_path = audit_dir.path().join("audit.jsonl");
    let recorder =
        marmot_forensics::JsonlRecorder::open(&audit_path, "bob-sibling-cutover".into()).unwrap();
    let mut bob = EngineBuilder::new(bob_storage.clone())
        .identity(pad32(b"strict-sibling-bob"))
        .account_identity_proof_signer(proof_signer(b"strict-sibling-bob"))
        .feature_registry(selfremove_registry())
        .protocol_profile(ProtocolProfile::Current)
        .peeler(Box::new(MockPeeler))
        .recorder(Box::new(recorder))
        .build()
        .unwrap();
    bob.hydrate_all_stored_groups().unwrap();

    let (c_valid, valid_pending) = match dave
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("valid sibling commit".into()),
            description: None,
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => (
            TransportMessage {
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: group_id.as_slice().to_vec(),
                },
                ..msg
            },
            pending,
        ),
        other => panic!("expected valid sibling GroupEvolution, got {other:?}"),
    };
    dave.confirm_published(valid_pending).await.unwrap();

    let app_event = MarmotAppEvent::new(
        hex::encode(dave.self_id().as_slice()),
        1_700_000_123,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "hello at epoch 3",
    );
    let expected_app_payload = app_event.encode().unwrap();
    let app_msg = match dave
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: expected_app_payload.clone(),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    {
        SendResult::ApplicationMessage { msg, .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
        other => panic!("expected ApplicationMessage, got {other:?}"),
    };
    let app_content_id = content_id(&app_msg);

    for msg in [c_valid, app_msg] {
        assert!(matches!(
            bob.ingest(msg).await.unwrap(),
            IngestOutcome::Buffered { .. }
        ));
    }

    let convergence = bob
        .converge_stored_openmls_messages_at(&group_id, 2_000_000)
        .expect("rejected legacy Add proposal must not poison valid sibling commit");
    assert_eq!(convergence.convergence_status, ConvergenceStatus::Settled);
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        cgka_traits::types::EpochId(3),
        "valid sibling commit must win and advance epoch 2 -> 3"
    );
    assert!(
        !bob.members(&group_id)
            .unwrap()
            .iter()
            .any(|member| member.id == carol.self_id()),
        "Carol must not join via rejected legacy Add"
    );
    assert_eq!(
        bob_storage.get_message(&add_proposal.id).unwrap().state,
        MessageState::Failed,
        "legacy Add proposal row must settle as Failed, not EpochInvalidated or ConvergenceDeferred"
    );
    assert!(
        convergence.dropped_messages.iter().any(|drop| {
            drop.message_id == add_proposal_hex
                && drop.kind == cgka_engine::canonicalization::MessageKind::Proposal
                && drop.reason
                    == cgka_engine::canonicalization::DroppedMessageReason::UnsupportedPolicy
                && drop.rejection_category
                    == Some(cgka_traits::ingest::ProposalRejectionCategory::UnsupportedProposal)
        }),
        "expected UnsupportedProposal drop in sibling convergence result: {convergence:?}"
    );
    let events = bob.drain_events();
    assert!(
        events.iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::MessageReceived {
                message_id,
                payload,
                ..
            } if message_id == &app_content_id && payload == &expected_app_payload
        )),
        "pending application message must be delivered past rejected Add proposal: {events:?}"
    );

    drop(bob);
    let audit_events: Vec<marmot_forensics::AuditEvent> = std::fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        audit_events.iter().any(|event| matches!(
            &event.kind,
            marmot_forensics::AuditEventKind::Rejection { msg_id, reason }
                if msg_id == &add_proposal_hex && reason == "unsupported_proposal"
        )),
        "expected audit Rejection(unsupported_proposal) for sibling convergence: {audit_events:?}"
    );
}

#[tokio::test]
async fn invite_rejects_invitee_missing_required_capability() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut stripped = EngineBuilder::new(SqliteAccountStorage::in_memory_for_test().unwrap())
        .legacy_compatibility_profile()
        .identity(pad32(b"stripped"))
        .account_identity_proof_signer(proof_signer(b"stripped"))
        .feature_registry(FeatureRegistry::new())
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    if let SendResult::GroupCreated { pending, .. } = create {
        alice.confirm_published(pending).await.unwrap();
    }

    let stripped_kp = stripped.fresh_key_package().await.unwrap();
    let err = alice
        .send(SendIntent::Invite {
            group_id,
            key_packages: vec![stripped_kp],

            initial_admins: vec![],
        })
        .await
        .err()
        .unwrap();
    assert!(matches!(
        err,
        EngineError::MissingRequiredCapabilities { .. }
    ));
}

#[tokio::test]
async fn admin_remove_members_publishes_commit_and_updates_membership() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "remove".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    let remove = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        })
        .await
        .unwrap();
    let (commit, pending) = match remove {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
        } => {
            assert!(welcomes.is_empty());
            (msg, pending)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    assert_eq!(
        alice.members(&group_id).unwrap().len(),
        2,
        "pending remove should project immediately"
    );

    alice.confirm_published(pending).await.unwrap();
    let alice_events = alice.drain_events();
    assert!(
        emits_removed_of(&alice_events, &bob.self_id()),
        "alice should emit MemberRemoved for bob after confirm; got {alice_events:?}"
    );

    let routed_commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    let outcome = carol.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut carol, &group_id);
    let carol_members = carol.members(&group_id).unwrap();
    assert_eq!(carol_members.len(), 2);
    assert!(
        !carol_members
            .iter()
            .any(|member| member.id == bob.self_id()),
        "carol should converge to a group without bob; got {carol_members:?}"
    );
}

/// Shared setup for the self-eviction realization tests (#376): alice (admin)
/// creates a group with bob, bob joins, alice removes bob and confirms the
/// publish. Returns the engines, bob's storage handle, the group id, and the
/// removal commit routed for group ingestion (NOT yet delivered to bob).
async fn setup_removed_member(
    tag: &[u8],
) -> (
    Engine<SqliteAccountStorage>,
    Engine<SqliteAccountStorage>,
    SqliteAccountStorage,
    GroupId,
    TransportMessage,
) {
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: String::from_utf8_lossy(tag).into_owned(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome_for_bob = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();

    let remove = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        })
        .await
        .unwrap();
    let (commit, pending) = match remove {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    alice.drain_events();

    let routed_commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    (alice, bob, bob_storage, group_id, routed_commit)
}

/// Send a post-eviction application message from `alice` and route it for
/// group ingestion.
async fn post_eviction_app_message(
    alice: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    payload: &[u8],
) -> TransportMessage {
    let payload = app_payload_for(alice, payload);
    let sent = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let msg = match sent {
        SendResult::ApplicationMessage { msg, .. } => msg,
        other => panic!("expected ApplicationMessage, got {other:?}"),
    };
    TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    }
}

/// #376 realization marker: when the removed member applies the removal
/// commit, the local group copy is marked removed alongside the self-removed
/// notification, so later `SelfEvicted` input does not re-notify.
#[tokio::test]
async fn removed_member_applying_removal_commit_marks_local_copy_removed() {
    let (_alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-marks-removed").await;

    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(
        matches!(outcome, IngestOutcome::Buffered { .. }),
        "removal commit enters convergence; got {outcome:?}"
    );
    converge_buffered_commit(&mut bob, &group_id);

    let bob_events = bob.drain_events();
    assert!(
        emits_departure_of(&bob_events, &bob.self_id()),
        "bob should observe his own removal; got {bob_events:?}"
    );
    let record = bob_storage.get_group(&group_id).unwrap();
    assert!(
        record.removed,
        "applying the removal commit must mark the local group copy removed"
    );
    let roster = checked_committed_roster(&bob, &bob_storage, &group_id);
    assert!(!roster.members.ids().contains(&bob.self_id()));
}

/// A copy this device was removed from must stay hydratable — the re-add path
/// (`rejoin_retry`) calls `ensure_hydrated` before it can
/// install a replacement Welcome — so the session-open cheap pass still seeds it.
/// What must differ from a live copy is the forensic trail and the live-member
/// listing: a departed copy's open writes `hydrate_removed_group` where a live
/// copy writes `hydrate_seed_group`, and it is not a group this device is a live
/// member of, so nothing sweeps it for periodic maintenance.
#[tokio::test]
async fn reopened_removed_copy_audits_its_own_reason_and_is_not_a_live_member() {
    let (mut alice, mut bob, bob_storage, removed_group, routed_commit) =
        setup_removed_member(b"removed-copy-hydration").await;
    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &removed_group);
    assert!(
        bob_storage.get_group(&removed_group).unwrap().removed,
        "the fixture must leave bob's copy marked removed"
    );

    // A second group in the same storage that bob is still a member of, so the
    // assertions below separate a departed copy from a live one instead of just
    // describing an empty account.
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (live_group, create) = alice
        .create_group(CreateGroupRequest {
            name: "still a member".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome_for_bob = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    drop(bob);

    let audit_dir = tempfile::TempDir::new().unwrap();
    let audit_path = audit_dir.path().join("audit.jsonl");
    let recorder =
        marmot_forensics::JsonlRecorder::open(&audit_path, "bob-removed-copy".into()).unwrap();
    let mut reopened = EngineBuilder::new(bob_storage.clone())
        .legacy_compatibility_profile()
        .identity(pad32(b"bob"))
        .account_identity_proof_signer(proof_signer(b"bob"))
        .feature_registry(selfremove_registry())
        .peeler(Box::new(MockPeeler))
        .recorder(Box::new(recorder))
        .build()
        .unwrap();
    reopened.hydrate_stable_groups_from_storage().unwrap();

    assert_eq!(
        reopened.live_group_ids().unwrap(),
        vec![live_group.clone()],
        "a copy this device was removed from is not a live member"
    );
    assert!(
        reopened.unhydrated_group_ids().contains(&removed_group),
        "the departed copy must still be seeded for the re-add path to hydrate"
    );

    // Promotion draws the same distinction as the seed, and promoting the
    // departed copy — which the re-add path must be able to do — still does not
    // make it a member.
    reopened.ensure_hydrated(&removed_group).unwrap();
    assert!(!reopened.unhydrated_group_ids().contains(&removed_group));
    assert_eq!(
        reopened.live_group_ids().unwrap(),
        vec![live_group.clone()],
        "a promoted removed copy is still not a live member"
    );

    // The recorder flushes on drop.
    drop(reopened);
    let events: Vec<marmot_forensics::AuditEvent> = std::fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let hydration_reasons = |group_id: &GroupId| -> Vec<String> {
        let group_ref = hex::encode(group_id.as_slice());
        events
            .iter()
            .filter(|event| event.group_ref.as_deref() == Some(group_ref.as_str()))
            .filter_map(|event| match &event.kind {
                marmot_forensics::AuditEventKind::EpochStateChanged { reason, .. } => {
                    Some(reason.clone())
                }
                _ => None,
            })
            .collect()
    };
    assert_eq!(
        hydration_reasons(&removed_group),
        vec![
            "hydrate_removed_group".to_string(),
            "hydrate_removed_group".to_string()
        ],
        "a departed copy's seed and its promotion must both be distinguishable \
         from a live one's"
    );
    assert_eq!(
        hydration_reasons(&live_group),
        vec!["hydrate_seed_group".to_string()],
        "a live copy keeps the plain seed reason"
    );
}

/// #376 regression (silent eviction): later group input for a group whose
/// retained canonical state records our own removal classifies as
/// `Stale {{ SelfEvicted }}` and performs "realizing removal"
/// (member-departure.md) when the local copy is not yet marked removed —
/// emitting the self-removed notification and marking the copy removed —
/// instead of failing silently as generic stale traffic.
#[tokio::test]
async fn post_eviction_message_realizes_self_removal_and_returns_self_evicted() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-realize").await;

    // Bob's MLS state records the eviction (the removal commit applied)...
    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // ...but simulate the silent-eviction client state the issue describes: a
    // local copy that never realized the removal (no notification observed,
    // record not marked removed, self still presented as a member). This is
    // the persisted state of a pre-fix client — or one whose removal
    // notification was lost — that only ever sees post-eviction traffic.
    let mut record = bob_storage.get_group(&group_id).unwrap();
    record.removed = false;
    record.members = vec![cgka_traits::group::Member {
        id: bob.self_id(),
        credential: bob.self_id().as_slice().to_vec(),
    }];
    bob_storage.put_group(&record).unwrap();

    // A later post-eviction message must surface the removal, not vanish.
    let routed_app = post_eviction_app_message(&mut alice, &group_id, b"post-eviction").await;
    let outcome = bob.ingest(routed_app).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::LocalState {
                state: LocalIngestState::Removed
            }
        ),
        "post-eviction input must classify SelfEvicted; got {outcome:?}"
    );
    let bob_events = bob.drain_events();
    assert!(
        emits_removed_of(&bob_events, &bob.self_id()),
        "realization must emit the self-removed notification; got {bob_events:?}"
    );
    let record = bob_storage.get_group(&group_id).unwrap();
    assert!(
        record.removed,
        "realization must mark the local group copy removed"
    );
    assert!(
        !record.members.iter().any(|m| m.id == bob.self_id()),
        "realization must reconcile the roster: a removed copy must not keep \
         presenting self as a member; got {:?}",
        record.members
    );
    let roster = checked_committed_roster(&bob, &bob_storage, &group_id);
    assert!(!roster.members.ids().contains(&bob.self_id()));
}

/// #376 attribution: OpenMLS's Inactive state does not record WHY the local
/// leaf left the tree, but a durable leave request is authenticated local
/// intent to leave. When one is pending, realization attributes the departure
/// as `MemberLeft` (actor = self) — "you left" — instead of an involuntary
/// `MemberRemoved` with an unknown actor.
#[tokio::test]
async fn realization_with_pending_leave_request_attributes_member_left() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-left").await;

    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // Silent-eviction copy again, but this time the durable state also holds
    // a leave request: the member had asked to leave before the eviction was
    // realized.
    let mut record = bob_storage.get_group(&group_id).unwrap();
    record.removed = false;
    record.members = vec![cgka_traits::group::Member {
        id: bob.self_id(),
        credential: bob.self_id().as_slice().to_vec(),
    }];
    bob_storage.put_group(&record).unwrap();
    bob_storage
        .put_leave_request(&cgka_traits::storage::LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms: 1,
            last_proposed_epoch: None,
            blocked: None,
        })
        .unwrap();

    let routed_app = post_eviction_app_message(&mut alice, &group_id, b"after-leave").await;
    let outcome = bob.ingest(routed_app).await.unwrap();
    assert!(matches!(
        outcome,
        IngestOutcome::LocalState {
            state: LocalIngestState::Removed
        }
    ));
    let bob_events = bob.drain_events();
    let bob_id = bob.self_id();
    assert!(
        bob_events.iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupStateChanged {
                change: cgka_traits::engine::GroupStateChange::MemberLeft { member },
                actor: Some(actor),
                ..
            } if member == &bob_id && actor == &bob_id
        )),
        "a pending leave request must attribute realization as MemberLeft by self; got {bob_events:?}"
    );
    assert!(
        !emits_removed_of(&bob_events, &bob_id),
        "no involuntary MemberRemoved when the departure was our own leave; got {bob_events:?}"
    );
    assert!(bob_storage.get_group(&group_id).unwrap().removed);
    assert!(
        bob_storage.leave_request(&group_id).unwrap().is_none(),
        "realization consumes the leave request"
    );
}

/// #376 outbound terminal semantics: a copy marked removed must not prepare
/// or publish anything (member-departure.md). Sends fail with a deterministic
/// terminal `InvalidTransition` — not an opaque backend error from OpenMLS's
/// `UseAfterEviction`.
#[tokio::test]
async fn send_after_realized_eviction_is_rejected_terminally() {
    let (_alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-send-gate").await;

    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert!(bob_storage.get_group(&group_id).unwrap().removed);

    let payload = app_payload_for(&bob, b"after eviction");
    let blocked = bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await;
    assert!(
        matches!(blocked, Err(EngineError::InvalidTransition(ref t)) if t.from == "Removed" && t.to == "app_message" && t.reason == "local group copy is marked removed (self-evicted)"),
        "send on a removed copy must fail terminally, got {blocked:?}"
    );

    // Leave is equally pointless on a removed copy: same terminal error.
    let blocked = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await;
    assert!(
        matches!(blocked, Err(EngineError::InvalidTransition(ref t)) if t.from == "Removed" && t.to == "leave" && t.reason == "local group copy is marked removed (self-evicted)"),
        "leave on a removed copy must fail terminally, got {blocked:?}"
    );
}

/// Durably queue an app-message intent for `group_id`, simulating a send the
/// engine accepted mid-convergence (`SendResult::Queued`) that has not been
/// drained yet.
fn queue_app_message_intent(
    storage: &SqliteAccountStorage,
    engine: &Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    tag: u8,
) -> MessageId {
    let id = MessageId::new(vec![tag; 32]);
    storage
        .put_queued_outbound_intent(&cgka_traits::storage::QueuedOutboundIntent {
            id: id.clone(),
            group_id: group_id.clone(),
            intent: SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: app_payload_for(engine, b"queued before removal"),
                expected_epoch: None,
                only_to_members: None,
            },
            created_at_ms: 1,
            reissue_attempts: 0,
        })
        .expect("queue outbound intent");
    id
}

/// #376 review follow-up: an outbound intent durably queued before the
/// removal is applied must be discarded when the copy becomes removed —
/// applying the removal commit purges the queue, so later drains have nothing
/// to perpetually re-fail against the removed-copy send gate.
#[tokio::test]
async fn applying_removal_commit_purges_queued_outbound_intents() {
    let (_alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-purge-queue").await;

    queue_app_message_intent(&bob_storage, &bob, &group_id, 0x51);
    assert_eq!(
        bob_storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .len(),
        1
    );

    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    assert!(bob_storage.get_group(&group_id).unwrap().removed);
    assert!(
        bob_storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty(),
        "marking the copy removed must discard queued outbound intents"
    );
    let payload = app_payload_for(&bob, b"must not queue after removal");
    let error = bob
        .queue_app_message(group_id.clone(), payload)
        .await
        .expect_err("authoritative removal must reject forced local queueing");
    assert!(
        matches!(
            error,
            EngineError::InvalidTransition(ref transition)
                if transition.from == "Removed"
        ),
        "removed copy should fail through the authoritative gate, got {error:?}"
    );
    assert!(
        bob_storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty(),
        "a rejected post-removal send must not recreate queued plaintext"
    );
}

/// #376 review follow-up: realization itself purges queued intents, and the
/// drain path treats a removed copy as terminal — it discards any remaining
/// queued records and reports nothing to drain instead of returning the
/// removed-copy send error forever (which the app-layer scheduler would
/// retry for the lifetime of the account).
#[tokio::test]
async fn drain_on_removed_copy_discards_queued_intents_without_error() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-drain-queue").await;

    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // Realization-side purge: recreate the silent copy with an undrained
    // queued intent, then let a post-eviction message trigger realization.
    let mut record = bob_storage.get_group(&group_id).unwrap();
    record.removed = false;
    bob_storage.put_group(&record).unwrap();
    queue_app_message_intent(&bob_storage, &bob, &group_id, 0x52);
    let routed_app = post_eviction_app_message(&mut alice, &group_id, b"trigger realize").await;
    let outcome = bob.ingest(routed_app).await.unwrap();
    assert!(matches!(
        outcome,
        IngestOutcome::LocalState {
            state: LocalIngestState::Removed
        }
    ));
    assert!(
        bob_storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty(),
        "realization must discard queued outbound intents"
    );

    // Convergence-only defense in depth: an intent queued after the copy is
    // already marked removed (any ordering the marker-site purges missed) is
    // discarded before protocol settlement can touch the removed copy.
    queue_app_message_intent(&bob_storage, &bob, &group_id, 0x53);
    assert!(
        !bob.advance_convergence_inputs(&group_id)
            .await
            .expect("convergence-only advance on a removed copy must not error")
    );
    assert!(
        bob_storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty(),
        "convergence-only advance must discard queued intents for a removed copy"
    );

    // The ordinary drain retains the same defense.
    queue_app_message_intent(&bob_storage, &bob, &group_id, 0x54);
    let drained = bob
        .converge_and_drain_queued_outbound_intents(&group_id, 1_000_000)
        .await
        .expect("drain on a removed copy must not error");
    assert!(
        drained.is_empty(),
        "nothing may be published for a removed copy; got {drained:?}"
    );
    assert!(
        bob_storage
            .list_queued_outbound_intents(&group_id)
            .unwrap()
            .is_empty(),
        "drain must discard queued intents for a removed copy"
    );
}

/// #376 idempotence: realization is a state-derived obligation. A second
/// post-eviction message still classifies `SelfEvicted`, but the already-
/// marked-removed copy suppresses a duplicate self-removed notification.
#[tokio::test]
async fn second_post_eviction_message_is_self_evicted_without_duplicate_notification() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-idempotent").await;

    let outcome = bob.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert!(
        bob_storage.get_group(&group_id).unwrap().removed,
        "precondition: the copy is already marked removed"
    );

    for round in 0..2u8 {
        let routed_app =
            post_eviction_app_message(&mut alice, &group_id, format!("again-{round}").as_bytes())
                .await;
        let outcome = bob.ingest(routed_app).await.unwrap();
        assert!(
            matches!(
                outcome,
                IngestOutcome::LocalState {
                    state: LocalIngestState::Removed
                }
            ),
            "round {round}: post-eviction input stays SelfEvicted; got {outcome:?}"
        );
        let bob_events = bob.drain_events();
        assert!(
            !emits_departure_of(&bob_events, &bob.self_id()),
            "round {round}: an already-realized removal must not re-notify; got {bob_events:?}"
        );
    }
}

/// #376 guard: failure to decrypt alone is NOT evidence of removal
/// (member-departure.md). A member that merely missed the removal commit has
/// no authenticated evidence, so post-eviction traffic stays a
/// missing-history/repair condition (buffered) — it must NOT map to
/// `SelfEvicted` and must NOT fabricate a removal notification.
#[tokio::test]
async fn missed_removal_commit_without_evidence_is_not_self_evicted() {
    let (mut alice, mut bob, bob_storage, group_id, _undelivered_commit) =
        setup_removed_member(b"evict-no-evidence").await;

    // Bob never sees the removal commit; only later traffic arrives.
    let routed_app = post_eviction_app_message(&mut alice, &group_id, b"future-epoch").await;
    let outcome = bob.ingest(routed_app).await.unwrap();
    assert!(
        !matches!(
            outcome,
            IngestOutcome::LocalState {
                state: LocalIngestState::Removed
            }
        ),
        "undecryptable input without authenticated evidence must not be SelfEvicted; got {outcome:?}"
    );
    let bob_events = bob.drain_events();
    assert!(
        !emits_departure_of(&bob_events, &bob.self_id()),
        "no removal notification without authenticated evidence; got {bob_events:?}"
    );
    assert!(
        !bob_storage.get_group(&group_id).unwrap().removed,
        "the local copy must not be marked removed without authenticated evidence"
    );
}

#[tokio::test]
async fn remove_co_admin_couples_admin_policy_update_in_same_commit() {
    // admin-policy-v1.md: a commit that removes an account's last member leaf
    // MUST also remove that account's key from `admins` in the same resulting
    // epoch. The public RemoveMembers path builds that coupled
    // Remove + AppDataUpdate commit itself, so removing a listed co-admin
    // succeeds, the commit publishes, and the resulting admin set no longer
    // lists the removed account — locally and for a member ingesting it.
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");
    let alice_id = alice.self_id();
    let bob_id = bob.self_id();
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "remove-co-admin".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob_id.clone()],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    let alice_admin: [u8; 32] = alice_id.as_slice().try_into().unwrap();
    let bob_admin: [u8; 32] = bob_id.as_slice().try_into().unwrap();
    let mut initial_admins = vec![alice_admin, bob_admin];
    initial_admins.sort();
    assert_eq!(alice.admin_pubkeys(&group_id).unwrap(), initial_admins);

    let remove = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob_id.clone()],
        })
        .await
        .expect("removing a co-admin stages a coupled Remove+AppDataUpdate commit");
    let (commit, pending) = match remove {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
        } => {
            assert!(welcomes.is_empty());
            (msg, pending)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();

    // The author's confirm-published events must carry BOTH the membership
    // change and the coupled admin revocation, matching what receivers derive
    // from their before/after admin snapshot.
    let alice_events = alice.drain_events();
    assert!(
        emits_removed_of(&alice_events, &bob_id),
        "alice should emit MemberRemoved for bob after confirm; got {alice_events:?}"
    );
    assert!(
        alice_events.iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupStateChanged {
                change: cgka_traits::engine::GroupStateChange::AdminRemoved { member },
                ..
            } if member == &bob_id
        )),
        "alice should emit AdminRemoved for bob after confirm; got {alice_events:?}"
    );

    assert_eq!(alice.epoch(&group_id).unwrap().0, 2);
    let alice_members = alice.members(&group_id).unwrap();
    assert_eq!(alice_members.len(), 2);
    assert!(
        !alice_members.iter().any(|member| member.id == bob_id),
        "bob must be removed from alice's membership; got {alice_members:?}"
    );
    assert_eq!(
        alice.admin_pubkeys(&group_id).unwrap(),
        vec![alice_admin],
        "the same commit must drop bob from the admin set"
    );

    // A second member ingesting the commit accepts it and sees the same
    // membership and admin-set change.
    let routed_commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    let outcome = carol.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut carol, &group_id);
    assert_eq!(carol.epoch(&group_id).unwrap().0, 2);
    let carol_members = carol.members(&group_id).unwrap();
    assert_eq!(carol_members.len(), 2);
    assert!(
        !carol_members.iter().any(|member| member.id == bob_id),
        "carol must converge to a group without bob; got {carol_members:?}"
    );
    assert_eq!(
        carol.admin_pubkeys(&group_id).unwrap(),
        vec![alice_admin],
        "carol's admin view must drop bob after ingesting the commit"
    );
}

/// Regression for mdk#557: re-adding a previously removed member to the
/// SAME group must produce a fresh Welcome the receiver decrypts and acts on,
/// with no special-casing between "first add" and "re-add after removal".
///
/// Before the fix, when B applied the inbound commit that removed B, the engine
/// merged the staged commit but left B's stale OpenMLS group state in storage.
/// A later re-add Welcome was staged on top of that corrupt leftover state, so B
/// never ended up with a usable group — the silent no-op the issue describes.
/// The fix preserves B's tombstoned Marmot/convergence state and clears only
/// stale live OpenMLS state before a re-join Welcome restages, so the re-add
/// lands as a clean first-join.
#[tokio::test]
async fn readd_after_remove_produces_fresh_welcome_join() {
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");

    // 1. Alice creates an alice+bob group; bob joins via the first Welcome.
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "readd".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome_for_bob = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    bob.drain_events();
    assert!(
        bob.members(&group_id)
            .unwrap()
            .iter()
            .any(|member| member.id == bob.self_id()),
        "bob should be a member after the first join"
    );

    // 2. Alice removes bob (admin Remove) and publishes the commit.
    let remove = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        })
        .await
        .unwrap();
    let (remove_commit, remove_pending) = match remove {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
        } => {
            assert!(welcomes.is_empty());
            (msg, pending)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(remove_pending).await.unwrap();

    // Bob ingests his own removal commit and observes that he is removed.
    let routed_remove = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..remove_commit
    };
    let outcome = bob.ingest(routed_remove).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    let bob_remove_events = bob.drain_events();
    assert!(
        emits_departure_of(&bob_remove_events, &bob.self_id()),
        "bob should observe his own removal; got {bob_remove_events:?}"
    );
    // After being removed, bob retains a tombstoned local record of the group
    // (the engine does NOT eagerly destroy local state on removal — retaining
    // it preserves the convergence artifacts a late winning branch needs to
    // invalidate a losing removal branch within `max_rewind_commits`). Bob is
    // no longer listed as a member of his own retained record.
    let bob_after_remove = bob
        .members(&group_id)
        .expect("bob should retain a tombstoned group record after removal");
    assert!(
        !bob_after_remove
            .iter()
            .any(|member| member.id == bob.self_id()),
        "bob should no longer be a member of his retained record; got {bob_after_remove:?}"
    );
    let removed = checked_committed_roster(&bob, &bob_storage, &group_id);
    assert!(!removed.members.ids().contains(&bob.self_id()));

    // 3. Alice re-adds bob with a brand-new KeyPackage (never reuse the first).
    let bob_kp_2 = bob.fresh_key_package().await.unwrap();
    let readd = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_kp_2],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (readd_pending, re_welcome) = match readd {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => (pending, seal_and_bind(&mut alice, &welcomes).remove(0)),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(readd_pending).await.unwrap();

    // 4. Bob ingests the NEW Welcome and must successfully re-join: emit
    //    GroupJoined, the group is visible again, and bob is a member. Before
    //    the fix this was a silent no-op / error on stale leftover state.
    join_raw(&mut bob, re_welcome).await.unwrap();
    let rejoin_events = bob.drain_events();
    assert!(
        rejoin_events.iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupJoined { group_id: g, .. } if g == &group_id
        )),
        "bob should emit GroupJoined on the re-add Welcome; got {rejoin_events:?}"
    );
    let bob_members = bob.members(&group_id).unwrap();
    assert!(
        bob_members.iter().any(|member| member.id == bob.self_id()),
        "bob should be a member again after the re-add; got {bob_members:?}"
    );
    assert!(
        bob_members
            .iter()
            .any(|member| member.id == alice.self_id()),
        "alice should still be in bob's re-joined group; got {bob_members:?}"
    );
    assert_eq!(
        alice.members(&group_id).unwrap().len(),
        bob_members.len(),
        "alice and bob should agree on the re-added group's membership"
    );
    let rejoined = checked_committed_roster(&bob, &bob_storage, &group_id);
    assert!(rejoined.members.ids().contains(&bob.self_id()));
    assert!(rejoined.revision > removed.revision);
}

/// A delayed Welcome can install an apparently active local view after the
/// rest of the group has already removed that identity. A fresh re-add Welcome
/// must wait for the trusted removal commit instead of replacing active state
/// based on its uncorroborated epoch, and an older Welcome must never downgrade
/// an already-current client.
#[tokio::test]
async fn readd_welcome_waits_for_trusted_removal_across_pending_publish_restart() {
    let mut alice = build_client(b"alice-stale-welcome");
    let mut bob = build_client(b"bob-stale-welcome");
    let (mut carol, carol_storage) = build_with_storage(b"carol-stale-welcome");
    let mut david = build_client(b"david-stale-welcome");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "stale Welcome re-entry".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let bob_welcome = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, bob_welcome).await.unwrap();

    // Alice adds Carol and David at epoch 2, but both Welcomes are delayed.
    let carol_id = carol.self_id().clone();
    let david_id = david.self_id().clone();
    let initial_invite = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![
                carol.fresh_key_package().await.unwrap(),
                david.fresh_key_package().await.unwrap(),
            ],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (initial_pending, mut stale_welcomes) = match initial_invite {
        SendResult::GroupEvolution {
            pending, welcomes, ..
        } => (pending, seal_and_bind(&mut alice, &welcomes)),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(initial_pending).await.unwrap();
    let stale_carol_welcome = take_welcome_for(&mut stale_welcomes, &carol_id);
    let stale_david_welcome = take_welcome_for(&mut stale_welcomes, &david_id);
    assert_eq!(alice.epoch(&group_id).unwrap().0, 2);

    // The canonical group removes both identities at epoch 3 before either
    // delayed Welcome is delivered.
    let remove = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![carol_id.clone(), david_id.clone()],
        })
        .await
        .unwrap();
    let (remove_commit, remove_pending) = match remove {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(remove_pending).await.unwrap();
    assert_eq!(alice.epoch(&group_id).unwrap().0, 3);

    // Carol now accepts the delayed epoch-2 Welcome. Her local record says
    // she is active even though the canonical group removed her at epoch 3.
    join_raw(&mut carol, stale_carol_welcome).await.unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap().0, 2);
    // A legitimate re-add advances the canonical group to epoch 4. Its epoch
    // alone cannot prove that it descends from Carol's trusted local branch.
    let readd = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![
                carol.fresh_key_package().await.unwrap(),
                david.fresh_key_package().await.unwrap(),
            ],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (readd_pending, mut fresh_welcomes) = match readd {
        SendResult::GroupEvolution {
            pending, welcomes, ..
        } => (pending, seal_and_bind(&mut alice, &welcomes)),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(readd_pending).await.unwrap();
    let fresh_carol_welcome = take_welcome_for(&mut fresh_welcomes, &carol_id);
    let fresh_david_welcome = take_welcome_for(&mut fresh_welcomes, &david_id);

    // Carol can still stage work against her stale active view. Drop the engine
    // with that publication unresolved, then rebuild without hydration to pin
    // the cold-start path: the durable active record must close the replacement
    // window even while the epoch manager is empty.
    let held_update = carol
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();
    let _held_pending = match held_update {
        SendResult::GroupEvolution { pending, .. } => pending,
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    let stale_record = carol_storage.get_group(&group_id).unwrap();
    drop(carol);
    let mut carol = build_client_on_storage(b"carol-stale-welcome", carol_storage.clone());
    assert!(
        load_group_and_signer(&carol_storage, &carol.self_id(), &group_id)
            .0
            .pending_commit()
            .is_some(),
        "the staged self-update must survive restart before hydration"
    );

    let cold_start_error = join_raw(&mut carol, fresh_carol_welcome.clone())
        .await
        .expect_err("an unhydrated restart must not replace active state");
    assert!(matches!(
        cold_start_error,
        EngineError::InvalidTransition(ref error)
            if error.from == "ActiveMember" && error.to == "JoinWelcome"
    ));
    assert_eq!(
        carol_storage.get_group(&group_id).unwrap(),
        stale_record,
        "cold-start refusal must leave the durable active view intact"
    );
    assert!(
        load_group_and_signer(&carol_storage, &carol.self_id(), &group_id)
            .0
            .pending_commit()
            .is_some(),
        "cold-start refusal must not orphan or discard the pending commit"
    );

    // Hydration restores the publication obligation. Resolve it, then prove
    // that even Stable active state cannot be replaced without continuity.
    carol.hydrate_all_stored_groups().unwrap();
    let restored = carol.drain_auto_publish();
    assert_eq!(
        restored.len(),
        1,
        "hydrate must restore the staged publication"
    );
    carol.publish_failed(restored[0].pending).await.unwrap();
    assert_eq!(carol.epoch(&group_id).unwrap(), stale_record.epoch);
    let active_error = join_raw(&mut carol, fresh_carol_welcome.clone())
        .await
        .expect_err("a newer epoch is not trusted branch continuity");
    assert!(matches!(
        active_error,
        EngineError::InvalidTransition(ref error)
            if error.from == "ActiveMember" && error.to == "JoinWelcome"
    ));

    assert!(
        cgka_traits::storage::WelcomeStorage::list_welcomes(&carol_storage)
            .unwrap()
            .iter()
            .any(|candidate| candidate.message_id == fresh_carol_welcome.id),
        "a validated replacement must remain available for explicit recipient confirmation"
    );

    // Once Carol processes the removal from her trusted epoch-2 branch, the
    // exact same Welcome is a legitimate retry and installs the epoch-4 rejoin.
    let routed_remove = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..remove_commit
    };
    assert!(matches!(
        carol.ingest(routed_remove).await.unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    converge_buffered_commit(&mut carol, &group_id);
    assert!(
        !carol
            .members(&group_id)
            .unwrap()
            .iter()
            .any(|member| member.id == carol_id),
        "trusted removal must clear Carol's active membership before re-entry"
    );
    // A malformed offer and an unhydratable removed group precede the valid
    // recovery in storage order. Neither may abort the account-wide sweep.
    use cgka_traits::storage::WelcomeStorage;
    let owned_offer = carol_storage.take_welcome(&fresh_carol_welcome.id).unwrap();
    let mut malformed = owned_offer.clone();
    malformed.message_id = cgka_traits::MessageId::new(vec![0xe1; 32]);
    malformed.welcome_bytes = vec![0xff];
    carol_storage.put_welcome(&malformed).unwrap();
    let mut missing_mls_group = carol_storage.get_group(&group_id).unwrap();
    missing_mls_group.id = GroupId::new(vec![0xe2; 16]);
    carol_storage.put_group(&missing_mls_group).unwrap();
    let mut blocked = owned_offer.clone();
    blocked.message_id = cgka_traits::MessageId::new(vec![0xe3; 32]);
    blocked.group_id = missing_mls_group.id.clone();
    carol_storage.put_welcome(&blocked).unwrap();
    carol_storage.put_welcome(&owned_offer).unwrap();
    carol.hydrate_stable_groups_from_storage().unwrap();
    assert!(
        retry_raw_rejoins(&mut carol).await.unwrap(),
        "owned Welcome must recover past bad candidates without another relay delivery"
    );
    let retained_offers = carol_storage.list_welcomes().unwrap();
    assert!(
        !retained_offers
            .iter()
            .any(|offer| offer.message_id == malformed.message_id),
        "undecodable bytes must not poison every later maintenance pass"
    );
    assert!(
        retained_offers
            .iter()
            .any(|offer| offer.message_id == blocked.message_id),
        "an unhydratable group's otherwise valid material stays owned for repair"
    );
    assert!(
        !retry_raw_rejoins(&mut carol).await.unwrap(),
        "an already quarantined group must remain isolated on later sweeps too"
    );
    assert!(matches!(
        join_raw(&mut carol, fresh_carol_welcome).await,
        Err(EngineError::WelcomeAlreadyProcessed)
    ));
    assert_eq!(carol.epoch(&group_id).unwrap().0, 4);
    assert_eq!(
        carol.members(&group_id).unwrap(),
        alice.members(&group_id).unwrap()
    );

    // David takes the fresh Welcome first. His still-unconsumed epoch-2
    // Welcome is distinct valid MLS material, but cannot replace epoch 4
    // without explicit recipient consent, even though a lower-epoch offer is retained.
    join_raw(&mut david, fresh_david_welcome).await.unwrap();
    let downgrade_error = join_raw(&mut david, stale_david_welcome)
        .await
        .expect_err("an older Welcome must not downgrade active group state");
    assert!(
        matches!(downgrade_error, EngineError::InvalidTransition(ref t) if t.from == "ActiveMember" && t.to == "JoinWelcome" && t.reason == "replacement Welcome requires trusted removal evidence or explicit recipient confirmation"),
        "{downgrade_error:?}"
    );
    assert_eq!(david.epoch(&group_id).unwrap().0, 4);
    assert_eq!(
        david.members(&group_id).unwrap(),
        alice.members(&group_id).unwrap()
    );
}

#[tokio::test]
async fn own_leaf_index_reports_mls_index_after_blank_leaf() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "own leaf index".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    assert_eq!(alice.own_leaf_index(&group_id).unwrap(), 0);
    assert_eq!(bob.own_leaf_index(&group_id).unwrap(), 1);
    assert_eq!(carol.own_leaf_index(&group_id).unwrap(), 2);

    let remove = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![bob.self_id()],
        })
        .await
        .unwrap();
    let (commit, pending) = match remove {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
        } => {
            assert!(welcomes.is_empty());
            (msg, pending)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();

    let routed_commit = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    let outcome = carol.ingest(routed_commit).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut carol, &group_id);

    let carol_roster_index = carol
        .members(&group_id)
        .unwrap()
        .into_iter()
        .position(|member| member.id == carol.self_id())
        .unwrap() as u32;
    assert_eq!(
        carol_roster_index, 1,
        "bob's blanked leaf is skipped by roster enumeration"
    );
    assert_eq!(carol.own_leaf_index(&group_id).unwrap(), 2);
}

#[tokio::test]
async fn non_admin_cannot_remove_members() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "remove".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome_for_bob = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();

    let err = bob
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![carol.self_id()],
        })
        .await
        .err()
        .unwrap();
    assert!(matches!(err, EngineError::NotGroupAdmin { .. }));
}

#[tokio::test]
async fn non_admin_cannot_invite_members() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (_group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "invite-policy".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome_for_bob = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        _ => unreachable!(),
    };
    let group_id = join_raw(&mut bob, welcome_for_bob).await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let err = bob
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .err()
        .unwrap();

    assert!(matches!(err, EngineError::NotGroupAdmin { .. }));
}

#[tokio::test]
async fn join_rejects_welcome_authored_by_existing_non_admin() {
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let mut carol = build_client(b"carol");
    let mut david = build_client(b"david");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "welcome-policy".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    let david_kp = david.fresh_key_package().await.unwrap();
    let malicious_welcome =
        welcome_from_existing_non_admin(&bob_storage, &bob.self_id(), &group_id, &david_kp);

    let err = join_raw(&mut david, malicious_welcome)
        .await
        .expect_err("non-admin-authored Welcome must be rejected");
    assert!(
        matches!(err, EngineError::NotGroupAdmin { .. }),
        "expected NotGroupAdmin for non-admin Welcome signer, got {err:?}"
    );
}

#[tokio::test]
async fn active_group_rejects_newer_welcome_from_self_promoted_fork() {
    assert_rejoin_refusal(RejoinLocalMarker::Live).await;
}

#[tokio::test]
async fn rejoin_needs_native_removal() {
    assert_rejoin_refusal(RejoinLocalMarker::Removed).await;
}

#[derive(Clone, Copy)]
enum RejoinLocalMarker {
    Live,
    Removed,
}

async fn assert_rejoin_refusal(marker: RejoinLocalMarker) {
    let mut alice = build_client(b"alice-active-replacement");
    let (mut bob, bob_storage) = build_with_storage(b"bob-active-replacement");
    let (mut carol, carol_storage) = build_with_storage(b"carol-active-replacement");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "active replacement rollback".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (bob_welcome, carol_welcome) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (
                take_welcome_for(&mut welcomes, &bob.self_id()),
                take_welcome_for(&mut welcomes, &carol.self_id()),
            )
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, bob_welcome).await.unwrap();
    join_raw(&mut carol, carol_welcome).await.unwrap();

    // Alice removes Carol and Bob applies that commit, while Carol deliberately
    // retains her epoch-1 active view. Bob can now fork from that newer state,
    // add Carol, and self-promote in the same commit. The sibling bootstrap test
    // proves this Welcome passes the incoming branch's admin check.
    let remove = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![carol.self_id().clone()],
        })
        .await
        .unwrap();
    let (remove_commit, remove_pending) = match remove {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(remove_pending).await.unwrap();
    let routed_remove = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..remove_commit
    };
    assert!(matches!(
        bob.ingest(routed_remove).await.unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    converge_buffered_commit(&mut bob, &group_id);
    assert_eq!(bob.epoch(&group_id).unwrap().0, 2);
    assert_eq!(carol.epoch(&group_id).unwrap().0, 1);

    if matches!(marker, RejoinLocalMarker::Removed) {
        let mut record = carol_storage.get_group(&group_id).unwrap();
        record.removed = true;
        carol_storage.put_group(&record).unwrap();
    }
    let before = carol_storage.get_group(&group_id).unwrap();
    let carol_replacement_kp = carol.fresh_key_package().await.unwrap();
    let forged_admins = encode_admin_policy_for_test(&[
        alice.self_id().as_slice().to_vec(),
        bob.self_id().as_slice().to_vec(),
    ]);
    let unauthorized_newer_welcome = welcome_from_fork_with_self_promoted_admin(
        &bob_storage,
        &bob.self_id(),
        &group_id,
        &carol_replacement_kp,
        forged_admins,
    );

    let error = join_raw(&mut carol, unauthorized_newer_welcome.clone())
        .await
        .expect_err("a newer self-promoted fork must not replace active state");
    assert!(
        matches!(
            error,
            EngineError::InvalidTransition(ref error)
                if error.from == "ActiveMember" && error.to == "JoinWelcome"
        ),
        "expected active-state continuity refusal, got {error:?}"
    );
    assert_eq!(
        carol_storage.get_group(&group_id).unwrap(),
        before,
        "failed replacement must restore the original Marmot group record"
    );
    assert_eq!(carol.epoch(&group_id).unwrap(), before.epoch);
    let offer = carol
        .pending_group_rejoins_for(Some(&group_id))
        .unwrap()
        .remove(0);
    assert_eq!(offer.rejoin.as_ref().unwrap().welcomer, bob.self_id());
    let mut rewrapped = unauthorized_newer_welcome.clone();
    rewrapped.id = cgka_traits::MessageId::new(vec![0x91; 32]);
    let error = join_raw(&mut carol, rewrapped.clone()).await.unwrap_err();
    assert!(
        matches!(error, EngineError::InvalidTransition(ref t) if t.from == "ActiveMember" && t.to == "JoinWelcome" && t.reason == "replacement Welcome requires trusted removal evidence or explicit recipient confirmation"),
        "{error:?}"
    );
    assert_eq!(
        carol
            .pending_group_rejoins_for(Some(&group_id))
            .unwrap()
            .len(),
        1
    );
    carol.decline_group_rejoin(&offer.message_id).unwrap();
    assert!(
        carol
            .pending_group_rejoins_for(Some(&group_id))
            .unwrap()
            .is_empty()
    );
    rewrapped.id = cgka_traits::MessageId::new(vec![0x92; 32]);
    assert!(matches!(
        join_raw(&mut carol, rewrapped).await,
        Err(EngineError::WelcomeAlreadyProcessed)
    ));
    assert!(
        carol
            .pending_group_rejoins_for(Some(&group_id))
            .unwrap()
            .is_empty()
    );
    if matches!(marker, RejoinLocalMarker::Removed) {
        let mut record = before;
        record.removed = false;
        carol_storage.put_group(&record).unwrap();
    }
    let payload = app_payload_for(&carol, b"original state remains usable");
    carol
        .send(SendIntent::AppMessage {
            group_id,
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .expect("failed replacement must leave the original live group usable");
}

#[tokio::test]
async fn join_accepts_welcome_from_fork_with_self_promoted_admin() {
    // Boundary pinned: the join-time admin-authored-Welcome check (`require_admin`
    // on the welcome path) validates the Welcome author against the admin set of
    // the *joined* group state, and in a fork that admin set is author-controlled.
    // A non-admin member who forks with a single commit that BOTH adds the invitee
    // AND rewrites the admin policy to list itself defeats the check: the join
    // SUCCEEDS, because the author is an admin of the fork it just authored. This
    // is the sibling of `join_rejects_welcome_authored_by_existing_non_admin`,
    // which forks with a plain Add (no self-promotion) and is correctly rejected.
    //
    // This is the documented limit of Welcome-bootstrap trust, not a defect the
    // engine fixes here: see spec/protocol-core/joining.md ("Welcome-bootstrap
    // trust") and issue #275. The corroboration mitigation (treat a freshly
    // joined group as unverified until an application message from another member
    // account authenticates on the branch) is an application-layer concern, not an
    // engine-side join check.
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let mut carol = build_client(b"carol");
    let mut david = build_client(b"david");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "welcome-fork-self-promote".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    // Alice is the sole (implicit) admin. Bob (non-admin) forks: in ONE commit he
    // adds david AND rewrites the admin policy from {alice} to {alice, bob},
    // sorted/valid per marmot.group.admin-policy.v1, promoting himself.
    let forged_admins = encode_admin_policy_for_test(&[
        alice.self_id().as_slice().to_vec(),
        bob.self_id().as_slice().to_vec(),
    ]);
    let david_kp = david.fresh_key_package().await.unwrap();
    let malicious_welcome = welcome_from_fork_with_self_promoted_admin(
        &bob_storage,
        &bob.self_id(),
        &group_id,
        &david_kp,
        forged_admins,
    );

    // The join SUCCEEDS: `require_admin` checks the Welcome author (bob) against
    // the fork's admin set, which bob just authored to include himself.
    let joined_group_id = join_raw(&mut david, malicious_welcome)
        .await
        .expect("fork that self-promotes its author into admins currently passes the join check");
    assert_eq!(
        joined_group_id, group_id,
        "david joins the forked group (same group id)"
    );
    let mut joined_members = david
        .members(&group_id)
        .unwrap()
        .into_iter()
        .map(|member| member.id)
        .collect::<Vec<_>>();
    joined_members.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let mut expected_members = vec![
        alice.self_id(),
        bob.self_id(),
        carol.self_id(),
        david.self_id(),
    ];
    expected_members.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    assert_eq!(
        joined_members, expected_members,
        "bootstrap installs the complete authenticated fork roster"
    );
    let mut expected_admins = vec![
        <[u8; 32]>::try_from(alice.self_id().as_slice()).unwrap(),
        <[u8; 32]>::try_from(bob.self_id().as_slice()).unwrap(),
    ];
    expected_admins.sort();
    assert_eq!(david.admin_pubkeys(&group_id).unwrap(), expected_admins);
    assert_eq!(david.epoch(&group_id).unwrap(), cgka_traits::EpochId(2));
}

#[tokio::test]
async fn join_rejects_welcome_whose_admin_set_lists_a_phantom_admin() {
    // mdk#737: welcome-join runs the admin-leaf-coupling check (step 5e). A fork
    // whose rewritten admin policy lists a pubkey with NO ratchet-tree leaf — a
    // phantom/pre-provisioned admin — is rejected at join, before any group
    // record is persisted. This is distinct from the self-promotion case in
    // `join_accepts_welcome_from_fork_with_self_promoted_admin`, where the forger
    // holds a real leaf (coupling satisfied) and the residual gap is a documented
    // Welcome-bootstrap-trust limit, not a coupling violation.
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let mut carol = build_client(b"carol");
    let (mut david, david_storage) = build_with_storage(b"david");
    let mallory = build_client(b"mallory"); // valid account key, never a member
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "welcome-fork-phantom-admin".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    // Bob forks: ONE commit adds david AND rewrites admin policy to
    // {alice, bob, mallory}. Bob is included so the fork passes the join-time
    // `require_admin` author check (5d) and reaches the coupling check (5e);
    // mallory is a valid account key with NO leaf — the phantom that 5e rejects.
    // Deterministic Welcome validation failures are surfaced as InvalidWelcome
    // so transport ingest can terminalize poisoned input (#967).
    let forged_admins = encode_admin_policy_for_test(&[
        alice.self_id().as_slice().to_vec(),
        bob.self_id().as_slice().to_vec(),
        mallory.self_id().as_slice().to_vec(),
    ]);
    let david_kp = david.fresh_key_package().await.unwrap();
    let malicious_welcome = welcome_from_fork_with_self_promoted_admin(
        &bob_storage,
        &bob.self_id(),
        &group_id,
        &david_kp,
        forged_admins,
    );

    let err = join_raw(&mut david, malicious_welcome)
        .await
        .expect_err("a Welcome whose admin set lists a phantom admin must be rejected");
    assert!(
        matches!(err, EngineError::InvalidWelcome),
        "expected terminal invalid-Welcome rejection, got {err:?}"
    );
    assert!(david.members(&group_id).is_err());
    assert!(matches!(
        david_storage.get_group(&group_id),
        Err(cgka_traits::storage::StorageError::NotFound)
    ));
    assert!(
        MlsGroup::load(
            david_storage.mls_storage(),
            &openmls::group::GroupId::from_slice(group_id.as_slice())
        )
        .unwrap()
        .is_none(),
        "a rejected Welcome must not leave stranded MLS state"
    );
}

#[tokio::test]
async fn engine_rejects_malformed_local_credential_identity_at_build() {
    // foundation/identity.md: a Marmot credential identity MUST be a valid
    // 32-byte x-only secp256k1 public key. A short, non-curve identity is
    // rejected at identity creation, so a member with a malformed identity can
    // never enter a group in the first place.
    let err = try_build_raw_identity_client(b"bob")
        .err()
        .expect("building an engine with a 3-byte identity must fail");
    assert!(
        matches!(err, EngineError::Other(ref reason) if reason == "invalid credential identity: credential identity must be exactly 32 bytes; got 3"),
        "unexpected error: {err:?}"
    );

    // A 32-byte value that is not a valid curve point is also rejected.
    let mut not_a_point = vec![0u8; 32];
    not_a_point[..5].copy_from_slice(b"david");
    let err = try_build_raw_identity_client(&not_a_point)
        .err()
        .expect("a non-curve identity must be rejected");
    assert!(
        matches!(err, EngineError::Other(ref reason) if reason == "invalid credential identity: credential identity is not a valid x-only secp256k1 public key"),
        "unexpected error: {err:?}"
    );
}

// ── Leave (MIP-03 SelfRemove) ───────────────────────────────────────────────

#[tokio::test]
async fn selfremove_local_selection_uses_lowest_complete_message_digest_after_restart() {
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_clock_client(b"alice", alice_storage.clone(), &clock);
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let (mut carol, carol_storage) = build_with_storage(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "selfremove digest selection".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let mut welcomes = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
    join_raw(&mut carol, welcomes.remove(0)).await.unwrap();

    // Distinct authenticated-data bytes produce distinct complete serialized
    // handshake MLSMessages carrying the same leaf-scoped SelfRemove.
    let first = raw_self_remove_proposal(&bob_storage, &bob.self_id(), &group_id, b"variant-a");
    let second = raw_self_remove_proposal(&bob_storage, &bob.self_id(), &group_id, b"variant-b");
    assert_ne!(first.payload, second.payload);
    let (lowest, highest) =
        if sha2::Sha256::digest(&first.payload) < sha2::Sha256::digest(&second.payload) {
            (&first, &second)
        } else {
            (&second, &first)
        };
    let expected_ref = proposal_reference_for(&carol_storage, &group_id, lowest);

    // Deliberately ingest the higher digest first. Startup must reconstruct the
    // scheduling edge from durable rows and make the same local choice.
    for proposal in [highest, lowest] {
        assert!(matches!(
            alice.ingest(proposal.clone()).await.unwrap(),
            IngestOutcome::Processed
        ));
    }
    assert!(matches!(
        alice.ingest(highest.clone()).await.unwrap(),
        IngestOutcome::Ignored {
            category: cgka_traits::ingest::InputRejectionCategory::Duplicate
        }
    ));
    drop(alice);
    let mut alice = build_clock_client(b"alice", alice_storage.clone(), &clock);
    alice.hydrate_all_stored_groups().unwrap();
    advance_selfremove_auto_commit(&mut alice, &group_id, &clock).await;

    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .unwrap();
    let staged = group.pending_commit().expect("SelfRemove commit staged");
    let refs: Vec<_> = staged
        .queued_proposals()
        .map(|queued| {
            queued
                .proposal_reference_ref()
                .tls_serialize_detached()
                .unwrap()
        })
        .collect();
    assert_eq!(refs, vec![expected_ref]);
    assert_eq!(alice.drain_auto_publish().len(), 1);
    assert!(
        alice
            .advance_convergence(&group_id)
            .await
            .unwrap()
            .is_empty(),
        "pending local selection must not produce a duplicate commit"
    );
}

#[tokio::test]
async fn non_selected_selfremove_alternative_remains_processable_by_peer_commit() {
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let (mut alice, _alice_storage) = build_with_storage(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let mut carol = build_clock_client(
        b"carol",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "selfremove alternative retention".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let mut welcomes = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
    join_raw(&mut carol, welcomes.remove(0)).await.unwrap();

    let first = raw_self_remove_proposal(&bob_storage, &bob.self_id(), &group_id, b"variant-a");
    let second = raw_self_remove_proposal(&bob_storage, &bob.self_id(), &group_id, b"variant-b");
    let (lowest, alternative) =
        if sha2::Sha256::digest(&first.payload) < sha2::Sha256::digest(&second.payload) {
            (&first, &second)
        } else {
            (&second, &first)
        };
    assert!(matches!(
        alice.ingest(lowest.clone()).await.unwrap(),
        IngestOutcome::Processed
    ));
    assert!(matches!(
        alice.ingest(alternative.clone()).await.unwrap(),
        IngestOutcome::Processed
    ));

    // Carol sees only the higher-digest alternative and validly references it.
    assert!(matches!(
        carol.ingest(alternative.clone()).await.unwrap(),
        IngestOutcome::Processed
    ));
    advance_selfremove_auto_commit(&mut carol, &group_id, &clock).await;
    let mut peer_publish = carol.drain_auto_publish();
    assert_eq!(peer_publish.len(), 1);
    let peer_publish = peer_publish.remove(0);
    let peer_commit = peer_publish.msg.clone();
    carol.confirm_published(peer_publish.pending).await.unwrap();

    // Alice's own local rule would choose `lowest`, but the peer's valid
    // alternative remains retained for proposal-reference replay.
    assert!(matches!(
        alice.ingest(peer_commit).await.unwrap(),
        IngestOutcome::Buffered { .. }
    ));
    converge_buffered_commit(&mut alice, &group_id);
    assert!(
        alice
            .members(&group_id)
            .unwrap()
            .iter()
            .all(|member| member.id != bob.self_id()),
        "peer commit referencing the non-selected alternative must remove bob"
    );
}

#[tokio::test]
async fn multiple_leavers_stage_one_selfremove_only_commit_excluding_unrelated_proposals() {
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_clock_client(b"alice", alice_storage.clone(), &clock);
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let (mut carol, carol_storage) = build_with_storage(b"carol");
    let (mut dave, dave_storage) = build_with_storage(b"dave");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();
    let dave_kp = dave.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "selfremove multiple leaves".into(),
            description: String::new(),
            members: vec![bob_kp, carol_kp, dave_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let mut welcomes = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
    join_raw(&mut carol, welcomes.remove(0)).await.unwrap();
    join_raw(&mut dave, welcomes.remove(0)).await.unwrap();

    let unrelated = raw_self_update_proposal(&dave_storage, &dave.self_id(), &group_id);
    let bob_leave = raw_self_remove_proposal(&bob_storage, &bob.self_id(), &group_id, b"bob-leave");
    let carol_leave =
        raw_self_remove_proposal(&carol_storage, &carol.self_id(), &group_id, b"carol-leave");
    for proposal in [unrelated, bob_leave, carol_leave] {
        assert!(matches!(
            alice.ingest(proposal).await.unwrap(),
            IngestOutcome::Processed
        ));
    }
    advance_selfremove_auto_commit(&mut alice, &group_id, &clock).await;

    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .unwrap();
    let staged = group.pending_commit().expect("SelfRemove commit staged");
    let proposals: Vec<_> = staged.queued_proposals().collect();
    assert_eq!(proposals.len(), 2);
    assert!(
        proposals
            .iter()
            .all(|queued| matches!(queued.proposal(), Proposal::SelfRemove))
    );
}

#[tokio::test]
async fn selfremove_runtime_deadline_survives_encrypted_reopen_and_clears_after_publish() {
    for reopen in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("alice.sqlite3");
        let key = storage_sqlite::SqlCipherKey::raw([63; 32]);
        let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
        let build = |storage| {
            EngineBuilder::new(storage)
                .legacy_compatibility_profile()
                .identity(pad32(b"alice"))
                .account_identity_proof_signer(proof_signer(b"alice"))
                .feature_registry(selfremove_registry())
                .peeler(Box::new(MockPeeler))
                .convergence_clock(std::sync::Arc::new(clock.clone()))
                .build()
                .unwrap()
        };
        let mut alice = build(SqliteAccountStorage::open_encrypted(&database, &key).unwrap());
        let mut bob = build_client(b"bob");
        let (group_id, created) = alice
            .create_group(CreateGroupRequest {
                name: "leave deadline".into(),
                description: String::new(),
                members: vec![bob.fresh_key_package().await.unwrap()],
                required_features: vec![],
                app_components: vec![],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        let SendResult::GroupCreated { pending, welcomes } = created else {
            panic!("expected group creation");
        };
        let mut welcomes = seal_and_bind(&mut alice, &welcomes);
        alice.confirm_published(pending).await.unwrap();
        join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
        assert_eq!(
            alice
                .scheduled_self_remove_auto_commit_delay_ms(&group_id)
                .unwrap(),
            None
        );
        let SendResult::Proposal { mut msg } = bob
            .send(SendIntent::Leave {
                group_id: group_id.clone(),
            })
            .await
            .unwrap()
        else {
            panic!("expected SelfRemove proposal");
        };
        msg.envelope = TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        };
        assert_eq!(
            bob.scheduled_self_remove_auto_commit_delay_ms(&group_id)
                .unwrap(),
            None,
            "the leaving device cannot commit its own departure"
        );
        alice.ingest(msg).await.unwrap();
        if reopen {
            // Drop the sole database owner; a clone would not test SQLCipher reopen.
            drop(alice);
            alice = build(SqliteAccountStorage::open_encrypted(&database, &key).unwrap());
            alice.hydrate_all_stored_groups().unwrap();
        }
        assert_eq!(
            alice.drain_pending_convergence_groups(),
            vec![group_id.clone()]
        );
        let delay = alice
            .scheduled_self_remove_auto_commit_delay_ms(&group_id)
            .unwrap()
            .expect("a processed SelfRemove must keep the runtime timer armed");
        assert!((10..=50).contains(&delay));
        let elapsed = if reopen {
            0
        } else {
            let SendResult::GroupEvolution { pending, .. } = alice
                .send(SendIntent::SelfUpdate {
                    group_id: group_id.clone(),
                })
                .await
                .unwrap()
            else {
                panic!("expected a real pre-deadline self-update");
            };
            assert_eq!(
                alice
                    .scheduled_self_remove_auto_commit_delay_ms(&group_id)
                    .unwrap(),
                None,
                "pending publication temporarily blocks automatic staging"
            );
            clock.advance_ms(1);
            alice.publish_failed(pending).await.unwrap();
            assert_eq!(
                alice.epoch(&group_id).unwrap(),
                cgka_traits::types::EpochId(1)
            );
            assert_eq!(alice.members(&group_id).unwrap().len(), 2);
            assert!(alice.drain_auto_publish().is_empty());
            assert_eq!(
                alice
                    .scheduled_self_remove_auto_commit_delay_ms(&group_id)
                    .unwrap(),
                Some(delay - 1),
                "publish rollback must preserve the earlier peer Leave deadline"
            );
            1
        };
        clock.advance_ms(delay - 1 - elapsed);
        assert_eq!(
            alice
                .scheduled_self_remove_auto_commit_delay_ms(&group_id)
                .unwrap(),
            Some(1)
        );
        clock.advance_ms(1);
        assert_eq!(
            alice
                .scheduled_self_remove_auto_commit_delay_ms(&group_id)
                .unwrap(),
            Some(0)
        );
        // Explicit clock time, through the same drain: the host entry point's
        // wall-clock slice can expire on a loaded runner before this work lands.
        alice
            .converge_and_drain_queued_outbound_intents(&group_id, clock.now().monotonic_ms)
            .await
            .unwrap();
        let mut publications = alice.drain_auto_publish();
        assert_eq!(publications.len(), 1);
        assert_eq!(
            alice
                .scheduled_self_remove_auto_commit_delay_ms(&group_id)
                .unwrap(),
            None,
            "a staged auto-commit now awaits publication, not another lifecycle wakeup"
        );
        alice
            .confirm_published(publications.remove(0).pending)
            .await
            .unwrap();
        assert_eq!(alice.members(&group_id).unwrap().len(), 1);
        assert_eq!(
            alice
                .scheduled_self_remove_auto_commit_delay_ms(&group_id)
                .unwrap(),
            None
        );
    }
}

#[tokio::test]
async fn selfremove_full_flow_with_auto_commit() {
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    // MIP-03 end-to-end (post-§149):
    //   alice creates group with bob + carol, confirms; both join via welcome
    //   bob (non-admin) sends SelfRemove → Proposal
    //   alice ingests bob's proposal → schedules a delayed SelfRemove commit
    //   drain_auto_publish yields the commit + pending ref
    //   alice confirms publish → epoch 2 applies locally
    //   bob ingests alice's commit → bob's epoch advances, sees himself
    //                                removed
    let mut alice = build_clock_client(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "mip03".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    // Bob (non-admin) leaves.
    let proposal = match bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    {
        SendResult::Proposal { msg } => msg,
        _ => unreachable!(),
    };

    let blocked = bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&bob, b"should not send after leave"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(blocked, EngineError::InvalidTransition(ref t) if t.from == "Leaving" && t.to == "app_message" && t.reason == "leave requested"),
        "leaver must not send app data after SelfRemove proposal; got {blocked:?}"
    );

    // Alice ingests bob's proposal and schedules a delayed SelfRemove-only
    // commit.
    let routed = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..proposal
    };
    carol.ingest(routed.clone()).await.unwrap();
    let outcome = alice.ingest(routed).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Processed));
    let alice_events = alice.drain_events();
    assert!(
        !emits_departure_of(&alice_events, &bob.self_id()),
        "alice must not emit a departure until auto-commit publish is confirmed; got {alice_events:?}"
    );
    assert_eq!(alice.epoch(&group_id).unwrap().0, 1);
    assert_eq!(alice.members(&group_id).unwrap().len(), 3);
    assert!(
        alice.drain_auto_publish().is_empty(),
        "auto-commit should not be staged until the jitter timer fires"
    );
    assert_eq!(
        alice.drain_pending_convergence_groups(),
        vec![group_id.clone()]
    );

    advance_selfremove_auto_commit(&mut alice, &group_id, &clock).await;

    // Alice has a projected pending epoch/member set, but the group is not
    // Stable/applied yet. New sends wait for publish confirmation — retained,
    // not refused: `PendingPublish` owes its exit to a publish outcome, and a
    // relay that stalls that outcome must not make alice's message vanish.
    assert_eq!(alice.epoch(&group_id).unwrap().0, 2);
    let alice_members = alice.members(&group_id).unwrap();
    assert_eq!(
        alice_members.len(),
        2,
        "bob should be removed; got {alice_members:?}"
    );
    let pending_send = alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"wait for auto confirm"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await;
    assert!(
        matches!(pending_send, Ok(SendResult::Queued { .. })),
        "auto-commit leaves alice in PendingPublish, so the app message is retained; got {pending_send:?}"
    );

    // drain_auto_publish yields the commit alice produced.
    let mut auto_msgs = alice.drain_auto_publish();
    assert_eq!(auto_msgs.len(), 1);
    let auto = auto_msgs.remove(0);
    alice.confirm_published(auto.pending).await.unwrap();

    // Confirmation is what releases the retained message, and it is prepared
    // against the epoch the confirm established.
    let mut released = alice.advance_convergence(&group_id).await.unwrap();
    assert_eq!(
        released.len(),
        1,
        "the retained app message should be released once the group is Stable again; got {released:?}"
    );
    assert!(
        matches!(
            released.remove(0),
            SendResult::ApplicationMessage { source_epoch, .. } if source_epoch.0 == 2
        ),
        "the released message must be encrypted under the confirmed epoch"
    );
    let alice_events = alice.drain_events();
    assert!(
        emits_departure_of(&alice_events, &bob.self_id()),
        "alice should emit a departure for bob after confirm; got {alice_events:?}"
    );

    // Own publication and both recipient seams must identify the same
    // authenticated voluntary departure, including its reaction target.
    let leaver = bob.self_id();
    let departure_target = |events: &[cgka_traits::engine::GroupEvent]| {
        let departures: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                cgka_traits::engine::GroupEvent::GroupStateChanged {
                    epoch,
                    actor,
                    change,
                    origin_commit_id,
                    ..
                } if matches!(change,
                    cgka_traits::engine::GroupStateChange::MemberLeft { member }
                    | cgka_traits::engine::GroupStateChange::MemberRemoved { member }
                    if member == &leaver
                ) =>
                {
                    assert_eq!(actor.as_ref(), Some(&leaver));
                    assert_eq!(
                        change,
                        &cgka_traits::engine::GroupStateChange::MemberLeft {
                            member: leaver.clone()
                        }
                    );
                    let material = cgka_traits::app_event::group_system_event_material(
                        &group_id,
                        epoch.0,
                        actor.as_ref(),
                        change,
                    )
                    .unwrap();
                    Some((
                        material.message_id_hex,
                        origin_commit_id.clone().expect("departure origin"),
                    ))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            departures.len(),
            1,
            "one authenticated departure: {events:?}"
        );
        departures.into_iter().next().unwrap()
    };
    let author_target = departure_target(&alice_events);

    // Bob ingests alice's commit — his epoch advances and he sees himself
    // removed. The engine retains his (tombstoned) local group state on removal
    // so the convergence artifacts needed to invalidate a losing removal branch
    // survive (mdk#557 keeps re-add working via a lazy teardown at
    // re-join time, not an eager destroy here).
    let commit = auto.msg;
    let routed = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    carol.ingest(routed.clone()).await.unwrap();
    converge_buffered_commit(&mut carol, &group_id);
    // Publication uses the transport alias; canonical recipient replay uses
    // the content alias. Neither alias participates in the reaction target ID.
    assert_eq!(author_target.1, routed.id);
    let recipient_origin = content_id(&routed);
    let carol_target = departure_target(&carol.drain_events());
    assert_eq!(carol_target.0, author_target.0);
    assert_eq!(carol_target.1, recipient_origin);
    let outcome = bob.ingest(routed).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    assert_eq!(bob.epoch(&group_id).unwrap().0, 2);
    let bob_events = bob.drain_events();
    assert!(
        emits_departure_of(&bob_events, &bob.self_id()),
        "bob should emit a departure for himself; got {bob_events:?}"
    );
    let bob_target = departure_target(&bob_events);
    assert_eq!(bob_target.0, author_target.0);
    assert_eq!(bob_target.1, recipient_origin);
}

#[tokio::test]
async fn selfremove_leaving_gate_survives_engine_rebuild() {
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "mip03".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    let leave = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();
    assert!(
        matches!(leave, SendResult::Proposal { .. }),
        "leave should publish a SelfRemove proposal, got {leave:?}"
    );
    let blocked = bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&bob, b"blocked before restart"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await;
    assert!(
        matches!(blocked, Err(EngineError::InvalidTransition(ref t)) if t.from == "Leaving" && t.to == "app_message" && t.reason == "leave requested"),
        "leaver must be blocked before restart; got {blocked:?}"
    );

    drop(bob);
    let mut bob = build_client_on_storage(b"bob", bob_storage);
    bob.hydrate_all_stored_groups().unwrap();
    let blocked = bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&bob, b"blocked after restart"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await;
    assert!(
        matches!(blocked, Err(EngineError::InvalidTransition(ref t)) if t.from == "Leaving" && t.to == "app_message" && t.reason == "leave requested"),
        "leaver must still be blocked after restart; got {blocked:?}"
    );
}

/// A restart can land between a merged step-down and the drain that sends the
/// SelfRemove (mdk#3014). The restored request is then the group's only work,
/// so hydration schedules the group and the runtime reads whether it is owed.
#[tokio::test]
async fn a_restored_leave_request_that_owes_a_self_remove_wakes_its_group() {
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "restored leave".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = create else {
        unreachable!()
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
    let epoch = bob.epoch(&group_id).unwrap();
    bob_storage
        .put_leave_request(&cgka_traits::storage::LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms: 0,
            last_proposed_epoch: Some(cgka_traits::EpochId(epoch.0 - 1)),
            blocked: None,
        })
        .unwrap();

    drop(bob);
    let mut bob = build_client_on_storage(b"bob", bob_storage);
    bob.hydrate_all_stored_groups().unwrap();
    assert!(bob.leave_redrive_owed(&group_id).unwrap());
    assert!(bob.drain_pending_convergence_groups().contains(&group_id));

    bob.advance_convergence(&group_id).await.unwrap();
    assert_eq!(bob.drain_auto_proposals().len(), 1, "a fresh SelfRemove");
    assert!(!bob.leave_redrive_owed(&group_id).unwrap());
}

/// The last active admin cannot step down (mdk#3014), so its leave is
/// blocked: a drain stages no step-down or SelfRemove, the runtime keeps no
/// wake armed once the request records why (and keeps one until it does).
/// Only Cancel clears it, on a settled group, and the account can send again
/// afterwards.
#[tokio::test]
async fn the_last_admins_leave_is_blocked_until_cancelled() {
    let (mut alice, alice_storage) = build_with_storage(b"alice");
    let mut bob = build_client(b"bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "last admin leave".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = create else {
        unreachable!()
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
    alice_storage
        .put_leave_request(&cgka_traits::storage::LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms: 0,
            last_proposed_epoch: None,
            blocked: None,
        })
        .unwrap();

    assert!(
        alice.leave_redrive_owed(&group_id).unwrap(),
        "a marker not yet recorded keeps a wake owed"
    );
    alice.advance_convergence(&group_id).await.unwrap();
    assert!(alice.drain_auto_publish().is_empty(), "no step-down");
    assert!(alice.drain_auto_proposals().is_empty(), "no SelfRemove");
    assert_eq!(
        alice.leave_blocked(&group_id).unwrap(),
        Some(LeaveBlockReason::LastActiveAdmin)
    );
    assert_eq!(
        alice_storage
            .leave_request(&group_id)
            .unwrap()
            .and_then(|request| request.blocked),
        Some(LeaveBlockReason::LastActiveAdmin),
        "the marker is durable"
    );
    assert!(!alice.leave_redrive_owed(&group_id).unwrap());

    // An unresolved commit could still change who the admins are, so Cancel
    // waits for the group to settle.
    let SendResult::GroupEvolution { msg, pending, .. } = bob
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    else {
        panic!("ordinary leaf update")
    };
    bob.confirm_published(pending).await.unwrap();
    alice.ingest(msg).await.unwrap();
    assert!(alice.has_pending_convergence_inputs(&group_id).unwrap());
    assert!(matches!(
        alice.cancel_leave(&group_id),
        Err(EngineError::LeaveNotBlocked { .. })
    ));
    assert!(alice.leave_in_progress(&group_id).unwrap());
    converge_buffered_commit(&mut alice, &group_id);

    alice.cancel_leave(&group_id).unwrap();
    assert!(!alice.leave_in_progress(&group_id).unwrap());
    assert_eq!(alice_storage.leave_request(&group_id).unwrap(), None);
    alice
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&alice, b"still here"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .expect("a cancelled leave no longer gates sends");
}

/// Cancel is only for a blocked leave (mdk#3014), and it re-checks the
/// selected branch rather than trusting the stored marker: a member's
/// SelfRemove can be committed by anyone, so clearing its request would not
/// stop the departure. The re-drive clears a marker the branch no longer
/// supports.
#[tokio::test]
async fn cancel_refuses_a_leave_that_can_still_finish() {
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "member leave".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = create else {
        unreachable!()
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
    let not_blocked = |result: Result<(), EngineError>| matches!(result, Err(EngineError::LeaveNotBlocked { group_id: ref g }) if *g == group_id);

    assert!(not_blocked(bob.cancel_leave(&group_id)), "no leave");

    // A marker left from another branch, on a member that is no admin here.
    bob_storage
        .put_leave_request(&cgka_traits::storage::LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms: 0,
            last_proposed_epoch: None,
            blocked: Some(LeaveBlockReason::LastActiveAdmin),
        })
        .unwrap();
    assert!(
        not_blocked(bob.cancel_leave(&group_id)),
        "the branch, not the marker, decides"
    );
    assert!(bob.leave_in_progress(&group_id).unwrap());

    bob.advance_convergence(&group_id).await.unwrap();
    assert_eq!(
        bob.drain_auto_proposals().len(),
        1,
        "the SelfRemove goes out"
    );
    assert_eq!(bob.leave_blocked(&group_id).unwrap(), None);
    assert_eq!(
        bob_storage
            .leave_request(&group_id)
            .unwrap()
            .and_then(|request| request.blocked),
        None
    );
    assert!(not_blocked(bob.cancel_leave(&group_id)));
    assert!(bob.leave_in_progress(&group_id).unwrap());
}

#[tokio::test]
async fn selfremove_leave_request_reproposes_when_later_epoch_keeps_member() {
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "mip03".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome_for_bob = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();

    let leave = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();
    assert!(
        matches!(leave, SendResult::Proposal { .. }),
        "leave should publish a SelfRemove proposal, got {leave:?}"
    );
    let blocked = bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&bob, b"blocked while leave is current"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await;
    assert!(
        matches!(blocked, Err(EngineError::InvalidTransition(ref t)) if t.from == "Leaving" && t.to == "app_message" && t.reason == "leave requested"),
        "leaver must be blocked while SelfRemove is current; got {blocked:?}"
    );

    // Alice never saw Bob's SelfRemove. She advances the epoch with a
    // non-removing commit, which makes Bob's epoch-1 SelfRemove stale.
    let rename = alice
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("still includes bob".into()),
            description: None,
        })
        .await
        .unwrap();
    let (commit, pending) = match rename {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();

    let routed = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..commit
    };
    let outcome = bob.ingest(routed).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Buffered { .. }));
    converge_buffered_commit(&mut bob, &group_id);
    let drained = bob.advance_convergence(&group_id).await.unwrap();
    assert!(
        drained.is_empty(),
        "durable leave request should not release ordinary queued sends"
    );
    assert_eq!(bob.epoch(&group_id).unwrap().0, 2);
    assert!(
        bob.members(&group_id)
            .unwrap()
            .iter()
            .any(|member| member.id == bob.self_id()),
        "bob should still be a member after the non-removing commit"
    );

    let reproposals = bob.drain_auto_proposals();
    assert_eq!(
        reproposals.len(),
        1,
        "stale SelfRemove should produce one fresh proposal for the new epoch"
    );

    assert_eq!(
        bob_storage
            .leave_request(&group_id)
            .unwrap()
            .unwrap()
            .last_proposed_epoch,
        Some(cgka_traits::EpochId(2))
    );
    let row = bob_storage.get_message(&reproposals[0].id).unwrap();
    assert_eq!(row.epoch, cgka_traits::EpochId(2));
    let wire = MlsMessageIn::tls_deserialize_exact(reproposals[0].payload.as_slice()).unwrap();
    let protocol: ProtocolMessage = match wire.extract() {
        MlsMessageBodyIn::PublicMessage(message) => message.into(),
        other => panic!("SelfRemove must be a real public proposal: {other:?}"),
    };
    assert_eq!(protocol.epoch().as_u64(), 2);

    let app_send = bob
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&bob, b"still blocked after stale self-remove"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await;
    assert!(
        matches!(app_send, Err(EngineError::InvalidTransition(ref t)) if t.from == "Leaving" && t.to == "app_message" && t.reason == "leave requested"),
        "durable leave request must keep app sends blocked; got {app_send:?}"
    );

    let leave_again = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await;
    // Typed, not `InvalidTransition`: a repeat leave is routine user input (a
    // double tap), not the engine bug that `InvalidTransition` denotes, and
    // callers above the engine need the reason by name. Note the contrast with
    // the app send just above, which stays `InvalidTransition` because a blocked
    // ordinary send really is an illegal transition out of the leaving state.
    assert!(
        matches!(
            leave_again,
            Err(EngineError::LeaveAlreadyRequested { group_id: ref g }) if *g == group_id
        ),
        "bob should not duplicate a SelfRemove proposal for the same new epoch; got {leave_again:?}"
    );
}

/// The already-requested verdict is decided inside the engine, under the same
/// lock as the durable read and write, so it cannot be raced past.
///
/// Callers above the engine (`Marmot::leave_group`) precheck a pending flag for
/// fast UX, but that read and the send that follows it are not atomic: two
/// concurrent leaves can both observe "not pending". Whichever one the engine
/// serializes second must still learn the real reason from here, by name, rather
/// than getting an opaque failure. Guards the error contract this exposes to the
/// bindings.
#[tokio::test]
async fn repeat_leave_in_the_same_epoch_is_classified_by_the_engine() {
    let mut alice = build_client(b"alice");
    let (mut bob, bob_storage) = build_with_storage(b"bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "leave-classification".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome_for_bob = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();

    // First leave records the durable request and mints the proposal.
    let first = bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await;
    assert!(
        matches!(first, Ok(SendResult::Proposal { .. })),
        "the first leave should mint a SelfRemove proposal; got {first:?}"
    );
    let recorded = bob_storage
        .leave_request(&group_id)
        .unwrap()
        .expect("the first leave records a durable request");
    assert!(
        recorded.last_proposed_epoch.is_some(),
        "the durable request must record the epoch it proposed for"
    );

    // Every subsequent leave in the same epoch is refused by name, repeatably —
    // a host retrying must keep getting the same answer, never an opaque one.
    for attempt in 0..3 {
        let repeat = bob
            .send(SendIntent::Leave {
                group_id: group_id.clone(),
            })
            .await;
        match repeat {
            Err(EngineError::LeaveAlreadyRequested { group_id: ref got }) => {
                assert_eq!(*got, group_id, "the error must name the group it refused")
            }
            other => {
                panic!("repeat leave {attempt} must be typed as already-requested; got {other:?}")
            }
        }
    }

    // Refusing a duplicate must not disturb the durable request it protects.
    assert_eq!(
        bob_storage.leave_request(&group_id).unwrap(),
        Some(recorded),
        "refused duplicates must leave the durable request byte-identical"
    );
}

/// A remaining member that observes a peer SelfRemove proposal schedules its
/// own SelfRemove-only commit. The observer remains sendable until the delayed
/// commit is staged; after staging, publish-before-apply blocks new sends.
#[tokio::test]
async fn observed_selfremove_proposal_delays_commit_then_retains_outbound_app_messages() {
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol = build_clock_client(
        b"carol",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "mip03".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    // Bob (non-admin) leaves, producing a standalone SelfRemove proposal.
    let proposal = match bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    {
        SendResult::Proposal { msg } => msg,
        _ => unreachable!(),
    };

    // Carol ingests bob's proposal. Even though Alice has a lower leaf index,
    // Carol is a remaining non-target member and may schedule a SelfRemove-only
    // commit. Convergence handles any race if Alice does the same.
    let routed = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..proposal
    };
    let outcome = carol.ingest(routed).await.unwrap();
    assert!(matches!(outcome, IngestOutcome::Processed));

    assert!(
        carol.drain_auto_publish().is_empty(),
        "observing a SelfRemove should schedule, not immediately stage"
    );
    assert_eq!(carol.epoch(&group_id).unwrap().0, 1);

    // Observers remain sendable until their delayed auto-commit is actually
    // staged.
    let send_result = carol
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&carol, b"hello before selfremove commit"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    assert!(matches!(send_result, SendResult::ApplicationMessage { .. }));

    let due = carol
        .scheduled_self_remove_auto_commit_delay_ms(&group_id)
        .unwrap()
        .expect("the authenticated departure has a real deadline");
    clock.advance_ms(due);
    let due_payload = app_payload_for(&carol, b"hello at the selfremove deadline");
    let due_event_id = MarmotAppEvent::decode(&due_payload).unwrap().id;
    let due_send = carol
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: due_payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    assert!(
        matches!(due_send, SendResult::Queued { .. }),
        "a due automatic Commit must precede the send's own wire: {due_send:?}"
    );

    // Carol now has a projected pending epoch/member set, but the commit is not
    // canonical until its publish obligation is confirmed.
    assert_eq!(carol.epoch(&group_id).unwrap().0, 2);
    let auto = carol.drain_auto_publish();
    assert_eq!(auto.len(), 1, "carol should stage a SelfRemove-only commit");

    // Carol cannot *publish* application data while her SelfRemove-only commit
    // is pending publication, but the payload is retained rather than refused:
    // she observed someone else's departure, and that must not cost her the
    // message she is typing.
    let retained_payload = app_payload_for(&carol, b"hello after observing a proposal");
    let retained_event_id = MarmotAppEvent::decode(&retained_payload).unwrap().id;
    let retained = carol
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: retained_payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await;
    assert!(
        matches!(retained, Ok(SendResult::Queued { .. })),
        "observing a SelfRemove must retain outbound app messages until commit publish resolves; got {retained:?}"
    );

    let auto = auto.into_iter().next().unwrap();
    carol.confirm_published(auto.pending).await.unwrap();

    // Resolving the publish releases the retained payload.
    let released = carol.advance_convergence(&group_id).await.unwrap();
    let released_ids = released
        .iter()
        .map(|result| match result {
            SendResult::ApplicationMessage {
                app_event_id,
                source_epoch,
                ..
            } => {
                assert_eq!(source_epoch.0, 2);
                app_event_id.clone()
            }
            other => panic!("only retained applications release after confirm: {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(released_ids, vec![due_event_id, retained_event_id]);

    let send_result = carol
        .send(SendIntent::AppMessage {
            group_id: group_id.clone(),
            payload: app_payload_for(&carol, b"after confirm"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    assert!(matches!(send_result, SendResult::ApplicationMessage { .. }));
}

#[tokio::test]
async fn leave_requires_stable_epoch_state() {
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create_result) = alice
        .create_group(CreateGroupRequest {
            name: "leave-stable-guard".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let pending = match create_result {
        SendResult::GroupCreated { pending, .. } => pending,
        other => panic!("expected group created, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let pending_invite = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupEvolution { pending, .. } = pending_invite else {
        panic!("pending invite")
    };

    let err = alice
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::InvalidTransition(ref t) if t.from == "PendingPublish" && t.to == "Leave" && t.reason == "leave requires Stable"),
        "{err:?}"
    );
    alice.confirm_published(pending).await.unwrap();
    assert_eq!(alice.members(&group_id).unwrap().len(), 3);
}

#[tokio::test]
async fn historical_legacy_group_enables_lifecycle_after_authentic_leaf_refresh() {
    use cgka_traits::app_components::{
        APP_COMPONENTS_COMPONENT_ID, GROUP_LIFECYCLE_COMPONENT_ID, GROUP_PROFILE_COMPONENT_ID,
        GroupLifecycleV1, GroupProfileV1, encode_components_list, encode_group_lifecycle_v1,
        encode_group_profile_v1,
    };
    use openmls::prelude::{
        AppDataDictionary, AppDataDictionaryExtension, CredentialWithKey, Extension, Extensions,
        MlsGroupCreateConfig,
    };
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let alice_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut alice = build_clock_client(b"historical-alice", alice_storage.clone(), &clock);
    let mut carol = build_clock_client(
        b"historical-carol",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let old_supported = [GROUP_PROFILE_COMPONENT_ID, GROUP_ADMIN_POLICY_COMPONENT_ID];
    let mut bob = EngineBuilder::new(bob_storage.clone())
        .legacy_compatibility_profile()
        .identity(pad32(b"historical-bob"))
        .account_identity_proof_signer(proof_signer(b"historical-bob"))
        .supported_app_components(old_supported)
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap();
    let bob_id = bob.self_id();
    let founder = clone_key_package_for_invite(&bob.fresh_key_package().await.unwrap());
    let alice_kp = clone_key_package_for_invite(&alice.fresh_key_package().await.unwrap());
    let carol_kp = clone_key_package_for_invite(&carol.fresh_key_package().await.unwrap());
    let binding = bob_storage.account_device_signer(&bob_id).unwrap().unwrap();
    let signer = SignatureKeyPair::read(
        bob_storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, bob_storage.mls_storage());
    // Historical protocol producer: create this context directly, never alter
    // an MDK-created group's required components or seed a staged commit.
    let mut dictionary = AppDataDictionary::new();
    dictionary.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&old_supported.into_iter().collect()),
    );
    dictionary.insert(
        GROUP_PROFILE_COMPONENT_ID,
        encode_group_profile_v1(&GroupProfileV1 {
            name: "historical".into(),
            description: String::new(),
        })
        .unwrap(),
    );
    dictionary.insert(
        GROUP_ADMIN_POLICY_COMPONENT_ID,
        encode_admin_policy_for_test(&[
            bob_id.as_slice().to_vec(),
            alice.self_id().as_slice().to_vec(),
        ]),
    );
    let config = MlsGroupCreateConfig::builder().ciphersuite(DEFAULT_CIPHERSUITE)
        .capabilities(founder.leaf_node().capabilities().clone())
        .with_leaf_node_extensions(founder.leaf_node().extensions().clone()).unwrap()
        .wire_format_policy(cgka_engine::wire_format::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .with_group_context_extensions(Extensions::from_vec(vec![
            Extension::RequiredCapabilities(openmls::extensions::RequiredCapabilitiesExtension::new(
                &[openmls::prelude::ExtensionType::AppDataDictionary, openmls::prelude::ExtensionType::Unknown(cgka_engine::account_identity_proof::ACCOUNT_IDENTITY_PROOF_EXTENSION_TYPE)],
                &[openmls::prelude::ProposalType::AppDataUpdate], &[],
            )),
            Extension::AppDataDictionary(AppDataDictionaryExtension::new(dictionary)),
        ]).unwrap())
        .use_ratchet_tree_extension(true).build();
    let mut historical = MlsGroup::new(
        &provider,
        &signer,
        &config,
        CredentialWithKey {
            credential: founder.leaf_node().credential().clone(),
            signature_key: founder.leaf_node().signature_key().clone(),
        },
    )
    .unwrap();
    let (_, welcome, _) = historical
        .add_members(&provider, &signer, &[alice_kp, carol_kp])
        .unwrap();
    historical.merge_pending_commit(&provider).unwrap();
    let gid = GroupId::new(historical.group_id().as_slice().to_vec());
    let welcome: MlsMessageOut = welcome;
    let bytes = welcome.tls_serialize_detached().unwrap();
    for recipient in [&mut alice, &mut carol] {
        let transport = raw_seal(&OutboundWelcome {
            local_id: hash_id(&bytes),
            recipient: recipient.self_id(),
            payload: EncryptedPayload {
                ciphertext: bytes.clone(),
                aad: vec![],
            },
            metadata: None,
        });
        assert_eq!(join_raw(recipient, transport).await.unwrap(), gid);
    }
    assert_eq!(
        alice.disbanding_support_blockers(&gid).unwrap(),
        vec![bob_id.clone()]
    );
    let original = alice_storage.get_group(&gid).unwrap();
    assert_eq!(
        alice
            .app_component(&gid, GROUP_LIFECYCLE_COMPONENT_ID)
            .unwrap(),
        None
    );
    assert!(
        matches!(alice.send(SendIntent::EnableDisbanding { group_id: gid.clone() }).await,
        Err(EngineError::DisbandingUnsupportedMembers { group_id, members }) if group_id == gid && members == vec![bob_id.clone()])
    );
    assert_eq!(alice_storage.get_group(&gid).unwrap(), original);
    assert!(
        MlsGroup::load(alice_storage.mls_storage(), historical.group_id())
            .unwrap()
            .unwrap()
            .pending_commit()
            .is_none()
    );

    // The historical peer upgrades its advertised support with an actual
    // signed UpdatePath, using freshly produced proof-bearing leaf extensions.
    drop(bob);
    let mut bob = build_client_on_storage(b"historical-bob", bob_storage.clone());
    let refreshed = clone_key_package_for_invite(&bob.fresh_key_package().await.unwrap());
    let bundle = historical
        .self_update(
            &provider,
            &signer,
            LeafNodeParameters::builder()
                .with_extensions(refreshed.leaf_node().extensions().clone())
                .build(),
        )
        .unwrap();
    let refresh = proposal_transport(bundle.into_commit(), &gid);
    historical.merge_pending_commit(&provider).unwrap();
    alice.ingest(refresh.clone()).await.unwrap();
    carol.ingest(refresh).await.unwrap();
    clock.advance_ms(1_000);
    // Explicit clock time, through the same drain: the host entry point's
    // wall-clock slice can expire on a loaded runner before this work lands.
    alice
        .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
        .await
        .unwrap();
    carol
        .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
        .await
        .unwrap();
    assert!(alice.disbanding_support_blockers(&gid).unwrap().is_empty());
    let source = alice_storage.get_group(&gid).unwrap();
    let SendResult::GroupEvolution { pending, .. } = alice
        .send(SendIntent::EnableDisbanding {
            group_id: gid.clone(),
        })
        .await
        .unwrap()
    else {
        panic!("enable stages a commit")
    };
    alice.publish_failed(pending).await.unwrap();
    assert_eq!(alice_storage.get_group(&gid).unwrap(), source);
    let SendResult::GroupEvolution { msg, pending, .. } = alice
        .send(SendIntent::EnableDisbanding {
            group_id: gid.clone(),
        })
        .await
        .unwrap()
    else {
        panic!("enable retry")
    };
    alice.confirm_published(pending).await.unwrap();
    carol.ingest(msg).await.unwrap();
    clock.advance_ms(1_000);
    carol
        .converge_and_drain_queued_outbound_intents(&gid, clock.now().monotonic_ms)
        .await
        .unwrap();
    for client in [&alice, &carol] {
        assert_eq!(
            client
                .app_component(&gid, GROUP_LIFECYCLE_COMPONENT_ID)
                .unwrap(),
            Some(encode_group_lifecycle_v1(GroupLifecycleV1::Active))
        );
        assert!(
            client
                .group_record(&gid)
                .unwrap()
                .required_capabilities
                .app_components
                .contains(GROUP_LIFECYCLE_COMPONENT_ID)
        );
    }
    assert_eq!(alice.epoch(&gid).unwrap(), carol.epoch(&gid).unwrap());
    assert!(
        matches!(alice.send(SendIntent::EnableDisbanding { group_id: gid.clone() }).await.unwrap(), SendResult::NoChange { group_id } if group_id == gid)
    );
    assert!(
        MlsGroup::load(alice_storage.mls_storage(), historical.group_id())
            .unwrap()
            .unwrap()
            .pending_commit()
            .is_none()
    );
}

#[tokio::test]
async fn public_remove_refusals_leave_no_state_and_duplicate_targets_remove_once() {
    let (mut alice, storage) = build_with_storage(b"remove-refusals-alice");
    let mut bob = build_client(b"remove-refusals-bob");
    let mut carol = build_client(b"remove-refusals-carol");
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "refusals".into(),
            description: String::new(),
            members: vec![
                bob.fresh_key_package().await.unwrap(),
                carol.fresh_key_package().await.unwrap(),
            ],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("legacy create")
    };
    let welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcomes[0].clone()).await.unwrap();
    join_raw(&mut carol, welcomes[1].clone()).await.unwrap();
    let original = storage.get_group(&gid).unwrap();
    let source_epoch = alice.epoch(&gid).unwrap();
    let mut messages = storage.list_messages(&gid, source_epoch).unwrap();
    messages.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
    let unknown = MemberId::new(pad32(b"remove-refusals-unknown"));
    let cases = [
        vec![],
        vec![alice.self_id()],
        vec![carol.self_id(), unknown.clone()],
    ];
    for (index, targets) in cases.into_iter().enumerate() {
        let error = alice
            .send(SendIntent::RemoveMembers {
                group_id: gid.clone(),
                members: targets,
            })
            .await
            .unwrap_err();
        match index {
            0 => assert!(
                matches!(error, EngineError::Other(ref reason) if reason == "remove requires at least one member"),
                "{error:?}"
            ),
            1 => assert!(
                matches!(error, EngineError::Other(ref reason) if reason == "use SendIntent::Leave to remove the local member"),
                "{error:?}"
            ),
            2 => assert!(
                matches!(error, EngineError::UnknownMember { ref group_id, ref member } if group_id == &gid && member == &unknown),
                "{error:?}"
            ),
            _ => unreachable!(),
        }
        assert_eq!(storage.get_group(&gid).unwrap(), original);
        let mut current_rows = storage.list_messages(&gid, source_epoch).unwrap();
        current_rows.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
        assert_eq!(current_rows, messages);
        let fresh = MlsGroup::load(
            storage.mls_storage(),
            &openmls::group::GroupId::from_slice(gid.as_slice()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(fresh.epoch().as_u64(), source_epoch.0);
        assert!(
            fresh.pending_commit().is_none(),
            "a refusal cannot leave MLS work"
        );
        assert!(alice.epoch_state(&gid).unwrap().is_stable());
        assert!(alice.drain_auto_publish().is_empty());
    }
    // This positive API control reaches native OpenMLS deduplication too; it
    // does not isolate MDK's auxiliary target-list deduplication.
    let SendResult::GroupEvolution { msg, pending, .. } = alice
        .send(SendIntent::RemoveMembers {
            group_id: gid.clone(),
            members: vec![carol.self_id(), carol.self_id()],
        })
        .await
        .unwrap()
    else {
        panic!("duplicate targets still stage one removal")
    };
    let fresh = MlsGroup::load(
        storage.mls_storage(),
        &openmls::group::GroupId::from_slice(gid.as_slice()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fresh.pending_commit().unwrap().remove_proposals().count(),
        1
    );
    alice.confirm_published(pending).await.unwrap();
    bob.ingest(msg).await.unwrap();
    converge_buffered_commit(&mut bob, &gid);
    let mut bob_members = bob.members(&gid).unwrap();
    let mut alice_members = alice.members(&gid).unwrap();
    bob_members.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
    alice_members.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
    assert_eq!(bob_members, alice_members);
    assert_eq!(bob.members(&gid).unwrap().len(), 2);
    let SendResult::ApplicationMessage { msg, .. } = bob
        .send(SendIntent::AppMessage {
            group_id: gid,
            payload: app_payload_for(&bob, b"surviving member"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap()
    else {
        panic!("surviving member remains usable")
    };
    assert!(matches!(
        alice.ingest(msg).await.unwrap(),
        IngestOutcome::Processed
    ));
}

#[tokio::test]
async fn pure_self_update_excludes_an_authentic_stored_peer_proposal() {
    let (mut alice, alice_storage) = build_with_storage(b"pure-alice");
    let (mut bob, bob_storage) = build_with_storage(b"pure-bob");
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "pure update".into(),
            description: String::new(),
            members: vec![bob.fresh_key_package().await.unwrap()],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("legacy create")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
    let proposal = raw_self_update_proposal(&bob_storage, &bob.self_id(), &gid);
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let (mut source, _) = load_group_and_signer(&alice_storage, &alice.self_id(), &gid);
    let before_leaf = source
        .own_leaf_node()
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let message = MlsMessageIn::tls_deserialize_exact(proposal.payload.as_slice()).unwrap();
    let protocol: ProtocolMessage = match message.extract() {
        MlsMessageBodyIn::PrivateMessage(value) => value.into(),
        MlsMessageBodyIn::PublicMessage(value) => value.into(),
        other => panic!("actual signed proposal: {other:?}"),
    };
    let ProcessedMessageContent::ProposalMessage(queued) = source
        .process_message(&provider, protocol)
        .unwrap()
        .into_content()
    else {
        panic!("actual proposal admission")
    };
    assert!(matches!(queued.proposal(), Proposal::Update(_)));
    let reference = queued.proposal_reference_ref().clone();
    source
        .store_pending_proposal(provider.storage(), *queued)
        .unwrap();
    drop(source);
    let fresh = MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(gid.as_slice()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fresh
            .pending_proposals()
            .map(|p| p.proposal_reference_ref().clone())
            .collect::<Vec<_>>(),
        vec![reference.clone()]
    );
    let SendResult::GroupEvolution { msg, pending, .. } = alice
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .await
        .unwrap()
    else {
        panic!("pure own update")
    };
    let staged = MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(gid.as_slice()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        staged.pending_commit().unwrap().queued_proposals().count(),
        0,
        "pure rotation must not consume unrelated proposals"
    );
    assert_eq!(
        staged
            .pending_proposals()
            .map(|p| p.proposal_reference_ref().clone())
            .collect::<Vec<_>>(),
        vec![reference],
        "source proposal is retained before merge"
    );
    alice.confirm_published(pending).await.unwrap();
    let rotated = MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(gid.as_slice()),
    )
    .unwrap()
    .unwrap();
    assert_ne!(
        rotated
            .own_leaf_node()
            .unwrap()
            .tls_serialize_detached()
            .unwrap(),
        before_leaf
    );
    bob.ingest(msg).await.unwrap();
    converge_buffered_commit(&mut bob, &gid);
    assert_eq!(bob.epoch(&gid).unwrap(), alice.epoch(&gid).unwrap());
    let mut bob_members = bob.members(&gid).unwrap();
    let mut alice_members = alice.members(&gid).unwrap();
    bob_members.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
    alice_members.sort_by(|a, b| a.id.as_slice().cmp(b.id.as_slice()));
    assert_eq!(bob_members, alice_members);
}

/// A leave's automatic step-down carries only its admin-policy update: a
/// peer's proposal pending in the store stays there (mdk#3014).
#[tokio::test]
async fn a_leave_step_down_excludes_an_authentic_stored_peer_proposal() {
    let (mut alice, alice_storage) = build_with_storage(b"step-down-alice");
    let (mut bob, bob_storage) = build_with_storage(b"step-down-bob");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (gid, created) = alice
        .create_group(CreateGroupRequest {
            name: "leave step-down".into(),
            description: String::new(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![bob.self_id()],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("legacy create")
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcomes.remove(0)).await.unwrap();
    let proposal = raw_self_update_proposal(&bob_storage, &bob.self_id(), &gid);
    let crypto = cgka_engine::provider::new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let (mut source, _) = load_group_and_signer(&alice_storage, &alice.self_id(), &gid);
    let message = MlsMessageIn::tls_deserialize_exact(proposal.payload.as_slice()).unwrap();
    let protocol: ProtocolMessage = match message.extract() {
        MlsMessageBodyIn::PrivateMessage(value) => value.into(),
        MlsMessageBodyIn::PublicMessage(value) => value.into(),
        other => panic!("actual signed proposal: {other:?}"),
    };
    let ProcessedMessageContent::ProposalMessage(queued) = source
        .process_message(&provider, protocol)
        .unwrap()
        .into_content()
    else {
        panic!("actual proposal admission")
    };
    let reference = queued.proposal_reference_ref().clone();
    source
        .store_pending_proposal(provider.storage(), *queued)
        .unwrap();
    drop(source);
    alice_storage
        .put_leave_request(&cgka_traits::storage::LeaveRequest {
            group_id: gid.clone(),
            requested_at_ms: 0,
            last_proposed_epoch: None,
            blocked: None,
        })
        .unwrap();

    alice.advance_convergence(&gid).await.unwrap();
    assert_eq!(alice.drain_auto_publish().len(), 1, "the step-down");
    let staged = MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(gid.as_slice()),
    )
    .unwrap()
    .unwrap();
    assert!(
        staged
            .pending_commit()
            .unwrap()
            .queued_proposals()
            .all(|queued| matches!(queued.proposal(), Proposal::AppDataUpdate(_))),
        "the step-down must not consume the peer's proposal"
    );
    assert_eq!(
        staged
            .pending_proposals()
            .map(|p| p.proposal_reference_ref().clone())
            .collect::<Vec<_>>(),
        vec![reference],
    );
}

#[tokio::test]
async fn selfremove_auto_commit_publish_failed_rolls_back_projection() {
    let clock = cgka_engine::ManualConvergenceClock::new(1_000, 10_000);
    let mut alice = build_clock_client(
        b"alice",
        SqliteAccountStorage::in_memory_for_test().unwrap(),
        &clock,
    );
    let mut bob = build_client(b"bob");
    let mut carol = build_client(b"carol");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let carol_kp = carol.fresh_key_package().await.unwrap();

    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "mip03 rollback".into(),
            description: "".into(),
            members: vec![bob_kp, carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcome_for_bob, welcome_for_carol) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            (welcomes.remove(0), welcomes.remove(0))
        }
        _ => unreachable!(),
    };
    join_raw(&mut bob, welcome_for_bob).await.unwrap();
    join_raw(&mut carol, welcome_for_carol).await.unwrap();

    let proposal = match bob
        .send(SendIntent::Leave {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    {
        SendResult::Proposal { msg } => msg,
        _ => unreachable!(),
    };
    let routed = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..proposal
    };
    alice.ingest(routed).await.unwrap();
    assert!(alice.drain_auto_publish().is_empty());
    advance_selfremove_auto_commit(&mut alice, &group_id, &clock).await;

    assert_eq!(alice.epoch(&group_id).unwrap().0, 2);
    assert_eq!(alice.members(&group_id).unwrap().len(), 2);
    let mut auto = alice.drain_auto_publish();
    assert_eq!(auto.len(), 1);

    alice.publish_failed(auto.remove(0).pending).await.unwrap();

    assert_eq!(alice.epoch(&group_id).unwrap().0, 1);
    let members = alice.members(&group_id).unwrap();
    assert_eq!(members.len(), 3, "publish_failed should restore bob");
    let events = alice.drain_events();
    assert!(
        !emits_departure_of(&events, &bob.self_id()),
        "failed auto-publish must not emit a departure; got {events:?}"
    );

    advance_selfremove_auto_commit(&mut alice, &group_id, &clock).await;
    assert_eq!(
        alice.drain_auto_publish().len(),
        1,
        "publish failure must leave the retained SelfRemove eligible for retry"
    );
}

// ── Grep invariant: no non-SelfRemove leave path ────────────────────────────

/// Load-bearing comment: `leave_group_via_self_remove` is the ONLY leave
/// path the engine exposes. This test is effectively a grep guard — if
/// anyone adds `mls_group.leave_group(` anywhere in cgka-engine/, CI should
/// fail. Marmot leave is represented as a SelfRemove proposal, never through
/// OpenMLS's legacy direct leave path.
#[test]
fn no_legacy_leave_group_call_in_engine_source() {
    use std::fs;
    use std::path::PathBuf;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = root.join("src");
    let inputs = walk(&src);
    assert!(!inputs.is_empty(), "source guard must inspect Rust inputs");
    let mut selfremove_path = false;
    for entry in inputs {
        let text = fs::read_to_string(&entry).unwrap();
        let code = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let compact: String = code
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        selfremove_path |= compact.contains(".leave_group_via_self_remove(");
        assert!(
            !compact.contains(".leave_group("),
            "found legacy leave_group() in {entry:?}"
        );
        for line in text.lines() {
            // Allow the comment that explicitly names the legacy call.
            if line.trim_start().starts_with("//") {
                continue;
            }
            assert!(
                !line.contains(".leave_group("),
                "found legacy leave_group() in {entry:?}: {line}"
            );
        }
    }
    assert!(
        selfremove_path,
        "the production SelfRemove path must be present"
    );
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.expect("read source directory entry").path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    out
}

/// A forgotten group takes only a Welcome its author dated after the forget.
/// A delivery without an authenticated time, or dated at the forget, is
/// refused, and the refusal is that delivery's alone: the author's delivery
/// of the same Welcome dated after the forget still joins (mdk#3514).
#[tokio::test]
async fn forgotten_group_rejects_welcome_without_authenticated_creation_time() {
    let mut seals = WelcomeSeals::default();
    let mut alice = build_client(b"alice");
    let (mut bob, storage) = build_with_storage(b"bob");
    let key_package = bob.fresh_key_package().await.unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "missing invitation time".into(),
            description: String::new(),
            members: vec![key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("group creation");
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    assert!(bob.forget_group_local(&group_id).unwrap());
    let cutoff = storage
        .group_local_reset_cutoff(&group_id)
        .unwrap()
        .expect("the forget dates a cutoff");
    let welcome = welcomes.remove(0);
    // This delivery is not sealed, so it has no authenticated inner time. A
    // later outer time must not substitute for it, even though the MLS
    // Welcome is valid.
    let unsealed = TransportMessage {
        timestamp: Timestamp(u64::MAX),
        ..welcome.clone()
    };
    assert!(matches!(
        seals.join(&mut bob, unsealed).await,
        Err(cgka_traits::EngineError::InvalidWelcome)
    ));
    let at_the_forget = seals.deliver(&welcome, &bob.self_id(), alice.self_id(), cutoff);
    assert!(matches!(
        seals.join(&mut bob, at_the_forget).await,
        Err(cgka_traits::EngineError::InvalidWelcome)
    ));
    assert!(storage.is_group_forgotten(&group_id).unwrap());
    assert_eq!(
        storage.group_local_reset_cutoff(&group_id).unwrap(),
        Some(cutoff)
    );
    assert!(storage.list_groups().unwrap().is_empty());
    assert!(bob.drain_events().is_empty());

    let after_the_forget = seals.deliver(
        &welcome,
        &bob.self_id(),
        alice.self_id(),
        Timestamp(cutoff.0 + 1),
    );
    assert_eq!(
        seals.join(&mut bob, after_the_forget).await.unwrap(),
        group_id
    );
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap()
    );
}

/// A third party (here co-invitee Bob) rewrapping Carol's single-recipient
/// Welcome to Carol with his own key, dated after Carol forgot the group,
/// fails the check that its sender wrote the Welcome (mdk#3514). That refusal
/// marks only the rewrapped delivery: Alice's honest delivery of the same
/// Welcome still joins. Co-invitees no longer receive identical Welcome bytes
/// (#3516 Rule R11).
#[tokio::test]
async fn a_co_invitees_rewrap_leaves_the_inviters_welcome_joinable() {
    let mut seals = WelcomeSeals::default();
    let mut alice = build_client(b"alice");
    let mut bob = build_client(b"bob");
    let (mut carol, carol_storage) = build_with_storage(b"carol");

    // Carol joins the group, then forgets it on her device.
    let carol_kp = carol.fresh_key_package().await.unwrap();
    let (group_id, created) = alice
        .create_group(CreateGroupRequest {
            name: "rewrapped invitation".into(),
            description: String::new(),
            members: vec![carol_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let SendResult::GroupCreated { pending, welcomes } = created else {
        panic!("group creation");
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut carol, welcomes.remove(0)).await.unwrap();
    assert!(carol.forget_group_local(&group_id).unwrap());
    let cutoff = carol_storage
        .group_local_reset_cutoff(&group_id)
        .unwrap()
        .expect("the forget dates a cutoff");

    // Alice removes Carol, then adds her back with Bob in one Commit.
    let SendResult::GroupEvolution { pending, .. } = alice
        .send(SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![carol.self_id()],
        })
        .await
        .unwrap()
    else {
        panic!("removal commit");
    };
    alice.confirm_published(pending).await.unwrap();
    let SendResult::GroupEvolution {
        pending, welcomes, ..
    } = alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![
                carol.fresh_key_package().await.unwrap(),
                bob.fresh_key_package().await.unwrap(),
            ],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    else {
        panic!("invite commit");
    };
    let mut welcomes = seal_and_bind(&mut alice, &welcomes);
    alice.confirm_published(pending).await.unwrap();
    let for_carol = take_welcome_for(&mut welcomes, &carol.self_id());
    let for_bob = take_welcome_for(&mut welcomes, &bob.self_id());
    assert_ne!(for_bob.payload, for_carol.payload);

    // Bob seals Carol's copy back to Carol with his own key, dated after the forget.
    let rewrap = seals.deliver(
        &for_carol,
        &carol.self_id(),
        bob.self_id(),
        Timestamp(cutoff.0 + 1),
    );
    assert_eq!(
        seals.ingest(&mut carol, rewrap).await.unwrap(),
        IngestOutcome::Ignored {
            category: cgka_traits::ingest::InputRejectionCategory::InvalidEncoding
        }
    );
    assert!(carol_storage.list_groups().unwrap().is_empty());

    let from_alice = seals.deliver(
        &for_carol,
        &carol.self_id(),
        alice.self_id(),
        Timestamp(cutoff.0 + 1),
    );
    assert_eq!(
        seals.ingest(&mut carol, from_alice).await.unwrap(),
        IngestOutcome::Processed
    );
    assert_eq!(
        carol.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap()
    );
}

/// A removed copy retains inbound traffic, bounded by the ring.
///
/// #1840's objection was to UNBOUNDED growth: the pre-#1840 `!is_active()` arm
/// wrote one `Failed` row per post-removal message, which under sustained
/// traffic is storage growth with no ceiling for a group this device left. The
/// answer is a ceiling, not amnesia — each message still reports `Removed` and
/// is retained for the re-join, and the ledger never passes
/// `MAX_RETAINED_ROWS_PER_REMOVED_GROUP` raw rows.
#[tokio::test]
async fn removed_copy_ingest_stays_removed_and_retains_within_the_ring_bound() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-no-ledger-growth").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert!(
        bob_storage.get_group(&group_id).unwrap().removed,
        "precondition: the copy is realized removed"
    );

    let rows_before = bob_storage
        .list_messages(&group_id, cgka_traits::EpochId(0))
        .unwrap()
        .len();

    for round in 0..4u8 {
        let routed_app =
            post_eviction_app_message(&mut alice, &group_id, format!("flood-{round}").as_bytes())
                .await;
        let outcome = bob.ingest(routed_app).await.unwrap();
        assert!(
            matches!(
                outcome,
                IngestOutcome::LocalState {
                    state: LocalIngestState::Removed
                }
            ),
            "round {round}: a removed copy reports Removed; got {outcome:?}"
        );
    }

    let rows_after = bob_storage
        .list_messages(&group_id, cgka_traits::EpochId(0))
        .unwrap()
        .len();
    assert_eq!(
        rows_after,
        rows_before + 4,
        "each refused message is retained for the re-join, exactly once"
    );
    assert_eq!(
        retained_raw_rows(&bob_storage, &group_id),
        4,
        "all four are raw rows retained for the re-join; the ceiling that keeps \
         this a ring rather than a ledger that grows is pinned by \
         `the_removed_copys_retained_rows_are_a_newest_wins_ring`"
    );
}

/// The gate is on the durable record, not on OpenMLS liveness.
///
/// A copy whose record says removed while its OpenMLS state is still active is
/// pathological — a crash between the marker write and the MLS advance, or a
/// removal realized through convergence — but it is exactly the shape that
/// must not fall through to the peel and apply group state the record says this
/// device has no part in. The record is the terminal fact the send gates
/// already read; ingest reads it the same way, and the input joins the ring
/// rather than the group.
#[tokio::test]
async fn removed_record_with_live_mls_state_is_refused_and_retained() {
    let (mut alice, mut bob, bob_storage, group_id, _undelivered_commit) =
        setup_removed_member(b"evict-record-only").await;

    // Bob never applies the removal commit, so his OpenMLS copy stays active;
    // only the durable record carries the terminal marker.
    let mut record = bob_storage.get_group(&group_id).unwrap();
    assert!(!record.removed, "precondition: not yet marked");
    record.removed = true;
    bob_storage.put_group(&record).unwrap();

    let rows_before = bob_storage
        .list_messages(&group_id, cgka_traits::EpochId(0))
        .unwrap()
        .len();

    let routed_app = post_eviction_app_message(&mut alice, &group_id, b"record-only").await;
    let outcome = bob.ingest(routed_app.clone()).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::LocalState {
                state: LocalIngestState::Removed
            }
        ),
        "a removed record is terminal for ingest whatever OpenMLS still holds; got {outcome:?}"
    );
    assert_eq!(
        bob_storage
            .list_messages(&group_id, cgka_traits::EpochId(0))
            .unwrap()
            .len(),
        rows_before + 1,
        "the record gate retains the refused input, and only once"
    );
    assert_eq!(
        bob_storage.get_message(&routed_app.id).unwrap().state,
        MessageState::Retryable,
        "retained in the state the re-join's replay admits"
    );
}

/// A redelivery after the re-join is a duplicate of a message already applied.
///
/// #1840 left the refused id no durable trace so that an eventual relay
/// redelivery would not be answered `Duplicate`. Nothing re-fetches such an id
/// in production, so that hope was never collected on; retention pays the debt
/// directly, from the copy the device already holds. The redelivery, if it ever
/// comes, is then a duplicate in the honest sense — the message is APPLIED, the
/// device is already converged, and the second copy changes nothing.
#[tokio::test]
async fn a_redelivered_refused_commit_duplicates_one_the_rejoin_already_applied() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-rejoin-redelivery").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert!(bob_storage.get_group(&group_id).unwrap().removed);

    // The admin re-adds bob, and the group keeps committing: this one races
    // ahead of the Welcome.
    let (rejoin_welcome, routed_later) =
        readd_bob_then_commit_ahead_of_the_welcome(&mut alice, &mut bob, &group_id).await;

    // It reaches bob while he is still removed: refused, and retained.
    let outcome = bob.ingest(routed_later.clone()).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::LocalState {
                state: LocalIngestState::Removed
            }
        ),
        "a commit arriving before the Welcome is refused on the record; got {outcome:?}"
    );

    // The Welcome lands and the copy is live again; its own replay applies the
    // retained commit.
    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();
    converge_buffered_commit(&mut bob, &group_id);

    // Reopen over the same storage before the redelivery. Without this the
    // in-process caches alone could carry the assertions; the claim under test
    // is about what the refusal and the replay wrote durably, so the durable
    // state must be the only thing left to answer it.
    drop(bob);
    let mut bob = build_client_on_storage(b"bob", bob_storage.clone());
    bob.hydrate_all_stored_groups().unwrap();
    bob.drain_events();
    let converged = alice.epoch(&group_id).unwrap();
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        converged,
        "the join's replay already applied the retained commit"
    );

    // The relay eventually redelivers that exact id. It is now a duplicate in
    // the honest sense, and it moves nothing.
    let outcome = bob.ingest(routed_later).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::Ignored {
                category: cgka_traits::ingest::InputRejectionCategory::Duplicate
            }
        ),
        "a redelivery of an applied message is a duplicate; got {outcome:?}"
    );
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        converged,
        "and it leaves the converged copy exactly where the join left it"
    );
}
/// The re-join replays what the removed copy refused — no relay involved.
///
/// The bytes already reached this device: retaining them is the only thing
/// that makes the catch-up independent of the relay. Nothing re-fetches a
/// refused id in production — the relay SDK marks an event seen on first
/// arrival whatever the engine answered, the app's backfill is unfloored, the
/// transport cursor is account-wide and advances anyway, and the join arms no
/// fetch — so a commit published between the re-add Welcome's minting and its
/// arrival is this device's only copy. `do_join_welcome`'s
/// `replay_buffered_messages` must apply it from storage alone.
#[tokio::test]
async fn a_commit_refused_while_removed_is_replayed_by_the_rejoin_without_redelivery() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-retain-replay").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert!(bob_storage.get_group(&group_id).unwrap().removed);

    let (rejoin_welcome, routed_later) =
        readd_bob_then_commit_ahead_of_the_welcome(&mut alice, &mut bob, &group_id).await;

    // The raced-ahead commit reaches bob while he is still removed.
    let outcome = bob.ingest(routed_later).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::LocalState {
                state: LocalIngestState::Removed
            }
        ),
        "a commit arriving before the Welcome is refused on the record; got {outcome:?}"
    );

    // Restart over the same storage before the Welcome: durable state is the
    // only thing that can carry the raced commit across, and the in-process
    // caches must not be able to stand in for it.
    drop(bob);
    let mut bob = build_client_on_storage(b"bob", bob_storage.clone());
    bob.hydrate_all_stored_groups().unwrap();
    bob.drain_events();

    // The Welcome lands. Nothing is redelivered, ever.
    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();
    converge_buffered_commit(&mut bob, &group_id);

    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "the join's replay must apply the retained commit: a re-added device \
         has no re-fetch to fall back on"
    );
}

/// The message that REALIZES the removal is retained on the same terms.
///
/// It is the first post-removal message on a copy the marker has not reached
/// yet, and the likeliest shape for it is exactly the commit that raced ahead
/// of a re-add Welcome. Refusing it without a row would lose it outright: the
/// realizing arm is reached once per copy, so nothing brings it back.
#[tokio::test]
async fn the_commit_that_realizes_the_removal_is_replayed_by_the_rejoin() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-retain-realizing").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // The silent-eviction shape: OpenMLS records the eviction, the durable
    // record does not, so the next message reaches the realizing arm rather
    // than the record gate.
    let mut record = bob_storage.get_group(&group_id).unwrap();
    record.removed = false;
    record.members = vec![cgka_traits::group::Member {
        id: bob.self_id(),
        credential: bob.self_id().as_slice().to_vec(),
    }];
    bob_storage.put_group(&record).unwrap();

    let (rejoin_welcome, routed_later) =
        readd_bob_then_commit_ahead_of_the_welcome(&mut alice, &mut bob, &group_id).await;

    let outcome = bob.ingest(routed_later).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::LocalState {
                state: LocalIngestState::Removed
            }
        ),
        "the realizing message still classifies Removed; got {outcome:?}"
    );
    assert!(
        bob_storage.get_group(&group_id).unwrap().removed,
        "the realization obligation is unchanged: the copy is marked removed"
    );

    drop(bob);
    let mut bob = build_client_on_storage(b"bob", bob_storage.clone());
    bob.hydrate_all_stored_groups().unwrap();
    bob.drain_events();

    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();
    converge_buffered_commit(&mut bob, &group_id);

    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "the realizing arm owes the same retention as the record gate: this \
         commit has no second delivery either"
    );
}

/// A whole raced interval replays, commits and chat alike.
///
/// The realistic shape is not one commit: the group keeps committing AND
/// talking while the re-add Welcome is in flight. Every one of those events
/// reaches the removed copy first, so the retained ring has to carry the chain
/// in order — each commit applying, each application message surfacing once the
/// epoch that seals it lands.
#[tokio::test]
async fn a_raced_interval_of_commits_and_chat_replays_in_full_after_the_rejoin() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-retain-interval").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert!(bob_storage.get_group(&group_id).unwrap().removed);

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let rejoin_welcome = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };

    // Three commits and, after each, a message sealed under the epoch it
    // opens. All of it races ahead of the Welcome and reaches bob removed.
    const RACED_COMMITS: usize = 3;
    for round in 0..RACED_COMMITS {
        let commit = route_group_commit(
            commit_and_confirm(
                &mut alice,
                SendIntent::SelfUpdate {
                    group_id: group_id.clone(),
                },
            )
            .await,
            &group_id,
        );
        let outcome = bob.ingest(commit).await.unwrap();
        assert!(
            matches!(
                outcome,
                IngestOutcome::LocalState {
                    state: LocalIngestState::Removed
                }
            ),
            "round {round}: raced commit is refused on the record; got {outcome:?}"
        );
        let chat =
            post_eviction_app_message(&mut alice, &group_id, format!("raced-{round}").as_bytes())
                .await;
        let outcome = bob.ingest(chat).await.unwrap();
        assert!(
            matches!(
                outcome,
                IngestOutcome::LocalState {
                    state: LocalIngestState::Removed
                }
            ),
            "round {round}: raced chat is refused on the record; got {outcome:?}"
        );
    }

    // The Welcome lands. Nothing is redelivered.
    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();

    let target = alice.epoch(&group_id).unwrap();
    let mut received = 0usize;
    let mut received_apps = Vec::new();
    for round in 1..=8u64 {
        bob.converge_stored_openmls_messages_at(&group_id, round * 1_000_000)
            .expect("a replayed ring must not fail a pass");
        for event in bob.drain_events() {
            if let cgka_traits::engine::GroupEvent::MessageReceived {
                group_id: id,
                sender,
                payload,
                ..
            } = event
            {
                assert_eq!(id, group_id);
                assert_eq!(sender, alice.self_id());
                received_apps.push(MarmotAppEvent::decode(&payload).unwrap());
                received += 1;
            }
        }
        if bob.epoch(&group_id).unwrap() == target && received == RACED_COMMITS {
            break;
        }
    }
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        target,
        "every raced commit in the ring must apply"
    );
    let mut expected = (0..RACED_COMMITS)
        .map(|round| {
            MarmotAppEvent::decode(&app_payload_for(&alice, format!("raced-{round}"))).unwrap()
        })
        .collect::<Vec<_>>();
    expected.sort_by(|a, b| a.id.cmp(&b.id));
    received_apps.sort_by(|a, b| a.id.cmp(&b.id));
    assert_eq!(
        received_apps, expected,
        "every caller-authored raced event is delivered exactly once"
    );
    assert_eq!(
        received, RACED_COMMITS,
        "and every raced application message must surface behind them"
    );
}

/// Mirrors `message_processor::MAX_RETAINED_ROWS_PER_REMOVED_GROUP`, which is
/// crate-private. A change there is meant to be felt here.
const REMOVED_RING_BOUND: usize = 256;

/// Raw transport rows this group is holding for a later replay.
fn retained_raw_rows(storage: &SqliteAccountStorage, group_id: &GroupId) -> usize {
    storage
        .list_messages_in_states(
            group_id,
            &[MessageState::Retryable],
            cgka_traits::EpochId(0),
        )
        .unwrap()
        .into_iter()
        .filter(|record| {
            StoredMessagePayload::decode(&record.payload)
                .is_ok_and(|payload| payload.as_raw_transport().is_some())
        })
        .count()
}

/// Seed a content-derived `Retryable` row — the shape a retained standalone
/// proposal, or a future-epoch application message the copy cannot decrypt,
/// leaves behind. These survive a removal: only `PeelDeferred` rows are retired
/// when the copy becomes terminal.
fn seed_content_retryable_row(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    msg: &TransportMessage,
) {
    let epoch = storage.get_group(group_id).unwrap().epoch;
    storage
        .put_message(&MessageRecord {
            id: msg.id.clone(),
            group_id: group_id.clone(),
            epoch,
            state: MessageState::Retryable,
            payload: StoredMessagePayload::openmls_wire(msg.clone())
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();
}

/// The ring is a bound on RAW rows, and content rows do not spend its slots.
///
/// A removed copy can hold content-derived `Retryable` rows — retained
/// proposals, undecryptable future-epoch application messages — and the
/// eviction helper must not evict them: they are convergence inputs authored by
/// a seam that authenticated them. Counting them anyway would be the worst of
/// both: every one squeezes raw retention below the bound and makes the next
/// refusal evict a raced commit to make room for a row that is never evicted,
/// and a group whose oldest rows are all content rows would find no
/// candidate at all and grow raw rows without limit — #1840's objection exactly.
#[tokio::test]
async fn content_rows_neither_spend_nor_are_evicted_from_the_removed_ring() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-retain-content").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // Seeded first, so they are the OLDEST rows in insert order — the position
    // from which a miscounted ring does its damage.
    const CONTENT_ROWS: usize = 3;
    let mut content = Vec::new();
    for index in 0..CONTENT_ROWS {
        let msg =
            post_eviction_app_message(&mut alice, &group_id, format!("content-{index}").as_bytes())
                .await;
        seed_content_retryable_row(&bob_storage, &group_id, &msg);
        content.push(msg);
    }

    let mut raw = Vec::new();
    for index in 0..REMOVED_RING_BOUND + 1 {
        let msg =
            post_eviction_app_message(&mut alice, &group_id, format!("raw-{index}").as_bytes())
                .await;
        bob.ingest(msg.clone()).await.unwrap();
        raw.push(msg);
    }

    assert_eq!(
        retained_raw_rows(&bob_storage, &group_id),
        REMOVED_RING_BOUND,
        "the bound is over raw rows, so content rows must not spend its slots"
    );
    assert!(
        matches!(
            bob_storage.get_message(&raw[0].id),
            Err(cgka_traits::storage::StorageError::NotFound)
        ),
        "the one row past the bound evicts the oldest RAW row; got {:?}",
        bob_storage.get_message(&raw[0].id).map(|row| row.state)
    );
    for msg in raw.iter().skip(1) {
        assert_eq!(
            bob_storage.get_message(&msg.id).unwrap().state,
            MessageState::Retryable,
            "no raw row past the oldest is evicted"
        );
    }
    for msg in &content {
        assert_eq!(
            bob_storage.get_message(&msg.id).unwrap().state,
            MessageState::Retryable,
            "a content-derived row is a convergence input, not the ring's to drop"
        );
    }
}

/// Retention is a newest-wins ring, not a licence to grow.
///
/// #1840's objection stands: a removed copy that kept every refused message
/// would grow the durable ledger without bound for a group this device left.
/// The ring answers it — past the bound the OLDEST row is released, which drops
/// the bytes WITHOUT a terminal deduplication verdict, so the host un-sees the
/// id and a later targeted re-fetch can still recover it.
#[tokio::test]
async fn the_removed_copys_retained_rows_are_a_newest_wins_ring() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-retain-ring").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert_eq!(
        retained_raw_rows(&bob_storage, &group_id),
        0,
        "precondition: the removed copy starts with an empty ring"
    );

    const OVERFLOW: usize = 4;
    let mut delivered = Vec::new();
    for index in 0..REMOVED_RING_BOUND + OVERFLOW {
        let msg =
            post_eviction_app_message(&mut alice, &group_id, format!("ring-{index}").as_bytes())
                .await;
        bob.ingest(msg.clone()).await.unwrap();
        delivered.push(msg);
    }

    assert_eq!(
        retained_raw_rows(&bob_storage, &group_id),
        REMOVED_RING_BOUND,
        "the ring holds the bound and no more"
    );
    for (index, msg) in delivered.iter().take(OVERFLOW).enumerate() {
        assert!(
            matches!(
                bob_storage.get_message(&msg.id),
                Err(cgka_traits::storage::StorageError::NotFound)
            ),
            "the oldest {OVERFLOW} rows are evicted; row {index} survived as {:?}",
            bob_storage.get_message(&msg.id).map(|row| row.state)
        );
    }
    for msg in delivered.iter().skip(OVERFLOW) {
        assert_eq!(
            bob_storage.get_message(&msg.id).unwrap().state,
            MessageState::Retryable,
            "everything newer than the evicted prefix is still retained"
        );
    }

    // Released, not failed: the host un-sees the id, so redelivery of that
    // exact event is processed rather than discarded as already-decided.
    let evicted = delivered[0].clone();
    let outcome = bob.ingest(evicted).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::LocalState {
                state: LocalIngestState::Removed
            }
        ),
        "an evicted id is un-seen, so redelivery reaches the gate again and is \
         refused-and-retained rather than discarded as a duplicate; got {outcome:?}"
    );
}

/// The re-join drains the ring in one pass — it does not inherit churn.
///
/// Most of a removal interval's traffic predates the re-add Welcome, and the
/// new copy holds no secret that opens it. Those rows must settle on the
/// join's own replay — terminal, or `PeelDeferred` under its bounded residence
/// budget — rather than sitting `Retryable` and being re-peeled by every later
/// publish-cycle replay. And a branch this copy never held must not halt the
/// group the Welcome just repaired.
#[tokio::test]
async fn the_rejoin_settles_the_whole_ring_without_halting_the_repaired_group() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-retain-drain").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // Pre-Welcome traffic: commits from a branch this copy will never hold,
    // and chat sealed under epochs the replacement copy has no secret for.
    let mut refused = Vec::new();
    for round in 0..3u8 {
        let commit = route_group_commit(
            commit_and_confirm(
                &mut alice,
                SendIntent::SelfUpdate {
                    group_id: group_id.clone(),
                },
            )
            .await,
            &group_id,
        );
        bob.ingest(commit.clone()).await.unwrap();
        refused.push(commit);
        let chat =
            post_eviction_app_message(&mut alice, &group_id, format!("era-{round}").as_bytes())
                .await;
        bob.ingest(chat.clone()).await.unwrap();
        refused.push(chat);
    }
    for msg in &refused {
        assert_eq!(
            bob_storage.get_message(&msg.id).unwrap().state,
            MessageState::Retryable,
            "precondition: the removal interval is retained"
        );
    }

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let rejoin_welcome = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };

    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    let pass = bob
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();

    for msg in &refused {
        let state = bob_storage.get_message(&msg.id).map(|record| record.state);
        assert!(
            !matches!(state, Ok(MessageState::Retryable)),
            "a replayed row must leave the retry lifecycle on the join's own \
             pass, not be re-peeled forever; got {state:?}"
        );
    }
    let still_pending: Vec<_> = bob_storage
        .list_messages_in_states(
            &group_id,
            &[MessageState::Retryable, MessageState::ConvergenceDeferred],
            cgka_traits::EpochId(0),
        )
        .unwrap()
        .iter()
        .map(|record| (record.epoch, record.state))
        .collect();
    assert!(
        still_pending.is_empty(),
        "group-wide: the join's pass must leave no row of the removal interval \
         in a retry or parked state, raw or content-derived; got {still_pending:?}"
    );
    assert!(
        pass.errors.is_empty(),
        "no pass should be asked to reconstruct a branch this copy never held; \
         got {:?}",
        pass.errors
    );
    assert!(
        !bob_storage.get_group(&group_id).unwrap().unrecoverable,
        "a replayed removal interval must not halt the group the Welcome repaired"
    );
    let events = bob.drain_events();
    assert!(
        !events.iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupUnrecoverable { .. }
        )),
        "got {events:?}"
    );
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "and the re-joined copy stays converged"
    );
}

/// Redelivery of a RETAINED id answers `Buffered`, and changes nothing.
///
/// A retained raw row is `Retryable`, and `recorded_message_outcome` maps that
/// to `Buffered` before ingest ever reads the group record — deliberately, so
/// the hot dedup seam does no per-group lookup. So the second copy of a refused
/// message never reaches the gate, and the outcome the host sees is `Buffered`
/// rather than `LocalState { Removed }`. The visible contract changed with
/// retention; what must not change is the durable state.
#[tokio::test]
async fn redelivery_of_a_retained_id_answers_buffered_and_moves_nothing() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-retain-redeliver").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    let routed_app = post_eviction_app_message(&mut alice, &group_id, b"retained-once").await;
    let first = bob.ingest(routed_app.clone()).await.unwrap();
    assert!(
        matches!(
            first,
            IngestOutcome::LocalState {
                state: LocalIngestState::Removed
            }
        ),
        "the first copy reaches the gate; got {first:?}"
    );
    let rows_after_first = bob_storage
        .list_messages(&group_id, cgka_traits::EpochId(0))
        .unwrap()
        .len();
    let raw_after_first = retained_raw_rows(&bob_storage, &group_id);
    let row_after_first = bob_storage.get_message(&routed_app.id).unwrap();

    let second = bob.ingest(routed_app.clone()).await.unwrap();
    // `Buffered.epoch` is the epoch recorded on the row the input is parked in,
    // so the seam reports that row and nothing else.
    assert_eq!(
        second,
        IngestOutcome::Buffered {
            group_id: group_id.clone(),
            epoch: row_after_first.epoch,
        },
        "the durable dedup seam answers a retained row before the gate is \
         reached, reporting that row's epoch"
    );
    assert_eq!(
        bob_storage
            .list_messages(&group_id, cgka_traits::EpochId(0))
            .unwrap()
            .len(),
        rows_after_first,
        "no duplicate row"
    );
    assert_eq!(
        retained_raw_rows(&bob_storage, &group_id),
        raw_after_first,
        "the ring is unchanged, so a redelivery flood cannot churn it"
    );
    let row_after_second = bob_storage.get_message(&routed_app.id).unwrap();
    assert_eq!(
        (row_after_second.state, row_after_second.epoch),
        (row_after_first.state, row_after_first.epoch),
        "and the retained row is not re-stamped"
    );
}

/// A removal realized mid-replay must not relabel the rows behind it.
///
/// `replay_buffered_messages` retires a replayed row as `Processed` once
/// ingest has classified it. `Processed` is an OpenMLS graph input state and
/// is outside `unresolved_commit_state`, so a row stamped that way is scored
/// as canonical evidence and survives the re-join retirement — for a message
/// this device never applied. When the replay loop realizes our own removal
/// partway through, every row behind it is refused on the record and must keep
/// its retained state instead.
#[cfg(feature = "test-policy-overrides")]
#[tokio::test]
async fn removal_realized_mid_replay_leaves_later_buffered_rows_retained() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-midreplay").await;
    // Settle the replayed removal commit inside the replay loop rather than a
    // wall-clock quiescence window later, so the loop itself crosses the
    // removal boundary the way a slower device does.
    bob.set_convergence_policy(cgka_engine::canonicalization::CanonicalizationPolicy {
        settlement_quiescence_ms: 0,
        ..cgka_engine::canonicalization::CanonicalizationPolicy::default()
    })
    .unwrap();

    // Bob holds a publication, so inbound traffic is retained for replay.
    let bob_pending = match bob
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { pending, .. } => pending,
        other => panic!("expected GroupEvolution, got {other:?}"),
    };

    let routed_app = post_eviction_app_message(&mut alice, &group_id, b"behind-the-removal").await;
    let removal_id = routed_commit.id.clone();
    let later_id = routed_app.id.clone();

    for msg in [routed_commit, routed_app] {
        let outcome = bob.ingest(msg).await.unwrap();
        assert!(
            matches!(outcome, IngestOutcome::Buffered { .. }),
            "a held publication retains inbound traffic; got {outcome:?}"
        );
    }

    // The publish fails, which replays both retained rows in order.
    bob.publish_failed(bob_pending).await.unwrap();
    assert!(
        bob_storage.get_group(&group_id).unwrap().removed,
        "precondition: the replayed removal commit realized the eviction"
    );

    // The removal commit itself was applied, so its raw wrapper leaves the
    // retry lifecycle; only the row refused behind it keeps its slot.
    let removal = bob_storage.get_message(&removal_id).unwrap();
    assert_eq!(
        removal.state,
        MessageState::Processed,
        "the applied removal commit's raw wrapper must be retired"
    );
    let later = bob_storage.get_message(&later_id).unwrap();
    assert_ne!(
        later.state,
        MessageState::Processed,
        "a row refused on the removed record was never applied and must not be \
         relabelled a canonicalization input"
    );
    assert_eq!(
        later.state,
        MessageState::Retryable,
        "the refused row keeps its retry slot so a re-join replay can process it"
    );
}

/// Realizing the removal retains the message that realized it.
///
/// The realizing arm is the FIRST post-removal message on a copy the marker
/// has not reached yet, and it is the one most likely to be a commit racing
/// ahead of a re-add Welcome — so it owes the record gate's retention, and owes
/// it more: the arm runs once per copy, so a message dropped here has no second
/// chance at all. Retained `Retryable`, not `Failed`:
/// `replay_buffered_messages` admits only `Created | Retryable | PeelDeferred`,
/// and `Failed` answers `Duplicate` on redelivery, so a `Failed` row would lose
/// the message to this device for good.
#[tokio::test]
async fn realizing_the_removal_retains_one_row_for_the_realizing_message() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-realize-no-row").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // The silent-eviction shape: OpenMLS records the eviction, the durable
    // record does not. The next message reaches the realizing arm.
    let mut record = bob_storage.get_group(&group_id).unwrap();
    record.removed = false;
    record.members = vec![cgka_traits::group::Member {
        id: bob.self_id(),
        credential: bob.self_id().as_slice().to_vec(),
    }];
    bob_storage.put_group(&record).unwrap();

    let rows_before = bob_storage
        .list_messages(&group_id, cgka_traits::EpochId(0))
        .unwrap()
        .len();

    let routed_app = post_eviction_app_message(&mut alice, &group_id, b"realizing").await;
    let outcome = bob.ingest(routed_app.clone()).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::LocalState {
                state: LocalIngestState::Removed
            }
        ),
        "the realizing message still classifies Removed; got {outcome:?}"
    );
    assert!(
        bob_storage.get_group(&group_id).unwrap().removed,
        "the realization obligation is unchanged: the copy is marked removed"
    );
    assert_eq!(
        bob_storage
            .list_messages(&group_id, cgka_traits::EpochId(0))
            .unwrap()
            .len(),
        rows_before + 1,
        "the message that realized the removal is retained, exactly once"
    );
    assert_eq!(
        bob_storage.get_message(&routed_app.id).unwrap().state,
        MessageState::Retryable,
        "and in the state the re-join's replay admits"
    );
}

/// A commit from an epoch below this copy's own history stays out of
/// convergence even while a pass is open.
///
/// The admission gate reads an open pass as licence to admit any in-horizon
/// past-epoch commit, which is right for a rival of a branch this copy could
/// rewind onto. Below the epoch the copy was installed at there is no such
/// branch: retained anchors only ever cover the rewind horizon below the
/// current copy's own tip and never reach beneath its first join, so admitting
/// one hands the pass a candidate whose state it cannot reconstruct. The
/// ordinary past-epoch arm is the whole answer. No re-join here — the plain
/// first-join shape carries the same floor.
#[tokio::test]
async fn commit_below_this_copys_install_epoch_is_refused_while_a_pass_is_open() {
    let mut alice = build_client(b"below-install-alice");
    let mut bob = build_client(b"below-install-bob");
    let (mut carol, carol_storage) = build_with_storage(b"below-install-carol");

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (group_id, create) = alice
        .create_group(CreateGroupRequest {
            name: "below-install".into(),
            description: "".into(),
            members: vec![bob_kp],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, mut welcomes) = match create {
        SendResult::GroupCreated { pending, welcomes } => {
            (pending, seal_and_bind(&mut alice, &welcomes))
        }
        other => panic!("expected GroupCreated, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    join_raw(&mut bob, welcomes.remove(0)).await.unwrap();

    // An in-horizon epoch that exists BEFORE carol is ever invited.
    let below_install = route_group_commit(
        commit_and_confirm(
            &mut alice,
            SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            },
        )
        .await,
        &group_id,
    );

    let carol_kp = carol.fresh_key_package().await.unwrap();
    let (carol_welcome, invite_pending) = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![carol_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => (seal_and_bind(&mut alice, &welcomes).remove(0), pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(invite_pending).await.unwrap();
    join_raw(&mut carol, carol_welcome).await.unwrap();
    carol.drain_events();

    let install_epoch = carol.epoch(&group_id).unwrap();
    let record = carol_storage.get_group(&group_id).unwrap();
    assert_eq!(record.local_copy_install_epoch, install_epoch);
    assert_eq!(record.join_epoch, install_epoch);

    // Open a pass the ordinary way: one commit at carol's own tip, buffered
    // by ingest and deliberately left unconverged.
    let at_the_tip = route_group_commit(
        commit_and_confirm(
            &mut alice,
            SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            },
        )
        .await,
        &group_id,
    );
    assert!(
        matches!(
            carol.ingest(at_the_tip).await.unwrap(),
            IngestOutcome::Buffered { .. }
        ),
        "a commit at the tip opens the pass this test needs"
    );
    let open_pass = carol_storage
        .convergence_pass(&group_id)
        .unwrap()
        .expect("a pass is open");
    assert!(open_pass.is_active(), "got {:?}", open_pass.phase);

    let outcome = carol.ingest(below_install.clone()).await.unwrap();

    assert!(
        matches!(
            outcome,
            IngestOutcome::Stale {
                reason: cgka_traits::ingest::StaleReason::AlreadyAtEpoch { .. }
            }
        ),
        "a commit from below the install epoch takes the ordinary past-epoch \
         arm, not convergence admission; got {outcome:?}"
    );
    assert!(
        !carol_storage.get_group(&group_id).unwrap().unrecoverable,
        "refusing a commit this copy never had state for must not halt the group"
    );
    let events = carol.drain_events();
    assert!(
        !events.iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupUnrecoverable { .. }
        )),
        "got {events:?}"
    );
    let live: Vec<_> = carol_storage
        .list_messages_in_states(
            &group_id,
            &[
                MessageState::Created,
                MessageState::Retryable,
                MessageState::PeelDeferred,
                MessageState::ConvergenceDeferred,
            ],
            cgka_traits::EpochId(0),
        )
        .unwrap()
        .into_iter()
        .filter(|record| record.id == content_id(&below_install))
        .map(|record| (record.epoch, record.state))
        .collect();
    assert!(
        live.is_empty(),
        "it must not be left a live canonicalization input steering later \
         passes; got {live:?}"
    );
    let pass_after = carol_storage
        .convergence_pass(&group_id)
        .unwrap()
        .expect("the open pass survives");
    assert_eq!(pass_after.generation, open_pass.generation);
    assert!(pass_after.is_active(), "got {:?}", pass_after.phase);
}

/// Stage one group evolution and confirm it published, returning its commit.
async fn commit_and_confirm(
    engine: &mut Engine<SqliteAccountStorage>,
    intent: SendIntent,
) -> TransportMessage {
    let (msg, pending) = match engine.send(intent).await.unwrap() {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    engine.confirm_published(pending).await.unwrap();
    msg
}

fn route_group_commit(msg: TransportMessage, group_id: &GroupId) -> TransportMessage {
    TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..msg
    }
}

/// A commit from below this local copy's install epoch is not a rival.
///
/// After a re-add, commits the group published during the eviction era are
/// still in flight. They fork from epochs this copy never held, so no rewind
/// target for them exists or ever could — the same fact that lets a
/// replacement Welcome retire the retained commits below its own epoch. The
/// convergence admission gate's missing-anchor alarm is for a gap in the
/// copy's OWN history, and the only thing that used to keep eviction-era
/// commits out of it was `join_epoch` — which a replacement Welcome
/// deliberately records as 0 so prior-interval application messages stay
/// decryptable. So ordinary relay redelivery after a re-add admitted them as
/// rivals of a branch this device can never reconstruct: the pass errors on
/// unavailable candidate state and parks one of them `ConvergenceDeferred`,
/// where it stays a live canonicalization input steering every later pass's
/// rewind target.
#[tokio::test]
async fn eviction_era_commits_redelivered_after_a_rejoin_are_not_rivals() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-era-redelivery").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert!(bob_storage.get_group(&group_id).unwrap().removed);

    // The group keeps committing while bob is gone. Both land inside the
    // rewind horizon of the epoch he is about to re-join at.
    let mut eviction_era = Vec::new();
    for _ in 0..2 {
        let (msg, pending) = match alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .await
            .unwrap()
        {
            SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
            other => panic!("expected GroupEvolution, got {other:?}"),
        };
        alice.confirm_published(pending).await.unwrap();
        eviction_era.push(TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        });
    }

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (rejoin_welcome, invite_pending) = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => (seal_and_bind(&mut alice, &welcomes).remove(0), pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(invite_pending).await.unwrap();
    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();

    // The relay finally redelivers the eviction-era commits.
    let mut outcomes = Vec::new();
    for msg in &eviction_era {
        outcomes.push(bob.ingest(msg.clone()).await.unwrap());
    }
    let pass = bob
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();

    assert!(
        !bob_storage.get_group(&group_id).unwrap().unrecoverable,
        "redelivered eviction-era traffic must not halt the group the Welcome repaired"
    );
    let events = bob.drain_events();
    assert!(
        !events.iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupUnrecoverable { .. }
        )),
        "got {events:?}"
    );
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "bob stays converged with the group he was re-added to"
    );
    assert!(
        outcomes.iter().all(|outcome| matches!(
            outcome,
            IngestOutcome::Stale {
                reason: cgka_traits::ingest::StaleReason::AlreadyAtEpoch { .. }
            }
        )),
        "an eviction-era commit falls through to the ordinary past-epoch arm — \
         terminally stale, not a rival awaiting adjudication; got {outcomes:?}"
    );
    assert!(
        pass.errors.is_empty(),
        "no pass should be asked to reconstruct a branch this copy never held; \
         got {:?}",
        pass.errors
    );
    let live: Vec<_> = bob_storage
        .list_messages_in_states(
            &group_id,
            &[
                MessageState::Created,
                MessageState::Retryable,
                MessageState::PeelDeferred,
                MessageState::ConvergenceDeferred,
            ],
            cgka_traits::EpochId(0),
        )
        .unwrap()
        .iter()
        .map(|record| (record.epoch, record.state))
        .collect();
    assert!(
        live.is_empty(),
        "an eviction-era commit must not be left a live canonicalization input \
         steering later passes; got {live:?}"
    );
}

/// Seed a raw transport row exactly as a pre-#1840 build's realizing arm would
/// The pending-work snapshot treats the removed copy's raw ring rows as parked:
/// nothing on this device processes them until a re-add Welcome replays them.
/// A content-derived `Retryable` row on the same copy is different — it is a
/// convergence input the re-join's pass owns and removal never retires it — so
/// it keeps counting as durable work.
#[cfg(feature = "test-conformance-snapshot")]
#[tokio::test]
async fn only_the_removed_copys_raw_ring_rows_are_parked_in_pending_work() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-parked-rows").await;
    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert!(bob_storage.get_group(&group_id).unwrap().removed);

    for label in [b"raw-one".as_slice(), b"raw-two".as_slice()] {
        let msg = post_eviction_app_message(&mut alice, &group_id, label).await;
        bob.ingest(msg).await.unwrap();
    }
    assert_eq!(retained_raw_rows(&bob_storage, &group_id), 2);
    assert_eq!(
        bob.conformance_pending_work_snapshot(&group_id)
            .unwrap()
            .stored_retryable_messages,
        0,
        "the ring's raw rows are parked for the re-join, not pending work"
    );

    let content = post_eviction_app_message(&mut alice, &group_id, b"content-row").await;
    bob_storage
        .put_message(&MessageRecord {
            id: content.id.clone(),
            group_id: group_id.clone(),
            epoch: bob_storage.get_group(&group_id).unwrap().epoch,
            state: MessageState::Retryable,
            payload: StoredMessagePayload::openmls_wire(content.clone())
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();
    assert_eq!(
        bob.conformance_pending_work_snapshot(&group_id)
            .unwrap()
            .stored_retryable_messages,
        1,
        "a content-derived row on the removed copy is durable work the re-join's pass owns"
    );
}

/// have written it: `Failed`, stamped with the removed copy's own epoch.
fn seed_legacy_refused_row(
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
    msg: &TransportMessage,
) {
    let epoch = storage.get_group(group_id).unwrap().epoch;
    storage
        .put_message(&MessageRecord {
            id: msg.id.clone(),
            group_id: group_id.clone(),
            epoch,
            state: MessageState::Failed,
            payload: StoredMessagePayload::raw_transport(msg.clone())
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();
}

/// A re-add Welcome must re-open the rows the eviction era refused, so the
/// join's own replay processes them without waiting on the relay.
///
/// `Failed` on those rows is a verdict on the copy that is being discarded, not
/// on the message. It is in neither `replay_buffered_messages`' replayable set
/// nor `unresolved_commit_state`, so a commit that raced ahead of this Welcome
/// would otherwise be invisible to every later pass and the device would sit
/// behind the group it was just re-added to. No redelivery here: the join alone
/// must catch the copy up.
#[tokio::test]
async fn rejoin_reopens_refused_rows_and_catches_up_without_redelivery() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-rejoin-reopen").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();
    assert!(bob_storage.get_group(&group_id).unwrap().removed);

    let (rejoin_welcome, routed_later) =
        readd_bob_then_commit_ahead_of_the_welcome(&mut alice, &mut bob, &group_id).await;

    // The commit reaches bob while he is still removed. A pre-#1840 build
    // recorded it `Failed`; that row is what this device wakes up holding.
    let outcome = bob.ingest(routed_later.clone()).await.unwrap();
    assert!(matches!(
        outcome,
        IngestOutcome::LocalState {
            state: LocalIngestState::Removed
        }
    ));
    seed_legacy_refused_row(&bob_storage, &group_id, &routed_later);

    // The Welcome lands. Nothing else is delivered.
    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();
    converge_buffered_commit(&mut bob, &group_id);

    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "the join's own replay must process the refused commit: a re-added \
         device cannot depend on the relay redelivering it"
    );
}

/// Re-add bob, then publish one more commit that races ahead of his Welcome.
/// Returns the Welcome and the raced-ahead commit routed for group ingestion.
async fn readd_bob_then_commit_ahead_of_the_welcome(
    alice: &mut Engine<SqliteAccountStorage>,
    bob: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
) -> (TransportMessage, TransportMessage) {
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let (rejoin_welcome, invite_pending) = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => (seal_and_bind(alice, &welcomes).remove(0), pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(invite_pending).await.unwrap();

    let (later_commit, later_pending) = match alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(later_pending).await.unwrap();
    let routed_later = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..later_commit
    };
    (rejoin_welcome, routed_later)
}

/// The re-open is durable, and the device no longer depends on redelivery.
///
/// A device that was removed has usually been restarted since: the legacy
/// `Failed` rows are all it wakes up holding, and its in-memory caches are
/// empty. The join must still catch it up from storage alone — and the relay
/// redelivery that eventually follows must find the message already applied
/// rather than lost.
#[tokio::test]
async fn a_restarted_device_catches_up_from_the_reopened_rows_alone() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-rejoin-redeliver").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    let (rejoin_welcome, routed_later) =
        readd_bob_then_commit_ahead_of_the_welcome(&mut alice, &mut bob, &group_id).await;
    bob.ingest(routed_later.clone()).await.unwrap();
    seed_legacy_refused_row(&bob_storage, &group_id, &routed_later);

    // Restart before the Welcome: durable state is the only thing that can
    // carry the refused commit across.
    drop(bob);
    let mut bob = build_client_on_storage(b"bob", bob_storage.clone());
    bob.hydrate_all_stored_groups().unwrap();
    bob.drain_events();

    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();
    converge_buffered_commit(&mut bob, &group_id);
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "a restarted device must catch up from the re-opened rows alone"
    );

    // The relay eventually redelivers. It is a duplicate of a message this
    // device has now APPLIED — the outcome the dead `Failed` row used to fake
    // for a message it had never applied at all.
    let outcome = bob.ingest(routed_later).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::Ignored {
                category: cgka_traits::ingest::InputRejectionCategory::Duplicate
            }
        ),
        "got {outcome:?}"
    );
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "and it costs nothing: the device stays converged"
    );
}

/// A re-opened row that is genuinely dead must re-terminalize through ordinary
/// ingest, not sit `Retryable` forever.
///
/// The re-open deliberately makes no epoch judgement — a raw row's wire epoch
/// is unreadable without a peel, and its stamped `epoch` column is the
/// discarded copy's — so removed-era traffic the new copy can never apply is
/// re-opened alongside the commit that matters. The cost must be one pass, not
/// a permanently retained row.
#[tokio::test]
async fn a_genuinely_dead_reopened_row_terminalizes_again_after_the_join() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-rejoin-dead-row").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // An application message from the eviction era: sealed under an epoch the
    // replacement copy never holds, so nothing can ever apply it.
    let dead_app = post_eviction_app_message(&mut alice, &group_id, b"dead-era").await;
    bob.ingest(dead_app.clone()).await.unwrap();
    seed_legacy_refused_row(&bob_storage, &group_id, &dead_app);

    // A row from BELOW the eviction era — the shape a `PeelDeferred` row
    // retired at removal leaves, stamped `EpochId(0)`. The re-open's epoch
    // bound must not reach it.
    let below_era = post_eviction_app_message(&mut alice, &group_id, b"below-era").await;
    bob_storage
        .put_message(&MessageRecord {
            id: below_era.id.clone(),
            group_id: group_id.clone(),
            epoch: cgka_traits::EpochId(0),
            state: MessageState::Failed,
            payload: StoredMessagePayload::raw_transport(below_era.clone())
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();

    let (rejoin_welcome, routed_later) =
        readd_bob_then_commit_ahead_of_the_welcome(&mut alice, &mut bob, &group_id).await;
    bob.ingest(routed_later.clone()).await.unwrap();
    seed_legacy_refused_row(&bob_storage, &group_id, &routed_later);

    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();
    converge_buffered_commit(&mut bob, &group_id);

    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "precondition: the re-open ran and the live commit among these rows applied"
    );
    let state = bob_storage.get_message(&dead_app.id).unwrap().state;
    assert!(
        !matches!(
            state,
            MessageState::Created | MessageState::Retryable | MessageState::PeelDeferred
        ),
        "a dead row must re-terminalize through ordinary ingest rather than \
         stay retained forever; got {state:?}"
    );
    assert_eq!(
        bob_storage.get_message(&below_era.id).unwrap().state,
        MessageState::Failed,
        "a row stamped below the discarded copy's epoch is outside the eviction \
         era the re-open exists for and must be left alone"
    );
}

/// The re-open is bounded to a copy that was actually evicted.
///
/// A replacement Welcome for a copy that was never removed has no eviction era
/// behind it, so its `Failed` rows are genuine verdicts on messages this device
/// really did refuse. Re-opening those would be pure churn: every one of them
/// would be peeled and re-classified on a join that repaired something else.
#[tokio::test]
async fn a_replacement_welcome_for_a_copy_that_was_not_removed_leaves_failed_rows_alone() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-rejoin-not-removed").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    let (rejoin_welcome, routed_later) =
        readd_bob_then_commit_ahead_of_the_welcome(&mut alice, &mut bob, &group_id).await;
    bob.ingest(routed_later.clone()).await.unwrap();
    seed_legacy_refused_row(&bob_storage, &group_id, &routed_later);

    // Same Welcome, same row — but the copy this join discards does not record
    // an eviction, so the join is repairing something other than a removal.
    let mut record = bob_storage.get_group(&group_id).unwrap();
    record.removed = false;
    bob_storage.put_group(&record).unwrap();

    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();

    assert_eq!(
        bob_storage.get_message(&routed_later.id).unwrap().state,
        MessageState::Failed,
        "a replacement Welcome that is not repairing an eviction must leave \
         genuine Failed verdicts alone"
    );
}

/// A re-opened row holding an ETERNAL eviction-era commit is terminal, not a
/// rival.
///
/// The re-open makes no epoch judgement, so a legacy `Failed` row holding a
/// commit the group published while this device was removed is handed back to
/// ingest alongside the one that matters. Below the new copy's install epoch it
/// is not a rival of anything — the same rule that protects plain relay
/// redelivery — so it terminalizes rather than dragging a pass onto state this
/// copy never held.
#[tokio::test]
async fn a_reopened_eviction_era_commit_is_not_treated_as_a_rival() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-rejoin-era-row").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // A commit the group published while bob was removed, recorded the way a
    // pre-#1840 build recorded every post-removal message.
    let (era_commit, era_pending) = match alice
        .send(SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution { msg, pending, .. } => (msg, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    alice.confirm_published(era_pending).await.unwrap();
    let routed_era = TransportMessage {
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: group_id.as_slice().to_vec(),
        },
        ..era_commit
    };
    bob.ingest(routed_era.clone()).await.unwrap();
    seed_legacy_refused_row(&bob_storage, &group_id, &routed_era);

    let (rejoin_welcome, routed_later) =
        readd_bob_then_commit_ahead_of_the_welcome(&mut alice, &mut bob, &group_id).await;
    bob.ingest(routed_later.clone()).await.unwrap();
    seed_legacy_refused_row(&bob_storage, &group_id, &routed_later);

    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    let events = bob.drain_events();
    let pass = bob
        .converge_stored_openmls_messages_at(&group_id, 1_000_000)
        .unwrap();

    assert!(
        !bob_storage.get_group(&group_id).unwrap().unrecoverable,
        "a re-opened eviction-era commit must not halt the group the Welcome repaired"
    );
    assert!(
        !events.iter().any(|event| matches!(
            event,
            cgka_traits::engine::GroupEvent::GroupUnrecoverable { .. }
        )),
        "got {events:?}"
    );
    assert!(
        pass.errors.is_empty(),
        "no pass should be asked to reconstruct a branch this copy never held; \
         got {:?}",
        pass.errors
    );
    // The RAW wrapper alone proves nothing: on the bug path
    // `buffer_openmls_message_into_convergence` retires it `Processed` and it
    // is the CONTENT row that parks `ConvergenceDeferred`. Assert over every
    // row the group holds instead.
    let live: Vec<_> = bob_storage
        .list_messages_in_states(
            &group_id,
            &[
                MessageState::Created,
                MessageState::Retryable,
                MessageState::PeelDeferred,
                MessageState::ConvergenceDeferred,
            ],
            cgka_traits::EpochId(0),
        )
        .unwrap()
        .iter()
        .map(|record| (record.epoch, record.state))
        .collect();
    assert!(
        live.is_empty(),
        "a re-opened eviction-era commit must not be left a live canonicalization \
         input steering later passes; got {live:?}"
    );
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "and the commit that raced ahead of the Welcome still applies"
    );
}

/// Must match `cgka_engine::message_processor::MAX_DEFERRED_ROWS_PER_SWEEP`,
/// the bound the re-open reuses. It is `pub(crate)`, so an integration test
/// cannot name it.
const REOPEN_SWEEP_BOUND: usize = 64;

/// The re-open's bound counts ELIGIBLE rows, not rows inspected.
///
/// Raced-ahead commits apply as a chain: the copy cannot advance past the
/// oldest one it is missing. So if an ineligible `Failed` row — content-derived
/// or undecodable — that happens to sit newer in insert order consumes a slot
/// in the newest-first bound, the row it displaces is the OLDEST raced commit,
/// which is exactly the one the whole chain hangs off. The device then stalls
/// at the epoch the Welcome installed while holding every later commit.
#[tokio::test]
async fn the_reopen_bound_is_not_spent_on_rows_it_cannot_reopen() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-rejoin-bound").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // The admin re-adds bob...
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let rejoin_welcome = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };

    // ...and exactly the bound's worth of commits race ahead of the Welcome.
    // A pre-#1840 build recorded each one `Failed`, oldest first.
    for _ in 0..REOPEN_SWEEP_BOUND {
        let raced = match alice
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .await
            .unwrap()
        {
            SendResult::GroupEvolution { msg, pending, .. } => {
                alice.confirm_published(pending).await.unwrap();
                msg
            }
            other => panic!("expected GroupEvolution, got {other:?}"),
        };
        let routed = TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..raced
        };
        bob.ingest(routed.clone()).await.unwrap();
        seed_legacy_refused_row(&bob_storage, &group_id, &routed);
    }

    // One row the re-open can never act on, inserted LAST so it is the newest:
    // a content-derived `Failed` row, the shape the `UseAfterEviction` arm
    // leaves behind.
    let ineligible_id = MessageId::new(vec![0xE1; 32]);
    let ineligible_epoch = bob_storage.get_group(&group_id).unwrap().epoch;
    let ineligible_wire = post_eviction_app_message(&mut alice, &group_id, b"ineligible").await;
    bob_storage
        .put_message(&MessageRecord {
            id: ineligible_id.clone(),
            group_id: group_id.clone(),
            epoch: ineligible_epoch,
            state: MessageState::Failed,
            payload: StoredMessagePayload::openmls_wire(ineligible_wire)
                .encode()
                .unwrap(),
            deferred_peel: None,
        })
        .unwrap();

    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();

    // The re-opened chain applies through convergence a rewind window at a
    // time, and a pass that only re-seeds is a normal beat — so drive a bounded
    // number of passes, stopping once bob reaches alice's epoch, rather than
    // stopping at the first pass that does not advance.
    let target = alice.epoch(&group_id).unwrap();
    for round in 1..=(REOPEN_SWEEP_BOUND as u64 + 4) {
        if bob.epoch(&group_id).unwrap() == target {
            break;
        }
        let _ = bob.converge_stored_openmls_messages_at(&group_id, round * 1_000_000);
    }

    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        alice.epoch(&group_id).unwrap(),
        "an ineligible row must not spend a slot the oldest raced commit needs: \
         without it the whole chain behind it cannot apply"
    );
    assert_eq!(
        bob_storage.get_message(&ineligible_id).unwrap().state,
        MessageState::Failed,
        "the re-open never acts on a content-derived row"
    );
}

/// Rows the bound cannot re-open are RELEASED, not left `Failed`.
///
/// The bound counts rows, not commits, and the removed copy refused both. One
/// raced-ahead commit behind a chatty interval sits outside the newest-`N`
/// window, and `Failed` is a dead end: `recorded_message_outcome` answers
/// `Duplicate` for it, nothing prunes `cgka_messages` on a schedule, and this
/// helper is the only reader of `Failed` rows in the engine — so relay
/// redelivery could never rescue that commit either. Left that way the legacy
/// repair is strictly WORSE than a current build, whose traceless refusal keeps
/// every raced-ahead message redeliverable. Releasing the remainder puts those
/// rows back on exactly that footing.
#[tokio::test]
async fn rows_beyond_the_reopen_bound_are_released_for_redelivery() {
    let (mut alice, mut bob, bob_storage, group_id, routed_commit) =
        setup_removed_member(b"evict-rejoin-release").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    let bob_kp = bob.fresh_key_package().await.unwrap();
    let rejoin_welcome = match alice
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![bob_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap()
    {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => {
            let mut welcomes = seal_and_bind(&mut alice, &welcomes);
            alice.confirm_published(pending).await.unwrap();
            welcomes.remove(0)
        }
        other => panic!("expected GroupEvolution, got {other:?}"),
    };

    // One commit races ahead of the Welcome — the row the whole catch-up hangs
    // off — and then the group keeps chatting. A pre-#1840 build recorded every
    // one of them `Failed`, oldest first, so the commit is the OLDEST row and
    // the bound's newest-first window lands entirely on the chatter.
    let raced_commit = route_group_commit(
        commit_and_confirm(
            &mut alice,
            SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            },
        )
        .await,
        &group_id,
    );
    bob.ingest(raced_commit.clone()).await.unwrap();
    seed_legacy_refused_row(&bob_storage, &group_id, &raced_commit);

    for index in 0..REOPEN_SWEEP_BOUND {
        let chatter =
            post_eviction_app_message(&mut alice, &group_id, format!("chatter-{index}").as_bytes())
                .await;
        bob.ingest(chatter.clone()).await.unwrap();
        seed_legacy_refused_row(&bob_storage, &group_id, &chatter);
    }

    // The Welcome lands. Nothing is redelivered yet.
    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();

    assert!(
        matches!(
            bob_storage.get_message(&raced_commit.id),
            Err(cgka_traits::storage::StorageError::NotFound)
        ),
        "a row the bound could not re-open must be released, not left `Failed` \
         where no redelivery can ever reach it; got {:?}",
        bob_storage
            .get_message(&raced_commit.id)
            .map(|row| row.state)
    );

    // The relay redelivers that exact id, which is the whole point of releasing.
    let redelivered = bob.ingest(raced_commit.clone()).await.unwrap();
    assert!(
        !matches!(
            redelivered,
            IngestOutcome::Ignored {
                category: cgka_traits::ingest::InputRejectionCategory::Duplicate
            }
        ),
        "the released id must not answer `Duplicate`; got {redelivered:?}"
    );

    let target = alice.epoch(&group_id).unwrap();
    for round in 1..=8u64 {
        if bob.epoch(&group_id).unwrap() == target {
            break;
        }
        let _ = bob.converge_stored_openmls_messages_at(&group_id, round * 1_000_000);
    }
    assert_eq!(
        bob.epoch(&group_id).unwrap(),
        target,
        "the redelivered commit still applies, so the copy catches up"
    );

    let received = bob
        .drain_events()
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                cgka_traits::engine::GroupEvent::MessageReceived { group_id: id, .. }
                    if *id == group_id
            )
        })
        .count();
    assert_eq!(
        received, REOPEN_SWEEP_BOUND,
        "and the re-opened chatter behind it surfaces once the commit lands"
    );
}

/// An application message from below this copy's install epoch is classified
/// against the copy, not against a retention window it was never inside.
///
/// A replacement Welcome deliberately records `join_epoch = 0` so
/// prior-interval messages stay decryptable from retained anchors, which left
/// the direct-apply seam's past-epoch refinement with only that one floor: on
/// every replacement copy it reads "unknown", and the eviction era's traffic —
/// epochs this copy holds no state for and never will — comes back as
/// `BeyondAppRetention`, i.e. "you were a member, the secrets aged out". The
/// other floor the commit path already uses, `local_copy_install_epoch`, is
/// exactly the missing statement.
#[tokio::test]
async fn an_app_message_from_below_this_copys_install_epoch_is_not_a_retention_expiry() {
    let (mut alice, mut bob, _bob_storage, group_id, routed_commit) =
        setup_removed_member(b"below-install-app").await;

    bob.ingest(routed_commit).await.unwrap();
    converge_buffered_commit(&mut bob, &group_id);
    bob.drain_events();

    // Spoken while bob was out, from an epoch his replacement copy never held.
    let era_chat = post_eviction_app_message(&mut alice, &group_id, b"while you were out").await;

    let (rejoin_welcome, _) =
        readd_bob_then_commit_ahead_of_the_welcome(&mut alice, &mut bob, &group_id).await;
    join_raw(&mut bob, rejoin_welcome).await.unwrap();
    bob.drain_events();

    let outcome = bob.ingest(era_chat).await.unwrap();
    assert!(
        matches!(
            outcome,
            IngestOutcome::Stale {
                reason: cgka_traits::ingest::StaleReason::PredatesLocalCopy
            }
        ),
        "got {outcome:?}"
    );
}

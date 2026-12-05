//! Integration tests for #3516 PR 2 (`R1`, `R3`, `R4`): engine joins from a
//! caller-supplied TLS-encoded `ratchet_tree` for tree-less Welcomes.

#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use cgka_engine::DEFAULT_CIPHERSUITE;
use cgka_engine::engine::{AuditedIngest, Engine, EngineBuilder};
use cgka_engine::private_key_packages::SiblingWelcome;
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
use cgka_traits::Timestamp;
use cgka_traits::app_components::{
    DeviceSlotId, GROUP_ADMIN_POLICY_COMPONENT_ID, encode_quic_varint,
};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::engine::{
    CgkaEngine as _, CreateGroupRequest, GroupEvent, SendIntent, SendResult,
};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{
    IngestOutcome, InputRejectionCategory, LocalIngestState, PeeledContent, PeeledMessage,
};
use cgka_traits::maintenance::{OsEntropy, WallClock};
use cgka_traits::peeler::{PreparedGroupMessage, TransportPeeler};
use cgka_traits::storage::{
    AccountDeviceSignerStorage as _, KeyPackageBundleStorage as _, MessageStorage as _,
    PrivateKeyPackageStorage as _, StorageProvider as _,
};
use cgka_traits::transport::{
    EncryptedPayload, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use cgka_traits::welcome::SiblingWelcomeJoin;
use openmls::component::ComponentData;
use openmls::group::MlsGroup;
use openmls::messages::proposals::{AppDataUpdateProposal, Proposal};
use openmls::prelude::{
    KeyPackage as MlsKeyPackage, KeyPackageBundle, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion,
    RatchetTreeIn, hash_ref::KeyPackageRef,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::storage::StorageProvider as OpenMlsStorageProvider;
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::support;
use crate::support::raw_inbox::{raw_unseal, raw_welcome_message};

const APP_TIME: u64 = 1_700_000_000;
const SLOT: DeviceSlotId = [0x42; 32];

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

fn delivery_id(tag: &[u8], welcome_bytes: &[u8], recipient: &MemberId) -> MessageId {
    let mut hasher = Sha256::new();
    hasher.update(tag);
    hasher.update(welcome_bytes);
    hasher.update(recipient.as_slice());
    MessageId::new(hasher.finalize().to_vec())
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
            causal_deps: vec![],
            source: TransportSource("mock".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: ctx.transport_group_id().unwrap_or_default().to_vec(),
            },
        })
    }
}

fn build_client(seed: &[u8]) -> (Engine<SqliteAccountStorage>, SqliteAccountStorage) {
    let storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let engine = build_client_with_clock(seed, storage.clone(), FixedClock::at(APP_TIME));
    (engine, storage)
}

fn build_client_with_clock(
    seed: &[u8],
    storage: SqliteAccountStorage,
    clock: FixedClock,
) -> Engine<SqliteAccountStorage> {
    EngineBuilder::new(storage)
        .identity(pad32(seed))
        .account_identity_proof_signer(support::proof_signer(seed))
        .protocol_profile(ProtocolProfile::Current)
        .maintenance_sources(Arc::new(clock), Arc::new(OsEntropy))
        .peeler(Box::new(MockPeeler))
        .build()
        .unwrap()
}

fn encode_admin_policy_bytes(admins: &[&MemberId]) -> Vec<u8> {
    let mut keys: Vec<[u8; 32]> = admins
        .iter()
        .map(|id| id.as_slice().try_into().expect("32-byte member id"))
        .collect();
    keys.sort();
    keys.dedup();
    let mut body = Vec::with_capacity(keys.len() * 32);
    for key in &keys {
        body.extend_from_slice(key);
    }
    let mut encoded = Vec::new();
    encode_quic_varint(body.len() as u64, &mut encoded).unwrap();
    encoded.extend_from_slice(&body);
    encoded
}

struct TreelessCommitArtifacts {
    commit_msg: TransportMessage,
    welcome_bytes: Vec<u8>,
    ratchet_tree_bytes: Vec<u8>,
}

/// Stage, extract, and merge an Add Commit on `inviter`'s live OpenMLS group
/// with `use_ratchet_tree_extension(false)` so the produced Welcome omits the
/// inline `ratchet_tree` extension while returning both the Welcome bytes and
/// the serialized post-commit `ratchet_tree`.
fn commit_treeless_add(
    inviter: &Engine<SqliteAccountStorage>,
    inviter_storage: &SqliteAccountStorage,
    group_id: &GroupId,
    invitee_kp_bytes: &[u8],
    new_admins: Option<&[&MemberId]>,
) -> TreelessCommitArtifacts {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, inviter_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .expect("inviter OpenMLS group must exist");
    let binding = inviter_storage
        .account_device_signer(&inviter.self_id())
        .unwrap()
        .expect("inviter device signer binding");
    let signer = SignatureKeyPair::read(
        inviter_storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let parsed_kp: MlsKeyPackage = {
        let msg = MlsMessageIn::tls_deserialize_exact(invitee_kp_bytes).unwrap();
        let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else {
            panic!("expected MLS KeyPackage");
        };
        kp.validate(provider.crypto(), ProtocolVersion::Mls10)
            .unwrap()
    };

    let mut proposals = Vec::new();
    let admin_bytes = new_admins.map(encode_admin_policy_bytes);
    if let Some(bytes) = &admin_bytes {
        proposals.push(Proposal::AppDataUpdate(Box::new(
            AppDataUpdateProposal::update(GROUP_ADMIN_POLICY_COMPONENT_ID, bytes.clone()),
        )));
    }

    let mut builder = mls_group
        .commit_builder()
        .propose_adds(vec![parsed_kp])
        .force_self_update(true)
        .add_proposals(proposals)
        .load_psks(provider.storage())
        .unwrap()
        .use_ratchet_tree_extension(false);
    if let Some(bytes) = admin_bytes {
        let mut app_data = builder.app_data_dictionary_updater();
        app_data.set(ComponentData::from_parts(
            GROUP_ADMIN_POLICY_COMPONENT_ID,
            bytes.into(),
        ));
        builder.with_app_data_dictionary_updates(app_data.changes());
    }
    let bundle = builder
        .build(provider.rand(), provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&provider)
        .unwrap();

    if let Some(group_info) = bundle.group_info() {
        assert!(
            group_info.extensions().ratchet_tree().is_none(),
            "test fixture Welcome must omit inline ratchet_tree extension"
        );
    }
    let welcome_bytes = bundle
        .to_welcome_msg()
        .expect("Add Commit must produce Welcome")
        .tls_serialize_detached()
        .unwrap();
    let commit_bytes = bundle.into_commit().tls_serialize_detached().unwrap();

    mls_group.merge_pending_commit(&provider).unwrap();
    let ratchet_tree_bytes = mls_group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    assert!(
        RatchetTreeIn::tls_deserialize_exact(&ratchet_tree_bytes).is_ok(),
        "exported ratchet tree must deserialize cleanly as RatchetTreeIn"
    );

    let route = inviter
        .group_context(group_id)
        .unwrap()
        .transport_group_id()
        .unwrap()
        .to_vec();
    let commit_msg = TransportMessage {
        id: sha256_id(&commit_bytes),
        payload: commit_bytes,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: route,
        },
    };
    TreelessCommitArtifacts {
        commit_msg,
        welcome_bytes,
        ratchet_tree_bytes,
    }
}

fn device_signature_key(
    engine: &Engine<SqliteAccountStorage>,
    storage: &SqliteAccountStorage,
) -> Vec<u8> {
    storage
        .account_device_signer(&engine.self_id())
        .unwrap()
        .expect("device signer binding")
        .mls_signature_public_key
}

fn commit_treeless_removal(
    inviter: &Engine<SqliteAccountStorage>,
    inviter_storage: &SqliteAccountStorage,
    group_id: &GroupId,
    removed_sig_key: &[u8],
) -> TransportMessage {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, inviter_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .expect("inviter OpenMLS group must exist");
    let binding = inviter_storage
        .account_device_signer(&inviter.self_id())
        .unwrap()
        .expect("inviter device signer binding");
    let signer = SignatureKeyPair::read(
        inviter_storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let leaf_indices: Vec<_> = mls_group
        .members()
        .filter(|member| member.signature_key.as_slice() == removed_sig_key)
        .map(|member| member.index)
        .collect();
    assert!(!leaf_indices.is_empty(), "member leaf to remove must exist");

    let bundle = mls_group
        .commit_builder()
        .propose_removals(leaf_indices)
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.rand(), provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&provider)
        .unwrap();
    let commit_bytes = bundle.into_commit().tls_serialize_detached().unwrap();
    mls_group.merge_pending_commit(&provider).unwrap();

    let route = inviter
        .group_context(group_id)
        .unwrap()
        .transport_group_id()
        .unwrap()
        .to_vec();
    TransportMessage {
        id: sha256_id(&commit_bytes),
        payload: commit_bytes,
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("mock".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: route,
        },
    }
}

fn commit_self_update_export_tree(
    member: &Engine<SqliteAccountStorage>,
    storage: &SqliteAccountStorage,
    group_id: &GroupId,
) -> Vec<u8> {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .expect("OpenMLS group must exist");
    let binding = storage
        .account_device_signer(&member.self_id())
        .unwrap()
        .expect("device signer binding");
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        &binding.mls_signature_public_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let _bundle = mls_group
        .commit_builder()
        .force_self_update(true)
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.rand(), provider.crypto(), &signer, |_| true)
        .unwrap()
        .stage_commit(&provider)
        .unwrap();
    mls_group.merge_pending_commit(&provider).unwrap();
    mls_group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap()
}

/// Flip one byte inside the rightmost leaf's trailing Ed25519 signature so the
/// result still TLS-decodes cleanly as `RatchetTreeIn` but fails OpenMLS tree
/// hash / signature validation (`R3`).
fn tamper_ratchet_tree(valid_tree_bytes: &[u8]) -> Vec<u8> {
    let mut tampered = valid_tree_bytes.to_vec();
    let last = tampered.len().checked_sub(1).expect("non-empty tree");
    tampered[last] ^= 0x01;
    assert!(
        RatchetTreeIn::tls_deserialize_exact(&tampered).is_ok(),
        "tampered tree must still TLS-decode cleanly to isolate MLS cryptographic rejection"
    );
    assert_ne!(tampered, valid_tree_bytes);
    tampered
}

async fn found_group_with(
    founder: &mut Engine<SqliteAccountStorage>,
    initial_members: Vec<&mut Engine<SqliteAccountStorage>>,
    name: &str,
) -> GroupId {
    let mut member_kps = Vec::with_capacity(initial_members.len());
    let mut members_ref = Vec::with_capacity(initial_members.len());
    for member in initial_members {
        member_kps.push(member.fresh_key_package().await.unwrap());
        members_ref.push(member);
    }
    let (group_id, created) = founder
        .create_group(CreateGroupRequest {
            name: name.into(),
            description: String::new(),
            members: member_kps,
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcomes = match created {
        SendResult::FoundingGroupCreated { welcomes } => welcomes,
        other => panic!("expected FoundingGroupCreated, got {other:?}"),
    };
    assert_eq!(welcomes.len(), members_ref.len());
    for (member, welcome) in members_ref.into_iter().zip(welcomes) {
        let recipient_id = member.self_id().clone();
        let msg = raw_welcome_message(
            delivery_id(b"founding", &welcome.payload.ciphertext, &recipient_id),
            welcome.payload.ciphertext,
            welcome.recipient,
        );
        let unsealed = raw_unseal(&msg);
        assert_eq!(
            member
                .join_welcome_with_ratchet_tree(msg, unsealed, None)
                .await
                .unwrap(),
            group_id
        );
    }
    group_id
}

async fn invite_inline(
    inviter: &mut Engine<SqliteAccountStorage>,
    group_id: &GroupId,
    recipient: &MemberId,
    recipient_kp: cgka_traits::engine::KeyPackage,
) -> (TransportMessage, Vec<u8>) {
    let sent = inviter
        .send(SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![recipient_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (welcomes, pending) = match sent {
        SendResult::GroupEvolution {
            welcomes, pending, ..
        } => (welcomes, pending),
        other => panic!("expected GroupEvolution, got {other:?}"),
    };
    inviter.confirm_published(pending).await.unwrap();
    assert_eq!(welcomes.len(), 1);
    let welcome_bytes = welcomes[0].payload.ciphertext.clone();
    let msg = raw_welcome_message(
        delivery_id(b"inline-invite", &welcome_bytes, recipient),
        welcome_bytes.clone(),
        recipient.clone(),
    );
    (msg, welcome_bytes)
}

fn app_event_bytes(sender: &Engine<SqliteAccountStorage>, content: &str) -> Vec<u8> {
    MarmotAppEvent::new(
        hex::encode(sender.self_id().as_slice()),
        APP_TIME,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        content,
    )
    .encode()
    .unwrap()
}

fn key_package_ref_of_bytes(kp_bytes: &[u8]) -> KeyPackageRef {
    let crypto = new_crypto();
    let msg = MlsMessageIn::tls_deserialize_exact(kp_bytes).unwrap();
    let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else {
        panic!("expected MLS KeyPackage");
    };
    kp.validate(&crypto, ProtocolVersion::Mls10)
        .unwrap()
        .hash_ref(&crypto)
        .unwrap()
}

fn assert_refusal_marks_only_delivery_and_preserves_kp(
    storage: &SqliteAccountStorage,
    refused_delivery_id: &MessageId,
    welcome_bytes: &[u8],
    expected_kp_count: usize,
) {
    let content_id = sha256_id(welcome_bytes);
    assert!(
        storage
            .has_ingress_dedup_marker(refused_delivery_id)
            .unwrap(),
        "refused delivery wrapper id must be dedup-marked"
    );
    assert!(
        !storage.has_ingress_dedup_marker(&content_id).unwrap(),
        "WelcomeContentId must NEVER be marked on any refusal (R4)"
    );
    assert_eq!(
        storage.stored_key_package_bundles().unwrap().len(),
        expected_kp_count,
        "local KeyPackage must stay intact after refusal"
    );
}

/// Authenticated test seals mirroring the production inbox gift-wrap check
/// for reset cutoff date and sender validation (mdk#3514).
#[derive(Default)]
struct WelcomeSeals(HashMap<MessageId, (MemberId, Timestamp)>);

impl WelcomeSeals {
    fn deliver(
        &mut self,
        tag: &[u8],
        welcome_bytes: &[u8],
        recipient: &MemberId,
        sender: MemberId,
        created_at: Timestamp,
    ) -> TransportMessage {
        let id = delivery_id(tag, welcome_bytes, recipient);
        self.0.insert(id.clone(), (sender, created_at));
        raw_welcome_message(id, welcome_bytes.to_vec(), recipient.clone())
    }

    fn unseal(&self, msg: &TransportMessage) -> PeeledMessage {
        let mut peeled = raw_unseal(msg);
        let sealed = self.0.get(&msg.id);
        if let PeeledContent::Welcome { created_at, .. } = &mut peeled.content {
            *created_at = sealed.map(|(_, ts)| *ts);
        }
        peeled.sender = sealed.map(|(sender, _)| sender.clone());
        peeled
    }
}

#[tokio::test]
async fn join_and_ingest_succeed_with_supplied_ratchet_tree_and_keep_inline_outbound() {
    let (mut alice, alice_storage) = build_client(b"alice-supplied-join");
    let (mut carol, _) = build_client(b"carol-supplied-join");
    let gid = found_group_with(&mut alice, vec![&mut carol], "supplied-tree-chat").await;

    let alice_id = alice.self_id().clone();

    // Path 1: direct join via `join_welcome_with_ratchet_tree`.
    let (mut bob_direct, bob_direct_storage) = build_client(b"bob-direct-join");
    let bob_direct_id = bob_direct.self_id().clone();
    let bob_direct_kp = bob_direct.fresh_key_package().await.unwrap();
    let add_direct = commit_treeless_add(
        &alice,
        &alice_storage,
        &gid,
        bob_direct_kp.bytes(),
        Some(&[&alice_id, &bob_direct_id]),
    );
    assert!(matches!(
        carol.ingest(add_direct.commit_msg).await.unwrap(),
        IngestOutcome::Buffered { .. } | IngestOutcome::Processed
    ));
    carol
        .converge_stored_openmls_messages_at(&gid, 1_000_000)
        .unwrap();
    let direct_msg = raw_welcome_message(
        delivery_id(b"direct", &add_direct.welcome_bytes, &bob_direct_id),
        add_direct.welcome_bytes.clone(),
        bob_direct_id.clone(),
    );
    assert_eq!(
        bob_direct
            .join_welcome_with_ratchet_tree(
                direct_msg.clone(),
                raw_unseal(&direct_msg),
                Some(&add_direct.ratchet_tree_bytes),
            )
            .await
            .unwrap(),
        gid
    );
    assert!(
        bob_direct_storage
            .has_ingress_dedup_marker(&sha256_id(&add_direct.welcome_bytes))
            .unwrap(),
        "completed join must record WelcomeContentId marker"
    );

    // Same content via second delivery dedups cleanly as WelcomeAlreadyProcessed / Duplicate.
    let direct_dup = raw_welcome_message(
        delivery_id(b"direct-dup", &add_direct.welcome_bytes, &bob_direct_id),
        add_direct.welcome_bytes.clone(),
        bob_direct_id.clone(),
    );
    assert!(matches!(
        bob_direct
            .join_welcome_with_ratchet_tree(
                direct_dup.clone(),
                raw_unseal(&direct_dup),
                Some(&add_direct.ratchet_tree_bytes),
            )
            .await,
        Err(EngineError::WelcomeAlreadyProcessed)
    ));
    let direct_ingest_dup = raw_welcome_message(
        delivery_id(
            b"direct-ingest-dup",
            &add_direct.welcome_bytes,
            &bob_direct_id,
        ),
        add_direct.welcome_bytes.clone(),
        bob_direct_id.clone(),
    );
    assert_eq!(
        bob_direct
            .ingest_unsealed_with_ratchet_tree(
                direct_ingest_dup.clone(),
                Ok(raw_unseal(&direct_ingest_dup)),
                Some(&add_direct.ratchet_tree_bytes),
            )
            .await
            .unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    );

    // Carol -> Bob app messaging works across the supplied-tree epoch.
    let sent = carol
        .send(SendIntent::AppMessage {
            group_id: gid.clone(),
            payload: app_event_bytes(&carol, "hello bob"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let SendResult::ApplicationMessage { msg: ping_msg, .. } = sent else {
        panic!("expected ApplicationMessage");
    };
    assert_eq!(
        bob_direct.ingest(ping_msg).await.unwrap(),
        IngestOutcome::Processed
    );
    assert!(bob_direct.drain_events().into_iter().any(|ev| matches!(
        ev,
        GroupEvent::MessageReceived { group_id, .. } if group_id == gid
    )));

    // Bob's subsequent outbound invite still carries inline `ratchet_tree` (Dave joins with `None`).
    let (mut dave, _) = build_client(b"dave-inline-check");
    let dave_kp = dave.fresh_key_package().await.unwrap();
    let dave_id = dave.self_id().clone();
    let (dave_welcome_msg, _) = invite_inline(&mut bob_direct, &gid, &dave_id, dave_kp).await;
    assert_eq!(
        dave.join_welcome_with_ratchet_tree(
            dave_welcome_msg.clone(),
            raw_unseal(&dave_welcome_msg),
            None,
        )
        .await
        .unwrap(),
        gid
    );

    // Path 2: `ingest_unsealed_with_ratchet_tree`.
    let (mut alice2, alice2_storage) = build_client(b"alice2-ingest");
    let gid2 = found_group_with(&mut alice2, vec![], "ingest-path-chat").await;
    let (mut bob_ingest, bob_ingest_storage) = build_client(b"bob-ingest-join");
    let bob_ingest_id = bob_ingest.self_id().clone();
    let bob_ingest_kp = bob_ingest.fresh_key_package().await.unwrap();
    let add_ingest =
        commit_treeless_add(&alice2, &alice2_storage, &gid2, bob_ingest_kp.bytes(), None);
    let ingest_msg = raw_welcome_message(
        delivery_id(b"ingest", &add_ingest.welcome_bytes, &bob_ingest_id),
        add_ingest.welcome_bytes.clone(),
        bob_ingest_id.clone(),
    );
    assert_eq!(
        bob_ingest
            .ingest_unsealed_with_ratchet_tree(
                ingest_msg.clone(),
                Ok(raw_unseal(&ingest_msg)),
                Some(&add_ingest.ratchet_tree_bytes),
            )
            .await
            .unwrap(),
        IngestOutcome::Processed
    );
    assert!(
        bob_ingest_storage
            .has_ingress_dedup_marker(&sha256_id(&add_ingest.welcome_bytes))
            .unwrap()
    );
    // Replay of the same Welcome returns Duplicate.
    let replay_msg = raw_welcome_message(
        delivery_id(b"ingest-replay", &add_ingest.welcome_bytes, &bob_ingest_id),
        add_ingest.welcome_bytes.clone(),
        bob_ingest_id,
    );
    assert_eq!(
        bob_ingest
            .ingest_unsealed_with_ratchet_tree(
                replay_msg.clone(),
                Ok(raw_unseal(&replay_msg)),
                Some(&add_ingest.ratchet_tree_bytes),
            )
            .await
            .unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    );

    // Path 3: `ingest_unsealed_with_ratchet_tree_and_audit_context`.
    let (mut bob_audit, bob_audit_storage) = build_client(b"bob-audit-join");
    let bob_audit_id = bob_audit.self_id().clone();
    let bob_audit_kp = bob_audit.fresh_key_package().await.unwrap();
    let add_audit =
        commit_treeless_add(&alice2, &alice2_storage, &gid2, bob_audit_kp.bytes(), None);
    let audit_msg = raw_welcome_message(
        delivery_id(b"audit", &add_audit.welcome_bytes, &bob_audit_id),
        add_audit.welcome_bytes.clone(),
        bob_audit_id,
    );
    let AuditedIngest::InboxSealed(pending) = bob_audit
        .begin_ingest_with_audit_context(&audit_msg, None)
        .await
        .unwrap()
    else {
        panic!("expected InboxSealed");
    };
    assert_eq!(
        bob_audit
            .ingest_unsealed_with_ratchet_tree_and_audit_context(
                pending,
                Ok(raw_unseal(&audit_msg)),
                Some(&add_audit.ratchet_tree_bytes),
            )
            .await
            .unwrap(),
        IngestOutcome::Processed
    );
    assert!(
        bob_audit_storage
            .has_ingress_dedup_marker(&sha256_id(&add_audit.welcome_bytes))
            .unwrap()
    );
}

#[tokio::test]
async fn r1_dual_tree_sources_refused_without_marking_content_or_consuming_key_package() {
    let (mut alice, alice_storage) = build_client(b"alice-dual-r1");
    let gid = found_group_with(&mut alice, vec![], "dual-r1").await;
    let (mut bob, bob_storage) = build_client(b"bob-dual-r1");
    let bob_kp = bob.fresh_key_package().await.unwrap();
    let bob_id = bob.self_id().clone();

    // Ordinary inline Welcome (carries `ratchet_tree` extension).
    let (inline_msg_direct, inline_welcome_bytes) =
        invite_inline(&mut alice, &gid, &bob_id, bob_kp).await;
    let alice_tree_bytes = {
        let crypto = new_crypto();
        let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            alice_storage.mls_storage(),
        );
        let group = MlsGroup::load(
            provider.storage(),
            &openmls::group::GroupId::from_slice(gid.as_slice()),
        )
        .unwrap()
        .unwrap();
        group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap()
    };

    // 1) Direct join with dual tree sources must refuse (must NOT silently prefer inline).
    assert!(matches!(
        bob.join_welcome_with_ratchet_tree(
            inline_msg_direct.clone(),
            raw_unseal(&inline_msg_direct),
            Some(&alice_tree_bytes),
        )
        .await,
        Err(EngineError::InvalidWelcome)
    ));
    assert_refusal_marks_only_delivery_and_preserves_kp(
        &bob_storage,
        &inline_msg_direct.id,
        &inline_welcome_bytes,
        1,
    );
    assert!(bob.live_group_ids().unwrap().is_empty());

    // 2) Ingest path with dual tree sources must also refuse cleanly without marking content.
    let inline_msg_ingest = raw_welcome_message(
        delivery_id(b"dual-ingest", &inline_welcome_bytes, &bob_id),
        inline_welcome_bytes.clone(),
        bob_id.clone(),
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            inline_msg_ingest.clone(),
            Ok(raw_unseal(&inline_msg_ingest)),
            Some(&alice_tree_bytes),
        )
        .await
        .unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidEncoding
        }
    );
    assert_refusal_marks_only_delivery_and_preserves_kp(
        &bob_storage,
        &inline_msg_ingest.id,
        &inline_welcome_bytes,
        1,
    );
    assert!(bob.live_group_ids().unwrap().is_empty());

    // 3) Honest delivery of the exact same inline Welcome bytes with `None` joins cleanly.
    let honest_msg = raw_welcome_message(
        delivery_id(b"dual-honest", &inline_welcome_bytes, &bob_id),
        inline_welcome_bytes.clone(),
        bob_id,
    );
    assert_eq!(
        bob.join_welcome_with_ratchet_tree(honest_msg.clone(), raw_unseal(&honest_msg), None)
            .await
            .unwrap(),
        gid
    );
    assert!(
        bob_storage
            .has_ingress_dedup_marker(&sha256_id(&inline_welcome_bytes))
            .unwrap()
    );
}

#[tokio::test]
async fn r1_missing_tree_sources_refused_without_marking_content_or_consuming_key_package() {
    let (mut alice, alice_storage) = build_client(b"alice-missing-r1");
    let gid = found_group_with(&mut alice, vec![], "missing-r1").await;
    let (mut bob, bob_storage) = build_client(b"bob-missing-r1");
    let bob_id = bob.self_id().clone();
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let add = commit_treeless_add(&alice, &alice_storage, &gid, bob_kp.bytes(), None);

    // 1) Direct join on tree-less Welcome with `None` must refuse.
    let missing_direct = raw_welcome_message(
        delivery_id(b"missing-direct", &add.welcome_bytes, &bob_id),
        add.welcome_bytes.clone(),
        bob_id.clone(),
    );
    assert!(matches!(
        bob.join_welcome_with_ratchet_tree(
            missing_direct.clone(),
            raw_unseal(&missing_direct),
            None
        )
        .await,
        Err(EngineError::InvalidWelcome)
    ));
    assert_refusal_marks_only_delivery_and_preserves_kp(
        &bob_storage,
        &missing_direct.id,
        &add.welcome_bytes,
        1,
    );
    assert!(bob.live_group_ids().unwrap().is_empty());

    // 2) Ingest path on tree-less Welcome with `None` must refuse.
    let missing_ingest = raw_welcome_message(
        delivery_id(b"missing-ingest", &add.welcome_bytes, &bob_id),
        add.welcome_bytes.clone(),
        bob_id.clone(),
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            missing_ingest.clone(),
            Ok(raw_unseal(&missing_ingest)),
            None,
        )
        .await
        .unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidEncoding
        }
    );
    assert_refusal_marks_only_delivery_and_preserves_kp(
        &bob_storage,
        &missing_ingest.id,
        &add.welcome_bytes,
        1,
    );
    assert!(bob.live_group_ids().unwrap().is_empty());

    // 3) Honest delivery of the exact same Welcome bytes with the valid tree joins cleanly.
    let honest = raw_welcome_message(
        delivery_id(b"missing-honest", &add.welcome_bytes, &bob_id),
        add.welcome_bytes.clone(),
        bob_id,
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            honest.clone(),
            Ok(raw_unseal(&honest)),
            Some(&add.ratchet_tree_bytes),
        )
        .await
        .unwrap(),
        IngestOutcome::Processed
    );
    assert!(bob.live_group_ids().unwrap().contains(&gid));
}

#[tokio::test]
async fn r3_malformed_and_mismatched_supplied_trees_refused_and_honest_redelivery_joins() {
    let (mut alice, alice_storage) = build_client(b"alice-r3");
    let gid = found_group_with(&mut alice, vec![], "r3-target").await;
    let other_gid = found_group_with(&mut alice, vec![], "r3-unrelated").await;

    let (mut bob, bob_storage) = build_client(b"bob-r3");
    let bob_id = bob.self_id().clone();
    let bob_kp = bob.fresh_key_package().await.unwrap();

    let add = commit_treeless_add(&alice, &alice_storage, &gid, bob_kp.bytes(), None);
    let wrong_epoch_tree = commit_self_update_export_tree(&alice, &alice_storage, &gid);
    let unrelated_group_tree = {
        let crypto = new_crypto();
        let provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            alice_storage.mls_storage(),
        );
        let group = MlsGroup::load(
            provider.storage(),
            &openmls::group::GroupId::from_slice(other_gid.as_slice()),
        )
        .unwrap()
        .unwrap();
        group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap()
    };
    let truncated_tree = add.ratchet_tree_bytes[..add.ratchet_tree_bytes.len() - 1].to_vec();
    let mut trailing_byte_tree = add.ratchet_tree_bytes.clone();
    trailing_byte_tree.push(0x00);
    let tampered_valid_tls_tree = tamper_ratchet_tree(&add.ratchet_tree_bytes);

    let bad_trees: [(&[u8], Vec<u8>); 8] = [
        (b"empty", Vec::new()),
        (b"zero-len-vec", vec![0x00]),
        (b"bad-option-tag", vec![0x01]),
        (b"truncated", truncated_tree),
        (b"trailing-byte", trailing_byte_tree),
        (b"wrong-epoch", wrong_epoch_tree),
        (b"unrelated-group", unrelated_group_tree),
        (b"tampered-leaf-sig", tampered_valid_tls_tree),
    ];

    for (label, bad_tree) in &bad_trees {
        let bad_msg = raw_welcome_message(
            delivery_id(label, &add.welcome_bytes, &bob_id),
            add.welcome_bytes.clone(),
            bob_id.clone(),
        );
        let outcome = bob
            .join_welcome_with_ratchet_tree(
                bad_msg.clone(),
                raw_unseal(&bad_msg),
                Some(bad_tree.as_slice()),
            )
            .await;
        assert!(
            matches!(outcome, Err(EngineError::InvalidWelcome)),
            "bad tree {label:?} must refuse with InvalidWelcome, got {outcome:?}"
        );
        assert_refusal_marks_only_delivery_and_preserves_kp(
            &bob_storage,
            &bad_msg.id,
            &add.welcome_bytes,
            1,
        );
        assert!(bob.live_group_ids().unwrap().is_empty());
    }

    // Also exercise an ingest-path refusal with the tampered tree under a distinct delivery id.
    let tampered_ingest = raw_welcome_message(
        delivery_id(b"tampered-ingest", &add.welcome_bytes, &bob_id),
        add.welcome_bytes.clone(),
        bob_id.clone(),
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            tampered_ingest.clone(),
            Ok(raw_unseal(&tampered_ingest)),
            Some(&tamper_ratchet_tree(&add.ratchet_tree_bytes)),
        )
        .await
        .unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidEncoding
        }
    );
    assert_refusal_marks_only_delivery_and_preserves_kp(
        &bob_storage,
        &tampered_ingest.id,
        &add.welcome_bytes,
        1,
    );

    // Honest redelivery with the exact matching tree joins cleanly.
    let honest = raw_welcome_message(
        delivery_id(b"r3-honest", &add.welcome_bytes, &bob_id),
        add.welcome_bytes.clone(),
        bob_id,
    );
    assert_eq!(
        bob.join_welcome_with_ratchet_tree(
            honest.clone(),
            raw_unseal(&honest),
            Some(&add.ratchet_tree_bytes),
        )
        .await
        .unwrap(),
        gid
    );
    assert!(
        bob_storage
            .has_ingress_dedup_marker(&sha256_id(&add.welcome_bytes))
            .unwrap()
    );
}

#[tokio::test]
async fn r4_supplied_tree_reset_date_and_sender_refusals_isolate_delivery_only() {
    let (mut alice, alice_storage) = build_client(b"alice-r4-reset");
    let (mut carol, _) = build_client(b"carol-r4-reset");
    let bob_clock = FixedClock::at(1_000);
    let bob_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob = build_client_with_clock(b"bob-r4-reset", bob_storage.clone(), bob_clock.clone());

    let gid = found_group_with(&mut alice, vec![&mut bob, &mut carol], "reset-group").await;
    let bob_sig_key = device_signature_key(&bob, &bob_storage);
    assert!(bob.forget_group_local(&gid).unwrap());
    assert!(bob.live_group_ids().unwrap().is_empty());

    // Remove Bob's stale leaf on Alice's side before re-adding Bob's fresh KeyPackage
    // with the same device signature key.
    let _ = commit_treeless_removal(&alice, &alice_storage, &gid, &bob_sig_key);
    let bob_kp2 = bob.fresh_key_package().await.unwrap();
    let kp_count = bob_storage.stored_key_package_bundles().unwrap().len();
    let readd = commit_treeless_add(&alice, &alice_storage, &gid, bob_kp2.bytes(), None);
    let bob_id = bob.self_id().clone();
    let mut seals = WelcomeSeals::default();

    // 1) Missing authenticated timestamp.
    let no_time_msg = raw_welcome_message(
        delivery_id(b"no-time", &readd.welcome_bytes, &bob_id),
        readd.welcome_bytes.clone(),
        bob_id.clone(),
    );
    assert!(matches!(
        bob.join_welcome_with_ratchet_tree(
            no_time_msg.clone(),
            raw_unseal(&no_time_msg),
            Some(&readd.ratchet_tree_bytes),
        )
        .await,
        Err(EngineError::InvalidWelcome)
    ));
    assert_refusal_marks_only_delivery_and_preserves_kp(
        &bob_storage,
        &no_time_msg.id,
        &readd.welcome_bytes,
        kp_count,
    );

    // 2) Timestamp == cutoff (and < cutoff).
    for (tag, ts) in [(b"at-cutoff".as_slice(), 1_000), (b"before-cutoff", 999)] {
        let stale_msg = seals.deliver(
            tag,
            &readd.welcome_bytes,
            &bob_id,
            alice.self_id().clone(),
            Timestamp(ts),
        );
        assert!(matches!(
            bob.join_welcome_with_ratchet_tree(
                stale_msg.clone(),
                seals.unseal(&stale_msg),
                Some(&readd.ratchet_tree_bytes),
            )
            .await,
            Err(EngineError::InvalidWelcome)
        ));
        assert_refusal_marks_only_delivery_and_preserves_kp(
            &bob_storage,
            &stale_msg.id,
            &readd.welcome_bytes,
            kp_count,
        );
    }

    // 3) Wrong sender even with timestamp > cutoff.
    let spoofed_sender_msg = seals.deliver(
        b"wrong-sender",
        &readd.welcome_bytes,
        &bob_id,
        carol.self_id().clone(),
        Timestamp(1_001),
    );
    assert!(matches!(
        bob.join_welcome_with_ratchet_tree(
            spoofed_sender_msg.clone(),
            seals.unseal(&spoofed_sender_msg),
            Some(&readd.ratchet_tree_bytes),
        )
        .await,
        Err(EngineError::InvalidWelcome)
    ));
    assert_refusal_marks_only_delivery_and_preserves_kp(
        &bob_storage,
        &spoofed_sender_msg.id,
        &readd.welcome_bytes,
        kp_count,
    );
    assert!(bob.live_group_ids().unwrap().is_empty());

    // 4) Honest sender (`alice`) at `cutoff + 1` joins cleanly.
    bob_clock.set(1_001);
    let honest_msg = seals.deliver(
        b"honest-after-reset",
        &readd.welcome_bytes,
        &bob_id,
        alice.self_id().clone(),
        Timestamp(1_001),
    );
    assert_eq!(
        bob.join_welcome_with_ratchet_tree(
            honest_msg.clone(),
            seals.unseal(&honest_msg),
            Some(&readd.ratchet_tree_bytes),
        )
        .await
        .unwrap(),
        gid
    );
    assert!(
        bob_storage
            .has_ingress_dedup_marker(&sha256_id(&readd.welcome_bytes))
            .unwrap()
    );
}

#[tokio::test]
async fn r4_non_last_resort_private_key_package_survives_every_supplied_tree_refusal() {
    let (mut bob_primary, bob_primary_storage) = build_client(b"bob-account");
    let bob_sec_clock = FixedClock::at(1_000);
    let bob_sec_storage = SqliteAccountStorage::in_memory_for_test().unwrap();
    let mut bob_secondary = build_client_with_clock(
        b"bob-account",
        bob_sec_storage.clone(),
        bob_sec_clock.clone(),
    );

    // First join and forget `gid_treeless` via an ordinary published KeyPackage
    // so `gid_treeless` carries a local reset cutoff at `1_000`.
    let gid_treeless = found_group_with(
        &mut bob_primary,
        vec![&mut bob_secondary],
        "sibling-treeless",
    )
    .await;
    let bob_sec_sig_key = device_signature_key(&bob_secondary, &bob_sec_storage);
    assert!(bob_secondary.forget_group_local(&gid_treeless).unwrap());
    let _ = commit_treeless_removal(
        &bob_primary,
        &bob_primary_storage,
        &gid_treeless,
        &bob_sec_sig_key,
    );

    let gid_inline = found_group_with(&mut bob_primary, vec![], "sibling-inline").await;

    // Issue one single-use non-last-resort private KeyPackage on `bob_secondary`.
    assert_eq!(
        bob_secondary
            .issue_private_key_packages(&SLOT, 1, None, 1_000)
            .unwrap(),
        1
    );
    let issued = bob_sec_storage.list_issued_private_key_packages().unwrap();
    assert_eq!(issued.len(), 1);
    let private_kp_record = &issued[0];
    let private_ref = key_package_ref_of_bytes(&private_kp_record.key_package);
    assert_eq!(private_ref.as_slice(), private_kp_record.key_package_ref);
    let bundles_before = bob_sec_storage.stored_key_package_bundles().unwrap().len();
    assert!(
        OpenMlsStorageProvider::key_package::<KeyPackageRef, KeyPackageBundle>(
            bob_sec_storage.mls_storage(),
            &private_ref,
        )
        .unwrap()
        .is_some(),
        "private KeyPackage bundle must exist in OpenMLS store"
    );

    let add_treeless = commit_treeless_add(
        &bob_primary,
        &bob_primary_storage,
        &gid_treeless,
        &private_kp_record.key_package,
        None,
    );
    let bob_sec_id = bob_secondary.self_id().clone();
    let (_, inline_welcome_bytes) = invite_inline(
        &mut bob_primary,
        &gid_inline,
        &bob_sec_id,
        cgka_traits::engine::KeyPackage::new(private_kp_record.key_package.clone())
            .with_protocol_profile(ProtocolProfile::Current),
    )
    .await;
    let wrong_tree =
        commit_self_update_export_tree(&bob_primary, &bob_primary_storage, &gid_inline);

    let sibling_treeless = SiblingWelcome {
        from: SLOT,
        to: [0x99; 32],
        invitation_generation: None,
        key_package_ref: private_kp_record.key_package_ref.clone(),
        welcome: add_treeless.welcome_bytes.clone(),
        relays: vec![],
        forwarded: Default::default(),
    };
    let sibling_inline = SiblingWelcome {
        welcome: inline_welcome_bytes.clone(),
        ..sibling_treeless.clone()
    };

    let cases = [
        (
            "sib-missing-tree",
            &sibling_treeless,
            Some(Timestamp(1_001)),
            None,
        ),
        (
            "sib-malformed-tree",
            &sibling_treeless,
            Some(Timestamp(1_001)),
            Some(b"bad-tree".as_slice()),
        ),
        (
            "sib-wrong-tree",
            &sibling_treeless,
            Some(Timestamp(1_001)),
            Some(wrong_tree.as_slice()),
        ),
        (
            "sib-dual-sources",
            &sibling_inline,
            Some(Timestamp(1_001)),
            Some(add_treeless.ratchet_tree_bytes.as_slice()),
        ),
        (
            "sib-predates-forget",
            &sibling_treeless,
            Some(Timestamp(1_000)),
            Some(add_treeless.ratchet_tree_bytes.as_slice()),
        ),
    ];

    for (tag, sibling, created_at, tree) in cases {
        let carrier_id = MessageId::new(tag.as_bytes().to_vec());
        let res = bob_secondary
            .join_sibling_welcome_with_ratchet_tree(&carrier_id, sibling, created_at, tree)
            .await
            .unwrap();
        assert_eq!(
            res,
            SiblingWelcomeJoin::Settled(IngestOutcome::Ignored {
                category: InputRejectionCategory::InvalidEncoding,
            }),
            "{tag}: expected terminal refusal outcome"
        );
        assert_eq!(
            bob_sec_storage
                .list_issued_private_key_packages()
                .unwrap()
                .len(),
            1,
            "{tag}: issued private KeyPackage record must survive refusal"
        );
        assert_eq!(
            bob_sec_storage.stored_key_package_bundles().unwrap().len(),
            bundles_before,
            "{tag}: OpenMLS KeyPackage bundle count must stay intact after rollback"
        );
        assert!(
            OpenMlsStorageProvider::key_package::<KeyPackageRef, KeyPackageBundle>(
                bob_sec_storage.mls_storage(),
                &private_ref,
            )
            .unwrap()
            .is_some(),
            "{tag}: exact non-last-resort OpenMLS bundle must roll back intact"
        );
        assert!(
            !bob_sec_storage
                .has_ingress_dedup_marker(&sha256_id(&sibling.welcome))
                .unwrap(),
            "{tag}: WelcomeContentId must stay unmarked after refusal"
        );
    }

    // Honest sibling delivery after cutoff joins cleanly and consumes the issued private record.
    bob_sec_clock.set(1_001);
    let joined = bob_secondary
        .join_sibling_welcome_with_ratchet_tree(
            &MessageId::new(b"sib-honest".to_vec()),
            &sibling_treeless,
            Some(Timestamp(1_001)),
            Some(&add_treeless.ratchet_tree_bytes),
        )
        .await
        .unwrap();
    assert_eq!(
        joined,
        SiblingWelcomeJoin::Settled(IngestOutcome::Processed)
    );
    assert!(
        bob_secondary
            .live_group_ids()
            .unwrap()
            .contains(&gid_treeless)
    );
    assert!(
        bob_sec_storage
            .list_issued_private_key_packages()
            .unwrap()
            .is_empty(),
        "successful join must retire the issued private KeyPackage record"
    );
    assert!(
        OpenMlsStorageProvider::key_package::<KeyPackageRef, KeyPackageBundle>(
            bob_sec_storage.mls_storage(),
            &private_ref,
        )
        .unwrap()
        .is_none(),
        "successful join must consume the non-last-resort KeyPackage bundle"
    );
}

#[tokio::test]
async fn supplied_tree_rejoin_offer_confirm_and_trusted_removal_retry() {
    // Part 1: Active member receives a tree-less replacement Welcome, confirms
    // with missing/wrong/valid tree via `confirm_group_rejoin_with_ratchet_tree`.
    let (mut alice, alice_storage) = build_client(b"alice-rejoin-consent");
    let (mut bob, bob_storage) = build_client(b"bob-rejoin-consent");
    let gid = found_group_with(&mut alice, vec![&mut bob], "rejoin-consent").await;
    let initial_epoch = bob.group_record(&gid).unwrap().epoch;
    let bob_id = bob.self_id().clone();
    let bob_sig_key = device_signature_key(&bob, &bob_storage);

    // Remove Bob without delivering the Remove commit so Bob stays active,
    // then re-add Bob via a tree-less Welcome.
    let _remove_commit = commit_treeless_removal(&alice, &alice_storage, &gid, &bob_sig_key);
    let bob_readd_kp = bob.fresh_key_package().await.unwrap();
    let readd = commit_treeless_add(&alice, &alice_storage, &gid, bob_readd_kp.bytes(), None);
    let wrong_tree = commit_self_update_export_tree(&alice, &alice_storage, &gid);

    // Invalid/missing tree must refuse without creating a rejoin offer.
    let bad_offer = raw_welcome_message(
        delivery_id(b"offer-wrong-tree", &readd.welcome_bytes, &bob_id),
        readd.welcome_bytes.clone(),
        bob_id.clone(),
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            bad_offer.clone(),
            Ok(raw_unseal(&bad_offer)),
            Some(&wrong_tree),
        )
        .await
        .unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidEncoding
        }
    );
    assert!(!bob.has_rejoin_offers().unwrap());

    let missing_offer = raw_welcome_message(
        delivery_id(b"offer-missing-tree", &readd.welcome_bytes, &bob_id),
        readd.welcome_bytes.clone(),
        bob_id.clone(),
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            missing_offer.clone(),
            Ok(raw_unseal(&missing_offer)),
            None,
        )
        .await
        .unwrap(),
        IngestOutcome::Ignored {
            category: InputRejectionCategory::InvalidEncoding
        }
    );
    assert!(!bob.has_rejoin_offers().unwrap());

    // Valid supplied tree on active copy stores the rejoin offer and requests confirmation.
    let valid_offer = raw_welcome_message(
        delivery_id(b"offer-valid", &readd.welcome_bytes, &bob_id),
        readd.welcome_bytes.clone(),
        bob_id.clone(),
    );
    assert_eq!(
        bob.ingest_unsealed_with_ratchet_tree(
            valid_offer.clone(),
            Ok(raw_unseal(&valid_offer)),
            Some(&readd.ratchet_tree_bytes),
        )
        .await
        .unwrap(),
        IngestOutcome::LocalState {
            state: LocalIngestState::RejoinConfirmationRequired
        }
    );
    assert!(bob.has_rejoin_offers().unwrap());

    let offers = bob.pending_group_rejoins_for(Some(&gid)).unwrap();
    assert_eq!(offers.len(), 1);
    let welcome_id = offers[0].message_id.clone();
    let token = offers[0].rejoin.as_ref().unwrap().local_state_token.clone();
    let stored = bob.stored_welcome(&welcome_id, &token).unwrap();
    let stored_unsealed = raw_unseal(&stored);

    // Explicit confirm with None or bad tree refuses InvalidWelcome, preserving offer & active copy.
    for bad in [None, Some(wrong_tree.as_slice())] {
        assert!(matches!(
            bob.confirm_group_rejoin_with_ratchet_tree(
                &welcome_id,
                &token,
                stored_unsealed.clone(),
                bad,
            )
            .await,
            Err(EngineError::InvalidWelcome)
        ));
        assert!(bob.has_rejoin_offers().unwrap());
        assert_eq!(bob.group_record(&gid).unwrap().epoch, initial_epoch);
        assert!(!bob.group_record(&gid).unwrap().removed);
    }

    // Explicit confirm with valid supplied tree replaces cleanly.
    assert_eq!(
        bob.confirm_group_rejoin_with_ratchet_tree(
            &welcome_id,
            &token,
            stored_unsealed,
            Some(&readd.ratchet_tree_bytes),
        )
        .await
        .unwrap(),
        gid
    );
    assert!(!bob.has_rejoin_offers().unwrap());
    assert!(bob.group_record(&gid).unwrap().epoch > initial_epoch);
    assert!(!bob.group_record(&gid).unwrap().removed);
    assert!(
        bob_storage
            .has_ingress_dedup_marker(&sha256_id(&readd.welcome_bytes))
            .unwrap()
    );

    // Part 2: `PreparedRejoin::apply_with_ratchet_tree` after trusted removal.
    let (mut alice2, alice2_storage) = build_client(b"alice2-retry");
    let (mut eve, eve_storage) = build_client(b"eve-retry");
    let gid2 = found_group_with(&mut alice2, vec![&mut eve], "retry-group").await;
    let eve_id = eve.self_id().clone();
    let eve_sig_key = device_signature_key(&eve, &eve_storage);

    let remove_eve = commit_treeless_removal(&alice2, &alice2_storage, &gid2, &eve_sig_key);
    let eve_readd_kp = eve.fresh_key_package().await.unwrap();
    let eve_readd =
        commit_treeless_add(&alice2, &alice2_storage, &gid2, eve_readd_kp.bytes(), None);

    // Replacement Welcome arrives before removal -> held as rejoin offer.
    let offer_msg = raw_welcome_message(
        delivery_id(b"eve-offer", &eve_readd.welcome_bytes, &eve_id),
        eve_readd.welcome_bytes.clone(),
        eve_id.clone(),
    );
    assert_eq!(
        eve.ingest_unsealed_with_ratchet_tree(
            offer_msg.clone(),
            Ok(raw_unseal(&offer_msg)),
            Some(&eve_readd.ratchet_tree_bytes),
        )
        .await
        .unwrap(),
        IngestOutcome::LocalState {
            state: LocalIngestState::RejoinConfirmationRequired
        }
    );

    // Now the removal commit arrives -> Eve is removed and offer becomes retryable.
    assert!(matches!(
        eve.ingest(remove_eve).await.unwrap(),
        IngestOutcome::Buffered { .. } | IngestOutcome::Processed
    ));
    eve.converge_stored_openmls_messages_at(&gid2, 1_000_000)
        .unwrap();
    assert!(eve.group_record(&gid2).unwrap().removed);
    assert!(eve.has_retryable_rejoin_offers().unwrap());

    let mut retry = eve.rejoin_retry().unwrap();
    let prepared = retry.next_offer().unwrap().expect("retryable rejoin offer");
    let prepared_unsealed = raw_unseal(prepared.welcome());
    assert!(
        prepared
            .apply_with_ratchet_tree(Ok(prepared_unsealed), Some(&eve_readd.ratchet_tree_bytes))
            .await
            .unwrap()
    );
    assert!(!eve.group_record(&gid2).unwrap().removed);
    assert!(!eve.has_rejoin_offers().unwrap());
    assert!(
        eve_storage
            .has_ingress_dedup_marker(&sha256_id(&eve_readd.welcome_bytes))
            .unwrap()
    );
}

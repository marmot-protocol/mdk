use crate::storage_fixture;

use storage_fixture::relaxed_storage_dir;

use async_trait::async_trait;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::canonicalization::CanonicalizationPolicy;
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_traits::OutboundWelcome;
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{CreateGroupRequest, GroupEvent, SendIntent};
use cgka_traits::error::{EngineError, PeelerError};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group::ReInitTombstone;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::{IngestOutcome, InputRejectionCategory, PeeledContent, PeeledMessage};
use cgka_traits::peeler::{InboxSealer, TransportPeeler};
use cgka_traits::storage::{GroupStorage as _, KeyPackageBundleStorage, WelcomeStorage as _};
use cgka_traits::transport::{
    EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
};
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use cgka_traits::welcome::{DeferredReInitWelcome, PendingWelcome};
use cgka_traits::{
    TransportDelivery, TransportDeliveryPlane, TransportDeliverySource, TransportEndpoint,
    TransportWireMetadata,
};
use marmot_forensics::{AuditEventKind, AuditTransportContext, AuditTransportWire, JsonlRecorder};
use marmot_session::{AccountDeviceSession, HydrationProgress, PublishWork, SessionConfig};
use nostr::prelude::FinalizeEvent;
use std::io::Write;
use std::sync::Arc;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};

const SESSION_PROMOTION_FIXTURE: &[u8] = include_bytes!("../../fixtures/session-promotion-v1.bin");
const SESSION_PROMOTION_GROUP_ID_HEX: &str = "1d3ce58153822ac936ba83eba9cb87db";

fn deterministic_nostr_keys(name: &[u8]) -> nostr::prelude::Keys {
    use sha2::{Digest, Sha256};
    let mut counter = 0u64;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(b"cgka-session-test-identity-v1");
        hasher.update(name);
        hasher.update(counter.to_be_bytes());
        let secret = hasher.finalize();
        if let Ok(keys) = nostr::prelude::Keys::parse(&hex::encode(secret)) {
            return keys;
        }
        counter += 1;
    }
}

#[derive(Clone)]
struct NostrAccountIdentityProofSigner {
    keys: nostr::prelude::Keys,
}

impl AccountIdentityProofSigner for NostrAccountIdentityProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.keys.public_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("request account identity does not match session test key".into());
        }
        let event = request
            .proof_event()
            .and_then(|event| event.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

fn hash_id(bytes: &[u8]) -> MessageId {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    MessageId::new(h.finish().to_be_bytes().to_vec())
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
        _ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        Ok(TransportMessage {
            id: hash_id(&payload.ciphertext),
            payload: payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("session-test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        })
    }
}

/// Pass-through account inbox: a sealed Welcome is its ciphertext, addressed
/// to the recipient. Recovery control has no authenticated channel here.
struct MockSealer;

#[async_trait]
impl InboxSealer for MockSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        Ok(PeeledMessage {
            id: msg.id.clone(),
            group_id: None,
            sender: None,
            content: PeeledContent::Welcome {
                created_at: None,
                bytes: msg.payload.clone(),
                key_package_event_id: None,
                ratchet_tree_reference: None,
                key_package_ref: None,
                pq_welcome: None,
            },
            origin: msg.clone(),
        })
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        let mut id_material = welcome.payload.ciphertext.clone();
        id_material.extend_from_slice(welcome.recipient.as_slice());
        Ok(TransportMessage {
            id: hash_id(&id_material),
            payload: welcome.payload.ciphertext.clone(),
            timestamp: Timestamp(0),
            causal_deps: vec![],
            source: TransportSource("session-test".into()),
            envelope: TransportEnvelope::Welcome {
                recipient: welcome.recipient.clone(),
            },
        })
    }

    async fn seal_group_recovery(
        &self,
        _message: &cgka_traits::GroupRecoveryMessage,
        _recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        Err(PeelerError::WrapFailed(
            "pass-through fixture has no authenticated account channel".into(),
        ))
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        welcome.payload.ciphertext.len()
    }
}

async fn seal_and_bind(
    session: &mut AccountDeviceSession,
    welcomes: &[OutboundWelcome],
) -> Vec<TransportMessage> {
    let sealed = session.seal_welcomes(welcomes).await.unwrap();
    session.bind_sealed_welcomes(&sealed, None).unwrap();
    sealed.into_iter().map(|sealed| sealed.message).collect()
}

fn config(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    identity: &[u8],
) -> SessionConfig {
    let keys = deterministic_nostr_keys(identity);
    SessionConfig::new(
        path,
        SqlCipherKey::new(key.as_secret_str()).unwrap(),
        keys.public_key().to_bytes().to_vec(),
        Box::new(MockPeeler),
        Arc::new(MockSealer),
    )
    .legacy_compatibility_profile()
    .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
    .feature_registry(FeatureRegistry::new())
}

/// mdk#2323: a host that opened the session's connection can close it at a
/// known instant. The session then fails closed rather than reopening.
#[tokio::test]
async fn session_runs_on_a_host_opened_connection_the_host_can_close() {
    let dir = relaxed_storage_dir().unwrap();
    let path = dir.path().join("alice.sqlite");
    let key = SqlCipherKey::new("host-opened session key").unwrap();
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let keys = deterministic_nostr_keys(b"alice");
    let host_open = std::time::Duration::from_secs(3);
    let config = SessionConfig::with_storage(
        storage.clone(),
        host_open,
        keys.public_key().to_bytes().to_vec(),
        Box::new(MockPeeler),
        Arc::new(MockSealer),
    )
    .legacy_compatibility_profile()
    .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
    .feature_registry(FeatureRegistry::new());
    let mut session = AccountDeviceSession::open(config).unwrap();
    // Open telemetry still covers the storage open the host did itself.
    let timings = session.open_timings();
    assert!(timings.storage_open >= host_open && timings.total >= host_open);

    session.fresh_key_package().await.unwrap();
    assert_eq!(
        storage.stored_key_package_bundles().unwrap().len(),
        1,
        "the session writes through the host's connection"
    );

    storage.closer().close().unwrap();
    let error = session.fresh_key_package().await.unwrap_err();
    assert!(
        matches!(
            &error,
            EngineError::Storage(cgka_traits::StorageError::Closed(_))
        ),
        "fresh generation must report the host-closed storage, got {error:?}"
    );
    assert!(storage.is_closed());
}

fn selfremove_registry() -> FeatureRegistry {
    let mut registry = FeatureRegistry::new();
    registry.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    registry
}

#[tokio::test]
async fn default_session_cutover_retires_legacy_key_packages_on_every_open() {
    let directory = relaxed_storage_dir().unwrap();
    let database_path = directory.path().join("cutover.sqlite");
    let key = SqlCipherKey::new("strict cutover key").unwrap();
    let identity = b"strict-cutover";

    let mut legacy = AccountDeviceSession::open(config(&database_path, &key, identity)).unwrap();
    legacy.fresh_key_package().await.unwrap();
    legacy.fresh_key_package().await.unwrap();
    drop(legacy);

    let keys = deterministic_nostr_keys(identity);
    let current_config = || {
        SessionConfig::new(
            &database_path,
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            keys.public_key().to_bytes().to_vec(),
            Box::new(MockPeeler),
            Arc::new(MockSealer),
        )
        .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
            keys: keys.clone(),
        }))
    };

    let current = AccountDeviceSession::open(current_config()).unwrap();
    assert_eq!(current.new_protocol_profile(), ProtocolProfile::Current);
    drop(current);

    let storage = SqliteAccountStorage::open_encrypted(
        &database_path,
        &SqlCipherKey::new(key.as_secret_str()).unwrap(),
    )
    .unwrap();
    assert!(storage.stored_key_package_bundles().unwrap().is_empty());
    drop(storage);

    let reopened = AccountDeviceSession::open(current_config()).unwrap();
    assert_eq!(reopened.new_protocol_profile(), ProtocolProfile::Current);
    drop(reopened);
    let storage = SqliteAccountStorage::open_encrypted(
        &database_path,
        &SqlCipherKey::new(key.as_secret_str()).unwrap(),
    )
    .unwrap();
    assert!(storage.stored_key_package_bundles().unwrap().is_empty());
}

fn route(msg: TransportMessage, group_id: &GroupId) -> TransportMessage {
    match msg.envelope {
        TransportEnvelope::Welcome { .. } => msg,
        TransportEnvelope::GroupMessage { .. } => TransportMessage {
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: group_id.as_slice().to_vec(),
            },
            ..msg
        },
    }
}

fn welcome_for(welcomes: &[TransportMessage], recipient: &MemberId) -> TransportMessage {
    welcomes
        .iter()
        .find(|msg| {
            matches!(
                &msg.envelope,
                TransportEnvelope::Welcome { recipient: r } if r == recipient
            )
        })
        .cloned()
        .expect("welcome for recipient")
}

fn app_payload_for(sender: &AccountDeviceSession, payload: impl AsRef<[u8]>) -> Vec<u8> {
    let content = String::from_utf8(payload.as_ref().to_vec()).expect("test app payload is utf8");
    MarmotAppEvent::new(
        hex::encode(sender.self_id().as_slice()),
        1_700_000_000,
        MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        content,
    )
    .encode()
    .expect("test app event encodes")
}

fn only_received_message_id(events: &[GroupEvent]) -> MessageId {
    let [GroupEvent::MessageReceived { message_id, .. }] = events else {
        panic!("expected exactly one received-message event");
    };
    assert_eq!(message_id.as_slice().len(), 32);
    message_id.clone()
}

#[tokio::test]
async fn session_reopens_encrypted_sqlite_group_state() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice.sqlite");
    let bob_path = dir.path().join("bob.sqlite");
    let key = SqlCipherKey::new("session lifecycle key").unwrap();

    let mut alice = AccountDeviceSession::open(config(&alice_path, &key, b"alice")).unwrap();
    let mut bob = AccountDeviceSession::open(config(&bob_path, &key, b"bob")).unwrap();

    let bob_key_package = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "session-backed".into(),
            description: "account-device lifecycle".into(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();

    let pending = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => {
            assert_eq!(welcomes.len(), 1);
            *pending
        }
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };

    let confirmed = alice.confirm_published(pending).await.unwrap();
    assert_eq!(
        confirmed.events,
        vec![GroupEvent::GroupCreated {
            group_id: created.group_id.clone()
        }]
    );
    assert_eq!(alice.epoch(&created.group_id).unwrap(), EpochId(1));
    assert_eq!(alice.members(&created.group_id).unwrap().len(), 2);
    assert_eq!(alice.own_leaf_index(&created.group_id).unwrap(), 0);

    drop(alice);

    let reopened = AccountDeviceSession::open(config(&alice_path, &key, b"alice")).unwrap();
    assert_eq!(reopened.epoch(&created.group_id).unwrap(), EpochId(1));
    assert_eq!(reopened.members(&created.group_id).unwrap().len(), 2);
    assert_eq!(reopened.own_leaf_index(&created.group_id).unwrap(), 0);
}

#[tokio::test]
async fn session_facade_promotes_one_bounded_legacy_row_without_semantic_change() {
    let dir = relaxed_storage_dir().unwrap();
    let mut fixture = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    fixture.write_all(SESSION_PROMOTION_FIXTURE).unwrap();
    fixture.flush().unwrap();
    let database_path = fixture.path().to_owned();
    let key = SqlCipherKey::new("session promotion facade key").unwrap();
    let group_id = GroupId::new(hex::decode(SESSION_PROMOTION_GROUP_ID_HEX).unwrap());
    let mut session = AccountDeviceSession::open(config(&database_path, &key, b"alice-promotion"))
        .expect("session is ready before maintenance promotion");

    assert_eq!(session.epoch(&group_id).unwrap(), EpochId(1));
    assert_eq!(session.members(&group_id).unwrap().len(), 2);
    let progress = session.promote_legacy_message_rows(1).unwrap();
    assert_eq!(progress.promoted, 1);
    assert!(!progress.has_more);
    assert_eq!(session.epoch(&group_id).unwrap(), EpochId(1));
    assert_eq!(session.members(&group_id).unwrap().len(), 2);
    let post_promotion_payload = app_payload_for(&session, b"usable after promotion");
    session
        .send(SendIntent::AppMessage {
            group_id,
            payload: post_promotion_payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .expect("promotion preserves public session behavior");
}

#[tokio::test]
async fn current_founding_creation_is_immediately_stable_and_survives_restart() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice-current.sqlite");
    let bob_path = dir.path().join("bob-current.sqlite");
    let key = SqlCipherKey::new("session current founding key").unwrap();
    let mut alice = AccountDeviceSession::open(
        config(&alice_path, &key, b"alice-current").protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();
    let mut bob = AccountDeviceSession::open(
        config(&bob_path, &key, b"bob-current").protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();

    let bob_key_package = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "current-founding".into(),
            description: String::new(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let welcome = match created.effects.publish.as_slice() {
        [PublishWork::FoundingGroupCreated { welcomes }] if welcomes.len() == 1 => {
            welcomes[0].clone()
        }
        other => panic!("expected one founding Welcome and no pending commit, got {other:?}"),
    };
    assert_eq!(
        created.effects.events,
        vec![GroupEvent::GroupCreated {
            group_id: created.group_id.clone()
        }]
    );
    assert_eq!(alice.epoch(&created.group_id).unwrap(), EpochId(1));
    assert_eq!(alice.members(&created.group_id).unwrap().len(), 2);
    assert_eq!(
        alice.stored_sent_welcome(&welcome.id).unwrap().0,
        created.group_id
    );

    bob.ingest(welcome).await.unwrap();
    let sent = bob
        .send(SendIntent::AppMessage {
            group_id: created.group_id.clone(),
            payload: app_payload_for(&bob, b"invitee first message"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let message = match sent.publish.as_slice() {
        [PublishWork::ApplicationMessage { msg, .. }] => route(msg.clone(), &created.group_id),
        other => panic!("expected invitee application publish work, got {other:?}"),
    };
    let received = alice.ingest(message).await.unwrap();
    let message_id = only_received_message_id(&received.effects.events);
    assert_eq!(
        received.effects.events,
        vec![GroupEvent::MessageReceived {
            authority: match &sent.publish[0] {
                PublishWork::ApplicationMessage { authority, .. } => {
                    assert!(
                        authority.is_none(),
                        "ordinary chat does not need moderation authority"
                    );
                    *authority
                }
                _ => unreachable!(),
            },
            group_id: created.group_id.clone(),
            message_id,
            epoch: EpochId(1),
            sender: bob.self_id(),
            sender_leaf_index: Some(1),
            payload: app_payload_for(&bob, b"invitee first message"),
            retention: Some(cgka_traits::AppMessageRetentionDecision::new(
                1_700_000_000,
                0,
            )),
            encrypted_media_secret: None,
        }]
    );

    drop(alice);
    let reopened = AccountDeviceSession::open(
        config(&alice_path, &key, b"alice-current").protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();
    assert_eq!(reopened.epoch(&created.group_id).unwrap(), EpochId(1));
    assert_eq!(reopened.members(&created.group_id).unwrap().len(), 2);
}

#[tokio::test]
async fn session_ingest_surfaces_join_and_app_message_events() {
    use sha2::{Digest, Sha256};

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("session app event key").unwrap();
    let mut alice =
        AccountDeviceSession::open(config(dir.path().join("alice.sqlite"), &key, b"alice"))
            .unwrap();
    let mut bob =
        AccountDeviceSession::open(config(dir.path().join("bob.sqlite"), &key, b"bob")).unwrap();

    let bob_key_package = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "session-events".into(),
            description: "".into(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();

    let welcome_id = welcome.id.clone();
    let joined = bob.ingest(welcome).await.unwrap();
    assert!(!joined.left_object_unpersisted);
    assert_eq!(
        joined.effects.events,
        vec![GroupEvent::GroupJoined {
            group_id: created.group_id.clone(),
            via_welcome: welcome_id,
            explicitly_confirmed: false,
            welcomer: Some(alice.self_id()),
            forwarded: Default::default(),
        }]
    );

    let sent = alice
        .send(SendIntent::AppMessage {
            group_id: created.group_id.clone(),
            payload: app_payload_for(&alice, b"hello through session"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let app_msg = match &sent.publish[0] {
        PublishWork::ApplicationMessage { msg, .. } => route(msg.clone(), &created.group_id),
        other => panic!("expected application publish work, got {other:?}"),
    };
    // MockPeeler carries these exact MLS bytes. The receive id binds those
    // bytes, independently of the inner application event or outer wrapper id.
    let expected_id = Sha256::digest(&app_msg.payload).to_vec();
    let received = bob.ingest(app_msg).await.unwrap();
    assert!(!received.left_object_unpersisted);
    let message_id = only_received_message_id(&received.effects.events);
    assert_eq!(message_id.as_slice(), expected_id.as_slice());
    assert_eq!(
        received.outcome,
        cgka_traits::ingest::IngestOutcome::Processed
    );
    assert_eq!(
        received.effects.events,
        vec![GroupEvent::MessageReceived {
            authority: match &sent.publish[0] {
                PublishWork::ApplicationMessage { authority, .. } => {
                    assert!(
                        authority.is_none(),
                        "ordinary chat does not need moderation authority"
                    );
                    *authority
                }
                _ => unreachable!(),
            },
            group_id: created.group_id,
            message_id,
            epoch: EpochId(1),
            sender: alice.self_id(),
            sender_leaf_index: Some(0),
            payload: app_payload_for(&alice, b"hello through session"),
            retention: Some(cgka_traits::AppMessageRetentionDecision::new(
                1_700_000_000,
                0,
            )),
            encrypted_media_secret: None,
        }]
    );

    let unknown = TransportMessage {
        id: MessageId::new(vec![0x44; 32]),
        payload: vec![1, 2, 3],
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("session-test".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: vec![0xff; 32],
        },
    };
    for _ in 0..2 {
        let ignored = bob.ingest(unknown.clone()).await.unwrap();
        assert_eq!(
            ignored.outcome,
            IngestOutcome::Ignored {
                category: InputRejectionCategory::UnknownGroup
            }
        );
        assert!(ignored.left_object_unpersisted);
        assert!(ignored.effects.events.is_empty());
    }
}

#[tokio::test]
async fn reopened_creator_can_send_valid_group_messages() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice.sqlite");
    let bob_path = dir.path().join("bob.sqlite");
    let key = SqlCipherKey::new("session reopened signer key").unwrap();
    let mut alice = AccountDeviceSession::open(config(&alice_path, &key, b"alice")).unwrap();
    let mut bob = AccountDeviceSession::open(config(&bob_path, &key, b"bob")).unwrap();

    let bob_key_package = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "session-reopened-signer".into(),
            description: "".into(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    bob.ingest(welcome).await.unwrap();

    drop(alice);
    let mut alice = AccountDeviceSession::open(config(&alice_path, &key, b"alice")).unwrap();

    let sent = alice
        .send(SendIntent::AppMessage {
            group_id: created.group_id.clone(),
            payload: app_payload_for(&alice, b"hello after restart"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let app_msg = match &sent.publish[0] {
        PublishWork::ApplicationMessage { msg, .. } => route(msg.clone(), &created.group_id),
        other => panic!("expected application publish work, got {other:?}"),
    };
    let received = bob.ingest(app_msg).await.unwrap();
    let message_id = only_received_message_id(&received.effects.events);
    assert_eq!(
        received.outcome,
        cgka_traits::ingest::IngestOutcome::Processed
    );
    assert_eq!(
        received.effects.events,
        vec![GroupEvent::MessageReceived {
            authority: match &sent.publish[0] {
                PublishWork::ApplicationMessage { authority, .. } => {
                    assert!(
                        authority.is_none(),
                        "ordinary chat does not need moderation authority"
                    );
                    *authority
                }
                _ => unreachable!(),
            },
            group_id: created.group_id,
            message_id,
            epoch: EpochId(1),
            sender: alice.self_id(),
            sender_leaf_index: Some(0),
            payload: app_payload_for(&alice, b"hello after restart"),
            retention: Some(cgka_traits::AppMessageRetentionDecision::new(
                1_700_000_000,
                0,
            )),
            encrypted_media_secret: None,
        }]
    );
}

#[tokio::test]
async fn session_ingest_schedules_auto_publish_work() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("session auto publish key").unwrap();
    let mut alice = AccountDeviceSession::open(
        config(dir.path().join("alice.sqlite"), &key, b"alice")
            .feature_registry(selfremove_registry()),
    )
    .unwrap();
    let mut bob = AccountDeviceSession::open(
        config(dir.path().join("bob.sqlite"), &key, b"bob").feature_registry(selfremove_registry()),
    )
    .unwrap();

    let bob_key_package = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "session-auto-publish".into(),
            description: "".into(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    bob.ingest(welcome).await.unwrap();

    let leave = bob
        .send(SendIntent::Leave {
            group_id: created.group_id.clone(),
        })
        .await
        .unwrap();
    let proposal = match &leave.publish[0] {
        PublishWork::Proposal { msg, .. } => route(msg.clone(), &created.group_id),
        other => panic!("expected proposal publish work, got {other:?}"),
    };

    let ingested = alice.ingest(proposal.clone()).await.unwrap();
    assert_eq!(
        ingested.outcome,
        cgka_traits::ingest::IngestOutcome::Processed
    );
    assert_eq!(
        ingested.effects.pending_convergence,
        vec![created.group_id.clone()]
    );
    assert!(
        !ingested
            .effects
            .publish
            .iter()
            .any(|work| matches!(work, PublishWork::AutoPublish { .. })),
        "auto publish work should wait for the convergence timer, got {:?}",
        ingested.effects.publish
    );
    assert_eq!(
        ingested.valid_proposal_groups,
        vec![created.group_id.clone()]
    );
    let replay = alice.ingest(proposal).await.unwrap();
    assert_eq!(
        replay.outcome,
        IngestOutcome::Ignored {
            category: InputRejectionCategory::Duplicate
        }
    );
    assert!(replay.valid_proposal_groups.is_empty());
    let delay = alice
        .scheduled_self_remove_auto_commit_delay_ms(&created.group_id)
        .unwrap()
        .expect("accepted SelfRemove must keep its convergence wake armed");
    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    assert_eq!(
        alice
            .scheduled_self_remove_auto_commit_delay_ms(&created.group_id)
            .unwrap(),
        Some(0)
    );
    let advanced = alice.advance_convergence(&created.group_id).await.unwrap();
    assert!(
        advanced
            .publish
            .iter()
            .any(|work| matches!(work, PublishWork::AutoPublish { .. })),
        "expected delayed auto publish work, got {:?}",
        advanced.publish
    );
}

#[tokio::test]
async fn session_advance_convergence_surfaces_auto_selfremove_reproposal() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("session selfremove reproposal key").unwrap();
    let mut alice = AccountDeviceSession::open(
        config(dir.path().join("alice.sqlite"), &key, b"alice")
            .feature_registry(selfremove_registry()),
    )
    .unwrap();
    let mut bob = AccountDeviceSession::open(
        config(dir.path().join("bob.sqlite"), &key, b"bob").feature_registry(selfremove_registry()),
    )
    .unwrap();

    let bob_key_package = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "session-selfremove-reproposal".into(),
            description: "".into(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    bob.ingest(welcome).await.unwrap();

    let leave = bob
        .send(SendIntent::Leave {
            group_id: created.group_id.clone(),
        })
        .await
        .unwrap();
    assert!(
        leave.publish.iter().any(|work| matches!(
            work,
            PublishWork::Proposal {
                queued_intent: None,
                ..
            }
        )),
        "initial leave should publish a SelfRemove proposal"
    );

    let rename = alice
        .send(SendIntent::UpdateGroupData {
            group_id: created.group_id.clone(),
            name: Some("still includes bob".into()),
            description: None,
        })
        .await
        .unwrap();
    let (commit, pending) = match &rename.publish[0] {
        PublishWork::GroupEvolution { msg, pending, .. } => (msg.clone(), *pending),
        other => panic!("expected GroupEvolution publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();

    let buffered = bob.ingest(route(commit, &created.group_id)).await.unwrap();
    assert!(matches!(
        buffered.outcome,
        cgka_traits::ingest::IngestOutcome::Buffered { .. }
    ));

    bob.set_convergence_policy(CanonicalizationPolicy {
        settlement_quiescence_ms: 0,
        ..CanonicalizationPolicy::default()
    })
    .expect("convergence policy accepted");
    let advanced = bob.advance_convergence(&created.group_id).await.unwrap();
    assert!(
        advanced.publish.iter().any(|work| matches!(
            work,
            PublishWork::Proposal {
                queued_intent: None,
                ..
            }
        )),
        "expected auto SelfRemove re-proposal publish work, got {:?}",
        advanced.publish
    );

    let blocked = bob
        .send(SendIntent::AppMessage {
            group_id: created.group_id.clone(),
            payload: app_payload_for(&bob, b"still leaving"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await;
    assert!(
        matches!(
            blocked,
            Err(marmot_session::SessionError::Engine(
                EngineError::InvalidTransition(_)
            ))
        ),
        "durable leave request should block app sends after re-proposal; got {blocked:?}"
    );
}

#[tokio::test]
async fn session_advance_convergence_releases_queued_outbound_work() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("session convergence key").unwrap();
    let mut alice =
        AccountDeviceSession::open(config(dir.path().join("alice.sqlite"), &key, b"alice"))
            .unwrap();
    let mut bob =
        AccountDeviceSession::open(config(dir.path().join("bob.sqlite"), &key, b"bob")).unwrap();
    let mut carol =
        AccountDeviceSession::open(config(dir.path().join("carol.sqlite"), &key, b"carol"))
            .unwrap();
    let mut david =
        AccountDeviceSession::open(config(dir.path().join("david.sqlite"), &key, b"david"))
            .unwrap();

    let bob_key_package = bob.fresh_key_package().await.unwrap();
    let carol_key_package = carol.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "session-convergence".into(),
            description: "".into(),
            members: vec![bob_key_package, carol_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcomes) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => {
            (*pending, seal_and_bind(&mut alice, welcomes).await)
        }
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    let carol_welcome = welcome_for(&welcomes, &carol.self_id());
    carol.ingest(carol_welcome).await.unwrap();

    let david_key_package = david.fresh_key_package().await.unwrap();
    let invite = alice
        .send(SendIntent::Invite {
            group_id: created.group_id.clone(),
            key_packages: vec![david_key_package],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let commit = match &invite.publish[0] {
        PublishWork::GroupEvolution { msg, .. } => route(msg.clone(), &created.group_id),
        other => panic!("expected group evolution publish work, got {other:?}"),
    };
    let buffered = carol.ingest(commit).await.unwrap();
    assert!(matches!(
        buffered.outcome,
        cgka_traits::ingest::IngestOutcome::Buffered { .. }
    ));

    // Pin a long settlement-quiescence window before the queued send. The
    // outbound intent is only queued while convergence reports `Syncing`,
    // which holds only while `now_ms - last_input_ms < settlement_quiescence_ms`.
    // With the default 1s window this test silently depended on under ~1s of
    // wall-clock elapsing between buffering the commit and sending; under a
    // loaded nextest shard that window blew past 1s, convergence settled
    // early, and the message published instead of queuing (issue #296).
    // A large explicit window makes the queue path deterministic regardless of
    // scheduling jitter; the reset to 0 below deterministically releases it.
    carol
        .set_convergence_policy(CanonicalizationPolicy {
            settlement_quiescence_ms: 3_600_000,
            ..CanonicalizationPolicy::default()
        })
        .expect("convergence policy accepted");
    let queued_payload = app_payload_for(&carol, b"queued by session");
    let queued_app_event_id = cgka_traits::MarmotAppEvent::decode(&queued_payload)
        .expect("queued app event decodes")
        .id;
    let queued = carol
        .send(SendIntent::AppMessage {
            group_id: created.group_id.clone(),
            payload: queued_payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    assert_eq!(queued.queued.len(), 1);
    assert!(queued.publish.is_empty());
    let queued_intent = queued.queued[0].clone();

    carol
        .set_convergence_policy(CanonicalizationPolicy {
            settlement_quiescence_ms: 0,
            ..CanonicalizationPolicy::default()
        })
        .expect("convergence policy accepted");
    // Background convergence is a cooperative quantum, not a drain-to-completion API.
    // Under CI load it can adopt epoch 2 and exhaust its 500ms budget before draining
    // the queued intent. Follow the scheduled continuation as the runtime worker does.
    // Check the deadline between complete calls; never cancel a live MLS/storage step.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut advanced = carol.advance_convergence(&created.group_id).await.unwrap();
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "queued outbound work did not publish within the convergence deadline"
        );
        if !advanced.publish.is_empty() {
            break;
        }
        assert!(
            advanced.pending_convergence.contains(&created.group_id),
            "queued outbound work must publish or schedule another convergence quantum"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        advanced = carol.advance_convergence(&created.group_id).await.unwrap();
    }

    assert_eq!(carol.epoch(&created.group_id).unwrap(), EpochId(2));
    assert!(
        advanced.publish.iter().any(|work| {
            matches!(
                work,
                PublishWork::ApplicationMessage {
                    queued_intent: Some(regenerated),
                    group_id,
                    app_event_id,
                    source_epoch,
                    retention,
                    ..
                } if regenerated == &queued_intent
                    && group_id == &created.group_id
                    && app_event_id == &queued_app_event_id
                    && *source_epoch == EpochId(2)
                    && *retention
                        == cgka_traits::AppMessageRetentionDecision::new(1_700_000_000, 0)
            )
        }),
        "expected queued application message to retain its durable intent handle, got {:?}",
        advanced.publish
    );
    assert!(advanced.queued.is_empty());
}

/// The admin policy component value naming `admins` as the group's admins.
fn admin_policy(admins: &[MemberId]) -> Vec<u8> {
    let mut admins = admins
        .iter()
        .map(|admin| admin.as_slice().to_vec())
        .collect::<Vec<_>>();
    admins.sort();
    let admin_bytes = admins.concat();
    let mut out = Vec::new();
    cgka_traits::app_components::encode_quic_varint(admin_bytes.len() as u64, &mut out).unwrap();
    out.extend_from_slice(&admin_bytes);
    out
}

/// A queued admin change the settled group refuses no longer fails
/// convergence: the session's effects announce it to the host, and nothing
/// stays queued (mdk#2694).
#[tokio::test]
async fn session_advance_convergence_announces_a_refused_queued_intent() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("session refused queued key").unwrap();
    let mut alice =
        AccountDeviceSession::open(config(dir.path().join("alice.sqlite"), &key, b"alice"))
            .unwrap();
    let mut carol =
        AccountDeviceSession::open(config(dir.path().join("carol.sqlite"), &key, b"carol"))
            .unwrap();

    let carol_key_package = carol.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "refused-queued".into(),
            description: "".into(),
            members: vec![carol_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![carol.self_id()],
        })
        .await
        .unwrap();
    let group_id = created.group_id.clone();
    let (pending, welcomes) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => {
            (*pending, seal_and_bind(&mut alice, welcomes).await)
        }
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    carol
        .ingest(welcome_for(&welcomes, &carol.self_id()))
        .await
        .unwrap();

    // Alice leaves only herself an admin; carol queues a rename behind it.
    let demotion = alice
        .send(SendIntent::UpdateAppComponents {
            group_id: group_id.clone(),
            updates: vec![cgka_traits::app_components::AppComponentData {
                component_id: cgka_traits::app_components::GROUP_ADMIN_POLICY_COMPONENT_ID,
                data: admin_policy(&[alice.self_id()]),
            }],
        })
        .await
        .unwrap();
    let (commit, pending) = match &demotion.publish[0] {
        PublishWork::GroupEvolution { msg, pending, .. } => (msg.clone(), *pending),
        other => panic!("expected GroupEvolution publish work, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    // Hold convergence open while carol queues; see
    // `session_advance_convergence_releases_queued_outbound_work`.
    carol
        .set_convergence_policy(CanonicalizationPolicy {
            settlement_quiescence_ms: 3_600_000,
            ..CanonicalizationPolicy::default()
        })
        .expect("convergence policy accepted");
    let buffered = carol.ingest(route(commit, &group_id)).await.unwrap();
    assert!(matches!(
        buffered.outcome,
        cgka_traits::ingest::IngestOutcome::Buffered { .. }
    ));
    let queued = carol
        .send(SendIntent::UpdateGroupData {
            group_id: group_id.clone(),
            name: Some("renamed by a demoted admin".into()),
            description: None,
        })
        .await
        .unwrap();
    assert_eq!(queued.queued.len(), 1);
    let refused = queued.queued[0].clone();

    carol
        .set_convergence_policy(CanonicalizationPolicy {
            settlement_quiescence_ms: 0,
            ..CanonicalizationPolicy::default()
        })
        .expect("convergence policy accepted");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut events = Vec::new();
    loop {
        let advanced = carol
            .advance_convergence(&group_id)
            .await
            .expect("a refused queued intent must not fail convergence");
        assert!(advanced.publish.is_empty(), "{:?}", advanced.publish);
        events.extend(advanced.events);
        if !carol.has_queued_outbound_intents(&group_id).unwrap() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the refused intent was not retired within the convergence deadline"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let refusals = events
        .iter()
        .filter_map(|event| match event {
            GroupEvent::QueuedIntentRefused {
                group_id,
                intent_id,
                intent_kind,
                reason,
                artifact: None,
                size_class: None,
            } => Some((group_id, intent_id, intent_kind.as_str(), reason.as_str())),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        refusals,
        vec![(
            &refused.group_id,
            &refused.intent_id,
            "update_group_data",
            "not_group_admin"
        )]
    );
}

#[test]
fn open_rejects_invalid_convergence_policy_before_storage_open() {
    // mdk#970 / PR review: policy must fail closed before durable open work.
    // A mismatched app window is rejected in every build; use a path that does
    // not exist so a late failure would be a storage error rather than policy.
    let dir = relaxed_storage_dir().unwrap();
    let missing = dir.path().join("never-created.sqlite");
    assert!(!missing.exists(), "fixture path must not exist before open");
    let key = SqlCipherKey::new("policy reject key").unwrap();
    let result = AccountDeviceSession::open(
        config(&missing, &key, b"policy-reject").convergence_policy(CanonicalizationPolicy {
            app_message_past_epoch_limit: 1,
            ..CanonicalizationPolicy::default()
        }),
    );
    let err = match result {
        Err(err) => err,
        Ok(_) => panic!("invalid policy must fail before storage open"),
    };
    let message = err.to_string();
    assert!(
        message.contains("convergence policy"),
        "expected policy error, got {message}"
    );
    assert!(
        !missing.exists(),
        "rejected open must not create the database file"
    );
}

/// A disband request is intent persistence, not Commit preparation, so its
/// batch carries no publish work and no events.
///
/// `Engine::do_send` short-circuits `SendIntent::Disband` straight to
/// `do_request_disband` before any commit or queue machinery runs, and
/// `collect_effects` maps the resulting `SendResult::DisbandRequested` to
/// nothing. That is what makes the app layer's publish gate provably vacuous on
/// `AppClient::disband_group`: with an always-empty `publish`, that seam can
/// never produce a `PublishFailure` to gate on. The disband Commit is prepared
/// later by `prepare_pending_disband` on the convergence seam, which does
/// publish and does gate. Pin the emptiness here so that if the engine ever
/// gives a disband request publish work of its own, this fails loudly and the
/// gate decision at that seam gets made deliberately rather than by omission.
#[tokio::test]
async fn a_disband_request_carries_no_publish_work() {
    let dir = relaxed_storage_dir().unwrap();
    let alice_path = dir.path().join("alice-disband.sqlite");
    let key = SqlCipherKey::new("session disband request key").unwrap();
    let mut alice = AccountDeviceSession::open(
        config(&alice_path, &key, b"alice-disband").protocol_profile(ProtocolProfile::Current),
    )
    .unwrap();

    let created = alice
        .create_group(CreateGroupRequest {
            name: "disband-publish-vacuity".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let group_id = created.group_id.clone();

    // Disbanding is only requestable once lifecycle-v1 is installed and Active,
    // so land that Commit first.
    let enabled = alice
        .send(SendIntent::EnableDisbanding {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();
    // A solo group merges that install without staging publish work; a Commit
    // only appears once there is another member to publish it to.
    assert!(enabled.publish.is_empty());
    let _ = alice.drain();

    let requested = alice
        .send(SendIntent::Disband {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();

    assert!(
        requested.publish.is_empty(),
        "a disband request must stage no Commit and publish nothing, got {:?}",
        requested.publish
    );
    assert!(
        requested.events.is_empty(),
        "a disband request must emit no events of its own, got {:?}",
        requested.events
    );
    assert_eq!(
        requested.pending_convergence,
        vec![group_id.clone()],
        "the request must schedule the convergence pass that prepares its Commit"
    );
    // The control: the request really did take `do_request_disband`'s full
    // path, so the emptiness above is vacuity by design and not a no-op send.
    assert!(
        matches!(
            alice.disband_request(&group_id).unwrap(),
            Some(cgka_traits::storage::DisbandRequest {
                status: cgka_traits::storage::DisbandRequestStatus::Pending,
                ..
            })
        ),
        "the disband request must be durably persisted as Pending"
    );
}

#[tokio::test]
async fn compact_authority_capture_defers_unhydrated_groups_and_uses_session_store() {
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::{GroupLifecycleState, StorageProvider};
    use marmot_session::SessionError;
    let dir = relaxed_storage_dir().unwrap();
    let path = dir.path().join("authority.sqlite");
    let key = SqlCipherKey::new("authority session fixture").unwrap();
    let mut session = AccountDeviceSession::open(config(&path, &key, b"alice")).unwrap();
    let created = session
        .create_group(CreateGroupRequest {
            name: "authority".into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let group = created.group_id;
    let PublishWork::GroupCreated { pending, .. } = created.effects.publish[0] else {
        panic!("legacy founding commit");
    };
    assert_eq!(
        session.group_authority(&group).unwrap().lifecycle,
        GroupLifecycleState::PendingPublish
    );
    session.confirm_published(pending).await.unwrap();
    let foreign = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let original = foreign.get_group(&group).unwrap();
    let before = session
        .group_authority_view()
        .with_group_authority_snapshot(&group, |storage, authority| -> Result<_, SessionError> {
            // Probe before a foreign commit too: a stale read snapshot must
            // not make an unrelated lock error satisfy the read-only check.
            let readonly = storage.put_group(&original).unwrap_err();
            assert!(
                matches!(&readonly, cgka_traits::StorageError::Backend(detail)
                    if detail == "attempt to write a readonly database"),
                "host write must fail for read-only capture, got {readonly:?}"
            );
            // Commit through a second connection after authority pinned the
            // snapshot. Both the callback store and nested engine capture must
            // retain the old record, which would fail with separate snapshots.
            let mut changed = original.clone();
            changed.removed = true;
            foreign.put_group(&changed)?;
            assert_eq!(session.group_authority(&group)?, authority);
            let record = storage.with_read_snapshot(|same| same.get_group(&group))?;
            assert_eq!(record.epoch, authority.facts.epoch);
            assert_eq!(record.members.len(), authority.facts.member_count);
            assert!(authority.facts.is_admin);
            assert!(!record.removed);
            let readonly = storage.put_group(&changed).unwrap_err();
            assert!(
                matches!(&readonly, cgka_traits::StorageError::Backend(detail)
                    if detail == "attempt to write a readonly database"),
                "host write must remain read-only after a foreign commit, got {readonly:?}"
            );
            Ok(authority)
        })
        .unwrap();
    assert_eq!(before.lifecycle, GroupLifecycleState::Stable);
    assert!(session.group_authority(&group).unwrap().facts.removed);
    foreign.put_group(&original).unwrap();
    drop(foreign);
    drop(session);
    let mut reopened =
        AccountDeviceSession::open(config(&path, &key, b"alice").defer_group_hydration()).unwrap();
    let mut called = false;
    let result =
        reopened.with_group_authority_snapshot(&group, |_, _| -> Result<(), SessionError> {
            called = true;
            Ok(())
        });
    assert!(matches!(
        result,
        Err(SessionError::Engine(EngineError::GroupNotHydrated(_)))
    ));
    assert!(
        !called,
        "an unvalidated startup seed must not be combined with account rows"
    );
    assert!(reopened.ensure_group_hydrated(&group).unwrap());
    assert_eq!(reopened.group_authority(&group).unwrap(), before);
}

async fn create_confirmed_group(session: &mut AccountDeviceSession, name: &str) -> GroupId {
    let created = session
        .create_group(CreateGroupRequest {
            name: name.into(),
            description: String::new(),
            members: vec![],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let PublishWork::GroupCreated { pending, .. } = created.effects.publish[0] else {
        panic!("legacy founding commit");
    };
    session.confirm_published(pending).await.unwrap();
    created.group_id
}

fn record_id(kind: &str, group_id: &GroupId) -> MessageId {
    let mut id = kind.as_bytes().to_vec();
    id.extend_from_slice(group_id.as_slice());
    MessageId::new(id)
}

/// One stored record of each group-scoped kind for `group_id`. The evolution
/// is confirmed, so hydration does not try to restore it.
fn group_account_records(
    group_id: &GroupId,
) -> (
    cgka_traits::maintenance::GroupMaintenanceState,
    cgka_traits::maintenance::MaintenanceObligation,
    cgka_traits::maintenance::DurableGroupEvolution,
) {
    use cgka_traits::maintenance::{
        DurableGroupEvolution, GroupEvolutionPhase, GroupEvolutionSemantic, GroupMaintenanceState,
        MaintenanceObligation, MaintenancePhase, MaintenanceTrigger,
    };
    let state = GroupMaintenanceState {
        group_id: group_id.clone(),
        enrolled_at: Some(Timestamp(10)),
        periodic_enrolled: true,
        last_own_leaf_rotation_at: Some(Timestamp(10)),
        next_periodic_rotation_at: Some(Timestamp(1_000)),
        leaf_refresh_due_at: None,
        post_join_history: None,
        reinit_request: None,
        reinit_candidates: Vec::new(),
        reinit_auto_upgrade: None,
    };
    let obligation = MaintenanceObligation {
        id: record_id("obligation", group_id),
        group_id: group_id.clone(),
        trigger: MaintenanceTrigger::Periodic,
        phase: MaintenancePhase::Quiet,
        created_at: Timestamp(10),
        operational_target_at: None,
        overdue: false,
        eose_deadline_at: None,
        grace_until: None,
        quiet_since: Some(Timestamp(10)),
        own_leaf_baseline_hash: None,
        sampled_jitter_ms: 0,
        not_before: None,
        attempt_count: 0,
        semantic_rearm_count: 0,
        last_failure_code: None,
    };
    let evolution = DurableGroupEvolution {
        id: record_id("evolution", group_id),
        group_id: group_id.clone(),
        source_epoch: EpochId(0),
        target_epoch: EpochId(1),
        phase: GroupEvolutionPhase::Confirmed,
        semantic: GroupEvolutionSemantic::SelfUpdate {
            trigger: MaintenanceTrigger::Periodic,
            obligation_id: Some(obligation.id.clone()),
        },
        own_leaf_before_hash: None,
        removal_members: vec![],
        signed_message_id: None,
        pending_ref: None,
    };
    (state, obligation, evolution)
}

/// Rule 4 of mdk#2602: only the engine decides whether a group is live. The
/// group-scoped account records live on the session's storage handle, but
/// each of their accessors, writes and deletes included, asks the engine first. A
/// quarantined group fails with `UnknownGroup` and a seeded-but-unhydrated one
/// with the retryable `GroupNotHydrated`, before storage is touched, even
/// though both have stored records. A live group gets its stored records.
#[tokio::test]
async fn group_scoped_account_records_answer_only_for_live_groups() {
    use cgka_traits::GroupCapabilities;
    use cgka_traits::group::Group;
    use cgka_traits::storage::{
        ChangeNotDelivered, ChangeOrigin, MaintenanceStorage, OutboundIntentStorage,
    };
    use marmot_session::{SessionError, SessionResult};

    #[derive(Clone, Copy, Debug)]
    enum Liveness {
        Live,
        Unhydrated,
        Quarantined,
    }

    fn change_not_delivered(group_id: &GroupId) -> ChangeNotDelivered {
        ChangeNotDelivered {
            group_id: group_id.clone(),
            commit_id: MessageId::new([group_id.as_slice(), b"-commit"].concat()),
            origin: ChangeOrigin::Direct,
            intent_kind: "update_group_data".into(),
            reason: "not_delivered".into(),
            at_ms: 1_000,
        }
    }

    fn expect<T: std::fmt::Debug + PartialEq>(
        accessor: &str,
        group_id: &GroupId,
        liveness: Liveness,
        result: SessionResult<T>,
        stored: T,
    ) {
        match (liveness, result) {
            (Liveness::Live, Ok(value)) => assert_eq!(value, stored, "{accessor} on a live group"),
            (
                Liveness::Unhydrated,
                Err(SessionError::Engine(EngineError::GroupNotHydrated(id))),
            )
            | (Liveness::Quarantined, Err(SessionError::Engine(EngineError::UnknownGroup(id)))) => {
                assert_eq!(&id, group_id, "{accessor} names the gated group");
            }
            (liveness, result) => panic!("{accessor} on a {liveness:?} group gave {result:?}"),
        }
    }

    let dir = relaxed_storage_dir().unwrap();
    let path = dir.path().join("account-records.sqlite");
    let key = SqlCipherKey::new("account records liveness key").unwrap();
    let mut session = AccountDeviceSession::open(config(&path, &key, b"alice")).unwrap();
    let live = create_confirmed_group(&mut session, "live").await;
    let unhydrated = create_confirmed_group(&mut session, "unhydrated").await;
    drop(session);

    // A Marmot group record with no OpenMLS state quarantines on hydration.
    let quarantined = GroupId::new(b"account-records-without-openmls-state".to_vec());
    let groups = [
        (live.clone(), Liveness::Live),
        (unhydrated.clone(), Liveness::Unhydrated),
        (quarantined.clone(), Liveness::Quarantined),
    ];
    {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        storage
            .put_group(&Group {
                id: quarantined.clone(),
                name: "quarantined".into(),
                description: String::new(),
                members: Vec::new(),
                epoch: EpochId(3),
                required_capabilities: GroupCapabilities::default(),
                protocol_profile: ProtocolProfile::Legacy,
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
                reinitialized: None,
                reinit_origin: None,
            })
            .unwrap();
        for (group_id, _) in &groups {
            let (state, obligation, evolution) = group_account_records(group_id);
            storage.put_group_maintenance(&state).unwrap();
            storage.put_maintenance_obligation(&obligation).unwrap();
            storage.put_group_evolution(&evolution).unwrap();
            storage
                .put_change_not_delivered(&change_not_delivered(group_id))
                .unwrap();
        }
    }

    let mut session =
        AccountDeviceSession::open(config(&path, &key, b"alice").defer_group_hydration()).unwrap();
    session.ensure_group_hydrated(&live).unwrap();
    session.ensure_group_hydrated(&quarantined).unwrap();
    assert_eq!(session.unhydrated_group_ids(), vec![unhydrated.clone()]);
    assert_eq!(
        session
            .quarantined_groups()
            .into_iter()
            .map(|(group_id, _)| group_id)
            .collect::<Vec<_>>(),
        vec![quarantined.clone()]
    );
    assert!(session.live_group_ids().unwrap().contains(&live));

    let observer = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    for (group_id, liveness) in &groups {
        let (state, obligation, evolution) = group_account_records(group_id);
        expect(
            "group_maintenance",
            group_id,
            *liveness,
            session.group_maintenance(group_id),
            Some(state.clone()),
        );
        expect(
            "maintenance_obligations_for_group",
            group_id,
            *liveness,
            session.maintenance_obligations_for_group(group_id),
            vec![obligation],
        );
        expect(
            "group_evolutions_for_group",
            group_id,
            *liveness,
            session.group_evolutions_for_group(group_id),
            vec![evolution],
        );
        let change = change_not_delivered(group_id);
        expect(
            "changes_not_delivered",
            group_id,
            *liveness,
            session.changes_not_delivered(group_id),
            vec![change.clone()],
        );
        // No intent is queued, so a live group answers that none has that id.
        expect(
            "queued_intent_kind",
            group_id,
            *liveness,
            session.queued_intent_kind(group_id, &change.commit_id),
            None,
        );

        let rescheduled = cgka_traits::maintenance::GroupMaintenanceState {
            next_periodic_rotation_at: Some(Timestamp(2_000)),
            ..state.clone()
        };
        expect(
            "put_group_maintenance",
            group_id,
            *liveness,
            session.put_group_maintenance(&rescheduled),
            (),
        );
        // A gated write must not reach storage.
        let written = match liveness {
            Liveness::Live => rescheduled,
            Liveness::Unhydrated | Liveness::Quarantined => state,
        };
        assert_eq!(
            observer.group_maintenance(group_id).unwrap(),
            Some(written),
            "put_group_maintenance on a {liveness:?} group"
        );

        expect(
            "acknowledge_change_not_delivered",
            group_id,
            *liveness,
            session.acknowledge_change_not_delivered(group_id, &change.commit_id),
            true,
        );
        // A gated delete must not reach storage either.
        let kept = match liveness {
            Liveness::Live => Vec::new(),
            Liveness::Unhydrated | Liveness::Quarantined => vec![change],
        };
        assert_eq!(
            observer.changes_not_delivered(group_id).unwrap(),
            kept,
            "acknowledge_change_not_delivered on a {liveness:?} group"
        );
    }
}

/// Every account-record accessor, against a store the host closed, fails
/// with the engine's storage failure of kind `Closed`, whichever layer met
/// it (mdk#2602, rules 1 and 2).
#[tokio::test]
async fn account_records_report_a_closed_store_as_the_engine_storage_failure() {
    use cgka_traits::maintenance::{
        DurableTransportFanout, KeyPackageLifecycleState, MaintenancePhase,
        PeriodicMaintenancePolicy,
    };
    use cgka_traits::storage::StorageError;
    use cgka_traits::{TransportEndpoint, TransportPublishTarget};
    use marmot_session::{SessionError, SessionResult};

    let dir = relaxed_storage_dir().unwrap();
    let path = dir.path().join("closed-records.sqlite");
    let key = SqlCipherKey::new("closed account records key").unwrap();
    let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let keys = deterministic_nostr_keys(b"alice");
    let config = SessionConfig::with_storage(
        storage.clone(),
        std::time::Duration::ZERO,
        keys.public_key().to_bytes().to_vec(),
        Box::new(MockPeeler),
        Arc::new(MockSealer),
    )
    .legacy_compatibility_profile()
    .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
    .feature_registry(FeatureRegistry::new());
    let mut session = AccountDeviceSession::open(config).unwrap();
    // A live group, so the group-scoped accessors pass the liveness check
    // and reach storage.
    let group_id = create_confirmed_group(&mut session, "closed").await;
    let (state, obligation, evolution) = group_account_records(&group_id);
    let lifecycle = KeyPackageLifecycleState {
        stable_slot_id: "closed-slot".into(),
        phase: MaintenancePhase::Complete,
        current_key_package: None,
        current_key_package_ref: None,
        current_not_before: None,
        current_not_after: None,
        authored_event_id: None,
        authored_event_created_at: None,
        authored_signed_event: None,
        publication_targets: Vec::new(),
        refresh_at: None,
        upgrade_rotation_recorded: false,
        generation_revision: 0,
        last_consumed_key_package_ref: None,
        last_consumed_at: None,
        retained_private_material: Vec::new(),
        pending_replacement: None,
        unusable_artifact_replaced_by: None,
        slot_withdrawn_at: None,
        slot_withdrawal_pending_at: None,
    };
    let fanout_id = record_id("fanout", &group_id);
    let fanout = DurableTransportFanout {
        id: fanout_id.clone(),
        group_id: Some(group_id.clone()),
        evolution_id: None,
        exact_message: TransportMessage {
            id: fanout_id.clone(),
            payload: vec![1],
            timestamp: Timestamp(10),
            causal_deps: vec![],
            source: TransportSource("session-test".into()),
            envelope: TransportEnvelope::GroupMessage {
                transport_group_id: vec![],
            },
        },
        pow_message: None,
        target: TransportPublishTarget::Group {
            group_id: group_id.clone(),
            transport_group_id: vec![],
            endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        },
        targets: Vec::new(),
        required_acks: 1,
        evolution_confirmed: false,
        possible_exposure: false,
        created_at: Timestamp(10),
        bounded_until: None,
    };

    storage.closer().close().unwrap();

    let rows: Vec<(&str, SessionResult<()>)> = vec![
        (
            "key_package_lifecycle",
            session.key_package_lifecycle().map(drop),
        ),
        (
            "put_key_package_lifecycle",
            session.put_key_package_lifecycle(&lifecycle),
        ),
        (
            "group_maintenance",
            session.group_maintenance(&group_id).map(drop),
        ),
        (
            "put_group_maintenance",
            session.put_group_maintenance(&state),
        ),
        (
            "put_maintenance_obligation",
            session.put_maintenance_obligation(&obligation),
        ),
        (
            "maintenance_obligation",
            session.maintenance_obligation(&obligation.id).map(drop),
        ),
        (
            "maintenance_obligations",
            session.maintenance_obligations().map(drop),
        ),
        (
            "maintenance_obligations_for_group",
            session
                .maintenance_obligations_for_group(&group_id)
                .map(drop),
        ),
        (
            "delete_maintenance_obligation",
            session.delete_maintenance_obligation(&obligation.id),
        ),
        ("group_evolutions", session.group_evolutions().map(drop)),
        (
            "group_evolutions_for_group",
            session.group_evolutions_for_group(&group_id).map(drop),
        ),
        (
            "put_group_evolution",
            session.put_group_evolution(&evolution),
        ),
        (
            "put_transport_fanout",
            session.put_transport_fanout(&fanout),
        ),
        (
            "transport_fanout",
            session.transport_fanout(&fanout_id).map(drop),
        ),
        ("transport_fanouts", session.transport_fanouts().map(drop)),
        (
            "delete_transport_fanout",
            session.delete_transport_fanout(&fanout_id),
        ),
        (
            "periodic_maintenance_policy",
            session.periodic_maintenance_policy().map(drop),
        ),
        (
            "put_periodic_maintenance_policy",
            session.put_periodic_maintenance_policy(PeriodicMaintenancePolicy::Disabled),
        ),
    ];
    assert_eq!(rows.len(), 18, "one row per account-record accessor");
    let mismatched: Vec<_> = rows
        .iter()
        .filter(|(_, result)| {
            !matches!(
                result,
                Err(SessionError::Engine(EngineError::Storage(
                    StorageError::Closed(_)
                )))
            )
        })
        .collect();
    assert!(
        mismatched.is_empty(),
        "accessors that did not report the engine's closed-storage failure: {mismatched:?}"
    );
}

#[tokio::test]
async fn background_hydration_obeys_order_and_budget_and_continues_after_quarantine() {
    use cgka_traits::storage::GroupStorage;
    use std::collections::HashSet;

    let dir = relaxed_storage_dir().unwrap();
    let path = dir.path().join("hydration.sqlite");
    let key = SqlCipherKey::new("bounded session hydration key").unwrap();
    let mut session = AccountDeviceSession::open(config(&path, &key, b"alice")).unwrap();
    let first = create_confirmed_group(&mut session, "first").await;
    let preferred = create_confirmed_group(&mut session, "preferred").await;
    let fill = create_confirmed_group(&mut session, "fill").await;
    drop(session);

    // The same failed-hydration premise as the account-record liveness test:
    // a stored Marmot row whose OpenMLS group is absent.
    let corrupt = GroupId::new(b"hydration-without-openmls-state".to_vec());
    {
        let storage = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let mut record = storage.get_group(&first).unwrap();
        record.id = corrupt.clone();
        storage.put_group(&record).unwrap();
    }
    let mut session =
        AccountDeviceSession::open(config(&path, &key, b"alice").defer_group_hydration()).unwrap();
    let fallback_first = session.unhydrated_group_ids().into_iter().next().unwrap();
    let (preferred, fill) = if preferred == fallback_first {
        (fill, preferred)
    } else {
        (preferred, fill)
    };
    assert_ne!(preferred, fallback_first);
    let seeded = HashSet::from([
        first.clone(),
        preferred.clone(),
        fill.clone(),
        corrupt.clone(),
    ]);
    assert_eq!(
        session
            .unhydrated_group_ids()
            .into_iter()
            .collect::<HashSet<_>>(),
        seeded
    );
    assert_eq!(
        session
            .hydrate_next_groups(std::slice::from_ref(&preferred), 0)
            .unwrap(),
        HydrationProgress {
            hydrated: 0,
            quarantined: 0,
            remaining: 4
        }
    );
    assert_eq!(
        session
            .unhydrated_group_ids()
            .into_iter()
            .collect::<HashSet<_>>(),
        seeded
    );

    let stale = GroupId::new(b"not-a-stored-group".to_vec());
    assert_eq!(
        session
            .hydrate_next_groups(&[stale, preferred.clone()], 1)
            .unwrap(),
        HydrationProgress {
            hydrated: 1,
            quarantined: 0,
            remaining: 3
        }
    );
    assert_eq!(
        session.group_authority(&preferred).unwrap().facts.epoch,
        EpochId(0)
    );
    assert!(matches!(
        session.group_authority(&first),
        Err(marmot_session::SessionError::Engine(EngineError::GroupNotHydrated(id)))
            if id == first
    ));
    assert_eq!(
        session
            .hydrate_next_groups(std::slice::from_ref(&corrupt), 2)
            .unwrap(),
        HydrationProgress {
            hydrated: 1,
            quarantined: 1,
            remaining: 1
        }
    );
    let remaining = session.unhydrated_group_ids();
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0] == first || remaining[0] == fill);
    assert_eq!(session.quarantined_group_count(), 1);
    assert_eq!(
        session
            .quarantined_groups()
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>(),
        vec![corrupt]
    );
    assert_eq!(
        session.hydrate_next_groups(&[], 4).unwrap(),
        HydrationProgress {
            hydrated: 1,
            quarantined: 0,
            remaining: 0
        }
    );
    assert!(session.unhydrated_group_ids().is_empty());
    assert_eq!(session.quarantined_group_count(), 1);
    assert_eq!(
        session
            .live_group_ids()
            .unwrap()
            .into_iter()
            .collect::<HashSet<_>>(),
        HashSet::from([first, preferred, fill])
    );
}

#[tokio::test]
async fn configured_recorder_preserves_delivery_source_and_open_health() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("session delivery audit key").unwrap();
    let audit_path = dir.path().join("session-audit.jsonl");
    let test_producer = || marmot_forensics::v5::Producer {
        mdk_revision: None,
        build_profile: marmot_forensics::v5::BuildProfile::Debug,
        platform: marmot_forensics::v5::Platform::Other,
        host_build: None,
    };
    let recorder = JsonlRecorder::open_v5_with_account_ref(
        &audit_path,
        "11".repeat(16),
        None,
        test_producer(),
    )
    .unwrap();
    let mut alice =
        AccountDeviceSession::open(config(dir.path().join("alice.sqlite"), &key, b"alice"))
            .unwrap();
    let mut bob = AccountDeviceSession::open(
        config(dir.path().join("bob.sqlite"), &key, b"bob").recorder(Box::new(recorder)),
    )
    .unwrap();
    let bob_key_package = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "delivery audit".into(),
            description: String::new(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected pending creation, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    let sent = alice
        .send(SendIntent::AppMessage {
            group_id: created.group_id.clone(),
            payload: app_payload_for(&alice, b"audited message"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let app = match &sent.publish[0] {
        PublishWork::ApplicationMessage { msg, .. } => route(msg.clone(), &created.group_id),
        other => panic!("expected application work, got {other:?}"),
    };
    let unknown = TransportMessage {
        id: MessageId::new(vec![0x55; 32]),
        payload: vec![1, 2, 3],
        timestamp: Timestamp(0),
        causal_deps: vec![],
        source: TransportSource("custom".into()),
        envelope: TransportEnvelope::GroupMessage {
            transport_group_id: vec![0xff; 32],
        },
    };
    let without_wire = TransportDeliverySource {
        transport: TransportSource("custom".into()),
        plane: TransportDeliveryPlane::Group,
        endpoint: None,
        subscription_id: None,
        wire: None,
    };
    let cases = [
        (
            welcome,
            TransportDeliverySource {
                transport: TransportSource("nostr".into()),
                plane: TransportDeliveryPlane::AccountInbox,
                endpoint: Some(TransportEndpoint("wss://inbox.example".into())),
                subscription_id: Some("welcome".into()),
                wire: Some(TransportWireMetadata {
                    wire_id: Some("aa".repeat(32)),
                    wire_kind: Some(1059),
                    wire_pubkey_hex: Some("bb".repeat(32)),
                    gift_wrap_event_id: Some("aa".repeat(32)),
                    ..Default::default()
                }),
            },
            IngestOutcome::Processed,
            false,
        ),
        (
            app.clone(),
            TransportDeliverySource {
                transport: TransportSource("nostr".into()),
                plane: TransportDeliveryPlane::Group,
                endpoint: Some(TransportEndpoint("wss://group.example".into())),
                subscription_id: Some("group".into()),
                wire: Some(TransportWireMetadata {
                    wire_id: Some("cc".repeat(32)),
                    wire_kind: Some(445),
                    wire_pubkey_hex: Some("dd".repeat(32)),
                    transport_group_id: Some("ee".repeat(32)),
                    ..Default::default()
                }),
            },
            IngestOutcome::Processed,
            false,
        ),
        (
            app,
            TransportDeliverySource {
                transport: TransportSource("custom".into()),
                plane: TransportDeliveryPlane::Group,
                endpoint: None,
                subscription_id: None,
                wire: Some(TransportWireMetadata {
                    wire_id: Some("custom-wire-id".into()),
                    wire_kind: Some(7),
                    wire_pubkey_hex: Some("custom-signer".into()),
                    transport_group_id: Some("custom-route".into()),
                    ..Default::default()
                }),
            },
            IngestOutcome::Ignored {
                category: InputRejectionCategory::Duplicate,
            },
            false,
        ),
        (
            unknown.clone(),
            without_wire.clone(),
            IngestOutcome::Ignored {
                category: InputRejectionCategory::UnknownGroup,
            },
            true,
        ),
        (
            unknown,
            without_wire,
            IngestOutcome::Ignored {
                category: InputRejectionCategory::UnknownGroup,
            },
            true,
        ),
    ];
    for (message, source, outcome, unpersisted) in cases {
        let ingested = bob
            .ingest_delivery(&TransportDelivery {
                account_id: bob.self_id(),
                group_id_hint: None,
                message,
                received_at: Timestamp(10),
                source,
            })
            .await
            .unwrap();
        assert_eq!(ingested.outcome, outcome);
        assert_eq!(ingested.left_object_unpersisted, unpersisted);
    }
    drop(bob);
    let v5_records = std::fs::read_to_string(audit_path)
        .unwrap()
        .lines()
        .map(|line| marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap())
        .collect::<Vec<_>>();
    let first = v5_records
        .first()
        .expect("configured recorder must receive session and engine rows");
    assert!(v5_records.iter().all(|record| {
        record.fields().source_ref == first.fields().source_ref
            && record.fields().session_id == first.fields().session_id
    }));
    assert!(
        v5_records
            .windows(2)
            .all(|pair| pair[1].fields().seq.get() == pair[0].fields().seq.get() + 1)
    );
    let records = v5_records
        .into_iter()
        .filter_map(|record| match record.fields().event.clone() {
            marmot_forensics::v5::Event::Operational(op) => Some(*op),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        records
            .iter()
            .filter(|record| matches!(
                record.kind,
                AuditEventKind::RecorderHealth {
                    serialization_failures: 0,
                    write_failures: 0,
                    flush_failures: 0
                }
            ))
            .count(),
        1
    );

    let no_wire = AuditTransportContext {
        transport_source: "custom".into(),
        delivery_plane: Some("group".into()),
        ..Default::default()
    };
    let expected = vec![
        AuditTransportContext {
            transport_source: "nostr".into(),
            delivery_plane: Some("account_inbox".into()),
            relay_url: Some("wss://inbox.example".into()),
            subscription_id: Some("welcome".into()),
            wire: Some(AuditTransportWire {
                transport: Some("nostr".into()),
                delivery_plane: Some("account_inbox".into()),
                relay_url: Some("wss://inbox.example".into()),
                subscription_id: Some("welcome".into()),
                wire_id: Some("aa".repeat(32)),
                wire_kind: Some("1059".into()),
                wire_pubkey_hex: Some("bb".repeat(32)),
                nostr_event_id: Some("aa".repeat(32)),
                nostr_kind: Some(1059),
                nostr_pubkey_hex: Some("bb".repeat(32)),
                gift_wrap_event_id: Some("aa".repeat(32)),
                ..Default::default()
            }),
        },
        AuditTransportContext {
            transport_source: "nostr".into(),
            delivery_plane: Some("group".into()),
            relay_url: Some("wss://group.example".into()),
            subscription_id: Some("group".into()),
            wire: Some(AuditTransportWire {
                transport: Some("nostr".into()),
                delivery_plane: Some("group".into()),
                relay_url: Some("wss://group.example".into()),
                subscription_id: Some("group".into()),
                wire_id: Some("cc".repeat(32)),
                wire_kind: Some("445".into()),
                wire_pubkey_hex: Some("dd".repeat(32)),
                transport_group_id: Some("ee".repeat(32)),
                nostr_event_id: Some("cc".repeat(32)),
                nostr_kind: Some(445),
                nostr_pubkey_hex: Some("dd".repeat(32)),
                ..Default::default()
            }),
        },
        AuditTransportContext {
            transport_source: "custom".into(),
            delivery_plane: Some("group".into()),
            wire: Some(AuditTransportWire {
                transport: Some("custom".into()),
                delivery_plane: Some("group".into()),
                wire_id: Some("custom-wire-id".into()),
                wire_kind: Some("7".into()),
                wire_pubkey_hex: Some("custom-signer".into()),
                transport_group_id: Some("custom-route".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
        no_wire.clone(),
        no_wire,
    ];
    let protect_transport = |transport: AuditTransportContext| {
        let op = marmot_forensics::v5::OperationalEvent::from_audit(
            marmot_forensics::AuditRecord::new(
                None,
                AuditEventKind::SendEntry {
                    intent_kind: "probe".into(),
                },
            )
            .with_context(marmot_forensics::AuditEventContext {
                transport: Some(transport),
                ..Default::default()
            }),
        );
        let wire = serde_json::to_value(&op).unwrap();
        let decoded: marmot_forensics::v5::OperationalEvent = serde_json::from_value(wire).unwrap();
        decoded.context.and_then(|ctx| ctx.transport).unwrap()
    };
    let expected = expected
        .into_iter()
        .map(protect_transport)
        .collect::<Vec<_>>();
    // Every delivery's outcome carries its source, a replay's too.
    let outcomes = records
        .iter()
        .filter(|record| matches!(record.kind, AuditEventKind::IngestOutcome { .. }))
        .map(|record| record.context.as_ref().unwrap().transport.clone().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(outcomes, expected);
    // The duplicate (the third delivery) records only its outcome; the others
    // open with their wire evidence.
    let wires = records
        .iter()
        .filter_map(|record| match &record.kind {
            AuditEventKind::TransportReceived { transport, .. } => Some(transport.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        wires,
        expected
            .into_iter()
            .enumerate()
            .filter(|(index, _)| *index != 2)
            .filter_map(|(_, context)| context.wire)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn regenerated_queued_proposal_keeps_its_original_intent() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("session queued proposal key").unwrap();
    let mut alice = AccountDeviceSession::open(
        config(dir.path().join("alice.sqlite"), &key, b"alice")
            .feature_registry(selfremove_registry()),
    )
    .unwrap();
    let mut bob = AccountDeviceSession::open(
        config(dir.path().join("bob.sqlite"), &key, b"bob").feature_registry(selfremove_registry()),
    )
    .unwrap();
    let bob_key_package = bob.fresh_key_package().await.unwrap();
    let created = alice
        .create_group(CreateGroupRequest {
            name: "queued proposal".into(),
            description: String::new(),
            members: vec![bob_key_package],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let (pending, welcome) = match &created.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected pending creation, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    bob.ingest(welcome).await.unwrap();
    let rename = alice
        .send(SendIntent::UpdateGroupData {
            group_id: created.group_id.clone(),
            name: Some("renamed before leave".into()),
            description: None,
        })
        .await
        .unwrap();
    let (commit, pending) = match &rename.publish[0] {
        PublishWork::GroupEvolution { msg, pending, .. } => (msg.clone(), *pending),
        other => panic!("expected rename commit, got {other:?}"),
    };
    alice.confirm_published(pending).await.unwrap();
    bob.set_convergence_policy(CanonicalizationPolicy {
        settlement_quiescence_ms: 3_600_000,
        ..CanonicalizationPolicy::default()
    })
    .unwrap();
    assert!(matches!(
        bob.ingest(route(commit, &created.group_id))
            .await
            .unwrap()
            .outcome,
        IngestOutcome::Buffered { .. }
    ));
    let queued = bob
        .send(SendIntent::Leave {
            group_id: created.group_id.clone(),
        })
        .await
        .unwrap();
    let [original] = queued.queued.as_slice() else {
        panic!("leave must queue behind retained convergence input: {queued:?}");
    };
    assert!(queued.publish.is_empty());
    bob.set_convergence_policy(CanonicalizationPolicy {
        settlement_quiescence_ms: 0,
        ..CanonicalizationPolicy::default()
    })
    .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let advanced = bob.advance_convergence(&created.group_id).await.unwrap();
        if !advanced.publish.is_empty() {
            assert!(matches!(advanced.publish.as_slice(),
                [PublishWork::Proposal { queued_intent: Some(regenerated), .. }]
                    if regenerated == original));
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "queued leave did not regenerate"
        );
        assert!(advanced.pending_convergence.contains(&created.group_id));
        tokio::task::yield_now().await;
    }
    bob.retire_drained_queued_intent(original).unwrap();
    assert!(!bob.has_queued_outbound_intents(&created.group_id).unwrap());
    assert!(
        bob.advance_convergence(&created.group_id)
            .await
            .unwrap()
            .publish
            .is_empty()
    );
}

#[tokio::test]
async fn record_device_group_move_made_does_not_mutate_engine_when_commit_fails() {
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, AppComponentData, DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1,
        DeviceRosterOperationV1, DeviceRosterUpdateV1, DeviceRosterV1, NOSTR_ROUTING_COMPONENT_ID,
        NostrRoutingV1, default_group_components, encode_device_roster_update_v1,
        encode_device_roster_v1, encode_nostr_routing_v1,
    };
    use cgka_traits::engine::{KeyPackage, SiblingKeyPackage};
    use cgka_traits::storage::DeviceGroupWelcomeExpectation;
    use storage_sqlite::{DeviceGroupRecord, DeviceGroupTrust};

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("move made rollback safety").unwrap();
    let audit_path = dir.path().join("alice-audit.jsonl");
    let test_producer = || marmot_forensics::v5::Producer {
        mdk_revision: None,
        build_profile: marmot_forensics::v5::BuildProfile::Debug,
        platform: marmot_forensics::v5::Platform::Other,
        host_build: None,
    };
    let recorder = JsonlRecorder::open_v5_with_account_ref(
        &audit_path,
        "11".repeat(16),
        None,
        test_producer(),
    )
    .unwrap();
    let mut supported = default_group_components();
    supported.extend([
        ACCOUNT_DEVICES_COMPONENT_ID,
        DEVICE_ROSTER_COMPONENT_ID,
        NOSTR_ROUTING_COMPONENT_ID,
    ]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let alice_clock = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
        0,
        now * 1_000,
    ));
    let open_session =
        |path: &std::path::Path,
         account: &[u8],
         with_audit: bool,
         clock: Option<Arc<cgka_engine::convergence_clock::ManualConvergenceClock>>| {
            let keys = deterministic_nostr_keys(account);
            let mut cfg = SessionConfig::new(
                path,
                SqlCipherKey::new(key.as_secret_str()).unwrap(),
                keys.public_key().to_bytes().to_vec(),
                Box::new(MockPeeler),
                Arc::new(MockSealer),
            )
            .protocol_profile(ProtocolProfile::Current)
            .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
            .supported_app_components(supported.clone());
            if let Some(clock) = clock {
                cfg = cfg.convergence_clock_for_test(clock);
            }
            if with_audit {
                cfg = cfg.recorder(Box::new(
                    JsonlRecorder::open_v5_with_account_ref(
                        &audit_path,
                        "11".repeat(16),
                        None,
                        test_producer(),
                    )
                    .unwrap(),
                ));
            }
            AccountDeviceSession::open(cfg).unwrap()
        };
    drop(recorder);

    let alice_path = dir.path().join("alice.sqlite");
    let creator_path = dir.path().join("creator.sqlite");
    let mut alice = open_session(&alice_path, b"alice-move", true, Some(alice_clock.clone()));
    let mut creator = open_session(&creator_path, b"alice-move", false, None);

    let own_slot = [0x21; 32];
    let creator_slot = [0x11; 32];
    let original_id = GroupId::new(vec![0xA1; 16]);
    let dest_id = GroupId::new(vec![0xB2; 16]);
    alice
        .put_key_package_lifecycle(&cgka_traits::KeyPackageLifecycleState::slot_only(
            hex::encode(own_slot),
        ))
        .unwrap();
    creator
        .put_key_package_lifecycle(&cgka_traits::KeyPackageLifecycleState::slot_only(
            hex::encode(creator_slot),
        ))
        .unwrap();

    // 1. Establish `original` trusted device group for `alice` and sibling `creator`.
    let creator_orig_kp = creator.fresh_key_package().await.unwrap();
    let creator_orig_meta =
        cgka_engine::key_package::key_package_metadata(&creator_orig_kp).unwrap();
    let add_creator = DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
        creator_slot,
        DeviceEntryV1 {
            linked_at: 1,
            tag_signature_key: Some(creator_orig_meta.leaf_signature_key),
            announced_key_package: Some(
                hex::decode(&creator_orig_meta.key_package_ref_hex).unwrap(),
            ),
            ..DeviceEntryV1::default()
        },
    )])
    .unwrap();
    let original_roster = DeviceRosterV1 {
        leaf_tag_key: [0x33; 32].into(),
        devices: [(
            own_slot,
            DeviceEntryV1 {
                linked_at: 1,
                tag_signature_key: Some(alice.own_signature_key()),
                ..DeviceEntryV1::default()
            },
        )]
        .into_iter()
        .collect(),
        ..DeviceRosterV1::default()
    };
    let created_orig = alice
        .create_group_with_chosen_id_and_audit_context(
            CreateGroupRequest {
                name: "orig".into(),
                description: String::new(),
                members: vec![creator_orig_kp],
                required_features: Vec::new(),
                app_components: vec![AppComponentData {
                    component_id: DEVICE_ROSTER_COMPONENT_ID,
                    data: encode_device_roster_v1(&original_roster).unwrap(),
                }],
                initial_admins: Vec::new(),
            },
            original_id.clone(),
            Some(encode_device_roster_update_v1(&add_creator).unwrap()),
            Timestamp(4_000_000_000),
            Default::default(),
        )
        .await
        .unwrap();
    let [
        PublishWork::FoundingGroupCreated {
            welcomes: orig_welcomes,
        },
    ] = &created_orig.effects.publish[..]
    else {
        panic!("expected founding original welcome");
    };
    {
        use cgka_traits::storage::DeviceGroupWelcomeStorage as _;
        let store = SqliteAccountStorage::open_encrypted(&creator_path, &key).unwrap();
        store
            .put_device_group_welcome_expectation(&DeviceGroupWelcomeExpectation {
                group_id: original_id.clone(),
                sender_signature_key: alice.own_signature_key(),
                key_package_ref: hex::decode(&creator_orig_meta.key_package_ref_hex).unwrap(),
                expires_at: 4_000_000_000,
            })
            .unwrap();
    }
    alice
        .set_device_tag_group(Some(original_id.clone()))
        .unwrap();
    creator.ingest(orig_welcomes[0].clone()).await.unwrap();
    let creator_orig_commit = creator
        .send(SendIntent::SelfUpdate {
            group_id: original_id.clone(),
        })
        .await
        .unwrap();
    let [PublishWork::GroupEvolution { msg, pending, .. }] = &creator_orig_commit.publish[..]
    else {
        panic!(
            "expected creator orig SelfUpdate commit, got {:?}",
            creator_orig_commit.publish
        );
    };
    creator.confirm_published(*pending).await.unwrap();
    assert!(matches!(
        alice.ingest(msg.clone()).await.unwrap().outcome,
        IngestOutcome::Buffered { .. } | IngestOutcome::Processed
    ));
    alice_clock.advance_ms(60_000);
    alice.advance_convergence(&original_id).await.unwrap();
    creator
        .set_device_tag_group(Some(original_id.clone()))
        .unwrap();
    {
        let store = SqliteAccountStorage::open_encrypted(&alice_path, &key).unwrap();
        let app = store.app_storage();
        let orig_hex = hex::encode(original_id.as_slice());
        assert!(
            app.insert_device_group(&DeviceGroupRecord {
                group_id_hex: orig_hex.clone(),
                trust: DeviceGroupTrust::Creating,
                key_package_ref_hex: Some("01".into()),
                recorded_at: 1,
            })
            .unwrap()
        );
        assert!(
            app.trust_device_group(
                &orig_hex,
                DeviceGroupTrust::Creating,
                DeviceGroupTrust::Created,
                Some("01"),
                1,
                &storage_sqlite::FirstTrustedRoster {
                    own: &[],
                    roster: &[],
                    now: 1,
                },
            )
            .unwrap()
            .is_some()
        );
    }

    // 2. Prepare move on `alice`, have `creator` invite `alice` into `dest_id`, and land own tag commit.
    let dest_kp = alice.fresh_key_package().await.unwrap();
    let dest_meta = cgka_engine::key_package::key_package_metadata(&dest_kp).unwrap();
    let dest_kp_ref = hex::decode(&dest_meta.key_package_ref_hex).unwrap();
    let expectation = DeviceGroupWelcomeExpectation {
        group_id: dest_id.clone(),
        sender_signature_key: creator.own_signature_key(),
        key_package_ref: dest_kp_ref,
        expires_at: 4_000_000_000,
    };
    assert!(
        alice
            .prepare_device_group_move(&expectation, own_slot, 2)
            .unwrap()
    );

    let dest_founding = DeviceRosterV1 {
        leaf_tag_key: [0x44; 32].into(),
        devices: [(
            creator_slot,
            DeviceEntryV1 {
                linked_at: 1,
                tag_signature_key: Some(creator.own_signature_key()),
                ..DeviceEntryV1::default()
            },
        )]
        .into_iter()
        .collect(),
        ..DeviceRosterV1::default()
    };
    let add_alice = DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
        own_slot,
        DeviceEntryV1 {
            linked_at: 2,
            tag_signature_key: Some(dest_meta.leaf_signature_key),
            announced_key_package: Some(expectation.key_package_ref.clone()),
            ..DeviceEntryV1::default()
        },
    )])
    .unwrap();
    let routing_bytes = encode_nostr_routing_v1(
        &NostrRoutingV1::new([0x55; 32], vec!["wss://dest.example".into()]).unwrap(),
    )
    .unwrap();
    let created_dest = creator
        .create_group_with_chosen_id_and_audit_context(
            CreateGroupRequest {
                name: "dest".into(),
                description: String::new(),
                members: vec![dest_kp],
                required_features: Vec::new(),
                app_components: vec![
                    AppComponentData {
                        component_id: DEVICE_ROSTER_COMPONENT_ID,
                        data: encode_device_roster_v1(&dest_founding).unwrap(),
                    },
                    AppComponentData {
                        component_id: NOSTR_ROUTING_COMPONENT_ID,
                        data: routing_bytes,
                    },
                ],
                initial_admins: Vec::new(),
            },
            dest_id.clone(),
            Some(encode_device_roster_update_v1(&add_alice).unwrap()),
            Timestamp(4_000_000_000),
            Default::default(),
        )
        .await
        .unwrap();
    let [PublishWork::FoundingGroupCreated { welcomes }] = &created_dest.effects.publish[..] else {
        panic!("expected founding destination welcome");
    };
    alice.ingest(welcomes[0].clone()).await.unwrap();
    let tag_commit = alice
        .send(SendIntent::SelfUpdate {
            group_id: dest_id.clone(),
        })
        .await
        .unwrap();
    if let [PublishWork::GroupEvolution { pending, .. }] = &tag_commit.publish[..] {
        alice.confirm_published(*pending).await.unwrap();
    }

    // 3. Mint both an issued private KeyPackage AND an active Sent OutboundSiblingWelcome on `alice`.
    assert_eq!(
        alice
            .issue_private_key_packages(&creator_slot, 2, None, now)
            .unwrap(),
        2
    );
    assert_eq!(
        creator
            .issue_private_key_packages(&own_slot, 1, None, now)
            .unwrap(),
        1
    );
    let handed = creator
        .issued_private_key_packages()
        .unwrap()
        .pop()
        .unwrap();
    let chat_routing = encode_nostr_routing_v1(
        &NostrRoutingV1::new([0x66; 32], vec!["wss://chat.example".into()]).unwrap(),
    )
    .unwrap();
    let chat_created = alice
        .create_group(CreateGroupRequest {
            name: "chat".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: vec![AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: chat_routing,
            }],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let add_sibling = alice
        .send(SendIntent::AddOwnAccountDevices {
            group_id: chat_created.group_id.clone(),
            siblings: vec![SiblingKeyPackage {
                slot: creator_slot,
                key_package: KeyPackage::new(handed.key_package)
                    .with_protocol_profile(ProtocolProfile::Current),
            }],
            forwarded: Default::default(),
        })
        .await
        .unwrap();
    let [PublishWork::GroupEvolution { pending, .. }] = &add_sibling.publish[..] else {
        panic!(
            "expected AddOwnAccountDevices commit, got {:?}",
            add_sibling.publish
        );
    };
    alice.confirm_published(*pending).await.unwrap();
    assert_eq!(alice.owed_sibling_welcomes(Timestamp(0)).unwrap().len(), 1);
    assert_eq!(alice.issued_private_key_packages().unwrap().len(), 2);

    // Count MessageStateTransition rows before the forced failure.
    let transition_rows = || {
        std::fs::read_to_string(&audit_path)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains("message_state_changed"))
            .count()
    };
    let transitions_before = transition_rows();

    // 4. Fail `commit_device_group_move_made` via SQLite trigger.
    let fault = rusqlite::Connection::open(&alice_path).unwrap();
    fault
        .pragma_update(None, "key", key.as_secret_str())
        .unwrap();
    fault
        .execute_batch("CREATE TRIGGER fail_move_made BEFORE UPDATE OF phase ON device_group_moves WHEN NEW.phase = 2 BEGIN SELECT RAISE(ABORT, 'injected move commit failure'); END;")
        .unwrap();

    let err = alice
        .record_device_group_move_made(&dest_id, 10)
        .unwrap_err();
    assert!(
        err.to_string().contains("injected move commit failure"),
        "{err:?}"
    );
    assert_eq!(alice.issued_private_key_packages().unwrap().len(), 2);
    assert_eq!(alice.owed_sibling_welcomes(Timestamp(0)).unwrap().len(), 1);
    assert_eq!(
        transition_rows(),
        transitions_before,
        "rolled-back commit_device_group_move_made must not emit sibling-retirement audit events"
    );

    // 5. Remove trigger and enforce Made-commit ordering before retiring engine debt on retry.
    fault
        .execute_batch(
            "DROP TRIGGER fail_move_made;
             CREATE TRIGGER require_made_before_retire
             BEFORE UPDATE ON cgka_messages
             WHEN EXISTS (SELECT 1 FROM device_group_moves WHERE phase != 2)
             BEGIN
                 SELECT RAISE(ABORT, 'mutated engine before commit_device_group_move_made');
             END;",
        )
        .unwrap();
    assert!(alice.record_device_group_move_made(&dest_id, 10).unwrap());
    assert!(alice.issued_private_key_packages().unwrap().is_empty());
    assert!(
        alice
            .owed_sibling_welcomes(Timestamp(0))
            .unwrap()
            .is_empty()
    );
    assert_eq!(transition_rows(), transitions_before + 1);
}

#[tokio::test]
async fn session_config_supported_ciphersuites_and_chosen_id_ciphersuite_creation() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("session-supported-ciphersuites").unwrap();
    let keys = deterministic_nostr_keys(b"session-suites");
    let proof_signer = Arc::new(NostrAccountIdentityProofSigner { keys: keys.clone() });
    let identity = keys.public_key().to_bytes().to_vec();

    // Unsupported/unknown ciphersuites must fail closed BEFORE creating/opening SQLite storage.
    for bad_suite in [0x0002_u16, 0x0003_u16, 0xffff_u16] {
        let unopened_path = dir.path().join(format!("unopened-{bad_suite:#06x}.sqlite"));
        let err = match AccountDeviceSession::open(
            SessionConfig::new(
                &unopened_path,
                SqlCipherKey::new(key.as_secret_str()).unwrap(),
                identity.clone(),
                Box::new(MockPeeler),
                Arc::new(MockSealer),
            )
            .account_identity_proof_signer(proof_signer.clone())
            .supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, bad_suite]),
        ) {
            Ok(_) => panic!("unsupported ciphersuite {bad_suite:#06x} must fail closed"),
            Err(err) => err,
        };
        assert!(matches!(
            err.as_engine_error(),
            EngineError::UnsupportedCiphersuite { got, .. } if *got == bad_suite
        ));
        assert!(
            !unopened_path.exists(),
            "failed ciphersuite validation must not touch or create SQLite storage at {unopened_path:?}"
        );
    }

    // Default SessionConfig stays strictly pinned to [0x0001] (#3973) and rejects 0x0020.
    let default_path = dir.path().join("default.sqlite");
    let mut default_session = AccountDeviceSession::open(
        SessionConfig::new(
            &default_path,
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            identity.clone(),
            Box::new(MockPeeler),
            Arc::new(MockSealer),
        )
        .account_identity_proof_signer(proof_signer.clone()),
    )
    .unwrap();
    assert_eq!(
        default_session.supported_ciphersuite_ids(),
        vec![DEFAULT_CIPHERSUITE_ID]
    );
    assert_eq!(
        default_session
            .own_signature_key_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
            .unwrap(),
        default_session.own_signature_key()
    );
    for rejected in [0x0002_u16, 0x0020_u16, 0xffff_u16] {
        assert!(matches!(
            default_session
                .own_signature_key_for_ciphersuite(rejected)
                .unwrap_err()
                .as_engine_error(),
            EngineError::UnsupportedCiphersuite { got, .. } if *got == rejected
        ));
        let rejected_gid = GroupId::new(vec![0xaa; 16]);
        let err = default_session
            .create_group_with_chosen_id_and_ciphersuite_and_audit_context(
                CreateGroupRequest {
                    name: String::new(),
                    description: String::new(),
                    members: Vec::new(),
                    required_features: Vec::new(),
                    app_components: Vec::new(),
                    initial_admins: Vec::new(),
                },
                rejected_gid.clone(),
                rejected,
                None,
                Timestamp(u64::MAX),
                Default::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err.as_engine_error(),
            EngineError::UnsupportedCiphersuite { got, .. } if *got == rejected
        ));
        assert!(default_session.group_ciphersuite_id(&rejected_gid).is_err());
    }

    let ok_gid = GroupId::new(vec![0xb1; 16]);
    default_session
        .create_group_with_chosen_id_and_ciphersuite_and_audit_context(
            CreateGroupRequest {
                name: String::new(),
                description: String::new(),
                members: Vec::new(),
                required_features: Vec::new(),
                app_components: Vec::new(),
                initial_admins: Vec::new(),
            },
            ok_gid.clone(),
            DEFAULT_CIPHERSUITE_ID,
            None,
            Timestamp(u64::MAX),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        default_session.group_ciphersuite_id(&ok_gid).unwrap(),
        DEFAULT_CIPHERSUITE_ID
    );

    // Opening with [0x0001, 0x0020] supports 0x0020 chosen-id creation,
    // signature keys, and PQ history sealing (#3973).
    let pq_path = dir.path().join("pq.sqlite");
    let mut pq_session = AccountDeviceSession::open(
        SessionConfig::new(
            &pq_path,
            SqlCipherKey::new(key.as_secret_str()).unwrap(),
            identity,
            Box::new(MockPeeler),
            Arc::new(MockSealer),
        )
        .account_identity_proof_signer(proof_signer)
        .supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, 0x0020]),
    )
    .unwrap();
    assert_eq!(
        pq_session.supported_ciphersuite_ids(),
        vec![DEFAULT_CIPHERSUITE_ID, 0x0020]
    );
    let pq_key = pq_session
        .own_signature_key_for_ciphersuite(0x0020)
        .unwrap();
    assert!(pq_key.len() > 255);
    let pq_gid = GroupId::new(vec![0xc2; 16]);
    pq_session
        .create_group_with_chosen_id_and_ciphersuite_and_audit_context(
            CreateGroupRequest {
                name: String::new(),
                description: String::new(),
                members: Vec::new(),
                required_features: Vec::new(),
                app_components: Vec::new(),
                initial_admins: Vec::new(),
            },
            pq_gid.clone(),
            0x0020,
            None,
            Timestamp(u64::MAX),
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(pq_session.group_ciphersuite_id(&pq_gid).unwrap(), 0x0020);

    let classical_hk = pq_session
        .history_public_key_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
        .unwrap();
    assert_eq!(classical_hk.len(), 32);
    let pq_hk = pq_session
        .history_public_key_for_ciphersuite(0x0020)
        .unwrap();
    assert_eq!(pq_hk.len(), 1_216);
    assert_eq!(
        pq_session
            .history_public_key_for_ciphersuite(0x0020)
            .unwrap(),
        pq_hk
    );

    let context = b"session history test context";
    let plaintext = [0x5a; 64];
    let pq_sealed = pq_session
        .seal_history_for_ciphersuite(&pq_hk, context, &plaintext, 0x0020)
        .unwrap()
        .unwrap();
    assert_eq!(pq_sealed.len(), 1_204);
    assert_eq!(
        pq_session
            .open_history_for_ciphersuite(context, &pq_sealed, 0x0020)
            .unwrap()
            .as_deref(),
        Some(plaintext.as_slice())
    );
    assert_eq!(
        pq_session
            .open_history_for_ciphersuite(b"wrong context", &pq_sealed, 0x0020)
            .unwrap(),
        None
    );
    assert_eq!(
        pq_session
            .open_history_for_ciphersuite(context, &pq_sealed, DEFAULT_CIPHERSUITE_ID)
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn deferred_hydration_background_drain_recovers_deferred_reinit_welcome_after_predecessor_settlement()
 {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("deferred-reinit-session-key").unwrap();
    let alice_db = dir.path().join("alice.sqlite");
    let bob_db = dir.path().join("bob.sqlite");

    let mut alice = AccountDeviceSession::open(config(&alice_db, &key, b"alice")).unwrap();
    let mut bob = AccountDeviceSession::open(config(&bob_db, &key, b"bob")).unwrap();

    // Seed Bob with one confirmed predecessor group we mark settled `Reinitialized`, and
    // prepare two real Welcomes from Alice (`new_gid` and `new_gid_2`) stored as deferred
    // ReInit-waiting Welcomes while Bob's predecessor already settled.
    let old_gid = create_confirmed_group(&mut bob, "settled-predecessor").await;
    let bob_kp_1 = bob.fresh_key_package().await.unwrap();
    let bob_kp_2 = bob.fresh_key_package().await.unwrap();
    drop(bob);

    let created1 = alice
        .create_group(CreateGroupRequest {
            name: "successor-1".into(),
            description: String::new(),
            members: vec![bob_kp_1],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let new_gid = created1.group_id.clone();
    let (p1, w1) = match &created1.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(p1).await.unwrap();

    {
        let bob_storage = SqliteAccountStorage::open_encrypted(&bob_db, &key).unwrap();
        let mut old_group = bob_storage.get_group(&old_gid).unwrap();
        old_group.reinitialized = Some(ReInitTombstone {
            old_group_epoch: EpochId(1),
            old_ciphersuite: 0x0001,
            new_group_id: new_gid.clone(),
            new_version: 1,
            new_ciphersuite: 0x0001,
            new_extensions_tls: Vec::new(),
            primary_creator: alice.self_id(),
            old_creator_leaf_index: 0,
            primary_creator_signature_key: Vec::new(),
            local_was_committer_leaf: false,
            old_leaf_keys: Vec::new(),
            former_members: Vec::new(),
            origin_commit_id: None,
            commit_digest: [0x11; 32],
            openmls_reinit_info: None,
            resumption_psk_erased: true,
            staged_creator_offers: None,
            settled_at: 1_700_000_000,
            abandonment_deadline: u64::MAX,
            dismissed: false,
            announced: true,
            accepted_reinit_welcomes: Vec::new(),
        });
        bob_storage.put_group(&old_group).unwrap();
        bob_storage
            .put_welcome(&PendingWelcome {
                message_id: w1.id.clone(),
                group_id: new_gid.clone(),
                welcome_bytes: serde_json::to_vec(&w1).unwrap(),
                rejoin: None,
                reinit_deferred: Some(DeferredReInitWelcome {
                    old_group_id: old_gid.clone(),
                    is_reinit_welcome: false,
                    psk_epoch: None,
                    key_package_not_after: u64::MAX,
                    unsealed_welcome_bytes: w1.payload.clone(),
                    created_at: None,
                    sender: Some(alice.self_id()),
                    key_package_event_id: None,
                    key_package_ref: None,
                    ratchet_tree: None,
                    pq_welcome: None,
                }),
            })
            .unwrap();
    }

    // Subcase A: deferred open sees settled `old_gid`, skips `unhydrated_groups`, stays cheap,
    // ignores budget-0 probes, and recovers `new_gid` on normal background drain.
    let mut reopened =
        AccountDeviceSession::open(config(&bob_db, &key, b"bob").defer_group_hydration()).unwrap();
    assert!(reopened.unhydrated_group_ids().is_empty());
    assert!(reopened.has_pending_deferred_reinit_welcomes());
    assert!(!reopened.live_group_ids().unwrap().contains(&new_gid));

    assert_eq!(
        reopened.hydrate_next_groups(&[], 0).unwrap(),
        HydrationProgress {
            hydrated: 0,
            quarantined: 0,
            remaining: 0,
        }
    );
    assert!(reopened.has_pending_deferred_reinit_welcomes());
    assert!(!reopened.live_group_ids().unwrap().contains(&new_gid));

    assert_eq!(
        reopened.hydrate_next_groups(&[], 4).unwrap(),
        HydrationProgress {
            hydrated: 0,
            quarantined: 0,
            remaining: 0,
        }
    );
    assert!(!reopened.has_pending_deferred_reinit_welcomes());
    assert!(reopened.live_group_ids().unwrap().contains(&new_gid));
    let drained_events = reopened.drain().events;
    assert!(
        drained_events.iter().any(|ev| matches!(
            ev,
            GroupEvent::GroupJoined { group_id, .. } if group_id == &new_gid
        )),
        "expected GroupJoined for {new_gid:?}, got {drained_events:?}"
    );

    let sent = alice
        .send(SendIntent::AppMessage {
            group_id: new_gid.clone(),
            payload: app_payload_for(&alice, b"hello after deferred background drain"),
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let app_msg = match &sent.publish[0] {
        PublishWork::ApplicationMessage { msg, .. } => route(msg.clone(), &new_gid),
        other => panic!("expected ApplicationMessage publish work, got {other:?}"),
    };
    let received = reopened.ingest(app_msg).await.unwrap();
    let [GroupEvent::MessageReceived { payload, .. }] = received.effects.events.as_slice() else {
        panic!(
            "expected MessageReceived, got {:?}",
            received.effects.events
        );
    };
    assert_eq!(
        MarmotAppEvent::decode(payload).unwrap().content,
        "hello after deferred background drain"
    );

    // Subcase B: with an unrelated unhydrated group alongside settled `old_gid`, the final
    // `hydrate_next_groups` batch that clears `remaining == 0` also drains pending deferred Welcomes.
    let other_gid = create_confirmed_group(&mut reopened, "unrelated-live").await;
    drop(reopened);

    let created2 = alice
        .create_group(CreateGroupRequest {
            name: "successor-2".into(),
            description: String::new(),
            members: vec![bob_kp_2],
            required_features: vec![],
            app_components: vec![],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    let new_gid_2 = created2.group_id.clone();
    let (p2, w2) = match &created2.effects.publish[0] {
        PublishWork::GroupCreated { pending, welcomes } => (
            *pending,
            seal_and_bind(&mut alice, welcomes).await.remove(0),
        ),
        other => panic!("expected GroupCreated publish work, got {other:?}"),
    };
    alice.confirm_published(p2).await.unwrap();
    {
        let bob_storage = SqliteAccountStorage::open_encrypted(&bob_db, &key).unwrap();
        bob_storage
            .put_welcome(&PendingWelcome {
                message_id: w2.id.clone(),
                group_id: new_gid_2.clone(),
                welcome_bytes: serde_json::to_vec(&w2).unwrap(),
                rejoin: None,
                reinit_deferred: Some(DeferredReInitWelcome {
                    old_group_id: old_gid,
                    is_reinit_welcome: false,
                    psk_epoch: None,
                    key_package_not_after: u64::MAX,
                    unsealed_welcome_bytes: w2.payload,
                    created_at: None,
                    sender: Some(alice.self_id()),
                    key_package_event_id: None,
                    key_package_ref: None,
                    ratchet_tree: None,
                    pq_welcome: None,
                }),
            })
            .unwrap();
    }

    let mut reopened2 =
        AccountDeviceSession::open(config(&bob_db, &key, b"bob").defer_group_hydration()).unwrap();
    let unhydrated2 = reopened2.unhydrated_group_ids();
    assert_eq!(unhydrated2.len(), 2);
    assert!(unhydrated2.contains(&new_gid));
    assert!(unhydrated2.contains(&other_gid));
    assert!(reopened2.has_pending_deferred_reinit_welcomes());
    assert_eq!(
        reopened2.hydrate_next_groups(&[], 1).unwrap(),
        HydrationProgress {
            hydrated: 1,
            quarantined: 0,
            remaining: 1,
        }
    );
    assert!(reopened2.has_pending_deferred_reinit_welcomes());
    assert_eq!(
        reopened2.hydrate_next_groups(&[], 1).unwrap(),
        HydrationProgress {
            hydrated: 1,
            quarantined: 0,
            remaining: 0,
        }
    );
    assert!(!reopened2.has_pending_deferred_reinit_welcomes());
    let live = reopened2.live_group_ids().unwrap();
    assert!(live.contains(&new_gid));
    assert!(live.contains(&other_gid));
    assert!(live.contains(&new_gid_2));
}

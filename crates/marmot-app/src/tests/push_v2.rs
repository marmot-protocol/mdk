//! End-to-end `marmot-push-v2` runtime, storage, KEM auth, coexistence,
//! anti-downgrade, rollback-horizon, ReInit, and repair integration tests
//! (`Closes #4159`, `marmot-protocol/marmot#460`).

use super::*;
use crate::notifications::push_v2::{
    GroupPushTokenRecordV2, PUSH_V2_SERVER_KEM_PK_LEN, PUSH_VERSION_V2, PushTokenRemovalPayloadV2,
    PushTokenRemovalRecordV2, decrypt_notification_trigger_chunks_v2,
    parse_notification_trigger_rumor_v2,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_traits::agent_text_stream::AGENT_TEXT_STREAM_QUIC_RECEIVE_CAPABILITY;
use cgka_traits::app_components::{
    NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, encode_nostr_routing_v1,
};
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::{CreateGroupRequest, GroupEvent, GroupStateChange, SendIntent};
use cgka_traits::group::{GroupReInitLineage, GroupReInitLineageEdge, ReInitTombstone};
use cgka_traits::push_notifications::{PUSH_ENCRYPTED_TOKEN_V2_LEN, PushSignedRecordV2Payload};
use cgka_traits::storage::GroupStorage as _;
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use hpke_rs::{Hpke, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use marmot_session::{AccountDeviceEffects, FeatureRegistry, SessionConfig};
use nostr::prelude::{Keys, Kind};
use std::str::FromStr as _;
use storage_sqlite::AccountPushLeafBindingV2;
use transport_nostr_peeler::{KIND_MARMOT_GROUP_MESSAGE, KIND_NIP59_GIFT_WRAP};

const RELAY: &str = "wss://relay.example";

fn app_at_with_config(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    cfg: MarmotAppConfig,
) -> MarmotApp {
    MarmotApp::with_relay_and_config(dir.path(), RELAY, cfg).with_test_relay_client(relay)
}

fn default_cfg() -> MarmotAppConfig {
    MarmotAppConfig::white_noise()
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
}

pub(super) fn derive_test_xwing_keypair(seed_byte: u8) -> (Vec<u8>, Vec<u8>) {
    let hpke = Hpke::<HpkeRustCrypto>::try_new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha384,
        AeadAlgorithm::ChaCha20Poly1305,
    )
    .unwrap();
    let ikm = [seed_byte; 32];
    let (sk, pk) = hpke.derive_key_pair(&ikm).unwrap().into_keys();
    (sk.as_slice().to_vec(), pk.as_slice().to_vec())
}

struct PushV2Device {
    label: String,
    account_id_hex: String,
    client: AppClient,
    cursor: usize,
}

impl PushV2Device {
    async fn create(home: &AccountHome, app: &MarmotApp, label: &str) -> Self {
        let account = home.create_account(label).unwrap();
        remember_test_member_inbox(app, &account.account_id_hex, RELAY);
        Self::open_existing(app, label, &account.account_id_hex, 0).await
    }

    async fn open_existing(
        app: &MarmotApp,
        label: &str,
        account_id_hex: &str,
        cursor: usize,
    ) -> Self {
        let mut client = app.client(label).await.unwrap();
        client.publish_key_package().await.unwrap();
        client.sync().await.unwrap();
        Self {
            label: label.to_owned(),
            account_id_hex: account_id_hex.to_owned(),
            client,
            cursor,
        }
    }

    async fn deliver(&mut self, relay: &ScriptedPushRelayClient) -> SyncSummary {
        let events = relay.published_events.lock().unwrap().clone();
        let mut summary = SyncSummary::default();
        let member_id = MemberId::new(hex::decode(&self.account_id_hex).unwrap());
        for event in &events[self.cursor..] {
            let plane = match event.kind {
                KIND_NIP59_GIFT_WRAP
                    if event.tags.iter().any(|tag| {
                        tag.first().is_some_and(|v| v == "p")
                            && tag.get(1) == Some(&self.account_id_hex)
                    }) =>
                {
                    cgka_traits::TransportDeliveryPlane::AccountInbox
                }
                KIND_MARMOT_GROUP_MESSAGE => cgka_traits::TransportDeliveryPlane::Group,
                _ => continue,
            };
            let s = self
                .client
                .ingest_received_delivery(cgka_traits::TransportDelivery {
                    account_id: member_id.clone(),
                    group_id_hint: None,
                    message: event.to_transport_message().unwrap(),
                    received_at: cgka_traits::Timestamp(unix_now_seconds()),
                    source: cgka_traits::TransportDeliverySource {
                        transport: cgka_traits::transport::TransportSource("nostr".into()),
                        plane,
                        endpoint: None,
                        subscription_id: None,
                        wire: None,
                    },
                })
                .await
                .unwrap();
            summary.merge(s);
        }
        self.cursor = events.len();
        let s = self.client.sync().await.unwrap();
        summary.merge(s);
        let group_ids: Vec<GroupId> = self
            .client
            .state
            .groups
            .iter()
            .map(|g| GroupId::new(hex::decode(&g.group_id_hex).unwrap()))
            .collect();
        for gid in group_ids {
            for _ in 0..16 {
                if self
                    .client
                    .runtime
                    .group_record(&gid)
                    .map(|r| r.is_terminal())
                    .unwrap_or(true)
                {
                    break;
                }
                let conv_delay = self
                    .client
                    .runtime
                    .prepare_convergence_cutoff_delay_ms(&gid)
                    .unwrap();
                let peel_due = self
                    .client
                    .runtime
                    .deferred_peel_cutoff_delay_ms(&gid)
                    .unwrap()
                    == Some(0);
                match (conv_delay, peel_due) {
                    (Some(0), _) | (None, true) => {}
                    (Some(ms), _) => {
                        panic!(
                            "unexpected non-zero convergence delay ({ms}ms) under test-policy-overrides"
                        );
                    }
                    (None, false) => break,
                }
                let conv = self
                    .client
                    .advance_convergence_after_runtime_sync(&gid)
                    .await
                    .unwrap();
                summary.merge(conv);
            }
        }
        summary
    }

    async fn create_pair_group(&mut self, peer: &Self, name: &str) -> (GroupId, String) {
        let group = self
            .client
            .create_group(name, &[&peer.account_id_hex])
            .await
            .unwrap()
            .operation
            .expect("group created");
        let group_hex = hex::encode(group.as_slice());
        (group, group_hex)
    }

    async fn join_and_update(
        &mut self,
        relay: &ScriptedPushRelayClient,
        group: &GroupId,
        creator: &mut Self,
    ) {
        self.join(relay, group).await;
        self.self_update(group).await;
        creator.deliver(relay).await;
    }

    async fn invite(&mut self, group: &GroupId, kp: KeyPackage) {
        let invite_eff = self
            .client
            .runtime
            .send(SendIntent::Invite {
                group_id: group.clone(),
                key_packages: vec![kp],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        self.client
            .observe_drained_session_events(&invite_eff)
            .await
            .unwrap();
    }

    async fn share(
        &mut self,
        platform: PushPlatform,
        token: &str,
        server: &str,
        kem: Option<&[u8]>,
    ) -> notifications::PushRegistrationSyncResult {
        self.client
            .upsert_and_share_push_registration_v2(
                platform,
                token,
                server,
                kem,
                Some(RELAY.to_owned()),
            )
            .await
            .unwrap()
    }

    fn signed_removal(
        &self,
        group: &GroupId,
        token: &[u8],
    ) -> (PushTokenRemovalPayloadV2, u32, u64) {
        let other_server = Keys::generate().public_key().to_hex();
        let fp_str = notifications::push_token_fingerprint(
            group.as_slice(),
            &self.account_id_hex,
            PushPlatform::Fcm,
            token,
        )
        .unwrap();
        let rem_ts = notifications::unix_now_ms() as u64;
        let rem_signed = self
            .client
            .runtime
            .sign_push_record_v2(
                group,
                PushPlatform::Fcm.platform_byte(),
                hex::decode(&other_server).unwrap().try_into().unwrap(),
                notifications::fingerprint_bytes(&fp_str).unwrap(),
                rem_ts,
                PushSignedRecordV2Payload::Removal,
            )
            .unwrap();
        let rem_payload = PushTokenRemovalPayloadV2 {
            v: PUSH_VERSION_V2.to_owned(),
            removals: vec![
                PushTokenRemovalRecordV2 {
                    member_id_hex: self.account_id_hex.clone(),
                    leaf_index: rem_signed.leaf_index,
                    leaf_instance_id_hex: rem_signed.leaf_instance_id.to_hex(),
                    platform: PushPlatform::Fcm,
                    token_fingerprint: fp_str,
                    server_pubkey_hex: other_server,
                    owner_ts: rem_ts,
                    owner_sig: rem_signed.owner_sig,
                }
                .to_entry(),
            ],
        };

        (rem_payload, rem_signed.leaf_index, rem_ts)
    }

    fn v1_gossip(
        &self,
        group: &GroupId,
        group_hex: &str,
        platform: PushPlatform,
        token: &[u8],
        server: &str,
        keys: &Keys,
    ) -> String {
        let mut record = GroupPushTokenRecord {
            group_id_hex: group_hex.to_owned(),
            member_id_hex: self.account_id_hex.clone(),
            leaf_index: self.client.runtime.own_leaf_index(group).unwrap(),
            platform,
            token_fingerprint: notifications::push_token_fingerprint(
                group.as_slice(),
                &self.account_id_hex,
                platform,
                token,
            )
            .unwrap(),
            server_pubkey_hex: server.to_owned(),
            relay_hint: Some(RELAY.to_owned()),
            encrypted_token: vec![0x5a; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
            owner_ts: notifications::unix_now_ms(),
            owner_sig: String::new(),
            updated_at_ms: 0,
        };
        record.sign_owner(keys).unwrap();

        v1_gossip_json(&record)
    }

    async fn join(&mut self, relay: &ScriptedPushRelayClient, group: &GroupId) {
        self.deliver(relay).await;
        self.client.accept_group_invite(group).unwrap();
    }

    async fn self_update(&mut self, group: &GroupId) {
        let effects = self
            .client
            .runtime
            .send(SendIntent::SelfUpdate {
                group_id: group.clone(),
            })
            .await
            .unwrap();
        self.client
            .observe_drained_session_events(&effects)
            .await
            .unwrap();
    }

    async fn can_fetch(&mut self) {
        self.client.test_push_device_can_fetch = Some(true);
        self.client.push_announce_timing.catch_up_settle = std::time::Duration::ZERO;
        self.client.advance_push_join_windows().await;
    }

    fn raw_connection(&self) -> rusqlite::Connection {
        account_connection(&self.client.app, &self.label)
    }
}

fn trigger_rumors_for_server(
    relay: &ScriptedPushRelayClient,
    from: usize,
    server: &Keys,
) -> Vec<(String, nostr::prelude::UnsignedEvent)> {
    let server_hex = server.public_key().to_hex();
    relay.published_events.lock().unwrap()[from..]
        .iter()
        .filter(|event| {
            event.kind == KIND_NIP59_GIFT_WRAP
                && event.tags.iter().any(|tag| {
                    tag.first().is_some_and(|v| v == "p") && tag.get(1) == Some(&server_hex)
                })
        })
        .filter_map(|event| {
            let nostr_ev = event.to_verified_nostr_event().ok()?;
            let gift = nostr::nips::nip59::extract_rumor(server, &nostr_ev).ok()?;
            if gift.rumor.kind != Kind::Custom(446) {
                return None;
            }
            let version = gift
                .rumor
                .tags
                .iter()
                .find_map(|tag| {
                    let s = tag.as_slice();
                    (s.first().map(String::as_str) == Some("v"))
                        .then(|| s.get(1).cloned())
                        .flatten()
                })
                .unwrap_or_default();
            Some((version, gift.rumor))
        })
        .collect()
}

pub(super) fn decrypt_v2_trigger_tokens(
    relay: &ScriptedPushRelayClient,
    from: usize,
    server: &Keys,
    keypairs: &[(&[u8], &[u8])],
) -> Vec<(PushPlatform, Vec<u8>)> {
    let server_hex = server.public_key().to_hex();
    let mut tokens = Vec::new();
    for (version, rumor) in trigger_rumors_for_server(relay, from, server) {
        if version != PUSH_VERSION_V2 {
            continue;
        }
        let chunks = parse_notification_trigger_rumor_v2(&rumor).unwrap();
        assert!(
            chunks.len() >= 2,
            "every v2 trigger carries >=1 token chunk plus >=1 padding chunk"
        );
        tokens.extend(decrypt_notification_trigger_chunks_v2(
            &chunks,
            &server_hex,
            keypairs,
        ));
    }
    tokens
}

fn decrypt_v1_trigger_tokens(
    relay: &ScriptedPushRelayClient,
    from: usize,
    server: &Keys,
) -> Vec<(PushPlatform, Vec<u8>)> {
    let server_secret =
        secp256k1::SecretKey::from_str(&server.secret_key().to_secret_hex()).unwrap();
    let mut tokens = Vec::new();
    for (version, rumor) in trigger_rumors_for_server(relay, from, server) {
        if version != notifications::PUSH_VERSION {
            continue;
        }
        let raw = BASE64_STANDARD.decode(&rumor.content).unwrap();
        assert_eq!(raw.len() % notifications::PUSH_ENCRYPTED_TOKEN_LEN, 0);
        for chunk in raw
            .as_chunks::<{ notifications::PUSH_ENCRYPTED_TOKEN_LEN }>()
            .0
        {
            if let Ok(decrypted) = notifications::decrypt_push_token_for_test(chunk, &server_secret)
            {
                tokens.push(decrypted);
            }
        }
    }
    tokens
}

fn v2_update(client: &AppClient, from: usize) -> Option<String> {
    client.test_sent_push_gossip[from..]
        .iter()
        .find_map(|(_, ev)| {
            let v: serde_json::Value = serde_json::from_str(&ev.content).ok()?;
            (v["v"] == PUSH_VERSION_V2 && v["tokens"].as_array().is_some_and(|a| !a.is_empty()))
                .then(|| ev.content.clone())
        })
}

fn alice_tokens(app: &MarmotApp, group_hex: &str) -> Vec<notifications::StoredGroupPushTokenV2> {
    app.active_group_push_tokens_v2("alice", group_hex).unwrap()
}

fn ingest_update(
    client: &mut AppClient,
    group: &GroupId,
    sender: &str,
    epoch: u64,
    version: &str,
    content: String,
    leaf: u32,
) {
    client.ingest_push_gossip_for_group(
        &synthetic_received_gossip(
            group,
            sender,
            epoch,
            notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE,
            version,
            content,
        ),
        Some(leaf),
        None,
    );
}

fn synthetic_received_gossip(
    group_id: &GroupId,
    sender_hex: &str,
    source_epoch: u64,
    kind: u64,
    version: &str,
    plaintext: String,
) -> ReceivedMessage {
    ReceivedMessage {
        authority: None,
        message_id_hex: "11".repeat(32),
        source_message_id_hex: "22".repeat(32),
        sender: sender_hex.to_owned(),
        sender_display_name: None,
        group_id: group_id.clone(),
        source_epoch,
        retention: None,
        plaintext,
        kind,
        tags: vec![vec!["v".to_owned(), version.to_owned()]],
        recorded_at: 1,
        received_at: 1,
    }
}

fn feature_registry_without_push_v2() -> FeatureRegistry {
    let mut registry = FeatureRegistry::new();
    registry.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03 SelfRemove group departure",
        },
    );
    registry.register(
        cgka_traits::AGENT_TEXT_STREAM_QUIC_RECEIVE_FEATURE,
        CapabilityRequirement {
            requires: AGENT_TEXT_STREAM_QUIC_RECEIVE_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "retired agent text stream receive role",
        },
    );
    registry.register(
        cgka_traits::RATCHET_TREE_REFERENCE_FEATURE,
        CapabilityRequirement {
            requires: cgka_traits::RATCHET_TREE_REFERENCE_CAPABILITY,
            level: RequirementLevel::Optional,
            description: "external ratchet-tree reference receive support",
        },
    );
    registry
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_authenticated_server_kem_fail_closed_rotation_and_trigger_decrypt() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at_with_config(&dir, relay.clone(), default_cfg());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk1, pk1) = derive_test_xwing_keypair(0x11);
    let (sk2, pk2) = derive_test_xwing_keypair(0x22);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    // Fail closed on malformed server pubkeys and wrong KEM lengths.
    for bad_len in [
        0_usize,
        32,
        PUSH_V2_SERVER_KEM_PK_LEN - 1,
        PUSH_V2_SERVER_KEM_PK_LEN + 1,
    ] {
        assert!(
            bob.client
                .set_push_server_kem_public_key(&server_hex, &vec![0x5a_u8; bad_len])
                .await
                .is_err(),
            "KEM length {bad_len} must fail closed"
        );
        assert!(
            bob.client
                .upsert_and_share_push_registration_v2(
                    PushPlatform::Apns,
                    &"11".repeat(32),
                    &server_hex,
                    Some(&vec![0x5a_u8; bad_len]),
                    Some(RELAY.to_owned()),
                )
                .await
                .is_err()
        );
    }
    assert!(
        bob.client
            .set_push_server_kem_public_key("not-a-hex-pubkey", &pk1)
            .await
            .is_err()
    );
    assert!(
        app.push_server_kem_config("bob", &server_hex)
            .unwrap()
            .is_none()
    );

    let (group, group_hex) = alice.create_pair_group(&bob, "v2 server kem").await;
    alice.can_fetch().await;
    bob.join_and_update(&relay, &group, &mut alice).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let sync_res = bob
        .share(
            PushPlatform::Apns,
            &"11".repeat(32),
            &server_hex,
            Some(&pk1),
        )
        .await;
    assert_eq!(sync_res.share.succeeded_groups, 1);
    let stored_kem = app
        .push_server_kem_config("bob", &server_hex)
        .unwrap()
        .expect("authenticated server KEM stored");
    assert_eq!(stored_kem.server_kem_pk, pk1);
    let key_id1 = stored_kem.server_key_id_hex.clone();

    alice.deliver(&relay).await;
    let active_v2 = alice_tokens(&app, &group_hex);
    assert_eq!(active_v2.len(), 1);
    assert_eq!(active_v2[0].record.member_id_hex, bob.account_id_hex);
    assert_eq!(
        notifications::push_v2::parse_encrypted_token_v2_header(
            &active_v2[0].record.encrypted_token
        )
        .unwrap()
        .1
        .to_vec(),
        hex::decode(&key_id1).unwrap()
    );

    let debug_info = alice.client.group_push_debug_info(&group).unwrap();
    assert_eq!(debug_info.active_token_count, 1);

    // Triggering a message wakes Bob via kind 446 marmot-push-v2 encrypted to pk1.
    let from = relay.published_events.lock().unwrap().len();
    alice.client.send(&group, b"hello v2").await.unwrap();
    let decrypted = decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk1, &pk1)]);
    assert_eq!(decrypted, vec![(PushPlatform::Apns, vec![0x11_u8; 32])]);
    assert!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk2, &pk2)]).is_empty(),
        "wrong KEM key must not decrypt pk1 trigger"
    );

    // Rotate server KEM to pk2: re-queues share automatically and shifts encrypted tokens.
    let rotated = bob
        .client
        .set_push_server_kem_public_key(&server_hex, &pk2)
        .await
        .unwrap();
    assert_ne!(rotated.server_key_id_hex, key_id1);
    alice.deliver(&relay).await;
    let active_v2_after = alice_tokens(&app, &group_hex);
    assert_eq!(active_v2_after.len(), 1);
    assert_eq!(
        hex::encode(
            notifications::push_v2::parse_encrypted_token_v2_header(
                &active_v2_after[0].record.encrypted_token
            )
            .unwrap()
            .1
        ),
        rotated.server_key_id_hex
    );

    let from2 = relay.published_events.lock().unwrap().len();
    alice
        .client
        .send(&group, b"after kem rotation")
        .await
        .unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from2, &server, &[(&sk2, &pk2)]),
        vec![(PushPlatform::Apns, vec![0x11_u8; 32])]
    );
    assert!(
        decrypt_v2_trigger_tokens(&relay, from2, &server, &[(&sk1, &pk1)]).is_empty(),
        "rotated token must no longer encrypt under retired server_key_id"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_multi_device_sibling_leaves_and_restart_persistence() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let home1 = AccountHome::open(dir1.path());
    let home2 = AccountHome::open(dir2.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk, pk) = derive_test_xwing_keypair(0x31);

    let alice_acc = home1.create_account("alice").unwrap();
    let bob_acc = home1.create_account("bob").unwrap();
    let bob_secret = home1
        .load_signing_keys("bob")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    home2.import_account("bob", &bob_secret).unwrap();

    let app1 = app_at_with_config(&dir1, relay.clone(), default_cfg());
    let app2 = app_at_with_config(&dir2, relay.clone(), default_cfg());
    remember_test_member_inbox(&app1, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app1, &bob_acc.account_id_hex, RELAY);

    let mut alice = PushV2Device::open_existing(&app1, "alice", &alice_acc.account_id_hex, 0).await;
    let mut bob1 = PushV2Device::open_existing(&app1, "bob", &bob_acc.account_id_hex, 0).await;

    let (group, group_hex) = alice.create_pair_group(&bob1, "multi-device v2").await;
    bob1.join_and_update(&relay, &group, &mut alice).await;

    // Second Bob sibling device publishes a fresh KeyPackage and joins the group.
    let sibling_cursor = relay.published_events.lock().unwrap().len();
    let mut bob2 =
        PushV2Device::open_existing(&app2, "bob", &bob_acc.account_id_hex, sibling_cursor).await;
    // The KeyPackage in the suite chats found at (`0x0020` on the shipped default).
    let bob2_kp =
        super::canonical_membership::published_key_package(&mut bob2.client, &relay).await;
    let invite_effects = alice
        .client
        .runtime
        .send(SendIntent::Invite {
            group_id: group.clone(),
            key_packages: vec![bob2_kp],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    alice
        .client
        .observe_drained_session_events(&invite_effects)
        .await
        .unwrap();
    bob2.join(&relay, &group).await;
    bob2.self_update(&group).await;
    bob1.deliver(&relay).await;
    alice.deliver(&relay).await;
    alice.can_fetch().await;

    // Register all three devices with distinct tokens under v2 KEM.
    app1.set_native_push_enabled("alice", true).unwrap();
    alice
        .share(PushPlatform::Apns, &"01".repeat(32), &server_hex, Some(&pk))
        .await;
    app1.set_native_push_enabled("bob", true).unwrap();
    bob1.share(PushPlatform::Apns, &"02".repeat(32), &server_hex, Some(&pk))
        .await;
    app2.set_native_push_enabled("bob", true).unwrap();
    bob2.share(PushPlatform::Fcm, "bob-tablet", &server_hex, Some(&pk))
        .await;

    alice.deliver(&relay).await;
    let stored = app1
        .active_group_push_tokens_v2("alice", &group_hex)
        .unwrap();
    assert_eq!(
        stored.len(),
        3,
        "Alice plus both Bob sibling leaves persisted"
    );
    assert_ne!(
        bob1.client.runtime.own_leaf_index(&group).unwrap(),
        bob2.client.runtime.own_leaf_index(&group).unwrap()
    );

    // Reopen Alice from disk and verify active v2 records persist cleanly and triggers wake both peers once.
    drop(alice);
    drop(app1);
    let reopened = app_at_with_config(&dir1, relay.clone(), default_cfg());
    let persisted = reopened
        .active_group_push_tokens_v2("alice", &group_hex)
        .unwrap();
    assert_eq!(persisted.len(), 3);
    let mut alice_reopened = reopened.client("alice").await.unwrap();
    let from = relay.published_events.lock().unwrap().len();
    alice_reopened.send(&group, b"wake siblings").await.unwrap();
    let mut woken = decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]);
    woken.sort_by_key(|(p, tok)| (p.platform_byte(), tok.clone()));
    assert_eq!(
        woken,
        vec![
            (PushPlatform::Apns, vec![0x02_u8; 32]),
            (PushPlatform::Fcm, b"bob-tablet".to_vec()),
        ],
        "both Bob sibling leaves woken once and sender's own leaf excluded"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_post_join_self_update_and_same_leaf_index_reuse_replay_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at_with_config(&dir, relay.clone(), default_cfg());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x41);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let (group, group_hex) = alice.create_pair_group(&bob, "leaf reuse v2").await;
    bob.join(&relay, &group).await;

    let context = bob.client.runtime.group_push_v2_context(&group).unwrap();
    assert!(context.is_pq_ciphersuite);
    assert!(context.own_leaf_instance_id.is_none());
    assert!(
        bob.client
            .runtime
            .sign_push_record_v2(
                &group,
                PushPlatform::Fcm.platform_byte(),
                hex::decode(&server_hex).unwrap().try_into().unwrap(),
                [1; 12],
                1_735_680_000_000,
                PushSignedRecordV2Payload::Removal,
            )
            .is_err()
    );
    app.set_native_push_enabled("bob", true).unwrap();
    let gossip_before = bob.client.test_sent_push_gossip.len();
    let result = bob
        .share(PushPlatform::Fcm, "bob-tok", &server_hex, Some(&pk))
        .await;
    assert_eq!(result.share.attempted_groups, 1);
    assert_eq!(result.share.succeeded_groups, 0);
    assert!(
        bob.client.test_sent_push_gossip[gossip_before..].is_empty(),
        "a post-quantum group must not fall back to v1 before SelfUpdate"
    );

    // Post-join SelfUpdate establishes instance_id #1 and shares v2 automatically.
    bob.self_update(&group).await;
    let inst1 = bob
        .client
        .runtime
        .group_push_v2_context(&group)
        .unwrap()
        .own_leaf_instance_id
        .expect("0x8013 set by SelfUpdate");
    let v2_gossip_idx = bob.client.test_sent_push_gossip.len();
    bob.client.share_push_registration().await.unwrap();
    let old_v2_content = v2_update(&bob.client, v2_gossip_idx).expect("v2 self-update emitted");

    alice.deliver(&relay).await;
    let bob_leaf = bob.client.runtime.own_leaf_index(&group).unwrap();
    assert_eq!(
        alice_tokens(&app, &group_hex)[0]
            .record
            .leaf_instance_id_hex,
        inst1.to_hex()
    );

    // Advance past rollback horizon, remove Bob, then re-invite Bob at the SAME leaf_index with a new KeyPackage & SelfUpdate -> inst2.
    for _ in 0..7 {
        alice.self_update(&group).await;
    }
    alice
        .client
        .remove_members(&group, &[&bob.account_id_hex])
        .await
        .unwrap();
    bob.deliver(&relay).await;
    // Publish fresh Bob KeyPackage and invite into the blank leaf slot (index 1).
    // The KeyPackage in the suite chats found at (`0x0020` on the shipped default).
    let fresh_kp =
        super::canonical_membership::published_key_package(&mut bob.client, &relay).await;
    alice.invite(&group, fresh_kp).await;
    bob.join_and_update(&relay, &group, &mut alice).await;

    let new_bob_leaf = bob.client.runtime.own_leaf_index(&group).unwrap();
    let inst2 = bob
        .client
        .runtime
        .group_push_v2_context(&group)
        .unwrap()
        .own_leaf_instance_id
        .unwrap();
    assert_eq!(new_bob_leaf, bob_leaf, "OpenMLS reuses the blank leaf slot");
    assert_ne!(inst2, inst1, "new membership generates fresh instance_id");

    // Replaying the old inst1 v2 kind-447 record must fail closed against inst2!
    let epoch_now = alice.client.runtime.epoch_state(&group).unwrap().epoch().0;
    ingest_update(
        &mut alice.client,
        &group,
        &bob.account_id_hex,
        epoch_now,
        PUSH_VERSION_V2,
        old_v2_content,
        bob_leaf,
    );
    assert!(
        alice_tokens(&app, &group_hex)
            .into_iter()
            .all(|s| s.record.leaf_instance_id_hex != inst1.to_hex()),
        "replayed inst1 record must not resurrect on reused leaf_index"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_rollback_horizon_inactive_tombstones_and_purge() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at_with_config(&dir, relay.clone(), default_cfg());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x51);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let (group, group_hex) = alice.create_pair_group(&bob, "rollback horizon v2").await;
    bob.join_and_update(&relay, &group, &mut alice).await;

    // Seed both an active v2 token and an active v2 tombstone for Bob's leaf.
    app.set_native_push_enabled("bob", true).unwrap();
    bob.share(PushPlatform::Apns, &"03".repeat(32), &server_hex, Some(&pk))
        .await;
    alice.deliver(&relay).await;

    let (rem_payload, leaf, _) = bob.signed_removal(&group, b"bob-retired-fcm");
    let rem_epoch = bob.client.runtime.epoch_state(&group).unwrap().epoch().0;
    alice.client.ingest_push_gossip_for_group(
        &synthetic_received_gossip(
            &group,
            &bob.account_id_hex,
            rem_epoch,
            notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            PUSH_VERSION_V2,
            serde_json::to_string(&rem_payload).unwrap(),
        ),
        Some(leaf),
        None,
    );
    assert_eq!(alice_tokens(&app, &group_hex).len(), 1);
    assert_eq!(
        app.active_group_push_token_tombstones_v2("alice", &group_hex)
            .unwrap()
            .len(),
        1
    );

    // Removing Bob inside horizon deactivates both token & tombstone WITHOUT hard-deleting yet.
    alice
        .client
        .remove_members(&group, &[&bob.account_id_hex])
        .await
        .unwrap();
    let removal_epoch = alice.client.runtime.epoch_state(&group).unwrap().epoch().0;
    assert!(alice_tokens(&app, &group_hex).is_empty());
    assert!(
        app.active_group_push_token_tombstones_v2("alice", &group_hex)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        alice
            .client
            .group_push_debug_info(&group)
            .unwrap()
            .active_token_count,
        0
    );

    let conn = alice.raw_connection();
    let raw_tok_inactive: Option<i64> = conn
        .query_row(
            "SELECT inactive_since_epoch FROM group_push_tokens_v2
             WHERE group_id_hex = ?1 AND member_id_hex = ?2",
            rusqlite::params![&group_hex, &bob.account_id_hex],
            |r| r.get(0),
        )
        .unwrap();
    let raw_tomb_inactive: Option<i64> = conn
        .query_row(
            "SELECT inactive_since_epoch FROM group_push_token_tombstones_v2
             WHERE group_id_hex = ?1 AND member_id_hex = ?2",
            rusqlite::params![&group_hex, &bob.account_id_hex],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(raw_tok_inactive, Some(removal_epoch as i64));
    assert_eq!(raw_tomb_inactive, Some(removal_epoch as i64));

    // Reactivation on a branch rewind is owned by the storage-layer
    // `push_v2_records_tombstones_and_rollback_horizon_reconcile_round_trip`.
    let horizon = alice
        .client
        .runtime
        .group_push_v2_context(&group)
        .unwrap()
        .max_rewind_commits;
    // Advancing epochs past max_rewind_commits hard-purges the retired rows.
    for _ in 0..=(horizon + 1) {
        alice.self_update(&group).await;
    }
    let rem_tokens: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM group_push_tokens_v2 WHERE group_id_hex = ?1 AND member_id_hex = ?2",
            rusqlite::params![&group_hex, &bob.account_id_hex],
            |r| r.get(0),
        )
        .unwrap();
    let rem_tombstones: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM group_push_token_tombstones_v2 WHERE group_id_hex = ?1 AND member_id_hex = ?2",
            rusqlite::params![&group_hex, &bob.account_id_hex],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        rem_tokens, 0,
        "retired v2 token purged past rollback horizon"
    );
    assert_eq!(
        rem_tombstones, 0,
        "retired v2 tombstone purged past rollback horizon"
    );
}

/// A same-height branch switch moves no epoch, so only the rolled-back commits
/// announce it. A removal withdrawn that way restores the departed leaf in the
/// canonical tree, and its deactivated v2 records come back with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_same_height_branch_switch_reactivates_withdrawn_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at_with_config(&dir, relay.clone(), default_cfg());
    let server_hex = Keys::generate().public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x52);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;
    let (group, group_hex) = alice.create_pair_group(&bob, "branch switch v2").await;
    bob.join_and_update(&relay, &group, &mut alice).await;
    app.set_native_push_enabled("bob", true).unwrap();
    bob.share(PushPlatform::Apns, &"04".repeat(32), &server_hex, Some(&pk))
        .await;
    alice.deliver(&relay).await;
    assert_eq!(alice_tokens(&app, &group_hex).len(), 1);

    // The losing branch removed Bob: his record went inactive.
    let ctx = alice.client.runtime.group_push_v2_context(&group).unwrap();
    let without_bob = ctx
        .leaves
        .iter()
        .filter(|leaf| hex::encode(leaf.member.as_slice()) != bob.account_id_hex)
        .filter_map(|leaf| {
            Some(AccountPushLeafBindingV2 {
                member_id_hex: hex::encode(leaf.member.as_slice()),
                leaf_index: leaf.leaf_index,
                leaf_instance_id_hex: leaf.leaf_instance_id.as_ref()?.to_hex(),
                leaf_sig_key_hash_hex: hex::encode(leaf.leaf_sig_key_hash),
            })
        })
        .collect::<Vec<_>>();
    app.reconcile_group_push_v2_leaves(
        "alice",
        &group_hex,
        &without_bob,
        ctx.epoch,
        ctx.max_rewind_commits,
    )
    .unwrap();
    assert!(alice_tokens(&app, &group_hex).is_empty());

    // Branch selection rolls that removal back at the same height.
    alice
        .client
        .observe_drained_session_events(&marmot_session::AccountDeviceEffects {
            events: vec![GroupEvent::CommitRolledBack {
                group_id: group.clone(),
                invalidated_commit_id: MessageId::new(vec![0x42; 32]),
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        alice_tokens(&app, &group_hex).len(),
        1,
        "the canonical tree holds Bob again, so his record is live"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_signature_key_rotation_reconciles_and_rejects_old_key_replay() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at_with_config(&dir, relay.clone(), default_cfg());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x61);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let (group, group_hex) = alice.create_pair_group(&bob, "sig rotation v2").await;
    bob.join_and_update(&relay, &group, &mut alice).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let gossip_idx = bob.client.test_sent_push_gossip.len();
    bob.share(PushPlatform::Apns, &"04".repeat(32), &server_hex, Some(&pk))
        .await;
    let sig1_v2_content = v2_update(&bob.client, gossip_idx).unwrap();

    alice.deliver(&relay).await;
    let active_sig1 = alice_tokens(&app, &group_hex);
    assert_eq!(active_sig1.len(), 1);
    let sig1_hash = active_sig1[0].leaf_sig_key_hash_hex.clone();
    let inst1 = bob
        .client
        .runtime
        .group_push_v2_context(&group)
        .unwrap()
        .own_leaf_instance_id
        .unwrap();
    let bob_leaf = bob.client.runtime.own_leaf_index(&group).unwrap();

    // Ordinary HPKE-only SelfUpdate leaves LeafNode.signature_key and v2 tokens valid.
    bob.self_update(&group).await;
    alice.deliver(&relay).await;
    let still_valid = alice_tokens(&app, &group_hex);
    assert_eq!(still_valid.len(), 1);
    assert_eq!(still_valid[0].leaf_sig_key_hash_hex, sig1_hash);

    // Bob performs a real OpenMLS SelfUpdate rotating LeafNode.signature_key while preserving
    // (member_id, leaf_index, leaf_instance_id 0x8013).
    let nostr_group_id = hex::decode(
        &alice
            .client
            .nostr_routing_for_group(&group)
            .unwrap()
            .nostr_group_id_hex,
    )
    .unwrap();
    let bob_member_id_hex = bob.account_id_hex.clone();
    let bob_member_id: [u8; 32] = hex::decode(&bob_member_id_hex).unwrap().try_into().unwrap();
    let bob_keys = app.account_home().load_signing_keys("bob").unwrap();
    drop(bob);

    use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
    use cgka_traits::StorageProvider as _;
    use cgka_traits::TransportPeeler as _;
    use cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_COMPONENT_ID;
    use cgka_traits::push_notifications::PushSignedRecordV2;
    use openmls::extensions::{AppDataDictionaryExtension, Extension, Extensions};
    use openmls::group::MlsGroup;
    use openmls::prelude::tls_codec::Serialize as _;
    use openmls::prelude::{
        CredentialWithKey, LeafNodeParameters, NewSignerBundle, OpenMlsProvider as _,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use sha2::{Digest as _, Sha256};
    use storage_sqlite::SqliteAccountStorage;
    use transport_nostr_peeler::{DEFAULT_EXPORTER_LABEL, NostrMlsPeeler, NostrTransportEvent};

    let bob_storage = app.account_storage("bob").unwrap();
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, bob_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group.as_slice());
    let mut bob_mls = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .expect("bob OpenMLS group exists");
    let pre_epoch = EpochId(bob_mls.epoch().as_u64());
    let pre_secret = bob_mls
        .export_secret(provider.crypto(), "marmot", b"group-event", 32)
        .unwrap();
    let suite = bob_mls.ciphersuite();
    let old_leaf = bob_mls.own_leaf_node().unwrap().clone();
    let old_signer_kp = SignatureKeyPair::read(
        bob_storage.mls_storage(),
        old_leaf.signature_key().as_slice(),
        suite.signature_algorithm(),
    )
    .unwrap();
    // Generated by the provider, which has every suite's scheme, ML-DSA-44
    // included.
    let new_signer_kp = {
        use openmls::prelude::OpenMlsCrypto as _;
        let (private, public) = crypto
            .signature_key_gen(suite.signature_algorithm())
            .unwrap();
        SignatureKeyPair::from_raw(suite.signature_algorithm(), private, public)
    };
    let proof_signer =
        crate::external_signer::AccountSigner::Local(bob_keys.clone()).as_proof_signer();
    let new_proof = cgka_engine::account_identity_proof::account_identity_proof_component(
        &bob_member_id,
        new_signer_kp.public(),
        suite,
        suite.signature_algorithm(),
        unix_now_seconds(),
        proof_signer.as_ref(),
    )
    .unwrap();
    // The leaf also carries `0x8011`, bound to the signature key as well.
    let v3_proof_signer = crate::external_signer::AccountSigner::Local(bob_keys.clone())
        .as_v3_proof_signer(
            *app.account_home().ensure_pq_identity_seed("bob").unwrap(),
            Arc::new(cgka_traits::OsEntropy),
        );
    let new_v3_proof = cgka_engine::account_identity_proof::account_identity_proof_v3_component(
        &bob_member_id,
        new_signer_kp.public(),
        suite,
        suite.signature_algorithm(),
        unix_now_seconds(),
        v3_proof_signer.as_ref(),
    )
    .unwrap();
    let updated_extensions = Extensions::from_vec(
        old_leaf
            .extensions()
            .iter()
            .map(|ext| match ext {
                Extension::AppDataDictionary(existing) => {
                    let mut dict = existing.dictionary().clone();
                    dict.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, new_proof.clone());
                    dict.insert(
                        cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
                        new_v3_proof.clone(),
                    );
                    Extension::AppDataDictionary(AppDataDictionaryExtension::new(dict))
                }
                other => other.clone(),
            })
            .collect(),
    )
    .unwrap();
    let new_cred_with_key = CredentialWithKey {
        credential: old_leaf.credential().clone(),
        signature_key: new_signer_kp.public().into(),
    };
    let leaf_params = LeafNodeParameters::builder()
        .with_extensions(updated_extensions)
        .with_credential_with_key(new_cred_with_key.clone())
        .build();
    let old_signer_ref = old_signer_kp.signer(provider.crypto());
    let new_signer_ref = new_signer_kp.signer(provider.crypto());
    let commit_bundle = bob_mls
        .self_update_with_new_signer(
            &provider,
            &old_signer_ref,
            NewSignerBundle {
                signer: &new_signer_ref,
                credential_with_key: new_cred_with_key,
            },
            leaf_params,
        )
        .unwrap();
    let commit_bytes = commit_bundle
        .into_commit()
        .tls_serialize_detached()
        .unwrap();
    let peeler = NostrMlsPeeler::new(
        Arc::new(cgka_traits::OsEntropy),
        Arc::new(cgka_traits::SystemWallClock),
    );
    let pre_ctx = cgka_traits::group_context::GroupContextSnapshot::new(
        pre_epoch,
        std::collections::HashMap::from([(
            DEFAULT_EXPORTER_LABEL.to_owned(),
            pre_secret.as_slice().to_vec(),
        )]),
        Some(nostr_group_id.clone()),
    );
    let wrapped_commit = peeler
        .wrap_group_message(
            &cgka_traits::transport::EncryptedPayload {
                ciphertext: commit_bytes,
                aad: Vec::new(),
            },
            &pre_ctx,
        )
        .unwrap();
    relay
        .published_events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::from_transport_message(&wrapped_commit).unwrap());

    bob_mls.merge_pending_commit(&provider).unwrap();
    assert_eq!(
        bob_mls.own_leaf_node().unwrap().signature_key().as_slice(),
        new_signer_kp.public()
    );
    assert_eq!(
        cgka_engine::push_v2::leaf_instance_id_of_leaf(bob_mls.own_leaf_node().unwrap()),
        Some(inst1)
    );

    alice.deliver(&relay).await;
    let ctx_after_rot = alice.client.runtime.group_push_v2_context(&group).unwrap();
    let sig2_hash = hex::encode(Sha256::digest(new_signer_kp.public()));
    assert_ne!(sig2_hash, sig1_hash);
    assert!(
        ctx_after_rot.leaves.iter().any(|l| {
            l.member.as_slice() == bob_member_id.as_slice()
                && l.leaf_index == bob_leaf
                && l.leaf_instance_id == Some(inst1)
                && hex::encode(l.leaf_sig_key_hash) == sig2_hash
        }),
        "Alice must see same (member, leaf_index, instance_id) with rotated signature_key"
    );
    assert!(
        alice_tokens(&app, &group_hex).is_empty(),
        "old sig_key record deactivates on signature_key rotation"
    );

    // Replaying old sig1 signed record is rejected fail-closed.
    let epoch_now = alice.client.runtime.epoch_state(&group).unwrap().epoch().0;
    ingest_update(
        &mut alice.client,
        &group,
        &bob_member_id_hex,
        epoch_now,
        PUSH_VERSION_V2,
        sig1_v2_content,
        bob_leaf,
    );
    assert!(
        alice_tokens(&app, &group_hex).is_empty(),
        "replayed old signature_key record rejected fail-closed"
    );

    // Bob shares under new signature_key -> Alice stores ONLY new sig2 record.
    let encrypted = notifications::push_v2::encrypted_push_token_v2(
        PushPlatform::Apns,
        &[0x04_u8; 32],
        &server_hex,
        &pk,
    )
    .unwrap();
    let enc_arr: [u8; PUSH_ENCRYPTED_TOKEN_V2_LEN] = encrypted.clone().try_into().unwrap();
    let fp_str = notifications::push_token_fingerprint(
        group.as_slice(),
        &hex::encode(bob_member_id),
        PushPlatform::Apns,
        &[0x04_u8; 32],
    )
    .unwrap();
    let server_pubkey: [u8; 32] = hex::decode(&server_hex).unwrap().try_into().unwrap();
    let owner_ts = notifications::unix_now_ms() as u64 + 10;
    let signed_rec = PushSignedRecordV2 {
        group_id: group.as_slice(),
        member_id: bob_member_id,
        leaf_index: bob_leaf,
        leaf_instance_id: inst1,
        leaf_signature_key: new_signer_kp.public(),
        platform: PushPlatform::Apns.platform_byte(),
        server_pubkey,
        token_fingerprint: notifications::fingerprint_bytes(&fp_str).unwrap(),
        owner_ts,
        payload: PushSignedRecordV2Payload::Token {
            relay_hint: Some(RELAY),
            encrypted_token: &enc_arr,
        },
    };
    let owner_sig =
        cgka_engine::push_v2::sign_push_record_v2(&new_signer_ref, &signed_rec).unwrap();
    let payload_json = serde_json::to_string(&notifications::push_v2::PushTokenGossipPayloadV2 {
        v: PUSH_VERSION_V2.to_owned(),
        tokens: vec![
            GroupPushTokenRecordV2 {
                group_id_hex: group_hex.clone(),
                member_id_hex: bob_member_id_hex,
                leaf_index: bob_leaf,
                leaf_instance_id_hex: inst1.to_hex(),
                platform: PushPlatform::Apns,
                token_fingerprint: fp_str,
                server_pubkey_hex: server_hex.clone(),
                relay_hint: Some(RELAY.to_owned()),
                encrypted_token: encrypted,
                owner_ts,
                owner_sig,
            }
            .to_entry(),
        ],
    })
    .unwrap();
    let rumor = crate::messages::build_inner_event(
        &crate::messages::AppMessageIntent::PushTokenUpdate {
            version: crate::notifications::PushGossipVersion::V2,
            content: payload_json,
        },
        &hex::encode(bob_member_id),
        unix_now_seconds(),
    )
    .unwrap();
    let msg_out = bob_mls
        .create_message(
            &provider,
            &new_signer_ref,
            &crate::messages::encode_inner_event(&rumor).unwrap(),
        )
        .unwrap();
    let post_epoch = EpochId(bob_mls.epoch().as_u64());
    let post_secret = bob_mls
        .export_secret(provider.crypto(), "marmot", b"group-event", 32)
        .unwrap();
    let post_ctx = cgka_traits::group_context::GroupContextSnapshot::new(
        post_epoch,
        std::collections::HashMap::from([(
            DEFAULT_EXPORTER_LABEL.to_owned(),
            post_secret.as_slice().to_vec(),
        )]),
        Some(nostr_group_id),
    );
    let wrapped_msg = peeler
        .wrap_group_message(
            &cgka_traits::transport::EncryptedPayload {
                ciphertext: msg_out.tls_serialize_detached().unwrap(),
                aad: Vec::new(),
            },
            &post_ctx,
        )
        .unwrap();
    relay
        .published_events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::from_transport_message(&wrapped_msg).unwrap());

    alice.deliver(&relay).await;
    let after = alice_tokens(&app, &group_hex);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].record.leaf_instance_id_hex, inst1.to_hex());
    assert_eq!(after[0].leaf_sig_key_hash_hex, sig2_hash);

    // Also verify own-leaf signature_key rotation queues a fresh v2 share for the local leaf.
    app.set_native_push_enabled("alice", true).unwrap();
    alice
        .share(PushPlatform::Apns, &"05".repeat(32), &server_hex, Some(&pk))
        .await;
    let _ = alice.client.take_queued_push_registration_share();
    let mut rotated_own_ctx = alice.client.runtime.group_push_v2_context(&group).unwrap();
    let new_own_sig_hash = [0xee_u8; 32];
    rotated_own_ctx.own_leaf_sig_key_hash = new_own_sig_hash;
    for leaf in &mut rotated_own_ctx.leaves {
        if hex::encode(leaf.member.as_slice()) == alice.account_id_hex {
            leaf.leaf_sig_key_hash = new_own_sig_hash;
        }
    }
    alice
        .client
        .reconcile_push_v2_with_context(&group_hex, &rotated_own_ctx)
        .unwrap();
    assert!(
        alice.client.take_queued_push_registration_share(),
        "own signature_key rotation must queue a fresh v2 share"
    );
    assert!(
        alice_tokens(&app, &group_hex)
            .into_iter()
            .all(|s| s.record.member_id_hex != alice.account_id_hex),
        "own old sig_key v2 token deactivated on own signature_key rotation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_coexistence_trigger_preference_no_mixing_and_v1_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // Classical pin: push v1 and v2 coexist only in a classical group, the
    // only kind an old client without push v2 (Charlie) can be in; a
    // `0x0020` group is push-v2-only (#4236).
    let classical_cfg =
        || default_cfg().with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID]);
    let app = app_at_with_config(&dir, relay.clone(), classical_cfg());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk, pk) = derive_test_xwing_keypair(0x71);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;
    let charlie_dir = tempfile::tempdir().unwrap();
    let charlie_home = AccountHome::open(charlie_dir.path());
    let charlie_app = app_at_with_config(&charlie_dir, relay.clone(), classical_cfg());
    let charlie_acc = charlie_home.create_account("charlie").unwrap();
    remember_test_member_inbox(&app, &charlie_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&charlie_app, &charlie_acc.account_id_hex, RELAY);

    // Create Charlie's KeyPackage WITHOUT 0xf2e3 using a custom SessionConfig, using Charlie's real SQLite DB.
    let charlie_kp = {
        let storage_path = charlie_app.account_storage_path("charlie");
        let keys = charlie_app
            .account_home()
            .load_signing_keys("charlie")
            .unwrap();
        let sql_key = charlie_app
            .sqlcipher_key(
                "charlie",
                &keys,
                &storage_path,
                SqlcipherDatabaseKind::Session,
            )
            .unwrap();
        let signer = charlie_app
            .account_signer_for_summary(&charlie_acc)
            .unwrap();
        let cfg = SessionConfig::new(
            storage_path,
            sql_key,
            hex::decode(&charlie_acc.account_id_hex).unwrap(),
            Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
            Arc::new(transport_nostr_peeler::NostrInboxSealer::new(
                signer.as_nostr_signer(),
                Arc::new(cgka_traits::SystemWallClock),
            )),
        )
        .account_identity_proof_signer(signer.as_proof_signer())
        .feature_registry(feature_registry_without_push_v2())
        .supported_app_components(charlie_app.supported_app_component_ids());
        let mut session = marmot_session::AccountDeviceSession::open(cfg).unwrap();
        let mut kp = session.fresh_key_package().await.unwrap();
        kp.source = Some(cgka_traits::engine::KeyPackageSource {
            event_id: MessageId::new(vec![0x77; 32]),
        });
        kp
    };

    let (group, group_hex) = alice.create_pair_group(&bob, "coexistence chat").await;
    bob.join_and_update(&relay, &group, &mut alice).await;
    alice.client.refresh_routing().unwrap();

    // Invite Charlie (leaf without 0xf2e3).
    alice.invite(&group, charlie_kp).await;
    let charlie_client = charlie_app.client("charlie").await.unwrap();
    let mut charlie = PushV2Device {
        label: "charlie".to_owned(),
        account_id_hex: charlie_acc.account_id_hex.clone(),
        client: charlie_client,
        cursor: 0,
    };
    charlie.join(&relay, &group).await;
    bob.deliver(&relay).await;
    alice.deliver(&relay).await;

    let ctx = alice.client.runtime.group_push_v2_context(&group).unwrap();
    assert!(
        !ctx.all_leaves_advertise_push_v2,
        "Charlie's non-0xf2e3 leaf keeps group in coexistence mode"
    );

    // Charlie shares v1 (no server KEM). Bob shares BOTH v2 and v1 (because !all_leaves_advertise_push_v2).
    charlie_app
        .set_native_push_enabled("charlie", true)
        .unwrap();
    charlie
        .share(PushPlatform::Fcm, "charlie-v1-only", &server_hex, None)
        .await;
    app.set_native_push_enabled("bob", true).unwrap();
    bob.share(PushPlatform::Apns, &"05".repeat(32), &server_hex, Some(&pk))
        .await;

    alice.deliver(&relay).await;
    assert_eq!(alice_tokens(&app, &group_hex).len(), 1);
    assert_eq!(
        app.group_push_tokens("alice", &group_hex).unwrap().len(),
        2,
        "coexistence stores Charlie's v1 AND Bob's fallback v1"
    );

    // A v1 record for a leaf no longer in the group, as a failed best-effort
    // cleanup leaves behind, is never woken: pre-trigger validation checks
    // the live roster.
    let charlie_v1 = app
        .group_push_tokens("alice", &group_hex)
        .unwrap()
        .into_iter()
        .find(|token| token.member_id_hex == charlie_acc.account_id_hex)
        .unwrap();
    app.upsert_group_push_token(
        "alice",
        &GroupPushTokenRecord {
            member_id_hex: "dd".repeat(32),
            leaf_index: 99,
            ..charlie_v1
        },
    )
    .unwrap();

    // Outbound trigger prefers v2 strictly for Bob, falls back to v1 ONLY for Charlie, never mixes versions!
    let from = relay.published_events.lock().unwrap().len();
    alice.client.send(&group, b"mixed wake").await.unwrap();
    let v2_woken = decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]);
    let v1_woken = decrypt_v1_trigger_tokens(&relay, from, &server);
    assert_eq!(v2_woken, vec![(PushPlatform::Apns, vec![0x05_u8; 32])]);
    assert_eq!(
        v1_woken,
        vec![(PushPlatform::Fcm, b"charlie-v1-only".to_vec())]
    );

    // Remove Charlie so every remaining leaf advertises 0xf2e3 -> Bob retires his v1 record via kind 449.
    alice
        .client
        .remove_members(&group, &[&charlie.account_id_hex])
        .await
        .unwrap();
    bob.deliver(&relay).await;
    assert!(bob.client.take_queued_push_registration_share());
    bob.client.share_push_registration().await.unwrap();
    alice.deliver(&relay).await;
    assert_eq!(alice_tokens(&app, &group_hex).len(), 1);
    assert!(
        app.group_push_tokens("alice", &group_hex)
            .unwrap()
            .is_empty(),
        "Bob retired his own v1 record once all leaves advertised 0xf2e3"
    );
}

/// Regression (mdk#4667): in a coexistence group where every leaf previously
/// advertised `0xf2e3` so peers retired their v1 records, adding a pre-0.24
/// sibling leaf (without `0xf2e3`, and without firing `MemberAdded`) must make
/// peers re-queue and re-share a fresh v1 token (overcoming the prior v1
/// retirement tombstone and clearing their own local tombstone) without
/// looping on subsequent epochs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_coexistence_reshares_v1_when_non_v2_leaf_joins_after_v1_retirement_without_looping()
 {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let classical_cfg =
        || default_cfg().with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID]);
    let app = app_at_with_config(&dir, relay.clone(), classical_cfg());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x73);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let build_legacy_kp =
        |legacy_app: &MarmotApp, legacy_acc: &marmot_account::AccountSummary, event_byte: u8| {
            let storage_path = legacy_app.account_storage_path(&legacy_acc.label);
            let keys = legacy_app
                .account_home()
                .load_signing_keys(&legacy_acc.label)
                .unwrap();
            let sql_key = legacy_app
                .sqlcipher_key(
                    &legacy_acc.label,
                    &keys,
                    &storage_path,
                    SqlcipherDatabaseKind::Session,
                )
                .unwrap();
            let signer = legacy_app.account_signer_for_summary(legacy_acc).unwrap();
            let cfg = SessionConfig::new(
                storage_path,
                sql_key,
                hex::decode(&legacy_acc.account_id_hex).unwrap(),
                Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
                Arc::new(transport_nostr_peeler::NostrInboxSealer::new(
                    signer.as_nostr_signer(),
                    Arc::new(cgka_traits::SystemWallClock),
                )),
            )
            .account_identity_proof_signer(signer.as_proof_signer())
            .feature_registry(feature_registry_without_push_v2())
            .supported_app_components(legacy_app.supported_app_component_ids());
            async move {
                let mut session = marmot_session::AccountDeviceSession::open(cfg).unwrap();
                let mut kp = session.fresh_key_package().await.unwrap();
                kp.source = Some(cgka_traits::engine::KeyPackageSource {
                    event_id: MessageId::new(vec![event_byte; 32]),
                });
                kp
            }
        };

    // Start with a non-0xf2e3 peer (Charlie) so Bob shares BOTH v2 and v1, then
    // remove Charlie so Bob retires v1 (writing a v1 retirement tombstone).
    let charlie_dir = tempfile::tempdir().unwrap();
    let charlie_home = AccountHome::open(charlie_dir.path());
    let charlie_app = app_at_with_config(&charlie_dir, relay.clone(), classical_cfg());
    let charlie_acc = charlie_home.create_account("charlie").unwrap();
    remember_test_member_inbox(&app, &charlie_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&charlie_app, &charlie_acc.account_id_hex, RELAY);
    let charlie_kp = build_legacy_kp(&charlie_app, &charlie_acc, 0x78).await;

    let (group, group_hex) = alice
        .create_pair_group(&bob, "v1 reshare after retire")
        .await;
    bob.join_and_update(&relay, &group, &mut alice).await;
    alice.client.refresh_routing().unwrap();
    alice.invite(&group, charlie_kp).await;
    bob.deliver(&relay).await;
    alice.deliver(&relay).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let bob_reg = bob
        .share(PushPlatform::Fcm, "bob-mixed-token", &server_hex, Some(&pk))
        .await
        .registration;
    alice.deliver(&relay).await;
    assert_eq!(app.group_push_tokens("bob", &group_hex).unwrap().len(), 1);
    assert_eq!(app.group_push_tokens("alice", &group_hex).unwrap().len(), 1);

    // Removing Charlie makes all remaining leaves advertise 0xf2e3 -> Bob retires v1.
    alice
        .client
        .remove_members(&group, &[&charlie_acc.account_id_hex])
        .await
        .unwrap();
    bob.deliver(&relay).await;
    assert!(bob.client.take_queued_push_registration_share());
    bob.client.share_push_registration().await.unwrap();
    alice.deliver(&relay).await;
    assert!(app.group_push_tokens("bob", &group_hex).unwrap().is_empty());
    assert!(
        !app.group_push_token_tombstones("bob", &group_hex)
            .unwrap()
            .is_empty(),
        "retiring v1 writes Bob's local v1 tombstone"
    );
    assert!(
        app.group_push_tokens("alice", &group_hex)
            .unwrap()
            .is_empty()
    );
    assert_eq!(alice_tokens(&app, &group_hex).len(), 1);

    // Now Alice adds a pre-0.24 sibling leaf of Alice's own account (without
    // 0xf2e3). Because Alice is already a member, GroupStateChange::MemberAdded
    // does NOT fire — only EpochChanged fires on Bob.
    let alice2_dir = tempfile::tempdir().unwrap();
    let alice2_home = AccountHome::open(alice2_dir.path());
    let alice_secret = home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let alice2_acc = alice2_home.import_account("alice", &alice_secret).unwrap();
    let alice2_app = app_at_with_config(&alice2_dir, relay.clone(), classical_cfg());
    remember_test_member_inbox(&alice2_app, &alice2_acc.account_id_hex, RELAY);
    let alice2_cursor = relay.published_events.lock().unwrap().len();
    let alice2_kp = build_legacy_kp(&alice2_app, &alice2_acc, 0x79).await;

    let _ = bob.client.take_queued_push_registration_share();
    alice.invite(&group, alice2_kp).await;
    let bob_summary = bob.deliver(&relay).await;
    assert!(
        !bob_summary.messages.iter().any(|m| {
            m.kind == cgka_traits::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && m.plaintext.contains("added")
        }),
        "adding a sibling leaf of an existing account must not emit MemberAdded"
    );
    assert!(
        !bob.client
            .runtime
            .group_push_v2_context(&group)
            .unwrap()
            .all_leaves_advertise_push_v2,
        "pre-0.24 sibling leaf drops all_leaves_advertise_push_v2 back to false"
    );
    assert!(
        bob.client.take_queued_push_registration_share(),
        "Bob must re-queue push share when a non-0xf2e3 leaf joins a coexistence group"
    );
    assert_eq!(
        app.pending_push_registration_shares(
            "bob",
            &bob_reg.token_fingerprint,
            bob_reg.updated_at_ms
        )
        .unwrap(),
        vec![group_hex.clone()]
    );

    // Bob shares again -> publishes a fresh v1 token with owner_ts strictly
    // above his prior retirement tombstone and clears his local v1 tombstone.
    bob.client.share_push_registration().await.unwrap();
    assert_eq!(app.group_push_tokens("bob", &group_hex).unwrap().len(), 1);
    assert!(
        app.group_push_token_tombstones("bob", &group_hex)
            .unwrap()
            .is_empty(),
        "re-sharing v1 must clear Bob's stale local v1 retirement tombstone"
    );

    // Both Alice (who previously held Bob's v1 retirement tombstone) and the
    // pre-0.24 sibling Alice2 accept Bob's re-shared v1 token, and Alice2 wakes Bob.
    alice.deliver(&relay).await;
    assert_eq!(
        app.group_push_tokens("alice", &group_hex).unwrap().len(),
        1,
        "Alice must accept Bob's re-shared v1 token over his earlier retirement tombstone"
    );
    let mut alice2 = PushV2Device {
        label: "alice".to_owned(),
        account_id_hex: alice2_acc.account_id_hex.clone(),
        client: alice2_app.client("alice").await.unwrap(),
        cursor: alice2_cursor,
    };
    alice2.join(&relay, &group).await;
    let alice2_v1_tokens = alice2_app.group_push_tokens("alice", &group_hex).unwrap();
    assert_eq!(
        alice2_v1_tokens.len(),
        1,
        "pre-0.24 sibling leaf must receive Bob's re-shared v1 token"
    );
    assert_eq!(alice2_v1_tokens[0].member_id_hex, bob.account_id_hex);
    let server_secret =
        secp256k1::SecretKey::from_str(&server.secret_key().to_secret_hex()).unwrap();
    assert_eq!(
        notifications::decrypt_push_token_for_test(
            &alice2_v1_tokens[0].encrypted_token,
            &server_secret
        )
        .unwrap(),
        (PushPlatform::Fcm, b"bob-mixed-token".to_vec())
    );
    // Simulate a pre-0.24 client that ignores marmot-push-v2 gossip by clearing
    // v2 records on alice2 so its outbound trigger exercises Bob's re-shared v1 token.
    alice2
        .raw_connection()
        .execute("DELETE FROM group_push_tokens_v2", [])
        .unwrap();
    let from = relay.published_events.lock().unwrap().len();
    alice2
        .client
        .send(&group, b"hello from pre-0.24 sibling")
        .await
        .unwrap();
    assert_eq!(
        decrypt_v1_trigger_tokens(&relay, from, &server),
        vec![(PushPlatform::Fcm, b"bob-mixed-token".to_vec())]
    );

    // Subsequent epochs in the steady mixed coexistence group must NOT re-queue.
    let _ = bob.client.take_queued_push_registration_share();
    alice.self_update(&group).await;
    bob.deliver(&relay).await;
    assert!(
        !bob.client.take_queued_push_registration_share(),
        "steady coexistence group must not loop re-queuing v1 shares on subsequent epochs"
    );
    assert!(
        app.pending_push_registration_shares(
            "bob",
            &bob_reg.token_fingerprint,
            bob_reg.updated_at_ms
        )
        .unwrap()
        .is_empty()
    );

    // A strict V2Only policy must never re-queue v1 even if all_leaves_advertise_push_v2 is false.
    let mut strict_ctx = bob.client.runtime.group_push_v2_context(&group).unwrap();
    strict_ctx.requires_account_identity_proof_v3 = true;
    strict_ctx.all_leaves_advertise_push_v2 = false;
    bob.client
        .reconcile_push_v2_with_context(&group_hex, &strict_ctx)
        .unwrap();
    assert!(
        !bob.client.take_queued_push_registration_share(),
        "V2Only group must not re-queue a v1 share when has_current_v2 holds"
    );
}

fn v1_gossip_json(record: &GroupPushTokenRecord) -> String {
    serde_json::json!({
        "v": notifications::PUSH_VERSION,
        "tokens": [{
            "member_id_hex": record.member_id_hex,
            "leaf_index": record.leaf_index,
            "platform": record.platform.as_str(),
            "token_fingerprint": record.token_fingerprint,
            "server_pubkey_hex": record.server_pubkey_hex,
            "relay_hint": record.relay_hint,
            "encrypted_token": BASE64_STANDARD.encode(&record.encrypted_token),
            "owner_ts": record.owner_ts,
            "owner_sig": record.owner_sig,
        }]
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_anti_downgrade_rejects_v1_in_strict_groups() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at_with_config(
        &dir,
        relay.clone(),
        default_cfg().with_require_push_v2_only(true),
    );
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk, pk) = derive_test_xwing_keypair(0x81);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;
    let bob_keys = app.account_home().load_signing_keys("bob").unwrap();

    let (group, group_hex) = alice.create_pair_group(&bob, "strict v2-only").await;
    bob.join(&relay, &group).await;

    // Sharing in a strict v2-only group before SelfUpdate (or without KEM) emits ZERO v1 gossip.
    app.set_native_push_enabled("bob", true).unwrap();
    let before_gossip = bob.client.test_sent_push_gossip.len();
    bob.share(PushPlatform::Apns, &"06".repeat(32), &server_hex, None)
        .await;
    assert!(bob.client.test_sent_push_gossip[before_gossip..].is_empty());

    // Validly signed marmot-push-v1 kind 447 injected into Alice is dropped as advisory-invalid.
    let v1_json = bob.v1_gossip(
        &group,
        &group_hex,
        PushPlatform::Apns,
        b"bob-v1",
        &server_hex,
        &bob_keys,
    );
    let epoch = alice.client.runtime.epoch_state(&group).unwrap().epoch().0;
    ingest_update(
        &mut alice.client,
        &group,
        &bob.account_id_hex,
        epoch,
        notifications::PUSH_VERSION,
        v1_json,
        1,
    );
    assert!(
        app.group_push_tokens("alice", &group_hex)
            .unwrap()
            .is_empty(),
        "strict v2-only group must drop marmot-push-v1 gossip"
    );

    // Once Bob has 0x8013 + KEM, v2 succeeds and triggers strictly over v2.
    bob.self_update(&group).await;
    bob.client
        .set_push_server_kem_public_key(&server_hex, &pk)
        .await
        .unwrap();
    alice.deliver(&relay).await;
    assert_eq!(alice_tokens(&app, &group_hex).len(), 1);
    let from = relay.published_events.lock().unwrap().len();
    alice.client.send(&group, b"strict trigger").await.unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]),
        vec![(PushPlatform::Apns, vec![0x06_u8; 32])]
    );
    assert!(decrypt_v1_trigger_tokens(&relay, from, &server).is_empty());
}

/// mdk#4236: a device registered with a server its deployment lists encrypts
/// its token to the deployment's key with no host call, so a push-v2-only
/// group delivers it; a key the host pins wins over the deployment's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_deployment_key_reaches_v2_only_groups_and_a_pinned_key_wins() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (deployed_sk, deployed_pk) = derive_test_xwing_keypair(0x91);
    let (pinned_sk, pinned_pk) = derive_test_xwing_keypair(0x92);
    let deployment = MarmotDeployment {
        push_server_kems: vec![crate::PushServerKem {
            server_pubkey_hex: server_hex.clone(),
            server_kem_pk_hex: hex::encode(&deployed_pk),
            server_key_id_hex: hex::encode(
                notifications::push_v2::push_v2_server_key_id(&deployed_pk).unwrap(),
            ),
        }],
        ..MarmotDeployment::white_noise()
    };
    let app = app_at_with_config(
        &dir,
        relay.clone(),
        default_cfg()
            .with_require_push_v2_only(true)
            .with_deployment(deployment),
    );

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;
    let (group, group_hex) = alice.create_pair_group(&bob, "deployment kem").await;
    bob.join(&relay, &group).await;
    bob.self_update(&group).await;

    // The host registers with no key, as White Noise's apps do.
    app.set_native_push_enabled("bob", true).unwrap();
    bob.client
        .upsert_and_share_push_registration(
            PushPlatform::Apns,
            &"07".repeat(32),
            &server_hex,
            Some(RELAY.to_owned()),
        )
        .await
        .unwrap();
    alice.deliver(&relay).await;
    assert_eq!(
        alice_tokens(&app, &group_hex).len(),
        1,
        "the deployment's key lets the v2-only group take Bob's token"
    );
    let from = relay.published_events.lock().unwrap().len();
    alice.client.send(&group, b"deployed").await.unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&deployed_sk, &deployed_pk)]),
        vec![(PushPlatform::Apns, vec![0x07_u8; 32])]
    );

    bob.client
        .set_push_server_kem_public_key(&server_hex, &pinned_pk)
        .await
        .unwrap();
    assert_eq!(
        app.push_server_kem_config("bob", &server_hex)
            .unwrap()
            .expect("pinned key")
            .server_kem_pk,
        pinned_pk
    );
    alice.deliver(&relay).await;
    let from = relay.published_events.lock().unwrap().len();
    alice.client.send(&group, b"pinned").await.unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&pinned_sk, &pinned_pk)]),
        vec![(PushPlatform::Apns, vec![0x07_u8; 32])],
        "Bob re-shares under the key the host pinned"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_pq_ciphersuite_enforces_strict_anti_downgrade() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // require_push_v2_only is false by default; PQ ciphersuite 0x0020 alone must enforce V2Only.
    let cfg = default_cfg().with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, 0x0020]);
    let app = app_at_with_config(&dir, relay.clone(), cfg);
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk, pk) = derive_test_xwing_keypair(0x82);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;
    alice.client.run_due_maintenance().await.unwrap();
    bob.client.run_due_maintenance().await.unwrap();
    let bob_keys = app.account_home().load_signing_keys("bob").unwrap();

    let (group, group_hex) = alice.create_pair_group(&bob, "pq strict v2").await;
    bob.join_and_update(&relay, &group, &mut alice).await;

    let ctx = alice.client.runtime.group_push_v2_context(&group).unwrap();
    assert_eq!(ctx.ciphersuite_id, 0x0020);
    assert!(ctx.is_pq_ciphersuite);

    // Reject v1 gossip even with require_push_v2_only == false.
    let v1_json = bob.v1_gossip(
        &group,
        &group_hex,
        PushPlatform::Fcm,
        b"pq-v1",
        &server_hex,
        &bob_keys,
    );
    ingest_update(
        &mut alice.client,
        &group,
        &bob.account_id_hex,
        ctx.epoch,
        notifications::PUSH_VERSION,
        v1_json,
        1,
    );
    assert!(
        app.group_push_tokens("alice", &group_hex)
            .unwrap()
            .is_empty()
    );

    app.set_native_push_enabled("bob", true).unwrap();
    bob.share(PushPlatform::Fcm, "bob-pq-v2", &server_hex, Some(&pk))
        .await;
    alice.deliver(&relay).await;
    assert_eq!(alice_tokens(&app, &group_hex).len(), 1);
    let from = relay.published_events.lock().unwrap().len();
    alice.client.send(&group, b"pq wake").await.unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]),
        vec![(PushPlatform::Fcm, b"bob-pq-v2".to_vec())]
    );
    assert!(decrypt_v1_trigger_tokens(&relay, from, &server).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_reinit_rotates_and_rejects_predecessor_replay() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at_with_config(&dir, relay.clone(), default_cfg());
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x91);

    let alice_acc = home.create_account("alice").unwrap();
    let mut client = app.client("alice").await.unwrap();

    app.set_native_push_enabled("alice", true).unwrap();
    client
        .upsert_and_share_push_registration_v2(
            PushPlatform::Fcm,
            "reinit-v2-tok",
            &server_hex,
            Some(&pk),
            Some(RELAY.to_owned()),
        )
        .await
        .unwrap();

    let g1 = client
        .create_group("ReInit V2 Chat", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g1_hex = hex::encode(g1.as_slice());
    let gossip_before = client.test_sent_push_gossip.len();
    client.share_push_registration().await.unwrap();
    let g1_v2_content = v2_update(&client, gossip_before).expect("G1 v2 share emitted");
    assert_eq!(
        app.active_group_push_tokens_v2("alice", &g1_hex)
            .unwrap()
            .len(),
        1
    );

    // Create successor engine-only group G2 with rotated Nostr route and wire G1 -> G2.
    let routing_bytes = encode_nostr_routing_v1(&NostrRoutingV1 {
        nostr_group_id: [0x22; 32],
        relays: vec![RELAY.to_owned()],
    })
    .unwrap();
    let (g2, _) = client
        .runtime
        .create_group(CreateGroupRequest {
            name: "ReInit V2 Chat".to_owned(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: vec![cgka_traits::app_components::AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: routing_bytes,
            }],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let g2_hex = hex::encode(g2.as_slice());

    {
        let storage = app.account_storage("alice").unwrap();
        let mut old_group = storage.get_group(&g1).unwrap();
        let old_epoch = old_group.epoch;
        old_group.reinitialized = Some(ReInitTombstone {
            old_group_epoch: old_epoch,
            old_ciphersuite: 0x0001,
            new_group_id: g2.clone(),
            new_version: 1,
            new_ciphersuite: 0x0001,
            new_extensions_tls: Vec::new(),
            primary_creator: MemberId::new(vec![0x11; 32]),
            old_creator_leaf_index: 0,
            primary_creator_signature_key: vec![0x22; 32],
            local_was_committer_leaf: true,
            old_leaf_keys: Vec::new(),
            former_members: old_group.members.clone(),
            origin_commit_id: None,
            commit_digest: [0x33; 32],
            openmls_reinit_info: None,
            resumption_psk_erased: true,
            staged_creator_offers: None,
            settled_at: unix_now_seconds(),
            abandonment_deadline: unix_now_seconds().saturating_add(3600),
            dismissed: false,
            announced: true,
            accepted_reinit_welcomes: Vec::new(),
        });
        storage.put_group(&old_group).unwrap();
        let mut new_group = storage.get_group(&g2).unwrap();
        new_group.reinit_origin = Some(GroupReInitLineage {
            old_group_id: g1.clone(),
            old_group_epoch: old_epoch,
            welcome_digest: None,
            epoch1_external_ratchet_tree: None,
            reinit_welcome_verified: false,
        });
        storage.put_group(&new_group).unwrap();
        storage
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1.clone(),
                successor_group_id: g2.clone(),
                old_group_epoch: old_epoch,
                new_ciphersuite: 0x0001,
                authenticated_at: cgka_traits::Timestamp(unix_now_seconds()),
            })
            .unwrap();
    }

    let mut summary = SyncSummary::default();
    let effects = AccountDeviceEffects {
        events: vec![
            GroupEvent::GroupStateChanged {
                group_id: g1.clone(),
                epoch: EpochId(1),
                actor: None,
                change: GroupStateChange::GroupReinitialized {
                    new_group_id: g2.clone(),
                    new_ciphersuite: 0x0001,
                },
                origin_commit_id: None,
            },
            GroupEvent::GroupCreated {
                group_id: g2.clone(),
            },
        ],
        ..Default::default()
    };
    client
        .observe_account_device_effects(&effects, &mut summary, "reinit-src", unix_now_seconds())
        .await
        .unwrap();
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    let route_refresh = client.refresh_group_routes().unwrap();
    assert!(route_refresh.routing_changed);

    // Predecessor G1 v2 tokens purged atomically; fresh G2 v2 share queued & accepted.
    assert!(
        app.active_group_push_tokens_v2("alice", &g1_hex)
            .unwrap()
            .is_empty()
    );
    let g1_inst = client
        .runtime
        .group_push_v2_context(&g1)
        .unwrap()
        .own_leaf_instance_id
        .unwrap();
    let g2_inst = client
        .runtime
        .group_push_v2_context(&g2)
        .unwrap()
        .own_leaf_instance_id
        .unwrap();
    assert_ne!(g1_inst, g2_inst);

    client.share_push_registration().await.unwrap();
    let g2_tokens = app.active_group_push_tokens_v2("alice", &g2_hex).unwrap();
    assert_eq!(g2_tokens.len(), 1);
    assert_eq!(g2_tokens[0].record.leaf_instance_id_hex, g2_inst.to_hex());

    // Replaying G1's signed v2 record into G2 fails closed.
    ingest_update(
        &mut client,
        &g2,
        &alice_acc.account_id_hex,
        1,
        PUSH_VERSION_V2,
        g1_v2_content,
        0,
    );
    let g2_tokens_after = app.active_group_push_tokens_v2("alice", &g2_hex).unwrap();
    assert_eq!(g2_tokens_after.len(), 1);
    assert_eq!(
        g2_tokens_after[0].record.leaf_instance_id_hex,
        g2_inst.to_hex()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_snapshot_announce_and_repair_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // Four post-quantum leaves outgrow the Welcome size an unknown relay is
    // trusted with, and this test serves no ratchet tree by reference: the
    // relay takes events as large as the operated relays do.
    let cfg = MarmotAppConfig::white_noise()
        .with_deployment(crate::MarmotDeployment {
            relay_event_limits: vec![crate::RelayEventLimit {
                relay: RELAY.into(),
                max_event_bytes: 2 * 1024 * 1024,
            }],
            ..crate::MarmotDeployment::white_noise()
        })
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0);
    let app = app_at_with_config(&dir, relay.clone(), cfg);
    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0xa1);

    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;
    let mut carol = PushV2Device::create(&home, &app, "carol").await;

    let (group, group_hex) = alice
        .create_pair_group(&bob, "snapshot announce repair v2")
        .await;
    bob.join_and_update(&relay, &group, &mut alice).await;

    // Seed Bob's active v2 token + active v2 tombstone + one inactive v2 record that snapshot MUST omit.
    app.set_native_push_enabled("bob", true).unwrap();
    bob.share(PushPlatform::Apns, &"07".repeat(32), &server_hex, Some(&pk))
        .await;
    alice.deliver(&relay).await;

    let (rem_payload, leaf, ts_now) = bob.signed_removal(&group, b"bob-snap-rem");
    alice.client.ingest_push_gossip_for_group(
        &synthetic_received_gossip(
            &group,
            &bob.account_id_hex,
            alice.client.runtime.epoch_state(&group).unwrap().epoch().0,
            notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
            PUSH_VERSION_V2,
            serde_json::to_string(&rem_payload).unwrap(),
        ),
        Some(leaf),
        None,
    );
    // Insert an inactive record for a non-canonical leaf (within rollback horizon) that MUST NOT appear in snapshots.
    let stale_rec = notifications::StoredGroupPushTokenV2 {
        record: GroupPushTokenRecordV2 {
            group_id_hex: group_hex.clone(),
            member_id_hex: "dd".repeat(32),
            leaf_index: 99,
            leaf_instance_id_hex: "cc".repeat(32),
            platform: PushPlatform::Apns,
            token_fingerprint: "sha256:00112233445566778899aabb".to_owned(),
            server_pubkey_hex: server_hex.clone(),
            relay_hint: Some(RELAY.to_owned()),
            encrypted_token: vec![0x11; PUSH_ENCRYPTED_TOKEN_V2_LEN],
            owner_ts: ts_now,
            owner_sig: vec![0xaa; 64],
        },
        leaf_sig_key_hash_hex: "ee".repeat(32),
        record_digest: "ff".repeat(32),
    };
    app.apply_group_push_token_v2("alice", &stale_rec).unwrap();
    alice
        .client
        .cleanup_stale_push_v2_tokens_best_effort(&group);
    assert_eq!(alice_tokens(&app, &group_hex).len(), 1);

    // Inviting Carol owes Alice a snapshot; sending it emits active v2 448 + 449 and omits inactive rows.
    alice.can_fetch().await;
    alice.client.push_announce_timing.snapshot_jitter_max = std::time::Duration::ZERO;
    let gossip_before = alice.client.test_sent_push_gossip.len();
    alice
        .client
        .invite_members(&group, &[&carol.account_id_hex])
        .await
        .unwrap();
    alice.client.send_owed_push_snapshots().await;
    let snapshot_events: Vec<(u64, serde_json::Value)> = alice.client.test_sent_push_gossip
        [gossip_before..]
        .iter()
        .map(|(_, ev)| (ev.kind, serde_json::from_str(&ev.content).unwrap()))
        .collect();
    let sent_448 = snapshot_events
        .iter()
        .filter(|(k, v)| {
            *k == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST && v["v"] == PUSH_VERSION_V2
        })
        .flat_map(|(_, v)| v["tokens"].as_array().unwrap().clone())
        .collect::<Vec<_>>();
    assert_eq!(sent_448.len(), 1);
    assert_eq!(sent_448[0]["member_id_hex"], bob.account_id_hex);
    let sent_449 = snapshot_events
        .iter()
        .filter(|(k, v)| {
            *k == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL
                && v["v"] == PUSH_VERSION_V2
        })
        .flat_map(|(_, v)| v["removals"].as_array().unwrap().clone())
        .collect::<Vec<_>>();
    assert_eq!(sent_449.len(), 1);
    assert_eq!(sent_449[0]["member_id_hex"], bob.account_id_hex);

    // Carol receives Alice's snapshot and builds a v2 announce carrying 8-byte record_digest_v2 prefixes.
    carol.join(&relay, &group).await;
    carol.self_update(&group).await;
    let carol_tokens = app
        .active_group_push_tokens_v2("carol", &group_hex)
        .unwrap();
    let carol_tombs = app
        .active_group_push_token_tombstones_v2("carol", &group_hex)
        .unwrap();
    assert_eq!(carol_tokens.len(), 1);
    assert_eq!(carol_tombs.len(), 1);

    let announce = notifications::push_announce_v2(
        &[],
        &carol_tokens,
        &carol_tombs,
        &carol.account_id_hex,
        cgka_traits::DEFAULT_CIPHERSUITE_ID,
        group.as_slice().len(),
    )
    .unwrap();
    let parsed_have = notifications::push_v2::parse_push_repair_ask_v2(&announce.content).unwrap();
    assert!(
        parsed_have
            .contains(&notifications::push_have_prefix(&carol_tokens[0].record_digest).unwrap())
    );
    assert!(
        parsed_have
            .contains(&notifications::push_have_prefix(&carol_tombs[0].record_digest).unwrap())
    );

    // A newcomer whose adder never sent the snapshot, holding no records and
    // no server KEM key, still asks in v2 at the end of its join window: peers
    // that retired their v1 records can only answer a v2 ask.
    let mut dave = PushV2Device::create(&home, &app, "dave").await;
    alice.deliver(&relay).await;
    alice
        .client
        .invite_members(&group, &[&dave.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible member");
    dave.join(&relay, &group).await;
    assert!(
        app.active_group_push_tokens_v2("dave", &group_hex)
            .unwrap()
            .is_empty()
    );
    assert!(
        app.push_server_kem_config("dave", &server_hex)
            .unwrap()
            .is_none()
    );
    let dave_fetch = dave
        .client
        .runtime
        .start_post_join_history_fetch(&group)
        .unwrap()
        .expect("the fetch is owed");
    dave.client
        .runtime
        .finish_post_join_history_fetch(&group, &dave_fetch)
        .unwrap()
        .unwrap();
    dave.can_fetch().await;
    dave.client.push_announce_timing.join_window = std::time::Duration::ZERO;
    let dave_from = dave.client.test_sent_push_gossip.len();
    dave.client
        .retry_pending_push_registration_shares_best_effort()
        .await;
    let dave_asks: Vec<serde_json::Value> = dave.client.test_sent_push_gossip[dave_from..]
        .iter()
        .filter(|(_, ev)| ev.kind == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE)
        .map(|(_, ev)| serde_json::from_str(&ev.content).unwrap())
        .collect();
    let dave_v2_ask = dave_asks
        .iter()
        .find(|v| v["v"] == PUSH_VERSION_V2)
        .expect("the empty newcomer asks in v2");
    assert_eq!(dave_v2_ask["tokens"], serde_json::json!([]));
    assert_eq!(dave_v2_ask["have"], serde_json::json!([]));

    // Alice receives Dave's actual ask and repairs with the v2 records and
    // tombstones she holds (accelerated repair slots via test-policy-overrides).
    assert!(
        app.active_group_push_token_tombstones_v2("dave", &group_hex)
            .unwrap()
            .is_empty()
    );
    {
        let reply_before = alice.client.test_sent_push_gossip.len();
        alice.deliver(&relay).await;
        alice.can_fetch().await;
        alice.client.send_due_push_repairs().await;
        alice.client.push_repairs.test_make_replies_due();
        alice.client.send_due_push_repairs().await;
        let repair_events: Vec<(u64, serde_json::Value)> = alice.client.test_sent_push_gossip
            [reply_before..]
            .iter()
            .map(|(_, ev)| (ev.kind, serde_json::from_str(&ev.content).unwrap()))
            .collect();
        assert!(repair_events.iter().any(|(k, v)| {
            *k == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST && v["v"] == PUSH_VERSION_V2
        }));
        assert!(repair_events.iter().any(|(k, v)| {
            *k == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL
                && v["v"] == PUSH_VERSION_V2
        }));
    }
    dave.deliver(&relay).await;
    assert_eq!(
        app.active_group_push_tokens_v2("dave", &group_hex).unwrap(),
        carol_tokens
    );
    assert_eq!(
        app.active_group_push_token_tombstones_v2("dave", &group_hex)
            .unwrap(),
        carol_tombs
    );
}

/// Regression: a device sharing the same platform token across two groups (or
/// two accounts sharing a device token in the same group) must emit distinct
/// `(group_id, member_id)`-salted wire `token_fingerprint` values, never the
/// legacy unsalted `SHA-256(platform || token)` or the local registration
/// fingerprint, and kind `449` removals must carry the group-scoped fingerprint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_v2_token_fingerprint_is_group_and_member_salted_across_shares_and_removals() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut cfg = default_cfg();
    cfg.require_push_v2_only = true;
    let app = app_at_with_config(&dir, relay.clone(), cfg);
    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;
    let mut carol = PushV2Device::create(&home, &app, "carol").await;

    let server_hex = Keys::generate().public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x52);

    // Two distinct groups with Alice, Bob, and Carol.
    async fn salted_group(
        name: &str,
        alice: &mut PushV2Device,
        bob: &mut PushV2Device,
        carol: &mut PushV2Device,
        relay: &ScriptedPushRelayClient,
    ) -> (GroupId, String) {
        let group = alice
            .client
            .create_group(name, &[&bob.account_id_hex, &carol.account_id_hex])
            .await
            .unwrap()
            .operation
            .unwrap();
        let group_hex = hex::encode(group.as_slice());
        bob.join(relay, &group).await;
        carol.join(relay, &group).await;
        bob.self_update(&group).await;
        carol.deliver(relay).await;
        carol.self_update(&group).await;
        bob.deliver(relay).await;
        alice.deliver(relay).await;

        (group, group_hex)
    }
    let (g1, g1_hex) =
        salted_group("Salted Group 1", &mut alice, &mut bob, &mut carol, &relay).await;
    let (g2, g2_hex) =
        salted_group("Salted Group 2", &mut alice, &mut bob, &mut carol, &relay).await;

    // Both Bob and Carol register the exact same raw FCM token (simulating two
    // accounts on the same physical device).
    let shared_raw_token = "same-physical-device-fcm-token";
    app.set_native_push_enabled("bob", true).unwrap();
    let bob_reg = bob
        .share(PushPlatform::Fcm, shared_raw_token, &server_hex, Some(&pk))
        .await
        .registration;
    app.set_native_push_enabled("carol", true).unwrap();
    let carol_reg = carol
        .share(PushPlatform::Fcm, shared_raw_token, &server_hex, Some(&pk))
        .await
        .registration;
    alice.deliver(&relay).await;

    // Local registration fingerprints are account-salted and distinct per account.
    assert_ne!(bob_reg.token_fingerprint, carol_reg.token_fingerprint);

    let bob_g1_tokens = app.active_group_push_tokens_v2("alice", &g1_hex).unwrap();
    let bob_g2_tokens = app.active_group_push_tokens_v2("alice", &g2_hex).unwrap();
    let bob_g1_fp = bob_g1_tokens
        .iter()
        .find(|t| t.record.member_id_hex == bob.account_id_hex)
        .expect("bob token in g1")
        .record
        .token_fingerprint
        .clone();
    let carol_g1_fp = bob_g1_tokens
        .iter()
        .find(|t| t.record.member_id_hex == carol.account_id_hex)
        .expect("carol token in g1")
        .record
        .token_fingerprint
        .clone();
    let bob_g2_fp = bob_g2_tokens
        .iter()
        .find(|t| t.record.member_id_hex == bob.account_id_hex)
        .expect("bob token in g2")
        .record
        .token_fingerprint
        .clone();

    let expected_bob_g1 = notifications::push_token_fingerprint(
        g1.as_slice(),
        &bob.account_id_hex,
        PushPlatform::Fcm,
        shared_raw_token.as_bytes(),
    )
    .unwrap();
    let expected_bob_g2 = notifications::push_token_fingerprint(
        g2.as_slice(),
        &bob.account_id_hex,
        PushPlatform::Fcm,
        shared_raw_token.as_bytes(),
    )
    .unwrap();
    let expected_carol_g1 = notifications::push_token_fingerprint(
        g1.as_slice(),
        &carol.account_id_hex,
        PushPlatform::Fcm,
        shared_raw_token.as_bytes(),
    )
    .unwrap();

    assert_eq!(bob_g1_fp, expected_bob_g1);
    assert_eq!(bob_g2_fp, expected_bob_g2);
    assert_eq!(carol_g1_fp, expected_carol_g1);
    assert_ne!(bob_g1_fp, bob_g2_fp, "cross-group fingerprints must differ");
    assert_ne!(
        bob_g1_fp, carol_g1_fp,
        "same-device cross-account fingerprints in one group must differ"
    );
    assert_ne!(bob_g1_fp, bob_reg.token_fingerprint);
    assert_ne!(bob_g2_fp, bob_reg.token_fingerprint);

    // Unchanged reconciliation after a completed share must recognize the
    // group-salted stored record and stay idle (no redundant re-share queued).
    let _ = bob.client.take_queued_push_registration_share();
    let bob_g1_ctx = bob.client.runtime.group_push_v2_context(&g1).unwrap();
    bob.client
        .reconcile_push_v2_with_context(&g1_hex, &bob_g1_ctx)
        .unwrap();
    assert!(
        !bob.client.take_queued_push_registration_share(),
        "unchanged v2 reconciliation must not re-queue a completed salted share"
    );
    assert!(
        app.pending_push_registration_shares(
            "bob",
            &bob_reg.token_fingerprint,
            bob_reg.updated_at_ms
        )
        .unwrap()
        .is_empty(),
        "unchanged v2 reconciliation must leave pending_push_registration_shares empty"
    );

    // Clearing Bob's registration emits kind 449 removals carrying each group's
    // own salted token_fingerprint.
    bob.client
        .clear_and_share_push_registration()
        .await
        .unwrap();
    alice.deliver(&relay).await;
    let g1_tombs = app
        .active_group_push_token_tombstones_v2("alice", &g1_hex)
        .unwrap();
    let g2_tombs = app
        .active_group_push_token_tombstones_v2("alice", &g2_hex)
        .unwrap();
    assert_eq!(g1_tombs.len(), 1);
    assert_eq!(g2_tombs.len(), 1);
    assert_eq!(g1_tombs[0].removal.token_fingerprint, expected_bob_g1);
    assert_eq!(g2_tombs[0].removal.token_fingerprint, expected_bob_g2);
    assert_ne!(
        g1_tombs[0].removal.token_fingerprint,
        g2_tombs[0].removal.token_fingerprint
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_push_v2_removal_does_not_retire_re_shared_token_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut cfg = default_cfg();
    cfg.require_push_v2_only = true;
    let app = app_at_with_config(&dir, relay.clone(), cfg.clone());
    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let server_hex = Keys::generate().public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x53);

    let group = alice
        .client
        .create_group("Push V2 Delayed Removal", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let group_hex = hex::encode(group.as_slice());
    bob.join(&relay, &group).await;
    bob.self_update(&group).await;
    alice.deliver(&relay).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let initial = bob
        .share(PushPlatform::Fcm, "v2-token-1", &server_hex, Some(&pk))
        .await;
    assert_eq!(initial.share.status, PushRegistrationShareStatus::Complete);
    alice.deliver(&relay).await;
    assert_eq!(
        app.active_group_push_tokens_v2("bob", &group_hex)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        app.active_group_push_tokens_v2("alice", &group_hex)
            .unwrap()
            .len(),
        1
    );

    // 1. Push off with a failed removal.
    relay.script([false]);
    let cleared = bob
        .client
        .clear_and_share_push_registration()
        .await
        .unwrap();
    assert_eq!(cleared.status, PushRegistrationShareStatus::Pending);
    assert_eq!(
        app.pending_push_registration_removals("bob").unwrap().len(),
        1
    );

    // Restart Bob between clear and re-enable.
    drop(bob);
    let reopened_bob_app = app_at_with_config(&dir, relay.clone(), cfg.clone());
    let mut bob_client = reopened_bob_app.client("bob").await.unwrap();

    // 2. Push back on for the same platform and server: the failed removal is
    //    left to the outbox, v2 share succeeds.
    relay.script([true]);
    let reenabled = bob_client
        .upsert_and_share_push_registration_v2(
            PushPlatform::Fcm,
            "v2-token-1",
            &server_hex,
            Some(&pk),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        reenabled.share.status,
        PushRegistrationShareStatus::Complete
    );
    assert!(
        reopened_bob_app
            .pending_push_registration_shares(
                "bob",
                &reenabled.registration.token_fingerprint,
                reenabled.registration.updated_at_ms,
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        reopened_bob_app
            .pending_push_registration_removals("bob")
            .unwrap()
            .is_empty()
    );

    // Restart Bob again before a later retry pass.
    drop(bob_client);
    drop(reopened_bob_app);
    let reopened_bob_app = app_at_with_config(&dir, relay.clone(), cfg);
    let mut bob_client = reopened_bob_app.client("bob").await.unwrap();
    let published_before_retry = relay.attempted_event_ids().len();
    relay.script([true]);
    let retry = bob_client.share_push_registration().await.unwrap();
    assert_eq!(retry.attempted_groups, 0);
    assert_eq!(retry.pending_groups, 0);
    assert_eq!(relay.attempted_event_ids().len(), published_before_retry);

    // The old removal reaches Alice only now, and she keeps the newer token.
    send_retained(&mut bob_client, &group).await;
    assert_eq!(
        relay.attempted_event_ids().len(),
        published_before_retry + 1
    );
    alice.deliver(&relay).await;
    assert_eq!(
        reopened_bob_app
            .active_group_push_tokens_v2("bob", &group_hex)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        app.active_group_push_tokens_v2("alice", &group_hex)
            .unwrap()
            .len(),
        1
    );

    // 3. With push kept off, a failed removal still retries until published.
    relay.script([false]);
    let cleared_again = bob_client
        .clear_and_share_push_registration()
        .await
        .unwrap();
    assert_eq!(cleared_again.status, PushRegistrationShareStatus::Pending);
    assert_eq!(
        reopened_bob_app
            .pending_push_registration_removals("bob")
            .unwrap()
            .len(),
        1
    );
    send_retained(&mut bob_client, &group).await;
    let drained = bob_client.share_push_registration().await.unwrap();
    assert_eq!(drained.status, PushRegistrationShareStatus::Complete);
    assert!(
        reopened_bob_app
            .pending_push_registration_removals("bob")
            .unwrap()
            .is_empty()
    );
    alice.deliver(&relay).await;
    assert!(
        reopened_bob_app
            .active_group_push_tokens_v2("bob", &group_hex)
            .unwrap()
            .is_empty()
    );
    assert!(
        app.active_group_push_tokens_v2("alice", &group_hex)
            .unwrap()
            .is_empty()
    );
}

/// A push pass gives way to a durable send that waits for the worker. The
/// token removal before a leave or a local deletion does not, because both
/// need it (mdk#5091).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_send_stops_a_push_pass_but_not_a_needed_removal() {
    for leave in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = app_at_with_config(&dir, relay.clone(), default_cfg());
        let mut alice = PushV2Device::create(&home, &app, "alice").await;
        let mut bob = PushV2Device::create(&home, &app, "bob").await;
        let (group, _) = alice.create_pair_group(&bob, "waiting send").await;
        bob.join_and_update(&relay, &group, &mut alice).await;
        let server = Keys::generate().public_key().to_hex();
        let (_, pk) = derive_test_xwing_keypair(0x5a);
        app.set_native_push_enabled("bob", true).unwrap();
        let first = bob
            .share(PushPlatform::Fcm, "first-token", &server, Some(&pk))
            .await;
        assert_eq!(first.share.status, PushRegistrationShareStatus::Complete);

        bob.client.waiting_send = Some(Arc::new(|| Box::pin(std::future::ready(()))));
        let published = relay.published_event_ids();
        let second = bob
            .share(PushPlatform::Fcm, "second-token", &server, Some(&pk))
            .await;
        let removal = bob.client.clear_and_share_push_registration().await;
        for pass in [second.share, removal.unwrap()] {
            assert_eq!(pass.status, PushRegistrationShareStatus::Pending);
            assert_eq!((pass.attempted_groups, pass.pending_groups), (0, 1));
        }
        assert_eq!(relay.published_event_ids(), published);

        if leave {
            bob.client.leave_group(&group).await.unwrap();
        } else {
            assert!(bob.client.delete_group_local(&group).await.unwrap());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_leave_push_removal_requeues_share_and_keeps_push_wakes_working() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut cfg = default_cfg();
    cfg.require_push_v2_only = true;
    let app = app_at_with_config(&dir, relay.clone(), cfg);
    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk, pk) = derive_test_xwing_keypair(0x54);
    let raw_token = "v2-token-failed-leave";

    let group = alice
        .client
        .create_group("Failed Leave Push", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let group_hex = hex::encode(group.as_slice());
    bob.join(&relay, &group).await;
    bob.self_update(&group).await;
    alice.deliver(&relay).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let initial = bob
        .share(PushPlatform::Fcm, raw_token, &server_hex, Some(&pk))
        .await;
    assert_eq!(initial.share.status, PushRegistrationShareStatus::Complete);
    alice.deliver(&relay).await;

    // Baseline: Alice's message wakes Bob via kind 446.
    let from = relay.published_events.lock().unwrap().len();
    alice.client.send(&group, b"before leave").await.unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]),
        vec![(PushPlatform::Fcm, raw_token.as_bytes().to_vec())]
    );
    bob.deliver(&relay).await;
    let _ = bob.client.take_queued_push_registration_share();

    // Relay refuses publishes: Bob's leave fails during token removal.
    relay.script([false]);
    let leave_err = bob.client.leave_group(&group).await.unwrap_err();
    assert!(
        leave_err
            .to_string()
            .contains("push registration removal remains pending"),
        "expected removal drain failure, got {leave_err}"
    );
    assert_eq!(
        app.group("bob", &group_hex)
            .unwrap()
            .unwrap()
            .self_membership,
        SelfMembership::Member
    );
    assert!(
        bob.client.take_queued_push_registration_share(),
        "failed leave must arm worker push retry for the queued compensation"
    );
    assert_eq!(
        app.pending_push_registration_shares(
            "bob",
            &initial.registration.token_fingerprint,
            initial.registration.updated_at_ms,
        )
        .unwrap(),
        vec![group_hex.clone()],
        "failed leave must queue a compensating push share"
    );

    // Publishing works again: normal retry drains both the removal and the
    // compensating share, leaving Bob's token active for future wakes.
    assert!(
        !bob.client
            .retry_pending_push_registration_shares_best_effort()
            .await,
        "retry should drain all pending push registration work"
    );
    alice.deliver(&relay).await;
    assert_eq!(
        app.active_group_push_tokens_v2("bob", &group_hex)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        app.active_group_push_tokens_v2("alice", &group_hex)
            .unwrap()
            .len(),
        1
    );

    let from = relay.published_events.lock().unwrap().len();
    alice
        .client
        .send(&group, b"after failed leave")
        .await
        .unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]),
        vec![(PushPlatform::Fcm, raw_token.as_bytes().to_vec())],
        "Alice's message after a failed leave must still wake Bob"
    );

    // A subsequent successful leave still removes Bob's token.
    bob.deliver(&relay).await;
    bob.client.leave_group(&group).await.unwrap();
    alice.deliver(&relay).await;
    assert!(
        app.active_group_push_tokens_v2("bob", &group_hex)
            .unwrap()
            .is_empty()
    );
    assert!(
        app.active_group_push_tokens_v2("alice", &group_hex)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_leave_storage_write_failure_rolls_back_removal_atomically_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut cfg = default_cfg();
    cfg.require_push_v2_only = true;
    let app = app_at_with_config(&dir, relay.clone(), cfg);
    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk, pk) = derive_test_xwing_keypair(0x55);
    let raw_token = "v2-token-comp-write-fail";

    let group = alice
        .client
        .create_group("Failed Leave Comp Write", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let group_hex = hex::encode(group.as_slice());
    bob.join(&relay, &group).await;
    bob.self_update(&group).await;
    alice.deliver(&relay).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let initial = bob
        .share(PushPlatform::Fcm, raw_token, &server_hex, Some(&pk))
        .await;
    assert_eq!(initial.share.status, PushRegistrationShareStatus::Complete);
    alice.deliver(&relay).await;
    let _ = bob.client.take_queued_push_registration_share();

    // Inject a SQLite write failure on `pending_push_registration_shares`:
    // queueing the pre-departure removal + compensating share must fail
    // atomically without committing an orphaned removal or publishing to relays.
    let connection = account_connection(&app, "bob");
    connection
        .execute_batch(
            "CREATE TRIGGER fail_comp_share BEFORE INSERT ON pending_push_registration_shares
             BEGIN SELECT RAISE(FAIL, 'injected compensation write failure'); END;",
        )
        .unwrap();
    let published_before = relay.published_events.lock().unwrap().len();
    let leave_err = bob.client.leave_group(&group).await.unwrap_err();
    assert!(
        leave_err
            .to_string()
            .contains("injected compensation write failure"),
        "expected atomic storage write failure, got {leave_err}"
    );
    assert_eq!(
        relay.published_events.lock().unwrap().len(),
        published_before,
        "atomic storage rollback must not attempt any relay publish"
    );
    assert!(
        app.pending_push_registration_removals("bob")
            .unwrap()
            .is_empty(),
        "failed atomic pre-departure write must not leave an orphaned removal row"
    );
    assert!(
        app.pending_push_registration_shares(
            "bob",
            &initial.registration.token_fingerprint,
            initial.registration.updated_at_ms,
        )
        .unwrap()
        .is_empty()
    );

    // Drop and reopen Bob's client (simulating worker reconnect / restart)
    // while the trigger is still installed: nothing publishes on retry and
    // push wakes remain intact.
    let bob_cursor = bob.cursor;
    let bob_id = bob.account_id_hex.clone();
    drop(bob);
    let mut bob = PushV2Device {
        label: "bob".to_owned(),
        account_id_hex: bob_id,
        client: app.client("bob").await.unwrap(),
        cursor: bob_cursor,
    };
    assert!(
        !bob.client
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    assert_eq!(
        relay.published_events.lock().unwrap().len(),
        published_before,
        "reopened client must not publish any removal after rolled-back pre-departure write"
    );
    alice.deliver(&relay).await;

    let from = relay.published_events.lock().unwrap().len();
    alice
        .client
        .send(&group, b"after atomic rollback")
        .await
        .unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]),
        vec![(PushPlatform::Fcm, raw_token.as_bytes().to_vec())],
        "Alice's message must still wake Bob after atomic pre-departure rollback"
    );

    // Once storage recovers, a relay failure during leave commits both removal
    // and compensating share atomically, survives client reopen, and restores
    // push wakes on retry.
    connection
        .execute_batch("DROP TRIGGER fail_comp_share")
        .unwrap();
    bob.deliver(&relay).await;
    relay.script([false]);
    let leave_err = bob.client.leave_group(&group).await.unwrap_err();
    assert!(
        leave_err
            .to_string()
            .contains("push registration removal remains pending"),
        "expected removal drain failure, got {leave_err}"
    );
    assert_eq!(
        app.pending_push_registration_removals("bob").unwrap().len(),
        1
    );
    assert_eq!(
        app.pending_push_registration_shares(
            "bob",
            &initial.registration.token_fingerprint,
            initial.registration.updated_at_ms,
        )
        .unwrap(),
        vec![group_hex.clone()]
    );

    // Reopen Bob's client again to verify durable recovery without in-memory holds.
    let bob_cursor = bob.cursor;
    let bob_id = bob.account_id_hex.clone();
    drop(bob);
    let mut bob = PushV2Device {
        label: "bob".to_owned(),
        account_id_hex: bob_id,
        client: app.client("bob").await.unwrap(),
        cursor: bob_cursor,
    };
    assert!(bob.client.has_pending_push_registration_work());
    assert!(
        !bob.client
            .retry_pending_push_registration_shares_best_effort()
            .await,
        "reopened client must drain both removal and compensating share"
    );
    alice.deliver(&relay).await;
    assert_eq!(
        app.active_group_push_tokens_v2("alice", &group_hex)
            .unwrap()
            .len(),
        1
    );

    let from = relay.published_events.lock().unwrap().len();
    alice
        .client
        .send(&group, b"after reopen recovery")
        .await
        .unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]),
        vec![(PushPlatform::Fcm, raw_token.as_bytes().to_vec())],
        "Alice's message must still wake Bob after reopened client drains removal + share"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_leave_with_native_push_off_arms_removal_retry_without_queueing_share() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut cfg = default_cfg();
    cfg.require_push_v2_only = true;
    let app = app_at_with_config(&dir, relay.clone(), cfg);
    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x56);

    let group = alice
        .client
        .create_group("Failed Leave Push Off", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    bob.join(&relay, &group).await;
    bob.self_update(&group).await;
    alice.deliver(&relay).await;

    // Store a push registration row while `native_push_enabled = 0` so the
    // pre-departure path actually observes a stored registration with native
    // push disabled (rather than `set_native_push_enabled(false)` deleting it).
    assert!(
        !app.notification_settings("bob")
            .unwrap()
            .native_push_enabled
    );
    let stored_while_off = app
        .upsert_push_registration_v2(
            "bob",
            PushPlatform::Fcm,
            "v2-token-push-off",
            &server_hex,
            Some(&pk),
            None,
        )
        .unwrap();
    assert!(app.push_registration("bob").unwrap().is_some());
    let _ = bob.client.take_queued_push_registration_share();

    relay.script([false]);
    let leave_err = bob.client.leave_group(&group).await.unwrap_err();
    assert!(
        leave_err
            .to_string()
            .contains("push registration removal remains pending"),
        "expected removal drain failure, got {leave_err}"
    );
    assert!(
        app.pending_push_registration_shares(
            "bob",
            &stored_while_off.token_fingerprint,
            stored_while_off.updated_at_ms,
        )
        .unwrap()
        .is_empty(),
        "pre-departure path must clear/omit compensating shares when native push is off"
    );
    assert!(
        bob.client.take_queued_push_registration_share(),
        "failed removal drain must still arm worker retry when no share is queued"
    );

    // Once publishing works again, the pending removal drains cleanly.
    send_retained(&mut bob.client, &group).await;
    assert!(
        !bob.client
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    assert!(
        app.pending_push_registration_removals("bob")
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_remove_push_registration_after_failed_leave_clears_compensation() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut cfg = default_cfg();
    cfg.require_push_v2_only = true;
    let app = app_at_with_config(&dir, relay.clone(), cfg);
    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk, pk) = derive_test_xwing_keypair(0x57);
    let raw_token = "v2-token-explicit-remove";

    let group = alice
        .client
        .create_group("Explicit Remove After Failed Leave", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let group_hex = hex::encode(group.as_slice());
    bob.join(&relay, &group).await;
    bob.self_update(&group).await;
    alice.deliver(&relay).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let initial = bob
        .share(PushPlatform::Fcm, raw_token, &server_hex, Some(&pk))
        .await;
    assert_eq!(initial.share.status, PushRegistrationShareStatus::Complete);
    alice.deliver(&relay).await;

    // Failed leave durably queues both removal and compensating share.
    relay.script([false]);
    let _ = bob.client.leave_group(&group).await.unwrap_err();
    assert_eq!(
        app.pending_push_registration_removals("bob").unwrap().len(),
        1
    );
    assert_eq!(
        app.pending_push_registration_shares(
            "bob",
            &initial.registration.token_fingerprint,
            initial.registration.updated_at_ms,
        )
        .unwrap(),
        vec![group_hex.clone()]
    );

    // Explicit removal cancels the compensating share even if its initial
    // publish attempt fails, so the subsequent retry retires the token cleanly.
    relay.script([false]);
    let removed_now = bob
        .client
        .remove_push_registration(initial.registration.clone())
        .await
        .unwrap();
    assert_eq!(removed_now, 0);
    assert!(
        app.pending_push_registration_shares(
            "bob",
            &initial.registration.token_fingerprint,
            initial.registration.updated_at_ms,
        )
        .unwrap()
        .is_empty(),
        "explicit remove_push_registration must cancel the compensating share"
    );

    send_retained(&mut bob.client, &group).await;
    assert!(
        !bob.client
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    alice.deliver(&relay).await;
    assert!(
        app.active_group_push_tokens_v2("bob", &group_hex)
            .unwrap()
            .is_empty()
    );
    assert!(
        app.active_group_push_tokens_v2("alice", &group_hex)
            .unwrap()
            .is_empty(),
        "token must stay retired without resurrection after explicit removal"
    );

    let from = relay.published_events.lock().unwrap().len();
    alice
        .client
        .send(&group, b"after explicit remove")
        .await
        .unwrap();
    assert!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]).is_empty(),
        "retired token must not trigger wakes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_out_leaves_and_local_delete_preserve_push_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut cfg = default_cfg();
    cfg.require_push_v2_only = true;
    let app = app_at_with_config(&dir, relay.clone(), cfg);
    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk, pk) = derive_test_xwing_keypair(0x58);

    // 1. SignOutAsAdmin: co-admin sign-out returns SignOutLeave::Recorded
    //    before SelfMembership::Left is written. The compensating share must
    //    be cleared so a later retry does not resurrect the retired token.
    let admin_group = alice
        .client
        .create_group("Admin SignOut Push", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let admin_group_hex = hex::encode(admin_group.as_slice());
    bob.join(&relay, &admin_group).await;
    bob.self_update(&admin_group).await;
    alice.deliver(&relay).await;
    alice
        .client
        .promote_admin(&admin_group, &bob.account_id_hex)
        .await
        .unwrap();
    bob.deliver(&relay).await;

    app.set_native_push_enabled("alice", true).unwrap();
    let alice_reg = alice
        .share(PushPlatform::Fcm, "v2-alice-admin", &server_hex, Some(&pk))
        .await;
    assert_eq!(
        alice_reg.share.status,
        PushRegistrationShareStatus::Complete
    );
    bob.deliver(&relay).await;
    assert_eq!(
        app.active_group_push_tokens_v2("bob", &admin_group_hex)
            .unwrap()
            .len(),
        1
    );

    let sign_out_outcome = alice
        .client
        .leave_group_for_sign_out(&admin_group)
        .await
        .unwrap();
    assert_eq!(
        sign_out_outcome,
        crate::client::sign_out::SignOutLeave::Recorded
    );
    assert!(
        app.pending_push_registration_shares(
            "alice",
            &alice_reg.registration.token_fingerprint,
            alice_reg.registration.updated_at_ms,
        )
        .unwrap()
        .is_empty(),
        "SignOutAsAdmin must clear the pre-departure compensating share"
    );
    assert!(
        !alice
            .client
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    bob.deliver(&relay).await;
    assert!(
        app.active_group_push_tokens_v2("bob", &admin_group_hex)
            .unwrap()
            .is_empty(),
        "SignOutAsAdmin must not resurrect Alice's push token on subsequent retry"
    );

    // 2. delete_group_local after a failed leave: Bob never left the MLS group,
    //    so draining existing removals before wiping local projection must also
    //    drain the compensating share and keep Bob's push token active on peers.
    let member_group = alice
        .client
        .create_group("Local Delete After Failed Leave", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let member_group_hex = hex::encode(member_group.as_slice());
    bob.join(&relay, &member_group).await;
    bob.self_update(&member_group).await;
    alice.deliver(&relay).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let bob_token = "v2-bob-local-delete";
    let bob_reg = bob
        .share(PushPlatform::Fcm, bob_token, &server_hex, Some(&pk))
        .await;
    assert_eq!(bob_reg.share.status, PushRegistrationShareStatus::Complete);
    alice.deliver(&relay).await;

    relay.script([false]);
    let _ = bob.client.leave_group(&member_group).await.unwrap_err();
    assert_eq!(
        app.pending_push_registration_removals("bob").unwrap().len(),
        1
    );
    assert_eq!(
        app.pending_push_registration_shares(
            "bob",
            &bob_reg.registration.token_fingerprint,
            bob_reg.registration.updated_at_ms,
        )
        .unwrap(),
        vec![member_group_hex.clone()]
    );

    // Relay accepts the removal but rejects the compensating share: local
    // deletion must fail instead of wiping `pending_push_registration_shares`
    // after retiring the token on peers.
    relay.script([true, false]);
    let local_delete_err = bob
        .client
        .delete_group_local(&member_group)
        .await
        .unwrap_err();
    assert!(
        local_delete_err
            .to_string()
            .contains("push registration share remains pending"),
        "expected share drain failure before local wipe, got {local_delete_err}"
    );
    assert!(
        app.pending_push_registration_removals("bob")
            .unwrap()
            .is_empty(),
        "removal published during the failed local-delete attempt"
    );
    assert_eq!(
        app.pending_push_registration_shares(
            "bob",
            &bob_reg.registration.token_fingerprint,
            bob_reg.registration.updated_at_ms,
        )
        .unwrap(),
        vec![member_group_hex.clone()],
        "compensating share must remain durable when local delete aborts"
    );

    // Relay works again with only the compensating share remaining (no removal
    // row left): local delete must still drain the share before wiping local
    // projection so Bob's push token stays active on peers.
    assert!(bob.client.delete_group_local(&member_group).await.unwrap());
    alice.deliver(&relay).await;
    assert_eq!(
        app.active_group_push_tokens_v2("alice", &member_group_hex)
            .unwrap()
            .len(),
        1,
        "delete_group_local must not leave Bob's token deleted from a group he is still in"
    );
    let from = relay.published_events.lock().unwrap().len();
    alice
        .client
        .send(&member_group, b"wake after local delete")
        .await
        .unwrap();
    assert_eq!(
        decrypt_v2_trigger_tokens(&relay, from, &server, &[(&sk, &pk)]),
        vec![(PushPlatform::Fcm, bob_token.as_bytes().to_vec())]
    );

    // 3. queued_for_sign_out (`SignOutLeave::Unfinished`): when a member's
    //    sign-out leave queues behind another outbound intent and returns
    //    before `SelfMembership::Left` is recorded, the pre-departure
    //    compensating share must be cleared so a later retry does not
    //    resurrect the retired push token.
    let queued_group = alice
        .client
        .create_group("Queued SignOut Push", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let queued_group_hex = hex::encode(queued_group.as_slice());
    bob.join(&relay, &queued_group).await;
    bob.self_update(&queued_group).await;
    alice.deliver(&relay).await;
    assert!(
        !bob.client
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    alice.deliver(&relay).await;
    assert_eq!(
        app.active_group_push_tokens_v2("alice", &queued_group_hex)
            .unwrap()
            .len(),
        1
    );
    // Explicitly remove Bob's token so the removal tombstone is already
    // recorded while `push_registration` and `native_push_enabled = true`
    // remain configured, then queue an outbound app message so
    // `SendIntent::Leave` queues behind it as `AcceptedPending`.
    assert!(
        bob.client
            .remove_push_registration(bob_reg.registration.clone())
            .await
            .unwrap()
            >= 1
    );
    alice.deliver(&relay).await;
    assert!(
        app.active_group_push_tokens_v2("alice", &queued_group_hex)
            .unwrap()
            .is_empty()
    );
    let queued_event = build_inner_event(
        &AppMessageIntent::Chat {
            content: "queued before sign-out".to_owned(),
        },
        &bob.account_id_hex,
        unix_now_seconds(),
    )
    .unwrap();
    let queued_effects = bob
        .client
        .runtime
        .queue_app_message_with_audit_context(
            queued_group.clone(),
            queued_event.encode().unwrap(),
            None,
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(queued_effects.queued.len(), 1);
    let queued_sign_out = bob
        .client
        .leave_group_for_sign_out(&queued_group)
        .await
        .unwrap();
    assert_eq!(
        queued_sign_out,
        crate::client::sign_out::SignOutLeave::Unfinished
    );
    assert!(
        app.pending_push_registration_shares(
            "bob",
            &bob_reg.registration.token_fingerprint,
            bob_reg.registration.updated_at_ms,
        )
        .unwrap()
        .is_empty(),
        "queued_for_sign_out must clear the pre-departure compensating share"
    );
    assert!(
        !bob.client
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    alice.deliver(&relay).await;
    assert!(
        app.active_group_push_tokens_v2("alice", &queued_group_hex)
            .unwrap()
            .is_empty(),
        "queued_for_sign_out must not resurrect Bob's push token on subsequent retry"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_leave_request_retires_stale_compensating_share_on_reopen_and_updates_last_shared()
{
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let mut cfg = default_cfg();
    cfg.require_push_v2_only = true;
    let app = app_at_with_config(&dir, relay.clone(), cfg);
    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x59);
    let raw_token = "v2-token-durable-leave-reopen";

    let group_a = alice
        .client
        .create_group("Durable Leave Stale Share A", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let group_a_hex = hex::encode(group_a.as_slice());
    bob.join(&relay, &group_a).await;
    bob.self_update(&group_a).await;
    alice.deliver(&relay).await;

    let group_b = alice
        .client
        .create_group("Durable Leave Stale Share B", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let group_b_hex = hex::encode(group_b.as_slice());
    bob.join(&relay, &group_b).await;
    bob.self_update(&group_b).await;
    alice.deliver(&relay).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let initial = bob
        .share(PushPlatform::Fcm, raw_token, &server_hex, Some(&pk))
        .await;
    assert_eq!(initial.share.status, PushRegistrationShareStatus::Complete);
    alice.deliver(&relay).await;

    // 1. Leave group A while group B has a pending share (and `last_shared_at_ms`
    //    is NULL): draining group A's removal publishes group B's share, and
    //    completing group A's leave refreshes `last_shared_at_ms` once group A's
    //    skipped compensating share is cleared.
    assert!(
        app.queue_current_push_registration_share_for_group("bob", &group_b_hex)
            .unwrap()
    );
    assert!(
        app.push_registration("bob")
            .unwrap()
            .unwrap()
            .last_shared_at_ms
            .is_none()
    );
    bob.client.leave_group(&group_a).await.unwrap();
    assert!(
        app.pending_push_registration_shares(
            "bob",
            &initial.registration.token_fingerprint,
            initial.registration.updated_at_ms,
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        app.push_registration("bob")
            .unwrap()
            .unwrap()
            .last_shared_at_ms
            .is_some(),
        "leaving group A after draining group B's share must record last_shared_at_ms"
    );

    // 2. Simulate a crash after the engine commits a durable `LeaveRequest`
    //    for group B and before app-side departure cleanup deletes the
    //    compensating share or writes `SelfMembership::Left`:
    //    - Pre-departure removal drains while compensating share remains on disk.
    //    - Engine commits durable `LeaveRequest` (`leave_in_progress == true`).
    //    - Process drops and reopens Bob's client before app cleanup runs.
    let comp = bob
        .client
        .drain_push_registration_removal_before_departure(&group_b)
        .await
        .unwrap();
    assert!(comp.is_some());
    let _ = bob
        .client
        .runtime
        .send_host_change_with_audit_context(
            SendIntent::Leave {
                group_id: group_b.clone(),
            },
            Default::default(),
        )
        .await
        .unwrap();
    assert!(bob.client.runtime.leave_in_progress(&group_b).unwrap());
    assert_eq!(
        app.group("bob", &group_b_hex)
            .unwrap()
            .unwrap()
            .self_membership,
        SelfMembership::Member
    );
    assert_eq!(
        app.pending_push_registration_shares(
            "bob",
            &initial.registration.token_fingerprint,
            initial.registration.updated_at_ms,
        )
        .unwrap(),
        vec![group_b_hex.clone()],
        "stale compensating share is still on disk at the crash point"
    );

    let bob_cursor = bob.cursor;
    let bob_id = bob.account_id_hex.clone();
    drop(bob);
    let mut bob = PushV2Device {
        label: "bob".to_owned(),
        account_id_hex: bob_id,
        client: app.client("bob").await.unwrap(),
        cursor: bob_cursor,
    };
    assert!(bob.client.runtime.leave_in_progress(&group_b).unwrap());
    let published_before_reopen_retry = relay.published_events.lock().unwrap().len();
    assert!(
        !bob.client
            .retry_pending_push_registration_shares_best_effort()
            .await,
        "reopened retry must reconcile the stale share instead of spinning"
    );
    assert_eq!(
        relay.published_events.lock().unwrap().len(),
        published_before_reopen_retry,
        "reopened retry must not publish a push token while leave is in progress"
    );
    assert!(
        app.pending_push_registration_shares(
            "bob",
            &initial.registration.token_fingerprint,
            initial.registration.updated_at_ms,
        )
        .unwrap()
        .is_empty(),
        "stale pending share must be retired during recovery"
    );
    assert!(
        !bob.client.has_pending_push_registration_work(),
        "worker retry must not spin while departure is pending"
    );
    assert!(
        app.pending_push_registration_removals("bob")
            .unwrap()
            .is_empty()
    );
    assert!(
        app.group("bob", &group_a_hex)
            .unwrap()
            .unwrap()
            .self_membership
            == SelfMembership::Left
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_group_local_does_not_block_on_ordinary_pending_shares() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let clock = ManualSessionClock::from_system_now();
    let mut cfg = default_cfg();
    cfg.require_push_v2_only = true;
    let app =
        app_at_with_config(&dir, relay.clone(), cfg).with_session_clock_for_test(clock.clone());
    let mut alice = PushV2Device::create(&home, &app, "alice").await;
    let mut bob = PushV2Device::create(&home, &app, "bob").await;

    let server = Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (_sk, pk) = derive_test_xwing_keypair(0x5a);

    // 1. Token rotation queues an ordinary pending share while the relay
    //    refuses: local delete must succeed without attempting any publish.
    let rotated_group = alice
        .client
        .create_group("Local Delete Ordinary Rotation", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let rotated_group_hex = hex::encode(rotated_group.as_slice());
    bob.join(&relay, &rotated_group).await;
    bob.self_update(&rotated_group).await;
    alice.deliver(&relay).await;

    app.set_native_push_enabled("bob", true).unwrap();
    let initial = bob
        .share(PushPlatform::Fcm, "v2-rotate-1", &server_hex, Some(&pk))
        .await;
    assert_eq!(initial.share.status, PushRegistrationShareStatus::Complete);
    alice.deliver(&relay).await;

    clock.advance_ms(10);
    relay.script([false]);
    let rotated = bob
        .share(PushPlatform::Fcm, "v2-rotate-2", &server_hex, Some(&pk))
        .await;
    assert_eq!(rotated.share.status, PushRegistrationShareStatus::Pending);
    assert_eq!(
        app.pending_push_registration_shares(
            "bob",
            &rotated.registration.token_fingerprint,
            rotated.registration.updated_at_ms,
        )
        .unwrap(),
        vec![rotated_group_hex.clone()]
    );

    let attempted_before = relay.attempted_event_ids().len();
    relay.script([false]);
    assert!(bob.client.delete_group_local(&rotated_group).await.unwrap());
    assert_eq!(
        relay.attempted_event_ids().len(),
        attempted_before,
        "local delete with only an ordinary pending share must not attempt to publish"
    );
    // Clear the unconsumed scripted refusal before setting up scenario 2.
    relay.script([]);

    // 2. Turn push off and let the removal publish, advance the clock, then
    //    turn push back on and re-register while the relay refuses: the new
    //    registration's `updated_at_ms` is strictly greater than the earlier
    //    tombstone's `owner_ts`, so local delete must succeed without publish.
    let reenabled_group = alice
        .client
        .create_group("Local Delete Re-enabled Push", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .unwrap();
    let reenabled_group_hex = hex::encode(reenabled_group.as_slice());
    bob.join(&relay, &reenabled_group).await;
    bob.self_update(&reenabled_group).await;
    alice.deliver(&relay).await;

    let before_off = bob
        .share(PushPlatform::Fcm, "v2-off-on-1", &server_hex, Some(&pk))
        .await;
    assert_eq!(
        before_off.share.status,
        PushRegistrationShareStatus::Complete
    );
    alice.deliver(&relay).await;

    app.set_native_push_enabled("bob", false).unwrap();
    assert!(
        !bob.client
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    assert!(
        app.pending_push_registration_removals("bob")
            .unwrap()
            .is_empty()
    );

    clock.advance_ms(60_000);
    app.set_native_push_enabled("bob", true).unwrap();
    relay.script([false]);
    let reregistered = bob
        .share(PushPlatform::Fcm, "v2-off-on-2", &server_hex, Some(&pk))
        .await;
    assert_eq!(
        reregistered.share.status,
        PushRegistrationShareStatus::Pending
    );
    assert_eq!(
        app.pending_push_registration_shares(
            "bob",
            &reregistered.registration.token_fingerprint,
            reregistered.registration.updated_at_ms,
        )
        .unwrap(),
        vec![reenabled_group_hex]
    );

    let attempted_before = relay.attempted_event_ids().len();
    relay.script([false]);
    assert!(
        bob.client
            .delete_group_local(&reenabled_group)
            .await
            .unwrap()
    );
    assert_eq!(
        relay.attempted_event_ids().len(),
        attempted_before,
        "local delete after push off->on re-registration must not attempt to publish"
    );
}

//! End-to-end integration tests for `marmot-protocol/mdk#3516` PR 3:
//! receiving external ratchet-tree Welcomes by reference (`0xf2e1`).

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
use cgka_engine::ratchet_tree_blob::{RatchetTreeBlobKey, encrypt_ratchet_tree_blob};
use cgka_traits::ratchet_tree_reference::{
    RATCHET_TREE_EXPORTER_CONTEXT, RATCHET_TREE_EXPORTER_LABEL,
    RATCHET_TREE_REFERENCE_EXTENSION_TYPE, RATCHET_TREE_REFERENCE_VERSION, RatchetTreeLocator,
    RatchetTreeReference,
};
use cgka_traits::{MessageStorage as _, StorageProvider as _, Timestamp, TransportPeeler as _};
use nostr_sdk::prelude::{
    EventBuilder, Kind, PublicKey, Tag, Timestamp as NostrTimestamp, UnsignedEvent,
};
use openmls::group::MlsGroup;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    ExtensionType, KeyPackage as MlsKeyPackage, KeyPackageBundle, MlsMessageBodyIn, MlsMessageIn,
    OpenMlsProvider as _, ProcessedMessageContent, ProtocolVersion, hash_ref::KeyPackageRef,
};
use openmls_basic_credential::SignatureKeyPair;
use sha2::{Digest, Sha256};
use storage_sqlite::{HeldRatchetTreeWelcomeKind, SqliteAccountStorage};
use transport_nostr_adapter::NostrRelayEvent;
use transport_nostr_peeler::{
    DEFAULT_EXPORTER_LABEL, KIND_MARMOT_WELCOME_RUMOR, NostrMlsPeeler, NostrTransportEvent,
    gift_wrap_rumor,
};

use super::*;
use crate::client::ratchet_tree_receive::RatchetTreeFetchBudgets;

const RELAY: &str = "wss://relay.example";

#[derive(Clone)]
enum MockBlossomMode {
    Bytes(Vec<u8>),
    WrongLengthHeader { declared: usize, body: Vec<u8> },
    ChunkedOverCap(Vec<u8>),
}

struct MockBlossomGate {
    hash: String,
    started: tokio::sync::oneshot::Sender<()>,
    released: std::sync::mpsc::Receiver<()>,
}

struct MockBlossomHold {
    started: tokio::sync::oneshot::Receiver<()>,
    release: Option<std::sync::mpsc::Sender<()>>,
}

impl MockBlossomHold {
    async fn entered(&mut self) {
        tokio::time::timeout(Duration::from_secs(5), &mut self.started)
            .await
            .expect("HTTP GET reached test Blossom server")
            .expect("Blossom hold sender alive");
    }

    fn release(mut self) {
        if let Some(tx) = self.release.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for MockBlossomHold {
    fn drop(&mut self) {
        if let Some(tx) = self.release.take() {
            let _ = tx.send(());
        }
    }
}

struct TestBlossomServer {
    base_url: String,
    modes: Arc<Mutex<HashMap<String, MockBlossomMode>>>,
    reads: Arc<Mutex<Vec<String>>>,
    gates: Arc<Mutex<Vec<MockBlossomGate>>>,
}

impl TestBlossomServer {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let modes = Arc::<Mutex<HashMap<String, MockBlossomMode>>>::default();
        let reads = Arc::<Mutex<Vec<String>>>::default();
        let gates = Arc::<Mutex<Vec<MockBlossomGate>>>::default();
        let (modes_c, reads_c, gates_c) = (modes.clone(), reads.clone(), gates.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (modes, reads, gates) = (modes_c.clone(), reads_c.clone(), gates_c.clone());
                std::thread::spawn(move || serve_test_blossom(stream, &modes, &reads, &gates));
            }
        });
        Self {
            base_url,
            modes,
            reads,
            gates,
        }
    }

    fn locator(&self, sha256: &[u8; 32]) -> RatchetTreeLocator {
        RatchetTreeLocator {
            kind: "blossom-v1".into(),
            value: format!("{}/{}", self.base_url, hex::encode(sha256)),
        }
    }

    fn set_bytes(&self, sha256: &[u8; 32], bytes: Vec<u8>) {
        self.modes
            .lock()
            .unwrap()
            .insert(hex::encode(sha256), MockBlossomMode::Bytes(bytes));
    }

    fn set_mode(&self, sha256: &[u8; 32], mode: MockBlossomMode) {
        self.modes.lock().unwrap().insert(hex::encode(sha256), mode);
    }

    fn total_reads(&self) -> usize {
        self.reads.lock().unwrap().len()
    }

    fn clear_reads(&self) {
        self.reads.lock().unwrap().clear();
    }

    fn hold_get(&self, sha256: &[u8; 32]) -> MockBlossomHold {
        let (started, wait) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        self.gates.lock().unwrap().push(MockBlossomGate {
            hash: hex::encode(sha256),
            started,
            released,
        });
        MockBlossomHold {
            started: wait,
            release: Some(release),
        }
    }
}

fn serve_test_blossom(
    mut stream: std::net::TcpStream,
    modes: &Mutex<HashMap<String, MockBlossomMode>>,
    reads: &Mutex<Vec<String>>,
    gates: &Mutex<Vec<MockBlossomGate>>,
) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if request.is_empty() {
            request = line;
        }
    }
    let mut parts = request.split_whitespace();
    let Some(("GET", path)) = parts.next().zip(parts.next()) else {
        let _ = stream.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    };
    let hash = path.trim_start_matches('/').to_owned();
    reads.lock().unwrap().push(hash.clone());
    let gate = {
        let mut guard = gates.lock().unwrap();
        guard
            .iter()
            .position(|entry| entry.hash == hash)
            .map(|idx| guard.remove(idx))
    };
    if let Some(gate) = gate {
        let _ = gate.started.send(());
        let _ = gate.released.recv();
    }
    let mode = modes.lock().unwrap().get(&hash).cloned();
    match mode {
        Some(MockBlossomMode::Bytes(body)) => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
        Some(MockBlossomMode::WrongLengthHeader { declared, body }) => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
        Some(MockBlossomMode::ChunkedOverCap(body)) => {
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            );
            for chunk in body.chunks(32) {
                let prefix = format!("{:x}\r\n", chunk.len());
                if stream.write_all(prefix.as_bytes()).is_err()
                    || stream.write_all(chunk).is_err()
                    || stream.write_all(b"\r\n").is_err()
                {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n");
        }
        None => {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    }
}

/// An app whose deployment lists `media_servers` as its own Blossom servers,
/// the only hosts it fetches an invite's ratchet tree from automatically.
fn app_at_loopback(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    media_servers: &[&TestBlossomServer],
) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        RELAY,
        loopback_config(media_servers).with_device_groups(true),
    )
    .with_test_relay_client(relay)
}

fn loopback_config(media_servers: &[&TestBlossomServer]) -> MarmotAppConfig {
    MarmotAppConfig::white_noise()
        .with_deployment(MarmotDeployment {
            new_group_media_endpoints: media_servers
                .iter()
                .map(|server| server.base_url.clone())
                .collect(),
            ..MarmotDeployment::white_noise()
        })
        .with_dev_settlement_quiescence_ms(0)
        .with_allow_loopback_blob_endpoints(true)
}

/// Publish `client`'s KeyPackages and return the one in its strongest suite
/// (`0x0020` on the default suites), the one a creator adds it by, with its
/// published event as the source.
fn publish_kp_with_source<'a>(
    client: &'a mut AppClient,
    relay: &'a ScriptedPushRelayClient,
) -> impl std::future::Future<Output = KeyPackage> + 'a {
    super::published_key_package(client, relay)
}

fn insert_non_last_resort_kp<'a>(
    app: &'a MarmotApp,
    label: &'a str,
    client: &'a mut AppClient,
    relay: &'a ScriptedPushRelayClient,
) -> impl std::future::Future<Output = KeyPackage> + 'a {
    crate::client::boxed(move || async move {
        let last_resort = publish_kp_with_source(client, relay).await;
        let last_msg = MlsMessageIn::tls_deserialize_exact(last_resort.bytes()).unwrap();
        let MlsMessageBodyIn::KeyPackage(last_kp) = last_msg.extract() else {
            panic!("expected KeyPackage");
        };
        let crypto = new_crypto();
        let validated = last_kp.validate(&crypto, ProtocolVersion::Mls10).unwrap();
        let storage = app.account_storage(label).unwrap();
        // Rebuilt in the published KeyPackage's own suite and under its own
        // signature key, `0x0020` and ML-DSA-44 on the shipped default.
        let suite = validated.ciphersuite();
        let signer = SignatureKeyPair::read(
            storage.mls_storage(),
            validated.leaf_node().signature_key().as_slice(),
            suite.signature_algorithm(),
        )
        .unwrap();
        let provider =
            EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
        let mut leaf_ext_vec: Vec<_> = validated.leaf_node().extensions().iter().cloned().collect();
        for ext in &mut leaf_ext_vec {
            if let openmls::extensions::Extension::AppDataDictionary(dict_ext) = ext {
                let mut dict = dict_ext.dictionary().clone();
                if let Some(raw_comps) =
                    dict.get(&cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID)
                    && let Ok(mut comps) =
                        cgka_traits::app_components::decode_components_list(raw_comps)
                {
                    comps.remove(&cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
                    dict.insert(
                        cgka_traits::app_components::APP_COMPONENTS_COMPONENT_ID,
                        cgka_traits::app_components::encode_components_list(&comps),
                    );
                }
                *dict_ext = openmls::extensions::AppDataDictionaryExtension::new(dict);
            }
        }
        let leaf_extensions = openmls::prelude::Extensions::from_vec(leaf_ext_vec).unwrap();
        let bundle = MlsKeyPackage::builder()
            .leaf_node_capabilities(validated.leaf_node().capabilities().clone())
            .leaf_node_extensions(leaf_extensions)
            .build(
                suite,
                &provider,
                &signer.signer(provider.crypto()),
                openmls::prelude::CredentialWithKey {
                    credential: validated.leaf_node().credential().clone(),
                    signature_key: validated.leaf_node().signature_key().clone(),
                },
            )
            .unwrap();
        let kp_bytes = openmls::prelude::MlsMessageOut::from(bundle.key_package().clone())
            .tls_serialize_detached()
            .unwrap();
        let mut kp = KeyPackage::new(kp_bytes)
            .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
        kp.source = last_resort.source;
        kp
    })
}

fn deliver_event<'a>(
    client: &'a mut AppClient,
    event: &'a NostrTransportEvent,
) -> impl std::future::Future<Output = SyncSummary> + 'a {
    crate::client::boxed(move || async move {
        let account = client
            .app
            .account_home()
            .account(&client.state.label)
            .unwrap();
        let plane = if event.kind == 1059 {
            cgka_traits::TransportDeliveryPlane::AccountInbox
        } else {
            cgka_traits::TransportDeliveryPlane::Group
        };
        client
            .ingest_received_delivery(cgka_traits::TransportDelivery {
                account_id: MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
                group_id_hint: None,
                message: event.to_transport_message().unwrap(),
                received_at: Timestamp(unix_now_seconds()),
                source: cgka_traits::TransportDeliverySource {
                    transport: cgka_traits::transport::TransportSource("nostr".into()),
                    plane,
                    endpoint: None,
                    subscription_id: None,
                    wire: None,
                },
            })
            .await
            .unwrap()
    })
}

fn has_live_key_package(app: &MarmotApp, label: &str, kp: &KeyPackage) -> bool {
    let storage = app.account_storage(label).unwrap();
    let crypto = new_crypto();
    let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes()).unwrap();
    let MlsMessageBodyIn::KeyPackage(mls_kp) = msg.extract() else {
        panic!("expected MLS KeyPackage");
    };
    let validated = mls_kp.validate(&crypto, ProtocolVersion::Mls10).unwrap();
    let kp_ref: KeyPackageRef = validated.hash_ref(&crypto).unwrap();
    storage
        .stored_key_package_bundles()
        .unwrap()
        .into_iter()
        .filter_map(|stored| serde_json::from_slice::<KeyPackageBundle>(&stored.value).ok())
        .any(|bundle| bundle.key_package().hash_ref(&crypto).ok().as_ref() == Some(&kp_ref))
}

fn content_dedup_id(welcome_bytes: &[u8]) -> MessageId {
    MessageId::new(Sha256::digest(welcome_bytes).to_vec())
}

struct TreelessCommitArtifacts {
    welcome_bytes: Vec<u8>,
    tree_key: RatchetTreeBlobKey,
    blob: Vec<u8>,
    blob_sha256: [u8; 32],
    reference: RatchetTreeReference,
}

fn commit_treeless_add(
    alice_storage: &SqliteAccountStorage,
    group_id: &GroupId,
    invitee_kps: &[&KeyPackage],
    blossom: &TestBlossomServer,
    available_until: u64,
) -> TreelessCommitArtifacts {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .expect("alice OpenMLS group exists");
    let own_sig_key = mls_group
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let signer = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &own_sig_key,
        mls_group.ciphersuite().signature_algorithm(),
    )
    .unwrap();
    let signer_ref = signer.signer(provider.crypto());
    let parsed_kps: Vec<MlsKeyPackage> = invitee_kps
        .iter()
        .map(|kp| {
            let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes()).unwrap();
            let MlsMessageBodyIn::KeyPackage(parsed) = msg.extract() else {
                panic!("expected KeyPackage");
            };
            parsed
                .validate(provider.crypto(), ProtocolVersion::Mls10)
                .unwrap()
        })
        .collect();
    let staged = mls_group
        .commit_builder()
        .propose_adds(parsed_kps)
        .force_self_update(true)
        .load_psks(provider.storage())
        .unwrap()
        .use_ratchet_tree_extension(false)
        .build(provider.crypto(), &signer_ref, |_| true)
        .unwrap()
        .stage_commit(&provider)
        .unwrap();
    assert!(
        staged
            .group_info()
            .and_then(|gi| gi.extensions().ratchet_tree())
            .is_none()
    );
    let welcome_bytes = staged
        .to_welcome_msg()
        .expect("Add Commit must emit Welcome")
        .tls_serialize_detached()
        .unwrap();
    mls_group.merge_pending_commit(&provider).unwrap();
    let exported = mls_group
        .export_secret(
            provider.crypto(),
            RATCHET_TREE_EXPORTER_LABEL,
            RATCHET_TREE_EXPORTER_CONTEXT,
            32,
        )
        .unwrap();
    let tree_key = RatchetTreeBlobKey::try_from_slice(exported.as_slice()).unwrap();
    let tree_bytes = mls_group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    let blob = encrypt_ratchet_tree_blob(&tree_bytes, &tree_key, [0x44; 12]).unwrap();
    let blob_sha256: [u8; 32] = Sha256::digest(&blob).into();
    let reference = RatchetTreeReference {
        version: RATCHET_TREE_REFERENCE_VERSION,
        blob_sha256,
        blob_size: blob.len() as u32,
        available_until,
        locators: vec![blossom.locator(&blob_sha256)],
    };
    TreelessCommitArtifacts {
        welcome_bytes,
        tree_key,
        blob,
        blob_sha256,
        reference,
    }
}

fn commit_remove_member_raw(
    alice_storage: &SqliteAccountStorage,
    group_id: &GroupId,
    nostr_group_id: &[u8],
    member: &[u8],
) -> NostrTransportEvent {
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mls_gid = openmls::group::GroupId::from_slice(group_id.as_slice());
    let mut mls_group = MlsGroup::load(provider.storage(), &mls_gid)
        .unwrap()
        .expect("alice OpenMLS group exists");
    let epoch = cgka_traits::EpochId(mls_group.epoch().as_u64());
    let group_event_secret = mls_group
        .export_secret(provider.crypto(), "marmot", b"group-event", 32)
        .unwrap();
    let own_sig_key = mls_group
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let signer = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &own_sig_key,
        mls_group.ciphersuite().signature_algorithm(),
    )
    .unwrap();
    let leaf_index = mls_group
        .members()
        .find(|m| m.credential.serialized_content() == member)
        .map(|m| m.index)
        .expect("target leaf present");
    let (commit_msg, _, _) = mls_group
        .remove_members(&provider, &signer.signer(provider.crypto()), &[leaf_index])
        .unwrap();
    let commit_bytes = commit_msg.tls_serialize_detached().unwrap();
    mls_group.merge_pending_commit(&provider).unwrap();
    let peeler = NostrMlsPeeler::new(
        Arc::new(cgka_traits::OsEntropy),
        Arc::new(cgka_traits::SystemWallClock),
    );
    let ctx = cgka_traits::group_context::GroupContextSnapshot::new(
        epoch,
        HashMap::from([(
            DEFAULT_EXPORTER_LABEL.to_owned(),
            group_event_secret.as_slice().to_vec(),
        )]),
        Some(nostr_group_id.to_vec()),
    );
    let wrapped = peeler
        .wrap_group_message(
            &cgka_traits::transport::EncryptedPayload {
                ciphertext: commit_bytes,
                aad: vec![],
            },
            &ctx,
        )
        .unwrap();
    NostrTransportEvent::from_transport_message(&wrapped).unwrap()
}

async fn seal_ratchet_tree_welcome_event(
    app: &MarmotApp,
    sender_label: &str,
    recipient_account_id_hex: &str,
    welcome_bytes: &[u8],
    kp: &KeyPackage,
    reference: &RatchetTreeReference,
    created_at: u64,
) -> NostrTransportEvent {
    let tag_values = reference
        .locators
        .iter()
        .map(|loc| format!("{} {}", loc.kind, loc.value));
    let mut fields = vec![
        "1".to_owned(),
        hex::encode(reference.blob_sha256),
        reference.blob_size.to_string(),
        reference.available_until.to_string(),
    ];
    fields.extend(tag_values);
    seal_welcome_event_with_tags(
        app,
        sender_label,
        recipient_account_id_hex,
        welcome_bytes,
        kp,
        vec![Tag::custom("ratchet_tree", fields)],
        created_at,
    )
    .await
}

async fn seal_welcome_event_with_tags(
    app: &MarmotApp,
    sender_label: &str,
    recipient_account_id_hex: &str,
    welcome_bytes: &[u8],
    kp: &KeyPackage,
    extra_tags: Vec<Tag>,
    created_at: u64,
) -> NostrTransportEvent {
    let keys = app.account_home().load_signing_keys(sender_label).unwrap();
    let recipient_pubkey = PublicKey::from_hex(recipient_account_id_hex).unwrap();
    let kp_event_id_hex = hex::encode(kp.source.as_ref().unwrap().event_id.as_slice());
    let mut tags = vec![
        Tag::custom("e", [kp_event_id_hex]),
        Tag::custom("relays", [RELAY]),
    ];
    tags.extend(extra_tags);
    let rumor: UnsignedEvent = EventBuilder::new(
        Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
        BASE64_STANDARD.encode(welcome_bytes),
    )
    .tags(tags)
    .custom_created_at(NostrTimestamp::from_secs(created_at))
    .finalize_unsigned(keys.public_key());
    let gift = gift_wrap_rumor(Arc::new(keys), recipient_pubkey, rumor)
        .await
        .unwrap();
    NostrTransportEvent::from_nostr_event(&gift).unwrap()
}

async fn wait_for_group_joined(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    account_id_hex: &str,
    group_id: &GroupId,
) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::GroupJoined {
                    account_id_hex: joined_account,
                    group_id: joined_group,
                    ..
                }) if joined_account == account_id_hex && joined_group == *group_id => break,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime event stream closed before GroupJoined")
                }
            }
        }
    })
    .await
    .expect("GroupJoined event observed");
}

async fn wait_for_message_received(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    account_label: &str,
    plaintext: &str,
) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::MessageReceived(update))
                    if update.account_label == account_label
                        && update.message.plaintext == plaintext =>
                {
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime event stream closed before MessageReceived")
                }
            }
        }
    })
    .await
    .expect("MessageReceived event observed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn published_key_packages_advertise_0xf2e1_and_groups_never_require_it() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at_loopback(&dir, relay.clone(), &[]);
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let kp = publish_kp_with_source(&mut alice, &relay).await;
    let crypto = new_crypto();
    let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes()).unwrap();
    let MlsMessageBodyIn::KeyPackage(mls_kp) = msg.extract() else {
        panic!("expected KeyPackage");
    };
    let validated = mls_kp.validate(&crypto, ProtocolVersion::Mls10).unwrap();
    assert!(
        validated
            .leaf_node()
            .capabilities()
            .extensions()
            .contains(&ExtensionType::Unknown(
                RATCHET_TREE_REFERENCE_EXTENSION_TYPE
            )),
        "published KeyPackage must advertise 0xf2e1 in LeafNode.capabilities.extensions"
    );

    let group_id = alice
        .create_group("0xf2e1-optional", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let storage = app.account_storage("alice").unwrap();
    let mls_group = MlsGroup::load(
        storage.mls_storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .unwrap()
    .expect("created MlsGroup exists");
    let required = mls_group
        .extensions()
        .required_capabilities()
        .map(|req| req.extension_types())
        .unwrap_or(&[]);
    assert!(
        !required.contains(&ExtensionType::Unknown(
            RATCHET_TREE_REFERENCE_EXTENSION_TYPE
        )),
        "0xf2e1 must never enter group RequiredCapabilities"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_ratchet_tree_welcome_joins_and_exchanges_messages_through_runtime() {
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let alice_acc = AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob_acc = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let alice_app = app_at_loopback(&alice_dir, relay.clone(), &[&blossom]);
    let app = app_at_loopback(&bob_dir, relay.clone(), &[&blossom]);
    for target in [&alice_app, &app] {
        remember_test_member_inbox(target, &alice_acc.account_id_hex, RELAY);
        remember_test_member_inbox(target, &bob_acc.account_id_hex, RELAY);
    }

    let mut bob_client = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = insert_non_last_resort_kp(&app, "bob", &mut bob_client, &relay).await;
    drop(bob_client);

    let mut alice = crate::client::boxed(|| alice_app.client("alice"))
        .await
        .unwrap();
    let group_id = alice
        .create_group("external-e2e", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let nostr_group_id = hex::decode(
        alice_app
            .group("alice", &hex::encode(group_id.as_slice()))
            .unwrap()
            .unwrap()
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap();
    drop(alice);

    let now = unix_now_seconds();
    let alice_storage = alice_app.account_storage("alice").unwrap();
    let artifacts = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp],
        &blossom,
        now + 86_400,
    );
    blossom.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let mut hold = blossom.hold_get(&artifacts.blob_sha256);

    let welcome_event = seal_ratchet_tree_welcome_event(
        &alice_app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    let runtime = app.runtime();
    runtime.start().await.unwrap();
    let mut events = runtime.subscribe();
    crate::worker_fences::worker_startup_finished(&runtime, "bob")
        .await
        .unwrap();
    let bob_member_id = MemberId::new(hex::decode(&bob_acc.account_id_hex).unwrap());
    tokio::time::timeout(Duration::from_secs(5), async {
        while relay.inbox_subscription_count(&bob_member_id) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("account inbox subscription exists");

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let received = runtime
                .shared_services()
                .relay_plane()
                .handle_relay_event_for_test(NostrRelayEvent {
                    endpoint: TransportEndpoint(RELAY.into()),
                    subscription_id: None,
                    event: welcome_event.clone(),
                })
                .await
                .unwrap();
            if received >= 1 {
                return;
            }
            crate::worker_fences::worker_round_trip(&runtime, "bob")
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bob inbox route accepted welcome_event");

    hold.entered().await;
    assert!(
        has_live_key_package(&app, "bob", &bob_kp),
        "KeyPackage must stay unconsumed while HTTP GET is in flight"
    );
    assert!(
        app.group("bob", &hex::encode(group_id.as_slice()))
            .unwrap()
            .is_none(),
        "group must not be persisted before verified Blossom tree joins"
    );
    hold.release();

    wait_for_group_joined(&mut events, &bob_acc.account_id_hex, &group_id).await;
    assert!(
        !has_live_key_package(&app, "bob", &bob_kp),
        "single-use KeyPackage is consumed only once the verified join commits"
    );
    runtime.accept_group_invite("bob", &group_id).await.unwrap();

    // Bidirectional encrypted chat exchange using the joined epoch.
    let published_before = relay.published_events.lock().unwrap().len();
    runtime
        .send_tagged_text("bob", &group_id, "hello via external tree".into(), vec![])
        .await
        .unwrap();
    let bob_msg_event = relay.published_events.lock().unwrap()[published_before..]
        .iter()
        .find(|ev| ev.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .unwrap()
        .clone();

    let alice_crypto = new_crypto();
    let alice_provider = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
        &alice_crypto,
        alice_storage.mls_storage(),
    );
    let mut alice_mls = MlsGroup::load(
        alice_provider.storage(),
        &openmls::group::GroupId::from_slice(group_id.as_slice()),
    )
    .unwrap()
    .unwrap();
    let group_event_secret = alice_mls
        .export_secret(alice_provider.crypto(), "marmot", b"group-event", 32)
        .unwrap();
    let ctx = cgka_traits::group_context::GroupContextSnapshot::new(
        cgka_traits::EpochId(alice_mls.epoch().as_u64()),
        HashMap::from([(
            DEFAULT_EXPORTER_LABEL.to_owned(),
            group_event_secret.as_slice().to_vec(),
        )]),
        Some(nostr_group_id),
    );
    let peeler = NostrMlsPeeler::new(
        Arc::new(cgka_traits::OsEntropy),
        Arc::new(cgka_traits::SystemWallClock),
    );
    let bob_transport_msg = bob_msg_event.to_transport_message().unwrap();
    let prepared = peeler.prepare_group_message(&bob_transport_msg).unwrap();
    let peeled = peeler.peel_group_message(&prepared, &ctx).unwrap();
    let cgka_traits::ingest::PeeledContent::MlsMessage { bytes } = peeled.content else {
        panic!("expected MLS group message");
    };
    let MlsMessageBodyIn::PrivateMessage(priv_msg) = MlsMessageIn::tls_deserialize_exact(&bytes)
        .unwrap()
        .extract()
    else {
        panic!("expected PrivateMessage");
    };
    let processed = alice_mls
        .process_message(&alice_provider, priv_msg)
        .unwrap();
    let ProcessedMessageContent::ApplicationMessage(app_msg) = processed.into_content() else {
        panic!("expected ApplicationMessage");
    };
    let inner_unsigned: UnsignedEvent = serde_json::from_slice(&app_msg.into_bytes()).unwrap();
    assert_eq!(inner_unsigned.content, "hello via external tree");

    // Alice encrypts a reply and delivers it over the live relay group subscription.
    let reply_payload = cgka_traits::app_event::MarmotAppEvent::new(
        alice_acc.account_id_hex.clone(),
        unix_now_seconds(),
        cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
        vec![],
        "reply from alice",
    )
    .encode()
    .unwrap();
    let own_sig_key = alice_mls
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let alice_signer = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &own_sig_key,
        alice_mls.ciphersuite().signature_algorithm(),
    )
    .unwrap();
    // A provider signer signs in any suite, ML-DSA-44 included.
    let crypto = cgka_engine::provider::new_crypto();
    let mls_out = alice_mls
        .create_message(
            &alice_provider,
            &alice_signer.signer(&crypto),
            &reply_payload,
        )
        .unwrap();
    let wrapped = peeler
        .wrap_group_message(
            &cgka_traits::transport::EncryptedPayload {
                ciphertext: mls_out.tls_serialize_detached().unwrap(),
                aad: vec![],
            },
            &ctx,
        )
        .unwrap();
    let alice_event = NostrTransportEvent::from_transport_message(&wrapped).unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let delivered = runtime
                .shared_services()
                .relay_plane()
                .handle_relay_event_for_test(NostrRelayEvent {
                    endpoint: TransportEndpoint(RELAY.into()),
                    subscription_id: None,
                    event: alice_event.clone(),
                })
                .await
                .unwrap();
            if delivered > 0 {
                return;
            }
            crate::worker_fences::worker_round_trip(&runtime, "bob")
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bob group route accepted alice_event");
    wait_for_message_received(&mut events, "bob", "reply from alice").await;
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn substituted_and_oversized_blobs_hold_without_consuming_key_package_then_join() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = insert_non_last_resort_kp(&app, "bob", &mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("unavailable-matrix", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");

    let now = unix_now_seconds();
    let alice_storage = app.account_storage("alice").unwrap();
    let artifacts = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp],
        &blossom,
        now + 86_400,
    );
    let event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    // 1. Substituted bytes (same size, wrong SHA-256)
    let mut bad_bytes = vec![0xaa; artifacts.blob.len()];
    bad_bytes[0] ^= 0xff;
    blossom.set_bytes(&artifacts.blob_sha256, bad_bytes);
    deliver_event(&mut bob, &event).await;
    assert!(bob.runtime.group_record(&group_id).is_err());

    let bob_app_store = app.account_storage("bob").unwrap().app_storage();
    let force_due = |id_hex: &str| {
        bob_app_store
            .record_held_ratchet_tree_attempt(id_hex, 0, unix_now_seconds())
            .unwrap();
    };
    let delivery_id_hex = event.id.clone();

    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(has_live_key_package(&app, "bob", &bob_kp));
    assert!(bob.runtime.group_record(&group_id).is_err());
    assert!(
        bob_app_store
            .get_held_ratchet_tree_welcome(&delivery_id_hex)
            .unwrap()
            .is_some()
    );

    // 2. Mismatched Content-Length header
    blossom.set_mode(
        &artifacts.blob_sha256,
        MockBlossomMode::WrongLengthHeader {
            declared: artifacts.blob.len() + 64,
            body: artifacts.blob.clone(),
        },
    );
    force_due(&delivery_id_hex);
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(has_live_key_package(&app, "bob", &bob_kp));
    assert!(bob.runtime.group_record(&group_id).is_err());

    // 3. Chunked stream exceeding declared blob_size
    let mut oversized_chunk = vec![0x55; artifacts.blob.len() + 128];
    oversized_chunk[..artifacts.blob.len()].copy_from_slice(&artifacts.blob);
    blossom.set_mode(
        &artifacts.blob_sha256,
        MockBlossomMode::ChunkedOverCap(oversized_chunk),
    );
    force_due(&delivery_id_hex);
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(has_live_key_package(&app, "bob", &bob_kp));
    assert!(bob.runtime.group_record(&group_id).is_err());

    // 4. Honest bytes now appear -> joins cleanly and clears held row
    blossom.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    force_due(&delivery_id_hex);
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(!has_live_key_package(&app, "bob", &bob_kp));
    assert!(bob.runtime.group_record(&group_id).is_ok());
    assert!(
        bob_app_store
            .get_held_ratchet_tree_welcome(&delivery_id_hex)
            .unwrap()
            .is_none()
    );
    assert!(bob.expired_ratchet_tree_invites().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_reference_rewrapped_welcome_rejects_delivery_only_so_honest_redelivery_joins() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = insert_non_last_resort_kp(&app, "bob", &mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("r4-bad-ref", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let other_group = alice
        .create_group("wrong-tree-source", &[])
        .await
        .unwrap()
        .operation
        .expect("other group created");

    let now = unix_now_seconds();
    let alice_storage = app.account_storage("alice").unwrap();
    let artifacts = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp],
        &blossom,
        now + 86_400,
    );

    // Bad carrier 1: matching SHA-256 over corrupted AEAD ciphertext.
    let mut bad_aead = artifacts.blob.clone();
    *bad_aead.last_mut().unwrap() ^= 0xff;
    let bad_aead_sha: [u8; 32] = Sha256::digest(&bad_aead).into();
    blossom.set_bytes(&bad_aead_sha, bad_aead.clone());
    let bad_aead_ref = RatchetTreeReference {
        version: RATCHET_TREE_REFERENCE_VERSION,
        blob_sha256: bad_aead_sha,
        blob_size: bad_aead.len() as u32,
        available_until: now + 86_400,
        locators: vec![blossom.locator(&bad_aead_sha)],
    };
    let bad_aead_event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &bad_aead_ref,
        now,
    )
    .await;

    deliver_event(&mut bob, &bad_aead_event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(has_live_key_package(&app, "bob", &bob_kp));
    let bob_account_store = app.account_storage("bob").unwrap();
    assert!(
        bob_account_store
            .has_ingress_dedup_marker(&MessageId::new(hex::decode(&bad_aead_event.id).unwrap()))
            .unwrap()
    );
    assert!(
        !bob_account_store
            .has_ingress_dedup_marker(&content_dedup_id(&artifacts.welcome_bytes))
            .unwrap()
    );

    // Bad carrier 2: matching SHA-256 AND matching tree_key AEAD/padding/TLS over a WRONG group's tree!
    let other_tree_bytes = MlsGroup::load(
        alice_storage.mls_storage(),
        &openmls::group::GroupId::from_slice(other_group.as_slice()),
    )
    .unwrap()
    .unwrap()
    .export_ratchet_tree()
    .tls_serialize_detached()
    .unwrap();
    let wrong_tree_blob =
        encrypt_ratchet_tree_blob(&other_tree_bytes, &artifacts.tree_key, [0x77; 12]).unwrap();
    let wrong_tree_sha: [u8; 32] = Sha256::digest(&wrong_tree_blob).into();
    blossom.set_bytes(&wrong_tree_sha, wrong_tree_blob.clone());
    let wrong_tree_ref = RatchetTreeReference {
        version: RATCHET_TREE_REFERENCE_VERSION,
        blob_sha256: wrong_tree_sha,
        blob_size: wrong_tree_blob.len() as u32,
        available_until: now + 86_400,
        locators: vec![blossom.locator(&wrong_tree_sha)],
    };
    let wrong_tree_event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &wrong_tree_ref,
        now + 1,
    )
    .await;

    deliver_event(&mut bob, &wrong_tree_event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(has_live_key_package(&app, "bob", &bob_kp));
    assert!(bob.runtime.group_record(&group_id).is_err());
    assert!(
        bob_account_store
            .has_ingress_dedup_marker(&MessageId::new(hex::decode(&wrong_tree_event.id).unwrap()))
            .unwrap()
    );
    assert!(
        !bob_account_store
            .has_ingress_dedup_marker(&content_dedup_id(&artifacts.welcome_bytes))
            .unwrap(),
        "wrong tree under matching hash must never mark Welcome content"
    );

    // Honest redelivery of the exact same Welcome bytes still joins!
    blossom.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let honest_event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now + 2,
    )
    .await;
    deliver_event(&mut bob, &honest_event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(bob.runtime.group_record(&group_id).is_ok());
    assert!(!has_live_key_package(&app, "bob", &bob_kp));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_blob_holds_across_reopen_and_joins_when_uploaded() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("missing-blob-restart", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");

    let now = unix_now_seconds();
    let alice_storage = app.account_storage("alice").unwrap();
    let artifacts = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp],
        &blossom,
        now + 86_400,
    );
    let event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    // 404 on first fetch -> held durably
    deliver_event(&mut bob, &event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert_eq!(blossom.total_reads(), 1);
    assert!(has_live_key_package(&app, "bob", &bob_kp));
    assert!(bob.runtime.group_record(&group_id).is_err());

    // Reopen Bob's client, upload blob, make row due, and verify join
    drop(bob);
    drop(alice);
    let reopened_app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    let mut bob_reopened = crate::client::boxed(|| reopened_app.client("bob"))
        .await
        .unwrap();
    blossom.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    reopened_app
        .account_storage("bob")
        .unwrap()
        .app_storage()
        .record_held_ratchet_tree_attempt(&event.id, 0, unix_now_seconds())
        .unwrap();
    assert_eq!(
        bob_reopened
            .drive_ratchet_tree_fetches_for_test()
            .await
            .unwrap(),
        1
    );
    assert!(bob_reopened.runtime.group_record(&group_id).is_ok());
}

/// An invite's ratchet tree comes automatically only from the deployment's own
/// Blossom servers (mdk#4224): a Welcome whose tree sits on any other host is
/// dropped without dialing it, without a validity claim and with the KeyPackage
/// untouched, so the sender learns nothing about the recipient. The same
/// delivery joins once the host is one of the deployment's servers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_tree_on_a_host_outside_the_deployment_is_never_fetched() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let inviters_host = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("inviter-chosen-host", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let now = unix_now_seconds();
    let artifacts = commit_treeless_add(
        &app.account_storage("alice").unwrap(),
        &group_id,
        &[&bob_kp],
        &inviters_host,
        now + 86_400,
    );
    inviters_host.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    deliver_event(&mut bob, &event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 0);
    assert_eq!(
        inviters_host.total_reads(),
        0,
        "no request reached the host"
    );
    assert!(has_live_key_package(&app, "bob", &bob_kp));
    assert!(bob.runtime.group_record(&group_id).is_err());

    drop(bob);
    drop(alice);
    let trusting = app_at_loopback(&dir, relay.clone(), &[&inviters_host]);
    let mut bob = crate::client::boxed(|| trusting.client("bob"))
        .await
        .unwrap();
    deliver_event(&mut bob, &event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert_eq!(inviters_host.total_reads(), 1);
    assert!(bob.runtime.group_record(&group_id).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_external_welcome_discards_without_validity_claim_and_records_dismissible_decision_7_notice()
 {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let carol_acc = home.create_account("carol").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let bob_other_acc = home.create_account("bob_other").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    for id in [
        &alice_acc.account_id_hex,
        &carol_acc.account_id_hex,
        &bob_acc.account_id_hex,
        &bob_other_acc.account_id_hex,
    ] {
        remember_test_member_inbox(&app, id, RELAY);
    }

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    let mut bob_other = crate::client::boxed(|| app.client("bob_other"))
        .await
        .unwrap();
    let bob_other_kp = publish_kp_with_source(&mut bob_other, &relay).await;

    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("decision-7", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");

    let now = unix_now_seconds();
    let alice_storage = app.account_storage("alice").unwrap();
    let artifacts = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp],
        &blossom,
        now + 86_400,
    );
    let expired_ref = RatchetTreeReference {
        available_until: now.saturating_sub(1_000),
        ..artifacts.reference.clone()
    };

    // Carol (authenticated transport sender) forwards Alice's Welcome after deadline.
    let expired_event = seal_ratchet_tree_welcome_event(
        &app,
        "carol",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &expired_ref,
        now,
    )
    .await;
    deliver_event(&mut bob, &expired_event).await;
    assert_eq!(blossom.total_reads(), 0, "expired delivery must not dial");
    assert!(has_live_key_package(&app, "bob", &bob_kp));
    let bob_account_store = app.account_storage("bob").unwrap();
    assert!(
        !bob_account_store
            .has_ingress_dedup_marker(&MessageId::new(hex::decode(&expired_event.id).unwrap()))
            .unwrap(),
        "expired delivery must record no validity claim"
    );
    assert!(
        !bob_account_store
            .has_ingress_dedup_marker(&content_dedup_id(&artifacts.welcome_bytes))
            .unwrap()
    );

    let notices = bob.expired_ratchet_tree_invites().unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].delivery_id_hex, expired_event.id);
    assert_eq!(notices[0].kind, HeldRatchetTreeWelcomeKind::External);
    assert_eq!(
        notices[0].transport_sender_hex, carol_acc.account_id_hex,
        "Decision 7 notice must name authenticated transport sender, not MLS inviter"
    );
    assert_eq!(notices[0].available_until, expired_ref.available_until);
    assert!(!notices[0].dismissed);

    // Expired delivery addressed to another device produces ZERO notices and nudges sign-in.
    let other_device_artifacts = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_other_kp],
        &blossom,
        now + 86_400,
    );
    let wrong_device_expired = seal_ratchet_tree_welcome_event(
        &app,
        "carol",
        &bob_acc.account_id_hex,
        &other_device_artifacts.welcome_bytes,
        &bob_other_kp,
        &RatchetTreeReference {
            available_until: now.saturating_sub(1_000),
            ..other_device_artifacts.reference.clone()
        },
        now,
    )
    .await;
    bob.sign_in_schedule = Default::default();
    crate::client::boxed(|| bob.drive_sign_ins()).await;
    deliver_event(&mut bob, &wrong_device_expired).await;
    assert_eq!(blossom.total_reads(), 0);
    assert!(app.inner.sign_in_nudges.peek(&bob_acc.account_id_hex));
    assert_eq!(bob.expired_ratchet_tree_invites().unwrap().len(), 1);

    // Reopen preserves the notice, honest redelivery still joins, and expired replay of already-joined Welcome emits no second notice.
    drop(bob);
    drop(alice);
    drop(bob_other);
    let reopened = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    let mut bob_reopened = crate::client::boxed(|| reopened.client("bob"))
        .await
        .unwrap();
    assert_eq!(
        bob_reopened.expired_ratchet_tree_invites().unwrap().len(),
        1
    );

    blossom.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let fresh_event = seal_ratchet_tree_welcome_event(
        &reopened,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now + 1,
    )
    .await;
    deliver_event(&mut bob_reopened, &fresh_event).await;
    assert_eq!(
        bob_reopened
            .drive_ratchet_tree_fetches_for_test()
            .await
            .unwrap(),
        1
    );
    assert!(bob_reopened.runtime.group_record(&group_id).is_ok());

    let already_joined_expired = seal_ratchet_tree_welcome_event(
        &reopened,
        "carol",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &expired_ref,
        now + 2,
    )
    .await;
    deliver_event(&mut bob_reopened, &already_joined_expired).await;
    assert_eq!(
        bob_reopened.expired_ratchet_tree_invites().unwrap().len(),
        1,
        "expired redelivery of an already-joined Welcome must not emit a duplicate notice"
    );

    assert!(
        bob_reopened
            .dismiss_expired_ratchet_tree_invite(&expired_event.id)
            .unwrap()
    );
    assert!(
        bob_reopened
            .expired_ratchet_tree_invites()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_fetch_matrix_never_dials_http_before_eligibility_checks_pass() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let blocked_acc = home.create_account("blocked_sender").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let bob_other_acc = home.create_account("bob_other").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    for id in [
        &alice_acc.account_id_hex,
        &blocked_acc.account_id_hex,
        &bob_acc.account_id_hex,
        &bob_other_acc.account_id_hex,
    ] {
        remember_test_member_inbox(&app, id, RELAY);
    }

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    let mut bob_other = crate::client::boxed(|| app.client("bob_other"))
        .await
        .unwrap();
    let bob_other_kp = publish_kp_with_source(&mut bob_other, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("r9-zero-dial", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");

    let now = unix_now_seconds();
    let alice_storage = app.account_storage("alice").unwrap();

    // 1. Other device KeyPackage
    let other_art = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_other_kp],
        &blossom,
        now + 86_400,
    );
    let other_dev_event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &other_art.welcome_bytes,
        &bob_other_kp,
        &other_art.reference,
        now,
    )
    .await;
    bob.sign_in_schedule = Default::default();
    crate::client::boxed(|| bob.drive_sign_ins()).await;
    deliver_event(&mut bob, &other_dev_event).await;
    assert!(app.inner.sign_in_nudges.peek(&bob_acc.account_id_hex));

    // Real commit for bob_kp used across unsupported / bad-url / cap / blocked tests
    let art = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp],
        &blossom,
        now + 86_400,
    );

    // 2. Unsupported locator kind only
    let unsupported_ref = RatchetTreeReference {
        locators: vec![RatchetTreeLocator {
            kind: "ipfs-v1".into(),
            value: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi".into(),
        }],
        ..art.reference.clone()
    };
    let ev_unsupported = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &art.welcome_bytes,
        &bob_kp,
        &unsupported_ref,
        now,
    )
    .await;
    deliver_event(&mut bob, &ev_unsupported).await;

    // 3. Non-canonical (.bin / wrong hash) & unsafe (plain HTTP non-loopback) Blossom URLs
    let noncanon_ref = RatchetTreeReference {
        locators: vec![
            RatchetTreeLocator {
                kind: "blossom-v1".into(),
                value: format!("{}/{}.bin", blossom.base_url, hex::encode(art.blob_sha256)),
            },
            RatchetTreeLocator {
                kind: "blossom-v1".into(),
                value: format!("{}/{}", blossom.base_url, hex::encode([0x11; 32])),
            },
            RatchetTreeLocator {
                kind: "blossom-v1".into(),
                value: format!("http://10.0.0.1:8080/{}", hex::encode(art.blob_sha256)),
            },
        ],
        ..art.reference.clone()
    };
    let ev_noncanon = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &art.welcome_bytes,
        &bob_kp,
        &noncanon_ref,
        now,
    )
    .await;
    deliver_event(&mut bob, &ev_noncanon).await;

    // 4. Declared blob_size above local max_blob_size_bytes cap -> zero dials, zero expired notice
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_blob_size_bytes: art.reference.blob_size.saturating_sub(1),
        ..RatchetTreeFetchBudgets::default()
    });
    let ev_oversized_cap = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &art.welcome_bytes,
        &bob_kp,
        &art.reference,
        now,
    )
    .await;
    deliver_event(&mut bob, &ev_oversized_cap).await;
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets::default());

    // 5. Blocked sender (initial + blocked while held)
    crate::client::boxed(|| app.set_user_blocked("bob", &blocked_acc.account_id_hex, true))
        .await
        .unwrap();
    let ev_blocked_initial = seal_ratchet_tree_welcome_event(
        &app,
        "blocked_sender",
        &bob_acc.account_id_hex,
        &art.welcome_bytes,
        &bob_kp,
        &art.reference,
        now,
    )
    .await;
    deliver_event(&mut bob, &ev_blocked_initial).await;

    // Held from Alice first, then Alice is blocked while held before fetch runs
    let ev_held_then_blocked = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &art.welcome_bytes,
        &bob_kp,
        &art.reference,
        now,
    )
    .await;
    deliver_event(&mut bob, &ev_held_then_blocked).await;
    crate::client::boxed(|| app.set_user_blocked("bob", &alice_acc.account_id_hex, true))
        .await
        .unwrap();

    // Also verify dual-source Welcome (inline tree + ratchet_tree tag) refuses pre-fetch with 0 dials and marks wrapper only.
    let dual_group_id = alice
        .create_group("r9-dual-source", &[])
        .await
        .unwrap()
        .operation
        .expect("dual group created");
    let mut bob_inline_storage_mls = MlsGroup::load(
        alice_storage.mls_storage(),
        &openmls::group::GroupId::from_slice(dual_group_id.as_slice()),
    )
    .unwrap()
    .unwrap();
    let crypto_inline = new_crypto();
    let provider_inline = EngineOpenMlsProvider::<SqliteAccountStorage>::new(
        &crypto_inline,
        alice_storage.mls_storage(),
    );
    let own_sig_inline = bob_inline_storage_mls
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let signer_inline = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &own_sig_inline,
        bob_inline_storage_mls.ciphersuite().signature_algorithm(),
    )
    .unwrap();
    let signer_ref_inline = signer_inline.signer(provider_inline.crypto());
    let MlsMessageBodyIn::KeyPackage(bob_kp_inline_msg) =
        MlsMessageIn::tls_deserialize_exact(bob_kp.bytes())
            .unwrap()
            .extract()
    else {
        panic!("expected KeyPackage");
    };
    let bob_kp_validated = bob_kp_inline_msg
        .validate(provider_inline.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let staged_inline = bob_inline_storage_mls
        .commit_builder()
        .propose_adds([bob_kp_validated])
        .force_self_update(true)
        .load_psks(provider_inline.storage())
        .unwrap()
        .use_ratchet_tree_extension(true)
        .build(provider_inline.crypto(), &signer_ref_inline, |_| true)
        .unwrap()
        .stage_commit(&provider_inline)
        .unwrap();
    let dual_welcome_bytes = staged_inline
        .to_welcome_msg()
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    bob_inline_storage_mls
        .clear_pending_commit(provider_inline.storage())
        .unwrap();
    let ev_dual_source = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &dual_welcome_bytes,
        &bob_kp,
        &art.reference,
        now + 1,
    )
    .await;
    deliver_event(&mut bob, &ev_dual_source).await;

    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 0);
    assert_eq!(
        blossom.total_reads(),
        0,
        "pre-fetch ineligible deliveries must perform zero HTTP dials"
    );
    assert!(
        app.account_storage("bob")
            .unwrap()
            .has_ingress_dedup_marker(&MessageId::new(hex::decode(&ev_dual_source.id).unwrap()))
            .unwrap()
    );
    assert!(bob.expired_ratchet_tree_invites().unwrap().is_empty());
    assert!(has_live_key_package(&app, "bob", &bob_kp));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r10_held_and_download_budgets_bound_resources_and_evict_oldest_first() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let s1 = home.create_account("sender1").unwrap();
    let s2 = home.create_account("sender2").unwrap();
    let s3 = home.create_account("sender3").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    for id in [
        &s1.account_id_hex,
        &s2.account_id_hex,
        &s3.account_id_hex,
        &bob_acc.account_id_hex,
    ] {
        remember_test_member_inbox(&app, id, RELAY);
    }

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_held_per_sender: 1,
        max_held_per_account: 2,
        max_hold_from_receipt_secs: 600,
        max_download_bytes_window: 500,
        max_sender_download_bytes_window: 500,
        download_window_secs: 3600,
        ..RatchetTreeFetchBudgets::default()
    });

    let mut alice = crate::client::boxed(|| app.client("sender1"))
        .await
        .unwrap();
    let g1 = alice
        .create_group("b1", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g2 = alice
        .create_group("b2", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let now = unix_now_seconds();
    let s1_storage = app.account_storage("sender1").unwrap();
    let art1 = commit_treeless_add(&s1_storage, &g1, &[&bob_kp], &blossom, now + 86_400);
    let art2 = commit_treeless_add(&s1_storage, &g2, &[&bob_kp], &blossom, now + 86_400);

    // Per-sender cap = 1: s1 second delivery evicts s1 first delivery.
    let s1_e1 = seal_ratchet_tree_welcome_event(
        &app,
        "sender1",
        &bob_acc.account_id_hex,
        &art1.welcome_bytes,
        &bob_kp,
        &art1.reference,
        now,
    )
    .await;
    let s1_e2 = seal_ratchet_tree_welcome_event(
        &app,
        "sender1",
        &bob_acc.account_id_hex,
        &art2.welcome_bytes,
        &bob_kp,
        &art2.reference,
        now + 1,
    )
    .await;
    deliver_event(&mut bob, &s1_e1).await;
    deliver_event(&mut bob, &s1_e2).await;

    let bob_store = app.account_storage("bob").unwrap().app_storage();
    let held = bob_store.list_held_ratchet_tree_welcomes().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].delivery_id_hex, s1_e2.id);

    // Backdate s1_e1's received_at so s2 becomes newer, then s3 evicts oldest per account.
    bob_store
        .delete_held_ratchet_tree_welcome(&s1_e2.id)
        .unwrap();
    deliver_event(&mut bob, &s1_e1).await;
    let mut s1_row = bob_store
        .get_held_ratchet_tree_welcome(&s1_e1.id)
        .unwrap()
        .expect("s1_e1 held");
    s1_row.received_at = s1_row.received_at.saturating_sub(10);
    bob_store
        .delete_held_ratchet_tree_welcome(&s1_e1.id)
        .unwrap();
    bob_store
        .upsert_held_ratchet_tree_welcome(&s1_row, 1, 2)
        .unwrap();

    let s2_e = seal_ratchet_tree_welcome_event(
        &app,
        "sender2",
        &bob_acc.account_id_hex,
        &art2.welcome_bytes,
        &bob_kp,
        &art2.reference,
        now + 2,
    )
    .await;
    deliver_event(&mut bob, &s2_e).await;
    let s3_e = seal_ratchet_tree_welcome_event(
        &app,
        "sender3",
        &bob_acc.account_id_hex,
        &art2.welcome_bytes,
        &bob_kp,
        &art2.reference,
        now + 3,
    )
    .await;
    deliver_event(&mut bob, &s3_e).await;

    let held_after_account_cap: Vec<_> = bob_store
        .list_held_ratchet_tree_welcomes()
        .unwrap()
        .into_iter()
        .map(|row| row.delivery_id_hex)
        .collect();
    assert_eq!(held_after_account_cap.len(), 2);
    assert!(!held_after_account_cap.contains(&s1_e1.id));
    assert!(held_after_account_cap.contains(&s2_e.id));
    assert!(held_after_account_cap.contains(&s3_e.id));

    // Download-bytes budget deferral: art2.blob_size > 500 or spending budget once blocks dial.
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_held_per_sender: 8,
        max_held_per_account: 64,
        max_download_bytes_window: u64::from(art2.reference.blob_size),
        max_sender_download_bytes_window: u64::from(art2.reference.blob_size),
        ..RatchetTreeFetchBudgets::default()
    });
    // First 404 consumes the window budget (0 bytes downloaded -> doesn't spend, so test with substituted bytes of full blob_size!)
    blossom.set_bytes(&art2.blob_sha256, vec![0x22; art2.blob.len()]);
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    blossom.clear_reads();
    // Force both rows due now; second row (and any further fetch) exceeds download_bytes_window and defers without dialing!
    for id in [&s2_e.id, &s3_e.id] {
        bob_store
            .record_held_ratchet_tree_attempt(id, 0, unix_now_seconds())
            .unwrap();
    }
    assert!(bob.prepare_ratchet_tree_fetch().unwrap().is_none());
    assert_eq!(blossom.total_reads(), 0);
    assert!(
        bob_store
            .held_ratchet_tree_next_due()
            .unwrap()
            .is_some_and(|at| at > unix_now_seconds()),
        "budget-deferred delivery must move next_attempt_at into the future"
    );

    // max_hold_from_receipt_secs drops over-age held row even while available_until is far in future, with 0 notices.
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_hold_from_receipt_secs: 0,
        ..RatchetTreeFetchBudgets::default()
    });
    for id in [&s2_e.id, &s3_e.id] {
        bob_store
            .record_held_ratchet_tree_attempt(id, 0, unix_now_seconds().saturating_sub(2))
            .unwrap();
    }
    app.account_storage("bob")
        .unwrap()
        .app_storage()
        .execute_batch_for_test("UPDATE held_ratchet_tree_welcomes SET received_at = 1")
        .unwrap();
    assert!(bob.prepare_ratchet_tree_fetch().unwrap().is_none());
    assert!(
        bob_store
            .list_held_ratchet_tree_welcomes()
            .unwrap()
            .is_empty()
    );
    assert!(bob.expired_ratchet_tree_invites().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_tree_rejoin_confirm_and_trusted_removal_retry() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp1 = publish_kp_with_source(&mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("rejoin-e2e", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let nostr_group_id = hex::decode(
        app.group("alice", &hex::encode(group_id.as_slice()))
            .unwrap()
            .unwrap()
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap();

    // 1. Bob joins group at initial inline Welcome epoch
    let cursor = relay.published_events.lock().unwrap().len();
    alice
        .invite_members(&group_id, &[bob_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("alice invited bob");
    let inline_events = relay.published_events.lock().unwrap()[cursor..].to_vec();
    for ev in &inline_events {
        if ev.kind == 1059 {
            deliver_event(&mut bob, ev).await;
        }
    }
    assert!(bob.runtime.group_record(&group_id).is_ok());

    // 2. Alice removes Bob behind the scenes (without sending removal) and adds Bob back via external tree.
    let now = unix_now_seconds();
    let bob_kp2 = publish_kp_with_source(&mut bob, &relay).await;
    let alice_storage = app.account_storage("alice").unwrap();
    let _ = commit_remove_member_raw(
        &alice_storage,
        &group_id,
        &nostr_group_id,
        &hex::decode(&bob_acc.account_id_hex).unwrap(),
    );
    let rejoin_art = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp2],
        &blossom,
        now + 86_400,
    );

    // Bad-reference delivery of rejoin Welcome rejects ONLY its wrapper.
    let mut bad_blob = rejoin_art.blob.clone();
    *bad_blob.last_mut().unwrap() ^= 0xff;
    let bad_sha: [u8; 32] = Sha256::digest(&bad_blob).into();
    blossom.set_bytes(&bad_sha, bad_blob.clone());
    let bad_event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &rejoin_art.welcome_bytes,
        &bob_kp2,
        &RatchetTreeReference {
            blob_sha256: bad_sha,
            blob_size: bad_blob.len() as u32,
            locators: vec![blossom.locator(&bad_sha)],
            ..rejoin_art.reference.clone()
        },
        now + 1,
    )
    .await;
    deliver_event(&mut bob, &bad_event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(
        bob.group_recovery_status(&group_id)
            .unwrap()
            .rejoin_invitations
            .is_empty(),
        "bad-reference delivery must not store a bogus rejoin offer"
    );

    // Honest rejoin delivery fetches & stores rejoin offer cleanly.
    blossom.set_bytes(&rejoin_art.blob_sha256, rejoin_art.blob.clone());
    let good_event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &rejoin_art.welcome_bytes,
        &bob_kp2,
        &rejoin_art.reference,
        now + 2,
    )
    .await;
    deliver_event(&mut bob, &good_event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    let offer = bob
        .group_recovery_status(&group_id)
        .unwrap()
        .rejoin_invitations
        .pop()
        .expect("rejoin offer present");

    // Evict cached blob so ConfirmGroupRejoin must take off-worker Blossom fetch through MarmotAppRuntime!
    let bob_store = app.account_storage("bob").unwrap().app_storage();
    bob_store
        .delete_ratchet_tree_blob(&hex::encode(rejoin_art.blob_sha256))
        .unwrap();
    blossom.clear_reads();

    drop(bob);
    drop(alice);
    drop(bob_kp1);

    let runtime = app.runtime();
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let offer_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
    let token = hex::decode(&offer.local_state_token).unwrap();
    let status = runtime
        .confirm_group_rejoin("bob", &offer_id, &token)
        .await
        .expect("confirm_group_rejoin fetches uncached external tree off-worker and joins");
    assert!(status.rejoin_invitations.is_empty());
    assert_eq!(blossom.total_reads(), 1);
    runtime.shutdown().await;

    // Also test expired rejoin offer notice via direct confirm attempt
    let mut bob_removed = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp4 = publish_kp_with_source(&mut bob_removed, &relay).await;
    let _ = commit_remove_member_raw(
        &alice_storage,
        &group_id,
        &nostr_group_id,
        &hex::decode(&bob_acc.account_id_hex).unwrap(),
    );
    let rejoin_art3 = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp4],
        &blossom,
        unix_now_seconds() + 86_400,
    );
    blossom.set_bytes(&rejoin_art3.blob_sha256, rejoin_art3.blob.clone());
    let expired_at = unix_now_seconds().saturating_sub(2);
    let short_event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &rejoin_art3.welcome_bytes,
        &bob_kp4,
        &RatchetTreeReference {
            available_until: expired_at,
            ..rejoin_art3.reference.clone()
        },
        unix_now_seconds() + 4,
    )
    .await;
    bob_removed.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        clock_skew_secs: 600,
        ..RatchetTreeFetchBudgets::default()
    });
    deliver_event(&mut bob_removed, &short_event).await;
    assert_eq!(
        bob_removed
            .drive_ratchet_tree_fetches_for_test()
            .await
            .unwrap(),
        1
    );
    let exp_offer = bob_removed
        .group_recovery_status(&group_id)
        .unwrap()
        .rejoin_invitations
        .pop()
        .expect("rejoin offer stored while inside clock skew");
    bob_store
        .delete_ratchet_tree_blob(&hex::encode(rejoin_art3.blob_sha256))
        .unwrap();
    bob_removed.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        clock_skew_secs: 0,
        ..RatchetTreeFetchBudgets::default()
    });
    let exp_offer_id = MessageId::new(hex::decode(&exp_offer.welcome_id_hex).unwrap());
    let exp_token = hex::decode(&exp_offer.local_state_token).unwrap();
    assert!(
        bob_removed
            .confirm_group_rejoin(&exp_offer_id, &exp_token)
            .await
            .is_err()
    );
    assert!(
        bob_removed
            .group_recovery_status(&group_id)
            .unwrap()
            .rejoin_invitations
            .is_empty(),
        "expired rejoin offer must be retired"
    );
    let notices = bob_removed.expired_ratchet_tree_invites().unwrap();
    assert!(
        notices.iter().any(|n| {
            n.delivery_id_hex == exp_offer.welcome_id_hex
                && n.kind == HeldRatchetTreeWelcomeKind::Rejoin
                && n.transport_sender_hex == alice_acc.account_id_hex
        }),
        "expired rejoin offer must emit a Decision 7 notice"
    );
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_removal_commit_retries_rejoin_via_blossom() {
    use cgka_traits::GroupStorage as _;
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    // Bob accepts the group, yet neither the re-add Welcome nor its automatic
    // rejoin retry may dial a host outside his deployment, even listed first:
    // until its tree arrives, the group a Welcome names is only its sender's
    // claim (mdk#4224).
    let inviters_host = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let _bob_kp1 = publish_kp_with_source(&mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("trusted-removal-rejoin", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let nostr_group_id = hex::decode(
        app.group("alice", &hex::encode(group_id.as_slice()))
            .unwrap()
            .unwrap()
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap();

    let cursor = relay.published_events.lock().unwrap().len();
    alice
        .invite_members(&group_id, &[bob_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("alice invited bob");
    let inline_events = relay.published_events.lock().unwrap()[cursor..].to_vec();
    for ev in &inline_events {
        if ev.kind == 1059 {
            deliver_event(&mut bob, ev).await;
        }
    }
    assert!(bob.runtime.group_record(&group_id).is_ok());
    bob.accept_group_invite(&group_id).unwrap();

    let bob_kp3 = publish_kp_with_source(&mut bob, &relay).await;
    let alice_storage = app.account_storage("alice").unwrap();
    let remove_event = commit_remove_member_raw(
        &alice_storage,
        &group_id,
        &nostr_group_id,
        &hex::decode(&bob_acc.account_id_hex).unwrap(),
    );
    let rejoin_art = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp3],
        &blossom,
        unix_now_seconds() + 86_400,
    );
    let rejoin_reference = RatchetTreeReference {
        locators: vec![
            inviters_host.locator(&rejoin_art.blob_sha256),
            blossom.locator(&rejoin_art.blob_sha256),
        ],
        ..rejoin_art.reference.clone()
    };
    let rejoin_event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &rejoin_art.welcome_bytes,
        &bob_kp3,
        &rejoin_reference,
        unix_now_seconds() + 1,
    )
    .await;
    blossom.set_bytes(&rejoin_art.blob_sha256, rejoin_art.blob.clone());
    inviters_host.set_bytes(&rejoin_art.blob_sha256, rejoin_art.blob.clone());
    deliver_event(&mut bob, &rejoin_event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    let bob_acc_store = app.account_storage("bob").unwrap();
    bob_acc_store
        .app_storage()
        .delete_ratchet_tree_blob(&hex::encode(rejoin_art.blob_sha256))
        .unwrap();

    deliver_event(&mut bob, &remove_event).await;
    assert!(bob_acc_store.get_group(&group_id).unwrap().removed);
    drop(bob);
    drop(alice);

    let mut bob_removed = crate::client::boxed(|| app.client("bob")).await.unwrap();
    bob_removed.recover_superseded_invites().await.unwrap();
    assert_eq!(
        bob_removed
            .drive_ratchet_tree_fetches_for_test()
            .await
            .unwrap(),
        1
    );
    let joined_group = bob_acc_store.get_group(&group_id).unwrap();
    assert!(!joined_group.removed);
    assert_eq!(
        inviters_host.total_reads(),
        0,
        "no request reached the host"
    );
}

#[derive(Default)]
struct PrivacyTraceBuffer(Arc<Mutex<Vec<String>>>);

struct PrivacyVisitor<'a>(&'a mut Vec<String>);

impl tracing::field::Visit for PrivacyVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push(format!("{}={value:?}", field.name()));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push(format!("{}={value}", field.name()));
    }
}

impl tracing::Subscriber for PrivacyTraceBuffer {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("marmot_app")
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut lines = Vec::new();
        event.record(&mut PrivacyVisitor(&mut lines));
        self.0
            .lock()
            .unwrap()
            .push(format!("{} {}", event.metadata().target(), lines.join(" ")));
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ratchet_tree_receive_tracing_emits_no_secrets_urls_or_identifiers() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("privacy-trace", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let now = unix_now_seconds();
    let alice_storage = app.account_storage("alice").unwrap();
    let artifacts = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp],
        &blossom,
        now + 86_400,
    );
    blossom.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    let buf = Arc::<Mutex<Vec<String>>>::default();
    let subscriber = PrivacyTraceBuffer(buf.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    deliver_event(&mut bob, &event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    drop(_guard);

    let captured = buf.lock().unwrap().join("\n");
    let sensitive = [
        hex::encode(artifacts.tree_key.as_bytes()),
        hex::encode(artifacts.blob_sha256),
        blossom.base_url.clone(),
        alice_acc.account_id_hex,
        bob_acc.account_id_hex,
        hex::encode(group_id.as_slice()),
        event.id,
    ];
    for needle in sensitive {
        assert!(
            !captured.contains(&needle),
            "tracing log leaked sensitive value `{needle}` in:\n{captured}"
        );
    }
}

#[cfg(feature = "test-policy-overrides")]
mod sibling_v4 {
    use super::*;
    use crate::tests::device_group::{deliver_all, tagging_devices_with_chats};
    use cgka_traits::app_components::DeviceSlotId;
    use cgka_traits::engine::ForwardedInvitation;
    use marmot_session::{KIND_SIBLING_WELCOME, SiblingWelcome};

    fn slot_of(client: &AppClient) -> DeviceSlotId {
        let slot_hex = client
            .key_package_maintenance_status()
            .unwrap()
            .unwrap()
            .stable_slot_id;
        hex::decode(slot_hex).unwrap().try_into().unwrap()
    }

    fn take_phone_private_kp(laptop: &AppClient, phone_slot: &DeviceSlotId) -> KeyPackage {
        let storage = laptop
            .app
            .account_storage(&laptop.state.label)
            .unwrap()
            .app_storage();
        // One in the suite the laptop's chats found at, `0x0020` on the
        // shipped default.
        let suite =
            marmot_session::preferred_ciphersuite_ids(&laptop.runtime.supported_ciphersuite_ids())
                [0];
        let record = storage
            .received_private_key_packages_from(&hex::encode(phone_slot), unix_now_seconds())
            .unwrap()
            .into_iter()
            .find(|record| {
                marmot_session::private_key_package_ciphersuite_id(&record.key_package)
                    == Some(suite)
            })
            .expect("laptop holds private KP from phone");
        assert!(
            storage
                .take_received_private_key_package_exact(&record, unix_now_seconds())
                .unwrap()
        );
        AppClient::received_private_key_package(&record)
    }

    fn has_issued_private_kp(phone: &AppClient, kp_ref: &[u8]) -> bool {
        phone
            .runtime
            .issued_private_key_packages()
            .unwrap()
            .iter()
            .any(|record| record.key_package_ref == kp_ref)
    }

    fn make_sibling_v4_welcome(
        laptop_app: &MarmotApp,
        chat: &GroupId,
        laptop_slot: DeviceSlotId,
        phone_slot: DeviceSlotId,
        private_kp: &KeyPackage,
        blossom: &TestBlossomServer,
        available_until: u64,
    ) -> (SiblingWelcome, TreelessCommitArtifacts, Vec<u8>) {
        let laptop_storage = laptop_app.account_storage("alice").unwrap();
        let mut art = commit_treeless_add(
            &laptop_storage,
            chat,
            &[private_kp],
            blossom,
            available_until,
        );
        art.reference.available_until = available_until;
        let kp_ref = cgka_engine::private_key_package_metadata(private_kp)
            .unwrap()
            .key_package_ref_hex;
        let kp_ref_bytes = hex::decode(kp_ref).unwrap();
        let welcome = SiblingWelcome {
            from: laptop_slot,
            to: phone_slot,
            invitation_generation: Some([1; 32]),
            forwarded: ForwardedInvitation {
                inviter: None,
                confirmed: false,
            },
            key_package_ref: kp_ref_bytes.clone(),
            welcome: art.welcome_bytes.clone(),
            relays: vec![RELAY.into()],
            ratchet_tree: Some(art.reference.clone()),
        };
        (welcome, art, kp_ref_bytes)
    }

    async fn send_v4(client: &mut AppClient, dg: &GroupId, welcome: &SiblingWelcome) {
        let encoded = BASE64_STANDARD.encode(welcome.encode().unwrap());
        assert!(
            crate::client::boxed(|| {
                client.send_device_group_message(dg, KIND_SIBLING_WELCOME, encoded)
            })
            .await
            .unwrap()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sibling_welcome_v4_happy_path_and_missing_blob_retry_join_via_blossom() {
        let (mut devices, dg, [chat]) = tagging_devices_with_chats::<1>().await;
        crate::client::boxed(|| devices.phone.run_due_maintenance())
            .await
            .unwrap();
        deliver_all(&mut devices.laptop, &devices.relay).await;
        let laptop_slot = slot_of(&devices.laptop);
        let phone_slot = slot_of(&devices.phone);
        let priv_kp = take_phone_private_kp(&devices.laptop, &phone_slot);
        let blossom = TestBlossomServer::start();

        let (v4, art, kp_ref) = make_sibling_v4_welcome(
            &devices.laptop_app,
            &chat,
            laptop_slot,
            phone_slot,
            &priv_kp,
            &blossom,
            unix_now_seconds() + 86_400,
        );
        send_v4(&mut devices.laptop, &dg, &v4).await;
        deliver_all(&mut devices.phone, &devices.relay).await;
        crate::client::boxed(|| devices.phone.run_due_maintenance())
            .await
            .unwrap();

        // 404 holds SiblingWelcomeV4 in held_ratchet_tree_welcomes without consuming private KP
        assert_eq!(
            devices
                .phone
                .drive_ratchet_tree_fetches_for_test()
                .await
                .unwrap(),
            1
        );
        assert!(has_issued_private_kp(&devices.phone, &kp_ref));
        assert!(devices.phone.state_group_record(&chat).is_none());

        // Upload blob and make row due -> phone joins chat cleanly
        blossom.set_bytes(&art.blob_sha256, art.blob.clone());
        let phone_app_store = devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage();
        let held = phone_app_store.list_held_ratchet_tree_welcomes().unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].kind, HeldRatchetTreeWelcomeKind::Sibling);
        phone_app_store
            .record_held_ratchet_tree_attempt(&held[0].delivery_id_hex, 0, unix_now_seconds())
            .unwrap();
        assert_eq!(
            devices
                .phone
                .drive_ratchet_tree_fetches_for_test()
                .await
                .unwrap(),
            1
        );
        assert!(!has_issued_private_kp(&devices.phone, &kp_ref));
        assert!(devices.phone.state_group_record(&chat).is_some());
        assert!(
            phone_app_store
                .list_held_ratchet_tree_welcomes()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sibling_welcome_v4_expired_records_slot_notice_and_withdrawn_carrier_discards_without_dial()
     {
        let (mut devices, dg, [chat1, chat2]) = tagging_devices_with_chats::<2>().await;
        crate::client::boxed(|| devices.phone.run_due_maintenance())
            .await
            .unwrap();
        deliver_all(&mut devices.laptop, &devices.relay).await;
        let laptop_slot = slot_of(&devices.laptop);
        let phone_slot = slot_of(&devices.phone);
        let blossom = TestBlossomServer::start();

        // 1. Expired SiblingWelcomeV4 discards with zero dials, leaves private KP intact, and records notice naming sender_slot_hex.
        let priv_kp_exp = take_phone_private_kp(&devices.laptop, &phone_slot);
        let (v4_expired, _, kp_ref_exp) = make_sibling_v4_welcome(
            &devices.laptop_app,
            &chat1,
            laptop_slot,
            phone_slot,
            &priv_kp_exp,
            &blossom,
            unix_now_seconds().saturating_sub(1_000),
        );
        send_v4(&mut devices.laptop, &dg, &v4_expired).await;
        deliver_all(&mut devices.phone, &devices.relay).await;
        crate::client::boxed(|| devices.phone.run_due_maintenance())
            .await
            .unwrap();

        assert_eq!(blossom.total_reads(), 0);
        assert!(has_issued_private_kp(&devices.phone, &kp_ref_exp));
        assert!(devices.phone.state_group_record(&chat1).is_none());
        let notices = devices.phone.expired_ratchet_tree_invites().unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].kind, HeldRatchetTreeWelcomeKind::Sibling);
        assert_eq!(notices[0].transport_sender_hex, hex::encode(laptop_slot));
        assert!(
            devices
                .phone
                .dismiss_expired_ratchet_tree_invite(&notices[0].delivery_id_hex)
                .unwrap()
        );

        // 2. Withdrawn carrying kind-461 discards held v4 without dialing HTTP or emitting an expired notice.
        let priv_kp_withdrawn = take_phone_private_kp(&devices.laptop, &phone_slot);
        let (v4_held, _, kp_ref_withdrawn) = make_sibling_v4_welcome(
            &devices.laptop_app,
            &chat2,
            laptop_slot,
            phone_slot,
            &priv_kp_withdrawn,
            &blossom,
            unix_now_seconds() + 86_400,
        );
        send_v4(&mut devices.laptop, &dg, &v4_held).await;
        deliver_all(&mut devices.phone, &devices.relay).await;
        crate::client::boxed(|| devices.phone.run_due_maintenance())
            .await
            .unwrap();
        blossom.clear_reads();

        let phone_acc_store = devices.phone_app.account_storage("alice").unwrap();
        let phone_app_store = phone_acc_store.app_storage();
        let held = phone_app_store.list_held_ratchet_tree_welcomes().unwrap();
        assert_eq!(held.len(), 1);
        let carrier_id = MessageId::new(hex::decode(&held[0].delivery_id_hex).unwrap());
        let mut carrier = phone_acc_store.get_message(&carrier_id).unwrap();
        carrier.state = cgka_traits::message::MessageState::EpochInvalidated;
        phone_acc_store.put_message(&carrier).unwrap();

        assert_eq!(
            devices
                .phone
                .drive_ratchet_tree_fetches_for_test()
                .await
                .unwrap(),
            0
        );
        assert_eq!(blossom.total_reads(), 0);
        assert!(has_issued_private_kp(&devices.phone, &kp_ref_withdrawn));
        assert!(
            phone_app_store
                .list_held_ratchet_tree_welcomes()
                .unwrap()
                .is_empty()
        );
        assert!(
            devices
                .phone
                .expired_ratchet_tree_invites()
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_budget_reserves_concurrently_and_caps_multi_locator_attempts() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let _ = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let [b1, b2, b3, b4] = std::array::from_fn(|_| TestBlossomServer::start());
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom, &b1, &b2, &b3, &b4]);

    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp1 = insert_non_last_resort_kp(&app, "bob", &mut bob, &relay).await;
    let bob_kp2 = insert_non_last_resort_kp(&app, "bob", &mut bob, &relay).await;
    let bob_kp3 = insert_non_last_resort_kp(&app, "bob", &mut bob, &relay).await;

    let alice_storage = app.account_storage("alice").unwrap();
    let g1 = alice
        .create_group("budget-1", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g2 = alice
        .create_group("budget-2", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let g3 = alice
        .create_group("budget-3", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    let exp = unix_now_seconds() + 86_400;
    let art1 = commit_treeless_add(&alice_storage, &g1, &[&bob_kp1], &blossom, exp);
    let art2 = commit_treeless_add(&alice_storage, &g2, &[&bob_kp2], &blossom, exp);
    let art3 = commit_treeless_add(&alice_storage, &g3, &[&bob_kp3], &blossom, exp);
    assert_eq!(art1.reference.blob_size, art2.reference.blob_size);
    let blob_size = art1.reference.blob_size;

    let ev1 = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &art1.welcome_bytes,
        &bob_kp1,
        &art1.reference,
        unix_now_seconds(),
    )
    .await;
    let ev2 = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &art2.welcome_bytes,
        &bob_kp2,
        &art2.reference,
        unix_now_seconds() + 1,
    )
    .await;
    let id1 = ev1.id.clone();
    let id2 = ev2.id.clone();

    // Part A: With capacity == 1 * blob_size and max_concurrent_fetches = 2,
    // reserving ev1 blocks concurrent admission of ev2.
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_concurrent_fetches: 2,
        max_sender_download_bytes_window: u64::from(blob_size),
        ..RatchetTreeFetchBudgets::default()
    });
    deliver_event(&mut bob, &ev1).await;
    deliver_event(&mut bob, &ev2).await;

    let fetch1 = bob
        .prepare_ratchet_tree_fetch()
        .unwrap()
        .expect("ev1 fits window");
    assert!(
        bob.prepare_ratchet_tree_fetch().unwrap().is_none(),
        "in-flight reservation must block ev2 concurrently"
    );

    // 404 from Blossom consumes 0 bytes, freeing the reservation on reconcile.
    let outcome1 = fetch1.run().await;
    assert!(!bob.finish_ratchet_tree_fetch(outcome1).await);
    let bob_store = app.account_storage("bob").unwrap().app_storage();
    let due_past = unix_now_seconds().saturating_sub(1);
    bob_store
        .record_held_ratchet_tree_attempt(&id2, 0, due_past)
        .unwrap();

    // ev2 is admitted now; serving its blob spends the full window (1 * blob_size).
    blossom.set_bytes(&art2.blob_sha256, art2.blob.clone());
    let fetch2 = bob
        .prepare_ratchet_tree_fetch()
        .unwrap()
        .expect("freed reservation lets ev2 start");
    let outcome2 = fetch2.run().await;
    assert!(bob.finish_ratchet_tree_fetch(outcome2).await);
    bob_store
        .record_held_ratchet_tree_attempt(&id1, 0, due_past)
        .unwrap();
    assert!(
        bob.prepare_ratchet_tree_fetch().unwrap().is_none(),
        "spent window keeps ev1 deferred"
    );
    bob_store.delete_held_ratchet_tree_welcome(&id1).unwrap();

    // Part B: 4 locators where locators 1..=3 serve corrupt blob_size bytes and
    // locator 4 serves the valid blob. Budget == 2 * blob_size halts after 2 locators.
    let corrupt = vec![0xAA; art3.blob.len()];
    b1.set_bytes(&art3.blob_sha256, corrupt.clone());
    b2.set_bytes(&art3.blob_sha256, corrupt.clone());
    b3.set_bytes(&art3.blob_sha256, corrupt);
    b4.set_bytes(&art3.blob_sha256, art3.blob.clone());
    let multi_ref = RatchetTreeReference {
        locators: vec![
            b1.locator(&art3.blob_sha256),
            b2.locator(&art3.blob_sha256),
            b3.locator(&art3.blob_sha256),
            b4.locator(&art3.blob_sha256),
        ],
        ..art3.reference.clone()
    };
    let ev3 = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &art3.welcome_bytes,
        &bob_kp3,
        &multi_ref,
        unix_now_seconds() + 2,
    )
    .await;
    let id3 = ev3.id.clone();

    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_sender_download_bytes_window: u64::from(art3.reference.blob_size) * 3,
        max_download_bytes_window: u64::from(art3.reference.blob_size) * 10,
        ..RatchetTreeFetchBudgets::default()
    });
    deliver_event(&mut bob, &ev3).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert_eq!(b1.total_reads(), 1);
    assert_eq!(b2.total_reads(), 1);
    assert_eq!(
        b3.total_reads(),
        0,
        "multi-locator budget must cap locator 3"
    );
    assert_eq!(
        b4.total_reads(),
        0,
        "multi-locator budget must cap locator 4"
    );
    assert!(bob.state_group_record(&g3).is_none());

    // Raising budget to 7 * blob_size (4 * remaining after 3 spent) lets locator 4 succeed.
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_sender_download_bytes_window: u64::from(art3.reference.blob_size) * 7,
        max_download_bytes_window: u64::from(art3.reference.blob_size) * 10,
        ..RatchetTreeFetchBudgets::default()
    });
    bob_store
        .record_held_ratchet_tree_attempt(&id3, 0, due_past)
        .unwrap();
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert_eq!(b3.total_reads(), 1);
    assert_eq!(b4.total_reads(), 1);
    assert!(bob.state_group_record(&g3).is_some());
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejoin_retry_succeeds_without_blob_cache() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let _alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);

    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let alice_storage = app.account_storage("alice").unwrap();

    // Disable the encrypted blob cache to prove direct Rejoin tree pass-through.
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_cached_blobs_bytes: 0,
        ..RatchetTreeFetchBudgets::default()
    });
    let bob_kp1 = publish_kp_with_source(&mut bob, &relay).await;
    let group_id = alice
        .create_group("rejoin-uncached", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let nostr_group_id = hex::decode(
        alice
            .state_group_record(&group_id)
            .unwrap()
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap();
    let join1 = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp1],
        &blossom,
        unix_now_seconds() + 86_400,
    );
    blossom.set_bytes(&join1.blob_sha256, join1.blob.clone());
    let ev1 = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &join1.welcome_bytes,
        &bob_kp1,
        &join1.reference,
        unix_now_seconds(),
    )
    .await;
    deliver_event(&mut bob, &ev1).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(bob.state_group_record(&group_id).is_some());

    // Remove Bob from Alice's copy only (Bob still active -> incoming invite becomes rejoin offer).
    let bob_kp2 = publish_kp_with_source(&mut bob, &relay).await;
    let removal_event = commit_remove_member_raw(
        &alice_storage,
        &group_id,
        &nostr_group_id,
        &hex::decode(&bob_acc.account_id_hex).unwrap(),
    );
    let rejoin_art = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp2],
        &blossom,
        unix_now_seconds() + 86_400,
    );
    blossom.set_bytes(&rejoin_art.blob_sha256, rejoin_art.blob.clone());
    let ev2 = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &rejoin_art.welcome_bytes,
        &bob_kp2,
        &rejoin_art.reference,
        unix_now_seconds() + 1,
    )
    .await;
    deliver_event(&mut bob, &ev2).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    let offer = bob
        .group_recovery_status(&group_id)
        .unwrap()
        .rejoin_invitations
        .pop()
        .expect("rejoin offer stored");
    let _offer_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());

    // Deliver the removal commit so trusted removal queues the Rejoin hold.
    deliver_event(&mut bob, &removal_event).await;
    assert!(bob.runtime.group_record(&group_id).unwrap().removed);
    bob.recover_superseded_invites().await.unwrap();
    let bob_store = app.account_storage("bob").unwrap().app_storage();
    assert!(
        bob_store
            .get_ratchet_tree_blob(&hex::encode(rejoin_art.blob_sha256), unix_now_seconds())
            .unwrap()
            .is_none(),
        "blob cache stays empty with max_cached_blobs_bytes = 0"
    );
    // Drive the held Rejoin fetch; direct tree_bytes pass-through must complete the rejoin
    // even with max_cached_blobs_bytes = 0.
    blossom.clear_reads();
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert_eq!(blossom.total_reads(), 1);
    assert!(
        bob.group_recovery_status(&group_id)
            .unwrap()
            .rejoin_invitations
            .is_empty()
    );
    if bob
        .state
        .groups
        .get(&group_id)
        .is_some_and(|group| group.pending_confirmation)
    {
        bob.accept_group_invite(&group_id).unwrap();
    }
    assert!(
        bob.send(&group_id, b"after-uncached-rejoin").await.is_ok(),
        "direct tree_bytes pass-through must complete rejoin without blob cache"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_rejoin_startup_hydration_defers_and_retire_errors_are_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);

    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let alice_storage = app.account_storage("alice").unwrap();

    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_cached_blobs_bytes: 0,
        ..RatchetTreeFetchBudgets::default()
    });
    let bob_kp1 = publish_kp_with_source(&mut bob, &relay).await;
    let group_id = alice
        .create_group("rejoin-hydration-cap", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let nostr_group_id = hex::decode(
        alice
            .state_group_record(&group_id)
            .unwrap()
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap();
    let join1 = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp1],
        &blossom,
        unix_now_seconds() + 86_400,
    );
    blossom.set_bytes(&join1.blob_sha256, join1.blob.clone());
    let ev1 = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &join1.welcome_bytes,
        &bob_kp1,
        &join1.reference,
        unix_now_seconds(),
    )
    .await;
    deliver_event(&mut bob, &ev1).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(bob.state_group_record(&group_id).is_some());

    // Advance Alice behind Bob's back so an external-tree Welcome becomes a rejoin offer.
    let bob_kp2 = publish_kp_with_source(&mut bob, &relay).await;
    let _ = commit_remove_member_raw(
        &alice_storage,
        &group_id,
        &nostr_group_id,
        &hex::decode(&bob_acc.account_id_hex).unwrap(),
    );
    let rejoin_art = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp2],
        &blossom,
        unix_now_seconds() + 86_400,
    );
    blossom.set_bytes(&rejoin_art.blob_sha256, rejoin_art.blob.clone());
    let ev2 = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &rejoin_art.welcome_bytes,
        &bob_kp2,
        &rejoin_art.reference,
        unix_now_seconds() + 1,
    )
    .await;
    deliver_event(&mut bob, &ev2).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    let offer = bob
        .group_recovery_status(&group_id)
        .unwrap()
        .rejoin_invitations
        .pop()
        .expect("rejoin offer stored");
    let offer_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
    let token = hex::decode(&offer.local_state_token).unwrap();

    // Startup hydration must defer external uncached confirm_group_rejoin without dialing HTTP.
    blossom.clear_reads();
    let deferred =
        crate::runtime::account_worker::startup_hydration_confirm_rejoin_defers_for_test(
            &mut bob, &offer_id, &token,
        )
        .await;
    assert!(
        deferred,
        "startup hydration must defer external-tree confirm_group_rejoin instead of fetching on worker"
    );
    assert_eq!(blossom.total_reads(), 0);

    // Local size cap refusal on prepare_confirm_group_rejoin_step returns BlobStore (not InvalidWelcome),
    // retires the offer without recording an expired notice, and MarmotApp notice APIs work end-to-end.
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_blob_size_bytes: 64,
        ..RatchetTreeFetchBudgets::default()
    });
    match bob
        .prepare_confirm_group_rejoin_step(&offer_id, &token)
        .await
    {
        Ok(crate::client::ConfirmRejoinStep::Immediate(Err(AppError::BlobStore(msg)))) => {
            assert!(msg.contains("size limit"), "{msg}");
        }
        other => panic!(
            "expected Immediate(Err(BlobStore)) for oversized confirm blob, got {}",
            match other {
                Ok(crate::client::ConfirmRejoinStep::NeedsFetch(_)) => "NeedsFetch".to_owned(),
                Ok(crate::client::ConfirmRejoinStep::Immediate(res)) =>
                    format!("Immediate({res:?})"),
                Err(e) => format!("Err({e:?})"),
            }
        ),
    }
    assert!(app.expired_ratchet_tree_invites("bob").unwrap().is_empty());

    // Also verify MarmotApp pure-Rust expired notice accessors directly (outside 300s clock skew).
    let past_exp = unix_now_seconds().saturating_sub(1_000);
    let bob_kp3 = publish_kp_with_source(&mut bob, &relay).await;
    let _ = commit_remove_member_raw(
        &alice_storage,
        &group_id,
        &nostr_group_id,
        &hex::decode(&bob_acc.account_id_hex).unwrap(),
    );
    let rejoin_art2 = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp3],
        &blossom,
        unix_now_seconds() + 86_400,
    );
    let ev_exp = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &rejoin_art2.welcome_bytes,
        &bob_kp3,
        &RatchetTreeReference {
            available_until: past_exp,
            ..rejoin_art2.reference.clone()
        },
        unix_now_seconds() + 3,
    )
    .await;
    deliver_event(&mut bob, &ev_exp).await;
    let notices = app.expired_ratchet_tree_invites("bob").unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].transport_sender_hex, alice_acc.account_id_hex);
    assert!(
        app.dismiss_expired_ratchet_tree_invite("bob", &notices[0].delivery_id_hex)
            .unwrap()
    );
    assert!(app.expired_ratchet_tree_invites("bob").unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skipped_sibling_rows_do_not_starve_external_ratchet_tree_fetches() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // Deliberately leave device_groups disabled so held Sibling rows are skipped.
    let blossom = TestBlossomServer::start();
    let app = MarmotApp::with_relay_and_config(dir.path(), RELAY, loopback_config(&[&blossom]))
        .with_test_relay_client(relay.clone());

    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    let alice_storage = app.account_storage("alice").unwrap();
    let group_id = alice
        .create_group("no-starvation", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let art = commit_treeless_add(
        &alice_storage,
        &group_id,
        &[&bob_kp],
        &blossom,
        unix_now_seconds() + 86_400,
    );
    blossom.set_bytes(&art.blob_sha256, art.blob.clone());

    // Seed 36 due Sibling rows (> DUE_FETCH_SCAN_LIMIT = 32) ahead of the External Welcome.
    let now = unix_now_seconds();
    let bob_store = app.account_storage("bob").unwrap().app_storage();
    for i in 0..36_u64 {
        let id = format!("{:064x}", 1000 + i);
        let payload = serde_json::json!({
            "type": "sibling",
            "message_id_hex": id,
            "content": [4, 1, 2, 3],
            "created_at": now,
            "sender_slot_hex": "aa".repeat(32),
        })
        .to_string();
        bob_store
            .upsert_held_ratchet_tree_welcome(
                &storage_sqlite::HeldRatchetTreeWelcome {
                    delivery_id_hex: id,
                    kind: HeldRatchetTreeWelcomeKind::Sibling,
                    transport_sender_hex: format!("{:064x}", 1 + (i / 8)),
                    blob_sha256_hex: "cc".repeat(32),
                    blob_size: 128,
                    available_until: now + 86_400,
                    received_at: now - 100 + i,
                    next_attempt_at: now - 100 + i,
                    attempts: 0,
                    payload_json: payload,
                    awaiting_consent: false,
                },
                8,
                64,
            )
            .unwrap();
    }

    let ev = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &art.welcome_bytes,
        &bob_kp,
        &art.reference,
        now,
    )
    .await;
    deliver_event(&mut bob, &ev).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(bob.state_group_record(&group_id).is_some());

    // All 36 skipped Sibling rows must have been deferred beyond `now` rather than left due.
    assert!(
        bob_store
            .due_held_ratchet_tree_welcomes(now, 64)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_welcome_rejected_before_fetch_settles_wrapper_without_dialing() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let blossom = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[&blossom]);

    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = insert_non_last_resort_kp(&app, "bob", &mut bob, &relay).await;
    let alice_storage = app.account_storage("alice").unwrap();

    // Group 1 holds an external-tree Welcome addressed to Bob's one-time `bob_kp`.
    let g1 = alice
        .create_group("held-pre-reject-ext", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let art_ext = commit_treeless_add(
        &alice_storage,
        &g1,
        &[&bob_kp],
        &blossom,
        unix_now_seconds() + 86_400,
    );
    let ev_ext = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &art_ext.welcome_bytes,
        &bob_kp,
        &art_ext.reference,
        unix_now_seconds(),
    )
    .await;
    deliver_event(&mut bob, &ev_ext).await;
    let bob_store = app.account_storage("bob").unwrap().app_storage();
    assert_eq!(
        bob_store.list_held_ratchet_tree_welcomes().unwrap().len(),
        1
    );

    // Before fetching from Blossom, consume `bob_kp` via an inline Welcome for Group 2.
    let g2 = alice
        .create_group("consume-bob-kp-inline", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let crypto = new_crypto();
    let alice_provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mut mls_g2 = MlsGroup::load(
        alice_provider.storage(),
        &openmls::group::GroupId::from_slice(g2.as_slice()),
    )
    .unwrap()
    .unwrap();
    let own_sig_key = mls_g2
        .own_leaf_node()
        .unwrap()
        .signature_key()
        .as_slice()
        .to_vec();
    let signer = SignatureKeyPair::read(
        alice_storage.mls_storage(),
        &own_sig_key,
        mls_g2.ciphersuite().signature_algorithm(),
    )
    .unwrap();
    let MlsMessageBodyIn::KeyPackage(kp_in) = MlsMessageIn::tls_deserialize_exact(bob_kp.bytes())
        .unwrap()
        .extract()
    else {
        panic!("expected KeyPackage");
    };
    let kp_validated = kp_in
        .validate(alice_provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let staged_inline = mls_g2
        .commit_builder()
        .propose_adds([kp_validated])
        .force_self_update(true)
        .load_psks(alice_provider.storage())
        .unwrap()
        .use_ratchet_tree_extension(true)
        .build(
            alice_provider.crypto(),
            &signer.signer(alice_provider.crypto()),
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice_provider)
        .unwrap();
    let inline_welcome_bytes = staged_inline
        .to_welcome_msg()
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    mls_g2.merge_pending_commit(&alice_provider).unwrap();
    let inline_sealed = seal_welcome_event_with_tags(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &inline_welcome_bytes,
        &bob_kp,
        Vec::new(),
        unix_now_seconds(),
    )
    .await;
    deliver_event(&mut bob, &inline_sealed).await;
    assert!(bob.state_group_record(&g2).is_some());
    assert!(!has_live_key_package(&app, "bob", &bob_kp));

    // Driving held fetches settles `ev_ext`'s delivery wrapper through `settle_non_ready_held_payload`
    // without dialing Blossom (0 HTTP reads) and removes the held row.
    blossom.clear_reads();
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert_eq!(blossom.total_reads(), 0);
    assert!(
        bob_store
            .list_held_ratchet_tree_welcomes()
            .unwrap()
            .is_empty()
    );
    assert!(
        app.account_storage("bob")
            .unwrap()
            .has_ingress_dedup_marker(&MessageId::new(hex::decode(&ev_ext.id).unwrap()))
            .unwrap(),
        "rejected held external delivery must settle its wrapper before deletion"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_host_invite_awaits_consent_survives_restart_and_joins_only_after_explicit_accept()
{
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let inviters_host = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("cross-deployment-chat", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let now = unix_now_seconds();
    let artifacts = commit_treeless_add(
        &app.account_storage("alice").unwrap(),
        &group_id,
        &[&bob_kp],
        &inviters_host,
        now + 86_400,
    );
    let event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    deliver_event(&mut bob, &event).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 0);
    assert_eq!(
        inviters_host.total_reads(),
        0,
        "zero network requests may hit external host before consent"
    );
    assert!(bob.take_pending_external_tree_invites_changed());
    assert!(has_live_key_package(&app, "bob", &bob_kp));

    let pending = bob.pending_external_tree_invites().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].delivery_id_hex, event.id);
    assert_eq!(
        pending[0].transport_sender_hex.as_deref(),
        Some(alice_acc.account_id_hex.as_str())
    );
    assert_eq!(
        pending[0].unverified_group_id_hex.as_deref(),
        Some(hex::encode(group_id.as_slice()).as_str())
    );
    assert_eq!(
        pending[0].unverified_group_name.as_deref(),
        Some("cross-deployment-chat")
    );
    assert_eq!(pending[0].external_hosts.len(), 1);
    assert_eq!(pending[0].external_hosts[0].ascii, "127.0.0.1");
    assert_eq!(pending[0].external_hosts[0].unicode, "127.0.0.1");

    // Restart/rehydration preserves the consent-pending invite and still makes
    // zero network requests to the external host.
    drop(bob);
    drop(alice);
    let reopened = app_at_loopback(&dir, relay.clone(), &[]);
    let mut bob = crate::client::boxed(|| reopened.client("bob"))
        .await
        .unwrap();
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 0);
    assert_eq!(inviters_host.total_reads(), 0);
    let after_restart = bob.pending_external_tree_invites().unwrap();
    assert_eq!(after_restart, pending);

    // Transient failure (404 while blob is unavailable) leaves a clean retryable state.
    let err = bob
        .accept_external_tree_invite(&event.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppError::BlobStore(_)),
        "unexpected error: {err:?}"
    );
    assert_eq!(inviters_host.total_reads(), 1);
    assert!(has_live_key_package(&reopened, "bob", &bob_kp));
    assert_eq!(bob.pending_external_tree_invites().unwrap().len(), 1);

    // Once the external host serves the blob, explicit retry completes the MLS join.
    inviters_host.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let outcome = bob.accept_external_tree_invite(&event.id).await.unwrap();
    assert_eq!(
        outcome,
        crate::ExternalTreeInviteAcceptOutcome::Joined {
            group_id_hex: hex::encode(group_id.as_slice()),
        }
    );
    assert_eq!(inviters_host.total_reads(), 2);
    assert!(bob.pending_external_tree_invites().unwrap().is_empty());
    assert!(bob.take_pending_external_tree_invites_changed());
    let joined = bob.state_group_record(&group_id).expect("group projected");
    assert!(
        joined.pending_confirmation,
        "joined group remains pending confirmation so MLS-authenticated metadata and PQ keys can be reviewed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declining_external_host_invite_cleans_up_without_dialing_or_consuming_key_package() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let inviters_host = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("decline-external", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let now = unix_now_seconds();
    let artifacts = commit_treeless_add(
        &app.account_storage("alice").unwrap(),
        &group_id,
        &[&bob_kp],
        &inviters_host,
        now + 86_400,
    );
    inviters_host.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    deliver_event(&mut bob, &event).await;
    assert_eq!(bob.pending_external_tree_invites().unwrap().len(), 1);
    assert_eq!(inviters_host.total_reads(), 0);
    let _ = bob.take_pending_external_tree_invites_changed();

    assert!(bob.decline_external_tree_invite(&event.id).await.unwrap());
    assert!(bob.take_pending_external_tree_invites_changed());
    assert!(!bob.decline_external_tree_invite(&event.id).await.unwrap());
    assert_eq!(inviters_host.total_reads(), 0);
    assert!(has_live_key_package(&app, "bob", &bob_kp));
    assert!(bob.pending_external_tree_invites().unwrap().is_empty());

    // Redelivery of the same Nostr event does not resurrect the declined invite.
    deliver_event(&mut bob, &event).await;
    assert!(bob.pending_external_tree_invites().unwrap().is_empty());
    assert_eq!(inviters_host.total_reads(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_external_host_invite_retires_without_dialing_and_records_notice() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let inviters_host = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = publish_kp_with_source(&mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("expire-external", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let now = unix_now_seconds();
    let artifacts = commit_treeless_add(
        &app.account_storage("alice").unwrap(),
        &group_id,
        &[&bob_kp],
        &inviters_host,
        now + 86_400,
    );
    inviters_host.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    deliver_event(&mut bob, &event).await;
    assert_eq!(bob.pending_external_tree_invites().unwrap().len(), 1);

    // Expire the held row in SQLite and verify accept retires without dialing.
    app.account_storage("bob")
        .unwrap()
        .execute_batch_for_test("UPDATE held_ratchet_tree_welcomes SET available_until = 1")
        .unwrap();
    let err = bob
        .accept_external_tree_invite(&event.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppError::BlobStore(_)),
        "unexpected error: {err:?}"
    );
    assert_eq!(inviters_host.total_reads(), 0);
    assert!(bob.pending_external_tree_invites().unwrap().is_empty());
    let notices = bob.expired_ratchet_tree_invites().unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].delivery_id_hex, event.id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_external_tree_invite_consent_emits_event_and_joins_off_worker() {
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let alice_acc = AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob_acc = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let inviters_host = TestBlossomServer::start();
    let alice_app = app_at_loopback(&alice_dir, relay.clone(), &[&inviters_host]);
    // Bob's deployment does NOT include `inviters_host`.
    let bob_app = app_at_loopback(&bob_dir, relay.clone(), &[]);
    for target in [&alice_app, &bob_app] {
        remember_test_member_inbox(target, &alice_acc.account_id_hex, RELAY);
        remember_test_member_inbox(target, &bob_acc.account_id_hex, RELAY);
    }

    let mut bob_client = crate::client::boxed(|| bob_app.client("bob"))
        .await
        .unwrap();
    let bob_kp = insert_non_last_resort_kp(&bob_app, "bob", &mut bob_client, &relay).await;
    drop(bob_client);

    let mut alice = crate::client::boxed(|| alice_app.client("alice"))
        .await
        .unwrap();
    let group_id = alice
        .create_group("runtime-consent-group", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    drop(alice);

    let now = unix_now_seconds();
    let artifacts = commit_treeless_add(
        &alice_app.account_storage("alice").unwrap(),
        &group_id,
        &[&bob_kp],
        &inviters_host,
        now + 86_400,
    );
    inviters_host.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let welcome_event = seal_ratchet_tree_welcome_event(
        &alice_app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    let runtime = bob_app.runtime();
    runtime.start().await.unwrap();
    let mut events = runtime.subscribe();
    crate::worker_fences::worker_startup_finished(&runtime, "bob")
        .await
        .unwrap();
    let bob_member_id = MemberId::new(hex::decode(&bob_acc.account_id_hex).unwrap());
    tokio::time::timeout(Duration::from_secs(5), async {
        while relay.inbox_subscription_count(&bob_member_id) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("account inbox subscription exists");

    // Deliver the external-host Welcome over the live relay plane.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let received = runtime
                .shared_services()
                .relay_plane()
                .handle_relay_event_for_test(NostrRelayEvent {
                    endpoint: TransportEndpoint(RELAY.into()),
                    subscription_id: None,
                    event: welcome_event.clone(),
                })
                .await;
            if received.unwrap() > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("welcome delivered to runtime");

    // Wait for `PendingExternalTreeInvitesChanged` and verify 0 HTTP reads.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(MarmotAppEvent::PendingExternalTreeInvitesChanged { .. }) =
                events.recv().await
            {
                break;
            }
        }
    })
    .await
    .expect("PendingExternalTreeInvitesChanged emitted");

    assert_eq!(inviters_host.total_reads(), 0);
    let pending = runtime.pending_external_tree_invites("bob").await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].delivery_id_hex, welcome_event.id);
    assert_eq!(
        pending[0].unverified_group_name.as_deref(),
        Some("runtime-consent-group")
    );
    assert_eq!(inviters_host.total_reads(), 0);

    // Explicit consent runs the off-worker fetch and completes the MLS join.
    let outcome = runtime
        .accept_external_tree_invite("bob", &welcome_event.id)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        crate::ExternalTreeInviteAcceptOutcome::Joined {
            group_id_hex: hex::encode(group_id.as_slice()),
        }
    );
    assert_eq!(inviters_host.total_reads(), 1);
    assert!(
        runtime
            .pending_external_tree_invites("bob")
            .await
            .unwrap()
            .is_empty()
    );
    let group = bob_app
        .group("bob", &hex::encode(group_id.as_slice()))
        .unwrap()
        .expect("group projected");
    assert!(group.pending_confirmation);

    runtime.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocking_inviter_during_in_flight_consent_fetch_aborts_join_without_consuming_key_package()
{
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let inviters_host = TestBlossomServer::start();
    let app = app_at_loopback(&dir, relay.clone(), &[]);
    remember_test_member_inbox(&app, &alice_acc.account_id_hex, RELAY);
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, RELAY);

    let mut bob = crate::client::boxed(|| app.client("bob")).await.unwrap();
    let bob_kp = insert_non_last_resort_kp(&app, "bob", &mut bob, &relay).await;
    let mut alice = crate::client::boxed(|| app.client("alice")).await.unwrap();
    let group_id = alice
        .create_group("block-mid-fetch", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let now = unix_now_seconds();
    let artifacts = commit_treeless_add(
        &app.account_storage("alice").unwrap(),
        &group_id,
        &[&bob_kp],
        &inviters_host,
        now + 86_400,
    );
    inviters_host.set_bytes(&artifacts.blob_sha256, artifacts.blob.clone());
    let event = seal_ratchet_tree_welcome_event(
        &app,
        "alice",
        &bob_acc.account_id_hex,
        &artifacts.welcome_bytes,
        &bob_kp,
        &artifacts.reference,
        now,
    )
    .await;

    deliver_event(&mut bob, &event).await;
    assert_eq!(bob.pending_external_tree_invites().unwrap().len(), 1);

    // Prepare the consent-approved fetch and start HTTP off-worker, then block
    // Alice before finishing the fetch.
    let step = bob
        .prepare_accept_external_tree_invite_step(&event.id)
        .await
        .unwrap();
    let crate::client::AcceptExternalTreeInviteStep::NeedsFetch(fetch) = step else {
        panic!("expected NeedsFetch for external-host invite");
    };
    let mut hold = inviters_host.hold_get(&artifacts.blob_sha256);
    let fetch_task = tokio::spawn(fetch.run());
    hold.entered().await;

    // While HTTP is in flight, double-accept is refused without a second HTTP fetch.
    let dup = bob
        .prepare_accept_external_tree_invite_step(&event.id)
        .await
        .unwrap();
    assert!(matches!(
        dup,
        crate::client::AcceptExternalTreeInviteStep::Immediate(Err(AppError::BlobStore(_)))
    ));

    // Block Alice locally while the fetch is still paused.
    crate::client::boxed(|| app.set_user_blocked("bob", &alice_acc.account_id_hex, true))
        .await
        .unwrap();
    hold.release();

    let (state, fetched) = fetch_task.await.unwrap();
    let err = bob
        .finish_accept_external_tree_invite_step(*state, fetched)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppError::InvalidAppMessagePayload(_)),
        "expected blocked-sender refusal, got {err:?}"
    );
    assert!(
        bob.runtime.group_record(&group_id).is_err(),
        "blocked inviter's Welcome must not join after in-flight fetch"
    );
    assert!(
        has_live_key_package(&app, "bob", &bob_kp),
        "KeyPackage must remain unconsumed when inviter is blocked mid-fetch"
    );
    assert!(bob.pending_external_tree_invites().unwrap().is_empty());
}

//! End-to-end tests for PR 3.2a (`marmot-protocol/mdk#4158`):
//! - `0x8014` (`marmot.transport.nostr.welcome-wrap-key.v1`) KeyPackage extension
//!   advertising, persistence, and atomic co-deletion with `init_key`
//! - standard NIP-59 `kind 442` (`MarmotPqWelcomeV1`) inline and external-tree
//!   Welcome envelopes (`delivery_kind = 1`) with zero external-signer calls
//!   and canonical group relays read from MLS-encrypted `GroupInfo` `0x8004`
//! - `WelcomeReceivePolicy::Transitional` vs `WelcomeReceivePolicy::StrictPqOnly`
//! - post-MLS author block checking (`WelcomeAuthorBlockChecker`)
//! - isolated identity-free held-delivery & download sub-bounds

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cgka_engine::DEFAULT_CIPHERSUITE;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::key_package::key_package_metadata;
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
use cgka_engine::ratchet_tree_blob::{RatchetTreeBlobKey, encrypt_ratchet_tree_blob};
use cgka_traits::app_components::{
    BLOSSOM_LOCATOR_KIND_V1, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
    PRIVATE_USE_APP_COMPONENT_ID_START,
};
use cgka_traits::ratchet_tree_reference::{
    RATCHET_TREE_REFERENCE_VERSION, RatchetTreeLocator, RatchetTreeReference,
};
use cgka_traits::storage::KeyPackageBundleStorage as _;
use cgka_traits::{
    InboxSealer as _, KeyPackage, MemberId, StorageProvider as _, Timestamp, TransportDelivery,
    TransportDeliveryPlane, TransportDeliverySource, TransportEndpoint,
};
use nostr::prelude::{
    Event as NostrEvent, EventBuilder, FinalizeEvent as _, Keys, Kind, PublicKey, Tag,
    Timestamp as NostrTimestamp, UnsignedEvent,
};
use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension};
use openmls::group::MlsGroup;
use openmls::prelude::{
    CredentialWithKey, Extensions, KeyPackage as MlsKeyPackage, MlsMessageBodyIn, MlsMessageIn,
    MlsMessageOut, OpenMlsProvider as _, ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use sha2::{Digest, Sha256};
use storage_sqlite::{
    HeldRatchetTreeWelcomeKind, identity_free_held_partition_key, is_identity_free_held_partition,
};
use tls_codec::{Deserialize as _, Serialize as _};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use transport_nostr_adapter::NostrKeyPackagePublication;
use transport_nostr_peeler::{
    KIND_MARMOT_PQ_WELCOME_RUMOR, MarmotNostrSigner, MarmotSignerError, NostrInboxSealer,
    SignerFuture,
};

use super::*;
use crate::client::ratchet_tree_receive::RatchetTreeFetchBudgets;

#[derive(Debug, Default)]
struct LocalBlossomState {
    blobs: HashMap<String, Vec<u8>>,
    puts: usize,
    gets: Vec<String>,
}

struct LocalBlossomServer {
    base_url: String,
    state: Arc<Mutex<LocalBlossomState>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for LocalBlossomServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

impl LocalBlossomServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(LocalBlossomState::default()));
        let state_bg = Arc::clone(&state);
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let st = Arc::clone(&state_bg);
                        tokio::spawn(serve_local_blossom(stream, st, addr));
                    }
                }
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            state,
            shutdown: Some(tx),
        }
    }

    fn base_url(&self) -> String {
        self.base_url.clone()
    }

    fn locator(&self, sha256: &[u8; 32]) -> RatchetTreeLocator {
        RatchetTreeLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.into(),
            value: format!("{}/{}", self.base_url, hex::encode(sha256)),
        }
    }

    fn set_bytes(&self, sha256: &[u8; 32], bytes: Vec<u8>) {
        self.state
            .lock()
            .unwrap()
            .blobs
            .insert(hex::encode(sha256), bytes);
    }

    fn put_count(&self) -> usize {
        self.state.lock().unwrap().puts
    }

    fn gets_for(&self, sha256: &[u8; 32]) -> usize {
        let hex = hex::encode(sha256);
        self.state
            .lock()
            .unwrap()
            .gets
            .iter()
            .filter(|g| *g == &hex)
            .count()
    }
}

async fn serve_local_blossom(
    mut stream: tokio::net::TcpStream,
    state: Arc<Mutex<LocalBlossomState>>,
    addr: std::net::SocketAddr,
) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
        return;
    };
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(content_len);

    let trimmed = path
        .trim_start_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    match method {
        "PUT" => {
            let sha_hex = hex::encode(Sha256::digest(&body));
            let size = body.len();
            {
                let mut st = state.lock().unwrap();
                st.puts += 1;
                st.blobs.insert(sha_hex.clone(), body);
            }
            let url = format!("http://{addr}/{sha_hex}");
            let json = serde_json::json!({
                "url": url,
                "sha256": sha_hex,
                "size": size,
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
        "HEAD" => {
            let len = state.lock().unwrap().blobs.get(trimmed).map(Vec::len);
            let resp = match len {
                Some(n) => {
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n")
                }
                None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned(),
            };
            let _ = stream.write_all(resp.as_bytes()).await;
        }
        "GET" => {
            let blob = {
                let mut st = state.lock().unwrap();
                st.gets.push(trimmed.to_owned());
                st.blobs.get(trimmed).cloned()
            };
            match blob {
                Some(bytes) => {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&bytes).await;
                }
                None => {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            }
        }
        "DELETE" => {
            state.lock().unwrap().blobs.remove(trimmed);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
        _ => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    }
}

#[derive(Debug, Default)]
struct SignerCounters {
    sign_event_kinds: Mutex<Vec<u16>>,
    nip44_encrypts: AtomicUsize,
    nip44_decrypts: AtomicUsize,
    nip04_encrypts: AtomicUsize,
    nip04_decrypts: AtomicUsize,
}

impl SignerCounters {
    fn reset(&self) {
        self.sign_event_kinds.lock().unwrap().clear();
        self.nip44_encrypts.store(0, Ordering::SeqCst);
        self.nip44_decrypts.store(0, Ordering::SeqCst);
        self.nip04_encrypts.store(0, Ordering::SeqCst);
        self.nip04_decrypts.store(0, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct CountingExternalSigner {
    keys: Keys,
    counters: Arc<SignerCounters>,
}

impl MarmotNostrSigner for CountingExternalSigner {
    fn get_public_key(&self) -> SignerFuture<'_, Result<PublicKey, MarmotSignerError>> {
        MarmotNostrSigner::get_public_key(&self.keys)
    }

    fn sign_event(
        &self,
        unsigned: UnsignedEvent,
    ) -> SignerFuture<'_, Result<NostrEvent, MarmotSignerError>> {
        self.counters
            .sign_event_kinds
            .lock()
            .unwrap()
            .push(unsigned.kind.as_u16());
        MarmotNostrSigner::sign_event(&self.keys, unsigned)
    }

    fn nip04_encrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.counters.nip04_encrypts.fetch_add(1, Ordering::SeqCst);
        MarmotNostrSigner::nip04_encrypt(&self.keys, public_key, content)
    }

    fn nip04_decrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        payload: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.counters.nip04_decrypts.fetch_add(1, Ordering::SeqCst);
        MarmotNostrSigner::nip04_decrypt(&self.keys, public_key, payload)
    }

    fn nip44_encrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.counters.nip44_encrypts.fetch_add(1, Ordering::SeqCst);
        MarmotNostrSigner::nip44_encrypt(&self.keys, public_key, content)
    }

    fn nip44_decrypt<'a>(
        &'a self,
        public_key: &'a PublicKey,
        payload: &'a str,
    ) -> SignerFuture<'a, Result<String, MarmotSignerError>> {
        self.counters.nip44_decrypts.fetch_add(1, Ordering::SeqCst);
        MarmotNostrSigner::nip44_decrypt(&self.keys, public_key, payload)
    }
}

impl AccountIdentityProofSigner for CountingExternalSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        let event = request
            .proof_event()
            .and_then(|ev| ev.finalize(&self.keys).map_err(|err| err.to_string()))?;
        request.signature_from_signed_event(event)
    }
}

fn app_with_shared_plane(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    fetcher: Arc<MemberResolutionDirectoryFetcher>,
    deployment: MarmotDeployment,
    welcome_receive_policy: WelcomeReceivePolicy,
) -> MarmotApp {
    let mut app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_deployment(deployment)
            .with_dev_settlement_quiescence_ms(0)
            .with_device_groups(true)
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true)
            .with_welcome_receive_policy(welcome_receive_policy),
    )
    .with_test_relay_client(relay.clone());
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        Some(Duration::from_secs(120)),
        relay,
        fetcher,
        false,
    );
    app
}

fn sync_directory_from_relay(
    relay: &ScriptedPushRelayClient,
    fetcher: &MemberResolutionDirectoryFetcher,
) {
    let published = relay.published_events.lock().unwrap().clone();
    let mut target = fetcher.events.lock().unwrap();
    let mut existing: HashSet<String> = target.iter().map(|e| e.id.clone()).collect();
    for event in published {
        if matches!(
            event.kind,
            KIND_MARMOT_KEY_PACKAGE | KIND_MARMOT_INBOX_RELAY_LIST | KIND_NIP65_RELAY_LIST
        ) && existing.insert(event.id.clone())
        {
            target.push(event);
        }
    }
}

fn sign_key_package_publication(
    account_id_hex: &str,
    keys: &Keys,
    slot_id: &str,
    kp: KeyPackage,
    created_at: u64,
    inbox_relay: &str,
) -> NostrTransportEvent {
    let metadata = key_package_metadata(&kp).unwrap();
    let unsigned = NostrKeyPackagePublication {
        client_name: None,
        account_id: MemberId::new(hex::decode(account_id_hex).unwrap()),
        key_package: kp,
        key_package_slot_id: slot_id.to_owned(),
        key_package_ref: metadata.key_package_ref_hex,
        mls_ciphersuite: format!("0x{:04x}", metadata.ciphersuite),
        mls_extensions: metadata
            .mls_extensions
            .iter()
            .map(|id| format!("0x{id:04x}"))
            .collect(),
        mls_proposals: metadata
            .mls_proposals
            .iter()
            .map(|id| format!("0x{id:04x}"))
            .collect(),
        app_components: metadata
            .app_components
            .iter()
            .filter(|id| **id >= PRIVATE_USE_APP_COMPONENT_ID_START)
            .map(|id| format!("0x{id:04x}"))
            .collect(),
        publish_endpoints: vec![TransportEndpoint(inbox_relay.to_owned())],
    }
    .to_event_at(created_at)
    .unwrap();
    let signed = EventBuilder::new(
        Kind::from(KIND_MARMOT_KEY_PACKAGE as u16),
        unsigned.content.clone(),
    )
    .tags(
        unsigned
            .tags
            .into_iter()
            .map(Tag::parse)
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
    )
    .custom_created_at(NostrTimestamp::from_secs(created_at))
    .finalize(keys)
    .unwrap();
    NostrTransportEvent::from_nostr_event(&signed).unwrap()
}

fn key_package_ref_bytes(kp: &KeyPackage) -> Vec<u8> {
    let crypto = new_crypto();
    let msg = MlsMessageIn::tls_deserialize_exact(kp.bytes()).unwrap();
    let MlsMessageBodyIn::KeyPackage(mls_kp) = msg.extract() else {
        panic!("expected MLS KeyPackage");
    };
    let validated = mls_kp.validate(&crypto, ProtocolVersion::Mls10).unwrap();
    validated.hash_ref(&crypto).unwrap().as_slice().to_vec()
}

async fn mint_live_single_use_pq_kp(
    client: &mut AppClient,
    storage: &storage_sqlite::SqliteAccountStorage,
) -> KeyPackage {
    let template = client.rotate_key_package().await.unwrap();
    let template_ref = key_package_ref_bytes(&template);
    let mut local_wrap = storage
        .welcome_wrap_key(&template_ref)
        .unwrap()
        .expect("rotated 0x8014 KeyPackage persists wrap_sk");

    let crypto = new_crypto();
    let msg = MlsMessageIn::tls_deserialize_exact(template.bytes()).unwrap();
    let MlsMessageBodyIn::KeyPackage(mls_kp) = msg.extract() else {
        panic!("expected MLS KeyPackage");
    };
    let validated = mls_kp.validate(&crypto, ProtocolVersion::Mls10).unwrap();
    let provider = EngineOpenMlsProvider::<storage_sqlite::SqliteAccountStorage>::new(
        &crypto,
        storage.mls_storage(),
    );
    let signer = SignatureKeyPair::read(
        storage.mls_storage(),
        validated.leaf_node().signature_key().as_slice(),
        validated.ciphersuite().signature_algorithm(),
    )
    .unwrap();
    let raw_0x8014 = validated
        .extensions()
        .app_data_dictionary()
        .and_then(|d| d.dictionary().get(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID))
        .expect("template KP must carry 0x8014 in app_data_dictionary")
        .to_vec();
    let mut single_dict = AppDataDictionary::new();
    single_dict.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, raw_0x8014);
    let non_last_resort_kp_exts = Extensions::single(Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(single_dict),
    ))
    .unwrap();
    let bundle = MlsKeyPackage::builder()
        .key_package_lifetime(*validated.life_time())
        .key_package_extensions(non_last_resort_kp_exts)
        .leaf_node_capabilities(validated.leaf_node().capabilities().clone())
        .leaf_node_extensions(validated.leaf_node().extensions().clone())
        .build(
            validated.ciphersuite(),
            &provider,
            &signer.signer(provider.crypto()),
            CredentialWithKey {
                credential: validated.leaf_node().credential().clone(),
                signature_key: validated.leaf_node().signature_key().clone(),
            },
        )
        .unwrap();
    assert!(
        !bundle.key_package().last_resort(),
        "minted single-use KP must omit ExtensionType::LastResort"
    );
    let single_ref = bundle
        .key_package()
        .hash_ref(provider.crypto())
        .unwrap()
        .as_slice()
        .to_vec();
    storage.delete_welcome_wrap_key(&template_ref).unwrap();
    local_wrap.key_package_ref = single_ref;
    storage.put_welcome_wrap_key(&local_wrap).unwrap();

    let wire = MlsMessageOut::from(bundle.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    KeyPackage::new(wire).with_protocol_profile(cgka_traits::group::ProtocolProfile::Current)
}

fn has_live_key_package(app: &MarmotApp, label: &str, kp_ref: &[u8]) -> bool {
    let storage = app.account_storage(label).unwrap();
    let crypto = new_crypto();
    storage
        .stored_key_package_bundles()
        .unwrap()
        .into_iter()
        .filter_map(|stored| {
            serde_json::from_slice::<openmls::prelude::KeyPackageBundle>(&stored.value).ok()
        })
        .any(|bundle| {
            bundle
                .key_package()
                .hash_ref(&crypto)
                .ok()
                .is_some_and(|r| r.as_slice() == kp_ref)
        })
}

async fn deliver_event_at(
    client: &mut AppClient,
    event: &NostrTransportEvent,
    received_at: Timestamp,
) -> SyncSummary {
    let account = client
        .app
        .account_home()
        .account(&client.state.label)
        .unwrap();
    let plane = if event.kind == 1059 {
        TransportDeliveryPlane::AccountInbox
    } else {
        TransportDeliveryPlane::Group
    };
    client
        .ingest_received_delivery(TransportDelivery {
            account_id: MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
            group_id_hint: None,
            message: event.to_transport_message().unwrap(),
            received_at,
            source: TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        })
        .await
        .unwrap()
}

async fn deliver_new_events(
    client: &mut AppClient,
    relay: &ScriptedPushRelayClient,
    cursor: &mut usize,
) {
    let events = relay.published_events.lock().unwrap().clone();
    let account = client
        .app
        .account_home()
        .account(&client.state.label)
        .unwrap();
    let now = Timestamp(unix_now_seconds());
    for event in &events[*cursor..] {
        let should_deliver = match event.kind {
            1059 => event.tags.iter().any(|tag| {
                tag.first().is_some_and(|k| k == "p") && tag.get(1) == Some(&account.account_id_hex)
            }),
            445 => true,
            _ => false,
        };
        if should_deliver {
            deliver_event_at(client, event, now).await;
        }
    }
    *cursor = events.len();
}

struct TreelessAddArtifacts {
    welcome_bytes: Vec<u8>,
    blob: Vec<u8>,
    blob_sha256: [u8; 32],
    reference: RatchetTreeReference,
}

fn commit_treeless_add_local(
    alice: &MarmotApp,
    alice_label: &str,
    group_id: &GroupId,
    invitee_kp: &KeyPackage,
    blossom: &LocalBlossomServer,
    available_until: u64,
) -> TreelessAddArtifacts {
    let storage = alice.account_storage(alice_label).unwrap();
    let crypto = new_crypto();
    let provider = EngineOpenMlsProvider::<storage_sqlite::SqliteAccountStorage>::new(
        &crypto,
        storage.mls_storage(),
    );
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
        storage.mls_storage(),
        &own_sig_key,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
    )
    .unwrap();
    let signer_ref = signer.signer(provider.crypto());
    let msg = MlsMessageIn::tls_deserialize_exact(invitee_kp.bytes()).unwrap();
    let MlsMessageBodyIn::KeyPackage(parsed) = msg.extract() else {
        panic!("expected KeyPackage");
    };
    let validated = parsed
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let staged = mls_group
        .commit_builder()
        .propose_adds(vec![validated])
        .force_self_update(true)
        .load_psks(provider.storage())
        .unwrap()
        .use_ratchet_tree_extension(false)
        .build(provider.crypto(), &signer_ref, |_| true)
        .unwrap()
        .stage_commit(&provider)
        .unwrap();
    let welcome_bytes = staged
        .into_welcome_msg()
        .expect("treeless add emits Welcome")
        .tls_serialize_detached()
        .unwrap();
    mls_group.merge_pending_commit(&provider).unwrap();
    let exported = mls_group
        .export_secret(
            provider.crypto(),
            cgka_traits::ratchet_tree_reference::RATCHET_TREE_EXPORTER_LABEL,
            cgka_traits::ratchet_tree_reference::RATCHET_TREE_EXPORTER_CONTEXT,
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
    TreelessAddArtifacts {
        welcome_bytes,
        blob,
        blob_sha256,
        reference,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_welcome_442_inline_and_external_tree_round_trip_zero_signer_calls_and_wrap_key_cleanup()
{
    let blossom = LocalBlossomServer::start().await;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());

    let alice_dir = tempfile::tempdir().unwrap();
    let alice_keys = Keys::generate();
    let alice_id = alice_keys.public_key().to_hex();
    let alice_home = AccountHome::open(alice_dir.path());
    let alice_acc = alice_home.add_external_signer_account(&alice_id).unwrap();
    let signer_counters = Arc::new(SignerCounters::default());
    let alice_app = app_with_shared_plane(
        &alice_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );
    alice_app
        .register_external_signer(
            &alice_id,
            CountingExternalSigner {
                keys: alice_keys.clone(),
                counters: Arc::clone(&signer_counters),
            },
        )
        .await
        .unwrap();

    let bob_dir = tempfile::tempdir().unwrap();
    let bob_home = AccountHome::open(bob_dir.path());
    let bob_acc = bob_home.create_account("bob").unwrap();
    let bob_id = bob_acc.account_id_hex.clone();
    let bob_keys = bob_home.load_signing_keys("bob").unwrap();
    let bob_app = app_with_shared_plane(
        &bob_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    let mut bob = crate::client::boxed(|| bob_app.client("bob"))
        .await
        .unwrap();
    let bob_published_kp = bob.publish_key_package().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);

    // Published kind 30443 advertises 0x8014 in its `app_components` tag and KeyPackage extensions.
    let kp_events: Vec<NostrTransportEvent> = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|ev| ev.kind == KIND_MARMOT_KEY_PACKAGE && ev.pubkey == bob_id)
        .cloned()
        .collect();
    let kp_event = kp_events.last().expect("bob published kind 30443");
    assert!(
        kp_event
            .tags
            .iter()
            .any(|tag| tag.first().is_some_and(|k| k == "app_components")
                && tag[1..].iter().any(|v| v == "0x8014")),
        "kind 30443 must advertise 0x8014 in app_components tag: {:?}",
        kp_event.tags
    );
    let slot_id = kp_event.single_tag_value("d").unwrap().to_owned();
    let bob_pub_meta = key_package_metadata(&bob_published_kp).unwrap();
    let bob_pub_wrap = bob_pub_meta
        .welcome_wrap_key
        .as_ref()
        .expect("published KP carries 0x8014 wrap_pk");
    let bob_storage = bob_app.account_storage("bob").unwrap();
    let bob_pub_ref = key_package_ref_bytes(&bob_published_kp);
    let stored_pub_wrap = bob_storage
        .welcome_wrap_key(&bob_pub_ref)
        .unwrap()
        .expect("wrap_sk persisted locally");
    assert_eq!(stored_pub_wrap.wrap_pk, bob_pub_wrap.public_key);
    assert_ne!(
        stored_pub_wrap.wrap_sk.as_slice(),
        bob_keys.secret_key().secret_bytes().as_slice()
    );

    // Replace slot in directory with a non-last-resort 0x8014 KeyPackage in Bob's live
    // storage so we also verify atomic deletion of wrap_sk alongside init_key on join.
    let bob_single_use_kp = mint_live_single_use_pq_kp(&mut bob, &bob_storage).await;
    let bob_single_use_ref = key_package_ref_bytes(&bob_single_use_kp);
    assert!(
        bob_storage
            .welcome_wrap_key(&bob_single_use_ref)
            .unwrap()
            .is_some()
    );
    let now_secs = unix_now_seconds();
    fetcher
        .events
        .lock()
        .unwrap()
        .push(sign_key_package_publication(
            &bob_id,
            &bob_keys,
            &slot_id,
            bob_single_use_kp,
            now_secs + 10,
            "wss://relay.example",
        ));
    remember_test_member_inbox(&alice_app, &bob_id, "wss://relay.example");
    remember_test_member_inbox(&bob_app, &alice_id, "wss://relay.example");

    let mut alice = crate::client::boxed(|| alice_app.client(&alice_acc.label))
        .await
        .unwrap();
    alice.publish_key_package().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);

    let inline_group = alice
        .create_group_with_options(
            "pq-inline",
            &[],
            AppCreateGroupOptions {
                relays: Some(vec!["wss://canon-group.example".into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("group created");

    let events_before_invite = relay.published_events.lock().unwrap().len();
    signer_counters.reset();
    alice
        .invite_members(&inline_group, &[bob_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("inline kind 442 invite");

    assert_eq!(
        signer_counters.nip44_encrypts.load(Ordering::SeqCst),
        0,
        "sending kind 442 must make zero external-signer nip44_encrypt calls"
    );
    assert_eq!(
        signer_counters.nip04_encrypts.load(Ordering::SeqCst),
        0,
        "sending kind 442 must make zero external-signer nip04_encrypt calls"
    );
    assert!(
        signer_counters.sign_event_kinds.lock().unwrap().is_empty(),
        "sending kind 442 + ephemeral kind 445 commit must make zero sign_event calls: {:?}",
        signer_counters.sign_event_kinds.lock().unwrap()
    );

    let invite_events = relay.published_events.lock().unwrap()[events_before_invite..].to_vec();
    let wrap_ev = invite_events
        .iter()
        .find(|ev| ev.kind == 1059)
        .expect("published kind 1059 welcome");
    assert_ne!(wrap_ev.pubkey, alice_id);
    let wrap_sdk = NostrEvent::from_json(serde_json::to_string(wrap_ev).unwrap()).unwrap();
    let seal_json =
        nostr::nips::nip44::decrypt(bob_keys.secret_key(), &wrap_sdk.pubkey, &wrap_sdk.content)
            .unwrap();
    let seal = NostrEvent::from_json(&seal_json).unwrap();
    assert_eq!(seal.kind, Kind::Seal);
    assert!(seal.tags.is_empty());
    assert_ne!(seal.pubkey, wrap_sdk.pubkey);
    assert_ne!(seal.pubkey.to_hex(), alice_id);
    let rumor_json =
        nostr::nips::nip44::decrypt(bob_keys.secret_key(), &seal.pubkey, &seal.content).unwrap();
    let rumor: serde_json::Value = serde_json::from_str(&rumor_json).unwrap();
    assert!(
        rumor.get("sig").is_none(),
        "kind 442 rumor must be unsigned"
    );
    assert_eq!(
        rumor["kind"].as_u64(),
        Some(u64::from(KIND_MARMOT_PQ_WELCOME_RUMOR))
    );
    assert_eq!(
        rumor["tags"].as_array().map(Vec::len),
        Some(0),
        "kind 442 rumor must have empty tags and no relays tag"
    );

    let mut cursor = 0;
    deliver_new_events(&mut bob, &relay, &mut cursor).await;
    bob.sync().await.unwrap();
    bob.accept_group_invite(&inline_group).unwrap();

    // Canonical relays read from MLS-encrypted GroupInfo 0x8004 (never a rumor `relays` tag).
    let bob_group = bob_app
        .groups("bob")
        .unwrap()
        .into_iter()
        .find(|g| g.group_id_hex == hex::encode(inline_group.as_slice()))
        .expect("bob joined inline group");
    assert_eq!(
        bob_group.nostr_routing.relays,
        vec!["wss://canon-group.example".to_owned()]
    );
    // Consumed single-use KeyPackage wrap_sk MUST be deleted atomically alongside init_key.
    assert!(!has_live_key_package(&bob_app, "bob", &bob_single_use_ref));
    assert!(
        bob_storage
            .welcome_wrap_key(&bob_single_use_ref)
            .unwrap()
            .is_none(),
        "consumed single-use wrap_sk must be deleted alongside init_key"
    );

    // Part B: 0xf2e1 external ratchet-tree delivery over kind 442.
    let ext_dir = tempfile::tempdir().unwrap();
    let ext_keys = Keys::generate();
    let ext_id = ext_keys.public_key().to_hex();
    let ext_home = AccountHome::open(ext_dir.path());
    let ext_acc = ext_home.add_external_signer_account(&ext_id).unwrap();
    let ext_counters = Arc::new(SignerCounters::default());
    let ext_deployment = MarmotDeployment {
        new_group_media_endpoints: vec![blossom.base_url()],
        ..MarmotDeployment::white_noise()
    };
    let ext_app = app_with_shared_plane(
        &ext_dir,
        relay.clone(),
        fetcher.clone(),
        ext_deployment,
        WelcomeReceivePolicy::Transitional,
    );
    ext_app
        .register_external_signer(
            &ext_id,
            CountingExternalSigner {
                keys: ext_keys.clone(),
                counters: Arc::clone(&ext_counters),
            },
        )
        .await
        .unwrap();

    // Create 50 lightweight directory members so inline Welcome > 64 KiB while external kind 442 stays well under 64 KiB.
    let synth_dir = tempfile::tempdir().unwrap();
    let synth_home = AccountHome::open(synth_dir.path());
    let synth_app = app_with_shared_plane(
        &synth_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );
    let mut synth_ids = Vec::new();
    for i in 0..50 {
        let acc = synth_home.create_account(&format!("synth-{i}")).unwrap();
        let kp = fresh_key_package_for_account(&synth_app, &acc, false).await;
        let keys = synth_home.load_signing_keys(&acc.label).unwrap();
        let ev = sign_key_package_publication(
            &acc.account_id_hex,
            &keys,
            &format!("{i:064x}"),
            kp,
            now_secs + 20,
            "wss://relay.example",
        );
        fetcher.events.lock().unwrap().push(ev);
        remember_test_member_inbox(&ext_app, &acc.account_id_hex, "wss://relay.example");
        synth_ids.push(acc.account_id_hex);
    }
    remember_test_member_inbox(&ext_app, &bob_id, "wss://relay.example");
    remember_test_member_inbox(&bob_app, &ext_id, "wss://relay.example");

    let mut ext_alice = crate::client::boxed(|| ext_app.client(&ext_acc.label))
        .await
        .unwrap();
    ext_alice.publish_key_package().await.unwrap();
    // Publish a fresh live 0x8014 KeyPackage for Bob's external-tree invite.
    let bob_ext_kp = bob.rotate_key_package().await.unwrap();
    fetcher
        .events
        .lock()
        .unwrap()
        .push(sign_key_package_publication(
            &bob_id,
            &bob_keys,
            &slot_id,
            bob_ext_kp.clone(),
            now_secs + 30,
            "wss://relay.example",
        ));
    sync_directory_from_relay(&relay, &fetcher);

    let synth_refs: Vec<&str> = synth_ids.iter().map(String::as_str).collect();
    let ext_group = ext_alice
        .create_group_with_options(
            "pq-ext",
            &synth_refs,
            AppCreateGroupOptions {
                relays: Some(vec!["wss://ext-canon.example".into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("multi-member group created");

    let puts_before = blossom.put_count();
    ext_counters.reset();
    ext_alice
        .invite_members(&ext_group, &[bob_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("external-tree kind 442 invite");
    assert!(
        blossom.put_count() > puts_before,
        "ratchet tree uploaded to Blossom"
    );
    assert_eq!(ext_counters.nip44_encrypts.load(Ordering::SeqCst), 0);
    assert!(
        !ext_counters.sign_event_kinds.lock().unwrap().contains(&13),
        "external kind 442 must not call external signer for kind 13 seal"
    );

    deliver_new_events(&mut bob, &relay, &mut cursor).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    bob.accept_group_invite(&ext_group).unwrap();
    let bob_ext_group = bob_app
        .groups("bob")
        .unwrap()
        .into_iter()
        .find(|g| g.group_id_hex == hex::encode(ext_group.as_slice()))
        .expect("bob joined external-tree kind 442 group");
    assert_eq!(
        bob_ext_group.nostr_routing.relays,
        vec!["wss://ext-canon.example".to_owned()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_welcome_receive_policy_transitional_vs_strict_pq_only() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());

    let alice_dir = tempfile::tempdir().unwrap();
    let alice_home = AccountHome::open(alice_dir.path());
    let alice_acc = alice_home.create_account("alice").unwrap();
    let alice_keys = alice_home.load_signing_keys("alice").unwrap();
    let alice_app = app_with_shared_plane(
        &alice_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    let strict_dir = tempfile::tempdir().unwrap();
    let strict_home = AccountHome::open(strict_dir.path());
    let strict_acc = strict_home.create_account("bob").unwrap();
    let strict_app = app_with_shared_plane(
        &strict_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::StrictPqOnly,
    );

    let trans_dir = tempfile::tempdir().unwrap();
    let trans_home = AccountHome::open(trans_dir.path());
    let trans_acc = trans_home.create_account("carol").unwrap();
    let trans_app = app_with_shared_plane(
        &trans_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    let mut alice = crate::client::boxed(|| alice_app.client("alice"))
        .await
        .unwrap();
    alice.publish_key_package().await.unwrap();
    let mut bob = crate::client::boxed(|| strict_app.client("bob"))
        .await
        .unwrap();
    let bob_kp = bob.publish_key_package().await.unwrap();
    let bob_kp_ref = key_package_ref_bytes(&bob_kp);
    let mut carol = crate::client::boxed(|| trans_app.client("carol"))
        .await
        .unwrap();
    let _carol_kp = carol.publish_key_package().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);

    remember_test_member_inbox(
        &alice_app,
        &strict_acc.account_id_hex,
        "wss://relay.example",
    );
    remember_test_member_inbox(&alice_app, &trans_acc.account_id_hex, "wss://relay.example");
    remember_test_member_inbox(
        &strict_app,
        &alice_acc.account_id_hex,
        "wss://relay.example",
    );
    remember_test_member_inbox(&trans_app, &alice_acc.account_id_hex, "wss://relay.example");

    let g_strict = alice
        .create_group("strict-policy", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let cursor_before_strict = relay.published_events.lock().unwrap().len();
    alice
        .invite_members(&g_strict, &[strict_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .unwrap();
    let pq_wrap_ev = relay.published_events.lock().unwrap()[cursor_before_strict..]
        .iter()
        .find(|ev| ev.kind == 1059)
        .cloned()
        .expect("kind 442 gift wrap published for bob");

    // Unseal Bob's real MLS Welcome bytes using a helper sealer to re-wrap as legacy kind 444.
    let bob_keys = strict_home.load_signing_keys("bob").unwrap();
    let bob_peeler = NostrInboxSealer::new(
        Arc::new(bob_keys.clone()),
        Arc::new(cgka_traits::SystemWallClock),
    )
    .with_welcome_wrap_key_source(Arc::new(strict_app.account_storage("bob").unwrap()));
    let peeled = bob_peeler
        .unseal(&pq_wrap_ev.to_transport_message().unwrap())
        .await
        .unwrap();
    let cgka_traits::ingest::PeeledContent::Welcome {
        bytes: bob_mls_welcome,
        ..
    } = peeled.content
    else {
        panic!("expected Welcome");
    };
    let bob_kp_event_id = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .find(|ev| ev.kind == KIND_MARMOT_KEY_PACKAGE && ev.pubkey == strict_acc.account_id_hex)
        .map(|ev| cgka_traits::MessageId::new(hex::decode(&ev.id).unwrap()))
        .unwrap();
    let legacy_sealer = NostrInboxSealer::new(
        Arc::new(alice_keys.clone()),
        Arc::new(cgka_traits::SystemWallClock),
    );
    let legacy_for_bob = legacy_sealer
        .seal_welcome(&cgka_traits::OutboundWelcome {
            local_id: cgka_traits::MessageId::new(vec![0x11; 32]),
            recipient: MemberId::new(hex::decode(&strict_acc.account_id_hex).unwrap()),
            payload: cgka_traits::EncryptedPayload {
                ciphertext: bob_mls_welcome,
                aad: Vec::new(),
            },
            metadata: Some(cgka_traits::engine::WelcomeMetadata::published(
                bob_kp_event_id,
                vec![TransportEndpoint("wss://relay.example".into())],
            )),
        })
        .await
        .unwrap();
    let legacy_bob_ev = NostrTransportEvent::from_transport_message(&legacy_for_bob).unwrap();

    // 1. StrictPqOnly rejects legacy kind 444 while leaving KeyPackage & wrap_sk untouched.
    deliver_event_at(&mut bob, &legacy_bob_ev, Timestamp(unix_now_seconds())).await;
    bob.sync().await.unwrap();
    assert!(strict_app.groups("bob").unwrap().is_empty());
    assert!(has_live_key_package(&strict_app, "bob", &bob_kp_ref));
    assert!(
        strict_app
            .account_storage("bob")
            .unwrap()
            .welcome_wrap_key(&bob_kp_ref)
            .unwrap()
            .is_some(),
        "StrictPqOnly rejection must leave wrap_sk intact"
    );

    // 2. Kind 442 targeting the SAME KeyPackage is accepted and joins cleanly.
    deliver_event_at(&mut bob, &pq_wrap_ev, Timestamp(unix_now_seconds())).await;
    bob.sync().await.unwrap();
    bob.accept_group_invite(&g_strict).unwrap();
    assert_eq!(strict_app.groups("bob").unwrap().len(), 1);

    // 3. Default Transitional receiver accepts legacy kind 444 even for a 0x8014 KeyPackage.
    let g_trans = alice
        .create_group("trans-policy", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let cursor_before_trans = relay.published_events.lock().unwrap().len();
    alice
        .invite_members(&g_trans, &[trans_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .unwrap();
    let carol_442 = relay.published_events.lock().unwrap()[cursor_before_trans..]
        .iter()
        .find(|ev| ev.kind == 1059)
        .cloned()
        .unwrap();
    let carol_keys = trans_home.load_signing_keys("carol").unwrap();
    let carol_peeler = NostrInboxSealer::new(
        Arc::new(carol_keys.clone()),
        Arc::new(cgka_traits::SystemWallClock),
    )
    .with_welcome_wrap_key_source(Arc::new(trans_app.account_storage("carol").unwrap()));
    let cgka_traits::ingest::PeeledContent::Welcome {
        bytes: carol_mls_welcome,
        ..
    } = carol_peeler
        .unseal(&carol_442.to_transport_message().unwrap())
        .await
        .unwrap()
        .content
    else {
        panic!("expected Welcome");
    };
    let carol_kp_event_id = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .find(|ev| ev.kind == KIND_MARMOT_KEY_PACKAGE && ev.pubkey == trans_acc.account_id_hex)
        .map(|ev| cgka_traits::MessageId::new(hex::decode(&ev.id).unwrap()))
        .unwrap();
    let legacy_for_carol = legacy_sealer
        .seal_welcome(&cgka_traits::OutboundWelcome {
            local_id: cgka_traits::MessageId::new(vec![0x22; 32]),
            recipient: MemberId::new(hex::decode(&trans_acc.account_id_hex).unwrap()),
            payload: cgka_traits::EncryptedPayload {
                ciphertext: carol_mls_welcome,
                aad: Vec::new(),
            },
            metadata: Some(cgka_traits::engine::WelcomeMetadata::published(
                carol_kp_event_id,
                vec![TransportEndpoint("wss://relay.example".into())],
            )),
        })
        .await
        .unwrap();
    let legacy_carol_ev = NostrTransportEvent::from_transport_message(&legacy_for_carol).unwrap();
    deliver_event_at(&mut carol, &legacy_carol_ev, Timestamp(unix_now_seconds())).await;
    carol.sync().await.unwrap();
    carol.accept_group_invite(&g_trans).unwrap();
    assert_eq!(trans_app.groups("carol").unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_welcome_442_blocked_author_rejected_post_mls_preserving_key_package() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());

    let alice_dir = tempfile::tempdir().unwrap();
    let alice_home = AccountHome::open(alice_dir.path());
    let alice_acc = alice_home.create_account("alice").unwrap();
    let alice_app = app_with_shared_plane(
        &alice_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    let bob_dir = tempfile::tempdir().unwrap();
    let bob_home = AccountHome::open(bob_dir.path());
    let bob_acc = bob_home.create_account("bob").unwrap();
    let bob_app = app_with_shared_plane(
        &bob_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    let mut alice = crate::client::boxed(|| alice_app.client("alice"))
        .await
        .unwrap();
    alice.publish_key_package().await.unwrap();
    let mut bob = crate::client::boxed(|| bob_app.client("bob"))
        .await
        .unwrap();
    let bob_kp = bob.publish_key_package().await.unwrap();
    let bob_kp_ref = key_package_ref_bytes(&bob_kp);
    sync_directory_from_relay(&relay, &fetcher);

    remember_test_member_inbox(&alice_app, &bob_acc.account_id_hex, "wss://relay.example");
    remember_test_member_inbox(&bob_app, &alice_acc.account_id_hex, "wss://relay.example");

    // Bob blocks Alice before Alice invites Bob via kind 442.
    crate::client::boxed(|| bob_app.set_user_blocked("bob", &alice_acc.account_id_hex, true))
        .await
        .unwrap();

    let blocked_group = alice
        .create_group("blocked-group", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let cursor_before = relay.published_events.lock().unwrap().len();
    alice
        .invite_members(&blocked_group, &[bob_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .unwrap();
    let blocked_wrap = relay.published_events.lock().unwrap()[cursor_before..]
        .iter()
        .find(|ev| ev.kind == 1059)
        .cloned()
        .unwrap();

    deliver_event_at(&mut bob, &blocked_wrap, Timestamp(unix_now_seconds())).await;
    bob.sync().await.unwrap();
    assert!(bob_app.groups("bob").unwrap().is_empty());
    assert!(
        bob_app
            .account_storage("bob")
            .unwrap()
            .app_storage()
            .is_blocked_welcome_dismissed(&blocked_wrap.id)
            .unwrap(),
        "blocked kind 442 delivery must be marked dismissed after post-MLS author check"
    );
    assert!(has_live_key_package(&bob_app, "bob", &bob_kp_ref));
    assert!(
        bob_app
            .account_storage("bob")
            .unwrap()
            .welcome_wrap_key(&bob_kp_ref)
            .unwrap()
            .is_some(),
        "post-MLS author block rejection must preserve wrap_sk"
    );

    // After Bob unblocks Alice, a fresh invite using Bob's preserved KeyPackage & wrap_sk joins cleanly.
    crate::client::boxed(|| bob_app.set_user_blocked("bob", &alice_acc.account_id_hex, false))
        .await
        .unwrap();
    let unblocked_group = alice
        .create_group("unblocked-group", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let cursor_unblocked = relay.published_events.lock().unwrap().len();
    alice
        .invite_members(&unblocked_group, &[bob_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .unwrap();
    let unblocked_wrap = relay.published_events.lock().unwrap()[cursor_unblocked..]
        .iter()
        .find(|ev| ev.kind == 1059)
        .cloned()
        .unwrap();

    deliver_event_at(&mut bob, &unblocked_wrap, Timestamp(unix_now_seconds())).await;
    bob.sync().await.unwrap();
    bob.accept_group_invite(&unblocked_group).unwrap();
    assert_eq!(bob_app.groups("bob").unwrap().len(), 1);
    assert_eq!(
        bob_app.groups("bob").unwrap()[0].group_id_hex,
        hex::encode(unblocked_group.as_slice())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_welcome_442_identity_free_held_sub_bound_isolates_sender_identified_welcomes() {
    let blossom = LocalBlossomServer::start().await;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());

    let alice_dir = tempfile::tempdir().unwrap();
    let alice_home = AccountHome::open(alice_dir.path());
    let _ = alice_home.create_account("alice").unwrap();
    let alice_keys = alice_home.load_signing_keys("alice").unwrap();
    let alice_app = app_with_shared_plane(
        &alice_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    let bob_dir = tempfile::tempdir().unwrap();
    let bob_home = AccountHome::open(bob_dir.path());
    let bob_acc = bob_home.create_account("bob").unwrap();
    let bob_app = app_with_shared_plane(
        &bob_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    let mut alice = crate::client::boxed(|| alice_app.client("alice"))
        .await
        .unwrap();
    alice.publish_key_package().await.unwrap();
    let mut bob = crate::client::boxed(|| bob_app.client("bob"))
        .await
        .unwrap();
    let bob_kp_sender = bob.publish_key_package().await.unwrap();
    let bob_sender_kp_event_id = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .find(|ev| ev.kind == KIND_MARMOT_KEY_PACKAGE && ev.pubkey == bob_acc.account_id_hex)
        .map(|ev| cgka_traits::MessageId::new(hex::decode(&ev.id).unwrap()))
        .expect("bob published key package event id");
    sync_directory_from_relay(&relay, &fetcher);

    let bob_kp_a = bob.rotate_key_package().await.unwrap();
    let bob_kp_b = bob.rotate_key_package().await.unwrap();
    let bob_kp_c = bob.rotate_key_package().await.unwrap();
    let kp_a_ref = key_package_ref_bytes(&bob_kp_a);
    let kp_b_ref = key_package_ref_bytes(&bob_kp_b);
    let kp_c_ref = key_package_ref_bytes(&bob_kp_c);
    let bob_live_storage = bob_app.account_storage("bob").unwrap();
    assert!(
        bob_live_storage
            .welcome_wrap_key(&kp_a_ref)
            .unwrap()
            .is_some()
    );
    assert!(
        bob_live_storage
            .welcome_wrap_key(&kp_b_ref)
            .unwrap()
            .is_some()
    );
    assert!(
        bob_live_storage
            .welcome_wrap_key(&kp_c_ref)
            .unwrap()
            .is_some()
    );
    let kp_a_wrap = key_package_metadata(&bob_kp_a)
        .unwrap()
        .welcome_wrap_key
        .unwrap();
    let kp_b_wrap = key_package_metadata(&bob_kp_b)
        .unwrap()
        .welcome_wrap_key
        .unwrap();
    let kp_c_wrap = key_package_metadata(&bob_kp_c)
        .unwrap()
        .welcome_wrap_key
        .unwrap();
    let bob_member = MemberId::new(hex::decode(&bob_acc.account_id_hex).unwrap());
    let future_until = unix_now_seconds() + 3_600;

    // 1. Create a genuine sender-identified kind 444 external-tree Welcome targeting bob_kp_sender.
    let g_sender = alice
        .create_group("sender-held", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let art_sender = commit_treeless_add_local(
        &alice_app,
        "alice",
        &g_sender,
        &bob_kp_sender,
        &blossom,
        future_until,
    );
    let blob_cap = u64::from(art_sender.reference.blob_size);
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_held_identity_free_per_key_package: 2,
        max_held_identity_free_per_account: 3,
        max_identity_free_download_bytes_window: blob_cap,
        max_identity_free_key_package_download_bytes_window: blob_cap,
        ..RatchetTreeFetchBudgets::default()
    });

    let sender_sealer = NostrInboxSealer::new(
        Arc::new(alice_keys.clone()),
        Arc::new(cgka_traits::SystemWallClock),
    );
    let ev_sender = NostrTransportEvent::from_transport_message(
        &sender_sealer
            .seal_welcome(&cgka_traits::OutboundWelcome {
                local_id: cgka_traits::MessageId::new(vec![0x01; 32]),
                recipient: bob_member.clone(),
                payload: cgka_traits::EncryptedPayload {
                    ciphertext: art_sender.welcome_bytes.clone(),
                    aad: Vec::new(),
                },
                metadata: Some(cgka_traits::engine::WelcomeMetadata {
                    key_package_event_id: bob_sender_kp_event_id,
                    key_package_ref: None,
                    relays: vec![TransportEndpoint("wss://relay.example".into())],
                    ratchet_tree_reference: Some(art_sender.reference.clone()),
                    pq_wrap: None,
                }),
            })
            .await
            .unwrap(),
    )
    .unwrap();
    let base_received_at = unix_now_seconds().saturating_sub(100);
    deliver_event_at(&mut bob, &ev_sender, Timestamp(unix_now_seconds())).await;
    let bob_store = bob_app.account_storage("bob").unwrap().app_storage();
    bob_store
        .execute_batch_for_test(&format!(
            "UPDATE held_ratchet_tree_welcomes SET received_at = {base_received_at} WHERE delivery_id_hex = '{}'",
            ev_sender.id
        ))
        .unwrap();

    // 2. Flood identity-free kind 442 external-tree Welcomes across kp_a (3) and kp_b (2).
    let pq_sealer = NostrInboxSealer::new(
        Arc::new(Keys::generate()),
        Arc::new(cgka_traits::SystemWallClock),
    );
    let mut held_flood_artifacts = Vec::new();
    for (idx, (kp, kp_ref, wrap)) in [
        (&bob_kp_a, &kp_a_ref, &kp_a_wrap),
        (&bob_kp_a, &kp_a_ref, &kp_a_wrap),
        (&bob_kp_a, &kp_a_ref, &kp_a_wrap),
        (&bob_kp_b, &kp_b_ref, &kp_b_wrap),
        (&bob_kp_b, &kp_b_ref, &kp_b_wrap),
    ]
    .into_iter()
    .enumerate()
    {
        let gid = alice
            .create_group(&format!("pq-flood-{idx}"), &[])
            .await
            .unwrap()
            .operation
            .unwrap();
        let art = commit_treeless_add_local(&alice_app, "alice", &gid, kp, &blossom, future_until);
        let msg = pq_sealer
            .seal_welcome(&cgka_traits::OutboundWelcome {
                local_id: cgka_traits::MessageId::new(vec![idx as u8 + 10; 32]),
                recipient: bob_member.clone(),
                payload: cgka_traits::EncryptedPayload {
                    ciphertext: art.welcome_bytes.clone(),
                    aad: Vec::new(),
                },
                metadata: Some(cgka_traits::engine::WelcomeMetadata {
                    key_package_event_id: cgka_traits::MessageId::new(Vec::new()),
                    key_package_ref: Some(kp_ref.clone()),
                    relays: vec![TransportEndpoint("wss://relay.example".into())],
                    ratchet_tree_reference: Some(art.reference.clone()),
                    pq_wrap: Some(cgka_traits::peeler::PqWelcomeWrapTarget {
                        kem_id: wrap.kem_id,
                        wrap_pk: wrap.public_key.clone(),
                        key_package_ref: kp_ref.clone(),
                        delivery_kind: cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
                    }),
                }),
            })
            .await
            .unwrap();
        let ev = NostrTransportEvent::from_transport_message(&msg).unwrap();
        deliver_event_at(&mut bob, &ev, Timestamp(unix_now_seconds())).await;
        bob_store
            .execute_batch_for_test(&format!(
                "UPDATE held_ratchet_tree_welcomes SET received_at = {} WHERE delivery_id_hex = '{}'",
                base_received_at + 10 + idx as u64,
                ev.id
            ))
            .unwrap();
        held_flood_artifacts.push((gid, art, ev));
    }

    let held_after_flood = bob_store.list_held_ratchet_tree_welcomes().unwrap();
    let held_ids: HashSet<String> = held_after_flood
        .iter()
        .map(|r| r.delivery_id_hex.clone())
        .collect();
    assert!(
        held_ids.contains(&ev_sender.id),
        "identity-free flood must NEVER evict sender-identified held welcome"
    );
    let id_free_rows: Vec<_> = held_after_flood
        .iter()
        .filter(|r| is_identity_free_held_partition(&r.transport_sender_hex))
        .collect();
    assert_eq!(id_free_rows.len(), 3, "identity-free per-account cap = 3");
    assert!(!held_ids.contains(&held_flood_artifacts[0].2.id));
    assert!(!held_ids.contains(&held_flood_artifacts[1].2.id));
    assert!(held_ids.contains(&held_flood_artifacts[2].2.id));
    assert!(held_ids.contains(&held_flood_artifacts[3].2.id));
    assert!(held_ids.contains(&held_flood_artifacts[4].2.id));
    assert_eq!(
        id_free_rows
            .iter()
            .filter(|r| r.transport_sender_hex == identity_free_held_partition_key(&kp_a_ref))
            .count(),
        1
    );
    assert_eq!(
        id_free_rows
            .iter()
            .filter(|r| r.transport_sender_hex == identity_free_held_partition_key(&kp_b_ref))
            .count(),
        2
    );

    // 3. Exhaust identity-free download budget on one kind 442 fetch (held_flood_artifacts[2]),
    // and verify the other kind 442 rows are deferred while ev_sender STILL downloads and joins.
    let exact_id_free_cap = u64::from(held_flood_artifacts[2].1.reference.blob_size);
    bob.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets {
        max_held_identity_free_per_key_package: 2,
        max_held_identity_free_per_account: 3,
        max_identity_free_download_bytes_window: exact_id_free_cap,
        max_identity_free_key_package_download_bytes_window: exact_id_free_cap,
        ..RatchetTreeFetchBudgets::default()
    });
    blossom.set_bytes(
        &held_flood_artifacts[2].1.blob_sha256,
        held_flood_artifacts[2].1.blob.clone(),
    );
    blossom.set_bytes(
        &held_flood_artifacts[3].1.blob_sha256,
        held_flood_artifacts[3].1.blob.clone(),
    );
    blossom.set_bytes(
        &held_flood_artifacts[4].1.blob_sha256,
        held_flood_artifacts[4].1.blob.clone(),
    );
    blossom.set_bytes(&art_sender.blob_sha256, art_sender.blob.clone());
    let far_future = unix_now_seconds() + 7200;
    bob_store
        .execute_batch_for_test(&format!(
            "UPDATE held_ratchet_tree_welcomes SET next_attempt_at = {far_future};
             UPDATE held_ratchet_tree_welcomes SET next_attempt_at = 0 WHERE delivery_id_hex = '{}';",
            held_flood_artifacts[2].2.id
        ))
        .unwrap();
    let f_id_free = bob
        .prepare_ratchet_tree_fetch()
        .unwrap()
        .expect("identity-free fetch runs before cap is spent");
    let o_id_free = f_id_free.run().await;
    assert!(bob.finish_ratchet_tree_fetch(o_id_free).await);

    // Schedule both remaining identity-free rows strictly BEFORE sender-identified ev_sender
    // (next_attempt_at = 1 vs 2, all due): prepare_ratchet_tree_fetch must inspect the
    // exhausted identity-free budget, defer both kp:* rows past attempt 2, and select ev_sender.
    bob_store
        .execute_batch_for_test(&format!(
            "UPDATE held_ratchet_tree_welcomes SET next_attempt_at = 1 WHERE delivery_id_hex IN ('{}', '{}');
             UPDATE held_ratchet_tree_welcomes SET next_attempt_at = 2 WHERE delivery_id_hex = '{}';",
            held_flood_artifacts[3].2.id,
            held_flood_artifacts[4].2.id,
            ev_sender.id
        ))
        .unwrap();
    let f_sender = bob
        .prepare_ratchet_tree_fetch()
        .unwrap()
        .expect("sender-identified fetch must not be blocked by identity-free download budget");
    let o_sender = f_sender.run().await;
    assert!(bob.finish_ratchet_tree_fetch(o_sender).await);
    assert_eq!(blossom.gets_for(&art_sender.blob_sha256), 1);
    assert_eq!(blossom.gets_for(&held_flood_artifacts[3].1.blob_sha256), 0);
    assert_eq!(blossom.gets_for(&held_flood_artifacts[4].1.blob_sha256), 0);
    let deferred_row_3 = bob_store
        .get_held_ratchet_tree_welcome(&held_flood_artifacts[3].2.id)
        .unwrap()
        .expect("deferred identity-free row 3 still held");
    let deferred_row_4 = bob_store
        .get_held_ratchet_tree_welcome(&held_flood_artifacts[4].2.id)
        .unwrap()
        .expect("deferred identity-free row 4 still held");
    assert!(
        deferred_row_3.next_attempt_at > 2 && deferred_row_4.next_attempt_at > 2,
        "scheduler must explicitly defer earlier identity-free rows when budget is exhausted (got {}, {})",
        deferred_row_3.next_attempt_at,
        deferred_row_4.next_attempt_at
    );
    bob.accept_group_invite(&g_sender).unwrap();

    // 4. Expired identity-free kind 442 records sanitized empty transport_sender_hex (never "kp:...").
    let g_expired = alice
        .create_group("pq-expired", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let past_until = unix_now_seconds().saturating_sub(3_600);
    let art_expired = commit_treeless_add_local(
        &alice_app, "alice", &g_expired, &bob_kp_c, &blossom, past_until,
    );
    let ev_expired = NostrTransportEvent::from_transport_message(
        &pq_sealer
            .seal_welcome(&cgka_traits::OutboundWelcome {
                local_id: cgka_traits::MessageId::new(vec![0x99; 32]),
                recipient: bob_member,
                payload: cgka_traits::EncryptedPayload {
                    ciphertext: art_expired.welcome_bytes.clone(),
                    aad: Vec::new(),
                },
                metadata: Some(cgka_traits::engine::WelcomeMetadata {
                    key_package_event_id: cgka_traits::MessageId::new(Vec::new()),
                    key_package_ref: Some(kp_c_ref.clone()),
                    relays: vec![TransportEndpoint("wss://relay.example".into())],
                    ratchet_tree_reference: Some(art_expired.reference.clone()),
                    pq_wrap: Some(cgka_traits::peeler::PqWelcomeWrapTarget {
                        kem_id: kp_c_wrap.kem_id,
                        wrap_pk: kp_c_wrap.public_key.clone(),
                        key_package_ref: kp_c_ref,
                        delivery_kind: cgka_traits::peeler::PQ_WELCOME_DELIVERY_KIND_PUBLISHED,
                    }),
                }),
            })
            .await
            .unwrap(),
    )
    .unwrap();
    deliver_event_at(&mut bob, &ev_expired, Timestamp(unix_now_seconds())).await;
    let _ = bob.drive_ratchet_tree_fetches_for_test().await.unwrap();
    let notices = bob_app.expired_ratchet_tree_invites("bob").unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].delivery_id_hex, ev_expired.id);
    assert_eq!(notices[0].kind, HeldRatchetTreeWelcomeKind::External);
    assert!(
        notices[0].transport_sender_hex.is_empty(),
        "expired identity-free invite notice must sanitize kp: partition key to empty string, got {:?}",
        notices[0].transport_sender_hex
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forget_group_local_rotates_0x8014_key_package_so_post_forget_kind_442_reinvite_joins() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());

    let alice_dir = tempfile::tempdir().unwrap();
    let alice_home = AccountHome::open(alice_dir.path());
    let alice_acc = alice_home.create_account("alice").unwrap();
    let alice_id = alice_acc.account_id_hex.clone();
    let alice_app = app_with_shared_plane(
        &alice_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    let bob_dir = tempfile::tempdir().unwrap();
    let bob_home = AccountHome::open(bob_dir.path());
    let bob_acc = bob_home.create_account("bob").unwrap();
    let bob_id = bob_acc.account_id_hex.clone();
    let bob_app = app_with_shared_plane(
        &bob_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    remember_test_member_inbox(&alice_app, &bob_id, "wss://relay.example");
    remember_test_member_inbox(&bob_app, &alice_id, "wss://relay.example");

    let mut alice = crate::client::boxed(|| alice_app.client("alice"))
        .await
        .unwrap();
    let mut bob = crate::client::boxed(|| bob_app.client("bob"))
        .await
        .unwrap();

    let kp_initial = bob.publish_key_package().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);

    // 1. Bob joins group G1 via kind 442 wrapped to `kp_initial`, then runs
    //    maintenance so Bob now holds a fresh, unconsumed published 0x8014
    //    KeyPackage (`kp_before`) with no maintenance otherwise owed.
    let g1 = alice
        .create_group("forget-g1", &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("alice created G1");
    let mut bob_cursor = 0;
    deliver_new_events(&mut bob, &relay, &mut bob_cursor).await;
    bob.accept_group_invite(&g1).unwrap();
    assert!(bob.state_group_record(&g1).is_some());

    bob.run_due_maintenance().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);
    bob_cursor = relay.published_events.lock().unwrap().len();
    assert!(!bob.key_package_maintenance_requires_catch_up());
    assert!(!bob.runtime.key_package_network_maintenance_due().unwrap());
    let kp_before = bob
        .key_package_maintenance_status()
        .unwrap()
        .and_then(|s| s.current_key_package)
        .expect("bob holds fresh unconsumed current KeyPackage after joining G1");
    let kp_ref_before = key_package_ref_bytes(&kp_before);
    assert_ne!(kp_ref_before, key_package_ref_bytes(&kp_initial));

    // Capture a second concurrent group G2 invite wrapped to `kp_before` before Bob forgets G1.
    let g2 = alice
        .create_group("concurrent-g2", &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("alice created G2");
    let g2_wrap_cursor_start = bob_cursor;
    bob_cursor = relay.published_events.lock().unwrap().len();

    // 2. Bob forgets G1 while online -> performs zero network publishes during
    //    `forget_group_local` itself, schedules maintenance-driven KP rotation,
    //    and rotates on `run_due_maintenance()` while retaining prior `wrap_sk`.
    let publishes_before_forget = relay.published_events.lock().unwrap().len();
    bob.key_package_lifecycle_changed = false;
    assert!(bob.forget_group_local(&g1).await.unwrap());
    assert_eq!(
        relay.published_events.lock().unwrap().len(),
        publishes_before_forget,
        "forget_group_local must publish nothing"
    );
    assert!(bob.state_group_record(&g1).is_none());
    assert!(bob.key_package_lifecycle_changed);
    assert!(bob.key_package_maintenance_requires_catch_up());
    assert!(bob.runtime.key_package_network_maintenance_due().unwrap());
    assert!(bob.maintenance_due().retry_while_owed);

    bob.run_due_maintenance().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);
    assert!(!bob.runtime.key_package_network_maintenance_due().unwrap());

    let kp_after = bob
        .key_package_maintenance_status()
        .unwrap()
        .and_then(|s| s.current_key_package)
        .expect("bob rotated to a fresh current KeyPackage after forget");
    let kp_ref_after = key_package_ref_bytes(&kp_after);
    assert_ne!(
        kp_ref_after, kp_ref_before,
        "forget_group_local must rotate published KeyPackage via maintenance"
    );
    let bob_storage = bob_app.account_storage("bob").unwrap();
    assert!(
        bob_storage
            .welcome_wrap_key(&kp_ref_before)
            .unwrap()
            .is_some(),
        "prior wrap_sk remains usable for concurrent unrelated invites"
    );
    let wrap_after = bob_storage
        .welcome_wrap_key(&kp_ref_after)
        .unwrap()
        .expect("rotated KP persisted new wrap_sk");
    let reset_cutoff =
        cgka_traits::storage::GroupStorage::group_local_reset_cutoff(&bob_storage, &g1)
            .unwrap()
            .expect("forget recorded reset cutoff for G1");
    assert!(
        wrap_after.created_at > reset_cutoff,
        "post-forget wrap key created_at {:?} must advance strictly past reset cutoff {:?}",
        wrap_after.created_at,
        reset_cutoff
    );

    // Concurrent G2 invite wrapped to `kp_ref_before` still joins after forgetting G1!
    let g2_events =
        relay.published_events.lock().unwrap()[g2_wrap_cursor_start..bob_cursor].to_vec();
    for ev in &g2_events {
        if ev.kind == 1059 {
            deliver_event_at(&mut bob, ev, Timestamp(unix_now_seconds())).await;
        }
    }
    bob.accept_group_invite(&g2).unwrap();
    assert!(bob.state_group_record(&g2).is_some());

    // Re-delivering G1's pre-forget kind 442 Welcome fails cleanly without rejoining.
    let g1_old_events = relay.published_events.lock().unwrap()[..g2_wrap_cursor_start].to_vec();
    for ev in &g1_old_events {
        if ev.kind == 1059 {
            deliver_event_at(&mut bob, ev, Timestamp(unix_now_seconds())).await;
        }
    }
    assert!(bob.state_group_record(&g1).is_none());

    // 3. Alice removes and re-invites Bob to G1 using the rotated directory KP (`kp_after`)
    //    within the same second (no sleep), and Bob joins cleanly via kind 442!
    alice.remove_members(&g1, &[&bob_id]).await.unwrap();
    alice
        .invite_members(&g1, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("alice re-invited bob with rotated 0x8014 KP");
    deliver_new_events(&mut bob, &relay, &mut bob_cursor).await;
    bob.accept_group_invite(&g1).unwrap();
    assert!(
        bob.state_group_record(&g1).is_some(),
        "bob must join post-forget kind 442 re-invite immediately via rotated KeyPackage"
    );
    // Catch up Bob's KeyPackage maintenance after joining G1 so Bob again holds a fresh
    // unconsumed published KeyPackage (`kp_post_rejoin`) with zero maintenance owed before step 4.
    bob.run_due_maintenance().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);
    assert!(!bob.key_package_maintenance_requires_catch_up());
    assert!(!bob.runtime.key_package_network_maintenance_due().unwrap());
    let kp_post_rejoin = bob
        .key_package_maintenance_status()
        .unwrap()
        .and_then(|s| s.current_key_package)
        .expect("bob rotated after rejoining G1");
    let kp_ref_post_rejoin = key_package_ref_bytes(&kp_post_rejoin);
    assert_ne!(kp_ref_post_rejoin, kp_ref_after);

    // 4. Offline `forget_group_local` (publish unavailable) succeeds with zero publishes,
    //    marks KP maintenance due, and `run_due_maintenance()` completes rotation once
    //    relay recovers so a subsequent re-invite joins.
    relay.fail_publishes_as_unavailable();
    let publishes_before_offline_forget = relay.published_events.lock().unwrap().len();
    assert!(bob.forget_group_local(&g1).await.unwrap());
    assert_eq!(
        relay.published_events.lock().unwrap().len(),
        publishes_before_offline_forget,
        "offline forget_group_local must publish nothing"
    );
    assert!(bob.state_group_record(&g1).is_none());
    assert!(bob.key_package_maintenance_requires_catch_up());
    assert!(bob.runtime.key_package_network_maintenance_due().unwrap());

    relay.allow_publishes();
    bob.run_due_maintenance().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);
    let kp_offline_after = bob
        .key_package_maintenance_status()
        .unwrap()
        .and_then(|s| s.current_key_package)
        .expect("bob rotated KeyPackage on maintenance recovery");
    let kp_ref_offline_after = key_package_ref_bytes(&kp_offline_after);
    assert_ne!(kp_ref_offline_after, kp_ref_post_rejoin);

    bob_cursor = relay.published_events.lock().unwrap().len();
    alice.remove_members(&g1, &[&bob_id]).await.unwrap();
    alice
        .invite_members(&g1, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("alice re-invited bob after offline-forget recovery");
    deliver_new_events(&mut bob, &relay, &mut bob_cursor).await;
    bob.accept_group_invite(&g1).unwrap();
    assert!(
        bob.state_group_record(&g1).is_some(),
        "bob must join kind 442 re-invite after offline forget_group_local maintenance catch-up"
    );

    // 5. A pre-forget backed-off `pending_replacement` is superseded cleanly on maintenance
    //    after `forget_group_local` while retaining its private wrap key (mdk#2352).
    relay.fail_publishes_as_unavailable();
    assert!(bob.rotate_key_package().await.is_err());
    let pre_forget_pending = bob
        .key_package_maintenance_status()
        .unwrap()
        .and_then(|s| s.pending_replacement)
        .expect("failed rotate_key_package leaves backed-off pending_replacement");
    let pending_kp_ref = pre_forget_pending.key_package_ref.clone();
    assert!(bob.forget_group_local(&g1).await.unwrap());
    relay.allow_publishes();
    assert!(
        bob.runtime.key_package_network_maintenance_due().unwrap(),
        "pre-forget backed-off pending_replacement must be treated as obsolete immediately after forget"
    );

    bob.run_due_maintenance().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);
    assert!(
        bob_storage
            .welcome_wrap_key(&pending_kp_ref)
            .unwrap()
            .is_some(),
        "superseded pending_replacement wrap_sk must be retained per mdk#2352"
    );
    let kp_post_pending = bob
        .key_package_maintenance_status()
        .unwrap()
        .and_then(|s| s.current_key_package)
        .expect("bob promoted brand-new post-forget KP");
    let kp_ref_post_pending = key_package_ref_bytes(&kp_post_pending);
    assert_ne!(kp_ref_post_pending, kp_ref_offline_after);
    assert_ne!(kp_ref_post_pending, pending_kp_ref);
    let wrap_post_pending = bob_storage
        .welcome_wrap_key(&kp_ref_post_pending)
        .unwrap()
        .expect("post-pending wrap_sk exists");
    let reset_cutoff_2 =
        cgka_traits::storage::GroupStorage::group_local_reset_cutoff(&bob_storage, &g1)
            .unwrap()
            .expect("second reset cutoff exists");
    assert!(wrap_post_pending.created_at > reset_cutoff_2);

    bob_cursor = relay.published_events.lock().unwrap().len();
    alice.remove_members(&g1, &[&bob_id]).await.unwrap();
    alice
        .invite_members(&g1, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("alice re-invited bob after pending replacement supersession");
    deliver_new_events(&mut bob, &relay, &mut bob_cursor).await;
    bob.accept_group_invite(&g1).unwrap();
    assert!(
        bob.state_group_record(&g1).is_some(),
        "bob must join kind 442 re-invite after superseding pre-forget backed-off pending_replacement"
    );
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_welcome_readd_system_row_uses_join_time_while_preserving_lower_bound_history_floor() {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());

    let alice_dir = tempfile::tempdir().unwrap();
    let alice_home = AccountHome::open(alice_dir.path());
    let alice_acc = alice_home.create_account("alice").unwrap();
    let alice_id = alice_acc.account_id_hex.clone();
    let alice_app = app_with_shared_plane(
        &alice_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    let bob_dir = tempfile::tempdir().unwrap();
    let bob_home = AccountHome::open(bob_dir.path());
    let bob_acc = bob_home.create_account("bob").unwrap();
    let bob_id = bob_acc.account_id_hex.clone();
    let bob_app = app_with_shared_plane(
        &bob_dir,
        relay.clone(),
        fetcher.clone(),
        MarmotDeployment::white_noise(),
        WelcomeReceivePolicy::Transitional,
    );

    remember_test_member_inbox(&alice_app, &bob_id, "wss://relay.example");
    remember_test_member_inbox(&bob_app, &alice_id, "wss://relay.example");

    let mut alice = crate::client::boxed(|| alice_app.client("alice"))
        .await
        .unwrap();
    let mut bob = crate::client::boxed(|| bob_app.client("bob"))
        .await
        .unwrap();

    bob.publish_key_package().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);

    let g = alice
        .create_group("pq-readd-ts", &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("alice created group");
    let mut bob_cursor = 0;
    deliver_new_events(&mut bob, &relay, &mut bob_cursor).await;
    bob.accept_group_invite(&g).unwrap();
    assert!(bob.state_group_record(&g).is_some());

    // Rotate so Bob holds an unconsumed 0x8014 KeyPackage (`kp_old`), then
    // backdate only the local `wrap_sk` creation timestamp by 5 days to mirror
    // a KeyPackage published days before the eventual invite.
    let mut alice_cursor = relay.published_events.lock().unwrap().len();
    bob.run_due_maintenance().await.unwrap();
    sync_directory_from_relay(&relay, &fetcher);
    deliver_new_events(&mut alice, &relay, &mut alice_cursor).await;
    alice.retry_group_convergence(&g).await.unwrap();
    bob_cursor = relay.published_events.lock().unwrap().len();
    let kp_old = bob
        .key_package_maintenance_status()
        .unwrap()
        .and_then(|s| s.current_key_package)
        .expect("bob holds unconsumed current 0x8014 KP");
    let kp_old_ref = key_package_ref_bytes(&kp_old);
    let five_days_ago = unix_now_seconds().saturating_sub(5 * 86_400);
    let bob_storage = bob_app.account_storage("bob").unwrap();
    let mut wrap = bob_storage
        .welcome_wrap_key(&kp_old_ref)
        .unwrap()
        .expect("0x8014 wrap key exists");
    wrap.created_at = Timestamp(five_days_ago);
    bob_storage.put_welcome_wrap_key(&wrap).unwrap();

    // Remove Bob, confirm Bob observes `Removed`, then re-add Bob via kind 442.
    alice.remove_members(&g, &[&bob_id]).await.unwrap();
    deliver_new_events(&mut bob, &relay, &mut bob_cursor).await;
    bob.retry_group_convergence(&g).await.unwrap();
    let g_hex = hex::encode(g.as_slice());
    assert_eq!(
        bob_storage
            .app_storage()
            .group_self_membership(&g_hex)
            .unwrap(),
        Some(crate::SelfMembership::Removed)
    );

    let before_readd = unix_now_seconds();
    alice
        .invite_members(&g, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("alice re-invited bob via kind 442");
    deliver_new_events(&mut bob, &relay, &mut bob_cursor).await;
    let after_readd = unix_now_seconds();

    assert!(bob.state_group_record(&g).is_some(), "bob rejoined group");
    let record = bob.runtime.group_record(&g).unwrap();
    assert_eq!(
        record.local_copy_welcome_created_at,
        Some(Timestamp(five_days_ago)),
        "PQ join keeps wrap_key.created_at as conservative lower-bound history floor"
    );
    assert!(
        record.local_copy_welcome_created_at_is_lower_bound,
        "PQ join marks local_copy_welcome_created_at as lower bound only"
    );
    assert_eq!(
        record.exact_welcome_created_at(),
        None,
        "PQ join does not claim wrap_key.created_at is an exact Welcome timestamp"
    );
    assert_eq!(
        bob.post_join_maintenance_since(&g),
        Some(crate::history_floor(five_days_ago)),
        "post-join history REQ floor still uses conservative wrap-key lower bound"
    );

    let readd_rows: Vec<_> = bob_app
        .messages("bob")
        .unwrap()
        .into_iter()
        .filter(|row| {
            row.group_id_hex == g_hex
                && row.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && row.direction == "system"
                && row.source_epoch == Some(record.local_copy_install_epoch.0)
        })
        .collect();
    assert_eq!(
        readd_rows.len(),
        1,
        "expected exactly one re-added system row for PQ rejoin"
    );
    assert!(
        readd_rows[0].recorded_at >= before_readd && readd_rows[0].recorded_at <= after_readd,
        "PQ re-add system row timestamp {} must reflect join time [{before_readd}, {after_readd}], not 5-day-old wrap_sk ({five_days_ago})",
        readd_rows[0].recorded_at
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn select_key_packages_fails_closed_on_mls_signed_0x8014_modulus_violation() {
    use cgka_traits::CgkaEngine as _;

    struct ProofSigner(Keys);
    impl AccountIdentityProofSigner for ProofSigner {
        fn sign_account_identity_proof(
            &self,
            request: &AccountIdentityProofRequest,
        ) -> Result<[u8; 64], String> {
            let event = request
                .proof_event()
                .and_then(|event| event.finalize(&self.0).map_err(|err| err.to_string()))?;
            request.signature_from_signed_event(event)
        }
    }

    let bob_dir = tempfile::tempdir().unwrap();
    let bob_home = AccountHome::open(bob_dir.path());
    let bob_acc = bob_home.create_account("bob").unwrap();
    let bob_id = bob_acc.account_id_hex.clone();
    let bob_keys = bob_home.load_signing_keys("bob").unwrap();
    let bob_app = MarmotApp::with_relay(bob_dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut bob = crate::client::boxed(|| bob_app.client("bob"))
        .await
        .unwrap();

    let kp_valid = bob.publish_key_package().await.unwrap();
    let valid_meta = key_package_metadata(&kp_valid).unwrap();
    let bob_storage = bob_app.account_storage("bob").unwrap();
    let slot_hex = hex::encode([0x77_u8; 32]);
    let now = unix_now_seconds();

    // 1. Valid legacy KeyPackage (no 0x8014) in the slot at `now - 120`.
    let kp_legacy = {
        let legacy_store = storage_sqlite::SqliteAccountStorage::in_memory().unwrap();
        let legacy_components: Vec<u16> = cgka_traits::app_components::default_group_components()
            .into_iter()
            .collect();
        let mut engine = cgka_engine::EngineBuilder::new(legacy_store)
            .identity(bob_keys.public_key().to_bytes().to_vec())
            .peeler(Box::new(transport_nostr_peeler::NostrMlsPeeler::default()))
            .account_identity_proof_signer(Arc::new(ProofSigner(bob_keys.clone())))
            .supported_app_components(legacy_components)
            .build()
            .unwrap();
        engine.fresh_key_package().unwrap()
    };
    let old_record = transport_nostr::DirectoryRelayEventRecord {
        endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        event: sign_key_package_publication(
            &bob_id,
            &bob_keys,
            &slot_hex,
            kp_legacy,
            now - 120,
            "wss://relay.example",
        ),
    };

    // 2. Genuinely MLS-signed newer KeyPackage at `now - 5` carrying a valid
    //    `i` KeyPackageRef and valid Nostr signature whose `0x8014` payload
    //    violates the FIPS 203 ML-KEM-768 `< 3329` coefficient check.
    let crypto = new_crypto();
    let msg = MlsMessageIn::tls_deserialize_exact(kp_valid.bytes()).unwrap();
    let MlsMessageBodyIn::KeyPackage(mls_kp) = msg.extract() else {
        panic!("expected MLS KeyPackage");
    };
    let validated = mls_kp.validate(&crypto, ProtocolVersion::Mls10).unwrap();
    let provider = EngineOpenMlsProvider::<storage_sqlite::SqliteAccountStorage>::new(
        &crypto,
        bob_storage.mls_storage(),
    );
    let signer = SignatureKeyPair::read(
        bob_storage.mls_storage(),
        validated.leaf_node().signature_key().as_slice(),
        validated.ciphersuite().signature_algorithm(),
    )
    .unwrap();
    let mut bad_wrap_bytes = validated
        .extensions()
        .app_data_dictionary()
        .and_then(|d| d.dictionary().get(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID))
        .expect("template KP carries 0x8014")
        .to_vec();
    // Corrupt the first ML-KEM-768 12-bit coefficient pair (`0xfff = 4095 >= 3329`)
    // before MLS signing so KeyPackageIn::validate passes cleanly.
    bad_wrap_bytes[4] = 0xff;
    bad_wrap_bytes[5] = 0xff;
    let mut bad_dict = AppDataDictionary::new();
    bad_dict.insert(NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID, bad_wrap_bytes);
    let bad_kp_exts = Extensions::single(Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(bad_dict),
    ))
    .unwrap();
    let bad_bundle = MlsKeyPackage::builder()
        .key_package_lifetime(*validated.life_time())
        .key_package_extensions(bad_kp_exts)
        .leaf_node_capabilities(validated.leaf_node().capabilities().clone())
        .leaf_node_extensions(validated.leaf_node().extensions().clone())
        .mark_as_last_resort()
        .build(
            validated.ciphersuite(),
            &provider,
            &signer.signer(provider.crypto()),
            CredentialWithKey {
                credential: validated.leaf_node().credential().clone(),
                signature_key: validated.leaf_node().signature_key().clone(),
            },
        )
        .unwrap();
    let bad_mls_bytes = MlsMessageOut::from(bad_bundle.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    // Isolate the failure to 0x8014 validation: OpenMLS validation succeeds on the signed bytes.
    let bad_msg_in = MlsMessageIn::tls_deserialize_exact(&bad_mls_bytes).unwrap();
    let MlsMessageBodyIn::KeyPackage(bad_kp_in) = bad_msg_in.extract() else {
        panic!("expected MLS KeyPackage");
    };
    let bad_validated = bad_kp_in
        .validate(&crypto, ProtocolVersion::Mls10)
        .expect("bad_kp is genuinely MLS-signed and structurally valid");
    let bad_kp_ref_hex = hex::encode(bad_validated.hash_ref(&crypto).unwrap().as_slice());
    let bad_kp = KeyPackage::new(bad_mls_bytes)
        .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
    assert!(
        key_package_metadata(&bad_kp).is_err(),
        "0x8014 FIPS 203 modulus check must reject malformed wrap key"
    );

    let unsigned = NostrKeyPackagePublication {
        client_name: None,
        account_id: MemberId::new(hex::decode(&bob_id).unwrap()),
        key_package: bad_kp,
        key_package_slot_id: slot_hex,
        key_package_ref: bad_kp_ref_hex,
        mls_ciphersuite: format!("0x{:04x}", valid_meta.ciphersuite),
        mls_extensions: valid_meta
            .mls_extensions
            .iter()
            .map(|id| format!("0x{id:04x}"))
            .collect(),
        mls_proposals: valid_meta
            .mls_proposals
            .iter()
            .map(|id| format!("0x{id:04x}"))
            .collect(),
        app_components: valid_meta
            .app_components
            .iter()
            .filter(|id| **id >= PRIVATE_USE_APP_COMPONENT_ID_START)
            .map(|id| format!("0x{id:04x}"))
            .collect(),
        publish_endpoints: vec![TransportEndpoint("wss://relay.example".into())],
    }
    .to_event_at(now - 5)
    .unwrap();
    let signed = EventBuilder::new(Kind::from(KIND_MARMOT_KEY_PACKAGE as u16), unsigned.content)
        .tags(
            unsigned
                .tags
                .into_iter()
                .map(Tag::parse)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
        )
        .custom_created_at(NostrTimestamp::from_secs(now - 5))
        .finalize(&bob_keys)
        .unwrap();
    let malformed_signed_record = transport_nostr::DirectoryRelayEventRecord {
        endpoints: vec![TransportEndpoint("wss://relay.example".into())],
        event: NostrTransportEvent::from_nostr_event(&signed).unwrap(),
    };

    assert!(
        crate::key_package_records::select_key_packages_from_records(
            &bob_id,
            &[old_record, malformed_signed_record],
            bob_app.directory().directory_freshness_for_test(),
            None,
        )
        .is_err(),
        "MLS-signed newer KeyPackage failing 0x8014 modulus validation must fail closed without falling back to older legacy candidate"
    );
}

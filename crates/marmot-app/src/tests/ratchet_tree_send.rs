//! End-to-end integration tests for `marmot-protocol/mdk#3516` PR 5:
//! sending external ratchet-tree Welcomes by reference, Blossom custody,
//! expired invitations (`R12`), mixed invites, and Decision 9 founding.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_engine::DEFAULT_CIPHERSUITE;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner, account_identity_proof_component,
};
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
use cgka_engine::ratchet_tree_blob::padded_len;
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, APP_COMPONENTS_COMPONENT_ID,
    BLOSSOM_LOCATOR_KIND_V1, SAFE_AAD_COMPONENT_ID, encode_components_list,
};
use cgka_traits::ratchet_tree_reference::{
    RATCHET_TREE_REFERENCE_EXTENSION_TYPE, RatchetTreeCustodyPolicy,
};
use cgka_traits::storage::AccountDeviceSignerStorage as _;
use cgka_traits::{
    EngineError, InboxSealer as _, MemberId, RatchetTreeCustodyStorage as _, StorageProvider as _,
    Timestamp,
};
use nostr_sdk::prelude::{Event as NostrSdkEvent, FinalizeEvent as _, Keys};
use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension};
use openmls::group::MlsGroup;
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::{
    Capabilities, CredentialType, CredentialWithKey, ExtensionType, Extensions,
    KeyPackage as MlsKeyPackage, Lifetime, MlsMessageOut, OpenMlsProvider, ProposalType,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use transport_nostr_peeler::{KIND_MARMOT_GROUP_MESSAGE, KIND_MARMOT_WELCOME_RUMOR};

use super::*;
use crate::AppBlobEndpoint;
use crate::messages::AppMessageIntent;

#[expect(
    dead_code,
    reason = "test Blossom operation log retains auxiliary HTTP request fields for diagnostics"
)]
#[derive(Clone, Debug)]
struct BlossomOpLog {
    method: String,
    path: String,
    sha256: String,
    content_type: Option<String>,
    signer_pubkey: Option<String>,
    auth_t: Option<String>,
    auth_expiration: Option<u64>,
    size: usize,
}

#[derive(Default)]
struct SendBlossomState {
    base_path: String,
    blobs: HashMap<String, Vec<u8>>,
    fail_uploads: bool,
    fail_heads: bool,
    fail_deletes: bool,
    return_bin_descriptor_url: bool,
    store_then_return_malformed_descriptor: bool,
    reject_head_on_bin: bool,
    ops: Vec<BlossomOpLog>,
    gets: Vec<String>,
    deletes: Vec<(String, String)>,
}

struct SendBlossomServer {
    base_url: String,
    state: Arc<Mutex<SendBlossomState>>,
}

impl SendBlossomServer {
    fn start() -> Self {
        Self::start_with_path("")
    }

    fn start_with_path(prefix: &str) -> Self {
        let trimmed = prefix.trim().trim_end_matches('/');
        let normalized_prefix = if trimmed.is_empty() {
            String::new()
        } else if trimmed.starts_with('/') {
            trimmed.to_owned()
        } else {
            format!("/{trimmed}")
        };
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let base_url = format!("http://{addr}{normalized_prefix}");
        let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
        let state = Arc::new(Mutex::new(SendBlossomState {
            base_path: normalized_prefix,
            ..SendBlossomState::default()
        }));
        let state_bg = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state_bg);
                tokio::spawn(async move {
                    serve_send_blossom(stream, st).await;
                });
            }
        });
        Self { base_url, state }
    }

    fn set_fail_uploads(&self, fail: bool) {
        self.state.lock().unwrap().fail_uploads = fail;
    }

    fn set_fail_heads(&self, fail: bool) {
        self.state.lock().unwrap().fail_heads = fail;
    }

    fn set_return_bin_descriptor_url(&self, bin: bool) {
        self.state.lock().unwrap().return_bin_descriptor_url = bin;
    }

    fn set_store_then_return_malformed_descriptor(&self, malformed: bool) {
        self.state
            .lock()
            .unwrap()
            .store_then_return_malformed_descriptor = malformed;
    }

    fn has_blob(&self, sha_hex: &str) -> bool {
        self.state.lock().unwrap().blobs.contains_key(sha_hex)
    }

    fn evict_blob(&self, sha_hex: &str) -> Option<Vec<u8>> {
        self.state.lock().unwrap().blobs.remove(sha_hex)
    }

    fn put_count(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .ops
            .iter()
            .filter(|op| op.method == "PUT")
            .count()
    }

    fn put_ops(&self) -> Vec<BlossomOpLog> {
        self.state
            .lock()
            .unwrap()
            .ops
            .iter()
            .filter(|op| op.method == "PUT")
            .cloned()
            .collect()
    }

    fn head_count(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .ops
            .iter()
            .filter(|op| op.method == "HEAD")
            .count()
    }

    fn delete_records(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().deletes.clone()
    }

    fn blob_count(&self) -> usize {
        self.state.lock().unwrap().blobs.len()
    }
}

fn parse_blossom_auth(
    header_val: &str,
    expected_action: &str,
    expected_sha: &str,
) -> (String, u64) {
    let encoded = header_val
        .strip_prefix("Nostr ")
        .expect("Blossom auth must use Nostr scheme");
    let raw = BASE64_STANDARD
        .decode(encoded.trim())
        .expect("base64 BUD-02 auth");
    let event: NostrSdkEvent = serde_json::from_slice(&raw).expect("BUD-02 JSON event");
    event.verify().expect("BUD-02 event signature valid");
    assert_eq!(event.kind.as_u16(), 24242, "BUD-02 kind 24242");
    let mut found_t = None;
    let mut found_x = None;
    let mut found_exp = None;
    for tag in event.tags.iter() {
        let slice = tag.as_slice();
        match slice.first().map(String::as_str) {
            Some("t") => found_t = slice.get(1).cloned(),
            Some("x") => found_x = slice.get(1).cloned(),
            Some("expiration") => {
                found_exp = slice.get(1).and_then(|v| v.parse::<u64>().ok());
            }
            _ => {}
        }
    }
    assert_eq!(found_t.as_deref(), Some(expected_action));
    assert_eq!(found_x.as_deref(), Some(expected_sha));
    let exp = found_exp.expect("short-lived expiration tag on BUD-02 auth");
    assert!(
        exp > event.created_at.as_secs() && exp <= event.created_at.as_secs() + 900,
        "BUD-02 expiration must be short-lived (got exp={exp}, created={})",
        event.created_at.as_secs()
    );
    (event.pubkey.to_hex(), exp)
}

async fn serve_send_blossom(
    mut stream: tokio::net::TcpStream,
    state: Arc<Mutex<SendBlossomState>>,
) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut req_parts = req_line.split_whitespace();
    let (Some(method), Some(path)) = (req_parts.next(), req_parts.next()) else {
        return;
    };
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..header_end + content_len].to_vec();

    match method {
        "PUT" => {
            let sha_hex = hex::encode(Sha256::digest(&body));
            let content_type = headers.get("content-type").cloned();
            let auth = headers
                .get("authorization")
                .map(|v| parse_blossom_auth(v, "upload", &sha_hex));
            let (fail, bin_desc, malformed_desc, base_path, local_addr) = {
                let mut st = state.lock().unwrap();
                st.ops.push(BlossomOpLog {
                    method: "PUT".into(),
                    path: path.into(),
                    sha256: sha_hex.clone(),
                    content_type: content_type.clone(),
                    signer_pubkey: auth.as_ref().map(|(pk, _)| pk.clone()),
                    auth_t: Some("upload".into()),
                    auth_expiration: auth.as_ref().map(|(_, exp)| *exp),
                    size: body.len(),
                });
                (
                    st.fail_uploads,
                    st.return_bin_descriptor_url,
                    st.store_then_return_malformed_descriptor,
                    st.base_path.clone(),
                    stream.local_addr().unwrap(),
                )
            };
            if fail {
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
            assert_eq!(
                content_type.as_deref(),
                Some("application/octet-stream"),
                "Blossom ratchet_tree upload must use application/octet-stream"
            );
            state
                .lock()
                .unwrap()
                .blobs
                .insert(sha_hex.clone(), body.clone());
            if malformed_desc {
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\nConnection: close\r\n\r\nnot-json";
                let _ = stream.write_all(resp.as_bytes()).await;
                return;
            }
            let suffix = if bin_desc { ".bin" } else { "" };
            let url = format!("http://{local_addr}{base_path}/{sha_hex}{suffix}");
            let json = serde_json::json!({
                "url": url,
                "sha256": sha_hex,
                "size": body.len(),
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
        "HEAD" => {
            let trimmed = path.rsplit('/').next().unwrap_or("");
            let (stored, reject_bin, fail_heads) = {
                let mut st = state.lock().unwrap();
                st.ops.push(BlossomOpLog {
                    method: "HEAD".into(),
                    path: path.into(),
                    sha256: trimmed.into(),
                    content_type: None,
                    signer_pubkey: None,
                    auth_t: None,
                    auth_expiration: None,
                    size: 0,
                });
                (
                    st.blobs.get(trimmed).cloned(),
                    st.reject_head_on_bin,
                    st.fail_heads,
                )
            };
            if fail_heads {
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return;
            }
            if trimmed.ends_with(".bin") || reject_bin {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            }
            if let Some(blob) = stored {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    blob.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        }
        "GET" => {
            let trimmed = path.rsplit('/').next().unwrap_or("");
            let stored = {
                let mut st = state.lock().unwrap();
                st.gets.push(trimmed.into());
                st.blobs.get(trimmed).cloned()
            };
            if trimmed.ends_with(".bin") {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return;
            }
            if let Some(blob) = stored {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    blob.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&blob).await;
            } else {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        }
        "DELETE" => {
            let trimmed = path.rsplit('/').next().unwrap_or("");
            let (pk, exp) = parse_blossom_auth(
                headers.get("authorization").expect("DELETE needs auth"),
                "delete",
                trimmed,
            );
            let fail = {
                let mut st = state.lock().unwrap();
                st.ops.push(BlossomOpLog {
                    method: "DELETE".into(),
                    path: path.into(),
                    sha256: trimmed.into(),
                    content_type: None,
                    signer_pubkey: Some(pk.clone()),
                    auth_t: Some("delete".into()),
                    auth_expiration: Some(exp),
                    size: 0,
                });
                if !st.fail_deletes {
                    st.deletes.push((trimmed.into(), pk));
                    st.blobs.remove(trimmed);
                }
                st.fail_deletes
            };
            if fail {
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            } else {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        }
        _ => {
            let _ = stream
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
    }
}

fn app_with_send_config(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    fetcher: Option<Arc<MemberResolutionDirectoryFetcher>>,
    media_endpoints: Vec<String>,
    relay_limits: &[(&str, u64)],
) -> MarmotApp {
    let deployment = MarmotDeployment {
        new_group_media_endpoints: media_endpoints,
        relay_event_limits: relay_limits
            .iter()
            .map(|(url, limit)| RelayEventLimit {
                relay: (*url).to_owned(),
                max_event_bytes: *limit,
            })
            .collect(),
        ..MarmotDeployment::white_noise()
    };
    let mut app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_deployment(deployment)
            .with_dev_settlement_quiescence_ms(0)
            .with_device_groups(true)
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true),
    )
    .with_test_relay_client(relay.clone())
    .with_ratchet_tree_inline_threshold_for_test(65_536);
    if let Some(fetcher) = fetcher {
        app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
            Some(Duration::from_secs(120)),
            relay,
            fetcher,
            false,
        );
    }
    app
}

fn register_directory_member(
    fetcher: &MemberResolutionDirectoryFetcher,
    account: &AccountSummary,
    kp: KeyPackage,
    inbox_relay: &str,
) {
    let mut events = fetcher.events.lock().unwrap();
    events.push(member_resolution_key_package_event(account, kp));
    events.push(NostrTransportEvent::new_unsigned(
        account.account_id_hex.clone(),
        KIND_NIP65_RELAY_LIST,
        vec![vec!["r".into(), inbox_relay.into()]],
        String::new(),
        &cgka_traits::SystemWallClock,
    ));
    events.push(NostrTransportEvent::new_unsigned(
        account.account_id_hex.clone(),
        KIND_MARMOT_INBOX_RELAY_LIST,
        vec![vec!["relay".into(), inbox_relay.into()]],
        String::new(),
        &cgka_traits::SystemWallClock,
    ));
}

struct TestAccountIdentitySigner(Keys);

impl AccountIdentityProofSigner for TestAccountIdentitySigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        Ok(request
            .proof_event()?
            .finalize(&self.0)
            .map_err(|err| err.to_string())?
            .sig
            .to_bytes())
    }
}

fn build_variant_key_package(
    keys: &Keys,
    account_id_hex: &str,
    provider: &impl OpenMlsProvider,
    sig_keys: &SignatureKeyPair,
    supported_components: &[u16],
    with_0xf2e1: bool,
    with_0x800d: bool,
) -> KeyPackage {
    let account_bytes = hex::decode(account_id_hex).unwrap();
    let proof = account_identity_proof_component(
        &account_bytes,
        sig_keys.public(),
        DEFAULT_CIPHERSUITE,
        DEFAULT_CIPHERSUITE.signature_algorithm(),
        unix_now_seconds(),
        &TestAccountIdentitySigner(keys.clone()),
    )
    .unwrap();
    let mut advertised: BTreeSet<u16> = supported_components.iter().copied().collect();
    advertised.remove(&cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
    // A hand-built leaf carries no `0x8011` proof, so it must not advertise it.
    advertised.remove(&cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID);
    advertised.insert(APP_COMPONENTS_COMPONENT_ID);
    advertised.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    if with_0x800d {
        advertised.insert(ACCOUNT_DEVICES_COMPONENT_ID);
    } else {
        advertised.remove(&ACCOUNT_DEVICES_COMPONENT_ID);
    }
    let mut dict = AppDataDictionary::new();
    dict.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&advertised),
    );
    dict.insert(
        SAFE_AAD_COMPONENT_ID,
        encode_components_list(&BTreeSet::new()),
    );
    dict.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, proof);
    let leaf_extensions = Extensions::from_vec(vec![Extension::AppDataDictionary(
        AppDataDictionaryExtension::new(dict),
    )])
    .unwrap();

    let mut supported_ext = vec![
        ExtensionType::AppDataDictionary,
        ExtensionType::Unknown(0xF2D1),
    ];
    if with_0xf2e1 {
        supported_ext.push(ExtensionType::Unknown(
            RATCHET_TREE_REFERENCE_EXTENSION_TYPE,
        ));
    }
    supported_ext.sort();
    supported_ext.dedup();
    let capabilities = Capabilities::new(
        None,
        Some(&[DEFAULT_CIPHERSUITE]),
        Some(&supported_ext),
        Some(&[ProposalType::AppDataUpdate, ProposalType::from(10)]),
        Some(&[CredentialType::Basic]),
    );
    let credential = openmls::prelude::BasicCredential::new(account_bytes);
    let bundle = MlsKeyPackage::builder()
        .key_package_lifetime(Lifetime::new(30 * 24 * 60 * 60))
        .leaf_node_capabilities(capabilities)
        .leaf_node_extensions(leaf_extensions)
        .mark_as_last_resort()
        .build(
            DEFAULT_CIPHERSUITE,
            provider,
            &sig_keys.signer(provider.crypto()),
            CredentialWithKey {
                credential: credential.into(),
                signature_key: sig_keys.public().into(),
            },
        )
        .unwrap();
    let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    KeyPackage::new(kp_bytes).with_protocol_profile(cgka_traits::group::ProtocolProfile::Current)
}

fn generate_synthetic_member(
    label: &str,
    supported_components: &[u16],
    with_0xf2e1: bool,
    with_0x800d: bool,
) -> (AccountSummary, KeyPackage) {
    let keys = Keys::generate();
    let acct_hex = keys.public_key().to_hex();
    let provider = OpenMlsRustCrypto::default();
    let sig_keys = SignatureKeyPair::new(DEFAULT_CIPHERSUITE.signature_algorithm()).unwrap();
    let kp = build_variant_key_package(
        &keys,
        &acct_hex,
        &provider,
        &sig_keys,
        supported_components,
        with_0xf2e1,
        with_0x800d,
    );
    let summary = AccountSummary {
        label: label.to_owned(),
        account_id_hex: acct_hex,
        local_signing: true,
        external_signing: false,
        signed_out: false,
        unlinked: false,
    };
    (summary, kp)
}

#[expect(
    clippy::too_many_arguments,
    reason = "test fixture helper parameterizes client, relay, fetcher, capability flags, and inbox relay"
)]
async fn create_account_kp_variant(
    app: &MarmotApp,
    label: &str,
    client: &mut AppClient,
    relay: &ScriptedPushRelayClient,
    fetcher: &MemberResolutionDirectoryFetcher,
    with_0xf2e1: bool,
    with_0x800d: bool,
    inbox_relay: &str,
) -> (AccountSummary, KeyPackage) {
    let account = app.account_home().account(label).unwrap();
    remember_test_member_inbox(app, &account.account_id_hex, inbox_relay);
    let supported_components = app.supported_app_component_ids();
    if with_0xf2e1 && with_0x800d {
        let default_kp = client.publish_key_package().await.unwrap();
        // Classical pin: these tests size Welcomes against the inline and
        // reference thresholds with `0x0001` leaves, so the directory offers
        // only the primary (`0x0001`) KeyPackage and groups found on it. The
        // shipped default also publishes a `0x0020` one (#3973).
        let primary_slot = client
            .key_package_maintenance_status()
            .unwrap()
            .expect("a KeyPackage lifecycle")
            .stable_slot_id;
        let published = relay.published_events.lock().unwrap().clone();
        let kp_event = published
            .iter()
            .rev()
            .find(|ev| {
                ev.pubkey == account.account_id_hex
                    && ev.kind == KIND_MARMOT_KEY_PACKAGE
                    && ev.tags.iter().any(|tag| {
                        tag.first().is_some_and(|name| name == "d")
                            && tag.get(1) == Some(&primary_slot)
                    })
            })
            .cloned()
            .expect("published primary KeyPackage event on relay");
        let nip65_event = published
            .iter()
            .rev()
            .find(|ev| ev.pubkey == account.account_id_hex && ev.kind == KIND_NIP65_RELAY_LIST)
            .cloned();
        let inbox_event = published
            .iter()
            .rev()
            .find(|ev| {
                ev.pubkey == account.account_id_hex && ev.kind == KIND_MARMOT_INBOX_RELAY_LIST
            })
            .cloned();
        let mut events = fetcher.events.lock().unwrap();
        events.push(kp_event);
        events.push(nip65_event.unwrap_or_else(|| {
            NostrTransportEvent::new_unsigned(
                account.account_id_hex.clone(),
                KIND_NIP65_RELAY_LIST,
                vec![vec!["r".into(), inbox_relay.into()]],
                String::new(),
                &cgka_traits::SystemWallClock,
            )
        }));
        events.push(inbox_event.unwrap_or_else(|| {
            NostrTransportEvent::new_unsigned(
                account.account_id_hex.clone(),
                KIND_MARMOT_INBOX_RELAY_LIST,
                vec![vec!["relay".into(), inbox_relay.into()]],
                String::new(),
                &cgka_traits::SystemWallClock,
            )
        }));
        (account, default_kp)
    } else {
        let crypto = new_crypto();
        let storage = app.account_storage(label).unwrap();
        let self_id = client.runtime.self_id().clone();
        let signer_row = storage.account_device_signer(&self_id).unwrap().unwrap();
        let signer = SignatureKeyPair::read(
            storage.mls_storage(),
            &signer_row.mls_signature_public_key,
            DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let provider =
            EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, storage.mls_storage());
        let keys = app.account_home().load_signing_keys(label).unwrap();
        let kp = build_variant_key_package(
            &keys,
            &account.account_id_hex,
            &provider,
            &signer,
            &supported_components,
            with_0xf2e1,
            with_0x800d,
        );
        register_directory_member(fetcher, &account, kp.clone(), inbox_relay);
        (account, kp)
    }
}

async fn deliver_to_client(client: &mut AppClient, relay: &ScriptedPushRelayClient) {
    let events = relay.published_events.lock().unwrap().clone();
    let account = client
        .app
        .account_home()
        .account(&client.state.label)
        .unwrap();
    for event in &events {
        let plane = match event.kind {
            1059 if event.tags.iter().any(|tag| {
                tag.first().is_some_and(|v| v == "p") && tag.get(1) == Some(&account.account_id_hex)
            }) =>
            {
                cgka_traits::TransportDeliveryPlane::AccountInbox
            }
            KIND_MARMOT_GROUP_MESSAGE => cgka_traits::TransportDeliveryPlane::Group,
            _ => continue,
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
            .unwrap();
    }
    let _ = client.sync().await;
}

async fn setup_large_capable_group(
    alice: &mut AppClient,
    fetcher: &MemberResolutionDirectoryFetcher,
    extra_leaves: usize,
) -> GroupId {
    let supported_components = alice.app.supported_app_component_ids();
    let mut filler_accounts = Vec::with_capacity(extra_leaves);
    for i in 0..extra_leaves {
        let (acct, kp) =
            generate_synthetic_member(&format!("filler-{i}"), &supported_components, true, true);
        register_directory_member(fetcher, &acct, kp, "wss://relay.example");
        remember_test_member_inbox(&alice.app, &acct.account_id_hex, "wss://relay.example");
        filler_accounts.push(acct.account_id_hex);
    }
    let refs: Vec<&str> = filler_accounts.iter().map(String::as_str).collect();
    alice
        .create_group("large capable group", &refs)
        .await
        .unwrap()
        .operation
        .expect("large group created")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_form_choice_small_inline_large_external_and_subsequent_inline() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom_group_a = SendBlossomServer::start();
    let blossom_group_b = SendBlossomServer::start();
    let blossom_group_c = SendBlossomServer::start();
    let blossom_inviter = SendBlossomServer::start();
    blossom_group_a.set_return_bin_descriptor_url(true);
    blossom_group_b.set_return_bin_descriptor_url(true);

    // The group's servers are deployment servers too, so Carol's device may
    // fetch her invite's tree from them.
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![
            blossom_inviter.base_url.clone(),
            blossom_group_a.base_url.clone(),
            blossom_group_b.base_url.clone(),
        ],
        &[],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    home.create_account("carol").unwrap();
    home.create_account("dave").unwrap();

    let mut bob = app.client("bob").await.unwrap();
    let (bob_acc, _) = create_account_kp_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut carol = app.client("carol").await.unwrap();
    let (carol_acc, _) = create_account_kp_variant(
        &app,
        "carol",
        &mut carol,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut dave = app.client("dave").await.unwrap();
    let (dave_acc, _) = create_account_kp_variant(
        &app,
        "dave",
        &mut dave,
        &relay,
        &fetcher,
        false,
        true,
        "wss://relay.example",
    )
    .await;

    let mut alice = app.client("alice").await.unwrap();

    // 1. Small group (<= 64 KiB) stays inline with zero Blossom PUTs.
    let small_res = alice
        .create_group("small group", &[bob_acc.account_id_hex.as_str()])
        .await
        .unwrap();
    assert!(
        small_res
            .member_outcomes
            .iter()
            .any(|o| o.account_id_hex == bob_acc.account_id_hex
                && o.status == MemberResolutionStatus::Selected),
        "bob must be selected for small_group: {:?}",
        small_res.member_outcomes
    );
    let small_group = small_res.operation.unwrap();
    assert_eq!(blossom_inviter.put_count(), 0);
    deliver_to_client(&mut bob, &relay).await;
    assert!(
        bob.state_group_record(&small_group).is_some(),
        "bob must join small_group (published={}, pending={:?})",
        relay.published_events.lock().unwrap().len(),
        bob.pending_welcome_deliveries()
    );

    // 2. Large group (> 64 KiB sealed inline Welcome): uses external reference (R7),
    // prefers group `default_blob_endpoints` over `new_group_media_endpoints`, caps at 2 endpoints,
    // rejects `.bin` in canonical locator, uses NIP-44 un-capped padding, fresh distinct ephemeral pubkeys.
    let large_group = setup_large_capable_group(&mut alice, &fetcher, 57).await;
    alice
        .replace_encrypted_media_blob_endpoints(
            &large_group,
            vec![
                AppBlobEndpoint {
                    locator_kind: BLOSSOM_LOCATOR_KIND_V1.into(),
                    base_url: blossom_group_a.base_url.clone(),
                },
                AppBlobEndpoint {
                    locator_kind: BLOSSOM_LOCATOR_KIND_V1.into(),
                    base_url: blossom_group_b.base_url.clone(),
                },
                AppBlobEndpoint {
                    locator_kind: BLOSSOM_LOCATOR_KIND_V1.into(),
                    base_url: blossom_group_c.base_url.clone(),
                },
            ],
        )
        .await
        .unwrap();
    // Create phase above may have already uploaded founding tree to blossom_inviter.
    let inviter_puts_after_create = blossom_inviter.put_count();
    let group_puts_before_add = blossom_group_a.put_count();

    alice
        .invite_members_with_plan(
            &large_group,
            &[carol_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();

    // Group endpoints used, max 2 (`a` and `b`), `c` and `inviter` untouched!
    assert_eq!(blossom_group_a.put_count(), group_puts_before_add + 1);
    assert_eq!(blossom_group_b.put_count(), 1);
    assert_eq!(blossom_group_c.put_count(), 0, "capped at 2 endpoints");
    assert_eq!(
        blossom_inviter.put_count(),
        inviter_puts_after_create,
        "group endpoints preferred over inviter endpoints"
    );

    // Check R5 properties on the uploaded blob + wrap tag (extensionless URLs even when server returned .bin).
    let puts_a = blossom_group_a.put_ops();
    let add_put = puts_a.last().unwrap();
    assert!(add_put.size > 32);
    let inner_padded = add_put.size - 12 - 4 - 16;
    assert_eq!(inner_padded, padded_len(inner_padded).unwrap());
    assert!(
        add_put.signer_pubkey.as_deref()
            != Some(home.account("alice").unwrap().account_id_hex.as_str()),
        "ephemeral key must not equal inviter identity"
    );
    if puts_a.len() >= 2 {
        assert_ne!(puts_a[0].signer_pubkey, puts_a[1].signer_pubkey);
    }

    let stored_blobs = alice
        .runtime
        .list_outbound_ratchet_tree_blobs(Some(&large_group), None)
        .unwrap();
    assert!(!stored_blobs.is_empty());
    for blob in &stored_blobs {
        for loc in &blob.locators {
            assert!(
                !loc.value.ends_with(".bin"),
                "canonical URL must omit .bin: {}",
                loc.value
            );
        }
    }

    // Group must NEVER promote 0xF2E1 into RequiredCapabilities and keeps RatchetTree extension enabled.
    let alice_storage = app.account_storage("alice").unwrap();
    let crypto = new_crypto();
    let provider =
        EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, alice_storage.mls_storage());
    let mls_group = MlsGroup::load(
        provider.storage(),
        &openmls::group::GroupId::from_slice(large_group.as_slice()),
    )
    .unwrap()
    .unwrap();
    let has_f2e1_required = mls_group
        .extensions()
        .iter()
        .find_map(|ext| match ext {
            Extension::RequiredCapabilities(rc) => Some(rc.extension_types().contains(
                &ExtensionType::Unknown(RATCHET_TREE_REFERENCE_EXTENSION_TYPE),
            )),
            _ => None,
        })
        .unwrap_or(false);
    assert!(
        !has_f2e1_required,
        "0xF2E1 must NEVER be promoted into RequiredCapabilities"
    );

    // Verify Carol's published external Welcome uses kind 442 (`0x8014` KeyPackage) and
    // carries the non-`.bin` reference, then Carol joins via Blossom.
    let carol_secret = app
        .account_home()
        .load_signing_keys("carol")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let carol_keys = Keys::parse(&carol_secret).unwrap();
    let carol_sealer = transport_nostr_peeler::NostrInboxSealer::new(
        Arc::new(carol_keys.clone()),
        Arc::new(cgka_traits::SystemWallClock),
    )
    .with_welcome_wrap_key_source(Arc::new(app.account_storage("carol").unwrap()));
    let mut found_carol_ref = false;
    let published = relay.published_events.lock().unwrap().clone();
    for ev in &published {
        if ev.kind == 1059
            && let Ok(verified) = ev.to_verified_nostr_event()
            && let Ok(unwrapped) = nostr::nips::nip59::extract_rumor(&carol_keys, &verified)
        {
            assert_ne!(
                unwrapped.rumor.kind.as_u16(),
                KIND_MARMOT_WELCOME_RUMOR,
                "Carol's 0x8014 KeyPackage must not downgrade to legacy kind 444"
            );
            if unwrapped.rumor.kind.as_u16() == transport_nostr_peeler::KIND_MARMOT_PQ_WELCOME_RUMOR
            {
                assert!(
                    unwrapped.rumor.tags.is_empty(),
                    "kind 442 rumor must carry empty tags"
                );
                let msg = ev.to_transport_message().unwrap();
                let peeled = carol_sealer
                    .unseal(&msg)
                    .await
                    .expect("Carol's kind 442 external Welcome must unseal cleanly");
                if let cgka_traits::ingest::PeeledContent::Welcome {
                    ratchet_tree_reference: Some(reference),
                    ..
                } = peeled.content
                {
                    assert!(
                        reference
                            .locators
                            .iter()
                            .all(|loc| !loc.value.ends_with(".bin")),
                        "PQ Welcome ratchet_tree locator must omit .bin: {:?}",
                        reference.locators
                    );
                    found_carol_ref = true;
                }
            }
        }
    }
    assert!(
        found_carol_ref,
        "expected kind 442 external Welcome with ratchet_tree reference for Carol"
    );
    deliver_to_client(&mut carol, &relay).await;
    assert_eq!(
        carol.drive_ratchet_tree_fetches_for_test().await.unwrap(),
        1
    );
    assert!(carol.state_group_record(&large_group).is_some());

    // 3. Subsequent inline Commit in the same group (to legacy Dave with high inbox limit) still
    // carries full inline tree because group's `use_ratchet_tree_extension` stayed true.
    let puts_before_dave = blossom_group_a.put_count();
    alice
        .invite_members_with_plan(
            &large_group,
            &[dave_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    assert_eq!(
        blossom_group_a.put_count(),
        puts_before_dave,
        "legacy invitee must use inline Welcome without Blossom PUT"
    );
    deliver_to_client(&mut dave, &relay).await;
    assert!(dave.state_group_record(&large_group).is_some());
}

/// Under the 1 MiB inline threshold, a later invite still goes by reference
/// when its inline Welcome passes the invitee's known inbox limit, or passes
/// the unknown-relay floor (`COMMIT_SIZE_FLOOR_BYTES`) where that limit is
/// unknown, whether it runs alone or as a batch of a durable mixed plan.
/// Inline, the known-limit case would be refused unsent as `EventTooLarge`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_invite_too_large_for_the_inbox_goes_by_reference_under_the_inline_threshold() {
    const TIGHT_INBOX: &str = "wss://tight-inbox.example";
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[(TIGHT_INBOX, 28_000)],
    )
    .with_ratchet_tree_inline_threshold_for_test(
        cgka_traits::ratchet_tree_reference::RATCHET_TREE_INLINE_THRESHOLD_BYTES,
    );
    let home = app.account_home();
    for name in ["alice", "bob", "carol", "dave", "erin"] {
        home.create_account(name).unwrap();
    }
    let mut bob = app.client("bob").await.unwrap();
    let (bob_acc, _) = create_account_kp_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        true,
        true,
        TIGHT_INBOX,
    )
    .await;
    let mut carol = app.client("carol").await.unwrap();
    let (carol_acc, _) = create_account_kp_variant(
        &app,
        "carol",
        &mut carol,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut dave = app.client("dave").await.unwrap();
    let (dave_acc, _) = create_account_kp_variant(
        &app,
        "dave",
        &mut dave,
        &relay,
        &fetcher,
        false,
        true,
        "wss://relay.example",
    )
    .await;
    let mut erin = app.client("erin").await.unwrap();
    let (erin_acc, _) = create_account_kp_variant(
        &app,
        "erin",
        &mut erin,
        &relay,
        &fetcher,
        true,
        true,
        TIGHT_INBOX,
    )
    .await;
    let mut alice = app.client("alice").await.unwrap();

    // Known limit: Bob's inline Welcome into a 3-member group (about 33 KB)
    // passes his 28,000-byte inbox; the referenced one fits.
    let small = setup_large_capable_group(&mut alice, &fetcher, 2).await;
    let puts_before_bob = blossom.put_count();
    alice
        .invite_members_with_plan(
            &small,
            &[bob_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .expect("an invite over a known inbox limit goes by reference");
    assert_eq!(blossom.put_count(), puts_before_bob + 1);
    deliver_to_client(&mut bob, &relay).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(bob.state_group_record(&small).is_some());

    // Unknown limit: Carol's inline Welcome into a 101-member group (about
    // 150 KB) passes the 128 KiB floor, far under the 1 MiB threshold.
    let large = setup_large_capable_group(&mut alice, &fetcher, 100).await;
    let puts_before_carol = blossom.put_count();
    alice
        .invite_members_with_plan(
            &large,
            &[carol_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .expect("an invite over the unknown-relay floor goes by reference");
    assert_eq!(blossom.put_count(), puts_before_carol + 1);
    deliver_to_client(&mut carol, &relay).await;
    assert_eq!(
        carol.drive_ratchet_tree_fetches_for_test().await.unwrap(),
        1
    );
    assert!(carol.state_group_record(&large).is_some());

    // Known limit on a durable plan: invited beside legacy Dave, Erin's
    // batch keeps its reference when it runs, and Dave's stays inline.
    let mixed = setup_large_capable_group(&mut alice, &fetcher, 2).await;
    let puts_before_mixed = blossom.put_count();
    alice
        .invite_members_with_plan(
            &mixed,
            &[
                dave_acc.account_id_hex.as_str(),
                erin_acc.account_id_hex.as_str(),
            ],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .expect("a mixed invite over a known inbox limit runs its reference batch");
    assert_eq!(blossom.put_count(), puts_before_mixed + 1);
    deliver_to_client(&mut dave, &relay).await;
    assert!(dave.state_group_record(&mixed).is_some());
    deliver_to_client(&mut erin, &relay).await;
    assert_eq!(erin.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    assert!(erin.state_group_record(&mixed).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r5_upload_failure_fallback_or_typed_refusal() {
    // 1. Default 2 MiB relay limits: Blossom upload failure rolls back external Commit and falls back to inline.
    let dir1 = tempfile::tempdir().unwrap();
    let relay1 = Arc::new(ScriptedPushRelayClient::default());
    let fetcher1 = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom1 = SendBlossomServer::start();
    let app1 = app_with_send_config(
        &dir1,
        relay1.clone(),
        Some(fetcher1.clone()),
        vec![blossom1.base_url.clone()],
        &[],
    );
    let home1 = app1.account_home();
    home1.create_account("alice").unwrap();
    home1.create_account("bob").unwrap();
    let mut bob1 = app1.client("bob").await.unwrap();
    let (bob1_acc, _) = create_account_kp_variant(
        &app1,
        "bob",
        &mut bob1,
        &relay1,
        &fetcher1,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut alice1 = app1.client("alice").await.unwrap();
    let large1 = setup_large_capable_group(&mut alice1, &fetcher1, 57).await;

    let commits_before = relay1
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == KIND_MARMOT_GROUP_MESSAGE)
        .count();
    let blobs_before = blossom1.blob_count();
    blossom1.set_fail_uploads(true);
    let outcome = alice1
        .invite_members_with_plan(
            &large1,
            &[bob1_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    assert!(outcome.result.operation.is_some());
    assert_eq!(blossom1.blob_count(), blobs_before);
    // Inline fallback published 1 Commit and Bob joined!
    let commits_after = relay1
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == KIND_MARMOT_GROUP_MESSAGE)
        .count();
    assert_eq!(commits_after, commits_before + 1);
    deliver_to_client(&mut bob1, &relay1).await;
    assert!(bob1.state_group_record(&large1).is_some());

    // 2. Tight 32 KiB inbox relay limit: Blossom upload failure publishes NOTHING, claims NOTHING,
    // and fails with AppError::RatchetTreeBlobUploadFailed.
    let dir2 = tempfile::tempdir().unwrap();
    let relay2 = Arc::new(ScriptedPushRelayClient::default());
    let fetcher2 = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom2 = SendBlossomServer::start();
    let app2 = app_with_send_config(
        &dir2,
        relay2.clone(),
        Some(fetcher2.clone()),
        vec![blossom2.base_url.clone()],
        &[("wss://tight-inbox.example", 32_768)],
    );
    let home2 = app2.account_home();
    home2.create_account("alice").unwrap();
    home2.create_account("bob").unwrap();
    let mut bob2 = app2.client("bob").await.unwrap();
    let (bob2_acc, _) = create_account_kp_variant(
        &app2,
        "bob",
        &mut bob2,
        &relay2,
        &fetcher2,
        true,
        true,
        "wss://tight-inbox.example",
    )
    .await;
    let mut alice2 = app2.client("alice").await.unwrap();
    let large2 = setup_large_capable_group(&mut alice2, &fetcher2, 57).await;

    let commits_before2 = relay2
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == KIND_MARMOT_GROUP_MESSAGE)
        .count();
    blossom2.set_fail_uploads(true);
    let err = alice2
        .invite_members_with_plan(
            &large2,
            &[bob2_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .expect_err("must refuse when Blossom fails and inline does not fit relay limits");
    assert!(
        matches!(err, AppError::RatchetTreeBlobUploadFailed),
        "got {err:?}"
    );
    let commits_after2 = relay2
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == KIND_MARMOT_GROUP_MESSAGE)
        .count();
    assert_eq!(
        commits_after2, commits_before2,
        "upload failure must publish nothing"
    );
    assert!(
        alice2.invite_plans(Some(&large2)).unwrap().is_empty(),
        "single-commit fast path must not create an invite plan on refusal"
    );

    // 3. Multi-batch durable plan with inline legacy + external tight-inbox invitee:
    // inline legacy batch confirms while external batch records Failed(BlobUploadFailed).
    home2.create_account("leg2").unwrap();
    let mut leg2 = app2.client("leg2").await.unwrap();
    let (leg2_acc, _) = create_account_kp_variant(
        &app2,
        "leg2",
        &mut leg2,
        &relay2,
        &fetcher2,
        false,
        true,
        "wss://relay.example",
    )
    .await;
    let mixed_outcome = alice2
        .invite_members_with_plan(
            &large2,
            &[
                leg2_acc.account_id_hex.as_str(),
                bob2_acc.account_id_hex.as_str(),
            ],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    let plan = mixed_outcome
        .plan
        .expect("mixed invite persists durable plan");
    let leg_member = plan
        .members
        .iter()
        .find(|m| m.account_id_hex == leg2_acc.account_id_hex)
        .expect("leg2 in plan");
    assert!(matches!(
        leg_member.status,
        crate::AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    let bob_member = plan
        .members
        .iter()
        .find(|m| m.account_id_hex == bob2_acc.account_id_hex)
        .expect("bob2 in plan");
    assert!(matches!(
        bob_member.status,
        crate::AppInvitePlanMemberStatus::Failed(
            crate::AppInvitePlanMemberFailure::BlobUploadFailed
        )
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_mixed_capability_invite_splits_inline_first_reference_second_and_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();

    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("cap1").unwrap();
    home.create_account("leg1").unwrap();
    home.create_account("cap2").unwrap();
    home.create_account("leg2").unwrap();

    let mut cap1 = app.client("cap1").await.unwrap();
    let (cap1_acc, _) = create_account_kp_variant(
        &app,
        "cap1",
        &mut cap1,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut leg1 = app.client("leg1").await.unwrap();
    let (leg1_acc, _) = create_account_kp_variant(
        &app,
        "leg1",
        &mut leg1,
        &relay,
        &fetcher,
        false,
        true,
        "wss://relay.example",
    )
    .await;
    let mut cap2 = app.client("cap2").await.unwrap();
    let (cap2_acc, _) = create_account_kp_variant(
        &app,
        "cap2",
        &mut cap2,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut leg2 = app.client("leg2").await.unwrap();
    let (leg2_acc, _) = create_account_kp_variant(
        &app,
        "leg2",
        &mut leg2,
        &relay,
        &fetcher,
        false,
        true,
        "wss://relay.example",
    )
    .await;

    let mut alice = app.client("alice").await.unwrap();
    // Sized so all four invitees' inline Welcome passes 64 KiB while the two
    // legacy invitees' fits: the fillers are classical leaves, and alice's own
    // leaf carries her ~3.9 KB `0x8011` proof (about 14 classical leaves).
    let group_id = setup_large_capable_group(&mut alice, &fetcher, 43).await;

    // Gate before batch 2 (`Reference` batch) so we test restart persistence mid-plan too.
    alice.test_fail_invite_plan_pre_batch_at_confirmed = Some(1);
    let outcome = alice
        .invite_members_with_plan(
            &group_id,
            &[
                cap1_acc.account_id_hex.as_str(),
                leg1_acc.account_id_hex.as_str(),
                cap2_acc.account_id_hex.as_str(),
                leg2_acc.account_id_hex.as_str(),
            ],
            &[
                leg2_acc.account_id_hex.as_str(),
                cap2_acc.account_id_hex.as_str(),
            ],
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    let plan = outcome.plan.expect("mixed invite creates durable plan");
    assert_eq!(plan.status, crate::AppInvitePlanStatus::Active);
    // Inline batch (`leg1`, `leg2`) ran FIRST; `cap1`, `cap2` remain pending in Reference batch!
    for member in &plan.members {
        if member.account_id_hex == leg1_acc.account_id_hex
            || member.account_id_hex == leg2_acc.account_id_hex
        {
            assert_eq!(member.tree_mode, crate::AppInviteTreeMode::Inline);
            assert!(matches!(
                member.status,
                crate::AppInvitePlanMemberStatus::Confirmed { .. }
            ));
        } else {
            assert_eq!(member.tree_mode, crate::AppInviteTreeMode::Reference);
            assert_eq!(member.status, crate::AppInvitePlanMemberStatus::Pending);
        }
    }
    assert_eq!(plan.pending_batches.len(), 1);
    assert_eq!(
        plan.pending_batches[0].tree_mode,
        crate::AppInviteTreeMode::Reference
    );

    // Reopen Alice (`MarmotApp` restart), bypass backoff by invoking maintenance / plan drive,
    // verify the confirmed inline batch is NOT repeated and the Reference batch now runs!
    drop(alice);
    drop(cap1);
    drop(leg1);
    drop(cap2);
    drop(leg2);
    drop(app);
    let app_restarted = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[],
    );
    app_restarted
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .wake_active_invite_plans(0)
        .unwrap();
    let mut alice_restarted = app_restarted.client("alice").await.unwrap();
    let commits_before_resume = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == KIND_MARMOT_GROUP_MESSAGE)
        .count();
    let confirmed = alice_restarted
        .advance_durable_invite_plans()
        .await
        .unwrap();
    assert_eq!(
        confirmed, 1,
        "only Reference batch remains to confirm after restart"
    );
    let commits_after_resume = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == KIND_MARMOT_GROUP_MESSAGE)
        .count();
    assert_eq!(commits_after_resume, commits_before_resume + 1);

    let finished_plan = alice_restarted.invite_plan(&plan.plan_id).unwrap().unwrap();
    assert_eq!(finished_plan.status, crate::AppInvitePlanStatus::Completed);

    // Check deferred initial_admins: BOTH leg2 and cap2 became group admins!
    let admins = alice_restarted.runtime.admin_pubkeys(&group_id).unwrap();
    let to_32 = |hex_str: &str| -> [u8; 32] { hex::decode(hex_str).unwrap().try_into().unwrap() };
    assert!(admins.contains(&to_32(&leg2_acc.account_id_hex)));
    assert!(admins.contains(&to_32(&cap2_acc.account_id_hex)));
    assert!(!admins.contains(&to_32(&leg1_acc.account_id_hex)));

    // All four invited members receive Welcomes and join (inline for leg1/leg2, Blossom for cap1/cap2).
    let mut leg1_r = app_restarted.client("leg1").await.unwrap();
    deliver_to_client(&mut leg1_r, &relay).await;
    assert!(leg1_r.state_group_record(&group_id).is_some());
    let mut cap1_r = app_restarted.client("cap1").await.unwrap();
    deliver_to_client(&mut cap1_r, &relay).await;
    assert_eq!(
        cap1_r.drive_ratchet_tree_fetches_for_test().await.unwrap(),
        1
    );
    assert!(cap1_r.state_group_record(&group_id).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r8_custody_no_early_delete_repair_restart_abandon_deadline_and_r12() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();

    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("carol").unwrap();
    home.create_account("dave").unwrap();
    home.create_account("erin").unwrap();

    let mut carol = app.client("carol").await.unwrap();
    let (carol_acc, _) = create_account_kp_variant(
        &app,
        "carol",
        &mut carol,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut dave = app.client("dave").await.unwrap();
    let (dave_acc, _) = create_account_kp_variant(
        &app,
        "dave",
        &mut dave,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut erin = app.client("erin").await.unwrap();
    let (erin_acc, _) = create_account_kp_variant(
        &app,
        "erin",
        &mut erin,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;

    let mut alice = app.client("alice").await.unwrap();
    alice
        .runtime
        .set_ratchet_tree_custody_policy(RatchetTreeCustodyPolicy {
            retention_secs: 30 * 24 * 60 * 60,
            repair_check_interval_secs: 0,
        });
    let group_id = setup_large_capable_group(&mut alice, &fetcher, 57).await;

    alice
        .invite_members_with_plan(
            &group_id,
            &[
                carol_acc.account_id_hex.as_str(),
                dave_acc.account_id_hex.as_str(),
                erin_acc.account_id_hex.as_str(),
            ],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();

    let add_blob = alice
        .runtime
        .list_outbound_ratchet_tree_blobs(Some(&group_id), None)
        .unwrap()
        .into_iter()
        .max_by_key(|b| b.target_epoch.0)
        .unwrap();
    let sha_hex = hex::encode(add_blob.blob_sha256);
    assert!(add_blob.available_until.is_some());
    assert!(blossom.has_blob(&sha_hex));

    // Carol joins AND Erin sends an MLS app message -> blob is NEVER deleted early on completion evidence!
    deliver_to_client(&mut carol, &relay).await;
    assert_eq!(
        carol.drive_ratchet_tree_fetches_for_test().await.unwrap(),
        1
    );
    deliver_to_client(&mut erin, &relay).await;
    assert_eq!(erin.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    erin.accept_group_invite(&group_id).unwrap();
    let _ = crate::client::boxed(|| {
        erin.send_app_event(
            &group_id,
            AppMessageIntent::Chat {
                content: "hello from erin".to_owned(),
            },
        )
    })
    .await
    .unwrap();
    deliver_to_client(&mut alice, &relay).await;

    assert!(
        blossom.delete_records().is_empty(),
        "released blob must never delete early"
    );
    assert!(blossom.has_blob(&sha_hex));

    // Evict blob on Blossom, reopen/restart Alice, run custody pass -> HEAD detects missing and re-uploads!
    let evicted = blossom.evict_blob(&sha_hex).expect("blob existed");
    assert!(!blossom.has_blob(&sha_hex));
    drop(alice);
    drop(carol);
    drop(dave);
    drop(erin);
    drop(app);

    let app2 = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[],
    );
    let mut alice2 = app2.client("alice").await.unwrap();
    alice2
        .runtime
        .set_ratchet_tree_custody_policy(RatchetTreeCustodyPolicy {
            retention_secs: 30 * 24 * 60 * 60,
            repair_check_interval_secs: 0,
        });
    assert!(alice2.run_ratchet_tree_custody_pass_now().await.unwrap() >= 1);
    assert!(blossom.head_count() >= 1);
    assert!(
        blossom.has_blob(&sha_hex),
        "lost blob must be re-uploaded on custody check"
    );
    assert_eq!(
        blossom.state.lock().unwrap().blobs.get(&sha_hex).unwrap(),
        &evicted,
        "re-uploaded ciphertext must be identical"
    );

    // Abandoned Commit deletes its blob: condemn via commit / hydration / lost branch.
    let fake_commit = cgka_traits::MessageId::new(vec![0x77; 32]);
    let fake_sha = [0x88; 32];
    let fake_sha_hex = hex::encode(fake_sha);
    let upload_keys = Keys::generate();
    let blob_rec = cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob {
        blob_sha256: fake_sha,
        blob_size: 64,
        group_id: group_id.clone(),
        source_epoch: cgka_traits::EpochId(1),
        target_epoch: cgka_traits::EpochId(2),
        origin_commit_id: Some(fake_commit),
        ciphertext: vec![0x42; 64],
        upload_secret_key: upload_keys.secret_key().to_secret_bytes(),
        locators: vec![cgka_traits::RatchetTreeLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.into(),
            value: format!("{}/{fake_sha_hex}", blossom.base_url),
        }],
        attempted_locators: Vec::new(),
        state: cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::Uploaded,
        created_at: unix_now_seconds(),
        uploaded_at: Some(unix_now_seconds()),
        available_until: None,
        last_verified_at: None,
        repair_attempts: 0,
        delete_attempts: 0,
        next_retry_at: None,
        condemn_reason: None,
    };
    blossom
        .state
        .lock()
        .unwrap()
        .blobs
        .insert(fake_sha_hex.clone(), vec![0x42; 64]);
    app2.account_storage("alice")
        .unwrap()
        .put_outbound_ratchet_tree_blob(&blob_rec)
        .unwrap();
    alice2
        .runtime
        .condemn_ratchet_tree_blob_by_sha256(&fake_sha, "abandoned_test", true)
        .unwrap();
    assert!(alice2.run_ratchet_tree_custody_pass_now().await.unwrap() >= 1);
    assert!(!blossom.has_blob(&fake_sha_hex));
    assert!(
        blossom
            .delete_records()
            .iter()
            .any(|(sha, pk)| sha == &fake_sha_hex && pk == &upload_keys.public_key().to_hex())
    );

    // Advance past `available_until` -> releases expired deadline, DELETEs live blob via ephemeral key,
    // and records R12 expired invitation ONLY for Dave (since Carol & Erin already completed / proved participation)!
    let until = add_blob.available_until.unwrap();
    alice2
        .runtime
        .reconcile_ratchet_tree_custody(until + 1)
        .unwrap();
    assert!(alice2.run_ratchet_tree_custody_pass_now().await.unwrap() >= 1);
    assert!(
        !blossom.has_blob(&sha_hex),
        "released blob must be deleted at available_until"
    );
    assert!(
        blossom
            .delete_records()
            .iter()
            .any(|(sha, _)| sha == &sha_hex)
    );

    // Only Dave (no Commit and no app message) surfaces as an expired invitation notice (R12);
    // Carol? Carol didn't commit/send app message yet? Wait: let's check both Dave and Erin!
    // Erin sent an app message -> NEVER flagged expired! Dave joined nothing -> flagged expired!
    let expired = alice2.expired_invitations(Some(&group_id)).unwrap();
    assert!(
        !expired
            .iter()
            .any(|n| n.invitee_account_id_hex == erin_acc.account_id_hex),
        "Erin sent an MLS app message on canonical branch and must not be marked expired"
    );
    let dave_notice = expired
        .iter()
        .find(|n| n.invitee_account_id_hex == dave_acc.account_id_hex)
        .expect("Dave never joined and must surface an R12 expired invitation")
        .clone();
    alice2
        .dismiss_expired_invitation(&dave_notice.custody_id)
        .unwrap();
    let after_dismiss = alice2.expired_invitations(Some(&group_id)).unwrap();
    assert!(
        !after_dismiss
            .iter()
            .any(|n| n.custody_id == dave_notice.custody_id)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_decision9_mixed_founding_legacy_plan_admins_and_0x800d_refusal() {
    // 1. Legacy invitee lacking 0x800d during Decision 9 mixed founding is refused IMMEDIATELY
    // with EngineError::MissingRequiredCapabilities (`missing_required_capabilities`),
    // creating no group, planning no Add, publishing nothing.
    let dir1 = tempfile::tempdir().unwrap();
    let relay1 = Arc::new(ScriptedPushRelayClient::default());
    let fetcher1 = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom1 = SendBlossomServer::start();
    let app1 = app_with_send_config(
        &dir1,
        relay1.clone(),
        Some(fetcher1.clone()),
        vec![blossom1.base_url.clone()],
        &[("wss://cap-tight.example", 49_152)],
    );
    let home1 = app1.account_home();
    home1.create_account("alice").unwrap();
    home1.create_account("legacy_no_800d").unwrap();
    let mut legacy_no_800d = app1.client("legacy_no_800d").await.unwrap();
    let (legacy_no_800d_acc, _) = create_account_kp_variant(
        &app1,
        "legacy_no_800d",
        &mut legacy_no_800d,
        &relay1,
        &fetcher1,
        false,
        false,
        "wss://relay.example",
    )
    .await;
    let supported_components1 = app1.supported_app_component_ids();
    let mut capable_refs1 = Vec::new();
    for i in 0..58 {
        let (acct, kp) =
            generate_synthetic_member(&format!("cap-{i}"), &supported_components1, true, true);
        register_directory_member(&fetcher1, &acct, kp, "wss://cap-tight.example");
        remember_test_member_inbox(&app1, &acct.account_id_hex, "wss://cap-tight.example");
        capable_refs1.push(acct.account_id_hex);
    }
    capable_refs1.push(legacy_no_800d_acc.account_id_hex.clone());
    let refs1: Vec<&str> = capable_refs1.iter().map(String::as_str).collect();
    let mut alice1 = app1.client("alice").await.unwrap();
    let err = alice1
        .create_group("decision9 refuse", &refs1)
        .await
        .expect_err("must refuse legacy invitee lacking 0x800d at create time");
    assert_eq!(err.privacy_safe_kind(), "missing_required_capabilities");
    assert!(matches!(
        err.as_engine_error(),
        Some(EngineError::MissingRequiredCapabilities { .. })
    ));
    assert!(
        app1.groups("alice").unwrap().is_empty(),
        "no group created on Decision 9 refusal"
    );
    assert!(
        alice1.invite_plans(None).unwrap().is_empty(),
        "no invite plan created on Decision 9 refusal"
    );
    assert!(
        relay1
            .published_events
            .lock()
            .unwrap()
            .iter()
            .all(|e| e.kind != KIND_MARMOT_GROUP_MESSAGE)
    );

    // 2. Mixed founding where legacy invitees satisfy founded requirements:
    // founds with capable invitees (external reference if > 64 KiB!), persists FoundingCreate plan
    // adding legacy invitees sequentially via inline Adds, carrying deferred initial_admins!
    let dir2 = tempfile::tempdir().unwrap();
    let relay2 = Arc::new(ScriptedPushRelayClient::default());
    let fetcher2 = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom2 = SendBlossomServer::start();
    let app2 = app_with_send_config(
        &dir2,
        relay2.clone(),
        Some(fetcher2.clone()),
        vec![blossom2.base_url.clone()],
        &[("wss://cap-tight.example", 49_152)],
    );
    let home2 = app2.account_home();
    home2.create_account("alice").unwrap();
    home2.create_account("cap_admin").unwrap();
    home2.create_account("leg_admin").unwrap();
    let mut cap_admin = app2.client("cap_admin").await.unwrap();
    let (cap_admin_acc, _) = create_account_kp_variant(
        &app2,
        "cap_admin",
        &mut cap_admin,
        &relay2,
        &fetcher2,
        true,
        true,
        "wss://cap-tight.example",
    )
    .await;
    let mut leg_admin = app2.client("leg_admin").await.unwrap();
    let (leg_admin_acc, _) = create_account_kp_variant(
        &app2,
        "leg_admin",
        &mut leg_admin,
        &relay2,
        &fetcher2,
        false,
        true,
        "wss://relay.example",
    )
    .await;
    let supported_components2 = app2.supported_app_component_ids();
    let mut all_members = vec![
        cap_admin_acc.account_id_hex.clone(),
        leg_admin_acc.account_id_hex.clone(),
    ];
    for i in 0..57 {
        let (acct, kp) =
            generate_synthetic_member(&format!("cap2-{i}"), &supported_components2, true, true);
        register_directory_member(&fetcher2, &acct, kp, "wss://cap-tight.example");
        remember_test_member_inbox(&app2, &acct.account_id_hex, "wss://cap-tight.example");
        all_members.push(acct.account_id_hex);
    }
    let refs2: Vec<&str> = all_members.iter().map(String::as_str).collect();
    let mut alice2 = app2.client("alice").await.unwrap();
    let created = alice2
        .create_group_with_options(
            "mixed founding",
            &refs2,
            AppCreateGroupOptions {
                initial_admins: vec![
                    cap_admin_acc.account_id_hex.clone(),
                    leg_admin_acc.account_id_hex.clone(),
                ],
                ..AppCreateGroupOptions::default()
            },
        )
        .await
        .unwrap();
    let gid = created.operation.expect("mixed founding group created");
    assert!(
        blossom2.put_count() >= 1,
        "capable founding batch exceeded 64 KiB -> external"
    );
    let plans = alice2.invite_plans(Some(&gid)).unwrap();
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].source, crate::AppInvitePlanSource::FoundingCreate);
    assert_eq!(plans[0].status, crate::AppInvitePlanStatus::Completed);
    assert_eq!(
        plans[0].members[0].tree_mode,
        crate::AppInviteTreeMode::Inline
    );
    assert!(plans[0].members[0].initial_admin);

    let admins = alice2.runtime.admin_pubkeys(&gid).unwrap();
    let to_32 = |hex_str: &str| -> [u8; 32] { hex::decode(hex_str).unwrap().try_into().unwrap() };
    assert!(admins.contains(&to_32(&cap_admin_acc.account_id_hex)));
    assert!(admins.contains(&to_32(&leg_admin_acc.account_id_hex)));

    deliver_to_client(&mut cap_admin, &relay2).await;
    assert_eq!(
        cap_admin
            .drive_ratchet_tree_fetches_for_test()
            .await
            .unwrap(),
        1
    );
    assert!(cap_admin.state_group_record(&gid).is_some());
    deliver_to_client(&mut leg_admin, &relay2).await;
    assert!(leg_admin.state_group_record(&gid).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_founding_mixed_over_64k_that_fits_relays_uses_single_inline_commit() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("legacy_no_800d").unwrap();
    let mut legacy = app.client("legacy_no_800d").await.unwrap();
    let (legacy_acc, _) = create_account_kp_variant(
        &app,
        "legacy_no_800d",
        &mut legacy,
        &relay,
        &fetcher,
        false,
        false,
        "wss://relay.example",
    )
    .await;

    let supported_components = app.supported_app_component_ids();
    let mut all_members = vec![legacy_acc.account_id_hex.clone()];
    for i in 0..57 {
        let (acct, kp) = generate_synthetic_member(
            &format!("cap-inline-{i}"),
            &supported_components,
            true,
            true,
        );
        register_directory_member(&fetcher, &acct, kp, "wss://relay.example");
        remember_test_member_inbox(&app, &acct.account_id_hex, "wss://relay.example");
        all_members.push(acct.account_id_hex);
    }
    let refs: Vec<&str> = all_members.iter().map(String::as_str).collect();
    let mut alice = app.client("alice").await.unwrap();
    let created = alice
        .create_group("mixed over 64k fits relay", &refs)
        .await
        .expect("mixed founding > 64 KiB within relay limits must succeed as single inline Commit");
    let gid = created.operation.expect("group created");

    assert_eq!(
        blossom.put_count(),
        0,
        "single inline Commit must not upload to Blossom"
    );
    assert!(
        alice.invite_plans(Some(&gid)).unwrap().is_empty(),
        "must not split into Decision 9 invite plan when full inline fits relays"
    );
    let legacy_welcome_len = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| {
            e.kind == 1059
                && e.tags.iter().any(|t| {
                    t.first().is_some_and(|k| k == "p")
                        && t.get(1) == Some(&legacy_acc.account_id_hex)
                })
        })
        .map(|e| serde_json::to_vec(e).unwrap().len())
        .max()
        .expect("legacy Welcome published");
    assert!(
        legacy_welcome_len > 65_536,
        "fixture must genuinely exceed 64 KiB inline threshold (got {legacy_welcome_len})"
    );
    deliver_to_client(&mut legacy, &relay).await;
    assert!(
        legacy.state_group_record(&gid).is_some(),
        "legacy member lacking 0x800d/0xF2E1 must join directly"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r8_repair_failures_persist_backoff_and_reset_on_success() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();
    let mut bob = app.client("bob").await.unwrap();
    let (bob_acc, _) = create_account_kp_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut alice = app.client("alice").await.unwrap();
    let gid = setup_large_capable_group(&mut alice, &fetcher, 57).await;
    alice
        .invite_members_with_plan(
            &gid,
            &[bob_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();

    let released = alice
        .runtime
        .list_outbound_ratchet_tree_blobs(
            Some(&gid),
            Some(cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::Released),
        )
        .unwrap();
    let target_sha = released
        .iter()
        .max_by_key(|b| b.target_epoch.0)
        .expect("released Add blob exists")
        .blob_sha256;

    alice
        .runtime
        .set_ratchet_tree_custody_policy(RatchetTreeCustodyPolicy {
            retention_secs: 30 * 24 * 60 * 60,
            repair_check_interval_secs: 0,
        });
    blossom.set_fail_heads(true);

    let before_pass1 = unix_now_seconds();
    assert!(alice.run_ratchet_tree_custody_pass_now().await.unwrap() >= 1);
    let blob1 = alice
        .runtime
        .outbound_ratchet_tree_blob(&target_sha)
        .unwrap()
        .unwrap();
    assert_eq!(blob1.repair_attempts, 1);
    let retry1 = blob1.next_retry_at.expect("first retry scheduled");
    assert!(
        retry1 >= before_pass1 + 15 && retry1 < before_pass1 + 30,
        "attempt 1 must schedule ~15s backoff (retry1={retry1}, before={before_pass1})"
    );

    // Clear next_retry_at ONLY on `target_sha` so Pass 2 selects it while other blobs stay backed off.
    let mut due_again = blob1.clone();
    due_again.next_retry_at = None;
    app.account_storage("alice")
        .unwrap()
        .put_outbound_ratchet_tree_blob(&due_again)
        .unwrap();

    let before_pass2 = unix_now_seconds();
    assert_eq!(alice.run_ratchet_tree_custody_pass_now().await.unwrap(), 1);
    let blob2 = alice
        .runtime
        .outbound_ratchet_tree_blob(&target_sha)
        .unwrap()
        .unwrap();
    assert_eq!(blob2.repair_attempts, 2);
    let retry2 = blob2.next_retry_at.expect("second retry scheduled");
    assert!(
        retry2 >= before_pass2 + 30 && retry2 < before_pass2 + 45,
        "attempt 2 must double backoff to ~30s (retry2={retry2}, before={before_pass2})"
    );

    // Recover Blossom HEADs -> repair check succeeds and resets repair_attempts to 0.
    blossom.set_fail_heads(false);
    let mut recover_due = blob2.clone();
    recover_due.next_retry_at = None;
    app.account_storage("alice")
        .unwrap()
        .put_outbound_ratchet_tree_blob(&recover_due)
        .unwrap();
    assert_eq!(alice.run_ratchet_tree_custody_pass_now().await.unwrap(), 1);
    let blob3 = alice
        .runtime
        .outbound_ratchet_tree_blob(&target_sha)
        .unwrap()
        .unwrap();
    assert_eq!(blob3.repair_attempts, 0);
    assert_eq!(blob3.next_retry_at, None);
    assert!(blob3.last_verified_at.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r8_malformed_descriptor_and_crash_before_attach_delete_uploaded_blob() {
    // Subcase (a): malformed descriptor after PUT stores ciphertext -> condemned blob retains
    // pre-recorded canonical attempted locator and subsequent custody pass DELETEs it.
    let dir1 = tempfile::tempdir().unwrap();
    let relay1 = Arc::new(ScriptedPushRelayClient::default());
    let fetcher1 = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom1 = SendBlossomServer::start();
    let app1 = app_with_send_config(
        &dir1,
        relay1.clone(),
        Some(fetcher1.clone()),
        vec![blossom1.base_url.clone()],
        &[("wss://tight-inbox.example", 32_768)],
    );
    let home1 = app1.account_home();
    home1.create_account("alice").unwrap();
    home1.create_account("bob").unwrap();
    let mut bob1 = app1.client("bob").await.unwrap();
    let (bob1_acc, _) = create_account_kp_variant(
        &app1,
        "bob",
        &mut bob1,
        &relay1,
        &fetcher1,
        true,
        true,
        "wss://tight-inbox.example",
    )
    .await;
    let mut alice1 = app1.client("alice").await.unwrap();
    let gid1 = setup_large_capable_group(&mut alice1, &fetcher1, 57).await;

    let keys_before: BTreeSet<String> = blossom1
        .state
        .lock()
        .unwrap()
        .blobs
        .keys()
        .cloned()
        .collect();
    blossom1.set_store_then_return_malformed_descriptor(true);
    let err = alice1
        .invite_members_with_plan(
            &gid1,
            &[bob1_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .expect_err("malformed descriptor without inline fallback must fail upload");
    assert!(
        matches!(err, AppError::RatchetTreeBlobUploadFailed),
        "got {err:?}"
    );

    let keys_after: BTreeSet<String> = blossom1
        .state
        .lock()
        .unwrap()
        .blobs
        .keys()
        .cloned()
        .collect();
    let orphan_hex = keys_after
        .difference(&keys_before)
        .next()
        .expect("PUT stored orphan ciphertext on Blossom")
        .clone();
    let orphan_sha: [u8; 32] = hex::decode(&orphan_hex).unwrap().try_into().unwrap();
    let condemned = alice1
        .runtime
        .outbound_ratchet_tree_blob(&orphan_sha)
        .unwrap()
        .expect("condemned blob persisted locally");
    assert_eq!(
        condemned.state,
        cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::Condemned
    );
    assert!(
        condemned
            .locators
            .iter()
            .any(|l| l.value == format!("{}/{orphan_hex}", blossom1.base_url)),
        "condemned blob must retain canonical attempted locator"
    );

    blossom1.set_store_then_return_malformed_descriptor(false);
    assert!(alice1.run_ratchet_tree_custody_pass_now().await.unwrap() >= 1);
    assert!(
        !blossom1.has_blob(&orphan_hex),
        "custody pass must DELETE malformed-descriptor orphan blob"
    );
    assert!(
        blossom1
            .delete_records()
            .iter()
            .any(|(sha, _)| sha == &orphan_hex)
    );
    assert!(
        alice1
            .runtime
            .outbound_ratchet_tree_blob(&orphan_sha)
            .unwrap()
            .is_none()
    );

    // Subcase (b): process restart after recording attempted locator + PUT, before locator attach.
    let dir2 = tempfile::tempdir().unwrap();
    let relay2 = Arc::new(ScriptedPushRelayClient::default());
    let fetcher2 = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom2 = SendBlossomServer::start();
    let app2 = app_with_send_config(
        &dir2,
        relay2.clone(),
        Some(fetcher2.clone()),
        vec![blossom2.base_url.clone()],
        &[],
    );
    app2.account_home().create_account("alice").unwrap();
    let alice2 = app2.client("alice").await.unwrap();
    drop(alice2);

    let crash_ct = vec![0x55; 128];
    let crash_sha: [u8; 32] = Sha256::digest(&crash_ct).into();
    let crash_hex = hex::encode(crash_sha);
    let upload_keys = Keys::generate();
    let canonical_locator =
        cgka_traits::ratchet_tree_reference::RatchetTreeLocator::canonical_blossom_v1(
            &blossom2.base_url,
            &crash_sha,
        )
        .unwrap();
    {
        let st = app2.account_storage("alice").unwrap();
        st.put_outbound_ratchet_tree_blob(&cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob {
            blob_sha256: crash_sha,
            blob_size: 128,
            group_id: GroupId::new(vec![0x9a; 16]),
            source_epoch: cgka_traits::EpochId(0),
            target_epoch: cgka_traits::EpochId(0),
            origin_commit_id: None,
            ciphertext: crash_ct.clone(),
            upload_secret_key: upload_keys.secret_key().to_secret_bytes(),
            locators: Vec::new(),
            attempted_locators: Vec::new(),
            state: cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::PendingUpload,
            created_at: unix_now_seconds(),
            uploaded_at: None,
            available_until: None,
            last_verified_at: None,
            repair_attempts: 0,
            delete_attempts: 0,
            next_retry_at: None,
            condemn_reason: None,
        })
        .unwrap();
        st.record_ratchet_tree_blob_attempted_locators(
            &crash_sha,
            std::slice::from_ref(&canonical_locator),
        )
        .unwrap();
    }
    blossom2
        .state
        .lock()
        .unwrap()
        .blobs
        .insert(crash_hex.clone(), crash_ct);
    drop(app2);

    let app2_reopened = app_with_send_config(
        &dir2,
        relay2,
        Some(fetcher2),
        vec![blossom2.base_url.clone()],
        &[],
    );
    let mut alice2_reopened = app2_reopened.client("alice").await.unwrap();
    let recovered = alice2_reopened
        .runtime
        .outbound_ratchet_tree_blob(&crash_sha)
        .unwrap()
        .expect("startup recovery condemns PendingUpload orphan preserving attempted locators");
    assert_eq!(
        recovered.state,
        cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::Condemned
    );
    assert_eq!(recovered.locators, vec![canonical_locator]);

    assert_eq!(
        alice2_reopened
            .run_ratchet_tree_custody_pass_now()
            .await
            .unwrap(),
        1
    );
    assert!(!blossom2.has_blob(&crash_hex));
    assert!(
        blossom2
            .delete_records()
            .iter()
            .any(|(sha, pk)| sha == &crash_hex && pk == &upload_keys.public_key().to_hex())
    );
    assert!(
        alice2_reopened
            .runtime
            .outbound_ratchet_tree_blob(&crash_sha)
            .unwrap()
            .is_none()
    );
}

struct ProbeCaseHarness {
    _dir: tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    app: MarmotApp,
    bob_acc: AccountSummary,
    group_id: GroupId,
}

async fn setup_probe_case_without_group_endpoints(
    inbox_relay: &str,
    media_endpoints: Vec<String>,
    relay_limits: &[(&str, u64)],
) -> ProbeCaseHarness {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let group_id;
    let bob_acc;
    {
        let app_init =
            app_with_send_config(&dir, relay.clone(), Some(fetcher.clone()), Vec::new(), &[]);
        let home = app_init.account_home();
        home.create_account("alice").unwrap();
        home.create_account("bob").unwrap();
        let mut bob_init = app_init.client("bob").await.unwrap();
        (bob_acc, _) = create_account_kp_variant(
            &app_init,
            "bob",
            &mut bob_init,
            &relay,
            &fetcher,
            true,
            true,
            inbox_relay,
        )
        .await;
        drop(bob_init);
        let mut alice_init = app_init.client("alice").await.unwrap();
        group_id = setup_large_capable_group(&mut alice_init, &fetcher, 57).await;
    }
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher),
        media_endpoints,
        relay_limits,
    );
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, inbox_relay);
    ProbeCaseHarness {
        _dir: dir,
        relay,
        app,
        bob_acc,
        group_id,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_reference_probe_uses_real_endpoints_and_revalidates_before_publish() {
    // Measure real 1-short-endpoint sealed external-reference Welcome length on a large group
    // with empty group `default_blob_endpoints` (eliminating GroupInfo endpoint size variance).
    let short_blossom0 = SendBlossomServer::start();
    let case0 = setup_probe_case_without_group_endpoints(
        "wss://measure.example",
        vec![short_blossom0.base_url.clone()],
        &[],
    )
    .await;
    let mut alice0 = case0.app.client("alice").await.unwrap();
    alice0
        .invite_members_with_plan(
            &case0.group_id,
            &[case0.bob_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    assert_eq!(short_blossom0.put_count(), 1);
    let short_welcome_len = case0
        .relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| {
            e.kind == 1059
                && e.tags.iter().any(|t| {
                    t.first().is_some_and(|k| k == "p")
                        && t.get(1) == Some(&case0.bob_acc.account_id_hex)
                })
        })
        .map(|e| serde_json::to_vec(e).unwrap().len())
        .max()
        .expect("measured short external Welcome length");
    let limit_between = (short_welcome_len + 1_200) as u64;

    // Subcase (a): long valid Blossom endpoint URL exceeds recipient inbox relay limit ->
    // pre-upload probe refuses BEFORE Blossom PUT or Commit publish.
    let long_blossom = SendBlossomServer::start_with_path(&format!("/{}", "p".repeat(1800)));
    let case_a = setup_probe_case_without_group_endpoints(
        "wss://tight-long.example",
        vec![long_blossom.base_url.clone()],
        &[("wss://tight-long.example", limit_between)],
    )
    .await;
    let mut alice_a = case_a.app.client("alice").await.unwrap();
    let puts_before_a = long_blossom.put_count();
    let blobs_before_a = long_blossom.blob_count();
    let commits_before_a = case_a
        .relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == KIND_MARMOT_GROUP_MESSAGE)
        .count();

    let err = alice_a
        .invite_members_with_plan(
            &case_a.group_id,
            &[case_a.bob_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .expect_err("long Blossom URL pushing Welcome over inbox relay limit must refuse");
    assert!(
        matches!(
            err,
            AppError::EventTooLarge {
                artifact: cgka_traits::OversizedArtifact::Welcome,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_eq!(
        long_blossom.put_count(),
        puts_before_a,
        "oversized long-URL external invite must be refused BEFORE Blossom PUT"
    );
    assert_eq!(long_blossom.blob_count(), blobs_before_a);
    let commits_after_a = case_a
        .relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == KIND_MARMOT_GROUP_MESSAGE)
        .count();
    assert_eq!(commits_after_a, commits_before_a);

    // Subcase (c): direct check of `validate_prepared_reference_invite_before_publish` when
    // pre-upload probe passes with a short endpoint but the attached locator is long.
    alice_a.refresh_routing().unwrap();
    let reqs_a = alice_a
        .runtime
        .invite_key_package_requirements(&case_a.group_id)
        .unwrap();
    let resolved_bob_a = alice_a
        .app
        .directory()
        .resolve_compatible_member_key_packages(
            vec![case_a.bob_acc.account_id_hex.clone()],
            &reqs_a,
            nostr_directory::MemberResolutionPurpose::Commit,
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    let prepared_send = alice_a
        .runtime
        .confirm_host_change_without_publish_with_ratchet_tree_mode_and_audit_context(
            cgka_traits::engine::SendIntent::Invite {
                group_id: case_a.group_id.clone(),
                key_packages: resolved_bob_a.key_packages,
                initial_admins: Vec::new(),
            },
            cgka_traits::ratchet_tree_reference::OutboundRatchetTreeMode::ExternalReference,
            std::slice::from_ref(&short_blossom0.base_url),
            marmot_forensics::AuditEventContext::default(),
        )
        .await
        .unwrap();
    let prepared = match prepared_send {
        marmot_session::PreparedSessionSend::Commit(prepared) => prepared,
        marmot_session::PreparedSessionSend::Queued(_) => {
            panic!("expected prepared commit, got Queued")
        }
        marmot_session::PreparedSessionSend::Refused(effects) => {
            panic!(
                "expected prepared commit, got Refused: {:?}",
                effects.failures
            )
        }
    };
    let staged_commit_id = prepared
        .effects()
        .publish
        .iter()
        .find_map(|work| match work {
            marmot_session::PublishWork::GroupEvolution { msg, .. } => Some(msg.id.clone()),
            _ => None,
        })
        .expect("prepared GroupEvolution commit");
    let staged_blob = alice_a
        .runtime
        .outbound_ratchet_tree_blob_for_commit(&case_a.group_id, &staged_commit_id)
        .unwrap()
        .expect("staged external blob exists");
    let long_attached_locator =
        cgka_traits::ratchet_tree_reference::RatchetTreeLocator::canonical_blossom_v1(
            &format!("http://127.0.0.1:9999/{}", "p".repeat(1800)),
            &staged_blob.blob_sha256,
        )
        .unwrap();
    alice_a
        .runtime
        .attach_staged_ratchet_tree_locators(&staged_blob.blob_sha256, &[long_attached_locator])
        .unwrap();
    let post_attach_check = alice_a
        .runtime
        .validate_prepared_reference_invite_before_publish(&prepared, &staged_blob.blob_sha256)
        .await
        .unwrap();
    assert!(
        matches!(
            post_attach_check,
            Some(marmot_session::OversizedEvent {
                artifact: cgka_traits::OversizedArtifact::Welcome,
                ..
            })
        ),
        "post-attach check must catch oversized final reference Welcome: {post_attach_check:?}"
    );
    let _ = alice_a
        .runtime
        .rollback_prepared_session_commit(prepared)
        .await
        .unwrap();

    // Subcase (b): tight single short endpoint strictly above 1-locator size must NOT be
    // falsely rejected by multi-locator estimation.
    let short_blossom_b = SendBlossomServer::start();
    let case_b = setup_probe_case_without_group_endpoints(
        "wss://tight-single.example",
        vec![short_blossom_b.base_url.clone()],
        &[("wss://tight-single.example", limit_between)],
    )
    .await;
    let mut alice_b = case_b.app.client("alice").await.unwrap();
    alice_b
        .invite_members_with_plan(
            &case_b.group_id,
            &[case_b.bob_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .expect("single tight short endpoint must succeed without multi-URL false rejection");
    assert_eq!(short_blossom_b.put_count(), 1);
    let mut bob_b = case_b.app.client("bob").await.unwrap();
    deliver_to_client(&mut bob_b, &case_b.relay).await;
    assert_eq!(
        bob_b.drive_ratchet_tree_fetches_for_test().await.unwrap(),
        1
    );
    assert!(bob_b.state_group_record(&case_b.group_id).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r12_dismiss_expired_invitation_rejects_active_and_invisible_groups() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("dave").unwrap();
    let mut dave = app.client("dave").await.unwrap();
    let (dave_acc, _) = create_account_kp_variant(
        &app,
        "dave",
        &mut dave,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;
    let mut alice = app.client("alice").await.unwrap();
    let gid = setup_large_capable_group(&mut alice, &fetcher, 57).await;
    alice
        .invite_members_with_plan(
            &gid,
            &[dave_acc.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();

    let custody_rows = alice
        .runtime
        .list_ratchet_tree_invite_custody(Some(&gid), None)
        .unwrap();
    let dave_row = custody_rows
        .iter()
        .find(|r| {
            hex::encode(&r.invitee_identity) == dave_acc.account_id_hex
                && r.state == cgka_traits::RatchetTreeInviteCustodyState::Active
        })
        .expect("active custody row for Dave")
        .clone();

    // Active custody row must NOT be dismissible.
    alice
        .dismiss_expired_invitation(&dave_row.custody_id)
        .expect_err("active custody id must be rejected");
    assert_eq!(
        alice
            .runtime
            .ratchet_tree_invite_custody(&dave_row.custody_id)
            .unwrap()
            .unwrap()
            .state,
        cgka_traits::RatchetTreeInviteCustodyState::Active
    );

    // Non-existent custody id must also fail.
    alice
        .dismiss_expired_invitation("missing:custody:id")
        .expect_err("unknown custody id must fail");

    // Advance past available_until -> becomes Expired -> dismissible.
    alice
        .runtime
        .reconcile_ratchet_tree_custody(dave_row.available_until + 1)
        .unwrap();
    let expired = alice.expired_invitations(Some(&gid)).unwrap();
    assert!(
        expired.iter().any(|n| n.custody_id == dave_row.custody_id),
        "expired notice must surface after available_until"
    );
    alice
        .dismiss_expired_invitation(&dave_row.custody_id)
        .expect("expired visible notice must dismiss cleanly");
    assert!(
        !alice
            .expired_invitations(Some(&gid))
            .unwrap()
            .iter()
            .any(|n| n.custody_id == dave_row.custody_id)
    );
}

struct Decision9Fixture {
    dir: tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    fetcher: Arc<MemberResolutionDirectoryFetcher>,
    blossom: SendBlossomServer,
    app: MarmotApp,
    cap_admin_acc: AccountSummary,
    leg_admin_acc: AccountSummary,
    member_refs: Vec<String>,
}

async fn setup_decision9_mixed_fixture() -> Decision9Fixture {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[("wss://cap-tight.example", 49_152)],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("cap_admin").unwrap();
    home.create_account("leg_admin").unwrap();
    let mut cap_admin = app.client("cap_admin").await.unwrap();
    let (cap_admin_acc, _) = create_account_kp_variant(
        &app,
        "cap_admin",
        &mut cap_admin,
        &relay,
        &fetcher,
        true,
        true,
        "wss://cap-tight.example",
    )
    .await;
    let mut leg_admin = app.client("leg_admin").await.unwrap();
    let (leg_admin_acc, _) = create_account_kp_variant(
        &app,
        "leg_admin",
        &mut leg_admin,
        &relay,
        &fetcher,
        false,
        true,
        "wss://relay.example",
    )
    .await;
    let supported_components = app.supported_app_component_ids();
    let mut member_refs = vec![
        cap_admin_acc.account_id_hex.clone(),
        leg_admin_acc.account_id_hex.clone(),
    ];
    for i in 0..57 {
        let (acct, kp) =
            generate_synthetic_member(&format!("dec9-{i}"), &supported_components, true, true);
        register_directory_member(&fetcher, &acct, kp, "wss://cap-tight.example");
        remember_test_member_inbox(&app, &acct.account_id_hex, "wss://cap-tight.example");
        member_refs.push(acct.account_id_hex);
    }
    Decision9Fixture {
        dir,
        relay,
        fetcher,
        blossom,
        app,
        cap_admin_acc,
        leg_admin_acc,
        member_refs,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_decision9_founding_plan_survives_crash_and_handles_write_failure() {
    let to_32 = |hex_str: &str| -> [u8; 32] { hex::decode(hex_str).unwrap().try_into().unwrap() };

    // Subcase (a): Pre-commit FoundingCreate plan write failure rolls back / condemns staged
    // founding state without creating a canonical group, and a subsequent retry succeeds cleanly.
    let fix1 = setup_decision9_mixed_fixture().await;
    let refs1: Vec<&str> = fix1.member_refs.iter().map(String::as_str).collect();
    let admin_opts1 = AppCreateGroupOptions {
        initial_admins: vec![
            fix1.cap_admin_acc.account_id_hex.clone(),
            fix1.leg_admin_acc.account_id_hex.clone(),
        ],
        ..AppCreateGroupOptions::default()
    };
    let mut alice1 = fix1.app.client("alice").await.unwrap();
    alice1.fail_next_founding_invite_plan_persist = true;
    let err = alice1
        .create_group_with_options("plan write fail", &refs1, admin_opts1.clone())
        .await
        .expect_err("injected FoundingCreate plan persistence failure must abort create");
    assert!(
        matches!(err, AppError::Storage(_)),
        "expected storage error, got {err:?}"
    );
    assert!(
        fix1.app.groups("alice").unwrap().is_empty(),
        "no canonical app group on pre-commit plan write failure"
    );
    assert!(
        cgka_traits::storage::GroupStorage::list_groups(
            &fix1.app.account_storage("alice").unwrap()
        )
        .unwrap()
        .is_empty(),
        "no canonical engine group on pre-commit plan write failure"
    );
    assert!(alice1.invite_plans(None).unwrap().is_empty());
    assert!(alice1.run_ratchet_tree_custody_pass_now().await.unwrap() >= 1);
    assert_eq!(
        fix1.blossom.blob_count(),
        0,
        "uploaded Blossom blob from aborted founding create must be deleted"
    );

    // Retrying creates exactly 1 canonical group with its Completed FoundingCreate plan.
    let retry_gid = alice1
        .create_group_with_options("plan write retry", &refs1, admin_opts1)
        .await
        .unwrap()
        .operation
        .expect("retry creates canonical group");
    assert_eq!(
        cgka_traits::storage::GroupStorage::list_groups(
            &fix1.app.account_storage("alice").unwrap()
        )
        .unwrap()
        .len(),
        1
    );
    let retry_plans = alice1.invite_plans(Some(&retry_gid)).unwrap();
    assert_eq!(retry_plans.len(), 1);
    assert_eq!(retry_plans[0].status, crate::AppInvitePlanStatus::Completed);

    // Subcase (b): Reopen interrupted immediately after canonical creation (before post-create
    // plan driving) preserves the FoundingCreate plan and deferred admin, and maintenance completes it.
    let fix2 = setup_decision9_mixed_fixture().await;
    let refs2: Vec<&str> = fix2.member_refs.iter().map(String::as_str).collect();
    let created_gid = {
        let mut alice2 = fix2.app.client("alice").await.unwrap();
        let created = alice2
            .create_group_with_options_and_optional_telemetry(
                "crash before post-create plan drive",
                &refs2,
                AppCreateGroupOptions {
                    initial_admins: vec![
                        fix2.cap_admin_acc.account_id_hex.clone(),
                        fix2.leg_admin_acc.account_id_hex.clone(),
                    ],
                    ..AppCreateGroupOptions::default()
                },
                None,
            )
            .await
            .unwrap();
        let gid = created.operation.expect("canonical group created").group_id;
        let _ = alice2.drive_unpublished_welcome_delivery(None).await;
        gid
    };
    let cap_admin_id = fix2.cap_admin_acc.account_id_hex.clone();
    let leg_admin_id = fix2.leg_admin_acc.account_id_hex.clone();
    let blossom2_url = fix2.blossom.base_url.clone();
    let app2_dir = fix2.dir;
    let relay2 = fix2.relay;
    let fetcher2 = fix2.fetcher;
    drop(fix2.app);

    let app2_reopened = app_with_send_config(
        &app2_dir,
        relay2.clone(),
        Some(fetcher2),
        vec![blossom2_url],
        &[("wss://cap-tight.example", 49_152)],
    );
    remember_test_member_inbox(&app2_reopened, &cap_admin_id, "wss://cap-tight.example");
    remember_test_member_inbox(&app2_reopened, &leg_admin_id, "wss://relay.example");
    let mut alice2_reopened = app2_reopened.client("alice").await.unwrap();
    let plans_after_reopen = alice2_reopened.invite_plans(Some(&created_gid)).unwrap();
    assert_eq!(plans_after_reopen.len(), 1);
    assert_eq!(
        plans_after_reopen[0].source,
        crate::AppInvitePlanSource::FoundingCreate
    );
    assert_eq!(
        plans_after_reopen[0].status,
        crate::AppInvitePlanStatus::Active
    );
    assert!(plans_after_reopen[0].members[0].initial_admin);

    assert!(
        alice2_reopened
            .advance_durable_invite_plans()
            .await
            .unwrap()
            >= 1,
        "post-reopen maintenance must drive pre-persisted FoundingCreate plan"
    );
    let completed_plans = alice2_reopened.invite_plans(Some(&created_gid)).unwrap();
    assert_eq!(completed_plans.len(), 1);
    assert_eq!(
        completed_plans[0].status,
        crate::AppInvitePlanStatus::Completed
    );
    let admins = alice2_reopened.runtime.admin_pubkeys(&created_gid).unwrap();
    assert!(admins.contains(&to_32(&cap_admin_id)));
    assert!(admins.contains(&to_32(&leg_admin_id)));

    let mut cap_admin_reopened = app2_reopened.client("cap_admin").await.unwrap();
    deliver_to_client(&mut cap_admin_reopened, &relay2).await;
    assert_eq!(
        cap_admin_reopened
            .drive_ratchet_tree_fetches_for_test()
            .await
            .unwrap(),
        1
    );
    assert!(
        cap_admin_reopened
            .state_group_record(&created_gid)
            .is_some()
    );
    let mut leg_admin_reopened = app2_reopened.client("leg_admin").await.unwrap();
    deliver_to_client(&mut leg_admin_reopened, &relay2).await;
    assert!(
        leg_admin_reopened
            .state_group_record(&created_gid)
            .is_some()
    );

    // Subcase (c): Unstarted orphan FoundingCreate plan whose group never committed is cleaned up
    // safely on maintenance advance.
    let orphan_gid = GroupId::new(vec![0xef; 16]);
    let orphan_plan = storage_sqlite::StoredInvitePlan {
        plan_id: "orphan-founding-plan".into(),
        group_id_hex: hex::encode(orphan_gid.as_slice()),
        source: storage_sqlite::StoredInvitePlanSource::FoundingCreate,
        status: storage_sqlite::StoredInvitePlanStatus::Active,
        held_reason: None,
        created_at_ms: 1,
        updated_at_ms: 1,
        next_attempt_at_ms: 0,
        retry_attempts: 0,
        directory_incomplete_attempts: 0,
        next_batch_seq: 1,
        in_flight: None,
        pending_batches: vec![storage_sqlite::StoredInvitePlanBatch {
            members: vec![leg_admin_id.clone()],
            tree_mode: storage_sqlite::StoredInviteTreeMode::Inline,
        }],
        terminal_failure_kind: None,
        members: vec![storage_sqlite::StoredInvitePlanMember {
            position: 0,
            account_id_hex: leg_admin_id,
            initial_admin: false,
            tree_mode: storage_sqlite::StoredInviteTreeMode::Inline,
            status: storage_sqlite::StoredInvitePlanMemberStatus::Pending,
            updated_at_ms: 1,
        }],
    };
    app2_reopened
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .create_invite_plan(&orphan_plan)
        .unwrap();
    let _ = alice2_reopened
        .advance_durable_invite_plans()
        .await
        .unwrap();
    assert!(
        !app2_reopened
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .list_active_invite_plans()
            .unwrap()
            .iter()
            .any(|p| p.plan_id == "orphan-founding-plan"),
        "unstarted orphan FoundingCreate plan for non-existent group must be cleaned up"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_external_founding_ref_lookup_failure_defers_to_maintenance_and_joins() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let mut bob = app.client("bob").await.unwrap();
    let (bob_acc, _) = create_account_kp_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        true,
        true,
        "wss://relay.example",
    )
    .await;

    let supported_components = app.supported_app_component_ids();
    let mut member_refs = vec![bob_acc.account_id_hex.clone()];
    for i in 0..57 {
        let (acct, kp) =
            generate_synthetic_member(&format!("extref-{i}"), &supported_components, true, true);
        register_directory_member(&fetcher, &acct, kp, "wss://relay.example");
        remember_test_member_inbox(&app, &acct.account_id_hex, "wss://relay.example");
        member_refs.push(acct.account_id_hex);
    }
    let refs: Vec<&str> = member_refs.iter().map(String::as_str).collect();

    relay.published_events.lock().unwrap().clear();

    let mut alice = app.client("alice").await.unwrap();
    alice
        .runtime
        .fail_next_founding_welcome_ref_lookup_for_test();
    let created = alice
        .create_group_with_options_and_optional_telemetry(
            "ext ref lookup failure",
            &refs,
            AppCreateGroupOptions::default(),
            None,
        )
        .await
        .unwrap();
    let gid = created
        .operation
        .expect("canonical external group created")
        .group_id;
    assert!(
        blossom.put_count() >= 1,
        "external founding create must upload tree blob"
    );
    assert_eq!(
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|ev| ev.kind == 1059)
            .count(),
        0,
        "lookup failure must defer sealing rather than publishing tag-less Welcomes"
    );
    assert!(
        alice
            .runtime
            .session()
            .founding_welcomes_unfinished_for_test(),
        "founding_welcomes_unfinished must stay true when reference lookup failed"
    );
    let (still_unsealed, unread) = alice
        .runtime
        .session()
        .unsealed_owed_welcomes_with_refs()
        .unwrap();
    assert!(!unread);
    let bob_member_id = MemberId::new(hex::decode(&bob_acc.account_id_hex).unwrap());
    let bob_unsealed = still_unsealed
        .iter()
        .find(|(w, _)| w.recipient == bob_member_id)
        .expect("Bob's unsealed founding Welcome must still be preserved");
    assert!(
        bob_unsealed.1.is_some(),
        "preserved unsealed founding Welcome must keep its pending ratchet_tree ref"
    );

    // Clear the stashed empty wave and let maintenance recover, seal with the tag, and publish.
    let _ = alice.drive_unpublished_welcome_delivery(None).await;
    alice.run_due_maintenance().await.unwrap();
    let (remaining_unsealed, _) = alice
        .runtime
        .session()
        .unsealed_owed_welcomes_with_refs()
        .unwrap();
    assert!(
        remaining_unsealed.is_empty(),
        "maintenance must seal and bind all deferred external founding Welcomes"
    );
    assert!(
        relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|ev| ev.kind == 1059)
            .count()
            >= 1,
        "maintenance must publish the deferred external founding Welcome"
    );

    deliver_to_client(&mut bob, &relay).await;
    assert!(
        bob.drive_ratchet_tree_fetches_for_test().await.unwrap() >= 1,
        "recipient must fetch external ratchet_tree from Blossom using the tag"
    );
    assert!(
        bob.state_group_record(&gid).is_some(),
        "recipient must join after maintenance sealed and published the deferred external Welcome"
    );
}

#[cfg(feature = "test-policy-overrides")]
mod sibling_v4_send {
    use super::*;
    use crate::tests::canonical_membership::published_key_package;
    use crate::tests::device_group::deliver_all;
    use marmot_session::SiblingWelcome;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pr5_app_external_sibling_add_and_founding_sibling_selection() {
        let blossom = SendBlossomServer::start();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
        let phone_dir = tempfile::tempdir().unwrap();
        let laptop_dir = tempfile::tempdir().unwrap();

        let home_p = AccountHome::open(phone_dir.path());
        let alice_id = home_p.create_account("alice").unwrap().account_id_hex;
        let secret = home_p
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        AccountHome::open(laptop_dir.path())
            .import_account("alice", &secret)
            .unwrap();

        let deployment = MarmotDeployment {
            new_group_media_endpoints: vec![blossom.base_url.clone()],
            ..MarmotDeployment::white_noise()
        };
        let phone_app = MarmotApp::with_relay_and_config(
            phone_dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_deployment(deployment.clone())
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0)
                .with_device_groups(true)
                .with_allow_loopback_blob_endpoints(true)
                .with_allow_loopback_relay_endpoints(true),
        )
        .with_test_relay_client(relay.clone())
        .with_ratchet_tree_inline_threshold_for_test(65_536);
        let mut laptop_app = MarmotApp::with_relay_and_config(
            laptop_dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_deployment(deployment)
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0)
                .with_device_groups(true)
                .with_allow_loopback_blob_endpoints(true)
                .with_allow_loopback_relay_endpoints(true),
        )
        .with_test_relay_client(relay.clone())
        .with_ratchet_tree_inline_threshold_for_test(65_536);
        laptop_app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
            Some(Duration::from_secs(120)),
            Arc::clone(&relay) as Arc<dyn transport_nostr_adapter::NostrRelayClient>,
            Arc::clone(&fetcher) as Arc<dyn transport_nostr::DirectoryRelayFetcher>,
            false,
        );
        for app in [&phone_app, &laptop_app] {
            remember_test_member_inbox(app, &alice_id, "wss://relay.example");
        }
        let mut phone = crate::client::boxed(|| phone_app.client("alice"))
            .await
            .unwrap();
        published_key_package(&mut phone, &relay).await;
        let mut laptop = crate::client::boxed(|| laptop_app.client("alice"))
            .await
            .unwrap();
        let laptop_kp = published_key_package(&mut laptop, &relay).await;
        let link = ConfirmedDeviceLink {
            key_package_event_id_hex: hex::encode(
                laptop_kp.source.as_ref().unwrap().event_id.as_slice(),
            ),
            key_package_ref_hex: marmot_session::key_package_metadata(&laptop_kp)
                .unwrap()
                .key_package_ref_hex,
            device_group_id: GroupId::new(vec![0x5a; 16]),
            welcome_sender_key: crate::tests::link_sender_key(&phone, &laptop_kp),
        };

        laptop
            .dev_record_confirmed_device_link(link.clone())
            .unwrap();
        let _dg = crate::client::boxed(|| phone.dev_create_device_group(link))
            .await
            .unwrap();
        deliver_all(&mut laptop, &relay).await;
        let _ = crate::client::boxed(|| laptop.sync()).await;

        // Create existing large chat on laptop BEFORE tagging/stock so `add_sibling_to_chat` runs later.
        let existing_large_chat = setup_large_capable_group(&mut laptop, &fetcher, 57).await;

        // Tag both devices & exchange private KP stock -> triggers gap-fill `add_sibling_to_chat` on `existing_large_chat`.
        for _ in 0..3 {
            let _ = crate::client::boxed(|| laptop.run_due_maintenance()).await;
            deliver_all(&mut phone, &relay).await;
            let _ = crate::client::boxed(|| phone.sync()).await;
            let _ = crate::client::boxed(|| phone.run_due_maintenance()).await;
            deliver_all(&mut laptop, &relay).await;
            let _ = crate::client::boxed(|| laptop.sync()).await;
        }
        if let Ok(list) = laptop
            .runtime
            .owed_sibling_welcomes(Timestamp(unix_now_seconds()))
        {
            for item in list {
                if let Ok(sw) = SiblingWelcome::decode(&item.content) {
                    assert!(
                        sw.ratchet_tree.is_some(),
                        "external sibling Add must emit SiblingWelcomeV4"
                    );
                }
            }
        }
        deliver_all(&mut phone, &relay).await;
        let _ = crate::client::boxed(|| phone.sync()).await;
        let _ = crate::client::boxed(|| phone.run_due_maintenance()).await;
        let _ = phone.drive_ratchet_tree_fetches_for_test().await;
        assert!(
            phone.state_group_record(&existing_large_chat).is_some(),
            "phone must join existing large chat via external SiblingWelcomeV4"
        );

        // Now create a SECOND large group WITH founding sibling stock already exchanged!
        let puts_before_second = blossom.put_count();
        let founding_with_sibling = setup_large_capable_group(&mut laptop, &fetcher, 57).await;
        assert!(blossom.put_count() > puts_before_second);
        deliver_all(&mut phone, &relay).await;
        let _ = crate::client::boxed(|| phone.sync()).await;
        let _ = crate::client::boxed(|| phone.run_due_maintenance()).await;
        let _ = phone.drive_ratchet_tree_fetches_for_test().await;
        assert!(
            phone.state_group_record(&founding_with_sibling).is_some(),
            "phone must join founding large chat via external SiblingWelcomeV4"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pr5_app_external_founding_claims_sibling_stock_before_commit_and_survives_crash() {
        let blossom = SendBlossomServer::start();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
        let phone_dir = tempfile::tempdir().unwrap();
        let laptop_dir = tempfile::tempdir().unwrap();

        let home_p = AccountHome::open(phone_dir.path());
        let alice_id = home_p.create_account("alice").unwrap().account_id_hex;
        let secret = home_p
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        AccountHome::open(laptop_dir.path())
            .import_account("alice", &secret)
            .unwrap();

        let deployment = MarmotDeployment {
            new_group_media_endpoints: vec![blossom.base_url.clone()],
            ..MarmotDeployment::white_noise()
        };
        let phone_app = MarmotApp::with_relay_and_config(
            phone_dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_deployment(deployment.clone())
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0)
                .with_device_groups(true)
                .with_allow_loopback_blob_endpoints(true)
                .with_allow_loopback_relay_endpoints(true),
        )
        .with_test_relay_client(relay.clone())
        .with_ratchet_tree_inline_threshold_for_test(65_536);
        let mut laptop_app = MarmotApp::with_relay_and_config(
            laptop_dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_deployment(deployment.clone())
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0)
                .with_device_groups(true)
                .with_allow_loopback_blob_endpoints(true)
                .with_allow_loopback_relay_endpoints(true),
        )
        .with_test_relay_client(relay.clone())
        .with_ratchet_tree_inline_threshold_for_test(65_536);
        laptop_app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
            Some(Duration::from_secs(120)),
            Arc::clone(&relay) as Arc<dyn transport_nostr_adapter::NostrRelayClient>,
            Arc::clone(&fetcher) as Arc<dyn transport_nostr::DirectoryRelayFetcher>,
            false,
        );
        for app in [&phone_app, &laptop_app] {
            remember_test_member_inbox(app, &alice_id, "wss://relay.example");
        }
        let mut phone = crate::client::boxed(|| phone_app.client("alice"))
            .await
            .unwrap();
        published_key_package(&mut phone, &relay).await;
        let mut laptop = crate::client::boxed(|| laptop_app.client("alice"))
            .await
            .unwrap();
        let laptop_kp = published_key_package(&mut laptop, &relay).await;
        let link = ConfirmedDeviceLink {
            key_package_event_id_hex: hex::encode(
                laptop_kp.source.as_ref().unwrap().event_id.as_slice(),
            ),
            key_package_ref_hex: marmot_session::key_package_metadata(&laptop_kp)
                .unwrap()
                .key_package_ref_hex,
            device_group_id: GroupId::new(vec![0x5b; 16]),
            welcome_sender_key: crate::tests::link_sender_key(&phone, &laptop_kp),
        };
        laptop
            .dev_record_confirmed_device_link(link.clone())
            .unwrap();
        let _dg = crate::client::boxed(|| phone.dev_create_device_group(link))
            .await
            .unwrap();
        deliver_all(&mut laptop, &relay).await;
        let _ = crate::client::boxed(|| laptop.sync()).await;

        // Exchange private sibling KP stock from phone -> laptop.
        for _ in 0..3 {
            let _ = crate::client::boxed(|| laptop.run_due_maintenance()).await;
            deliver_all(&mut phone, &relay).await;
            let _ = crate::client::boxed(|| phone.sync()).await;
            let _ = crate::client::boxed(|| phone.run_due_maintenance()).await;
            deliver_all(&mut laptop, &relay).await;
            let _ = crate::client::boxed(|| laptop.sync()).await;
        }

        let before_refs: BTreeSet<String> = laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .received_private_key_packages()
            .unwrap()
            .into_iter()
            .map(|p| p.key_package_ref_hex)
            .collect();
        assert!(
            !before_refs.is_empty(),
            "phone must have stocked private sibling KeyPackages on laptop"
        );

        let supported_components = laptop_app.supported_app_component_ids();
        let mut filler_accounts = Vec::with_capacity(57);
        for i in 0..57 {
            let (acct, kp) = generate_synthetic_member(
                &format!("sib-crash-{i}"),
                &supported_components,
                true,
                true,
            );
            register_directory_member(&fetcher, &acct, kp, "wss://relay.example");
            remember_test_member_inbox(&laptop_app, &acct.account_id_hex, "wss://relay.example");
            filler_accounts.push(acct.account_id_hex);
        }
        let filler_refs: Vec<&str> = filler_accounts.iter().map(String::as_str).collect();

        // Subcase (a): Pre-commit sibling stock claim failure aborts before canonical group
        // creation, condemns & deletes uploaded Blossom blob, and leaves stock intact.
        let blobs_before_fail = blossom.blob_count();
        laptop.fail_next_founding_sibling_claim = true;
        let fail_err = crate::client::boxed(|| {
            laptop.create_group("abort on sibling claim failure", &filler_refs)
        })
        .await
        .expect_err("failed sibling stock claim before commit must abort creation");
        assert!(
            matches!(fail_err, AppError::Storage(_)),
            "expected storage error, got {fail_err:?}"
        );
        assert!(
            laptop_app.groups("alice").unwrap().is_empty(),
            "no canonical group created when pre-commit sibling claim fails"
        );
        assert!(
            cgka_traits::storage::GroupStorage::list_groups(
                &laptop_app.account_storage("alice").unwrap(),
            )
            .unwrap()
            .iter()
            .all(|gid| *gid == GroupId::new(vec![0x5b; 16])),
            "only the device group may exist after aborted chat create"
        );
        assert!(laptop.run_ratchet_tree_custody_pass_now().await.unwrap() >= 1);
        assert_eq!(blossom.blob_count(), blobs_before_fail);
        let refs_after_fail: BTreeSet<String> = laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .received_private_key_packages()
            .unwrap()
            .into_iter()
            .map(|p| p.key_package_ref_hex)
            .collect();
        assert_eq!(refs_after_fail, before_refs);

        // Subcase (b): External founding commits canonical group right after claiming exact sibling
        // stock; crash immediately before post-create delivery and reopen on the same database ->
        // the committed package is already gone from stock and cannot be re-selected.
        let puts_before_ok = blossom.put_count();
        let created = crate::client::boxed(|| {
            laptop.create_group_with_options_and_optional_telemetry(
                "external sibling crash-safe",
                &filler_refs,
                AppCreateGroupOptions::default(),
                None,
            )
        })
        .await
        .unwrap();
        let gid = created.operation.expect("external chat created").group_id;
        assert!(blossom.put_count() > puts_before_ok);
        drop(laptop);
        drop(laptop_app);

        let mut laptop_app2 = MarmotApp::with_relay_and_config(
            laptop_dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_deployment(deployment)
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0)
                .with_device_groups(true)
                .with_allow_loopback_blob_endpoints(true)
                .with_allow_loopback_relay_endpoints(true),
        )
        .with_test_relay_client(relay.clone())
        .with_ratchet_tree_inline_threshold_for_test(65_536);
        laptop_app2.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
            Some(Duration::from_secs(120)),
            Arc::clone(&relay) as Arc<dyn transport_nostr_adapter::NostrRelayClient>,
            Arc::clone(&fetcher) as Arc<dyn transport_nostr::DirectoryRelayFetcher>,
            false,
        );
        remember_test_member_inbox(&laptop_app2, &alice_id, "wss://relay.example");
        let mut laptop2 = crate::client::boxed(|| laptop_app2.client("alice"))
            .await
            .unwrap();

        let after_refs: BTreeSet<String> = laptop_app2
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .received_private_key_packages()
            .unwrap()
            .into_iter()
            .map(|p| p.key_package_ref_hex)
            .collect();
        let consumed_refs: BTreeSet<String> =
            before_refs.difference(&after_refs).cloned().collect();
        assert!(
            !consumed_refs.is_empty(),
            "at least one exact private sibling KeyPackage must already be consumed before crash/reopen"
        );

        let placeholder_req = cgka_traits::engine::CreateGroupRequest {
            name: "second chat preview".into(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: Vec::new(),
            initial_admins: Vec::new(),
        };
        let constructable = laptop2.runtime.constructable_capabilities(&[]).unwrap();
        let re_previewed = laptop2.preview_founding_sibling_key_packages(
            &placeholder_req,
            None,
            &[],
            &constructable,
            &[String::from("wss://relay.example")],
        );
        for (_, pkg) in &re_previewed {
            assert!(
                !consumed_refs.contains(&pkg.key_package_ref_hex),
                "already-committed sibling package {} must never be re-selected after reopen",
                pkg.key_package_ref_hex
            );
        }

        // Complete delivery from laptop2 -> phone joins `gid` via the committed SiblingWelcomeV4.
        let _ = crate::client::boxed(|| laptop2.send_owed_sibling_welcomes(&[])).await;
        deliver_all(&mut phone, &relay).await;
        let _ = crate::client::boxed(|| phone.sync()).await;
        let _ = crate::client::boxed(|| phone.run_due_maintenance()).await;
        let _ = phone.drive_ratchet_tree_fetches_for_test().await;
        assert!(
            phone.state_group_record(&gid).is_some(),
            "phone must join external founding group created right before laptop crash/reopen"
        );
    }
}

/// mdk#4432: sender custody must not beacon `HEAD` every 6 hours over the
/// 30-day retention window. Default checks must be low-frequency and heavily
/// jittered (at most a few probes over 30 days), never fire immediately after
/// upload, stay stable across restarts, and stop entirely once all invitees
/// for a blob have completion evidence (while still never deleting early).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_probes_avoid_fixed_6h_beaconing_jitter_over_window_and_stop_once_invitees_complete()
 {
    let policy = RatchetTreeCustodyPolicy::default();
    assert!(
        policy.repair_check_interval_secs >= 7 * 24 * 60 * 60,
        "default repair check interval must not be a 6-hour beacon (got {}s)",
        policy.repair_check_interval_secs
    );

    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();
    // Tight inbox relay limit forces a 2-member founding create to deliver Bob's
    // Welcome by external ratchet-tree reference so this blob has Bob as its sole invitee.
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[("wss://tight-custody.example", 8_192)],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let mut bob = app.client("bob").await.unwrap();
    let (bob_acc, _) = create_account_kp_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        true,
        true,
        "wss://tight-custody.example",
    )
    .await;

    let mut alice = app.client("alice").await.unwrap();
    let group_id = alice
        .create_group("custody-cadence", &[bob_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("group created");
    assert_eq!(
        blossom.put_count(),
        1,
        "founding Welcome must use external blob"
    );

    let blob = alice
        .runtime
        .list_outbound_ratchet_tree_blobs(Some(&group_id), None)
        .unwrap()
        .into_iter()
        .next()
        .expect("released blob exists");
    let uploaded_at = blob.uploaded_at.unwrap_or(blob.created_at);
    let available_until = blob.available_until.expect("released blob has deadline");

    // 1. No immediate HEAD probe after PUT under default policy.
    assert_eq!(
        alice.run_ratchet_tree_custody_pass_now().await.unwrap(),
        0,
        "freshly uploaded blob must not fire an immediate HEAD probe"
    );
    assert_eq!(blossom.head_count(), 0);

    // 2. First scheduled check falls in the one-time early jittered window
    //    `[uploaded_at + 2h, uploaded_at + 8h]` and stays identical across a
    //    restart on the same database.
    let min_first = uploaded_at + 2 * 60 * 60;
    let max_first = uploaded_at + 8 * 60 * 60;
    let first_next_at = alice
        .ratchet_tree_custody_next_at()
        .expect("custody wakeup scheduled");
    assert!(
        first_next_at >= min_first && first_next_at <= max_first.min(available_until),
        "first check ({first_next_at}) must fall in early [{min_first}, {max_first}] (available_until={available_until})"
    );
    drop(alice);
    let mut alice = app.client("alice").await.unwrap();
    assert_eq!(
        alice.ratchet_tree_custody_next_at(),
        Some(first_next_at),
        "jittered check schedule must remain stable across restarts"
    );

    // 3. Stepping simulated verification timestamps across the entire 30-day window
    //    produces at most 5 probes (1 early + up to 4 steady-state, never ~120 fixed
    //    6h probes), with steady-state intervals in `[interval, 2 * interval]`.
    let storage = app.account_storage("alice").unwrap();
    let mut simulated_probes = 0usize;
    let mut intervals = Vec::new();
    let mut prev_anchor = uploaded_at;
    let mut cursor_due = first_next_at;
    while cursor_due < available_until {
        simulated_probes += 1;
        let delta = cursor_due - prev_anchor;
        if simulated_probes == 1 {
            assert!(
                (2 * 60 * 60..=8 * 60 * 60).contains(&delta),
                "initial early probe interval {delta}s out of [2h, 8h]"
            );
        } else {
            assert!(
                delta >= policy.repair_check_interval_secs
                    && delta <= policy.repair_check_interval_secs * 2,
                "steady-state probe interval {delta}s out of jittered range [{}, {}]",
                policy.repair_check_interval_secs,
                policy.repair_check_interval_secs * 2
            );
        }
        intervals.push(delta);
        storage
            .record_ratchet_tree_blob_verification(&blob.blob_sha256, cursor_due)
            .unwrap();
        prev_anchor = cursor_due;
        cursor_due = alice
            .ratchet_tree_custody_next_at()
            .expect("deadline or next check scheduled");
        assert!(
            simulated_probes <= 5,
            "30-day custody window must schedule at most 5 probes, exceeded at {simulated_probes}"
        );
    }
    assert_eq!(
        cursor_due, available_until,
        "after the last jittered probe, next wakeup must be available_until"
    );
    assert!(
        (2..=5).contains(&simulated_probes),
        "expected 2..=5 jittered probes over 30 days, got {simulated_probes}"
    );
    // Restore original pre-verification state before testing completion-evidence gating.
    storage.put_outbound_ratchet_tree_blob(&blob).unwrap();

    // 4. Once Bob joins and provides MLS completion evidence (zero Active invitees
    //    remain), HEAD probing stops completely even if the interval elapses or is 0,
    //    while the blob is still never deleted before `available_until`.
    deliver_to_client(&mut bob, &relay).await;
    assert_eq!(bob.drive_ratchet_tree_fetches_for_test().await.unwrap(), 1);
    bob.accept_group_invite(&group_id).unwrap();
    let _ = crate::client::boxed(|| {
        bob.send_app_event(
            &group_id,
            AppMessageIntent::Chat {
                content: "joined and active".to_owned(),
            },
        )
    })
    .await
    .unwrap();
    deliver_to_client(&mut alice, &relay).await;

    let active_left = alice
        .runtime
        .list_ratchet_tree_invite_custody(
            Some(&group_id),
            Some(cgka_traits::RatchetTreeInviteCustodyState::Active),
        )
        .unwrap();
    assert!(
        active_left.is_empty(),
        "Bob's canonical app message must complete his invite custody"
    );

    // Even with interval overridden to 0, zero HEAD probes may fire when no invitee is Active.
    alice
        .runtime
        .set_ratchet_tree_custody_policy(RatchetTreeCustodyPolicy {
            retention_secs: policy.retention_secs,
            repair_check_interval_secs: 0,
        });
    assert_eq!(
        alice.ratchet_tree_custody_next_at(),
        Some(available_until),
        "with all invitees joined, next wakeup must be expiry only"
    );
    assert_eq!(alice.run_ratchet_tree_custody_pass_now().await.unwrap(), 0);
    assert_eq!(blossom.head_count(), 0);
    assert!(
        blossom.delete_records().is_empty(),
        "completed invitee custody must still never delete the blob early (R8)"
    );

    // Expiry at `available_until` still condemns and deletes the blob.
    alice
        .runtime
        .reconcile_ratchet_tree_custody(available_until + 1)
        .unwrap();
    assert_eq!(alice.run_ratchet_tree_custody_pass_now().await.unwrap(), 1);
    assert!(!blossom.has_blob(&hex::encode(blob.blob_sha256)));
}

/// mdk#4432: persistent Blossom `HEAD` failures must not revert sender custody
/// into an hourly beacon or repeatedly re-probe a co-configured healthy server.
/// Under default policy, a failing check allows only a small bounded quick-retry
/// burst on failed locators, then falls back to the 7–14 day jittered cadence
/// (persisted across restarts without falsifying `last_verified_at`), while
/// expiry `DELETE` at `available_until` remains immediate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_persistent_head_failure_caps_probes_and_avoids_reprobing_healthy_server() {
    let policy = RatchetTreeCustodyPolicy::default();
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let healthy_blossom = SendBlossomServer::start();
    let failing_blossom = SendBlossomServer::start();
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![
            healthy_blossom.base_url.clone(),
            failing_blossom.base_url.clone(),
        ],
        &[("wss://tight-custody-fail.example", 8_192)],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let mut bob = app.client("bob").await.unwrap();
    let (bob_acc, _) = create_account_kp_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        true,
        true,
        "wss://tight-custody-fail.example",
    )
    .await;

    let mut alice = app.client("alice").await.unwrap();
    let group_id = alice
        .create_group(
            "custody-persistent-failure",
            &[bob_acc.account_id_hex.as_str()],
        )
        .await
        .unwrap()
        .operation
        .expect("group created");
    assert_eq!(healthy_blossom.put_count(), 1);
    assert_eq!(failing_blossom.put_count(), 1);

    let blob = alice
        .runtime
        .list_outbound_ratchet_tree_blobs(Some(&group_id), None)
        .unwrap()
        .into_iter()
        .next()
        .expect("released blob exists");
    let available_until = blob.available_until.expect("released blob has deadline");
    assert_eq!(blob.locators.len(), 2);

    // 1. Persistent HEAD failures on one server while the second stays healthy:
    //    step through every due custody wakeup across the full 30-day window.
    failing_blossom.set_fail_heads(true);
    let mut passes = 0usize;
    let mut verified_restart_after_burst = false;
    while let Some(due) = alice.ratchet_tree_custody_next_at() {
        if due >= available_until {
            break;
        }
        passes += 1;
        assert!(
            passes <= 16,
            "persistent HEAD failures must not beacon hourly across 30 days (pass={passes}, failing_heads={}, healthy_heads={})",
            failing_blossom.head_count(),
            healthy_blossom.head_count()
        );
        assert_eq!(
            alice.run_ratchet_tree_custody_pass_at(due).await.unwrap(),
            1
        );
        let updated = alice
            .runtime
            .outbound_ratchet_tree_blob(&blob.blob_sha256)
            .unwrap()
            .unwrap();
        assert_eq!(
            updated.last_verified_at, None,
            "failed checks must never falsify last_verified_at"
        );
        if updated.repair_attempts == 3 && !verified_restart_after_burst {
            let next_slot = alice
                .ratchet_tree_custody_next_at()
                .expect("next jittered slot or deadline scheduled");
            let gap = next_slot.saturating_sub(due);
            assert!(
                next_slot == available_until
                    || (gap >= policy.repair_check_interval_secs
                        && gap <= policy.repair_check_interval_secs * 2),
                "after quick-retry burst finishes, next probe must wait a full jittered slot (gap={gap}s, interval={}s)",
                policy.repair_check_interval_secs
            );
            // Reopening the client must preserve the persisted jittered next_retry_at
            // without firing an hourly retry 1 hour later.
            drop(alice);
            alice = app.client("alice").await.unwrap();
            assert_eq!(alice.ratchet_tree_custody_next_at(), Some(next_slot));
            assert_eq!(
                alice
                    .run_ratchet_tree_custody_pass_at(due + 3_600)
                    .await
                    .unwrap(),
                0,
                "restart must not trigger an hourly HEAD retry after quick-retry burst"
            );
            verified_restart_after_burst = true;
        }
    }
    assert!(
        verified_restart_after_burst,
        "test must have exercised the post-burst jittered fallback"
    );
    let failing_heads = failing_blossom.head_count();
    let healthy_heads = healthy_blossom.head_count();
    assert!(
        (3..=15).contains(&failing_heads),
        "failing server must see only bounded per-slot retries across 30 days (got {failing_heads})"
    );
    assert!(
        (1..=5).contains(&healthy_heads),
        "healthy server must see only 1 probe per jittered slot over 30 days (got {healthy_heads})"
    );
    assert!(
        healthy_heads < failing_heads && failing_heads <= healthy_heads * 3,
        "quick retries on failing server must not re-probe healthy server (healthy={healthy_heads}, failing={failing_heads})"
    );
    assert!(healthy_blossom.delete_records().is_empty());
    assert!(failing_blossom.delete_records().is_empty());

    // 2. Expiry at `available_until` condemns the blob (clearing any future
    //    repair `next_retry_at`) and issues DELETE to both servers immediately.
    assert_eq!(
        alice
            .run_ratchet_tree_custody_pass_at(available_until + 1)
            .await
            .unwrap(),
        1
    );
    assert!(!healthy_blossom.has_blob(&hex::encode(blob.blob_sha256)));
    assert!(!failing_blossom.has_blob(&hex::encode(blob.blob_sha256)));

    // 3. Recovery during a quick retry probes only the failed locator and
    //    records verification once it succeeds.
    let healthy_before = healthy_blossom.head_count();
    let failing_before = failing_blossom.head_count();
    let group_id2 = alice
        .create_group(
            "custody-quick-retry-recovery",
            &[bob_acc.account_id_hex.as_str()],
        )
        .await
        .unwrap()
        .operation
        .expect("second group created");
    let blob2 = alice
        .runtime
        .list_outbound_ratchet_tree_blobs(Some(&group_id2), None)
        .unwrap()
        .into_iter()
        .next()
        .expect("second released blob exists");
    let due1 = alice
        .ratchet_tree_custody_next_at()
        .expect("first slot for blob2");
    assert_eq!(
        alice.run_ratchet_tree_custody_pass_at(due1).await.unwrap(),
        1
    );
    assert_eq!(healthy_blossom.head_count() - healthy_before, 1);
    assert_eq!(failing_blossom.head_count() - failing_before, 1);
    let after_fail = alice
        .runtime
        .outbound_ratchet_tree_blob(&blob2.blob_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(after_fail.repair_attempts, 1);
    assert_eq!(after_fail.last_verified_at, None);
    let retry1 = after_fail.next_retry_at.expect("quick retry 1 scheduled");
    assert_eq!(retry1, due1 + 15);

    failing_blossom.set_fail_heads(false);
    assert_eq!(
        alice
            .run_ratchet_tree_custody_pass_at(retry1)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        healthy_blossom.head_count() - healthy_before,
        1,
        "quick retry must not re-probe the already-healthy server"
    );
    assert_eq!(failing_blossom.head_count() - failing_before, 2);
    let recovered = alice
        .runtime
        .outbound_ratchet_tree_blob(&blob2.blob_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(recovered.repair_attempts, 0);
    assert_eq!(recovered.next_retry_at, None);
    assert_eq!(recovered.last_verified_at, Some(retry1));
}

/// Sender custody repair and receiver fetch retry clocks must overlap for both
/// early post-upload blob loss (hour 1, online recipient) and mid-window loss
/// (day 3, offline recipient coming online later) so the recipient joins
/// automatically without another Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_repair_and_receiver_retries_recover_early_and_mid_window_blob_loss() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![blossom.base_url.clone()],
        &[("wss://tight-custody-overlap.example", 8_192)],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let mut bob = app.client("bob").await.unwrap();
    let (bob_acc, _) = create_account_kp_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        true,
        true,
        "wss://tight-custody-overlap.example",
    )
    .await;
    let mut alice = app.client("alice").await.unwrap();
    let bob_storage = app.account_storage("bob").unwrap().app_storage();

    // Part A: Blossom loses the sole copy 1 hour after upload while Bob is online.
    let g1 = alice
        .create_group("early-loss-overlap", &[bob_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("group 1 created");
    let blob1 = alice
        .runtime
        .list_outbound_ratchet_tree_blobs(Some(&g1), None)
        .unwrap()
        .into_iter()
        .next()
        .expect("released blob 1");
    let sha1_hex = hex::encode(blob1.blob_sha256);
    let t1_upload = blob1.uploaded_at.unwrap_or(blob1.created_at);
    let t1_until = blob1.available_until.expect("blob 1 deadline");

    assert!(blossom.evict_blob(&sha1_hex).is_some());
    deliver_to_client(&mut bob, &relay).await;
    assert_eq!(
        bob_storage.list_held_ratchet_tree_welcomes().unwrap().len(),
        1
    );

    // Step both clocks chronologically starting at upload + 1h.
    let mut sim_now = t1_upload + 3_600;
    let mut steps = 0usize;
    while bob.state_group_record(&g1).is_none() {
        steps += 1;
        assert!(
            steps <= 128,
            "Part A failed to converge within 128 clock steps"
        );
        let bob_due = bob_storage.held_ratchet_tree_next_due().unwrap();
        let alice_due = alice.ratchet_tree_custody_next_at();
        assert!(
            bob_due.is_some(),
            "Bob retired and deleted the held Welcome before Alice's first repair (sim_now=+{}s, alice_due={alice_due:?})",
            sim_now.saturating_sub(t1_upload)
        );
        let next_tick = match (bob_due, alice_due) {
            (Some(b), Some(a)) => b.min(a),
            (Some(b), None) => b,
            _ => unreachable!(),
        };
        sim_now = sim_now.max(next_tick);
        assert!(
            sim_now < t1_until,
            "Part A reached blob deadline without recovery"
        );
        if alice_due.is_some_and(|a| sim_now >= a) {
            let _ = alice
                .run_ratchet_tree_custody_pass_at(sim_now)
                .await
                .unwrap();
        }
        if bob_due.is_some_and(|b| sim_now >= b) {
            let _ = bob.drive_ratchet_tree_fetches_at(sim_now).await.unwrap();
        }
    }
    assert!(
        sim_now <= t1_upload + 24 * 60 * 60,
        "early loss should recover within the first day (recovered at +{}s)",
        sim_now.saturating_sub(t1_upload)
    );
    assert!(blossom.has_blob(&sha1_hex));

    // Complete g1's invite custody so Part B exercises blob 2 in isolation.
    bob.accept_group_invite(&g1).unwrap();
    let _ = crate::client::boxed(|| {
        bob.send_app_event(
            &g1,
            AppMessageIntent::Chat {
                content: "joined after early repair".to_owned(),
            },
        )
    })
    .await
    .unwrap();
    deliver_to_client(&mut alice, &relay).await;
    assert!(
        alice
            .runtime
            .list_ratchet_tree_invite_custody(
                Some(&g1),
                Some(cgka_traits::RatchetTreeInviteCustodyState::Active),
            )
            .unwrap()
            .is_empty(),
        "g1 custody must complete before Part B"
    );

    // Part B: Alice's early check succeeds, then Blossom loses the blob on day 3
    // right as offline Bob comes online and starts retrying.
    let _ = create_account_kp_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        true,
        true,
        "wss://tight-custody-overlap.example",
    )
    .await;
    let g2 = alice
        .create_group(
            "mid-window-loss-overlap",
            &[bob_acc.account_id_hex.as_str()],
        )
        .await
        .unwrap()
        .operation
        .expect("group 2 created");
    let blob2 = alice
        .runtime
        .list_outbound_ratchet_tree_blobs(Some(&g2), None)
        .unwrap()
        .into_iter()
        .next()
        .expect("released blob 2");
    let sha2_hex = hex::encode(blob2.blob_sha256);
    let t2_upload = blob2.uploaded_at.unwrap_or(blob2.created_at);
    let t2_until = blob2.available_until.expect("blob 2 deadline");

    // Let Alice complete her early check while the blob is still present.
    let early_due = alice
        .ratchet_tree_custody_next_at()
        .expect("early check scheduled for blob 2");
    assert!(
        early_due <= t2_upload + 8 * 60 * 60,
        "first check must run in the early jittered window (got +{}s)",
        early_due.saturating_sub(t2_upload)
    );
    assert_eq!(
        alice
            .run_ratchet_tree_custody_pass_at(early_due)
            .await
            .unwrap(),
        1
    );
    // Confirm the next check moved to the 7-14 day steady-state window.
    let steady_due = alice
        .ratchet_tree_custody_next_at()
        .expect("steady-state check scheduled");
    assert!(
        steady_due >= early_due + 7 * 24 * 60 * 60,
        "after early check succeeds, next check must wait >= 7 days"
    );

    // Day 3: Blossom loses blob 2 and Bob comes online to fetch it.
    assert!(blossom.evict_blob(&sha2_hex).is_some());
    deliver_to_client(&mut bob, &relay).await;
    assert_eq!(
        bob_storage.list_held_ratchet_tree_welcomes().unwrap().len(),
        1
    );

    let mut sim_now = t2_upload + 3 * 24 * 60 * 60;
    let mut steps = 0usize;
    while bob.state_group_record(&g2).is_none() {
        steps += 1;
        assert!(
            steps <= 128,
            "Part B failed to converge within 128 clock steps"
        );
        let bob_due = bob_storage.held_ratchet_tree_next_due().unwrap();
        let alice_due = alice.ratchet_tree_custody_next_at();
        assert!(
            bob_due.is_some(),
            "Bob retired and deleted the held Welcome on day-3 loss before Alice's steady-state repair (sim_now=+{}s, alice_due={alice_due:?})",
            sim_now.saturating_sub(t2_upload)
        );
        let next_tick = match (bob_due, alice_due) {
            (Some(b), Some(a)) => b.min(a),
            (Some(b), None) => b,
            _ => unreachable!(),
        };
        sim_now = sim_now.max(next_tick);
        assert!(
            sim_now < t2_until,
            "Part B reached blob deadline without recovery"
        );
        if alice_due.is_some_and(|a| sim_now >= a) {
            let _ = alice
                .run_ratchet_tree_custody_pass_at(sim_now)
                .await
                .unwrap();
        }
        if bob_due.is_some_and(|b| sim_now >= b) {
            let _ = bob.drive_ratchet_tree_fetches_at(sim_now).await.unwrap();
        }
    }
    assert!(blossom.has_blob(&sha2_hex));
}

/// Partial quick-retry failures must keep the timestamp of the last full check
/// so a second delayed retry past the 15-minute TTL re-verifies all locators
/// before marking the whole blob verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custody_delayed_partial_retry_rechecks_all_locators_after_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let healthy_blossom = SendBlossomServer::start();
    let failing_blossom = SendBlossomServer::start();
    let app = app_with_send_config(
        &dir,
        relay.clone(),
        Some(fetcher.clone()),
        vec![
            healthy_blossom.base_url.clone(),
            failing_blossom.base_url.clone(),
        ],
        &[("wss://tight-custody-ttl.example", 8_192)],
    );
    let home = app.account_home();
    home.create_account("alice").unwrap();
    home.create_account("bob").unwrap();

    let mut bob = app.client("bob").await.unwrap();
    let (bob_acc, _) = create_account_kp_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        true,
        true,
        "wss://tight-custody-ttl.example",
    )
    .await;
    let mut alice = app.client("alice").await.unwrap();
    let group_id = alice
        .create_group("custody-partial-ttl", &[bob_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let blob = alice
        .runtime
        .list_outbound_ratchet_tree_blobs(Some(&group_id), None)
        .unwrap()
        .into_iter()
        .next()
        .expect("released blob");
    assert_eq!(blob.locators.len(), 2);

    // Attempt 0 at T0: healthy passes, failing fails.
    failing_blossom.set_fail_heads(true);
    let t0 = alice.ratchet_tree_custody_next_at().expect("first check");
    assert_eq!(alice.run_ratchet_tree_custody_pass_at(t0).await.unwrap(), 1);
    assert_eq!(healthy_blossom.head_count(), 1);
    assert_eq!(failing_blossom.head_count(), 1);

    // Retry 1 delayed 14 minutes (within 15-minute TTL): skips healthy, probes failing only.
    let t1 = t0 + 14 * 60;
    assert_eq!(alice.run_ratchet_tree_custody_pass_at(t1).await.unwrap(), 1);
    assert_eq!(
        healthy_blossom.head_count(),
        1,
        "retry within 15m of the full check should skip the healthy server"
    );
    assert_eq!(failing_blossom.head_count(), 2);

    // Retry 2 delayed another 14 minutes (28m since full check > 15m TTL):
    // failing recovers, and healthy MUST be re-checked before marking verified.
    failing_blossom.set_fail_heads(false);
    let t2 = t1 + 14 * 60;
    assert_eq!(alice.run_ratchet_tree_custody_pass_at(t2).await.unwrap(), 1);
    assert_eq!(
        healthy_blossom.head_count(),
        2,
        "second delayed retry 28m after the full check must re-verify the healthy server"
    );
    assert_eq!(failing_blossom.head_count(), 3);
    let verified = alice
        .runtime
        .outbound_ratchet_tree_blob(&blob.blob_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(verified.last_verified_at, Some(t2));
}

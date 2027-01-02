//! End-to-end integration tests for `marmot-protocol/mdk#3516` PR 5:
//! sending external ratchet-tree Welcomes by reference, Blossom custody,
//! expired invitations (`R12`), mixed invites, and Decision 9 founding.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cgka_engine::DEFAULT_CIPHERSUITE;
use cgka_engine::provider::{EngineOpenMlsProvider, new_crypto};
use cgka_engine::ratchet_tree_blob::padded_len;
use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;
use cgka_traits::ratchet_tree_reference::{
    RATCHET_TREE_REFERENCE_EXTENSION_TYPE, RatchetTreeCustodyPolicy,
};
use cgka_traits::storage::AccountDeviceSignerStorage as _;
use cgka_traits::{
    EngineError, InboxSealer as _, MemberId, RatchetTreeCustodyStorage as _, StorageProvider as _,
};
use nostr_sdk::prelude::{Event as NostrSdkEvent, Keys};
use openmls::extensions::Extension;
use openmls::group::MlsGroup;
use openmls::prelude::{ExtensionType, OpenMlsProvider};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use sha2::{Digest, Sha256};
use storage_sqlite::SqliteAccountStorage;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use transport_nostr_peeler::{KIND_MARMOT_GROUP_MESSAGE, KIND_MARMOT_WELCOME_RUMOR};

use super::invite_plans::register_directory_member;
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

    fn blob_keys(&self) -> BTreeSet<String> {
        self.state.lock().unwrap().blobs.keys().cloned().collect()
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

struct SendFixture {
    relay: Arc<ScriptedPushRelayClient>,
    fetcher: Arc<MemberResolutionDirectoryFetcher>,
    blossom: SendBlossomServer,
    app: MarmotApp,
    dir: tempfile::TempDir,
}

impl SendFixture {
    fn new(limits: &[(&str, u64)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
        let blossom = SendBlossomServer::start();
        let app = app_with_send_config(
            &dir,
            relay.clone(),
            Some(fetcher.clone()),
            vec![blossom.base_url.clone()],
            limits,
        );
        Self {
            dir,
            relay,
            fetcher,
            blossom,
            app,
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
        RELAY,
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

fn create_accounts(app: &MarmotApp, labels: &[&str]) {
    let home = app.account_home();
    for label in labels {
        home.create_account(label).unwrap();
    }
}

fn build_variant_key_package(
    keys: &Keys,
    account_id_hex: &str,
    provider: &impl OpenMlsProvider,
    sig_keys: &SignatureKeyPair,
    supported_components: &[u16],
    leaf: TreeSupport,
) -> KeyPackage {
    PackageVariant {
        suite: DEFAULT_CIPHERSUITE,
        advertised_suites: &[DEFAULT_CIPHERSUITE],
        supported_components,
        extra_extensions: if matches!(leaf, TreeSupport::Reference) {
            &[ExtensionType::Unknown(
                RATCHET_TREE_REFERENCE_EXTENSION_TYPE,
            )]
        } else {
            &[]
        },
        with_0x800d: !matches!(leaf, TreeSupport::Legacy),
        lifetime_days: 30,
    }
    .build(keys, account_id_hex, provider, sig_keys)
}

fn generate_synthetic_member(
    label: &str,
    supported_components: &[u16],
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
        TreeSupport::Reference,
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

const RELAY: &str = "wss://relay.example";

const CAP_TIGHT: &str = "wss://cap-tight.example";

enum TreeSupport {
    Reference,
    Inline,
    Legacy,
}

struct Members<'a> {
    app: &'a MarmotApp,
    relay: &'a ScriptedPushRelayClient,
    fetcher: &'a MemberResolutionDirectoryFetcher,
}

impl<'a> Members<'a> {
    fn new(
        app: &'a MarmotApp,
        relay: &'a ScriptedPushRelayClient,
        fetcher: &'a MemberResolutionDirectoryFetcher,
    ) -> Self {
        Self {
            app,
            relay,
            fetcher,
        }
    }

    async fn open(
        &self,
        label: &str,
        support: TreeSupport,
        inbox: &str,
    ) -> (AppClient, AccountSummary) {
        let mut client = self.app.client(label).await.unwrap();
        let account = publish_variant(
            self.app,
            label,
            &mut client,
            self.relay,
            self.fetcher,
            support,
            inbox,
        )
        .await;
        (client, account)
    }
}

async fn publish_variant(
    app: &MarmotApp,
    label: &str,
    client: &mut AppClient,
    relay: &ScriptedPushRelayClient,
    fetcher: &MemberResolutionDirectoryFetcher,
    variant: TreeSupport,
    inbox_relay: &str,
) -> AccountSummary {
    let account = app.account_home().account(label).unwrap();
    remember_test_member_inbox(app, &account.account_id_hex, inbox_relay);
    if matches!(variant, TreeSupport::Reference) {
        client.publish_key_package().await.unwrap();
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
            &app.supported_app_component_ids(),
            variant,
        );
        register_directory_member(fetcher, &account, kp, inbox_relay);
    }
    account
}

fn add_capable_members(
    app: &MarmotApp,
    fetcher: &MemberResolutionDirectoryFetcher,
    accounts: &mut Vec<String>,
    prefix: &str,
    count: usize,
    inbox: &str,
) {
    let supported_components = app.supported_app_component_ids();
    for i in 0..count {
        let (acct, kp) = generate_synthetic_member(&format!("{prefix}-{i}"), &supported_components);
        register_directory_member(fetcher, &acct, kp, inbox);
        remember_test_member_inbox(app, &acct.account_id_hex, inbox);
        accounts.push(acct.account_id_hex);
    }
}

async fn invite_one(
    alice: &mut AppClient,
    group: &GroupId,
    member: &AccountSummary,
) -> Result<crate::AppInviteMembersOutcome, AppError> {
    alice
        .invite_members_with_plan(
            group,
            &[member.account_id_hex.as_str()],
            &[],
            MemberResolutionPolicy::Partial,
        )
        .await
}

async fn deliver_and_fetch(client: &mut AppClient, relay: &ScriptedPushRelayClient) {
    deliver_to(client, relay).await;
    assert_eq!(
        client.drive_ratchet_tree_fetches_for_test().await.unwrap(),
        1
    );
}

fn group_message_count(relay: &ScriptedPushRelayClient) -> usize {
    relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == KIND_MARMOT_GROUP_MESSAGE)
        .count()
}

fn largest_welcome(relay: &ScriptedPushRelayClient, recipient: &AccountSummary) -> Option<usize> {
    relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| {
            e.kind == 1059
                && e.tags.iter().any(|t| {
                    t.first().is_some_and(|k| k == "p")
                        && t.get(1) == Some(&recipient.account_id_hex)
                })
        })
        .map(|e| serde_json::to_vec(e).unwrap().len())
        .max()
}

async fn setup_large_capable_group(
    alice: &mut AppClient,
    fetcher: &MemberResolutionDirectoryFetcher,
    extra_leaves: usize,
) -> GroupId {
    let mut filler_accounts = Vec::with_capacity(extra_leaves);
    add_capable_members(
        &alice.app,
        fetcher,
        &mut filler_accounts,
        "filler",
        extra_leaves,
        RELAY,
    );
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
    create_accounts(&app, &["alice", "bob", "carol", "dave"]);

    let peers = Members::new(&app, &relay, &fetcher);
    let (mut bob, bob_acc) = peers.open("bob", TreeSupport::Reference, RELAY).await;
    let (mut carol, carol_acc) = peers.open("carol", TreeSupport::Reference, RELAY).await;
    let (mut dave, dave_acc) = peers.open("dave", TreeSupport::Inline, RELAY).await;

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
    deliver_to(&mut bob, &relay).await;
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

    invite_one(&mut alice, &large_group, &carol_acc)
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
            != Some(
                app.account_home()
                    .account("alice")
                    .unwrap()
                    .account_id_hex
                    .as_str()
            ),
        "ephemeral key must not equal inviter identity"
    );
    if puts_a.len() >= 2 {
        assert_ne!(puts_a[0].signer_pubkey, puts_a[1].signer_pubkey);
    }

    let stored_blobs = alice
        .runtime
        .ratchet_tree_custody()
        .list_outbound_blobs(Some(&large_group), None)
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
    deliver_and_fetch(&mut carol, &relay).await;
    assert!(carol.state_group_record(&large_group).is_some());

    // 3. Subsequent inline Commit in the same group (to legacy Dave with high inbox limit) still
    // carries full inline tree because group's `use_ratchet_tree_extension` stayed true.
    let puts_before_dave = blossom_group_a.put_count();
    invite_one(&mut alice, &large_group, &dave_acc)
        .await
        .unwrap();
    assert_eq!(
        blossom_group_a.put_count(),
        puts_before_dave,
        "legacy invitee must use inline Welcome without Blossom PUT"
    );
    deliver_to(&mut dave, &relay).await;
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
    create_accounts(&app, &["alice", "bob", "carol", "dave", "erin"]);
    let peers = Members::new(&app, &relay, &fetcher);
    let (mut bob, bob_acc) = peers.open("bob", TreeSupport::Reference, TIGHT_INBOX).await;
    let (mut carol, carol_acc) = peers.open("carol", TreeSupport::Reference, RELAY).await;
    let (mut dave, dave_acc) = peers.open("dave", TreeSupport::Inline, RELAY).await;
    let (mut erin, erin_acc) = peers
        .open("erin", TreeSupport::Reference, TIGHT_INBOX)
        .await;
    let mut alice = app.client("alice").await.unwrap();

    // Known limit: Bob's inline Welcome into a 3-member group (about 33 KB)
    // passes his 28,000-byte inbox; the referenced one fits.
    let small = setup_large_capable_group(&mut alice, &fetcher, 2).await;
    let puts_before_bob = blossom.put_count();
    invite_one(&mut alice, &small, &bob_acc)
        .await
        .expect("an invite over a known inbox limit goes by reference");
    assert_eq!(blossom.put_count(), puts_before_bob + 1);
    deliver_and_fetch(&mut bob, &relay).await;
    assert!(bob.state_group_record(&small).is_some());

    // Unknown limit: Carol's inline Welcome into a 101-member group (about
    // 150 KB) passes the 128 KiB floor, far under the 1 MiB threshold.
    let large = setup_large_capable_group(&mut alice, &fetcher, 100).await;
    let puts_before_carol = blossom.put_count();
    invite_one(&mut alice, &large, &carol_acc)
        .await
        .expect("an invite over the unknown-relay floor goes by reference");
    assert_eq!(blossom.put_count(), puts_before_carol + 1);
    deliver_and_fetch(&mut carol, &relay).await;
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
    deliver_to(&mut dave, &relay).await;
    assert!(dave.state_group_record(&mixed).is_some());
    deliver_and_fetch(&mut erin, &relay).await;
    assert!(erin.state_group_record(&mixed).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r5_upload_failure_fallback_or_typed_refusal() {
    // 1. Explicit 2 MiB relay limit: Blossom upload failure rolls back external Commit and safely falls back to inline.
    let SendFixture {
        dir: _dir1,
        relay: relay1,
        fetcher: fetcher1,
        blossom: blossom1,
        app: app1,
    } = SendFixture::new(&[(RELAY, 2_097_152)]);
    create_accounts(&app1, &["alice", "bob"]);
    let peers = Members::new(&app1, &relay1, &fetcher1);
    let (mut bob1, bob1_acc) = peers.open("bob", TreeSupport::Reference, RELAY).await;
    let mut alice1 = app1.client("alice").await.unwrap();
    let large1 = setup_large_capable_group(&mut alice1, &fetcher1, 57).await;

    let commits_before = group_message_count(&relay1);
    let blobs_before = blossom1.blob_count();
    blossom1.set_fail_uploads(true);
    let outcome = invite_one(&mut alice1, &large1, &bob1_acc).await.unwrap();
    assert!(outcome.result.operation.is_some());
    assert_eq!(blossom1.blob_count(), blobs_before);
    // Inline fallback published 1 Commit and Bob joined!
    let commits_after = group_message_count(&relay1);
    assert_eq!(commits_after, commits_before + 1);
    deliver_to(&mut bob1, &relay1).await;
    assert!(bob1.state_group_record(&large1).is_some());

    // 1b. Unknown relay limit: Blossom upload failure publishes NOTHING and fails
    // with AppError::RatchetTreeBlobUploadFailed rather than silently falling back inline.
    let SendFixture {
        dir: _dir_unknown,
        relay: relay_unknown,
        fetcher: fetcher_unknown,
        blossom: blossom_unknown,
        app: app_unknown,
    } = SendFixture::new(&[]);
    let home_unknown = app_unknown.account_home();
    home_unknown.create_account("alice").unwrap();
    home_unknown.create_account("bob").unwrap();
    let peers = Members::new(&app_unknown, &relay_unknown, &fetcher_unknown);
    let (_bob_u, bob_u_acc) = peers.open("bob", TreeSupport::Reference, RELAY).await;
    let mut alice_u = app_unknown.client("alice").await.unwrap();
    let large_u = setup_large_capable_group(&mut alice_u, &fetcher_unknown, 57).await;
    let commits_before_u = group_message_count(&relay_unknown);
    blossom_unknown.set_fail_uploads(true);
    let err_u = invite_one(&mut alice_u, &large_u, &bob_u_acc)
        .await
        .expect_err("must refuse when Blossom fails and inbox relay limit is unknown");
    assert!(
        matches!(err_u, AppError::RatchetTreeBlobUploadFailed),
        "got {err_u:?}"
    );
    assert_eq!(
        group_message_count(&relay_unknown),
        commits_before_u,
        "unknown-limit relay must not receive an inline fallback commit"
    );

    // 2. Tight 32 KiB inbox relay limit: Blossom upload failure publishes NOTHING, claims NOTHING,
    // and fails with AppError::RatchetTreeBlobUploadFailed.
    let SendFixture {
        dir: _dir2,
        relay: relay2,
        fetcher: fetcher2,
        blossom: blossom2,
        app: app2,
    } = SendFixture::new(&[("wss://tight-inbox.example", 32_768)]);
    create_accounts(&app2, &["alice", "bob"]);
    let peers = Members::new(&app2, &relay2, &fetcher2);
    let (_bob2, bob2_acc) = peers
        .open("bob", TreeSupport::Reference, "wss://tight-inbox.example")
        .await;
    let mut alice2 = app2.client("alice").await.unwrap();
    let large2 = setup_large_capable_group(&mut alice2, &fetcher2, 57).await;

    let commits_before2 = group_message_count(&relay2);
    blossom2.set_fail_uploads(true);
    let err = invite_one(&mut alice2, &large2, &bob2_acc)
        .await
        .expect_err("must refuse when Blossom fails and inline does not fit relay limits");
    assert!(
        matches!(err, AppError::RatchetTreeBlobUploadFailed),
        "got {err:?}"
    );
    let commits_after2 = group_message_count(&relay2);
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
    app2.account_home().create_account("leg2").unwrap();
    let peers = Members::new(&app2, &relay2, &fetcher2);
    let (_leg2, leg2_acc) = peers.open("leg2", TreeSupport::Inline, RELAY).await;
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
    let SendFixture {
        dir,
        relay,
        fetcher,
        blossom,
        app,
    } = SendFixture::new(&[]);
    create_accounts(&app, &["alice", "cap1", "leg1", "cap2", "leg2"]);

    let peers = Members::new(&app, &relay, &fetcher);
    let (cap1, cap1_acc) = peers.open("cap1", TreeSupport::Reference, RELAY).await;
    let (leg1, leg1_acc) = peers.open("leg1", TreeSupport::Inline, RELAY).await;
    let (cap2, cap2_acc) = peers.open("cap2", TreeSupport::Reference, RELAY).await;
    let (leg2, leg2_acc) = peers.open("leg2", TreeSupport::Inline, RELAY).await;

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
    let commits_before_resume = group_message_count(&relay);
    let confirmed = alice_restarted
        .advance_durable_invite_plans()
        .await
        .unwrap();
    assert_eq!(
        confirmed, 1,
        "only Reference batch remains to confirm after restart"
    );
    let commits_after_resume = group_message_count(&relay);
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
    deliver_to(&mut leg1_r, &relay).await;
    assert!(leg1_r.state_group_record(&group_id).is_some());
    let mut cap1_r = app_restarted.client("cap1").await.unwrap();
    deliver_and_fetch(&mut cap1_r, &relay).await;
    assert!(cap1_r.state_group_record(&group_id).is_some());
}

fn founding_blob(
    alice: &AppClient,
    group: &GroupId,
) -> cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlob {
    alice
        .runtime
        .ratchet_tree_custody()
        .list_outbound_blobs(Some(group), None)
        .unwrap()
        .into_iter()
        .next()
        .expect("released blob exists")
}

fn probe_custody_immediately(alice: &mut AppClient, retention_secs: u64) {
    alice
        .runtime
        .set_ratchet_tree_custody_policy(RatchetTreeCustodyPolicy {
            retention_secs,
            repair_check_interval_secs: 0,
        });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r8_custody_no_early_delete_repair_restart_abandon_deadline_and_r12() {
    let SendFixture {
        dir,
        relay,
        fetcher,
        blossom,
        app,
    } = SendFixture::new(&[]);
    create_accounts(&app, &["alice", "carol", "dave", "erin"]);

    let peers = Members::new(&app, &relay, &fetcher);
    let (mut carol, carol_acc) = peers.open("carol", TreeSupport::Reference, RELAY).await;
    let (dave, dave_acc) = peers.open("dave", TreeSupport::Reference, RELAY).await;
    let (mut erin, erin_acc) = peers.open("erin", TreeSupport::Reference, RELAY).await;

    let mut alice = app.client("alice").await.unwrap();
    probe_custody_immediately(&mut alice, 30 * 24 * 60 * 60);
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
        .ratchet_tree_custody()
        .list_outbound_blobs(Some(&group_id), None)
        .unwrap()
        .into_iter()
        .max_by_key(|b| b.target_epoch.0)
        .unwrap();
    let sha_hex = hex::encode(add_blob.blob_sha256);
    assert!(add_blob.available_until.is_some());
    assert!(blossom.has_blob(&sha_hex));

    // Carol joins AND Erin sends an MLS app message -> blob is NEVER deleted early on completion evidence!
    deliver_and_fetch(&mut carol, &relay).await;
    deliver_and_fetch(&mut erin, &relay).await;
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
    deliver_to(&mut alice, &relay).await;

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
    probe_custody_immediately(&mut alice2, 30 * 24 * 60 * 60);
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
        .ratchet_tree_custody()
        .condemn_blob(&fake_sha, "abandoned_test", true)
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
        .ratchet_tree_custody()
        .reconcile(until + 1)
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
    let SendFixture {
        dir: _dir1,
        relay: relay1,
        fetcher: fetcher1,
        blossom: _blossom1,
        app: app1,
    } = SendFixture::new(&[(CAP_TIGHT, 49_152)]);
    create_accounts(&app1, &["alice", "legacy_no_800d"]);
    let peers = Members::new(&app1, &relay1, &fetcher1);
    let (_legacy_no_800d, legacy_no_800d_acc) = peers
        .open("legacy_no_800d", TreeSupport::Legacy, RELAY)
        .await;
    let mut capable_refs1 = Vec::new();
    add_capable_members(&app1, &fetcher1, &mut capable_refs1, "cap", 58, CAP_TIGHT);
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
    let SendFixture {
        dir: _dir2,
        relay: relay2,
        fetcher: fetcher2,
        blossom: blossom2,
        app: app2,
    } = SendFixture::new(&[(CAP_TIGHT, 49_152)]);
    create_accounts(&app2, &["alice", "cap_admin", "leg_admin"]);
    let peers = Members::new(&app2, &relay2, &fetcher2);
    let (mut cap_admin, cap_admin_acc) = peers
        .open("cap_admin", TreeSupport::Reference, CAP_TIGHT)
        .await;
    let (mut leg_admin, leg_admin_acc) = peers.open("leg_admin", TreeSupport::Inline, RELAY).await;
    let mut all_members = vec![
        cap_admin_acc.account_id_hex.clone(),
        leg_admin_acc.account_id_hex.clone(),
    ];
    add_capable_members(&app2, &fetcher2, &mut all_members, "cap2", 57, CAP_TIGHT);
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

    deliver_and_fetch(&mut cap_admin, &relay2).await;
    assert!(cap_admin.state_group_record(&gid).is_some());
    deliver_to(&mut leg_admin, &relay2).await;
    assert!(leg_admin.state_group_record(&gid).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_founding_mixed_over_64k_that_fits_relays_uses_single_inline_commit() {
    let SendFixture {
        dir: _dir,
        relay,
        fetcher,
        blossom,
        app,
    } = SendFixture::new(&[]);
    create_accounts(&app, &["alice", "legacy_no_800d"]);
    let peers = Members::new(&app, &relay, &fetcher);
    let (mut legacy, legacy_acc) = peers
        .open("legacy_no_800d", TreeSupport::Legacy, RELAY)
        .await;

    let mut all_members = vec![legacy_acc.account_id_hex.clone()];
    add_capable_members(&app, &fetcher, &mut all_members, "cap-inline", 57, RELAY);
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
    let legacy_welcome_len =
        largest_welcome(&relay, &legacy_acc).expect("legacy Welcome published");
    assert!(
        legacy_welcome_len > 65_536,
        "fixture must genuinely exceed 64 KiB inline threshold (got {legacy_welcome_len})"
    );
    deliver_to(&mut legacy, &relay).await;
    assert!(
        legacy.state_group_record(&gid).is_some(),
        "legacy member lacking 0x800d/0xF2E1 must join directly"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r8_repair_failures_persist_backoff_and_reset_on_success() {
    let SendFixture {
        dir: _dir,
        relay,
        fetcher,
        blossom,
        app,
    } = SendFixture::new(&[]);
    create_accounts(&app, &["alice", "bob"]);
    let peers = Members::new(&app, &relay, &fetcher);
    let (_bob, bob_acc) = peers.open("bob", TreeSupport::Reference, RELAY).await;
    let mut alice = app.client("alice").await.unwrap();
    let gid = setup_large_capable_group(&mut alice, &fetcher, 57).await;
    invite_one(&mut alice, &gid, &bob_acc).await.unwrap();

    let released = alice
        .runtime
        .ratchet_tree_custody()
        .list_outbound_blobs(
            Some(&gid),
            Some(cgka_traits::ratchet_tree_reference::OutboundRatchetTreeBlobState::Released),
        )
        .unwrap();
    let target_sha = released
        .iter()
        .max_by_key(|b| b.target_epoch.0)
        .expect("released Add blob exists")
        .blob_sha256;

    probe_custody_immediately(&mut alice, 30 * 24 * 60 * 60);
    blossom.set_fail_heads(true);

    let released_blob = |alice: &AppClient| {
        alice
            .runtime
            .ratchet_tree_custody()
            .outbound_blob(&target_sha)
            .unwrap()
            .unwrap()
    };
    let before_pass1 = unix_now_seconds();
    assert!(alice.run_ratchet_tree_custody_pass_now().await.unwrap() >= 1);
    let blob1 = released_blob(&alice);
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
    let blob2 = released_blob(&alice);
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
    let blob3 = released_blob(&alice);
    assert_eq!(blob3.repair_attempts, 0);
    assert_eq!(blob3.next_retry_at, None);
    assert!(blob3.last_verified_at.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r8_malformed_descriptor_and_crash_before_attach_delete_uploaded_blob() {
    // Subcase (a): malformed descriptor after PUT stores ciphertext -> condemned blob retains
    // pre-recorded canonical attempted locator and subsequent custody pass DELETEs it.
    let SendFixture {
        dir: _dir1,
        relay: relay1,
        fetcher: fetcher1,
        blossom: blossom1,
        app: app1,
    } = SendFixture::new(&[("wss://tight-inbox.example", 32_768)]);
    create_accounts(&app1, &["alice", "bob"]);
    let peers = Members::new(&app1, &relay1, &fetcher1);
    let (_bob1, bob1_acc) = peers
        .open("bob", TreeSupport::Reference, "wss://tight-inbox.example")
        .await;
    let mut alice1 = app1.client("alice").await.unwrap();
    let gid1 = setup_large_capable_group(&mut alice1, &fetcher1, 57).await;

    let keys_before = blossom1.blob_keys();
    blossom1.set_store_then_return_malformed_descriptor(true);
    let err = invite_one(&mut alice1, &gid1, &bob1_acc)
        .await
        .expect_err("malformed descriptor without inline fallback must fail upload");
    assert!(
        matches!(err, AppError::RatchetTreeBlobUploadFailed),
        "got {err:?}"
    );

    let keys_after = blossom1.blob_keys();
    let orphan_hex = keys_after
        .difference(&keys_before)
        .next()
        .expect("PUT stored orphan ciphertext on Blossom")
        .clone();
    let orphan_sha: [u8; 32] = hex::decode(&orphan_hex).unwrap().try_into().unwrap();
    let condemned = alice1
        .runtime
        .ratchet_tree_custody()
        .outbound_blob(&orphan_sha)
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
            .ratchet_tree_custody()
            .outbound_blob(&orphan_sha)
            .unwrap()
            .is_none()
    );

    // Subcase (b): process restart after recording attempted locator + PUT, before locator attach.
    let SendFixture {
        dir: dir2,
        relay: relay2,
        fetcher: fetcher2,
        blossom: blossom2,
        app: app2,
    } = SendFixture::new(&[]);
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
        .ratchet_tree_custody()
        .outbound_blob(&crash_sha)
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
            .ratchet_tree_custody()
            .outbound_blob(&crash_sha)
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
        create_accounts(&app_init, &["alice", "bob"]);
        let peers = Members::new(&app_init, &relay, &fetcher);
        (_, bob_acc) = peers.open("bob", TreeSupport::Reference, inbox_relay).await;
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
    invite_one(&mut alice0, &case0.group_id, &case0.bob_acc)
        .await
        .unwrap();
    assert_eq!(short_blossom0.put_count(), 1);
    let short_welcome_len = largest_welcome(&case0.relay, &case0.bob_acc)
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
    let commits_before_a = group_message_count(&case_a.relay);

    let err = invite_one(&mut alice_a, &case_a.group_id, &case_a.bob_acc)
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
    let commits_after_a = group_message_count(&case_a.relay);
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
        .ratchet_tree_custody()
        .outbound_blob_for_commit(&case_a.group_id, &staged_commit_id)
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
        .ratchet_tree_custody()
        .attach_locators(&staged_blob.blob_sha256, &[long_attached_locator])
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
    invite_one(&mut alice_b, &case_b.group_id, &case_b.bob_acc)
        .await
        .expect("single tight short endpoint must succeed without multi-URL false rejection");
    assert_eq!(short_blossom_b.put_count(), 1);
    let mut bob_b = case_b.app.client("bob").await.unwrap();
    deliver_to(&mut bob_b, &case_b.relay).await;
    assert_eq!(
        bob_b.drive_ratchet_tree_fetches_for_test().await.unwrap(),
        1
    );
    assert!(bob_b.state_group_record(&case_b.group_id).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pr5_app_r12_dismiss_expired_invitation_rejects_active_and_invisible_groups() {
    let SendFixture {
        dir: _dir,
        relay,
        fetcher,
        blossom: _blossom,
        app,
    } = SendFixture::new(&[]);
    create_accounts(&app, &["alice", "dave"]);
    let peers = Members::new(&app, &relay, &fetcher);
    let (_dave, dave_acc) = peers.open("dave", TreeSupport::Reference, RELAY).await;
    let mut alice = app.client("alice").await.unwrap();
    let gid = setup_large_capable_group(&mut alice, &fetcher, 57).await;
    invite_one(&mut alice, &gid, &dave_acc).await.unwrap();

    let custody_rows = alice
        .runtime
        .ratchet_tree_custody()
        .list_invite_custody(Some(&gid), None)
        .unwrap();
    let dave_row = custody_rows
        .iter()
        .find(|r| {
            hex::encode(&r.invitee_identity) == dave_acc.account_id_hex
                && r.state == cgka_traits::RatchetTreeInviteCustodyState::Active
        })
        .expect("active custody row for Dave")
        .clone();

    let assert_not_found = |err: AppError| {
        assert!(
            matches!(
                err.as_engine_error(),
                Some(cgka_traits::EngineError::Storage(
                    cgka_traits::StorageError::NotFound
                ))
            ),
            "{err:?}"
        );
    };
    assert_not_found(
        alice
            .dismiss_expired_invitation(&dave_row.custody_id)
            .unwrap_err(),
    );
    assert_eq!(
        alice
            .runtime
            .ratchet_tree_custody()
            .invite_custody(&dave_row.custody_id)
            .unwrap()
            .unwrap()
            .state,
        cgka_traits::RatchetTreeInviteCustodyState::Active
    );

    assert_not_found(
        alice
            .dismiss_expired_invitation("missing:custody:id")
            .unwrap_err(),
    );

    // Advance past available_until -> becomes Expired -> dismissible.
    alice
        .runtime
        .ratchet_tree_custody()
        .reconcile(dave_row.available_until + 1)
        .unwrap();
    let expired = alice.expired_invitations(Some(&gid)).unwrap();
    assert!(
        expired.iter().any(|n| n.custody_id == dave_row.custody_id),
        "expired notice must surface after available_until"
    );
    let store = app.account_storage("alice").unwrap().app_storage();
    let group_hex = hex::encode(gid.as_slice());
    let trust = storage_sqlite::DeviceGroupTrust::Untrusted;
    assert!(
        store
            .insert_device_group(&storage_sqlite::DeviceGroupRecord {
                group_id_hex: group_hex.clone(),
                trust,
                key_package_ref_hex: None,
                recorded_at: unix_now_seconds(),
            })
            .unwrap()
    );
    assert!(alice.expired_invitations(Some(&gid)).unwrap().is_empty());
    assert_not_found(
        alice
            .dismiss_expired_invitation(&dave_row.custody_id)
            .unwrap_err(),
    );
    assert_eq!(
        alice
            .runtime
            .ratchet_tree_custody()
            .invite_custody(&dave_row.custody_id)
            .unwrap()
            .unwrap()
            .state,
        cgka_traits::RatchetTreeInviteCustodyState::Expired
    );
    assert!(store.delete_device_group(&group_hex, trust).unwrap());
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
    let SendFixture {
        dir,
        relay,
        fetcher,
        blossom,
        app,
    } = SendFixture::new(&[(CAP_TIGHT, 49_152)]);
    create_accounts(&app, &["alice", "cap_admin", "leg_admin"]);
    let peers = Members::new(&app, &relay, &fetcher);
    let (_cap_admin, cap_admin_acc) = peers
        .open("cap_admin", TreeSupport::Reference, CAP_TIGHT)
        .await;
    let (_leg_admin, leg_admin_acc) = peers.open("leg_admin", TreeSupport::Inline, RELAY).await;
    let mut member_refs = vec![
        cap_admin_acc.account_id_hex.clone(),
        leg_admin_acc.account_id_hex.clone(),
    ];
    add_capable_members(&app, &fetcher, &mut member_refs, "dec9", 57, CAP_TIGHT);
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
        &[(CAP_TIGHT, 49_152)],
    );
    remember_test_member_inbox(&app2_reopened, &cap_admin_id, CAP_TIGHT);
    remember_test_member_inbox(&app2_reopened, &leg_admin_id, RELAY);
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
    deliver_and_fetch(&mut cap_admin_reopened, &relay2).await;
    assert!(
        cap_admin_reopened
            .state_group_record(&created_gid)
            .is_some()
    );
    let mut leg_admin_reopened = app2_reopened.client("leg_admin").await.unwrap();
    deliver_to(&mut leg_admin_reopened, &relay2).await;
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
    let SendFixture {
        dir: _dir,
        relay,
        fetcher,
        blossom,
        app,
    } = SendFixture::new(&[]);
    create_accounts(&app, &["alice", "bob"]);

    let peers = Members::new(&app, &relay, &fetcher);
    let (mut bob, bob_acc) = peers.open("bob", TreeSupport::Reference, RELAY).await;

    let mut member_refs = vec![bob_acc.account_id_hex.clone()];
    add_capable_members(&app, &fetcher, &mut member_refs, "extref", 57, RELAY);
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

    deliver_to(&mut bob, &relay).await;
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

    struct Siblings {
        relay: Arc<ScriptedPushRelayClient>,
        fetcher: Arc<MemberResolutionDirectoryFetcher>,
        blossom: SendBlossomServer,
        alice_id: String,
        deployment: MarmotDeployment,
        laptop_app: MarmotApp,
        laptop: AppClient,
        phone: AppClient,
        laptop_dir: tempfile::TempDir,
        _phone_dir: tempfile::TempDir,
    }

    fn sibling_app(
        dir: &tempfile::TempDir,
        relay: &Arc<ScriptedPushRelayClient>,
        deployment: MarmotDeployment,
        fetcher: Option<&Arc<MemberResolutionDirectoryFetcher>>,
    ) -> MarmotApp {
        let mut app = MarmotApp::with_relay_and_config(
            dir.path(),
            RELAY,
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

        if let Some(fetcher) = fetcher {
            app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
                Some(Duration::from_secs(120)),
                Arc::clone(relay) as Arc<dyn transport_nostr_adapter::NostrRelayClient>,
                Arc::clone(fetcher) as Arc<dyn transport_nostr::DirectoryRelayFetcher>,
                false,
            );
        }
        app
    }

    async fn linked_siblings(group_byte: u8) -> Siblings {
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

        let phone_app = sibling_app(&phone_dir, &relay, deployment.clone(), None);
        let laptop_app = sibling_app(&laptop_dir, &relay, deployment.clone(), Some(&fetcher));
        for app in [&phone_app, &laptop_app] {
            remember_test_member_inbox(app, &alice_id, RELAY);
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
            device_group_id: GroupId::new(vec![group_byte; 16]),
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

        Siblings {
            _phone_dir: phone_dir,
            laptop_dir,
            relay,
            fetcher,
            blossom,
            alice_id,
            deployment,
            laptop_app,
            laptop,
            phone,
        }
    }

    async fn exchange_stock(
        phone: &mut AppClient,
        laptop: &mut AppClient,
        relay: &ScriptedPushRelayClient,
    ) {
        for _ in 0..3 {
            let _ = crate::client::boxed(|| laptop.run_due_maintenance()).await;
            deliver_all(phone, relay).await;
            let _ = crate::client::boxed(|| phone.sync()).await;
            let _ = crate::client::boxed(|| phone.run_due_maintenance()).await;
            deliver_all(laptop, relay).await;
            let _ = crate::client::boxed(|| laptop.sync()).await;
        }
    }

    fn private_refs(app: &MarmotApp) -> BTreeSet<String> {
        app.account_storage("alice")
            .unwrap()
            .app_storage()
            .received_private_key_packages()
            .unwrap()
            .into_iter()
            .map(|p| p.key_package_ref_hex)
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pr5_app_external_sibling_add_and_founding_sibling_selection() {
        use crate::client::ratchet_tree_receive::RatchetTreeFetchBudgets;
        let paused = || RatchetTreeFetchBudgets {
            max_concurrent_fetches: 0,
            ..Default::default()
        };
        let Siblings {
            blossom,
            relay,
            fetcher,
            _phone_dir,
            laptop_dir: _laptop_dir,
            laptop_app: _laptop_app,
            mut phone,
            mut laptop,
            ..
        } = crate::client::boxed(|| linked_siblings(0x5a)).await;
        // Force both the gap-fill Add and the founding invite over the inline limit.
        laptop.runtime.set_ratchet_tree_inline_threshold_bytes(1);
        phone.set_ratchet_tree_fetch_budgets(paused());

        // Create existing large chat on laptop BEFORE tagging/stock so `add_sibling_to_chat` runs later.
        let existing_large_chat = setup_large_capable_group(&mut laptop, &fetcher, 57).await;

        // Tag both devices & exchange private KP stock -> triggers gap-fill `add_sibling_to_chat` on `existing_large_chat`.
        exchange_stock(&mut phone, &mut laptop, &relay).await;
        let join_external = async |phone: &mut AppClient, laptop: &AppClient, group: &GroupId| {
            deliver_all(phone, &relay).await;
            crate::client::boxed(|| phone.run_due_maintenance())
                .await
                .unwrap();
            assert!(
                phone.state_group_record(group).is_none(),
                "phone joined before the external fetch"
            );
            let rows = phone
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .list_held_ratchet_tree_welcomes()
                .unwrap();
            let [row] = rows.as_slice() else {
                panic!("expected one held sibling Welcome, got {}", rows.len())
            };
            assert_eq!(
                row.kind,
                storage_sqlite::HeldRatchetTreeWelcomeKind::Sibling
            );
            #[derive(serde::Deserialize)]
            struct Carrier {
                content: Vec<u8>,
            }
            let carrier: Carrier = serde_json::from_str(&row.payload_json).unwrap();
            let tree = SiblingWelcome::decode(&carrier.content)
                .unwrap()
                .ratchet_tree
                .expect("external sibling Welcome");
            assert!(
                laptop
                    .runtime
                    .ratchet_tree_custody()
                    .list_outbound_blobs(Some(group), None)
                    .unwrap()
                    .iter()
                    .any(|blob| blob.blob_sha256 == tree.blob_sha256)
            );
            let before = blossom.state.lock().unwrap().gets.len();
            phone.set_ratchet_tree_fetch_budgets(RatchetTreeFetchBudgets::default());
            assert_eq!(
                phone.drive_ratchet_tree_fetches_for_test().await.unwrap(),
                1
            );
            assert_eq!(
                blossom.state.lock().unwrap().gets[before..],
                [hex::encode(tree.blob_sha256)]
            );
            assert!(phone.state_group_record(group).is_some());
        };
        join_external(&mut phone, &laptop, &existing_large_chat).await;

        // Now create a SECOND large group WITH founding sibling stock already exchanged!
        let puts_before_second = blossom.put_count();
        phone.set_ratchet_tree_fetch_budgets(paused());
        let founding_with_sibling = setup_large_capable_group(&mut laptop, &fetcher, 57).await;
        assert!(blossom.put_count() > puts_before_second);
        join_external(&mut phone, &laptop, &founding_with_sibling).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn learned_too_large_triggers_external_sibling_welcome_and_blocks_doomed_inline_fallback()
    {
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

        // Advertise/configure a generous 512 KiB relay limit and 512 KiB inline threshold so
        // only the runtime-learned 90 KiB TooLarge bound forces external delivery.
        let deployment = MarmotDeployment {
            new_group_media_endpoints: vec![blossom.base_url.clone()],
            relay_event_limits: vec![crate::RelayEventLimit {
                relay: RELAY.to_owned(),
                max_event_bytes: 512 * 1024,
            }],
            ..MarmotDeployment::white_noise()
        };

        let phone_app = sibling_app(&phone_dir, &relay, deployment.clone(), None)
            .with_ratchet_tree_inline_threshold_for_test(512 * 1024);
        let laptop_app = sibling_app(&laptop_dir, &relay, deployment.clone(), Some(&fetcher))
            .with_ratchet_tree_inline_threshold_for_test(512 * 1024);
        for app in [&phone_app, &laptop_app] {
            remember_test_member_inbox(app, &alice_id, RELAY);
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
            device_group_id: GroupId::new(vec![0x5c; 16]),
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

        // Create a large existing chat (~120 KiB inline sibling Welcome: > 90 KiB, < 512 KiB).
        let existing_large_chat = setup_large_capable_group(&mut laptop, &fetcher, 110).await;

        // Persist a learned 90 KiB TooLarge bound on the device-group relay, then reopen
        // `laptop_app` cold so its in-memory RelayCapsCache starts empty and must hydrate
        // the persisted bound from `shared.sqlite3` before sibling Welcome planning.
        laptop_app
            .inner
            .relay_caps
            .note_max_event_bytes_with_policy(
                RELAY,
                &laptop_app.inner.config.relay_safety_policy(),
                90 * 1024,
            );
        drop(laptop);
        drop(laptop_app);

        let laptop_app = sibling_app(&laptop_dir, &relay, deployment, Some(&fetcher))
            .with_ratchet_tree_inline_threshold_for_test(512 * 1024);
        remember_test_member_inbox(&laptop_app, &alice_id, RELAY);
        let mut laptop = crate::client::boxed(|| laptop_app.client("alice"))
            .await
            .unwrap();

        use cgka_traits::TransportAdapter as _;
        let relay_ep = cgka_traits::TransportEndpoint(RELAY.to_owned());
        let cold_limits = laptop.adapter.event_size_limits();
        assert_eq!(cold_limits.max_event_bytes(&relay_ep), Some(512 * 1024));
        assert_eq!(
            cold_limits.learned_max_event_bytes(&relay_ep),
            None,
            "reopened laptop_app must start with a cold in-memory RelayCapsCache"
        );

        // First fail Blossom uploads: `add_sibling_to_chat` must warm/hydrate the persisted
        // 90 KiB bound before planning, select external mode (PUT attempted), and refuse
        // doomed inline fallback so the private KeyPackage is returned to stock instead of burned.
        let puts_before_fail = blossom.put_count();
        blossom.set_fail_uploads(true);
        exchange_stock(&mut phone, &mut laptop, &relay).await;
        deliver_all(&mut phone, &relay).await;
        let _ = crate::client::boxed(|| phone.sync()).await;
        assert_eq!(
            cold_limits.learned_max_event_bytes(&relay_ep),
            Some(90 * 1024),
            "sibling Welcome planning must hydrate persisted learned bounds from shared.sqlite3"
        );
        assert_eq!(
            cold_limits.planning_event_bytes(&relay_ep, transport_nostr::COMMIT_SIZE_FLOOR_BYTES),
            90 * 1024
        );
        assert_eq!(
            cold_limits.effective_max_event_bytes(&relay_ep),
            Some(90 * 1024)
        );
        assert!(
            blossom.put_count() > puts_before_fail,
            "learned 90 KiB bound on 512 KiB-advertised relay must select external Blossom delivery"
        );
        assert_eq!(
            blossom.blob_count(),
            0,
            "failed Blossom upload must not store any blob"
        );
        assert!(
            phone.state_group_record(&existing_large_chat).is_none(),
            "doomed inline fallback must not publish when Blossom upload fails under learned 90 KiB bound"
        );
        let candidate = laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .received_private_key_packages()
            .unwrap()
            .into_iter()
            .find(|p| {
                marmot_session::private_key_package_metadata(&AppClient::received_private_key_package(
                    p,
                ))
                .ok()
                .is_some_and(|meta| meta.ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID)
            })
            .expect(
                "ciphersuite-compatible private sibling KeyPackage stock must be preserved when external upload fails without inline fallback",
            );
        let sibling_slot =
            cgka_traits::app_components::parse_canonical_slot_id(&candidate.issuer_slot_hex)
                .unwrap();

        // Re-enable Blossom uploads and retry the sibling Add directly: external
        // SiblingWelcomeV4 uploads the tree blob and phone joins cleanly.
        blossom.set_fail_uploads(false);
        crate::client::boxed(|| {
            laptop.add_sibling_to_chat(&existing_large_chat, &sibling_slot, candidate)
        })
        .await
        .expect("external sibling Add must succeed once Blossom uploads recover");
        let _ = crate::client::boxed(|| laptop.send_owed_sibling_welcomes(&[])).await;
        deliver_all(&mut phone, &relay).await;
        let _ = crate::client::boxed(|| phone.sync()).await;
        let _ = crate::client::boxed(|| phone.run_due_maintenance()).await;
        let _ = phone.drive_ratchet_tree_fetches_for_test().await;
        assert!(
            blossom.blob_count() > 0,
            "recovered external sibling Add must upload ratchet_tree blob to Blossom"
        );
        assert!(
            phone.state_group_record(&existing_large_chat).is_some(),
            "phone must join existing large chat via external SiblingWelcomeV4 once Blossom succeeds"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pr5_app_external_founding_claims_sibling_stock_before_commit_and_survives_crash() {
        let Siblings {
            blossom,
            relay,
            fetcher,
            _phone_dir,
            laptop_dir,
            alice_id,
            deployment,
            laptop_app,
            mut phone,
            mut laptop,
        } = crate::client::boxed(|| linked_siblings(0x5b)).await;

        // Exchange private sibling KP stock from phone -> laptop.
        exchange_stock(&mut phone, &mut laptop, &relay).await;

        let before_refs = private_refs(&laptop_app);
        assert!(
            !before_refs.is_empty(),
            "phone must have stocked private sibling KeyPackages on laptop"
        );

        let mut filler_accounts = Vec::with_capacity(57);
        add_capable_members(
            &laptop_app,
            &fetcher,
            &mut filler_accounts,
            "sib-crash",
            57,
            RELAY,
        );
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
        let refs_after_fail = private_refs(&laptop_app);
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

        let laptop_app2 = sibling_app(&laptop_dir, &relay, deployment, Some(&fetcher));
        remember_test_member_inbox(&laptop_app2, &alice_id, RELAY);
        let mut laptop2 = crate::client::boxed(|| laptop_app2.client("alice"))
            .await
            .unwrap();

        let after_refs = private_refs(&laptop_app2);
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
            &[String::from(RELAY)],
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

    /// A sibling Welcome that waits to be sent keeps its uploaded tree
    /// available, with repairs, and the uploaded copy goes once it cannot be
    /// sent any more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_sibling_welcome_keeps_its_uploaded_tree_until_it_ends() {
        let Siblings {
            blossom,
            relay,
            fetcher,
            laptop_app,
            _phone_dir,
            laptop_dir: _laptop_dir,
            mut phone,
            mut laptop,
            ..
        } = crate::client::boxed(|| linked_siblings(0x5d)).await;
        laptop.runtime.set_ratchet_tree_inline_threshold_bytes(1);
        exchange_stock(&mut phone, &mut laptop, &relay).await;
        let mut others = Vec::new();
        add_capable_members(&laptop_app, &fetcher, &mut others, "held", 1, RELAY);
        let others: Vec<&str> = others.iter().map(String::as_str).collect();
        // Paused, the laptop founds the chat but sends its sibling nothing.
        laptop.pause_maintenance();
        let created = crate::client::boxed(|| {
            laptop.create_group_with_options_and_optional_telemetry(
                "held sibling",
                &others,
                AppCreateGroupOptions::default(),
                None,
            )
        })
        .await
        .unwrap();
        let gid = created.operation.expect("chat created").group_id;
        let blobs = laptop
            .runtime
            .ratchet_tree_custody()
            .list_outbound_blob_metadata(Some(&gid), None)
            .unwrap();
        let [blob] = blobs.as_slice() else {
            panic!("one tree blob, got {}", blobs.len())
        };
        let sha = hex::encode(blob.blob_sha256);
        let held = laptop
            .runtime
            .ratchet_tree_custody()
            .list_invite_custody(
                Some(&gid),
                Some(cgka_traits::RatchetTreeInviteCustodyState::Unreleased),
            )
            .unwrap();
        assert_eq!(held.len(), 1, "only the sibling's Welcome waits");

        // A server that lost the blob gets it again while the Welcome is held.
        probe_custody_immediately(&mut laptop, 30 * 24 * 60 * 60);
        blossom.evict_blob(&sha).expect("the tree was uploaded");
        assert!(laptop.run_ratchet_tree_custody_pass_now().await.unwrap() >= 1);
        assert!(blossom.has_blob(&sha));

        laptop.resume_maintenance();
        // The engine ends custody without the custody job, which the next
        // delivery pass wakes.
        laptop
            .runtime
            .ratchet_tree_custody()
            .condemn_blob(&blob.blob_sha256, "test", false)
            .unwrap();
        let changed = laptop.ratchet_tree_custody_changed.clone();
        changed.store(false, std::sync::atomic::Ordering::Release);
        crate::client::boxed(|| laptop.send_owed_sibling_welcomes(&[])).await;
        assert!(changed.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(laptop.run_ratchet_tree_custody_pass_now().await.unwrap(), 1);
        assert!(!blossom.has_blob(&sha));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn queued_sibling_add_over_64kib_upgrades_to_blossom_at_drain_and_refuses_unknown_relay_fallback()
     {
        let Siblings {
            blossom,
            relay,
            fetcher,
            _phone_dir,
            laptop_dir,
            deployment,
            laptop_app,
            mut phone,
            mut laptop,
            ..
        } = crate::client::boxed(|| linked_siblings(0x5c)).await;

        // Open Bob on a separate account dir sharing the same relay & directory fetcher.
        let bob_dir = tempfile::tempdir().unwrap();
        let bob_app = sibling_app(&bob_dir, &relay, deployment.clone(), Some(&fetcher));
        AccountHome::open(bob_dir.path())
            .create_account("bob")
            .unwrap();
        let bob_peers = Members::new(&bob_app, &relay, &fetcher);
        let (mut bob, bob_acc) =
            crate::client::boxed(|| bob_peers.open("bob", TreeSupport::Reference, RELAY)).await;
        let bob_id = bob_acc.account_id_hex.clone();
        remember_test_member_inbox(&laptop_app, &bob_id, RELAY);

        // Tag laptop in the device group first (before phone stocks private KPs)
        // so laptop can create `large_chat` with `account-devices.v1` enabled
        // without adding phone at founding.
        let _ = crate::client::boxed(|| laptop.run_due_maintenance()).await;
        deliver_all(&mut phone, &relay).await;
        let _ = crate::client::boxed(|| phone.sync()).await;

        let mut members = vec![bob_id.clone()];
        add_capable_members(&laptop_app, &fetcher, &mut members, "qsib", 57, RELAY);
        let member_refs: Vec<&str> = members.iter().map(String::as_str).collect();
        let large_chat =
            crate::client::boxed(|| laptop.create_group("queued-sibling", &member_refs))
                .await
                .unwrap()
                .operation
                .expect("large chat created");
        deliver_all(&mut bob, &relay).await;
        let _ = crate::client::boxed(|| bob.sync()).await;
        let _ = bob.drive_ratchet_tree_fetches_for_test().await;
        assert!(
            bob.state_group_record(&large_chat).is_some(),
            "Bob must join the large chat before sending SelfUpdate"
        );
        assert!(
            phone.state_group_record(&large_chat).is_none(),
            "phone must not be in large_chat yet"
        );

        // Let laptop request `large_chat`'s ciphersuite stock from phone, then
        // let phone tag itself and deliver private KPs to laptop (syncing
        // laptop without running laptop's gap-fill maintenance yet).
        let _ = crate::client::boxed(|| laptop.run_due_maintenance()).await;
        for _ in 0..3 {
            deliver_all(&mut phone, &relay).await;
            let _ = crate::client::boxed(|| phone.sync()).await;
            let _ = crate::client::boxed(|| phone.run_due_maintenance()).await;
            deliver_all(&mut laptop, &relay).await;
            let _ = crate::client::boxed(|| laptop.sync()).await;
        }
        let stocked = laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .received_private_key_packages()
            .unwrap();
        assert!(
            !stocked.is_empty(),
            "phone must have stocked at least one private KeyPackage on laptop"
        );
        let sibling_kp = stocked
            .into_iter()
            .find_map(|pkg| {
                let sibling_slot_bytes = hex::decode(&pkg.issuer_slot_hex).ok()?;
                let sibling_slot: [u8; 32] = sibling_slot_bytes.try_into().ok()?;
                let sibling = cgka_traits::engine::SiblingKeyPackage {
                    slot: sibling_slot,
                    key_package: AppClient::received_private_key_package(&pkg),
                };
                laptop
                    .runtime
                    .sibling_add_refusal(&large_chat, &sibling)
                    .is_ok_and(|refusal| refusal.is_none())
                    .then_some(sibling)
            })
            .expect("phone must have stocked a private KeyPackage compatible with large_chat");
        let device_group_id = laptop
            .device_group_exchange()
            .ok()
            .flatten()
            .map(|ex| ex.group_id);
        drop(laptop);

        // Reopen laptop with a 60s settlement window so Bob's SelfUpdate leaves
        // `large_chat` unsettled.
        let make_laptop_app = |quiescence_ms: u64| {
            let mut app = sibling_app(&laptop_dir, &relay, deployment.clone(), Some(&fetcher));
            app.inner_mut().config = app
                .inner
                .config
                .clone()
                .with_dev_settlement_quiescence_ms(quiescence_ms)
                .with_dev_scheduled_convergence_delay_ms(0);
            app
        };
        let unsettled_app = make_laptop_app(60_000);
        let mut laptop = crate::client::boxed(|| unsettled_app.client("alice"))
            .await
            .unwrap();

        // Bob's SelfUpdate opens a 60s settlement window on `large_chat`.
        bob.runtime
            .send(cgka_traits::engine::SendIntent::SelfUpdate {
                group_id: large_chat.clone(),
            })
            .await
            .unwrap();
        deliver_all(&mut laptop, &relay).await;

        // Send an empty-forwarded AddOwnAccountDevices (> 64 KiB Welcome) while
        // `large_chat` is unsettled: it must queue cleanly without uploading to
        // Blossom yet.
        let puts_before_queue = blossom.put_count();
        laptop
            .runtime
            .send_add_own_account_devices_with_ratchet_tree_delivery(
                cgka_traits::engine::SendIntent::AddOwnAccountDevices {
                    group_id: large_chat.clone(),
                    siblings: vec![sibling_kp],
                    forwarded: cgka_traits::engine::ForwardedInvitation::default(),
                },
                device_group_id.as_ref(),
                marmot_forensics::AuditEventContext::default(),
            )
            .await
            .unwrap();
        assert!(
            laptop
                .runtime
                .has_queued_outbound_intents(&large_chat)
                .unwrap(),
            "unsettled AddOwnAccountDevices over 64 KiB must queue cleanly"
        );
        assert_eq!(
            blossom.put_count(),
            puts_before_queue,
            "queued AddOwnAccountDevices must not upload to Blossom before drain"
        );
        drop(laptop);

        // Reopen laptop with zero quiescence and failing Blossom: drain must
        // refuse inline fallback onto unknown-limit device-group relays and arm backoff.
        let settled_app = make_laptop_app(0);
        let mut laptop = crate::client::boxed(|| settled_app.client("alice"))
            .await
            .unwrap();
        let commits_before_fail = group_message_count(&relay);
        blossom.set_fail_uploads(true);
        let _ = laptop
            .runtime
            .advance_convergence(&large_chat)
            .await
            .unwrap();
        assert!(
            laptop
                .runtime
                .has_queued_outbound_intents(&large_chat)
                .unwrap(),
            "failed Blossom upload on unknown-limit relay must keep sibling Add queued"
        );
        assert_eq!(
            group_message_count(&relay),
            commits_before_fail,
            "drained sibling Add must not fall back inline onto unknown-limit relays"
        );
        let schedule = laptop.convergence_schedule_state(&large_chat).unwrap();
        assert!(
            matches!(
                schedule,
                crate::client::ConvergenceScheduleState::PendingOutbound {
                    retry_after_ms: Some(delay)
                } if delay > 0
            ),
            "failed drained sibling Add upload must arm backoff in convergence schedule, got {schedule:?}"
        );
        drop(laptop);

        // Once Blossom recovers and backoff clears on reopen, drain upgrades
        // the queued AddOwnAccountDevices to ExternalReference, uploads to
        // Blossom, emits SiblingWelcomeV4, and phone joins!
        blossom.set_fail_uploads(false);
        let mut laptop = crate::client::boxed(|| settled_app.client("alice"))
            .await
            .unwrap();
        let puts_before_drain = blossom.put_count();
        for _ in 0..8 {
            let _ = laptop
                .runtime
                .advance_convergence(&large_chat)
                .await
                .unwrap();
            if !laptop
                .runtime
                .has_queued_outbound_intents(&large_chat)
                .unwrap()
            {
                break;
            }
        }
        assert!(
            !laptop
                .runtime
                .has_queued_outbound_intents(&large_chat)
                .unwrap(),
            "queued sibling Add must drain and confirm once Blossom recovers"
        );
        assert_eq!(
            blossom.put_count(),
            puts_before_drain + 1,
            "drained sibling Add must upload its ratchet tree to Blossom"
        );
        let owed = laptop
            .runtime
            .owed_sibling_welcomes(Timestamp(unix_now_seconds()))
            .unwrap();
        assert!(
            owed.iter()
                .filter(|item| item.group_id == large_chat)
                .any(|item| SiblingWelcome::decode(&item.content)
                    .is_ok_and(|sw| sw.ratchet_tree.is_some())),
            "drained external sibling Add must emit SiblingWelcomeV4 with ratchet_tree reference"
        );
        let _ = crate::client::boxed(|| laptop.send_owed_sibling_welcomes(&[])).await;
        deliver_all(&mut phone, &relay).await;
        let _ = crate::client::boxed(|| phone.sync()).await;
        let _ = crate::client::boxed(|| phone.run_due_maintenance()).await;
        let _ = phone.drive_ratchet_tree_fetches_for_test().await;
        assert!(
            phone.state_group_record(&large_chat).is_some(),
            "phone must join large chat from drained external SiblingWelcomeV4"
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

    // Tight inbox relay limit forces a 2-member founding create to deliver Bob's
    // Welcome by external ratchet-tree reference so this blob has Bob as its sole invitee.
    let SendFixture {
        dir: _dir,
        relay,
        fetcher,
        blossom,
        app,
    } = SendFixture::new(&[("wss://tight-custody.example", 8_192)]);
    create_accounts(&app, &["alice", "bob"]);

    let peers = Members::new(&app, &relay, &fetcher);
    let (mut bob, bob_acc) = peers
        .open("bob", TreeSupport::Reference, "wss://tight-custody.example")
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

    let blob = founding_blob(&alice, &group_id);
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
    deliver_and_fetch(&mut bob, &relay).await;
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
    deliver_to(&mut alice, &relay).await;

    let active_left = alice
        .runtime
        .ratchet_tree_custody()
        .list_invite_custody(
            Some(&group_id),
            Some(cgka_traits::RatchetTreeInviteCustodyState::Active),
        )
        .unwrap();
    assert!(
        active_left.is_empty(),
        "Bob's canonical app message must complete his invite custody"
    );

    // Even with interval overridden to 0, zero HEAD probes may fire when no invitee is Active.
    probe_custody_immediately(&mut alice, policy.retention_secs);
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
        .ratchet_tree_custody()
        .reconcile(available_until + 1)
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
    create_accounts(&app, &["alice", "bob"]);

    let peers = Members::new(&app, &relay, &fetcher);
    let (_bob, bob_acc) = peers
        .open(
            "bob",
            TreeSupport::Reference,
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

    let blob = founding_blob(&alice, &group_id);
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
            .ratchet_tree_custody()
            .outbound_blob(&blob.blob_sha256)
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
    let blob2 = founding_blob(&alice, &group_id2);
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
        .ratchet_tree_custody()
        .outbound_blob(&blob2.blob_sha256)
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
        .ratchet_tree_custody()
        .outbound_blob(&blob2.blob_sha256)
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
    let SendFixture {
        dir: _dir,
        relay,
        fetcher,
        blossom,
        app,
    } = SendFixture::new(&[("wss://tight-custody-overlap.example", 8_192)]);
    create_accounts(&app, &["alice", "bob"]);

    let peers = Members::new(&app, &relay, &fetcher);
    let (mut bob, bob_acc) = peers
        .open(
            "bob",
            TreeSupport::Reference,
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
    let blob1 = founding_blob(&alice, &g1);
    let sha1_hex = hex::encode(blob1.blob_sha256);
    let t1_upload = blob1.uploaded_at.unwrap_or(blob1.created_at);
    let t1_until = blob1.available_until.expect("blob 1 deadline");

    assert!(blossom.evict_blob(&sha1_hex).is_some());
    deliver_to(&mut bob, &relay).await;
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
    deliver_to(&mut alice, &relay).await;
    assert!(
        alice
            .runtime
            .ratchet_tree_custody()
            .list_invite_custody(
                Some(&g1),
                Some(cgka_traits::RatchetTreeInviteCustodyState::Active),
            )
            .unwrap()
            .is_empty(),
        "g1 custody must complete before Part B"
    );

    // Part B: Alice's early check succeeds, then Blossom loses the blob on day 3
    // right as offline Bob comes online and starts retrying.
    publish_variant(
        &app,
        "bob",
        &mut bob,
        &relay,
        &fetcher,
        TreeSupport::Reference,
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
    let blob2 = founding_blob(&alice, &g2);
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
    deliver_to(&mut bob, &relay).await;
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
    create_accounts(&app, &["alice", "bob"]);

    let peers = Members::new(&app, &relay, &fetcher);
    let (_bob, bob_acc) = peers
        .open(
            "bob",
            TreeSupport::Reference,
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
    let blob = founding_blob(&alice, &group_id);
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
        .ratchet_tree_custody()
        .outbound_blob(&blob.blob_sha256)
        .unwrap()
        .unwrap();
    assert_eq!(verified.last_verified_at, Some(t2));
}

/// Producer 3 (engine-drained queued invite): inviting a `0xF2E1`-capable member
/// whose Welcome exceeds 64 KiB while a settlement window is open queues cleanly
/// in `queued_outbound_intents` (no `InvalidTransition`), refuses silent inline
/// fallback on an unknown-limit relay when Blossom is down, and upgrades to
/// Blossom at drain time once Blossom is healthy so the invitee fetches and joins.
#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_invite_over_64kib_upgrades_to_blossom_at_drain_and_refuses_unknown_relay_fallback()
{
    let dir = tempfile::tempdir().unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let blossom = SendBlossomServer::start();

    let make_app = |quiescence_ms: u64| {
        let mut app = app_with_send_config(
            &dir,
            relay.clone(),
            Some(fetcher.clone()),
            vec![blossom.base_url.clone()],
            &[],
        );
        app.inner_mut().config = app
            .inner
            .config
            .clone()
            .with_dev_settlement_quiescence_ms(quiescence_ms)
            .with_dev_scheduled_convergence_delay_ms(0);
        app
    };

    let open_window_app = make_app(60_000);
    let home = open_window_app.account_home();
    for name in ["alice", "bob", "carol"] {
        home.create_account(name).unwrap();
    }
    let peers = Members::new(&open_window_app, &relay, &fetcher);
    let (mut bob, bob_acc) = peers.open("bob", TreeSupport::Reference, RELAY).await;
    let (mut carol, carol_acc) = peers.open("carol", TreeSupport::Reference, RELAY).await;

    // Seed a group whose inline Welcome exceeds 64 KiB and includes Bob so Bob
    // can send a SelfUpdate that opens a settlement window on Alice.
    let mut alice = open_window_app.client("alice").await.unwrap();
    let mut members = vec![bob_acc.account_id_hex.clone()];
    add_capable_members(&open_window_app, &fetcher, &mut members, "qfill", 57, RELAY);
    let member_refs: Vec<&str> = members.iter().map(String::as_str).collect();
    let group_id = alice
        .create_group("queued-blossom", &member_refs)
        .await
        .unwrap()
        .operation
        .expect("group created");
    deliver_and_fetch(&mut bob, &relay).await;
    assert!(bob.state_group_record(&group_id).is_some());

    // Bob's SelfUpdate opens a 60s settlement window on Alice.
    bob.runtime
        .send(cgka_traits::engine::SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        })
        .await
        .unwrap();
    deliver_to(&mut alice, &relay).await;

    // Inviting Carol while the window is open queues cleanly (no InvalidTransition).
    let puts_before_queue = blossom.put_count();
    let invited = invite_one(&mut alice, &group_id, &carol_acc).await.unwrap();
    assert!(invited.result.operation.is_some());
    assert!(
        alice
            .runtime
            .has_queued_outbound_intents(&group_id)
            .unwrap(),
        "invite over 64 KiB must queue cleanly while settlement window is open"
    );
    assert_eq!(
        blossom.put_count(),
        puts_before_queue,
        "queued invite must not upload to Blossom before drain time"
    );
    drop(alice);

    // Reopen Alice with zero settlement quiescence so drain runs immediately.
    let settled_app = make_app(0);
    let mut alice = settled_app.client("alice").await.unwrap();
    let commits_before_fail = group_message_count(&relay);
    blossom.set_fail_uploads(true);
    let _ = alice.runtime.advance_convergence(&group_id).await.unwrap();
    assert!(
        alice
            .runtime
            .has_queued_outbound_intents(&group_id)
            .unwrap(),
        "when Blossom fails on an unknown-limit relay, queued invite must stay queued for retry"
    );
    assert_eq!(
        group_message_count(&relay),
        commits_before_fail,
        "must not fall back inline onto an unknown-limit relay during drain"
    );
    let schedule = alice.convergence_schedule_state(&group_id).unwrap();
    assert!(
        matches!(
            schedule,
            crate::client::ConvergenceScheduleState::PendingOutbound {
                retry_after_ms: Some(delay)
            } if delay > 0
        ),
        "failed drained invite upload must arm retry backoff, got {schedule:?}"
    );
    let puts_after_first_fail = blossom.put_count();
    let _ = alice.runtime.advance_convergence(&group_id).await.unwrap();
    assert_eq!(
        blossom.put_count(),
        puts_after_first_fail,
        "immediate re-drain inside backoff window must not repeat Blossom PUTs"
    );
    drop(alice);

    // Once Blossom recovers (reopen clears ephemeral backoff), drain upgrades
    // the queued invite to ExternalReference, uploads the tree, publishes the
    // Add Commit + referenced Welcome, and Carol joins.
    blossom.set_fail_uploads(false);
    let mut alice = settled_app.client("alice").await.unwrap();
    let puts_before_drain = blossom.put_count();
    for _ in 0..8 {
        let _ = alice.runtime.advance_convergence(&group_id).await.unwrap();
        if !alice
            .runtime
            .has_queued_outbound_intents(&group_id)
            .unwrap()
        {
            break;
        }
    }
    assert!(
        !alice
            .runtime
            .has_queued_outbound_intents(&group_id)
            .unwrap(),
        "queued invite should drain and confirm once Blossom recovers"
    );
    assert_eq!(
        blossom.put_count(),
        puts_before_drain + 1,
        "drained queued invite must upload its ratchet tree to Blossom"
    );
    deliver_and_fetch(&mut carol, &relay).await;
    assert!(
        carol.state_group_record(&group_id).is_some(),
        "Carol must join after fetching the ratchet tree uploaded at drain time"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resumed_inline_invite_plan_switches_to_blossom_after_tree_crosses_threshold() {
    let SendFixture {
        dir: _dir,
        relay,
        fetcher,
        blossom,
        app,
    } = SendFixture::new(&[]);
    let home = app.account_home();
    for name in ["alice", "bob", "carol"] {
        home.create_account(name).unwrap();
    }
    let peers = Members::new(&app, &relay, &fetcher);
    let (_bob, bob_acc) = peers.open("bob", TreeSupport::Reference, RELAY).await;
    let (mut carol, carol_acc) = peers.open("carol", TreeSupport::Reference, RELAY).await;

    // Seed a group whose inline Welcome exceeds the 64 KiB threshold (modeling
    // either earlier batches growing the tree or a restart across the 1 MiB ->
    // 64 KiB threshold upgrade).
    let mut alice = app.client("alice").await.unwrap();
    let mut members = vec![bob_acc.account_id_hex.clone()];
    add_capable_members(&app, &fetcher, &mut members, "resplan", 57, RELAY);
    let member_refs: Vec<&str> = members.iter().map(String::as_str).collect();
    let group_id = alice
        .create_group("resumed-inline-plan", &member_refs)
        .await
        .unwrap()
        .operation
        .expect("group created");

    // Persist a durable invite plan whose batch was stored as `Inline` for
    // `0xF2E1`-capable Carol.
    let inline_plan = storage_sqlite::StoredInvitePlan {
        plan_id: "stored-inline-plan-crosses-64kib".into(),
        group_id_hex: hex::encode(group_id.as_slice()),
        source: storage_sqlite::StoredInvitePlanSource::Invite,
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
            members: vec![carol_acc.account_id_hex.clone()],
            tree_mode: storage_sqlite::StoredInviteTreeMode::Inline,
        }],
        terminal_failure_kind: None,
        members: vec![storage_sqlite::StoredInvitePlanMember {
            position: 0,
            account_id_hex: carol_acc.account_id_hex.clone(),
            initial_admin: false,
            tree_mode: storage_sqlite::StoredInviteTreeMode::Inline,
            status: storage_sqlite::StoredInvitePlanMemberStatus::Pending,
            updated_at_ms: 1,
        }],
    };
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .create_invite_plan(&inline_plan)
        .unwrap();

    // Resuming the durable Inline plan must re-evaluate live Policy A after
    // pre-send sync, upgrade to ExternalReference, upload to Blossom, and let
    // Carol join.
    let puts_before = blossom.put_count();
    let _ = alice.advance_durable_invite_plans().await.unwrap();
    assert_eq!(
        blossom.put_count(),
        puts_before + 1,
        "resumed Inline invite plan must re-evaluate Policy A and upload to Blossom"
    );
    deliver_and_fetch(&mut carol, &relay).await;
    assert!(
        carol.state_group_record(&group_id).is_some(),
        "Carol must join from Blossom ratchet tree uploaded by resumed Inline invite plan"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_account_preserves_partial_progress_when_ratchet_tree_fetch_prepare_fails() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();

    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_dev_settlement_quiescence_ms(0),
    );
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, &url);

    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    drop(bob);

    let mut alice = app.client("alice").await.unwrap();
    let group_id = alice
        .create_group("inline-before-fetch-error", &[&bob_acc.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("group created");
    drop(alice);

    // Corrupt only the held-ratchet-tree table so the initial relay sync
    // durably joins `group_id`, then `prepare_ratchet_tree_fetch` fails with a
    // storage error. `sync_account` must surface `Ok(Err(SyncFailure))` with
    // `group_id` preserved in `partial_summary`, never an outer `Err`.
    app.account_storage("bob")
        .unwrap()
        .execute_batch_for_test("DROP TABLE held_ratchet_tree_welcomes;")
        .unwrap();

    let outcome = app.sync_account("bob").await.expect(
        "storage error during post-sync fetch prepare must return SyncFailure, not outer Err",
    );
    let failure = outcome.expect_err("broken held_ratchet_tree_welcomes table must fail sync");
    assert!(
        failure
            .source
            .to_string()
            .contains("held_ratchet_tree_welcomes"),
        "failure must originate from held_ratchet_tree_welcomes prepare query, got: {}",
        failure.source
    );
    assert!(
        failure.partial_summary.joined_groups.contains(&group_id),
        "SyncFailure::partial_summary must preserve durable join progress from initial sync: {:?}",
        failure.partial_summary.joined_groups
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_account_surfaces_sync_failure_when_ratchet_tree_fetch_settlement_fails() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();

    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let blossom = SendBlossomServer::start();
    let deployment = MarmotDeployment {
        new_group_media_endpoints: vec![blossom.base_url.clone()],
        ..MarmotDeployment::neutral()
    };
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::default()
            .with_deployment(deployment)
            .with_allow_loopback_relay_endpoints(true)
            .with_allow_loopback_blob_endpoints(true)
            .with_dev_settlement_quiescence_ms(0),
    );
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, &url);

    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    drop(bob);

    // 2-member PQ founding Welcome (~77 KiB > 64 KiB) uploads its ratchet tree
    // to the local Blossom server and sends a `0xF2E1` referenced Welcome.
    let mut alice = app.client("alice").await.unwrap();
    let _group_id = alice
        .create_group("blossom-settlement-error", &[&bob_acc.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("group created");
    drop(alice);
    assert_eq!(blossom.put_count(), 1);

    // Fail only the app-projection INSERT into `account_groups` after the
    // Blossom ratchet tree is fetched and MLS join runs. `sync_account` must
    // return `Ok(Err(SyncFailure))` instead of silently swallowing the error.
    app.account_storage("bob")
        .unwrap()
        .execute_batch_for_test(
            "CREATE TRIGGER fail_group_projection \
             BEFORE INSERT ON account_groups \
             BEGIN SELECT RAISE(ABORT, 'injected_projection_failure'); END;",
        )
        .unwrap();

    let outcome = app
        .sync_account("bob")
        .await
        .expect("settlement error during one-shot sync must return SyncFailure, not outer Err");
    let failure =
        outcome.expect_err("projection failure during ratchet-tree settlement must fail sync");
    assert!(
        failure
            .source
            .to_string()
            .contains("injected_projection_failure"),
        "expected injected projection failure, got: {}",
        failure.source
    );
}

/// When a settled external ratchet-tree Welcome fails app projection after the
/// MLS join commits, `finish_ratchet_tree_fetch` must still delete the settled
/// held-Welcome row, arm `post_join_wake_owed`, surface the error, and leave
/// the retained projection replayable once persistence recovers (mdk#3265).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settled_ratchet_tree_welcome_cleans_held_row_and_marks_post_join_when_projection_errors() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();

    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let blossom = SendBlossomServer::start();
    let deployment = MarmotDeployment {
        new_group_media_endpoints: vec![blossom.base_url.clone()],
        ..MarmotDeployment::neutral()
    };
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.clone(),
        MarmotAppConfig::default()
            .with_deployment(deployment)
            .with_allow_loopback_relay_endpoints(true)
            .with_allow_loopback_blob_endpoints(true)
            .with_dev_settlement_quiescence_ms(0),
    );
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, &url);

    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    drop(bob);

    let mut alice = app.client("alice").await.unwrap();
    let group_id = alice
        .create_group(
            "blossom-held-cleanup-on-projection-error",
            &[&bob_acc.account_id_hex],
        )
        .await
        .unwrap()
        .operation
        .expect("group created");
    drop(alice);
    assert_eq!(blossom.put_count(), 1);

    // Sync holds the external ratchet-tree Welcome without fetching yet.
    let mut bob = app.client("bob").await.unwrap();
    bob.sync().await.unwrap();
    assert_eq!(
        app.account_storage("bob")
            .unwrap()
            .app_storage()
            .list_held_ratchet_tree_welcomes()
            .unwrap()
            .len(),
        1,
        "external ratchet-tree Welcome must be held before settlement"
    );

    // Inject a projection failure so `observe_drained_session_events` returns
    // `Err` during settlement; held-row deletion and `post_join_wake_owed` must
    // still run before the error surfaces (mdk#3265).
    bob.post_join_wake_owed = false;
    app.account_storage("bob")
        .unwrap()
        .execute_batch_for_test(
            "CREATE TRIGGER fail_group_projection_cleanup_test \
             BEFORE INSERT ON account_groups \
             BEGIN SELECT RAISE(ABORT, 'injected_projection_failure'); END;",
        )
        .unwrap();

    let fetch = bob
        .prepare_ratchet_tree_fetch()
        .unwrap()
        .expect("held ratchet-tree fetch ready");
    let outcome = fetch.run().await;
    let joined = bob.finish_ratchet_tree_fetch(outcome).await;
    assert!(
        !joined,
        "projection error must still be surfaced by finish_ratchet_tree_fetch"
    );
    assert!(
        bob.post_join_wake_owed,
        "committed join must still arm post_join_wake_owed"
    );
    let remaining_held = app
        .account_storage("bob")
        .unwrap()
        .app_storage()
        .list_held_ratchet_tree_welcomes()
        .unwrap();
    assert!(
        remaining_held.is_empty(),
        "settled held ratchet-tree Welcome row must be deleted even when projection/drain errors: {remaining_held:?}"
    );

    // Once persistence recovers, replaying the retained projection adds the
    // committed group without needing the deleted held row.
    app.account_storage("bob")
        .unwrap()
        .execute_batch_for_test("DROP TRIGGER fail_group_projection_cleanup_test;")
        .unwrap();
    bob.retry_pending_runtime_group_subscription_refresh()
        .await
        .unwrap();
    let expected_group_hex = hex::encode(group_id.as_slice());
    assert!(
        app.groups("bob")
            .unwrap()
            .iter()
            .any(|g| g.group_id_hex == expected_group_hex),
        "retained projection must restore the committed group after held-row deletion"
    );
}

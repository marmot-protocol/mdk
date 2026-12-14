//! Creator PQ ciphersuite selection integration tests (`marmot-protocol/mdk#3975` PR 2.2c,
//! `foundation/key-packages.md#selection-and-lifecycle` step 3). The default
//! configuration operates the post-quantum suite since #3973 lifted its gate.

use super::*;

/// The default configuration operates `0x0001` and `0x0020` (#3973): a
/// creator founds on `0x0020` alone and stays on `0x0001` with peers that run
/// only the classical suite, as older clients do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_config_founds_post_quantum_and_stays_classical_with_classical_peers() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    const PQ_128_ID: u16 = 0x0020;

    assert_eq!(DEFAULT_CIPHERSUITE_ID, 0x0001);
    assert_eq!(
        MarmotAppConfig::white_noise().supported_ciphersuites,
        [DEFAULT_CIPHERSUITE_ID, PQ_128_ID],
        "#3973: the default config operates the post-quantum suite next to 0x0001"
    );

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let carol_dir = tempfile::tempdir().unwrap();
    AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let carol = AccountHome::open(carol_dir.path())
        .create_account("carol")
        .unwrap();

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let classical_peer = |dir: &std::path::Path| {
        MarmotApp::with_relay_and_config(
            dir,
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]),
        )
        .with_test_relay_client(relay.clone())
    };
    let alice_app = MarmotApp::with_relay_and_config(
        alice_dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise().with_dev_settlement_quiescence_ms(0),
    )
    .with_test_relay_client(relay.clone());
    let bob_app = classical_peer(bob_dir.path());
    let carol_app = classical_peer(carol_dir.path());
    remember_test_member_inbox(&alice_app, &bob.account_id_hex, "wss://relay.example");
    remember_test_member_inbox(&alice_app, &carol.account_id_hex, "wss://relay.example");

    {
        let mut bob_client = bob_app.client("bob").await.unwrap();
        bob_client.run_due_maintenance().await.unwrap();
        let mut carol_client = carol_app.client("carol").await.unwrap();
        carol_client.run_due_maintenance().await.unwrap();
    }

    {
        let mut alice = alice_app.client("alice").await.unwrap();
        assert_eq!(
            alice.runtime.supported_ciphersuite_ids(),
            vec![DEFAULT_CIPHERSUITE_ID, PQ_128_ID],
        );
        let solo = alice
            .create_group("default solo", &[])
            .await
            .unwrap()
            .operation
            .expect("solo group created");
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&solo).unwrap(),
            PQ_128_ID
        );

        let multi = alice
            .create_group(
                "classical peers",
                &[&bob.account_id_hex, &carol.account_id_hex],
            )
            .await
            .unwrap()
            .operation
            .expect("multi-member group created");
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&multi).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );
    }

    let runtime = MarmotAppRuntime::new(alice_app.clone());
    runtime.start().await.unwrap();
    let direct = runtime
        .start_direct_conversation("alice", &bob.account_id_hex)
        .await
        .unwrap();
    runtime.shutdown().await;

    let alice = alice_app.client("alice").await.unwrap();
    assert_eq!(
        alice.runtime.group_ciphersuite_id(&direct).unwrap(),
        DEFAULT_CIPHERSUITE_ID
    );
}

/// A device with no device group, upgraded from a build that ran only
/// `0x0001`, publishes its `0x0020` KeyPackage when its account opens,
/// without waiting for a maintenance pass: the open replaces the `0x0001`
/// KeyPackage, which still advertises only the classical suite, and a
/// secondary KeyPackage goes out only once the primary advertises its suite.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opening_after_an_upgrade_to_post_quantum_publishes_the_post_quantum_key_package() {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    const PQ_128_ID: u16 = 0x0020;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app_with = |config: MarmotAppConfig| {
        MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            config.with_dev_settlement_quiescence_ms(0),
        )
        .with_test_relay_client(relay.clone())
    };

    {
        // Classical pin: the build before the upgrade ran only 0x0001.
        let classical = app_with(
            MarmotAppConfig::white_noise().with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]),
        );
        let mut alice = classical.client("alice").await.unwrap();
        alice.run_due_maintenance().await.unwrap();
        let primary = alice
            .runtime
            .key_package_maintenance_status()
            .unwrap()
            .and_then(|lifecycle| lifecycle.current_key_package)
            .expect("the classical build published its KeyPackage");
        assert_eq!(
            marmot_session::key_package_metadata(&primary)
                .unwrap()
                .advertised_ciphersuites,
            [DEFAULT_CIPHERSUITE_ID]
        );
    }

    let upgraded = app_with(MarmotAppConfig::white_noise());
    let alice = upgraded.client("alice").await.unwrap();
    let primary = alice
        .runtime
        .key_package_maintenance_status()
        .unwrap()
        .and_then(|lifecycle| lifecycle.current_key_package)
        .unwrap();
    assert!(
        marmot_session::key_package_metadata(&primary)
            .unwrap()
            .advertised_ciphersuites
            .contains(&PQ_128_ID),
        "the open replaced the KeyPackage that advertised only 0x0001"
    );
    let pq = alice
        .runtime
        .key_package_maintenance_status_for(PQ_128_ID)
        .unwrap()
        .expect("the open published a 0x0020 KeyPackage");
    assert!(pq.current_key_package.is_some() && pq.authored_event_id.is_some());
}

#[cfg(feature = "pq-ciphersuites-experimental")]
mod pq_suite_selection {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::{Arc, Mutex};

    use cgka_engine::account_identity_proof::{
        AccountIdentityProofRequest, AccountIdentityProofSigner, account_identity_proof_component,
    };
    use cgka_engine::provider::EngineOpenMlsProvider;
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        APP_COMPONENTS_COMPONENT_ID, DeviceSlotId, SAFE_AAD_COMPONENT_ID, derive_suite_slot,
        encode_components_list,
    };
    use cgka_traits::ratchet_tree_reference::RATCHET_TREE_REFERENCE_EXTENSION_TYPE;
    use cgka_traits::{MemberId, StorageProvider as _, Timestamp};
    use nostr_sdk::prelude::{EventBuilder, FinalizeEvent as _, Keys, Kind, Tag};
    use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension};
    use openmls::prelude::tls_codec::Serialize as _;
    use openmls::prelude::{
        Capabilities, Ciphersuite, CredentialType, CredentialWithKey, ExtensionType, Extensions,
        KeyPackage as MlsKeyPackage, Lifetime, MlsMessageOut, OpenMlsProvider, ProposalType,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use sha2::{Digest, Sha256};
    use storage_sqlite::SqliteAccountStorage;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use transport_nostr_adapter::NostrKeyPackagePublication;
    use transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE;

    use super::*;

    const PQ_128_ID: u16 = 0x0020;
    const PQ_128_SUITE: Ciphersuite =
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

    #[derive(Default)]
    struct MiniBlossomState {
        blobs: HashMap<String, Vec<u8>>,
        puts: usize,
    }

    pub(super) struct MiniBlossomServer {
        pub(super) base_url: String,
        state: Arc<Mutex<MiniBlossomState>>,
    }

    impl MiniBlossomServer {
        pub(super) fn start() -> Self {
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let addr = std_listener.local_addr().unwrap();
            let base_url = format!("http://{addr}");
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            let state = Arc::new(Mutex::new(MiniBlossomState::default()));
            let state_bg = Arc::clone(&state);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let st = Arc::clone(&state_bg);
                    tokio::spawn(async move {
                        serve_mini_blossom(stream, st).await;
                    });
                }
            });
            Self { base_url, state }
        }

        fn put_count(&self) -> usize {
            self.state.lock().unwrap().puts
        }
    }

    async fn serve_mini_blossom(
        mut stream: tokio::net::TcpStream,
        state: Arc<Mutex<MiniBlossomState>>,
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
        let mut parts = req_line.split_whitespace();
        let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
            return;
        };
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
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
                let local_addr = stream.local_addr().unwrap();
                {
                    let mut st = state.lock().unwrap();
                    st.puts += 1;
                    st.blobs.insert(sha_hex.clone(), body.clone());
                }
                let json = serde_json::json!({
                    "url": format!("http://{local_addr}/{sha_hex}"),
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
                let key = path.rsplit('/').next().unwrap_or("");
                let blob_len = state.lock().unwrap().blobs.get(key).map(Vec::len);
                if let Some(len) = blob_len {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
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
                let key = path.rsplit('/').next().unwrap_or("");
                let blob = state.lock().unwrap().blobs.get(key).cloned();
                if let Some(blob) = blob {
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
            _ => {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        }
    }

    struct LocalProofSigner(Keys);

    impl AccountIdentityProofSigner for LocalProofSigner {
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

    #[expect(
        clippy::too_many_arguments,
        reason = "test KeyPackage builder parameterizes ciphersuite, advertised suites, extensions, and components"
    )]
    fn build_custom_key_package(
        keys: &Keys,
        account_id_hex: &str,
        provider: &impl OpenMlsProvider,
        sig_keys: &SignatureKeyPair,
        suite: Ciphersuite,
        advertised_suites: &[Ciphersuite],
        supported_components: &[u16],
        with_0xf2e1: bool,
        with_0x800d: bool,
    ) -> KeyPackage {
        let account_bytes = hex::decode(account_id_hex).unwrap();
        let proof = account_identity_proof_component(
            &account_bytes,
            sig_keys.public(),
            suite,
            suite.signature_algorithm(),
            unix_now_seconds(),
            &LocalProofSigner(keys.clone()),
        )
        .unwrap();
        let mut advertised: BTreeSet<u16> = supported_components.iter().copied().collect();
        advertised.remove(&cgka_traits::app_components::NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID);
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
            Some(advertised_suites),
            Some(&supported_ext),
            Some(&[ProposalType::AppDataUpdate, ProposalType::from(10)]),
            Some(&[CredentialType::Basic]),
        );
        let credential = openmls::prelude::BasicCredential::new(account_bytes);
        let bundle = MlsKeyPackage::builder()
            .key_package_lifetime(Lifetime::new(40 * 24 * 60 * 60))
            .leaf_node_capabilities(capabilities)
            .leaf_node_extensions(leaf_extensions)
            .mark_as_last_resort()
            .build(
                suite,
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
        KeyPackage::new(kp_bytes)
            .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current)
    }

    fn sign_kp_event(
        keys: &Keys,
        account_id_hex: &str,
        kp: &KeyPackage,
        slot: DeviceSlotId,
        created_at: u64,
        publish_relay: &str,
    ) -> NostrTransportEvent {
        use cgka_traits::app_components::PRIVATE_USE_APP_COMPONENT_ID_START;
        use nostr_sdk::prelude::Timestamp as NostrTimestamp;

        let account_bytes = hex::decode(account_id_hex).unwrap();
        let meta = marmot_session::key_package_metadata(kp).unwrap();
        let publication = NostrKeyPackagePublication {
            client_name: None,
            account_id: MemberId::new(account_bytes),
            key_package: kp.clone(),
            key_package_slot_id: hex::encode(slot),
            key_package_ref: meta.key_package_ref_hex,
            mls_ciphersuite: format!("0x{:04x}", meta.ciphersuite),
            mls_extensions: meta
                .mls_extensions
                .iter()
                .map(|id| format!("0x{id:04x}"))
                .collect(),
            mls_proposals: meta
                .mls_proposals
                .iter()
                .map(|id| format!("0x{id:04x}"))
                .collect(),
            app_components: meta
                .app_components
                .iter()
                .copied()
                .filter(|id| *id >= PRIVATE_USE_APP_COMPONENT_ID_START)
                .map(|id| format!("0x{id:04x}"))
                .collect(),
            publish_endpoints: vec![TransportEndpoint(publish_relay.into())],
        };
        let unsigned = publication.to_event_at(created_at).unwrap();
        let signed = EventBuilder::new(Kind::from(unsigned.kind as u16), unsigned.content)
            .tags(
                unsigned
                    .tags
                    .into_iter()
                    .map(|tag| Tag::parse(tag).unwrap()),
            )
            .custom_created_at(NostrTimestamp::from_secs(created_at))
            .finalize(keys)
            .unwrap();
        NostrTransportEvent::from_nostr_event(&signed).unwrap()
    }

    fn sign_and_publish_kp(
        keys: &Keys,
        account_id_hex: &str,
        relay: &ScriptedPushRelayClient,
        kp: &KeyPackage,
        slot: DeviceSlotId,
        created_at: u64,
        publish_relay: &str,
    ) {
        let event = sign_kp_event(keys, account_id_hex, kp, slot, created_at, publish_relay);
        relay.published_events.lock().unwrap().push(event);
    }

    fn signed_inbox_list_events(keys: &Keys, inbox_relay: &str) -> [NostrTransportEvent; 2] {
        let nip65 = EventBuilder::new(Kind::from(KIND_NIP65_RELAY_LIST as u16), String::new())
            .tags([Tag::parse(["r", inbox_relay]).unwrap()])
            .finalize(keys)
            .unwrap();
        let inbox = EventBuilder::new(
            Kind::from(KIND_MARMOT_INBOX_RELAY_LIST as u16),
            String::new(),
        )
        .tags([Tag::parse(["relay", inbox_relay]).unwrap()])
        .finalize(keys)
        .unwrap();
        [
            NostrTransportEvent::from_nostr_event(&nip65).unwrap(),
            NostrTransportEvent::from_nostr_event(&inbox).unwrap(),
        ]
    }

    fn publish_signed_inbox_lists(
        keys: &Keys,
        account_id_hex: &str,
        relay: &ScriptedPushRelayClient,
        inbox_relay: &str,
    ) {
        let [nip65, inbox] = signed_inbox_list_events(keys, inbox_relay);
        let mut events = relay.published_events.lock().unwrap();
        events.push(nip65);
        events.push(inbox);
        let _ = account_id_hex;
    }

    /// Publishes `count` synthetic accounts, each with one `0x0020`
    /// KeyPackage and an inbox route `creator_app` knows, and returns their
    /// account ids.
    fn publish_synthetic_pq_members(
        creator_app: &MarmotApp,
        relay: &ScriptedPushRelayClient,
        count: u8,
    ) -> Vec<String> {
        let supported_components = creator_app.supported_app_component_ids();
        (0..count)
            .map(|idx| {
                let keys = Keys::generate();
                let acct_hex = keys.public_key().to_hex();
                let provider = OpenMlsRustCrypto::default();
                let sig_keys = SignatureKeyPair::generate(
                    provider.crypto(),
                    PQ_128_SUITE.signature_algorithm(),
                )
                .unwrap();
                let kp = build_custom_key_package(
                    &keys,
                    &acct_hex,
                    &provider,
                    &sig_keys,
                    PQ_128_SUITE,
                    &[PQ_128_SUITE],
                    &supported_components,
                    true,
                    true,
                );
                sign_and_publish_kp(
                    &keys,
                    &acct_hex,
                    relay,
                    &kp,
                    [0x20u8.wrapping_add(idx); 32],
                    unix_now_seconds(),
                    "wss://relay.example",
                );
                publish_signed_inbox_lists(&keys, &acct_hex, relay, "wss://relay.example");
                remember_test_member_inbox(creator_app, &acct_hex, "wss://relay.example");
                acct_hex
            })
            .collect()
    }

    async fn deliver_to(client: &mut AppClient, relay: &ScriptedPushRelayClient) {
        let events = relay.published_events.lock().unwrap().clone();
        let account = client
            .app
            .account_home()
            .account(&client.state.label)
            .unwrap();
        for event in &events {
            let plane = match event.kind {
                1059 if event.tags.iter().any(|tag| {
                    tag.first().is_some_and(|v| v == "p")
                        && tag.get(1) == Some(&account.account_id_hex)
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

    /// Run `client`'s convergence passes for `gid`, as its worker's timer
    /// would, until it reaches `epoch`. In a loaded debug build a pass over a
    /// 64-member post-quantum tree can yield on its time budget before it
    /// settles a buffered Commit.
    async fn converge_to(client: &mut AppClient, gid: &GroupId, epoch: cgka_traits::EpochId) {
        for _ in 0..50 {
            if client.runtime.epoch_state(gid).unwrap().epoch() == epoch {
                return;
            }
            client
                .advance_convergence_after_runtime_sync(gid)
                .await
                .unwrap();
        }
        panic!(
            "{:?} never reached {epoch:?}",
            client.runtime.epoch_state(gid)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_creator_solo_group_selects_highest_preference_supported_ciphersuite() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice_128").unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());

        let app_128 = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]),
        )
        .with_test_relay_client(relay);
        let mut c128 = app_128.client("alice_128").await.unwrap();
        let solo_128 = c128
            .create_group("solo pq 128", &[])
            .await
            .unwrap()
            .operation
            .expect("solo 128 group created");
        assert_eq!(
            c128.runtime.group_ciphersuite_id(&solo_128).unwrap(),
            PQ_128_ID
        );
    }

    /// mdk#4236: a device registered with a push server it holds no
    /// `marmot-push-v2` key for founds on a classical suite, since a
    /// post-quantum group would drop its push; once it holds the key it founds
    /// post-quantum again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_creator_founds_classical_while_its_push_server_key_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]),
        )
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
        let mut alice = app.client("alice").await.unwrap();
        let server_hex = Keys::generate().public_key().to_hex();
        app.set_native_push_enabled("alice", true).unwrap();
        app.upsert_push_registration(
            "alice",
            crate::PushPlatform::Apns,
            &"0a".repeat(32),
            &server_hex,
            None,
        )
        .unwrap();
        let held = alice
            .create_group("held", &[])
            .await
            .unwrap()
            .operation
            .expect("group created");
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&held).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );

        // Any valid key: this test never decrypts.
        let kem_pk =
            hex::decode(&MarmotDeployment::white_noise().push_server_kems[0].server_kem_pk_hex)
                .unwrap();
        alice
            .set_push_server_kem_public_key(&server_hex, &kem_pk)
            .await
            .unwrap();
        let released = alice
            .create_group("released", &[])
            .await
            .unwrap()
            .operation
            .expect("group created");
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&released).unwrap(),
            PQ_128_ID
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_direct_conversation_create_round_trip_reuse_and_invite_suite_pinning() {
        let dirs: [tempfile::TempDir; 6] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
        AccountHome::open(dirs[0].path())
            .create_account("alice")
            .unwrap();
        let bob = AccountHome::open(dirs[1].path())
            .create_account("bob")
            .unwrap();
        let bob_upgrade = AccountHome::open(dirs[2].path())
            .create_account("bob_upgrade")
            .unwrap();
        let carol = AccountHome::open(dirs[3].path())
            .create_account("carol")
            .unwrap();
        let dave = AccountHome::open(dirs[4].path())
            .create_account("dave")
            .unwrap();
        let dave_refused_home = AccountHome::open(dirs[5].path());
        let dave_refused = dave_refused_home.create_account("dave_refused").unwrap();

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let pq_cfg = MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);
        // Classical pin: the classical-only peer this test mixes in.
        let classical_cfg = MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]);

        let alice_app =
            MarmotApp::with_relay_and_config(dirs[0].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        let bob_app =
            MarmotApp::with_relay_and_config(dirs[1].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        let bob_upgrade_classical_app = MarmotApp::with_relay_and_config(
            dirs[2].path(),
            "wss://relay.example",
            classical_cfg.clone(),
        )
        .with_test_relay_client(relay.clone());
        let bob_upgrade_pq_app =
            MarmotApp::with_relay_and_config(dirs[2].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        let carol_app =
            MarmotApp::with_relay_and_config(dirs[3].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        let dave_app = MarmotApp::with_relay_and_config(
            dirs[4].path(),
            "wss://relay.example",
            classical_cfg.clone(),
        )
        .with_test_relay_client(relay.clone());
        let dave_refused_app =
            MarmotApp::with_relay_and_config(dirs[5].path(), "wss://relay.example", classical_cfg)
                .with_test_relay_client(relay.clone());

        for account in [&bob, &bob_upgrade, &carol, &dave] {
            remember_test_member_inbox(&alice_app, &account.account_id_hex, "wss://relay.example");
        }

        // Bob and Carol publish [0x0001, 0x0020]; bob_upgrade, Dave, and dave_refused start on [0x0001] only.
        {
            let mut c = bob_app.client("bob").await.unwrap();
            c.run_due_maintenance().await.unwrap();
            let mut c = carol_app.client("carol").await.unwrap();
            c.run_due_maintenance().await.unwrap();
            let mut c = bob_upgrade_classical_app
                .client("bob_upgrade")
                .await
                .unwrap();
            c.run_due_maintenance().await.unwrap();
            let mut c = dave_app.client("dave").await.unwrap();
            c.run_due_maintenance().await.unwrap();
            let mut c = dave_refused_app.client("dave_refused").await.unwrap();
            c.run_due_maintenance().await.unwrap();
            let dave_refused_keys = dave_refused_home.load_signing_keys("dave_refused").unwrap();
            publish_signed_inbox_lists(
                &dave_refused_keys,
                &dave_refused.account_id_hex,
                &relay,
                "wss://relay.example",
            );
        }

        // 1. PQ Alice + PQ Bob start_direct_conversation -> 0x0020 direct conversation, reused on repeat call.
        let runtime = MarmotAppRuntime::new(alice_app.clone());
        runtime.start().await.unwrap();
        let pq_direct = runtime
            .start_direct_conversation("alice", &bob.account_id_hex)
            .await
            .unwrap();
        let pq_direct_reused = runtime
            .start_direct_conversation("alice", &bob.account_id_hex)
            .await
            .unwrap();
        assert_eq!(pq_direct_reused, pq_direct);

        // 2. Existing classical direct conversation stays on 0x0001 and continues to be reused after peer upgrades.
        let classical_direct = runtime
            .start_direct_conversation("alice", &bob_upgrade.account_id_hex)
            .await
            .unwrap();
        runtime.shutdown().await;

        let alice_app_after_rt1 =
            MarmotApp::with_relay_and_config(dirs[0].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        {
            let mut alice = alice_app_after_rt1.client("alice").await.unwrap();
            assert_eq!(
                alice.runtime.group_ciphersuite_id(&pq_direct).unwrap(),
                PQ_128_ID
            );
            assert_eq!(
                alice
                    .runtime
                    .group_ciphersuite_id(&classical_direct)
                    .unwrap(),
                DEFAULT_CIPHERSUITE_ID
            );
            alice
                .send(&pq_direct, b"pq direct roundtrip")
                .await
                .unwrap();
        }
        {
            let mut bob_client = bob_app.client("bob").await.unwrap();
            deliver_to(&mut bob_client, &relay).await;
            assert_eq!(
                bob_client.runtime.group_ciphersuite_id(&pq_direct).unwrap(),
                PQ_128_ID
            );
            let msgs = bob_app.messages("bob").unwrap();
            assert!(
                msgs.iter().any(|m| m.plaintext == "pq direct roundtrip"
                    && m.group_id_hex == hex::encode(pq_direct.as_slice())),
                "bob must decrypt PQ direct message"
            );
        }

        // bob_upgrade now publishes 0x0020; starting a direct conversation reuses `classical_direct`.
        {
            let mut upgraded = bob_upgrade_pq_app.client("bob_upgrade").await.unwrap();
            upgraded.run_due_maintenance().await.unwrap();
        }
        let alice_app2 =
            MarmotApp::with_relay_and_config(dirs[0].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        for account in [&bob, &bob_upgrade, &carol, &dave] {
            remember_test_member_inbox(&alice_app2, &account.account_id_hex, "wss://relay.example");
        }
        let runtime2 = MarmotAppRuntime::new(alice_app2);
        runtime2.start().await.unwrap();
        let reused_after_upgrade = runtime2
            .start_direct_conversation("alice", &bob_upgrade.account_id_hex)
            .await
            .unwrap();
        assert_eq!(reused_after_upgrade, classical_direct);
        runtime2.shutdown().await;

        // 3. invite_members on existing groups stays strictly pinned to each group's ciphersuite.
        {
            let mut bob_c = bob_app.client("bob").await.unwrap();
            bob_c.run_due_maintenance().await.unwrap();
            let mut carol_c = carol_app.client("carol").await.unwrap();
            carol_c.run_due_maintenance().await.unwrap();
        }
        let alice_app3 =
            MarmotApp::with_relay_and_config(dirs[0].path(), "wss://relay.example", pq_cfg)
                .with_test_relay_client(relay.clone());
        for account in [&bob, &bob_upgrade, &carol, &dave] {
            remember_test_member_inbox(&alice_app3, &account.account_id_hex, "wss://relay.example");
        }
        let mut alice = alice_app3.client("alice").await.unwrap();
        let classical_group = alice
            .create_group("existing classical", &[&dave.account_id_hex])
            .await
            .unwrap()
            .operation
            .unwrap();
        assert_eq!(
            alice
                .runtime
                .group_ciphersuite_id(&classical_group)
                .unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );
        let invited_carol_to_classical = alice
            .invite_members(&classical_group, &[&carol.account_id_hex])
            .await
            .unwrap();
        assert_eq!(
            invited_carol_to_classical.member_outcomes[0].status,
            MemberResolutionStatus::Selected
        );
        assert_eq!(
            alice
                .runtime
                .group_ciphersuite_id(&classical_group)
                .unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );

        let pq_group = alice
            .create_group("existing pq", &[&carol.account_id_hex])
            .await
            .unwrap()
            .operation
            .unwrap();
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&pq_group).unwrap(),
            PQ_128_ID
        );
        let refused_classical_dave = alice
            .invite_members_with_plan(
                &pq_group,
                &[&dave_refused.account_id_hex],
                &[],
                MemberResolutionPolicy::Partial,
            )
            .await
            .unwrap();
        assert_eq!(
            refused_classical_dave.result.member_outcomes[0].status,
            MemberResolutionStatus::IncompatibleKeyPackage,
            "0x0020 group must reject 0x0001-only invitee without suite mismatch"
        );
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&pq_group).unwrap(),
            PQ_128_ID
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_multi_member_selection_and_external_ratchet_tree_over_64_kib() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let bob = home.create_account("bob").unwrap();
        let carol = home.create_account("carol").unwrap();
        let erin = home.create_account("erin").unwrap();

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let blossom = MiniBlossomServer::start();
        let deployment = MarmotDeployment {
            new_group_media_endpoints: vec![blossom.base_url.clone()],
            ..MarmotDeployment::white_noise()
        };
        let pq_cfg = MarmotAppConfig::white_noise()
            .with_deployment(deployment)
            .with_dev_settlement_quiescence_ms(0)
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);

        let alice_app =
            MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        let peer_app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", pq_cfg)
            .with_test_relay_client(relay.clone());
        for account in [&bob, &carol, &erin] {
            remember_test_member_inbox(&alice_app, &account.account_id_hex, "wss://relay.example");
        }

        let mut bob_c = peer_app.client("bob").await.unwrap();
        bob_c.run_due_maintenance().await.unwrap();
        let mut carol_c = peer_app.client("carol").await.unwrap();
        carol_c.run_due_maintenance().await.unwrap();
        let mut erin_c = peer_app.client("erin").await.unwrap();
        erin_c.run_due_maintenance().await.unwrap();

        // 1. 3-member PQ group -> 0x0020 and both join.
        let mut alice = alice_app.client("alice").await.unwrap();
        let small_gid = alice
            .create_group("3-member pq", &[&bob.account_id_hex, &carol.account_id_hex])
            .await
            .unwrap()
            .operation
            .expect("3-member pq group created");
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&small_gid).unwrap(),
            PQ_128_ID
        );
        deliver_to(&mut bob_c, &relay).await;
        deliver_to(&mut carol_c, &relay).await;
        let _ = bob_c.drive_ratchet_tree_fetches_for_test().await;
        let _ = carol_c.drive_ratchet_tree_fetches_for_test().await;
        assert_eq!(
            bob_c.runtime.group_ciphersuite_id(&small_gid).unwrap(),
            PQ_128_ID
        );
        assert_eq!(
            carol_c.runtime.group_ciphersuite_id(&small_gid).unwrap(),
            PQ_128_ID
        );

        // 2. Large >64 KiB PQ founding group -> Blossom external ratchet tree + 0xF2E1 Welcome.
        let mut large_members = vec![erin.account_id_hex.clone()];
        large_members.extend(publish_synthetic_pq_members(&alice_app, &relay, 24));
        let refs: Vec<&str> = large_members.iter().map(String::as_str).collect();
        let puts_before = blossom.put_count();
        let large_created = alice.create_group("large pq >64k", &refs).await.unwrap();
        assert!(
            large_created
                .member_outcomes
                .iter()
                .all(|o| o.status == MemberResolutionStatus::Selected),
            "every synthetic PQ member must be selected: {:?}",
            large_created.member_outcomes
        );
        let large_gid = large_created.operation.expect("large pq group created");
        assert!(
            blossom.put_count() > puts_before,
            ">64 KiB PQ founding commit must upload external ratchet tree to Blossom"
        );
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&large_gid).unwrap(),
            PQ_128_ID
        );
        deliver_to(&mut erin_c, &relay).await;
        assert!(
            erin_c.drive_ratchet_tree_fetches_for_test().await.unwrap() >= 1,
            "erin must fetch external ratchet tree from Blossom"
        );
        assert_eq!(
            erin_c.runtime.group_ciphersuite_id(&large_gid).unwrap(),
            PQ_128_ID
        );
    }

    fn timeline_record(
        client: &AppClient,
        group: &GroupId,
        message_id: &str,
    ) -> Option<storage_sqlite::TimelineMessageRecord> {
        client
            .app
            .account_storage(&client.state.label)
            .unwrap()
            .app_storage()
            .timeline_message(&hex::encode(group.as_slice()), message_id)
            .unwrap()
    }

    async fn send_text(client: &mut AppClient, group: &GroupId, content: &str) -> String {
        let intent = AppMessageIntent::Chat {
            content: content.to_owned(),
        };
        client.send_app_event(group, intent).await.unwrap().0.id
    }

    /// A PQ app config whose new chats use Encrypted Media v2 on `blossom`.
    fn pq_media_config(blossom: &MiniBlossomServer) -> MarmotAppConfig {
        MarmotAppConfig::white_noise()
            .with_deployment(MarmotDeployment {
                new_group_media_endpoints: vec![blossom.base_url.clone()],
                ..MarmotDeployment::white_noise()
            })
            .with_dev_settlement_quiescence_ms(0)
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID])
    }

    /// An attachment in a `0x0020` chat (mdk#4233): the chat requires
    /// Encrypted Media v2, Blossom holds only ciphertext, and Bob decrypts the
    /// attachment from the `imeta` tag of the message he received.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_chat_attachment_uploads_and_downloads_with_encrypted_media_v2() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let bob = home.create_account("bob").unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let blossom = MiniBlossomServer::start();
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            pq_media_config(&blossom),
        )
        .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&app, &bob.account_id_hex, "wss://relay.example");
        let mut bob_c = app.client("bob").await.unwrap();
        bob_c.run_due_maintenance().await.unwrap();

        let mut alice = app.client("alice").await.unwrap();
        let gid = alice
            .create_group("pq media", &[&bob.account_id_hex])
            .await
            .unwrap()
            .operation
            .expect("pq media group created");
        assert_eq!(alice.runtime.group_ciphersuite_id(&gid).unwrap(), PQ_128_ID);
        assert!(
            alice
                .group_mls_state(&gid)
                .unwrap()
                .required_app_components
                .contains(&cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID),
            "a new PQ chat requires Encrypted Media v2"
        );
        deliver_to(&mut bob_c, &relay).await;
        bob_c.accept_group_invite(&gid).unwrap();
        assert_eq!(bob_c.runtime.group_ciphersuite_id(&gid).unwrap(), PQ_128_ID);

        let plaintext = b"post-quantum attachment".to_vec();
        let uploaded = alice
            .upload_media(
                &gid,
                MediaUploadRequest {
                    attachments: vec![MediaUploadAttachmentRequest {
                        file_name: "note.txt".into(),
                        media_type: "text/plain".into(),
                        plaintext: plaintext.clone(),
                        dim: None,
                        thumbhash: None,
                    }],
                    caption: None,
                    send: false,
                    blossom_server: Some(blossom.base_url.clone()),
                    message_tags: Vec::new(),
                },
            )
            .await
            .unwrap();
        let sent_reference = uploaded.attachments[0].reference.clone();
        assert_eq!(sent_reference.version, "encrypted-media-v2");
        let stored = blossom.state.lock().unwrap().blobs[&sent_reference.ciphertext_sha256].clone();
        assert!(
            !stored
                .windows(plaintext.len())
                .any(|window| window == plaintext.as_slice()),
            "Blossom holds only ciphertext"
        );
        let message_id = alice
            .send_app_event(
                &gid,
                AppMessageIntent::Media {
                    message_tags: Vec::new(),
                    caption: None,
                    attachments: vec![sent_reference],
                },
            )
            .await
            .unwrap()
            .0
            .id;

        deliver_to(&mut bob_c, &relay).await;
        let received = timeline_record(&bob_c, &gid, &message_id).expect("bob received it");
        let imeta = received
            .tags
            .iter()
            .find(|tag| tag.first().map(String::as_str) == Some("imeta"))
            .expect("the message names its attachment");
        let reference = crate::parse_media_attachment(imeta, received.source_epoch, true).unwrap();
        let download = bob_c.download_media(&gid, reference).await.unwrap();
        assert_eq!(download.plaintext, plaintext);
        assert_eq!(download.file_name, "note.txt");
    }

    /// A `0x0020` group of 64 members keeps working (mdk#4233): Bob joins
    /// from the founding Welcome over an external ratchet tree and messages,
    /// Alice adds a 65th member, and a removal reaches everyone. The other 62
    /// founding members are synthetic accounts with real `0x0020` KeyPackages.
    ///
    /// The founding commit leaves every branch but Alice's blank, so an
    /// UpdatePath from her encrypts a path secret to about 63 leaves at 1,120
    /// bytes of X-Wing each. With Carol's KeyPackage that passed the 128 KiB
    /// floor for commits to relays with no published limit, and the Add was
    /// refused (mdk#4238). A post-quantum Add now carries no UpdatePath
    /// (mdk#4282), so it fits at any group size.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_group_of_64_members_joins_messages_adds_and_removes() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let bob = home.create_account("bob").unwrap();
        let carol = home.create_account("carol").unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let blossom = MiniBlossomServer::start();
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            pq_media_config(&blossom),
        )
        .with_test_relay_client(relay.clone());
        for account in [&bob, &carol] {
            remember_test_member_inbox(&app, &account.account_id_hex, "wss://relay.example");
        }
        let mut bob_c = app.client("bob").await.unwrap();
        bob_c.run_due_maintenance().await.unwrap();
        let mut carol_c = app.client("carol").await.unwrap();
        carol_c.run_due_maintenance().await.unwrap();

        let mut alice = app.client("alice").await.unwrap();
        let synthetic = publish_synthetic_pq_members(&app, &relay, 62);
        let mut founding = vec![bob.account_id_hex.as_str()];
        founding.extend(synthetic.iter().map(String::as_str));
        let created = alice.create_group("pq 64", &founding).await.unwrap();
        assert!(
            created
                .member_outcomes
                .iter()
                .all(|o| o.status == MemberResolutionStatus::Selected),
            "{:?}",
            created.member_outcomes
        );
        let gid = created.operation.expect("64-member pq group created");
        assert_eq!(alice.runtime.group_ciphersuite_id(&gid).unwrap(), PQ_128_ID);
        assert_eq!(alice.members(&gid).unwrap().len(), 64);

        deliver_to(&mut bob_c, &relay).await;
        assert!(bob_c.drive_ratchet_tree_fetches_for_test().await.unwrap() >= 1);
        bob_c.accept_group_invite(&gid).unwrap();
        assert_eq!(bob_c.runtime.group_ciphersuite_id(&gid).unwrap(), PQ_128_ID);
        assert_eq!(bob_c.members(&gid).unwrap().len(), 64);
        let from_bob = send_text(&mut bob_c, &gid, "hello from bob").await;
        deliver_to(&mut alice, &relay).await;
        assert_eq!(
            timeline_record(&alice, &gid, &from_bob).unwrap().plaintext,
            "hello from bob"
        );

        alice
            .invite_members(&gid, &[&carol.account_id_hex])
            .await
            .unwrap();
        assert_eq!(alice.members(&gid).unwrap().len(), 65);
        deliver_to(&mut carol_c, &relay).await;
        carol_c.drive_ratchet_tree_fetches_for_test().await.unwrap();
        carol_c.accept_group_invite(&gid).unwrap();
        deliver_to(&mut bob_c, &relay).await;
        let added = alice.runtime.epoch_state(&gid).unwrap().epoch();
        converge_to(&mut bob_c, &gid, added).await;
        let from_carol = send_text(&mut carol_c, &gid, "hello from carol").await;
        deliver_to(&mut alice, &relay).await;
        deliver_to(&mut bob_c, &relay).await;
        for reader in [&alice, &bob_c] {
            assert_eq!(reader.members(&gid).unwrap().len(), 65);
            assert_eq!(
                timeline_record(reader, &gid, &from_carol)
                    .unwrap()
                    .plaintext,
                "hello from carol"
            );
        }

        alice.remove_members(&gid, &[&synthetic[0]]).await.unwrap();
        let removed = alice.runtime.epoch_state(&gid).unwrap().epoch();
        let from_alice = send_text(&mut alice, &gid, "after the remove").await;
        for client in [&mut bob_c, &mut carol_c] {
            deliver_to(client, &relay).await;
            converge_to(client, &gid, removed).await;
            deliver_to(client, &relay).await;
        }
        for client in [&alice, &bob_c, &carol_c] {
            let members = client.members(&gid).unwrap();
            assert_eq!(members.len(), 64);
            assert!(
                members
                    .iter()
                    .all(|member| member.member_id_hex != synthetic[0])
            );
        }
        for reader in [&bob_c, &carol_c] {
            assert_eq!(
                timeline_record(reader, &gid, &from_alice)
                    .unwrap()
                    .plaintext,
                "after the remove"
            );
        }
    }

    /// A PQ creator inviting a classical-only peer founds a `0x0001` group,
    /// and every member can use it (mdk#4233). Carol models an app built
    /// without the PQ feature: her configured suites are `[0x0001]`, and
    /// everything a peer publishes (KeyPackages, leaf capabilities) follows
    /// the configured suites, not the build feature. That the PQ members
    /// never upgrade the group while Carol is in it is
    /// `marmot-session`'s `a_member_without_the_target_suite_holds_the_group_back`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_mixed_capability_multi_member_falls_back_to_classical_and_all_members_message() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let bob = home.create_account("bob").unwrap();
        let carol = home.create_account("carol").unwrap();

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let pq_cfg = MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);
        // Classical pin: the classical-only peer this test mixes in.
        let classical_cfg = MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]);

        let alice_app =
            MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        let bob_app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", pq_cfg)
            .with_test_relay_client(relay.clone());
        let carol_app =
            MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", classical_cfg)
                .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&alice_app, &bob.account_id_hex, "wss://relay.example");
        remember_test_member_inbox(&alice_app, &carol.account_id_hex, "wss://relay.example");

        let mut bob_c = bob_app.client("bob").await.unwrap();
        bob_c.run_due_maintenance().await.unwrap();
        let mut carol_c = carol_app.client("carol").await.unwrap();
        carol_c.run_due_maintenance().await.unwrap();

        let mut alice = alice_app.client("alice").await.unwrap();
        let gid = alice
            .create_group("mixed group", &[&bob.account_id_hex, &carol.account_id_hex])
            .await
            .unwrap()
            .operation
            .expect("mixed group created");
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&gid).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );

        deliver_to(&mut bob_c, &relay).await;
        deliver_to(&mut carol_c, &relay).await;
        assert_eq!(
            bob_c.runtime.group_ciphersuite_id(&gid).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );
        assert_eq!(
            carol_c.runtime.group_ciphersuite_id(&gid).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );

        bob_c.accept_group_invite(&gid).unwrap();
        carol_c.accept_group_invite(&gid).unwrap();
        let from_carol = send_text(&mut carol_c, &gid, "from the classical-only peer").await;
        deliver_to(&mut alice, &relay).await;
        deliver_to(&mut bob_c, &relay).await;
        for reader in [&alice, &bob_c] {
            assert_eq!(
                timeline_record(reader, &gid, &from_carol)
                    .unwrap()
                    .plaintext,
                "from the classical-only peer"
            );
        }
        let from_alice = send_text(&mut alice, &gid, "from a PQ peer").await;
        deliver_to(&mut carol_c, &relay).await;
        assert_eq!(
            timeline_record(&carol_c, &gid, &from_alice)
                .unwrap()
                .plaintext,
            "from a PQ peer"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_mixed_capability_multi_device_invitee_falls_back_without_dropping_classical_device()
    {
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_d1_dir = tempfile::tempdir().unwrap();
        let bob_d2_dir = tempfile::tempdir().unwrap();
        AccountHome::open(alice_dir.path())
            .create_account("alice")
            .unwrap();
        let bob_home = AccountHome::open(bob_d1_dir.path());
        let bob = bob_home.create_account("bob").unwrap();
        let bob_secret = bob_home
            .load_signing_keys("bob")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        let bob_d2_home = AccountHome::open(bob_d2_dir.path());
        bob_d2_home.import_account("bob", &bob_secret).unwrap();
        // Bob's devices are linked, so both KeyPackages carry the key Alice
        // pins for him (mdk#4157).
        crate::tests::share_account_pq_key(&bob_home, &bob_d2_home, "bob");

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let pq_cfg = MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);
        // Classical pin: the classical-only peer this test mixes in.
        let classical_cfg = MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]);

        let alice_app = MarmotApp::with_relay_and_config(
            alice_dir.path(),
            "wss://relay.example",
            pq_cfg.clone(),
        )
        .with_test_relay_client(relay.clone());
        let bob_d1_app =
            MarmotApp::with_relay_and_config(bob_d1_dir.path(), "wss://relay.example", pq_cfg)
                .with_test_relay_client(relay.clone());
        let bob_d2_app = MarmotApp::with_relay_and_config(
            bob_d2_dir.path(),
            "wss://relay.example",
            classical_cfg,
        )
        .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&alice_app, &bob.account_id_hex, "wss://relay.example");

        let mut bob_d1 = bob_d1_app.client("bob").await.unwrap();
        bob_d1.run_due_maintenance().await.unwrap();
        let mut bob_d2 = bob_d2_app.client("bob").await.unwrap();
        bob_d2.run_due_maintenance().await.unwrap();

        let mut alice = alice_app.client("alice").await.unwrap();
        let created = alice
            .create_group("bob multi-device", &[&bob.account_id_hex])
            .await
            .unwrap();
        assert_eq!(created.member_outcomes[0].selected_device_count, 2);
        let gid = created.operation.expect("group created");
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&gid).unwrap(),
            DEFAULT_CIPHERSUITE_ID,
            "creator must fall back to 0x0001 rather than dropping Bob's 0x0001-only device"
        );

        deliver_to(&mut bob_d1, &relay).await;
        deliver_to(&mut bob_d2, &relay).await;
        assert_eq!(
            bob_d1.runtime.group_ciphersuite_id(&gid).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );
        assert_eq!(
            bob_d2.runtime.group_ciphersuite_id(&gid).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_creator_selection_respects_key_package_freshness() {
        let alice_dir = tempfile::tempdir().unwrap();
        let bob1_dir = tempfile::tempdir().unwrap();
        let bob2_dir = tempfile::tempdir().unwrap();
        let carol_dir = tempfile::tempdir().unwrap();
        let bob3_dir = tempfile::tempdir().unwrap();
        AccountHome::open(alice_dir.path())
            .create_account("alice")
            .unwrap();
        let bob1_home = AccountHome::open(bob1_dir.path());
        let bob1 = bob1_home.create_account("bob1").unwrap();
        let bob2_home = AccountHome::open(bob2_dir.path());
        let bob2 = bob2_home.create_account("bob2").unwrap();
        AccountHome::open(carol_dir.path())
            .create_account("carol")
            .unwrap();
        let carol = AccountHome::open(carol_dir.path())
            .account("carol")
            .unwrap();
        let bob3_home = AccountHome::open(bob3_dir.path());
        let bob3 = bob3_home.create_account("bob3").unwrap();

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let pq_cfg = MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);
        let alice_app = MarmotApp::with_relay_and_config(
            alice_dir.path(),
            "wss://relay.example",
            pq_cfg.clone(),
        )
        .with_test_relay_client(relay.clone());
        let bob1_app = MarmotApp::with_relay_and_config(
            bob1_dir.path(),
            "wss://relay.example",
            pq_cfg.clone(),
        )
        .with_test_relay_client(relay.clone());
        let bob2_app = MarmotApp::with_relay_and_config(
            bob2_dir.path(),
            "wss://relay.example",
            pq_cfg.clone(),
        )
        .with_test_relay_client(relay.clone());
        let bob3_app =
            MarmotApp::with_relay_and_config(bob3_dir.path(), "wss://relay.example", pq_cfg)
                .with_test_relay_client(relay.clone());
        let carol_app = MarmotApp::with_relay_and_config(
            carol_dir.path(),
            "wss://relay.example",
            // Classical pin: a classical-only peer.
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]),
        )
        .with_test_relay_client(relay.clone());

        for acct in [&bob1, &bob2, &carol, &bob3] {
            remember_test_member_inbox(&alice_app, &acct.account_id_hex, "wss://relay.example");
        }

        let now = unix_now_seconds();
        let stale_at = now.saturating_sub(31 * 24 * 60 * 60);

        // Carol: fresh 0x0001 only.
        {
            let mut carol_c = carol_app.client("carol").await.unwrap();
            carol_c.run_due_maintenance().await.unwrap();
        }

        // Bob1: fresh 0x0001 primary + stale 0x0020 secondary -> picks 0x0001.
        {
            let keys = bob1_home.load_signing_keys("bob1").unwrap();
            let slot1 = [0x31u8; 32];
            let slot1_pq = derive_suite_slot(&slot1, PQ_128_ID);
            let mut c = bob1_app.client("bob1").await.unwrap();
            let primary = c
                .runtime
                .session_mut()
                .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
                .unwrap();
            let pq = c
                .runtime
                .session_mut()
                .fresh_key_package_for_ciphersuite(PQ_128_ID)
                .unwrap();
            relay
                .published_events
                .lock()
                .unwrap()
                .retain(|ev| ev.pubkey != bob1.account_id_hex);
            sign_and_publish_kp(
                &keys,
                &bob1.account_id_hex,
                &relay,
                &primary,
                slot1,
                now,
                "wss://relay.example",
            );
            sign_and_publish_kp(
                &keys,
                &bob1.account_id_hex,
                &relay,
                &pq,
                slot1_pq,
                stale_at,
                "wss://relay.example",
            );
            publish_signed_inbox_lists(&keys, &bob1.account_id_hex, &relay, "wss://relay.example");
        }

        // Bob2: fresh 0x0020 + stale 0x0001 (alongside 0x0001-only Carol) -> falls back to 0x0001.
        {
            let keys = bob2_home.load_signing_keys("bob2").unwrap();
            let slot2 = [0x32u8; 32];
            let slot2_pq = derive_suite_slot(&slot2, PQ_128_ID);
            let mut c = bob2_app.client("bob2").await.unwrap();
            let primary = c
                .runtime
                .session_mut()
                .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
                .unwrap();
            let pq = c
                .runtime
                .session_mut()
                .fresh_key_package_for_ciphersuite(PQ_128_ID)
                .unwrap();
            relay
                .published_events
                .lock()
                .unwrap()
                .retain(|ev| ev.pubkey != bob2.account_id_hex);
            sign_and_publish_kp(
                &keys,
                &bob2.account_id_hex,
                &relay,
                &primary,
                slot2,
                stale_at,
                "wss://relay.example",
            );
            sign_and_publish_kp(
                &keys,
                &bob2.account_id_hex,
                &relay,
                &pq,
                slot2_pq,
                now,
                "wss://relay.example",
            );
            publish_signed_inbox_lists(&keys, &bob2.account_id_hex, &relay, "wss://relay.example");
        }

        // Bob3: stale-only 0x0020 + stale-only 0x0001 -> picks 0x0020.
        {
            let keys = bob3_home.load_signing_keys("bob3").unwrap();
            let slot3 = [0x33u8; 32];
            let slot3_pq = derive_suite_slot(&slot3, PQ_128_ID);
            let mut c = bob3_app.client("bob3").await.unwrap();
            let primary = c
                .runtime
                .session_mut()
                .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
                .unwrap();
            let pq = c
                .runtime
                .session_mut()
                .fresh_key_package_for_ciphersuite(PQ_128_ID)
                .unwrap();
            relay
                .published_events
                .lock()
                .unwrap()
                .retain(|ev| ev.pubkey != bob3.account_id_hex);
            sign_and_publish_kp(
                &keys,
                &bob3.account_id_hex,
                &relay,
                &primary,
                slot3,
                stale_at,
                "wss://relay.example",
            );
            sign_and_publish_kp(
                &keys,
                &bob3.account_id_hex,
                &relay,
                &pq,
                slot3_pq,
                stale_at,
                "wss://relay.example",
            );
            publish_signed_inbox_lists(&keys, &bob3.account_id_hex, &relay, "wss://relay.example");
        }

        let mut alice = alice_app.client("alice").await.unwrap();

        let g1 = alice
            .create_group("fresh 0001 stale 0020", &[&bob1.account_id_hex])
            .await
            .unwrap()
            .operation
            .unwrap();
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&g1).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );

        let g2 = alice
            .create_group(
                "fresh pq stale 0001 + carol",
                &[&bob2.account_id_hex, &carol.account_id_hex],
            )
            .await
            .unwrap()
            .operation
            .unwrap();
        assert_eq!(
            alice.runtime.group_ciphersuite_id(&g2).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );

        let g3 = alice
            .create_group("stale only", &[&bob3.account_id_hex])
            .await
            .unwrap()
            .operation
            .unwrap();
        assert_eq!(alice.runtime.group_ciphersuite_id(&g3).unwrap(), PQ_128_ID);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_decision9_founding_create_durable_plan_on_external_pq_group_stays_on_pq() {
        let dirs: [tempfile::TempDir; 3] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
        AccountHome::open(dirs[0].path())
            .create_account("alice")
            .unwrap();
        let cap_pq_acc = AccountHome::open(dirs[1].path())
            .create_account("cap_pq")
            .unwrap();
        let leg_home = AccountHome::open(dirs[2].path());
        let leg_pq_acc = leg_home.create_account("leg_pq").unwrap();

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let blossom = MiniBlossomServer::start();
        let deployment = MarmotDeployment {
            new_group_media_endpoints: vec![blossom.base_url.clone()],
            relay_event_limits: vec![RelayEventLimit {
                relay: "wss://cap-tight.example".into(),
                max_event_bytes: 32_768,
            }],
            ..MarmotDeployment::white_noise()
        };
        let pq_cfg = MarmotAppConfig::white_noise()
            .with_deployment(deployment)
            .with_dev_settlement_quiescence_ms(0)
            .with_allow_loopback_blob_endpoints(true)
            .with_allow_loopback_relay_endpoints(true)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);

        let alice_app =
            MarmotApp::with_relay_and_config(dirs[0].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        let cap_app = MarmotApp::with_relay_and_config(
            dirs[1].path(),
            "wss://cap-tight.example",
            pq_cfg.clone(),
        )
        .with_test_relay_client(relay.clone());
        let leg_app =
            MarmotApp::with_relay_and_config(dirs[2].path(), "wss://relay.example", pq_cfg)
                .with_test_relay_client(relay.clone());

        remember_test_member_inbox(
            &alice_app,
            &cap_pq_acc.account_id_hex,
            "wss://cap-tight.example",
        );
        remember_test_member_inbox(
            &alice_app,
            &leg_pq_acc.account_id_hex,
            "wss://relay.example",
        );

        let mut cap_client = cap_app.client("cap_pq").await.unwrap();
        cap_client.run_due_maintenance().await.unwrap();
        let cap_keys = AccountHome::open(dirs[1].path())
            .load_signing_keys("cap_pq")
            .unwrap();
        publish_signed_inbox_lists(
            &cap_keys,
            &cap_pq_acc.account_id_hex,
            &relay,
            "wss://cap-tight.example",
        );

        // Publish a valid 0x0020 KeyPackage for leg_pq that omits 0xF2E1 so Decision 9 defers it.
        let mut leg_client = leg_app.client("leg_pq").await.unwrap();
        let leg_keys = leg_home.load_signing_keys("leg_pq").unwrap();
        let leg_slot = [0x41u8; 32];
        let leg_pq_slot = derive_suite_slot(&leg_slot, PQ_128_ID);
        let supported_components = alice_app.supported_app_component_ids();
        let crypto = cgka_engine::provider::new_crypto();
        let leg_storage = leg_app.account_storage("leg_pq").unwrap();
        let leg_sig_pub = leg_client
            .runtime
            .own_signature_key_for_ciphersuite(PQ_128_ID)
            .unwrap();
        let leg_sig = SignatureKeyPair::read(
            leg_storage.mls_storage(),
            &leg_sig_pub,
            PQ_128_SUITE.signature_algorithm(),
        )
        .unwrap();
        let leg_provider =
            EngineOpenMlsProvider::<SqliteAccountStorage>::new(&crypto, leg_storage.mls_storage());
        let leg_pq_kp_no_ref = build_custom_key_package(
            &leg_keys,
            &leg_pq_acc.account_id_hex,
            &leg_provider,
            &leg_sig,
            PQ_128_SUITE,
            &[PQ_128_SUITE],
            &supported_components,
            false,
            true,
        );
        let leg_primary_kp = leg_client
            .runtime
            .session_mut()
            .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
            .unwrap();
        relay
            .published_events
            .lock()
            .unwrap()
            .retain(|ev| ev.pubkey != leg_pq_acc.account_id_hex);
        sign_and_publish_kp(
            &leg_keys,
            &leg_pq_acc.account_id_hex,
            &relay,
            &leg_primary_kp,
            leg_slot,
            unix_now_seconds(),
            "wss://relay.example",
        );
        sign_and_publish_kp(
            &leg_keys,
            &leg_pq_acc.account_id_hex,
            &relay,
            &leg_pq_kp_no_ref,
            leg_pq_slot,
            unix_now_seconds(),
            "wss://relay.example",
        );
        publish_signed_inbox_lists(
            &leg_keys,
            &leg_pq_acc.account_id_hex,
            &relay,
            "wss://relay.example",
        );

        let mut all_members = vec![
            cap_pq_acc.account_id_hex.clone(),
            leg_pq_acc.account_id_hex.clone(),
        ];
        for idx in 0..10 {
            let keys = Keys::generate();
            let acct_hex = keys.public_key().to_hex();
            let provider = OpenMlsRustCrypto::default();
            let sig_keys =
                SignatureKeyPair::generate(provider.crypto(), PQ_128_SUITE.signature_algorithm())
                    .unwrap();
            let kp = build_custom_key_package(
                &keys,
                &acct_hex,
                &provider,
                &sig_keys,
                PQ_128_SUITE,
                &[PQ_128_SUITE],
                &supported_components,
                true,
                true,
            );
            sign_and_publish_kp(
                &keys,
                &acct_hex,
                &relay,
                &kp,
                [0x50u8 + idx; 32],
                unix_now_seconds(),
                "wss://cap-tight.example",
            );
            publish_signed_inbox_lists(&keys, &acct_hex, &relay, "wss://cap-tight.example");
            remember_test_member_inbox(&alice_app, &acct_hex, "wss://cap-tight.example");
            all_members.push(acct_hex);
        }

        let refs: Vec<&str> = all_members.iter().map(String::as_str).collect();
        let mut alice = alice_app.client("alice").await.unwrap();
        let created = alice.create_group("pq decision9", &refs).await.unwrap();
        assert!(
            created
                .member_outcomes
                .iter()
                .all(|o| o.status == MemberResolutionStatus::Selected),
            "every Decision 9 PQ member must be selected: {:?}",
            created.member_outcomes
        );
        let gid = created.operation.expect("Decision 9 PQ group created");

        assert!(blossom.put_count() >= 1);
        assert_eq!(alice.runtime.group_ciphersuite_id(&gid).unwrap(), PQ_128_ID);
        let plans = alice.invite_plans(Some(&gid)).unwrap();
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].source, crate::AppInvitePlanSource::FoundingCreate);
        assert_eq!(plans[0].status, crate::AppInvitePlanStatus::Completed);

        deliver_to(&mut cap_client, &relay).await;
        assert!(
            cap_client
                .drive_ratchet_tree_fetches_for_test()
                .await
                .unwrap()
                >= 1
        );
        assert_eq!(
            cap_client.runtime.group_ciphersuite_id(&gid).unwrap(),
            PQ_128_ID
        );

        deliver_to(&mut leg_client, &relay).await;
        let _ = leg_client.drive_ratchet_tree_fetches_for_test().await;
        assert_eq!(
            leg_client.runtime.group_ciphersuite_id(&gid).unwrap(),
            PQ_128_ID
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_same_account_disjoint_devices_refuses_instead_of_dropping_classical_device() {
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        let alice = AccountHome::open(alice_dir.path())
            .create_account("alice")
            .unwrap();
        let bob_home = AccountHome::open(bob_dir.path());
        let bob = bob_home.create_account("bob").unwrap();
        let bob_keys = bob_home.load_signing_keys("bob").unwrap();

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let pq_cfg = MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);

        let alice_app =
            MarmotApp::with_relay_and_config(alice_dir.path(), "wss://relay.example", pq_cfg)
                .with_test_relay_client(relay.clone());
        let bob_d1_app = MarmotApp::with_relay_and_config(
            bob_dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_supported_ciphersuites([PQ_128_ID]),
        )
        .with_test_relay_client(relay.clone());
        let bob_d2_dir = tempfile::tempdir().unwrap();
        AccountHome::open(bob_d2_dir.path())
            .import_account("bob", &bob_keys.secret_key().to_secret_hex())
            .unwrap();
        let bob_d2_app = MarmotApp::with_relay_and_config(
            bob_d2_dir.path(),
            "wss://relay.example",
            // Classical pin: a classical-only peer.
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]),
        )
        .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&alice_app, &bob.account_id_hex, "wss://relay.example");

        let d1_kp = bob_d1_app
            .client("bob")
            .await
            .unwrap()
            .runtime
            .session_mut()
            .fresh_key_package_for_ciphersuite(PQ_128_ID)
            .unwrap();
        let d2_kp = bob_d2_app
            .client("bob")
            .await
            .unwrap()
            .runtime
            .session_mut()
            .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
            .unwrap();

        // Bob device 1 publishes fresh 0x0020 ONLY; device 2 publishes fresh 0x0001 ONLY.
        // Neither suite covers both logical devices on Bob's account.
        relay
            .published_events
            .lock()
            .unwrap()
            .retain(|ev| ev.pubkey != bob.account_id_hex);
        let now = unix_now_seconds();
        sign_and_publish_kp(
            &bob_keys,
            &bob.account_id_hex,
            &relay,
            &d1_kp,
            [0x51u8; 32],
            now,
            "wss://relay.example",
        );
        sign_and_publish_kp(
            &bob_keys,
            &bob.account_id_hex,
            &relay,
            &d2_kp,
            [0x52u8; 32],
            now - 1,
            "wss://relay.example",
        );
        publish_signed_inbox_lists(
            &bob_keys,
            &bob.account_id_hex,
            &relay,
            "wss://relay.example",
        );

        let mut alice_c = alice_app.client("alice").await.unwrap();
        assert!(
            alice_c
                .create_group_with_options(
                    "disjoint bob atomic",
                    &[&bob.account_id_hex],
                    crate::AppCreateGroupOptions {
                        member_resolution: MemberResolutionPolicy::Atomic,
                        ..Default::default()
                    },
                )
                .await
                .is_err(),
            "atomic create_group_with_options must fail rather than silently dropping Bob's 0x0001 device"
        );
        let partial = alice_c
            .create_group_with_options(
                "disjoint bob partial",
                &[&bob.account_id_hex],
                crate::AppCreateGroupOptions {
                    member_resolution: MemberResolutionPolicy::Partial,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(
            partial.operation.is_none(),
            "partial create_group must not form a group that silently omits a reachable device; account={}",
            alice.account_id_hex
        );
        assert_eq!(
            partial.member_outcomes[0].status,
            MemberResolutionStatus::IncompatibleKeyPackage
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_founding_supplementary_recovery_preserves_mixed_suite_devices() {
        const PRIMARY_RELAY: &str = "wss://shared.example";
        const DIRECTORY_RELAY: &str = "wss://directory.example";

        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        let carol_dir = tempfile::tempdir().unwrap();
        AccountHome::open(alice_dir.path())
            .create_account("alice")
            .unwrap();
        let bob_home = AccountHome::open(bob_dir.path());
        let bob = bob_home.create_account("bob").unwrap();
        let bob_keys = bob_home.load_signing_keys("bob").unwrap();
        let carol_home = AccountHome::open(carol_dir.path());
        let carol = carol_home.create_account("carol").unwrap();
        let carol_keys = carol_home.load_signing_keys("carol").unwrap();

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let pq_cfg = MarmotAppConfig::default()
            .with_dev_settlement_quiescence_ms(0)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);

        let mut alice_app = MarmotApp::with_relay_and_config(
            alice_dir.path(),
            PRIMARY_RELAY,
            pq_cfg
                .clone()
                .with_directory_relay_urls(vec![DIRECTORY_RELAY.into()]),
        )
        .with_test_relay_client(relay.clone());
        let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
        alice_app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
            Some(Duration::from_secs(120)),
            relay.clone(),
            fetcher.clone(),
            false,
        );
        let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), PRIMARY_RELAY, pq_cfg)
            .with_test_relay_client(relay.clone());
        let carol_app = MarmotApp::with_relay_and_config(
            carol_dir.path(),
            PRIMARY_RELAY,
            // Classical pin: a classical-only peer.
            MarmotAppConfig::default()
                .with_dev_settlement_quiescence_ms(0)
                .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]),
        )
        .with_test_relay_client(relay.clone());

        let mut bob_c = bob_app.client("bob").await.unwrap();
        let bob_primary = bob_c
            .runtime
            .session_mut()
            .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
            .unwrap();
        let bob_pq = bob_c
            .runtime
            .session_mut()
            .fresh_key_package_for_ciphersuite(PQ_128_ID)
            .unwrap();
        let mut carol_c = carol_app.client("carol").await.unwrap();
        let carol_primary = carol_c
            .runtime
            .session_mut()
            .fresh_key_package_for_ciphersuite(DEFAULT_CIPHERSUITE_ID)
            .unwrap();

        let now = unix_now_seconds();
        let stale_at = now.saturating_sub(31 * 24 * 60 * 60);
        let slot_b1 = [0x61u8; 32];
        let slot_b1_pq = derive_suite_slot(&slot_b1, PQ_128_ID);
        let slot_c1 = [0x62u8; 32];

        let bob_pq_event = sign_kp_event(
            &bob_keys,
            &bob.account_id_hex,
            &bob_pq,
            slot_b1_pq,
            now,
            DIRECTORY_RELAY,
        );
        let bob_primary_event = sign_kp_event(
            &bob_keys,
            &bob.account_id_hex,
            &bob_primary,
            slot_b1,
            stale_at,
            DIRECTORY_RELAY,
        );
        let carol_primary_event = sign_kp_event(
            &carol_keys,
            &carol.account_id_hex,
            &carol_primary,
            slot_c1,
            now,
            PRIMARY_RELAY,
        );
        let bob_lists = signed_inbox_list_events(&bob_keys, PRIMARY_RELAY);
        let carol_lists = signed_inbox_list_events(&carol_keys, PRIMARY_RELAY);

        // Primary relay holds relay lists + Carol's package but no KeyPackages for Bob,
        // forcing Bob's lookup through supplementary discovery on DIRECTORY_RELAY and
        // `recover_founding_package_targets` across Bob's mixed-suite candidates.
        let mut primary_events = bob_lists.to_vec();
        primary_events.extend(carol_lists.iter().cloned());
        primary_events.push(carol_primary_event);

        let mut directory_events = bob_lists.to_vec();
        directory_events.extend(carol_lists);
        directory_events.push(bob_pq_event.clone());
        directory_events.push(bob_primary_event.clone());

        {
            let mut by_endpoint = fetcher.events_by_endpoint.lock().unwrap();
            by_endpoint.insert(PRIMARY_RELAY.into(), primary_events);
            by_endpoint.insert(DIRECTORY_RELAY.into(), directory_events);
        }
        relay.published_events.lock().unwrap().clear();

        let mut alice_c = alice_app.client("alice").await.unwrap();
        let created = alice_c
            .create_group_with_options(
                "supplementary mixed recovery",
                &[&bob.account_id_hex, &carol.account_id_hex],
                crate::AppCreateGroupOptions {
                    member_resolution: MemberResolutionPolicy::Atomic,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let gid = created
            .operation
            .expect("atomic group creation must succeed via supplementary recovery");
        for account_id in [&bob.account_id_hex, &carol.account_id_hex] {
            let outcome = created
                .member_outcomes
                .iter()
                .find(|entry| &entry.account_id_hex == account_id)
                .unwrap_or_else(|| panic!("missing outcome for {account_id}"));
            assert_eq!(outcome.status, MemberResolutionStatus::Selected);
        }
        assert_eq!(
            alice_c.runtime.group_ciphersuite_id(&gid).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );

        deliver_to(&mut bob_c, &relay).await;
        deliver_to(&mut carol_c, &relay).await;
        assert_eq!(
            bob_c.runtime.group_ciphersuite_id(&gid).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );
        assert_eq!(
            carol_c.runtime.group_ciphersuite_id(&gid).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );

        let requests = fetcher.requests.lock().unwrap();
        let dir_endpoint = TransportEndpoint(DIRECTORY_RELAY.into());
        assert!(
            requests.iter().any(|req| {
                req.endpoints.contains(&dir_endpoint)
                    && req.queries.iter().any(|q| {
                        q.kind == KIND_MARMOT_KEY_PACKAGE && q.authors.contains(&bob.account_id_hex)
                    })
            }),
            "Bob's lookup must query supplementary directory relay"
        );
        for candidate_id in [&bob_pq_event.id, &bob_primary_event.id] {
            assert!(
                requests.iter().any(|req| {
                    req.queries.iter().any(|q| {
                        q.kind == 5
                            && q.authors == vec![bob.account_id_hex.clone()]
                            && q.reference.as_ref() == Some(&('e', candidate_id.clone()))
                    })
                }),
                "recovery deletion proof must cover both 0x0020 and stale 0x0001 candidate {candidate_id}"
            );
        }
    }
}

#[cfg(all(
    feature = "test-policy-overrides",
    feature = "pq-ciphersuites-experimental"
))]
mod linked_sibling_selection {
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;

    use super::*;
    use crate::client::boxed;
    use crate::tests::canonical_membership::deliver_new;
    use crate::tests::device_group::deliver_all;
    use crate::{DeviceLinkChoices, DeviceLinkOp, DeviceLinkPromptState, NewDeviceLinkState};

    const PQ_128_ID: u16 = 0x0020;

    fn primary_slot_hex(app: &MarmotApp) -> String {
        app.account_storage("alice")
            .unwrap()
            .key_package_lifecycle(DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .stable_slot_id
    }

    /// Link `d2` (starting) into `d1` (approving) via the real `DeviceLinkOp` flow so
    /// `DeviceLinkOutcome::Linked` is recorded and `d2` stocks private KeyPackages on `d1`.
    async fn pair_and_stock_linked_devices(
        relay: &ScriptedPushRelayClient,
        d1_app: &MarmotApp,
        d1: &mut AppClient,
        d2_app: &MarmotApp,
        d2: &mut AppClient,
        expected_dg_suite: u16,
    ) -> GroupId {
        let (mut d1_cursor, mut d2_cursor) = (0, 0);
        let (d1_cursor, d2_cursor) = (&mut d1_cursor, &mut d2_cursor);
        boxed(|| d1.run_due_maintenance()).await.unwrap();
        boxed(|| d2.run_due_maintenance()).await.unwrap();

        let d2_slot_hex = primary_slot_hex(d2_app);
        let started = boxed(|| d2.device_link(DeviceLinkOp::Start)).await.unwrap();
        assert_eq!(
            started.new_device,
            Some(NewDeviceLinkState::WaitingForAnswer)
        );

        deliver_new(d1, relay, d1_cursor).await;
        let _ = boxed(|| d1.device_link(DeviceLinkOp::Read)).await.unwrap();
        deliver_new(d2, relay, d2_cursor).await;
        let _ = boxed(|| d2.device_link(DeviceLinkOp::Read)).await.unwrap();
        deliver_new(d1, relay, d1_cursor).await;
        let prompt_snap = boxed(|| d1.device_link(DeviceLinkOp::Read)).await.unwrap();
        let prompt = prompt_snap
            .prompt_for_slot(&d2_slot_hex)
            .expect("d1 prompt for d2 sign-in");
        let DeviceLinkPromptState::Comparing { .. } = &prompt.state else {
            panic!("expected Comparing prompt, got {:?}", prompt.state);
        };
        let prompt_id = prompt.prompt_id.clone();

        boxed(|| d2.device_link(DeviceLinkOp::ConfirmMatch))
            .await
            .unwrap();
        boxed(|| {
            d1.device_link(DeviceLinkOp::Link {
                prompt_id,
                choices: DeviceLinkChoices::new("Sibling"),
            })
        })
        .await
        .unwrap();

        deliver_new(d2, relay, d2_cursor).await;
        let joining = boxed(|| d2.device_link(DeviceLinkOp::Read)).await.unwrap();
        assert_eq!(joining.new_device, Some(NewDeviceLinkState::Joining));

        deliver_new(d1, relay, d1_cursor).await;
        let _ = boxed(|| d1.device_link(DeviceLinkOp::Read)).await.unwrap();

        deliver_new(d2, relay, d2_cursor).await;
        let linked = boxed(|| d2.device_link(DeviceLinkOp::Read)).await.unwrap();
        assert_eq!(linked.new_device, Some(NewDeviceLinkState::Linked));

        let mut linked_prompt = false;
        for _ in 0..8 {
            deliver_new(d1, relay, d1_cursor).await;
            if let Some(group) = d1.trusted_device_group().unwrap() {
                let advanced = boxed(|| d1.runtime.advance_convergence(&group))
                    .await
                    .unwrap();
                boxed(|| d1.observe_drained_session_events(&advanced))
                    .await
                    .unwrap();
            }
            let read = boxed(|| d1.device_link(DeviceLinkOp::Read)).await.unwrap();
            if read
                .prompt_for_slot(&d2_slot_hex)
                .is_some_and(|p| p.state == DeviceLinkPromptState::Linked)
            {
                linked_prompt = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(linked_prompt, "d1 device_link prompt must reach Linked");

        let dg = d1
            .trusted_device_group()
            .unwrap()
            .expect("d1 trusted device group");
        assert_eq!(d2.trusted_device_group().unwrap(), Some(dg.clone()));
        assert_eq!(
            d1.runtime.group_ciphersuite_id(&dg).unwrap(),
            expected_dg_suite
        );

        for _ in 0..4 {
            boxed(|| d2.run_due_maintenance()).await.unwrap();
            deliver_all(d1, relay).await;
            boxed(|| d1.sync()).await.unwrap();
            boxed(|| d1.run_due_maintenance()).await.unwrap();
            deliver_all(d2, relay).await;
            boxed(|| d2.sync()).await.unwrap();
        }
        let d2_slot: cgka_traits::app_components::DeviceSlotId =
            hex::decode(&d2_slot_hex).unwrap().try_into().unwrap();
        let stock = d1_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .received_private_key_packages_from(&hex::encode(d2_slot), unix_now_seconds())
            .unwrap();
        assert!(
            stock.iter().any(|record| {
                marmot_session::private_key_package_ciphersuite_id(&record.key_package)
                    == Some(expected_dg_suite)
            }),
            "d1 must hold received private sibling KeyPackage stock from d2 in suite {expected_dg_suite}"
        );
        dg
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_creator_with_classical_linked_sibling_falls_back_to_classical_and_includes_sibling()
    {
        let dirs: [tempfile::TempDir; 3] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
        let d1_home = AccountHome::open(dirs[0].path());
        let alice_id = d1_home.create_account("alice").unwrap().account_id_hex;
        let secret = d1_home
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        AccountHome::open(dirs[1].path())
            .import_account("alice", &secret)
            .unwrap();
        let bob = AccountHome::open(dirs[2].path())
            .create_account("bob")
            .unwrap();

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let blossom = super::pq_suite_selection::MiniBlossomServer::start();
        let deployment = MarmotDeployment {
            new_group_media_endpoints: vec![blossom.base_url.clone()],
            ..MarmotDeployment::white_noise()
        };
        let pq_cfg = MarmotAppConfig::white_noise()
            .with_deployment(deployment)
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_allow_loopback_blob_endpoints(true)
            .with_device_groups(true)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);
        // Classical pin: the classical linked sibling this test is about.
        let classical_cfg = MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]);

        // d1 founds the classical device group before it enables
        // post-quantum: a post-quantum device founds none (mdk#4237).
        let d1_app = MarmotApp::with_relay_and_config(
            dirs[0].path(),
            "wss://relay.example",
            pq_cfg
                .clone()
                .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]),
        )
        .with_test_relay_client(relay.clone());
        let d2_app =
            MarmotApp::with_relay_and_config(dirs[1].path(), "wss://relay.example", classical_cfg)
                .with_test_relay_client(relay.clone());
        let bob_app =
            MarmotApp::with_relay_and_config(dirs[2].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&d1_app, &alice_id, "wss://relay.example");
        remember_test_member_inbox(&d2_app, &alice_id, "wss://relay.example");
        remember_test_member_inbox(&d1_app, &bob.account_id_hex, "wss://relay.example");

        let mut d1 = boxed(|| d1_app.client("alice")).await.unwrap();
        let mut d2 = boxed(|| d2_app.client("alice")).await.unwrap();
        let mut bob_c = boxed(|| bob_app.client("bob")).await.unwrap();
        boxed(|| bob_c.run_due_maintenance()).await.unwrap();

        pair_and_stock_linked_devices(
            &relay,
            &d1_app,
            &mut d1,
            &d2_app,
            &mut d2,
            DEFAULT_CIPHERSUITE_ID,
        )
        .await;
        drop(d1);
        drop(d1_app);
        let d1_app =
            MarmotApp::with_relay_and_config(dirs[0].path(), "wss://relay.example", pq_cfg)
                .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&d1_app, &alice_id, "wss://relay.example");
        remember_test_member_inbox(&d1_app, &bob.account_id_hex, "wss://relay.example");
        let mut d1 = boxed(|| d1_app.client("alice")).await.unwrap();

        let bob_members = [bob.account_id_hex.as_str()];
        let chat = boxed(|| d1.create_group("with classical sibling", &bob_members))
            .await
            .unwrap()
            .operation
            .expect("chat created");
        assert_eq!(
            d1.runtime.group_ciphersuite_id(&chat).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );
        assert_eq!(
            d1.runtime.members(&chat).unwrap().len(),
            3,
            "founding chat must include creator d1, bob, and classical linked sibling d2"
        );
        deliver_all(&mut d2, &relay).await;
        boxed(|| d2.run_due_maintenance()).await.unwrap();
        deliver_all(&mut bob_c, &relay).await;
        boxed(|| bob_c.sync()).await.unwrap();
        assert_eq!(
            d2.runtime.group_ciphersuite_id(&chat).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );
        assert_eq!(
            bob_c.runtime.group_ciphersuite_id(&chat).unwrap(),
            DEFAULT_CIPHERSUITE_ID
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_creator_with_pq_linked_sibling_creates_pq_group_and_includes_sibling() {
        let dirs: [tempfile::TempDir; 3] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
        let d1_home = AccountHome::open(dirs[0].path());
        let alice_id = d1_home.create_account("alice").unwrap().account_id_hex;
        let secret = d1_home
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        AccountHome::open(dirs[1].path())
            .import_account("alice", &secret)
            .unwrap();
        let bob = AccountHome::open(dirs[2].path())
            .create_account("bob")
            .unwrap();

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let blossom = super::pq_suite_selection::MiniBlossomServer::start();
        let deployment = MarmotDeployment {
            new_group_media_endpoints: vec![blossom.base_url.clone()],
            ..MarmotDeployment::white_noise()
        };
        let pq_cfg = MarmotAppConfig::white_noise()
            .with_deployment(deployment)
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_allow_loopback_blob_endpoints(true)
            .with_device_groups(true)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_128_ID]);

        let d1_app =
            MarmotApp::with_relay_and_config(dirs[0].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        let d2_app =
            MarmotApp::with_relay_and_config(dirs[1].path(), "wss://relay.example", pq_cfg.clone())
                .with_test_relay_client(relay.clone());
        let bob_app =
            MarmotApp::with_relay_and_config(dirs[2].path(), "wss://relay.example", pq_cfg)
                .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&d1_app, &alice_id, "wss://relay.example");
        remember_test_member_inbox(&d2_app, &alice_id, "wss://relay.example");
        remember_test_member_inbox(&d1_app, &bob.account_id_hex, "wss://relay.example");

        let mut d1 = boxed(|| d1_app.client("alice")).await.unwrap();
        let mut d2 = boxed(|| d2_app.client("alice")).await.unwrap();
        let mut bob_c = boxed(|| bob_app.client("bob")).await.unwrap();
        boxed(|| bob_c.run_due_maintenance()).await.unwrap();

        pair_and_stock_linked_devices(&relay, &d1_app, &mut d1, &d2_app, &mut d2, PQ_128_ID).await;

        let bob_members = [bob.account_id_hex.as_str()];
        let chat = boxed(|| d1.create_group("with pq sibling", &bob_members))
            .await
            .unwrap()
            .operation
            .expect("pq sibling chat created");
        assert_eq!(d1.runtime.group_ciphersuite_id(&chat).unwrap(), PQ_128_ID);
        assert_eq!(
            d1.runtime.members(&chat).unwrap().len(),
            3,
            "founding PQ chat must include creator d1, bob, and PQ linked sibling d2"
        );
        deliver_all(&mut d2, &relay).await;
        boxed(|| d2.run_due_maintenance()).await.unwrap();
        let _ = boxed(|| d2.drive_ratchet_tree_fetches_for_test()).await;
        deliver_all(&mut bob_c, &relay).await;
        let _ = boxed(|| bob_c.drive_ratchet_tree_fetches_for_test()).await;
        boxed(|| bob_c.sync()).await.unwrap();
        assert_eq!(d2.runtime.group_ciphersuite_id(&chat).unwrap(), PQ_128_ID);
        assert_eq!(
            bob_c.runtime.group_ciphersuite_id(&chat).unwrap(),
            PQ_128_ID
        );
    }
}

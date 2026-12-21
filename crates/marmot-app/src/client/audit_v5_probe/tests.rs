use super::*;
use crate::{AppClient, AuditLogSettings, MarmotApp, MarmotAppConfig};
use cgka_traits::transport::EncryptedPayload;
use cgka_traits::{GroupId, MessageId, SystemWallClock, WelcomeMetadata};
use cgka_traits::{group::ProtocolProfile, storage::GroupStorage};
use marmot_account::AccountHome;
use nostr_sdk::local_relay::LocalRelay;
use std::{path::Path, time::Duration};

#[derive(Debug, Default)]
struct DecryptGate {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[derive(Debug)]
struct OnceSigner {
    keys: nostr::prelude::Keys,
    consumed: Arc<Mutex<HashSet<String>>>,
    denied: Arc<std::sync::atomic::AtomicBool>,
    gate: Arc<Mutex<Option<Arc<DecryptGate>>>>,
}

impl transport_nostr_peeler::MarmotNostrSigner for OnceSigner {
    fn get_public_key(
        &self,
    ) -> transport_nostr_peeler::SignerFuture<
        '_,
        Result<nostr::prelude::PublicKey, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::get_public_key(&self.keys)
    }

    fn sign_event(
        &self,
        unsigned: nostr::prelude::UnsignedEvent,
    ) -> transport_nostr_peeler::SignerFuture<
        '_,
        Result<nostr::prelude::Event, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::sign_event(&self.keys, unsigned)
    }

    fn nip04_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip04_encrypt(&self.keys, public_key, content)
    }

    fn nip04_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip04_decrypt(&self.keys, public_key, payload)
    }

    fn nip44_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        transport_nostr_peeler::MarmotNostrSigner::nip44_encrypt(&self.keys, public_key, content)
    }

    fn nip44_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> transport_nostr_peeler::SignerFuture<
        'a,
        Result<String, transport_nostr_peeler::MarmotSignerError>,
    > {
        // An external signer may issue a one-use decryption grant per layer.
        // Trial classification must not spend the grant before actual admission.
        if !self.consumed.lock().unwrap().insert(payload.to_owned()) {
            self.denied.store(true, std::sync::atomic::Ordering::SeqCst);
            return Box::pin(async { Err("decryption grant already consumed".into()) });
        }
        let gate = self.gate.lock().unwrap().take();
        Box::pin(async move {
            let plaintext = transport_nostr_peeler::MarmotNostrSigner::nip44_decrypt(
                &self.keys, public_key, payload,
            )
            .await?;
            if let Some(gate) = gate {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
            Ok(plaintext)
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_inbox_demux() {
    use cgka_traits::{GroupId, GroupRecoveryBody, GroupRecoveryMessage, PeeledContent};
    use nostr::prelude::Keys;
    let sender = Keys::generate();
    let recipient = Keys::generate();
    let store = storage_sqlite::SqliteAccountStorage::in_memory().unwrap();
    let storage = store.app_storage();
    storage
        .adopt_block_list(
            &storage_sqlite::StoredBlockList {
                event_id: "policy".into(),
                event_created_at: 1,
                ..Default::default()
            },
            &[(sender.public_key().to_hex(), true)],
            1,
            "local",
            &|_, _| false,
        )
        .unwrap();
    let clock = Arc::new(SystemWallClock);
    let from = NostrInboxSealer::new(Arc::new(sender.clone()), clock.clone());
    let target = MemberId::new(recipient.public_key().to_bytes().to_vec());
    let sealer = ProbeSealer {
        inner: NostrInboxSealer::new(
            Arc::new(OnceSigner {
                keys: recipient,
                consumed: Arc::new(Mutex::new(HashSet::new())),
                denied: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                gate: Arc::default(),
            }),
            clock,
        ),
        slot: Arc::new(Mutex::new(PeelSlot::default())),
        storage: storage.clone(),
        account_storage: None,
        pairing: None,
    };
    let welcome = from
        .seal_welcome(&OutboundWelcome {
            local_id: MessageId::new(Vec::new()),
            recipient: target.clone(),
            payload: EncryptedPayload {
                ciphertext: b"blocked invitation".to_vec(),
                aad: Vec::new(),
            },
            metadata: Some(WelcomeMetadata::published(
                MessageId::new(vec![4; 32]),
                vec!["wss://relay.example".into()],
            )),
        })
        .await
        .unwrap();
    assert!(
        sealer.unseal(&welcome).await.is_err(),
        "blocked invitation cannot reach MLS admission"
    );
    assert!(
        storage
            .is_blocked_welcome_dismissed(&hex::encode(welcome.id.as_slice()))
            .unwrap()
    );
    let control = GroupRecoveryMessage {
        group_id: GroupId::new(vec![7; 16]),
        request_id: [8; 32],
        expires_at: 2_000_000_000,
        body: GroupRecoveryBody::Request {
            device_key_hash: [9; 32],
        },
    };
    let wrapped = from.seal_group_recovery(&control, &target).await.unwrap();
    let id: [u8; 32] = wrapped.id.as_slice().try_into().unwrap();
    sealer.slot.lock().unwrap().arm(
        &wrapped,
        (
            "33".repeat(16).try_into().unwrap(),
            NostrEventRef::from_validated_event_id(&id),
        ),
    );
    let peeled = sealer.unseal(&wrapped).await.unwrap();
    let PeeledContent::GroupRecovery { recovery } = peeled.content else {
        panic!("control must not become a Welcome");
    };
    assert_eq!(recovery.message, control);
    assert_eq!(recovery.sender.as_slice(), sender.public_key().as_bytes());
    assert!(
        !storage
            .is_blocked_welcome_dismissed(&hex::encode(wrapped.id.as_slice()))
            .unwrap()
    );
    let (is_recovery, completion) = sealer.slot.lock().unwrap().take();
    assert!(is_recovery);
    assert!(
        completion.is_none(),
        "control has no Welcome provenance or unwrap row"
    );
}

impl marmot_session::AccountIdentityProofSigner for OnceSigner {
    fn sign_account_identity_proof(
        &self,
        request: &marmot_session::AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        use nostr::prelude::FinalizeEvent;
        let event = request.proof_event().and_then(|event| {
            event
                .finalize(&self.keys)
                .map_err(|error| error.to_string())
        })?;
        request.signature_from_signed_event(event)
    }
}

impl marmot_session::AccountIdentityProofV3ClassicalSigner for OnceSigner {
    fn sign_account_identity_proof_v3(
        &self,
        request: &marmot_session::AccountIdentityProofV3Request,
    ) -> Result<[u8; 64], String> {
        use nostr::prelude::FinalizeEvent;
        let event = request.proof_event().and_then(|event| {
            event
                .finalize(&self.keys)
                .map_err(|error| error.to_string())
        })?;
        request.signature_from_signed_event(event)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_inbox_single_unseal() {
    tokio::time::timeout(Duration::from_secs(60), async {
        use cgka_traits::{GroupRecoveryBody, GroupRecoveryMessage};
        use nostr::prelude::Keys;
        let relay = crate::tests::limited_relay::app_relay().await;
        let url = relay.url().await.to_string();
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        let alice_account = AccountHome::open(alice_dir.path())
            .create_account("alice")
            .unwrap();
        let bob_keys = Keys::generate();
        let bob_account = AccountHome::open(bob_dir.path())
            .add_external_signer_account(&bob_keys.public_key().to_hex())
            .unwrap();
        let alice_app = app(alice_dir.path(), &url);
        let bob_app = app(bob_dir.path(), &url);
        let consumed = Arc::new(Mutex::new(HashSet::new()));
        let denied = Arc::new(std::sync::atomic::AtomicBool::new(false));
        bob_app
            .register_external_signer(
                &bob_account.account_id_hex,
                OnceSigner {
                    keys: bob_keys,
                    consumed: consumed.clone(),
                    denied: denied.clone(),
                    gate: Arc::default(),
                },
            )
            .await
            .unwrap();
        let mut alice = alice_app.client("alice").await.unwrap();
        let mut bob = bob_app.client(&bob_account.account_id_hex).await.unwrap();
        bob.publish_key_package().await.unwrap();
        let storage = bob_app
            .account_storage(&bob_account.label)
            .unwrap()
            .app_storage();
        storage
            .adopt_block_list(
                &storage_sqlite::StoredBlockList {
                    event_id: "policy".into(),
                    event_created_at: 1,
                    ..Default::default()
                },
                &[(alice_account.account_id_hex.clone(), true)],
                1,
                &bob_account.label,
                &|_, _| false,
            )
            .unwrap();
        alice
            .create_group_with_initial_source_and_optional_telemetry(
                "blocked invitation",
                &[&bob_account.account_id_hex],
                crate::AppCreateGroupOptions::default(),
                None,
                None,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let retained = alice.runtime.outstanding_welcome_deliveries().unwrap();
        assert_eq!(retained.len(), 1);
        let welcome_id = hex::encode(retained[0].1.id.as_slice());
        let mut deliveries = bob
            .adapter
            .recovered_deliveries(transport_nostr_adapter::NostrRelayEvent {
                endpoint: url.clone().into(),
                subscription_id: None,
                event: NostrTransportEvent::from_transport_message(&retained[0].1).unwrap(),
            })
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        bob.relay_plane
            .route_account_delivery_for_test(deliveries.remove(0));
        bob.sync().await.unwrap();
        assert!(
            storage.is_blocked_welcome_dismissed(&welcome_id).unwrap(),
            "the real blocked invitation was authenticated and dismissed"
        );
        assert!(bob_app.groups(&bob_account.label).unwrap().is_empty());

        let sender = alice_app
            .account_signer_for_summary(&alice_account)
            .unwrap()
            .as_nostr_signer();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let control = GroupRecoveryMessage {
            group_id: GroupId::new(vec![7; 16]),
            request_id: [8; 32],
            expires_at: now + 60,
            body: GroupRecoveryBody::Request {
                device_key_hash: [9; 32],
            },
        };
        let wrapped = NostrInboxSealer::new(sender, Arc::new(SystemWallClock))
            .seal_group_recovery(
                &control,
                &MemberId::new(hex::decode(&bob_account.account_id_hex).unwrap()),
            )
            .await
            .unwrap();
        let event = NostrTransportEvent::from_transport_message(&wrapped).unwrap();
        let outer_ciphertext = event.content.clone();
        let mut deliveries = bob
            .adapter
            .recovered_deliveries(transport_nostr_adapter::NostrRelayEvent {
                endpoint: url.clone().into(),
                subscription_id: None,
                event,
            })
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        bob.relay_plane
            .route_account_delivery_for_test(deliveries.remove(0));
        bob.sync().await.unwrap();
        assert!(
            consumed.lock().unwrap().contains(&outer_ciphertext),
            "the account signer consumed the recovery envelope's decryption grant"
        );
        assert!(
            !denied.load(std::sync::atomic::Ordering::SeqCst),
            "inner dispatch must not request a second grant for either encrypted layer"
        );
        assert!(
            !storage
                .is_blocked_welcome_dismissed(&hex::encode(wrapped.id.as_slice()))
                .unwrap()
        );
        assert!(bob_app.groups(&bob_account.label).unwrap().is_empty());
        assert!(bob_app.messages(&bob_account.label).unwrap().is_empty());
    })
    .await
    .expect("bounded real app inbox scenario");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn welcome_policy_single_unseal() {
    tokio::time::timeout(Duration::from_secs(60), async {
        use nostr::prelude::Keys;
        let relay = crate::tests::limited_relay::app_relay().await;
        let url = relay.url().await.to_string();
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        let alice_account = AccountHome::open(alice_dir.path())
            .create_account("alice")
            .unwrap();
        let bob_keys = Keys::generate();
        let bob_account = AccountHome::open(bob_dir.path())
            .add_external_signer_account(&bob_keys.public_key().to_hex())
            .unwrap();
        let alice_app = app(alice_dir.path(), &url);
        let bob_app = app(bob_dir.path(), &url);
        #[cfg(feature = "product-analytics-export")]
        let bob_app = {
            let mut bob_app = bob_app;
            bob_app.inner_mut().product_analytics = marmot_observability::test_product_collector();
            bob_app.set_usage_diagnostics_consent(true).unwrap();
            bob_app
        };
        let consumed = Arc::new(Mutex::new(HashSet::new()));
        let denied = Arc::new(std::sync::atomic::AtomicBool::new(false));
        bob_app
            .register_external_signer(
                &bob_account.account_id_hex,
                OnceSigner {
                    keys: bob_keys,
                    consumed: consumed.clone(),
                    denied: denied.clone(),
                    gate: Arc::default(),
                },
            )
            .await
            .unwrap();
        let mut alice = alice_app.client("alice").await.unwrap();
        let mut bob = bob_app.client(&bob_account.account_id_hex).await.unwrap();
        bob.publish_key_package().await.unwrap();
        let storage = bob_app
            .account_storage(&bob_account.label)
            .unwrap()
            .app_storage();
        let unrelated = Keys::generate().public_key().to_hex();

        for (revision, blocked) in [(1, false), (2, true)] {
            storage
                .adopt_block_list(
                    &storage_sqlite::StoredBlockList {
                        event_id: format!("policy-{revision}"),
                        event_created_at: revision,
                        ..Default::default()
                    },
                    &[(
                        if blocked {
                            alice_account.account_id_hex.clone()
                        } else {
                            unrelated.clone()
                        },
                        true,
                    )],
                    i64::try_from(revision).unwrap(),
                    &bob_account.label,
                    &|_, _| false,
                )
                .unwrap();
            let group = alice
                .create_group_with_initial_source_and_optional_telemetry(
                    "single-unseal invitation",
                    &[&bob_account.account_id_hex],
                    crate::AppCreateGroupOptions::default(),
                    None,
                    None,
                )
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members")
                .group_id;
            let retained = alice.runtime.outstanding_welcome_deliveries().unwrap();
            let welcome = &retained
                .iter()
                .find(|(stored_group, _)| stored_group == &group)
                .unwrap()
                .1;
            let event = NostrTransportEvent::from_transport_message(welcome).unwrap();
            let outer_ciphertext = event.content.clone();
            let mut deliveries = bob
                .adapter
                .recovered_deliveries(transport_nostr_adapter::NostrRelayEvent {
                    endpoint: url.clone().into(),
                    subscription_id: None,
                    event,
                })
                .await
                .unwrap();
            assert_eq!(deliveries.len(), 1);
            bob.relay_plane
                .route_account_delivery_for_test(deliveries.remove(0));
            let summary = bob.sync().await.unwrap();
            assert!(consumed.lock().unwrap().contains(&outer_ciphertext));
            assert!(
                !denied.load(std::sync::atomic::Ordering::SeqCst),
                "invitation policy and MLS admission must share each layer's decryption grant"
            );
            assert_eq!(
                storage
                    .is_blocked_welcome_dismissed(&hex::encode(welcome.id.as_slice()))
                    .unwrap(),
                blocked
            );
            let projected = bob_app
                .group(&bob_account.label, &hex::encode(group.as_slice()))
                .unwrap();
            if blocked {
                assert!(!summary.joined_groups.contains(&group));
                assert!(projected.is_none());
                assert!(bob.runtime.group_record(&group).is_err());
            } else {
                assert!(summary.joined_groups.contains(&group));
                #[cfg(feature = "product-analytics-export")]
                {
                    let payloads = bob_app.inner.product_analytics.test_payloads();
                    let outcomes = payloads
                        .iter()
                        .filter(|event| {
                            event["eventName"] == "mdk_welcome_summary"
                                && event["props"]["operation"] == "process"
                                && event["props"]["unit"] == "attempt"
                        })
                        .map(|event| event["props"]["outcome"].as_str().unwrap())
                        .collect::<std::collections::BTreeSet<_>>();
                    assert_eq!(outcomes, std::collections::BTreeSet::from(["success"]));
                }
                assert!(projected.unwrap().pending_confirmation);
                assert_eq!(bob.runtime.group_record(&group).unwrap().members.len(), 2);
                bob.accept_group_invite(&group).unwrap();
                assert!(
                    !bob_app
                        .group(&bob_account.label, &hex::encode(group.as_slice()))
                        .unwrap()
                        .unwrap()
                        .pending_confirmation
                );
            }
        }
    })
    .await
    .expect("bounded single-unseal Welcome scenario");
}

#[cfg(feature = "test-policy-overrides")]
mod rejoin_policy {
    use super::*;
    use cgka_traits::engine::SendIntent;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Kind, Tag};

    #[derive(Clone, Copy)]
    enum RejoinPath {
        Confirm,
        TrustedRemoval,
    }

    async fn evolve(
        client: &mut AppClient,
        intent: SendIntent,
    ) -> (TransportMessage, Vec<TransportMessage>) {
        let session = client.runtime.session_mut();
        let mut effects = session.send(intent).await.unwrap();
        let marmot_session::PublishWork::GroupEvolution {
            msg,
            welcomes,
            pending,
        } = effects.publish.remove(0)
        else {
            panic!("expected a real membership Commit");
        };
        let sealed = session.seal_welcomes(&welcomes).await.unwrap();
        session.bind_sealed_welcomes(&sealed, None).unwrap();
        session.confirm_published(pending).await.unwrap();
        (
            msg,
            sealed.into_iter().map(|welcome| welcome.message).collect(),
        )
    }

    async fn receive_welcome(client: &mut AppClient, message: &TransportMessage, url: &str) {
        let event = NostrTransportEvent::from_transport_message(message).unwrap();
        let mut deliveries = client
            .adapter
            .recovered_deliveries(transport_nostr_adapter::NostrRelayEvent {
                endpoint: url.to_owned().into(),
                subscription_id: None,
                event,
            })
            .await
            .unwrap();
        assert_eq!(deliveries.len(), 1);
        client
            .ingest_received_delivery(deliveries.remove(0))
            .await
            .unwrap();
    }

    async fn assert_rejoin_policy(path: RejoinPath) {
        tokio::time::timeout(Duration::from_secs(60), async {
            let relay = crate::tests::limited_relay::app_relay().await;
            let url = relay.url().await.to_string();
            let alice_dir = tempfile::tempdir().unwrap();
            let bob_dir = tempfile::tempdir().unwrap();
            let alice_account = AccountHome::open(alice_dir.path())
                .create_account("alice")
                .unwrap();
            let bob_keys = nostr::prelude::Keys::generate();
            let bob_account = AccountHome::open(bob_dir.path())
                .add_external_signer_account(&bob_keys.public_key().to_hex())
                .unwrap();
            let alice_app = app(alice_dir.path(), &url);
            let bob_app = app(bob_dir.path(), &url);
            let consumed = Arc::new(Mutex::new(HashSet::new()));
            let gate_slot = Arc::new(Mutex::new(None));
            let denied = Arc::new(std::sync::atomic::AtomicBool::new(false));
            bob_app
                .register_external_signer(
                    &bob_account.account_id_hex,
                    OnceSigner {
                        keys: bob_keys.clone(),
                        consumed: consumed.clone(),
                        denied: denied.clone(),
                        gate: gate_slot.clone(),
                    },
                )
                .await
                .unwrap();
            let mut alice = alice_app.client("alice").await.unwrap();
            let mut bob = bob_app.client(&bob_account.label).await.unwrap();
            bob.publish_key_package().await.unwrap();
            let group = alice
                .create_group_with_initial_source_and_optional_telemetry(
                    "policy-serialized rejoin",
                    &[&bob_account.account_id_hex],
                    crate::AppCreateGroupOptions::default(),
                    None,
                    None,
                )
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members")
                .group_id;
            let initial = alice.runtime.outstanding_welcome_deliveries().unwrap()[0]
                .1
                .clone();
            receive_welcome(&mut bob, &initial, &url).await;
            bob.accept_group_invite(&group).unwrap();
            let bob_id = bob.runtime.session().self_id();
            // Keep the real removal off the relay: the recipient still trusts
            // its old active branch when the encrypted replacement arrives.
            let (removal, _) = evolve(
                &mut alice,
                SendIntent::RemoveMembers {
                    group_id: group.clone(),
                    members: vec![bob_id],
                },
            )
            .await;
            bob.rotate_key_package().await.unwrap();
            let requirements = alice
                .runtime
                .invite_key_package_requirements(&group)
                .unwrap();
            let fresh = alice_app
                .directory()
                .resolve_compatible_member_key_packages(
                    vec![bob_account.account_id_hex.clone()],
                    &requirements,
                    nostr_directory::MemberResolutionPurpose::CommitFresh,
                    nostr_directory::MemberResolutionPolicy::Atomic,
                )
                .await
                .unwrap()
                .key_packages;
            let (_, mut welcomes) = evolve(
                &mut alice,
                SendIntent::Invite {
                    group_id: group.clone(),
                    key_packages: fresh,
                    initial_admins: vec![],
                },
            )
            .await;
            let welcome = welcomes.remove(0);
            receive_welcome(&mut bob, &welcome, &url).await;
            let mut offers = bob.runtime.pending_group_rejoins_for(&group).unwrap();
            assert_eq!(offers.len(), 1);
            let offer = offers.remove(0);
            assert_eq!(offer.message_id, welcome.id);
            let token = offer.rejoin.unwrap().local_state_token;
            if let RejoinPath::TrustedRemoval = path {
                bob.runtime.session_mut().ingest(removal).await.unwrap();
                while !bob.runtime.group_record(&group).unwrap().removed {
                    let effects = bob.runtime.advance_convergence(&group).await.unwrap();
                    bob.observe_drained_session_events(&effects).await.unwrap();
                    tokio::task::yield_now().await;
                }
            }
            let epoch = alice.runtime.group_record(&group).unwrap().epoch;
            let group_hex = hex::encode(group.as_slice());
            let welcome_hex = hex::encode(welcome.id.as_slice());
            assert_ne!(
                bob_app
                    .group(&bob_account.label, &group_hex)
                    .unwrap()
                    .unwrap()
                    .via_welcome_message_id_hex
                    .as_deref(),
                Some(welcome_hex.as_str())
            );
            // Rejoin legitimately unwraps this stored offer again. Give it a
            // fresh grant and pause an actual decrypt, not a mocked admission.
            consumed.lock().unwrap().clear();
            let gate = Arc::new(DecryptGate::default());
            *gate_slot.lock().unwrap() = Some(gate.clone());
            let mut admission = Box::pin(async {
                match path {
                    RejoinPath::Confirm => {
                        bob.confirm_group_rejoin(&welcome.id, &token).await.unwrap();
                    }
                    RejoinPath::TrustedRemoval => {
                        bob.recover_superseded_invites().await.unwrap();
                    }
                }
            });
            tokio::select! {
                _ = gate.entered.notified() => {}
                _ = &mut admission => panic!("rejoin must reach the signer gate"),
            }
            let runtime = bob_app.runtime();
            let remote = EventBuilder::new(Kind::MuteList, "")
                .tags([Tag::parse(["p", &alice_account.account_id_hex]).unwrap()])
                .finalize(&bob_keys)
                .unwrap();
            let block_app = bob_app.clone();
            let block_label = bob_account.label.clone();
            let target = alice_account.account_id_hex.clone();
            let started = Arc::new(tokio::sync::Notify::new());
            let block_started = started.clone();
            let mut block = tokio::spawn(async move {
                block_started.notify_one();
                match path {
                    RejoinPath::Confirm => {
                        block_app
                            .runtime()
                            .block_user(&block_label, &target)
                            .await
                            .unwrap();
                    }
                    RejoinPath::TrustedRemoval => {
                        block_app
                            .ingest_block_list_event(
                                NostrTransportEvent::from_nostr_event(&remote).unwrap(),
                            )
                            .await
                            .unwrap();
                    }
                }
                // The competing writer must observe the replacement already
                // projected, not merely joined in the engine.
                let projected = block_app.group(&block_label, &group_hex).unwrap().unwrap();
                assert_eq!(
                    projected.via_welcome_message_id_hex.as_deref(),
                    Some(welcome_hex.as_str())
                );
                assert_eq!(projected.nostr_routing_last_epoch, epoch.0);
            });
            started.notified().await;
            assert!(
                tokio::time::timeout(Duration::from_secs(1), &mut block)
                    .await
                    .is_err(),
                "a block update committed while rejoin admission was paused"
            );
            assert!(
                !runtime
                    .is_user_blocked(&bob_account.label, &alice_account.account_id_hex)
                    .unwrap()
            );
            gate.release.notify_one();
            let ((), blocked) = tokio::join!(admission, block);
            blocked.unwrap();
            assert!(
                runtime
                    .is_user_blocked(&bob_account.label, &alice_account.account_id_hex)
                    .unwrap()
            );
            assert_eq!(bob.runtime.group_record(&group).unwrap().epoch, epoch);
            assert!(
                bob.runtime
                    .pending_group_rejoins_for(&group)
                    .unwrap()
                    .is_empty()
            );
            assert!(!denied.load(std::sync::atomic::Ordering::SeqCst));
        })
        .await
        .expect("bounded concurrent block/rejoin scenario");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejoin_confirm_blocks_update() {
        assert_rejoin_policy(RejoinPath::Confirm).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejoin_retry_blocks_update() {
        assert_rejoin_policy(RejoinPath::TrustedRemoval).await;
    }
}

fn actual_v5_rows(app: &MarmotApp, account: &str) -> Vec<Record> {
    actual_v5_lines(app, account)
        .iter()
        .map(|line| Record::from_json(line.as_bytes()).unwrap())
        .collect()
}

/// The account's v5 log lines, checked as [`actual_v5_rows`] checks them.
fn actual_v5_lines(app: &MarmotApp, account: &str) -> Vec<String> {
    let dir = app.account_dir(account);
    let paths = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("-v5.jsonl")
        })
        .collect::<Vec<_>>();
    assert_eq!(paths.len(), 1, "one active v5 recorder per account");
    let body = std::fs::read_to_string(&paths[0]).unwrap();
    assert!(body.len() < 256 * 1024, "bounded local scenario volume");
    assert!(!body.contains("wss://"));
    assert!(!body.contains("synthetic private group title"));
    body.lines()
        .map(|line| {
            assert!(line.len() < 65_535);
            line.to_owned()
        })
        .collect()
}

fn probe_with_ids(source: u8, session: u8) -> WelcomeProbe {
    // Explicit synthetic source/build metadata, not an assertion of production
    // identity persistence or artifact provenance. All event facts come from
    // the instrumented app path below, not from hand-built event fixtures.
    WelcomeProbe::new(
        format!("{source:02x}").repeat(16).try_into().unwrap(),
        format!("{session:02x}").repeat(16).try_into().unwrap(),
        Producer {
            mdk_revision: Some("00".repeat(20).try_into().unwrap()),
            build_profile: BuildProfile::Debug,
            platform: Platform::Other,
            host_build: Some("unit-test-probe".to_owned().try_into().unwrap()),
        },
    )
}

fn probe() -> WelcomeProbe {
    probe_with_ids(0x11, 0x22)
}

fn app(path: &Path, relay: &str) -> MarmotApp {
    let app = MarmotApp::with_relay_and_config(
        path,
        relay.to_owned(),
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    // Enable the same v5 recorder used by the live app path.
    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    app
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opened_inventory_selects_current_groups_before_the_64_group_cap() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let mut client = app.client("alice").await.unwrap();
    let mut ids = Vec::new();
    for index in 0..65 {
        ids.push(
            client
                .create_group(&format!("mixed profile group {index}"), &[])
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members"),
        );
    }
    ids.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let current_id = ids.pop().unwrap();
    let storage = app.account_storage("alice").unwrap();
    for id in ids {
        let mut group = storage.get_group(&id).unwrap();
        group.protocol_profile = ProtocolProfile::Legacy;
        storage.put_group(&group).unwrap();
    }

    app.set_audit_log_settings(AuditLogSettings { enabled: true })
        .unwrap();
    client.set_audit_recording(true);
    drop(client);
    let rows = actual_v5_rows(&app, "alice");
    let inventory = rows
        .iter()
        .find_map(|row| match &row.fields().event {
            Event::GroupBaselineInventory(event)
                if event.reason == BaselineReason::AuditEnabled =>
            {
                Some(event)
            }
            _ => None,
        })
        .expect("audit enable inventory");
    assert_eq!(inventory.eligible_group_count, Some(1));
    assert_eq!(inventory.selected_group_count, Some(1));
    assert_eq!(inventory.omitted_by_limit_count, Some(0));
    assert_eq!(inventory.failed_read_count, Some(0));
    let selected = rows
        .iter()
        .filter(|row| {
            matches!(
                &row.fields().event,
                Event::GroupBaseline(event) if event.reason == BaselineReason::AuditEnabled
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(selected.len(), 1);
    assert_eq!(
        selected[0].fields().group_ref.as_ref(),
        Some(&GroupRef::from_group_id(current_id.as_slice()).unwrap())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn normal_opt_in_records_real_welcome_and_operational_v5_rows() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let relay = crate::tests::limited_relay::app_relay().await;
        let relay_url = relay.url().await.to_string();
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        AccountHome::open(alice_dir.path())
            .create_account("alice")
            .unwrap();
        let bob_id = AccountHome::open(bob_dir.path())
            .create_account("bob")
            .unwrap()
            .account_id_hex;
        let alice_app = app(alice_dir.path(), &relay_url);
        let bob_app = app(bob_dir.path(), &relay_url);
        let mut alice = alice_app.client("alice").await.unwrap();
        let mut bob = bob_app.client("bob").await.unwrap();
        bob.publish_key_package().await.unwrap();
        let group = alice
            .create_group_with_initial_source_and_optional_telemetry(
                "synthetic private group title",
                &[&bob_id],
                crate::AppCreateGroupOptions::default(),
                None,
                None,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
            .group_id;
        let retained = alice.runtime.outstanding_welcome_deliveries().unwrap();
        assert_eq!(retained.len(), 1);
        let outer_id = <[u8; 32]>::try_from(retained[0].1.id.as_slice()).unwrap();
        let _ = alice.drive_unpublished_welcome_delivery(None).await;
        assert!(
            alice
                .runtime
                .outstanding_welcome_deliveries()
                .unwrap()
                .is_empty()
        );
        assert!(bob.sync().await.unwrap().joined_groups.contains(&group));
        assert_eq!(bob.runtime.group_record(&group).unwrap().members.len(), 2);
        alice
            .send(&group, b"private audit integration message")
            .await
            .unwrap();

        let sender = actual_v5_rows(&alice_app, "alice");
        let recipient = actual_v5_rows(&bob_app, "bob");
        for rows in [&sender, &recipient] {
            let mut bytes_by_kind = std::collections::BTreeMap::<String, usize>::new();
            for row in rows {
                let kind = serde_json::to_value(&row.fields().event).unwrap()["type"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                *bytes_by_kind.entry(kind).or_default() += row.to_json().unwrap().len();
            }
            assert!(bytes_by_kind.values().all(|bytes| *bytes < 64 * 1024));
            let body = rows
                .iter()
                .flat_map(|row| row.to_json().unwrap())
                .collect::<Vec<_>>();
            let text = String::from_utf8(body).unwrap();
            assert!(!text.contains(&bob_id));
            assert!(!text.contains(&hex::encode(group.as_slice())));
            assert!(!text.contains(&hex::encode(outer_id)));
            assert!(!text.contains("private audit integration message"));
        }
        let sender_types = sender
            .iter()
            .map(|row| {
                serde_json::to_value(&row.fields().event).unwrap()["type"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect::<std::collections::BTreeSet<_>>();
        let recipient_types = recipient
            .iter()
            .map(|row| {
                serde_json::to_value(&row.fields().event).unwrap()["type"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect::<std::collections::BTreeSet<_>>();
        for kind in [
            "welcome_prepared",
            "welcome_publish_started",
            "welcome_publish_finished",
            "group_baseline",
            "publish_outcome",
        ] {
            assert!(
                sender_types.contains(kind),
                "missing sender {kind}: {sender_types:?}"
            );
        }
        for kind in [
            "welcome_observed",
            "welcome_unwrapped",
            "welcome_join_finished",
            "app_group_update_finished",
            "group_baseline",
        ] {
            assert!(
                recipient_types.contains(kind),
                "missing recipient {kind}: {recipient_types:?}"
            );
        }
        let outer = NostrEventRef::from_validated_event_id(&outer_id);
        let prepared = sender
            .iter()
            .find_map(|row| match &row.fields().event {
                Event::WelcomePrepared(event) => Some(event),
                _ => None,
            })
            .unwrap();
        let published = sender
            .iter()
            .find_map(|row| match &row.fields().event {
                Event::WelcomePublishFinished(event) => Some(event),
                _ => None,
            })
            .unwrap();
        let observed = recipient
            .iter()
            .find_map(|row| match &row.fields().event {
                Event::WelcomeObserved(event) => Some(event),
                _ => None,
            })
            .unwrap();
        assert_eq!(prepared.outer_event_ref.as_ref(), Some(&outer));
        assert_eq!(published.outer_event_ref, outer);
        assert_eq!(observed.outer_event_ref, outer);
        assert_eq!(published.policy, Policy::Met);
        // The pass that met the policy completed the Welcome.
        assert_eq!(published.retained_state, RetainedState::Completed);
        assert_eq!(
            prepared.op_id,
            sender
                .iter()
                .find_map(|row| match &row.fields().event {
                    Event::WelcomePublishStarted(event) => Some(event.op_id.clone()),
                    _ => None,
                })
                .unwrap()
        );
        assert_ne!(
            sender[0].fields().source_ref,
            recipient[0].fields().source_ref
        );
        assert_ne!(
            sender[0].fields().session_id,
            recipient[0].fields().session_id
        );
        drop(alice);
        let reopened = alice_app.client("alice").await.unwrap();
        assert_eq!(
            reopened.runtime.group_record(&group).unwrap().members.len(),
            2
        );
        assert!(
            actual_v5_rows(&alice_app, "alice")
                .iter()
                .any(|row| matches!(
                    &row.fields().event,
                    Event::GroupBaseline(baseline) if baseline.reason == BaselineReason::Opened
                ))
        );
    })
    .await
    .expect("bounded live v5 scenario");
}

/// An invite into an existing group leaves the sender the same linked chain
/// a founding create does: `welcome_prepared` in invite mode on the Add
/// commit, the Welcome's size, then publish started and finished, all on the
/// outer event the invitee observes, and its generic publish rows name the
/// group. Without it, a missing invite has no sender evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_into_existing_group_records_prepared_and_publish_rows() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let relay = crate::tests::limited_relay::app_relay().await;
        let relay_url = relay.url().await.to_string();
        let alice_dir = tempfile::tempdir().unwrap();
        let carol_dir = tempfile::tempdir().unwrap();
        AccountHome::open(alice_dir.path())
            .create_account("alice")
            .unwrap();
        let carol_id = AccountHome::open(carol_dir.path())
            .create_account("carol")
            .unwrap()
            .account_id_hex;
        let alice_app = app(alice_dir.path(), &relay_url);
        let carol_app = app(carol_dir.path(), &relay_url);
        let mut alice = alice_app.client("alice").await.unwrap();
        let mut carol = carol_app.client("carol").await.unwrap();
        let group = alice
            .create_group("synthetic private group title", &[])
            .await
            .unwrap()
            .operation
            .expect("a group with only its founder");
        carol.publish_key_package().await.unwrap();
        alice.invite_members(&group, &[&carol_id]).await.unwrap();
        assert!(carol.sync().await.unwrap().joined_groups.contains(&group));

        let observed = actual_v5_rows(&carol_app, "carol")
            .iter()
            .find_map(|row| match &row.fields().event {
                Event::WelcomeObserved(event) => Some(event.outer_event_ref.clone()),
                _ => None,
            })
            .expect("the invitee observed the Welcome");
        let sender = actual_v5_rows(&alice_app, "alice");
        let group_ref = GroupRef::from_group_id(group.as_slice()).unwrap();
        let prepared = sender
            .iter()
            .find_map(|row| match &row.fields().event {
                Event::WelcomePrepared(event) if event.mode == Mode::Invite => {
                    assert_eq!(row.fields().group_ref.as_ref(), Some(&group_ref));
                    Some(event)
                }
                _ => None,
            })
            .expect("an invite-mode welcome_prepared row");
        assert!(matches!(prepared.basis, Basis::Commit { .. }));
        assert_eq!(prepared.construction, Construction::Constructed);
        assert!(prepared.key_package_event_ref.is_some());
        assert_eq!(prepared.outer_event_ref.as_ref(), Some(&observed));
        let started = sender
            .iter()
            .find_map(|row| match &row.fields().event {
                Event::WelcomePublishStarted(event) if event.outer_event_ref == observed => {
                    Some(event)
                }
                _ => None,
            })
            .expect("a welcome_publish_started row for the invite");
        assert_eq!(started.op_id, prepared.op_id);
        let finished = sender
            .iter()
            .find_map(|row| match &row.fields().event {
                Event::WelcomePublishFinished(event) if event.outer_event_ref == observed => {
                    Some(event)
                }
                _ => None,
            })
            .expect("a welcome_publish_finished row for the invite");
        assert_eq!(finished.attempt_id, started.attempt_id);
        assert_eq!(finished.policy, Policy::Met);
        // Its first pass resolved carol's inbox.
        assert_eq!(started.route_source, RouteSource::ResolvedInbox);
        // The Welcome's size, as the transport sends it: an inline
        // post-quantum tree takes it past 64 KiB.
        let size_class = if marmot_session::is_post_quantum_ciphersuite_id(
            alice.runtime.group_ciphersuite_id(&group).unwrap(),
        ) {
            EventSizeClass::From64To128Kib
        } else {
            EventSizeClass::Under64Kib
        };
        assert!(sender.iter().any(|row| matches!(
            &row.fields().event,
            Event::WelcomeEventSize(event)
                if event.outer_event_ref == observed
                    && event.op_id == prepared.op_id
                    && event.event_size_class == size_class
        )));
        // The generic publish rows of the Welcome are found with its group.
        let welcome_publishes = sender
            .iter()
            .filter(|row| {
                let event = serde_json::to_value(&row.fields().event).unwrap();
                event["type"] == "publish_attempt" && event["artifact_kind"] == "welcome"
            })
            .collect::<Vec<_>>();
        assert!(!welcome_publishes.is_empty());
        assert!(
            welcome_publishes
                .iter()
                .all(|row| row.fields().group_ref.as_ref() == Some(&group_ref))
        );
    })
    .await
    .expect("bounded live v5 scenario");
}

struct Scenario {
    _relay: LocalRelay,
    _alice_dir: tempfile::TempDir,
    _bob_dir: tempfile::TempDir,
    alice: AppClient,
    bob: AppClient,
    bob_app: MarmotApp,
    bob_id: String,
    key_package_event_id: [u8; 32],
    retained_welcome: Option<TransportMessage>,
}

/// The event id of `client`'s published KeyPackage in the suite its chats
/// found at, the one an inviter consumes: `0x0020` on the shipped default.
fn chat_key_package_event_id(client: &AppClient) -> [u8; 32] {
    use cgka_traits::MaintenanceStorage as _;
    let suite =
        marmot_session::preferred_ciphersuite_ids(&client.runtime.supported_ciphersuite_ids())[0];
    client
        .app
        .account_storage(&client.state.label)
        .unwrap()
        .key_package_lifecycle(suite)
        .unwrap()
        .unwrap()
        .authored_event_id
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap()
}

impl Scenario {
    async fn new() -> Self {
        let relay = crate::tests::limited_relay::app_relay().await;
        let url = relay.url().await.to_string();
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        AccountHome::open(alice_dir.path())
            .create_account("alice")
            .unwrap();
        let bob_id = AccountHome::open(bob_dir.path())
            .create_account("bob")
            .unwrap()
            .account_id_hex;
        let alice_app = app(alice_dir.path(), &url);
        let mut bob_app = app(bob_dir.path(), &url);
        bob_app.inner_mut().audit_v5_peel_slot = Some((
            "bob".into(),
            std::sync::Arc::new(std::sync::Mutex::new(PeelSlot::default())),
        ));
        let mut alice = alice_app.client("alice").await.unwrap();
        let mut bob = bob_app.client("bob").await.unwrap();
        bob.publish_key_package().await.unwrap();
        let key_package_event_id: [u8; 32] = chat_key_package_event_id(&bob);
        bob.audit_v5_probe = Some(probe());
        alice.audit_v5_probe = Some(probe_with_ids(0x33, 0x44));
        Self {
            _relay: relay,
            _alice_dir: alice_dir,
            _bob_dir: bob_dir,
            alice,
            bob,
            bob_app,
            bob_id,
            key_package_event_id,
            retained_welcome: None,
        }
    }

    async fn create(&mut self) -> cgka_traits::GroupId {
        let group = self
            .alice
            .create_group_with_initial_source_and_optional_telemetry(
                "synthetic private group title",
                &[&self.bob_id],
                crate::AppCreateGroupOptions::default(),
                None,
                None,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
            .group_id;
        // Independent product oracle at the post-canonical, pre-publish seam:
        // the engine retained the exact outbound artifact, not an app index.
        let retained = self.alice.runtime.outstanding_welcome_deliveries().unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].0, group);
        let stored = self
            .alice
            .runtime
            .session()
            .stored_sent_welcome(&retained[0].1.id)
            .unwrap();
        assert_eq!(stored, retained[0]);
        assert_eq!(
            actual_v5_rows(&self.alice.app, "alice")
                .iter()
                .filter(|row| matches!(row.fields().event, Event::WelcomePrepared(_)))
                .count(),
            1
        );
        self.retained_welcome = Some(retained[0].1.clone());
        let _ = self.alice.drive_unpublished_welcome_delivery(None).await;
        // Independent sender-side product oracle: enough actual relay ACKs
        // completed the retained delivery obligation. This is not a v5 ACK row.
        assert!(
            self.alice
                .runtime
                .outstanding_welcome_deliveries()
                .unwrap()
                .is_empty()
        );
        group
    }

    fn capture(&self) -> &WelcomeProbe {
        self.bob.audit_v5_probe.as_ref().unwrap()
    }

    fn sender_capture(&self) -> &WelcomeProbe {
        self.alice.audit_v5_probe.as_ref().unwrap()
    }

    fn updates(&self) -> Vec<&AppGroupUpdateFinished> {
        self.capture()
            .rows
            .iter()
            .filter_map(|r| match &r.fields().event {
                Event::AppGroupUpdateFinished(e) => Some(e),
                _ => None,
            })
            .collect()
    }

    fn joins(&self) -> Vec<(&Record, &WelcomeJoinFinished)> {
        self.capture()
            .rows
            .iter()
            .filter_map(|row| match &row.fields().event {
                Event::WelcomeJoinFinished(event) => Some((row, event)),
                _ => None,
            })
            .collect()
    }

    fn assert_clean(&self) {
        for capture in [self.sender_capture(), self.capture()] {
            assert_eq!(capture.invalid, 0);
            assert_eq!(capture.dropped, 0);
            for (i, row) in capture.rows.iter().enumerate() {
                assert_eq!(row.fields().seq.get(), (i + 1) as u64);
                assert_eq!(Record::from_json(&row.to_json().unwrap()).unwrap(), *row);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_inbox_audit_metrics() {
    use cgka_traits::{GroupRecoveryBody, GroupRecoveryMessage};
    use sha2::{Digest, Sha256};

    tokio::time::timeout(Duration::from_secs(60), async {
        for capture in [true, false] {
            let mut scenario = Scenario::new().await;
            let group = scenario.create().await;
            scenario.bob.sync().await.unwrap();
            #[cfg(feature = "product-analytics-export")]
            {
                scenario.alice.app.inner_mut().product_analytics =
                    marmot_observability::test_product_collector();
                scenario
                    .alice
                    .app
                    .set_usage_diagnostics_consent(true)
                    .unwrap();
            }
            if !capture {
                scenario
                    .alice
                    .app
                    .set_audit_log_settings(AuditLogSettings { enabled: false })
                    .unwrap();
                scenario.alice.audit_v5_probe = None;
            }
            let before = scenario
                .alice
                .audit_v5_probe
                .as_ref()
                .map(|probe| probe.rows.len());
            let bob = scenario.bob.app.account_home().account("bob").unwrap();
            let signer = scenario.bob.app.account_signer_for_summary(&bob).unwrap();
            let sealer = NostrInboxSealer::new(signer.as_nostr_signer(), Arc::new(SystemWallClock));
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            // Bob's leaf key in the group's suite.
            let bob_key = scenario
                .bob
                .runtime
                .own_signature_key_for_ciphersuite(
                    scenario.alice.runtime.group_ciphersuite_id(&group).unwrap(),
                )
                .unwrap();
            let request = GroupRecoveryMessage {
                group_id: group,
                request_id: [0x97; 32],
                expires_at: now + 60,
                body: GroupRecoveryBody::Request {
                    device_key_hash: Sha256::digest(bob_key).into(),
                },
            };
            let path = scenario.alice.app.account_storage_path("alice");
            let keys = scenario
                .alice
                .app
                .account_home()
                .load_signing_keys("alice")
                .unwrap();
            let key = scenario
                .alice
                .app
                .sqlcipher_key("alice", &keys, &path, crate::SqlcipherDatabaseKind::Session)
                .unwrap();
            storage_sqlite::expect_uncounted_writes_for_test(&path);
            let connection = rusqlite::Connection::open(path).unwrap();
            storage_sqlite::open_hardened_sqlcipher(
                &connection,
                &key,
                storage_sqlite::SqlCipherHardening::cipher_only(),
            )
            .unwrap();
            enum Control {
                Expired,
                Valid,
                CorruptJournal,
            }
            for mode in [Control::Expired, Control::Valid, Control::CorruptJournal] {
                // The third delivery authenticates successfully, then fails in
                // the recovery journal lookup, not in invitation/MLS processing.
                if matches!(mode, Control::CorruptJournal) {
                    let changed = connection
                        .execute(
                            "UPDATE cgka_group_rejoin SET record = x'00'
                         WHERE group_id = ?1 AND request_id = ?2 AND role = 1",
                            rusqlite::params![
                                request.group_id.as_slice(),
                                request.request_id.as_slice()
                            ],
                        )
                        .unwrap();
                    assert_eq!(changed, 1);
                }
                let mut control = request.clone();
                if matches!(mode, Control::Expired) {
                    control.request_id = [0x98; 32];
                    control.expires_at = now - 1;
                }
                let message = sealer
                    .seal_group_recovery(&control, &scenario.alice.runtime.self_id())
                    .await
                    .unwrap();
                let result = scenario
                    .alice
                    .ingest_received_delivery(cgka_traits::TransportDelivery {
                        account_id: scenario.alice.runtime.self_id(),
                        group_id_hint: None,
                        message,
                        received_at: cgka_traits::transport::Timestamp(now),
                        source: cgka_traits::TransportDeliverySource {
                            transport: cgka_traits::transport::TransportSource("nostr".into()),
                            plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                            endpoint: None,
                            subscription_id: None,
                            wire: None,
                        },
                    })
                    .await;
                if matches!(mode, Control::CorruptJournal) {
                    let error = result.unwrap_err();
                    assert!(
                        matches!(
                            error.as_engine_error(),
                            Some(cgka_traits::EngineError::Storage(
                                cgka_traits::StorageError::Serialization(_)
                            ))
                        ),
                        "{error:?}"
                    );
                } else {
                    let summary = result.unwrap();
                    assert!(summary.joined_groups.is_empty());
                    assert_eq!(
                        scenario
                            .alice
                            .runtime
                            .group_rejoin_status(&request.group_id)
                            .unwrap(),
                        marmot_session::GroupRejoinStatus::Inactive,
                    );
                    let jobs = scenario
                        .alice
                        .engine_storage
                        .list_group_recoveries()
                        .unwrap();
                    if matches!(mode, Control::Expired) {
                        assert!(jobs.is_empty(), "expired request created a job");
                    } else {
                        assert_eq!(jobs.len(), 1);
                        assert_eq!(jobs[0].request_id, request.request_id);
                        assert_eq!(jobs[0].group_id, request.group_id);
                    }
                }
                if let Some(before) = before {
                    assert_eq!(
                        scenario.alice.audit_v5_probe.as_ref().unwrap().rows.len(),
                        before,
                        "controls must emit neither WelcomeObserved nor WelcomeUnwrapped"
                    );
                }
                #[cfg(feature = "product-analytics-export")]
                assert!(
                    scenario
                        .alice
                        .app
                        .inner
                        .product_analytics
                        .test_payloads()
                        .iter()
                        .all(|event| event["eventName"] != "mdk_welcome_summary"),
                    "accepted, refused and failed controls are not invitation metrics"
                );
            }
        }
    })
    .await
    .expect("bounded control audit and analytics scenario");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_inbox_audit_metrics() {
    use marmot_pairing::{CancelReason, PairingCancel, PairingMessage, SessionId};

    tokio::time::timeout(Duration::from_secs(60), async {
        for capture in [true, false] {
            let mut scenario = Scenario::new().await;
            #[cfg(feature = "product-analytics-export")]
            {
                scenario.alice.app.inner_mut().product_analytics =
                    marmot_observability::test_product_collector();
                scenario
                    .alice
                    .app
                    .set_usage_diagnostics_consent(true)
                    .unwrap();
            }
            if !capture {
                scenario
                    .alice
                    .app
                    .set_audit_log_settings(AuditLogSettings { enabled: false })
                    .unwrap();
                scenario.alice.audit_v5_probe = None;
            }
            let before = scenario
                .alice
                .audit_v5_probe
                .as_ref()
                .map(|probe| probe.rows.len());
            let account = scenario.alice.app.account_home().account("alice").unwrap();
            let signer = scenario
                .alice
                .app
                .account_signer_for_summary(&account)
                .unwrap();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let message = transport_nostr_adapter::pairing::wrap_pairing_message(
                signer.as_nostr_signer(),
                &PairingMessage::Cancel(PairingCancel {
                    session_id: SessionId::new([0x53; 32]),
                    reason: CancelReason::Timeout,
                }),
                now,
            )
            .await
            .unwrap()
            .to_transport_message()
            .unwrap();

            // The engine still refuses the pairing rumor. Its private kind
            // survives that error before any app outcome is available, even
            // without an armed audit capture or an enabled pairing inbox.
            let slot = Arc::new(Mutex::new(PeelSlot::default()));
            let sealer = ProbeSealer {
                inner: NostrInboxSealer::new(signer.as_nostr_signer(), Arc::new(SystemWallClock)),
                slot: slot.clone(),
                storage: scenario
                    .alice
                    .app
                    .account_storage("alice")
                    .unwrap()
                    .app_storage(),
                account_storage: None,
                pairing: None,
            };
            assert!(sealer.unseal(&message).await.is_err());
            let (private_control, completion) = slot.lock().unwrap().take();
            assert!(private_control);
            assert!(completion.is_none());

            let summary = scenario
                .alice
                .ingest_received_delivery(cgka_traits::TransportDelivery {
                    account_id: scenario.alice.runtime.self_id(),
                    group_id_hint: None,
                    message,
                    received_at: cgka_traits::transport::Timestamp(now),
                    source: cgka_traits::TransportDeliverySource {
                        transport: cgka_traits::transport::TransportSource("nostr".into()),
                        plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                        endpoint: None,
                        subscription_id: None,
                        wire: None,
                    },
                })
                .await
                .unwrap();
            assert!(summary.joined_groups.is_empty());
            if let Some(before) = before {
                assert_eq!(
                    scenario.alice.audit_v5_probe.as_ref().unwrap().rows.len(),
                    before
                );
            }
            #[cfg(feature = "product-analytics-export")]
            assert!(
                scenario
                    .alice
                    .app
                    .inner
                    .product_analytics
                    .test_payloads()
                    .iter()
                    .all(|event| event["eventName"] != "mdk_welcome_summary")
            );
        }
    })
    .await
    .expect("bounded pairing control audit and analytics scenario");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_delivery_does_not_rejoin() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group = scenario.create().await;
        scenario.bob.sync().await.unwrap();
        let original_join = scenario.joins()[0].1.clone();
        let original_epoch = scenario.bob.runtime.group_record(&group).unwrap().epoch;
        let delivery = cgka_traits::TransportDelivery {
            account_id: cgka_traits::MemberId::new(hex::decode(&scenario.bob_id).unwrap()),
            group_id_hint: None,
            message: scenario.retained_welcome.clone().unwrap(),
            received_at: cgka_traits::transport::Timestamp(1_700_000_002),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        };
        let replay = scenario
            .bob
            .ingest_received_delivery(delivery)
            .await
            .unwrap();
        assert!(replay.joined_groups.is_empty());
        assert_eq!(
            scenario.bob.runtime.group_record(&group).unwrap().epoch,
            original_epoch
        );
        assert_eq!(scenario.joins().len(), 1);
        assert_eq!(scenario.joins()[0].1, &original_join);
        scenario.assert_clean();
    })
    .await
    .expect("bounded duplicate Welcome scenario");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_row_uses_install_anchor_and_omits_ambiguous_replacement() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group = scenario.create().await;
        scenario.bob.sync().await.unwrap();
        let observed = scenario
            .capture()
            .rows
            .iter()
            .find_map(|row| match &row.fields().event {
                Event::WelcomeObserved(event) => Some(event),
                _ => None,
            })
            .unwrap();
        let receive = (
            observed.receive_id.clone(),
            observed.outer_event_ref.clone(),
        );
        let mut later = scenario.bob.runtime.group_record(&group).unwrap();
        later.epoch.0 += 1;
        let mut capture = probe();
        capture.joined(receive.clone(), &later);
        let Event::WelcomeJoinFinished(join) = &capture.rows[0].fields().event else {
            panic!("expected join row")
        };
        assert_eq!(join.epoch, Some(later.local_copy_install_epoch.0.into()));
        assert_ne!(join.epoch, Some(later.epoch.0.into()));

        // A replacement resets this lower bound. Even if the current group
        // happens to be readable, this initial-join slice must omit it.
        later.join_epoch.0 = 0;
        let before = capture.rows.len();
        capture.joined(receive, &later);
        assert_eq!(capture.rows.len(), before);
        assert_eq!(capture.invalid, 0);
        assert_eq!(capture.dropped, 0);
        scenario.assert_clean();
    })
    .await
    .expect("bounded join-anchor scenario");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_welcome_pending_then_accepted_checkpoint_and_volume() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group = scenario.create().await;
        let group_hex = hex::encode(group.as_slice());
        let joined = scenario.bob.sync().await.unwrap();
        assert!(joined.joined_groups.contains(&group));
        // Product assertions do not depend on audit output.
        let pending = scenario.bob_app.group("bob", &group_hex).unwrap().unwrap();
        assert!(pending.pending_confirmation);
        assert_eq!(scenario.bob.members(&group).unwrap().len(), 2);
        assert_eq!(
            scenario.alice.group_mls_state(&group).unwrap().epoch,
            scenario.bob.group_mls_state(&group).unwrap().epoch
        );
        let observed = scenario
            .capture()
            .rows
            .iter()
            .find_map(|r| match &r.fields().event {
                Event::WelcomeObserved(e) => Some(e),
                _ => None,
            })
            .unwrap();
        let outer = observed.outer_event_ref.clone();
        let unwrapped = scenario
            .capture()
            .rows
            .iter()
            .find_map(|r| match &r.fields().event {
                Event::WelcomeUnwrapped(e) => Some(e),
                _ => None,
            })
            .unwrap();
        assert_eq!(unwrapped.receive_id, observed.receive_id);
        assert_eq!(unwrapped.outer_event_ref, outer);
        assert_eq!(unwrapped.result, UnwrapResult::Validated);
        assert_eq!(unwrapped.reason, None);
        assert!(unwrapped.rumor_event_ref.is_some());
        assert_ne!(unwrapped.rumor_event_ref.as_ref(), Some(&outer));
        assert_eq!(
            unwrapped.key_package_event_ref,
            Some(NostrEventRef::from_validated_event_id(
                &scenario.key_package_event_id
            ))
        );
        let joins = scenario.joins();
        let [(join_row, join)] = joins.as_slice() else {
            panic!("one actual engine join completion")
        };
        let committed_group = scenario.bob.runtime.group_record(&group).unwrap();
        assert_eq!(committed_group.members.len(), 2);
        assert_eq!(committed_group.protocol_profile, ProtocolProfile::Current);
        assert_eq!(
            committed_group.join_epoch,
            committed_group.local_copy_install_epoch
        );
        assert_eq!(
            join_row.fields().group_ref,
            Some(GroupRef::from_group_id(group.as_slice()).unwrap())
        );
        assert_eq!(join.receive_id, observed.receive_id);
        assert_eq!(join.outer_event_ref, outer);
        assert_eq!(join.result, JoinResult::Joined);
        assert_eq!(join.reason, None);
        assert_eq!(join.engine_commit, EngineCommit::Committed);
        assert_eq!(
            join.epoch,
            Some(committed_group.local_copy_install_epoch.0.into())
        );
        assert_eq!(join.elapsed_us, None);
        let sender = actual_v5_rows(&scenario.alice.app, "alice");
        let prepared = sender
            .iter()
            .find_map(|row| match &row.fields().event {
                Event::WelcomePrepared(event) => Some((row, event)),
                _ => None,
            })
            .unwrap();
        assert_ne!(
            prepared.0.fields().source_ref,
            scenario.capture().rows[0].fields().source_ref
        );
        assert_ne!(
            prepared.0.fields().session_id,
            scenario.capture().rows[0].fields().session_id
        );
        assert_eq!(
            prepared.0.fields().group_ref,
            Some(GroupRef::from_group_id(group.as_slice()).unwrap())
        );
        assert_eq!(
            prepared.1.recipient_ref,
            MemberRef::from_member_identity(&hex::decode(&scenario.bob_id).unwrap()).unwrap()
        );
        assert_eq!(prepared.1.mode, Mode::Founding);
        assert_eq!(prepared.1.basis, Basis::Founding {});
        assert_eq!(prepared.1.construction, Construction::Constructed);
        assert_eq!(prepared.1.retention, Retention::Committed);
        assert_eq!(prepared.1.failure_stage, None);
        assert_eq!(prepared.1.reason, None);
        assert_eq!(prepared.1.outer_event_ref, Some(outer.clone()));
        assert_eq!(
            prepared.1.key_package_event_ref,
            unwrapped.key_package_event_ref
        );
        assert_eq!(observed.acquisition, Acquisition::Unknown);
        assert!(
            join_row.fields().seq
                < scenario
                    .capture()
                    .rows
                    .iter()
                    .find(|r| matches!(r.fields().event, Event::AppGroupUpdateFinished(_)))
                    .unwrap()
                    .fields()
                    .seq
        );
        assert_eq!(scenario.updates().len(), 1);
        assert_eq!(scenario.updates()[0].outer_event_ref, outer);
        assert_eq!(scenario.updates()[0].cause, UpdateCause::WelcomeJoin);
        assert_eq!(scenario.updates()[0].checkpoint, Checkpoint::Committed);
        assert_eq!(
            scenario.updates()[0].invite_state,
            InviteState::PendingConfirmation
        );

        scenario.bob.accept_group_invite(&group).unwrap();
        assert!(
            !scenario
                .bob_app
                .group("bob", &group_hex)
                .unwrap()
                .unwrap()
                .pending_confirmation
        );
        assert_eq!(scenario.updates().len(), 2);
        assert_eq!(scenario.updates()[1].outer_event_ref, outer);
        assert_eq!(scenario.updates()[1].cause, UpdateCause::InviteConfirmation);
        assert_eq!(scenario.updates()[1].checkpoint, Checkpoint::Committed);
        assert_eq!(scenario.updates()[1].invite_state, InviteState::Accepted);
        assert_ne!(
            scenario.updates()[0].update_id,
            scenario.updates()[1].update_id
        );

        let before_message = scenario.capture().rows.len();
        scenario
            .alice
            .send(&group, b"synthetic content must never enter probe")
            .await
            .unwrap();
        let received = scenario.bob.sync().await.unwrap();
        assert_eq!(received.messages.len(), 1);
        assert_eq!(
            received.messages[0].plaintext,
            "synthetic content must never enter probe"
        );
        assert_eq!(
            scenario.capture().rows.len(),
            before_message,
            "ordinary message work adds no Welcome rows"
        );
        scenario.assert_clean();
        let mut total = 0;
        let mut largest = 0;
        let mut by_kind = std::collections::BTreeMap::<String, (usize, usize)>::new();
        for row in &scenario.capture().rows {
            let body = row.to_json().unwrap();
            total += body.len();
            largest = largest.max(body.len());
            let value = serde_json::to_value(&row.fields().event).unwrap();
            let kind = value["type"].as_str().unwrap().to_owned();
            let entry = by_kind.entry(kind).or_default();
            entry.0 += 1;
            entry.1 += body.len();
            let text = std::str::from_utf8(&body).unwrap();
            for forbidden in [
                &group_hex,
                &scenario.bob_id,
                &hex::encode(scenario.key_package_event_id),
                pending.via_welcome_message_id_hex.as_ref().unwrap(),
                "synthetic private group title",
                "synthetic content must never enter probe",
            ] {
                assert!(!text.contains(forbidden));
            }
        }
        // A gross-regression bound for this local subset, not a bandwidth
        // target for the complete Welcome lifecycle or an upload measurement.
        assert!(total < 7500);
        println!(
            "v5 recipient subset: rows={} body_bytes={total} \
             jsonl_bytes={} largest_body_bytes={largest} by_kind={by_kind:?}",
            scenario.capture().rows.len(),
            total + scenario.capture().rows.len()
        );
        let sender_rows = &scenario.sender_capture().rows;
        let sender_body: usize = sender_rows
            .iter()
            .map(|row| row.to_json().unwrap().len())
            .sum();
        let sender_largest = sender_rows
            .iter()
            .map(|row| row.to_json().unwrap().len())
            .max()
            .unwrap();
        let sender_by_kind = sender_rows
            .iter()
            .map(|row| {
                let body = row.to_json().unwrap();
                let kind = serde_json::to_value(&row.fields().event).unwrap()["type"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let text = std::str::from_utf8(&body).unwrap();
                for forbidden in [
                    &group_hex,
                    &scenario.bob_id,
                    &hex::encode(scenario.key_package_event_id),
                    pending.via_welcome_message_id_hex.as_ref().unwrap(),
                    "synthetic private group title",
                    "synthetic content must never enter probe",
                ] {
                    assert!(!text.contains(forbidden));
                }
                (kind, body.len())
            })
            .collect::<Vec<_>>();
        // The runtime records the founding Welcome's rows (checked above);
        // the probe records the new group's baseline.
        assert!(sender_body < 3000);
        assert!(
            sender_by_kind
                .iter()
                .any(|(kind, _)| kind == "group_baseline")
        );
        println!(
            "v5 sender subset: rows={} body_bytes={sender_body} jsonl_bytes={} \
             largest_body_bytes={sender_largest} by_kind={sender_by_kind:?}",
            sender_rows.len(),
            sender_body + sender_rows.len()
        );
        for app in [&scenario.alice.app, &scenario.bob_app] {
            let files = app.audit_log_files().unwrap();
            assert!(!files.is_empty());
            for file in files {
                for row in std::fs::read_to_string(file.path).unwrap().lines() {
                    let v: serde_json::Value = serde_json::from_str(row).unwrap();
                    assert_eq!(v["schema_version"], marmot_forensics::v5::SCHEMA_VERSION);
                }
            }
        }
    })
    .await
    .expect("bounded local Welcome scenario");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn founding_preparation_matches_two_recipients_without_order_inference() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let carol_dir = tempfile::tempdir().unwrap();
        let carol_id = AccountHome::open(carol_dir.path())
            .create_account("carol")
            .unwrap()
            .account_id_hex;
        let carol_app = app(carol_dir.path(), &scenario._relay.url().await.to_string());
        let mut carol = carol_app.client("carol").await.unwrap();
        carol.publish_key_package().await.unwrap();
        let carol_key_package_event_id: [u8; 32] = chat_key_package_event_id(&carol);

        let group = scenario
            .alice
            .create_group_with_initial_source_and_optional_telemetry(
                "two recipient preparation",
                &[&scenario.bob_id, &carol_id],
                crate::AppCreateGroupOptions::default(),
                None,
                None,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
            .group_id;
        assert_eq!(scenario.alice.members(&group).unwrap().len(), 3);
        let retained = scenario
            .alice
            .runtime
            .outstanding_welcome_deliveries()
            .unwrap();
        assert_eq!(retained.len(), 2);
        for (retained_group, welcome) in &retained {
            assert_eq!(*retained_group, group);
            assert_eq!(
                scenario
                    .alice
                    .runtime
                    .session()
                    .stored_sent_welcome(&welcome.id)
                    .unwrap(),
                (retained_group.clone(), welcome.clone())
            );
        }
        // The runtime records each founding Welcome from its stored row.
        let sender = actual_v5_rows(&scenario.alice.app, "alice")
            .into_iter()
            .filter(|row| matches!(row.fields().event, Event::WelcomePrepared(_)))
            .collect::<Vec<_>>();
        assert_eq!(
            sender
                .iter()
                .filter(|row| matches!(row.fields().event, Event::WelcomePrepared(_)))
                .count(),
            2
        );
        let expected = [
            (&scenario.bob_id, scenario.key_package_event_id),
            (&carol_id, carol_key_package_event_id),
        ];
        for (recipient_hex, key_package_event_id) in &expected {
            let recipient_bytes = hex::decode(recipient_hex).unwrap();
            let recipient_ref = MemberRef::from_member_identity(&recipient_bytes).unwrap();
            let row = sender
                .iter()
                .find(|row| match &row.fields().event {
                    Event::WelcomePrepared(prepared) => prepared.recipient_ref == recipient_ref,
                    _ => false,
                })
                .unwrap();
            let Event::WelcomePrepared(prepared) = &row.fields().event else {
                unreachable!()
            };
            assert_eq!(
                row.fields().group_ref,
                Some(GroupRef::from_group_id(group.as_slice()).unwrap())
            );
            assert_eq!(
                prepared.key_package_event_ref,
                Some(NostrEventRef::from_validated_event_id(key_package_event_id))
            );
            let exact = retained
                .iter()
                .find(|(_, welcome)| match &welcome.envelope {
                    cgka_traits::transport::TransportEnvelope::Welcome { recipient } => {
                        recipient.as_slice() == recipient_bytes
                    }
                    _ => false,
                })
                .unwrap();
            let outer_id: [u8; 32] = exact.1.id.as_slice().try_into().unwrap();
            assert_eq!(
                prepared.outer_event_ref,
                Some(NostrEventRef::from_validated_event_id(&outer_id))
            );
            assert_eq!(prepared.retention, Retention::Committed);
        }
        assert_ne!(
            match &sender[0].fields().event {
                Event::WelcomePrepared(e) => &e.outer_event_ref,
                _ => unreachable!(),
            },
            match &sender[1].fields().event {
                Event::WelcomePrepared(e) => &e.outer_event_ref,
                _ => unreachable!(),
            }
        );
        scenario.assert_clean();

        let mut total = 0;
        let mut largest = 0;
        for row in &sender {
            let body = row.to_json().unwrap();
            total += body.len();
            largest = largest.max(body.len());
            let text = std::str::from_utf8(&body).unwrap();
            for forbidden in [
                hex::encode(group.as_slice()),
                scenario.bob_id.clone(),
                carol_id.clone(),
                hex::encode(scenario.key_package_event_id),
                hex::encode(carol_key_package_event_id),
                "two recipient preparation".to_owned(),
            ] {
                assert!(!text.contains(&forbidden));
            }
        }
        assert!(total < 3200);
        println!(
            "v5 two-recipient sender: rows=2 body_bytes={total} jsonl_bytes={} \
             largest_body_bytes={largest} by_kind=[(welcome_prepared,2,{total})]",
            total + 2
        );
    })
    .await
    .expect("bounded two-recipient preparation");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn founding_preparation_records_every_device_of_one_account() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let bob_second_dir = tempfile::tempdir().unwrap();
        let bob_home = AccountHome::open(scenario._bob_dir.path());
        let secret = bob_home
            .load_signing_keys("bob")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        let bob_second_home = AccountHome::open(bob_second_dir.path());
        bob_second_home.import_account("bob", &secret).unwrap();
        crate::tests::share_account_pq_key(&bob_home, &bob_second_home, "bob");
        let bob_second_app = app(
            bob_second_dir.path(),
            &scenario._relay.url().await.to_string(),
        );
        let mut bob_second = bob_second_app.client("bob").await.unwrap();
        bob_second.publish_key_package().await.unwrap();
        let second_key_package_event_id: [u8; 32] = chat_key_package_event_id(&bob_second);

        let group = scenario
            .alice
            .create_group_with_initial_source_and_optional_telemetry(
                "two device preparation",
                &[&scenario.bob_id],
                crate::AppCreateGroupOptions::default(),
                None,
                None,
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
            .group_id;
        let retained = scenario
            .alice
            .runtime
            .outstanding_welcome_deliveries()
            .unwrap();
        assert_eq!(retained.len(), 2);
        assert!(
            retained
                .iter()
                .all(|(retained_group, _)| *retained_group == group)
        );
        let bob_ref =
            MemberRef::from_member_identity(&hex::decode(&scenario.bob_id).unwrap()).unwrap();
        let sender = actual_v5_rows(&scenario.alice.app, "alice");
        let prepared = sender
            .iter()
            .filter_map(|row| match &row.fields().event {
                Event::WelcomePrepared(prepared) => Some(prepared),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(prepared.len(), 2);
        assert!(prepared.iter().all(|row| row.recipient_ref == bob_ref));
        let mut key_packages = prepared
            .iter()
            .map(|row| row.key_package_event_ref.clone().unwrap())
            .collect::<Vec<_>>();
        key_packages.sort();
        let mut expected = vec![
            NostrEventRef::from_validated_event_id(&scenario.key_package_event_id),
            NostrEventRef::from_validated_event_id(&second_key_package_event_id),
        ];
        expected.sort();
        assert_eq!(key_packages, expected);
        let mut outer = prepared
            .iter()
            .map(|row| row.outer_event_ref.clone().unwrap())
            .collect::<Vec<_>>();
        outer.sort();
        let mut retained_outer = retained
            .iter()
            .map(|(_, welcome)| {
                NostrEventRef::from_validated_event_id(
                    &<[u8; 32]>::try_from(welcome.id.as_slice()).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        retained_outer.sort();
        assert_eq!(outer, retained_outer);
        scenario.assert_clean();

        // The create audit counts the person added, not their devices.
        let rows = scenario
            .alice
            .app
            .audit_log_files()
            .unwrap()
            .iter()
            .flat_map(|file| {
                std::fs::read_to_string(&file.path)
                    .unwrap()
                    .lines()
                    .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let create = rows
            .iter()
            .find(|row| row["event"]["type"] == "create_group_entry")
            .expect("create_group_entry row");
        assert_eq!(
            create["event"]["record_context"]["human_action"]["target_count"],
            1
        );
    })
    .await
    .expect("bounded two-device preparation");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hash_valid_unsigned_gift_wrap_is_observed_then_rejected_without_inner_refs() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let mut event = NostrTransportEvent {
            id: String::new(),
            pubkey: "44".repeat(32),
            created_at: 1_700_000_001,
            kind: transport_nostr_peeler::KIND_NIP59_GIFT_WRAP,
            tags: vec![vec!["p".into(), scenario.bob_id.clone()]],
            content: "synthetic invalid gift wrap".into(),
            sig: None,
        };
        event.id = event.computed_id();
        let message = event.to_transport_message().unwrap();
        let delivery = cgka_traits::TransportDelivery {
            account_id: cgka_traits::MemberId::new(hex::decode(&scenario.bob_id).unwrap()),
            group_id_hint: None,
            message,
            received_at: cgka_traits::transport::Timestamp(1_700_000_002),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        };
        let summary = scenario
            .bob
            .ingest_received_delivery(delivery)
            .await
            .expect("terminal invalid-signature rejection is a handled ingest");
        assert!(summary.joined_groups.is_empty());
        assert!(summary.events.is_empty());
        assert!(scenario.bob_app.groups("bob").unwrap().is_empty());
        let rows = &scenario.capture().rows;
        let observed = rows
            .iter()
            .find_map(|r| match &r.fields().event {
                Event::WelcomeObserved(e) => Some(e),
                _ => None,
            })
            .unwrap();
        let rejected = rows
            .iter()
            .find_map(|r| match &r.fields().event {
                Event::WelcomeUnwrapped(e) => Some(e),
                _ => None,
            })
            .unwrap();
        assert_eq!(rejected.receive_id, observed.receive_id);
        assert_eq!(rejected.outer_event_ref, observed.outer_event_ref);
        assert_eq!(rejected.result, UnwrapResult::Rejected);
        assert_eq!(rejected.reason, Some(UnwrapReason::InvalidSignature));
        assert!(rejected.rumor_event_ref.is_none());
        assert!(rejected.key_package_event_ref.is_none());
        assert!(rows.iter().all(|r| r.fields().group_ref.is_none()));
        assert!(scenario.joins().is_empty());
        assert!(
            rows.iter()
                .all(|r| !matches!(r.fields().event, Event::AppGroupUpdateFinished(_)))
        );
        scenario.assert_clean();
        for row in rows {
            let text = String::from_utf8(row.to_json().unwrap()).unwrap();
            assert!(!text.contains(&scenario.bob_id));
            assert!(!text.contains(&event.id));
            assert!(!text.contains("synthetic invalid gift wrap"));
        }
        let body: usize = rows.iter().map(|r| r.to_json().unwrap().len()).sum();
        let largest = rows
            .iter()
            .map(|r| r.to_json().unwrap().len())
            .max()
            .unwrap();
        let by_kind = rows
            .iter()
            .map(|r| {
                let value = serde_json::to_value(&r.fields().event).unwrap();
                (
                    value["type"].as_str().unwrap().to_owned(),
                    r.to_json().unwrap().len(),
                )
            })
            .collect::<Vec<_>>();
        println!(
            "v5 rejected unwrap: rows={} body_bytes={body} jsonl_bytes={} \
             largest_body_bytes={largest} by_kind={by_kind:?}",
            rows.len(),
            body + rows.len()
        );
    })
    .await
    .expect("bounded invalid-signature scenario");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambiguous_nip59_decrypt_error_is_failed_without_inner_refs() {
    let sender = nostr::prelude::Keys::generate();
    let recipient = nostr::prelude::Keys::generate();
    let wrong_key = nostr::prelude::Keys::generate();
    let clock = Arc::new(SystemWallClock);
    let message = NostrInboxSealer::new(Arc::new(sender), clock.clone())
        .seal_welcome(&OutboundWelcome {
            local_id: MessageId::new(Vec::new()),
            recipient: MemberId::new(recipient.public_key().to_bytes().to_vec()),
            payload: EncryptedPayload {
                ciphertext: b"synthetic MLS bytes".to_vec(),
                aad: Vec::new(),
            },
            metadata: Some(WelcomeMetadata::published(
                cgka_traits::MessageId::new(vec![0x44; 32]),
                vec![cgka_traits::TransportEndpoint("wss://group.example".into())],
            )),
        })
        .await
        .unwrap();
    let slot = std::sync::Arc::new(std::sync::Mutex::new(PeelSlot::default()));
    let id: [u8; 32] = message.id.as_slice().try_into().unwrap();
    slot.lock().unwrap().arm(
        &message,
        (
            "33".repeat(16).try_into().unwrap(),
            NostrEventRef::from_validated_event_id(&id),
        ),
    );
    let sealer = ProbeSealer {
        inner: NostrInboxSealer::new(Arc::new(wrong_key), clock),
        slot: slot.clone(),
        storage: storage_sqlite::SqliteAccountStorage::in_memory_for_test()
            .unwrap()
            .app_storage(),
        account_storage: None,
        pairing: None,
    };
    assert!(matches!(
        sealer.unseal(&message).await,
        Err(PeelerError::DecryptFailed)
    ));
    let (is_recovery, completion) = slot.lock().unwrap().take();
    assert!(!is_recovery);
    let completion = completion.unwrap();
    assert_eq!(completion.result, UnwrapResult::Failed);
    assert_eq!(completion.reason, Some(UnwrapReason::UnwrapFailed));
    assert!(completion.provenance.is_none());
    let mut capture = probe();
    capture.unwrapped(completion);
    assert_eq!(capture.invalid, 0);
    assert!(matches!(
        capture.rows[0].fields().event,
        Event::WelcomeObserved(_)
    ));
    let Event::WelcomeUnwrapped(row) = &capture.rows[1].fields().event else {
        panic!("expected unwrap row")
    };
    assert!(row.rumor_event_ref.is_none());
    assert!(row.key_package_event_ref.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validated_reinit_welcome_without_key_package_event_id_records_welcome_unwrapped() {
    let sender = nostr::prelude::Keys::generate();
    let recipient = nostr::prelude::Keys::generate();
    let clock = Arc::new(SystemWallClock);
    let message = NostrInboxSealer::new(Arc::new(sender), clock.clone())
        .seal_welcome(&OutboundWelcome {
            local_id: MessageId::new(Vec::new()),
            recipient: MemberId::new(recipient.public_key().to_bytes().to_vec()),
            payload: EncryptedPayload {
                ciphertext: b"synthetic ReInit MLS bytes".to_vec(),
                aad: Vec::new(),
            },
            metadata: Some(WelcomeMetadata::reinit_offer(
                vec![0x55; 32],
                vec![cgka_traits::TransportEndpoint("wss://group.example".into())],
            )),
        })
        .await
        .unwrap();
    let slot = std::sync::Arc::new(std::sync::Mutex::new(PeelSlot::default()));
    let id: [u8; 32] = message.id.as_slice().try_into().unwrap();
    slot.lock().unwrap().arm(
        &message,
        (
            "44".repeat(16).try_into().unwrap(),
            NostrEventRef::from_validated_event_id(&id),
        ),
    );
    let sealer = ProbeSealer {
        inner: NostrInboxSealer::new(Arc::new(recipient), clock),
        slot: slot.clone(),
        storage: storage_sqlite::SqliteAccountStorage::in_memory_for_test()
            .unwrap()
            .app_storage(),
        account_storage: None,
        pairing: None,
    };
    let _peeled = sealer.unseal(&message).await.unwrap();
    let (is_recovery, completion) = slot.lock().unwrap().take();
    assert!(!is_recovery);
    let completion = completion.unwrap();
    assert_eq!(completion.result, UnwrapResult::Validated);
    assert_eq!(completion.reason, None);
    let provenance = completion.provenance.as_ref().unwrap();
    assert_eq!(provenance.key_package_event_id, None);
    assert_eq!(
        provenance.key_package_ref.as_deref(),
        Some([0x55; 32].as_slice())
    );

    let mut capture = probe();
    capture.unwrapped(completion);
    assert_eq!(capture.invalid, 0);
    assert!(matches!(
        capture.rows[0].fields().event,
        Event::WelcomeObserved(_)
    ));
    let Event::WelcomeUnwrapped(row) = &capture.rows[1].fields().event else {
        panic!("expected unwrap row")
    };
    assert_eq!(row.result, UnwrapResult::Validated);
    assert!(row.rumor_event_ref.is_some());
    assert!(row.key_package_event_ref.is_none());
    assert_eq!(row.reason, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_join_survives_app_checkpoint_failure_without_false_success() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group = scenario.create().await;
        scenario
            .bob
            .audit_v5_probe
            .as_mut()
            .unwrap()
            .reject_checkpoints = true;
        assert!(scenario.bob.sync().await.is_err());
        // Actual canonical MLS state already exists even though the pending
        // invitation has not crossed the app checkpoint transaction.
        assert_eq!(scenario.bob.members(&group).unwrap().len(), 2);
        let joins = scenario.joins();
        let [(join_row, join)] = joins.as_slice() else {
            panic!("engine commit survives app checkpoint failure")
        };
        assert_eq!(
            join_row.fields().group_ref,
            Some(GroupRef::from_group_id(group.as_slice()).unwrap())
        );
        assert_eq!(join.engine_commit, EngineCommit::Committed);
        assert_eq!(join.result, JoinResult::Joined);
        assert!(
            scenario
                .bob_app
                .group("bob", &hex::encode(group.as_slice()))
                .unwrap()
                .is_none()
        );
        let failed_attempts = scenario.updates().len();
        assert!(failed_attempts > 0);
        assert!(
            scenario
                .updates()
                .iter()
                .all(|e| e.checkpoint == Checkpoint::FailedBeforeCommit
                    && e.invite_state == InviteState::Unknown)
        );
        let failed = scenario.updates()[0];
        let failed_row = scenario
            .capture()
            .rows
            .iter()
            .find(|row| matches!(row.fields().event, Event::AppGroupUpdateFinished(_)))
            .unwrap();
        assert!(join_row.fields().seq < failed_row.fields().seq);
        assert_eq!(failed.compute, Compute::Completed);
        assert_eq!(failed.checkpoint, Checkpoint::FailedBeforeCommit);
        assert_eq!(failed.invite_state, InviteState::Unknown);
        assert!(failed.reason.is_some());
        assert!(actual_v5_rows(&scenario.bob_app, "bob").iter().any(|row| {
            matches!(
                &row.fields().event,
                Event::AppUpdateOutcome(outcome)
                    if outcome.transaction == marmot_forensics::v5::AppUpdateTransaction::NotCommitted
                        && outcome.failure_stage
                            == Some(marmot_forensics::v5::AppUpdateFailureStage::Transaction)
            )
        }));
        let first_update = failed.update_id.clone();
        let outer = failed.outer_event_ref.clone();

        scenario
            .bob
            .audit_v5_probe
            .as_mut()
            .unwrap()
            .reject_checkpoints = false;
        scenario.bob.sync().await.unwrap();
        assert!(
            scenario
                .bob_app
                .group("bob", &hex::encode(group.as_slice()))
                .unwrap()
                .unwrap()
                .pending_confirmation
        );
        assert_eq!(scenario.updates().len(), failed_attempts + 1);
        let committed = scenario.updates()[failed_attempts];
        assert_eq!(committed.outer_event_ref, outer);
        assert_ne!(committed.update_id, first_update);
        assert_eq!(committed.checkpoint, Checkpoint::Committed);
        assert_eq!(committed.invite_state, InviteState::PendingConfirmation);
        scenario.assert_clean();
    })
    .await
    .expect("bounded failed-checkpoint scenario");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_op_welcome_replay_does_not_label_unrelated_checkpoint() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group = scenario.create().await;
        let joined = scenario.bob.sync().await.unwrap();
        scenario.bob.accept_group_invite(&group).unwrap();
        let event = joined
            .events
            .into_iter()
            .find(|event| matches!(event, GroupEvent::GroupJoined { .. }))
            .expect("actual retained Welcome event");
        let before = scenario.capture().rows.len();
        assert_eq!(scenario.joins().len(), 1);
        scenario
            .bob
            .observe_drained_session_events(&marmot_session::AccountDeviceEffects {
                events: vec![event],
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(scenario.capture().projections.is_empty());
        scenario.bob.set_group_archived(&group, true).unwrap();
        assert!(
            scenario
                .bob_app
                .group("bob", &hex::encode(group.as_slice()))
                .unwrap()
                .unwrap()
                .archived
        );
        assert_eq!(scenario.capture().rows.len(), before);
        assert_eq!(scenario.joins().len(), 1);
        scenario.assert_clean();
    })
    .await
    .expect("bounded no-op replay scenario");
}

/// A relay replay of a message the account already processed, or of its own
/// send, adds one v5 row through the live delivery path: the engine's
/// `ingest_outcome`. It records no entry rows and no projection checkpoint
/// that changed nothing (mdk#3300).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignored_relay_replays_add_only_their_outcome_row() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let url = scenario._relay.url().await.to_string();
        let group = scenario.create().await;
        scenario.bob.sync().await.unwrap();
        scenario.bob.accept_group_invite(&group).unwrap();
        async fn sent(client: &mut AppClient, group: &cgka_traits::GroupId) -> TransportMessage {
            let session = client.runtime.session_mut();
            let payload = cgka_traits::app_event::MarmotAppEvent::new(
                hex::encode(session.self_id().as_slice()),
                1_700_000_000,
                cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
                vec![],
                "replayed".to_owned(),
            )
            .encode()
            .unwrap();
            let mut effects = session
                .send(cgka_traits::engine::SendIntent::AppMessage {
                    group_id: group.clone(),
                    payload,
                    expected_epoch: None,
                    only_to_members: None,
                })
                .await
                .unwrap();
            let marmot_session::PublishWork::ApplicationMessage { msg, .. } =
                effects.publish.remove(0)
            else {
                panic!("expected an application message");
            };
            msg
        }
        let peer = sent(&mut scenario.alice, &group).await;
        let own = sent(&mut scenario.bob, &group).await;
        let mut deliver = async |message: &TransportMessage| {
            let mut deliveries = scenario
                .bob
                .adapter
                .recovered_deliveries(transport_nostr_adapter::NostrRelayEvent {
                    endpoint: url.clone().into(),
                    subscription_id: Some("group".into()),
                    event: NostrTransportEvent::from_transport_message(message).unwrap(),
                })
                .await
                .unwrap();
            assert_eq!(deliveries.len(), 1);
            scenario
                .bob
                .ingest_received_delivery(deliveries.remove(0))
                .await
                .unwrap();
            actual_v5_lines(&scenario.bob_app, "bob")
        };
        let first = deliver(&peer).await;
        let duplicate = deliver(&peer).await;
        let echo = deliver(&own).await;
        let added = |before: &[String], after: &[String]| {
            after[before.len()..]
                .iter()
                .map(|line| {
                    let row: serde_json::Value = serde_json::from_str(line).unwrap();
                    format!(
                        "{}/{}",
                        row["event"]["type"].as_str().unwrap(),
                        row["event"]["stale_reason"].as_str().unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(added(&first, &duplicate), ["ingest_outcome/duplicate"]);
        assert_eq!(added(&duplicate, &echo), ["ingest_outcome/own_echo"]);
        scenario.assert_clean();
    })
    .await
    .expect("bounded ignored replay scenario");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn welcome_checkpoint_with_distinct_application_ack_keeps_generic_outcome() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group = scenario.create().await;
        let joined = scenario.bob.sync().await.unwrap();
        let welcome_event = joined
            .events
            .iter()
            .find(|event| matches!(event, GroupEvent::GroupJoined { .. }))
            .unwrap()
            .clone();
        scenario
            .alice
            .send(&group, b"mixed checkpoint message")
            .await
            .unwrap();
        let received = scenario.bob.sync().await.unwrap();
        let message_id = received
            .events
            .iter()
            .find_map(|event| match event {
                GroupEvent::MessageReceived { message_id, .. } => Some(message_id.clone()),
                _ => None,
            })
            .expect("authenticated application event");
        // Recreate the pending mixed checkpoint using IDs observed from the
        // actual join and receive paths. A single non-Welcome ack must not be
        // mistaken for the Welcome's own ack merely because its count is one.
        scenario
            .bob
            .audit_v5_probe
            .as_mut()
            .unwrap()
            .projected(&welcome_event, UpdateCause::WelcomeJoin);
        scenario
            .bob
            .pending_application_event_acks
            .insert(message_id.clone());
        scenario
            .bob
            .pending_group_projection_updates
            .insert(hex::encode(group.as_slice()));
        let before = actual_v5_rows(&scenario.bob_app, "bob").len();
        let updates = scenario.updates().len();
        scenario.bob.accept_group_invite(&group).unwrap();
        let after = scenario.updates();
        assert_eq!(after.len(), updates + 1);
        assert_eq!(after[updates].cause, UpdateCause::InviteConfirmation);
        assert_eq!(after[updates].checkpoint, Checkpoint::Committed);
        assert_eq!(after[updates].invite_state, InviteState::Accepted);
        let message_ref = EngineMessageRef::from_message_id(message_id.as_slice()).unwrap();
        assert!(
            actual_v5_rows(&scenario.bob_app, "bob")[before..]
                .iter()
                .any(|row| {
                    matches!(&row.fields().event, Event::AppUpdateOutcome(outcome)
                if outcome.category == AppUpdateCategory::AccountProjectionCheckpoint
                    && outcome.transaction == AppUpdateTransaction::Committed
                    && outcome.message_ref.as_ref() == Some(&message_ref))
                })
        );
        scenario.assert_clean();
    })
    .await
    .expect("bounded mixed Welcome and application checkpoint");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_acceptance_has_one_checkpoint_result_and_restores_origin() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group = scenario.create().await;
        let joined = scenario.bob.sync().await.unwrap();
        let event = joined
            .events
            .iter()
            .find(|event| matches!(event, GroupEvent::GroupJoined { .. }))
            .unwrap();
        // Exercise an outstanding origin alongside a persisted pending row,
        // as may occur after an uncertain checkpoint result.
        let capture = scenario.bob.audit_v5_probe.as_mut().unwrap();
        capture.projected(event, UpdateCause::WelcomeJoin);
        capture.reject_checkpoints = true;
        let before = scenario.updates().len();
        assert!(scenario.bob.accept_group_invite(&group).is_err());
        assert!(
            scenario
                .bob_app
                .group("bob", &hex::encode(group.as_slice()))
                .unwrap()
                .unwrap()
                .pending_confirmation
        );
        assert_eq!(scenario.updates().len(), before + 1);
        let failed = scenario.updates()[before];
        assert_eq!(failed.cause, UpdateCause::InviteConfirmation);
        assert_eq!(failed.checkpoint, Checkpoint::FailedBeforeCommit);
        assert_eq!(failed.invite_state, InviteState::Unknown);
        assert_eq!(
            scenario
                .capture()
                .projections
                .values()
                .copied()
                .collect::<Vec<_>>(),
            vec![UpdateCause::WelcomeJoin]
        );
        scenario
            .bob
            .audit_v5_probe
            .as_mut()
            .unwrap()
            .reject_checkpoints = false;
        scenario.bob.accept_group_invite(&group).unwrap();
        assert_eq!(scenario.updates().len(), before + 2);
        let accepted = scenario.updates()[before + 1];
        assert_eq!(accepted.cause, UpdateCause::InviteConfirmation);
        assert_eq!(accepted.checkpoint, Checkpoint::Committed);
        assert_eq!(accepted.invite_state, InviteState::Accepted);
        assert!(scenario.capture().projections.is_empty());
        scenario.assert_clean();
    })
    .await
    .expect("bounded acceptance retry scenario");
}

#[test]
fn probe_bounds_and_unknown_checkpoint_do_not_fabricate_success() {
    let mut capture = probe();
    let update = || PendingUpdate {
        group: GroupRef::from_group_id(b"variable group id").unwrap(),
        outer: NostrEventRef::from_validated_event_id(&[3; 32]),
        cause: UpdateCause::WelcomeJoin,
        invite: InviteState::PendingConfirmation,
        projection_key: None,
    };
    capture.finish_checkpoint(vec![update()], false, false);
    let Event::AppGroupUpdateFinished(row) = &capture.rows[0].fields().event else {
        panic!()
    };
    assert_eq!(row.checkpoint, Checkpoint::Unknown);
    assert_eq!(row.invite_state, InviteState::Unknown);
    for _ in 0..MAX_ROWS + 1 {
        capture.finish_checkpoint(vec![update()], true, false);
    }
    assert_eq!(capture.rows.len(), MAX_ROWS);
    assert_eq!(capture.dropped, 2);
    assert!(capture.bytes <= MAX_BYTES);
    assert_eq!(capture.invalid, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn baseline_marks_an_invalid_member_identity_as_partial_and_counts_accounts() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group_id = scenario.create().await;
        let group = scenario.alice.runtime.group_record(&group_id).unwrap();
        let mut capture = probe();

        let mut invalid = group.clone();
        invalid.members[0].id = cgka_traits::types::MemberId::new(Vec::new());
        capture.baseline(&invalid, None, None, BaselineReason::Opened, None);
        let Event::GroupBaseline(row) = &capture.rows[0].fields().event else {
            panic!("expected baseline");
        };
        assert_eq!(row.capture, Capture::Partial);
        assert!(!row.members_complete);
        assert!(row.limitations.contains(&Limitation::MemberIdentityInvalid));

        // A second leaf of one account is that account's other device, not
        // an identity fault: the baseline lists and counts the account once.
        let mut second_device = group;
        second_device.members.push(second_device.members[0].clone());
        capture.baseline(&second_device, None, None, BaselineReason::Opened, None);
        let Event::GroupBaseline(row) = &capture.rows[1].fields().event else {
            panic!("expected baseline");
        };
        assert_eq!(row.members.len(), 2);
        assert_eq!(row.member_count, Some(2));
        assert!(!row.limitations.contains(&Limitation::MemberIdentityInvalid));
    })
    .await
    .expect("bounded baseline identity scenario");
}

/// A device that has not committed since its Add keeps the leaf its
/// KeyPackage built, and that KeyPackage's lifetime with it. Once the lifetime
/// ends, a joiner that judges it refuses every Welcome into the group, so the
/// baseline is followed by a row naming each such account with that
/// lifetime's end, and nothing for an account whose leaves have all committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn added_leaves_name_an_invitee_still_on_its_added_leaf() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group_id = scenario.create().await;
        let rows = &scenario.sender_capture().rows;
        let (at, added) = rows
            .iter()
            .enumerate()
            .find_map(|(at, row)| match &row.fields().event {
                Event::GroupAddedLeaves(added) => Some((at, added.clone())),
                _ => None,
            })
            .expect("added leaves row");
        assert!(matches!(
            &rows[at - 1].fields().event,
            Event::GroupBaseline(baseline) if baseline.reason == BaselineReason::Created
        ));
        assert_eq!(added.reason, BaselineReason::Created);
        assert!(added.members_complete);

        // Bob was added and has not joined, let alone committed. Alice's
        // founding commit replaced the leaf she created the group with.
        let bob = cgka_traits::types::MemberId::new(hex::decode(&scenario.bob_id).unwrap());
        let not_after = scenario
            .alice
            .runtime
            .member_add_leaf_not_afters(&group_id)
            .unwrap()[&bob];
        assert_eq!(
            added.members,
            vec![AddedLeafMember {
                member_ref: MemberRef::from_member_identity(bob.as_slice()).unwrap(),
                add_leaf_not_after: not_after.into(),
            }]
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(not_after > now, "a fresh KeyPackage has not expired");
    })
    .await
    .expect("bounded added leaves scenario");
}

/// More accounts than a row holds keep the earliest lifetimes, the ones
/// holding invites back, listed in member order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn added_leaves_past_the_member_limit_keep_the_earliest_lifetimes() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut scenario = Scenario::new().await;
        let group_id = scenario.create().await;
        let group = scenario.alice.runtime.group_record(&group_id).unwrap();
        let account = |i: u64| cgka_traits::types::MemberId::new(vec![i as u8 + 1; 32]);
        let not_afters = (0..=MAX_MEMBERS as u64)
            .map(|i| (account(i), 1_000 + i))
            .collect::<HashMap<_, _>>();
        let mut capture = probe();
        capture.baseline(
            &group,
            None,
            Some(&not_afters),
            BaselineReason::Opened,
            None,
        );
        let Event::GroupAddedLeaves(row) = &capture.rows[1].fields().event else {
            panic!("expected added leaves after the baseline");
        };
        assert!(!row.members_complete);
        assert_eq!(row.members.len(), MAX_MEMBERS);
        assert!(
            row.members
                .windows(2)
                .all(|pair| pair[0].member_ref < pair[1].member_ref)
        );
        let latest =
            MemberRef::from_member_identity(account(MAX_MEMBERS as u64).as_slice()).unwrap();
        assert!(
            row.members.iter().all(|member| member.member_ref != latest),
            "the latest lifetime is the one left out"
        );
        assert_eq!(capture.invalid, 0);
    })
    .await
    .expect("bounded added leaves limit scenario");
}

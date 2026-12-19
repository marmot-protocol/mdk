// Two devices of one account. Welcomes are gift-wrapped to the account, so
// each device receives the rumor for every KeyPackage an inviter added, and
// joins only through the one that names its own (`protocol-core/joining.md`,
// "Delivery"). These devices use the real Nostr peeler, so a delivery carries
// its rumor's `e` claim to the engine.

fn nostr_device_session(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    account: &[u8],
) -> AccountDeviceSession {
    nostr_device_session_with_sealer(path, key, account, Arc::new(nostr_sealer(account)))
}

fn nostr_sealer(account: &[u8]) -> transport_nostr_peeler::NostrInboxSealer {
    transport_nostr_peeler::NostrInboxSealer::new(
        Arc::new(deterministic_nostr_keys(account)),
        Arc::new(marmot_session::SystemWallClock),
    )
}

async fn recovery_control(
    account: &[u8],
    carrier: &TransportMessage,
) -> cgka_traits::AuthenticatedGroupRecovery {
    let peeled = nostr_sealer(account).unseal(carrier).await.unwrap();
    let PeeledContent::GroupRecovery { recovery } = peeled.content else {
        panic!("expected authenticated recovery control");
    };
    *recovery
}

fn nostr_device_session_with_sealer(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    account: &[u8],
    sealer: Arc<dyn InboxSealer>,
) -> AccountDeviceSession {
    AccountDeviceSession::open(nostr_device_config(path, key, account, sealer)).unwrap()
}

fn nostr_device_config(
    path: impl Into<std::path::PathBuf>,
    key: &SqlCipherKey,
    account: &[u8],
    sealer: Arc<dyn InboxSealer>,
) -> SessionConfig {
    use cgka_traits::app_components::NOSTR_ROUTING_COMPONENT_ID;
    let keys = deterministic_nostr_keys(account);
    let mut components = default_group_components();
    components.insert(NOSTR_ROUTING_COMPONENT_ID);
    SessionConfig::new(
        path,
        SqlCipherKey::new(key.as_secret_str()).unwrap(),
        pad32(account),
        Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
        sealer,
    )
    .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner { keys }))
    .protocol_profile(ProtocolProfile::Current)
    .supported_app_components(components)
}

fn nostr_routing() -> AppComponentData {
    use cgka_traits::app_components::{
        NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, encode_nostr_routing_v1,
    };
    let routing = NostrRoutingV1::new([0x5a; 32], vec!["wss://group.example".into()]).unwrap();
    AppComponentData {
        component_id: NOSTR_ROUTING_COMPONENT_ID,
        data: encode_nostr_routing_v1(&routing).unwrap(),
    }
}

/// Static routing a test extends once it knows a group's id.
#[derive(Clone)]
struct SharedRouting(Arc<Mutex<StaticTransportRouting>>);

impl SharedRouting {
    fn update(&self, extend: impl FnOnce(StaticTransportRouting) -> StaticTransportRouting) {
        let mut routing = self.0.lock().unwrap();
        *routing = extend(routing.clone());
    }
}

impl TransportRoutingPolicy for SharedRouting {
    fn local_inbox_endpoints(&self) -> Vec<TransportEndpoint> {
        TransportRoutingPolicy::local_inbox_endpoints(&*self.0.lock().unwrap())
    }

    fn key_package_endpoints(&self) -> Vec<TransportEndpoint> {
        TransportRoutingPolicy::key_package_endpoints(&*self.0.lock().unwrap())
    }

    fn group_subscriptions(&self) -> Vec<cgka_traits::TransportGroupSubscription> {
        TransportRoutingPolicy::group_subscriptions(&*self.0.lock().unwrap())
    }

    fn publish_target(
        &self,
        message: &TransportMessage,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        match &message.envelope {
            TransportEnvelope::Welcome { recipient } => self.inbox_target(recipient),
            _ => self.0.lock().unwrap().publish_target(message),
        }
    }

    fn inbox_target(
        &self,
        recipient: &MemberId,
    ) -> Result<TransportPublishTarget, TransportRoutingError> {
        self.0.lock().unwrap().inbox_target(recipient)
    }

    fn required_acks(&self, target: &TransportPublishTarget) -> usize {
        TransportRoutingPolicy::required_acks(&*self.0.lock().unwrap(), target)
    }
}

/// One device of an account, with its own database and a published
/// KeyPackage.
struct Device {
    runtime: AccountDeviceRuntime<RecordingAdapter, SharedRouting, RecordingKeyPackages>,
    /// What the runtime publishes, and where. Only the test-policy
    /// tagged-sibling tests read them.
    adapter: RecordingAdapter,
    routing: SharedRouting,
    /// The device's current KeyPackage as an inviter fetches it, carrying the
    /// id of its publication for the inviter to name in the rumor.
    key_package: cgka_traits::engine::KeyPackage,
}

impl Device {
    async fn open(path: std::path::PathBuf, key: &SqlCipherKey, account: &[u8]) -> Self {
        let mut device = Self::with_session(
            nostr_device_session(path, key, account),
            cgka_traits::engine::KeyPackage::new(Vec::new()),
        );
        device.publish().await;
        device
    }

    fn with_session(
        session: AccountDeviceSession,
        key_package: cgka_traits::engine::KeyPackage,
    ) -> Self {
        let adapter = RecordingAdapter::default();
        let routing = SharedRouting(Arc::new(Mutex::new(
            StaticTransportRouting::new(vec![])
                .key_package_endpoints(vec![TransportEndpoint("wss://keys.example".into())]),
        )));
        Self {
            runtime: AccountDeviceRuntime::new(
                session,
                adapter.clone(),
                routing.clone(),
                RecordingKeyPackages::default(),
            ),
            adapter,
            routing,
            key_package,
        }
    }

    /// Close the device and open its database again, as after an app update.
    fn reopen(self, path: std::path::PathBuf, key: &SqlCipherKey, account: &[u8]) -> Self {
        let Self {
            runtime,
            key_package,
            ..
        } = self;
        drop(runtime);
        Self::with_session(nostr_device_session(path, key, account), key_package)
    }

    async fn publish(&mut self) {
        let key_package = self.runtime.publish_fresh_key_package().await.unwrap();
        let event_id = self.lifecycle().authored_event_id.unwrap();
        self.key_package = cgka_traits::engine::KeyPackage {
            source: Some(cgka_traits::engine::KeyPackageSource { event_id }),
            ..key_package
        };
    }

    fn lifecycle(&self) -> cgka_traits::KeyPackageLifecycleState {
        self.runtime
            .key_package_maintenance_status()
            .unwrap()
            .unwrap()
    }

    async fn ingest(&mut self, welcome: &TransportMessage) -> marmot_session::IngestEffects {
        self.runtime
            .session_mut()
            .ingest(welcome.clone())
            .await
            .unwrap()
    }

    /// Ingest `welcomes` in order, keeping each delivery's effects.
    async fn ingest_all(
        &mut self,
        welcomes: &[&TransportMessage],
    ) -> Vec<marmot_session::IngestEffects> {
        let mut results = Vec::new();
        for welcome in welcomes {
            results.push(self.ingest(welcome).await);
        }
        results
    }

    fn rejoin_offers(&self, group_id: &GroupId) -> Vec<MessageId> {
        self.runtime
            .pending_group_rejoins_for(group_id)
            .unwrap()
            .into_iter()
            .map(|offer| offer.message_id)
            .collect()
    }
}

fn ignored(category: cgka_traits::ingest::InputRejectionCategory) -> cgka_traits::IngestOutcome {
    cgka_traits::IngestOutcome::Ignored { category }
}

fn not_addressed() -> cgka_traits::IngestOutcome {
    ignored(cgka_traits::ingest::InputRejectionCategory::NotAddressedToThisDevice)
}

fn duplicate() -> cgka_traits::IngestOutcome {
    ignored(cgka_traits::ingest::InputRejectionCategory::Duplicate)
}

fn outcomes(results: &[marmot_session::IngestEffects]) -> Vec<cgka_traits::IngestOutcome> {
    results
        .iter()
        .map(|effects| effects.outcome.clone())
        .collect()
}

/// The groups joined across `results`, with the delivery each came through.
fn joins(results: &[marmot_session::IngestEffects]) -> Vec<(GroupId, MessageId)> {
    results
        .iter()
        .flat_map(|effects| &effects.effects.events)
        .filter_map(|event| match event {
            GroupEvent::GroupJoined {
                group_id,
                via_welcome,
                ..
            } => Some((group_id.clone(), via_welcome.clone())),
            _ => None,
        })
        .collect()
}

/// Peel `welcome` as a device of `account` would: the KeyPackage publication
/// its rumor names, and the MLS Welcome it carries.
async fn rumor(welcome: &TransportMessage, account: &[u8]) -> (MessageId, Vec<u8>) {
    let (peeled, provenance) = nostr_sealer(account)
        .unseal_with_provenance(welcome)
        .await
        .unwrap();
    let PeeledContent::Welcome { bytes, .. } = peeled.content else {
        panic!("a Welcome rumor peels to Welcome content");
    };
    let provenance = provenance.expect("Welcome has authenticated provenance");
    (
        MessageId::new(
            provenance
                .key_package_event_id
                .expect("Welcome provenance carries KeyPackage event id")
                .to_vec(),
        ),
        bytes,
    )
}

/// A rumor from `inviter` to `account` carrying `welcome_bytes` and naming
/// `key_package_event_id`.
async fn rewrapped(
    inviter: &[u8],
    account: &[u8],
    welcome_bytes: Vec<u8>,
    key_package_event_id: MessageId,
) -> TransportMessage {
    nostr_sealer(inviter)
        .seal_welcome(&OutboundWelcome {
            local_id: MessageId::new(Vec::new()),
            recipient: MemberId::new(pad32(account)),
            payload: EncryptedPayload {
                ciphertext: welcome_bytes,
                aad: Vec::new(),
            },
            metadata: Some(cgka_traits::engine::WelcomeMetadata::published(
                key_package_event_id,
                vec![TransportEndpoint("wss://group.example".into())],
            )),
        })
        .await
        .unwrap()
}

/// The inviter's side of adding devices of `account` in one Commit: one rumor
/// per added KeyPackage, each gift-wrapped to the account and naming that
/// KeyPackage, carrying only that KeyPackage's `EncryptedGroupSecrets` entry.
/// Returns the rumors in the order of `key_packages`.
async fn rumors_for(
    welcomes: &[TransportMessage],
    account: &[u8],
    key_packages: &[&cgka_traits::engine::KeyPackage],
) -> Vec<TransportMessage> {
    use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn};
    use tls_codec::Deserialize as _;

    assert_eq!(
        welcomes.len(),
        key_packages.len(),
        "one rumor per KeyPackage"
    );
    let account_id = MemberId::new(pad32(account));
    let mut named = Vec::new();
    for welcome in welcomes {
        assert!(matches!(
            &welcome.envelope,
            TransportEnvelope::Welcome { recipient } if recipient == &account_id
        ));
        let (names, welcome_bytes) = rumor(welcome, account).await;
        named.push((names, welcome_bytes, welcome));
    }
    if key_packages.len() >= 2 {
        let distinct: std::collections::BTreeSet<_> =
            named.iter().map(|(_, bytes, _)| bytes.clone()).collect();
        assert_eq!(
            distinct.len(),
            named.len(),
            "each co-device delivery must have distinct Welcome bytes"
        );
    }
    key_packages
        .iter()
        .map(|key_package| {
            let [(_, welcome_bytes, welcome)] = named
                .iter()
                .filter(|(names, _, _)| names == &publication_id(key_package))
                .collect::<Vec<_>>()[..]
            else {
                panic!("exactly one rumor names each KeyPackage");
            };
            let msg = MlsMessageIn::tls_deserialize_exact(welcome_bytes.as_slice()).unwrap();
            let MlsMessageBodyIn::Welcome(parsed) = msg.extract() else {
                panic!("expected Welcome");
            };
            assert_eq!(parsed.secrets().len(), 1);
            assert_eq!(
                parsed.secrets()[0].new_member().as_slice(),
                key_package_ref(key_package).as_slice()
            );
            (*welcome).clone()
        })
        .collect()
}

/// Merge two single-recipient Welcomes from the same Commit into one legacy
/// multi-recipient Welcome carrying both `EncryptedGroupSecrets` entries.
fn combine_legacy_multi_recipient_welcome(first: &[u8], second: &[u8]) -> Vec<u8> {
    use openmls::prelude::{
        Ciphersuite, EncryptedGroupSecrets, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion,
        WireFormat,
    };
    use tls_codec::{Deserialize as _, Serialize as _, VLByteSlice, VLBytes};

    let mut reader = first;
    let version = ProtocolVersion::tls_deserialize(&mut reader).unwrap();
    let wire_format = WireFormat::tls_deserialize(&mut reader).unwrap();
    assert_eq!(wire_format, WireFormat::Welcome);
    let cipher_suite = Ciphersuite::tls_deserialize(&mut reader).unwrap();
    let mut secrets = Vec::<EncryptedGroupSecrets>::tls_deserialize(&mut reader).unwrap();
    let encrypted_group_info = VLBytes::tls_deserialize(&mut reader).unwrap();
    assert!(reader.is_empty());

    let msg = MlsMessageIn::tls_deserialize_exact(second).unwrap();
    let MlsMessageBodyIn::Welcome(other) = msg.extract() else {
        panic!("expected Welcome");
    };
    secrets.extend_from_slice(other.secrets());

    let mut combined = Vec::new();
    version.tls_serialize(&mut combined).unwrap();
    wire_format.tls_serialize(&mut combined).unwrap();
    cipher_suite.tls_serialize(&mut combined).unwrap();
    secrets.as_slice().tls_serialize(&mut combined).unwrap();
    VLByteSlice(encrypted_group_info.as_slice())
        .tls_serialize(&mut combined)
        .unwrap();
    combined
}

async fn create_group(
    inviter: &mut AccountDeviceSession,
    members: &[&cgka_traits::engine::KeyPackage],
    name: &str,
) -> (GroupId, Vec<TransportMessage>) {
    create_group_in(inviter, members, name, cgka_traits::DEFAULT_CIPHERSUITE_ID).await
}

async fn create_group_in(
    inviter: &mut AccountDeviceSession,
    members: &[&cgka_traits::engine::KeyPackage],
    name: &str,
    ciphersuite: u16,
) -> (GroupId, Vec<TransportMessage>) {
    let request = CreateGroupRequest {
        name: name.into(),
        description: String::new(),
        members: members.iter().map(|&member| member.clone()).collect(),
        required_features: Vec::new(),
        app_components: vec![nostr_routing()],
        initial_admins: Vec::new(),
    };
    let created = if ciphersuite == cgka_traits::DEFAULT_CIPHERSUITE_ID {
        inviter.create_group(request).await
    } else {
        inviter
            .create_group_with_chosen_id_and_ciphersuite_and_audit_context(
                request,
                GroupId::new(vec![0xc2; 16]),
                ciphersuite,
                None,
                Timestamp(u64::MAX),
                Default::default(),
            )
            .await
    }
    .unwrap();
    let welcomes = match &created.effects.publish[..] {
        [PublishWork::FoundingGroupCreated { welcomes }] => welcomes.clone(),
        [PublishWork::GroupCreated { welcomes, pending }] => {
            let welcomes = seal_and_bind(inviter, welcomes).await;
            inviter.confirm_published(*pending).await.unwrap();
            welcomes
        }
        _ => panic!("expected group creation publish work"),
    };
    (created.group_id, welcomes)
}

async fn evolve(inviter: &mut AccountDeviceSession, intent: SendIntent) -> Vec<TransportMessage> {
    let effects = inviter.send(intent).await.unwrap();
    let [
        PublishWork::GroupEvolution {
            welcomes, pending, ..
        },
    ] = &effects.publish[..]
    else {
        panic!("expected one group evolution");
    };
    let welcomes = seal_and_bind(inviter, welcomes).await;
    inviter.confirm_published(*pending).await.unwrap();
    welcomes
}

/// A device's KeyPackage records changed only by the consumption of
/// `consumed`.
#[track_caller]
fn assert_only_consumed(
    before: &cgka_traits::KeyPackageLifecycleState,
    mut after: cgka_traits::KeyPackageLifecycleState,
    consumed: &cgka_traits::engine::KeyPackage,
) {
    assert!(after.last_consumed_at.is_some());
    assert_eq!(
        after.last_consumed_key_package_ref,
        Some(key_package_ref(consumed))
    );
    after.last_consumed_at = before.last_consumed_at;
    after.last_consumed_key_package_ref = before.last_consumed_key_package_ref.clone();
    assert_eq!(&after, before);
}

/// Peels as releases before this check did: the rumor's KeyPackage claim never
/// reached the engine.
struct ClaimlessSealer(transport_nostr_peeler::NostrInboxSealer);

#[async_trait]
impl InboxSealer for ClaimlessSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        let mut peeled = self.0.unseal(msg).await?;
        if let PeeledContent::Welcome {
            key_package_event_id,
            ..
        } = &mut peeled.content
        {
            *key_package_event_id = None;
        }
        Ok(peeled)
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        self.0.seal_welcome(welcome).await
    }

    async fn seal_group_recovery(
        &self,
        message: &cgka_traits::GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        self.0.seal_group_recovery(message, recipient).await
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        self.0.sealed_welcome_len(welcome)
    }
}

/// Bob, and two devices of Alice's account that have each published a
/// KeyPackage.
struct Account {
    /// Holds every database for the test's lifetime.
    _dir: tempfile::TempDir,
    bob: AccountDeviceSession,
    phone: Device,
    laptop: Device,
}

async fn alice_with_two_devices(label: &str) -> Account {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new(label).unwrap();
    let phone = Device::open(dir.path().join("alice-phone.sqlite"), &key, b"alice").await;
    let laptop = Device::open(dir.path().join("alice-laptop.sqlite"), &key, b"alice").await;
    let bob = nostr_device_session(dir.path().join("bob.sqlite"), &key, b"bob");
    assert_eq!(
        phone.runtime.session().self_id(),
        laptop.runtime.session().self_id()
    );
    assert_ne!(
        publication_id(&phone.key_package),
        publication_id(&laptop.key_package)
    );
    Account {
        _dir: dir,
        bob,
        phone,
        laptop,
    }
}

#[tokio::test]
async fn each_device_joins_only_through_its_own_rumor_in_either_order() {
    let Account {
        _dir,
        mut bob,
        mut phone,
        mut laptop,
        ..
    } = alice_with_two_devices("multi-device welcome order").await;
    let (phone_before, laptop_before) = (phone.lifecycle(), laptop.lifecycle());
    let (group_id, welcomes) = create_group(
        &mut bob,
        &[&phone.key_package, &laptop.key_package],
        "both at once",
    )
    .await;
    let [to_phone, to_laptop] = &rumors_for(
        &welcomes,
        b"alice",
        &[&phone.key_package, &laptop.key_package],
    )
    .await[..] else {
        unreachable!()
    };

    // The phone receives the laptop's rumor first, then both again.
    let results = phone
        .ingest_all(&[to_laptop, to_phone, to_laptop, to_phone])
        .await;
    assert_eq!(
        outcomes(&results),
        vec![
            not_addressed(),
            cgka_traits::IngestOutcome::Processed,
            duplicate(),
            duplicate(),
        ]
    );
    assert_eq!(
        joins(&results),
        vec![(group_id.clone(), to_phone.id.clone())]
    );

    // The laptop receives its own rumor first. The phone's, carrying the
    // Welcome it just joined, is still not addressed to it, and only a rumor
    // it already took is a duplicate.
    let results = laptop
        .ingest_all(&[to_laptop, to_phone, to_phone, to_laptop])
        .await;
    assert_eq!(
        outcomes(&results),
        vec![
            cgka_traits::IngestOutcome::Processed,
            not_addressed(),
            duplicate(),
            duplicate(),
        ]
    );
    assert_eq!(
        joins(&results),
        vec![(group_id.clone(), to_laptop.id.clone())]
    );

    // Co-device deliveries carry distinct Welcome bytes. When `to_phone` is
    // rejected as NotAddressedToThisDevice, classification comes from the
    // KeyPackage claim rather than hitting or poisoning the content dedup
    // marker: rewrapping `phone_bytes` under laptop's claim yields
    // MissingWelcomeKeyPackage (not Duplicate), while rewrapping under phone's
    // claim still yields NotAddressedToThisDevice. Rewrapping `laptop_bytes`
    // continues to deduplicate own content and classify phone's claim on
    // legacy multi-recipient Welcomes as NotAddressedToThisDevice.
    let (_, phone_bytes) = rumor(to_phone, b"alice").await;
    let (_, laptop_bytes) = rumor(to_laptop, b"alice").await;
    assert_ne!(phone_bytes, laptop_bytes);
    let phone_under_laptop_claim = rewrapped(
        b"bob",
        b"alice",
        phone_bytes.clone(),
        publication_id(&laptop.key_package),
    )
    .await;
    let phone_again = rewrapped(
        b"bob",
        b"alice",
        phone_bytes,
        publication_id(&phone.key_package),
    )
    .await;
    let own_again = rewrapped(
        b"bob",
        b"alice",
        laptop_bytes.clone(),
        publication_id(&laptop.key_package),
    )
    .await;
    let laptop_under_phone_claim = rewrapped(
        b"bob",
        b"alice",
        laptop_bytes,
        publication_id(&phone.key_package),
    )
    .await;
    let results = laptop
        .ingest_all(&[
            &phone_under_laptop_claim,
            &phone_again,
            &own_again,
            &laptop_under_phone_claim,
        ])
        .await;
    assert_eq!(
        outcomes(&results),
        vec![
            ignored(cgka_traits::ingest::InputRejectionCategory::MissingWelcomeKeyPackage),
            not_addressed(),
            duplicate(),
            not_addressed(),
        ]
    );
    assert!(joins(&results).is_empty());

    // Neither device holds an offer, and each consumed only its own
    // KeyPackage.
    for (device, before) in [(&phone, &phone_before), (&laptop, &laptop_before)] {
        assert!(device.rejoin_offers(&group_id).is_empty());
        assert_only_consumed(before, device.lifecycle(), &device.key_package);
    }
}

#[tokio::test]
async fn a_sibling_added_later_leaves_the_member_device_as_it_was() {
    let Account {
        _dir,
        mut bob,
        mut phone,
        mut laptop,
        ..
    } = alice_with_two_devices("multi-device later sibling").await;
    let (group_id, welcomes) = create_group(&mut bob, &[&phone.key_package], "phone first").await;
    let [to_phone] = &rumors_for(&welcomes, b"alice", &[&phone.key_package]).await[..] else {
        unreachable!()
    };
    assert_eq!(
        phone.ingest(to_phone).await.outcome,
        cgka_traits::IngestOutcome::Processed
    );
    let phone_epoch = phone.runtime.session().epoch(&group_id).unwrap();
    let phone_before = phone.lifecycle();

    // The laptop's Welcome opens with no KeyPackage the phone holds, which
    // the phone used to record as a failed join.
    let welcomes = evolve(
        &mut bob,
        SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![laptop.key_package.clone()],
            initial_admins: Vec::new(),
        },
    )
    .await;
    let [to_laptop] = &rumors_for(&welcomes, b"alice", &[&laptop.key_package]).await[..] else {
        unreachable!()
    };
    let results = phone.ingest_all(&[to_laptop, to_laptop]).await;
    assert_eq!(outcomes(&results), vec![not_addressed(), duplicate()]);
    assert_eq!(
        phone.runtime.session().epoch(&group_id).unwrap(),
        phone_epoch
    );
    assert_eq!(phone.lifecycle(), phone_before);

    let results = laptop.ingest_all(&[to_laptop]).await;
    assert_eq!(joins(&results), vec![(group_id, to_laptop.id.clone())]);
}

#[tokio::test]
async fn a_rumor_naming_an_unknown_key_package_is_ignored_like_a_siblings() {
    let Account {
        _dir,
        mut bob,
        mut phone,
        ..
    } = alice_with_two_devices("multi-device unknown key package").await;
    let before = phone.lifecycle();
    let (group_id, welcomes) = create_group(&mut bob, &[&phone.key_package], "unknown claim").await;
    let [to_phone] = &rumors_for(&welcomes, b"alice", &[&phone.key_package]).await[..] else {
        unreachable!()
    };
    // The phone's own Welcome, named under a KeyPackage nobody published.
    let (_, welcome_bytes) = rumor(to_phone, b"alice").await;
    let unknown = rewrapped(
        b"bob",
        b"alice",
        welcome_bytes,
        MessageId::new(vec![0x99; 32]),
    )
    .await;

    let results = phone.ingest_all(&[&unknown, &unknown]).await;
    assert_eq!(outcomes(&results), vec![not_addressed(), duplicate()]);
    assert_eq!(phone.lifecycle(), before);
    assert!(matches!(
        phone.runtime.session().epoch(&group_id),
        Err(cgka_traits::EngineError::UnknownGroup(unknown)) if unknown == group_id
    ));

    let results = phone.ingest_all(&[to_phone, &unknown]).await;
    assert_eq!(
        outcomes(&results),
        vec![cgka_traits::IngestOutcome::Processed, duplicate()]
    );
    assert_eq!(joins(&results), vec![(group_id, to_phone.id.clone())]);
    assert_only_consumed(&before, phone.lifecycle(), &phone.key_package);
}

#[tokio::test]
async fn a_siblings_rumor_never_becomes_a_rejoin_offer() {
    let Account {
        _dir,
        mut bob,
        mut phone,
        mut laptop,
        ..
    } = alice_with_two_devices("multi-device rejoin").await;
    let (group_id, welcomes) = create_group(&mut bob, &[&phone.key_package], "rejoin").await;
    let [to_phone] = &rumors_for(&welcomes, b"alice", &[&phone.key_package]).await[..] else {
        unreachable!()
    };
    assert_eq!(
        phone.ingest(to_phone).await.outcome,
        cgka_traits::IngestOutcome::Processed
    );

    // Bob removes Alice while the phone is offline, then adds the phone's next
    // KeyPackage and the laptop in one Commit. The phone still holds the
    // group, and the one Welcome opens with its new KeyPackage too.
    evolve(
        &mut bob,
        SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![phone.runtime.session().self_id()],
        },
    )
    .await;
    phone.publish().await;
    let phone_before = phone.lifecycle();
    let welcomes = evolve(
        &mut bob,
        SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![phone.key_package.clone(), laptop.key_package.clone()],
            initial_admins: Vec::new(),
        },
    )
    .await;
    let [to_phone, to_laptop] = &rumors_for(
        &welcomes,
        b"alice",
        &[&phone.key_package, &laptop.key_package],
    )
    .await[..] else {
        unreachable!()
    };

    let results = phone.ingest_all(&[to_laptop]).await;
    assert_eq!(outcomes(&results), vec![not_addressed()]);
    assert!(phone.rejoin_offers(&group_id).is_empty());
    assert_eq!(phone.lifecycle(), phone_before);

    let results = phone.ingest_all(&[to_phone, to_laptop]).await;
    assert_eq!(
        outcomes(&results)[0],
        cgka_traits::IngestOutcome::LocalState {
            state: cgka_traits::LocalIngestState::RejoinConfirmationRequired,
        }
    );
    assert_eq!(phone.rejoin_offers(&group_id), vec![to_phone.id.clone()]);

    let results = laptop.ingest_all(&[to_phone, to_laptop]).await;
    assert_eq!(outcomes(&results)[0], not_addressed());
    assert_eq!(joins(&results), vec![(group_id, to_laptop.id.clone())]);
}

#[tokio::test]
async fn a_key_package_retained_without_its_publication_id_still_opens_its_welcome() {
    let Account {
        _dir,
        mut bob,
        mut phone,
        ..
    } = alice_with_two_devices("multi-device legacy retained").await;
    let legacy = phone.key_package.clone();
    let (group_id, welcomes) = create_group(&mut bob, &[&phone.key_package], "legacy").await;
    let [to_phone] = &rumors_for(&welcomes, b"alice", &[&phone.key_package]).await[..] else {
        unreachable!()
    };

    // The phone replaces its KeyPackage, and its record of the old one
    // predates publication ids, as records written by earlier releases do.
    phone.publish().await;
    let mut lifecycle = phone.lifecycle();
    let retained = lifecycle
        .retained_private_material
        .iter_mut()
        .find(|material| material.key_package.bytes == legacy.bytes)
        .expect("the replaced KeyPackage keeps its private material");
    assert_eq!(retained.authored_event_id, Some(publication_id(&legacy)));
    retained.authored_event_id = None;
    phone
        .runtime
        .session()
        .put_key_package_lifecycle(&lifecycle)
        .unwrap();

    // The rumor names a publication the phone has no record of, but the
    // Welcome opens with a KeyPackage it holds and cannot attribute to any
    // publication: one of its own from before ids were recorded.
    let results = phone.ingest_all(&[to_phone]).await;
    assert_eq!(joins(&results), vec![(group_id, to_phone.id.clone())]);
}

#[tokio::test]
async fn a_welcome_naming_a_superseded_key_package_still_joins() {
    let Account {
        _dir,
        mut bob,
        mut phone,
        ..
    } = alice_with_two_devices("multi-device superseded").await;
    // Bob fetched the phone's KeyPackage just before the phone replaced it.
    let fetched = phone.key_package.clone();
    phone.publish().await;
    let before = phone.lifecycle();
    let (group_id, welcomes) = create_group(&mut bob, &[&fetched], "superseded").await;
    let [to_phone] = &rumors_for(&welcomes, b"alice", &[&fetched]).await[..] else {
        unreachable!()
    };

    let results = phone.ingest_all(&[to_phone]).await;
    assert_eq!(joins(&results), vec![(group_id, to_phone.id.clone())]);
    let after = phone.lifecycle();
    assert_eq!(
        after.current_key_package_ref,
        before.current_key_package_ref
    );
    assert!(
        after
            .retained_private_material
            .iter()
            .any(|material| material.key_package.bytes == fetched.bytes && material.consumed)
    );
}

/// The phone holds a group Bob has since removed Alice from, and Bob's next
/// Commit adds the phone's new KeyPackage and the laptop. The phone runs a
/// release from before deliveries were checked against its KeyPackages.
/// Returns the phone, the group, and the rumors to the phone and to the
/// laptop.
async fn rejoin_before_the_upgrade(
    dir: &tempfile::TempDir,
    key: &SqlCipherKey,
) -> (Device, GroupId, TransportMessage, TransportMessage) {
    let path = dir.path().join("alice-phone.sqlite");
    let mut phone = Device::with_session(
        nostr_device_session_with_sealer(
            path,
            key,
            b"alice",
            Arc::new(ClaimlessSealer(nostr_sealer(b"alice"))),
        ),
        cgka_traits::engine::KeyPackage::new(Vec::new()),
    );
    phone.publish().await;
    let laptop = Device::open(dir.path().join("alice-laptop.sqlite"), key, b"alice").await;
    let mut bob = nostr_device_session(dir.path().join("bob.sqlite"), key, b"bob");
    let (group_id, welcomes) = create_group(&mut bob, &[&phone.key_package], "upgrade").await;
    let [to_phone] = &rumors_for(&welcomes, b"alice", &[&phone.key_package]).await[..] else {
        unreachable!()
    };
    assert_eq!(
        phone.ingest(to_phone).await.outcome,
        cgka_traits::IngestOutcome::Processed
    );
    evolve(
        &mut bob,
        SendIntent::RemoveMembers {
            group_id: group_id.clone(),
            members: vec![phone.runtime.session().self_id()],
        },
    )
    .await;
    phone.publish().await;
    let welcomes = evolve(
        &mut bob,
        SendIntent::Invite {
            group_id: group_id.clone(),
            key_packages: vec![phone.key_package.clone(), laptop.key_package.clone()],
            initial_admins: Vec::new(),
        },
    )
    .await;
    let [to_phone, to_laptop] = &rumors_for(
        &welcomes,
        b"alice",
        &[&phone.key_package, &laptop.key_package],
    )
    .await[..] else {
        unreachable!()
    };
    // Simulate a pre-PR1 inviter that shipped one shared two-entry Welcome to
    // both devices so the upgrade-rejoin migration path stays covered.
    let (_, phone_bytes) = rumor(to_phone, b"alice").await;
    let (_, laptop_bytes) = rumor(to_laptop, b"alice").await;
    let legacy_shared = combine_legacy_multi_recipient_welcome(&phone_bytes, &laptop_bytes);
    let legacy_to_phone = rewrapped(
        b"bob",
        b"alice",
        legacy_shared.clone(),
        publication_id(&phone.key_package),
    )
    .await;
    let legacy_to_laptop = rewrapped(
        b"bob",
        b"alice",
        legacy_shared,
        publication_id(&laptop.key_package),
    )
    .await;
    (phone, group_id, legacy_to_phone, legacy_to_laptop)
}

fn rejoin_required() -> cgka_traits::IngestOutcome {
    cgka_traits::IngestOutcome::LocalState {
        state: cgka_traits::LocalIngestState::RejoinConfirmationRequired,
    }
}

struct RejoinRecordingSealer {
    inner: transport_nostr_peeler::NostrInboxSealer,
    unseals: Mutex<Vec<MessageId>>,
}

#[async_trait]
impl InboxSealer for RejoinRecordingSealer {
    async fn unseal(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        self.unseals.lock().unwrap().push(msg.id.clone());
        self.inner.unseal(msg).await
    }

    async fn seal_welcome(
        &self,
        welcome: &OutboundWelcome,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.seal_welcome(welcome).await
    }

    async fn seal_group_recovery(
        &self,
        message: &cgka_traits::GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.seal_group_recovery(message, recipient).await
    }

    fn sealed_welcome_len(&self, welcome: &OutboundWelcome) -> usize {
        self.inner.sealed_welcome_len(welcome)
    }
}

#[tokio::test]
async fn automatic_rejoin_unseals_only_the_first_successful_offer_for_a_group() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("automatic rejoin offers").unwrap();
    let clock = Arc::new(cgka_engine::convergence_clock::ManualConvergenceClock::new(
        0,
        unix_now() * 1_000,
    ));
    let sealer = Arc::new(RejoinRecordingSealer {
        inner: nostr_sealer(b"alice"),
        unseals: Mutex::default(),
    });
    let mut phone = Device::with_session(
        AccountDeviceSession::open(
            nostr_device_config(
                dir.path().join("alice.sqlite"),
                &key,
                b"alice",
                sealer.clone(),
            )
            .convergence_clock_for_test(clock.clone()),
        )
        .unwrap(),
        cgka_traits::engine::KeyPackage::new(Vec::new()),
    );
    phone.publish().await;
    let mut bob = nostr_device_session(dir.path().join("bob.sqlite"), &key, b"bob");
    let (group_id, welcomes) = create_group(&mut bob, &[&phone.key_package], "rejoin offers").await;
    assert_eq!(
        phone.ingest(&welcomes[0]).await.outcome,
        cgka_traits::IngestOutcome::Processed
    );

    let mut first_removal = None;
    let mut offers = Vec::new();
    for _ in 0..2 {
        let removal = bob
            .send(SendIntent::RemoveMembers {
                group_id: group_id.clone(),
                members: vec![phone.runtime.self_id()],
            })
            .await
            .unwrap();
        let [PublishWork::GroupEvolution { msg, pending, .. }] = removal.publish.as_slice() else {
            panic!("expected removal commit");
        };
        first_removal.get_or_insert_with(|| msg.clone());
        bob.confirm_published(*pending).await.unwrap();

        phone.publish().await;
        let welcomes = evolve(
            &mut bob,
            SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: vec![phone.key_package.clone()],
                initial_admins: Vec::new(),
            },
        )
        .await;
        assert_eq!(phone.ingest(&welcomes[0]).await.outcome, rejoin_required());
        offers.push(welcomes[0].id.clone());
    }
    assert_eq!(phone.rejoin_offers(&group_id), offers);
    sealer.unseals.lock().unwrap().clear();

    let mut token = phone
        .runtime
        .pending_group_rejoins_for(&group_id)
        .unwrap()
        .remove(0)
        .rejoin
        .unwrap()
        .local_state_token;
    token[0] ^= 1;
    let stale = phone
        .runtime
        .confirm_group_rejoin(&offers[0], &token)
        .await
        .unwrap_err();
    assert!(matches!(
        stale.as_engine_error(),
        cgka_traits::error::EngineError::InvalidTransition(_)
    ));
    assert!(sealer.unseals.lock().unwrap().is_empty());

    let session = phone.runtime.session_mut();
    session.ingest(first_removal.unwrap()).await.unwrap();
    if let Some(delay) = session
        .prepare_convergence_cutoff_delay_ms(&group_id)
        .unwrap()
    {
        clock.advance_ms(delay.saturating_add(1));
        session.advance_convergence(&group_id).await.unwrap();
    }
    assert!(session.group_record(&group_id).unwrap().removed);
    assert!(session.retry_rejoins_after_trusted_removal().await.unwrap());
    assert!(!session.group_record(&group_id).unwrap().removed);
    assert!(phone.rejoin_offers(&group_id).is_empty());
    assert_eq!(*sealer.unseals.lock().unwrap(), offers[..1]);
}

#[tokio::test]
async fn an_offer_stored_before_the_upgrade_under_a_siblings_rumor_still_rejoins() {
    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("multi-device upgrade offer").unwrap();
    let (mut phone, group_id, to_phone, to_laptop) = rejoin_before_the_upgrade(&dir, &key).await;
    // The old release offers the laptop's rumor, which also opens with the
    // phone's KeyPackage, and keeps that first copy when the phone's own
    // rumor arrives.
    let results = phone.ingest_all(&[&to_laptop, &to_phone]).await;
    assert_eq!(
        outcomes(&results),
        vec![rejoin_required(), rejoin_required()]
    );
    assert_eq!(phone.rejoin_offers(&group_id), vec![to_laptop.id.clone()]);

    // After the update the stored offer is still the phone's to confirm: its
    // Welcome opens with the phone's own KeyPackage, and the phone's own
    // rumor is long past the transport cursor.
    let mut phone = phone.reopen(dir.path().join("alice-phone.sqlite"), &key, b"alice");
    assert_eq!(phone.ingest(&to_phone).await.outcome, rejoin_required());
    assert_eq!(phone.rejoin_offers(&group_id), vec![to_laptop.id.clone()]);
    let offer = phone
        .runtime
        .pending_group_rejoins_for(&group_id)
        .unwrap()
        .remove(0);
    let joined = phone
        .runtime
        .confirm_group_rejoin(&offer.message_id, &offer.rejoin.unwrap().local_state_token)
        .await
        .unwrap();
    assert_eq!(joined, group_id);
    assert_eq!(
        phone.lifecycle().last_consumed_key_package_ref,
        Some(key_package_ref(&phone.key_package))
    );
}

/// The publication an inviter names when it adds `key_package`.
fn publication_id(key_package: &cgka_traits::engine::KeyPackage) -> MessageId {
    key_package.source.clone().unwrap().event_id
}

/// An invite's `welcome_prepared` row names the KeyPackage its Welcome was
/// built for. Here the inviter is handed a fresh KeyPackage of the phone,
/// already in the group, before the laptop's; the engine skips the phone's,
/// so the one Welcome, the laptop's, must name the laptop's publication, not
/// the first one of the account.
#[tokio::test]
async fn an_invite_prepared_row_names_the_key_package_its_welcome_answers() {
    let Account {
        _dir: dir,
        mut phone,
        laptop,
        ..
    } = alice_with_two_devices("invite prepared row").await;
    let key = SqlCipherKey::new("invite prepared row").unwrap();
    let mut bob = Device::open(dir.path().join("bob-runtime.sqlite"), &key, b"bob").await;
    let (group_id, _) = create_group(
        bob.runtime.session_mut(),
        &[&phone.key_package],
        "phone first",
    )
    .await;
    phone.publish().await;
    bob.routing.update(|routing| {
        routing.with_group_route(
            group_id.clone(),
            vec![0x5a; 32],
            vec![TransportEndpoint("wss://group.example".into())],
        )
    });
    let audit_path = dir.path().join("bob-audit-v5.jsonl");
    bob.runtime
        .audit_recorder()
        .swap(v5_audit_recorder(&audit_path));

    let prepared = bob
        .runtime
        .confirm_host_change_without_publish_with_audit_context(
            SendIntent::Invite {
                group_id,
                key_packages: vec![phone.key_package.clone(), laptop.key_package.clone()],
                initial_admins: Vec::new(),
            },
            marmot_forensics::AuditEventContext::default(),
        )
        .await
        .unwrap();
    let marmot_session::PreparedSessionSend::Commit(commit) = prepared else {
        panic!("expected a staged invite commit");
    };
    assert_eq!(commit.welcomes().len(), 1, "the phone is already a member");

    let laptop_ref = marmot_forensics::v5::NostrEventRef::from_validated_event_id(
        &<[u8; 32]>::try_from(publication_id(&laptop.key_package).as_slice()).unwrap(),
    );
    let preparations = || {
        v5_audit_rows(&audit_path)
            .into_iter()
            .filter(|row| row["event"]["type"] == "welcome_prepared")
            .collect::<Vec<_>>()
    };
    let before = preparations();
    let [row] = before.as_slice() else {
        panic!("one prepared Welcome")
    };
    assert_eq!(row["event"]["key_package_event_ref"], laptop_ref.as_str());
    assert_eq!(row["event"]["retention"], "not_attempted");

    let (effects, welcomes) = commit.into_effects_and_welcomes();
    let published = bob
        .runtime
        .publish_prepared_session_effects_with_audit_context(effects, Default::default())
        .await
        .unwrap();
    assert!(matches!(
        published.pending.as_slice(),
        [PendingResolution::Confirmed { .. }]
    ));
    assert!(
        bob.runtime
            .session()
            .stored_sent_welcome(&welcomes[0].id)
            .is_ok()
    );
    assert_eq!(
        preparations(),
        before,
        "binding must not record another preparation"
    );
}

/// A Welcome from a device of the joiner's own account, in a group that
/// requires `marmot.group.account-devices.v1`
/// (`app-components/account-devices-v1.md`, "Welcome acceptance").
mod same_account_welcome {
    use super::*;
    use cgka_traits::app_components::{ACCOUNT_DEVICES_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID};
    use cgka_traits::storage::{AccountDeviceSignerStorage, StorageProvider};
    use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, ProtocolVersion};
    use openmls_traits::OpenMlsProvider as _;
    use tls_codec::{Deserialize as _, Serialize as _};

    /// A device of `account` that advertises account-devices when
    /// `advertises` is set. The test keeps a handle on its connection to build
    /// Commits the engine does not send.
    fn device_session(
        path: std::path::PathBuf,
        key: &SqlCipherKey,
        account: &[u8],
        advertises: bool,
    ) -> (AccountDeviceSession, SqliteAccountStorage) {
        let storage = SqliteAccountStorage::open_encrypted(path, key).unwrap();
        let mut components = default_group_components();
        components.insert(NOSTR_ROUTING_COMPONENT_ID);
        if advertises {
            components.insert(ACCOUNT_DEVICES_COMPONENT_ID);
        }
        let session = AccountDeviceSession::open(
            SessionConfig::with_storage(
                storage.clone(),
                Duration::ZERO,
                pad32(account),
                Box::new(transport_nostr_peeler::NostrMlsPeeler::default()),
                Arc::new(nostr_sealer(account)),
            )
            .account_identity_proof_signer(Arc::new(NostrAccountIdentityProofSigner {
                keys: deterministic_nostr_keys(account),
            }))
            .protocol_profile(ProtocolProfile::Current)
            .supported_app_components(components),
        )
        .unwrap();
        (session, storage)
    }

    async fn advertising_device(
        dir: &tempfile::TempDir,
        key: &SqlCipherKey,
        name: &str,
        account: &[u8],
    ) -> (Device, SqliteAccountStorage) {
        let (session, storage) = device_session(
            dir.path().join(format!("{name}.sqlite")),
            key,
            account,
            true,
        );
        let mut device =
            Device::with_session(session, cgka_traits::engine::KeyPackage::new(Vec::new()));
        device.publish().await;
        (device, storage)
    }

    /// The MLS Welcome of a same-account Add the `committer` device builds
    /// with raw OpenMLS on its own connection, adding `key_package`. The
    /// committer's group stays as it was.
    fn same_account_add(
        committer: &Device,
        storage: &SqliteAccountStorage,
        group_id: &GroupId,
        key_package: &cgka_traits::engine::KeyPackage,
    ) -> Vec<u8> {
        let crypto = cgka_engine::provider::new_crypto();
        let provider = cgka_engine::provider::EngineOpenMlsProvider::<SqliteAccountStorage>::new(
            &crypto,
            storage.mls_storage(),
        );
        let mut group = openmls::group::MlsGroup::load(
            provider.storage(),
            &openmls::group::GroupId::from_slice(group_id.as_slice()),
        )
        .unwrap()
        .unwrap();
        let binding = storage
            .account_device_signer(&committer.runtime.self_id())
            .unwrap()
            .unwrap();
        let signer = openmls_basic_credential::SignatureKeyPair::read(
            storage.mls_storage(),
            &binding.mls_signature_public_key,
            cgka_engine::DEFAULT_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap();
        let MlsMessageBodyIn::KeyPackage(added) =
            MlsMessageIn::tls_deserialize_exact(key_package.bytes())
                .unwrap()
                .extract()
        else {
            panic!("expected a KeyPackage");
        };
        let added = added.validate(&crypto, ProtocolVersion::Mls10).unwrap();
        let bundle = group
            .commit_builder()
            .propose_adds([added])
            .load_psks(provider.storage())
            .unwrap()
            .build(provider.crypto(), &signer, |_| true)
            .unwrap()
            .stage_commit(&provider)
            .unwrap();
        group.clear_pending_commit(provider.storage()).unwrap();
        bundle
            .into_welcome_msg()
            .unwrap()
            .tls_serialize_detached()
            .unwrap()
    }

    /// Bob's group, with Alice's phone as a member who is not an admin.
    /// Alice's laptop has published a KeyPackage and not joined. Returns the
    /// phone's connection too. Alice's devices advertise account-devices, and
    /// Bob's does when `require` is set: the group then requires it from its
    /// founding, without Bob asking (mdk#2628 item 2.3).
    async fn phone_in_bobs_group(
        dir: &tempfile::TempDir,
        require: bool,
    ) -> (Device, SqliteAccountStorage, Device, GroupId) {
        let key = SqlCipherKey::new("same-account welcome").unwrap();
        let (mut bob, _) = device_session(dir.path().join("bob.sqlite"), &key, b"bob", require);
        let (mut phone, phone_storage) =
            advertising_device(dir, &key, "alice-phone", b"alice").await;
        let (laptop, _) = advertising_device(dir, &key, "alice-laptop", b"alice").await;
        let created = bob
            .create_group(CreateGroupRequest {
                name: "same account".into(),
                description: String::new(),
                members: vec![phone.key_package.clone()],
                required_features: Vec::new(),
                app_components: vec![nostr_routing()],
                initial_admins: Vec::new(),
            })
            .await
            .unwrap();
        let [PublishWork::FoundingGroupCreated { welcomes }] = &created.effects.publish[..] else {
            panic!("expected founding group creation");
        };
        let group_id = created.group_id;
        let [to_phone] = &rumors_for(welcomes, b"alice", &[&phone.key_package]).await[..] else {
            unreachable!()
        };
        assert_eq!(
            phone.ingest(to_phone).await.outcome,
            cgka_traits::IngestOutcome::Processed
        );
        let record = phone.runtime.group_record(&group_id).unwrap();
        assert_eq!(
            record
                .required_capabilities
                .app_components
                .contains(ACCOUNT_DEVICES_COMPONENT_ID),
            require
        );
        let alice = phone.runtime.self_id();
        assert!(
            !phone
                .runtime
                .admin_pubkeys(&group_id)
                .unwrap()
                .iter()
                .any(|admin| admin.as_slice() == alice.as_slice())
        );
        (phone, phone_storage, laptop, group_id)
    }

    /// A non-admin device adds its sibling to a chat that requires
    /// account-devices. The Add publishes no Welcome to the account's inbox:
    /// its Welcome is owed as a sibling Welcome, which the adder carries as a
    /// 461 in the device group, and the sibling joins through it
    /// (mdk#2628 3.5b), spending only the private KeyPackage it names.
    #[cfg(feature = "test-policy-overrides")]
    #[tokio::test]
    async fn a_device_joins_through_its_siblings_welcome_once_required() {
        use super::tagged_siblings::*;
        let dir = relaxed_storage_dir().unwrap();
        let (mut phone, mut laptop, device_group) = tagged_phone_and_laptop(&dir).await;
        let wall = Arc::new(TestWallClock::new(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        ));
        phone.runtime = phone.runtime.with_maintenance_sources(
            wall.clone(),
            Arc::new(TestMonotonicClock::default()),
            Arc::new(TestRandom::new(0)),
        );
        let chat = bobs_chat_with(&dir, &mut phone).await;
        let phone_epoch = phone.runtime.session().epoch(&chat).unwrap();
        let sibling = handed(&mut laptop, &phone);
        let laptop_before = laptop.lifecycle();

        let effects = phone
            .runtime
            .send(SendIntent::AddOwnAccountDevices {
                group_id: chat.clone(),
                siblings: vec![sibling.clone()],
                forwarded: Default::default(),
            })
            .await
            .unwrap();
        assert!(effects.failures.is_empty(), "{:?}", effects.failures);
        assert_eq!(
            phone.runtime.session().epoch(&chat).unwrap().0,
            phone_epoch.0 + 1
        );
        assert!(
            phone.adapter.publishes().iter().all(|publish| !matches!(
                publish.message.envelope,
                TransportEnvelope::Welcome { .. }
            ))
        );
        let [owed] = &phone.runtime.owed_sibling_welcomes(Timestamp(NOW)).unwrap()[..] else {
            panic!("one owed sibling Welcome");
        };
        let carried = carry(&mut phone, &device_group, owed, &wall).await;
        assert!(
            phone
                .runtime
                .owed_sibling_welcomes(Timestamp(NOW))
                .unwrap()
                .is_empty()
        );

        let events = join_from(&mut laptop, carried, &device_group).await;
        let welcomers: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                GroupEvent::GroupJoined {
                    group_id, welcomer, ..
                } if group_id == &chat => welcomer.clone(),
                _ => None,
            })
            .collect();
        assert_eq!(welcomers, vec![phone.runtime.self_id()]);
        assert_eq!(
            laptop.runtime.session().epoch(&chat).unwrap(),
            phone.runtime.session().epoch(&chat).unwrap()
        );
        assert!(
            laptop
                .runtime
                .issued_private_key_packages()
                .unwrap()
                .iter()
                .all(|issued| issued.key_package != sibling.key_package.bytes())
        );
        assert_eq!(laptop.lifecycle(), laptop_before);
    }

    #[tokio::test]
    async fn a_siblings_welcome_fails_as_unauthorized_before_it_is_required() {
        let dir = relaxed_storage_dir().unwrap();
        let (phone, phone_storage, mut laptop, group_id) = phone_in_bobs_group(&dir, false).await;
        let laptop_before = laptop.lifecycle();
        let welcome = same_account_add(&phone, &phone_storage, &group_id, &laptop.key_package);
        let to_laptop = rewrapped(
            b"alice",
            b"alice",
            welcome,
            publication_id(&laptop.key_package),
        )
        .await;

        // A failed join that leaves the laptop's KeyPackage as it was.
        let results = laptop.ingest_all(&[&to_laptop]).await;
        assert_eq!(
            outcomes(&results),
            vec![ignored(
                cgka_traits::ingest::InputRejectionCategory::AuthorizationFailed
            )]
        );
        assert!(matches!(
            laptop.runtime.session().epoch(&group_id),
            Err(cgka_traits::EngineError::UnknownGroup(unknown)) if unknown == group_id
        ));
        assert_eq!(laptop.lifecycle(), laptop_before);
    }
}

/// With #3953's cached relay limit placed strictly between a single-recipient
/// sealed Welcome and a multi-recipient legacy Welcome (across NIP-44 padding
/// buckets), both a multi-invitee founding create and an invite fit under the
/// limit, and retained unsettled Welcomes and `#3965` fanouts carry the smaller
/// single-recipient payloads (#3516 R11).
#[tokio::test]
async fn single_recipient_welcomes_fit_under_cached_relay_limits_where_multi_recipient_exceeded() {
    use std::collections::HashMap;
    // 12 invitees removes 11 EncryptedGroupSecrets entries (~1.68 KiB raw -> >2.2 KiB
    // base64), guaranteeing the outer NIP-59/NIP-44 giftwrap size crosses padding buckets.
    const INVITEE_COUNT: usize = 12;

    struct FixedEndpointLimits(HashMap<TransportEndpoint, usize>);
    impl cgka_traits::EventSizeLimits for FixedEndpointLimits {
        fn max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
            self.0.get(endpoint).copied()
        }
    }

    #[derive(Clone)]
    struct ByteLimitAdapter {
        inner: RecordingAdapter,
        limits: HashMap<TransportEndpoint, usize>,
    }

    #[async_trait]
    impl TransportAdapter for ByteLimitAdapter {
        async fn activate_account(
            &self,
            activation: TransportAccountActivation,
        ) -> Result<(), TransportAdapterError> {
            self.inner.activate_account(activation).await
        }

        async fn sync_account_groups(
            &self,
            sync: TransportGroupSync,
        ) -> Result<(), TransportAdapterError> {
            self.inner.sync_account_groups(sync).await
        }

        async fn deactivate_account(
            &self,
            account_id: &MemberId,
        ) -> Result<(), TransportAdapterError> {
            self.inner.deactivate_account(account_id).await
        }

        async fn publish(
            &self,
            request: TransportPublishRequest,
        ) -> Result<TransportPublishReport, TransportAdapterError> {
            self.inner.publish(request).await
        }

        async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
            self.inner.receive().await
        }

        fn event_len(&self, message: &TransportMessage) -> Option<usize> {
            Some(message.payload.len())
        }

        async fn warm_event_limits(&self, endpoints: &[TransportEndpoint]) {
            self.inner.warm_event_limits(endpoints).await;
        }

        fn event_size_limits(&self) -> Arc<dyn cgka_traits::EventSizeLimits> {
            Arc::new(FixedEndpointLimits(self.limits.clone()))
        }

        async fn publish_commit(
            &self,
            request: TransportPublishRequest,
        ) -> Result<TransportPublishReport, TransportAdapterError> {
            self.inner.publish_commit(request).await
        }
    }

    let dir = relaxed_storage_dir().unwrap();
    let key = SqlCipherKey::new("r11 cached size limit").unwrap();
    let create_inbox = TransportEndpoint("wss://sized-create-inbox.example".into());
    let invite_inbox = TransportEndpoint("wss://sized-invite-inbox.example".into());
    let group_relay = TransportEndpoint("wss://sized-group.example".into());

    let mut create_invitees = Vec::new();
    let mut invite_invitees = Vec::new();
    let make_kp = async |label: Vec<u8>, path: std::path::PathBuf, marker: u8| {
        let mut session = nostr_device_session(path, &key, &label);
        let id = session.self_id();
        let kp = cgka_traits::engine::KeyPackage {
            source: Some(cgka_traits::engine::KeyPackageSource {
                event_id: MessageId::new(vec![marker; 32]),
            }),
            ..session.fresh_key_package().await.unwrap()
        };
        (label, id, kp)
    };
    for i in 0..INVITEE_COUNT as u8 {
        let label_a = format!("peer-a-{i}").into_bytes();
        create_invitees.push(
            make_kp(
                label_a,
                dir.path().join(format!("peer-a-{i}.sqlite")),
                0x10 + i,
            )
            .await,
        );

        let label_b = format!("peer-b-{i}").into_bytes();
        invite_invitees.push(
            make_kp(
                label_b,
                dir.path().join(format!("peer-b-{i}.sqlite")),
                0x20 + i,
            )
            .await,
        );
    }

    // Helper: measure (max single-recipient sealed len, combined multi-recipient sealed len).
    let measure_single_and_combined =
        async |probe_sealer: &transport_nostr_peeler::NostrInboxSealer,
               welcomes: &[TransportMessage],
               recipients: &[(Vec<u8>, MemberId, cgka_traits::engine::KeyPackage)]| {
            let mut single_lens = Vec::with_capacity(welcomes.len());
            let mut combined_mls: Option<Vec<u8>> = None;
            for w in welcomes {
                let TransportEnvelope::Welcome { recipient } = &w.envelope else {
                    panic!("expected Welcome envelope");
                };
                let (label, _, _) = recipients
                    .iter()
                    .find(|(_, id, _)| id == recipient)
                    .expect("Welcome recipient must match an invitee");
                let (peeled, _) = nostr_sealer(label)
                    .unseal_with_provenance(w)
                    .await
                    .unwrap();
                let PeeledContent::Welcome { bytes, .. } = peeled.content else {
                    panic!("expected Welcome");
                };
                single_lens.push(w.payload.len());
                combined_mls = Some(match combined_mls {
                    None => bytes,
                    Some(acc) => combine_legacy_multi_recipient_welcome(&acc, &bytes),
                });
            }
            let max_single = *single_lens.iter().max().unwrap();
            let (_, sample_recipient, sample_kp) = &recipients[0];
            let combined = probe_sealer.sealed_welcome_len(&OutboundWelcome {
                local_id: MessageId::new(Vec::new()),
                recipient: sample_recipient.clone(),
                payload: EncryptedPayload {
                    ciphertext: combined_mls.unwrap(),
                    aad: Vec::new(),
                },
                metadata: Some(cgka_traits::engine::WelcomeMetadata::published(
                    publication_id(sample_kp),
                    vec![group_relay.clone()],
                )),
            });
            assert!(
                combined > max_single + 500,
                "expected combined {INVITEE_COUNT}-recipient sealed Welcome ({combined}) >> single ({max_single})"
            );
            (max_single, combined)
        };

    // Measure single vs multi-recipient sealed Welcome sizes for both founding create and invite.
    let mut probe_alice = nostr_device_session(
        dir.path().join("probe-alice.sqlite"),
        &key,
        b"probe-alice",
    );
    let (probe_gid, probe_create_welcomes) = create_group(
        &mut probe_alice,
        &create_invitees
            .iter()
            .map(|(_, _, kp)| kp)
            .collect::<Vec<_>>(),
        "probe",
    )
    .await;
    let probe_invite_welcomes = evolve(
        &mut probe_alice,
        SendIntent::Invite {
            group_id: probe_gid,
            key_packages: invite_invitees
                .iter()
                .map(|(_, _, kp)| kp.clone())
                .collect(),
            initial_admins: Vec::new(),
        },
    )
    .await;
    let probe_sealer = nostr_sealer(b"probe-alice");
    let (create_single, create_combined) =
        measure_single_and_combined(&probe_sealer, &probe_create_welcomes, &create_invitees).await;
    let (invite_single, invite_combined) =
        measure_single_and_combined(&probe_sealer, &probe_invite_welcomes, &invite_invitees).await;
    let create_tight_limit = (create_single + create_combined) / 2;
    let invite_tight_limit = (invite_single + invite_combined) / 2;
    assert!(create_tight_limit < create_combined);
    assert!(invite_tight_limit < invite_combined);

    let mut routing = StaticTransportRouting::new(vec![create_inbox.clone()]);
    for (_, id, _) in &create_invitees {
        routing = routing.with_inbox_route(id.clone(), vec![create_inbox.clone()]);
    }
    for (_, id, _) in &invite_invitees {
        routing = routing.with_inbox_route(id.clone(), vec![invite_inbox.clone()]);
    }
    let routing = SharedRouting(Arc::new(Mutex::new(routing)));
    let adapter = ByteLimitAdapter {
        inner: RecordingAdapter::default(),
        limits: HashMap::from([
            (create_inbox.clone(), create_tight_limit),
            (invite_inbox.clone(), invite_tight_limit),
        ]),
    };
    // Fail inbox publishes transiently so sealed single-recipient Welcomes remain
    // retained in `stored_sent_welcome` and `DurableTransportFanout` (`#3965`).
    adapter
        .inner
        .error_for_endpoints(vec![create_inbox.clone(), invite_inbox.clone()]);
    let alice_session = nostr_device_session(
        dir.path().join("alice.sqlite"),
        &key,
        b"alice-sized",
    );
    let mut runtime = AccountDeviceRuntime::new(
        alice_session,
        adapter.clone(),
        routing.clone(),
        RecordingKeyPackages::default(),
    );

    // 1. Founding create passes WelcomeSizeCheck and retains single-recipient Welcomes
    // under `create_tight_limit`.
    let (group_id, _) = runtime
        .create_group_with_audit_context(
            CreateGroupRequest {
                name: "sized".into(),
                description: String::new(),
                members: create_invitees
                    .iter()
                    .map(|(_, _, kp)| kp.clone())
                    .collect(),
                required_features: Vec::new(),
                app_components: vec![nostr_routing()],
                initial_admins: Vec::new(),
            },
            Default::default(),
        )
        .await
        .expect("single-recipient founding Welcomes must fit under create_tight_limit");

    let founding_publishes = adapter.inner.publishes();
    assert_eq!(founding_publishes.len(), INVITEE_COUNT);
    for publish in &founding_publishes {
        assert!(publish.message.payload.len() <= create_tight_limit);
        let (_, retained) = runtime
            .session()
            .stored_sent_welcome(&publish.message.id)
            .expect("retained founding Welcome must exist");
        assert!(retained.payload.len() <= create_tight_limit);
    }
    let create_fanouts = runtime.session().transport_fanouts().unwrap();
    assert_eq!(create_fanouts.len(), INVITEE_COUNT);
    for fanout in &create_fanouts {
        assert!(fanout.exact_message.payload.len() <= create_tight_limit);
    }
    assert_eq!(
        runtime.session().transport_fanout_schedules().unwrap().len(),
        INVITEE_COUNT
    );

    // 2. Existing-group Invite also fits under `invite_tight_limit`.
    routing.update(|r| {
        r.with_group_route(group_id.clone(), vec![0x5a; 32], vec![group_relay.clone()])
    });
    let prepared = runtime
        .confirm_host_change_without_publish_with_audit_context(
            SendIntent::Invite {
                group_id: group_id.clone(),
                key_packages: invite_invitees
                    .iter()
                    .map(|(_, _, kp)| kp.clone())
                    .collect(),
                initial_admins: Vec::new(),
            },
            Default::default(),
        )
        .await
        .expect("single-recipient invite Welcomes must fit under invite_tight_limit");
    let marmot_session::PreparedSessionSend::Commit(commit) = prepared else {
        panic!("expected Commit");
    };
    assert_eq!(commit.welcomes().len(), INVITEE_COUNT);
    for sealed in commit.welcomes() {
        assert!(
            sealed.payload.len() <= invite_tight_limit,
            "sealed invite Welcome {} exceeded invite_tight_limit {invite_tight_limit}",
            sealed.payload.len()
        );
    }
    let welcome_ids: Vec<_> = commit.welcomes().iter().map(|w| w.id.clone()).collect();
    let (effects, welcomes) = commit.into_effects_and_welcomes();
    runtime
        .publish_prepared_session_effects_with_audit_context(effects, Default::default())
        .await
        .unwrap();
    runtime
        .publish_welcome_messages_with_audit_context(
            welcomes,
            Some(group_id),
            Default::default(),
        )
        .await
        .unwrap();
    for id in &welcome_ids {
        let (_, retained) = runtime
            .session()
            .stored_sent_welcome(id)
            .expect("retained invite Welcome must exist");
        assert!(retained.payload.len() <= invite_tight_limit);
    }
    let all_fanouts = runtime.session().transport_fanouts().unwrap();
    assert_eq!(all_fanouts.len(), 2 * INVITEE_COUNT);
    assert_eq!(
        runtime.session().transport_fanout_schedules().unwrap().len(),
        2 * INVITEE_COUNT
    );
    for fanout in all_fanouts.iter().filter(|f| welcome_ids.contains(&f.id)) {
        assert!(fanout.exact_message.payload.len() <= invite_tight_limit);
    }
}

//! The account's post-quantum seed across linked devices (kind `478`,
//! mdk#4174): a device linked into a post-quantum device group takes its
//! linker's `ML-DSA-44` seed, so peers see one key for the account, and a
//! seed from anyone else, for another key, or over a classical device group
//! is refused. An unlinked sign-in under another key is flagged where linking
//! it would hand it the account's key (mdk#4241).

use super::*;
use std::collections::BTreeMap;

use cgka_traits::app_components::ML_DSA_44_PUBLIC_KEY_LEN;

const KIND_ACCOUNT_PQ_SEED: u64 = 478;

/// The `0x8011` key `device` signs its proofs with in `ciphersuite`.
fn own_pq_key(device: &Device, ciphersuite: u16) -> [u8; ML_DSA_44_PUBLIC_KEY_LEN] {
    device
        .client
        .runtime
        .own_account_pq_pubkey(ciphersuite)
        .unwrap()
        .unwrap()
}

/// The seed `device`'s secret store holds for Alice.
fn stored_seed(device: &Device) -> [u8; 32] {
    *device
        .app
        .account_home()
        .pq_identity_seed("alice")
        .unwrap()
        .unwrap()
}

/// Send a kind `478` with `content` from `device` in `group`, as a sibling
/// that does not follow the rules would.
async fn send_seed_message(device: &mut Device, group: &GroupId, content: String) {
    let event = device
        .client
        .device_group_event(KIND_ACCOUNT_PQ_SEED, content)
        .unwrap();
    assert!(
        boxed(|| device.client.send_device_group_event_at(group, event, None))
            .await
            .unwrap()
    );
}

fn seed_content(to: &Device, seed: &[u8; 32]) -> String {
    format!(
        r#"{{"v":1,"to":"{}","seed":"{}"}}"#,
        to.slot_hex(),
        hex::encode(seed)
    )
}

/// Whether `device`'s check flags each sign-in it lists as holding another
/// post-quantum key than the account's, by slot.
async fn other_pq_key_flags(device: &mut Device) -> BTreeMap<String, bool> {
    boxed(|| device.client.check_sign_ins()).await.unwrap();
    device
        .client
        .unrecognized_sign_ins()
        .unwrap()
        .into_iter()
        .map(|sign_in| (sign_in.slot_id_hex, sign_in.other_pq_key))
        .collect()
}

/// Each device in turn reads what the relay holds and runs a maintenance
/// pass, `rounds` times.
fn passes<'a>(
    relay: &'a ScriptedPushRelayClient,
    devices: &'a mut [&'a mut Device],
    rounds: usize,
) -> impl Future<Output = ()> + 'a {
    boxed(move || async move {
        for _ in 0..rounds {
            for device in devices.iter_mut() {
                deliver_new(&mut device.client, relay, &mut device.cursor).await;
                device.client.run_due_maintenance().await.unwrap();
            }
        }
    })
}

/// Alice's account, made on the phone: its id and secret key.
fn alice_account(phone_dir: &tempfile::TempDir) -> (String, String) {
    let home = AccountHome::open(phone_dir.path());
    let alice = home.create_account("alice").unwrap().account_id_hex;
    let secret = home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    (alice, secret)
}

/// One of Alice's devices operating `suites`; `secret` signs Alice in on
/// a new device.
async fn suite_device(
    relay: &Arc<ScriptedPushRelayClient>,
    dir: tempfile::TempDir,
    alice: &str,
    secret: Option<&str>,
    suites: &[u16],
) -> Device {
    if let Some(secret) = secret {
        AccountHome::open(dir.path())
            .import_account("alice", secret)
            .unwrap();
    }
    let app = suite_app(relay, &dir, alice, suites);
    let mut client = boxed(|| app.client("alice")).await.unwrap();
    boxed(|| published_key_package(&mut client, relay)).await;
    Device {
        _dir: dir,
        app,
        client,
        cursor: 0,
    }
}

fn suite_app(
    relay: &Arc<ScriptedPushRelayClient>,
    dir: &tempfile::TempDir,
    alice: &str,
    suites: &[u16],
) -> MarmotApp {
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_supported_ciphersuites(suites.iter().copied()),
    )
    .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&app, alice, "wss://relay.example");
    app
}

/// `device` closed and opened again on a build operating `suites`.
async fn reopen_with(
    device: Device,
    relay: &Arc<ScriptedPushRelayClient>,
    alice: &str,
    suites: &[u16],
) -> Device {
    let Device {
        _dir,
        client,
        cursor,
        ..
    } = device;
    drop(client);
    let app = suite_app(relay, &_dir, alice, suites);
    let client = boxed(|| app.client("alice")).await.unwrap();
    Device {
        _dir,
        app,
        client,
        cursor,
    }
}

/// A classical (`0x0001`) device group never carries the seed: its linker
/// sends none, and a linked device refuses one sent there anyway.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_classical_device_group_never_carries_the_account_seed() {
    const SUITE: u16 = cgka_traits::DEFAULT_CIPHERSUITE_ID;
    // Pinned classical: the subject is a `0x0001` device group, which only a
    // linker that operates no post-quantum suite founds (mdk#4237).
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let phone_dir = tempfile::tempdir().unwrap();
    let (alice, secret) = alice_account(&phone_dir);
    let mut phone = suite_device(&relay, phone_dir, &alice, None, &[SUITE]).await;
    let mut laptop = suite_device(
        &relay,
        tempfile::tempdir().unwrap(),
        &alice,
        Some(&secret),
        &[SUITE],
    )
    .await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    assert_eq!(
        phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
        SUITE
    );
    let laptop_key = own_pq_key(&laptop, SUITE);
    assert_ne!(laptop_key, own_pq_key(&phone, SUITE));

    passes(&relay, &mut [&mut phone, &mut laptop], 2).await;
    assert!(
        phone.client.account_pq_seed.next_due().is_none(),
        "no seed went out to repeat"
    );
    // The security status shows the classical suite and the two keys apart.
    let status = phone.client.device_security_status().unwrap();
    let device_group = status.device_group.unwrap();
    assert_eq!(
        (device_group.ciphersuite, device_group.post_quantum),
        (SUITE, false)
    );
    let mut keys: Vec<_> = device_group
        .devices
        .into_iter()
        .map(|device| device.account_pq_key_hash_hex.unwrap())
        .collect();
    keys.dedup();
    assert_eq!(keys.len(), 2, "each device keeps its own key");
    let seed = stored_seed(&phone);
    send_seed_message(&mut phone, &group, seed_content(&laptop, &seed)).await;
    laptop.step(&relay).await;

    assert_eq!(own_pq_key(&laptop, SUITE), laptop_key);
    assert_ne!(stored_seed(&laptop), seed);

    // Linking over it would not hand the account's key over, so an unlinked
    // sign-in under its own key is not flagged.
    let tablet = another_alice_device(&relay, &phone).await;
    assert_eq!(
        other_pq_key_flags(&mut phone).await,
        BTreeMap::from([(tablet.slot_hex(), false)])
    );
}

mod post_quantum {
    use super::*;

    const PQ_SUITE: u16 = 0x0020;

    /// One of Alice's devices with a seed of its own, supporting `0x0020`,
    /// so a device group it founds is post-quantum. `secret` signs Alice in
    /// on a new device.
    async fn alice_pq_device(
        relay: &Arc<ScriptedPushRelayClient>,
        dir: tempfile::TempDir,
        alice: &str,
        secret: Option<&str>,
    ) -> Device {
        if let Some(secret) = secret {
            AccountHome::open(dir.path())
                .import_account("alice", secret)
                .unwrap();
        }
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0)
                .with_device_groups(true)
                .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE]),
        )
        .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&app, alice, "wss://relay.example");
        let mut client = boxed(|| app.client("alice")).await.unwrap();
        boxed(|| client.run_due_maintenance()).await.unwrap();
        Device {
            _dir: dir,
            app,
            client,
            cursor: 0,
        }
    }

    async fn alice_pq_devices(relay: &Arc<ScriptedPushRelayClient>) -> [Device; 2] {
        let phone_dir = tempfile::tempdir().unwrap();
        let (alice, secret) = alice_account(&phone_dir);
        let phone = alice_pq_device(relay, phone_dir, &alice, None).await;
        let laptop =
            alice_pq_device(relay, tempfile::tempdir().unwrap(), &alice, Some(&secret)).await;
        [phone, laptop]
    }

    /// A linked device's PQ KeyPackage carries the account key (`0x8011`),
    /// the ML-DSA-44 device tag and the welcome wrap key (`0x8014`), which
    /// together put it past the old 16 KiB recovery cap; a recovery grant must
    /// still carry it (mdk#4238).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_linked_pq_device_key_package_fits_a_recovery_grant() {
        use cgka_traits::app_components::{
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            DEVICE_TAG_COMPONENT_ID,
        };
        use cgka_traits::group_recovery::{
            GroupRecoveryBody, GroupRecoveryMessage, GroupRecoverySource,
        };

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let [mut phone, mut laptop] = alice_pq_devices(&relay).await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        assert_eq!(
            phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
            PQ_SUITE
        );
        passes(&relay, &mut [&mut phone, &mut laptop], 2).await;

        let key_package = phone
            .client
            .runtime
            .session_mut()
            .fresh_key_package_for_ciphersuite(PQ_SUITE)
            .unwrap();
        let metadata = marmot_session::key_package_metadata(&key_package).unwrap();
        for component in [
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            DEVICE_TAG_COMPONENT_ID,
        ] {
            assert!(
                metadata.app_components.contains(&component),
                "{component:#06x}"
            );
        }
        assert!(metadata.welcome_wrap_key.is_some());
        assert_eq!(
            key_package.bytes.len(),
            crate::tests::pq_wire_sizes::fixture().tagged_key_package_bytes,
            "regenerate crates/marmot-app/tests/fixtures/pq_wire_sizes.json"
        );

        let grant = GroupRecoveryMessage {
            group_id: group.clone(),
            request_id: [1; 32],
            expires_at: 1,
            body: GroupRecoveryBody::Grant {
                source: GroupRecoverySource {
                    epoch: cgka_traits::EpochId(1),
                    epoch_authenticator_hash: [2; 32],
                    leaf_index: 1,
                    leaf_hash: [3; 32],
                    device_key_hash: [4; 32],
                    coordinator_key_hash: [5; 32],
                },
                key_package,
                device_signature: vec![6; 2_420],
            },
        };
        let encoded = grant.encode().unwrap();
        assert_eq!(GroupRecoveryMessage::decode(&encoded).unwrap(), grant);
    }

    /// The new laptop holds back its private KeyPackages until it takes the
    /// phone's seed, so the phone adds it to Bob's chat under the account's
    /// one key: Bob sees the same `0x8011` key on both of Alice's leaves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_linked_device_takes_the_account_key_and_peers_see_one_key() {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let phone_dir = tempfile::tempdir().unwrap();
        let (alice, secret) = alice_account(&phone_dir);
        let mut phone = alice_pq_device(&relay, phone_dir, &alice, None).await;
        let account_key = own_pq_key(&phone, cgka_traits::DEFAULT_CIPHERSUITE_ID);

        // Bob's chat with Alice, from before she signs in on the laptop.
        let bob_dir = tempfile::tempdir().unwrap();
        AccountHome::open(bob_dir.path())
            .create_account("bob")
            .unwrap();
        let bob_app = crate::tests::canonical_membership::app_at(&bob_dir, relay.clone());
        remember_test_member_inbox(&bob_app, &alice, "wss://relay.example");
        let mut bob = bob_app.client("bob").await.unwrap();
        let mut bob_cursor = 0;
        let chat = bob
            .create_group("Bob and Alice", &[&alice])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        phone.step(&relay).await;
        phone.client.accept_group_invite(&chat).unwrap();
        let mut laptop =
            alice_pq_device(&relay, tempfile::tempdir().unwrap(), &alice, Some(&secret)).await;
        assert_ne!(
            own_pq_key(&laptop, cgka_traits::DEFAULT_CIPHERSUITE_ID),
            account_key
        );

        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        assert_eq!(
            phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
            PQ_SUITE
        );
        // Linked but without the account's key, the laptop issues nothing.
        boxed(|| laptop.client.run_due_maintenance()).await.unwrap();
        assert!(
            laptop
                .client
                .runtime
                .issued_private_key_packages()
                .unwrap()
                .is_empty()
        );

        // Whether each of Alice's leaves Bob sees carries the account's key.
        let alice_leaf_keys = |bob: &AppClient| -> Vec<bool> {
            bob.runtime
                .group_member_pq_keys(&chat, None)
                .unwrap()
                .into_iter()
                .filter(|leaf| hex::encode(leaf.member_id.as_slice()) == alice)
                .map(|leaf| leaf.pq_pubkey.as_deref() == Some(&account_key[..]))
                .collect()
        };
        assert_eq!(alice_leaf_keys(&bob), [true]);
        for _ in 0..8 {
            passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
            deliver_new(&mut bob, &relay, &mut bob_cursor).await;
            if alice_leaf_keys(&bob).len() == 2 {
                break;
            }
        }
        for ciphersuite in [cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE] {
            assert_eq!(own_pq_key(&laptop, ciphersuite), account_key);
        }
        assert_eq!(stored_seed(&laptop), stored_seed(&phone));
        assert_eq!(
            alice_leaf_keys(&bob),
            [true, true],
            "Bob sees the account's key on both of Alice's devices"
        );
    }

    /// The security status lets a user check a post-quantum device group by
    /// eye (marmot#562). Both devices name the same `0x0020` group and its
    /// required components and read the same verified key on each leaf: the
    /// laptop's own until it refreshes its leaf. Once the laptop takes the
    /// phone's seed, its own key and both published KeyPackage slots show the
    /// account key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_security_status_shows_each_leaf_key_and_the_taken_account_key() {
        use cgka_traits::app_components::{
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID, pq_pubkey_hash,
        };

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let [mut phone, mut laptop] = alice_pq_devices(&relay).await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let hash = |key: [u8; ML_DSA_44_PUBLIC_KEY_LEN]| Some(hex::encode(pq_pubkey_hash(&key)));
        let account_key = hash(own_pq_key(&phone, PQ_SUITE));
        let laptop_key = hash(own_pq_key(&laptop, PQ_SUITE));
        assert_ne!(laptop_key, account_key);
        // Each device's leaf key by slot, from `device`'s status.
        let leaf_keys = |device: &mut Device| -> BTreeMap<String, Option<String>> {
            let status = device.client.device_security_status().unwrap();
            let device_group = status.device_group.unwrap();
            assert_eq!(device_group.group_id_hex, hex::encode(group.as_slice()));
            assert_eq!(device_group.ciphersuite, PQ_SUITE);
            assert!(device_group.post_quantum);
            for component in [
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
                DEVICE_ROSTER_COMPONENT_ID,
            ] {
                assert!(
                    device_group.required_app_components.contains(&component),
                    "{component:#06x}"
                );
            }
            device_group
                .devices
                .into_iter()
                .map(|entry| {
                    assert_eq!(entry.is_this_device, entry.slot_id_hex == device.slot_hex());
                    (entry.slot_id_hex, entry.account_pq_key_hash_hex)
                })
                .collect()
        };
        let expected = BTreeMap::from([
            (phone.slot_hex(), account_key.clone()),
            (laptop.slot_hex(), laptop_key.clone()),
        ]);
        assert_eq!(leaf_keys(&mut phone), expected);
        assert_eq!(leaf_keys(&mut laptop), expected);
        assert_eq!(
            laptop
                .client
                .device_security_status()
                .unwrap()
                .account_pq_key_hash_hex,
            laptop_key
        );

        passes(&relay, &mut [&mut phone, &mut laptop], 2).await;
        let status = laptop.client.device_security_status().unwrap();
        assert_eq!(status.account_pq_key_hash_hex, account_key);
        let slots: Vec<_> = status
            .key_package_slots
            .iter()
            .map(|slot| {
                (
                    slot.ciphersuite,
                    slot.primary,
                    slot.published,
                    slot.account_pq_key_hash_hex.clone(),
                )
            })
            .collect();
        assert_eq!(
            slots,
            [
                (
                    cgka_traits::DEFAULT_CIPHERSUITE_ID,
                    true,
                    true,
                    account_key.clone()
                ),
                (PQ_SUITE, false, true, account_key.clone()),
            ]
        );
        assert_eq!(
            status.key_package_slots[0].slot_id_hex.as_deref(),
            Some(laptop.slot_hex().as_str())
        );
    }

    /// A seed sent while the laptop is closed is taken when it reopens, and
    /// the laptop keeps that key across a later restart.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_seed_sent_while_the_linked_device_is_closed_is_taken_after_it_reopens() {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let [mut phone, mut laptop] = alice_pq_devices(&relay).await;
        let account_key = own_pq_key(&phone, PQ_SUITE);
        link(&relay, &mut phone, &mut laptop, "Laptop").await;

        let Device {
            _dir,
            app,
            client,
            cursor,
        } = laptop;
        drop(client);
        passes(&relay, &mut [&mut phone], 1).await;
        let client = app.client("alice").await.unwrap();
        let mut laptop = Device {
            _dir,
            app,
            client,
            cursor,
        };
        assert_ne!(own_pq_key(&laptop, PQ_SUITE), account_key);

        laptop.step(&relay).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), account_key);
        let laptop = reopen(laptop).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), account_key);
    }

    /// An unlinked sign-in under its own key is flagged; one already holding
    /// the account's key is not. A linked device that has not taken the
    /// account's key yet flags nothing, since its own key is about to change,
    /// and a sign-in another device linked is no longer flagged.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unlinked_sign_in_under_another_key_is_flagged_where_linking_fixes_it() {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let [mut phone, mut laptop] = alice_pq_devices(&relay).await;
        link(&relay, &mut phone, &mut laptop, "Laptop").await;
        // Take the phone's baseline before tablet and watch sign in; startup
        // jitter defers the initial automatic check on freshly opened clients.
        boxed(|| phone.client.check_sign_ins()).await.unwrap();
        assert_ne!(own_pq_key(&laptop, PQ_SUITE), own_pq_key(&phone, PQ_SUITE));
        let alice = AccountHome::open(phone._dir.path())
            .account("alice")
            .unwrap()
            .account_id_hex;
        let secret = AccountHome::open(phone._dir.path())
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();

        let mut tablet =
            alice_pq_device(&relay, tempfile::tempdir().unwrap(), &alice, Some(&secret)).await;
        let watch_dir = tempfile::tempdir().unwrap();
        AccountHome::open(watch_dir.path())
            .import_account("alice", &secret)
            .unwrap();
        crate::tests::share_account_pq_key(
            &AccountHome::open(phone._dir.path()),
            &AccountHome::open(watch_dir.path()),
            "alice",
        );
        let mut watch = alice_pq_device(&relay, watch_dir, &alice, None).await;
        published_key_package(&mut tablet.client, &relay).await;
        published_key_package(&mut watch.client, &relay).await;

        let flags = BTreeMap::from([(tablet.slot_hex(), true), (watch.slot_hex(), false)]);
        assert_eq!(other_pq_key_flags(&mut phone).await, flags);
        assert_eq!(
            other_pq_key_flags(&mut laptop).await,
            BTreeMap::from([(tablet.slot_hex(), false), (watch.slot_hex(), false)]),
            "the laptop still signs with its own key"
        );

        // The laptop links the tablet while the phone's prompt waits: the
        // phone keeps the prompt as answered elsewhere, no longer flagged.
        let tablet_slot = tablet.slot_hex();
        link(&relay, &mut laptop, &mut tablet, "Tablet").await;
        phone.step(&relay).await;
        let sign_ins = phone.client.unrecognized_sign_ins().unwrap();
        let linked = sign_ins
            .iter()
            .find(|sign_in| sign_in.slot_id_hex == tablet_slot)
            .expect("the tablet's prompt stays until dismissed");
        assert!(
            matches!(
                linked.state,
                crate::UnrecognizedSignInState::LinkedElsewhere { .. }
            ),
            "{linked:?}"
        );
        assert!(!linked.other_pq_key);
    }

    /// Whether `slot` is an active device in `device`'s roster of `group`,
    /// with a tagged leaf in the group, and with syncing off: added to no
    /// chats and brought no history.
    fn active_with_syncing_off(device: &Device, group: &GroupId, slot: &str) -> bool {
        let roster = device.roster(group);
        let slot_id: [u8; 32] = hex::decode(slot).unwrap().try_into().unwrap();
        let entry = &roster.devices[&slot_id];
        let has_leaf = device
            .client
            .runtime
            .group_member_pq_keys(group, Some(&roster))
            .unwrap()
            .iter()
            .any(|leaf| leaf.device_slot == Some(slot_id));
        has_leaf
            && entry.status == cgka_traits::app_components::DeviceStatusV1::Active
            && !entry.settings.add_to_all_chats
            && !entry.settings.bring_history
    }

    /// A device linked with syncing off, as a Marmot app that mirrors no
    /// chats links, takes the account's key from its linker (mdk#4242).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_device_linked_with_syncing_off_takes_the_account_key() {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let [mut phone, mut laptop] = alice_pq_devices(&relay).await;
        let account_key = own_pq_key(&phone, PQ_SUITE);
        let choices = DeviceLinkChoices {
            add_to_all_chats: false,
            bring_history: false,
            ..DeviceLinkChoices::new("Laptop")
        };
        let group = link_with(&relay, &mut phone, &mut laptop, choices).await;
        assert!(active_with_syncing_off(&phone, &group, &laptop.slot_hex()));

        passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), account_key);
        assert_eq!(stored_seed(&laptop), stored_seed(&phone));
    }

    /// A device that turns its syncing off before its linker's first seed
    /// stays an active member of the device group: the linker sends it the
    /// seed and keeps a repeat due, and it takes the account's key
    /// (mdk#4242).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn turning_syncing_off_keeps_the_device_group_and_the_seed_repeats() {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let [mut phone, mut laptop] = alice_pq_devices(&relay).await;
        let account_key = own_pq_key(&phone, PQ_SUITE);
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        assert!(
            phone.client.account_pq_seed.next_due().is_none(),
            "no seed has gone out yet"
        );

        let laptop_slot = laptop.slot_hex();
        boxed(|| {
            laptop.client.update_linked_device_settings(
                &laptop_slot,
                Some(false),
                Some(false),
                None,
            )
        })
        .await
        .unwrap();
        phone.step(&relay).await;
        assert!(active_with_syncing_off(&phone, &group, &laptop_slot));

        passes(&relay, &mut [&mut phone], 1).await;
        assert!(
            phone.client.account_pq_seed.next_due().is_some(),
            "the seed went out with a repeat due"
        );
        passes(&relay, &mut [&mut laptop, &mut phone], 1).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), account_key);
        for device in [&phone, &laptop] {
            assert!(active_with_syncing_off(device, &group, &laptop_slot));
        }
        // Until the laptop's leaf carries the account's key, the phone keeps
        // the repeat; the leaf refresh is a jittered self-update.
        assert!(phone.client.account_pq_seed.next_due().is_some());
    }

    /// A linked device refuses a seed for any key but its linker's leaf key,
    /// and a malformed one; the founder refuses any seed. Each keeps its key
    /// until its linker's own seed arrives.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn conflicting_and_malformed_seeds_are_refused() {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let [mut phone, mut laptop] = alice_pq_devices(&relay).await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let phone_key = own_pq_key(&phone, PQ_SUITE);
        let laptop_key = own_pq_key(&laptop, PQ_SUITE);
        let phone_seed = stored_seed(&phone);

        // From the linker, but for a key its leaf does not carry.
        send_seed_message(&mut phone, &group, seed_content(&laptop, &[0x47; 32])).await;
        // From the linker, its own seed, in a form the spec forbids.
        let upper = format!(
            r#"{{"v":1,"to":"{}","seed":"{}"}}"#,
            laptop.slot_hex(),
            hex::encode_upper(phone_seed)
        );
        send_seed_message(&mut phone, &group, upper).await;
        laptop.step(&relay).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), laptop_key);
        assert_ne!(stored_seed(&laptop), phone_seed);

        // The founder takes no seed, even one its linked device's leaf
        // carries the key of.
        let laptop_seed = stored_seed(&laptop);
        send_seed_message(&mut laptop, &group, seed_content(&phone, &laptop_seed)).await;
        phone.step(&relay).await;
        assert_eq!(own_pq_key(&phone, PQ_SUITE), phone_key);
        assert_eq!(stored_seed(&phone), phone_seed);

        // The linker's own seed still goes through.
        passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), phone_key);
    }

    /// The team reset (marmot#562) with a device that was offline through
    /// it: Alice's three devices share a classical device group, each under
    /// its own post-quantum key. After the update the phone and laptop reset
    /// and relink into a post-quantum device group. The tablet comes back
    /// late, resets, rotates its KeyPackage and links at once. It ends on the
    /// account's key in both its KeyPackage slots, with nothing left waiting
    /// to publish.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_late_device_reset_rotated_and_relinked_takes_the_account_key_in_both_slots() {
        const CLASSICAL: &[u16] = &[cgka_traits::DEFAULT_CIPHERSUITE_ID];
        const BOTH: &[u16] = &[cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE];
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let phone_dir = tempfile::tempdir().unwrap();
        let (alice, secret) = alice_account(&phone_dir);
        let mut phone = suite_device(&relay, phone_dir, &alice, None, CLASSICAL).await;
        let mut laptop = suite_device(
            &relay,
            tempfile::tempdir().unwrap(),
            &alice,
            Some(&secret),
            CLASSICAL,
        )
        .await;
        let mut tablet = suite_device(
            &relay,
            tempfile::tempdir().unwrap(),
            &alice,
            Some(&secret),
            CLASSICAL,
        )
        .await;
        let old = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        link(&relay, &mut phone, &mut tablet, "Tablet").await;
        passes(&relay, &mut [&mut phone, &mut laptop, &mut tablet], 2).await;
        assert_eq!(
            phone.client.runtime.group_ciphersuite_id(&old).unwrap(),
            cgka_traits::DEFAULT_CIPHERSUITE_ID
        );

        // Everyone updates; the tablet then stays offline.
        let mut phone = reopen_with(phone, &relay, &alice, BOTH).await;
        let mut laptop = reopen_with(laptop, &relay, &alice, BOTH).await;
        passes(&relay, &mut [&mut phone, &mut laptop], 2).await;
        phone.op(DeviceLinkOp::ResetForRepair).await;
        laptop.op(DeviceLinkOp::ResetForRepair).await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        assert_eq!(
            phone.client.runtime.group_ciphersuite_id(&group).unwrap(),
            PQ_SUITE
        );
        passes(&relay, &mut [&mut phone, &mut laptop], 3).await;
        let account_key = own_pq_key(&phone, PQ_SUITE);

        let mut tablet = reopen_with(tablet, &relay, &alice, BOTH).await;
        tablet.step(&relay).await;
        tablet.client.run_due_maintenance().await.unwrap();
        tablet.op(DeviceLinkOp::ResetForRepair).await;
        boxed(|| tablet.client.rotate_key_package()).await.unwrap();
        link(&relay, &mut phone, &mut tablet, "Tablet").await;
        passes(&relay, &mut [&mut phone, &mut laptop, &mut tablet], 4).await;

        for ciphersuite in [cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE] {
            assert_eq!(own_pq_key(&tablet, ciphersuite), account_key);
            let lifecycle = tablet
                .app
                .account_storage("alice")
                .unwrap()
                .key_package_lifecycle(ciphersuite)
                .unwrap()
                .unwrap();
            assert!(
                lifecycle.pending_replacement.is_none(),
                "{ciphersuite:#06x}"
            );
            assert!(
                tablet
                    .client
                    .runtime
                    .session_mut()
                    .key_package_advertises_current_capabilities_for(
                        ciphersuite,
                        lifecycle.current_key_package.as_ref().unwrap()
                    )
                    .unwrap(),
                "the {ciphersuite:#06x} KeyPackage out carries the account's key"
            );
        }
        boxed(|| tablet.client.rotate_key_package()).await.unwrap();
    }
}

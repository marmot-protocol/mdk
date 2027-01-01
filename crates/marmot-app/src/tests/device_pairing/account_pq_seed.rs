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

/// `device` closed and opened again on a build operating `suites`.
async fn reopen_with(
    device: Device,
    relay: &Arc<ScriptedPushRelayClient>,
    alice: &str,
    suites: &[u16],
) -> Device {
    reopen_with_clock(device, relay, alice, suites, None).await
}

/// [`reopen_with`], preserving an optional [`ManualSessionClock`].
async fn reopen_with_clock(
    device: Device,
    relay: &Arc<ScriptedPushRelayClient>,
    alice: &str,
    suites: &[u16],
    clock: Option<ManualSessionClock>,
) -> Device {
    let Device {
        _dir,
        client,
        cursor,
        ..
    } = device;
    drop(client);
    let mut app = suite_app(relay, &_dir, alice, suites);
    if let Some(clock) = clock {
        app = app.with_session_clock_for_test(clock);
    }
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
    let (phone_dir, alice, secret) = new_alice_account();
    let mut phone = suite_device(&relay, phone_dir, &alice, CLASSICAL).await;
    boxed(|| published_key_package(&mut phone.client, &relay)).await;
    let mut laptop = suite_device(&relay, import_alice(&secret), &alice, CLASSICAL).await;
    boxed(|| published_key_package(&mut laptop.client, &relay)).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    assert_eq!(phone.suite(&group), SUITE);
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

/// mdk#5230: parked own `kind:476` (small-state broadcast request) and
/// `kind:477` (link-chat inventory) sends are intentionally skipped on
/// `GroupStateInvalidated(SupersededByBranchSelection)` and must NOT be
/// recorded in `handled_parked_device_group_withdrawals`, so their subsequent
/// `AppMessageInvalidated` still dispatches normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parked_small_state_broadcast_request_and_inventory_still_dispatch_on_invalidation() {
    use crate::tests::canonical_membership::deliver_new;
    use crate::tests::device_group::converge_device_group;
    use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent};
    use cgka_traits::storage::MessageStorage as _;
    use cgka_traits::{EpochId, MessageState};

    const KIND_LINK_CHAT_INVENTORY: u64 = 477;

    let clock = ManualSessionClock::from_system_now();
    // Use a non-zero settlement quiescence window so laptop's two rival commits
    // join a single Collecting pass and real convergence parks phone's losing
    // `MessageState::Sent` own sends into `MessageState::ConvergenceDeferred`
    // (emitting `SupersededByBranchSelection` before `AppMessageInvalidated`).
    let (relay, [mut phone, mut laptop]) =
        boxed(|| alice_devices_with_options::<2>(1_500, false, false, None, Some(clock.clone())))
            .await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let group_hex = hex::encode(group.as_slice());

    async fn settle_converge(
        device: &mut Device,
        relay: &ScriptedPushRelayClient,
        clock: &ManualSessionClock,
        group: &GroupId,
    ) {
        deliver_new(&mut device.client, relay, &mut device.cursor).await;
        clock.advance_ms(2_000);
        converge_device_group(&mut device.client, relay, &mut device.cursor, group, 8).await;
    }

    // Advance one shared epoch so the fork's source epoch keeps an anchor.
    phone.self_update(&group).await;
    settle_converge(&mut phone, &relay, &clock, &group).await;
    settle_converge(&mut laptop, &relay, &clock, &group).await;

    let recorded_of_kind = |device: &Device, kind: u64| -> Vec<(String, MessageId)> {
        device
            .account_storage()
            .app_storage()
            .device_group_messages()
            .unwrap()
            .into_iter()
            .filter(|(g, _, _, k)| g == &group_hex && *k == kind)
            .filter_map(|(_, ev, mid, _)| {
                mid.map(|m| (ev, MessageId::new(hex::decode(m).unwrap())))
            })
            .collect()
    };

    // Seed small-state schedule with `request_owed = false` so `kind:476`
    // withdrawal has an observable effect.
    phone
        .account_storage()
        .app_storage()
        .start_small_state()
        .unwrap();
    phone
        .account_storage()
        .app_storage()
        .small_state_broadcast_request_sent()
        .unwrap();
    assert!(
        !phone
            .account_storage()
            .app_storage()
            .small_state_schedule()
            .unwrap()
            .unwrap()
            .request_owed
    );

    // Phone commits on a losing branch and sends an own kind:476 and a real
    // kind:477 inventory report (which arms its 1 h resend timer).
    phone.self_update(&group).await;
    boxed(|| {
        phone.client.send_device_group_message(
            &group,
            crate::small_state::KIND_SMALL_STATE_BROADCAST_REQUEST,
            crate::small_state::BROADCAST_REQUEST.to_owned(),
        )
    })
    .await
    .unwrap();
    let count_477_before = recorded_of_kind(&phone, KIND_LINK_CHAT_INVENTORY).len();
    let mut selection = Default::default();
    let _ = boxed(|| {
        phone
            .client
            .add_linked_devices_to_chats(&[], &mut selection)
    })
    .await;
    let recorded_477 = recorded_of_kind(&phone, KIND_LINK_CHAT_INVENTORY);
    assert_eq!(
        recorded_477.len(),
        count_477_before + 1,
        "add_linked_devices_to_chats must publish a real kind:477 inventory on the losing branch"
    );
    let (_, mid_476) = recorded_of_kind(
        &phone,
        crate::small_state::KIND_SMALL_STATE_BROADCAST_REQUEST,
    )
    .pop()
    .expect("recorded own 476");
    let (_, mid_477) = recorded_477.last().expect("recorded own 477").clone();

    // Before convergence, kind:477's 1 h resend timer suppresses a repeat send
    // even after advancing the clock by 2 s, and kind:476's request_owed is false.
    clock.advance_ms(2_000);
    let published_before_suppressed = relay.published_event_ids().len();
    let mut selection = Default::default();
    let _ = boxed(|| {
        phone
            .client
            .add_linked_devices_to_chats(&[], &mut selection)
    })
    .await;
    assert_eq!(
        relay.published_event_ids().len(),
        published_before_suppressed,
        "1 h resend timer must suppress duplicate kind:477 before branch switch"
    );

    // Laptop builds a longer rival branch; phone ingests both rival commits
    // within the 1_500 ms settlement window so they join a single Collecting
    // pass, then advances the clock past quiescence and converges. Real
    // convergence parks phone's losing `Sent` own sends (`mid_476`, `mid_477`)
    // in `MessageState::ConvergenceDeferred` and emits real
    // `GroupStateInvalidated(SupersededByBranchSelection)`.
    laptop.self_update(&group).await;
    laptop.self_update(&group).await;
    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    clock.advance_ms(2_000);
    converge_device_group(&mut phone.client, &relay, &mut phone.cursor, &group, 8).await;

    assert_eq!(
        phone.account_storage().get_message(&mid_476).unwrap().state,
        MessageState::ConvergenceDeferred,
        "real single-pass branch switch must park losing kind:476 in ConvergenceDeferred"
    );
    assert_eq!(
        phone.account_storage().get_message(&mid_477).unwrap().state,
        MessageState::ConvergenceDeferred,
        "real single-pass branch switch must park losing kind:477 in ConvergenceDeferred"
    );
    // `SupersededByBranchSelection` scanned `mid_476` and `mid_477` in
    // `ConvergenceDeferred` and MUST NOT dispatch them early (leaving both on
    // `AppMessageInvalidated`) AND MUST NOT record them in
    // `handled_parked_device_group_withdrawals`.
    assert!(
        !phone
            .account_storage()
            .app_storage()
            .small_state_schedule()
            .unwrap()
            .unwrap()
            .request_owed,
        "SupersededByBranchSelection must not re-owe kind:476 while parked"
    );
    clock.advance_ms(2_000);
    let published_while_parked = relay.published_event_ids().len();
    let mut selection = Default::default();
    let _ = boxed(|| {
        phone
            .client
            .add_linked_devices_to_chats(&[], &mut selection)
    })
    .await;
    assert_eq!(
        relay.published_event_ids().len(),
        published_while_parked,
        "SupersededByBranchSelection must not reset kind:477 resend timer while parked"
    );

    // Now deliver `AppMessageInvalidated` for both parked messages (as anchor
    // retirement later emits). Because `parked_only` dispatch returned
    // `Ok(false)` instead of recording them in
    // `handled_parked_device_group_withdrawals`, both MUST now dispatch.
    for mid in [&mid_476, &mid_477] {
        phone
            .client
            .observe_device_group_event(&GroupEvent::AppMessageInvalidated {
                group_id: group.clone(),
                message_id: mid.clone(),
                epoch: EpochId(0),
                reason: AppMessageInvalidationReason::BeyondAnchor,
                decrypted_payload_ref: None,
            })
            .unwrap();
    }
    assert!(
        phone
            .account_storage()
            .app_storage()
            .small_state_schedule()
            .unwrap()
            .unwrap()
            .request_owed,
        "AppMessageInvalidated for parked kind:476 must not be swallowed by parked dedup"
    );
    clock.advance_ms(2_000);
    let published_before_retry = relay.published_event_ids().len();
    let mut selection = Default::default();
    let _ = boxed(|| {
        phone
            .client
            .add_linked_devices_to_chats(&[], &mut selection)
    })
    .await;
    assert_eq!(
        relay.published_event_ids().len(),
        published_before_retry + 1,
        "AppMessageInvalidated for parked kind:477 must reset due=0 and republish"
    );
    assert_eq!(
        recorded_of_kind(&phone, KIND_LINK_CHAT_INVENTORY).len(),
        count_477_before + 2,
        "AppMessageInvalidated for parked kind:477 must not be swallowed by parked dedup"
    );
}

mod post_quantum {
    use super::*;

    fn alice_pq_devices(relay: &Arc<ScriptedPushRelayClient>) -> impl Future<Output = [Device; 2]> {
        boxed(move || async move {
            let (phone_dir, alice, secret) = new_alice_account();
            let phone = open_alice_device(relay, phone_dir, &alice, BOTH).await;
            let laptop = open_alice_device(relay, import_alice(&secret), &alice, BOTH).await;
            [phone, laptop]
        })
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
        assert_eq!(phone.suite(&group), PQ_SUITE);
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
        let (phone_dir, alice, secret) = new_alice_account();
        let mut phone = open_alice_device(&relay, phone_dir, &alice, BOTH).await;
        let account_key = own_pq_key(&phone, cgka_traits::DEFAULT_CIPHERSUITE_ID);

        // Bob's chat with Alice, from before she signs in on the laptop.
        let (_bob_dir, bob_app, _) = bob_account(&relay);
        remember_test_member_inbox(&bob_app, &alice, "wss://relay.example");
        let mut bob = bob_app.client("bob").await.unwrap();
        let mut bob_cursor = 0;
        let chat = create_chat(&mut bob, "Bob and Alice", &[&alice]).await;
        phone.step(&relay).await;
        phone.client.accept_group_invite(&chat).unwrap();
        let mut laptop = open_alice_device(&relay, import_alice(&secret), &alice, BOTH).await;
        assert_ne!(
            own_pq_key(&laptop, cgka_traits::DEFAULT_CIPHERSUITE_ID),
            account_key
        );

        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        assert_eq!(phone.suite(&group), PQ_SUITE);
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
        let alice = phone.account_id();
        let secret = AccountHome::open(phone._dir.path())
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();

        let mut tablet = open_alice_device(&relay, import_alice(&secret), &alice, BOTH).await;
        let watch_dir = import_alice(&secret);
        crate::tests::share_account_pq_key(
            &AccountHome::open(phone._dir.path()),
            &AccountHome::open(watch_dir.path()),
            "alice",
        );
        let mut watch = open_alice_device(&relay, watch_dir, &alice, BOTH).await;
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

        laptop.step(&relay).await;
        assert!(active_with_syncing_off(&laptop, &group, &laptop_slot));
        let earliest_repeat = unix_now_seconds() + 60;
        let before = relay.published_events.lock().unwrap().len();
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        let due = phone
            .client
            .account_pq_seed
            .next_due()
            .expect("first seed sent");
        assert!((earliest_repeat..=unix_now_seconds() + 60).contains(&due));
        laptop.cursor = relay.published_events.lock().unwrap().len();
        assert!(laptop.cursor > before);
        assert_ne!(own_pq_key(&laptop, PQ_SUITE), account_key);
        let alice = phone.account_id();
        let mut phone = boxed(|| reopen_with(phone, &relay, &alice, BOTH)).await;
        assert!(phone.client.account_pq_seed.next_due().is_none());
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert!(relay.published_events.lock().unwrap().len() > laptop.cursor);
        let repeat_due = phone
            .client
            .account_pq_seed
            .next_due()
            .expect("restart resent the missed seed");
        passes(&relay, &mut [&mut laptop, &mut phone], 1).await;
        assert!(
            own_pq_key(&laptop, PQ_SUITE) == account_key,
            "laptop did not adopt the repeated seed"
        );
        for device in [&phone, &laptop] {
            assert!(active_with_syncing_off(device, &group, &laptop_slot));
        }
        // Until the laptop's leaf carries the account's key, the phone keeps
        // the repeat; the leaf refresh is a jittered self-update.
        assert_eq!(phone.client.account_pq_seed.next_due(), Some(repeat_due));
    }

    /// The phone sends the seed neither while maintenance is paused nor while
    /// the device group is held at an epoch gap, and sends it once neither
    /// stops it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_seed_goes_out_while_maintenance_is_paused_or_the_group_is_held() {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let [mut phone, mut laptop] = alice_pq_devices(&relay).await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let published = || relay.published_events.lock().unwrap().len();
        let before = published();

        phone.client.runtime.pause_maintenance();
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        phone.client.runtime.resume_maintenance();
        assert_eq!(published(), before, "paused");
        boxed(|| {
            phone
                .client
                .account_pq_seed_upkeep(std::slice::from_ref(&group))
        })
        .await;
        assert_eq!(published(), before, "held");

        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert_eq!(published(), before + 1);
    }

    /// Once the laptop's leaf carries the account's key, the phone stops
    /// repeating the seed and the laptop passes it on: a tablet the laptop
    /// links takes the account's key from it, and the phone sends the tablet
    /// nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_linked_device_holding_the_account_key_passes_it_on() {
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let [mut phone, mut laptop] = alice_pq_devices(&relay).await;
        let account_key = own_pq_key(&phone, PQ_SUITE);
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
        assert!(phone.client.account_pq_seed.next_due().is_some());
        laptop.self_update(&group).await;
        passes(&relay, &mut [&mut phone], 1).await;
        assert_eq!(
            phone.client.account_pq_seed.next_due(),
            None,
            "the laptop carries the key"
        );

        let alice = phone.account_id();
        let secret = AccountHome::open(phone._dir.path())
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        let mut tablet = open_alice_device(&relay, import_alice(&secret), &alice, BOTH).await;
        link(&relay, &mut laptop, &mut tablet, "Tablet").await;
        phone.step(&relay).await;
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert_eq!(
            phone.client.account_pq_seed.next_due(),
            None,
            "the tablet is the laptop's to share with"
        );
        assert_ne!(own_pq_key(&tablet, PQ_SUITE), account_key);
        passes(&relay, &mut [&mut laptop, &mut tablet], 1).await;
        assert_eq!(own_pq_key(&tablet, PQ_SUITE), account_key);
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
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let (phone_dir, alice, secret) = new_alice_account();
        let mut phone = suite_device(&relay, phone_dir, &alice, CLASSICAL).await;
        boxed(|| published_key_package(&mut phone.client, &relay)).await;
        let mut laptop = suite_device(&relay, import_alice(&secret), &alice, CLASSICAL).await;
        boxed(|| published_key_package(&mut laptop.client, &relay)).await;
        let mut tablet = suite_device(&relay, import_alice(&secret), &alice, CLASSICAL).await;
        boxed(|| published_key_package(&mut tablet.client, &relay)).await;
        let old = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        link(&relay, &mut phone, &mut tablet, "Tablet").await;
        passes(&relay, &mut [&mut phone, &mut laptop, &mut tablet], 2).await;
        assert_eq!(phone.suite(&old), cgka_traits::DEFAULT_CIPHERSUITE_ID);

        // Everyone updates; the tablet then stays offline.
        let mut phone = reopen_with(phone, &relay, &alice, BOTH).await;
        let mut laptop = reopen_with(laptop, &relay, &alice, BOTH).await;
        passes(&relay, &mut [&mut phone, &mut laptop], 2).await;
        phone.op(DeviceLinkOp::ResetForRepair).await;
        laptop.op(DeviceLinkOp::ResetForRepair).await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        assert_eq!(phone.suite(&group), PQ_SUITE);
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
                .account_storage()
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

    fn recorded_device_group_messages(
        device: &Device,
        group_hex: &str,
        kind: u64,
    ) -> Vec<(String, cgka_traits::MessageId)> {
        device
            .account_storage()
            .app_storage()
            .device_group_messages()
            .unwrap()
            .into_iter()
            .filter(|(g, _, _, k)| g == group_hex && *k == kind)
            .filter_map(|(_, ev, mid, _)| {
                mid.map(|m| (ev, cgka_traits::MessageId::new(hex::decode(m).unwrap())))
            })
            .collect()
    }

    /// mdk#5230: `kind:478` repeats starting at 60 s (well below
    /// `SEED_HOLD_SECS = 3600`), backs off 4× on subsequent repeats, clears
    /// its repeat schedule promptly on branch withdrawal, and keeps exponential
    /// `Repeat` backoff armed (while deleting refused `device_group_messages`
    /// rows) on immediate or delayed relay refusals without arming a 15 s loop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pq_seed_retries_at_60s_backs_off_4x_and_clears_on_withdrawal_or_failure() {
        use cgka_traits::EpochId;
        use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent};

        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let account_key = own_pq_key(&phone, PQ_SUITE);
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let group_hex = hex::encode(group.as_slice());

        // First send arms repeat at t0 + 60 s (<< SEED_HOLD_SECS).
        let t0 = clock.wall_secs();
        let before = relay.published_event_ids().len();
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert_eq!(relay.published_event_ids().len(), before + 1);
        assert_eq!(phone.client.account_pq_seed.next_due(), Some(t0 + 60));

        // 59 s later: still suppressed.
        clock.advance_secs(59);
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert_eq!(relay.published_event_ids().len(), before + 1);

        // At +60 s: resends and backs off 4× (240 s).
        clock.advance_secs(1);
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert_eq!(relay.published_event_ids().len(), before + 2);
        assert_eq!(phone.client.account_pq_seed.next_due(), Some(t0 + 60 + 240));

        // Withdrawing the latest own kind:478 clears the repeat immediately.
        let (_, latest_msg_id) =
            recorded_device_group_messages(&phone, &group_hex, KIND_ACCOUNT_PQ_SEED)
                .pop()
                .expect("recorded kind:478");
        phone.client.device_group_work_changed = false;
        phone.client.maintenance_due_dirty_from_client = false;
        phone
            .client
            .observe_device_group_event(&GroupEvent::AppMessageInvalidated {
                group_id: group.clone(),
                message_id: latest_msg_id,
                epoch: EpochId(0),
                reason: AppMessageInvalidationReason::LosingBranch,
                decrypted_payload_ref: None,
            })
            .unwrap();
        assert_eq!(phone.client.account_pq_seed.next_due(), None);
        assert!(phone.client.device_group_work_changed);
        assert!(phone.client.maintenance_due_dirty_from_client);

        let raw_kind478_rows = |device: &Device| {
            device
                .account_storage()
                .app_storage()
                .device_group_messages()
                .unwrap()
                .into_iter()
                .filter(|(g, _, _, k)| g == &group_hex && *k == KIND_ACCOUNT_PQ_SEED)
                .count()
        };

        // Immediate terminal publish refusal (`NotSent`) keeps `begin_send`'s
        // 60 s exponential `Repeat` backoff armed instead of arming a 15 s
        // retry loop, and deletes the refused row from `device_group_messages`.
        let rows_before_refusal = raw_kind478_rows(&phone);
        let t_refuse = clock.wall_secs();
        relay.reject_next_publish();
        phone.client.device_group_work_changed = false;
        phone.client.maintenance_due_dirty_from_client = false;
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert_eq!(
            phone.client.account_pq_seed.next_due(),
            Some(t_refuse + 60),
            "relay refusal must keep 60 s exponential Repeat backoff armed"
        );
        assert!(
            !phone.client.device_group_work_changed,
            "relay refusal must not arm a 15 s retry loop"
        );
        assert!(
            !phone.client.device_group_due(&[]).unwrap().owed,
            "relay refusal must not mark device_group_due().owed"
        );
        assert_eq!(
            raw_kind478_rows(&phone),
            rows_before_refusal,
            "refused kind:478 must not leave a leaked row in device_group_messages"
        );

        // 15 s later: still backed off — publishes nothing.
        clock.advance_secs(15);
        let published_before_15s = relay.published_event_ids().len();
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert_eq!(
            relay.published_event_ids().len(),
            published_before_15s,
            "a second pass 15 s after relay refusal must publish nothing"
        );

        // A second consecutive refusal at +60 s backs off 4× (240 s) and
        // still leaks zero `device_group_messages` rows.
        clock.advance_secs(45);
        let t_refuse_2 = clock.wall_secs();
        relay.reject_next_publish();
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert_eq!(
            phone.client.account_pq_seed.next_due(),
            Some(t_refuse_2 + 240),
            "second consecutive refusal must advance Repeat backoff 4× to 240 s"
        );
        assert_eq!(raw_kind478_rows(&phone), rows_before_refusal);

        // Once the 240 s backoff elapses, upkeep succeeds; a delayed
        // `failed_app_messages` for that send keeps Repeat armed and deletes
        // only that send's `device_group_messages` row.
        clock.advance_secs(240);
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        let due_after_send = phone.client.account_pq_seed.next_due();
        assert!(due_after_send.is_some());
        let (sent_ev_id, sent_msg_id) =
            recorded_device_group_messages(&phone, &group_hex, KIND_ACCOUNT_PQ_SEED)
                .pop()
                .expect("recorded kind:478 send");
        phone.client.device_group_work_changed = false;
        let delayed_fail = marmot_session::AccountDeviceEffects {
            failed_app_messages: vec![marmot_session::FailedApplicationMessage {
                group_id: group.clone(),
                app_event_id: sent_ev_id.clone(),
                message_id: sent_msg_id,
                reason: "delayed refusal".to_owned(),
            }],
            ..Default::default()
        };
        let _ = phone
            .client
            .observe_drained_session_events(&delayed_fail)
            .await;
        assert_eq!(
            phone.client.account_pq_seed.next_due(),
            due_after_send,
            "delayed kind:478 failure must keep Repeat backoff armed"
        );
        assert!(!phone.client.device_group_work_changed);
        assert_eq!(
            phone
                .account_storage()
                .app_storage()
                .device_group_message_kind_by_event(&group_hex, &sent_ev_id)
                .unwrap(),
            None,
            "delayed kind:478 failure must delete its device_group_messages row"
        );

        deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), account_key);
    }

    /// mdk#5230: when `kind:478` publishes to relays and post-publish
    /// projection/bookkeeping fails, `try_account_pq_seed_upkeep` must return
    /// the projection error AND keep the repeat deadline armed so a follow-up
    /// pass before the deadline does not republish a duplicate seed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_publish_projection_error_keeps_pq_seed_repeat_deadline_armed() {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let _group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let account_key = own_pq_key(&phone, PQ_SUITE);

        let t0 = clock.wall_secs();
        let published_before = relay.published_event_ids().len();
        phone.client.fail_next_sibling_welcome_carrier_lookup = true;

        let err = boxed(|| phone.client.try_account_pq_seed_upkeep(&[]))
            .await
            .expect_err("post-publish projection error must be returned to the caller");
        assert!(
            !phone.client.fail_next_sibling_welcome_carrier_lookup,
            "injected post-publish projection failure must have fired"
        );
        assert!(
            matches!(
                err,
                crate::AppError::Storage(cgka_traits::StorageError::Busy(_))
            ),
            "expected injected StorageError::Busy projection error, got {err:?}"
        );
        assert_eq!(
            relay.published_event_ids().len(),
            published_before + 1,
            "kind:478 must have been published before the projection error"
        );
        assert_eq!(
            phone.client.account_pq_seed.next_due(),
            Some(t0.saturating_add(60)),
            "repeat deadline must stay armed after successful publication followed by a projection error"
        );

        // Retrying upkeep in the same pinned second must NOT emit a duplicate kind:478.
        boxed(|| phone.client.try_account_pq_seed_upkeep(&[]))
            .await
            .unwrap();
        assert_eq!(
            relay.published_event_ids().len(),
            published_before + 1,
            "armed repeat deadline must suppress duplicate kind:478 sends before 60 s"
        );

        // The already-published kind:478 delivers and is adopted by laptop.
        deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), account_key);
    }

    /// mdk#5230: a burst `kind:459` request arriving while the linked device is
    /// in `account_pq_seed_hold` must issue nothing while held, persist across
    /// reopen in `private_key_package_deferred_requests`, and fulfill the full
    /// burst promptly once `kind:478` lifts the hold.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_key_package_request_during_pq_seed_hold_fulfills_after_seed_adoption_including_reopen()
     {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let account_key = own_pq_key(&phone, PQ_SUITE);
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let phone_slot_hex = hex::encode(phone.slot());
        let laptop_slot = laptop.slot();
        let laptop_slot_hex = hex::encode(laptop_slot);
        let group_hex = hex::encode(group.as_slice());

        // Phone requests a burst larger than default stock target while laptop
        // is still in `account_pq_seed_hold`.
        let burst_want = 35u32;
        assert!(burst_want as usize > marmot_session::PRIVATE_KEY_PACKAGE_STOCK_TARGET);
        phone
            .client
            .want_private_key_packages_for_ciphersuite(&laptop_slot, PQ_SUITE, burst_want)
            .unwrap();
        boxed(|| phone.client.sibling_key_package_upkeep(&[])).await;
        deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;

        assert!(
            laptop
                .client
                .runtime
                .issued_private_key_packages()
                .unwrap()
                .is_empty(),
            "SeedHoldBlocksPrivateKp: must not issue private KeyPackages during PQ seed hold"
        );
        let deferred_before = laptop
            .account_storage()
            .app_storage()
            .deferred_private_key_package_request(&group_hex, &phone_slot_hex, PQ_SUITE)
            .unwrap()
            .expect("PQ burst request must be persisted while held");
        assert_eq!(deferred_before.want, burst_want);

        // Reopen laptop from disk while still in `account_pq_seed_hold`: the
        // deferred burst survives reopen.
        let alice = laptop.account_id();
        let mut laptop =
            boxed(|| reopen_with_clock(laptop, &relay, &alice, BOTH, Some(clock.clone()))).await;
        let deferred_after = laptop
            .account_storage()
            .app_storage()
            .deferred_private_key_package_request(&group_hex, &phone_slot_hex, PQ_SUITE)
            .unwrap()
            .expect("persisted PQ burst request must survive reopen");
        assert_eq!(deferred_after.want, burst_want);

        // Phone sends kind:478; laptop adopts the account PQ seed and fulfills
        // the full deferred burst on the very next upkeep pass.
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), account_key);

        boxed(|| laptop.client.sibling_key_package_upkeep(&[])).await;
        assert!(
            laptop
                .account_storage()
                .app_storage()
                .list_deferred_private_key_package_requests(&group_hex)
                .unwrap()
                .is_empty(),
            "deferred request row must be deleted once fulfilled"
        );

        deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
        let received_pq = phone
            .account_storage()
            .app_storage()
            .received_private_key_packages_from(&laptop_slot_hex, clock.wall_secs())
            .unwrap()
            .into_iter()
            .filter(|record| {
                marmot_session::private_key_package_ciphersuite_id(&record.key_package)
                    == Some(PQ_SUITE)
            })
            .count();
        assert_eq!(
            received_pq, burst_want as usize,
            "reopened laptop must fulfill the full persisted burst above STOCK_TARGET"
        );
    }

    /// mdk#5230: a real device-group fork (`GroupStateInvalidated` for
    /// `SupersededByBranchSelection`) that parks an own `kind:478` in
    /// `ConvergenceDeferred` clears its repeat immediately so upkeep retries in
    /// the same pinned second with a distinct `app_event_id` and laptop adopts
    /// the account PQ key on the winning branch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn withdrawn_parked_pq_seed_on_real_branch_switch_requeues_promptly() {
        use crate::tests::device_group::converge_device_group;

        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let account_key = own_pq_key(&phone, PQ_SUITE);
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let group_hex = hex::encode(group.as_slice());

        // Advance one shared epoch so the fork's source epoch keeps an anchor.
        phone.self_update(&group).await;
        converge_device_group(&mut phone.client, &relay, &mut phone.cursor, &group, 4).await;
        converge_device_group(&mut laptop.client, &relay, &mut laptop.cursor, &group, 4).await;

        // Phone commits on a losing branch and sends kind:478 there.
        phone.self_update(&group).await;
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert!(phone.client.account_pq_seed.next_due().is_some());
        let lost_seeds = recorded_device_group_messages(&phone, &group_hex, KIND_ACCOUNT_PQ_SEED);
        assert_eq!(lost_seeds.len(), 1);

        // Laptop builds a longer rival branch from the shared epoch.
        laptop.self_update(&group).await;
        laptop.self_update(&group).await;

        // Phone converges onto laptop's branch: parked kind:478 repeat clears.
        converge_device_group(&mut phone.client, &relay, &mut phone.cursor, &group, 8).await;
        assert_eq!(
            phone.client.account_pq_seed.next_due(),
            None,
            "real branch switch must clear parked kind:478 repeat"
        );

        // Re-send in the exact same pinned wall-clock second with a distinct id.
        boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
        assert!(phone.client.account_pq_seed.next_due().is_some());
        let all_seeds = recorded_device_group_messages(&phone, &group_hex, KIND_ACCOUNT_PQ_SEED);
        assert_eq!(all_seeds.len(), 2);
        assert_ne!(all_seeds[0].0, all_seeds[1].0);

        converge_device_group(&mut laptop.client, &relay, &mut laptop.cursor, &group, 8).await;
        assert_eq!(own_pq_key(&laptop, PQ_SUITE), account_key);
    }
}

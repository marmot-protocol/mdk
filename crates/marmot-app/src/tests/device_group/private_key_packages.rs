//! Private KeyPackages (mdk#2628 item 3.4b): once their leaves are tagged
//! (3.1d), siblings hand each other single-use KeyPackages inside the device
//! group, never publish them, take only a sibling's own, repair a lost
//! hand-off by asking again, and send again what reached no relay. A sibling
//! Welcome (3.5b) adds a device to a chat with one of them.

use super::*;
use crate::tests::canonical_membership::deliver_events;
use base64::Engine as _;
use cgka_traits::DEFAULT_CIPHERSUITE_ID;
use cgka_traits::app_components::DeviceSlotId;
use cgka_traits::app_components::NOSTR_ROUTING_MAX_RELAYS;
use cgka_traits::engine::{
    ChosenGroup, CreateGroupOptions, FoundingLink, SendIntent, SiblingKeyPackage,
};
use cgka_traits::storage::IssuedPrivateKeyPackage;
use marmot_session::CanonicalizationPolicy;
use marmot_session::{
    KIND_PRIVATE_KEY_PACKAGE_HAND_OFF, KIND_PRIVATE_KEY_PACKAGE_REQUEST, KIND_SIBLING_WELCOME,
    MAX_HAND_OFF_KEY_PACKAGES, PrivateKeyPackageHandOff, PrivateKeyPackageRequest, PublishWork,
    SiblingWelcome,
};
use storage_sqlite::{ReceivedPrivateKeyPackage, StashedSiblingWelcome};

fn issued(client: &AppClient) -> Vec<IssuedPrivateKeyPackage> {
    client.runtime.issued_private_key_packages().unwrap()
}

fn suite_of(key_package: &[u8]) -> u16 {
    marmot_session::private_key_package_ciphersuite_id(key_package).unwrap()
}

/// What `client` issued in `suite`.
fn issued_in(client: &AppClient, suite: u16) -> Vec<IssuedPrivateKeyPackage> {
    issued(client)
        .into_iter()
        .filter(|record| suite_of(&record.key_package) == suite)
        .collect()
}

fn stock_need(
    client: &AppClient,
    issuer: &DeviceSlotId,
) -> Option<storage_sqlite::PrivateKeyPackageNeed> {
    devices_storage(client)
        .private_key_package_need(&hex::encode(issuer))
        .unwrap()
}

/// How many suites siblings hand each other stock in: `0x0001` always, and
/// `0x0020` too when both advertise it, as on the shipped default (#3973).
/// Stock targets and caps hold per suite.
fn stock_suites(client: &AppClient) -> usize {
    client.runtime.supported_ciphersuite_ids().len()
}

/// The strongest suite `client` supports, which its chats found at.
fn chat_suite(client: &AppClient) -> u16 {
    marmot_session::preferred_ciphersuite_ids(&client.runtime.supported_ciphersuite_ids())[0]
}

/// What `client` holds from the sibling in `issuer` in `suite`.
fn received_in(
    client: &AppClient,
    issuer: &DeviceSlotId,
    suite: u16,
) -> Vec<ReceivedPrivateKeyPackage> {
    received_from(client, issuer)
        .into_iter()
        .filter(|record| suite_of(&record.key_package) == suite)
        .collect()
}

/// What `client` holds from the sibling in `issuer`.
fn received_from(client: &AppClient, issuer: &DeviceSlotId) -> Vec<ReceivedPrivateKeyPackage> {
    devices_storage(client)
        .received_private_key_packages()
        .unwrap()
        .into_iter()
        .filter(|record| record.issuer_slot_hex == hex::encode(issuer))
        .collect()
}

/// Direct Add tests deliberately skip preflight to exercise engine refusal
/// after an allocation is spent. Normal app callers select compatible stock.
/// A usable private KeyPackage `client` holds from `issuer` for a chat on
/// the shipped default: in the strongest suite `client` supports, `0x0020`
/// since #3973, as the app's own selection takes for such a chat.
fn private_candidate(client: &AppClient, issuer: &DeviceSlotId) -> ReceivedPrivateKeyPackage {
    let suite =
        marmot_session::preferred_ciphersuite_ids(&client.runtime.supported_ciphersuite_ids())[0];
    devices_storage(client)
        .received_private_key_packages_from(&hex::encode(issuer), client.wall_now_seconds())
        .unwrap()
        .into_iter()
        .find(|record| {
            marmot_session::private_key_package_ciphersuite_id(&record.key_package) == Some(suite)
        })
        .expect("a private KeyPackage in the chat's suite")
}

fn add_with_private_key<'a>(
    client: &'a mut AppClient,
    chat: &'a GroupId,
    slot: &'a DeviceSlotId,
) -> impl std::future::Future<Output = Result<(), AppError>> + 'a {
    boxed(move || async move {
        client
            .add_sibling_to_chat(chat, slot, private_candidate(client, slot))
            .await
    })
}

fn send_hand_off(
    client: &mut AppClient,
    group: &GroupId,
    hand_off: &PrivateKeyPackageHandOff,
) -> impl std::future::Future<Output = ()> {
    boxed(move || async move {
        let content = base64::engine::general_purpose::STANDARD.encode(hand_off.encode().unwrap());
        client
            .send_device_group_message(group, KIND_PRIVATE_KEY_PACKAGE_HAND_OFF, content)
            .await
            .unwrap();
    })
}

fn take_private_key_package(client: &AppClient, issuer: &DeviceSlotId) -> KeyPackage {
    let record = private_candidate(client, issuer);
    assert!(
        devices_storage(client)
            .take_received_private_key_package_exact(&record, crate::unix_now_seconds())
            .unwrap()
    );
    AppClient::received_private_key_package(&record)
}

/// Until its leaf is tagged, the joining laptop issues and asks for nothing,
/// and the phone refuses a request it sends anyway (D33). Then the phone
/// serves the laptop and asks for its own; the laptop keeps them and
/// answers. Neither publishes one or lists one in its inventory, and both
/// sides survive a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn siblings_hand_each_other_private_key_packages() {
    let (mut devices, group) = linked_devices().await;
    let (phone_slot, laptop_slot) = (slot_of(&devices.phone), slot_of(&devices.laptop));
    let before = published_count(&devices.relay);

    let untagged = PrivateKeyPackageRequest {
        from: laptop_slot,
        to: phone_slot,
        want: 5,
        ciphersuite: DEFAULT_CIPHERSUITE_ID,
    };
    devices
        .laptop
        .send_device_group_message(&group, KIND_PRIVATE_KEY_PACKAGE_REQUEST, untagged.encode())
        .await
        .unwrap();
    // This pass tags the laptop's leaf, after upkeep has passed it by.
    devices.laptop.run_due_maintenance().await.unwrap();
    assert!(issued(&devices.laptop).is_empty());
    assert_eq!(stock_need(&devices.laptop, &phone_slot), None);
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert!(issued(&devices.phone).is_empty());

    devices.phone.run_due_maintenance().await.unwrap();
    let phone_issued = issued(&devices.phone);
    let suites = stock_suites(&devices.phone);
    assert_eq!(phone_issued.len(), 10 * suites);
    assert!(phone_issued.iter().all(|record| {
        record.recipient_slot == laptop_slot && record.hand_off_queued && record.counted
    }));

    deliver_all(&mut devices.laptop, &devices.relay).await;
    let kept = received_from(&devices.laptop, &phone_slot);
    let mut kept_refs: Vec<_> = kept
        .iter()
        .map(|record| record.key_package_ref_hex.clone())
        .collect();
    let mut issued_refs: Vec<_> = phone_issued
        .iter()
        .map(|record| hex::encode(&record.key_package_ref))
        .collect();
    kept_refs.sort();
    issued_refs.sort();
    assert_eq!(kept_refs, issued_refs);
    // It answered the phone's request; maintenance hands those over.
    assert_eq!(issued(&devices.laptop).len(), 10 * suites);
    devices.laptop.run_due_maintenance().await.unwrap();
    assert!(
        issued(&devices.laptop)
            .iter()
            .all(|record| record.recipient_slot == phone_slot && record.hand_off_queued)
    );
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(
        received_from(&devices.phone, &laptop_slot).len(),
        10 * suites
    );

    // Maintenance may publish a public KeyPackage, never a private one, and
    // no inventory lists one.
    let private: Vec<_> = issued(&devices.phone)
        .into_iter()
        .chain(issued(&devices.laptop))
        .map(|record| record.key_package)
        .collect();
    for event in &devices.relay.published_events.lock().unwrap()[before..] {
        if event.kind == 30443 {
            let content = base64::engine::general_purpose::STANDARD
                .decode(&event.content)
                .unwrap();
            assert!(!private.contains(&content));
        }
    }
    for client in [&devices.phone, &devices.laptop] {
        let inventory = client.durably_owned_key_packages().unwrap();
        assert!(!inventory.is_empty());
        assert!(inventory.iter().all(|key_package| {
            !private
                .iter()
                .any(|bytes| bytes.as_slice() == key_package.bytes())
        }));
    }

    drop(devices.laptop);
    let laptop = devices.laptop_app.client("alice").await.unwrap();
    assert_eq!(received_from(&laptop, &phone_slot).len(), 10 * suites);
    assert_eq!(issued(&laptop).len(), 10 * suites);
}

/// A device keeps only KeyPackages tagged as the slot that hands them over,
/// and answers only requests from a slot the roster lists (D33).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_takes_only_its_siblings_own_key_packages() {
    let (mut devices, group) = tagging_devices().await;
    let (phone_slot, laptop_slot) = (slot_of(&devices.phone), slot_of(&devices.laptop));

    // The laptop hands the phone's own KeyPackages back as its own.
    let forwarded = PrivateKeyPackageHandOff {
        from: laptop_slot,
        to: phone_slot,
        key_packages: received_in(&devices.laptop, &phone_slot, chat_suite(&devices.laptop))
            .into_iter()
            .take(3)
            .map(|record| KeyPackage::new(record.key_package))
            .collect(),
    };
    send_hand_off(&mut devices.laptop, &group, &forwarded).await;
    // And asks in the name of a slot the roster does not list.
    let stranger = PrivateKeyPackageRequest {
        from: [0x77; 32],
        to: phone_slot,
        want: 5,
        ciphersuite: DEFAULT_CIPHERSUITE_ID,
    };
    devices
        .laptop
        .send_device_group_message(&group, KIND_PRIVATE_KEY_PACKAGE_REQUEST, stranger.encode())
        .await
        .unwrap();

    let phone_issued = issued(&devices.phone).len();
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert!(received_from(&devices.phone, &laptop_slot).is_empty());
    assert!(received_from(&devices.phone, &phone_slot).is_empty());
    assert_eq!(issued(&devices.phone).len(), phone_issued);

    // The insertion can fail after its first write too. Such a hand-off
    // certifies no new stock; the issuer can hand the same unspent keys over
    // again once the write works, without changing the allocation protocol.
    let chat = create_chat(&mut devices.phone, "receive stock", &[]).await;
    let mut selection = Default::default();
    assert!(
        devices
            .phone
            .next_private_key_package_for_chat(&chat, &laptop_slot, &mut selection)
            .unwrap()
            .is_none()
    );
    let database = phone_database(&devices);
    database
        .execute_batch(
            "CREATE TRIGGER refuse_private_stock AFTER INSERT ON private_key_packages_received
         BEGIN SELECT RAISE(ABORT, 'private hand-off write refused'); END;",
        )
        .unwrap();
    devices.laptop.run_due_maintenance().await.unwrap();
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert!(received_from(&devices.phone, &laptop_slot).is_empty());
    assert!(
        devices
            .phone
            .next_private_key_package_for_chat(&chat, &laptop_slot, &mut selection)
            .unwrap()
            .is_none(),
        "a failed insert supplies no candidate to the retained context"
    );
    database
        .execute_batch("DROP TRIGGER refuse_private_stock")
        .unwrap();
    // One suite per hand-off: the chat's.
    let retry = PrivateKeyPackageHandOff {
        from: laptop_slot,
        to: phone_slot,
        key_packages: issued_in(&devices.laptop, chat_suite(&devices.phone))
            .into_iter()
            .filter(|record| record.recipient_slot == phone_slot)
            .map(|record| KeyPackage::new(record.key_package))
            .collect(),
    };
    assert_eq!(retry.key_packages.len(), 10);
    send_hand_off(&mut devices.laptop, &group, &retry).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(received_from(&devices.phone, &laptop_slot).len(), 10);
    let selected = devices
        .phone
        .next_private_key_package_for_chat(&chat, &laptop_slot, &mut selection)
        .unwrap()
        .expect("the same retained context sees an authentic resend once insertion commits");
    assert!(
        issued(&devices.laptop)
            .iter()
            .any(|record| hex::encode(&record.key_package_ref) == selected.key_package_ref_hex)
    );
}

/// A sibling takes one KeyPackage to add the issuer to a chat, asks for a
/// burst, and discards everything exchanged with a removed sibling.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_takes_asks_for_more_and_discards_private_key_packages() {
    let (mut devices, _) = tagging_devices().await;
    let (phone_slot, laptop_slot) = (slot_of(&devices.phone), slot_of(&devices.laptop));

    let taken = take_private_key_package(&devices.laptop, &phone_slot);
    let metadata = marmot_session::private_key_package_metadata(&taken).unwrap();
    assert!(!metadata.last_resort);
    assert!(
        issued(&devices.phone)
            .iter()
            .any(|record| hex::encode(&record.key_package_ref) == metadata.key_package_ref_hex)
    );
    assert_eq!(
        received_from(&devices.laptop, &phone_slot).len(),
        10 * stock_suites(&devices.laptop) - 1
    );

    // A burst of 30: the phone answers with 30, in two hand-offs.
    devices
        .laptop
        .want_private_key_packages_for_ciphersuite(&phone_slot, DEFAULT_CIPHERSUITE_ID, 30)
        .unwrap();
    devices.laptop.run_due_maintenance().await.unwrap();
    deliver_all(&mut devices.phone, &devices.relay).await;
    let counted = issued_in(&devices.phone, DEFAULT_CIPHERSUITE_ID)
        .iter()
        .filter(|record| record.recipient_slot == laptop_slot && record.counted)
        .count();
    assert_eq!(counted, 30);
    devices.phone.run_due_maintenance().await.unwrap();
    deliver_all(&mut devices.laptop, &devices.relay).await;
    // The taken one was in the chat's suite; the burst is in `0x0001`.
    assert_eq!(
        received_in(&devices.laptop, &phone_slot, DEFAULT_CIPHERSUITE_ID).len(),
        40
    );
    assert_eq!(
        received_from(&devices.laptop, &phone_slot).len(),
        40 + 10 * (stock_suites(&devices.laptop) - 1) - 1
    );
    devices.laptop.run_due_maintenance().await.unwrap();
    let storage = devices_storage(&devices.laptop);
    assert_eq!(
        storage
            .private_key_package_need(&hex::encode(phone_slot))
            .unwrap(),
        None
    );

    // Removing the phone discards both directions, keys included.
    assert!(
        issued(&devices.laptop)
            .iter()
            .any(|record| record.recipient_slot == phone_slot)
    );
    devices
        .laptop
        .discard_private_key_packages_of(&phone_slot)
        .unwrap();
    assert!(received_from(&devices.laptop, &phone_slot).is_empty());
    assert!(
        !issued(&devices.laptop)
            .iter()
            .any(|record| record.recipient_slot == phone_slot)
    );
}

/// With its hand-off lost, a sibling asks again, and only once an hour; the
/// answer replaces what was lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_hand_off_is_repaired_by_the_next_request() {
    let (mut devices, _) = tagging_devices().await;
    let phone_slot = slot_of(&devices.phone);
    devices_storage(&devices.laptop)
        .delete_received_private_key_packages_from(&hex::encode(phone_slot))
        .unwrap();

    devices.laptop.run_due_maintenance().await.unwrap();
    let need = stock_need(&devices.laptop, &phone_slot).unwrap();
    assert!(need.requested_at.is_some());
    let after_request = published_count(&devices.relay);
    devices.laptop.run_due_maintenance().await.unwrap();
    assert_eq!(group_messages_since(&devices.relay, after_request), 0);

    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.run_due_maintenance().await.unwrap();
    deliver_all(&mut devices.laptop, &devices.relay).await;
    assert_eq!(
        received_from(&devices.laptop, &phone_slot).len(),
        10 * stock_suites(&devices.laptop)
    );
    devices.laptop.run_due_maintenance().await.unwrap();
    assert_eq!(stock_need(&devices.laptop, &phone_slot), None);
}

/// Lost hand-offs can fill the phone's cap for the laptop, after which it
/// issues no more. Once delivery is back, the laptop's next request is
/// answered with the newest KeyPackages the phone already issued, handed
/// over again, long before any expires (mdk#2628 D42).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_at_the_cap_hands_over_again_what_was_lost() {
    let (mut devices, _) = settled_linked_devices().await;
    let (phone_slot, laptop_slot) = (slot_of(&devices.phone), slot_of(&devices.laptop));
    let cap = cgka_engine::private_key_packages::MAX_RETAINED_PRIVATE_KEY_PACKAGES;
    let to_laptop = |phone: &AppClient| {
        issued_in(phone, DEFAULT_CIPHERSUITE_ID)
            .into_iter()
            .filter(|record| record.recipient_slot == laptop_slot)
            .count()
    };
    let ask_for_a_burst = |devices: &mut Devices| {
        devices
            .laptop
            .want_private_key_packages_for_ciphersuite(&phone_slot, DEFAULT_CIPHERSUITE_ID, 100)
            .unwrap();
    };

    // Each burst is issued and handed over, and the laptop loses it.
    for _ in 0..3 {
        ask_for_a_burst(&mut devices);
        devices.laptop.run_due_maintenance().await.unwrap();
        deliver_all(&mut devices.phone, &devices.relay).await;
        devices.phone.run_due_maintenance().await.unwrap();
        deliver_all(&mut devices.laptop, &devices.relay).await;
        devices_storage(&devices.laptop)
            .delete_received_private_key_packages_from(&hex::encode(phone_slot))
            .unwrap();
    }
    assert_eq!(to_laptop(&devices.phone), cap);

    ask_for_a_burst(&mut devices);
    devices.laptop.run_due_maintenance().await.unwrap();
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(to_laptop(&devices.phone), cap, "nothing new is issued");
    devices.phone.run_due_maintenance().await.unwrap();
    deliver_all(&mut devices.laptop, &devices.relay).await;
    assert_eq!(
        received_in(&devices.laptop, &phone_slot, DEFAULT_CIPHERSUITE_ID).len(),
        100
    );
}

/// A request or hand-off that every relay refused is sent again at the next
/// upkeep, and a refused request does not start the hour. One that went out
/// is never sent twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_or_hand_off_that_reached_no_one_is_sent_again() {
    let (mut devices, _) = settled_linked_devices().await;
    let phone_slot = slot_of(&devices.phone);
    let requested_at =
        |client: &AppClient| stock_need(client, &phone_slot).and_then(|need| need.requested_at);
    devices
        .laptop
        .want_private_key_packages_for_ciphersuite(&phone_slot, DEFAULT_CIPHERSUITE_ID, 30)
        .unwrap();

    devices.relay.reject_next_publish();
    let before = published_count(&devices.relay);
    devices.laptop.run_due_maintenance().await.unwrap();
    assert_eq!(group_messages_since(&devices.relay, before), 0);
    assert_eq!(requested_at(&devices.laptop), None);
    devices.laptop.run_due_maintenance().await.unwrap();
    assert_eq!(group_messages_since(&devices.relay, before), 1);
    assert!(requested_at(&devices.laptop).is_some());

    // The phone answers in several hand-offs (each within the 28 KiB raw
    // cap); every relay refuses the first.
    deliver_all(&mut devices.phone, &devices.relay).await;
    let unqueued = |phone: &AppClient| {
        issued_in(phone, DEFAULT_CIPHERSUITE_ID)
            .iter()
            .filter(|record| !record.hand_off_queued)
            .count()
    };
    assert_eq!(unqueued(&devices.phone), 30);
    devices.relay.reject_next_publish();
    let before = published_count(&devices.relay);
    devices.phone.run_due_maintenance().await.unwrap();
    let refused = unqueued(&devices.phone);
    assert!(
        (1..=MAX_HAND_OFF_KEY_PACKAGES).contains(&refused),
        "{refused}"
    );
    let sent = group_messages_since(&devices.relay, before);
    assert!(sent >= 1, "the other hand-offs went out");
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(unqueued(&devices.phone), 0);
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(group_messages_since(&devices.relay, before), sent + 1);

    deliver_all(&mut devices.laptop, &devices.relay).await;
    assert_eq!(
        received_in(&devices.laptop, &phone_slot, DEFAULT_CIPHERSUITE_ID).len(),
        40
    );
}

/// Expire every private KeyPackage `app` issued or holds.
fn expire_private_key_packages(app: &MarmotApp, issuer: &DeviceSlotId) {
    use cgka_traits::storage::PrivateKeyPackageStorage as _;
    let storage = app.account_storage("alice").unwrap();
    for record in storage.list_issued_private_key_packages().unwrap() {
        storage
            .put_issued_private_key_package(&IssuedPrivateKeyPackage {
                not_before: 0,
                not_after: 1,
                ..record
            })
            .unwrap();
    }
    let app_storage = storage.app_storage();
    let issuer_hex = hex::encode(issuer);
    let received: Vec<_> = app_storage
        .received_private_key_packages()
        .unwrap()
        .into_iter()
        .filter(|record| record.issuer_slot_hex == issuer_hex)
        .map(|record| ReceivedPrivateKeyPackage {
            not_before: 0,
            not_after: 1,
            ..record
        })
        .collect();
    assert!(!received.is_empty());
    app_storage
        .delete_received_private_key_packages_from(&issuer_hex)
        .unwrap();
    app_storage
        .insert_received_private_key_packages(&received)
        .unwrap();
}

/// Expired private KeyPackages go on both sides, issued ones with their
/// keys, even while maintenance is paused or cursors are frozen, like
/// expired public KeyPackage keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_private_key_packages_go_while_maintenance_is_paused_or_frozen() {
    let (
        Devices {
            _dirs,
            relay,
            phone_app,
            laptop_app,
            phone,
            mut laptop,
            ..
        },
        _,
    ) = settled_linked_devices().await;
    let (phone_slot, laptop_slot) = (slot_of(&phone), slot_of(&laptop));
    assert!(!issued(&laptop).is_empty());

    expire_private_key_packages(&laptop_app, &phone_slot);
    laptop.pause_maintenance();
    laptop.run_due_maintenance().await.unwrap();
    assert!(issued(&laptop).is_empty());
    assert!(received_from(&laptop, &phone_slot).is_empty());

    expire_private_key_packages(&phone_app, &laptop_slot);
    drop(phone);
    drop(phone_app);
    let frozen = MarmotApp::with_relay_and_config(
        _dirs[0].path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_device_groups(true)
            .with_cursor_persistence(crate::CursorPersistence::Frozen),
    )
    .with_test_relay_client(relay);
    let mut phone = frozen.client("alice").await.unwrap();
    phone.run_due_maintenance().await.unwrap();
    assert!(issued(&phone).is_empty());
    assert!(received_from(&phone, &laptop_slot).is_empty());
}

/// The laptop adds the phone to `chat` with one of the phone's private
/// KeyPackages, and the test takes the sibling Welcome that leaves owed off
/// the laptop's list, so only the test sends it.
async fn adding_the_phone(devices: &mut Devices, chat: &GroupId) -> SiblingWelcome {
    add_the_phone_unpublished(devices, chat).await;
    take_owed_sibling_welcome(&devices.laptop)
}

/// The laptop adds the phone to `chat` with one of the phone's private
/// KeyPackages, confirming a Commit it never publishes, which leaves the
/// sibling Welcome owed.
async fn add_the_phone_unpublished(devices: &mut Devices, chat: &GroupId) {
    let phone_slot = slot_of(&devices.phone);
    let key_package = take_private_key_package(&devices.laptop, &phone_slot);
    confirm_unpublished(
        &mut devices.laptop,
        SendIntent::AddOwnAccountDevices {
            group_id: chat.clone(),
            siblings: vec![SiblingKeyPackage {
                slot: phone_slot,
                key_package,
            }],
            forwarded: Default::default(),
        },
    )
    .await;
}

fn owed(client: &AppClient) -> Vec<marmot_session::OwedSiblingWelcome> {
    client.runtime.owed_sibling_welcomes(Timestamp(0)).unwrap()
}

/// Send `intent` through `client`'s session and confirm the Commit it
/// makes without publishing it: that Commit.
async fn confirm_unpublished(client: &mut AppClient, intent: SendIntent) -> TransportMessage {
    let session = client.runtime.session_mut();
    let effects = session.send(intent).await.unwrap();
    let Some(PublishWork::GroupEvolution { msg, pending, .. }) = effects.publish.into_iter().next()
    else {
        panic!("expected a group evolution")
    };
    session.confirm_published(pending).await.unwrap();
    msg
}

/// The one sibling Welcome `client` owes, settled as though a 461 had
/// delivered it.
fn take_owed_sibling_welcome(client: &AppClient) -> SiblingWelcome {
    let [owed] = <[_; 1]>::try_from(owed(client)).unwrap();
    let carrier = [0xfe; 32];
    assert!(
        client
            .runtime
            .carry_sibling_welcome(&owed.id, &carrier)
            .unwrap()
    );
    assert!(
        client
            .runtime
            .sibling_welcome_delivered(&owed.id, &carrier)
            .unwrap()
    );
    SiblingWelcome::decode(&owed.content).unwrap()
}

/// The laptop removes the phone from `chat` and adds it back with another
/// private KeyPackage, publishing neither commit, so the phone still holds
/// its copy active: the sibling Welcome that adds it back, and the removal.
async fn re_adding_the_phone(
    devices: &mut Devices,
    chat: &GroupId,
) -> (SiblingWelcome, NostrTransportEvent) {
    let phone_key = crate::tests::own_signature_key_in(&devices.phone, chat);
    let removal = confirm_unpublished(
        &mut devices.laptop,
        SendIntent::RemoveOwnAccountDevices {
            group_id: chat.clone(),
            leaf_signature_keys: vec![phone_key],
        },
    )
    .await;
    (
        adding_the_phone(devices, chat).await,
        NostrTransportEvent::from_transport_message(&removal).unwrap(),
    )
}

/// A chat the phone joins from a sibling Welcome, with the sibling Welcome
/// that adds it back after a removal it has not seen, and that removal.
async fn chat_re_adding_the_phone(
    devices: &mut Devices,
    group: &GroupId,
    chat: GroupId,
) -> (GroupId, SiblingWelcome, NostrTransportEvent) {
    let welcome = adding_the_phone(devices, &chat).await;
    send_sibling_welcome(&mut devices.laptop, group, &welcome).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
    let (again, removal) = re_adding_the_phone(devices, &chat).await;
    (chat, again, removal)
}

/// The chat each stashed sibling Welcome is held for, in stash order.
fn held_for(client: &AppClient) -> Vec<Option<GroupId>> {
    devices_storage(client)
        .stashed_sibling_welcomes()
        .unwrap()
        .into_iter()
        .map(|record| {
            record
                .held_group_id_hex
                .map(|chat| GroupId::new(hex::decode(chat).unwrap()))
        })
        .collect()
}

fn key_package_issued(client: &AppClient, welcome: &SiblingWelcome) -> bool {
    issued(client)
        .iter()
        .any(|record| record.key_package_ref == welcome.key_package_ref)
}

/// What a held sibling Welcome must leave alone: the chat's copy at its
/// epoch, no rejoin offer, and its private KeyPackage still issued.
fn assert_held_wrote_nothing(
    client: &AppClient,
    chat: &GroupId,
    welcome: &SiblingWelcome,
    epoch: cgka_traits::EpochId,
) {
    let record = client.runtime.group_record(chat).unwrap();
    assert!(!record.removed);
    assert_eq!(record.epoch, epoch);
    assert!(
        client
            .group_recovery_status(chat)
            .unwrap()
            .rejoin_invitations
            .is_empty()
    );
    assert!(key_package_issued(client, welcome));
}

fn group_storage(client: &AppClient) -> storage_sqlite::SqliteAccountStorage {
    client.app.account_storage("alice").unwrap()
}

async fn send_sibling_welcome(client: &mut AppClient, group: &GroupId, welcome: &SiblingWelcome) {
    let content = base64::engine::general_purpose::STANDARD.encode(welcome.encode().unwrap());
    assert!(
        client
            .send_device_group_message(group, KIND_SIBLING_WELCOME, content)
            .await
            .unwrap()
    );
}

fn stashed(client: &AppClient) -> usize {
    devices_storage(client)
        .stashed_sibling_welcomes()
        .unwrap()
        .len()
}

/// The phone stashes a sibling Welcome from the laptop and joins the chat
/// from the stash in its next maintenance pass, after a restart too. The
/// join consumes the private KeyPackage, so the same Welcome sent again is
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_adds_this_device_to_a_chat() {
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    let welcome = adding_the_phone(&mut devices, &chat).await;
    let original = group_storage(&devices.laptop)
        .invitation_admission(&chat)
        .unwrap()
        .unwrap();
    assert_eq!(welcome.invitation_generation, Some(original.generation));
    devices.laptop.drive_small_state().await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert!(devices.phone.state_group_record(&chat).is_none());
    let decision = devices_storage(&devices.phone)
        .invitation_decision(&hex::encode(chat.as_slice()), &original.generation)
        .unwrap()
        .unwrap();
    assert!(!decision.declined);
    assert_eq!(decision.version, 1);

    send_sibling_welcome(&mut devices.laptop, &group, &welcome).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
    assert!(devices.phone.state_group_record(&chat).is_none());

    drop(devices.phone);
    let mut phone = devices.phone_app.client("alice").await.unwrap();
    assert_eq!(stashed(&phone), 1);
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&phone), 0);
    let joined = phone.state_group_record(&chat).unwrap();
    assert!(
        !joined.pending_confirmation,
        "the retained pre-Welcome decision applies to the inherited admission after restart"
    );
    assert_eq!(
        group_storage(&phone)
            .invitation_admission(&chat)
            .unwrap()
            .unwrap()
            .generation,
        original.generation
    );
    assert!(
        issued(&phone)
            .iter()
            .all(|record| record.key_package_ref != welcome.key_package_ref)
    );

    send_sibling_welcome(&mut devices.laptop, &group, &welcome).await;
    deliver_all(&mut phone, &devices.relay).await;
    assert_eq!(stashed(&phone), 0);
}

/// A sibling Welcome sent in the device group before the phone's own commit
/// there, and read after it, is read in the epoch it was sent in: its
/// sender's leaf comes from that epoch's retained anchor, so it is stashed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_from_an_earlier_device_group_epoch_is_stashed() {
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    let welcome = adding_the_phone(&mut devices, &chat).await;
    let mut cursor = published_count(&devices.relay);
    send_sibling_welcome(&mut devices.laptop, &group, &welcome).await;
    let epoch = devices.laptop.runtime.group_record(&group).unwrap().epoch;
    let phone_slot = own_slot(&devices.phone);
    devices
        .phone
        .rename_linked_device(&phone_slot, "Phone")
        .await
        .unwrap();
    assert!(devices.phone.runtime.group_record(&group).unwrap().epoch > epoch);
    deliver_new(&mut devices.phone, &devices.relay, &mut cursor).await;
    assert_eq!(stashed(&devices.phone), 1);
}

/// A sibling Welcome that reaches the phone before the removal it follows is
/// held, never offered (D72): the stash keeps each carrier under the chat's
/// id, and passes leave them, after a restart too, writing nothing while the
/// phone's copy is active. Once the removal lands, the next pass joins the
/// chat once with no consent asked, and the pass after it drops the other
/// carrier, whose KeyPackage that join used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_into_a_chat_still_held_waits_for_its_removal() {
    let (mut devices, group, [chat_0]) = tagging_devices_with_chats::<1>().await;
    let (chat, again, removal) = chat_re_adding_the_phone(&mut devices, &group, chat_0).await;
    let epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
    send_sibling_welcome(&mut devices.laptop, &group, &again).await;
    send_sibling_welcome(&mut devices.laptop, &group, &again).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(held_for(&devices.phone), vec![None, None]);
    for _ in 0..2 {
        devices.phone.run_due_maintenance().await.unwrap();
        assert_eq!(
            held_for(&devices.phone),
            vec![Some(chat.clone()), Some(chat.clone())]
        );
        assert_held_wrote_nothing(&devices.phone, &chat, &again, epoch);
    }

    drop(devices.phone);
    let mut phone = devices.phone_app.client("alice").await.unwrap();
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(held_for(&phone).len(), 2);
    assert_held_wrote_nothing(&phone, &chat, &again, epoch);

    deliver_events(&mut phone, &[removal]).await;
    assert!(phone.runtime.group_record(&chat).unwrap().removed);
    phone.run_due_maintenance().await.unwrap();
    let record = phone.runtime.group_record(&chat).unwrap();
    assert!(!record.removed);
    assert_eq!(
        record.epoch,
        devices.laptop.runtime.group_record(&chat).unwrap().epoch
    );
    assert!(!key_package_issued(&phone, &again));
    assert!(
        phone
            .group_recovery_status(&chat)
            .unwrap()
            .rejoin_invitations
            .is_empty()
    );
    assert_eq!(held_for(&phone), vec![Some(chat.clone())]);
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&phone), 0);
    assert_eq!(phone.runtime.group_record(&chat).unwrap(), record);
}

/// A held sibling Welcome joins without consent once its chat's copy is
/// unrecoverable, as once it reads removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_sibling_welcome_joins_a_chat_whose_copy_is_unrecoverable() {
    use cgka_traits::storage::GroupStorage as _;
    let (mut devices, group, [chat_0]) = tagging_devices_with_chats::<1>().await;
    let (chat, again, _) = chat_re_adding_the_phone(&mut devices, &group, chat_0).await;
    send_sibling_welcome(&mut devices.laptop, &group, &again).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(held_for(&devices.phone), vec![Some(chat.clone())]);

    let storage = group_storage(&devices.phone);
    let mut record = storage.get_group(&chat).unwrap();
    record.unrecoverable = true;
    storage.put_group(&record).unwrap();
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&devices.phone), 0);
    assert!(
        !devices
            .phone
            .runtime
            .group_record(&chat)
            .unwrap()
            .unrecoverable
    );
    assert!(!key_package_issued(&devices.phone, &again));
}

/// A join from the stash retires the chat's rejoin offers, as any join
/// does, and tells the host that chat's offers changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_from_the_stash_tells_the_host_of_the_offers_it_retires() {
    use cgka_traits::storage::{GroupStorage as _, WelcomeStorage as _};
    use cgka_traits::welcome::{PendingWelcome, RejoinWelcome};
    let (mut devices, group, [chat_0]) = tagging_devices_with_chats::<1>().await;
    let (chat, again, _) = chat_re_adding_the_phone(&mut devices, &group, chat_0).await;
    send_sibling_welcome(&mut devices.laptop, &group, &again).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(held_for(&devices.phone), vec![Some(chat.clone())]);

    // A gift-wrapped Welcome back into the chat, stored as an offer while
    // the copy was active.
    let storage = group_storage(&devices.phone);
    storage
        .put_welcome(&PendingWelcome {
            message_id: MessageId::new(vec![0xe1; 32]),
            group_id: chat.clone(),
            welcome_bytes: vec![],
            rejoin: Some(RejoinWelcome {
                epoch: cgka_traits::EpochId(0),
                content_id: MessageId::new(vec![0xe2; 32]),
                welcomer: devices.phone.runtime.session().self_id(),
                local_state_token: vec![],
            }),
            reinit_deferred: None,
        })
        .unwrap();
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .rejoin_invitations
            .len(),
        1
    );
    let mut record = storage.get_group(&chat).unwrap();
    record.unrecoverable = true;
    storage.put_group(&record).unwrap();
    devices
        .phone
        .history_recovery
        .test_state()
        .pending_recovery_status_updates
        .clear();
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&devices.phone), 0);
    assert!(!key_package_issued(&devices.phone, &again));
    assert!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .rejoin_invitations
            .is_empty()
    );
    assert!(
        devices
            .phone
            .history_recovery
            .test_state()
            .pending_recovery_status_updates
            .contains(&chat)
    );
}

/// A held sibling Welcome goes, joining nothing, once it never can: its
/// carrier is withdrawn, its private KeyPackage expires, or its chat is
/// disbanded or forgotten. Each exit takes only its own row; a pass with
/// none of them leaves every held row as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_sibling_welcome_goes_only_once_it_can_never_join() {
    use cgka_traits::storage::{
        GroupStorage as _, MessageStorage as _, PrivateKeyPackageStorage as _,
    };
    let (mut devices, group, [chat_0, chat_1, chat_2, chat_3]) =
        tagging_devices_with_chats::<4>().await;
    let (withdrawn, withdrawn_welcome, _) =
        chat_re_adding_the_phone(&mut devices, &group, chat_0).await;
    let (expired, expired_welcome, _) =
        chat_re_adding_the_phone(&mut devices, &group, chat_1).await;
    let (disbanded, disbanded_welcome, _) =
        chat_re_adding_the_phone(&mut devices, &group, chat_2).await;
    let (forgotten, forgotten_welcome, _) =
        chat_re_adding_the_phone(&mut devices, &group, chat_3).await;
    for welcome in [
        &withdrawn_welcome,
        &expired_welcome,
        &disbanded_welcome,
        &forgotten_welcome,
    ] {
        send_sibling_welcome(&mut devices.laptop, &group, welcome).await;
    }
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.run_due_maintenance().await.unwrap();
    // Rows stashed in the same second keep their carriers' order.
    let by_id = |chats: &mut Vec<GroupId>| chats.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let held_chats = |client: &AppClient| {
        let mut chats: Vec<GroupId> = held_for(client).into_iter().map(Option::unwrap).collect();
        by_id(&mut chats);
        chats
    };
    let mut held = vec![
        withdrawn.clone(),
        expired.clone(),
        disbanded.clone(),
        forgotten.clone(),
    ];
    by_id(&mut held);
    assert_eq!(held_chats(&devices.phone), held);
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(held_chats(&devices.phone), held);

    let storage = group_storage(&devices.phone);
    let carrier = devices_storage(&devices.phone)
        .stashed_sibling_welcomes()
        .unwrap()
        .into_iter()
        .find(|record| {
            record.held_group_id_hex.as_deref() == Some(&hex::encode(withdrawn.as_slice()))
        })
        .unwrap()
        .message_id_hex;
    storage
        .update_message_state(
            &MessageId::new(hex::decode(carrier).unwrap()),
            cgka_traits::MessageState::EpochInvalidated,
        )
        .unwrap();
    devices.phone.run_due_maintenance().await.unwrap();
    held.retain(|chat| chat != &withdrawn);
    assert_eq!(held_chats(&devices.phone), held);
    assert!(key_package_issued(&devices.phone, &withdrawn_welcome));

    let mut key_package = storage
        .list_issued_private_key_packages()
        .unwrap()
        .into_iter()
        .find(|record| record.key_package_ref == expired_welcome.key_package_ref)
        .unwrap();
    key_package.not_after = unix_now_seconds();
    storage
        .put_issued_private_key_package(&key_package)
        .unwrap();
    devices.phone.run_due_maintenance().await.unwrap();
    held.retain(|chat| chat != &expired);
    assert_eq!(held_chats(&devices.phone), held);

    let mut record = storage.get_group(&disbanded).unwrap();
    record.disbanded = Some(cgka_traits::DisbandTombstone {
        epoch: record.epoch,
        actor: record.members[0].id.clone(),
        origin_commit_id: None,
        commit_digest: [0; 32],
        local_was_committer_leaf: false,
        former_members: record.members.clone(),
        announced: true,
    });
    storage.put_group(&record).unwrap();
    devices.phone.run_due_maintenance().await.unwrap();
    held.retain(|chat| chat != &disbanded);
    assert_eq!(held_chats(&devices.phone), held);
    assert!(key_package_issued(&devices.phone, &disbanded_welcome));

    assert!(devices.phone.forget_group_local(&forgotten).await.unwrap());
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&devices.phone), 0);
    assert!(key_package_issued(&devices.phone, &forgotten_welcome));
}

/// A chat this device forgot while it still held it active joins from the
/// same sibling Welcome sent again after the forget: the forget drops the
/// held row, and the new carrier dates the Welcome past the forget's cutoff.
/// This is the user's way out of a chat whose removal never arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgotten_chat_joins_from_a_sibling_welcome_sent_again() {
    forget_then_send_again(true).await;
}

/// The same way out when the forget comes before any pass tried the
/// Welcome: the pass refuses that carrier, dated before the forget, and
/// keeps its KeyPackage, so the same Welcome in a later carrier joins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chat_forgotten_before_any_pass_joins_from_a_sibling_welcome_sent_again() {
    forget_then_send_again(false).await;
}

/// The phone stashes a sibling Welcome back into a chat it still holds
/// active, holding it first if `held_first`, forgets the chat, and joins
/// from the same Welcome sent again after the forget.
async fn forget_then_send_again(held_first: bool) {
    use cgka_traits::storage::GroupStorage as _;
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, group, [chat_0]) =
        tagging_devices_with_chats_and_clock::<1>(Some(clock.clone())).await;
    let (chat, again, _) = chat_re_adding_the_phone(&mut devices, &group, chat_0).await;
    send_sibling_welcome(&mut devices.laptop, &group, &again).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    if held_first {
        devices.phone.run_due_maintenance().await.unwrap();
        assert_eq!(held_for(&devices.phone), vec![Some(chat.clone())]);
    } else {
        assert_eq!(held_for(&devices.phone), vec![None]);
    }

    assert!(devices.phone.forget_group_local(&chat).await.unwrap());
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&devices.phone), 0);
    assert!(devices.phone.state_group_record(&chat).is_none());
    assert!(key_package_issued(&devices.phone, &again));
    let cutoff = group_storage(&devices.phone)
        .group_local_reset_cutoff(&chat)
        .unwrap()
        .unwrap();
    clock.advance_secs(cutoff.0.saturating_sub(clock.wall_secs()) + 1);

    send_sibling_welcome(&mut devices.laptop, &group, &again).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(held_for(&devices.phone), vec![None]);
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&devices.phone), 0);
    assert!(devices.phone.state_group_record(&chat).is_some());
    assert!(!key_package_issued(&devices.phone, &again));
}

/// The phone stashes only a sibling Welcome addressed to it, from a sibling
/// the roster lists, with a valid relay list and a KeyPackage it issued to
/// that sibling.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_stashes_only_a_sibling_welcome_it_can_trust() {
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    let welcome = adding_the_phone(&mut devices, &chat).await;
    let (phone_slot, laptop_slot) = (slot_of(&devices.phone), slot_of(&devices.laptop));
    let refs = |client: &AppClient| -> Vec<Vec<u8>> {
        issued(client)
            .into_iter()
            .map(|record| record.key_package_ref)
            .collect()
    };
    let issued_before = refs(&devices.phone);

    let many: Vec<String> = (0..=NOSTR_ROUTING_MAX_RELAYS)
        .map(|index| format!("wss://relay{index}.example"))
        .collect();
    let refused = [
        // From a slot the roster does not list, and from the phone's own.
        SiblingWelcome {
            from: [0x77; 32],
            ..welcome.clone()
        },
        SiblingWelcome {
            from: phone_slot,
            ..welcome.clone()
        },
        // Addressed to the laptop.
        SiblingWelcome {
            to: laptop_slot,
            ..welcome.clone()
        },
        // A KeyPackage the phone never issued.
        SiblingWelcome {
            key_package_ref: vec![5; 32],
            ..welcome.clone()
        },
        // No relay, one off the relay URL profile, one repeated (as
        // spelled, or once parsed), too many.
        SiblingWelcome {
            relays: Vec::new(),
            ..welcome.clone()
        },
        SiblingWelcome {
            relays: vec!["http://relay.example".into()],
            ..welcome.clone()
        },
        SiblingWelcome {
            relays: vec!["wss://relay.example".into(); 2],
            ..welcome.clone()
        },
        SiblingWelcome {
            relays: vec!["wss://relay.example".into(), "wss://relay.example/".into()],
            ..welcome.clone()
        },
        SiblingWelcome {
            relays: vec!["wss://Relay.Example".into(), "wss://relay.example".into()],
            ..welcome.clone()
        },
        SiblingWelcome {
            relays: vec![
                "wss://relay.example:443".into(),
                "wss://relay.example".into(),
            ],
            ..welcome.clone()
        },
        SiblingWelcome {
            relays: many,
            ..welcome.clone()
        },
    ];
    for sibling_welcome in &refused {
        send_sibling_welcome(&mut devices.laptop, &group, sibling_welcome).await;
    }
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&devices.phone), 0);
    assert!(devices.phone.state_group_record(&chat).is_none());
    assert_eq!(refs(&devices.phone), issued_before);

    send_sibling_welcome(&mut devices.laptop, &group, &welcome).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
}

/// A sibling Welcome whose carrier is withdrawn before the phone's next
/// maintenance pass, by a branch switch or a rollback that drops it, joins
/// nothing and leaves its KeyPackage issued. The same Welcome sent again, and
/// still delivered, joins, even behind a stash row whose id is corrupt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_sibling_welcome_joins_nothing() {
    use cgka_traits::storage::MessageStorage as _;
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    let welcome = adding_the_phone(&mut devices, &chat).await;
    let issued_before = issued(&devices.phone);
    fn invalidate(client: &AppClient, carrier: &MessageId) {
        let storage = client.app.account_storage("alice").unwrap();
        storage
            .update_message_state(carrier, cgka_traits::MessageState::EpochInvalidated)
            .unwrap();
    }
    fn drop_carrier(client: &AppClient, carrier: &MessageId) {
        let storage = client.app.account_storage("alice").unwrap();
        storage.delete_message(carrier).unwrap();
    }
    for withdraw in [invalidate, drop_carrier] {
        send_sibling_welcome(&mut devices.laptop, &group, &welcome).await;
        deliver_all(&mut devices.phone, &devices.relay).await;
        let [record] = <[_; 1]>::try_from(
            devices_storage(&devices.phone)
                .stashed_sibling_welcomes()
                .unwrap(),
        )
        .unwrap();
        withdraw(
            &devices.phone,
            &MessageId::new(hex::decode(&record.message_id_hex).unwrap()),
        );
        devices.phone.run_due_maintenance().await.unwrap();
        assert_eq!(stashed(&devices.phone), 0);
        assert!(devices.phone.state_group_record(&chat).is_none());
        assert_eq!(issued(&devices.phone), issued_before);
    }

    assert!(
        devices_storage(&devices.phone)
            .stash_sibling_welcome(&StashedSiblingWelcome {
                message_id_hex: "not hex".into(),
                content: welcome.encode().unwrap(),
                created_at: 0,
                received_at: 0,
                held_group_id_hex: None,
            })
            .unwrap()
    );
    send_sibling_welcome(&mut devices.laptop, &group, &welcome).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 2);
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&devices.phone), 0);
    assert!(devices.phone.state_group_record(&chat).is_some());
}

async fn welcome_projection_error(devices: &mut Devices, before: usize) -> AppError {
    let account = devices.phone_app.account_home().account("alice").unwrap();
    let delivery = {
        let events = devices.relay.published_events.lock().unwrap();
        let [event] = &events[before..] else {
            panic!("expected one new Welcome carrier")
        };
        assert_eq!(
            event.kind,
            transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE
        );
        group_delivery(&account.account_id_hex, event)
    };
    devices
        .phone
        .ingest_received_delivery(delivery)
        .await
        .unwrap_err()
}

/// A second connection to the phone's account database, for a test to make
/// one of its writes or reads fail.
fn phone_database(devices: &Devices) -> rusqlite::Connection {
    account_database(&devices.phone_app)
}

/// A second connection to `app`'s account database.
fn account_database(app: &MarmotApp) -> rusqlite::Connection {
    let path = app.account_storage_path("alice");
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let key = app
        .sqlcipher_key("alice", &keys, &path, SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&path);
    let connection = rusqlite::Connection::open(path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
}

/// A sibling Welcome that admission cannot check, because a read it makes
/// fails, is not refused: the event's projection fails, is retried once the
/// read works again, and the phone joins the chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_whose_admission_read_fails_is_kept_on_retry() {
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    let welcome = adding_the_phone(&mut devices, &chat).await;
    let before = published_count(&devices.relay);
    send_sibling_welcome(&mut devices.laptop, &group, &welcome).await;

    let connection = phone_database(&devices);
    connection
        .execute_batch("ALTER TABLE cgka_private_key_packages RENAME TO held_aside")
        .unwrap();
    let failed = welcome_projection_error(&mut devices, before).await;
    assert!(
        matches!(
            failed.as_engine_error(),
            Some(cgka_traits::error::EngineError::Storage(
                cgka_traits::storage::StorageError::Backend(detail)
            )) if detail.contains("no such table: cgka_private_key_packages")
        ),
        "{failed:?}"
    );
    assert_eq!(stashed(&devices.phone), 0);

    connection
        .execute_batch("ALTER TABLE held_aside RENAME TO cgka_private_key_packages")
        .unwrap();
    devices.phone.drain_pending_session_events().await.unwrap();
    assert_eq!(stashed(&devices.phone), 1);
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
}

/// A sibling Welcome admitted while its stash write fails is not lost: the
/// event's projection fails, is retried once the write works again, and the
/// phone joins the chat once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_whose_stash_write_fails_is_kept_on_retry() {
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    let welcome = adding_the_phone(&mut devices, &chat).await;
    let before = published_count(&devices.relay);
    send_sibling_welcome(&mut devices.laptop, &group, &welcome).await;

    let connection = phone_database(&devices);
    connection
        .execute_batch(
            "CREATE TRIGGER fail_stash BEFORE INSERT ON sibling_welcomes_received
             BEGIN SELECT RAISE(ABORT, 'injected stash failure'); END;",
        )
        .unwrap();
    let failed = welcome_projection_error(&mut devices, before).await;
    assert!(
        matches!(&failed, AppError::Storage(cgka_traits::storage::StorageError::Backend(detail)) if detail.contains("injected stash failure")),
        "{failed:?}"
    );
    assert_eq!(stashed(&devices.phone), 0);

    connection.execute_batch("DROP TRIGGER fail_stash").unwrap();
    devices.phone.drain_pending_session_events().await.unwrap();
    assert_eq!(stashed(&devices.phone), 1);
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&devices.phone), 0);
    assert!(devices.phone.state_group_record(&chat).is_some());

    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.run_due_maintenance().await.unwrap();
    assert_eq!(stashed(&devices.phone), 0);
    assert_eq!(
        devices
            .phone
            .state
            .groups
            .iter()
            .filter(|record| record.group_id_hex == hex::encode(chat.as_slice()))
            .count(),
        1
    );
}

/// Adding the phone to a chat publishes the Add's Commit and then sends the
/// sibling Welcome it leaves owed as a 461, which settles it delivered: no
/// later pass sends it again. The phone stashes it and joins the chat,
/// consuming the KeyPackage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adding_a_sibling_sends_its_welcome_once_the_commit_is_published() {
    let (mut devices, _, [chat]) = tagging_devices_with_chats::<1>().await;
    let phone_slot = slot_of(&devices.phone);
    let before = published_count(&devices.relay);
    add_with_private_key(&mut devices.laptop, &chat, &phone_slot)
        .await
        .unwrap();
    assert_eq!(group_messages_since(&devices.relay, before), 2);
    assert!(owed(&devices.laptop).is_empty());
    devices.laptop.run_due_maintenance().await.unwrap();

    deliver_all(&mut devices.phone, &devices.relay).await;
    let [stashed] = <[_; 1]>::try_from(
        devices_storage(&devices.phone)
            .stashed_sibling_welcomes()
            .unwrap(),
    )
    .unwrap();
    let welcome = SiblingWelcome::decode(&stashed.content).unwrap();
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
    assert!(!key_package_issued(&devices.phone, &welcome));
}

/// A sibling Welcome whose 461 every relay refused stays owed, never
/// delivered, and the next pass sends it in a new 461, which the phone
/// joins from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_whose_461_reached_no_one_is_sent_again() {
    use cgka_traits::MessageStorage as _;
    let (mut devices, _, [chat]) = tagging_devices_with_chats::<1>().await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let pending = owed(&devices.laptop).remove(0);
    let group = devices.laptop.runtime.device_tag_group().unwrap().clone();
    let event = devices
        .laptop
        .device_group_event(
            KIND_SIBLING_WELCOME,
            base64::engine::general_purpose::STANDARD.encode(&pending.content),
        )
        .unwrap();
    let event = cgka_traits::MarmotAppEvent::new(
        event.pubkey,
        event.created_at.saturating_sub(601),
        event.kind,
        event.tags,
        event.content,
    );
    let reserved = hex::decode(&event.id).unwrap();
    assert!(
        devices
            .laptop
            .runtime
            .reserve_sibling_welcome_carrier(
                &pending.id,
                &group,
                &slot_of(&devices.phone),
                &reserved,
                event.created_at,
            )
            .unwrap()
    );

    devices.relay.reject_next_publish();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    let [refused] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    assert_eq!(refused.carrier, None);
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 0);

    // A relay-refused 461 backs off instead of retrying every 15 s: an
    // immediate pass publishes nothing, and `has_sendable_owed_sibling_welcomes`
    // reports the backoff timestamp via `at` instead of `owed`.
    let (attempts, retry_at) = devices
        .laptop
        .sibling_welcome_retry_at
        .get(&pending.id)
        .copied()
        .expect("refused 461 must record retry backoff");
    assert_eq!(
        attempts, 1,
        "immediate refusal must record exactly one attempt without double-counting"
    );
    assert_eq!(
        devices
            .laptop
            .has_sendable_owed_sibling_welcomes(&[])
            .unwrap(),
        (false, Some(retry_at)),
        "backed-off refused 461 must report wake timestamp instead of owed"
    );
    let published_before_backoff = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&devices.relay),
        published_before_backoff,
        "immediate pass during backoff must not republish the refused 461"
    );

    // Once the backoff window elapses, the next pass retries the exact reserved carrier.
    devices
        .laptop
        .sibling_welcome_retry_at
        .insert(pending.id.clone(), (1, 0));
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(owed(&devices.laptop).is_empty());
    let record = group_storage(&devices.laptop)
        .get_message(&pending.id)
        .unwrap();
    assert!(
        matches!(cgka_traits::StoredMessagePayload::decode(&record.payload).unwrap(),
        cgka_traits::StoredMessagePayload::OutboundSiblingWelcome { carrier: Some(carrier), .. }
        if carrier == reserved),
        "an unexposed reservation must retry the exact old carrier after clock movement"
    );
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
}

/// A sibling Welcome left owed when the app stops is sent once after the
/// restart, and so is one whose 461 was still in flight: a carrier this run
/// never sent is dropped, and the Welcome goes in a new 461.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_owed_across_a_restart_is_sent_once() {
    let (mut devices, _, [owed_chat, carried_chat]) = tagging_devices_with_chats::<2>().await;
    add_the_phone_unpublished(&mut devices, &owed_chat).await;
    add_the_phone_unpublished(&mut devices, &carried_chat).await;
    let carried = owed(&devices.laptop)
        .into_iter()
        .find(|owed| owed.group_id == carried_chat)
        .unwrap();
    assert!(
        devices
            .laptop
            .runtime
            .carry_sibling_welcome(&carried.id, &[0xfe; 32])
            .unwrap()
    );

    drop(devices.laptop);
    let mut laptop = devices.laptop_app.client("alice").await.unwrap();
    laptop.run_due_maintenance().await.unwrap();
    assert!(owed(&laptop).is_empty());
    laptop.run_due_maintenance().await.unwrap();
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 2);
    devices.phone.run_due_maintenance().await.unwrap();
    for chat in [owed_chat, carried_chat] {
        assert!(devices.phone.state_group_record(&chat).is_some());
    }
}

/// A 461 this run sent stays in flight until the effects that publish or
/// fail it settle it: a pass that finds its carrier on the owed Welcome
/// leaves the carrier alone and sends no second 461.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_in_flight_is_not_sent_again() {
    let (mut devices, _, [chat]) = tagging_devices_with_chats::<1>().await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let [carried] = &owed(&devices.laptop)[..] else {
        panic!("one owed sibling Welcome");
    };
    assert!(
        devices
            .laptop
            .runtime
            .carry_sibling_welcome(&carried.id, &[0xfe; 32])
            .unwrap()
    );
    devices
        .laptop
        .sibling_welcome_carriers
        .insert(vec![0xfe; 32]);
    assert_eq!(
        devices
            .laptop
            .has_sendable_owed_sibling_welcomes(&[])
            .unwrap(),
        (false, None),
        "in-flight carried sibling Welcome must not report owed"
    );

    devices.laptop.run_due_maintenance().await.unwrap();
    let [still] = &owed(&devices.laptop)[..] else {
        panic!("the Welcome stays owed");
    };
    assert_eq!(still.carrier.as_deref(), Some(&[0xfe; 32][..]));
    assert!(
        devices
            .laptop
            .sibling_welcome_carriers
            .contains(&vec![0xfe; 32])
    );
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 0);
}

/// A source chat settling another Commit hides its Welcome from the send
/// list, but app effects still settle its exact existing carrier. A failed
/// one waits for Ready, and a published one never gets a second 461.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn carried_sibling_welcome_outcomes_settle_while_the_chat_is_held() {
    use cgka_traits::storage::MessageStorage as _;
    use cgka_traits::{MessageState, StoredMessagePayload};
    let (mut devices, device_group, chats) = tagging_devices_with_chats::<2>().await;
    let mut rows = Vec::new();
    let mut pending = Vec::new();
    for (chat, carrier) in chats.into_iter().zip([vec![0xfd; 32], vec![0xfe; 32]]) {
        add_the_phone_unpublished(&mut devices, &chat).await;
        let welcome = owed(&devices.laptop)
            .into_iter()
            .find(|row| row.group_id == chat)
            .unwrap();
        assert!(
            devices
                .laptop
                .runtime
                .carry_sibling_welcome(&welcome.id, &carrier)
                .unwrap()
        );
        devices
            .laptop
            .sibling_welcome_carriers
            .insert(carrier.clone());
        let effects = devices
            .laptop
            .runtime
            .session_mut()
            .send(SendIntent::SelfUpdate { group_id: chat })
            .await
            .unwrap();
        let Some(PublishWork::GroupEvolution { pending: token, .. }) =
            effects.publish.into_iter().next()
        else {
            panic!("expected a pending Commit");
        };
        pending.push(token);
        rows.push((welcome.id, carrier));
    }
    assert!(owed(&devices.laptop).is_empty());
    let effects = marmot_session::AccountDeviceEffects {
        published_app_messages: vec![marmot_session::PublishedApplicationMessage {
            publication_observation: None,
            group_id: device_group.clone(),
            app_event_id: hex::encode(&rows[0].1),
            message_id: MessageId::new(vec![1]),
            source_epoch: cgka_traits::EpochId(0),
            retention: cgka_traits::app_event::AppMessageRetentionDecision::new(10, 0),
            authority: None,
        }],
        failed_app_messages: vec![marmot_session::FailedApplicationMessage {
            group_id: device_group,
            app_event_id: hex::encode(&rows[1].1),
            message_id: MessageId::new(vec![2]),
            reason: "every target refused".into(),
        }],
        ..Default::default()
    };
    devices
        .laptop
        .settle_sibling_welcome_carriers(&effects)
        .unwrap();
    let storage = group_storage(&devices.laptop);
    assert_eq!(
        storage.get_message(&rows[0].0).unwrap().state,
        MessageState::Processed
    );
    let failed = storage.get_message(&rows[1].0).unwrap();
    assert_eq!(failed.state, MessageState::Sent);
    assert!(matches!(
        StoredMessagePayload::decode(&failed.payload).unwrap(),
        StoredMessagePayload::OutboundSiblingWelcome { carrier: None, .. }
    ));
    assert!(devices.laptop.sibling_welcome_carriers.is_empty());
    // A stale ready selection may now find this chat held. The real engine
    // callback declines, rolling back its carrier-time reservation on the
    // same runtime connection instead of self-locking against the app handle.
    let error = devices
        .laptop
        .runtime
        .reserve_sibling_welcome_carrier(
            &rows[1].0,
            devices.laptop.runtime.device_tag_group().unwrap(),
            &slot_of(&devices.phone),
            b"declined-carrier",
            crate::unix_now_seconds(),
        )
        .unwrap_err();
    assert!(matches!(error.as_engine_error(),
        Some(cgka_traits::EngineError::Storage(cgka_traits::StorageError::Backend(message)))
        if message == "sibling Welcome readiness changed"));
    let reserved: bool = account_database(&devices.laptop_app)
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sibling_welcome_resends WHERE welcome_id = ?1)",
            rusqlite::params![rows[1].0.as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        !reserved,
        "declined engine attachment must commit no reservation metadata"
    );
    let before = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(group_messages_since(&devices.relay, before), 0);
    for token in pending {
        devices
            .laptop
            .runtime
            .session_mut()
            .publish_failed(token)
            .await
            .unwrap();
    }
    // Delayed refusal backed off `rows[1]`; an immediate pass waits for the
    // backoff window instead of republishing right away, and sends once due.
    assert!(
        devices
            .laptop
            .sibling_welcome_retry_at
            .contains_key(&rows[1].0),
        "delayed refusal must record retry backoff for the refused Welcome"
    );
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(group_messages_since(&devices.relay, before), 0);
    devices
        .laptop
        .sibling_welcome_retry_at
        .insert(rows[1].0.clone(), (1, 0));
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(group_messages_since(&devices.relay, before), 1);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(group_messages_since(&devices.relay, before), 1);
    assert!(owed(&devices.laptop).is_empty());
}

/// Settling a real heartbeat must not inspect or retire an unrelated
/// sibling Welcome. Matching settlement errors still retain their own batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unrelated_sibling_welcome_does_not_block_a_heartbeat_projection() {
    use cgka_traits::storage::MessageStorage as _;
    use cgka_traits::{MessageState, StoredMessagePayload};
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let [welcome] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    let event = devices
        .laptop
        .device_group_event(
            KIND_SIBLING_WELCOME,
            base64::engine::general_purpose::STANDARD.encode(&welcome.content),
        )
        .unwrap();
    let carrier = hex::decode(&event.id).unwrap();
    assert!(
        devices
            .laptop
            .runtime
            .carry_sibling_welcome(&welcome.id, &carrier)
            .unwrap()
    );
    let storage = group_storage(&devices.laptop);
    let StoredMessagePayload::OutboundSiblingWelcome {
        origin: cgka_traits::message::SiblingWelcomeOrigin::ConfirmedCommit(origin),
        ..
    } = StoredMessagePayload::decode(&storage.get_message(&welcome.id).unwrap().payload).unwrap()
    else {
        panic!("expected the genuine Add's confirmed origin");
    };
    storage
        .update_message_state(&origin, MessageState::EpochInvalidated)
        .unwrap();
    let connection = account_database(&devices.laptop_app);
    connection
        .execute_batch(&format!(
            "CREATE TRIGGER fail_unrelated_retirement BEFORE UPDATE ON cgka_messages
         WHEN OLD.id = X'{}' AND NEW.state <> OLD.state
         BEGIN SELECT RAISE(ABORT, 'injected unrelated retirement failure'); END;",
            hex::encode(welcome.id.as_slice())
        ))
        .unwrap();
    assert!(devices.laptop.pending_applied_effects.is_empty());
    let before = published_count(&devices.relay);
    let heartbeat = devices
        .laptop
        .device_group_event(
            crate::client::device_group::KIND_DEVICE_HEARTBEAT,
            "{\"v\":1}".into(),
        )
        .unwrap();
    assert_ne!(heartbeat.id, event.id);
    let result = devices
        .laptop
        .send_device_group_event(&group, heartbeat)
        .await;
    let publications = group_messages_since(&devices.relay, before);
    let retained = devices.laptop.pending_applied_effects.len();
    let unchanged = storage.get_message(&welcome.id).unwrap();
    // The full query and a matching selection must still propagate this fault.
    for error in [
        devices
            .laptop
            .runtime
            .carried_sibling_welcomes()
            .unwrap_err(),
        devices
            .laptop
            .runtime
            .carried_sibling_welcomes_for_carriers(&[carrier.as_slice()])
            .unwrap_err(),
    ] {
        assert!(matches!(error.as_engine_error(),
            Some(cgka_traits::EngineError::Storage(cgka_traits::StorageError::Backend(message)))
            if message.contains("injected unrelated retirement failure")));
    }
    // Restore the real database fault before the regression oracle or cleanup.
    connection
        .execute_batch("DROP TRIGGER fail_unrelated_retirement")
        .unwrap();
    drop(connection);
    devices.laptop.drain_pending_session_events().await.unwrap();
    assert_eq!(group_messages_since(&devices.relay, before), publications);
    assert!(devices.laptop.pending_applied_effects.is_empty());
    assert_eq!(
        publications, 1,
        "the real heartbeat reached the relay before projection"
    );
    assert_eq!(unchanged.state, MessageState::Sent);
    assert!(
        matches!(StoredMessagePayload::decode(&unchanged.payload).unwrap(),
        StoredMessagePayload::OutboundSiblingWelcome { carrier: Some(ref value), .. }
        if value == &carrier)
    );
    if let Err(error) = &result {
        assert!(
            matches!(error.as_engine_error(),
            Some(cgka_traits::EngineError::Storage(cgka_traits::StorageError::Backend(message)))
            if message.contains("injected unrelated retirement failure")),
            "unexpected error: {error}"
        );
        assert_eq!(retained, 1, "native acceptance must remain replayable");
    }
    assert!(
        matches!(result, Ok(true)),
        "unrelated retirement blocked the accepted heartbeat: {result:?}"
    );
    assert_eq!(retained, 0);
    assert!(
        devices
            .laptop
            .runtime
            .carried_sibling_welcomes()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        storage.get_message(&welcome.id).unwrap().state,
        MessageState::Failed
    );
}

/// A failed settlement keeps the accepted fanout replayable. No replacement
/// carrier is created before the original publication projects successfully;
/// retry settles that same accepted carrier without another send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_whose_settling_fails_replays_its_accepted_carrier() {
    let (mut devices, _, [chat]) = tagging_devices_with_chats::<1>().await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let [owed_welcome] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    let connection = account_database(&devices.laptop_app);
    connection
        .execute_batch(&format!(
            "CREATE TRIGGER fail_settle BEFORE UPDATE ON cgka_messages
             WHEN OLD.id = X'{}' AND NEW.state <> OLD.state
             BEGIN SELECT RAISE(ABORT, 'injected settle failure'); END;",
            hex::encode(owed_welcome.id.as_slice())
        ))
        .unwrap();

    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    let [unsettled] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    let carrier = unsettled.carrier.unwrap();
    assert!(!devices.laptop.sibling_welcome_carriers.contains(&carrier));

    let sent = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(published_count(&devices.relay), sent);
    connection
        .execute_batch("DROP TRIGGER fail_settle")
        .unwrap();
    devices.laptop.drain_pending_session_events().await.unwrap();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(published_count(&devices.relay), sent);
    assert!(owed(&devices.laptop).is_empty());
    assert!(devices.laptop.sibling_welcome_carriers.is_empty());
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
}

/// A 461 is pinned to the epoch whose tag was read, so the engine refuses
/// it rather than queue it behind a commit that may change that tag: a pass
/// while the laptop's own device-group Commit waits on its publication
/// queues nothing, leaves the Welcome owed with no carrier, and the pass
/// after that Commit fails sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_pinned_sibling_welcome_is_sent_by_the_next_pass() {
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let effects = devices
        .laptop
        .runtime
        .session_mut()
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    let Some(PublishWork::GroupEvolution { pending, .. }) = effects.publish.into_iter().next()
    else {
        panic!("expected a group evolution")
    };

    devices.laptop.device_group_work_changed = false;
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    let [waiting] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    assert_eq!(waiting.carrier, None);
    assert!(devices.laptop.sibling_welcome_carriers.is_empty());
    assert!(
        devices.laptop.device_group_work_changed,
        "resolving-local-publish guard must mark device_group_work_changed so the Welcome retries once settled"
    );
    assert!(
        !devices
            .laptop
            .runtime
            .has_queued_outbound_intents(&group)
            .unwrap()
    );
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 0);

    devices
        .laptop
        .runtime
        .session_mut()
        .publish_failed(pending)
        .await
        .unwrap();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(owed(&devices.laptop).is_empty());
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
}

/// A 461 is pinned to the branch its tag was read on, not only the epoch
/// number. A rival device-group commit from the same epoch that wins branch
/// selection inside the 461's own send refuses it before anything is
/// encrypted; the Welcome stays owed, and the next pass sends it on the
/// selected branch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_refused_by_a_same_number_rival_is_sent_by_the_next_pass() {
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let settling = |ms| CanonicalizationPolicy {
        settlement_quiescence_ms: ms,
        ..CanonicalizationPolicy::default()
    };
    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(3_600_000))
        .unwrap();

    // The laptop's own ordinary commit, and the phone's privileged one from
    // the same epoch, which wins branch selection whatever the digests.
    let source = devices.laptop.runtime.epoch_pin(&group).unwrap();
    confirm_unpublished(
        &mut devices.laptop,
        SendIntent::SelfUpdate {
            group_id: group.clone(),
        },
    )
    .await;
    let mut cursor = published_count(&devices.relay);
    devices
        .phone
        .runtime
        .send(SendIntent::UpdateGroupData {
            group_id: group.clone(),
            name: Some("devices".into()),
            description: None,
        })
        .await
        .unwrap();
    deliver_new(&mut devices.laptop, &devices.relay, &mut cursor).await;
    let pin = devices.laptop.runtime.epoch_pin(&group).unwrap();
    assert_eq!(pin.epoch.0, source.epoch.0 + 1);
    let rival = devices.phone.runtime.epoch_pin(&group).unwrap();
    assert_eq!(rival.epoch, pin.epoch);
    assert_ne!(rival, pin);
    assert!(
        devices
            .laptop
            .device_group_exchange()
            .unwrap()
            .unwrap()
            .tagged
    );

    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(0))
        .unwrap();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        devices.laptop.runtime.epoch_pin(&group).unwrap(),
        rival,
        "the 461's send must have selected the phone's branch"
    );
    let [waiting] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    assert_eq!(waiting.carrier, None);
    assert!(devices.laptop.sibling_welcome_carriers.is_empty());
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 0);

    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(owed(&devices.laptop).is_empty());
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
}

/// A sibling Welcome goes out only once its Add's Commit is published: an
/// Add whose Commit every relay refused fails, and neither it nor a later
/// Welcome-delivery pass sends that Welcome. The failed Add spent its
/// KeyPackage, which is not handed back. Adding the phone again goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_waits_for_its_commit() {
    let (mut devices, _, [chat]) = tagging_devices_with_chats::<1>().await;
    let phone_slot = slot_of(&devices.phone);
    let stock = received_from(&devices.laptop, &phone_slot).len();
    devices.relay.reject_next_publish();
    let error = add_with_private_key(&mut devices.laptop, &chat, &phone_slot)
        .await
        .unwrap_err();
    assert_eq!(error.privacy_safe_kind(), "publish");
    assert_eq!(received_from(&devices.laptop, &phone_slot).len(), stock - 1);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 0);

    add_with_private_key(&mut devices.laptop, &chat, &phone_slot)
        .await
        .unwrap();
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
}

/// An Add the engine refuses spends its KeyPackage too, and never hands it
/// back: a chat routed through two spellings of one relay, which the phone
/// would read as one, takes no sibling, and nothing is published or owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_sibling_add_spends_its_key_package() {
    let (mut devices, _) = tagging_devices().await;
    let chat = devices
        .laptop
        .create_group_with_options(
            "chat",
            &[],
            crate::AppCreateGroupOptions {
                relays: Some(vec![
                    "wss://relay.example".to_owned(),
                    "wss://relay.example/".to_owned(),
                ]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let phone_slot = slot_of(&devices.phone);
    let stock = received_from(&devices.laptop, &phone_slot).len();
    let before = published_count(&devices.relay);
    let error = add_with_private_key(&mut devices.laptop, &chat, &phone_slot)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("none repeated once parsed"),
        "{error}"
    );
    assert_eq!(received_from(&devices.laptop, &phone_slot).len(), stock - 1);
    assert_eq!(published_count(&devices.relay), before);
    assert!(owed(&devices.laptop).is_empty());
}

/// An Add queued behind the chat's convergence spends its KeyPackage
/// whatever the drain makes of it: with the laptop no longer tagged by the
/// time bob's Commit settles, the drain refuses the Add, and the KeyPackage
/// is not handed back. One that forwards its copy's invitation is refused
/// rather than queued, since the copy could change before the drain
/// (mdk#3546); nothing could carry its KeyPackage, which comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_sibling_add_the_drain_refuses_spends_its_key_package() {
    let (mut devices, _, [chat]) = tagging_devices_with_chats::<1>().await;
    let bob_id = AccountHome::open(devices._dirs[1].path())
        .create_account("bob")
        .unwrap()
        .account_id_hex;
    remember_test_member_inbox(&devices.laptop_app, &bob_id, "wss://relay.example");
    let mut bob = devices.laptop_app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    devices
        .laptop
        .invite_members(&chat, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    deliver_all(&mut bob, &devices.relay).await;
    bob.accept_group_invite(&chat).unwrap();

    let settling = |ms| CanonicalizationPolicy {
        settlement_quiescence_ms: ms,
        ..CanonicalizationPolicy::default()
    };
    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(3_600_000))
        .unwrap();
    let mut cursor = published_count(&devices.relay);
    bob.runtime
        .send(SendIntent::SelfUpdate {
            group_id: chat.clone(),
        })
        .await
        .unwrap();
    deliver_new(&mut devices.laptop, &devices.relay, &mut cursor).await;
    let phone_slot = slot_of(&devices.phone);
    let stock = received_from(&devices.laptop, &phone_slot).len();
    let welcomer = |devices: &mut Devices, welcomer: Option<String>| {
        let chat_hex = hex::encode(chat.as_slice());
        devices
            .laptop
            .state
            .groups
            .get_hex_mut(&chat_hex)
            .unwrap()
            .welcomer_account_id_hex = welcomer;
    };
    welcomer(&mut devices, Some(bob_id.clone()));
    // Selected as a pass selects it, so the hand-back must reach the pass's
    // own selection too, not only storage.
    let mut selection = Default::default();
    let first = devices
        .laptop
        .next_private_key_package_for_chat(&chat, &phone_slot, &mut selection)
        .unwrap()
        .unwrap();
    selection.record_attempt(&phone_slot, &first.key_package_ref_hex);
    let error = devices
        .laptop
        .add_sibling_to_chat(&chat, &phone_slot, first.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.as_engine_error(),
            Some(cgka_traits::EngineError::SiblingAddUnsettled { .. })
        ),
        "{error}"
    );
    assert!(
        !devices
            .laptop
            .runtime
            .has_queued_outbound_intents(&chat)
            .unwrap()
    );
    assert_eq!(received_from(&devices.laptop, &phone_slot).len(), stock);
    let again = devices
        .laptop
        .next_private_key_package_for_chat(&chat, &phone_slot, &mut selection)
        .unwrap()
        .unwrap();
    assert_eq!(again.key_package_ref_hex, first.key_package_ref_hex);
    welcomer(&mut devices, None);
    add_with_private_key(&mut devices.laptop, &chat, &phone_slot)
        .await
        .unwrap();
    // The founded copy's confirmation is not forwarded beside its generation,
    // so the Add queues forwarding nothing, and a repair before the drain
    // cannot revive it.
    let [queued] = <[_; 1]>::try_from({
        use cgka_traits::storage::OutboundIntentStorage as _;
        group_storage(&devices.laptop)
            .list_queued_outbound_intents(&chat)
            .unwrap()
    })
    .unwrap();
    assert!(matches!(
        queued.intent,
        SendIntent::AddOwnAccountDevices { forwarded, .. } if forwarded.is_empty()
    ));
    assert_eq!(received_from(&devices.laptop, &phone_slot).len(), stock - 1);

    let session = devices.laptop.runtime.session_mut();
    session.set_device_tag_group(None).unwrap();
    session.set_convergence_policy(settling(0)).unwrap();
    devices.laptop.retry_group_convergence(&chat).await.unwrap();
    assert!(
        !devices
            .laptop
            .runtime
            .has_queued_outbound_intents(&chat)
            .unwrap()
    );
    assert_eq!(devices.laptop.runtime.members(&chat).unwrap().len(), 2);
    assert_eq!(received_from(&devices.laptop, &phone_slot).len(), stock - 1);
    assert!(owed(&devices.laptop).is_empty());
}

/// Holding a sibling's private stock does not make this device's own leaf
/// ready to carry its Welcome. Founding skips siblings until the leaf is
/// tagged, then adds them and delivers their Welcomes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn founding_and_initial_welcome_wait_for_the_senders_own_tag() {
    let (mut devices, _group) = linked_devices().await;
    let phone_slot = slot_of(&devices.phone);
    devices.phone.sibling_key_package_upkeep(&[]).await;
    deliver_all(&mut devices.laptop, &devices.relay).await;
    let held = received_from(&devices.laptop, &phone_slot).len();
    assert!(
        held > 0,
        "the sibling handed over real private stock before this device tagged"
    );
    assert!(
        !devices
            .laptop
            .device_group_exchange()
            .unwrap()
            .unwrap()
            .tagged
    );
    let alone = create_chat(&mut devices.laptop, "before sender ready", &[]).await;
    assert_eq!(
        devices
            .laptop
            .runtime
            .group_record(&alone)
            .unwrap()
            .members
            .len(),
        1
    );
    assert_eq!(received_from(&devices.laptop, &phone_slot).len(), held);

    devices.laptop.set_device_tag_key().await.unwrap();
    assert!(
        devices
            .laptop
            .device_group_exchange()
            .unwrap()
            .unwrap()
            .tagged
    );
    let chat = create_chat(&mut devices.laptop, "sender ready", &[]).await;
    assert_eq!(
        devices
            .laptop
            .runtime
            .group_record(&chat)
            .unwrap()
            .members
            .len(),
        2
    );
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.join_stashed_sibling_welcomes().await;
    assert!(devices.phone.state_group_record(&chat).is_some());
}

/// A current-tag heartbeat ten minutes after actual carrier acceptance repairs
/// the lost Welcome. Arbitrary DG traffic does not; repair spends no new stock
/// or Add, and the target joins from the identical retained Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_published_sibling_welcome_is_repaired_after_a_later_heartbeat() {
    use cgka_traits::message::{MessageState, StoredMessagePayload};
    use cgka_traits::storage::MessageStorage as _;
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, device_group, [chat]) =
        tagging_devices_with_chats_and_clock::<1>(Some(clock.clone())).await;
    let phone_slot = slot_of(&devices.phone);
    devices
        .phone
        .update_linked_device_settings(&hex::encode(phone_slot), Some(false), None, None)
        .await
        .unwrap();
    deliver_all(&mut devices.laptop, &devices.relay).await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let original = owed(&devices.laptop).remove(0);
    // The phone's own maintenance sent a heartbeat while the devices were set
    // up. The lost carrier was accepted just under ten minutes before it, so
    // only a heartbeat dated after that one shows the phone running since.
    let last_heartbeat = devices
        .laptop
        .app
        .account_storage(&devices.laptop.state.label)
        .unwrap()
        .app_storage()
        .device_activity()
        .unwrap()
        .into_iter()
        .find(|activity| activity.slot_id_hex == hex::encode(phone_slot))
        .and_then(|activity| activity.last_active_at)
        .unwrap_or_else(|| clock.wall_secs());
    let earlier = last_heartbeat - 599;
    let saved_wall_ms = clock.wall_ms();
    clock.set_wall_ms(earlier * 1_000);
    let event = devices
        .laptop
        .device_group_event(
            KIND_SIBLING_WELCOME,
            base64::engine::general_purpose::STANDARD.encode(&original.content),
        )
        .unwrap();
    let event = cgka_traits::MarmotAppEvent::new(
        event.pubkey,
        earlier,
        event.kind,
        event.tags,
        event.content,
    );
    let carrier = hex::decode(&event.id).unwrap();
    devices
        .laptop
        .runtime
        .reserve_sibling_welcome_carrier(
            &original.id,
            &device_group,
            &phone_slot,
            &carrier,
            earlier,
        )
        .unwrap();
    devices
        .laptop
        .send_device_group_event(&device_group, event)
        .await
        .unwrap();
    clock.set_wall_ms(saved_wall_ms);
    assert!(
        devices.phone.state_group_record(&chat).is_none(),
        "the accepted Welcome was lost to its target"
    );
    let epoch = devices.laptop.runtime.group_record(&chat).unwrap().epoch;
    let stock = received_from(&devices.laptop, &phone_slot);
    let before = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&devices.relay),
        before,
        "roster/link/stock are not heartbeat evidence"
    );
    devices
        .phone
        .send_device_group_message(
            &device_group,
            49_999,
            "ordinary authenticated traffic".into(),
        )
        .await
        .unwrap();
    deliver_all(&mut devices.laptop, &devices.relay).await;
    let before = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&devices.relay),
        before,
        "ordinary DG activity cannot qualify"
    );
    // The heartbeat goes out in a later second than the phone's last one.
    clock.advance_secs(last_heartbeat.saturating_sub(clock.wall_secs()) + 1);
    devices
        .phone
        .send_device_group_message(
            &device_group,
            crate::client::device_group::KIND_DEVICE_HEARTBEAT,
            "{}".into(),
        )
        .await
        .unwrap();
    deliver_all(&mut devices.laptop, &devices.relay).await;
    let before = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        group_messages_since(&devices.relay, before),
        1,
        "a real later heartbeat repairs the lost Welcome now"
    );
    let repaired_events = devices.relay.published_events.lock().unwrap()[before..].to_vec();
    assert_eq!(
        devices.laptop.runtime.group_record(&chat).unwrap().epoch,
        epoch
    );
    assert_eq!(received_from(&devices.laptop, &phone_slot), stock);
    let store = group_storage(&devices.laptop);
    let record = store.get_message(&original.id).unwrap();
    assert_eq!(record.state, MessageState::Processed);
    assert!(
        matches!(StoredMessagePayload::decode(&record.payload).unwrap(), StoredMessagePayload::OutboundSiblingWelcome { welcome, .. } if welcome == original.content)
    );
    let before = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&devices.relay),
        before,
        "the newly accepted carrier needs a later heartbeat"
    );
    assert_eq!(
        stashed(&devices.phone),
        0,
        "the lost initial carrier was never delivered"
    );
    deliver_events(&mut devices.phone, &repaired_events).await;
    devices.phone.join_stashed_sibling_welcomes().await;
    assert!(
        devices.phone.state_group_record(&chat).is_some(),
        "the repaired Welcome actually joins its target"
    );
    assert_eq!(
        store.get_message(&original.id).unwrap().state,
        MessageState::Processed
    );
    devices
        .laptop
        .remove_linked_device(&hex::encode(phone_slot))
        .await
        .unwrap();
    let removed_roster = roster(&devices.laptop, &device_group);
    assert!(!removed_roster.devices.contains_key(&phone_slot));
    assert_eq!(
        removed_roster.rejected_slots[&phone_slot].reason,
        cgka_traits::app_components::RejectedSlotReasonV1::Removed
    );
    let storage = store.app_storage();
    let before_gone = published_count(&devices.relay);
    for _ in 0..2 {
        if storage
            .sibling_welcome_resend_batch(None, 32)
            .unwrap()
            .is_empty()
        {
            break;
        }
        devices.laptop.send_owed_sibling_welcomes(&[]).await;
    }
    assert_eq!(
        published_count(&devices.relay),
        before_gone,
        "proven removal cannot publish a replacement carrier"
    );
    assert_eq!(
        store.get_message(&original.id).unwrap().state,
        MessageState::Failed
    );
    assert!(
        storage
            .sibling_welcome_resend_batch(None, 32)
            .unwrap()
            .is_empty(),
        "proven removal retires App timing metadata without waiting for another heartbeat"
    );
}

/// Real external admission, authenticated account-state ingress, zero-ack
/// Leave, and reopen belong together here; pure comparison is owned below.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shared_decline_keeps_native_leave_work_across_a_later_accept_and_restart() {
    a_shared_decline_keeps_native_leave_work_across_a_later_accept_and_restart_body().await;
}

fn saved_decision(
    store: &storage_sqlite::SqliteAccountStorage,
    chat: &str,
    generation: &[u8; 32],
) -> Option<storage_sqlite::InvitationDecision> {
    store
        .app_storage()
        .invitation_decision(chat, generation)
        .unwrap()
}

fn no_decision_work(store: &storage_sqlite::SqliteAccountStorage, chat: &str) -> bool {
    store
        .app_storage()
        .invitation_decision_work()
        .unwrap()
        .iter()
        .all(|work| work.decision.group_id_hex != chat)
}

fn decline_owed(
    store: &storage_sqlite::SqliteAppStorage,
    answer: &storage_sqlite::InvitationDecision,
) -> bool {
    store
        .invitation_decision_work()
        .unwrap()
        .iter()
        .any(|work| &work.decision == answer && work.decline_owed)
}

fn pending_invite(client: &AppClient, chat: &GroupId) -> bool {
    client
        .state_group_record(chat)
        .unwrap()
        .pending_confirmation
}

fn active_member(client: &AppClient, chat: &GroupId) -> bool {
    client
        .runtime
        .canonical_group_membership(chat)
        .unwrap()
        .local_leaf_active
}

fn prepare_bob(
    devices: &mut Devices,
) -> impl std::future::Future<Output = (tempfile::TempDir, String, MarmotApp, AppClient)> {
    boxed(move || async move {
        published_key_package(&mut devices.phone, &devices.relay).await;
        published_key_package(&mut devices.laptop, &devices.relay).await;
        let alice = account_id_hex(&devices.phone_app);
        let bob_dir = tempfile::tempdir().unwrap();
        AccountHome::open(bob_dir.path())
            .create_account("bob")
            .unwrap();
        let bob_app = crate::tests::canonical_membership::app_at(&bob_dir, devices.relay.clone());
        remember_test_member_inbox(&bob_app, &alice, "wss://relay.example");
        let bob = bob_app.client("bob").await.unwrap();
        (bob_dir, alice, bob_app, bob)
    })
}

fn send_decision<'a>(
    sender: &'a mut AppClient,
    group: &'a GroupId,
    decision: &'a storage_sqlite::InvitationDecision,
) -> impl std::future::Future<Output = ()> + 'a {
    use crate::small_state::{KIND_SMALL_STATE_UPDATE, encode_invitation_decision_updates};
    boxed(move || async move {
        let [(content, _)] = <[_; 1]>::try_from(encode_invitation_decision_updates(
            std::slice::from_ref(decision),
        ))
        .unwrap();
        assert!(
            sender
                .send_device_group_message(group, KIND_SMALL_STATE_UPDATE, content)
                .await
                .unwrap()
        );
    })
}

pub(in crate::tests) async fn a_shared_decline_keeps_native_leave_work_across_a_later_accept_and_restart_body()
 {
    use cgka_traits::storage::{GroupStorage as _, LeaveRequestStorage as _};
    let (mut devices, device_group) = tagging_devices().await;
    let (_bob_dir, alice, bob_app, mut bob) = prepare_bob(&mut devices).await;
    let chat = create_chat(&mut bob, "shared external admission", &[&alice]).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    deliver_all(&mut devices.laptop, &devices.relay).await;
    let chat_hex = hex::encode(chat.as_slice());
    let phone_store = group_storage(&devices.phone);
    let laptop_store = group_storage(&devices.laptop);
    let original = phone_store.invitation_admission(&chat).unwrap().unwrap();
    assert_eq!(
        laptop_store
            .invitation_admission(&chat)
            .unwrap()
            .unwrap()
            .generation,
        original.generation
    );
    assert!(!original.created_locally);
    assert!(pending_invite(&devices.phone, &chat));
    assert!(pending_invite(&devices.laptop, &chat));
    devices.phone.set_group_archived(&chat, true).unwrap();
    assert!(devices.phone.accept_group_invite(&chat).unwrap().archived);
    assert_eq!(
        saved_decision(&phone_store, &chat_hex, &original.generation)
            .unwrap()
            .version,
        1
    );

    devices.relay.fail_publishes_as_unavailable();
    let pending = devices.laptop.decline_group_invite(&chat).await.unwrap();
    assert_eq!(pending.summary.published, 0);
    assert_eq!(
        pending.summary.accept_disposition,
        cgka_traits::SendAcceptDisposition::CompletionUnknown
    );
    assert!(laptop_store.leave_request(&chat).unwrap().is_some());
    let declined = saved_decision(&laptop_store, &chat_hex, &original.generation).unwrap();
    assert!(declined.declined && declined.version == 1);
    devices.relay.allow_publishes();
    devices.laptop.drive_small_state().await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert!(
        saved_decision(&phone_store, &chat_hex, &original.generation)
            .unwrap()
            .declined
    );
    assert!(
        phone_store.leave_request(&chat).unwrap().is_none(),
        "remote intent has not been handed to Leave yet"
    );

    // These are authenticated peer inputs, not local confirmation actions.
    // A peer may rebroadcast a retained winner originally changed elsewhere.
    let accepted = storage_sqlite::InvitationDecision {
        version: 2,
        declined: false,
        ..declined.clone()
    };
    send_decision(&mut devices.laptop, &device_group, &accepted).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.drive_invitation_decisions().await;
    assert!(
        phone_store.leave_request(&chat).unwrap().is_none(),
        "a higher accept stops unrequested decline work"
    );
    assert!(devices.phone.state_group_record(&chat).unwrap().archived);
    assert_eq!(
        saved_decision(&phone_store, &chat_hex, &original.generation),
        Some(accepted.clone()),
        "receiving acceptance is not a fresh local change"
    );

    // A deliberately nonmatching generation is retained but never acts on
    // this installed admission. It is not used as a positive admission seed.
    let mut unrelated = accepted.clone();
    unrelated.generation[0] ^= 1;
    unrelated.declined = true;
    unrelated.version = 9;
    send_decision(&mut devices.laptop, &device_group, &unrelated).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.drive_invitation_decisions().await;
    assert!(phone_store.leave_request(&chat).unwrap().is_none());

    let winner = storage_sqlite::InvitationDecision {
        version: 3,
        declined: true,
        ..accepted.clone()
    };
    send_decision(&mut devices.laptop, &device_group, &winner).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.relay.fail_publishes_as_unavailable();
    devices.phone.drive_invitation_decisions().await;
    assert!(
        phone_store.leave_request(&chat).unwrap().is_some(),
        "the matching projected copy enters durable Leave despite zero acknowledgements"
    );
    assert!(devices.phone.state_group_record(&chat).is_some());
    devices.relay.allow_publishes();

    // Bound this additional checkpoint phase using the owner's existing
    // heap-owned async boundary, without changing the test thread stack.
    devices.phone = boxed(|| async {
    // A later retained decline still needs its presentation checkpoint even
    // though the original departure already belongs to durable native Leave.
    devices.phone.set_group_archived(&chat, false).unwrap();
    let repeated = storage_sqlite::InvitationDecision {
        version: 4,
        declined: true,
        ..accepted.clone()
    };
    send_decision(&mut devices.laptop, &device_group, &repeated).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    let request = phone_store.leave_request(&chat).unwrap().unwrap();
    let db = account_database(&devices.phone_app);
    db.execute_batch("CREATE TRIGGER reject_decline_presentation BEFORE INSERT ON account_state BEGIN SELECT RAISE(FAIL, 'decline presentation held'); END;").unwrap();
    let before = devices.relay.published_event_ids().len();
    devices.phone.drive_invitation_decisions().await;
    assert_eq!(
        phone_store.leave_request(&chat).unwrap(),
        Some(request.clone())
    );
    assert!(
        !devices
            .phone_app
            .group("alice", &chat_hex)
            .unwrap()
            .unwrap()
            .archived
    );
    assert_eq!(devices.relay.published_event_ids().len(), before);
    db.execute_batch("DROP TRIGGER reject_decline_presentation")
        .unwrap();
    drop(db);
    drop(devices.phone);
    let mut phone = devices.phone_app.client("alice").await.unwrap();
    let before = devices.relay.published_event_ids().len();
    phone.drive_invitation_decisions().await;
    assert!(
        devices
            .phone_app
            .group("alice", &chat_hex)
            .unwrap()
            .unwrap()
            .archived,
        "failed presentation work must survive the native handoff and restart"
    );
    assert_eq!(phone_store.leave_request(&chat).unwrap(), Some(request));
    assert_eq!(
        devices.relay.published_event_ids().len(),
        before,
        "retrying the presentation must not publish another departure"
    );

    phone
    }).await;

    let later = storage_sqlite::InvitationDecision {
        version: 5,
        ..accepted
    };
    send_decision(&mut devices.phone, &device_group, &later).await;
    deliver_all(&mut devices.laptop, &devices.relay).await;
    drop(devices.laptop);
    let mut laptop = devices.laptop_app.client("alice").await.unwrap();
    laptop.drive_invitation_decisions().await;
    assert_eq!(
        saved_decision(&laptop_store, &chat_hex, &original.generation),
        Some(later)
    );
    assert!(
        laptop_store.leave_request(&chat).unwrap().is_some(),
        "a newer accepted value and restart never cancel an already requested Leave"
    );

    // Keep this additional admission's large async operation out of the
    // existing lifecycle/restart owner's inline future frame.
    boxed(|| async {
        // A held maximum cannot create a newer local decision. Once local
        // blocking is lifted, an explicit action may still apply that SAME
        // winning acceptance without writing or broadcasting another value.
        let maximum_chat = create_chat(&mut bob, "maximum invitation", &[]).await;
        let key = published_key_package(&mut devices.phone, &devices.relay).await;
        let effects = bob
            .runtime
            .send(SendIntent::Invite {
                group_id: maximum_chat.clone(),
                key_packages: vec![key],
                initial_admins: Vec::new(),
            })
            .await
            .unwrap();
        bob.observe_drained_session_events(&effects).await.unwrap();
        deliver_all(&mut devices.phone, &devices.relay).await;
        let maximum_hex = hex::encode(maximum_chat.as_slice());
        let maximum_admission = phone_store
            .invitation_admission(&maximum_chat)
            .unwrap()
            .unwrap();
        let bob_id = bob_app
            .account_home()
            .account("bob")
            .unwrap()
            .account_id_hex;
        devices
            .phone_app
            .set_user_blocked("alice", &bob_id, true)
            .await
            .unwrap();
        let maximum = storage_sqlite::InvitationDecision {
            group_id_hex: maximum_hex.clone(),
            generation: maximum_admission.generation,
            version: storage_sqlite::MAX_SMALL_STATE_NUMBER,
            declined: false,
        };
        send_decision(&mut laptop, &device_group, &maximum).await;
        deliver_all(&mut devices.phone, &devices.relay).await;
        devices.phone.drive_invitation_decisions().await;
        assert!(pending_invite(&devices.phone, &maximum_chat));
        assert_eq!(
            saved_decision(&phone_store, &maximum_hex, &maximum.generation),
            Some(maximum.clone())
        );
        devices
            .phone_app
            .set_user_blocked("alice", &bob_id, false)
            .await
            .unwrap();
        let unsent = phone_store
            .app_storage()
            .unsent_invitation_decisions()
            .unwrap();
        assert!(
            !devices
                .phone
                .accept_group_invite(&maximum_chat)
                .unwrap()
                .pending_confirmation
        );
        assert_eq!(
            saved_decision(&phone_store, &maximum_hex, &maximum.generation),
            Some(maximum.clone())
        );
        assert_eq!(
            phone_store
                .app_storage()
                .unsent_invitation_decisions()
                .unwrap(),
            unsent
        );

        // Local deletion is an explicit limit: retain/replicate a later
        // winner without acting on the hidden native membership or restoring UI.
        assert!(
            devices
                .phone
                .delete_group_local(&maximum_chat)
                .await
                .unwrap()
        );
        assert!(
            phone_store
                .invitation_admission(&maximum_chat)
                .unwrap()
                .is_some()
        );
        assert!(active_member(&devices.phone, &maximum_chat));
        let declined = storage_sqlite::InvitationDecision {
            declined: true,
            ..maximum
        };
        send_decision(&mut laptop, &device_group, &declined).await;
        deliver_all(&mut devices.phone, &devices.relay).await;
        devices.phone.drive_invitation_decisions().await;
        assert_eq!(
            saved_decision(&phone_store, &maximum_hex, &declined.generation),
            Some(declined)
        );
        assert!(phone_store.leave_request(&maximum_chat).unwrap().is_none());
        assert!(active_member(&devices.phone, &maximum_chat));
        assert!(devices.phone.state_group_record(&maximum_chat).is_none());
        assert!(
            devices
                .phone_app
                .group("alice", &maximum_hex)
                .unwrap()
                .is_none()
        );
        assert!(no_decision_work(&phone_store, &maximum_hex));
    })
    .await;
}

/// The phone holds its push registration back from a group whose invitation
/// is unanswered. An accept made on the laptop releases it there too, and
/// tells the phone's worker to send it (mdk#4672).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_accept_releases_the_held_push_share() {
    let (mut devices, _device_group) = tagging_devices().await;
    let (_bob_dir, alice, _bob_app, mut bob) = prepare_bob(&mut devices).await;
    devices
        .phone_app
        .set_native_push_enabled("alice", true)
        .unwrap();
    devices
        .phone
        .upsert_and_share_push_registration(
            PushPlatform::Fcm,
            "phone-token",
            &"22".repeat(32),
            Some("wss://relay.example".to_owned()),
        )
        .await
        .unwrap();
    let chat = create_chat(&mut bob, "accepted on the laptop", &[&alice]).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    deliver_all(&mut devices.laptop, &devices.relay).await;
    assert!(pending_invite(&devices.phone, &chat));
    assert!(!devices.phone.has_pending_push_registration_work());
    let _ = devices.phone.take_queued_push_registration_share();

    devices.laptop.accept_group_invite(&chat).unwrap();
    devices.laptop.drive_small_state().await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.drive_invitation_decisions().await;
    assert!(!pending_invite(&devices.phone, &chat));
    assert!(devices.phone.has_pending_push_registration_work());
    assert!(devices.phone.take_queued_push_registration_share());
}

/// The phone deletes an unanswered invitation locally, the user answers it
/// on the laptop, and the answer reaches the phone while it has no row, so it
/// is set aside. A newer chat message then brings the chat back on the phone
/// with the standing it had at deletion, pending. The set-aside answer must
/// be owed to that row again, so an accept settles it (in the recreating
/// batch, without a pending flash) and a decline goes to Leave, instead of
/// leaving it pending (mdk#3555).
async fn sibling_answer_while_deleted_then_recreated(declined: bool) {
    let (mut devices, _device_group) = tagging_devices().await;
    published_key_package(&mut devices.phone, &devices.relay).await;
    published_key_package(&mut devices.laptop, &devices.relay).await;
    let alice = account_id_hex(&devices.phone_app);
    let bob_dir = tempfile::tempdir().unwrap();
    AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let bob_id = AccountHome::open(bob_dir.path())
        .account("bob")
        .unwrap()
        .account_id_hex;
    let bob_app = crate::tests::canonical_membership::app_at(&bob_dir, devices.relay.clone());
    remember_test_member_inbox(&bob_app, &alice, "wss://relay.example");
    let mut bob = bob_app.client("bob").await.unwrap();
    let chat = create_chat(&mut bob, "answered while deleted", &[&alice]).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    deliver_all(&mut devices.laptop, &devices.relay).await;
    let chat_hex = hex::encode(chat.as_slice());
    let phone_store = group_storage(&devices.phone);
    let generation = phone_store
        .invitation_admission(&chat)
        .unwrap()
        .unwrap()
        .generation;
    assert!(pending_invite(&devices.phone, &chat));

    assert!(devices.phone.delete_group_local(&chat).await.unwrap());
    if declined {
        // Keep the laptop's native Leave proposal off the relay so the chat
        // stays quiet on the phone and the phone's own decision pass proves
        // the full handoff to durable native Leave.
        devices.relay.fail_publishes_as_unavailable();
        devices.laptop.decline_group_invite(&chat).await.unwrap();
        devices.relay.allow_publishes();
    } else {
        devices.laptop.accept_group_invite(&chat).unwrap();
    }
    devices.laptop.drive_small_state().await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.drive_invitation_decisions().await;
    let answer = saved_decision(&phone_store, &chat_hex, &generation)
        .expect("the laptop's answer reaches the phone");
    assert_eq!(answer.declined, declined);
    assert!(devices.phone.state_group_record(&chat).is_none());
    assert!(
        no_decision_work(&phone_store, &chat_hex),
        "with no row the answer is set aside"
    );

    // Collect two newer messages into one native effects batch before app
    // projection so both crossing events share one batch-start frontier and
    // exercise the multi-event guard in `prepare_local_group_deletion_frontier_clear`
    // (mdk#3555).
    let mut phone_cursor = published_count(&devices.relay);
    super::history_delivery::send_text(&mut bob, &chat, "a newer message").await;
    super::history_delivery::send_text(&mut bob, &chat, "a second newer message").await;
    let mut batch = marmot_session::AccountDeviceEffects::default();
    crate::tests::canonical_membership::collect_new_deliveries(
        &mut devices.phone,
        &devices.relay,
        &mut phone_cursor,
        &mut batch,
    )
    .await;
    assert_eq!(
        batch
            .events
            .iter()
            .filter(|event| matches!(
                event,
                cgka_traits::engine::GroupEvent::MessageReceived { group_id, .. }
                    if group_id == &chat
            ))
            .count(),
        2,
        "both newer messages must project in one effects batch"
    );
    devices
        .phone
        .observe_drained_session_events(&batch)
        .await
        .unwrap();
    devices.phone.refresh_group_routes().unwrap();
    devices
        .phone
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();

    if declined {
        // Recreation re-arms the set-aside decline before the decision pass
        // runs, and the pass then hands it off to durable native Leave.
        assert!(
            decline_owed(&phone_store.app_storage(), &answer),
            "recreation must re-arm the laptop's decline before driving decisions"
        );
        assert!(phone_store.leave_request(&chat).unwrap().is_none());
        devices.phone.drive_invitation_decisions().await;
        assert!(
            phone_store.leave_request(&chat).unwrap().is_some(),
            "the re-armed decline must hand off to durable native Leave"
        );
        assert!(
            no_decision_work(&phone_store, &chat_hex),
            "Leave handoff must clear the re-armed decline work"
        );
        let recreated = devices
            .phone
            .state_group_record(&chat)
            .expect("the recreated row remains archived after Leave handoff");
        assert!(recreated.archived);
        assert!(!recreated.pending_confirmation);
    } else {
        let recreated = devices
            .phone
            .state_group_record(&chat)
            .expect("a newer message recreates the chat");
        assert!(
            !recreated.pending_confirmation,
            "an accept made on the laptop settles the recreated row immediately"
        );
        assert_eq!(
            recreated.welcomer_account_id_hex.as_deref(),
            Some(bob_id.as_str())
        );
        let forwarded = devices.phone.forwarded_invitation(&chat);
        assert!(forwarded.confirmed);
        assert_eq!(
            forwarded.inviter.map(hex::encode).as_deref(),
            Some(bob_id.as_str())
        );
        devices.phone.drive_invitation_decisions().await;
        assert!(no_decision_work(&phone_store, &chat_hex));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_accept_made_while_deleted_applies_to_the_recreated_chat() {
    sibling_answer_while_deleted_then_recreated(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_decline_made_while_deleted_applies_to_the_recreated_chat() {
    sibling_answer_while_deleted_then_recreated(true).await;
}

/// If a replacement Welcome commits in MLS while its app checkpoint fails and
/// the user then deletes the chat locally, the old app row's inviter and
/// accepted standing belong to the previous admission. Recreation must not
/// inherit that stale inviter or auto-accept a retained sibling accept for the
/// replacement admission (which could bypass a local block on the replacement
/// inviter).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_replacement_welcome_checkpoint_before_local_delete_does_not_inherit_old_inviter() {
    let (mut devices, device_group) = tagging_devices().await;
    let (_bob_dir, alice, _bob_app, mut bob) = prepare_bob(&mut devices).await;
    let chat = create_chat(&mut bob, "replacement welcome checkpoint tear", &[&alice]).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    deliver_all(&mut devices.laptop, &devices.relay).await;
    devices.phone.accept_group_invite(&chat).unwrap();
    let chat_hex = hex::encode(chat.as_slice());
    let phone_store = group_storage(&devices.phone);

    // Simulate a replacement Welcome committing in MLS before its app
    // checkpoint ran: the engine's admission now names the replacement Welcome
    // and generation, while `account_groups` still holds Bob's accepted row.
    let replacement_generation = [0x99; 32];
    phone_store
        .put_invitation_admission(
            &chat,
            Some(&cgka_traits::group::InvitationAdmission {
                generation: replacement_generation,
                created_locally: false,
                via_welcome: Some(cgka_traits::MessageId::new(vec![0xaa; 32])),
            }),
        )
        .unwrap();

    assert!(devices.phone.delete_group_local(&chat).await.unwrap());
    let accepted = storage_sqlite::InvitationDecision {
        group_id_hex: chat_hex.clone(),
        generation: replacement_generation,
        version: 1,
        declined: false,
    };
    send_decision(&mut devices.laptop, &device_group, &accepted).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.drive_invitation_decisions().await;

    super::history_delivery::send_text(&mut bob, &chat, "message after replacement tear").await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.drive_invitation_decisions().await;

    let recreated = devices
        .phone
        .state_group_record(&chat)
        .expect("a newer message recreates the chat");
    assert!(
        recreated.pending_confirmation,
        "an unprojected replacement Welcome must come back pending, not accepted from the old row or sibling accept"
    );
    assert_eq!(recreated.welcomer_account_id_hex, None);
    assert_eq!(recreated.via_welcome_message_id_hex, None);

    // Even a newer sibling accept arriving afterwards must not auto-accept a
    // row whose Welcome does not match the current admission.
    let later_accept = storage_sqlite::InvitationDecision {
        version: 2,
        ..accepted
    };
    send_decision(&mut devices.laptop, &device_group, &later_accept).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.drive_invitation_decisions().await;
    assert!(pending_invite(&devices.phone, &chat));
}

/// A sibling Welcome without an invitation generation clears
/// `cgka_invitation_admissions` (`group_lifecycle.rs:2014`). If it commits as
/// a replacement while its app checkpoint fails and `delete_group_local` runs
/// before the queued `GroupJoined` drains, the frontier must record the queued
/// replacement Welcome's pending standing and inviter rather than inheriting
/// the old copy's acceptance (mdk#3555).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn torn_ungenerated_sibling_replacement_welcome_before_local_delete_stays_pending() {
    use cgka_traits::storage::MessageStorage as _;

    let (mut devices, _device_group) = tagging_devices().await;
    let (_bob_dir, alice, _bob_app, mut bob) = prepare_bob(&mut devices).await;
    let chat = create_chat(&mut bob, "ungenerated sibling replacement tear", &[&alice]).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.accept_group_invite(&chat).unwrap();
    assert!(!pending_invite(&devices.phone, &chat));

    // Model an un-generated sibling replacement Welcome committing in MLS
    // before its app checkpoint runs: `cgka_invitation_admissions` is cleared,
    // `pending_application_events` holds the replacement `GroupJoined`, and
    // `account_groups` still holds the old accepted row.
    let phone_store = group_storage(&devices.phone);
    phone_store.put_invitation_admission(&chat, None).unwrap();
    let replacement_welcome = cgka_traits::MessageId::new(vec![0xab; 32]);
    let replacement_inviter = [0xcd; 32];
    let replacement_inviter_hex = hex::encode(replacement_inviter);
    account_database(&devices.phone_app)
        .execute(
            "INSERT INTO cgka_messages (id, group_id, epoch, state, record)
             VALUES (?1, ?2, 1, 1, x'00')",
            rusqlite::params![replacement_welcome.as_slice(), chat.as_slice()],
        )
        .unwrap();
    phone_store
        .put_pending_application_event(&cgka_traits::engine::GroupEvent::GroupJoined {
            group_id: chat.clone(),
            via_welcome: replacement_welcome.clone(),
            welcomer: Some(MemberId::new(hex::decode(&alice).unwrap())),
            explicitly_confirmed: false,
            forwarded: cgka_traits::engine::ForwardedInvitation {
                inviter: Some(replacement_inviter),
                confirmed: false,
            },
        })
        .unwrap();

    assert!(devices.phone.delete_group_local(&chat).await.unwrap());
    super::history_delivery::send_text(&mut bob, &chat, "message after ungenerated replacement")
        .await;
    deliver_all(&mut devices.phone, &devices.relay).await;

    let recreated = devices
        .phone
        .state_group_record(&chat)
        .expect("a newer message recreates the chat");
    assert!(
        recreated.pending_confirmation,
        "a torn un-generated sibling replacement Welcome must recreate pending, not accepted from the old copy"
    );
    assert_eq!(
        recreated.welcomer_account_id_hex.as_deref(),
        Some(replacement_inviter_hex.as_str())
    );
    assert_eq!(
        recreated.via_welcome_message_id_hex.as_deref(),
        Some(hex::encode(replacement_welcome.as_slice()).as_str())
    );
    let forwarded = devices.phone.forwarded_invitation(&chat);
    assert!(!forwarded.confirmed);
    assert_eq!(forwarded.inviter, Some(replacement_inviter));
}

/// The native join and the App checkpoint are separate real transactions.
/// A retained pre-Welcome decision must survive maintenance between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pre_welcome_decline_survives_a_failed_join_projection_checkpoint() {
    use cgka_traits::storage::{GroupStorage as _, LeaveRequestStorage as _};

    let (mut devices, device_group) = tagging_devices().await;
    let (_bob_dir, alice, _bob_app, mut bob) = prepare_bob(&mut devices).await;
    let first_welcome = published_count(&devices.relay);
    let chat = create_chat(&mut bob, "checkpoint retains invitation work", &[&alice]).await;
    let welcomes: Vec<_> = devices.relay.published_events.lock().unwrap()[first_welcome..]
        .iter()
        .filter(|event| event.kind == 1059)
        .cloned()
        .collect();
    assert!(!welcomes.is_empty());
    deliver_all(&mut devices.laptop, &devices.relay).await;
    let admission = group_storage(&devices.laptop)
        .invitation_admission(&chat)
        .unwrap()
        .unwrap();
    let decision = storage_sqlite::InvitationDecision {
        group_id_hex: hex::encode(chat.as_slice()),
        generation: admission.generation,
        version: 1,
        declined: true,
    };
    send_decision(&mut devices.laptop, &device_group, &decision).await;
    // Deliver the actual authenticated DG traffic before the account inbox
    // carrying this device's Welcome, without inventing an admission event.
    let group_events: Vec<_> = devices
        .relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .cloned()
        .collect();
    deliver_events(&mut devices.phone, &group_events).await;
    let account = group_storage(&devices.phone);
    assert!(account.invitation_admission(&chat).unwrap().is_none());
    devices.phone.drive_invitation_decisions().await;
    assert_eq!(
        devices_storage(&devices.phone)
            .invitation_decision(&decision.group_id_hex, &decision.generation)
            .unwrap(),
        Some(decision.clone())
    );

    let db = account_database(&devices.phone_app);
    db.execute_batch("CREATE TRIGGER reject_invitation_checkpoint BEFORE INSERT ON account_state BEGIN SELECT RAISE(FAIL, 'invitation checkpoint held'); END;").unwrap();
    let mut checkpoint_failed = false;
    for event in &welcomes {
        let result = devices
            .phone
            .ingest_received_delivery(cgka_traits::TransportDelivery {
                account_id: MemberId::new(hex::decode(&alice).unwrap()),
                group_id_hint: None,
                message: event.to_transport_message().unwrap(),
                received_at: Timestamp(crate::unix_now_seconds()),
                source: cgka_traits::TransportDeliverySource {
                    transport: cgka_traits::transport::TransportSource("nostr".into()),
                    plane: cgka_traits::TransportDeliveryPlane::AccountInbox,
                    endpoint: None,
                    subscription_id: None,
                    wire: None,
                },
            })
            .await;
        if let Err(error) = result {
            assert!(
                error.to_string().contains("invitation checkpoint held"),
                "{error}"
            );
            checkpoint_failed = true;
        }
        if account.invitation_admission(&chat).unwrap().is_some() {
            break;
        }
    }
    assert!(checkpoint_failed);
    assert_eq!(
        account
            .invitation_admission(&chat)
            .unwrap()
            .unwrap()
            .generation,
        decision.generation
    );
    assert!(devices.phone.state_group_record(&chat).is_some());
    assert!(
        devices
            .phone_app
            .group("alice", &decision.group_id_hex)
            .unwrap()
            .is_none()
    );
    assert!(
        !devices
            .phone
            .has_local_group_deletion_frontier(&chat)
            .unwrap()
    );
    assert!(devices.phone.arm_failed_receive_projection_retry());
    assert!(decline_owed(&devices_storage(&devices.phone), &decision));
    if let Err(error) = devices.phone.run_due_maintenance().await {
        assert!(
            error.to_string().contains("invitation checkpoint held"),
            "{error}"
        );
    }
    let still_owed = decline_owed(&devices_storage(&devices.phone), &decision);
    assert!(account.leave_request(&chat).unwrap().is_none());
    db.execute_batch("DROP TRIGGER reject_invitation_checkpoint")
        .unwrap();
    assert!(
        still_owed,
        "the authenticated admission's existing decline work must survive ordinary maintenance while its App row is only temporarily absent"
    );
    // A later ordinary maintenance checkpoint owns the projection retry;
    // retaining this same decision must not require replaying its Welcome.
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(
        devices
            .phone_app
            .group("alice", &decision.group_id_hex)
            .unwrap()
            .is_some()
    );
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(account.leave_request(&chat).unwrap().is_some());
}

fn sibling_config(suites: &[u16]) -> MarmotAppConfig {
    device_group_defaults().with_supported_ciphersuites(suites.iter().copied())
}

fn siblings_with_suites(
    suites: &[u16],
    group_byte: u8,
    expected_suite: Option<u16>,
) -> impl std::future::Future<Output = (Devices, String)> {
    boxed(move || async move {
        let (dirs, alice_id) = separate_alice_homes();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let phone_app = device_group_app_with(&dirs[0], relay.clone(), sibling_config(suites));
        let laptop_app = device_group_app_with(&dirs[1], relay.clone(), sibling_config(suites));
        for app in [&phone_app, &laptop_app] {
            remember_test_member_inbox(app, &alice_id, "wss://relay.example");
        }

        let mut phone = boxed(|| phone_app.client("alice")).await.unwrap();
        let mut laptop = boxed(|| laptop_app.client("alice")).await.unwrap();
        boxed(|| published_key_package(&mut phone, &relay)).await;
        let kp = boxed(|| published_key_package(&mut laptop, &relay)).await;
        let meta = marmot_session::key_package_metadata(&kp).unwrap();
        if let Some(suite) = expected_suite {
            assert_eq!(meta.ciphersuite, suite);
        }
        let link = ConfirmedDeviceLink {
            key_package_event_id_hex: hex::encode(kp.source.as_ref().unwrap().event_id.as_slice()),
            key_package_ref_hex: meta.key_package_ref_hex,
            device_group_id: GroupId::new(vec![group_byte; 16]),
            welcome_sender_key: phone
                .runtime
                .own_signature_key_for_ciphersuite(meta.ciphersuite)
                .unwrap(),
        };
        let devices = Devices {
            _dirs: dirs,
            relay,
            phone_app,
            laptop_app,
            phone,
            laptop,
            link,
        };
        (devices, alice_id)
    })
}

fn link_siblings(devices: &mut Devices) -> impl std::future::Future<Output = GroupId> {
    boxed(move || async move {
        let Devices {
            phone,
            laptop,
            link,
            relay,
            ..
        } = devices;
        let group = found_device_group(phone, laptop, link.clone()).await;
        deliver_all(laptop, relay).await;
        for client in [phone, laptop] {
            boxed(|| client.drive_small_state()).await;
        }
        group
    })
}

async fn pq_tagging_devices() -> (Devices, GroupId) {
    const PQ_SUITE: u16 = 0x0020;

    // The laptop's own `0x0020` KeyPackage, which it publishes beside its
    // primary one: another under its suite slot would race it for the slot.
    let (mut devices, _) =
        siblings_with_suites(&[DEFAULT_CIPHERSUITE_ID, PQ_SUITE], 0x5c, Some(PQ_SUITE)).await;
    let group = link_siblings(&mut devices).await;
    exchange_tag_updates(&mut devices.phone, &mut devices.laptop, &devices.relay).await;
    for _ in 0..4 {
        let before = published_count(&devices.relay);
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        deliver_all(&mut devices.phone, &devices.relay).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        deliver_all(&mut devices.laptop, &devices.relay).await;
        if published_count(&devices.relay) == before {
            break;
        }
    }

    (devices, group)
}

fn chat_in_suite<'a>(
    laptop: &'a mut AppClient,
    name: &'a str,
    group_byte: u8,
    route_byte: u8,
    suite: u16,
) -> impl std::future::Future<Output = GroupId> + 'a {
    boxed(move || async move {
        let chat = GroupId::new(vec![group_byte; 16]);
        let routing = cgka_traits::app_components::encode_nostr_routing_v1(
            &cgka_traits::app_components::NostrRoutingV1::new(
                [route_byte; 32],
                vec!["wss://relay.example".to_owned()],
            )
            .unwrap(),
        )
        .unwrap();
        laptop
            .runtime
            .prepare_create_group(
                cgka_traits::engine::CreateGroupRequest {
                    name: name.into(),
                    description: String::new(),
                    members: Vec::new(),
                    required_features: Vec::new(),
                    app_components: vec![cgka_traits::app_components::AppComponentData {
                        component_id: cgka_traits::app_components::NOSTR_ROUTING_COMPONENT_ID,
                        data: routing,
                    }],
                    initial_admins: Vec::new(),
                },
                CreateGroupOptions {
                    ciphersuite: Some(suite),
                    chosen: Some(ChosenGroup {
                        group_id: chat.clone(),
                        link: Some(FoundingLink {
                            welcome_deliver_until: cgka_traits::Timestamp(u64::MAX),
                            roster_update: None,
                        }),
                    }),
                    ..Default::default()
                },
                Default::default(),
            )
            .await
            .unwrap();
        laptop.add_group(&chat).unwrap();
        chat
    })
}

/// Dual-suite (`[0x0001, 0x0020]`) siblings issue and request `0x0001` (`kind 459` v1)
/// and `0x0020` (`kind 459` v2) private KeyPackages independently, enforce the `28,672`-byte
/// single-ciphersuite `kind 460` batching cap across multiple hand-offs for `0x0020`, and
/// scope chat Add admission by the chat's ciphersuite (never falling back across suites or to
/// public KeyPackages).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_kind459_v2_and_28_kib_kind460_batching_scope_private_stock_and_pq_chat_add() {
    const PQ_SUITE: u16 = 0x0020;

    fn scenario() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> {
        Box::pin(async {
            let (mut devices, _group) = pq_tagging_devices().await;
            let (phone_slot, laptop_slot) = (slot_of(&devices.phone), slot_of(&devices.laptop));

            // Initial upkeep exchanged both 0x0001 and 0x0020 stock between dual-suite leaves.
            assert!(
                received_from(&devices.phone, &laptop_slot).iter().any(|r| {
                    marmot_session::private_key_package_ciphersuite_id(&r.key_package)
                        == Some(PQ_SUITE)
                }),
                "phone must hold 0x0020 private KeyPackages from dual-suite laptop"
            );
            assert!(
                received_from(&devices.phone, &laptop_slot).iter().any(|r| {
                    marmot_session::private_key_package_ciphersuite_id(&r.key_package)
                        == Some(DEFAULT_CIPHERSUITE_ID)
                }),
                "phone must hold 0x0001 private KeyPackages from dual-suite laptop"
            );

            // Drop laptop's received stock from phone and burst-request 20 `0x0020` packages.
            // Laptop keeps its `0x0001` stock need independent from its `0x0020` request.
            devices_storage(&devices.laptop)
                .delete_received_private_key_packages_from(&hex::encode(phone_slot))
                .unwrap();
            let before_req = published_count(&devices.relay);
            devices
                .laptop
                .want_private_key_packages_for_ciphersuite(&phone_slot, PQ_SUITE, 20)
                .unwrap();
            devices.laptop.run_due_maintenance().await.unwrap();
            assert_eq!(
                group_messages_since(&devices.relay, before_req),
                2,
                "laptop emits one 0x0001 v1 and one 0x0020 v2 kind 459 request"
            );

            // Phone answers with 10 `0x0001` + 20 `0x0020` KeyPackages.
            deliver_all(&mut devices.phone, &devices.relay).await;
            let all_unqueued: Vec<_> = issued(&devices.phone)
                .into_iter()
                .filter(|r| r.recipient_slot == laptop_slot && !r.hand_off_queued)
                .collect();
            let classical_unqueued: Vec<_> = all_unqueued
                .iter()
                .filter(|r| {
                    marmot_session::private_key_package_ciphersuite_id(&r.key_package)
                        == Some(DEFAULT_CIPHERSUITE_ID)
                })
                .cloned()
                .collect();
            let pq_counted: Vec<_> = issued(&devices.phone)
                .into_iter()
                .filter(|r| {
                    r.recipient_slot == laptop_slot
                        && r.counted
                        && marmot_session::private_key_package_ciphersuite_id(&r.key_package)
                            == Some(PQ_SUITE)
                })
                .collect();
            assert_eq!(pq_counted.len(), 20);

            let batches_0001 =
                marmot_session::partition_hand_off_batches(&classical_unqueued, |r| {
                    r.key_package.len()
                });
            let batches =
                marmot_session::partition_hand_off_batches(&pq_counted, |r| r.key_package.len());
            assert!(batches.len() > 1, "20 real 0x0020 KPs must span >1 batch");
            for batch in &batches {
                assert!((1..=MAX_HAND_OFF_KEY_PACKAGES).contains(&batch.len()));
                let hand_off = PrivateKeyPackageHandOff {
                    from: phone_slot,
                    to: laptop_slot,
                    key_packages: batch
                        .iter()
                        .map(|r| KeyPackage::new(r.key_package.clone()))
                        .collect(),
                };
                let raw = hand_off.encode().unwrap();
                assert!(raw.len() <= marmot_session::MAX_HAND_OFF_RAW_BYTES);
            }

            // Phone emits `batches_0001.len()` + `batches.len()` hand-offs (`<= 28 KiB`).
            let before_handoff = published_count(&devices.relay);
            devices.phone.run_due_maintenance().await.unwrap();
            let emitted = group_messages_since(&devices.relay, before_handoff);
            assert_eq!(
                emitted,
                batches_0001.len() + batches.len(),
                "classical_unqueued={} batches_0001={} pq_unqueued={} batches_pq={} kinds={:?}",
                classical_unqueued.len(),
                batches_0001.len(),
                pq_counted.len(),
                batches.len(),
                published_kinds(&devices.relay, before_handoff),
            );

            deliver_all(&mut devices.laptop, &devices.relay).await;
            let laptop_pq_count = received_from(&devices.laptop, &phone_slot)
                .iter()
                .filter(|r| {
                    marmot_session::private_key_package_ciphersuite_id(&r.key_package)
                        == Some(PQ_SUITE)
                })
                .count();
            assert_eq!(laptop_pq_count, 20);

            // Verify canonical v1 (`0x0001`) vs v2 (`0x0020`) `kind 459` wire encoding.
            let v1 = PrivateKeyPackageRequest {
                from: laptop_slot,
                to: phone_slot,
                want: 10,
                ciphersuite: DEFAULT_CIPHERSUITE_ID,
            };
            assert!(!v1.encode().contains(r#""ciphersuite""#));
            let v2 = PrivateKeyPackageRequest {
                from: laptop_slot,
                to: phone_slot,
                want: 15,
                ciphersuite: PQ_SUITE,
            };
            assert!(v2.encode().contains(r#""v":2"#));
            assert!(v2.encode().contains(r#""ciphersuite":"0x0020""#));
            assert_eq!(PrivateKeyPackageRequest::decode(&v2.encode()).unwrap(), v2);

            // Create a `0x0020` chat on Laptop and verify `next_private_key_package_for_chat`
            // admits ONLY `0x0020` stock that Phone just handed over (never falling back to
            // `0x0001` stock or public KeyPackages), adds Phone, and Phone joins `pq_chat`.
            let pq_chat = chat_in_suite(&mut devices.laptop, "pq-chat", 0x7a, 0x7b, PQ_SUITE).await;
            let mut selection = Default::default();
            let chosen_pq = devices
                .laptop
                .next_private_key_package_for_chat(&pq_chat, &phone_slot, &mut selection)
                .unwrap()
                .expect("0x0020 chat admits 0x0020 private KeyPackage from phone");
            assert_eq!(
                marmot_session::private_key_package_ciphersuite_id(&chosen_pq.key_package),
                Some(PQ_SUITE)
            );
            let classical_kp = received_from(&devices.laptop, &phone_slot)
                .into_iter()
                .find(|r| {
                    marmot_session::private_key_package_ciphersuite_id(&r.key_package)
                        == Some(DEFAULT_CIPHERSUITE_ID)
                })
                .unwrap();
            assert_eq!(
                devices
                    .laptop
                    .runtime
                    .sibling_add_refusal(
                        &pq_chat,
                        &SiblingKeyPackage {
                            slot: phone_slot,
                            key_package: AppClient::received_private_key_package(&classical_kp),
                        },
                    )
                    .unwrap(),
                Some(cgka_traits::error::SiblingAddRefusal::KeyPackage)
            );
            devices
                .laptop
                .add_sibling_to_chat(&pq_chat, &phone_slot, chosen_pq)
                .await
                .unwrap();
            assert!(
                devices
                    .laptop
                    .runtime
                    .owed_sibling_welcomes(cgka_traits::Timestamp(crate::unix_now_seconds()))
                    .unwrap()
                    .is_empty()
            );
            deliver_all(&mut devices.phone, &devices.relay).await;
            devices.phone.run_due_maintenance().await.unwrap();
            assert_eq!(
                devices
                    .phone
                    .runtime
                    .group_ciphersuite_id(&pq_chat)
                    .unwrap(),
                PQ_SUITE
            );

            // Consume all remaining 0x0020 stock on laptop while keeping 0x0001 stock intact, and
            // verify another 0x0020 chat returns `None` rather than falling back to 0x0001 or
            // public KeyPackages, while a 0x0001 chat still admits 0x0001 stock.
            let pq_refs: Vec<_> = received_from(&devices.laptop, &phone_slot)
                .into_iter()
                .filter(|r| {
                    marmot_session::private_key_package_ciphersuite_id(&r.key_package)
                        == Some(PQ_SUITE)
                })
                .collect();
            for r in pq_refs {
                assert!(
                    devices_storage(&devices.laptop)
                        .take_received_private_key_package_exact(&r, crate::unix_now_seconds())
                        .unwrap()
                );
            }
            devices.laptop.received_private_key_package_generation = devices
                .laptop
                .received_private_key_package_generation
                .wrapping_add(1);
            assert!(
                received_from(&devices.laptop, &phone_slot).iter().any(|r| {
                    marmot_session::private_key_package_ciphersuite_id(&r.key_package)
                        == Some(DEFAULT_CIPHERSUITE_ID)
                }),
                "0x0001 stock must stay available"
            );
            let pq_chat_2 =
                chat_in_suite(&mut devices.laptop, "pq-chat-2", 0x7c, 0x7d, PQ_SUITE).await;
            assert!(
                devices
                    .laptop
                    .next_private_key_package_for_chat(&pq_chat_2, &phone_slot, &mut selection)
                    .unwrap()
                    .is_none(),
                "0x0020 chat must never fall back to 0x0001 stock or public KeyPackages"
            );
            let classical_chat = chat_in_suite(
                &mut devices.laptop,
                "classical-check",
                0x7e,
                0x7f,
                DEFAULT_CIPHERSUITE_ID,
            )
            .await;
            let chosen_classical = devices
                .laptop
                .next_private_key_package_for_chat(&classical_chat, &phone_slot, &mut selection)
                .unwrap()
                .expect("0x0001 chat still admits 0x0001 stock");
            assert_eq!(
                marmot_session::private_key_package_ciphersuite_id(&chosen_classical.key_package),
                Some(DEFAULT_CIPHERSUITE_ID)
            );
        })
    }
    scenario().await;
}

/// Classical-only (`[0x0001]`) siblings refuse/ignore `kind 459` v2 requests for unsupported
/// suites (`0x0020`) without answering, and atomically drop `kind 460` hand-offs carrying any
/// unsupported `0x0020` KeyPackage (even alongside valid `0x0001` packages).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classical_sibling_rejects_pq_kind459_v2_and_mixed_or_pq_kind460_hand_off() {
    const PQ_SUITE: u16 = 0x0020;

    fn scenario() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> {
        Box::pin(async {
            // The phone founds the classical device group before it enables
            // post-quantum: a post-quantum device founds none (mdk#4237).
            // Classical pin: the laptop is the classical-only sibling (an
            // older build) this test is about.
            let (mut devices, alice_id) =
                siblings_with_suites(&[DEFAULT_CIPHERSUITE_ID], 0x5d, None).await;
            let group = link_siblings(&mut devices).await;
            drop(devices.phone);
            drop(devices.phone_app);
            devices.phone_app = device_group_app_with(
                &devices._dirs[0],
                devices.relay.clone(),
                sibling_config(&[DEFAULT_CIPHERSUITE_ID, PQ_SUITE]),
            );
            remember_test_member_inbox(&devices.phone_app, &alice_id, "wss://relay.example");
            devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
            exchange_tag_updates(&mut devices.phone, &mut devices.laptop, &devices.relay).await;
            let Devices {
                _dirs,
                mut phone,
                mut laptop,
                relay,
                ..
            } = devices;

            let (phone_slot, laptop_slot) = (slot_of(&phone), slot_of(&laptop));

            // Dual-suite phone must NOT issue 0x0020 stock to classical-only laptop.
            let stock = issued(&phone);
            assert!(!stock.is_empty());
            assert!(stock.iter().all(|r| {
                marmot_session::private_key_package_ciphersuite_id(&r.key_package)
                    == Some(DEFAULT_CIPHERSUITE_ID)
            }));

            // Phone sends a `kind 459` v2 request for `0x0020` to classical-only laptop:
            // laptop drops it without issuing anything.
            let issued_before = issued(&laptop).len();
            let v2_pq_req = PrivateKeyPackageRequest {
                from: phone_slot,
                to: laptop_slot,
                want: 5,
                ciphersuite: PQ_SUITE,
            };
            assert!(
                phone
                    .send_device_group_message(
                        &group,
                        KIND_PRIVATE_KEY_PACKAGE_REQUEST,
                        v2_pq_req.encode(),
                    )
                    .await
                    .unwrap()
            );
            deliver_all(&mut laptop, &relay).await;
            assert_eq!(issued(&laptop).len(), issued_before);

            let now = crate::unix_now_seconds();
            let roster = roster(&laptop, &group);
            let mut issue = |suite| {
                assert_eq!(
                    phone
                        .runtime
                        .issue_private_key_packages_for_ciphersuite(
                            &laptop_slot,
                            1,
                            None,
                            now,
                            suite
                        )
                        .unwrap(),
                    1
                );
                let record = issued_in(&phone, suite)
                    .into_iter()
                    .find(|r| !r.hand_off_queued && r.recipient_slot == laptop_slot)
                    .unwrap();
                let package = KeyPackage::new(record.key_package)
                    .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
                let metadata =
                    marmot_session::validate_received_private_key_package_for_ciphersuite(
                        &package,
                        &laptop.runtime.self_id(),
                        &roster,
                        &phone_slot,
                        now,
                        DEFAULT_CIPHERSUITE_ID,
                    )
                    .unwrap();
                assert_eq!(metadata.ciphersuite, suite);
                package
            };
            let classical = issue(DEFAULT_CIPHERSUITE_ID);
            let pq = issue(PQ_SUITE);
            let before = received_from(&laptop, &phone_slot);
            for (key_packages, accepted) in [
                (vec![classical.clone(), pq.clone()], false),
                (vec![pq], false),
                (vec![classical.clone()], true),
            ] {
                let hand_off = PrivateKeyPackageHandOff {
                    from: phone_slot,
                    to: laptop_slot,
                    key_packages,
                };
                let mut cursor = published_count(&relay);
                send_hand_off(&mut phone, &group, &hand_off).await;
                assert_eq!(group_messages_since(&relay, cursor), 1);
                deliver_and_sync(&mut laptop, &relay, &mut cursor).await;
                let after = received_from(&laptop, &phone_slot);
                if accepted {
                    assert_eq!(after.len(), before.len() + 1);
                    assert!(after.iter().any(|r| r.key_package == classical.bytes()));
                } else {
                    assert_eq!(after, before);
                }
            }
        })
    }
    scenario().await;
}

/// mdk#5231: `device_group_due` must account for sendable outbound sibling
/// Welcomes (respecting epoch-gap holds), and `send_owed_sibling_welcomes`
/// must mark device-group work changed and schedule a prompt retry on
/// `AppMessageEpochMismatch` instead of breaking silently and stranding
/// remaining Welcomes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owed_sibling_welcomes_report_due_and_recover_from_epoch_mismatch() {
    use cgka_traits::storage::SiblingAddStorage as _;
    let (mut devices, device_group, [chat_a, chat_b]) = tagging_devices_with_chats::<2>().await;
    // Settle initial baseline device-group work (including startup sign-in
    // jitter and the first device heartbeat) so `device_group_due` reflects
    // only the sibling-Welcome timers asserted below.
    devices.laptop.check_sign_ins_now().await.unwrap();
    devices
        .laptop
        .device_heartbeat_upkeep(&[], crate::unix_now_seconds())
        .await;
    devices.laptop.drive_small_state().await;
    devices.laptop.drive_changed_invitation_decisions().await;
    devices.laptop.device_group_work_changed = false;
    devices.laptop.small_state_edited = false;
    devices.laptop.invitation_decisions_changed = false;
    let laptop_app_storage = devices_storage(&devices.laptop);
    assert!(
        !laptop_app_storage.device_group_work_owed(0).unwrap(),
        "baseline fixture must have no unrelated storage device-group work owed"
    );
    assert_eq!(
        devices
            .laptop
            .has_sendable_owed_sibling_welcomes(&[])
            .unwrap(),
        (false, None),
        "baseline fixture must have no sendable outbound sibling Welcomes"
    );
    assert!(
        !devices.laptop.device_group_due(&[]).unwrap().owed,
        "idle baseline must have device_group_due().owed == false"
    );

    add_the_phone_unpublished(&mut devices, &chat_a).await;
    add_the_phone_unpublished(&mut devices, &chat_b).await;
    assert_eq!(owed(&devices.laptop).len(), 2);

    // Clear the unrelated `sibling_adds` rows created by the Adds so that
    // ONLY the outbound sibling Welcomes can make `device_group_due().owed` true.
    let laptop_storage = group_storage(&devices.laptop);
    for add in laptop_storage.sibling_adds().unwrap() {
        laptop_storage.forget_sibling_add(&add).unwrap();
    }
    assert!(laptop_storage.sibling_adds().unwrap().is_empty());

    devices.laptop.device_group_work_changed = false;
    devices.laptop.small_state_edited = false;
    assert_eq!(
        devices
            .laptop
            .has_sendable_owed_sibling_welcomes(&[])
            .unwrap(),
        (true, None),
        "sendable outbound sibling Welcomes must be reported owed"
    );
    assert!(
        devices.laptop.device_group_due(&[]).unwrap().owed,
        "sendable outbound sibling Welcomes alone must mark device_group_due().owed"
    );

    // An active epoch-gap hold on the device group suppresses `owed` and
    // schedules at hold expiry instead of busy-retrying every 15 s.
    let hold_until = crate::unix_now_seconds().saturating_add(120);
    assert_eq!(
        devices
            .laptop
            .has_sendable_owed_sibling_welcomes(&[(device_group.clone(), Timestamp(hold_until))])
            .unwrap(),
        (false, Some(hold_until)),
        "epoch-gap hold must suppress immediate owed retry and schedule hold expiry"
    );
    let held_due = devices
        .laptop
        .device_group_due(&[(device_group.clone(), Timestamp(hold_until))])
        .unwrap();
    assert!(
        !held_due.owed,
        "epoch-gap hold must clear device_group_due().owed when only held sibling Welcomes remain: {held_due:?}"
    );
    assert_eq!(
        held_due.at,
        Some(hold_until),
        "epoch-gap hold must surface the exact sibling-Welcome hold expiry deadline"
    );

    // Deliver a peer commit on the device group while holding it in the
    // convergence settlement window, then drop quiescence to 0 ms. When
    // `send_owed_sibling_welcomes` sends the first Welcome under the pre-fold
    // pin, the engine folds the retained peer commit and returns
    // `AppMessageEpochMismatch`.
    let settling = |ms| CanonicalizationPolicy {
        settlement_quiescence_ms: ms,
        ..CanonicalizationPolicy::default()
    };
    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(3_600_000))
        .unwrap();
    let epoch_before = devices
        .laptop
        .runtime
        .group_record(&device_group)
        .unwrap()
        .epoch;
    let mut cursor = published_count(&devices.relay);
    devices
        .phone
        .runtime
        .send(cgka_traits::SendIntent::SelfUpdate {
            group_id: device_group.clone(),
        })
        .await
        .unwrap();
    deliver_new(&mut devices.laptop, &devices.relay, &mut cursor).await;
    assert_eq!(
        devices
            .laptop
            .runtime
            .group_record(&device_group)
            .unwrap()
            .epoch,
        epoch_before,
        "retained peer commit must stay folded-pending until the send"
    );

    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(0))
        .unwrap();
    devices.laptop.device_group_work_changed = false;
    devices.laptop.device_group_retry_at = None;
    let before_send = devices.laptop.wall_now_seconds();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(
        devices
            .laptop
            .runtime
            .group_record(&device_group)
            .unwrap()
            .epoch
            > epoch_before,
        "retained peer commit must have been folded during the pinned send"
    );
    assert_eq!(
        owed(&devices.laptop).len(),
        2,
        "AppMessageEpochMismatch must stop the pass cleanly without stranding carriers"
    );
    assert!(
        owed(&devices.laptop)
            .iter()
            .all(|row| row.carrier.is_none()),
        "refused Welcome must clear its carrier immediately"
    );
    assert!(
        devices.laptop.device_group_work_changed,
        "AppMessageEpochMismatch must mark device_group_work_changed instead of returning silently"
    );
    assert!(
        devices
            .laptop
            .device_group_retry_at
            .is_some_and(|at| at <= before_send.saturating_add(5)),
        "AppMessageEpochMismatch must schedule a prompt retry, got {:?}",
        devices.laptop.device_group_retry_at
    );

    // Even if `device_group_work_changed` is cleared, `device_group_due` still
    // reports the remaining outbound Welcomes owed.
    devices.laptop.device_group_work_changed = false;
    let retry_due = devices.laptop.device_group_due(&[]).unwrap();
    assert!(retry_due.owed);
    assert_eq!(
        retry_due.at, devices.laptop.device_group_retry_at,
        "device_group_due must carry the exact prompt retry deadline"
    );

    // Seeded-but-unhydrated device group maps to `LoadedExchange::Unhydrated`
    // (preserving owed wake on reopen), while a quarantined/unknown device
    // group maps to `LoadedExchange::Ineligible` (never spinning every 15 s).
    let Devices {
        _dirs,
        relay,
        phone_app: _phone_app,
        laptop_app,
        mut phone,
        laptop,
        ..
    } = devices;
    drop(laptop);
    let plane = MarmotRelayPlane::new(None, relay.clone());
    let mut deferred_laptop = laptop_app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    // Hydrate only `chat_a` so its owed sibling Welcome is ready while
    // `device_group` stays seeded-but-unhydrated (`GroupNotHydrated`).
    deferred_laptop
        .runtime
        .ensure_group_hydrated(&chat_a)
        .unwrap();
    assert!(
        matches!(
            deferred_laptop.loaded_device_group_exchange().unwrap(),
            crate::client::device_group::LoadedExchange::Unhydrated
        ),
        "unhydrated device group must classify as Unhydrated (GroupNotHydrated)"
    );
    assert_eq!(
        deferred_laptop
            .has_sendable_owed_sibling_welcomes(&[])
            .unwrap(),
        (true, None),
        "unhydrated device group with owed sibling Welcomes must remain owed"
    );
    drop(deferred_laptop);

    // Reopening hydrated reads the new pin and sends both Welcomes.
    let mut laptop = laptop_app.client("alice").await.unwrap();
    laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(
        owed(&laptop).is_empty(),
        "next pass must send both remaining Welcomes"
    );
    assert_eq!(
        laptop.has_sendable_owed_sibling_welcomes(&[]).unwrap(),
        (false, None),
        "once sent and in flight, sibling Welcomes must not keep maintenance hot"
    );

    deliver_all(&mut phone, &relay).await;
    assert_eq!(stashed(&phone), 2);
    phone.run_due_maintenance().await.unwrap();
    assert!(phone.state_group_record(&chat_a).is_some());
    assert!(phone.state_group_record(&chat_b).is_some());
}

/// When the device group is `Stable` (not `ResolvingLocalPublish`) but has
/// pending convergence inputs buffered in the quiescence window, sending a
/// pinned 461 reaches the engine's `AppMessageEpochUnsettled` refusal arm
/// directly, marks `device_group_work_changed`, leaves the Welcome owed with
/// no carrier, and sends it once convergence settles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_welcome_refused_by_unsettled_convergence_marks_device_group_work_changed() {
    let (mut devices, group, [chat]) = tagging_devices_with_chats::<1>().await;
    add_the_phone_unpublished(&mut devices, &chat).await;

    // Phone publishes a device-group SelfUpdate, then laptop reopens with a
    // long quiescence window so ingesting that commit leaves the device group
    // `Stable` with pending convergence inputs (bypassing
    // `is_resolving_local_publish()`).
    devices
        .phone
        .runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();

    let Devices {
        _dirs,
        relay,
        laptop_app,
        laptop,
        mut phone,
        ..
    } = devices;
    drop(laptop);
    laptop_app.close_storage().unwrap();
    drop(laptop_app);

    let laptop_app = MarmotApp::with_relay_and_config(
        _dirs[1].path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(60_000)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
    )
    .with_test_relay_client(relay.clone());
    let mut laptop = laptop_app.client("alice").await.unwrap();
    deliver_all(&mut laptop, &relay).await;

    assert!(
        matches!(
            laptop.runtime.epoch_state(&group),
            Some(cgka_traits::EpochState::Stable { .. })
        ),
        "device group must remain Stable so is_resolving_local_publish() does not intercept"
    );
    assert!(
        laptop
            .runtime
            .has_pending_convergence_inputs(&group)
            .unwrap(),
        "buffered peer commit must leave pending convergence inputs"
    );

    laptop.device_group_work_changed = false;
    laptop.send_owed_sibling_welcomes(&[]).await;

    let [waiting] = <[_; 1]>::try_from(owed(&laptop)).unwrap();
    assert_eq!(waiting.carrier, None);
    assert!(laptop.sibling_welcome_carriers.is_empty());
    assert!(
        laptop.device_group_work_changed,
        "AppMessageEpochUnsettled must mark device_group_work_changed so the Welcome retries once convergence settles"
    );

    // Once convergence advances past the quiescence window, the next pass
    // sends the Welcome cleanly.
    drop(laptop);
    laptop_app.close_storage().unwrap();
    drop(laptop_app);

    let laptop_app = MarmotApp::with_relay_and_config(
        _dirs[1].path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
    )
    .with_test_relay_client(relay.clone());
    let mut laptop = laptop_app.client("alice").await.unwrap();
    laptop
        .advance_convergence_after_runtime_sync(&group)
        .await
        .unwrap();
    laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(owed(&laptop).is_empty());
    deliver_all(&mut phone, &relay).await;
    assert_eq!(stashed(&phone), 1);
    phone.run_due_maintenance().await.unwrap();
    assert!(phone.state_group_record(&chat).is_some());
}

/// When a 461 publish stays pending on its first drain (`Ok(true)`) and only
/// later settles as terminally refused via `settle_sibling_welcome_carriers`,
/// backoff history is preserved across the pending send, recorded on delayed
/// refusal (60 s -> 240 s), and cleared only once a carrier is actually
/// published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_relay_refusal_of_sibling_welcome_backs_off_and_preserves_history_across_pending_send()
 {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _group, [chat]) =
        tagging_devices_with_chats_and_clock::<1>(Some(clock.clone())).await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let [pending] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();

    // First send stays unresolved (unavailable relay leaves the carrier in
    // flight; `send_owed_sibling_welcomes` sees `Ok(true)` without delivering
    // or failing yet).
    devices.relay.fail_publishes_as_unavailable();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    let [carried] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    let carrier1 = carried
        .carrier
        .clone()
        .expect("unavailable publish must leave carrier in flight");
    assert!(devices.laptop.sibling_welcome_carriers.contains(&carrier1));
    assert!(
        !devices
            .laptop
            .sibling_welcome_retry_at
            .contains_key(&pending.id),
        "in-flight send has not yet failed terminally"
    );

    // Advance past fanout backoff so a later drain actually hits the relay and
    // receives a terminal refusal for `carrier1`: `observe_drained_session_events`
    // -> `settle_sibling_welcome_carriers` must release the carrier and record
    // attempt 1 backoff (60 s).
    clock.advance_secs(60);
    devices.relay.allow_publishes();
    devices.relay.reject_next_publish();
    let before_first_refusal = devices.laptop.wall_now_seconds();
    let resumed1 = boxed(|| devices.laptop.runtime.resume_outbound_fanouts())
        .await
        .unwrap();
    assert!(
        devices
            .laptop
            .observe_drained_session_events(&resumed1)
            .await
            .is_err(),
        "terminal relay refusal reports publish failure while still settling the carrier"
    );
    let (attempts1, retry_at1) = devices
        .laptop
        .sibling_welcome_retry_at
        .get(&pending.id)
        .copied()
        .expect("delayed refusal must record attempt 1 backoff");
    assert_eq!(attempts1, 1);
    assert_eq!(retry_at1, before_first_refusal.saturating_add(60));
    assert_eq!(
        devices
            .laptop
            .has_sendable_owed_sibling_welcomes(&[])
            .unwrap(),
        (false, Some(retry_at1)),
        "backed-off delayed refusal must report wake timestamp instead of owed"
    );
    let published_during_backoff = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&devices.relay),
        published_during_backoff,
        "immediate pass during delayed-refusal backoff must not republish"
    );

    // Advance past the 60 s backoff window, then send again with another
    // unavailable first drain: delay history `(1, ...)` must NOT be cleared by
    // the unresolved `Ok(true)`.
    clock.advance_secs(60);
    devices.relay.fail_publishes_as_unavailable();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        devices
            .laptop
            .sibling_welcome_retry_at
            .get(&pending.id)
            .map(|&(a, _)| a),
        Some(1),
        "unresolved pending send must preserve prior refusal attempt count"
    );
    let [carried2] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    assert!(
        carried2.carrier.is_some(),
        "second unavailable publish must leave carrier in flight"
    );

    // Second delayed refusal escalates to attempt 2 (240 s).
    clock.advance_secs(60);
    devices.relay.allow_publishes();
    devices.relay.reject_next_publish();
    let before_second_refusal = devices.laptop.wall_now_seconds();
    let resumed2 = boxed(|| devices.laptop.runtime.resume_outbound_fanouts())
        .await
        .unwrap();
    assert!(
        devices
            .laptop
            .observe_drained_session_events(&resumed2)
            .await
            .is_err(),
        "second terminal relay refusal reports publish failure while still settling the carrier"
    );
    let (attempts2, retry_at2) = devices
        .laptop
        .sibling_welcome_retry_at
        .get(&pending.id)
        .copied()
        .expect("second delayed refusal must record attempt 2 backoff");
    assert_eq!(attempts2, 2);
    assert_eq!(retry_at2, before_second_refusal.saturating_add(240));
    assert_eq!(
        devices
            .laptop
            .has_sendable_owed_sibling_welcomes(&[])
            .unwrap(),
        (false, Some(retry_at2)),
        "second delayed refusal must report 240 s wake timestamp"
    );

    // Advance past the 240 s backoff window and let the publish succeed:
    // delivery clears `sibling_welcome_retry_at`.
    clock.advance_secs(240);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(owed(&devices.laptop).is_empty());
    assert!(
        !devices
            .laptop
            .sibling_welcome_retry_at
            .contains_key(&pending.id),
        "successful publish must clear sibling_welcome_retry_at"
    );
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
}

/// When a terminal relay refusal hits one transient carrier lookup failure
/// inside `settle_sibling_welcome_carriers`, `send_device_group_event_at`
/// returns `Ok(false)` and `send_owed_sibling_welcomes` clears the exact
/// stored carrier. The 60-second retry delay must be recorded once, enforced
/// until the window elapses, and not double-counted when retained bookkeeping
/// replays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusal_with_transient_carrier_lookup_failure_records_60s_backoff_once() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _group, [chat]) =
        tagging_devices_with_chats_and_clock::<1>(Some(clock.clone())).await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let [pending] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();

    devices.relay.reject_next_publish();
    devices.laptop.fail_next_sibling_welcome_carrier_lookup = true;
    let before_refusal = devices.laptop.wall_now_seconds();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;

    assert!(
        !devices.laptop.fail_next_sibling_welcome_carrier_lookup,
        "injected carrier lookup failure must have fired during drain observation"
    );
    let [refused] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    assert_eq!(
        refused.carrier, None,
        "exact-record fallback update must clear the refused carrier"
    );
    assert!(devices.laptop.sibling_welcome_carriers.is_empty());
    let (attempts, retry_at) = devices
        .laptop
        .sibling_welcome_retry_at
        .get(&pending.id)
        .copied()
        .expect("refusal clearing the carrier must record retry backoff");
    assert_eq!(attempts, 1);
    assert_eq!(retry_at, before_refusal.saturating_add(60));
    assert_eq!(
        devices
            .laptop
            .has_sendable_owed_sibling_welcomes(&[])
            .unwrap(),
        (false, Some(retry_at)),
        "backed-off Welcome must report the 60 s wake timestamp instead of owed"
    );

    // An immediate pass during the 60 s backoff window must not republish.
    let published_during_backoff = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&devices.relay),
        published_during_backoff,
        "immediate pass during 60 s backoff must not republish"
    );

    // Replaying retained refusal bookkeeping must succeed without double-counting
    // the recorded retry attempt.
    assert!(
        !devices.laptop.pending_applied_effects.is_empty(),
        "failed carrier lookup must retain the drained refusal batch for replay"
    );
    devices.laptop.drain_pending_session_events().await.unwrap();
    assert!(devices.laptop.pending_applied_effects.is_empty());
    assert_eq!(
        devices
            .laptop
            .sibling_welcome_retry_at
            .get(&pending.id)
            .copied(),
        Some((1, retry_at)),
        "replaying retained refusal bookkeeping must not double-count backoff"
    );

    // Still suppressed before 60 s, then published once the 60 s window elapses.
    clock.advance_secs(59);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&devices.relay),
        published_during_backoff,
        "Welcome must still wait before the 60 s retry window expires"
    );

    clock.advance_secs(1);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(owed(&devices.laptop).is_empty());
    assert!(
        !devices
            .laptop
            .sibling_welcome_retry_at
            .contains_key(&pending.id),
        "successful publish must clear sibling_welcome_retry_at"
    );
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
}

/// When a delayed relay refusal hits one transient carrier lookup failure
/// inside `settle_sibling_welcome_carriers`, the carrier stays in
/// `sibling_welcome_carriers` so an intervening pass cannot clear it without
/// backoff before retained bookkeeping replays and records the 60-second retry
/// delay once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_refusal_with_transient_carrier_lookup_failure_holds_carrier_until_settled() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _group, [chat]) =
        tagging_devices_with_chats_and_clock::<1>(Some(clock.clone())).await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let [pending] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();

    // First send stays in flight on an unavailable relay.
    devices.relay.fail_publishes_as_unavailable();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    let [carried] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    let carrier = carried
        .carrier
        .clone()
        .expect("unavailable publish must leave carrier in flight");
    assert!(devices.laptop.sibling_welcome_carriers.contains(&carrier));

    // Later drain receives a terminal refusal, but carrier lookup fails once.
    clock.advance_secs(60);
    devices.relay.allow_publishes();
    devices.relay.reject_next_publish();
    let resumed = boxed(|| devices.laptop.runtime.resume_outbound_fanouts())
        .await
        .unwrap();
    devices.laptop.fail_next_sibling_welcome_carrier_lookup = true;
    assert!(
        devices
            .laptop
            .observe_drained_session_events(&resumed)
            .await
            .is_err(),
        "transient carrier lookup failure must retain delayed refusal bookkeeping"
    );
    assert!(
        !devices.laptop.fail_next_sibling_welcome_carrier_lookup,
        "injected carrier lookup failure must have fired"
    );
    assert!(
        devices.laptop.sibling_welcome_carriers.contains(&carrier),
        "failed carrier lookup must keep carrier in sibling_welcome_carriers until settled"
    );

    // An intervening send pass before retained bookkeeping replays must not
    // clear the stored carrier or republish without backoff.
    let published_before_replay = published_count(&devices.relay);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&devices.relay),
        published_before_replay,
        "intervening pass must not bypass delayed refusal backoff before settlement replays"
    );
    let [still_carried] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    assert_eq!(still_carried.carrier.as_deref(), Some(carrier.as_slice()));

    // Replaying retained bookkeeping settles the refused carrier and records
    // attempt 1 backoff (60 s) once.
    let before_replay = devices.laptop.wall_now_seconds();
    devices.laptop.drain_pending_session_events().await.unwrap();
    assert!(devices.laptop.pending_applied_effects.is_empty());
    assert!(devices.laptop.sibling_welcome_carriers.is_empty());
    let [refused] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    assert_eq!(refused.carrier, None);
    let (attempts, retry_at) = devices
        .laptop
        .sibling_welcome_retry_at
        .get(&pending.id)
        .copied()
        .expect("replayed delayed refusal must record retry backoff");
    assert_eq!(attempts, 1);
    assert_eq!(retry_at, before_replay.saturating_add(60));

    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&devices.relay),
        published_before_replay,
        "immediate pass after replayed delayed refusal must respect 60 s backoff"
    );

    clock.advance_secs(60);
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(owed(&devices.laptop).is_empty());
    assert!(
        !devices
            .laptop
            .sibling_welcome_retry_at
            .contains_key(&pending.id),
        "successful publish must clear sibling_welcome_retry_at"
    );
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
}

/// When a pre-publication pinned send error (`AppMessageEpochMismatch`) hits a
/// transient storage failure while clearing the stored carrier, no publication
/// occurred and no retained refusal batch will settle the carrier. The
/// in-flight marker must still be removed so the next pass clears the stale
/// carrier and sends the Welcome cleanly instead of stranding it until restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_publication_epoch_mismatch_with_carrier_clear_failure_does_not_strand_welcome() {
    let (mut devices, device_group, [chat]) = tagging_devices_with_chats::<1>().await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let [pending] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    assert_eq!(pending.carrier, None);

    // Deliver a peer commit on the device group held in the convergence
    // quiescence window, then drop quiescence to 0 ms so the pinned 461 send
    // folds the commit and returns `AppMessageEpochMismatch` before publishing.
    let settling = |ms| CanonicalizationPolicy {
        settlement_quiescence_ms: ms,
        ..CanonicalizationPolicy::default()
    };
    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(3_600_000))
        .unwrap();
    let epoch_before = devices
        .laptop
        .runtime
        .group_record(&device_group)
        .unwrap()
        .epoch;
    let mut cursor = published_count(&devices.relay);
    devices
        .phone
        .runtime
        .send(SendIntent::SelfUpdate {
            group_id: device_group.clone(),
        })
        .await
        .unwrap();
    deliver_new(&mut devices.laptop, &devices.relay, &mut cursor).await;
    assert_eq!(
        devices
            .laptop
            .runtime
            .group_record(&device_group)
            .unwrap()
            .epoch,
        epoch_before,
        "retained peer commit must stay folded-pending until the pinned send"
    );
    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(0))
        .unwrap();

    // Inject a transient storage failure only when clearing the stored carrier
    // (`carrier: Some(_) -> None` strictly shrinks `payload`), allowing the
    // initial carrier reservation (`None -> Some(_)`) to succeed.
    let connection = account_database(&devices.laptop_app);
    connection
        .execute_batch(&format!(
            "CREATE TRIGGER fail_clear_carrier BEFORE UPDATE ON cgka_messages
             WHEN OLD.id = X'{}' AND length(NEW.payload) < length(OLD.payload)
             BEGIN SELECT RAISE(ABORT, 'injected carrier clear failure'); END;",
            hex::encode(pending.id.as_slice())
        ))
        .unwrap();

    let published_before_send = published_count(&devices.relay);
    devices.laptop.device_group_work_changed = false;
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(
        devices
            .laptop
            .runtime
            .group_record(&device_group)
            .unwrap()
            .epoch
            > epoch_before,
        "retained peer commit must have been folded during the pinned send"
    );
    assert_eq!(
        published_count(&devices.relay),
        published_before_send,
        "pre-publication epoch mismatch must not publish a 461"
    );
    let [still_carried] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    let carrier = still_carried
        .carrier
        .expect("injected clear failure must leave the stored carrier set");
    assert!(
        !devices.laptop.sibling_welcome_carriers.contains(&carrier),
        "pre-publication error must remove the in-flight marker even when clearing the stored carrier fails"
    );
    assert!(devices.laptop.sibling_welcome_carriers.is_empty());
    assert!(
        devices.laptop.device_group_work_changed,
        "failed carrier clear must still mark device_group_work_changed for retry"
    );
    assert_eq!(
        devices
            .laptop
            .has_sendable_owed_sibling_welcomes(&[])
            .unwrap(),
        (true, None),
        "Welcome with an unexposed stale carrier and no in-flight marker must stay owed"
    );

    // Once storage recovers, the next pass clears the stale carrier and sends
    // the Welcome cleanly.
    connection
        .execute_batch("DROP TRIGGER fail_clear_carrier")
        .unwrap();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(
        owed(&devices.laptop).is_empty(),
        "next pass must clear the stale carrier and send the Welcome cleanly"
    );
    assert!(devices.laptop.sibling_welcome_carriers.is_empty());
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert_eq!(stashed(&devices.phone), 1);
    devices.phone.run_due_maintenance().await.unwrap();
    assert!(devices.phone.state_group_record(&chat).is_some());
}

/// After a process restart (`sibling_welcome_carriers` starts empty), a
/// resumed durable fanout that receives a terminal refusal and hits one
/// transient carrier lookup failure inside `settle_sibling_welcome_carriers`
/// must still hold its carrier in `sibling_welcome_carriers` so an intervening
/// `send_owed_sibling_welcomes` pass cannot clear it and bypass the 60-second
/// refusal backoff before retained bookkeeping replays. Unmatched
/// non-sibling-welcome device-group messages must also be removed once lookup
/// succeeds so `sibling_welcome_carriers` never leaks them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_restart_refusal_with_carrier_lookup_failure_holds_carrier_until_settled() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, group, [chat]) =
        tagging_devices_with_chats_and_clock::<1>(Some(clock.clone())).await;
    add_the_phone_unpublished(&mut devices, &chat).await;
    let [pending] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();

    // First send stays in flight on an unavailable relay.
    devices.relay.fail_publishes_as_unavailable();
    devices.laptop.send_owed_sibling_welcomes(&[]).await;
    let [carried] = <[_; 1]>::try_from(owed(&devices.laptop)).unwrap();
    let carrier = carried
        .carrier
        .clone()
        .expect("unavailable publish must leave carrier in flight");
    assert!(devices.laptop.sibling_welcome_carriers.contains(&carrier));

    // Reopen laptop as a fresh post-restart client with empty in-memory
    // `sibling_welcome_carriers` before resuming durable outbound fanouts.
    let Devices {
        _dirs,
        relay,
        phone_app: _phone_app,
        laptop_app,
        mut phone,
        laptop,
        ..
    } = devices;
    drop(laptop);
    let mut laptop = laptop_app.client("alice").await.unwrap();
    assert!(
        laptop.sibling_welcome_carriers.is_empty(),
        "post-restart client must start with an empty sibling_welcome_carriers set"
    );
    assert_eq!(laptop.runtime.device_tag_group(), Some(&group));
    let [persisted] = <[_; 1]>::try_from(owed(&laptop)).unwrap();
    assert_eq!(persisted.carrier.as_deref(), Some(carrier.as_slice()));

    // Resumed fanout receives a terminal refusal, but carrier lookup fails once.
    clock.advance_secs(60);
    relay.allow_publishes();
    relay.reject_next_publish();
    let resumed = boxed(|| laptop.runtime.resume_outbound_fanouts())
        .await
        .unwrap();
    assert!(
        resumed.failed_app_messages.iter().any(|failed| {
            failed.group_id == group
                && hex::decode(&failed.app_event_id).ok().as_deref() == Some(carrier.as_slice())
        }),
        "resumed post-restart fanout must report terminal refusal for the carried 461"
    );
    laptop.fail_next_sibling_welcome_carrier_lookup = true;
    assert!(
        laptop
            .observe_drained_session_events(&resumed)
            .await
            .is_err(),
        "transient carrier lookup failure must retain post-restart refusal bookkeeping"
    );
    assert!(
        !laptop.fail_next_sibling_welcome_carrier_lookup,
        "injected carrier lookup failure must have fired"
    );
    assert!(
        laptop.sibling_welcome_carriers.contains(&carrier),
        "post-restart lookup failure must hold resumed carrier in sibling_welcome_carriers until settled"
    );

    // An intervening send pass before retained bookkeeping replays must not
    // clear the stored carrier or bypass the 60 s refusal backoff.
    let published_before_replay = published_count(&relay);
    laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&relay),
        published_before_replay,
        "intervening pass must not bypass post-restart refusal backoff before settlement replays"
    );
    let [still_carried] = <[_; 1]>::try_from(owed(&laptop)).unwrap();
    assert_eq!(still_carried.carrier.as_deref(), Some(carrier.as_slice()));
    assert_eq!(
        laptop.has_sendable_owed_sibling_welcomes(&[]).unwrap(),
        (false, None),
        "resumed carrier awaiting retained settlement must not report immediately sendable"
    );

    // Replaying retained bookkeeping settles the refused carrier, clears
    // `sibling_welcome_carriers`, and records attempt 1 backoff (60 s) once.
    let before_replay = laptop.wall_now_seconds();
    laptop.drain_pending_session_events().await.unwrap();
    assert!(laptop.pending_applied_effects.is_empty());
    assert!(laptop.sibling_welcome_carriers.is_empty());
    let [refused] = <[_; 1]>::try_from(owed(&laptop)).unwrap();
    assert_eq!(refused.carrier, None);
    let (attempts, retry_at) = laptop
        .sibling_welcome_retry_at
        .get(&pending.id)
        .copied()
        .expect("replayed post-restart refusal must record retry backoff");
    assert_eq!(attempts, 1);
    assert_eq!(retry_at, before_replay.saturating_add(60));
    assert_eq!(
        laptop.has_sendable_owed_sibling_welcomes(&[]).unwrap(),
        (false, Some(retry_at)),
        "backed-off Welcome must surface the 60 s wake timestamp"
    );

    laptop.send_owed_sibling_welcomes(&[]).await;
    assert_eq!(
        published_count(&relay),
        published_before_replay,
        "immediate pass after replayed post-restart refusal must respect 60 s backoff"
    );

    // Unmatched non-sibling-welcome device-group messages must never leak into
    // `sibling_welcome_carriers` after lookup succeeds (even after an earlier
    // transient lookup failure).
    let non_welcome_effects = marmot_session::AccountDeviceEffects {
        published_app_messages: vec![marmot_session::PublishedApplicationMessage {
            publication_observation: None,
            group_id: group.clone(),
            app_event_id: hex::encode([0xABu8; 32]),
            message_id: MessageId::new(vec![9]),
            source_epoch: cgka_traits::EpochId(0),
            retention: cgka_traits::app_event::AppMessageRetentionDecision::new(10, 0),
            authority: None,
        }],
        failed_app_messages: vec![marmot_session::FailedApplicationMessage {
            group_id: group,
            app_event_id: hex::encode([0xCDu8; 32]),
            message_id: MessageId::new(vec![10]),
            reason: "unrelated device-group message refused".into(),
        }],
        ..Default::default()
    };
    laptop.fail_next_sibling_welcome_carrier_lookup = true;
    assert!(
        laptop
            .settle_sibling_welcome_carriers(&non_welcome_effects)
            .is_err()
    );
    assert_eq!(laptop.sibling_welcome_carriers.len(), 2);
    laptop
        .settle_sibling_welcome_carriers(&non_welcome_effects)
        .unwrap();
    assert!(
        laptop.sibling_welcome_carriers.is_empty(),
        "unmatched non-sibling-welcome carriers must be removed once lookup succeeds"
    );

    clock.advance_secs(60);
    laptop.send_owed_sibling_welcomes(&[]).await;
    assert!(owed(&laptop).is_empty());
    assert!(
        !laptop.sibling_welcome_retry_at.contains_key(&pending.id),
        "successful publish must clear sibling_welcome_retry_at"
    );
    deliver_all(&mut phone, &relay).await;
    assert_eq!(stashed(&phone), 1);
    phone.run_due_maintenance().await.unwrap();
    assert!(phone.state_group_record(&chat).is_some());
}

fn recorded_messages_of_kind(
    client: &AppClient,
    group_hex: &str,
    kind: u64,
) -> Vec<(String, MessageId)> {
    devices_storage(client)
        .device_group_messages()
        .unwrap()
        .into_iter()
        .filter(|(g, _, _, k)| g == group_hex && *k == kind)
        .filter_map(|(_, ev, mid, _)| mid.map(|m| (ev, MessageId::new(hex::decode(m).unwrap()))))
        .collect()
}

/// mdk#5230: same-second `kind:459` requests across multiple ciphersuites keep
/// the exact current wall-clock `created_at` without mutating wire timestamps
/// into the future, match by exact `last_request_event_id` across reopen so
/// withdrawing one suite leaves the other armed, and ignore stale withdrawals
/// of a superseded event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_second_multi_suite_requests_match_exact_event_id_without_mutating_created_at() {
    use cgka_traits::EpochId;
    use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent};

    const PQ_SUITE: u16 = 0x0020;

    let clock = ManualSessionClock::from_system_now();
    let (mut devices, group) = settled_linked_devices_with_clock(Some(clock.clone())).await;
    assert!(
        devices
            .laptop
            .runtime
            .supported_ciphersuite_ids()
            .contains(&PQ_SUITE)
    );
    let phone_slot = slot_of(&devices.phone);
    let phone_slot_hex = hex::encode(phone_slot);
    let group_hex = hex::encode(group.as_slice());

    // Drop laptop's received stock from phone and advance one second past
    // setup so both 0x0001 and 0x0020 kind:459 requests are emitted fresh in
    // the exact same pinned wall-clock second `t0`.
    devices_storage(&devices.laptop)
        .delete_received_private_key_packages_from(&phone_slot_hex)
        .unwrap();
    clock.advance_secs(1);
    let t0 = clock.wall_secs();
    let reqs_before = recorded_messages_of_kind(
        &devices.laptop,
        &group_hex,
        KIND_PRIVATE_KEY_PACKAGE_REQUEST,
    )
    .len();
    devices.laptop.sibling_key_package_upkeep(&[]).await;

    let classical_need = devices_storage(&devices.laptop)
        .private_key_package_need_for_ciphersuite(&phone_slot_hex, DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .expect("0x0001 need recorded");
    let pq_need = devices_storage(&devices.laptop)
        .private_key_package_need_for_ciphersuite(&phone_slot_hex, PQ_SUITE)
        .unwrap()
        .expect("0x0020 need recorded");
    assert_eq!(
        classical_need.requested_at,
        Some(t0),
        "0x0001 kind:459 must keep exact wall-clock timestamp"
    );
    assert_eq!(
        pq_need.requested_at,
        Some(t0),
        "same-second 0x0020 kind:459 must not mutate wire created_at into the future"
    );

    let new_reqs: Vec<_> = recorded_messages_of_kind(
        &devices.laptop,
        &group_hex,
        KIND_PRIVATE_KEY_PACKAGE_REQUEST,
    )
    .into_iter()
    .skip(reqs_before)
    .collect();
    assert_eq!(new_reqs.len(), 2);
    // `suites` is a BTreeSet, so 0x0001 is emitted first and 0x0020 second.
    let (pq_ev_1, pq_msg_1) = new_reqs[1].clone();

    // Reopen laptop from disk and withdraw ONLY the 0x0020 request.
    let Devices {
        _dirs,
        relay,
        phone_app: _phone_app,
        laptop_app,
        phone: _phone,
        laptop,
        ..
    } = devices;
    drop(laptop);
    let mut laptop = laptop_app.client("alice").await.unwrap();
    laptop.device_group_work_changed = false;
    laptop.maintenance_due_dirty_from_client = false;

    laptop
        .observe_device_group_event(&GroupEvent::AppMessageInvalidated {
            group_id: group.clone(),
            message_id: pq_msg_1.clone(),
            epoch: EpochId(0),
            reason: AppMessageInvalidationReason::LosingBranch,
            decrypted_payload_ref: None,
        })
        .unwrap();
    assert!(laptop.device_group_work_changed);
    assert!(laptop.maintenance_due_dirty_from_client);
    assert_eq!(
        devices_storage(&laptop)
            .private_key_package_need_for_ciphersuite(&phone_slot_hex, PQ_SUITE)
            .unwrap()
            .unwrap()
            .requested_at,
        None,
        "withdrawing 0x0020 kind:459 must clear 0x0020 requested_at"
    );
    assert_eq!(
        devices_storage(&laptop)
            .private_key_package_need_for_ciphersuite(&phone_slot_hex, DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .requested_at,
        Some(t0),
        "withdrawing 0x0020 kind:459 must not clear same-second 0x0001 request"
    );

    // Upkeep resends ONLY 0x0020 with a fresh event id; a later stale
    // invalidation of `pq_msg_1` must not clobber the newer 0x0020 request.
    let before_retry = published_count(&relay);
    laptop.sibling_key_package_upkeep(&[]).await;
    assert_eq!(group_messages_since(&relay, before_retry), 1);
    let pq_need_after_retry = devices_storage(&laptop)
        .private_key_package_need_for_ciphersuite(&phone_slot_hex, PQ_SUITE)
        .unwrap()
        .unwrap();
    assert!(pq_need_after_retry.requested_at.is_some());
    let latest_ev =
        recorded_messages_of_kind(&laptop, &group_hex, KIND_PRIVATE_KEY_PACKAGE_REQUEST)
            .pop()
            .unwrap()
            .0;
    assert_ne!(latest_ev, pq_ev_1);

    laptop
        .observe_device_group_event(&GroupEvent::AppMessageInvalidated {
            group_id: group,
            message_id: pq_msg_1,
            epoch: EpochId(0),
            reason: AppMessageInvalidationReason::BeyondAnchor,
            decrypted_payload_ref: None,
        })
        .unwrap();
    assert_eq!(
        devices_storage(&laptop)
            .private_key_package_need_for_ciphersuite(&phone_slot_hex, PQ_SUITE)
            .unwrap()
            .unwrap()
            .requested_at,
        pq_need_after_retry.requested_at,
        "stale withdrawal of superseded 0x0020 request must not clobber newer send"
    );
}

/// mdk#5230: `private_key_package_hand_off_events` tracks exact per-batch
/// `kind:460` ownership across reopen so withdrawing or failing batch 1 clears
/// only batch 1's still-counted `hand_off_queued` marks (never uncounted refs
/// or batch 2), and delayed `failed_app_messages` settlement clears `kind:459`
/// and `kind:460` lockouts promptly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_reopen_hand_off_withdrawal_and_delayed_failure_unqueue_only_matching_batch() {
    use cgka_traits::EpochId;
    use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent};
    use cgka_traits::storage::PrivateKeyPackageStorage as _;
    use std::collections::BTreeSet;

    let (mut devices, group) = settled_linked_devices().await;
    let phone_slot = slot_of(&devices.phone);
    let phone_slot_hex = hex::encode(phone_slot);
    let group_hex = hex::encode(group.as_slice());

    // Request 30 classical KeyPackages so phone emits at least 2 distinct
    // `kind:460` batches (each capped at `MAX_HAND_OFF_KEY_PACKAGES`).
    let reqs_before = recorded_messages_of_kind(
        &devices.laptop,
        &group_hex,
        KIND_PRIVATE_KEY_PACKAGE_REQUEST,
    )
    .len();
    devices
        .laptop
        .want_private_key_packages_for_ciphersuite(&phone_slot, DEFAULT_CIPHERSUITE_ID, 30)
        .unwrap();
    devices.laptop.sibling_key_package_upkeep(&[]).await;
    let new_reqs: Vec<_> = recorded_messages_of_kind(
        &devices.laptop,
        &group_hex,
        KIND_PRIVATE_KEY_PACKAGE_REQUEST,
    )
    .into_iter()
    .skip(reqs_before)
    .collect();
    assert_eq!(new_reqs.len(), 1);
    let (req_ev_id, _) = new_reqs[0].clone();
    assert!(
        stock_need(&devices.laptop, &phone_slot)
            .unwrap()
            .requested_at
            .is_some()
    );

    let hand_offs_before = recorded_messages_of_kind(
        &devices.phone,
        &group_hex,
        KIND_PRIVATE_KEY_PACKAGE_HAND_OFF,
    )
    .len();
    deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.sibling_key_package_upkeep(&[]).await;

    let new_hand_offs: Vec<_> = recorded_messages_of_kind(
        &devices.phone,
        &group_hex,
        KIND_PRIVATE_KEY_PACKAGE_HAND_OFF,
    )
    .into_iter()
    .skip(hand_offs_before)
    .collect();
    assert!(
        new_hand_offs.len() >= 2,
        "30 KeyPackages must span at least 2 kind:460 batches, got {}",
        new_hand_offs.len()
    );
    let (batch_1_ev, batch_1_msg) = new_hand_offs[0].clone();
    let (batch_2_ev, _) = new_hand_offs[1].clone();
    let batch_1_refs: BTreeSet<Vec<u8>> = devices_storage(&devices.phone)
        .private_key_package_hand_off_refs_for_event(&group_hex, &batch_1_ev)
        .unwrap()
        .into_iter()
        .map(|r| hex::decode(r).unwrap())
        .collect();
    let batch_2_refs: BTreeSet<Vec<u8>> = devices_storage(&devices.phone)
        .private_key_package_hand_off_refs_for_event(&group_hex, &batch_2_ev)
        .unwrap()
        .into_iter()
        .map(|r| hex::decode(r).unwrap())
        .collect();
    assert!(!batch_1_refs.is_empty());
    assert!(!batch_2_refs.is_empty());
    assert!(batch_1_refs.is_disjoint(&batch_2_refs));

    // Mark one ref in batch 1 as uncounted: withdrawal must NEVER unqueue it.
    let uncounted_ref = batch_1_refs.iter().next().unwrap().clone();
    let uncounted_record = issued(&devices.phone)
        .into_iter()
        .find(|r| r.key_package_ref == uncounted_ref)
        .unwrap();
    devices
        .phone
        .engine_storage
        .put_issued_private_key_package(&IssuedPrivateKeyPackage {
            counted: false,
            ..uncounted_record
        })
        .unwrap();
    let expected_unqueued_batch_1: BTreeSet<Vec<u8>> = batch_1_refs
        .iter()
        .filter(|r| **r != uncounted_ref)
        .cloned()
        .collect();

    // Reopen phone from disk and withdraw ONLY batch 1.
    let Devices {
        _dirs,
        relay: _relay,
        phone_app,
        laptop_app: _laptop_app,
        phone,
        mut laptop,
        ..
    } = devices;
    drop(phone);
    let mut phone = phone_app.client("alice").await.unwrap();
    phone.device_group_work_changed = false;
    phone.maintenance_due_dirty_from_client = false;

    phone
        .observe_device_group_event(&GroupEvent::AppMessageInvalidated {
            group_id: group.clone(),
            message_id: batch_1_msg,
            epoch: EpochId(0),
            reason: AppMessageInvalidationReason::LosingBranch,
            decrypted_payload_ref: None,
        })
        .unwrap();
    assert!(phone.device_group_work_changed);
    assert!(phone.maintenance_due_dirty_from_client);

    let issued_after_b1 = issued(&phone);
    let unqueued_after_b1: BTreeSet<Vec<u8>> = issued_after_b1
        .iter()
        .filter(|r| !r.hand_off_queued)
        .map(|r| r.key_package_ref.clone())
        .collect();
    assert_eq!(
        unqueued_after_b1, expected_unqueued_batch_1,
        "post-reopen withdrawal of batch 1 must unqueue ONLY batch 1's counted refs"
    );
    assert!(
        issued_after_b1
            .iter()
            .find(|r| r.key_package_ref == uncounted_ref)
            .unwrap()
            .hand_off_queued,
        "uncounted KeyPackage must never be unqueued"
    );
    assert!(
        issued_after_b1
            .iter()
            .filter(|r| batch_2_refs.contains(&r.key_package_ref))
            .all(|r| r.hand_off_queued),
        "batch 2 must stay queued when only batch 1 is withdrawn"
    );

    // Mark one ref in batch 2 as uncounted too: unlike branch withdrawal,
    // delayed confirmed non-publication (`failed_app_messages`) MUST unqueue
    // EVERY still-owned ref in batch 2 (including uncounted burst packages)
    // without arming a 15 s relay-refusal retry loop, and delete the refused
    // `device_group_messages` row.
    let uncounted_batch_2_ref = batch_2_refs.iter().next().unwrap().clone();
    let uncounted_batch_2_record = issued(&phone)
        .into_iter()
        .find(|r| r.key_package_ref == uncounted_batch_2_ref)
        .unwrap();
    phone
        .engine_storage
        .put_issued_private_key_package(&IssuedPrivateKeyPackage {
            counted: false,
            ..uncounted_batch_2_record
        })
        .unwrap();

    // A stale failure replay carrying a different `message_id` must NOT touch
    // batch 2's live row or hand-off ownership.
    let stale_batch_2 = marmot_session::AccountDeviceEffects {
        failed_app_messages: vec![marmot_session::FailedApplicationMessage {
            group_id: group.clone(),
            app_event_id: batch_2_ev.clone(),
            message_id: MessageId::new(vec![0xDD; 32]),
            reason: "stale attempt mismatch".to_owned(),
        }],
        ..Default::default()
    };
    let _ = phone.observe_drained_session_events(&stale_batch_2).await;
    assert!(
        issued(&phone)
            .iter()
            .filter(|r| batch_2_refs.contains(&r.key_package_ref))
            .all(|r| r.hand_off_queued),
        "stale failure with mismatched message_id must leave live batch 2 queued"
    );

    let batch_2_msg_id = devices_storage(&phone)
        .device_group_message_info_by_event(&group_hex, &batch_2_ev)
        .unwrap()
        .and_then(|(mid, _)| mid)
        .map(|hex_id| MessageId::new(hex::decode(hex_id).unwrap()))
        .unwrap_or_else(|| MessageId::new(vec![0xBB; 32]));
    phone.device_group_work_changed = false;
    phone.maintenance_due_dirty_from_client = false;
    let failed_batch_2 = marmot_session::AccountDeviceEffects {
        failed_app_messages: vec![marmot_session::FailedApplicationMessage {
            group_id: group.clone(),
            app_event_id: batch_2_ev.clone(),
            message_id: batch_2_msg_id,
            reason: "relays refused hand-off".to_owned(),
        }],
        ..Default::default()
    };
    let _ = phone.observe_drained_session_events(&failed_batch_2).await;
    assert!(
        !phone.device_group_work_changed,
        "delayed relay refusal of kind:460 must not arm a 15 s retry loop"
    );
    assert!(
        !phone.device_group_due(&[]).unwrap().owed,
        "delayed relay refusal of kind:460 must not mark device_group_due().owed"
    );
    assert!(
        issued(&phone)
            .iter()
            .filter(|r| batch_2_refs.contains(&r.key_package_ref))
            .all(|r| !r.hand_off_queued),
        "delayed failure of batch 2 must unqueue ALL batch 2 refs, including uncounted burst packages"
    );
    assert!(
        devices_storage(&phone)
            .private_key_package_hand_off_refs_for_event(&group_hex, &batch_2_ev)
            .unwrap()
            .is_empty(),
        "delayed failure of batch 2 must clean up private_key_package_hand_off_events rows"
    );
    assert_eq!(
        devices_storage(&phone)
            .device_group_message_kind_by_event(&group_hex, &batch_2_ev)
            .unwrap(),
        None,
        "delayed failure of batch 2 must delete its device_group_messages row"
    );

    // Delayed `failed_app_messages` for kind:459 keeps `requested_at` base
    // pacing armed (avoiding a `requested_at IS NULL` 15 s `device_group_work_owed`
    // storm) and deletes its refused `device_group_messages` row.
    let req_msg_id = devices_storage(&laptop)
        .device_group_message_info_by_event(&group_hex, &req_ev_id)
        .unwrap()
        .and_then(|(mid, _)| mid)
        .map(|hex_id| MessageId::new(hex::decode(hex_id).unwrap()))
        .unwrap_or_else(|| MessageId::new(vec![0xCC; 32]));
    laptop.device_group_work_changed = false;
    laptop.maintenance_due_dirty_from_client = false;
    let failed_req = marmot_session::AccountDeviceEffects {
        failed_app_messages: vec![marmot_session::FailedApplicationMessage {
            group_id: group.clone(),
            app_event_id: req_ev_id.clone(),
            message_id: req_msg_id,
            reason: "relays refused request".to_owned(),
        }],
        ..Default::default()
    };
    let _ = laptop.observe_drained_session_events(&failed_req).await;
    assert!(
        !laptop.device_group_work_changed,
        "delayed relay refusal of kind:459 must not arm a 15 s retry loop"
    );
    assert!(
        !laptop.device_group_due(&[]).unwrap().owed,
        "delayed relay refusal of kind:459 must not mark device_group_due().owed"
    );
    assert!(
        !laptop.try_maintenance_due().unwrap().retry_while_owed,
        "delayed relay refusal of kind:459 must not set retry_while_owed"
    );
    assert!(
        devices_storage(&laptop)
            .private_key_package_need_for_ciphersuite(&phone_slot_hex, DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .requested_at
            .is_some(),
        "delayed relay refusal of kind:459 must keep base requested_at pacing armed"
    );
    assert_eq!(
        devices_storage(&laptop)
            .device_group_message_kind_by_event(&group_hex, &req_ev_id)
            .unwrap(),
        None,
        "delayed failure of kind:459 must delete its device_group_messages row"
    );

    // Immediate `NotSent` on an ordinary low-stock kind:459 (where no prior
    // `private_key_package_requests` row existed) must delete the newly created
    // row so `device_group_due().owed` and `retry_while_owed` stay false.
    devices_storage(&laptop)
        .delete_private_key_package_need_for_ciphersuite(&phone_slot_hex, DEFAULT_CIPHERSUITE_ID)
        .unwrap();
    devices_storage(&laptop)
        .delete_received_private_key_packages_from(&phone_slot_hex)
        .unwrap();
    _relay.reject_next_publish();
    laptop.device_group_work_changed = false;
    laptop.run_due_maintenance().await.unwrap();
    assert!(
        devices_storage(&laptop)
            .private_key_package_need_for_ciphersuite(&phone_slot_hex, DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .is_none(),
        "immediate NotSent on ordinary stock kind:459 must delete newly created need row"
    );
    assert!(
        !laptop.device_group_due(&[]).unwrap().owed,
        "immediate NotSent on ordinary stock kind:459 must not mark device_group_due().owed"
    );
    assert!(
        !laptop.try_maintenance_due().unwrap().retry_while_owed,
        "immediate NotSent on ordinary stock kind:459 must not set retry_while_owed"
    );
}

/// mdk#5230: a real device-group fork (`GroupStateInvalidated` for
/// `SupersededByBranchSelection`) that parks own `kind:459` and `kind:460`
/// sends in `ConvergenceDeferred` clears ONLY the losing-branch lockouts,
/// retries cleanly on the winning branch in the same pinned second, and
/// ignores delayed `BeyondAnchor` invalidations of the losing-branch sends
/// across reopen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_branch_switch_requeues_parked_key_package_request_and_hand_off() {
    use cgka_traits::EpochId;
    use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent};
    use std::collections::BTreeSet;

    let clock = ManualSessionClock::from_system_now();
    let (mut devices, group) = settled_linked_devices_with_clock(Some(clock.clone())).await;
    let laptop_slot = slot_of(&devices.laptop);
    let laptop_slot_hex = hex::encode(laptop_slot);
    let group_hex = hex::encode(group.as_slice());

    // Advance one shared epoch so the fork's source epoch keeps an anchor.
    let effects = devices
        .phone
        .runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    devices
        .phone
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    let mut phone_cursor = 0;
    let mut laptop_cursor = 0;
    converge_device_group(
        &mut devices.phone,
        &devices.relay,
        &mut phone_cursor,
        &group,
        4,
    )
    .await;
    converge_device_group(
        &mut devices.laptop,
        &devices.relay,
        &mut laptop_cursor,
        &group,
        4,
    )
    .await;

    let older_queued_refs: BTreeSet<Vec<u8>> = issued(&devices.phone)
        .into_iter()
        .filter(|r| r.counted && r.hand_off_queued)
        .map(|r| r.key_package_ref)
        .collect();
    let reqs_before =
        recorded_messages_of_kind(&devices.phone, &group_hex, KIND_PRIVATE_KEY_PACKAGE_REQUEST)
            .len();
    let hand_offs_before = recorded_messages_of_kind(
        &devices.phone,
        &group_hex,
        KIND_PRIVATE_KEY_PACKAGE_HAND_OFF,
    )
    .len();

    // Phone commits on a losing branch, issues fresh KPs for laptop, and sends
    // both a kind:459 request and a kind:460 hand-off on that losing branch.
    let effects = devices
        .phone
        .runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    devices
        .phone
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    devices
        .phone
        .want_private_key_packages_for_ciphersuite(&laptop_slot, DEFAULT_CIPHERSUITE_ID, 25)
        .unwrap();
    let issued_fresh = devices
        .phone
        .runtime
        .issue_private_key_packages_for_ciphersuite(
            &laptop_slot,
            4,
            None,
            clock.wall_secs(),
            DEFAULT_CIPHERSUITE_ID,
        )
        .unwrap();
    assert_eq!(issued_fresh, 4);
    devices.phone.sibling_key_package_upkeep(&[]).await;

    let losing_branch_refs: BTreeSet<Vec<u8>> = issued(&devices.phone)
        .into_iter()
        .filter(|r| {
            r.counted && r.hand_off_queued && !older_queued_refs.contains(&r.key_package_ref)
        })
        .map(|r| r.key_package_ref)
        .collect();
    assert_eq!(losing_branch_refs.len(), 4);
    assert!(
        devices_storage(&devices.phone)
            .private_key_package_need_for_ciphersuite(&laptop_slot_hex, DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .requested_at
            .is_some()
    );
    let lost_reqs: Vec<_> =
        recorded_messages_of_kind(&devices.phone, &group_hex, KIND_PRIVATE_KEY_PACKAGE_REQUEST)
            .into_iter()
            .skip(reqs_before)
            .collect();
    let lost_hand_offs: Vec<_> = recorded_messages_of_kind(
        &devices.phone,
        &group_hex,
        KIND_PRIVATE_KEY_PACKAGE_HAND_OFF,
    )
    .into_iter()
    .skip(hand_offs_before)
    .collect();
    assert_eq!(lost_reqs.len(), 1);
    assert_eq!(lost_hand_offs.len(), 1);

    // Laptop builds a longer rival branch from the shared epoch.
    for _ in 0..2 {
        let effects = devices
            .laptop
            .runtime
            .send(SendIntent::SelfUpdate {
                group_id: group.clone(),
            })
            .await
            .unwrap();
        devices
            .laptop
            .observe_drained_session_events(&effects)
            .await
            .unwrap();
    }

    // Phone converges onto laptop's branch: parked 459 & 460 clear cleanly
    // while older 460 batches stay queued.
    converge_device_group(
        &mut devices.phone,
        &devices.relay,
        &mut phone_cursor,
        &group,
        8,
    )
    .await;
    assert_eq!(
        devices_storage(&devices.phone)
            .private_key_package_need_for_ciphersuite(&laptop_slot_hex, DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .requested_at,
        None,
        "parked kind:459 must clear requested_at on real branch switch"
    );
    let unqueued_after_fork: BTreeSet<Vec<u8>> = issued(&devices.phone)
        .into_iter()
        .filter(|r| r.counted && !r.hand_off_queued)
        .map(|r| r.key_package_ref)
        .collect();
    assert_eq!(
        unqueued_after_fork, losing_branch_refs,
        "only the parked losing-branch kind:460 batch must unqueue"
    );

    // Retry on the winning branch in the exact same pinned wall-clock second.
    devices.phone.sibling_key_package_upkeep(&[]).await;
    let winning_req_ts = devices_storage(&devices.phone)
        .private_key_package_need_for_ciphersuite(&laptop_slot_hex, DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap()
        .requested_at
        .expect("winning-branch kind:459 armed");
    assert!(
        issued(&devices.phone)
            .iter()
            .filter(|r| r.counted)
            .all(|r| r.hand_off_queued)
    );

    // Reopen phone and deliver delayed `BeyondAnchor` invalidations for the
    // losing-branch sends: winning-branch request and hand-offs stay intact.
    let Devices {
        _dirs,
        relay: _relay,
        phone_app,
        laptop_app: _laptop_app,
        phone,
        laptop: _laptop,
        ..
    } = devices;
    drop(phone);
    let mut phone = phone_app.client("alice").await.unwrap();
    for (_, msg_id) in lost_reqs.into_iter().chain(lost_hand_offs) {
        phone
            .observe_device_group_event(&GroupEvent::AppMessageInvalidated {
                group_id: group.clone(),
                message_id: msg_id,
                epoch: EpochId(0),
                reason: AppMessageInvalidationReason::BeyondAnchor,
                decrypted_payload_ref: None,
            })
            .unwrap();
    }
    assert_eq!(
        devices_storage(&phone)
            .private_key_package_need_for_ciphersuite(&laptop_slot_hex, DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap()
            .requested_at,
        Some(winning_req_ts),
        "post-reopen delayed invalidation must not clobber winning-branch kind:459"
    );
    assert!(
        issued(&phone)
            .iter()
            .filter(|r| r.counted)
            .all(|r| r.hand_off_queued),
        "post-reopen delayed invalidation must not unqueue winning-branch kind:460"
    );
}

/// mdk#5230: an inbound `kind:459` burst received while this device's own leaf
/// is still untagged must issue nothing while untagged, persist across reopen
/// in `private_key_package_deferred_requests`, and fulfill once the device tags
/// its leaf.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_key_package_request_while_untagged_fulfills_once_tagged() {
    let (mut devices, _) = siblings_with_suites(&[DEFAULT_CIPHERSUITE_ID], 0x6a, None).await;
    let group = link_siblings(&mut devices).await;
    let group_hex = hex::encode(group.as_slice());
    let laptop_slot = slot_of(&devices.laptop);

    // Phone tags its own leaf first; laptop remains untagged.
    devices.phone.run_due_maintenance().await.unwrap();
    deliver_all(&mut devices.laptop, &devices.relay).await;
    assert!(
        devices
            .phone
            .device_group_exchange()
            .unwrap()
            .unwrap()
            .tagged
    );
    assert!(
        !devices
            .laptop
            .device_group_exchange()
            .unwrap()
            .unwrap()
            .tagged
    );

    // Phone sends a burst kind:459 (> STOCK_TARGET) to the untagged laptop.
    let burst_want = 25u32;
    devices
        .phone
        .want_private_key_packages_for_ciphersuite(&laptop_slot, DEFAULT_CIPHERSUITE_ID, burst_want)
        .unwrap();
    devices.phone.sibling_key_package_upkeep(&[]).await;
    deliver_all(&mut devices.laptop, &devices.relay).await;

    assert!(
        issued(&devices.laptop).is_empty(),
        "untagged device must not issue private KeyPackages"
    );
    assert_eq!(
        devices_storage(&devices.laptop)
            .list_deferred_private_key_package_requests(&group_hex)
            .unwrap()
            .len(),
        1
    );

    // Reopen laptop from disk while still untagged: deferred burst persists.
    let Devices {
        _dirs,
        relay,
        phone_app: _phone_app,
        laptop_app,
        mut phone,
        laptop,
        ..
    } = devices;
    drop(laptop);
    let mut laptop = laptop_app.client("alice").await.unwrap();
    assert_eq!(
        devices_storage(&laptop)
            .list_deferred_private_key_package_requests(&group_hex)
            .unwrap()
            .len(),
        1
    );

    // Laptop tags its leaf on maintenance, then upkeep fulfills the full burst.
    laptop.run_due_maintenance().await.unwrap();
    assert!(laptop.device_group_exchange().unwrap().unwrap().tagged);
    laptop.sibling_key_package_upkeep(&[]).await;
    assert!(
        devices_storage(&laptop)
            .list_deferred_private_key_package_requests(&group_hex)
            .unwrap()
            .is_empty()
    );

    deliver_all(&mut phone, &relay).await;
    assert!(
        received_in(&phone, &laptop_slot, DEFAULT_CIPHERSUITE_ID).len() >= burst_want as usize,
        "deferred burst received while untagged must be fulfilled once tagged"
    );
}

/// mdk#5230: if a larger `kind:459` burst (30) arrives before an older smaller
/// request (10) prior to upkeep, the smaller request uncounts the earlier 30
/// issued packages in `cgka-engine`, but `send_private_key_package_hand_offs`
/// must still send all unqueued packages so the requester receives its full 30
/// instead of stalling for an hour after getting only 10.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_order_key_package_requests_preserve_unsent_larger_burst() {
    let (mut devices, group) = settled_linked_devices().await;
    let phone_slot = slot_of(&devices.phone);
    let laptop_slot = slot_of(&devices.laptop);

    // Phone sends an initial 10-package request and then increases its burst
    // to 30 packages; capture the two relay events and deliver them to laptop
    // in reverse order (30 first, then 10) before laptop runs upkeep.
    let smaller = PrivateKeyPackageRequest {
        from: phone_slot,
        to: laptop_slot,
        want: 10,
        ciphersuite: DEFAULT_CIPHERSUITE_ID,
    };
    let before_smaller = published_count(&devices.relay);
    devices
        .phone
        .send_device_group_message(&group, KIND_PRIVATE_KEY_PACKAGE_REQUEST, smaller.encode())
        .await
        .unwrap();
    let smaller_event = devices
        .relay
        .published_events
        .lock()
        .unwrap()
        .get(before_smaller)
        .expect("smaller request published")
        .clone();

    let larger = PrivateKeyPackageRequest {
        from: phone_slot,
        to: laptop_slot,
        want: 30,
        ciphersuite: DEFAULT_CIPHERSUITE_ID,
    };
    let before_larger = published_count(&devices.relay);
    devices
        .phone
        .send_device_group_message(&group, KIND_PRIVATE_KEY_PACKAGE_REQUEST, larger.encode())
        .await
        .unwrap();
    let larger_event = devices
        .relay
        .published_events
        .lock()
        .unwrap()
        .get(before_larger)
        .expect("larger request published")
        .clone();

    deliver_events(&mut devices.laptop, &[larger_event, smaller_event]).await;

    // Verify the exact out-of-order state: the 10-package request uncounted
    // the 30 unsent packages from the larger request, leaving >= 30 unqueued
    // packages total across counted + uncounted rows.
    let unqueued_before_upkeep: Vec<_> = issued_in(&devices.laptop, DEFAULT_CIPHERSUITE_ID)
        .into_iter()
        .filter(|r| !r.hand_off_queued)
        .collect();
    assert!(
        unqueued_before_upkeep.iter().any(|r| !r.counted),
        "smaller out-of-order request must have uncounted the earlier unsent burst"
    );
    assert!(unqueued_before_upkeep.len() >= 30);

    // First upkeep pass encounters relay refusals for every hand-off batch:
    // definite non-publication must unqueue ALL references in those batches
    // (including the uncounted ones from the out-of-order burst) so the next
    // upkeep delivers the full >= 30 packages.
    devices
        .relay
        .reject_publishes_of_kind_as_too_large(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE);
    devices.laptop.sibling_key_package_upkeep(&[]).await;
    devices.relay.allow_all_publish_kinds();
    let unqueued_after_refusal = issued_in(&devices.laptop, DEFAULT_CIPHERSUITE_ID)
        .into_iter()
        .filter(|r| !r.hand_off_queued)
        .count();
    assert!(
        unqueued_after_refusal >= 30,
        "confirmed non-publication must unqueue even uncounted burst refs (got {unqueued_after_refusal})"
    );

    devices.laptop.sibling_key_package_upkeep(&[]).await;
    deliver_all(&mut devices.phone, &devices.relay).await;
    assert!(
        received_in(&devices.phone, &laptop_slot, DEFAULT_CIPHERSUITE_ID).len() >= 30,
        "out-of-order smaller request must not drop unsent packages from the larger burst"
    );
}

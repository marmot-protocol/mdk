//! New sign-ins (mdk#2628 item 3.2): a device checks its account's
//! KeyPackage slots, tells a device that was here before it from a new
//! sign-in, and records rejections in the device group's roster, or here
//! until it has one.

use std::collections::{BTreeMap, BTreeSet};

use super::canonical_membership::{deliver_events, deliver_new, published_primary_key_package};
use super::*;
use crate::client::sign_ins::{SlotOutcome, SlotReadEnd};
use crate::{
    CompromiseWarningReason, ConfirmedDeviceLink, SignInResponse, UnrecognizedSignIn,
    UnrecognizedSignInState,
};
use cgka_traits::app_components::{
    AppComponentData, DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1, DeviceRosterOperationV1,
    DeviceRosterUpdateV1, DeviceRosterV1, RejectedSlotReasonV1, RejectedSlotV1,
    decode_device_roster_v1, encode_device_roster_update_v1,
};
use cgka_traits::engine::SendIntent;
use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
use storage_sqlite::SignInAnswer;

fn sign_in_app_at(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    device_groups: bool,
) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_dev_maintenance_timing(marmot_session::MaintenanceTiming::immediate())
            .with_device_groups(device_groups),
    )
    .with_test_relay_client(relay)
}

/// Alice's account on `N` devices sharing one relay. A device signs in,
/// and publishes its KeyPackage, only when a test opens it.
pub(super) struct Account {
    _dirs: Vec<tempfile::TempDir>,
    pub(super) alice_id: String,
    keys: Keys,
    pub(super) relay: Arc<ScriptedPushRelayClient>,
    pub(super) apps: Vec<MarmotApp>,
}

impl Account {
    pub(super) fn new(devices: usize, device_groups: bool) -> Self {
        let dirs: Vec<_> = (0..devices).map(|_| tempfile::tempdir().unwrap()).collect();
        let home = AccountHome::open(dirs[0].path());
        let alice_id = home.create_account("alice").unwrap().account_id_hex;
        let keys = home.load_signing_keys("alice").unwrap();
        for dir in &dirs[1..] {
            AccountHome::open(dir.path())
                .import_account("alice", &keys.secret_key().to_secret_hex())
                .unwrap();
        }
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let apps = dirs
            .iter()
            .map(|dir| sign_in_app_at(dir, relay.clone(), device_groups))
            .collect();
        Self {
            _dirs: dirs,
            alice_id,
            keys,
            relay,
            apps,
        }
    }

    /// Give device `index` the account's post-quantum key, as linking it
    /// would, so peers' pins (mdk#4157) take its KeyPackages. Call before
    /// opening it.
    pub(super) fn share_pq_key(&self, index: usize) {
        crate::tests::share_account_pq_key(
            &AccountHome::open(self._dirs[0].path()),
            &AccountHome::open(self._dirs[index].path()),
            "alice",
        );
    }

    /// Sign in on device `index`.
    pub(super) async fn open(&self, index: usize) -> AppClient {
        let app = &self.apps[index];
        remember_test_member_inbox(app, &self.alice_id, "wss://relay.example");
        app.client("alice").await.unwrap()
    }
}

pub(super) fn own_slot(client: &AppClient) -> String {
    client
        .app
        .account_storage("alice")
        .unwrap()
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap()
        .stable_slot_id
}

/// Every slot `client` has published in: its primary slot and, on the
/// shipped default, the post-quantum slot derived from it.
pub(super) fn own_slots(client: &AppClient) -> BTreeSet<String> {
    let storage = client.app.account_storage("alice").unwrap();
    client
        .runtime
        .supported_ciphersuite_ids()
        .into_iter()
        .filter_map(|suite| storage.key_package_lifecycle(suite).unwrap())
        .filter(|lifecycle| lifecycle.authored_event_id.is_some())
        .map(|lifecycle| lifecycle.stable_slot_id)
        .collect()
}

/// The link `creator` confirms for `key_package`, naming device group
/// `group`, whose Welcome comes from `creator`'s leaf in the KeyPackage's
/// suite.
pub(super) fn link_for(
    key_package: &cgka_traits::KeyPackage,
    group: u8,
    creator: &AppClient,
) -> ConfirmedDeviceLink {
    let suite = marmot_session::key_package_metadata(key_package)
        .unwrap()
        .ciphersuite;
    ConfirmedDeviceLink {
        key_package_event_id_hex: hex::encode(
            key_package.source.as_ref().unwrap().event_id.as_slice(),
        ),
        key_package_ref_hex: key_package_ref(key_package),
        device_group_id: GroupId::new(vec![group; 16]),
        welcome_sender_key: creator
            .runtime
            .own_signature_key_for_ciphersuite(suite)
            .unwrap(),
    }
}

/// `client`'s published KeyPackage in the strongest suite it supports,
/// `0x0020` on the shipped default: the one it links with (mdk#4237) and
/// the one an inviter on the same suites takes.
pub(super) fn founding_suite_key_package(client: &AppClient) -> cgka_traits::KeyPackage {
    let suite = crate::client::device_group::device_group_founding_ciphersuite(
        &client.app.inner.config.supported_ciphersuites,
    );
    let lifecycle = client
        .app
        .account_storage(&client.state.label)
        .unwrap()
        .key_package_lifecycle(suite)
        .unwrap()
        .expect("the linking suite's KeyPackage was published");
    let mut key_package = lifecycle.current_key_package.unwrap();
    key_package.source = Some(cgka_traits::engine::KeyPackageSource {
        event_id: lifecycle.authored_event_id.unwrap(),
    });
    key_package
}

fn key_package_ref(key_package: &cgka_traits::KeyPackage) -> String {
    marmot_session::key_package_metadata(key_package)
        .unwrap()
        .key_package_ref_hex
}

pub(super) fn roster(client: &AppClient, group: &GroupId) -> DeviceRosterV1 {
    decode_device_roster_v1(
        &client
            .runtime
            .app_component(group, DEVICE_ROSTER_COMPONENT_ID)
            .unwrap()
            .unwrap(),
    )
    .unwrap()
}

/// One roster commit by `client` in `group`, standing in for another
/// device's change of the roster or a link.
pub(super) async fn commit_roster(
    client: &mut AppClient,
    group: &GroupId,
    operations: Vec<DeviceRosterOperationV1>,
) {
    let update =
        encode_device_roster_update_v1(&DeviceRosterUpdateV1::new(operations).unwrap()).unwrap();
    let effects = client
        .runtime
        .send(SendIntent::UpdateAppComponents {
            group_id: group.clone(),
            updates: vec![AppComponentData {
                component_id: DEVICE_ROSTER_COMPONENT_ID,
                data: update,
            }],
        })
        .await
        .unwrap();
    client
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
}

fn listed(client: &mut AppClient) -> Vec<(String, bool, UnrecognizedSignInState)> {
    client
        .unrecognized_sign_ins()
        .unwrap()
        .into_iter()
        .map(|sign_in| {
            (
                sign_in.slot_id_hex,
                sign_in.before_this_device,
                sign_in.state,
            )
        })
        .collect()
}

/// Each device's first check takes its baseline. The laptop, signing in
/// after the phone, sees the phone as a device that was here before it; the
/// phone sees the laptop as a new sign-in. Neither lists itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_here_first_and_a_new_sign_in_are_told_apart() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(
        report.slots.into_iter().collect::<BTreeMap<_, _>>(),
        own_slots(&phone)
            .into_iter()
            .map(|slot| (slot, SlotOutcome::OwnSlot))
            .collect()
    );
    assert!(report.complete);
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());

    let mut laptop = account.open(1).await;
    let laptop_key_package = published_primary_key_package(&mut laptop, relay).await;
    let report = laptop.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&own_slot(&laptop)], SlotOutcome::OwnSlot);
    assert_eq!(
        listed(&mut laptop),
        [(own_slot(&phone), true, UnrecognizedSignInState::Prompt)]
    );

    phone.check_sign_ins().await.unwrap();
    let sign_ins = phone.unrecognized_sign_ins().unwrap();
    let [
        UnrecognizedSignIn {
            slot_id_hex,
            before_this_device: false,
            signed_in: true,
            state: UnrecognizedSignInState::Prompt,
            appeared_at,
            last_seen_at,
            ..
        },
    ] = sign_ins.as_slice()
    else {
        panic!("{sign_ins:?}");
    };
    assert_eq!(*slot_id_hex, own_slot(&laptop));
    assert!(appeared_at <= last_seen_at);
    // The prompt names the KeyPackage the slot published.
    let record = phone
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sign_in(slot_id_hex)
        .unwrap()
        .unwrap();
    assert_eq!(
        record.key_package_ref_hex,
        key_package_ref(&laptop_key_package)
    );

    // Not now keeps it listed, with no prompt.
    phone
        .answer_sign_in(slot_id_hex, SignInResponse::NotNow)
        .await
        .unwrap();
    assert_eq!(
        listed(&mut phone),
        [(own_slot(&laptop), false, UnrecognizedSignInState::NotNow)]
    );
    let result = phone
        .answer_sign_in(slot_id_hex, SignInResponse::Dismiss)
        .await;
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("sign_in_unanswered"))
        ),
        "{result:?}"
    );
}

/// Only a fresh, valid KeyPackage under the account's key is a sign-in. A
/// malformed publication in a new slot, or one another key signed, never
/// prompts, whatever its client tag says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_valid_key_package_is_a_sign_in() {
    let account = Account::new(1, true);
    let (keys, relay) = (&account.keys, &account.relay);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    phone.check_sign_ins().await.unwrap();
    let publish = |keys: &Keys, slot: &str, content: &str, created_at: u64| {
        let event = EventBuilder::new(Kind::Custom(30443), content)
            .tags([
                Tag::parse(["d", slot]).unwrap(),
                Tag::parse(["client", "Totally Legit"]).unwrap(),
                Tag::parse(["mls_protocol_version", "1.0"]).unwrap(),
                Tag::parse(["i", &"ab".repeat(32)]).unwrap(),
            ])
            .custom_created_at(Timestamp::from_secs(created_at))
            .finalize(keys)
            .unwrap();
        relay
            .published_events
            .lock()
            .unwrap()
            .push(NostrTransportEvent::from_nostr_event(&event).unwrap());
    };
    publish(
        keys,
        &"11".repeat(32),
        "bm90IGEga2V5IHBhY2thZ2U=",
        unix_now_seconds(),
    );
    publish(
        &Keys::generate(),
        &"22".repeat(32),
        "bm90IGEga2V5IHBhY2thZ2U=",
        unix_now_seconds(),
    );
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots.len(), own_slots(&phone).len(), "{report:?}");
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
}

/// Whoever holds the account key can publish a copy of this device's
/// KeyPackage in any slot. Each copy is a sign-in, whatever its `d` looks
/// like, and rejecting one never rejects this device's slot or KeyPackage:
/// another spelling of the slot, or a `d` the roster cannot name, stays
/// rejected here only, and a copy in a new slot rejects that slot alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_of_this_devices_key_package_never_rejects_it() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    phone.check_sign_ins().await.unwrap();
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    let phone_slot = own_slot(&phone);
    let original = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|event| event.kind == 30443 && event.tag_value("d") == Some(phone_slot.as_str()))
        .unwrap()
        .clone();
    let copy_into = |slot: &str| {
        let mut tags = original.tags.clone();
        tags.iter_mut().find(|tag| tag[0] == "d").unwrap()[1] = slot.into();
        let copy = NostrTransportEvent::new_unsigned_at(
            original.pubkey.clone(),
            original.kind,
            tags,
            original.content.clone(),
            unix_now_seconds(),
        );
        relay.published_events.lock().unwrap().push(copy);
    };
    let aliases = [phone_slot.to_uppercase(), "not-a-slot".to_owned()];
    for alias in &aliases {
        copy_into(alias);
    }
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&phone_slot], SlotOutcome::OwnSlot);
    for alias in &aliases {
        assert_eq!(report.slots[alias], SlotOutcome::Unrecognized);
        phone
            .answer_sign_in(alias, SignInResponse::Reject)
            .await
            .unwrap();
    }

    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link).await.unwrap();
    let founded = roster(&phone, &group);
    assert!(founded.rejected_slots.is_empty(), "{founded:?}");
    let mut cursor = 0;
    deliver_new(&mut laptop, relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    phone.commit_sign_in_rejections().await.unwrap();
    assert!(roster(&phone, &group).rejected_slots.is_empty());

    let new_slot = "c0".repeat(32);
    copy_into(&new_slot);
    phone.check_sign_ins().await.unwrap();
    phone
        .answer_sign_in(&new_slot, SignInResponse::Reject)
        .await
        .unwrap();
    let roster = roster(&phone, &group);
    assert_eq!(
        roster
            .rejected_slots
            .keys()
            .map(hex::encode)
            .collect::<Vec<_>>(),
        [new_slot]
    );
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&phone_slot], SlotOutcome::OwnSlot);
}

/// Someone holding the account key copies a real device's KeyPackage into a
/// new slot. Rejecting that slot leaves the real device a sign-in, and the
/// founding roster rejects the slot only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_of_another_devices_key_package_rejects_only_its_slot() {
    let account = Account::new(3, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    phone.check_sign_ins().await.unwrap();
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    let mut tablet = account.open(2).await;
    published_primary_key_package(&mut tablet, relay).await;
    let tablet_slot = own_slot(&tablet);
    let original = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|event| event.kind == 30443 && event.tag_value("d") == Some(tablet_slot.as_str()))
        .unwrap()
        .clone();
    let copy_slot = "c1".repeat(32);
    let mut tags = original.tags.clone();
    tags.iter_mut().find(|tag| tag[0] == "d").unwrap()[1] = copy_slot.clone();
    relay
        .published_events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::new_unsigned_at(
            original.pubkey.clone(),
            original.kind,
            tags,
            original.content.clone(),
            unix_now_seconds(),
        ));

    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&tablet_slot], SlotOutcome::Unrecognized);
    assert_eq!(report.slots[&copy_slot], SlotOutcome::Unrecognized);
    phone
        .answer_sign_in(&copy_slot, SignInResponse::Reject)
        .await
        .unwrap();
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&copy_slot], SlotOutcome::Rejected);
    assert_eq!(report.slots[&tablet_slot], SlotOutcome::Unrecognized);

    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    let group = phone.dev_create_device_group(link).await.unwrap();
    let founded = roster(&phone, &group);
    assert_eq!(
        founded
            .rejected_slots
            .keys()
            .map(hex::encode)
            .collect::<Vec<_>>(),
        [copy_slot]
    );
    assert!(
        listed(&mut phone)
            .iter()
            .any(|(slot, _, _)| *slot == tablet_slot)
    );
}

/// A sign-in whose slot a complete read finds empty stays listed, marked as
/// no longer signed in, and can still be rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_that_signs_out_stays_listed() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    phone.check_sign_ins().await.unwrap();
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    phone.check_sign_ins().await.unwrap();
    let slot = own_slot(&laptop);
    // The laptop signs out: its slot's deletion request, signed as a relay
    // holds it (the scripted relay keeps what it is handed unsigned).
    let deletion = EventBuilder::new(Kind::Custom(5), "")
        .tags([
            Tag::parse(["a", &format!("30443:{}:{slot}", account.alice_id)]).unwrap(),
            Tag::parse(["k", "30443"]).unwrap(),
        ])
        .custom_created_at(Timestamp::from_secs(unix_now_seconds()))
        .finalize(&account.keys)
        .unwrap();
    relay
        .published_events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::from_nostr_event(&deletion).unwrap());

    phone.check_sign_ins().await.unwrap();
    let sign_ins = phone.unrecognized_sign_ins().unwrap();
    assert_eq!(sign_ins.len(), 1);
    assert_eq!(sign_ins[0].slot_id_hex, slot);
    assert!(!sign_ins[0].signed_in);
    assert_eq!(sign_ins[0].state, UnrecognizedSignInState::Prompt);
    phone
        .answer_sign_in(&slot, SignInResponse::Reject)
        .await
        .unwrap();
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
}

/// A listed sign-in whose publication is still valid but no longer fresh is
/// still signed in: it has not signed out, it just has not been opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_that_goes_stale_stays_signed_in() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    phone.check_sign_ins().await.unwrap();
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    phone.check_sign_ins().await.unwrap();
    let slot = own_slot(&laptop);
    // Every publication in the laptop's slot ages past freshness, signed as
    // a relay holds it.
    let stale_at = unix_now_seconds() - nostr_directory::KEY_PACKAGE_FRESHNESS.as_secs() - 60;
    let mut aged = 0;
    for event in relay
        .published_events
        .lock()
        .unwrap()
        .iter_mut()
        .filter(|event| {
            event.kind == 30443
                && event
                    .tags
                    .iter()
                    .any(|tag| tag.len() >= 2 && tag[0] == "d" && tag[1] == slot)
        })
    {
        let stale = EventBuilder::new(Kind::Custom(30443), event.content.clone())
            .tags(
                event
                    .tags
                    .iter()
                    .map(|tag| Tag::parse(tag.clone()).unwrap()),
            )
            .custom_created_at(Timestamp::from_secs(stale_at))
            .finalize(&account.keys)
            .unwrap();
        *event = NostrTransportEvent::from_nostr_event(&stale).unwrap();
        aged += 1;
    }
    assert!(aged > 0);

    let report = phone.check_sign_ins().await.unwrap();
    assert!(report.complete);
    let sign_ins = phone.unrecognized_sign_ins().unwrap();
    assert_eq!(sign_ins.len(), 1);
    assert_eq!(sign_ins[0].slot_id_hex, slot);
    assert!(sign_ins[0].signed_in);
}

/// An account that lists no relays has its KeyPackages read from the
/// configured directory relays, and that read is never complete: they need
/// not be where its KeyPackages are, so it signs no sign-in out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_of_relays_the_account_does_not_list_is_never_complete() {
    let account = Account::new(1, true);
    let app = &account.apps[0];
    assert!(
        !app.read_account_key_package_slots("alice", None)
            .await
            .unwrap()
            .complete
    );
    let mut relay_lists = AccountRelayListStatus::empty();
    relay_lists.nip65.created_at = 1;
    relay_lists.nip65.relays = vec!["wss://relay.example".to_owned()];
    relay_lists.refresh();
    app.directory()
        .remember_directory_relay_lists(&account.alice_id, &relay_lists)
        .unwrap();
    assert!(
        app.read_account_key_package_slots("alice", None)
            .await
            .unwrap()
            .complete
    );
}

/// A device with no device group keeps its rejection and never prompts about
/// that slot again. When it creates a device group, the founding roster
/// carries the rejection, and nothing is left to commit. A rejection of the
/// slot it links ends instead: the user confirmed that link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejection_before_any_device_group_founds_the_roster() {
    let account = Account::new(3, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    phone.check_sign_ins().await.unwrap();
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    let mut tablet = account.open(2).await;
    published_primary_key_package(&mut tablet, relay).await;
    phone.check_sign_ins().await.unwrap();
    let tablet_slot = own_slot(&tablet);
    phone
        .answer_sign_in(&tablet_slot, SignInResponse::Reject)
        .await
        .unwrap();
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    assert!(
        storage
            .sign_in(&tablet_slot)
            .unwrap()
            .unwrap()
            .roster_pending
    );
    assert_eq!(
        listed(&mut phone),
        [(own_slot(&laptop), false, UnrecognizedSignInState::Prompt)]
    );
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&tablet_slot], SlotOutcome::Rejected);
    let laptop_slot = own_slot(&laptop);
    phone
        .answer_sign_in(&laptop_slot, SignInResponse::Reject)
        .await
        .unwrap();
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());

    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    let group = phone.dev_create_device_group(link).await.unwrap();
    let roster = roster(&phone, &group);
    let tablet_slot_id: [u8; 32] = hex::decode(&tablet_slot).unwrap().try_into().unwrap();
    assert_eq!(
        roster.rejected_slots[&tablet_slot_id].reason,
        RejectedSlotReasonV1::NotMe
    );
    assert_eq!(roster.rejected_slots.len(), 1);
    assert_eq!(roster.devices.len(), 2);

    let before = relay.published_events.lock().unwrap().len();
    phone.commit_sign_in_rejections().await.unwrap();
    assert_eq!(relay.published_events.lock().unwrap().len(), before);
    let tablet_record = storage.sign_in(&tablet_slot).unwrap().unwrap();
    assert_eq!(tablet_record.answer, SignInAnswer::Rejected);
    assert!(!tablet_record.roster_pending);
    let laptop_record = storage.sign_in(&laptop_slot).unwrap().unwrap();
    assert_eq!(laptop_record.answer, SignInAnswer::Dismissed);
    assert!(!laptop_record.roster_pending);
    // The laptop it linked is a roster device now, and leaves the list.
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&laptop_slot], SlotOutcome::KnownDevice);
}

/// Rejecting a sign-in in a device group is one roster commit. A sibling
/// whose prompt waited for it says it was rejected elsewhere until
/// dismissed, and prompts about it again only while the roster has lost it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejection_in_the_device_group_reaches_every_sibling() {
    let account = Account::new(3, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    phone.check_sign_ins().await.unwrap();
    laptop.check_sign_ins().await.unwrap();
    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link).await.unwrap();
    let mut cursor = 0;
    deliver_new(&mut laptop, relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(laptop.trusted_device_group().unwrap(), Some(group.clone()));
    // Each knows the other from the roster now.
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
    assert!(laptop.unrecognized_sign_ins().unwrap().is_empty());

    let mut tablet = account.open(2).await;
    published_primary_key_package(&mut tablet, relay).await;
    let tablet_slot = own_slot(&tablet);
    for client in [&mut phone, &mut laptop] {
        client.check_sign_ins().await.unwrap();
        assert_eq!(
            listed(client),
            [(tablet_slot.clone(), false, UnrecognizedSignInState::Prompt)]
        );
    }

    let before = relay.published_events.lock().unwrap().len();
    phone
        .answer_sign_in(&tablet_slot, SignInResponse::Reject)
        .await
        .unwrap();
    assert!(relay.published_events.lock().unwrap().len() > before);
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
    let tablet_slot_id: [u8; 32] = hex::decode(&tablet_slot).unwrap().try_into().unwrap();
    assert!(
        roster(&phone, &group)
            .rejected_slots
            .contains_key(&tablet_slot_id)
    );
    phone.commit_sign_in_rejections().await.unwrap();
    assert!(
        !account.apps[0]
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sign_in(&tablet_slot)
            .unwrap()
            .unwrap()
            .roster_pending
    );

    // The phone's roster commit is what tells the laptop's host to re-read.
    laptop.take_unrecognized_sign_ins_changed();
    deliver_new(&mut laptop, relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert!(laptop.take_unrecognized_sign_ins_changed());
    assert_eq!(
        listed(&mut laptop),
        [(
            tablet_slot.clone(),
            false,
            UnrecognizedSignInState::RejectedElsewhere
        )]
    );
    let result = laptop
        .answer_sign_in(&tablet_slot, SignInResponse::Reject)
        .await;
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("sign_in_answered_elsewhere"))
        ),
        "{result:?}"
    );
    laptop
        .answer_sign_in(&tablet_slot, SignInResponse::Dismiss)
        .await
        .unwrap();
    assert!(laptop.unrecognized_sign_ins().unwrap().is_empty());
    let report = laptop.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&tablet_slot], SlotOutcome::Rejected);

    // The roster loses the rejection: the laptop has none of its own, so it
    // asks again, until the phone, which keeps its rejection, restores it.
    commit_roster(
        &mut laptop,
        &group,
        vec![DeviceRosterOperationV1::RemoveRejectedSlot(tablet_slot_id)],
    )
    .await;
    assert_eq!(
        listed(&mut laptop),
        [(tablet_slot.clone(), false, UnrecognizedSignInState::Prompt)]
    );
    laptop
        .answer_sign_in(&tablet_slot, SignInResponse::NotNow)
        .await
        .unwrap();
    let mut phone_cursor = 0;
    deliver_new(&mut phone, relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    phone.commit_sign_in_rejections().await.unwrap();
    assert!(
        roster(&phone, &group)
            .rejected_slots
            .contains_key(&tablet_slot_id)
    );
    deliver_new(&mut laptop, relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert!(laptop.unrecognized_sign_ins().unwrap().is_empty());
}

/// A rejection the roster loses after this device settled it is committed
/// again by this device, with no report that a commit of its own lost. Here
/// another device's roster update removes it, as a winning branch that lacks
/// it would.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejection_the_roster_loses_is_committed_again() {
    let account = Account::new(3, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    phone.check_sign_ins().await.unwrap();
    laptop.check_sign_ins().await.unwrap();
    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link).await.unwrap();
    let (mut phone_cursor, mut laptop_cursor) = (0, 0);
    deliver_new(&mut laptop, relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(laptop.trusted_device_group().unwrap(), Some(group.clone()));

    let mut tablet = account.open(2).await;
    published_primary_key_package(&mut tablet, relay).await;
    let tablet_slot = own_slot(&tablet);
    let tablet_slot_id: [u8; 32] = hex::decode(&tablet_slot).unwrap().try_into().unwrap();
    phone.check_sign_ins().await.unwrap();
    phone
        .answer_sign_in(&tablet_slot, SignInResponse::Reject)
        .await
        .unwrap();
    phone.commit_sign_in_rejections().await.unwrap();
    let pending = || {
        account.apps[0]
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sign_in(&tablet_slot)
            .unwrap()
            .unwrap()
            .roster_pending
    };
    assert!(!pending());
    deliver_new(&mut laptop, relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();
    let holds_it = |client: &AppClient| {
        roster(client, &group)
            .rejected_slots
            .contains_key(&tablet_slot_id)
    };
    assert!(holds_it(&laptop));

    commit_roster(
        &mut laptop,
        &group,
        vec![DeviceRosterOperationV1::RemoveRejectedSlot(tablet_slot_id)],
    )
    .await;
    deliver_new(&mut phone, relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    assert!(!holds_it(&phone));
    assert!(pending());
    phone.commit_sign_in_rejections().await.unwrap();
    assert!(holds_it(&phone));
    deliver_new(&mut laptop, relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();
    assert!(holds_it(&laptop));
}

/// A link of a slot this device rejected ends the rejection as soon as this
/// device sees it, not at its next pass. When the link is gone again before
/// that pass, as branch selection can drop it, the device asks about the
/// slot again and commits nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_dropped_before_the_next_pass_asks_again() {
    let account = Account::new(3, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    phone.check_sign_ins().await.unwrap();
    laptop.check_sign_ins().await.unwrap();
    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link).await.unwrap();
    let (mut phone_cursor, mut laptop_cursor) = (0, 0);
    deliver_new(&mut laptop, relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(laptop.trusted_device_group().unwrap(), Some(group.clone()));

    let mut tablet = account.open(2).await;
    published_primary_key_package(&mut tablet, relay).await;
    // The tablet links with its KeyPackage in the device group's suite.
    let tablet_key_package = founding_suite_key_package(&tablet);
    let tablet_slot = own_slot(&tablet);
    let tablet_slot_id: [u8; 32] = hex::decode(&tablet_slot).unwrap().try_into().unwrap();
    phone.check_sign_ins().await.unwrap();
    phone
        .answer_sign_in(&tablet_slot, SignInResponse::Reject)
        .await
        .unwrap();
    phone.commit_sign_in_rejections().await.unwrap();
    deliver_new(&mut laptop, relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();

    // The laptop links the tablet, and the link is gone again.
    commit_roster(
        &mut laptop,
        &group,
        vec![DeviceRosterOperationV1::RemoveRejectedSlot(tablet_slot_id)],
    )
    .await;
    let metadata = marmot_session::key_package_metadata(&tablet_key_package).unwrap();
    let effects = laptop
        .runtime
        .send(SendIntent::LinkDevice {
            group_id: group.clone(),
            key_package: tablet_key_package,
            roster_update: encode_device_roster_update_v1(
                &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
                    tablet_slot_id,
                    DeviceEntryV1 {
                        announced_key_package: Some(
                            hex::decode(&metadata.key_package_ref_hex).unwrap(),
                        ),
                        tag_signature_key: Some(metadata.leaf_signature_key.clone()),
                        ..DeviceEntryV1::default()
                    },
                )])
                .unwrap(),
            )
            .unwrap(),
            deliver_until: cgka_traits::Timestamp(u64::MAX),
        })
        .await
        .unwrap();
    laptop
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    laptop
        .unlink_device_from_group(
            &group,
            metadata.leaf_signature_key,
            vec![DeviceRosterOperationV1::RemoveDevice(tablet_slot_id)],
        )
        .await
        .unwrap();
    deliver_new(&mut phone, relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    let record = account.apps[0]
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sign_in(&tablet_slot)
        .unwrap()
        .unwrap();
    assert_eq!(record.answer, SignInAnswer::Dismissed);
    assert!(!record.roster_pending);
    assert_eq!(
        listed(&mut phone),
        [(tablet_slot.clone(), false, UnrecognizedSignInState::Prompt)]
    );
    let before = relay.published_events.lock().unwrap().len();
    phone.commit_sign_in_rejections().await.unwrap();
    assert_eq!(relay.published_events.lock().unwrap().len(), before);
    let roster = roster(&phone, &group);
    assert!(!roster.devices.contains_key(&tablet_slot_id));
    assert!(!roster.rejected_slots.contains_key(&tablet_slot_id));
}

/// Two devices reject different sign-ins at once. Convergence keeps one of
/// the two roster updates; the device whose update lost commits its
/// rejection again, so both reach the roster.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejections_made_at_once_both_reach_the_roster() {
    let account = Account::new(4, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    phone.check_sign_ins().await.unwrap();
    laptop.check_sign_ins().await.unwrap();
    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link).await.unwrap();
    let (mut phone_cursor, mut laptop_cursor) = (0, 0);
    deliver_new(&mut laptop, relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(laptop.trusted_device_group().unwrap(), Some(group.clone()));

    let mut tablet = account.open(2).await;
    published_primary_key_package(&mut tablet, relay).await;
    let mut tv = account.open(3).await;
    published_primary_key_package(&mut tv, relay).await;
    let (tablet_slot, tv_slot) = (own_slot(&tablet), own_slot(&tv));
    phone.check_sign_ins().await.unwrap();
    laptop.check_sign_ins().await.unwrap();
    phone
        .answer_sign_in(&tablet_slot, SignInResponse::Reject)
        .await
        .unwrap();
    laptop
        .answer_sign_in(&tv_slot, SignInResponse::Reject)
        .await
        .unwrap();
    // Each sees its own rejection in its roster and settles it.
    phone.commit_sign_in_rejections().await.unwrap();
    laptop.commit_sign_in_rejections().await.unwrap();

    let both = BTreeSet::from([tablet_slot, tv_slot]);
    let rejected = |client: &AppClient| {
        roster(client, &group)
            .rejected_slots
            .keys()
            .map(hex::encode)
            .collect::<BTreeSet<_>>()
    };
    for _ in 0..5 {
        deliver_new(&mut phone, relay, &mut phone_cursor).await;
        phone.sync().await.unwrap();
        deliver_new(&mut laptop, relay, &mut laptop_cursor).await;
        laptop.sync().await.unwrap();
        if rejected(&phone) == both && rejected(&laptop) == both {
            return;
        }
        phone.commit_sign_in_rejections().await.unwrap();
        laptop.commit_sign_in_rejections().await.unwrap();
    }
    panic!(
        "phone {:?}, laptop {:?}",
        rejected(&phone),
        rejected(&laptop)
    );
}

/// The runtime's rejected-slot write records only slots the merged roster has
/// no entry for: a device's slot and a `removed` record stay as they are. A
/// held device group takes nothing, and a write with nothing left to record
/// sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_slot_write_never_replaces_a_roster_entry() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link).await.unwrap();
    let mut laptop_cursor = 0;
    deliver_new(&mut laptop, relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();

    let now = unix_now_seconds();
    let laptop_slot: [u8; 32] = hex::decode(own_slot(&laptop)).unwrap().try_into().unwrap();
    let (removed, fresh) = ([7; 32], [9; 32]);
    let removed_record = RejectedSlotV1 {
        reason: RejectedSlotReasonV1::Removed,
        rejected_at: now,
        tag_signature_key: None,
    };
    let mut phone_cursor = relay.published_events.lock().unwrap().len();
    commit_roster(
        &mut laptop,
        &group,
        vec![DeviceRosterOperationV1::SetRejectedSlot(
            removed,
            removed_record.clone(),
        )],
    )
    .await;
    deliver_new(&mut phone, relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();

    let not_me = RejectedSlotV1 {
        reason: RejectedSlotReasonV1::NotMe,
        rejected_at: now,
        tag_signature_key: None,
    };
    let context = || AppClient::local_human_action_context("reject_sign_in", vec![], vec![], None);
    let before = relay.published_events.lock().unwrap().len();
    phone
        .runtime
        .reject_device_slots(
            &group,
            std::slice::from_ref(&group),
            vec![(fresh, not_me.clone())],
            context(),
        )
        .await
        .unwrap();
    assert_eq!(relay.published_events.lock().unwrap().len(), before);

    let effects = phone
        .runtime
        .reject_device_slots(
            &group,
            &[],
            vec![
                (laptop_slot, not_me.clone()),
                (removed, not_me.clone()),
                (fresh, not_me.clone()),
            ],
            context(),
        )
        .await
        .unwrap();
    phone
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    let held = roster(&phone, &group);
    assert!(held.devices.contains_key(&laptop_slot));
    assert!(!held.rejected_slots.contains_key(&laptop_slot));
    assert_eq!(held.rejected_slots[&removed], removed_record);
    assert_eq!(held.rejected_slots[&fresh], not_me);

    let before = relay.published_events.lock().unwrap().len();
    phone
        .runtime
        .reject_device_slots(&group, &[], vec![(fresh, not_me)], context())
        .await
        .unwrap();
    assert_eq!(relay.published_events.lock().unwrap().len(), before);
}

/// A roster update of this device's that loses to another branch tells the
/// host to re-read its devices and sign-ins, which now read the winner's
/// roster. One in a chat does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superseded_roster_update_tells_the_host_sign_ins_changed() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    let group = phone.dev_create_device_group(link).await.unwrap();
    let chat = phone
        .create_group("chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");

    let superseded = |group_id: &GroupId| {
        let mut effects = marmot_session::AccountDeviceEffects::default();
        effects
            .superseded_intents
            .push(cgka_traits::engine::SupersededIntentReport {
                group_id: group_id.clone(),
                commit_id: cgka_traits::MessageId::new(group_id.as_slice().to_vec()),
                kind: cgka_traits::engine::SupersededIntentKind::AppComponents,
                outcome: cgka_traits::engine::SupersededIntentOutcome::Conflict,
                reason: "test",
            });
        effects
    };
    phone.take_unrecognized_sign_ins_changed();
    phone.take_linked_devices_changed();
    phone.note_superseded_intent_reports(&superseded(&chat));
    assert!(!phone.take_unrecognized_sign_ins_changed());
    assert!(!phone.take_linked_devices_changed());

    phone.note_superseded_intent_reports(&superseded(&group));
    assert!(phone.take_unrecognized_sign_ins_changed());
    assert!(phone.take_linked_devices_changed());
}

/// A live KeyPackage of the account brings the next check forward to a
/// minute after the last one, instead of six hours.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_key_package_brings_the_check_forward() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    phone.drive_sign_ins().await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    // Not due yet.
    phone.drive_sign_ins().await;
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());

    nostr_directory::DirectoryResources::account_key_package_published(
        &account.apps[0],
        &account.alice_id,
    );
    // Due a minute after the last check: pretend that minute passed.
    phone.sign_in_schedule.last = Some(
        tokio::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(61))
            .unwrap(),
    );
    phone.drive_sign_ins().await;
    assert_eq!(phone.unrecognized_sign_ins().unwrap().len(), 1);
}

/// Live KeyPackages from other Nostr accounts must not wake account workers,
/// and repeated publications for a tracked local account coalesce into one
/// wake until its sign-in check consumes the nudge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_key_package_published_only_wakes_tracked_local_accounts_once_per_check() {
    let account = Account::new(1, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    phone.drive_sign_ins().await;

    let mut wakes = account.apps[0].inner.device_group_wakes.subscribe();
    let other_account = "ff".repeat(32);

    nostr_directory::DirectoryResources::account_key_package_published(
        &account.apps[0],
        &other_account,
    );
    assert!(
        matches!(
            wakes.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ),
        "untracked non-local KeyPackage publication must not broadcast a device-group wake"
    );

    nostr_directory::DirectoryResources::account_key_package_published(
        &account.apps[0],
        &account.alice_id,
    );
    nostr_directory::DirectoryResources::account_key_package_published(
        &account.apps[0],
        &account.alice_id,
    );
    assert_eq!(
        wakes.try_recv().ok(),
        Some(crate::client::worker_due::DeviceGroupWake::SignInNudged(
            account.alice_id.clone()
        ))
    );
    assert!(
        matches!(
            wakes.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ),
        "duplicate publication before the nudge is consumed must not emit another wake"
    );

    phone.drive_sign_ins().await;
    nostr_directory::DirectoryResources::account_key_package_published(
        &account.apps[0],
        &account.alice_id,
    );
    assert_eq!(
        wakes.try_recv().ok(),
        Some(crate::client::worker_due::DeviceGroupWake::SignInNudged(
            account.alice_id.clone()
        ))
    );
}

/// The deliveries published after `cursor`, with the Welcome deliveries that
/// address `own` first or last and the order otherwise kept. Advances `cursor`.
async fn welcomes_ordered(
    account: &Account,
    cursor: &mut usize,
    own: &cgka_traits::KeyPackage,
    own_first: bool,
) -> Vec<NostrTransportEvent> {
    let events = account.relay.published_events.lock().unwrap()[*cursor..].to_vec();
    *cursor += events.len();
    let own_kp_ref = hex::decode(
        &marmot_session::key_package_metadata(own)
            .unwrap()
            .key_package_ref_hex,
    )
    .unwrap();
    let own_event_id = own
        .source
        .as_ref()
        .map(|src| src.event_id.as_slice().to_vec());
    let sealers = account
        .apps
        .iter()
        .map(|app| {
            NostrInboxSealer::new(
                Arc::new(account.keys.clone()),
                Arc::new(cgka_traits::SystemWallClock),
            )
            .with_welcome_wrap_key_source(Arc::new(app.account_storage("alice").unwrap()))
        })
        .collect::<Vec<_>>();
    let (mut named, mut own_rumors, mut other_rumors) = (Vec::new(), 0, 0);
    for event in events {
        let mut names_own = false;
        if event.kind == 1059 {
            let msg = event.to_transport_message().unwrap();
            for sealer in &sealers {
                if let Ok((_, Some(provenance))) = sealer.unseal_with_provenance(&msg).await {
                    let is_own = provenance
                        .key_package_ref
                        .as_ref()
                        .is_some_and(|kp_ref| kp_ref == &own_kp_ref)
                        || provenance
                            .key_package_event_id
                            .as_ref()
                            .is_some_and(|id| own_event_id.as_deref() == Some(id.as_slice()));
                    if is_own {
                        own_rumors += 1;
                        names_own = true;
                    } else {
                        other_rumors += 1;
                    }
                    break;
                }
            }
        }
        named.push((names_own != own_first, event));
    }
    assert!(own_rumors > 0 && other_rumors > 0, "both devices' rumors");
    named.sort_by_key(|(later, _)| *later);
    named.into_iter().map(|(_, event)| event).collect()
}

/// A Welcome that names another KeyPackage of the account brings the check
/// forward too (mdk#2628 3.2). Bob invites Alice, so the phone also receives
/// the delivery made for the laptop's KeyPackage, which is not addressed to
/// it, and checks within the minute, whichever delivery comes first. Anyone
/// can send such a Welcome: a burst right after a check waits its minute,
/// then makes one check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_welcome_naming_another_key_package_brings_the_check_forward() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    // The KeyPackage Bob's invites take from the phone.
    let phones = founding_suite_key_package(&phone);
    phone.drive_sign_ins().await;
    // Bob's invite takes the laptop's KeyPackage only under the key it pins
    // for Alice.
    account.share_pq_key(1);
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    let a_minute = std::time::Duration::from_secs(61);
    // Whether a pass a minute on from the last check runs one.
    let checks_a_minute_on = async |phone: &mut AppClient| {
        phone.sign_in_schedule.rewind(a_minute);
        let before = phone.sign_in_schedule.last;
        phone.drive_sign_ins().await;
        phone.sign_in_schedule.last != before
    };
    assert!(!checks_a_minute_on(&mut phone).await, "nothing nudged it");

    let bob_dir = tempfile::tempdir().unwrap();
    AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let bob_app = sign_in_app_at(&bob_dir, relay.clone(), false);
    remember_test_member_inbox(&bob_app, &account.alice_id, "wss://relay.example");
    let mut bob = bob_app.client("bob").await.unwrap();
    let mut cursor = relay.published_events.lock().unwrap().len();
    // The phone's own deliveries first: it joins each group before the
    // laptop's delivery of the same Welcome arrives.
    for name in ["one", "two", "three"] {
        bob.create_group(name, &[&account.alice_id])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
    }
    let burst = welcomes_ordered(&account, &mut cursor, &phones, true).await;
    let delivered = deliver_events(&mut phone, &burst).await;
    assert_eq!(delivered.joined_groups.len(), 3);
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
    assert!(checks_a_minute_on(&mut phone).await);
    assert_eq!(
        listed(&mut phone),
        [(own_slot(&laptop), false, UnrecognizedSignInState::Prompt)]
    );

    // A burst right after a check, the laptop's deliveries first, waits its
    // minute, then makes one check and leaves none pending.
    for name in ["four", "five", "six"] {
        bob.create_group(name, &[&account.alice_id])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
    }
    let burst = welcomes_ordered(&account, &mut cursor, &phones, false).await;
    let delivered = deliver_events(&mut phone, &burst).await;
    assert_eq!(delivered.joined_groups.len(), 3);
    let checked = phone.sign_in_schedule.last;
    phone.drive_sign_ins().await;
    assert_eq!(
        phone.sign_in_schedule.last, checked,
        "not within the minute"
    );
    assert!(checks_a_minute_on(&mut phone).await);
    assert!(!checks_a_minute_on(&mut phone).await, "one check per burst");
}

/// Startup own-slot / sign-in monitoring waits for a randomized [5 s, 45 s]
/// jitter window after opening an account instead of firing at exact 0 ms,
/// ignores nudges before the first check, and adds jitter to the 6-hour
/// periodic cadence afterwards.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn startup_own_slot_check_waits_for_randomized_jitter_before_running() {
    let dir = tempfile::tempdir().unwrap();
    let alice_id = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap()
        .account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // Default maintenance timing (no immediate override) exercises real startup
    // and periodic jitter windows.
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
    )
    .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&app, &alice_id, "wss://relay.example");
    let mut phone = app.client("alice").await.unwrap();
    published_primary_key_package(&mut phone, &relay).await;
    let now_unix = crate::unix_now_seconds();
    let due = phone.device_group_due(&[]).unwrap();
    let due_at = due.at.expect("startup sign-in check must be scheduled");
    let wait = due_at.saturating_sub(now_unix);
    assert!(
        (5..=47).contains(&wait),
        "expected startup sign-in jitter in 5..=45 s (+ceil/second tick), got {wait} s"
    );

    // A nudge before the first check must not pull it forward to 0 ms.
    nostr_directory::DirectoryResources::account_key_package_published(&app, &alice_id);
    phone.drive_sign_ins().await;
    assert_eq!(
        phone.sign_in_schedule.last, None,
        "startup sign-in check must not run at 0 ms even after an early nudge"
    );

    // Still inside the 5 s floor.
    tokio::time::advance(Duration::from_secs(4)).await;
    phone.drive_sign_ins().await;
    assert_eq!(phone.sign_in_schedule.last, None);

    // Advancing past the 45 s ceiling runs the first check and schedules the
    // periodic interval at 6 h + [0, 30 m].
    tokio::time::advance(Duration::from_secs(42)).await;
    phone.drive_sign_ins().await;
    assert!(
        phone.sign_in_schedule.last.is_some(),
        "startup sign-in check must run once its jitter window passes"
    );
    let next_due = phone
        .device_group_due(&[])
        .unwrap()
        .at
        .expect("periodic sign-in check must be scheduled");
    let next_wait = next_due.saturating_sub(crate::unix_now_seconds());
    assert!(
        (6 * 3600..=6 * 3600 + 30 * 60 + 2).contains(&next_wait),
        "expected periodic sign-in interval in 6 h..=6 h 30 m, got {next_wait} s"
    );
}

/// Sign a publication into `slot` with the account's key at `created_at`,
/// holding `content`, as if whoever holds the key published it there.
fn publish_into_slot(account: &Account, slot: &str, content: &str, created_at: u64) -> String {
    let event = EventBuilder::new(Kind::Custom(30443), content)
        .tags([Tag::parse(["d", slot]).unwrap()])
        .custom_created_at(Timestamp::from_secs(created_at))
        .finalize(&account.keys)
        .unwrap();
    let event = NostrTransportEvent::from_nostr_event(&event).unwrap();
    let id = event.id.clone();
    account.relay.published_events.lock().unwrap().push(event);
    id
}

pub(super) fn published_at(client: &AppClient) -> u64 {
    client
        .runtime
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .authored_event_created_at
        .unwrap()
        .0
}

/// A publication in this device's own slot that it did not make, valid or
/// not, is replaced by a newer KeyPackage of its own, even with no device
/// group: `foundation/key-packages.md`, "A publication the device did not
/// make" (mdk#2628 3.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_publication_in_its_own_slot_is_replaced() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let forged_at = published_at(&phone) + 2;
    publish_into_slot(&account, &slot, "not a key package", forged_at);

    phone.key_package_lifecycle_changed = false;
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&slot], SlotOutcome::OwnSlotForeign);
    assert!(report.foreign.replacing);
    // The supersession wakes the worker's KeyPackage catch-up (mdk#2923).
    assert!(phone.key_package_lifecycle_changed);
    assert!(report.own_slot_complete);
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
    // It holds no KeyPackage, so it warns of nothing.
    assert!(phone.compromise_warning().unwrap().is_empty());
    phone.run_due_maintenance().await.unwrap();
    assert!(published_at(&phone) > forged_at);

    // Its own publication, now the slot's newest, is never mistaken for a
    // foreign one.
    let before = account.relay.published_events.lock().unwrap().len();
    phone.key_package_lifecycle_changed = false;
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&slot], SlotOutcome::OwnSlot);
    assert!(!report.foreign.replacing);
    assert!(!phone.key_package_lifecycle_changed, "nothing to replace");
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(account.relay.published_events.lock().unwrap().len(), before);
}

/// A host's check while maintenance is paused cannot replace a foreign
/// publication in this device's slot, so it leaves the schedule alone: the
/// first pass after resume checks again and replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_now_while_paused_leaves_the_own_slot_repair_due() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let forged_at = published_at(&phone) + 2;
    publish_into_slot(&account, &slot, "not a key package", forged_at);

    phone.pause_maintenance();
    phone.check_sign_ins_now().await.unwrap();
    phone.resume_maintenance();
    phone.run_due_maintenance().await.unwrap();
    assert!(published_at(&phone) > forged_at);
}

/// The newest KeyPackage publication in `slot`.
fn newest_in_slot(account: &Account, slot: &str) -> NostrTransportEvent {
    account
        .relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == 30443 && event.tag_value("d") == Some(slot))
        .max_by_key(|event| event.created_at)
        .unwrap()
        .clone()
}

/// Publish `event`'s KeyPackage again in `slot` at `created_at`, as whoever
/// holds the account key could, after `edit` changes its tags. Returns its
/// `i` tag: the KeyPackage's ref, unless `edit` changed it.
fn republish_into_slot(
    account: &Account,
    event: &NostrTransportEvent,
    slot: &str,
    created_at: u64,
    edit: impl FnOnce(&mut Vec<Vec<String>>),
) -> String {
    let mut tags = event.tags.clone();
    tags.iter_mut().find(|tag| tag[0] == "d").unwrap()[1] = slot.into();
    edit(&mut tags);
    let key_package_ref = tags.iter().find(|tag| tag[0] == "i").unwrap()[1].clone();
    let copy = NostrTransportEvent::new_unsigned_at(
        event.pubkey.clone(),
        event.kind,
        tags,
        event.content.clone(),
        created_at,
    );
    account.relay.published_events.lock().unwrap().push(copy);
    key_package_ref
}

/// A valid KeyPackage of the account in this device's slot that another
/// device made raises the compromise warning on this device only, before
/// the device replaces it (mdk#2628 3.7b). A relay serving it again warns
/// no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_package_it_did_not_make_in_its_own_slot_warns_there_only() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    phone.check_sign_ins().await.unwrap();
    laptop.check_sign_ins().await.unwrap();
    let (phone_slot, laptop_slot) = (own_slot(&phone), own_slot(&laptop));
    let laptop_event = newest_in_slot(&account, &laptop_slot);
    phone.take_compromise_warning_changed();
    let forged_at = published_at(&phone) + 2;
    let key_package_ref =
        republish_into_slot(&account, &laptop_event, &phone_slot, forged_at, |_| {});

    let before = unix_now_seconds();
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&phone_slot], SlotOutcome::OwnSlotForeign);
    assert!(report.foreign.replacing);
    assert!(phone.take_compromise_warning_changed());
    let warning = phone.compromise_warning().unwrap();
    let [item] = warning.as_slice() else {
        panic!("{warning:?}");
    };
    assert_eq!(
        item.reason,
        CompromiseWarningReason::ForeignOwnSlotKeyPackage
    );
    assert_eq!(item.slot_id_hex, phone_slot);
    assert_eq!(item.key_package_ref_hex.as_ref(), Some(&key_package_ref));
    assert!(item.occurred_at >= before);
    laptop.check_sign_ins().await.unwrap();
    assert!(laptop.compromise_warning().unwrap().is_empty());

    phone.run_due_maintenance().await.unwrap();
    assert!(published_at(&phone) > forged_at);
    phone.dismiss_compromise_warning().unwrap();
    phone.take_compromise_warning_changed();
    let again = published_at(&phone) + 2;
    republish_into_slot(&account, &laptop_event, &phone_slot, again, |_| {});
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&phone_slot], SlotOutcome::OwnSlotForeign);
    assert!(!phone.take_compromise_warning_changed());
    assert!(phone.compromise_warning().unwrap().is_empty());
}

/// A KeyPackage this device made before its device group, published in its
/// slot again, is replaced as any foreign publication is, but never warns:
/// its signature key is this device's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_package_it_made_before_its_device_group_does_not_warn() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let phone_slot = own_slot(&phone);
    let before_group = newest_in_slot(&account, &phone_slot);
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    phone.check_sign_ins().await.unwrap();
    laptop.check_sign_ins().await.unwrap();
    let link = link_for(&founding_suite_key_package(&laptop), 0x5a, &phone);
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link).await.unwrap();
    assert_eq!(phone.trusted_device_group().unwrap(), Some(group));
    phone.take_compromise_warning_changed();

    let forged_at = published_at(&phone) + 2;
    republish_into_slot(&account, &before_group, &phone_slot, forged_at, |_| {});
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&phone_slot], SlotOutcome::OwnSlotForeign);
    assert!(report.foreign.replacing);
    assert!(!phone.take_compromise_warning_changed());
    assert!(phone.compromise_warning().unwrap().is_empty());
}

/// A device restored from a backup taken before its newest publication does
/// not know that publication's event, so it replaces it, but never warns of
/// it: the KeyPackage carries the device's own signature key, which the
/// backup holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_device_does_not_warn_of_its_own_newer_key_package() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let storage = phone.app.account_storage("alice").unwrap();
    let backup = storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    // A newer KeyPackage of its own, published after the backup.
    let first = published_at(&phone);
    publish_into_slot(&account, &slot, "not a key package", first + 2);
    phone.check_sign_ins().await.unwrap();
    phone.run_due_maintenance().await.unwrap();
    let newer = newest_in_slot(&account, &slot);
    assert!(newer.created_at > first + 2);
    assert!(newer.content != "not a key package");
    phone.take_compromise_warning_changed();

    storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &backup)
        .unwrap();
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&slot], SlotOutcome::OwnSlotForeign);
    assert!(!phone.take_compromise_warning_changed());
    assert!(phone.compromise_warning().unwrap().is_empty());
}

/// A publication in this device's slot that holds no valid KeyPackage is
/// replaced without a warning, even one whose KeyPackage another device
/// made: an `i` tag that does not match its KeyPackage makes it invalid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_publication_in_its_own_slot_is_replaced_without_a_warning() {
    let account = Account::new(2, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    phone.check_sign_ins().await.unwrap();
    let phone_slot = own_slot(&phone);
    let laptop_event = newest_in_slot(&account, &own_slot(&laptop));
    phone.take_compromise_warning_changed();

    let forged_at = published_at(&phone) + 2;
    republish_into_slot(&account, &laptop_event, &phone_slot, forged_at, |tags| {
        tags.iter_mut().find(|tag| tag[0] == "i").unwrap()[1] = "00".repeat(32);
    });
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&phone_slot], SlotOutcome::OwnSlotForeign);
    assert!(report.foreign.replacing);
    assert!(!phone.take_compromise_warning_changed());
    assert!(phone.compromise_warning().unwrap().is_empty());
    phone.run_due_maintenance().await.unwrap();
    assert!(published_at(&phone) > forged_at);
}

/// A foreign publication dated further ahead than this device would sign
/// cannot be outranked. The device asks the relays to delete that event by
/// id (D63), publishes again to fill the slot, and its refreshes go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_publication_dated_far_ahead_is_deleted_by_id() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let published = published_at(&phone);
    let far = publish_into_slot(
        &account,
        &slot,
        "not a key package",
        unix_now_seconds() + 864_000,
    );

    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.slots[&slot], SlotOutcome::OwnSlotForeign);
    assert_eq!(report.foreign.beyond_skew, 1);
    assert_eq!(report.foreign.deleted, 1);
    let deletions = account
        .relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == 5)
        .cloned()
        .collect::<Vec<_>>();
    let [deletion] = deletions.as_slice() else {
        panic!("{deletions:?}");
    };
    assert_eq!(deletion.pubkey, account.alice_id);
    assert_eq!(
        deletion.tags,
        vec![
            vec!["e".to_owned(), far],
            vec!["k".to_owned(), "30443".to_owned()],
        ]
    );

    phone.run_due_maintenance().await.unwrap();
    let lifecycle = phone
        .runtime
        .key_package_maintenance_status()
        .unwrap()
        .unwrap();
    assert!(lifecycle.authored_event_created_at.unwrap().0 > published);
    assert!(lifecycle.authored_event_created_at.unwrap().0 <= unix_now_seconds() + 300);
    assert_ne!(
        lifecycle.phase,
        cgka_traits::MaintenancePhase::ClockSkewBlocked
    );
}

/// The relay stops serving anything in `slot`, as one that honored a
/// deletion there does, whether or not it said so.
pub(super) fn relay_empties_slot(relay: &ScriptedPushRelayClient, slot: &str) {
    relay.published_events.lock().unwrap().retain(|event| {
        event.kind != KIND_MARMOT_KEY_PACKAGE || event.tag_value("d") != Some(slot)
    });
}

/// Whether the relay serves a publication in `slot`.
pub(super) fn relay_serves_slot(relay: &ScriptedPushRelayClient, slot: &str) -> bool {
    relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .any(|event| event.kind == KIND_MARMOT_KEY_PACKAGE && event.tag_value("d") == Some(slot))
}

/// Record this device's current publication as made two days ago: a slot
/// emptied of one less than a day old waits. Returns its new time.
pub(super) fn publish_two_days_ago(client: &AppClient) -> u64 {
    let storage = client.app.account_storage(&client.state.label).unwrap();
    let mut lifecycle = storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    let published = lifecycle.authored_event_created_at.as_mut().unwrap();
    published.0 -= 2 * 24 * 60 * 60;
    let aged = published.0;
    storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .unwrap();
    aged
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_serving_the_previous_key_package_gets_the_current_event_again() {
    use std::sync::atomic::Ordering::SeqCst;

    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let previous = newest_in_slot(&account, &slot);
    phone.rotate_key_package().await.unwrap();
    let current = newest_in_slot(&account, &slot);
    assert_ne!(previous.id, current.id);

    relay_empties_slot(&account.relay, &slot);
    account
        .relay
        .published_events
        .lock()
        .unwrap()
        .push(previous.clone());

    // A partial read may have missed the current event.
    account.relay.unfinished_directory_reads.store(true, SeqCst);
    phone.check_sign_ins().await.unwrap();
    assert!(!phone.runtime.key_package_has_pending_fanout().unwrap());
    account
        .relay
        .unfinished_directory_reads
        .store(false, SeqCst);

    // Simulate time passing since the ACK, so the existing fanout retry
    // policy allows the replay on the next maintenance pass.
    let storage = phone.app.account_storage("alice").unwrap();
    let mut lifecycle = storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    for target in &mut lifecycle.publication_targets {
        target.last_attempt_at = Some(cgka_traits::Timestamp(unix_now_seconds() - 3_601));
    }
    storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .unwrap();

    phone.key_package_lifecycle_changed = false;
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.foreign, Default::default());
    assert!(!report.refilling);
    assert!(phone.key_package_lifecycle_changed);
    assert!(phone.runtime.key_package_has_pending_fanout().unwrap());
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(newest_in_slot(&account, &slot).id, current.id);
    assert_eq!(published_at(&phone), current.created_at);
    assert!(!phone.runtime.key_package_has_pending_fanout().unwrap());
}

/// A deletion by id that the relay honored but never acknowledged leaves it
/// serving nothing in this device's slot, though it accepted the device's
/// KeyPackage. The next check reads the slot empty there and publishes a new
/// KeyPackage (mdk#2628 3.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unacknowledged_deletion_that_emptied_the_slot_is_refilled() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let published = publish_two_days_ago(&phone);
    publish_into_slot(
        &account,
        &slot,
        "not a key package",
        unix_now_seconds() + 864_000,
    );

    account.relay.zero_ack_next_publish();
    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!((report.foreign.beyond_skew, report.foreign.deleted), (1, 0));
    assert!(!report.refilling);
    assert!(
        !phone.runtime.key_package_network_maintenance_due().unwrap(),
        "no relay said it deleted"
    );

    relay_empties_slot(&account.relay, &slot);
    let report = phone.check_sign_ins().await.unwrap();
    assert!(report.own_slot_complete);
    assert_eq!(report.foreign, Default::default());
    assert!(report.refilling);
    phone.run_due_maintenance().await.unwrap();
    assert!(published_at(&phone) > published);
    assert!(relay_serves_slot(&account.relay, &slot));
}

/// A slot withdrawal no relay acknowledged rolls back, though a relay may
/// have honored it and emptied the slot. The withdrawing runtime publishes
/// nothing more; the account's next one reads the slot empty there and
/// publishes a new KeyPackage, since the withdrawal covers the current one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawal_that_rolled_back_is_refilled_by_the_next_runtime() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let published = publish_two_days_ago(&phone);

    account.relay.zero_ack_next_publish();
    phone.withdraw_key_package_slot().await.unwrap_err();
    relay_empties_slot(&account.relay, &slot);
    assert!(!phone.check_sign_ins().await.unwrap().refilling);
    drop(phone);

    let mut phone = account.open(0).await;
    assert_eq!(
        published_at(&phone),
        published,
        "the withdrawal rolled back"
    );
    let report = phone.check_sign_ins().await.unwrap();
    assert!(report.refilling);
    phone.run_due_maintenance().await.unwrap();
    assert!(published_at(&phone) > published);
    assert!(relay_serves_slot(&account.relay, &slot));
}

/// Whoever holds the account key can delete this device's slot by its
/// address. A relay that honors that serves nothing there and refuses any
/// publication in the slot dated up to the deletion, the device's current
/// one included, so the device publishes a new KeyPackage dated after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_deletion_of_its_own_slot_is_refilled() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let deleted_at = publish_two_days_ago(&phone) + 60;
    let address = format!("{KIND_MARMOT_KEY_PACKAGE}:{}:{slot}", account.alice_id);
    let deletion = EventBuilder::new(Kind::Custom(5), "")
        .tags([
            Tag::parse(["a", address.as_str()]).unwrap(),
            Tag::parse(["k", "30443"]).unwrap(),
        ])
        .custom_created_at(Timestamp::from_secs(deleted_at))
        .finalize(&account.keys)
        .unwrap();
    account
        .relay
        .published_events
        .lock()
        .unwrap()
        .push(NostrTransportEvent::from_nostr_event(&deletion).unwrap());
    relay_empties_slot(&account.relay, &slot);

    let report = phone.check_sign_ins().await.unwrap();
    assert_eq!(report.foreign, Default::default());
    assert!(report.refilling);
    phone.run_due_maintenance().await.unwrap();
    assert!(published_at(&phone) > deleted_at);
    assert!(relay_serves_slot(&account.relay, &slot));
}

/// Only a relay's finished read shows the slot empty. A read that reached no
/// relay, or one that stopped short, never refills it: the slot may hold
/// what the read missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unfinished_read_never_refills_the_slot() {
    use std::sync::atomic::Ordering::SeqCst;

    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let published = publish_two_days_ago(&phone);
    // The relay holds none of this device's publications, in either slot.
    for slot in own_slots(&phone) {
        relay_empties_slot(&account.relay, &slot);
    }
    account.relay.unfinished_directory_reads.store(true, SeqCst);

    phone.check_sign_ins().await.unwrap_err();
    // Another slot's publication shows the read reached the relay, though it
    // did not finish.
    publish_into_slot(
        &account,
        &"ab".repeat(32),
        "not a key package",
        unix_now_seconds(),
    );
    let report = phone.check_sign_ins().await.unwrap();
    assert!(!report.own_slot_complete);
    assert!(!report.refilling);
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(published_at(&phone), published);
    assert!(!relay_serves_slot(&account.relay, &slot));

    account
        .relay
        .unfinished_directory_reads
        .store(false, SeqCst);
    assert!(phone.check_sign_ins().await.unwrap().refilling);
}

/// A relay whose own read finished shows the slot empty even while another
/// relay is down and no relay returned any of the account's publications:
/// the check cannot count sign-ins then, but it still refills the slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finished_empty_relay_is_refilled_while_another_is_down() {
    use std::sync::atomic::Ordering::SeqCst;

    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    let published = publish_two_days_ago(&phone);
    // The relay holds none of this device's publications, in either slot.
    for slot in own_slots(&phone) {
        relay_empties_slot(&account.relay, &slot);
    }
    account
        .relay
        .other_directory_relays_down
        .store(true, SeqCst);

    let result = phone.check_sign_ins().await;
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("key_packages_unreachable"))
        ),
        "{result:?}"
    );
    assert!(phone.runtime.key_package_network_maintenance_due().unwrap());
    phone.run_due_maintenance().await.unwrap();
    assert!(published_at(&phone) > published);
    assert!(relay_serves_slot(&account.relay, &slot));
}

/// Only a publication at least a day old is refilled. A refill is a new
/// publication, so a relay that accepts this device's KeyPackages and keeps
/// none costs one a day, not one per check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relay_that_keeps_nothing_is_refilled_once_a_day() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let slot = own_slot(&phone);
    publish_two_days_ago(&phone);
    relay_empties_slot(&account.relay, &slot);
    assert!(phone.check_sign_ins().await.unwrap().refilling);
    phone.run_due_maintenance().await.unwrap();
    let refilled = published_at(&phone);

    relay_empties_slot(&account.relay, &slot);
    assert!(!phone.check_sign_ins().await.unwrap().refilling);
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(published_at(&phone), refilled);
    assert!(!relay_serves_slot(&account.relay, &slot));
}

/// A device with no slot yet, as a Welcome join records it before the
/// device first publishes, still checks its account's sign-ins: it just has
/// no slot of its own to read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_with_no_slot_yet_still_checks_sign_ins() {
    let account = Account::new(2, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    let mut laptop = account.open(1).await;
    laptop
        .app
        .account_storage("alice")
        .unwrap()
        .put_key_package_lifecycle(
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            &cgka_traits::KeyPackageLifecycleState::slot_only(String::new()),
        )
        .unwrap();

    let report = laptop.check_sign_ins().await.unwrap();
    assert!(report.complete);
    assert!(report.own_slot_complete);
    assert_eq!(report.foreign, Default::default());
    assert!(report.slots.contains_key(&own_slot(&phone)));
}

/// With device groups off, nothing is checked, listed or answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_ins_stay_off_without_device_groups() {
    let account = Account::new(2, false);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let mut laptop = account.open(1).await;
    published_primary_key_package(&mut laptop, relay).await;
    assert_eq!(phone.check_sign_ins().await.unwrap(), Default::default());
    assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
    let result = phone
        .answer_sign_in(&own_slot(&laptop), SignInResponse::Reject)
        .await;
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("roster_unsupported"))
        ),
        "{result:?}"
    );
    assert_eq!(
        phone
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sign_in_baseline()
            .unwrap(),
        None
    );
}

/// Hosts reach sign-ins through the runtime: the list, a check on request,
/// answers and their refusals, and an `UnrecognizedSignInsChanged` at open
/// and after each change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_lists_checks_and_answers_sign_ins() {
    let account = Account::new(2, true);
    drop(account.open(0).await);
    let phone_app = &account.apps[0];
    let runtime = MarmotAppRuntime::new(phone_app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    next_sign_ins_changed(&mut events, &account.alice_id).await;
    // This first check takes the phone's baseline: only its own slot.
    assert!(runtime.check_sign_ins("alice").await.unwrap().is_empty());

    let mut tablet = account.open(1).await;
    published_primary_key_package(&mut tablet, &account.relay).await;
    let tablet_slot = own_slot(&tablet);
    drop(tablet);
    let state = |sign_ins: Vec<UnrecognizedSignIn>| {
        sign_ins
            .into_iter()
            .map(|sign_in| {
                (
                    sign_in.slot_id_hex,
                    sign_in.before_this_device,
                    sign_in.state,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        state(runtime.check_sign_ins("alice").await.unwrap()),
        [(tablet_slot.clone(), false, UnrecognizedSignInState::Prompt)]
    );
    next_sign_ins_changed(&mut events, &account.alice_id).await;

    let refused = |result: Result<(), AppError>, code: &str| {
        assert!(
            matches!(result, Err(AppError::DeviceGroupRefused(refused)) if refused == code),
            "{code}"
        );
    };
    refused(
        runtime
            .answer_sign_in("alice", &tablet_slot, SignInResponse::Dismiss)
            .await,
        "sign_in_unanswered",
    );
    refused(
        runtime
            .answer_sign_in("alice", &"ef".repeat(32), SignInResponse::NotNow)
            .await,
        "sign_in_unknown",
    );

    runtime
        .answer_sign_in("alice", &tablet_slot, SignInResponse::NotNow)
        .await
        .unwrap();
    next_sign_ins_changed(&mut events, &account.alice_id).await;
    assert_eq!(
        state(runtime.unrecognized_sign_ins("alice").await.unwrap()),
        [(tablet_slot.clone(), false, UnrecognizedSignInState::NotNow)]
    );
    refused(
        runtime
            .answer_sign_in("alice", &tablet_slot, SignInResponse::NotNow)
            .await,
        "sign_in_answered",
    );

    runtime
        .answer_sign_in("alice", &tablet_slot, SignInResponse::Reject)
        .await
        .unwrap();
    next_sign_ins_changed(&mut events, &account.alice_id).await;
    assert!(
        runtime
            .unrecognized_sign_ins("alice")
            .await
            .unwrap()
            .is_empty()
    );
    runtime.shutdown().await;
}

/// With device groups off, the runtime lists nothing, checks nothing, and
/// never announces a change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_sees_no_sign_ins_without_device_groups() {
    let account = Account::new(2, false);
    drop(account.open(0).await);
    drop(account.open(1).await);
    let phone_app = &account.apps[0];
    let runtime = MarmotAppRuntime::new(phone_app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    assert!(runtime.check_sign_ins("alice").await.unwrap().is_empty());
    assert!(
        runtime
            .unrecognized_sign_ins("alice")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        runtime
            .answer_sign_in("alice", &"ef".repeat(32), SignInResponse::NotNow)
            .await,
        Err(AppError::DeviceGroupRefused("roster_unsupported"))
    ));
    runtime.shutdown().await;
    while let Ok(event) = events.try_recv() {
        assert!(
            !matches!(event, MarmotAppEvent::UnrecognizedSignInsChanged { .. }),
            "{event:?}"
        );
    }
}

/// Waits for the account's next `UnrecognizedSignInsChanged`.
async fn next_sign_ins_changed(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    account_id_hex: &str,
) {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::UnrecognizedSignInsChanged {
                    account_id_hex: changed,
                    account_label,
                }) if changed == account_id_hex && account_label == "alice" => break,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect("UnrecognizedSignInsChanged");
}

/// Start a check's read on `client` and run it beside the client to its
/// end, as the account worker does.
async fn spawned_read(
    start: crate::client::sign_ins::SlotReadStart,
) -> (
    crate::client::sign_ins::RunningSlotRead,
    crate::client::sign_ins::SlotReadResult,
) {
    let mut read = start.spawn();
    let result = read.result().await;
    (read, result)
}

/// S1 (mdk#3466): a read beside the writer is judged only against the
/// KeyPackages this device had when it started. The phone rotates its
/// KeyPackage while its read runs, so the read returns a publication of its
/// own slot that the snapshot lacks; the continuation reads again rather
/// than taking it for a foreign publication and replacing it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_whose_own_key_packages_changed_reads_again() {
    let account = Account::new(1, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;

    let start = phone.start_sign_in_slot_read().unwrap().unwrap();
    phone.rotate_key_package().await.unwrap();
    let (read, result) = spawned_read(start).await;
    let SlotReadEnd::ReadAgain(again) = phone
        .finish_sign_in_slot_read(read.into_own(), result, false)
        .await
    else {
        panic!("a read whose own KeyPackages changed reads again");
    };
    let (read, result) = spawned_read(*again).await;
    let SlotReadEnd::Checked(report) = phone
        .finish_sign_in_slot_read(read.into_own(), result, true)
        .await
    else {
        panic!("an unchanged second read is judged");
    };
    let report = report.unwrap();
    assert_eq!(
        report.slots.get(&own_slot(&phone)),
        Some(&SlotOutcome::OwnSlot)
    );
    assert!(!report.foreign.replacing);
    assert!(listed(&mut phone).is_empty());
}

/// S1's double change: this device's own KeyPackages change during the
/// read and again during the read after it, so the check records nothing.
/// The phone's first check would have taken its baseline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_changed_twice_records_nothing() {
    let account = Account::new(1, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;

    let start = phone.start_sign_in_slot_read().unwrap().unwrap();
    phone.rotate_key_package().await.unwrap();
    let (read, result) = spawned_read(start).await;
    let SlotReadEnd::ReadAgain(again) = phone
        .finish_sign_in_slot_read(read.into_own(), result, false)
        .await
    else {
        panic!("a read whose own KeyPackages changed reads again");
    };
    phone.rotate_key_package().await.unwrap();
    let (read, result) = spawned_read(*again).await;
    assert!(matches!(
        phone
            .finish_sign_in_slot_read(read.into_own(), result, true)
            .await,
        SlotReadEnd::Unjudged
    ));
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    assert_eq!(storage.sign_in_baseline().unwrap(), None);
    assert!(phone.compromise_warning().unwrap().is_empty());
}

/// S1 for an acceptance (mdk#3466): a read beside the writer finds this
/// device's slot empty at a relay that had not accepted its current
/// publication. While the read is out, the writer's maintenance resends that
/// same publication and the relay accepts it. The empty answer is from
/// before the acceptance, so the continuation reads again rather than
/// pairing it with the acceptance and replacing a KeyPackage the relay
/// serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_read_from_before_an_acceptance_makes_no_refill() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    // As the account worker does: a due check reads beside the writer, so
    // the writer's maintenance pass does not read in place.
    phone.detach_sign_in_reads();
    let slot = own_slot(&phone);
    let published = publish_two_days_ago(&phone);
    // The relay never took this publication: its one attempt failed, and it
    // serves nothing in the slot. Its retry is due.
    {
        let storage = phone.app.account_storage("alice").unwrap();
        let mut lifecycle = storage
            .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
            .unwrap()
            .unwrap();
        assert!(!lifecycle.publication_targets.is_empty());
        for target in &mut lifecycle.publication_targets {
            target.state = cgka_traits::TransportFanoutAttemptState::AttemptedFailed;
            target.attempt_count = 1;
            target.last_attempt_at = Some(cgka_traits::Timestamp(published));
        }
        storage
            .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
            .unwrap();
    }
    relay_empties_slot(&account.relay, &slot);

    let start = phone.start_sign_in_slot_read().unwrap().unwrap();
    let (read, result) = spawned_read(start).await;
    phone.run_due_maintenance().await.unwrap();
    assert!(
        relay_serves_slot(&account.relay, &slot),
        "the retry reached the relay"
    );
    assert_eq!(published_at(&phone), published, "the same publication");

    let report = match phone
        .finish_sign_in_slot_read(read.into_own(), result, false)
        .await
    {
        SlotReadEnd::Checked(report) => report,
        SlotReadEnd::ReadAgain(again) => {
            let (read, result) = spawned_read(*again).await;
            let SlotReadEnd::Checked(report) = phone
                .finish_sign_in_slot_read(read.into_own(), result, true)
                .await
            else {
                panic!("an unchanged second read is judged");
            };
            report
        }
        SlotReadEnd::Unjudged => panic!("one change leaves the read judged"),
    };
    // An answered check that asks for no refill; a failed read proves nothing.
    let refilling = report.map(|report| report.refilling);
    assert!(
        matches!(refilling, Ok(false)),
        "a stale empty read asked to replace a KeyPackage the relay serves: {refilling:?}"
    );
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(
        published_at(&phone),
        published,
        "no KeyPackage replaced the one the relay serves"
    );
}

/// S3 and T3 (mdk#3466): a check's look changes nothing of the account, and
/// its read, beside the writer, writes none of the inputs whose answers are
/// reused while a write count is unchanged, the owned KeyPackage list's and
/// the recovery answer's. The look borrows the client immutably, so it
/// changes nothing in memory either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_look_and_the_read_write_nothing_of_the_account() {
    let account = Account::new(1, true);
    let relay = &account.relay;
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, relay).await;
    let counts = |phone: &AppClient| {
        (
            phone.engine_storage.write_count(),
            phone.engine_storage.key_package_write_count(),
            phone.engine_storage.recovery_notice_write_count(),
        )
    };
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    let before = counts(&phone);

    let start = phone.start_sign_in_slot_read().unwrap().unwrap();
    assert_eq!(counts(&phone), before, "the look writes nothing");
    assert_eq!(storage.sign_in_baseline().unwrap(), None);
    let (_, result) = spawned_read(start).await;
    result.unwrap();
    assert_eq!(counts(&phone), before, "the read writes no counted input");
    assert_eq!(storage.sign_in_baseline().unwrap(), None);
}

/// Session maintenance wakes the worker's KeyPackage catch-up only when it
/// changed what the catch-up reads, so the catch-up's own deadline decides
/// otherwise once maintenance leaves the tick (mdk#2923, mdk#3265). A run
/// with nothing to change leaves the flag clear; one that publishes a
/// replacement KeyPackage sets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintenance_wakes_the_key_package_catch_up_only_when_its_answer_changes() {
    let account = Account::new(1, true);
    let mut phone = account.open(0).await;
    published_primary_key_package(&mut phone, &account.relay).await;
    phone.run_due_maintenance().await.unwrap();

    phone.key_package_lifecycle_changed = false;
    phone.run_due_maintenance().await.unwrap();
    assert!(
        !phone.key_package_lifecycle_changed,
        "nothing changed, so the catch-up waits for its deadline"
    );

    let slot = own_slot(&phone);
    let forged_at = published_at(&phone) + 2;
    publish_into_slot(&account, &slot, "not a key package", forged_at);
    phone.check_sign_ins().await.unwrap();
    phone.key_package_lifecycle_changed = false;
    phone.run_due_maintenance().await.unwrap();
    assert!(published_at(&phone) > forged_at, "a replacement went out");
    assert!(
        phone.key_package_lifecycle_changed,
        "the replacement changed what the catch-up reads"
    );
}

mod pq_sign_ins {
    use super::*;
    use cgka_traits::DEFAULT_CIPHERSUITE_ID;
    use cgka_traits::app_components::{DeviceSlotId, derive_suite_slot};
    use openmls::prelude::Ciphersuite;

    const DEFAULT_CIPHERSUITE: Ciphersuite =
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    const PQ_ID: u16 = 0x0020;
    const PQ_SUITE: Ciphersuite =
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

    fn sign_in_app_with_suites(
        dir: &tempfile::TempDir,
        relay: Arc<ScriptedPushRelayClient>,
        suites: &[u16],
    ) -> MarmotApp {
        MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0)
                .with_device_groups(true)
                .with_supported_ciphersuites(suites.iter().copied()),
        )
        .with_test_relay_client(relay)
    }

    fn publish_custom_key_package(
        account: &Account,
        suite: Ciphersuite,
        advertised_ciphersuites: &[Ciphersuite],
        slot_hex: &str,
        created_at: u64,
    ) -> String {
        use cgka_engine::account_identity_proof::{
            AccountIdentityProofRequest, AccountIdentityProofSigner,
            account_identity_proof_component,
        };
        use cgka_traits::app_components::{
            ACCOUNT_IDENTITY_PROOF_COMPONENT_ID, APP_COMPONENTS_COMPONENT_ID,
            SAFE_AAD_COMPONENT_ID, default_group_components, encode_components_list,
        };
        use cgka_traits::group::ProtocolProfile;
        use cgka_traits::types::MemberId;
        use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension};
        use openmls::prelude::{
            BasicCredential, Capabilities, CredentialType, CredentialWithKey, ExtensionType,
            Extensions, KeyPackage as MlsKeyPackage, Lifetime, MlsMessageOut, OpenMlsProvider as _,
            ProposalType,
        };
        use openmls_basic_credential::SignatureKeyPair;
        use openmls_rust_crypto::OpenMlsRustCrypto;
        use tls_codec::Serialize as _;
        use transport_nostr_adapter::NostrKeyPackagePublication;

        struct AccountSigner(Keys);
        impl AccountIdentityProofSigner for AccountSigner {
            fn sign_account_identity_proof(
                &self,
                request: &AccountIdentityProofRequest,
            ) -> Result<[u8; 64], String> {
                Ok(request
                    .proof_event()?
                    .finalize(&self.0)
                    .map_err(|e| e.to_string())?
                    .sig
                    .to_bytes())
            }
        }

        let account_bytes = hex::decode(&account.alice_id).unwrap();
        let crypto = OpenMlsRustCrypto::default();
        let kp_signer =
            SignatureKeyPair::generate(crypto.crypto(), suite.signature_algorithm()).unwrap();
        let proof = account_identity_proof_component(
            &account_bytes,
            kp_signer.public(),
            suite,
            suite.signature_algorithm(),
            created_at,
            &AccountSigner(account.keys.clone()),
        )
        .unwrap();

        let mut advertised: BTreeSet<u16> = default_group_components().into_iter().collect();
        advertised.insert(APP_COMPONENTS_COMPONENT_ID);
        advertised.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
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

        let caps = Capabilities::new(
            None,
            Some(advertised_ciphersuites),
            Some(&[ExtensionType::AppDataDictionary, ExtensionType::LastResort]),
            Some(&[ProposalType::AppDataUpdate, ProposalType::from(10)]),
            Some(&[CredentialType::Basic]),
        );
        let bundle = MlsKeyPackage::builder()
            .key_package_lifetime(Lifetime::new(30 * 24 * 60 * 60))
            .leaf_node_capabilities(caps)
            .leaf_node_extensions(leaf_extensions)
            .mark_as_last_resort()
            .build(
                suite,
                &crypto,
                &kp_signer.signer(crypto.crypto()),
                CredentialWithKey {
                    credential: BasicCredential::new(account_bytes.clone()).into(),
                    signature_key: kp_signer.public().into(),
                },
            )
            .unwrap();
        let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
            .tls_serialize_detached()
            .unwrap();
        let kp =
            cgka_traits::KeyPackage::new(kp_bytes).with_protocol_profile(ProtocolProfile::Current);
        let meta = cgka_engine::key_package::key_package_metadata(&kp).unwrap();
        let event = NostrKeyPackagePublication {
            client_name: Some("custom-device".into()),
            account_id: MemberId::new(account_bytes),
            key_package: kp,
            key_package_slot_id: slot_hex.to_owned(),
            key_package_ref: meta.key_package_ref_hex.clone(),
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
                .filter(|id| {
                    **id >= cgka_traits::app_components::PRIVATE_USE_APP_COMPONENT_ID_START
                })
                .map(|id| format!("0x{id:04x}"))
                .collect(),
            publish_endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
        }
        .to_event_at(created_at)
        .unwrap();
        account.relay.published_events.lock().unwrap().push(event);
        meta.key_package_ref_hex
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn condition_1_own_secondary_suppressed_while_disabled_foreign_raises_both_warning_and_sign_in()
     {
        let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
        let home = AccountHome::open(dirs[0].path());
        let alice_id = home.create_account("alice").unwrap().account_id_hex;
        let keys = home.load_signing_keys("alice").unwrap();
        AccountHome::open(dirs[1].path())
            .import_account("alice", &keys.secret_key().to_secret_hex())
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let phone_pq_app =
            sign_in_app_with_suites(&dirs[0], relay.clone(), &[DEFAULT_CIPHERSUITE_ID, PQ_ID]);
        remember_test_member_inbox(&phone_pq_app, &alice_id, "wss://relay.example");
        let mut phone_pq = phone_pq_app.client("alice").await.unwrap();
        phone_pq.run_due_maintenance().await.unwrap();
        let phone_primary_hex = own_slot(&phone_pq);
        let phone_primary: DeviceSlotId =
            hex::decode(&phone_primary_hex).unwrap().try_into().unwrap();
        let phone_pq_slot = hex::encode(derive_suite_slot(&phone_primary, PQ_ID));
        let phone_pq_event_id = hex::encode(
            phone_pq_app
                .account_storage("alice")
                .unwrap()
                .key_package_lifecycle(PQ_ID)
                .unwrap()
                .unwrap()
                .authored_event_id
                .unwrap()
                .as_slice(),
        );

        let report = phone_pq.check_sign_ins().await.unwrap();
        assert_eq!(report.slots[&phone_primary_hex], SlotOutcome::OwnSlot);
        assert_eq!(report.slots[&phone_pq_slot], SlotOutcome::OwnSlot);
        assert!(phone_pq.unrecognized_sign_ins().unwrap().is_empty());
        drop(phone_pq);

        // Downgrade phone back to `[0x0001]` only. Condition 1 still sees our own
        // authored `0x0020` KeyPackage (via `own_signature_keys`), so it stays `OwnSlot`
        // without raising an unrecognized sign-in or compromise warning.
        let phone_c_app = sign_in_app_with_suites(&dirs[0], relay.clone(), &[]);
        let mut phone_c = phone_c_app.client("alice").await.unwrap();
        let account = Account {
            _dirs: dirs,
            alice_id: alice_id.clone(),
            keys,
            relay: relay.clone(),
            apps: vec![phone_pq_app, phone_c_app],
        };
        let report_disabled_own = phone_c.check_sign_ins().await.unwrap();
        assert_eq!(
            report_disabled_own.slots[&phone_pq_slot],
            SlotOutcome::OwnSlot
        );
        assert!(phone_c.unrecognized_sign_ins().unwrap().is_empty());
        assert!(phone_c.compromise_warning().unwrap().is_empty());

        // Now an attacker holding the account Nostr key publishes a newer `0x0020`
        // KeyPackage with a foreign ML-DSA-44 key into `phone_pq_slot` (`d_s` of phone)
        // while `0x0020` is disabled locally. Condition 1 must NOT suppress it: both an
        // unrecognized sign-in AND a `ForeignOwnSlotKeyPackage` warning must be raised.
        let foreign_ref = publish_custom_key_package(
            &account,
            PQ_SUITE,
            &[PQ_SUITE],
            &phone_pq_slot,
            unix_now_seconds() + 60,
        );
        let _ = phone_pq_event_id;
        let report_attack = phone_c.check_sign_ins().await.unwrap();
        assert_eq!(
            report_attack.slots[&phone_pq_slot],
            SlotOutcome::Unrecognized
        );
        assert_eq!(
            listed(&mut phone_c),
            [(phone_pq_slot, false, UnrecognizedSignInState::Prompt)]
        );
        let warnings = phone_c.compromise_warning().unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(
            warnings[0].reason,
            CompromiseWarningReason::ForeignOwnSlotKeyPackage
        );
        assert_eq!(
            warnings[0].key_package_ref_hex.as_deref(),
            Some(foreign_ref.as_str())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn condition_2_roster_secondary_suppressed_only_when_sibling_leaf_advertises_cs() {
        let dir0 = tempfile::tempdir().unwrap();
        let dir1 = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir0.path());
        let alice_id = home.create_account("alice").unwrap().account_id_hex;
        let keys = home.load_signing_keys("alice").unwrap();
        AccountHome::open(dir1.path())
            .import_account("alice", &keys.secret_key().to_secret_hex())
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());

        let phone_app = sign_in_app_with_suites(&dir0, relay.clone(), &[]);
        let laptop_app = sign_in_app_with_suites(&dir1, relay.clone(), &[]);
        for app in [&phone_app, &laptop_app] {
            remember_test_member_inbox(app, &alice_id, "wss://relay.example");
        }
        let mut phone = phone_app.client("alice").await.unwrap();
        published_primary_key_package(&mut phone, &relay).await;
        phone.check_sign_ins().await.unwrap();

        let mut laptop = laptop_app.client("alice").await.unwrap();
        published_primary_key_package(&mut laptop, &relay).await;
        let laptop_primary_hex = own_slot(&laptop);
        let laptop_primary: DeviceSlotId = hex::decode(&laptop_primary_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let laptop_pq_slot = hex::encode(derive_suite_slot(&laptop_primary, PQ_ID));

        let link = link_for(&founding_suite_key_package(&laptop), 0x5c, &phone);
        laptop
            .dev_record_confirmed_device_link(link.clone())
            .unwrap();
        let _group = phone.dev_create_device_group(link).await.unwrap();
        let mut phone_cursor = relay.published_events.lock().unwrap().len();
        let mut laptop_cursor = 0;
        deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
        laptop.sync().await.unwrap();
        // Laptop performs its classical-only post-join SelfUpdate.
        laptop.run_due_maintenance().await.unwrap();
        deliver_new(&mut phone, &relay, &mut phone_cursor).await;
        phone.sync().await.unwrap();
        deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
        laptop.sync().await.unwrap();

        let account = Account {
            _dirs: vec![dir0],
            alice_id: alice_id.clone(),
            keys,
            relay: relay.clone(),
            apps: vec![phone_app],
        };
        // Forge a `0x0020` KeyPackage into `derive_suite_slot(laptop_primary, 0x0020)` BEFORE
        // laptop's device-group leaf advertises `0x0020`. Condition 2 must NOT suppress it.
        publish_custom_key_package(
            &account,
            PQ_SUITE,
            &[PQ_SUITE],
            &laptop_pq_slot,
            unix_now_seconds(),
        );
        let before = phone.check_sign_ins().await.unwrap();
        assert_eq!(before.slots[&laptop_pq_slot], SlotOutcome::Unrecognized);
        assert!(
            listed(&mut phone)
                .iter()
                .any(|(slot, _, _)| *slot == laptop_pq_slot)
        );
        drop(laptop);

        // Now laptop upgrades to `[0x0001, 0x0020]` and performs `SelfUpdate` in `group`.
        let laptop_pq_app =
            sign_in_app_with_suites(&dir1, relay.clone(), &[DEFAULT_CIPHERSUITE_ID, PQ_ID]);
        remember_test_member_inbox(&laptop_pq_app, &alice_id, "wss://relay.example");
        let mut laptop_pq = laptop_pq_app.client("alice").await.unwrap();
        laptop_pq.run_due_maintenance().await.unwrap();
        deliver_new(&mut phone, &relay, &mut phone_cursor).await;
        phone.sync().await.unwrap();

        let after = phone.check_sign_ins().await.unwrap();
        assert_eq!(after.slots[&laptop_pq_slot], SlotOutcome::KnownDevice);
        assert!(
            phone.unrecognized_sign_ins().unwrap().is_empty(),
            "once sibling's device-group leaf advertises 0x0020, Condition 2 must suppress {laptop_pq_slot}"
        );
    }

    /// A device in a classical device group that picks up the shipped
    /// default turns post-quantum on. Its sibling, reading the relay at any
    /// point in between, never lists its new `0x0020` slot as an
    /// unrecognized sign-in: the slot's KeyPackage goes out only once the
    /// device-group leaf the sibling already holds advertises `0x0020`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sibling_turning_post_quantum_on_is_never_an_unrecognized_sign_in() {
        let dir0 = tempfile::tempdir().unwrap();
        let dir1 = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir0.path());
        let alice_id = home.create_account("alice").unwrap().account_id_hex;
        let keys = home.load_signing_keys("alice").unwrap();
        AccountHome::open(dir1.path())
            .import_account("alice", &keys.secret_key().to_secret_hex())
            .unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());

        let classical = [DEFAULT_CIPHERSUITE_ID];
        // The phone takes KeyPackages the laptop's moved clock dates ahead.
        let phone_app = MarmotApp::with_relay_and_config(
            dir0.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0)
                .with_supported_ciphersuites(classical)
                .with_directory_max_future_skew(std::time::Duration::from_secs(60 * 60)),
        )
        .with_test_relay_client(relay.clone());
        let laptop_app = sign_in_app_with_suites(&dir1, relay.clone(), &classical);
        for app in [&phone_app, &laptop_app] {
            remember_test_member_inbox(app, &alice_id, "wss://relay.example");
        }
        let mut phone = phone_app.client("alice").await.unwrap();
        published_primary_key_package(&mut phone, &relay).await;
        phone.check_sign_ins().await.unwrap();
        let mut laptop = laptop_app.client("alice").await.unwrap();
        published_primary_key_package(&mut laptop, &relay).await;
        let laptop_primary: DeviceSlotId =
            hex::decode(own_slot(&laptop)).unwrap().try_into().unwrap();
        let laptop_pq_slot = hex::encode(derive_suite_slot(&laptop_primary, PQ_ID));
        let link = link_for(&founding_suite_key_package(&laptop), 0x5d, &phone);
        laptop
            .dev_record_confirmed_device_link(link.clone())
            .unwrap();
        let group = phone.dev_create_device_group(link).await.unwrap();
        let mut phone_cursor = relay.published_events.lock().unwrap().len();
        let mut laptop_cursor = 0;
        deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
        laptop.sync().await.unwrap();
        laptop.run_due_maintenance().await.unwrap();
        deliver_new(&mut phone, &relay, &mut phone_cursor).await;
        phone.sync().await.unwrap();
        deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
        laptop.sync().await.unwrap();
        assert_eq!(
            laptop.runtime.group_ciphersuite_id(&group).unwrap(),
            DEFAULT_CIPHERSUITE_ID,
            "a classical device group"
        );
        drop(laptop);

        // The laptop updates to the shipped default.
        let laptop_app = MarmotApp::with_relay_and_config(
            dir1.path(),
            "wss://relay.example",
            MarmotAppConfig::white_noise()
                .with_dev_settlement_quiescence_ms(0)
                .with_dev_scheduled_convergence_delay_ms(0),
        )
        .with_test_relay_client(relay.clone());
        remember_test_member_inbox(&laptop_app, &alice_id, "wss://relay.example");
        let mut laptop = laptop_app.client("alice").await.unwrap();
        // The laptop's clock, which the rounds move on.
        let clock = Arc::new(super::super::welcome_routes::TestClock(
            std::sync::atomic::AtomicU64::new(unix_now_seconds()),
        ));
        *laptop.runtime = laptop.runtime.with_maintenance_sources(
            clock.clone(),
            Arc::new(marmot_session::SystemMonotonicClock::default()),
            Arc::new(marmot_session::OsEntropy),
        );
        let assert_never_listed = |phone: &mut AppClient, step: &str| {
            let listed = listed(phone);
            assert!(
                listed.iter().all(|(slot, _, _)| *slot != laptop_pq_slot),
                "{step}: the laptop's own 0x0020 slot is listed as a sign-in: {listed:?}"
            );
        };
        // The phone reads the relay after each step and before it receives
        // what the step sent, as a sibling whose device-group sync lags the
        // relay would. Each round moves the laptop's clock 8 minutes on.
        let mut first_pq_round = None;
        for round in 0..4 {
            laptop.publish_key_package().await.unwrap();
            phone.check_sign_ins().await.unwrap();
            assert_never_listed(&mut phone, &format!("round {round}, after publish"));
            laptop.run_due_maintenance().await.unwrap();
            phone.check_sign_ins().await.unwrap();
            assert_never_listed(&mut phone, &format!("round {round}, after maintenance"));
            if first_pq_round.is_none() && relay_serves_slot(&relay, &laptop_pq_slot) {
                first_pq_round = Some(round);
            }
            deliver_new(&mut phone, &relay, &mut phone_cursor).await;
            phone.sync().await.unwrap();
            phone.check_sign_ins().await.unwrap();
            assert_never_listed(&mut phone, &format!("round {round}, after delivery"));
            deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
            laptop.sync().await.unwrap();
            clock
                .0
                .fetch_add(8 * 60, std::sync::atomic::Ordering::SeqCst);
        }
        // The commit advertising 0x0020 went out in round 0; the KeyPackage
        // waited out the 15 minutes after it.
        assert_eq!(
            first_pq_round,
            Some(2),
            "the laptop's first 0x0020 KeyPackage"
        );
        let report = phone.check_sign_ins().await.unwrap();
        assert_eq!(report.slots[&laptop_pq_slot], SlotOutcome::KnownDevice);
        assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn condition_3_and_unrecognized_logical_pairing_handle_stale_and_deleted_primary() {
        let account = Account::new(2, true);
        let relay = &account.relay;
        let mut phone = account.open(0).await;
        published_primary_key_package(&mut phone, relay).await;
        phone.check_sign_ins().await.unwrap();

        let tablet_primary: DeviceSlotId = [0x41; 32];
        let tablet_primary_hex = hex::encode(tablet_primary);
        let tablet_pq_slot = hex::encode(derive_suite_slot(&tablet_primary, PQ_ID));
        let now = unix_now_seconds();
        let stale_at = now - 40 * 24 * 60 * 60;

        // Publish STALE `0x0001` primary advertising `[0x0001, 0x0020]` plus FRESH `0x0020` derived
        // secondary. Must raise ONE unrecognized sign-in under `tablet_primary_hex` using primary's ref.
        let primary_ref = publish_custom_key_package(
            &account,
            DEFAULT_CIPHERSUITE,
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &tablet_primary_hex,
            stale_at,
        );
        publish_custom_key_package(
            &account,
            PQ_SUITE,
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &tablet_pq_slot,
            now,
        );

        let report_paired = phone.check_sign_ins().await.unwrap();
        assert_eq!(
            report_paired.slots[&tablet_primary_hex],
            SlotOutcome::Unrecognized
        );
        assert_eq!(
            report_paired.slots[&tablet_pq_slot],
            SlotOutcome::PairedSecondary
        );
        let sign_ins = phone.unrecognized_sign_ins().unwrap();
        assert_eq!(sign_ins.len(), 1);
        assert_eq!(sign_ins[0].slot_id_hex, tablet_primary_hex);
        assert!(sign_ins[0].signed_in);
        let stored_row = phone
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sign_in(&tablet_primary_hex)
            .unwrap()
            .unwrap();
        assert_eq!(
            stored_row.key_package_ref_hex, primary_ref,
            "pairing must preserve the primary 0x0001 KeyPackageRef"
        );

        // Delete the primary `0x0001` slot from the relay while the derived secondary remains
        // valid (`A sign-in that goes away`). The listed sign-in must stay `signed_in = true`
        // AND preserve the primary KeyPackageRef.
        relay_empties_slot(relay, &tablet_primary_hex);
        let report_deleted_primary = phone.check_sign_ins().await.unwrap();
        assert_eq!(
            report_deleted_primary.slots[&tablet_pq_slot],
            SlotOutcome::PairedSecondary
        );
        let sign_ins_after = phone.unrecognized_sign_ins().unwrap();
        assert_eq!(sign_ins_after.len(), 1);
        assert_eq!(sign_ins_after[0].slot_id_hex, tablet_primary_hex);
        assert!(sign_ins_after[0].signed_in);
        assert_eq!(
            phone
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .sign_in(&tablet_primary_hex)
                .unwrap()
                .unwrap()
                .key_package_ref_hex,
            primary_ref
        );

        // Condition 3: rejecting `tablet_primary_hex` also classifies its derived secondary
        // slot as `Rejected` on the next check.
        phone
            .answer_sign_in(&tablet_primary_hex, SignInResponse::Reject)
            .await
            .unwrap();
        let report_rejected = phone.check_sign_ins().await.unwrap();
        assert_eq!(
            report_rejected.slots[&tablet_pq_slot],
            SlotOutcome::Rejected
        );
        assert!(phone.unrecognized_sign_ins().unwrap().is_empty());

        // Condition 3 for `sign_in_removals`: record a removed primary slot whose derived `0x0020`
        // publication is no newer than removal_at; check_sign_ins classifies it as `Rejected`.
        let removed_primary: DeviceSlotId = [0x42; 32];
        let removed_primary_hex = hex::encode(removed_primary);
        let removed_pq_slot = hex::encode(derive_suite_slot(&removed_primary, PQ_ID));
        phone
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .record_sign_in_removals(&[(removed_primary_hex, now + 50)])
            .unwrap();
        publish_custom_key_package(
            &account,
            PQ_SUITE,
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &removed_pq_slot,
            now + 10,
        );
        let report_removed = phone.check_sign_ins().await.unwrap();
        assert_eq!(
            report_removed.slots[&removed_pq_slot],
            SlotOutcome::Rejected
        );
        assert!(phone.unrecognized_sign_ins().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hostile_0x0001_key_package_in_derived_slot_with_forged_tag_stays_listed() {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let alice_id = home.create_account("alice").unwrap().account_id_hex;
        let keys = home.load_signing_keys("alice").unwrap();
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = sign_in_app_with_suites(&dir, relay.clone(), &[]);
        remember_test_member_inbox(&app, &alice_id, "wss://relay.example");
        let mut phone = app.client("alice").await.unwrap();
        published_primary_key_package(&mut phone, &relay).await;
        phone.check_sign_ins().await.unwrap();

        let account = Account {
            _dirs: vec![dir],
            alice_id: alice_id.clone(),
            keys: keys.clone(),
            relay: relay.clone(),
            apps: vec![app],
        };

        let rejected_base: DeviceSlotId = [0x61; 32];
        let rejected_base_hex = hex::encode(rejected_base);
        let hostile_rejected_slot = hex::encode(derive_suite_slot(&rejected_base, PQ_ID));
        let listed_base_a: DeviceSlotId = [0x62; 32];
        let listed_base_a_hex = hex::encode(listed_base_a);
        let hostile_listed_slot = hex::encode(derive_suite_slot(&listed_base_a, PQ_ID));
        let listed_base_b: DeviceSlotId = [0x63; 32];
        let listed_base_b_hex = hex::encode(listed_base_b);
        let unadvertised_sec_slot = hex::encode(derive_suite_slot(&listed_base_b, PQ_ID));
        let now = unix_now_seconds();

        // Establish and reject `rejected_base`.
        publish_custom_key_package(
            &account,
            DEFAULT_CIPHERSUITE,
            &[DEFAULT_CIPHERSUITE],
            &rejected_base_hex,
            now,
        );
        phone.check_sign_ins().await.unwrap();
        phone
            .answer_sign_in(&rejected_base_hex, SignInResponse::Reject)
            .await
            .unwrap();

        // Publish a signed event on an unrelated slot carrying a forged `mls_ciphersuite=0x0020`
        // tag, plus valid `0x0001` KeyPackages inside `derive_suite_slot(rejected_base, 0x0020)`
        // and `derive_suite_slot(listed_base_a, 0x0020)`.
        let forged_tag_event = EventBuilder::new(Kind::from(30443), "AQID")
            .tags([
                Tag::custom("d", ["dd".repeat(32)]),
                Tag::custom("mls_protocol_version", ["1.0"]),
                Tag::custom("mls_ciphersuite", ["0x0020"]),
            ])
            .custom_created_at(Timestamp::from(now))
            .finalize(&keys)
            .unwrap();
        relay
            .published_events
            .lock()
            .unwrap()
            .push(NostrTransportEvent::from_nostr_event(&forged_tag_event).unwrap());

        publish_custom_key_package(
            &account,
            DEFAULT_CIPHERSUITE,
            &[DEFAULT_CIPHERSUITE],
            &hostile_rejected_slot,
            now + 1,
        );
        publish_custom_key_package(
            &account,
            DEFAULT_CIPHERSUITE,
            &[DEFAULT_CIPHERSUITE],
            &listed_base_a_hex,
            now + 1,
        );
        publish_custom_key_package(
            &account,
            DEFAULT_CIPHERSUITE,
            &[DEFAULT_CIPHERSUITE],
            &hostile_listed_slot,
            now + 1,
        );

        // Publish a valid `0x0001` primary (`listed_base_b`) that does NOT advertise `0x0020`,
        // alongside a valid `0x0020` KeyPackage at its derived slot. Must remain `Unrecognized`
        // (not absorbed into `PairedSecondary`) across two consecutive checks.
        publish_custom_key_package(
            &account,
            DEFAULT_CIPHERSUITE,
            &[DEFAULT_CIPHERSUITE],
            &listed_base_b_hex,
            now + 1,
        );
        publish_custom_key_package(
            &account,
            PQ_SUITE,
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &unadvertised_sec_slot,
            now + 1,
        );

        for pass in [1, 2] {
            let report = phone.check_sign_ins().await.unwrap();
            assert_eq!(
                report.slots.get(&hostile_rejected_slot),
                Some(&SlotOutcome::Unrecognized),
                "pass {pass}: hostile 0x0001 KP at derived slot of rejected base must be Unrecognized"
            );
            assert_eq!(
                report.slots.get(&hostile_listed_slot),
                Some(&SlotOutcome::Unrecognized),
                "pass {pass}: hostile 0x0001 KP at derived slot of listed base must be Unrecognized"
            );
            assert_eq!(
                report.slots.get(&unadvertised_sec_slot),
                Some(&SlotOutcome::Unrecognized),
                "pass {pass}: 0x0020 KP whose present primary omits 0x0020 must stay Unrecognized"
            );
            let listed_slots: BTreeSet<String> = phone
                .unrecognized_sign_ins()
                .unwrap()
                .into_iter()
                .map(|row| row.slot_id_hex)
                .collect();
            for expected in [
                &hostile_rejected_slot,
                &listed_base_a_hex,
                &hostile_listed_slot,
                &listed_base_b_hex,
                &unadvertised_sec_slot,
            ] {
                assert!(
                    listed_slots.contains(expected),
                    "pass {pass}: expected {expected} in {listed_slots:?}"
                );
            }
        }

        // Reopen with PQ enabled too: stored `0x0001` rows in derived slots must stay listed.
        drop(phone);
        let pq_app = sign_in_app_with_suites(
            &account._dirs[0],
            relay.clone(),
            &[DEFAULT_CIPHERSUITE_ID, PQ_ID],
        );
        remember_test_member_inbox(&pq_app, &alice_id, "wss://relay.example");
        let mut phone_reopened = pq_app.client("alice").await.unwrap();
        let persisted_slots: BTreeSet<String> = phone_reopened
            .unrecognized_sign_ins()
            .unwrap()
            .into_iter()
            .map(|row| row.slot_id_hex)
            .collect();
        for expected in [
            &hostile_rejected_slot,
            &listed_base_a_hex,
            &hostile_listed_slot,
            &listed_base_b_hex,
            &unadvertised_sec_slot,
        ] {
            assert!(
                persisted_slots.contains(expected),
                "reopened: expected {expected} in {persisted_slots:?}"
            );
        }

        // Overwrite `hostile_listed_slot` with a real `0x0020` secondary for `listed_base_a`
        // (now advertising `0x0020`) AND update `listed_base_b` to advertise `0x0020` so
        // `unadvertised_sec_slot` pairs. Both classify as `PairedSecondary`: the stored
        // `0x0001` row in `hostile_listed_slot` MUST survive, while the stored `0x0020`
        // row in `unadvertised_sec_slot` is dismissed.
        publish_custom_key_package(
            &account,
            DEFAULT_CIPHERSUITE,
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &listed_base_a_hex,
            now + 2,
        );
        publish_custom_key_package(
            &account,
            PQ_SUITE,
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &hostile_listed_slot,
            now + 2,
        );
        publish_custom_key_package(
            &account,
            DEFAULT_CIPHERSUITE,
            &[DEFAULT_CIPHERSUITE, PQ_SUITE],
            &listed_base_b_hex,
            now + 2,
        );
        let report_paired = phone_reopened.check_sign_ins().await.unwrap();
        assert_eq!(
            report_paired.slots.get(&hostile_listed_slot),
            Some(&SlotOutcome::PairedSecondary)
        );
        assert_eq!(
            report_paired.slots.get(&unadvertised_sec_slot),
            Some(&SlotOutcome::PairedSecondary)
        );
        let app_storage = pq_app.account_storage("alice").unwrap().app_storage();
        assert_eq!(
            app_storage
                .sign_in(&hostile_listed_slot)
                .unwrap()
                .expect("stored 0x0001 sign-in row must survive PairedSecondary overwrite")
                .ciphersuite,
            DEFAULT_CIPHERSUITE_ID
        );
        assert!(
            app_storage
                .sign_in(&unadvertised_sec_slot)
                .unwrap()
                .is_none(),
            "previously unpaired 0x0020 secondary row must be dismissed once paired"
        );
        let final_listed: BTreeSet<String> = phone_reopened
            .unrecognized_sign_ins()
            .unwrap()
            .into_iter()
            .map(|row| row.slot_id_hex)
            .collect();
        assert!(final_listed.contains(&hostile_listed_slot));
        assert!(!final_listed.contains(&unadvertised_sec_slot));
    }
}

//! The account's device group (mdk#2628 item 3.1): a confirmed link creates
//! it under the id the link chose, adding only the confirmed KeyPackage. Both
//! devices trust it, and neither ever projects it as a chat. The new device
//! joins it only through the Welcome its link waits for, from the leaf the
//! link names (D28, D30); every other Welcome into the id is refused before
//! the join. The test-policy hooks stand in for a confirmed link here;
//! `device_pairing.rs` runs pairing itself.

use super::canonical_membership::{
    deliver_new, published_key_package, published_primary_key_package,
};
use super::*;
use crate::client::boxed;
use crate::{ConfirmedDeviceLink, LinkedDevice, LinkedDeviceStatus};
use cgka_traits::app_components::{
    DEVICE_ROSTER_COMPONENT_ID, DeviceEntryV1, DeviceRosterOperationV1, DeviceRosterUpdateV1,
    DeviceRosterV1, DeviceSettingsV1, DeviceStatusV1, DeviceTagClaim, RejectedSlotReasonV1,
    RejectedSlotV1, decode_device_roster_v1, encode_device_roster_update_v1,
};
use cgka_traits::engine::SendIntent;
use cgka_traits::{DEFAULT_CIPHERSUITE_ID, TransportFanoutAttemptState};
use marmot_session::DeviceRosterEdit;
use storage_sqlite::DeviceGroupTrust;

mod backup_writer;
mod backups;
mod chat_kinds;
mod devices;
mod heartbeats;
mod history;
pub(super) mod history_delivery;
mod idle_maintenance;
mod inactivity;
pub(super) mod private_key_packages;
mod removal;
mod sign_out;

pub(super) use removal::{
    commit_removal_decided_elsewhere, converge_device_group, found_chat_without_account_devices,
};

fn device_group_app_at(dir: &tempfile::TempDir, relay: Arc<ScriptedPushRelayClient>) -> MarmotApp {
    device_group_app_on(dir, relay, MarmotDeployment::white_noise())
}

fn device_group_app_on(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    deployment: MarmotDeployment,
) -> MarmotApp {
    device_group_app_with(dir, relay, device_group_config(deployment))
}

fn device_group_config(deployment: MarmotDeployment) -> MarmotAppConfig {
    MarmotAppConfig::white_noise()
        .with_deployment(deployment)
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
        .with_device_groups(true)
        .with_allow_loopback_blob_endpoints(true)
}

fn device_group_app_with(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    config: MarmotAppConfig,
) -> MarmotApp {
    MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config)
        .with_test_relay_client(relay)
}

/// Alice's phone and laptop, each with a published KeyPackage, and the link
/// confirming the laptop's under `device_group_id`.
/// Link a fresh device of `client`'s account into `group` at `slot` with
/// `entry`, standing in for another device's link. The Add binds the new
/// leaf's key to its entry, as every roster Commit that adds a leaf must
/// (marmot#521). Returns the device's directory and its leaf's key.
pub(in crate::tests) async fn link_fresh_device(
    client: &mut AppClient,
    relay: &Arc<ScriptedPushRelayClient>,
    group: &GroupId,
    slot: [u8; 32],
    entry: DeviceEntryV1,
) -> (tempfile::TempDir, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let label = client.state.label.clone();
    let home = client.app.account_home();
    let secret = home
        .load_signing_keys(&label)
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let account_id_hex = home.account(&label).unwrap().account_id_hex;
    AccountHome::open(dir.path())
        .import_account(&label, &secret)
        .unwrap();
    let app = device_group_app_at(&dir, relay.clone());
    remember_test_member_inbox(&app, &account_id_hex, "wss://relay.example");
    let mut device = boxed(|| app.client(&label)).await.unwrap();
    let key_package = boxed(|| published_key_package(&mut device, relay)).await;
    let metadata = marmot_session::key_package_metadata(&key_package).unwrap();
    let roster_update = encode_device_roster_update_v1(
        &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
            slot,
            DeviceEntryV1 {
                announced_key_package: Some(hex::decode(&metadata.key_package_ref_hex).unwrap()),
                tag_signature_key: Some(metadata.leaf_signature_key.clone()),
                ..entry
            },
        )])
        .unwrap(),
    )
    .unwrap();
    let effects = boxed(|| {
        client.runtime.send(SendIntent::LinkDevice {
            group_id: group.clone(),
            key_package,
            roster_update,
            deliver_until: cgka_traits::Timestamp(u64::MAX),
        })
    })
    .await
    .unwrap();
    client
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    (dir, metadata.leaf_signature_key)
}

pub(super) struct Devices {
    pub(super) _dirs: [tempfile::TempDir; 2],
    pub(super) relay: Arc<ScriptedPushRelayClient>,
    pub(super) phone_app: MarmotApp,
    pub(super) laptop_app: MarmotApp,
    pub(super) phone: AppClient,
    pub(super) laptop: AppClient,
    pub(super) link: ConfirmedDeviceLink,
}

pub(super) fn phone_and_laptop() -> impl std::future::Future<Output = Devices> {
    boxed(|| phone_and_laptop_on(MarmotDeployment::white_noise()))
}

/// [`phone_and_laptop`] under `deployment`, on the default suites: the link
/// confirms the laptop's KeyPackage at the suite the phone founds with,
/// `0x0020` since #3973.
pub(super) fn phone_and_laptop_on(
    deployment: MarmotDeployment,
) -> impl std::future::Future<Output = Devices> {
    let config = device_group_config(deployment);
    let link_suite = crate::client::device_group::device_group_founding_ciphersuite(
        &config.supported_ciphersuites,
    );
    phone_and_laptop_with(config, link_suite)
}

/// [`phone_and_laptop_on`] with post-quantum (`0x0020`) support on both
/// devices; the link confirms the laptop's `0x0020` KeyPackage, so the device
/// group the phone founds with it is post-quantum.
#[cfg(feature = "pq-ciphersuites-experimental")]
pub(super) fn pq_phone_and_laptop_on(
    deployment: MarmotDeployment,
) -> impl std::future::Future<Output = Devices> {
    const PQ_SUITE: u16 = 0x0020;
    phone_and_laptop_with(
        device_group_config(deployment)
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_SUITE]),
        PQ_SUITE,
    )
}

/// Alice's phone and laptop on `config`, with the link confirming the
/// laptop's KeyPackage at `link_suite`.
fn phone_and_laptop_with(
    config: MarmotAppConfig,
    link_suite: u16,
) -> impl std::future::Future<Output = Devices> {
    boxed(move || async move {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let home = AccountHome::open(dirs[0].path());
        let alice_id = home.create_account("alice").unwrap().account_id_hex;
        let secret = home
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        let laptop_home = AccountHome::open(dirs[1].path());
        laptop_home.import_account("alice", &secret).unwrap();
        crate::tests::share_account_pq_key(&home, &laptop_home, "alice");
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let phone_app = device_group_app_with(&dirs[0], relay.clone(), config.clone());
        let laptop_app = device_group_app_with(&dirs[1], relay.clone(), config);
        for app in [&phone_app, &laptop_app] {
            remember_test_member_inbox(app, &alice_id, "wss://relay.example");
        }
        let mut phone = boxed(|| phone_app.client("alice")).await.unwrap();
        published_key_package(&mut phone, &relay).await;
        let mut laptop = boxed(|| laptop_app.client("alice")).await.unwrap();
        let primary = published_primary_key_package(&mut laptop, &relay).await;
        let (key_package_event_id_hex, key_package_ref_hex, welcome_sender_key) =
            if link_suite == DEFAULT_CIPHERSUITE_ID {
                (
                    hex::encode(primary.source.as_ref().unwrap().event_id.as_slice()),
                    marmot_session::key_package_metadata(&primary)
                        .unwrap()
                        .key_package_ref_hex,
                    phone.runtime.own_signature_key(),
                )
            } else {
                // The KeyPackage `publish_key_package` put out in the
                // secondary slot next to the primary.
                let lifecycle = laptop_app
                    .account_storage("alice")
                    .unwrap()
                    .key_package_lifecycle(link_suite)
                    .unwrap()
                    .expect("the secondary KeyPackage was published");
                (
                    hex::encode(lifecycle.authored_event_id.unwrap().as_slice()),
                    hex::encode(lifecycle.current_key_package_ref.unwrap()),
                    phone
                        .runtime
                        .own_signature_key_for_ciphersuite(link_suite)
                        .unwrap(),
                )
            };
        let link = ConfirmedDeviceLink {
            key_package_event_id_hex,
            key_package_ref_hex,
            device_group_id: GroupId::new(vec![0x5a; 16]),
            welcome_sender_key,
        };
        Devices {
            _dirs: dirs,
            relay,
            phone_app,
            laptop_app,
            phone,
            laptop,
            link,
        }
    })
}

fn trust(app: &MarmotApp, group: &GroupId) -> Option<DeviceGroupTrust> {
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .device_group(&hex::encode(group.as_slice()))
        .unwrap()
        .map(|record| record.trust)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_miss_skips_device_group() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app,
        mut phone,
        laptop,
        link,
    } = phone_and_laptop().await;
    let group = phone.dev_create_device_group(link).await.unwrap();
    let peer = phone_app.account_home().create_account("bob").unwrap();
    drop(phone);
    drop(laptop);
    let plane = MarmotRelayPlane::new(None, relay);
    let mut client = phone_app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    assert!(matches!(
        client
            .runtime
            .group_record(&group)
            .unwrap_err()
            .as_engine_error(),
        Some(cgka_traits::error::EngineError::GroupNotHydrated(_))
    ));
    assert!(
        client
            .reusable_direct_group(&peer.account_id_hex)
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        client
            .runtime
            .group_record(&group)
            .unwrap_err()
            .as_engine_error(),
        Some(cgka_traits::error::EngineError::GroupNotHydrated(_))
    ));
    assert!(
        phone_app
            .chat_list_row("alice", &hex::encode(group.as_slice()))
            .unwrap()
            .is_none()
    );
    assert!(client.state_group_record(&group).is_none());
    drop(client);
    drop(laptop_app);
}

fn roster(client: &AppClient, group: &GroupId) -> DeviceRosterV1 {
    let bytes = client
        .runtime
        .app_component(group, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .unwrap();
    decode_device_roster_v1(&bytes).unwrap()
}

/// Whether `client` reads the link of `slot` in `group` as made: its leaf
/// there tags as `slot` and has committed since its Add (marmot#521).
fn link_made(client: &AppClient, group: &GroupId, slot: &[u8; 32]) -> bool {
    client
        .runtime
        .made_device_links(group, &roster(client, group))
        .unwrap()
        .contains(slot)
}

fn roster_devices(client: &AppClient, group: &GroupId) -> usize {
    roster(client, group).devices.len()
}

/// Nothing projects the group: no group row, chat-list row, pending invite or
/// in-memory projection, while its route stays live.
fn assert_hidden(app: &MarmotApp, client: &AppClient, group: &GroupId) {
    let group_hex = hex::encode(group.as_slice());
    assert!(
        app.groups("alice")
            .unwrap()
            .iter()
            .all(|row| row.group_id_hex != group_hex)
    );
    assert!(app.chat_list_row("alice", &group_hex).unwrap().is_none());
    assert!(app.pending_group_invites("alice").unwrap().is_empty());
    assert!(client.state_group_record(group).is_none());
    assert!(
        client
            .routing
            .group_subscriptions()
            .iter()
            .any(|route| &route.group_id == group),
        "the device group keeps its route"
    );
}

/// The device never joined `group`: its Welcome was refused before the join,
/// so nothing holds, trusts or projects it.
fn assert_not_held(app: &MarmotApp, client: &AppClient, group: &GroupId) {
    assert!(!client.runtime.live_group_ids().unwrap().contains(group));
    assert!(client.state_group_record(group).is_none());
    assert_eq!(client.trusted_device_group().unwrap(), None);
    assert!(app.pending_group_invites("alice").unwrap().is_empty());
}

/// The existing device creates the device group under the id the link chose,
/// adding exactly the confirmed KeyPackage. The new device joins through the
/// Welcome the link named, both devices trust the group, and neither ever
/// projects it, through a roster update and a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_link_creates_a_hidden_device_group_both_devices_trust() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app,
        mut phone,
        mut laptop,
        link,
    } = phone_and_laptop().await;
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    assert_eq!(
        trust(&laptop_app, &link.device_group_id),
        Some(DeviceGroupTrust::AwaitingWelcome)
    );

    let group = phone.dev_create_device_group(link.clone()).await.unwrap();
    assert_eq!(group, link.device_group_id);
    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();

    assert_eq!(trust(&phone_app, &group), Some(DeviceGroupTrust::Created));
    assert_eq!(trust(&laptop_app, &group), Some(DeviceGroupTrust::Linked));
    for (app, client) in [(&phone_app, &phone), (&laptop_app, &laptop)] {
        assert_eq!(client.trusted_device_group().unwrap(), Some(group.clone()));
        assert_eq!(roster_devices(client, &group), 2);
        assert_hidden(app, client, &group);
    }
    // A withdrawal after the join finds the link done and leaves it.
    assert!(!laptop.dev_withdraw_confirmed_device_link(&group).unwrap());
    assert_eq!(trust(&laptop_app, &group), Some(DeviceGroupTrust::Linked));
    // The creating device draws the tag key at random, and the laptop holds the
    // same one.
    let leaf_tag_key = roster(&phone, &group).leaf_tag_key;
    assert_ne!(*leaf_tag_key, [0; 32]);
    assert_eq!(roster(&laptop, &group).leaf_tag_key, leaf_tag_key);

    // A roster update reaches the laptop and is never projected either.
    let laptop_slot = roster(&laptop, &group)
        .devices
        .into_iter()
        .find(|(_, entry)| entry.linked_by.is_some())
        .expect("the laptop's entry");
    let update = encode_device_roster_update_v1(
        &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
            laptop_slot.0,
            DeviceEntryV1 {
                label: "Renamed".into(),
                ..laptop_slot.1
            },
        )])
        .unwrap(),
    )
    .unwrap();
    let effects = phone
        .runtime
        .send(SendIntent::UpdateAppComponents {
            group_id: group.clone(),
            updates: vec![cgka_traits::app_components::AppComponentData {
                component_id: DEVICE_ROSTER_COMPONENT_ID,
                data: update,
            }],
        })
        .await
        .unwrap();
    phone
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    for (app, client) in [(&phone_app, &phone), (&laptop_app, &laptop)] {
        assert_eq!(roster(client, &group).leaf_tag_key, leaf_tag_key);
        assert_eq!(roster_devices(client, &group), 2);
        assert_eq!(
            roster(client, &group).devices[&laptop_slot.0].label,
            "Renamed"
        );
        assert_hidden(app, client, &group);
    }

    // A restart reconciles live engine groups; the device group stays hidden.
    drop(laptop);
    let laptop = laptop_app.client("alice").await.unwrap();
    assert_eq!(laptop.trusted_device_group().unwrap(), Some(group.clone()));
    assert_hidden(&laptop_app, &laptop, &group);
}

/// A Welcome into a device group no confirmed link waits for is refused
/// before the join, so the device never holds the group, and a link recorded
/// after it cannot claim a group someone else founded first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_group_welcome_no_link_waits_for_is_refused() {
    let Devices {
        _dirs,
        relay,
        laptop_app,
        mut phone,
        mut laptop,
        link,
        ..
    } = phone_and_laptop().await;
    let group = phone.dev_create_device_group(link).await.unwrap();
    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();

    assert_eq!(trust(&laptop_app, &group), None);
    assert_not_held(&laptop_app, &laptop, &group);
}

/// Someone holding the account key reads the id a link confirmed and founds
/// a device group under it first, with the new device's KeyPackage. The new
/// device refuses that Welcome, whose sender is not the leaf the link names,
/// and the link still waits for, and joins, the real one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_welcome_from_another_device_is_refused_and_the_real_one_still_joins() {
    let Devices {
        _dirs,
        relay,
        laptop_app,
        mut phone,
        mut laptop,
        link,
        ..
    } = phone_and_laptop().await;
    let home = laptop_app.account_home();
    let alice_id = home.account("alice").unwrap().account_id_hex;
    let secret = home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let holder_dir = tempfile::tempdir().unwrap();
    AccountHome::open(holder_dir.path())
        .import_account("alice", &secret)
        .unwrap();
    let holder_app = device_group_app_at(&holder_dir, relay.clone());
    remember_test_member_inbox(&holder_app, &alice_id, "wss://relay.example");
    let mut holder = holder_app.client("alice").await.unwrap();
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();

    let forged = holder.dev_create_device_group(link.clone()).await.unwrap();
    assert_eq!(forged, link.device_group_id);
    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(
        trust(&laptop_app, &forged),
        Some(DeviceGroupTrust::AwaitingWelcome)
    );
    assert_not_held(&laptop_app, &laptop, &forged);

    let group = phone.dev_create_device_group(link).await.unwrap();
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(trust(&laptop_app, &group), Some(DeviceGroupTrust::Linked));
    assert_eq!(laptop.trusted_device_group().unwrap(), Some(group.clone()));
    assert_eq!(roster_devices(&laptop, &group), 2);
    assert_hidden(&laptop_app, &laptop, &group);
}

/// A link whose wait ran out, or that was withdrawn, joins no Welcome. The
/// engine stops waiting before the row goes, so the Welcome that comes after
/// is refused like any other no link waits for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_or_withdrawn_link_joins_no_welcome() {
    let Devices {
        _dirs,
        relay,
        laptop_app,
        mut phone,
        mut laptop,
        link,
        ..
    } = phone_and_laptop().await;

    // The wait counts from when the link was recorded, and an open ends it.
    let expired = GroupId::new(vec![0x6b; 16]);
    laptop
        .dev_record_confirmed_device_link(ConfirmedDeviceLink {
            device_group_id: expired.clone(),
            ..link.clone()
        })
        .unwrap();
    assert!(
        laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .set_device_group_trust(
                &hex::encode(expired.as_slice()),
                DeviceGroupTrust::AwaitingWelcome,
                DeviceGroupTrust::AwaitingWelcome,
                None,
                1,
            )
            .unwrap()
    );
    drop(laptop);
    let mut laptop = laptop_app.client("alice").await.unwrap();
    assert_eq!(trust(&laptop_app, &expired), None);
    assert!(
        !laptop
            .runtime
            .withdraw_device_group_welcome(&expired)
            .unwrap(),
        "the open withdrew the engine's expectation"
    );

    // A withdrawn link.
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    assert!(
        laptop
            .dev_withdraw_confirmed_device_link(&link.device_group_id)
            .unwrap()
    );
    assert_eq!(trust(&laptop_app, &link.device_group_id), None);
    let group = phone.dev_create_device_group(link).await.unwrap();
    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(trust(&laptop_app, &group), None);
    assert_not_held(&laptop_app, &laptop, &group);
}

/// A waiting row with no engine expectation behind it, as a crash between
/// a record's two writes leaves, admits nothing. The next open drops it, so
/// it never refuses a new link until its wait runs out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_row_left_without_its_expectation_is_dropped() {
    let Devices {
        _dirs,
        relay,
        laptop_app,
        mut phone,
        laptop,
        link,
        ..
    } = phone_and_laptop().await;
    assert!(
        laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .insert_device_group(&storage_sqlite::DeviceGroupRecord {
                group_id_hex: hex::encode(link.device_group_id.as_slice()),
                trust: DeviceGroupTrust::AwaitingWelcome,
                key_package_ref_hex: Some(link.key_package_ref_hex.clone()),
                recorded_at: crate::unix_now_seconds(),
            })
            .unwrap()
    );
    drop(laptop);
    let mut laptop = laptop_app.client("alice").await.unwrap();
    assert_eq!(trust(&laptop_app, &link.device_group_id), None);

    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link).await.unwrap();
    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(trust(&laptop_app, &group), Some(DeviceGroupTrust::Linked));
}

/// The founding Add takes only the KeyPackage the link confirmed, and only
/// from a device that advertises the roster and has no device group yet. Each
/// refusal comes before anything is published or recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_founding_add_takes_only_the_confirmed_key_package() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        link,
        ..
    } = phone_and_laptop().await;
    let before = relay.published_events.lock().unwrap().len();
    let other_ref = ConfirmedDeviceLink {
        key_package_ref_hex: "00".repeat(32),
        ..link.clone()
    };
    let other_event = ConfirmedDeviceLink {
        key_package_event_id_hex: "00".repeat(32),
        ..link.clone()
    };
    for refused in [other_ref, other_event] {
        let result = phone.dev_create_device_group(refused).await;
        assert!(
            matches!(
                result,
                Err(AppError::DeviceGroupRefused("key_package_not_published"))
            ),
            "{result:?}"
        );
    }
    assert_eq!(relay.published_events.lock().unwrap().len(), before);
    assert_eq!(trust(&phone_app, &link.device_group_id), None);

    let group = phone.dev_create_device_group(link.clone()).await.unwrap();
    let second = ConfirmedDeviceLink {
        device_group_id: GroupId::new(vec![0x6b; 16]),
        ..link
    };
    let result = phone.dev_create_device_group(second.clone()).await;
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("device_group_exists"))
        ),
        "{result:?}"
    );
    assert_eq!(trust(&phone_app, &second.device_group_id), None);
    assert_eq!(phone.trusted_device_group().unwrap(), Some(group));
}

/// A device that does not advertise the roster can neither create a device
/// group nor record a link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_without_the_roster_takes_no_link() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = ordinary_app_on(&dir, relay);
    assert!(
        !app.supported_app_component_ids()
            .contains(&DEVICE_ROSTER_COMPONENT_ID)
    );
    let mut client = app.client("alice").await.unwrap();
    let link = ConfirmedDeviceLink {
        key_package_event_id_hex: "11".repeat(32),
        key_package_ref_hex: "22".repeat(32),
        device_group_id: GroupId::new(vec![0x5a; 16]),
        welcome_sender_key: client.runtime.own_signature_key(),
    };
    let result = client.dev_create_device_group(link.clone()).await;
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("roster_unsupported"))
        ),
        "{result:?}"
    );
    let result = client.dev_record_confirmed_device_link(link);
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("roster_unsupported"))
        ),
        "{result:?}"
    );
}

/// A creation a crash interrupted after recording its id settles on restart:
/// `created` only if the engine holds the group as this device created it,
/// gone otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_creation_settles_on_restart() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app,
        mut phone,
        mut laptop,
        link,
    } = phone_and_laptop().await;
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link).await.unwrap();
    let storage = phone_app.account_storage("alice").unwrap().app_storage();
    let creating = |id: &GroupId| storage_sqlite::DeviceGroupRecord {
        group_id_hex: hex::encode(id.as_slice()),
        trust: DeviceGroupTrust::Creating,
        key_package_ref_hex: Some("ab".into()),
        recorded_at: 1,
    };
    let group_hex = hex::encode(group.as_slice());

    // The engine holds the group.
    assert!(
        storage
            .delete_device_group(&group_hex, DeviceGroupTrust::Created)
            .unwrap()
    );
    assert!(storage.insert_device_group(&creating(&group)).unwrap());
    phone.take_linked_devices_changed();
    phone.reconcile_device_groups().unwrap();
    assert_eq!(trust(&phone_app, &group), Some(DeviceGroupTrust::Created));
    assert!(phone.take_linked_devices_changed());

    // The engine never created it.
    let never = GroupId::new(vec![0x7c; 16]);
    assert!(
        storage
            .delete_device_group(&group_hex, DeviceGroupTrust::Created)
            .unwrap()
    );
    assert!(storage.insert_device_group(&creating(&never)).unwrap());
    phone.reconcile_device_groups().unwrap();
    assert_eq!(trust(&phone_app, &never), None);
    assert!(!phone.take_linked_devices_changed());

    // The engine holds a chat under the id: the chat stays a chat.
    let chat = phone
        .create_group("chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert!(storage.insert_device_group(&creating(&chat)).unwrap());
    phone.reconcile_hydrated_account_state().unwrap();
    assert_eq!(trust(&phone_app, &chat), None);
    assert!(phone.state_group_record(&chat).is_some());

    // The engine holds the device group as a Welcome installed it: the row
    // goes, and the group settles as one no row names.
    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    let laptop_storage = laptop_app.account_storage("alice").unwrap().app_storage();
    assert!(
        laptop_storage
            .delete_device_group(&group_hex, DeviceGroupTrust::Linked)
            .unwrap()
    );
    assert!(
        laptop_storage
            .insert_device_group(&creating(&group))
            .unwrap()
    );
    laptop.reconcile_hydrated_account_state().unwrap();
    assert_eq!(
        trust(&laptop_app, &group),
        Some(DeviceGroupTrust::Untrusted)
    );
    assert_hidden(&laptop_app, &laptop, &group);
}

/// A deferred open answers every live group read with `GroupNotHydrated`
/// until hydration runs, and the reconcile can run before it does. An
/// interrupted creation settles from the engine's durable record all the
/// same; an unhydrated group never costs it its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_creation_settles_before_hydration() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        link,
        ..
    } = phone_and_laptop().await;
    let group = phone.dev_create_device_group(link).await.unwrap();
    assert!(
        phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .set_device_group_trust(
                &hex::encode(group.as_slice()),
                DeviceGroupTrust::Created,
                DeviceGroupTrust::Creating,
                None,
                1,
            )
            .unwrap()
    );
    drop(phone);
    let plane = MarmotRelayPlane::new(None, relay.clone());
    let mut phone = phone_app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    assert!(
        phone.runtime.group_record(&group).is_err(),
        "the group is not hydrated yet"
    );
    phone.reconcile_device_groups().unwrap();
    assert_eq!(trust(&phone_app, &group), Some(DeviceGroupTrust::Created));
    assert!(phone.is_device_group(&group).unwrap());
}

/// A join the app never saw, because a crash came between the engine's join
/// and the app's observation, settles on restart: linked when its link
/// waited for it, even past the wait, since the engine joins nothing after
/// it. A link never claims a group the device already holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_the_app_never_saw_settles() {
    let Devices {
        _dirs,
        relay,
        laptop_app,
        mut phone,
        mut laptop,
        link,
        ..
    } = phone_and_laptop().await;
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group = phone.dev_create_device_group(link.clone()).await.unwrap();
    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    let storage = || laptop_app.account_storage("alice").unwrap().app_storage();
    let group_hex = hex::encode(group.as_slice());

    // The link was recorded and the join never seen.
    assert!(
        storage()
            .set_device_group_trust(
                &group_hex,
                DeviceGroupTrust::Linked,
                DeviceGroupTrust::AwaitingWelcome,
                None,
                1,
            )
            .unwrap()
    );
    drop(laptop);
    let laptop = laptop_app.client("alice").await.unwrap();
    assert_eq!(trust(&laptop_app, &group), Some(DeviceGroupTrust::Linked));
    assert_hidden(&laptop_app, &laptop, &group);

    // No link and no row.
    assert!(
        storage()
            .delete_device_group(&group_hex, DeviceGroupTrust::Linked)
            .unwrap()
    );
    drop(laptop);
    let mut laptop = laptop_app.client("alice").await.unwrap();
    assert_eq!(
        trust(&laptop_app, &group),
        Some(DeviceGroupTrust::Untrusted)
    );

    // A link that names the held group is refused.
    laptop.take_linked_devices_changed();
    let result = laptop.dev_record_confirmed_device_link(link);
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("device_group_exists"))
        ),
        "{result:?}"
    );
    assert_eq!(
        trust(&laptop_app, &group),
        Some(DeviceGroupTrust::Untrusted)
    );
    assert!(!laptop.take_linked_devices_changed());
    assert_hidden(&laptop_app, &laptop, &group);
}

/// A link never names a chat: either device refuses one that does before
/// anything is published or recorded, and a group that does not require the
/// roster is never trusted: settling it drops the row that waited for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_never_names_a_chat() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app,
        mut phone,
        mut laptop,
        link,
    } = phone_and_laptop().await;
    let chat = phone
        .create_group("chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let before = relay.published_events.lock().unwrap().len();
    let result = phone
        .dev_create_device_group(ConfirmedDeviceLink {
            device_group_id: chat.clone(),
            ..link.clone()
        })
        .await;
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("device_group_exists"))
        ),
        "{result:?}"
    );
    assert_eq!(relay.published_events.lock().unwrap().len(), before);
    assert_eq!(trust(&phone_app, &chat), None);
    assert!(phone.state_group_record(&chat).is_some());

    let laptop_chat = laptop
        .create_group("chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let result = laptop.dev_record_confirmed_device_link(ConfirmedDeviceLink {
        device_group_id: laptop_chat.clone(),
        ..link
    });
    assert!(
        matches!(
            result,
            Err(AppError::DeviceGroupRefused("device_group_exists"))
        ),
        "{result:?}"
    );
    assert_eq!(trust(&laptop_app, &laptop_chat), None);

    assert!(
        laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .insert_device_group(&storage_sqlite::DeviceGroupRecord {
                group_id_hex: hex::encode(laptop_chat.as_slice()),
                trust: DeviceGroupTrust::AwaitingWelcome,
                key_package_ref_hex: Some("ab".into()),
                recorded_at: 1,
            })
            .unwrap()
    );
    assert!(!laptop.settle_held_device_group(&laptop_chat).unwrap());
    assert_eq!(trust(&laptop_app, &laptop_chat), None);
    assert!(laptop.state_group_record(&laptop_chat).is_some());
}

/// A Welcome into the id a waiting link reserved, for a group that does not
/// require the roster, is refused: the new device neither joins the chat nor
/// lists its invite, and the device group's Welcome still joins under the id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chat_welcome_under_a_waiting_link_is_refused() {
    let Devices {
        _dirs,
        relay,
        laptop_app,
        mut phone,
        mut laptop,
        link,
        ..
    } = phone_and_laptop().await;
    let alice_id = laptop_app
        .account_home()
        .account("alice")
        .unwrap()
        .account_id_hex;
    let bob_dir = tempfile::tempdir().unwrap();
    AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let bob_app = device_group_app_at(&bob_dir, relay.clone());
    remember_test_member_inbox(&bob_app, &alice_id, "wss://relay.example");
    let mut bob = bob_app.client("bob").await.unwrap();
    let chat = bob
        .create_group("chat", &[&alice_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let link = ConfirmedDeviceLink {
        device_group_id: chat.clone(),
        ..link
    };
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();

    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(
        trust(&laptop_app, &chat),
        Some(DeviceGroupTrust::AwaitingWelcome)
    );
    assert_not_held(&laptop_app, &laptop, &chat);

    assert_eq!(phone.dev_create_device_group(link).await.unwrap(), chat);
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(trust(&laptop_app, &chat), Some(DeviceGroupTrust::Linked));
    assert_eq!(laptop.trusted_device_group().unwrap(), Some(chat.clone()));
    assert_hidden(&laptop_app, &laptop, &chat);
}

/// A deferred open holds the device group before hydration gives it a route.
/// A routing rebuild then skips it rather than failing, so a KeyPackage still
/// publishes, and hydration restores the route. The phone has already
/// replaced its untagged KeyPackage, so the one it republishes is announced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_open_routes_before_the_device_group_hydrates() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        link,
        ..
    } = phone_and_laptop().await;
    let group = phone.dev_create_device_group(link).await.unwrap();
    phone.run_due_maintenance().await.unwrap();
    drop(phone);
    let plane = MarmotRelayPlane::new(None, relay.clone());
    let mut phone = phone_app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    assert!(
        phone.runtime.group_record(&group).is_err(),
        "the group is not hydrated yet"
    );
    phone.refresh_routing().unwrap();
    phone.publish_key_package().await.unwrap();
    crate::runtime::account_worker::drain_deferred_hydration(&mut phone)
        .await
        .unwrap();
    assert_hidden(&phone_app, &phone, &group);
}

/// A founding Welcome that fails to publish stays queued for the startup
/// retry, but the host never sees it: neither the pending-Welcome list nor its
/// events name the device group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_group_welcome_stays_out_of_host_redelivery() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        link,
        ..
    } = phone_and_laptop().await;
    relay.fail_publishes_of_kind(1059);
    let group = phone.dev_create_device_group(link).await.unwrap();
    let group_hex = hex::encode(group.as_slice());
    let pending = phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .list_pending_welcome_deliveries()
        .unwrap();
    let device_welcome = pending
        .iter()
        .find(|record| record.group_id_hex == group_hex)
        .expect("the Welcome stays queued");
    assert!(phone.pending_welcome_deliveries().unwrap().is_empty());
    assert!(phone.take_pending_welcome_delivery_events().is_empty());

    relay.allow_all_publish_kinds();
    let published_before = relay.published_event_ids();
    let error = phone
        .redeliver_welcome(&device_welcome.message_id_hex)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.as_engine_error(),
            Some(cgka_traits::EngineError::Storage(
                cgka_traits::storage::StorageError::NotFound
            ))
        ),
        "host redeliver_welcome must reject the device group's Welcome as engine Storage::NotFound, got {error:?}"
    );
    let missing_error = phone.redeliver_welcome(&"ff".repeat(32)).await.unwrap_err();
    assert!(
        matches!(
            missing_error.as_engine_error(),
            Some(cgka_traits::EngineError::Storage(
                cgka_traits::storage::StorageError::NotFound
            ))
        ),
        "host redeliver_welcome must report an unknown Welcome as engine Storage::NotFound, got {missing_error:?}"
    );
    assert_eq!(
        relay.published_event_ids(),
        published_before,
        "rejected device-group Welcome must not be published"
    );
    assert!(
        phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .list_pending_welcome_deliveries()
            .unwrap()
            .iter()
            .any(|record| record.message_id_hex == device_welcome.message_id_hex),
        "rejected host redelivery must leave the internal pending Welcome queued"
    );
}

/// The host never learns of the device group through a surface built from
/// engine or recovery state rather than the projection: epoch-stall
/// escalations, recovery-status and superseded-change updates, convergence
/// park notices, history notices and their changes, and quarantine. A chat on
/// the same surfaces still shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_never_learns_of_the_device_group() {
    let Devices {
        _dirs,
        phone_app,
        mut phone,
        link,
        ..
    } = phone_and_laptop().await;
    let group = phone.dev_create_device_group(link).await.unwrap();
    let chat = phone
        .create_group("chat", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let chat_hex = hex::encode(chat.as_slice());

    phone
        .history_recovery
        .test_state()
        .pending_epoch_stall_escalations
        .clear();
    phone
        .history_recovery
        .test_state()
        .pending_recovery_status_updates
        .clear();
    phone.pending_superseded_change_events.clear();
    let mut effects = marmot_session::AccountDeviceEffects::default();
    for id in [&group, &chat] {
        phone.report_epoch_stall_escalation(id, 1, 3, 3, "test");
        phone.mark_recovery_status_changed(id);
        effects
            .superseded_intents
            .push(cgka_traits::engine::SupersededIntentReport {
                group_id: id.clone(),
                commit_id: cgka_traits::MessageId::new(id.as_slice().to_vec()),
                kind: cgka_traits::engine::SupersededIntentKind::AppComponents,
                outcome: cgka_traits::engine::SupersededIntentOutcome::Conflict,
                reason: "test",
            });
    }
    phone.note_superseded_intent_reports(&effects);
    let escalated: Vec<_> = phone
        .history_recovery
        .test_state()
        .pending_epoch_stall_escalations
        .iter()
        .map(|escalation| escalation.group_id.clone())
        .collect();
    assert_eq!(escalated, vec![chat.clone()]);
    let status: Vec<_> = phone
        .history_recovery
        .test_state()
        .pending_recovery_status_updates
        .iter()
        .cloned()
        .collect();
    assert_eq!(status, vec![chat.clone()]);
    let superseded: Vec<_> = phone
        .take_pending_superseded_change_events()
        .into_iter()
        .map(|report| report.group_id)
        .collect();
    assert_eq!(superseded, vec![chat.clone()]);

    // A convergence pass each group parked (mdk#2684).
    phone.take_convergence_park_notices();
    for id in [&group, &chat] {
        phone.note_convergence_park(id, true);
    }
    assert_eq!(phone.take_convergence_park_notices(), vec![chat.clone()]);

    // An epoch gap each group's recovery parked.
    let storage = phone_app.account_storage("alice").unwrap();
    phone.take_history_notice_changes();
    let intents: Vec<_> = [&group, &chat]
        .into_iter()
        .map(|id| storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(id.as_slice()),
            stalled_epoch: phone.runtime.group_record(id).unwrap().epoch.0,
        })
        .collect();
    storage
        .app_storage()
        .arm_epoch_backfill_intents(&intents)
        .unwrap();
    let gaps: Vec<_> = storage
        .app_storage()
        .pending_recovery_demands()
        .unwrap()
        .into_iter()
        .filter(|demand| demand.cause == storage_sqlite::RecoveryCause::EpochGap)
        .map(|demand| demand.ticket.id)
        .collect();
    assert_eq!(gaps.len(), 2);
    for gap in gaps {
        crate::client::history_recovery::history_notices::park_recovery_for_test(&storage, gap);
    }
    let notices: Vec<_> = phone
        .history_notices()
        .unwrap()
        .into_iter()
        .map(|notice| notice.group_id_hex)
        .collect();
    assert_eq!(notices, vec![Some(chat_hex.clone())]);
    assert_eq!(
        phone.take_history_notice_changes(),
        Some(vec![chat.clone()])
    );

    // Both groups fail hydration on the next open.
    for id in [&group, &chat] {
        let mut damaged = cgka_traits::storage::GroupStorage::get_group(&storage, id).unwrap();
        damaged.protocol_profile = cgka_traits::group::ProtocolProfile::Legacy;
        cgka_traits::storage::GroupStorage::put_group_keeping_roster(&storage, &damaged).unwrap();
    }
    drop(phone);
    let phone = phone_app.client("alice").await.unwrap();
    assert_eq!(phone.runtime.quarantined_groups().len(), 2);
    let quarantined: Vec<_> = phone
        .quarantined_groups()
        .into_iter()
        .map(|quarantined| quarantined.group_id_hex)
        .collect();
    assert_eq!(quarantined, vec![chat_hex]);
}

pub(super) fn stable_slot(app: &MarmotApp) -> String {
    app.account_storage("alice")
        .unwrap()
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap()
        .stable_slot_id
}

/// Each device lists the trusted roster's devices, itself first, then by when
/// each was linked. Every roster field reaches the host, and every hidden
/// device-group event raises the change flag.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_device_lists_the_trusted_roster_itself_first() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app,
        mut phone,
        mut laptop,
        link,
    } = phone_and_laptop().await;
    let phone_slot = stable_slot(&phone_app);
    let laptop_slot = stable_slot(&laptop_app);
    // An open owes hosts one announcement; reading raises none.
    assert!(phone.take_linked_devices_changed());
    assert!(phone.linked_devices().unwrap().is_empty());
    assert!(!phone.take_linked_devices_changed());
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    assert!(laptop.linked_devices().unwrap().is_empty());

    let group = phone.dev_create_device_group(link).await.unwrap();
    assert!(phone.take_linked_devices_changed());
    laptop.take_linked_devices_changed();
    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert!(laptop.take_linked_devices_changed());

    let founding = phone.linked_devices().unwrap();
    let linked_at = founding[0].linked_at;
    assert!(linked_at > 0);
    let founder = |this| LinkedDevice {
        slot_id_hex: phone_slot.clone(),
        is_this_device: this,
        label: String::new(),
        client: String::new(),
        platform: String::new(),
        linked_at,
        linked_by_slot_id_hex: None,
        status: LinkedDeviceStatus::Active,
        add_to_all_chats: true,
        bring_history: true,
        keep_while_inactive: false,
        last_active_at: None,
        inactive: false,
        removal_pending: false,
    };
    // The dev hook links the new device with both settings off.
    let new_device = |this| LinkedDevice {
        slot_id_hex: laptop_slot.clone(),
        is_this_device: this,
        linked_by_slot_id_hex: Some(phone_slot.clone()),
        add_to_all_chats: false,
        bring_history: false,
        ..founder(this)
    };
    assert_eq!(founding, vec![founder(true), new_device(false)]);
    assert_eq!(
        laptop.linked_devices().unwrap(),
        vec![new_device(true), founder(false)]
    );
    laptop.take_linked_devices_changed();

    // Two more devices, linked earlier than both, with every field set.
    let phone_slot_bytes: [u8; 32] = hex::decode(&phone_slot).unwrap().try_into().unwrap();
    let entry = |label: &str, linked_at, status, settings| DeviceEntryV1 {
        label: label.into(),
        rename_id: Some([6; 16]),
        client: format!("{label} client"),
        platform: format!("{label} platform"),
        linked_at,
        linked_by: Some(phone_slot_bytes),
        settings,
        status,
        announced_key_package: Some(vec![7; 32]),
        tag_signature_key: Some(label.as_bytes().to_vec()),
        history_key: Some(vec![8; 32]),
    };
    let (_tablet_dir, _) = link_fresh_device(
        &mut phone,
        &relay,
        &group,
        [9; 32],
        entry(
            "Tablet",
            1,
            DeviceStatusV1::Inactive,
            DeviceSettingsV1 {
                add_to_all_chats: true,
                bring_history: true,
                keep_while_inactive: false,
            },
        ),
    )
    .await;
    let (_desk_dir, _) = link_fresh_device(
        &mut phone,
        &relay,
        &group,
        [8; 32],
        entry(
            "Desk",
            2,
            DeviceStatusV1::Leaving,
            DeviceSettingsV1 {
                add_to_all_chats: false,
                bring_history: true,
                keep_while_inactive: true,
            },
        ),
    )
    .await;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert!(laptop.take_linked_devices_changed());

    let tablet = LinkedDevice {
        slot_id_hex: "09".repeat(32),
        is_this_device: false,
        label: "Tablet".into(),
        client: "Tablet client".into(),
        platform: "Tablet platform".into(),
        linked_at: 1,
        linked_by_slot_id_hex: Some(phone_slot.clone()),
        status: LinkedDeviceStatus::Inactive,
        add_to_all_chats: true,
        bring_history: true,
        keep_while_inactive: false,
        last_active_at: None,
        inactive: false,
        removal_pending: false,
    };
    let desk = LinkedDevice {
        slot_id_hex: "08".repeat(32),
        label: "Desk".into(),
        client: "Desk client".into(),
        platform: "Desk platform".into(),
        linked_at: 2,
        status: LinkedDeviceStatus::Leaving,
        add_to_all_chats: false,
        bring_history: true,
        keep_while_inactive: true,
        removal_pending: false,
        ..tablet.clone()
    };
    assert_eq!(
        laptop.linked_devices().unwrap(),
        vec![
            new_device(true),
            tablet.clone(),
            desk.clone(),
            founder(false)
        ]
    );
    assert_eq!(
        phone.linked_devices().unwrap(),
        vec![founder(true), tablet, desk, new_device(false)]
    );

    // A restart reads the same roster.
    drop(laptop);
    let mut laptop = laptop_app.client("alice").await.unwrap();
    assert_eq!(laptop.linked_devices().unwrap()[0], new_device(true));
    assert_eq!(laptop.linked_devices().unwrap().len(), 4);
}

/// An app that opens the root with device groups off, such as a push
/// extension on an older library or a host that turns them off.
fn ordinary_app_on(dir: &tempfile::TempDir, relay: Arc<ScriptedPushRelayClient>) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(false),
    )
    .with_test_relay_client(relay)
}

/// An opener with device groups off, such as a push extension on an older
/// library, of a root that holds a device group is refused before its
/// session opens (mdk#3012). It hydrates, drains, subscribes and sends
/// nothing, so a device-group commit a device-groups opener left
/// mid-publication stays staged for the next one. A root without device-group
/// state, and an opener with device groups on, still open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_opener_of_a_device_group_root_is_refused() {
    let Devices {
        _dirs,
        relay,
        mut phone,
        laptop,
        link,
        ..
    } = phone_and_laptop().await;
    let group = phone.dev_create_device_group(link).await.unwrap();
    relay.fail_publishes_as_possibly_exposed();
    phone
        .runtime
        .send(cgka_traits::engine::SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    let staged = |client: &AppClient| {
        (
            client.runtime.epoch_state(&group),
            client
                .runtime
                .outbound_fanouts_for_group(&group)
                .unwrap()
                .iter()
                .map(|fanout| fanout.message_id().clone())
                .collect::<Vec<_>>(),
        )
    };
    let left = staged(&phone);
    assert!(
        matches!(left.0, Some(cgka_traits::EpochState::PendingPublish(_))) && left.1.len() == 1,
        "the phone leaves its commit mid-publication"
    );
    drop(phone);
    drop(laptop);

    let fresh = Arc::new(ScriptedPushRelayClient::default());
    let ordinary = |dir| ordinary_app_on(dir, fresh.clone());
    assert!(matches!(
        ordinary(&_dirs[0]).client("alice").await,
        Err(AppError::ExperimentalDeviceGroupsRequired)
    ));
    assert!(fresh.attempted_events().is_empty());
    assert_eq!(fresh.subscription_count(), 0);
    // The laptop's root holds no device group yet: it opens as before.
    ordinary(&_dirs[1]).client("alice").await.unwrap();

    let phone = device_group_app_on(&_dirs[0], fresh.clone(), MarmotDeployment::white_noise())
        .client("alice")
        .await
        .unwrap();
    assert_eq!(staged(&phone), left, "the commit waits for this opener");
}

/// Only device-group state the engine can still act on refuses an ordinary
/// opener: a link's Welcome wait it can still accept, as here, or a group it
/// holds. A row left by a wait that ran out, or by a creation that never
/// reached the engine, refuses nothing, and the open's reconciliation drops
/// it, withdrawing the expired wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_device_group_rows_do_not_refuse_an_ordinary_opener() {
    use cgka_traits::storage::DeviceGroupWelcomeStorage as _;
    let Devices {
        _dirs,
        laptop_app,
        mut laptop,
        link,
        ..
    } = phone_and_laptop().await;
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    drop((laptop, laptop_app));
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = ordinary_app_on(&_dirs[1], relay);
    assert!(matches!(
        app.client("alice").await,
        Err(AppError::ExperimentalDeviceGroupsRequired)
    ));

    // The wait runs out with no Welcome.
    let waited = link.device_group_id.clone();
    let storage = app.account_storage("alice").unwrap();
    let mut expected = storage
        .device_group_welcome_expectation(&waited)
        .unwrap()
        .unwrap();
    expected.expires_at = 1;
    storage
        .put_device_group_welcome_expectation(&expected)
        .unwrap();
    let rows = storage.app_storage();
    let row = |id: &GroupId, trust| storage_sqlite::DeviceGroupRecord {
        group_id_hex: hex::encode(id.as_slice()),
        trust,
        key_package_ref_hex: Some(link.key_package_ref_hex.clone()),
        recorded_at: 1,
    };
    assert!(
        rows.delete_device_group(
            &hex::encode(waited.as_slice()),
            DeviceGroupTrust::AwaitingWelcome
        )
        .unwrap()
    );
    assert!(
        rows.insert_device_group(&row(&waited, DeviceGroupTrust::AwaitingWelcome))
            .unwrap()
    );
    drop(app.client("alice").await.unwrap());
    assert_eq!(trust(&app, &waited), None);
    assert!(
        storage
            .device_group_welcome_expectation(&waited)
            .unwrap()
            .is_none(),
        "the expired wait is withdrawn"
    );

    // A creation ended before the engine wrote anything of the group.
    let never = GroupId::new(vec![0x7c; 16]);
    assert!(
        rows.insert_device_group(&row(&never, DeviceGroupTrust::Creating))
            .unwrap()
    );
    drop(app.client("alice").await.unwrap());
    assert_eq!(trust(&app, &never), None);
}

/// Through the runtime, the new device's account worker announces the join it
/// hid, and `linked_devices` reads the roster the Welcome brought.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_runtime_announces_a_device_group_join_and_lists_its_devices() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app,
        mut phone,
        mut laptop,
        link,
    } = phone_and_laptop().await;
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    drop(laptop);
    let account_id_hex = laptop_app
        .account_home()
        .account("alice")
        .unwrap()
        .account_id_hex;
    let runtime = MarmotAppRuntime::new(laptop_app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    assert!(runtime.linked_devices("alice").await.unwrap().is_empty());
    next_linked_devices_changed(&mut events, &account_id_hex).await;

    phone.dev_create_device_group(link).await.unwrap();
    // Separate apps share no live relay: route the founding Welcome in.
    let welcome = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .find(|event| {
            event.kind == 1059
                && event.tags.iter().any(|tag| {
                    tag.first().is_some_and(|v| v == "p") && tag.get(1) == Some(&account_id_hex)
                })
        })
        .cloned()
        .expect("the founding Welcome");
    laptop_app
        .inner
        .relay_plane
        .handle_relay_event_for_test(NostrRelayEvent {
            endpoint: TransportEndpoint("wss://relay.example".to_owned()),
            subscription_id: Some("device-group-welcome".to_owned()),
            event: welcome,
        })
        .await
        .unwrap();
    next_linked_devices_changed(&mut events, &account_id_hex).await;

    let devices = runtime.linked_devices("alice").await.unwrap();
    assert_eq!(
        devices
            .iter()
            .map(|device| (device.slot_id_hex.clone(), device.is_this_device))
            .collect::<Vec<_>>(),
        vec![
            (stable_slot(&laptop_app), true),
            (stable_slot(&phone_app), false)
        ]
    );
    runtime.shutdown().await;
}

/// A trusted device group whose roster cannot be read refuses with a fixed
/// code that never names the group, whether the read's own hydration or the
/// open quarantined it, and a terminal one lists nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_roster_never_names_the_group_and_a_terminal_one_lists_nothing() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        link,
        ..
    } = phone_and_laptop().await;
    let group = phone.dev_create_device_group(link).await.unwrap();
    let storage = phone_app.account_storage("alice").unwrap();
    let stored = || cgka_traits::storage::GroupStorage::get_group(&storage, &group).unwrap();
    let unavailable = |phone: &mut AppClient| {
        let error = phone.linked_devices().unwrap_err();
        assert!(matches!(
            error,
            AppError::DeviceGroupRefused("roster_unavailable")
        ));
        assert!(!error.to_string().contains(&hex::encode(group.as_slice())));
    };

    // The group fails hydration: first in the read itself, on a deferred
    // open, then at an eager one.
    let mut damaged = stored();
    damaged.protocol_profile = cgka_traits::group::ProtocolProfile::Legacy;
    cgka_traits::storage::GroupStorage::put_group_keeping_roster(&storage, &damaged).unwrap();
    drop(phone);
    let plane = MarmotRelayPlane::new(None, relay);
    let mut phone = phone_app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    assert!(phone.runtime.group_record(&group).is_err());
    unavailable(&mut phone);
    unavailable(&mut phone);
    let chat = phone
        .create_group("chat during deferred quarantine", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert_eq!(phone.runtime.members(&chat).unwrap().len(), 1);
    assert_eq!(
        phone.runtime.group_record(&chat).unwrap().epoch,
        cgka_traits::EpochId(0)
    );
    drop(phone);
    let runtime = MarmotAppRuntime::new(phone_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let opened = runtime
        .create_group("alice", "chat during managed quarantine", &[], None)
        .await;
    runtime.shutdown().await;
    let managed_chat = opened.unwrap().operation.expect("worker can create a chat");
    let mut phone = phone_app.client("alice").await.unwrap();
    unavailable(&mut phone);
    assert_eq!(phone.runtime.members(&managed_chat).unwrap().len(), 1);
    let chat = phone
        .create_group("chat during eager quarantine", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert_eq!(phone.runtime.members(&chat).unwrap().len(), 1);

    let mut removed = stored();
    removed.removed = true;
    cgka_traits::storage::GroupStorage::put_group_keeping_roster(&storage, &removed).unwrap();
    assert!(phone.linked_devices().unwrap().is_empty());
}

/// A restart that settles device-group trust announces it with no command or
/// delivery after the open: an interrupted creation becomes `created` in the
/// worker's startup reconcile, and the end of startup says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_that_settles_trust_announces_it() {
    let Devices {
        _dirs,
        phone_app,
        mut phone,
        link,
        ..
    } = phone_and_laptop().await;
    let group = phone.dev_create_device_group(link).await.unwrap();
    assert!(
        phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .set_device_group_trust(
                &hex::encode(group.as_slice()),
                DeviceGroupTrust::Created,
                DeviceGroupTrust::Creating,
                None,
                1,
            )
            .unwrap()
    );
    drop(phone);
    let account_id_hex = phone_app
        .account_home()
        .account("alice")
        .unwrap()
        .account_id_hex;
    let runtime = MarmotAppRuntime::new(phone_app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    next_linked_devices_changed(&mut events, &account_id_hex).await;
    assert_eq!(trust(&phone_app, &group), Some(DeviceGroupTrust::Created));
    runtime.shutdown().await;
}

/// A reconnect opens a new client, which announces once with no command or
/// delivery after it. A reconnect attempt that settles trust and then fails
/// transport drops its client, flag and all; the client that replaces it
/// cannot see that change, so every open announces. The overdue-refresh
/// answer is announced the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_announces_again() {
    let Devices {
        _dirs,
        phone_app,
        mut phone,
        link,
        ..
    } = phone_and_laptop().await;
    phone.dev_create_device_group(link).await.unwrap();
    drop(phone);
    let account_id_hex = phone_app
        .account_home()
        .account("alice")
        .unwrap()
        .account_id_hex;
    let runtime = MarmotAppRuntime::new(phone_app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    next_linked_devices_changed(&mut events, &account_id_hex).await;
    next_key_package_refresh_overdue_changed(&mut events, &account_id_hex).await;
    assert_eq!(runtime.linked_devices("alice").await.unwrap().len(), 2);
    assert!(!runtime.key_package_refresh_overdue("alice").await.unwrap());

    runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    next_linked_devices_changed(&mut events, &account_id_hex).await;
    next_key_package_refresh_overdue_changed(&mut events, &account_id_hex).await;
    assert_eq!(runtime.linked_devices("alice").await.unwrap().len(), 2);
    runtime.shutdown().await;
}

/// Waits for the account's next `LinkedDevicesChanged`.
async fn next_linked_devices_changed(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    account_id_hex: &str,
) {
    next_device_group_change(events, "LinkedDevicesChanged", |event| {
        matches!(event, MarmotAppEvent::LinkedDevicesChanged {
            account_id_hex: changed,
            account_label,
        } if changed == account_id_hex && account_label == "alice")
    })
    .await;
}

/// Waits for the account's next `KeyPackageRefreshOverdueChanged`.
async fn next_key_package_refresh_overdue_changed(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    account_id_hex: &str,
) {
    next_device_group_change(events, "KeyPackageRefreshOverdueChanged", |event| {
        matches!(event, MarmotAppEvent::KeyPackageRefreshOverdueChanged {
            account_id_hex: changed,
            account_label,
        } if changed == account_id_hex && account_label == "alice")
    })
    .await;
}

/// Waits for the next event `wanted` accepts. The device group's own events
/// must never reach the host meanwhile.
async fn next_device_group_change(
    events: &mut tokio::sync::broadcast::Receiver<MarmotAppEvent>,
    name: &str,
    wanted: impl Fn(&MarmotAppEvent) -> bool,
) {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match events.recv().await {
                Ok(event) if wanted(&event) => break,
                Ok(MarmotAppEvent::GroupJoined { .. }) => {
                    panic!("the device group reached the host")
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{name}"));
}

/// [`tagging_devices`] once they have handed each other private KeyPackages
/// (3.4b), so a maintenance pass sends nothing in the device group unless a
/// test makes it owe something. In [`tagging_devices`] the phone served the
/// laptop and asked for its own; the laptop's pass here hands those over.
pub(super) fn settled_linked_devices() -> impl std::future::Future<Output = (Devices, GroupId)> {
    boxed(|| async {
        let (mut devices, group) = tagging_devices().await;
        devices.laptop.run_due_maintenance().await.unwrap();
        deliver_all(&mut devices.phone, &devices.relay).await;
        (devices, group)
    })
}

/// A settled device group's maintenance pass, the session maintenance every
/// idle tick runs, takes no writer transaction on either device's app or
/// session database (mdk#3479). Passes may still owe work at first; rounds
/// settle until three in a row write nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_settled_device_groups_maintenance_takes_no_writer() {
    let (mut devices, _) = settled_linked_devices().await;
    let writers = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for client in [&devices.phone, &devices.laptop] {
        let app = client.app.account_storage("alice").unwrap();
        for storage in [app, client.engine_storage.clone()] {
            let writers = writers.clone();
            storage.set_timing_observer(Some(Arc::new(move |operation, _, _| {
                if operation == storage_sqlite::SqliteTimingOperation::WriteBegin {
                    writers.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            })));
        }
    }
    let written = || writers.load(std::sync::atomic::Ordering::Relaxed);
    let mut quiet = 0;
    for _ in 0..8 {
        let before = written();
        for client in [&mut devices.phone, &mut devices.laptop] {
            boxed(|| client.run_due_maintenance()).await.unwrap();
        }
        quiet = if written() == before { quiet + 1 } else { 0 };
        if quiet == 3 {
            break;
        }
        // What a round sent reaches the other device; delivery writes.
        for client in [&mut devices.phone, &mut devices.laptop] {
            deliver_all(client, &devices.relay).await;
        }
    }
    assert_eq!(
        quiet, 3,
        "a settled device group's maintenance pass takes no writer"
    );
}

/// `devices` with the phone's client reopened with the audit log on, which a
/// client reads when it opens.
async fn with_phone_audit_log(devices: Devices) -> Devices {
    let Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app,
        phone,
        laptop,
        link,
    } = devices;
    drop(phone);
    phone_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let phone = phone_app.client("alice").await.unwrap();
    Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app,
        phone,
        laptop,
        link,
    }
}

pub(super) fn deliver_all<'a>(
    client: &'a mut AppClient,
    relay: &'a ScriptedPushRelayClient,
) -> impl std::future::Future<Output = ()> + 'a {
    boxed(move || async move {
        let mut cursor = 0;
        boxed(|| deliver_new(client, relay, &mut cursor)).await;
        boxed(|| client.sync()).await.unwrap();
    })
}

/// A phone and laptop in one device group, the laptop joined.
fn linked_devices() -> impl std::future::Future<Output = (Devices, GroupId)> {
    boxed(|| async {
        let mut devices = phone_and_laptop().await;
        devices
            .laptop
            .dev_record_confirmed_device_link(devices.link.clone())
            .unwrap();
        let group = boxed(|| devices.phone.dev_create_device_group(devices.link.clone()))
            .await
            .unwrap();
        let mut cursor = 0;
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut cursor)).await;
        // Settling the join names the group to tag from at once (mdk#2628 3.1d).
        assert_eq!(devices.laptop.runtime.device_tag_group(), Some(&group));
        boxed(|| devices.laptop.sync()).await.unwrap();
        assert_eq!(
            trust(&devices.laptop_app, &group),
            Some(DeviceGroupTrust::Linked)
        );
        // Each device starts small state (mdk#2628 4.3a). The phone sends the
        // broadcast request it owes at start, so a test's first maintenance pass
        // publishes only what that test is about; the laptop holds its own until
        // its leaf is tagged (mdk#3680).
        for client in [&mut devices.phone, &mut devices.laptop] {
            boxed(|| client.drive_small_state()).await;
        }
        (devices, group)
    })
}

/// [`linked_devices`] once both devices tag (mdk#2628 3.1d). One
/// maintenance pass each replaces its untagged KeyPackage, the laptop's after
/// it sets its tag signature key; the phone's founding entry carries its key.
/// Each new KeyPackage is announced before it is published, and both devices
/// see every roster commit.
pub(super) fn tagging_devices() -> impl std::future::Future<Output = (Devices, GroupId)> {
    boxed(|| async {
        let (devices, group) = linked_devices().await;
        boxed(|| tag_linked_devices(devices, group)).await
    })
}

/// Tag an already linked pair, including chats it established before private
/// stock was available. Later-Add tests keep those chats as their input.
async fn tag_linked_devices(mut devices: Devices, group: GroupId) -> (Devices, GroupId) {
    let start = devices.relay.published_events.lock().unwrap().len();
    let (mut phone_cursor, mut laptop_cursor) = (start, start);
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    boxed(|| devices.phone.sync()).await.unwrap();
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.sync()).await.unwrap();
    for device in [&devices.phone, &devices.laptop] {
        for reader in [&devices.phone, &devices.laptop] {
            assert_eq!(announced(reader, &group, device), current_ref(device));
        }
        assert_eq!(
            key_package_claim(device, &roster(device, &group)),
            DeviceTagClaim::Device(slot_of(device))
        );
    }
    (devices, group)
}

/// Chats already held before the laptop tags and receives private stock.
/// Creating them later would now put the phone in their founding Adds (3.5d),
/// while these tests own the later-Add and sibling-Welcome contracts.
pub(super) fn tagging_devices_with_chats<const N: usize>()
-> impl std::future::Future<Output = (Devices, GroupId, [GroupId; N])> {
    boxed(|| async {
        let (mut devices, group) = linked_devices().await;
        let mut chats = Vec::with_capacity(N);
        for _ in 0..N {
            chats.push(
                devices
                    .laptop
                    .create_group("existing chat", &[])
                    .await
                    .unwrap()
                    .operation
                    .expect("eligible fixture members"),
            );
        }
        let (devices, group) = tag_linked_devices(devices, group).await;
        (devices, group, chats.try_into().unwrap())
    })
}

fn own_slot(client: &AppClient) -> String {
    client
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .stable_slot_id
}

/// The KeyPackage `reader`'s copy of the roster announces for `device`.
fn announced(reader: &AppClient, group: &GroupId, device: &AppClient) -> Option<String> {
    let bytes = reader
        .runtime
        .app_component(group, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .unwrap();
    let slot: [u8; 32] = hex::decode(own_slot(device)).unwrap().try_into().unwrap();
    decode_device_roster_v1(&bytes).unwrap().devices[&slot]
        .announced_key_package
        .as_ref()
        .map(hex::encode)
}

fn current_ref(client: &AppClient) -> Option<String> {
    client
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .current_key_package_ref
        .map(hex::encode)
}

/// What a linked device's first maintenance pass publishes: the commit
/// setting its tag signature key, the one announcing its fresh KeyPackage,
/// then that KeyPackage, and one at the device group's suite when that is a
/// secondary one, since the link consumed it.
fn tag_key_then_key_packages(device: &AppClient, group: &GroupId) -> Vec<u64> {
    let mut kinds = vec![transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE; 2];
    kinds.push(30443);
    if device.runtime.group_ciphersuite_id(group).unwrap() != cgka_traits::DEFAULT_CIPHERSUITE_ID {
        kinds.push(30443);
    }
    kinds
}

/// What a rotation publishes after its roster commit: the primary KeyPackage,
/// then a fresh one for each secondary suite `device` has one out in, since
/// inviters consume the strongest suite's (#3973).
fn rotation_key_packages(device: &AppClient) -> Vec<u64> {
    use cgka_traits::storage::MaintenanceStorage as _;
    let storage = device.app.account_storage(&device.state.label).unwrap();
    let secondaries = device
        .runtime
        .supported_ciphersuite_ids()
        .into_iter()
        .filter(|suite| *suite != cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .filter(|suite| {
            storage
                .key_package_lifecycle(*suite)
                .unwrap()
                .is_some_and(|lifecycle| lifecycle.authored_event_id.is_some())
        })
        .count();
    vec![30443; 1 + secondaries]
}

/// The kinds published since `since`, in order.
fn published_kinds(relay: &ScriptedPushRelayClient, since: usize) -> Vec<u64> {
    relay.published_events.lock().unwrap()[since..]
        .iter()
        .map(|event| event.kind)
        .collect()
}

/// A device's roster entry names each KeyPackage before it reaches the slot.
/// Once both devices tag, the roster names both devices' current ones, so
/// maintenance owes no commit. A rotation sends the roster commit first, then
/// the KeyPackage the sibling sees announced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_package_is_announced_before_it_reaches_the_slot() {
    let (
        Devices {
            _dirs,
            relay,
            mut phone,
            mut laptop,
            ..
        },
        group,
    ) = settled_linked_devices().await;
    for client in [&phone, &laptop] {
        assert_eq!(announced(client, &group, &laptop), current_ref(&laptop));
        assert_eq!(announced(client, &group, &phone), current_ref(&phone));
    }
    let mut phone_cursor = relay.published_events.lock().unwrap().len();
    phone.run_due_maintenance().await.unwrap();
    assert!(published_kinds(&relay, phone_cursor).is_empty());

    let mut expected = vec![transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE];
    expected.extend(rotation_key_packages(&laptop));
    let rotated = laptop.rotate_key_package().await.unwrap();
    let rotated_ref = marmot_session::key_package_metadata(&rotated)
        .unwrap()
        .key_package_ref_hex;
    assert_eq!(current_ref(&laptop), Some(rotated_ref.clone()));
    assert_eq!(
        published_kinds(&relay, phone_cursor),
        expected,
        "the roster commit goes out before the KeyPackage"
    );
    deliver_new(&mut phone, &relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    assert_eq!(announced(&phone, &group, &laptop), Some(rotated_ref));
}

/// A KeyPackage whose announcement fails never reaches the slot. The relay
/// rejects the roster commit, so nothing is published; the next maintenance
/// pass announces again and then publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_package_waits_for_its_announcement() {
    let (
        Devices {
            _dirs,
            relay,
            mut laptop,
            ..
        },
        group,
    ) = settled_linked_devices().await;
    let before = relay.published_events.lock().unwrap().len();
    let announced_before = announced(&laptop, &group, &laptop);
    relay.reject_next_publish();
    let error = laptop.rotate_key_package().await.unwrap_err();
    assert_eq!(
        error.privacy_safe_kind(),
        "account_key_package_announcement_pending"
    );
    assert!(published_kinds(&relay, before).is_empty());
    assert_eq!(announced(&laptop, &group, &laptop), announced_before);
    let pending = laptop
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .pending_replacement
        .unwrap();

    laptop.run_due_maintenance().await.unwrap();
    let pending_ref = hex::encode(&pending.key_package_ref);
    assert_eq!(current_ref(&laptop), Some(pending_ref.clone()));
    assert_eq!(announced(&laptop, &group, &laptop), Some(pending_ref));
    assert_eq!(
        published_kinds(&relay, before),
        vec![transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 30443]
    );
}

/// A host publication that must send a fresh KeyPackage announces that one,
/// not the current one, and sends it in the same call: here because the
/// laptop's tag signature key is still due, so its untagged current one goes
/// stale with its first device-group Commit. The laptop sets that key first,
/// so the fresh one is tagged. The phone has already replaced its untagged
/// one, so its current one still serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_republish_that_needs_a_fresh_key_package_announces_that_one() {
    let (
        Devices {
            _dirs,
            relay,
            mut phone,
            mut laptop,
            ..
        },
        group,
    ) = linked_devices().await;
    let mut laptop_cursor = relay.published_events.lock().unwrap().len();
    phone.run_due_maintenance().await.unwrap();
    deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();
    assert!(laptop.runtime.key_package_republish_falls_back().unwrap());
    // The device group's Welcome consumed the laptop's KeyPackage at the
    // group's suite; a secondary one is republished in the same call.
    let republished = 1 + usize::from(
        laptop.runtime.group_ciphersuite_id(&group).unwrap() != cgka_traits::DEFAULT_CIPHERSUITE_ID,
    );
    assert_fresh_publication_is_announced(&mut laptop, &relay, &group, 0, 1, republished).await;
    assert_eq!(
        key_package_claim(&laptop, &roster(&laptop, &group)),
        DeviceTagClaim::Device(slot_of(&laptop))
    );
    assert!(!phone.runtime.key_package_republish_falls_back().unwrap());
}

/// One host `publish_key_package` call commits the announcement of a fresh
/// KeyPackage newer than `newer_than`, then publishes it and any secondary
/// ones, `key_packages` in all, after `tag_key_commits` roster commits
/// setting the device's tag signature key.
async fn assert_fresh_publication_is_announced(
    device: &mut AppClient,
    relay: &ScriptedPushRelayClient,
    group: &GroupId,
    newer_than: u64,
    tag_key_commits: usize,
    key_packages: usize,
) {
    let previous = current_ref(device);
    let before = relay.published_events.lock().unwrap().len();
    let published = device.publish_key_package().await.unwrap();
    let published_ref = marmot_session::key_package_metadata(&published)
        .unwrap()
        .key_package_ref_hex;
    assert_ne!(previous, Some(published_ref.clone()));
    assert_eq!(current_ref(device), Some(published_ref.clone()));
    assert_eq!(announced(device, group, device), Some(published_ref));
    assert!(
        device
            .key_package_maintenance_status()
            .unwrap()
            .unwrap()
            .authored_event_created_at
            .unwrap()
            .0
            > newer_than
    );
    let mut kinds = vec![transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE; tag_key_commits + 1];
    kinds.extend(std::iter::repeat_n(30443, key_packages));
    assert_eq!(published_kinds(relay, before), kinds);
}

/// Without a readable device group the runtime would see nothing to
/// announce in, so a host publication is refused instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_device_group_refuses_publication() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        ..
    } = phone_and_laptop().await;
    let storage = phone_app.account_storage("alice").unwrap().app_storage();
    assert!(
        storage
            .insert_device_group(&storage_sqlite::DeviceGroupRecord {
                group_id_hex: "not a group id".to_owned(),
                trust: DeviceGroupTrust::Creating,
                key_package_ref_hex: Some("00".repeat(32)),
                recorded_at: 1,
            })
            .unwrap()
    );
    assert!(
        storage
            .trust_device_group(
                "not a group id",
                DeviceGroupTrust::Creating,
                DeviceGroupTrust::Created,
                None,
                1,
                &storage_sqlite::FirstTrustedRoster {
                    own: &[],
                    roster: &[],
                    now: 1,
                },
            )
            .unwrap()
            .is_some()
    );

    let before = relay.published_events.lock().unwrap().len();
    assert!(phone.publish_key_package().await.is_err());
    assert!(published_kinds(&relay, before).is_empty());
}

/// Make this device's newest slot publication `days` days old.
fn age_publication(app: &MarmotApp, days: u64) {
    let storage = app.account_storage("alice").unwrap();
    let mut lifecycle = storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    let now = unix_now_seconds();
    lifecycle.authored_event_created_at = Some(Timestamp(now - days * 24 * 60 * 60));
    storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .unwrap();
}

/// A refresh is overdue once the device group has held its announcement back
/// and the slot's publication is a week old. A routine refresh announces and
/// publishes in one pass, so it never shows; nor does a held-back one while
/// the publication is younger than a week. The maintenance pass that finds it
/// overdue owes hosts a change, and so does the one that publishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_held_back_a_week_is_overdue_until_it_publishes() {
    let (
        Devices {
            _dirs,
            relay,
            laptop_app,
            mut laptop,
            ..
        },
        _group,
    ) = settled_linked_devices().await;
    assert!(laptop.take_key_package_refresh_overdue_changed());
    laptop.run_due_maintenance().await.unwrap();
    let _ = laptop.take_key_package_refresh_overdue_changed();

    age_publication(&laptop_app, 8);
    let before = relay.published_events.lock().unwrap().len();
    laptop.run_due_maintenance().await.unwrap();
    assert_eq!(
        published_kinds(&relay, before),
        vec![transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 30443]
    );
    assert!(!laptop.key_package_refresh_overdue().unwrap());
    assert!(!laptop.take_key_package_refresh_overdue_changed());

    relay.reject_next_publish();
    laptop.rotate_key_package().await.unwrap_err();
    assert!(!laptop.key_package_refresh_overdue().unwrap());

    age_publication(&laptop_app, 8);
    relay.reject_next_publish();
    let before = relay.published_events.lock().unwrap().len();
    laptop.run_due_maintenance().await.unwrap();
    assert!(published_kinds(&relay, before).is_empty());
    assert!(laptop.key_package_refresh_overdue().unwrap());
    assert!(laptop.take_key_package_refresh_overdue_changed());

    // Retry backoff at the relays doesn't hide it: here every target was
    // just tried, so maintenance owes nothing until the backoff ends.
    let storage = laptop_app.account_storage("alice").unwrap();
    let mut lifecycle = storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .unwrap();
    let pending = lifecycle.pending_replacement.as_mut().unwrap();
    assert!(pending.signed_event.is_some());
    for target in &mut pending.targets {
        target.state = TransportFanoutAttemptState::AttemptedFailed;
        target.attempt_count = 1;
        target.last_attempt_at = Some(Timestamp(unix_now_seconds()));
    }
    storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .unwrap();
    assert!(
        !laptop
            .runtime
            .key_package_network_maintenance_due()
            .unwrap()
    );
    assert!(laptop.key_package_refresh_overdue().unwrap());

    laptop.run_due_maintenance().await.unwrap();
    assert!(!laptop.key_package_refresh_overdue().unwrap());
    assert!(laptop.take_key_package_refresh_overdue_changed());
}

/// The roster slot `client` publishes its KeyPackages in.
fn slot_of(client: &AppClient) -> [u8; 32] {
    hex::decode(own_slot(client)).unwrap().try_into().unwrap()
}

/// What `reader`'s copy of the device group says `device`'s leaf there is.
fn leaf_claim(
    reader: &AppClient,
    group: &GroupId,
    device: &AppClient,
    roster: &DeviceRosterV1,
) -> Option<DeviceTagClaim> {
    let epoch = reader.runtime.group_record(group).unwrap().epoch;
    let leaf_index = device.runtime.own_leaf_index(group).unwrap();
    reader
        .runtime
        .member_device_tag_claim(group, epoch, leaf_index, roster)
        .unwrap()
}

/// What `client`'s current KeyPackage says it is, read against `roster`.
fn key_package_claim(client: &AppClient, roster: &DeviceRosterV1) -> DeviceTagClaim {
    use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn, ProtocolVersion};
    use tls_codec::Deserialize as _;
    let key_package = client
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .current_key_package
        .unwrap();
    let MlsMessageBodyIn::KeyPackage(key_package) =
        MlsMessageIn::tls_deserialize_exact(key_package.bytes())
            .unwrap()
            .extract()
    else {
        panic!("expected a KeyPackage")
    };
    let key_package = key_package
        .validate(
            &openmls_rust_crypto::RustCrypto::default(),
            ProtocolVersion::Mls10,
        )
        .unwrap();
    // Tags are signed under the device group's suite, `0x0020` on the
    // shipped default.
    let group = client
        .runtime
        .device_tag_group()
        .expect("the device tags from a device group")
        .clone();
    let suite = openmls::prelude::Ciphersuite::try_from(
        client.runtime.group_ciphersuite_id(&group).unwrap(),
    )
    .unwrap();
    cgka_engine::device_tag::device_tag_claim_for_ciphersuite(
        key_package.leaf_node(),
        roster,
        suite,
    )
}

/// Each device tags from the device group it trusts (mdk#2628 3.1d). The
/// founder's founding entry carries its tag signature key, so its leaf reads
/// as its slot from the start. The Add that linked the laptop set its key
/// (marmot#521), but its link is not made until its own first commit there:
/// its next maintenance pass makes that commit, whose own leaf carries the
/// tag, before it stages anything; the same pass then announces and
/// publishes a tagged KeyPackage. The phone's next pass replaces its
/// untagged one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_device_tags_from_the_device_group_it_trusts() {
    let (
        Devices {
            _dirs,
            relay,
            mut phone,
            mut laptop,
            ..
        },
        group,
    ) = linked_devices().await;
    let (phone_slot, laptop_slot) = (slot_of(&phone), slot_of(&laptop));
    let founding = roster(&laptop, &group);
    assert_eq!(
        founding.devices[&phone_slot].tag_signature_key,
        Some(crate::tests::own_signature_key_in(&phone, &group))
    );
    assert_eq!(
        founding.devices[&laptop_slot].tag_signature_key,
        Some(crate::tests::own_signature_key_in(&laptop, &group))
    );
    assert!(!link_made(&laptop, &group, &laptop_slot));
    assert_eq!(
        leaf_claim(&laptop, &group, &phone, &founding),
        Some(DeviceTagClaim::Device(phone_slot))
    );
    assert_eq!(
        leaf_claim(&laptop, &group, &laptop, &founding),
        Some(DeviceTagClaim::Unclaimed)
    );

    assert_eq!(
        key_package_claim(&laptop, &founding),
        DeviceTagClaim::Unclaimed
    );
    let mut phone_cursor = relay.published_events.lock().unwrap().len();
    let since = phone_cursor;
    laptop.run_due_maintenance().await.unwrap();
    assert_eq!(
        published_kinds(&relay, since),
        tag_key_then_key_packages(&laptop, &group),
        "the key goes out before the KeyPackage's announcement"
    );
    deliver_new(&mut phone, &relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    for reader in [&phone, &laptop] {
        let roster = roster(reader, &group);
        assert_eq!(
            roster.devices[&laptop_slot].tag_signature_key,
            Some(crate::tests::own_signature_key_in(&laptop, &group))
        );
        assert_eq!(
            leaf_claim(reader, &group, &laptop, &roster),
            Some(DeviceTagClaim::Device(laptop_slot))
        );
        assert!(link_made(reader, &group, &laptop_slot));
    }
    assert_eq!(
        key_package_claim(&laptop, &roster(&laptop, &group)),
        DeviceTagClaim::Device(laptop_slot)
    );

    assert_eq!(
        key_package_claim(&phone, &roster(&phone, &group)),
        DeviceTagClaim::Unclaimed
    );
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(
        key_package_claim(&phone, &roster(&phone, &group)),
        DeviceTagClaim::Device(phone_slot)
    );
}

/// Each device's own roster entry carries its history key (mdk#2628 4.1),
/// with no commit of its own: the founder's founding entry, and the new
/// device's first commit, which sets its tag signature key. A sibling seals
/// to the key the roster holds, and only that device opens it. A device whose
/// entry lost the key writes it again with its next announcement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_device_keeps_its_history_key_in_its_own_entry() {
    let (
        Devices {
            _dirs,
            relay,
            mut phone,
            mut laptop,
            ..
        },
        group,
    ) = linked_devices().await;
    let (phone_slot, laptop_slot) = (slot_of(&phone), slot_of(&laptop));
    // History keys are the device group's suite's HPKE keys.
    let suite = phone.runtime.group_ciphersuite_id(&group).unwrap();
    let phone_key = phone
        .runtime
        .history_public_key_for_ciphersuite(suite)
        .unwrap();
    let laptop_key = laptop
        .runtime
        .history_public_key_for_ciphersuite(suite)
        .unwrap();
    assert_ne!(phone_key, laptop_key);
    let founding = roster(&laptop, &group);
    assert_eq!(
        founding.devices[&phone_slot].history_key,
        Some(phone_key.clone())
    );
    assert_eq!(founding.devices[&laptop_slot].history_key, None);

    let mut phone_cursor = relay.published_events.lock().unwrap().len();
    let since = phone_cursor;
    laptop.run_due_maintenance().await.unwrap();
    assert_eq!(
        published_kinds(&relay, since),
        tag_key_then_key_packages(&laptop, &group),
        "the history key rides on the tag-key commit"
    );
    deliver_new(&mut phone, &relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    for reader in [&phone, &laptop] {
        let entry = &roster(reader, &group).devices[&laptop_slot];
        assert_eq!(
            entry.tag_signature_key,
            Some(crate::tests::own_signature_key_in(&laptop, &group))
        );
        assert_eq!(entry.history_key, Some(laptop_key.clone()));
    }

    let context = b"history for the laptop";
    let sealed = phone
        .runtime
        .seal_history_for_ciphersuite(
            roster(&phone, &group).devices[&laptop_slot]
                .history_key
                .as_deref()
                .unwrap(),
            context,
            b"bundle",
            suite,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        laptop
            .runtime
            .open_history_for_ciphersuite(context, &sealed, suite)
            .unwrap(),
        Some(cgka_traits::SecretBytes::new(b"bundle".to_vec()))
    );
    assert_eq!(
        phone
            .runtime
            .open_history_for_ciphersuite(context, &sealed, suite)
            .unwrap(),
        None
    );

    // The phone clears the laptop's key; the laptop's next announcement
    // writes it back.
    let mut laptop_cursor = relay.published_events.lock().unwrap().len();
    let cleared = phone
        .runtime
        .edit_device_roster_entry(&group, &laptop_slot, &[], |entry| {
            entry.history_key = None;
        })
        .await
        .unwrap();
    assert!(matches!(cleared, DeviceRosterEdit::Committed(_)));
    deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(
        roster(&laptop, &group).devices[&laptop_slot].history_key,
        None
    );
    let mut phone_cursor = relay.published_events.lock().unwrap().len();
    laptop.run_due_maintenance().await.unwrap();
    deliver_new(&mut phone, &relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    for reader in [&phone, &laptop] {
        assert_eq!(
            roster(reader, &group).devices[&laptop_slot].history_key,
            Some(laptop_key.clone())
        );
    }
}

/// A KeyPackage staged while this device's first device-group commit is due
/// would go out untagged once that commit makes its link (mdk#2628 3.1d,
/// marmot#521), so nothing is staged until the link is made. When the relay
/// refuses that commit, neither maintenance nor a host publication stages or
/// publishes a KeyPackage. Once it accepts, one host rotation makes the
/// commit, then announces and publishes a tagged KeyPackage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_package_waits_for_the_tag_signature_key() {
    let (
        Devices {
            _dirs,
            relay,
            mut laptop,
            ..
        },
        group,
    ) = linked_devices().await;
    let laptop_slot = slot_of(&laptop);
    let current = current_ref(&laptop);
    let before = relay.published_events.lock().unwrap().len();
    relay.reject_next_publish();
    laptop.run_due_maintenance().await.unwrap();
    relay.reject_next_publish();
    let error = laptop.publish_key_package().await.unwrap_err();
    assert_eq!(
        error.privacy_safe_kind(),
        "account_key_package_announcement_pending"
    );
    assert!(published_kinds(&relay, before).is_empty());
    let status = laptop.key_package_maintenance_status().unwrap().unwrap();
    assert!(status.pending_replacement.is_none(), "nothing is staged");
    assert_eq!(current_ref(&laptop), current);
    assert!(!link_made(&laptop, &group, &laptop_slot));

    let mut expected = vec![transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE; 2];
    expected.extend(rotation_key_packages(&laptop));
    laptop.rotate_key_package().await.unwrap();
    assert!(link_made(&laptop, &group, &laptop_slot));
    assert_ne!(current_ref(&laptop), current);
    assert_eq!(announced(&laptop, &group, &laptop), current_ref(&laptop));
    assert_eq!(
        key_package_claim(&laptop, &roster(&laptop, &group)),
        DeviceTagClaim::Device(laptop_slot)
    );
    assert_eq!(
        published_kinds(&relay, before),
        expected,
        "the key goes out before the KeyPackage's announcement"
    );
}

/// A replacement staged before this device tags is superseded once it does
/// (mdk#2628 3.1d), so it never reaches the slot untagged. The phone's
/// rotation is refused at the relay, leaving its replacement staged; once
/// the phone founds its device group, its next maintenance pass announces and
/// publishes a tagged KeyPackage in its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untagged_staged_key_package_is_replaced_once_the_device_tags() {
    let Devices {
        _dirs,
        relay,
        mut phone,
        link,
        ..
    } = phone_and_laptop().await;
    relay.reject_next_publish();
    phone.rotate_key_package().await.unwrap_err();
    let untagged = phone
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .pending_replacement
        .expect("the refused replacement stays staged")
        .key_package_ref;

    let group = phone.dev_create_device_group(link).await.unwrap();
    phone.run_due_maintenance().await.unwrap();
    assert_ne!(current_ref(&phone), Some(hex::encode(&untagged)));
    assert_eq!(announced(&phone, &group, &phone), current_ref(&phone));
    assert_eq!(
        key_package_claim(&phone, &roster(&phone, &group)),
        DeviceTagClaim::Device(slot_of(&phone))
    );
}

/// A refresh waiting for this device's first device-group commit (mdk#2628
/// 3.1d, marmot#521) is held back like one waiting for its announcement: once
/// the slot's publication is a week old it is overdue, though the link
/// announced the KeyPackage it consumed. It clears once that commit makes the
/// link and a tagged KeyPackage publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_waiting_for_the_tag_signature_key_is_overdue_after_a_week() {
    let (
        Devices {
            _dirs,
            relay,
            laptop_app,
            mut laptop,
            link,
            ..
        },
        group,
    ) = linked_devices().await;
    let laptop_slot = slot_of(&laptop);
    let _ = laptop.take_key_package_refresh_overdue_changed();
    age_publication(&laptop_app, 8);
    // The link announced the KeyPackage it consumed.
    assert_eq!(
        announced(&laptop, &group, &laptop),
        Some(link.key_package_ref_hex.clone())
    );
    relay.reject_next_publish();
    laptop.run_due_maintenance().await.unwrap();
    assert!(!link_made(&laptop, &group, &laptop_slot));
    assert!(laptop.key_package_refresh_overdue().unwrap());
    assert!(laptop.take_key_package_refresh_overdue_changed());

    laptop.run_due_maintenance().await.unwrap();
    assert_eq!(
        key_package_claim(&laptop, &roster(&laptop, &group)),
        DeviceTagClaim::Device(laptop_slot)
    );
    assert!(!laptop.key_package_refresh_overdue().unwrap());
    assert!(laptop.take_key_package_refresh_overdue_changed());
}

/// An eager open names the device group immediately. A managed worker restores
/// the same authority without hydrating a user chat, and maintenance renews it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_names_the_device_group_to_tag_from_once_it_is_hydrated() {
    let (
        Devices {
            _dirs,
            relay,
            phone_app,
            mut phone,
            ..
        },
        group,
    ) = linked_devices().await;
    assert_eq!(phone.runtime.device_tag_group(), Some(&group));
    let chat = phone
        .create_group("unrelated chat", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    drop(phone);
    let phone = phone_app.client("alice").await.unwrap();
    assert_eq!(phone.runtime.device_tag_group(), Some(&group));
    drop(phone);

    let plane = MarmotRelayPlane::new(None, relay.clone());
    let mut phone = phone_app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    assert_eq!(phone.runtime.device_tag_group(), None);
    phone.prepare_managed_start_authority().await.unwrap();
    assert!(phone.runtime.unhydrated_group_ids().contains(&chat));
    assert_eq!(phone.runtime.device_tag_group(), Some(&group));
    crate::runtime::account_worker::drain_deferred_hydration(&mut phone)
        .await
        .unwrap();

    phone.runtime.set_device_tag_group(None).unwrap();
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(phone.runtime.device_tag_group(), Some(&group));
}

/// A `removed` slot record is dropped once 30 days have passed since its
/// `rejected_at`, by the dropping device's own clock (mdk#2628 3.1d), so the
/// roster does not keep every device the account ever removed. Any device
/// drops it, in one commit, once the device group can take a commit from it.
/// A younger record and every `not_me` record stay, and once the expired one
/// is gone, maintenance owes the roster nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_device_record_is_dropped_after_30_days() {
    let (
        Devices {
            _dirs,
            relay,
            mut phone,
            mut laptop,
            ..
        },
        group,
    ) = settled_linked_devices().await;
    let now = unix_now_seconds();
    let rejected = |reason, days_ago: u64, tag_signature_key| RejectedSlotV1 {
        reason,
        rejected_at: now - days_ago * 24 * 60 * 60,
        tag_signature_key,
    };
    let (expired, young, not_me) = ([7; 32], [8; 32], [9; 32]);
    let update = encode_device_roster_update_v1(
        &DeviceRosterUpdateV1::new(vec![
            DeviceRosterOperationV1::SetRejectedSlot(
                expired,
                rejected(RejectedSlotReasonV1::Removed, 31, None),
            ),
            DeviceRosterOperationV1::SetRejectedSlot(
                young,
                rejected(RejectedSlotReasonV1::Removed, 29, None),
            ),
            DeviceRosterOperationV1::SetRejectedSlot(
                not_me,
                rejected(RejectedSlotReasonV1::NotMe, 31, None),
            ),
        ])
        .unwrap(),
    )
    .unwrap();
    let mut laptop_cursor = relay.published_events.lock().unwrap().len();
    let effects = phone
        .runtime
        .send(SendIntent::UpdateAppComponents {
            group_id: group.clone(),
            updates: vec![cgka_traits::app_components::AppComponentData {
                component_id: DEVICE_ROSTER_COMPONENT_ID,
                data: update,
            }],
        })
        .await
        .unwrap();
    phone
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();

    let mut phone_cursor = relay.published_events.lock().unwrap().len();
    // A held device group takes no roster commit from this device.
    laptop
        .runtime
        .run_due_maintenance_holding(std::slice::from_ref(&group))
        .await
        .unwrap();
    assert!(published_kinds(&relay, phone_cursor).is_empty());
    assert_eq!(roster(&laptop, &group).rejected_slots.len(), 3);

    laptop.run_due_maintenance().await.unwrap();
    assert_eq!(
        published_kinds(&relay, phone_cursor),
        vec![transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE]
    );
    deliver_new(&mut phone, &relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    for client in [&phone, &laptop] {
        let kept: Vec<_> = roster(client, &group).rejected_slots.into_keys().collect();
        assert_eq!(kept, vec![young, not_me]);
    }

    let before = relay.published_events.lock().unwrap().len();
    phone.run_due_maintenance().await.unwrap();
    laptop.run_due_maintenance().await.unwrap();
    assert!(published_kinds(&relay, before).is_empty());
}

/// Opening an account with `CursorPersistence::Frozen` when device groups are
/// enabled must still name `device_tag_group` (hydrating only the hidden device
/// group and installing its route, plus settling any held `AwaitingWelcome`
/// join) while leaving all user chats unhydrated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn frozen_open_names_device_tag_group_without_hydrating_user_chats() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app,
        mut phone,
        mut laptop,
        link,
    } = phone_and_laptop().await;
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let device_group = phone.dev_create_device_group(link).await.unwrap();
    let mut cursor = 0;
    deliver_new(&mut laptop, &relay, &mut cursor).await;
    laptop.sync().await.unwrap();
    assert_eq!(
        trust(&laptop_app, &device_group),
        Some(DeviceGroupTrust::Linked)
    );

    let peer = phone_app.account_home().create_account("bob").unwrap();
    remember_test_member_inbox(&phone_app, &peer.account_id_hex, "wss://relay.example");
    let mut bob = phone_app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    drop(bob);
    let chat_group = phone
        .create_group("user chat", &[peer.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .unwrap();
    let phone_root = phone_app.account_home().root().to_path_buf();
    let laptop_root = laptop_app.account_home().root().to_path_buf();
    let device_group_hex = hex::encode(device_group.as_slice());

    // Simulate a crash on laptop after joining the device group MLS state but
    // before its `AwaitingWelcome` trust row settled to `Linked`.
    assert!(
        laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .set_device_group_trust(
                &device_group_hex,
                DeviceGroupTrust::Linked,
                DeviceGroupTrust::AwaitingWelcome,
                None,
                1,
            )
            .unwrap()
    );
    drop(phone);
    drop(laptop);
    drop(laptop_app);
    drop(phone_app);

    let frozen_phone_app = MarmotApp::with_relay_and_config(
        &phone_root,
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_allow_loopback_blob_endpoints(true)
            .with_cursor_persistence(CursorPersistence::Frozen),
    )
    .with_test_relay_client(relay.clone());
    let frozen_client = frozen_phone_app.client("alice").await.unwrap();
    assert_eq!(
        frozen_client.runtime.device_tag_group(),
        Some(&device_group),
        "Frozen direct open must name device_tag_group so sibling SelfRemove holds and tagging work"
    );
    assert!(
        frozen_client.runtime.group_record(&device_group).is_ok(),
        "named device group must be hydrated"
    );
    assert!(
        frozen_client
            .routing
            .snapshot()
            .group_routes
            .iter()
            .any(|route| route.group_id == device_group),
        "hidden device-group route must be installed on Frozen open"
    );
    assert_eq!(
        frozen_client.runtime.unhydrated_group_ids(),
        vec![chat_group.clone()],
        "user chat must remain unhydrated on Frozen open"
    );
    drop(frozen_client);

    // Reopening the laptop under Frozen must also settle the held
    // `AwaitingWelcome` device-group row to `Linked` and name `device_tag_group`.
    let frozen_laptop_app = MarmotApp::with_relay_and_config(
        &laptop_root,
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_allow_loopback_blob_endpoints(true)
            .with_cursor_persistence(CursorPersistence::Frozen),
    )
    .with_test_relay_client(relay.clone());
    let frozen_laptop = frozen_laptop_app.client("alice").await.unwrap();
    assert_eq!(
        trust(&frozen_laptop_app, &device_group),
        Some(DeviceGroupTrust::Linked),
        "Frozen open must settle a held AwaitingWelcome device group to Linked"
    );
    assert_eq!(
        frozen_laptop.runtime.device_tag_group(),
        Some(&device_group),
        "Frozen open must name device_tag_group after settling AwaitingWelcome"
    );
    assert!(
        frozen_laptop
            .routing
            .snapshot()
            .group_routes
            .iter()
            .any(|route| route.group_id == device_group),
        "settled device-group route must be installed on Frozen open"
    );
    drop(frozen_laptop);
    drop(frozen_laptop_app);

    // Worker-backed Frozen open must match: device group named/hydrated, user
    // chat still unhydrated.
    let frozen_runtime = MarmotAppRuntime::new(frozen_phone_app);
    frozen_runtime.start().await.unwrap();
    assert_eq!(
        frozen_runtime
            .unhydrated_group_count_for_test("alice")
            .await
            .unwrap(),
        1,
        "Frozen worker open must keep the user chat unhydrated while hydrating the device group"
    );
    frozen_runtime.shutdown().await;
}

pub(super) fn build_test_key_package(
    app: &MarmotApp,
    account_label: &str,
    ciphersuite_id: u16,
    advertised_ciphersuites: &[u16],
    created_at: u64,
) -> cgka_traits::KeyPackage {
    use cgka_engine::account_identity_proof::{
        AccountIdentityProofRequest, AccountIdentityProofSigner, account_identity_proof_component,
    };
    use cgka_traits::app_components::{
        ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_COMPONENT_ID,
        APP_COMPONENTS_COMPONENT_ID, DEVICE_ROSTER_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID,
        SAFE_AAD_COMPONENT_ID, default_group_components, encode_components_list,
    };
    use cgka_traits::group::ProtocolProfile;
    use nostr::prelude::FinalizeEvent;
    use openmls::extensions::{AppDataDictionary, AppDataDictionaryExtension, Extension};
    use openmls::prelude::{
        BasicCredential, Capabilities, Ciphersuite, CredentialType, CredentialWithKey,
        ExtensionType, Extensions, KeyPackage as MlsKeyPackage, Lifetime, MlsMessageOut,
        OpenMlsProvider as _, ProposalType,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use std::collections::BTreeSet;
    use tls_codec::Serialize as _;

    struct AccountHomeProofSigner(nostr::prelude::Keys);
    impl AccountIdentityProofSigner for AccountHomeProofSigner {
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

    let suite = Ciphersuite::try_from(ciphersuite_id).unwrap();
    let advertised_suites: Vec<Ciphersuite> = advertised_ciphersuites
        .iter()
        .map(|id| Ciphersuite::try_from(*id).unwrap())
        .collect();
    let account = app.account_home().account(account_label).unwrap();
    let keys = app.account_home().load_signing_keys(account_label).unwrap();
    let proof_signer = AccountHomeProofSigner(keys);
    let account_bytes = hex::decode(&account.account_id_hex).unwrap();
    let crypto = OpenMlsRustCrypto::default();
    let kp_signer =
        SignatureKeyPair::generate(crypto.crypto(), suite.signature_algorithm()).unwrap();
    let proof = account_identity_proof_component(
        &account_bytes,
        kp_signer.public(),
        suite,
        suite.signature_algorithm(),
        created_at,
        &proof_signer,
    )
    .unwrap();

    let mut advertised: BTreeSet<u16> = default_group_components().into_iter().collect();
    advertised.insert(APP_COMPONENTS_COMPONENT_ID);
    advertised.insert(ACCOUNT_IDENTITY_PROOF_COMPONENT_ID);
    advertised.insert(ACCOUNT_DEVICES_COMPONENT_ID);
    advertised.insert(DEVICE_ROSTER_COMPONENT_ID);
    advertised.insert(NOSTR_ROUTING_COMPONENT_ID);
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
        Some(advertised_suites.as_slice()),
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
                credential: BasicCredential::new(account_bytes).into(),
                signature_key: kp_signer.public().into(),
            },
        )
        .unwrap();
    let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
        .tls_serialize_detached()
        .unwrap();
    cgka_traits::KeyPackage::new(kp_bytes).with_protocol_profile(ProtocolProfile::Current)
}

/// Sign and publish `kp` to `relay.published_events` for `account_label` under
/// `slot`, returning `(kp, event_id_bytes, kp_ref_bytes)`.
pub(super) fn sign_and_publish_key_package_event(
    app: &MarmotApp,
    account_label: &str,
    relay: &ScriptedPushRelayClient,
    kp: cgka_traits::KeyPackage,
    slot: [u8; 32],
    created_at: u64,
) -> (cgka_traits::KeyPackage, [u8; 32], Vec<u8>) {
    use cgka_traits::app_components::PRIVATE_USE_APP_COMPONENT_ID_START;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Kind, Tag, Timestamp as NostrTimestamp};
    use transport_nostr_adapter::NostrKeyPackagePublication;

    let account = app.account_home().account(account_label).unwrap();
    let keys = app.account_home().load_signing_keys(account_label).unwrap();
    let account_bytes = hex::decode(&account.account_id_hex).unwrap();
    let meta = marmot_session::key_package_metadata(&kp).unwrap();
    let kp_ref_bytes = hex::decode(&meta.key_package_ref_hex).unwrap();
    let publication = NostrKeyPackagePublication {
        client_name: None,
        account_id: cgka_traits::MemberId::new(account_bytes),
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
        publish_endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
    };
    let unsigned = publication.to_event_at(created_at).unwrap();
    let signed = EventBuilder::new(Kind::from(unsigned.kind as u16), unsigned.content)
        .tags(
            unsigned
                .tags
                .into_iter()
                .map(|tag| Tag::parse(tag).unwrap()),
        )
        .custom_created_at(NostrTimestamp::from_secs(unsigned.created_at))
        .finalize(&keys)
        .unwrap();
    let event = NostrTransportEvent::from_nostr_event(&signed).unwrap();
    let event_id_bytes: [u8; 32] = hex::decode(&event.id).unwrap().try_into().unwrap();
    relay.published_events.lock().unwrap().push(event);
    (kp, event_id_bytes, kp_ref_bytes)
}

/// Publish a standalone signed `0x0020` (ML-DSA-44 + ML-KEM-768) last-resort
/// KeyPackage event under slot `[slot_byte; 32]` (without a companion `0x0001`
/// primary slot).
pub(super) fn publish_pq_key_package_event(
    app: &MarmotApp,
    account_label: &str,
    relay: &ScriptedPushRelayClient,
    slot_byte: u8,
) -> (cgka_traits::KeyPackage, [u8; 32], Vec<u8>) {
    let created_at = unix_now_seconds();
    let kp = build_test_key_package(app, account_label, 0x0020, &[0x0020], created_at);
    sign_and_publish_key_package_event(app, account_label, relay, kp, [slot_byte; 32], created_at)
}

/// Publish a paired `0x0001` primary KeyPackage at `d_primary = [slot_byte; 32]`
/// (advertising `[0x0001, 0x0020]`) and its derived `0x0020` KeyPackage at
/// `d_s = derive_suite_slot(d_primary, 0x0020)`.
pub(super) fn publish_paired_pq_key_package_events(
    app: &MarmotApp,
    account_label: &str,
    relay: &ScriptedPushRelayClient,
    slot_byte: u8,
) -> (
    [u8; 32],
    [u8; 32],
    cgka_traits::KeyPackage,
    [u8; 32],
    Vec<u8>,
) {
    let created_at = unix_now_seconds();
    let d_primary = [slot_byte; 32];
    let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, 0x0020);
    let primary_kp =
        build_test_key_package(app, account_label, 0x0001, &[0x0001, 0x0020], created_at);
    let _ = sign_and_publish_key_package_event(
        app,
        account_label,
        relay,
        primary_kp,
        d_primary,
        created_at,
    );
    let pq_kp = build_test_key_package(app, account_label, 0x0020, &[0x0020], created_at);
    let (pq_kp, pq_event_id, pq_kp_ref) =
        sign_and_publish_key_package_event(app, account_label, relay, pq_kp, d_s, created_at);
    (d_primary, d_s, pq_kp, pq_event_id, pq_kp_ref)
}

/// A classical-only phone (an old build's default, pinned here: the subject
/// is a suite the phone does not operate) refuses a link to a `0x0020`
/// KeyPackage without recording a device group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_device_group_refuses_unsupported_ciphersuite_without_creating_row() {
    let Devices {
        _dirs,
        relay,
        phone_app,
        laptop_app: _,
        mut phone,
        laptop: _,
        mut link,
    } = phone_and_laptop_with(
        device_group_config(MarmotDeployment::white_noise())
            .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID]),
        DEFAULT_CIPHERSUITE_ID,
    )
    .await;
    let (_d_primary, _d_s, _pq_kp, event_id, kp_ref) =
        publish_paired_pq_key_package_events(&phone_app, "alice", &relay, 0x99);
    link.key_package_event_id_hex = hex::encode(event_id);
    link.key_package_ref_hex = hex::encode(kp_ref);
    let err = phone
        .dev_create_device_group(link.clone())
        .await
        .expect_err("0x0020 KeyPackage must be refused when only 0x0001 is configured");
    assert!(
        matches!(err, AppError::DeviceGroupRefused("unsupported_ciphersuite")),
        "unexpected error: {err:?}"
    );
    assert_eq!(trust(&phone_app, &link.device_group_id), None);
    assert!(
        !phone
            .runtime
            .live_group_ids()
            .unwrap()
            .contains(&link.device_group_id)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_device_group_founds_under_canonical_primary_slot_and_admits_welcome() {
    const PQ_SUITE: u16 = 0x0020;

    let dirs: [tempfile::TempDir; 2] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
    let home = AccountHome::open(dirs[0].path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let secret = home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    AccountHome::open(dirs[1].path())
        .import_account("alice", &secret)
        .unwrap();

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let cfg = MarmotAppConfig::white_noise()
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
        .with_device_groups(true)
        .with_allow_loopback_blob_endpoints(true)
        .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE]);
    let phone_app =
        MarmotApp::with_relay_and_config(dirs[0].path(), "wss://relay.example", cfg.clone())
            .with_test_relay_client(relay.clone());
    let laptop_app = MarmotApp::with_relay_and_config(dirs[1].path(), "wss://relay.example", cfg)
        .with_test_relay_client(relay.clone());
    for app in [&phone_app, &laptop_app] {
        remember_test_member_inbox(app, &alice_id, "wss://relay.example");
    }

    let mut phone = match boxed(|| phone_app.client("alice")).await {
        Ok(client) => client,
        Err(error) => {
            assert!(
                matches!(
                    error.as_engine_error(),
                    Some(cgka_traits::error::EngineError::UnsupportedCiphersuite {
                        got: PQ_SUITE,
                        ..
                    })
                ),
                "unexpected error without pq-ciphersuites-experimental: {error:?}"
            );
            return;
        }
    };
    let mut laptop = boxed(|| laptop_app.client("alice")).await.unwrap();
    boxed(|| published_key_package(&mut phone, &relay)).await;
    boxed(|| published_key_package(&mut laptop, &relay)).await;

    let d_primary = slot_of(&laptop);
    let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);
    // The laptop published its 0x0020 KeyPackage in d_s beside its primary.
    let pq_lifecycle = laptop_app
        .account_storage("alice")
        .unwrap()
        .key_package_lifecycle(PQ_SUITE)
        .unwrap()
        .expect("the laptop published its 0x0020 KeyPackage");
    assert_eq!(pq_lifecycle.stable_slot_id, hex::encode(d_s));
    let pq_event_id = pq_lifecycle.authored_event_id.unwrap().as_slice().to_vec();
    let pq_kp_ref = pq_lifecycle.current_key_package_ref.unwrap();

    // An unpaired 0x0020 slot with no matching canonical 0x0001 primary must
    // refuse device-group creation without persisting a row.
    let (_unpaired_kp, unpaired_event_id, unpaired_ref) =
        publish_pq_key_package_event(&phone_app, "alice", &relay, 0x98);
    let unpaired_link = ConfirmedDeviceLink {
        key_package_event_id_hex: hex::encode(unpaired_event_id),
        key_package_ref_hex: hex::encode(unpaired_ref),
        device_group_id: GroupId::new([0x33; 16].to_vec()),
        welcome_sender_key: phone
            .runtime
            .own_signature_key_for_ciphersuite(PQ_SUITE)
            .unwrap(),
    };
    let unpaired_err = phone
        .dev_create_device_group(unpaired_link.clone())
        .await
        .expect_err("unpaired 0x0020 slot must refuse founding without primary slot");
    assert!(
        matches!(
            unpaired_err,
            AppError::DeviceGroupRefused("slot_unavailable")
        ),
        "unexpected error for unpaired PQ slot: {unpaired_err:?}"
    );
    assert_eq!(trust(&phone_app, &unpaired_link.device_group_id), None);

    // With paired (d_primary, d_s), founding succeeds in 0x0020, rosters
    // d_primary (never d_s), and Laptop joins + tags its first UpdatePath
    // with ML-DSA-44.
    let welcome_sender_key = phone
        .runtime
        .own_signature_key_for_ciphersuite(PQ_SUITE)
        .unwrap();
    assert_eq!(welcome_sender_key.len(), 1312);
    let link = ConfirmedDeviceLink {
        key_package_event_id_hex: hex::encode(pq_event_id),
        key_package_ref_hex: hex::encode(pq_kp_ref),
        device_group_id: GroupId::new([0x44; 16].to_vec()),
        welcome_sender_key,
    };
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group_id = boxed(|| phone.dev_create_device_group(link.clone()))
        .await
        .unwrap();
    assert_eq!(group_id, link.device_group_id);
    assert_eq!(
        trust(&phone_app, &group_id),
        Some(DeviceGroupTrust::Created)
    );
    assert_eq!(
        phone.runtime.group_ciphersuite_id(&group_id).unwrap(),
        PQ_SUITE
    );
    let roster_bytes = phone
        .runtime
        .app_component(&group_id, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .unwrap();
    let roster = decode_device_roster_v1(&roster_bytes).unwrap();
    assert!(roster.devices.contains_key(&d_primary));
    assert!(!roster.devices.contains_key(&d_s));

    let mut laptop_cursor = 0;
    boxed(|| deliver_new(&mut laptop, &relay, &mut laptop_cursor)).await;
    boxed(|| laptop.sync()).await.unwrap();
    assert_eq!(
        trust(&laptop_app, &group_id),
        Some(DeviceGroupTrust::Linked)
    );
    assert_eq!(
        laptop.runtime.group_ciphersuite_id(&group_id).unwrap(),
        PQ_SUITE
    );

    boxed(|| laptop.drive_device_pairing_at(unix_now_seconds())).await;
    boxed(|| laptop.run_due_maintenance()).await.unwrap();
    let mut phone_cursor = 0;
    boxed(|| deliver_new(&mut phone, &relay, &mut phone_cursor)).await;
    boxed(|| phone.sync()).await.unwrap();
    let updated_roster = decode_device_roster_v1(
        &phone
            .runtime
            .app_component(&group_id, DEVICE_ROSTER_COMPONENT_ID)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        updated_roster.devices[&d_primary]
            .tag_signature_key
            .as_ref()
            .map(Vec::len),
        Some(1312)
    );
    assert_eq!(
        leaf_claim(&phone, &group_id, &laptop, &updated_roster),
        Some(cgka_traits::app_components::DeviceTagClaim::Device(
            d_primary
        ))
    );
    assert!(link_made(&phone, &group_id, &d_primary));
}

#[cfg(feature = "pq-ciphersuites-experimental")]
pub(super) struct LimitAndCompletionDirectoryFetcher {
    relay: Arc<ScriptedPushRelayClient>,
    hidden_event_ids: std::sync::Mutex<std::collections::HashSet<String>>,
    force_incomplete: std::sync::atomic::AtomicBool,
    key_package_fetch_count: std::sync::atomic::AtomicUsize,
}

#[cfg(feature = "pq-ciphersuites-experimental")]
impl LimitAndCompletionDirectoryFetcher {
    pub(super) fn new(relay: Arc<ScriptedPushRelayClient>) -> Self {
        Self {
            relay,
            hidden_event_ids: std::sync::Mutex::new(std::collections::HashSet::new()),
            force_incomplete: std::sync::atomic::AtomicBool::new(false),
            key_package_fetch_count: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(super) fn hide_event(&self, event_id: &str) {
        self.hidden_event_ids
            .lock()
            .unwrap()
            .insert(event_id.to_owned());
    }

    pub(super) fn unhide_event(&self, event_id: &str) {
        self.hidden_event_ids.lock().unwrap().remove(event_id);
    }

    pub(super) fn set_force_incomplete(&self, incomplete: bool) {
        self.force_incomplete
            .store(incomplete, std::sync::atomic::Ordering::SeqCst);
    }

    pub(super) fn key_package_fetch_count(&self) -> usize {
        self.key_package_fetch_count
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn fetch_paged(
        &self,
        request: &transport_nostr::DirectoryFetchRequest,
    ) -> transport_nostr::DirectoryFetchOutcome {
        if request
            .queries
            .iter()
            .any(|query| query.kind == KIND_MARMOT_KEY_PACKAGE)
        {
            self.key_package_fetch_count
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let hidden = self.hidden_event_ids.lock().unwrap().clone();
        let mut events = self
            .relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| !hidden.contains(&event.id))
            .cloned()
            .collect::<Vec<_>>();
        events.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        let mut retained = Vec::<transport_nostr::DirectoryRelayEventRecord>::new();
        let mut complete = !self
            .force_incomplete
            .load(std::sync::atomic::Ordering::SeqCst);
        for endpoint in &request.endpoints {
            for query in &request.queries {
                let mut seen = std::collections::BTreeSet::new();
                let matching = events
                    .iter()
                    .filter(|event| query.matches(event))
                    .filter(|event| seen.insert(event.id.clone()))
                    .take(query.limit)
                    .collect::<Vec<_>>();
                complete &= matching.len() < query.limit;
                for event in matching {
                    if let Some(existing) = retained.iter_mut().find(|r| r.event.id == event.id) {
                        if !existing.endpoints.contains(endpoint) {
                            existing.endpoints.push(endpoint.clone());
                        }
                    } else {
                        retained.push(transport_nostr::DirectoryRelayEventRecord {
                            endpoints: vec![endpoint.clone()],
                            event: event.clone(),
                        });
                    }
                }
            }
        }
        transport_nostr::DirectoryFetchOutcome {
            records: retained,
            complete,
            complete_endpoints: if complete {
                request.endpoints.clone()
            } else {
                Vec::new()
            },
        }
    }
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[async_trait::async_trait]
impl transport_nostr::DirectoryRelayFetcher for LimitAndCompletionDirectoryFetcher {
    async fn fetch_directory_events(
        &self,
        request: transport_nostr::DirectoryFetchRequest,
    ) -> Result<Vec<transport_nostr::DirectoryRelayEventRecord>, String> {
        Ok(self.fetch_paged(&request).records)
    }

    async fn fetch_directory_events_with_completion(
        &self,
        request: transport_nostr::DirectoryFetchRequest,
    ) -> Result<transport_nostr::DirectoryFetchOutcome, String> {
        Ok(self.fetch_paged(&request))
    }
}

#[cfg(feature = "pq-ciphersuites-experimental")]
pub(super) fn remember_test_member_relay_lists(app: &MarmotApp, account_id_hex: &str, relay: &str) {
    let mut relay_lists = AccountRelayListStatus::empty();
    relay_lists.nip65.created_at = 1;
    relay_lists.nip65.relays = vec![relay.to_owned()];
    relay_lists.inbox.created_at = 1;
    relay_lists.inbox.relays = vec![relay.to_owned()];
    relay_lists.refresh();
    app.directory()
        .remember_directory_relay_lists(account_id_hex, &relay_lists)
        .unwrap();
}

#[cfg(feature = "pq-ciphersuites-experimental")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pq_create_device_group_handles_paged_and_incomplete_primary_discovery() {
    const PQ_SUITE: u16 = 0x0020;

    let dirs: [tempfile::TempDir; 2] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
    let home = AccountHome::open(dirs[0].path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let secret = home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    AccountHome::open(dirs[1].path())
        .import_account("alice", &secret)
        .unwrap();

    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(LimitAndCompletionDirectoryFetcher::new(relay.clone()));
    let cfg = MarmotAppConfig::white_noise()
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
        .with_device_groups(true)
        .with_allow_loopback_blob_endpoints(true)
        .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID, PQ_SUITE]);
    let mut phone_app =
        MarmotApp::with_relay_and_config(dirs[0].path(), "wss://relay.example", cfg.clone())
            .with_test_relay_client(relay.clone());
    phone_app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        None,
        relay.clone(),
        fetcher.clone(),
        false,
    );
    let laptop_app = MarmotApp::with_relay_and_config(dirs[1].path(), "wss://relay.example", cfg)
        .with_test_relay_client(relay.clone());
    for app in [&phone_app, &laptop_app] {
        remember_test_member_relay_lists(app, &alice_id, "wss://relay.example");
    }

    let mut phone = boxed(|| phone_app.client("alice")).await.unwrap();
    let mut laptop = boxed(|| laptop_app.client("alice")).await.unwrap();
    boxed(|| phone.run_due_maintenance()).await.unwrap();
    boxed(|| laptop.run_due_maintenance()).await.unwrap();

    let d_primary = slot_of(&laptop);
    let d_primary_hex = hex::encode(d_primary);
    let d_s = cgka_traits::app_components::derive_suite_slot(&d_primary, PQ_SUITE);
    let d_s_hex = hex::encode(d_s);

    // Move Laptop's primary 0x0001 event to an older timestamp and surround it
    // with 15 newer dummy slots so a 12-publication fetch omits it.
    let now = unix_now_seconds();
    let old_primary_event = {
        let mut events = relay.published_events.lock().unwrap();
        let pos = events
            .iter()
            .position(|event| {
                event.kind == KIND_MARMOT_KEY_PACKAGE
                    && event.pubkey == alice_id
                    && event.tag_value("d") == Some(d_primary_hex.as_str())
            })
            .expect("laptop primary KeyPackage event");
        events.remove(pos)
    };
    let primary_kp =
        nostr_directory::key_package_from_record(transport_nostr::DirectoryRelayEventRecord {
            endpoints: vec![cgka_traits::TransportEndpoint("wss://relay.example".into())],
            event: old_primary_event,
        })
        .unwrap()
        .key_package;
    let (_kp, aged_primary_event_id, _ref) = sign_and_publish_key_package_event(
        &laptop_app,
        "alice",
        &relay,
        primary_kp,
        d_primary,
        now - 120,
    );
    let aged_primary_event_id_hex = hex::encode(aged_primary_event_id);

    for idx in 0..15u8 {
        let filler_kp = build_test_key_package(
            &phone_app,
            "alice",
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            &[cgka_traits::DEFAULT_CIPHERSUITE_ID],
            now - 60 + u64::from(idx),
        );
        let _ = sign_and_publish_key_package_event(
            &phone_app,
            "alice",
            &relay,
            filler_kp,
            [0x70 + idx; 32],
            now - 60 + u64::from(idx),
        );
    }

    let pq_event = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|event| {
            event.kind == KIND_MARMOT_KEY_PACKAGE
                && event.pubkey == alice_id
                && event.tag_value("d") == Some(d_s_hex.as_str())
        })
        .expect("laptop PQ KeyPackage event")
        .clone();
    let pq_kp_ref_hex = pq_event.tag_value("i").unwrap().to_owned();
    let link = ConfirmedDeviceLink {
        key_package_event_id_hex: pq_event.id,
        key_package_ref_hex: pq_kp_ref_hex,
        device_group_id: GroupId::new([0x45; 16].to_vec()),
        welcome_sender_key: phone
            .runtime
            .own_signature_key_for_ciphersuite(PQ_SUITE)
            .unwrap(),
    };

    // 1. Incomplete read with missing primary returns DirectoryLookupIncomplete without creating a row.
    fetcher.hide_event(&aged_primary_event_id_hex);
    fetcher.set_force_incomplete(true);
    let incomplete_err = boxed(|| phone.dev_create_device_group(link.clone()))
        .await
        .expect_err("incomplete read missing primary must fail retryably");
    assert!(
        matches!(incomplete_err, AppError::DirectoryLookupIncomplete(_)),
        "expected DirectoryLookupIncomplete, got {incomplete_err:?}"
    );
    assert_eq!(trust(&phone_app, &link.device_group_id), None);
    assert!(
        !phone
            .runtime
            .live_group_ids()
            .unwrap()
            .contains(&link.device_group_id)
    );

    // 2. Completed read with missing primary still refuses with slot_unavailable.
    fetcher.set_force_incomplete(false);
    let refused_err = boxed(|| phone.dev_create_device_group(link.clone()))
        .await
        .expect_err("completed read missing primary must refuse slot_unavailable");
    assert!(
        matches!(
            refused_err,
            AppError::DeviceGroupRefused("slot_unavailable")
        ),
        "expected DeviceGroupRefused(\"slot_unavailable\"), got {refused_err:?}"
    );
    assert_eq!(trust(&phone_app, &link.device_group_id), None);

    // 3. Once the primary becomes visible outside a 12-event page, founding succeeds under d_primary.
    fetcher.unhide_event(&aged_primary_event_id_hex);
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let group_id = boxed(|| phone.dev_create_device_group(link.clone()))
        .await
        .unwrap();
    assert_eq!(group_id, link.device_group_id);
    assert_eq!(
        phone.runtime.group_ciphersuite_id(&group_id).unwrap(),
        PQ_SUITE
    );
    let roster_bytes = phone
        .runtime
        .app_component(&group_id, DEVICE_ROSTER_COMPONENT_ID)
        .unwrap()
        .unwrap();
    let roster = decode_device_roster_v1(&roster_bytes).unwrap();
    assert!(roster.devices.contains_key(&d_primary));
    assert!(!roster.devices.contains_key(&d_s));

    let mut laptop_cursor = 0;
    boxed(|| deliver_new(&mut laptop, &relay, &mut laptop_cursor)).await;
    boxed(|| laptop.sync()).await.unwrap();
    assert_eq!(
        trust(&laptop_app, &group_id),
        Some(DeviceGroupTrust::Linked)
    );
    assert_eq!(
        laptop.runtime.group_ciphersuite_id(&group_id).unwrap(),
        PQ_SUITE
    );
}

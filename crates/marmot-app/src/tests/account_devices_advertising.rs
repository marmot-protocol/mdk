//! MDK advertises `marmot.group.account-devices.v1` (mdk#2628, item 2.2):
//! fresh KeyPackages and new leaves list it, a group founded only by devices
//! that advertise it requires it (item 2.3), and devices that do not are
//! still invited into groups that do not require it. An admin's device turns
//! it on in an existing group, on request or by itself (item 2.4).

use super::canonical_membership::{app_at, deliver_new, published_key_package};
use super::*;
use cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID;

fn advertises_account_devices(key_package: &KeyPackage) -> bool {
    cgka_engine::key_package::key_package_metadata(key_package)
        .unwrap()
        .app_components
        .contains(&ACCOUNT_DEVICES_COMPONENT_ID)
}

fn requires_account_devices(client: &AppClient, group: &GroupId) -> bool {
    client
        .runtime
        .session()
        .group_record(group)
        .unwrap()
        .required_capabilities
        .app_components
        .contains(ACCOUNT_DEVICES_COMPONENT_ID)
}

/// Whether `client`'s own leaf in `group` advertises every component the app
/// supports, account-devices included.
fn own_leaf_advertises_everything(client: &AppClient, group: &GroupId) -> bool {
    client
        .runtime
        .session()
        .own_leaf_missing_app_components(group)
        .unwrap()
        .is_empty()
}

/// A published KeyPackage, the creator's leaf and an invited member's leaf
/// all advertise account-devices. Every founder advertises it, so the new
/// group requires it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_packages_and_leaves_advertise_account_devices() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    assert!(
        app.supported_app_component_ids()
            .contains(&ACCOUNT_DEVICES_COMPONENT_ID)
    );
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    let mut bob = app.client("bob").await.unwrap();
    let bob_key_package = published_key_package(&mut bob, &relay).await;
    assert!(advertises_account_devices(&bob_key_package));
    bob.sync().await.unwrap();

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("team", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert!(own_leaf_advertises_everything(&alice, &group));
    assert!(requires_account_devices(&alice, &group));
    alice
        .invite_members(&group, &[bob_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let mut cursor = 0;
    deliver_new(&mut bob, &relay, &mut cursor).await;
    bob.sync().await.unwrap();
    bob.accept_group_invite(&group).unwrap();

    assert_eq!(alice.members(&group).unwrap().len(), 2);
    assert!(own_leaf_advertises_everything(&alice, &group));
    assert!(requires_account_devices(&alice, &group));

    // Bob joined via Welcome: KeyPackages never carry `0x8013` extension data,
    // so Bob initially misses only `LEAF_INSTANCE_COMPONENT_ID` until his post-join
    // `SelfUpdate` installs `LeafNode[0x8013]` (`marmot-push-v2`).
    assert_eq!(bob.members(&group).unwrap().len(), 2);
    assert!(requires_account_devices(&bob, &group));
    let bob_missing_before = bob
        .runtime
        .session()
        .own_leaf_missing_app_components(&group)
        .unwrap();
    assert!(!bob_missing_before.contains(ACCOUNT_DEVICES_COMPONENT_ID));
    assert!(bob_missing_before.contains(cgka_traits::app_components::LEAF_INSTANCE_COMPONENT_ID));
    assert_eq!(bob_missing_before.ids.len(), 1);
    bob.runtime
        .send(cgka_traits::engine::SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    assert!(own_leaf_advertises_everything(&bob, &group));
}

/// Devices on a build from before account-devices: one founds a group with
/// an upgraded creator, so the group does not require it, and the other is
/// then invited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_packages_without_account_devices_found_and_join_a_group() {
    let (directory, app, accounts, fetcher) = member_resolution_fixture(2, false).await;
    let before_account_devices = app
        .supported_app_component_ids()
        .into_iter()
        .filter(|id| *id != ACCOUNT_DEVICES_COMPONENT_ID)
        .collect::<Vec<_>>();
    let mut events = Vec::new();
    for account in &accounts {
        let key_package =
            fresh_key_package_with_components(&app, account, false, before_account_devices.clone())
                .await;
        assert!(!advertises_account_devices(&key_package));
        events.push(member_resolution_key_package_event(account, key_package));
    }
    {
        let mut served = fetcher.events.lock().unwrap();
        served.retain(|event| event.kind != KIND_MARMOT_KEY_PACKAGE);
        served.extend(events);
    }
    let creator = AccountHome::open(directory.path())
        .create_account("creator")
        .unwrap();
    let mut client = app.client(&creator.label).await.unwrap();

    let group = client
        .create_group("team", &[accounts[0].account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert!(own_leaf_advertises_everything(&client, &group));
    assert!(!requires_account_devices(&client, &group));
    client
        .invite_members(&group, &[accounts[1].account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert_eq!(client.group_mls_state(&group).unwrap().member_count, 3);
    assert!(!requires_account_devices(&client, &group));
}

/// Turning account-devices on (mdk#2628, item 2.4) is an admin action the
/// user asks for. The host first reads what the group waits on: a member
/// device without support holds the group back, and the action
/// is refused before anything is published. Once that device is gone the
/// admin turns it on, and from then on it is enabled for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admin_turns_account_devices_on_once_the_group_is_eligible() {
    use cgka_traits::error::{AccountDevicesActivationRefusal, EngineError};

    let (directory, app, accounts, fetcher) = member_resolution_fixture(1, false).await;
    let before_account_devices = app
        .supported_app_component_ids()
        .into_iter()
        .filter(|id| *id != ACCOUNT_DEVICES_COMPONENT_ID)
        .collect::<Vec<_>>();
    let key_package =
        fresh_key_package_with_components(&app, &accounts[0], false, before_account_devices).await;
    {
        let mut served = fetcher.events.lock().unwrap();
        served.retain(|event| event.kind != KIND_MARMOT_KEY_PACKAGE);
        served.push(member_resolution_key_package_event(
            &accounts[0],
            key_package,
        ));
    }
    let creator = AccountHome::open(directory.path())
        .create_account("creator")
        .unwrap();
    let mut client = app.client(&creator.label).await.unwrap();
    let member = accounts[0].account_id_hex.as_str();
    let group = client
        .create_group("team", &[member])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert!(!requires_account_devices(&client, &group));

    assert_eq!(
        client
            .account_devices_activation(&group)
            .unwrap()
            .activation,
        AppAccountDevicesActivation::MembersNeedUpdate
    );
    let epoch = client.group_mls_state(&group).unwrap().epoch;
    let refused = client.enable_account_devices(&group).await.unwrap_err();
    assert!(
        matches!(
            refused.as_engine_error(),
            Some(EngineError::AccountDevicesActivationRefused {
                reason: AccountDevicesActivationRefusal::UnsupportedLeaves,
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(client.group_mls_state(&group).unwrap().epoch, epoch);
    assert!(!requires_account_devices(&client, &group));

    client.remove_members(&group, &[member]).await.unwrap();
    assert_eq!(
        client
            .account_devices_activation(&group)
            .unwrap()
            .activation,
        AppAccountDevicesActivation::Eligible
    );
    client.enable_account_devices(&group).await.unwrap();
    assert!(requires_account_devices(&client, &group));
    assert_eq!(
        client
            .account_devices_activation(&group)
            .unwrap()
            .activation,
        AppAccountDevicesActivation::AlreadyEnabled
    );
}

/// Who learns what an activation waits on (mdk#3858; app-components "Telling
/// users what activation waits on"). An old-build device of Bob's holds
/// account-devices back. Bob, who is not an admin, learns the group's reason
/// and that his own account blocks, but no list of accounts; Alice, the
/// admin, learns that Bob's account blocks, with its reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_admin_learns_which_accounts_hold_activation_back() {
    use cgka_traits::app_components::NOSTR_ROUTING_COMPONENT_ID;

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    remember_test_member_inbox(&app, &bob.account_id_hex, "wss://relay.example");
    let mut bob_client = app.client("bob").await.unwrap();
    // The old build's device is classical, so the group is: Bob's current
    // device is invited by its `0x0001` KeyPackage.
    let bob_key_package =
        super::canonical_membership::published_primary_key_package(&mut bob_client, &relay).await;
    let old_build = app
        .supported_app_component_ids()
        .into_iter()
        .filter(|id| *id != ACCOUNT_DEVICES_COMPONENT_ID)
        .collect();
    let mut old_device = fresh_key_package_with_components(&app, &bob, false, old_build).await;
    // The Welcome names the event that served the KeyPackage; nothing reads it.
    old_device.source = Some(cgka_traits::engine::KeyPackageSource {
        event_id: MessageId::new(vec![0x55; 32]),
    });

    let mut alice = app.client("alice").await.unwrap();
    let route = cgka_traits::app_components::NostrRoutingV1::new(
        [0x44; 32],
        vec!["wss://relay.example".to_owned()],
    )
    .unwrap();
    let (group, effects) = alice
        .runtime
        .create_group(cgka_traits::engine::CreateGroupRequest {
            name: "team".into(),
            description: String::new(),
            members: vec![bob_key_package, old_device],
            required_features: Vec::new(),
            app_components: vec![cgka_traits::app_components::AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: cgka_traits::app_components::encode_nostr_routing_v1(&route).unwrap(),
            }],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    alice
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    alice.refresh_group(&group);
    let mut cursor = 0;
    deliver_new(&mut bob_client, &relay, &mut cursor).await;
    bob_client.sync().await.unwrap();
    bob_client.accept_group_invite(&group).unwrap();

    let bob_blocks = AppAccountDevicesBlocker {
        account_id_hex: bob.account_id_hex.clone(),
        block: AppAccountDevicesBlock::NeedsUpdate,
    };
    assert_eq!(
        alice.account_devices_activation(&group).unwrap(),
        AppAccountDevicesReadiness {
            activation: AppAccountDevicesActivation::MembersNeedUpdate,
            own_account: None,
            blocking_accounts: vec![bob_blocks],
        }
    );
    assert_eq!(
        bob_client.account_devices_activation(&group).unwrap(),
        AppAccountDevicesReadiness {
            activation: AppAccountDevicesActivation::MembersNeedUpdate,
            own_account: Some(AppAccountDevicesBlock::NeedsUpdate),
            blocking_accounts: Vec::new(),
        }
    );
}

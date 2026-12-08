//! Projections group members by account when one account holds several
//! leaves (mdk#2628, item 1.1), and creating or inviting adds every device of
//! an account (item 1.3). Tests that add a device to an account already in the
//! group do it through the engine's Invite intent, as an ordinary admin Commit.

use super::canonical_membership::{app_at, deliver_new, published_key_package};
use super::*;
use cgka_traits::app_event::{
    GROUP_SYSTEM_TYPE_MEMBER_ADDED, GROUP_SYSTEM_TYPE_MEMBER_LEFT, GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
};
use cgka_traits::engine::SendIntent;

/// Import `label`'s key into a fresh home: the account's second device,
/// holding the account's post-quantum key as a linked one does.
fn second_device(home: &AccountHome, label: &str, dir: &tempfile::TempDir) {
    let secret = home
        .load_signing_keys(label)
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let sibling = AccountHome::open(dir.path());
    sibling.import_account(label, &secret).unwrap();
    crate::tests::share_account_pq_key(home, &sibling, label);
}

/// Add `key_package` to `group` in one admin Commit and project its effects.
async fn add_device(admin: &mut AppClient, group: &GroupId, key_package: cgka_traits::KeyPackage) {
    let effects = admin
        .runtime
        .send(SendIntent::Invite {
            group_id: group.clone(),
            key_packages: vec![key_package],
            initial_admins: vec![],
        })
        .await
        .unwrap();
    admin
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
}

/// `(member, device_count)` rows from the member list, roster and conversation
/// snapshot, checked to agree; ids and counts from the id page and MLS state
/// must describe the same accounts.
fn member_view(client: &AppClient, group: &GroupId) -> Vec<(String, u32)> {
    let members: Vec<_> = client
        .members(group)
        .unwrap()
        .into_iter()
        .map(|member| (member.member_id_hex, member.device_count))
        .collect();
    let my_id = client
        .app
        .account_home()
        .account(&client.state.label)
        .unwrap()
        .account_id_hex;
    let roster = crate::groups::app_group_roster_from_session(
        client.group_roster_session(group).unwrap(),
        &my_id,
        std::collections::HashMap::new(),
    );
    assert_eq!(
        roster
            .members
            .iter()
            .map(|member| (member.member_id_hex.clone(), member.device_count))
            .collect::<Vec<_>>(),
        members
    );
    assert_eq!(roster.member_count, members.len());
    assert_eq!(
        client.group_mls_state(group).unwrap().member_count,
        members.len()
    );
    let ids = client.member_ids_page(std::slice::from_ref(group)).unwrap();
    assert_eq!(
        ids[0].member_ids_hex,
        members.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>()
    );
    let mut sorted = members;
    sorted.sort();
    sorted
}

fn sorted(mut rows: Vec<(String, u32)>) -> Vec<(String, u32)> {
    rows.sort();
    rows
}

fn stored_member_count(app: &MarmotApp, label: &str, group: &GroupId) -> Option<u64> {
    app.group(label, &hex::encode(group.as_slice()))
        .unwrap()
        .unwrap()
        .member_count
}

/// Membership rows as `(type, subject)`, oldest first.
fn membership_rows(app: &MarmotApp, label: &str, group: &GroupId) -> Vec<(String, String)> {
    app.timeline_messages_with_query(
        label,
        storage_sqlite::TimelineMessageQuery {
            group_id_hex: Some(hex::encode(group.as_slice())),
            ..storage_sqlite::TimelineMessageQuery::default()
        },
    )
    .unwrap()
    .messages
    .into_iter()
    .filter_map(|row| row.group_system)
    .filter(|row| {
        [
            GROUP_SYSTEM_TYPE_MEMBER_ADDED,
            GROUP_SYSTEM_TYPE_MEMBER_REMOVED,
            GROUP_SYSTEM_TYPE_MEMBER_LEFT,
        ]
        .contains(&row.system_type.as_str())
    })
    .map(|row| {
        (
            row.system_type,
            row.subject_account_id_hex.unwrap_or_default(),
        )
    })
    .collect()
}

/// The selected chat presentation's peer, and whether its title and avatar
/// come from that peer rather than from a group fallback.
fn presentation_peer(app: &MarmotApp, label: &str, group: &GroupId) -> Option<String> {
    let local = app.account_home().account(label).unwrap().account_id_hex;
    let input = app
        .account_storage(label)
        .unwrap()
        .app_storage()
        .chat_presentation_input(&hex::encode(group.as_slice()))
        .unwrap()
        .unwrap();
    let selected = crate::chat_presentation::select_chat_presentation(&input, &local, None);
    if let Some(peer) = &selected.peer_id {
        assert_eq!(
            selected.title_source,
            storage_sqlite::PresentationSource::PeerFallback
        );
        assert!(
            selected.title
                == storage_sqlite::PresentationText::Literal(crate::default_profile_pseudonym(
                    peer
                ))
        );
        assert_eq!(
            selected.avatar_source,
            storage_sqlite::PresentationSource::PeerFallback
        );
    }
    selected.peer_id
}

/// How long `admin` waits before committing a retained SelfRemove.
fn self_remove_delay_ms(admin: &mut AppClient, group: &GroupId) -> u64 {
    admin
        .runtime
        .scheduled_self_remove_auto_commit_delay_ms(group)
        .unwrap()
        .unwrap()
}

/// `label`'s client on each of its devices: the one in `home` first, then one
/// per imported device home, each with a published KeyPackage. Returns the
/// clients, their apps and their KeyPackage event ids, in that order.
async fn devices_with_key_packages(
    app: &MarmotApp,
    home: &AccountHome,
    label: &str,
    device_dirs: &[tempfile::TempDir],
    relay: &Arc<ScriptedPushRelayClient>,
) -> (Vec<AppClient>, Vec<MarmotApp>, Vec<String>) {
    let mut apps = vec![app.clone()];
    for device_dir in device_dirs {
        second_device(home, label, device_dir);
        apps.push(app_at(device_dir, relay.clone()));
    }
    let mut clients = Vec::new();
    let mut key_packages = Vec::new();
    for app in &apps {
        let mut client = app.client(label).await.unwrap();
        let key_package = published_key_package(&mut client, relay).await;
        key_packages.push(
            marmot_session::key_package_metadata(&key_package)
                .unwrap()
                .key_package_ref_hex,
        );
        client.sync().await.unwrap();
        clients.push(client);
    }
    (clients, apps, key_packages)
}

/// The KeyPackage reference (for `kind 442`) or event id (for legacy `kind 444`)
/// named by each Welcome delivery gift-wrapped to `label`.
async fn welcome_rumor_key_packages(
    home: &AccountHome,
    label: &str,
    device_apps: &[MarmotApp],
    events: &[NostrTransportEvent],
) -> Vec<String> {
    let keys = home.load_signing_keys(label).unwrap();
    let account = keys.public_key().to_hex();
    let sealers = device_apps
        .iter()
        .map(|app| {
            NostrInboxSealer::new(
                Arc::new(keys.clone()),
                Arc::new(cgka_traits::SystemWallClock),
            )
            .with_welcome_wrap_key_source(Arc::new(app.account_storage(label).unwrap()))
        })
        .collect::<Vec<_>>();
    let mut named = Vec::new();
    for event in events {
        if event.kind != 1059
            || !event
                .single_tag_value("p")
                .is_ok_and(|recipient| recipient == account)
        {
            continue;
        }
        let msg = event.to_transport_message().unwrap();
        let mut last_wrong_device_err = None;
        let mut inspected = false;
        for sealer in &sealers {
            match sealer.unseal_with_provenance(&msg).await {
                Ok((_, Some(provenance))) => {
                    if let Some(kp_ref) = provenance.key_package_ref {
                        named.push(hex::encode(kp_ref));
                    } else if let Some(ev_id) = provenance.key_package_event_id {
                        named.push(hex::encode(ev_id.as_slice()));
                    } else {
                        panic!(
                            "Welcome {} provenance missing both key_package_ref and key_package_event_id",
                            event.id
                        );
                    }
                    inspected = true;
                    break;
                }
                Ok((_, None)) => {
                    inspected = true;
                    break;
                }
                Err(cgka_traits::error::PeelerError::NotAddressedToThisDevice) => {
                    last_wrong_device_err = Some("not addressed to this device");
                }
                Err(err) => {
                    panic!(
                        "unexpected Welcome inspection failure for {} account={label}: {err:?}",
                        event.id
                    );
                }
            }
        }
        assert!(
            inspected,
            "kind 1059 gift wrap {} addressed to {label} failed inspection on every supplied device key ({last_wrong_device_err:?})",
            event.id
        );
    }
    named.sort();
    named
}

/// Inviting an account with three devices adds all three in one Commit, with
/// one Welcome rumor per device naming that device's KeyPackage. Each device
/// joins through its own rumor, and every member sees one account with three
/// devices.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_adds_every_device_of_the_account_in_one_commit() {
    let dir = tempfile::tempdir().unwrap();
    let device_dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    let (mut bobs, bob_apps, key_packages) =
        devices_with_key_packages(&app, &home, "bob", &device_dirs, &relay).await;
    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("team", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");

    let before = relay.published_events.lock().unwrap().len();
    let invited = alice
        .invite_members(&group, &[bob_id.as_str()])
        .await
        .unwrap();
    assert!(invited.operation.is_some());
    assert_eq!(
        invited.member_outcomes,
        vec![MemberResolutionOutcome {
            account_id_hex: bob_id.clone(),
            status: MemberResolutionStatus::Selected,
            selected_device_count: 3,
        }]
    );
    let published = relay.published_events.lock().unwrap()[before..].to_vec();
    assert_eq!(
        published
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
            .count(),
        1,
        "one Commit adds the account"
    );
    let mut expected_key_packages = key_packages;
    expected_key_packages.sort();
    assert_eq!(
        welcome_rumor_key_packages(&home, "bob", &bob_apps, &published).await,
        expected_key_packages
    );

    for bob in &mut bobs {
        let mut cursor = 0;
        deliver_new(bob, &relay, &mut cursor).await;
        bob.sync().await.unwrap();
        bob.accept_group_invite(&group).unwrap();
    }
    let three_devices = sorted(vec![(alice_id.clone(), 1), (bob_id.clone(), 3)]);
    assert_eq!(member_view(&alice, &group), three_devices);
    for (device, bob) in bobs.iter().enumerate() {
        assert_eq!(
            member_view(bob, &group),
            three_devices,
            "bob device {device}"
        );
    }
    assert_eq!(stored_member_count(&app, "alice", &group), Some(2));
}

/// Inviting an account again adds only its device outside the group: the
/// selection also returns the fresh package of the device already in it,
/// which the Commit leaves out rather than failing on its repeated leaf.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinviting_an_account_adds_only_its_device_outside_the_group() {
    let dir = tempfile::tempdir().unwrap();
    let laptop_dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    let (mut phones, _apps, _) = devices_with_key_packages(&app, &home, "bob", &[], &relay).await;
    let phone = &mut phones[0];
    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("team", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    alice
        .invite_members(&group, &[bob_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let mut phone_cursor = 0;
    deliver_new(phone, &relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    phone.accept_group_invite(&group).unwrap();
    let phone_refresh = published_key_package(phone, &relay).await;

    second_device(&home, "bob", &laptop_dir);
    let laptop_app = app_at(&laptop_dir, relay.clone());
    let mut laptop = laptop_app.client("bob").await.unwrap();
    let laptop_key_package = published_key_package(&mut laptop, &relay).await;
    laptop.sync().await.unwrap();
    let selected = alice
        .app
        .directory()
        .resolve_compatible_member_key_packages(
            vec![bob_id.clone()],
            &alice
                .runtime
                .invite_key_package_requirements(&group)
                .unwrap(),
            nostr_directory::MemberResolutionPurpose::Commit,
            nostr_directory::MemberResolutionPolicy::Atomic,
        )
        .await
        .unwrap()
        .key_packages;
    assert!(
        selected
            .iter()
            .any(|package| package.source == phone_refresh.source),
        "the selection offers the in-group device's fresh package"
    );

    let before = relay.published_events.lock().unwrap().len();
    alice
        .invite_members(&group, &[bob_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let published = relay.published_events.lock().unwrap()[before..].to_vec();
    assert_eq!(
        published
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
            .count(),
        1,
        "one Commit adds the device"
    );
    assert_eq!(
        welcome_rumor_key_packages(&home, "bob", &[laptop_app], &published).await,
        vec![
            marmot_session::key_package_metadata(&laptop_key_package)
                .unwrap()
                .key_package_ref_hex
        ]
    );

    let mut laptop_cursor = 0;
    deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
    laptop.sync().await.unwrap();
    laptop.accept_group_invite(&group).unwrap();
    deliver_new(phone, &relay, &mut phone_cursor).await;
    phone.sync().await.unwrap();
    let two_devices = sorted(vec![(alice_id, 1), (bob_id, 2)]);
    assert_eq!(member_view(&alice, &group), two_devices);
    assert_eq!(member_view(phone, &group), two_devices);
    assert_eq!(member_view(&laptop, &group), two_devices);
}

/// Creating a 1:1 with an account that has two devices adds both, leaves the
/// creator's own other device out, and stays a 1:1 on every device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_chat_created_with_a_two_device_account_adds_both_and_stays_direct() {
    let dir = tempfile::tempdir().unwrap();
    let bob_dirs = [tempfile::tempdir().unwrap()];
    let alice_dirs = [tempfile::tempdir().unwrap()];
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    remember_test_member_inbox(&app, &alice_id, "wss://relay.example");
    let (mut bobs, bob_apps, bob_key_packages) =
        devices_with_key_packages(&app, &home, "bob", &bob_dirs, &relay).await;
    // Alice's other device has a published KeyPackage too.
    let (mut alices, alice_apps, _) =
        devices_with_key_packages(&app, &home, "alice", &alice_dirs, &relay).await;
    let alice = &mut alices[0];

    let before = relay.published_events.lock().unwrap().len();
    let group = alice
        .create_group("", &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let published = relay.published_events.lock().unwrap()[before..].to_vec();
    let mut expected_key_packages = bob_key_packages;
    expected_key_packages.sort();
    assert_eq!(
        welcome_rumor_key_packages(&home, "bob", &bob_apps, &published).await,
        expected_key_packages
    );
    assert!(
        welcome_rumor_key_packages(&home, "alice", &alice_apps, &published)
            .await
            .is_empty(),
        "the creator's own other device stays out"
    );

    for bob in &mut bobs {
        let mut cursor = 0;
        deliver_new(bob, &relay, &mut cursor).await;
        bob.sync().await.unwrap();
        bob.accept_group_invite(&group).unwrap();
    }
    let two_devices = sorted(vec![(alice_id.clone(), 1), (bob_id.clone(), 2)]);
    for (app, client, peer) in [
        (&app, &*alice, &bob_id),
        (&bob_apps[0], &bobs[0], &alice_id),
        (&bob_apps[1], &bobs[1], &alice_id),
    ] {
        let label = client.state.label.clone();
        assert_eq!(member_view(client, &group), two_devices, "{label}");
        assert_eq!(
            conversation_kind(app, &label, &group),
            crate::ChatConversationKind::Direct,
            "{label}"
        );
        assert_eq!(
            presentation_peer(app, &label, &group).as_ref(),
            Some(peer),
            "{label}"
        );
    }
}

/// A creator never adds its own account's devices from published KeyPackages
/// (mdk#2628 D14): naming its account, alone or beside another, is refused
/// before anything is published, even when another of its devices has a
/// KeyPackage out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn creating_a_group_with_the_creators_own_account_publishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let alice_dirs = [tempfile::tempdir().unwrap()];
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    remember_test_member_inbox(&app, &alice_id, "wss://relay.example");
    let _bob = devices_with_key_packages(&app, &home, "bob", &[], &relay).await;
    let (mut alices, _alice_apps, alice_key_packages) =
        devices_with_key_packages(&app, &home, "alice", &alice_dirs, &relay).await;
    assert_eq!(alice_key_packages.len(), 2);
    let alice = &mut alices[0];

    let before = relay.published_events.lock().unwrap().len();
    for members in [
        vec![alice_id.as_str()],
        vec![bob_id.as_str(), alice_id.as_str()],
    ] {
        let result = alice.create_group("", &members).await;
        assert!(
            matches!(result, Err(AppError::GroupCreateIncludesCreator)),
            "{result:?}"
        );
    }
    assert_eq!(relay.published_events.lock().unwrap().len(), before);
    assert!(app.groups("alice").unwrap().is_empty());
}

/// An admin never adds its own account's other devices from published
/// KeyPackages either (mdk#2628 D14): an invite naming its account, alone or
/// beside another, is refused before anything is staged or published, and the
/// group then takes the same invite without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inviting_the_inviters_own_account_publishes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let alice_dirs = [tempfile::tempdir().unwrap()];
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    remember_test_member_inbox(&app, &alice_id, "wss://relay.example");
    let _bob = devices_with_key_packages(&app, &home, "bob", &[], &relay).await;
    let (mut alices, _alice_apps, alice_key_packages) =
        devices_with_key_packages(&app, &home, "alice", &alice_dirs, &relay).await;
    assert_eq!(alice_key_packages.len(), 2);
    let alice = &mut alices[0];
    let group = alice
        .create_group("team", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let alone = vec![(alice_id.clone(), 1)];

    let before = relay.published_events.lock().unwrap().len();
    for members in [
        vec![alice_id.as_str()],
        vec![bob_id.as_str(), alice_id.as_str()],
    ] {
        let result = alice.invite_members(&group, &members).await;
        assert!(
            matches!(result, Err(AppError::GroupInviteIncludesInviter)),
            "{result:?}"
        );
    }
    assert_eq!(relay.published_events.lock().unwrap().len(), before);
    assert_eq!(member_view(alice, &group), alone);

    alice
        .invite_members(&group, &[bob_id.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert_eq!(
        member_view(alice, &group),
        sorted(vec![(alice_id.clone(), 1), (bob_id.clone(), 1)])
    );
}

fn conversation_kind(app: &MarmotApp, label: &str, group: &GroupId) -> crate::ChatConversationKind {
    app.chat_list_row(label, &hex::encode(group.as_slice()))
        .unwrap()
        .unwrap()
        .conversation_kind
}

/// A 1:1 chat stays a 1:1 when the other person has two devices in it, and
/// when this account does: on the adder, and on both of the other account's
/// devices. Its title and avatar come from the other account, and the second
/// device's arrival makes no join notice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_chat_with_a_two_device_account_stays_direct() {
    let dir = tempfile::tempdir().unwrap();
    let bob_second_dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    second_device(&home, "bob", &bob_second_dir);
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    let bob_second_app = app_at(&bob_second_dir, relay.clone());
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    bob.sync().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let mut bob_cursor = 0;
    let group = alice
        .create_group("", &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    deliver_new(&mut bob, &relay, &mut bob_cursor).await;
    bob.sync().await.unwrap();
    bob.accept_group_invite(&group).unwrap();

    let one_device = sorted(vec![(alice_id.clone(), 1), (bob_id.clone(), 1)]);
    assert_eq!(member_view(&alice, &group), one_device);
    assert_eq!(
        conversation_kind(&app, "alice", &group),
        crate::ChatConversationKind::Direct
    );
    let alice_rows = membership_rows(&app, "alice", &group);

    let mut bob_second = bob_second_app.client("bob").await.unwrap();
    bob_second.sync().await.unwrap();
    let mut bob_second_cursor = relay.published_events.lock().unwrap().len();
    let key_package = published_key_package(&mut bob_second, &relay).await;
    add_device(&mut alice, &group, key_package).await;
    deliver_new(&mut bob_second, &relay, &mut bob_second_cursor).await;
    bob_second.sync().await.unwrap();
    bob_second.accept_group_invite(&group).unwrap();
    deliver_new(&mut bob, &relay, &mut bob_cursor).await;
    bob.sync().await.unwrap();
    let bob_rows = membership_rows(&app, "bob", &group);

    let two_devices = sorted(vec![(alice_id.clone(), 1), (bob_id.clone(), 2)]);
    for (app, client, peer) in [
        (&app, &alice, &bob_id),
        (&app, &bob, &alice_id),
        (&bob_second_app, &bob_second, &alice_id),
    ] {
        let label = client.state.label.clone();
        assert_eq!(member_view(client, &group), two_devices, "{label}");
        assert_eq!(stored_member_count(app, &label, &group), Some(2), "{label}");
        assert_eq!(
            conversation_kind(app, &label, &group),
            crate::ChatConversationKind::Direct,
            "{label}"
        );
        assert_eq!(
            presentation_peer(app, &label, &group).as_ref(),
            Some(peer),
            "{label}"
        );
    }
    assert_eq!(
        membership_rows(&app, "alice", &group),
        alice_rows,
        "a second device of a present account is not a join"
    );
    assert_eq!(membership_rows(&app, "bob", &group), bob_rows);
    let reusable = app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .direct_conversation_candidate_rows(&bob_id)
        .unwrap();
    assert_eq!(reusable.len(), 1, "the chat stays the direct chat with bob");
}

/// In a group of three, a second device of one account joining and then
/// leaving changes no one's member list beyond its device count, and makes no
/// membership notice; the account's last device leaving does. Checked on the
/// adder, on another member and on the two-device account's remaining device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_device_joins_and_leaves_without_membership_notices() {
    let dir = tempfile::tempdir().unwrap();
    let bob_second_dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let carol_id = home.create_account("carol").unwrap().account_id_hex;
    second_device(&home, "bob", &bob_second_dir);
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    let bob_second_app = app_at(&bob_second_dir, relay.clone());
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    remember_test_member_inbox(&app, &carol_id, "wss://relay.example");
    let mut bob = app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    bob.sync().await.unwrap();
    let mut carol = app.client("carol").await.unwrap();
    carol.publish_key_package().await.unwrap();
    carol.sync().await.unwrap();
    let mut alice = app.client("alice").await.unwrap();
    let (mut alice_cursor, mut bob_cursor, mut carol_cursor) = (0, 0, 0);
    let group = alice
        .create_group("team", &[&bob_id, &carol_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    deliver_new(&mut bob, &relay, &mut bob_cursor).await;
    bob.sync().await.unwrap();
    bob.accept_group_invite(&group).unwrap();
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    carol.sync().await.unwrap();
    carol.accept_group_invite(&group).unwrap();
    let rows_before: Vec<_> = ["alice", "bob", "carol"]
        .into_iter()
        .map(|label| membership_rows(&app, label, &group))
        .collect();

    // Alice adds bob's second device.
    let mut bob_second = bob_second_app.client("bob").await.unwrap();
    bob_second.sync().await.unwrap();
    let mut bob_second_cursor = relay.published_events.lock().unwrap().len();
    let key_package = published_key_package(&mut bob_second, &relay).await;
    add_device(&mut alice, &group, key_package).await;
    deliver_new(&mut bob_second, &relay, &mut bob_second_cursor).await;
    bob_second.sync().await.unwrap();
    bob_second.accept_group_invite(&group).unwrap();
    for client in [&mut bob, &mut carol] {
        let cursor = if client.state.label == "bob" {
            &mut bob_cursor
        } else {
            &mut carol_cursor
        };
        deliver_new(client, &relay, cursor).await;
        client.sync().await.unwrap();
    }
    let with_second_device = sorted(vec![
        (alice_id.clone(), 1),
        (bob_id.clone(), 2),
        (carol_id.clone(), 1),
    ]);
    for client in [&alice, &bob, &carol, &bob_second] {
        assert_eq!(
            member_view(client, &group),
            with_second_device,
            "{}",
            client.state.label
        );
    }
    for label in ["alice", "bob", "carol"] {
        assert_eq!(stored_member_count(&app, label, &group), Some(3), "{label}");
        assert_eq!(
            conversation_kind(&app, label, &group),
            crate::ChatConversationKind::Group
        );
        assert_eq!(presentation_peer(&app, label, &group), None);
    }
    let rows_after_add: Vec<_> = ["alice", "bob", "carol"]
        .into_iter()
        .map(|label| membership_rows(&app, label, &group))
        .collect();
    assert_eq!(rows_after_add, rows_before, "a second device is not a join");

    // Bob's second device leaves; alice commits its SelfRemove.
    bob_second.leave_group(&group).await.unwrap();
    deliver_new(&mut alice, &relay, &mut alice_cursor).await;
    alice.sync().await.unwrap();
    tokio::time::sleep(Duration::from_millis(
        self_remove_delay_ms(&mut alice, &group) + 1,
    ))
    .await;
    alice.retry_group_convergence(&group).await.unwrap();
    for client in [&mut bob, &mut carol] {
        let cursor = if client.state.label == "bob" {
            &mut bob_cursor
        } else {
            &mut carol_cursor
        };
        deliver_new(client, &relay, cursor).await;
        client.sync().await.unwrap();
    }
    let one_device_each = sorted(vec![
        (alice_id.clone(), 1),
        (bob_id.clone(), 1),
        (carol_id.clone(), 1),
    ]);
    for client in [&alice, &bob, &carol] {
        assert_eq!(
            member_view(client, &group),
            one_device_each,
            "{}",
            client.state.label
        );
    }
    let rows_after_device_left: Vec<_> = ["alice", "bob", "carol"]
        .into_iter()
        .map(|label| membership_rows(&app, label, &group))
        .collect();
    assert_eq!(
        rows_after_device_left, rows_before,
        "one of two devices leaving is not a departure"
    );

    // Bob's last device leaves: now bob has left.
    bob.leave_group(&group).await.unwrap();
    deliver_new(&mut alice, &relay, &mut alice_cursor).await;
    alice.sync().await.unwrap();
    tokio::time::sleep(Duration::from_millis(
        self_remove_delay_ms(&mut alice, &group) + 1,
    ))
    .await;
    alice.retry_group_convergence(&group).await.unwrap();
    deliver_new(&mut carol, &relay, &mut carol_cursor).await;
    carol.sync().await.unwrap();
    let without_bob = sorted(vec![(alice_id.clone(), 1), (carol_id.clone(), 1)]);
    for (index, client) in [(0, &alice), (2, &carol)] {
        let label = &client.state.label;
        assert_eq!(member_view(client, &group), without_bob, "{label}");
        assert_eq!(stored_member_count(&app, label, &group), Some(2), "{label}");
        let mut expected = rows_before[index].clone();
        expected.push((GROUP_SYSTEM_TYPE_MEMBER_LEFT.to_owned(), bob_id.clone()));
        assert_eq!(
            membership_rows(&app, label, &group),
            expected,
            "the last device leaving is bob's departure on {label}"
        );
    }
}

/// Re-syncing an admin whose laptop missed a Commit replaces both of the
/// account's leaves in one Commit with a Welcome for each fresh KeyPackage.
/// The account stays an admin, the phone rejoins on its own, and the stuck
/// laptop rejoins from the offer it holds once its user confirms it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resync_member_rejoins_a_stuck_device_and_keeps_the_admin_role() {
    let dir = tempfile::tempdir().unwrap();
    let laptop_dirs = [tempfile::tempdir().unwrap()];
    let home = AccountHome::open(dir.path());
    let alice_id = home.create_account("alice").unwrap().account_id_hex;
    let bob_id = home.create_account("bob").unwrap().account_id_hex;
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_at(&dir, relay.clone());
    remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
    let (mut bobs, bob_apps, _) =
        devices_with_key_packages(&app, &home, "bob", &laptop_dirs, &relay).await;
    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("team", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    alice
        .invite_members_with_plan(
            &group,
            &[bob_id.as_str()],
            &[bob_id.as_str()],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap()
        .result
        .operation
        .expect("eligible fixture members");
    let mut cursors = [0, 0];
    for (bob, cursor) in bobs.iter_mut().zip(cursors.iter_mut()) {
        deliver_new(bob, &relay, cursor).await;
        bob.sync().await.unwrap();
        bob.accept_group_invite(&group).unwrap();
    }

    // The laptop never sees the next Commit and falls behind.
    let effects = alice
        .runtime
        .send(SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    alice
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    deliver_new(&mut bobs[0], &relay, &mut cursors[0]).await;
    bobs[0].sync().await.unwrap();
    cursors[1] = relay.published_events.lock().unwrap().len();
    let mut fresh = Vec::new();
    for bob in &mut bobs {
        let key_package = published_key_package(bob, &relay).await;
        fresh.push(
            marmot_session::key_package_metadata(&key_package)
                .unwrap()
                .key_package_ref_hex,
        );
    }
    fresh.sort();

    assert!(alice.resync_member(&group, &alice_id).await.is_err());
    let before = relay.published_events.lock().unwrap().len();
    let resynced = alice.resync_member(&group, &bob_id).await.unwrap();
    assert!(resynced.operation.is_some());
    assert_eq!(
        resynced.member_outcomes,
        vec![MemberResolutionOutcome {
            account_id_hex: bob_id.clone(),
            status: MemberResolutionStatus::Selected,
            selected_device_count: 2,
        }]
    );
    let published = relay.published_events.lock().unwrap()[before..].to_vec();
    assert_eq!(
        published
            .iter()
            .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
            .count(),
        1,
        "one Commit replaces both devices"
    );
    assert_eq!(
        welcome_rumor_key_packages(&home, "bob", &bob_apps, &published).await,
        fresh
    );
    let two_devices = sorted(vec![(alice_id, 1), (bob_id, 2)]);
    assert_eq!(member_view(&alice, &group), two_devices);
    let admin_count = |client: &AppClient| {
        client
            .runtime
            .session()
            .group_authority(&group)
            .unwrap()
            .facts
            .admin_count
    };
    assert_eq!(admin_count(&alice), 2);

    for (bob, cursor) in bobs.iter_mut().zip(cursors.iter_mut()) {
        deliver_new(bob, &relay, cursor).await;
        bob.sync().await.unwrap();
    }
    let offers = bobs[1]
        .group_recovery_status(&group)
        .unwrap()
        .rejoin_invitations;
    assert_eq!(offers.len(), 1, "the stuck laptop holds one rejoin offer");
    bobs[1]
        .confirm_group_rejoin(
            &cgka_traits::MessageId::new(hex::decode(&offers[0].welcome_id_hex).unwrap()),
            &hex::decode(&offers[0].local_state_token).unwrap(),
        )
        .await
        .unwrap();

    let epoch = alice.runtime.group_record(&group).unwrap().epoch;
    let mut alice_cursor = relay.published_events.lock().unwrap().len();
    for (device, bob) in bobs.iter_mut().enumerate() {
        assert_eq!(
            bob.runtime.group_record(&group).unwrap().epoch,
            epoch,
            "bob device {device}"
        );
        assert!(
            bob.runtime
                .session()
                .group_authority(&group)
                .unwrap()
                .facts
                .is_admin,
            "bob device {device} is still an admin"
        );
        assert_eq!(member_view(bob, &group), two_devices, "bob device {device}");
        bob.send(&group, b"back in sync").await.unwrap();
    }
    let summary = deliver_new(&mut alice, &relay, &mut alice_cursor).await;
    assert_eq!(summary.messages.len(), 2, "alice reads both devices");
}

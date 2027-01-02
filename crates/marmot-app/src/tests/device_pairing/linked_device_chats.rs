//! Private sibling chat Adds (mdk#2628 3.5c/3.5e, D70, D82–D84). The
//! approver's initial burst and another holder's claim-based gap filling
//! compose private stock, a real Add, and sibling Welcome delivery. The
//! shared cap, old-chat toggle, current removal state, and chat readiness
//! govern spending; a lower claim holds only its own chat. Engine tests own
//! the authoritative duplicate-presence check at actual Add preparation.

use super::*;
use crate::client::linked_device_chats::{LINK_CHAT_ADD_SECS, LINK_CHAT_ADDS_PER_PASS};
use crate::tests::device_group::{
    commit_removal_decided_elsewhere, converge_device_group, found_chat_without_account_devices,
};
use crate::{
    AppAccountDevicesActivation, AppCreateGroupOptions, ChatClosedToLinkedDevices,
    ChatClosedToLinkedDevicesReason, LinkChatProgress,
};
use cgka_traits::EpochId;

/// Bound on a wait that drives device-group or chat convergence to an
/// expected state. Post-quantum suite 0x0020 is on by default (mdk#4310), and
/// its cryptography makes each round take seconds in a debug build, so a few
/// rounds on a loaded runner overshoot 30 s. The bound only catches hangs; a
/// passing wait returns as soon as its state appears.
const CONVERGENCE_DEADLINE: Duration = Duration::from_secs(90);

impl Device {
    fn add_linked_devices_to_chats(&mut self) -> impl Future<Output = usize> {
        boxed(move || async move {
            self.client
                .add_linked_devices_to_chats(&[], &mut Default::default())
                .await
        })
    }

    fn fill_sibling_chat_gaps(&mut self, budget: usize) -> impl Future<Output = ()> {
        boxed(move || async move {
            self.client
                .fill_sibling_chat_gaps(&[], budget, &mut Default::default())
                .await
        })
    }
}

fn by_slot(first: Device, second: Device) -> (Device, Device) {
    if first.slot_hex() < second.slot_hex() {
        (first, second)
    } else {
        (second, first)
    }
}

fn link_without_old_chats(
    relay: &ScriptedPushRelayClient,
    existing: &mut Device,
    new: &mut Device,
    label: &str,
) -> impl Future<Output = GroupId> {
    link_with(
        relay,
        existing,
        new,
        DeviceLinkChoices {
            add_to_all_chats: false,
            ..DeviceLinkChoices::new(label)
        },
    )
}

/// `count` chats `device` makes on its own.
fn chats(device: &mut Device, count: usize) -> impl Future<Output = Vec<GroupId>> {
    boxed(move || async move {
        let mut chats = Vec::with_capacity(count);
        for index in 0..count {
            chats.push(create_chat(&mut device.client, &format!("chat {index}"), &[]).await);
        }
        chats
    })
}

fn closed_chat(phone: &mut Device, title: &str) -> impl Future<Output = GroupId> {
    boxed(move || async move {
        phone
            .client
            .create_group_with_options(
                title,
                &[],
                AppCreateGroupOptions {
                    relays: Some(vec![
                        "wss://relay.example".into(),
                        "wss://relay.example/".into(),
                    ]),
                    ..AppCreateGroupOptions::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    })
}

fn retention_chat(phone: &mut Device, title: &str) -> impl Future<Output = GroupId> {
    boxed(move || async move {
        phone
            .client
            .create_group_with_options(
                title,
                &[],
                AppCreateGroupOptions {
                    disappearing_message_secs: 60,
                    ..AppCreateGroupOptions::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    })
}

/// Once, each of `devices` in turn reads what the relay holds and runs a
/// maintenance pass.
async fn pass_once(relay: &ScriptedPushRelayClient, devices: &mut [&mut Device]) {
    for device in devices.iter_mut() {
        deliver_new(&mut device.client, relay, &mut device.cursor).await;
        device.client.link_chat_add_due_at = None;
        device.client.run_due_maintenance().await.unwrap();
    }
}

/// `rounds` times, each of `devices` in turn reads what the relay holds and
/// runs a maintenance pass.
fn passes<'a>(
    relay: &'a ScriptedPushRelayClient,
    devices: &'a mut [&'a mut Device],
    rounds: usize,
) -> impl std::future::Future<Output = ()> + 'a {
    crate::client::boxed(move || async move {
        for _ in 0..rounds {
            pass_once(relay, devices).await;
        }
    })
}

/// Hand off `sibling`'s private KeyPackages to `approver`, then drive real
/// maintenance on `approver` and `sibling` until `sibling` has joined every
/// chat in `chats`.
async fn onboard_sibling_to_chats(
    relay: &ScriptedPushRelayClient,
    approver: &mut Device,
    sibling: &mut Device,
    group: &GroupId,
    chats: &[GroupId],
) {
    hold_key_packages(relay, approver, sibling).await;
    passes_until(
        relay,
        &mut [approver],
        chats.len() + 1,
        "approver adds sibling to setup chats",
        |devices| {
            chats
                .iter()
                .all(|chat| leaves_of(devices[0], sibling, chat, group) == 1)
        },
    )
    .await;
    passes_until(
        relay,
        &mut [sibling],
        2,
        "sibling joins setup chats",
        |devices| chats.iter().all(|chat| joined(devices[0], chat)),
    )
    .await;
}

/// Run up to `max_rounds` maintenance rounds across `devices`, stopping as
/// soon as `done` holds so tests do not run idle post-convergence passes.
fn passes_until<'a>(
    relay: &'a ScriptedPushRelayClient,
    devices: &'a mut [&'a mut Device],
    max_rounds: usize,
    what: &'a str,
    mut done: impl FnMut(&[&mut Device]) -> bool + 'a,
) -> impl std::future::Future<Output = ()> + 'a {
    crate::client::boxed(move || async move {
        if done(devices) {
            return;
        }
        for _ in 0..max_rounds {
            pass_once(relay, devices).await;
            if done(devices) {
                return;
            }
        }
        panic!("condition not reached within {max_rounds} maintenance rounds: {what}");
    })
}

fn fork_opt_out(
    editor: &mut Device,
    target: &mut Device,
    group: &GroupId,
    platforms: [&str; 2],
) -> impl Future<Output = (String, [u8; 32])> {
    boxed(move || async move {
        let slot_hex = target.slot_hex();
        let slot = hex::decode(&slot_hex).unwrap().try_into().unwrap();
        editor
            .client
            .update_linked_device_settings(&slot_hex, Some(false), None, None)
            .await
            .unwrap();
        for platform in platforms {
            let edit = target
                .client
                .runtime
                .edit_device_roster_entry(group, &slot, &[], |entry| {
                    entry.platform = platform.to_owned();
                })
                .await
                .unwrap();
            assert!(matches!(
                edit,
                marmot_session::DeviceRosterEdit::Committed(_)
            ));
        }
        (slot_hex, slot)
    })
}

/// Lose a real opt-out to a sibling's longer non-user branch. Its retained
/// intention must wait for D37 recovery or a covered user cancellation.
fn lose_gap_opt_out<'a>(
    relay: &'a ScriptedPushRelayClient,
    editor: &'a mut Device,
    target: &'a mut Device,
    group: &'a GroupId,
) -> impl std::future::Future<Output = ()> + 'a {
    crate::client::boxed(move || async move {
        for device in [&mut *editor, &mut *target] {
            converge_device_group(&mut device.client, relay, &mut device.cursor, group, 8).await;
        }
        let (_, slot) = fork_opt_out(
            editor,
            target,
            group,
            ["held-claim-fork-a", "held-claim-fork-b"],
        )
        .await;
        for device in [&mut *editor, &mut *target] {
            converge_device_group(&mut device.client, relay, &mut device.cursor, group, 8).await;
        }
        assert!(
            editor.roster(group).devices[&slot]
                .settings
                .add_to_all_chats
        );
    })
}

/// Keep the device group genuinely busy so ordinary maintenance cannot
/// replay the lost opt-out before the gap pass examines its claims.
async fn hold_gap_edit_recovery(
    editor: &mut Device,
    group: &GroupId,
) -> marmot_session::PreparedSessionCommit {
    let marmot_session::PreparedSessionSend::Commit(staged) = editor
        .client
        .runtime
        .confirm_commit_without_publish_with_audit_context(
            SendIntent::SelfUpdate {
                group_id: group.clone(),
            },
            marmot_forensics::AuditEventContext::default(),
        )
        .await
        .unwrap()
    else {
        panic!("the device group stages its hold");
    };
    staged
}

async fn release_and_cancel_gap_opt_out(
    relay: &ScriptedPushRelayClient,
    editor: &mut Device,
    target: &Device,
    group: &GroupId,
    staged: marmot_session::PreparedSessionCommit,
) {
    let effects = editor
        .client
        .runtime
        .rollback_prepared_session_commit(staged)
        .await
        .unwrap();
    editor
        .client
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    converge_device_group(&mut editor.client, relay, &mut editor.cursor, group, 8).await;
    let pin = editor.client.runtime.epoch_pin(group).unwrap();
    // Cancel before the next maintenance pass can replay. A cancellation
    // while the Commit was still held would correctly be refused as Busy.
    editor
        .client
        .update_linked_device_settings(&target.slot_hex(), Some(true), None, None)
        .await
        .unwrap();
    assert_eq!(editor.client.runtime.epoch_pin(group).unwrap(), pin);
}

/// How many leaves `new` holds in `chat`, as `device` reads it.
fn leaves_of(device: &Device, new: &Device, chat: &GroupId, group: &GroupId) -> usize {
    // `new` may hold no leaf in `chat` yet: its key in the chat's suite.
    let suite = device.client.runtime.group_ciphersuite_id(chat).unwrap();
    let key = new
        .client
        .runtime
        .own_signature_key_for_ciphersuite(suite)
        .unwrap();
    device
        .client
        .runtime
        .own_account_leaf_claims(chat, &device.roster(group))
        .unwrap()
        .into_iter()
        .filter(|(leaf_key, _)| *leaf_key == key)
        .count()
}

fn joined(device: &Device, chat: &GroupId) -> bool {
    device.client.state_group_record(chat).is_some()
}

pub(super) fn account_database(app: &MarmotApp) -> rusqlite::Connection {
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

/// How many of `issuer`'s private KeyPackages `device` has taken.
fn taken_from(device: &Device, issuer: &Device) -> usize {
    account_database(&device.app)
        .query_row(
            "SELECT COUNT(*) FROM private_key_packages_received
             WHERE issuer_slot_hex = ?1 AND taken_at IS NOT NULL",
            [issuer.slot_hex()],
            |row| row.get::<_, i64>(0),
        )
        .map(|count| usize::try_from(count).unwrap())
        .unwrap()
}

/// How many of `issuer`'s private KeyPackages `device` holds unused.
fn held_from(device: &Device, issuer: &Device) -> usize {
    device
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .received_private_key_packages()
        .unwrap()
        .into_iter()
        .filter(|record| record.issuer_slot_hex == issuer.slot_hex())
        .count()
}

/// Ensure `phone` holds `laptop`'s private KeyPackages before any add pass of
/// `phone` runs: sends the account PQ seed (mdk#4174) and lets `laptop`'s
/// maintenance proactively hand stock over on fresh links, falling back to an
/// explicit request from `phone` on later iterations when `laptop` already
/// holds counted stock. It then sends `phone`'s small state, as a maintenance
/// pass does before its Adds: an Add of a chat holding a decision waits for
/// that (mdk#3556).
async fn hold_key_packages(
    relay: &ScriptedPushRelayClient,
    phone: &mut Device,
    laptop: &mut Device,
) {
    // Direct clients have no account worker to advance scheduled convergence.
    // Drive that work too, and await the hand-off rather than assuming a fixed
    // number of maintenance passes settles every replay slice (mdk#2861).
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        let mut requested_from_phone = false;
        loop {
            boxed(|| deliver_new(&mut phone.client, relay, &mut phone.cursor)).await;
            if held_from(phone, laptop) > 0 {
                break;
            }
            // A device linked into a post-quantum device group issues its
            // stock once its linker's account seed reaches it (mdk#4174).
            boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
            // On a fresh link, `laptop`'s own maintenance proactively tops up
            // its siblings once it adopts the PQ seed, so `phone` does not
            // need to mint and hand over stock for `laptop` first. Fall back
            // to an explicit request from `phone` on later iterations when
            // `laptop` already holds >= LOW counted stock (for example after
            // `phone` discarded an earlier hand-off).
            if requested_from_phone {
                boxed(|| phone.client.sibling_key_package_upkeep(&[])).await;
            }
            requested_from_phone = true;
            boxed(|| deliver_new(&mut laptop.client, relay, &mut laptop.cursor)).await;
            boxed(|| laptop.client.run_due_maintenance()).await.unwrap();
            for client in [&mut phone.client, &mut laptop.client] {
                for group in client.take_pending_convergence_groups() {
                    boxed(|| {
                        client.advance_convergence_with_projection_progress_and_yield(
                            &group,
                            None,
                            std::future::pending(),
                        )
                    })
                    .await
                    .unwrap();
                }
            }
            boxed(|| deliver_new(&mut phone.client, relay, &mut phone.cursor)).await;
            if held_from(phone, laptop) > 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the phone receives the laptop's private KeyPackage hand-off");
    boxed(|| phone.client.drive_small_state()).await;
}

/// A removal of the laptop another device decided reaches the phone, which
/// applies it with no decision of its own recorded, and, after a maintenance
/// pass when `pass_between`, is dropped: the laptop, which has not received
/// that branch yet, renames itself from the epoch before it until its branch is
/// the deeper, and the phone adopts that branch, whose roster lists the
/// laptop again.
async fn drop_a_removal_decided_elsewhere(
    relay: &ScriptedPushRelayClient,
    phone: &mut Device,
    laptop: &mut Device,
    group: &GroupId,
    pass_between: bool,
) {
    let slot = laptop.slot();
    commit_removal_decided_elsewhere(&mut phone.client, group, slot).await;
    assert!(phone.roster(group).rejected_slots.contains_key(&slot));
    if pass_between {
        phone.client.run_due_maintenance().await.unwrap();
    }
    let epoch = |device: &Device| device.client.runtime.group_record(group).unwrap().epoch;
    let phone_epoch = epoch(phone);
    let mut renames = 0;
    while epoch(laptop) <= phone_epoch {
        renames += 1;
        let slot_hex = laptop.slot_hex();
        laptop
            .client
            .rename_linked_device(&slot_hex, &format!("Laptop {renames}"))
            .await
            .unwrap();
    }
    converge_device_group(&mut phone.client, relay, &mut phone.cursor, group, 8).await;
    let roster = phone.roster(group);
    assert!(
        !roster.rejected_slots.contains_key(&slot),
        "branch selection dropped the removal"
    );
    assert!(roster.devices.contains_key(&slot));
}

/// The phone links the laptop, and the laptop joins each of the chats the
/// phone was in, each from a sibling Welcome the phone sent with one of the
/// laptop's private KeyPackages. A restart partway changes nothing, and
/// later passes add nothing more: the laptop holds one leaf in each chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_approving_device_adds_a_new_device_to_its_chats() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chats = chats(&mut phone, 3).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;

    // The phone asks the laptop for KeyPackages, takes them, and adds the
    // laptop to each chat (one chat per pass under LINK_CHAT_ADDS_PER_PASS = 1).
    // Stop before the laptop joins the remaining chats so reopen exercises a
    // restart partway through onboarding.
    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop],
        2,
        "laptop joins first chat before restart",
        |devices| {
            taken_from(devices[0], devices[1]) >= 1
                && chats.iter().any(|chat| joined(devices[1], chat))
        },
    )
    .await;
    passes_until(
        &relay,
        &mut [&mut phone],
        chats.len(),
        "phone adds laptop to remaining chats",
        |devices| taken_from(devices[0], &laptop) == chats.len(),
    )
    .await;
    assert_eq!(taken_from(&phone, &laptop), chats.len());
    let mut phone = reopen(phone).await;
    let mut laptop = reopen(laptop).await;
    passes_until(
        &relay,
        &mut [&mut laptop, &mut phone],
        2,
        "laptop joins all chats after reopen",
        |devices| chats.iter().all(|chat| joined(devices[0], chat)),
    )
    .await;
    // Explicit post-convergence stability round confirming later passes add
    // nothing more.
    passes(&relay, &mut [&mut laptop, &mut phone], 1).await;

    for chat in &chats {
        assert!(joined(&laptop, chat));
        assert_eq!(leaves_of(&phone, &laptop, chat, &group), 1);
    }
    assert_eq!(taken_from(&phone, &laptop), chats.len());
    assert!(
        phone
            .client
            .chats_closed_to_linked_devices()
            .unwrap()
            .is_empty()
    );
}

/// A maintenance run can come between the laptop's first commit reaching
/// the phone and the pairing drive that makes the link: it finds no device
/// to add and clears the device-group event that would have run it again.
/// Making the link owes the post-link pass itself, so the phone adds the
/// laptop at its next retry rather than at an unrelated event or its hourly
/// heartbeat (mdk#3628).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn making_a_link_after_a_maintenance_run_owes_the_post_link_pass() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    create_chat(&mut phone.client, "chat 0", &[]).await;
    let (_, slot) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    let joined = laptop.step(&relay).await; // the Welcome, and its first commit
    assert_eq!(joined.new_device, Some(NewDeviceLinkState::Linked));
    let group = laptop.client.trusted_device_group().unwrap().unwrap();

    // The laptop's first commit arrives, and maintenance runs before the
    // pairing drive reads it.
    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    phone.client.run_due_maintenance().await.unwrap();
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Pending
    );
    phone.op(DeviceLinkOp::Read).await;
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Linked
    );

    assert!(
        phone.client.device_group_due(&[]).unwrap().owed,
        "a link just made owes the pass that adds the new device to chats"
    );
}

/// A chat reaches a newly linked laptop as it stands on the phone that adds
/// it (mdk#3546): one the phone founded or accepted arrives confirmed, and
/// an invitation still unanswered there arrives pending, from the account
/// that sent it rather than from Alice herself. Chats from before invitation
/// generations (no admission, which stay local-only) take that state from
/// the sibling Welcome. An identified invitation settles through its
/// generation's shared decision, which the phone records first if it
/// accepted without one, as with device groups off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_device_gets_each_chat_as_the_adding_device_holds_it() {
    forwarded_invitation_case(false).await;
}

/// The laptop's own block of the inviter still governs how an accepted chat
/// it gets from the phone is shown, as it governs a shared acceptance: each
/// stays a pending invitation, which the block hides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_devices_block_holds_a_forwarded_acceptance() {
    forwarded_invitation_case(true).await;
}

fn bob_inviting_alice(
    relay: &Arc<ScriptedPushRelayClient>,
    phone: &Device,
) -> impl Future<Output = (tempfile::TempDir, AppClient, String, String)> {
    boxed(move || async move {
        let alice = phone.account_id();
        let (dir, app, bob_id) = bob_account(relay);
        remember_test_member_inbox(&app, &alice, "wss://relay.example");
        let bob = app.client("bob").await.unwrap();
        (dir, bob, alice, bob_id)
    })
}

fn accept_from_bob(
    relay: &Arc<ScriptedPushRelayClient>,
    phone: &mut Device,
    name: &str,
) -> impl Future<Output = (tempfile::TempDir, AppClient, String, GroupId)> {
    boxed(move || async move {
        let (dir, mut bob, alice, bob_id) = bob_inviting_alice(relay, phone).await;
        let chat = create_chat(&mut bob, name, &[&alice]).await;
        deliver_new(&mut phone.client, relay, &mut phone.cursor).await;
        phone.client.sync().await.unwrap();
        phone.client.accept_group_invite(&chat).unwrap();
        (dir, bob, bob_id, chat)
    })
}

/// The laptop pinned another key for the inviter than the one in the chat,
/// so an acceptance the phone made holds there as an invitation until the
/// laptop's user confirms the key (mdk#4157).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_devices_pin_conflict_holds_a_forwarded_acceptance() {
    crate::client::boxed(|| async {
        let (relay, [mut phone]) = alice_devices::<1>().await;
        let (_bob_dir, _bob, bob_id, chat) =
            accept_from_bob(&relay, &mut phone, "pinned elsewhere").await;

        let mut laptop = another_alice_device(&relay, &phone).await;
        laptop
            .client
            .confirm_peer_pq_key(&bob_id, Some(&"09".repeat(32)))
            .unwrap();
        link(&relay, &mut phone, &mut laptop, "Laptop").await;
        let pending = |laptop: &Device| {
            laptop
                .client
                .state_group_record(&chat)
                .map(|group| group.pending_confirmation)
        };
        let chat_hex = hex::encode(chat.as_slice());
        let has_pin_alert = |laptop: &Device| {
            laptop
                .client
                .peer_pq_key_alerts()
                .unwrap()
                .into_iter()
                .any(|alert| alert.group_id_hex.as_deref() == Some(chat_hex.as_str()))
        };
        passes_until(
            &relay,
            &mut [&mut phone, &mut laptop],
            5,
            "laptop joins chat with conflicting peer PQ pin alert",
            |devices| pending(devices[1]).is_some() && has_pin_alert(devices[1]),
        )
        .await;
        // Explicit stability round confirming the pin conflict keeps holding
        // the forwarded acceptance pending.
        passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
        assert_eq!(pending(&laptop), Some(true));

        let alert = laptop
            .client
            .peer_pq_key_alerts()
            .unwrap()
            .into_iter()
            .find(|alert| alert.group_id_hex == Some(chat_hex.clone()))
            .expect("the chat's leaf for bob conflicts with the laptop's pin");
        laptop
            .client
            .confirm_peer_pq_key(&bob_id, alert.observed_pq_key_hash_hex.as_deref())
            .unwrap();
        passes_until(
            &relay,
            &mut [&mut phone, &mut laptop],
            3,
            "laptop confirms forwarded acceptance after pin confirmation",
            |devices| pending(devices[1]) == Some(false),
        )
        .await;
        assert_eq!(pending(&laptop), Some(false));
    })
    .await
}

fn forwarded_invitation_case(laptop_blocks_bob: bool) -> impl std::future::Future<Output = ()> {
    crate::client::boxed(move || async move {
        let (relay, [mut phone]) = alice_devices::<1>().await;
        let (_bob_dir, mut bob, alice, bob_id) = bob_inviting_alice(&relay, &phone).await;
        let mut invite = async |name: &str| create_chat(&mut bob, name, &[&alice]).await;
        let accepted_legacy = invite("accepted, legacy").await;
        let unanswered_legacy = invite("unanswered, legacy").await;
        let accepted_unrecorded = invite("accepted, no decision").await;
        let rebuilt = invite("unanswered, rebuilt").await;
        let unanswered = invite("unanswered").await;
        deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
        phone.client.sync().await.unwrap();
        for chat in [&accepted_legacy, &accepted_unrecorded] {
            phone.client.accept_group_invite(chat).unwrap();
        }
        let founded_legacy = create_chat(&mut phone.client, "chat 0", &[]).await;
        // Copies installed before invitation generations have no admission and
        // so no decision; migration 0170 seeded none. A copy accepted while
        // device groups were off has its admission but no decision.
        let db = account_database(&phone.app);
        for chat in [&founded_legacy, &accepted_legacy, &unanswered_legacy] {
            db.execute(
                "DELETE FROM cgka_invitation_admissions WHERE group_id = ?1",
                [chat.as_slice()],
            )
            .unwrap();
        }
        for chat in [&founded_legacy, &accepted_legacy, &accepted_unrecorded] {
            db.execute(
                "DELETE FROM invitation_decisions WHERE group_id_hex = ?1",
                [hex::encode(chat.as_slice())],
            )
            .unwrap();
        }
        // A row rebuilt after a local deletion is unconfirmed by default and
        // carries no Welcome; that is no acceptance to share.
        db.execute(
            "UPDATE account_groups SET pending_confirmation = 0, welcomer_account_id_hex = NULL,
             via_welcome_message_id_hex = NULL WHERE group_id_hex = ?1",
            [hex::encode(rebuilt.as_slice())],
        )
        .unwrap();
        drop(db);
        let mut phone = reopen(phone).await;

        // The laptop signs in only now, so none of Bob's invitations reached it.
        let mut laptop = another_alice_device(&relay, &phone).await;
        if laptop_blocks_bob {
            laptop
                .app
                .set_user_blocked("alice", &bob_id, true)
                .await
                .unwrap();
        }
        link(&relay, &mut phone, &mut laptop, "Laptop").await;
        // The decision the phone records for `accepted_unrecorded` reaches the
        // laptop ahead of its Welcome, so the copy is never an invitation there.
        let expected_chats = [
            &founded_legacy,
            &accepted_legacy,
            &unanswered_legacy,
            &accepted_unrecorded,
            &rebuilt,
            &unanswered,
        ];
        let mut seen = false;
        for _ in 0..9 {
            passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
            if !seen && let Some(group) = laptop.client.state_group_record(&accepted_unrecorded) {
                seen = true;
                assert_eq!(group.pending_confirmation, laptop_blocks_bob);
            }
            if seen && expected_chats.iter().all(|chat| joined(&laptop, chat)) {
                break;
            }
        }
        // Run one post-join decision pass on `laptop` so even the last joined
        // chat is checked after invitation-decision maintenance runs.
        passes(&relay, &mut [&mut laptop], 1).await;
        assert!(seen);

        let invitation = |chat: &GroupId| {
            let group = laptop
                .client
                .state_group_record(chat)
                .expect("the laptop joined from the phone's sibling Welcome");
            (group.pending_confirmation, group.welcomer_account_id_hex)
        };
        assert!(!invitation(&founded_legacy).0);
        let from_bob = |pending| (pending, Some(bob_id.clone()));
        assert_eq!(invitation(&accepted_legacy), from_bob(laptop_blocks_bob));
        assert_eq!(
            invitation(&accepted_unrecorded),
            from_bob(laptop_blocks_bob)
        );
        assert_eq!(invitation(&unanswered_legacy), from_bob(true));
        assert!(invitation(&rebuilt).0);
        let phone_store = phone.app.account_storage("alice").unwrap();
        let generation = {
            use cgka_traits::storage::GroupStorage as _;
            phone_store
                .invitation_admission(&rebuilt)
                .unwrap()
                .unwrap()
                .generation
        };
        assert_eq!(
            phone_store
                .app_storage()
                .invitation_decision(&hex::encode(rebuilt.as_slice()), &generation)
                .unwrap(),
            None,
            "a rebuilt row records no acceptance"
        );
        assert_eq!(invitation(&unanswered), from_bob(true));
    })
}

/// A chat the phone accepted with device groups off holds no decision. The
/// scan that records its acceptance adds no device to that chat, not even a
/// second new device that would otherwise find the decision stored and get
/// its Welcome before the decision is sent (mdk#3546); a later pass adds
/// both, and both see the chat confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recorded_acceptance_holds_every_new_device_until_it_is_sent() {
    let (relay, [mut phone]) = alice_devices::<1>().await;
    let (_bob_dir, _bob, _, chat) =
        accept_from_bob(&relay, &mut phone, "accepted, no decision").await;
    account_database(&phone.app)
        .execute(
            "DELETE FROM invitation_decisions WHERE group_id_hex = ?1",
            [hex::encode(chat.as_slice())],
        )
        .unwrap();
    // The laptop and tablet sign in only now, so Bob's invitation reached
    // neither.
    let mut laptop = another_alice_device(&relay, &phone).await;
    let mut tablet = another_alice_device(&relay, &phone).await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    link(&relay, &mut phone, &mut tablet, "Tablet").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    hold_key_packages(&relay, &mut phone, &mut tablet).await;
    phone.add_linked_devices_to_chats().await;
    assert_eq!(
        (taken_from(&phone, &laptop), taken_from(&phone, &tablet)),
        (0, 0)
    );

    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop, &mut tablet],
        4,
        "both linked devices join once recorded acceptance is sent",
        |devices| joined(devices[1], &chat) && joined(devices[2], &chat),
    )
    .await;
    for device in [&laptop, &tablet] {
        assert!(
            !device
                .client
                .state_group_record(&chat)
                .expect("added once the acceptance was sent")
                .pending_confirmation
        );
    }
}

/// A device linked soon after another still gets an accepted chat accepted
/// (mdk#3556). Linking the laptop makes the phone and the laptop broadcast,
/// so neither answers the tablet's broadcast request for an hour; the
/// tablet showed the chat as Bob's invitation until then. The roster
/// listing a device no broadcast reached makes one due at once, and the
/// phone adds the tablet only once that broadcast sent the chat's decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_linked_soon_after_another_gets_an_accepted_chat_accepted() {
    let (relay, [mut phone]) = alice_devices::<1>().await;
    let (_bob_dir, _bob, _, chat) = accept_from_bob(&relay, &mut phone, "accepted").await;
    let mut laptop = another_alice_device(&relay, &phone).await;
    let mut tablet = another_alice_device(&relay, &phone).await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let has_broadcast = |device: &Device| {
        device
            .storage()
            .small_state_schedule()
            .unwrap()
            .and_then(|schedule| schedule.last_broadcast)
            .is_some()
    };
    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop],
        6,
        "laptop joins accepted chat and both devices broadcast small state",
        |devices| {
            joined(devices[1], &chat) && has_broadcast(devices[0]) && has_broadcast(devices[1])
        },
    )
    .await;
    assert!(
        !laptop
            .client
            .state_group_record(&chat)
            .expect("the laptop joined from the phone's sibling Welcome")
            .pending_confirmation
    );

    link(&relay, &mut phone, &mut tablet, "Tablet").await;
    let mut seen = false;
    for _ in 0..5 {
        passes(&relay, &mut [&mut phone, &mut laptop, &mut tablet], 1).await;
        if let Some(group) = tablet.client.state_group_record(&chat) {
            seen = true;
            assert!(
                !group.pending_confirmation,
                "the tablet showed an accepted chat as an invitation"
            );
            break;
        }
    }
    assert!(seen, "the tablet joined from the phone's sibling Welcome");
    passes(&relay, &mut [&mut tablet], 1).await;
    assert!(
        !tablet
            .client
            .state_group_record(&chat)
            .expect("the tablet retains its joined chat")
            .pending_confirmation,
        "the tablet keeps the accepted chat confirmed on a subsequent pass"
    );
}

/// An accepted chat's decision still owed to the siblings, as after an
/// update that reached no relay, holds the chat's Add to a new device until
/// it goes out (mdk#3556). Before, the Add went ahead and the Welcome could
/// reach the device ahead of the decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owed_decision_holds_its_chats_add_until_it_goes_out() {
    owed_decision_case(false).await;
}

/// The same hold applies to a gap fill, as by a sibling filling in for an
/// approver that stopped adding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owed_decision_holds_its_chats_gap_fill_until_it_goes_out() {
    owed_decision_case(true).await;
}

async fn owed_decision_case(gap_fill: bool) {
    let (relay, [mut phone]) = alice_devices::<1>().await;
    let (_bob_dir, _bob, _, chat) = accept_from_bob(&relay, &mut phone, "accepted").await;
    let mut laptop = another_alice_device(&relay, &phone).await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    if gap_fill {
        // The link is past the approver's burst, so only gap filling adds.
        account_database(&phone.app)
            .execute(
                "UPDATE device_links SET decided_at = decided_at - ?1",
                [i64::try_from(LINK_CHAT_ADD_SECS).unwrap()],
            )
            .unwrap();
    }
    phone
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .owe_all_small_state_items()
        .unwrap();
    let add = async |phone: &mut Device| {
        if gap_fill {
            phone.fill_sibling_chat_gaps(1).await;
        } else {
            phone.add_linked_devices_to_chats().await;
        }
    };
    add(&mut phone).await;
    assert_eq!(taken_from(&phone, &laptop), 0);

    phone.client.drive_small_state().await;
    add(&mut phone).await;
    assert_eq!(taken_from(&phone, &laptop), 1);
    passes_until(
        &relay,
        &mut [&mut laptop, &mut phone],
        4,
        "laptop joins chat once owed decision goes out",
        |devices| joined(devices[0], &chat),
    )
    .await;
    assert!(
        !laptop
            .client
            .state_group_record(&chat)
            .expect("the laptop joined from the phone's sibling Welcome")
            .pending_confirmation
    );
}

/// A real linked sender rebroadcasts a retained winning choice. It need not
/// have this ordinary chat installed to authenticate its account's choice.
async fn receive_account_choice(
    relay: &ScriptedPushRelayClient,
    source: &mut Device,
    receiver: &mut Device,
    chat: &GroupId,
    version: u64,
    declined: bool,
) {
    use cgka_traits::storage::GroupStorage as _;
    let group = receiver.client.trusted_device_group().unwrap().unwrap();
    let store = receiver.app.account_storage("alice").unwrap();
    let generation = store
        .invitation_admission(chat)
        .unwrap()
        .unwrap()
        .generation;
    let decision = storage_sqlite::InvitationDecision {
        group_id_hex: hex::encode(chat.as_slice()),
        generation,
        version,
        declined,
    };
    let [(content, _)] = <[_; 1]>::try_from(
        crate::small_state::encode_invitation_decision_updates(std::slice::from_ref(&decision)),
    )
    .unwrap();
    assert!(
        boxed(|| source.client.send_device_group_message(
            &group,
            crate::small_state::KIND_SMALL_STATE_UPDATE,
            content,
        ))
        .await
        .unwrap()
    );
    // Direct clients have no worker. Await the real authenticated winner,
    // not a fixed count of convergence passes.
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        loop {
            boxed(|| {
                converge_device_group(&mut source.client, relay, &mut source.cursor, &group, 1)
            })
            .await;
            boxed(|| {
                converge_device_group(&mut receiver.client, relay, &mut receiver.cursor, &group, 1)
            })
            .await;
            if store
                .app_storage()
                .invitation_decision(&decision.group_id_hex, &generation)
                .unwrap()
                .as_ref()
                == Some(&decision)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the authenticated choice reaches the matching installed copy");
}

/// One real external Add admits both linked copies with one generation.
fn invite_account_pending<'a>(
    relay: &'a Arc<ScriptedPushRelayClient>,
    phone: &'a mut Device,
    laptop: &'a mut Device,
    admin: bool,
    relays: Option<Vec<String>>,
) -> impl std::future::Future<Output = (tempfile::TempDir, AppClient, GroupId)> + 'a {
    crate::client::boxed(move || async move {
        let alice = phone.account_id();
        let (dir, app, _) = bob_account(relay);
        remember_test_member_inbox(&app, &alice, "wss://relay.example");
        let mut bob = app.client("bob").await.unwrap();
        let chat = bob
            .create_group_with_options(
                "account departure",
                &[],
                AppCreateGroupOptions {
                    relays,
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let keys = vec![
            published_key_package(&mut phone.client, relay).await,
            published_key_package(&mut laptop.client, relay).await,
        ];
        let effects = bob
            .runtime
            .send(SendIntent::Invite {
                group_id: chat.clone(),
                key_packages: keys,
                initial_admins: if admin {
                    vec![MemberId::new(hex::decode(&alice).unwrap())]
                } else {
                    vec![]
                },
            })
            .await
            .unwrap();
        bob.observe_drained_session_events(&effects).await.unwrap();
        for device in [&mut *phone, &mut *laptop] {
            deliver_new(&mut device.client, relay, &mut device.cursor).await;
            device.client.sync().await.unwrap();
        }
        (dir, bob, chat)
    })
}

async fn invite_account_for_leave(
    relay: &Arc<ScriptedPushRelayClient>,
    phone: &mut Device,
    laptop: &mut Device,
    admin: bool,
    relays: Option<Vec<String>>,
) -> (tempfile::TempDir, AppClient, GroupId) {
    let invitation = invite_account_pending(relay, phone, laptop, admin, relays).await;
    for device in [phone, laptop] {
        device.client.accept_group_invite(&invitation.2).unwrap();
    }
    invitation
}

async fn await_account_departure(
    relay: &ScriptedPushRelayClient,
    phone: &mut Device,
    laptop: &mut Device,
    bob: &mut AppClient,
    chat: &GroupId,
) {
    let mut bob_cursor = 0;
    // A post-quantum demotion and two leaves take about five rounds of
    // several seconds each in a debug build (about 16 s alone); a loaded CI
    // runner needs more than 30 s.
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        loop {
            for device in [&mut *phone, &mut *laptop] {
                deliver_new(&mut device.client, relay, &mut device.cursor).await;
                device.client.run_due_maintenance().await.unwrap();
            }
            deliver_new(bob, relay, &mut bob_cursor).await;
            bob.run_due_maintenance().await.unwrap();
            // Direct clients have no worker to advance scheduled convergence.
            // The worker also wakes a group whose state still owes outbound
            // work after a pass, such as a leave request's next step.
            for client in [&mut phone.client, &mut laptop.client, &mut *bob] {
                let mut groups = client.take_pending_convergence_groups();
                if matches!(
                    client.convergence_schedule_state(chat),
                    Ok(crate::client::ConvergenceScheduleState::PendingOutbound {
                        retry_after_ms: None
                    })
                ) && !groups.contains(chat)
                {
                    groups.push(chat.clone());
                }
                for group in groups {
                    client
                        .advance_convergence_with_projection_progress_and_yield(
                            &group,
                            None,
                            std::future::pending(),
                        )
                        .await
                        .unwrap();
                }
            }
            if phone.client.runtime.group_record(chat).unwrap().removed
                && laptop.client.runtime.group_record(chat).unwrap().removed
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both matching copies must leave through ordinary native work");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_leave_takes_matching_account_copies_out() {
    user_account_leave_case(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_leave_demotes_a_nonlast_admin_account_before_all_copies_leave() {
    user_account_leave_case(true).await;
}

async fn user_account_leave_case(admin: bool) {
    use cgka_traits::storage::GroupStorage as _;
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let (_bob_dir, mut bob, chat) =
        invite_account_for_leave(&relay, &mut phone, &mut laptop, admin, None).await;
    let chat_hex = hex::encode(chat.as_slice());
    let store = phone.app.account_storage("alice").unwrap();
    let admission = store.invitation_admission(&chat).unwrap().unwrap();
    assert_eq!(
        laptop
            .app
            .account_storage("alice")
            .unwrap()
            .invitation_admission(&chat)
            .unwrap()
            .unwrap()
            .generation,
        admission.generation
    );
    let choice_before_publish = if admin {
        // An admin's Leave records the leave and publishes nothing: the engine
        // stages the step-down and then the SelfRemove from that request
        // (mdk#3014), so no failure between them can strand the account
        // demoted.
        let group_messages = || {
            relay
                .published_events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| event.kind == 445)
                .count()
        };
        let before = group_messages();
        phone.client.leave_group(&chat).await.unwrap();
        assert_eq!(group_messages(), before, "nothing departs yet");
        assert!(store.leave_request(&chat).unwrap().is_some());
        assert!(
            phone
                .client
                .runtime
                .admin_pubkeys(&chat)
                .unwrap()
                .iter()
                .any(|admin| admin.as_slice() == phone.client.runtime.self_id().as_slice())
        );
        store
            .app_storage()
            .invitation_decision(&chat_hex, &admission.generation)
            .unwrap()
            .unwrap()
    } else {
        relay.block_next_publish();
        let mut leaving = Box::pin(phone.client.leave_group(&chat));
        tokio::select! {
            result = &mut leaving => panic!("Leave must reach its real departure publication: {result:?}"),
            _ = relay.wait_for_blocked_publish() => {}
        }
        let choice = store
            .app_storage()
            .invitation_decision(&chat_hex, &admission.generation)
            .unwrap()
            .unwrap();
        relay.release_publish();
        leaving.await.unwrap();
        choice
    };
    assert!(
        choice_before_publish.declined,
        "UserLeave must durably record the current generation's decline before its first departure publication"
    );
    assert_eq!(choice_before_publish.version, 2);
    await_account_departure(&relay, &mut phone, &mut laptop, &mut bob, &chat).await;
    let alice = phone.account_id();
    assert!(
        !bob.runtime
            .admin_pubkeys(&chat)
            .unwrap()
            .iter()
            .any(|key| hex::encode(key) == alice)
    );
    for _ in 0..2 {
        passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
        assert!(
            !bob.runtime
                .members(&chat)
                .unwrap()
                .iter()
                .any(|member| hex::encode(member.id.as_slice()) == alice)
        );
        for device in [&phone, &laptop] {
            assert!(device.client.runtime.group_record(&chat).unwrap().removed);
            assert_eq!(
                device
                    .app
                    .group("alice", &chat_hex)
                    .unwrap()
                    .unwrap()
                    .self_membership,
                crate::SelfMembership::Left
            );
        }
    }
}

/// A user's one real delivery acknowledgment admits the whole account Leave,
/// including its admin demotion, rather than being consumed twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_undelivered_commit_ack_admits_an_admin_account_leave() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let (_dir, _bob, chat) = invite_account_for_leave(
        &relay,
        &mut phone,
        &mut laptop,
        true,
        Some(vec![
            "wss://relay-a.example".into(),
            "wss://relay-b.example".into(),
        ]),
    )
    .await;
    phone.client.commit_delivery_gate_grace_secs = 0;
    relay.make_endpoints_unavailable(&["wss://relay-b.example"]);
    phone
        .client
        .update_group_profile(&chat, Some("one relay still owes this"), None)
        .await
        .unwrap();
    let delivery = phone.client.group_commit_delivery(&chat).unwrap().unwrap();
    assert_eq!(
        delivery.owed_relay_urls,
        vec!["wss://relay-b.example".to_owned()]
    );
    assert_eq!(delivery.relay_count, 2);
    let store = phone.app.account_storage("alice").unwrap();
    let generation = store
        .invitation_admission(&chat)
        .unwrap()
        .unwrap()
        .generation;
    let chat_hex = hex::encode(chat.as_slice());
    let choice = store
        .app_storage()
        .invitation_decision(&chat_hex, &generation)
        .unwrap();
    let published = relay.published_event_ids().len();
    assert!(matches!(phone.client.leave_group(&chat).await,
        Err(AppError::GroupCommitUndelivered(ref held)) if held == &chat_hex));
    assert_eq!(
        store
            .app_storage()
            .invitation_decision(&chat_hex, &generation)
            .unwrap(),
        choice
    );
    assert_eq!(relay.published_event_ids().len(), published);
    assert!(store.leave_request(&chat).unwrap().is_none());
    assert!(
        phone
            .client
            .acknowledge_group_commit_undelivered(&chat)
            .unwrap()
    );
    phone
        .client
        .leave_group(&chat)
        .await
        .expect("one public acknowledgment must admit demotion and departure");
    assert!(
        store
            .app_storage()
            .invitation_decision(&chat_hex, &generation)
            .unwrap()
            .unwrap()
            .declined
    );
    assert!(store.leave_request(&chat).unwrap().is_some());
    // The engine stages the step-down from the leave request on the next
    // drain, with no second acknowledgment.
    for group in phone.client.take_pending_convergence_groups() {
        phone
            .client
            .advance_convergence_with_projection_progress_and_yield(
                &group,
                None,
                std::future::pending(),
            )
            .await
            .unwrap();
    }
    let own = phone.client.runtime.self_id();
    assert!(
        !phone
            .client
            .runtime
            .admin_pubkeys(&chat)
            .unwrap()
            .iter()
            .any(|admin| admin.as_slice() == own.as_slice())
    );
}

/// Two leaves of the sole admin account are one admin, not two. Refusal
/// precedes the replicated choice, push removal and any demotion publication.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_admin_account_cannot_leave_from_either_device() {
    use cgka_traits::storage::{GroupStorage as _, LeaveRequestStorage as _};
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let (_dir, mut bob, chat) =
        invite_account_for_leave(&relay, &mut phone, &mut laptop, true, None).await;
    bob.self_demote_admin(&chat).await.unwrap();
    for device in [&mut phone, &mut laptop] {
        deliver_new(&mut device.client, &relay, &mut device.cursor).await;
        device.client.sync().await.unwrap();
    }
    let before_publications = relay.published_event_ids();
    let before_attempts = relay.attempted_event_ids();
    for device in [&mut phone, &mut laptop] {
        let store = device.app.account_storage("alice").unwrap();
        let generation = store
            .invitation_admission(&chat)
            .unwrap()
            .unwrap()
            .generation;
        let chat_hex = hex::encode(chat.as_slice());
        let decision = store
            .app_storage()
            .invitation_decision(&chat_hex, &generation)
            .unwrap();
        let unsent = store.app_storage().unsent_invitation_decisions().unwrap();
        let error = device.client.leave_group(&chat).await.unwrap_err();
        assert!(
            matches!(
                error.as_engine_error(),
                Some(cgka_traits::EngineError::AdminDepletion { .. })
            ),
            "{error}"
        );
        assert_eq!(
            store
                .app_storage()
                .invitation_decision(&chat_hex, &generation)
                .unwrap(),
            decision
        );
        assert_eq!(
            store.app_storage().unsent_invitation_decisions().unwrap(),
            unsent
        );
        assert!(store.leave_request(&chat).unwrap().is_none());
        assert!(
            device
                .app
                .pending_push_registration_removals("alice")
                .unwrap()
                .is_empty()
        );
        assert!(!device.client.runtime.group_record(&chat).unwrap().removed);
        assert_eq!(
            device
                .app
                .group("alice", &chat_hex)
                .unwrap()
                .unwrap()
                .self_membership,
            crate::SelfMembership::Member
        );
    }
    assert_eq!(relay.attempted_event_ids(), before_attempts);
    assert_eq!(relay.published_event_ids(), before_publications);
}

/// A held maximum does not manufacture a new version or block ordinary
/// UserLeave. Sign-out uses its own leaf path and creates no account decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maximum_choice_and_signout_keep_ordinary_leaf_departure() {
    use cgka_traits::storage::{GroupStorage as _, LeaveRequestStorage as _};
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let (_dir, _bob, chat) =
        invite_account_for_leave(&relay, &mut phone, &mut laptop, false, None).await;
    receive_account_choice(
        &relay,
        &mut laptop,
        &mut phone,
        &chat,
        storage_sqlite::MAX_SMALL_STATE_NUMBER,
        false,
    )
    .await;
    let chat_hex = hex::encode(chat.as_slice());
    let laptop_store = laptop.app.account_storage("alice").unwrap();
    let generation = laptop_store
        .invitation_admission(&chat)
        .unwrap()
        .unwrap()
        .generation;
    let laptop_choice = laptop_store
        .app_storage()
        .invitation_decision(&chat_hex, &generation)
        .unwrap();
    let _signing_out = laptop.app.begin_signing_out(&laptop.account_id());
    laptop.client.leave_group_for_sign_out(&chat).await.unwrap();
    assert!(laptop_store.leave_request(&chat).unwrap().is_some());
    assert_eq!(
        laptop_store
            .app_storage()
            .invitation_decision(&chat_hex, &generation)
            .unwrap(),
        laptop_choice
    );
    let store = phone.app.account_storage("alice").unwrap();
    let held = store
        .app_storage()
        .invitation_decision(&chat_hex, &generation)
        .unwrap()
        .unwrap();
    assert!(!held.declined && held.version == storage_sqlite::MAX_SMALL_STATE_NUMBER);
    let unsent = store.app_storage().unsent_invitation_decisions().unwrap();
    phone.client.leave_group(&chat).await.unwrap();
    assert!(store.leave_request(&chat).unwrap().is_some());
    assert_eq!(
        store
            .app_storage()
            .invitation_decision(&chat_hex, &generation)
            .unwrap(),
        Some(held)
    );
    assert_eq!(
        store.app_storage().unsent_invitation_decisions().unwrap(),
        unsent
    );
}

/// A real accepted SelfRemove-bearing Commit is confirmed by the deferred
/// worker's startup drain. Its trusted tag context must already be named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_worker_attributes_an_accepted_sibling_departure() {
    use cgka_traits::storage::{GroupStorage as _, OutboundFanoutStorage as _};
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let (_bob_dir, _bob, chat) =
        invite_account_for_leave(&relay, &mut phone, &mut laptop, false, None).await;
    let slot = laptop.slot();
    let store = phone.app.account_storage("alice").unwrap();
    let mut persisted_groups = store.list_groups().unwrap();
    persisted_groups.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let mut expected_groups = vec![device_group.clone(), chat.clone()];
    expected_groups.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    assert_eq!(persisted_groups, expected_groups);
    assert!(
        persisted_groups.len()
            <= crate::runtime::account_worker::STARTUP_HYDRATION_BATCH_SIZE_FOR_TEST
    );
    let epoch_before = store.get_group(&chat).unwrap().epoch.0;
    let db = account_database(&phone.app);
    db.execute_batch(&format!(
        "CREATE TRIGGER hold_departure_confirmation BEFORE INSERT ON cgka_groups
         WHEN NEW.id = x'{}'
          AND NEW.epoch > {}
          AND EXISTS(SELECT 1 FROM cgka_outbound_fanout WHERE group_id = NEW.id)
         BEGIN SELECT RAISE(FAIL, 'accepted departure confirmation held'); END;",
        hex::encode(chat.as_slice()),
        epoch_before,
    ))
    .unwrap();
    let cursor = relay.published_events.lock().unwrap().len();
    laptop.client.leave_group_for_sign_out(&chat).await.unwrap();
    let proposals: Vec<_> = relay.published_events.lock().unwrap()[cursor..]
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .cloned()
        .collect();
    assert!(
        !proposals.is_empty(),
        "the actual sibling SelfRemove must publish"
    );
    let account_id = phone.account_id();
    let mut held = false;
    for event in proposals {
        let result = phone
            .client
            .ingest_received_delivery(cgka_traits::TransportDelivery {
                account_id: MemberId::new(hex::decode(&account_id).unwrap()),
                group_id_hint: Some(chat.clone()),
                message: event.to_transport_message().unwrap(),
                received_at: cgka_traits::Timestamp(crate::unix_now_seconds()),
                source: cgka_traits::TransportDeliverySource {
                    transport: cgka_traits::transport::TransportSource("nostr".into()),
                    plane: cgka_traits::TransportDeliveryPlane::Group,
                    endpoint: None,
                    subscription_id: None,
                    wire: None,
                },
            })
            .await;
        if let Err(error) = result {
            assert!(
                error
                    .to_string()
                    .contains("accepted departure confirmation held"),
                "{error}"
            );
            held = true;
        }
    }
    if !held {
        tokio::time::timeout(CONVERGENCE_DEADLINE, async {
            loop {
                match phone
                    .client
                    .advance_convergence_with_projection_progress_and_yield(
                        &chat,
                        None,
                        std::future::pending(),
                    )
                    .await
                {
                    Ok(_) => tokio::task::yield_now().await,
                    Err(error) => {
                        assert!(
                            error
                                .to_string()
                                .contains("accepted departure confirmation held"),
                            "{error}"
                        );
                        break;
                    }
                }
            }
        })
        .await
        .expect("the real accepted Commit reaches its fallible confirmation");
    }
    let fanout = store
        .list_outbound_fanouts_for_group(&chat)
        .unwrap()
        .into_iter()
        .find(|fanout| {
            matches!(fanout.mls_state(), cgka_traits::FanoutMlsState::Pending(_))
                && fanout.outcome().accepted_targets > 0
        })
        .expect("actual relay acceptance is durable before failed MLS confirmation");
    assert!(fanout.outcome().accepted_targets >= fanout.request().required_acks.max(1));
    let publication = fanout.message_id().clone();
    assert!(
        !store
            .get_group(&chat)
            .unwrap()
            .self_removed_sibling_slots
            .contains(&slot)
    );
    assert_eq!(phone.client.runtime.device_tag_group(), Some(&device_group));
    db.execute_batch("DROP TRIGGER hold_departure_confirmation")
        .unwrap();
    drop(db);
    drop(store);
    drop(phone.client);
    phone.app.close_storage().unwrap();
    // Reopen the real encrypted account on a new application/worker, not a
    // copied receipt or an engine-only approximation of startup ordering.
    let reopened = MarmotApp::with_relay_and_config(
        phone._dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
    )
    .with_test_relay_client(relay.clone());
    let runtime = MarmotAppRuntime::new(reopened.clone());
    runtime.reconcile_accounts().await.unwrap();
    let reopened_store = reopened.account_storage("alice").unwrap();
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        loop {
            let pending = reopened_store
                .list_outbound_fanouts_for_group(&chat)
                .unwrap()
                .into_iter()
                .any(|fanout| {
                    fanout.message_id() == &publication
                        && matches!(fanout.mls_state(), cgka_traits::FanoutMlsState::Pending(_))
                });
            if !pending {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the real deferred worker confirms its accepted pending publication");
    let recorded = reopened_store
        .get_group(&chat)
        .unwrap()
        .self_removed_sibling_slots
        .contains(&slot);
    // Finish cleanup before the intended before-fix assertion can fail.
    drop(reopened_store);
    runtime.shutdown_and_close().await.unwrap();
    assert!(
        recorded,
        "the first deferred startup drain must retain the authenticated sibling departure"
    );
}

/// A canonical disband can keep a pending Member projection. A later
/// authenticated Accept retains its value but owes no acceptance of that tombstone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delayed_accept_retires_only_its_disbanded_invitation_work() {
    use cgka_traits::storage::{GroupStorage as _, LeaveRequestStorage as _};

    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let (_bob_dir, mut bob, chat) =
        invite_account_pending(&relay, &mut phone, &mut laptop, false, None).await;
    let chat_hex = hex::encode(chat.as_slice());
    let account = phone.app.account_storage("alice").unwrap();
    let generation = account
        .invitation_admission(&chat)
        .unwrap()
        .unwrap()
        .generation;
    assert!(
        phone
            .client
            .state_group_record(&chat)
            .unwrap()
            .pending_confirmation
    );

    bob.disband_group(&chat).await.unwrap();
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        loop {
            let effects = bob.runtime.advance_convergence(&chat).await.unwrap();
            bob.observe_drained_session_events(&effects).await.unwrap();
            deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
            let effects = phone
                .client
                .runtime
                .advance_convergence(&chat)
                .await
                .unwrap();
            phone
                .client
                .observe_drained_session_events(&effects)
                .await
                .unwrap();
            if phone
                .client
                .runtime
                .group_record(&chat)
                .unwrap()
                .disbanded
                .is_some()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the actual external-admin disband canonically settles");
    let native = phone.client.runtime.group_record(&chat).unwrap();
    assert!(native.disbanded.is_some());
    assert!(!native.removed && !native.unrecoverable);
    let saved = phone.app.group("alice", &chat_hex).unwrap().unwrap();
    assert!(saved.disbanded && saved.pending_confirmation);
    assert_eq!(saved.self_membership, crate::SelfMembership::Member);
    assert!(account.leave_request(&chat).unwrap().is_none());
    assert_eq!(
        account
            .invitation_admission(&chat)
            .unwrap()
            .unwrap()
            .generation,
        generation
    );

    receive_account_choice(&relay, &mut laptop, &mut phone, &chat, 1, false).await;
    let storage = account.app_storage();
    let decision = storage
        .invitation_decision(&chat_hex, &generation)
        .unwrap()
        .unwrap();
    assert_eq!(decision.version, 1);
    assert!(!decision.declined);
    assert!(
        storage
            .invitation_decision_work()
            .unwrap()
            .iter()
            .any(|work| work.decision == decision && work.apply_owed && !work.decline_owed)
    );
    let unsent = storage.unsent_invitation_decisions().unwrap();

    phone.client.drive_invitation_decisions().await;
    assert!(
        !storage
            .invitation_decision_work()
            .unwrap()
            .iter()
            .any(|work| work.decision == decision && work.apply_owed),
        "canonical disband ends only this acceptance work"
    );
    assert_eq!(
        storage.invitation_decision(&chat_hex, &generation).unwrap(),
        Some(decision)
    );
    assert_eq!(storage.unsent_invitation_decisions().unwrap(), unsent);
    assert!(account.leave_request(&chat).unwrap().is_none());
    let saved = phone.app.group("alice", &chat_hex).unwrap().unwrap();
    assert!(
        saved.disbanded && saved.pending_confirmation,
        "retiring work does not accept or rewrite the terminal projection"
    );
    phone.client.drive_invitation_decisions().await;
    assert!(
        !storage
            .invitation_decision_work()
            .unwrap()
            .iter()
            .any(|work| work.decision.group_id_hex == chat_hex
                && work.decision.generation == generation
                && work.apply_owed)
    );
}

/// A real native metadata update is newer than the saved chat while its App
/// checkpoint fails. Owed invitation work must not overwrite that queued write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invitation_work_preserves_a_pending_chat_projection() {
    use cgka_traits::storage::{GroupStorage as _, LeaveRequestStorage as _, MessageStorage as _};

    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let alice = phone.account_id();
    let (_bob_dir, bob_app, _) = bob_account(&relay);
    remember_test_member_inbox(&bob_app, &alice, "wss://relay.example");
    let mut bob = bob_app.client("bob").await.unwrap();
    let chat = create_chat(&mut bob, "old invitation profile", &[]).await;
    let key = published_key_package(&mut phone.client, &relay).await;
    let effects = bob
        .runtime
        .send(SendIntent::Invite {
            group_id: chat.clone(),
            key_packages: vec![key],
            initial_admins: vec![MemberId::new(hex::decode(&alice).unwrap())],
        })
        .await
        .unwrap();
    bob.observe_drained_session_events(&effects).await.unwrap();
    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    phone.client.sync().await.unwrap();
    receive_account_choice(&relay, &mut laptop, &mut phone, &chat, 1, true).await;
    let chat_hex = hex::encode(chat.as_slice());
    let store = phone.app.account_storage("alice").unwrap();
    let generation = store
        .invitation_admission(&chat)
        .unwrap()
        .unwrap()
        .generation;
    assert!(store.leave_request(&chat).unwrap().is_none());
    assert!(
        store
            .app_storage()
            .invitation_decision_work()
            .unwrap()
            .iter()
            .any(|work| work.decision.generation == generation && work.decline_owed)
    );
    assert_eq!(
        phone
            .app
            .group("alice", &chat_hex)
            .unwrap()
            .unwrap()
            .profile
            .name,
        "old invitation profile"
    );

    let cursor = relay.published_events.lock().unwrap().len();
    bob.update_group_profile(&chat, Some("new native profile"), None)
        .await
        .unwrap();
    // Bob authors the profile while still admin, then leaves Alice's account
    // as the sole active admin. A received decline owes work but cannot leave.
    bob.self_demote_admin(&chat).await.unwrap();
    // The real application following the Commit also leaves an actual native
    // output acknowledgment pending at this same failed App checkpoint.
    bob.send(&chat, b"checkpoint companion").await.unwrap();
    let deliveries: Vec<_> = relay.published_events.lock().unwrap()[cursor..]
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .cloned()
        .collect();
    assert!(deliveries.len() >= 2);
    let db = account_database(&phone.app);
    db.execute_batch("CREATE TRIGGER reject_pending_profile BEFORE INSERT ON account_state BEGIN SELECT RAISE(FAIL, 'pending profile checkpoint held'); END;").unwrap();
    for event in deliveries {
        let error = phone
            .client
            .ingest_received_delivery(cgka_traits::TransportDelivery {
                account_id: MemberId::new(hex::decode(&alice).unwrap()),
                group_id_hint: Some(chat.clone()),
                message: event.to_transport_message().unwrap(),
                received_at: cgka_traits::Timestamp(crate::unix_now_seconds()),
                source: cgka_traits::TransportDeliverySource {
                    transport: cgka_traits::transport::TransportSource("nostr".into()),
                    plane: cgka_traits::TransportDeliveryPlane::Group,
                    endpoint: None,
                    subscription_id: None,
                    wire: None,
                },
            })
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("pending profile checkpoint held"),
            "{error}"
        );
    }
    assert_eq!(
        phone.client.runtime.group_record(&chat).unwrap().name,
        "new native profile"
    );
    assert_eq!(
        phone.client.state_group_record(&chat).unwrap().profile.name,
        "new native profile"
    );
    assert_eq!(
        phone
            .app
            .group("alice", &chat_hex)
            .unwrap()
            .unwrap()
            .profile
            .name,
        "old invitation profile"
    );
    assert!(
        phone
            .client
            .pending_group_projection_updates
            .contains(&chat_hex)
    );
    assert!(!phone.client.pending_application_event_acks.is_empty());
    assert!(store.list_pending_application_events().unwrap().iter().any(|event| matches!(event, cgka_traits::GroupEvent::MessageReceived { group_id, .. } if group_id == &chat)));
    assert!(phone.client.arm_failed_receive_projection_retry());

    if let Err(error) = phone.client.run_due_maintenance().await {
        assert!(
            error
                .to_string()
                .contains("pending profile checkpoint held"),
            "{error}"
        );
    }
    let retained_profile = phone.client.state_group_record(&chat).unwrap().profile.name;
    assert!(
        phone
            .client
            .pending_group_projection_updates
            .contains(&chat_hex)
    );
    assert!(store.leave_request(&chat).unwrap().is_none());
    assert!(
        store
            .app_storage()
            .invitation_decision_work()
            .unwrap()
            .iter()
            .any(|work| work.decision.generation == generation && work.decline_owed)
    );
    db.execute_batch("DROP TRIGGER reject_pending_profile")
        .unwrap();
    drop(db);
    assert_eq!(
        retained_profile, "new native profile",
        "invitation maintenance must not replace an uncheckpointed native profile with the older saved row"
    );

    phone.client.run_due_maintenance().await.unwrap();
    assert_eq!(
        phone
            .app
            .group("alice", &chat_hex)
            .unwrap()
            .unwrap()
            .profile
            .name,
        "new native profile"
    );
    assert!(
        !phone
            .client
            .pending_group_projection_updates
            .contains(&chat_hex)
    );
    assert!(phone.client.pending_application_event_acks.is_empty());
    assert!(!store.list_pending_application_events().unwrap().iter().any(|event| matches!(event, cgka_traits::GroupEvent::MessageReceived { group_id, .. } if group_id == &chat)));
    assert!(store.leave_request(&chat).unwrap().is_none());
    drop(phone.client);
    phone.client = phone.app.client("alice").await.unwrap();
    assert_eq!(
        phone.client.state_group_record(&chat).unwrap().profile.name,
        "new native profile"
    );

    // A clean client's DB-only archive still needs the saved-row adoption.
    assert!(
        !phone
            .client
            .pending_group_projection_updates
            .contains(&chat_hex)
    );
    assert!(!phone.client.state_group_record(&chat).unwrap().archived);
    phone
        .app
        .set_group_archived("alice", &chat_hex, true)
        .unwrap();
    phone.client.drive_invitation_decisions().await;
    assert!(phone.client.state_group_record(&chat).unwrap().archived);
    assert!(
        phone
            .app
            .group("alice", &chat_hex)
            .unwrap()
            .unwrap()
            .archived
    );
    assert!(store.leave_request(&chat).unwrap().is_none());
}

/// A real pending admin invitation can be declined while ordinary Leave is
/// refused before a native request exists. Both automatic Add paths must hold
/// it; a real sibling's later acceptance wakes only that generation's gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declined_generation_holds_automatic_adds_until_a_later_accept() {
    use cgka_traits::storage::{GroupStorage as _, LeaveRequestStorage as _};
    fn exchange_decision(
        relay: &ScriptedPushRelayClient,
        source: &mut Device,
        receiver: &mut Device,
        group: &GroupId,
        chat: &GroupId,
        expected: ([u8; 32], u64, bool),
    ) -> impl Future<Output = ()> {
        boxed(move || async move {
            let (generation, version, declined) = expected;
            // Direct clients have no worker to advance scheduled convergence.
            // Await the real replicated value, not a fixed number of passes.
            tokio::time::timeout(CONVERGENCE_DEADLINE, async {
                loop {
                    boxed(|| source.client.drive_small_state()).await;
                    boxed(|| {
                        converge_device_group(
                            &mut source.client,
                            relay,
                            &mut source.cursor,
                            group,
                            1,
                        )
                    })
                    .await;
                    boxed(|| {
                        converge_device_group(
                            &mut receiver.client,
                            relay,
                            &mut receiver.cursor,
                            group,
                            1,
                        )
                    })
                    .await;
                    let held = receiver
                        .app
                        .account_storage("alice")
                        .unwrap()
                        .app_storage()
                        .invitation_decision(&hex::encode(chat.as_slice()), &generation)
                        .unwrap();
                    if held.is_some_and(|held| held.version == version && held.declined == declined)
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the authenticated decision reaches its sibling");
        })
    }
    let (relay, [first, second, mut laptop]) = alice_devices::<3>().await;
    let (mut tablet, mut phone) = by_slot(first, second);
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    link(&relay, &mut phone, &mut tablet, "Tablet").await;
    boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    boxed(|| hold_key_packages(&relay, &mut phone, &mut tablet)).await;
    let store = phone.app.account_storage("alice").unwrap();
    let stock = store.app_storage();
    if stock
        .private_key_package_need(&laptop.slot_hex())
        .unwrap()
        .is_some()
        || stock
            .private_key_package_need(&tablet.slot_hex())
            .unwrap()
            .is_some()
    {
        boxed(|| phone.client.sibling_key_package_upkeep(&[])).await;
    }
    let laptop_slot = laptop.slot();
    assert!(held_from(&phone, &laptop) > 0);
    assert!(
        stock
            .private_key_package_need(&laptop.slot_hex())
            .unwrap()
            .is_none()
    );

    // The real external admin selects Phone and Tablet in ONE Add batch;
    // Laptop remains missing. Promoting their account in that Add makes a
    // pending invitation whose ordinary Leave is refused without busy state.
    let (_bob_dir, bob_app, _) = bob_account(&relay);
    let alice = phone.account_id();
    remember_test_member_inbox(&bob_app, &alice, "wss://relay.example");
    let mut bob = boxed(|| bob_app.client("bob")).await.unwrap();
    let mut invitations = Vec::new();
    for name in [
        "direct declined invitation",
        "gap declined invitation",
        "claimed declined invitation",
    ] {
        let chat = create_chat(&mut bob, name, &[]).await;
        let phone_key = published_key_package(&mut phone.client, &relay).await;
        let tablet_key = published_key_package(&mut tablet.client, &relay).await;
        let invite = SendIntent::Invite {
            group_id: chat.clone(),
            key_packages: vec![phone_key, tablet_key],
            initial_admins: vec![MemberId::new(hex::decode(&alice).unwrap())],
        };
        let effects = boxed(|| bob.runtime.send(invite)).await.unwrap();
        boxed(|| bob.observe_drained_session_events(&effects))
            .await
            .unwrap();
        boxed(|| deliver_new(&mut phone.client, &relay, &mut phone.cursor)).await;
        boxed(|| phone.client.sync()).await.unwrap();
        boxed(|| deliver_new(&mut tablet.client, &relay, &mut tablet.cursor)).await;
        boxed(|| tablet.client.sync()).await.unwrap();
        assert!(
            phone
                .client
                .state_group_record(&chat)
                .unwrap()
                .pending_confirmation
        );
        assert!(!joined(&laptop, &chat));
        assert_eq!(
            phone
                .client
                .runtime
                .chat_sibling_add_refusal(&chat)
                .unwrap(),
            None,
            "the pending admin chat otherwise admits same-account Adds"
        );
        bob.self_demote_admin(&chat).await.unwrap();
        boxed(|| deliver_new(&mut phone.client, &relay, &mut phone.cursor)).await;
        boxed(|| deliver_new(&mut tablet.client, &relay, &mut tablet.cursor)).await;
        boxed(|| receive_account_choice(&relay, &mut tablet, &mut phone, &chat, 1, true)).await;
        assert!(store.leave_request(&chat).unwrap().is_none());
        assert!(phone.client.group_quiet(&chat).unwrap());
        invitations.push(chat);
    }
    let [direct, gap, claimed] = <[_; 3]>::try_from(invitations).unwrap();
    // Tablet has not learned the decline yet. Its real authenticated lower
    // claim is advisory and must survive Phone's later semantic hold.
    let claim = format!(
        "{{\"v\":1,\"from\":\"{}\",\"to\":\"{}\",\"chat\":\"{}\"}}",
        tablet.slot_hex(),
        laptop.slot_hex(),
        hex::encode(claimed.as_slice())
    );
    assert!(
        boxed(|| tablet.client.send_device_group_message(&group, 458, claim))
            .await
            .unwrap()
    );
    boxed(|| converge_device_group(&mut tablet.client, &relay, &mut tablet.cursor, &group, 1))
        .await;
    boxed(|| converge_device_group(&mut phone.client, &relay, &mut phone.cursor, &group, 1)).await;
    // The tablet sent its declines without keeping them, so it learns them
    // back from the phone's next small-state broadcast, the daily one here.
    phone
        .client
        .begin_small_state_broadcast_when_due(crate::unix_now_seconds() + 24 * 60 * 60)
        .unwrap();
    for chat in [&direct, &gap, &claimed] {
        let generation = store
            .invitation_admission(chat)
            .unwrap()
            .unwrap()
            .generation;
        exchange_decision(
            &relay,
            &mut phone,
            &mut tablet,
            &group,
            chat,
            (generation, 1, true),
        )
        .await;
    }
    phone.app.set_native_push_enabled("alice", true).unwrap();
    phone
        .app
        .upsert_push_registration(
            "alice",
            crate::PushPlatform::Fcm,
            "phone-token",
            &::nostr::prelude::Keys::generate().public_key().to_hex(),
            Some("wss://relay.example".to_owned()),
        )
        .unwrap();
    phone.client.share_push_registration().await.unwrap();
    let before = relay.published_event_ids().len();
    for _ in 0..2 {
        phone.client.drive_invitation_decisions().await;
        assert_eq!(
            relay.published_event_ids().len(),
            before,
            "an admin's owed decline must not remove and re-share its push token on retry"
        );
        for chat in [&direct, &gap] {
            assert!(store.leave_request(chat).unwrap().is_none());
            let generation = store
                .invitation_admission(chat)
                .unwrap()
                .unwrap()
                .generation;
            assert!(
                stock
                    .invitation_decision(&hex::encode(chat.as_slice()), &generation)
                    .unwrap()
                    .unwrap()
                    .declined
            );
            assert!(
                stock
                    .invitation_decision_work()
                    .unwrap()
                    .iter()
                    .any(|work| { work.decision.generation == generation && work.decline_owed }),
                "a refused native Leave keeps its exact decline work owed"
            );
        }
    }
    let held = held_from(&phone, &laptop);
    let tablet_taken = taken_from(&phone, &tablet);
    let mut selection = Default::default();
    boxed(|| {
        phone
            .client
            .add_linked_devices_to_chats(&[], &mut selection)
    })
    .await;
    let mut selection = Default::default();
    // The direct scan may publish its updated inventory. A subsequent gap
    // pass must publish no claim for either declined chat.
    let before = relay.published_event_ids().len();
    boxed(|| phone.client.fill_sibling_chat_gaps(&[], 10, &mut selection)).await;
    assert_eq!(
        taken_from(&phone, &laptop),
        0,
        "known Decline must not spend private stock on a new automatic Add"
    );
    assert_eq!(leaves_of(&phone, &laptop, &direct, &group), 0);
    assert_eq!(
        relay.published_event_ids().len(),
        before,
        "no new Add or claim on the gap-filling path"
    );
    assert_eq!(held_from(&phone, &laptop), held);
    assert_eq!(taken_from(&phone, &laptop), 0);
    assert_eq!(taken_from(&phone, &tablet), tablet_taken);
    // Exercise final preparation independently of candidate selection: it
    // must still refuse before claiming the exact valid private package.
    let candidate = stock
        .received_private_key_packages_from(&laptop.slot_hex(), crate::unix_now_seconds())
        .unwrap()
        .remove(0);
    boxed(|| {
        phone
            .client
            .add_sibling_to_chat(&direct, &laptop_slot, candidate)
    })
    .await
    .unwrap();
    assert_eq!(
        held_from(&phone, &laptop),
        held,
        "final preparation also holds its allocation"
    );
    assert_eq!(taken_from(&phone, &laptop), 0);
    assert_eq!(relay.published_event_ids().len(), before);

    tablet.client.accept_group_invite(&direct).unwrap();
    let generation = store
        .invitation_admission(&direct)
        .unwrap()
        .unwrap()
        .generation;
    exchange_decision(
        &relay,
        &mut tablet,
        &mut phone,
        &group,
        &direct,
        (generation, 2, false),
    )
    .await;
    // An authenticated retained decision for a DIFFERENT generation does
    // not block the current one. This is negative input, never a native seed.
    let mut unrelated = stock
        .invitation_decision(
            &hex::encode(direct.as_slice()),
            &store
                .invitation_admission(&direct)
                .unwrap()
                .unwrap()
                .generation,
        )
        .unwrap()
        .unwrap();
    assert!(!unrelated.declined, "the genuine higher Accept is current");
    unrelated.generation[0] ^= 1;
    unrelated.version = 9;
    unrelated.declined = true;
    let unrelated_generation = unrelated.generation;
    let [(content, _)] =
        <[_; 1]>::try_from(crate::small_state::encode_invitation_decision_updates(&[
            unrelated,
        ]))
        .unwrap();
    assert!(
        boxed(|| tablet.client.send_device_group_message(
            &group,
            crate::small_state::KIND_SMALL_STATE_UPDATE,
            content
        ))
        .await
        .unwrap()
    );
    exchange_decision(
        &relay,
        &mut tablet,
        &mut phone,
        &group,
        &direct,
        (unrelated_generation, 9, true),
    )
    .await;
    phone.client.drive_invitation_decisions().await;
    assert!(
        phone.client.group_quiet(&direct).unwrap(),
        "acceptance leaves no native Leave or held Commit"
    );
    assert!(
        phone.client.group_quiet(&group).unwrap(),
        "the device group is ready for an automatic Add"
    );
    tablet.client.accept_group_invite(&claimed).unwrap();
    let generation = store
        .invitation_admission(&claimed)
        .unwrap()
        .unwrap()
        .generation;
    exchange_decision(
        &relay,
        &mut tablet,
        &mut phone,
        &group,
        &claimed,
        (generation, 2, false),
    )
    .await;
    phone.client.drive_invitation_decisions().await;
    // The approver's direct flow adds the laptop to the accepted chat
    // despite the unrelated Decline. It leaves the claimed chat to the
    // tablet's live claim (mdk#3537).
    let mut selection = Default::default();
    boxed(|| {
        phone
            .client
            .add_linked_devices_to_chats(&[], &mut selection)
    })
    .await;
    assert_eq!(taken_from(&phone, &laptop), 1);
    assert_eq!(leaves_of(&phone, &laptop, &direct, &group), 1);
    assert_eq!(leaves_of(&phone, &laptop, &claimed, &group), 0);
    assert_eq!(leaves_of(&phone, &laptop, &gap, &group), 0);
    let before = relay.published_event_ids().len();
    let mut selection = Default::default();
    boxed(|| phone.client.fill_sibling_chat_gaps(&[], 10, &mut selection)).await;
    assert_eq!(
        taken_from(&phone, &laptop),
        1,
        "the original live lower claim still holds its gap after decline and accept"
    );
    assert_eq!(
        relay.published_event_ids().len(),
        before,
        "no renewed claim before its original expiry"
    );
    boxed(|| phone.client.sibling_key_package_upkeep(&[])).await;
    let mut selection = Default::default();
    boxed(|| phone.client.fill_sibling_chat_gaps(&[], 10, &mut selection)).await;

    // Both the global eligibility snapshot and the declined chat's due pass
    // were consumed above. Only a winning app decision changes now: no chat
    // epoch, device-group pin, stock hand-off or new claimant wakes this gap.
    let pin = phone.client.runtime.epoch_pin(&group).unwrap();
    let chat_pin = phone.client.runtime.epoch_pin(&gap).unwrap();
    tablet.client.accept_group_invite(&gap).unwrap();
    let generation = store
        .invitation_admission(&gap)
        .unwrap()
        .unwrap()
        .generation;
    exchange_decision(
        &relay,
        &mut tablet,
        &mut phone,
        &group,
        &gap,
        (generation, 2, false),
    )
    .await;
    phone.client.drive_invitation_decisions().await;
    assert_eq!(phone.client.runtime.epoch_pin(&group).unwrap(), pin);
    assert_eq!(phone.client.runtime.epoch_pin(&gap).unwrap(), chat_pin);
    assert!(store.leave_request(&gap).unwrap().is_none());
    let mut selection = Default::default();
    boxed(|| phone.client.fill_sibling_chat_gaps(&[], 10, &mut selection)).await;
    assert_eq!(
        taken_from(&phone, &laptop),
        2,
        "a higher Accept wakes the already permitted gap"
    );
    assert_eq!(leaves_of(&phone, &laptop, &gap, &group), 1);
    assert_eq!(leaves_of(&phone, &laptop, &direct, &group), 1);
    assert_eq!(taken_from(&phone, &tablet), tablet_taken);
    assert!(
        stock
            .private_key_package_need(&tablet.slot_hex())
            .unwrap()
            .is_none()
    );
}

/// The direct post-link burst belongs to the approver. Another sibling, even
/// one in a lower slot, leaves the new device to it while it is active
/// (mdk#3537), and fills the missing chats through the advisory claim flow
/// once the approver has gone quiet; the returning approver adds no
/// duplicate. A chat the laptop holds confirmed but with no decision, as
/// when accepted with device groups off, first gets its acceptance sent,
/// with no claim to hold up the Add that follows (mdk#3546).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_fills_missing_chats_while_the_approver_is_offline() {
    let (relay, [first, second, mut tablet]) = alice_devices::<3>().await;
    let (mut laptop, mut phone) = by_slot(first, second);
    let chats = chats(&mut phone, 2).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    onboard_sibling_to_chats(&relay, &mut phone, &mut laptop, &group, &chats).await;
    assert!(chats.iter().all(|chat| joined(&laptop, chat)));

    link(&relay, &mut phone, &mut tablet, "Tablet").await;
    // Publish the approver's inventory before it goes offline. The laptop
    // can then do every Add and the tablet still recognizes completion.
    passes(&relay, &mut [&mut phone], 1).await;
    hold_key_packages(&relay, &mut laptop, &mut tablet).await;
    laptop.add_linked_devices_to_chats().await;
    assert!(held_from(&laptop, &tablet) > 0);
    assert_eq!(taken_from(&laptop, &tablet), 0);
    assert!(!chats.iter().any(|chat| joined(&tablet, chat)));

    // The phone approved the link just now, so it is active: the laptop
    // neither claims nor spends stock for the tablet.
    let before = relay.published_event_ids().len();
    laptop.fill_sibling_chat_gaps(LINK_CHAT_ADDS_PER_PASS).await;
    assert_eq!(relay.published_event_ids().len(), before);
    assert_eq!(taken_from(&laptop, &tablet), 0);

    account_database(&laptop.app)
        .execute(
            "DELETE FROM invitation_decisions WHERE group_id_hex = ?1",
            [hex::encode(chats[0].as_slice())],
        )
        .unwrap();

    // Two hours on, the phone has not been heard from.
    laptop.client.sibling_chat_gaps.test_approver_clock_ahead =
        crate::client::device_heartbeats::APPROVER_ACTIVE_SECS;
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        while !chats.iter().all(|chat| joined(&tablet, chat)) {
            passes(&relay, &mut [&mut laptop, &mut tablet], 1).await;
            for client in [&mut laptop.client, &mut tablet.client] {
                for group in client.take_pending_convergence_groups() {
                    client
                        .advance_convergence_with_projection_progress_and_yield(
                            &group,
                            None,
                            std::future::pending(),
                        )
                        .await
                        .unwrap();
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the online sibling fills both missing chats");
    // The acceptance the laptop sent first settles that chat. The other's
    // decision reaches the tablet only by a later broadcast (mdk#3556).
    assert!(
        !tablet
            .client
            .state_group_record(&chats[0])
            .unwrap()
            .pending_confirmation
    );
    assert_eq!(
        tablet.op(DeviceLinkOp::Read).await.chat_progress,
        vec![crate::LinkChatProgress {
            slot_id_hex: tablet.slot_hex(),
            on_new_device: true,
            total: 2,
            remaining: 0,
            closed: 0,
        }]
    );
    assert_eq!(taken_from(&laptop, &tablet), chats.len());

    passes_until(
        &relay,
        &mut [&mut phone],
        2,
        "returning approver observes tablet leaves in both chats",
        |devices| {
            chats
                .iter()
                .all(|chat| leaves_of(devices[0], &tablet, chat, &group) == 1)
        },
    )
    .await;
    // Explicit post-convergence stability round across all three devices
    // confirming the returning approver adds no duplicate.
    passes(&relay, &mut [&mut phone, &mut tablet, &mut laptop], 1).await;
    for chat in &chats {
        assert!(joined(&tablet, chat));
        assert_eq!(leaves_of(&phone, &tablet, chat, &group), 1);
    }
    assert_eq!(taken_from(&phone, &tablet), 0);
}

/// mdk#3537: an approver in the lowest slot that comes back to find a
/// higher sibling's live claim on a chat for its new device, before that
/// sibling's Add, leaves the chat to it. The claim arrives with the new
/// device's first commit, before the approver has settled its own link. One
/// maintenance turn adds the device to the unclaimed chat, and neither the
/// direct pass nor the approver's own gap filling spends stock for or adds it
/// in the claimed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_returning_approver_leaves_a_claimed_chat_to_a_higher_sibling() {
    let (relay, [first, second, mut tablet]) = alice_devices::<3>().await;
    let (mut phone, mut laptop) = by_slot(first, second);
    let chats = chats(&mut phone, 2).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    onboard_sibling_to_chats(&relay, &mut phone, &mut laptop, &group, &chats).await;
    assert!(chats.iter().all(|chat| joined(&laptop, chat)));
    // The phone links the tablet, then is away while the tablet joins and
    // makes its first commit, and the laptop claims the first chat.
    let (_, slot) = found_before_welcome(&relay, &mut phone, &mut tablet).await;
    let joined_tablet = tablet.step(&relay).await; // the Welcome, and its first commit
    assert_eq!(joined_tablet.new_device, Some(NewDeviceLinkState::Linked));
    converge_device_group(&mut laptop.client, &relay, &mut laptop.cursor, &group, 4).await;
    let claim = format!(
        "{{\"v\":1,\"from\":\"{}\",\"to\":\"{}\",\"chat\":\"{}\"}}",
        laptop.slot_hex(),
        tablet.slot_hex(),
        hex::encode(chats[0].as_slice())
    );
    assert!(
        laptop
            .client
            .send_device_group_message(&group, 458, claim)
            .await
            .unwrap()
    );
    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Pending,
        "the claim arrived before the phone settled its link"
    );
    let settled = phone.step(&relay).await;
    assert_eq!(
        settled.prompt_for_slot(&slot).unwrap().state,
        DeviceLinkPromptState::Linked
    );
    hold_key_packages(&relay, &mut phone, &mut tablet).await;
    phone.client.run_due_maintenance().await.unwrap();
    assert_eq!(leaves_of(&phone, &tablet, &chats[0], &group), 0);
    assert_eq!(leaves_of(&phone, &tablet, &chats[1], &group), 1);
    assert_eq!(taken_from(&phone, &tablet), 1);
}

/// mdk#3537: the hold covers only chats the approver is in, where its
/// direct pass could add the new device. A sibling adds the new device to
/// a chat the approver never joined while the approver is active.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sibling_fills_a_chat_its_active_approver_is_not_in() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    // Made before the laptop is linked, so no sibling founds it.
    let chat = create_chat(&mut laptop.client, "chat 0", &[]).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    // Keep the phone out of the laptop's chat.
    phone
        .client
        .update_linked_device_settings(&phone.slot_hex(), Some(false), None, None)
        .await
        .unwrap();
    link(&relay, &mut phone, &mut tablet, "Tablet").await;
    // The tablet's linker hands it the account seed before it issues stock
    // (mdk#4174).
    boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
    hold_key_packages(&relay, &mut laptop, &mut tablet).await;
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        while !joined(&tablet, &chat) {
            passes(&relay, &mut [&mut laptop, &mut tablet], 1).await;
            for client in [&mut laptop.client, &mut tablet.client] {
                for group in client.take_pending_convergence_groups() {
                    client
                        .advance_convergence_with_projection_progress_and_yield(
                            &group,
                            None,
                            std::future::pending(),
                        )
                        .await
                        .unwrap();
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the laptop adds the tablet to a chat the phone is not in");
    assert_eq!(leaves_of(&laptop, &phone, &chat, &group), 0);
    assert_eq!(taken_from(&laptop, &tablet), 1);
}

/// A live claim from a lower slot holds just that chat's Add. Another chat
/// still fills through a real private-package Add and sibling Welcome. A
/// leaving claimant neither sends a new claim nor holds the first chat back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lower_sibling_claim_holds_only_its_chat() {
    let (relay, [first, second, mut target]) = alice_devices::<3>().await;
    let (mut low, mut high) = by_slot(first, second);
    let chats = chats(&mut low, 2).await;
    let group = link(&relay, &mut low, &mut high, "Other device").await;
    onboard_sibling_to_chats(&relay, &mut low, &mut high, &group, &chats).await;
    assert!(chats.iter().all(|chat| joined(&high, chat)));
    link(&relay, &mut low, &mut target, "New device").await;
    // The target's linker hands it the account seed before it issues stock
    // (mdk#4174).
    crate::client::boxed(|| low.client.account_pq_seed_upkeep(&[])).await;
    let target_slot = target.slot();
    // This test is about claims between gap fillers, so the holder finds
    // the target's approver quiet rather than leaving it the device
    // (mdk#3537).
    high.client.sibling_chat_gaps.test_approver_clock_ahead =
        crate::client::device_heartbeats::APPROVER_ACTIVE_SECS;
    // Observe the completed link without running this holder's maintenance:
    // it has no private stock yet. Gap filling must request it, then a
    // hand-off must wake the waiting chat even with no membership change.
    crate::client::boxed(|| {
        tokio::time::timeout(CONVERGENCE_DEADLINE, async {
            loop {
                converge_device_group(&mut high.client, &relay, &mut high.cursor, &group, 1).await;
                if high
                    .roster(&group)
                    .devices
                    .get(&target_slot)
                    .is_some_and(|entry| entry.tag_signature_key.is_some())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
    })
    .await
    .expect("the holder observes the target's first tagged Commit");
    assert_eq!(held_from(&high, &target), 0);
    assert!(!chats.iter().any(|chat| joined(&target, chat)));
    lose_gap_opt_out(&relay, &mut high, &mut target, &group).await;
    converge_device_group(&mut low.client, &relay, &mut low.cursor, &group, 8).await;
    let staged = crate::client::boxed(|| hold_gap_edit_recovery(&mut high, &group)).await;
    let content = format!(
        "{{\"v\":1,\"from\":\"{}\",\"to\":\"{}\",\"chat\":\"{}\"}}",
        low.slot_hex(),
        target.slot_hex(),
        hex::encode(chats[0].as_slice())
    );
    assert!(
        crate::client::boxed(|| low.client.send_device_group_message(&group, 458, content))
            .await
            .unwrap()
    );
    // This valid lower claim arrives while local settings recovery is held.
    // It must survive both receipt and ordinary maintenance bookkeeping.
    deliver_new(&mut high.client, &relay, &mut high.cursor).await;
    crate::client::boxed(|| high.client.run_due_maintenance())
        .await
        .unwrap();
    assert!(
        high.roster(&group).devices[&target_slot]
            .settings
            .add_to_all_chats
    );
    crate::client::boxed(|| {
        release_and_cancel_gap_opt_out(&relay, &mut high, &target, &group, staged)
    })
    .await;
    // The target cannot impersonate that lower claimant to hold another
    // chat: authenticating `from` uses the MLS sender's actual device tag.
    let forged = format!(
        "{{\"v\":1,\"from\":\"{}\",\"to\":\"{}\",\"chat\":\"{}\"}}",
        low.slot_hex(),
        target.slot_hex(),
        hex::encode(chats[1].as_slice())
    );
    assert!(
        crate::client::boxed(|| target.client.send_device_group_message(&group, 458, forged))
            .await
            .unwrap()
    );
    crate::client::boxed(|| {
        // About three post-quantum rounds of five seconds each in a debug
        // build; a loaded CI runner needs more than 30 s.
        tokio::time::timeout(CONVERGENCE_DEADLINE, async {
            while !joined(&target, &chats[1]) {
                passes(&relay, &mut [&mut high, &mut target], 1).await;
                for client in [&mut high.client, &mut target.client] {
                    for group in client.take_pending_convergence_groups() {
                        client
                            .advance_convergence_with_projection_progress_and_yield(
                                &group,
                                None,
                                std::future::pending(),
                            )
                            .await
                            .unwrap();
                    }
                }
                tokio::task::yield_now().await;
            }
        })
    })
    .await
    .expect("a claim for the first chat never blocks the second chat");
    assert!(!joined(&target, &chats[0]));
    assert_eq!(taken_from(&high, &target), 1);
    assert_eq!(leaves_of(&high, &target, &chats[0], &group), 0);
    assert_eq!(leaves_of(&high, &target, &chats[1], &group), 1);

    // A claimant that starts leaving no longer holds this chat back. Give
    // it usable stock first so its own no-claim assertion is not vacuous.
    crate::client::boxed(|| hold_key_packages(&relay, &mut low, &mut target)).await;
    // The hand-off can arrive while the claimant still has device-group work.
    crate::client::boxed(|| {
        tokio::time::timeout(CONVERGENCE_DEADLINE, async {
            while !low
                .client
                .runtime
                .device_group_takes_commit(&group, &[])
                .unwrap()
            {
                boxed(|| {
                    converge_device_group(&mut low.client, &relay, &mut low.cursor, &group, 1)
                })
                .await;
                tokio::task::yield_now().await;
            }
        })
    })
    .await
    .expect("the claimant can commit after the private KeyPackage hand-off");
    let low_slot = low.slot();
    let marmot_session::DeviceRosterEdit::Committed(effects) = crate::client::boxed(|| {
        low.client
            .runtime
            .edit_device_roster_entry(&group, &low_slot, &[], |entry| {
                entry.status = cgka_traits::app_components::DeviceStatusV1::Leaving;
            })
    })
    .await
    .unwrap() else {
        panic!("the claimant commits its leaving status")
    };
    crate::client::boxed(|| low.client.observe_drained_session_events(&effects))
        .await
        .unwrap();
    // The forks above withdrew commits, which owe the small state again
    // (mdk#3594). Send it first, so the count below sees only gap filling.
    crate::client::boxed(|| low.client.drive_changed_invitation_decisions()).await;
    let before = relay.published_event_ids().len();
    let stock = held_from(&low, &target);
    assert!(stock > 0);
    low.fill_sibling_chat_gaps(1).await;
    assert_eq!(relay.published_events.lock().unwrap().len(), before);
    assert_eq!(held_from(&low, &target), stock);

    crate::client::boxed(|| {
        tokio::time::timeout(CONVERGENCE_DEADLINE, async {
            while !joined(&target, &chats[0]) {
                converge_device_group(&mut high.client, &relay, &mut high.cursor, &group, 1).await;
                // Run the actual gap/Welcome paths without the separate removal
                // driver: the assertion must hold while the claimant is Leaving,
                // before its ordinary removal could also invalidate the claim.
                high.fill_sibling_chat_gaps(LINK_CHAT_ADDS_PER_PASS).await;
                deliver_new(&mut target.client, &relay, &mut target.cursor).await;
                target.client.join_stashed_sibling_welcomes().await;
                for client in [&mut high.client, &mut target.client] {
                    for group in client.take_pending_convergence_groups() {
                        client
                            .advance_convergence_with_projection_progress_and_yield(
                                &group,
                                None,
                                std::future::pending(),
                            )
                            .await
                            .unwrap();
                    }
                }
                tokio::task::yield_now().await;
            }
        })
    })
    .await
    .expect("a claimant that is leaving no longer suppresses its chat");
    assert_eq!(
        high.roster(&group).devices[&low_slot].status,
        cgka_traits::app_components::DeviceStatusV1::Leaving
    );
    assert_eq!(taken_from(&high, &target), 2);
    assert_eq!(leaves_of(&high, &target, &chats[0], &group), 1);
}

/// A terminally rejected Add rolls back to a quiet chat, but the live own
/// claim still prevents another stock spend. An independent chat progresses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_terminal_gap_add_waits_for_its_existing_claim_before_retrying() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let mut chats = chats(&mut phone, 2).await;
    chats.sort_by(|a, b| a.as_slice().cmp(b.as_slice()));
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    assert_eq!(taken_from(&phone, &laptop), 0);
    assert!(
        chats
            .iter()
            .all(|chat| leaves_of(&phone, &laptop, chat, &group) == 0)
    );

    // Accept the claim, then definitively reject the first chat's Commit.
    // The fixture gates actual publishes; it supplies no retry decision.
    let blocked = relay
        .blocked_publish_count
        .load(std::sync::atomic::Ordering::SeqCst);
    relay.block_next_publishes(2);
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        let mut selection = Default::default();
        tokio::join!(
            phone.client.fill_sibling_chat_gaps(&[], 2, &mut selection),
            async {
                relay.wait_for_blocked_publishes(blocked + 1).await;
                relay.release_publish();
                relay.wait_for_blocked_publishes(blocked + 2).await;
                relay.reject_next_publish();
                relay.release_publish();
            }
        );
    })
    .await
    .expect("the claim and terminally rejected Commit complete");
    assert!(phone.client.group_quiet(&chats[0]).unwrap());
    assert_eq!(leaves_of(&phone, &laptop, &chats[0], &group), 0);
    assert_eq!(leaves_of(&phone, &laptop, &chats[1], &group), 1);
    assert_eq!(taken_from(&phone, &laptop), 2);
    let published = relay.published_event_ids();
    phone.fill_sibling_chat_gaps(2).await;
    assert_eq!(
        relay.published_event_ids(),
        published,
        "no fresh claim or Add"
    );
    assert_eq!(
        taken_from(&phone, &laptop),
        2,
        "no fresh private stock spend"
    );
    lose_gap_opt_out(&relay, &mut phone, &mut laptop, &group).await;
    let staged = hold_gap_edit_recovery(&mut phone, &group).await;
    phone.client.run_due_maintenance().await.unwrap();
    let laptop_slot = laptop.slot();
    assert!(
        phone.roster(&group).devices[&laptop_slot]
            .settings
            .add_to_all_chats
    );
    release_and_cancel_gap_opt_out(&relay, &mut phone, &laptop, &group, staged).await;
    let published = relay.published_event_ids();
    phone.fill_sibling_chat_gaps(2).await;
    assert_eq!(
        relay.published_event_ids().len(),
        published.len(),
        "a transient settings hold keeps the original live claim"
    );
    assert_eq!(
        taken_from(&phone, &laptop),
        2,
        "cancelling the hold cannot spend before the original claim expires"
    );
    assert_eq!(leaves_of(&phone, &laptop, &chats[0], &group), 0);
}

/// An unreadable target row cannot prevent a healthy later sibling from
/// filling the same chat. Both stock and settings readiness fail locally;
/// the approver's direct post-link pass also isolates settings read errors.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_target_state_does_not_starve_another_sibling_in_the_same_chat() {
    for (corrupt_settings, direct) in [(false, false), (true, false), (true, true)] {
        let (relay, [mut phone, first, second]) = alice_devices::<3>().await;
        let (mut first, mut second) = by_slot(first, second);
        let chat = create_chat(&mut phone.client, "chat 0", &[]).await;
        let group = link(&relay, &mut phone, &mut first, "First").await;
        hold_key_packages(&relay, &mut phone, &mut first).await;
        link(&relay, &mut phone, &mut second, "Second").await;
        hold_key_packages(&relay, &mut phone, &mut second).await;
        assert_eq!(leaves_of(&phone, &first, &chat, &group), 0);
        assert_eq!(leaves_of(&phone, &second, &chat, &group), 0);
        if corrupt_settings {
            converge_device_group(&mut phone.client, &relay, &mut phone.cursor, &group, 8).await;
            phone
                .client
                .rename_linked_device(&first.slot_hex(), "Unreadable settings")
                .await
                .unwrap();
            // Corrupt a row written by the real host command, not a synthetic
            // intention that supplies the standing this owner should derive.
            account_database(&phone.app)
                .execute(
                    "UPDATE device_renames SET label = x'00' WHERE slot_id_hex = ?1",
                    [first.slot_hex()],
                )
                .unwrap();
        } else {
            account_database(&phone.app)
                .execute(
                    "UPDATE private_key_packages_received
                 SET not_before = 'unreadable', not_after = 'unreadable'
                 WHERE issuer_slot_hex = ?1",
                    [first.slot_hex()],
                )
                .unwrap();
        }
        if direct {
            let links = phone
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .device_links()
                .unwrap();
            let linked_slots: Vec<_> = links
                .iter()
                .filter(|link| link.group_id_hex == hex::encode(group.as_slice()))
                .map(|link| link.slot_hex.as_str())
                .collect();
            assert_eq!(
                linked_slots,
                vec![first.slot_hex().as_str(), second.slot_hex().as_str()],
                "the unreadable device precedes the healthy device in the direct pass"
            );
            phone.add_linked_devices_to_chats().await;
        } else {
            phone.fill_sibling_chat_gaps(2).await;
        }
        assert_eq!(taken_from(&phone, &first), 0);
        assert_eq!(
            taken_from(&phone, &second),
            1,
            "the healthy target progresses, settings row corrupt: {corrupt_settings}, direct: {direct}"
        );
        assert_eq!(leaves_of(&phone, &second, &chat, &group), 1);
    }
}

/// A settings journal read failure retains only that receiver's debt. The
/// healthy later receiver still receives its actual inline or Blossom history.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreadable_history_target_does_not_starve_another_sibling() {
    use crate::tests::device_group::history_delivery::{local_blossom, send_text, use_blossom};
    use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;
    use cgka_traits::storage::SiblingAddStorage as _;

    for blossom in [false, true] {
        let (relay, [mut phone, first, second]) = alice_devices::<3>().await;
        let (mut first, mut second) = by_slot(first, second);
        if blossom {
            // Only this real HTTP fixture needs the existing dev dial opt-in;
            // reopen so both transports are built with that configuration.
            phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
            second.app.inner_mut().config.allow_loopback_blob_endpoints = true;
            phone = crate::client::boxed(|| reopen(phone)).await;
            second = crate::client::boxed(|| reopen(second)).await;
        }
        let chat = create_chat(&mut phone.client, "chat 0", &[]).await;
        let server = blossom.then(local_blossom);
        if let Some(server) = &server {
            crate::client::boxed(|| {
                use_blossom(
                    &mut phone.client,
                    &chat,
                    BLOSSOM_LOCATOR_KIND_V1,
                    &server.url,
                )
            })
            .await;
        }
        let content = if blossom {
            "history".repeat(20_000)
        } else {
            "before either sibling".to_owned()
        };
        let message = send_text(&mut phone.client, &chat, &content).await;
        let group = link(&relay, &mut phone, &mut first, "First").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut first)).await;
        link(&relay, &mut phone, &mut second, "Second").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut second)).await;
        phone.fill_sibling_chat_gaps(2).await;
        for receiver in [&first, &second] {
            assert_eq!(leaves_of(&phone, receiver, &chat, &group), 1);
        }
        let account = phone.app.account_storage("alice").unwrap();
        let storage = account.app_storage();
        let adds = account.sibling_adds().unwrap();
        assert_eq!(
            adds.len(),
            2,
            "real confirmed Adds owe both receivers history"
        );
        assert!(adds.iter().all(|add| add.group_id == chat));
        if blossom {
            crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
            let due = storage
                .due_blossom_history_deliveries(u64::MAX / 2)
                .unwrap();
            assert_eq!(due.len(), 2, "both real histories exceed the inline limit");
            assert_eq!(due[0].receiver_slot_hex, first.slot_hex());
        }
        converge_device_group(&mut phone.client, &relay, &mut phone.cursor, &group, 8).await;
        crate::client::boxed(|| async {
            phone
                .client
                .rename_linked_device(&first.slot_hex(), "Unreadable history settings")
                .await
        })
        .await
        .unwrap();
        assert_eq!(
            account_database(&phone.app)
                .execute(
                    "UPDATE device_renames SET label = x'00' WHERE slot_id_hex = ?1",
                    [first.slot_hex()],
                )
                .unwrap(),
            1,
            "fault a journal row produced by the actual host edit"
        );
        if blossom {
            let before = storage.unsent_history_deliveries().unwrap();
            let bad = before
                .iter()
                .find(|owed| owed.receiver_slot_hex == first.slot_hex())
                .unwrap();
            let upload = phone
                .client
                .prepare_history_upload()
                .unwrap()
                .expect("the healthy later history is prepared");
            let after = storage.unsent_history_deliveries().unwrap();
            let deferred = after
                .iter()
                .find(|owed| owed.receiver_slot_hex == first.slot_hex())
                .unwrap();
            assert_eq!(
                deferred.owed_at, bad.owed_at,
                "backoff does not renew retention"
            );
            assert_eq!(deferred.blossom_attempts, bad.blossom_attempts + 1);
            assert!(deferred.blossom_due_at > bad.blossom_due_at);
            let outcome = crate::client::boxed(|| upload.run()).await;
            assert!(crate::client::boxed(|| phone.client.finish_history_upload(outcome)).await);
        } else {
            crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
        }
        let remaining = storage.unsent_history_deliveries().unwrap();
        assert_eq!(
            remaining.len(),
            1,
            "only the unreadable receiver stays owed, Blossom: {blossom}"
        );
        assert_eq!(remaining[0].receiver_slot_hex, first.slot_hex());
        assert_eq!(
            remaining[0].owed_at,
            adds.iter()
                .find(|add| hex::encode(add.slot) == first.slot_hex())
                .unwrap()
                .added_at
        );
        deliver_new(&mut second.client, &relay, &mut second.cursor).await;
        crate::client::boxed(|| second.client.join_stashed_sibling_welcomes()).await;
        assert!(
            joined(&second, &chat),
            "the receiver joins its actual sibling Welcome"
        );
        crate::client::boxed(|| second.client.drive_history_deliveries()).await;
        if blossom {
            crate::client::boxed(|| second.client.drive_history_blobs()).await;
        }
        let imported = second
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .timeline_message(&hex::encode(chat.as_slice()), &message)
            .unwrap()
            .expect("the healthy sibling imports the actual history");
        assert_eq!(imported.plaintext, content);
        assert_eq!(
            second
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .app_event_import_source(&hex::encode(chat.as_slice()), &message)
                .unwrap(),
            Some(phone.slot()),
            "the message came from the history delivery, not ordinary relay backlog"
        );
    }
}

/// A successful send call may retain an unconfirmed Commit. The next
/// sibling must not publish a claim for this already-busy chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_gap_add_does_not_claim_the_next_sibling() {
    let (relay, [mut phone, first, second]) = alice_devices::<3>().await;
    let (mut first, mut second) = by_slot(first, second);
    let chat = create_chat(&mut phone.client, "chat 0", &[]).await;
    let group = link(&relay, &mut phone, &mut first, "First").await;
    hold_key_packages(&relay, &mut phone, &mut first).await;
    link(&relay, &mut phone, &mut second, "Second").await;
    hold_key_packages(&relay, &mut phone, &mut second).await;
    assert_eq!(leaves_of(&phone, &first, &chat, &group), 0);
    assert_eq!(leaves_of(&phone, &second, &chat, &group), 0);
    assert!(phone.client.group_quiet(&chat).unwrap());
    let before = relay.published_event_ids().len();
    let blocked = relay
        .blocked_publish_count
        .load(std::sync::atomic::Ordering::SeqCst);
    relay.block_next_publishes(2);
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        let mut selection = Default::default();
        tokio::join!(
            phone.client.fill_sibling_chat_gaps(&[], 2, &mut selection),
            async {
                relay.wait_for_blocked_publishes(blocked + 1).await;
                relay.release_publish();
                relay.wait_for_blocked_publishes(blocked + 2).await;
                relay.zero_ack_next_publish();
                relay.release_publish();
            }
        );
    })
    .await
    .expect("the claim is accepted but the Commit is unconfirmed");
    assert!(!phone.client.group_quiet(&chat).unwrap());
    assert_eq!(taken_from(&phone, &first), 1);
    assert_eq!(taken_from(&phone, &second), 0);
    assert_eq!(
        relay.published_event_ids().len(),
        before + 1,
        "only the first sibling's claim was published"
    );
}

/// Recovering a quarantined chat wakes its missing-membership work without
/// a device-group or chat epoch change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovering_a_quarantined_chat_wakes_gap_filling() {
    use cgka_traits::storage::GroupStorage;

    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat = create_chat(&mut phone.client, "chat 0", &[]).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    let storage = phone.app.account_storage("alice").unwrap();
    let original = storage.get_group(&chat).unwrap();
    let mut damaged = original.clone();
    damaged.protocol_profile = cgka_traits::group::ProtocolProfile::Legacy;
    storage.put_group(&damaged).unwrap();
    let mut phone = reopen(phone).await;
    assert_eq!(phone.client.quarantined_groups().len(), 1);
    assert_eq!(taken_from(&phone, &laptop), 0);
    phone.add_linked_devices_to_chats().await;
    let progress = laptop.step(&relay).await.chat_progress;
    assert_eq!(progress.len(), 1);
    assert_eq!((progress[0].total, progress[0].remaining), (0, 0));

    let pin = phone.client.runtime.epoch_pin(&group).unwrap();
    phone.fill_sibling_chat_gaps(1).await;
    assert_eq!(taken_from(&phone, &laptop), 0);

    storage.put_group(&original).unwrap();
    assert!(phone.client.retry_hydrate_quarantined_group(&chat).unwrap());
    phone.client.drain_pending_session_events().await.unwrap();
    assert_eq!(phone.client.runtime.epoch_pin(&group).unwrap(), pin);
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);
    phone.fill_sibling_chat_gaps(1).await;
    assert_eq!(taken_from(&phone, &laptop), 1);
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 1);
    phone.add_linked_devices_to_chats().await;
    let mut progress = Vec::new();
    for _ in 0..2 {
        passes(&relay, &mut [&mut laptop], 1).await;
        progress = laptop.op(DeviceLinkOp::Read).await.chat_progress;
        if joined(&laptop, &chat)
            && progress.len() == 1
            && (progress[0].total, progress[0].remaining) == (1, 0)
        {
            break;
        }
    }
    assert_eq!(progress.len(), 1);
    assert_eq!((progress[0].total, progress[0].remaining), (1, 0));
}

/// With "add to all my chats" off, the new device is added to no chat,
/// though the phone holds its KeyPackages.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_device_without_add_to_all_my_chats_is_added_to_none() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chats = chats(&mut phone, 2).await;
    link_without_old_chats(&relay, &mut phone, &mut laptop, "Laptop").await;
    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop],
        3,
        "phone holds laptop KeyPackages with old-chats off",
        |devices| held_from(devices[0], devices[1]) > 0,
    )
    .await;
    // Explicit post-stock pass proving add_to_all_chats=false adds no chat.
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;

    assert!(held_from(&phone, &laptop) > 0);
    assert!(phone.op(DeviceLinkOp::Read).await.chat_progress.is_empty());
    assert!(laptop.op(DeviceLinkOp::Read).await.chat_progress.is_empty());
    assert_eq!(taken_from(&phone, &laptop), 0);
    assert!(!chats.iter().any(|chat| joined(&laptop, chat)));
}

/// A device the phone's user decided to remove gets no Add from the phone
/// while that removal waits to commit, though its link is made and the
/// phone holds its KeyPackages.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_being_removed_is_added_to_no_chat() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat = create_chat(&mut phone.client, "chat", &[]).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    phone
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .record_device_removal(
            &hex::encode(group.as_slice()),
            &laptop.slot_hex(),
            crate::unix_now_seconds(),
        )
        .unwrap();

    let founded = create_chat(&mut phone.client, "new while removing", &[]).await;
    assert_eq!(leaves_of(&phone, &laptop, &founded, &group), 0);
    phone.add_linked_devices_to_chats().await;
    assert_eq!(taken_from(&phone, &laptop), 0);
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);
}

/// A removal another device decided, which the phone applied and saw branch
/// selection drop with no maintenance pass between, stops the phone adding
/// the device, and still does after a restart: a roster state the phone
/// applied held the laptop's slot as `removed`. The roster lists the laptop
/// again, its link is made and the phone holds its KeyPackages.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_a_dropped_removal_held_as_removed_is_added_to_no_chat() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat = create_chat(&mut phone.client, "chat", &[]).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    drop_a_removal_decided_elsewhere(&relay, &mut phone, &mut laptop, &group, false).await;
    let mut phone = reopen(phone).await;

    let founded = create_chat(&mut phone.client, "new after dropped removal", &[]).await;
    assert_eq!(leaves_of(&phone, &laptop, &founded, &group), 0);
    phone.add_linked_devices_to_chats().await;
    assert_eq!(taken_from(&phone, &laptop), 0);
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);
}

/// The phone runs a maintenance pass after applying a removal another device
/// decided, which branch selection then drops. Asked for KeyPackages only
/// after the drop, the again-listed laptop hands the phone some, and the
/// phone still adds it to no chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_answers_after_its_removal_is_dropped_is_added_to_no_chat() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat = create_chat(&mut phone.client, "chat", &[]).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    // The laptop takes the account seed before the removal forks the device
    // group: a seed sent on the dropped branch repeats only an hour later.
    boxed(|| phone.client.account_pq_seed_upkeep(&[])).await;
    laptop.step(&relay).await;
    drop_a_removal_decided_elsewhere(&relay, &mut phone, &mut laptop, &group, true).await;
    assert_eq!(held_from(&phone, &laptop), 0);
    // Explicitly ask the again-listed laptop for KeyPackages after the drop,
    // exercising the post-drop request path named by this test.
    phone.client.sibling_key_package_upkeep(&[]).await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;

    phone.add_linked_devices_to_chats().await;
    assert_eq!(taken_from(&phone, &laptop), 0);
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);
}

/// A deeper branch from the tablet keeps the laptop's Add but drops the
/// laptop's first commit, after the phone saved the link as linked and took
/// the laptop's KeyPackages. The saved outcome and the roster key from the
/// Add both survive, but the selected tree shows the link not made, so the
/// phone adds the laptop to no chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_whose_first_commit_a_branch_drops_is_added_to_no_chat() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let group = link(&relay, &mut phone, &mut tablet, "Tablet").await;
    hold_key_packages(&relay, &mut phone, &mut tablet).await;
    let chat = create_chat(&mut phone.client, "chat", &[]).await;
    let (_, slot_hex) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    deliver_new(&mut tablet.client, &relay, &mut tablet.cursor).await;
    let slot: [u8; 32] = hex::decode(&slot_hex).unwrap().try_into().unwrap();
    assert!(tablet.roster(&group).devices.contains_key(&slot));
    laptop.step(&relay).await; // the Welcome, and its first commit
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    phone.op(DeviceLinkOp::Read).await;
    assert_eq!(
        link_record(&phone, &group, &slot_hex).outcome,
        DeviceLinkOutcome::Linked
    );

    let epoch = |device: &Device| device.client.runtime.group_record(&group).unwrap().epoch;
    let phone_epoch = epoch(&phone);
    let mut renames = 0;
    while epoch(&tablet) <= phone_epoch {
        renames += 1;
        let tablet_slot = tablet.slot_hex();
        tablet
            .client
            .rename_linked_device(&tablet_slot, &format!("Tablet {renames}"))
            .await
            .unwrap();
    }
    converge_device_group(&mut phone.client, &relay, &mut phone.cursor, &group, 8).await;
    // The renames changed the roster its last small state was made for.
    phone.client.drive_small_state().await;
    let roster = phone.roster(&group);
    assert_eq!(
        roster.devices[&slot].tag_signature_key,
        Some(crate::tests::own_signature_key_in(&laptop.client, &group)),
        "the selected branch keeps the laptop's Add"
    );
    assert!(
        !phone
            .client
            .runtime
            .made_device_links(&group, &roster)
            .unwrap()
            .contains(&slot),
        "the selected branch drops the laptop's first commit"
    );
    assert_eq!(
        link_record(&phone, &group, &slot_hex).outcome,
        DeviceLinkOutcome::Linked
    );

    let before = taken_from(&phone, &laptop);
    phone.add_linked_devices_to_chats().await;
    assert_eq!(taken_from(&phone, &laptop), before);
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);
}

/// A chat whose relays a sibling Welcome cannot carry, or that does not
/// require account-devices, takes no same-account Add: the phone lists each
/// with its reason, never takes a KeyPackage for one, adds the laptop to its
/// other chat, and tells the laptop how many stayed behind, leaving out one
/// that already holds it (mdk#3858).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chats_closed_to_linked_devices_are_listed_and_take_no_key_package() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let open = create_chat(&mut phone.client, "open", &[]).await;
    // One relay named twice, spelled two ways.
    let closed = closed_chat(&mut phone, "closed").await;
    let (_bob_dir, legacy) =
        found_chat_without_account_devices(&mut phone.client, &relay, Vec::new()).await;
    assert!(
        phone
            .client
            .chats_closed_to_linked_devices()
            .unwrap()
            .is_empty()
    );
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let mut expected = vec![
        ChatClosedToLinkedDevices {
            group_id_hex: hex::encode(closed.as_slice()),
            reason: ChatClosedToLinkedDevicesReason::ChatRelays,
            activation: AppAccountDevicesActivation::AlreadyEnabled,
        },
        ChatClosedToLinkedDevices {
            group_id_hex: hex::encode(legacy.as_slice()),
            reason: ChatClosedToLinkedDevicesReason::AccountDevicesOff,
            // Bob's device does not support it yet.
            activation: AppAccountDevicesActivation::MembersNeedUpdate,
        },
    ];
    expected.sort_by(|a, b| a.group_id_hex.cmp(&b.group_id_hex));
    let listed = |phone: &mut Device| {
        let mut listed = phone.client.chats_closed_to_linked_devices().unwrap();
        listed.sort_by(|a, b| a.group_id_hex.cmp(&b.group_id_hex));
        listed
    };
    assert_eq!(listed(&mut phone), expected);
    let counts = |p: &LinkChatProgress| (p.total, p.remaining, p.closed);
    let mut converged = false;
    for _ in 0..4 {
        passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
        if joined(&laptop, &open) {
            let laptop_progress = laptop.op(DeviceLinkOp::Read).await.chat_progress;
            let phone_progress = phone.op(DeviceLinkOp::Read).await.chat_progress;
            if laptop_progress.len() == 1
                && phone_progress.len() == 1
                && counts(&laptop_progress[0]) == (1, 0, 2)
                && counts(&phone_progress[0]) == (1, 0, 2)
            {
                converged = true;
                break;
            }
        }
    }
    assert!(
        converged,
        "laptop joins open chat and receives closed-chat inventory"
    );
    // Explicit post-convergence stability round confirming closed chats take
    // no KeyPackage on subsequent passes.
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;

    let progress = laptop.op(DeviceLinkOp::Read).await.chat_progress;
    assert_eq!(progress.len(), 1);
    assert_eq!(counts(&progress[0]), (1, 0, 2));
    let progress = phone.op(DeviceLinkOp::Read).await.chat_progress;
    assert_eq!(progress.len(), 1);
    assert_eq!(counts(&progress[0]), (1, 0, 2));
    assert!(joined(&laptop, &open));
    assert!(!joined(&laptop, &closed));
    assert!(!joined(&laptop, &legacy));
    assert_eq!(leaves_of(&phone, &laptop, &closed, &group), 0);
    assert_eq!(taken_from(&phone, &laptop), 1);
    assert_eq!(listed(&mut phone), expected);

    // A chat without account-devices that the laptop's own KeyPackage took
    // it into is closed too, but nothing stayed behind there: the laptop's
    // count leaves it out. Bob's legacy KeyPackage is classical, so the
    // laptop's must be too.
    let key_package = crate::tests::canonical_membership::published_primary_key_package(
        &mut laptop.client,
        &relay,
    )
    .await;
    let (_carol_dir, holding) =
        found_chat_without_account_devices(&mut phone.client, &relay, vec![key_package]).await;
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    laptop.client.sync().await.unwrap();
    laptop.client.accept_group_invite(&holding).unwrap();
    assert!(
        listed(&mut phone)
            .iter()
            .any(|chat| chat.group_id_hex == hex::encode(holding.as_slice()))
    );
    passes(&relay, &mut [&mut phone, &mut laptop], 2).await;
    let progress = laptop.op(DeviceLinkOp::Read).await.chat_progress;
    assert_eq!(counts(&progress[0]), (1, 0, 2));
}

/// A chat the laptop was invited to before its link already holds it: the
/// phone adds it there again to no chat, only to the chat it made alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chat_that_already_holds_the_new_device_gets_no_add() {
    already_holds_case(false).await;
}

/// The same for a classical chat, as one from before an upgrade, while the
/// device group is post-quantum: the laptop's leaf there is signed with its
/// classical key, not the key it tags with, so only that key, from its
/// handed-over private KeyPackages, shows it already there. Without it the
/// phone keeps adding it, each try spending a KeyPackage and failing on the
/// duplicate key, and the link's chat Adds never finish (mdk#3973).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_classical_chat_that_already_holds_the_new_device_gets_no_add() {
    already_holds_case(true).await;
}

async fn already_holds_case(classical_inviter: bool) {
    let (relay, [mut phone, mut laptop]) = alice_devices_sharing_key::<2>().await;
    let alice_id = phone.account_id();
    let bob_dir = tempfile::tempdir().unwrap();
    AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let mut bob_config = MarmotAppConfig::white_noise()
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
        .with_device_groups(true);
    if classical_inviter {
        bob_config = bob_config.with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID]);
    }
    let bob_app =
        MarmotApp::with_relay_and_config(bob_dir.path(), "wss://relay.example", bob_config)
            .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&bob_app, &alice_id, "wss://relay.example");
    let mut bob = bob_app.client("bob").await.unwrap();
    let invited = create_chat(&mut bob, "invited", &[&alice_id]).await;
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
    for device in [&mut phone, &mut laptop] {
        device.client.accept_group_invite(&invited).unwrap();
    }
    let alone = create_chat(&mut phone.client, "alone", &[]).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    assert_eq!(leaves_of(&phone, &laptop, &invited, &group), 1);
    let mut settled = false;
    for _ in 0..3 {
        passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
        if joined(&laptop, &alone)
            && phone
                .op(DeviceLinkOp::Read)
                .await
                .chat_progress
                .iter()
                .all(|chats| chats.remaining == 0)
        {
            settled = true;
            break;
        }
    }
    assert!(
        settled,
        "laptop joins standalone chat with zero remaining adds"
    );
    // Explicit post-convergence stability round confirming the already-held
    // chat takes no duplicate Add or KeyPackage.
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;

    assert!(joined(&laptop, &alone));
    assert_eq!(
        phone.client.runtime.group_ciphersuite_id(&invited).unwrap()
            == cgka_traits::DEFAULT_CIPHERSUITE_ID,
        classical_inviter
    );
    assert_eq!(leaves_of(&phone, &laptop, &invited, &group), 1);
    assert_eq!(
        taken_from(&phone, &laptop),
        1,
        "only the chat made alone took one"
    );
    let progress = phone.op(DeviceLinkOp::Read).await.chat_progress;
    assert!(
        progress.iter().all(|chats| chats.remaining == 0),
        "no chat Add stays owed: {progress:?}"
    );
}

/// The phone adds the new device to its chats for a week after the link is
/// made; gap filling covers a link older than that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gap_filling_covers_a_link_older_than_the_approvers_burst() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat = create_chat(&mut phone.client, "chat 0", &[]).await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let week = i64::try_from(LINK_CHAT_ADD_SECS).unwrap();
    account_database(&phone.app)
        .execute(
            "UPDATE device_links SET decided_at = decided_at - ?1",
            [week],
        )
        .unwrap();
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    assert_eq!(phone.add_linked_devices_to_chats().await, 0);
    assert!(held_from(&phone, &laptop) > 0);
    assert_eq!(taken_from(&phone, &laptop), 0);
    assert!(!joined(&laptop, &chat));

    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop],
        3,
        "gap filling adds laptop to chat",
        |devices| joined(devices[1], &chat),
    )
    .await;
    // Explicit post-join stability round confirming gap filling does not spend
    // another KeyPackage once the laptop is already in the chat.
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
    assert!(joined(&laptop, &chat));
    assert_eq!(taken_from(&phone, &laptop), 1);
}

/// Both automatic Add paths leave private stock untouched while a local
/// opt-out still needs replay. Once the user enables the settled setting,
/// either path can proceed; retaining the applied edit never blocks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_adds_wait_for_a_lost_local_old_chat_toggle() {
    for resume_with_gap in [false, true] {
        let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
        let chat = create_chat(&mut phone.client, "chat 0", &[]).await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        hold_key_packages(&relay, &mut phone, &mut laptop).await;
        for device in [&mut phone, &mut laptop] {
            converge_device_group(&mut device.client, &relay, &mut device.cursor, &group, 8).await;
        }
        let (slot_hex, slot) =
            fork_opt_out(&mut phone, &mut laptop, &group, ["fork-a", "fork-b"]).await;
        for device in [&mut phone, &mut laptop] {
            converge_device_group(&mut device.client, &relay, &mut device.cursor, &group, 8).await;
        }
        assert!(
            phone.roster(&group).devices[&slot]
                .settings
                .add_to_all_chats,
            "the opt-out lost to the longer non-user branch"
        );
        assert!(held_from(&phone, &laptop) > 0);
        assert_eq!(phone.add_linked_devices_to_chats().await, 0);
        phone.fill_sibling_chat_gaps(1).await;
        assert_eq!(
            taken_from(&phone, &laptop),
            0,
            "neither path spends stock for a pending opt-out"
        );
        assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);

        phone.client.try_device_rename_upkeep().await.unwrap();
        for device in [&mut phone, &mut laptop] {
            converge_device_group(&mut device.client, &relay, &mut device.cursor, &group, 8).await;
        }
        assert!(
            !phone.roster(&group).devices[&slot]
                .settings
                .add_to_all_chats
        );
        phone
            .client
            .update_linked_device_settings(&slot_hex, Some(true), None, None)
            .await
            .unwrap();
        if resume_with_gap {
            account_database(&phone.app)
                .execute(
                    "UPDATE device_links SET decided_at = decided_at - ?1",
                    [i64::try_from(LINK_CHAT_ADD_SECS).unwrap()],
                )
                .unwrap();
            assert_eq!(phone.add_linked_devices_to_chats().await, 0);
            phone.fill_sibling_chat_gaps(1).await;
        } else {
            assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        }
        assert_eq!(taken_from(&phone, &laptop), 1);
        assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 1);
    }
}

/// Cancelling a pending opt-out changes only local intention state. With a
/// second eligible sibling keeping sender readiness true, the effective target
/// set must wake the missing sibling even though the DG pin never changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_a_lost_toggle_wakes_gap_targets_without_a_roster_change() {
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices::<3>().await;
    let chat = create_chat(&mut phone.client, "chat 0", &[]).await;
    let group = link(&relay, &mut phone, &mut tablet, "Tablet").await;
    onboard_sibling_to_chats(
        &relay,
        &mut phone,
        &mut tablet,
        &group,
        std::slice::from_ref(&chat),
    )
    .await;
    assert!(joined(&tablet, &chat));
    assert_eq!(leaves_of(&phone, &tablet, &chat, &group), 1);
    assert_eq!(link(&relay, &mut phone, &mut laptop, "Laptop").await, group);
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    for device in [&mut phone, &mut laptop] {
        converge_device_group(&mut device.client, &relay, &mut device.cursor, &group, 8).await;
    }
    let (slot_hex, slot) =
        fork_opt_out(&mut phone, &mut laptop, &group, ["fork-a", "fork-b"]).await;
    for device in [&mut phone, &mut laptop] {
        converge_device_group(&mut device.client, &relay, &mut device.cursor, &group, 8).await;
    }
    assert!(
        phone.roster(&group).devices[&slot]
            .settings
            .add_to_all_chats
    );
    assert!(held_from(&phone, &laptop) > 0);
    let pin = phone.client.runtime.epoch_pin(&group).unwrap();
    let tablet_taken = taken_from(&phone, &tablet);
    phone.fill_sibling_chat_gaps(1).await;
    let published = relay.published_event_ids();
    phone.fill_sibling_chat_gaps(1).await;
    assert_eq!(
        relay.published_event_ids(),
        published,
        "pending work starts no claim or Add"
    );
    assert_eq!(taken_from(&phone, &laptop), 0);
    assert_eq!(taken_from(&phone, &tablet), tablet_taken);
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);

    // This covered no-op cancels the lost disable before recovery can replay
    // it. The other eligible target and claimant set remain exactly the same.
    phone
        .client
        .update_linked_device_settings(&slot_hex, Some(true), None, None)
        .await
        .unwrap();
    assert_eq!(phone.client.runtime.epoch_pin(&group).unwrap(), pin);
    phone.fill_sibling_chat_gaps(1).await;
    assert_eq!(
        taken_from(&phone, &laptop),
        1,
        "local target eligibility wakes the chat without a DG epoch event"
    );
    assert_eq!(taken_from(&phone, &tablet), tablet_taken);
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 1);
    assert_eq!(leaves_of(&phone, &tablet, &chat, &group), 1);
}

/// A chat with a commit of the phone's own still staged takes no Add and no
/// KeyPackage: an Add there could not go through, and one queued behind the
/// commit could not yet show in the chat, so a later pass would add the
/// laptop again. Once that commit is gone, the next pass adds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chat_busy_with_the_approving_devices_commit_waits_for_it() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat = create_chat(&mut phone.client, "busy", &[]).await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let marmot_session::PreparedSessionSend::Commit(staged) = phone
        .client
        .runtime
        .confirm_commit_without_publish_with_audit_context(
            SendIntent::SelfUpdate {
                group_id: chat.clone(),
            },
            marmot_forensics::AuditEventContext::default(),
        )
        .await
        .unwrap()
    else {
        panic!("a stable chat stages the commit");
    };
    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop],
        3,
        "phone holds laptop KeyPackages while commit is staged",
        |devices| held_from(devices[0], devices[1]) > 0,
    )
    .await;
    // Explicit post-stock pass while staged commit is held to prove no Add or
    // KeyPackage spend occurs.
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
    assert!(held_from(&phone, &laptop) > 0);
    assert_eq!(taken_from(&phone, &laptop), 0);

    let effects = phone
        .client
        .runtime
        .rollback_prepared_session_commit(staged)
        .await
        .unwrap();
    phone
        .client
        .observe_drained_session_events(&effects)
        .await
        .unwrap();
    passes(&relay, &mut [&mut phone, &mut laptop], 2).await;
    assert!(joined(&laptop, &chat));
    assert_eq!(taken_from(&phone, &laptop), 1);
}

/// A device linked to an account with 25 chats reaches every one of them,
/// although its first hand-off of private KeyPackages is lost, one chat's relay
/// refuses the Add at first, and both devices restart partway. No chat gets
/// the device twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_device_reaches_25_chats_across_a_lost_hand_off_a_refusal_and_a_restart() {
    use crate::tests::canonical_membership::deliver_events;
    use cgka_traits::TransportEndpointRejectionCategory::TooLarge;
    const CHATS: usize = 25;
    const STRICT: &str = "wss://strict.example";
    let clock = crate::test_support::ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) =
        boxed(|| alice_devices_with_options::<2>(0, false, true, None, Some(clock.clone()))).await;
    let refused = boxed(|| {
        phone.client.create_group_with_options(
            "refused",
            &[],
            AppCreateGroupOptions {
                relays: Some(vec![STRICT.into()]),
                ..AppCreateGroupOptions::default()
            },
        )
    })
    .await
    .unwrap()
    .operation
    .expect("eligible fixture members");
    let mut chats = chats(&mut phone, CHATS - 1).await;
    chats.push(refused.clone());
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    relay.refuse_publishes_of_kind_at(
        transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        STRICT,
        TooLarge,
    );

    // The laptop's first hand-off, several events, is lost. The phone gets
    // the rest of what the laptop sent with it, which is all smaller.
    let issued = |laptop: &Device| {
        laptop
            .client
            .runtime
            .issued_private_key_packages()
            .unwrap()
            .len()
    };
    for round in 0.. {
        assert!(round < 5, "the laptop hands over its first KeyPackages");
        pass_once(&relay, &mut [&mut phone]).await;
        let before = issued(&laptop);
        pass_once(&relay, &mut [&mut laptop]).await;
        if issued(&laptop) > before {
            break;
        }
    }
    let mut sent = relay.published_events.lock().unwrap()[phone.cursor..].to_vec();
    phone.cursor += sent.len();
    sent.retain(|event| event.content.len() < 8_000);
    deliver_events(&mut phone.client, &sent).await;
    assert_eq!(held_from(&phone, &laptop), 0, "the hand-off is lost");

    let on_laptop = |phone: &Device, laptop: &Device| {
        chats
            .iter()
            .filter(|chat| leaves_of(phone, laptop, chat, &group) == 1)
            .count()
    };
    let tries_at_strict = || {
        relay
            .attempted_routes()
            .into_iter()
            .filter(|(kind, endpoints)| {
                *kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE
                    && endpoints.iter().any(|endpoint| endpoint.0 == STRICT)
            })
            .count()
    };
    let tries_before = tries_at_strict();
    let mut restarted = false;
    let mut rounds = 0;
    // The chat list decides when the refusing chat's turn comes, so wait for
    // its refused Add too.
    while on_laptop(&phone, &laptop) < CHATS - 1 || !restarted || tries_at_strict() == tries_before
    {
        rounds += 1;
        assert!(
            rounds <= 3 * CHATS,
            "{} of {CHATS} chats after {rounds} rounds",
            on_laptop(&phone, &laptop)
        );
        pass_once(&relay, &mut [&mut phone, &mut laptop]).await;
        // Passes run seconds apart while chats are owed; only a new request
        // for KeyPackages waits longer.
        let waits_for_stock = held_from(&phone, &laptop) == 0;
        clock.advance_secs(if waits_for_stock { 10 * 60 } else { 10 });
        if !restarted && on_laptop(&phone, &laptop) > CHATS / 2 {
            phone = reopen(phone).await;
            laptop = reopen(laptop).await;
            restarted = true;
        }
    }
    assert_eq!(leaves_of(&phone, &laptop, &refused, &group), 0);

    relay.stop_refusing_publishes();
    clock.advance_secs(24 * 60 * 60);
    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop],
        5,
        "the laptop joins every chat",
        |devices| chats.iter().all(|chat| joined(devices[1], chat)),
    )
    .await;
    passes(&relay, &mut [&mut phone, &mut laptop], 2).await;
    assert_eq!(on_laptop(&phone, &laptop), CHATS);
}

/// One pass adds the new device to at most `LINK_CHAT_ADDS_PER_PASS` chats,
/// in the order the chat list shows them, and the next pass to the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_adds_the_new_device_to_at_most_its_cap_of_chats() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chats = chats(&mut phone, LINK_CHAT_ADDS_PER_PASS + 1).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    // The phone asks for a KeyPackage per chat; the laptop answers.
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    assert!(held_from(&phone, &laptop) > LINK_CHAT_ADDS_PER_PASS);

    let listed: Vec<GroupId> = phone
        .app
        .chat_list("alice", true)
        .unwrap()
        .into_iter()
        .map(|row| GroupId::new(hex::decode(row.group_id_hex).unwrap()))
        .collect();
    assert_eq!(listed.len(), chats.len());
    phone.client.run_due_maintenance().await.unwrap();
    let added: Vec<bool> = listed
        .iter()
        .map(|chat| leaves_of(&phone, &laptop, chat, &group) == 1)
        .collect();
    let mut first = vec![true; LINK_CHAT_ADDS_PER_PASS];
    first.push(false);
    assert_eq!(added, first, "the chat the list shows last waits");

    // Deliver the first batch. Hold all subsequent publications away from
    // the laptop until the phone has confirmed its final Add.
    let slot = laptop.slot_hex();
    let expected = |on_new_device, remaining| {
        vec![crate::LinkChatProgress {
            slot_id_hex: slot.clone(),
            on_new_device,
            total: chats.len() as u32,
            remaining,
            closed: 0,
        }]
    };
    let mut first_progress = Vec::new();
    for _ in 0..2 {
        passes(&relay, &mut [&mut laptop], 1).await;
        first_progress = laptop.op(DeviceLinkOp::Read).await.chat_progress;
        if first_progress == expected(true, 1) {
            break;
        }
    }
    assert_eq!(first_progress, expected(true, 1));

    phone.client.link_chat_add_due_at = None;
    phone.client.run_due_maintenance().await.unwrap();
    assert!(
        chats
            .iter()
            .all(|chat| leaves_of(&phone, &laptop, chat, &group) == 1)
    );

    assert_eq!(
        phone.op(DeviceLinkOp::Read).await.chat_progress,
        expected(false, 0)
    );
    let mut laptop = reopen(laptop).await;
    assert_eq!(
        laptop.op(DeviceLinkOp::Read).await.chat_progress,
        expected(true, 1)
    );
    laptop.client.take_device_link_changed();
    passes_until(
        &relay,
        &mut [&mut laptop],
        2,
        "laptop joins remaining chats after reopen",
        |devices| chats.iter().all(|chat| joined(devices[0], chat)),
    )
    .await;
    assert!(
        laptop.client.take_device_link_changed(),
        "the maintenance pass that joins the last chat tells the host"
    );
    assert_eq!(
        laptop.op(DeviceLinkOp::Read).await.chat_progress,
        expected(true, 0)
    );
    assert!(chats.iter().all(|chat| joined(&laptop, chat)));
}

/// Withdrawing the sole carrier makes the view unknown until the approver
/// repeats the inventory. Reopening the sender also repairs missing delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_link_chat_inventory_is_repaired_after_reopen() {
    use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent};
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let current_opt = |device: &Device| {
        use rusqlite::OptionalExtension as _;
        account_database(&device.app)
            .query_row(
                "SELECT revision,message_id FROM link_chat_report_pages WHERE page=0",
                [],
                |row| Ok((row.get::<_, u32>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .unwrap()
    };
    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop],
        3,
        "laptop receives initial link-chat inventory page",
        |devices| current_opt(devices[1]).is_some(),
    )
    .await;
    let current = |device: &Device| current_opt(device).unwrap();
    let (revision, carrier) = current(&laptop);
    let storage = laptop.app.account_storage("alice").unwrap().app_storage();
    let request_owed = || {
        storage
            .small_state_schedule()
            .unwrap()
            .is_some_and(|s| s.request_owed)
    };
    assert!(!request_owed());
    let event = |id| GroupEvent::AppMessageInvalidated {
        group_id: group.clone(),
        message_id: cgka_traits::MessageId::new(id),
        epoch: EpochId(0),
        reason: AppMessageInvalidationReason::LosingBranch,
        decrypted_payload_ref: None,
    };
    laptop
        .client
        .observe_device_group_event(&event(carrier))
        .unwrap();
    assert!(
        !request_owed(),
        "an inventory withdrawal owes no small-state broadcast"
    );
    assert!(laptop.op(DeviceLinkOp::Read).await.chat_progress.is_empty());
    let mut phone = reopen(phone).await;
    let mut progress = Vec::new();
    for _ in 0..2 {
        passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
        progress = laptop.op(DeviceLinkOp::Read).await.chat_progress;
        if !progress.is_empty() {
            break;
        }
    }
    assert_eq!(progress.len(), 1);
    assert_eq!((progress[0].total, progress[0].remaining), (0, 0));
    let (repaired, carrier) = current(&laptop);
    assert_eq!(repaired, revision);

    // Sender and receiver refer to the same publication by different ids.
    let sender_id = phone
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .device_group_messages()
        .unwrap()
        .into_iter()
        .rfind(|(.., kind)| *kind == 477)
        .unwrap()
        .2
        .unwrap();
    phone
        .client
        .observe_device_group_event(&event(hex::decode(sender_id).unwrap()))
        .unwrap();
    laptop
        .client
        .observe_device_group_event(&event(carrier))
        .unwrap();
    assert!(laptop.op(DeviceLinkOp::Read).await.chat_progress.is_empty());
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
    assert_eq!(laptop.op(DeviceLinkOp::Read).await.chat_progress, progress);
}

/// The old-chat opt-out does not exclude a linked sibling from a new
/// chat's founding Add. The private Welcome is owed at canonical creation,
/// and its normal 461 delivery installs epoch 1 without a follow-up Add.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_chat_founds_with_its_linked_sibling_even_with_old_chats_off() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let group = link_without_old_chats(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    let before = taken_from(&phone, &laptop);
    let chat = create_chat(&mut phone.client, "new chat", &[]).await;
    assert_eq!(phone.client.runtime.device_tag_group(), Some(&group));
    assert_eq!(
        leaves_of(&phone, &laptop, &chat, &group),
        1,
        "the sibling belongs to the founding Add, before maintenance"
    );
    assert_eq!(
        phone.client.runtime.group_record(&chat).unwrap().epoch,
        EpochId(1)
    );
    assert_eq!(taken_from(&phone, &laptop), before + 1);
    let owed = phone
        .client
        .runtime
        .owed_sibling_welcomes(Timestamp(crate::unix_now_seconds()))
        .unwrap();
    assert_eq!(
        owed.iter()
            .filter(|welcome| welcome.group_id == chat)
            .count(),
        0,
        "canonical founding drives the initial carrier before returning"
    );
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    laptop.client.run_due_maintenance().await.unwrap();
    assert!(joined(&laptop, &chat));
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 1);

    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    let before = taken_from(&phone, &laptop);
    // A deferred open has not yet named the engine's trusted tag source.
    // Creation must synchronize it before spending durable private stock.
    let Device {
        _dir,
        app,
        client,
        cursor,
    } = phone;
    drop(client);
    let plane = MarmotRelayPlane::new(None, relay.clone());
    let client = app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    let mut phone = Device {
        _dir,
        app,
        client,
        cursor,
    };
    assert_eq!(phone.client.runtime.device_tag_group(), None);
    let chat = create_chat(&mut phone.client, "after deferred open", &[]).await;
    assert_eq!(phone.client.runtime.device_tag_group(), Some(&group));
    assert!(!phone.client.runtime.unhydrated_group_ids().is_empty());
    assert!(
        phone.client.group_quiet(&group).unwrap(),
        "unrelated unhydrated chats do not hide the quiet device group"
    );
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 1);
    assert_eq!(taken_from(&phone, &laptop), before + 1);
    assert_eq!(
        phone
            .client
            .runtime
            .owed_sibling_welcomes(Timestamp(crate::unix_now_seconds()))
            .unwrap()
            .iter()
            .filter(|welcome| welcome.group_id == chat)
            .count(),
        1,
        "the deferred device-group route is not installed yet; the Welcome stays durable"
    );

    // The foreground creation above hydrated/tagged the device group. Use
    // its existing route installer, as the post-hydration reconcile does,
    // while leaving the unrelated old chat unhydrated. Initial delivery for
    // the next creation must not depend on that old chat's readiness.
    assert!(phone.client.ensure_device_group_route(&group).unwrap());
    let ready = create_chat(&mut phone.client, "ready device group", &[]).await;
    assert!(!phone.client.runtime.unhydrated_group_ids().is_empty());
    assert_eq!(leaves_of(&phone, &laptop, &ready, &group), 1);
    assert_eq!(taken_from(&phone, &laptop), before + 2);
    assert!(
        phone
            .client
            .runtime
            .owed_sibling_welcomes(Timestamp(crate::unix_now_seconds()))
            .unwrap()
            .iter()
            .all(|welcome| welcome.group_id != ready && welcome.group_id != chat),
        "the ready device group carries both the new and retained initial Welcomes"
    );
}

/// The phone on a runtime, linked to the laptop and holding its private
/// KeyPackages, with a chat it shares with Bob made before the hand-off and
/// another of Bob's KeyPackages published. The phone's next create commits
/// its chat-list row, then sends its founding sibling Welcome before the
/// worker publishes the group in A (mdk#3273 PR 4).
struct SiblingWelcomeWindow {
    relay: Arc<ScriptedPushRelayClient>,
    runtime: MarmotAppRuntime,
    app: MarmotApp,
    bob_id: String,
    _keep: (tempfile::TempDir, Device, tempfile::TempDir, AppClient),
}

async fn sibling_welcome_window() -> SiblingWelcomeWindow {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link_without_old_chats(&relay, &mut phone, &mut laptop, "Laptop").await;
    let (bob_dir, bob_app, bob_id) = bob_account(&relay);
    let mut bob = bob_app.client("bob").await.unwrap();
    remember_test_member_inbox(&phone.app, &bob_id, "wss://relay.example");
    published_key_package(&mut bob, &relay).await;
    create_chat(&mut phone.client, "shared with bob", &[bob_id.as_str()]).await;
    published_key_package(&mut bob, &relay).await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    let Device {
        _dir, app, client, ..
    } = phone;
    drop(client);
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    // The worker is up and A holds the shared chat.
    assert_eq!(
        runtime.group_co_members("alice").await.unwrap(),
        vec![bob_id.clone()]
    );
    SiblingWelcomeWindow {
        relay,
        runtime,
        app,
        bob_id,
        _keep: (_dir, laptop, bob_dir, bob),
    }
}

impl SiblingWelcomeWindow {
    /// Start `create` with the next publish held, and return once it holds
    /// its founding sibling Welcome: the new group's chat-list row has
    /// committed and the create has not returned. The account worker sends
    /// every publish, so while one is held nothing else on the worker moves:
    /// a publish held before the row commits is startup's, and is let go
    /// with the next one held in its place. Once the row has committed, the
    /// held publish is the create's, which sends nothing else before it
    /// returns.
    async fn open<T: Send + 'static>(
        &self,
        create: impl Future<Output = T> + Send + 'static,
    ) -> (tokio::task::JoinHandle<T>, GroupId) {
        let before: std::collections::HashSet<String> = self
            .app
            .groups("alice")
            .unwrap()
            .into_iter()
            .map(|group| group.group_id_hex)
            .collect();
        self.relay.block_next_publish();
        let creating = tokio::spawn(create);
        let created = loop {
            tokio::time::timeout(
                Duration::from_secs(30),
                self.relay.wait_for_blocked_publish(),
            )
            .await
            .expect("the create sends its founding sibling Welcome");
            if let Some(created) = self
                .app
                .groups("alice")
                .unwrap()
                .into_iter()
                .find(|group| !before.contains(&group.group_id_hex))
            {
                break created;
            }
            self.relay.block_next_publish();
            self.relay.release_publish();
        };
        assert!(
            !creating.is_finished(),
            "the create waits on its sibling Welcome"
        );
        (
            creating,
            GroupId::new(hex::decode(&created.group_id_hex).unwrap()),
        )
    }
}

/// Co-members answer from one version of A: a group whose chat-list row
/// has committed while its create sends the founding sibling Welcome is not
/// in A yet, and the read answers the accounts the published groups hold
/// rather than failing on the unpublished one (mdk#3273 PR 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn co_members_answer_while_a_create_sends_its_sibling_welcome() {
    let window = sibling_welcome_window().await;
    let runtime = window.runtime.clone();
    let (creating, _) = window
        .open(async move {
            runtime
                .create_group("alice", "in the window", &[], None)
                .await
        })
        .await;
    let co_members = tokio::time::timeout(
        Duration::from_secs(5),
        window.runtime.group_co_members("alice"),
    )
    .await
    .expect("co-members answer while the create holds the worker");
    assert_eq!(co_members.unwrap(), vec![window.bob_id.clone()]);
    window.relay.release_publish();
    creating.await.unwrap().unwrap();
    window.runtime.shutdown_and_close().await.unwrap();
}

/// The direct-conversation lookup waits for a version of A that holds every
/// candidate: a direct conversation whose chat-list row has committed while
/// its create sends the founding sibling Welcome neither fails the lookup
/// as unknown nor is missed, and is found once the worker publishes it
/// (mdk#3273 PR 4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_direct_lookup_waits_for_a_created_direct_conversation() {
    let window = sibling_welcome_window().await;
    let runtime = window.runtime.clone();
    let bob_id = window.bob_id.clone();
    let (creating, created) = window
        .open(async move { runtime.start_direct_conversation("alice", &bob_id).await })
        .await;
    let created_hex = hex::encode(created.as_slice());
    assert!(
        window
            .app
            .direct_conversation_candidates("alice", &window.bob_id)
            .unwrap()
            .iter()
            .any(|row| row.group_id_hex == created_hex),
        "the peer index holds the new direct conversation"
    );
    // The lookup reads only the stored candidates and A, so with the worker
    // held it runs straight to its answer, or to the wait for A.
    let mut looking = Box::pin(
        window
            .runtime
            .existing_direct_conversation("alice", &window.bob_id),
    );
    for _ in 0..100 {
        tokio::select! {
            biased;
            answer = &mut looking => {
                panic!("the lookup answered before A held its candidate: {answer:?}")
            }
            () = tokio::task::yield_now() => {}
        }
    }
    window.relay.release_publish();
    assert_eq!(creating.await.unwrap().unwrap(), created);
    let found = tokio::time::timeout(Duration::from_secs(30), looking)
        .await
        .expect("the lookup answers once the create publishes")
        .unwrap()
        .expect("the lookup finds the new direct conversation");
    assert_eq!(found.group_id_hex, created_hex);
    window.runtime.shutdown_and_close().await.unwrap();
}

/// Missing private stock never falls back to the sibling's public slot or
/// blocks creation. Active and inactive linked entries qualify once stock
/// exists; leaving entries do not consume it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn founding_sibling_selection_uses_private_stock_and_linked_status() {
    use cgka_traits::app_components::DeviceStatusV1;
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let group = link_without_old_chats(&relay, &mut phone, &mut laptop, "Laptop").await;
    let slot = laptop.slot();
    // No hand-off has arrived yet, though the laptop's public slot is valid.
    let missing = create_chat(&mut phone.client, "no private stock", &[]).await;
    assert_eq!(leaves_of(&phone, &laptop, &missing, &group), 0);
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    let before = taken_from(&phone, &laptop);
    let database = account_database(&phone.app);
    // Optional stock reads and consumption writes can fail independently.
    // Neither failure prevents an ordinary chat or spends unchecked stock.
    for (break_stock, restore_stock) in [
        (
            "ALTER TABLE private_key_packages_received RENAME TO held_aside",
            "ALTER TABLE held_aside RENAME TO private_key_packages_received",
        ),
        (
            "CREATE TRIGGER refuse_founding_take BEFORE UPDATE ON private_key_packages_received
             BEGIN SELECT RAISE(ABORT, 'private stock unavailable'); END;",
            "DROP TRIGGER refuse_founding_take",
        ),
    ] {
        database.execute_batch(break_stock).unwrap();
        let result = phone
            .client
            .create_group("unavailable private stock", &[])
            .await;
        database.execute_batch(restore_stock).unwrap();
        let chat = result.unwrap().operation.expect("eligible fixture members");
        assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);
        assert_eq!(phone.client.runtime.members(&chat).unwrap().len(), 1);
        assert_eq!(taken_from(&phone, &laptop), before);
    }
    drop(database);
    // The routing is valid for a chat, but repeats a relay once parsed, so
    // no sibling Welcome can carry it. Creation spends no private package.
    let before = taken_from(&phone, &laptop);
    let closed = closed_chat(&mut phone, "closed routing").await;
    assert_eq!(leaves_of(&phone, &laptop, &closed, &group), 0);
    assert_eq!(taken_from(&phone, &laptop), before);
    for (status, expected) in [(DeviceStatusV1::Inactive, 1), (DeviceStatusV1::Leaving, 0)] {
        phone
            .client
            .runtime
            .edit_device_roster_entry(&group, &slot, &[], |entry| {
                entry.status = status;
            })
            .await
            .unwrap();
        let before = taken_from(&phone, &laptop);
        let chat = create_chat(&mut phone.client, "status", &[]).await;
        assert_eq!(leaves_of(&phone, &laptop, &chat, &group), expected);
        assert_eq!(taken_from(&phone, &laptop), before + expected);
    }
    phone
        .client
        .runtime
        .edit_device_roster_entry(&group, &slot, &[], |entry| {
            entry.status = DeviceStatusV1::Active;
        })
        .await
        .unwrap();
    // The durable link verdict, written by the linking lifecycle, beats a
    // current roster key. Exercise both unfinished and terminal failures
    // through that storage boundary without asking maintenance to remove it.
    let link = link_record(&phone, &group, &laptop.slot_hex());
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    storage
        .record_device_link(
            &link.group_id_hex,
            &link.slot_hex,
            &link.key_package_ref_hex,
            &link.leaf_signature_key_hex,
            link.linked_at,
        )
        .unwrap();
    for outcome in [DeviceLinkOutcome::Pending, DeviceLinkOutcome::Failed] {
        if outcome == DeviceLinkOutcome::Failed {
            assert!(
                storage
                    .decide_device_link(
                        &link.group_id_hex,
                        &link.slot_hex,
                        outcome,
                        crate::unix_now_seconds()
                    )
                    .unwrap()
            );
        }
        let before = taken_from(&phone, &laptop);
        let chat = create_chat(&mut phone.client, "unmade link", &[]).await;
        assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);
        assert_eq!(taken_from(&phone, &laptop), before);
    }
}

/// A local failed link belongs to the entry this device approved. Another
/// sibling can link that slot later, and the old approver must include the
/// newly linked device when it creates a chat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_link_by_another_approver_outlives_a_local_failed_link() {
    // Every device already holds the account's key: which approver owns a
    // link is the subject, not the seed hand-off between them (mdk#4174).
    let (relay, [mut phone, mut laptop, mut tablet]) = alice_devices_sharing_key::<3>().await;
    let group = link(&relay, &mut phone, &mut tablet, "Tablet").await;
    let (_, slot) = found_before_welcome(&relay, &mut phone, &mut laptop).await;
    phone
        .client
        .drive_device_pairing_at(crate::unix_now_seconds() + LINK_DEADLINE_SECS + 1)
        .await;
    phone.step(&relay).await;
    let ended = laptop.step(&relay).await;
    assert_eq!(
        ended.new_device,
        Some(NewDeviceLinkState::Ended {
            reason: DeviceLinkEndReason::LinkFailed
        })
    );
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed
    );
    tablet.step(&relay).await;
    published_key_package(&mut laptop.client, &relay).await;
    assert_eq!(
        link_without_old_chats(&relay, &mut tablet, &mut laptop, "Laptop linked by tablet").await,
        group
    );
    phone.step(&relay).await;
    let laptop_slot: [u8; 32] = hex::decode(&slot).unwrap().try_into().unwrap();
    let tablet_slot = tablet.slot();
    assert_eq!(
        phone.roster(&group).devices[&laptop_slot].linked_by,
        Some(tablet_slot)
    );
    assert_eq!(
        link_record(&phone, &group, &slot).outcome,
        DeviceLinkOutcome::Failed,
        "another approver's link does not rewrite this device's old record"
    );
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    let chat = create_chat(&mut phone.client, "after another approver linked", &[]).await;
    assert_eq!(
        leaves_of(&phone, &laptop, &chat, &group),
        1,
        "the current entry's approver owns its link outcome"
    );
}

/// Older clients can participate in the device group without supporting a
/// chat's optional retention component. Mint that client's authentic private
/// package with its persisted signer and private bundle, never altered bytes.
fn private_package_with_lifetime(
    issuer: &Device,
    receiver: &Device,
    group: &GroupId,
    template: &cgka_traits::storage::IssuedPrivateKeyPackage,
    retention: bool,
    lifetime: (u64, u64),
) -> KeyPackage {
    use cgka_engine::device_tag::seal_device_tag;
    use cgka_engine::provider::EngineOpenMlsProvider;
    use cgka_traits::app_components::{
        APP_COMPONENTS_COMPONENT_ID, DEVICE_TAG_COMPONENT_ID, GROUP_MESSAGE_RETENTION_COMPONENT_ID,
        decode_components_list, encode_components_list,
    };
    use cgka_traits::storage::StorageProvider as _;
    use openmls::extensions::{AppDataDictionaryExtension, Extension};
    use openmls::prelude::{
        CredentialWithKey, KeyPackage as MlsKeyPackage, Lifetime, MlsMessageBodyIn, MlsMessageIn,
        MlsMessageOut, ProtocolVersion,
    };
    use openmls_basic_credential::SignatureKeyPair;
    use tls_codec::{Deserialize as _, Serialize as _};

    let storage = issuer.app.account_storage("alice").unwrap();
    // The issuer's key in `suite`.
    let key_in = |suite: openmls::prelude::Ciphersuite| {
        SignatureKeyPair::read(
            storage.mls_storage(),
            &issuer
                .client
                .runtime
                .own_signature_key_for_ciphersuite(u16::from(suite))
                .unwrap(),
            suite.signature_algorithm(),
        )
        .unwrap()
    };
    let MlsMessageBodyIn::KeyPackage(template) =
        MlsMessageIn::tls_deserialize_exact(&template.key_package)
            .unwrap()
            .extract()
    else {
        panic!("expected a KeyPackage")
    };
    let crypto = cgka_engine::provider::new_crypto();
    let template = template.validate(&crypto, ProtocolVersion::Mls10).unwrap();
    // Made again in the template's suite; the tag is signed under the
    // device group's.
    let suite = template.ciphersuite();
    let signer = key_in(suite);
    let tag_signer = key_in(
        openmls::prelude::Ciphersuite::try_from(
            issuer.client.runtime.group_ciphersuite_id(group).unwrap(),
        )
        .unwrap(),
    );
    let leaf = template.leaf_node();
    let mut dictionary = leaf
        .extensions()
        .app_data_dictionary()
        .unwrap()
        .dictionary()
        .clone();
    let mut supported =
        decode_components_list(dictionary.get(&APP_COMPONENTS_COMPONENT_ID).unwrap()).unwrap();
    if !retention {
        supported.remove(&GROUP_MESSAGE_RETENTION_COMPONENT_ID);
    }
    dictionary.insert(
        APP_COMPONENTS_COMPONENT_ID,
        encode_components_list(&supported),
    );
    let slot = issuer.slot();
    dictionary.insert(
        DEVICE_TAG_COMPONENT_ID,
        seal_device_tag(
            &crypto,
            &issuer.roster(group).leaf_tag_key,
            &slot,
            &tag_signer.signer(&crypto),
            signer.public(),
        )
        .unwrap(),
    );
    let mut extensions = leaf.extensions().clone();
    extensions
        .add_or_replace(Extension::AppDataDictionary(
            AppDataDictionaryExtension::new(dictionary),
        ))
        .unwrap();
    let now = issuer.client.wall_now_seconds();
    let bundle = MlsKeyPackage::builder()
        .leaf_node_capabilities(leaf.capabilities().clone())
        .leaf_node_extensions(extensions)
        .key_package_lifetime(Lifetime::init(lifetime.0, lifetime.1))
        .build(
            suite,
            &EngineOpenMlsProvider::<storage_sqlite::SqliteAccountStorage>::new(
                &crypto,
                storage.mls_storage(),
            ),
            &signer.signer(&crypto),
            CredentialWithKey {
                credential: leaf.credential().clone(),
                signature_key: signer.public().into(),
            },
        )
        .unwrap();
    let message: MlsMessageOut = bundle.key_package().clone().into();
    let package = KeyPackage::new(message.tls_serialize_detached().unwrap())
        .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
    let metadata = marmot_session::private_key_package_metadata(&package).unwrap();
    storage
        .private_key_package_storage()
        .unwrap()
        .put_issued_private_key_package(&cgka_traits::storage::IssuedPrivateKeyPackage {
            key_package_ref: hex::decode(&metadata.key_package_ref_hex).unwrap(),
            recipient_slot: receiver.slot(),
            not_before: metadata.not_before,
            not_after: metadata.not_after,
            key_package: package.bytes().to_vec(),
            issued_at: now,
            hand_off_queued: true,
            counted: true,
            request_id: None,
            kind: Default::default(),
        })
        .unwrap();
    package
}

fn older_private_package_without_retention(
    issuer: &Device,
    receiver: &Device,
    group: &GroupId,
    template: &cgka_traits::storage::IssuedPrivateKeyPackage,
) -> KeyPackage {
    let now = crate::unix_now_seconds();
    private_package_with_lifetime(
        issuer,
        receiver,
        group,
        template,
        false,
        (now - 3600, now + 29 * 24 * 3600),
    )
}

async fn hand_over_stock(
    relay: &ScriptedPushRelayClient,
    phone: &mut Device,
    laptop: &mut Device,
    group: &GroupId,
    key_packages: Vec<KeyPackage>,
) {
    use base64::Engine as _;
    let hand_off = marmot_session::PrivateKeyPackageHandOff {
        from: laptop.slot(),
        to: phone.slot(),
        key_packages,
    };
    laptop
        .client
        .send_device_group_message(
            group,
            marmot_session::KIND_PRIVATE_KEY_PACKAGE_HAND_OFF,
            base64::engine::general_purpose::STANDARD.encode(hand_off.encode().unwrap()),
        )
        .await
        .unwrap();
    deliver_new(&mut phone.client, relay, &mut phone.cursor).await;
}

fn issued_chat_package(
    issuer: &Device,
    receiver: &Device,
) -> cgka_traits::storage::IssuedPrivateKeyPackage {
    let slot = receiver.slot_hex();
    issuer
        .client
        .runtime
        .issued_private_key_packages()
        .unwrap()
        .into_iter()
        .find(|record| {
            hex::encode(record.recipient_slot) == slot
                && marmot_session::private_key_package_ciphersuite_id(&record.key_package)
                    == Some(crate::tests::founding_suite())
        })
        .unwrap()
}

async fn compatible_private_stock_reaches_the_chat(founding: bool) {
    use cgka_traits::app_components::GROUP_MESSAGE_RETENTION_COMPONENT_ID;
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let existing = if founding {
        None
    } else {
        Some(retention_chat(&mut phone, "existing retention").await)
    };
    let plain = if let Some(retention) = &existing {
        let plain = create_chat(&mut phone.client, "plain", &[]).await;
        phone
            .app
            .set_chat_pinned("alice", &hex::encode(retention.as_slice()), true)
            .unwrap();
        let order = phone
            .app
            .chat_list("alice", true)
            .unwrap()
            .into_iter()
            .map(|row| row.group_id_hex)
            .collect::<Vec<_>>();
        assert_eq!(
            order,
            vec![
                hex::encode(retention.as_slice()),
                hex::encode(plain.as_slice())
            ]
        );
        Some(plain)
    } else {
        None
    };
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    let issuer = laptop.slot_hex();
    let newer = issued_chat_package(&laptop, &phone);
    let older = older_private_package_without_retention(&laptop, &phone, &group, &newer);
    let older_metadata = marmot_session::private_key_package_metadata(&older).unwrap();
    let mut older_refs = vec![older_metadata.key_package_ref_hex.clone()];
    let mut older_stock = vec![older];
    if plain.is_some() {
        let second = older_private_package_without_retention(&laptop, &phone, &group, &newer);
        older_refs.push(
            marmot_session::private_key_package_metadata(&second)
                .unwrap()
                .key_package_ref_hex,
        );
        older_stock.push(second);
    }
    let newer_package = KeyPackage::new(newer.key_package)
        .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
    let newer_metadata = marmot_session::private_key_package_metadata(&newer_package).unwrap();
    assert!(older_metadata.not_after < newer_metadata.not_after);
    assert!(
        !older_metadata
            .app_components
            .contains(&GROUP_MESSAGE_RETENTION_COMPONENT_ID)
    );
    assert!(
        newer_metadata
            .app_components
            .contains(&GROUP_MESSAGE_RETENTION_COMPONENT_ID)
    );
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    storage
        .delete_received_private_key_packages_from(&issuer)
        .unwrap();
    hand_over_stock(&relay, &mut phone, &mut laptop, &group, older_stock).await;
    assert_eq!(
        held_from(&phone, &laptop),
        older_refs.len(),
        "the real trusted hand-off admits the older stock"
    );
    let no_compatible = if founding {
        retention_chat(&mut phone, "no compatible stock").await
    } else {
        phone.add_linked_devices_to_chats().await;
        existing.clone().unwrap()
    };
    assert_eq!(leaves_of(&phone, &laptop, &no_compatible, &group), 0);
    let prior_adds = usize::from(plain.is_some());
    if let Some(plain) = &plain {
        assert_eq!(
            leaves_of(&phone, &laptop, plain, &group),
            1,
            "the retention chat is first but must not hide the later plain chat"
        );
    }
    assert_eq!(taken_from(&phone, &laptop), prior_adds);
    assert!(
        storage
            .private_key_package_need_for_ciphersuite(&issuer, crate::tests::founding_suite())
            .unwrap()
            .is_some()
    );
    hand_over_stock(&relay, &mut phone, &mut laptop, &group, vec![newer_package]).await;
    assert_eq!(held_from(&phone, &laptop), 2);
    let chat = if founding {
        retention_chat(&mut phone, "compatible stock").await
    } else {
        phone.client.link_chat_add_due_at = None;
        phone.add_linked_devices_to_chats().await;
        existing.unwrap()
    };
    assert_eq!(
        leaves_of(&phone, &laptop, &chat, &group),
        1,
        "newer compatible B must be reached behind older incompatible A (#2869)"
    );
    let remaining = storage
        .received_private_key_packages()
        .unwrap()
        .into_iter()
        .filter(|row| row.issuer_slot_hex == issuer)
        .collect::<Vec<_>>();
    assert_eq!(remaining.len(), 1);
    assert!(
        older_refs.contains(&remaining[0].key_package_ref_hex),
        "B is spent while the remaining incompatible allocation is retained"
    );
    assert_eq!(taken_from(&phone, &laptop), prior_adds + 1);
    assert!(
        phone
            .client
            .runtime
            .app_component(&chat, GROUP_MESSAGE_RETENTION_COMPONENT_ID)
            .unwrap()
            .is_some(),
        "selection preserves the chat requirement"
    );
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    laptop.client.run_due_maintenance().await.unwrap();
    assert!(
        joined(&laptop, &chat),
        "the selected B has its real private bundle and Welcome"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_link_add_reaches_compatible_private_stock_behind_older_stock() {
    compatible_private_stock_reaches_the_chat(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn founding_add_reaches_compatible_private_stock_behind_older_stock() {
    compatible_private_stock_reaches_the_chat(true).await;
}

/// A retention chat on `phone`, linked `laptop`, and the phone holding only
/// one time-usable KeyPackage from the laptop that lacks retention, with no
/// stock need recorded: the chat, the device group and that KeyPackage's ref.
async fn hold_only_stock_lacking_retention(
    relay: &ScriptedPushRelayClient,
    phone: &mut Device,
    laptop: &mut Device,
) -> (GroupId, GroupId, String) {
    let chat = retention_chat(phone, "retention").await;
    let group = link(relay, phone, laptop, "Laptop").await;
    hold_key_packages(relay, phone, laptop).await;
    let issuer = laptop.slot_hex();
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    // Held stock settles any request's need, so a later request is not paced
    // behind it.
    if storage
        .private_key_package_need_for_ciphersuite(&issuer, crate::tests::founding_suite())
        .unwrap()
        .is_some()
    {
        phone.client.sibling_key_package_upkeep(&[]).await;
    }
    let template = issued_chat_package(laptop, phone);
    let older = older_private_package_without_retention(laptop, phone, &group, &template);
    let older_ref = marmot_session::private_key_package_metadata(&older)
        .unwrap()
        .key_package_ref_hex;
    storage
        .delete_received_private_key_packages_from(&issuer)
        .unwrap();
    hand_over_stock(relay, phone, laptop, &group, vec![older]).await;
    let held = storage
        .received_private_key_packages_from(&issuer, crate::unix_now_seconds())
        .unwrap();
    assert_eq!(held.len(), 1);
    assert!(held[0].usable_at(crate::unix_now_seconds()));
    assert_eq!(
        storage
            .private_key_package_need_for_ciphersuite(&issuer, crate::tests::founding_suite())
            .unwrap(),
        None
    );
    (chat, group, older_ref)
}

/// A chat that finds only time-usable stock lacking what it requires keeps
/// its demand (mdk#2883): upkeep asks the sibling, whose device-group leaf
/// advertises the requirement, at the usual hourly pace, and the sibling's
/// ordinary answer completes the waiting Add while the older stock stays for
/// chats it fits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_compatibility_miss_asks_the_sibling_for_stock_it_can_use() {
    use cgka_traits::app_components::GROUP_MESSAGE_RETENTION_COMPONENT_ID;
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (chat, group, older_ref) =
        hold_only_stock_lacking_retention(&relay, &mut phone, &mut laptop).await;
    let issuer = laptop.slot_hex();
    let storage = phone.app.account_storage("alice").unwrap().app_storage();

    // The request time is written before the send and put back when the
    // publication reaches no one, so a request time means it went out.
    phone.client.run_due_maintenance().await.unwrap();
    assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 0);
    assert_eq!(taken_from(&phone, &laptop), 0, "A is never spent here");
    let requested = storage
        .private_key_package_need_for_ciphersuite(&issuer, crate::tests::founding_suite())
        .unwrap()
        .and_then(|need| need.requested_at)
        .expect("the compatibility miss reaches the sibling as a request");
    phone.client.run_due_maintenance().await.unwrap();
    assert_eq!(
        storage
            .private_key_package_need_for_ciphersuite(&issuer, crate::tests::founding_suite())
            .unwrap()
            .and_then(|need| need.requested_at),
        Some(requested),
        "a request for the same need waits an hour"
    );

    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        while leaves_of(&phone, &laptop, &chat, &group) == 0 {
            deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
            laptop.client.run_due_maintenance().await.unwrap();
            deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
            phone.client.run_due_maintenance().await.unwrap();
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the sibling's answer completes the waiting Add");
    assert_eq!(taken_from(&phone, &laptop), 1);
    assert!(
        storage
            .received_private_key_packages_from(&issuer, crate::unix_now_seconds())
            .unwrap()
            .iter()
            .any(|record| record.key_package_ref_hex == older_ref),
        "A stays for chats it fits"
    );
    assert!(
        phone
            .client
            .runtime
            .app_component(&chat, GROUP_MESSAGE_RETENTION_COMPONENT_ID)
            .unwrap()
            .is_some()
    );
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    laptop.client.run_due_maintenance().await.unwrap();
    assert!(joined(&laptop, &chat));
}

/// A chat left waiting for compatible stock asks nothing while gap filling
/// would not add the sibling now (mdk#2883): here, while this device's
/// opt-out from "add to all my chats" is lost to a longer branch and its
/// intention still waits to settle. The waiter stays for once it settles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_compatibility_miss_asks_nothing_while_a_settings_edit_waits() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let (_, group, _) = hold_only_stock_lacking_retention(&relay, &mut phone, &mut laptop).await;
    let issuer = laptop.slot_hex();
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    phone.client.link_chat_add_due_at = None;
    phone.client.run_due_maintenance().await.unwrap();
    assert!(
        storage
            .private_key_package_need_for_ciphersuite(&issuer, crate::tests::founding_suite())
            .unwrap()
            .and_then(|need| need.requested_at)
            .is_some(),
        "the chat waits on the laptop's stock"
    );
    storage
        .delete_private_key_package_need_for_ciphersuite(&issuer, crate::tests::founding_suite())
        .unwrap();

    lose_gap_opt_out(&relay, &mut phone, &mut laptop, &group).await;
    assert_eq!(held_from(&phone, &laptop), 1, "no compatible stock arrived");
    phone.client.sibling_key_package_upkeep(&[]).await;
    assert_eq!(
        storage
            .private_key_package_need_for_ciphersuite(&issuer, crate::tests::founding_suite())
            .unwrap(),
        None
    );
}

/// The laptop's leaves in `chat` as `phone` reads them: whether each is
/// still the leaf an Add built, and until when its KeyPackage lived.
fn laptop_leaves(
    phone: &Device,
    laptop: &Device,
    chat: &GroupId,
    group: &GroupId,
) -> Vec<Option<u64>> {
    let slot = laptop.slot();
    phone
        .client
        .runtime
        .own_device_leaves(chat, &phone.roster(group), &slot, None)
        .unwrap()
        .into_iter()
        .map(|leaf| leaf.add_not_after)
        .collect()
}

async fn send_heartbeat(
    relay: &ScriptedPushRelayClient,
    from: &mut Device,
    to: &mut Device,
    group: &GroupId,
) {
    from.client
        .send_device_group_message(
            group,
            crate::client::device_group::KIND_DEVICE_HEARTBEAT,
            r#"{"v":1}"#.to_owned(),
        )
        .await
        .unwrap();
    deliver_new(&mut to.client, relay, &mut to.cursor).await;
}

/// A chat whose Add used a private KeyPackage the laptop can no longer open
/// (its keys gone at `not_after`) holds a leaf the laptop never joins
/// through, and would count the laptop present forever (mdk#3042). Gap
/// filling retires that unused leaf once the laptop has been active an hour
/// after the KeyPackage expired, then adds the laptop again from fresh
/// private stock, and the laptop joins. While the laptop is not heard from,
/// or only just heard from, the leaf stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unopenable_add_leaf_is_retired_and_the_sibling_added_again() {
    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    let chat = create_chat(&mut phone.client, "stale add", &[]).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    let issuer = laptop.slot_hex();
    let template = issued_chat_package(&laptop, &phone);
    // OpenMLS validates KeyPackage lifetimes against the OS clock, while MDK's
    // expiry/discard checks read `clock`. Give the KeyPackage generous
    // real-time headroom past setup (well under the 1 h heartbeat interval),
    // then advance `clock` past `not_after` so the laptop discards its keys
    // and the Welcome for it can never open.
    let wall = clock.wall_secs();
    let os_now = crate::unix_now_seconds();
    let not_before = wall.min(os_now).saturating_sub(60);
    let not_after = wall.max(os_now) + 600;
    let short_lived = private_package_with_lifetime(
        &laptop,
        &phone,
        &group,
        &template,
        true,
        (not_before, not_after),
    );
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    storage
        .delete_received_private_key_packages_from(&issuer)
        .unwrap();
    hand_over_stock(&relay, &mut phone, &mut laptop, &group, vec![short_lived]).await;
    phone.client.run_due_maintenance().await.unwrap();
    assert_eq!(
        laptop_leaves(&phone, &laptop, &chat, &group),
        [Some(not_after)]
    );
    clock.advance_secs(not_after.saturating_sub(clock.wall_secs()) + 1);
    laptop.client.sibling_key_package_upkeep(&[]).await;
    deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
    laptop.client.run_due_maintenance().await.unwrap();
    assert!(!joined(&laptop, &chat));

    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    phone.client.sibling_key_package_upkeep(&[]).await;
    for _ in 0..2 {
        phone.client.run_due_maintenance().await.unwrap();
    }
    assert_eq!(
        laptop_leaves(&phone, &laptop, &chat, &group),
        [Some(not_after)],
        "a laptop not heard from since keeps its leaf"
    );
    send_heartbeat(&relay, &mut laptop, &mut phone, &group).await;
    phone.client.run_due_maintenance().await.unwrap();
    assert_eq!(
        laptop_leaves(&phone, &laptop, &chat, &group),
        [Some(not_after)],
        "one heartbeat after the expiry starts the wait"
    );

    // Heartbeats are dated when they are read, so an hour of the laptop's
    // activity is recorded ahead rather than waited for. Its next heartbeat
    // wakes the chat.
    let activity = storage
        .device_activity()
        .unwrap()
        .into_iter()
        .find(|activity| activity.slot_id_hex == issuer)
        .unwrap();
    let first = activity.last_active_at.unwrap();
    storage
        .note_device_active(&issuer, activity.linked_at, first + 3600, clock.wall_secs())
        .unwrap();
    send_heartbeat(&relay, &mut laptop, &mut phone, &group).await;
    tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        while !joined(&laptop, &chat) {
            phone.client.run_due_maintenance().await.unwrap();
            deliver_new(&mut laptop.client, &relay, &mut laptop.cursor).await;
            laptop.client.run_due_maintenance().await.unwrap();
            deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the laptop joins once its unused leaf is retired");
    let leaves = laptop_leaves(&phone, &laptop, &chat, &group);
    assert_eq!(leaves.len(), 1, "the retired leaf is gone: {leaves:?}");
    assert_ne!(leaves[0], Some(not_after));
    // The expired KeyPackage's record went at its `not_after`; the Add
    // again took one fresh KeyPackage.
    assert_eq!(taken_from(&phone, &laptop), 1);
}

/// The shared app preference runs after compatibility filtering. Repeated
/// advisory peeks reuse one batch; only actual claims retire its allocations.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compatible_private_stock_keeps_usable_order_and_longest_fallback() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat = retention_chat(&mut phone, "retention").await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    let issuer = laptop.slot();
    let template = issued_chat_package(&laptop, &phone);
    let now = crate::unix_now_seconds();
    let day = 24 * 3600;
    let definitions = [
        (false, now - 3600, now + 7 * day),
        (true, now - 3600, now + 8 * day),
        (true, now - 3600, now + 8 * day),
        (true, now - 3600, now + 10 * day),
        (true, now - 40 * day, now + 9 * day),
        (true, now - 40 * day, now + 11 * day),
    ];
    let packages = definitions
        .into_iter()
        .map(|(retention, before, after)| {
            private_package_with_lifetime(
                &laptop,
                &phone,
                &group,
                &template,
                retention,
                (before, after),
            )
        })
        .collect::<Vec<_>>();
    let references = packages
        .iter()
        .map(|package| {
            marmot_session::private_key_package_metadata(package)
                .unwrap()
                .key_package_ref_hex
        })
        .collect::<Vec<_>>();
    let mut tied = [references[1].clone(), references[2].clone()];
    tied.sort();
    let expected = [
        tied[0].clone(),
        tied[1].clone(),
        references[3].clone(),
        references[5].clone(),
        references[4].clone(),
    ];
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    storage
        .delete_received_private_key_packages_from(&laptop.slot_hex())
        .unwrap();
    let mut empty = Default::default();
    assert!(
        phone
            .client
            .next_private_key_package_for_chat(&chat, &issuer, &mut empty)
            .unwrap()
            .is_none()
    );
    hand_over_stock(&relay, &mut phone, &mut laptop, &group, packages).await;
    let mut selection = Default::default();
    for (index, expected) in expected.iter().enumerate() {
        let candidate = phone
            .client
            .next_private_key_package_for_chat(&chat, &issuer, &mut selection)
            .unwrap()
            .unwrap();
        assert_eq!(&candidate.key_package_ref_hex, expected);
        if index == 0 {
            // An advisory second peek (E's post-claim-effect check) must not
            // reread received stock or silently discard its first candidate.
            let database = account_database(&phone.app);
            database
                .execute_batch("ALTER TABLE private_key_packages_received RENAME TO held_aside")
                .unwrap();
            let again =
                phone
                    .client
                    .next_private_key_package_for_chat(&chat, &issuer, &mut selection);
            database
                .execute_batch("ALTER TABLE held_aside RENAME TO private_key_packages_received")
                .unwrap();
            assert_eq!(
                again.unwrap().unwrap().key_package_ref_hex,
                candidate.key_package_ref_hex
            );
        }
        selection.record_attempt(&issuer, &candidate.key_package_ref_hex);
        assert!(
            phone
                .client
                .take_private_key_package_exact(&issuer, &candidate)
                .unwrap()
        );
    }
    assert!(
        phone
            .client
            .next_private_key_package_for_chat(&chat, &issuer, &mut selection)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        storage
            .received_private_key_packages_from(&hex::encode(issuer), now)
            .unwrap()
            .into_iter()
            .map(|record| record.key_package_ref_hex)
            .collect::<Vec<_>>(),
        vec![references[0].clone()]
    );
    // Native projection can finish a previously failed hand-off while a
    // maintenance pass holds either empty or all-incompatible cached stock.
    // A new arrival must invalidate both, before E registers another waiter.
    let fresh = KeyPackage::new(template.key_package.clone())
        .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
    let fresh_ref = marmot_session::private_key_package_metadata(&fresh)
        .unwrap()
        .key_package_ref_hex;
    hand_over_stock(&relay, &mut phone, &mut laptop, &group, vec![fresh.clone()]).await;
    let empty_after = phone
        .client
        .next_private_key_package_for_chat(&chat, &issuer, &mut empty)
        .unwrap()
        .map(|candidate| candidate.key_package_ref_hex);
    let incompatible_after = phone
        .client
        .next_private_key_package_for_chat(&chat, &issuer, &mut selection)
        .unwrap()
        .map(|candidate| candidate.key_package_ref_hex);
    assert_eq!(
        [empty_after, incompatible_after],
        [Some(fresh_ref.clone()), Some(fresh_ref.clone())]
    );
    let before_duplicate = storage
        .received_private_key_packages_from(&hex::encode(issuer), now)
        .unwrap();
    hand_over_stock(&relay, &mut phone, &mut laptop, &group, vec![fresh]).await;
    assert_eq!(
        storage
            .received_private_key_packages_from(&hex::encode(issuer), now)
            .unwrap(),
        before_duplicate
    );
    assert_eq!(
        phone
            .client
            .next_private_key_package_for_chat(&chat, &issuer, &mut selection)
            .unwrap()
            .unwrap()
            .key_package_ref_hex,
        fresh_ref,
        "duplicate reception preserves the selected allocation"
    );
}

/// An invitation answered on one linked device shows as answered on the
/// other within seconds, with device groups on and nothing else happening.
/// Each worker used to wait for its next maintenance pass, 15 s apart, the
/// phone to send the answer and the laptop to apply it, so a user waited
/// about a minute, and the receiving device's chat list changed only with
/// the chat's next event (mdk#3566). Each device's runtime here starts on
/// the account the fixtures linked, and the test stands in for the relay
/// between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_device_shows_an_answered_invitation_within_seconds() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let (_bob_dir, _bob, chat) =
        invite_account_pending(&relay, &mut phone, &mut laptop, false, None).await;
    let chat_hex = hex::encode(chat.as_slice());
    passes(&relay, &mut [&mut phone, &mut laptop], 2).await;
    let pending = |app: &MarmotApp| {
        app.group("alice", &chat_hex)
            .unwrap()
            .expect("the invited chat")
            .pending_confirmation
    };
    assert!(pending(&phone.app) && pending(&laptop.app));
    let Device {
        _dir: _phone_dir,
        app: phone_app,
        client: phone_client,
        ..
    } = phone;
    let Device {
        _dir: _laptop_dir,
        app: laptop_app,
        client: laptop_client,
        ..
    } = laptop;
    drop((phone_client, laptop_client));

    // What the runtimes publish from their start on is relayed below.
    let relayed_from = relay.published_events.lock().unwrap().len();
    let phone_runtime = MarmotAppRuntime::new(phone_app.clone());
    let laptop_runtime = MarmotAppRuntime::new(laptop_app.clone());
    let maintenance_runs = |runtime: &MarmotAppRuntime| {
        runtime
            .app_performance_snapshot()
            .runtime_operations
            .into_iter()
            .find(|snapshot| {
                snapshot.operation == crate::RuntimePerformanceOperation::WorkerMaintenanceDue
            })
            .expect("every runtime operation is exported")
            .completed
    };
    for runtime in [&phone_runtime, &laptop_runtime] {
        runtime.reconcile_accounts().await.unwrap();
    }
    // Each worker's first maintenance pass runs at start. Answer after both
    // have run it, so the next pass by the clock is a full interval away.
    tokio::time::timeout(Duration::from_secs(30), async {
        while maintenance_runs(&phone_runtime) == 0 || maintenance_runs(&laptop_runtime) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both workers run their startup maintenance");

    // The relay between the devices: what either publishes from here on
    // reaches both, as it would live.
    let (stop, forwarder) = spawn_relay_forwarder(
        &relay,
        vec![phone_app.clone(), laptop_app.clone()],
        relayed_from,
    );

    // What the laptop's user sees: its chat list.
    let mut laptop_chats = laptop_runtime
        .subscribe_chat_list("alice", true)
        .await
        .unwrap();
    assert!(
        laptop_chats
            .snapshot
            .iter()
            .any(|row| row.group_id_hex == chat_hex && row.pending_confirmation)
    );
    phone_runtime
        .accept_group_invite("alice", &chat)
        .await
        .unwrap();
    let answered = std::time::Instant::now();
    // Well under a maintenance pass apart, with room for a loaded runner:
    // unloaded, it shows within a second, or about three when the devices'
    // startup commits fork their device group. An answer that loses that
    // fork is sent again at once (mdk#3573).
    let shown = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let rows = match laptop_chats.recv().await.expect("the chat list stays open") {
                crate::RuntimeChatListUpdate::Row { row, .. } => vec![*row],
                crate::RuntimeChatListUpdate::Snapshot { rows, .. } => rows,
                crate::RuntimeChatListUpdate::RemoveRow { .. } => continue,
            };
            if rows
                .iter()
                .any(|row| row.group_id_hex == chat_hex && !row.pending_confirmation)
            {
                break;
            }
        }
    })
    .await;
    stop.store(true, std::sync::atomic::Ordering::Release);
    forwarder.await.unwrap();
    phone_runtime.shutdown().await;
    laptop_runtime.shutdown().await;
    assert!(
        shown.is_ok(),
        "the laptop shows the answer within seconds, not after {:?}",
        answered.elapsed()
    );
}

/// A wake-collection runtime (`CursorPersistence::Frozen`, as a notification
/// extension runs) that receives a sibling's decline leaves it for an
/// advancing runtime: it requests no Leave, so publishes none, and the
/// decline stays owed. Maintenance never runs a pass there; the worker's
/// invitation step must not either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_runtime_leaves_a_siblings_decline_owed() {
    use cgka_traits::storage::{GroupStorage as _, LeaveRequestStorage as _};
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let (_bob_dir, _bob, chat) =
        invite_account_pending(&relay, &mut phone, &mut laptop, false, None).await;
    let chat_hex = hex::encode(chat.as_slice());
    passes(&relay, &mut [&mut phone, &mut laptop], 2).await;
    let Device {
        _dir: _phone_dir,
        app: phone_app,
        client: phone_client,
        ..
    } = phone;
    let Device {
        _dir: laptop_dir,
        app: laptop_app,
        client: laptop_client,
        ..
    } = laptop;
    drop((phone_client, laptop_client));
    // The laptop opens again as a wake-collection process.
    laptop_app.close_storage().unwrap();
    drop(laptop_app);
    let frozen = MarmotApp::with_relay_and_config(
        laptop_dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true)
            .with_cursor_persistence(crate::CursorPersistence::Frozen),
    )
    .with_test_relay_client(relay.clone());

    let relayed_from = relay.published_events.lock().unwrap().len();
    let phone_runtime = MarmotAppRuntime::new(phone_app.clone());
    let frozen_runtime = MarmotAppRuntime::new(frozen.clone());
    for runtime in [&phone_runtime, &frozen_runtime] {
        runtime.reconcile_accounts().await.unwrap();
    }
    // The relay between the devices.
    let (stop, forwarder) = spawn_relay_forwarder(
        &relay,
        vec![phone_app.clone(), frozen.clone()],
        relayed_from,
    );

    phone_runtime
        .decline_group_invite("alice", &chat)
        .await
        .unwrap();
    let account = frozen.account_storage("alice").unwrap();
    let generation = account
        .invitation_admission(&chat)
        .unwrap()
        .unwrap()
        .generation;
    let storage = account.app_storage();
    let merged = tokio::time::timeout(CONVERGENCE_DEADLINE, async {
        let mut look = tokio::time::interval(Duration::from_millis(10));
        while storage
            .invitation_decision(&chat_hex, &generation)
            .unwrap()
            .is_none_or(|held| !held.declined)
        {
            look.tick().await;
        }
    })
    .await;
    // Two commands through the worker: each turn's invitation step has run
    // before the second answers.
    for _ in 0..2 {
        frozen_runtime.linked_devices("alice").await.unwrap();
    }
    let leave = account.leave_request(&chat).unwrap();
    let owed = storage.invitation_decision_work().unwrap();
    stop.store(true, std::sync::atomic::Ordering::Release);
    forwarder.await.unwrap();
    phone_runtime.shutdown().await;
    frozen_runtime.shutdown().await;
    merged.expect("the laptop merges the phone's decline");
    assert!(
        leave.is_none(),
        "a wake-collection runtime requests no Leave for a sibling's decline"
    );
    assert!(
        owed.iter()
            .any(|work| work.decision.group_id_hex == chat_hex && work.decline_owed),
        "the decline stays owed for an advancing runtime"
    );
}

/// Relays what `relay` holds from index `from` on to each of `apps`, as a
/// live relay would, their own events included, until the returned flag is
/// set. Each look waits 10 ms, leaving the CPU to the workers under test.
fn spawn_relay_forwarder(
    relay: &Arc<ScriptedPushRelayClient>,
    apps: Vec<MarmotApp>,
    from: usize,
) -> (
    Arc<std::sync::atomic::AtomicBool>,
    tokio::task::JoinHandle<()>,
) {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let forwarder = tokio::spawn({
        let relay = relay.clone();
        let stop = stop.clone();
        async move {
            let mut look = tokio::time::interval(Duration::from_millis(10));
            let mut cursor = from;
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                let events = relay.published_events.lock().unwrap()[cursor..].to_vec();
                cursor += events.len();
                for event in events {
                    for app in &apps {
                        let _ = app
                            .inner
                            .relay_plane
                            .handle_relay_event_for_test(NostrRelayEvent {
                                endpoint: TransportEndpoint("wss://relay.example".to_owned()),
                                subscription_id: Some("linked-devices".to_owned()),
                                event: event.clone(),
                            })
                            .await;
                    }
                }
                look.tick().await;
            }
        }
    });
    (stop, forwarder)
}

/// Linked-device onboarding adds at most one chat per pass with a randomized
/// [2 s, 10 s] cooldown between adds while more chats remain owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linked_device_chat_onboarding_paces_adds_one_per_pass_with_cooldown() {
    assert_eq!(LINK_CHAT_ADDS_PER_PASS, 1);
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chats = chats(&mut phone, 2).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;

    // Phone asks laptop for private KeyPackages; laptop answers.
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    assert!(held_from(&phone, &laptop) >= 2);

    // Run the initial sign-in check so device_group_due surfaces the
    // onboarding pacing cooldown rather than startup sign-in jitter.
    phone.client.check_sign_ins_now().await.unwrap();
    // First pass adds exactly 1 chat and schedules a [2 s, 10 s] pacing cooldown.
    let before = crate::unix_now_seconds();
    phone.client.run_due_maintenance().await.unwrap();
    let after = crate::unix_now_seconds();
    let added_after_first = chats
        .iter()
        .filter(|chat| leaves_of(&phone, &laptop, chat, &group) == 1)
        .count();
    assert_eq!(added_after_first, 1, "first pass must add exactly 1 chat");

    let paced_due = phone
        .client
        .link_chat_add_due_at
        .expect("pacing cooldown must be set while more chats remain owed");
    assert!(
        (before + 2..=after + 10).contains(&paced_due),
        "expected onboarding pacing cooldown in {}..={}, got {paced_due}",
        before + 2,
        after + 10
    );
    let due = phone.client.device_group_due(&[]).unwrap();
    assert!(
        due.at.is_some_and(|at| at <= paced_due),
        "device_group_due must wake no later than the pacing cooldown (got {:?}, paced_due={paced_due})",
        due.at
    );

    // Pin the cooldown well ahead of wall time so slow debug CPU scheduling
    // cannot expire a 2 s sample before the second pass checks the guard.
    phone.client.link_chat_add_due_at = Some(crate::unix_now_seconds() + 60);
    // Running another pass while the cooldown is active adds nothing.
    phone.client.run_due_maintenance().await.unwrap();
    let added_during_cooldown = chats
        .iter()
        .filter(|chat| leaves_of(&phone, &laptop, chat, &group) == 1)
        .count();
    assert_eq!(
        added_during_cooldown, 1,
        "second chat must wait while onboarding pacing cooldown is active"
    );

    // Once the cooldown passes, the next pass adds the second chat and clears
    // the pacing timer since no chats remain owed.
    phone.client.link_chat_add_due_at = None;
    phone.client.run_due_maintenance().await.unwrap();
    let added_after_second = chats
        .iter()
        .filter(|chat| leaves_of(&phone, &laptop, chat, &group) == 1)
        .count();
    assert_eq!(added_after_second, 2);
    assert_eq!(phone.client.link_chat_add_due_at, None);

    // Verify worker_due surfaces `link_chat_add_due_at` when no earlier device-group
    // deadline is pending.
    let explicit_due = crate::unix_now_seconds() + 5;
    phone.client.link_chat_add_due_at = Some(explicit_due);
    assert!(
        phone
            .client
            .device_group_due(&[])
            .unwrap()
            .at
            .is_some_and(|at| at <= explicit_due)
    );
    phone.client.link_chat_add_due_at = None;
}

/// Under `LINK_CHAT_ADDS_PER_PASS = 1`, a chat whose Add fails backs off
/// per `(chat, device)` so later chats and sibling gap filling are never
/// starved, and `device_group_due` wakes to retry the backed-off chat once its
/// backoff expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_persistently_failing_chat_does_not_block_later_chats_under_one_add_per_pass() {
    let clock = crate::test_support::ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    let chats = chats(&mut phone, 2).await;
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    // Hand over private KeyPackages from laptop to phone without adding yet.
    passes(&relay, &mut [&mut phone, &mut laptop], 1).await;
    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    assert!(held_from(&phone, &laptop) >= 2);
    phone.client.check_sign_ins_now().await.unwrap();

    // Pass 1: reject the first chat's Add Commit publish so it rolls back to a
    // quiet group and records per-(chat, device) failure backoff.
    relay.reject_publishes_of_kind_as_too_large(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE);
    let mut selection = Default::default();
    let used_first = phone
        .client
        .add_linked_devices_to_chats(&[], &mut selection)
        .await;
    relay.allow_all_publish_kinds();
    assert_eq!(used_first, 1);
    let laptop_slot = laptop.slot();
    let now = clock.wall_secs();
    let mut waiting = chats.iter().filter_map(|chat| {
        let until = phone
            .client
            .sibling_add_retries
            .waits_until(chat, &laptop_slot, now)?;
        Some((chat.clone(), until))
    });
    let (failed_chat, retry_at) = waiting.next().expect("the failed Add waits");
    assert!(waiting.next().is_none(), "only the failed chat waits");
    drop(waiting);
    let other_chat = chats
        .iter()
        .find(|chat| **chat != failed_chat)
        .expect("two chats exist")
        .clone();
    assert_eq!(leaves_of(&phone, &laptop, &failed_chat, &group), 0);
    assert_eq!(leaves_of(&phone, &laptop, &other_chat, &group), 0);
    assert!(
        phone.client.link_chat_add_due_at.is_some(),
        "actionable second chat must still schedule the pacing wake"
    );

    // Pass 2: clear the pacing cooldown while `failed_chat` stays backed off.
    // The second chat must be added without retrying `failed_chat`.
    phone.client.link_chat_add_due_at = None;
    let used_second = phone.add_linked_devices_to_chats().await;
    assert_eq!(used_second, 1);
    assert_eq!(
        leaves_of(&phone, &laptop, &other_chat, &group),
        1,
        "later chat must be added while earlier failing chat is backed off"
    );
    assert_eq!(
        leaves_of(&phone, &laptop, &failed_chat, &group),
        0,
        "backed-off chat must not be retried before its backoff expires"
    );
    assert_eq!(
        phone.client.link_chat_add_due_at, None,
        "no pacing cooldown when only backed-off chats remain"
    );

    // Pass 3: with only `failed_chat` backed off, `add_linked_devices_to_chats`
    // spends zero budget so sibling gap filling is not starved, and
    // `device_group_due` wakes no later than `retry_at`.
    let used_third = phone.add_linked_devices_to_chats().await;
    assert_eq!(used_third, 0);
    let due = phone.client.device_group_due(&[]).unwrap();
    assert!(
        due.at.is_some_and(|at| at <= retry_at),
        "device_group_due must wake for the backed-off chat retry (got {:?}, retry_at={retry_at})",
        due.at
    );

    // Pass 4: once the failure backoff expires, `failed_chat` is retried and added.
    clock.advance_secs(retry_at - clock.wall_secs());
    // Ensure laptop still holds stock if the first failed Commit spent one.
    passes(&relay, &mut [&mut laptop], 1).await;
    deliver_new(&mut phone.client, &relay, &mut phone.cursor).await;
    phone.client.link_chat_add_due_at = None;
    let used_fourth = phone.add_linked_devices_to_chats().await;
    assert_eq!(used_fourth, 1);
    assert_eq!(leaves_of(&phone, &laptop, &failed_chat, &group), 1);
    assert_eq!(phone.client.sibling_add_retries.next_due(), None);
}

/// Every relay of one chat refuses every Commit. Each Add still spends one of
/// the new device's private KeyPackages, so the chat is tried less and less
/// often, by the direct pass and by gap filling together. Other chats get the
/// device meanwhile, and this one does once its relay takes the Commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chat_whose_relays_refuse_every_add_spends_ever_fewer_key_packages() {
    use cgka_traits::TransportEndpointRejectionCategory::TooLarge;
    const STRICT: &str = "wss://strict.example";
    let clock = crate::test_support::ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    let refused = boxed(|| {
        phone.client.create_group_with_options(
            "refused",
            &[],
            AppCreateGroupOptions {
                relays: Some(vec![STRICT.into()]),
                ..AppCreateGroupOptions::default()
            },
        )
    })
    .await
    .unwrap()
    .operation
    .expect("eligible fixture members");
    let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    hold_key_packages(&relay, &mut phone, &mut laptop).await;
    assert_eq!(taken_from(&phone, &laptop), 0);
    relay.refuse_publishes_of_kind_at(
        transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        STRICT,
        TooLarge,
    );

    // Three hours, looking again each time a gap-fill claim is over.
    const LOOKS: usize = 18;
    for _ in 0..LOOKS {
        pass_once(&relay, &mut [&mut phone, &mut laptop]).await;
        clock.advance_secs(601);
    }
    let taken = taken_from(&phone, &laptop);
    assert!(
        (4..=8).contains(&taken),
        "{taken} KeyPackages spent in {LOOKS} looks"
    );
    assert_eq!(leaves_of(&phone, &laptop, &refused, &group), 0);

    let other = create_chat(&mut phone.client, "other", &[]).await;
    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop],
        3,
        "the other chat gets the laptop",
        |devices| leaves_of(devices[0], devices[1], &other, &group) == 1,
    )
    .await;
    assert_eq!(leaves_of(&phone, &laptop, &refused, &group), 0);

    relay.stop_refusing_publishes();
    clock.advance_secs(3 * 60 * 60);
    passes_until(
        &relay,
        &mut [&mut phone, &mut laptop],
        3,
        "the refused chat gets the laptop",
        |devices| leaves_of(devices[0], devices[1], &refused, &group) == 1,
    )
    .await;
}

/// Both `add_linked_devices_to_chats` and `fill_sibling_chat_gaps` must load
/// epoch-gap holds lazily on their first settings check rather than seeding
/// their settings cache from the pass-start `held` snapshot captured before
/// earlier maintenance steps (Welcome sends, sibling recovery, account seed
/// upkeep). When a preceding maintenance step records a new hold on the device
/// group, a replaced local opt-out must defer the Add until the hold clears.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linked_chat_scans_observe_hold_recorded_after_pass_snapshot() {
    for gap_fill in [false, true] {
        let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
        let chat = create_chat(&mut phone.client, "chat 0", &[]).await;
        let group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        for device in [&mut phone, &mut laptop] {
            converge_device_group(&mut device.client, &relay, &mut device.cursor, &group, 8).await;
        }
        // Leave a Standing::Replaced local opt-out on `phone`: `phone` opted
        // `laptop` out, then `laptop` turned `add_to_all_chats` back on with a
        // newer rename id. Retiring that opt-out requires the device group not
        // to be epoch-gap held.
        let slot_hex = laptop.slot_hex();
        let slot: [u8; 32] = hex::decode(&slot_hex).unwrap().try_into().unwrap();
        boxed(|| {
            phone
                .client
                .update_linked_device_settings(&slot_hex, Some(false), None, None)
        })
        .await
        .unwrap();
        for device in [&mut phone, &mut laptop] {
            converge_device_group(&mut device.client, &relay, &mut device.cursor, &group, 8).await;
        }
        boxed(|| {
            laptop
                .client
                .update_linked_device_settings(&slot_hex, Some(true), None, None)
        })
        .await
        .unwrap();
        for device in [&mut phone, &mut laptop] {
            converge_device_group(&mut device.client, &relay, &mut device.cursor, &group, 8).await;
        }
        assert!(
            phone.roster(&group).devices[&slot]
                .settings
                .add_to_all_chats
        );
        assert_eq!(
            phone
                .storage()
                .device_rename(&slot_hex)
                .unwrap()
                .and_then(|record| record.settings)
                .map(|settings| settings.add_to_all_chats),
            Some(false),
            "phone still retains its replaced local opt-out"
        );
        if gap_fill {
            account_database(&phone.app)
                .execute(
                    "UPDATE device_links SET decided_at = decided_at - ?1",
                    [i64::try_from(LINK_CHAT_ADD_SECS).unwrap()],
                )
                .unwrap();
        }

        // Queue an owed sibling Welcome whose send runs between the pass-start
        // `epoch_gap_held_groups` snapshot and the linked-device chat scans:
        // pause maintenance during `create_chat` so the founding 461 stays
        // uncarried until `send_owed_sibling_welcomes` publishes it below.
        phone.client.pause_maintenance();
        let _trigger_chat = create_chat(&mut phone.client, "trigger", &[]).await;
        phone.client.resume_maintenance();
        assert!(
            !phone
                .client
                .runtime
                .owed_sibling_welcomes(cgka_traits::Timestamp(phone.client.wall_now_seconds()))
                .unwrap()
                .is_empty(),
            "creating trigger chat while relay is unavailable leaves a sibling Welcome owed"
        );
        let taken_before = taken_from(&phone, &laptop);
        assert!(held_from(&phone, &laptop) > 0);

        // Mirror `run_due_maintenance` (`client/mod.rs:2564-2603`): capture
        // `held` before `send_owed_sibling_welcomes`, record a new epoch-gap
        // hold on the device group during that preceding maintenance step, then
        // run the chat scan with the stale pass-start `&held` slice.
        let held = phone.client.epoch_gap_held_groups().unwrap();
        assert!(
            held.is_empty(),
            "device group is not held at the pass-start snapshot"
        );
        let dg_epoch = phone.client.runtime.group_record(&group).unwrap().epoch.0;
        let app_for_hook = phone.app.clone();
        let group_for_hook = group.clone();
        let hold_recorded = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hold_recorded_hook = hold_recorded.clone();
        *relay.on_published.lock().unwrap() = Some(Box::new(move |_| {
            if !hold_recorded_hook.swap(true, std::sync::atomic::Ordering::AcqRel) {
                app_for_hook
                    .account_storage("alice")
                    .unwrap()
                    .app_storage()
                    .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
                        group_id_hex: hex::encode(group_for_hook.as_slice()),
                        stalled_epoch: dg_epoch,
                    }])
                    .unwrap();
            }
        }));
        boxed(|| phone.client.send_owed_sibling_welcomes(&held)).await;
        *relay.on_published.lock().unwrap() = None;
        assert!(
            hold_recorded.load(std::sync::atomic::Ordering::Acquire),
            "preceding send_owed_sibling_welcomes step must publish and record the hold"
        );
        let current_held = phone.client.epoch_gap_held_groups().unwrap();
        assert_eq!(
            current_held,
            vec![group.clone()],
            "device group is now held before the chat scan starts"
        );
        assert!(
            phone
                .client
                .runtime
                .device_group_takes_commit(&group, &held)
                .unwrap(),
            "stale pass-start snapshot alone would still admit the Add"
        );
        assert!(
            !phone
                .client
                .runtime
                .device_group_takes_commit(&group, &current_held)
                .unwrap(),
            "fresh holds must defer the Add"
        );

        let mut selection = Default::default();
        if gap_fill {
            phone.client.device_group_retry_at = None;
            boxed(|| {
                phone
                    .client
                    .fill_sibling_chat_gaps(&held, 1, &mut selection)
            })
            .await;
            assert!(
                phone.client.sibling_chat_gaps.last_ready_targets.is_empty(),
                "newly recorded hold must exclude laptop from gap-fill settings eligibility before group_quiet runs"
            );
            assert!(
                phone.client.device_group_retry_at.is_some(),
                "newly recorded hold observed during gap-fill settings check must schedule a quiet retry"
            );
        } else {
            assert_eq!(
                boxed(|| phone
                    .client
                    .add_linked_devices_to_chats(&held, &mut selection))
                .await,
                0,
                "newly recorded hold must defer add_linked_devices_to_chats"
            );
        }
        assert_eq!(
            taken_from(&phone, &laptop),
            taken_before,
            "newly recorded hold must defer spending private stock (gap_fill={gap_fill})"
        );
        assert_eq!(
            leaves_of(&phone, &laptop, &chat, &group),
            0,
            "newly recorded hold must defer adding laptop to chat (gap_fill={gap_fill})"
        );

        // Once the hold clears, the scan admits the Add cleanly.
        account_database(&phone.app)
            .execute(
                "DELETE FROM account_recovery_epoch_gaps WHERE group_id = ?1",
                [group.as_slice()],
            )
            .unwrap();
        assert!(phone.client.epoch_gap_held_groups().unwrap().is_empty());
        let mut selection = Default::default();
        if gap_fill {
            boxed(|| {
                phone
                    .client
                    .fill_sibling_chat_gaps(&held, 1, &mut selection)
            })
            .await;
            assert_eq!(
                phone.client.sibling_chat_gaps.last_ready_targets,
                vec![slot],
                "clearing the hold must admit laptop as a gap-fill ready target"
            );
        } else {
            assert_eq!(
                boxed(|| phone
                    .client
                    .add_linked_devices_to_chats(&held, &mut selection))
                .await,
                1
            );
        }
        assert_eq!(taken_from(&phone, &laptop), taken_before + 1);
        assert_eq!(leaves_of(&phone, &laptop, &chat, &group), 1);
    }
}

/// After the approving device's MLS Adds confirm and `LinkChatProgress.remaining`
/// reaches `0`, `pending_post_link_sender_work` stays active while owed sibling
/// Welcomes (`kind:461`) and outbound `history_deliveries_owed` (including
/// in-flight Blossom uploads) remain unsettled, then clears cleanly once both
/// settle (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_post_link_sender_work_stays_active_after_link_progress_zero_until_settled() {
    use crate::tests::device_group::history_delivery::{local_blossom, send_text, use_blossom};
    use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;

    // Device groups disabled: always false and silent.
    let disabled_dir = tempfile::tempdir().unwrap();
    AccountHome::open(disabled_dir.path())
        .create_account("alice")
        .unwrap();
    let disabled_app = MarmotApp::with_relay_and_config(
        disabled_dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise().with_device_groups(false),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut disabled_client = disabled_app.client("alice").await.unwrap();
    assert!(!disabled_client.take_pending_post_link_sender_work_changed());
    assert!(!disabled_client.pending_post_link_sender_work().unwrap());
    drop(disabled_client);

    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
    phone = crate::client::boxed(|| reopen(phone)).await;

    let server = local_blossom();
    let chat = create_chat(&mut phone.client, "blossom-chat", &[]).await;
    crate::client::boxed(|| {
        use_blossom(
            &mut phone.client,
            &chat,
            BLOSSOM_LOCATOR_KIND_V1,
            &server.url,
        )
    })
    .await;
    send_text(&mut phone.client, &chat, &"history".repeat(20_000)).await;

    let _group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;

    // Initial seam emits once and reports idle before any post-link Add.
    assert!(phone.client.take_pending_post_link_sender_work_changed());
    assert!(!phone.client.take_pending_post_link_sender_work_changed());
    assert!(!phone.client.pending_post_link_sender_work().unwrap());

    // Run only the post-link Add pass so the MLS Add confirms and
    // `LinkChatProgress.remaining` reaches 0 while 461 and history remain owed.
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    phone.client.sibling_welcome_retry_at.clear();
    let progress = phone.op(DeviceLinkOp::Read).await.chat_progress;
    assert_eq!(
        progress,
        vec![LinkChatProgress {
            slot_id_hex: laptop.slot_hex(),
            on_new_device: false,
            total: 1,
            remaining: 0,
            closed: 0,
        }]
    );

    assert!(phone.client.pending_post_link_sender_work().unwrap());
    assert!(phone.client.take_pending_post_link_sender_work_changed());

    // Simulate maintenance paused: sender work stays active rather than clearing.
    phone.client.pause_maintenance();
    assert!(phone.client.pending_post_link_sender_work().unwrap());
    phone.client.resume_maintenance();

    // A failed 461 send keeps the sibling Welcome owed.
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 1);
    crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
    phone.client.sibling_welcome_retry_at.clear();
    assert!(phone.client.pending_post_link_sender_work().unwrap());
    assert!(!phone.client.take_pending_post_link_sender_work_changed());

    // Send and settle the owed sibling Welcome (kind:461). Because outbound
    // history is still owed, sender work stays `true` (active -> active) and
    // does NOT emit an intermediate change notification.
    crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
    assert!(
        phone
            .client
            .runtime
            .owed_sibling_welcomes(Timestamp(phone.client.wall_now_seconds()))
            .unwrap()
            .is_empty(),
        "owed sibling Welcome settled"
    );
    assert!(phone.client.pending_post_link_sender_work().unwrap());
    assert!(
        !phone.client.take_pending_post_link_sender_work_changed(),
        "intermediate count decrement while staying active must not emit a change"
    );

    // Turn the confirmed sibling add into a Blossom history upload and hold
    // the upload in flight on the Blossom server.
    crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
    let mut hold = server.hold_upload();
    let upload = phone
        .client
        .prepare_history_upload()
        .unwrap()
        .expect("oversized chat history prepares a Blossom upload");
    let upload_task = tokio::spawn(upload.run());
    hold.entered().await;

    // While the Blossom upload is in flight, sender work must stay active.
    assert!(phone.client.pending_post_link_sender_work().unwrap());
    assert!(!phone.client.take_pending_post_link_sender_work_changed());

    // Release the upload and finish sending kind:473; sender work now clears
    // cleanly and emits the active -> idle transition notification.
    hold.release_and_wait_stored().await;
    let outcome = upload_task.await.unwrap();
    assert!(crate::client::boxed(|| phone.client.finish_history_upload(outcome)).await);
    assert!(!phone.client.pending_post_link_sender_work().unwrap());
    assert!(phone.client.take_pending_post_link_sender_work_changed());
    assert!(!phone.client.take_pending_post_link_sender_work_changed());
}

/// On the account worker runtime, `PendingPostLinkSenderWorkChanged` wakes
/// host apps when post-link sender work is active after `LinkChatProgress.remaining`
/// reaches `0`, and again once owed sibling Welcomes and Blossom history
/// deliveries finish so the host can safely re-pause maintenance (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_pending_post_link_sender_work_notifies_and_clears_after_add_confirms() {
    use crate::tests::device_group::history_delivery::{local_blossom, send_text, use_blossom};
    use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;

    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
    phone = crate::client::boxed(|| reopen(phone)).await;

    let server = local_blossom();
    let chat = create_chat(&mut phone.client, "runtime-blossom-chat", &[]).await;
    crate::client::boxed(|| {
        use_blossom(
            &mut phone.client,
            &chat,
            BLOSSOM_LOCATOR_KIND_V1,
            &server.url,
        )
    })
    .await;
    send_text(&mut phone.client, &chat, &"history".repeat(20_000)).await;

    let _group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    phone.client.sibling_welcome_retry_at.clear();

    // Move the confirmed sibling add into `history_deliveries_owed` (Blossom)
    // while keeping the Blossom upload held so the runtime stays active on open.
    crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
    assert!(phone.client.pending_post_link_sender_work().unwrap());

    let account_id_hex = hex::encode(phone.client.runtime.self_id().as_slice());
    let mut hold = server.hold_upload();
    let Device {
        _dir: _phone_dir,
        app: phone_app,
        client: phone_client,
        ..
    } = phone;
    drop(phone_client);

    let runtime = crate::MarmotAppRuntime::new(phone_app);
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    // Confirm the Blossom upload actually entered off-worker HTTP flight and
    // verify the runtime reports pending sender work even with `remaining == 0`.
    tokio::time::timeout(Duration::from_secs(30), hold.entered())
        .await
        .expect("worker starts the Blossom history upload");
    let snapshot = runtime.device_link_snapshot("alice").await.unwrap();
    assert!(
        snapshot
            .chat_progress
            .iter()
            .all(|progress| progress.remaining == 0),
        "LinkChatProgress.remaining must already be 0 while sender work is in flight: {:?}",
        snapshot.chat_progress
    );
    assert!(
        runtime
            .pending_post_link_sender_work("alice")
            .await
            .unwrap(),
        "runtime must report active pending post-link sender work while Blossom upload is held"
    );

    // Consume and assert the active-state startup notification BEFORE
    // releasing the upload so the subsequent idle check cannot pass on a stale
    // startup event.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::PendingPostLinkSenderWorkChanged {
                    account_id_hex: changed_account,
                    ..
                }) if changed_account == account_id_hex => {
                    assert!(
                        runtime
                            .pending_post_link_sender_work("alice")
                            .await
                            .unwrap(),
                        "startup notification while Blossom upload is held must report active work"
                    );
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect("runtime emits active-state PendingPostLinkSenderWorkChanged before upload settles");
    // While the Blossom upload stays held (even after the sibling Welcome
    // settles independently), sender work stays `true` so no extra
    // intermediate `PendingPostLinkSenderWorkChanged` event is emitted.
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    loop {
        match events.try_recv() {
            Ok(crate::MarmotAppEvent::PendingPostLinkSenderWorkChanged {
                account_id_hex: changed_account,
                ..
            }) if changed_account == account_id_hex => {
                panic!(
                    "unexpected intermediate PendingPostLinkSenderWorkChanged while sender work remained active"
                );
            }
            Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
            Err(tokio::sync::broadcast::error::TryRecvError::Closed) => panic!("events closed"),
        }
    }

    // Release the upload and require a subsequent
    // `PendingPostLinkSenderWorkChanged` notification showing idle work.
    hold.release_and_wait_stored().await;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::PendingPostLinkSenderWorkChanged {
                    account_id_hex: changed_account,
                    ..
                }) if changed_account == account_id_hex => {
                    assert!(
                        !runtime
                            .pending_post_link_sender_work("alice")
                            .await
                            .unwrap(),
                        "transition notification after upload settles must report idle"
                    );
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect("runtime emits PendingPostLinkSenderWorkChanged once sender work settles");

    runtime.shutdown().await;
}

/// On the account worker runtime, when an owed sibling Welcome expires past its
/// `deliver_until` bound and an unrelated `select!` arm (such as a benign
/// command that replies without calling `publish_device_group_changes`) runs
/// instead of the deadline arm, the worker's published read-state transition
/// still emits `PendingPostLinkSenderWorkChanged` so event-driven hosts
/// transition to idle (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_pending_post_link_sender_work_announces_expiry_when_another_arm_wins_select() {
    use cgka_traits::StoredMessagePayload;
    use cgka_traits::storage::MessageStorage as _;

    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    let _chat = create_chat(&mut phone.client, "runtime-expiry-chat", &[]).await;
    let _group = link_with(
        &relay,
        &mut phone,
        &mut laptop,
        DeviceLinkChoices {
            bring_history: false,
            ..DeviceLinkChoices::new("Laptop")
        },
    )
    .await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    phone.client.sibling_welcome_retry_at.clear();

    let owed = phone
        .client
        .runtime
        .owed_sibling_welcomes(Timestamp(phone.client.wall_now_seconds()))
        .unwrap();
    assert_eq!(owed.len(), 1);
    let original_record = phone
        .client
        .engine_storage
        .get_message(&owed[0].id)
        .unwrap();
    let StoredMessagePayload::OutboundSiblingWelcome { deliver_until, .. } =
        StoredMessagePayload::decode(&original_record.payload).unwrap()
    else {
        panic!("expected OutboundSiblingWelcome payload");
    };

    let account_id_hex = hex::encode(phone.client.runtime.self_id().as_slice());
    // Keep the relay unavailable so startup maintenance cannot publish and
    // settle the owed sibling Welcome before the manual clock expires it.
    relay.make_endpoints_unavailable(&["wss://relay.example"]);
    let Device {
        _dir: _phone_dir,
        app: phone_app,
        client: phone_client,
        ..
    } = phone;
    drop(phone_client);

    let runtime = crate::MarmotAppRuntime::new(phone_app);
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    runtime.pause_maintenance("alice").await.unwrap();

    // Consume the active-state startup notification and drain any buffered
    // pre-expiry events before advancing the manual clock.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::PendingPostLinkSenderWorkChanged {
                    account_id_hex: changed_account,
                    ..
                }) if changed_account == account_id_hex => {
                    assert!(
                        runtime
                            .pending_post_link_sender_work("alice")
                            .await
                            .unwrap()
                    );
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect("runtime emits active-state PendingPostLinkSenderWorkChanged on open");
    loop {
        match events.try_recv() {
            Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
            Err(tokio::sync::broadcast::error::TryRecvError::Closed) => panic!("events closed"),
        }
    }

    // Advance the manual clock past `deliver_until` while the deadline arm's
    // real-time sleep is still days away, then wake the worker via an
    // unrelated benign command (`PauseMaintenance`, which calls `reply` without
    // calling `publish_device_group_changes`). The loop-top read-state publish
    // seam must still emit `PendingPostLinkSenderWorkChanged` with idle work.
    clock.advance_secs(deliver_until.0.saturating_sub(clock.wall_secs()));
    runtime.pause_maintenance("alice").await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::PendingPostLinkSenderWorkChanged {
                    account_id_hex: changed_account,
                    ..
                }) if changed_account == account_id_hex => {
                    assert!(
                        !runtime
                            .pending_post_link_sender_work("alice")
                            .await
                            .unwrap()
                    );
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect("runtime emits PendingPostLinkSenderWorkChanged when expiry rides an unrelated wake");

    runtime.shutdown().await;
}

/// Outbound `KIND_HISTORY_DELIVERY` sends stay counted in
/// `pending_post_link_sender_work` after `mark_history_delivery_sent` empties
/// `unsent_history_deliveries()` whenever their carrier is still queued behind
/// a pending local device-group commit (`ResolvingLocalPublish`) or retrying
/// in an unresolved outbound fanout (`RetryableUnavailable`), then clear once
/// published and settled (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_post_link_sender_work_counts_queued_and_retryably_unavailable_history_deliveries()
{
    use crate::tests::device_group::history_delivery::send_text;
    use cgka_traits::SendIntent;
    use cgka_traits::storage::OutboundFanoutStorage as _;

    // 1. History delivery queued behind a pending local device-group commit
    // (`ResolvingLocalPublish`) stays counted until drained and published.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let chat = create_chat(&mut phone.client, "queued-history-chat", &[]).await;
        send_text(&mut phone.client, &chat, "hello queued history").await;

        let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
        assert!(phone.client.pending_post_link_sender_work().unwrap());

        // Stage a possibly-exposed local device-group SelfUpdate commit so the
        // device group enters `ResolvingLocalPublish`.
        relay.fail_publishes_as_possibly_exposed();
        let _ = crate::client::boxed(|| {
            phone.client.runtime.send(SendIntent::SelfUpdate {
                group_id: device_group.clone(),
            })
        })
        .await
        .unwrap();
        relay.allow_publishes();
        assert!(
            phone
                .client
                .runtime
                .epoch_state(&device_group)
                .is_some_and(|state| state.is_resolving_local_publish()),
            "device group must enter ResolvingLocalPublish after unresolved SelfUpdate"
        );

        // Driving history deliveries queues `KIND_HISTORY_DELIVERY` behind the
        // pending commit and sets `sent_at`, emptying `unsent_history_deliveries()`.
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
        assert!(
            phone
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .unsent_history_deliveries()
                .unwrap()
                .is_empty(),
            "mark_history_delivery_sent empties unsent_history_deliveries()"
        );
        assert!(
            phone
                .client
                .runtime
                .has_queued_outbound_intents(&device_group)
                .unwrap(),
            "history delivery must be queued in cgka_queued_intents"
        );

        assert!(
            phone.client.pending_post_link_sender_work().unwrap(),
            "queued history delivery must stay active until drained and published"
        );
        assert_eq!(
            phone
                .client
                .pending_post_link_sender_work_with_window()
                .unwrap()
                .0,
            Some(true)
        );

        // Advance past fanout retry backoff and settle the pending commit and
        // queued history delivery; sender work clears once published.
        clock.advance_secs(60);
        let resumed = crate::client::boxed(|| phone.client.runtime.resume_outbound_fanouts())
            .await
            .unwrap();
        crate::client::boxed(|| phone.client.observe_drained_session_events(&resumed))
            .await
            .unwrap();
        crate::client::boxed(|| {
            phone
                .client
                .advance_convergence_after_runtime_sync(&device_group)
        })
        .await
        .unwrap();
        assert!(
            !phone
                .client
                .runtime
                .has_queued_outbound_intents(&device_group)
                .unwrap(),
            "queued history delivery must drain once device-group commit confirms"
        );
        assert!(
            !phone.client.pending_post_link_sender_work().unwrap(),
            "sender work must clear once queued history delivery publishes and settles"
        );
    }

    // 2. History delivery sent while every relay is retryably unavailable
    // (`RetryableUnavailable`) stays active until published and settled.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let chat = create_chat(&mut phone.client, "unavailable-history-chat", &[]).await;
        send_text(&mut phone.client, &chat, "hello unavailable history").await;

        let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
        assert!(phone.client.pending_post_link_sender_work().unwrap());

        // Make every relay retryably unavailable before sending history.
        relay.make_endpoints_unavailable(&["wss://relay.example"]);
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
        assert!(
            phone
                .app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .unsent_history_deliveries()
                .unwrap()
                .is_empty(),
            "mark_history_delivery_sent empties unsent_history_deliveries()"
        );
        let unresolved_fanouts = phone
            .client
            .engine_storage
            .list_outbound_fanouts_for_group(&device_group)
            .unwrap();
        assert!(
            unresolved_fanouts.iter().any(|fanout| {
                let outcome = fanout.outcome();
                outcome.accepted_targets == 0 && outcome.outstanding_targets > 0
            }),
            "history delivery must leave an unresolved outbound fanout"
        );

        assert!(
            phone.client.pending_post_link_sender_work().unwrap(),
            "retryably unavailable history delivery must stay active until published"
        );
        assert_eq!(
            phone
                .client
                .pending_post_link_sender_work_with_window()
                .unwrap()
                .0,
            Some(true)
        );

        // Restore the relay, advance past retry backoff, and settle the fanout.
        relay.make_endpoints_unavailable(&[]);
        clock.advance_secs(60);
        let resumed = crate::client::boxed(|| phone.client.runtime.resume_outbound_fanouts())
            .await
            .unwrap();
        crate::client::boxed(|| phone.client.observe_drained_session_events(&resumed))
            .await
            .unwrap();
        assert!(
            phone
                .client
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group)
                .unwrap()
                .is_empty(),
            "settled history-delivery fanout must be acknowledged and deleted"
        );
        assert!(
            !phone.client.pending_post_link_sender_work().unwrap(),
            "sender work must clear once retryably unavailable history delivery publishes"
        );
    }
}

/// Outbound history rows for a sibling with `bring_history = false`, a deleted
/// chat, or a removed sibling must be filtered out of
/// `pending_post_link_sender_work` rather than pinning it `true`
/// (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_post_link_sender_work_filters_unwanted_history_deleted_chat_and_removed_sibling() {
    // 1. `bring_history = false`: confirmed sibling add and raw owed history
    // row must not keep `pending_post_link_sender_work` active once the
    // sibling Welcome settles.
    {
        let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
        let chat = create_chat(&mut phone.client, "no-history-chat", &[]).await;
        let _group = link_with(
            &relay,
            &mut phone,
            &mut laptop,
            DeviceLinkChoices {
                bring_history: false,
                ..DeviceLinkChoices::new("Laptop")
            },
        )
        .await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        phone.client.sibling_welcome_retry_at.clear();

        assert!(phone.client.pending_post_link_sender_work().unwrap());

        phone
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .owe_history_delivery(
                &hex::encode(chat.as_slice()),
                &laptop.slot_hex(),
                phone.client.wall_now_seconds(),
            )
            .unwrap();
        assert!(phone.client.pending_post_link_sender_work().unwrap());

        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }

    // 2. Deleted chat: owed history rows for a locally deleted chat must not
    // count as pending sender work.
    {
        let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
        let chat = create_chat(&mut phone.client, "deleted-chat", &[]).await;
        let _group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        phone
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .owe_history_delivery(
                &hex::encode(chat.as_slice()),
                &laptop.slot_hex(),
                phone.client.wall_now_seconds(),
            )
            .unwrap();
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
        assert!(phone.client.pending_post_link_sender_work().unwrap());

        assert!(
            crate::client::boxed(|| phone.client.delete_group_local(&chat))
                .await
                .unwrap()
        );
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }

    // 3. Removed sibling: once removed, both owed sibling Welcomes and owed
    // history rows for that sibling drop out of pending sender work.
    {
        let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
        let chat = create_chat(&mut phone.client, "removed-sibling-chat", &[]).await;
        let _group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        phone.client.sibling_welcome_retry_at.clear();
        phone
            .app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .owe_history_delivery(
                &hex::encode(chat.as_slice()),
                &laptop.slot_hex(),
                phone.client.wall_now_seconds(),
            )
            .unwrap();
        assert!(phone.client.pending_post_link_sender_work().unwrap());

        let laptop_slot = laptop.slot_hex();
        crate::client::boxed(|| phone.client.remove_linked_device(&laptop_slot))
            .await
            .unwrap();
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }
}

/// Expired sibling Welcomes (including `WallClockWindow` rollback tracking on
/// expired-only rows), condemned ratchet-tree blobs, and withdrawn Welcomes
/// drop out of `pending_post_link_sender_work` while keeping the read strictly
/// read-only with zero SQLite mutations (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_post_link_sender_work_handles_expired_condemned_and_withdrawn_welcomes_read_only()
{
    use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;
    use cgka_traits::message::SiblingWelcomeOrigin;
    use cgka_traits::ratchet_tree_reference::{
        OutboundRatchetTreeBlob, OutboundRatchetTreeBlobState, RATCHET_TREE_REFERENCE_VERSION,
        RatchetTreeLocator, RatchetTreeReference,
    };
    use cgka_traits::storage::{MessageStorage as _, RatchetTreeCustodyStorage as _};
    use cgka_traits::{MessageState, StoredMessagePayload};

    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    let _chat = create_chat(&mut phone.client, "expiry-chat", &[]).await;
    let _group = link_with(
        &relay,
        &mut phone,
        &mut laptop,
        DeviceLinkChoices {
            bring_history: false,
            ..DeviceLinkChoices::new("Laptop")
        },
    )
    .await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    phone.client.sibling_welcome_retry_at.clear();

    let owed = phone
        .client
        .runtime
        .owed_sibling_welcomes(Timestamp(phone.client.wall_now_seconds()))
        .unwrap();
    assert_eq!(owed.len(), 1);
    let owed_welcome = &owed[0];
    let original_record = phone
        .client
        .engine_storage
        .get_message(&owed_welcome.id)
        .unwrap();
    let StoredMessagePayload::OutboundSiblingWelcome {
        welcome: welcome_bytes,
        key_package_ref,
        deliver_until,
        carrier,
        origin,
    } = StoredMessagePayload::decode(&original_record.payload).unwrap()
    else {
        panic!("expected OutboundSiblingWelcome payload");
    };
    let SiblingWelcomeOrigin::ConfirmedCommit(origin_id) = origin.clone() else {
        panic!("expected ConfirmedCommit origin");
    };

    // 1. Before expiry: active with exact expiry bound.
    let (work, window) = phone
        .client
        .pending_post_link_sender_work_with_window()
        .unwrap();
    assert_eq!(work, Some(true));
    assert_eq!(window.until, Some(deliver_until));

    // 2. Past `deliver_until`: clears to `false` and `WallClockWindow` retains
    // `from: Timestamp(now)` so a wall-clock rollback invalidates the cache.
    let before_advance_ms = clock.wall_ms();
    clock.advance_secs(deliver_until.0.saturating_sub(clock.wall_secs()));
    let expired_now = Timestamp(phone.client.wall_now_seconds());
    let (expired_work, expired_window) = phone
        .client
        .pending_post_link_sender_work_with_window()
        .unwrap();
    assert_eq!(expired_work, Some(false));
    assert_eq!(
        expired_window,
        marmot_session::WallClockWindow {
            from: expired_now,
            until: None,
        }
    );
    assert!(!expired_window.contains(Timestamp(expired_now.0.saturating_sub(1))));

    // Rolling clock back restores the unexpired Welcome (read did not retire it).
    clock.set_wall_ms(before_advance_ms);
    assert!(phone.client.pending_post_link_sender_work().unwrap());

    // 3. Condemned ratchet-tree blob expires the sibling Welcome immediately.
    let blob_sha256 = [0xAB; 32];
    let mut decoded_welcome = marmot_session::SiblingWelcome::decode(&welcome_bytes).unwrap();
    decoded_welcome.ratchet_tree = Some(RatchetTreeReference {
        version: RATCHET_TREE_REFERENCE_VERSION,
        blob_sha256,
        blob_size: 128,
        available_until: deliver_until.0 + 1_000,
        locators: vec![RatchetTreeLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
            value: format!("https://blossom.example/{}", hex::encode(blob_sha256)),
        }],
    });
    let mut condemned_record = original_record.clone();
    condemned_record.payload = StoredMessagePayload::outbound_sibling_welcome(
        decoded_welcome.encode().unwrap(),
        key_package_ref,
        deliver_until,
        carrier,
        origin,
    )
    .encode()
    .unwrap();
    phone
        .client
        .engine_storage
        .put_message(&condemned_record)
        .unwrap();
    phone
        .client
        .engine_storage
        .put_outbound_ratchet_tree_blob(&OutboundRatchetTreeBlob {
            blob_sha256,
            blob_size: 128,
            group_id: original_record.group_id.clone(),
            source_epoch: original_record.epoch,
            target_epoch: original_record.epoch,
            origin_commit_id: Some(origin_id.clone()),
            ciphertext: Vec::new(),
            upload_secret_key: [0x55; 32],
            locators: Vec::new(),
            attempted_locators: Vec::new(),
            state: OutboundRatchetTreeBlobState::Condemned,
            created_at: clock.wall_secs(),
            uploaded_at: None,
            available_until: Some(deliver_until.0 + 1_000),
            last_verified_at: None,
            repair_attempts: 0,
            delete_attempts: 0,
            next_retry_at: None,
            condemn_reason: Some("test_condemned".into()),
        })
        .unwrap();
    assert!(!phone.client.pending_post_link_sender_work().unwrap());
    phone
        .client
        .engine_storage
        .put_message(&original_record)
        .unwrap();
    assert!(phone.client.pending_post_link_sender_work().unwrap());

    // 4. Read-only guarantee: a withdrawn Welcome (even with a persisted
    // carrier) is excluded without mutating `cgka_messages`.
    assert!(
        phone
            .client
            .runtime
            .carry_sibling_welcome(&owed_welcome.id, &[0xCC; 32])
            .unwrap()
    );
    phone
        .client
        .engine_storage
        .update_message_state(&origin_id, MessageState::EpochInvalidated)
        .unwrap();
    {
        let connection = account_database(&phone.app);
        connection
            .execute_batch(
                "CREATE TRIGGER fail_cgka_messages_update_on_read BEFORE UPDATE ON cgka_messages
                 BEGIN SELECT RAISE(ABORT, 'read must not mutate cgka_messages'); END;",
            )
            .unwrap();
    }
    let (withdrawn_work, _) = phone
        .client
        .pending_post_link_sender_work_with_window()
        .unwrap();
    assert_eq!(withdrawn_work, Some(false));
    assert!(!phone.client.pending_post_link_sender_work().unwrap());
    assert_eq!(
        phone
            .client
            .engine_storage
            .get_message(&owed_welcome.id)
            .unwrap()
            .state,
        MessageState::Sent,
        "read must leave withdrawn Welcome state untouched in storage"
    );
}

/// After a restart with deferred hydration, an unhydrated device group leaves
/// `ReadState` unsettled/absent (so host reads fall back to the hydrating
/// worker command rather than falsely reporting `false`), and unhydrated chats
/// with confirmed origins or persisted carriers still count as pending sender
/// work (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_post_link_sender_work_survives_restart_with_unhydrated_device_group_and_chats() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat_uncarried = create_chat(&mut phone.client, "unhydrated-uncarried", &[]).await;
    let chat_carried = create_chat(&mut phone.client, "unhydrated-carried", &[]).await;
    let _group = link_with(
        &relay,
        &mut phone,
        &mut laptop,
        DeviceLinkChoices {
            bring_history: false,
            ..DeviceLinkChoices::new("Laptop")
        },
    )
    .await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    phone.client.link_chat_add_due_at = None;
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    phone.client.sibling_welcome_retry_at.clear();

    // Carry one sibling Welcome durably before restart; in-memory carrier
    // state will be gone after reopen.
    let owed = phone
        .client
        .runtime
        .owed_sibling_welcomes(Timestamp(phone.client.wall_now_seconds()))
        .unwrap();
    assert_eq!(owed.len(), 2);
    let uncarried_welcome_id = owed
        .iter()
        .find(|welcome| welcome.group_id == chat_uncarried)
        .expect("uncarried chat has an owed sibling Welcome")
        .id
        .clone();
    let carried_welcome_id = owed
        .iter()
        .find(|welcome| welcome.group_id == chat_carried)
        .expect("carried chat has an owed sibling Welcome")
        .id
        .clone();
    assert!(
        phone
            .client
            .runtime
            .carry_sibling_welcome(&carried_welcome_id, &[0xDD; 32])
            .unwrap()
    );

    let Device {
        _dir: _phone_dir,
        app: phone_app,
        client: phone_client,
        ..
    } = phone;
    drop(phone_client);

    // Reopen with deferred hydration so neither the device group nor either
    // chat is hydrated yet.
    let plane = MarmotRelayPlane::new(None, relay.clone());
    let mut deferred = phone_app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    assert!(matches!(
        deferred.loaded_device_group_exchange().unwrap(),
        crate::client::device_group::LoadedExchange::Unhydrated
    ));
    for chat in [&chat_uncarried, &chat_carried] {
        assert!(matches!(
            deferred.runtime.group_record(chat),
            Err(marmot_session::AccountError::Session(
                marmot_session::SessionError::Engine(
                    cgka_traits::error::EngineError::GroupNotHydrated(_)
                )
            ))
        ));
    }

    // Read-only view stays absent (`None`) instead of falsely reporting idle,
    // keeping `ReadState` unsettled so host reads fall back to the worker.
    assert_eq!(
        deferred
            .pending_post_link_sender_work_with_window()
            .unwrap(),
        (None, marmot_session::WallClockWindow::ALWAYS)
    );
    let (sender, reader) = crate::client::read_state::read_state_channel();
    deferred.start_read_state(sender, Arc::default());
    // Close the initial unit and publish while the device group is still
    // unhydrated so `dirty.all` is consumed while `unsettled_account` stays true.
    deferred.close_read_state_unit();
    deferred.publish_read_state();
    assert!(
        reader
            .subscribe()
            .borrow()
            .pending_post_link_sender_work()
            .is_none(),
        "unhydrated device group must keep ReadState absent so host reads fall back to worker"
    );
    assert!(
        deferred
            .clean_read_state_pending_post_link_sender_work()
            .is_none()
    );

    // The hydrating worker read hydrates only the device group while both
    // chats remain unhydrated, and reports active pending sender work.
    assert!(deferred.pending_post_link_sender_work().unwrap());
    for chat in [&chat_uncarried, &chat_carried] {
        assert!(matches!(
            deferred.runtime.group_record(chat),
            Err(marmot_session::AccountError::Session(
                marmot_session::SessionError::Engine(
                    cgka_traits::error::EngineError::GroupNotHydrated(_)
                )
            ))
        ));
    }

    // Because `unsettled_account` stayed true while unhydrated, the next
    // publish settles `ReadState` automatically with no extra dirty mark.
    deferred.publish_read_state();
    let published = reader
        .subscribe()
        .borrow()
        .pending_post_link_sender_work()
        .expect("hydrated device group settles ReadState");
    assert!(published.unwrap());
    assert_eq!(
        deferred.clean_read_state_pending_post_link_sender_work(),
        Some(true)
    );

    // When an origin commit is Held (either not yet `Processed` or missing
    // from `cgka_messages`), a Welcome with `carrier.is_some()` stays counted
    // while one with `carrier.is_none()` is excluded.
    use cgka_traits::message::SiblingWelcomeOrigin;
    use cgka_traits::storage::MessageStorage as _;
    use cgka_traits::{MessageId, MessageRecord, MessageState, StoredMessagePayload};

    let uncarried_record = deferred
        .engine_storage
        .get_message(&uncarried_welcome_id)
        .unwrap();
    let carried_record = deferred
        .engine_storage
        .get_message(&carried_welcome_id)
        .unwrap();
    let extract_origin = |record: &MessageRecord| {
        let StoredMessagePayload::OutboundSiblingWelcome {
            origin: SiblingWelcomeOrigin::ConfirmedCommit(origin_id),
            ..
        } = StoredMessagePayload::decode(&record.payload).unwrap()
        else {
            panic!("expected ConfirmedCommit OutboundSiblingWelcome payload");
        };
        origin_id
    };
    let uncarried_origin_id = extract_origin(&uncarried_record);
    let carried_origin_id = extract_origin(&carried_record);

    deferred
        .engine_storage
        .update_message_state(&uncarried_origin_id, MessageState::Sent)
        .unwrap();
    deferred
        .engine_storage
        .update_message_state(&carried_origin_id, MessageState::Sent)
        .unwrap();
    assert!(
        deferred.pending_post_link_sender_work().unwrap(),
        "Held (non-Processed) origin commit must still count carrier.is_some()"
    );

    let rewrite_missing_origin = |mut record: MessageRecord, missing_byte: u8| {
        let StoredMessagePayload::OutboundSiblingWelcome {
            welcome,
            key_package_ref,
            deliver_until,
            carrier,
            ..
        } = StoredMessagePayload::decode(&record.payload).unwrap()
        else {
            panic!("expected OutboundSiblingWelcome payload");
        };
        record.payload = StoredMessagePayload::outbound_sibling_welcome(
            welcome,
            key_package_ref,
            deliver_until,
            carrier,
            SiblingWelcomeOrigin::ConfirmedCommit(MessageId::new(vec![missing_byte; 32])),
        )
        .encode()
        .unwrap();
        deferred.engine_storage.put_message(&record).unwrap();
    };
    rewrite_missing_origin(uncarried_record.clone(), 0xE1);
    rewrite_missing_origin(carried_record, 0xE2);
    assert!(
        deferred.pending_post_link_sender_work().unwrap(),
        "Held (missing) origin commit must still count carrier.is_some()"
    );

    // Once the carried Welcome settles, the remaining uncarried Welcome with
    // a Held (missing or non-Processed) origin commit must NOT keep sender work
    // active; confirming its origin commit makes it active again.
    deferred
        .engine_storage
        .update_message_state(&carried_welcome_id, MessageState::Processed)
        .unwrap();
    assert!(
        !deferred.pending_post_link_sender_work().unwrap(),
        "Held (missing) origin commit must exclude carrier.is_none()"
    );
    deferred
        .engine_storage
        .put_message(&uncarried_record)
        .unwrap();
    assert!(
        !deferred.pending_post_link_sender_work().unwrap(),
        "Held (non-Processed) origin commit must exclude carrier.is_none()"
    );
    deferred
        .engine_storage
        .update_message_state(&uncarried_origin_id, MessageState::Processed)
        .unwrap();
    assert!(
        deferred.pending_post_link_sender_work().unwrap(),
        "confirmed origin commit on an unhydrated chat must count carrier.is_none()"
    );
}

/// History expiry uses one decision across counting, detached Blossom upload
/// preparation/completion, per-carrier multi-bundle sends, withdrawal/failure
/// handoff, and retention cleanup (mdk#5232):
/// 1. A detached Blossom upload that finishes past the retention boundary does
///    not publish a carrier and settles the expired owed row, matching the
///    getter's idle report.
/// 2. Maintenance retention cleanup preserves the send-to-destination mapping
///    for a still-retrying carrier past retention so the getter stays active
///    until the carrier actually settles, and does not resurrect an expired
///    owed row if that carrier later fails terminally.
/// 3. Direct expiry guards without prior maintenance cleanup forget unpruned
///    expired rows on terminal failure, `prepare_history_upload`, and
///    `history_delivery_withdrawn`.
/// 4. A multi-bundle history whose clock crosses the retention boundary during
///    bundle 1's publish stops before bundle 2, forgets the expired owed row,
///    and preserves bundle 1's send mapping.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_post_link_sender_work_aligns_history_expiry_across_uploads_and_retrying_sends() {
    use crate::tests::device_group::history_delivery::{local_blossom, send_text, use_blossom};
    use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;
    use cgka_traits::storage::OutboundFanoutStorage as _;

    // 1. Detached Blossom upload finishing past expiry refuses to publish.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
        phone = crate::client::boxed(|| reopen(phone)).await;

        let server = local_blossom();
        let chat = create_chat(&mut phone.client, "expired-upload-chat", &[]).await;
        crate::client::boxed(|| {
            use_blossom(
                &mut phone.client,
                &chat,
                BLOSSOM_LOCATOR_KIND_V1,
                &server.url,
            )
        })
        .await;
        send_text(&mut phone.client, &chat, &"history".repeat(20_000)).await;

        let _group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

        let mut hold = server.hold_upload();
        let upload = phone
            .client
            .prepare_history_upload()
            .unwrap()
            .expect("oversized chat history prepares a Blossom upload");
        let upload_task = tokio::spawn(upload.run());
        hold.entered().await;

        assert!(phone.client.pending_post_link_sender_work().unwrap());

        // Cross the retention boundary while the upload is held off-worker and
        // before maintenance has pruned `history_deliveries_owed`. The
        // read-only getter must keep the running HTTP job reported as active
        // without cancelling it; cancellation runs on the explicit worker /
        // maintenance seam.
        clock.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
        let storage = phone.app.account_storage("alice").unwrap().app_storage();
        assert_eq!(
            storage.unsent_history_deliveries().unwrap().len(),
            1,
            "owed row is still unpruned before maintenance runs"
        );
        assert!(
            phone.client.pending_post_link_sender_work().unwrap(),
            "expired upload must stay reported active while its detached HTTP job is still running"
        );
        assert!(
            !upload_task.is_finished(),
            "read-only pending_post_link_sender_work must not cancel an active upload"
        );
        phone
            .client
            .cancel_expired_or_invalid_active_history_upload();

        let outcome = upload_task.await.unwrap();
        drop(hold);
        assert!(
            !phone.client.pending_post_link_sender_work().unwrap(),
            "getter clears once the expired detached HTTP job has stopped"
        );
        let published_before = relay.published_event_ids().len();
        assert!(
            crate::client::boxed(|| phone.client.finish_history_upload(outcome)).await,
            "expired upload completion settles cleanly"
        );
        assert_eq!(
            relay.published_event_ids().len(),
            published_before,
            "expired detached upload must not publish a kind:473 carrier"
        );
        assert!(
            storage.unsent_history_deliveries().unwrap().is_empty(),
            "expired owed row must be forgotten instead of remaining queued"
        );
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }

    // 2. Maintenance retention cleanup preserves the send-to-destination
    // mapping for a still-retrying carrier until it settles.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let chat = create_chat(&mut phone.client, "retrying-expired-chat", &[]).await;
        send_text(&mut phone.client, &chat, "hello retrying past retention").await;

        let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;

        relay.make_endpoints_unavailable(&["wss://relay.example"]);
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
        assert!(phone.client.pending_post_link_sender_work().unwrap());

        // Advance past retention and run maintenance while the carrier fanout
        // is still retrying: the send mapping and active state must survive.
        clock.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
        assert!(
            !phone
                .client
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group)
                .unwrap()
                .is_empty(),
            "carrier fanout is still retrying"
        );
        assert!(
            phone.client.pending_post_link_sender_work().unwrap(),
            "retention cleanup must not drop the mapping of a still-retrying carrier"
        );

        // When the carrier later fails terminally after expiry, it settles to
        // idle without resurrecting the expired owed row, retires its durable
        // fanout, and consumes its send mapping immediately.
        relay.make_endpoints_unavailable(&[]);
        relay.reject_publishes_of_kind_as_too_large(
            transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        );
        clock.advance_secs(60);
        let resumed = crate::client::boxed(|| phone.client.runtime.resume_outbound_fanouts())
            .await
            .unwrap();
        assert_eq!(resumed.failed_app_messages.len(), 1);
        let failed_event_id = resumed.failed_app_messages[0].app_event_id.clone();
        let err = crate::client::boxed(|| phone.client.observe_drained_session_events(&resumed))
            .await
            .unwrap_err();
        assert!(
            matches!(err, crate::AppError::EventTooLarge { .. }),
            "unexpected terminal failure outcome: {err:?}"
        );

        let storage = phone.app.account_storage("alice").unwrap().app_storage();
        assert!(
            storage.unsent_history_deliveries().unwrap().is_empty(),
            "expired owed history must not be restored on terminal failure"
        );
        assert!(
            phone
                .client
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group)
                .unwrap()
                .is_empty(),
            "acknowledged terminal failure fanout must be retired"
        );
        assert_eq!(
            storage
                .history_delivery_send_destination(&failed_event_id)
                .unwrap(),
            None,
            "handled terminal failure consumes its send mapping atomically"
        );
        assert!(
            !phone.client.pending_post_link_sender_work().unwrap(),
            "sender work clears once the still-retrying carrier settles"
        );
    }

    // 3. Direct expiry guards without prior maintenance cleanup:
    //    (a) terminal failure deletes an unpruned expired owed row instead of restoring it,
    //    (b) `prepare_history_upload` returns `None` and forgets an expired Blossom row,
    //    (c) `history_delivery_withdrawn` forgets an expired owed row instead of restoring it.
    {
        // 3a. Terminal failure after expiry while `history_deliveries_owed` still holds the row.
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let chat = create_chat(&mut phone.client, "direct-expired-failure-chat", &[]).await;
        send_text(&mut phone.client, &chat, "hello unpruned expired failure").await;

        let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;

        relay.make_endpoints_unavailable(&["wss://relay.example"]);
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
        let storage = phone.app.account_storage("alice").unwrap().app_storage();
        let carrier_event_id = storage
            .device_group_messages()
            .unwrap()
            .into_iter()
            .rfind(|(.., kind)| *kind == crate::history_delivery::KIND_HISTORY_DELIVERY)
            .map(|(_, app_event_id, _, _)| app_event_id)
            .expect("kind:473 send is recorded");

        // Advance past retention WITHOUT running `drive_history_deliveries()`
        // so the expired `history_deliveries_owed` row is still unpruned.
        clock.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
        assert!(
            storage
                .history_delivery_send_owed_row(&carrier_event_id)
                .unwrap()
                .is_some(),
            "expired owed row must still be present before history_delivery_failed runs"
        );

        relay.make_endpoints_unavailable(&[]);
        relay.reject_publishes_of_kind_as_too_large(
            transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        );
        let resumed = crate::client::boxed(|| phone.client.runtime.resume_outbound_fanouts())
            .await
            .unwrap();
        assert_eq!(resumed.failed_app_messages.len(), 1);
        let err = crate::client::boxed(|| phone.client.observe_drained_session_events(&resumed))
            .await
            .unwrap_err();
        assert!(matches!(err, crate::AppError::EventTooLarge { .. }));
        assert!(
            storage.unsent_history_deliveries().unwrap().is_empty(),
            "history_delivery_failed must not restore an expired owed row"
        );
        assert_eq!(
            storage
                .history_delivery_send_owed_row(&carrier_event_id)
                .unwrap(),
            None,
            "history_delivery_failed must delete the expired owed row"
        );
        assert!(
            phone
                .client
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group)
                .unwrap()
                .is_empty(),
            "expired terminal failure fanout must retire once handled"
        );
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }
    {
        // 3b. `prepare_history_upload` forgets an expired Blossom-owed row directly.
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
        phone = crate::client::boxed(|| reopen(phone)).await;

        let server = local_blossom();
        let chat = create_chat(&mut phone.client, "expired-prepare-upload-chat", &[]).await;
        crate::client::boxed(|| {
            use_blossom(
                &mut phone.client,
                &chat,
                BLOSSOM_LOCATOR_KIND_V1,
                &server.url,
            )
        })
        .await;
        send_text(&mut phone.client, &chat, &"history".repeat(20_000)).await;

        let _group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

        let storage = phone.app.account_storage("alice").unwrap().app_storage();
        clock.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
        assert_eq!(storage.unsent_history_deliveries().unwrap().len(), 1);
        assert!(
            phone.client.prepare_history_upload().unwrap().is_none(),
            "prepare_history_upload must skip and forget an expired Blossom row"
        );
        assert!(
            storage.unsent_history_deliveries().unwrap().is_empty(),
            "prepare_history_upload must delete the expired owed row"
        );
    }
    {
        // 3c. `history_delivery_withdrawn` forgets an unpruned expired owed row.
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let chat = create_chat(&mut phone.client, "expired-withdrawn-chat", &[]).await;
        send_text(&mut phone.client, &chat, "hello expired withdrawal").await;

        let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

        let storage = phone.app.account_storage("alice").unwrap().app_storage();
        let (_, app_event_id, message_id_hex, _) = storage
            .device_group_messages()
            .unwrap()
            .into_iter()
            .rfind(|(.., kind)| *kind == crate::history_delivery::KIND_HISTORY_DELIVERY)
            .expect("sent kind:473 is recorded");
        let message_id = cgka_traits::MessageId::new(hex::decode(message_id_hex.unwrap()).unwrap());

        clock.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
        assert!(
            storage
                .history_delivery_send_owed_row(&app_event_id)
                .unwrap()
                .is_some(),
            "expired owed row must still be present before withdrawal runs"
        );
        phone
            .client
            .history_delivery_withdrawn(&device_group, &message_id)
            .unwrap();
        assert!(
            storage.unsent_history_deliveries().unwrap().is_empty(),
            "withdrawing an expired history delivery must not restore it"
        );
        assert_eq!(
            storage
                .history_delivery_send_owed_row(&app_event_id)
                .unwrap(),
            None
        );
        assert_eq!(
            storage
                .history_delivery_send_destination(&app_event_id)
                .unwrap(),
            None
        );
    }

    // 4. Multi-bundle history crossing the retention boundary during bundle 1's
    // publish stops before bundle 2, forgets the expired owed row, and preserves
    // bundle 1's send mapping.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let chat = create_chat(&mut phone.client, "multi-bundle-expiry-chat", &[]).await;
        let chat_hex = hex::encode(chat.as_slice());
        // Two 15 KB messages exceed one inline bundle so delivery splits into 2 bundles.
        let body = "x".repeat(15_000);
        for index in 0..2 {
            send_text(&mut phone.client, &chat, &format!("{index}{body}")).await;
        }

        let _device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;

        let published_before = relay.published_event_ids().len();
        let (first_bundle_entered, release_first_bundle) =
            relay.hold_next_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE);
        let clock_for_publish = clock.clone();
        let advance_during_first_publish = async move {
            first_bundle_entered.notified().await;
            clock_for_publish.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
            release_first_bundle.notify_one();
        };
        tokio::join!(
            crate::client::boxed(|| phone.client.drive_history_deliveries()),
            advance_during_first_publish,
        );

        assert_eq!(
            relay.published_event_ids().len(),
            published_before + 1,
            "second bundle must not publish after clock crosses retention during first bundle"
        );
        let storage = phone.app.account_storage("alice").unwrap().app_storage();
        assert!(
            storage.unsent_history_deliveries().unwrap().is_empty(),
            "expired multi-bundle owed row must be forgotten when stopping mid-send"
        );
        let sent_deliveries: Vec<String> = storage
            .device_group_messages()
            .unwrap()
            .into_iter()
            .filter(|(.., kind)| *kind == crate::history_delivery::KIND_HISTORY_DELIVERY)
            .map(|(_, app_event_id, _, _)| app_event_id)
            .collect();
        assert_eq!(
            sent_deliveries.len(),
            1,
            "only the first bundle's carrier should be recorded"
        );
        assert_eq!(
            storage
                .history_delivery_send_destination(&sent_deliveries[0])
                .unwrap()
                .map(|(group_hex, _)| group_hex),
            Some(chat_hex),
            "already-handed-off first bundle must retain its send mapping"
        );
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }
}

/// A failed history-delivery send stays visible in `pending_post_link_sender_work`
/// across the handoff back to `history_deliveries_owed`, covering both:
/// 1. Restart replay when a terminal 0-ack fanout (`outstanding_targets == 0`)
///    is still stored before `resume_outbound_fanouts` runs.
/// 2. A storage error in `history_delivery_failed` followed by a process restart
///    (`reopen`): the terminal 0-ack fanout remains durable until storage heals
///    and replay restores the unsent row and retries delivery (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_post_link_sender_work_keeps_failed_send_visible_across_restart_and_restore_error()
{
    use crate::tests::device_group::history_delivery::send_text;
    use cgka_traits::storage::OutboundFanoutStorage as _;
    use cgka_traits::{
        TransportEndpointFailure, TransportEndpointFailureKind, TransportEndpointRejectionCategory,
    };

    // 1. Terminal 0-ack fanout stays active across restart until replayed and
    // restored back to owed work.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let chat = create_chat(&mut phone.client, "restart-terminal-fanout-chat", &[]).await;
        send_text(&mut phone.client, &chat, "hello terminal restart replay").await;

        let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;

        relay.make_endpoints_unavailable(&["wss://relay.example"]);
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

        // Model a crash after persisting terminal target rejection (0 acks,
        // 0 outstanding) before `retire_outbound_fanout_if_settled` deletes it.
        let mut fanouts = phone
            .client
            .engine_storage
            .list_outbound_fanouts_for_group(&device_group)
            .unwrap();
        assert_eq!(fanouts.len(), 1);
        let mut fanout = fanouts.remove(0);
        let endpoint = fanout.request().target.endpoints()[0].clone();
        fanout
            .mark_attempt_started_at(0, clock.wall_secs() * 1_000)
            .unwrap();
        fanout
            .record_target_failure(
                0,
                TransportEndpointFailure {
                    pre_send: false,
                    size_class: None,
                    required_pow_difficulty: None,
                    endpoint,
                    reason: "relay terminally rejected history delivery".into(),
                    kind: TransportEndpointFailureKind::TerminalRejected,
                    rejection_category: Some(TransportEndpointRejectionCategory::Blocked),
                },
            )
            .unwrap();
        let outcome = fanout.outcome();
        assert_eq!(outcome.accepted_targets, 0);
        assert_eq!(outcome.outstanding_targets, 0);
        assert!(outcome.fanout_complete);
        phone
            .client
            .engine_storage
            .put_outbound_fanout(&fanout)
            .unwrap();

        // Reopen the client to simulate restart before replay runs.
        phone = crate::client::boxed(|| reopen(phone)).await;
        let storage = phone.app.account_storage("alice").unwrap().app_storage();
        assert!(
            storage.unsent_history_deliveries().unwrap().is_empty(),
            "owed row is still marked sent before replay runs"
        );
        assert!(
            phone.client.pending_post_link_sender_work().unwrap(),
            "terminal 0-ack fanout must stay active across restart before replay"
        );
        assert_eq!(
            phone
                .client
                .pending_post_link_sender_work_with_window()
                .unwrap()
                .0,
            Some(true)
        );

        // Replay hands the terminal 0-ack fanout back to `history_deliveries_owed`
        // without republishing and retires the durable fanout once acknowledged.
        assert!(
            phone
                .client
                .runtime
                .has_pending_outbound_fanouts(&device_group)
                .unwrap()
        );
        assert_eq!(
            phone
                .client
                .runtime
                .outbound_fanout_retry_delay_ms(&device_group)
                .unwrap(),
            None
        );
        relay.make_endpoints_unavailable(&[]);
        let published_before_replay = relay.published_event_ids().len();
        let resumed = crate::client::boxed(|| phone.client.runtime.resume_outbound_fanouts())
            .await
            .unwrap();
        assert_eq!(resumed.failed_app_messages.len(), 1);
        assert_eq!(resumed.failures.len(), 1);
        assert!(!resumed.failures[0].reason.is_empty());
        assert_eq!(relay.published_event_ids().len(), published_before_replay);
        let replay_err =
            crate::client::boxed(|| phone.client.observe_drained_session_events(&resumed))
                .await
                .unwrap_err();
        assert!(
            matches!(replay_err, crate::AppError::Publish(_)),
            "expected preserved publish failure on replay, got {replay_err:?}"
        );
        assert!(
            phone
                .client
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group)
                .unwrap()
                .is_empty(),
            "durable terminal failure fanout must be retired once acknowledged"
        );
        assert_eq!(
            storage.unsent_history_deliveries().unwrap().len(),
            1,
            "replay restores the unsent owed row"
        );
        assert!(
            phone.client.pending_post_link_sender_work().unwrap(),
            "pending state stays continuous across handoff back to owed work"
        );

        // Driving history deliveries now publishes and clears sender work.
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }

    // 2. Storage error in `history_delivery_failed` keeps the terminal 0-ack
    // fanout durable across a process restart (`reopen`) until storage heals,
    // replay restores the unsent row and retires the fanout, and delivery
    // eventually retries.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        let chat = create_chat(&mut phone.client, "restore-error-chat", &[]).await;
        send_text(&mut phone.client, &chat, "hello restore error").await;

        let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;

        relay.make_endpoints_unavailable(&["wss://relay.example"]);
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

        // Fail `history_delivery_failed`'s UPDATE on `history_deliveries_owed`
        // while keeping reads operational, then force terminal fanout failure.
        let storage = phone.app.account_storage("alice").unwrap().app_storage();
        storage
            .execute_batch_for_test(
                "CREATE TRIGGER fail_restore_owed BEFORE UPDATE ON history_deliveries_owed
                 BEGIN SELECT RAISE(FAIL, 'injected history restore failure'); END;",
            )
            .unwrap();
        relay.make_endpoints_unavailable(&[]);
        relay.reject_publishes_of_kind_as_too_large(
            transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        );
        clock.advance_secs(60);
        let resumed = crate::client::boxed(|| phone.client.runtime.resume_outbound_fanouts())
            .await
            .unwrap();
        assert_eq!(resumed.failed_app_messages.len(), 1);
        assert_eq!(
            phone
                .client
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group)
                .unwrap()
                .len(),
            1,
            "terminal 0-ack history-delivery fanout must stay durable until acknowledged"
        );

        let err = crate::client::boxed(|| phone.client.observe_drained_session_events(&resumed))
            .await
            .unwrap_err();
        assert!(
            matches!(err, crate::AppError::EventTooLarge { .. }),
            "expected primary publish error, got {err:?}"
        );
        // Retrying the retained projection directly while the trigger is active
        // surfaces the injected restore failure without losing visibility or
        // retiring the durable fanout.
        let empty_effects = marmot_session::AccountDeviceEffects::default();
        let retry_err =
            crate::client::boxed(|| phone.client.observe_drained_session_events(&empty_effects))
                .await
                .unwrap_err();
        assert!(
            matches!(&retry_err, crate::AppError::Storage(cgka_traits::StorageError::Backend(msg))
                if msg.contains("injected history restore failure")),
            "expected injected restore failure, got {retry_err:?}"
        );
        assert!(
            storage.unsent_history_deliveries().unwrap().is_empty(),
            "owed row remains marked sent after restore write error"
        );
        assert!(phone.client.has_pending_effect_projections());
        assert_eq!(
            phone
                .client
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group)
                .unwrap()
                .len(),
            1,
            "durable terminal fanout must remain stored while restore fails"
        );
        assert!(
            phone.client.pending_post_link_sender_work().unwrap(),
            "getter must keep retry visible while history_delivery_failed is retained for retry"
        );
        assert_eq!(
            phone
                .client
                .pending_post_link_sender_work_with_window()
                .unwrap()
                .0,
            Some(true)
        );

        // Reopen the client right after the injected storage failure to prove
        // the failure does not depend on in-memory `pending_applied_effects`.
        drop(storage);
        phone = crate::client::boxed(|| reopen(phone)).await;
        let storage = phone.app.account_storage("alice").unwrap().app_storage();
        assert!(
            !phone.client.has_pending_effect_projections(),
            "in-memory retained effects are cleared across restart"
        );
        assert!(
            storage.unsent_history_deliveries().unwrap().is_empty(),
            "owed row is still marked sent before post-restart replay runs"
        );
        assert_eq!(
            phone
                .client
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group)
                .unwrap()
                .len(),
            1,
            "durable terminal fanout must survive restart"
        );
        assert!(
            phone
                .client
                .runtime
                .has_pending_outbound_fanouts(&device_group)
                .unwrap()
        );
        assert_eq!(
            phone
                .client
                .runtime
                .outbound_fanout_retry_delay_ms(&device_group)
                .unwrap(),
            None
        );
        assert!(
            phone.client.pending_post_link_sender_work().unwrap(),
            "post-restart getter must still report pending sender work"
        );
        assert_eq!(
            phone
                .client
                .pending_post_link_sender_work_with_window()
                .unwrap()
                .0,
            Some(true)
        );

        // Heal storage and replay post-restart: the owed row is restored with
        // no network republish and the durable fanout retires, then delivery
        // retries and settles to idle.
        storage
            .execute_batch_for_test("DROP TRIGGER fail_restore_owed;")
            .unwrap();
        relay.allow_all_publish_kinds();
        let published_before_replay = relay.published_event_ids().len();
        let replayed = crate::client::boxed(|| phone.client.runtime.resume_outbound_fanouts())
            .await
            .unwrap();
        assert_eq!(replayed.failed_app_messages.len(), 1);
        assert_eq!(replayed.failures.len(), 1);
        assert!(replayed.failures[0].oversized.is_some());
        assert_eq!(relay.published_event_ids().len(), published_before_replay);
        let replay_err =
            crate::client::boxed(|| phone.client.observe_drained_session_events(&replayed))
                .await
                .unwrap_err();
        assert!(
            matches!(replay_err, crate::AppError::EventTooLarge { .. }),
            "expected preserved EventTooLarge failure on post-restart replay, got {replay_err:?}"
        );
        assert!(!phone.client.has_pending_effect_projections());
        assert!(
            phone
                .client
                .engine_storage
                .list_outbound_fanouts_for_group(&device_group)
                .unwrap()
                .is_empty(),
            "durable terminal fanout must retire once post-restart restore succeeds"
        );
        assert_eq!(storage.unsent_history_deliveries().unwrap().len(), 1);
        assert!(phone.client.pending_post_link_sender_work().unwrap());

        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
        assert!(
            relay.published_event_ids().len() > published_before_replay,
            "restored history delivery must retry and publish once storage heals"
        );
        assert!(storage.unsent_history_deliveries().unwrap().is_empty());
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }
}

/// Deadline publication of `pending_post_link_sender_work` must still emit
/// `PendingPostLinkSenderWorkChanged` when an unrelated account read
/// (`prepared_group_images`, leaving `unsettled_account == true`) fails,
/// without re-running `publish_read_state()` / the failing unrelated read just
/// to emit the event (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_pending_post_link_sender_work_emits_expiry_event_while_unrelated_read_fails() {
    use crate::tests::device_group::history_delivery::send_text;
    use cgka_traits::storage::SiblingAddStorage as _;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};

    static EXPIRY_AT_SECS: AtomicU64 = AtomicU64::new(u64::MAX);
    static PREPARED_IMAGE_READS_AFTER_EXPIRY: AtomicUsize = AtomicUsize::new(0);
    fn trace_prepared_image_reads(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
            && sql.contains("app_prepared_group_image_upload")
            && !sql.contains("WHERE upload_id")
            && crate::unix_now_seconds() >= EXPIRY_AT_SECS.load(AtomicOrdering::Acquire)
        {
            PREPARED_IMAGE_READS_AFTER_EXPIRY.fetch_add(1, AtomicOrdering::AcqRel);
        }
    }

    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat = create_chat(&mut phone.client, "unsettled-account-expiry-chat", &[]).await;
    send_text(&mut phone.client, &chat, "hello unsettled expiry").await;
    let _group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;

    // Move the sibling add into `history_deliveries_owed` and schedule it as a
    // future Blossom upload so startup maintenance neither sends nor deletes it
    // while we test deadline expiry on the account worker.
    let account = phone.app.account_storage("alice").unwrap();
    let app_storage = account.app_storage();
    let now = crate::unix_now_seconds();
    for add in account.sibling_adds().unwrap() {
        app_storage
            .owe_history_delivery(
                &hex::encode(add.group_id.as_slice()),
                &hex::encode(add.slot),
                now,
            )
            .unwrap();
        account.forget_sibling_add(&add).unwrap();
    }
    let owed = app_storage.unsent_history_deliveries().unwrap();
    assert_eq!(owed.len(), 1);
    app_storage
        .send_history_delivery_by_blossom(&owed[0], now + 3_600)
        .unwrap();

    // Break an unrelated account read (`prepared_group_images`) with an
    // unreadable negative timestamp row so the SQL statement executes (and is
    // visible to SQLite statement tracing) and fails decoding, keeping
    // `ReadStatePublisher::unsettled_account == true` across startup and
    // deadline publication.
    app_storage
        .execute_batch_for_test(
            "INSERT INTO app_prepared_group_image_upload
                 (upload_id, state, component_data, encrypted_blob, upload_secret, recorded_at, updated_at)
             VALUES ('broken-unrelated-read', 'staged', X'01', X'01', zeroblob(32), -1, 0);",
        )
        .unwrap();

    let account_id_hex = hex::encode(phone.client.runtime.self_id().as_slice());
    let Device {
        _dir: _phone_dir,
        app: phone_app,
        client: phone_client,
        ..
    } = phone;
    drop(phone_client);

    let runtime = crate::MarmotAppRuntime::new(phone_app);
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();
    runtime.pause_maintenance("alice").await.unwrap();

    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::PendingPostLinkSenderWorkChanged {
                    account_id_hex: changed_account,
                    ..
                }) if changed_account == account_id_hex => {
                    assert!(
                        runtime
                            .pending_post_link_sender_work("alice")
                            .await
                            .unwrap()
                    );
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect(
        "runtime emits active-state PendingPostLinkSenderWorkChanged while unrelated read fails",
    );
    assert!(
        runtime.prepared_group_images("alice").await.is_err(),
        "unrelated prepared_group_images read must stay failing (unsettled_account = true)"
    );
    loop {
        match events.try_recv() {
            Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
            Err(tokio::sync::broadcast::error::TryRecvError::Closed) => panic!("events closed"),
        }
    }

    // Backdate `owed_at` with enough headroom that `pause_maintenance` finishes
    // and arms `read_state_deadline` strictly BEFORE `expiry_at`. Install
    // statement tracing only AFTER `pause_maintenance` acknowledges so its own
    // command read-state publish can never be counted into the post-expiry
    // loop-top tally even on a slow runner.
    let near_expiry = crate::unix_now_seconds()
        .saturating_sub(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS)
        .saturating_add(4);
    let expiry_at = storage_sqlite::history_delivery_expires_at(near_expiry);
    app_storage
        .execute_batch_for_test(&format!(
            "UPDATE history_deliveries_owed SET owed_at = {near_expiry};"
        ))
        .unwrap();
    runtime.pause_maintenance("alice").await.unwrap();
    assert!(
        crate::unix_now_seconds() < expiry_at,
        "pause_maintenance must acknowledge before expiry_at so only the deadline wake runs post-expiry queries"
    );
    PREPARED_IMAGE_READS_AFTER_EXPIRY.store(0, AtomicOrdering::Release);
    EXPIRY_AT_SECS.store(expiry_at, AtomicOrdering::Release);
    account
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(trace_prepared_image_reads),
        )
        .unwrap();

    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::PendingPostLinkSenderWorkChanged {
                    account_id_hex: changed_account,
                    ..
                }) if changed_account == account_id_hex => {
                    assert!(
                        !runtime
                            .pending_post_link_sender_work("alice")
                            .await
                            .unwrap()
                    );
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect(
        "deadline expiry must emit PendingPostLinkSenderWorkChanged while unrelated read fails",
    );
    // Let the loop-top publish finish cleanly before shutting down so the total
    // post-expiry query count reflects:
    //   2 on the loop-top publish after `read_state_deadline` wakes
    //     (1 `account_answers` + 1 changed-publish oracle check)
    // + 0 on `publish_published_pending_post_link_sender_work_change` = 2 total.
    // An `Emit::Quiescent` regression would add an extra `publish_read_state()`
    // query on event emission (3 total).
    tokio::time::timeout(Duration::from_secs(30), async {
        while PREPARED_IMAGE_READS_AFTER_EXPIRY.load(AtomicOrdering::Acquire) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("post-deadline loop-top publish completes");
    account
        .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None)
        .unwrap();
    let reads_after_expiry = PREPARED_IMAGE_READS_AFTER_EXPIRY.load(AtomicOrdering::Acquire);
    assert_eq!(
        reads_after_expiry, 2,
        "emitting PendingPostLinkSenderWorkChanged must not re-run failing prepared_group_images (expected 2 post-expiry queries, got {reads_after_expiry})"
    );
    assert!(
        runtime.prepared_group_images("alice").await.is_err(),
        "unrelated prepared_group_images read is still failing after expiry event"
    );
    runtime.shutdown().await;

    app_storage
        .execute_batch_for_test(
            "DELETE FROM app_prepared_group_image_upload
             WHERE upload_id = 'broken-unrelated-read';",
        )
        .unwrap();
    drop(app_storage);
    drop(account);
}

/// A pre-change persisted history-delivery fanout whose serialized JSON omits
/// `await_failure_projection` (deserializing it as `false`) is upgraded in
/// place on open from `history_delivery_sends`, so a subsequent terminal
/// failure + restore error keeps the fanout durable across restart and retries
/// once storage heals (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_change_persisted_history_fanout_without_await_failure_projection_upgrades_and_survives_restore_error_across_restart()
 {
    use crate::tests::device_group::history_delivery::send_text;
    use cgka_traits::storage::OutboundFanoutStorage as _;

    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    let chat = create_chat(&mut phone.client, "legacy-history-fanout-chat", &[]).await;
    send_text(&mut phone.client, &chat, "hello pre-upgrade history").await;

    let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;

    relay.make_endpoints_unavailable(&["wss://relay.example"]);
    crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

    // Rewrite the persisted fanout row to pre-change JSON with
    // `await_failure_projection` completely absent.
    let mut fanouts = phone
        .client
        .engine_storage
        .list_outbound_fanouts_for_group(&device_group)
        .unwrap();
    assert_eq!(fanouts.len(), 1);
    let fanout = fanouts.remove(0);
    let mut value = serde_json::to_value(&fanout).unwrap();
    value["application_message"]
        .as_object_mut()
        .expect("history fanout carries application_message")
        .remove("await_failure_projection");
    let pre_change_json = serde_json::to_string(&value).unwrap();
    assert!(
        !pre_change_json.contains("await_failure_projection"),
        "pre-change serialized fanout must omit await_failure_projection"
    );
    phone
        .client
        .engine_storage
        .execute_batch_for_test(&format!(
            "UPDATE cgka_outbound_fanout SET record = X'{}' WHERE message_id = X'{}';",
            hex::encode(pre_change_json.as_bytes()),
            hex::encode(fanout.message_id().as_slice()),
        ))
        .unwrap();
    let reloaded = phone
        .client
        .engine_storage
        .list_outbound_fanouts_for_group(&device_group)
        .unwrap();
    assert_eq!(reloaded.len(), 1);
    assert!(
        !reloaded[0]
            .application_message()
            .unwrap()
            .await_failure_projection,
        "pre-change serialized fanout must deserialize with await_failure_projection = false"
    );

    // Inject a storage failure on `cgka_outbound_fanout` updates: account open
    // must propagate the error instead of continuing with an un-upgraded
    // legacy fanout, and the stored fanout row must remain intact.
    phone
        .client
        .engine_storage
        .execute_batch_for_test(
            "CREATE TRIGGER fail_legacy_fanout_upgrade BEFORE UPDATE ON cgka_outbound_fanout
             BEGIN SELECT RAISE(FAIL, 'injected legacy fanout upgrade failure'); END;",
        )
        .unwrap();
    drop(phone.client);
    let open_err = crate::client::boxed(|| phone.app.client("alice"))
        .await
        .err()
        .expect("open_account must fail when legacy history fanout upgrade fails");
    assert!(
        matches!(
            &open_err,
            crate::AppError::Storage(cgka_traits::StorageError::Backend(msg))
                if msg.contains("injected legacy fanout upgrade failure")
        ),
        "expected injected legacy fanout upgrade failure, got {open_err:?}"
    );
    let engine_storage = phone.app.account_storage("alice").unwrap();
    let intact = engine_storage
        .list_outbound_fanouts_for_group(&device_group)
        .unwrap();
    assert_eq!(
        intact.len(),
        1,
        "failed open upgrade must leave the stored legacy fanout row intact"
    );
    assert!(
        !intact[0]
            .application_message()
            .unwrap()
            .await_failure_projection,
        "failed open upgrade must leave await_failure_projection un-upgraded until healed"
    );

    // Drop the upgrade trigger and reopen cleanly: open must upgrade the
    // persisted history fanout in place before any resume pass runs.
    engine_storage
        .execute_batch_for_test("DROP TRIGGER fail_legacy_fanout_upgrade;")
        .unwrap();
    drop(engine_storage);
    phone.client = crate::client::boxed(|| phone.app.client("alice"))
        .await
        .unwrap();
    let upgraded = phone
        .client
        .engine_storage
        .list_outbound_fanouts_for_group(&device_group)
        .unwrap();
    assert_eq!(upgraded.len(), 1);
    assert!(
        upgraded[0]
            .application_message()
            .unwrap()
            .await_failure_projection,
        "reopen must upgrade pre-change persisted history fanout in place"
    );

    // Inject a restore error in `history_delivery_failed`, then trigger
    // terminal fanout failure directly via `resume_outbound_fanouts()`.
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    storage
        .execute_batch_for_test(
            "CREATE TRIGGER fail_restore_owed BEFORE UPDATE ON history_deliveries_owed
             BEGIN SELECT RAISE(FAIL, 'injected legacy restore failure'); END;",
        )
        .unwrap();
    relay.make_endpoints_unavailable(&[]);
    relay.reject_publishes_of_kind_as_too_large(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE);
    clock.advance_secs(60);
    let resumed = crate::client::boxed(|| phone.client.runtime.resume_outbound_fanouts())
        .await
        .unwrap();
    assert_eq!(resumed.failed_app_messages.len(), 1);
    assert_eq!(
        phone
            .client
            .engine_storage
            .list_outbound_fanouts_for_group(&device_group)
            .unwrap()
            .len(),
        1,
        "upgraded pre-change fanout must stay durable on terminal failure until acknowledged"
    );
    let err = crate::client::boxed(|| phone.client.observe_drained_session_events(&resumed))
        .await
        .unwrap_err();
    assert!(
        matches!(err, crate::AppError::EventTooLarge { .. }),
        "expected primary publish error, got {err:?}"
    );
    let empty_effects = marmot_session::AccountDeviceEffects::default();
    let retry_err =
        crate::client::boxed(|| phone.client.observe_drained_session_events(&empty_effects))
            .await
            .unwrap_err();
    assert!(
        matches!(&retry_err, crate::AppError::Storage(cgka_traits::StorageError::Backend(msg))
            if msg.contains("injected legacy restore failure")),
        "expected injected restore failure, got {retry_err:?}"
    );

    // Restart again after the restore failure: the fanout must stay durable
    // and visible in `pending_post_link_sender_work`.
    drop(storage);
    phone = crate::client::boxed(|| reopen(phone)).await;
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    assert!(storage.unsent_history_deliveries().unwrap().is_empty());
    assert_eq!(
        phone
            .client
            .engine_storage
            .list_outbound_fanouts_for_group(&device_group)
            .unwrap()
            .len(),
        1,
        "upgraded pre-change fanout must survive restart after restore error"
    );
    assert!(phone.client.pending_post_link_sender_work().unwrap());

    // Heal storage, replay without republishing, verify owed row restored and
    // fanout retired, then verify delivery retries and settles to idle.
    storage
        .execute_batch_for_test("DROP TRIGGER fail_restore_owed;")
        .unwrap();
    relay.allow_all_publish_kinds();
    let published_before_replay = relay.published_event_ids().len();
    let replayed = crate::client::boxed(|| phone.client.runtime.resume_outbound_fanouts())
        .await
        .unwrap();
    assert_eq!(replayed.failed_app_messages.len(), 1);
    assert_eq!(replayed.failures.len(), 1);
    assert!(replayed.failures[0].oversized.is_some());
    assert_eq!(relay.published_event_ids().len(), published_before_replay);
    let replay_err =
        crate::client::boxed(|| phone.client.observe_drained_session_events(&replayed))
            .await
            .unwrap_err();
    assert!(
        matches!(replay_err, crate::AppError::EventTooLarge { .. }),
        "expected preserved EventTooLarge failure on post-restart replay, got {replay_err:?}"
    );
    assert!(
        phone
            .client
            .engine_storage
            .list_outbound_fanouts_for_group(&device_group)
            .unwrap()
            .is_empty(),
        "upgraded fanout must retire once post-restart restore succeeds"
    );
    assert_eq!(storage.unsent_history_deliveries().unwrap().len(), 1);
    assert!(phone.client.pending_post_link_sender_work().unwrap());

    crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
    assert!(relay.published_event_ids().len() > published_before_replay);
    assert!(storage.unsent_history_deliveries().unwrap().is_empty());
    assert!(!phone.client.pending_post_link_sender_work().unwrap());
}

/// A multi-bundle Blossom upload whose clock crosses
/// `HISTORY_DELIVERY_RETENTION_SECS` during bundle 1's publish stops before
/// publishing bundle 2, forgets the expired owed row, and preserves bundle 1's
/// send mapping (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blossom_multi_bundle_history_stops_before_second_bundle_when_clock_crosses_retention() {
    use crate::tests::device_group::history_delivery::{local_blossom, send_text, use_blossom};
    use crate::tests::reinit_continuity::record_and_stitch_reinit;
    use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;

    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
    phone = crate::client::boxed(|| reopen(phone)).await;

    let server = local_blossom();
    let old_chat = create_chat(&mut phone.client, "blossom-multi-old", &[]).await;
    send_text(&mut phone.client, &old_chat, "before reinit").await;
    let new_chat = create_chat(&mut phone.client, "blossom-multi-new", &[]).await;
    let new_chat_hex = hex::encode(new_chat.as_slice());
    crate::client::boxed(|| {
        use_blossom(
            &mut phone.client,
            &new_chat,
            BLOSSOM_LOCATOR_KIND_V1,
            &server.url,
        )
    })
    .await;
    send_text(&mut phone.client, &new_chat, &"history".repeat(20_000)).await;
    record_and_stitch_reinit(&mut phone.client, &old_chat, &new_chat, 0x0021);

    let _device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
    crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

    let upload = phone
        .client
        .prepare_history_upload()
        .unwrap()
        .expect("reinit + oversized history prepares a multi-bundle Blossom upload");
    let outcome = upload.run().await;
    assert_eq!(
        server.blobs.lock().unwrap().len(),
        2,
        "predecessor and successor segments should upload 2 Blossom bundles"
    );

    let published_before = relay.published_event_ids().len();
    let (first_bundle_entered, release_first_bundle) =
        relay.hold_next_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE);
    let clock_for_publish = clock.clone();
    let advance_during_first_publish = async move {
        first_bundle_entered.notified().await;
        clock_for_publish.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
        release_first_bundle.notify_one();
    };
    let (finished, ()) = tokio::join!(
        crate::client::boxed(|| phone.client.finish_history_upload(outcome)),
        advance_during_first_publish,
    );
    assert!(finished, "expired multi-bundle upload finishes cleanly");

    assert_eq!(
        relay.published_event_ids().len(),
        published_before + 1,
        "second Blossom bundle must not publish after clock crosses retention during first bundle"
    );
    let storage = phone.app.account_storage("alice").unwrap().app_storage();
    assert!(
        storage.unsent_history_deliveries().unwrap().is_empty(),
        "expired multi-bundle Blossom owed row must be forgotten"
    );
    let sent_deliveries: Vec<String> = storage
        .device_group_messages()
        .unwrap()
        .into_iter()
        .filter(|(.., kind)| *kind == crate::history_delivery::KIND_HISTORY_DELIVERY)
        .map(|(_, app_event_id, _, _)| app_event_id)
        .collect();
    assert_eq!(
        sent_deliveries.len(),
        1,
        "only the first Blossom bundle's carrier should be recorded"
    );
    assert_eq!(
        storage
            .history_delivery_send_destination(&sent_deliveries[0])
            .unwrap()
            .map(|(group_hex, _)| group_hex),
        Some(new_chat_hex),
        "already-handed-off first Blossom bundle must retain its send mapping"
    );
    assert!(!phone.client.pending_post_link_sender_work().unwrap());
}

/// An unreadable `cgka_outbound_fanout` record in an ordinary chat must never
/// abort account open during `upgrade_legacy_history_delivery_fanouts`, even
/// when `history_delivery_sends` is non-empty: healthy chats stay accessible,
/// the device group's legacy history fanout still upgrades, and the corrupt
/// ordinary chat remains isolated by per-group quarantine (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_open_legacy_history_fanout_upgrade_preserves_quarantine_for_corrupt_ordinary_chat()
{
    use crate::tests::device_group::history_delivery::send_text;
    use cgka_traits::storage::OutboundFanoutStorage as _;

    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    let healthy_chat = create_chat(&mut phone.client, "healthy-chat", &[]).await;
    send_text(&mut phone.client, &healthy_chat, "history for healthy").await;

    let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
    let broken_chat = create_chat(&mut phone.client, "broken-chat", &[]).await;

    // Make the device-group kind:473 send stay pending as an outbound fanout,
    // downgrade it to a pre-change record (`await_failure_projection` absent),
    // and inject an unreadable fanout record in `broken_chat`.
    relay.make_endpoints_unavailable(&["wss://relay.example"]);
    crate::client::boxed(|| phone.client.drive_history_deliveries()).await;
    let mut fanouts = phone
        .client
        .engine_storage
        .list_outbound_fanouts_for_group(&device_group)
        .unwrap();
    assert_eq!(fanouts.len(), 1);
    let fanout = fanouts.remove(0);
    let mut value = serde_json::to_value(&fanout).unwrap();
    value["application_message"]
        .as_object_mut()
        .expect("history fanout carries application_message")
        .remove("await_failure_projection");
    let pre_change_json = serde_json::to_string(&value).unwrap();
    let broken_hex = hex::encode(broken_chat.as_slice());
    phone
        .client
        .engine_storage
        .execute_batch_for_test(&format!(
            "UPDATE cgka_outbound_fanout
             SET record = X'{}'
             WHERE message_id = X'{}';
             INSERT INTO cgka_outbound_fanout (group_id, message_id, record, insert_order)
             VALUES (X'{broken_hex}', X'0000000000000000000000000000000000000000000000000000000000000001', X'ff', 999999);",
            hex::encode(pre_change_json.as_bytes()),
            hex::encode(fanout.message_id().as_slice()),
        ))
        .unwrap();

    // Account open must succeed despite the corrupt ordinary-chat fanout.
    phone = crate::client::boxed(|| reopen(phone)).await;
    let upgraded = phone
        .client
        .engine_storage
        .list_outbound_fanouts_for_group(&device_group)
        .unwrap();
    assert!(!upgraded.is_empty());
    assert!(
        upgraded.iter().all(|fanout| {
            fanout
                .application_message()
                .is_some_and(|app| app.await_failure_projection)
        }),
        "device-group legacy history fanouts must still upgrade on open"
    );

    // Healthy chat remains fully accessible while broken chat stays isolated.
    relay.make_endpoints_unavailable(&[]);
    send_text(&mut phone.client, &healthy_chat, "still works after reopen").await;
    phone
        .client
        .runtime
        .hydrate_next_groups(std::slice::from_ref(&broken_chat), 1)
        .unwrap();
    assert!(
        phone
            .client
            .quarantined_groups()
            .iter()
            .any(|group| group.group_id_hex == broken_hex),
        "broken ordinary chat must remain quarantined (got {:?})",
        phone.client.quarantined_groups()
    );
}

/// An expired multi-bundle Blossom `HistoryUpload` must stop before starting a
/// second bundle upload both when bundle 1 completes after the retention
/// boundary and when explicitly cancelled via the worker/maintenance seam,
/// while staying reported active until the detached HTTP job actually stops
/// (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_multi_bundle_blossom_upload_stops_before_second_bundle_and_stays_counted_until_stopped()
 {
    use crate::tests::device_group::history_delivery::{local_blossom, send_text, use_blossom};
    use crate::tests::reinit_continuity::record_and_stitch_reinit;
    use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;

    // 1. Bundle 1 completes after clock crosses retention without calling any
    // cancellation seam first: the upload loop stops before starting bundle 2.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
        phone = crate::client::boxed(|| reopen(phone)).await;

        let server = local_blossom();
        let old_chat = create_chat(&mut phone.client, "exp-multi-old-a", &[]).await;
        send_text(&mut phone.client, &old_chat, "before reinit").await;
        let new_chat = create_chat(&mut phone.client, "exp-multi-new-a", &[]).await;
        crate::client::boxed(|| {
            use_blossom(
                &mut phone.client,
                &new_chat,
                BLOSSOM_LOCATOR_KIND_V1,
                &server.url,
            )
        })
        .await;
        send_text(&mut phone.client, &new_chat, &"history".repeat(20_000)).await;
        record_and_stitch_reinit(&mut phone.client, &old_chat, &new_chat, 0x0021);

        let _device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

        let mut hold = server.hold_upload();
        let upload = phone
            .client
            .prepare_history_upload()
            .unwrap()
            .expect("multi-bundle Blossom upload prepared");
        let upload_task = tokio::spawn(upload.run());
        hold.entered().await;

        // Cross expiry while bundle 1 is in flight, then let bundle 1 finish.
        clock.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
        hold.release_and_wait_stored().await;
        let outcome = upload_task.await.unwrap();
        assert_eq!(
            server.blobs.lock().unwrap().len(),
            1,
            "expired multi-bundle upload must stop before uploading bundle 2"
        );
        let published_before = relay.published_event_ids().len();
        assert!(crate::client::boxed(|| phone.client.finish_history_upload(outcome)).await);
        assert_eq!(relay.published_event_ids().len(), published_before);
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }

    // 2. Read-only getter called after expiry while bundle 1 is held keeps it
    // reported active without cancelling; the explicit worker/maintenance seam
    // cancels the in-flight HTTP job so it stops and never starts bundle 2.
    {
        let clock = ManualSessionClock::from_system_now();
        let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
        phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
        phone = crate::client::boxed(|| reopen(phone)).await;

        let server = local_blossom();
        let old_chat = create_chat(&mut phone.client, "exp-multi-old-b", &[]).await;
        send_text(&mut phone.client, &old_chat, "before reinit").await;
        let new_chat = create_chat(&mut phone.client, "exp-multi-new-b", &[]).await;
        crate::client::boxed(|| {
            use_blossom(
                &mut phone.client,
                &new_chat,
                BLOSSOM_LOCATOR_KIND_V1,
                &server.url,
            )
        })
        .await;
        send_text(&mut phone.client, &new_chat, &"history".repeat(20_000)).await;
        record_and_stitch_reinit(&mut phone.client, &old_chat, &new_chat, 0x0021);

        let _device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
        crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
        assert_eq!(phone.add_linked_devices_to_chats().await, 1);
        crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
        crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

        let mut hold = server.hold_upload();
        let upload = phone
            .client
            .prepare_history_upload()
            .unwrap()
            .expect("multi-bundle Blossom upload prepared");
        let upload_task = tokio::spawn(upload.run());
        hold.entered().await;

        clock.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
        assert!(
            phone.client.pending_post_link_sender_work().unwrap(),
            "expired upload must stay reported active until the HTTP job stops"
        );
        assert!(
            !upload_task.is_finished(),
            "read-only pending_post_link_sender_work must not cancel the upload"
        );
        phone
            .client
            .cancel_expired_or_invalid_active_history_upload();
        let outcome = upload_task.await.unwrap();
        drop(hold);
        assert!(
            server.blobs.lock().unwrap().len() <= 1,
            "cancelled expired multi-bundle upload must never start bundle 2"
        );
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
        let published_before = relay.published_event_ids().len();
        assert!(crate::client::boxed(|| phone.client.finish_history_upload(outcome)).await);
        assert_eq!(relay.published_event_ids().len(), published_before);
        assert!(!phone.client.pending_post_link_sender_work().unwrap());
    }
}

/// Maintenance with an unreadable/corrupt device-group `cgka_outbound_fanout`
/// record still expires aged `history_deliveries_owed` and
/// `history_deliveries_parked` rows while preserving all
/// `history_delivery_sends` mappings via
/// `expire_history_deliveries_preserving_all_sends` (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn history_delivery_maintenance_expires_owed_and_parked_rows_while_preserving_sends_when_device_group_fanout_is_corrupt()
 {
    use cgka_traits::storage::OutboundFanoutStorage as _;

    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    let chat = create_chat(&mut phone.client, "corrupt-fanout-expiry-chat", &[]).await;
    let device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    let storage = phone.app.account_storage("alice").unwrap().app_storage();

    let now = phone.client.wall_now_seconds();
    let chat_hex = hex::encode(chat.as_slice());
    let parked_chat_hex = "ab".repeat(16);
    let send_chat_hex = "cd".repeat(16);
    let preserved_send_id = "preserved-send-event-id";

    // Seed an owed row, a parked row, and a send mapping at `now`, plus an
    // unreadable device-group outbound fanout row.
    storage
        .owe_history_delivery(&chat_hex, &laptop.slot_hex(), now)
        .unwrap();
    storage
        .park_history_delivery(&storage_sqlite::ParkedHistoryDelivery {
            app_event_id: "expired-parked-event-id".into(),
            group_id_hex: parked_chat_hex.clone(),
            sender_slot_hex: laptop.slot_hex(),
            sealed: vec![0x11; 32],
            bundle: storage_sqlite::ParkedBundle::Inline(vec![0x22; 16]),
            received_at: now,
        })
        .unwrap();
    storage
        .record_history_delivery_send(preserved_send_id, &send_chat_hex, &laptop.slot_hex(), now)
        .unwrap();

    let device_group_hex = hex::encode(device_group.as_slice());
    phone
        .client
        .engine_storage
        .execute_batch_for_test(&format!(
            "INSERT INTO cgka_outbound_fanout (group_id, message_id, record, insert_order)
             VALUES (X'{device_group_hex}', X'0000000000000000000000000000000000000000000000000000000000000002', X'ff', 999999);"
        ))
        .unwrap();
    assert!(matches!(
        phone
            .client
            .engine_storage
            .list_outbound_fanouts_for_group(&device_group),
        Err(cgka_traits::StorageError::Serialization(_))
    ));

    // Advance past retention and run history-delivery maintenance.
    clock.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);
    assert_eq!(storage.unsent_history_deliveries().unwrap().len(), 1);
    assert_eq!(
        storage
            .parked_history_deliveries(&parked_chat_hex)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        storage
            .history_delivery_send_destination(preserved_send_id)
            .unwrap(),
        Some((send_chat_hex.clone(), laptop.slot_hex()))
    );

    crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

    assert!(
        storage.unsent_history_deliveries().unwrap().is_empty(),
        "expired history_deliveries_owed row must be pruned even when device-group fanout cannot decode"
    );
    assert!(
        storage
            .parked_history_deliveries(&parked_chat_hex)
            .unwrap()
            .is_empty(),
        "expired history_deliveries_parked row must be pruned even when device-group fanout cannot decode"
    );
    assert_eq!(
        storage
            .history_delivery_send_destination(preserved_send_id)
            .unwrap(),
        Some((send_chat_hex, laptop.slot_hex())),
        "history_delivery_sends row must be preserved when active device-group fanouts cannot decode"
    );
}

/// A blocked detached Blossom history upload preserved across worker relay
/// reconnects stays reported as `true` until cancelled/settled, and once its
/// retention window expires is cancelled promptly on reconnect so it aborts
/// without starting further bundles or publishing carriers (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_detached_blossom_upload_survives_reconnect_and_cancels_on_expiry() {
    use crate::tests::device_group::history_delivery::{local_blossom, send_text, use_blossom};
    use crate::tests::reinit_continuity::record_and_stitch_reinit;
    use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;

    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
    phone = crate::client::boxed(|| reopen(phone)).await;

    let server = local_blossom();
    let old_chat = create_chat(&mut phone.client, "reconnect-blossom-old", &[]).await;
    send_text(&mut phone.client, &old_chat, "before reinit").await;
    let new_chat = create_chat(&mut phone.client, "reconnect-blossom-new", &[]).await;
    crate::client::boxed(|| {
        use_blossom(
            &mut phone.client,
            &new_chat,
            BLOSSOM_LOCATOR_KIND_V1,
            &server.url,
        )
    })
    .await;
    send_text(&mut phone.client, &new_chat, &"history".repeat(20_000)).await;
    record_and_stitch_reinit(&mut phone.client, &old_chat, &new_chat, 0x0021);

    let _device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
    crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

    let account_id_hex = hex::encode(phone.client.runtime.self_id().as_slice());
    let mut hold = server.hold_upload();
    let Device {
        _dir: _phone_dir,
        app: phone_app,
        client: phone_client,
        ..
    } = phone;
    drop(phone_client);

    let runtime = crate::MarmotAppRuntime::new(phone_app.clone());
    let mut events = runtime.subscribe();
    runtime.reconcile_accounts().await.unwrap();

    // Wait for bundle 1's detached Blossom upload to block on the HTTP server.
    tokio::time::timeout(Duration::from_secs(30), hold.entered())
        .await
        .expect("worker starts detached multi-bundle Blossom history upload");
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    assert!(
        runtime
            .pending_post_link_sender_work("alice")
            .await
            .unwrap()
    );

    // 1. Reconnect BEFORE retention expiry: the replacement client preserves
    // `active_history_upload`, keeps reporting `true`, and does not start a
    // second upload while bundle 1 stays blocked.
    runtime.pause_maintenance("alice").await.unwrap();
    crate::runtime::tests::trigger_worker_reconnect(&runtime, &account_id_hex).await;
    assert!(
        runtime
            .pending_post_link_sender_work("alice")
            .await
            .unwrap(),
        "blocked detached Blossom upload must remain active across relay reconnect"
    );
    assert!(
        server.blobs.lock().unwrap().is_empty(),
        "bundle 1 is still blocked and no duplicate upload stored a blob"
    );

    // Drain pre-expiry notifications, then cross retention expiry while
    // bundle 1 is STILL blocked at `hold` and maintenance is paused (so no
    // ordinary worker turn runs before Reconnect 2).
    loop {
        match events.try_recv() {
            Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
            Err(tokio::sync::broadcast::error::TryRecvError::Closed) => panic!("events closed"),
        }
    }
    clock.advance_secs(storage_sqlite::HISTORY_DELIVERY_RETENTION_SECS + 1);

    // 2. Reconnect AFTER retention expiry while `hold` is STILL NOT released:
    // the reopened client preserves `active_history_upload` and immediately
    // cancels it, aborting bundle 1 and releasing the single-flight
    // `HistoryBlobFlights.upload` slot without releasing `hold`, and
    // transitioning sender work cleanly to `false`.
    crate::runtime::tests::trigger_worker_reconnect(&runtime, &account_id_hex).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(crate::MarmotAppEvent::PendingPostLinkSenderWorkChanged {
                    account_id_hex: changed_account,
                    ..
                }) if changed_account == account_id_hex => {
                    if !runtime
                        .pending_post_link_sender_work("alice")
                        .await
                        .unwrap()
                    {
                        break;
                    }
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => panic!("events closed"),
            }
        }
    })
    .await
    .expect("cancelled expired upload must settle to idle across reconnect without releasing hold");

    let storage = phone_app.account_storage("alice").unwrap().app_storage();
    tokio::time::timeout(Duration::from_secs(30), async {
        while !storage.unsent_history_deliveries().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("expired owed row must be forgotten once finish_history_upload settles");
    assert!(
        server.blobs.lock().unwrap().is_empty(),
        "cancelled expired upload must abort bundle 1 and never start bundle 2"
    );
    assert!(
        !storage.has_history_delivery_sends().unwrap(),
        "cancelled expired upload must not record any kind:473 send"
    );

    crate::client::boxed(|| laptop.client.sync()).await.unwrap();
    let laptop_storage = laptop.app.account_storage("alice").unwrap().app_storage();
    assert!(
        laptop_storage
            .parked_history_delivery_chats()
            .unwrap()
            .is_empty(),
        "cancelled expired upload must not publish any kind:473 carrier to the device group"
    );

    // Prove the reopened client carried `active_history_upload` forward,
    // cancelled the expired upload, and released the single-flight
    // `HistoryBlobFlights.upload` transfer slot WHILE `hold` IS STILL HELD:
    // re-owe a fresh non-expired Blossom history delivery for `new_chat`, arm a
    // second HTTP gate (`fresh_hold`), resume maintenance, and wait for
    // `fresh_hold.entered()` while `hold` remains held.
    let fresh_now = clock.wall_secs();
    let new_chat_hex = hex::encode(new_chat.as_slice());
    let laptop_slot_hex = laptop.slot_hex();
    storage
        .owe_history_delivery(&new_chat_hex, &laptop_slot_hex, fresh_now)
        .unwrap();
    let fresh_owed = storage
        .unsent_history_deliveries()
        .unwrap()
        .into_iter()
        .find(|row| row.group_id_hex == new_chat_hex && row.receiver_slot_hex == laptop_slot_hex)
        .expect("fresh owed history delivery stored");
    storage
        .send_history_delivery_by_blossom(&fresh_owed, fresh_now)
        .unwrap();
    let mut fresh_hold = server.hold_upload();
    runtime.resume_maintenance("alice").await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), fresh_hold.entered())
        .await
        .expect("fresh Blossom history upload must acquire the freed transfer slot while original HTTP hold is still held");

    runtime.shutdown().await;
    drop(fresh_hold);
    drop(hold);
}

/// A cold `MarmotAppRuntime::pending_post_link_sender_work` read (before any
/// worker has reconciled or published `ReadState`) answers promptly during
/// startup hydration (`handle_startup_hydration_command`) even while hydration
/// batches are delayed, and a `DeviceSyncCommand::PendingPostLinkSenderWork`
/// sent directly on the worker lane while startup sync is held at the barrier
/// answers immediately via `acknowledge_from_published` (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_runtime_pending_post_link_sender_work_answers_while_startup_sync_is_held() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let _chat = create_chat(&mut phone.client, "cold-startup-sync-chat", &[]).await;
    let _group = link_with(
        &relay,
        &mut phone,
        &mut laptop,
        DeviceLinkChoices {
            bring_history: false,
            ..DeviceLinkChoices::new("Laptop")
        },
    )
    .await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    phone.client.sibling_welcome_retry_at.clear();
    assert!(phone.client.pending_post_link_sender_work().unwrap());

    // Keep the relay unavailable so startup cannot settle the owed Welcome.
    relay.make_endpoints_unavailable(&["wss://relay.example"]);
    let Device {
        _dir: _phone_dir,
        app: mut phone_app,
        client: phone_client,
        ..
    } = phone;
    drop(phone_client);

    // 1. Hold startup hydration batches for 60 s so `ReadState` is guaranteed
    //    to remain `Ok(None)` while the cold read runs, deterministically
    //    exercising `handle_startup_hydration_command`.
    phone_app
        .inner_mut()
        .config
        .dev_startup_hydration_batch_delay_ms = Some(60_000);
    let hydrating_runtime = crate::MarmotAppRuntime::new(phone_app.clone());
    let cold_active = tokio::time::timeout(
        Duration::from_secs(30),
        hydrating_runtime.pending_post_link_sender_work("alice"),
    )
    .await
    .expect("cold pending_post_link_sender_work must answer via handle_startup_hydration_command")
    .unwrap();
    assert!(
        cold_active,
        "cold read must report active pending post-link sender work during startup hydration"
    );
    hydrating_runtime.shutdown().await;

    // 2. With normal hydration and startup sync held at the barrier, send
    //    `DeviceSyncCommand::PendingPostLinkSenderWork` directly down the
    //    worker's command lane (bypassing caller-side `answer_from_state`) to
    //    deterministically exercise `acknowledge_from_published`.
    phone_app
        .inner_mut()
        .config
        .dev_startup_hydration_batch_delay_ms = None;
    let runtime = crate::MarmotAppRuntime::new(phone_app);
    let startup = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup.clone());
    runtime.reconcile_accounts().await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), startup.wait())
        .await
        .expect("worker reaches held startup sync barrier");

    let lane = runtime.accounts().worker_lane("alice").await.unwrap();
    let (respond, response) = crate::runtime::account_worker::ReadReply::unobserved();
    lane.commands
        .send(
            crate::runtime::account_worker::DeviceSyncCommand::PendingPostLinkSenderWork {
                respond,
            }
            .into(),
        )
        .await
        .unwrap();
    let while_held = tokio::time::timeout(Duration::from_secs(30), response)
        .await
        .expect("direct worker command must answer via acknowledge_from_published while startup sync is held")
        .unwrap()
        .unwrap();
    assert!(while_held);

    startup.wait().await;
    runtime.shutdown().await;
}

/// Cancelling a running detached Blossom history upload when its destination
/// becomes invalid before retention expiry (e.g. chat deleted locally) stops
/// the in-flight upload task immediately without advancing the clock (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_blossom_upload_cancels_promptly_when_chat_deleted_before_expiry() {
    use crate::tests::device_group::history_delivery::{local_blossom, send_text, use_blossom};
    use cgka_traits::app_components::BLOSSOM_LOCATOR_KIND_V1;

    let clock = ManualSessionClock::from_system_now();
    let (relay, [mut phone, mut laptop]) = alice_devices_with_clock::<2>(clock.clone()).await;
    phone.app.inner_mut().config.allow_loopback_blob_endpoints = true;
    phone = crate::client::boxed(|| reopen(phone)).await;

    let server = local_blossom();
    let chat = create_chat(&mut phone.client, "cancel-invalid-dest-chat", &[]).await;
    crate::client::boxed(|| {
        use_blossom(
            &mut phone.client,
            &chat,
            BLOSSOM_LOCATOR_KIND_V1,
            &server.url,
        )
    })
    .await;
    send_text(&mut phone.client, &chat, &"history".repeat(20_000)).await;

    let _device_group = link(&relay, &mut phone, &mut laptop, "Laptop").await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;
    crate::client::boxed(|| phone.client.drive_history_deliveries()).await;

    let mut hold = server.hold_upload();
    let upload = phone
        .client
        .prepare_history_upload()
        .unwrap()
        .expect("Blossom history upload prepared");
    let handle = tokio::spawn(upload.run());
    tokio::time::timeout(Duration::from_secs(30), hold.entered())
        .await
        .expect("upload reaches held Blossom server");
    assert!(
        phone.client.pending_post_link_sender_work().unwrap(),
        "running upload keeps pending_post_link_sender_work active"
    );

    // Delete the chat locally while the clock has not reached retention expiry,
    // then run the explicit cancellation seam: the task must abort promptly
    // while the HTTP server hold is still active.
    assert!(
        crate::client::boxed(|| phone.client.delete_group_local(&chat))
            .await
            .unwrap()
    );
    phone
        .client
        .cancel_expired_or_invalid_active_history_upload();
    let outcome = tokio::time::timeout(Duration::from_secs(30), handle)
        .await
        .expect("invalid-destination upload must cancel promptly without releasing HTTP hold")
        .unwrap();
    assert!(
        server.blobs.lock().unwrap().is_empty(),
        "cancelled upload must not store a blob on the Blossom server"
    );
    let _ = crate::client::boxed(|| phone.client.finish_history_upload(outcome)).await;
    assert!(!phone.client.pending_post_link_sender_work().unwrap());
    drop(hold);
}

/// An uncarried `OutboundSiblingWelcome` (`carrier: None`) whose ordinary chat
/// is quarantined into per-group isolation has no runnable maintenance work and
/// must not pin `pending_post_link_sender_work` to `true` (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quarantined_chat_uncarried_sibling_welcome_does_not_pin_pending_post_link_sender_work() {
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let broken_chat = create_chat(&mut phone.client, "quarantined-welcome-chat", &[]).await;
    let _device_group = link_with(
        &relay,
        &mut phone,
        &mut laptop,
        DeviceLinkChoices {
            bring_history: false,
            ..DeviceLinkChoices::new("Laptop")
        },
    )
    .await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    // Reject the Welcome carrier publish so the `OutboundSiblingWelcome` stays
    // persisted in `MessageState::Sent` with `carrier: None`.
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    phone.client.sibling_welcome_retry_at.clear();
    assert!(phone.client.pending_post_link_sender_work().unwrap());

    let broken_hex = hex::encode(broken_chat.as_slice());
    phone
        .client
        .engine_storage
        .execute_batch_for_test(&format!(
            "INSERT INTO cgka_outbound_fanout (group_id, message_id, record, insert_order)
             VALUES (X'{broken_hex}', X'0000000000000000000000000000000000000000000000000000000000000001', X'ff', 999999);"
        ))
        .unwrap();

    phone = crate::client::boxed(|| reopen(phone)).await;
    phone
        .client
        .runtime
        .hydrate_next_groups(std::slice::from_ref(&broken_chat), 1)
        .unwrap();
    assert!(
        phone
            .client
            .quarantined_groups()
            .iter()
            .any(|group| group.group_id_hex == broken_hex),
        "broken ordinary chat must be quarantined"
    );
    assert!(
        !phone.client.pending_post_link_sender_work().unwrap(),
        "uncarried OutboundSiblingWelcome on a quarantined chat must not pin pending_post_link_sender_work"
    );
}

/// When a sibling has `bring_history = false` in the settled roster and a local
/// `bring_history = true` edit has not yet settled, `pending_post_link_sender_work`
/// must count both owed history deliveries and `sibling_adds` (matching
/// `history_settings_ready` in the send loop), while a settled disable must
/// still report idle (mdk#5232).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_post_link_sender_work_counts_unsettled_bring_history_enable_and_ignores_settled_disable()
 {
    use cgka_traits::app_components::DeviceSettingsV1;
    use cgka_traits::storage::SiblingAddStorage as _;
    use storage_sqlite::DeviceRenameRecord;

    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    let chat = create_chat(&mut phone.client, "unsettled-bring-history-chat", &[]).await;
    let device_group = link_with(
        &relay,
        &mut phone,
        &mut laptop,
        DeviceLinkChoices {
            bring_history: false,
            ..DeviceLinkChoices::new("Laptop")
        },
    )
    .await;
    crate::client::boxed(|| hold_key_packages(&relay, &mut phone, &mut laptop)).await;
    assert_eq!(phone.add_linked_devices_to_chats().await, 1);
    crate::client::boxed(|| phone.client.send_owed_sibling_welcomes(&[])).await;

    let slot_hex = laptop.slot_hex();
    let slot: [u8; 32] = hex::decode(&slot_hex).unwrap().try_into().unwrap();
    let chat_hex = hex::encode(chat.as_slice());
    let now = phone.client.wall_now_seconds();

    // 1. Settled `bring_history = false`: neither `sibling_adds` nor owed
    //    history deliveries count as pending sender work.
    assert!(
        !phone.roster(&device_group).devices[&slot]
            .settings
            .bring_history
    );
    assert!(
        !phone.client.pending_post_link_sender_work().unwrap(),
        "settled bring_history = false must not count sibling_adds as pending"
    );

    // 2. Record an unsettled local `bring_history = true` edit while the device
    //    group is epoch-gap held: `sibling_adds` must now count as pending.
    let dg_epoch = phone
        .client
        .runtime
        .group_record(&device_group)
        .unwrap()
        .epoch
        .0;
    let app_storage = phone.app.account_storage("alice").unwrap().app_storage();
    app_storage
        .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(device_group.as_slice()),
            stalled_epoch: dg_epoch,
        }])
        .unwrap();
    let mut desired_settings = phone.roster(&device_group).devices[&slot].settings;
    desired_settings.bring_history = true;
    app_storage
        .put_device_rename(&DeviceRenameRecord {
            slot_id_hex: slot_hex.clone(),
            label: "Laptop".to_owned(),
            settings: Some(DeviceSettingsV1 {
                bring_history: true,
                ..desired_settings
            }),
            written: vec![[0xAA; 16]],
            replaced: vec![phone.roster(&device_group).devices[&slot].rename_id],
        })
        .unwrap();

    assert!(
        phone.client.pending_post_link_sender_work().unwrap(),
        "unsettled bring_history = true edit must count sibling_adds as pending"
    );

    // 3. Move the sibling add into `history_deliveries_owed`: still counted
    //    while the `bring_history = true` edit remains unsettled.
    let account_storage = phone.app.account_storage("alice").unwrap();
    for add in account_storage.sibling_adds().unwrap() {
        account_storage.forget_sibling_add(&add).unwrap();
    }
    app_storage
        .owe_history_delivery(&chat_hex, &slot_hex, now)
        .unwrap();
    assert!(
        phone.client.pending_post_link_sender_work().unwrap(),
        "unsettled bring_history = true edit must count owed history deliveries as pending"
    );

    // 4. Forgotten/unknown chat must NOT count as pending even while an
    //    unsettled `bring_history = true` edit is held.
    let unknown_chat_hex = "fe".repeat(16);
    app_storage
        .owe_history_delivery(&unknown_chat_hex, &slot_hex, now)
        .unwrap();
    let owed_chat = app_storage
        .unsent_history_deliveries()
        .unwrap()
        .into_iter()
        .find(|row| row.group_id_hex == chat_hex)
        .unwrap();
    app_storage.forget_history_delivery(&owed_chat).unwrap();
    assert!(
        !phone.client.pending_post_link_sender_work().unwrap(),
        "unknown/forgotten chat must not count as pending even with an unsettled bring_history = true edit"
    );

    // 5. Re-owe the live chat and verify `Standing::Replaced` with an active
    //    device-group epoch-gap hold tightens `WallClockWindow.until` to the
    //    24 h hold expiry (well below the 7 d delivery expiry), and that
    //    dropping the unsettled edit clears back to idle.
    let owed_unknown = app_storage
        .unsent_history_deliveries()
        .unwrap()
        .into_iter()
        .find(|row| row.group_id_hex == unknown_chat_hex)
        .unwrap();
    app_storage.forget_history_delivery(&owed_unknown).unwrap();
    app_storage
        .owe_history_delivery(&chat_hex, &slot_hex, now)
        .unwrap();
    app_storage
        .put_device_rename(&DeviceRenameRecord {
            slot_id_hex: slot_hex.clone(),
            label: "Laptop".to_owned(),
            settings: Some(DeviceSettingsV1 {
                bring_history: true,
                ..desired_settings
            }),
            written: vec![[0xBB; 16]],
            // `replaced` does not match `entry.rename_id` -> `Standing::Replaced`.
            replaced: vec![Some([0xCC; 16])],
        })
        .unwrap();
    let (work_with_hold, window_with_hold) = phone
        .client
        .pending_post_link_sender_work_with_window()
        .unwrap();
    assert_eq!(work_with_hold, Some(true));
    assert!(
        window_with_hold
            .until
            .is_some_and(|until| until.0 < now + 2 * 24 * 60 * 60),
        "Standing::Replaced held by 24 h device-group epoch gap must tighten window.until below 7 d: {window_with_hold:?}"
    );

    // Drop the unsettled edit (returning to settled `bring_history = false`):
    // pending work must clear back to idle.
    app_storage.drop_device_rename(&slot_hex).unwrap();
    assert!(
        !phone.client.pending_post_link_sender_work().unwrap(),
        "settled bring_history = false must stop counting owed history deliveries as pending"
    );
}

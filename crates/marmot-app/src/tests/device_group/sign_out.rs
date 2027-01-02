//! Signing out through siblings (mdk#2628 item 3.6b, D67(2)). A device that
//! signs out commits its own roster entry as `leaving`, leaves itself only
//! the chats no sibling takes it out of, and wipes. A sibling that finds it
//! `leaving` removes it after a random delay, as if its user had decided to.
//! A device removed while signing out is not unlinked: it finishes signing
//! out instead.

use super::removal::{chat_with_both, leaf_claims, pending_removals};
use super::*;
use crate::client::sign_out::{SiblingSignOut, SignOutAdminKeep, SignOutLeave};
use crate::messages::AppMessageIntent;
use crate::notifications::PushPlatform;
use crate::tests::canonical_membership::deliver_events;
use marmot_session::DeviceRosterEdit;

fn startup_retries_suppressed(runtime: &MarmotAppRuntime) -> u64 {
    runtime
        .app_performance_snapshot()
        .runtime_operations
        .iter()
        .find(|operation| {
            operation.operation == crate::RuntimePerformanceOperation::AccountStartupRetrySuppressed
        })
        .map_or(0, |operation| operation.not_ready)
}

/// Observe the real worker acquisition backoff, rather than guessing when
/// the wipe's first lookup has happened or injecting an acquisition error.
async fn wait_for_startup_retry(runtime: &MarmotAppRuntime, before: u64) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while startup_retries_suppressed(runtime) == before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the wipe encounters the real failed-start backoff");
}

/// Run `phone`'s maintenance until it has decided a removal, passing its
/// random delay.
async fn decide_after_delay(phone: &mut AppClient, phone_app: &MarmotApp, laptop_slot: [u8; 32]) {
    let before = crate::unix_now_seconds();
    phone.run_due_maintenance().await.unwrap();
    if pending_removals(phone_app) == 0 {
        let decide_at = phone.leaving_siblings[&laptop_slot];
        assert!(
            (before..=crate::unix_now_seconds() + 30).contains(&decide_at),
            "a delay of up to 30 seconds"
        );
        phone.backdate_leaving_siblings(31);
        phone.run_due_maintenance().await.unwrap();
    }
    assert_eq!(pending_removals(phone_app), 1);
    assert!(phone.leaving_siblings.is_empty());
}

/// The laptop signs out through the phone. It commits its own entry as
/// `leaving`, and once that commit is confirmed it leaves the chat both are
/// in to the phone. The
/// phone sees the laptop `leaving` and, after its delay, removes it from the
/// device group and from the chat, recording the slot as `removed` at the
/// time it decided.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_signs_out_through_its_sibling() {
    let (mut devices, group) = tagging_devices().await;
    let chat = chat_with_both(&mut devices).await;
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        laptop_app,
        mut laptop,
        ..
    } = devices;
    let laptop_slot = slot_of(&laptop);
    let mut phone_cursor = published_count(&relay);
    let _laptop_signing_out = laptop_app.begin_signing_out(&account_id_hex(&laptop_app));

    assert_eq!(
        laptop.sign_out_through_siblings_step().await.unwrap(),
        SiblingSignOut::Pending
    );
    assert_eq!(
        laptop.sign_out_through_siblings_step().await.unwrap(),
        SiblingSignOut::Confirmed {
            left_to_siblings: vec![hex::encode(chat.as_slice())],
        }
    );
    let entry = &roster(&laptop, &group).devices[&laptop_slot];
    assert_eq!(entry.status, DeviceStatusV1::Leaving);
    assert!(entry.tag_signature_key.is_some(), "every other field stays");

    deliver_and_sync(&mut phone, &relay, &mut phone_cursor).await;
    assert_eq!(status_of(&phone, &group, &laptop), DeviceStatusV1::Leaving);
    assert!(
        phone
            .linked_devices()
            .unwrap()
            .iter()
            .any(|device| device.status == LinkedDeviceStatus::Leaving)
    );
    let before = crate::unix_now_seconds();
    decide_after_delay(&mut phone, &phone_app, laptop_slot).await;

    let after = roster(&phone, &group);
    assert!(!after.devices.contains_key(&laptop_slot));
    let record = &after.rejected_slots[&laptop_slot];
    assert_eq!(record.reason, RejectedSlotReasonV1::Removed);
    assert!(record.rejected_at >= before, "dated when the phone decided");
    assert!(
        leaf_claims(&phone, &chat, &after).is_empty(),
        "the phone took the laptop out of the chat"
    );
}

/// Only a chat where a sibling that is not `leaving` has a tagged leaf is
/// left to it. The laptop's own chat has no other leaf of the account, so the
/// laptop leaves it itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chat_with_no_sibling_in_it_is_left_by_the_device() {
    let (mut devices, _group, [own]) = tagging_devices_with_chats::<1>().await;
    let shared = chat_with_both(&mut devices).await;
    assert!(devices.laptop.group_requires_account_devices(&own).unwrap());
    let _laptop_signing_out = devices
        .laptop_app
        .begin_signing_out(&account_id_hex(&devices.laptop_app));

    devices
        .laptop
        .sign_out_through_siblings_step()
        .await
        .unwrap();
    let SiblingSignOut::Confirmed { left_to_siblings } = devices
        .laptop
        .sign_out_through_siblings_step()
        .await
        .unwrap()
    else {
        panic!("the leaving commit is confirmed");
    };
    assert_eq!(left_to_siblings, [hex::encode(shared.as_slice())]);
}

/// A sibling that is leaving or moved does not stay to remove this device.
/// The laptop signs out on its own and commits nothing; a device that is
/// signing out never decides another's removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_whose_only_sibling_is_leaving_signs_out_on_its_own() {
    for status in [DeviceStatusV1::Leaving, DeviceStatusV1::Moved] {
        let (devices, group) = tagging_devices().await;
        let Devices {
            _dirs,
            relay,
            phone_app,
            mut phone,
            laptop_app,
            mut laptop,
            ..
        } = devices;
        let mut laptop_cursor = published_count(&relay);
        let _phone_signing_out = phone_app.begin_signing_out(&account_id_hex(&phone_app));
        phone.sign_out_through_siblings_step().await.unwrap();
        assert!(matches!(
            phone.sign_out_through_siblings_step().await.unwrap(),
            SiblingSignOut::Confirmed { .. }
        ));
        deliver_and_sync(&mut laptop, &relay, &mut laptop_cursor).await;
        assert_eq!(status_of(&laptop, &group, &phone), DeviceStatusV1::Leaving);

        if status == DeviceStatusV1::Moved {
            let phone_slot = slot_of(&phone);
            phone.runtime.session().write_moved_status_for_tests();
            let edit = phone
                .runtime
                .edit_device_roster_entry(&group, &phone_slot, &[], |entry| {
                    entry.status = DeviceStatusV1::Moved;
                })
                .await
                .unwrap();
            assert!(matches!(
                edit,
                marmot_session::DeviceRosterEdit::Committed(_)
            ));
            deliver_new(&mut laptop, &relay, &mut laptop_cursor).await;
            assert_eq!(status_of(&laptop, &group, &phone), DeviceStatusV1::Moved);
        }

        let _laptop_signing_out = laptop_app.begin_signing_out(&account_id_hex(&laptop_app));
        let published = published_count(&relay);
        assert_eq!(
            laptop.sign_out_through_siblings_step().await.unwrap(),
            SiblingSignOut::OnItsOwn
        );
        assert_eq!(
            published_count(&relay),
            published,
            "sign-out commits nothing"
        );
        if status == DeviceStatusV1::Leaving {
            // Retain the leaving-decider refusal proof. Ordinary maintenance
            // is not driven during sign-out; its separate Moved cleanup is
            // not part of this sign-out admission contract.
            laptop.drive_device_removals().await;
            assert_eq!(published_count(&relay), published, "nothing goes out");
        }
        assert_eq!(pending_removals(&laptop_app), 0);
    }
}

/// A device with no device group, or whose own link is not made yet, signs
/// out on its own at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_without_a_made_link_signs_out_on_its_own() {
    let mut devices = phone_and_laptop().await;
    let _phone_signing_out = devices
        .phone_app
        .begin_signing_out(&account_id_hex(&devices.phone_app));
    assert_eq!(
        devices
            .phone
            .sign_out_through_siblings_step()
            .await
            .unwrap(),
        SiblingSignOut::OnItsOwn,
        "no device group"
    );

    let (mut devices, group) = linked_devices().await;
    assert!(
        !link_made(&devices.laptop, &group, &slot_of(&devices.laptop)),
        "the laptop has not made its first commit"
    );
    let _laptop_signing_out = devices
        .laptop_app
        .begin_signing_out(&account_id_hex(&devices.laptop_app));
    let published = published_count(&devices.relay);
    assert_eq!(
        devices
            .laptop
            .sign_out_through_siblings_step()
            .await
            .unwrap(),
        SiblingSignOut::OnItsOwn
    );
    assert_eq!(published_count(&devices.relay), published);
}

/// The laptop starts signing out, then the phone's user removes it. The
/// removal reaches the laptop, which is not unlinked and is told nothing.
/// Every publish of its account is held back but its sign-out's own steps:
/// it can still delete its own slot, and sends nothing else. A chat message
/// does not go out, no maintenance pass or push token retry runs, and it
/// keeps its leaf in the chat its account is the last admin of, sending
/// nothing there, not even the push token removal a leave sends first
/// (mdk#2818). While the slot's deletion waits on its relay, a
/// profile published beside it, in the same task or a spawned one, is still
/// refused. When its sign-out ends without a wipe, the next pairing drive
/// finds the stored removal and unlinks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_removed_while_signing_out_is_not_unlinked() {
    let (devices, group, [notes]) = tagging_devices_with_chats::<1>().await;
    let Devices {
        _dirs,
        relay,
        mut phone,
        laptop_app,
        mut laptop,
        ..
    } = devices;
    drive_pairing_now(&mut laptop).await;
    laptop
        .upsert_and_share_push_registration(
            PushPlatform::Fcm,
            "laptop-token",
            &nostr::prelude::Keys::generate().public_key().to_hex(),
            None,
        )
        .await
        .unwrap();
    let mut laptop_cursor = published_count(&relay);
    let account_id_hex = account_id_hex(&laptop_app);
    let laptop_signing_out = laptop_app.begin_signing_out(&account_id_hex);

    phone
        .remove_linked_device(&hex::encode(slot_of(&laptop)))
        .await
        .unwrap();
    deliver_and_sync(&mut laptop, &relay, &mut laptop_cursor).await;
    assert!(laptop.runtime.group_record(&group).unwrap().removed);
    assert!(!laptop.device_unlinked());
    let account = laptop_app.account_home().account("alice").unwrap();
    assert!(!account.unlinked && !account.signed_out);
    assert!(
        laptop_app.account_publishing_stopped(&account_id_hex),
        "all but its sign-out is held back"
    );
    assert_eq!(
        laptop.sign_out_through_siblings_step().await.unwrap(),
        SiblingSignOut::OnItsOwn
    );

    let published = published_count(&relay);
    let _ = laptop
        .send_app_event(
            &notes,
            AppMessageIntent::Chat {
                content: "after the removal".to_owned(),
            },
        )
        .await;
    laptop.run_due_maintenance().await.unwrap();
    assert!(
        !laptop
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    assert_eq!(
        laptop.leave_group_for_sign_out(&notes).await.unwrap(),
        SignOutLeave::Kept(SignOutAdminKeep::LastAdmin)
    );
    assert_eq!(published_count(&relay), published, "nothing goes out");

    let publish_profile = |app: MarmotApp| async move {
        app.publish_user_profile(
            "alice",
            nostr_directory::UserProfileMetadata::default(),
            AccountRelayListBootstrap::new(
                vec![TransportEndpoint("wss://relay.example".to_owned())],
                Vec::new(),
            ),
        )
        .await
    };
    let published = published_count(&relay);
    relay.block_next_publish();
    let (withdrawn, beside) = tokio::join!(laptop.withdraw_key_package_slot(), async {
        tokio::time::timeout(Duration::from_secs(10), relay.wait_for_blocked_publish())
            .await
            .expect("the slot's deletion reaches its relay");
        let beside = (
            publish_profile(laptop_app.clone()).await,
            tokio::spawn(publish_profile(laptop_app.clone()))
                .await
                .unwrap(),
        );
        relay.release_publish();
        beside
    });
    // One slot per suite the laptop publishes in: the primary and, on the
    // shipped default, its derived post-quantum slot.
    assert_eq!(
        withdrawn.unwrap(),
        laptop.runtime.supported_ciphersuite_ids().len()
    );
    // The withdrawal wakes the worker's KeyPackage catch-up (mdk#2923).
    assert!(laptop.key_package_lifecycle_changed);
    for refused in [beside.0, beside.1] {
        assert!(
            matches!(
                refused,
                Err(AppError::Transport(cgka_traits::TransportAdapterError::Publish(ref reason)))
                    if reason == "this device is unlinked"
            ),
            "{refused:?}"
        );
    }
    assert_eq!(
        published_count(&relay),
        published + laptop.runtime.supported_ciphersuite_ids().len(),
        "its slots' deletions go out, and nothing beside them"
    );
    assert!(laptop_app.account_publishing_stopped(&account_id_hex));

    drop(laptop_signing_out);
    drive_pairing_now(&mut laptop).await;
    assert!(laptop.device_unlinked());
}

/// A device a removal holds while it signs out runs no maintenance pass, so
/// its device-group work holds no 15 s retry, even owed invitation work
/// (mdk#3265). The device-group times kept their own copy of maintenance's
/// early returns, without this one, and retried every 15 s until the hold
/// lifted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_sign_out_owes_no_device_group_maintenance() {
    let (devices, _group, _chats) = tagging_devices_with_chats::<1>().await;
    let Devices {
        _dirs,
        relay,
        mut phone,
        laptop_app,
        mut laptop,
        ..
    } = devices;
    let mut laptop_cursor = published_count(&relay);
    let account_id_hex = account_id_hex(&laptop_app);
    let _laptop_signing_out = laptop_app.begin_signing_out(&account_id_hex);
    phone
        .remove_linked_device(&hex::encode(slot_of(&laptop)))
        .await
        .unwrap();
    deliver_and_sync(&mut laptop, &relay, &mut laptop_cursor).await;
    assert!(laptop.hold_removed_sign_out_publishing().unwrap());
    laptop.invitation_decisions_changed = true;
    laptop.device_group_work_changed = true;
    assert_eq!(
        laptop.device_group_due(&[]).unwrap(),
        Default::default(),
        "a held sign-out owes no device-group maintenance"
    );
}

/// A sibling's `leaving` entry whose link is not made is never decided: no
/// device may remove a device before its first commit in the device group
/// (marmot#521). The phone sets the laptop's entry, whose first commit has
/// not landed, to `leaving`, as a faulty device might.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leaving_entry_whose_link_is_not_made_is_not_removed() {
    let (mut devices, group) = linked_devices().await;
    let laptop_slot = slot_of(&devices.laptop);
    assert!(!link_made(&devices.phone, &group, &laptop_slot));
    assert!(matches!(
        devices
            .phone
            .runtime
            .edit_device_roster_entry(&group, &laptop_slot, &[], |entry| {
                entry.status = DeviceStatusV1::Leaving;
            })
            .await
            .unwrap(),
        DeviceRosterEdit::Committed(_)
    ));
    assert_eq!(
        status_of(&devices.phone, &group, &devices.laptop),
        DeviceStatusV1::Leaving
    );

    devices.phone.decide_leaving_siblings().unwrap();
    devices.phone.backdate_leaving_siblings(31);
    devices.phone.decide_leaving_siblings().unwrap();
    assert!(devices.phone.leaving_siblings.is_empty());
    assert_eq!(pending_removals(&devices.phone_app), 0);
}

/// `sign_out_and_wipe` on a running laptop: its `leaving` commit is
/// confirmed, so it leaves the chat both are in to the phone, deletes its
/// slot and wipes. A real competing client initially holds the account
/// session: the failed worker start is retried after that client closes,
/// rather than being mistaken for an account that never runs a worker.
/// The phone then removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_out_and_wipe_leaves_a_shared_chat_to_the_sibling() {
    let (mut devices, group) = tagging_devices().await;
    let chat = chat_with_both(&mut devices).await;
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        laptop_app,
        laptop,
        ..
    } = devices;
    let laptop_slot = slot_of(&laptop);
    let mut phone_cursor = published_count(&relay);
    let runtime = MarmotAppRuntime::new(laptop_app.clone());
    assert!(matches!(
        runtime.reconcile_accounts().await,
        Err(AppError::AccountSessionBusy)
    ));
    let before = startup_retries_suppressed(&runtime);
    let mut wipe = Box::pin(runtime.sign_out_and_wipe("alice"));
    tokio::select! {
        biased;
        () = wait_for_startup_retry(&runtime, before) => {}
        outcome = &mut wipe => panic!("a temporary acquisition failure skipped sibling sign-out: {outcome:?}"),
    }
    drop(laptop);

    let outcome = wipe.await.unwrap();
    assert_eq!(outcome.groups_left_to_siblings, 1);
    assert_eq!(outcome.groups_left, 0);
    assert!(outcome.group_leave_failures.is_empty());
    assert!(!outcome.siblings_not_reached);
    assert_eq!(outcome.key_packages_deleted, 1);
    assert!(outcome.local_cleanup.completed);
    assert!(!laptop_app.signing_out(&account_id_hex(&phone_app)));
    runtime.shutdown().await;

    deliver_and_sync(&mut phone, &relay, &mut phone_cursor).await;
    assert_eq!(
        roster(&phone, &group).devices[&laptop_slot].status,
        DeviceStatusV1::Leaving
    );
    decide_after_delay(&mut phone, &phone_app, laptop_slot).await;
    assert!(leaf_claims(&phone, &chat, &roster(&phone, &group)).is_empty());
}

/// The laptop's `leaving` commit cannot go out, so it is not confirmed in
/// time: the laptop says its siblings could not be asked and leaves every
/// chat itself, reporting the one its account administers as one it could
/// not leave: the phone stays in it, and a step-down would take the
/// phone's admin rights too (mdk#2818).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_out_and_wipe_leaves_every_chat_when_siblings_are_not_reached() {
    let (mut devices, _group) = tagging_devices().await;
    let chat = chat_with_both(&mut devices).await;
    let Devices {
        _dirs,
        relay,
        laptop_app,
        laptop,
        ..
    } = devices;
    drop(laptop);
    let runtime = MarmotAppRuntime::new(laptop_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    laptop_app.set_sign_out_leaving_wait(Duration::from_secs(1));
    relay.fail_publishes_of_kind(445);

    let outcome = runtime.sign_out_and_wipe("alice").await.unwrap();
    assert!(outcome.siblings_not_reached);
    assert_eq!(outcome.groups_left_to_siblings, 0);
    // Its account administers the chat, so it cannot leave it itself: the
    // chat keeps its leaf and is reported to its user.
    assert_eq!(outcome.groups_left, 0);
    assert_eq!(
        outcome.group_leave_failures,
        [crate::GroupLeaveFailure {
            group_id_hex: hex::encode(chat.as_slice()),
            reason: "account is an admin and another of its devices stays in the chat".to_owned(),
        }]
    );
    assert!(outcome.local_cleanup.completed);
    runtime.shutdown().await;
}

/// A step that answers after the `leaving` deadline counts as not reached,
/// a confirmation included, so a busy worker does not stretch the wait. The
/// laptop's entry already reads `leaving`, so the wipe's first step would
/// confirm it, but that step waits behind a message held at its relay until
/// the deadline has passed: the laptop tries to leave every chat itself.
#[tokio::test(start_paused = true)]
async fn a_confirmation_after_the_deadline_counts_as_not_reached() {
    let (mut devices, group) = tagging_devices().await;
    let chat = chat_with_both(&mut devices).await;
    let Devices {
        _dirs,
        relay,
        laptop_app,
        mut laptop,
        ..
    } = devices;
    assert_eq!(
        laptop.sign_out_through_siblings_step().await.unwrap(),
        SiblingSignOut::Pending
    );
    assert_eq!(status_of(&laptop, &group, &laptop), DeviceStatusV1::Leaving);
    drop(laptop);
    let runtime = MarmotAppRuntime::new(laptop_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    // The worker's first maintenance pass sends before the message is held.
    runtime.run_due_maintenance("alice").await.unwrap();
    let wait = Duration::from_millis(500);
    laptop_app.set_sign_out_leaving_wait(wait);
    relay.block_next_publish();
    let send = tokio::spawn({
        let runtime = runtime.clone();
        let chat = chat.clone();
        async move { runtime.send_message("alice", &chat, b"held".to_vec()).await }
    });
    tokio::time::timeout(Duration::from_secs(10), relay.wait_for_blocked_publish())
        .await
        .expect("the message reaches its relay");

    let mut wipe = Box::pin(runtime.sign_out_and_wipe("alice"));
    tokio::select! {
        _ = &mut wipe => panic!("the wipe's steps wait behind the held message"),
        // Past the deadline, which starts once the wipe has started.
        () = tokio::time::sleep(wait * 4) => {}
    }
    relay.release_publish();
    let outcome = wipe.await.unwrap();
    assert!(outcome.siblings_not_reached);
    assert_eq!(outcome.groups_left_to_siblings, 0);
    let [failure] = outcome.group_leave_failures.as_slice() else {
        panic!("one chat it could not leave: {outcome:?}");
    };
    assert_eq!(failure.group_id_hex, hex::encode(chat.as_slice()));
    assert!(outcome.local_cleanup.completed);
    send.await.unwrap().unwrap();
    runtime.shutdown().await;
}

/// The deadline covers the worker's start too. A wipe whose account worker
/// is still opening at the deadline says its siblings were not reached,
/// though this account would have signed out on its own: the wipe cannot
/// tell. The start it gave up on is reaped, and the wipe's later stages get
/// a working worker once the open goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_worker_still_opening_at_the_deadline_counts_as_not_reached() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = device_group_app_at(&dir, relay.clone());
    let runtime = MarmotAppRuntime::new(app.clone());
    // Longer than the worker's first answer once open, so only the
    // deadline over its start ends the wait.
    let wait = Duration::from_secs(2);
    app.set_sign_out_leaving_wait(wait);
    let (reached_tx, reached) = std::sync::mpsc::channel();
    let (proceed, proceed_rx) = std::sync::mpsc::channel();
    app.install_local_open_gate(
        "alice",
        crate::AccountStartupStage::SessionOpen,
        reached_tx,
        proceed_rx,
    )
    .unwrap();

    let mut wipe = Box::pin(runtime.sign_out_and_wipe("alice"));
    tokio::select! {
        _ = &mut wipe => panic!("the wipe waits on the worker's start"),
        () = async {
            tokio::task::spawn_blocking(move || {
                reached.recv_timeout(Duration::from_secs(30)).unwrap();
            })
            .await
            .unwrap();
            // Past the deadline, which started before the open was held.
            tokio::time::sleep(wait + Duration::from_millis(500)).await;
        } => {}
    }
    proceed.send(()).unwrap();
    let outcome = wipe.await.unwrap();
    assert!(outcome.siblings_not_reached);
    // The slot's deletion runs on the worker that replaced the abandoned
    // start.
    assert!(
        outcome.key_package_failures.is_empty(),
        "{:?}",
        outcome.key_package_failures
    );
    assert!(outcome.local_cleanup.completed);
    runtime.shutdown().await;
}

/// A real failed worker start is still being retried when the public runtime
/// shuts down. The sibling wait ends promptly rather than keeping shutdown
/// behind its ordinary 30-second deadline, and the account is kept for retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutting_down_ends_a_wipes_worker_retry_without_waiting_for_its_deadline() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = device_group_app_at(&dir, relay.clone());
    let held_client = app.client("alice").await.unwrap();
    let runtime = MarmotAppRuntime::new(app.clone());
    assert!(matches!(
        runtime.reconcile_accounts().await,
        Err(AppError::AccountSessionBusy)
    ));
    let before = startup_retries_suppressed(&runtime);
    let mut wipe = Box::pin(runtime.sign_out_and_wipe("alice"));
    tokio::select! {
        biased;
        () = wait_for_startup_retry(&runtime, before) => {}
        outcome = &mut wipe => panic!("the eligible account's failed start was not retried: {outcome:?}"),
    }
    // Keep polling both public operations: pausing a wipe while it owns a
    // lifecycle transaction would itself prevent shutdown from completing.
    let ((), outcome) = tokio::join!(runtime.shutdown(), async {
        tokio::time::timeout(Duration::from_secs(5), &mut wipe)
            .await
            .expect("runtime shutdown ends the sibling wait before its 30-second deadline")
            .unwrap()
    });
    assert!(outcome.siblings_not_reached);
    assert!(!outcome.local_cleanup.completed);
    assert_eq!(
        outcome.local_cleanup.reason.as_deref(),
        Some("runtime is shutting down")
    );
    assert!(app.account_home().account("alice").is_ok());
    drop(held_client);
}

/// The laptop's `sign_out_and_wipe` sends its `leaving` commit, and the
/// phone sees it and removes the laptop before the laptop learns that the
/// commit went out, and out of the chat both are in. The removal reaches
/// the laptop mid-wait: it is not unlinked but signs out on its own, does
/// not try to leave the chat it is no longer in, and from then on sends
/// only its SelfRemove from a chat bob administers and its slot's
/// deletion. It takes no step-down in a chat its account and bob both
/// administer, so it keeps its leaf there and reports why (mdk#2818).
#[tokio::test(start_paused = true)]
async fn sign_out_and_wipe_finishes_when_removed_mid_wait() {
    let (mut devices, group) = linked_devices().await;
    // Keep this chat older than private stock: founding Adds include siblings
    // regardless of the old-chat setting. Gap filling must leave it alone too.
    let with_bob = create_chat(&mut devices.laptop, "existing chat", &[]).await;
    let co_admin = create_chat(&mut devices.laptop, "co-admin chat", &[]).await;
    let phone_slot = slot_of(&devices.phone);
    assert!(matches!(
        devices
            .phone
            .runtime
            .edit_device_roster_entry(&group, &phone_slot, &[], |entry| {
                entry.settings.add_to_all_chats = false;
                entry.rename_id = Some(rand::random());
            })
            .await
            .unwrap(),
        DeviceRosterEdit::Committed(_)
    ));
    deliver_all(&mut devices.laptop, &devices.relay).await;
    let (mut devices, group) = tag_linked_devices(devices, group).await;
    let chat = chat_with_both(&mut devices).await;
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        laptop_app,
        mut laptop,
        ..
    } = devices;
    let laptop_slot = slot_of(&laptop);
    // A chat with bob that bob administers and no sibling is in: the laptop
    // leaves it itself, even once removed.
    let bob_dir = tempfile::tempdir().unwrap();
    let bob_id = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap()
        .account_id_hex;
    let bob_app = device_group_app_at(&bob_dir, relay.clone());
    let mut bob = bob_app.client("bob").await.unwrap();
    bob.publish_key_package().await.unwrap();
    remember_test_member_inbox(&laptop_app, &bob_id, "wss://relay.example");
    laptop
        .invite_members(&with_bob, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    laptop.promote_admin(&with_bob, &bob_id).await.unwrap();
    laptop.self_demote_admin(&with_bob).await.unwrap();
    bob.publish_key_package().await.unwrap();
    laptop
        .invite_members(&co_admin, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    laptop.promote_admin(&co_admin, &bob_id).await.unwrap();
    let laptop_key = crate::tests::own_signature_key_in(&laptop, &with_bob);
    drop(laptop);
    let mut phone_cursor = published_count(&relay);
    let runtime = MarmotAppRuntime::new(laptop_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    // The worker's first maintenance pass sends before the wipe starts.
    runtime.run_due_maintenance("alice").await.unwrap();
    // The phone's signature keys in every suite it operates.
    let phone_keys: Vec<Vec<u8>> = phone
        .runtime
        .supported_ciphersuite_ids()
        .into_iter()
        .map(|suite| {
            phone
                .runtime
                .own_signature_key_for_ciphersuite(suite)
                .unwrap()
        })
        .collect();
    let with_bob_record = cgka_traits::storage::GroupStorage::get_group(
        &laptop_app.account_storage("alice").unwrap(),
        &with_bob,
    )
    .unwrap();
    assert!(!with_bob_record.is_terminal());
    assert!(
        with_bob_record
            .members
            .iter()
            .any(|member| { member.credential == laptop_key })
    );
    assert!(
        with_bob_record
            .members
            .iter()
            .all(|member| !phone_keys.contains(&member.credential)),
        "bob's chat has no phone leaf before the wipe"
    );
    let account_id_hex = account_id_hex(&laptop_app);

    relay.block_next_publish();
    let mut wipe = Box::pin(runtime.sign_out_and_wipe("alice"));
    tokio::select! {
        _ = &mut wipe => panic!("the wipe waits on its siblings"),
        () = relay.wait_for_blocked_publish() => {}
    }
    let leaving = relay.attempted_events().pop().unwrap();
    assert_eq!(leaving.kind, 445, "the laptop's `leaving` commit");
    deliver_new(&mut phone, &relay, &mut phone_cursor).await;
    deliver_events(&mut phone, &[leaving]).await;
    phone.sync().await.unwrap();
    decide_after_delay(&mut phone, &phone_app, laptop_slot).await;
    assert!(
        leaf_claims(&phone, &chat, &roster(&phone, &group)).is_empty(),
        "the phone takes the laptop out of the chat too"
    );
    // Separate apps share no live relay: route the removal in.
    let removal = relay.published_events.lock().unwrap()[phone_cursor..].to_vec();
    for event in removal {
        laptop_app
            .inner
            .relay_plane
            .handle_relay_event_for_test(NostrRelayEvent {
                endpoint: TransportEndpoint("wss://relay.example".to_owned()),
                subscription_id: Some("removal-mid-wait".to_owned()),
                event,
            })
            .await
            .unwrap();
    }
    relay.release_publish();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !laptop_app.account_publishing_stopped(&account_id_hex) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the removal reaches the laptop");
    let attempted = relay.attempted_events().len();

    let outcome = wipe.await.unwrap();
    assert!(!outcome.siblings_not_reached);
    assert_eq!(outcome.groups_left_to_siblings, 0);
    // It leaves bob's chat and keeps the one its account still
    // administers; the shared chat it is no longer in is neither left nor
    // reported.
    assert_eq!(outcome.groups_left, 1);
    assert_eq!(
        outcome.group_leave_failures,
        [crate::GroupLeaveFailure {
            group_id_hex: hex::encode(co_admin.as_slice()),
            reason: "account is an admin of the chat".to_owned(),
        }]
    );
    assert_eq!(outcome.key_packages_deleted, 1);
    assert!(outcome.local_cleanup.completed);
    assert_eq!(
        relay.attempted_events()[attempted..]
            .iter()
            .map(|event| event.kind)
            .collect::<Vec<_>>(),
        // One deletion per suite slot: the primary and, on the shipped
        // default, its derived post-quantum slot.
        vec![445, 5, 5],
        "only its SelfRemove in bob's chat and its slots' deletions go out, no step-down"
    );
    runtime.shutdown().await;
}

/// A Rust caller that drops a wipe while it waits on its siblings, here
/// before its `leaving` commit could go out, leaves the account not signing
/// out, so its maintenance and removal note run again. MarmotKit's export
/// keeps the wipe running instead.
#[tokio::test(start_paused = true)]
async fn a_cancelled_sign_out_leaves_the_account_not_signing_out() {
    let (mut devices, _group) = tagging_devices().await;
    chat_with_both(&mut devices).await;
    let Devices {
        _dirs,
        relay,
        laptop_app,
        laptop,
        ..
    } = devices;
    drop(laptop);
    let runtime = MarmotAppRuntime::new(laptop_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    relay.fail_publishes_of_kind(445);
    let account_id_hex = account_id_hex(&laptop_app);

    let mut wipe = Box::pin(runtime.sign_out_and_wipe("alice"));
    tokio::select! {
        _ = &mut wipe => panic!("the wipe waits on the siblings"),
        () = async {
            while !laptop_app.signing_out(&account_id_hex) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        } => {}
    }
    drop(wipe);

    assert!(!laptop_app.signing_out(&account_id_hex));
    runtime.shutdown().await;
}

/// A wipe waits on the siblings and the relays before it removes anything
/// here. When the process ends in that time, the next start finishes it. A
/// wipe its caller cancelled is given up, once no other wipe of it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_start_finishes_a_wipe_the_process_did_not() {
    let (mut devices, _group) = tagging_devices().await;
    chat_with_both(&mut devices).await;
    let Devices {
        _dirs,
        relay,
        laptop_app,
        laptop,
        ..
    } = devices;
    drop(laptop);
    let home = laptop_app.account_home();
    let noted = || home.accounts_to_wipe().unwrap().len();
    let runtime = MarmotAppRuntime::new(laptop_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    relay.fail_publishes_of_kind(445);

    let mut wipe = Box::pin(runtime.sign_out_and_wipe("alice"));
    assert!(futures::poll!(wipe.as_mut()).is_pending());
    assert_eq!(noted(), 1);
    let mut again = Box::pin(runtime.sign_out_and_wipe("alice"));
    assert!(futures::poll!(again.as_mut()).is_pending());
    drop(wipe);
    assert_eq!(noted(), 1, "the second wipe still runs");
    drop(again);
    assert_eq!(noted(), 0, "cancelled");

    relay.allow_all_publish_kinds();
    relay.block_next_publish_of_kind(445);
    let mut wipe = Box::pin(runtime.sign_out_and_wipe("alice"));
    tokio::select! {
        _ = &mut wipe => panic!("the wipe waits on the siblings"),
        () = relay.wait_for_blocked_publish() => {}
    }
    let (outcome, closed) = tokio::join!(wipe, runtime.shutdown_and_close());
    closed.unwrap();
    assert!(!outcome.unwrap().local_cleanup.completed);
    assert_eq!(home.accounts().unwrap().len(), 1);
    let root = home.root().to_owned();
    drop((runtime, laptop_app));

    let restarted = MarmotApp::try_with_relays_and_account_home_and_config(
        &root,
        vec!["wss://relay.example".into()],
        AccountHome::open(&root),
        device_group_defaults(),
    )
    .unwrap();
    assert!(restarted.account_home().accounts().unwrap().is_empty());
}

/// A host that cancels a wipe and starts another overlaps two sign-outs of
/// one account: it stays signing out until the last of them ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_signs_out_until_its_last_sign_out_ends() {
    let dir = tempfile::tempdir().unwrap();
    let app = device_group_app_at(&dir, Arc::new(ScriptedPushRelayClient::default()));
    let account_id_hex = "aa".repeat(32);
    let first = app.begin_signing_out(&account_id_hex);
    let second = app.begin_signing_out(&account_id_hex);
    drop(first);
    assert!(app.signing_out(&account_id_hex));
    drop(second);
    assert!(!app.signing_out(&account_id_hex));
}

/// Accounts without permission to request sibling sign-out finish immediately:
/// this includes an admitted worker whose unfinished onboarding permits setup
/// traffic but still rejects ordinary commands. No sibling request is reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accounts_without_sibling_signout_commands_are_wiped_immediately() {
    #[derive(Clone, Copy, Debug)]
    enum Case {
        SignedOut,
        MissingSigner,
        OnboardingGated,
        OnboardingWorkerCommandGated,
    }
    for case in [
        Case::SignedOut,
        Case::MissingSigner,
        Case::OnboardingGated,
        Case::OnboardingWorkerCommandGated,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        let account = match case {
            Case::MissingSigner => home
                .add_external_signer_account(
                    &nostr::prelude::Keys::generate().public_key().to_hex(),
                )
                .unwrap(),
            Case::SignedOut | Case::OnboardingGated => home.create_account("alice").unwrap(),
            Case::OnboardingWorkerCommandGated => {
                use nostr::prelude::ToBech32;
                home.import_nostr_account_for_onboarding(
                    &nostr::prelude::Keys::generate()
                        .secret_key()
                        .to_bech32()
                        .unwrap(),
                )
                .unwrap()
                .account()
                .clone()
            }
        };
        if matches!(case, Case::OnboardingGated) {
            home.begin_account_setup_with(
                &account,
                false,
                marmot_account::AccountSetupKind::InteractiveIdentity,
                marmot_account::AccountSetupPhase::LocalStateCreated,
            )
            .unwrap();
        }
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = device_group_app_at(&dir, relay.clone());
        let runtime = MarmotAppRuntime::new(app.clone());
        if matches!(case, Case::OnboardingWorkerCommandGated) {
            use crate::{OnboardingOptions, OnboardingStatus, OnboardingStep};
            use nostr::prelude::ToBech32;
            // Initialize a real attempt through the public runtime, then retain
            // the durable shape left if its final KeyPackage publication was
            // interrupted. Earlier checks are done, but ready is still false.
            let keys = home.load_signing_keys(&account.label).unwrap();
            let mut snapshot = runtime
                .account_setup()
                .begin_onboarding(
                    zeroize::Zeroizing::new(keys.secret_key().to_bech32().unwrap()),
                    OnboardingOptions {
                        default_relays: vec!["wss://relay.example".into()],
                        discovery_relays: vec!["wss://relay.example".into()],
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert!(!snapshot.ready);
            for step in &mut snapshot.steps {
                step.status = if step.step == OnboardingStep::KeyPackage {
                    OnboardingStatus::Checking
                } else {
                    OnboardingStatus::Passed
                };
            }
            let mut checkpoint: serde_json::Value =
                serde_json::from_slice(&home.account_onboarding(&account.label).unwrap().unwrap())
                    .unwrap();
            checkpoint["snapshot"] = serde_json::to_value(snapshot).unwrap();
            home.set_account_onboarding(&account.label, &serde_json::to_vec(&checkpoint).unwrap())
                .unwrap();
            home.set_account_setup_phase(
                &account.label,
                marmot_account::AccountSetupPhase::KeyPackagePublicationStarted,
            )
            .unwrap();
        }
        runtime.reconcile_accounts().await.unwrap();
        if matches!(case, Case::SignedOut) {
            runtime
                .sign_out(
                    &account.label,
                    crate::runtime::SignOutOptions {
                        delete_key_packages: false,
                    },
                )
                .await
                .unwrap();
        }
        let managed = runtime
            .accounts()
            .managed_accounts()
            .unwrap()
            .into_iter()
            .find(|managed| managed.account_id_hex == account.account_id_hex)
            .unwrap();
        assert_eq!(
            managed.running,
            matches!(case, Case::OnboardingWorkerCommandGated),
            "{case:?} has its expected real worker admission"
        );
        if matches!(case, Case::OnboardingWorkerCommandGated) {
            assert!(matches!(
                runtime.start_device_link(&account.label).await,
                Err(AppError::OnboardingRequired)
            ));
        }
        app.set_sign_out_leaving_wait(Duration::from_secs(1));

        let outcome = runtime.sign_out_and_wipe(&account.label).await.unwrap();
        assert!(!outcome.siblings_not_reached, "{case:?}");
        assert!(outcome.local_cleanup.completed, "{case:?}");
        runtime.shutdown().await;
    }
}

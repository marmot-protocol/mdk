//! Push snapshot on add (mdk#2611). A device whose Commit adds leaves owes the
//! group, once the Commit merges, kind 448 lists of every token record it holds
//! and kind 449 lists of every relayable tombstone, so a new member learns the
//! tokens of members who are offline.

use super::push_token_reshare::{Device, Fixture, group_message_count};
use super::*;
use std::collections::BTreeSet;

/// Bob's account keys, which sign the records and removals the tests plant.
fn bob_keys(fx: &Fixture) -> nostr::prelude::Keys {
    fx.bob
        .client
        .app
        .account_home()
        .load_signing_keys(&fx.bob.label)
        .unwrap()
}

/// A record or removal of Bob's leaf for a server other than the fixture's.
fn bob_record(fx: &Fixture, server_index: usize, relay_hint: String) -> GroupPushTokenRecord {
    let (member_id_hex, leaf_index) = fx.bob.leaf(&fx.group);
    let mut record = GroupPushTokenRecord {
        group_id_hex: fx.group_hex(),
        member_id_hex: member_id_hex.clone(),
        leaf_index,
        platform: PushPlatform::Fcm,
        token_fingerprint: notifications::push_token_fingerprint(
            fx.group.as_slice(),
            &member_id_hex,
            PushPlatform::Fcm,
            &server_index.to_be_bytes(),
        )
        .unwrap(),
        server_pubkey_hex: format!("{:064x}", server_index + 1),
        relay_hint: Some(relay_hint),
        encrypted_token: vec![0x5A; notifications::PUSH_ENCRYPTED_TOKEN_LEN],
        owner_ts: notifications::unix_now_ms(),
        owner_sig: String::new(),
        updated_at_ms: 0,
    };
    record.sign_owner(&bob_keys(fx)).unwrap();
    record
}

fn bob_removal(fx: &Fixture, server_index: usize) -> notifications::PushTokenRemovalRecord {
    let (member_id_hex, leaf_index) = fx.bob.leaf(&fx.group);
    let mut removal = notifications::PushTokenRemovalRecord {
        member_id_hex: member_id_hex.clone(),
        leaf_index,
        platform: PushPlatform::Fcm,
        token_fingerprint: notifications::push_token_fingerprint(
            fx.group.as_slice(),
            &member_id_hex,
            PushPlatform::Fcm,
            &[9],
        )
        .unwrap(),
        server_pubkey_hex: format!("{:064x}", server_index + 1),
        owner_ts: notifications::unix_now_ms(),
        owner_sig: String::new(),
    };
    removal.sign_owner(&fx.group_hex(), &bob_keys(fx)).unwrap();
    removal
}

fn hold_tombstone(
    device: &Device,
    group_hex: &str,
    removal: &notifications::PushTokenRemovalRecord,
) {
    let tombstone =
        crate::conversions::account_push_token_tombstone_from_removal(group_hex, removal, 1)
            .unwrap();
    device
        .client
        .app
        .account_storage(&device.label)
        .unwrap()
        .app_storage()
        .apply_group_push_token_tombstone(&tombstone)
        .unwrap();
}

fn owed(device: &Device, group_hex: &str) -> Option<u64> {
    device
        .client
        .app
        .group_push_snapshot_owed(&device.label, group_hex)
        .unwrap()
}

fn current_epoch(device: &Device, group: &GroupId) -> u64 {
    device.client.runtime.epoch_state(group).unwrap().epoch().0
}

/// Published kind-445 events since `from`.
fn group_messages_since(relay: &ScriptedPushRelayClient, from: usize) -> Vec<NostrTransportEvent> {
    relay.published_events.lock().unwrap()[from..]
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .cloned()
        .collect()
}

fn close_device(device: Device) -> (MarmotApp, String, String, usize) {
    let app = device.client.app.clone();
    drop(device.client);
    (app, device.label, device.account_id_hex, device.cursor)
}

/// The adder relays an offline member's record and tombstone exactly as the
/// owner signed them, and the new member applies both after verifying Bob's
/// signatures, though Alice sent them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_relays_an_offline_members_record_and_tombstone() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let removal = bob_removal(&fx, 7);
    hold_tombstone(&fx.alice, &group_hex, &removal);
    let bob_held_by_alice = fx
        .alice
        .client
        .app
        .group_push_tokens(&fx.alice.label, &group_hex)
        .unwrap()
        .into_iter()
        .find(|record| record.member_id_hex == fx.bob.account_id_hex)
        .unwrap();

    // Bob stays offline from here on, so he never re-shares to Carol.
    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    assert_eq!(
        owed(&fx.alice, &group_hex),
        Some(current_epoch(&fx.alice, &group) - 1),
        "owed once the epoch passes the one the add started from"
    );
    assert!(fx.alice.client.take_queued_push_registration_share());
    assert!(fx.alice.client.has_pending_push_registration_work());

    let before = group_message_count(&relay);
    fx.alice.push_pass_beside_a_waiting_send().await;
    assert!(
        fx.alice.client.has_due_push_snapshot(),
        "a waiting send goes first"
    );
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    assert_eq!(
        group_message_count(&relay) - before,
        2,
        "one token list and one removal list"
    );
    assert_eq!(owed(&fx.alice, &group_hex), None);
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    assert_eq!(group_message_count(&relay) - before, 2, "sent once");

    fx.carol.join(&relay, &group).await;
    fx.carol.receive(&relay).await;
    let carol_records = fx
        .carol
        .client
        .app
        .group_push_tokens(&fx.carol.label, &group_hex)
        .unwrap();
    let bob_held_by_carol = carol_records
        .iter()
        .find(|record| record.member_id_hex == fx.bob.account_id_hex)
        .expect("Carol learned Bob's token from Alice");
    assert_eq!(bob_held_by_carol.owner_sig, bob_held_by_alice.owner_sig);
    assert_eq!(bob_held_by_carol.owner_ts, bob_held_by_alice.owner_ts);
    assert_eq!(
        fx.carol.token_leaves(&group),
        BTreeSet::from([fx.alice.leaf(&group), fx.bob.leaf(&group)])
    );
    let carol_tombstones = fx
        .carol
        .client
        .app
        .group_push_token_tombstones(&fx.carol.label, &group_hex)
        .unwrap();
    assert_eq!(carol_tombstones.len(), 1);
    assert_eq!(carol_tombstones[0].removal.as_ref(), Some(&removal));
}

/// Every group message of a snapshot too large for one fits 64 KiB as
/// published, and the new member applies every record in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_splits_into_group_messages_that_fit_64_kib() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    const PLANTED: usize = 70;
    for index in 0..PLANTED {
        let hint = format!("wss://relay.example/{}", "\"\\".repeat(index * 9));
        let record = bob_record(&fx, index, hint);
        fx.alice
            .client
            .app
            .upsert_group_push_token(&fx.alice.label, &record)
            .unwrap();
    }

    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    let before = relay.published_events.lock().unwrap().len();
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    let sent = group_messages_since(&relay, before);
    assert!(sent.len() >= 4, "{} lists", sent.len());
    for event in &sent {
        let len = serde_json::to_vec(event).unwrap().len();
        assert!(len <= 65_536, "a {len}-byte group message");
    }

    fx.carol.join(&relay, &group).await;
    fx.carol.receive(&relay).await;
    let held = fx
        .carol
        .client
        .app
        .group_push_tokens(&fx.carol.label, &group_hex)
        .unwrap();
    // Alice's own record, Bob's shared one, and every planted record.
    assert_eq!(held.len(), PLANTED + 2);
}

async fn assert_offline_record_delivered(
    carol: &mut Device,
    bob: &Device,
    group: &GroupId,
    relay: &ScriptedPushRelayClient,
) {
    carol.join(relay, group).await;
    carol.receive(relay).await;
    assert!(
        carol.token_leaves(group).contains(&bob.leaf(group)),
        "the offline member's record arrived in the snapshot"
    );
}

/// An owed snapshot survives a restart before it is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owed_snapshot_is_sent_after_a_restart() {
    let Fixture {
        _dir,
        relay,
        group,
        mut alice,
        bob,
        mut carol,
        ..
    } = Fixture::new().await;
    let group_hex = hex::encode(group.as_slice());
    alice.invite(&group, &[carol.account_id_hex.as_str()]).await;
    let mut alice = alice.reopen().await;
    assert!(owed(&alice, &group_hex).is_some());
    assert!(alice.client.has_pending_push_registration_work());
    assert!(
        !alice
            .client
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    assert_eq!(owed(&alice, &group_hex), None);
    assert!(!alice.client.has_pending_push_registration_work());

    assert_offline_record_delivered(&mut carol, &bob, &group, &relay).await;
    alice.receive(&relay).await;
}

/// A device that holds no records or tombstones settles its owed snapshot
/// without sending anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_that_holds_nothing_sends_no_snapshot() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    fx.alice
        .raw_connection()
        .execute("DELETE FROM group_push_tokens", [])
        .unwrap();
    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    assert!(owed(&fx.alice, &group_hex).is_some());

    let before = group_message_count(&relay);
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    assert_eq!(group_message_count(&relay), before);
    assert_eq!(owed(&fx.alice, &group_hex), None);
}

/// The owed snapshot is recorded before the Commit is staged, so a failure to
/// record it stages nothing and leaves the earlier owed snapshot as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_invite_persistence_leaves_the_owed_snapshot_as_it_was() {
    let mut fx = Fixture::new().await;
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let epoch = current_epoch(&fx.alice, &group);
    // An earlier add still owes its snapshot.
    assert!(
        fx.alice
            .client
            .app
            .record_group_push_snapshot_owed(&fx.alice.label, &group_hex, 0)
            .unwrap()
    );
    let connection = fx.alice.raw_connection();

    connection
        .execute_batch(
            "CREATE TRIGGER fail_invite BEFORE UPDATE ON group_push_gossip_state
             BEGIN SELECT RAISE(FAIL, 'injected snapshot failure'); END;",
        )
        .unwrap();
    let err = fx
        .alice
        .client
        .invite_members(&group, &[fx.carol.account_id_hex.as_str()])
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("injected snapshot failure"),
        "{err:?}"
    );
    connection
        .execute_batch("DROP TRIGGER fail_invite")
        .unwrap();
    assert_eq!(owed(&fx.alice, &group_hex), Some(0));
    assert_eq!(
        current_epoch(&fx.alice, &group),
        epoch,
        "no Commit was staged"
    );
    fx.alice.invite(&group, &[&fx.carol.account_id_hex]).await;
    assert_eq!(current_epoch(&fx.alice, &group), epoch + 1);
    assert_eq!(owed(&fx.alice, &group_hex), Some(epoch));
}

/// A Commit the relay rejects never merges, so it owes no snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_commit_owes_no_snapshot() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let before_attempt = relay.attempted_events.lock().unwrap().len();
    let epoch = current_epoch(&fx.alice, &group);
    let commit = transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE;
    relay.reject_nth_publish_of_kind(commit, 1);
    let err = fx
        .alice
        .client
        .invite_members(&group, &[fx.carol.account_id_hex.as_str()])
        .await
        .unwrap_err();
    assert_eq!(attempted_kinds_since(&relay, before_attempt), [commit]);
    assert!(
        matches!(&err, AppError::Publish(reason) if reason == "insufficient publish acknowledgements"),
        "{err:?}"
    );
    assert_eq!(current_epoch(&fx.alice, &group), epoch);
    assert_eq!(owed(&fx.alice, &group_hex), None);
    let before = group_message_count(&relay);
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    assert_eq!(group_message_count(&relay), before);
}

/// A merged member add by this account records the epoch its Commit started
/// from, which a queued invite cannot know in advance; a failed write is
/// retried. Another member's add owes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_member_add_event_owes_a_snapshot() {
    let mut fx = Fixture::new().await;
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let epoch = current_epoch(&fx.alice, &group);
    let added_by = |actor: &str| cgka_traits::engine::GroupEvent::GroupStateChanged {
        group_id: group.clone(),
        epoch: cgka_traits::EpochId(epoch),
        actor: Some(cgka_traits::MemberId::new(hex::decode(actor).unwrap())),
        change: cgka_traits::engine::GroupStateChange::MemberAdded {
            member: cgka_traits::MemberId::new(hex::decode(&fx.carol.account_id_hex).unwrap()),
        },
        origin_commit_id: None,
    };

    fx.alice
        .client
        .queue_push_registration_shares_for_member_adds(&[added_by(&fx.bob.account_id_hex)]);
    assert_eq!(owed(&fx.alice, &group_hex), None);

    let connection = fx.alice.raw_connection();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_owed BEFORE INSERT ON group_push_gossip_state
             BEGIN SELECT RAISE(FAIL, 'injected snapshot failure'); END;",
        )
        .unwrap();
    fx.alice
        .client
        .observe_event_projection_effects(
            &added_by(&fx.alice.account_id_hex),
            &mut SyncSummary::default(),
        )
        .unwrap();
    assert_eq!(owed(&fx.alice, &group_hex), None);
    connection.execute_batch("DROP TRIGGER fail_owed").unwrap();
    let _ = fx.alice.client.take_queued_push_registration_share();
    fx.alice.client.retry_pending_member_add_push_shares();
    assert_eq!(owed(&fx.alice, &group_hex), Some(epoch - 1));
    assert!(fx.alice.client.take_queued_push_registration_share());
    assert!(fx.alice.client.pending_own_add_push_snapshots.is_empty());
    assert!(fx.alice.client.has_pending_push_registration_work());
}

/// A queued invite owes its snapshot from the invite command on, so the
/// snapshot is sent after a restart even when the device never observed the
/// merge of the Commit that convergence made from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_invite_owes_a_snapshot_across_a_restart() {
    const QUIESCENCE_MS: u64 = 2_000;
    let (
        Fixture {
            _dir,
            relay,
            group,
            mut alice,
            mut bob,
            mut carol,
            ..
        },
        clock,
    ) = Fixture::with_settlement_quiescence_ms(QUIESCENCE_MS).await;
    let group_hex = hex::encode(group.as_slice());
    // Bob's Commit opens a settlement window on Alice, which holds her invite
    // back.
    bob.client
        .runtime
        .send(cgka_traits::SendIntent::SelfUpdate {
            group_id: group.clone(),
        })
        .await
        .unwrap();
    alice.receive(&relay).await;
    let epoch = current_epoch(&alice, &group);
    alice.invite(&group, &[carol.account_id_hex.as_str()]).await;
    assert!(
        alice
            .client
            .runtime
            .has_queued_outbound_intents(&group)
            .unwrap()
    );
    assert_eq!(owed(&alice, &group_hex), Some(epoch));
    let before = group_message_count(&relay);
    assert!(!alice.client.send_owed_push_snapshots().await);
    assert_eq!(
        group_message_count(&relay),
        before,
        "the add has not merged"
    );
    assert_eq!(owed(&alice, &group_hex), Some(epoch));

    // Convergence commits the queued invite below the app, whose projection
    // never sees the merge.
    clock.advance_ms(QUIESCENCE_MS + 1);
    alice
        .client
        .runtime
        .advance_convergence(&group)
        .await
        .unwrap();
    assert!(
        !alice
            .client
            .runtime
            .has_queued_outbound_intents(&group)
            .unwrap()
    );
    assert!(current_epoch(&alice, &group) > epoch);
    let mut alice = alice.reopen().await;
    assert!(
        !alice
            .client
            .retry_pending_push_registration_shares_best_effort()
            .await
    );
    assert_eq!(owed(&alice, &group_hex), None);
    assert_offline_record_delivered(&mut carol, &bob, &group, &relay).await;
    alice.receive(&relay).await;
}

/// A group that is not hydrated yet keeps its owed snapshot, which is sent
/// once the group is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unhydrated_group_keeps_its_owed_snapshot() {
    let Fixture {
        _dir,
        relay,
        group,
        mut alice,
        bob,
        mut carol,
        ..
    } = Fixture::new().await;
    let group_hex = hex::encode(group.as_slice());
    alice.invite(&group, &[carol.account_id_hex.as_str()]).await;
    // Leave the snapshot as the only push work.
    alice.client.share_push_registration().await.unwrap();
    let (app, label, account_id_hex, cursor) = close_device(alice);

    let plane = transport_nostr::MarmotRelayPlane::new(None, relay.clone());
    let mut alice = app
        .local_client_with_relay_plane_and_hydration(&label, &plane, None, true, None)
        .await
        .unwrap();
    alice.push_announce_timing.snapshot_jitter_max = std::time::Duration::ZERO;
    assert!(alice.runtime.epoch_state(&group).is_none());
    let before = group_message_count(&relay);
    assert!(!alice.send_owed_push_snapshots().await);
    assert!(!alice.has_pending_push_registration_work());
    assert_eq!(group_message_count(&relay), before);
    assert!(
        alice
            .app
            .group_push_snapshot_owed(&label, &group_hex)
            .unwrap()
            .is_some()
    );

    assert!(alice.runtime.ensure_group_hydrated(&group).unwrap());
    assert!(
        alice.has_pending_push_registration_work(),
        "due once hydrated"
    );
    drop(alice);

    let mut alice = Device::open(&app, &label, &account_id_hex, cursor).await;
    assert!(!alice.client.send_owed_push_snapshots().await);
    assert!(group_message_count(&relay) > before);
    assert_eq!(owed(&alice, &group_hex), None);
    assert_offline_record_delivered(&mut carol, &bob, &group, &relay).await;
}

/// A disband that is still in progress can fail and leave the group going, so
/// it holds the owed snapshot back instead of settling it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disband_in_progress_keeps_the_owed_snapshot() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    // Leave the snapshot as the only push work.
    fx.alice.client.share_push_registration().await.unwrap();
    fx.alice.client.disband_group(&group).await.unwrap();
    assert!(
        fx.alice
            .client
            .runtime
            .disbanding_in_progress(&group)
            .unwrap()
    );

    let before = group_message_count(&relay);
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    assert!(!fx.alice.client.has_pending_push_registration_work());
    assert_eq!(group_message_count(&relay), before);
    assert!(owed(&fx.alice, &group_hex).is_some());
}

/// An inviter's post-add push snapshot waits for a randomized [2 s, 20 s]
/// jitter window after the adding Commit merges instead of echoing at 0 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inviter_push_snapshot_waits_for_randomized_jitter_before_sending() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let now_ms = notifications::unix_now_ms();
    fx.alice.client.push_announce_timing = crate::client::push::PushAnnounceTiming::default();
    fx.alice.client.test_push_now_ms = Some(now_ms);
    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    assert!(owed(&fx.alice, &group_hex).is_some());

    // At 0 ms after merge: jitter holds the snapshot back while push_timing_owed stays true.
    let before = group_message_count(&relay);
    assert!(
        !fx.alice.client.has_due_push_snapshot(),
        "inviter push snapshot must not be due at exact 0 ms"
    );
    assert!(
        fx.alice.client.push_timing_owed(),
        "worker push timer must stay armed while snapshot jitter is pending"
    );
    let tick_now = tokio::time::Instant::now();
    let long_fallback = tick_now + Duration::from_secs(30);
    let early_deadline = fx
        .alice
        .client
        .next_push_job_deadline(tick_now, Some(long_fallback))
        .expect("pending snapshot jitter must arm Job::Push");
    assert!(
        early_deadline > tick_now && early_deadline < long_fallback,
        "expected early snapshot wake in (now, 30s), got +{:?}",
        early_deadline.saturating_duration_since(tick_now)
    );
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    assert_eq!(group_message_count(&relay), before);
    assert!(owed(&fx.alice, &group_hex).is_some());

    // Still inside the 2 s floor.
    fx.alice.client.test_push_now_ms = Some(now_ms + 1_999);
    assert!(!fx.alice.client.has_due_push_snapshot());
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    assert_eq!(group_message_count(&relay), before);

    // At the 20 s ceiling, an overdue snapshot exposes no zero-duration jitter
    // wait and lets `Job::Push` rest (or fall back to the retry timer) instead
    // of spinning at `tick_now`, then sends cleanly once invoked.
    fx.alice.client.test_push_now_ms = Some(now_ms + 20_000);
    assert!(fx.alice.client.has_due_push_snapshot());
    assert_eq!(
        fx.alice.client.next_push_jitter_wait(),
        None,
        "overdue snapshot must not produce a zero-duration jitter wake"
    );
    let fallback = tick_now + Duration::from_secs(15);
    assert_eq!(
        fx.alice
            .client
            .next_push_job_deadline(tick_now, Some(fallback)),
        None,
        "overdue snapshot with no other push timing owed must let Job::Push rest"
    );
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    assert!(group_message_count(&relay) > before);
    assert_eq!(owed(&fx.alice, &group_hex), None);
}

fn sibling_slot_of(client: &AppClient) -> cgka_traits::app_components::DeviceSlotId {
    let slot_hex = client
        .key_package_maintenance_status()
        .unwrap()
        .unwrap()
        .stable_slot_id;
    hex::decode(slot_hex).unwrap().try_into().unwrap()
}

fn sibling_private_candidate(
    client: &AppClient,
    issuer: &cgka_traits::app_components::DeviceSlotId,
) -> storage_sqlite::ReceivedPrivateKeyPackage {
    let suite =
        marmot_session::preferred_ciphersuite_ids(&client.runtime.supported_ciphersuite_ids())[0];
    client
        .app
        .account_storage(&client.state.label)
        .unwrap()
        .app_storage()
        .received_private_key_packages_from(&hex::encode(issuer), unix_now_seconds())
        .unwrap()
        .into_iter()
        .find(|record| {
            marmot_session::private_key_package_ciphersuite_id(&record.key_package) == Some(suite)
        })
        .expect("a private KeyPackage in the chat's suite")
}

/// Adding a linked sibling device to an existing chat owes and sends a push
/// token snapshot so the sibling learns offline peers' tokens immediately and
/// wakes them on its first message (mdk#4667).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sibling_add_owes_and_delivers_push_snapshot_to_linked_device() {
    let (mut devices, _device_group, [chat]) =
        super::device_group::tagging_devices_with_chats::<1>().await;
    let chat_hex = hex::encode(chat.as_slice());
    let server = nostr::prelude::Keys::generate();
    let server_hex = server.public_key().to_hex();
    let (sk, pk) = super::push_v2::derive_test_xwing_keypair(0x67);

    // Bob joins the chat and shares a v2 push token, then goes offline.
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
    // Drain the invite's own snapshot so only the later sibling add owes one.
    devices.laptop.push_announce_timing.snapshot_jitter_max = Duration::ZERO;
    assert!(!devices.laptop.send_owed_push_snapshots().await);
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        None
    );

    super::device_group::deliver_all(&mut bob, &devices.relay).await;
    bob.accept_group_invite(&chat).unwrap();
    let bob_self_update = bob
        .runtime
        .send(cgka_traits::engine::SendIntent::SelfUpdate {
            group_id: chat.clone(),
        })
        .await
        .unwrap();
    bob.observe_drained_session_events(&bob_self_update)
        .await
        .unwrap();
    devices
        .laptop_app
        .set_native_push_enabled("bob", true)
        .unwrap();
    bob.upsert_and_share_push_registration_v2(
        PushPlatform::Apns,
        &"22".repeat(32),
        &server_hex,
        Some(&pk),
        Some("wss://relay.example".to_owned()),
    )
    .await
    .unwrap();
    super::device_group::deliver_all(&mut devices.laptop, &devices.relay).await;
    assert_eq!(
        devices
            .laptop_app
            .active_group_push_tokens_v2("alice", &chat_hex)
            .unwrap()
            .len(),
        1,
        "laptop holds Bob's v2 token before adding phone"
    );

    // Clear any prior push wake edge, then add the linked phone sibling.
    let _ = devices.laptop.take_queued_push_registration_share();
    let now_ms = notifications::unix_now_ms();
    devices.laptop.push_announce_timing = crate::client::push::PushAnnounceTiming::default();
    devices.laptop.test_push_now_ms = Some(now_ms);
    let epoch_before = devices.laptop.runtime.epoch_state(&chat).unwrap().epoch().0;
    let phone_slot = sibling_slot_of(&devices.phone);
    let candidate = sibling_private_candidate(&devices.laptop, &phone_slot);

    devices
        .laptop
        .add_sibling_to_chat(&chat, &phone_slot, candidate)
        .await
        .unwrap();

    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        Some(epoch_before),
        "sibling add must record an owed push snapshot for the pre-add epoch"
    );
    assert!(
        devices.laptop.take_queued_push_registration_share(),
        "sibling add must wake worker push scheduling"
    );
    assert!(
        devices.laptop.push_timing_owed(),
        "worker Job::Push must stay armed while snapshot jitter is pending"
    );

    // Once jitter elapses, laptop sends the snapshot and settles the debt.
    devices.laptop.test_push_now_ms = Some(now_ms + 20_000);
    assert!(devices.laptop.has_pending_push_registration_work());
    let before = group_message_count(&devices.relay);
    assert!(!devices.laptop.send_owed_push_snapshots().await);
    assert!(
        group_message_count(&devices.relay) > before,
        "snapshot must publish kind-448 push token list"
    );
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        None
    );

    // Phone joins via the kind-461 sibling Welcome and ingests laptop's snapshot
    // while Bob stays offline.
    super::device_group::deliver_all(&mut devices.phone, &devices.relay).await;
    devices.phone.join_stashed_sibling_welcomes().await;
    super::device_group::deliver_all(&mut devices.phone, &devices.relay).await;
    let phone_tokens = devices
        .phone_app
        .active_group_push_tokens_v2("alice", &chat_hex)
        .unwrap();
    assert_eq!(
        phone_tokens.len(),
        1,
        "linked sibling must learn Bob's token from laptop's snapshot"
    );
    assert_eq!(phone_tokens[0].record.member_id_hex, bob_id);

    // Phone's first message immediately wakes offline Bob via kind 446 v2 trigger.
    let from = devices.relay.published_events.lock().unwrap().len();
    devices
        .phone
        .send(&chat, b"hello from newly linked sibling")
        .await
        .unwrap();
    let woken =
        super::push_v2::decrypt_v2_trigger_tokens(&devices.relay, from, &server, &[(&sk, &pk)]);
    assert_eq!(woken, vec![(PushPlatform::Apns, vec![0x22_u8; 32])]);
}

/// `add_sibling_to_chat` skips recording on no-op, leaves prior owed state
/// untouched when persistence/stock/staging/publish fail, and keeps the owed
/// snapshot durable until a queued sibling Add merges (mdk#4667).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sibling_add_restores_or_skips_owed_push_snapshot_on_noop_refusal_and_rejection() {
    let (mut devices, _device_group, [chat]) =
        super::device_group::tagging_devices_with_chats::<1>().await;
    let chat_hex = hex::encode(chat.as_slice());
    let phone_slot = sibling_slot_of(&devices.phone);
    devices.laptop.push_announce_timing.snapshot_jitter_max = Duration::ZERO;

    // Add Bob so we can open a settlement window later and plant a held token.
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
    assert!(!devices.laptop.send_owed_push_snapshots().await);
    super::device_group::deliver_all(&mut bob, &devices.relay).await;
    bob.accept_group_invite(&chat).unwrap();

    // 1. No-op when a declined invitation disallows sibling add: owes nothing,
    //    spends no stock, and advances no epoch.
    let alice_id = devices
        .laptop_app
        .account_home()
        .account("alice")
        .unwrap()
        .account_id_hex;
    remember_test_member_inbox(&devices.laptop_app, &alice_id, "wss://relay.example");
    devices.laptop.publish_key_package().await.unwrap();
    let declined_chat = bob
        .create_group("declined sibling add", &[&alice_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let declined_chat_hex = hex::encode(declined_chat.as_slice());
    super::device_group::deliver_all(&mut devices.laptop, &devices.relay).await;
    {
        use cgka_traits::storage::GroupStorage as _;
        let storage = devices.laptop_app.account_storage("alice").unwrap();
        let admission = storage
            .invitation_admission(&declined_chat)
            .unwrap()
            .expect("invited chat carries an invitation admission");
        storage
            .app_storage()
            .record_invitation_decision(&declined_chat_hex, admission.generation, true)
            .unwrap();
    }
    let _ = devices.laptop.take_queued_push_registration_share();
    let candidate = sibling_private_candidate(&devices.laptop, &phone_slot);
    let stock_before_noop = devices
        .laptop_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .received_private_key_packages()
        .unwrap()
        .len();
    let declined_epoch_before = devices
        .laptop
        .runtime
        .epoch_state(&declined_chat)
        .unwrap()
        .epoch()
        .0;
    devices
        .laptop
        .add_sibling_to_chat(&declined_chat, &phone_slot, candidate.clone())
        .await
        .unwrap();
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &declined_chat_hex)
            .unwrap(),
        None
    );
    assert!(!devices.laptop.take_queued_push_registration_share());
    assert_eq!(
        devices
            .laptop
            .runtime
            .epoch_state(&declined_chat)
            .unwrap()
            .epoch()
            .0,
        declined_epoch_before
    );
    assert_eq!(
        devices
            .laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .received_private_key_packages()
            .unwrap()
            .len(),
        stock_before_noop
    );

    // 2. Snapshot persistence failure spends no KeyPackage, stages no Commit,
    //    and preserves an earlier owed snapshot.
    assert!(
        devices
            .laptop_app
            .record_group_push_snapshot_owed("alice", &chat_hex, 0)
            .unwrap()
    );
    let epoch_before = devices.laptop.runtime.epoch_state(&chat).unwrap().epoch().0;
    let stock_before = devices
        .laptop_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .received_private_key_packages()
        .unwrap()
        .len();
    let raw_conn = {
        let path = devices.laptop_app.account_storage_path("alice");
        let keys = devices
            .laptop_app
            .account_home()
            .load_signing_keys("alice")
            .unwrap();
        let key = devices
            .laptop_app
            .sqlcipher_key("alice", &keys, &path, SqlcipherDatabaseKind::Session)
            .unwrap();
        storage_sqlite::expect_uncounted_writes_for_test(&path);
        let conn = rusqlite::Connection::open(path).unwrap();
        storage_sqlite::open_hardened_sqlcipher(
            &conn,
            &key,
            storage_sqlite::SqlCipherHardening::cipher_only(),
        )
        .unwrap();
        conn
    };
    raw_conn
        .execute_batch(
            "CREATE TRIGGER fail_sibling_snapshot BEFORE UPDATE ON group_push_gossip_state
             BEGIN SELECT RAISE(FAIL, 'injected sibling snapshot failure'); END;",
        )
        .unwrap();
    let persist_err = devices
        .laptop
        .add_sibling_to_chat(&chat, &phone_slot, candidate.clone())
        .await
        .expect_err("snapshot persistence trigger must fail add_sibling_to_chat");
    assert!(
        persist_err
            .to_string()
            .contains("injected sibling snapshot failure"),
        "expected injected snapshot trigger failure, got: {persist_err}"
    );
    raw_conn
        .execute_batch("DROP TRIGGER fail_sibling_snapshot")
        .unwrap();
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        Some(0)
    );
    assert_eq!(
        devices.laptop.runtime.epoch_state(&chat).unwrap().epoch().0,
        epoch_before
    );
    assert_eq!(
        devices
            .laptop_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .received_private_key_packages()
            .unwrap()
            .len(),
        stock_before,
        "failed snapshot persistence must not spend private KeyPackage stock"
    );

    // 3. Missing/wrong-issuer stock restores the prior owed snapshot.
    let mut wrong_issuer = candidate.clone();
    wrong_issuer.issuer_slot_hex = "ff".repeat(32);
    assert!(matches!(
        devices
            .laptop
            .add_sibling_to_chat(&chat, &phone_slot, wrong_issuer)
            .await,
        Err(AppError::DeviceGroupRefused("no_private_key_package"))
    ));
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        Some(0)
    );

    // 4. Engine refusal before staging (`SiblingAddUnsettled`) restores the
    //    prior owed snapshot and returns stock.
    let settling = |ms| marmot_session::CanonicalizationPolicy {
        settlement_quiescence_ms: ms,
        ..marmot_session::CanonicalizationPolicy::default()
    };
    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(3_600_000))
        .unwrap();
    let mut cursor = devices.relay.published_events.lock().unwrap().len();
    bob.runtime
        .send(cgka_traits::engine::SendIntent::SelfUpdate {
            group_id: chat.clone(),
        })
        .await
        .unwrap();
    super::canonical_membership::deliver_new(&mut devices.laptop, &devices.relay, &mut cursor)
        .await;
    devices
        .laptop
        .state
        .groups
        .get_hex_mut(&chat_hex)
        .unwrap()
        .welcomer_account_id_hex = Some(bob_id.clone());
    let unsettled_err = devices
        .laptop
        .add_sibling_to_chat(&chat, &phone_slot, candidate.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(
            unsettled_err.as_engine_error(),
            Some(cgka_traits::EngineError::SiblingAddUnsettled { .. })
        ),
        "{unsettled_err}"
    );
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        Some(0),
        "SiblingAddUnsettled refusal must restore prior owed snapshot"
    );

    // 5. Relay rejection of the sibling Add Commit restores owed snapshot to None.
    devices
        .laptop
        .state
        .groups
        .get_hex_mut(&chat_hex)
        .unwrap()
        .welcomer_account_id_hex = None;
    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(0))
        .unwrap();
    devices.laptop.retry_group_convergence(&chat).await.unwrap();
    assert!(
        devices
            .laptop_app
            .replace_group_push_snapshot_owed("alice", &chat_hex, 0, None)
            .unwrap()
    );
    devices.relay.reject_next_publish();
    assert!(
        devices
            .laptop
            .add_sibling_to_chat(&chat, &phone_slot, candidate)
            .await
            .is_err()
    );
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        None,
        "relay-rejected sibling Add Commit must not leave a snapshot owed"
    );

    // 6. Queued sibling Add records the owed snapshot, holds it while queued,
    //    and sends once convergence merges the Commit.
    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(3_600_000))
        .unwrap();
    let mut cursor = devices.relay.published_events.lock().unwrap().len();
    bob.runtime
        .send(cgka_traits::engine::SendIntent::SelfUpdate {
            group_id: chat.clone(),
        })
        .await
        .unwrap();
    super::canonical_membership::deliver_new(&mut devices.laptop, &devices.relay, &mut cursor)
        .await;
    let queued_epoch = devices.laptop.runtime.epoch_state(&chat).unwrap().epoch().0;
    let next_candidate = sibling_private_candidate(&devices.laptop, &phone_slot);
    devices
        .laptop
        .add_sibling_to_chat(&chat, &phone_slot, next_candidate)
        .await
        .unwrap();
    assert!(
        devices
            .laptop
            .runtime
            .has_queued_outbound_intents(&chat)
            .unwrap()
    );
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        Some(queued_epoch)
    );
    assert!(!devices.laptop.send_owed_push_snapshots().await);
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        Some(queued_epoch),
        "snapshot must stay owed while the sibling Add is still queued"
    );

    devices
        .laptop
        .runtime
        .session_mut()
        .set_convergence_policy(settling(0))
        .unwrap();
    devices.laptop.retry_group_convergence(&chat).await.unwrap();
    assert!(
        !devices
            .laptop
            .runtime
            .has_queued_outbound_intents(&chat)
            .unwrap()
    );
    assert!(devices.laptop.runtime.epoch_state(&chat).unwrap().epoch().0 > queued_epoch);
    assert!(devices.laptop.has_pending_push_registration_work());
    assert!(!devices.laptop.send_owed_push_snapshots().await);
    assert_eq!(
        devices
            .laptop_app
            .group_push_snapshot_owed("alice", &chat_hex)
            .unwrap(),
        None
    );
}

//! Push repair (mdk#2611). A member that receives an announce works out what
//! the announcer lacks; if its leaf ranks in the top three for that announce,
//! it sends those records and tombstones in kind 448 and 449 lists after its
//! rank's slots, unless entries others carried meanwhile cover them. A
//! request counts as an announce with an empty `have`. A member answers each
//! announcer's leaf at most once per 24 hours.

use super::push_announce::{end_join_windows, finish_post_join_fetch};
use super::push_token_reshare::{Device, Fixture};
use super::*;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::time::Duration;

/// The kind 448 and 449 contents `device` sent from its `from`th gossip
/// event on.
fn replies(device: &Device, from: usize) -> Vec<(u64, serde_json::Value)> {
    device.client.test_sent_push_gossip[from..]
        .iter()
        .filter(|(_, event)| {
            event.kind == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST
                || event.kind == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL
        })
        .map(|(_, event)| (event.kind, serde_json::from_str(&event.content).unwrap()))
        .collect()
}

fn gossip_sent(device: &Device) -> usize {
    device.client.test_sent_push_gossip.len()
}

/// `(member, leaf, owner_sig)` of every token entry in `lists`.
fn listed_records(lists: &[(u64, serde_json::Value)]) -> BTreeSet<(String, u32, String)> {
    lists
        .iter()
        .filter(|(kind, _)| *kind == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST)
        .flat_map(|(_, content)| content["tokens"].as_array().unwrap().iter())
        .map(|entry| {
            (
                entry["member_id_hex"].as_str().unwrap().to_owned(),
                u32::try_from(entry["leaf_index"].as_u64().unwrap()).unwrap(),
                entry["owner_sig"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// `(member, leaf, owner_sig)` of every record `device` holds in the group.
fn held_records(device: &Device, group_hex: &str) -> BTreeSet<(String, u32, String)> {
    device
        .client
        .app
        .group_push_tokens(&device.label, group_hex)
        .unwrap()
        .into_iter()
        .map(|record| (record.member_id_hex, record.leaf_index, record.owner_sig))
        .collect()
}

/// The leaves of `devices` other than `announcer`, in rank order for the
/// announce `announce_id_hex`.
fn ranked(devices: &[&Device], group: &GroupId, announce_id_hex: &str, announcer: u32) -> Vec<u32> {
    let announce_id = hex::decode(announce_id_hex).unwrap();
    let mut leaves = devices
        .iter()
        .map(|device| device.leaf(group).1)
        .filter(|leaf| *leaf != announcer)
        .map(|leaf| {
            let mut hasher = Sha256::new();
            hasher.update(&announce_id);
            hasher.update(leaf.to_be_bytes());
            (hasher.finalize().to_vec(), leaf)
        })
        .collect::<Vec<_>>();
    leaves.sort();
    leaves.into_iter().map(|(_, leaf)| leaf).collect()
}

async fn request_from_dave(fx: &mut Fixture) -> [&mut Device; 3] {
    let group = &fx.group;
    let requested = send_447(&mut fx.dave, group, request()).await;
    let order = ranked(
        &[&fx.alice, &fx.bob, &fx.carol, &fx.dave],
        group,
        &requested,
        fx.dave.leaf(group).1,
    );

    let mut devices = [&mut fx.alice, &mut fx.bob, &mut fx.carol];
    devices.sort_by_key(|device| {
        let leaf = device.leaf(group).1;
        order.iter().position(|ranked| *ranked == leaf).unwrap()
    });
    devices
}

async fn repair_in_slots(ranks: &mut [&mut Device], relay: &ScriptedPushRelayClient) {
    for device in ranks.iter_mut() {
        device.client.push_announce_timing.repair_slot = Duration::from_secs(3_600);
        device.client.push_announce_timing.repair_jitter_max = Duration::ZERO;
        device.receive(relay).await;
    }
    for device in ranks.iter_mut() {
        assert!(!repair(device).await);
    }
}

/// Send a kind 447 with `content` from `device`; returns its event id.
async fn send_447(device: &mut Device, group: &GroupId, content: serde_json::Value) -> String {
    let (event, _) = device
        .client
        .send_app_event(
            group,
            AppMessageIntent::PushTokenUpdate {
                version: notifications::PushGossipVersion::V1,
                content: content.to_string(),
            },
        )
        .await
        .unwrap();
    event.id
}

/// A plain request: no `have`, and no records of the sender's own.
fn request() -> serde_json::Value {
    serde_json::json!({"v": notifications::PUSH_VERSION, "tokens": []})
}

fn announce_with_have(have: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"v": notifications::PUSH_VERSION, "tokens": [], "have": have})
}

/// Decide and send whatever repair work is due on `device`.
async fn repair(device: &mut Device) -> bool {
    device.client.send_due_push_repairs().await
}

async fn retry(device: &mut Device) -> bool {
    device
        .client
        .retry_pending_push_registration_shares_best_effort()
        .await
}

/// Every device receives everything published and shares its token where
/// an add queued a share, until nothing new is published.
async fn converge(relay: &ScriptedPushRelayClient, devices: &mut [&mut Device]) {
    loop {
        let before = relay.published_events.lock().unwrap().len();
        for device in devices.iter_mut() {
            device.receive(relay).await;
            device.share().await;
        }
        if relay.published_events.lock().unwrap().len() == before {
            break;
        }
    }
}

/// `devices` have settled, reply to an ask in their rank's slot without
/// waiting, and start with no repair work: the creator's first share was an
/// announce, which the fixture's other members would otherwise still answer.
async fn settle(devices: &mut [&mut Device]) {
    for device in devices.iter_mut() {
        device.can_fetch().await;
        device.client.push_announce_timing.repair_slot = Duration::ZERO;
        device.client.clear_push_repairs();
    }
}

/// The four fixture devices are members, each shared a token, and each
/// holds every record.
async fn four_members() -> Fixture {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    fx.carol.join(&relay, &group).await;
    fx.alice
        .invite(&group, &[fx.dave.account_id_hex.as_str()])
        .await;
    fx.dave.join(&relay, &group).await;
    fx.carol.register("carol-token", &fx.server);
    fx.dave.register("dave-token", &fx.server);
    let mut devices = [&mut fx.alice, &mut fx.bob, &mut fx.carol, &mut fx.dave];
    converge(&relay, &mut devices).await;
    settle(&mut devices).await;
    let group_hex = fx.group_hex();
    let all = held_records(&fx.alice, &group_hex);
    assert_eq!(all.len(), 4);
    for device in [&fx.bob, &fx.carol, &fx.dave] {
        assert_eq!(held_records(device, &group_hex), all);
    }
    fx
}

/// An offline owner's record reaches a joiner through repair: the adder's
/// snapshot never came, so the joiner's announce at the end of its window
/// names nothing, and the adder relays Bob's record as Bob signed it.
#[test]
fn an_offline_owners_record_reaches_a_joiner_through_repair() {
    run_composed_app_runtime_test(
        "push-repair-offline-owner",
        an_offline_owners_record_reaches_a_joiner_through_repair_body,
    );
}

async fn an_offline_owners_record_reaches_a_joiner_through_repair_body() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let before_add = held_records(&fx.alice, &group_hex);
    assert_eq!(before_add.len(), 2, "Alice's record and Bob's");

    // Bob is offline from here on, and Alice never sends the snapshot she
    // owes.
    fx.alice
        .invite(&group, &[fx.carol.account_id_hex.as_str()])
        .await;
    fx.carol.join(&relay, &group).await;
    finish_post_join_fetch(&fx.carol, &group);
    fx.carol.can_fetch().await;
    end_join_windows(&mut fx.carol);
    assert!(!retry(&mut fx.carol).await);
    assert!(held_records(&fx.carol, &group_hex).is_empty());

    settle(&mut [&mut fx.alice]).await;
    let from = gossip_sent(&fx.alice);
    fx.alice.receive(&relay).await;
    fx.alice.push_pass_beside_a_waiting_send().await;
    assert!(
        fx.alice.client.has_due_push_repair(),
        "a waiting send goes first"
    );
    assert!(!repair(&mut fx.alice).await);
    assert_eq!(listed_records(&replies(&fx.alice, from)), before_add);
    assert!(!fx.alice.client.has_due_push_repair());

    fx.carol.receive(&relay).await;
    assert_eq!(held_records(&fx.carol, &group_hex), before_add);
}

/// A request draws replies from the top three ranked leaves only, each
/// carrying every record, since a request names nothing.
#[test]
fn a_request_draws_replies_from_at_most_the_top_three_leaves() {
    run_composed_app_runtime_test(
        "push-repair-top-three",
        a_request_draws_replies_from_at_most_the_top_three_leaves_body,
    );
}

async fn a_request_draws_replies_from_at_most_the_top_three_leaves_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    // A fifth member, so one of the requester's peers ranks fourth.
    let home = AccountHome::open(fx._dir.path());
    let mut erin = Device::create(&home, &fx.alice.client.app, "erin").await;
    fx.alice
        .invite(&group, &[erin.account_id_hex.as_str()])
        .await;
    erin.join(&relay, &group).await;
    let mut devices = [
        &mut fx.alice,
        &mut fx.bob,
        &mut fx.carol,
        &mut fx.dave,
        &mut erin,
    ];
    converge(&relay, &mut devices).await;
    settle(&mut devices).await;
    let all = held_records(&fx.alice, &group_hex);
    assert_eq!(all.len(), 4, "Erin has no token");

    let requested = send_447(&mut erin, &group, request()).await;
    let order = ranked(
        &[&fx.alice, &fx.bob, &fx.carol, &fx.dave, &erin],
        &group,
        &requested,
        erin.leaf(&group).1,
    );
    assert_eq!(order.len(), 4);
    // Each decides and replies before any reply reaches it.
    let mut peers = [&mut fx.alice, &mut fx.bob, &mut fx.carol, &mut fx.dave];
    for device in peers.iter_mut() {
        device.receive(&relay).await;
    }
    let mut repliers = BTreeSet::new();
    for device in peers.iter_mut() {
        let from = gossip_sent(device);
        assert!(!repair(device).await);
        let sent = replies(device, from);
        if !sent.is_empty() {
            assert_eq!(listed_records(&sent), all, "a request names nothing");
            repliers.insert(device.leaf(&group).1);
        }
        assert!(!device.client.has_due_push_repair());
    }
    assert_eq!(repliers, order[..3].iter().copied().collect());
}

/// A lower rank waits its slots, and cancels once a higher rank's reply,
/// carried in the announce's epoch or later, covers what it would send.
#[test]
fn a_lower_rank_cancels_when_a_higher_ranks_reply_covers_it() {
    run_composed_app_runtime_test(
        "push-repair-lower-rank-cancels",
        a_lower_rank_cancels_when_a_higher_ranks_reply_covers_it_body,
    );
}

async fn a_lower_rank_cancels_when_a_higher_ranks_reply_covers_it_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let mut ranks = request_from_dave(&mut fx).await;
    let marks = ranks
        .iter()
        .map(|device| gossip_sent(device))
        .collect::<Vec<_>>();
    repair_in_slots(&mut ranks, &relay).await;
    assert!(
        !replies(ranks[0], marks[0]).is_empty(),
        "rank 0 waits no slot"
    );
    for (device, from) in ranks[1..].iter().zip(&marks[1..]) {
        assert!(replies(device, *from).is_empty());
        assert!(
            !device.client.has_due_push_repair(),
            "its slots have not passed"
        );
    }

    // Rank 0's reply reaches the others before their slots pass.
    for (device, from) in ranks[1..].iter_mut().zip(&marks[1..]) {
        device.receive(&relay).await;
        device.client.push_repairs.test_make_replies_due();
        assert!(device.client.has_due_push_repair());
        assert!(!repair(device).await);
        assert!(replies(device, *from).is_empty(), "cancelled");
        assert!(!device.client.has_due_push_repair());
    }
}

/// A cover applies to the entry it carries and older ones: when this device
/// comes to hold a newer record for a key after a higher rank's reply covered
/// the one it decided on, it still sends the newer record.
#[test]
fn a_newer_entry_than_a_cover_is_still_sent() {
    run_composed_app_runtime_test(
        "push-repair-newer-entry",
        a_newer_entry_than_a_cover_is_still_sent_body,
    );
}

async fn a_newer_entry_than_a_cover_is_still_sent_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group_hex = fx.group_hex();
    let server = fx.server.clone();
    let alice_hex = fx.alice.account_id_hex.clone();
    let mut ranks = request_from_dave(&mut fx).await;
    repair_in_slots(&mut ranks, &relay).await;

    // A member other than rank 1 changes its token in a plain self-update;
    // Alice, the creator, would announce instead.
    let changer = if ranks[0].account_id_hex != alice_hex {
        0
    } else {
        2
    };
    ranks[changer].register("changed-token", &server);
    assert_eq!(ranks[changer].share().await.succeeded_groups, 1);
    let changed = held_records(ranks[changer], &group_hex)
        .into_iter()
        .find(|(member, _, _)| *member == ranks[changer].account_id_hex)
        .unwrap();

    // Rank 1 receives rank 0's reply, which covers what it decided on, then
    // the newer record.
    let second = &mut ranks[1];
    let from = gossip_sent(second);
    second.receive(&relay).await;
    assert!(held_records(second, &group_hex).contains(&changed));
    second.client.push_repairs.test_make_replies_due();
    assert!(!repair(second).await);
    assert_eq!(
        listed_records(&replies(second, from)),
        BTreeSet::from([changed])
    );
}

/// A device catching up decides only after it has processed its backlog: a
/// reply another member sent while it was away cancels its own, though its
/// leaf ranks first.
#[test]
fn a_device_catching_up_decides_after_its_backlog() {
    run_composed_app_runtime_test(
        "push-repair-catching-up",
        a_device_catching_up_decides_after_its_backlog_body,
    );
}

async fn a_device_catching_up_decides_after_its_backlog_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let mut ranks = request_from_dave(&mut fx).await;

    // Rank 0 is offline; rank 1 replies.
    let from = gossip_sent(ranks[1]);
    ranks[1].receive(&relay).await;
    assert!(!repair(ranks[1]).await);
    assert!(!replies(ranks[1], from).is_empty());

    // Rank 0 comes back and processes the request and the reply in one batch
    // before its catch-up has settled.
    let first = &mut ranks[0];
    first.client.test_push_device_can_fetch = Some(false);
    first.client.advance_push_join_windows().await;
    let from = gossip_sent(first);
    first.receive(&relay).await;
    assert!(!first.client.has_due_push_repair(), "still catching up");
    assert!(!repair(first).await);
    assert!(replies(first, from).is_empty());

    first.can_fetch().await;
    assert!(first.client.has_due_push_repair());
    assert!(!repair(first).await);
    assert!(
        replies(first, from).is_empty(),
        "the reply it caught up on covers its own"
    );
    assert!(!first.client.has_due_push_repair());
}

/// A suspend gap restarts the watch: a member whose clock had settled, then
/// whose process did not run for an hour, decides a repair ask only once it
/// has watched the device able to fetch for the settle time again
/// (mdk#2923).
#[test]
fn a_repair_decision_waits_for_a_fresh_watch_after_a_suspend() {
    run_composed_app_runtime_test(
        "push-repair-after-suspend",
        a_repair_decision_waits_for_a_fresh_watch_after_a_suspend_body,
    );
}

async fn a_repair_decision_waits_for_a_fresh_watch_after_a_suspend_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let mut ranks = request_from_dave(&mut fx).await;
    let first = &mut ranks[0];

    // Settled: watched for the settle time at the test's clock.
    let start = crate::notifications::unix_now_ms();
    first.client.test_push_now_ms = Some(start);
    first.client.advance_push_join_windows().await;
    first.client.push_announce_timing.catch_up_settle =
        crate::client::PushAnnounceTiming::default().catch_up_settle;
    first.client.test_push_now_ms = Some(start + 15_000);
    first.client.advance_push_join_windows().await;

    // An hour the process did not run, with fetching still on.
    let woke = start + 15_000 + 3_600_000;
    first.client.test_push_now_ms = Some(woke);
    first.client.advance_push_join_windows().await;
    let from = gossip_sent(first);
    first.receive(&relay).await;
    assert!(
        !first.client.has_due_push_repair(),
        "the catch-up is watched again first"
    );
    assert!(!repair(first).await);
    assert!(replies(first, from).is_empty());

    first.client.test_push_now_ms = Some(woke + 15_000);
    first.client.advance_push_join_windows().await;
    assert!(first.client.has_due_push_repair());
    assert!(!repair(first).await);
    assert!(!replies(first, from).is_empty(), "then it replies");
}

/// A member answers each announcer's leaf at most once in 24 hours, however
/// many announces or requests that leaf sends.
#[test]
fn a_member_replies_to_each_leaf_at_most_once_a_day() {
    run_composed_app_runtime_test(
        "push-repair-daily-reply",
        a_member_replies_to_each_leaf_at_most_once_a_day_body,
    );
}

async fn a_member_replies_to_each_leaf_at_most_once_a_day_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    // With four members, each of the requester's three peers ranks in the
    // top three.
    let start = notifications::unix_now_ms();
    let day = 24 * 60 * 60 * 1_000;
    for (round, (elapsed, expected)) in [(0, 3), (0, 0), (day - 1, 0), (day, 3)]
        .into_iter()
        .enumerate()
    {
        // Alice checks SQLite alone at the boundary. Bob keeps both caches.
        // Carol ages the stored replies with her clock fixed.
        for device in [&mut fx.alice, &mut fx.bob] {
            device.client.test_push_now_ms = Some(start + elapsed);
            device.can_fetch().await;
        }
        fx.carol.client.test_push_now_ms = Some(start);
        if elapsed == day {
            fx.carol
                .client
                .test_age_push_repair_replies_past_rate_limit();
        }
        if elapsed > 0 {
            fx.alice
                .client
                .push_repairs
                .test_clear_in_memory_replied_at();
        }
        let content = if elapsed == day {
            serde_json::json!({"v": notifications::PUSH_VERSION})
        } else {
            request()
        };
        send_447(&mut fx.dave, &group, content).await;
        let mut peers = [&mut fx.alice, &mut fx.bob, &mut fx.carol];
        for device in peers.iter_mut() {
            device.receive(&relay).await;
        }
        let mut repliers = 0;
        for device in peers.iter_mut() {
            let from = gossip_sent(device);
            assert!(!repair(device).await);
            repliers += usize::from(!replies(device, from).is_empty());
        }
        assert_eq!(repliers, expected, "round {round}");
    }
}

/// A `have` that is not an array, or has more than 4,096 elements, draws no
/// reply. Elements that are not 8 bytes in base64 name nothing.
#[test]
fn a_malformed_or_oversized_have_draws_no_reply() {
    run_composed_app_runtime_test(
        "push-repair-malformed-have",
        a_malformed_or_oversized_have_draws_no_reply_body,
    );
}

async fn a_malformed_or_oversized_have_draws_no_reply_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    for have in [
        serde_json::json!("not an array"),
        serde_json::Value::Null,
        serde_json::json!({"0": 0}),
        serde_json::Value::Array(vec![serde_json::json!(0); 4_097]),
    ] {
        send_447(&mut fx.dave, &group, announce_with_have(have)).await;
        let mut peers = [&mut fx.alice, &mut fx.bob, &mut fx.carol];
        for device in peers.iter_mut() {
            let from = gossip_sent(device);
            device.receive(&relay).await;
            assert!(!device.client.has_due_push_repair());
            assert!(!repair(device).await);
            assert!(replies(device, from).is_empty());
        }
    }

    // At the cap, elements that name nothing leave the announcer lacking
    // everything.
    let mut junk = vec![
        serde_json::json!("not base64!"),
        serde_json::json!(7),
        serde_json::Value::Null,
        serde_json::json!(BASE64_STANDARD.encode([1_u8; 9])),
    ];
    junk.resize(4_096, serde_json::json!(0));
    send_447(
        &mut fx.dave,
        &group,
        announce_with_have(serde_json::Value::Array(junk)),
    )
    .await;
    let from = gossip_sent(&fx.alice);
    fx.alice.receive(&relay).await;
    assert!(!repair(&mut fx.alice).await);
    assert_eq!(
        listed_records(&replies(&fx.alice, from)),
        held_records(&fx.alice, &group_hex)
    );
}

/// An announce naming everything its peers hold draws no reply.
#[test]
fn a_converged_group_sends_no_repair() {
    run_composed_app_runtime_test(
        "push-repair-converged",
        a_converged_group_sends_no_repair_body,
    );
}

async fn a_converged_group_sends_no_repair_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let have = fx
        .dave
        .client
        .app
        .stored_group_push_tokens(&fx.dave.label, &group_hex)
        .unwrap()
        .into_iter()
        .map(|stored| notifications::push_have_element(&stored.record_digest.unwrap()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(have.len(), 4);
    send_447(&mut fx.dave, &group, announce_with_have(have.into())).await;
    for device in [&mut fx.alice, &mut fx.bob, &mut fx.carol] {
        let from = gossip_sent(device);
        device.receive(&relay).await;
        assert!(!repair(device).await);
        assert!(replies(device, from).is_empty());
        assert!(!device.client.has_due_push_repair());
    }
}

/// A repair reply is not an announce: it settles neither the announce a
/// device owes nor its join window.
#[test]
fn a_repair_reply_settles_no_announce_owed() {
    run_composed_app_runtime_test(
        "push-repair-settles-announce",
        a_repair_reply_settles_no_announce_owed_body,
    );
}

async fn a_repair_reply_settles_no_announce_owed_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    // Carol's join window is open, so the announce she owes waits for it.
    let owed = fx
        .carol
        .client
        .app
        .record_group_push_announce_owed(&fx.carol.label, &group_hex, notifications::unix_now_ms())
        .unwrap()
        .expect("Carol is a member");
    let gossip_state = |device: &Device| {
        device
            .client
            .app
            .group_push_gossip_state(&device.label, &group_hex)
            .unwrap()
            .unwrap()
    };
    let before = gossip_state(&fx.carol);
    assert!(before.joining_since_ms.is_some());
    assert_eq!(before.announce_owed_at_ms, Some(owed));

    send_447(&mut fx.dave, &group, request()).await;
    let from = gossip_sent(&fx.carol);
    fx.carol.receive(&relay).await;
    assert!(!retry(&mut fx.carol).await);
    assert!(!replies(&fx.carol, from).is_empty(), "Carol replied");
    let after = gossip_state(&fx.carol);
    assert_eq!(after.announce_owed_at_ms, Some(owed));
    assert_eq!(after.joining_since_ms, before.joining_since_ms);
    assert_eq!(after.last_announced_at_ms, before.last_announced_at_ms);
    assert!(
        fx.carol.client.test_sent_push_gossip[from..]
            .iter()
            .all(|(_, event)| event.kind != notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE),
        "no announce went out"
    );
}

/// Even the rank-0 repair responder waits for a randomized [2 s, 10 s] jitter
/// window before replying, while still completing ahead of rank 1's 30 s slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rank_zero_repair_waits_for_randomized_jitter_before_replying() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let mut ranks = request_from_dave(&mut fx).await;
    let now_ms = notifications::unix_now_ms();
    let marks = ranks
        .iter()
        .map(|device| gossip_sent(device))
        .collect::<Vec<_>>();
    for device in ranks.iter_mut() {
        device.client.push_announce_timing.repair_slot = Duration::from_secs(30);
        device.client.test_push_now_ms = Some(now_ms);
        device.receive(&relay).await;
    }

    // Deciding at t = 0 ms must not send rank 0's reply immediately.
    assert!(!repair(ranks[0]).await);
    assert!(
        replies(ranks[0], marks[0]).is_empty(),
        "rank 0 must not reply at exact 0 ms"
    );
    // Still inside the 2 s floor: no reply yet.
    ranks[0].client.test_push_now_ms = Some(now_ms + 1_999);
    assert!(!ranks[0].client.has_due_push_repair());
    assert!(!repair(ranks[0]).await);
    assert!(replies(ranks[0], marks[0]).is_empty());

    // Once the 10 s rank-0 jitter ceiling passes, rank 0 replies while rank 1 waits.
    ranks[0].client.test_push_now_ms = Some(now_ms + 10_000);
    assert!(ranks[0].client.has_due_push_repair());
    assert!(!repair(ranks[0]).await);
    assert!(
        !replies(ranks[0], marks[0]).is_empty(),
        "rank 0 must reply once its jitter ceiling passes"
    );

    // Rank 1 still waits for its 30 s slot.
    ranks[1].client.test_push_now_ms = Some(now_ms + 10_000);
    assert!(!repair(ranks[1]).await);
    assert!(replies(ranks[1], marks[1]).is_empty());
}

/// `next_push_job_deadline` wakes early only for strictly future replies in
/// actionable (`PushGossipGate::Due`) groups; overdue replies (pending retry or
/// failed send) and held (`NotYet`, e.g. blocked DM peer) groups fall back to
/// the caller's retry deadline instead of spinning `Job::Push` at `now`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn next_push_job_deadline_never_spins_on_overdue_or_held_repair_reply() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let ranks = request_from_dave(&mut fx).await;
    let now_ms = notifications::unix_now_ms();
    ranks[0].client.push_announce_timing.repair_slot = Duration::from_secs(30);
    ranks[0].client.test_push_now_ms = Some(now_ms);
    ranks[0].receive(&relay).await;
    // Decide the rank-0 reply (scheduled in now_ms + [2 s, 10 s]).
    assert!(!repair(ranks[0]).await);

    let tick_now = tokio::time::Instant::now();
    let fallback = tick_now + Duration::from_secs(15);

    // Strictly future actionable reply wakes early, strictly after `tick_now`.
    let future_deadline = ranks[0]
        .client
        .next_push_job_deadline(tick_now, Some(fallback))
        .expect("pending repair keeps Job::Push armed");
    assert!(
        future_deadline > tick_now && future_deadline < fallback,
        "expected early jitter wake in (now, fallback), got +{:?}",
        future_deadline.saturating_duration_since(tick_now)
    );

    // Once overdue (waiting on the push retry timer), `next_push_job_deadline`
    // must return `fallback`, never `tick_now`.
    ranks[0].client.test_push_now_ms = Some(now_ms + 10_000);
    assert!(ranks[0].client.has_due_push_repair());
    assert_eq!(
        ranks[0]
            .client
            .next_push_job_deadline(tick_now, Some(fallback)),
        Some(fallback),
        "overdue repair reply waiting on retry timer must not arm Job::Push at now"
    );

    // After a failed send, the ask remains held in retry backoff and must still
    // fall back instead of spinning.
    relay.reject_next_publish();
    assert!(
        repair(ranks[0]).await,
        "rejected relay publish must leave the repair reply owed"
    );
    assert_eq!(
        ranks[0]
            .client
            .next_push_job_deadline(tick_now, Some(fallback)),
        Some(fallback),
        "failed overdue repair reply must not spin Job::Push at now"
    );

    // A held (`PushGossipGate::NotYet`) group, such as one with a disband in
    // progress after deciding the reply, must fall back both before and after
    // its reply deadline instead of spinning.
    let mut held = Fixture::new().await;
    let held_relay = held.relay.clone();
    let held_group = held.group.clone();
    send_447(&mut held.bob, &held_group, request()).await;
    let held_now_ms = notifications::unix_now_ms();
    held.alice.can_fetch().await;
    held.alice.client.push_announce_timing.repair_slot = Duration::from_secs(30);
    held.alice.client.test_push_now_ms = Some(held_now_ms);
    held.alice.receive(&held_relay).await;
    assert!(!repair(&mut held.alice).await);
    held.alice.client.disband_group(&held_group).await.unwrap();
    assert!(
        held.alice
            .client
            .runtime
            .disbanding_in_progress(&held_group)
            .unwrap(),
        "in-progress disband must put the group into PushGossipGate::NotYet"
    );
    assert!(held.alice.client.push_timing_owed());
    assert!(!held.alice.client.has_due_push_repair());
    assert_eq!(
        held.alice
            .client
            .next_push_job_deadline(tick_now, Some(fallback)),
        Some(fallback),
        "future repair reply on a NotYet group must not advance Job::Push"
    );
    held.alice.client.test_push_now_ms = Some(held_now_ms + 10_000);
    assert!(!held.alice.client.has_due_push_repair());
    assert_eq!(
        held.alice
            .client
            .next_push_job_deadline(tick_now, Some(fallback)),
        Some(fallback),
        "overdue repair reply on a NotYet group must not spin Job::Push at now"
    );
}

/// Regression for #4666 (failure mode 3): a ranked responder's repair obligation
/// survives runtime restart (both undecided and decided-before-deadline), waits
/// for fresh catch-up after reopen so a peer's reply sent while closed cancels
/// it, sends the reply when still uncovered, and persists the 24 h rate limit
/// across restarts.
#[test]
fn responder_repair_obligation_survives_restart_and_replies_after_reopen() {
    run_composed_app_runtime_test(
        "push-repair-survives-restart",
        responder_repair_obligation_survives_restart_and_replies_after_reopen_body,
    );
}

async fn responder_repair_obligation_survives_restart_and_replies_after_reopen_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let all = held_records(&fx.alice, &group_hex);

    // Dave sends a request; rank 0 receives it, decides its reply with a future
    // deadline, and restarts before sending; rank 1 receives it undecided and
    // restarts before deciding.
    let ranks = request_from_dave(&mut fx).await;
    let now_ms = notifications::unix_now_ms();
    ranks[0].client.push_announce_timing.repair_slot = Duration::from_secs(30);
    ranks[0].client.test_push_now_ms = Some(now_ms);
    ranks[0].receive(&relay).await;
    assert!(!repair(ranks[0]).await);
    assert!(replies(ranks[0], 0).is_empty(), "rank 0 waits for jitter");

    ranks[1].client.test_push_device_can_fetch = Some(false);
    ranks[1].client.advance_push_join_windows().await;
    ranks[1].receive(&relay).await;

    // Identify which fixture devices are rank 0 and rank 1 so we can reopen them.
    let rank0_hex = ranks[0].account_id_hex.clone();
    let rank1_hex = ranks[1].account_id_hex.clone();
    let (mut rank0, mut rank1) = if fx.alice.account_id_hex == rank0_hex {
        if fx.bob.account_id_hex == rank1_hex {
            (fx.alice.reopen().await, fx.bob.reopen().await)
        } else {
            (fx.alice.reopen().await, fx.carol.reopen().await)
        }
    } else if fx.bob.account_id_hex == rank0_hex {
        if fx.alice.account_id_hex == rank1_hex {
            (fx.bob.reopen().await, fx.alice.reopen().await)
        } else {
            (fx.bob.reopen().await, fx.carol.reopen().await)
        }
    } else if fx.alice.account_id_hex == rank1_hex {
        (fx.carol.reopen().await, fx.alice.reopen().await)
    } else {
        (fx.carol.reopen().await, fx.bob.reopen().await)
    };

    // After reopen, rank 0 still holds its persisted obligation, refuses to send
    // before catch-up settles even once due_at_ms passed, and replies once settled.
    assert!(
        rank0.client.push_repairs.holds_asks(),
        "persisted repair ask must survive reopen"
    );
    assert!(
        rank0.client.push_timing_owed(),
        "persisted repair ask must keep push timing owed after reopen"
    );
    rank0.client.test_push_now_ms = Some(now_ms + 30_000);
    assert!(
        !rank0.client.has_due_push_repair(),
        "reopened responder must wait for catch-up settle before sending"
    );
    assert!(!repair(&mut rank0).await);
    assert!(replies(&rank0, 0).is_empty());

    rank0.can_fetch().await;
    assert!(rank0.client.has_due_push_repair());
    let from = gossip_sent(&rank0);
    assert!(!repair(&mut rank0).await);
    assert_eq!(
        listed_records(&replies(&rank0, from)),
        all,
        "reopened rank 0 must send the persisted repair reply once settled"
    );
    assert!(
        !rank0.client.push_repairs.holds_asks(),
        "persisted repair ask must clear once sent"
    );

    // Rank 1 reopens, catches up on rank 0's reply sent while it was closed,
    // settles, and cancels without sending a duplicate reply.
    assert!(
        rank1.client.push_repairs.holds_asks(),
        "undecided repair ask must survive restart"
    );
    assert!(
        rank1.client.push_timing_owed(),
        "undecided repair ask must keep push timing owed after reopen"
    );
    rank1.receive(&relay).await;
    rank1.can_fetch().await;
    rank1.client.push_announce_timing.repair_slot = Duration::ZERO;
    let rank1_from = gossip_sent(&rank1);
    assert!(!repair(&mut rank1).await);
    assert!(
        replies(&rank1, rank1_from).is_empty(),
        "reopened rank 1 must cancel when catch-up brings rank 0's covering reply"
    );
    assert!(
        !rank1.client.push_repairs.holds_asks(),
        "cancelled repair ask must clear from memory and storage"
    );

    // Rate limit survives restart: reopening rank 0 right after replying and
    // receiving a second request from Dave draws no second reply within 24 h.
    let mut rank0 = rank0.reopen().await;
    rank0.can_fetch().await;
    rank0.client.push_announce_timing.repair_slot = Duration::ZERO;
    send_447(&mut fx.dave, &group, request()).await;
    rank0.receive(&relay).await;
    let rate_limit_from = gossip_sent(&rank0);
    assert!(!repair(&mut rank0).await);
    assert!(
        replies(&rank0, rate_limit_from).is_empty(),
        "24 h per-peer repair rate limit must survive restart"
    );
}

/// Regression for #4666 (failure mode 3, Frozen NSE): a `CursorPersistence::Frozen`
/// runtime that decrypts a kind 447 announce during a wake-collection pass must
/// send zero push gossip yet persist the responder repair obligation so the next
/// `Advance` open fulfills it.
#[test]
fn frozen_nse_wake_persists_repair_ask_without_sending_for_next_advance_open() {
    run_composed_app_runtime_test(
        "push-repair-frozen-nse",
        frozen_nse_wake_persists_repair_ask_without_sending_for_next_advance_open_body,
    );
}

async fn frozen_nse_wake_persists_repair_ask_without_sending_for_next_advance_open_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let all = held_records(&fx.alice, &group_hex);

    // Close Alice's Advance client and reopen her account in Frozen (NSE) mode.
    let alice_label = fx.alice.label.clone();
    let alice_cursor = fx.alice.cursor;
    let alice_advance_app = fx.alice.client.app.clone();
    drop(fx.alice.client);

    let frozen_app = MarmotApp::with_relay_and_config(
        fx._dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID])
            .with_cursor_persistence(CursorPersistence::Frozen),
    )
    .with_test_relay_client(relay.clone());

    // Dave sends a request; Alice ranks in top 3 (only 3 peers in a 4-member group).
    send_447(&mut fx.dave, &group, request()).await;

    // Frozen NSE wake ingests Dave's kind 447 (marking it processed in SQLite),
    // sends nothing, reports no pending/timing push work, and closes.
    let mut alice_frozen_cursor = alice_cursor;
    {
        let mut frozen_client = frozen_app.client(&alice_label).await.unwrap();
        frozen_client.push_announce_timing.repair_slot = Duration::ZERO;
        frozen_client.push_announce_timing.catch_up_settle = Duration::ZERO;
        frozen_client.test_push_device_can_fetch = Some(true);
        super::canonical_membership::deliver_new(
            &mut frozen_client,
            &relay,
            &mut alice_frozen_cursor,
        )
        .await;
        frozen_client.sync().await.unwrap();
        assert!(!frozen_client.has_pending_push_registration_work());
        assert!(!frozen_client.push_timing_owed());
        assert!(
            !frozen_client
                .retry_pending_push_registration_shares_best_effort()
                .await
        );
        assert!(
            frozen_client.test_sent_push_gossip.is_empty(),
            "Frozen NSE wake must never send push gossip"
        );
    }

    // Next Advance open sees the persisted repair obligation and replies once settled.
    let mut alice_advance = Device::open(
        &alice_advance_app,
        &alice_label,
        &fx.alice.account_id_hex,
        alice_frozen_cursor,
    )
    .await;
    assert!(
        alice_advance.client.push_timing_owed(),
        "Advance open must pick up the repair ask persisted during the Frozen NSE wake"
    );
    alice_advance.can_fetch().await;
    alice_advance.client.push_announce_timing.repair_slot = Duration::ZERO;
    let from = gossip_sent(&alice_advance);
    assert!(!repair(&mut alice_advance).await);
    assert_eq!(
        listed_records(&replies(&alice_advance, from)),
        all,
        "Advance open must send the repair reply for the ask received in Frozen mode"
    );
}

/// Regression for #4666 cleanup: persisted repair obligations clear from SQLite
/// when the announcer's leaf departs or the local device leaves the group, so
/// reopening never resurrects stale asks.
#[test]
fn persisted_repair_obligations_clear_on_leaf_departure_and_group_leave() {
    run_composed_app_runtime_test(
        "push-repair-cleanup-persistence",
        persisted_repair_obligations_clear_on_leaf_departure_and_group_leave_body,
    );
}

async fn persisted_repair_obligations_clear_on_leaf_departure_and_group_leave_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let dave_leaf = fx.dave.leaf(&group).1;
    let ranks = request_from_dave(&mut fx).await;
    for device in ranks {
        device.client.test_push_device_can_fetch = Some(false);
        device.client.advance_push_join_windows().await;
        device.receive(&relay).await;
        assert!(device.client.push_repairs.holds_asks());
    }

    // All three peers rank in the top 3; verify departed announcer leaf clears
    // persisted asks across reopen on Alice.
    fx.alice
        .client
        .forget_push_repair_leaves(&group, &[dave_leaf]);
    let alice = fx.alice.reopen().await;
    assert!(
        !alice.client.push_repairs.holds_asks(),
        "departed announcer leaf must not keep persisted repair asks across reopen"
    );

    // Leaving the group clears persisted asks across reopen on Bob.
    fx.bob.client.leave_group(&group).await.unwrap();
    let bob = fx.bob.reopen().await;
    assert!(
        !bob.client.push_repairs.holds_asks(),
        "leaving a group must not keep persisted repair asks across reopen"
    );
}

/// Regression for #4666 review feedback (multi-step crash safety):
/// 1. On a clean pre-send failure (`reject_next_publish`), SQLite compensation
///    restores the repair ask and removes the tentative rate-limit row so a
///    reopened client retries and delivers the reply.
/// 2. At the exact moment a kind 448/449 repair hits the relay wire (before
///    `send_push_repair` returns), the durable SQLite ask is already cleared
///    and the 24-hour rate limit is already recorded, so termination between
///    publication and post-send return cannot replay or bypass the rate limit.
#[test]
fn pre_send_repair_claim_survives_mid_publish_interruption_and_rolls_back_on_pre_send_failure() {
    run_composed_app_runtime_test(
        "push-repair-pre-send-claim",
        pre_send_repair_claim_survives_mid_publish_interruption_and_rolls_back_on_pre_send_failure_body,
    );
}

async fn pre_send_repair_claim_survives_mid_publish_interruption_and_rolls_back_on_pre_send_failure_body()
 {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group_hex = fx.group_hex();
    let all = held_records(&fx.alice, &group_hex);
    let ranks = request_from_dave(&mut fx).await;
    for device in ranks {
        device.receive(&relay).await;
    }

    // 1. Clean pre-send failure compensates both SQLite tables AND resets
    // in-memory `claimed_at_ms` back to `None` so an in-memory retry (and a
    // retry after reopen) both write `group_push_repair_replies` again.
    relay.reject_next_publish();
    assert!(
        repair(&mut fx.alice).await,
        "pre-send failure must keep the repair reply owed"
    );
    assert!(
        !fx.alice.client.push_repairs.test_any_ask_claimed(),
        "clean first-list pre-send failure must reset in-memory claimed_at_ms to None"
    );
    let mut alice = fx.alice.reopen().await;
    assert!(
        alice.client.push_repairs.holds_asks(),
        "compensated repair ask must survive reopen after clean pre-send failure"
    );
    assert!(
        alice
            .client
            .app
            .account_storage(&alice.label)
            .unwrap()
            .app_storage()
            .push_repair_replies()
            .unwrap()
            .is_empty(),
        "clean pre-send failure must roll back the tentative rate-limit row"
    );

    // 2. Reject once more after reopen and then retry IN MEMORY (without
    // reopening) to prove the in-memory `claimed_at_ms` reset makes the retry
    // treat list 0 as a fresh first claim and persist `group_push_repair_replies`
    // BEFORE the repair hits the wire.
    alice.can_fetch().await;
    alice.client.push_announce_timing.repair_slot = Duration::ZERO;
    relay.reject_next_publish();
    assert!(
        repair(&mut alice).await,
        "second pre-send failure must keep the repair reply owed"
    );
    assert!(
        !alice.client.push_repairs.test_any_ask_claimed(),
        "first-list rollback must clear in-memory claimed_at_ms before an in-memory retry"
    );
    assert!(
        alice
            .client
            .app
            .account_storage(&alice.label)
            .unwrap()
            .app_storage()
            .push_repair_replies()
            .unwrap()
            .is_empty(),
        "second pre-send failure must keep group_push_repair_replies empty before retry"
    );
    let observed_at_wire = Arc::new(std::sync::Mutex::new(None::<(usize, usize)>));
    let observed_slot = observed_at_wire.clone();
    let app_for_hook = alice.client.app.clone();
    let label_for_hook = alice.label.clone();
    *relay.on_published.lock().unwrap() = Some(Box::new(move |_| {
        let storage = app_for_hook.account_storage(&label_for_hook).unwrap();
        let app_storage = storage.app_storage();
        let asks = app_storage.push_repair_asks().unwrap().len();
        let replies = app_storage.push_repair_replies().unwrap().len();
        *observed_slot.lock().unwrap() = Some((asks, replies));
    }));
    let from = gossip_sent(&alice);
    assert!(!repair(&mut alice).await);
    *relay.on_published.lock().unwrap() = None;

    assert_eq!(
        *observed_at_wire.lock().unwrap(),
        Some((0, 1)),
        "SQLite ask must be deleted and 24 h rate limit committed BEFORE the repair hits the wire"
    );
    assert_eq!(listed_records(&replies(&alice, from)), all);
}

/// Regression for #4666 review feedback (multi-list partial failure): when a
/// repair reply spans multiple intents (kind 448 token list followed by kind
/// 449 removal list) and the 2nd publish fails cleanly pre-admission, the
/// responder retains the already-committed 24 h rate limit AND persists the
/// remaining ask with the 1st list marked covered, so reopening sends ONLY the
/// unsent 2nd list without duplicating the 1st list.
#[test]
fn multi_list_repair_partial_failure_resumes_only_unsent_lists_across_restart() {
    run_composed_app_runtime_test(
        "push-repair-multi-list-partial-failure",
        multi_list_repair_partial_failure_resumes_only_unsent_lists_across_restart_body,
    );
}

async fn multi_list_repair_partial_failure_resumes_only_unsent_lists_across_restart_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let all_tokens = held_records(&fx.alice, &group_hex);

    // Seed a signed removal tombstone on Alice for a second server on Bob so
    // Alice's reply to Dave's request spans TWO intents: kind 448 + kind 449.
    let (bob_member_id_hex, bob_leaf_index) = fx.bob.leaf(&group);
    let bob_keys = fx
        .bob
        .client
        .app
        .account_home()
        .load_signing_keys(&fx.bob.label)
        .unwrap();
    let mut removal = notifications::PushTokenRemovalRecord {
        member_id_hex: bob_member_id_hex.clone(),
        leaf_index: bob_leaf_index,
        platform: PushPlatform::Fcm,
        token_fingerprint: notifications::push_token_fingerprint(
            group.as_slice(),
            &bob_member_id_hex,
            PushPlatform::Fcm,
            &[9],
        )
        .unwrap(),
        server_pubkey_hex: format!("{:064x}", 99_u64),
        owner_ts: notifications::unix_now_ms(),
        owner_sig: String::new(),
    };
    removal.sign_owner(&group_hex, &bob_keys).unwrap();
    let tombstone =
        crate::conversions::account_push_token_tombstone_from_removal(&group_hex, &removal, 1)
            .unwrap();
    fx.alice
        .client
        .app
        .account_storage(&fx.alice.label)
        .unwrap()
        .app_storage()
        .apply_group_push_token_tombstone(&tombstone)
        .unwrap();

    // Dave requests everything; Alice receives the ask.
    let ranks = request_from_dave(&mut fx).await;
    for device in ranks {
        device.receive(&relay).await;
    }

    // Let intent 0 (kind 448) succeed, and reject intent 1 (kind 449) cleanly.
    let relay_for_hook = relay.clone();
    *relay.on_published.lock().unwrap() = Some(Box::new(move |_| {
        relay_for_hook.reject_next_publish();
    }));
    let from_before_restart = gossip_sent(&fx.alice);
    assert!(
        repair(&mut fx.alice).await,
        "partial multi-list failure must keep the unsent trailing list owed"
    );
    *relay.on_published.lock().unwrap() = None;

    let first_attempt = replies(&fx.alice, from_before_restart);
    assert_eq!(
        first_attempt.len(),
        1,
        "only intent 0 should have published before intent 1 was rejected"
    );
    assert_eq!(
        first_attempt[0].0,
        notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_LIST
    );
    assert_eq!(listed_records(&first_attempt), all_tokens);

    // SQLite must hold BOTH the 24 h rate-limit row (from intent 0) AND the
    // claimed ask carrying intent 0's entries in `covered_json`.
    let storage = fx
        .alice
        .client
        .app
        .account_storage(&fx.alice.label)
        .unwrap();
    let asks = storage.app_storage().push_repair_asks().unwrap();
    assert_eq!(asks.len(), 1);
    assert!(
        asks[0].claimed_at_ms.is_some(),
        "partially sent multi-list ask must persist claimed_at_ms across restart"
    );
    assert_eq!(
        storage.app_storage().push_repair_replies().unwrap().len(),
        1
    );

    // Reopen Alice; Dave sends a second kind 447 request BEFORE Alice resumes
    // the unfinished multi-list reply. Receiving the superseding kind 447 must
    // preserve the active claimed ask (not overwrite it with an unclaimed ask
    // that the 24 h rate limit would suppress), and resuming must send ONLY
    // the unsent kind 449 removal list without replaying kind 448.
    send_447(&mut fx.dave, &group, request()).await;
    let mut alice = fx.alice.reopen().await;
    alice.receive(&relay).await;
    assert!(
        alice.client.push_repairs.test_any_ask_claimed(),
        "subsequent kind 447 must preserve the active in-memory claimed ask"
    );
    let asks_after_second_447 = alice
        .client
        .app
        .account_storage(&alice.label)
        .unwrap()
        .app_storage()
        .push_repair_asks()
        .unwrap();
    assert_eq!(asks_after_second_447.len(), 1);
    assert!(
        asks_after_second_447[0].claimed_at_ms.is_some(),
        "subsequent kind 447 must preserve claimed_at_ms in SQLite"
    );
    alice.can_fetch().await;
    alice.client.push_announce_timing.repair_slot = Duration::ZERO;
    let from_after_restart = gossip_sent(&alice);
    assert!(!repair(&mut alice).await);
    let resumed = replies(&alice, from_after_restart);
    assert_eq!(
        resumed.len(),
        1,
        "reopened responder must send only the unsent trailing list"
    );
    assert_eq!(
        resumed[0].0,
        notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_REMOVAL,
        "reopened responder must not replay the already-sent kind 448 token list"
    );
    assert_eq!(
        resumed[0].1["removals"].as_array().unwrap().len(),
        1,
        "trailing kind 449 must carry the unsent tombstone"
    );
    assert!(!alice.client.push_repairs.holds_asks());

    // Dave receives both lists (kind 448 from before restart + kind 449 after),
    // and a follow-up request from Dave still hits Alice's 24 h rate limit.
    fx.dave.receive(&relay).await;
    assert_eq!(
        fx.dave
            .client
            .app
            .group_push_token_tombstones(&fx.dave.label, &group_hex)
            .unwrap()
            .len(),
        1,
        "requester must receive the resumed kind 449 tombstone"
    );
    send_447(&mut fx.dave, &group, request()).await;
    alice.receive(&relay).await;
    let from_second_req = gossip_sent(&alice);
    assert!(!repair(&mut alice).await);
    assert!(
        replies(&alice, from_second_req).is_empty(),
        "24 h rate limit from intent 0 must remain enforced after multi-list completion"
    );
}

/// Regression for #4666 review feedback (post-publish checkpoint error): if
/// `send_app_event` fails AFTER wire publication (e.g. a SQLite error during
/// the post-send `save_state` checkpoint), `send_push_repair` must NOT roll
/// back the pre-send repair claim, so reopening neither duplicates the reply
/// nor bypasses the 24 h rate limit.
#[test]
fn post_publish_checkpoint_failure_preserves_pre_send_repair_claim() {
    run_composed_app_runtime_test(
        "push-repair-post-publish-checkpoint-failure",
        post_publish_checkpoint_failure_preserves_pre_send_repair_claim_body,
    );
}

async fn post_publish_checkpoint_failure_preserves_pre_send_repair_claim_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let ranks = request_from_dave(&mut fx).await;
    for device in ranks {
        device.receive(&relay).await;
    }

    // Ensure `saved_transport_timestamp` is populated so an out-of-range
    // stored cursor forces the post-publish `save_state` checkpoint at the end
    // of `send_app_event_with_context` to write `account_state`. Inside
    // `on_published` (AFTER the kind 448 is accepted on the wire), bump the
    // stored cursor past max future skew and arm a SQLite trigger so that
    // post-publish checkpoint fails deterministically.
    const FUTURE_CURSOR: u64 = 999_999_999_999;
    fx.alice.client.checkpointed_transport_timestamp = Some(1);
    fx.alice.client.saved_transport_timestamp = Some(1);
    let app_for_hook = fx.alice.client.app.clone();
    let label_for_hook = fx.alice.label.clone();
    let published_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let published_slot = published_count.clone();
    *relay.on_published.lock().unwrap() = Some(Box::new(move |_| {
        published_slot.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        app_for_hook
            .account_storage(&label_for_hook)
            .unwrap()
            .execute_batch_for_test(&format!(
                "UPDATE account_state
                 SET last_transport_timestamp = {FUTURE_CURSOR}
                 WHERE label = '{label_for_hook}';
                 CREATE TRIGGER fail_repair_post_publish_checkpoint_ins
                 BEFORE INSERT ON account_state
                 BEGIN SELECT RAISE(ABORT, 'injected post-publish checkpoint failure'); END;
                 CREATE TRIGGER fail_repair_post_publish_checkpoint_upd
                 BEFORE UPDATE ON account_state
                 BEGIN SELECT RAISE(ABORT, 'injected post-publish checkpoint failure'); END;"
            ))
            .unwrap();
    }));

    assert!(
        !repair(&mut fx.alice).await,
        "post-publish checkpoint error on the final repair list must not leave the ask owed"
    );
    *relay.on_published.lock().unwrap() = None;
    let alice_storage = fx
        .alice
        .client
        .app
        .account_storage(&fx.alice.label)
        .unwrap();
    alice_storage
        .execute_batch_for_test(
            "DROP TRIGGER fail_repair_post_publish_checkpoint_ins;
             DROP TRIGGER fail_repair_post_publish_checkpoint_upd;",
        )
        .unwrap();

    assert_eq!(
        published_count.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "repair list must have hit the relay wire before the checkpoint error"
    );
    assert_eq!(
        alice_storage
            .app_storage()
            .stored_transport_cursor(&fx.alice.label)
            .unwrap(),
        Some(FUTURE_CURSOR),
        "injected trigger must have caused the post-publish save_state checkpoint to fail (otherwise the cursor would have been clamped)"
    );
    alice_storage
        .execute_batch_for_test(&format!(
            "UPDATE account_state SET last_transport_timestamp = 1 WHERE label = '{}';",
            fx.alice.label
        ))
        .unwrap();
    assert!(
        !fx.alice.client.push_repairs.holds_asks(),
        "in-memory repair ask must be cleared after post-publish checkpoint error"
    );

    // Reopen Alice: SQLite must NOT have rolled back the pre-send claim.
    let mut alice = fx.alice.reopen().await;
    assert!(
        !alice.client.push_repairs.holds_asks(),
        "reopened responder must not resurrect an already-published repair ask"
    );
    let storage = alice.client.app.account_storage(&alice.label).unwrap();
    assert!(storage.app_storage().push_repair_asks().unwrap().is_empty());
    assert_eq!(
        storage.app_storage().push_repair_replies().unwrap().len(),
        1,
        "24 h rate limit must remain persisted after a post-publish checkpoint failure"
    );

    // A follow-up request from Dave still hits Alice's 24 h rate limit.
    alice.can_fetch().await;
    alice.client.push_announce_timing.repair_slot = Duration::ZERO;
    send_447(&mut fx.dave, &group, request()).await;
    alice.receive(&relay).await;
    let from = gossip_sent(&alice);
    assert!(!repair(&mut alice).await);
    assert!(
        replies(&alice, from).is_empty(),
        "reopened responder must still enforce the 24 h rate limit"
    );
}

/// Regression for #4666 review feedback (atomic SQLite rate-limit check): even
/// if the in-memory `replied_at_ms` cache is empty (simulating a
/// `PushRepairs::load()` read failure), `claim_push_repair_send_step` enforces
/// the 24 h rate limit atomically in SQLite without sending and self-heals the
/// in-memory cache.
#[test]
fn sqlite_claim_enforces_rate_limit_atomically_when_memory_cache_is_missing() {
    run_composed_app_runtime_test(
        "push-repair-sqlite-atomic-rate-limit",
        sqlite_claim_enforces_rate_limit_atomically_when_memory_cache_is_missing_body,
    );
}

async fn sqlite_claim_enforces_rate_limit_atomically_when_memory_cache_is_missing_body() {
    let mut fx = four_members().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();

    // First request: Alice replies and persists the 24 h rate-limit row.
    let ranks = request_from_dave(&mut fx).await;
    for device in ranks {
        device.receive(&relay).await;
    }
    let from_first = gossip_sent(&fx.alice);
    assert!(!repair(&mut fx.alice).await);
    assert_eq!(replies(&fx.alice, from_first).len(), 1);

    // Wipe Alice's in-memory `replied_at_ms` cache (simulating a load failure)
    // while SQLite still holds the recent reply timestamp.
    fx.alice
        .client
        .push_repairs
        .test_clear_in_memory_replied_at();

    // Dave sends a second request within 24 h; Alice receives and decides it
    // (because her in-memory cache is empty), then `claim_push_repair_send_step`
    // rejects it atomically in SQLite before touching the wire.
    send_447(&mut fx.dave, &group, request()).await;
    fx.alice.receive(&relay).await;
    let from_second = gossip_sent(&fx.alice);
    assert!(!repair(&mut fx.alice).await);
    assert!(
        replies(&fx.alice, from_second).is_empty(),
        "SQLite atomic rate-limit check must block duplicate repair even with empty memory cache"
    );
    assert!(
        !fx.alice.client.push_repairs.holds_asks(),
        "rate-limited ask must be removed from memory"
    );
    assert!(
        fx.alice
            .client
            .app
            .account_storage(&fx.alice.label)
            .unwrap()
            .app_storage()
            .push_repair_asks()
            .unwrap()
            .is_empty(),
        "rate-limited ask must be deleted from SQLite"
    );
}

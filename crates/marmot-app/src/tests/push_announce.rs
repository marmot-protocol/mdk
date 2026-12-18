//! Push announces (mdk#2611). A device that joined announces once T has been
//! counted since its join completed, naming in `have` every record and
//! tombstone it holds; only time during which it could fetch counts. Inside
//! that window it shares in plain self-updates. After the window, a share is
//! a plain self-update followed by an announce, and the first group message
//! sent once the interval has passed brings one along.

use super::push_token_reshare::{Device, Fixture};
use super::*;
use crate::client::{AcceptedPushAnnounce, PushAnnounceTiming};
use std::collections::BTreeSet;
use std::time::Duration;

/// Contents of the `marmot-push-v1` kind 447 events `device` sent from its
/// `from`th gossip event on. Coexistence groups whose peers advertise `0xf2e3`
/// also carry v2 asks, which `tests::push_v2` covers.
fn sent_updates(device: &Device, from: usize) -> Vec<serde_json::Value> {
    device.client.test_sent_push_gossip[from..]
        .iter()
        .filter(|(_, event)| event.kind == notifications::MARMOT_APP_EVENT_KIND_PUSH_TOKEN_UPDATE)
        .map(|(_, event)| serde_json::from_str::<serde_json::Value>(&event.content).unwrap())
        .filter(|content| content["v"] == notifications::PUSH_VERSION)
        .collect()
}

fn gossip_sent(device: &Device) -> usize {
    device.client.test_sent_push_gossip.len()
}

/// The `have` of an announce, which a plain self-update lacks.
fn have(content: &serde_json::Value) -> Option<BTreeSet<String>> {
    content.get("have").map(|have| {
        have.as_array()
            .unwrap()
            .iter()
            .map(|element| element.as_str().unwrap().to_owned())
            .collect()
    })
}

/// `(member, leaf)` of each entry in `tokens`.
fn token_leaves(content: &serde_json::Value) -> Vec<(String, u32)> {
    content["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["member_id_hex"].as_str().unwrap().to_owned(),
                u32::try_from(entry["leaf_index"].as_u64().unwrap()).unwrap(),
            )
        })
        .collect()
}

/// The `have` elements of every record and tombstone `device` holds in the
/// group.
fn held(device: &Device, group_hex: &str) -> BTreeSet<String> {
    let app = &device.client.app;
    let records = app
        .stored_group_push_tokens(&device.label, group_hex)
        .unwrap()
        .into_iter()
        .map(|stored| stored.record_digest.unwrap());
    let tombstones = app
        .group_push_token_tombstones(&device.label, group_hex)
        .unwrap()
        .into_iter()
        .map(|tombstone| tombstone.record_digest);
    records
        .chain(tombstones)
        .map(|digest| notifications::push_have_element(&digest).unwrap())
        .collect()
}

fn gossip_state(device: &Device, group_hex: &str) -> storage_sqlite::AccountGroupPushGossipState {
    device
        .client
        .app
        .group_push_gossip_state(&device.label, group_hex)
        .unwrap()
        .unwrap()
}

/// `device`'s post-join history fetch in `group` has fetched and processed
/// the group's messages from its join epoch on. Returns when it ended. The
/// test ends it itself.
pub(super) fn finish_post_join_fetch(device: &Device, group: &GroupId) -> i64 {
    let runtime = &device.client.runtime;
    let fetch = runtime
        .start_post_join_history_fetch(group)
        .unwrap()
        .expect("the fetch is owed");
    let completion = runtime
        .finish_post_join_history_fetch(group, &fetch)
        .unwrap()
        .unwrap();
    i64::try_from(completion.completed_at_ms).unwrap()
}

/// T has been counted since every join of `device` completed.
pub(super) fn end_join_windows(device: &mut Device) {
    device.client.push_announce_timing.join_window = Duration::ZERO;
}

async fn retry(device: &mut Device) -> bool {
    device
        .client
        .retry_pending_push_registration_shares_best_effort()
        .await
}

/// The creator has no join window and announces right after its first share;
/// a joiner shares in a plain self-update while its window lasts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn creator_announces_at_once_and_a_joiner_waits_for_its_window() {
    let fx = Fixture::new().await;
    let group_hex = fx.group_hex();

    let alice_sent = sent_updates(&fx.alice, 0);
    assert_eq!(alice_sent.len(), 2);
    assert_eq!(have(&alice_sent[0]), None, "the share itself is plain");
    let alice_have = have(&alice_sent[1]).expect("the creator announces at once");
    assert!(alice_have.is_subset(&held(&fx.alice, &group_hex)));
    assert_eq!(token_leaves(&alice_sent[1]), vec![fx.alice.leaf(&fx.group)]);
    let alice_state = gossip_state(&fx.alice, &group_hex);
    assert_eq!(alice_state.joining_since_ms, None);
    assert!(alice_state.last_announced_at_ms.is_some());

    let bob_sent = sent_updates(&fx.bob, 0);
    assert_eq!(bob_sent.len(), 1);
    assert_eq!(have(&bob_sent[0]), None, "no have inside the join window");
    assert_eq!(token_leaves(&bob_sent[0]), vec![fx.bob.leaf(&fx.group)]);
    let bob_state = gossip_state(&fx.bob, &group_hex);
    assert!(bob_state.joining_since_ms.is_some());
    assert_eq!(bob_state.last_announced_at_ms, None);
}

/// A member who joins after a snapshot announces once T has been counted
/// since its post-join history fetch ended, naming what the snapshot brought,
/// and members apply its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joiner_announces_once_when_its_join_window_ends() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    fx.alice
        .client
        .invite_members(&group, &[fx.carol.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert!(!fx.alice.client.send_owed_push_snapshots().await);
    fx.carol.join(&relay, &group).await;
    fx.carol.receive(&relay).await;

    // Inside the window Carol shares in a plain self-update.
    fx.carol.register("carol-token", &fx.server);
    let from = gossip_sent(&fx.carol);
    assert_eq!(fx.carol.share().await.succeeded_groups, 1);
    let shared = sent_updates(&fx.carol, from);
    assert_eq!(shared.len(), 1);
    assert_eq!(have(&shared[0]), None);

    // Her join completes when her post-join history fetch ends, and nothing
    // is owed until T has been counted since.
    let from = gossip_sent(&fx.carol);
    fx.carol.can_fetch().await;
    end_join_windows(&mut fx.carol);
    assert!(!retry(&mut fx.carol).await);
    assert_eq!(gossip_state(&fx.carol, &group_hex).joined_at_ms, None);
    fx.carol.client.push_announce_timing.join_window = PushAnnounceTiming::default().join_window;
    let fetched_at_ms = finish_post_join_fetch(&fx.carol, &group);
    assert!(!retry(&mut fx.carol).await);
    assert_eq!(
        gossip_state(&fx.carol, &group_hex).joined_at_ms,
        Some(fetched_at_ms)
    );
    assert!(sent_updates(&fx.carol, from).is_empty());
    assert!(!fx.carol.client.has_pending_push_registration_work());

    end_join_windows(&mut fx.carol);
    assert!(fx.carol.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.carol).await);
    let announced = sent_updates(&fx.carol, from);
    assert_eq!(announced.len(), 1);
    let carol_held = held(&fx.carol, &group_hex);
    assert_eq!(
        carol_held.len(),
        3,
        "Alice's and Bob's records, and her own"
    );
    assert_eq!(have(&announced[0]), Some(carol_held));
    assert_eq!(token_leaves(&announced[0]), vec![fx.carol.leaf(&group)]);
    let state = gossip_state(&fx.carol, &group_hex);
    assert_eq!(
        state.joining_since_ms, None,
        "the announce closes the window"
    );
    assert!(state.last_announced_at_ms.is_some());

    // Once only.
    assert!(!fx.carol.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.carol).await);
    assert_eq!(sent_updates(&fx.carol, from).len(), 1);

    // Members apply the announce as Carol's self-update.
    fx.alice.receive(&relay).await;
    assert!(
        fx.alice
            .token_leaves(&group)
            .contains(&fx.carol.leaf(&group))
    );
}

/// A joiner whose adder's snapshot never arrived, and who has no record of
/// its own, still announces at the end of its window, with `tokens: []`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joiner_without_a_snapshot_announces_with_no_tokens() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    // Alice never sends the snapshot she owes.
    fx.alice
        .client
        .invite_members(&group, &[fx.carol.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    fx.carol.join(&relay, &group).await;
    finish_post_join_fetch(&fx.carol, &group);

    fx.carol.can_fetch().await;
    end_join_windows(&mut fx.carol);
    let from = gossip_sent(&fx.carol);
    assert!(!retry(&mut fx.carol).await);
    let announced = sent_updates(&fx.carol, from);
    assert_eq!(announced.len(), 1);
    assert_eq!(token_leaves(&announced[0]), Vec::new());
    assert_eq!(have(&announced[0]), Some(BTreeSet::new()));
    assert!(
        gossip_state(&fx.carol, &group_hex)
            .last_announced_at_ms
            .is_some()
    );
    // Members take it as a request, which changes nothing.
    fx.alice.receive(&relay).await;
}

/// The announce a join window owes survives a restart, and the reopened
/// client sends it only once its own catch-up has run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owed_join_window_announce_waits_for_the_catch_up_after_a_restart() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    fx.alice
        .client
        .invite_members(&group, &[fx.carol.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    fx.carol.join(&relay, &group).await;
    finish_post_join_fetch(&fx.carol, &group);
    fx.carol.client.advance_push_join_windows().await;
    let joined_at_ms = gossip_state(&fx.carol, &group_hex).joined_at_ms;
    assert!(joined_at_ms.is_some());

    let app = fx.carol.client.app.clone();
    let (label, account_id_hex, cursor) = (
        fx.carol.label.clone(),
        fx.carol.account_id_hex.clone(),
        fx.carol.cursor,
    );
    drop(fx.carol);
    let mut carol = Device::open(&app, &label, &account_id_hex, cursor).await;
    assert_eq!(gossip_state(&carol, &group_hex).joined_at_ms, joined_at_ms);
    assert!(!carol.client.has_pending_push_registration_work());

    // The window has ended, but the scripted relay serves the reopened
    // client's subscriptions no stored history, so its catch-up has not run.
    end_join_windows(&mut carol);
    carol.client.push_announce_timing.catch_up_settle = Duration::ZERO;
    assert!(!retry(&mut carol).await);
    assert!(!carol.client.has_pending_push_registration_work());
    assert!(sent_updates(&carol, 0).is_empty());

    carol.can_fetch().await;
    assert!(carol.client.has_pending_push_registration_work());
    assert!(!retry(&mut carol).await);
    assert_eq!(sent_updates(&carol, 0).len(), 1);
    let state = gossip_state(&carol, &group_hex);
    assert_eq!(state.joining_since_ms, None);
    assert!(state.last_announced_at_ms.is_some());
}

/// Only time during which the device could fetch counts toward T, and the
/// window ends once T has been counted, not T after the join completed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_time_the_device_could_fetch_counts_toward_the_window() {
    let mut fx = Fixture::new().await;
    let group_hex = fx.group_hex();
    finish_post_join_fetch(&fx.bob, &fx.group);
    fx.bob.client.push_announce_timing.join_window = Duration::from_millis(200);
    fx.bob.client.push_announce_timing.catch_up_settle = Duration::ZERO;
    fx.bob.client.test_push_device_can_fetch = Some(false);
    fx.bob.client.advance_push_join_windows().await;
    assert!(gossip_state(&fx.bob, &group_hex).joined_at_ms.is_some());

    // Offline for longer than T.
    let from = gossip_sent(&fx.bob);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!retry(&mut fx.bob).await);
    assert_eq!(gossip_state(&fx.bob, &group_hex).join_window_counted_ms, 0);
    assert!(sent_updates(&fx.bob, from).is_empty());

    // Online: the first look begins the stretch, and T counts from there.
    fx.bob.client.test_push_device_can_fetch = Some(true);
    fx.bob.client.advance_push_join_windows().await;
    assert!(!retry(&mut fx.bob).await);
    assert!(sent_updates(&fx.bob, from).is_empty());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!retry(&mut fx.bob).await);
    let announced = sent_updates(&fx.bob, from);
    assert_eq!(announced.len(), 1);
    assert_eq!(have(&announced[0]), Some(held(&fx.bob, &group_hex)));
    let state = gossip_state(&fx.bob, &group_hex);
    assert!(state.join_window_counted_ms >= 200);
    assert_eq!(state.joining_since_ms, None);
}

/// After the window, a changed record is shared in an announce that names
/// the new record and not the one it replaces. Re-sharing the same record,
/// as after a member add, stays a plain self-update.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_change_after_the_window_is_shared_then_announced() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    finish_post_join_fetch(&fx.bob, &group);
    fx.bob.can_fetch().await;
    end_join_windows(&mut fx.bob);
    fx.bob.client.push_announce_timing.repair_jitter_max = Duration::ZERO;
    assert!(!retry(&mut fx.bob).await);
    assert!(
        fx.bob
            .client
            .app
            .queue_current_push_registration_share_for_group(&fx.bob.label, &group_hex)
            .unwrap()
    );
    let from = gossip_sent(&fx.bob);
    assert_eq!(fx.bob.share().await.succeeded_groups, 1);
    let reshared = sent_updates(&fx.bob, from);
    assert_eq!(reshared.len(), 1);
    assert_eq!(have(&reshared[0]), None, "a re-share is no announce");
    let replaced = held(&fx.bob, &group_hex);

    tokio::time::sleep(Duration::from_millis(2)).await;
    let changed_at = notifications::unix_now_ms();
    fx.bob.register("bob-token-2", &fx.server);
    let from = gossip_sent(&fx.bob);
    assert_eq!(fx.bob.share().await.succeeded_groups, 1);
    let shared = sent_updates(&fx.bob, from);
    assert_eq!(shared.len(), 2);
    let bob_held = held(&fx.bob, &group_hex);
    assert_eq!(have(&shared[0]), None, "the share itself is plain");
    assert_eq!(token_leaves(&shared[0]), vec![fx.bob.leaf(&group)]);
    assert_eq!(have(&shared[1]), Some(bob_held.clone()));
    assert_eq!(token_leaves(&shared[1]), vec![fx.bob.leaf(&group)]);
    assert_eq!(
        replaced.difference(&bob_held).count(),
        1,
        "the old record is not named"
    );
    assert!(
        gossip_state(&fx.bob, &group_hex)
            .last_announced_at_ms
            .unwrap()
            >= changed_at
    );

    fx.alice.receive(&relay).await;
    assert_eq!(held(&fx.alice, &group_hex), bob_held);
}

/// A changed record whose share is left in the group's outbox is shared again
/// in a plain self-update. The announce owed goes out meanwhile with the
/// record already projected, so the retried share, once published, owes one
/// more naming the new record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changed_record_left_in_the_outbox_is_reshared_and_announced_again() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    finish_post_join_fetch(&fx.bob, &group);
    fx.bob.can_fetch().await;
    end_join_windows(&mut fx.bob);
    fx.bob.client.push_announce_timing.repair_jitter_max = Duration::ZERO;
    assert!(!retry(&mut fx.bob).await);

    tokio::time::sleep(Duration::from_millis(2)).await;
    fx.bob.register("bob-token-2", &fx.server);
    let from = gossip_sent(&fx.bob);
    relay.zero_ack_next_publish();
    assert_eq!(fx.bob.share().await.succeeded_groups, 0);
    let first_announce = gossip_state(&fx.bob, &group_hex).last_announced_at_ms;
    assert!(first_announce.is_some(), "the owed announce still goes out");

    // The announce carried the record Bob already had projected; the retried
    // share is the change's first published record, so it owes another.
    assert_eq!(fx.bob.share().await.succeeded_groups, 1);
    let shared = sent_updates(&fx.bob, from);
    assert_eq!(shared.len(), 4);
    assert_eq!(have(&shared[0]), None, "the share is plain");
    assert!(have(&shared[1]).is_some(), "the owed announce");
    assert_eq!(have(&shared[2]), None, "the retry is a plain self-update");
    assert_eq!(token_leaves(&shared[2]), vec![fx.bob.leaf(&group)]);
    assert_eq!(have(&shared[3]), Some(held(&fx.bob, &group_hex)));
    let state = gossip_state(&fx.bob, &group_hex);
    assert!(state.last_announced_at_ms >= first_announce);
    assert_eq!(state.announce_owed_at_ms, None);
}

/// A changed record shared before this client's catch-up has run goes out at
/// once in a plain self-update, and the announce follows once the catch-up
/// has run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_shared_before_the_catch_up_is_announced_after_it() {
    let mut fx = Fixture::new().await;
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    finish_post_join_fetch(&fx.bob, &group);
    fx.bob.can_fetch().await;
    end_join_windows(&mut fx.bob);
    fx.bob.client.push_announce_timing.repair_jitter_max = Duration::ZERO;
    assert!(!retry(&mut fx.bob).await);
    let announced = gossip_state(&fx.bob, &group_hex)
        .last_announced_at_ms
        .unwrap();

    // The relays go away; the client's next catch-up has not run.
    fx.bob.client.test_push_device_can_fetch = Some(false);
    fx.bob.client.advance_push_join_windows().await;
    tokio::time::sleep(Duration::from_millis(2)).await;
    fx.bob.register("bob-token-2", &fx.server);
    let from = gossip_sent(&fx.bob);
    assert_eq!(fx.bob.share().await.succeeded_groups, 1);
    let shared = sent_updates(&fx.bob, from);
    assert_eq!(shared.len(), 1);
    assert_eq!(
        have(&shared[0]),
        None,
        "the change goes in a plain self-update"
    );
    assert!(!retry(&mut fx.bob).await);
    assert_eq!(sent_updates(&fx.bob, from).len(), 1);

    fx.bob.can_fetch().await;
    assert!(fx.bob.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.bob).await);
    let sent = sent_updates(&fx.bob, from);
    assert_eq!(sent.len(), 2);
    assert_eq!(have(&sent[1]), Some(held(&fx.bob, &group_hex)));
    assert_eq!(token_leaves(&sent[1]), vec![fx.bob.leaf(&group)]);
    assert!(
        gossip_state(&fx.bob, &group_hex)
            .last_announced_at_ms
            .unwrap()
            >= announced
    );
    assert!(!fx.bob.client.has_pending_push_registration_work());
}

/// The account worker's Push job (mdk#2923 step B): it samples the fetch
/// clock every 15 s, only while push timing is owed, as `push_timing_owed`
/// reads it. Each sample here steps the clock the test sets by 15 s.
async fn run_push_job_while_owed(device: &mut Device, samples: usize) -> usize {
    for sample in 1..=samples {
        if !device.client.push_timing_owed() {
            return sample - 1;
        }
        let now_ms = device
            .client
            .test_push_now_ms
            .expect("the test sets the clock");
        device.client.test_push_now_ms = Some(now_ms + 15_000);
        device.client.advance_push_join_windows().await;
        if device.client.has_pending_push_registration_work() {
            retry(device).await;
        }
    }
    samples
}

/// On an idle account the worker no longer samples the push fetch clock, so
/// a token change finds it unsettled: the new token goes out at once in a
/// plain self-update, and it owes an announce. Owing it makes the worker
/// sample the clock, and the announce follows once the clock settles, at the
/// first 15 s sample (mdk#2923 step B). Without that sampling it never would.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_token_change_goes_out_plain_and_its_announce_follows() {
    let mut fx = Fixture::new().await;
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    finish_post_join_fetch(&fx.bob, &group);
    fx.bob.can_fetch().await;
    end_join_windows(&mut fx.bob);
    fx.bob.client.push_announce_timing.repair_jitter_max = Duration::ZERO;
    assert!(!retry(&mut fx.bob).await);

    // A worker that sampled the clock once as it opened, then went idle:
    // the stretch has begun but has not been watched for the settle.
    fx.bob.client.push_announce_timing.catch_up_settle =
        PushAnnounceTiming::default().catch_up_settle;
    fx.bob.client.test_push_now_ms = Some(crate::notifications::unix_now_ms());
    fx.bob.client.test_push_device_can_fetch = Some(false);
    fx.bob.client.advance_push_join_windows().await;
    fx.bob.client.test_push_device_can_fetch = Some(true);
    fx.bob.client.advance_push_join_windows().await;
    assert!(!fx.bob.client.push_timing_owed(), "an idle worker rests");

    fx.bob.register("bob-token-2", &fx.server);
    let from = gossip_sent(&fx.bob);
    assert_eq!(fx.bob.share().await.succeeded_groups, 1);
    let shared = sent_updates(&fx.bob, from);
    assert_eq!(shared.len(), 1, "the new token goes out at once");
    assert_eq!(have(&shared[0]), None, "in a plain self-update");
    assert!(
        fx.bob.client.push_timing_owed(),
        "the announce owed makes the worker sample the clock"
    );

    let samples = run_push_job_while_owed(&mut fx.bob, 8).await;
    let sent = sent_updates(&fx.bob, from);
    assert_eq!(
        sent.len(),
        2,
        "the announce followed after {samples} samples"
    );
    assert_eq!(have(&sent[1]), Some(held(&fx.bob, &group_hex)));
    assert_eq!(samples, 1, "at the first 15 s sample");
    assert!(
        !fx.bob.client.push_timing_owed(),
        "and the worker rests again"
    );
}

/// A device whose fetch clock settled, then sat idle while the worker
/// stopped looking: `cut` its fetching or not, and move the clock an hour
/// on. Its clock was settled at the last look.
async fn settle_then_idle_for_an_hour(fx: &mut Fixture, cut: bool) {
    let group = fx.group.clone();
    finish_post_join_fetch(&fx.bob, &group);
    let start = crate::notifications::unix_now_ms();
    fx.bob.client.test_push_now_ms = Some(start);
    fx.bob.can_fetch().await;
    end_join_windows(&mut fx.bob);
    fx.bob.client.push_announce_timing.repair_jitter_max = Duration::ZERO;
    assert!(!retry(&mut fx.bob).await);
    fx.bob.client.push_announce_timing.catch_up_settle =
        PushAnnounceTiming::default().catch_up_settle;
    fx.bob.client.test_push_now_ms = Some(start + 15_000);
    fx.bob.client.advance_push_join_windows().await;
    assert!(
        !fx.bob.client.push_timing_owed(),
        "the worker stops looking"
    );
    if cut {
        fx.bob.client.test_push_device_can_fetch = Some(false);
    }
    fx.bob.client.test_push_now_ms = Some(start + 15_000 + 3_600_000);
}

/// A token change an hour after the clock last settled goes out plain, not
/// as an announce: the last look says nothing about now, and here the
/// device has since lost its relays (mdk#2923).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_change_after_idle_and_lost_relays_goes_out_plain() {
    let mut fx = Fixture::new().await;
    settle_then_idle_for_an_hour(&mut fx, true).await;
    fx.bob.register("bob-token-2", &fx.server);
    let from = gossip_sent(&fx.bob);
    assert_eq!(fx.bob.share().await.succeeded_groups, 1);
    let shared = sent_updates(&fx.bob, from);
    assert_eq!(shared.len(), 1);
    assert_eq!(have(&shared[0]), None, "a plain self-update");

    // Once the relays return, the announce follows and settles the debt.
    fx.bob.client.test_push_device_can_fetch = Some(true);
    announce_follows(&mut fx, from).await;
}

/// The plain self-update's announce, after a token change on a clock that
/// was not settled: the Push job samples until it goes out, then the group
/// owes nothing.
async fn announce_follows(fx: &mut Fixture, from: usize) {
    let group_hex = fx.group_hex();
    assert!(fx.bob.client.push_timing_owed(), "the announce is owed");
    let samples = run_push_job_while_owed(&mut fx.bob, 8).await;
    let sent = sent_updates(&fx.bob, from);
    assert_eq!(
        sent.len(),
        2,
        "the announce followed after {samples} samples"
    );
    assert_eq!(have(&sent[1]), Some(held(&fx.bob, &group_hex)));
    assert_eq!(
        gossip_state(&fx.bob, &group_hex).announce_owed_at_ms,
        None,
        "and settled the debt"
    );
    assert!(!fx.bob.client.push_timing_owed(), "the worker rests again");
}

/// The same after a suspend that left fetching on: the hour the process did
/// not run counts nothing, so the change goes out plain and the catch-up is
/// watched again before an announce (mdk#2923).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_change_after_a_suspend_goes_out_plain() {
    let mut fx = Fixture::new().await;
    settle_then_idle_for_an_hour(&mut fx, false).await;
    fx.bob.register("bob-token-2", &fx.server);
    let from = gossip_sent(&fx.bob);
    assert_eq!(fx.bob.share().await.succeeded_groups, 1);
    let shared = sent_updates(&fx.bob, from);
    assert_eq!(shared.len(), 1);
    assert_eq!(have(&shared[0]), None, "a plain self-update");

    // The first look after the gap starts the watch, so no announce yet.
    fx.bob.client.advance_push_join_windows().await;
    retry(&mut fx.bob).await;
    assert_eq!(
        sent_updates(&fx.bob, from).len(),
        1,
        "no announce on the first look after the gap"
    );
    announce_follows(&mut fx, from).await;
}

/// The periodic announce goes out with the first group message sent once the
/// interval has passed, even one left in the group's outbox, and never on its
/// own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_announce_rides_with_the_first_send_after_the_interval() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    let announced = gossip_state(&fx.alice, &group_hex)
        .last_announced_at_ms
        .unwrap();

    // Within the interval, a send owes nothing.
    let from = gossip_sent(&fx.alice);
    fx.alice.client.send(&group, b"soon after").await.unwrap();
    assert!(!fx.alice.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.alice).await);
    assert!(sent_updates(&fx.alice, from).is_empty());

    // Once the interval has passed, nothing goes out until Alice sends.
    fx.alice.client.push_announce_timing.interval = Duration::ZERO;
    assert!(!fx.alice.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.alice).await);
    assert!(sent_updates(&fx.alice, from).is_empty());

    relay.zero_ack_next_publish();
    let message = fx.alice.client.send(&group, b"a week later").await.unwrap();
    assert_ne!(
        message.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published,
        "the message waits in the outbox"
    );
    assert!(fx.alice.client.take_queued_push_registration_share());
    assert!(fx.alice.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.alice).await);
    let sent = sent_updates(&fx.alice, from);
    assert_eq!(sent.len(), 1);
    assert_eq!(have(&sent[0]), Some(held(&fx.alice, &group_hex)));
    assert_eq!(token_leaves(&sent[0]), vec![fx.alice.leaf(&group)]);
    assert!(
        gossip_state(&fx.alice, &group_hex)
            .last_announced_at_ms
            .unwrap()
            >= announced
    );
    assert!(!fx.alice.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.alice).await);
    assert_eq!(sent_updates(&fx.alice, from).len(), 1);
}

/// A Welcome that invites the device again opens a new window. An announce
/// owed inside it waits for the window's end, where one announce settles
/// both, and an announce left in the outbox in the old window holds back no
/// other. (Storage drops what was owed before the Welcome.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_join_window_owes_its_own_announce() {
    let mut fx = Fixture::new().await;
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    finish_post_join_fetch(&fx.bob, &group);
    fx.bob.can_fetch().await;
    // Bob owes a repair reply to Alice's first announce, which named only her
    // own record; this test is about announces.
    *fx.bob.client.push_repairs = Default::default();
    let window = gossip_state(&fx.bob, &group_hex);
    assert!(window.joined_at_ms.is_some());
    let from = gossip_sent(&fx.bob);
    fx.bob
        .client
        .app
        .record_group_push_announce_owed(&fx.bob.label, &group_hex, notifications::unix_now_ms())
        .unwrap();
    fx.bob.client.accepted_push_announces.insert(
        group.clone(),
        AcceptedPushAnnounce {
            joining_since_ms: Some(window.joining_since_ms.unwrap() - 1),
            app_event_ids: vec!["an announce from the old window".to_owned()],
            settles_owed: None,
        },
    );
    assert!(!fx.bob.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.bob).await);
    assert!(sent_updates(&fx.bob, from).is_empty(), "the window is open");

    end_join_windows(&mut fx.bob);
    assert!(fx.bob.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.bob).await);
    let sent = sent_updates(&fx.bob, from);
    assert_eq!(sent.len(), 1);
    assert_eq!(have(&sent[0]), Some(held(&fx.bob, &group_hex)));
    assert_eq!(gossip_state(&fx.bob, &group_hex).announce_owed_at_ms, None);
    assert!(fx.bob.client.accepted_push_announces.is_empty());
}

/// An announce counts only once it is published. A rejected one stays owed
/// and is sent again. One left in the group's outbox stays owed, but this
/// client queues no other there; after a restart it is sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_published_announce_counts() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group_hex = fx.group_hex();
    finish_post_join_fetch(&fx.bob, &fx.group);
    fx.bob.can_fetch().await;
    // Bob owes a repair reply to Alice's first announce, which named only her
    // own record; this test is about announces.
    *fx.bob.client.push_repairs = Default::default();
    end_join_windows(&mut fx.bob);
    let unannounced = |device: &Device| {
        let state = gossip_state(device, &group_hex);
        state.last_announced_at_ms.is_none() && state.joining_since_ms.is_some()
    };

    let from = gossip_sent(&fx.bob);
    relay.reject_next_publish();
    assert!(retry(&mut fx.bob).await, "a rejected announce stays owed");
    assert!(unannounced(&fx.bob));
    assert!(fx.bob.client.has_pending_push_registration_work());
    assert!(sent_updates(&fx.bob, from).is_empty());

    relay.zero_ack_next_publish();
    assert!(!retry(&mut fx.bob).await);
    assert_eq!(
        sent_updates(&fx.bob, from).len(),
        1,
        "accepted into the outbox"
    );
    assert!(unannounced(&fx.bob));
    assert!(!fx.bob.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.bob).await);
    assert_eq!(sent_updates(&fx.bob, from).len(), 1, "no other is queued");

    let app = fx.bob.client.app.clone();
    let (label, account_id_hex, cursor) = (
        fx.bob.label.clone(),
        fx.bob.account_id_hex.clone(),
        fx.bob.cursor,
    );
    drop(fx.bob);
    let mut bob = Device::open(&app, &label, &account_id_hex, cursor).await;
    end_join_windows(&mut bob);
    bob.can_fetch().await;
    assert!(bob.client.has_pending_push_registration_work());
    assert!(!retry(&mut bob).await);
    assert_eq!(sent_updates(&bob, 0).len(), 1);
    let state = gossip_state(&bob, &group_hex);
    assert!(state.last_announced_at_ms.is_some());
    assert_eq!(state.joining_since_ms, None);
}

/// An announce left in the group's outbox counts once the outbox publishes
/// it: the join window closes, and the next announce owed is not held back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_announce_the_outbox_publishes_later_counts() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    finish_post_join_fetch(&fx.bob, &group);
    fx.bob.can_fetch().await;
    // Bob owes a repair reply to Alice's first announce, which named only her
    // own record; this test is about announces.
    *fx.bob.client.push_repairs = Default::default();
    end_join_windows(&mut fx.bob);

    let from = gossip_sent(&fx.bob);
    relay.fail_publishes_as_unavailable();
    assert!(!retry(&mut fx.bob).await);
    assert_eq!(
        sent_updates(&fx.bob, from).len(),
        1,
        "accepted into the outbox"
    );
    assert_eq!(gossip_state(&fx.bob, &group_hex).last_announced_at_ms, None);

    relay.allow_publishes();
    let published = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            fx.bob.client.retry_group_convergence(&group).await.unwrap();
            if gossip_state(&fx.bob, &group_hex)
                .last_announced_at_ms
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await;
    assert!(published.is_ok(), "the outbox publishes it");
    assert_eq!(gossip_state(&fx.bob, &group_hex).joining_since_ms, None);
    assert!(fx.bob.client.accepted_push_announces.is_empty());
    assert_eq!(sent_updates(&fx.bob, from).len(), 1, "and it is not resent");
    assert!(!fx.bob.client.has_pending_push_registration_work());

    fx.bob.client.push_announce_timing.interval = Duration::ZERO;
    fx.bob.client.send(&group, b"a week later").await.unwrap();
    assert!(!retry(&mut fx.bob).await);
    let sent = sent_updates(&fx.bob, from);
    assert_eq!(sent.len(), 2, "the periodic announce goes out");
    assert_eq!(have(&sent[1]), Some(held(&fx.bob, &group_hex)));
}

/// An announce the outbox drops is sent again without another group message:
/// the announce it was sent for stays owed until one is published, which
/// settles it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_announce_the_outbox_drops_is_sent_again() {
    let mut fx = Fixture::new().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let group_hex = fx.group_hex();
    fx.alice.client.push_announce_timing.interval = Duration::ZERO;
    fx.alice.client.send(&group, b"a week later").await.unwrap();
    let before = gossip_state(&fx.alice, &group_hex);
    assert!(
        before.announce_owed_at_ms.is_some(),
        "the periodic one is owed"
    );

    let from = gossip_sent(&fx.alice);
    relay.fail_publishes_as_unavailable();
    assert!(!retry(&mut fx.alice).await);
    assert_eq!(
        sent_updates(&fx.alice, from).len(),
        1,
        "accepted into the outbox"
    );
    assert!(!fx.alice.client.accepted_push_announces.is_empty());

    relay.allow_publishes();
    relay.reject_next_publish();
    let dropped = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let _ = fx.alice.client.retry_group_convergence(&group).await;
            if fx.alice.client.accepted_push_announces.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await;
    assert!(dropped.is_ok(), "the outbox drops it");
    let state = gossip_state(&fx.alice, &group_hex);
    assert_eq!(state.last_announced_at_ms, before.last_announced_at_ms);
    assert_eq!(state.announce_owed_at_ms, before.announce_owed_at_ms);

    assert!(fx.alice.client.has_pending_push_registration_work());
    assert!(!retry(&mut fx.alice).await);
    let sent = sent_updates(&fx.alice, from);
    assert_eq!(sent.len(), 2, "sent again");
    assert_eq!(have(&sent[1]), Some(held(&fx.alice, &group_hex)));
    let state = gossip_state(&fx.alice, &group_hex);
    assert!(state.last_announced_at_ms > before.last_announced_at_ms);
    assert_eq!(
        state.announce_owed_at_ms, None,
        "the published one settles it"
    );
    assert!(!fx.alice.client.has_pending_push_registration_work());
}

/// A change shared before the catch-up has run is still announced after a
/// restart: the announce is owed before the plain self-update goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_shared_before_the_catch_up_is_announced_after_a_restart() {
    let mut fx = Fixture::new().await;
    let group_hex = fx.group_hex();
    fx.alice.client.test_push_device_can_fetch = Some(false);
    fx.alice.client.advance_push_join_windows().await;
    tokio::time::sleep(Duration::from_millis(2)).await;
    fx.alice.register("alice-token-2", &fx.server);
    let from = gossip_sent(&fx.alice);
    assert_eq!(fx.alice.share().await.succeeded_groups, 1);
    let shared = sent_updates(&fx.alice, from);
    assert_eq!(shared.len(), 1);
    assert_eq!(have(&shared[0]), None, "a plain self-update");
    assert!(
        gossip_state(&fx.alice, &group_hex)
            .announce_owed_at_ms
            .is_some()
    );

    let app = fx.alice.client.app.clone();
    let (label, account_id_hex, cursor) = (
        fx.alice.label.clone(),
        fx.alice.account_id_hex.clone(),
        fx.alice.cursor,
    );
    drop(fx.alice);
    let mut alice = Device::open(&app, &label, &account_id_hex, cursor).await;
    assert!(!retry(&mut alice).await);
    assert!(
        sent_updates(&alice, 0).is_empty(),
        "nothing before the catch-up"
    );
    alice.can_fetch().await;
    assert!(alice.client.has_pending_push_registration_work());
    assert!(!retry(&mut alice).await);
    let sent = sent_updates(&alice, 0);
    assert_eq!(sent.len(), 1);
    assert_eq!(have(&sent[0]), Some(held(&alice, &group_hex)));
    assert_eq!(token_leaves(&sent[0]), vec![alice.leaf(&fx.group)]);
    assert_eq!(gossip_state(&alice, &group_hex).announce_owed_at_ms, None);
}

/// A change whose owed announce cannot be recorded is not shared at all: no
/// plain self-update goes out and the share stays pending, so once storage
/// recovers its retry shares the change in an announce.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_whose_announce_debt_cannot_be_recorded_waits_for_its_retry() {
    let mut fx = Fixture::new().await;
    let group_hex = fx.group_hex();
    let before = gossip_state(&fx.alice, &group_hex);
    tokio::time::sleep(Duration::from_millis(2)).await;
    fx.alice.register("alice-token-2", &fx.server);
    fx.alice.client.test_fail_push_announce_owed_write = true;
    let from = gossip_sent(&fx.alice);
    assert_eq!(fx.alice.share().await.succeeded_groups, 0);
    assert!(sent_updates(&fx.alice, from).is_empty(), "nothing is sent");
    assert_eq!(gossip_state(&fx.alice, &group_hex), before);
    assert!(
        fx.alice.client.has_pending_push_registration_work(),
        "the share stays pending"
    );
    assert!(retry(&mut fx.alice).await, "the retry still waits");
    assert!(sent_updates(&fx.alice, from).is_empty());

    fx.alice.client.test_fail_push_announce_owed_write = false;
    assert!(!retry(&mut fx.alice).await);
    let sent = sent_updates(&fx.alice, from);
    assert_eq!(sent.len(), 2);
    assert_eq!(have(&sent[0]), None, "the share itself is plain");
    assert_eq!(have(&sent[1]), Some(held(&fx.alice, &group_hex)));
    assert_eq!(token_leaves(&sent[1]), vec![fx.alice.leaf(&fx.group)]);
    let state = gossip_state(&fx.alice, &group_hex);
    assert!(state.last_announced_at_ms > before.last_announced_at_ms);
    assert_eq!(state.announce_owed_at_ms, None);
    assert!(!fx.alice.client.has_pending_push_registration_work());
}

/// mdk#2102: in groups larger than 10 members, join-window push announces must
/// spread deterministically past the 2-minute base window rather than firing in
/// a synchronized burst across all joiners at `join_window_counted_ms == 120_000`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_group_join_window_spreads_announces_past_base_window() {
    // The 10-member invite's Welcome (~130 KB with `0x8011` proofs) is over
    // the 128 KiB unknown-relay floor, so its ratchet tree goes on Blossom.
    let mut fx = Fixture::with_blossom().await;
    let relay = fx.relay.clone();
    let group = fx.group.clone();
    let app = fx.alice.client.app.clone();
    let home = app.account_home();

    let mut joiners = Vec::new();
    for index in 0..10 {
        joiners.push(Device::create(&home, &app, &format!("member-{index:02}")).await);
    }
    let invitees: Vec<&str> = joiners
        .iter()
        .map(|device| device.account_id_hex.as_str())
        .collect();
    fx.alice
        .client
        .invite_members(&group, &invitees)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");

    // 12-member group (alice + bob + 10 joiners).
    let base_ms = i64::try_from(PushAnnounceTiming::default().join_window.as_millis()).unwrap();
    let mut due_at_base = 0usize;
    for joiner in &mut joiners {
        joiner.join(&relay, &group).await;
        finish_post_join_fetch(joiner, &group);
        joiner.can_fetch().await;
        app.count_push_join_window_time(&joiner.label, base_ms)
            .unwrap();
        if joiner.client.has_due_push_announce() {
            due_at_base += 1;
        }
    }
    assert!(
        due_at_base < joiners.len(),
        "expected deterministic large-group spread to hold back joiners past the 120 s base window, but {due_at_base}/{} were due simultaneously",
        joiners.len()
    );

    // Advancing past the maximum spread for 12 members (12 * 3 s = 36 s) makes every joiner due.
    for joiner in &mut joiners {
        app.count_push_join_window_time(&joiner.label, 36_000)
            .unwrap();
        assert!(
            joiner.client.has_due_push_announce(),
            "joiner {} must become due once the group-size spread completes",
            joiner.label
        );
    }
}

/// Even small groups (<= 10 members) apply a randomized post-join jitter window
/// past the 120 s base window so kind:447 announces do not echo at exact T.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn small_group_join_window_applies_randomized_jitter_past_base_window() {
    let mut fx = Fixture::new().await;
    finish_post_join_fetch(&fx.bob, &fx.group);
    fx.bob.can_fetch().await;

    let base_ms = i64::try_from(PushAnnounceTiming::default().join_window.as_millis()).unwrap();
    fx.bob
        .client
        .app
        .count_push_join_window_time(&fx.bob.label, base_ms)
        .unwrap();
    assert!(
        !fx.bob.client.has_due_push_announce(),
        "small-group joiner must not announce at exact 120 s base window"
    );

    // Within the 30 s small-group jitter ceiling (1 s..=30 s), the announce comes due.
    fx.bob
        .client
        .app
        .count_push_join_window_time(&fx.bob.label, 30_000)
        .unwrap();
    assert!(
        fx.bob.client.has_due_push_announce(),
        "small-group joiner must become due once the 30 s jitter ceiling passes"
    );
}

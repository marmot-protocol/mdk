//! Steady-state coverage for the epoch-gap backfill seam in `next_event`.
//!
//! When a *live* delivery arms the epoch-gap backfill — a run of undecryptable
//! traffic at a stalled epoch crossing `EPOCH_STALL_BACKFILL_THRESHOLD` — the
//! arming produces no visible `SyncSummary` content (an undecryptable kind-445
//! yields `IngestOutcome::TransportDeferred`, no `MarmotAppEvent`). `next_event` must still
//! RETURN so the worker's post-`next_event`
//! recovery seam (`refresh_recovery_at_seam`, `runtime/account_worker.rs`) runs. If the
//! empty-summary guard does not also check `epoch_backfill_pending`, the call
//! instead `continue`s and blocks on the next `receive()` — for a permanently
//! stalled group that next visible event may never arrive, so the armed backfill
//! is never acted on: a liveness gap.
//!
//! This drives `AppClient::next_event` directly (the worker's exact call, at
//! `account_worker.rs`) rather than through the full runtime. The observable is
//! "did `next_event` return with an empty summary". That is weaker than the
//! guard it was written for: the convergence a retained undecryptable row
//! schedules also makes `next_event` return, so this test does not isolate the
//! `epoch_backfill_pending` branch, and it does not prove the burst armed the
//! backfill.

#![expect(
    clippy::disallowed_methods,
    reason = "the fixture dials local relays directly; the proxy policy is crate-private"
)]

use std::time::{Duration, Instant};

use crate::{invite_bob, open_store, publish_bob_key_package, test_unix_now_seconds};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use marmot_account::AccountHome;
use nostr_sdk::local_relay::LocalRelay;
use nostr_sdk::prelude::{
    Client as NostrSdkClient, EventBuilder, FinalizeEvent, Keys, Kind, Tag,
    Timestamp as NostrTimestamp,
};
use tokio::time::{sleep, timeout};
use transport_nostr_adapter::{NostrRelayClient, NostrSdkRelayClient};
use transport_nostr_peeler::{NOSTR_GROUP_CONTENT_MIN_LEN, NostrTransportEvent};

/// Mirrors `marmot_app::client::history_recovery::epoch_stall::EPOCH_STALL_BACKFILL_THRESHOLD`
/// (crate-private, hence mirrored): the number of distinct undecryptable
/// messages a group must accumulate at one stalled epoch before the runtime
/// arms a full-history epoch-gap backfill.
pub(super) const BACKFILL_THRESHOLD: usize = 8;

/// How long the `next_event` call is allowed to run before the test gives up;
/// a call that blocks on the next `receive()` fails here.
const NEXT_EVENT_DEADLINE: Duration = Duration::from_secs(10);

/// Deadline for bob's welcome to arrive and the group to become live.
const JOIN_DEADLINE: Duration = Duration::from_secs(10);

async fn mock_relay() -> (LocalRelay, String) {
    let relay = crate::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    (relay, url)
}

pub(super) async fn join_bob(
    app_bob: &marmot_app::MarmotApp,
    group_id: &cgka_traits::GroupId,
) -> (marmot_app::AppClient, String) {
    let group_id_hex = hex::encode(group_id.as_slice());
    // bob joins by draining the welcome; poll `sync` until the group is live so
    // its route is subscribed and later garbage is delivered on it.
    let mut bob = app_bob.client("bob").await.unwrap();
    let deadline = Instant::now() + JOIN_DEADLINE;
    loop {
        bob.sync().await.unwrap();
        if app_bob.group("bob", &group_id_hex).unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "bob did not join the group within the deadline",
        );
        sleep(Duration::from_millis(50)).await;
    }

    let nostr_group_id_hex = app_bob
        .group("bob", &group_id_hex)
        .unwrap()
        .expect("bob's group projection")
        .nostr_routing
        .nostr_group_id_hex;
    (bob, nostr_group_id_hex)
}

/// Publish an envelope-shaped undecryptable kind-445 probe with a fresh
/// ephemeral key and a caller-chosen `created_at`, h-tagged to
/// `nostr_group_id_hex`. Real kind-445 senders are
/// always a fresh per-event key, and a zero-nonce marker body peels to a clean
/// `PeelerError::DecryptFailed`, the `IngestOutcome::TransportDeferred` shape
/// the epoch-stall detector counts.
pub(super) async fn publish_burst(
    relay_url: &str,
    nostr_group_id_hex: &str,
    created_at: u64,
    prefix: &str,
    count: usize,
) {
    for index in 0..count {
        let mut envelope = vec![0u8; 12];
        envelope.extend_from_slice(format!("{prefix}-{index}").as_bytes());
        assert!(envelope.len() >= NOSTR_GROUP_CONTENT_MIN_LEN);
        publish_probe(
            relay_url,
            nostr_group_id_hex,
            created_at,
            &envelope,
            "publish garbage kind-445 test event",
        )
        .await;
    }
}

pub(super) async fn publish_probe(
    relay_url: &str,
    nostr_group_id_hex: &str,
    created_at: u64,
    envelope: &[u8],
    expected: &str,
) {
    let ephemeral = Keys::generate();
    let signed = EventBuilder::new(Kind::MlsGroupMessage, BASE64_STANDARD.encode(envelope))
        .tags([Tag::custom("h", [nostr_group_id_hex.to_owned()])])
        .custom_created_at(NostrTimestamp::from_secs(created_at))
        .finalize(&ephemeral)
        .expect("sign ephemeral kind-445 test event");
    let transport_event =
        NostrTransportEvent::from_nostr_event(&signed).expect("dto from signed event");
    let relay_client = NostrSdkRelayClient::new(NostrSdkClient::builder().build());
    relay_client
        .publish_event(
            &[cgka_traits::TransportEndpoint(relay_url.to_owned())],
            &transport_event,
            1,
        )
        .await
        .expect(expected);
}

/// A burst of undecryptable live traffic that yields no visible summary
/// content still makes `next_event` return, so the worker reaches its recovery
/// seam (`refresh_recovery_at_seam`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn next_event_returns_after_an_undecryptable_live_burst() {
    storage_sqlite::relax_storage_for_test_process();
    let (_relay, url) = mock_relay().await;

    // --- bob: the stalled account whose `next_event` seam we pin ---
    let dir_bob = tempfile::tempdir().unwrap();
    let home_bob = AccountHome::open(dir_bob.path());
    home_bob.create_account("bob").unwrap();
    let bob_id = home_bob.account("bob").unwrap().account_id_hex;
    let app_bob = open_store(&dir_bob, &url);
    publish_bob_key_package(&app_bob).await;

    // --- alice: separate store, only creates the group so bob has a live
    // group subscription to receive undecryptable traffic on ---
    let dir_alice = tempfile::tempdir().unwrap();
    let home_alice = AccountHome::open(dir_alice.path());
    home_alice.create_account("alice").unwrap();
    let app_alice = open_store(&dir_alice, &url);
    let mut alice_client = app_alice.client("alice").await.unwrap();
    let group_id = invite_bob(
        &mut alice_client,
        "epoch-gap backfill next_event seam",
        &bob_id,
    )
    .await;
    let (mut bob, nostr_group_id_hex) = join_bob(&app_bob, &group_id).await;

    // Arm the detector with exactly `BACKFILL_THRESHOLD` distinct undecryptable
    // messages at bob's live epoch. Present-dated so they clear any since floor
    // and reach bob's live subscription; distinct markers make distinct event
    // ids, hence distinct undecryptables at the one stalled epoch. None produces
    // a visible `MarmotAppEvent`, so the summary stays empty across all of
    // them. The convergence a retained row schedules can also force the
    // return, so this pins the empty summary, not the arm itself. Stamped past the
    // clock-skew margin after bob's Welcome: traffic within it may be the
    // group's pre-Welcome history, which is not stall evidence.
    let created_at = test_unix_now_seconds() + cgka_traits::group::PRE_WELCOME_CLOCK_SKEW_SECS;
    publish_burst(
        &url,
        &nostr_group_id_hex,
        created_at,
        "backfill-seam-probe:arm",
        BACKFILL_THRESHOLD,
    )
    .await;

    // The threshold-crossing delivery arms the backfill with an empty summary,
    // and the convergence a retained row schedules can force the same return,
    // so this observes only that `next_event` returns rather than blocking on
    // the next `receive()`.
    let summary = timeout(NEXT_EVENT_DEADLINE, bob.next_event())
        .await
        .expect("next_event must return after the undecryptable burst")
        .expect("next_event should not error");

    // The undecryptable probes carry no visible content, so an empty summary is
    // the expected and harmless payload the worker forwards to
    // `publish_app_runtime_summary`.
    assert!(
        summary.joined_groups.is_empty()
            && summary.messages.is_empty()
            && summary.events.is_empty(),
        "the arming deliveries are undecryptable and must not surface visible \
         summary content",
    );
}

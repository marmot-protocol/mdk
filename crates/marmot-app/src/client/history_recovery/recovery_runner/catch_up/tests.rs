//! End-to-end `MarmotAppRuntime::catch_up_group` integration tests (mdk#2283):
//!
//! 1. A group change refused with `GroupCatchingUp` catches up from the relay
//!    via `runtime.catch_up_group(...)`, and re-invoking the normal group
//!    change succeeds cleanly without `acknowledge_group_catching_up`.
//! 2. `NotBehind` returns immediately when no epoch gap gates the group, and
//!    runtime shutdown cancels an in-flight `catch_up_group` promptly.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::future::BoxFuture;
use nostr::prelude::{EventId, Kind};
use nostr_sdk::local_relay::{QueryPolicy, QueryPolicyResult};
use nostr_sdk::prelude::Filter;
use storage_sqlite::{RecoveryEpochGapScope, StoredEpochBackfillIntent};

use crate::{AppError, GroupCatchUpOutcome, MarmotApp, MarmotAppConfig, unix_now_seconds};

/// Keeps live group subscriptions from replaying Alice's already-published
/// commit during startup, so only the targeted historical sweep inside
/// `catch_up_group` can fetch it.
#[derive(Clone, Debug, Default)]
struct HideLiveGroupEvents {
    hide_live: Arc<AtomicBool>,
}

impl QueryPolicy for HideLiveGroupEvents {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a std::net::SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        let is_live_group_req = query.until.is_none()
            && query
                .kinds
                .as_ref()
                .is_some_and(|kinds| kinds.contains(&Kind::Custom(445)));
        if self.hide_live.load(Ordering::SeqCst) && is_live_group_req {
            query.ids = Some([EventId::from_byte_array([0u8; 32])].into_iter().collect());
        }
        Box::pin(async { QueryPolicyResult::Accept })
    }
}

#[derive(Clone, Debug, Default)]
struct HoldGroupSweeps {
    hide_live: Arc<AtomicBool>,
    hold: Arc<AtomicBool>,
    reached: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl QueryPolicy for HoldGroupSweeps {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a std::net::SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        Box::pin(async move {
            let is_live_group_req = query.until.is_none()
                && query
                    .kinds
                    .as_ref()
                    .is_some_and(|kinds| kinds.contains(&Kind::Custom(445)));
            if self.hide_live.load(Ordering::SeqCst) && is_live_group_req {
                query.ids = Some([EventId::from_byte_array([0u8; 32])].into_iter().collect());
                return QueryPolicyResult::Accept;
            }
            if !self.hold.load(Ordering::SeqCst) || query.until.is_none() || query.ids.is_some() {
                return QueryPolicyResult::Accept;
            }
            let released = self.release.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            self.reached.notify_one();
            released.await;
            QueryPolicyResult::Accept
        })
    }
}

/// Full `MarmotAppRuntime::catch_up_group` journey: Bob is stalled at an older
/// epoch with an active epoch gap in long backoff, his group rename is refused
/// with `GroupCatchingUp`, calling `catch_up_group` fetches Alice's commit from
/// the relay and advances Bob's epoch, and re-invoking `update_group_profile`
/// succeeds without calling `acknowledge_group_catching_up`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_catch_up_group_unblocks_group_change_without_acknowledgement() {
    let hide_live = HideLiveGroupEvents::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(hide_live.clone())
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let alice_home = crate::AccountHome::open(alice_dir.path());
    let bob_home = crate::AccountHome::open(bob_dir.path());
    let alice_acc = alice_home.create_account("alice").unwrap();
    let bob_acc = bob_home.create_account("bob").unwrap();

    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let alice_app = MarmotApp::with_relay_and_config(alice_dir.path(), &relay_url, config.clone());
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), &relay_url, config)
        .with_unvouched_relay_replies_for_test();

    // Publish Bob's KeyPackage so Alice can invite him, create the group with
    // both as admins, and have Bob join at epoch 1.
    let mut bob_direct = bob_app.client(&bob_acc.label).await.unwrap();
    bob_direct.publish_key_package().await.unwrap();
    let mut alice_direct = alice_app.client(&alice_acc.label).await.unwrap();
    alice_direct.publish_key_package().await.unwrap();
    let group_id = alice_direct
        .create_group_with_options(
            "initial",
            &[bob_acc.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                initial_admins: vec![bob_acc.account_id_hex.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("group created");

    // Wait for Bob to receive and accept the Welcome.
    let joined = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let _ = bob_direct.sync().await;
            if bob_direct.runtime.group_record(&group_id).is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(joined.is_ok(), "Bob joins the group");
    let _ = bob_direct.accept_group_invite(&group_id);

    let bob_route = bob_direct
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group_id.as_slice()))
        .expect("Bob has group route")
        .route;
    let bob_epoch_before = bob_direct.runtime.group_record(&group_id).unwrap().epoch.0;

    // Drop Bob's direct client before Alice commits so Bob misses Alice's
    // commit over live subscriptions.
    drop(bob_direct);

    // Alice makes a group change (advancing the group on the relay).
    alice_direct
        .update_group_profile(&group_id, Some("alice-renamed"), Some(""))
        .await
        .unwrap();
    drop(alice_direct);

    // Seed an unresolved epoch gap for Bob at `bob_epoch_before` and put it in
    // long backoff (`next_retry_at_seconds = now + 3600`) so background
    // recovery will NOT fetch it on its own.
    let now = unix_now_seconds();
    let bob_storage = bob_app
        .account_storage(&bob_acc.label)
        .unwrap()
        .app_storage();
    bob_storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch: bob_epoch_before,
        }])
        .unwrap();
    let gap = bob_storage
        .recovery_epoch_gap(group_id.as_slice())
        .unwrap()
        .expect("epoch gap armed");
    bob_storage
        .begin_recovery_epoch_gap_retry_scoped(
            gap.ticket,
            &[RecoveryEpochGapScope {
                route: &bob_route,
                since_seconds: now.saturating_sub(600),
                relays: std::slice::from_ref(&relay_url),
            }],
            now.saturating_sub(10),
        )
        .unwrap();
    bob_storage
        .finish_recovery_epoch_gap_retry(gap.ticket, 1, now.saturating_sub(10), 3_600, false)
        .unwrap();
    // Mark the route covered so only `catch_up_group` bypassing the epoch-gap
    // backoff reopens and fetches Alice's commit.
    bob_storage
        .record_recovery_coverage(
            &[storage_sqlite::RecoveryCoverageSlice {
                route: &bob_route,
                relay: &relay_url,
                since_seconds: now.saturating_sub(3_600),
                until_seconds: now + 60,
                proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
            }],
            now,
        )
        .unwrap();

    // Prevent Bob's live subscription from replaying Alice's commit on startup;
    // historical recovery sweeps (`query.until.is_some()`) remain open, so only
    // `catch_up_group` bypassing the 3600s epoch-gap backoff can fetch it.
    hide_live.hide_live.store(true, Ordering::SeqCst);

    // Open Bob's managed runtime and wait for startup to settle.
    let bob_runtime = bob_app.runtime();
    bob_runtime.start().await.unwrap();
    crate::worker_fences::worker_startup_finished(&bob_runtime, &bob_acc.label)
        .await
        .unwrap();

    // 1. Bob's normal group change is refused with GroupCatchingUp.
    let refused = bob_runtime
        .update_group_profile(
            &bob_acc.label,
            &group_id,
            Some("bob-renamed".to_owned()),
            Some(String::new()),
        )
        .await;
    assert!(
        matches!(refused, Err(AppError::GroupCatchingUp(_))),
        "expected GroupCatchingUp before catch-up, got {refused:?}"
    );

    // 2. Bounded single-group catch-up bypasses the backoff, fetches Alice's
    //    commit, drains it, advances Bob's epoch, and returns CaughtUp.
    let outcome = bob_runtime
        .catch_up_group(&bob_acc.label, &group_id, Some(Duration::from_secs(10)))
        .await
        .unwrap();
    assert_eq!(outcome, GroupCatchUpOutcome::CaughtUp);

    // 3. Re-invoking the normal group change succeeds WITHOUT calling
    //    acknowledge_group_catching_up.
    bob_runtime
        .update_group_profile(
            &bob_acc.label,
            &group_id,
            Some("bob-renamed".to_owned()),
            Some(String::new()),
        )
        .await
        .expect("group change succeeds after catch_up_group without fork-risk ack");
    let group = bob_app
        .group(&bob_acc.label, &hex::encode(group_id.as_slice()))
        .unwrap()
        .expect("Bob group record");
    assert_eq!(group.profile.name, "bob-renamed");

    // 4. Calling catch_up_group again when no longer behind returns NotBehind.
    let second = bob_runtime
        .catch_up_group(&bob_acc.label, &group_id, Some(Duration::from_secs(5)))
        .await
        .unwrap();
    assert_eq!(second, GroupCatchUpOutcome::NotBehind);

    bob_runtime.shutdown().await;
    relay.shutdown();
}

/// Calling `catch_up_group` on a healthy group returns `NotBehind`, and
/// runtime shutdown cancels an in-flight `catch_up_group` cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_catch_up_group_returns_not_behind_and_cancels_on_shutdown() {
    let sweeps = HoldGroupSweeps::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(sweeps.clone())
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let dir = tempfile::tempdir().unwrap();
    let acc = crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        &relay_url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
    .with_unvouched_relay_replies_for_test();

    let runtime = app.runtime();
    runtime.start().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, &acc.label)
        .await
        .unwrap();

    let group_id = runtime
        .create_group(&acc.label, "shutdown-test", &[], None)
        .await
        .unwrap()
        .operation
        .expect("group created");

    // Healthy group -> NotBehind immediately.
    assert_eq!(
        runtime
            .catch_up_group(&acc.label, &group_id, Some(Duration::from_secs(5)))
            .await
            .unwrap(),
        GroupCatchUpOutcome::NotBehind
    );

    // Arm an epoch gap in backoff so catch_up_group starts a held sweep on the relay.
    let now = unix_now_seconds();
    let storage = app.account_storage(&acc.label).unwrap().app_storage();
    storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch: 10,
        }])
        .unwrap();
    let gap = storage
        .recovery_epoch_gap(group_id.as_slice())
        .unwrap()
        .unwrap();
    let route_bytes: [u8; 32] = hex::decode(
        app.group(&acc.label, &hex::encode(group_id.as_slice()))
            .unwrap()
            .expect("group record")
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap()
    .try_into()
    .unwrap();
    let route = storage_sqlite::TransportReconciliationRoute::Group(route_bytes);
    storage
        .begin_recovery_epoch_gap_retry_scoped(
            gap.ticket,
            &[RecoveryEpochGapScope {
                route: &route,
                since_seconds: now.saturating_sub(600),
                relays: std::slice::from_ref(&relay_url),
            }],
            now.saturating_sub(10),
        )
        .unwrap();
    storage
        .finish_recovery_epoch_gap_retry(gap.ticket, 1, now.saturating_sub(10), 3_600, false)
        .unwrap();

    sweeps.hold.store(true, Ordering::SeqCst);
    let runtime_for_call = runtime.clone();
    let label = acc.label.clone();
    let gid = group_id.clone();
    let call = tokio::spawn(async move {
        runtime_for_call
            .catch_up_group(&label, &gid, Some(Duration::from_secs(30)))
            .await
    });

    // Wait until the catch-up sweep reaches the relay, then trigger shutdown.
    tokio::time::timeout(Duration::from_secs(10), sweeps.reached.notified())
        .await
        .expect("catch-up sweep reaches relay");
    runtime.shutdown().await;
    sweeps.release.notify_waiters();

    let result = tokio::time::timeout(Duration::from_secs(10), call)
        .await
        .expect("catch_up_group exits promptly on shutdown")
        .unwrap();
    assert!(
        matches!(
            result,
            Ok(GroupCatchUpOutcome::Cancelled)
                | Err(AppError::RuntimeStopping | AppError::TransportClosed)
        ),
        "expected Cancelled, RuntimeStopping, or TransportClosed on shutdown, got {result:?}"
    );
    // Calling catch_up_group after shutdown has begun must also return
    // `Ok(GroupCatchUpOutcome::Cancelled)` rather than `Err(RuntimeStopping)`.
    let after_shutdown = runtime
        .catch_up_group(&acc.label, &group_id, Some(Duration::from_secs(5)))
        .await
        .expect("catch_up_group during/after shutdown returns Cancelled");
    assert_eq!(after_shutdown, GroupCatchUpOutcome::Cancelled);
    relay.shutdown();
}

#[test]
fn clamp_group_catch_up_budget_enforces_default_floor_and_ceiling() {
    assert_eq!(
        crate::clamp_group_catch_up_budget(None),
        crate::DEFAULT_GROUP_CATCH_UP_BUDGET
    );
    assert_eq!(
        crate::clamp_group_catch_up_budget(Some(Duration::ZERO)),
        crate::MIN_GROUP_CATCH_UP_BUDGET
    );
    assert_eq!(
        crate::clamp_group_catch_up_budget(Some(Duration::from_millis(500))),
        Duration::from_millis(500)
    );
    assert_eq!(
        crate::clamp_group_catch_up_budget(Some(Duration::from_secs(60))),
        crate::MAX_GROUP_CATCH_UP_BUDGET
    );
}

/// Regression for #2283 review: `MarmotAppRuntime::catch_up_group` must start
/// its budget at API entry so a request queued behind a deliberately held
/// worker times out promptly at its own budget instead of waiting up to
/// `APP_WAIT` (120 s) and then receiving a fresh budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_catch_up_group_bounds_queue_wait_from_api_entry() {
    let sweeps = HoldGroupSweeps::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(sweeps.clone())
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let dir = tempfile::tempdir().unwrap();
    let acc = crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        &relay_url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
    .with_unvouched_relay_replies_for_test();

    let runtime = app.runtime();
    runtime.start().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, &acc.label)
        .await
        .unwrap();

    let group_id = runtime
        .create_group(&acc.label, "queue-budget-test", &[], None)
        .await
        .unwrap()
        .operation
        .expect("group created");

    // Arm an epoch gap so the first `catch_up_group` holds the worker inside a
    // relay sweep while a second caller queues behind it.
    let now = unix_now_seconds();
    let storage = app.account_storage(&acc.label).unwrap().app_storage();
    storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch: 10,
        }])
        .unwrap();
    let gap = storage
        .recovery_epoch_gap(group_id.as_slice())
        .unwrap()
        .unwrap();
    let route_bytes: [u8; 32] = hex::decode(
        app.group(&acc.label, &hex::encode(group_id.as_slice()))
            .unwrap()
            .expect("group record")
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap()
    .try_into()
    .unwrap();
    let route = storage_sqlite::TransportReconciliationRoute::Group(route_bytes);
    storage
        .begin_recovery_epoch_gap_retry_scoped(
            gap.ticket,
            &[RecoveryEpochGapScope {
                route: &route,
                since_seconds: now.saturating_sub(600),
                relays: std::slice::from_ref(&relay_url),
            }],
            now.saturating_sub(10),
        )
        .unwrap();
    storage
        .finish_recovery_epoch_gap_retry(gap.ticket, 1, now.saturating_sub(10), 3_600, false)
        .unwrap();

    sweeps.hold.store(true, Ordering::SeqCst);
    let first_runtime = runtime.clone();
    let first_label = acc.label.clone();
    let first_gid = group_id.clone();
    let first_call = tokio::spawn(async move {
        first_runtime
            .catch_up_group(&first_label, &first_gid, Some(Duration::from_secs(30)))
            .await
    });

    tokio::time::timeout(Duration::from_secs(10), sweeps.reached.notified())
        .await
        .expect("first catch-up holds the worker on the relay sweep");

    // Issue a second catch_up_group with a short 10 ms budget while the worker
    // is held by the first call: it must return `TimedOut` promptly from API
    // entry without extending the caller's deadline or waiting for the first
    // call to finish.
    let started = tokio::time::Instant::now();
    let queued_outcome = runtime
        .catch_up_group(&acc.label, &group_id, Some(Duration::from_millis(10)))
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(queued_outcome, GroupCatchUpOutcome::TimedOut);
    assert!(
        elapsed >= Duration::from_millis(8) && elapsed < Duration::from_millis(200),
        "queued catch_up_group must honor exact API-entry budget without response-grace overrun, elapsed={elapsed:?}"
    );

    // Release the first sweep; the worker finishes it and discards the already-
    // timed-out queued command cleanly without running a second sweep.
    sweeps.hold.store(false, Ordering::SeqCst);
    sweeps.release.notify_waiters();
    let first_outcome = tokio::time::timeout(Duration::from_secs(10), first_call)
        .await
        .expect("first catch-up finishes after release")
        .unwrap()
        .unwrap();
    assert_eq!(first_outcome, GroupCatchUpOutcome::StillBehind);

    runtime.shutdown().await;
    relay.shutdown();
}

/// Regression for #2283: in a two-relay group where Relay A holds the missing
/// real Commit and Relay B is in active durable cooldown (off the ordinary
/// admission frontier) while still hanging on catch-up sweeps, sibling-fairness
/// sub-bounding must let Relay A run, admit, and converge its Commit within the
/// 5 s budget instead of letting unresponsive Relay B burn the entire budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_catch_up_group_two_relays_settles_healthy_commit_when_second_relay_hangs() {
    let hide_live_a = HideLiveGroupEvents::default();
    let relay_a = crate::tests::limited_relay::app_relay_builder()
        .query_policy(hide_live_a.clone())
        .build();
    relay_a.run().await.unwrap();
    let relay_a_url = relay_a.url().await.to_string();

    let sweeps_b = HoldGroupSweeps::default();
    let relay_b = crate::tests::limited_relay::app_relay_builder()
        .query_policy(sweeps_b.clone())
        .build();
    relay_b.run().await.unwrap();
    let relay_b_url = relay_b.url().await.to_string();

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let alice_acc = crate::AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob_acc = crate::AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();

    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let alice_app =
        MarmotApp::with_relay_and_config(alice_dir.path(), &relay_a_url, config.clone());
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), &relay_a_url, config)
        .with_unvouched_relay_replies_for_test();

    let mut bob_direct = bob_app.client(&bob_acc.label).await.unwrap();
    bob_direct.publish_key_package().await.unwrap();
    let mut alice_direct = alice_app.client(&alice_acc.label).await.unwrap();
    alice_direct.publish_key_package().await.unwrap();
    let group_id = alice_direct
        .create_group_with_options(
            "two-relay",
            &[bob_acc.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                initial_admins: vec![bob_acc.account_id_hex.clone()],
                relays: Some(vec![relay_a_url.clone(), relay_b_url.clone()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("group created");

    let joined = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let _ = bob_direct.sync().await;
            if bob_direct.runtime.group_record(&group_id).is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(joined.is_ok(), "Bob joins the two-relay group");
    let _ = bob_direct.accept_group_invite(&group_id);

    let bob_route = bob_direct
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group_id.as_slice()))
        .expect("Bob has group route")
        .route;
    let bob_epoch_before = bob_direct.runtime.group_record(&group_id).unwrap().epoch.0;
    drop(bob_direct);

    // Alice publishes a real commit to both relays; then we hold all sweeps on
    // Relay B while keeping Relay A's historical sweep open.
    alice_direct
        .update_group_profile(&group_id, Some("alice-two-relay"), Some(""))
        .await
        .unwrap();
    drop(alice_direct);

    let now = unix_now_seconds();
    let bob_storage = bob_app
        .account_storage(&bob_acc.label)
        .unwrap()
        .app_storage();
    bob_storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch: bob_epoch_before,
        }])
        .unwrap();
    let gap = bob_storage
        .recovery_epoch_gap(group_id.as_slice())
        .unwrap()
        .expect("epoch gap armed");
    let both_relays = vec![relay_a_url.clone(), relay_b_url.clone()];
    bob_storage
        .begin_recovery_epoch_gap_retry_scoped(
            gap.ticket,
            &[RecoveryEpochGapScope {
                route: &bob_route,
                since_seconds: now.saturating_sub(600),
                relays: &both_relays,
            }],
            now.saturating_sub(10),
        )
        .unwrap();
    bob_storage
        .finish_recovery_epoch_gap_retry(gap.ticket, 1, now.saturating_sub(10), 3_600, false)
        .unwrap();
    for relay_url in [&relay_a_url, &relay_b_url] {
        bob_storage
            .record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: &bob_route,
                    relay: relay_url,
                    since_seconds: now.saturating_sub(3_600),
                    until_seconds: now + 60,
                    proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
                }],
                now,
            )
            .unwrap();
    }

    // Put Relay B into active durable cooldown (genuinely off the admission
    // frontier) while hanging on historical sweeps, so Relay A's real Commit
    // admits under the ordinary frontier and settles via `NeedsSettle` BEFORE
    // catch-up ever waits on hung Relay B.
    let unit_policy = super::super::RecoveryRunnerPolicy::default().unit;
    for step in 0..unit_policy.cooldown_after_unreachable {
        let at = now.saturating_sub(20) + u64::from(step);
        bob_storage
            .begin_recovery_unit_attempt(&bob_route, &relay_b_url, None, at)
            .unwrap();
        bob_storage
            .settle_recovery_unit(
                &bob_route,
                &relay_b_url,
                storage_sqlite::RecoveryUnitOutcome::Unreachable,
                &unit_policy,
                at,
            )
            .unwrap();
    }

    hide_live_a.hide_live.store(true, Ordering::SeqCst);
    sweeps_b.hide_live.store(true, Ordering::SeqCst);
    sweeps_b.hold.store(true, Ordering::SeqCst);

    let bob_runtime = bob_app.runtime();
    bob_runtime.start().await.unwrap();
    crate::worker_fences::worker_startup_finished(&bob_runtime, &bob_acc.label)
        .await
        .unwrap();

    // Even with Relay B hanging on historical sweeps, Relay A delivers Alice's
    // real Commit and `catch_up_group` must admit and converge it within the
    // 5-second budget instead of timing out on Relay B.
    let outcome = bob_runtime
        .catch_up_group(&bob_acc.label, &group_id, Some(Duration::from_secs(5)))
        .await
        .unwrap();
    assert_eq!(
        outcome,
        GroupCatchUpOutcome::CaughtUp,
        "healthy Relay A commit must settle within budget even while Relay B hangs"
    );

    sweeps_b.hold.store(false, Ordering::SeqCst);
    sweeps_b.release.notify_waiters();

    bob_runtime
        .update_group_profile(
            &bob_acc.label,
            &group_id,
            Some("bob-after-two-relay-catch-up".to_owned()),
            Some(String::new()),
        )
        .await
        .expect("group change succeeds after two-relay catch_up_group");

    bob_runtime.shutdown().await;
    relay_a.shutdown();
    relay_b.shutdown();
}

/// Regression for #2283 review: running `MarmotAppRuntime::catch_up_group` on
/// `target_group` through the production `AccountRunnerHost` must run only
/// target-group housekeeping (`scoped_debt_turn`), leaving an unrelated group's
/// pending recovery obligation untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_catch_up_group_leaves_unrelated_group_recovery_obligation_untouched() {
    let relay = crate::tests::limited_relay::app_relay_builder().build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let dir = tempfile::tempdir().unwrap();
    let acc = crate::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        &relay_url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
    .with_unvouched_relay_replies_for_test();

    let runtime = app.runtime();
    runtime.start().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, &acc.label)
        .await
        .unwrap();

    let target_group = runtime
        .create_group(&acc.label, "target", &[], None)
        .await
        .unwrap()
        .operation
        .expect("target group");
    let unrelated_group = runtime
        .create_group(&acc.label, "unrelated", &[], None)
        .await
        .unwrap()
        .operation
        .expect("unrelated group");

    // Pause background maintenance before anything is armed, so that only
    // `catch_up_group`'s own debt turns execute on `AccountRunnerHost`: a
    // background turn would retire the terminal group's row first.
    runtime.pause_maintenance(&acc.label).await.unwrap();

    // Make `unrelated_group` terminal (disbanded) and arm an epoch-gap intent
    // on it: global `prepare_debt_housekeeping` (`queue_epoch_gap_handoffs`)
    // would retire `unrelated_group`'s recovery row if `catch_up_group` ran
    // account-wide housekeeping.
    runtime
        .disband_group(&acc.label, &unrelated_group)
        .await
        .unwrap();
    let now = unix_now_seconds();
    let storage = app.account_storage(&acc.label).unwrap().app_storage();
    storage
        .arm_epoch_backfill_intents(&[
            StoredEpochBackfillIntent {
                group_id_hex: hex::encode(target_group.as_slice()),
                stalled_epoch: 10,
            },
            StoredEpochBackfillIntent {
                group_id_hex: hex::encode(unrelated_group.as_slice()),
                stalled_epoch: 0,
            },
        ])
        .unwrap();
    let target_gap = storage
        .recovery_epoch_gap(target_group.as_slice())
        .unwrap()
        .unwrap();
    let target_route_bytes: [u8; 32] = hex::decode(
        app.group(&acc.label, &hex::encode(target_group.as_slice()))
            .unwrap()
            .expect("target group record")
            .nostr_routing
            .nostr_group_id_hex,
    )
    .unwrap()
    .try_into()
    .unwrap();
    let target_route = storage_sqlite::TransportReconciliationRoute::Group(target_route_bytes);
    storage
        .begin_recovery_epoch_gap_retry_scoped(
            target_gap.ticket,
            &[RecoveryEpochGapScope {
                route: &target_route,
                since_seconds: now.saturating_sub(600),
                relays: std::slice::from_ref(&relay_url),
            }],
            now.saturating_sub(10),
        )
        .unwrap();
    storage
        .finish_recovery_epoch_gap_retry(target_gap.ticket, 1, now.saturating_sub(10), 3_600, false)
        .unwrap();

    let outcome = runtime
        .catch_up_group(&acc.label, &target_group, Some(Duration::from_secs(5)))
        .await
        .unwrap();
    assert_eq!(outcome, GroupCatchUpOutcome::StillBehind);

    assert!(
        storage
            .recovery_epoch_gap(unrelated_group.as_slice())
            .unwrap()
            .is_some(),
        "scoped catch_up_group debt turns must NOT run global housekeeping to retire unrelated group recovery rows"
    );

    runtime.shutdown().await;
    relay.shutdown();
}

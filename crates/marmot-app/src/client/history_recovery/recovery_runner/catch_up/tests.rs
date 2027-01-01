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
    history_queries: Arc<std::sync::atomic::AtomicUsize>,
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
            self.history_queries.fetch_add(1, Ordering::SeqCst);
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
    let hide_live = HideLiveGroupEvents::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(hide_live.clone())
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

/// Regression for #5128 item 3: targeted `catch_up_group` (pre-runner refresh,
/// staged event admission/flush, and scoped convergence effect observation on
/// both success and publish failure) must leave an unrelated group's expired
/// retained prior route untouched in memory and on disk so unrelated route
/// retirement stays on the ordinary account path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catch_up_group_leaves_unrelated_group_expired_prior_route_untouched() {
    let hide_live = HideLiveGroupEvents::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .query_policy(hide_live.clone())
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let alice_acc = crate::AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob_acc = crate::AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();

    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let alice_app = MarmotApp::with_relay_and_config(alice_dir.path(), &relay_url, config.clone())
        .with_unvouched_relay_replies_for_test();
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), &relay_url, config)
        .with_unvouched_relay_replies_for_test();

    let mut bob = bob_app.client(&bob_acc.label).await.unwrap();
    bob.publish_key_package().await.unwrap();
    let mut client = alice_app.client(&alice_acc.label).await.unwrap();
    client.publish_key_package().await.unwrap();

    let target_group = client
        .create_group_with_options(
            "target",
            &[bob_acc.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                initial_admins: vec![
                    alice_acc.account_id_hex.clone(),
                    bob_acc.account_id_hex.clone(),
                ],
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("target group");
    bob.sync().await.unwrap();
    assert_eq!(bob.runtime.group_record(&target_group).unwrap().epoch.0, 1);

    let unrelated_group = client
        .create_group("unrelated", &[])
        .await
        .unwrap()
        .operation
        .expect("unrelated group");

    // Advance `unrelated_group` past the prior-route retention window so a
    // `last_epoch = 0` retained route is expired for `refresh_group_routes`.
    let policy = marmot_session::CanonicalizationPolicy::default();
    let retained_depth = policy
        .convergence
        .max_rewind_commits
        .max(policy.app_message_past_epoch_limit);
    for step in 0..=retained_depth {
        client
            .update_group_profile(&unrelated_group, Some(&format!("unrelated-{step}")), None)
            .await
            .unwrap();
    }

    // Drop Alice's live connection and hide live group events while Bob
    // publishes a real commit on `target_group`, so only `catch_up_group`'s
    // historical sweep + admission fetches and applies it.
    drop(client);
    hide_live.hide_live.store(true, Ordering::SeqCst);
    bob.update_group_profile(&target_group, Some("bob-commit"), None)
        .await
        .unwrap();
    assert_eq!(bob.runtime.group_record(&target_group).unwrap().epoch.0, 2);

    // Reopen Alice and run one sync so the in-place recovery runner is seated
    // (still at epoch 1) before we attach the expired prior route to
    // `unrelated_group`.
    let mut client = alice_app.client(&alice_acc.label).await.unwrap();
    client.sync().await.unwrap();
    assert_eq!(
        client.runtime.group_record(&target_group).unwrap().epoch.0,
        1
    );

    let expired_route = crate::AppPriorNostrRoute {
        nostr_group_id_hex: hex::encode([0x42u8; 32]),
        relays: vec![relay_url.clone()],
        last_epoch: 0,
        replaced_at: Some(unix_now_seconds().saturating_sub(60)),
    };
    {
        let unrelated = client
            .state
            .groups
            .get_mut(&unrelated_group)
            .expect("unrelated group in state");
        let epoch = client
            .runtime
            .group_record(&unrelated_group)
            .unwrap()
            .epoch
            .0;
        unrelated.prior_nostr_routes = vec![expired_route.clone()];
        assert!(
            unrelated.has_expired_prior_nostr_routes(epoch),
            "test setup must produce an expired prior route on unrelated_group"
        );
    }
    alice_app.save_state(&client.state).unwrap();

    // Arm an epoch gap in backoff on `target_group` so `catch_up_group` runs
    // its pre-runner refresh, fetches Bob's commit, admits it through
    // `admit_staged`, and settles convergence to `CaughtUp`.
    let now = unix_now_seconds();
    let storage = alice_app
        .account_storage(&alice_acc.label)
        .unwrap()
        .app_storage();
    storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(target_group.as_slice()),
            stalled_epoch: 1,
        }])
        .unwrap();
    let target_gap = storage
        .recovery_epoch_gap(target_group.as_slice())
        .unwrap()
        .unwrap();
    let target_route = client
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(target_group.as_slice()))
        .expect("target route")
        .route;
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

    let assert_unrelated_route_preserved = |client: &crate::AppClient, stage: &str| {
        assert_eq!(
            client
                .state
                .groups
                .get(&unrelated_group)
                .expect("unrelated group in memory")
                .prior_nostr_routes,
            vec![expired_route.clone()],
            "{stage} must not prune an unrelated group's expired prior route in memory"
        );
        assert_eq!(
            alice_app
                .load_state(&alice_acc.label)
                .unwrap()
                .groups
                .get(&unrelated_group)
                .expect("unrelated group on disk")
                .prior_nostr_routes,
            vec![expired_route.clone()],
            "{stage} must not retire an unrelated group's expired prior route on disk"
        );
    };

    // 1. Full catch-up admitting Bob's commit and reaching `CaughtUp`.
    let outcome = client
        .catch_up_group(&target_group, Some(Duration::from_secs(5)))
        .await
        .unwrap();
    assert_eq!(outcome, GroupCatchUpOutcome::CaughtUp);
    assert_eq!(
        client.runtime.group_record(&target_group).unwrap().epoch.0,
        2,
        "catch_up_group must admit Bob's commit and advance target_group to epoch 2"
    );
    assert_unrelated_route_preserved(&client, "catch_up_group admission and settlement");

    // 2. Scoped convergence observation success path.
    let empty_effects = marmot_session::AccountDeviceEffects::default();
    client
        .observe_scheduled_convergence_effects_inner(&target_group, &empty_effects, true, None)
        .await
        .unwrap();
    assert_unrelated_route_preserved(&client, "scoped convergence observation");

    // 3. Scoped convergence observation publish-failure path (`flush_send_applied_effects_for_scope`).
    let mut failed_effects = marmot_session::AccountDeviceEffects::default();
    failed_effects
        .failures
        .push(marmot_session::PublishFailure {
            message_id: cgka_traits::MessageId::new([0x77u8; 32].to_vec()),
            reason: "terminal relay refusal".to_owned(),
            oversized: None,
            no_usable_relay: false,
        });
    let err = client
        .observe_scheduled_convergence_effects_inner(&target_group, &failed_effects, true, None)
        .await;
    assert!(
        matches!(
            err,
            Err(AppError::Publish(ref message)) if message.contains("terminal relay refusal")
        ),
        "publish failure effects must return the injected AppError::Publish, got {err:?}"
    );
    assert_unrelated_route_preserved(&client, "scoped convergence publish-failure flush");

    // 4. Positive control: the ordinary account-wide `refresh_group_routes`
    //    does prune the expired prior route, proving the fixture exercises
    //    real route retirement.
    let account_refresh = client.refresh_group_routes().unwrap();
    assert!(account_refresh.state_pruned);
    assert!(
        client
            .state
            .groups
            .get(&unrelated_group)
            .expect("unrelated group in memory")
            .prior_nostr_routes
            .is_empty(),
        "ordinary account-wide refresh_group_routes should prune the expired prior route"
    );

    drop(client);
    drop(bob);
    relay.shutdown();
}

/// Regression for #5128 item 2: a stalled optional NIP-11 relay size-limit
/// lookup during `catch_up_group` convergence settlement must yield when the
/// foreground call cancels (caller drop) or times out so the account worker
/// immediately serves subsequent commands while the slow HTTP lookup is still
/// stalled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_catch_up_group_stalled_size_limit_warmup_releases_worker_after_return() {
    #[derive(Clone, Copy)]
    enum StopMode {
        CallerDrop,
        DeadlineTimeout,
    }

    async fn run_case(mode: StopMode) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // Non-root path keeps this relay's NIP-11 cache strictly in-memory so
        // the reopened `MarmotApp` always starts with an uncached NIP-11 entry.
        let stalled_relay = format!(
            "ws://127.0.0.1:{}/stalled-warmup",
            listener.local_addr().unwrap().port()
        );
        let hold_http = Arc::new(AtomicBool::new(false));
        let http_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let http_reached = Arc::new(tokio::sync::Notify::new());
        let (http_release_tx, http_release_rx) = tokio::sync::watch::channel(false);
        let hold_http_server = Arc::clone(&hold_http);
        let http_requests_server = Arc::clone(&http_requests);
        let http_reached_server = Arc::clone(&http_reached);
        tokio::spawn(async move {
            const DOCUMENT: &str = r#"{"limitation":{"max_message_length":2097152}}"#;
            while let Ok((mut stream, _)) = listener.accept().await {
                let hold = Arc::clone(&hold_http_server);
                let requests = Arc::clone(&http_requests_server);
                let reached = Arc::clone(&http_reached_server);
                let mut released = http_release_rx.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let head_str = String::from_utf8_lossy(&head).to_ascii_lowercase();
                    if !head_str.contains("application/nostr+json") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    requests.fetch_add(1, Ordering::SeqCst);
                    if hold.load(Ordering::SeqCst) {
                        reached.notify_waiters();
                        if released.wait_for(|done| *done).await.is_err() {
                            return;
                        }
                    }
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/nostr+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{DOCUMENT}",
                        DOCUMENT.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });

        let relay = crate::tests::limited_relay::app_relay_builder().build();
        relay.run().await.unwrap();
        let relay_url = relay.url().await.to_string();

        let dir = tempfile::tempdir().unwrap();
        let carol_dir = tempfile::tempdir().unwrap();
        let home = crate::AccountHome::open(dir.path());
        let alice_acc = home.create_account("alice").unwrap();
        let bob_acc = home.create_account("bob").unwrap();
        let carol_acc = crate::AccountHome::open(carol_dir.path())
            .create_account("carol")
            .unwrap();

        let clock = crate::test_support::ManualSessionClock::from_system_now();
        let build_app = || {
            let config = MarmotAppConfig::white_noise()
                .with_allow_loopback_relay_endpoints(true)
                .with_dev_settlement_quiescence_ms(marmot_session::V1_SETTLEMENT_QUIESCENCE_MS);
            MarmotApp::with_relay_and_config(dir.path(), &relay_url, config)
                .with_unvouched_relay_replies_for_test()
                .with_session_clock_for_test(clock.clone())
        };
        let setup_app = build_app();
        let carol_app = MarmotApp::with_relay_and_config(
            carol_dir.path(),
            &relay_url,
            MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
        );

        let mut carol_lists = nostr_directory::AccountRelayListStatus::empty();
        carol_lists.inbox.created_at = unix_now_seconds() + 60;
        carol_lists.inbox.relays = vec![relay_url.clone()];
        carol_lists.refresh();
        setup_app
            .directory()
            .remember_directory_relay_lists(&carol_acc.account_id_hex, &carol_lists)
            .unwrap();

        let mut alice = setup_app.client(&alice_acc.label).await.unwrap();
        alice.publish_key_package().await.unwrap();
        let mut bob = setup_app.client(&bob_acc.label).await.unwrap();
        bob.publish_key_package().await.unwrap();
        let mut carol = carol_app.client(&carol_acc.label).await.unwrap();
        carol.publish_key_package().await.unwrap();
        drop(carol);
        drop(carol_app);

        let group_id = alice
            .create_group("stalled-warmup", &[bob_acc.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("group created");
        let joined = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let _ = bob.sync().await;
                if bob.runtime.group_record(&group_id).is_ok() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(joined.is_ok(), "Bob joins the group");
        bob.accept_group_invite(&group_id).unwrap();

        bob.runtime
            .send(cgka_traits::engine::SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .await
            .unwrap();
        let saw_commit = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let _ = alice.sync().await;
                if alice
                    .runtime
                    .prepare_convergence_cutoff_delay_ms(&group_id)
                    .unwrap()
                    .is_some()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(saw_commit.is_ok(), "Alice enters collecting window");

        alice
            .invite_members(&group_id, &[carol_acc.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("Carol invite queued during collecting window");
        assert!(
            alice
                .runtime
                .has_queued_outbound_intents(&group_id)
                .unwrap()
        );

        let group_route = alice
            .recovery_runner_routes()
            .into_iter()
            .find(|route| route.group_id.as_deref() == Some(group_id.as_slice()))
            .expect("Alice group route")
            .route;
        let alice_epoch = alice.runtime.group_record(&group_id).unwrap().epoch.0;
        drop(alice);
        drop(bob);
        drop(setup_app);

        let app = build_app();
        let now = unix_now_seconds();
        let mut stalled_carol_lists = nostr_directory::AccountRelayListStatus::empty();
        stalled_carol_lists.inbox.created_at = now + 120;
        stalled_carol_lists.inbox.relays = vec![stalled_relay.clone()];
        stalled_carol_lists.refresh();
        app.directory()
            .remember_directory_relay_lists(&carol_acc.account_id_hex, &stalled_carol_lists)
            .unwrap();
        let storage = app.account_storage(&alice_acc.label).unwrap().app_storage();
        storage
            .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
                group_id_hex: hex::encode(group_id.as_slice()),
                stalled_epoch: alice_epoch + 10,
            }])
            .unwrap();
        let gap = storage
            .recovery_epoch_gap(group_id.as_slice())
            .unwrap()
            .unwrap();
        storage
            .begin_recovery_epoch_gap_retry_scoped(
                gap.ticket,
                &[RecoveryEpochGapScope {
                    route: &group_route,
                    since_seconds: now.saturating_sub(600),
                    relays: std::slice::from_ref(&relay_url),
                }],
                now.saturating_sub(10),
            )
            .unwrap();
        storage
            .finish_recovery_epoch_gap_retry(gap.ticket, 1, now.saturating_sub(10), 3_600, false)
            .unwrap();
        storage
            .record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: &group_route,
                    relay: &relay_url,
                    since_seconds: now.saturating_sub(3_600),
                    until_seconds: now + 60,
                    proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
                }],
                now,
            )
            .unwrap();

        struct HoldScheduledConvergenceGuard(String);
        impl Drop for HoldScheduledConvergenceGuard {
            fn drop(&mut self) {
                crate::runtime::account_worker::HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
                    .lock()
                    .unwrap()
                    .remove(&self.0);
            }
        }
        crate::runtime::account_worker::HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
            .lock()
            .unwrap()
            .insert(alice_acc.account_id_hex.clone());
        let _hold_scheduled = HoldScheduledConvergenceGuard(alice_acc.account_id_hex.clone());

        hold_http.store(true, Ordering::SeqCst);
        let runtime = app.runtime();
        runtime.start().await.unwrap();
        crate::worker_fences::worker_startup_finished(&runtime, &alice_acc.label)
            .await
            .unwrap();
        runtime.pause_maintenance(&alice_acc.label).await.unwrap();
        clock.advance_ms(65_000);

        let reached = http_reached.notified();
        tokio::pin!(reached);
        reached.as_mut().enable();

        match mode {
            StopMode::CallerDrop => {
                let call = runtime.catch_up_group(
                    &alice_acc.label,
                    &group_id,
                    Some(Duration::from_secs(30)),
                );
                tokio::pin!(call);
                tokio::select! {
                    res = &mut call => panic!("catch_up_group unexpectedly finished before NIP-11 stalled: {res:?}"),
                    () = reached => {}
                }
                // Drop `call` here to simulate caller cancellation well before its 30 s budget.
            }
            StopMode::DeadlineTimeout => {
                let runtime_for_call = runtime.clone();
                let label = alice_acc.label.clone();
                let gid = group_id.clone();
                let mut call = tokio::spawn(async move {
                    runtime_for_call
                        .catch_up_group(&label, &gid, Some(Duration::from_secs(3)))
                        .await
                });
                tokio::select! {
                    res = &mut call => panic!("timed-out catch_up_group finished before NIP-11 stalled: {res:?}"),
                    res = tokio::time::timeout(Duration::from_secs(10), reached) => {
                        res.expect("catch_up_group settlement reaches stalled NIP-11 warmup");
                    }
                }
                let outcome = tokio::time::timeout(Duration::from_secs(5), call)
                    .await
                    .expect("catch_up_group returns at its deadline")
                    .unwrap()
                    .unwrap();
                assert_eq!(outcome, GroupCatchUpOutcome::TimedOut);
            }
        }

        // While the optional NIP-11 HTTP lookup is STILL stalled (not released),
        // the account worker must immediately serve subsequent commands.
        let round_trip = tokio::time::timeout(
            Duration::from_secs(2),
            crate::worker_fences::worker_round_trip(&runtime, &alice_acc.label),
        )
        .await;
        assert!(
            round_trip.is_ok(),
            "account worker must stay available immediately after catch_up_group returns despite stalled NIP-11 warmup (http_requests={})",
            http_requests.load(Ordering::SeqCst),
        );
        round_trip.unwrap().unwrap();
        assert_eq!(http_requests.load(Ordering::SeqCst), 1);

        let _ = http_release_tx.send(true);
        runtime.shutdown().await;
        // Reopen Alice's client after shutdown and verify Carol's invite stayed
        // queued rather than draining during the cancelled/timed-out catch-up.
        let verify_client = build_app().client(&alice_acc.label).await.unwrap();
        assert!(
            verify_client
                .runtime
                .has_queued_outbound_intents(&group_id)
                .unwrap(),
            "cancelled/timed-out catch_up_group must defer queued invite drain"
        );
        drop(verify_client);
        relay.shutdown();
    }

    run_case(StopMode::CallerDrop).await;
    run_case(StopMode::DeadlineTimeout).await;
}

/// Regression for PR #5153 follow-up: when `bound.stop` cancels while a `Ready`
/// convergence pass is running and the yielded pass produces `!progressed`
/// (e.g. a due `SelfRemove` auto-commit skipped by `advance_convergence_inputs`
/// after cancelling while parked on the Welcome-selection fence), both
/// `settle_group_convergence_within` and `settle_ready_group_convergence_only`
/// must return `GroupCatchUpOutcome::Cancelled` rather than `StillBehind` or
/// `TimedOut` so `wn-cli --accept-stale` cannot treat shutdown as stale.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settle_group_convergence_within_returns_cancelled_when_unprogressed_pass_yields_on_stop() {
    let relay = crate::tests::limited_relay::app_relay_builder().build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    let alice_acc = home.create_account("alice").unwrap();
    let bob_acc = home.create_account("bob").unwrap();

    let clock = crate::test_support::ManualSessionClock::from_system_now();
    let config = MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true);
    let app = MarmotApp::with_relay_and_config(dir.path(), &relay_url, config)
        .with_unvouched_relay_replies_for_test()
        .with_session_clock_for_test(clock.clone());

    let mut alice = app.client(&alice_acc.label).await.unwrap();
    alice.publish_key_package().await.unwrap();
    let mut bob = app.client(&bob_acc.label).await.unwrap();
    bob.publish_key_package().await.unwrap();

    let group_id = alice
        .create_group("cancel-unprogressed", &[bob_acc.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("group created");
    let joined = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let _ = bob.sync().await;
            if bob.runtime.group_record(&group_id).is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(joined.is_ok(), "Bob joins the group");
    bob.accept_group_invite(&group_id).unwrap();

    // Bob leaves the group, scheduling Alice's `SelfRemove` auto-commit.
    bob.leave_group(&group_id).await.unwrap();
    let saw_self_remove = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let _ = alice.sync().await;
            if alice
                .runtime
                .scheduled_self_remove_auto_commit_delay_ms(&group_id)
                .unwrap()
                .is_some()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        saw_self_remove.is_ok(),
        "Alice schedules Bob's SelfRemove auto-commit"
    );
    let delay = alice
        .runtime
        .scheduled_self_remove_auto_commit_delay_ms(&group_id)
        .unwrap()
        .expect("SelfRemove delay");
    clock.advance_ms(delay + 1_000);

    // Arm an epoch gap ahead of Alice's epoch so `caught_up == false`.
    let alice_epoch = alice.runtime.group_record(&group_id).unwrap().epoch.0;
    let now = unix_now_seconds();
    let storage = app.account_storage(&alice_acc.label).unwrap().app_storage();
    storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch: alice_epoch + 10,
        }])
        .unwrap();
    assert_eq!(
        alice.convergence_schedule_state(&group_id).unwrap(),
        crate::client::sync::ConvergenceScheduleState::Ready,
    );

    // 1. `settle_group_convergence_within` must return `Cancelled`, not `StillBehind`.
    {
        let welcome_fence = alice.runtime.pause_welcome_starts_for_forget().await;
        let stop = tokio_util::sync::CancellationToken::new();
        let bound = super::PassBound {
            deadline: tokio::time::Instant::now() + Duration::from_secs(30),
            stop: stop.clone(),
            repair_until: Some(now),
        };
        let settle = alice.settle_group_convergence_within(&group_id, &bound);
        tokio::pin!(settle);
        tokio::select! {
            biased;
            res = &mut settle => panic!("settle_group_convergence_within passed held Welcome fence: {res:?}"),
            () = tokio::task::yield_now() => {}
        }
        stop.cancel();
        drop(welcome_fence);
        let outcome = tokio::time::timeout(Duration::from_secs(5), settle)
            .await
            .expect("settle_group_convergence_within exits promptly on cancel")
            .unwrap();
        assert_eq!(outcome, GroupCatchUpOutcome::Cancelled);
    }

    // 2. `settle_ready_group_convergence_only` must return `Cancelled`, not `TimedOut`.
    {
        let welcome_fence = alice.runtime.pause_welcome_starts_for_forget().await;
        let stop = tokio_util::sync::CancellationToken::new();
        let bound = super::PassBound {
            deadline: tokio::time::Instant::now() + Duration::from_secs(30),
            stop: stop.clone(),
            repair_until: Some(now),
        };
        let settle = alice.settle_ready_group_convergence_only(&group_id, &bound);
        tokio::pin!(settle);
        tokio::select! {
            biased;
            res = &mut settle => panic!("settle_ready_group_convergence_only passed held Welcome fence: {res:?}"),
            () = tokio::task::yield_now() => {}
        }
        stop.cancel();
        drop(welcome_fence);
        let outcome = tokio::time::timeout(Duration::from_secs(5), settle)
            .await
            .expect("settle_ready_group_convergence_only exits promptly on cancel")
            .unwrap();
        assert_eq!(outcome, GroupCatchUpOutcome::Cancelled);
    }

    // 3. `settle_ready_group_convergence_only` with an already-expired deadline
    //    must return `TimedOut` immediately without starting a convergence pass
    //    (even while the Welcome-selection fence is held).
    {
        let welcome_fence = alice.runtime.pause_welcome_starts_for_forget().await;
        let bound = super::PassBound {
            deadline: tokio::time::Instant::now(),
            stop: tokio_util::sync::CancellationToken::new(),
            repair_until: Some(now),
        };
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            alice.settle_ready_group_convergence_only(&group_id, &bound),
        )
        .await
        .expect("expired deadline must return TimedOut without entering convergence pass")
        .unwrap();
        assert_eq!(outcome, GroupCatchUpOutcome::TimedOut);
        drop(welcome_fence);
    }

    drop(alice);
    drop(bob);
    relay.shutdown();
}

/// Write policy that deduplicates and records kind-445 group events accepted by
/// any relay in a multi-relay fixture so the test reliably captures Commit 1,
/// Commit 2, and all N + 2 app messages regardless of which relay ACKed first.
#[derive(Clone, Debug, Default)]
struct RecordGroupWrites {
    accepted_group_events: Arc<std::sync::Mutex<Vec<nostr_sdk::prelude::Event>>>,
}

impl nostr_sdk::local_relay::WritePolicy for RecordGroupWrites {
    fn admit_event<'a>(
        &'a self,
        event: &'a nostr_sdk::prelude::Event,
        _addr: &'a std::net::SocketAddr,
    ) -> BoxFuture<'a, nostr_sdk::local_relay::WritePolicyResult> {
        if event.kind == Kind::Custom(445) {
            let mut events = self.accepted_group_events.lock().unwrap();
            if !events.iter().any(|existing| existing.id == event.id) {
                events.push(event.clone());
            }
        }
        Box::pin(async { nostr_sdk::local_relay::WritePolicyResult::Accept })
    }
}

/// Query policy that hides live group subscriptions and restricts historical
/// group sweeps to a configured subset of event IDs (simulating split relay
/// availability where Relay A holds Commit 1 and Relay B holds Commit 2 or
/// nothing).
#[derive(Clone, Debug, Default)]
struct CatchUpSplitQueryPolicy {
    hide_live: Arc<AtomicBool>,
    history_allow_ids: Arc<std::sync::Mutex<Option<Vec<EventId>>>>,
}

impl QueryPolicy for CatchUpSplitQueryPolicy {
    fn admit_query<'a>(
        &'a self,
        query: &'a mut Filter,
        _addr: &'a std::net::SocketAddr,
    ) -> BoxFuture<'a, QueryPolicyResult> {
        let is_group_req = query
            .kinds
            .as_ref()
            .is_some_and(|kinds| kinds.contains(&Kind::Custom(445)));
        let is_live = query.until.is_none();
        if is_group_req {
            if is_live && self.hide_live.load(Ordering::SeqCst) {
                query.ids = Some([EventId::from_byte_array([0u8; 32])].into_iter().collect());
            } else if !is_live
                && let Some(allowed) = self.history_allow_ids.lock().unwrap().as_ref()
            {
                let ids = if allowed.is_empty() {
                    [EventId::from_byte_array([0u8; 32])].into_iter().collect()
                } else {
                    allowed.iter().copied().collect()
                };
                query.ids = Some(ids);
            }
        }
        Box::pin(async { QueryPolicyResult::Accept })
    }
}

/// Regression for #5130: Bob is two commits behind in a managed runtime with
/// `>= 8` undecryptable deferred messages at `N + 2`, Relay A holds Commit 1,
/// and cooling Relay B holds Commit 2 (or nothing when `relay_b_serves_commit_2`
/// is `false`). After Commit 1 settles (`N -> N + 1`), `catch_up_group` must
/// run `finish_epoch_gap_handoff` before deciding `CaughtUp`:
/// - when cooling Relay B holds Commit 2, `catch_up_group` keeps searching,
///   fetches Commit 2 from Relay B, reaches `N + 2`, returns `CaughtUp`, and
///   the follow-up group change succeeds without `GroupCatchingUp`;
/// - when no relay holds Commit 2, `catch_up_group` returns `StillBehind`
///   (never `CaughtUp`) while leaving the group hold armed at `N + 1`.
async fn run_two_commit_partial_catch_up_handoff_case(relay_b_serves_commit_2: bool) {
    let write_a = RecordGroupWrites::default();
    let query_a = CatchUpSplitQueryPolicy::default();
    let relay_a = crate::tests::limited_relay::app_relay_builder()
        .write_policy(write_a.clone())
        .query_policy(query_a.clone())
        .build();
    relay_a.run().await.unwrap();
    let relay_a_url = relay_a.url().await.to_string();

    let query_b = CatchUpSplitQueryPolicy::default();
    let relay_b = crate::tests::limited_relay::app_relay_builder()
        .write_policy(write_a.clone())
        .query_policy(query_b.clone())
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

    // Non-zero quiescence ensures Commit 1 enters a real `Collecting` pass
    // during `catch_up_group` settlement rather than advancing synchronously
    // on ingest.
    let config = MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_dev_settlement_quiescence_ms(20);
    let alice_app =
        MarmotApp::with_relay_and_config(alice_dir.path(), &relay_a_url, config.clone())
            .with_unvouched_relay_replies_for_test();
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), &relay_a_url, config);

    let mut bob_direct = bob_app.client(&bob_acc.label).await.unwrap();
    bob_direct.publish_key_package().await.unwrap();
    let mut alice_direct = alice_app.client(&alice_acc.label).await.unwrap();
    alice_direct.publish_key_package().await.unwrap();
    let group_id = alice_direct
        .create_group_with_options(
            "two-commit-handoff",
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

    let alice_route = alice_direct
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group_id.as_slice()))
        .expect("Alice has group route")
        .route;
    let alice_epoch_before = alice_direct
        .runtime
        .group_record(&group_id)
        .unwrap()
        .epoch
        .0;

    // 1. Bob publishes Commit 1 (N -> N + 1).
    let before_commit_1 = write_a.accepted_group_events.lock().unwrap().len();
    bob_direct
        .update_group_profile(&group_id, Some("bob-commit-1"), Some(""))
        .await
        .unwrap();
    let commit_1_events: Vec<nostr_sdk::prelude::Event> = write_a
        .accepted_group_events
        .lock()
        .unwrap()
        .iter()
        .skip(before_commit_1)
        .cloned()
        .collect();
    assert!(!commit_1_events.is_empty(), "expected Commit 1 event");
    for event in &commit_1_events {
        let _ = relay_a.add_event(event.clone()).await;
    }
    let commit_1_ids: Vec<EventId> = commit_1_events.iter().map(|event| event.id).collect();

    // 2. Bob publishes Commit 2 (N + 1 -> N + 2).
    let before_commit_2 = write_a.accepted_group_events.lock().unwrap().len();
    bob_direct
        .update_group_profile(&group_id, Some("bob-commit-2"), Some(""))
        .await
        .unwrap();
    let commit_2_events: Vec<nostr_sdk::prelude::Event> = write_a
        .accepted_group_events
        .lock()
        .unwrap()
        .iter()
        .skip(before_commit_2)
        .cloned()
        .collect();
    assert!(!commit_2_events.is_empty(), "expected Commit 2 event");
    for event in &commit_2_events {
        let _ = relay_b.add_event(event.clone()).await;
    }
    let commit_2_ids: Vec<EventId> = commit_2_events.iter().map(|event| event.id).collect();

    // 3. Bob sends nine app messages at N + 2; ingest them into Alice while
    //    Alice is still at N so Alice retains >= 8 undecryptable deferred
    //    peels eligible for stall handoff.
    let before_messages = write_a.accepted_group_events.lock().unwrap().len();
    for idx in 0..9 {
        bob_direct
            .send(&group_id, format!("future-message-{idx}").as_bytes())
            .await
            .unwrap();
    }
    drop(bob_direct);

    let future_events: Vec<nostr_sdk::prelude::Event> = write_a
        .accepted_group_events
        .lock()
        .unwrap()
        .iter()
        .skip(before_messages)
        .cloned()
        .collect();
    assert_eq!(future_events.len(), 9, "expected 9 N+2 app messages");
    for event in &future_events {
        let transport_event: transport_nostr_peeler::NostrTransportEvent =
            serde_json::from_str(&serde_json::to_string(event).unwrap()).unwrap();
        let delivery = cgka_traits::TransportDelivery {
            account_id: alice_direct.runtime.session().self_id(),
            group_id_hint: None,
            message: transport_event.to_transport_message().unwrap(),
            received_at: cgka_traits::Timestamp(unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::Group,
                endpoint: Some(cgka_traits::TransportEndpoint(relay_a_url.clone())),
                subscription_id: None,
                wire: None,
            },
        };
        let outcome = alice_direct
            .runtime
            .ingest_delivery(&delivery)
            .await
            .unwrap()
            .outcome;
        assert!(
            matches!(
                outcome,
                cgka_traits::ingest::IngestOutcome::TransportDeferred { .. }
            ),
            "N+2 app message at epoch N must defer, got {outcome:?}"
        );
    }
    let evidence = alice_direct
        .runtime
        .deferred_stall_evidence(&group_id, 8)
        .unwrap();
    assert_eq!(
        evidence.rows.len(),
        8,
        "Alice must retain at least 8 undecryptable N+2 deferred-peel rows"
    );
    assert_eq!(
        alice_direct
            .runtime
            .group_record(&group_id)
            .unwrap()
            .epoch
            .0,
        alice_epoch_before,
        "Alice must remain at N after ingesting undecryptable N+2 messages"
    );
    drop(alice_direct);

    // Arm the epoch gap at N, put it in long backoff, mark both relays
    // covered, and place Relay B into active durable cooldown so Relay A is
    // always tried first.
    let now = unix_now_seconds();
    let alice_storage = alice_app
        .account_storage(&alice_acc.label)
        .unwrap()
        .app_storage();
    alice_storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch: alice_epoch_before,
        }])
        .unwrap();
    let gap = alice_storage
        .recovery_epoch_gap(group_id.as_slice())
        .unwrap()
        .expect("epoch gap armed at N");
    assert_eq!(gap.stalled_epoch, alice_epoch_before);
    let both_relays = vec![relay_a_url.clone(), relay_b_url.clone()];
    alice_storage
        .begin_recovery_epoch_gap_retry_scoped(
            gap.ticket,
            &[RecoveryEpochGapScope {
                route: &alice_route,
                since_seconds: now.saturating_sub(600),
                relays: &both_relays,
            }],
            now.saturating_sub(10),
        )
        .unwrap();
    alice_storage
        .finish_recovery_epoch_gap_retry(gap.ticket, 1, now.saturating_sub(10), 3_600, false)
        .unwrap();
    for relay_url in [&relay_a_url, &relay_b_url] {
        alice_storage
            .record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: &alice_route,
                    relay: relay_url,
                    since_seconds: now.saturating_sub(3_600),
                    until_seconds: now + 60,
                    proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
                }],
                now,
            )
            .unwrap();
    }
    let unit_policy = super::super::RecoveryRunnerPolicy::default().unit;
    for step in 0..unit_policy.cooldown_after_unreachable {
        let at = now.saturating_sub(20) + u64::from(step);
        alice_storage
            .begin_recovery_unit_attempt(&alice_route, &relay_b_url, None, at)
            .unwrap();
        alice_storage
            .settle_recovery_unit(
                &alice_route,
                &relay_b_url,
                storage_sqlite::RecoveryUnitOutcome::Unreachable,
                &unit_policy,
                at,
            )
            .unwrap();
    }

    // Relay A serves ONLY Commit 1; Relay B serves ONLY Commit 2 (or nothing).
    query_a.hide_live.store(true, Ordering::SeqCst);
    *query_a.history_allow_ids.lock().unwrap() = Some(commit_1_ids);
    query_b.hide_live.store(true, Ordering::SeqCst);
    *query_b.history_allow_ids.lock().unwrap() = Some(if relay_b_serves_commit_2 {
        commit_2_ids
    } else {
        Vec::new()
    });

    let alice_runtime = alice_app.runtime();
    alice_runtime.start().await.unwrap();
    crate::worker_fences::worker_startup_finished(&alice_runtime, &alice_acc.label)
        .await
        .unwrap();

    let refused = alice_runtime
        .update_group_profile(
            &alice_acc.label,
            &group_id,
            Some("alice-renamed".to_owned()),
            Some(String::new()),
        )
        .await;
    assert!(
        matches!(refused, Err(AppError::GroupCatchingUp(_))),
        "expected GroupCatchingUp before catch-up, got {refused:?}"
    );

    let outcome = alice_runtime
        .catch_up_group(&alice_acc.label, &group_id, Some(Duration::from_secs(15)))
        .await
        .unwrap();

    if relay_b_serves_commit_2 {
        assert_eq!(
            outcome,
            GroupCatchUpOutcome::CaughtUp,
            "catch_up_group must continue to cooling Relay B after Commit 1 and reach N + 2"
        );
        let group_after_catch_up = alice_app
            .group(&alice_acc.label, &hex::encode(group_id.as_slice()))
            .unwrap()
            .expect("Alice group record after catch-up");
        assert_eq!(
            group_after_catch_up.profile.name, "bob-commit-2",
            "Alice must have applied Commit 2 from cooling Relay B before CaughtUp returned"
        );
        let messages = alice_app.messages(&alice_acc.label).unwrap();
        for idx in 0..9 {
            let expected = format!("future-message-{idx}");
            assert!(
                messages.iter().any(|message| message.plaintext == expected),
                "deferred N + 2 message {expected} must decrypt once Commit 2 settles"
            );
        }
        alice_runtime
            .update_group_profile(
                &alice_acc.label,
                &group_id,
                Some("alice-renamed-after-two-commits".to_owned()),
                Some(String::new()),
            )
            .await
            .expect("group change must succeed after CaughtUp without GroupCatchingUp");
    } else {
        assert_eq!(
            outcome,
            GroupCatchUpOutcome::StillBehind,
            "catch_up_group must not return CaughtUp while N + 2 deferred messages still hold the group at N + 1"
        );
        let gap_after = alice_storage
            .recovery_epoch_gap(group_id.as_slice())
            .unwrap()
            .expect("epoch gap must remain armed after partial catch-up");
        assert_eq!(
            gap_after.stalled_epoch,
            alice_epoch_before + 1,
            "epoch gap must hand off from N to N + 1"
        );
        let still_refused = alice_runtime
            .update_group_profile(
                &alice_acc.label,
                &group_id,
                Some("alice-renamed-too-early".to_owned()),
                Some(String::new()),
            )
            .await;
        assert!(
            matches!(still_refused, Err(AppError::GroupCatchingUp(_))),
            "group change must still be refused with GroupCatchingUp after StillBehind, got {still_refused:?}"
        );
    }

    alice_runtime.shutdown().await;
    relay_a.shutdown();
    relay_b.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_catch_up_group_advances_across_two_commits_when_second_is_on_cooling_relay() {
    run_two_commit_partial_catch_up_handoff_case(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_catch_up_group_returns_still_behind_when_second_commit_is_absent() {
    run_two_commit_partial_catch_up_handoff_case(false).await;
}

/// Regression for #5130 review: under 0 ms quiescence, admitting Commit 1
/// advances `local_epoch` synchronously inside `catch_up_group_pass` and
/// returns `CatchUpEnd::CaughtUp`. Continuing to remaining relays after
/// `finish_epoch_gap_handoff` re-arms `N + 1` must preserve `cut_units` (and
/// `exhausted_units`) so a hung relay cut by its sibling-fairness sub-deadline
/// in pass 1 stays behind untried Relay B instead of being retried first and
/// starving Commit 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_catch_up_group_zero_quiescence_preserves_cut_relay_across_two_commits() {
    let write_a = RecordGroupWrites::default();
    let sweeps_slow = HoldGroupSweeps::default();
    let relay_slow = crate::tests::limited_relay::app_relay_builder()
        .write_policy(write_a.clone())
        .query_policy(sweeps_slow.clone())
        .build();
    relay_slow.run().await.unwrap();
    let relay_slow_url = relay_slow.url().await.to_string();

    let query_a = CatchUpSplitQueryPolicy::default();
    let relay_a = crate::tests::limited_relay::app_relay_builder()
        .write_policy(write_a.clone())
        .query_policy(query_a.clone())
        .build();
    relay_a.run().await.unwrap();
    let relay_a_url = relay_a.url().await.to_string();

    let query_b = CatchUpSplitQueryPolicy::default();
    let relay_b = crate::tests::limited_relay::app_relay_builder()
        .write_policy(write_a.clone())
        .query_policy(query_b.clone())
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

    let config = MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_dev_settlement_quiescence_ms(0);
    let alice_app =
        MarmotApp::with_relay_and_config(alice_dir.path(), &relay_a_url, config.clone())
            .with_unvouched_relay_replies_for_test();
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), &relay_a_url, config);

    let mut bob_direct = bob_app.client(&bob_acc.label).await.unwrap();
    bob_direct.publish_key_package().await.unwrap();
    let mut alice_direct = alice_app.client(&alice_acc.label).await.unwrap();
    alice_direct.publish_key_package().await.unwrap();
    let group_id = alice_direct
        .create_group_with_options(
            "zero-quiescence-handoff",
            &[bob_acc.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                initial_admins: vec![bob_acc.account_id_hex.clone()],
                relays: Some(vec![
                    relay_slow_url.clone(),
                    relay_a_url.clone(),
                    relay_b_url.clone(),
                ]),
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
    assert!(joined.is_ok(), "Bob joins the three-relay group");
    let _ = bob_direct.accept_group_invite(&group_id);

    let alice_route = alice_direct
        .recovery_runner_routes()
        .into_iter()
        .find(|route| route.group_id.as_deref() == Some(group_id.as_slice()))
        .expect("Alice has group route")
        .route;
    let alice_epoch_before = alice_direct
        .runtime
        .group_record(&group_id)
        .unwrap()
        .epoch
        .0;

    let before_commit_1 = write_a.accepted_group_events.lock().unwrap().len();
    bob_direct
        .update_group_profile(&group_id, Some("bob-zero-q-1"), Some(""))
        .await
        .unwrap();
    let commit_1_events: Vec<nostr_sdk::prelude::Event> = write_a
        .accepted_group_events
        .lock()
        .unwrap()
        .iter()
        .skip(before_commit_1)
        .cloned()
        .collect();
    assert!(!commit_1_events.is_empty(), "expected Commit 1 event");
    for event in &commit_1_events {
        let _ = relay_a.add_event(event.clone()).await;
    }
    let commit_1_ids: Vec<EventId> = commit_1_events.iter().map(|event| event.id).collect();

    let before_commit_2 = write_a.accepted_group_events.lock().unwrap().len();
    bob_direct
        .update_group_profile(&group_id, Some("bob-zero-q-2"), Some(""))
        .await
        .unwrap();
    let commit_2_events: Vec<nostr_sdk::prelude::Event> = write_a
        .accepted_group_events
        .lock()
        .unwrap()
        .iter()
        .skip(before_commit_2)
        .cloned()
        .collect();
    assert!(!commit_2_events.is_empty(), "expected Commit 2 event");
    for event in &commit_2_events {
        let _ = relay_b.add_event(event.clone()).await;
    }
    let commit_2_ids: Vec<EventId> = commit_2_events.iter().map(|event| event.id).collect();

    let before_messages = write_a.accepted_group_events.lock().unwrap().len();
    for idx in 0..9 {
        bob_direct
            .send(&group_id, format!("zero-q-msg-{idx}").as_bytes())
            .await
            .unwrap();
    }
    drop(bob_direct);

    let future_events: Vec<nostr_sdk::prelude::Event> = write_a
        .accepted_group_events
        .lock()
        .unwrap()
        .iter()
        .skip(before_messages)
        .cloned()
        .collect();
    assert_eq!(future_events.len(), 9, "expected 9 N+2 app messages");
    for event in &future_events {
        let transport_event: transport_nostr_peeler::NostrTransportEvent =
            serde_json::from_str(&serde_json::to_string(event).unwrap()).unwrap();
        let delivery = cgka_traits::TransportDelivery {
            account_id: alice_direct.runtime.session().self_id(),
            group_id_hint: None,
            message: transport_event.to_transport_message().unwrap(),
            received_at: cgka_traits::Timestamp(unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::Group,
                endpoint: Some(cgka_traits::TransportEndpoint(relay_a_url.clone())),
                subscription_id: None,
                wire: None,
            },
        };
        let outcome = alice_direct
            .runtime
            .ingest_delivery(&delivery)
            .await
            .unwrap()
            .outcome;
        assert!(matches!(
            outcome,
            cgka_traits::ingest::IngestOutcome::TransportDeferred { .. }
        ));
    }
    drop(alice_direct);

    let now = unix_now_seconds();
    let alice_storage = alice_app
        .account_storage(&alice_acc.label)
        .unwrap()
        .app_storage();
    alice_storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch: alice_epoch_before,
        }])
        .unwrap();
    let gap = alice_storage
        .recovery_epoch_gap(group_id.as_slice())
        .unwrap()
        .expect("epoch gap armed");
    let all_relays = vec![
        relay_slow_url.clone(),
        relay_a_url.clone(),
        relay_b_url.clone(),
    ];
    alice_storage
        .begin_recovery_epoch_gap_retry_scoped(
            gap.ticket,
            &[RecoveryEpochGapScope {
                route: &alice_route,
                since_seconds: now.saturating_sub(600),
                relays: &all_relays,
            }],
            now.saturating_sub(10),
        )
        .unwrap();
    alice_storage
        .finish_recovery_epoch_gap_retry(gap.ticket, 1, now.saturating_sub(10), 3_600, false)
        .unwrap();
    for relay_url in &all_relays {
        alice_storage
            .record_recovery_coverage(
                &[storage_sqlite::RecoveryCoverageSlice {
                    route: &alice_route,
                    relay: relay_url,
                    since_seconds: now.saturating_sub(3_600),
                    until_seconds: now + 60,
                    proof: storage_sqlite::RecoveryCoverageProof::SweepSlice,
                }],
                now,
            )
            .unwrap();
    }
    // Place all three relays in durable cooldown (off the admission frontier,
    // so Relay A's Commit 1 admits immediately without waiting on hung
    // `relay_slow`) with strictly ordered `last_served_at` timestamps:
    // `relay_slow` (oldest) -> `relay_a` -> `relay_b` (newest).
    let unit_policy = super::super::RecoveryRunnerPolicy::default().unit;
    for (relay_url, base_offset) in [
        (&relay_slow_url, 60u64),
        (&relay_a_url, 40u64),
        (&relay_b_url, 20u64),
    ] {
        for step in 0..unit_policy.cooldown_after_unreachable {
            let at = now.saturating_sub(base_offset) + u64::from(step);
            alice_storage
                .begin_recovery_unit_attempt(&alice_route, relay_url, None, at)
                .unwrap();
            alice_storage
                .settle_recovery_unit(
                    &alice_route,
                    relay_url,
                    storage_sqlite::RecoveryUnitOutcome::Unreachable,
                    &unit_policy,
                    at,
                )
                .unwrap();
        }
    }

    sweeps_slow.hide_live.store(true, Ordering::SeqCst);
    sweeps_slow.hold.store(true, Ordering::SeqCst);
    query_a.hide_live.store(true, Ordering::SeqCst);
    *query_a.history_allow_ids.lock().unwrap() = Some(commit_1_ids);
    query_b.hide_live.store(true, Ordering::SeqCst);
    *query_b.history_allow_ids.lock().unwrap() = Some(commit_2_ids);

    let alice_runtime = alice_app.runtime();
    alice_runtime.start().await.unwrap();
    crate::worker_fences::worker_startup_finished(&alice_runtime, &alice_acc.label)
        .await
        .unwrap();
    alice_runtime
        .pause_maintenance(&alice_acc.label)
        .await
        .unwrap();
    sweeps_slow.history_queries.store(0, Ordering::SeqCst);

    let outcome = alice_runtime
        .catch_up_group(&alice_acc.label, &group_id, Some(Duration::from_secs(15)))
        .await
        .unwrap();
    assert_eq!(outcome, GroupCatchUpOutcome::CaughtUp);
    assert_eq!(
        sweeps_slow.history_queries.load(Ordering::SeqCst),
        1,
        "hung relay cut in pass 1 must stay in cut_units behind untried Relay B after 0 ms CaughtUp continuation"
    );
    let group_after = alice_app
        .group(&alice_acc.label, &hex::encode(group_id.as_slice()))
        .unwrap()
        .expect("Alice group record");
    assert_eq!(group_after.profile.name, "bob-zero-q-2");
    let messages = alice_app.messages(&alice_acc.label).unwrap();
    for idx in 0..9 {
        let expected = format!("zero-q-msg-{idx}");
        assert!(
            messages.iter().any(|message| message.plaintext == expected),
            "deferred message {expected} must decrypt"
        );
    }

    sweeps_slow.hold.store(false, Ordering::SeqCst);
    sweeps_slow.release.notify_waiters();
    alice_runtime.shutdown().await;
    relay_slow.shutdown();
    relay_a.shutdown();
    relay_b.shutdown();
}

/// Regression for #5130 review: `settle_ready_group_convergence_only` must run
/// `finish_epoch_gap_handoff` before checking `caught_up` so a partial advance
/// (`N -> N + 1`) with `>= 8` deferred `N + 2` messages returns `TimedOut`
/// (never `CaughtUp`) and moves the durable epoch-gap row to `N + 1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settle_ready_group_convergence_only_runs_handoff_and_returns_timed_out_when_still_behind()
{
    let write = RecordGroupWrites::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .write_policy(write.clone())
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let alice_acc = crate::AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob_acc = crate::AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();

    let config = MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_dev_settlement_quiescence_ms(0);
    let alice_app = MarmotApp::with_relay_and_config(alice_dir.path(), &relay_url, config.clone());
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), &relay_url, config);

    let mut bob_direct = bob_app.client(&bob_acc.label).await.unwrap();
    bob_direct.publish_key_package().await.unwrap();
    let mut alice_direct = alice_app.client(&alice_acc.label).await.unwrap();
    alice_direct.publish_key_package().await.unwrap();
    let group_id = alice_direct
        .create_group_with_options(
            "ready-only-handoff",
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

    let epoch_n = alice_direct
        .runtime
        .group_record(&group_id)
        .unwrap()
        .epoch
        .0;
    let before_commit_1 = write.accepted_group_events.lock().unwrap().len();
    bob_direct
        .update_group_profile(&group_id, Some("bob-commit-1"), Some(""))
        .await
        .unwrap();
    let commit_1_event = write
        .accepted_group_events
        .lock()
        .unwrap()
        .get(before_commit_1)
        .cloned()
        .expect("Commit 1 event");

    bob_direct
        .update_group_profile(&group_id, Some("bob-commit-2"), Some(""))
        .await
        .unwrap();
    let before_messages = write.accepted_group_events.lock().unwrap().len();
    for idx in 0..9 {
        bob_direct
            .send(&group_id, format!("ready-only-msg-{idx}").as_bytes())
            .await
            .unwrap();
    }
    drop(bob_direct);

    let future_events: Vec<nostr_sdk::prelude::Event> = write
        .accepted_group_events
        .lock()
        .unwrap()
        .iter()
        .skip(before_messages)
        .cloned()
        .collect();
    let ingest = |client: &crate::AppClient, event: &nostr_sdk::prelude::Event| {
        let transport_event: transport_nostr_peeler::NostrTransportEvent =
            serde_json::from_str(&serde_json::to_string(event).unwrap()).unwrap();
        cgka_traits::TransportDelivery {
            account_id: client.runtime.session().self_id(),
            group_id_hint: None,
            message: transport_event.to_transport_message().unwrap(),
            received_at: cgka_traits::Timestamp(unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::Group,
                endpoint: Some(cgka_traits::TransportEndpoint(relay_url.clone())),
                subscription_id: None,
                wire: None,
            },
        }
    };
    for event in &future_events {
        let delivery = ingest(&alice_direct, event);
        assert!(matches!(
            alice_direct
                .runtime
                .ingest_delivery(&delivery)
                .await
                .unwrap()
                .outcome,
            cgka_traits::ingest::IngestOutcome::TransportDeferred { .. }
        ));
    }

    let storage = alice_app
        .account_storage(&alice_acc.label)
        .unwrap()
        .app_storage();
    storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch: epoch_n,
        }])
        .unwrap();

    // Advance Alice by only Commit 1 (N -> N + 1) without running handoff yet.
    let commit_1_delivery = ingest(&alice_direct, &commit_1_event);
    alice_direct
        .runtime
        .ingest_delivery(&commit_1_delivery)
        .await
        .unwrap();
    assert_eq!(
        alice_direct
            .runtime
            .group_record(&group_id)
            .unwrap()
            .epoch
            .0,
        epoch_n + 1
    );

    let bound = super::PassBound {
        deadline: tokio::time::Instant::now() + Duration::from_secs(5),
        stop: tokio_util::sync::CancellationToken::new(),
        repair_until: Some(unix_now_seconds()),
    };
    let outcome = alice_direct
        .settle_ready_group_convergence_only(&group_id, &bound)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        GroupCatchUpOutcome::TimedOut,
        "settle_ready_group_convergence_only must return TimedOut (never CaughtUp) when handoff re-arms N + 1"
    );
    let gap_after = storage
        .recovery_epoch_gap(group_id.as_slice())
        .unwrap()
        .expect("epoch gap must remain armed");
    assert_eq!(
        gap_after.stalled_epoch,
        epoch_n + 1,
        "handoff must advance the durable epoch-gap row to N + 1"
    );

    drop(alice_direct);
    relay.shutdown();
}

/// Regression for #3351 (rank #13 flake in #5130 catch-up): when a newly
/// admitted Commit opens a collecting convergence pass (`pass_delay > 0`) while
/// un-swept deferred-peel rows also report `deferred_peel_cutoff_delay_ms ==
/// Some(0)` (e.g. after restart), `convergence_schedule_state` folds the
/// deferred-peel check into `Ready`. `settle_group_convergence_within` must
/// still wait out the active convergence pass and settle the Commit instead of
/// returning `StillBehind` after an unprogressed deferred-peel scan at the old
/// epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settle_group_convergence_within_waits_for_collecting_pass_despite_ready_deferred_peels() {
    let write = RecordGroupWrites::default();
    let relay = crate::tests::limited_relay::app_relay_builder()
        .write_policy(write.clone())
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let alice_acc = crate::AccountHome::open(alice_dir.path())
        .create_account("alice")
        .unwrap();
    let bob_acc = crate::AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();

    // Long enough that `pass_delay` stays strictly positive across setup and
    // any immediate deferred-peel sweep, while well inside the catch-up budget.
    let config = MarmotAppConfig::white_noise()
        .with_allow_loopback_relay_endpoints(true)
        .with_dev_settlement_quiescence_ms(150);
    let alice_app = MarmotApp::with_relay_and_config(alice_dir.path(), &relay_url, config.clone());
    let bob_app = MarmotApp::with_relay_and_config(bob_dir.path(), &relay_url, config);

    let mut bob_direct = bob_app.client(&bob_acc.label).await.unwrap();
    bob_direct.publish_key_package().await.unwrap();
    let mut alice_direct = alice_app.client(&alice_acc.label).await.unwrap();
    alice_direct.publish_key_package().await.unwrap();
    let group_id = alice_direct
        .create_group_with_options(
            "collecting-with-deferred-peels",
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

    let epoch_n = alice_direct
        .runtime
        .group_record(&group_id)
        .unwrap()
        .epoch
        .0;
    let before_commit = write.accepted_group_events.lock().unwrap().len();
    bob_direct
        .update_group_profile(&group_id, Some("bob-commit-1"), Some(""))
        .await
        .unwrap();
    let commit_event = write
        .accepted_group_events
        .lock()
        .unwrap()
        .get(before_commit)
        .cloned()
        .expect("Commit 1 event");

    let before_messages = write.accepted_group_events.lock().unwrap().len();
    for idx in 0..9 {
        bob_direct
            .send(&group_id, format!("deferred-msg-{idx}").as_bytes())
            .await
            .unwrap();
    }
    drop(bob_direct);

    let future_events: Vec<nostr_sdk::prelude::Event> = write
        .accepted_group_events
        .lock()
        .unwrap()
        .iter()
        .skip(before_messages)
        .cloned()
        .collect();
    let ingest = |client: &crate::AppClient, event: &nostr_sdk::prelude::Event| {
        let transport_event: transport_nostr_peeler::NostrTransportEvent =
            serde_json::from_str(&serde_json::to_string(event).unwrap()).unwrap();
        cgka_traits::TransportDelivery {
            account_id: client.runtime.session().self_id(),
            group_id_hint: None,
            message: transport_event.to_transport_message().unwrap(),
            received_at: cgka_traits::Timestamp(unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::Group,
                endpoint: Some(cgka_traits::TransportEndpoint(relay_url.clone())),
                subscription_id: None,
                wire: None,
            },
        }
    };
    for event in &future_events {
        let delivery = ingest(&alice_direct, event);
        assert!(matches!(
            alice_direct
                .runtime
                .ingest_delivery(&delivery)
                .await
                .unwrap()
                .outcome,
            cgka_traits::ingest::IngestOutcome::TransportDeferred { .. }
        ));
    }

    let storage = alice_app
        .account_storage(&alice_acc.label)
        .unwrap()
        .app_storage();
    storage
        .arm_epoch_backfill_intents(&[StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group_id.as_slice()),
            stalled_epoch: epoch_n,
        }])
        .unwrap();

    // Reopen Alice so the deferred-peel sweep continuation starts fresh
    // (`deferred_peel_cutoff_delay_ms == Some(0)`), matching a restarted
    // session.
    drop(alice_direct);
    let mut alice_direct = alice_app.client(&alice_acc.label).await.unwrap();

    // Ingest Commit 1 into the collecting convergence pass (`pass_delay > 0`)
    // while deferred peels are also due (`deferred_peel_cutoff_delay_ms ==
    // Some(0)`), so `convergence_schedule_state` reports `Ready`.
    let commit_delivery = ingest(&alice_direct, &commit_event);
    alice_direct
        .runtime
        .ingest_delivery(&commit_delivery)
        .await
        .unwrap();
    let pass_delay = alice_direct
        .runtime
        .prepare_convergence_cutoff_delay_ms(&group_id)
        .unwrap();
    assert!(
        pass_delay.is_some_and(|ms| ms > 0),
        "Commit 1 must open an active collecting pass, got {pass_delay:?}"
    );
    assert_eq!(
        alice_direct
            .runtime
            .deferred_peel_cutoff_delay_ms(&group_id)
            .unwrap(),
        Some(0),
        "reopened deferred peels must report ready ahead of the collecting pass"
    );
    assert_eq!(
        alice_direct.convergence_schedule_state(&group_id).unwrap(),
        crate::client::sync::ConvergenceScheduleState::Ready,
        "ready deferred peels fold the collecting pass into Ready"
    );

    let bound = super::PassBound {
        deadline: tokio::time::Instant::now() + Duration::from_secs(5),
        stop: tokio_util::sync::CancellationToken::new(),
        repair_until: Some(unix_now_seconds()),
    };
    let outcome = alice_direct
        .settle_group_convergence_within(&group_id, &bound)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        GroupCatchUpOutcome::CaughtUp,
        "settle_group_convergence_within must wait out the collecting pass and settle Commit 1"
    );
    assert_eq!(
        alice_direct
            .runtime
            .group_record(&group_id)
            .unwrap()
            .epoch
            .0,
        epoch_n + 1,
        "Alice must advance to N + 1"
    );
    let messages = alice_app.messages(&alice_acc.label).unwrap();
    for idx in 0..9 {
        let expected = format!("deferred-msg-{idx}");
        assert!(
            messages.iter().any(|message| message.plaintext == expected),
            "deferred N + 1 message {expected} must decrypt after Commit 1 settles"
        );
    }
    assert!(
        storage
            .recovery_epoch_gap(group_id.as_slice())
            .unwrap()
            .is_none(),
        "resolved epoch gap must clear after settlement"
    );

    drop(alice_direct);
    relay.shutdown();
}

//! An idle account with device groups on runs session maintenance only when
//! a device-group pass has work: at its own stored time, or 15 s after the
//! last run while it owes work with no time (mdk#3265). Before, device
//! groups kept the 15 s retry owed on every account, linked or not.

use super::*;
use crate::RuntimePerformanceOperation as RuntimeOp;
use crate::tests::sign_ins::commit_roster;
use cgka_traits::app_components::AccountEntryV1;
use storage_sqlite::DeviceRenameRecord;

/// How long each test watches an idle account.
const IDLE_MINUTES: u64 = 10;

/// How many times `operation` has completed in `runtime`.
fn completed(runtime: &MarmotAppRuntime, operation: RuntimeOp) -> u64 {
    runtime
        .app_performance_snapshot()
        .runtime_operations
        .into_iter()
        .find(|snapshot| snapshot.operation == operation)
        .expect("every runtime operation is exported")
        .completed
}

/// Whether `operation` is running in `runtime` now.
fn in_flight(runtime: &MarmotAppRuntime, operation: RuntimeOp) -> bool {
    runtime
        .app_performance_snapshot()
        .runtime_operations
        .into_iter()
        .any(|snapshot| snapshot.operation == operation && snapshot.in_flight > 0)
}

/// Moves the worker's clock on by 15 s through a paused clock barrier so
/// ready timers drain before any command can enter the biased `select!`, then
/// fences on the worker and waits until no maintenance run is in flight.
async fn idle_tick(runtime: &MarmotAppRuntime) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(15)).await;
    // Park on strictly later paused timers so Tokio's current-thread scheduler
    // drains every worker timer due at or before +15 s (including timers
    // rounded up by Tokio's 1 ms timer wheel) before resuming or sending a
    // round-trip command.
    tokio::time::sleep(Duration::from_millis(1)).await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    tokio::time::resume();
    crate::worker_fences::worker_round_trip(runtime, "alice")
        .await
        .expect("worker round trip after clock advance");
    tokio::time::timeout(Duration::from_secs(60), async {
        while in_flight(runtime, RuntimeOp::WorkerMaintenanceDue) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("any triggered maintenance completes");
}

/// Starts `runtime`'s accounts, lets their startup maintenance settle, then
/// watches [`IDLE_MINUTES`] of idle ticks. Returns, for each maintenance
/// run in that window, how many seconds into it the run came.
async fn idle_maintenance_runs(runtime: &MarmotAppRuntime) -> Vec<u64> {
    runtime.reconcile_accounts().await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        while completed(runtime, RuntimeOp::WorkerMaintenanceDue) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the worker runs maintenance as it opens");
    // Startup work can owe a retry or two: settle until four ticks in a row
    // run no maintenance, or give up and let the window below show it.
    let mut quiet = 0;
    for _ in 0..12 {
        let before = completed(runtime, RuntimeOp::WorkerMaintenanceDue);
        idle_tick(runtime).await;
        quiet = if completed(runtime, RuntimeOp::WorkerMaintenanceDue) == before {
            quiet + 1
        } else {
            0
        };
        if quiet == 4 {
            break;
        }
    }
    let mut runs = Vec::new();
    for tick in 1..=IDLE_MINUTES * 4 {
        let before = completed(runtime, RuntimeOp::WorkerMaintenanceDue);
        idle_tick(runtime).await;
        let after = completed(runtime, RuntimeOp::WorkerMaintenanceDue);
        runs.extend(std::iter::repeat_n(tick * 15, (after - before) as usize));
    }
    runs
}

/// An account that is not linked, with device groups on, runs no
/// maintenance for ten idle minutes: it has no chat, so no component
/// recheck, and its sign-in check is hours away. Device groups kept its
/// 15 s retry owed, so it ran every 15 s.
#[tokio::test(flavor = "current_thread")]
async fn an_unlinked_account_runs_no_idle_maintenance() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = device_group_app_on(&dir, relay, MarmotDeployment::neutral());
    assert!(app.device_groups_enabled());
    let runtime = MarmotAppRuntime::new(app);
    let runs = idle_maintenance_runs(&runtime).await;
    runtime.shutdown().await;
    assert_eq!(
        runs,
        Vec::<u64>::new(),
        "an idle unlinked account runs no maintenance for {IDLE_MINUTES} minutes"
    );
}

fn close_devices(devices: Devices) -> ([tempfile::TempDir; 2], Arc<ScriptedPushRelayClient>) {
    drop((devices.phone, devices.laptop));
    devices.phone_app.close_storage().unwrap();
    devices.laptop_app.close_storage().unwrap();
    (devices._dirs, devices.relay)
}

/// A linked account whose device group is settled runs no maintenance for
/// ten idle minutes but the device group's 10-minute component recheck: its
/// heartbeat went out at link time and is next due in an hour, and its
/// small-state broadcast in a day. Device groups kept its 15 s retry owed.
///
/// The devices link on a multi-threaded runtime, as their fixtures need;
/// the phone's runtime then starts on a single-threaded one whose clock the
/// test moves.
#[test]
fn a_settled_linked_account_runs_no_idle_maintenance() {
    let setup = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (dirs, relay) = setup.block_on(async {
        let (devices, _) = boxed(settled_linked_devices).await;
        close_devices(devices)
    });
    drop(setup);
    // Tokio only pauses and advances time on a current-thread runtime (`idle_maintenance_runs` pauses the clock).
    let idle = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let runs = idle.block_on(async {
        let phone_app = device_group_app_on(&dirs[0], relay, MarmotDeployment::neutral());
        let runtime = MarmotAppRuntime::new(phone_app);
        let runs = idle_maintenance_runs(&runtime).await;
        runtime.shutdown().await;
        runs
    });
    assert!(
        runs.len() <= 1,
        "an idle settled linked account runs only its 10-minute component recheck \
         in {IDLE_MINUTES} minutes, not maintenance at {runs:?} s"
    );
}

/// A linked account whose device-group work comes due runs it then: its
/// next heartbeat, an hour after the last, goes out at that second, not at
/// the next 15 s retry. Real time: the worker reads due times as wall
/// seconds, which a paused clock never reaches.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_accounts_heartbeat_goes_out_when_it_is_due() {
    let (devices, group) = boxed(settled_linked_devices).await;
    let (_dirs, relay) = close_devices(devices);
    // Reopen with immediate maintenance timing so this test verifies exact-second
    // worker wakeup without waiting up to 15 minutes for random heartbeat jitter.
    let phone_app = device_group_app_with(
        &_dirs[0],
        relay,
        device_group_config(MarmotDeployment::neutral())
            .with_dev_maintenance_timing(marmot_session::MaintenanceTiming::immediate()),
    );
    let runtime = MarmotAppRuntime::new(phone_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    // Counted from the end of the worker's first maintenance run, just past
    // one 15 s retry step from either its start or its end: unless that run
    // took 9 s or more, the retry after it comes 9 s or more late.
    tokio::time::timeout(Duration::from_secs(60), async {
        while completed(&runtime, RuntimeOp::WorkerMaintenanceDue) == 0
            || in_flight(&runtime, RuntimeOp::WorkerMaintenanceDue)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the worker runs maintenance as it opens");
    let storage = phone_app.account_storage("alice").unwrap().app_storage();
    let due = crate::unix_now_seconds() + 16;
    storage
        .put_device_heartbeat_sent(Some(&storage_sqlite::DeviceHeartbeatSent {
            group_id_hex: hex::encode(group.as_slice()),
            sent_at: due - crate::client::device_heartbeats::HEARTBEAT_INTERVAL_SECS,
        }))
        .unwrap();
    // A command the worker serves re-reads when maintenance is next due.
    runtime.pause_maintenance("alice").await.unwrap();
    runtime.resume_maintenance("alice").await.unwrap();
    let sent = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(sent) = storage.device_heartbeat_sent().unwrap()
                && sent.sent_at >= due
            {
                break sent.sent_at;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    runtime.shutdown().await;
    let sent = sent.expect("the heartbeat goes out");
    assert!(
        sent <= due + 5,
        "the heartbeat due at {due} goes out then, not {} s later at a retry",
        sent - due
    );
}

/// A paused maintenance run commits nothing to the device group, whatever
/// this device owes it: taking over the backups from a writer that is gone,
/// unlinking a device that moved to another group, and making a lost rename
/// again all wait for the runs after `resume_maintenance`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paused_run_commits_nothing_to_the_device_group() {
    let (devices, group) = boxed(settled_linked_devices).await;
    let Devices {
        _dirs,
        phone_app,
        mut phone,
        laptop,
        ..
    } = devices;
    let (phone_slot, laptop_slot) = (slot_of(&phone), slot_of(&laptop));
    let entries = roster(&phone, &group).devices;
    phone.runtime.session().write_moved_status_for_tests();
    let moved = DeviceEntryV1 {
        status: DeviceStatusV1::Moved,
        ..entries[&laptop_slot].clone()
    };
    commit_roster(
        &mut phone,
        &group,
        vec![
            DeviceRosterOperationV1::SetDevice(laptop_slot, moved),
            DeviceRosterOperationV1::SetAccount(AccountEntryV1 {
                backup_writer: Some(laptop_slot),
                recovery_public_key: Some(vec![7; 32]),
            }),
        ],
    )
    .await;
    alice_storage(&phone_app)
        .put_device_rename(&DeviceRenameRecord {
            slot_id_hex: hex::encode(phone_slot),
            label: "Phone".into(),
            settings: None,
            written: vec![[7; 16]],
            replaced: vec![entries[&phone_slot].rename_id],
        })
        .unwrap();
    let epoch = |phone: &AppClient| phone.runtime.group_record(&group).unwrap().epoch;
    let settled = epoch(&phone);

    phone.pause_maintenance();
    phone.run_due_maintenance().await.unwrap();
    assert_eq!(epoch(&phone), settled);

    phone.resume_maintenance();
    for _ in 0..3 {
        phone.run_due_maintenance().await.unwrap();
    }
    let after = roster(&phone, &group);
    assert_eq!(after.account.backup_writer, Some(phone_slot));
    assert!(!after.devices.contains_key(&laptop_slot));
    assert_eq!(after.devices[&phone_slot].label, "Phone");
}

/// With device groups enabled, a paused worker reconnect with an unannounced
/// prepared KeyPackage replacement and a pending strict-cutover marker must
/// not author a device-group roster announcement commit while paused; once
/// `resume_maintenance` runs, the announcement commit and KeyPackage
/// publication complete (`mdk#2923`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_reconnect_defers_unannounced_prepared_cutover_without_device_group_commit() {
    use cgka_traits::storage::{GroupStorage as _, MaintenanceStorage as _};

    let (devices, group) = boxed(settled_linked_devices).await;
    let Devices {
        _dirs,
        relay,
        phone_app,
        mut phone,
        laptop,
        ..
    } = devices;
    // Stage a non-obsolete pending_replacement without announcing it in the
    // device group: calling `runtime.publish_fresh_key_package` directly stages
    // the candidate and returns `KeyPackageAnnouncementPending`.
    let err = phone
        .runtime
        .publish_fresh_key_package()
        .await
        .expect_err("unannounced candidate must wait for device-group roster announcement");
    assert!(
        matches!(
            err,
            marmot_session::AccountError::KeyPackageAnnouncementPending
        ),
        "expected KeyPackageAnnouncementPending, got {err:?}"
    );
    drop((phone, laptop));

    let account = phone_app.account_home().account("alice").unwrap();
    let storage = phone_app.account_storage("alice").unwrap();
    let mut lifecycle = storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .expect("phone lifecycle");
    let prepared_ref = lifecycle
        .pending_replacement
        .as_ref()
        .expect("unannounced pending_replacement staged")
        .key_package_ref
        .clone();
    // Clear the prior current KeyPackage so strict-cutover open maintenance
    // sees a non-current lifecycle and must drive the staged replacement.
    lifecycle.current_key_package = None;
    lifecycle.current_key_package_ref = None;
    storage
        .put_key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID, &lifecycle)
        .unwrap();
    let epoch_before = storage.get_group(&group).unwrap().epoch;

    // Hold publishes unavailable while starting the worker so initial open
    // cannot announce or publish before we pause maintenance.
    relay.fail_publishes_as_unavailable();
    let runtime = MarmotAppRuntime::new(phone_app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.pause_maintenance("alice").await.unwrap();
    relay.allow_publishes();

    // Mark a strict-cutover replacement pending and trigger a real reconnect
    // while maintenance is paused.
    assert!(phone_app.mark_key_package_cutover_replacement_pending("alice"));
    assert_eq!(
        storage.get_group(&group).unwrap().epoch,
        epoch_before,
        "device group epoch unchanged before paused reconnect"
    );

    crate::runtime::tests::trigger_worker_reconnect(&runtime, &account.account_id_hex).await;

    // Paused reconnect must not have authored a roster-announcement commit or
    // cleared the pending cutover marker.
    assert_eq!(
        storage.get_group(&group).unwrap().epoch,
        epoch_before,
        "paused reconnect must not author a device-group announcement commit"
    );
    assert!(
        phone_app.key_package_cutover_replacement_pending("alice"),
        "unannounced cutover replacement stays pending while paused"
    );
    let during_pause = storage
        .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .unwrap()
        .expect("lifecycle during pause");
    assert_eq!(
        during_pause
            .pending_replacement
            .as_ref()
            .map(|pending| pending.key_package_ref.as_slice()),
        Some(prepared_ref.as_slice()),
        "unannounced prepared candidate remains staged while paused"
    );

    // Resuming maintenance re-runs deferred open-time maintenance, authoring
    // the announcement commit and publishing the prepared KeyPackage.
    runtime.resume_maintenance("alice").await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let current = storage
                .key_package_lifecycle(cgka_traits::DEFAULT_CIPHERSUITE_ID)
                .unwrap()
                .expect("lifecycle after resume");
            if current.pending_replacement.is_none()
                && current.current_key_package_ref.as_deref() == Some(prepared_ref.as_slice())
                && !phone_app.key_package_cutover_replacement_pending("alice")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("resume_maintenance announces and publishes the deferred cutover candidate");
    assert!(
        storage.get_group(&group).unwrap().epoch > epoch_before,
        "resume_maintenance authored the device-group roster announcement commit"
    );
    runtime.shutdown_and_close().await.unwrap();
}

//! Real OS subprocess `SIGKILL` crash-recovery tests across the device-group
//! link cancel and Welcome-withdrawal boundaries (mdk#3809, #3946).

use std::path::{Path, PathBuf};

use super::*;
use crate::tests::sigkill_child::{SigkillChild, signal_ready_and_block};

const CHILD_CASE_ENV: &str = "MDK_DEVICE_LINK_SIGKILL_CASE";
const CHILD_DIR_ENV: &str = "MDK_DEVICE_LINK_SIGKILL_DIR";
const CHILD_TEST_NAME: &str = "tests::device_pairing::sigkill_recovery::device_link_sigkill_child";
const RELAY_EVENTS_FILE: &str = "sigkill_relay_events.json";

pub(super) fn pairing_app_at(dir: &Path, relay: Arc<ScriptedPushRelayClient>) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir,
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_dev_settlement_quiescence_ms(0)
            .with_dev_scheduled_convergence_delay_ms(0)
            .with_device_groups(true),
    )
    .with_test_relay_client(relay)
}

async fn open_pairing_pair_in(
    phone_dir: &Path,
    laptop_dir: &Path,
) -> (
    Arc<ScriptedPushRelayClient>,
    MarmotApp,
    AppClient,
    MarmotApp,
    AppClient,
) {
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let phone_home = AccountHome::open(phone_dir);
    let alice_id = phone_home.create_account("alice").unwrap().account_id_hex;
    let secret = phone_home
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    AccountHome::open(laptop_dir)
        .import_account("alice", &secret)
        .unwrap();

    let phone_app = pairing_app_at(phone_dir, relay.clone());
    let laptop_app = pairing_app_at(laptop_dir, relay.clone());
    remember_test_member_inbox(&phone_app, &alice_id, "wss://relay.example");
    remember_test_member_inbox(&laptop_app, &alice_id, "wss://relay.example");

    let mut phone_client = boxed(|| phone_app.client("alice")).await.unwrap();
    boxed(|| published_key_package(&mut phone_client, &relay)).await;
    let mut laptop_client = boxed(|| laptop_app.client("alice")).await.unwrap();
    boxed(|| published_key_package(&mut laptop_client, &relay)).await;
    (relay, phone_app, phone_client, laptop_app, laptop_client)
}

fn assert_cancel_marker_present_and_private(marker_path: &Path, case: &str) {
    assert!(
        marker_path.exists(),
        "{case}: durable cancel marker must survive OS SIGKILL on disk"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(marker_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{case}: cancel marker must remain 0o600");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "spawned by device_pairing sigkill recovery tests"]
async fn device_link_sigkill_child() {
    let Ok(case) = std::env::var(CHILD_CASE_ENV) else {
        return;
    };
    let dir = PathBuf::from(std::env::var_os(CHILD_DIR_ENV).expect("child dir env"));

    match case.as_str() {
        // Active in-memory `new_device.joining` cancel path: phone commits and
        // publishes the real MLS Welcome to the relay before laptop cancels;
        // laptop persists `.device-link-cancel.json`, then faults right before
        // withdrawing `cgka_device_group_welcome_expectations`.
        "active_joining_cancel_before_expectation_delete" => {
            let phone_dir = dir.join("phone");
            let laptop_dir = dir.join("laptop");
            std::fs::create_dir_all(&phone_dir).unwrap();
            std::fs::create_dir_all(&laptop_dir).unwrap();
            let (relay, phone_app, phone_client, laptop_app, laptop_client) =
                open_pairing_pair_in(&phone_dir, &laptop_dir).await;
            let mut phone = Device {
                _dir: tempfile::tempdir_in(&dir).unwrap(),
                app: phone_app,
                client: phone_client,
                cursor: 0,
            };
            let mut laptop = Device {
                _dir: tempfile::tempdir_in(&dir).unwrap(),
                app: laptop_app,
                client: laptop_client,
                cursor: 0,
            };
            join_until_welcome(&relay, &mut phone, &mut laptop).await;
            // Phone takes laptop's confirmation and publishes the Welcome onto
            // `relay`, without delivering it to laptop yet.
            phone.step(&relay).await;
            let group = phone.trusted_group().unwrap();
            let published = relay.published_events.lock().unwrap().clone();
            std::fs::write(
                dir.join(RELAY_EVENTS_FILE),
                serde_json::to_vec(&published).unwrap(),
            )
            .unwrap();

            let fault = linked_device_chats::account_database(&laptop.app);
            fault
                .execute_batch(
                    "CREATE TRIGGER fail_cancel_expectation
                     BEFORE DELETE ON cgka_device_group_welcome_expectations
                     BEGIN
                         SELECT RAISE(ABORT, 'sigkill before expectation delete');
                     END;",
                )
                .unwrap();
            let cancelled = boxed(|| laptop.client.device_link(DeviceLinkOp::Cancel)).await;
            assert!(
                matches!(
                    cancelled,
                    Err(ref error) if error.to_string().contains("sigkill before expectation delete")
                ),
                "{case}: expected faulted cancel, got {cancelled:?}"
            );
            // Drop only the test trigger so the on-disk schema matches a real
            // kill at this boundary, keeping `laptop.client`, `laptop.app`,
            // SQLCipher WAL, and the root runtime lease live until OS SIGKILL.
            fault
                .execute_batch("DROP TRIGGER fail_cancel_expectation")
                .unwrap();
            drop(fault);

            signal_ready_and_block(&hex::encode(group.as_slice()));
        }
        // Post-restart surviving `AwaitingWelcome` cancel path: persists
        // `.device-link-cancel.json`, commits expectation deletion, then faults
        // right before removing the `device_groups` row and clearing the marker.
        "post_restart_cancel_before_row_delete" => {
            let relay = Arc::new(ScriptedPushRelayClient::default());
            let app = pairing_app_at(&dir, relay);
            let mut client = boxed(|| app.client("alice")).await.unwrap();
            let fault = linked_device_chats::account_database(&app);
            fault
                .execute_batch(
                    "CREATE TRIGGER fail_cancel_row
                     BEFORE DELETE ON device_groups
                     BEGIN
                         SELECT RAISE(ABORT, 'sigkill before device_group delete');
                     END;",
                )
                .unwrap();
            let cancelled = boxed(|| client.device_link(DeviceLinkOp::Cancel)).await;
            assert!(
                matches!(
                    cancelled,
                    Err(ref error) if error.to_string().contains("sigkill before device_group delete")
                ),
                "{case}: expected faulted cancel, got {cancelled:?}"
            );
            fault.execute_batch("DROP TRIGGER fail_cancel_row").unwrap();
            drop(fault);

            signal_ready_and_block(&case);
        }
        other => panic!("unknown device-link sigkill case: {other}"),
    }
}

/// Real OS `SIGKILL` during an active joining cancel right after persisting
/// `.device-link-cancel.json` and before `cgka_device_group_welcome_expectations`
/// is withdrawn reconciles on cold reopen and rejects a late arriving Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigkill_after_device_link_cancel_marker_before_withdrawal_rejects_late_welcome() {
    let case = "active_joining_cancel_before_expectation_delete";
    let root = tempfile::tempdir().unwrap();
    let dir_str = root.path().to_str().expect("utf-8 tempdir path");
    let child = SigkillChild::spawn(
        CHILD_TEST_NAME,
        &[(CHILD_CASE_ENV, case), (CHILD_DIR_ENV, dir_str)],
    );
    let group_hex = child.kill_when_ready();
    let group = GroupId::new(hex::decode(&group_hex).expect("valid group id hex"));

    let laptop_dir = root.path().join("laptop");
    let marker_path = AccountHome::open(&laptop_dir)
        .account_dir("alice")
        .join(".device-link-cancel.json");
    assert_cancel_marker_present_and_private(&marker_path, case);

    let published: Vec<NostrTransportEvent> =
        serde_json::from_slice(&std::fs::read(root.path().join(RELAY_EVENTS_FILE)).unwrap())
            .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    relay.published_events.lock().unwrap().extend(published);

    let reopened_app = pairing_app_at(&laptop_dir, relay.clone());
    let mut reopened_client = boxed(|| reopened_app.client("alice")).await.unwrap();
    {
        use cgka_traits::storage::DeviceGroupWelcomeStorage as _;
        assert!(
            !marker_path.exists(),
            "{case}: open-time reconciliation must clear the durable cancel marker"
        );
        assert!(
            reopened_app
                .account_storage("alice")
                .unwrap()
                .device_group_welcome_expectations()
                .unwrap()
                .is_empty(),
            "{case}: open-time reconciliation must withdraw the durable Welcome expectation"
        );
        assert!(
            reopened_app
                .account_storage("alice")
                .unwrap()
                .app_storage()
                .device_groups()
                .unwrap()
                .is_empty(),
            "{case}: open-time reconciliation must clear the AwaitingWelcome row"
        );
    }

    // Deliver all relay events including the real MLS Welcome phone published
    // for laptop's confirmed KeyPackage: laptop must reject it and never join.
    let mut cursor = 0;
    boxed(|| deliver_new(&mut reopened_client, &relay, &mut cursor)).await;
    let _ = boxed(|| reopened_client.device_link(DeviceLinkOp::Read))
        .await
        .unwrap();
    assert_eq!(
        reopened_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .device_group(&group_hex)
            .unwrap()
            .map(|record| record.trust),
        None,
        "{case}: late arriving Welcome must be rejected after SIGKILL reopen"
    );
    assert!(
        !reopened_client
            .runtime
            .live_group_ids()
            .unwrap()
            .contains(&group)
    );
    assert_eq!(reopened_client.trusted_device_group().unwrap(), None);

    let second_cancel = boxed(|| reopened_client.device_link(DeviceLinkOp::Cancel)).await;
    assert!(
        matches!(
            second_cancel,
            Err(AppError::DeviceGroupRefused("no_link_in_progress"))
        ),
        "{case}: link state must reconcile cleanly, got {second_cancel:?}"
    );
}

/// Real OS `SIGKILL` mid-withdrawal after `cgka_device_group_welcome_expectations`
/// is deleted and before the `AwaitingWelcome` row and cancel marker are cleared
/// reconciles on cold reopen and rejects a late arriving Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigkill_mid_device_link_withdrawal_after_expectation_delete_rejects_late_welcome() {
    let case = "post_restart_cancel_before_row_delete";
    let (relay, [mut phone, mut laptop]) = alice_devices::<2>().await;
    join_until_welcome(&relay, &mut phone, &mut laptop).await;

    let marker_path = laptop.cancel_marker();
    let Device {
        _dir: laptop_dir,
        app: laptop_app,
        client: laptop_client,
        cursor: laptop_cursor,
    } = laptop;
    drop(laptop_client);
    laptop_app.close_storage().unwrap();

    let dir_str = laptop_dir.path().to_str().expect("utf-8 tempdir path");
    let child = SigkillChild::spawn(
        CHILD_TEST_NAME,
        &[(CHILD_CASE_ENV, case), (CHILD_DIR_ENV, dir_str)],
    );
    let payload = child.kill_when_ready();
    assert_eq!(payload, case);

    assert_cancel_marker_present_and_private(&marker_path, case);

    let reopened_app = pairing_app_at(laptop_dir.path(), relay.clone());
    let reopened_client = boxed(|| reopened_app.client("alice")).await.unwrap();
    let mut laptop = Device {
        _dir: laptop_dir,
        app: reopened_app,
        client: reopened_client,
        cursor: laptop_cursor,
    };

    {
        use cgka_traits::storage::DeviceGroupWelcomeStorage as _;
        assert!(
            !marker_path.exists(),
            "{case}: open-time reconciliation must clear the durable cancel marker"
        );
        assert!(
            laptop
                .account_storage()
                .device_group_welcome_expectations()
                .unwrap()
                .is_empty(),
            "{case}: open-time reconciliation must leave no Welcome expectation"
        );
        assert!(
            laptop.storage().device_groups().unwrap().is_empty(),
            "{case}: open-time reconciliation must clear the orphaned AwaitingWelcome row"
        );
    }

    // Phone commits the link and publishes the real MLS Welcome; laptop must
    // reject it and never join.
    phone.step(&relay).await;
    let group = phone.trusted_group().unwrap();
    laptop.step(&relay).await;
    assert_eq!(
        laptop.trust(&group),
        None,
        "{case}: late arriving Welcome must be rejected after SIGKILL reopen"
    );
    assert!(!laptop.holds(&group));
    assert_eq!(laptop.trusted_group(), None);

    let second_cancel = boxed(|| laptop.client.device_link(DeviceLinkOp::Cancel)).await;
    assert!(
        matches!(
            second_cancel,
            Err(AppError::DeviceGroupRefused("no_link_in_progress"))
        ),
        "{case}: link state must reconcile cleanly, got {second_cancel:?}"
    );
}

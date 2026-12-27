//! Compile-time layout and debug-future stack-headroom regression guards (mdk#3294).

use std::mem::size_of;

use crate::client::{dummy_for_future_size as dummy, future_size};

/// Contract: core runtime handle and client types without `const` asserts
/// stay compact on the stack and inside async state machines (`MarmotApp`,
/// `AccountWorkerCommand`, `QueuedCommand`, and `ReadReply<()>` are enforced by
/// compile-time `const` asserts in `lib.rs`, `runtime/account_worker.rs`, and
/// `runtime/account_worker/command.rs`).
/// Regressions caught: adding large inline fields back onto `AppClient`,
/// `OpenAppAccount`, or `AccountManager`.
#[test]
fn core_runtime_types_stay_compact() {
    use crate::OpenAppAccount;
    use crate::client::AppClient;
    use crate::runtime::AccountManager;

    assert!(
        size_of::<AppClient>() <= 4_608,
        "AppClient grew to {} bytes (expected <= 4608)",
        size_of::<AppClient>()
    );
    assert!(
        size_of::<OpenAppAccount>() <= 1_024,
        "OpenAppAccount grew to {} bytes (expected <= 1024)",
        size_of::<OpenAppAccount>()
    );
    assert!(
        size_of::<AccountManager>() <= 1_024,
        "AccountManager grew to {} bytes (expected <= 1024)",
        size_of::<AccountManager>()
    );
}

/// Contract: high-fanout production async entry points heap-box heavy phase
/// futures rather than reserving redundant unoptimized debug stack slots.
/// Regressions caught: reintroducing multi-arm future duplication (such as
/// `SignOutStepPermit::run` tripling `leave_group_with_audit_context`),
/// constructing `Box::pin(async { ... })` locals before boxing, or unboxed
/// startup/reconnect/maintenance phases inside `run_app_runtime_account_worker`
/// and `MarmotApp::sync_account`.
#[test]
fn key_production_futures_stay_bounded_in_debug() {
    use crate::MarmotApp;
    use crate::client::AppClient;
    use crate::runtime::account_worker::account_worker_future_size;

    let due_maintenance = future_size(|| dummy::<&mut AppClient>().run_due_maintenance());
    assert!(
        due_maintenance <= 2_560,
        "AppClient::run_due_maintenance future grew to {due_maintenance} bytes (expected <= 2560)"
    );

    let leave_group = crate::client::leave_group_with_audit_context_future_size();
    assert!(
        leave_group <= 16_384,
        "AppClient::leave_group_with_audit_context future grew to {leave_group} bytes (expected <= 16384)"
    );

    let sync_account = future_size(|| dummy::<&MarmotApp>().sync_account(dummy()));
    assert!(
        sync_account <= 8_192,
        "MarmotApp::sync_account future grew to {sync_account} bytes (expected <= 8192)"
    );

    let worker = account_worker_future_size();
    assert!(
        worker <= 73_728,
        "run_app_runtime_account_worker future grew to {worker} bytes (expected <= 73728)"
    );
}

/// Contract: shared `device_group` async fixtures return boxed futures and the
/// multi-restart private-KeyPackage test stays comfortably below Tokio's
/// 2–4 MiB worker thread stacks in unoptimized debug builds.
/// Regressions caught: unboxed `settled_linked_devices` /
/// `tagging_devices_with_chats` fixtures or inline phase accumulation in
/// `a_shared_decline_keeps_native_leave_work_across_a_later_accept_and_restart`.
#[cfg(feature = "test-policy-overrides")]
#[test]
fn device_group_fixture_futures_stay_bounded_in_debug() {
    assert!(
        size_of::<super::device_group::Devices>() <= 10_240,
        "Devices grew to {} bytes (expected <= 10240)",
        size_of::<super::device_group::Devices>()
    );

    let settled = future_size(super::device_group::settled_linked_devices);
    assert!(
        settled <= 64,
        "settled_linked_devices future grew to {settled} bytes (expected <= 64)"
    );

    let with_chats = future_size(super::device_group::tagging_devices_with_chats::<1>);
    assert!(
        with_chats <= 64,
        "tagging_devices_with_chats::<1> future grew to {with_chats} bytes (expected <= 64)"
    );

    let decline_restart = future_size(
        super::device_group::private_key_packages::a_shared_decline_keeps_native_leave_work_across_a_later_accept_and_restart_body,
    );
    assert!(
        decline_restart <= 65_536,
        "a_shared_decline_... future grew to {decline_restart} bytes (expected <= 65536)"
    );
}

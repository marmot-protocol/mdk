use crate::MarmotStatus;
use crate::commands::{
    marmot_check_network_policy, marmot_client_load_network_policy,
    marmot_client_set_network_policy, marmot_load_network_policy, marmot_set_network_policy,
};
use crate::types::network::{
    MarmotNetworkCheckOutcome, MarmotNetworkMode, MarmotNetworkPolicy, MarmotNetworkPolicySave,
    MarmotNetworkStatus, marmot_network_status_free,
};
use marmot_uniffi::conversions::{NetworkModeFfi, NetworkStatusFfi};
use marmot_uniffi::{Marmot, MarmotKitError, SecretStore};
use std::ffi::CStr;
use std::sync::Arc;

fn policy(mode: MarmotNetworkMode, endpoint: &CStr) -> MarmotNetworkPolicy {
    MarmotNetworkPolicy {
        mode: mode as u32,
        proxy_endpoint: endpoint.as_ptr().cast_mut(),
        username: c"".as_ptr().cast_mut(),
        password: c"".as_ptr().cast_mut(),
        tor_egress: 0,
    }
}

#[test]
fn status_mirror_carries_no_credentials_and_frees_deeply() {
    let _guard = crate::memory::audit::test_lock();
    #[cfg(feature = "alloc-audit")]
    let start = crate::memory::audit::live_allocations();
    let value = MarmotNetworkStatus::from(NetworkStatusFfi {
        mode: NetworkModeFfi::Required,
        proxy_endpoint: Some("192.168.1.20:9050".into()),
        authenticated: true,
        tor_egress: true,
    });
    assert!(matches!(value.mode, MarmotNetworkMode::Required));
    assert!(value.authenticated && value.tor_egress);
    assert_eq!(
        unsafe { CStr::from_ptr(value.proxy_endpoint) }
            .to_str()
            .unwrap(),
        "192.168.1.20:9050"
    );
    unsafe { marmot_network_status_free(crate::memory::boxed(value)) };
    #[cfg(feature = "alloc-audit")]
    assert_eq!(crate::memory::audit::live_allocations(), start);
}

#[test]
fn invalid_policy_is_typed_and_null_outputs_are_refused() {
    let input = policy(MarmotNetworkMode::Required, c"invalid");
    let mut saved = MarmotNetworkPolicySave::SavedForRestart;
    assert_eq!(
        unsafe {
            marmot_set_network_policy(c"/unused".as_ptr(), c"unused".as_ptr(), &input, &mut saved)
        },
        MarmotStatus::InvalidNetworkPolicy
    );
    assert!(matches!(saved, MarmotNetworkPolicySave::SavedForRestart));
    assert_eq!(
        unsafe {
            marmot_set_network_policy(
                c"/unused".as_ptr(),
                c"unused".as_ptr(),
                &input,
                std::ptr::null_mut(),
            )
        },
        MarmotStatus::NullPointer
    );
    let mut out = std::ptr::dangling_mut();
    assert_eq!(
        unsafe { marmot_load_network_policy(std::ptr::null(), &mut out) },
        MarmotStatus::NullPointer
    );
    assert!(out.is_null());
    let _ = crate::status::take_last_error();
}

#[test]
fn out_of_range_mode_is_rejected_before_strings_are_read() {
    let input = MarmotNetworkPolicy {
        mode: u32::MAX,
        proxy_endpoint: std::ptr::null_mut(),
        username: std::ptr::null_mut(),
        password: std::ptr::null_mut(),
        tor_egress: 0,
    };
    let mut outcome = MarmotNetworkCheckOutcome::Tor;
    assert_eq!(
        unsafe { marmot_check_network_policy(&input, &mut outcome) },
        MarmotStatus::InvalidArgument
    );
    let _ = crate::status::take_last_error();
}

#[test]
fn candidate_check_reports_invalid_and_off_as_outcomes() {
    let mut outcome = MarmotNetworkCheckOutcome::Tor;
    let invalid = policy(MarmotNetworkMode::Required, c"127.0.0.1:0");
    assert_eq!(
        unsafe { marmot_check_network_policy(&invalid, &mut outcome) },
        MarmotStatus::Ok
    );
    assert!(matches!(
        outcome,
        MarmotNetworkCheckOutcome::InvalidCandidate
    ));
    let off = policy(MarmotNetworkMode::Off, c"");
    assert_eq!(
        unsafe { marmot_check_network_policy(&off, &mut outcome) },
        MarmotStatus::Ok
    );
    assert!(matches!(outcome, MarmotNetworkCheckOutcome::Off));
    assert_eq!(
        unsafe { marmot_check_network_policy(&off, std::ptr::null_mut()) },
        MarmotStatus::NullPointer
    );
    let _ = crate::status::take_last_error();
}

/// The policy calls never reach the secret store.
struct NoSecrets;
impl SecretStore for NoSecrets {
    fn has_secret_for_label(&self, _: String) -> Result<bool, MarmotKitError> {
        Ok(false)
    }
    fn has_secret_for_account_id(&self, _: String) -> Result<bool, MarmotKitError> {
        Ok(false)
    }
    fn write_secret(&self, _: String, _: String, _: String) -> Result<(), MarmotKitError> {
        unreachable!("network policy tests store no account secret")
    }
    fn load_secret(&self, _: String, _: String) -> Result<String, MarmotKitError> {
        unreachable!("network policy tests store no account secret")
    }
    fn remove_secret(&self, _: String, _: String) -> Result<(), MarmotKitError> {
        unreachable!("network policy tests store no account secret")
    }
}

/// Once shutdown has started, but before storage closes, the client methods
/// refuse rather than reach the still-open store, and the saved policy is
/// unchanged.
#[test]
fn client_policy_calls_are_refused_once_shutdown_starts() {
    let _guard = crate::memory::audit::test_lock();
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let marmot = Marmot::new_with_options(
        dir.path().to_str().unwrap().into(),
        Vec::new(),
        marmot_uniffi::RelayPolicyFfi::PublicOnly,
        Some(Arc::new(NoSecrets)),
        marmot_uniffi::marmot_deployment_white_noise(),
    )
    .unwrap();
    let client = crate::MarmotClient { runtime, marmot };
    let required = policy(MarmotNetworkMode::Required, c"127.0.0.1:9050");
    let mut saved = MarmotNetworkPolicySave::SavedForRestart;
    assert_eq!(
        unsafe { marmot_client_set_network_policy(&client, &required, &mut saved) },
        MarmotStatus::Ok
    );

    // Non-terminal shutdown stops admission and leaves storage open: the
    // window terminal shutdown spends before it closes storage.
    client.block_on(client.marmot.shutdown());
    assert!(!client.marmot.storage_is_closed());

    let off = policy(MarmotNetworkMode::Off, c"");
    assert_eq!(
        unsafe { marmot_client_set_network_policy(&client, &off, &mut saved) },
        MarmotStatus::RuntimeStopping
    );
    let _ = crate::status::take_last_error();
    let mut loaded = std::ptr::dangling_mut();
    assert_eq!(
        unsafe { marmot_client_load_network_policy(&client, &mut loaded) },
        MarmotStatus::RuntimeStopping
    );
    let _ = crate::status::take_last_error();
    assert!(loaded.is_null());

    client.block_on(client.marmot.shutdown_and_close()).unwrap();
    drop(client);
    let stored = marmot_uniffi::load_network_policy(dir.path().to_str().unwrap().into())
        .unwrap()
        .expect("the first save remains");
    assert_eq!(stored.mode, NetworkModeFfi::Required);
}

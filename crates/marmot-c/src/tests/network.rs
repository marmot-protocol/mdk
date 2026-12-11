use crate::MarmotStatus;
use crate::types::network::{
    MarmotNetworkCheckOutcome, MarmotNetworkMode, MarmotNetworkPolicy, MarmotNetworkPolicySave,
    MarmotNetworkStatus, marmot_network_status_free,
};
use crate::commands::{
    marmot_check_network_policy, marmot_load_network_policy, marmot_set_network_policy,
};
use marmot_uniffi::conversions::{NetworkModeFfi, NetworkStatusFfi};
use std::ffi::CStr;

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
        unsafe { CStr::from_ptr(value.proxy_endpoint) }.to_str().unwrap(),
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
    assert!(matches!(outcome, MarmotNetworkCheckOutcome::InvalidCandidate));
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

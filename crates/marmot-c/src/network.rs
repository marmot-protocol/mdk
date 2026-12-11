//! Installation-wide network policy controls. Set the policy before opening
//! a client. All input strings are borrowed; returned records are owned.

use std::ffi::c_char;

use marmot_uniffi::{
    NetworkCheckOutcomeFfi, NetworkModeFfi, NetworkPolicyFfi, NetworkPolicySaveFfi,
    NetworkStatusFfi,
};

use crate::macros::{CEnum, c_enum, c_mirror};
use crate::memory::{boxed, required_str};
use crate::status::status_from_error;
use crate::{MarmotStatus, ffi_guard, preflight_out, preflight_out_ptr};

c_enum! {
    /// Whether outbound connections go direct or through a required proxy.
    MarmotNetworkMode from NetworkModeFfi {
        Off,
        Required,
    }
}

c_enum! {
    /// What `marmot_set_network_policy` did with a valid policy.
    #[derive(Default)]
    MarmotNetworkPolicySave from NetworkPolicySaveFfi {
        #[default]
        Installed,
        SavedForRestart,
    }
}

c_enum! {
    /// Candidate-only network check result.
    #[derive(Default)]
    MarmotNetworkCheckOutcome from NetworkCheckOutcomeFfi {
        #[default]
        Off,
        InvalidCandidate,
        Tor,
        NotTor,
        ProxyUnreachable,
        Timeout,
        InvalidResponse,
    }
}

/// Borrowed policy input. Strings must be non-NULL valid UTF-8; empty
/// username/password selects an unauthenticated proxy. Required mode needs a
/// numeric IP:port endpoint with a nonzero port. No input memory is retained.
#[repr(C)]
pub struct MarmotNetworkPolicy {
    /// A `MarmotNetworkMode` discriminant.
    pub mode: u32,
    pub proxy_endpoint: *const c_char,
    pub username: *const c_char,
    pub password: *const c_char,
    pub tor_egress: u8,
}

c_mirror! {
    /// Installed policy without credentials. Free with
    /// `marmot_network_status_free`.
    MarmotNetworkStatus from NetworkStatusFfi,
    free marmot_network_status_free {
        copy mode: MarmotNetworkMode,
        opt_str proxy_endpoint,
        copy authenticated: bool,
        copy tor_egress: bool,
    }
}

pub(crate) unsafe fn policy_from_c(
    policy: *const MarmotNetworkPolicy,
) -> Result<marmot_uniffi::network::NetworkPolicyFfi, MarmotStatus> {
    let Some(policy) = (unsafe { policy.as_ref() }) else {
        crate::status::set_last_error("network policy argument was NULL");
        return Err(MarmotStatus::NullPointer);
    };
    let mode = match MarmotNetworkMode::from_c(policy.mode)? {
        MarmotNetworkMode::Off => NetworkModeFfi::Off,
        MarmotNetworkMode::Required => NetworkModeFfi::Required,
    };
    Ok(NetworkPolicyFfi {
        mode,
        proxy_endpoint: unsafe { required_str(policy.proxy_endpoint) }?,
        username: unsafe { required_str(policy.username) }?,
        password: unsafe { required_str(policy.password) }?,
        tor_egress: crate::memory::c_bool(policy.tor_egress),
    })
}

/// Validate and save a policy, then install it if this process has none yet.
/// `out_saved` reports `SAVED_FOR_RESTART` when this process already has a
/// different policy installed, or no usable one because an invalid
/// `WN_SOCKS5_*` environment was latched: the change applies from the next
/// launch. All input
/// strings are borrowed for this call.
///
/// # Safety
/// `root_path`, `keychain_service`, and all policy strings must be valid
/// non-NULL NUL-terminated UTF-8. `policy` must point to a readable record.
/// `out_saved` must be writable and is cleared before work begins.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_set_network_policy(
    root_path: *const c_char,
    keychain_service: *const c_char,
    policy: *const MarmotNetworkPolicy,
    out_saved: *mut MarmotNetworkPolicySave,
) -> MarmotStatus {
    ffi_guard(|| unsafe {
        if let Err(status) = preflight_out(out_saved) {
            return status;
        }
        let result = (|| {
            let root_path = required_str(root_path)?;
            let keychain_service = required_str(keychain_service)?;
            let policy = policy_from_c(policy)?;
            marmot_uniffi::set_network_policy(root_path, keychain_service, policy)
                .map_err(|error| status_from_error(&error))
        })();
        match result {
            Ok(saved) => {
                out_saved.write(saved.into());
                MarmotStatus::Ok
            }
            Err(status) => status,
        }
    })
}

/// Read the saved policy without installing it. Refused while a client is
/// open on `root_path`; use `marmot_client_load_network_policy` then. NULL
/// with OK means no saved override. Credentials are never returned; `authenticated` reports whether
/// the saved policy has them. Free a non-NULL result with
/// `marmot_network_status_free`. Credentials are read from the keychain
/// service that saved them.
///
/// # Safety
/// `root_path` must be valid NUL-terminated UTF-8; `out_policy` must be
/// writable and is cleared before work begins.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_load_network_policy(
    root_path: *const c_char,
    out_policy: *mut *mut MarmotNetworkStatus,
) -> MarmotStatus {
    ffi_guard(|| unsafe {
        if let Err(status) = preflight_out_ptr(out_policy) {
            return status;
        }
        let result = (|| {
            let root_path = required_str(root_path)?;
            marmot_uniffi::load_network_policy(root_path)
                .map(|policy| policy.map(|policy| boxed(MarmotNetworkStatus::from(policy))))
                .map_err(|error| status_from_error(&error))
        })();
        match result {
            Ok(policy) => {
                out_policy.write(policy.unwrap_or(std::ptr::null_mut()));
                MarmotStatus::Ok
            }
            Err(status) => status,
        }
    })
}

/// Report the policy installed in this process without credentials. NULL with
/// OK means nothing is installed yet; this never installs a policy. This does
/// not report route connectivity. Free a non-NULL result with
/// `marmot_network_status_free`.
///
/// # Safety
/// `out_status` must be writable and is cleared before work begins.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_network_status(
    out_status: *mut *mut MarmotNetworkStatus,
) -> MarmotStatus {
    ffi_guard(|| unsafe {
        if let Err(status) = preflight_out_ptr(out_status) {
            return status;
        }
        match marmot_uniffi::network_status() {
            Ok(Some(status)) => {
                out_status.write(boxed(status.into()));
                MarmotStatus::Ok
            }
            Ok(None) => MarmotStatus::Ok,
            Err(error) => status_from_error(&error),
        }
    })
}

/// Probe a candidate without installing it. Like the UniFFI call, every
/// candidate result is an outcome: an invalid policy is a successful call
/// carrying `MARMOT_NETWORK_CHECK_OUTCOME_INVALID_CANDIDATE`, and an
/// unreachable one carries `MARMOT_NETWORK_CHECK_OUTCOME_PROXY_UNREACHABLE`.
/// Only a malformed record (NULL pointer, invalid UTF-8, out-of-range mode)
/// or a NULL `out_outcome` returns an error status.
/// Blocks on the embedded runtime and never falls back to direct routing.
///
/// # Safety
/// `policy` must point to a readable record whose strings are valid for the
/// call. `out_outcome` must be writable and is cleared before work begins.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_check_network_policy(
    policy: *const MarmotNetworkPolicy,
    out_outcome: *mut MarmotNetworkCheckOutcome,
) -> MarmotStatus {
    ffi_guard(|| unsafe {
        if let Err(status) = preflight_out(out_outcome) {
            return status;
        }
        let policy = match policy_from_c(policy) {
            Ok(policy) => policy,
            Err(status) => return status,
        };
        out_outcome.write(marmot_uniffi::check_network_policy(policy).into());
        MarmotStatus::Ok
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::CFree;
    use std::ffi::CString;

    fn policy(mode: u32) -> MarmotNetworkPolicy {
        MarmotNetworkPolicy {
            mode,
            proxy_endpoint: c"127.0.0.1:1080".as_ptr(),
            username: c"".as_ptr(),
            password: c"".as_ptr(),
            tor_egress: 0,
        }
    }

    #[test]
    fn status_mirror_never_contains_credentials() {
        let _guard = crate::memory::audit::test_lock();
        let value = MarmotNetworkStatus::from(NetworkStatusFfi {
            mode: NetworkModeFfi::Required,
            proxy_endpoint: Some("127.0.0.1:1080".into()),
            authenticated: true,
            tor_egress: false,
        });
        assert_eq!(value.mode, MarmotNetworkMode::Required);
        assert!(value.authenticated);
        let endpoint = unsafe { std::ffi::CStr::from_ptr(value.proxy_endpoint) }
            .to_str()
            .unwrap();
        assert_eq!(endpoint, "127.0.0.1:1080");
        let ptr = boxed(value);
        unsafe { crate::memory::free_boxed(ptr) };
    }

    #[test]
    fn off_status_owns_a_null_endpoint() {
        let _guard = crate::memory::audit::test_lock();
        let mut value = MarmotNetworkStatus::from(NetworkStatusFfi {
            mode: NetworkModeFfi::Off,
            proxy_endpoint: None,
            authenticated: false,
            tor_egress: false,
        });
        assert!(value.proxy_endpoint.is_null());
        unsafe { value.free_in_place() };
    }

    #[test]
    fn invalid_mode_is_rejected_without_reading_other_fields() {
        let input = MarmotNetworkPolicy {
            mode: u32::MAX,
            proxy_endpoint: std::ptr::null(),
            username: std::ptr::null(),
            password: std::ptr::null(),
            tor_egress: 0,
        };
        assert!(matches!(
            unsafe { policy_from_c(&input) },
            Err(MarmotStatus::InvalidArgument)
        ));
        let _ = crate::status::take_last_error();
    }

    #[test]
    fn invalid_policy_and_null_outs_are_refused_before_any_write() {
        let root = c"/unused";
        let service = c"unused";
        let endpoint = CString::new("invalid").unwrap();
        let mut input = policy(MarmotNetworkMode::Required as u32);
        input.proxy_endpoint = endpoint.as_ptr();
        let mut saved = MarmotNetworkPolicySave::SavedForRestart;
        assert_eq!(
            unsafe {
                marmot_set_network_policy(root.as_ptr(), service.as_ptr(), &input, &mut saved)
            },
            MarmotStatus::InvalidNetworkPolicy
        );
        assert_eq!(saved, MarmotNetworkPolicySave::Installed);
        let _ = crate::status::take_last_error();
        assert_eq!(
            unsafe {
                marmot_set_network_policy(
                    root.as_ptr(),
                    service.as_ptr(),
                    &input,
                    std::ptr::null_mut(),
                )
            },
            MarmotStatus::NullPointer
        );
        let _ = crate::status::take_last_error();
        let mut out = std::ptr::null_mut();
        assert_eq!(
            unsafe { marmot_load_network_policy(std::ptr::null(), &mut out) },
            MarmotStatus::NullPointer
        );
        assert!(out.is_null());
    }

    #[test]
    fn an_invalid_candidate_is_an_outcome_as_in_uniffi() {
        let endpoint = CString::new("127.0.0.1:0").unwrap();
        let mut input = policy(MarmotNetworkMode::Required as u32);
        input.proxy_endpoint = endpoint.as_ptr();
        let mut outcome = MarmotNetworkCheckOutcome::Tor;
        assert_eq!(
            unsafe { marmot_check_network_policy(&input, &mut outcome) },
            MarmotStatus::Ok
        );
        assert_eq!(outcome, MarmotNetworkCheckOutcome::InvalidCandidate);
        let ffi = NetworkPolicyFfi {
            mode: NetworkModeFfi::Required,
            proxy_endpoint: "127.0.0.1:0".into(),
            username: String::new(),
            password: String::new(),
            tor_egress: false,
        };
        assert_eq!(
            marmot_uniffi::check_network_policy(ffi),
            NetworkCheckOutcomeFfi::InvalidCandidate
        );
    }

    #[test]
    fn off_check_needs_no_network_and_preflights_its_output() {
        let input = policy(MarmotNetworkMode::Off as u32);
        let mut outcome = MarmotNetworkCheckOutcome::Tor;
        assert_eq!(
            unsafe { marmot_check_network_policy(&input, &mut outcome) },
            MarmotStatus::Ok
        );
        assert_eq!(outcome, MarmotNetworkCheckOutcome::Off);
        outcome = MarmotNetworkCheckOutcome::Tor;
        assert_eq!(
            unsafe { marmot_check_network_policy(&input, std::ptr::null_mut()) },
            MarmotStatus::NullPointer
        );
        assert_eq!(outcome, MarmotNetworkCheckOutcome::Tor);
    }
}

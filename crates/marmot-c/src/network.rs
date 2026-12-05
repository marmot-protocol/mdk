//! The process network policy for C hosts. Mirrors UniFFI's `network`
//! module: set the policy before `marmot_client_new*` so no connection is
//! made under another policy, change it any time, read its status, and check
//! a candidate policy before applying it.

use std::ffi::c_char;

use marmot_uniffi::{
    NetworkCheckOutcomeFfi, NetworkChecker, NetworkPolicyFfi, NetworkProxyModeFfi, NetworkRouteFfi,
};

use crate::memory::{c_bool, optional_str, owned_c_string};
use crate::status::status_from_error;
use crate::{MarmotStatus, ffi_guard, preflight_out};

/// `MarmotNetworkPolicy.mode` values.
pub const MARMOT_NETWORK_MODE_OFF: u32 = 0;
pub const MARMOT_NETWORK_MODE_PREFERRED: u32 = 1;
pub const MARMOT_NETWORK_MODE_REQUIRED: u32 = 2;

/// A policy, borrowed for the call. Strings may be NULL (empty).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MarmotNetworkPolicy {
    /// One of `MARMOT_NETWORK_MODE_*`.
    pub mode: u32,
    /// Numeric `ip:port`, such as `192.168.1.20:9050`.
    pub proxy_endpoint: *const c_char,
    pub username: *const c_char,
    pub password: *const c_char,
    /// Nonzero: a separate random SOCKS5 login, and so Tor circuit, per
    /// account and per kind of anonymous traffic.
    pub isolate_circuits: u8,
}

/// The policy in force. Free `proxy_endpoint` with `marmot_string_free`.
#[repr(C)]
#[derive(Default)]
pub struct MarmotNetworkStatus {
    pub mode: u32,
    /// NULL when no proxy is in use.
    pub proxy_endpoint: *mut c_char,
    pub authenticated: u8,
    pub isolate_circuits: u8,
    /// 0 direct, 1 pending, 2 proxied, 3 degraded (Preferred fell back),
    /// 4 blocked (Required, proxy down).
    pub route: u32,
    pub generation: u64,
    pub host_configured: u8,
}

/// A connection check's result.
#[repr(C)]
#[derive(Default)]
pub struct MarmotNetworkCheck {
    /// 0 direct (nothing dialed), 1 Tor, 2 proxy but not Tor, 3 proxy
    /// unreachable, 4 authentication failed, 5 proxy could not connect,
    /// 6 timed out, 7 invalid response.
    pub outcome: u32,
    /// Tunnel latency in milliseconds, or -1 when no tunnel opened.
    pub latency_ms: i64,
}

unsafe fn read_policy(
    policy: *const MarmotNetworkPolicy,
) -> Result<NetworkPolicyFfi, MarmotStatus> {
    let Some(policy) = (unsafe { policy.as_ref() }) else {
        crate::status::set_last_error("network policy argument was NULL");
        return Err(MarmotStatus::NullPointer);
    };
    let mode = match policy.mode {
        MARMOT_NETWORK_MODE_OFF => NetworkProxyModeFfi::Off,
        MARMOT_NETWORK_MODE_PREFERRED => NetworkProxyModeFfi::Preferred,
        MARMOT_NETWORK_MODE_REQUIRED => NetworkProxyModeFfi::Required,
        _ => {
            crate::status::set_last_error("network mode out of range");
            return Err(MarmotStatus::InvalidArgument);
        }
    };
    let text = |ptr| unsafe { optional_str(ptr) }.map(Option::unwrap_or_default);
    Ok(NetworkPolicyFfi {
        mode,
        proxy_endpoint: text(policy.proxy_endpoint)?,
        username: text(policy.username)?,
        password: text(policy.password)?,
        isolate_circuits: c_bool(policy.isolate_circuits),
    })
}

/// Replace the process network policy. Call before the first
/// `marmot_client_new*`; later calls apply to the next connection and close
/// relay sockets opened under the old route.
/// # Safety
/// `policy` must be NULL or valid for the call; `out_generation` NULL or
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_set_network_policy(
    policy: *const MarmotNetworkPolicy,
    out_generation: *mut u64,
) -> MarmotStatus {
    ffi_guard(|| {
        let policy = match unsafe { read_policy(policy) } {
            Ok(policy) => policy,
            Err(status) => return status,
        };
        match marmot_uniffi::set_network_policy(policy) {
            Ok(generation) => {
                if let Some(out) = unsafe { out_generation.as_mut() } {
                    *out = generation;
                }
                MarmotStatus::Ok
            }
            Err(error) => status_from_error(&error),
        }
    })
}

/// Validate a policy without applying it or touching the network.
/// # Safety
/// `policy` must be NULL or valid for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_validate_network_policy(
    policy: *const MarmotNetworkPolicy,
) -> MarmotStatus {
    ffi_guard(|| {
        let policy = match unsafe { read_policy(policy) } {
            Ok(policy) => policy,
            Err(status) => return status,
        };
        match marmot_uniffi::validate_network_policy(policy) {
            Ok(()) => MarmotStatus::Ok,
            Err(error) => status_from_error(&error),
        }
    })
}

/// The policy in force and the route it is taking. Makes no connection.
/// # Safety
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_network_status(out: *mut MarmotNetworkStatus) -> MarmotStatus {
    ffi_guard(|| {
        if let Err(status) = unsafe { preflight_out(out) } {
            return status;
        }
        match marmot_uniffi::network_status() {
            Ok(status) => {
                let value = MarmotNetworkStatus {
                    mode: match status.mode {
                        NetworkProxyModeFfi::Off => MARMOT_NETWORK_MODE_OFF,
                        NetworkProxyModeFfi::Preferred => MARMOT_NETWORK_MODE_PREFERRED,
                        NetworkProxyModeFfi::Required => MARMOT_NETWORK_MODE_REQUIRED,
                    },
                    proxy_endpoint: status
                        .proxy_endpoint
                        .map_or(std::ptr::null_mut(), owned_c_string),
                    authenticated: u8::from(status.authenticated),
                    isolate_circuits: u8::from(status.isolate_circuits),
                    route: match status.route {
                        NetworkRouteFfi::Direct => 0,
                        NetworkRouteFfi::Pending => 1,
                        NetworkRouteFfi::Proxied => 2,
                        NetworkRouteFfi::Degraded => 3,
                        NetworkRouteFfi::Blocked => 4,
                    },
                    generation: status.generation,
                    host_configured: u8::from(status.host_configured),
                };
                unsafe { out.write(value) };
                MarmotStatus::Ok
            }
            Err(error) => status_from_error(&error),
        }
    })
}

/// Check `policy` without applying it, through its proxy only (see the
/// UniFFI `NetworkChecker.check`). Blocks up to 45 seconds; call it off any
/// UI thread. Needs no client, so it works before the first one exists.
/// # Safety
/// `policy` must be NULL or valid for the call; `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn marmot_check_network_policy(
    policy: *const MarmotNetworkPolicy,
    out: *mut MarmotNetworkCheck,
) -> MarmotStatus {
    ffi_guard(|| {
        if let Err(status) = unsafe { preflight_out(out) } {
            return status;
        }
        let policy = match unsafe { read_policy(policy) } {
            Ok(policy) => policy,
            Err(status) => return status,
        };
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(_) => {
                crate::status::set_last_error("network check runtime unavailable");
                return MarmotStatus::Runtime;
            }
        };
        let result = crate::block_on_handle(runtime.handle(), async {
            NetworkChecker::new()?.check(policy).await
        });
        crate::shutdown_client_runtime(runtime);
        match result {
            Ok(check) => {
                let value = MarmotNetworkCheck {
                    outcome: match check.outcome {
                        NetworkCheckOutcomeFfi::Direct => 0,
                        NetworkCheckOutcomeFfi::Tor => 1,
                        NetworkCheckOutcomeFfi::ProxyNotTor => 2,
                        NetworkCheckOutcomeFfi::ProxyUnreachable => 3,
                        NetworkCheckOutcomeFfi::AuthenticationFailed => 4,
                        NetworkCheckOutcomeFfi::ProxyCouldNotConnect => 5,
                        NetworkCheckOutcomeFfi::TimedOut => 6,
                        NetworkCheckOutcomeFfi::InvalidResponse => 7,
                    },
                    latency_ms: check
                        .latency_ms
                        .map_or(-1, |ms| i64::try_from(ms).unwrap_or(i64::MAX)),
                };
                unsafe { out.write(value) };
                MarmotStatus::Ok
            }
            Err(error) => status_from_error(&error),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn invalid_inputs_fail_before_anything_is_applied() {
        let endpoint = CString::new("tor.lan:9050").unwrap();
        let hostname = MarmotNetworkPolicy {
            mode: MARMOT_NETWORK_MODE_REQUIRED,
            proxy_endpoint: endpoint.as_ptr(),
            username: std::ptr::null(),
            password: std::ptr::null(),
            isolate_circuits: 1,
        };
        assert_eq!(
            unsafe { marmot_validate_network_policy(&hostname) },
            MarmotStatus::InvalidNetworkPolicy
        );
        let out_of_range = MarmotNetworkPolicy {
            mode: 7,
            ..hostname
        };
        assert_eq!(
            unsafe { marmot_validate_network_policy(&out_of_range) },
            MarmotStatus::InvalidArgument
        );
        assert_eq!(
            unsafe { marmot_validate_network_policy(std::ptr::null()) },
            MarmotStatus::NullPointer
        );
    }

    #[test]
    fn off_mode_check_dials_nothing() {
        let off = MarmotNetworkPolicy {
            mode: MARMOT_NETWORK_MODE_OFF,
            proxy_endpoint: std::ptr::null(),
            username: std::ptr::null(),
            password: std::ptr::null(),
            isolate_circuits: 0,
        };
        let mut check = MarmotNetworkCheck::default();
        assert_eq!(
            unsafe { marmot_check_network_policy(&off, &mut check) },
            MarmotStatus::Ok
        );
        assert_eq!(check.outcome, 0);
        assert_eq!(check.latency_ms, -1);
    }

    #[test]
    fn check_drives_the_socks_handshake() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = CString::new(listener.local_addr().unwrap().to_string()).unwrap();
        let proxy = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut hello = [0; 3];
            client.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, 0]);
            client.write_all(&[5, 255]).unwrap();
        });
        let policy = MarmotNetworkPolicy {
            mode: MARMOT_NETWORK_MODE_REQUIRED,
            proxy_endpoint: endpoint.as_ptr(),
            username: std::ptr::null(),
            password: std::ptr::null(),
            isolate_circuits: 0,
        };
        let mut check = MarmotNetworkCheck::default();
        assert_eq!(
            unsafe { marmot_check_network_policy(&policy, &mut check) },
            MarmotStatus::Ok
        );
        assert_eq!(check.outcome, 4);
        proxy.join().unwrap();
    }
}

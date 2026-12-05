//! The process network policy: how every relay socket and HTTP request
//! MarmotKit makes leaves the device.
//!
//! Hosts call [`set_network_policy`] before constructing any `Marmot` (so the
//! very first connection already follows it) and again whenever the user
//! changes it; a change applies to the next connection and closes relay
//! sockets opened under the old route. Nothing here touches the network
//! except [`NetworkChecker::check`].

use std::sync::Arc;

use transport_nostr_adapter::network_policy::{
    self as policy, NetworkPolicy, ProxyConfig, ProxyMode, RouteState,
};
use zeroize::Zeroizing;

use crate::MarmotKitError;

/// How strictly traffic is held to the proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkProxyModeFfi {
    /// Direct connections only.
    Off,
    /// Through the proxy while it answers. When the proxy itself cannot be
    /// reached, clearnet relays and media fall back to direct connections and
    /// the route reports `Degraded`. `.onion` destinations never fall back.
    Preferred,
    /// Through the proxy or not at all.
    Required,
}

impl From<NetworkProxyModeFfi> for ProxyMode {
    fn from(value: NetworkProxyModeFfi) -> Self {
        match value {
            NetworkProxyModeFfi::Off => Self::Off,
            NetworkProxyModeFfi::Preferred => Self::Preferred,
            NetworkProxyModeFfi::Required => Self::Required,
        }
    }
}

impl From<ProxyMode> for NetworkProxyModeFfi {
    fn from(value: ProxyMode) -> Self {
        match value {
            ProxyMode::Off => Self::Off,
            ProxyMode::Preferred => Self::Preferred,
            ProxyMode::Required => Self::Required,
        }
    }
}

/// The policy a host sets. `proxy_endpoint` is a numeric `ip:port`, such as
/// `127.0.0.1:9050` or `192.168.1.20:9050`; hostnames are refused, since
/// resolving one would itself be a DNS query made before the proxy is in
/// place. Leave both credentials empty for an anonymous proxy.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct NetworkPolicyFfi {
    pub mode: NetworkProxyModeFfi,
    /// Ignored when `mode` is `Off`; may then be empty.
    pub proxy_endpoint: String,
    #[uniffi(default = "")]
    pub username: String,
    #[uniffi(default = "")]
    pub password: String,
    /// Give each account, and each anonymous kind of traffic, its own random
    /// SOCKS5 credentials, so Tor builds a separate circuit for each and
    /// relays cannot link accounts by their shared exit. Fixed credentials
    /// above are then not sent. Recommended for Tor.
    #[uniffi(default = true)]
    pub isolate_circuits: bool,
}

impl std::fmt::Debug for NetworkPolicyFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkPolicyFfi")
            .field("mode", &self.mode)
            .field("isolate_circuits", &self.isolate_circuits)
            .finish_non_exhaustive()
    }
}

impl TryFrom<NetworkPolicyFfi> for NetworkPolicy {
    type Error = MarmotKitError;

    fn try_from(value: NetworkPolicyFfi) -> Result<Self, Self::Error> {
        let invalid = |details: &str| MarmotKitError::InvalidNetworkPolicy {
            details: details.to_owned(),
        };
        let mode: ProxyMode = value.mode.into();
        // Off ignores the proxy fields entirely: a half-typed address the
        // user left behind must not stop them turning the proxy off.
        let proxy = if mode == ProxyMode::Off {
            None
        } else {
            Some(ProxyConfig {
                addr: policy::parse_proxy_endpoint(value.proxy_endpoint.trim())
                    .map_err(|_| invalid("the proxy needs a numeric IP address and a port"))?,
                credentials: policy::credentials(
                    Zeroizing::new(value.username),
                    Zeroizing::new(value.password),
                )
                .map_err(|_| {
                    invalid(
                        "username and password must both be set (1 to 255 bytes) or both be empty",
                    )
                })?,
            })
        };
        let policy = NetworkPolicy {
            mode,
            proxy,
            isolate_circuits: value.isolate_circuits,
        };
        policy
            .validate()
            .map_err(|_| invalid("the policy is incomplete"))?;
        Ok(policy)
    }
}

/// How the last connections actually went.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkRouteFfi {
    /// Mode is off: direct connections.
    Direct,
    /// A proxy is set and nothing has dialed through it yet.
    Pending,
    /// The last proxied connection reached the proxy.
    Proxied,
    /// Preferred mode: the proxy did not answer, so clearnet traffic is going
    /// direct until it does.
    Degraded,
    /// Required mode: the proxy did not answer, so nothing connects.
    Blocked,
}

impl From<RouteState> for NetworkRouteFfi {
    fn from(value: RouteState) -> Self {
        match value {
            RouteState::Direct => Self::Direct,
            RouteState::Pending => Self::Pending,
            RouteState::Proxied => Self::Proxied,
            RouteState::Degraded => Self::Degraded,
            RouteState::Blocked => Self::Blocked,
        }
    }
}

/// The policy in force and how it is behaving. Never carries credentials.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct NetworkStatusFfi {
    pub mode: NetworkProxyModeFfi,
    /// `ip:port`, when a proxy is in use.
    pub proxy_endpoint: Option<String>,
    pub authenticated: bool,
    pub isolate_circuits: bool,
    pub route: NetworkRouteFfi,
    /// Increments with every policy change.
    pub generation: u64,
    /// Whether a host set this policy (rather than the `WN_SOCKS5_*`
    /// environment, or the direct default).
    pub host_configured: bool,
}

/// Replace the process network policy. Call it before the first `Marmot`
/// construction so no connection is ever made under another policy. Later
/// calls apply to the next connection and close relay sockets opened under
/// the old route. Returns the new generation.
#[uniffi::export]
pub fn set_network_policy(policy: NetworkPolicyFfi) -> Result<u64, MarmotKitError> {
    let policy: NetworkPolicy = policy.try_into()?;
    policy::set_network_policy(policy).map_err(|_| MarmotKitError::InvalidNetworkPolicy {
        details: "the policy is incomplete".to_owned(),
    })
}

/// The policy in force and the route it is taking. Makes no connection.
#[uniffi::export]
pub fn network_status() -> Result<NetworkStatusFfi, MarmotKitError> {
    let status = policy::status().map_err(|_| MarmotKitError::InvalidNetworkPolicy {
        details: "the WN_SOCKS5_* environment is invalid".to_owned(),
    })?;
    Ok(NetworkStatusFfi {
        mode: status.mode.into(),
        proxy_endpoint: status.proxy.map(|addr| addr.to_string()),
        authenticated: status.authenticated,
        isolate_circuits: status.isolate_circuits,
        route: status.route.into(),
        generation: status.generation,
        host_configured: status.host_configured,
    })
}

/// Validate a policy without applying it or touching the network: the
/// settings form's live check.
#[uniffi::export]
pub fn validate_network_policy(policy: NetworkPolicyFfi) -> Result<(), MarmotKitError> {
    NetworkPolicy::try_from(policy).map(|_| ())
}

/// What a connection check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkCheckOutcomeFfi {
    /// Mode is off: nothing was dialed.
    Direct,
    /// The proxy answered and traffic leaves through Tor.
    Tor,
    /// The proxy works, but traffic does not leave through Tor.
    ProxyNotTor,
    /// Nothing answered at the proxy address.
    ProxyUnreachable,
    /// The proxy wanted credentials, or refused the ones given.
    AuthenticationFailed,
    /// The proxy answered but could not reach the internet.
    ProxyCouldNotConnect,
    TimedOut,
    InvalidResponse,
}

impl From<marmot_app::NetworkCheckOutcome> for NetworkCheckOutcomeFfi {
    fn from(value: marmot_app::NetworkCheckOutcome) -> Self {
        use marmot_app::NetworkCheckOutcome as O;
        match value {
            O::Direct => Self::Direct,
            O::Tor => Self::Tor,
            O::ProxyNotTor => Self::ProxyNotTor,
            O::ProxyUnreachable => Self::ProxyUnreachable,
            O::AuthenticationFailed => Self::AuthenticationFailed,
            O::ProxyCouldNotConnect => Self::ProxyCouldNotConnect,
            O::TimedOut => Self::TimedOut,
            O::InvalidResponse => Self::InvalidResponse,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct NetworkCheckFfi {
    pub outcome: NetworkCheckOutcomeFfi,
    /// How long the proxy took to open a tunnel, when it did.
    pub latency_ms: Option<u64>,
}

/// Runs connection checks. Separate from `Marmot` so a host can check a
/// proxy on its first screen, before any runtime (and any other connection)
/// exists.
#[derive(uniffi::Object)]
pub struct NetworkChecker;

#[marmot_uniffi_macros::on_tokio_runtime]
#[uniffi::export]
impl NetworkChecker {
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>, MarmotKitError> {
        crate::tokio_runtime::handle()?;
        Ok(Arc::new(Self))
    }

    /// Check `policy` without applying it: open a tunnel through its proxy
    /// and ask the Tor Project's check service (`check.torproject.org`),
    /// through that tunnel only, whether the request arrived over Tor. With
    /// mode `Off` it makes no connection. Takes up to 45 seconds on a cold
    /// Tor circuit.
    pub async fn check(&self, policy: NetworkPolicyFfi) -> Result<NetworkCheckFfi, MarmotKitError> {
        let policy: NetworkPolicy = policy.try_into()?;
        let check = marmot_app::check_network_policy(policy).await;
        Ok(NetworkCheckFfi {
            outcome: check.outcome.into(),
            latency_ms: check.latency_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(
        mode: NetworkProxyModeFfi,
        endpoint: &str,
        username: &str,
        password: &str,
    ) -> NetworkPolicyFfi {
        NetworkPolicyFfi {
            mode,
            proxy_endpoint: endpoint.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            isolate_circuits: true,
        }
    }

    #[test]
    fn forms_validate_like_the_settings_screen_expects() {
        use NetworkProxyModeFfi::*;
        for ok in [
            form(Off, "", "", ""),
            form(Off, "not even an address", "", ""),
            form(Required, "192.168.1.20:9050", "", ""),
            form(Preferred, "[fd00::2]:9150", "user", "pass"),
        ] {
            let debug = format!("{ok:?}");
            assert!(validate_network_policy(ok).is_ok(), "{debug}");
        }
        for bad in [
            form(Required, "", "", ""),
            form(Required, "tor.lan:9050", "", ""),
            form(Preferred, "127.0.0.1", "", ""),
            form(Required, "127.0.0.1:9050", "user", ""),
        ] {
            assert!(matches!(
                validate_network_policy(bad),
                Err(MarmotKitError::InvalidNetworkPolicy { .. })
            ));
        }
    }

    #[test]
    fn off_with_a_remembered_endpoint_keeps_it_inactive() {
        let policy: NetworkPolicy = form(NetworkProxyModeFfi::Off, "192.168.1.20:9050", "", "")
            .try_into()
            .unwrap();
        assert!(policy.active_proxy().is_none());
    }

    #[test]
    fn debug_never_shows_the_endpoint_or_credentials() {
        let rendered = format!(
            "{:?}",
            form(
                NetworkProxyModeFfi::Required,
                "192.168.77.77:9050",
                "synthetic-user",
                "synthetic-pass"
            )
        );
        for secret in ["192.168.77.77", "synthetic-user", "synthetic-pass"] {
            assert!(!rendered.contains(secret), "{secret}");
        }
    }
}

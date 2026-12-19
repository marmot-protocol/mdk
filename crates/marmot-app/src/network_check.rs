//! Candidate-only Tor connectivity check. It never installs the candidate or
//! changes the process policy.

use std::time::Duration;

use serde::Deserialize;
use transport_nostr_adapter::network_proxy::{self as proxy, ProxyConfig};

const CHECK_HOST: &str = "check.torproject.org";
const CHECK_URL: &str = "https://check.torproject.org/api/ip";
const RESPONSE_LIMIT: u64 = 16 * 1024;
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// A typed result for host UIs. A successful request says only whether the
/// connection arrived through Tor; it does not attest the proxy's egress policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkCheckOutcome {
    /// No probe is needed for direct mode.
    Off,
    /// The candidate is invalid and was never dialed.
    InvalidCandidate,
    /// The fixed check origin answered and reported Tor.
    Tor,
    /// The fixed check origin answered and did not report Tor.
    NotTor,
    /// The candidate could not be reached or authenticated.
    ProxyUnreachable,
    /// The request timed out.
    Timeout,
    /// The check origin returned an unexpected HTTP response or body.
    InvalidResponse,
}

#[derive(Deserialize)]
struct TorReply {
    #[serde(rename = "IsTor")]
    is_tor: bool,
}

/// Read `IsTor` from a JSON object. Serde also accepts a struct as a
/// positional array, so `[true]` would otherwise pass without the field.
fn parse_tor_reply(body: &[u8]) -> Result<bool, NetworkCheckOutcome> {
    let first = body
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .copied();
    if first != Some(b'{') {
        return Err(NetworkCheckOutcome::InvalidResponse);
    }
    serde_json::from_slice::<TorReply>(body)
        .map(|reply| reply.is_tor)
        .map_err(|_| NetworkCheckOutcome::InvalidResponse)
}

/// Resolve the fixed check destination without a local lookup in Tor mode.
/// Both routes return a vetted public address, and the request pins it.
async fn checked_address(
    config: &ProxyConfig,
) -> Result<std::net::SocketAddr, NetworkCheckOutcome> {
    if config.tor_egress {
        return tokio::time::timeout(
            DNS_TIMEOUT,
            proxy::resolve_tor_host(config, CHECK_HOST, 443),
        )
        .await
        .map_err(|_| NetworkCheckOutcome::Timeout)?
        .map_err(|_| NetworkCheckOutcome::ProxyUnreachable);
    }
    let lookup = tokio::time::timeout(DNS_TIMEOUT, async {
        tokio::net::lookup_host((CHECK_HOST, 443))
            .await
            .map_err(|_| NetworkCheckOutcome::ProxyUnreachable)?
            .next()
            .ok_or(NetworkCheckOutcome::ProxyUnreachable)
    })
    .await
    .map_err(|_| NetworkCheckOutcome::Timeout)??;
    cgka_traits::app_components::reject_non_public_socket_addr(lookup, false)
        .map(|()| lookup)
        .map_err(|_| NetworkCheckOutcome::InvalidResponse)
}

/// Test `policy` without applying it. Off does no I/O. A Required candidate
/// goes through that proxy only; it never falls back to direct.
pub async fn check_network_policy(policy: &crate::NetworkPolicy) -> NetworkCheckOutcome {
    let config = match policy {
        crate::NetworkPolicy::Off => return NetworkCheckOutcome::Off,
        crate::NetworkPolicy::Required(proxy) => proxy,
    };
    if proxy::validate_network_policy(policy).is_err() {
        return NetworkCheckOutcome::InvalidCandidate;
    }
    let address = match checked_address(config).await {
        Ok(address) => address,
        Err(outcome) => return outcome,
    };
    // socks5, not socks5h: the address was resolved and vetted above. Keep the
    // original HTTPS URL for certificate verification, SNI and Host.
    let Ok(builder) = crate::network_proxy::routed_client_builder(Some(config)) else {
        return NetworkCheckOutcome::InvalidCandidate;
    };
    let client = match builder
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(REQUEST_TIMEOUT)
        .resolve_to_addrs(CHECK_HOST, &[address])
        .build()
    {
        Ok(client) => client,
        Err(_) => return NetworkCheckOutcome::InvalidCandidate,
    };
    let response = client.get(CHECK_URL).send().await;
    let response = match response {
        Ok(response) if response.status().is_success() => response,
        Ok(_) => return NetworkCheckOutcome::InvalidResponse,
        Err(error) if error.is_timeout() => return NetworkCheckOutcome::Timeout,
        Err(_) => return NetworkCheckOutcome::ProxyUnreachable,
    };
    let mut response = response;
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if (body.len() + chunk.len()) as u64 > RESPONSE_LIMIT {
                    return NetworkCheckOutcome::InvalidResponse;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(error) if error.is_timeout() => return NetworkCheckOutcome::Timeout,
            Err(_) => return NetworkCheckOutcome::InvalidResponse,
        }
    }
    parse_tor_reply(&body).map_or_else(
        |outcome| outcome,
        |is_tor| {
            if is_tor {
                NetworkCheckOutcome::Tor
            } else {
                NetworkCheckOutcome::NotTor
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use transport_nostr_adapter::network_proxy::Credentials;
    use zeroize::Zeroizing;

    #[test]
    fn tor_reply_requires_an_explicit_boolean() {
        assert_eq!(
            parse_tor_reply(br#"{"IsTor":true,"IP":"192.0.2.1"}"#),
            Ok(true)
        );
        assert_eq!(
            parse_tor_reply(br#"{"IsTor":false,"IP":"2001:db8::1"}"#),
            Ok(false)
        );
        for malformed in [
            &b"{}"[..],
            br#"{"IsTor":"true"}"#,
            br#"{"IsTor":true,"IsTor":false}"#,
            br#"{"IsTor":false"#,
            b"[true]",
            b"[false]",
            b" \n[true]",
        ] {
            assert_eq!(
                parse_tor_reply(malformed),
                Err(NetworkCheckOutcome::InvalidResponse)
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn invalid_candidates_fail_before_network_io() {
        let proxy = ProxyConfig {
            addr: ([127, 0, 0, 1], 0).into(),
            credentials: None,
            tor_egress: true,
        };
        let credentials = ProxyConfig {
            addr: ([127, 0, 0, 1], 9050).into(),
            credentials: Some(Credentials {
                username: Zeroizing::new("ü".repeat(128)),
                password: Zeroizing::new("test-password".to_owned()),
            }),
            tor_egress: true,
        };
        for proxy in [proxy, credentials] {
            assert_eq!(
                check_network_policy(&crate::NetworkPolicy::Required(proxy)).await,
                NetworkCheckOutcome::InvalidCandidate
            );
        }
        assert_eq!(
            check_network_policy(&crate::NetworkPolicy::Off).await,
            NetworkCheckOutcome::Off
        );
    }
}

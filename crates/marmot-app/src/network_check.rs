//! Checks a candidate network policy before the host applies it.
//!
//! The check opens one SOCKS5 tunnel to the proxy and asks the Tor Project's
//! check service, through that tunnel, whether the request arrived over Tor.
//! It touches nothing the policy has not routed: with no proxy it makes no
//! connection at all, and it never resolves a name locally.

use std::sync::Arc;
use std::time::{Duration, Instant};

use transport_nostr_adapter::network_policy::{
    IsolationScope, NetworkPolicy, ProxyMode, Route, route_with,
};
use transport_nostr_adapter::network_proxy::socks5_connect;

/// The Tor Project's own "am I on Tor" endpoint. It answers
/// `{"IsTor":true,"IP":"..."}`; the IP is not kept.
const TOR_CHECK_HOST: &str = "check.torproject.org";
const TOR_CHECK_PATH: &str = "/api/ip";
const CHECK_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_RESPONSE_BYTES: usize = 16 * 1024;

/// What a connection check found. Never names the proxy, the exit address
/// or credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkCheckOutcome {
    /// Mode is off: nothing was dialed.
    Direct,
    /// The proxy answered and the check service saw a Tor exit.
    Tor,
    /// The proxy answered, but traffic does not leave through Tor (a plain
    /// SOCKS5 proxy, or a VPN-style proxy).
    ProxyNotTor,
    /// Nothing answered at the proxy address.
    ProxyUnreachable,
    /// The proxy wanted credentials, or refused the ones given.
    AuthenticationFailed,
    /// The proxy answered but could not reach the check service.
    ProxyCouldNotConnect,
    /// No answer within the check's time limit.
    TimedOut,
    /// The check service's answer could not be read.
    InvalidResponse,
}

/// One check's result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkCheck {
    pub outcome: NetworkCheckOutcome,
    /// How long the proxy took to open the tunnel, when it did.
    pub latency_ms: Option<u64>,
}

/// Check `policy` without applying it.
pub async fn check_network_policy(mut policy: NetworkPolicy) -> NetworkCheck {
    // A draft check must use its proxy even during the live policy's cooldown.
    if policy.mode == ProxyMode::Preferred {
        policy.mode = ProxyMode::Required;
    }
    match tokio::time::timeout(CHECK_TIMEOUT, check(Arc::new(policy))).await {
        Ok(check) => check,
        Err(_) => NetworkCheck {
            outcome: NetworkCheckOutcome::TimedOut,
            latency_ms: None,
        },
    }
}

async fn check(policy: Arc<NetworkPolicy>) -> NetworkCheck {
    let failed = |outcome| NetworkCheck {
        outcome,
        latency_ms: None,
    };
    if policy.validate().is_err() {
        return failed(NetworkCheckOutcome::ProxyUnreachable);
    }
    // A fresh scope: the check never shares a circuit with real traffic.
    let (addr, credentials) =
        match route_with(&policy, TOR_CHECK_HOST, &IsolationScope::ephemeral()) {
            Route::Direct | Route::Refuse(_) => return failed(NetworkCheckOutcome::Direct),
            Route::Proxy {
                addr, credentials, ..
            } => (addr, credentials),
        };
    let started = Instant::now();
    let tcp = match socks5_connect(addr, credentials.as_ref(), (TOR_CHECK_HOST, 443), false).await {
        Ok(tcp) => tcp,
        Err(error) => {
            return failed(match error.kind() {
                std::io::ErrorKind::PermissionDenied
                    if error.to_string().contains("authentication") =>
                {
                    NetworkCheckOutcome::AuthenticationFailed
                }
                _ if transport_nostr_adapter::network_policy::is_proxy_unreachable(&error) => {
                    NetworkCheckOutcome::ProxyUnreachable
                }
                _ => NetworkCheckOutcome::ProxyCouldNotConnect,
            });
        }
    };
    let latency_ms = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    let with_latency = |outcome| NetworkCheck {
        outcome,
        latency_ms,
    };
    match fetch_is_tor(tcp).await {
        Ok(true) => with_latency(NetworkCheckOutcome::Tor),
        Ok(false) => with_latency(NetworkCheckOutcome::ProxyNotTor),
        Err(()) => with_latency(NetworkCheckOutcome::InvalidResponse),
    }
}

/// One HTTPS GET over an already-open tunnel.
async fn fetch_is_tor(tcp: tokio::net::TcpStream) -> Result<bool, ()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // The shared post-quantum client config, like every other MDK client.
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        transport_nostr_adapter::tls::http1_client_config(),
    ));
    let server_name =
        rustls::pki_types::ServerName::try_from(TOR_CHECK_HOST.to_owned()).map_err(|_| ())?;
    let mut tls = connector.connect(server_name, tcp).await.map_err(|_| ())?;
    let request = format!(
        "GET {TOR_CHECK_PATH} HTTP/1.1\r\nHost: {TOR_CHECK_HOST}\r\nAccept: application/json\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes()).await.map_err(|_| ())?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = tls.read(&mut chunk).await.map_err(|_| ())?;
        if read == 0 {
            break;
        }
        if response.len() + read > MAX_RESPONSE_BYTES {
            return Err(());
        }
        response.extend_from_slice(&chunk[..read]);
    }
    parse_is_tor(&response)
}

fn parse_is_tor(response: &[u8]) -> Result<bool, ()> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(())?;
    let (head, body) = response.split_at(split + 4);
    let status = std::str::from_utf8(head)
        .map_err(|_| ())?
        .lines()
        .next()
        .ok_or(())?;
    if !status
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code == "200")
    {
        return Err(());
    }
    let chunked = std::str::from_utf8(head)
        .map_err(|_| ())?
        .lines()
        .any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                name.trim().eq_ignore_ascii_case("transfer-encoding")
                    && value.to_ascii_lowercase().contains("chunked")
            })
        });
    let body = if chunked {
        dechunk(body)?
    } else {
        body.to_vec()
    };
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| ())?;
    value
        .get("IsTor")
        .and_then(serde_json::Value::as_bool)
        .ok_or(())
}

/// The payload of an HTTP/1.1 chunked body (chunk extensions and trailers
/// ignored). The response is already bounded by `MAX_RESPONSE_BYTES`.
fn dechunk(mut body: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    loop {
        let line_end = body.windows(2).position(|w| w == b"\r\n").ok_or(())?;
        let size_field = std::str::from_utf8(&body[..line_end]).map_err(|_| ())?;
        let size_hex = size_field.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size + 2 || &body[size..size + 2] != b"\r\n" {
            return Err(());
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transport_nostr_adapter::network_policy::ProxyConfig;

    #[test]
    fn reads_the_tor_check_answer() {
        let tor = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"IsTor\":true,\"IP\":\"185.220.101.1\"}";
        assert_eq!(parse_is_tor(tor), Ok(true));
        let clear = b"HTTP/1.1 200 OK\r\n\r\n{\"IsTor\":false,\"IP\":\"203.0.113.9\"}";
        assert_eq!(parse_is_tor(clear), Ok(false));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n23\r\n{\"IsTor\":true,\"IP\":\"185.220.101.1\"}\r\n0\r\n\r\n";
        assert_eq!(parse_is_tor(chunked), Ok(true));
        // The JSON split across chunks, as a server may send it.
        let split = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nb\r\n{\"IsTor\":tr\r\n3;ext=1\r\nue}\r\n0\r\n\r\n";
        assert_eq!(parse_is_tor(split), Ok(true));
        for bad in [
            b"HTTP/1.1 503 Busy\r\n\r\n{\"IsTor\":true}".as_slice(),
            b"HTTP/1.1 200 OK\r\n\r\nnot json".as_slice(),
            b"garbage".as_slice(),
        ] {
            assert_eq!(parse_is_tor(bad), Err(()));
        }
    }

    #[tokio::test]
    async fn off_mode_dials_nothing() {
        let check = check_network_policy(NetworkPolicy::direct()).await;
        assert_eq!(check.outcome, NetworkCheckOutcome::Direct);
        assert_eq!(check.latency_ms, None);
    }

    #[tokio::test]
    async fn preferred_check_ignores_live_proxy_cooldown() {
        const CHILD: &str = "WN_CHECK_COOLDOWN_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "network_check::tests::preferred_check_ignores_live_proxy_cooldown",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut hello = [0; 3];
            client.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            client.write_all(&[5, 255]).await.unwrap();
        });
        transport_nostr_adapter::network_policy::mark_proxy_unreachable();
        let check = check_network_policy(NetworkPolicy {
            mode: ProxyMode::Preferred,
            proxy: Some(ProxyConfig {
                addr,
                credentials: None,
            }),
            isolate_circuits: false,
        })
        .await;
        assert_eq!(check.outcome, NetworkCheckOutcome::AuthenticationFailed);
        proxy.await.unwrap();
    }

    #[tokio::test]
    async fn an_unreachable_proxy_is_reported_as_such() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let check = check_network_policy(NetworkPolicy {
            mode: ProxyMode::Required,
            proxy: Some(ProxyConfig {
                addr,
                credentials: None,
            }),
            isolate_circuits: true,
        })
        .await;
        assert_eq!(check.outcome, NetworkCheckOutcome::ProxyUnreachable);
    }

    #[tokio::test]
    async fn a_proxy_that_refuses_credentials_is_an_authentication_failure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut hello = [0; 2];
            client.read_exact(&mut hello).await.unwrap();
            let mut methods = vec![0; hello[1] as usize];
            client.read_exact(&mut methods).await.unwrap();
            // Only username/password is acceptable; then reject it.
            client.write_all(&[5, 2]).await.unwrap();
            let mut head = [0; 2];
            client.read_exact(&mut head).await.unwrap();
            let mut rest = vec![0; head[1] as usize];
            client.read_exact(&mut rest).await.unwrap();
            let mut len = [0; 1];
            client.read_exact(&mut len).await.unwrap();
            let mut pass = vec![0; len[0] as usize];
            client.read_exact(&mut pass).await.unwrap();
            client.write_all(&[1, 1]).await.unwrap();
        });
        let check = check_network_policy(NetworkPolicy {
            mode: ProxyMode::Required,
            proxy: Some(ProxyConfig {
                addr,
                credentials: None,
            }),
            isolate_circuits: true,
        })
        .await;
        assert_eq!(check.outcome, NetworkCheckOutcome::AuthenticationFailed);
        proxy.await.unwrap();
    }
}

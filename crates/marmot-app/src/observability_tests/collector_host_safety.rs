//! The collector helper's proxy tests. They check the process proxy policy, `network_proxy`'s
//! `http_builder` and the relay builder, so they stay with it; each hands the policy in, as a
//! `MarmotApp` constructor does. The helper's other tests stay with it.

use std::net::IpAddr;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request, Response,
};
use url::Url;

use marmot_observability::{
    CONNECT_TIMEOUT, CollectorRequestError, PinnedCollector, REQUEST_TIMEOUT, hand_in_http_builder,
    resolve_with_for_test,
};

async fn resolve(endpoint: &str, ips: &[&str]) -> Result<PinnedCollector, CollectorRequestError> {
    let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
    resolve_with_for_test(endpoint, |_, _| async { Ok(ips) }).await
}

struct CaptureHeaders<'a>(&'a mut Vec<Vec<(String, String)>>);

impl Callback for CaptureHeaders<'_> {
    fn on_request(self, request: &Request, response: Response) -> Result<Response, ErrorResponse> {
        let mut headers: Vec<_> = request
            .headers()
            .iter()
            .filter(|(name, _)| name.as_str() != "sec-websocket-key")
            .map(|(name, value)| (name.as_str().to_owned(), value.to_str().unwrap().to_owned()))
            .collect();
        headers.sort_unstable();
        self.0.push(headers);
        Ok(response)
    }
}

struct ForbiddenDns(Arc<AtomicUsize>);

impl reqwest::dns::Resolve for ForbiddenDns {
    fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(std::io::Error::other("second DNS lookup").into()) })
    }
}

fn clear_proxy_environment() {
    // SAFETY: This isolated subprocess runs only this test on a current-thread
    // runtime. Its sole policy consumer has already taken the process snapshot;
    // no other thread reads these variables while they are removed.
    unsafe {
        std::env::remove_var("WN_SOCKS5_PROXY");
        std::env::remove_var("WN_SOCKS5_USERNAME");
        std::env::remove_var("WN_SOCKS5_PASSWORD");
    }
}

// Run the environment-sensitive consumer in a subprocess so parallel tests
// never observe changes to their process-wide network policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_pins_dns_fail_closed() {
    use cgka_traits::TransportEndpoint;
    use futures::{SinkExt, StreamExt};
    use transport_nostr::{
        DirectoryEventQuery, DirectoryFetchRequest, DirectoryRelayFetcher,
        NostrSdkDirectoryRelayFetcher,
    };
    hand_in_http_builder(crate::network_proxy::http_builder);

    const CHILD: &str = "WN_PROXY_ROUTING_TEST_CHILD";
    const MODE: &str = "WN_PROXY_ROUTING_TEST_MODE";
    const USERNAME: &str = "proxy-ü:@/%41%25";
    const PASSWORD: &str = "proxy-secret:@/%41%25";
    let directory = |relay: String| async move {
        let request = DirectoryFetchRequest::new(
            vec![TransportEndpoint(relay)],
            vec![DirectoryEventQuery::new(
                0,
                vec![nostr_sdk::prelude::Keys::generate().public_key().to_hex()],
                10,
            )],
        )
        .unwrap();
        NostrSdkDirectoryRelayFetcher::standalone()
            .fetch_directory_events_with_completion(request)
            .await
            .unwrap()
    };
    if let Ok(origin) = std::env::var(CHILD) {
        let mode = std::env::var(MODE).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        // Builder fixture only: production resolution rejects loopback answers
        // for ordinary hostnames. An unresolvable name proves use of the pin.
        let pin = PinnedCollector::new_for_test(
            Url::parse(&format!("http://pin-only.invalid:{origin}/metrics")).unwrap(),
            vec![format!("127.0.0.1:{origin}").parse().unwrap()],
        );
        let check_relay = |relay: String, refused: bool| async move {
            let relays = crate::network_proxy::nostr_builder().build();
            relays.add_relay(&relay).await.unwrap();
            let connection = relays
                .try_connect_relay(&relay)
                .timeout(Duration::from_secs(5))
                .await;
            assert_eq!(connection.is_err(), refused);
            relays.shutdown().await;
            directory(relay).await
        };
        if mode == "partial" || mode == "orphan" {
            assert!(pin.build_client_for_test().is_err());
            clear_proxy_environment();
            assert!(
                pin.build_client_for_test().is_err(),
                "invalid snapshot must stay blocked"
            );
            assert!(
                !check_relay(format!("ws://127.0.0.1:{origin}"), true)
                    .await
                    .complete
            );
            return;
        }
        let client = pin
            .build_client_with_for_test(CONNECT_TIMEOUT, REQUEST_TIMEOUT, |builder| {
                builder.dns_resolver(Arc::new(ForbiddenDns(calls.clone())))
            })
            .unwrap();
        let response = client.post(pin.url().clone()).send().await;
        if mode == "rejected" {
            assert!(response.is_err());
        } else {
            assert!(response.unwrap().status().is_success());
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "SOCKS must use the validated pin"
        );

        let relay = if mode == "rejected" {
            format!("ws://127.0.0.1:{origin}")
        } else {
            "ws://proxy-dns.invalid".to_owned()
        };
        let outcome = check_relay(relay, mode == "rejected").await;
        assert_eq!(outcome.complete, mode != "rejected");
        assert!(outcome.records.is_empty());

        clear_proxy_environment();
        // The proxy has closed. Later clients must retain its policy despite
        // cleared variables, a reachable origin, and NO_PROXY matching everything.
        let client = pin.build_client_for_test().unwrap();
        assert!(client.post(pin.url().clone()).send().await.is_err());
        assert!(
            !check_relay(format!("ws://127.0.0.1:{origin}"), true)
                .await
                .complete
        );
        return;
    }

    let mut anonymous_headers = None;
    for mode in [
        "anonymous",
        "authenticated",
        "rejected",
        "partial",
        "orphan",
    ] {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin.local_addr().unwrap().port();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let (shutdown, finished) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            if mode == "partial" || mode == "orphan" {
                return Vec::new();
            }
            let mut websocket_headers = Vec::new();
            let serve = async {
                let mut relay_sockets = Vec::new();
                for route in ["http", "relay", "directory"] {
                    let (mut stream, _) = proxy.accept().await.unwrap();
                    let mut greeting = [0; 2];
                    stream.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(greeting[0], 5);
                    let mut methods = vec![0; greeting[1] as usize];
                    stream.read_exact(&mut methods).await.unwrap();
                    if mode == "anonymous" {
                        assert!(methods.contains(&0));
                        stream.write_all(&[5, 0]).await.unwrap();
                    } else {
                        assert!(
                            methods.contains(&2),
                            "client must offer RFC1929 authentication"
                        );
                        stream.write_all(&[5, 2]).await.unwrap();
                        assert_eq!(stream.read_u8().await.unwrap(), 1);
                        let len = stream.read_u8().await.unwrap() as usize;
                        let mut username = vec![0; len];
                        stream.read_exact(&mut username).await.unwrap();
                        let len = stream.read_u8().await.unwrap() as usize;
                        let mut password = vec![0; len];
                        stream.read_exact(&mut password).await.unwrap();
                        assert!(username == USERNAME.as_bytes(), "unexpected username bytes");
                        if mode == "rejected" {
                            assert!(
                                password != PASSWORD.as_bytes(),
                                "test must provide rejected credentials"
                            );
                            stream.write_all(&[1, 1]).await.unwrap();
                            assert!(
                                stream.read_u8().await.is_err(),
                                "no CONNECT after authentication rejection"
                            );
                            continue;
                        }
                        assert!(password == PASSWORD.as_bytes(), "unexpected password bytes");
                        stream.write_all(&[1, 0]).await.unwrap();
                    }
                    let mut request = [0; 4];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request[..3], &[5, 1, 0]);
                    if route != "http" {
                        assert_eq!(request[3], 3, "relay DNS must be proxy-side");
                        let len = stream.read_u8().await.unwrap() as usize;
                        let mut domain = vec![0; len];
                        stream.read_exact(&mut domain).await.unwrap();
                        assert_eq!(domain, b"proxy-dns.invalid");
                        assert_eq!(stream.read_u16().await.unwrap(), 80);
                        stream
                            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                            .await
                            .unwrap();
                        let mut socket = tokio_tungstenite::accept_hdr_async(
                            stream,
                            CaptureHeaders(&mut websocket_headers),
                        )
                        .await
                        .unwrap();
                        if route == "directory" {
                            loop {
                                let message = socket.next().await.unwrap().unwrap();
                                // Nostr messages are text frames. The client pings
                                // as it connects, which can be before its REQ.
                                let tokio_tungstenite::tungstenite::Message::Text(text) = message
                                else {
                                    continue;
                                };
                                let request: serde_json::Value =
                                    serde_json::from_str(text.as_str()).unwrap();
                                if request[0] != "REQ" {
                                    continue;
                                }
                                socket
                                    .send(tokio_tungstenite::tungstenite::Message::Text(
                                        serde_json::json!(["EOSE", request[1]]).to_string().into(),
                                    ))
                                    .await
                                    .unwrap();
                                break;
                            }
                        }
                        relay_sockets.push(socket);
                    } else {
                        assert_eq!(
                            request[3], 1,
                            "HTTP must send the vetted IP, not the hostname"
                        );
                        let mut ip = [0; 4];
                        stream.read_exact(&mut ip).await.unwrap();
                        assert_eq!(ip, [127, 0, 0, 1]);
                        assert_eq!(stream.read_u16().await.unwrap(), origin_port);
                        stream
                            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                            .await
                            .unwrap();
                        let mut headers = Vec::new();
                        while !headers.ends_with(b"\r\n\r\n") {
                            headers.push(stream.read_u8().await.unwrap());
                            assert!(headers.len() < 8192);
                        }
                        let headers = String::from_utf8(headers).unwrap().to_lowercase();
                        assert!(headers.starts_with("post /metrics http/1.1\r\n"));
                        assert!(
                            headers.contains(&format!("host: pin-only.invalid:{origin_port}\r\n"))
                        );
                        stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    }
                }
                relay_sockets
            };
            let socket = tokio::time::timeout(Duration::from_secs(20), serve)
                .await
                .unwrap();
            // Refuse subsequent HTTP attempts, but keep the relay alive until
            // the client has observed its completed WebSocket handshake.
            drop(proxy);
            finished.await.unwrap();
            drop(socket);
            websocket_headers
        });
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "observability_tests::collector_host_safety::socks5_pins_dns_fail_closed",
                    "--nocapture",
                ])
                .env(CHILD, origin_port.to_string())
                .env(MODE, mode)
                .env(
                    "WN_SOCKS5_PROXY",
                    if mode == "orphan" {
                        String::new()
                    } else {
                        proxy_addr.to_string()
                    },
                )
                .env(
                    "WN_SOCKS5_USERNAME",
                    if mode == "anonymous" { "" } else { USERNAME },
                )
                .env(
                    "WN_SOCKS5_PASSWORD",
                    match mode {
                        "anonymous" | "partial" => "",
                        "rejected" => "incorrect",
                        _ => PASSWORD,
                    },
                )
                .env("ALL_PROXY", "http://127.0.0.1:1")
                // Ignore the developer's shell: an inherited `off` would turn
                // the orphan case's credentials-without-endpoint into Off.
                .env_remove("WN_NETWORK_MODE")
                .env_remove("WN_SOCKS5_TOR")
                .env("NO_PROXY", "*")
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        if mode != "partial" && mode != "orphan" {
            shutdown.send(()).unwrap();
        }
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let headers = server.await.unwrap();
        if mode == "anonymous" || mode == "authenticated" {
            assert_eq!(
                headers.len(),
                2,
                "capture relay and strict directory handshakes"
            );
            assert_eq!(
                headers[0], headers[1],
                "subsystems must not fingerprint handshakes"
            );
            assert!(
                headers[0]
                    .iter()
                    .any(|(name, value)| name == "user-agent" && !value.is_empty()),
                "capture the SDK User-Agent"
            );
            if mode == "anonymous" {
                anonymous_headers = Some(headers);
            } else {
                assert_eq!(
                    anonymous_headers.as_ref().unwrap(),
                    &headers,
                    "authentication must not fingerprint WebSocket headers or User-Agent"
                );
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), origin.accept())
                .await
                .is_err(),
            "explicit proxy failure must not dial the origin directly"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reqwest_uses_only_pinned_addresses_and_ignores_proxies() {
    const CHILD_PORT: &str = "MDK_COLLECTOR_IGNORE_PROXY_ORIGIN_PORT";
    if let Ok(port) = std::env::var(CHILD_PORT) {
        hand_in_http_builder(crate::network_proxy::http_builder);
        let calls = Arc::new(AtomicUsize::new(0));
        let pin = resolve(
            &format!("http://localhost:{port}/metrics?exact=one%2Ftwo"),
            &["127.0.0.1"],
        )
        .await
        .unwrap();
        let client = pin
            .build_client_with_for_test(CONNECT_TIMEOUT, REQUEST_TIMEOUT, |builder| {
                builder.dns_resolver(Arc::new(ForbiddenDns(calls.clone())))
            })
            .unwrap();
        assert!(
            client
                .post(pin.url().clone())
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "reqwest must not resolve again"
        );
        return;
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        loop {
            let mut buf = [0; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buf[..n]);
            if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let headers = String::from_utf8(bytes).unwrap().to_lowercase();
        assert!(headers.starts_with("post /metrics?exact=one%2ftwo http/1.1\r\n"));
        assert!(headers.contains(&format!("host: localhost:{}\r\n", addr.port())));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "observability_tests::collector_host_safety::reqwest_uses_only_pinned_addresses_and_ignores_proxies",
                "--nocapture",
            ])
            .env(CHILD_PORT, addr.port().to_string())
            .env("HTTP_PROXY", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env_remove("WN_SOCKS5_PROXY")
            .env_remove("WN_SOCKS5_USERNAME")
            .env_remove("WN_SOCKS5_PASSWORD")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    server.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), proxy.accept())
            .await
            .is_err()
    );
}

/// Explicit `tor_egress` resolves through Tor RESOLVE, preserves numeric IPv6
/// destinations as SOCKS5 ATYP `0x04` (never a bracketed domain name), and
/// completes authenticated HTTP at the maximum accepted combined credential
/// length (including `%41` and `%25` sequences).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_http_pins_ipv6_and_max_length_credentials() {
    use std::net::Ipv6Addr;
    use transport_nostr_adapter::network_proxy::{
        Credentials, MAX_COMBINED_CREDENTIAL_BYTES, NetworkPolicy, ProxyConfig, set_network_policy,
    };
    use zeroize::Zeroizing;

    const CHILD_PROXY: &str = "WN_PROXY_IPV6_TEST_PROXY";
    const TARGET_HOST: &str = "tor-ipv6-only.invalid";
    const TARGET_PORT: u16 = 8443;
    const TARGET_IPV6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

    let half = MAX_COMBINED_CREDENTIAL_BYTES / 2;
    let username = format!("u%41%25{}", "u".repeat(half - 7));
    let password = format!(
        "p%41%25{}",
        "p".repeat(MAX_COMBINED_CREDENTIAL_BYTES - half - 7)
    );
    assert_eq!(
        username.len() + password.len(),
        MAX_COMBINED_CREDENTIAL_BYTES
    );

    if let Ok(proxy_addr) = std::env::var(CHILD_PROXY) {
        hand_in_http_builder(crate::network_proxy::http_builder);
        set_network_policy(&NetworkPolicy::Required(ProxyConfig {
            addr: proxy_addr.parse().unwrap(),
            credentials: Some(Credentials {
                username: Zeroizing::new(username),
                password: Zeroizing::new(password),
            }),
            tor_egress: true,
        }))
        .unwrap();

        let resolved = marmot_observability::system_resolve(TARGET_HOST.to_owned(), TARGET_PORT)
            .await
            .unwrap();
        assert_eq!(resolved, vec![IpAddr::V6(TARGET_IPV6)]);

        let calls = Arc::new(AtomicUsize::new(0));
        let pin = PinnedCollector::new_for_test(
            Url::parse(&format!("http://{TARGET_HOST}:{TARGET_PORT}/metrics")).unwrap(),
            vec![std::net::SocketAddr::new(resolved[0], TARGET_PORT)],
        );
        let client = pin
            .build_client_with_for_test(CONNECT_TIMEOUT, REQUEST_TIMEOUT, |builder| {
                builder.dns_resolver(Arc::new(ForbiddenDns(calls.clone())))
            })
            .unwrap();
        let response = client.post(pin.url().clone()).send().await.unwrap();
        assert!(response.status().is_success());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "HTTP over SOCKS5 must use the vetted IPv6 pin without resolving again"
        );
        return;
    }

    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy.local_addr().unwrap();
    let expected_user = username.into_bytes();
    let expected_pass = password.into_bytes();
    let server = tokio::spawn(async move {
        let serve = async {
            for expect_resolve in [true, false] {
                let (mut stream, _) = proxy.accept().await.unwrap();
                let mut greeting = [0; 2];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting[0], 5);
                let mut methods = vec![0; greeting[1] as usize];
                stream.read_exact(&mut methods).await.unwrap();
                assert!(methods.contains(&2));
                stream.write_all(&[5, 2]).await.unwrap();

                assert_eq!(stream.read_u8().await.unwrap(), 1);
                let ulen = stream.read_u8().await.unwrap() as usize;
                let mut got_user = vec![0; ulen];
                stream.read_exact(&mut got_user).await.unwrap();
                let plen = stream.read_u8().await.unwrap() as usize;
                let mut got_pass = vec![0; plen];
                stream.read_exact(&mut got_pass).await.unwrap();
                assert_eq!(
                    got_user, expected_user,
                    "SOCKS5 username must match verbatim"
                );
                assert_eq!(
                    got_pass, expected_pass,
                    "SOCKS5 password must match verbatim"
                );
                stream.write_all(&[1, 0]).await.unwrap();

                let mut req = [0; 4];
                stream.read_exact(&mut req).await.unwrap();
                assert_eq!(req[0], 5);
                assert_eq!(req[2], 0);
                if expect_resolve {
                    assert_eq!(req[1], 0xF0, "expected Tor RESOLVE command");
                    assert_eq!(req[3], 3, "Tor RESOLVE sends domain ATYP 0x03");
                    let len = stream.read_u8().await.unwrap() as usize;
                    let mut domain = vec![0; len];
                    stream.read_exact(&mut domain).await.unwrap();
                    assert_eq!(domain, TARGET_HOST.as_bytes());
                    assert_eq!(stream.read_u16().await.unwrap(), TARGET_PORT);
                    let mut reply = vec![5, 0, 0, 4];
                    reply.extend_from_slice(&TARGET_IPV6.octets());
                    reply.extend_from_slice(&0u16.to_be_bytes());
                    stream.write_all(&reply).await.unwrap();
                } else {
                    assert_eq!(req[1], 1, "expected SOCKS5 CONNECT command");
                    assert_eq!(
                        req[3], 4,
                        "pinned IPv6 HTTP destination must use SOCKS5 IPv6 ATYP 0x04, not domain"
                    );
                    let mut ip = [0; 16];
                    stream.read_exact(&mut ip).await.unwrap();
                    assert_eq!(Ipv6Addr::from(ip), TARGET_IPV6);
                    assert_eq!(stream.read_u16().await.unwrap(), TARGET_PORT);
                    stream
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                        .await
                        .unwrap();

                    let mut headers = Vec::new();
                    while !headers.ends_with(b"\r\n\r\n") {
                        headers.push(stream.read_u8().await.unwrap());
                        assert!(headers.len() < 8192);
                    }
                    let headers = String::from_utf8(headers).unwrap().to_lowercase();
                    assert!(headers.starts_with("post /metrics http/1.1\r\n"));
                    assert!(headers.contains(&format!("host: {TARGET_HOST}:{TARGET_PORT}\r\n")));
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await
                        .unwrap();
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(20), serve)
            .await
            .unwrap();
    });

    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "observability_tests::collector_host_safety::socks5_http_pins_ipv6_and_max_length_credentials",
                "--nocapture",
            ])
            .env(CHILD_PROXY, proxy_addr.to_string())
            .env_remove("WN_NETWORK_MODE")
            .env_remove("WN_SOCKS5_PROXY")
            .env_remove("WN_SOCKS5_USERNAME")
            .env_remove("WN_SOCKS5_PASSWORD")
            .env_remove("WN_SOCKS5_TOR")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    server.await.unwrap();
}

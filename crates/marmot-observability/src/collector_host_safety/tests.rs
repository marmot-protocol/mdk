use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use transport_nostr_adapter::tls::test_support::{
    parse_client_hello_groups, read_client_hello_handshake,
};

async fn resolve(endpoint: &str, ips: &[&str]) -> Result<PinnedCollector, CollectorRequestError> {
    let ips = ips.iter().map(|ip| ip.parse().unwrap()).collect();
    resolve_with(endpoint, |_, _| async { Ok(ips) }).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_https_addresses_are_accepted_and_keep_hostname_port_path_query() {
    let pin = resolve(
        "https://collector.example:8443/custom/metrics?tenant=one%2Ftwo",
        &["8.8.8.8", "2606:4700:4700::1111"],
    )
    .await
    .unwrap();
    assert_eq!(pin.url.host_str(), Some("collector.example"));
    assert_eq!(pin.url.path(), "/custom/metrics");
    assert_eq!(pin.url.query(), Some("tenant=one%2Ftwo"));
    assert_eq!(
        pin.addrs,
        Some(vec![
            "8.8.8.8:8443".parse().unwrap(),
            "[2606:4700:4700::1111]:8443".parse().unwrap()
        ])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsafe_or_mixed_dns_rejects_every_attempt() {
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "169.254.1.2",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "2001::1",
        "2001:2::1",
        "2002:0808:0808::1",
        "2001:db8::1",
        "3fff::1",
        "64:ff9b::808:808",
    ] {
        assert!(
            resolve("https://collector.example/v1/metrics", &[ip])
                .await
                .is_err(),
            "accepted {ip}"
        );
        // Both orders: a safe first result must not short-circuit validation.
        for ips in [["8.8.8.8", ip], [ip, "8.8.8.8"]] {
            assert!(
                resolve("https://collector.example/v1/metrics", &ips)
                    .await
                    .is_err()
            );
        }
    }
    // The canonical classifier accepts mapped public IPv4; do not invent a
    // different IPv6 policy in this exporter.
    assert!(
        resolve("https://collector.example", &["::ffff:8.8.8.8"])
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn literal_ips_use_the_same_classifier_without_dns() {
    for host in [
        "8.8.8.8",
        "[2606:4700:4700::1111]",
        "[::ffff:8.8.8.8]",
        "127.0.0.1",
        "[::1]",
    ] {
        let pin = resolve_with(&format!("https://{host}/v1/metrics"), |_, _| async {
            panic!("literal address must not use DNS");
        })
        .await
        .unwrap();
        let expected_ip: IpAddr = host.trim_matches(['[', ']']).parse().unwrap();
        assert_eq!(pin.addrs, Some(vec![SocketAddr::new(expected_ip, 443)]));
    }
    for host in [
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "[fc00::1]",
        "[2002:0808:0808::1]",
        "[::ffff:127.0.0.1]",
    ] {
        assert!(resolve(&format!("https://{host}/"), &[]).await.is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_test_hosts_require_exclusively_loopback_resolution() {
    for scheme in ["http", "https"] {
        let endpoint = format!("{scheme}://localhost:4318/v1/metrics");
        assert!(resolve(&endpoint, &["127.0.0.1", "::1"]).await.is_ok());
        for ips in [
            vec!["8.8.8.8"],
            vec!["10.0.0.1"],
            vec!["127.0.0.1", "8.8.8.8"],
            vec!["::ffff:127.0.0.1"],
        ] {
            assert!(resolve(&endpoint, &ips).await.is_err());
        }
        for host in ["127.0.0.1", "[::1]"] {
            assert!(
                resolve(&format!("{scheme}://{host}:4318/"), &[])
                    .await
                    .is_ok()
            );
        }
        assert!(
            resolve(&format!("{scheme}://public.example/"), &["127.0.0.1"])
                .await
                .is_err()
        );
        assert!(
            resolve(&format!("{scheme}://dev.localhost/"), &["127.0.0.1"])
                .await
                .is_err()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_structure_never_resolves() {
    for endpoint in [
        "http://public.example/",
        "http://10.0.0.1/",
        "http://[fc00::1]/",
        "https://user:password@collector.example/",
        "https://collector.example/#fragment",
        "https://collector.example:0/",
        "https://collector.example:65536/",
        "https:///",
        "ftp://collector.example/",
    ] {
        assert!(
            resolve_with(endpoint, |_, _| async {
                panic!("invalid URL reached DNS");
            })
            .await
            .is_err()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolution_failures_are_privacy_safe() {
    let endpoint = "https://sensitive.example/secret?token=secret-query";
    let errors = [
        resolve(endpoint, &[]).await.err().unwrap(),
        resolve_with(endpoint, |_, _| async {
            Err(std::io::Error::other(
                "sensitive.example secret-query 127.0.0.1 bearer-secret",
            ))
        })
        .await
        .err()
        .unwrap(),
        resolve(endpoint, &["127.0.0.1"]).await.err().unwrap(),
    ];
    for error in errors {
        assert_eq!(error.to_string(), "collector request failed");
        assert_eq!(format!("{error:?}"), "CollectorRequestError");
        assert!(std::error::Error::source(&error).is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn resolution_is_deadline_bound() {
    let start = tokio::time::Instant::now();
    assert!(
        resolve_with("https://collector.example/", |_, _| async {
            std::future::pending().await
        })
        .await
        .is_err()
    );
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_attempt_resolves_fresh_and_checks_host_and_port() {
    let calls = AtomicUsize::new(0);
    let resolver = |host: String, port| {
        assert_eq!(host, "collector.example");
        assert_eq!(port, 8443);
        let call = calls.fetch_add(1, Ordering::SeqCst);
        async move {
            Ok(vec![
                if call == 0 { "8.8.8.8" } else { "127.0.0.1" }
                    .parse()
                    .unwrap(),
            ])
        }
    };
    assert!(
        resolve_with("https://collector.example:8443/", &resolver)
            .await
            .is_ok()
    );
    assert!(
        resolve_with("https://collector.example:8443/", &resolver)
            .await
            .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn connect_timeout_bounds_a_stalled_tls_handshake() {
    hand_in_direct_http_builder();
    // This watchdog uses wall time even after Tokio's clock is paused. Keep
    // it alive around both actual TCP/TLS readiness and deadline completion.
    let (finished, finish) = std::sync::mpsc::channel();
    let (expired, expiry) = tokio::sync::oneshot::channel();
    let watchdog = std::thread::spawn(move || {
        if matches!(
            finish.recv_timeout(Duration::from_secs(10)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            let _ = expired.send(());
        }
    });
    let operation = async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "https://localhost:{}/v1/metrics",
            listener.local_addr().unwrap().port()
        );
        let pin = resolve(&endpoint, &["127.0.0.1"]).await.unwrap();
        let client = pin.build_client().unwrap();
        let (hello_sent, hello_received) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let collector = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // Handshake messages can span TLS records. A TCP accept or one
            // readable byte alone does not establish ClientHello readiness.
            let _handshake = read_client_hello_handshake(&mut stream).await;
            hello_sent.send(()).unwrap();
            // Deliberately withhold ServerHello; no certificate or trust
            // validation is fabricated by this connection-deadline fixture.
            released.await.unwrap();
        });
        // The real connect timer starts no earlier than this instant. Its
        // socket/TLS setup still runs on real time until complete ClientHello.
        let request_started = tokio::time::Instant::now();
        let mut request = tokio::spawn(async move { client.get(pin.url).send().await });
        tokio::time::timeout(Duration::from_secs(5), hello_received)
            .await
            .expect("the collector must read the complete ClientHello")
            .unwrap();
        assert!(
            !request.is_finished(),
            "the TLS handshake must still be pending"
        );
        let hello_observed = tokio::time::Instant::now();
        tokio::time::pause();
        // Leave a margin for the bounded pending probe; readiness time must
        // not make a healthy ten-second connect timer look prematurely short.
        let pending_at = request_started + CONNECT_TIMEOUT - Duration::from_millis(10);
        tokio::time::advance(pending_at.saturating_duration_since(tokio::time::Instant::now()))
            .await;
        if tokio::time::timeout(Duration::from_millis(1), &mut request)
            .await
            .is_ok()
        {
            release.send(()).unwrap();
            collector.await.unwrap();
            tokio::time::resume();
            panic!("connect timeout must retain its configured budget after ClientHello");
        }
        tokio::time::advance(
            (hello_observed + Duration::from_secs(11))
                .saturating_duration_since(tokio::time::Instant::now()),
        )
        .await;
        let error = tokio::time::timeout(Duration::from_millis(1), &mut request)
            .await
            .expect("connect timeout must fire before the thirty-second request deadline")
            .unwrap()
            .unwrap_err();
        assert!(
            error.is_timeout(),
            "expected a real reqwest timeout: {error:?}"
        );
        assert!(
            error.is_connect(),
            "the timeout must be in connection setup"
        );
        release.send(()).unwrap();
        collector.await.unwrap();
        tokio::time::resume();
    };
    tokio::select! {
        () = operation => {},
        _ = expiry => panic!("TLS timeout fixture exceeded its wall-clock watchdog"),
    }
    finished.send(()).unwrap();
    watchdog.join().unwrap();
}

// The builder is a process-wide OnceLock. A subprocess preserves the same
// isolation under cargo test's shared process and nextest's per-test process.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clients_fail_closed_until_the_first_builder_policy_is_installed() {
    const CHILD: &str = "MDK_COLLECTOR_BUILDER_POLICY_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let pin = resolve("https://collector.example/v1/metrics", &["8.8.8.8"])
            .await
            .unwrap();
        assert!(pin.build_client().is_err());

        hand_in_http_route(|_| Err("sensitive proxy configuration"));
        let error = pin.build_client().unwrap_err();
        assert_eq!(error.to_string(), "collector request failed");
        assert_eq!(format!("{error:?}"), "CollectorRequestError");
        assert!(
            resolve_with("https://collector.example/v1/metrics", |_, _| async {
                panic!("a refused route must not resolve the hostname locally")
            })
            .await
            .is_err()
        );

        // A later permissive registration cannot replace the original policy.
        hand_in_http_route(|_| Ok(None));
        assert!(pin.build_client().is_err());
        return;
    }
    let output = tokio::task::spawn_blocking(|| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "collector_host_safety::tests::clients_fail_closed_until_the_first_builder_policy_is_installed",
                "--nocapture",
            ])
            .env(CHILD, "1")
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
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed"),
        "the isolated policy test must actually execute"
    );
}

#[test]
fn retired_hosts_match_exactly_ignoring_case_and_trailing_dots() {
    let retired = retired_relay_hosts()
        .into_iter()
        .next()
        .expect("centralized retired host list");
    for host in [
        retired.clone(),
        retired.to_ascii_uppercase(),
        format!("{retired}."),
        format!("{}.", retired.to_ascii_uppercase()),
    ] {
        assert!(host_is_retired(&host), "{host}");
    }
    for host in [
        format!("sub.{retired}"),
        format!("{retired}.example"),
        "collector.example".to_owned(),
        String::new(),
    ] {
        assert!(!host_is_retired(&host), "{host}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn collector_client_hello_offers_x25519mlkem768_first() {
    hand_in_direct_http_builder();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "https://localhost:{}/v1/metrics",
        listener.local_addr().unwrap().port()
    );
    let pin = resolve(&endpoint, &["127.0.0.1"]).await.unwrap();
    let client = pin.build_client().unwrap();
    let accept = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let handshake = read_client_hello_handshake(&mut stream).await;
        drop(stream);
        handshake
    };
    let (handshake, result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(accept, client.get(pin.url).send())
    })
    .await
    .unwrap();
    assert!(result.is_err());

    let (key_share_groups, supported_groups) = parse_client_hello_groups(&handshake);
    assert_eq!(key_share_groups, vec![0x11EC, 0x001D]);
    assert_eq!(supported_groups.first().copied(), Some(0x11EC));
}

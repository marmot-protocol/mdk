//! Application-runtime node for isolated distributed campaigns.
//!
//! The JSONL node protocol remains simulator-owned. Real sockets and the
//! campaign-only relay bridge live here at the OS orchestration boundary.

use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use cgka_conformance_simulator::node_protocol::{
    NodeConfig, honors_immediate_maintenance_override, parse_ciphersuites_csv,
    run_node_stdio_with_config,
};
use convergence_campaign_runner::{
    ISOLATED_BLOSSOM_PORT, ISOLATED_RELAY_NETWORK_ALIAS, ISOLATED_RELAY_PORT,
};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::time::{sleep, timeout};

const DEFAULT_RELAY_PROXY_LISTEN: &str = "127.0.0.1:18080";
const RELAY_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_PROXY_ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

#[derive(Debug, PartialEq, Eq)]
struct RelayProxyOptions {
    listen: SocketAddr,
}

struct NodeOptions {
    relay_proxy: Option<RelayProxyOptions>,
    blossom_proxy: Option<RelayProxyOptions>,
    node_config: NodeConfig,
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if let [mode, role] = args.as_slice()
        && mode == "--app-harness"
    {
        return match cgka_conformance_simulator::app_runtime::run_app_process_stdio(role).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    init_diagnostics();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            tracing::error!(
                target: "convergence_campaign_runner",
                method = "cgka_conformance_node_main",
                failure = "node_io"
            );
            ExitCode::FAILURE
        }
    }
}

fn init_diagnostics() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .try_init();
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let options = parse_node_options(std::env::args().skip(1))?;
    if let Some(proxy) = options.relay_proxy {
        let listener = TcpListener::bind(proxy.listen).await?;
        tokio::spawn(run_isolated_service_proxy(listener, ISOLATED_RELAY_PORT));
    }
    if let Some(proxy) = options.blossom_proxy {
        let listener = TcpListener::bind(proxy.listen).await?;
        tokio::spawn(run_isolated_service_proxy(listener, ISOLATED_BLOSSOM_PORT));
    }
    run_node_stdio_with_config(options.node_config).await?;
    Ok(())
}

fn parse_node_options(
    args: impl Iterator<Item = String>,
) -> Result<NodeOptions, Box<dyn std::error::Error>> {
    let args = args.collect::<Vec<_>>();
    let mut allow_cleartext_relay = false;
    let mut relay_proxy_listen: Option<SocketAddr> = None;
    let mut blossom_proxy_listen: Option<SocketAddr> = None;
    let mut node_config = NodeConfig::default();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--allow-cleartext-isolated-relay" => {
                allow_cleartext_relay = true;
                index += 1;
            }
            "--relay-proxy-listen" => {
                if !allow_cleartext_relay {
                    return Err(usage().into());
                }
                let raw = args
                    .get(index + 1)
                    .ok_or("missing relay proxy listen address")?;
                relay_proxy_listen = Some(raw.parse::<SocketAddr>()?);
                index += 2;
            }
            "--blossom-proxy-listen" => {
                if !allow_cleartext_relay {
                    return Err(usage().into());
                }
                let raw = args
                    .get(index + 1)
                    .ok_or("missing blossom proxy listen address")?;
                blossom_proxy_listen = Some(raw.parse::<SocketAddr>()?);
                index += 2;
            }
            "--blossom-url" => {
                let raw = args.get(index + 1).ok_or("missing blossom URL")?;
                node_config.default_blossom_endpoints.push(raw.clone());
                index += 2;
            }
            "--classical-only" => {
                if node_config.supported_ciphersuites.is_some() {
                    return Err("ciphersuite selection flags cannot be repeated or combined".into());
                }
                node_config.supported_ciphersuites =
                    NodeConfig::classical_only().supported_ciphersuites;
                index += 1;
            }
            "--supported-ciphersuites" => {
                if node_config.supported_ciphersuites.is_some() {
                    return Err("ciphersuite selection flags cannot be repeated or combined".into());
                }
                let raw = args
                    .get(index + 1)
                    .ok_or("missing supported ciphersuites CSV")?;
                let suites = parse_ciphersuites_csv(raw)?;
                node_config.supported_ciphersuites = Some(suites);
                index += 2;
            }
            "--immediate-maintenance" => {
                if !honors_immediate_maintenance_override() {
                    return Err(
                        "immediate maintenance requires a test-policy-overrides build".into(),
                    );
                }
                node_config.immediate_maintenance = true;
                index += 1;
            }
            _ => {
                return Err(if allow_cleartext_relay {
                    "unexpected node argument".into()
                } else {
                    usage().into()
                });
            }
        }
    }
    let relay_proxy = if allow_cleartext_relay {
        let listen = match relay_proxy_listen {
            Some(listen) => listen,
            None => DEFAULT_RELAY_PROXY_LISTEN.parse::<SocketAddr>()?,
        };
        if !listen.ip().is_loopback() {
            return Err("relay proxy listener must be loopback-only".into());
        }
        Some(RelayProxyOptions { listen })
    } else {
        None
    };
    let blossom_proxy = if let Some(listen) = blossom_proxy_listen {
        if !listen.ip().is_loopback() {
            return Err("blossom proxy listener must be loopback-only".into());
        }
        Some(RelayProxyOptions { listen })
    } else {
        None
    };
    Ok(NodeOptions {
        relay_proxy,
        blossom_proxy,
        node_config,
    })
}

fn usage() -> &'static str {
    "usage: cgka-conformance-node [--allow-cleartext-isolated-relay [--relay-proxy-listen LOOPBACK:PORT] [--blossom-proxy-listen LOOPBACK:PORT]] [--blossom-url URL] [--classical-only | --supported-ciphersuites CSV] [--immediate-maintenance]"
}

async fn resolve_authorized_campaign_service(
    port: u16,
) -> Result<SocketAddr, Box<dyn std::error::Error + Send + Sync>> {
    // This is not a general host dial. The runner owns this fixed alias and
    // attaches it only to the relay container on the isolated campaign network.
    // General outbound dials must use the shared public-host safety gate instead.
    let mut addresses = lookup_host((ISOLATED_RELAY_NETWORK_ALIAS, port))
        .await?
        .collect::<Vec<_>>();
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| !is_private_container_ip(address.ip()))
    {
        return Err(
            "relay proxy upstream must resolve only inside the private container network".into(),
        );
    }
    addresses.sort_unstable();
    Ok(addresses[0])
}

fn is_private_container_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

async fn run_isolated_service_proxy(listener: TcpListener, upstream_port: u16) {
    loop {
        let (mut inbound, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => {
                tracing::warn!(
                    target: "convergence_campaign_runner",
                    method = "run_relay_proxy",
                    failure = "accept"
                );
                sleep(RELAY_PROXY_ACCEPT_RETRY_DELAY).await;
                continue;
            }
        };
        tokio::spawn(async move {
            let resolved = match timeout(
                RELAY_PROXY_CONNECT_TIMEOUT,
                resolve_authorized_campaign_service(upstream_port),
            )
            .await
            {
                Ok(Ok(resolved)) => resolved,
                Ok(Err(_)) => {
                    tracing::warn!(
                        target: "convergence_campaign_runner",
                        method = "run_relay_proxy",
                        failure = "resolve"
                    );
                    return;
                }
                Err(_) => {
                    tracing::warn!(
                        target: "convergence_campaign_runner",
                        method = "run_relay_proxy",
                        failure = "resolve_timeout"
                    );
                    return;
                }
            };
            let mut outbound =
                match timeout(RELAY_PROXY_CONNECT_TIMEOUT, TcpStream::connect(resolved)).await {
                    Ok(Ok(outbound)) => outbound,
                    Ok(Err(_)) => {
                        tracing::warn!(
                            target: "convergence_campaign_runner",
                            method = "run_relay_proxy",
                            failure = "connect"
                        );
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(
                            target: "convergence_campaign_runner",
                            method = "run_relay_proxy",
                            failure = "connect_timeout"
                        );
                        return;
                    }
                };
            let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args<'a>(values: &'a [&'a str]) -> impl Iterator<Item = String> + 'a {
        values.iter().copied().map(str::to_owned)
    }

    #[test]
    fn relay_proxy_requires_explicit_cleartext_boundary_opt_in() {
        let error = parse_node_options(args(&["--relay-proxy-listen", "127.0.0.1:18080"]))
            .err()
            .unwrap();
        assert_eq!(error.to_string(), usage());
    }

    #[test]
    fn relay_proxy_listen_is_explicitly_configurable() {
        let options = parse_node_options(args(&[
            "--allow-cleartext-isolated-relay",
            "--relay-proxy-listen",
            "127.0.0.1:28080",
        ]))
        .unwrap();
        assert_eq!(
            options.relay_proxy,
            Some(RelayProxyOptions {
                listen: "127.0.0.1:28080".parse().unwrap(),
            })
        );
    }

    #[test]
    fn relay_proxy_rejects_non_loopback_listener() {
        let error = parse_node_options(args(&[
            "--allow-cleartext-isolated-relay",
            "--relay-proxy-listen",
            "0.0.0.0:28080",
        ]))
        .err()
        .unwrap();
        assert_eq!(
            error.to_string(),
            "relay proxy listener must be loopback-only"
        );
    }

    #[test]
    fn relay_proxy_rejects_configurable_upstream() {
        let error = parse_node_options(args(&[
            "--allow-cleartext-isolated-relay",
            "--relay-proxy",
            "other-service:8080",
        ]))
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "unexpected node argument");
    }

    #[test]
    fn container_ip_policy_rejects_public_and_loopback_addresses() {
        assert!(is_private_container_ip("172.18.0.2".parse().unwrap()));
        assert!(is_private_container_ip("fd00::2".parse().unwrap()));
        assert!(!is_private_container_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_private_container_ip("127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn blossom_url_flag_is_accepted_with_or_without_relay_proxy() {
        let standalone =
            parse_node_options(args(&["--blossom-url", "http://127.0.0.1:18081"])).unwrap();
        assert_eq!(standalone.relay_proxy, None);
        assert_eq!(standalone.blossom_proxy, None);
        assert_eq!(
            standalone.node_config.default_blossom_endpoints,
            vec!["http://127.0.0.1:18081"]
        );

        let proxied = parse_node_options(args(&[
            "--allow-cleartext-isolated-relay",
            "--relay-proxy-listen",
            "127.0.0.1:28080",
            "--blossom-proxy-listen",
            "127.0.0.1:28081",
            "--blossom-url",
            "http://127.0.0.1:28081",
        ]))
        .unwrap();
        assert_eq!(
            proxied.relay_proxy,
            Some(RelayProxyOptions {
                listen: "127.0.0.1:28080".parse().unwrap(),
            })
        );
        assert_eq!(
            proxied.blossom_proxy,
            Some(RelayProxyOptions {
                listen: "127.0.0.1:28081".parse().unwrap(),
            })
        );
        assert_eq!(
            proxied.node_config.default_blossom_endpoints,
            vec!["http://127.0.0.1:28081"]
        );
    }

    #[test]
    fn blossom_proxy_requires_opt_in_and_loopback_only() {
        let missing_opt_in =
            parse_node_options(args(&["--blossom-proxy-listen", "127.0.0.1:18081"]))
                .err()
                .unwrap();
        assert_eq!(missing_opt_in.to_string(), usage());

        let non_loopback = parse_node_options(args(&[
            "--allow-cleartext-isolated-relay",
            "--blossom-proxy-listen",
            "0.0.0.0:18081",
        ]))
        .err()
        .unwrap();
        assert_eq!(
            non_loopback.to_string(),
            "blossom proxy listener must be loopback-only"
        );
    }

    #[test]
    fn ciphersuite_flags_parse_and_reject_conflicts() {
        let classical = parse_node_options(args(&["--classical-only"])).unwrap();
        assert_eq!(
            classical.node_config.supported_ciphersuites,
            Some(vec![0x0001])
        );

        let explicit =
            parse_node_options(args(&["--supported-ciphersuites", "0x0001,0x0020"])).unwrap();
        assert_eq!(
            explicit.node_config.supported_ciphersuites,
            Some(vec![0x0001, 0x0020])
        );

        assert!(
            parse_node_options(args(&[
                "--classical-only",
                "--supported-ciphersuites",
                "0x0001,0x0020",
            ]))
            .is_err()
        );
        assert!(parse_node_options(args(&["--classical-only", "--classical-only"])).is_err());
        assert!(parse_node_options(args(&["--supported-ciphersuites", "0x9999"])).is_err());
    }

    #[test]
    fn immediate_maintenance_flag_matches_build_capability() {
        let parsed = parse_node_options(args(&["--immediate-maintenance"]));
        if honors_immediate_maintenance_override() {
            assert!(parsed.unwrap().node_config.immediate_maintenance);
        } else {
            assert!(parsed.is_err());
        }
    }
}

//! Per-attempt collector resolution and pinning. No DNS cache or connection
//! pool survives an export attempt; retries must clear the same gate again.
//! Relay NIP-11 fetches (`relay_caps.rs`) pin through [`pin_with`] too.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::OnceLock,
    time::Duration,
};

use cgka_traits::app_components::{is_loopback_ip, reject_non_public_ip};
use transport_nostr::retired_relay_hosts;
use url::{Host, Url};

use crate::export_config::{endpoint_host_is_loopback, parse_relay_telemetry_endpoint};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Applies the process network policy to a request bound for one URL.
/// `Ok(Some(proxy))` means the request goes through that proxy, which resolves
/// the name; `Ok(None)` means direct, after local pinning.
pub type HttpRoute = fn(&Url) -> Result<Option<reqwest::Proxy>, &'static str>;

/// The process network policy every collector client is built through.
/// `marmot-app` hands in its route when it builds a `MarmotApp`. Until then no
/// collector client is built, so nothing dials.
static HTTP_ROUTE: OnceLock<HttpRoute> = OnceLock::new();

/// Hands in the process network policy. Only the first call takes effect.
pub fn hand_in_http_route(route: HttpRoute) {
    let _ = HTTP_ROUTE.set(route);
}

fn http_route(url: &Url) -> Result<Option<reqwest::Proxy>, CollectorRequestError> {
    let route = HTTP_ROUTE.get().ok_or(CollectorRequestError)?;
    route(url).map_err(|_| CollectorRequestError)
}

/// For this set's own tests that dial a loopback collector without a `MarmotApp`: a route that
/// is always direct, as the process policy is with no proxy configured.
/// The tests of the policy itself live in `marmot-app` and hand in its route.
#[cfg(test)]
pub(crate) fn hand_in_direct_http_builder() {
    hand_in_http_route(|_| Ok(None));
}

/// Context-free failure from collector resolution or client construction.
///
/// Display and Debug stay free of endpoint, DNS, and address material so the
/// helper can be used from default-build upload paths without a feature-gated
/// public error variant.
#[derive(Debug)]
pub struct CollectorRequestError;

impl std::fmt::Display for CollectorRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("collector request failed")
    }
}

impl std::error::Error for CollectorRequestError {}

// Deliberately no Debug: the configured URL and DNS answers are private.
pub struct PinnedCollector {
    pub(crate) url: Url,
    /// Locally vetted addresses, or `None` when the request goes through a
    /// proxy that resolves the name itself.
    addrs: Option<Vec<SocketAddr>>,
    proxy: Option<reqwest::Proxy>,
}

impl PinnedCollector {
    /// The URL this pin was made for; a client from [`Self::build_client`]
    /// dials its host only at the pinned addresses, or through the proxy.
    pub fn url(&self) -> &Url {
        &self.url
    }

    pub(crate) fn build_client(&self) -> Result<reqwest::Client, CollectorRequestError> {
        self.build_client_with_timeouts(CONNECT_TIMEOUT, REQUEST_TIMEOUT)
    }

    /// [`Self::build_client`] with its own connect and whole-request limits.
    // `build_client_from` applies the process network policy.
    #[allow(clippy::disallowed_methods)]
    pub fn build_client_with_timeouts(
        &self,
        connect: Duration,
        request: Duration,
    ) -> Result<reqwest::Client, CollectorRequestError> {
        self.build_client_from(reqwest::Client::builder(), connect, request)
    }

    fn build_client_from(
        &self,
        builder: reqwest::ClientBuilder,
        connect: Duration,
        request: Duration,
    ) -> Result<reqwest::Client, CollectorRequestError> {
        // Until a policy is handed in, nothing dials. A pin made under a
        // proxy keeps that proxy; a direct pin must still be direct now.
        let route = http_route(&self.url)?;
        if self.proxy.is_none() && route.is_some() {
            return Err(CollectorRequestError);
        }
        // Environment proxies never replace or bypass the policy.
        let mut builder = builder
            .no_proxy()
            .use_preconfigured_tls(transport_nostr_adapter::tls::http1_client_config())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect)
            .timeout(request);
        match (&self.proxy, &self.addrs) {
            (Some(proxy), _) => builder = builder.proxy(proxy.clone()),
            // Keep the original URL for TLS trust/SNI and the HTTP Host header.
            // Literal IP URLs dial that already-validated IP without DNS.
            (None, Some(addrs)) => {
                builder = builder
                    .resolve_to_addrs(self.url.host_str().ok_or(CollectorRequestError)?, addrs);
            }
            (None, None) => return Err(CollectorRequestError),
        }
        builder.build().map_err(|_| CollectorRequestError)
    }
}

/// Whether `host` names a host on the centralized retired-relay denylist.
/// The match is exact and ASCII case-insensitive, ignoring trailing root dots;
/// a subdomain of a retired host is a different host. A collector that dials a
/// host-supplied URL rejects these before resolving it.
pub(crate) fn host_is_retired(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    retired_relay_hosts()
        .iter()
        .any(|retired| host.eq_ignore_ascii_case(retired))
}

pub async fn system_resolve(host: String, port: u16) -> std::io::Result<Vec<IpAddr>> {
    tokio::net::lookup_host((host.as_str(), port))
        .await
        .map(|addrs| addrs.map(|addr| addr.ip()).collect())
}

pub(crate) async fn resolve_with<F, Fut>(
    endpoint: &str,
    resolver: F,
) -> Result<PinnedCollector, CollectorRequestError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    let url = parse_relay_telemetry_endpoint(endpoint).ok_or(CollectorRequestError)?;
    // The test endpoint must stay on this device. In particular, HTTP
    // localhost resolving to a public IP must never send plaintext auth.
    let loopback_test = endpoint_host_is_loopback(url.as_str());
    pin_with(url, loopback_test, CONNECT_TIMEOUT, resolver).await
}

/// Pins `url` for one request. Under a proxy that routes it, the proxy
/// resolves the name and nothing is resolved here; a literal IP is still
/// vetted. Otherwise resolves `url`'s host once within `resolve_timeout`,
/// validates every address and pins them all. `loopback` admits loopback
/// addresses and then requires every address to be one; callers set it only
/// for a literal loopback host the configuration opted into, never from a
/// resolved address.
pub async fn pin_with<F, Fut>(
    url: Url,
    loopback: bool,
    resolve_timeout: Duration,
    resolver: F,
) -> Result<PinnedCollector, CollectorRequestError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    let port = url.port_or_known_default().ok_or(CollectorRequestError)?;
    // Proxied: the proxy resolves the name. No policy handed in yet: pin
    // locally; `build_client` refuses until one is.
    if !loopback
        && let Some(route) = HTTP_ROUTE.get()
        && let Some(proxy) = route(&url).map_err(|_| CollectorRequestError)?
    {
        return Ok(PinnedCollector {
            url,
            addrs: None,
            proxy: Some(proxy),
        });
    }
    let ips = match url.host().ok_or(CollectorRequestError)? {
        Host::Domain(host) => {
            tokio::time::timeout(resolve_timeout, resolver(host.to_owned(), port))
                .await
                .map_err(|_| CollectorRequestError)?
                .map_err(|_| CollectorRequestError)?
        }
        Host::Ipv4(ip) => vec![IpAddr::V4(ip)],
        Host::Ipv6(ip) => vec![IpAddr::V6(ip)],
    };
    if ips.is_empty() {
        return Err(CollectorRequestError);
    }
    for ip in &ips {
        if loopback && !is_loopback_ip(*ip) {
            return Err(CollectorRequestError);
        }
        reject_non_public_ip(*ip, loopback).map_err(|_| CollectorRequestError)?;
    }
    Ok(PinnedCollector {
        url,
        addrs: Some(
            ips.into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        ),
        proxy: None,
    })
}

/// Test hooks for the proxy tests in `marmot-app` (#2627). Each calls the crate-private item of
/// the same name; `new_for_test` builds a pin without resolution, so a fixture can pin an
/// unresolvable name to a loopback address.
#[cfg(any(test, feature = "test-support"))]
impl PinnedCollector {
    pub fn new_for_test(url: Url, addrs: Vec<SocketAddr>) -> Self {
        Self {
            url,
            addrs: Some(addrs),
            proxy: None,
        }
    }

    pub fn build_client_for_test(&self) -> Result<reqwest::Client, CollectorRequestError> {
        self.build_client()
    }

    pub fn build_client_from_for_test(
        &self,
        builder: reqwest::ClientBuilder,
        connect: Duration,
        request: Duration,
    ) -> Result<reqwest::Client, CollectorRequestError> {
        self.build_client_from(builder, connect, request)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub async fn resolve_with_for_test<F, Fut>(
    endpoint: &str,
    resolver: F,
) -> Result<PinnedCollector, CollectorRequestError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    resolve_with(endpoint, resolver).await
}

#[cfg(test)]
mod tests;

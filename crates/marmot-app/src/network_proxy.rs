//! The process network policy as `marmot-app` applies it.
//!
//! Relay sockets follow it through the adapter's transport. HTTP follows it
//! here: direct traffic keeps MDK's resolve-vet-pin path, while proxied
//! traffic hands hostnames to the proxy (`socks5h`), so no DNS query leaves
//! the device. A proxied request never resolves locally, and a cached HTTP
//! client built under an older policy generation is never reused.

use std::net::IpAddr;

use nostr_sdk::prelude::ClientBuilder;
pub(crate) use transport_nostr_adapter::network_policy::IsolationScope;
use transport_nostr_adapter::network_policy::{self as policy, Route};
use transport_nostr_adapter::network_proxy as process_proxy;
use url::{Host, Url};

pub(crate) fn config_error(detail: &'static str) -> crate::AppError {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, detail).into()
}

/// Fail when the policy is invalid, so a runtime never opens with traffic
/// silently blocked by a configuration mistake.
pub(crate) fn validate_policy() -> Result<(), crate::AppError> {
    policy::current_policy().map(|_| ()).map_err(config_error)
}

/// A relay client builder in `scope`.
pub(crate) fn nostr_builder(scope: IsolationScope) -> ClientBuilder {
    process_proxy::nostr_builder(scope)
}

/// How one HTTP request to a URL should go.
pub(crate) enum HttpRoute {
    /// Resolve and vet locally, then pin, as MDK always has.
    Direct,
    /// Through the proxy: the proxy resolves the name. Literal IPs were
    /// vetted here first.
    Proxied(Box<reqwest::Proxy>),
}

/// The route for a request to `url` in `scope`. `allow_loopback` admits a
/// loopback literal (dev-only endpoints); anything else private is refused
/// before the proxy is asked to reach it.
pub(crate) fn http_route(
    url: &Url,
    scope: &IsolationScope,
    allow_loopback: bool,
) -> Result<HttpRoute, &'static str> {
    http_route_with(&*policy::current_policy()?, url, scope, allow_loopback)
}

/// [`http_route`] under `policy`, for a caller that caches the client under
/// that policy's generation ([`policy::snapshot`]).
///
/// Preferred mode has no HTTP-side detector of its own: while relay dials
/// find the proxy down, [`policy::route_with`] returns `Direct` for clearnet
/// and HTTP follows. Until then an HTTP request fails rather than go direct.
pub(crate) fn http_route_with(
    policy: &policy::NetworkPolicy,
    url: &Url,
    scope: &IsolationScope,
    allow_loopback: bool,
) -> Result<HttpRoute, &'static str> {
    let host = url.host().ok_or("URL must include a host")?;
    let host_name = match host {
        Host::Domain(domain) => domain.to_owned(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    // Loopback endpoints (dev, tests) never leave the device: no proxy can
    // reach them and none is needed.
    if allow_loopback
        && url
            .host()
            .is_some_and(cgka_traits::app_components::is_loopback_host)
    {
        return Ok(HttpRoute::Direct);
    }
    match policy::route_with(policy, &host_name, scope) {
        Route::Refuse(reason) => Err(reason),
        Route::Direct => Ok(HttpRoute::Direct),
        Route::Proxy {
            addr,
            credentials,
            fallback_direct: _,
        } => {
            if let Ok(ip) = host_name.parse::<IpAddr>() {
                cgka_traits::app_components::reject_non_public_ip(ip, false)
                    .map_err(|_| "URL host is not a public address")?;
            }
            // socks5h: the proxy resolves the name. Credentials go in the
            // URL so reqwest negotiates RFC 1929 with the proxy.
            let mut proxy_url = Url::parse("socks5h://127.0.0.1:1").expect("static URL");
            proxy_url
                .set_ip_host(addr.ip())
                .map_err(|()| policy::CONFIG_ERROR)?;
            proxy_url
                .set_port(Some(addr.port()))
                .map_err(|()| policy::CONFIG_ERROR)?;
            if let Some(credentials) = credentials {
                proxy_url
                    .set_username(&percent_encode(&credentials.username))
                    .map_err(|()| policy::CONFIG_ERROR)?;
                proxy_url
                    .set_password(Some(&percent_encode(&credentials.password)))
                    .map_err(|()| policy::CONFIG_ERROR)?;
            }
            let proxy =
                reqwest::Proxy::all(proxy_url.as_str()).map_err(|_| policy::CONFIG_ERROR)?;
            Ok(HttpRoute::Proxied(Box::new(proxy)))
        }
    }
}

fn percent_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// The builder every MDK HTTP client starts from: no environment proxy can
/// replace or bypass the policy (`ALL_PROXY`, `NO_PROXY`). The caller adds
/// the route from [`http_route`] per request target.
pub(crate) fn http_builder(
    builder: reqwest::ClientBuilder,
) -> Result<reqwest::ClientBuilder, &'static str> {
    policy::current_policy()?;
    // Also install the explicit PQ-capable HTTP/1.1 rustls ClientConfig
    // (`X25519MLKEM768` first).
    Ok(builder
        .no_proxy()
        .use_preconfigured_tls(transport_nostr_adapter::tls::http1_client_config()))
}

/// [`http_builder`] for a single destination: applies its route. A proxied
/// client must get no DNS pins; the bool says so.
fn http_builder_for(
    builder: reqwest::ClientBuilder,
    url: &Url,
    scope: &IsolationScope,
    allow_loopback: bool,
) -> Result<(reqwest::ClientBuilder, bool), &'static str> {
    let builder = http_builder(builder)?;
    match http_route(url, scope, allow_loopback)? {
        HttpRoute::Direct => Ok((builder, false)),
        HttpRoute::Proxied(proxy) => Ok((builder.proxy(*proxy), true)),
    }
}

/// The Open Ranking search client, in its own anonymous scope: search terms
/// must not share a circuit with an account's traffic.
pub(crate) fn open_ranking_http_builder(
    builder: reqwest::ClientBuilder,
    url: &Url,
) -> Result<(reqwest::ClientBuilder, bool), &'static str> {
    http_builder_for(builder, url, &IsolationScope::anonymous("search"), false)
}

/// The collector route, handed to `marmot-observability` so that crate stays
/// free of the policy types. Loopback collectors (local test endpoints) stay
/// direct.
pub(crate) fn collector_route(url: &Url) -> Result<Option<reqwest::Proxy>, &'static str> {
    policy::current_policy()?;
    match http_route(url, &IsolationScope::anonymous("collector"), true)? {
        HttpRoute::Direct => Ok(None),
        HttpRoute::Proxied(proxy) => Ok(Some(*proxy)),
    }
}

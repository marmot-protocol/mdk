//! Explicit process-wide SOCKS5 routing. HTTP keeps its validated DNS pins;
//! relay hostnames are resolved by the proxy through the SDK's SOCKS5 transport.

use nostr_sdk::prelude::ClientBuilder;
use transport_nostr_adapter::network_proxy as process_proxy;

pub(crate) fn config_error(detail: &'static str) -> crate::AppError {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, detail).into()
}

pub(crate) fn nostr_builder() -> ClientBuilder {
    process_proxy::nostr_builder(process_proxy::socks5_proxy())
}

pub(crate) fn http_builder(
    builder: reqwest::ClientBuilder,
) -> Result<reqwest::ClientBuilder, &'static str> {
    http_builder_for(builder, process_proxy::socks5_proxy()?.as_deref())
}

/// [`http_builder`] for an explicit proxy instead of the installed policy. The
/// connectivity check uses it to probe a candidate it has not installed.
pub(crate) fn http_builder_for(
    builder: reqwest::ClientBuilder,
    proxy: Option<&process_proxy::ProxyConfig>,
) -> Result<reqwest::ClientBuilder, &'static str> {
    // Remove explicit and environment proxies first: NO_PROXY must not bypass
    // the chosen proxy, and ALL_PROXY must not replace it. Also install the
    // explicit PQ-capable HTTP/1.1 rustls ClientConfig (`X25519MLKEM768` first).
    let builder = builder
        .no_proxy()
        .use_preconfigured_tls(transport_nostr_adapter::tls::http1_client_config());
    match proxy {
        Some(config) => {
            // socks5h would ignore resolve_to_addrs and allow proxy-side DNS
            // rebinding into private services. socks5 sends the vetted IP while
            // reqwest retains the original URL for TLS/SNI and the Host header.
            let mut proxy = reqwest::Proxy::all(format!("socks5://{}", config.addr))
                .map_err(|_| process_proxy::CONFIG_ERROR)?;
            if let Some(credentials) = &config.credentials {
                proxy = proxy.basic_auth(&credentials.username, &credentials.password);
            }
            Ok(builder.proxy(proxy))
        }
        None => Ok(builder),
    }
}

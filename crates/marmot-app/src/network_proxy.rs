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

pub(crate) fn http_builder() -> Result<reqwest::ClientBuilder, &'static str> {
    routed_client_builder(process_proxy::socks5_proxy()?.as_deref())
}

/// A new `reqwest` client builder, already routed through `proxy`. This is
/// the crate's sole production `reqwest::Client::builder()` chokepoint:
/// [`http_builder`] passes the installed process proxy and the connectivity
/// check passes the candidate it probes.
#[expect(
    clippy::disallowed_methods,
    reason = "sole production reqwest::Client::builder() chokepoint applying proxy and PQ TLS policy"
)]
pub(crate) fn routed_client_builder(
    proxy: Option<&process_proxy::ProxyConfig>,
) -> Result<reqwest::ClientBuilder, &'static str> {
    // Remove explicit and environment proxies first: NO_PROXY must not bypass
    // the chosen proxy, and ALL_PROXY must not replace it. Also install the
    // explicit PQ-capable HTTP/1.1 rustls ClientConfig (`X25519MLKEM768` first).
    let builder = reqwest::Client::builder()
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
                // reqwest stores proxy credentials in URL userinfo, where
                // `Url::set_username`/`set_password` leave `%` unescaped while
                // hyper-util percent-decodes userinfo for SOCKS5 auth. Escape
                // literal `%` so sequences like `%41` and `%25` match relays.
                let username = zeroize::Zeroizing::new(credentials.username.replace('%', "%25"));
                let password = zeroize::Zeroizing::new(credentials.password.replace('%', "%25"));
                proxy = proxy.basic_auth(&username, &password);
            }
            Ok(builder.proxy(proxy))
        }
        None => Ok(builder),
    }
}

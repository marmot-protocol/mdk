//! Shared process proxy policy for MDK's SDK and HTTP consumers.

use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, OnceLock};
use std::task::{Context, Poll};

use async_wsocket::Message;
use cgka_traits::app_components::{
    is_loopback_host, is_loopback_ip, reject_non_public_socket_addr,
};
use futures::{Sink, SinkExt, StreamExt};
use nostr_sdk::prelude::{Client, ClientBuilder, Error, Url};
use nostr_sdk::transport::websocket::{WebSocketSink, WebSocketStream, WebSocketTransport};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_socks::tcp::Socks5Stream;
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};
use zeroize::Zeroizing;

// Match nostr-sdk's private default transport header. The socket regression
// compares both transports so an SDK upgrade cannot silently diverge.
const SDK_USER_AGENT: &str = "nostr-sdk/0.45.6";

/// Maximum combined UTF-8 byte length of SOCKS5 username plus password.
///
/// RFC 1929 allows 255 bytes per field, but `hyper-util` 0.1.22 shares a
/// 262-byte SOCKS5 handshake send buffer across negotiation (3 bytes),
/// authentication (`3 + username + password`), and an IPv6 CONNECT (22 bytes).
/// Capping the combined length at `262 - 28 = 234` bytes keeps validation
/// aligned with what the HTTP connector can send on both IPv4 and IPv6.
pub const MAX_COMBINED_CREDENTIAL_BYTES: usize = 234;

/// Privacy-safe error for invalid process proxy configuration.
pub const CONFIG_ERROR: &str = "invalid SOCKS5 configuration: WN_SOCKS5_PROXY requires a numeric IP and nonzero port; WN_SOCKS5_USERNAME and WN_SOCKS5_PASSWORD must both be empty or both be nonempty UTF-8 without NUL totaling at most 234 bytes, with a proxy endpoint";

/// Validated SOCKS5 endpoint and optional credentials.
#[derive(Clone)]
pub struct ProxyConfig {
    /// Numeric proxy endpoint; never resolved through DNS.
    pub addr: SocketAddr,
    /// RFC 1929 credentials, when authentication is enabled.
    pub credentials: Option<Credentials>,
    /// Whether this endpoint explicitly provides Tor egress and remote DNS.
    pub tor_egress: bool,
}

/// Validated RFC 1929 credentials, zeroized when released.
#[derive(Clone)]
pub struct Credentials {
    /// Nonempty UTF-8 username without NUL (`username.len() + password.len() <= MAX_COMBINED_CREDENTIAL_BYTES`).
    pub username: Zeroizing<String>,
    /// Nonempty UTF-8 password without NUL (`username.len() + password.len() <= MAX_COMBINED_CREDENTIAL_BYTES`).
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("addr", &self.addr)
            .field(
                "credentials",
                &self.credentials.as_ref().map(|_| "[redacted]"),
            )
            .field("tor_egress", &self.tor_egress)
            .finish()
    }
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &"[redacted]")
            .field("password", &"[redacted]")
            .finish()
    }
}

/// Process-wide routing policy. Install it before constructing any clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkPolicy {
    /// Route clients directly, retaining the existing DNS vetting and pinning.
    Off,
    /// Require the configured SOCKS5 proxy for every outbound connection. Its
    /// `tor_egress` decides whether callers may use Tor-specific resolution.
    Required(ProxyConfig),
}

const POLICY_CONFLICT_ERROR: &str = "network policy is already installed with a different policy";

#[derive(Clone, Debug, PartialEq, Eq)]
enum StoredPolicy {
    Off,
    Required(Arc<ProxyConfig>),
}

impl StoredPolicy {
    fn required(&self) -> Option<&Arc<ProxyConfig>> {
        match self {
            Self::Off => None,
            Self::Required(proxy) => Some(proxy),
        }
    }

    fn to_policy(&self) -> NetworkPolicy {
        match self {
            Self::Off => NetworkPolicy::Off,
            Self::Required(proxy) => NetworkPolicy::Required((**proxy).clone()),
        }
    }
}

impl PartialEq for Credentials {
    fn eq(&self, other: &Self) -> bool {
        self.username == other.username && self.password == other.password
    }
}

impl Eq for Credentials {}

impl Credentials {
    fn validate(&self) -> Result<(), &'static str> {
        if self.username.is_empty() || self.password.is_empty() {
            return Err(CONFIG_ERROR);
        }
        validate_credential_values(&self.username, &self.password)
    }
}

impl ProxyConfig {
    /// A scope id or flow label has no text form in a saved endpoint, so a
    /// policy carrying one would reload as a different policy.
    fn validate(&self) -> Result<(), &'static str> {
        if self.addr.port() == 0
            || matches!(self.addr, std::net::SocketAddr::V6(addr)
                if addr.scope_id() != 0 || addr.flowinfo() != 0)
        {
            return Err(CONFIG_ERROR);
        }
        if let Some(credentials) = &self.credentials {
            credentials.validate()?;
        }
        Ok(())
    }
}

impl PartialEq for ProxyConfig {
    fn eq(&self, other: &Self) -> bool {
        self.addr == other.addr
            && self.tor_egress == other.tor_egress
            && self.credentials == other.credentials
    }
}

impl Eq for ProxyConfig {}

impl NetworkPolicy {
    fn validate(&self) -> Result<StoredPolicy, &'static str> {
        match self {
            Self::Off => Ok(StoredPolicy::Off),
            Self::Required(proxy) => {
                proxy.validate()?;
                Ok(StoredPolicy::Required(Arc::new(proxy.clone())))
            }
        }
    }
}

#[derive(Default)]
struct PolicyLatch {
    policy: OnceLock<Result<StoredPolicy, &'static str>>,
}

impl PolicyLatch {
    fn new() -> Self {
        Self::default()
    }

    fn current(&self) -> Option<Result<StoredPolicy, &'static str>> {
        self.policy.get().cloned()
    }

    fn install(&self, candidate: Result<StoredPolicy, &'static str>) -> Result<(), &'static str> {
        if let Some(current) = self.current() {
            return match (&current, &candidate) {
                (Ok(current), Ok(candidate)) if current == candidate => Ok(()),
                (Err(current), _) => Err(*current),
                _ => Err(POLICY_CONFLICT_ERROR),
            };
        }
        let result = candidate.as_ref().err().copied();
        if self.policy.set(candidate.clone()).is_ok() {
            return match result {
                Some(error) => Err(error),
                None => Ok(()),
            };
        }
        let current = self.current().expect("policy installed");
        match (&current, &candidate) {
            (Ok(current), Ok(candidate)) if current == candidate => Ok(()),
            (Err(current), Err(candidate)) if current == candidate => Err(*current),
            _ => Err(POLICY_CONFLICT_ERROR),
        }
    }

    fn set(&self, policy: &NetworkPolicy) -> Result<(), &'static str> {
        self.install(policy.validate())
    }

    fn proxy(&self) -> Result<Option<Arc<ProxyConfig>>, &'static str> {
        if self.current().is_none() {
            let _ = self.install(read_proxy_env());
        }
        self.current()
            .expect("policy installed")
            .map(|policy| policy.required().cloned())
    }
}

static POLICY: LazyLock<PolicyLatch> = LazyLock::new(PolicyLatch::new);

/// Install the process-wide network policy exactly once.
///
/// Reinstalling the same policy is harmless; any different policy fails. An
/// invalid installation is itself latched as an error and can never be rescued
/// by a later environment change into direct routing.
pub fn set_network_policy(policy: &NetworkPolicy) -> Result<(), &'static str> {
    POLICY.set(policy)
}

/// Validate a candidate without installing it.
pub fn validate_network_policy(policy: &NetworkPolicy) -> Result<(), &'static str> {
    policy.validate().map(|_| ())
}

/// The policy installed in this process, or `None` when nothing has been
/// installed yet. This never reads the environment and never installs
/// anything, so a host can ask before opening a client without pinning Off.
pub fn installed_network_policy() -> Option<Result<NetworkPolicy, &'static str>> {
    POLICY
        .current()
        .map(|stored| stored.map(|stored| stored.to_policy()))
}

/// The policy the `WN_SOCKS5_*` environment selects, without installing it.
/// A host that already routes by one policy uses this to check that a root
/// with no saved policy would choose the same one.
pub fn environment_network_policy() -> Result<NetworkPolicy, &'static str> {
    read_proxy_env().map(|stored| stored.to_policy())
}

/// Resolve one destination under the installed policy. Off and generic SOCKS5
/// use a local lookup and return its addresses unvetted: callers must apply
/// their own destination policy before pinning, since some deliberately allow
/// loopback. Explicit Tor uses Tor RESOLVE, whose answer is rejected here
/// unless it is a public address.
pub async fn resolve_policy_host(host: &str, port: u16) -> io::Result<Vec<std::net::IpAddr>> {
    match POLICY
        .proxy()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
    {
        Some(proxy) if proxy.tor_egress => {
            // This returns addresses only. Port 0 is an address-only lookup
            // (reqwest's resolver passes it), but RESOLVE needs a real port,
            // and Tor ignores it for name resolution.
            let port = if port == 0 { 443 } else { port };
            let addr = resolve_tor_host(&proxy, host, port).await?;
            Ok(vec![addr.ip()])
        }
        _ => tokio::net::lookup_host((host, port))
            .await
            .map(|addrs| addrs.map(|addr| addr.ip()).collect())
            .map_err(|error| io::Error::new(error.kind(), "destination lookup failed")),
    }
}

fn env_value_with(
    name: &str,
    mut read: impl for<'a> FnMut(&'a str) -> Result<String, std::env::VarError>,
) -> Result<Zeroizing<String>, &'static str> {
    match read(name) {
        Ok(value) => Ok(Zeroizing::new(value)),
        Err(std::env::VarError::NotPresent) => Ok(Zeroizing::new(String::new())),
        Err(std::env::VarError::NotUnicode(_)) => Err(CONFIG_ERROR),
    }
}

fn validate_credential_values(username: &str, password: &str) -> Result<(), &'static str> {
    if username.is_empty() && password.is_empty() {
        return Ok(());
    }
    if [username, password]
        .iter()
        .any(|value| value.is_empty() || value.as_bytes().contains(&0))
        || username.len().saturating_add(password.len()) > MAX_COMBINED_CREDENTIAL_BYTES
    {
        return Err(CONFIG_ERROR);
    }
    Ok(())
}

fn credentials(
    username: Zeroizing<String>,
    password: Zeroizing<String>,
) -> Result<Option<Credentials>, &'static str> {
    validate_credential_values(&username, &password)?;
    Ok((!username.is_empty()).then(|| Credentials { username, password }))
}

/// Snapshot the process proxy policy on first use, including invalid settings.
/// Later environment changes cannot alter any MDK consumer's routing.
pub fn socks5_proxy() -> Result<Option<Arc<ProxyConfig>>, &'static str> {
    POLICY.proxy()
}

fn read_proxy_env() -> Result<StoredPolicy, &'static str> {
    read_proxy_env_with(|name: &str| std::env::var(name))
}

fn read_proxy_env_with(
    mut read: impl for<'a> FnMut(&'a str) -> Result<String, std::env::VarError>,
) -> Result<StoredPolicy, &'static str> {
    let mode = env_value_with("WN_NETWORK_MODE", &mut read)?;
    if mode.as_str() == "off" {
        return Ok(StoredPolicy::Off);
    }
    if !mode.is_empty() && mode.as_str() != "required" {
        return Err(CONFIG_ERROR);
    }
    let endpoint = env_value_with("WN_SOCKS5_PROXY", &mut read)?;
    let credentials = credentials(
        env_value_with("WN_SOCKS5_USERNAME", &mut read)?,
        env_value_with("WN_SOCKS5_PASSWORD", &mut read)?,
    )?;
    // Anything but empty, "0" or "1" is a typo for a privacy setting; treating
    // it as off would silently resolve names locally.
    let tor_egress = match env_value_with("WN_SOCKS5_TOR", &mut read)?.as_str() {
        "" | "0" => false,
        "1" => true,
        _ => return Err(CONFIG_ERROR),
    };
    if endpoint.is_empty() {
        return if credentials.is_none() && !tor_egress && mode.as_str() != "required" {
            Ok(StoredPolicy::Off)
        } else {
            Err(CONFIG_ERROR)
        };
    }
    let addr = parse_proxy(&endpoint)?;
    let proxy = ProxyConfig {
        addr,
        credentials,
        tor_egress,
    };
    proxy.validate()?;
    Ok(StoredPolicy::Required(Arc::new(proxy)))
}

fn parse_proxy(endpoint: &str) -> Result<SocketAddr, &'static str> {
    endpoint
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.port() != 0)
        .ok_or(CONFIG_ERROR)
}

fn proxy_error(message: &'static str) -> io::Error {
    io::Error::other(message)
}

async fn authenticate_tor_proxy(
    mut stream: TcpStream,
    proxy: &ProxyConfig,
) -> io::Result<TcpStream> {
    use tokio::io::AsyncReadExt;

    let authenticated = proxy.credentials.is_some();
    // Offer exactly one method: a proxy cannot then pick no-auth for a client
    // that was configured with credentials.
    let greeting: &[u8] = if authenticated {
        b"\x05\x01\x02"
    } else {
        b"\x05\x01\x00"
    };
    stream.write_all(greeting).await?;
    let mut method = [0; 2];
    stream.read_exact(&mut method).await?;
    let expected = if authenticated { 2 } else { 0 };
    if method != [5, expected] {
        return Err(proxy_error("Tor SOCKS5 authentication method rejected"));
    }
    if method[1] == 2 {
        let credentials = proxy
            .credentials
            .as_ref()
            .ok_or_else(|| proxy_error("Tor SOCKS5 credentials missing"))?;
        let username = credentials.username.as_bytes();
        let password = credentials.password.as_bytes();
        let mut login = Zeroizing::new(Vec::with_capacity(3 + username.len() + password.len()));
        login.push(1);
        login.push(username.len() as u8);
        login.extend_from_slice(username);
        login.push(password.len() as u8);
        login.extend_from_slice(password);
        stream.write_all(&login).await?;
        let mut status = [0; 2];
        stream.read_exact(&mut status).await?;
        if status != [1, 0] {
            return Err(proxy_error("Tor SOCKS5 authentication failed"));
        }
    }
    Ok(stream)
}

/// Resolve `host` through an explicitly Tor-enabled proxy using Tor RESOLVE.
///
/// The result must be an IP literal and must pass the same public-address gate
/// as direct relay routing. No local DNS lookup or direct fallback is performed.
pub async fn resolve_tor_host(
    proxy: &ProxyConfig,
    host: &str,
    port: u16,
) -> io::Result<SocketAddr> {
    if !proxy.tor_egress {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Tor resolution requires explicit Tor egress",
        ));
    }
    proxy
        .validate()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    if port == 0 || host.is_empty() || host.len() > 255 || host.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Tor resolution target",
        ));
    }
    // One deadline covers connect, authentication and the reply: a proxy that
    // accepts and stays silent would otherwise hold the caller before any HTTP
    // timeout has started. Expiry is an error, never a local lookup.
    tokio::time::timeout(TOR_RESOLVE_TIMEOUT, tor_resolve_exchange(proxy, host, port))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Tor SOCKS5 RESOLVE timed out"))?
}

/// Bound for one Tor RESOLVE, from TCP connect to the final reply byte.
const TOR_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

async fn tor_resolve_exchange(
    proxy: &ProxyConfig,
    host: &str,
    port: u16,
) -> io::Result<SocketAddr> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = authenticate_tor_proxy(TcpStream::connect(proxy.addr).await?, proxy).await?;
    // Tor RESOLVE (0xF0), domain target. Authentication is already complete;
    // tokio-socks' helper would repeat negotiation on this connected socket.
    let mut request = vec![5, 0xF0, 0, 3];
    request.push(host.len() as u8);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    // RFC 1928: version 5 and a zero reserved byte.
    if reply[0] != 5 || reply[2] != 0 {
        return Err(proxy_error(
            "Tor SOCKS5 RESOLVE returned an invalid response",
        ));
    }
    if reply[1] != 0 {
        return Err(proxy_error("Tor SOCKS5 RESOLVE failed"));
    }
    let ip: std::net::IpAddr = match reply[3] {
        1 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip).into()
        }
        4 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            std::net::Ipv6Addr::from(ip).into()
        }
        _ => return Err(proxy_error("Tor SOCKS5 RESOLVE returned a non-IP address")),
    };
    let mut bound_port = [0u8; 2];
    stream.read_exact(&mut bound_port).await?;
    let addr = SocketAddr::new(ip, port);
    reject_non_public_socket_addr(addr, false)
        .map(|()| addr)
        .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))
}

fn builder_proxy(
    latch: &PolicyLatch,
    config: Result<Option<Arc<ProxyConfig>>, &'static str>,
) -> Result<Option<Arc<ProxyConfig>>, &'static str> {
    match latch.current() {
        None => match config {
            Ok(Some(proxy)) => {
                let policy = NetworkPolicy::Required((*proxy).clone());
                latch.set(&policy)?;
                Ok(Some(proxy))
            }
            Ok(None) => {
                latch.set(&NetworkPolicy::Off)?;
                Ok(None)
            }
            Err(error) => {
                latch.install(Err(error))?;
                Err(error)
            }
        },
        Some(Err(error)) => Err(error),
        Some(Ok(stored)) => match (stored.required(), config) {
            (None, Ok(None)) => Ok(None),
            (Some(installed), Ok(Some(caller))) if **installed == *caller => {
                Ok(Some(installed.clone()))
            }
            (_, Err(error)) => Err(error),
            _ => Err(POLICY_CONFLICT_ERROR),
        },
    }
}

/// Build an SDK client, refusing connections when configuration is invalid.
///
/// `Ok(None)` installs direct routing only when no policy has been observed yet.
/// This preserves the legacy explicit-direct test hook. Once environment or an
/// explicit policy has installed `Required`, `Ok(None)` is inconsistent and is
/// blocked rather than bypassing the proxy. Tests should call this before any
/// policy observation, or install [`NetworkPolicy::Off`] explicitly.
#[expect(
    clippy::disallowed_methods,
    reason = "the one sanctioned SDK client constructor"
)]
pub fn nostr_builder(config: Result<Option<Arc<ProxyConfig>>, &'static str>) -> ClientBuilder {
    let builder = Client::builder();
    let authenticated = match builder_proxy(&POLICY, config) {
        Ok(proxy) => proxy,
        // Legacy infallible constructors must not silently dial directly.
        Err(error) => return builder.websocket_transport(BlockedTransport(error)),
    };
    builder.websocket_transport(NativeRelayTransport { authenticated })
}

/// Typed DNS resolution failure carried inside `io::Error` so connect
/// diagnostics can classify DNS failures without parsing error strings.
#[derive(Debug)]
pub(crate) struct DnsLookupError(io::Error);

impl DnsLookupError {
    #[cfg(test)]
    pub(crate) fn new(error: io::Error) -> Self {
        Self(error)
    }
}

impl std::fmt::Display for DnsLookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for DnsLookupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Typed proxy configuration or dial failure carried inside `io::Error` so
/// connect diagnostics can classify proxy failures without parsing strings.
#[derive(Debug)]
pub(crate) struct ProxyConnectError(&'static str);

impl ProxyConnectError {
    #[cfg(test)]
    pub(crate) fn new(message: &'static str) -> Self {
        Self(message)
    }
}

impl std::fmt::Display for ProxyConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ProxyConnectError {}

#[derive(Debug)]
struct BlockedTransport(&'static str);

impl WebSocketTransport for BlockedTransport {
    fn support_ping(&self) -> bool {
        false
    }

    fn connect<'a>(
        &'a self,
        _url: &'a Url,
        _proxy: Option<SocketAddr>,
    ) -> futures::future::BoxFuture<'a, Result<(WebSocketSink, WebSocketStream), Error>> {
        Box::pin(async {
            Err(Error::transport(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                ProxyConnectError(self.0),
            )))
        })
    }
}

struct NativeRelayTransport {
    authenticated: Option<Arc<ProxyConfig>>,
}

impl std::fmt::Debug for NativeRelayTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeRelayTransport")
            .field(
                "proxy",
                &self.authenticated.as_ref().map(|config| config.addr),
            )
            .finish_non_exhaustive()
    }
}

struct RelayTcp {
    tcp: TcpStream,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    quickack: bool,
}

impl AsyncRead for RelayTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let before = buf.filled().len();
        let result = Pin::new(&mut this.tcp).poll_read(cx, buf);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if this.quickack && matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            // QUICKACK is transient. Rearm before TLS or WebSocket buffering hides the read.
            if let Err(error) = socket2::SockRef::from(&this.tcp).set_tcp_quickack(true) {
                this.quickack = false;
                tracing::debug!(
                    target: "transport_nostr_adapter::network_proxy",
                    method = "poll_read",
                    error_kind = ?error.kind(),
                    "disabling TCP_QUICKACK on relay socket"
                );
            }
        }
        result
    }
}

impl AsyncWrite for RelayTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

impl NativeRelayTransport {
    async fn dial(&self, url: &Url, proxy: Option<SocketAddr>) -> Result<RelayTcp, Error> {
        let host = url.host_str().ok_or_else(|| {
            Error::transport(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "relay host missing",
            ))
        })?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let port = url.port_or_known_default().ok_or_else(|| {
            Error::transport(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "relay port missing",
            ))
        })?;
        let target = (host, port);
        // SOCKS domain targets perform no local DNS lookup. An error never
        // falls back to a direct connection.
        let tcp = match (&self.authenticated, proxy) {
            (Some(config), _) => {
                let connected: futures::future::BoxFuture<
                    '_,
                    Result<Socks5Stream<TcpStream>, tokio_socks::Error>,
                > = match &config.credentials {
                    Some(credentials) => Box::pin(Socks5Stream::connect_with_password(
                        config.addr,
                        target,
                        &credentials.username,
                        &credentials.password,
                    )),
                    None => Box::pin(Socks5Stream::connect(config.addr, target)),
                };
                connected
                    .await
                    .map_err(|_| {
                        Error::transport(std::io::Error::other(ProxyConnectError(
                            "SOCKS5 connection or authentication failed",
                        )))
                    })?
                    .into_inner()
            }
            (None, Some(proxy)) => Socks5Stream::connect(proxy, target)
                .await
                .map_err(Error::transport)?
                .into_inner(),
            (None, None) => dial_direct_relay(url, target)
                .await
                .map_err(Error::transport)?,
        };
        // A short Nostr CLOSE must not hold up the next REQ on this socket.
        tcp.set_nodelay(true).map_err(Error::transport)?;
        Ok(RelayTcp {
            tcp,
            // A SOCKS hop only controls ACKs to the proxy, not to the relay.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            quickack: self.authenticated.is_none() && proxy.is_none(),
        })
    }
}

#[derive(Clone, Copy)]
enum RelayAddrScope {
    Public,
    Loopback,
}

fn check_relay_addr(addr: SocketAddr, scope: RelayAddrScope) -> io::Result<SocketAddr> {
    match scope {
        RelayAddrScope::Loopback if is_loopback_ip(addr.ip()) => Ok(addr),
        RelayAddrScope::Loopback => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "loopback relay resolved outside loopback",
        )),
        RelayAddrScope::Public => reject_non_public_socket_addr(addr, false)
            .map(|()| addr)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error)),
    }
}

async fn dial_direct_relay(url: &Url, target: (&str, u16)) -> io::Result<TcpStream> {
    // Relay admission has already authorized any configured loopback host.
    let scope = if url.host().is_some_and(is_loopback_host) {
        RelayAddrScope::Loopback
    } else {
        RelayAddrScope::Public
    };
    let mut resolved = tokio::net::lookup_host(target)
        .await
        .map_err(|error| io::Error::new(error.kind(), DnsLookupError(error)))?
        .map(|addr| check_relay_addr(addr, scope));
    let first = resolved.next().transpose()?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            DnsLookupError(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "relay resolved no addresses",
            )),
        )
    })?;
    let Some(second) = resolved.next().transpose()? else {
        return TcpStream::connect(first).await;
    };
    let mut pinned = Vec::with_capacity(resolved.size_hint().0 + 2);
    pinned.extend([first, second]);
    for addr in resolved {
        pinned.push(addr?);
    }
    // Do not hand the hostname back to the connector. TLS still uses `url`.
    tokio_happy_eyeballs::connect(pinned.as_slice()).await
}

impl WebSocketTransport for NativeRelayTransport {
    fn support_ping(&self) -> bool {
        true
    }

    fn connect<'a>(
        &'a self,
        url: &'a Url,
        proxy: Option<SocketAddr>,
    ) -> futures::future::BoxFuture<'a, Result<(WebSocketSink, WebSocketStream), Error>> {
        Box::pin(async move {
            let tcp = self.dial(url, proxy).await?;
            let mut request = url
                .as_str()
                .into_client_request()
                .map_err(Error::transport)?;
            request.headers_mut().insert(
                "user-agent",
                tungstenite::http::HeaderValue::from_static(SDK_USER_AGENT),
            );
            // Use the explicit PQ-capable rustls ClientConfig (`X25519MLKEM768`
            // first, `webpki-roots`), keeping `ws://` plaintext for admitted
            // loopback endpoints.
            let connector = tokio_tungstenite::Connector::Rustls(Arc::new(
                crate::tls::websocket_client_config(),
            ));
            let (socket, _) = Box::pin(tokio_tungstenite::client_async_tls_with_config(
                request,
                tcp,
                None,
                Some(connector),
            ))
            .await
            .map_err(Error::transport)?;
            let (tx, rx) = socket.split();
            let sink: WebSocketSink = Box::pin(TransportSink(tx));
            let stream: WebSocketStream = Box::pin(rx.map(|message| {
                let message = message.map_err(Error::transport)?;
                Ok(match message {
                    tungstenite::Message::Text(text) => Message::Text(owned_text(text)?),
                    tungstenite::Message::Binary(data) => Message::Binary(data.into()),
                    tungstenite::Message::Ping(data) => Message::Ping(data.into()),
                    tungstenite::Message::Pong(data) => Message::Pong(data.into()),
                    tungstenite::Message::Close(frame) => Message::Close(
                        frame
                            .map(|frame| {
                                Ok::<_, Error>(async_wsocket::message::CloseFrame {
                                    code: frame.code.into(),
                                    reason: owned_text(frame.reason)?,
                                })
                            })
                            .transpose()?,
                    ),
                    tungstenite::Message::Frame(_) => {
                        return Err(Error::transport(std::io::Error::other(
                            "unexpected raw WebSocket frame",
                        )));
                    }
                })
            }));
            Ok((sink, stream))
        })
    }
}

// Like the SDK's own transport, avoid sink_map_err (SDK issue #984).
struct TransportSink<S>(S);

fn owned_text(text: tungstenite::Utf8Bytes) -> Result<String, Error> {
    // Utf8Bytes has no owned String conversion. Reclaim its Bytes allocation
    // where possible, and validate without introducing unsafe conversion code.
    String::from_utf8(tungstenite::Bytes::from(text).into())
        .map_err(|_| Error::transport(std::io::Error::other("invalid WebSocket text")))
}

impl<S> Sink<Message> for TransportSink<S>
where
    S: Sink<tungstenite::Message, Error = tungstenite::Error> + Unpin,
{
    type Error = Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.0.poll_ready_unpin(cx).map_err(Error::transport)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Error> {
        self.0
            .start_send_unpin(item.into())
            .map_err(Error::transport)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.0.poll_flush_unpin(cx).map_err(Error::transport)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.0.poll_close_unpin(cx).map_err(Error::transport)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn proxy_config(addr: SocketAddr, tor_egress: bool) -> ProxyConfig {
        ProxyConfig {
            addr,
            credentials: None,
            tor_egress,
        }
    }

    fn required(addr: SocketAddr, tor_egress: bool) -> NetworkPolicy {
        NetworkPolicy::Required(proxy_config(addr, tor_egress))
    }

    #[test]
    fn absent_environment_keeps_direct_behavior() {
        let latch = PolicyLatch::new();
        latch
            .install(read_proxy_env_with(|_| Err(std::env::VarError::NotPresent)))
            .unwrap();
        assert!(latch.proxy().unwrap().is_none());
    }

    #[test]
    fn explicit_off_wins_before_stale_environment_is_read() {
        let latch = PolicyLatch::new();
        latch.set(&NetworkPolicy::Off).unwrap();
        let stale = read_proxy_env_with(|name| match name {
            "WN_SOCKS5_PROXY" => Ok("127.0.0.1:9050".to_owned()),
            _ => Err(std::env::VarError::NotPresent),
        });
        assert_eq!(latch.install(stale), Err(POLICY_CONFLICT_ERROR));
        assert!(latch.proxy().unwrap().is_none());
    }

    #[test]
    fn required_environment_is_installed_once_with_tor_opt_in() {
        // Exercise the parser without mutating the process environment.
        let direct = read_proxy_env_with(|name| match name {
            "WN_SOCKS5_PROXY" => Ok("127.0.0.1:9050".to_owned()),
            _ => Err(std::env::VarError::NotPresent),
        })
        .unwrap();
        assert!(!direct.required().unwrap().tor_egress);
        let tor = read_proxy_env_with(|name| match name {
            "WN_SOCKS5_PROXY" => Ok("127.0.0.1:9050".to_owned()),
            "WN_SOCKS5_TOR" => Ok("1".to_owned()),
            _ => Err(std::env::VarError::NotPresent),
        })
        .unwrap();
        assert!(tor.required().unwrap().tor_egress);
        let latch = PolicyLatch::new();
        latch.install(Ok(tor)).unwrap();
        assert!(latch.proxy().unwrap().unwrap().tor_egress);
        assert_eq!(
            latch.set(&required("127.0.0.1:9050".parse().unwrap(), false)),
            Err(POLICY_CONFLICT_ERROR)
        );
    }

    #[test]
    fn malformed_tor_flag_is_a_configuration_error() {
        for value in ["true", "yes", "2", " 1"] {
            let parsed = read_proxy_env_with(|name| match name {
                "WN_SOCKS5_PROXY" => Ok("127.0.0.1:9050".to_owned()),
                "WN_SOCKS5_TOR" => Ok(value.to_owned()),
                _ => Err(std::env::VarError::NotPresent),
            });
            assert_eq!(parsed, Err(CONFIG_ERROR), "WN_SOCKS5_TOR={value:?}");
        }
        let explicit_zero = read_proxy_env_with(|name| match name {
            "WN_SOCKS5_PROXY" => Ok("127.0.0.1:9050".to_owned()),
            "WN_SOCKS5_TOR" => Ok("0".to_owned()),
            _ => Err(std::env::VarError::NotPresent),
        })
        .unwrap();
        assert!(!explicit_zero.required().unwrap().tor_egress);
    }

    #[test]
    fn environment_off_precedes_stale_proxy_and_credentials() {
        let policy = read_proxy_env_with(|name| match name {
            "WN_NETWORK_MODE" => Ok("off".to_owned()),
            "WN_SOCKS5_PROXY" => Ok("not-a-proxy".to_owned()),
            "WN_SOCKS5_USERNAME" => Err(std::env::VarError::NotUnicode("username".into())),
            _ => Err(std::env::VarError::NotPresent),
        })
        .unwrap();
        assert!(matches!(policy, StoredPolicy::Off));
        let latch = PolicyLatch::new();
        latch.install(Ok(policy)).unwrap();
        assert!(latch.proxy().unwrap().is_none());
    }

    #[test]
    fn required_environment_mode_never_becomes_direct() {
        let read = |name: &str| match name {
            "WN_NETWORK_MODE" => Ok("required".to_owned()),
            _ => Err(std::env::VarError::NotPresent),
        };
        assert_eq!(read_proxy_env_with(read), Err(CONFIG_ERROR));
        assert_eq!(
            read_proxy_env_with(|name| match name {
                "WN_NETWORK_MODE" => Ok("unknown".to_owned()),
                _ => Err(std::env::VarError::NotPresent),
            }),
            Err(CONFIG_ERROR)
        );
    }

    #[test]
    fn required_policy_never_falls_back_to_direct() {
        let latch = PolicyLatch::new();
        latch
            .set(&required("127.0.0.1:9050".parse().unwrap(), true))
            .unwrap();
        let proxy = latch.proxy().unwrap().unwrap();
        assert_eq!(proxy.addr, "127.0.0.1:9050".parse().unwrap());
        assert!(proxy.tor_egress);
    }

    #[test]
    fn invalid_explicit_policy_latches_an_error_instead_of_direct() {
        let latch = PolicyLatch::new();
        let invalid = NetworkPolicy::Required(ProxyConfig {
            addr: "127.0.0.1:0".parse().unwrap(),
            credentials: None,
            tor_egress: false,
        });
        assert_eq!(latch.set(&invalid), Err(CONFIG_ERROR));
        assert_eq!(latch.proxy(), Err(CONFIG_ERROR));
        assert_eq!(latch.set(&NetworkPolicy::Off), Err(CONFIG_ERROR));
    }

    #[test]
    fn enabled_credentials_must_not_be_empty() {
        let proxy = ProxyConfig {
            addr: "127.0.0.1:9050".parse().unwrap(),
            credentials: Some(Credentials {
                username: Zeroizing::new(String::new()),
                password: Zeroizing::new(String::new()),
            }),
            tor_egress: false,
        };
        let latch = PolicyLatch::new();
        assert_eq!(
            latch.set(&NetworkPolicy::Required(proxy)),
            Err(CONFIG_ERROR)
        );
        assert_eq!(latch.proxy(), Err(CONFIG_ERROR));
    }

    #[test]
    fn unreadable_environment_latches_an_error_instead_of_direct() {
        let latch = PolicyLatch::new();
        let unreadable = || Err::<String, _>(std::env::VarError::NotUnicode("proxy".into()));
        assert_eq!(
            latch.install(read_proxy_env_with(|name| match name {
                "WN_SOCKS5_PROXY" => unreadable(),
                _ => Err(std::env::VarError::NotPresent),
            })),
            Err(CONFIG_ERROR)
        );
        assert_eq!(latch.proxy(), Err(CONFIG_ERROR));
    }

    #[test]
    fn reinstall_requires_the_same_policy() {
        let latch = PolicyLatch::new();
        let policy = required("127.0.0.1:9050".parse().unwrap(), false);
        latch.set(&policy).unwrap();
        latch.set(&policy).unwrap();
        assert_eq!(
            latch.set(&NetworkPolicy::Off),
            Err("network policy is already installed with a different policy")
        );
        let different = required("127.0.0.1:9051".parse().unwrap(), false);
        assert!(latch.set(&different).is_err());
    }

    #[test]
    fn builder_rejects_configuration_inconsistent_with_installed_policy() {
        let latch = PolicyLatch::new();
        let proxy = Arc::new(proxy_config("127.0.0.1:9050".parse().unwrap(), false));
        assert!(builder_proxy(&latch, Ok(Some(proxy.clone()))).is_ok());
        assert_eq!(
            builder_proxy(&latch, Ok(None)),
            Err("network policy is already installed with a different policy")
        );
        assert_eq!(
            builder_proxy(
                &latch,
                Ok(Some(Arc::new(proxy_config(
                    "127.0.0.1:9051".parse().unwrap(),
                    false
                ))))
            ),
            Err("network policy is already installed with a different policy")
        );
        assert!(builder_proxy(&latch, Ok(Some(proxy))).is_ok());

        let direct = PolicyLatch::new();
        assert_eq!(builder_proxy(&direct, Ok(None)).unwrap(), None);
        assert!(
            builder_proxy(
                &direct,
                Ok(Some(Arc::new(proxy_config(
                    "127.0.0.1:9050".parse().unwrap(),
                    false
                ))))
            )
            .is_err()
        );
    }

    #[test]
    fn legacy_builder_error_latches_closed() {
        let latch = PolicyLatch::new();
        assert_eq!(builder_proxy(&latch, Err(CONFIG_ERROR)), Err(CONFIG_ERROR));
        assert_eq!(latch.proxy(), Err(CONFIG_ERROR));
        assert_eq!(builder_proxy(&latch, Ok(None)), Err(CONFIG_ERROR));
    }

    #[test]
    fn proxy_debug_redacts_credentials_and_policy() {
        let username = "synthetic-username-sentinel";
        let password = "synthetic-password-sentinel";
        let proxy = ProxyConfig {
            addr: "127.0.0.1:9050".parse().unwrap(),
            credentials: credentials(
                Zeroizing::new(username.to_owned()),
                Zeroizing::new(password.to_owned()),
            )
            .unwrap(),
            tor_egress: true,
        };
        for rendered in [
            format!("{proxy:?}"),
            format!("{:?}", proxy.credentials.as_ref().unwrap()),
            format!("{:?}", NetworkPolicy::Required(proxy)),
        ] {
            assert!(!rendered.contains(username), "username must stay redacted");
            assert!(!rendered.contains(password), "password must stay redacted");
        }
    }

    #[tokio::test]
    async fn tor_resolve_is_gated_and_does_not_dial() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = proxy_config(listener.local_addr().unwrap(), false);
        let error = resolve_tor_host(&proxy, "relay.example", 443)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(listener.accept().now_or_never().is_none());
    }

    async fn fake_tor_resolve(reply: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"\x05\x01\x02");
            stream.write_all(b"\x05\x02").await.unwrap();
            let mut login = [0; 5];
            stream.read_exact(&mut login).await.unwrap();
            assert_eq!(&login, b"\x01\x01u\x01p");
            stream.write_all(b"\x01\x00").await.unwrap();
            let mut request = [0; 5];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], b"\x05\xf0\x00\x03");
            let mut host = vec![0; request[4] as usize];
            stream.read_exact(&mut host).await.unwrap();
            assert_eq!(host, b"relay.example");
            let mut port = [0; 2];
            stream.read_exact(&mut port).await.unwrap();
            assert_eq!(port, [1, 187]);
            stream.write_all(reply).await.unwrap();
        });
        (addr, server)
    }

    #[tokio::test]
    async fn tor_resolve_rejects_a_no_auth_reply_when_credentials_were_offered() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0; 3];
            stream.read_exact(&mut hello).await.unwrap();
            stream.write_all(b"\x05\x00").await.unwrap();
        });
        let proxy = ProxyConfig {
            addr,
            credentials: credentials(
                Zeroizing::new("u".to_owned()),
                Zeroizing::new("p".to_owned()),
            )
            .unwrap(),
            tor_egress: true,
        };
        let error = resolve_tor_host(&proxy, "relay.example", 443)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        server.await.unwrap();
    }
    #[tokio::test]
    async fn tor_resolve_authenticates_and_accepts_only_public_ipv4() {
        let (addr, server) = fake_tor_resolve(b"\x05\x00\x00\x01\x08\x08\x08\x08\x00\x00").await;
        let proxy = ProxyConfig {
            addr,
            credentials: credentials(
                Zeroizing::new("u".to_owned()),
                Zeroizing::new("p".to_owned()),
            )
            .unwrap(),
            tor_egress: true,
        };
        let resolved = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            resolve_tor_host(&proxy, "relay.example", 443),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(resolved, "8.8.8.8:443".parse().unwrap());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tor_resolve_accepts_public_ipv6_and_rejects_private_ipv6() {
        for (reply, expected) in [
            (
                &b"\x05\x00\x00\x04\x26\x06\x47\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x11\x11\x00\x00"[..],
                true,
            ),
            (
                // ::1, then a two-byte bound port.
                &b"\x05\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00"[..],
                false,
            ),
        ] {
            let (addr, server) = fake_tor_resolve(reply).await;
            let mut proxy = proxy_config(addr, true);
            proxy.credentials = credentials(
                Zeroizing::new("u".to_owned()),
                Zeroizing::new("p".to_owned()),
            )
            .unwrap();
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                resolve_tor_host(&proxy, "relay.example", 443),
            )
            .await
            .unwrap();
            assert_eq!(result.is_ok(), expected);
            match result {
                Ok(resolved) => assert_eq!(resolved, "[2606:4700::1111]:443".parse().unwrap()),
                // Refused by the public-address check, not a short read.
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::PermissionDenied),
            }
            server.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tor_resolve_gives_up_on_a_silent_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Accept the connection and never answer the greeting.
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            drop(stream);
        });
        let error = resolve_tor_host(&proxy_config(addr, true), "relay.example", 443)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        server.abort();
    }

    #[tokio::test]
    async fn tor_resolve_rejects_non_public_and_non_ip_replies() {
        for reply in [
            &b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00"[..],
            &b"\x05\x00\x00\x01\x0a\x00\x00\x01\x00\x00"[..],
            &b"\x05\x00\x00\x04\x00\x15"[..2],
            &b"\x05\x00\x00\x03\x05relay"[..],
            // A public IPv4 answer with a nonzero reserved byte.
            &b"\x05\x00\x01\x01\x08\x08\x08\x08\x00\x00"[..],
        ] {
            let (addr, server) = fake_tor_resolve(reply).await;
            let mut proxy = proxy_config(addr, true);
            proxy.credentials = credentials(
                Zeroizing::new("u".to_owned()),
                Zeroizing::new("p".to_owned()),
            )
            .unwrap();
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                resolve_tor_host(&proxy, "relay.example", 443),
            )
            .await
            .unwrap();
            assert!(result.is_err(), "reply must be rejected: {reply:?}");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    #[expect(
        clippy::result_large_err,
        reason = "the handshake callback must return tungstenite's large `ErrorResponse` as its error"
    )]
    async fn native_upgrade_matches_sdk() {
        use nostr_sdk::transport::websocket::DefaultWebsocketTransport;
        use tungstenite::handshake::server::Request;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        let capture = async {
            let mut headers = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                tokio_tungstenite::accept_hdr_async(stream, |request: &Request, response| {
                    let mut request = request.headers().clone();
                    request.remove("sec-websocket-key");
                    headers.push(request);
                    Ok(response)
                })
                .await
                .unwrap();
            }
            headers
        };
        let connect = async {
            let native = NativeRelayTransport {
                authenticated: None,
            };
            for transport in [
                &DefaultWebsocketTransport as &dyn WebSocketTransport,
                &native,
            ] {
                drop(transport.connect(&url, None).await.unwrap());
            }
        };
        let (headers, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(capture, connect)
        })
        .await
        .unwrap();
        assert_eq!(headers[0], headers[1]);
    }

    #[tokio::test]
    async fn native_dials_disable_nagle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let transport = NativeRelayTransport {
            authenticated: None,
        };
        let local = Url::parse(&format!("ws://{address}")).unwrap();
        let stream = transport.dial(&local, None).await.unwrap();
        assert!(stream.tcp.nodelay().unwrap());
        drop(stream);
        drop(listener.accept().await.unwrap());

        let target = Url::parse("wss://relay.invalid").unwrap();
        for credentials in [
            None,
            credentials("u".to_owned().into(), "p".to_owned().into()).unwrap(),
        ] {
            let auth = credentials.is_some();
            let transport = NativeRelayTransport {
                authenticated: Some(Arc::new(ProxyConfig {
                    addr: address,
                    credentials,
                    tor_egress: false,
                })),
            };
            let negotiation = async {
                let (mut client, _) = listener.accept().await.unwrap();
                let method = if auth { 2 } else { 0 };
                let expected: &[u8] = if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] };
                let mut hello = [0; 4];
                client
                    .read_exact(&mut hello[..expected.len()])
                    .await
                    .unwrap();
                assert_eq!(&hello[..expected.len()], expected);
                client.write_all(&[5, method]).await.unwrap();
                if auth {
                    let mut login = [0; 5];
                    client.read_exact(&mut login).await.unwrap();
                    assert_eq!(&login, b"\x01\x01u\x01p");
                    client.write_all(&[1, 0]).await.unwrap();
                }
                let mut connect = [0; 20];
                client.read_exact(&mut connect).await.unwrap();
                assert_eq!(&connect, b"\x05\x01\x00\x03\x0drelay.invalid\x01\xbb");
                client
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
            };
            let (stream, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(transport.dial(&target, Some(address)), negotiation)
            })
            .await
            .unwrap();
            let stream = stream.unwrap();
            assert_eq!(stream.tcp.peer_addr().unwrap(), address);
            assert!(stream.tcp.nodelay().unwrap());
        }
    }

    #[test]
    fn relay_addr_scopes_stay_split() {
        let public: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let localhost: SocketAddr = "[::1]:443".parse().unwrap();
        let private: SocketAddr = "192.168.1.1:443".parse().unwrap();
        assert_eq!(
            check_relay_addr(public, RelayAddrScope::Public).unwrap(),
            public
        );
        assert_eq!(
            check_relay_addr(localhost, RelayAddrScope::Loopback).unwrap(),
            localhost
        );
        for (addr, scope) in [
            (localhost, RelayAddrScope::Public),
            (private, RelayAddrScope::Public),
            (private, RelayAddrScope::Loopback),
            (public, RelayAddrScope::Loopback),
        ] {
            assert_eq!(
                check_relay_addr(addr, scope).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn direct_reads_rearm_quickack() {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = Url::parse(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
            let transport = NativeRelayTransport {
                authenticated: None,
            };
            let mut stream = transport.dial(&url, None).await.unwrap();
            let (mut relay, _) = listener.accept().await.unwrap();
            for byte in [1, 2] {
                relay.write_all(&[byte]).await.unwrap();
                let mut pending = [0];
                assert_eq!(stream.tcp.peek(&mut pending).await.unwrap(), 1);
                assert_eq!(pending, [byte]);
                socket2::SockRef::from(&stream.tcp)
                    .set_tcp_quickack(false)
                    .unwrap();
                assert!(!socket2::SockRef::from(&stream.tcp).tcp_quickack().unwrap());
                assert_eq!(stream.read_u8().await.unwrap(), byte);
                assert!(socket2::SockRef::from(&stream.tcp).tcp_quickack().unwrap());
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn authenticated_transport_debug_redacts_credentials() {
        let username = "synthetic-username-sentinel";
        let password = "synthetic-password-sentinel";
        let transport = NativeRelayTransport {
            authenticated: Some(Arc::new(ProxyConfig {
                addr: "127.0.0.1:9050".parse().unwrap(),
                credentials: credentials(
                    Zeroizing::new(username.to_owned()),
                    Zeroizing::new(password.to_owned()),
                )
                .unwrap(),
                tor_egress: false,
            })),
        };

        let rendered = format!("{transport:?}");
        assert!(!rendered.contains(username), "username must stay redacted");
        assert!(!rendered.contains(password), "password must stay redacted");
    }

    #[test]
    fn credential_byte_limits_and_pairing() {
        let parse = |username: &str, password: &str| {
            credentials(
                Zeroizing::new(username.to_owned()),
                Zeroizing::new(password.to_owned()),
            )
        };
        assert!(parse("", "").unwrap().is_none());
        assert!(parse("u", "p").unwrap().is_some());
        assert!(parse(&"u".repeat(117), &"p".repeat(117)).is_ok());
        assert!(parse(&"u".repeat(233), "p").is_ok());
        assert!(parse(&"é".repeat(116), "p").is_ok());
        for (username, password) in [("u", ""), ("", "p"), ("u\0", "p"), ("u", "p\0")] {
            assert!(parse(username, password).is_err());
        }
        assert!(parse(&"u".repeat(118), &"p".repeat(117)).is_err());
        assert!(parse(&"é".repeat(117), "p").is_err());
        assert!(parse("u", &"p".repeat(234)).is_err());
    }

    #[test]
    fn numeric_proxy_addresses_only() {
        assert!(parse_proxy("127.0.0.1:9050").is_ok());
        assert!(parse_proxy("[::1]:9050").is_ok());
        for value in [
            "localhost:9050",
            "socks5://127.0.0.1:9050",
            "user:pass@127.0.0.1:9050",
            "127.0.0.1:0",
            " 127.0.0.1:9050",
        ] {
            assert!(parse_proxy(value).is_err());
        }
    }

    #[test]
    fn scoped_ipv6_proxy_endpoints_are_rejected() {
        let scoped: std::net::SocketAddr = "[fe80::1%1]:9050".parse().unwrap();
        let proxy = ProxyConfig {
            addr: scoped,
            credentials: None,
            tor_egress: false,
        };
        assert!(proxy.validate().is_err());
        assert!(parse_proxy("[fe80::1]:9050").is_ok());
        let from_env = read_proxy_env_with(|name| match name {
            "WN_SOCKS5_PROXY" => Ok("[fe80::1%1]:9050".to_owned()),
            _ => Err(std::env::VarError::NotPresent),
        });
        assert_eq!(from_env.err(), Some(CONFIG_ERROR));
    }

    /// A saved endpoint keeps only the address and port, so a flow label
    /// would make the reloaded policy differ from the one installed.
    #[test]
    fn ipv6_proxy_endpoints_with_a_flow_label_are_rejected() {
        let labelled = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            "2001:db8::1".parse().unwrap(),
            9050,
            1,
            0,
        ));
        let policy = NetworkPolicy::Required(ProxyConfig {
            addr: labelled,
            credentials: None,
            tor_egress: false,
        });
        assert_eq!(validate_network_policy(&policy), Err(CONFIG_ERROR));
        let unlabelled = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            "2001:db8::1".parse().unwrap(),
            9050,
            0,
            0,
        ));
        assert_eq!(
            validate_network_policy(&NetworkPolicy::Required(ProxyConfig {
                addr: unlabelled,
                credentials: None,
                tor_egress: false,
            })),
            Ok(())
        );
    }
    #[tokio::test]
    async fn native_wss_client_hello_offers_x25519mlkem768_first() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = Url::parse(&format!("wss://127.0.0.1:{port}")).unwrap();
        let transport = NativeRelayTransport {
            authenticated: None,
        };

        let accept = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let handshake =
                crate::tls::test_support::read_client_hello_handshake(&mut stream).await;
            drop(stream);
            handshake
        };

        let (handshake, result) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(accept, transport.connect(&url, None))
        })
        .await
        .unwrap();
        assert!(result.is_err());

        let (key_share_groups, supported_groups) =
            crate::tls::test_support::parse_client_hello_groups(&handshake);
        assert_eq!(key_share_groups, vec![0x11EC, 0x001D]);
        assert_eq!(supported_groups.first().copied(), Some(0x11EC));
    }
}

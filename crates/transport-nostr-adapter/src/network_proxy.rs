//! Shared process proxy policy for MDK's SDK and HTTP consumers.

use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};

use async_wsocket::Message;
use cgka_traits::app_components::{
    is_loopback_host, is_loopback_ip, reject_non_public_socket_addr,
};
use futures::{Sink, SinkExt, StreamExt};
use nostr_sdk::prelude::{Client, ClientBuilder, Error, Url};
use nostr_sdk::transport::websocket::{WebSocketSink, WebSocketStream, WebSocketTransport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_socks::tcp::Socks5Stream;
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};
use zeroize::Zeroizing;

// Match nostr-sdk's private default transport header. The socket regression
// compares both transports so an SDK upgrade cannot silently diverge.
const SDK_USER_AGENT: &str = "nostr-sdk/0.45.6";

/// Privacy-safe error for invalid process proxy configuration.
pub const CONFIG_ERROR: &str = "invalid SOCKS5 configuration: WN_SOCKS5_PROXY requires a numeric IP and nonzero port; WN_SOCKS5_USERNAME and WN_SOCKS5_PASSWORD must both be empty or both be 1..255 UTF-8 bytes without NUL, with a proxy endpoint";

/// Validated SOCKS5 endpoint and optional credentials.
pub struct ProxyConfig {
    /// Numeric proxy endpoint; never resolved through DNS.
    pub addr: SocketAddr,
    /// RFC 1929 credentials, when authentication is enabled.
    pub credentials: Option<Credentials>,
}

/// Validated RFC 1929 credentials, zeroized when released.
pub struct Credentials {
    /// Username as 1..255 UTF-8 bytes without NUL.
    pub username: Zeroizing<String>,
    /// Password as 1..255 UTF-8 bytes without NUL.
    pub password: Zeroizing<String>,
}

fn env_value(name: &str) -> Result<Zeroizing<String>, &'static str> {
    match std::env::var(name) {
        Ok(value) => Ok(Zeroizing::new(value)),
        Err(std::env::VarError::NotPresent) => Ok(Zeroizing::new(String::new())),
        Err(std::env::VarError::NotUnicode(_)) => Err(CONFIG_ERROR),
    }
}

fn credentials(
    username: Zeroizing<String>,
    password: Zeroizing<String>,
) -> Result<Option<Credentials>, &'static str> {
    if username.is_empty() && password.is_empty() {
        return Ok(None);
    }
    if [&username, &password]
        .iter()
        .any(|value| !(1..=255).contains(&value.len()) || value.as_bytes().contains(&0))
    {
        return Err(CONFIG_ERROR);
    }
    Ok(Some(Credentials { username, password }))
}

/// Snapshot the process proxy policy on first use, including invalid settings.
/// Later environment changes cannot alter any MDK consumer's routing.
pub fn socks5_proxy() -> Result<Option<Arc<ProxyConfig>>, &'static str> {
    static POLICY: LazyLock<Result<Option<Arc<ProxyConfig>>, &'static str>> =
        LazyLock::new(read_proxy_env);
    POLICY.clone()
}

fn read_proxy_env() -> Result<Option<Arc<ProxyConfig>>, &'static str> {
    let endpoint = env_value("WN_SOCKS5_PROXY")?;
    let credentials = credentials(
        env_value("WN_SOCKS5_USERNAME")?,
        env_value("WN_SOCKS5_PASSWORD")?,
    )?;
    if endpoint.is_empty() {
        return if credentials.is_none() {
            Ok(None)
        } else {
            Err(CONFIG_ERROR)
        };
    }
    let addr = parse_proxy(&endpoint)?;
    Ok(Some(Arc::new(ProxyConfig { addr, credentials })))
}

fn parse_proxy(endpoint: &str) -> Result<SocketAddr, &'static str> {
    endpoint
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| addr.port() != 0)
        .ok_or(CONFIG_ERROR)
}

/// Build an SDK client, refusing connections when configuration is invalid.
#[expect(
    clippy::disallowed_methods,
    reason = "the one sanctioned SDK client constructor"
)]
pub fn nostr_builder(config: Result<Option<Arc<ProxyConfig>>, &'static str>) -> ClientBuilder {
    let builder = Client::builder();
    let (builder, authenticated) = match config {
        Ok(Some(config)) if config.credentials.is_none() => (
            builder.proxy(nostr_sdk::proxy::Proxy::all(config.addr)),
            None,
        ),
        Ok(config) => (builder, config),
        // Legacy infallible constructors must not silently dial directly.
        Err(_) => return builder.websocket_transport(BlockedTransport),
    };
    builder.websocket_transport(NativeRelayTransport { authenticated })
}

#[derive(Debug)]
struct BlockedTransport;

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
                CONFIG_ERROR,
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
                let credentials = config.credentials.as_ref().ok_or_else(|| {
                    Error::transport(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        CONFIG_ERROR,
                    ))
                })?;
                Socks5Stream::connect_with_password(
                    config.addr,
                    target,
                    &credentials.username,
                    &credentials.password,
                )
                .await
                .map_err(|_| {
                    Error::transport(std::io::Error::other(
                        "SOCKS5 connection or authentication failed",
                    ))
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
        .await?
        .map(|addr| check_relay_addr(addr, scope));
    let first = resolved.next().transpose()?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "relay resolved no addresses",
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
                authenticated: credentials.map(|credentials| {
                    Arc::new(ProxyConfig {
                        addr: address,
                        credentials: Some(credentials),
                    })
                }),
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
        assert!(parse(&"u".repeat(255), &"p".repeat(255)).is_ok());
        assert!(parse(&"é".repeat(127), "p").is_ok());
        for (username, password) in [("u", ""), ("", "p"), ("u\0", "p"), ("u", "p\0")] {
            assert!(parse(username, password).is_err());
        }
        assert!(parse(&"é".repeat(128), "p").is_err());
        assert!(parse("u", &"p".repeat(256)).is_err());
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

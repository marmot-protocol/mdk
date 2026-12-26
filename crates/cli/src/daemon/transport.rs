//! Cross-platform local IPC transport for `wnd`.
//!
//! - On Unix, `wnd` binds a mode-`0600` Unix domain socket inside a `0700`
//!   staging directory and verifies each peer's effective UID.
//! - On Windows, `wnd` binds a local-only Windows Named Pipe derived
//!   deterministically from the configured `--socket` path (or used verbatim
//!   when it already starts with `\\.\pipe\`), rejecting remote network clients
//!   via `reject_remote_clients(true)`.

use std::io;
use std::path::Path;

#[cfg(unix)]
pub(crate) type DaemonStream = tokio::net::UnixStream;

#[cfg(unix)]
pub(crate) struct DaemonListener {
    inner: tokio::net::UnixListener,
}

#[cfg(unix)]
impl DaemonListener {
    pub(crate) fn bind(socket: &Path) -> io::Result<Self> {
        let listener = fs_private::bind_unix_listener_private(socket, super::DAEMON_SOCKET_MODE)?;
        listener.set_nonblocking(true)?;
        let inner = tokio::net::UnixListener::from_std(listener)?;
        Ok(Self { inner })
    }

    #[cfg(test)]
    pub(crate) fn from_unix(inner: tokio::net::UnixListener) -> Self {
        Self { inner }
    }

    pub(crate) async fn accept(&mut self) -> io::Result<DaemonStream> {
        let (stream, _) = self.inner.accept().await?;
        Ok(stream)
    }
}

#[cfg(unix)]
pub(crate) async fn connect_daemon_stream(socket: &Path) -> io::Result<DaemonStream> {
    tokio::net::UnixStream::connect(socket).await
}

#[cfg(windows)]
mod windows_ipc {
    use std::io;
    use std::path::Path;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use nostr::hashes::Hash as _;
    use nostr::hashes::sha256;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    const ERROR_PIPE_BUSY: i32 = 231;
    const PIPE_CONNECT_RETRY_TIMEOUT: Duration = Duration::from_secs(2);
    const PIPE_CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(20);

    /// Map a `--socket` path to a local Windows Named Pipe path.
    ///
    /// Paths that already begin with `\\.\pipe\` are used verbatim; filesystem
    /// paths are canonicalized/normalized and hashed into `\\.\pipe\wn-<hex>`
    /// so arbitrary directory paths fit well inside Windows' 256-char pipe name
    /// limit.
    pub(crate) fn windows_pipe_name(socket: &Path) -> String {
        let raw = socket.to_string_lossy();
        if raw.to_ascii_lowercase().starts_with(r"\\.\pipe\") {
            return raw.into_owned();
        }
        let absolute = std::path::absolute(socket).unwrap_or_else(|_| socket.to_path_buf());
        let normalized = absolute.to_string_lossy().to_ascii_lowercase();
        let digest = sha256::Hash::hash(normalized.as_bytes()).to_string();
        format!(r"\\.\pipe\wn-{}", &digest[..32])
    }

    pub(crate) enum DaemonStream {
        Server(NamedPipeServer),
        Client(NamedPipeClient),
    }

    impl AsyncRead for DaemonStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Server(pipe) => Pin::new(pipe).poll_read(cx, buf),
                Self::Client(pipe) => Pin::new(pipe).poll_read(cx, buf),
            }
        }
    }

    impl AsyncWrite for DaemonStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.get_mut() {
                Self::Server(pipe) => Pin::new(pipe).poll_write(cx, buf),
                Self::Client(pipe) => Pin::new(pipe).poll_write(cx, buf),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Server(pipe) => Pin::new(pipe).poll_flush(cx),
                Self::Client(pipe) => Pin::new(pipe).poll_flush(cx),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Server(pipe) => Pin::new(pipe).poll_shutdown(cx),
                Self::Client(pipe) => Pin::new(pipe).poll_shutdown(cx),
            }
        }
    }

    pub(crate) struct DaemonListener {
        pipe_name: String,
        next_server: NamedPipeServer,
    }

    impl DaemonListener {
        pub(crate) fn bind(socket: &Path) -> io::Result<Self> {
            let pipe_name = windows_pipe_name(socket);
            let next_server = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&pipe_name)?;
            Ok(Self {
                pipe_name,
                next_server,
            })
        }

        pub(crate) async fn accept(&mut self) -> io::Result<DaemonStream> {
            self.next_server.connect().await?;
            let replacement = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.pipe_name)?;
            let connected = std::mem::replace(&mut self.next_server, replacement);
            Ok(DaemonStream::Server(connected))
        }
    }

    pub(crate) async fn connect_daemon_stream(socket: &Path) -> io::Result<DaemonStream> {
        let pipe_name = windows_pipe_name(socket);
        let deadline = Instant::now() + PIPE_CONNECT_RETRY_TIMEOUT;
        loop {
            match ClientOptions::new().open(&pipe_name) {
                Ok(client) => return Ok(DaemonStream::Client(client)),
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    if Instant::now() >= deadline {
                        return Err(err);
                    }
                    tokio::time::sleep(PIPE_CONNECT_RETRY_INTERVAL).await;
                }
                Err(err) => return Err(err),
            }
        }
    }
}

#[cfg(windows)]
pub(crate) use windows_ipc::{DaemonListener, DaemonStream, connect_daemon_stream};

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn daemon_transport_roundtrips_framed_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("roundtrip.sock");
        let mut listener = DaemonListener::bind(&socket).expect("bind daemon listener");

        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.expect("accept client");
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.expect("read request");
            assert_eq!(&buf, b"ping\n");
            stream.write_all(b"pong\n").await.expect("write response");
            stream.flush().await.expect("flush response");
        });

        let mut client = connect_daemon_stream(&socket)
            .await
            .expect("connect to daemon listener");
        client.write_all(b"ping\n").await.expect("write request");
        client.flush().await.expect("flush request");

        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.expect("read reply");
        assert_eq!(reply, b"pong\n");

        server.await.expect("server task");
    }
}

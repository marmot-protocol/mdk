//! Cross-platform local IPC transport for `wnd`.
//!
//! - On Unix, `wnd` binds a mode-`0600` Unix domain socket inside a `0700`
//!   staging directory and verifies each peer's effective UID.
//! - On Windows, `wnd` binds a local-only Windows Named Pipe with an explicit
//!   owner-only DACL (`D:P(A;;GA;;;<user-sid>)`) and `reject_remote_clients(true)`.
//!   Clients verify the opened pipe's owner SID matches the current user before
//!   writing any request bytes.

#[cfg(unix)]
use std::io;
use std::path::Path;

/// Strip Windows verbatim path prefixes (`\\?\` and `\\?\UNC\`) and lowercase
/// so canonicalized (`PreparedMarmotRoot`) and raw paths hash identically.
#[cfg(any(windows, test))]
pub(crate) fn normalize_windows_endpoint_str(raw: &str) -> String {
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        raw.to_owned()
    };
    stripped.to_ascii_lowercase()
}

/// Whether `socket` is an explicit Windows named-pipe path (`\\.\pipe\...`).
pub(crate) fn is_verbatim_windows_pipe(socket: &Path) -> bool {
    #[cfg(windows)]
    {
        socket
            .to_string_lossy()
            .to_ascii_lowercase()
            .starts_with(r"\\.\pipe\")
    }
    #[cfg(not(windows))]
    {
        let _ = socket;
        false
    }
}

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

#[cfg(unix)]
pub(crate) fn daemon_endpoint_available(socket: &Path) -> bool {
    socket.exists()
}

#[cfg(windows)]
mod windows_ipc {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::pin::Pin;
    use std::ptr;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    use super::normalize_windows_endpoint_str;

    const ERROR_PIPE_BUSY: i32 = 231;
    const ERROR_SEM_TIMEOUT: u32 = 121;
    const NMPWAIT_NOWAIT: u32 = 1;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_KERNEL_OBJECT: u32 = 6;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;

    const PIPE_CONNECT_RETRY_TIMEOUT: Duration = Duration::from_secs(2);
    const PIPE_CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(20);

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
        fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn EqualSid(sid1: *mut c_void, sid2: *mut c_void) -> i32;
    }

    struct OwnedHandle(*mut c_void);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: handle was obtained from OpenProcessToken and is owned here.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMem(*mut c_void);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: pointer was allocated by LocalAlloc via Win32 security APIs.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    /// Aligned owner for a `TOKEN_USER` buffer returned by `GetTokenInformation`.
    struct CurrentUserToken {
        buf: Vec<usize>,
    }

    impl CurrentUserToken {
        fn query() -> io::Result<Self> {
            let mut raw_token: *mut c_void = ptr::null_mut();
            // SAFETY: GetCurrentProcess returns a pseudo-handle; raw_token is a valid out pointer.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let token = OwnedHandle(raw_token);

            let mut needed: u32 = 0;
            // SAFETY: querying required buffer length with null buffer is documented Win32 usage.
            unsafe {
                GetTokenInformation(token.0, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed);
            }
            if (needed as usize) < std::mem::size_of::<TokenUser>() {
                return Err(io::Error::last_os_error());
            }

            let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
            let mut buf = vec![0usize; words];
            let byte_len = (words * std::mem::size_of::<usize>()) as u32;
            // SAFETY: `buf` is usize-aligned and has at least `needed` bytes.
            if unsafe {
                GetTokenInformation(
                    token.0,
                    TOKEN_USER_CLASS,
                    buf.as_mut_ptr().cast(),
                    byte_len,
                    &mut needed,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if (needed as usize) < std::mem::size_of::<TokenUser>() {
                return Err(io::Error::other("TOKEN_USER buffer smaller than TokenUser"));
            }

            let result = Self { buf };
            let _ = result.sid()?;
            Ok(result)
        }

        fn sid(&self) -> io::Result<*mut c_void> {
            // SAFETY: `self.buf` is usize-aligned (matching `TokenUser` alignment)
            // and initialized by `GetTokenInformation(TokenUser)` with at least
            // `size_of::<TokenUser>()` bytes.
            let token_user = unsafe { &*(self.buf.as_ptr().cast::<TokenUser>()) };
            let sid = token_user.user.sid;
            if sid.is_null() {
                return Err(io::Error::other("current process user SID is null"));
            }
            Ok(sid)
        }
    }

    fn current_user_sid_string() -> io::Result<String> {
        let token = CurrentUserToken::query()?;
        let sid = token.sid()?;
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `sid` points into `token`, which stays alive for this call.
        if unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = LocalMem(wide_ptr.cast());
        let mut len = 0usize;
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated UTF-16 string.
        while unsafe { *wide_ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(wide_ptr, len) };
        Ok(String::from_utf16_lossy(slice))
    }

    /// Build a security descriptor stamping the current `TokenUser` as explicit
    /// owner (`O:<SID>`) with a Protected DACL granting Generic All exclusively
    /// to that SID (`D:P(A;;GA;;;<SID>)`), excluding `Everyone` and
    /// `ANONYMOUS LOGON` and matching `verify_pipe_owner_is_current_user` even
    /// under elevated Administrator tokens.
    fn owner_only_security_descriptor() -> io::Result<LocalMem> {
        let sid_str = current_user_sid_string()?;
        let sddl = format!("O:{sid_str}D:P(A;;GA;;;{sid_str})");
        let wide: Vec<u16> = std::ffi::OsStr::new(&sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: *mut c_void = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16; `sd` receives a LocalAlloc'd descriptor.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(LocalMem(sd))
    }

    fn verify_pipe_owner_is_current_user(client: &NamedPipeClient) -> io::Result<()> {
        let token = CurrentUserToken::query()?;
        let current_sid = token.sid()?;
        let mut owner_sid: *mut c_void = ptr::null_mut();
        let mut sd: *mut c_void = ptr::null_mut();
        // SAFETY: client handle is valid and open; sd is freed via LocalMem on drop.
        let status = unsafe {
            GetSecurityInfo(
                client.as_raw_handle().cast(),
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        let _sd_guard = LocalMem(sd);
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if owner_sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "daemon pipe owner SID is unavailable",
            ));
        }
        // SAFETY: both SIDs are valid and live for this call.
        if unsafe { EqualSid(owner_sid, current_sid) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "daemon pipe owner SID does not match current user",
            ));
        }
        Ok(())
    }

    /// Map a `--socket` path to a local Windows Named Pipe path.
    ///
    /// Paths that already begin with `\\.\pipe\` are used verbatim; filesystem
    /// paths canonicalize their existing parent directory, strip `\\?\` /
    /// `\\?\UNC\` verbatim prefixes, lowercase, and hash into
    /// `\\.\pipe\wn-<hex>` so server (`PreparedMarmotRoot`) and clients
    /// (`resolve_home`) always derive the exact same pipe name.
    pub(crate) fn windows_pipe_name(socket: &Path) -> String {
        let raw = socket.to_string_lossy();
        if raw.to_ascii_lowercase().starts_with(r"\\.\pipe\") {
            return raw.into_owned();
        }
        let resolved = match (socket.parent(), socket.file_name()) {
            (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
                match std::fs::canonicalize(parent) {
                    Ok(canon_parent) => canon_parent.join(name),
                    Err(_) => std::path::absolute(socket).unwrap_or_else(|_| socket.to_path_buf()),
                }
            }
            _ => std::path::absolute(socket).unwrap_or_else(|_| socket.to_path_buf()),
        };
        let normalized = normalize_windows_endpoint_str(&resolved.to_string_lossy());
        let digest = hex::encode(Sha256::digest(normalized.as_bytes()));
        format!(r"\\.\pipe\wn-{}", &digest[..32])
    }

    pub(crate) fn daemon_endpoint_available(socket: &Path) -> bool {
        let pipe_name = windows_pipe_name(socket);
        let wide: Vec<u16> = std::ffi::OsStr::new(&pipe_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 pipe name. Pass NMPWAIT_NOWAIT
        // (1) rather than 0 (NMPWAIT_USE_DEFAULT_WAIT) so a pre-created pipe with
        // a large server default timeout cannot stall discovery.
        if unsafe { WaitNamedPipeW(wide.as_ptr(), NMPWAIT_NOWAIT) } != 0 {
            return true;
        }
        // ERROR_SEM_TIMEOUT means the pipe exists, though no instance is idle right now.
        unsafe { GetLastError() == ERROR_SEM_TIMEOUT }
    }

    fn create_private_pipe_server(pipe_name: &str, first: bool) -> io::Result<NamedPipeServer> {
        let sd = owner_only_security_descriptor()?;
        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd.0,
            b_inherit_handle: 0,
        };
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first).reject_remote_clients(true);
        // SAFETY: `sa` points to a valid SECURITY_ATTRIBUTES with a valid descriptor
        // that remains alive for the duration of `create_with_security_attributes_raw`.
        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SecurityAttributes).cast(),
            )
        }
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
            let next_server = create_private_pipe_server(&pipe_name, true)?;
            Ok(Self {
                pipe_name,
                next_server,
            })
        }

        pub(crate) async fn accept(&mut self) -> io::Result<DaemonStream> {
            self.next_server.connect().await?;
            let replacement = create_private_pipe_server(&self.pipe_name, false)?;
            let connected = std::mem::replace(&mut self.next_server, replacement);
            Ok(DaemonStream::Server(connected))
        }
    }

    pub(crate) async fn connect_daemon_stream(socket: &Path) -> io::Result<DaemonStream> {
        let pipe_name = windows_pipe_name(socket);
        let deadline = Instant::now() + PIPE_CONNECT_RETRY_TIMEOUT;
        loop {
            match ClientOptions::new().open(&pipe_name) {
                Ok(client) => {
                    verify_pipe_owner_is_current_user(&client)?;
                    return Ok(DaemonStream::Client(client));
                }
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
pub(crate) use windows_ipc::{
    DaemonListener, DaemonStream, connect_daemon_stream, daemon_endpoint_available,
};

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn windows_endpoint_normalization_strips_verbatim_prefixes() {
        assert_eq!(
            normalize_windows_endpoint_str(r"\\?\C:\Users\Alice\dev\wnd.sock"),
            normalize_windows_endpoint_str(r"c:\users\alice\dev\wnd.sock")
        );
        assert_eq!(
            normalize_windows_endpoint_str(r"\\?\UNC\Server\Share\wnd.sock"),
            normalize_windows_endpoint_str(r"\\server\share\wnd.sock")
        );
    }

    #[tokio::test]
    async fn daemon_transport_roundtrips_framed_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("roundtrip.sock");
        let mut listener = DaemonListener::bind(&socket).expect("bind daemon listener");
        assert!(daemon_endpoint_available(&socket));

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

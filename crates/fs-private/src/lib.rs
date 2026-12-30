//! Restrictive-by-construction creation of local files, directories, and Unix
//! sockets.
//!
//! Every helper creates the artifact already at its target mode (`O_CREAT` +
//! mode, or a staging directory for sockets) so there is no window where it is
//! reachable at the process umask's default permissions. Post-create
//! tightening is only used belt-and-braces for artifacts that already existed.
//!
//! Mode application is Unix-only; on other platforms the helpers still create
//! the artifacts and the mode calls are no-ops.

use std::fs::OpenOptions;
use std::io;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

mod disk;
pub use disk::{DiskSpace, disk_space};

pub mod replace;

#[cfg(unix)]
mod publication;
#[cfg(unix)]
pub use publication::rename_noreplace_with_lock;

/// Owner-only mode for files holding private data.
pub const PRIVATE_FILE_MODE: u32 = 0o600;
/// Owner-only mode for directories holding private artifacts.
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Highest meaningful permission value (`suid|sgid|sticky` + `rwxrwxrwx`).
const MAX_MODE: u32 = 0o7777;

/// An exclusive advisory lease held for as long as its private file descriptor
/// remains open.
///
/// The kernel releases the lease when this value is dropped or the process
/// exits, including abrupt termination. Callers must keep the lock file at a
/// stable path for its full lifetime: unlinking or replacing the file would
/// allow a second process to lock a different inode under the same pathname.
#[cfg(any(unix, windows))]
#[derive(Debug)]
pub struct PrivateExclusiveFileLease {
    _file: std::fs::File,
}

/// Try to acquire an exclusive, nonblocking advisory lease on `path`.
///
/// The lock file is created at 0600 without following a final symlink and an
/// existing file is tightened to 0600 before locking. Returns
/// [`io::ErrorKind::WouldBlock`] when another process or separately opened
/// descriptor owns the lease. The function never waits for that owner.
///
/// This Unix-only helper uses `flock(LOCK_EX | LOCK_NB)`, which is available to
/// Apple App Group containers as well as the workspace's other Unix targets.
#[cfg(unix)]
pub fn try_acquire_private_exclusive_file_lease(
    path: &Path,
) -> io::Result<PrivateExclusiveFileLease> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    set_private_file_mode(&mut options);
    let file = options
        .open(path)
        .map_err(|error| io_context("open private lease file", path, error))?;
    finish_private_exclusive_file_lease(file, path, libc::LOCK_EX | libc::LOCK_NB)
}

/// Windows counterpart of the Unix lease: `LockFileEx` with
/// `LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY` over the whole file.
/// Like `flock`, the OS releases the lock when the handle closes or the
/// process exits, and a second holder gets [`io::ErrorKind::WouldBlock`].
/// The file is opened without following a final symlink or junction.
#[cfg(windows)]
pub fn try_acquire_private_exclusive_file_lease(
    path: &Path,
) -> io::Result<PrivateExclusiveFileLease> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
    const ERROR_LOCK_VIOLATION: i32 = 33;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: *mut std::ffi::c_void,
    }
    unsafe extern "system" {
        fn LockFileEx(
            file: *mut std::ffi::c_void,
            flags: u32,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| io_context("open private lease file", path, error))?;
    validate_lease_file(&file, path)?;
    let mut overlapped = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        event: std::ptr::null_mut(),
    };
    let flags = LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY;
    // SAFETY: the handle is owned by `file` and outlives the call; the
    // OVERLAPPED is zeroed (offset 0) and the handle is synchronous.
    let locked = unsafe {
        LockFileEx(
            file.as_raw_handle().cast(),
            flags,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if locked == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
            return Err(io_context(
                "acquire private lease",
                path,
                io::Error::from(io::ErrorKind::WouldBlock),
            ));
        }
        return Err(io_context("acquire private lease", path, error));
    }
    Ok(PrivateExclusiveFileLease { _file: file })
}

#[cfg(any(unix, windows))]
fn validate_lease_file(file: &std::fs::File, path: &Path) -> io::Result<()> {
    let metadata = file
        .metadata()
        .map_err(|error| io_context("read private lease file metadata", path, error))?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "validate private lease file at {}: target must be a regular file",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn finish_private_exclusive_file_lease(
    file: std::fs::File,
    path: &Path,
    operation: libc::c_int,
) -> io::Result<PrivateExclusiveFileLease> {
    use std::os::fd::AsRawFd;

    validate_lease_file(&file, path)?;
    set_handle_private(&file)
        .map_err(|error| io_context("set private lease file mode", path, error))?;

    loop {
        let result = unsafe { libc::flock(file.as_raw_fd(), operation) };
        if result == 0 {
            return Ok(PrivateExclusiveFileLease { _file: file });
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(io_context("acquire private lease", path, error));
    }
}

/// How [`prepare_directory_path`] handles a leaf directory that already
/// exists.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExistingDirectoryMode {
    /// Leave an externally managed directory's mode unchanged.
    Preserve,
    /// Apply the configured mode through the opened directory descriptor.
    Enforce,
}

/// An opened directory returned by [`prepare_directory_path`]. Keeping this
/// value alive keeps the verified leaf open while a caller creates an artifact
/// beneath it.
#[cfg(unix)]
#[derive(Debug)]
pub struct PreparedDirectory {
    directory: std::fs::File,
    path: PathBuf,
    mode: u32,
    uid: libc::uid_t,
    created: bool,
}

#[cfg(unix)]
impl PreparedDirectory {
    #[must_use]
    pub fn mode(&self) -> u32 {
        self.mode
    }

    #[must_use]
    pub fn uid(&self) -> libc::uid_t {
        self.uid
    }

    #[must_use]
    pub fn was_created(&self) -> bool {
        self.created
    }

    /// Try to acquire a private lease file directly beneath this verified
    /// directory without resolving the directory pathname again.
    pub fn try_acquire_private_exclusive_file_lease(
        &self,
        name: &std::ffi::OsStr,
    ) -> io::Result<PrivateExclusiveFileLease> {
        self.try_acquire_private_file_lease(name, libc::LOCK_EX)
    }

    /// Acquire a nonblocking shared lease directly beneath this verified directory.
    /// Shared holders coexist; an exclusive holder excludes both modes.
    pub fn try_acquire_private_shared_file_lease(
        &self,
        name: &std::ffi::OsStr,
    ) -> io::Result<PrivateExclusiveFileLease> {
        self.try_acquire_private_file_lease(name, libc::LOCK_SH)
    }

    fn try_acquire_private_file_lease(
        &self,
        name: &std::ffi::OsStr,
        mode: libc::c_int,
    ) -> io::Result<PrivateExclusiveFileLease> {
        // Both modes keep the same file open until the kernel releases the lock.
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;

        let mut name_components = Path::new(name).components();
        let single_normal = matches!(
            (name_components.next(), name_components.next()),
            (Some(std::path::Component::Normal(_)), None)
        );
        if !single_normal {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "private lease name must be one non-empty path component",
            ));
        }
        let name_c = CString::new(name.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "private lease name contains a NUL byte",
            )
        })?;
        let path = self.path.join(name);
        let descriptor = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                libc::c_uint::try_from(PRIVATE_FILE_MODE).expect("0600 fits c_uint"),
            )
        };
        if descriptor < 0 {
            return Err(io_context(
                "open private lease file relative to prepared directory",
                &path,
                io::Error::last_os_error(),
            ));
        }
        let file = unsafe { std::fs::File::from_raw_fd(descriptor) };
        finish_private_exclusive_file_lease(file, &path, mode | libc::LOCK_NB)
    }
}

/// Open or create `path` while refusing symlinks.
///
/// Missing components are created at `mode` (subject only to a temporarily
/// more-restrictive umask) and immediately brought to the requested mode via
/// `fchmod`. Existing ancestors are never chmodded. The leaf follows `policy`,
/// allowing owned directories to be enforced while externally managed socket
/// parents are preserved and validated by the caller. Apple platforms open the
/// complete authorized path (or deepest complete existing ancestor) with
/// `O_NOFOLLOW_ANY`, then operate descriptor-relative below that anchor. This
/// avoids independently opening sandbox-managed ancestors such as `/private`
/// and `/private/var` on physical iOS. Android and OpenBSD anchor below ancestors
/// their sandbox refuses to open, including `/`. Other Unix platforms retain
/// the component-by-component descriptor walk from `/` or `.`.
#[cfg(unix)]
pub fn prepare_directory_path(
    path: &Path,
    mode: u32,
    policy: ExistingDirectoryMode,
) -> io::Result<PreparedDirectory> {
    walk_directory_path(path, mode, policy, true)
        .map(|prepared| prepared.expect("a creating walk returns the directory or an error"))
}

/// Check `path` as [`prepare_directory_path`] would, without creating or
/// changing anything: the same platform-alias verification and no-follow walk,
/// stopping at the first missing component. `Ok(None)` means the path does not
/// exist yet and every existing component passed; preparing it would create
/// the rest.
#[cfg(unix)]
pub fn inspect_directory_path(path: &Path) -> io::Result<Option<PreparedDirectory>> {
    walk_directory_path(
        path,
        PRIVATE_DIR_MODE,
        ExistingDirectoryMode::Preserve,
        false,
    )
}

#[cfg(unix)]
fn walk_directory_path(
    path: &Path,
    mode: u32,
    policy: ExistingDirectoryMode,
    create_missing: bool,
) -> io::Result<Option<PreparedDirectory>> {
    use std::ffi::{CString, OsString};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    if mode > MAX_MODE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory mode is out of range",
        ));
    }
    let platform_mode = libc::mode_t::try_from(mode).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory mode is unsupported on this platform",
        )
    })?;

    // Platforms spell parts of a private root through symlinks they own
    // themselves: macOS `/var -> private/var`, and `/data/user/0 -> /data/data`
    // inside an Android app's mount namespace. Rewrite only such verified
    // platform aliases out of the prefix; every caller-controlled component
    // below them is still opened with `O_NOFOLLOW`. Without this normalization,
    // neither ordinary temp-backed homes nor an Android app's own data
    // directory could use the descriptor walk.
    // iOS App Group APIs return the canonical `/private/...` spelling. Avoid
    // even probing its first sandbox-managed ancestor independently; the
    // complete-path open below is the authorization boundary.
    #[cfg(target_os = "ios")]
    let normalized_path: Option<PathBuf> = None;
    #[cfg(not(target_os = "ios"))]
    let normalized_path = resolve_platform_directory_aliases(path, TRUSTED_PATH_IDS, inspect_path)?;
    let path = normalized_path.as_deref().unwrap_or(path);

    #[cfg(not(target_vendor = "apple"))]
    let mut components = Vec::<OsString>::new();
    let mut has_normal_component = false;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_component) => {
                has_normal_component = true;
                #[cfg(not(target_vendor = "apple"))]
                components.push(_component.to_owned());
            }
            Component::ParentDir => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "directory path must not contain parent traversal",
                ));
            }
            Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported directory path prefix",
                ));
            }
        }
    }
    if !has_normal_component && policy == ExistingDirectoryMode::Enforce {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to change the current or root directory mode",
        ));
    }

    #[cfg(target_vendor = "apple")]
    let (mut current, components, mut current_path) = open_apple_authorized_ancestor(path)?;
    #[cfg(not(target_vendor = "apple"))]
    let (mut current, mut current_path): (OwnedFd, PathBuf) = {
        use std::os::unix::fs::OpenOptionsExt;
        let start = Path::new(if path.is_absolute() { "/" } else { "." });
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(
            libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        );
        // Android denies private-root ancestors; OpenBSD unveil hides them.
        // Start at an authorized directory, then keep the descriptor-relative walk.
        #[cfg(any(target_os = "android", target_os = "openbsd"))]
        {
            let (depth, directory, anchor) =
                open_walk_anchor(start, &components, |prefix| options.open(prefix)).map_err(
                    |error| io_context("locate openable directory-walk anchor", path, error),
                )?;
            #[cfg(target_os = "openbsd")]
            if depth > 0 {
                verify_unveil_anchor(&anchor, &directory)?;
            }
            components.drain(..depth);
            (directory.into(), anchor)
        }
        #[cfg(not(any(target_os = "android", target_os = "openbsd")))]
        {
            let directory = options
                .open(start)
                .map_err(|error| io_context("open directory-walk anchor", start, error))?;
            (directory.into(), start.to_owned())
        }
    };
    let mut leaf_created = false;

    for component in &components {
        current_path.push(component);
        let component = CString::new(component.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory component contains a NUL byte",
            )
        })?;
        let mut created = false;
        let next = match open_directory_at(current.as_raw_fd(), &component) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound && !create_missing => {
                return Ok(None);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let result = unsafe {
                    libc::mkdirat(current.as_raw_fd(), component.as_ptr(), platform_mode)
                };
                if result == 0 {
                    created = true;
                } else {
                    let mkdir_error = io::Error::last_os_error();
                    if mkdir_error.kind() != io::ErrorKind::AlreadyExists {
                        return Err(io_context(
                            "create directory component",
                            &current_path,
                            mkdir_error,
                        ));
                    }
                }
                open_directory_at(current.as_raw_fd(), &component).map_err(|error| {
                    io_context(
                        "open newly created directory component",
                        &current_path,
                        error,
                    )
                })?
            }
            Err(error) => {
                return Err(io_context("open directory component", &current_path, error));
            }
        };
        if created {
            fchmod_directory(next.as_raw_fd(), platform_mode)
                .map_err(|error| io_context("set created directory mode", &current_path, error))?;
        }
        leaf_created = created;
        current = next;
    }

    if policy == ExistingDirectoryMode::Enforce && !leaf_created {
        fchmod_directory(current.as_raw_fd(), platform_mode)
            .map_err(|error| io_context("set existing directory mode", path, error))?;
    }

    let directory = std::fs::File::from(current);
    let metadata = directory
        .metadata()
        .map_err(|error| io_context("read prepared directory metadata", path, error))?;
    let prepared = PreparedDirectory {
        mode: metadata.mode() & MAX_MODE,
        uid: metadata.uid(),
        created: leaf_created,
        directory,
        path: path.to_owned(),
    };

    #[cfg(target_vendor = "apple")]
    fn open_apple_authorized_ancestor(
        path: &Path,
    ) -> io::Result<(OwnedFd, Vec<OsString>, PathBuf)> {
        use std::os::unix::fs::OpenOptionsExt;

        let mut candidate = path.to_owned();
        let mut missing = Vec::new();
        loop {
            let mut options = OpenOptions::new();
            options.read(true).custom_flags(
                libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            );
            match options.open(&candidate) {
                Ok(directory) => {
                    missing.reverse();
                    return Ok((directory.into(), missing, candidate));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let Some(name) = candidate.file_name() else {
                        return Err(io_context(
                            "open authorized directory anchor",
                            &candidate,
                            error,
                        ));
                    };
                    missing.push(name.to_owned());
                    if !candidate.pop() {
                        return Err(io_context(
                            "locate authorized directory anchor",
                            path,
                            error,
                        ));
                    }
                    if candidate.as_os_str().is_empty() {
                        candidate.push(".");
                    }
                }
                Err(error) => {
                    return Err(io_context(
                        "open complete authorized directory path",
                        &candidate,
                        error,
                    ));
                }
            }
        }
    }

    fn open_directory_at(parent: libc::c_int, component: &CString) -> io::Result<OwnedFd> {
        let descriptor = unsafe {
            libc::openat(
                parent,
                component.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
    }

    fn fchmod_directory(descriptor: libc::c_int, mode: libc::mode_t) -> io::Result<()> {
        if unsafe { libc::fchmod(descriptor, mode) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    Ok(Some(prepared))
}

/// Pick the descriptor-walk anchor among the prefixes of `root` joined with
/// `components`: the shallowest prefix `open` accepts below the deepest one it
/// denies, as its component depth, opened value, and path.
///
/// Probing continues past denied prefixes and stops at the first missing one.
/// OpenBSD also hides denied prefixes as ENOENT: before any directory opens,
/// continue probing to find an unveiled anchor. Missing children below that
/// anchor still stop the probe and are created descriptor-relative.
/// Every other rejection fails the lookup instead of descending: `O_NOFOLLOW`
/// only guards a path's final component, so skipping a symlinked prefix would
/// let the next, deeper probe resolve through that symlink and anchor outside
/// the intended tree.
#[cfg(all(unix, any(target_os = "android", target_os = "openbsd", test)))]
fn open_walk_anchor<T>(
    root: &Path,
    components: &[std::ffi::OsString],
    mut open: impl FnMut(&Path) -> io::Result<T>,
) -> io::Result<(usize, T, PathBuf)> {
    let mut prefix = root.to_owned();
    let mut anchor: Option<(usize, T, PathBuf)> = None;
    for depth in 0..=components.len() {
        if depth > 0 {
            prefix.push(&components[depth - 1]);
        }
        match open(&prefix) {
            Ok(opened) if anchor.is_none() => {
                anchor = Some((depth, opened, prefix.clone()));
            }
            Ok(_) => {}
            // A denied ancestor is the only obstacle this anchor exists for,
            // so keep descending but drop the candidates above it.
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => anchor = None,
            #[cfg(target_os = "openbsd")]
            Err(error) if error.kind() == io::ErrorKind::NotFound && anchor.is_none() => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            // A symlinked prefix reports ELOOP or ENOTDIR depending on the
            // platform, and a non-directory prefix is unusable either way.
            Err(error) => {
                return Err(io_context(
                    "open directory-walk anchor candidate",
                    &prefix,
                    error,
                ));
            }
        }
    }
    anchor.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "every candidate prefix was denied",
        )
    })
}

/// Reject an anchor reached through a symlink unveil hid from the probe.
///
/// unveil reports a hidden symlink as ENOENT, but a deeper probe follows it as
/// an intermediate component: `/tmp/alias/allowed` opens `/tmp/real/allowed`.
/// The anchor must resolve to its own path, and that path must still name the
/// opened directory, so a prefix swapped after the open is caught too.
#[cfg(target_os = "openbsd")]
fn verify_unveil_anchor(anchor: &Path, opened: &std::fs::File) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let expected = match anchor.strip_prefix(".") {
        Ok(relative) => std::env::current_dir()?.join(relative),
        Err(_) => anchor.to_owned(),
    };
    let resolved = std::fs::canonicalize(anchor)
        .map_err(|error| io_context("resolve directory-walk anchor", anchor, error))?;
    if resolved != expected {
        return Err(untrusted_alias(
            anchor,
            "an unveil-hidden prefix is a symlink",
        ));
    }

    let held = opened.metadata()?;
    let named = std::fs::metadata(&resolved)?;
    if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
        return Err(untrusted_alias(
            anchor,
            "the path changed after it was opened",
        ));
    }
    Ok(())
}

/// Ids whose writes a private artifact path already trusts because they outrank
/// the process: the superuser everywhere, plus the Android platform uid, which
/// owns `/data` and builds each app's mount namespace.
#[cfg(all(unix, not(target_os = "ios")))]
const TRUSTED_PATH_IDS: &[u32] = if cfg!(target_os = "android") {
    &[0, 1000]
} else {
    &[0]
};

/// What alias verification needs to know about one path component.
#[cfg(all(unix, not(target_os = "ios")))]
#[derive(Clone, Debug)]
struct PathFacts {
    kind: PathKind,
    uid: u32,
    gid: u32,
    mode: u32,
}

#[cfg(all(unix, not(target_os = "ios")))]
#[derive(Clone, Debug, PartialEq, Eq)]
enum PathKind {
    Directory,
    /// The link target exactly as stored, which may be relative.
    Symlink(PathBuf),
    Other,
}

/// Read one path component's facts without following a final symlink.
#[cfg(all(unix, not(target_os = "ios")))]
fn inspect_path(path: &Path) -> io::Result<PathFacts> {
    use std::os::unix::fs::MetadataExt;

    let metadata = std::fs::symlink_metadata(path)?;
    let kind = if metadata.file_type().is_symlink() {
        PathKind::Symlink(std::fs::read_link(path)?)
    } else if metadata.is_dir() {
        PathKind::Directory
    } else {
        PathKind::Other
    };
    Ok(PathFacts {
        kind,
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode(),
    })
}

/// Whether only `trusted` ids can modify what `facts` describes: a trusted
/// owner, no world write, and group write only for a trusted group.
#[cfg(all(unix, not(target_os = "ios")))]
fn only_trusted_ids_can_modify(facts: &PathFacts, trusted: &[u32]) -> bool {
    trusted.contains(&facts.uid)
        && facts.mode & 0o002 == 0
        && (facts.mode & 0o020 == 0 || trusted.contains(&facts.gid))
}

#[cfg(all(unix, not(target_os = "ios")))]
fn untrusted_alias(path: &Path, reason: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "refusing untrusted directory alias at {}: {reason}",
            path.display()
        ),
    )
}

/// The normal components of an absolute path, or `None` if it is relative or
/// spells any component as `.` or `..`.
#[cfg(all(unix, not(target_os = "ios")))]
fn absolute_normal_components(path: &Path) -> Option<Vec<&std::ffi::OsStr>> {
    use std::path::Component;

    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return None;
    }
    components
        .map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect()
}

/// Verify that `/` through `directory` are real directories only `trusted` ids
/// can modify, so no less-privileged id could have planted or could swap any of
/// them.
#[cfg(all(unix, not(target_os = "ios")))]
fn verify_trusted_directory_chain(
    directory: &Path,
    trusted: &[u32],
    inspect: &mut impl FnMut(&Path) -> io::Result<PathFacts>,
) -> io::Result<()> {
    let Some(components) = absolute_normal_components(directory) else {
        return Err(untrusted_alias(
            directory,
            "target is not a plain absolute path",
        ));
    };
    let mut current = PathBuf::from("/");
    for component in std::iter::once(None).chain(components.into_iter().map(Some)) {
        if let Some(component) = component {
            current.push(component);
        }
        let facts = inspect(&current)
            .map_err(|error| io_context("inspect trusted path component", &current, error))?;
        if facts.kind != PathKind::Directory {
            return Err(untrusted_alias(&current, "component is not a directory"));
        }
        if !only_trusted_ids_can_modify(&facts, trusted) {
            return Err(untrusted_alias(&current, "component is not trusted-owned"));
        }
    }
    Ok(())
}

/// Resolve a symlink target against the link's own directory, keeping the
/// result a plain absolute path.
#[cfg(all(unix, not(target_os = "ios")))]
fn resolve_link_target(link: &Path, target: &Path) -> io::Result<PathBuf> {
    use std::path::Component;

    let mut resolved = if target.is_absolute() {
        PathBuf::from("/")
    } else {
        link.parent().unwrap_or(Path::new("/")).to_owned()
    };
    for component in target.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => resolved.push(name),
            // No platform alias needs `.` or `..`, and either would need its own
            // verification pass.
            _ => return Err(untrusted_alias(link, "target is not a plain path")),
        }
    }
    Ok(resolved)
}

/// Rewrite trusted platform directory aliases out of `path`'s prefix.
///
/// Platforms hand callers canonical paths whose prefix crosses a symlink the
/// platform itself owns: macOS spells `/var -> private/var`, and inside an
/// Android app's mount namespace `/data/user/0` is a root-owned symlink to
/// `/data/data`. A strict `O_NOFOLLOW` walk cannot open either component, so
/// replace it with its target — but only after verifying that nothing less
/// privileged than `trusted` could have planted it or could swap it: the
/// symlink is trusted-owned, and every directory above it and above its target
/// is trusted-owned, not world-writable, and group-writable only for a trusted
/// group. An alias that fails verification is rejected, never skipped, so the
/// resolved path still reaches the walk with no symlink in it. The leaf is left
/// alone: it is the artifact itself, and only `O_NOFOLLOW` decides it.
#[cfg(all(unix, not(target_os = "ios")))]
fn resolve_platform_directory_aliases(
    path: &Path,
    trusted: &[u32],
    mut inspect: impl FnMut(&Path) -> io::Result<PathFacts>,
) -> io::Result<Option<PathBuf>> {
    // A relative path, or one still spelling `.`/`..`, is the caller's own
    // validation to reject.
    let Some(components) = absolute_normal_components(path) else {
        return Ok(None);
    };
    let Some((leaf, prefix)) = components.split_last() else {
        return Ok(None);
    };

    let mut resolved = PathBuf::from("/");
    let mut rewritten = false;
    let mut index = 0;
    while index < prefix.len() {
        resolved.push(prefix[index]);
        index += 1;
        let facts = match inspect(&resolved) {
            Ok(facts) => facts,
            // Nothing below the first missing component exists to be an alias;
            // the walk creates it and opens it with `O_NOFOLLOW`.
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(io_context(
                    "inspect directory path component",
                    &resolved,
                    error,
                ));
            }
        };
        let PathKind::Symlink(target) = facts.kind else {
            continue;
        };
        if !trusted.contains(&facts.uid) {
            return Err(untrusted_alias(&resolved, "symlink is not trusted-owned"));
        }
        let parent = resolved.parent().unwrap_or(Path::new("/"));
        verify_trusted_directory_chain(parent, trusted, &mut inspect)?;
        let target = resolve_link_target(&resolved, &target)?;
        verify_trusted_directory_chain(&target, trusted, &mut inspect)?;
        resolved = target;
        rewritten = true;
    }
    if !rewritten {
        return Ok(None);
    }
    for remaining in &prefix[index..] {
        resolved.push(remaining);
    }
    resolved.push(leaf);
    Ok(Some(resolved))
}

#[cfg(any(unix, windows))]
fn io_context(operation: &str, path: &Path, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("{operation} at {}: {error}", path.display()),
    )
}

/// Configure `options` to create files owner-only (0600) without following a
/// final symlink or blocking on a FIFO. No-op off Unix.
pub fn set_private_file_mode(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(PRIVATE_FILE_MODE);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        let _ = options;
    }
}

fn verify_regular_file(file: &std::fs::File) -> io::Result<()> {
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "private file target must be a regular file",
        ));
    }
    Ok(())
}

/// Open an existing regular file with `options` without following a final
/// symlink (or Windows reparse point) and without blocking on a FIFO.
/// Refuses any non-regular file with [`io::ErrorKind::InvalidInput`].
///
/// Overwrites `custom_flags` on `options` (`O_NOFOLLOW | O_NONBLOCK` on Unix,
/// `FILE_FLAG_OPEN_REPARSE_POINT` on Windows), so callers should pass only
/// portable access options (`read`, `write`, `append`).
pub fn open_existing_regular_nofollow(
    path: &Path,
    options: &mut OpenOptions,
) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    verify_regular_file(&file)?;
    Ok(file)
}

/// Create `path` and any missing ancestors as 0700 directories without
/// traversing untrusted symlinks; tighten the leaf to 0700 if it already
/// existed.
///
/// A path naming only the current directory (such as `.`) succeeds without
/// altering its permissions so callers writing bare or `./`-rooted files can
/// prepare their parent directory safely.
pub fn create_dir_all_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut components = path.components().peekable();
        let policy = if components.peek().is_some()
            && components.all(|component| matches!(component, std::path::Component::CurDir))
        {
            ExistingDirectoryMode::Preserve
        } else {
            ExistingDirectoryMode::Enforce
        };
        prepare_directory_path(path, PRIVATE_DIR_MODE, policy).map(|_| ())
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().recursive(true).create(path)
    }
}

/// Create `path` and its missing ancestors, leaving existing directories unchanged.
/// On Unix, create directories at 0700 without following untrusted symlinks.
/// Other platforms use recursive directory creation with the platform defaults.
/// An empty path (the parent of a bare file name) creates nothing.
pub fn create_missing_dirs_private(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        prepare_directory_path(path, PRIVATE_DIR_MODE, ExistingDirectoryMode::Preserve).map(|_| ())
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().recursive(true).create(path)
    }
}

/// Create `path` and its missing ancestors at 0700 on Unix, leaving existing
/// directories unchanged, while explicitly traversing caller-chosen symlinks.
///
/// Unlike [`create_missing_dirs_private`], this helper follows symlinks in
/// `path`. Use it only for caller-supplied output or log paths that may
/// legitimately traverse user symlinks, never for MDK-owned storage roots.
/// An empty path (the parent of a bare file name) creates nothing.
pub fn create_missing_dirs_private_following_symlinks(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, PRIVATE_DIR_MODE);
    builder.create(path)
}

/// Create one directory level at `path` with mode 0700 on Unix, without
/// creating missing parent directories.
///
/// Fails with [`io::ErrorKind::NotFound`] when the parent does not exist and
/// [`io::ErrorKind::AlreadyExists`] when any entry (including a symlink or
/// file) already occupies `path`.
pub fn create_dir_private(path: &Path) -> io::Result<()> {
    create_dir_private_normalized(normalized_single_dir_path(path)?)
}

/// Ensure one directory level exists at `path` with mode 0700 on Unix, without
/// creating missing parent directories and without following a final symlink.
///
/// Missing directories are created atomically at 0700. An existing entry is
/// accepted only if it is a real directory (not a symlink, regular file, or
/// FIFO) and is tightened to 0700 on Unix through an `O_DIRECTORY | O_NOFOLLOW`
/// descriptor. On Apple, Linux, and Android, an existing real directory without
/// read permission (such as owner write+search mode 0300) falls back to a
/// no-read directory descriptor (`O_SEARCH` on Apple, which requires search
/// permission; `O_PATH` on Linux and Android); other Unix targets require read
/// permission on an existing directory.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    let path = normalized_single_dir_path(path)?;
    match create_dir_private_normalized(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            verify_existing_private_dir(path)
        }
        Err(error) => Err(error),
    }
}

fn create_dir_private_normalized(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut builder = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, PRIVATE_DIR_MODE);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::DirBuilder::new().create(path)
    }
}

#[cfg(unix)]
fn normalized_single_dir_path(path: &Path) -> io::Result<&Path> {
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "directory path is empty",
        ));
    }
    let Some(last) = bytes.iter().rposition(|&b| b != b'/') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to create or modify the root directory",
        ));
    };
    let trimmed = &bytes[..=last];
    if trimmed == b"." || trimmed == b".." || trimmed.ends_with(b"/.") || trimmed.ends_with(b"/..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory path must end with a directory name",
        ));
    }
    Ok(Path::new(std::ffi::OsStr::from_bytes(trimmed)))
}

#[cfg(not(unix))]
fn normalized_single_dir_path(path: &Path) -> io::Result<&Path> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "directory path is empty",
        ));
    }
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory path must end with a directory name",
        ));
    }
    Ok(path)
}

#[cfg(unix)]
fn verify_existing_private_dir(path: &Path) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(directory) => {
            // SAFETY: `directory` is an open directory descriptor owned by this call.
            if unsafe { libc::fchmod(directory.as_raw_fd(), PRIVATE_DIR_MODE as libc::mode_t) } != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            tighten_existing_unreadable_private_dir(path)
        }
        Err(error) => Err(error),
    }
}

/// Tighten an existing real directory whose owner lacks read permission (for
/// example mode `0300`, write+search only), without following a final symlink
/// or altering non-directories.
#[cfg(target_vendor = "apple")]
fn tighten_existing_unreadable_private_dir(path: &Path) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_SEARCH
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh descriptor owned exclusively by this call.
    let directory = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `directory` is an open directory descriptor owned by this call.
    if unsafe { libc::fchmod(directory.as_raw_fd(), PRIVATE_DIR_MODE as libc::mode_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Tighten an existing real directory whose owner lacks read permission (for
/// example mode `0300`, write+search only), pinned to the verified directory
/// inode via `O_PATH | O_DIRECTORY | O_NOFOLLOW`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tighten_existing_unreadable_private_dir(path: &Path) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh descriptor owned exclusively by this call.
    let directory = unsafe { OwnedFd::from_raw_fd(raw) };
    // `/proc/self/fd/N` resolves to this descriptor's inode, not to the path,
    // so a concurrent swap cannot redirect the chmod.
    std::fs::set_permissions(
        format!("/proc/self/fd/{}", directory.as_raw_fd()),
        std::fs::Permissions::from_mode(PRIVATE_DIR_MODE),
    )
}

#[cfg(not(unix))]
fn verify_existing_private_dir(path: &Path) -> io::Result<()> {
    if !std::fs::symlink_metadata(path)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "private directory target must be a real directory",
        ));
    }
    Ok(())
}

/// Write `bytes` to `path`, creating the file 0600; verifies it is a regular
/// file and tightens a pre-existing file to 0600 before truncating and writing.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut file = open_private_truncate(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Open `path` for writing, creating it 0600; verifies it is a regular file
/// and tightens a pre-existing file to 0600 before truncating it.
pub fn open_private_truncate(path: &Path) -> io::Result<std::fs::File> {
    let file = open_private_for_write(path, OpenOptions::new().write(true))?;
    file.set_len(0)?;
    Ok(file)
}

/// Open `path` for appending, creating it 0600; verifies it is a regular file
/// and tightens a pre-existing file to 0600.
pub fn open_private_append(path: &Path) -> io::Result<std::fs::File> {
    open_private_for_write(path, OpenOptions::new().append(true))
}

fn open_private_for_write(path: &Path, options: &mut OpenOptions) -> io::Result<std::fs::File> {
    options.create(true);
    set_private_file_mode(options);
    let file = options.open(path)?;
    verify_regular_file(&file)?;
    set_handle_private(&file)?;
    Ok(file)
}

/// Create `path` 0600, failing with `AlreadyExists` if it exists.
pub fn create_new_private(path: &Path) -> io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    set_private_file_mode(&mut options);
    options.open(path)
}

/// Create `path` 0600 for reading and writing, failing with `AlreadyExists`
/// if it exists.
pub fn create_new_private_read_write(path: &Path) -> io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    set_private_file_mode(&mut options);
    options.open(path)
}

/// Ensure a file exists at `path` with mode 0600: created atomically at 0600
/// if missing, verified as a regular file and tightened to 0600 if
/// pre-existing. Contents are untouched.
///
/// Opens and closes a descriptor on the file. Never use it for a SQLite
/// database or sidecar: use [`ensure_private_db_files`].
pub fn ensure_private_file(path: &Path) -> io::Result<()> {
    open_private_for_write(path, OpenOptions::new().write(true)).map(drop)
}

/// Tighten an existing regular file at `path` to 0600; `Ok(())` when it does
/// not exist.
///
/// Opens and closes a descriptor on the file. Never use it for a SQLite
/// database or sidecar: use [`ensure_private_db_files`].
pub fn tighten_existing_private_file(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        match open_existing_regular_nofollow(path, OpenOptions::new().read(true)) {
            Ok(file) => set_handle_private(&file),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Serializes [`ensure_private_db_files`] within the process.
static DB_FILE_PREPARATION: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Make a SQLite database owner-only before SQLite can create it at the
/// process umask, without disturbing connections this process already holds
/// to it.
///
/// A missing main file is created 0600 (`O_CREAT | O_EXCL`); SQLite then
/// copies its mode onto the `-wal`/`-shm`/journal sidecars it creates. An
/// existing main file, and sidecars left behind by earlier permissive builds,
/// are tightened by path: SQLite does not rewrite pre-existing sidecar modes
/// when the main file's mode changes.
///
/// This never opens a descriptor on a file that already exists. On POSIX,
/// closing any descriptor on a file releases every `fcntl` lock the process
/// holds on it, so an open and close here would silently drop a live
/// connection's SHARED lock and `-shm` read locks while SQLite still believes
/// it holds them (SQLite "How To Corrupt", section 2.2). Another process could
/// then take the database exclusively, checkpoint the WAL, or reinitialise
/// `-shm` under that connection. The one descriptor opened here belongs to a
/// file this call just created, and the in-process mutex keeps a concurrent
/// preparer of the same path from returning, and letting SQLite lock the new
/// file, until that descriptor is closed.
pub fn ensure_private_db_files(path: &Path) -> io::Result<()> {
    let _preparing = DB_FILE_PREPARATION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    set_private_file_mode(&mut options);
    match options.open(path) {
        Ok(created) => set_handle_private(&created)?,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            if !tighten_db_file_in_place(path)? {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "SQLite database file disappeared while it was being prepared",
                ));
            }
        }
        Err(err) => return Err(err),
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        tighten_db_file_in_place(Path::new(&sidecar))?;
    }
    Ok(())
}

/// Tighten an existing database file to 0600 by path, without opening it.
/// Returns whether the file exists. Refuses symlinks and non-regular files.
fn tighten_db_file_in_place(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        if !metadata.file_type().is_file() {
            return Err(not_a_regular_db_file());
        }
        if metadata.permissions().mode() & MAX_MODE != PRIVATE_FILE_MODE {
            chmod_private_no_follow(path)?;
        }
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        Ok(path.exists())
    }
}

#[cfg(unix)]
fn not_a_regular_db_file() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "SQLite database files must be regular files, not symlinks",
    )
}

/// `chmod` that does not follow a final symlink and opens no lockable
/// descriptor: native on Apple platforms; Linux libcs emulate it with an
/// `O_PATH` descriptor, which takes no part in POSIX record locks.
#[cfg(unix)]
fn chmod_private_no_follow(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))?;
    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
    let result = unsafe {
        libc::fchmodat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            PRIVATE_FILE_MODE as libc::mode_t,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    // glibc before 2.32 has no no-follow chmod, so do what later libcs do.
    // A plain path chmod would follow a symlink swapped in after `lstat`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if matches!(err.raw_os_error(), Some(code) if code == libc::EOPNOTSUPP || code == libc::ENOTSUP)
    {
        return chmod_private_through_o_path(&c_path);
    }
    Err(err)
}

/// Bind the chmod to one inode: an `O_PATH | O_NOFOLLOW` descriptor names the
/// directory entry itself, even a symlink, so a swap after validation cannot
/// redirect it, and closing an `O_PATH` descriptor releases no POSIX record
/// locks. Needs `/proc`; fails closed without it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn chmod_private_through_o_path(c_path: &std::ffi::CStr) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::PermissionsExt;

    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a descriptor this call just opened and nothing else owns.
    let entry = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    if !entry.metadata()?.file_type().is_file() {
        return Err(not_a_regular_db_file());
    }
    // `/proc/self/fd/N` resolves to this descriptor's inode, not to the path.
    std::fs::set_permissions(
        format!("/proc/self/fd/{}", entry.as_raw_fd()),
        std::fs::Permissions::from_mode(PRIVATE_FILE_MODE),
    )
}

fn set_handle_private(file: &std::fs::File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(PRIVATE_FILE_MODE))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Ok(())
    }
}

/// The workspace's one octal permission-mode parser.
///
/// Accepts an optional `0o` prefix followed by octal digits, parsed
/// whole-string in radix 8 (so `0600`, `00600`, `600`, and `0o600` all yield
/// `0o600`, and `0` yields mode 0 — rejecting useless-but-valid modes is the
/// caller's policy). Values above `0o7777`, empty input, and non-octal digits
/// are errors.
pub fn parse_octal_mode(value: &str) -> Result<u32, String> {
    let trimmed = value.trim();
    let digits = trimmed.strip_prefix("0o").unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
        return Err(format!(
            "expected octal digits (e.g. 0600), got {trimmed:?}"
        ));
    }
    u32::from_str_radix(digits, 8)
        .ok()
        .filter(|mode| *mode <= MAX_MODE)
        .ok_or_else(|| format!("octal mode out of range, got {trimmed:?}"))
}

/// Device/inode identity of a bound Unix socket path entry.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixSocketInode {
    dev: u64,
    ino: u64,
}

/// Read the device/inode identity of an existing Unix socket path.
#[cfg(unix)]
fn unix_socket_inode(path: &Path) -> io::Result<UnixSocketInode> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a Unix socket",
        ));
    }
    Ok(UnixSocketInode {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

/// Fail when `path` is missing, is not a Unix socket, or no longer names
/// `expected` (for example after an external unlink or replacement).
#[cfg(unix)]
pub fn verify_unix_socket_inode(path: &Path, expected: UnixSocketInode) -> io::Result<()> {
    const LINK_LOST: &str = "unix socket path no longer names the bound listener";

    let actual = unix_socket_inode(path)?;
    if actual != expected {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, LINK_LOST));
    }
    Ok(())
}

/// Unix listener bound through [`bind_unix_listener_private_tracked`],
/// retaining the final-path link identity callers must keep stable while
/// serving.
#[cfg(unix)]
#[derive(Debug)]
pub struct BoundUnixListener {
    listener: std::os::unix::net::UnixListener,
    link_identity: UnixSocketInode,
}

#[cfg(unix)]
impl BoundUnixListener {
    pub fn link_identity(&self) -> UnixSocketInode {
        self.link_identity
    }

    pub fn into_listener(self) -> std::os::unix::net::UnixListener {
        self.listener
    }
}

/// Serializes in-process private Unix socket staging, binding, linking, and
/// cleanup so two threads in the same PID cannot race on the same staging
/// directory while `socket_staging_dir` stays thread-independent.
#[cfg(unix)]
static SOCKET_BIND_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// FNV-1a 32-bit hash of raw socket filename bytes for compact staging dirs.
#[cfg(unix)]
fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5_u32;
    for &byte in bytes {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// The staging directory `bind_unix_listener_private` binds through for
/// `final_path`. Exposed so callers and tests can assert staging cleanup
/// without re-deriving the (otherwise private) naming scheme.
#[cfg(unix)]
pub fn socket_staging_dir(final_path: &Path) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;

    let parent = match final_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name = final_path.file_name().unwrap_or_default();
    // Keyed by hex pid and a hash of raw filename bytes so concurrent binds
    // across processes or for different sockets stay distinct without duplicating
    // long socket filenames inside `sun_path`; same-process concurrency is
    // serialized by `SOCKET_BIND_LOCK`.
    parent.join(format!(
        ".s.{:x}.{:08x}",
        std::process::id(),
        fnv1a_32(name.as_bytes())
    ))
}

#[cfg(unix)]
fn socket_staging_path(final_path: &Path) -> std::path::PathBuf {
    socket_staging_dir(final_path).join("s")
}

/// Check the final and staging addresses before creating or removing artifacts.
/// Use the standard library's platform-specific pathname validation.
#[cfg(unix)]
pub fn validate_private_unix_socket_path(final_path: &Path) -> io::Result<()> {
    use std::os::unix::net::SocketAddr;

    let staged = socket_staging_path(final_path);
    SocketAddr::from_pathname(final_path)
        .and_then(|_| SocketAddr::from_pathname(staged))
        .map(|_| ())
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "private Unix socket path is invalid; use a shorter socket path",
            )
        })
}

/// Bind a Unix listener so the socket is never reachable at default
/// permissions: bind inside a fresh 0700 staging directory next to
/// `final_path`, chmod the socket to `mode`, then hard-link it into place
/// (failing with `AddrInUse` if `final_path` already exists, matching plain
/// `bind` semantics so callers keep their stale-socket recovery).
///
/// The staging path stays compact (`.s.<pid>.<hash>/s`) to respect `sun_path`
/// length limits.
#[cfg(unix)]
pub fn bind_unix_listener_private(
    final_path: &Path,
    mode: u32,
) -> io::Result<std::os::unix::net::UnixListener> {
    bind_unix_listener_private_tracked(final_path, mode).map(BoundUnixListener::into_listener)
}

/// Bind as [`bind_unix_listener_private`] does, retaining the final-path link
/// identity so long-lived services can detect an unlink or replacement.
#[cfg(unix)]
pub fn bind_unix_listener_private_tracked(
    final_path: &Path,
    mode: u32,
) -> io::Result<BoundUnixListener> {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::fs::PermissionsExt;

    let _name = final_path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "socket path has no file name")
    })?;
    validate_private_unix_socket_path(final_path)?;
    let _bind_guard = SOCKET_BIND_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let staging_dir = socket_staging_dir(final_path);
    // A leftover staging dir can only be ours (pid-suffixed, 0700) from an
    // earlier failed run; clear it without following symlinks so the atomic
    // 0700 create succeeds.
    if let Ok(metadata) = staging_dir.symlink_metadata() {
        if metadata.file_type().is_dir() {
            std::fs::remove_dir_all(&staging_dir)?;
        } else {
            std::fs::remove_file(&staging_dir)?;
        }
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(PRIVATE_DIR_MODE);
    builder.create(&staging_dir)?;

    let staged_socket = socket_staging_path(final_path);
    let outcome: io::Result<_> = (|| {
        let listener = std::os::unix::net::UnixListener::bind(&staged_socket)?;
        std::fs::set_permissions(&staged_socket, std::fs::Permissions::from_mode(mode))?;
        let link_identity = unix_socket_inode(&staged_socket)?;
        // link(2) fails if the target exists, unlike rename: preserves bind's
        // AddrInUse contract instead of silently replacing a live socket. Keep
        // every fallible validation before this atomic publication: POSIX has
        // no atomic compare-and-unlink operation that could safely compensate
        // a later error without risking removal of a concurrent replacement.
        std::fs::hard_link(&staged_socket, final_path).map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("{} already exists", final_path.display()),
                )
            } else {
                err
            }
        })?;
        Ok((listener, link_identity))
    })();
    let _ = std::fs::remove_file(&staged_socket);
    let _ = std::fs::remove_dir(&staging_dir);
    let (listener, link_identity) = outcome?;
    Ok(BoundUnixListener {
        listener,
        link_identity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn private_socket_staging_path_accepts_the_platform_boundary_and_rejects_overflow() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::net::UnixStream;

        // Keep the test's root short even on macOS, where the default temp
        // directory can itself consume nearly the entire socket address budget.
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let probe = root.path().join("x").join("s");
        let limit = (1..=256)
            .take_while(|bytes| {
                std::os::unix::net::SocketAddr::from_pathname("x".repeat(*bytes)).is_ok()
            })
            .last()
            .unwrap();
        let probe_len = socket_staging_path(&probe).as_os_str().as_bytes().len();
        let parent_len = 1 + limit - probe_len;
        let socket = root.path().join("x".repeat(parent_len)).join("s");
        std::fs::create_dir(socket.parent().unwrap()).unwrap();
        let listener = bind_unix_listener_private(&socket, 0o600).unwrap();
        let client = UnixStream::connect(&socket).unwrap();
        assert!(listener.accept().is_ok());
        drop(client);
        assert!(!socket_staging_dir(&socket).exists());

        let too_long = root.path().join("x".repeat(parent_len + 1)).join("s");
        let error = validate_private_unix_socket_path(&too_long).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            socket_staging_path(&too_long).as_os_str().as_bytes().len(),
            limit + 1
        );
        assert!(too_long.as_os_str().as_bytes().len() <= limit);
        let error = bind_unix_listener_private(&too_long, 0o600).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("use a shorter socket path"));
        assert!(!error.to_string().contains(root.path().to_str().unwrap()));
        assert!(!too_long.parent().unwrap().exists());

        // A rejected path must not delete existing staging state.
        let staging = socket_staging_dir(&too_long);
        std::fs::create_dir_all(&staging).unwrap();
        let sentinel = staging.join("sentinel");
        std::fs::write(&sentinel, b"keep").unwrap();
        let error = bind_unix_listener_private(&too_long, 0o600).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(sentinel).unwrap(), b"keep");

        // Same character count, larger encoded byte length.
        let multibyte = root.path().join("é".repeat(parent_len)).join("s");
        assert!(validate_private_unix_socket_path(&multibyte).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn bind_unix_listener_private_fits_under_long_parent_directory() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::net::UnixStream;

        let root = tempfile::tempdir_in("/tmp").unwrap();
        let root_len = root.path().as_os_str().as_bytes().len();
        let parent = if root_len < 74 {
            let dir = root.path().join("x".repeat(74 - root_len - 1));
            std::fs::create_dir(&dir).unwrap();
            dir
        } else {
            root.path().to_path_buf()
        };
        assert_eq!(parent.as_os_str().as_bytes().len(), 74);

        for socket_name in ["wnd-ctrl.sock", "usage-diagnostics.sock"] {
            let socket = parent.join(socket_name);
            let listener = bind_unix_listener_private(&socket, 0o600).unwrap();
            let client = UnixStream::connect(&socket).unwrap();
            assert!(listener.accept().is_ok());
            drop(client);
            drop(listener);
            std::fs::remove_file(&socket).unwrap();
            assert!(!socket_staging_dir(&socket).exists());
        }
    }

    #[test]
    fn parse_octal_mode_accepts_0600_00600_600_and_0o600() {
        for input in ["0600", "00600", "600", "0o600", " 0600 "] {
            assert_eq!(parse_octal_mode(input), Ok(0o600), "input {input:?}");
        }
        assert_eq!(parse_octal_mode("0700"), Ok(0o700));
        assert_eq!(parse_octal_mode("7777"), Ok(0o7777));
        // Stripping leading zeros must not leave a bare zero empty.
        assert_eq!(parse_octal_mode("0"), Ok(0));
        assert_eq!(parse_octal_mode("00"), Ok(0));
    }

    #[test]
    fn parse_octal_mode_rejects_empty_non_octal_and_overlong() {
        for input in ["", "8", "abc", "0o", "6 00", "-600", "0x600"] {
            let error = parse_octal_mode(input).unwrap_err();
            assert!(
                error.starts_with("expected octal digits"),
                "input {input:?}: {error}"
            );
        }
        // Above 0o7777, and past `u32` before the range check runs.
        for input in ["077777", "0o777777777777"] {
            let error = parse_octal_mode(input).unwrap_err();
            assert!(
                error.starts_with("octal mode out of range"),
                "input {input:?}: {error}"
            );
        }
    }

    #[test]
    fn create_new_private_read_write_writes_reads_back_and_rejects_existing() {
        use std::io::{Read, Seek, SeekFrom, Write};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire.bin");
        let mut file = create_new_private_read_write(&path).unwrap();
        file.write_all(b"checkpoint-bytes").unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"checkpoint-bytes");
        drop(file);

        let err = create_new_private_read_write(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn open_private_truncate_creates_and_truncates_existing_contents() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("progress.bin");
        open_private_truncate(&path)
            .unwrap()
            .write_all(b"longer-initial-content")
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"longer-initial-content");

        let mut reopened = open_private_truncate(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        reopened.write_all(b"short").unwrap();
        drop(reopened);
        assert_eq!(std::fs::read(&path).unwrap(), b"short");
    }

    #[test]
    fn create_dir_private_creates_one_level_and_rejects_existing_or_missing_parent() {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("lease");
        create_dir_private(&child).unwrap();
        assert!(child.is_dir());

        let err = create_dir_private(&child).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let missing_parent = dir.path().join("absent");
        let nested = missing_parent.join("lease");
        let err = create_dir_private(&nested).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!missing_parent.exists());
    }

    #[test]
    fn ensure_private_dir_creates_or_accepts_existing_real_dir_without_creating_parents() {
        let dir = tempfile::tempdir().unwrap();
        let handoff = dir.path().join("handoff");
        ensure_private_dir(&handoff).unwrap();
        assert!(handoff.is_dir());
        ensure_private_dir(&handoff).unwrap();

        let missing_parent = dir.path().join("absent");
        let err = ensure_private_dir(&missing_parent.join("handoff")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!missing_parent.exists());

        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"data").unwrap();
        assert!(ensure_private_dir(&file).is_err());
    }

    #[test]
    fn create_missing_dirs_private_following_symlinks_creates_nested_and_accepts_empty() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a").join("b");
        create_missing_dirs_private_following_symlinks(&nested).unwrap();
        assert!(nested.is_dir());
        create_missing_dirs_private_following_symlinks(&nested).unwrap();
        create_missing_dirs_private_following_symlinks(Path::new("")).unwrap();
    }

    // Same contract on flock and LockFileEx: a second holder (another open
    // file, as another process would have) is refused without waiting, and
    // dropping the owner releases the lease.
    #[cfg(any(unix, windows))]
    #[test]
    fn exclusive_lease_is_busy_until_the_owner_drops() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owner.lock");
        let owner = try_acquire_private_exclusive_file_lease(&path).unwrap();
        let error = try_acquire_private_exclusive_file_lease(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error}");
        drop(owner);
        try_acquire_private_exclusive_file_lease(&path).unwrap();
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write_permissive(path: &Path, contents: &[u8]) {
        std::fs::write(path, contents).unwrap();
        set_mode(path, 0o644);
    }

    fn directory_symlink(root: &Path, name: &str) -> (PathBuf, PathBuf) {
        let target = root.join("target");
        let link = root.join(name);
        std::fs::create_dir(&target).unwrap();
        set_mode(&target, 0o755);
        symlink(&target, &link).unwrap();
        (target, link)
    }

    fn create_fifo(path: &Path, mode: libc::mode_t) {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), mode) }, 0);
    }

    #[track_caller]
    fn private_file_errors(path: &Path, contents: &[u8]) -> [io::Error; 5] {
        [
            write_private(path, contents).unwrap_err(),
            open_private_truncate(path).unwrap_err(),
            open_private_append(path).unwrap_err(),
            ensure_private_file(path).unwrap_err(),
            tighten_existing_private_file(path).unwrap_err(),
        ]
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// Whether `error`, raw or wrapped with its operation, is a no-follow open
    /// refusing a symlink: ELOOP on Linux, Apple platforms and OpenBSD, EMLINK
    /// on FreeBSD, and ENOTDIR from Linux's `O_DIRECTORY | O_NOFOLLOW`.
    fn refused_symlink(error: &io::Error) -> bool {
        [libc::ELOOP, libc::EMLINK, libc::ENOTDIR]
            .iter()
            .any(|code| {
                error.raw_os_error() == Some(*code)
                    || error.to_string().ends_with(&format!("(os error {code})"))
            })
    }

    #[test]
    fn write_private_creates_or_replaces_the_file_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.txt");
        write_private(&path, b"secret").unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");

        // An existing permissive file is tightened and truncated.
        write_permissive(&path, b"a longer, older secret");
        write_private(&path, b"new").unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn open_private_truncate_creates_or_tightens_and_truncates() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("progress.bin");
        drop(open_private_truncate(&path).unwrap());
        assert_eq!(mode_of(&path), 0o600);

        write_permissive(&path, b"a longer, older progress record");
        let mut file = open_private_truncate(&path).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        file.write_all(b"new").unwrap();
        drop(file);
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn open_private_append_creates_or_tightens_and_appends() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        drop(open_private_append(&path).unwrap());
        assert_eq!(mode_of(&path), 0o600);

        write_permissive(&path, b"first\n");
        open_private_append(&path)
            .unwrap()
            .write_all(b"second\n")
            .unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"first\nsecond\n");
    }

    #[test]
    fn open_private_append_traverses_symlinked_parent_and_refuses_final_symlink() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let (target_dir, linked_dir) = directory_symlink(dir.path(), "logs-link");

        // Ancestor symlink in caller-chosen path is traversed; file is 0600.
        let log_through_link = linked_dir.join("wnd.log");
        open_private_append(&log_through_link)
            .unwrap()
            .write_all(b"first\n")
            .unwrap();
        let real_log = target_dir.join("wnd.log");
        assert_eq!(mode_of(&real_log), 0o600);
        assert_eq!(std::fs::read(&real_log).unwrap(), b"first\n");

        // Pre-existing permissive file reached through symlinked parent is
        // tightened and appended without truncating.
        set_mode(&real_log, 0o644);
        open_private_append(&log_through_link)
            .unwrap()
            .write_all(b"second\n")
            .unwrap();
        assert_eq!(mode_of(&real_log), 0o600);
        assert_eq!(std::fs::read(&real_log).unwrap(), b"first\nsecond\n");

        // A final symlink inside that same symlinked parent is still refused.
        let victim = dir.path().join("victim.txt");
        write_permissive(&victim, b"unchanged");
        let final_link = target_dir.join("alias.log");
        symlink(&victim, &final_link).unwrap();
        let err = open_private_append(&linked_dir.join("alias.log")).unwrap_err();
        assert!(refused_symlink(&err), "{err}");
        assert_eq!(mode_of(&victim), 0o644);
        assert_eq!(std::fs::read(&victim).unwrap(), b"unchanged");
    }

    #[test]
    fn private_exclusive_file_lease_creates_or_tightens_the_lock_file_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("runtime.lock");
        drop(try_acquire_private_exclusive_file_lease(&path).unwrap());
        assert_eq!(mode_of(&path), 0o600);

        set_mode(&path, 0o644);
        drop(try_acquire_private_exclusive_file_lease(&path).unwrap());
        assert_eq!(mode_of(&path), 0o600);
    }

    #[test]
    fn private_exclusive_file_lease_refuses_a_non_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("runtime.lock");
        create_fifo(&path, 0o600);
        set_mode(&path, 0o644);

        let error = try_acquire_private_exclusive_file_lease(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("must be a regular file"),
            "{error}"
        );
        assert_eq!(mode_of(&path), 0o644, "the FIFO's mode is untouched");
    }

    #[test]
    fn private_exclusive_file_lease_child_process() {
        let Some(path) = std::env::var_os("FS_PRIVATE_LEASE_CHILD_PATH") else {
            return;
        };
        let expect_blocked = std::env::var_os("FS_PRIVATE_LEASE_EXPECT_BLOCKED").is_some();
        let result = try_acquire_private_exclusive_file_lease(Path::new(&path));
        if std::env::var_os("FS_PRIVATE_LEASE_EXIT_WITHOUT_DROP").is_some() {
            let _lease = result.expect("child should acquire lease before abrupt exit");
            // Simulate process termination without running Rust destructors.
            // The kernel must still close the descriptor and release the lock.
            unsafe { libc::_exit(0) }
        }
        if expect_blocked {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        } else {
            drop(result.expect("child should acquire released lease"));
        }
    }

    #[test]
    fn private_exclusive_file_lease_coordinates_processes() {
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("runtime.lock");
        let first = try_acquire_private_exclusive_file_lease(&path).unwrap();
        let current_exe = std::env::current_exe().unwrap();
        let run_child = |mode: Option<&str>| {
            let mut command = Command::new(&current_exe);
            command
                .arg("--exact")
                .arg("unix_tests::private_exclusive_file_lease_child_process")
                .arg("--nocapture")
                .env("FS_PRIVATE_LEASE_CHILD_PATH", &path);
            if let Some(mode) = mode {
                command.env(mode, "1");
            }
            let output = command.output().expect("run lease child test process");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "lease child process failed:\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            // A child filter that matches nothing exits 0 having checked
            // nothing. The abrupt-exit child never prints its result line.
            assert!(stdout.contains("running 1 test"), "the child must run");
        };

        run_child(Some("FS_PRIVATE_LEASE_EXPECT_BLOCKED"));
        drop(first);
        run_child(None);
        run_child(Some("FS_PRIVATE_LEASE_EXIT_WITHOUT_DROP"));
        drop(try_acquire_private_exclusive_file_lease(&path).unwrap());
    }

    #[test]
    fn create_new_private_creates_owner_only_and_rejects_existing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id");
        drop(create_new_private(&path).unwrap());
        assert_eq!(mode_of(&path), 0o600);
        let err = create_new_private(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn create_new_private_read_write_creates_owner_only_and_rejects_existing_and_symlinks() {
        use std::io::{Read, Seek, SeekFrom, Write};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire");
        let mut file = create_new_private_read_write(&path).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        file.write_all(b"wire-data").unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut read_back = Vec::new();
        file.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back, b"wire-data");
        drop(file);

        let err = create_new_private_read_write(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let target = dir.path().join("target.txt");
        let link = dir.path().join("wire-link");
        write_permissive(&target, b"unchanged");
        symlink(&target, &link).unwrap();
        let err = create_new_private_read_write(&link).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
        assert_eq!(mode_of(&target), 0o644);

        let missing_target = dir.path().join("missing.txt");
        let dangling = dir.path().join("dangling-link");
        symlink(&missing_target, &dangling).unwrap();
        let err = create_new_private_read_write(&dangling).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(!missing_target.exists());
    }

    #[test]
    fn ensure_private_file_tightens_existing_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        write_permissive(&path, b"data");
        ensure_private_file(&path).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"data", "contents untouched");
        let missing = dir.path().join("fresh.sqlite");
        ensure_private_file(&missing).unwrap();
        assert_eq!(mode_of(&missing), 0o600);
    }

    #[test]
    fn tighten_existing_private_file_ignores_missing_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite-wal");
        tighten_existing_private_file(&path).unwrap();
        assert!(!path.exists(), "a missing file stays missing");
        write_permissive(&path, b"wal");
        tighten_existing_private_file(&path).unwrap();
        assert_eq!(mode_of(&path), 0o600);
    }

    #[test]
    fn private_file_helpers_do_not_follow_final_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        let link = dir.path().join("artifact");
        write_permissive(&target, b"unchanged");
        symlink(&target, &link).unwrap();

        for error in private_file_errors(&link, b"replacement") {
            assert!(refused_symlink(&error), "{error}");
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
        assert_eq!(mode_of(&target), 0o644);
    }

    #[test]
    fn ensure_private_db_files_tightens_main_db_and_stale_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("cache.sqlite");
        for suffix in DB_FILE_SUFFIXES {
            let path = db_file(&db, suffix);
            write_permissive(&path, b"x");
        }
        ensure_private_db_files(&db).unwrap();
        for suffix in DB_FILE_SUFFIXES {
            let path = db_file(&db, suffix);
            assert_eq!(mode_of(&path), 0o600, "suffix {suffix:?}");
        }
        // Missing sidecars are fine.
        let fresh = dir.path().join("fresh.sqlite");
        ensure_private_db_files(&fresh).unwrap();
        assert_eq!(mode_of(&fresh), 0o600);
        // The preparer must report a failed main-file creation before it can
        // claim that the database and its sidecars are ready for SQLite.
        let missing_parent = dir.path().join("missing");
        let error = ensure_private_db_files(&missing_parent.join("db.sqlite")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(!missing_parent.exists());
    }

    #[test]
    fn ensure_private_db_files_refuses_symlinks_without_touching_targets() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        write_permissive(&target, b"unchanged");
        for (index, suffix) in DB_FILE_SUFFIXES.into_iter().enumerate() {
            let db = dir.path().join(format!("{index}.sqlite"));
            if !suffix.is_empty() {
                std::fs::write(&db, b"").unwrap();
            }
            symlink(&target, db_file(&db, suffix)).unwrap();
            let error = ensure_private_db_files(&db).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "suffix {suffix:?}"
            );
            assert!(
                error.to_string().contains("must be regular files"),
                "suffix {suffix:?}: {error}"
            );
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
        assert_eq!(mode_of(&target), 0o644);
    }

    /// The chmod must not follow a symlink that replaced a database file after
    /// `lstat` validated it.
    #[test]
    fn db_chmod_after_a_symlink_swap_leaves_the_target_alone() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        write_permissive(&target, b"unchanged");
        let swapped = dir.path().join("db.sqlite-wal");
        symlink(&target, &swapped).unwrap();

        // Apple platforms change the link's own mode; Linux refuses.
        let _ = chmod_private_no_follow(&swapped);
        assert_eq!(mode_of(&target), 0o644);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let c_path = std::ffi::CString::new(swapped.as_os_str().as_bytes()).unwrap();
            assert!(chmod_private_through_o_path(&c_path).is_err());
            assert_eq!(mode_of(&target), 0o644);
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
    }

    const DB_LOCK_PROBE_PATH: &str = "FS_PRIVATE_DB_LOCK_PROBE_PATH";
    const DB_FILE_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

    fn db_file(db: &Path, suffix: &str) -> PathBuf {
        let mut path = db.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    }

    /// Take a nonblocking whole-file POSIX record lock, as SQLite does.
    fn fcntl_lock(file: &std::fs::File, lock_type: libc::c_int) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        // SAFETY: `flock` is plain old data; all-zero is a valid value.
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = lock_type as _;
        lock.l_whence = libc::SEEK_SET as _;
        // SAFETY: the descriptor is open for the call and `lock` is valid.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &lock) } == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Child half of `ensure_private_db_files_keeps_live_posix_locks`: every
    /// database file must still refuse a write lock.
    #[test]
    fn db_lock_probe_child() {
        let Some(db) = std::env::var_os(DB_LOCK_PROBE_PATH) else {
            return;
        };
        for suffix in DB_FILE_SUFFIXES {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(db_file(Path::new(&db), suffix))
                .unwrap();
            let err = fcntl_lock(&file, libc::F_WRLCK as _)
                .expect_err("the parent's read lock must still be held");
            assert!(
                matches!(err.raw_os_error(), Some(libc::EAGAIN | libc::EACCES)),
                "suffix {suffix:?}: {err}"
            );
        }
    }

    /// Closing any descriptor on a file drops every `fcntl` lock the process
    /// holds on it, so preparing a database that has a live connection must
    /// not open and close the database or its sidecars.
    #[test]
    fn ensure_private_db_files_keeps_live_posix_locks() {
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("live.sqlite");
        let held: Vec<std::fs::File> = DB_FILE_SUFFIXES
            .iter()
            .map(|suffix| {
                let path = db_file(&db, suffix);
                std::fs::write(&path, b"x").unwrap();
                // Permissive, so the tightening path runs under the lock.
                set_mode(&path, 0o644);
                let file = OpenOptions::new().read(true).open(&path).unwrap();
                fcntl_lock(&file, libc::F_RDLCK as _).unwrap();
                file
            })
            .collect();

        ensure_private_db_files(&db).unwrap();
        for suffix in DB_FILE_SUFFIXES {
            assert_eq!(mode_of(&db_file(&db, suffix)), 0o600, "suffix {suffix:?}");
        }
        // The old-glibc fallback must be just as lock-safe.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        for suffix in DB_FILE_SUFFIXES {
            let path = db_file(&db, suffix);
            set_mode(&path, 0o644);
            let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            chmod_private_through_o_path(&c_path).unwrap();
            assert_eq!(mode_of(&path), 0o600, "suffix {suffix:?}");
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "unix_tests::db_lock_probe_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(DB_LOCK_PROBE_PATH, &db)
            .output()
            .expect("run lock probe child test process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "preparing a locked database dropped this process's locks:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("1 passed"), "the probe must run");
        drop(held);
    }

    #[test]
    fn create_dir_all_private_creates_0700_and_tightens_only_an_existing_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a").join("b");
        create_dir_all_private(&path).unwrap();
        assert_eq!(mode_of(&path), 0o700);
        assert_eq!(mode_of(&dir.path().join("a")), 0o700);

        let ancestor = dir.path().join("shared");
        let leaf = ancestor.join("private");
        std::fs::create_dir_all(&leaf).unwrap();
        for existing in [&ancestor, &leaf] {
            set_mode(existing, 0o755);
        }
        create_dir_all_private(&leaf).unwrap();
        assert_eq!(mode_of(&leaf), 0o700);
        assert_eq!(mode_of(&ancestor), 0o755);
    }

    #[test]
    fn create_missing_dirs_private_creates_0700_and_preserves_existing_directories() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        set_mode(&shared, 0o755);

        let leaf = shared.join("a").join("b");
        create_missing_dirs_private(&leaf).unwrap();
        assert_eq!(mode_of(&leaf), 0o700);
        assert_eq!(mode_of(&shared.join("a")), 0o700);
        assert_eq!(mode_of(&shared), 0o755);

        create_missing_dirs_private(&shared).unwrap();
        assert_eq!(mode_of(&shared), 0o755);

        let before = mode_of(Path::new("."));
        create_missing_dirs_private(Path::new("")).unwrap();
        assert_eq!(mode_of(Path::new(".")), before);
    }

    #[test]
    fn create_dir_private_creates_0700_and_rejects_existing_symlinks_and_missing_parents() {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("lease");
        create_dir_private(&child).unwrap();
        assert_eq!(mode_of(&child), 0o700);

        let err = create_dir_private(&child).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let (target, link) = directory_symlink(dir.path(), "dir-link");
        let err = create_dir_private(&link).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(mode_of(&target), 0o755);

        let missing_target = dir.path().join("missing-target");
        let dangling = dir.path().join("dangling");
        symlink(&missing_target, &dangling).unwrap();
        let err = create_dir_private(&dangling).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(!missing_target.exists());

        let missing_parent = dir.path().join("absent");
        let err = create_dir_private(&missing_parent.join("child")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!missing_parent.exists());

        for invalid in [
            Path::new("/"),
            Path::new("."),
            Path::new(".."),
            &link.join("."),
            &link.join(".."),
        ] {
            let err = create_dir_private(invalid).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{invalid:?}");
        }
    }

    #[test]
    fn ensure_private_dir_creates_0700_tightens_existing_and_refuses_symlinks_and_non_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let handoff = dir.path().join("handoff");
        ensure_private_dir(&handoff).unwrap();
        assert_eq!(mode_of(&handoff), 0o700);

        // Pre-existing real directory is accepted and tightened to 0700.
        set_mode(&handoff, 0o755);
        ensure_private_dir(&handoff).unwrap();
        assert_eq!(mode_of(&handoff), 0o700);

        // Pre-existing real directory with owner write+search only (0300, no read)
        // is accepted, tightened to 0700, and usable for creating private children
        // on platforms with a no-read directory descriptor fallback.
        #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
        {
            set_mode(&handoff, 0o300);
            ensure_private_dir(&handoff).unwrap();
            assert_eq!(mode_of(&handoff), 0o700);
            let child = handoff.join("lease");
            create_dir_private(&child).unwrap();
            assert_eq!(mode_of(&child), 0o700);

            // No-read directory with group/other bits is also tightened to 0700.
            set_mode(&handoff, 0o355);
            ensure_private_dir(&handoff).unwrap();
            assert_eq!(mode_of(&handoff), 0o700);
        }

        // Final symlink (with or without trailing slash, or trailing `/.`) is refused,
        // even when its target is an unreadable 0300 directory.
        let (target, link) = directory_symlink(dir.path(), "dir-link");
        let err = ensure_private_dir(&link).unwrap_err();
        assert!(refused_symlink(&err), "{err}");
        assert_eq!(mode_of(&target), 0o755);

        set_mode(&target, 0o300);
        let err = ensure_private_dir(&link).unwrap_err();
        assert!(refused_symlink(&err), "{err}");
        assert_eq!(mode_of(&target), 0o300);
        set_mode(&target, 0o755);

        let mut with_slash = link.as_os_str().to_owned();
        with_slash.push("/");
        let err = ensure_private_dir(Path::new(&with_slash)).unwrap_err();
        assert!(refused_symlink(&err), "{err}");
        assert_eq!(mode_of(&target), 0o755);

        let err = ensure_private_dir(&link.join(".")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert_eq!(mode_of(&target), 0o755);

        // Dangling symlink is refused.
        let missing_target = dir.path().join("missing-target");
        let dangling = dir.path().join("dangling");
        symlink(&missing_target, &dangling).unwrap();
        let err = ensure_private_dir(&dangling).unwrap_err();
        assert!(refused_symlink(&err), "{err}");
        assert!(!missing_target.exists());

        // Regular file (including an unreadable 0000 file) and FIFO are refused
        // without modifying modes or blocking.
        let regular = dir.path().join("regular");
        write_permissive(&regular, b"keep");
        let err = ensure_private_dir(&regular).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory, "{err}");
        assert_eq!(mode_of(&regular), 0o644);
        assert_eq!(std::fs::read(&regular).unwrap(), b"keep");

        set_mode(&regular, 0o000);
        let err = ensure_private_dir(&regular).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory, "{err}");
        assert_eq!(mode_of(&regular), 0o000);
        set_mode(&regular, 0o600);

        let fifo = dir.path().join("fifo");
        create_fifo(&fifo, 0o644);
        set_mode(&fifo, 0o644);
        let err = ensure_private_dir(&fifo).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory, "{err}");
        assert_eq!(mode_of(&fifo), 0o644);

        // Missing parent is never created.
        let missing_parent = dir.path().join("absent");
        let err = ensure_private_dir(&missing_parent.join("handoff")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(!missing_parent.exists());

        // Root and current directory modes are never altered.
        for special in [Path::new("/"), Path::new(".")] {
            let before = mode_of(special);
            let err = ensure_private_dir(special).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{special:?}");
            assert_eq!(mode_of(special), before);
        }
    }

    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    #[test]
    fn tighten_existing_unreadable_private_dir_tightens_0300_and_refuses_symlinks_and_non_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let unreadable_dir = dir.path().join("unreadable");
        std::fs::create_dir(&unreadable_dir).unwrap();
        set_mode(&unreadable_dir, 0o300);
        tighten_existing_unreadable_private_dir(&unreadable_dir).unwrap();
        assert_eq!(mode_of(&unreadable_dir), 0o700);

        let (target, link) = directory_symlink(dir.path(), "dir-link");
        set_mode(&target, 0o300);

        let err = tighten_existing_unreadable_private_dir(&link).unwrap_err();
        assert!(refused_symlink(&err), "{err}");
        assert_eq!(mode_of(&target), 0o300);
        set_mode(&target, 0o700);

        let regular = dir.path().join("regular");
        write_permissive(&regular, b"keep");
        set_mode(&regular, 0o000);
        let err = tighten_existing_unreadable_private_dir(&regular).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory, "{err}");
        assert_eq!(mode_of(&regular), 0o000);
        set_mode(&regular, 0o600);

        let fifo = dir.path().join("fifo");
        create_fifo(&fifo, 0o644);
        set_mode(&fifo, 0o644);
        let err = tighten_existing_unreadable_private_dir(&fifo).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotADirectory, "{err}");
        assert_eq!(mode_of(&fifo), 0o644);
    }

    #[test]
    fn create_missing_dirs_private_following_symlinks_traverses_symlinks_at_0700_and_preserves_existing()
     {
        let dir = tempfile::tempdir().unwrap();
        let (target, link) = directory_symlink(dir.path(), "caller-link");

        // Existing directory reached via symlink keeps its mode.
        create_missing_dirs_private_following_symlinks(&link).unwrap();
        assert_eq!(mode_of(&target), 0o755);

        // Missing directories below the symlink are created at 0700 while the
        // existing target directory keeps 0755.
        let nested = link.join("a").join("b");
        create_missing_dirs_private_following_symlinks(&nested).unwrap();
        assert_eq!(mode_of(&target), 0o755);
        assert_eq!(mode_of(&target.join("a")), 0o700);
        assert_eq!(mode_of(&target.join("a").join("b")), 0o700);

        // A regular file in the path fails without modifying it.
        let file = target.join("blocker");
        write_permissive(&file, b"keep");
        assert!(
            create_missing_dirs_private_following_symlinks(&link.join("blocker").join("sub"))
                .is_err()
        );
        assert_eq!(mode_of(&file), 0o644);
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");

        let before = mode_of(Path::new("."));
        create_missing_dirs_private_following_symlinks(Path::new("")).unwrap();
        assert_eq!(mode_of(Path::new(".")), before);
    }

    #[test]
    fn create_dir_all_private_does_not_follow_final_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let (target, link) = directory_symlink(dir.path(), "private");

        let error = create_dir_all_private(&link).unwrap_err();
        assert!(refused_symlink(&error), "{error}");
        assert_eq!(mode_of(&target), 0o755);
    }

    #[test]
    fn create_dir_all_private_rejects_intermediate_symlinks_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let (target, link) = directory_symlink(dir.path(), "link");

        let error = create_dir_all_private(&link.join("child")).unwrap_err();
        assert_untrusted_alias_refusal(&error);
        assert!(!target.join("child").exists());
        assert_eq!(mode_of(&target), 0o755);

        let fifo = dir.path().join("fifo");
        create_fifo(&fifo, 0o644);
        set_mode(&fifo, 0o644);

        let error = create_dir_all_private(&fifo).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory, "{error}");
        assert_eq!(mode_of(&fifo), 0o644);
    }

    #[test]
    fn create_dir_all_private_allows_current_directory_without_changing_mode() {
        let before_mode = mode_of(Path::new("."));
        for path in [Path::new("."), Path::new("./"), Path::new("./.")] {
            create_dir_all_private(path).expect("current directory should be allowed");
            assert_eq!(
                mode_of(Path::new(".")),
                before_mode,
                "current directory mode must be preserved for {path:?}"
            );
        }

        for invalid in [Path::new("/"), Path::new(""), Path::new("./..")] {
            let error = create_dir_all_private(invalid)
                .expect_err("root, empty, and parent traversal paths must stay rejected");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{invalid:?}");
        }
    }

    #[test]
    fn private_file_helpers_reject_fifos_without_hanging_or_tightening() {
        use std::os::unix::fs::OpenOptionsExt;

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("artifact.fifo");
        create_fifo(&fifo, 0o644);
        set_mode(&fifo, 0o644);

        // Hold an open peer descriptor first so even an open that succeeds
        // without ENXIO must still be rejected by the regular-file check.
        let peer = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();

        for error in private_file_errors(&fifo, b"secret") {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
        }
        assert_eq!(mode_of(&fifo), 0o644, "FIFO mode must remain untouched");
        drop(peer);

        // With no peer attached, O_NONBLOCK keeps every helper non-blocking.
        for error in private_file_errors(&fifo, b"secret") {
            assert!(
                error.kind() == io::ErrorKind::InvalidInput
                    || error.raw_os_error() == Some(libc::ENXIO),
                "{error}"
            );
        }
        assert_eq!(mode_of(&fifo), 0o644, "FIFO mode must remain untouched");
    }

    #[test]
    fn prepare_directory_path_preserves_or_enforces_existing_leaf_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared");
        std::fs::create_dir(&path).unwrap();
        set_mode(&path, 0o750);

        let preserved = prepare_directory_path(&path, 0o700, ExistingDirectoryMode::Preserve)
            .expect("preserve existing directory");
        assert!(!preserved.was_created());
        assert_eq!(preserved.mode() & 0o777, 0o750);
        drop(preserved);

        let enforced = prepare_directory_path(&path, 0o700, ExistingDirectoryMode::Enforce)
            .expect("enforce owned directory mode");
        assert_eq!(enforced.mode() & 0o777, 0o700);
        assert_eq!(mode_of(&path), 0o700);
    }

    #[test]
    fn prepare_directory_path_creates_each_component_at_requested_mode() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("first");
        let leaf = parent.join("second");
        let prepared = prepare_directory_path(&leaf, 0o770, ExistingDirectoryMode::Preserve)
            .expect("create descriptor-relative directory path");
        assert!(prepared.was_created());
        assert_eq!(prepared.mode() & 0o777, 0o770);
        assert_eq!(prepared.uid(), unsafe { libc::geteuid() });
        assert_eq!(mode_of(&parent), 0o770);
        assert_eq!(mode_of(&leaf), 0o770);
    }

    #[test]
    fn prepare_directory_path_reports_a_refused_directory_creation() {
        if effectively_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let parent = std::fs::canonicalize(dir.path()).unwrap().join("read-only");
        std::fs::create_dir(&parent).unwrap();
        set_mode(&parent, 0o500);
        let child = parent.join("child");
        let result = prepare_directory_path(&child, 0o700, ExistingDirectoryMode::Preserve);
        set_mode(&parent, 0o700);
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            error.to_string().contains("create directory component"),
            "{error}"
        );
        assert!(!child.exists());
    }

    #[test]
    fn prepare_directory_path_rejects_parent_traversal_and_out_of_range_modes() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base");
        std::fs::create_dir(&base).unwrap();

        // The descriptor walk would climb out through `..`, and Apple's
        // full-path anchor open would resolve it.
        let error = prepare_directory_path(
            &base.join("..").join("escaped"),
            0o700,
            ExistingDirectoryMode::Enforce,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("parent traversal"), "{error}");
        assert!(!dir.path().join("escaped").exists());

        let error =
            prepare_directory_path(&base.join("child"), 0o10000, ExistingDirectoryMode::Enforce)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("out of range"), "{error}");
        assert!(!base.join("child").exists());
    }

    #[test]
    fn prepare_directory_path_refuses_to_enforce_a_mode_on_root_or_cwd() {
        for path in [Path::new("/"), Path::new(".")] {
            // The directory's own mode, so a broken guard changes nothing.
            let mode = mode_of(path);
            let error =
                prepare_directory_path(path, mode, ExistingDirectoryMode::Enforce).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{path:?}");
            assert!(
                error.to_string().contains("refusing to change"),
                "{path:?}: {error}"
            );
            let preserved = prepare_directory_path(path, mode, ExistingDirectoryMode::Preserve)
                .expect("preserving opens it");
            assert!(!preserved.was_created());
        }
    }

    #[test]
    fn prepare_directory_path_rejects_symlinks_in_any_component() {
        let dir = tempfile::tempdir().unwrap();
        let (target, link) = directory_symlink(dir.path(), "link");

        // Alias verification refuses a symlinked prefix the user owns before
        // the walk runs; the walk's no-follow open refuses a symlinked leaf.
        let error =
            prepare_directory_path(&link.join("child"), 0o700, ExistingDirectoryMode::Enforce)
                .unwrap_err();
        assert_untrusted_alias_refusal(&error);
        assert!(!target.join("child").exists());
        assert_eq!(mode_of(&target), 0o755);
        let error =
            prepare_directory_path(&link, 0o700, ExistingDirectoryMode::Enforce).unwrap_err();
        assert!(refused_symlink(&error), "{error}");
        assert_eq!(mode_of(&target), 0o755);
    }

    /// Alias verification refuses the test's `link` symlink for its owner.
    /// Run as root the link is trusted-owned and only its parent chain can
    /// refuse it.
    fn assert_untrusted_alias_refusal(error: &io::Error) {
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        let message = error.to_string();
        if effectively_root() {
            assert!(
                message.starts_with("refusing untrusted directory alias at "),
                "{message}"
            );
        } else {
            assert!(
                message.ends_with("/link: symlink is not trusted-owned"),
                "{message}"
            );
        }
    }

    #[test]
    fn inspect_directory_path_checks_without_creating_or_changing() {
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        set_mode(&existing, 0o777);
        let inspected = inspect_directory_path(&existing)
            .expect("inspect existing directory")
            .expect("existing directory is reported");
        assert!(!inspected.was_created());
        assert_eq!(inspected.mode() & 0o777, 0o777);
        assert_eq!(mode_of(&existing), 0o777);

        let missing = existing.join("first").join("second");
        assert!(inspect_directory_path(&missing).unwrap().is_none());
        assert!(!existing.join("first").exists());

        let link = dir.path().join("link");
        symlink(&existing, &link).unwrap();
        assert_untrusted_alias_refusal(&inspect_directory_path(&link.join("child")).unwrap_err());
        let error = inspect_directory_path(&link).unwrap_err();
        assert!(refused_symlink(&error), "{error}");
        assert!(!existing.join("child").exists());
    }

    fn walk_anchor(root: &Path, components: &[&str]) -> io::Result<(usize, PathBuf)> {
        walk_anchor_probing(root, components).0
    }

    /// The anchor lookup plus every prefix it probed, in order.
    fn walk_anchor_probing(
        root: &Path,
        components: &[&str],
    ) -> (io::Result<(usize, PathBuf)>, Vec<PathBuf>) {
        use std::os::unix::fs::OpenOptionsExt;

        let owned: Vec<std::ffi::OsString> =
            components.iter().map(std::ffi::OsString::from).collect();
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let mut probed = Vec::new();
        let anchor = open_walk_anchor(root, &owned, |prefix| {
            probed.push(prefix.to_owned());
            options.open(prefix)
        })
        .map(|(depth, _directory, path)| (depth, path));
        (anchor, probed)
    }

    fn effectively_root() -> bool {
        (unsafe { libc::geteuid() }) == 0
    }

    #[test]
    fn open_walk_anchor_descends_past_a_traverse_only_ancestor() {
        if effectively_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("blocked");
        let inner = blocked.join("inner");
        std::fs::create_dir_all(inner.join("leaf")).unwrap();
        // Traversal without read, as Android grants on `/data`.
        set_mode(&blocked, 0o111);

        let anchor = walk_anchor(dir.path(), &["blocked", "inner", "leaf"]);

        set_mode(&blocked, 0o700);
        assert_eq!(
            anchor.expect("anchor below the traverse-only ancestor"),
            (2, inner)
        );
    }

    #[test]
    fn open_walk_anchor_discards_candidates_above_a_blocked_ancestor() {
        if effectively_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("readable").join("blocked");
        let inner = blocked.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        set_mode(&blocked, 0o111);

        let anchor = walk_anchor(dir.path(), &["readable", "blocked", "inner"]);

        set_mode(&blocked, 0o700);
        assert_eq!(
            anchor.expect("anchor below the blocked ancestor"),
            (3, inner)
        );
    }

    #[cfg(target_os = "openbsd")]
    #[test]
    fn unveil_directory_walk() {
        use std::ffi::CString;

        use std::process::Command;

        let Some(root) = std::env::var_os("FS_PRIVATE_UNVEIL_ROOT") else {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("allowed");
            let outside = dir.path().join("outside");
            std::fs::create_dir(&root).unwrap();
            std::fs::create_dir(&outside).unwrap();
            symlink(&outside, root.join("escape")).unwrap();
            // An alias above the unveiled root: hidden itself, but a deeper
            // probe resolves through it to the unveiled directory.
            symlink(dir.path(), dir.path().join("alias")).unwrap();
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "unix_tests::unveil_directory_walk",
                    "--nocapture",
                ])
                .env("FS_PRIVATE_UNVEIL_ROOT", &root)
                .status()
                .unwrap();
            assert!(status.success(), "unveiled directory creation failed");
            // A child filter that matches nothing exits 0 having checked nothing.
            assert!(
                root.join("new/leaf").is_dir(),
                "the unveiled child must run"
            );
            assert!(!outside.join("leaf").exists());
            assert!(!root.join("aliased").exists());
            return;
        };
        let root = Path::new(&root);
        let croot = CString::new(root.as_os_str().as_bytes()).unwrap();
        unsafe {
            assert_eq!(libc::unveil(croot.as_ptr(), c"rwc".as_ptr()), 0);
            assert_eq!(libc::unveil(std::ptr::null(), std::ptr::null()), 0);
        }
        assert_eq!(
            std::fs::File::open("/").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let leaf = root.join("new/leaf");
        prepare_directory_path(&leaf, 0o700, ExistingDirectoryMode::Enforce).unwrap();
        assert_eq!(mode_of(&leaf), 0o700);
        write_private(&leaf.join("secret"), b"private").unwrap();
        assert_eq!(std::fs::read(leaf.join("secret")).unwrap(), b"private");
        assert!(
            prepare_directory_path(
                &root.join("escape/leaf"),
                0o700,
                ExistingDirectoryMode::Enforce,
            )
            .is_err()
        );
        let aliased = root.parent().unwrap().join("alias/allowed/aliased");
        assert!(prepare_directory_path(&aliased, 0o700, ExistingDirectoryMode::Enforce).is_err());
    }

    #[test]
    fn open_walk_anchor_keeps_the_root_when_no_ancestor_is_blocked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("first").join("second")).unwrap();
        assert_eq!(
            walk_anchor(dir.path(), &["first", "second"]).expect("anchor at the root"),
            (0, dir.path().to_owned())
        );
    }

    #[test]
    fn open_walk_anchor_stops_at_the_first_missing_component() {
        let dir = tempfile::tempdir().unwrap();
        let (anchor, probed) = walk_anchor_probing(dir.path(), &["missing", "deeper"]);
        assert_eq!(
            anchor.expect("anchor at the root"),
            (0, dir.path().to_owned())
        );
        assert_eq!(
            probed,
            vec![dir.path().to_owned(), dir.path().join("missing")]
        );
    }

    #[test]
    fn open_walk_anchor_reports_no_anchor_when_nothing_opens() {
        let components: Vec<std::ffi::OsString> =
            ["a", "b"].iter().map(std::ffi::OsString::from).collect();
        let error = open_walk_anchor(Path::new("/"), &components, |_| {
            Err::<(), _>(io::Error::from(io::ErrorKind::PermissionDenied))
        })
        .map(|(depth, _directory, path)| (depth, path))
        .expect_err("no openable prefix");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn open_walk_anchor_rejects_a_symlinked_prefix_component() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(outside.join("leaf")).unwrap();
        let inside = dir.path().join("inside");
        std::fs::create_dir(&inside).unwrap();
        symlink(&outside, inside.join("link")).unwrap();

        let (anchor, probed) = walk_anchor_probing(dir.path(), &["inside", "link", "leaf"]);

        let error = anchor.expect_err("symlinked prefix component");
        assert_ne!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_ne!(error.kind(), io::ErrorKind::NotFound);
        // Probing must stop at the symlink: the next prefix would have resolved
        // through it and anchored under `outside`.
        assert_eq!(
            probed,
            vec![dir.path().to_owned(), inside.clone(), inside.join("link")]
        );
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
    }

    #[test]
    fn open_walk_anchor_rejects_a_symlink_below_a_denied_ancestor() {
        if effectively_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(outside.join("leaf")).unwrap();
        let blocked = dir.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        symlink(&outside, blocked.join("link")).unwrap();
        // Traversal without read, as Android grants on `/data`.
        set_mode(&blocked, 0o111);

        let (anchor, probed) = walk_anchor_probing(dir.path(), &["blocked", "link", "leaf"]);

        set_mode(&blocked, 0o700);
        let error = anchor.expect_err("symlink below a denied ancestor");
        // The denial is forgiven, the symlink below it is not.
        assert_ne!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            probed,
            vec![dir.path().to_owned(), blocked.clone(), blocked.join("link")]
        );
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
    }

    /// Trusted ids for the Android app-namespace shape: superuser plus the
    /// platform uid that owns `/data`.
    const PLATFORM_TRUSTED_IDS: &[u32] = &[0, 1000];
    const ALIASED_PATH: &str = "/data/user/0/pkg/files/Marmot";
    const CANONICAL_PATH: &str = "/data/data/pkg/files/Marmot";

    fn directory_facts(uid: u32, gid: u32, mode: u32) -> PathFacts {
        PathFacts {
            kind: PathKind::Directory,
            uid,
            gid,
            mode,
        }
    }

    fn symlink_facts(target: &str, uid: u32) -> PathFacts {
        PathFacts {
            kind: PathKind::Symlink(PathBuf::from(target)),
            uid,
            gid: uid,
            mode: 0o777,
        }
    }

    /// The Android app mount namespace: `/data/user/0` is a root-owned symlink
    /// to `/data/data`, both on root-owned tmpfs, below a platform-owned
    /// `/data`. Host tests cannot create root-owned fixtures, so alias
    /// verification reads facts supplied by the caller.
    fn android_namespace() -> Vec<(&'static str, PathFacts)> {
        vec![
            ("/", directory_facts(0, 0, 0o755)),
            ("/data", directory_facts(1000, 1000, 0o771)),
            ("/data/user", directory_facts(0, 0, 0o751)),
            ("/data/user/0", symlink_facts("/data/data", 0)),
            ("/data/data", directory_facts(0, 0, 0o751)),
            ("/data/data/pkg", directory_facts(10491, 10491, 0o700)),
            ("/data/data/pkg/files", directory_facts(10491, 10491, 0o771)),
        ]
    }

    fn replacing(path: &str, facts: PathFacts) -> Vec<(&'static str, PathFacts)> {
        let mut tree = android_namespace();
        let (_, entry) = tree
            .iter_mut()
            .find(|(candidate, _)| *candidate == path)
            .expect("known Android path");
        *entry = facts;
        tree
    }

    fn inspector(
        tree: Vec<(&'static str, PathFacts)>,
    ) -> impl FnMut(&Path) -> io::Result<PathFacts> {
        move |path| {
            tree.iter()
                .find(|(candidate, _)| Path::new(candidate) == path)
                .map(|(_, facts)| facts.clone())
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }

    fn resolve_aliases(
        path: &str,
        tree: Vec<(&'static str, PathFacts)>,
    ) -> io::Result<Option<PathBuf>> {
        resolve_platform_directory_aliases(Path::new(path), PLATFORM_TRUSTED_IDS, inspector(tree))
    }

    /// Several checks refuse an alias with PermissionDenied; match the one
    /// that should have.
    fn assert_alias_refused(error: &io::Error, path: &str, reason: &str) {
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(
            error.to_string(),
            format!("refusing untrusted directory alias at {path}: {reason}")
        );
    }

    #[test]
    fn trusted_path_ids_admit_the_platform_uid_only_where_it_is_one() {
        // Uid 1000 owns `/data` on Android but is an ordinary human user on a
        // desktop, where trusting it would be a hole.
        assert!(TRUSTED_PATH_IDS.contains(&0));
        assert_eq!(
            TRUSTED_PATH_IDS.contains(&1000),
            cfg!(target_os = "android")
        );
    }

    #[test]
    fn resolve_platform_directory_aliases_rewrites_a_trusted_platform_alias() {
        assert_eq!(
            resolve_aliases(ALIASED_PATH, android_namespace()).expect("trusted alias resolves"),
            Some(PathBuf::from(CANONICAL_PATH))
        );
    }

    #[test]
    fn resolve_platform_directory_aliases_rejects_an_untrusted_alias_owner() {
        let tree = replacing("/data/user/0", symlink_facts("/data/data", 10491));
        let error = resolve_aliases(ALIASED_PATH, tree).expect_err("app-owned alias");
        assert_alias_refused(&error, "/data/user/0", "symlink is not trusted-owned");
    }

    #[test]
    fn resolve_platform_directory_aliases_rejects_an_untrusted_group_writable_ancestor() {
        let tree = replacing("/data", directory_facts(0, 2000, 0o775));
        let error = resolve_aliases(ALIASED_PATH, tree).expect_err("group-writable ancestor");
        assert_alias_refused(&error, "/data", "component is not trusted-owned");
    }

    #[test]
    fn resolve_platform_directory_aliases_rejects_a_world_writable_ancestor() {
        let tree = replacing("/data", directory_facts(0, 0, 0o777));
        let error = resolve_aliases(ALIASED_PATH, tree).expect_err("world-writable ancestor");
        assert_alias_refused(&error, "/data", "component is not trusted-owned");
    }

    #[test]
    fn resolve_platform_directory_aliases_rejects_an_untrusted_alias_target() {
        let tree = replacing("/data/data", directory_facts(10491, 10491, 0o700));
        let error = resolve_aliases(ALIASED_PATH, tree).expect_err("app-owned alias target");
        assert_alias_refused(&error, "/data/data", "component is not trusted-owned");
    }

    #[test]
    fn resolve_platform_directory_aliases_trusts_only_the_ids_it_is_given() {
        // The Android shape needs the platform uid that owns `/data`; the
        // superuser alone must not be enough to accept it.
        let error = resolve_platform_directory_aliases(
            Path::new(ALIASED_PATH),
            &[0],
            inspector(android_namespace()),
        )
        .expect_err("platform-owned ancestor outside the trusted ids");
        assert_alias_refused(&error, "/data", "component is not trusted-owned");
    }

    #[test]
    fn resolve_platform_directory_aliases_rejects_a_target_that_is_not_a_plain_directory_path() {
        // A symlink in the target chain: verifying its own facts would vouch
        // for nothing it points to. Its mode passes the ownership checks, so
        // only the directory check can refuse it.
        let symlinked_target = PathFacts {
            kind: PathKind::Symlink(PathBuf::from("/elsewhere")),
            uid: 0,
            gid: 0,
            mode: 0o755,
        };
        let tree = replacing("/data/data", symlinked_target);
        let error = resolve_aliases(ALIASED_PATH, tree).expect_err("symlinked alias target");
        assert_alias_refused(&error, "/data/data", "component is not a directory");

        let tree = replacing("/data/user/0", symlink_facts("../data", 0));
        let error = resolve_aliases(ALIASED_PATH, tree).expect_err("`..` in the alias target");
        assert_alias_refused(&error, "/data/user/0", "target is not a plain path");
    }

    #[test]
    fn resolve_platform_directory_aliases_leaves_an_alias_free_path_alone() {
        assert_eq!(
            resolve_aliases(CANONICAL_PATH, android_namespace()).expect("no alias to resolve"),
            None
        );
    }

    #[test]
    fn resolve_platform_directory_aliases_leaves_a_leaf_alias_to_the_walk() {
        // The leaf is the artifact itself: only `O_NOFOLLOW` decides it.
        assert_eq!(
            resolve_aliases("/data/user/0", android_namespace()).expect("leaf left alone"),
            None
        );
    }

    #[test]
    fn resolve_platform_directory_aliases_keeps_components_below_a_missing_one() {
        let mut tree = android_namespace();
        tree.retain(|(path, _)| *path != "/data/data/pkg");
        assert_eq!(
            resolve_aliases(ALIASED_PATH, tree).expect("alias above a missing component"),
            Some(PathBuf::from(CANONICAL_PATH))
        );
    }

    #[test]
    fn resolve_platform_directory_aliases_reports_a_regular_file_in_the_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = std::fs::canonicalize(dir.path()).unwrap().join("file");
        std::fs::write(&prefix, b"unchanged").unwrap();
        let error = resolve_platform_directory_aliases(
            &prefix.join("child").join("leaf"),
            TRUSTED_PATH_IDS,
            inspect_path,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
        assert!(
            error
                .to_string()
                .contains("inspect directory path component"),
            "{error}"
        );
        assert_eq!(std::fs::read(&prefix).unwrap(), b"unchanged");
    }

    #[test]
    fn resolve_platform_directory_aliases_rejects_a_real_untrusted_symlinked_prefix() {
        if effectively_root() || (cfg!(target_os = "android") && unsafe { libc::geteuid() } == 1000)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let (_, link) = directory_symlink(&base, "link");

        let error =
            resolve_platform_directory_aliases(&link.join("leaf"), TRUSTED_PATH_IDS, inspect_path)
                .expect_err("test-user-owned symlinked prefix");
        assert_alias_refused(
            &error,
            &link.to_string_lossy(),
            "symlink is not trusted-owned",
        );
    }

    #[test]
    fn resolve_platform_directory_aliases_resolves_a_real_platform_alias() {
        // macOS ships the one trusted-alias shape whose root ownership a host
        // test cannot fabricate: `/var -> private/var`.
        let Ok(metadata) = std::fs::symlink_metadata("/var") else {
            return;
        };
        if !metadata.file_type().is_symlink() {
            return;
        }
        assert_eq!(
            resolve_platform_directory_aliases(
                Path::new("/var/folders/leaf"),
                TRUSTED_PATH_IDS,
                inspect_path,
            )
            .expect("root-owned platform alias resolves"),
            Some(PathBuf::from("/private/var/folders/leaf"))
        );
    }

    #[test]
    fn prepared_directory_lease_is_private_nonblocking_and_descriptor_relative() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("marmot");
        let prepared = prepare_directory_path(&root, 0o700, ExistingDirectoryMode::Enforce)
            .expect("prepare fresh root");
        let name = std::ffi::OsStr::new(".runtime.lock");
        let moved = dir.path().join("moved");
        std::fs::rename(&root, &moved).unwrap();

        let first = prepared
            .try_acquire_private_exclusive_file_lease(name)
            .expect("acquire initial lease");
        assert_eq!(mode_of(&moved), 0o700);
        assert_eq!(mode_of(&moved.join(name)), 0o600);
        assert!(!root.try_exists().unwrap());

        std::fs::create_dir(&root).unwrap();
        let blocked = prepared
            .try_acquire_private_exclusive_file_lease(name)
            .expect_err("second owner must not block");
        assert_eq!(blocked.kind(), io::ErrorKind::WouldBlock);

        drop(first);
        drop(
            prepared
                .try_acquire_private_exclusive_file_lease(name)
                .expect("released lease can be reacquired"),
        );
        assert!(!root.join(name).try_exists().unwrap());
    }

    #[test]
    fn prepared_directory_lease_rejects_invalid_names_and_symlink_targets() {
        let dir = tempfile::tempdir().unwrap();
        let prepared = prepare_directory_path(
            dir.path(),
            PRIVATE_DIR_MODE,
            ExistingDirectoryMode::Preserve,
        )
        .expect("prepare root");

        for name in [
            "",
            ".",
            "..",
            "child/lock",
            "/etc/passwd",
            "../escape",
            "lock\0name",
        ] {
            let error = prepared
                .try_acquire_private_exclusive_file_lease(std::ffi::OsStr::new(name))
                .expect_err("invalid lease name must be rejected");
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidInput,
                "name {name:?} must be rejected by name validation"
            );
        }

        let target = dir.path().join("target");
        let link = dir.path().join("lease-link");
        write_permissive(&target, b"unchanged");
        symlink(&target, &link).unwrap();

        let error = prepared
            .try_acquire_private_exclusive_file_lease(std::ffi::OsStr::new("lease-link"))
            .unwrap_err();
        assert!(refused_symlink(&error), "{error}");
        assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
        assert_eq!(mode_of(&target), 0o644);
    }

    #[test]
    fn verify_unix_socket_inode_accepts_the_bound_link_until_it_is_unlinked() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("test.sock");
        let bound = bind_unix_listener_private_tracked(&socket, 0o600).unwrap();
        let identity = bound.link_identity();
        verify_unix_socket_inode(&socket, identity).expect("the bound link is intact");
        std::fs::remove_file(&socket).unwrap();
        let err = verify_unix_socket_inode(&socket, identity).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn verify_unix_socket_inode_fails_when_path_names_a_different_socket() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.sock");
        let second = dir.path().join("second.sock");
        let first_bound = bind_unix_listener_private_tracked(&first, 0o600).unwrap();
        let first_identity = first_bound.link_identity();
        drop(first_bound);
        drop(bind_unix_listener_private(&second, 0o600).unwrap());
        std::fs::rename(&second, &first).unwrap();
        let err = verify_unix_socket_inode(&first, first_identity).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn bind_unix_listener_private_applies_the_mode_and_leaves_no_staging() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("test.sock");
        // Not 0600: callers may bind at a configured mode.
        let listener = bind_unix_listener_private(&socket, 0o660).unwrap();
        assert_eq!(mode_of(&socket), 0o660);
        assert!(
            !socket_staging_dir(&socket).exists(),
            "staging dir should be cleaned up"
        );
        // The listener must still accept connections at the final path.
        let client = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        let (_server, _addr) = listener.accept().unwrap();
        drop(client);
    }

    #[test]
    fn bind_unix_listener_private_errors_addr_in_use_when_target_exists() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("test.sock");
        std::fs::write(&socket, b"existing").unwrap();
        let err = bind_unix_listener_private(&socket, 0o600).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(std::fs::read(&socket).unwrap(), b"existing");
        assert!(!socket_staging_dir(&socket).exists());
    }

    #[test]
    fn bind_unix_listener_private_recovers_from_stale_staging_dir() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("test.sock");
        let staging = socket_staging_dir(&socket);
        std::fs::create_dir(&staging).unwrap();
        std::fs::write(staging.join("leftover"), b"x").unwrap();
        drop(bind_unix_listener_private(&socket, 0o600).unwrap());
        assert_eq!(mode_of(&socket), 0o600);
        assert!(!staging.exists());
    }

    #[test]
    fn concurrent_binds_in_same_parent_use_distinct_staging_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.sock");
        let second = dir.path().join("second.sock");
        assert_ne!(socket_staging_dir(&first), socket_staging_dir(&second));
        let first_listener = bind_unix_listener_private(&first, 0o600).unwrap();
        let second_listener = bind_unix_listener_private(&second, 0o600).unwrap();
        assert_eq!(mode_of(&first), 0o600);
        assert_eq!(mode_of(&second), 0o600);
        drop((first_listener, second_listener));
    }

    #[test]
    fn open_existing_regular_nofollow_rejects_symlinks_directories_and_fifos() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("regular");
        std::fs::write(&regular, b"ok").unwrap();
        let mut opened = open_existing_regular_nofollow(&regular, OpenOptions::new().read(true))
            .expect("regular file opens");
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut opened, &mut bytes).unwrap();
        assert_eq!(bytes, b"ok");

        let link = dir.path().join("link");
        symlink(&regular, &link).unwrap();
        let err = open_existing_regular_nofollow(&link, OpenOptions::new().read(true)).unwrap_err();
        assert!(refused_symlink(&err), "{err}");

        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        let err =
            open_existing_regular_nofollow(&subdir, OpenOptions::new().read(true)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");

        let fifo = dir.path().join("fifo");
        create_fifo(&fifo, 0o600);
        let err = open_existing_regular_nofollow(&fifo, OpenOptions::new().read(true)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }

    #[test]
    fn concurrent_same_pid_binds_for_same_socket_serialize_cleanly() {
        use std::sync::{Arc, Barrier};

        // Keep the root short on macOS where the default temp dir eats most of sun_path.
        let dir = tempfile::tempdir_in(std::fs::canonicalize("/tmp").unwrap()).unwrap();
        let socket = Arc::new(dir.path().join("shared.sock"));
        let threads = 8;
        let barrier = Arc::new(Barrier::new(threads));

        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let socket = Arc::clone(&socket);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    bind_unix_listener_private(&socket, 0o600)
                })
            })
            .collect();

        let mut winners = Vec::new();
        let mut addr_in_use = 0usize;
        for handle in handles {
            match handle.join().unwrap() {
                Ok(listener) => winners.push(listener),
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => addr_in_use += 1,
                Err(error) => panic!("unexpected concurrent bind error: {error}"),
            }
        }

        assert_eq!(winners.len(), 1, "exactly one concurrent bind must win");
        assert_eq!(addr_in_use, threads - 1);
        assert_eq!(mode_of(&socket), 0o600);
        let client = std::os::unix::net::UnixStream::connect(&*socket).unwrap();
        let (_server, _addr) = winners[0].accept().unwrap();
        drop(client);
        assert!(!socket_staging_dir(&socket).exists());
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("shared.sock")]);
    }
}

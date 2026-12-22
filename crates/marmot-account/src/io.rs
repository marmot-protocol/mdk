//! Filesystem JSON read/write helpers and account-label validation.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{AccountHomeError, AccountHomeResult};

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Bound on re-reads of a secret file that keeps being replaced mid-read.
const SECRET_READ_ATTEMPTS: usize = 8;

/// Upper bound on a local `secret.json` file's byte length.
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Fixed chunk size used when overwriting secret files with zeros in place.
static ZERO_SCRUB_CHUNK: [u8; 64 * 1024] = [0u8; 64 * 1024];

pub(crate) fn read_json<T: for<'de> Deserialize<'de>>(
    path: impl AsRef<Path>,
) -> AccountHomeResult<T> {
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Read an owner-only record that builds before mdk#2569 wrote at the process
/// umask, tightening it to 0600 first. A record that cannot be tightened
/// fails the read.
pub(crate) fn read_private_json<T: for<'de> Deserialize<'de>>(
    path: impl AsRef<Path>,
) -> AccountHomeResult<T> {
    let bytes = read_tightened_private_file(path.as_ref(), || {})?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Open `path` once without following symlinks, then tighten and read that
/// handle, so a replacement after the open can neither skip the tightening
/// nor redirect the read. An owner-only file is left alone, which keeps
/// steady-state reads free of inode metadata writes. `after_open` lets tests
/// replace the file inside that window.
fn read_tightened_private_file(path: &Path, after_open: impl FnOnce()) -> io::Result<Vec<u8>> {
    read_private_file_bounded(path, u64::MAX, after_open)
}

pub(crate) fn read_private_json_bounded<T: for<'de> Deserialize<'de>>(
    path: &Path,
    max_bytes: u64,
) -> AccountHomeResult<T> {
    let bytes = read_private_file_bounded(path, max_bytes, || {})?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn read_private_file_bounded(
    path: &Path,
    max_bytes: u64,
    after_open: impl FnOnce(),
) -> io::Result<Vec<u8>> {
    let file = fs_private::open_existing_regular_nofollow(path, OpenOptions::new().read(true))?;
    after_open();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private record exceeds size limit",
        ));
    }
    Ok(bytes)
}

pub(crate) fn read_secret_json<T: for<'de> Deserialize<'de>>(
    path: impl AsRef<Path>,
) -> AccountHomeResult<T> {
    let bytes = read_linked_secret(path.as_ref(), || {})?;
    Ok(serde_json::from_slice(bytes.as_slice())?)
}

pub(crate) fn read_secret_text(path: &Path) -> io::Result<Zeroizing<String>> {
    let bytes = read_linked_secret(path, || {})?;
    let text = std::str::from_utf8(bytes.as_slice())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Read key material that a concurrent [`FileMode::Secret`] replacement or
/// [`remove_file_then_scrub`] may race.
///
/// Both zero the old file after detaching it from the live path, so a reader
/// that opened it first can read zeros. A read counts only if its handle still
/// refers to the live path once the read finished, which puts it before that
/// scrub. A removal whose unlink fails zeroes the linked file in place; that
/// read fails to parse instead of yielding a key. `after_open` lets tests
/// replace the file inside that window.
fn read_linked_secret(path: &Path, mut after_open: impl FnMut()) -> io::Result<Zeroizing<Vec<u8>>> {
    for _ in 0..SECRET_READ_ATTEMPTS {
        let mut file =
            fs_private::open_existing_regular_nofollow(path, OpenOptions::new().read(true))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if file.metadata()?.permissions().mode() & 0o7177 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "secret file permissions are too permissive; restrict mode to 0600",
                ));
            }
        }
        after_open();
        let limit =
            usize::try_from(MAX_SECRET_FILE_BYTES).expect("MAX_SECRET_FILE_BYTES fits in usize");
        let mut bytes = Zeroizing::new(vec![0u8; limit + 1]);
        let mut len = 0usize;
        while len < bytes.len() {
            match file.read(&mut bytes[len..]) {
                Ok(0) => break,
                Ok(read) => len += read,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        if len > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "secret file exceeds size limit",
            ));
        }
        bytes.truncate(len);
        if still_linked(&file, path)? {
            return Ok(bytes);
        }
    }
    Err(io::Error::other(
        "secret file was replaced during every read",
    ))
}

#[cfg(unix)]
fn still_linked(file: &File, _path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;

    Ok(file.metadata()?.nlink() > 0)
}

/// On Windows, check both that the handle itself is still linked and not
/// delete-pending AND that `path` still names the same file identity. Moving
/// an old secret aside leaves `number_of_links == 1` if removing the moved
/// name fails or has not completed yet, so a moved-aside file must never count
/// as the live secret.
#[cfg(windows)]
fn still_linked(file: &File, path: &Path) -> io::Result<bool> {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;

    const FILE_STANDARD_INFO_CLASS: i32 = 1;

    #[repr(C)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[repr(C)]
    struct FileStandardInfo {
        allocation_size: i64,
        end_of_file: i64,
        number_of_links: u32,
        delete_pending: u8,
        directory: u8,
    }

    unsafe extern "system" {
        fn GetFileInformationByHandle(
            file: *mut c_void,
            file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFileInformationByHandleEx(
            file: *mut c_void,
            file_information_class: i32,
            file_information: *mut c_void,
            buffer_size: u32,
        ) -> i32;
    }

    fn query_identity(handle: &File) -> io::Result<(ByHandleFileInformation, FileStandardInfo)> {
        // SAFETY: Both structs are plain old data; zero-initialization is valid
        // and `handle` stays open for both calls.
        let mut info: ByHandleFileInformation = unsafe { zeroed() };
        if unsafe { GetFileInformationByHandle(handle.as_raw_handle().cast(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut standard: FileStandardInfo = unsafe { zeroed() };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle.as_raw_handle().cast(),
                FILE_STANDARD_INFO_CLASS,
                (&mut standard as *mut FileStandardInfo).cast(),
                size_of::<FileStandardInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((info, standard))
    }

    let (opened_info, opened_standard) = query_identity(file)?;
    if opened_info.number_of_links == 0 || opened_standard.delete_pending != 0 {
        return Ok(false);
    }

    let current =
        match fs_private::open_existing_regular_nofollow(path, OpenOptions::new().read(true)) {
            Ok(current) => current,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                return Ok(false);
            }
            Err(err) => return Err(err),
        };
    let (current_info, current_standard) = query_identity(&current)?;
    Ok(
        opened_info.volume_serial_number == current_info.volume_serial_number
            && opened_info.file_index_high == current_info.file_index_high
            && opened_info.file_index_low == current_info.file_index_low
            && current_info.number_of_links > 0
            && current_standard.delete_pending == 0,
    )
}

/// Without a portable link count or handle-identity check, other platforms
/// accept every read.
#[cfg(not(any(unix, windows)))]
fn still_linked(_file: &File, _path: &Path) -> io::Result<bool> {
    Ok(true)
}

pub(crate) fn write_private_json<T: Serialize>(
    path: impl AsRef<Path>,
    value: &T,
) -> AccountHomeResult<()> {
    publish_private_json(path.as_ref(), value, &mut false)
}

pub(crate) fn publish_private_json<T: Serialize>(
    path: &Path,
    value: &T,
    published: &mut bool,
) -> AccountHomeResult<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    write_file_atomically(path, &bytes, FileMode::Private, published, |_| {})
}

pub(crate) fn write_private_bytes(path: impl AsRef<Path>, bytes: &[u8]) -> AccountHomeResult<()> {
    write_file_atomically(path.as_ref(), bytes, FileMode::Private, &mut false, |_| {})
}

/// Key material only: read it back with [`read_secret_json`].
pub(crate) fn write_secret_json<T: Serialize>(
    path: impl AsRef<Path>,
    value: &T,
) -> AccountHomeResult<()> {
    let bytes = Zeroizing::new(serde_json::to_vec_pretty(value)?);
    write_file_atomically(
        path.as_ref(),
        bytes.as_slice(),
        FileMode::Secret,
        &mut false,
        |_| {},
    )
}

/// Every mode publishes by renaming a synced owner-only temp file over the
/// target, so on Unix a reader sees the complete previous file or the complete
/// new one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FileMode {
    /// Owner-only. The replaced inode is left intact for readers that still
    /// hold it open.
    Private,
    /// Owner-only key material. Failed temp files and the replaced inode are
    /// zeroed, so readers must reject reads of an unlinked inode.
    Secret,
}

/// `after_temp_write` sees the temp file once it holds `bytes`, so tests can
/// keep it open through a failed write's cleanup.
fn write_file_atomically(
    path: &Path,
    bytes: &[u8],
    mode: FileMode,
    published: &mut bool,
    after_temp_write: impl FnOnce(&Path),
) -> AccountHomeResult<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    if let Some(parent) = parent {
        fs_private::create_dir_all_private(parent)?;
    }
    let parent = parent.unwrap_or_else(|| Path::new("."));

    let (mut file, temp_path) = create_temp_file(parent, path)?;
    let result = (|| -> AccountHomeResult<()> {
        file.write_all(bytes)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mut permissions = file.metadata()?.permissions();
            permissions.set_mode(0o600);
            file.set_permissions(permissions)?;
        }

        file.sync_all()?;
        drop(file);
        after_temp_write(&temp_path);

        let mut replaced_secret_file = if mode == FileMode::Secret {
            match open_file_for_zero_overwrite(path) {
                Ok(file) => Some(file),
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => return Err(err.into()),
            }
        } else {
            None
        };
        replace_file(&temp_path, path)?;
        *published = true;
        // The handle still refers to the replaced inode after the atomic rename,
        // so scrub it without creating a window where the live secret path is
        // zeroed if replacement fails. Best-effort, matching secret deletion.
        if let Some(file) = &mut replaced_secret_file {
            let _ = overwrite_open_file_with_zeros(file);
        }
        sync_directory(parent)?;
        Ok(())
    })();

    if result.is_err() {
        if mode == FileMode::Secret {
            let _ = overwrite_file_with_zeros(&temp_path);
        }
        let _ = fs::remove_file(&temp_path);
    }

    result
}

/// Unlink `path`, then zero the removed inode through a handle opened first.
///
/// Readers therefore see the complete file or no file, never a zeroed one
/// that is still linked. If the unlink fails, the file is zeroed in place
/// anyway: a failed removal still destroys the key material and surfaces the
/// error. The scrub is best-effort, and symlinks and hard-linked files are
/// unlinked unscrubbed.
pub(crate) fn remove_file_then_scrub(path: &Path) -> io::Result<()> {
    let mut removed_file = match open_file_for_zero_overwrite(path) {
        Ok(file) => Some(file),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => None,
    };
    let removed = fs::remove_file(path);
    if let Some(file) = &mut removed_file {
        let _ = overwrite_open_file_with_zeros(file);
    }
    match removed {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

/// Best-effort in-place zero overwrite used before unlinking files that may
/// contain plaintext key material and that no reader opens, such as a failed
/// write's temp file. Live paths go through [`remove_file_then_scrub`].
pub(crate) fn overwrite_file_with_zeros(path: &Path) -> io::Result<()> {
    let mut file = open_file_for_zero_overwrite(path)?;
    overwrite_open_file_with_zeros(&mut file)
}

fn open_file_for_zero_overwrite(path: &Path) -> io::Result<File> {
    let file =
        fs_private::open_existing_regular_nofollow(path, fs::OpenOptions::new().write(true))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if file.metadata()?.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "secret scrub target must have exactly one hard link",
            ));
        }
    }
    Ok(file)
}

fn overwrite_open_file_with_zeros(file: &mut File) -> io::Result<()> {
    let mut remaining = file.metadata()?.len();
    if remaining == 0 {
        return Ok(());
    }
    file.seek(SeekFrom::Start(0))?;
    while remaining > 0 {
        let chunk = usize::try_from(remaining)
            .unwrap_or(ZERO_SCRUB_CHUNK.len())
            .min(ZERO_SCRUB_CHUNK.len());
        file.write_all(&ZERO_SCRUB_CHUNK[..chunk])?;
        remaining -= chunk as u64;
    }
    file.sync_all()?;
    Ok(())
}

fn create_temp_file(parent: &Path, path: &Path) -> AccountHomeResult<(File, PathBuf)> {
    let file_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "atomic write target must name a file",
        )
    })?;

    for _ in 0..32 {
        let attempt = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut temp_name = OsString::from(".");
        temp_name.push(file_name);
        temp_name.push(format!(".tmp.{}.{}", std::process::id(), attempt));
        let temp_path = parent.join(temp_name);

        match fs_private::create_new_private(&temp_path) {
            Ok(file) => return Ok((file, temp_path)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique atomic write temp file",
    )
    .into())
}

/// Windows: the caller may still hold the old file open (the secret scrub
/// handle). Deleting it and renaming onto its name then only works with
/// POSIX delete semantics (NTFS on Windows 10 1903 and later); elsewhere the
/// name stays delete-pending and the rename is denied. Moving the old file
/// aside keeps open handles attached to the old file. A failed install attempts
/// to restore the old name. Unlike Unix replacement, readers can observe a
/// missing live path between the two renames.
#[cfg(windows)]
fn replace_file(temp_path: &Path, path: &Path) -> io::Result<()> {
    let mut aside = OsString::from(".");
    aside.push(path.file_name().unwrap_or_default());
    aside.push(format!(
        ".old.{}.{}",
        std::process::id(),
        TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let aside = path.with_file_name(aside);
    match fs::rename(path, &aside) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return fs::rename(temp_path, path),
        Err(err) => return Err(err),
    }
    if let Err(err) = fs::rename(temp_path, path) {
        let _ = fs::rename(&aside, path);
        return Err(err);
    }
    // The new file is live; the caller scrubs the old bytes through its open
    // handle, and the name goes once that handle closes. Best-effort, like
    // the rest of secret deletion: failing here must not fail the write.
    let _ = fs::remove_file(&aside);
    Ok(())
}

#[cfg(not(windows))]
fn replace_file(temp_path: &Path, path: &Path) -> io::Result<()> {
    fs::rename(temp_path, path)
}

#[cfg(unix)]
pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(not(unix))]
pub(crate) fn sync_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

fn is_windows_reserved_name(label: &str) -> bool {
    let stem = label
        .split('.')
        .next()
        .unwrap_or(label)
        .trim_end_matches(' ');
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

fn is_non_portable_account_label(label: &str) -> bool {
    label.ends_with('.')
        || label.ends_with(' ')
        || label.starts_with(' ')
        || label.contains(['<', '>', '"', '|', '?', '*'])
        || is_windows_reserved_name(label)
}

/// Path-safety validation for existing on-disk account labels and directory
/// lookups. Always rejects path traversal, separators, colons, and control
/// characters so `accounts/<label>` can never escape the accounts root; on
/// Windows also rejects Windows-reserved device names and forbidden filename
/// characters. Existing Unix labels that predate stricter portable creation
/// rules remain readable, updatable, and removable on upgrade.
pub(crate) fn validate_existing_account_label(label: &str) -> AccountHomeResult<()> {
    let mut components = Path::new(label).components();
    let is_single_normal_component =
        matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none();

    if !is_single_normal_component
        || label.contains('/')
        || label.contains('\\')
        || label.contains(':')
        || label.chars().any(char::is_control)
    {
        return Err(AccountHomeError::InvalidAccountLabel(label.to_owned()));
    }

    #[cfg(windows)]
    if is_non_portable_account_label(label) {
        return Err(AccountHomeError::InvalidAccountLabel(label.to_owned()));
    }

    Ok(())
}

/// Strict portable validation for newly created or imported account labels.
/// Enforces single-component path safety plus cross-platform rejection of
/// Windows-reserved device names, leading/trailing spaces, trailing dots, and
/// Windows-forbidden filename characters.
pub(crate) fn validate_account_label(label: &str) -> AccountHomeResult<()> {
    validate_existing_account_label(label)?;
    // The local-file secret store keeps synthetic credentials under these
    // names in `accounts/`; an account with one of them would share, and on
    // removal delete, every account's credentials of that kind. Compare
    // without case: macOS and Windows volumes usually ignore it.
    let reserved = [
        crate::home::EXTERNAL_DATABASE_CREDENTIAL_PREFIX,
        crate::home::NIP46_CREDENTIAL_PREFIX,
        crate::home::NIP46_ALTERNATE_PREFIX,
        crate::home::ACCOUNT_PQ_IDENTITY_CREDENTIAL_PREFIX,
    ];
    if reserved
        .iter()
        .any(|prefix| prefix.trim_end_matches('/').eq_ignore_ascii_case(label))
    {
        return Err(AccountHomeError::InvalidAccountLabel(label.to_owned()));
    }
    #[cfg(not(windows))]
    if is_non_portable_account_label(label) {
        return Err(AccountHomeError::InvalidAccountLabel(label.to_owned()));
    }
    Ok(())
}

#[cfg(all(test, any(unix, windows)))]
mod secret_read_checks {
    use super::*;

    pub(super) fn replacement() {
        let root = tempfile::tempdir().unwrap();
        let secret_path = root.path().join("account").join("secret.json");
        write_secret_json(&secret_path, &serde_json::json!({ "secret": "old-key" })).unwrap();
        let mut opens = 0;

        let bytes = read_linked_secret(&secret_path, || {
            opens += 1;
            if opens == 1 {
                let mut old_file = File::open(&secret_path).unwrap();
                write_secret_json(&secret_path, &serde_json::json!({ "secret": "new-key" }))
                    .unwrap();
                let mut scrubbed = Vec::new();
                old_file.read_to_end(&mut scrubbed).unwrap();
                #[cfg(windows)]
                assert!(!scrubbed.is_empty());
                assert!(scrubbed.iter().all(|byte| *byte == 0));
            }
        })
        .unwrap();

        assert_eq!(opens, 2);
        assert_new_key(bytes.as_slice());
    }

    pub(super) fn assert_new_key(bytes: &[u8]) {
        let secret: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(secret["secret"], "new-key");
    }

    pub(super) fn removal() {
        let root = tempfile::tempdir().unwrap();
        let secret_path = root.path().join("account").join("secret.json");
        write_secret_json(&secret_path, &serde_json::json!({ "secret": "old-key" })).unwrap();

        let err = read_linked_secret(&secret_path, || {
            remove_file_then_scrub(&secret_path).unwrap();
        })
        .unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    pub(super) fn exhausted() {
        let root = tempfile::tempdir().unwrap();
        let secret_path = root.path().join("account").join("secret.json");
        write_secret_json(&secret_path, &serde_json::json!({ "secret": 0 })).unwrap();
        let mut replacements = 0;

        let err = read_linked_secret(&secret_path, || {
            replacements += 1;
            write_secret_json(&secret_path, &serde_json::json!({ "secret": replacements }))
                .unwrap();
        })
        .unwrap_err();

        assert_eq!(replacements, SECRET_READ_ATTEMPTS);
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }
}

#[cfg(all(test, unix))]
#[expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn secret_write_creates_account_directory_owner_only() {
        let root = tempfile::tempdir().unwrap();
        let account_dir = root.path().join("accounts").join("alice");
        let secret_path = account_dir.join("secret.json");

        write_secret_json(&secret_path, &serde_json::json!({ "secret": "test" })).unwrap();

        assert_eq!(mode(&account_dir), 0o700);
        assert_eq!(mode(&secret_path), 0o600);
    }

    /// A directory at the secret's path fails the write after the temp file
    /// holds the secret; a handle kept on that temp file then reads only zeros.
    #[test]
    fn failed_secret_atomic_write_scrubs_temp_before_unlink() {
        let root = tempfile::tempdir().unwrap();
        let secret_path = root.path().join("account").join("secret.json");
        fs::create_dir_all(&secret_path).unwrap();
        let secret = br#"{"secret":"key"}"#;
        let mut temp = None;

        let err = write_file_atomically(
            &secret_path,
            secret,
            FileMode::Secret,
            &mut false,
            |temp_path| {
                temp = Some((temp_path.to_path_buf(), File::open(temp_path).unwrap()));
            },
        )
        .unwrap_err();

        assert!(
            matches!(&err, AccountHomeError::Io(err) if err.kind() == io::ErrorKind::IsADirectory),
            "{err:?}"
        );
        let (temp_path, mut temp_file) = temp.unwrap();
        assert!(!temp_path.exists());
        let mut unlinked_bytes = Vec::new();
        temp_file.read_to_end(&mut unlinked_bytes).unwrap();
        assert_eq!(unlinked_bytes, vec![0; secret.len()]);
    }

    #[test]
    fn replacing_secret_scrubs_the_replaced_inode() {
        let root = tempfile::tempdir().unwrap();
        let secret_path = root.path().join("account").join("secret.json");
        write_secret_json(&secret_path, &serde_json::json!({ "secret": "old-key" })).unwrap();
        let mut old_inode = File::open(&secret_path).unwrap();
        let old_len = old_inode.metadata().unwrap().len();
        assert!(old_len > 0);

        write_secret_json(&secret_path, &serde_json::json!({ "secret": "new-key" })).unwrap();

        let mut replaced_bytes = Vec::new();
        old_inode.read_to_end(&mut replaced_bytes).unwrap();
        assert_eq!(replaced_bytes.len() as u64, old_len);
        assert!(replaced_bytes.iter().all(|byte| *byte == 0));
        assert!(
            fs::read_to_string(&secret_path)
                .unwrap()
                .contains("new-key")
        );
    }

    /// A reader that opened a private file just before its replacement still
    /// reads the whole previous version, so it never parses zeros.
    #[test]
    fn private_replacement_leaves_open_readers_the_previous_file() {
        let root = tempfile::tempdir().unwrap();
        let json_path = root.path().join("account").join("journal.json");
        let bytes_path = root.path().join("account").join("checkpoint.json");
        write_private_json(&json_path, &serde_json::json!({ "phase": "old" })).unwrap();
        write_private_bytes(&bytes_path, br#"{"revision":1}"#).unwrap();
        let mut json_reader = File::open(&json_path).unwrap();
        let mut bytes_reader = File::open(&bytes_path).unwrap();

        write_private_json(&json_path, &serde_json::json!({ "phase": "new" })).unwrap();
        write_private_bytes(&bytes_path, br#"{"revision":2}"#).unwrap();

        let mut previous = Vec::new();
        json_reader.read_to_end(&mut previous).unwrap();
        let previous: serde_json::Value = serde_json::from_slice(&previous).unwrap();
        assert_eq!(previous["phase"], "old");
        let mut previous = Vec::new();
        bytes_reader.read_to_end(&mut previous).unwrap();
        assert_eq!(previous, br#"{"revision":1}"#);
        assert_eq!(
            read_json::<serde_json::Value>(&json_path).unwrap()["phase"],
            "new"
        );
        assert_eq!(fs::read(&bytes_path).unwrap(), br#"{"revision":2}"#);
        for path in [&json_path, &bytes_path] {
            assert_eq!(mode(path), 0o600);
        }
    }

    /// A symlink swapped in after the no-follow open is neither followed nor
    /// tightened; the inode the open reached is.
    #[test]
    fn private_record_read_tightens_and_reads_the_inode_it_opened() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("account").join("account.json");
        let opened = root.path().join("opened.json");
        let elsewhere = root.path().join("elsewhere.json");
        write_private_json(&path, &serde_json::json!({ "label": "opened" })).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::hard_link(&path, &opened).unwrap();
        fs::write(&elsewhere, br#"{"label":"elsewhere"}"#).unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o644)).unwrap();

        let bytes = read_tightened_private_file(&path, || {
            fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        })
        .unwrap();

        let record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(record["label"], "opened");
        assert_eq!(mode(&opened), 0o600);
        assert_eq!(mode(&elsewhere), 0o644);
    }

    #[test]
    fn private_record_read_rejects_a_directory_without_tightening_it() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("account.json");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();

        let error = read_private_json::<serde_json::Value>(&path).unwrap_err();

        assert!(
            matches!(error, AccountHomeError::Io(error) if error.kind() == io::ErrorKind::InvalidInput)
        );
        assert_eq!(mode(&path), 0o755);
    }

    #[test]
    fn private_record_read_rejects_a_fifo_without_blocking() {
        use std::os::unix::ffi::OsStrExt;
        use std::sync::mpsc;
        use std::time::Duration;

        let root = tempfile::tempdir().unwrap();
        let regular = root.path().join("regular.json");
        write_private_json(&regular, &serde_json::json!({ "ok": true })).unwrap();
        let read_back: serde_json::Value = read_private_json(&regular).unwrap();
        assert_eq!(read_back["ok"], true);

        let fifo = root.path().join("account.json");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let (tx, rx) = mpsc::channel();
        let fifo_for_thread = fifo.clone();
        let handle = std::thread::spawn(move || {
            let result = read_private_json::<serde_json::Value>(&fifo_for_thread);
            let _ = tx.send(result);
        });

        let error = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("reading a FIFO private record must not block")
            .unwrap_err();
        handle.join().unwrap();
        assert!(
            matches!(error, AccountHomeError::Io(ref err) if err.kind() == io::ErrorKind::InvalidInput),
            "expected InvalidInput on FIFO private record, got {error:?}"
        );
    }

    #[test]
    fn secret_read_retries_past_a_replacement_that_scrubbed_its_inode() {
        secret_read_checks::replacement();
    }

    #[test]
    fn secret_read_reports_a_removal_instead_of_its_scrubbed_bytes() {
        secret_read_checks::removal();
    }

    #[test]
    fn secret_read_gives_up_rather_than_return_a_scrubbed_inode() {
        secret_read_checks::exhausted();
    }

    #[test]
    fn removing_a_secret_scrubs_the_removed_inode() {
        let root = tempfile::tempdir().unwrap();
        let secret_path = root.path().join("account").join("secret.json");
        write_secret_json(&secret_path, &serde_json::json!({ "secret": "old-key" })).unwrap();
        let mut reader = File::open(&secret_path).unwrap();

        remove_file_then_scrub(&secret_path).unwrap();

        assert!(!secret_path.exists());
        assert_eq!(reader.metadata().unwrap().nlink(), 0);
        let mut scrubbed = Vec::new();
        reader.read_to_end(&mut scrubbed).unwrap();
        assert!(!scrubbed.is_empty());
        assert!(scrubbed.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn read_linked_secret_rejects_symlinks_permissive_modes_oversized_and_fifos() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target.json");
        write_secret_json(&target, &serde_json::json!({ "secret": "ok" })).unwrap();

        // 1. Symlink must be refused without following.
        let link = root.path().join("link.json");
        symlink(&target, &link).unwrap();
        assert!(
            read_linked_secret(&link, || {}).is_err(),
            "symlink must be refused"
        );

        // 2. Permissive mode (0644) must be refused.
        let permissive = root.path().join("permissive.json");
        write_secret_json(&permissive, &serde_json::json!({ "secret": "ok" })).unwrap();
        fs::set_permissions(&permissive, fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_linked_secret(&permissive, || {}).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");

        // 3. Oversized file (> 64 KiB) must be refused.
        let oversized = root.path().join("oversized.json");
        fs_private::write_private(&oversized, &vec![b'a'; 64 * 1024 + 1]).unwrap();
        let err = read_linked_secret(&oversized, || {}).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");

        // 4. FIFO must be refused without hanging.
        let fifo = root.path().join("secret.fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let err = read_linked_secret(&fifo, || {}).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }

    #[test]
    fn overwrite_open_file_with_zeros_scrubs_multi_chunk_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("large-secret.bin");
        let len = 2 * 64 * 1024 + 123;
        fs_private::write_private(&path, &vec![0x5a; len]).unwrap();

        overwrite_file_with_zeros(&path).unwrap();

        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len(), len);
        assert!(bytes.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn read_linked_secret_bounds_capacity_and_rejects_growth_past_the_limit() {
        let root = tempfile::tempdir().unwrap();
        let limit = 64 * 1024;
        let expected_capacity = limit + 1;

        let small = root.path().join("small.json");
        write_secret_json(&small, &serde_json::json!({ "secret": "short" })).unwrap();
        let small_bytes = read_linked_secret(&small, || {}).unwrap();
        assert_eq!(small_bytes.as_slice(), fs::read(&small).unwrap());
        assert_eq!(small_bytes.capacity(), expected_capacity);

        let exact_limit = root.path().join("exact-limit.json");
        let payload = vec![b'x'; limit];
        fs_private::write_private(&exact_limit, &payload).unwrap();
        let limit_bytes = read_linked_secret(&exact_limit, || {}).unwrap();
        assert_eq!(limit_bytes.as_slice(), payload.as_slice());
        assert_eq!(limit_bytes.capacity(), expected_capacity);

        let err = read_linked_secret(&exact_limit, || {
            OpenOptions::new()
                .append(true)
                .open(&exact_limit)
                .unwrap()
                .write_all(b"!")
                .unwrap();
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "secret file exceeds size limit");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn secret_replace_scrubs_old_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("secret.json");
        let old = serde_json::json!({ "secret": "old-key" });
        let new = serde_json::json!({ "secret": "new-key" });
        write_secret_json(&path, &old).unwrap();
        let mut reader = File::open(&path).unwrap();
        let old_len = reader.metadata().unwrap().len() as usize;

        write_secret_json(&path, &new).unwrap();

        assert_eq!(read_secret_json::<serde_json::Value>(&path).unwrap(), new);
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, vec![0; old_len]);
    }

    #[test]
    fn failed_replace_restores_target() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("secret.json");
        fs_private::write_private(&path, b"old-key").unwrap();
        let reader = File::open(&path).unwrap();

        let error = replace_file(&root.path().join("missing.tmp"), &path).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&path).unwrap(), b"old-key");
        drop(reader);
    }

    #[test]
    fn secret_read_retries_past_a_replacement_that_scrubbed_its_handle() {
        secret_read_checks::replacement();
    }

    #[test]
    fn secret_read_rejects_a_still_named_moved_aside_file() {
        let root = tempfile::tempdir().unwrap();
        let secret_path = root.path().join("account").join("secret.json");
        let aside_path = root.path().join("account").join(".secret.json.aside");
        write_secret_json(&secret_path, &serde_json::json!({ "secret": "old-key" })).unwrap();
        let mut opens = 0;

        let bytes = read_linked_secret(&secret_path, || {
            opens += 1;
            if opens == 1 {
                // Move the old file aside without deleting its moved name,
                // install a fresh secret at the live path, and scrub the aside
                // copy: still_linked must reject the moved-aside handle.
                fs::rename(&secret_path, &aside_path).unwrap();
                write_secret_json(&secret_path, &serde_json::json!({ "secret": "new-key" }))
                    .unwrap();
                overwrite_file_with_zeros(&aside_path).unwrap();
            }
        })
        .unwrap();

        assert_eq!(opens, 2);
        assert!(aside_path.exists());
        secret_read_checks::assert_new_key(bytes.as_slice());
    }

    #[test]
    fn secret_read_reports_a_removal_instead_of_its_scrubbed_bytes() {
        secret_read_checks::removal();
    }

    #[test]
    fn secret_read_gives_up_rather_than_return_a_scrubbed_handle() {
        secret_read_checks::exhausted();
    }
}

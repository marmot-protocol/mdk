use std::io;
use std::path::Path;

/// Byte counts from one filesystem query. Counts saturate at `u64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpace {
    /// Bytes available to the caller, excluding reserved blocks.
    pub available: u64,
    /// Volume capacity. Windows limits this to the caller's quota.
    pub total: u64,
}

/// Query the volume holding an existing file or directory.
#[cfg(unix)]
pub fn disk_space(path: &Path) -> io::Result<DiskSpace> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut stats = std::mem::MaybeUninit::uninit();
    loop {
        // SAFETY: The path is NUL-terminated and the output buffer is writable.
        if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } == 0 {
            // SAFETY: statvfs initialized the buffer on success.
            return Ok(from_statvfs(unsafe { stats.assume_init() }));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(unix)]
fn from_statvfs(stats: libc::statvfs) -> DiskSpace {
    fn bytes(blocks: impl Into<u64>, size: impl Into<u64>) -> u64 {
        blocks.into().saturating_mul(size.into())
    }
    DiskSpace {
        available: bytes(stats.f_bavail, stats.f_frsize),
        total: bytes(stats.f_blocks, stats.f_frsize),
    }
}

/// Query the volume holding an existing file or directory.
#[cfg(windows)]
pub fn disk_space(path: &Path) -> io::Result<DiskSpace> {
    use std::os::windows::ffi::OsStrExt;

    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            available: *mut u64,
            total: *mut u64,
            volume_free: *mut u64,
        ) -> i32;
    }

    // Resolve links before taking a file's parent. The target can be on another volume.
    let mut directory = path.canonicalize()?;
    if !directory.metadata()?.is_dir() {
        directory.pop();
    }
    // GetDiskFreeSpaceExW requires a trailing backslash on UNC shares.
    const SEPARATOR: u16 = std::path::MAIN_SEPARATOR as u16;
    let mut wide: Vec<_> = directory.as_os_str().encode_wide().collect();
    if !wide.ends_with(&[SEPARATOR]) {
        wide.push(SEPARATOR);
    }
    wide.push(0);
    let mut available = 0;
    let mut total = 0;
    // SAFETY: The directory is NUL-terminated. Both outputs are writable and
    // the optional volume-wide free count is unused because it ignores quotas.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            &mut total,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(DiskSpace { available, total })
}

#[cfg(not(any(unix, windows)))]
pub fn disk_space(_: &Path) -> io::Result<DiskSpace> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;

    #[test]
    fn disk_space_requires_an_existing_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data");
        assert_eq!(
            disk_space(&file).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        crate::write_private(&file, b"test").unwrap();
        let space = disk_space(&file).unwrap();
        assert_eq!(space.total, disk_space(dir.path()).unwrap().total);
        assert!(space.available <= space.total);
        let invalid = dir.path().join(".\0missing");
        assert_eq!(
            disk_space(&invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn disk_space_preserves_unix_path_bytes() {
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(std::ffi::OsStr::from_bytes(b"dir-\xff"));
        crate::create_dir_all_private(&path).unwrap();
        let space = disk_space(&path).unwrap();
        assert_eq!(space.total, disk_space(dir.path()).unwrap().total);
    }

    #[cfg(unix)]
    #[test]
    fn disk_space_excludes_reserved_blocks_and_saturates_byte_counts() {
        // SAFETY: All statvfs fields are integers or padding.
        let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
        stats.f_bsize = 4096;
        stats.f_frsize = 512;
        stats.f_blocks = 10;
        stats.f_bfree = 4;
        stats.f_bavail = 0;
        let space = from_statvfs(stats);
        assert_eq!(space.available, 0);
        assert_eq!(space.total, 5120);
        stats.f_bavail = 3;
        assert_eq!(from_statvfs(stats).available, 1536);
        #[cfg(target_pointer_width = "64")]
        {
            stats.f_frsize = libc::c_ulong::MAX;
            let space = from_statvfs(stats);
            assert_eq!(space.available, u64::MAX);
            assert_eq!(space.total, u64::MAX);
        }
    }
}

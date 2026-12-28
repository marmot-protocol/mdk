//! Typestate file replacement and explicit-durability renames.
//!
//! Replacing a file safely takes four steps: create an owner-only staging
//! file, write its bytes, sync and close it, rename it over the destination,
//! and sync the parent directory. The types hold that order:
//!
//! ```
//! use std::io::Write as _;
//! use fs_private::replace::StagedFile;
//!
//! # let dir = tempfile::tempdir().unwrap();
//! let target = dir.path().join("state.json");
//! let mut staged = StagedFile::create_unique(&target)?;
//! staged.write_all(b"{\"ok\":true}")?;
//! staged.sync()?.rename(&target)?.sync_dir()?;
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! A staged file that was not synced cannot be renamed:
//!
//! ```compile_fail
//! use std::path::Path;
//! use fs_private::replace::StagedFile;
//!
//! fn unsynced(tmp: &Path, target: &Path) -> std::io::Result<()> {
//!     let staged = StagedFile::create_new(tmp)?;
//!     staged.rename(target)?.sync_dir()
//! }
//! ```
//!
//! Syncing consumes the writer and closes the descriptor, so nothing can write
//! through it after the sync:
//!
//! ```compile_fail
//! use std::io::Write as _;
//! use std::path::Path;
//! use fs_private::replace::StagedFile;
//!
//! fn write_after_sync(tmp: &Path) -> std::io::Result<()> {
//!     let mut staged = StagedFile::create_new(tmp)?;
//!     let _synced = staged.sync()?;
//!     staged.write_all(b"late")
//! }
//! ```
//!
//! Neither [`SyncedFile`] nor [`Renamed`] can be forged outside this module,
//! and [`StagedFile`] does not expose a mutable file handle that could swap
//! its descriptor before syncing:
//!
//! ```compile_fail
//! use std::path::Path;
//! use fs_private::replace::StagedFile;
//!
//! fn swap_descriptor(tmp: &Path, other: std::fs::File) -> std::io::Result<()> {
//!     let mut staged = StagedFile::create_new(tmp)?;
//!     let _ = std::mem::replace(staged.file_mut(), other);
//!     Ok(())
//! }
//! ```
//!
//! ```compile_fail
//! use std::path::PathBuf;
//! use fs_private::replace::SyncedFile;
//!
//! fn forged(path: PathBuf) -> SyncedFile {
//!     SyncedFile { path }
//! }
//! ```
//!
//! ```compile_fail
//! use std::path::PathBuf;
//! use fs_private::replace::Renamed;
//!
//! fn forged(destination: PathBuf) -> Renamed {
//!     Renamed { destination }
//! }
//! ```
//!
//! ## What this does not prove
//!
//! - It does not prevent another handle or process from modifying the staging
//!   path between [`StagedFile::sync`] and [`SyncedFile::rename`].
//! - It does not check file contents or clean up a staging file on error:
//!   callers that hold secret bytes may need to zero the staging file before
//!   unlinking it, so error cleanup remains the caller's responsibility.
//! - [`rename_existing`], [`rename_unsynced`], and [`Renamed::dir_unsynced`]
//!   are explicit opt-outs for callers that move an already-durable entry or
//!   deliberately skip a sync step; they make the choice visible at the call
//!   site rather than forbidding it.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static UNIQUE_STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Filename prefix used by [`StagedFile::create_unique`] for a given target
/// filename and process id.
///
/// Parent supervisors that reap a killed worker can match leftover staging
/// files against this prefix instead of duplicating the naming convention.
pub fn unique_staging_prefix(target_name: &OsStr, pid: u32) -> OsString {
    let mut prefix = OsString::from(".");
    prefix.push(target_name);
    prefix.push(format!(".tmp.{pid}."));
    prefix
}

/// An owner-only staging file whose bytes have not been synced yet.
#[derive(Debug)]
pub struct StagedFile {
    file: File,
    path: PathBuf,
}

impl StagedFile {
    /// Create a new 0600 staging file at `path`, failing if an entry already
    /// exists there.
    pub fn create_new(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let file = crate::create_new_private(&path)?;
        Ok(Self { file, path })
    }

    /// Open or create a 0600 staging file at `path` and truncate it.
    ///
    /// Use this for a fixed temporary filename that an interrupted earlier run
    /// may have left behind.
    pub fn open_truncate(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let file = crate::open_private_truncate(&path)?;
        Ok(Self { file, path })
    }

    /// Create a fresh, uniquely named 0600 staging file beside `target`.
    pub fn create_unique(target: &Path) -> io::Result<Self> {
        let file_name = target.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "staged replacement target must name a file",
            )
        })?;
        let parent = parent_dir_or_dot(target);
        let prefix = unique_staging_prefix(file_name, std::process::id());
        for _ in 0..32 {
            let attempt = UNIQUE_STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut temp_name = prefix.clone();
            temp_name.push(attempt.to_string());
            let path = parent.join(temp_name);
            match crate::create_new_private(&path) {
                Ok(file) => return Ok(Self { file, path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate unique staging file",
        ))
    }

    /// Path of the staging file on disk.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Belt-and-braces tightening of the staging file's permissions to 0600 on
    /// Unix. No-op on non-Unix platforms.
    pub fn ensure_private_mode(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mut permissions = self.file.metadata()?.permissions();
            permissions.set_mode(crate::PRIVATE_FILE_MODE);
            self.file.set_permissions(permissions)?;
        }
        Ok(())
    }

    /// Sync the staging file's contents to disk and close its descriptor.
    ///
    /// Closing before returning ensures no more bytes can be written through
    /// this handle and lets Windows rename the file without sharing conflicts.
    pub fn sync(self) -> io::Result<SyncedFile> {
        self.file.sync_all()?;
        drop(self.file);
        Ok(SyncedFile { path: self.path })
    }
}

impl Write for StagedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Proof that a staging file was synced and closed and is ready to be renamed
/// into place.
#[derive(Debug)]
#[must_use = "rename the synced file into place or remove the temporary file"]
pub struct SyncedFile {
    path: PathBuf,
}

impl SyncedFile {
    /// Path of the synced staging file on disk.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically rename the synced staging file onto `destination`.
    pub fn rename(self, destination: &Path) -> io::Result<Renamed> {
        fs::rename(&self.path, destination)?;
        Ok(Renamed {
            destination: destination.to_path_buf(),
        })
    }
}

/// Proof that a rename succeeded; its parent directory has not been synced yet.
#[derive(Debug)]
#[must_use = "call sync_dir() for crash durability or dir_unsynced() to opt out"]
pub struct Renamed {
    destination: PathBuf,
}

impl Renamed {
    /// Sync the parent directory of the destination so the rename itself
    /// survives a crash. No-op on platforms without directory `fsync`.
    pub fn sync_dir(self) -> io::Result<()> {
        sync_parent_dir(&self.destination)
    }

    /// Opt out of syncing the parent directory.
    ///
    /// A crash may lose the rename or leave the old directory entry in place,
    /// so use this only for non-durable artifacts or when a later step syncs
    /// the directory.
    pub fn dir_unsynced(self) {}
}

/// Move an already-existing file or directory (not a freshly written staging
/// file) from `from` to `to`.
///
/// The returned [`Renamed`] still requires an explicit [`Renamed::sync_dir`] or
/// [`Renamed::dir_unsynced`] choice.
pub fn rename_existing(from: &Path, to: &Path) -> io::Result<Renamed> {
    fs::rename(from, to)?;
    Ok(Renamed {
        destination: to.to_path_buf(),
    })
}

/// Rename a newly staged file whose contents were intentionally not synced
/// through [`StagedFile::sync`].
///
/// A crash may expose a zero-length or truncated file at `to`, so use this
/// only when the file is empty, throwaway, or rebuilt on reopen.
pub fn rename_unsynced(from: &Path, to: &Path) -> io::Result<Renamed> {
    fs::rename(from, to)?;
    Ok(Renamed {
        destination: to.to_path_buf(),
    })
}

/// Sync the parent directory of `path` (treating bare filenames as `"."`).
/// No-op on platforms without directory `fsync`.
pub fn sync_parent_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(parent_dir_or_dot(path))?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn parent_dir_or_dot(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_create_unique_replaces_target_privately() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("record.json");
        crate::write_private(&target, b"old").unwrap();

        let expected_prefix = unique_staging_prefix(OsStr::new("record.json"), std::process::id());
        assert_eq!(
            expected_prefix,
            OsString::from(format!(".record.json.tmp.{}.", std::process::id()))
        );

        let mut staged = StagedFile::create_unique(&target).unwrap();
        let temp_path = staged.path().to_path_buf();
        assert!(temp_path.exists());
        assert!(
            temp_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(&expected_prefix.to_string_lossy().into_owned())
        );
        staged.write_all(b"new-bytes").unwrap();
        staged
            .sync()
            .unwrap()
            .rename(&target)
            .unwrap()
            .sync_dir()
            .unwrap();

        assert!(!temp_path.exists());
        assert_eq!(fs::read(&target).unwrap(), b"new-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, crate::PRIVATE_FILE_MODE);
        }
    }

    #[test]
    fn staged_create_unique_retries_already_exists_and_propagates_other_errors() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("record.json");
        let prefix = unique_staging_prefix(OsStr::new("record.json"), std::process::id());
        let start = UNIQUE_STAGING_COUNTER.load(Ordering::Relaxed);
        // Occupy a small window ahead of the process-global counter so
        // create_unique hits AlreadyExists even if another test runs in parallel.
        let mut occupied = Vec::new();
        for offset in 0..4 {
            let mut name = prefix.clone();
            name.push((start + offset).to_string());
            let path = dir.path().join(name);
            crate::write_private(&path, b"occupied").unwrap();
            occupied.push(path);
        }

        let staged = StagedFile::create_unique(&target).unwrap();
        assert!(!occupied.iter().any(|path| path == staged.path()));
        for path in &occupied {
            assert_eq!(fs::read(path).unwrap(), b"occupied");
        }

        let missing_parent = dir.path().join("missing-dir").join("record.json");
        let err = StagedFile::create_unique(&missing_parent).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_mode_tightens_widened_staging_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("wide.tmp");
        let staged = StagedFile::create_new(&tmp).unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
            0o644
        );

        staged.ensure_private_mode().unwrap();
        assert_eq!(
            fs::metadata(&tmp).unwrap().permissions().mode() & 0o777,
            crate::PRIVATE_FILE_MODE
        );
    }

    #[cfg(unix)]
    #[test]
    fn sync_parent_dir_and_renamed_sync_dir_propagate_missing_directory_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("gone").join("state.json");
        let err = sync_parent_dir(&missing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        let sub = dir.path().join("sub");
        crate::create_dir_all_private(&sub).unwrap();
        let src = sub.join("a");
        let dst = sub.join("b");
        crate::write_private(&src, b"payload").unwrap();
        let renamed = rename_existing(&src, &dst).unwrap();
        fs::remove_file(&dst).unwrap();
        fs::remove_dir(&sub).unwrap();
        let err = renamed.sync_dir().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn staged_create_new_refuses_existing_and_open_truncate_overwrites_it() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("state.tmp");
        let target = dir.path().join("state.json");
        crate::write_private(&tmp, b"stale-leftover").unwrap();

        let err = StagedFile::create_new(&tmp).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let mut staged = StagedFile::open_truncate(&tmp).unwrap();
        staged.write_all(b"fresh").unwrap();
        staged
            .sync()
            .unwrap()
            .rename(&target)
            .unwrap()
            .sync_dir()
            .unwrap();

        assert!(!tmp.exists());
        assert_eq!(fs::read(&target).unwrap(), b"fresh");
    }

    #[test]
    fn rename_existing_and_rename_unsynced_move_entries() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a");
        let dst = dir.path().join("b");
        crate::write_private(&src, b"payload").unwrap();

        rename_existing(&src, &dst).unwrap().sync_dir().unwrap();
        assert!(!src.exists());
        assert_eq!(fs::read(&dst).unwrap(), b"payload");

        let dst2 = dir.path().join("c");
        rename_unsynced(&dst, &dst2).unwrap().dir_unsynced();
        assert!(!dst.exists());
        assert_eq!(fs::read(&dst2).unwrap(), b"payload");
    }

    #[test]
    fn sync_parent_dir_handles_bare_filename() {
        sync_parent_dir(Path::new("bare-filename")).unwrap();
    }
}

//! Sync proofs for media files and download-checkpoint appends.
//!
//! `media-store`'s crash-safety order requires syncing file bytes before any
//! catalog transaction marks the file `ready`/`staged` or advances a
//! checkpoint's recorded length. Only the functions in this module can mint
//! [`SyncedMediaFile`] and [`SyncedWireAppend`], and the catalog commit traits
//! ([`crate::PublishTarget::commit_ready`], [`crate::StageTarget::commit_staged`],
//! and [`crate::CheckpointTarget::record`]) consume them by value.
//!
//! Neither proof can be forged outside this module:
//!
//! ```compile_fail
//! use media_store::{FileId, SyncedMediaFile};
//!
//! fn forged(id: FileId, digest: [u8; 32]) -> SyncedMediaFile {
//!     SyncedMediaFile { id, digest }
//! }
//! ```
//!
//! ```compile_fail
//! use media_store::{FileId, SyncedWireAppend};
//!
//! fn forged(wire: FileId, received: u64) -> SyncedWireAppend {
//!     SyncedWireAppend { wire, received }
//! }
//! ```
//!
//! A catalog commit cannot be called with a bare [`crate::FileId`]:
//!
//! ```compile_fail
//! use media_store::{Category, FileId, FilePresence, PublishTarget};
//!
//! fn unsynced(target: &dyn PublishTarget, id: FileId) {
//!     let _ = target.commit_ready(id, Category::Retained, &|_, _| Ok(FilePresence::Present));
//! }
//! ```
//!
//! Proofs are move-only (not `Copy` or `Clone`), so one proof cannot be reused
//! across two commits:
//!
//! ```compile_fail
//! use media_store::{StageTarget, SyncedMediaFile};
//!
//! fn reuse(target: &dyn StageTarget, file: SyncedMediaFile) {
//!     let _ = target.commit_staged(file);
//!     let _ = target.commit_staged(file);
//! }
//! ```
//!
//! ```compile_fail
//! use media_store::{CheckpointTarget, SyncedWireAppend};
//!
//! fn reuse(target: &dyn CheckpointTarget, append: SyncedWireAppend) {
//!     let _ = target.record(append);
//!     let _ = target.record(append);
//! }
//! ```
//!
//! ## What this does not prove
//!
//! - [`finish_and_sync`] trusts [`crate::MediaStore`] that `id` is the file
//!   opened inside `writer`, that its `pending` row was already committed, and
//!   that `digest` is the SHA-256 of the plaintext streamed into `writer`.
//! - [`write_and_sync_wire`] trusts `WireFile` that `file` is the descriptor
//!   for `wire` and that `next_len == offset + bytes.len()`. It does not stop
//!   another handle from mutating the file on disk after the sync.

use std::fmt;
use std::fs::File;
use std::io::{self, Seek, Write};

use crate::catalog::FileId;
use crate::error::{MediaResult, io_error};
use crate::format::MediaFileWriter;

/// Makes a file's contents durable. Apple platforms use plain `fsync`,
/// SQLite's own durability there; Rust's `sync_all` is `F_FULLFSYNC`, which
/// costs about 7 ms per file on an iPhone (mdk#2314 step 0).
pub fn sync_file(file: &File) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: `file` owns a valid open descriptor for the call.
        if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        file.sync_all()
    }
}

/// Proof that a newly sealed media file was finished, synced, and closed,
/// together with its [`FileId`] and plaintext SHA-256 digest.
///
/// Consumed by [`crate::PublishTarget::commit_ready`] and
/// [`crate::StageTarget::commit_staged`].
#[must_use = "commit a synced media file or abandon its pending row"]
pub struct SyncedMediaFile {
    id: FileId,
    digest: [u8; 32],
}

impl SyncedMediaFile {
    /// The synced file's random catalog id.
    pub fn id(&self) -> FileId {
        self.id
    }

    /// Plaintext SHA-256 computed while sealing the file.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

/// Ids and digests stay out of logs.
impl fmt::Debug for SyncedMediaFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SyncedMediaFile(..)")
    }
}

/// Seals the final segment of `writer`, flushes, syncs, and closes the file,
/// returning a [`SyncedMediaFile`] proof.
///
/// Consuming `writer` and dropping the underlying [`File`] ensures no further
/// bytes can be written through this handle after the sync.
pub(crate) fn finish_and_sync(
    writer: MediaFileWriter<File>,
    id: FileId,
    digest: [u8; 32],
) -> MediaResult<SyncedMediaFile> {
    let file = writer.finish()?;
    sync_file(&file).map_err(|e| io_error(&e))?;
    drop(file);
    Ok(SyncedMediaFile { id, digest })
}

/// Proof that a download checkpoint's `.wire` file durably holds `received`
/// bytes after an append and sync.
///
/// Consumed by [`crate::CheckpointTarget::record`].
#[must_use = "record the synced wire append or truncate back to the prior offset"]
pub struct SyncedWireAppend {
    wire: FileId,
    received: u64,
}

impl SyncedWireAppend {
    /// The wire file's catalog id.
    pub fn wire(&self) -> FileId {
        self.wire
    }

    /// Total durable byte length of the wire file after this append.
    pub fn received(&self) -> u64 {
        self.received
    }
}

/// Wire file ids stay out of logs.
impl fmt::Debug for SyncedWireAppend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncedWireAppend")
            .field("wire", &self.wire)
            .field("received", &self.received)
            .finish()
    }
}

/// Seeks `file` to `offset`, writes `bytes`, and syncs `file`, returning a
/// [`SyncedWireAppend`] proof for `(wire, next_len)`.
///
/// Keeping the write and sync together inside this module prevents a caller
/// from omitting `sync_file` or reordering writes below the sync.
pub(crate) fn write_and_sync_wire(
    file: &mut File,
    wire: FileId,
    offset: u64,
    bytes: &[u8],
    next_len: u64,
) -> io::Result<SyncedWireAppend> {
    file.seek(io::SeekFrom::Start(offset))?;
    file.write_all(bytes)?;
    sync_file(file)?;
    Ok(SyncedWireAppend {
        wire,
        received: next_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_media_id_and_digest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("media");
        let file = fs_private::create_new_private(&path).unwrap();
        let id = FileId([0xab; 16]);
        let key = crate::format::FileKey::from_bytes([0x11; 32]);
        let digest = [0xcd; 32];
        let mut writer = MediaFileWriter::new(file, &key, &id.0).unwrap();
        writer.write_all(b"hello").unwrap();
        let synced = finish_and_sync(writer, id, digest).unwrap();

        let rendered = format!("{synced:?}");
        assert_eq!(rendered, "SyncedMediaFile(..)");
        assert!(!rendered.contains("abab"));
        assert!(!rendered.contains("cdcd"));
    }

    #[test]
    fn wire_debug_redacts_wire_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wire");
        let mut file = fs_private::create_new_private_read_write(&path).unwrap();
        let id = FileId([0xef; 16]);
        let synced = write_and_sync_wire(&mut file, id, 0, b"chunk", 5).unwrap();

        let rendered = format!("{synced:?}");
        assert!(rendered.contains("FileId(..)"));
        assert!(rendered.contains("received: 5"));
        assert!(!rendered.contains("efef"));
    }

    #[cfg(unix)]
    #[test]
    fn sync_file_propagates_fsync_errors() {
        use std::os::{fd::OwnedFd, unix::net::UnixStream};

        let (socket, _peer) = UnixStream::pair().unwrap();
        let file = File::from(OwnedFd::from(socket));
        assert!(sync_file(&file).is_err());
    }
}

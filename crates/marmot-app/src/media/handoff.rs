//! Handoff leases (mdk#2314 step 4): a plaintext copy of a retained
//! attachment that a host lends to an OS surface needing a real file (the
//! package installer, the share sheet, "open with", Quick Look).
//!
//! A copy lives at `<account>/handoff/<lease>/<name>`, created private through
//! `fs-private`. It is deleted only on explicit release, with the account
//! directory, or by the wipe when an account worker takes ownership, which
//! spares the leases this process still holds: a runtime rebuilt after
//! `shutdown_and_close` keeps a file a share sheet is still reading. The copy
//! never needs to survive a crash, so it is written without sync or rename.
//! These are the only plaintext attachment files MDK writes. All work here
//! is blocking.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use media_store::{Admission, DiskPolicy};
use storage_sqlite::{RetainedAttachmentRead, SqliteAccountStorage};
use zeroize::Zeroizing;

use super::attachment_type::{self, AttachmentVerification};
use super::file_transfer::{FILE_TRANSFER_BUFFER_BYTES, MediaFileTransferControl};
use crate::{AppError, MarmotApp};

const HANDOFF_DIRECTORY: &str = "handoff";
/// Legacy database bodies are read in steps of this many bytes.
const LEGACY_READ_BYTES: usize = storage_sqlite::MAX_ATTACHMENT_LOCAL_READ_BYTES;

/// A plaintext copy of a retained attachment, lent to the host until it
/// calls [`release`]. Debug output omits every field.
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentHandoff {
    /// Opaque lease id: 32 lowercase hex characters.
    pub lease: String,
    pub path: PathBuf,
    pub byte_count: u64,
    /// The media type the sender declared, unchecked.
    pub media_type: String,
    /// The copy's file name: [`AttachmentVerification::file_name`].
    pub file_name: String,
    /// What the copied bytes really are.
    pub verification: AttachmentVerification,
}

impl std::fmt::Debug for AttachmentHandoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentHandoff").finish_non_exhaustive()
    }
}

/// Live leases of this process: lease id to its directory. Process-wide, so
/// a runtime rebuilt in the same process still spares them.
fn leases() -> &'static Mutex<HashMap<String, PathBuf>> {
    static LEASES: OnceLock<Mutex<HashMap<String, PathBuf>>> = OnceLock::new();
    LEASES.get_or_init(Default::default)
}

fn lock_leases() -> std::sync::MutexGuard<'static, HashMap<String, PathBuf>> {
    leases()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The account's handoff directory.
pub(crate) fn handoff_directory(app: &MarmotApp, account: &str) -> PathBuf {
    app.account_dir(account).join(HANDOFF_DIRECTORY)
}

/// A full volume is the storage-full error, as admission reports a known
/// shortfall; any other filesystem failure is I/O (its kind kept, fixed
/// text), never mistaken for invalid media.
fn handoff_error(error: std::io::Error) -> AppError {
    if error.kind() == std::io::ErrorKind::StorageFull {
        return capacity_error();
    }
    AppError::Io(std::io::Error::new(
        error.kind(),
        "attachment handoff copy failed",
    ))
}

fn capacity_error() -> AppError {
    AppError::from(cgka_traits::StorageError::Capacity(
        "not enough free space for the attachment copy".into(),
    ))
}

/// Where an attachment is, and what its sender (or, for a draft, its
/// author) declared and named it.
pub(crate) struct HandoffSource {
    pub(crate) body: HandoffBody,
    pub(crate) byte_count: u64,
    /// The media type as declared; `None` when a retained slot's published
    /// descriptor could not be read back, which the verdict reports as
    /// unconfirmed rather than as a match.
    pub(crate) media_type: Option<String>,
    /// The name as declared, unsanitized: the copy is named from
    /// [`AttachmentVerification::file_name`].
    pub(crate) file_name: String,
}

/// The body a handoff copies: a retained attachment (either layout), or a
/// composer draft attachment (its staged file, or its inline bytes).
pub(crate) enum HandoffBody {
    Retained(storage_sqlite::AttachmentAssetRef),
    Staged(media_store::FileId),
    Bytes(Zeroizing<Vec<u8>>),
}

impl HandoffSource {
    /// Looks up a retained slot and its published descriptor. `None` means
    /// the attachment is not held locally. Blocking.
    pub(crate) fn find(
        storage: &SqliteAccountStorage,
        group: &str,
        target: &crate::AttachmentLocalTarget,
        allow_loopback: bool,
    ) -> Result<Option<Self>, AppError> {
        let app_storage = storage.app_storage();
        let Some(asset) = app_storage.retained_attachment_asset(
            group,
            &target.message_id_hex,
            &target.source_message_id_hex,
            target.attachment_index,
            crate::unix_now_seconds(),
        )?
        else {
            return Ok(None);
        };
        let descriptor = app_storage
            .retained_attachment_descriptor(
                group,
                &target.message_id_hex,
                &target.source_message_id_hex,
                target.attachment_index,
                crate::unix_now_seconds(),
            )?
            .and_then(|(slot, epoch)| {
                let tag = serde_json::from_str::<Vec<String>>(&slot).ok()?;
                super::parse_media_attachment(&tag, epoch, allow_loopback).ok()
            });
        let (file_name, media_type) = descriptor.map_or_else(
            || (String::new(), None),
            |reference| (reference.file_name, Some(reference.media_type)),
        );
        Ok(Some(Self {
            body: HandoffBody::Retained(asset.reference),
            byte_count: asset.byte_count,
            file_name,
            media_type,
        }))
    }

    /// Sniffs the body's header (and a ZIP's directory) and judges it
    /// against the declared type and name. `None` means the body stopped
    /// being available. Blocking.
    pub(crate) fn verify(
        &self,
        app: &MarmotApp,
        account: &str,
        storage: &SqliteAccountStorage,
    ) -> Result<Option<AttachmentVerification>, AppError> {
        let media_error = |error| AppError::from(storage_sqlite::media_storage_error(error));
        let sniffed = match &self.body {
            HandoffBody::Bytes(bytes) => Some(attachment_type::sniff_bytes(bytes)),
            HandoffBody::Staged(id) => {
                let Some(mut reader) = app
                    .account_media_store(account, storage)?
                    .open_staged_reader(id)
                    .map_err(media_error)?
                else {
                    return Ok(None);
                };
                attachment_type::sniff(self.byte_count, |offset, out| {
                    reader.read_at(offset, out).map(Some).map_err(media_error)
                })?
            }
            HandoffBody::Retained(reference) => {
                let now = crate::unix_now_seconds();
                // A media-file body is read through the store once the
                // database has authorized it; a legacy body chunk by chunk.
                let mut file = None;
                attachment_type::sniff(self.byte_count, |offset, out| {
                    if file.is_none() {
                        match storage.app_storage().retained_attachment_read(
                            reference,
                            now,
                            offset,
                            out.len(),
                        )? {
                            None => return Ok(None),
                            Some(RetainedAttachmentRead::Bytes(bytes)) => {
                                let read = bytes.len().min(out.len());
                                out[..read].copy_from_slice(&bytes[..read]);
                                return Ok(Some(read));
                            }
                            Some(RetainedAttachmentRead::MediaFile(id)) => {
                                file = Some((app.account_media_store(account, storage)?, id));
                            }
                        }
                    }
                    let (store, id) = file.as_ref().expect("set above");
                    store.read_at(id, offset, out).map_err(media_error)
                })?
            }
        };
        Ok(sniffed.map(|sniffed| {
            AttachmentVerification::new(&sniffed, self.media_type.as_deref(), &self.file_name)
        }))
    }
}

/// Deletes a registered lease's directory, then forgets the lease. A
/// deletion that fails keeps the lease registered, so a later release can
/// retry it. An unknown lease is already gone. Blocking.
fn remove_lease(lease: &str) -> std::io::Result<()> {
    let Some(directory) = lock_leases().get(lease).cloned() else {
        return Ok(());
    };
    match std::fs::remove_dir_all(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    lock_leases().remove(lease);
    Ok(())
}

/// Best-effort removal for a copy nobody will release: the lease is
/// forgotten even if deletion fails, so the next wipe reclaims the files.
fn discard_lease(lease: &str) {
    #[cfg(test)]
    tests::record_discard_thread();
    if remove_lease(lease).is_err() {
        lock_leases().remove(lease);
    }
}

/// A finished copy that has not reached the host yet. Dropping it (the
/// opening call was abandoned) discards the copy; [`Self::deliver`] hands it
/// over. A drop can happen on any thread (a host cancelling a finished call
/// drops the stored result where it cancels), so the deletion is sent to
/// the blocking pool of the runtime that made the copy.
pub(crate) struct PendingHandoff {
    handoff: Option<AttachmentHandoff>,
    runtime: Option<tokio::runtime::Handle>,
}

impl std::fmt::Debug for PendingHandoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingHandoff").finish_non_exhaustive()
    }
}

impl PendingHandoff {
    /// Wraps a registered copy made on the current runtime's blocking pool.
    fn new(handoff: AttachmentHandoff) -> Self {
        Self {
            handoff: Some(handoff),
            runtime: tokio::runtime::Handle::try_current().ok(),
        }
    }

    /// The host now holds the lease and must release it.
    pub(crate) fn deliver(mut self) -> AttachmentHandoff {
        self.handoff
            .take()
            .expect("a pending handoff is delivered once")
    }
}

impl Drop for PendingHandoff {
    fn drop(&mut self) {
        let Some(handoff) = self.handoff.take() else {
            return;
        };
        match &self.runtime {
            Some(runtime) => {
                let orphan = Orphan(Some(handoff.lease));
                runtime.spawn_blocking(move || orphan.discard());
            }
            // Made outside a runtime: this thread is already a blocking one.
            None => discard_lease(&handoff.lease),
        }
    }
}

/// A discarded lease on its way to the blocking pool. If the task never
/// runs (the runtime stopped or rejected it), dropping this forgets the
/// lease without file I/O, so the next wipe reclaims the copy instead of
/// sparing an unreachable lease.
struct Orphan(Option<String>);

impl Orphan {
    fn discard(mut self) {
        if let Some(lease) = self.0.take() {
            discard_lease(&lease);
        }
    }
}

impl Drop for Orphan {
    fn drop(&mut self) {
        if let Some(lease) = self.0.take() {
            lock_leases().remove(&lease);
        }
    }
}

/// Writes a handoff copy of `source` and registers its lease. `None` means
/// the body stopped being available while it was copied. A cancelled,
/// failed or short copy leaves nothing, and so does a finished copy whose
/// [`PendingHandoff`] is dropped undelivered. Blocking.
pub(crate) fn open(
    app: &MarmotApp,
    account: &str,
    storage: &SqliteAccountStorage,
    source: HandoffSource,
    control: &MediaFileTransferControl,
) -> Result<Option<PendingHandoff>, AppError> {
    // Plaintext must not depend on an inherited ACL: `fs-private` modes are
    // no-ops on Windows, which is not a target platform.
    if cfg!(windows) {
        return Err(AppError::InvalidEncryptedMedia(
            "attachment handoff is not supported on this platform".into(),
        ));
    }
    control.check()?;
    let policy = storage.app_storage().attachment_download_policy(
        &crate::runtime::attachment_controls::default_policy(&app.inner.config),
    )?;
    if let Ok(free) = super::attachment_resume::available_space(&app.account_dir(account))
        && let Admission::StorageFull { .. } = (DiskPolicy {
            reserve_bytes: policy.disk_reserve,
        })
        .admit(free, DiskPolicy::handoff_need(source.byte_count))
    {
        return Err(capacity_error());
    }
    let Some(verification) = source.verify(app, account, storage)? else {
        return Ok(None);
    };
    let lease = {
        use rand::RngCore;
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        hex::encode(bytes)
    };
    // A handle held across account removal must not write into whatever
    // directory now sits at the account's path (a re-import).
    let evicted = || {
        AppError::from(cgka_traits::StorageError::Closed(
            "attachment handoff unavailable: account storage handle was evicted".into(),
        ))
    };
    if !app.account_storage_is_current(account, storage) {
        return Err(evicted());
    }
    let directory = handoff_directory(app, account).join(&lease);
    // Registered before anything exists, so a concurrent wipe spares it.
    lock_leases().insert(lease.clone(), directory.clone());
    let path = directory.join(&verification.file_name);
    match write_copy(app, account, storage, &source, &directory, &path, control) {
        // Checked again once the copy exists: a removal during the copy
        // means it came from the evicted store, so it is never handed out.
        Ok(true) if !app.account_storage_is_current(account, storage) => {
            discard_lease(&lease);
            Err(evicted())
        }
        Ok(true) => Ok(Some(PendingHandoff::new(AttachmentHandoff {
            lease,
            path,
            byte_count: source.byte_count,
            media_type: source
                .media_type
                .unwrap_or_else(|| "application/octet-stream".to_owned()),
            file_name: verification.file_name.clone(),
            verification,
        }))),
        Ok(false) => {
            discard_lease(&lease);
            Ok(None)
        }
        Err(error) => {
            discard_lease(&lease);
            Err(error)
        }
    }
}

/// Copies the body into a new private file. `false` means it became
/// unavailable part way.
fn write_copy(
    app: &MarmotApp,
    account: &str,
    storage: &SqliteAccountStorage,
    source: &HandoffSource,
    directory: &Path,
    path: &Path,
    control: &MediaFileTransferControl,
) -> Result<bool, AppError> {
    // One level at a time and never the account directory itself: a
    // removed account's directory is not recreated, and a symlinked
    // `handoff` is refused rather than followed out of the account.
    let root = directory
        .parent()
        .ok_or_else(|| AppError::InvalidEncryptedMedia("invalid handoff directory".into()))?;
    create_private_dir_level(root, true).map_err(handoff_error)?;
    create_private_dir_level(directory, false).map_err(handoff_error)?;
    // Unbuffered: chunks are already 64 KiB to 1 MiB, and no plaintext is
    // left behind in a writer buffer.
    let mut file = fs_private::create_new_private(path).map_err(handoff_error)?;
    let mut written = 0u64;
    // Nothing past the admitted length is ever written: a longer body is a
    // length mismatch before its extra bytes reach the file.
    let changed =
        || AppError::InvalidEncryptedMedia("attachment length changed during the copy".into());
    let mut copy = |bytes: &[u8], written: &mut u64| -> Result<(), AppError> {
        if *written + bytes.len() as u64 > source.byte_count {
            return Err(changed());
        }
        file.write_all(bytes).map_err(handoff_error)?;
        *written += bytes.len() as u64;
        control.advance(*written);
        Ok(())
    };
    let media_file = match &source.body {
        HandoffBody::Bytes(bytes) => {
            control.check()?;
            copy(bytes, &mut written)?;
            None
        }
        HandoffBody::Staged(id) => Some(
            app.account_media_store(account, storage)?
                .open_staged_reader(id)
                .map_err(storage_sqlite::media_storage_error)?,
        ),
        HandoffBody::Retained(reference) => {
            let now = crate::unix_now_seconds();
            loop {
                control.check()?;
                match storage.app_storage().retained_attachment_read(
                    reference,
                    now,
                    written,
                    LEGACY_READ_BYTES,
                )? {
                    None => return Ok(false),
                    Some(RetainedAttachmentRead::Bytes(bytes)) => {
                        if bytes.is_empty() {
                            break None;
                        }
                        copy(&bytes, &mut written)?;
                    }
                    Some(RetainedAttachmentRead::MediaFile(id)) => {
                        break Some(
                            app.account_media_store(account, storage)?
                                .open_reader(&id)
                                .map_err(storage_sqlite::media_storage_error)?,
                        );
                    }
                }
            }
        }
    };
    if let Some(reader) = media_file {
        let Some(mut reader) = reader else {
            return Ok(false);
        };
        let mut buffer = Zeroizing::new(vec![0; FILE_TRANSFER_BUFFER_BYTES]);
        loop {
            control.check()?;
            let read = reader.read(&mut buffer).map_err(handoff_error)?;
            if read == 0 {
                break;
            }
            copy(&buffer[..read], &mut written)?;
        }
    }
    file.flush().map_err(handoff_error)?;
    if written != source.byte_count {
        return Err(changed());
    }
    control.check()?;
    Ok(true)
}

/// Creates one directory level owner-only, without creating parents and
/// without following a symlink: an existing entry is accepted only when
/// `existing` allows it and it is a real directory.
#[expect(
    clippy::disallowed_methods,
    reason = "one level, symlink-checked after creation; DirBuilderExt::mode creates it 0700"
)]
fn create_private_dir_level(path: &Path, existing: bool) -> std::io::Result<()> {
    let builder = &mut std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if existing && error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    if !std::fs::symlink_metadata(path)?.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "handoff directory must be a real directory",
        ));
    }
    Ok(())
}

/// Deletes a lease's copy. An unknown or already released lease is not an
/// error. A copy that cannot be deleted is an I/O error and stays leased, so
/// the host can retry. Blocking.
pub(crate) fn release(lease: &str) -> Result<(), AppError> {
    if lease.len() != 32 || !lease.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::InvalidEncryptedMedia(
            "invalid attachment handoff lease".into(),
        ));
    }
    // An I/O error, unlike a malformed lease, tells the host a retry can
    // succeed. Fixed text: no path or OS detail.
    remove_lease(&lease.to_ascii_lowercase()).map_err(|error| {
        AppError::Io(std::io::Error::new(
            error.kind(),
            "attachment handoff copy could not be deleted",
        ))
    })
}

/// Deletes every handoff copy under `directory` that no live lease of this
/// process holds: what a crash or an earlier process left. Returns how many
/// entries it removed. Best effort. Blocking.
pub(crate) fn wipe_stale(directory: &Path) -> usize {
    // Never traverse a symlink: a handoff directory that is one (or is not
    // a directory) is left alone, and child symlinks are unlinked, not
    // followed.
    if !std::fs::symlink_metadata(directory).is_ok_and(|metadata| metadata.is_dir()) {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        // Checked per entry: a lease registers before its directory exists,
        // so one opened while this runs is always seen here.
        let name = entry.file_name();
        if lock_leases()
            .values()
            .any(|path| path.file_name() == Some(name.as_os_str()))
        {
            continue;
        }
        let path = entry.path();
        let gone = match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => std::fs::remove_dir_all(&path).is_ok(),
            Ok(_) => std::fs::remove_file(&path).is_ok(),
            Err(_) => false,
        };
        if gone {
            removed += 1;
        }
    }
    removed
}

/// Holds the lease registry. A copy registers its lease before it writes
/// anything, so none can finish while the guard lives.
#[cfg(test)]
pub(crate) fn hold_lease_registry() -> std::sync::MutexGuard<'static, HashMap<String, PathBuf>> {
    lock_leases()
}

/// Live leases of this process whose copies are under `directory`.
#[cfg(test)]
pub(crate) fn live_leases_under(directory: &Path) -> usize {
    lock_leases()
        .values()
        .filter(|path| path.starts_with(directory))
        .count()
}

#[cfg(test)]
#[path = "handoff/tests.rs"]
mod tests;

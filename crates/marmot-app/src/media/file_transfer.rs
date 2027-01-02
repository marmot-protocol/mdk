//! File-backed media preparation. The wire ciphertext remains a single AEAD
//! message; chunking is an implementation detail, not a protocol change.
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use super::streaming_aead::{StreamAeadError, StreamingChaCha20Poly1305};
use crate::AppError;

pub(crate) const FILE_TRANSFER_BUFFER_BYTES: usize = 64 * 1024;
pub(crate) const MEDIA_AEAD_TAG_BYTES: u64 = 16;
// Leave room below SQLite's default 1,000,000,000-byte row bound. Legacy
// in-memory media keeps its existing, independently checked resource limits.
pub const MAX_FILE_MEDIA_CIPHERTEXT_BYTES: u64 = storage_sqlite::MAX_RETAINED_FILE_ATTACHMENT_BYTES;

/// Host-local input only. Neither its path nor its bytes enter message tags.
#[derive(Clone)]
pub struct MediaFileUploadAttachmentRequest {
    pub source_path: String,
    pub expected_size: Option<u64>,
    pub file_name: String,
    pub media_type: String,
    pub dim: Option<String>,
    pub thumbhash: Option<String>,
}

#[derive(Clone)]
pub struct MediaFileUploadRequest {
    pub attachments: Vec<MediaFileUploadAttachmentRequest>,
    pub caption: Option<String>,
    pub send: bool,
    pub blossom_server: Option<String>,
    pub message_tags: Vec<Vec<String>>,
}

impl MediaFileUploadRequest {
    pub(crate) fn validate(&self) -> Result<(), AppError> {
        if self.attachments.is_empty() || self.attachments.len() > 64 {
            return Err(AppError::InvalidEncryptedMedia(
                "invalid file attachment count".into(),
            ));
        }
        // Every file contributes a tag even when its source size is unknown.
        // Known batches must fail before expensive snapshot/encryption work.
        let mut declared = self.attachments.len() as u64 * MEDIA_AEAD_TAG_BYTES;
        for attachment in &self.attachments {
            if attachment.source_path.is_empty() {
                return Err(AppError::InvalidEncryptedMedia(
                    "media source unavailable".into(),
                ));
            }
            if let Some(size) = attachment.expected_size {
                declared = declared.checked_add(size).ok_or_else(|| {
                    AppError::InvalidEncryptedMedia("file attachment size overflow".into())
                })?;
                if size == 0 || declared > MAX_FILE_MEDIA_CIPHERTEXT_BYTES {
                    return Err(AppError::InvalidEncryptedMedia(
                        "file attachments exceed transfer bound".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

pub(crate) enum MediaUploadPayload {
    Bytes(super::MediaUploadRequest),
    Files(FileUploadSources, Arc<MediaFileTransferControl>),
}

/// Where a file-backed upload reads its bodies: host files, or attachments
/// of a composer draft that MDK already holds.
pub(crate) enum FileUploadSources {
    Host(MediaFileUploadRequest),
    Draft(DraftUploadRequest),
}

/// An upload of draft attachments, in the order given, read from the draft
/// `revision` selects. Upload only: the host sends the references with the
/// draft.
pub(crate) struct DraftUploadRequest {
    pub(crate) revision: crate::MessageDraftRevision,
    pub(crate) attachment_ids: Vec<String>,
    pub(crate) blossom_server: Option<String>,
}

impl DraftUploadRequest {
    fn validate(&self) -> Result<(), AppError> {
        let mut ids = std::collections::HashSet::new();
        if self.attachment_ids.is_empty()
            || self.attachment_ids.len() > 64
            || !self.attachment_ids.iter().all(|id| ids.insert(id))
        {
            return Err(AppError::InvalidMessageDraft(
                "draft uploads take 1 to 64 distinct attachment ids".into(),
            ));
        }
        Ok(())
    }
}

impl FileUploadSources {
    pub(crate) fn server(&self) -> &Option<String> {
        match self {
            Self::Host(request) => &request.blossom_server,
            Self::Draft(request) => &request.blossom_server,
        }
    }
}

impl MediaUploadPayload {
    pub(crate) fn validate(&self) -> Result<(), AppError> {
        match self {
            Self::Bytes(request) => super::validate_media_upload_batch(&request.attachments),
            Self::Files(sources, control) => {
                control.check()?;
                match sources {
                    FileUploadSources::Host(request) => request.validate(),
                    FileUploadSources::Draft(request) => request.validate(),
                }
            }
        }
    }
    pub(crate) fn server(&self) -> &Option<String> {
        match self {
            Self::Bytes(r) => &r.blossom_server,
            Self::Files(sources, _) => sources.server(),
        }
    }
    pub(crate) fn caption(&self) -> &Option<String> {
        const NONE: &Option<String> = &None;
        match self {
            Self::Bytes(r) => &r.caption,
            Self::Files(FileUploadSources::Host(r), _) => &r.caption,
            Self::Files(FileUploadSources::Draft(_), _) => NONE,
        }
    }
    pub(crate) fn tags(&self) -> &[Vec<String>] {
        match self {
            Self::Bytes(r) => &r.message_tags,
            Self::Files(FileUploadSources::Host(r), _) => &r.message_tags,
            Self::Files(FileUploadSources::Draft(_), _) => &[],
        }
    }
    pub(crate) fn send(&self) -> bool {
        match self {
            Self::Bytes(r) => r.send,
            Self::Files(FileUploadSources::Host(r), _) => r.send,
            Self::Files(FileUploadSources::Draft(_), _) => false,
        }
    }
}

/// What a file transfer is doing now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MediaFileTransferPhase {
    /// Copying one file, reading the source to match an existing client
    /// token (which then returns the saved receipt without staging a copy), or
    /// not started yet.
    #[default]
    Preparing,
    /// Reading the copy of one file to find the digest of its ciphertext.
    Encrypting,
    /// Sending one ciphertext to a server, or waiting for that server's
    /// answer once all of its bytes are sent.
    Uploading,
    /// Every server failed for now: waiting before asking some of them again.
    Retrying,
    /// Copying one uploaded ciphertext to a server of the deployment, which
    /// may fail without failing the upload.
    Mirroring,
    /// Every file is uploaded: storing the result and, for an upload that also
    /// sends, admitting its message.
    Finishing,
}

/// Where a file transfer stands. Unlike
/// [`MediaFileTransferControl::processed_bytes`], the bytes start again at 0
/// with each phase, each file and each attempt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MediaFileTransferProgress {
    pub phase: MediaFileTransferPhase,
    /// Bytes handled in this phase, for this file and attempt.
    pub phase_bytes: u64,
    /// What `phase_bytes` counts up to; 0 while there is nothing to count.
    pub phase_total_bytes: u64,
    /// How often this file has been offered to a server in this phase, from 1.
    /// While retrying, the attempts that failed so far; 0 in other phases.
    pub attempt: u32,
}

/// One run of a phase, which [`MediaFileTransferControl::begin`] starts. A
/// later run takes its place, so that bytes still counted for it are dropped.
#[derive(Clone, Copy)]
pub(crate) struct TransferStep {
    run: u64,
    /// Where this run starts in the monotonic count, if it counts there.
    processed_before: Option<u64>,
}

/// One operation's cancellation and preparation/transfer counters.
#[derive(Default)]
pub struct MediaFileTransferControl {
    cancelled: tokio_util::sync::CancellationToken,
    processed_bytes: AtomicU64,
    /// The latest [`TransferStep`]'s run and progress.
    progress: Mutex<(u64, MediaFileTransferProgress)>,
}

impl MediaFileTransferControl {
    pub fn cancel(&self) {
        self.cancelled.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.is_cancelled()
    }

    /// The most bytes any pass has counted. It never goes back, so it stands
    /// still while a body is sent again; see [`Self::progress`].
    pub fn processed_bytes(&self) -> u64 {
        self.processed_bytes.load(Ordering::Acquire)
    }

    /// The current phase and its own bytes and attempt. It keeps its last
    /// value once the operation returned.
    pub fn progress(&self) -> MediaFileTransferProgress {
        self.progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
    }

    /// Starts `phase` at 0 of `total` bytes.
    pub(crate) fn begin(
        &self,
        phase: MediaFileTransferPhase,
        total: u64,
        attempt: u32,
    ) -> TransferStep {
        let processed_before = match phase {
            MediaFileTransferPhase::Preparing => Some(0),
            MediaFileTransferPhase::Encrypting => Some(total.saturating_sub(MEDIA_AEAD_TAG_BYTES)),
            MediaFileTransferPhase::Uploading => Some(total.saturating_mul(2)),
            MediaFileTransferPhase::Retrying
            | MediaFileTransferPhase::Mirroring
            | MediaFileTransferPhase::Finishing => None,
        };
        self.begin_with_processed_before(phase, total, attempt, processed_before)
    }

    /// Starts `phase` at 0 of `total` bytes without changing
    /// [`Self::processed_bytes`], preserving monotonic byte counts for callers
    /// that did not previously count this step (such as inline draft bodies).
    pub(crate) fn begin_uncounted(
        &self,
        phase: MediaFileTransferPhase,
        total: u64,
        attempt: u32,
    ) -> TransferStep {
        self.begin_with_processed_before(phase, total, attempt, None)
    }

    fn begin_with_processed_before(
        &self,
        phase: MediaFileTransferPhase,
        total: u64,
        attempt: u32,
        processed_before: Option<u64>,
    ) -> TransferStep {
        let mut current = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        current.0 += 1;
        current.1 = MediaFileTransferProgress {
            phase,
            phase_bytes: 0,
            phase_total_bytes: total,
            attempt,
        };
        TransferStep {
            run: current.0,
            processed_before,
        }
    }

    /// Counts `bytes` in all for `step`.
    pub(crate) fn advance_step(&self, step: TransferStep, bytes: u64) {
        if let Some(before) = step.processed_before {
            self.advance(before.saturating_add(bytes));
        }
        let mut current = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if current.0 == step.run {
            current.1.phase_bytes = bytes;
        }
    }

    pub(crate) async fn cancelled(&self) {
        self.cancelled.cancelled().await;
    }

    pub(crate) fn check(&self) -> Result<(), AppError> {
        if self.is_cancelled() {
            return Err(AppError::InvalidEncryptedMedia(
                "media transfer cancelled".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn advance(&self, bytes: u64) {
        self.processed_bytes.fetch_max(bytes, Ordering::AcqRel);
    }
}

/// A private temporary file that is deleted on every unfinished/error path.
/// No path, payload, hash or metadata appears in Debug output.
pub(crate) struct PrivateMediaFile {
    file: NamedTempFile,
    pub(crate) len: u64,
    pub(crate) digest: [u8; 32],
}

impl PrivateMediaFile {
    pub(super) fn create(directory: &Path) -> Result<Self, AppError> {
        fs_private::create_dir_all_private(directory).map_err(staging_error)?;
        let file = tempfile::Builder::new()
            .prefix(MEDIA_STAGING_PREFIX)
            .tempfile_in(directory)
            .map_err(staging_error)?;
        // NamedTempFile creates the file owner-only on Unix, before it is
        // reachable; the containing directory is restrictive on every path.
        Ok(Self {
            file,
            len: 0,
            digest: [0; 32],
        })
    }

    pub(crate) fn reader(&self) -> Result<File, AppError> {
        let mut file = self.file.reopen().map_err(staging_error)?;
        file.rewind().map_err(staging_error)?;
        Ok(file)
    }

    #[cfg(test)]
    pub(crate) fn path(&self) -> &Path {
        self.file.path()
    }

    pub(super) fn writer(&self) -> Result<File, AppError> {
        self.reader()
    }
}

const MEDIA_STAGING_DIRECTORY: &str = "media-staging";
const MEDIA_STAGING_PREFIX: &str = "media-transfer-";
/// Live operations rewrite or reopen their snapshots well inside this age.
const STALE_MEDIA_STAGING_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
const MEDIA_STAGING_SWEEP_LIMIT: usize = 256;

/// Per-account private staging directory for downloaded ciphertext served
/// without a validator. Removed with the account directory.
pub(crate) fn media_staging_directory(app: &crate::MarmotApp, account: &str) -> PathBuf {
    app.account_dir(account).join(MEDIA_STAGING_DIRECTORY)
}

/// Bounded removal of crash-orphaned snapshots (RAII deletion cannot run after
/// process death). Only regular files with this module's prefix, older than
/// [`STALE_MEDIA_STAGING_AGE`], are removed; symlinks and other names are left.
/// Best effort: errors are skipped and counted only in aggregate by callers.
pub(crate) fn sweep_stale_media_staging(directory: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let mut removed = 0;
    for entry in entries.take(MEDIA_STAGING_SWEEP_LIMIT).flatten() {
        let is_ours = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(MEDIA_STAGING_PREFIX));
        let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let stale = metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age >= STALE_MEDIA_STAGING_AGE);
        if is_ours && metadata.is_file() && stale && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn staging_error(_: std::io::Error) -> AppError {
    AppError::InvalidEncryptedMedia("media staging I/O failed".into())
}

fn crypto_error(_: StreamAeadError) -> AppError {
    AppError::InvalidEncryptedMedia("media authentication failed".into())
}

/// The job's checkpoint reader, as the account's media store opens it.
pub(crate) type WireCiphertext = media_store::CheckpointReader<storage_sqlite::SqliteMediaCatalog>;

/// Where a downloaded ciphertext sits until publication (mdk#2314).
pub(crate) enum CiphertextSource {
    /// The job's `.wire` checkpoint, recorded through its whole length and
    /// held open by the media store's reader.
    Wire(WireCiphertext),
    /// A private staging file, for a body served without a strong validator,
    /// which cannot checkpoint.
    Staged(PrivateMediaFile),
}

/// A complete downloaded ciphertext whose digest matched its reference.
pub(crate) struct DownloadedCiphertext {
    pub(crate) source: CiphertextSource,
    pub(crate) len: u64,
    pub(crate) digest: [u8; 32],
}

impl DownloadedCiphertext {
    /// Staging this ciphertext occupies that the worker's free-space
    /// measurement will not see once it is dropped. A wire checkpoint stays.
    pub(crate) fn staged_bytes(&self) -> u64 {
        match self.source {
            CiphertextSource::Wire(_) => 0,
            CiphertextSource::Staged(_) => self.len,
        }
    }

    /// Reads the ciphertext from its first byte. Blocking.
    pub(crate) fn reader(&mut self) -> Result<Box<dyn Read + '_>, AppError> {
        match &mut self.source {
            CiphertextSource::Wire(reader) => {
                reader
                    .rewind()
                    .map_err(|_| AppError::BlobStore("file checkpoint unavailable".into()))?;
                Ok(Box::new(reader))
            }
            CiphertextSource::Staged(file) => Ok(Box::new(file.reader()?)),
        }
    }

    /// Done with the ciphertext: the store unlinks a wire file whose row is
    /// gone (a published job's), and staging is deleted on drop. Blocking.
    pub(crate) fn finish(self) {
        if let CiphertextSource::Wire(reader) = self.source {
            let _ = reader.finish();
        }
    }
}

/// A downloaded file body, authenticated before its receipt, with what
/// publication needs to decrypt it again as it writes the store file. No
/// plaintext copy is ever written outside the store.
pub(crate) struct DownloadedFileBody {
    pub(crate) ciphertext: DownloadedCiphertext,
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 12],
    aad: Vec<u8>,
    pub(crate) plaintext_len: u64,
}

impl DownloadedFileBody {
    pub(crate) fn new(
        ciphertext: DownloadedCiphertext,
        key: [u8; 32],
        nonce: [u8; 12],
        aad: Vec<u8>,
    ) -> Self {
        Self {
            plaintext_len: ciphertext.len.saturating_sub(MEDIA_AEAD_TAG_BYTES),
            ciphertext,
            key: Zeroizing::new(key),
            nonce,
            aad,
        }
    }

    /// The plaintext, decrypted as it is read. Authentication was checked
    /// before the receipt; the tag is checked again at the end, and the store
    /// checks the plaintext digest. Blocking.
    pub(crate) fn plaintext_reader(&mut self) -> Result<DecryptingReader<'_>, AppError> {
        let len = self.ciphertext.len;
        let input = self.ciphertext.reader()?;
        DecryptingReader::new(input, len, &self.key, &self.nonce, &self.aad)
    }
}

/// The body length of a `len`-byte ciphertext: all but its trailing tag.
fn ciphertext_body_len(len: u64) -> Result<u64, AppError> {
    len.checked_sub(MEDIA_AEAD_TAG_BYTES)
        .filter(|_| len <= MAX_FILE_MEDIA_CIPHERTEXT_BYTES)
        .ok_or_else(|| AppError::InvalidEncryptedMedia("invalid media ciphertext length".into()))
}

fn decryptor(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8]) -> StreamingChaCha20Poly1305 {
    StreamingChaCha20Poly1305::new(key, nonce, aad)
}

/// Reads the trailing tag after the body and confirms nothing follows it.
fn read_tag(input: &mut dyn Read) -> Result<[u8; 16], AppError> {
    let mut tag = [0u8; 16];
    input.read_exact(&mut tag).map_err(staging_error)?;
    let mut trailing = [0u8; 1];
    if input.read(&mut trailing).map_err(staging_error)? != 0 {
        return Err(AppError::InvalidEncryptedMedia(
            "media ciphertext grew".into(),
        ));
    }
    Ok(tag)
}

/// Authenticate and hash the complete `len`-byte ciphertext read from
/// `input`, writing the plaintext to `output` (a discard sink when only
/// verifying). Reads once, front to back; never retains a whole array.
#[expect(
    clippy::too_many_arguments,
    reason = "each input is a distinct piece of the encrypted file layout or its sink"
)]
pub(crate) fn decrypt_file_to_writer(
    input: &mut dyn Read,
    len: u64,
    ciphertext_digest: [u8; 32],
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext_hash: [u8; 32],
    control: &MediaFileTransferControl,
    output: &mut dyn Write,
) -> Result<(), AppError> {
    control.check()?;
    let body_len = ciphertext_body_len(len)?;
    let mut cipher = decryptor(key, nonce, aad);
    let mut buffer = Zeroizing::new(vec![0; FILE_TRANSFER_BUFFER_BYTES]);
    let mut ciphertext_hash = Sha256::new();
    let mut hash = Sha256::new();
    let mut remaining = body_len;
    while remaining > 0 {
        control.check()?;
        let take = remaining.min(FILE_TRANSFER_BUFFER_BYTES as u64) as usize;
        input
            .read_exact(&mut buffer[..take])
            .map_err(staging_error)?;
        ciphertext_hash.update(&buffer[..take]);
        cipher
            .decrypt_in_place(&mut buffer[..take])
            .map_err(crypto_error)?;
        output.write_all(&buffer[..take]).map_err(staging_error)?;
        hash.update(&buffer[..take]);
        remaining -= take as u64;
        control.advance(body_len - remaining);
    }
    let tag = read_tag(input)?;
    ciphertext_hash.update(tag);
    if <[u8; 32]>::from(ciphertext_hash.finalize()) != ciphertext_digest {
        return Err(AppError::InvalidEncryptedMedia(
            "media ciphertext hash mismatch".into(),
        ));
    }
    cipher.finalize_decrypt(&tag).map_err(crypto_error)?;
    let digest: [u8; 32] = hash.finalize().into();
    if digest != plaintext_hash {
        return Err(AppError::InvalidEncryptedMedia(
            "media plaintext hash mismatch".into(),
        ));
    }
    control.check()?;
    Ok(())
}

/// Decrypts a ciphertext as it is read, for publication straight into the
/// media store. A failed tag at the end is a read error, so the store
/// abandons the pending file; its plaintext never left the store's own
/// encryption.
pub(crate) struct DecryptingReader<'a> {
    input: Box<dyn Read + 'a>,
    cipher: Option<StreamingChaCha20Poly1305>,
    remaining: u64,
    finished: bool,
    buffer: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
}

impl<'a> DecryptingReader<'a> {
    fn new(
        input: Box<dyn Read + 'a>,
        len: u64,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
    ) -> Result<Self, AppError> {
        Ok(Self {
            input,
            cipher: Some(decryptor(key, nonce, aad)),
            remaining: ciphertext_body_len(len)?,
            finished: false,
            buffer: Zeroizing::new(vec![0; FILE_TRANSFER_BUFFER_BYTES]),
            start: 0,
            end: 0,
        })
    }
}

impl Read for DecryptingReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let invalid =
            || std::io::Error::new(std::io::ErrorKind::InvalidData, "media decryption failed");
        loop {
            if self.start < self.end {
                let count = out.len().min(self.end - self.start);
                out[..count].copy_from_slice(&self.buffer[self.start..self.start + count]);
                self.start += count;
                return Ok(count);
            }
            if self.finished || out.is_empty() {
                return Ok(0);
            }
            self.start = 0;
            self.end = 0;
            if self.remaining == 0 {
                let tag = read_tag(self.input.as_mut()).map_err(|_| invalid())?;
                let cipher = self.cipher.take().ok_or_else(invalid)?;
                cipher.finalize_decrypt(&tag).map_err(|_| invalid())?;
                self.finished = true;
                return Ok(0);
            }
            let take = self.remaining.min(FILE_TRANSFER_BUFFER_BYTES as u64) as usize;
            self.input.read_exact(&mut self.buffer[..take])?;
            self.cipher
                .as_mut()
                .ok_or_else(invalid)?
                .decrypt_in_place(&mut self.buffer[..take])
                .map_err(|_| invalid())?;
            self.end = take;
            self.remaining -= take as u64;
        }
    }
}

/// Receive without assembling ciphertext or plaintext arrays, and
/// authenticate the ciphertext without writing plaintext anywhere. The caller
/// retains source/attempt permission and publishes the body into the media
/// store, decrypting it again as it writes.
#[expect(
    clippy::too_many_arguments,
    reason = "shared media policy, protected sink, operation controls, and optional audit observation"
)]
pub(crate) async fn download_file_with_observation(
    reference: super::MediaAttachmentReference,
    media_key: super::MediaKey<'_>,
    trusted_endpoints: &[crate::AppBlobEndpoint],
    endpoints: &[crate::AppBlobEndpoint],
    allow_untrusted_locators: bool,
    allowed_kinds: &[String],
    transport: &super::BlossomHttpTransport,
    directory: PathBuf,
    max_bytes: u64,
    control: Arc<MediaFileTransferControl>,
    observation: Arc<super::attachment_resume::AttachmentResume>,
    audit_observation: Option<&super::audit::DownloadObservationHandle>,
) -> Result<DownloadedFileBody, super::AttachmentDownloadFailure> {
    reference
        .validate(transport.allow_loopback_http)
        .map_err(|error| {
            super::audit::record_download_failure_category(
                audit_observation,
                marmot_forensics::AttachmentFailureCategory::Validation,
            );
            super::AttachmentDownloadFailure::Stop(AppError::from(error))
        })?;
    let cipher_hash: [u8; 32] = hex::decode(&reference.ciphertext_sha256)
        .map_err(AppError::from)?
        .try_into()
        .map_err(|_| AppError::InvalidEncryptedMedia("invalid media ciphertext digest".into()))?;
    let plaintext_hash = super::crypto::media_hash_from_reference(&reference)?;
    let nonce = super::crypto::media_nonce_from_reference(&reference)?;
    let version = super::EncryptedMediaVersion::parse(&reference.version)?;
    let media_type = match version {
        super::EncryptedMediaVersion::V1 => {
            super::crypto::canonical_media_type_v1(&reference.media_type)?
        }
        super::EncryptedMediaVersion::V2 => {
            super::crypto::canonical_media_type_v2(&reference.media_type)?
        }
    };
    let key = Zeroizing::new(
        media_key
            .file_key(version, &plaintext_hash, &media_type, &reference.file_name)
            .inspect_err(|_| {
                super::audit::record_download_failure_category(
                    audit_observation,
                    marmot_forensics::AttachmentFailureCategory::Crypto,
                );
            })?,
    );
    let aad = super::crypto::media_aad(version, &plaintext_hash, &media_type, &reference.file_name);
    if !super::locator_kind_allowed("blossom-v1", allowed_kinds) {
        super::audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
        );
        return Err(super::AttachmentDownloadFailure::Stop(
            AppError::MediaUnfetchable("no usable file media locator".into()),
        ));
    }
    let urls = super::encrypted_media_fetch_candidates_with_policy(
        &reference,
        trusted_endpoints,
        endpoints,
        allow_untrusted_locators,
    );
    if urls.is_empty() {
        super::audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
        );
        return Err(super::AttachmentDownloadFailure::Stop(
            AppError::MediaUnfetchable("no usable file media locator".into()),
        ));
    }
    let mut failures = Vec::new();
    let mut retryable = false;
    let mut size_failure = None;
    let mut integrity_failure = false;
    let mut saw_not_found = false;
    let mut saw_other_terminal = false;
    let mut candidate_observations = Vec::new();
    let deadline = tokio::time::Instant::now() + transport.transfer_timeout();
    let expected_locator_hash = hex::encode(cipher_hash);
    for (index, url) in urls.iter().enumerate() {
        control.check()?;
        let candidate_obs = super::audit::new_candidate_download_observation(audit_observation);
        super::audit::record_download_endpoint(candidate_obs.as_ref(), url);
        if super::blossom::blossom_content_hash_from_url(url).as_deref()
            != Some(expected_locator_hash.as_str())
        {
            super::audit::record_download_failure_category(
                candidate_obs.as_ref(),
                marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
            );
            candidate_observations.push(super::audit::CandidateDownloadObservation {
                kind: super::audit::CandidateFailureKind::PolicyRefusal,
                outcome: super::audit::snapshot_download_observation(candidate_obs.as_ref()),
            });
            failures.push(format!(
                "locator {}: media locator hash mismatch",
                index + 1
            ));
            continue;
        }
        let candidate_deadline = super::progressing_candidate_deadline(
            tokio::time::Instant::now(),
            deadline,
            index + 1 < urls.len(),
            transport.fallback_reserve(),
        );
        let remaining = candidate_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            if candidate_observations.is_empty() {
                candidate_observations.push(super::audit::CandidateDownloadObservation {
                    kind: super::audit::CandidateFailureKind::Retryable,
                    outcome: super::audit::AttachmentEndpointOutcome {
                        endpoint_url: None,
                        http_status: None,
                        failure_category: Some(
                            marmot_forensics::AttachmentFailureCategory::Timeout,
                        ),
                    },
                });
            }
            break;
        }
        let candidate_transport = transport.clone().with_file_download_timeout(remaining);
        let redirect_origins = (!allow_untrusted_locators).then(|| {
            trusted_endpoints
                .iter()
                .map(|endpoint| endpoint.base_url.clone())
                .collect::<Vec<_>>()
        });
        let encrypted =
            match super::blossom::fetch_blossom_file_with_transport_and_origins_and_observation(
                url,
                &candidate_transport,
                &directory,
                cipher_hash,
                max_bytes,
                control.clone(),
                observation.clone(),
                redirect_origins.as_deref(),
                candidate_obs.as_ref(),
            )
            .await
            {
                Ok(file) => file,
                Err(error) => {
                    control.check()?;
                    super::audit::ensure_download_failure_category(candidate_obs.as_ref(), &error);
                    let kind = match &error {
                        super::AttachmentDownloadFailure::Retry(_) => {
                            retryable = true;
                            super::audit::CandidateFailureKind::Retryable
                        }
                        super::AttachmentDownloadFailure::SizeLimit(_, size) => {
                            size_failure = Some(*size);
                            super::audit::CandidateFailureKind::SizeLimit
                        }
                        // Disk pressure is not locator-specific; park with the checkpoint.
                        super::AttachmentDownloadFailure::StorageBlocked { .. } => {
                            super::audit::replace_download_observation(
                                audit_observation,
                                super::audit::snapshot_download_observation(candidate_obs.as_ref()),
                            );
                            return Err(error);
                        }
                        super::AttachmentDownloadFailure::MissingBlob(_) => {
                            saw_not_found = true;
                            super::audit::CandidateFailureKind::NotFound
                        }
                        super::AttachmentDownloadFailure::Stop(AppError::UnsafeMediaFetch(_)) => {
                            saw_other_terminal = true;
                            super::audit::CandidateFailureKind::PolicyRefusal
                        }
                        super::AttachmentDownloadFailure::Stop(_) => {
                            saw_other_terminal = true;
                            let obs_cat =
                                super::audit::snapshot_download_observation(candidate_obs.as_ref())
                                    .effective_failure_category();
                            if obs_cat
                                == Some(
                                    marmot_forensics::AttachmentFailureCategory::IntegrityMismatch,
                                )
                            {
                                integrity_failure = true;
                                super::audit::CandidateFailureKind::Integrity
                            } else {
                                super::audit::CandidateFailureKind::Terminal
                            }
                        }
                        _ => {
                            saw_other_terminal = true;
                            super::audit::CandidateFailureKind::Terminal
                        }
                    };
                    candidate_observations.push(super::audit::CandidateDownloadObservation {
                        kind,
                        outcome: super::audit::snapshot_download_observation(
                            candidate_obs.as_ref(),
                        ),
                    });
                    failures.push(format!(
                        "locator {}: {}",
                        index + 1,
                        super::upload_error_summary(&error.into_error())
                    ));
                    continue;
                }
            };
        // Authenticate into a discard sink: nothing is written, and the
        // receipt is recorded only for a body that verifies.
        let decryption_control = control.clone();
        let verify_key = key.clone();
        let verify_aad = aad.clone();
        let (encrypted, result) = observation
            .tasks
            .spawn_blocking(move || {
                let mut encrypted = encrypted;
                let (len, digest) = (encrypted.len, encrypted.digest);
                let result = encrypted.reader().and_then(|mut input| {
                    decrypt_file_to_writer(
                        input.as_mut(),
                        len,
                        digest,
                        &verify_key,
                        &nonce,
                        &verify_aad,
                        plaintext_hash,
                        &decryption_control,
                        &mut std::io::sink(),
                    )
                });
                (encrypted, result)
            })
            .await
            .map_err(|_| AppError::BlockingTask("file media verification failed".into()))?;
        control.check()?;
        match result {
            Ok(()) => {
                super::audit::replace_download_observation(
                    audit_observation,
                    super::audit::snapshot_download_observation(candidate_obs.as_ref()),
                );
                return Ok(DownloadedFileBody::new(encrypted, *key, nonce, aad));
            }
            Err(err) => {
                saw_other_terminal = true;
                let category = classify_file_verification_error(&err);
                super::audit::record_download_failure_category(candidate_obs.as_ref(), category);
                let (kind, detail) =
                    if category == marmot_forensics::AttachmentFailureCategory::IntegrityMismatch {
                        integrity_failure = true;
                        (
                            super::audit::CandidateFailureKind::Integrity,
                            "file integrity verification failed",
                        )
                    } else {
                        (
                            super::audit::CandidateFailureKind::Terminal,
                            "local file verification I/O failed",
                        )
                    };
                candidate_observations.push(super::audit::CandidateDownloadObservation {
                    kind,
                    outcome: super::audit::snapshot_download_observation(candidate_obs.as_ref()),
                });
                failures.push(format!("locator {}: {detail}", index + 1));
            }
        }
    }
    let error = AppError::MediaDownloadFailed(format!(
        "file download failed for all locators: {}",
        failures.join("; ")
    ));
    Err(if retryable {
        super::audit::replace_download_observation(
            audit_observation,
            super::audit::select_aggregate_observation(
                &candidate_observations,
                |k| k == super::audit::CandidateFailureKind::Retryable,
                marmot_forensics::AttachmentFailureCategory::Other,
            ),
        );
        super::AttachmentDownloadFailure::Retry(error)
    } else if let Some(size) = size_failure {
        super::audit::replace_download_observation(
            audit_observation,
            super::audit::select_aggregate_observation(
                &candidate_observations,
                |k| k == super::audit::CandidateFailureKind::SizeLimit,
                marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
            ),
        );
        super::AttachmentDownloadFailure::SizeLimit(error, size)
    } else if !allow_untrusted_locators {
        let mut all_urls = super::encrypted_media_fetch_candidates_with_policy(
            &reference,
            trusted_endpoints,
            endpoints,
            true,
        );
        all_urls.retain(|candidate| {
            url::Url::parse(candidate).is_ok_and(|url| {
                super::validate_blossom_fetch_url(&url, transport.allow_loopback_http).is_ok()
            })
        });
        if all_urls.len() > urls.len() {
            let has_non_policy_terminal = candidate_observations.iter().any(|c| {
                matches!(
                    c.kind,
                    super::audit::CandidateFailureKind::Integrity
                        | super::audit::CandidateFailureKind::NotFound
                        | super::audit::CandidateFailureKind::Terminal
                )
            });
            let aggregate = if integrity_failure {
                super::audit::select_aggregate_observation(
                    &candidate_observations,
                    |k| k == super::audit::CandidateFailureKind::Integrity,
                    marmot_forensics::AttachmentFailureCategory::IntegrityMismatch,
                )
            } else if has_non_policy_terminal {
                super::audit::select_aggregate_observation(
                    &candidate_observations,
                    |k| {
                        matches!(
                            k,
                            super::audit::CandidateFailureKind::NotFound
                                | super::audit::CandidateFailureKind::Terminal
                        )
                    },
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
                )
            } else {
                super::audit::select_aggregate_observation(
                    &candidate_observations,
                    |_| true,
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
                )
            };
            super::audit::replace_download_observation(audit_observation, aggregate);
            super::AttachmentDownloadFailure::UntrustedHost {
                error,
                missing_on_trusted: saw_not_found && !saw_other_terminal,
            }
        } else {
            super::audit::replace_download_observation(
                audit_observation,
                select_file_stop_observation(&candidate_observations, integrity_failure),
            );
            super::AttachmentDownloadFailure::Stop(error)
        }
    } else {
        super::audit::replace_download_observation(
            audit_observation,
            select_file_stop_observation(&candidate_observations, integrity_failure),
        );
        super::AttachmentDownloadFailure::Stop(error)
    })
}

fn select_file_stop_observation(
    candidates: &[super::audit::CandidateDownloadObservation],
    integrity_failure: bool,
) -> super::audit::AttachmentEndpointOutcome {
    let has_non_policy_terminal = candidates.iter().any(|c| {
        matches!(
            c.kind,
            super::audit::CandidateFailureKind::Integrity
                | super::audit::CandidateFailureKind::NotFound
                | super::audit::CandidateFailureKind::Terminal
        )
    });
    if integrity_failure {
        super::audit::select_aggregate_observation(
            candidates,
            |k| k == super::audit::CandidateFailureKind::Integrity,
            marmot_forensics::AttachmentFailureCategory::IntegrityMismatch,
        )
    } else if has_non_policy_terminal {
        super::audit::select_aggregate_observation(
            candidates,
            |k| {
                matches!(
                    k,
                    super::audit::CandidateFailureKind::NotFound
                        | super::audit::CandidateFailureKind::Terminal
                )
            },
            marmot_forensics::AttachmentFailureCategory::Other,
        )
    } else {
        super::audit::select_aggregate_observation(
            candidates,
            |k| k == super::audit::CandidateFailureKind::PolicyRefusal,
            marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
        )
    }
}

pub(super) fn classify_file_verification_error(
    err: &AppError,
) -> marmot_forensics::AttachmentFailureCategory {
    match err {
        AppError::Io(_) | AppError::Storage(_) | AppError::BlockingTask(_) => {
            marmot_forensics::AttachmentFailureCategory::LocalIo
        }
        AppError::BlobStore(msg) if msg.contains("checkpoint") => {
            marmot_forensics::AttachmentFailureCategory::LocalIo
        }
        AppError::InvalidEncryptedMedia(msg) if msg.contains("staging I/O") => {
            marmot_forensics::AttachmentFailureCategory::LocalIo
        }
        AppError::InvalidEncryptedMedia(msg) if msg.contains("cancelled") => {
            marmot_forensics::AttachmentFailureCategory::Cancelled
        }
        _ => marmot_forensics::AttachmentFailureCategory::IntegrityMismatch,
    }
}

#[cfg(test)]
mod tests;

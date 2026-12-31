//! Media locator, attachment, upload/download, and media-record FFI conversions.

use marmot_app::{
    AppError, AppMessageRecord, EncryptedMediaVersion, MediaAttachmentOutcome,
    MediaAttachmentReference, MediaAttachmentRejection, MediaAttachmentRejectionKind,
    MediaDownloadResult, MediaLocator, MediaUploadAttachmentRequest, MediaUploadRequest,
    MediaUploadResult,
};

use super::account::SendSummaryFfi;
use super::attachment_access::AttachmentVerificationFfi;

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum EncryptedMediaVersionFfi {
    V1,
    V2,
}

impl From<EncryptedMediaVersion> for EncryptedMediaVersionFfi {
    fn from(value: EncryptedMediaVersion) -> Self {
        match value {
            EncryptedMediaVersion::V1 => Self::V1,
            EncryptedMediaVersion::V2 => Self::V2,
        }
    }
}

impl From<EncryptedMediaVersionFfi> for EncryptedMediaVersion {
    fn from(value: EncryptedMediaVersionFfi) -> Self {
        match value {
            EncryptedMediaVersionFfi::V1 => Self::V1,
            EncryptedMediaVersionFfi::V2 => Self::V2,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MediaLocatorFfi {
    pub kind: String,
    pub value: String,
}

impl From<MediaLocator> for MediaLocatorFfi {
    fn from(value: MediaLocator) -> Self {
        Self {
            kind: value.kind,
            value: value.value,
        }
    }
}

impl From<MediaLocatorFfi> for MediaLocator {
    fn from(value: MediaLocatorFfi) -> Self {
        Self {
            kind: value.kind,
            value: value.value,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MediaAttachmentReferenceFfi {
    pub locators: Vec<MediaLocatorFfi>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub nonce_hex: String,
    pub file_name: String,
    pub media_type: String,
    pub version: EncryptedMediaVersionFfi,
    pub source_epoch: u64,
    /// Local upload branch identity; preserve unchanged when sending returned references.
    /// Absent for received attachments; never sent in an `imeta` tag.
    #[uniffi(default = None)]
    pub source_epoch_identity: Option<String>,
    pub dim: Option<String>,
    pub thumbhash: Option<String>,
    /// `file_name` made safe to show: no path, control, bidirectional or
    /// invisible characters, at most 128 bytes. Output only; ignored on
    /// input. Show this, never `file_name`; name written files from a
    /// verification's `file_name`.
    #[uniffi(default = "")]
    pub display_name: String,
}

impl TryFrom<MediaAttachmentReference> for MediaAttachmentReferenceFfi {
    type Error = AppError;

    fn try_from(value: MediaAttachmentReference) -> Result<Self, Self::Error> {
        Ok(Self {
            display_name: marmot_app::display_file_name(&value.file_name),
            locators: value.locators.into_iter().map(Into::into).collect(),
            ciphertext_sha256: value.ciphertext_sha256,
            plaintext_sha256: value.plaintext_sha256,
            nonce_hex: value.nonce_hex,
            file_name: value.file_name,
            media_type: value.media_type,
            version: EncryptedMediaVersion::parse(&value.version)?.into(),
            source_epoch: value.source_epoch,
            source_epoch_identity: value.source_epoch_identity,
            dim: value.dim,
            thumbhash: value.thumbhash,
        })
    }
}

impl From<MediaAttachmentReferenceFfi> for MediaAttachmentReference {
    fn from(value: MediaAttachmentReferenceFfi) -> Self {
        Self {
            locators: value.locators.into_iter().map(Into::into).collect(),
            ciphertext_sha256: value.ciphertext_sha256,
            plaintext_sha256: value.plaintext_sha256,
            nonce_hex: value.nonce_hex,
            file_name: value.file_name,
            media_type: value.media_type,
            version: EncryptedMediaVersion::from(value.version)
                .as_str()
                .to_owned(),
            source_epoch: value.source_epoch,
            source_epoch_identity: value.source_epoch_identity,
            dim: value.dim,
            thumbhash: value.thumbhash,
        }
    }
}

/// Stable category of an encrypted-media attachment rejection (mdk#1787).
/// Branch on this instead of parsing `detail`; the set only grows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MediaAttachmentRejectionKindFfi {
    /// Not a decodable encrypted-media `imeta` tag (wrong marker, a non-string
    /// element, a field without its value, a locator without `kind value`).
    InvalidStructure,
    /// The `v` field is absent or names a format this build does not
    /// implement. Legacy MIP-era and future shapes land here: render as
    /// "unsupported attachment", not as corrupt content.
    UnsupportedFormat,
    /// A required field is absent or empty.
    MissingField,
    /// A single-occurrence field appears more than once.
    DuplicateField,
    /// A present field has an invalid value (hash, nonce, locator URL, media
    /// type, filename, or a forbidden `blurhash`).
    MalformedField,
}

impl From<MediaAttachmentRejectionKind> for MediaAttachmentRejectionKindFfi {
    fn from(value: MediaAttachmentRejectionKind) -> Self {
        match value {
            MediaAttachmentRejectionKind::InvalidStructure => Self::InvalidStructure,
            MediaAttachmentRejectionKind::UnsupportedFormat => Self::UnsupportedFormat,
            MediaAttachmentRejectionKind::MissingField => Self::MissingField,
            MediaAttachmentRejectionKind::DuplicateField => Self::DuplicateField,
            MediaAttachmentRejectionKind::MalformedField => Self::MalformedField,
        }
    }
}

impl From<MediaAttachmentRejectionKindFfi> for MediaAttachmentRejectionKind {
    fn from(value: MediaAttachmentRejectionKindFfi) -> Self {
        match value {
            MediaAttachmentRejectionKindFfi::InvalidStructure => Self::InvalidStructure,
            MediaAttachmentRejectionKindFfi::UnsupportedFormat => Self::UnsupportedFormat,
            MediaAttachmentRejectionKindFfi::MissingField => Self::MissingField,
            MediaAttachmentRejectionKindFfi::DuplicateField => Self::DuplicateField,
            MediaAttachmentRejectionKindFfi::MalformedField => Self::MalformedField,
        }
    }
}

impl std::fmt::Display for MediaAttachmentRejectionKindFfi {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(MediaAttachmentRejectionKind::from(*self).as_str())
    }
}

/// Why one attachment was rejected. `detail` is privacy-safe presentation text
/// from the shared parser; it never echoes tag content.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MediaAttachmentRejectionFfi {
    pub kind: MediaAttachmentRejectionKindFfi,
    pub detail: String,
}

impl From<MediaAttachmentRejection> for MediaAttachmentRejectionFfi {
    fn from(value: MediaAttachmentRejection) -> Self {
        Self {
            kind: value.kind.into(),
            detail: value.detail,
        }
    }
}

/// One `imeta` attachment of a message, in tag order. `attachment_index` is the
/// position among the message's `imeta` tags (rejected siblings included), so a
/// host can render media and placeholders in order and correlate a timeline
/// row with `list_media` records for the same message. Pass an `Accepted`
/// reference to `download_media`; render `Rejected` as an unsupported/invalid
/// attachment placeholder using `rejection.kind`.
#[derive(Clone, Debug, uniffi::Enum)]
#[expect(
    clippy::large_enum_variant,
    reason = "UniFFI lowers enum variants' records by value; a Box is not a lowerable field type"
)]
pub enum MediaAttachmentOutcomeFfi {
    Accepted {
        attachment_index: u32,
        reference: MediaAttachmentReferenceFfi,
    },
    Rejected {
        attachment_index: u32,
        rejection: MediaAttachmentRejectionFfi,
    },
}

impl From<MediaAttachmentOutcome> for MediaAttachmentOutcomeFfi {
    fn from(value: MediaAttachmentOutcome) -> Self {
        match value {
            MediaAttachmentOutcome::Accepted {
                attachment_index,
                reference,
            } => match MediaAttachmentReferenceFfi::try_from(*reference) {
                Ok(reference) => Self::Accepted {
                    attachment_index,
                    reference,
                },
                // The shared parser only accepts versions this build types, so
                // this is unreachable for projected content; keep the reason
                // rather than dropping the attachment if it ever fires.
                Err(_) => Self::Rejected {
                    attachment_index,
                    rejection: MediaAttachmentRejectionFfi {
                        kind: MediaAttachmentRejectionKindFfi::UnsupportedFormat,
                        detail: "media version is not supported".to_owned(),
                    },
                },
            },
            MediaAttachmentOutcome::Rejected {
                attachment_index,
                rejection,
            } => Self::Rejected {
                attachment_index,
                rejection: rejection.into(),
            },
        }
    }
}

/// Convert shared outcomes for the FFI boundary, logging only the aggregate
/// rejection count (never tag content or identifiers).
pub(crate) fn media_attachment_outcomes_ffi(
    method: &'static str,
    outcomes: Vec<MediaAttachmentOutcome>,
) -> Vec<MediaAttachmentOutcomeFfi> {
    let rejected = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, MediaAttachmentOutcome::Rejected { .. }))
        .count();
    if rejected > 0 {
        tracing::debug!(
            target: "marmot_uniffi::conversions",
            method = method,
            rejected_attachments = rejected,
            "projected media attachments the shared parser rejected",
        );
    }
    outcomes.into_iter().map(Into::into).collect()
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MediaUploadAttachmentRequestFfi {
    pub file_name: String,
    pub media_type: String,
    pub plaintext: Vec<u8>,
    pub dim: Option<String>,
    pub thumbhash: Option<String>,
}

impl From<MediaUploadAttachmentRequestFfi> for MediaUploadAttachmentRequest {
    fn from(value: MediaUploadAttachmentRequestFfi) -> Self {
        Self {
            file_name: value.file_name,
            media_type: value.media_type,
            plaintext: value.plaintext,
            dim: value.dim,
            thumbhash: value.thumbhash,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MediaUploadRequestFfi {
    pub attachments: Vec<MediaUploadAttachmentRequestFfi>,
    pub caption: Option<String>,
    pub send: bool,
    pub blossom_server: Option<String>,
    /// Extra tags on the sent kind-9, e.g. NIP-30 `emoji`. `imeta` is rejected.
    #[uniffi(default = [])]
    pub message_tags: Vec<Vec<String>>,
}

impl From<MediaUploadRequestFfi> for MediaUploadRequest {
    fn from(value: MediaUploadRequestFfi) -> Self {
        Self {
            attachments: value.attachments.into_iter().map(Into::into).collect(),
            caption: value.caption,
            send: value.send,
            blossom_server: value.blossom_server,
            message_tags: value.message_tags,
        }
    }
}

/// One host-local file attachment. `source_path` names a regular file the
/// process can open (not a symlink); it is copied into the account's encrypted
/// media store before any upload and never enters message tags. `expected_size`, when set, must equal
/// the opened file's length. Debug output omits every field.
#[derive(Clone, uniffi::Record)]
pub struct MediaFileUploadAttachmentRequestFfi {
    pub source_path: String,
    pub expected_size: Option<u64>,
    pub file_name: String,
    pub media_type: String,
    pub dim: Option<String>,
    pub thumbhash: Option<String>,
}

redact!(MediaFileUploadAttachmentRequestFfi);

impl From<MediaFileUploadAttachmentRequestFfi> for marmot_app::MediaFileUploadAttachmentRequest {
    fn from(value: MediaFileUploadAttachmentRequestFfi) -> Self {
        Self {
            source_path: value.source_path,
            expected_size: value.expected_size,
            file_name: value.file_name,
            media_type: value.media_type,
            dim: value.dim,
            thumbhash: value.thumbhash,
        }
    }
}

/// File-backed counterpart of `MediaUploadRequestFfi`, bounded by
/// `max_file_media_ciphertext_bytes()` per batch.
#[derive(Clone, uniffi::Record)]
pub struct MediaFileUploadRequestFfi {
    pub attachments: Vec<MediaFileUploadAttachmentRequestFfi>,
    pub caption: Option<String>,
    pub send: bool,
    pub blossom_server: Option<String>,
    /// Extra tags on the sent kind-9, e.g. NIP-30 `emoji`. `imeta` is rejected.
    #[uniffi(default = [])]
    pub message_tags: Vec<Vec<String>>,
}

impl std::fmt::Debug for MediaFileUploadRequestFfi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaFileUploadRequestFfi")
            .field("attachments", &self.attachments.len())
            .field("send", &self.send)
            .finish_non_exhaustive()
    }
}

impl From<MediaFileUploadRequestFfi> for marmot_app::MediaFileUploadRequest {
    fn from(value: MediaFileUploadRequestFfi) -> Self {
        Self {
            attachments: value.attachments.into_iter().map(Into::into).collect(),
            caption: value.caption,
            send: value.send,
            blossom_server: value.blossom_server,
            message_tags: value.message_tags,
        }
    }
}

/// What a file-backed media operation is doing now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MediaFileTransferPhaseFfi {
    /// Copying one file, reading the source to match an existing client
    /// token (which then returns the saved receipt without staging a copy), or
    /// not started yet.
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

impl From<marmot_app::MediaFileTransferPhase> for MediaFileTransferPhaseFfi {
    fn from(value: marmot_app::MediaFileTransferPhase) -> Self {
        use marmot_app::MediaFileTransferPhase as Phase;
        match value {
            Phase::Preparing => Self::Preparing,
            Phase::Encrypting => Self::Encrypting,
            Phase::Uploading => Self::Uploading,
            Phase::Retrying => Self::Retrying,
            Phase::Mirroring => Self::Mirroring,
            Phase::Finishing => Self::Finishing,
        }
    }
}

/// Where a file-backed media operation stands. Its bytes start again at 0 with
/// each phase, each file of the batch and each attempt, so a bar over them
/// goes back when a body is sent again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MediaFileTransferProgressFfi {
    pub phase: MediaFileTransferPhaseFfi,
    /// Bytes handled in this phase, for this file and attempt.
    pub phase_bytes: u64,
    /// What `phase_bytes` counts up to; 0 while there is nothing to count.
    /// A ciphertext is 16 bytes longer than its file.
    pub phase_total_bytes: u64,
    /// How often this file has been offered to a server in this phase, from 1.
    /// While retrying, the attempts that failed so far; 0 in other phases.
    pub attempt: u32,
}

impl From<marmot_app::MediaFileTransferProgress> for MediaFileTransferProgressFfi {
    fn from(value: marmot_app::MediaFileTransferProgress) -> Self {
        Self {
            phase: value.phase.into(),
            phase_bytes: value.phase_bytes,
            phase_total_bytes: value.phase_total_bytes,
            attempt: value.attempt,
        }
    }
}

/// Cancellation and progress for one file-backed media operation. Create one
/// per operation. `progress` tells what it is doing and how far that is.
/// `processed_bytes` is monotonic across the copy into the account's encrypted
/// media store, the digest pass over that copy and the body transfer, and is
/// not a percentage: it stands still while a body is sent again. Cancellation observed before
/// message admission starts prevents publication. Admission is not
/// interruptible once started; delivery follows the normal local-send status.
#[derive(uniffi::Object)]
pub struct MediaFileTransferControlFfi {
    pub(crate) inner: std::sync::Arc<marmot_app::MediaFileTransferControl>,
}

#[uniffi::export]
impl MediaFileTransferControlFfi {
    #[uniffi::constructor]
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            inner: std::sync::Arc::default(),
        })
    }

    pub fn cancel(&self) {
        self.inner.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    pub fn processed_bytes(&self) -> u64 {
        self.inner.processed_bytes()
    }

    pub fn progress(&self) -> MediaFileTransferProgressFfi {
        self.inner.progress().into()
    }
}

/// Per-batch ciphertext ceiling for file-backed uploads. Larger files are
/// refused before preparation; this is an implementation bound, not protocol.
#[uniffi::export]
pub fn max_file_media_ciphertext_bytes() -> u64 {
    marmot_app::MAX_FILE_MEDIA_CIPHERTEXT_BYTES
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MediaUploadAttachmentResultFfi {
    pub reference: MediaAttachmentReferenceFfi,
    pub encrypted_size_bytes: u64,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MediaUploadResultFfi {
    pub attachments: Vec<MediaUploadAttachmentResultFfi>,
    pub sent: Option<SendSummaryFfi>,
}

impl TryFrom<MediaUploadResult> for MediaUploadResultFfi {
    type Error = AppError;

    fn try_from(value: MediaUploadResult) -> Result<Self, Self::Error> {
        Ok(Self {
            attachments: value
                .attachments
                .into_iter()
                .map(|attachment| {
                    Ok(MediaUploadAttachmentResultFfi {
                        reference: attachment.reference.try_into()?,
                        encrypted_size_bytes: attachment.encrypted_size_bytes,
                    })
                })
                .collect::<Result<Vec<_>, AppError>>()?,
            sent: value.sent.map(Into::into),
        })
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MediaDownloadResultFfi {
    pub plaintext: Vec<u8>,
    pub file_name: String,
    pub media_type: String,
    pub size_bytes: u64,
    /// What the downloaded bytes really are.
    pub verification: AttachmentVerificationFfi,
}

impl From<MediaDownloadResult> for MediaDownloadResultFfi {
    fn from(value: MediaDownloadResult) -> Self {
        Self {
            verification: marmot_app::AttachmentVerification::of_bytes(
                &value.plaintext,
                &value.media_type,
                &value.file_name,
            )
            .into(),
            plaintext: value.plaintext,
            file_name: value.file_name,
            media_type: value.media_type,
            size_bytes: value.size_bytes,
        }
    }
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct MediaRecordFfi {
    pub message_id_hex: String,
    /// Position among the source message's `imeta` tags, rejected siblings
    /// included, so it matches the `attachment_index` of the same message's
    /// timeline `media` outcomes. `list_media` returns accepted attachments
    /// only; rejected ones appear on the timeline row.
    pub attachment_index: u32,
    pub direction: String,
    pub group_id_hex: String,
    pub sender: String,
    pub reference: MediaAttachmentReferenceFfi,
    pub caption: Option<String>,
    pub recorded_at: u64,
    pub received_at: u64,
}

pub(crate) fn media_records_ffi(messages: Vec<AppMessageRecord>) -> Vec<MediaRecordFfi> {
    let mut records = Vec::new();
    for message in messages {
        let caption = (!message.plaintext.is_empty()).then_some(message.plaintext.clone());
        let outcomes = media_attachment_outcomes_ffi(
            "media_records_ffi",
            marmot_app::media_attachment_outcomes_from_tags(
                &message.tags,
                message.source_epoch,
                false,
            ),
        );
        for outcome in outcomes {
            let MediaAttachmentOutcomeFfi::Accepted {
                attachment_index,
                reference,
            } = outcome
            else {
                continue;
            };
            records.push(MediaRecordFfi {
                message_id_hex: message.message_id_hex.clone(),
                attachment_index,
                direction: message.direction.clone(),
                group_id_hex: message.group_id_hex.clone(),
                sender: message.sender.clone(),
                reference,
                caption: caption.clone(),
                recorded_at: message.recorded_at,
                received_at: message.received_at,
            });
        }
    }
    records
}

/// Resolve a materialized timeline row's `media` metadata (`{ "imeta": [..] }`,
/// produced by the storage timeline projection) plus the message's own
/// `source_epoch` into ordered per-attachment outcomes.
///
/// Shares the exact `imeta` parsing, validation, and error mapping that
/// `list_media` and `parse_media_imeta_tag` apply, so a row's `media`, the
/// `list_media` records, and the explicit parser resolve identically for the
/// same message. A malformed entry is a `Rejected` outcome at its position; the
/// message still renders as text and valid siblings stay downloadable. A row
/// with no media yields an empty vec.
pub(crate) fn timeline_media_outcomes_ffi(
    media: &Option<serde_json::Value>,
    source_epoch: Option<u64>,
) -> Vec<MediaAttachmentOutcomeFfi> {
    media_attachment_outcomes_ffi(
        "timeline_media_outcomes_ffi",
        marmot_app::media_attachment_outcomes_from_media_json(media.as_ref(), source_epoch, false),
    )
}

#[cfg(test)]
mod tests {
    use super::super::media_fixtures::{accepted, imeta_metadata, imeta_tag};
    use super::*;

    #[test]
    fn file_debug_hides_paths() {
        let request = MediaFileUploadRequestFfi {
            attachments: vec![MediaFileUploadAttachmentRequestFfi {
                source_path: "/private/generated/source.bin".into(),
                expected_size: Some(987_654_321),
                file_name: "generated.bin".into(),
                media_type: "application/private-media-type".into(),
                dim: Some("private-dimensions".into()),
                thumbhash: Some("private-thumbhash".into()),
            }],
            caption: Some("private-caption".into()),
            send: true,
            blossom_server: Some("https://private-upload.example".into()),
            message_tags: vec![vec!["private-tag-name".into(), "private-tag-value".into()]],
        };
        let debug = format!("{request:?} {:?}", request.attachments[0]);
        assert!(debug.contains("attachments: 1") && debug.contains("send: true"));
        for sensitive in [
            "/private/generated",
            "generated.bin",
            "987654321",
            "application/private-media-type",
            "private-dimensions",
            "private-thumbhash",
            "private-caption",
            "https://private-upload.example",
            "private-tag-name",
            "private-tag-value",
        ] {
            assert!(!debug.contains(sensitive), "file debug leaked {sensitive}");
        }
    }

    /// The MIP-era shape Amethyst emitted before adopting the spec format.
    fn legacy_mip04_tag() -> Vec<String> {
        vec![
            "imeta".to_owned(),
            "url https://media.example/legacy-upload.bin".to_owned(),
            "blurhash LEHV6nWB2yk8pyo0adR*.7kCMdnj".to_owned(),
            "m image/jpeg".to_owned(),
            "filename photo.jpg".to_owned(),
            format!("x {}", "cd".repeat(32)),
            "n efefefefefefefefefefefef".to_owned(),
            "v mip04-v2".to_owned(),
        ]
    }

    fn message(tags: Vec<Vec<String>>) -> AppMessageRecord {
        AppMessageRecord {
            authority: None,
            message_id_hex: "aa".repeat(32),
            direction: "incoming".to_owned(),
            group_id_hex: "bb".repeat(32),
            sender: "alice".to_owned(),
            plaintext: "album caption".to_owned(),
            kind: 9,
            tags,
            source_epoch: Some(7),
            retention: None,
            recorded_at: 10,
            received_at: 11,
            insert_order: 0,
            invalidated: false,
            moderation_grant: false,
        }
    }

    fn rejected(outcome: &MediaAttachmentOutcomeFfi) -> (u32, &MediaAttachmentRejectionFfi) {
        match outcome {
            MediaAttachmentOutcomeFfi::Rejected {
                attachment_index,
                rejection,
            } => (*attachment_index, rejection),
            other => panic!("expected a rejected attachment, got {other:?}"),
        }
    }

    #[test]
    fn media_records_ffi_projects_ordered_multi_attachment_records() {
        let message = message(vec![
            imeta_tag(
                0x11,
                "image/png",
                "diagram.png",
                &["dim 800x600", "thumbhash 1QcSHQRnh493V4dIh4eXh1h4kJUI"],
            ),
            imeta_tag(0x22, "video/mp4", "clip.mp4", &["dim 1920x1080"]),
            imeta_tag(0x33, "audio/ogg", "voice.ogg", &[]),
        ]);

        let records = media_records_ffi(vec![message]);

        assert_eq!(records.len(), 3);
        assert_eq!(records[0].attachment_index, 0);
        assert_eq!(records[0].caption.as_deref(), Some("album caption"));
        assert_eq!(records[0].reference.media_type, "image/png");
        assert_eq!(records[0].reference.file_name, "diagram.png");
        assert_eq!(records[0].reference.source_epoch, 7);
        assert_eq!(records[0].reference.dim.as_deref(), Some("800x600"));
        assert_eq!(
            records[0].reference.thumbhash.as_deref(),
            Some("1QcSHQRnh493V4dIh4eXh1h4kJUI")
        );
        assert_eq!(records[1].attachment_index, 1);
        assert_eq!(records[1].reference.media_type, "video/mp4");
        assert_eq!(records[1].reference.file_name, "clip.mp4");
        assert_eq!(records[1].reference.dim.as_deref(), Some("1920x1080"));
        assert_eq!(records[2].attachment_index, 2);
        assert_eq!(records[2].reference.media_type, "audio/ogg");
        assert_eq!(records[2].reference.file_name, "voice.ogg");
    }

    #[test]
    fn media_records_ffi_keeps_tag_position_across_a_rejected_sibling() {
        // A rejected attachment is omitted from the downloadable list but still
        // consumes its index, so the record lines up with the timeline outcome
        // for the same message instead of silently renumbering.
        let message = message(vec![
            imeta_tag(0x11, "image/png", "first.png", &[]),
            legacy_mip04_tag(),
            imeta_tag(0x33, "audio/ogg", "third.ogg", &[]),
        ]);

        let records = media_records_ffi(vec![message]);

        assert_eq!(records.len(), 2);
        assert_eq!(records[0].attachment_index, 0);
        assert_eq!(records[0].reference.file_name, "first.png");
        assert_eq!(records[1].attachment_index, 2);
        assert_eq!(records[1].reference.file_name, "third.ogg");
    }

    #[test]
    fn timeline_media_outcomes_ffi_resolve_single_image() {
        let tag = imeta_tag(0x11, "image/png", "diagram.png", &["dim 800x600"]);
        let media = imeta_metadata(&[tag]);

        let outcomes = timeline_media_outcomes_ffi(&Some(media), Some(7));

        assert_eq!(outcomes.len(), 1);
        let (index, reference) = accepted(&outcomes[0]);
        assert_eq!(index, 0);
        assert_eq!(reference.media_type, "image/png");
        assert_eq!(reference.file_name, "diagram.png");
        assert_eq!(reference.source_epoch, 7);
        assert_eq!(reference.dim.as_deref(), Some("800x600"));
        assert_eq!(reference.version, EncryptedMediaVersionFfi::V1);
        assert_eq!(reference.locators.len(), 1);
    }

    #[test]
    fn timeline_media_outcomes_ffi_surface_v2_explicitly() {
        let mut tag = imeta_tag(0x11, "image/png", "diagram.png", &[]);
        tag[1] = "v encrypted-media-v2".to_owned();
        tag[2] = "locator blossom-v1 http://10.0.0.1/blob".to_owned();

        let outcomes = timeline_media_outcomes_ffi(&Some(imeta_metadata(&[tag])), Some(9));

        assert_eq!(outcomes.len(), 1);
        let (_, reference) = accepted(&outcomes[0]);
        assert_eq!(reference.version, EncryptedMediaVersionFfi::V2);
        assert_eq!(reference.source_epoch, 9);
    }

    #[test]
    fn timeline_media_outcomes_ffi_resolve_multi_attachment() {
        let media = imeta_metadata(&[
            imeta_tag(0x11, "image/png", "diagram.png", &[]),
            imeta_tag(0x22, "video/mp4", "clip.mp4", &[]),
            imeta_tag(0x33, "audio/ogg", "voice.ogg", &[]),
        ]);

        let outcomes = timeline_media_outcomes_ffi(&Some(media), Some(4));

        assert_eq!(outcomes.len(), 3);
        for (expected_index, (outcome, file_name)) in outcomes
            .iter()
            .zip(["diagram.png", "clip.mp4", "voice.ogg"])
            .enumerate()
        {
            let (index, reference) = accepted(outcome);
            assert_eq!(index, expected_index as u32);
            assert_eq!(reference.file_name, file_name);
            assert_eq!(reference.source_epoch, 4);
        }
    }

    #[test]
    fn timeline_media_outcomes_ffi_keep_rejected_siblings_in_order() {
        // Issue #1787: the host must be able to render [image][placeholder][image]
        // with a typed reason for the placeholder, never an empty list.
        let mut missing_nonce = imeta_tag(0x22, "video/mp4", "clip.mp4", &[]);
        missing_nonce.retain(|field| !field.starts_with("nonce "));
        let media = imeta_metadata(&[
            imeta_tag(0x11, "image/png", "ok.png", &[]),
            legacy_mip04_tag(),
            missing_nonce,
            imeta_tag(0x33, "audio/ogg", "voice.ogg", &[]),
        ]);

        let outcomes = timeline_media_outcomes_ffi(&Some(media), Some(1));

        assert_eq!(outcomes.len(), 4);
        let (index, reference) = accepted(&outcomes[0]);
        assert_eq!((index, reference.file_name.as_str()), (0, "ok.png"));
        let (index, rejection) = rejected(&outcomes[1]);
        assert_eq!(index, 1);
        assert_eq!(
            rejection.kind,
            MediaAttachmentRejectionKindFfi::UnsupportedFormat
        );
        assert!(rejection.detail.contains("version"), "{}", rejection.detail);
        assert!(
            !rejection.detail.contains("media.example"),
            "detail must not echo tag content: {}",
            rejection.detail
        );
        let (index, rejection) = rejected(&outcomes[2]);
        assert_eq!(index, 2);
        assert_eq!(
            rejection.kind,
            MediaAttachmentRejectionKindFfi::MissingField
        );
        assert!(rejection.detail.contains("nonce"), "{}", rejection.detail);
        let (index, reference) = accepted(&outcomes[3]);
        assert_eq!((index, reference.file_name.as_str()), (3, "voice.ogg"));
    }

    #[test]
    fn timeline_media_outcomes_ffi_report_undecodable_json_entries() {
        // Storage never writes these shapes, but a corrupt row must still tell
        // the host an attachment existed rather than vanishing.
        let media = serde_json::json!({
            "imeta": [imeta_tag(0x11, "image/png", "ok.png", &[]), 42, ["notimeta", "m image/png"]]
        });

        let outcomes = timeline_media_outcomes_ffi(&Some(media), Some(1));

        assert_eq!(outcomes.len(), 3);
        accepted(&outcomes[0]);
        for (position, outcome) in outcomes.iter().enumerate().skip(1) {
            let (index, rejection) = rejected(outcome);
            assert_eq!(index, position as u32);
            assert_eq!(
                rejection.kind,
                MediaAttachmentRejectionKindFfi::InvalidStructure
            );
        }

        let corrupt = serde_json::json!({ "imeta": "nope" });
        let outcomes = timeline_media_outcomes_ffi(&Some(corrupt), Some(1));
        assert_eq!(outcomes.len(), 1);
        let (index, rejection) = rejected(&outcomes[0]);
        assert_eq!(index, 0);
        assert_eq!(
            rejection.kind,
            MediaAttachmentRejectionKindFfi::InvalidStructure
        );
    }

    #[test]
    fn timeline_media_outcomes_ffi_empty_when_no_media() {
        assert!(timeline_media_outcomes_ffi(&None, Some(1)).is_empty());
        assert!(timeline_media_outcomes_ffi(&Some(serde_json::json!({})), Some(1)).is_empty());
    }

    #[test]
    fn timeline_media_outcomes_match_list_media_for_same_message() {
        let mut broken = imeta_tag(0x44, "image/webp", "broken.webp", &[]);
        broken.push("m image/jpeg".to_owned());
        let tags = vec![
            vec!["p".to_owned(), "cc".repeat(32)],
            imeta_tag(
                0x11,
                "image/png",
                "diagram.png",
                &["dim 800x600", "thumbhash abc"],
            ),
            broken,
            imeta_tag(0x22, "video/mp4", "clip.mp4", &["dim 1920x1080"]),
        ];
        let imeta: Vec<Vec<String>> = tags
            .iter()
            .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
            .cloned()
            .collect();

        let from_list: Vec<(u32, MediaAttachmentReference)> =
            media_records_ffi(vec![message(tags)])
                .into_iter()
                .map(|record| (record.attachment_index, record.reference.into()))
                .collect();
        let from_row: Vec<(u32, MediaAttachmentReference)> =
            timeline_media_outcomes_ffi(&Some(imeta_metadata(&imeta)), Some(7))
                .into_iter()
                .filter_map(|outcome| match outcome {
                    MediaAttachmentOutcomeFfi::Accepted {
                        attachment_index,
                        reference,
                    } => Some((attachment_index, reference.into())),
                    MediaAttachmentOutcomeFfi::Rejected { .. } => None,
                })
                .collect();

        assert_eq!(from_list, from_row);
        assert_eq!(
            from_list
                .iter()
                .map(|(index, _)| *index)
                .collect::<Vec<_>>(),
            vec![0, 2]
        );
    }

    #[test]
    fn media_attachment_reference_ffi_round_trips_non_image_type() {
        let ffi = MediaAttachmentReferenceFfi {
            locators: vec![MediaLocatorFfi {
                kind: "blossom-v1".to_owned(),
                value: format!("https://media.example/{}.bin", hex::encode([0x44; 32])),
            }],
            ciphertext_sha256: hex::encode([0x44; 32]),
            plaintext_sha256: hex::encode([0x45; 32]),
            nonce_hex: hex::encode([0x46; 12]),
            file_name: "brief.pdf".to_owned(),
            media_type: "application/pdf".to_owned(),
            version: EncryptedMediaVersionFfi::V2,
            source_epoch: 42,
            source_epoch_identity: Some("ab".repeat(32)),
            dim: None,
            thumbhash: None,
            display_name: String::new(),
        };

        let app: MediaAttachmentReference = ffi.clone().into();
        let round_trip = MediaAttachmentReferenceFfi::try_from(app).unwrap();

        assert_eq!(round_trip.locators.len(), 1);
        assert_eq!(round_trip.locators[0].kind, "blossom-v1");
        assert_eq!(round_trip.media_type, "application/pdf");
        assert_eq!(round_trip.file_name, "brief.pdf");
        assert_eq!(round_trip.version, EncryptedMediaVersionFfi::V2);
        assert_eq!(round_trip.source_epoch, 42);
        assert_eq!(
            round_trip.source_epoch_identity.as_deref(),
            Some("ab".repeat(32).as_str())
        );
    }

    #[test]
    fn media_attachment_reference_ffi_rejects_unsupported_internal_version_without_panicking() {
        let mut app: MediaAttachmentReference = MediaAttachmentReferenceFfi {
            locators: vec![MediaLocatorFfi {
                kind: "blossom-v1".to_owned(),
                value: format!("https://media.example/{}.bin", hex::encode([0x44; 32])),
            }],
            ciphertext_sha256: hex::encode([0x44; 32]),
            plaintext_sha256: hex::encode([0x45; 32]),
            nonce_hex: hex::encode([0x46; 12]),
            file_name: "brief.pdf".to_owned(),
            media_type: "application/pdf".to_owned(),
            version: EncryptedMediaVersionFfi::V2,
            source_epoch: 42,
            source_epoch_identity: None,
            dim: None,
            thumbhash: None,
            display_name: String::new(),
        }
        .into();
        app.version = "future-media-version".to_owned();

        assert!(matches!(
            MediaAttachmentReferenceFfi::try_from(app.clone()),
            Err(AppError::InvalidAppMessagePayload(details)) if details == "media version is not supported"
        ));
        // The outcome conversion keeps the attachment visible with a typed
        // reason instead of dropping it.
        let outcome = MediaAttachmentOutcomeFfi::from(MediaAttachmentOutcome::Accepted {
            attachment_index: 3,
            reference: Box::new(app),
        });
        let (index, rejection) = rejected(&outcome);
        assert_eq!(index, 3);
        assert_eq!(
            rejection.kind,
            MediaAttachmentRejectionKindFfi::UnsupportedFormat
        );
    }

    #[test]
    fn rejection_kind_ffi_round_trips_and_displays_stable_labels() {
        use MediaAttachmentRejectionKind as Native;
        use MediaAttachmentRejectionKindFfi as Host;
        for (kind, ffi, label) in [
            (
                Native::InvalidStructure,
                Host::InvalidStructure,
                "invalid_structure",
            ),
            (
                Native::UnsupportedFormat,
                Host::UnsupportedFormat,
                "unsupported_format",
            ),
            (Native::MissingField, Host::MissingField, "missing_field"),
            (
                Native::DuplicateField,
                Host::DuplicateField,
                "duplicate_field",
            ),
            (
                Native::MalformedField,
                Host::MalformedField,
                "malformed_field",
            ),
        ] {
            assert_eq!(Host::from(kind), ffi);
            assert_eq!(Native::from(ffi), kind);
            assert_eq!(ffi.to_string(), label);
        }
    }
}

pub(crate) mod attachment_resume;
pub(crate) mod attachment_type;
pub(crate) mod audit;
pub(crate) mod avatar;
pub(crate) mod avatar_files;
use std::time::{Duration, Instant};

use bytes::Bytes;
use cgka_traits::app_components::{
    BLOSSOM_LOCATOR_KIND_V1, ENCRYPTED_MEDIA_FORMAT_V1, ENCRYPTED_MEDIA_FORMAT_V2,
    GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
    canonicalize_marmot_media_type,
};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use rand::Rng as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde_json::Value;
use sha2::{Digest, Sha256};
use transport_nostr_peeler::MarmotNostrSigner;

use crate::image_inspect::ImageFormat;
use crate::{AppError, ChatListAttachmentKind, SendSummary};
use marmot_observability::AppPerformanceOperation;
use marmot_observability::PerformanceRecorder;

mod blossom;
pub(crate) mod crypto;
#[cfg(test)]
pub(crate) use blossom::{BoundedDnsLookupPool, fetch_blossom_file_with_transport};
#[cfg(test)]
pub(crate) use crypto::{derive_media_file_key, media_aad};
pub(crate) mod file_transfer;
pub(crate) mod handoff;
pub(crate) mod image_sanitize;
pub(crate) mod legacy_migration;
pub(crate) mod mirror;
pub(crate) mod outgoing;
pub(crate) mod storage_compaction;
pub(crate) mod streaming_aead;
pub(crate) use crypto::media_hash_from_reference;
pub(crate) use crypto::{MediaKey, media_file_key_for_reference};
mod group_image;
mod host_safety;
mod upload_retry;

pub(crate) use blossom::{
    RatchetTreeHeadStatus, UploadRules, blossom_upload_endpoint_allowed, delete_blossom_blob,
    delete_ratchet_tree_blob, head_ratchet_tree_blob, ratchet_tree_upload_endpoint_allowed,
    upload_blossom_blob, upload_ratchet_tree_blob, usable_deployment_fetch_endpoints,
};
use blossom::{blossom_content_hash_from_url, upload_blossom_blob_with_content_type};
use crypto::{
    canonical_media_type_v1, canonical_media_type_v2, media_nonce_from_reference,
    validate_sha256_hex,
};
#[cfg(not(test))]
use crypto::{derive_media_file_key, media_aad};
pub(crate) use host_safety::parse_profile_image_fetch_url;
pub(crate) use host_safety::usable_ratchet_tree_blossom_urls;
pub(crate) use host_safety::validate_blossom_fetch_url;
use host_safety::validate_locator;

pub use blossom::MAX_ENCRYPTED_MEDIA_BLOB_BYTES;
#[cfg(test)]
pub(crate) use blossom::fetch_blossom_blob;
pub(crate) use blossom::{
    BlossomHttpTransport, PublicImageFetchError, RatchetTreeBlobFetchResult, blossom_blob_url,
    fetch_blossom_blob_limited, fetch_public_image_limited, fetch_ratchet_tree_blob,
};
pub use group_image::{MAX_GROUP_IMAGE_BYTES, MAX_GROUP_IMAGE_DIMENSION, MAX_GROUP_IMAGE_PIXELS};
pub(crate) use group_image::{
    decrypt_group_image_blob, fetch_group_image_with_transport, prepare_group_image_upload,
    upload_group_image, upload_prepared_group_image,
};
pub(crate) use host_safety::is_loopback_http_endpoint;

/// Feature-gated transport handle for the repository media backlog benchmark.
///
/// This surface is excluded from normal app artifacts and deliberately exposes
/// only the same fetch path used by encrypted-media downloads.
#[cfg(feature = "media-benchmarks")]
#[derive(Clone)]
pub struct MediaDownloadBenchmarkTransport(BlossomHttpTransport);

#[cfg(feature = "media-benchmarks")]
impl MediaDownloadBenchmarkTransport {
    /// Create one transport whose vetted exact-origin clients can be reused.
    pub fn new() -> Self {
        Self(BlossomHttpTransport::new(true))
    }

    /// Create a loopback transport with scaled production deadlines.
    ///
    /// This is benchmark-only so wall-clock regression scenarios can exercise
    /// the real locator policy without waiting for minute-scale production
    /// bounds. App artifacts cannot construct a custom transport policy.
    pub fn with_timeouts(
        startup_timeout: std::time::Duration,
        transfer_timeout: std::time::Duration,
    ) -> Self {
        Self(BlossomHttpTransport::for_benchmark(
            startup_timeout,
            transfer_timeout,
        ))
    }

    /// Fetch one bounded blob through the production download transport.
    pub async fn fetch(&self, url: &str) -> Result<Vec<u8>, AppError> {
        blossom::fetch_blossom_blob_with_transport(url, &self.0).await
    }

    /// Fetch one bounded blob while recording only the production transport's
    /// fixed, aggregate phase metrics for the repository benchmark.
    pub async fn fetch_with_telemetry(
        &self,
        url: &str,
        telemetry: &crate::AppPerformanceTelemetry,
    ) -> Result<Vec<u8>, AppError> {
        let telemetry = PerformanceRecorder::from(telemetry);
        blossom::fetch_blossom_blob_with_observer(url, &self.0, Some(&telemetry)).await
    }

    /// Fetch one integrity-bound blob through the ordered production locator path.
    pub async fn fetch_candidates(
        &self,
        locators: Vec<String>,
        ciphertext_sha256: String,
        telemetry: &crate::AppPerformanceTelemetry,
    ) -> Result<Vec<u8>, AppError> {
        let telemetry = PerformanceRecorder::from(telemetry);
        let reference = MediaAttachmentReference {
            locators: locators
                .into_iter()
                .map(|value| MediaLocator {
                    kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                    value,
                })
                .collect(),
            ciphertext_sha256,
            plaintext_sha256: "00".repeat(32),
            nonce_hex: "00".repeat(12),
            file_name: "benchmark.bin".to_owned(),
            media_type: "application/octet-stream".to_owned(),
            version: ENCRYPTED_MEDIA_FORMAT_V1.to_owned(),
            dim: None,
            thumbhash: None,
            source_epoch: 0,
            source_epoch_identity: None,
        };
        fetch_encrypted_media_blob(
            &reference,
            &[],
            &[],
            true,
            &[BLOSSOM_LOCATOR_KIND_V1.to_owned()],
            &self.0,
            Some(&telemetry),
            None,
        )
        .await
        .map_err(AttachmentDownloadFailure::into_error)
    }
}

#[cfg(feature = "media-benchmarks")]
impl Default for MediaDownloadBenchmarkTransport {
    fn default() -> Self {
        Self::new()
    }
}

/// Validate and compact the latest-message encrypted-media metadata for the
/// chat-list surface. Raw tags and metadata never cross the app boundary.
///
/// A rejected attachment still counts as an attachment and classifies as
/// `File` (the generic glyph): the timeline renders a placeholder for it, so
/// the list preview must not describe the same message as text-only
/// (mdk#1787). Its media type is not trusted for classification because the
/// tag failed validation.
pub(crate) fn classify_chat_list_attachments(
    media_json: Option<&str>,
) -> (Option<ChatListAttachmentKind>, u32) {
    // A stored container that no longer parses is corruption, not "no media":
    // keep it as a JSON string so the shared projection reports one
    // undecodable attachment instead of a text-only preview.
    let media = media_json.map(|raw| {
        serde_json::from_str::<Value>(raw).unwrap_or_else(|_| Value::String(raw.to_owned()))
    });
    let mut kinds = Vec::new();
    for outcome in media_attachment_outcomes_from_media_json(media.as_ref(), None, false) {
        let MediaAttachmentOutcome::Accepted { reference, .. } = outcome else {
            kinds.push(ChatListAttachmentKind::File);
            continue;
        };
        let media_type = reference.media_type.to_ascii_lowercase();
        let kind = if media_type.starts_with("image/") {
            ChatListAttachmentKind::Photo
        } else if media_type.starts_with("video/") {
            ChatListAttachmentKind::Video
        } else if media_type.starts_with("audio/") {
            ChatListAttachmentKind::Audio
        } else {
            ChatListAttachmentKind::File
        };
        kinds.push(kind);
    }

    let count = u32::try_from(kinds.len()).unwrap_or(u32::MAX);
    let Some(first) = kinds.first().copied() else {
        return (None, 0);
    };
    let kind = if kinds.iter().all(|candidate| *candidate == first) {
        first
    } else {
        ChatListAttachmentKind::Mixed
    };
    (Some(kind), count)
}

/// Maximum profile-image upload and dial-safe download size (10 MiB).
pub(crate) const MAX_PROFILE_IMAGE_BYTES: usize = 10 * 1024 * 1024;
/// Frozen legacy format label. New code chooses a version from group state.
pub const ENCRYPTED_MEDIA_VERSION: &str = ENCRYPTED_MEDIA_FORMAT_V1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptedMediaVersion {
    V1,
    V2,
}

impl EncryptedMediaVersion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => ENCRYPTED_MEDIA_FORMAT_V1,
            Self::V2 => ENCRYPTED_MEDIA_FORMAT_V2,
        }
    }

    pub(crate) const fn component_id(self) -> u16 {
        match self {
            Self::V1 => GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            Self::V2 => GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
        }
    }

    pub fn parse(value: &str) -> Result<Self, AppError> {
        match value {
            ENCRYPTED_MEDIA_FORMAT_V1 => Ok(Self::V1),
            ENCRYPTED_MEDIA_FORMAT_V2 => Ok(Self::V2),
            _ => Err(AppError::InvalidAppMessagePayload(
                "media version is not supported".into(),
            )),
        }
    }
}

#[cfg(test)]
pub(crate) async fn upload_profile_image(
    image: &[u8],
    media_type: &str,
    server: &str,
    signer: &dyn MarmotNostrSigner,
) -> Result<String, AppError> {
    upload_profile_image_with_policy(image, media_type, server, signer, false).await
}

pub(crate) async fn upload_profile_image_with_policy(
    image: &[u8],
    media_type: &str,
    server: &str,
    signer: &dyn MarmotNostrSigner,
    allow_loopback_http: bool,
) -> Result<String, AppError> {
    if image.is_empty() {
        return Err(AppError::BlobStore("profile image cannot be empty".into()));
    }
    if image.len() > MAX_PROFILE_IMAGE_BYTES {
        return Err(AppError::BlobStore(
            "profile image exceeds 10 MiB limit".into(),
        ));
    }
    let media_type = canonicalize_marmot_media_type(media_type)
        .map_err(|_| AppError::BlobStore("profile image has an invalid media type".into()))?;
    let (expected_format, extension) = match media_type.as_str() {
        "image/jpeg" | "image/jpg" => (ImageFormat::Jpeg, ".jpg"),
        "image/png" => (ImageFormat::Png, ".png"),
        "image/webp" => (ImageFormat::WebP, ".webp"),
        "image/gif" => (ImageFormat::Gif, ".gif"),
        _ => {
            return Err(AppError::BlobStore(
                "profile image must be JPEG, PNG, WebP, or GIF".into(),
            ));
        }
    };
    if ImageFormat::detect(image) != Some(expected_format) {
        return Err(AppError::BlobStore(
            "profile image bytes do not match the declared media type".into(),
        ));
    }
    let sanitized = image_sanitize::sanitize_image_bytes(image).map_err(|err| {
        AppError::BlobStore(format!("profile image is invalid: {}", err.message()))
    })?;
    if sanitized.len() > MAX_PROFILE_IMAGE_BYTES {
        return Err(AppError::BlobStore(
            "profile image exceeds 10 MiB limit".into(),
        ));
    }
    let hash_hex = hex::encode(Sha256::digest(sanitized.as_ref()));
    let url = upload_blossom_blob_with_content_type(
        server,
        Bytes::copy_from_slice(sanitized.as_ref()),
        &hash_hex,
        signer,
        &BlossomHttpTransport::new(allow_loopback_http),
        &media_type,
        Some(extension),
    )
    .await?;
    let parsed = url::Url::parse(&url)
        .map_err(|_| AppError::BlobStore("upload returned an invalid image URL".into()))?;
    host_safety::validate_blossom_fetch_url(&parsed, allow_loopback_http)
        .map_err(|_| AppError::BlobStore("upload returned an unsafe image URL".into()))?;
    Ok(url)
}

fn normalize_profile_image_max_bytes(max_bytes: u64) -> Result<u64, AppError> {
    if max_bytes == 0 {
        return Err(AppError::InvalidAppMessagePayload(
            "profile image max_bytes must be positive".into(),
        ));
    }
    let ceiling = MAX_PROFILE_IMAGE_BYTES as u64;
    if max_bytes > ceiling {
        return Err(AppError::InvalidAppMessagePayload(format!(
            "profile image max_bytes exceeds {ceiling} byte ceiling"
        )));
    }
    Ok(max_bytes)
}

/// Fetch one untrusted kind:0 profile `picture` URL with MDK dial-safe HTTPS
/// policy (pinned public resolution, bounded redirects, and streaming limits).
/// Account-less: callers check the block list first
/// (`MarmotAppRuntime::download_profile_image`, mdk#4230).
pub(crate) async fn download_profile_image(
    url: String,
    max_bytes: u64,
) -> Result<Vec<u8>, AppError> {
    let max_bytes = normalize_profile_image_max_bytes(max_bytes)?;
    blossom::fetch_profile_image(&url, max_bytes).await
}

#[cfg(test)]
pub(crate) async fn download_profile_image_with_test_loopback(
    url: String,
    max_bytes: u64,
) -> Result<Vec<u8>, AppError> {
    let max_bytes = normalize_profile_image_max_bytes(max_bytes)?;
    blossom::fetch_profile_image_with_loopback(&url, max_bytes).await
}

/// Stable category of an encrypted-media attachment rejection.
///
/// Hosts branch on this instead of parsing error strings. The categories are
/// part of the binding contract: add variants, never renumber or repurpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MediaAttachmentRejectionKind {
    /// The entry is not a decodable encrypted-media `imeta` tag: it is not an
    /// array of strings, its first element is not `imeta`, a known field has
    /// no value, or a `locator` lacks its `kind value` pair.
    InvalidStructure,
    /// The `v` field is absent or names a media format this client does not
    /// implement. Legacy MIP-era shapes and future versions land here, so a
    /// host can say "unsupported attachment format" rather than "corrupt".
    UnsupportedFormat,
    /// A required field (`locator`, `ciphertext_sha256`, `plaintext_sha256`,
    /// `nonce`, `m`, `filename`) is absent or empty.
    MissingField,
    /// A single-occurrence field appears more than once. Rejected rather than
    /// resolved first- or last-wins because `m`, `filename`, and
    /// `plaintext_sha256` feed key derivation and the AEAD AAD.
    DuplicateField,
    /// A present field has an invalid value: non-hex or wrong-length hashes or
    /// nonce, an unparseable/unsafe locator URL, a Blossom URL that does not
    /// commit to the ciphertext hash, a non-canonical media type, an invalid
    /// filename, or a forbidden `blurhash`.
    MalformedField,
}

impl MediaAttachmentRejectionKind {
    /// Stable snake_case label shared by fixtures, CLI output, and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidStructure => "invalid_structure",
            Self::UnsupportedFormat => "unsupported_format",
            Self::MissingField => "missing_field",
            Self::DuplicateField => "duplicate_field",
            Self::MalformedField => "malformed_field",
        }
    }
}

/// Why one `imeta` attachment was rejected by the shared strict parser.
///
/// `detail` is presentation text for hosts and never echoes tag content
/// (URLs, filenames, hashes, media types). Tracing must log only `kind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaAttachmentRejection {
    pub kind: MediaAttachmentRejectionKind,
    pub detail: String,
}

impl MediaAttachmentRejection {
    fn new(kind: MediaAttachmentRejectionKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    fn structure(detail: impl Into<String>) -> Self {
        Self::new(MediaAttachmentRejectionKind::InvalidStructure, detail)
    }

    fn unsupported(detail: impl Into<String>) -> Self {
        Self::new(MediaAttachmentRejectionKind::UnsupportedFormat, detail)
    }

    fn missing(detail: impl Into<String>) -> Self {
        Self::new(MediaAttachmentRejectionKind::MissingField, detail)
    }

    fn duplicate(detail: impl Into<String>) -> Self {
        Self::new(MediaAttachmentRejectionKind::DuplicateField, detail)
    }

    fn malformed(detail: impl Into<String>) -> Self {
        Self::new(MediaAttachmentRejectionKind::MalformedField, detail)
    }

    /// Reclassify a helper's `AppError` as a malformed-field rejection, keeping
    /// only its privacy-safe inner message.
    fn malformed_from(err: AppError) -> Self {
        Self::malformed(match err {
            AppError::InvalidAppMessagePayload(detail)
            | AppError::InvalidEncryptedMedia(detail) => detail,
            other => other.to_string(),
        })
    }
}

impl std::fmt::Display for MediaAttachmentRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl From<MediaAttachmentRejection> for AppError {
    fn from(rejection: MediaAttachmentRejection) -> Self {
        Self::MediaAttachmentRejected(rejection)
    }
}

/// One `imeta` attachment of a message, in tag order, either parsed or
/// rejected. `attachment_index` is the position among the message's `imeta`
/// tags (not among the accepted ones), so hosts can render an ordered mix of
/// media and placeholders and correlate with `list_media` records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediaAttachmentOutcome {
    Accepted {
        attachment_index: u32,
        reference: Box<MediaAttachmentReference>,
    },
    Rejected {
        attachment_index: u32,
        rejection: MediaAttachmentRejection,
    },
}

impl MediaAttachmentOutcome {
    fn from_result(
        index: usize,
        result: Result<MediaAttachmentReference, MediaAttachmentRejection>,
    ) -> Self {
        let attachment_index = u32::try_from(index).unwrap_or(u32::MAX);
        match result {
            Ok(reference) => Self::Accepted {
                attachment_index,
                reference: Box::new(reference),
            },
            Err(rejection) => Self::Rejected {
                attachment_index,
                rejection,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MediaLocator {
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MediaAttachmentReference {
    pub locators: Vec<MediaLocator>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub nonce_hex: String,
    pub file_name: String,
    pub media_type: String,
    pub version: String,
    pub source_epoch: u64,
    /// Local provenance from this device's upload. Preserve it when saving or
    /// returning a reference for a send. Never serialized into an `imeta` tag.
    /// Received and legacy references have none and require a fresh upload
    /// before they can be sent; their download semantics are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_epoch_identity: Option<String>,
    pub dim: Option<String>,
    pub thumbhash: Option<String>,
}

impl MediaAttachmentReference {
    /// Provenance retained only by local upload/reference round trips.
    pub(crate) fn upload_epoch_pin(&self) -> Option<cgka_traits::EpochPin> {
        let identity = hex::decode(self.source_epoch_identity.as_deref()?).ok()?;
        Some(cgka_traits::EpochPin {
            epoch: cgka_traits::EpochId(self.source_epoch),
            identity: identity.try_into().ok()?,
        })
    }

    /// Structurally validate the reference. This is the ingest check: a
    /// reference is invalid ONLY for structural reasons (bad hashes/nonce, no
    /// locator, a locator with an empty kind/value or an unparseable URL, empty
    /// filename, bad MIME type, wrong/absent version). Per encrypted-media.md
    /// Validation, a well-formed locator whose kind is out of the group policy
    /// or unsupported by this client makes that locator UNFETCHABLE, not the
    /// reference invalid: media is authenticated by its `ciphertext_sha256` /
    /// `plaintext_sha256` + AEAD independent of the locator, so the locator
    /// cannot forge content and MUST NOT drop the containing message. Policy is
    /// applied at fetch time (see `fetch_encrypted_media_blob`) and before
    /// emitting an outbound reference (see `validate_outbound`).
    ///
    /// `allow_loopback_http` gates ONLY cleartext-`http` loopback Blossom
    /// locators (the dev/test escape hatch, driven by
    /// `MarmotAppConfig::allow_loopback_blob_endpoints`); private, link-local,
    /// documentation, IPv6-transition, and multicast hosts are rejected
    /// regardless of its value.
    ///
    /// Every failure is a typed [`MediaAttachmentRejection`]; callers that
    /// need an [`AppError`] convert with `?` and get
    /// [`AppError::MediaAttachmentRejected`].
    pub(crate) fn validate(
        &self,
        allow_loopback_http: bool,
    ) -> Result<(), MediaAttachmentRejection> {
        let version = EncryptedMediaVersion::parse(&self.version)
            .map_err(|_| MediaAttachmentRejection::unsupported("media version is not supported"))?;
        validate_sha256_hex(&self.ciphertext_sha256, "media ciphertext_sha256")
            .map_err(MediaAttachmentRejection::malformed_from)?;
        validate_sha256_hex(&self.plaintext_sha256, "media plaintext_sha256")
            .map_err(MediaAttachmentRejection::malformed_from)?;
        let nonce = hex::decode(&self.nonce_hex)
            .map_err(|_| MediaAttachmentRejection::malformed("media nonce must be hex"))?;
        if nonce.len() != 12 {
            return Err(MediaAttachmentRejection::malformed(
                "media nonce must be 12 bytes",
            ));
        }
        if self.locators.is_empty() {
            return Err(MediaAttachmentRejection::missing(
                "media attachment must include at least one locator",
            ));
        }
        for locator in &self.locators {
            validate_locator(locator, version, allow_loopback_http)
                .map_err(MediaAttachmentRejection::malformed_from)?;
            // The blossom content-hash binding is Blossom-specific integrity, like
            // the host-safety check in `validate_locator`: a `blossom-v1` locator
            // URL MUST carry the ciphertext hash so the fetched blob is the one
            // this reference commits to. A non-Blossom locator is never fetched by
            // this client and carries no such URL convention, so it is subject only
            // to the structural checks above and stays merely unfetchable.
            if version == EncryptedMediaVersion::V1 && locator.kind == BLOSSOM_LOCATOR_KIND_V1 {
                let locator_hash =
                    blossom_content_hash_from_url(&locator.value).ok_or_else(|| {
                        MediaAttachmentRejection::malformed(
                            "Blossom locator URL must include the encrypted blob hash",
                        )
                    })?;
                if !locator_hash.eq_ignore_ascii_case(&self.ciphertext_sha256) {
                    return Err(MediaAttachmentRejection::malformed(
                        "Blossom locator hash does not match media reference",
                    ));
                }
            }
        }
        validate_file_name(&self.file_name, version)
            .map_err(MediaAttachmentRejection::malformed_from)?;
        match version {
            EncryptedMediaVersion::V1 => {
                canonical_media_type_v1(&self.media_type)
                    .map_err(MediaAttachmentRejection::malformed_from)?;
            }
            EncryptedMediaVersion::V2 => {
                let canonical = canonical_media_type_v2(&self.media_type)
                    .map_err(MediaAttachmentRejection::malformed_from)?;
                if canonical != self.media_type {
                    return Err(MediaAttachmentRejection::malformed(
                        "media type is not canonical for encrypted-media-v2",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validate an OUTBOUND reference this client is about to emit against the
    /// group's actual `allowed_locator_kinds`. Unlike ingest validation (which is
    /// purely structural — an out-of-policy locator only makes the attachment
    /// unfetchable, never invalid), the sender MUST NOT emit a reference whose
    /// locator kind its own group policy forbids, since receivers would skip it
    /// as unfetchable. This enforces structural validity AND policy membership
    /// for every locator. An empty `allowed` set falls back to the `blossom-v1`
    /// default (see `locator_kind_allowed`).
    pub(crate) fn validate_outbound(
        &self,
        expected_version: EncryptedMediaVersion,
        allowed_locator_kinds: &[String],
        allow_loopback_http: bool,
    ) -> Result<(), AppError> {
        self.validate(allow_loopback_http)?;
        if self.version != expected_version.as_str() {
            return Err(AppError::InvalidEncryptedMedia(format!(
                "group requires {} references",
                expected_version.as_str()
            )));
        }
        // Ingest still accepts noncanonical V1 `m` values for legacy wire
        // compatibility, but the checked outbound builder must emit the
        // canonical stored form exactly (same rule V2 already enforces in
        // `validate`).
        if expected_version == EncryptedMediaVersion::V1 {
            let canonical = canonical_media_type_v1(&self.media_type)?;
            if canonical != self.media_type {
                return Err(AppError::InvalidAppMessagePayload(
                    "media type is not canonical for encrypted-media-v1".into(),
                ));
            }
        }
        for locator in &self.locators {
            if !locator_kind_allowed(&locator.kind, allowed_locator_kinds) {
                return Err(AppError::InvalidEncryptedMedia(
                    "media locator kind is not allowed by the group policy".into(),
                ));
            }
        }
        Ok(())
    }

    /// Build the exact authenticated `imeta` tag for this reference after
    /// validating it against the target group's selected media version and
    /// locator policy.
    ///
    /// Host-facing callers must use this checked builder instead of formatting
    /// `imeta` fields themselves. In particular, the `version` carried by the
    /// reference cannot be used to smuggle a V1 reference into a V2 group (or
    /// vice versa).
    pub fn build_imeta_tag(
        &self,
        expected_version: EncryptedMediaVersion,
        allowed_locator_kinds: &[String],
        allow_loopback_http: bool,
    ) -> Result<Vec<String>, AppError> {
        self.validate_outbound(expected_version, allowed_locator_kinds, allow_loopback_http)?;
        Ok(self.imeta_tag())
    }

    pub(crate) fn imeta_tag(&self) -> Vec<String> {
        let mut tag = vec!["imeta".to_owned(), format!("v {}", self.version)];
        tag.extend(
            self.locators
                .iter()
                .map(|locator| format!("locator {} {}", locator.kind, locator.value)),
        );
        tag.extend([
            format!("ciphertext_sha256 {}", self.ciphertext_sha256),
            format!("plaintext_sha256 {}", self.plaintext_sha256),
            format!("nonce {}", self.nonce_hex),
            format!("m {}", self.media_type),
            format!("filename {}", self.file_name),
        ]);
        // Optional wire fields are emitted whenever they are present. `Some("")`
        // and `None` are distinct authenticated inputs; omitting a present-empty
        // value would make build -> parse lossy.
        if let Some(dim) = self.dim.as_deref() {
            tag.push(format!("dim {}", dim));
        }
        if let Some(thumbhash) = self.thumbhash.as_deref() {
            tag.push(format!("thumbhash {}", thumbhash));
        }
        tag
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaUploadAttachmentRequest {
    pub file_name: String,
    pub media_type: String,
    pub plaintext: Vec<u8>,
    pub dim: Option<String>,
    pub thumbhash: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaUploadRequest {
    pub attachments: Vec<MediaUploadAttachmentRequest>,
    pub caption: Option<String>,
    pub send: bool,
    /// Optional explicit single-server Blossom override. Bypassing endpoint
    /// failover and deployment mirroring, it uploads only to that server (the
    /// group policy must still allow `blossom-v1` locators). When absent, MDK
    /// preserves usable `blossom-v1` group endpoints strictly in group policy
    /// order for the primary upload (falling back to usable deployment media
    /// endpoints only if every usable group endpoint fails) and runs a bounded,
    /// best-effort mirror of the same ciphertext and ephemeral upload key to a
    /// receiver-fetchable deployment server (preferring one also in group
    /// endpoints) whenever the winning primary server is outside that set.
    pub blossom_server: Option<String>,
    /// Extra tags on the sent kind-9, e.g. NIP-30 `emoji`. `imeta` is rejected.
    pub message_tags: Vec<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MediaUploadAttachmentResult {
    pub reference: MediaAttachmentReference,
    pub encrypted_size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaUploadResult {
    pub attachments: Vec<MediaUploadAttachmentResult>,
    pub sent: Option<SendSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaDownloadResult {
    pub plaintext: Vec<u8>,
    pub file_name: String,
    pub media_type: String,
    pub size_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct MediaOperationPolicy<'a> {
    pub(crate) version: EncryptedMediaVersion,
    pub(crate) default_endpoints: &'a [crate::AppBlobEndpoint],
    pub(crate) mirror_trusted_endpoints: &'a [crate::AppBlobEndpoint],
    pub(crate) allowed_locator_kinds: &'a [String],
    pub(crate) allow_loopback_http: bool,
}

/// Encrypts and uploads an in-memory batch. A send stages each body in the
/// media store first (mdk#2314); this never keeps a copy of its own. The caller
/// settles the returned mirror batch.
#[cfg(test)]
pub(crate) async fn upload_encrypted_media(
    request: MediaUploadRequest,
    source_epoch: u64,
    media_secret: &[u8],
    policy: MediaOperationPolicy<'_>,
    transport: &BlossomHttpTransport,
) -> Result<(MediaUploadResult, mirror::MirrorBatch), AppError> {
    upload_encrypted_media_with_audit(request, source_epoch, media_secret, policy, transport, None)
        .await
}

#[cfg(test)]
pub(crate) async fn upload_encrypted_media_with_audit(
    request: MediaUploadRequest,
    source_epoch: u64,
    media_secret: &[u8],
    policy: MediaOperationPolicy<'_>,
    transport: &BlossomHttpTransport,
    audit: Option<&audit::AttachmentAuditRecorder>,
) -> Result<(MediaUploadResult, mirror::MirrorBatch), AppError> {
    upload_encrypted_media_with_audit_and_control(
        request,
        source_epoch,
        media_secret,
        policy,
        transport,
        audit,
        std::sync::Arc::default(),
    )
    .await
}

pub(crate) async fn upload_encrypted_media_with_audit_and_control(
    request: MediaUploadRequest,
    source_epoch: u64,
    media_secret: &[u8],
    policy: MediaOperationPolicy<'_>,
    transport: &BlossomHttpTransport,
    audit: Option<&audit::AttachmentAuditRecorder>,
    control: std::sync::Arc<file_transfer::MediaFileTransferControl>,
) -> Result<(MediaUploadResult, mirror::MirrorBatch), AppError> {
    let started = Instant::now();
    if request.attachments.is_empty() {
        let err =
            AppError::InvalidEncryptedMedia("media upload requires at least one attachment".into());
        if let Some(audit) = audit {
            let (stage, category) = audit::classify_upload_error(&err);
            audit.record_upload(audit::UploadAuditOutcome {
                endpoint_url: None,
                stage,
                outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                failure_category: Some(category),
                http_status: None,
                payload_bytes: None,
                duration_ms: audit::elapsed_ms(started),
            });
        }
        return Err(err);
    }
    if !locator_kind_allowed(BLOSSOM_LOCATOR_KIND_V1, policy.allowed_locator_kinds) {
        let err = AppError::InvalidEncryptedMedia(
            "media locator kind is not allowed by the group policy".into(),
        );
        if let Some(audit) = audit {
            audit.record_upload(audit::UploadAuditOutcome {
                endpoint_url: None,
                stage: marmot_forensics::AttachmentUploadStage::Auth,
                outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                failure_category: Some(marmot_forensics::AttachmentFailureCategory::PolicyBlocked),
                http_status: None,
                payload_bytes: None,
                duration_ms: audit::elapsed_ms(started),
            });
        }
        return Err(err);
    }
    if let Err(err) = validate_media_upload_batch(&request.attachments) {
        if let Some(audit) = audit {
            let (stage, category) = audit::classify_upload_error(&err);
            audit.record_upload(audit::UploadAuditOutcome {
                endpoint_url: None,
                stage,
                outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                failure_category: Some(category),
                http_status: None,
                payload_bytes: None,
                duration_ms: audit::elapsed_ms(started),
            });
        }
        return Err(err);
    }
    let targets = match upload_targets(request.blossom_server, policy) {
        Ok(targets) => targets,
        Err(err) => {
            if let Some(audit) = audit {
                let (_, category) = audit::classify_upload_error(&err);
                audit.record_upload(audit::UploadAuditOutcome {
                    endpoint_url: None,
                    stage: marmot_forensics::AttachmentUploadStage::Auth,
                    outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                    failure_category: Some(category),
                    http_status: None,
                    payload_bytes: None,
                    duration_ms: audit::elapsed_ms(started),
                });
            }
            return Err(err);
        }
    };
    let mut mirrors = mirror::MirrorBatch::new(
        transport,
        UploadRules::Bytes,
        policy.allow_loopback_http,
        audit.cloned(),
    );
    let mut attachments = Vec::with_capacity(request.attachments.len());
    for attachment in request.attachments {
        if let Err(err) = control.check() {
            if let Some(audit) = audit {
                audit.record_upload(audit::UploadAuditOutcome {
                    endpoint_url: None,
                    stage: marmot_forensics::AttachmentUploadStage::Http,
                    outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                    failure_category: Some(marmot_forensics::AttachmentFailureCategory::Cancelled),
                    http_status: None,
                    payload_bytes: None,
                    duration_ms: 0,
                });
            }
            return Err(err);
        }
        attachments.push(
            upload_encrypted_media_attachment(
                attachment,
                source_epoch,
                media_secret,
                &targets,
                &mut mirrors,
                policy,
                transport,
                audit,
                std::sync::Arc::clone(&control),
            )
            .await?,
        );
    }
    Ok((
        MediaUploadResult {
            attachments,
            sent: None,
        },
        mirrors,
    ))
}

/// Resolved default Blossom upload plan when `blossom_server` is `None` (mdk#4626):
/// - `primary` preserves usable `blossom-v1` group endpoints strictly in group
///   policy order (so cross-deployment receivers that trust the group's first
///   endpoint keep automatic fetch even when the group also lists a second
///   server shared with the sender's deployment), followed by remaining usable
///   deployment `new_group_media_endpoints` (in deployment order) only as
///   outage failover when every usable group endpoint fails or none exist.
/// - `mirror_trusted` holds the active deployment's receiver-fetchable
///   `new_group_media_endpoints` (validated with V2 base-URL rules and `.bin`
///   fetch length before deriving paths so a successful mirror is always
///   auto-fetchable by same-deployment receivers), preferring any deployment
///   server that also appears in the group's usable endpoints (in group order)
///   ahead of remaining deployment servers (in deployment order). When the
///   winning `primary` server is not in `mirror_trusted`, MDK best-effort
///   mirrors the exact same ciphertext (with the same ephemeral upload key) to
///   a server in `mirror_trusted` within [`mirror::BatchMirrorBudget`], skipping
///   mirroring entirely if the winning primary server is already in
///   `mirror_trusted`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DefaultUploadPlan {
    pub(crate) primary: Vec<crate::AppBlobEndpoint>,
    pub(crate) mirror_trusted: Vec<crate::AppBlobEndpoint>,
}

pub(crate) fn resolve_default_upload_plan(
    trusted_endpoints: &[crate::AppBlobEndpoint],
    group_endpoints: &[crate::AppBlobEndpoint],
    allow_loopback_http: bool,
) -> DefaultUploadPlan {
    let mut trusted_mirror_by_key = std::collections::HashMap::new();
    let mut trusted_mirror_in_order = Vec::new();
    let mut trusted_fallback_in_order = Vec::new();
    let mut seen_fallback = std::collections::HashSet::new();
    for endpoint in trusted_endpoints {
        if endpoint.locator_kind != BLOSSOM_LOCATOR_KIND_V1 {
            continue;
        }
        if let Some(key) = blossom::canonical_deployment_blossom_mirror_upload_url(
            &endpoint.base_url,
            allow_loopback_http,
        ) {
            if !trusted_mirror_by_key.contains_key(&key) {
                trusted_mirror_by_key.insert(key.clone(), endpoint.clone());
                trusted_mirror_in_order.push((key.clone(), endpoint.clone()));
            }
            if seen_fallback.insert(key.clone()) {
                trusted_fallback_in_order.push((key, endpoint.clone()));
            }
            continue;
        }
        if let Some(key) = blossom::canonical_deployment_blossom_upload_url(
            &endpoint.base_url,
            allow_loopback_http,
        ) && seen_fallback.insert(key.clone())
        {
            trusted_fallback_in_order.push((key, endpoint.clone()));
        }
    }

    let mut seen_primary = std::collections::HashSet::new();
    let mut primary = Vec::new();
    let mut mirror_trusted = Vec::new();
    let mut seen_mirror = std::collections::HashSet::new();
    for endpoint in group_endpoints {
        if endpoint.locator_kind != BLOSSOM_LOCATOR_KIND_V1 {
            continue;
        }
        let Some(key) =
            blossom::canonical_group_blossom_upload_url(&endpoint.base_url, allow_loopback_http)
        else {
            continue;
        };
        if !seen_primary.insert(key.clone()) {
            continue;
        }
        primary.push(endpoint.clone());
        // Prefer receiver-fetchable deployment servers that also appear in the
        // group's own endpoint list as mirror targets ahead of off-group
        // deployment servers.
        if let Some(trusted_endpoint) = trusted_mirror_by_key.get(&key)
            && seen_mirror.insert(key)
        {
            mirror_trusted.push(trusted_endpoint.clone());
        }
    }

    for (key, endpoint) in trusted_mirror_in_order {
        if seen_mirror.insert(key) {
            mirror_trusted.push(endpoint);
        }
    }
    for (key, endpoint) in trusted_fallback_in_order {
        if seen_primary.insert(key) {
            primary.push(endpoint);
        }
    }

    DefaultUploadPlan {
        primary,
        mirror_trusted,
    }
}

/// Ordered Blossom primary upload candidates and optional best-effort
/// deployment mirror candidates for an attachment batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UploadTargets {
    pub(crate) primary: Vec<String>,
    pub(crate) mirror_trusted: Vec<String>,
}

/// The Blossom servers an upload tries: an explicit single-server override
/// (no failover, no mirroring), or the resolved default primary and
/// best-effort deployment mirror endpoints.
pub(crate) fn upload_targets(
    explicit: Option<String>,
    policy: MediaOperationPolicy<'_>,
) -> Result<UploadTargets, AppError> {
    let targets = match explicit {
        Some(server) => UploadTargets {
            primary: vec![server],
            mirror_trusted: Vec::new(),
        },
        None => UploadTargets {
            primary: policy
                .default_endpoints
                .iter()
                .map(|endpoint| endpoint.base_url.clone())
                .collect(),
            mirror_trusted: policy
                .mirror_trusted_endpoints
                .iter()
                .map(|endpoint| endpoint.base_url.clone())
                .collect(),
        },
    };
    if targets.primary.is_empty() {
        return Err(AppError::InvalidEncryptedMedia(
            "no usable Blossom endpoint is configured for upload".into(),
        ));
    }
    Ok(targets)
}

/// Validate the existing aggregate upload bound independently of optional retention.
pub(crate) fn validate_media_upload_batch(
    attachments: &[MediaUploadAttachmentRequest],
) -> Result<(), AppError> {
    validate_media_upload_batch_lengths(
        attachments
            .iter()
            .map(|attachment| attachment.plaintext.len() as u64),
    )
}

fn validate_media_upload_batch_lengths(
    lengths: impl IntoIterator<Item = u64>,
) -> Result<(), AppError> {
    let max_plaintext_bytes = MAX_ENCRYPTED_MEDIA_BLOB_BYTES - 16;
    let total_plaintext_bytes = lengths.into_iter().try_fold(0_u64, u64::checked_add);
    if total_plaintext_bytes.is_none_or(|total| total > max_plaintext_bytes) {
        return Err(AppError::InvalidEncryptedMedia(format!(
            "media upload batch exceeds {max_plaintext_bytes} bytes"
        )));
    }
    Ok(())
}

pub(crate) fn sanitize_attachment_plaintext_in_place(
    plaintext: &mut Vec<u8>,
) -> Result<(), AppError> {
    match image_sanitize::sanitize_attachment_bytes(plaintext)
        .map_err(|err| AppError::InvalidEncryptedMedia(err.message().into()))?
    {
        std::borrow::Cow::Borrowed(_) => Ok(()),
        std::borrow::Cow::Owned(cleaned) => {
            *plaintext = cleaned;
            Ok(())
        }
    }
}

impl outgoing::OutgoingDescriptor {
    pub(crate) fn build_reference(
        &self,
        policy: MediaOperationPolicy<'_>,
        source_epoch: u64,
        nonce: [u8; 12],
        plaintext_hash: [u8; 32],
        ciphertext_sha256: &str,
        url: String,
    ) -> Result<MediaAttachmentReference, AppError> {
        let reference = MediaAttachmentReference {
            locators: vec![MediaLocator {
                kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                value: url,
            }],
            ciphertext_sha256: ciphertext_sha256.to_owned(),
            plaintext_sha256: hex::encode(plaintext_hash),
            nonce_hex: hex::encode(nonce),
            file_name: self.file_name.clone(),
            media_type: self.media_type.clone(),
            version: policy.version.as_str().to_owned(),
            source_epoch,
            source_epoch_identity: None,
            dim: self.dim.clone(),
            thumbhash: self.thumbhash.clone(),
        };
        // The reference we just built carries a single `blossom-v1` locator. Validate
        // it against the group's ACTUAL `allowed_locator_kinds` and outbound rules
        // inside the failover loop so an invalid descriptor URL from one server fails
        // over cleanly rather than aborting the whole send.
        reference.validate_outbound(
            policy.version,
            policy.allowed_locator_kinds,
            policy.allow_loopback_http,
        )?;
        Ok(reference)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "attachment encryption and Blossom failover take distinct inputs and optional audit handle"
)]
async fn upload_encrypted_media_attachment(
    mut request: MediaUploadAttachmentRequest,
    source_epoch: u64,
    media_secret: &[u8],
    targets: &UploadTargets,
    mirrors: &mut mirror::MirrorBatch,
    policy: MediaOperationPolicy<'_>,
    transport: &BlossomHttpTransport,
    audit: Option<&audit::AttachmentAuditRecorder>,
    control: std::sync::Arc<file_transfer::MediaFileTransferControl>,
) -> Result<MediaUploadAttachmentResult, AppError> {
    let encrypt_started = Instant::now();
    let raw_len = request.plaintext.len() as u64;
    type EncryptedUploadPayload = (outgoing::OutgoingDescriptor, [u8; 32], [u8; 12], Vec<u8>);
    let encrypted = (|| -> Result<EncryptedUploadPayload, AppError> {
        if request.plaintext.is_empty() {
            return Err(AppError::InvalidEncryptedMedia(
                "media plaintext cannot be empty".into(),
            ));
        }
        validate_media_plaintext_len(request.plaintext.len() as u64)?;
        sanitize_attachment_plaintext_in_place(&mut request.plaintext)?;
        validate_media_plaintext_len(request.plaintext.len() as u64)?;
        let descriptor = outgoing::OutgoingDescriptor::new(
            request.file_name,
            &request.media_type,
            request.dim,
            request.thumbhash,
            policy.version,
        )?;
        let plaintext_hash: [u8; 32] = Sha256::digest(&request.plaintext).into();
        let mut nonce = [0_u8; 12];
        UnwrapErr(SysRng).fill_bytes(&mut nonce);
        let file_key = derive_media_file_key(
            media_secret,
            policy.version,
            &plaintext_hash,
            &descriptor.media_type,
            &descriptor.file_name,
        )?;
        let aad = media_aad(
            policy.version,
            &plaintext_hash,
            &descriptor.media_type,
            &descriptor.file_name,
        );
        let cipher = ChaCha20Poly1305::new_from_slice(&file_key)
            .map_err(|_| AppError::InvalidEncryptedMedia("invalid media key length".into()))?;
        let mut encrypted = request.plaintext;
        cipher
            .encrypt_in_place((&nonce).into(), &aad, &mut encrypted)
            .map_err(|_| AppError::InvalidEncryptedMedia("media encryption failed".into()))?;
        Ok((descriptor, plaintext_hash, nonce, encrypted))
    })();
    let (descriptor, plaintext_hash, nonce, encrypted) = match encrypted {
        Ok(ok) => ok,
        Err(err) => {
            if let Some(audit) = audit {
                audit.record_upload_error(
                    None,
                    Some(marmot_forensics::AttachmentUploadStage::Encrypt),
                    &err,
                    Some(raw_len),
                    encrypt_started,
                );
            }
            return Err(err);
        }
    };
    let encrypted_size_bytes = encrypted.len() as u64;
    let ciphertext_digest: [u8; 32] = Sha256::digest(&encrypted).into();
    let ciphertext_sha256 = hex::encode(ciphertext_digest);
    let encrypted_bytes = Bytes::from(encrypted);
    // One identity for this ciphertext across primary failover and deployment mirroring.
    let upload_keys = nostr::prelude::Keys::generate();
    let mut tried_keys = std::collections::HashSet::new();
    let mut passes = upload_retry::UploadPasses::new(targets.primary.len());
    let (winning_server, reference) = 'upload: loop {
        for (idx, server) in targets.primary.iter().enumerate() {
            if !passes.admits(idx) {
                continue;
            }
            if let Some(key) =
                blossom::canonical_group_blossom_upload_url(server, policy.allow_loopback_http)
            {
                tried_keys.insert(key);
            }
            if let Err(err) = control.check() {
                if let Some(audit) = audit {
                    audit.record_upload(audit::UploadAuditOutcome {
                        endpoint_url: None,
                        stage: marmot_forensics::AttachmentUploadStage::Http,
                        outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                        failure_category: Some(
                            marmot_forensics::AttachmentFailureCategory::Cancelled,
                        ),
                        http_status: None,
                        payload_bytes: Some(encrypted_size_bytes),
                        duration_ms: 0,
                    });
                }
                return Err(err);
            }
            let attempt_started = Instant::now();
            let outcome = match blossom::upload_blossom_attachment(
                server,
                encrypted_bytes.clone(),
                ciphertext_digest,
                &upload_keys,
                transport,
                std::sync::Arc::clone(&control),
            )
            .await
            {
                Ok(success) => match descriptor.build_reference(
                    policy,
                    source_epoch,
                    nonce,
                    plaintext_hash,
                    &ciphertext_sha256,
                    success.url,
                ) {
                    Ok(reference) => Ok((success.status, reference)),
                    Err(err) => {
                        let (_, category) = audit::classify_upload_error(&err);
                        Err(upload_retry::UploadFailure::verify(
                            err,
                            Some(success.status),
                            category,
                        ))
                    }
                },
                Err(failure) => Err(failure),
            };
            match outcome {
                Ok((status, reference)) => {
                    if let Some(audit) = audit {
                        audit.record_upload(audit::UploadAuditOutcome {
                            endpoint_url: Some(server.as_str()),
                            stage: marmot_forensics::AttachmentUploadStage::Verify,
                            outcome: marmot_forensics::AttachmentUploadStatus::Succeeded,
                            failure_category: None,
                            http_status: Some(status),
                            payload_bytes: Some(encrypted_size_bytes),
                            duration_ms: audit::elapsed_ms(attempt_started),
                        });
                    }
                    break 'upload (server.as_str(), reference);
                }
                Err(failure) => {
                    if let Some(audit) = audit {
                        audit.record_upload(audit::UploadAuditOutcome {
                            endpoint_url: Some(server.as_str()),
                            stage: failure.stage,
                            outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                            failure_category: Some(failure.category),
                            http_status: failure.status,
                            payload_bytes: Some(encrypted_size_bytes),
                            duration_ms: audit::elapsed_ms(attempt_started),
                        });
                    }
                    if let Err(err) = control.check() {
                        if failure.category
                            != marmot_forensics::AttachmentFailureCategory::Cancelled
                            && let Some(audit) = audit
                        {
                            audit.record_upload(audit::UploadAuditOutcome {
                                endpoint_url: None,
                                stage: marmot_forensics::AttachmentUploadStage::Http,
                                outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                                failure_category: Some(
                                    marmot_forensics::AttachmentFailureCategory::Cancelled,
                                ),
                                http_status: None,
                                payload_bytes: Some(encrypted_size_bytes),
                                duration_ms: 0,
                            });
                        }
                        return Err(err);
                    }
                    passes.record(idx, &failure);
                }
            }
        }
        let again = tokio::select! {
            again = passes.next(|| {}) => again,
            () = control.cancelled() => false,
        };
        if let Err(err) = control.check() {
            if let Some(audit) = audit {
                audit.record_upload(audit::UploadAuditOutcome {
                    endpoint_url: None,
                    stage: marmot_forensics::AttachmentUploadStage::Http,
                    outcome: marmot_forensics::AttachmentUploadStatus::Failed,
                    failure_category: Some(marmot_forensics::AttachmentFailureCategory::Cancelled),
                    http_status: None,
                    payload_bytes: Some(encrypted_size_bytes),
                    duration_ms: 0,
                });
            }
            return Err(err);
        }
        if !again {
            return Err(passes.into_error());
        }
    };
    mirrors
        .push(
            winning_server,
            &tried_keys,
            &targets.mirror_trusted,
            upload_keys,
            std::future::ready(Ok(blossom::FileUploadBody::from_bytes(
                encrypted_bytes,
                ciphertext_digest,
            ))),
        )
        .await;
    Ok(MediaUploadAttachmentResult {
        encrypted_size_bytes,
        reference,
    })
}

fn validate_media_plaintext_len(plaintext_bytes: u64) -> Result<(), AppError> {
    let max_plaintext_bytes = MAX_ENCRYPTED_MEDIA_BLOB_BYTES - 16;
    if plaintext_bytes > max_plaintext_bytes {
        return Err(AppError::InvalidEncryptedMedia(format!(
            "media plaintext exceeds {max_plaintext_bytes} bytes"
        )));
    }
    Ok(())
}

/// Uploads one history bundle's ciphertext (mdk#2628 4.2c) to the first of
/// `servers` that takes it, authorized by a fresh ephemeral keypair per
/// ciphertext bundle (independent of the sending account), and returns that
/// server.
pub(crate) async fn upload_history_blob(
    servers: &[String],
    ciphertext: Bytes,
    hash_hex: &str,
    transport: &BlossomHttpTransport,
) -> Result<String, AppError> {
    // One identity for this ciphertext, independent of the sending account.
    let upload_keys = nostr::prelude::Keys::generate();
    let mut timed_out = false;
    for server in servers {
        match upload_blossom_blob(
            server,
            ciphertext.clone(),
            hash_hex,
            &upload_keys,
            transport,
        )
        .await
        {
            Ok(_) => return Ok(server.clone()),
            Err(error) => timed_out |= matches!(error, AppError::MediaUploadTimedOut),
        }
    }
    Err(if timed_out {
        AppError::MediaUploadTimedOut
    } else {
        AppError::BlobStore("history blob upload failed for all Blossom servers".into())
    })
}

/// Fetches one history bundle's ciphertext from the Blossom server `server`
/// at its SHA-256 `hash`, through the dial-safe transport, reading at most
/// `max_bytes`. Other bytes than `hash` names are refused.
pub(crate) async fn fetch_history_blob(
    server: &str,
    hash: &[u8; 32],
    max_bytes: u64,
    transport: &BlossomHttpTransport,
) -> Result<Vec<u8>, AppError> {
    let url = blossom::blossom_blob_url_with_extension(server, &hex::encode(hash), None);
    let transport = transport.clone().with_download_limit(max_bytes);
    let ciphertext = blossom::fetch_blossom_blob_limited_with_transport(&url, &transport).await?;
    if <[u8; 32]>::from(Sha256::digest(&ciphertext)) != *hash {
        return Err(AppError::BlobStore(
            "history blob does not match its hash".into(),
        ));
    }
    Ok(ciphertext)
}

fn upload_error_summary(err: &AppError) -> String {
    match err {
        AppError::BlobStore(message)
        | AppError::InvalidEncryptedMedia(message)
        | AppError::InvalidAppMessagePayload(message)
        | AppError::UnsafeMediaFetch(message) => message.clone(),
        AppError::MediaUploadTimedOut => "request timed out".to_owned(),
        // `upload_blossom_blob` should currently surface upload failures through
        // the privacy-scrubbed variants above. Keep this fallback as a defensive
        // catch-all only; do not route URL-bearing transport errors here without
        // first adding an explicit scrubbed summary arm.
        other => other.to_string(),
    }
}

#[cfg(test)]
pub(crate) async fn download_encrypted_media(
    reference: MediaAttachmentReference,
    media_secret: &[u8],
    fallback_endpoints: &[crate::AppBlobEndpoint],
    allowed_locator_kinds: &[String],
    allow_loopback_blob_endpoints: bool,
) -> Result<MediaDownloadResult, AppError> {
    let transport = BlossomHttpTransport::new(allow_loopback_blob_endpoints);
    download_encrypted_media_with_transport(
        reference,
        MediaKey::EpochSecret(media_secret),
        fallback_endpoints,
        allowed_locator_kinds,
        &transport,
        None,
    )
    .await
}

/// Retry policy internal to acquisition. The public API retains its established
/// structural / unfetchable / download-failed error classes.
#[derive(Debug)]
pub(crate) enum AttachmentDownloadFailure {
    Retry(AppError),
    Stop(AppError),
    /// The remote server answered HTTP 404 (blob absent at this locator).
    MissingBlob(AppError),
    SizeLimit(AppError, u64),
    /// Automatic fetch under `TrustedServersOnly` found no blob on any trusted
    /// deployment endpoint, while untrusted group/sender locators exist.
    /// `missing_on_trusted` is true only when trusted endpoints answered with a
    /// missing-blob status (HTTP 404) rather than integrity or other terminal
    /// protocol errors.
    UntrustedHost {
        error: AppError,
        missing_on_trusted: bool,
    },
    /// Explicit acquisitions select a file sink before buffering a large body.
    FileRequired,
    /// Free disk cannot cover the publication reserve. `headroom` is the free
    /// space beyond the policy reserve a retried attempt needs. The job parks
    /// with its checkpoints instead of retrying on a timer.
    StorageBlocked {
        headroom: u64,
    },
}
impl From<AppError> for AttachmentDownloadFailure {
    fn from(error: AppError) -> Self {
        Self::Retry(error)
    }
}
impl AttachmentDownloadFailure {
    pub(crate) fn into_error(self) -> AppError {
        match self {
            Self::Retry(error)
            | Self::Stop(error)
            | Self::MissingBlob(error)
            | Self::SizeLimit(error, _)
            | Self::UntrustedHost { error, .. } => error,
            Self::FileRequired => {
                AppError::MediaDownloadFailed("file-backed download required".into())
            }
            Self::StorageBlocked { .. } => {
                AppError::BlobStore("insufficient disk space for attachment publication".into())
            }
        }
    }
}

/// Download, authenticate, decrypt, and verify one attachment while optionally
/// recording only reviewed aggregate phase outcomes.
#[cfg(test)]
pub(crate) async fn download_encrypted_media_with_transport(
    reference: MediaAttachmentReference,
    key: MediaKey<'_>,
    fallback_endpoints: &[crate::AppBlobEndpoint],
    allowed_locator_kinds: &[String],
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
) -> Result<MediaDownloadResult, AppError> {
    download_encrypted_media_classified(
        reference,
        key,
        fallback_endpoints,
        allowed_locator_kinds,
        transport,
        telemetry,
    )
    .await
    .map_err(AttachmentDownloadFailure::into_error)
}

#[cfg(test)]
pub(crate) async fn download_encrypted_media_classified(
    reference: MediaAttachmentReference,
    key: MediaKey<'_>,
    fallback_endpoints: &[crate::AppBlobEndpoint],
    allowed_locator_kinds: &[String],
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
) -> Result<MediaDownloadResult, AttachmentDownloadFailure> {
    download_encrypted_media_classified_with_policy(
        reference,
        key,
        &[],
        fallback_endpoints,
        true,
        allowed_locator_kinds,
        transport,
        telemetry,
    )
    .await
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "download pipeline takes trusted endpoints, fallback endpoints, and host policy explicitly"
)]
pub(crate) async fn download_encrypted_media_classified_with_policy(
    reference: MediaAttachmentReference,
    key: MediaKey<'_>,
    trusted_endpoints: &[crate::AppBlobEndpoint],
    fallback_endpoints: &[crate::AppBlobEndpoint],
    allow_untrusted_locators: bool,
    allowed_locator_kinds: &[String],
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
) -> Result<MediaDownloadResult, AttachmentDownloadFailure> {
    download_encrypted_media_classified_with_policy_and_observation(
        reference,
        key,
        trusted_endpoints,
        fallback_endpoints,
        allow_untrusted_locators,
        allowed_locator_kinds,
        transport,
        telemetry,
        None,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "download pipeline takes trusted endpoints, fallback endpoints, host policy, and optional audit observation explicitly"
)]
pub(crate) async fn download_encrypted_media_classified_with_policy_and_observation(
    reference: MediaAttachmentReference,
    key: MediaKey<'_>,
    trusted_endpoints: &[crate::AppBlobEndpoint],
    fallback_endpoints: &[crate::AppBlobEndpoint],
    allow_untrusted_locators: bool,
    allowed_locator_kinds: &[String],
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    audit_observation: Option<&audit::DownloadObservationHandle>,
) -> Result<MediaDownloadResult, AttachmentDownloadFailure> {
    // Structural validation only: an out-of-policy or client-unsupported locator
    // is judged at fetch time below, where it degrades to an unfetchable outcome
    // rather than a hard "corrupt reference" error.
    reference
        .validate(transport.allow_loopback_http)
        .map_err(|e| {
            audit::record_download_failure_category(
                audit_observation,
                marmot_forensics::AttachmentFailureCategory::Validation,
            );
            AttachmentDownloadFailure::Stop(e.into())
        })?;
    let version = EncryptedMediaVersion::parse(&reference.version).map_err(|err| {
        audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::Validation,
        );
        AttachmentDownloadFailure::Stop(err)
    })?;
    let encrypted = fetch_encrypted_media_blob(
        &reference,
        trusted_endpoints,
        fallback_endpoints,
        allow_untrusted_locators,
        allowed_locator_kinds,
        transport,
        telemetry,
        audit_observation,
    )
    .await?;
    let plaintext_hash = media_hash_from_reference(&reference).map_err(|err| {
        audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::Validation,
        );
        AttachmentDownloadFailure::Stop(err)
    })?;
    let media_type = match version {
        EncryptedMediaVersion::V1 => canonical_media_type_v1(&reference.media_type),
        EncryptedMediaVersion::V2 => canonical_media_type_v2(&reference.media_type),
    }
    .map_err(|err| {
        audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::Validation,
        );
        AttachmentDownloadFailure::Stop(err)
    })?;
    let nonce = media_nonce_from_reference(&reference).map_err(|err| {
        audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::Validation,
        );
        AttachmentDownloadFailure::Stop(err)
    })?;
    let file_key = zeroize::Zeroizing::new(
        key.file_key(version, &plaintext_hash, &media_type, &reference.file_name)
            .map_err(|e| {
                audit::record_download_failure_category(
                    audit_observation,
                    marmot_forensics::AttachmentFailureCategory::Crypto,
                );
                AttachmentDownloadFailure::Stop(media_download_failure(e))
            })?,
    );
    let aad = media_aad(version, &plaintext_hash, &media_type, &reference.file_name);
    if let Some(resume) = &transport.resume {
        resume.phase(3).await?;
    }
    let decrypt_started = Instant::now();
    let mut plaintext = encrypted;
    let decrypted = ChaCha20Poly1305::new_from_slice(file_key.as_slice())
        .map_err(|_| "invalid media key length")
        .and_then(|cipher| {
            cipher
                .decrypt_in_place((&nonce).into(), &aad, &mut plaintext)
                .map_err(|_| "media decryption failed")
        });
    record_media_download_phase(
        telemetry,
        AppPerformanceOperation::MediaDownloadDecrypt,
        decrypt_started,
        decrypted.is_ok(),
    );
    decrypted.map_err(|detail| {
        audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::IntegrityMismatch,
        );
        AttachmentDownloadFailure::Stop(AppError::MediaDownloadFailed(detail.into()))
    })?;
    if let Some(resume) = &transport.resume {
        resume.phase(4).await?;
    }
    let plaintext_verify_started = Instant::now();
    let actual_plaintext_hash: [u8; 32] = Sha256::digest(&plaintext).into();
    let verified = actual_plaintext_hash == plaintext_hash;
    record_media_download_phase(
        telemetry,
        AppPerformanceOperation::MediaDownloadPlaintextVerify,
        plaintext_verify_started,
        verified,
    );
    if !verified {
        audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::IntegrityMismatch,
        );
        return Err(AttachmentDownloadFailure::Stop(
            AppError::MediaDownloadFailed("media plaintext hash does not match reference".into()),
        ));
    }
    // Wipe verified plaintext if the receipt await fails or its task is cancelled.
    // On success, ownership moves into the publication result below.
    let mut plaintext = zeroize::Zeroizing::new(plaintext);
    if let Some(resume) = &transport.resume {
        resume.completed_body(plaintext.len()).await?;
    }
    let plaintext = std::mem::take(&mut *plaintext);
    Ok(MediaDownloadResult {
        size_bytes: plaintext.len() as u64,
        plaintext,
        file_name: reference.file_name,
        media_type,
    })
}

/// Compare downloaded ciphertext with the reference hash before decryption.
fn encrypted_media_hash_matches(encrypted: &[u8], expected_hash: &str) -> bool {
    hex::encode(Sha256::digest(encrypted)).eq_ignore_ascii_case(expected_hash)
}

/// Try ordered locators under one deadline and record aggregate phase totals.
#[cfg(test)]
async fn fetch_encrypted_media_blob_with_observer(
    reference: &MediaAttachmentReference,
    fallback_endpoints: &[crate::AppBlobEndpoint],
    allowed_locator_kinds: &[String],
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
) -> Result<Vec<u8>, AppError> {
    fetch_encrypted_media_blob(
        reference,
        &[],
        fallback_endpoints,
        true,
        allowed_locator_kinds,
        transport,
        telemetry,
        None,
    )
    .await
    .map_err(AttachmentDownloadFailure::into_error)
}

#[expect(
    clippy::too_many_arguments,
    reason = "ordered Blossom fetch takes policy, transport, telemetry, and optional audit observation"
)]
async fn fetch_encrypted_media_blob(
    reference: &MediaAttachmentReference,
    trusted_endpoints: &[crate::AppBlobEndpoint],
    fallback_endpoints: &[crate::AppBlobEndpoint],
    allow_untrusted_locators: bool,
    allowed_locator_kinds: &[String],
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    audit_observation: Option<&audit::DownloadObservationHandle>,
) -> Result<Vec<u8>, AttachmentDownloadFailure> {
    // Fetchability is judged against CURRENT policy + current client support.
    // This client only fetches `blossom-v1`, so if the group's current policy
    // does not allow `blossom-v1` there is no fetchable locator and the
    // reference degrades to unfetchable (not invalid): the reference may still
    // be valid and the message delivered, only the blob is unreachable here.
    if !locator_kind_allowed(BLOSSOM_LOCATOR_KIND_V1, allowed_locator_kinds) {
        audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
        );
        return Err(
            AppError::MediaUnfetchable("media reference has no supported locators".into()).into(),
        );
    }
    // Host safety is client destination policy, judged before any dial: a
    // loopback-HTTP candidate is valid component state but unusable in a
    // production build, and a private/link-local/special-use literal host is
    // never dialed. Skip such candidates rather than GETting them. The
    // candidate may come from a remote-admin policy endpoint or a
    // sender-chosen locator, so the gate applies to both. What survives is
    // fetchable under policy; anything that then fails is a download failure.
    let safe_candidates = |allow_untrusted| {
        let mut candidates = encrypted_media_fetch_candidates_with_policy(
            reference,
            trusted_endpoints,
            fallback_endpoints,
            allow_untrusted,
        );
        candidates.retain(|candidate| {
            url::Url::parse(candidate).is_ok_and(|url| {
                validate_blossom_fetch_url(&url, transport.allow_loopback_http).is_ok()
            })
        });
        candidates
    };
    let candidates = safe_candidates(allow_untrusted_locators);
    if candidates.is_empty() {
        audit::record_download_failure_category(
            audit_observation,
            marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
        );
        return Err(
            AppError::MediaUnfetchable("media reference has no supported locators".into()).into(),
        );
    }
    let mut last_error = None;
    let mut retryable_failure = false;
    let mut size_failure = None;
    let mut integrity_failure = false;
    let mut terminal_failure = false;
    let mut saw_not_found = false;
    let mut saw_other_terminal = false;
    let mut candidate_observations = Vec::new();
    let expected_hash = &reference.ciphertext_sha256;
    let candidate_count = candidates.len();
    let download_deadline = tokio::time::Instant::now() + transport.transfer_timeout();
    for (index, candidate) in candidates.into_iter().enumerate() {
        let candidate_started = Instant::now();
        let candidate_obs = audit::new_candidate_download_observation(audit_observation);
        audit::record_download_endpoint(candidate_obs.as_ref(), &candidate);
        // A URL that commits to a different blob cannot serve this
        // reference: the locator is unusable, so this candidate is
        // unfetchable rather than a failed download.
        let mismatch = match blossom_content_hash_from_url(&candidate) {
            Some(hash) if hash.eq_ignore_ascii_case(expected_hash) => None,
            Some(_) => Some("Blossom locator hash does not match media reference"),
            None => Some("Blossom locator URL did not include encrypted blob hash"),
        };
        if let Some(reason) = mismatch {
            audit::record_download_failure_category(
                candidate_obs.as_ref(),
                marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
            );
            candidate_observations.push(audit::CandidateDownloadObservation {
                kind: audit::CandidateFailureKind::PolicyRefusal,
                outcome: audit::snapshot_download_observation(candidate_obs.as_ref()),
            });
            record_candidate_failure(&mut last_error, AppError::MediaUnfetchable(reason.into()));
            record_locator_failover_if_needed(telemetry, candidate_started, index, candidate_count);
            continue;
        }
        if download_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .is_zero()
        {
            audit::replace_download_observation(
                audit_observation,
                audit::AttachmentEndpointOutcome {
                    endpoint_url: None,
                    http_status: None,
                    failure_category: Some(marmot_forensics::AttachmentFailureCategory::Timeout),
                },
            );
            return Err(AppError::MediaDownloadFailed("media download timed out".into()).into());
        }
        let now = tokio::time::Instant::now();
        let candidate_deadline = progressing_candidate_deadline(
            now,
            download_deadline,
            index + 1 < candidate_count,
            transport.fallback_reserve(),
        );
        let redirect_origins = (!allow_untrusted_locators).then(|| {
            trusted_endpoints
                .iter()
                .map(|endpoint| endpoint.base_url.clone())
                .collect::<Vec<_>>()
        });
        let fetched = blossom::fetch_blossom_blob_classified_until_with_origins_and_observation(
            &candidate,
            transport,
            telemetry,
            candidate_deadline,
            redirect_origins,
            candidate_obs.as_ref(),
        )
        .await;
        match fetched {
            Ok(blob) => {
                let bytes = blob.bytes;
                if let Some(resume) = &transport.resume {
                    resume.phase(2).await?;
                }
                let verify_started = Instant::now();
                let matches = encrypted_media_hash_matches(&bytes, expected_hash);
                record_media_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadCiphertextVerify,
                    verify_started,
                    matches,
                );
                if matches {
                    audit::replace_download_observation(
                        audit_observation,
                        audit::snapshot_download_observation(candidate_obs.as_ref()),
                    );
                    return Ok(bytes);
                }
                audit::record_download_failure_category(
                    candidate_obs.as_ref(),
                    marmot_forensics::AttachmentFailureCategory::IntegrityMismatch,
                );
                if let Some(resume) = &transport.resume {
                    let _ = resume.clear(Some(&blob.response_url)).await;
                }
                let kind = if blob.resumed {
                    // Range headers alone cannot prove the server supplied the
                    // correct suffix. Discard the checkpoint and let the durable
                    // retry fetch from zero; a fresh hash miss stays terminal.
                    retryable_failure = true;
                    audit::CandidateFailureKind::Retryable
                } else {
                    integrity_failure = true;
                    terminal_failure = true;
                    audit::CandidateFailureKind::Integrity
                };
                candidate_observations.push(audit::CandidateDownloadObservation {
                    kind,
                    outcome: audit::snapshot_download_observation(candidate_obs.as_ref()),
                });
                record_candidate_failure(
                    &mut last_error,
                    AppError::MediaDownloadFailed(
                        "encrypted blob hash does not match media reference".into(),
                    ),
                );
            }
            Err(err) => {
                audit::ensure_download_failure_category(candidate_obs.as_ref(), &err);
                let kind = match &err {
                    AttachmentDownloadFailure::FileRequired => {
                        audit::replace_download_observation(
                            audit_observation,
                            audit::snapshot_download_observation(candidate_obs.as_ref()),
                        );
                        return Err(AttachmentDownloadFailure::FileRequired);
                    }
                    // Disk is the constraint, not this locator: another candidate
                    // cannot help, and its checkpoint must stay for readmission.
                    AttachmentDownloadFailure::StorageBlocked { .. } => {
                        audit::replace_download_observation(
                            audit_observation,
                            audit::snapshot_download_observation(candidate_obs.as_ref()),
                        );
                        return Err(err);
                    }
                    AttachmentDownloadFailure::SizeLimit(_, limit) => {
                        size_failure = Some(*limit);
                        audit::CandidateFailureKind::SizeLimit
                    }
                    AttachmentDownloadFailure::MissingBlob(_) => {
                        terminal_failure = true;
                        saw_not_found = true;
                        audit::CandidateFailureKind::NotFound
                    }
                    AttachmentDownloadFailure::Stop(AppError::UnsafeMediaFetch(_)) => {
                        terminal_failure = true;
                        saw_other_terminal = true;
                        audit::CandidateFailureKind::PolicyRefusal
                    }
                    AttachmentDownloadFailure::Stop(_) => {
                        terminal_failure = true;
                        saw_other_terminal = true;
                        audit::CandidateFailureKind::Terminal
                    }
                    AttachmentDownloadFailure::UntrustedHost {
                        missing_on_trusted, ..
                    } => {
                        terminal_failure = true;
                        if *missing_on_trusted {
                            saw_not_found = true;
                            audit::CandidateFailureKind::NotFound
                        } else {
                            saw_other_terminal = true;
                            audit::CandidateFailureKind::Terminal
                        }
                    }
                    AttachmentDownloadFailure::Retry(AppError::UnsafeMediaFetch(_)) => {
                        saw_other_terminal = true;
                        audit::CandidateFailureKind::PolicyRefusal
                    }
                    AttachmentDownloadFailure::Retry(_) => {
                        retryable_failure = true;
                        audit::CandidateFailureKind::Retryable
                    }
                };
                candidate_observations.push(audit::CandidateDownloadObservation {
                    kind,
                    outcome: audit::snapshot_download_observation(candidate_obs.as_ref()),
                });
                record_candidate_failure(&mut last_error, media_download_failure(err.into_error()));
            }
        }
        record_locator_failover_if_needed(telemetry, candidate_started, index, candidate_count);
    }
    let error =
        last_error.unwrap_or_else(|| AppError::MediaDownloadFailed("download failed".into()));
    if !retryable_failure && let Some(limit) = size_failure.filter(|_| !integrity_failure) {
        audit::replace_download_observation(
            audit_observation,
            audit::select_aggregate_observation(
                &candidate_observations,
                |k| k == audit::CandidateFailureKind::SizeLimit,
                marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
            ),
        );
        Err(AttachmentDownloadFailure::SizeLimit(error, limit))
    } else if terminal_failure && !retryable_failure {
        let has_non_policy_terminal = candidate_observations.iter().any(|c| {
            matches!(
                c.kind,
                audit::CandidateFailureKind::Integrity
                    | audit::CandidateFailureKind::NotFound
                    | audit::CandidateFailureKind::Terminal
            )
        });
        if !allow_untrusted_locators && safe_candidates(true).len() > candidate_count {
            let aggregate = if integrity_failure {
                audit::select_aggregate_observation(
                    &candidate_observations,
                    |k| k == audit::CandidateFailureKind::Integrity,
                    marmot_forensics::AttachmentFailureCategory::IntegrityMismatch,
                )
            } else if has_non_policy_terminal {
                audit::select_aggregate_observation(
                    &candidate_observations,
                    |k| {
                        matches!(
                            k,
                            audit::CandidateFailureKind::NotFound
                                | audit::CandidateFailureKind::Terminal
                        )
                    },
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
                )
            } else {
                audit::select_aggregate_observation(
                    &candidate_observations,
                    |_| true,
                    marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
                )
            };
            audit::replace_download_observation(audit_observation, aggregate);
            return Err(AttachmentDownloadFailure::UntrustedHost {
                error,
                missing_on_trusted: !integrity_failure && saw_not_found && !saw_other_terminal,
            });
        }
        let selected = if integrity_failure {
            audit::select_aggregate_observation(
                &candidate_observations,
                |k| k == audit::CandidateFailureKind::Integrity,
                marmot_forensics::AttachmentFailureCategory::IntegrityMismatch,
            )
        } else if has_non_policy_terminal {
            audit::select_aggregate_observation(
                &candidate_observations,
                |k| {
                    matches!(
                        k,
                        audit::CandidateFailureKind::NotFound
                            | audit::CandidateFailureKind::Terminal
                    )
                },
                marmot_forensics::AttachmentFailureCategory::Other,
            )
        } else {
            audit::select_aggregate_observation(
                &candidate_observations,
                |k| k == audit::CandidateFailureKind::PolicyRefusal,
                marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
            )
        };
        audit::replace_download_observation(audit_observation, selected);
        Err(AttachmentDownloadFailure::Stop(error))
    } else {
        let selected = if retryable_failure {
            audit::select_aggregate_observation(
                &candidate_observations,
                |k| k == audit::CandidateFailureKind::Retryable,
                marmot_forensics::AttachmentFailureCategory::Other,
            )
        } else {
            audit::select_aggregate_observation(
                &candidate_observations,
                |k| k == audit::CandidateFailureKind::PolicyRefusal,
                marmot_forensics::AttachmentFailureCategory::PolicyBlocked,
            )
        };
        audit::replace_download_observation(audit_observation, selected);
        Err(AttachmentDownloadFailure::Retry(error))
    }
}

/// Let a body that keeps producing bytes borrow the old equal locator shares.
///
/// Connection/header/first-byte stalls still yield under the transport's
/// startup bound, and body stalls under its idle bound. A progressing non-final
/// candidate may use the acquisition until a fixed fallback tail remains. Each
/// later candidate receives at least half of the then-remaining time, while the
/// final candidate receives the complete global remainder.
fn progressing_candidate_deadline(
    now: tokio::time::Instant,
    global_deadline: tokio::time::Instant,
    has_untried_fallback: bool,
    fallback_reserve: Duration,
) -> tokio::time::Instant {
    if !has_untried_fallback {
        return global_deadline;
    }
    let remaining = global_deadline.saturating_duration_since(now);
    let reserve = fallback_reserve.min(remaining / 2);
    global_deadline - reserve
}

/// Record one candidate's failure as the attachment's provisional outcome.
///
/// The outcome class must not depend on locator order: once a permitted server
/// was contacted, the attachment is a (retryable) download failure, and a later
/// unusable or policy-refused candidate must not downgrade it to "unfetchable",
/// which the binding contract defines as "nothing was dialed".
fn record_candidate_failure(last_error: &mut Option<AppError>, failure: AppError) {
    if matches!(
        (&*last_error, &failure),
        (
            Some(AppError::MediaDownloadFailed(_)),
            AppError::MediaUnfetchable(_)
        )
    ) {
        return;
    }
    *last_error = Some(failure);
}

/// Classify a failure raised for a candidate that passed the pre-dial filter.
/// A destination-policy refusal from the shared Blossom client (the hostname
/// resolved to a non-public address, or the URL failed the host-safety check)
/// arrives as `UnsafeMediaFetch` and means nothing was sent: that candidate is
/// unfetchable. Transport and integrity errors arrive as `BlobStore` /
/// `InvalidEncryptedMedia` and mean the attachment is unavailable, never that
/// the reference is invalid. Errors that already carry a media class pass
/// through unchanged.
fn media_download_failure(err: AppError) -> AppError {
    match err {
        AppError::UnsafeMediaFetch(detail) => AppError::MediaUnfetchable(detail),
        AppError::BlobStore(detail) | AppError::InvalidEncryptedMedia(detail) => {
            AppError::MediaDownloadFailed(detail)
        }
        other => other,
    }
}

/// Record one reviewed media phase without dynamic labels or identifiers.
fn record_media_download_phase(
    telemetry: Option<&PerformanceRecorder>,
    operation: AppPerformanceOperation,
    started_at: Instant,
    success: bool,
) {
    if let Some(telemetry) = telemetry {
        telemetry.record(operation, started_at.elapsed(), success);
    }
}

/// Record time lost to a candidate only when another locator will be tried.
fn record_locator_failover_if_needed(
    telemetry: Option<&PerformanceRecorder>,
    started_at: Instant,
    candidate_index: usize,
    candidate_count: usize,
) {
    if candidate_index + 1 < candidate_count {
        record_media_download_phase(
            telemetry,
            AppPerformanceOperation::MediaDownloadLocatorFailover,
            started_at,
            true,
        );
    }
}

/// Ordered candidate blob URLs under the unified automatic fetch host policy
/// (mdk#4225, Decision 1A):
/// - Deployment-trusted media endpoints (`trusted_endpoints`) are always tried first by hash.
/// - When `allow_untrusted_locators` is `false` (automatic fetch under `TrustedServersOnly`),
///   ONLY deployment-trusted endpoints are returned: neither group `default_blob_endpoints`
///   nor sender-chosen `imeta` locators are contacted.
/// - When `allow_untrusted_locators` is `true` (explicit user tap, or `AllowSenderLocators`),
///   group `fallback_endpoints` follow trusted endpoints, and sender `imeta` locators are last.
pub(crate) fn encrypted_media_fetch_candidates_with_policy(
    reference: &MediaAttachmentReference,
    trusted_endpoints: &[crate::AppBlobEndpoint],
    fallback_endpoints: &[crate::AppBlobEndpoint],
    allow_untrusted_locators: bool,
) -> Vec<String> {
    let fallback = if allow_untrusted_locators {
        fallback_endpoints
    } else {
        &[]
    };
    let mut candidates = trusted_endpoints
        .iter()
        .chain(fallback)
        .filter(|endpoint| endpoint.locator_kind == BLOSSOM_LOCATOR_KIND_V1)
        .map(|endpoint| blossom_blob_url(&endpoint.base_url, &reference.ciphertext_sha256))
        .collect::<Vec<_>>();
    if allow_untrusted_locators {
        candidates.extend(
            reference
                .locators
                .iter()
                .filter(|locator| locator.kind == BLOSSOM_LOCATOR_KIND_V1)
                .map(|locator| locator.value.clone()),
        );
    }
    let mut seen = std::collections::HashSet::new();
    candidates.retain(|candidate| seen.insert(candidate.clone()));
    candidates
}

/// Parse one authenticated `imeta` tag into a validated reference, or the
/// [`AppError::MediaAttachmentRejected`] wrapper around the typed rejection.
/// Prefer [`parse_media_attachment`] when the caller can act on the category.
pub fn media_attachment_from_imeta_tag(
    tag: &[String],
    source_epoch: Option<u64>,
    allow_loopback_http: bool,
) -> Result<MediaAttachmentReference, AppError> {
    parse_media_attachment(tag, source_epoch, allow_loopback_http).map_err(AppError::from)
}

/// The shared strict `imeta` parser: every projection, the standalone parse
/// binding, and the CLI reach the same verdict for the same tag.
///
/// The version field is judged before anything else so the rejection category
/// does not depend on field order: a tag with no `v`, or a `v` this client does
/// not implement (including MIP-era shapes), is [`UnsupportedFormat`]
/// regardless of what else is wrong with it. Strictness is unchanged; only the
/// precedence among several independent defects is fixed.
///
/// [`UnsupportedFormat`]: MediaAttachmentRejectionKind::UnsupportedFormat
pub fn parse_media_attachment(
    tag: &[String],
    source_epoch: Option<u64>,
    allow_loopback_http: bool,
) -> Result<MediaAttachmentReference, MediaAttachmentRejection> {
    if tag.first().map(String::as_str) != Some("imeta") {
        return Err(MediaAttachmentRejection::structure(
            "media tag must be imeta",
        ));
    }
    let mut version = None;
    for field in tag.iter().skip(1) {
        if field == "v" {
            return Err(MediaAttachmentRejection::structure(
                "media field v is missing its value",
            ));
        }
        if let Some(value) = field.strip_prefix("v ") {
            if version.is_some() {
                return Err(MediaAttachmentRejection::duplicate(
                    "media tag must contain exactly one version",
                ));
            }
            EncryptedMediaVersion::parse(value).map_err(|_| {
                MediaAttachmentRejection::unsupported("media version is not supported")
            })?;
            version = Some(value.to_owned());
        }
    }
    let Some(version) = version else {
        return Err(MediaAttachmentRejection::unsupported("media tag missing v"));
    };
    let mut locators = Vec::new();
    let mut ciphertext_sha256 = None;
    let mut plaintext_sha256 = None;
    let mut nonce_hex = None;
    let mut media_type = None;
    let mut file_name = None;
    let mut dim = None;
    let mut thumbhash = None;
    // Single-occurrence fields MUST appear at most once. m, filename, and
    // plaintext_sha256 feed file_key derivation and the AEAD AAD, so a first-wins
    // vs last-wins decoder would derive different keys for the same tag. Reject a
    // duplicate rather than overwriting (spec/features/encrypted-media.md).
    for field in tag.iter().skip(1) {
        let mut parts = field.splitn(2, ' ');
        let key = parts.next().unwrap();
        let mut value = || {
            parts.next().ok_or_else(|| {
                MediaAttachmentRejection::structure(format!(
                    "media field {key} is missing its value"
                ))
            })
        };
        let slot = match key {
            "blurhash" => {
                return Err(MediaAttachmentRejection::malformed(
                    "encrypted media uses thumbhash, not blurhash",
                ));
            }
            "locator" => {
                let (kind, value) = value()?.split_once(' ').ok_or_else(|| {
                    MediaAttachmentRejection::structure("media locator must include kind and value")
                })?;
                locators.push(MediaLocator {
                    kind: kind.to_owned(),
                    value: value.to_owned(),
                });
                continue;
            }
            "ciphertext_sha256" => &mut ciphertext_sha256,
            "plaintext_sha256" => &mut plaintext_sha256,
            "nonce" => &mut nonce_hex,
            "m" => &mut media_type,
            "filename" => &mut file_name,
            "dim" => &mut dim,
            "thumbhash" => &mut thumbhash,
            // The version was judged in the pre-pass above.
            _ => continue,
        };
        let value = value()?;
        if slot.is_some() {
            return Err(MediaAttachmentRejection::duplicate(format!(
                "media tag must contain exactly one {key}"
            )));
        }
        *slot = Some(value.to_owned());
    }
    let required = |name: &'static str, value: Option<String>| {
        value
            .filter(|value| !value.is_empty())
            .ok_or_else(|| MediaAttachmentRejection::missing(format!("media tag missing {name}")))
    };
    let reference = MediaAttachmentReference {
        locators,
        ciphertext_sha256: required("ciphertext_sha256", ciphertext_sha256)?,
        plaintext_sha256: required("plaintext_sha256", plaintext_sha256)?,
        nonce_hex: required("nonce", nonce_hex)?,
        file_name: required("filename", file_name)?,
        media_type: required("m", media_type)?,
        version,
        source_epoch: source_epoch.unwrap_or_default(),
        source_epoch_identity: None,
        // Render hints only: one out of bounds is dropped, never the
        // attachment, so it cannot reach a host's layout or decoder. A
        // present-empty hint carries nothing and round-trips as sent.
        dim: dim.filter(|dim| dim.is_empty() || is_bounded_dim(dim)),
        thumbhash: thumbhash
            .filter(|thumbhash| thumbhash.is_empty() || is_bounded_thumbhash(thumbhash)),
    };
    reference.validate(allow_loopback_http)?;
    Ok(reference)
}

/// Largest side a received `dim` hint may give, in pixels.
const MAX_DIM_SIDE: u32 = 65_535;
/// Longest received `thumbhash` hint, in base64 characters. A ThumbHash is
/// at most a few dozen bytes.
const MAX_THUMBHASH_CHARS: usize = 64;

/// `<width>x<height>`, each side 1..=65535 in plain decimal digits.
fn is_bounded_dim(dim: &str) -> bool {
    let side = |side: &str| {
        (1..=5).contains(&side.len())
            && side.bytes().all(|b| b.is_ascii_digit())
            && side
                .parse::<u32>()
                .is_ok_and(|side| (1..=MAX_DIM_SIDE).contains(&side))
    };
    dim.split_once('x')
        .is_some_and(|(width, height)| side(width) && side(height))
}

/// 1..=64 base64 characters (standard or URL-safe), padding only at the end.
fn is_bounded_thumbhash(thumbhash: &str) -> bool {
    let data = thumbhash.trim_end_matches('=');
    (1..=MAX_THUMBHASH_CHARS).contains(&thumbhash.len())
        && thumbhash.len() - data.len() <= 2
        && !data.is_empty()
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
}

/// Project a message's `imeta` tags into ordered per-attachment outcomes.
///
/// Only tags whose first element is `imeta` are attachments; other tags do not
/// consume an index. Rejection is attachment-local: a malformed tag yields a
/// [`MediaAttachmentOutcome::Rejected`] entry at its position and never hides
/// its valid siblings or the carrying message.
pub fn media_attachment_outcomes_from_tags(
    tags: &[Vec<String>],
    source_epoch: Option<u64>,
    allow_loopback_http: bool,
) -> Vec<MediaAttachmentOutcome> {
    tags.iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        .enumerate()
        .map(|(index, tag)| {
            MediaAttachmentOutcome::from_result(
                index,
                parse_media_attachment(tag, source_epoch, allow_loopback_http),
            )
        })
        .collect()
}

/// Project a materialized timeline row's `media` metadata (`{ "imeta": [..] }`,
/// built by the storage projection from exactly the message's `imeta` tags in
/// order) into the same ordered outcomes as
/// [`media_attachment_outcomes_from_tags`] yields for the raw message, so a
/// timeline row and a `list_media` record for one message agree on every index.
///
/// `None`, or an object without an `imeta` list, means the message has no
/// attachments. Anything else that is present but undecodable is preserved as
/// a diagnostic rather than dropped: a container that is not a JSON object
/// (storage hands a corrupt column through as a JSON string), or an `imeta`
/// value that is not a list, cannot be indexed and is reported once as an
/// [`InvalidStructure`] rejection at index 0; an entry that is not an array of
/// strings is reported at its own position.
///
/// [`InvalidStructure`]: MediaAttachmentRejectionKind::InvalidStructure
pub fn media_attachment_outcomes_from_media_json(
    media: Option<&Value>,
    source_epoch: Option<u64>,
    allow_loopback_http: bool,
) -> Vec<MediaAttachmentOutcome> {
    let undecodable = || {
        vec![MediaAttachmentOutcome::from_result(
            0,
            Err(MediaAttachmentRejection::structure(
                "media metadata could not be decoded",
            )),
        )]
    };
    let Some(media) = media else {
        return Vec::new();
    };
    let Some(container) = media.as_object() else {
        return undecodable();
    };
    let Some(imeta) = container.get("imeta") else {
        return Vec::new();
    };
    let Some(entries) = imeta.as_array() else {
        return undecodable();
    };
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let parsed = serde_json::from_value::<Vec<String>>(entry.clone())
                .map_err(|_| MediaAttachmentRejection::structure("media tag could not be decoded"))
                .and_then(|tag| parse_media_attachment(&tag, source_epoch, allow_loopback_http));
            MediaAttachmentOutcome::from_result(index, parsed)
        })
        .collect()
}

/// Whether `tags` contains at least one structurally valid media reference.
/// Invalid references are attachment-local and do not suppress valid siblings.
pub(crate) fn media_imeta_tags_are_valid(tags: &[Vec<String>], allow_loopback_http: bool) -> bool {
    tags.iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        .any(|tag| media_attachment_from_imeta_tag(tag, None, allow_loopback_http).is_ok())
}

/// Whether malformed encrypted-media references may preserve their carrying
/// app message.
///
/// Frozen V1 made structural rejection message-fatal. V2 deliberately changed
/// that rule to attachment-local rejection. Only tags that explicitly claim
/// V1 select the legacy behavior; malformed, absent, and future version fields
/// are invalid references but are not reinterpreted as V1.
pub(crate) fn media_imeta_tags_preserve_message(
    tags: &[Vec<String>],
    allow_loopback_http: bool,
) -> bool {
    tags.iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        .filter(|tag| {
            tag.iter().skip(1).any(|field| {
                field.strip_prefix("v ").map(str::trim) == Some(ENCRYPTED_MEDIA_FORMAT_V1)
            })
        })
        .all(|tag| media_attachment_from_imeta_tag(tag, None, allow_loopback_http).is_ok())
}

/// Whether `kind` is allowed by the group's `allowed_locator_kinds`. When the
/// group has no `marmot.group.encrypted-media.v1` component (empty set) the
/// well-known default of `blossom-v1` applies, matching the policy default and
/// preserving prior behavior. This drives FETCHABILITY (the download path) and
/// the OUTBOUND emit check; it MUST NOT be used to invalidate a reference at
/// ingest.
fn locator_kind_allowed(kind: &str, allowed_locator_kinds: &[String]) -> bool {
    if allowed_locator_kinds.is_empty() {
        kind == BLOSSOM_LOCATOR_KIND_V1
    } else {
        allowed_locator_kinds.iter().any(|allowed| allowed == kind)
    }
}

fn validate_file_name(file_name: &str, version: EncryptedMediaVersion) -> Result<(), AppError> {
    let detail = match version {
        EncryptedMediaVersion::V1 if file_name.trim().is_empty() => {
            "media file name cannot be empty"
        }
        EncryptedMediaVersion::V2
            if file_name.is_empty() || file_name.len() > 255 || file_name.contains('\0') =>
        {
            "media file name must be 1..255 UTF-8 bytes and contain no NUL"
        }
        _ => return Ok(()),
    };
    Err(AppError::InvalidEncryptedMedia(detail.into()))
}

#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod tests_profile_image;

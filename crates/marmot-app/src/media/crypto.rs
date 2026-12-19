use hkdf::Hkdf;
use sha2::Sha256;

use super::{EncryptedMediaVersion, MediaAttachmentReference};
use crate::AppError;

pub(crate) fn canonical_media_type_v1(value: &str) -> Result<String, AppError> {
    // Frozen V1 uses Rust's complete ASCII-whitespace set, including VT.
    let media_type = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .to_ascii_lowercase();
    if !media_type.contains('/') {
        return Err(AppError::InvalidEncryptedMedia(
            "media type must be a MIME type".into(),
        ));
    }
    Ok(normalize_jpeg(media_type))
}

pub(crate) fn canonical_media_type_v2(value: &str) -> Result<String, AppError> {
    let media_type = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim_matches(|c| matches!(c, '\u{0009}' | '\u{000a}' | '\u{000c}' | '\u{000d}' | ' '))
        .to_ascii_lowercase();
    let mut segments = media_type.split('/');
    let type_ = segments.next().unwrap_or_default();
    let subtype = segments.next().unwrap_or_default();
    if type_.is_empty()
        || subtype.is_empty()
        || segments.next().is_some()
        || type_.len() > 64
        || subtype.len() > 64
        || media_type.len() > 128
        || !type_.bytes().all(is_http_token_byte)
        || !subtype.bytes().all(is_http_token_byte)
    {
        return Err(AppError::InvalidEncryptedMedia(
            "media type is not a canonicalizable MIME type".into(),
        ));
    }
    Ok(normalize_jpeg(media_type))
}

fn normalize_jpeg(media_type: String) -> String {
    if media_type == "image/jpg" {
        "image/jpeg".to_owned()
    } else {
        media_type
    }
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

pub(crate) fn validate_sha256_hex(value: &str, label: &str) -> Result<(), AppError> {
    let hash = hex::decode(value)
        .map_err(|_| AppError::InvalidAppMessagePayload(format!("{label} must be hex")))?;
    if hash.len() != 32 {
        return Err(AppError::InvalidAppMessagePayload(format!(
            "{label} must be 32 bytes"
        )));
    }
    Ok(())
}

pub(crate) fn media_hash_from_reference(
    reference: &MediaAttachmentReference,
) -> Result<[u8; 32], AppError> {
    hex::decode(&reference.plaintext_sha256)?
        .try_into()
        .map_err(|_| AppError::InvalidEncryptedMedia("media hash must be 32 bytes".into()))
}

pub(crate) fn media_nonce_from_reference(
    reference: &MediaAttachmentReference,
) -> Result<[u8; 12], AppError> {
    hex::decode(&reference.nonce_hex)?
        .try_into()
        .map_err(|_| AppError::InvalidEncryptedMedia("media nonce must be 12 bytes".into()))
}

/// What opens a downloaded attachment.
#[derive(Clone, Copy)]
pub(crate) enum MediaKey<'a> {
    /// The source epoch's media secret, from which each file's key is derived.
    EpochSecret(&'a [u8]),
    /// One file's key itself, imported with a sibling's history (mdk#2628
    /// 4.2a) by a device that was never in the source epoch.
    File(&'a [u8; 32]),
}

impl MediaKey<'_> {
    pub(crate) fn file_key(
        self,
        version: EncryptedMediaVersion,
        file_hash: &[u8; 32],
        media_type: &str,
        file_name: &str,
    ) -> Result<[u8; 32], AppError> {
        match self {
            Self::EpochSecret(secret) => {
                derive_media_file_key(secret, version, file_hash, media_type, file_name)
            }
            Self::File(key) => Ok(*key),
        }
    }
}

/// `reference`'s file key, derived from its source epoch's media secret.
pub(crate) fn media_file_key_for_reference(
    media_secret: &[u8],
    reference: &MediaAttachmentReference,
) -> Result<[u8; 32], AppError> {
    let version = EncryptedMediaVersion::parse(&reference.version)?;
    let media_type = match version {
        EncryptedMediaVersion::V1 => canonical_media_type_v1(&reference.media_type)?,
        EncryptedMediaVersion::V2 => canonical_media_type_v2(&reference.media_type)?,
    };
    derive_media_file_key(
        media_secret,
        version,
        &media_hash_from_reference(reference)?,
        &media_type,
        &reference.file_name,
    )
}

pub(crate) fn derive_media_file_key(
    media_secret: &[u8],
    version: EncryptedMediaVersion,
    file_hash: &[u8; 32],
    media_type: &str,
    file_name: &str,
) -> Result<[u8; 32], AppError> {
    let hkdf = Hkdf::<Sha256>::from_prk(media_secret).map_err(|_| {
        AppError::InvalidEncryptedMedia("invalid encrypted-media component secret".into())
    })?;
    let mut key = [0_u8; 32];
    hkdf.expand_multi_info(
        &media_context(version, file_hash, media_type, file_name, b"\0key"),
        &mut key,
    )
    .map_err(|_| AppError::InvalidEncryptedMedia("media key derivation failed".into()))?;
    Ok(key)
}

fn media_context<'a>(
    version: EncryptedMediaVersion,
    file_hash: &'a [u8; 32],
    media_type: &'a str,
    file_name: &'a str,
    suffix: &'a [u8],
) -> [&'a [u8]; 8] {
    [
        version.as_str().as_bytes(),
        b"\0",
        file_hash,
        b"\0",
        media_type.as_bytes(),
        b"\0",
        file_name.as_bytes(),
        suffix,
    ]
}

pub(crate) fn media_aad(
    version: EncryptedMediaVersion,
    file_hash: &[u8; 32],
    media_type: &str,
    file_name: &str,
) -> Vec<u8> {
    media_context(version, file_hash, media_type, file_name, b"").concat()
}

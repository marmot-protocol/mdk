use std::fmt;

use bytes::Bytes;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use cgka_traits::app_components::canonicalize_marmot_media_type;

use super::blossom::{
    BlossomHttpTransport, blossom_blob_url, fetch_blossom_blob_bounded, upload_blossom_blob,
};
use crate::image_inspect::ImageFormat;
use crate::{AppError, AppGroupImageInput};

const GROUP_IMAGE_VERSION: &str = "marmot-group-image-v1";

/// Maximum encoded group-avatar source size accepted before encryption.
pub const MAX_GROUP_IMAGE_BYTES: usize = 10 * 1024 * 1024;
/// Maximum width or height accepted for a group avatar.
pub const MAX_GROUP_IMAGE_DIMENSION: u32 = 4096;
/// Maximum decoded pixel count accepted for a group avatar.
pub const MAX_GROUP_IMAGE_PIXELS: u64 = 16_777_216;

fn canonical_group_image_media_type(value: &str) -> Result<String, AppError> {
    canonicalize_marmot_media_type(value).map_err(AppError::InvalidEncryptedMedia)
}

fn validate_group_image_input(plaintext: &[u8], media_type: &str) -> Result<String, AppError> {
    inspect_group_image_input(plaintext, Some(media_type)).map(|(media_type, _, _)| media_type)
}

pub(super) fn inspect_group_image_input(
    plaintext: &[u8],
    media_type: Option<&str>,
) -> Result<(String, u32, u32), AppError> {
    if plaintext.is_empty() {
        return Err(AppError::InvalidEncryptedMedia(
            "group image cannot be empty".into(),
        ));
    }
    if plaintext.len() > MAX_GROUP_IMAGE_BYTES {
        return Err(AppError::InvalidEncryptedMedia(format!(
            "group image exceeds {MAX_GROUP_IMAGE_BYTES}-byte size limit"
        )));
    }
    let detected_format = ImageFormat::detect(plaintext).ok_or_else(|| {
        AppError::InvalidEncryptedMedia("group image format is not recognized".into())
    })?;
    let media_type = match media_type {
        Some(value) => canonical_group_image_media_type(value)?,
        None => detected_format.mime().to_owned(),
    };
    if !matches!(
        media_type.as_str(),
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    ) {
        return Err(AppError::InvalidEncryptedMedia(
            "group image media type is not supported".into(),
        ));
    }
    if media_type != detected_format.mime() {
        return Err(AppError::InvalidEncryptedMedia(
            "group image media type does not match its bytes".into(),
        ));
    }
    let (width, height) = detected_format.avatar_dimensions(plaintext).map_err(|_| {
        AppError::InvalidEncryptedMedia("group image dimensions cannot be decoded".into())
    })?;
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    if width > MAX_GROUP_IMAGE_DIMENSION
        || height > MAX_GROUP_IMAGE_DIMENSION
        || pixels > MAX_GROUP_IMAGE_PIXELS
    {
        return Err(AppError::InvalidEncryptedMedia(format!(
            "group image dimensions exceed {MAX_GROUP_IMAGE_DIMENSION}px or {MAX_GROUP_IMAGE_PIXELS} pixels"
        )));
    }
    Ok((media_type, width, height))
}

/// Result of encrypting + uploading a group avatar. Maps directly onto the
/// `marmot.group.blossom.image.v1` component fields. Unlike message media, the
/// content key travels in-band inside the (MLS-protected) component, so the
/// image is self-contained and content-addressed by `image_hash_hex` — no URL
/// or file name is stored.
///
/// `image_key_hex` (avatar decryption key) and `image_upload_key_hex` (Blossom
/// upload secret) are key material. They deliberately flow onward into the
/// MLS-protected component bytes and the SQLCipher-protected projections, but
/// must never be logged or `Debug`-rendered — do not add a `Debug` derive
/// here, and keep the raw key buffers in `upload_group_image`/
/// `fetch_group_image_with_transport` wrapped in `Zeroizing`.
pub(crate) struct GroupImageUpload {
    pub(crate) image_hash_hex: String,
    pub(crate) image_key_hex: String,
    pub(crate) image_nonce_hex: String,
    pub(crate) image_upload_key_hex: String,
    pub(crate) media_type: String,
}

impl Drop for GroupImageUpload {
    fn drop(&mut self) {
        self.image_key_hex.zeroize();
        self.image_upload_key_hex.zeroize();
    }
}

impl ZeroizeOnDrop for GroupImageUpload {}

pub(crate) struct PreparedGroupImageUpload {
    pub(crate) input: AppGroupImageInput,
    pub(crate) encrypted_blob: Vec<u8>,
    pub(crate) upload_secret: Zeroizing<Vec<u8>>,
}

impl ZeroizeOnDrop for PreparedGroupImageUpload {}

impl fmt::Debug for PreparedGroupImageUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedGroupImageUpload")
            .field("encrypted_blob_len", &self.encrypted_blob.len())
            .field("has_upload_secret", &true)
            .finish()
    }
}

impl From<GroupImageUpload> for AppGroupImageInput {
    fn from(mut upload: GroupImageUpload) -> Self {
        Self {
            image_hash_hex: std::mem::take(&mut upload.image_hash_hex),
            image_key_hex: std::mem::take(&mut upload.image_key_hex),
            image_nonce_hex: std::mem::take(&mut upload.image_nonce_hex),
            image_upload_key_hex: std::mem::take(&mut upload.image_upload_key_hex),
            media_type: Some(std::mem::take(&mut upload.media_type)),
        }
    }
}

fn group_image_aad(media_type: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(GROUP_IMAGE_VERSION.len() + 1 + media_type.len());
    aad.extend_from_slice(GROUP_IMAGE_VERSION.as_bytes());
    aad.push(0);
    aad.extend_from_slice(media_type.as_bytes());
    aad
}

/// Encrypt a group avatar with a fresh random content key + nonce and upload the
/// ciphertext to Blossom. The Blossom upload is authorized by a freshly generated
/// Nostr keypair whose secret is returned as `image_upload_key_hex`, so any group
/// member holding the (in-band) component can later manage the blob.
pub(crate) async fn upload_group_image(
    plaintext: &[u8],
    media_type: &str,
    server: &str,
    transport: &BlossomHttpTransport,
) -> Result<GroupImageUpload, AppError> {
    let mut prepared = prepare_group_image_upload(plaintext, media_type)?;
    upload_prepared_group_image(
        prepared.encrypted_blob,
        &prepared.input.image_hash_hex,
        prepared.upload_secret,
        server,
        false,
        transport,
    )
    .await?;
    Ok(GroupImageUpload {
        image_hash_hex: std::mem::take(&mut prepared.input.image_hash_hex),
        image_key_hex: std::mem::take(&mut prepared.input.image_key_hex),
        image_nonce_hex: std::mem::take(&mut prepared.input.image_nonce_hex),
        image_upload_key_hex: std::mem::take(&mut prepared.input.image_upload_key_hex),
        media_type: prepared.input.media_type.take().unwrap_or_default(),
    })
}

pub(crate) fn prepare_group_image_upload(
    plaintext: &[u8],
    media_type: &str,
) -> Result<PreparedGroupImageUpload, AppError> {
    let media_type = validate_group_image_input(plaintext, media_type)?;
    let sanitized = super::image_sanitize::sanitize_image_bytes(plaintext)
        .map_err(|err| AppError::InvalidEncryptedMedia(err.message().into()))?;
    if sanitized.len() > MAX_GROUP_IMAGE_BYTES {
        return Err(AppError::InvalidEncryptedMedia(format!(
            "group image exceeds {MAX_GROUP_IMAGE_BYTES}-byte size limit"
        )));
    }
    let mut content_key = Zeroizing::new([0_u8; 32]);
    OsRng.fill_bytes(content_key.as_mut());
    let mut nonce = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let aad = group_image_aad(&media_type);
    let cipher = ChaCha20Poly1305::new_from_slice(content_key.as_ref())
        .map_err(|_| AppError::InvalidEncryptedMedia("invalid group image key length".into()))?;
    let encrypted = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: sanitized.as_ref(),
                aad: &aad,
            },
        )
        .map_err(|_| AppError::InvalidEncryptedMedia("group image encryption failed".into()))?;
    let encrypted_hash_hex = hex::encode(Sha256::digest(&encrypted));
    let upload_keys = nostr::prelude::Keys::generate();
    let upload_secret = Zeroizing::new(upload_keys.secret_key().to_secret_bytes().to_vec());
    let image_upload_key_hex = hex::encode(&upload_secret);
    Ok(PreparedGroupImageUpload {
        encrypted_blob: encrypted,
        upload_secret,
        input: AppGroupImageInput {
            image_hash_hex: encrypted_hash_hex,
            image_key_hex: hex::encode(&content_key),
            image_nonce_hex: hex::encode(nonce),
            // The same upload key is carried in the MLS-protected component so
            // group members can manage the content-addressed blob later.
            image_upload_key_hex,
            media_type: Some(media_type),
        },
    })
}

pub(crate) async fn upload_prepared_group_image(
    encrypted_blob: Vec<u8>,
    image_hash_hex: &str,
    upload_secret: Zeroizing<Vec<u8>>,
    server: &str,
    allow_loopback_http: bool,
    transport: &BlossomHttpTransport,
) -> Result<(), AppError> {
    let transport = if allow_loopback_http {
        transport.clone()
    } else {
        transport.with_loopback_disabled()
    };
    let secret = nostr::prelude::SecretKey::from_slice(&upload_secret)
        .map_err(|_| AppError::InvalidEncryptedMedia("invalid group image upload key".into()))?;
    let upload_keys = nostr::prelude::Keys::new(secret);
    upload_blossom_blob(
        server,
        Bytes::from(encrypted_blob),
        image_hash_hex,
        &upload_keys,
        &transport,
    )
    .await?;
    Ok(())
}

fn decrypt_group_image_ciphertext(
    encrypted: &[u8],
    image_hash_hex: &str,
    image_key_hex: &str,
    image_nonce_hex: &str,
    media_type: &str,
) -> Result<(Zeroizing<Vec<u8>>, String), AppError> {
    let media_type = canonical_group_image_media_type(media_type)?;
    let content_key: Zeroizing<[u8; 32]> = Zeroizing::new(
        Zeroizing::new(hex::decode(image_key_hex)?)
            .as_slice()
            .try_into()
            .map_err(|_| {
                AppError::InvalidEncryptedMedia("group image key must be 32 bytes".to_owned())
            })?,
    );
    let nonce: [u8; 12] = hex::decode(image_nonce_hex)?.try_into().map_err(|_| {
        AppError::InvalidEncryptedMedia("group image nonce must be 12 bytes".into())
    })?;
    let actual_hash = hex::encode(Sha256::digest(encrypted));
    if actual_hash != image_hash_hex.to_ascii_lowercase() {
        return Err(AppError::InvalidEncryptedMedia(
            "group image blob hash does not match component".into(),
        ));
    }
    let aad = group_image_aad(&media_type);
    let cipher = ChaCha20Poly1305::new_from_slice(content_key.as_ref())
        .map_err(|_| AppError::InvalidEncryptedMedia("invalid group image key length".into()))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: encrypted,
                aad: &aad,
            },
        )
        .map_err(|_| AppError::InvalidEncryptedMedia("group image decryption failed".into()))?;
    Ok((Zeroizing::new(plaintext), media_type))
}

/// Decrypt a locally staged group image ciphertext using its stored component
/// metadata, returning `(plaintext, canonical_media_type)`.
pub(crate) fn decrypt_group_image_blob(
    encrypted: &[u8],
    input: &AppGroupImageInput,
) -> Result<(Zeroizing<Vec<u8>>, String), AppError> {
    let media_type = input.media_type.as_deref().ok_or_else(|| {
        AppError::InvalidEncryptedMedia("prepared group image media type is missing".into())
    })?;
    decrypt_group_image_ciphertext(
        encrypted,
        &input.image_hash_hex,
        &input.image_key_hex,
        &input.image_nonce_hex,
        media_type,
    )
}

/// Fetch a group avatar's ciphertext from Blossom (addressed by `image_hash_hex`)
/// and decrypt it with the in-band content key + nonce.
pub(crate) async fn fetch_group_image_with_transport(
    image_hash_hex: &str,
    image_key_hex: &str,
    image_nonce_hex: &str,
    media_type: &str,
    server: &str,
    transport: &BlossomHttpTransport,
) -> Result<Vec<u8>, AppError> {
    let media_type = canonical_group_image_media_type(media_type)?;
    let url = blossom_blob_url(server, &image_hash_hex.to_ascii_lowercase());
    // Group images are content-addressed over the deployment's group-image server
    // and are not part of the loopback-blob-endpoint dev/test path, so loopback
    // HTTP is never permitted here.
    let encrypted = fetch_blossom_blob_bounded(
        &url,
        &transport.with_loopback_disabled(),
        None,
        tokio::time::Instant::now() + transport.transfer_timeout(),
        MAX_GROUP_IMAGE_BYTES as u64 + 16,
    )
    .await?;
    let (mut plaintext, _) = decrypt_group_image_ciphertext(
        &encrypted,
        image_hash_hex,
        image_key_hex,
        image_nonce_hex,
        &media_type,
    )?;
    Ok(std::mem::take(&mut *plaintext))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::{Mutex, Notify};

    use super::{
        BlossomHttpTransport, MAX_GROUP_IMAGE_BYTES, prepare_group_image_upload,
        upload_prepared_group_image, validate_group_image_input,
    };

    const PNG: &[u8] = include_bytes!("../../tests/fixtures/images/1x1.png");
    const SQUARE: &[u8] = include_bytes!("../../tests/fixtures/images/2x2.png");

    async fn read_upload(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
        let mut request = Vec::new();
        let mut buffer = [0_u8; 4096];
        let header_end = loop {
            let read = stream.read(&mut buffer).await.unwrap();
            request.extend_from_slice(&buffer[..read]);
            if let Some(offset) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break offset + 4;
            }
        };
        let headers = String::from_utf8_lossy(&request[..header_end]);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap();
        let hash = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("x-sha-256")
                    .then(|| value.trim().to_owned())
            })
            .unwrap();
        while request.len() < header_end + content_length {
            let read = stream.read(&mut buffer).await.unwrap();
            request.extend_from_slice(&buffer[..read]);
        }
        (
            hash,
            request[header_end..header_end + content_length].to_vec(),
        )
    }

    async fn write_response(stream: &mut tokio::net::TcpStream, status: u16, body: &str) {
        let reason = if status == 201 {
            "Created"
        } else {
            "Server Error"
        };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    }

    #[test]
    fn group_image_rejects_payload_larger_than_budget_before_encryption() {
        let oversized = vec![0_u8; MAX_GROUP_IMAGE_BYTES + 1];
        let error = validate_group_image_input(&oversized, "image/png")
            .expect_err("oversized group image must be rejected");
        assert!(error.to_string().contains("size limit"));
    }

    #[test]
    fn group_image_accepts_payload_at_exact_byte_budget() {
        let mut maximum = PNG.to_vec();
        maximum.resize(MAX_GROUP_IMAGE_BYTES, 0);
        validate_group_image_input(&maximum, "image/png")
            .expect("the exact byte-limit image remains accepted");
    }

    #[test]
    fn group_image_rejects_declared_type_mismatch() {
        let error = validate_group_image_input(PNG, "image/jpeg")
            .expect_err("declared type must match encoded bytes");
        assert!(error.to_string().contains("does not match"));
    }

    #[test]
    fn group_image_rejects_media_types_outside_avatar_allowlist() {
        let error = validate_group_image_input(PNG, "image/tiff")
            .expect_err("non-avatar image media types must be rejected explicitly");
        assert!(error.to_string().contains("not supported"));
    }

    #[test]
    fn group_image_rejects_dimension_over_budget() {
        let oversized = include_bytes!("../../tests/fixtures/images/4097x1.png");
        let error = validate_group_image_input(oversized, "image/png")
            .expect_err("oversized dimension must be rejected");
        assert!(error.to_string().contains("dimensions exceed"));
    }

    #[test]
    fn prepared_group_image_debug_redacts_keys_hash_and_ciphertext() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<super::GroupImageUpload>();
        assert_zeroize_on_drop::<super::PreparedGroupImageUpload>();

        let prepared = prepare_group_image_upload(PNG, "image/png").unwrap();
        let debug = format!("{prepared:?}");
        assert!(!debug.contains(&prepared.input.image_hash_hex));
        assert!(!debug.contains(&prepared.input.image_key_hex));
        assert!(!debug.contains(&prepared.input.image_nonce_hex));
        assert!(!debug.contains(&prepared.input.image_upload_key_hex));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepared_upload_retry_reuses_exact_ciphertext_and_hash() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let statuses = Arc::new(Mutex::new(VecDeque::from([500_u16, 201_u16])));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let server_statuses = statuses.clone();
        let server_observed = observed.clone();
        let server_url = url.clone();
        let server = tokio::spawn(async move {
            while let Some(status) = server_statuses.lock().await.pop_front() {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (hash, body) = read_upload(&mut stream).await;
                server_observed.lock().await.push((hash.clone(), body));
                let descriptor = serde_json::json!({
                    "url": format!("{server_url}/{hash}.bin"),
                    "sha256": hash,
                })
                .to_string();
                write_response(&mut stream, status, &descriptor).await;
            }
        });

        let prepared = prepare_group_image_upload(SQUARE, "image/png").unwrap();
        let hash = prepared.input.image_hash_hex.clone();
        let first = upload_prepared_group_image(
            prepared.encrypted_blob.clone(),
            &hash,
            prepared.upload_secret.clone(),
            &url,
            true,
            &BlossomHttpTransport::new(true),
        )
        .await;
        assert!(first.is_err());
        upload_prepared_group_image(
            prepared.encrypted_blob,
            &hash,
            prepared.upload_secret,
            &url,
            true,
            &BlossomHttpTransport::new(true),
        )
        .await
        .unwrap();
        server.await.unwrap();

        let observed = observed.lock().await;
        assert_eq!(observed.len(), 2);
        assert_eq!(observed[0], observed[1]);
        assert_eq!(observed[0].0, hash);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_prepared_upload_is_cancellable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let accepted = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let server_accepted = accepted.clone();
        let server_release = release.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_upload(&mut stream).await;
            server_accepted.notify_one();
            server_release.notified().await;
        });
        let prepared = prepare_group_image_upload(SQUARE, "image/png").unwrap();
        let hash = prepared.input.image_hash_hex.clone();
        let upload_url = url.clone();
        let upload = tokio::spawn(async move {
            upload_prepared_group_image(
                prepared.encrypted_blob,
                &hash,
                prepared.upload_secret,
                &upload_url,
                true,
                &BlossomHttpTransport::new(true),
            )
            .await
        });
        accepted.notified().await;
        upload.abort();
        assert!(upload.await.unwrap_err().is_cancelled());
        release.notify_one();
        server.await.unwrap();
    }

    #[test]
    fn group_image_upload_strips_exif_xmp_and_comment_metadata_before_encryption() {
        use chacha20poly1305::aead::{Aead, Payload};
        use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};

        // Start from a valid 2x1 JPEG and inject EXIF (with GPS/camera strings + Orientation=1),
        // XMP, a COM comment, and trailing bytes after EOI.
        let base = include_bytes!("../../tests/fixtures/images/2x1.jpg");
        assert_eq!(&base[..2], &[0xFF, 0xD8]);

        let mut jpeg = vec![0xFF, 0xD8];
        // Minimal EXIF APP1 with Orientation=1 + sensitive ASCII payload (GPS/device).
        let mut exif =
            b"Exif\0\0MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\x01\0\0\0\0\0\0".to_vec();
        exif.extend_from_slice(b"GPS:37.7749,-122.4194;Model:SecretPhone15");
        jpeg.extend_from_slice(&[0xFF, 0xE1]);
        jpeg.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(&exif);

        // XMP APP1
        let xmp = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>SecretXmpAuthor</x:xmpmeta>";
        jpeg.extend_from_slice(&[0xFF, 0xE1]);
        jpeg.extend_from_slice(&((xmp.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(xmp);

        // COM marker
        let com = b"SecretJpegComment";
        jpeg.extend_from_slice(&[0xFF, 0xFE]);
        jpeg.extend_from_slice(&((com.len() + 2) as u16).to_be_bytes());
        jpeg.extend_from_slice(com);

        jpeg.extend_from_slice(&base[2..]);
        jpeg.extend_from_slice(b"TrailingMotionPhotoSecret");

        let prepared = prepare_group_image_upload(&jpeg, "image/jpeg").unwrap();
        let key = hex::decode(&prepared.input.image_key_hex).unwrap();
        let nonce = hex::decode(&prepared.input.image_nonce_hex).unwrap();
        let aad = super::group_image_aad("image/jpeg");
        let decrypted = ChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &prepared.encrypted_blob,
                    aad: &aad,
                },
            )
            .unwrap();

        for secret in [
            b"GPS:37.7749" as &[u8],
            b"SecretPhone15",
            b"SecretXmpAuthor",
            b"SecretJpegComment",
            b"TrailingMotionPhotoSecret",
            b"Exif\0\0",
        ] {
            assert!(
                !decrypted.windows(secret.len()).any(|w| w == secret),
                "decrypted group image must not retain metadata {:?}",
                String::from_utf8_lossy(secret)
            );
        }
        let inspected = crate::image_inspect::inspect_image(&decrypted)
            .expect("sanitized group JPEG must remain valid");
        assert_eq!(inspected.mime, "image/jpeg");
        assert_eq!((inspected.width, inspected.height), (2, 1));
    }
}

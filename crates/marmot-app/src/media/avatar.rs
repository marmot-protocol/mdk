//! Acquisition admission for avatar bytes. Clients still own full frame decoding.
use super::{blossom::BlossomHttpTransport, group_image};
use crate::AppError;
use storage_sqlite::{AvatarImage, AvatarImageFormat, MAX_AVATAR_BYTES, SelectedAvatar};

pub fn validate(bytes: Vec<u8>, declared: Option<&str>) -> Result<AvatarImage, AppError> {
    let mut bytes = zeroize::Zeroizing::new(bytes);
    let (media_type, width, height) = group_image::inspect_group_image_input(&bytes, declared)?;
    let format = match media_type.as_str() {
        "image/png" => AvatarImageFormat::Png,
        "image/jpeg" => AvatarImageFormat::Jpeg,
        "image/gif" => AvatarImageFormat::Gif,
        "image/webp" => AvatarImageFormat::Webp,
        _ => {
            return Err(AppError::InvalidEncryptedMedia(
                "unsupported avatar image".into(),
            ));
        }
    };
    // Transfer the same allocation into AvatarImage's Zeroizing buffer; both
    // validation errors here and the eventual image drop wipe their owner.
    Ok(AvatarImage::new(
        std::mem::take(&mut *bytes),
        format,
        width,
        height,
    )?)
}

#[cfg(test)]
pub(crate) async fn fetch(
    selected: &SelectedAvatar,
    group_image_server: Option<&str>,
    transport: &BlossomHttpTransport,
) -> Result<AvatarImage, AppError> {
    fetch_with_origins(selected, group_image_server, transport, None).await
}

/// `group_image_server` serves encrypted group images, which can't load when
/// the deployment sets none; a profile picture loads from the URL its signed
/// kind-0 metadata names. When `trusted_origins` is `Some`, every initial URL
/// and redirect target for a `RemoteImage` must stay within those origins.
pub(crate) async fn fetch_with_origins(
    selected: &SelectedAvatar,
    group_image_server: Option<&str>,
    transport: &BlossomHttpTransport,
    trusted_origins: Option<Vec<String>>,
) -> Result<AvatarImage, AppError> {
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        fetch_inner(selected, group_image_server, transport, trusted_origins),
    )
    .await
    .map_err(|_| AppError::BlobStore("avatar acquisition timed out".into()))?
}

async fn fetch_inner(
    selected: &SelectedAvatar,
    group_image_server: Option<&str>,
    transport: &BlossomHttpTransport,
    trusted_origins: Option<Vec<String>>,
) -> Result<AvatarImage, AppError> {
    match selected {
        SelectedAvatar::RemoteImage { url, .. } => {
            // The account's transport: two accounts' avatar fetches never
            // share a connection or a TLS session (mdk#3805).
            let bytes = super::blossom::fetch_profile_image_with_transport_and_origins(
                url,
                MAX_AVATAR_BYTES as u64,
                transport,
                trusted_origins,
            )
            .await?;
            validate(bytes, None)
        }
        SelectedAvatar::EncryptedGroupImage { image, .. } => {
            let group_image_server = group_image_server.ok_or_else(|| {
                AppError::BlobStore("this deployment sets no group-image server".into())
            })?;
            let declared = image.media_type.as_deref().unwrap_or_default();
            let bytes = group_image::fetch_group_image_with_transport(
                &image.image_hash_hex,
                &image.image_key_hex,
                &image.image_nonce_hex,
                declared,
                group_image_server,
                transport,
            )
            .await?;
            validate(bytes, Some(declared))
        }
        SelectedAvatar::Placeholder { .. } => Err(AppError::InvalidEncryptedMedia(
            "avatar has no remote source".into(),
        )),
    }
}

pub(crate) fn retryable(error: &AppError) -> bool {
    // A hash/decryption/header failure can be a transient bad response at an
    // unchanged source. Reject its bytes, but allow durable backoff to repair it.
    !matches!(error, AppError::UnsafeMediaFetch(_))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn encoded(format: image::ImageFormat, width: u32) -> Vec<u8> {
        let image = image::DynamicImage::new_rgb8(width, 1);
        let mut out = Cursor::new(Vec::new());
        image.write_to(&mut out, format).unwrap();
        out.into_inner()
    }

    #[test]
    fn avatar_download_admission_rejects_unrenderable_headers_and_mime_mismatch() {
        let malformed = validate(b"not an image".to_vec(), None).unwrap_err();
        assert!(
            retryable(&malformed),
            "a corrected response at the same source must be retryable"
        );
        assert!(validate(encoded(image::ImageFormat::Png, 1), Some("image/jpeg")).is_err());
        assert!(validate(encoded(image::ImageFormat::Png, 4097), None).is_err());
        let mut huge = encoded(image::ImageFormat::Png, 1);
        huge.resize(MAX_AVATAR_BYTES + 1, 0);
        assert!(validate(huge, None).is_err());
        for format in [
            image::ImageFormat::Png,
            image::ImageFormat::Jpeg,
            image::ImageFormat::Gif,
            image::ImageFormat::WebP,
        ] {
            let bytes = encoded(format, 2);
            let admitted = validate(bytes.clone(), None).unwrap();
            assert_eq!(admitted.bytes(), bytes);
            assert_eq!((admitted.width(), admitted.height()), (2, 1));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn avatar_selected_url_policy_rejects_local_hosts_without_fallback() {
        let selected = SelectedAvatar::RemoteImage {
            url: "https://127.0.0.1/image.png".into(),
            cache_key: "test".into(),
        };
        let error = fetch(
            &selected,
            Some("https://blossom.example"),
            &BlossomHttpTransport::new(false),
        )
        .await
        .unwrap_err();
        assert!(!retryable(&error));
        assert!(matches!(error, AppError::UnsafeMediaFetch(_)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn avatar_trusted_origins_rejects_untrusted_initial_and_redirect_hosts() {
        let selected = SelectedAvatar::RemoteImage {
            url: "https://untrusted.example/avatar.png".into(),
            cache_key: "test-untrusted".into(),
        };
        let error = fetch_with_origins(
            &selected,
            None,
            &BlossomHttpTransport::new(false),
            Some(vec!["https://trusted.example".into()]),
        )
        .await
        .unwrap_err();
        assert!(!retryable(&error));
        assert!(matches!(error, AppError::UnsafeMediaFetch(_)));
        assert!(storage_sqlite::url_matches_trusted_origins(
            "https://trusted.example/a.png",
            &["https://trusted.example".into()]
        ));
        assert!(!storage_sqlite::url_matches_trusted_origins(
            "https://attacker.example/a.png",
            &["https://trusted.example".into()]
        ));
    }
}

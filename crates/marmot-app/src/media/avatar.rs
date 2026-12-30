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
/// kind-0 metadata names. When `trusted_origins` is `Some`, a `RemoteImage` URL
/// must be on one of them, and each redirect must reach one of them or stay on
/// the redirecting host's registrable domain, scheme and port.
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
    const PNG: &[u8] = include_bytes!("../../tests/fixtures/images/2x1.png");
    #[test]
    fn avatar_download_accepts_long_animations_without_relaxing_sticker_limits() {
        for bytes in [
            include_bytes!("../../tests/fixtures/images/201-frames.png").as_slice(),
            include_bytes!("../../tests/fixtures/images/201-frames.gif").as_slice(),
            include_bytes!("../../tests/fixtures/images/201-frames.webp").as_slice(),
        ] {
            assert!(matches!(
                crate::image_inspect::inspect_image(bytes),
                Err(crate::image_inspect::ImageRejection::ExceedsLimits(_))
            ));
            validate(bytes.to_vec(), None).unwrap();
        }
    }

    #[test]
    fn avatar_download_requires_image_data_and_valid_headers() {
        let mut bad_crc = PNG.to_vec();
        bad_crc[29] ^= 1;
        assert!(validate(bad_crc, None).is_err());
        let mut bad_frame = include_bytes!("../../tests/fixtures/images/apng.png").to_vec();
        let control = bad_frame.windows(4).position(|w| w == b"fcTL").unwrap();
        bad_frame[control + 11] = 3;
        bad_frame[control + 30..control + 34].copy_from_slice(&0x290e_d222_u32.to_be_bytes());
        assert_eq!(
            crate::image_inspect::ImageFormat::Png.avatar_dimensions(&bad_frame),
            Err(crate::image_inspect::ImageRejection::Malformed(
                "APNG frame dimensions exceed canvas"
            ))
        );
        assert!(validate(bad_frame, None).is_err());
        let jpeg = include_bytes!("../../tests/fixtures/images/2x1.jpg");
        let scan = jpeg.windows(2).position(|w| w == [0xff, 0xda]).unwrap();
        assert!(validate(jpeg[..scan].to_vec(), None).is_err());
        let mut extended = jpeg.to_vec();
        let sof = extended.windows(2).position(|w| w == [0xff, 0xc0]).unwrap();
        extended[sof + 1] = 0xc1;
        validate(extended.clone(), None).unwrap();
        extended[sof + 4] = 12;
        assert!(validate(extended, None).is_err());
        let mut webp = include_bytes!("../../tests/fixtures/images/animated.webp")[..30].to_vec();
        webp[4..8].copy_from_slice(&22u32.to_le_bytes());
        assert!(validate(webp, None).is_err());
        assert!(validate(PNG[..33].to_vec(), None).is_err());
        let mut gif = include_bytes!("../../tests/fixtures/images/2x1.gif").to_vec();
        gif[10] = 0xff;
        assert!(validate(gif, None).is_err());
    }

    #[test]
    fn avatar_download_accepts_canonicalized_mime_and_maximum_canvas() {
        let bytes = include_bytes!("../../tests/fixtures/images/4096x4096.png");
        let image = validate(bytes.to_vec(), Some("IMAGE/PNG")).unwrap();
        assert_eq!((image.width(), image.height()), (4096, 4096));
        validate(
            include_bytes!("../../tests/fixtures/images/cmyk.jpg").to_vec(),
            Some("image/jpeg"),
        )
        .unwrap();
    }

    #[test]
    fn avatar_download_admission_rejects_unrenderable_headers_and_mime_mismatch() {
        let malformed = validate(b"not an image".to_vec(), None).unwrap_err();
        assert!(
            retryable(&malformed),
            "a corrected response at the same source must be retryable"
        );
        assert!(validate(PNG.to_vec(), Some("image/jpeg")).is_err());
        assert!(
            validate(
                include_bytes!("../../tests/fixtures/images/4097x1.png").to_vec(),
                None
            )
            .is_err()
        );
        let mut huge = PNG.to_vec();
        huge.resize(MAX_AVATAR_BYTES + 1, 0);
        assert!(validate(huge, None).is_err());
        for (bytes, mime, size) in [
            (PNG, "image/png", (2, 1)),
            (
                include_bytes!("../../tests/fixtures/images/2x1.jpg").as_slice(),
                "image/jpeg",
                (2, 1),
            ),
            (
                include_bytes!("../../tests/fixtures/images/2x1.gif").as_slice(),
                "image/gif",
                (2, 1),
            ),
            (
                include_bytes!("../../tests/fixtures/images/2x1.webp").as_slice(),
                "image/webp",
                (2, 1),
            ),
            (
                include_bytes!("../../tests/fixtures/images/4096x1.png").as_slice(),
                "image/png",
                (4096, 1),
            ),
            (
                include_bytes!("../../tests/fixtures/images/apng.png").as_slice(),
                "image/png",
                (2, 2),
            ),
            (
                include_bytes!("../../tests/fixtures/images/animated.gif").as_slice(),
                "image/gif",
                (2, 2),
            ),
            (
                include_bytes!("../../tests/fixtures/images/animated.webp").as_slice(),
                "image/webp",
                (4, 4),
            ),
            (
                include_bytes!("../../tests/fixtures/images/lossy.webp").as_slice(),
                "image/webp",
                (4, 4),
            ),
            (
                include_bytes!("../../tests/fixtures/images/progressive.jpg").as_slice(),
                "image/jpeg",
                (16, 16),
            ),
            (
                include_bytes!("../../tests/fixtures/images/over-frame-limit.png").as_slice(),
                "image/png",
                (1, 1),
            ),
        ] {
            for declared in [None, Some(mime)] {
                let admitted = validate(bytes.to_vec(), declared).unwrap();
                assert_eq!(admitted.bytes(), bytes);
                assert_eq!((admitted.width(), admitted.height()), size);
            }
            assert!(validate(bytes[..12].to_vec(), Some(mime)).is_err());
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
        assert!(matches!(error, AppError::UnsafeMediaFetch(detail)
            if detail == "avatar URL is outside trusted deployment origins"));

        use crate::media::{
            blossom,
            tests::{http_redirect_response, spawn_http_response},
        };
        let origins = ["https://trusted.example".to_owned()];
        let start = url::Url::parse("https://trusted.example/a.png").unwrap();
        let validate = |current: &url::Url, location: &str| {
            blossom::validate_profile_image_redirect_with_origins(current, location, Some(&origins))
        };
        assert_eq!(
            validate(&start, "/next.png").unwrap().as_str(),
            "https://trusted.example/next.png"
        );
        let server = spawn_http_response(http_redirect_response("https://attacker.example/a.png"));
        let transport = BlossomHttpTransport::new(true);
        let error = blossom::fetch_http_with_bounded_redirects(
            url::Url::parse(&server).unwrap(),
            MAX_AVATAR_BYTES as u64,
            tokio::time::Instant::now() + std::time::Duration::from_secs(5),
            None,
            None,
            |url| {
                assert_eq!(
                    url.origin().ascii_serialization(),
                    server,
                    "must not dial the redirect"
                );
                let transport = &transport;
                async move { transport.client_for_url(&url).await }
            },
            validate,
        )
        .await
        .unwrap_err();
        assert!(!retryable(&error));
        assert!(matches!(error, AppError::UnsafeMediaFetch(detail)
            if detail == "avatar redirect target is outside trusted deployment origins"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn white_noise_avatar_requires_a_trusted_origin_and_limits_each_redirect() {
        let origins = crate::runtime::attachment_permission::deployment_trusted_avatar_origins(
            &crate::MarmotAppConfig::white_noise(),
        );
        assert!(
            storage_sqlite::url_matches_trusted_origins(
                "https://blossom.primal.net/avatar.png",
                &origins,
            ),
            "White Noise profile image server must be in trusted avatar origins: {origins:?}"
        );

        // A sibling is a valid redirect destination, never an initial origin.
        for url in [
            "https://third-party.example/avatar.png",
            "https://r2a.primal.net/avatar.png",
        ] {
            let untrusted = SelectedAvatar::RemoteImage {
                url: url.into(),
                cache_key: "test-untrusted".into(),
            };
            let err = fetch_with_origins(
                &untrusted,
                None,
                &BlossomHttpTransport::new(false),
                Some(origins.clone()),
            )
            .await
            .unwrap_err();
            assert!(!retryable(&err));
            assert!(matches!(err, AppError::UnsafeMediaFetch(_)));
        }

        let start = url::Url::parse("https://blossom.primal.net/avatar.png").unwrap();
        for allowed_location in [
            "/cdn/avatar.png",
            "https://blossom.primal.net/other.png",
            "https://blossom.divine.video/avatar.png",
            // The host blossom.primal.net redirects every picture to (mdk#5254).
            "https://r2a.primal.net/uploads2/a/b/avatar.png",
        ] {
            assert!(
                super::super::blossom::validate_profile_image_redirect_with_origins(
                    &start,
                    allowed_location,
                    Some(&origins),
                )
                .is_ok(),
                "trusted redirect target must be accepted: {allowed_location}"
            );
        }
        // A private suffix can serve unrelated tenants. A hop within one
        // tenant must not authorize the next hop to a different tenant.
        let tenant = url::Url::parse("https://a.github.io/avatar.png").unwrap();
        let tenant_origins = [tenant.origin().ascii_serialization()];
        let sibling = super::super::blossom::validate_profile_image_redirect_with_origins(
            &tenant,
            "https://cdn.a.github.io/avatar.png",
            Some(&tenant_origins),
        )
        .unwrap();
        assert!(matches!(
            super::super::blossom::validate_profile_image_redirect_with_origins(
                &sibling,
                "https://b.github.io/avatar.png",
                Some(&tenant_origins),
            ),
            Err(AppError::UnsafeMediaFetch(_))
        ));

        for rejected_location in [
            "https://evil.example/avatar.png",
            "https://blossom.primal.net.evil.example/avatar.png",
            "https://r2a.primal.net.evil.example/avatar.png",
            "https://notprimal.net/avatar.png",
            "https://blossom.primal.net:8443/avatar.png",
            "https://r2a.primal.net:8443/avatar.png",
            "http://r2a.primal.net/avatar.png",
        ] {
            let err = super::super::blossom::validate_profile_image_redirect_with_origins(
                &start,
                rejected_location,
                Some(&origins),
            )
            .unwrap_err();
            assert!(!retryable(&err));
            assert!(
                matches!(err, AppError::UnsafeMediaFetch(_)),
                "out-of-policy redirect must fail with UnsafeMediaFetch for {rejected_location}: {err:?}"
            );
        }
    }
}

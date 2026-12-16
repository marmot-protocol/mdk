//! Seam 6 fuzz target: header checks on image bytes fetched before any tap.
//!
//! Mode 0 drives `inspect_image`, the hand-written PNG/APNG, GIF, WebP and
//! JPEG walker that admits sticker and custom-emoji assets. Mode 1 drives
//! `validate_avatar_image`, which admits profile pictures from a URL the
//! sender's kind-0 names and decrypted group images, with or without a
//! declared media type.

use marmot_app::{inspect_image, validate_avatar_image};

use crate::MAX_INPUT_BYTES;
use crate::cursor::BoundedCursor;

/// Both checks bound dimensions and pixels. Only stickers and emoji limit frames.
const MAX_DIMENSION: u32 = 4096;
const MAX_PIXELS: u64 = 4096 * 4096;
const MAX_FRAMES: u32 = 200;

const DECLARED_TYPES: [Option<&str>; 7] = [
    None,
    Some("image/png"),
    Some("image/jpeg"),
    Some("image/gif"),
    Some("image/webp"),
    Some("IMAGE/PNG"),
    Some("image/tiff"),
];

/// Bounded entrypoint for Seam 6 (`marmot-app` image header checks).
pub fn fuzz_image_headers(raw: &[u8]) {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    let mode = cursor.take_u8();
    if mode.is_multiple_of(2) {
        fuzz_inspect_image(cursor.rest());
    } else {
        let declared = DECLARED_TYPES[usize::from(mode / 2) % DECLARED_TYPES.len()];
        fuzz_avatar(cursor.rest(), declared);
    }
}

fn fuzz_inspect_image(bytes: &[u8]) {
    let Ok(image) = inspect_image(bytes) else {
        return;
    };
    let magic = match image.mime {
        "image/png" | "image/apng" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/gif" => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
        "image/webp" => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
        "image/jpeg" => bytes.starts_with(b"\xff\xd8\xff"),
        _ => false,
    };
    assert!(magic, "an admitted image's type comes from its magic bytes");
    assert_within_limits(image.width, image.height);
    assert!(
        (1..=MAX_FRAMES).contains(&image.frames),
        "admitted frame count is within limits"
    );
}

fn fuzz_avatar(bytes: &[u8], declared: Option<&str>) {
    let Ok(avatar) = validate_avatar_image(bytes.to_vec(), declared) else {
        return;
    };
    assert_eq!(avatar.bytes(), bytes, "an admitted avatar keeps its bytes");
    assert_within_limits(avatar.width(), avatar.height());
}

fn assert_within_limits(width: u32, height: u32) {
    assert!(
        (1..=MAX_DIMENSION).contains(&width) && (1..=MAX_DIMENSION).contains(&height),
        "admitted dimensions are within limits"
    );
    assert!(
        u64::from(width) * u64::from(height) <= MAX_PIXELS,
        "admitted pixel count is within limits"
    );
}

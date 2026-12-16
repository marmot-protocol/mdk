#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures write temporary image files under tempfile::tempdir()"
)]

use std::borrow::Cow;
use std::io::{Cursor, Read};

use image::ImageDecoder;
use image::metadata::Orientation;
use sha2::{Digest, Sha256};

use super::*;

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn encode_base(format: image::ImageFormat, width: u32, height: u32) -> Vec<u8> {
    let img = image::DynamicImage::new_rgb8(width, height);
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, format).unwrap();
    out.into_inner()
}

/// Builds a TIFF EXIF payload carrying `Make`, `Orientation`, and a trailing
/// GPS/device secret in either little-endian (`II`) or big-endian (`MM`).
fn build_rich_exif_tiff(orientation: Option<u8>, big_endian: bool, secret: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let put_u16 = |buf: &mut Vec<u8>, v: u16| {
        buf.extend_from_slice(&if big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        });
    };
    let put_u32 = |buf: &mut Vec<u8>, v: u32| {
        buf.extend_from_slice(&if big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        });
    };

    out.extend_from_slice(if big_endian { b"MM" } else { b"II" });
    put_u16(&mut out, 42);
    put_u32(&mut out, 8);

    let entry_count = if orientation.is_some() { 2_u16 } else { 1_u16 };
    put_u16(&mut out, entry_count);

    // Entry 1: Make (0x010F), ASCII string located after IFD0.
    let data_offset = 8 + 2 + u32::from(entry_count) * 12 + 4;
    put_u16(&mut out, 0x010F);
    put_u16(&mut out, 2); // ASCII
    put_u32(&mut out, secret.len() as u32);
    put_u32(&mut out, data_offset);

    if let Some(orient) = orientation {
        put_u16(&mut out, 0x0112);
        put_u16(&mut out, 3); // SHORT
        put_u32(&mut out, 1);
        put_u16(&mut out, u16::from(orient));
        put_u16(&mut out, 0);
    }

    put_u32(&mut out, 0); // next IFD = 0
    out.extend_from_slice(secret);
    out
}

fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut seg = Vec::with_capacity(4 + payload.len());
    seg.push(0xFF);
    seg.push(marker);
    seg.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    seg.extend_from_slice(payload);
    seg
}

fn png_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let crc = png_crc32(kind, payload);
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc.to_be_bytes());
    out
}

fn webp_chunk(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len() + (payload.len() & 1));
    out.extend_from_slice(fourcc);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    if payload.len() & 1 == 1 {
        out.push(0);
    }
    out
}

fn webp_container(chunks: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = chunks.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(12 + payload_len);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((4 + payload_len) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    for chunk in chunks {
        out.extend_from_slice(chunk);
    }
    out
}

#[test]
fn jpeg_strips_exif_xmp_iptc_mpf_com_jfif_thumbnail_and_trailing_bytes() {
    let base = encode_base(image::ImageFormat::Jpeg, 4, 3);
    assert_eq!(&base[..2], &[0xFF, 0xD8]);

    let mut jpeg = vec![0xFF, 0xD8];
    // JFIF with 1x1 RGB embedded thumbnail (3 bytes) that must be stripped.
    let mut jfif = b"JFIF\0\x01\x01\x01\x00\x48\x00\x48\x01\x01".to_vec();
    jfif.extend_from_slice(b"THM");
    jpeg.extend(jpeg_segment(0xE0, &jfif));
    // JFXX extension thumbnail must be dropped.
    jpeg.extend(jpeg_segment(0xE0, b"JFXX\0\x10ThumbSecret"));
    // EXIF APP1 with Orientation=1 + GPS/device secrets (little-endian).
    let mut exif = EXIF_HEADER.to_vec();
    exif.extend(build_rich_exif_tiff(
        Some(1),
        false,
        b"GPS:37.7749,-122.4194;Device:SecretPhone\0",
    ));
    jpeg.extend(jpeg_segment(0xE1, &exif));
    // XMP APP1.
    jpeg.extend(jpeg_segment(
        0xE1,
        b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>SecretXmp</x:xmpmeta>",
    ));
    // APP2 ICC_PROFILE (must be preserved) and APP2 MPF (must be dropped).
    let icc_payload = b"ICC_PROFILE\0\x01\x01KeepThisIccProfile";
    jpeg.extend(jpeg_segment(0xE2, icc_payload));
    jpeg.extend(jpeg_segment(0xE2, b"MPF\0SecretEmbeddedPreview"));
    // APP13 Photoshop/IPTC (must be dropped) and APP14 Adobe (canonical 12 bytes
    // preserved, any trailing bytes stripped).
    jpeg.extend(jpeg_segment(0xED, b"Photoshop 3.0\0SecretIptc"));
    let adobe_payload = b"Adobe\x00\x64\x00\x00\x00\x00\x01";
    let mut oversized_adobe = adobe_payload.to_vec();
    oversized_adobe.extend_from_slice(b"SecretAdobeTail");
    jpeg.extend(jpeg_segment(0xEE, &oversized_adobe));
    // COM comment (must be dropped).
    jpeg.extend(jpeg_segment(0xFE, b"SecretComment"));
    jpeg.extend_from_slice(&base[2..]);
    // Trailing motion-photo bytes after EOI (must be dropped).
    jpeg.extend_from_slice(b"TrailingMotionPhotoMp4Bytes");

    let cleaned = sanitize_image_bytes(&jpeg).unwrap();
    assert!(matches!(cleaned, Cow::Owned(_)));
    for secret in [
        b"THM" as &[u8],
        b"ThumbSecret",
        b"GPS:37.7749",
        b"SecretPhone",
        b"SecretXmp",
        b"SecretEmbeddedPreview",
        b"SecretIptc",
        b"SecretAdobeTail",
        b"SecretComment",
        b"TrailingMotionPhotoMp4Bytes",
        b"Exif\0\0",
    ] {
        assert!(
            !contains_subslice(&cleaned, secret),
            "JPEG still contains {:?}",
            String::from_utf8_lossy(secret)
        );
    }
    assert!(contains_subslice(&cleaned, icc_payload));
    assert!(contains_subslice(&cleaned, adobe_payload));
    assert!(contains_subslice(&cleaned, b"JFIF\0"));

    let decoded = image::load_from_memory_with_format(&cleaned, image::ImageFormat::Jpeg).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (4, 3));

    // Idempotent and zero-copy on second pass.
    let second = sanitize_image_bytes(&cleaned).unwrap();
    assert!(matches!(second, Cow::Borrowed(_)));
    assert_eq!(second.as_ref(), cleaned.as_ref());
}

#[test]
fn jpeg_preserves_canonical_orientation_only_for_non_default_orientations() {
    let base = encode_base(image::ImageFormat::Jpeg, 4, 2);
    let expected = [
        (2_u8, Orientation::FlipHorizontal),
        (3_u8, Orientation::Rotate180),
        (4_u8, Orientation::FlipVertical),
        (5_u8, Orientation::Rotate90FlipH),
        (6_u8, Orientation::Rotate90),
        (7_u8, Orientation::Rotate270FlipH),
        (8_u8, Orientation::Rotate270),
    ];

    for (orient, expected_orientation) in expected {
        for big_endian in [false, true] {
            let mut jpeg = vec![0xFF, 0xD8];
            let mut exif = EXIF_HEADER.to_vec();
            exif.extend(build_rich_exif_tiff(
                Some(orient),
                big_endian,
                b"GPS:48.8566,2.3522;SecretCamera\0",
            ));
            jpeg.extend(jpeg_segment(0xE1, &exif));
            jpeg.extend_from_slice(&base[2..]);

            let cleaned = sanitize_image_bytes(&jpeg).unwrap();
            assert!(!contains_subslice(&cleaned, b"GPS:48.8566"));
            assert!(!contains_subslice(&cleaned, b"SecretCamera"));
            // Endianness is canonicalized to big-endian MM regardless of source.
            assert!(contains_subslice(&cleaned, b"Exif\0\0MM\0*"));

            let mut decoder = image::ImageReader::with_format(
                Cursor::new(cleaned.as_ref()),
                image::ImageFormat::Jpeg,
            )
            .into_decoder()
            .unwrap();
            assert_eq!(
                decoder.orientation().unwrap(),
                expected_orientation,
                "orientation {orient}, big_endian={big_endian}"
            );

            // Second pass hits the zero-copy Unchanged fast path.
            let second = sanitize_image_bytes(&cleaned).unwrap();
            assert!(
                matches!(second, Cow::Borrowed(_)),
                "orientation {orient} second pass should be Unchanged"
            );
        }
    }
}

#[test]
fn jpeg_entropy_scan_handles_64kib_boundary_stuffing_restarts_and_progressive_scans() {
    // Construct a synthetic multi-scan JPEG whose first scan puts 0xFF 0x00,
    // 0xFF 0xD0 (RST0), and 0xFF 0xFF 0xFE (COM between scans) right across
    // the 64 KiB scan buffer boundary.
    let mut jpeg = vec![0xFF, 0xD8];
    jpeg.extend(jpeg_segment(0xE1, b"Exif\0\0SecretBeforeScan"));
    // Minimal SOF0 (6-byte payload) + SOS (4-byte payload).
    jpeg.extend(jpeg_segment(0xC0, &[8, 0, 1, 0, 1, 1]));
    jpeg.extend(jpeg_segment(0xDA, &[1, 1, 0, 0]));
    let scan1_start = jpeg.len();
    // Place 0xFF at exact byte SCAN_BUFFER_BYTES - 1 inside scan 1, followed by 0x00.
    let pad_before_ff = SCAN_BUFFER_BYTES - 1;
    jpeg.resize(scan1_start + pad_before_ff, 0x42);
    jpeg.extend_from_slice(&[0xFF, 0x00]); // stuffed literal across chunk boundary
    jpeg.extend_from_slice(&[0xFF, 0xD0]); // RST0 restart marker inside scan
    jpeg.extend_from_slice(&[0x11, 0x22]);
    // Put a COM marker with multiple 0xFF fill bytes between two scans.
    jpeg.extend_from_slice(&[0xFF, 0xFF, 0xFE, 0x00, 0x0B]);
    jpeg.extend_from_slice(b"MidScanSe");
    // Second scan ending with 0xFF at chunk boundary followed by EOI (0xD9).
    jpeg.extend(jpeg_segment(0xDA, &[1, 1, 0, 0]));
    let scan2_start = jpeg.len();
    jpeg.resize(scan2_start + SCAN_BUFFER_BYTES - 1, 0x33);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    jpeg.extend_from_slice(b"AfterEoi");

    let cleaned = sanitize_image_bytes(&jpeg).unwrap();
    assert!(!contains_subslice(&cleaned, b"SecretBeforeScan"));
    assert!(!contains_subslice(&cleaned, b"MidScanSe"));
    assert!(!contains_subslice(&cleaned, b"AfterEoi"));
    assert!(cleaned.ends_with(&[0xFF, 0xD9]));
    // Confirm the stuffed 0xFF 0x00 and RST0 marker inside scan 1 survived intact.
    assert!(contains_subslice(
        &cleaned,
        &[0x42, 0xFF, 0x00, 0xFF, 0xD0, 0x11, 0x22]
    ));
}

#[test]
fn png_strips_metadata_chunks_preserves_color_apng_and_canonical_orientation() {
    let base = encode_base(image::ImageFormat::Png, 3, 2);
    // Split after IHDR (8 signature + 25 IHDR = 33 bytes).
    let (head, tail) = base.split_at(33);
    let iend_pos = tail.len() - 12;
    let (middle, iend) = tail.split_at(iend_pos);

    let mut png = head.to_vec();
    png.extend(png_chunk(
        b"eXIf",
        &build_rich_exif_tiff(Some(6), false, b"GPS:51.5074,-0.1278;PngCamera\0"),
    ));
    png.extend(png_chunk(b"tEXt", b"Author\0SecretPngAuthor"));
    png.extend(png_chunk(
        b"iTXt",
        b"XML:com.adobe.xmp\0\0\0\0\0<xmp>SecretPngXmp</xmp>",
    ));
    png.extend(png_chunk(b"zTXt", b"Comment\0\0SecretZtxt"));
    png.extend(png_chunk(b"tIME", &[0x07, 0xEA, 12, 16, 12, 0, 0]));
    // Private ancillary chunk (lowercase first byte = ancillary).
    png.extend(png_chunk(b"iDOT", b"ApplePrivateMeta"));
    // Keep sRGB and pHYs.
    let srgb = png_chunk(b"sRGB", &[0]);
    png.extend(&srgb);
    png.extend_from_slice(middle);
    // Post-IDAT metadata must also be stripped.
    png.extend(png_chunk(b"tEXt", b"Software\0PostIdatSecret"));
    png.extend_from_slice(iend);
    png.extend_from_slice(b"TrailingPngGarbage");

    let cleaned = sanitize_image_bytes(&png).unwrap();
    for secret in [
        b"GPS:51.5074" as &[u8],
        b"PngCamera",
        b"SecretPngAuthor",
        b"SecretPngXmp",
        b"SecretZtxt",
        b"ApplePrivateMeta",
        b"PostIdatSecret",
        b"TrailingPngGarbage",
    ] {
        assert!(
            !contains_subslice(&cleaned, secret),
            "PNG still contains {:?}",
            String::from_utf8_lossy(secret)
        );
    }
    assert!(contains_subslice(&cleaned, &srgb));
    assert!(!contains_subslice(&cleaned, b"tIME"));

    let mut decoder =
        image::ImageReader::with_format(Cursor::new(cleaned.as_ref()), image::ImageFormat::Png)
            .into_decoder()
            .unwrap();
    assert_eq!(decoder.orientation().unwrap(), Orientation::Rotate90);
    let decoded = image::load_from_memory_with_format(&cleaned, image::ImageFormat::Png).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (3, 2));

    // Second pass is zero-copy Unchanged.
    assert!(matches!(
        sanitize_image_bytes(&cleaned).unwrap(),
        Cow::Borrowed(_)
    ));
}

#[test]
fn webp_strips_exif_and_xmp_downgrades_simple_and_preserves_iccp_orientation_and_anmf() {
    let simple = encode_base(image::ImageFormat::WebP, 4, 2);
    // Simple WebP payload starts at offset 12.
    let image_chunk = simple[12..].to_vec();

    // Case 1: Extended WebP with EXIF (Orientation=1) + XMP + unknown chunk -> downgrades to simple WebP.
    let mut vp8x_flags_exif_xmp = vec![0x0C, 0x01, 0x02, 0x03]; // EXIF|XMP + non-zero reserved bytes
    vp8x_flags_exif_xmp.extend_from_slice(&[3, 0, 0, 1, 0, 0]); // 4x2 canvas
    let mut ext1 = webp_container(&[
        webp_chunk(b"VP8X", &vp8x_flags_exif_xmp),
        image_chunk.clone(),
        webp_chunk(
            b"EXIF",
            &build_rich_exif_tiff(Some(1), false, b"GPS:35.6762,139.6503;WebpCam\0"),
        ),
        webp_chunk(b"XMP ", b"<x:xmpmeta>SecretWebpXmp</x:xmpmeta>"),
        webp_chunk(b"JUNK", b"SecretUnknownWebpChunk"),
    ]);
    ext1.extend_from_slice(b"TrailingWebpSecret");

    let cleaned1 = sanitize_image_bytes(&ext1).unwrap();
    for secret in [
        b"GPS:35.6762" as &[u8],
        b"WebpCam",
        b"SecretWebpXmp",
        b"SecretUnknownWebpChunk",
        b"TrailingWebpSecret",
        b"VP8X",
        b"EXIF",
        b"XMP ",
    ] {
        assert!(!contains_subslice(&cleaned1, secret));
    }
    let decoded1 =
        image::load_from_memory_with_format(&cleaned1, image::ImageFormat::WebP).unwrap();
    assert_eq!((decoded1.width(), decoded1.height()), (4, 2));
    assert!(matches!(
        sanitize_image_bytes(&cleaned1).unwrap(),
        Cow::Borrowed(_)
    ));

    // Case 2: Extended WebP with ICCP + EXIF (Orientation=8 + GPS) + XMP -> keeps ICCP + canonical EXIF.
    let mut vp8x_iccp_exif = vec![0x2C, 0, 0, 0]; // ICCP | EXIF | XMP
    vp8x_iccp_exif.extend_from_slice(&[3, 0, 0, 1, 0, 0]);
    let iccp_data = b"FakeIccProfilePayload";
    let ext2 = webp_container(&[
        webp_chunk(b"VP8X", &vp8x_iccp_exif),
        webp_chunk(b"ICCP", iccp_data),
        image_chunk.clone(),
        webp_chunk(
            b"EXIF",
            &build_rich_exif_tiff(Some(8), false, b"GPS:40.7128,-74.0060;SecretWebp\0"),
        ),
        webp_chunk(b"XMP ", b"DropMeXmp"),
    ]);
    let cleaned2 = sanitize_image_bytes(&ext2).unwrap();
    assert!(!contains_subslice(&cleaned2, b"GPS:40.7128"));
    assert!(!contains_subslice(&cleaned2, b"SecretWebp"));
    assert!(!contains_subslice(&cleaned2, b"DropMeXmp"));
    assert!(contains_subslice(&cleaned2, iccp_data));
    // VP8X flags should now be ICCP (0x20) | EXIF (0x08) = 0x28, XMP cleared.
    assert_eq!(cleaned2[20], 0x28);
    let mut decoder =
        image::ImageReader::with_format(Cursor::new(cleaned2.as_ref()), image::ImageFormat::WebP)
            .into_decoder()
            .unwrap();
    assert_eq!(decoder.orientation().unwrap(), Orientation::Rotate270);
    assert!(matches!(
        sanitize_image_bytes(&cleaned2).unwrap(),
        Cow::Borrowed(_)
    ));

    // Case 3: Animated WebP with a hidden metadata sub-chunk inside ANMF.
    let mut vp8x_anim = vec![0x0A, 0, 0, 0]; // ANIM | EXIF
    vp8x_anim.extend_from_slice(&[3, 0, 0, 1, 0, 0]);
    let mut anmf_payload = vec![0_u8; 16];
    anmf_payload[6..9].copy_from_slice(&[3, 0, 0]); // width - 1
    anmf_payload[9..12].copy_from_slice(&[1, 0, 0]); // height - 1
    anmf_payload.extend(webp_chunk(b"XMP ", b"HiddenInsideAnmf"));
    anmf_payload.extend(&image_chunk);
    let anim = webp_container(&[
        webp_chunk(b"VP8X", &vp8x_anim),
        webp_chunk(b"ANIM", &[0, 0, 0, 0, 0, 0]),
        webp_chunk(b"ANMF", &anmf_payload),
        webp_chunk(b"EXIF", &build_rich_exif_tiff(Some(1), true, b"AnimExif\0")),
    ]);
    let cleaned_anim = sanitize_image_bytes(&anim).unwrap();
    assert!(!contains_subslice(&cleaned_anim, b"HiddenInsideAnmf"));
    assert!(!contains_subslice(&cleaned_anim, b"AnimExif"));
    assert!(contains_subslice(&cleaned_anim, b"ANIM"));
    assert!(contains_subslice(&cleaned_anim, b"ANMF"));
}

#[test]
fn gif_strips_comments_xmp_magic_trailer_and_keeps_netscape_looping() {
    let base = encode_base(image::ImageFormat::Gif, 2, 2);
    assert_eq!(base.last(), Some(&0x3B));
    let before_trailer = &base[..base.len() - 1];

    let mut gif = before_trailer.to_vec();
    // NETSCAPE2.0 animation loop extension (must be preserved).
    let netscape = b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00";
    gif.extend_from_slice(netscape);
    // Comment extension (must be dropped).
    gif.extend_from_slice(b"\x21\xFE\x0DSecretGifNote\x00");
    // Plain Text extension (must be dropped).
    gif.extend_from_slice(
        b"\x21\x01\x0C\x00\x00\x00\x00\x01\x00\x01\x00\x01\x01\x00\x00\x09PlainNote\x00",
    );
    // Adobe XMP DataXMP with authentic 258-byte magic trailer (must be dropped).
    gif.extend_from_slice(b"\x21\xFF\x0BXMP DataXMP");
    gif.extend_from_slice(b"<x:xmpmeta>SecretGifXmp</x:xmpmeta>");
    gif.push(0x01);
    for b in (0_u8..=255).rev() {
        gif.push(b);
    }
    gif.push(0x00);
    // Trailer + trailing bytes (trailing bytes must be dropped).
    gif.push(0x3B);
    gif.extend_from_slice(b"TrailingGifGarbage");

    let cleaned = sanitize_image_bytes(&gif).unwrap();
    for secret in [
        b"SecretGifNote" as &[u8],
        b"PlainNote",
        b"SecretGifXmp",
        b"XMP DataXMP",
        b"TrailingGifGarbage",
    ] {
        assert!(!contains_subslice(&cleaned, secret));
    }
    assert!(contains_subslice(&cleaned, netscape));
    assert_eq!(cleaned.last(), Some(&0x3B));

    let decoded = image::load_from_memory_with_format(&cleaned, image::ImageFormat::Gif).unwrap();
    assert_eq!((decoded.width(), decoded.height()), (2, 2));
    assert!(matches!(
        sanitize_image_bytes(&cleaned).unwrap(),
        Cow::Borrowed(_)
    ));
}

#[test]
fn streaming_file_plan_matches_in_memory_and_honors_cancellation() {
    let dir = tempfile::tempdir().unwrap();
    let base = encode_base(image::ImageFormat::Jpeg, 4, 4);
    let mut jpeg = vec![0xFF, 0xD8];
    let mut exif = EXIF_HEADER.to_vec();
    exif.extend(build_rich_exif_tiff(
        Some(6),
        false,
        b"GPS:37.3346,-122.0090;StreamingSecret\0",
    ));
    jpeg.extend(jpeg_segment(0xE1, &exif));
    jpeg.extend_from_slice(&base[2..]);
    let path = dir.path().join("photo.jpg");
    std::fs::write(&path, &jpeg).unwrap();

    let expected = sanitize_image_bytes(&jpeg).unwrap();
    let mut file = std::fs::File::open(&path).unwrap();
    let mut source = FileSource::new(&mut file, jpeg.len() as u64);
    let plan = plan_sanitization(&mut source, &|| false).unwrap();
    assert_eq!(plan.output_len(jpeg.len() as u64), expected.len() as u64);

    let mut streamed = Vec::new();
    let mut last_progress = 0_u64;
    {
        let mut reader = PlanReader::new(&mut source, plan.clone(), &|| false, |n| {
            assert!(n >= last_progress);
            last_progress = n;
        });
        reader.read_to_end(&mut streamed).unwrap();
    }
    assert_eq!(streamed, expected.as_ref());
    assert_eq!(last_progress, expected.len() as u64);
    assert_eq!(
        sanitized_sha256(&mut source, plan.clone(), &|| false).unwrap(),
        <[u8; 32]>::from(Sha256::digest(expected.as_ref()))
    );

    // Cancellation stops both planning and streaming.
    assert_eq!(
        plan_sanitization(&mut source, &|| true),
        Err(SanitizeError::Cancelled)
    );
    let mut cancelled_reader = PlanReader::new(&mut source, plan, &|| true, |_| {});
    let mut buf = [0_u8; 16];
    assert_eq!(
        cancelled_reader.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
}

#[test]
fn malformed_supported_images_fail_closed_while_non_raster_attachments_pass_through() {
    for malformed in [
        b"\xFF\xD8\xFF".as_slice(),
        b"\xFF\xD8\xFF\xD9",
        b"\xFF\xD8\xFF\xE1\x00\x10short",
        b"\x89PNG\r\n\x1a\n",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0DIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x00\x00\x00\x00",
        b"RIFF\x10\x00\x00\x00WEBPbad",
        b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x3B",
    ] {
        assert!(
            sanitize_image_bytes(malformed).is_err(),
            "sanitize_image_bytes must reject malformed input"
        );
        assert!(
            sanitize_attachment_bytes(malformed).is_err(),
            "sanitize_attachment_bytes must fail closed on malformed supported images"
        );
    }

    // PNG with an unknown critical chunk fails closed.
    let base_png = encode_base(image::ImageFormat::Png, 1, 1);
    let mut bad_critical = base_png[..33].to_vec();
    bad_critical.extend(png_chunk(b"CRiT", b"unknown"));
    bad_critical.extend_from_slice(&base_png[33..]);
    assert!(sanitize_attachment_bytes(&bad_critical).is_err());

    // Non-raster files (text, PDF, HEIC, arbitrary bytes) pass through untouched
    // for chat attachments, while image-only entry points reject them.
    for non_raster in [
        b"".as_slice(),
        b"hello encrypted media",
        b"%PDF-1.7\n...",
        b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic",
    ] {
        assert!(sanitize_image_bytes(non_raster).is_err());
        let passed = sanitize_attachment_bytes(non_raster).unwrap();
        assert!(matches!(passed, Cow::Borrowed(_)));
        assert_eq!(passed.as_ref(), non_raster);
    }
}

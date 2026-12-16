//! Lossless allowlist-based container metadata stripping for outbound JPEG,
//! PNG/APNG, WebP, and GIF images (#4436).
//!
//! Operates directly on container segments/chunks without decoding pixels, so
//! large photos never allocate RGBA framebuffers, animations (APNG, GIF, WebP)
//! and ICC color profiles stay intact, and JPEG quality never degrades.
//!
//! Privacy contract:
//! - Every metadata container (EXIF, XMP, IPTC/Photoshop, MPF, JPEG comments,
//!   JFIF thumbnails, PNG `eXIf`/`tEXt`/`zTXt`/`iTXt`/`tIME`/private chunks,
//!   WebP `EXIF`/`XMP `/unknown chunks, GIF comments/XMP/non-looping
//!   application extensions, and trailing bytes after `EOI`/`IEND`/RIFF/trailer)
//!   is removed.
//! - If an image carries a non-default EXIF `Orientation` (`2..=8`), only a
//!   canonical big-endian 1-tag `Orientation`-only TIFF payload is emitted so
//!   portrait phone photos do not render sideways and host-computed dimensions
//!   remain consistent. `Orientation == 1` or absent emits zero EXIF bytes.
//! - Any input carrying a JPEG, PNG, WebP, or GIF signature whose container
//!   cannot be parsed cleanly fails closed rather than uploading unstripped
//!   bytes. Non-raster attachments pass through unchanged on chat upload paths.

use std::borrow::Cow;
use std::io::{self, Read, Seek, SeekFrom};

use sha2::{Digest, Sha256};

const SCAN_BUFFER_BYTES: usize = 64 * 1024;
const MAX_CONTAINER_BLOCKS: usize = 65_536;
/// Bound how much of a single EXIF chunk/segment is read to locate IFD0's
/// `Orientation` tag (which lives at the start of the TIFF structure).
const MAX_EXIF_PARSE_BYTES: usize = 256 * 1024;
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const EXIF_HEADER: &[u8; 6] = b"Exif\0\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SanitizeError {
    Malformed(&'static str),
    Cancelled,
    Io,
}

impl SanitizeError {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Malformed(detail) => detail,
            Self::Cancelled => "media transfer cancelled",
            Self::Io => "media source unavailable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PlanStep {
    Copy { offset: u64, len: u64 },
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SanitizePlan {
    /// Input does not begin with a supported raster image signature.
    NotImage,
    /// Input is already free of metadata and trailing data.
    Unchanged { len: u64 },
    /// Reconstructed metadata-free output stream.
    Rewritten {
        steps: Vec<PlanStep>,
        output_len: u64,
    },
}

impl SanitizePlan {
    pub(crate) fn output_len(&self, raw_len: u64) -> u64 {
        match self {
            Self::NotImage => raw_len,
            Self::Unchanged { len } => *len,
            Self::Rewritten { output_len, .. } => *output_len,
        }
    }
}

/// Random-access byte source backed by an in-memory slice, a regular file, or
/// an encrypted `MediaStore` reader.
pub(crate) trait RandomAccessSource {
    fn len(&self) -> u64;
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, SanitizeError>;
}

impl RandomAccessSource for &[u8] {
    fn len(&self) -> u64 {
        (*self).len() as u64
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, SanitizeError> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= (*self).len() {
            return Ok(0);
        }
        let available = (*self).len() - start;
        let take = available.min(out.len());
        out[..take].copy_from_slice(&self[start..start + take]);
        Ok(take)
    }
}

pub(crate) struct FileSource<'a> {
    file: &'a mut std::fs::File,
    len: u64,
    pos: Option<u64>,
}

impl<'a> FileSource<'a> {
    pub(crate) fn new(file: &'a mut std::fs::File, len: u64) -> Self {
        Self {
            file,
            len,
            pos: None,
        }
    }
}

impl RandomAccessSource for FileSource<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, SanitizeError> {
        if offset >= self.len || out.is_empty() {
            return Ok(0);
        }
        if self.pos != Some(offset) {
            self.file
                .seek(SeekFrom::Start(offset))
                .map_err(|_| SanitizeError::Io)?;
            self.pos = Some(offset);
        }
        let max_take = (self.len - offset).min(out.len() as u64) as usize;
        let read = self
            .file
            .read(&mut out[..max_take])
            .map_err(|_| SanitizeError::Io)?;
        self.pos = Some(offset.saturating_add(read as u64));
        Ok(read)
    }
}

pub(crate) struct MediaReaderSource<'a, C: media_store::MediaCatalog> {
    reader: &'a mut media_store::MediaReader<C>,
}

impl<'a, C: media_store::MediaCatalog> MediaReaderSource<'a, C> {
    pub(crate) fn new(reader: &'a mut media_store::MediaReader<C>) -> Self {
        Self { reader }
    }
}

impl<C: media_store::MediaCatalog> RandomAccessSource for MediaReaderSource<'_, C> {
    fn len(&self) -> u64 {
        self.reader.plaintext_bytes()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, SanitizeError> {
        self.reader
            .read_at(offset, out)
            .map_err(|_| SanitizeError::Io)
    }
}

fn read_exact_at(
    source: &mut impl RandomAccessSource,
    offset: u64,
    out: &mut [u8],
) -> Result<bool, SanitizeError> {
    let mut filled = 0;
    while filled < out.len() {
        let read = source.read_at(offset.saturating_add(filled as u64), &mut out[filled..])?;
        if read == 0 {
            return Ok(false);
        }
        filled += read;
    }
    Ok(true)
}

fn read_byte_at(
    source: &mut impl RandomAccessSource,
    offset: u64,
) -> Result<Option<u8>, SanitizeError> {
    let mut buf = [0_u8; 1];
    if read_exact_at(source, offset, &mut buf)? {
        Ok(Some(buf[0]))
    } else {
        Ok(None)
    }
}

fn read_vec_at(
    source: &mut impl RandomAccessSource,
    offset: u64,
    len: usize,
) -> Result<Option<Vec<u8>>, SanitizeError> {
    let mut buf = vec![0_u8; len];
    if read_exact_at(source, offset, &mut buf)? {
        Ok(Some(buf))
    } else {
        Ok(None)
    }
}

/// Inspects a source's magic bytes and plans lossless container metadata
/// stripping without decoding pixels.
pub(crate) fn plan_sanitization(
    source: &mut impl RandomAccessSource,
    cancelled: &dyn Fn() -> bool,
) -> Result<SanitizePlan, SanitizeError> {
    if cancelled() {
        return Err(SanitizeError::Cancelled);
    }
    let len = source.len();
    if len < 3 {
        return Ok(SanitizePlan::NotImage);
    }
    let head_len = usize::try_from(len).unwrap_or(12).min(12);
    let mut head = [0_u8; 12];
    if !read_exact_at(source, 0, &mut head[..head_len])? {
        return Err(SanitizeError::Io);
    }
    let head = &head[..head_len];
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        plan_jpeg(source, cancelled)
    } else if head.len() >= 8 && head.starts_with(PNG_SIGNATURE) {
        plan_png(source, cancelled)
    } else if head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        plan_webp(source, head, cancelled)
    } else if head.len() >= 6 && (head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a")) {
        plan_gif(source, cancelled)
    } else {
        Ok(SanitizePlan::NotImage)
    }
}

/// Sanitizes an in-memory image that must be a supported raster format (JPEG,
/// PNG, WebP, or GIF), failing closed if the bytes are unsupported or malformed.
pub(crate) fn sanitize_image_bytes(bytes: &[u8]) -> Result<Cow<'_, [u8]>, SanitizeError> {
    let mut slice = bytes;
    match plan_sanitization(&mut slice, &|| false)? {
        SanitizePlan::NotImage => Err(SanitizeError::Malformed("unsupported image format")),
        SanitizePlan::Unchanged { .. } => Ok(Cow::Borrowed(bytes)),
        SanitizePlan::Rewritten { steps, output_len } => {
            materialize_bytes(bytes, &steps, output_len).map(Cow::Owned)
        }
    }
}

/// Sanitizes an in-memory attachment: strips metadata from JPEG, PNG, WebP, and
/// GIF containers (failing closed if a supported image signature is malformed),
/// and passes all other file types through unchanged.
pub(crate) fn sanitize_attachment_bytes(bytes: &[u8]) -> Result<Cow<'_, [u8]>, SanitizeError> {
    let mut slice = bytes;
    match plan_sanitization(&mut slice, &|| false)? {
        SanitizePlan::NotImage | SanitizePlan::Unchanged { .. } => Ok(Cow::Borrowed(bytes)),
        SanitizePlan::Rewritten { steps, output_len } => {
            materialize_bytes(bytes, &steps, output_len).map(Cow::Owned)
        }
    }
}

fn materialize_bytes(
    source: &[u8],
    steps: &[PlanStep],
    output_len: u64,
) -> Result<Vec<u8>, SanitizeError> {
    let capacity =
        usize::try_from(output_len).map_err(|_| SanitizeError::Malformed("image size overflow"))?;
    let mut out = Vec::with_capacity(capacity);
    for step in steps {
        match step {
            PlanStep::Copy { offset, len } => {
                let start = usize::try_from(*offset)
                    .map_err(|_| SanitizeError::Malformed("image offset overflow"))?;
                let count = usize::try_from(*len)
                    .map_err(|_| SanitizeError::Malformed("image slice overflow"))?;
                let end = start
                    .checked_add(count)
                    .filter(|end| *end <= source.len())
                    .ok_or(SanitizeError::Malformed("image slice out of bounds"))?;
                out.extend_from_slice(&source[start..end]);
            }
            PlanStep::Bytes(bytes) => out.extend_from_slice(bytes),
        }
    }
    debug_assert_eq!(out.len(), capacity);
    Ok(out)
}

/// Streaming reader that executes a [`SanitizePlan`] over a
/// [`RandomAccessSource`] without buffering the full image in memory.
pub(crate) struct PlanReader<'a, S, F> {
    source: &'a mut S,
    steps: Vec<PlanStep>,
    step_index: usize,
    step_offset: u64,
    emitted: u64,
    cancelled: &'a dyn Fn() -> bool,
    on_advance: F,
}

impl<'a, S: RandomAccessSource, F: FnMut(u64)> PlanReader<'a, S, F> {
    pub(crate) fn new(
        source: &'a mut S,
        plan: SanitizePlan,
        cancelled: &'a dyn Fn() -> bool,
        on_advance: F,
    ) -> Self {
        let len = source.len();
        let steps = match plan {
            SanitizePlan::NotImage => vec![PlanStep::Copy { offset: 0, len }],
            SanitizePlan::Unchanged { len } => vec![PlanStep::Copy { offset: 0, len }],
            SanitizePlan::Rewritten { steps, .. } => steps,
        };
        Self {
            source,
            steps,
            step_index: 0,
            step_offset: 0,
            emitted: 0,
            cancelled,
            on_advance,
        }
    }
}

impl<S: RandomAccessSource, F: FnMut(u64)> Read for PlanReader<'_, S, F> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if (self.cancelled)() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "media transfer cancelled",
            ));
        }
        while self.step_index < self.steps.len() {
            match &self.steps[self.step_index] {
                PlanStep::Copy { offset, len } => {
                    let remaining = len.saturating_sub(self.step_offset);
                    if remaining == 0 {
                        self.step_index += 1;
                        self.step_offset = 0;
                        continue;
                    }
                    let take = remaining.min(out.len() as u64) as usize;
                    let read = self
                        .source
                        .read_at(offset.saturating_add(self.step_offset), &mut out[..take])
                        .map_err(|_| io::Error::other("media source unavailable"))?;
                    if read == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "media source truncated",
                        ));
                    }
                    self.step_offset += read as u64;
                    self.emitted = self.emitted.saturating_add(read as u64);
                    (self.on_advance)(self.emitted);
                    return Ok(read);
                }
                PlanStep::Bytes(bytes) => {
                    let start = self.step_offset as usize;
                    if start >= bytes.len() {
                        self.step_index += 1;
                        self.step_offset = 0;
                        continue;
                    }
                    let take = (bytes.len() - start).min(out.len());
                    out[..take].copy_from_slice(&bytes[start..start + take]);
                    self.step_offset += take as u64;
                    self.emitted = self.emitted.saturating_add(take as u64);
                    (self.on_advance)(self.emitted);
                    return Ok(take);
                }
            }
        }
        Ok(0)
    }
}

/// Computes the SHA-256 of the sanitized output stream in bounded memory.
pub(crate) fn sanitized_sha256(
    source: &mut impl RandomAccessSource,
    plan: SanitizePlan,
    cancelled: &dyn Fn() -> bool,
) -> Result<[u8; 32], SanitizeError> {
    let mut reader = PlanReader::new(source, plan, cancelled, |_| {});
    let mut hash = Sha256::new();
    let mut buffer = vec![0_u8; SCAN_BUFFER_BYTES];
    loop {
        if cancelled() {
            return Err(SanitizeError::Cancelled);
        }
        let read = reader.read(&mut buffer).map_err(|err| {
            if err.kind() == io::ErrorKind::Interrupted {
                SanitizeError::Cancelled
            } else {
                SanitizeError::Io
            }
        })?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    Ok(hash.finalize().into())
}

fn push_copy(steps: &mut Vec<PlanStep>, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    if let Some(PlanStep::Copy {
        offset: prev_offset,
        len: prev_len,
    }) = steps.last_mut()
        && prev_offset.checked_add(*prev_len) == Some(offset)
    {
        *prev_len = prev_len.saturating_add(len);
        return;
    }
    steps.push(PlanStep::Copy { offset, len });
}

fn finish_plan(
    steps: Vec<PlanStep>,
    changed: bool,
    source_len: u64,
) -> Result<SanitizePlan, SanitizeError> {
    if !changed {
        return Ok(SanitizePlan::Unchanged { len: source_len });
    }
    let mut output_len = 0_u64;
    for step in &steps {
        let step_len = match step {
            PlanStep::Copy { len, .. } => *len,
            PlanStep::Bytes(bytes) => bytes.len() as u64,
        };
        output_len = output_len
            .checked_add(step_len)
            .ok_or(SanitizeError::Malformed("image size overflow"))?;
    }
    Ok(SanitizePlan::Rewritten { steps, output_len })
}

/// Extracts EXIF IFD0 `Orientation` (tag `0x0112`, values `1..=8`) from raw
/// TIFF bytes. Returns `None` if absent or malformed.
fn parse_tiff_orientation(tiff: &[u8]) -> Option<u8> {
    if tiff.len() < 8 {
        return None;
    }
    let big_endian = match &tiff[0..2] {
        b"MM" => true,
        b"II" => false,
        _ => return None,
    };
    let read_u16 = |at: usize| -> Option<u16> {
        let bytes: [u8; 2] = tiff.get(at..at + 2)?.try_into().ok()?;
        Some(if big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    };
    let read_u32 = |at: usize| -> Option<u32> {
        let bytes: [u8; 4] = tiff.get(at..at + 4)?.try_into().ok()?;
        Some(if big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    };
    if read_u16(2)? != 42 {
        return None;
    }
    let ifd0 = usize::try_from(read_u32(4)?).ok()?;
    if ifd0 < 8 || ifd0.checked_add(2)? > tiff.len() {
        return None;
    }
    let count = usize::from(read_u16(ifd0)?).min(4096);
    for index in 0..count {
        let entry = ifd0.checked_add(2)?.checked_add(index.checked_mul(12)?)?;
        if entry.checked_add(12)? > tiff.len() {
            break;
        }
        if read_u16(entry)? == 0x0112 {
            let field_type = read_u16(entry + 2)?;
            let field_count = read_u32(entry + 4)?;
            if field_type == 3 && field_count == 1 {
                let value = read_u16(entry + 8)?;
                if (1..=8).contains(&value) {
                    return Some(value as u8);
                }
            }
        }
    }
    None
}

/// Canonical 26-byte big-endian TIFF payload containing only `Orientation`.
fn minimal_exif_tiff_orientation(orientation: u8) -> [u8; 26] {
    debug_assert!((2..=8).contains(&orientation));
    [
        b'M',
        b'M',
        0x00,
        0x2A,
        0x00,
        0x00,
        0x00,
        0x08,
        0x00,
        0x01,
        0x01,
        0x12,
        0x00,
        0x03,
        0x00,
        0x00,
        0x00,
        0x01,
        0x00,
        orientation,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ]
}

fn minimal_jpeg_exif_app1(orientation: u8) -> Vec<u8> {
    let tiff = minimal_exif_tiff_orientation(orientation);
    let mut out = Vec::with_capacity(4 + EXIF_HEADER.len() + tiff.len());
    out.extend_from_slice(&[0xFF, 0xE1, 0x00, 0x22]);
    out.extend_from_slice(EXIF_HEADER);
    out.extend_from_slice(&tiff);
    out
}

fn png_crc32(kind: &[u8; 4], payload: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in kind.iter().chain(payload.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn minimal_png_exif_chunk(orientation: u8) -> Vec<u8> {
    let tiff = minimal_exif_tiff_orientation(orientation);
    let crc = png_crc32(b"eXIf", &tiff);
    let mut out = Vec::with_capacity(12 + tiff.len());
    out.extend_from_slice(&(tiff.len() as u32).to_be_bytes());
    out.extend_from_slice(b"eXIf");
    out.extend_from_slice(&tiff);
    out.extend_from_slice(&crc.to_be_bytes());
    out
}

fn minimal_webp_exif_chunk(orientation: u8) -> Vec<u8> {
    let tiff = minimal_exif_tiff_orientation(orientation);
    let mut out = Vec::with_capacity(8 + tiff.len());
    out.extend_from_slice(b"EXIF");
    out.extend_from_slice(&(tiff.len() as u32).to_le_bytes());
    out.extend_from_slice(&tiff);
    out
}

struct PendingJpegMarker {
    start: u64,
    marker: u8,
    after: u64,
}

fn plan_jpeg(
    source: &mut impl RandomAccessSource,
    cancelled: &dyn Fn() -> bool,
) -> Result<SanitizePlan, SanitizeError> {
    let source_len = source.len();
    let mut prefix_steps = Vec::new();
    push_copy(&mut prefix_steps, 0, 2);
    let mut body_steps = Vec::new();
    let mut pos = 2_u64;
    let mut saw_sof = false;
    let mut saw_sos = false;
    let mut saw_eoi = false;
    let mut orientation: Option<u8> = None;
    let mut kept_canonical_orientation = false;
    let mut changed = false;
    let mut pending: Option<PendingJpegMarker> = None;
    let mut scan_buf = Vec::new();

    for _ in 0..MAX_CONTAINER_BLOCKS {
        if cancelled() {
            return Err(SanitizeError::Cancelled);
        }
        let (seg_start, marker, after_marker) = if let Some(next) = pending.take() {
            (next.start, next.marker, next.after)
        } else {
            let Some(first) = read_byte_at(source, pos)? else {
                return Err(SanitizeError::Malformed("truncated JPEG image"));
            };
            if first != 0xFF {
                return Err(SanitizeError::Malformed("invalid JPEG marker"));
            }
            let seg_start = pos;
            let mut cursor = pos + 1;
            let marker = loop {
                let Some(byte) = read_byte_at(source, cursor)? else {
                    return Err(SanitizeError::Malformed("truncated JPEG marker"));
                };
                cursor += 1;
                if byte != 0xFF {
                    break byte;
                }
            };
            (seg_start, marker, cursor)
        };
        pos = after_marker;

        match marker {
            0x00 => {
                return Err(SanitizeError::Malformed(
                    "unexpected stuffed zero outside JPEG scan",
                ));
            }
            0xD8 => return Err(SanitizeError::Malformed("unexpected JPEG SOI marker")),
            0xD0..=0xD7 => {
                return Err(SanitizeError::Malformed(
                    "unexpected JPEG restart marker outside scan",
                ));
            }
            0x01 => {
                // Standalone TEM marker.
                changed = true;
                continue;
            }
            0xD9 => {
                if !saw_sof || !saw_sos {
                    return Err(SanitizeError::Malformed("JPEG missing frame or scan"));
                }
                push_copy(&mut body_steps, seg_start, pos - seg_start);
                if pos < source_len {
                    changed = true;
                }
                saw_eoi = true;
                break;
            }
            _ => {}
        }

        let mut len_bytes = [0_u8; 2];
        if !read_exact_at(source, pos, &mut len_bytes)? {
            return Err(SanitizeError::Malformed("truncated JPEG segment length"));
        }
        let seg_len = u64::from(u16::from_be_bytes(len_bytes));
        let seg_end = pos
            .checked_add(seg_len)
            .filter(|end| seg_len >= 2 && *end <= source_len)
            .ok_or(SanitizeError::Malformed("invalid JPEG segment length"))?;
        let payload_start = pos + 2;
        let payload_len = (seg_len - 2) as usize;

        match marker {
            // SOF0..SOF15 (excluding DHT=0xC4, reserved JPG=0xC8, DAC=0xCC).
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                if payload_len < 6 {
                    return Err(SanitizeError::Malformed("invalid JPEG frame header"));
                }
                saw_sof = true;
                push_copy(&mut body_steps, seg_start, seg_end - seg_start);
                pos = seg_end;
            }
            // Coding tables and frame parameters required to decode pixels.
            0xC4 | 0xCC | 0xDB | 0xDC | 0xDD | 0xDE | 0xDF => {
                push_copy(&mut body_steps, seg_start, seg_end - seg_start);
                pos = seg_end;
            }
            // Start of Scan followed by entropy-coded image data.
            0xDA => {
                if !saw_sof {
                    return Err(SanitizeError::Malformed("JPEG scan precedes frame header"));
                }
                if payload_len < 4 {
                    return Err(SanitizeError::Malformed("invalid JPEG scan header"));
                }
                saw_sos = true;
                if scan_buf.is_empty() {
                    scan_buf.resize(SCAN_BUFFER_BYTES, 0);
                }
                let next = scan_jpeg_entropy_data(source, seg_end, &mut scan_buf, cancelled)?;
                push_copy(&mut body_steps, seg_start, next.start - seg_start);
                pos = next.after;
                pending = Some(next);
            }
            // APP0: keep only thumbnail-free JFIF headers.
            0xE0 => {
                let prefix_len = payload_len.min(14);
                let mut prefix = [0_u8; 14];
                if prefix_len > 0
                    && !read_exact_at(source, payload_start, &mut prefix[..prefix_len])?
                {
                    return Err(SanitizeError::Io);
                }
                if payload_len >= 14 && &prefix[0..5] == b"JFIF\0" {
                    let target = if body_steps.is_empty() && !kept_canonical_orientation {
                        &mut prefix_steps
                    } else {
                        &mut body_steps
                    };
                    if payload_len == 14 && prefix[12] == 0 && prefix[13] == 0 {
                        push_copy(target, seg_start, seg_end - seg_start);
                    } else {
                        let mut jfif = Vec::with_capacity(18);
                        jfif.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
                        jfif.extend_from_slice(&prefix[0..12]);
                        jfif.extend_from_slice(&[0x00, 0x00]);
                        target.push(PlanStep::Bytes(jfif));
                        changed = true;
                    }
                } else {
                    changed = true;
                }
                pos = seg_end;
            }
            // APP1: strip all EXIF/XMP; preserve only non-default Orientation.
            0xE1 => {
                if orientation.is_none() && payload_len >= EXIF_HEADER.len() + 8 {
                    let Some(payload) = read_vec_at(source, payload_start, payload_len)? else {
                        return Err(SanitizeError::Io);
                    };
                    if let Some(tiff) = payload.strip_prefix(EXIF_HEADER)
                        && let Some(found) = parse_tiff_orientation(tiff)
                    {
                        orientation = Some(found);
                        if (2..=8).contains(&found)
                            && seg_end - seg_start == 36
                            && tiff == minimal_exif_tiff_orientation(found)
                            && body_steps.is_empty()
                        {
                            push_copy(&mut body_steps, seg_start, 36);
                            kept_canonical_orientation = true;
                            pos = seg_end;
                            continue;
                        }
                    }
                }
                changed = true;
                pos = seg_end;
            }
            // APP2: keep only ICC color profiles; drop MPF/FlashPix/gain maps.
            0xE2 => {
                let mut prefix = [0_u8; 12];
                if payload_len >= 14
                    && read_exact_at(source, payload_start, &mut prefix)?
                    && &prefix == b"ICC_PROFILE\0"
                {
                    push_copy(&mut body_steps, seg_start, seg_end - seg_start);
                } else {
                    changed = true;
                }
                pos = seg_end;
            }
            // APP14: keep only Adobe color-transform markers required for YCCK/CMYK decoding.
            0xEE => {
                let mut prefix = [0_u8; 5];
                if payload_len >= 12
                    && read_exact_at(source, payload_start, &mut prefix)?
                    && &prefix == b"Adobe"
                {
                    push_copy(&mut body_steps, seg_start, seg_end - seg_start);
                } else {
                    changed = true;
                }
                pos = seg_end;
            }
            // Drop all other application segments (IPTC/Photoshop APP13, etc.) and COM comments.
            0xE3..=0xED | 0xEF | 0xFE => {
                changed = true;
                pos = seg_end;
            }
            _ => {
                return Err(SanitizeError::Malformed("unsupported JPEG marker"));
            }
        }
    }

    if !saw_eoi {
        return Err(SanitizeError::Malformed("JPEG missing end-of-image marker"));
    }
    let mut steps = prefix_steps;
    if let Some(orient @ 2..=8) = orientation
        && !kept_canonical_orientation
    {
        steps.push(PlanStep::Bytes(minimal_jpeg_exif_app1(orient)));
        changed = true;
    }
    for step in body_steps {
        match step {
            PlanStep::Copy { offset, len } => push_copy(&mut steps, offset, len),
            PlanStep::Bytes(bytes) => steps.push(PlanStep::Bytes(bytes)),
        }
    }
    finish_plan(steps, changed, source_len)
}

fn scan_jpeg_entropy_data(
    source: &mut impl RandomAccessSource,
    start: u64,
    buffer: &mut [u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<PendingJpegMarker, SanitizeError> {
    let source_len = source.len();
    let mut cursor = start;
    let mut ff_run_start: Option<u64> = None;

    while cursor < source_len {
        if cancelled() {
            return Err(SanitizeError::Cancelled);
        }
        let read = source.read_at(cursor, buffer)?;
        if read == 0 {
            return Err(SanitizeError::Malformed("truncated JPEG entropy scan"));
        }
        for (idx, &byte) in buffer[..read].iter().enumerate() {
            let byte_pos = cursor + idx as u64;
            if let Some(run_start) = ff_run_start {
                if byte == 0xFF {
                    continue;
                }
                if byte == 0x00 {
                    if byte_pos == run_start + 1 {
                        ff_run_start = None;
                        continue;
                    }
                    return Err(SanitizeError::Malformed(
                        "invalid JPEG fill bytes before zero",
                    ));
                }
                if (0xD0..=0xD7).contains(&byte) {
                    ff_run_start = None;
                    continue;
                }
                return Ok(PendingJpegMarker {
                    start: run_start,
                    marker: byte,
                    after: byte_pos + 1,
                });
            } else if byte == 0xFF {
                ff_run_start = Some(byte_pos);
            }
        }
        cursor += read as u64;
    }
    Err(SanitizeError::Malformed("truncated JPEG entropy scan"))
}

fn plan_png(
    source: &mut impl RandomAccessSource,
    cancelled: &dyn Fn() -> bool,
) -> Result<SanitizePlan, SanitizeError> {
    let source_len = source.len();
    let mut prefix_steps = Vec::new();
    push_copy(&mut prefix_steps, 0, 8);
    let mut body_steps = Vec::new();
    let mut pos = 8_u64;
    let mut saw_ihdr = false;
    let mut saw_idat = false;
    let mut saw_iend = false;
    let mut orientation: Option<u8> = None;
    let mut kept_canonical_orientation = false;
    let mut changed = false;

    for chunk_idx in 0..MAX_CONTAINER_BLOCKS {
        if cancelled() {
            return Err(SanitizeError::Cancelled);
        }
        let mut header = [0_u8; 8];
        if !read_exact_at(source, pos, &mut header)? {
            return Err(SanitizeError::Malformed("truncated PNG chunk header"));
        }
        let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if length > 0x7FFF_FFFF {
            return Err(SanitizeError::Malformed("invalid PNG chunk length"));
        }
        let kind: [u8; 4] = [header[4], header[5], header[6], header[7]];
        let chunk_len = 12_u64
            .checked_add(u64::from(length))
            .ok_or(SanitizeError::Malformed("PNG chunk length overflow"))?;
        let chunk_end = pos
            .checked_add(chunk_len)
            .filter(|end| *end <= source_len)
            .ok_or(SanitizeError::Malformed("truncated PNG chunk"))?;

        if chunk_idx == 0 {
            if &kind != b"IHDR" || length != 13 {
                return Err(SanitizeError::Malformed("invalid PNG IHDR chunk"));
            }
            saw_ihdr = true;
            push_copy(&mut prefix_steps, pos, chunk_len);
            pos = chunk_end;
            continue;
        }

        match &kind {
            b"IHDR" => return Err(SanitizeError::Malformed("duplicate PNG IHDR chunk")),
            b"IDAT" => {
                saw_idat = true;
                push_copy(&mut body_steps, pos, chunk_len);
            }
            b"IEND" => {
                if length != 0 || !saw_ihdr || !saw_idat {
                    return Err(SanitizeError::Malformed("invalid PNG IEND chunk"));
                }
                push_copy(&mut body_steps, pos, chunk_len);
                if chunk_end < source_len {
                    changed = true;
                }
                saw_iend = true;
                break;
            }
            // Essential rendering, color-management, transparency, and APNG chunks.
            b"PLTE" | b"tRNS" | b"bKGD" | b"sRGB" | b"gAMA" | b"cHRM" | b"iCCP" | b"cICP"
            | b"mDCV" | b"cLLI" | b"sBIT" | b"pHYs" | b"acTL" | b"fcTL" | b"fdAT" => {
                push_copy(&mut body_steps, pos, chunk_len);
            }
            b"eXIf" => {
                if orientation.is_none() && length >= 8 {
                    let parse_len = (length as usize).min(MAX_EXIF_PARSE_BYTES);
                    let Some(payload) = read_vec_at(source, pos + 8, parse_len)? else {
                        return Err(SanitizeError::Io);
                    };
                    if let Some(found) = parse_tiff_orientation(&payload) {
                        orientation = Some(found);
                        if (2..=8).contains(&found)
                            && length == 26
                            && payload == minimal_exif_tiff_orientation(found)
                            && body_steps.is_empty()
                        {
                            let mut crc_bytes = [0_u8; 4];
                            if read_exact_at(source, pos + 8 + 26, &mut crc_bytes)?
                                && u32::from_be_bytes(crc_bytes) == png_crc32(b"eXIf", &payload)
                            {
                                push_copy(&mut body_steps, pos, chunk_len);
                                kept_canonical_orientation = true;
                                pos = chunk_end;
                                continue;
                            }
                        }
                    }
                }
                changed = true;
            }
            _ => {
                // PNG bit 5 of byte 0 is 0 for critical chunks and 1 for ancillary.
                if kind[0] & 0x20 == 0 {
                    return Err(SanitizeError::Malformed("unsupported critical PNG chunk"));
                }
                changed = true;
            }
        }
        pos = chunk_end;
    }

    if !saw_iend {
        return Err(SanitizeError::Malformed("PNG image missing IEND"));
    }
    let mut steps = prefix_steps;
    if let Some(orient @ 2..=8) = orientation
        && !kept_canonical_orientation
    {
        steps.push(PlanStep::Bytes(minimal_png_exif_chunk(orient)));
        changed = true;
    }
    for step in body_steps {
        match step {
            PlanStep::Copy { offset, len } => push_copy(&mut steps, offset, len),
            PlanStep::Bytes(bytes) => steps.push(PlanStep::Bytes(bytes)),
        }
    }
    finish_plan(steps, changed, source_len)
}

fn plan_webp(
    source: &mut impl RandomAccessSource,
    head: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Result<SanitizePlan, SanitizeError> {
    let source_len = source.len();
    let riff_size = u64::from(u32::from_le_bytes([head[4], head[5], head[6], head[7]]));
    if riff_size < 4 {
        return Err(SanitizeError::Malformed("invalid WebP RIFF size"));
    }
    let riff_end = 8_u64
        .checked_add(riff_size)
        .filter(|end| *end <= source_len)
        .ok_or(SanitizeError::Malformed("truncated WebP RIFF container"))?;
    let mut changed = riff_end < source_len;

    let mut pos = 12_u64;
    let mut vp8x_payload: Option<[u8; 10]> = None;
    let mut body_steps: Vec<PlanStep> = Vec::new();
    let mut body_len = 0_u64;
    let mut saw_image = false;
    let mut image_chunk_count = 0_u32;
    let mut saw_iccp = false;
    let mut saw_alph = false;
    let mut saw_anim = false;
    let mut orientation: Option<u8> = None;
    let mut saw_canonical_exif_at_end = false;
    let mut chunk_idx = 0_usize;

    while pos < riff_end {
        if cancelled() {
            return Err(SanitizeError::Cancelled);
        }
        chunk_idx += 1;
        if chunk_idx > MAX_CONTAINER_BLOCKS {
            return Err(SanitizeError::Malformed("WebP chunk count exceeds limit"));
        }
        let mut hdr = [0_u8; 8];
        if pos + 8 > riff_end || !read_exact_at(source, pos, &mut hdr)? {
            return Err(SanitizeError::Malformed("truncated WebP chunk header"));
        }
        let fourcc = [hdr[0], hdr[1], hdr[2], hdr[3]];
        let chunk_size = u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]));
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(chunk_size)
            .filter(|end| *end <= riff_end)
            .ok_or(SanitizeError::Malformed("truncated WebP chunk"))?;
        let pad = chunk_size & 1;
        let padded_end = data_end
            .checked_add(pad)
            .ok_or(SanitizeError::Malformed("WebP chunk offset overflow"))?;
        if padded_end > riff_end && data_end != riff_end {
            return Err(SanitizeError::Malformed("truncated WebP chunk padding"));
        }
        let has_source_pad = padded_end <= riff_end;
        let chunk_copy_len = if has_source_pad {
            padded_end - pos
        } else {
            data_end - pos
        };

        match &fourcc {
            b"VP8X" => {
                if pos != 12 || chunk_size != 10 || vp8x_payload.is_some() {
                    return Err(SanitizeError::Malformed("invalid WebP VP8X chunk"));
                }
                let mut payload = [0_u8; 10];
                if !read_exact_at(source, data_start, &mut payload)? {
                    return Err(SanitizeError::Io);
                }
                vp8x_payload = Some(payload);
            }
            b"VP8 " | b"VP8L" => {
                saw_image = true;
                image_chunk_count = image_chunk_count.saturating_add(1);
                push_copy(&mut body_steps, pos, chunk_copy_len);
                body_len = body_len.saturating_add(chunk_copy_len);
                if pad == 1 && !has_source_pad {
                    body_steps.push(PlanStep::Bytes(vec![0]));
                    body_len = body_len.saturating_add(1);
                    changed = true;
                }
                saw_canonical_exif_at_end = false;
            }
            b"ICCP" => {
                if vp8x_payload.is_none() {
                    changed = true;
                } else {
                    saw_iccp = true;
                    push_copy(&mut body_steps, pos, chunk_copy_len);
                    body_len = body_len.saturating_add(chunk_copy_len);
                    if pad == 1 && !has_source_pad {
                        body_steps.push(PlanStep::Bytes(vec![0]));
                        body_len = body_len.saturating_add(1);
                        changed = true;
                    }
                    saw_canonical_exif_at_end = false;
                }
            }
            b"ALPH" => {
                if vp8x_payload.is_none() {
                    changed = true;
                } else {
                    saw_alph = true;
                    push_copy(&mut body_steps, pos, chunk_copy_len);
                    body_len = body_len.saturating_add(chunk_copy_len);
                    if pad == 1 && !has_source_pad {
                        body_steps.push(PlanStep::Bytes(vec![0]));
                        body_len = body_len.saturating_add(1);
                        changed = true;
                    }
                    saw_canonical_exif_at_end = false;
                }
            }
            b"ANIM" => {
                if vp8x_payload.is_none() {
                    changed = true;
                } else {
                    saw_anim = true;
                    push_copy(&mut body_steps, pos, chunk_copy_len);
                    body_len = body_len.saturating_add(chunk_copy_len);
                    if pad == 1 && !has_source_pad {
                        body_steps.push(PlanStep::Bytes(vec![0]));
                        body_len = body_len.saturating_add(1);
                        changed = true;
                    }
                    saw_canonical_exif_at_end = false;
                }
            }
            b"ANMF" => {
                if vp8x_payload.is_none() || chunk_size < 16 {
                    return Err(SanitizeError::Malformed("invalid WebP ANMF frame"));
                }
                saw_image = true;
                saw_anim = true;
                let (frame_steps, frame_len, frame_changed) =
                    plan_webp_anmf(source, pos, data_start, data_end, chunk_copy_len, cancelled)?;
                if frame_changed {
                    changed = true;
                    for step in frame_steps {
                        body_steps.push(step);
                    }
                    body_len = body_len.saturating_add(frame_len);
                } else {
                    push_copy(&mut body_steps, pos, chunk_copy_len);
                    body_len = body_len.saturating_add(chunk_copy_len);
                    if pad == 1 && !has_source_pad {
                        body_steps.push(PlanStep::Bytes(vec![0]));
                        body_len = body_len.saturating_add(1);
                        changed = true;
                    }
                }
                saw_canonical_exif_at_end = false;
            }
            b"EXIF" => {
                let mut is_canonical_at_end = false;
                if orientation.is_none() && chunk_size >= 8 {
                    let parse_len = usize::try_from(chunk_size)
                        .unwrap_or(MAX_EXIF_PARSE_BYTES)
                        .min(MAX_EXIF_PARSE_BYTES);
                    let Some(payload) = read_vec_at(source, data_start, parse_len)? else {
                        return Err(SanitizeError::Io);
                    };
                    let tiff = payload.strip_prefix(EXIF_HEADER).unwrap_or(&payload);
                    if let Some(found) = parse_tiff_orientation(tiff) {
                        orientation = Some(found);
                        if (2..=8).contains(&found)
                            && chunk_size == 26
                            && payload == minimal_exif_tiff_orientation(found)
                            && padded_end == riff_end
                        {
                            is_canonical_at_end = true;
                        }
                    }
                }
                if !is_canonical_at_end {
                    changed = true;
                } else {
                    saw_canonical_exif_at_end = true;
                }
            }
            _ => {
                // Drop `XMP ` and any unknown chunks.
                changed = true;
            }
        }
        pos = padded_end.min(riff_end);
    }

    if !saw_image {
        return Err(SanitizeError::Malformed("WebP image missing bitstream"));
    }
    if vp8x_payload.is_none() && image_chunk_count != 1 {
        return Err(SanitizeError::Malformed(
            "simple WebP must contain exactly one image chunk",
        ));
    }

    let mut steps = Vec::new();
    let emit_exif = orientation.filter(|&o| (2..=8).contains(&o));
    let mut final_body_len = body_len;

    if let Some(mut vp8x) = vp8x_payload {
        let orig_flags = vp8x[0];
        let mut new_flags = orig_flags & 0x12; // preserve ALPH (0x10) and ANIM (0x02)
        if saw_iccp {
            new_flags |= 0x20;
        }
        if saw_alph {
            new_flags |= 0x10;
        }
        if saw_anim {
            new_flags |= 0x02;
        }
        if emit_exif.is_some() {
            new_flags |= 0x08;
        }
        // Clear XMP (0x04) and any reserved bits or reserved header bytes [1..4].
        let downgrade_to_simple = new_flags == 0
            && !saw_iccp
            && !saw_alph
            && !saw_anim
            && emit_exif.is_none()
            && image_chunk_count == 1;
        if downgrade_to_simple {
            changed = true;
        } else {
            if new_flags != orig_flags || vp8x[1..4] != [0, 0, 0] {
                changed = true;
            }
            if emit_exif.is_some() && !saw_canonical_exif_at_end {
                changed = true;
            }
            vp8x[0] = new_flags;
            vp8x[1..4].copy_from_slice(&[0, 0, 0]);
            final_body_len = final_body_len
                .checked_add(18)
                .ok_or(SanitizeError::Malformed("WebP size overflow"))?;
            if let Some(orient) = emit_exif {
                let exif_chunk = minimal_webp_exif_chunk(orient);
                final_body_len = final_body_len
                    .checked_add(exif_chunk.len() as u64)
                    .ok_or(SanitizeError::Malformed("WebP size overflow"))?;
                body_steps.push(PlanStep::Bytes(exif_chunk));
            }
            let new_riff_size = u32::try_from(
                4_u64
                    .checked_add(final_body_len)
                    .ok_or(SanitizeError::Malformed("WebP size overflow"))?,
            )
            .map_err(|_| SanitizeError::Malformed("WebP size exceeds RIFF bound"))?;
            let mut prefix = Vec::with_capacity(30);
            prefix.extend_from_slice(b"RIFF");
            prefix.extend_from_slice(&new_riff_size.to_le_bytes());
            prefix.extend_from_slice(b"WEBP");
            prefix.extend_from_slice(b"VP8X");
            prefix.extend_from_slice(&10_u32.to_le_bytes());
            prefix.extend_from_slice(&vp8x);
            steps.push(PlanStep::Bytes(prefix));
            steps.extend(body_steps);
            return finish_plan(steps, changed, source_len);
        }
    }

    let new_riff_size = u32::try_from(
        4_u64
            .checked_add(final_body_len)
            .ok_or(SanitizeError::Malformed("WebP size overflow"))?,
    )
    .map_err(|_| SanitizeError::Malformed("WebP size exceeds RIFF bound"))?;
    let mut header = Vec::with_capacity(12);
    header.extend_from_slice(b"RIFF");
    header.extend_from_slice(&new_riff_size.to_le_bytes());
    header.extend_from_slice(b"WEBP");
    steps.push(PlanStep::Bytes(header));
    steps.extend(body_steps);
    finish_plan(steps, changed, source_len)
}

fn plan_webp_anmf(
    source: &mut impl RandomAccessSource,
    chunk_start: u64,
    data_start: u64,
    data_end: u64,
    _chunk_copy_len: u64,
    cancelled: &dyn Fn() -> bool,
) -> Result<(Vec<PlanStep>, u64, bool), SanitizeError> {
    let mut pos = data_start + 16;
    let mut sub_steps = Vec::new();
    let mut sub_len = 0_u64;
    let mut saw_frame_image = false;
    let mut sub_changed = false;
    let mut sub_count = 0_usize;

    while pos < data_end {
        if cancelled() {
            return Err(SanitizeError::Cancelled);
        }
        sub_count += 1;
        if sub_count > 64 {
            return Err(SanitizeError::Malformed(
                "WebP ANMF sub-chunk count exceeds limit",
            ));
        }
        let mut hdr = [0_u8; 8];
        if pos + 8 > data_end || !read_exact_at(source, pos, &mut hdr)? {
            return Err(SanitizeError::Malformed("truncated WebP ANMF sub-chunk"));
        }
        let fourcc = [hdr[0], hdr[1], hdr[2], hdr[3]];
        let size = u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]));
        let sub_data_end = (pos + 8)
            .checked_add(size)
            .filter(|end| *end <= data_end)
            .ok_or(SanitizeError::Malformed("truncated WebP ANMF sub-chunk"))?;
        let pad = size & 1;
        let sub_padded_end = sub_data_end
            .checked_add(pad)
            .ok_or(SanitizeError::Malformed("WebP ANMF sub-chunk overflow"))?;
        if sub_padded_end > data_end && sub_data_end != data_end {
            return Err(SanitizeError::Malformed(
                "truncated WebP ANMF sub-chunk padding",
            ));
        }
        let has_pad = sub_padded_end <= data_end;
        let copy_len = if has_pad {
            sub_padded_end - pos
        } else {
            sub_data_end - pos
        };
        match &fourcc {
            b"VP8 " | b"VP8L" => {
                saw_frame_image = true;
                push_copy(&mut sub_steps, pos, copy_len);
                sub_len = sub_len.saturating_add(copy_len);
                if pad == 1 && !has_pad {
                    sub_steps.push(PlanStep::Bytes(vec![0]));
                    sub_len = sub_len.saturating_add(1);
                    sub_changed = true;
                }
            }
            b"ALPH" => {
                push_copy(&mut sub_steps, pos, copy_len);
                sub_len = sub_len.saturating_add(copy_len);
                if pad == 1 && !has_pad {
                    sub_steps.push(PlanStep::Bytes(vec![0]));
                    sub_len = sub_len.saturating_add(1);
                    sub_changed = true;
                }
            }
            _ => {
                sub_changed = true;
            }
        }
        pos = sub_padded_end.min(data_end);
    }

    if !saw_frame_image {
        return Err(SanitizeError::Malformed("WebP ANMF frame missing image"));
    }
    if !sub_changed {
        return Ok((Vec::new(), 0, false));
    }

    let payload_len = 16_u64
        .checked_add(sub_len)
        .ok_or(SanitizeError::Malformed("WebP ANMF size overflow"))?;
    let payload_u32 = u32::try_from(payload_len)
        .map_err(|_| SanitizeError::Malformed("WebP ANMF size exceeds bound"))?;
    let mut header = Vec::with_capacity(8);
    header.extend_from_slice(b"ANMF");
    header.extend_from_slice(&payload_u32.to_le_bytes());

    let mut steps = Vec::with_capacity(sub_steps.len() + 3);
    steps.push(PlanStep::Bytes(header));
    steps.push(PlanStep::Copy {
        offset: chunk_start + 8,
        len: 16,
    });
    steps.extend(sub_steps);
    let mut total = 8_u64.saturating_add(payload_len);
    if payload_len & 1 == 1 {
        steps.push(PlanStep::Bytes(vec![0]));
        total = total.saturating_add(1);
    }
    Ok((steps, total, true))
}

fn plan_gif(
    source: &mut impl RandomAccessSource,
    cancelled: &dyn Fn() -> bool,
) -> Result<SanitizePlan, SanitizeError> {
    let source_len = source.len();
    if source_len < 14 {
        return Err(SanitizeError::Malformed("truncated GIF header"));
    }
    let Some(packed) = read_byte_at(source, 10)? else {
        return Err(SanitizeError::Malformed("truncated GIF header"));
    };
    let mut pos = 13_u64;
    if packed & 0x80 != 0 {
        let gct_len = 3_u64 * (1_u64 << (u32::from(packed & 0x07) + 1));
        pos = pos
            .checked_add(gct_len)
            .filter(|end| *end <= source_len)
            .ok_or(SanitizeError::Malformed("truncated GIF global color table"))?;
    }

    let mut steps = Vec::new();
    push_copy(&mut steps, 0, pos);
    let mut saw_image = false;
    let mut saw_trailer = false;
    let mut changed = false;

    for _ in 0..MAX_CONTAINER_BLOCKS {
        if cancelled() {
            return Err(SanitizeError::Cancelled);
        }
        let Some(tag) = read_byte_at(source, pos)? else {
            return Err(SanitizeError::Malformed("truncated GIF stream"));
        };
        match tag {
            0x2C => {
                // Image Descriptor: 10 bytes + optional local color table + LZW min code + sub-blocks.
                let block_start = pos;
                let Some(image_packed) = read_byte_at(source, pos + 9)? else {
                    return Err(SanitizeError::Malformed("truncated GIF image descriptor"));
                };
                let mut cursor = pos + 10;
                if image_packed & 0x80 != 0 {
                    let lct_len = 3_u64 * (1_u64 << (u32::from(image_packed & 0x07) + 1));
                    cursor = cursor
                        .checked_add(lct_len)
                        .filter(|end| *end <= source_len)
                        .ok_or(SanitizeError::Malformed("truncated GIF local color table"))?;
                }
                if cursor >= source_len {
                    return Err(SanitizeError::Malformed("truncated GIF image data"));
                }
                cursor += 1; // LZW minimum code size.
                let block_end = skip_gif_sub_blocks(source, cursor, cancelled)?;
                push_copy(&mut steps, block_start, block_end - block_start);
                saw_image = true;
                pos = block_end;
            }
            0x21 => {
                let block_start = pos;
                let Some(label) = read_byte_at(source, pos + 1)? else {
                    return Err(SanitizeError::Malformed("truncated GIF extension"));
                };
                let block_end = skip_gif_sub_blocks(source, pos + 2, cancelled)?;
                match label {
                    // Graphic Control Extension (frame delay and transparency).
                    0xF9 => push_copy(&mut steps, block_start, block_end - block_start),
                    // Application Extension: keep only animation loop extensions.
                    0xFF => {
                        let mut app = [0_u8; 12];
                        if block_end - (pos + 2) >= 12
                            && read_exact_at(source, pos + 2, &mut app)?
                            && app[0] == 11
                            && (&app[1..12] == b"NETSCAPE2.0" || &app[1..12] == b"ANIMEXTS1.0")
                        {
                            push_copy(&mut steps, block_start, block_end - block_start);
                        } else {
                            changed = true;
                        }
                    }
                    // Drop Comment (0xFE), Plain Text (0x01), and unknown extensions.
                    _ => changed = true,
                }
                pos = block_end;
            }
            0x3B => {
                push_copy(&mut steps, pos, 1);
                if pos + 1 < source_len {
                    changed = true;
                }
                saw_trailer = true;
                break;
            }
            _ => return Err(SanitizeError::Malformed("invalid GIF block introducer")),
        }
    }

    if !saw_image || !saw_trailer {
        return Err(SanitizeError::Malformed("incomplete GIF image"));
    }
    finish_plan(steps, changed, source_len)
}

fn skip_gif_sub_blocks(
    source: &mut impl RandomAccessSource,
    start: u64,
    cancelled: &dyn Fn() -> bool,
) -> Result<u64, SanitizeError> {
    let source_len = source.len();
    let mut cursor = start;
    for _ in 0..MAX_CONTAINER_BLOCKS {
        if cancelled() {
            return Err(SanitizeError::Cancelled);
        }
        let Some(sub_len) = read_byte_at(source, cursor)? else {
            return Err(SanitizeError::Malformed("truncated GIF sub-block"));
        };
        cursor += 1;
        if sub_len == 0 {
            return Ok(cursor);
        }
        cursor = cursor
            .checked_add(u64::from(sub_len))
            .filter(|end| *end <= source_len)
            .ok_or(SanitizeError::Malformed("truncated GIF sub-block"))?;
    }
    Err(SanitizeError::Malformed(
        "GIF sub-block count exceeds limit",
    ))
}

#[cfg(test)]
#[path = "image_sanitize/tests.rs"]
mod tests;

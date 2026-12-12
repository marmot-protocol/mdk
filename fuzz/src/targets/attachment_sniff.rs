//! Seam 8 fuzz target: the attachment-type sniffer that judges every
//! received attachment (mdk#4223).
//!
//! A sender controls an attachment's bytes, declared type and file name, and
//! decryption passes for any group member. The input is split into a body,
//! optionally widened by a run of zero bytes in the middle so the ZIP tail,
//! comment and central-directory limits are reachable within the input cap,
//! plus a declared type and a file name. Each input checks that:
//!
//! - `sniff` through a reader that returns short reads agrees with
//!   `sniff_bytes` on the whole body, and never asks for a byte outside it
//!   or for more than its documented head, tail and directory budget;
//! - a reader that stops partway, at an offset or at its Nth read (so a stop
//!   can land in the ZIP tail or directory read, not only the head), gives
//!   either no verdict or the same one;
//! - `AttachmentVerification::of_bytes` names a recognized kind only from its
//!   signature, never writes an image, audio, video or PDF under a name that
//!   runs code, and always produces a bounded, display-safe file name.

use marmot_app::{
    AttachmentDeclaredMatch, AttachmentKind, AttachmentOpenClass, AttachmentVerification, Sniffed,
    display_file_name, sniff, sniff_bytes,
};

use crate::MAX_INPUT_BYTES;
use crate::cursor::BoundedCursor;

/// The sniffer's read budget: a 4 KiB head, then for a ZIP its tail (the
/// 22-byte end record plus the longest comment) and a central directory of at
/// most 256 KiB. A non-ZIP body reads only its head and a 4-byte probe of the
/// last 512 bytes, which stays under this.
const MAX_SNIFF_READ: u64 = 4096 + 22 + 0xFFFF + 256 * 1024;
/// The widest zero run inserted into a body: past the 256 KiB directory limit
/// plus the longest ZIP comment.
const MAX_GAP: usize = 256 * 1024 + 0xFFFF + 1024;
/// The longest written or displayed file name, in UTF-8 bytes.
const MAX_FILE_NAME_BYTES: usize = 128;
const MAX_NAME_INPUT: usize = 512;
const MAX_DECLARED_INPUT: usize = 96;

/// Declared media types a sender might send, picked by index. The index one
/// past the end reads the declared type from the input instead.
pub const DECLARED_TYPES: [&str; 14] = [
    "",
    "application/octet-stream",
    "image/png",
    "IMAGE/JPEG; q=1",
    "video/mp4",
    "audio/mpeg",
    "application/pdf",
    "text/plain; charset=utf-8",
    "application/zip",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.android.package-archive",
    "application/x-sh",
    "application/x-apple-diskimage",
    "not a media type",
];

/// One decoded input: how the body is served, what the sender declared and
/// named it, and the body itself.
pub struct SniffInput {
    /// 0 serves each read whole; otherwise reads return at most this many
    /// bytes.
    pub chunk: usize,
    /// The offset at which the stopping reader stops serving bytes.
    pub cutoff: u64,
    /// The stopping reader also stops at its read with this index (counted
    /// from 0) and every later one; 0 stops on the offset alone.
    pub stop_after_reads: usize,
    /// Whether the stopping reader reports the end of the body (`Some(0)`)
    /// rather than that it stopped being available (`None`).
    pub ends_early: bool,
    pub declared: String,
    pub name: String,
    pub body: Vec<u8>,
}

/// Decodes an input: a flags byte (bit 0 widens the body, bit 1 ends early,
/// bits 2..5 stop at that read, bits 5..8 scale the cutoff), the read size, a 16-bit cutoff, a declared
/// type index (one past [`DECLARED_TYPES`] reads it from the input), a
/// length-prefixed name, the zero-run width when widened, a 16-bit split
/// point, and the body.
pub fn decode_input(raw: &[u8]) -> SniffInput {
    let mut cursor = BoundedCursor::new(&raw[..raw.len().min(MAX_INPUT_BYTES)]);
    let flags = cursor.take_u8();
    let chunk = usize::from(cursor.take_u8());
    let cutoff = u64::from(cursor.take_u16()) << (flags >> 5);
    let declared_index = usize::from(cursor.take_u8()) % (DECLARED_TYPES.len() + 1);
    let declared = DECLARED_TYPES.get(declared_index).map_or_else(
        || cursor.take_string(MAX_DECLARED_INPUT),
        |d| (*d).to_owned(),
    );
    let name = cursor.take_string(MAX_NAME_INPUT);
    let gap = if flags & 1 == 1 {
        (usize::from(cursor.take_u16()) * 8).min(MAX_GAP)
    } else {
        0
    };
    let split = usize::from(cursor.take_u16());
    let rest = cursor.rest();
    let split = split % (rest.len() + 1);
    let mut body = Vec::with_capacity(rest.len() + gap);
    body.extend_from_slice(&rest[..split]);
    body.resize(split + gap, 0);
    body.extend_from_slice(&rest[split..]);
    SniffInput {
        chunk,
        cutoff,
        stop_after_reads: usize::from((flags >> 2) & 7),
        ends_early: flags & 2 == 2,
        declared,
        name,
        body,
    }
}

/// Bounded entrypoint for Seam 8 (`marmot-app` attachment sniffing).
pub fn fuzz_attachment_sniff(raw: &[u8]) {
    let input = decode_input(raw);
    let whole = sniff_bytes(&input.body);
    check_streamed(&input.body, input.chunk, whole);
    check_stopped(&input, whole);
    check_verdict(&input.body, &input.declared, &input.name);
    check_display_name(&input.name);
}

/// Serves `body` through `read_at` in reads of at most `chunk` bytes.
fn read_into(body: &[u8], offset: u64, out: &mut [u8], chunk: usize) -> usize {
    let start = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(body.len());
    let mut read = out.len().min(body.len() - start);
    if chunk > 0 {
        read = read.min(chunk);
    }
    out[..read].copy_from_slice(&body[start..start + read]);
    read
}

fn check_streamed(body: &[u8], chunk: usize, whole: Sniffed) {
    let len = body.len() as u64;
    let mut requested = 0_u64;
    let streamed = sniff(len, |offset, out| {
        assert!(
            offset + out.len() as u64 <= len,
            "the sniffer reads only inside the body"
        );
        let read = read_into(body, offset, out, chunk);
        requested += read as u64;
        Ok::<_, std::convert::Infallible>(Some(read))
    });
    assert_eq!(
        streamed,
        Ok(Some(whole)),
        "short reads give the in-memory verdict"
    );
    assert!(
        requested <= MAX_SNIFF_READ,
        "the sniffer reads at most its head, tail and directory budget"
    );
}

/// One read the sniffer asked for: its offset and length.
pub type ReadRequest = (u64, usize);

/// Every read the sniffer asks for on `body` when each is served whole.
pub fn sniff_reads(body: &[u8]) -> Vec<ReadRequest> {
    let mut reads = Vec::new();
    let _ = sniff(body.len() as u64, |offset, out| {
        reads.push((offset, out.len()));
        Ok::<_, std::convert::Infallible>(Some(read_into(body, offset, out, 0)))
    });
    reads
}

/// Sniffs the body through a reader that stops being available (`None`) or
/// ends early (`Some(0)`) once a read reaches the cutoff or is the
/// `stop_after_reads`th, and returns the verdict with every read asked for:
/// when the verdict is `None`, the last one is where the body stopped.
pub fn sniff_stopping(input: &SniffInput) -> (Option<Sniffed>, Vec<ReadRequest>) {
    let mut reads = Vec::new();
    let stopped = sniff(input.body.len() as u64, |offset, out| {
        reads.push((offset, out.len()));
        let by_count = input.stop_after_reads != 0 && reads.len() > input.stop_after_reads;
        if offset >= input.cutoff || by_count {
            return Ok::<_, std::convert::Infallible>(input.ends_early.then_some(0));
        }
        let room = usize::try_from(input.cutoff - offset)
            .unwrap_or(usize::MAX)
            .min(out.len());
        Ok(Some(read_into(&input.body, offset, &mut out[..room], 0)))
    });
    let stopped = match stopped {
        Ok(stopped) => stopped,
        Err(never) => match never {},
    };
    (stopped, reads)
}

/// A body cut short gives no verdict, or the whole body's when the sniffer
/// never reached the cut.
fn check_stopped(input: &SniffInput, whole: Sniffed) {
    let (stopped, _) = sniff_stopping(input);
    assert!(
        stopped.is_none() || stopped == Some(whole),
        "a body cut short gives no verdict or the whole body's"
    );
}

/// Whether the sniffer's head (its first 4 KiB) reads as text: after an
/// optional byte-order mark, non-empty UTF-8, where a character the head cuts
/// short counts only when the body goes on, with no control character but
/// tab, line feed, form feed, carriage return and escape.
fn head_is_text(body: &[u8]) -> bool {
    let head = &body[..body.len().min(4096)];
    let whole = head.len() == body.len();
    let head = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    let text = match std::str::from_utf8(head) {
        Ok(text) => text,
        Err(error) if !whole && error.error_len().is_none() => {
            std::str::from_utf8(&head[..error.valid_up_to()]).unwrap_or_default()
        }
        Err(_) => return false,
    };
    !head.is_empty()
        && text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\x0C' | '\r' | '\x1B'))
}

fn check_verdict(body: &[u8], declared: &str, name: &str) {
    let verdict = AttachmentVerification::of_bytes(body, declared, name);
    let riff = |form: &[u8]| body.starts_with(b"RIFF") && body.get(8..12) == Some(form);
    let zip = body.starts_with(b"PK\x03\x04") || body.starts_with(b"PK\x05\x06");
    let signature = match verdict.kind {
        AttachmentKind::Jpeg => body.starts_with(b"\xff\xd8\xff"),
        AttachmentKind::Png => body.starts_with(b"\x89PNG\r\n\x1a\n"),
        AttachmentKind::Gif => body.starts_with(b"GIF87a") || body.starts_with(b"GIF89a"),
        AttachmentKind::Webp => riff(b"WEBP"),
        AttachmentKind::Wave => riff(b"WAVE"),
        AttachmentKind::Pdf => body.starts_with(b"%PDF-"),
        AttachmentKind::Zip | AttachmentKind::Apk => zip,
        AttachmentKind::Ogg => body.starts_with(b"OggS\0"),
        AttachmentKind::PlainText => head_is_text(body),
        _ => true,
    };
    assert!(signature, "a recognized kind comes from its signature");

    let expected_class = match verdict.kind {
        AttachmentKind::Apk | AttachmentKind::Executable => Some(AttachmentOpenClass::RunsCode),
        AttachmentKind::Jpeg
        | AttachmentKind::Png
        | AttachmentKind::Gif
        | AttachmentKind::Webp
        | AttachmentKind::Heic
        | AttachmentKind::Avif
        | AttachmentKind::Mp4
        | AttachmentKind::M4a
        | AttachmentKind::Mp3
        | AttachmentKind::Ogg
        | AttachmentKind::Wave => Some(AttachmentOpenClass::Media),
        AttachmentKind::Pdf => Some(AttachmentOpenClass::Document),
        AttachmentKind::PlainText | AttachmentKind::Zip | AttachmentKind::Unknown => None,
    };
    if let Some(expected) = expected_class {
        assert_eq!(
            verdict.open_class, expected,
            "an image, audio, video or PDF never opens as code, and a program always does"
        );
    }
    if verdict.kind == AttachmentKind::Unknown {
        assert_eq!(
            verdict.declared_match,
            AttachmentDeclaredMatch::Unrecognized,
            "unrecognized bytes confirm no declared type"
        );
    }
    assert_eq!(verdict.declared_media_type, declared);

    assert_safe_name(&verdict.file_name);
    let (_, extension) = verdict
        .file_name
        .rsplit_once('.')
        .expect("a written name carries an extension");
    assert!(
        (1..=16).contains(&extension.len()) && extension.bytes().all(|b| b.is_ascii_alphanumeric()),
        "a written name's extension is 1 to 16 ASCII letters or digits"
    );
}

fn check_display_name(name: &str) {
    assert_safe_name(&display_file_name(name));
}

/// A name a host may show or write: non-empty, bounded, one path component,
/// with no control, colon or bidirectional and zero-width formatting
/// characters, and no leading dot or whitespace.
fn assert_safe_name(name: &str) {
    assert!(
        !name.is_empty() && name.len() <= MAX_FILE_NAME_BYTES,
        "a file name is non-empty and at most 128 bytes"
    );
    assert!(
        !name.starts_with('.') && !name.starts_with(char::is_whitespace),
        "a file name starts with neither a dot nor whitespace"
    );
    assert!(
        !name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '/' | '\\'
                        | ':'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        }),
        "a file name has no separator, control or formatting character"
    );
}

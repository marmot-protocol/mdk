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
//!   `sniff_bytes` on the whole body, and never asks for a byte outside it,
//!   for more than a head, a tail and a directory read, or for more than
//!   each one's documented limit;
//! - a reader that stops partway, at an offset or at its Nth read (so a stop
//!   can land in the ZIP tail or directory read, not only the head), gives
//!   either no verdict or the same one;
//! - `AttachmentVerification::of_bytes` names a recognized kind only from its
//!   signature, never writes an image, audio, video or PDF under a name that
//!   runs code, and always produces a bounded, display-safe file name;
//! - the verdict is the same on every call and whatever the declared type,
//!   apart from the declared type itself and whether it matches;
//! - a ZIP's directory scan only raises its open class: a ZIP or APK never
//!   opens as less than a ZIP with an empty directory under the same name;
//! - a written name's extension is the verified kind's own, or the sender's
//!   when that names the kind, or opens as code on bytes that may be code.
//!   Unrecognized bytes keep the
//!   sender's only when it claims no kind the bytes would have been
//!   recognized as.

use marmot_app::{
    AttachmentDeclaredMatch, AttachmentKind, AttachmentOpenClass, AttachmentVerification, Sniffed,
    display_file_name, sniff, sniff_bytes,
};

use crate::MAX_INPUT_BYTES;
use crate::cursor::BoundedCursor;

/// The sniffer's head read.
const HEAD_READ: usize = 4096;
/// A ZIP's tail read: the 22-byte end record plus the longest comment. A
/// non-ZIP body's second read, a 4-byte probe of its last 512 bytes, stays
/// under this.
const TAIL_READ: usize = 22 + 0xFFFF;
/// The largest central directory a ZIP's third read scans.
const DIRECTORY_READ: usize = 256 * 1024;
/// The sniffer's read budget: a head, then for a ZIP its tail and its
/// central directory.
const MAX_SNIFF_READ: u64 = (HEAD_READ + TAIL_READ + DIRECTORY_READ) as u64;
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
    check_read_limits(&input.body);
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

/// Each read the sniffer asks for stays within its own limit, whatever
/// sizes and offsets the body's records claim: the head, then a tail or
/// trailer probe, then a ZIP directory.
fn check_read_limits(body: &[u8]) {
    let reads = sniff_reads(body);
    assert!(
        reads.len() <= 3,
        "the sniffer reads a head, a tail and a directory at most"
    );
    // An empty body has no head to read.
    if !body.is_empty() {
        assert_eq!(
            reads.first(),
            Some(&(0, body.len().min(HEAD_READ))),
            "the sniffer first reads the head"
        );
    }
    for (&(_, len), limit) in reads.iter().zip([HEAD_READ, TAIL_READ, DIRECTORY_READ]) {
        assert!(len <= limit, "each read stays within its limit");
    }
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

    let again = AttachmentVerification::of_bytes(body, "", name);
    assert_eq!(
        (again.kind, again.open_class, &again.file_name),
        (verdict.kind, verdict.open_class, &verdict.file_name),
        "the same bytes and name give the same verdict, whatever the declared type"
    );

    if matches!(verdict.kind, AttachmentKind::Zip | AttachmentKind::Apk) {
        let unscanned = AttachmentVerification::of_bytes(EMPTY_ZIP, declared, name).open_class;
        assert!(
            caution(verdict.open_class) >= caution(unscanned),
            "a ZIP's directory scan only raises its open class"
        );
    }

    check_written_extension(body, declared, name, &verdict, extension);
}

/// A ZIP with an empty central directory: the kind with nothing found in it.
const EMPTY_ZIP: &[u8] = b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// How much opening a class can do, least first.
fn caution(class: AttachmentOpenClass) -> u8 {
    match class {
        AttachmentOpenClass::Media | AttachmentOpenClass::Document => 0,
        AttachmentOpenClass::Archive => 1,
        AttachmentOpenClass::RunsCode => 2,
    }
}

/// Extensions whose kinds the sniffer always recognizes from the bytes, so
/// unrecognized bytes named with one are lying about what they are. Not
/// every name a recognized kind goes by: a password-protected `.docx` is not
/// a ZIP, and UTF-16 `.csv` is not read as text.
const RECOGNIZED_KIND_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "avif", "mp4", "m4v", "mov", "m4a", "aac",
    "mp3", "ogg", "oga", "opus", "wav", "wave", "pdf", "txt", "zip", "apk",
];

/// The extensions a kind's bytes go by.
fn kind_extensions(kind: AttachmentKind) -> &'static [&'static str] {
    match kind {
        AttachmentKind::Jpeg => &["jpg", "jpeg"],
        AttachmentKind::Png => &["png"],
        AttachmentKind::Gif => &["gif"],
        AttachmentKind::Webp => &["webp"],
        AttachmentKind::Heic => &["heic", "heif"],
        AttachmentKind::Avif => &["avif"],
        AttachmentKind::Mp4 => &["mp4", "m4v", "mov"],
        AttachmentKind::M4a => &["m4a", "aac"],
        AttachmentKind::Mp3 => &["mp3"],
        AttachmentKind::Ogg => &["ogg", "oga", "opus"],
        AttachmentKind::Wave => &["wav", "wave"],
        AttachmentKind::Pdf => &["pdf"],
        AttachmentKind::PlainText => &[
            "txt", "text", "md", "markdown", "csv", "tsv", "log", "json", "yaml", "yml", "srt",
            "vtt",
        ],
        AttachmentKind::Zip => &[
            "zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub", "pages", "numbers", "key",
        ],
        AttachmentKind::Apk => &["apk"],
        AttachmentKind::Executable | AttachmentKind::Unknown => &[],
    }
}

/// A written name carries the extension the kind's bytes get with no name
/// to go by, or the sender's own, kept only when it names the kind, opens as
/// code on bytes that may be code, or on unrecognized bytes claims no kind
/// the sniffer would have recognized (an Ogg stream that is not audio keeps
/// an Ogg name).
fn check_written_extension(
    body: &[u8],
    declared: &str,
    name: &str,
    verdict: &AttachmentVerification,
    extension: &str,
) {
    let unnamed = AttachmentVerification::of_bytes(body, declared, "");
    if unnamed.file_name.ends_with(&format!(".{extension}")) {
        return;
    }
    assert!(
        display_file_name(name)
            .to_ascii_lowercase()
            .ends_with(&format!(".{extension}")),
        "a written name's extension is the kind's own or the sender's"
    );
    let ogg_name = verdict.kind == AttachmentKind::Unknown
        && body.starts_with(b"OggS\0")
        && ["ogg", "oga", "ogv"].contains(&extension);
    // Whether the extension itself opens as code, judged on an empty body:
    // a program's own class says nothing about the name it keeps. Only kinds
    // whose bytes may be code keep such a name.
    let runs_code_name = matches!(
        verdict.kind,
        AttachmentKind::PlainText
            | AttachmentKind::Zip
            | AttachmentKind::Executable
            | AttachmentKind::Unknown
    ) && AttachmentVerification::of_bytes(b"", "", &format!("x.{extension}"))
        .open_class
        == AttachmentOpenClass::RunsCode;
    assert!(
        kind_extensions(verdict.kind).contains(&extension)
            || runs_code_name
            || ogg_name
            || (verdict.kind == AttachmentKind::Unknown
                && !RECOGNIZED_KIND_EXTENSIONS.contains(&extension)),
        "the sender's extension is kept only when it names the kind, opens as code on bytes that may be code, or claims no recognized kind"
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

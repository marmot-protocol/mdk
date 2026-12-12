//! Magic-byte sniffing over a bounded header and, for a ZIP or a possible
//! disk image, a bounded tail. Hand-written: the set is small, fixed and
//! security-relevant, and a general-purpose detector would add a dependency
//! whose table changes under us.
use super::AttachmentKind;

/// Bytes read from the start of a body.
const HEAD_BYTES: usize = 4096;
/// A ZIP's end-of-central-directory record, without its comment.
const EOCD_BYTES: usize = 22;
/// The longest ZIP comment, which may follow that record.
const MAX_ZIP_COMMENT: usize = 0xFFFF;
/// A ZIP's central directory is scanned for entry names only when it is at
/// most this large.
const MAX_CENTRAL_DIRECTORY_SCAN: usize = 256 * 1024;
/// A UDIF disk image ends with a 512-byte `koly` trailer.
const UDIF_TRAILER_BYTES: usize = 512;

/// What a body's signature says it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sniffed {
    pub(crate) kind: AttachmentKind,
    /// The extension a copy of these bytes carries by default.
    pub(crate) extension: &'static str,
    /// Other extensions that name these bytes correctly; a sender's name
    /// with one of them keeps it.
    pub(crate) aliases: &'static [&'static str],
    /// A ZIP whose directory lists an app bundle (`X.app/…`), as a zipped
    /// macOS app or an iOS `.ipa` holds. Only ever a positive finding: other
    /// readers may see entries this scan does not, so `false` vouches for
    /// nothing.
    pub(crate) holds_app_bundle: bool,
}

impl Sniffed {
    const fn new(
        kind: AttachmentKind,
        extension: &'static str,
        aliases: &'static [&'static str],
    ) -> Self {
        Self {
            kind,
            extension,
            aliases,
            holds_app_bundle: false,
        }
    }
}

const JPEG: Sniffed = Sniffed::new(AttachmentKind::Jpeg, "jpg", &["jpg", "jpeg"]);
const PNG: Sniffed = Sniffed::new(AttachmentKind::Png, "png", &["png"]);
const GIF: Sniffed = Sniffed::new(AttachmentKind::Gif, "gif", &["gif"]);
const WEBP: Sniffed = Sniffed::new(AttachmentKind::Webp, "webp", &["webp"]);
const HEIC: Sniffed = Sniffed::new(AttachmentKind::Heic, "heic", &["heic", "heif"]);
const AVIF: Sniffed = Sniffed::new(AttachmentKind::Avif, "avif", &["avif"]);
const MP4: Sniffed = Sniffed::new(AttachmentKind::Mp4, "mp4", &["mp4", "m4v", "mov"]);
const QUICKTIME: Sniffed = Sniffed::new(AttachmentKind::Mp4, "mov", &["mov", "mp4", "m4v"]);
const M4A: Sniffed = Sniffed::new(AttachmentKind::M4a, "m4a", &["m4a"]);
const ADTS_AAC: Sniffed = Sniffed::new(AttachmentKind::M4a, "aac", &["aac"]);
const MP3: Sniffed = Sniffed::new(AttachmentKind::Mp3, "mp3", &["mp3"]);
/// Ogg Vorbis, FLAC or Speex audio.
const OGG: Sniffed = Sniffed::new(AttachmentKind::Ogg, "ogg", &["ogg", "oga"]);
/// Ogg Opus audio: the one Ogg stream an `.opus` name is right for.
const OGG_OPUS: Sniffed = Sniffed::new(AttachmentKind::Ogg, "ogg", &["ogg", "oga", "opus"]);
const WAVE: Sniffed = Sniffed::new(AttachmentKind::Wave, "wav", &["wav", "wave"]);
const PDF: Sniffed = Sniffed::new(AttachmentKind::Pdf, "pdf", &["pdf"]);
const TEXT: Sniffed = Sniffed::new(
    AttachmentKind::PlainText,
    "txt",
    &[
        "txt", "text", "md", "markdown", "csv", "tsv", "log", "json", "yaml", "yml", "srt", "vtt",
    ],
);
const ZIP: Sniffed = Sniffed::new(
    AttachmentKind::Zip,
    "zip",
    &[
        "zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub", "pages", "numbers", "key",
    ],
);
const APK: Sniffed = Sniffed::new(AttachmentKind::Apk, "apk", &["apk"]);
const PROGRAM: Sniffed = Sniffed::new(AttachmentKind::Executable, "bin", &[]);
const WINDOWS_PROGRAM: Sniffed = Sniffed::new(AttachmentKind::Executable, "exe", &[]);
const SCRIPT: Sniffed = Sniffed::new(AttachmentKind::Executable, "txt", &[]);
const APPLESCRIPT: Sniffed = Sniffed::new(AttachmentKind::Executable, "scpt", &[]);
const INSTALLER: Sniffed = Sniffed::new(AttachmentKind::Executable, "pkg", &[]);
const DISK_IMAGE: Sniffed = Sniffed::new(AttachmentKind::Executable, "dmg", &[]);
const SHORTCUT: Sniffed = Sniffed::new(AttachmentKind::Executable, "lnk", &[]);
const UNKNOWN: Sniffed = Sniffed::new(AttachmentKind::Unknown, "bin", &[]);
/// An Ogg stream whose first packet opens no audio stream this build reads
/// (Theora or Skeleton, say). Its kind is not judged, but it keeps a
/// sender's Ogg name, so a player is still offered for `clip.ogg`.
const OGG_UNJUDGED: Sniffed = Sniffed::new(AttachmentKind::Unknown, "bin", &["ogg", "oga", "ogv"]);

const HEIF_BRANDS: &[&[u8; 4]] = &[
    b"heic", b"heix", b"hevc", b"hevx", b"heim", b"heis", b"hevm", b"hevs", b"mif1", b"msf1",
    b"avci", b"avcs",
];
const AVIF_BRANDS: &[&[u8; 4]] = &[b"avif", b"avis"];
const M4A_BRANDS: &[&[u8; 4]] = &[b"M4A ", b"M4B ", b"M4P "];
/// ISO base media and 3GPP brands of ordinary video files.
const MP4_BRANDS: &[&[u8; 4]] = &[
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"iso7", b"iso8", b"iso9", b"mp41",
    b"mp42", b"mp71", b"avc1", b"M4V ", b"M4VH", b"M4VP", b"3gp4", b"3gp5", b"3gp6", b"3gp7",
    b"3gp8", b"3gp9", b"3g2a", b"3g2b", b"3g2c", b"3gg6", b"dash", b"msnv", b"mmp4", b"f4v ",
    b"MSNV", b"XAVC", b"NDAS",
];
/// The start of an Ogg page: capture pattern and stream structure version 0.
const OGG_PAGE: &[u8] = b"OggS\0";
/// Top-level atoms a QuickTime movie without `ftyp` may begin with.
const QUICKTIME_LEADING_ATOMS: &[&[u8; 4]] =
    &[b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot"];

/// Sniffs a body of `len` bytes through `read_at`, which fills a buffer from
/// an offset and returns how much it read (`Some(0)` at the end), or `None`
/// when the body stopped being available, which ends the sniff with `None`.
/// Reads at most a 4 KiB head, plus for a ZIP its tail (up to 64 KiB) and its
/// central directory when that is at most 256 KiB, or for an unrecognized head
/// the last 512 bytes.
pub(crate) fn sniff<E>(
    len: u64,
    mut read_at: impl FnMut(u64, &mut [u8]) -> Result<Option<usize>, E>,
) -> Result<Option<Sniffed>, E> {
    let mut head = vec![0; usize::try_from(len).unwrap_or(usize::MAX).min(HEAD_BYTES)];
    if !read_exact_at(&mut read_at, 0, &mut head)? {
        return Ok(None);
    }
    if let Some(sniffed) = sniff_head(&head, len) {
        return Ok(Some(sniffed));
    }
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        return Ok(sniff_zip(len, &mut read_at)?.map(|entries| {
            if entries.android_manifest {
                APK
            } else {
                Sniffed {
                    holds_app_bundle: entries.app_bundle,
                    ..ZIP
                }
            }
        }));
    }
    if len >= UDIF_TRAILER_BYTES as u64 {
        let mut trailer = [0; 4];
        if !read_exact_at(&mut read_at, len - UDIF_TRAILER_BYTES as u64, &mut trailer)? {
            return Ok(None);
        }
        if &trailer == b"koly" {
            return Ok(Some(DISK_IMAGE));
        }
    }
    // Only once the tail checks above have found no archive or disk image,
    // so an Ogg-looking head cannot hide either behind an Ogg name.
    Ok(Some(if is_text(&head, head.len() as u64 == len) {
        TEXT
    } else if head.starts_with(OGG_PAGE) {
        OGG_UNJUDGED
    } else {
        UNKNOWN
    }))
}

/// Sniffs a body held in memory.
pub(crate) fn sniff_bytes(bytes: &[u8]) -> Sniffed {
    let sniffed = sniff(bytes.len() as u64, |offset, out| {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let read = out.len().min(bytes.len() - start);
        out[..read].copy_from_slice(&bytes[start..start + read]);
        Ok::<_, std::convert::Infallible>(Some(read))
    });
    match sniffed {
        Ok(Some(sniffed)) => sniffed,
        Ok(None) | Err(_) => UNKNOWN,
    }
}

/// Fills `out` from `offset`, reading until it is full. `false` means the
/// body stopped being available or ended early.
fn read_exact_at<E>(
    read_at: &mut impl FnMut(u64, &mut [u8]) -> Result<Option<usize>, E>,
    offset: u64,
    out: &mut [u8],
) -> Result<bool, E> {
    let mut filled = 0;
    while filled < out.len() {
        match read_at(offset + filled as u64, &mut out[filled..])? {
            None | Some(0) => return Ok(false),
            Some(read) => filled += read,
        }
    }
    Ok(true)
}

/// Formats recognized from the head alone.
fn sniff_head(head: &[u8], len: u64) -> Option<Sniffed> {
    let at = |range: std::ops::Range<usize>| head.get(range);
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(JPEG);
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(PNG);
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return Some(GIF);
    }
    if head.starts_with(b"RIFF") {
        match at(8..12) {
            Some(b"WEBP") => return Some(WEBP),
            Some(b"WAVE") => return Some(WAVE),
            _ => {}
        }
    }
    if at(4..8) == Some(b"ftyp") {
        // The major brand decides; failing that, the first compatible brand
        // that names a kind. A box naming none of them is not judged here.
        let box_end = at(0..4)
            .map(|size| u32::from_be_bytes(size.try_into().unwrap_or_default()) as usize)
            .unwrap_or_default()
            .min(head.len());
        let compatible = head.get(16..box_end).unwrap_or_default();
        let brands = at(8..12).into_iter().chain(
            compatible
                .as_chunks::<4>()
                .0
                .iter()
                .map(<[u8; 4]>::as_slice),
        );
        let kind_of = |brand: &[u8]| {
            let is = |brands: &[&[u8; 4]]| brands.iter().any(|b| b.as_slice() == brand);
            if is(AVIF_BRANDS) {
                Some(AVIF)
            } else if is(HEIF_BRANDS) {
                Some(HEIC)
            } else if is(M4A_BRANDS) {
                Some(M4A)
            } else if brand == b"qt  " {
                Some(QUICKTIME)
            } else if is(MP4_BRANDS) {
                Some(MP4)
            } else {
                None
            }
        };
        if let Some(sniffed) = brands.filter_map(kind_of).next() {
            return Some(sniffed);
        }
    }
    // A leading atom's big-endian size is 0 (to the end), 1 (64-bit size
    // follows) or a length within the file, which keeps text such as
    // `the free…` from reading as a movie.
    if let (Some(size), Some(atom)) = (at(0..4), at(4..8))
        && QUICKTIME_LEADING_ATOMS.iter().any(|a| a.as_slice() == atom)
        && matches!(
            u64::from(u32::from_be_bytes(size.try_into().unwrap_or_default())),
            size if size <= 1 || (8..=len).contains(&size)
        )
    {
        return Some(QUICKTIME);
    }
    // An Ogg page whose first packet opens an audio stream (Vorbis, Opus,
    // FLAC, Speex); Ogg video such as Theora is not judged here.
    if head.starts_with(OGG_PAGE) {
        let packet = head
            .get(26)
            .and_then(|segments| head.get(27 + usize::from(*segments)..))
            .unwrap_or_default();
        if packet.starts_with(b"OpusHead") {
            return Some(OGG_OPUS);
        }
        if [&b"\x01vorbis"[..], b"\x7fFLAC", b"Speex   "]
            .iter()
            .any(|codec| packet.starts_with(codec))
        {
            return Some(OGG);
        }
    }
    // ID3v2: a major version of 2 to 4.
    if head.starts_with(b"ID3") && matches!(head.get(3), Some(2..=4)) {
        return Some(MP3);
    }
    if let [0xFF, second, ..] = *head {
        // ADTS: 12-bit sync, then layer 00. Checked before the MPEG audio
        // frame sync it overlaps.
        if second & 0xF6 == 0xF0 {
            return Some(ADTS_AAC);
        }
        // An MPEG audio frame: 11-bit sync, a defined version and layer.
        if second & 0xE0 == 0xE0 && second & 0x18 != 0x08 && second & 0x06 != 0 {
            return Some(MP3);
        }
    }
    if head.starts_with(b"%PDF-") {
        return Some(PDF);
    }
    if head.starts_with(b"\x7fELF")
        || head.starts_with(b"dex\n")
        || [
            [0xFE, 0xED, 0xFA, 0xCE],
            [0xFE, 0xED, 0xFA, 0xCF],
            [0xCE, 0xFA, 0xED, 0xFE],
            [0xCF, 0xFA, 0xED, 0xFE],
            // A universal Mach-O binary, or a Java class file.
            [0xCA, 0xFE, 0xBA, 0xBE],
        ]
        .iter()
        .any(|magic| head.starts_with(magic))
    {
        return Some(PROGRAM);
    }
    // A DOS or Windows program. A PE image names its `PE\0\0` header at
    // 0x3C; without one, text that happens to begin `MZ` stays text.
    if head.starts_with(b"MZ") {
        let pe = at(0x3C..0x40)
            .map(|offset| u32::from_le_bytes(offset.try_into().unwrap_or_default()) as usize)
            .and_then(|offset| head.get(offset..offset.checked_add(4)?));
        if pe == Some(b"PE\0\0") || !is_text(head, head.len() as u64 == len) {
            return Some(WINDOWS_PROGRAM);
        }
    }
    if head.starts_with(b"#!") {
        return Some(SCRIPT);
    }
    if head.starts_with(b"FasdUAS") {
        return Some(APPLESCRIPT);
    }
    if head.starts_with(b"xar!") {
        return Some(INSTALLER);
    }
    if head.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        return Some(SHORTCUT);
    }
    None
}

/// Whether the head is UTF-8 text: no NUL or other control character but
/// tab, line feed, form feed, carriage return and escape. A multi-byte
/// character cut off by the end of the head counts unless the head is the
/// whole body. An empty body is not text.
fn is_text(head: &[u8], whole: bool) -> bool {
    let body = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    if body.is_empty() {
        return false;
    }
    let text = match std::str::from_utf8(body) {
        Ok(text) => text,
        Err(error) if !whole && error.error_len().is_none() => {
            // Valid up to a character the head cut short.
            std::str::from_utf8(&body[..error.valid_up_to()]).unwrap_or_default()
        }
        Err(_) => return false,
    };
    text.chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\x0C' | '\r' | '\x1B'))
}

/// Entry names of interest in a ZIP's central directory.
#[derive(Default)]
struct ZipEntries {
    android_manifest: bool,
    app_bundle: bool,
}

/// Finds the end-of-central-directory record in the tail and scans the
/// central directory's entry names. The record is the one signature whose
/// comment length reaches exactly to the end of the body, so a comment that
/// carries the signature cannot stand in for it. A directory that cannot be
/// found that way, or read (ZIP64, not ending at the record, over the scan
/// limit), gives no findings: the scan only reports what it saw.
fn sniff_zip<E>(
    len: u64,
    read_at: &mut impl FnMut(u64, &mut [u8]) -> Result<Option<usize>, E>,
) -> Result<Option<ZipEntries>, E> {
    let tail_len = usize::try_from(len)
        .unwrap_or(usize::MAX)
        .min(EOCD_BYTES + MAX_ZIP_COMMENT);
    let mut tail = vec![0; tail_len];
    if !read_exact_at(read_at, len - tail_len as u64, &mut tail)? {
        return Ok(None);
    }
    let mut records = (0..tail_len.saturating_sub(EOCD_BYTES - 1)).filter(|&at| {
        tail[at..at + 4] == *b"PK\x05\x06"
            && at + EOCD_BYTES + usize::from(u16_at(&tail, at + 20)) == tail_len
    });
    let (Some(eocd_at), None) = (records.next(), records.next()) else {
        return Ok(Some(ZipEntries::default()));
    };
    let size = u32_at(&tail, eocd_at + 12);
    let offset = u32_at(&tail, eocd_at + 16);
    let eocd_offset = len - (tail_len - eocd_at) as u64;
    // ZIP64 marks these fields with all-ones and keeps the real values in a
    // record this scan does not read. The directory must end where the record
    // begins: offsets that land earlier (a ZIP appended to another) would
    // report another archive's entries.
    if size == u32::MAX
        || offset == u32::MAX
        || u64::from(offset) + u64::from(size) != eocd_offset
        || size as usize > MAX_CENTRAL_DIRECTORY_SCAN
    {
        return Ok(Some(ZipEntries::default()));
    }
    let mut directory = vec![0; size as usize];
    if !read_exact_at(read_at, u64::from(offset), &mut directory)? {
        return Ok(None);
    }
    let mut entries = ZipEntries::default();
    let mut at = 0;
    while let Some(header) = directory.get(at..at + 46) {
        if header[..4] != *b"PK\x01\x02" {
            break;
        }
        let name_len = usize::from(u16_at(header, 28));
        let end =
            at + 46 + name_len + usize::from(u16_at(header, 30)) + usize::from(u16_at(header, 32));
        // An entry counts only when all of it (name, extra field, comment)
        // lies within the directory.
        if end > directory.len() {
            break;
        }
        let name = &directory[at + 46..at + 46 + name_len];
        entries.android_manifest |= name == b"AndroidManifest.xml";
        entries.app_bundle |= names_app_bundle(name);
        at = end;
    }
    Ok(Some(entries))
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Whether an entry path has a directory component ending in `.app`
/// (case-insensitive, as macOS matches it): `Foo.app/Contents/MacOS/Foo`,
/// `Payload/Foo.app/Info.plist`.
fn names_app_bundle(name: &[u8]) -> bool {
    let mut components = name.split(|b| *b == b'/' || *b == b'\\');
    // The last component is the entry's own name; a bundle is a directory.
    components.next_back();
    components.any(|component| {
        component.len() > 4 && component[component.len() - 4..].eq_ignore_ascii_case(b".app")
    })
}

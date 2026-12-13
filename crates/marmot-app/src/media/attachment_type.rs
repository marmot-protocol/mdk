//! What a received attachment really is (mdk#4223): its kind from the bytes'
//! own signature, whether that agrees with the type the sender declared, what
//! opening it does, and the names a host may show or write.
//!
//! A sender controls an attachment's bytes, declared type (`m`) and file name,
//! and decryption and hash checks pass for any group member. So nothing here
//! trusts the declared type or the name's extension: the kind comes from the
//! bytes ([`sniff`]), and the extension any written copy carries comes from
//! the kind. Sniffing reads a bounded header (and, for a ZIP or a possible
//! disk image, a bounded tail), never the whole body, and decodes nothing.
//!
//! Pure functions only; reading a stored body is the caller's.
mod sniff;

pub use sniff::{Sniffed, sniff, sniff_bytes};

/// The kind of file an attachment's bytes are, from their signature. Hosts
/// decode and present by this, never by the declared media type.
///
/// Part of the binding contract: add variants, never renumber or repurpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttachmentKind {
    Jpeg,
    Png,
    Gif,
    Webp,
    /// HEIC or another HEIF image.
    Heic,
    Avif,
    /// An MP4 or QuickTime container: an ISO base media file whose brand is
    /// neither an image nor MPEG-4 audio, or a classic QuickTime movie. The
    /// brand names the container, not its tracks, which are not read: it may
    /// hold video, audio only, or both.
    Mp4,
    /// MPEG-4 audio (M4A) or a raw AAC (ADTS) stream.
    M4a,
    Mp3,
    /// An Ogg stream whose first packet opens Vorbis, Opus, FLAC or Speex
    /// audio. Other Ogg streams (Theora video, say) are [`Self::Unknown`].
    Ogg,
    Wave,
    Pdf,
    /// UTF-8 text with no binary control characters.
    PlainText,
    /// A ZIP archive that is not an Android package.
    Zip,
    /// An Android package: a ZIP with a root `AndroidManifest.xml`.
    Apk,
    /// A native program (ELF, Mach-O, PE, DEX), a script (`#!`), compiled
    /// AppleScript, an installer package (xar) or a disk image (UDIF), or a
    /// Windows shortcut.
    Executable,
    /// No signature this build recognizes.
    Unknown,
}

/// Whether the bytes are the kind of file the sender declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttachmentDeclaredMatch {
    /// The bytes are of the declared family (an image declared as some image
    /// type, audio or video as some audio or video type, and so on), or the
    /// sender declared only `application/octet-stream`.
    Matches,
    /// The bytes are a recognized kind the declared type does not name: the
    /// sender said one thing and sent another.
    Differs,
    /// The bytes match no recognized kind, or the sender's declaration could
    /// not be read back, so the declared type could not be confirmed either
    /// way.
    Unrecognized,
}

/// What a file is when it comes to opening it, named for the file and not
/// for a policy: each host decides what it does with each class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttachmentOpenClass {
    /// An image, audio or video format an app decodes and shows itself.
    Media,
    /// A document another app's viewer opens without running anything: a
    /// PDF, text, a ZIP-based document format (`.docx`, `.epub`, ...), or a
    /// file of no recognized kind whose name is not one that runs.
    Document,
    /// An archive (`.zip`, `.7z`, `.tar.gz`, ...): opening it hands its
    /// contents to an unarchiver, and what it unpacks is not vouched for.
    /// MDK raises an archive to [`Self::RunsCode`] when it sees an app in
    /// it, but never claims it holds none.
    Archive,
    /// Opening it can run code, install software or change settings: a
    /// program, script or installer, an Android package, an archive seen to
    /// hold an app bundle, or a name whose extension the system launches,
    /// installs or follows (`.command`, `.terminal`, `.webloc`,
    /// `.mobileconfig`, `.html`, `.docm`, ...).
    RunsCode,
}

/// The verdict on one attachment's bytes, for hosts. Debug output omits the
/// names.
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentVerification {
    pub kind: AttachmentKind,
    /// The media type the sender declared (`m`), unchecked; show it as what
    /// the sender said, next to [`Self::kind`].
    pub declared_media_type: String,
    pub declared_match: AttachmentDeclaredMatch,
    pub open_class: AttachmentOpenClass,
    /// The name to give any file written from these bytes (a handoff copy, a
    /// saved or exported file): the display-safe name with the extension of
    /// the verified kind.
    pub file_name: String,
}

impl std::fmt::Debug for AttachmentVerification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentVerification")
            .field("kind", &self.kind)
            .field("declared_match", &self.declared_match)
            .field("open_class", &self.open_class)
            .finish_non_exhaustive()
    }
}

impl AttachmentVerification {
    /// Judges sniffed bytes against what the sender declared and named them.
    /// `None` is a declaration that could not be read back: never a match.
    pub(crate) fn new(
        sniffed: &Sniffed,
        declared_media_type: Option<&str>,
        file_name: &str,
    ) -> Self {
        // Split the whole sanitized name, and cut the stem only once the
        // written extension is chosen: cutting first could leave a fragment
        // (`x.csv` of `x.csv-backup`) that reads as an extension.
        let cleaned = sanitize_file_name(file_name);
        let (stem, sender_extension) = split_extension(&cleaned);
        let sender_extension = sender_extension.map(str::to_ascii_lowercase);
        let extension = handoff_extension(sniffed, sender_extension.as_deref());
        // The class follows the opener the written extension selects, raised
        // by what the bytes show; a ZIP scan only ever raises it.
        let open_class = if matches!(
            sniffed.kind,
            AttachmentKind::Apk | AttachmentKind::Executable
        ) || sniffed.holds_app_bundle
            || RUNS_CODE_EXTENSIONS.contains(&extension)
        {
            AttachmentOpenClass::RunsCode
        } else if ARCHIVE_EXTENSIONS.contains(&extension) {
            AttachmentOpenClass::Archive
        } else if sniffed.kind.is_media() {
            AttachmentOpenClass::Media
        } else {
            AttachmentOpenClass::Document
        };
        Self {
            kind: sniffed.kind,
            declared_media_type: declared_media_type.unwrap_or_default().to_owned(),
            declared_match: declared_media_type
                .map_or(AttachmentDeclaredMatch::Unrecognized, |declared| {
                    declared_match(sniffed.kind, declared)
                }),
            open_class,
            file_name: with_extension(stem, extension),
        }
    }

    /// Sniffs a body held in memory and judges it.
    pub fn of_bytes(bytes: &[u8], declared_media_type: &str, file_name: &str) -> Self {
        Self::new(&sniff_bytes(bytes), Some(declared_media_type), file_name)
    }
}

impl AttachmentKind {
    fn is_media(self) -> bool {
        matches!(
            self,
            Self::Jpeg
                | Self::Png
                | Self::Gif
                | Self::Webp
                | Self::Heic
                | Self::Avif
                | Self::Mp4
                | Self::M4a
                | Self::Mp3
                | Self::Ogg
                | Self::Wave
        )
    }

    /// Kinds whose bytes may legitimately carry a name the system runs:
    /// text (scripts, web pages, launcher plists), ZIP (Java archives, iOS
    /// apps, macro documents), unrecognized bytes and programs. An image,
    /// audio, video or PDF never keeps such a name.
    fn can_carry_code(self) -> bool {
        matches!(
            self,
            Self::PlainText | Self::Zip | Self::Executable | Self::Unknown
        )
    }
}

/// Longest name, extension included, in UTF-8 bytes.
pub(crate) const MAX_FILE_NAME_BYTES: usize = 128;
/// Longest extension kept from a sender's name.
const MAX_EXTENSION_BYTES: usize = 16;
const FALLBACK_STEM: &str = "attachment";

/// The sender's file name made safe to show: its last path component, with
/// control, bidirectional-formatting and invisible characters and `:`
/// removed, whitespace and edge dots trimmed, and at most 128 UTF-8 bytes
/// (a long name is cut in its stem, keeping its extension). `attachment` when
/// nothing is left. The extension is still the sender's: write files under
/// [`AttachmentVerification::file_name`] instead.
pub fn display_file_name(file_name: &str) -> String {
    let name = sanitize_file_name(file_name);
    let (stem, extension) = split_extension(&name);
    match extension {
        Some(extension) => with_extension(stem, extension),
        None => {
            let mut shown = truncate_stem(
                if name.is_empty() {
                    FALLBACK_STEM
                } else {
                    &name
                },
                0,
            );
            // A name with no extension shows none: a cut can land just past
            // a dot (`….command` of `….command-notes`), and what it leaves
            // must not read as an extension the name never had.
            // Edge dots and whitespace go as each suffix does, as in
            // `sanitize_file_name`, so neither stops the next check nor
            // ends the name (`….command .notes` and `….` of `….notes-z`).
            if shown.len() < name.len() {
                loop {
                    shown = shown.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
                    match split_extension(shown) {
                        (stem, Some(_)) => shown = stem,
                        (_, None) => break,
                    }
                }
            }
            shown.to_owned()
        }
    }
}

/// The last path component without control, bidirectional-formatting and
/// invisible characters or `:`, whitespace and dots trimmed from both ends
/// until neither remains (`. .profile` would otherwise keep a leading dot and
/// write a hidden file). Not yet bounded in length.
fn sanitize_file_name(file_name: &str) -> String {
    let base = file_name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned = base
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format(*c) && *c != ':')
        .collect::<String>();
    cleaned
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .to_owned()
}

/// A sanitized name's stem and extension. The extension is kept only when
/// it is 1..=16 ASCII letters or digits after a non-empty stem.
fn split_extension(name: &str) -> (&str, Option<&str>) {
    match name.rsplit_once('.') {
        Some((stem, extension))
            if !stem.trim_end_matches('.').is_empty()
                && (1..=MAX_EXTENSION_BYTES).contains(&extension.len())
                && extension.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            (stem.trim_end_matches('.'), Some(extension))
        }
        _ => (name, None),
    }
}

/// `stem.extension`, the stem cut so the whole name fits the cap.
fn with_extension(stem: &str, extension: &str) -> String {
    let stem = truncate_stem(
        if stem.is_empty() { FALLBACK_STEM } else { stem },
        extension.len() + 1,
    );
    format!("{stem}.{extension}")
}

fn truncate_stem(stem: &str, reserved: usize) -> &str {
    let mut cut = stem.len().min(MAX_FILE_NAME_BYTES - reserved);
    while !stem.is_char_boundary(cut) {
        cut -= 1;
    }
    let stem = stem[..cut].trim_end();
    if stem.is_empty() { FALLBACK_STEM } else { stem }
}

/// Bidirectional formatting and invisible characters, which could make a
/// name display with a different extension than it has
/// (`safe\u{202E}txt.apk`) or hide part of it.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// The extension a written copy carries: the sender's when it names the
/// verified kind, or names something that runs and the kind can carry it
/// (so a host that opens risky files after a warning opens what the user
/// was warned about), otherwise the kind's own.
fn handoff_extension<'a>(sniffed: &'a Sniffed, sender: Option<&'a str>) -> &'a str {
    if let Some(sender) = sender {
        let names_kind = match sniffed.kind {
            // Unrecognized bytes keep a name unless it claims a kind the
            // bytes would have been recognized as; an Ogg stream that is
            // not audio still keeps an Ogg name.
            AttachmentKind::Unknown => {
                sniffed.aliases.contains(&sender) || !RECOGNIZED_EXTENSIONS.contains(&sender)
            }
            _ => sniffed.aliases.contains(&sender),
        };
        if names_kind || (sniffed.kind.can_carry_code() && RUNS_CODE_EXTENSIONS.contains(&sender)) {
            return sender;
        }
    }
    sniffed.extension
}

/// Whether the declared type names the family of `kind`.
fn declared_match(kind: AttachmentKind, declared: &str) -> AttachmentDeclaredMatch {
    if kind == AttachmentKind::Unknown {
        return AttachmentDeclaredMatch::Unrecognized;
    }
    let declared = declared
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let matches = match kind {
        _ if declared.is_empty() || declared == "application/octet-stream" => true,
        AttachmentKind::Jpeg
        | AttachmentKind::Png
        | AttachmentKind::Gif
        | AttachmentKind::Webp
        | AttachmentKind::Heic
        | AttachmentKind::Avif => declared.starts_with("image/"),
        AttachmentKind::Mp4
        | AttachmentKind::M4a
        | AttachmentKind::Mp3
        | AttachmentKind::Ogg
        | AttachmentKind::Wave => declared.starts_with("audio/") || declared.starts_with("video/"),
        AttachmentKind::Pdf => declared == "application/pdf",
        AttachmentKind::PlainText => {
            declared.starts_with("text/")
                || matches!(declared.as_str(), "application/json" | "application/xml")
        }
        AttachmentKind::Zip => {
            matches!(
                declared.as_str(),
                "application/zip"
                    | "application/x-zip-compressed"
                    | "application/epub+zip"
                    | "application/java-archive"
            ) || declared.starts_with("application/vnd.openxmlformats-officedocument.")
                || declared.starts_with("application/vnd.oasis.opendocument.")
                // iWork documents, and Office's macro-enabled formats; not
                // every Apple or Microsoft type (an installer, a legacy
                // binary document) is a ZIP.
                || matches!(
                    declared.as_str(),
                    "application/vnd.apple.pages"
                        | "application/vnd.apple.numbers"
                        | "application/vnd.apple.keynote"
                )
                || (declared.starts_with("application/vnd.ms-")
                    && declared.contains("macroenabled"))
        }
        AttachmentKind::Apk => declared == "application/vnd.android.package-archive",
        AttachmentKind::Executable => matches!(
            declared.as_str(),
            "application/x-executable"
                | "application/x-elf"
                | "application/x-mach-binary"
                | "application/x-msdownload"
                | "application/x-msdos-program"
                | "application/vnd.microsoft.portable-executable"
                | "application/x-apple-diskimage"
                | "application/x-xar"
                | "application/vnd.apple.installer+xml"
                | "application/x-sh"
                | "application/x-shellscript"
                | "text/x-shellscript"
                | "application/x-ms-shortcut"
        ),
        AttachmentKind::Unknown => false,
    };
    if matches {
        AttachmentDeclaredMatch::Matches
    } else {
        AttachmentDeclaredMatch::Differs
    }
}

/// Extensions a recognized kind's bytes would carry. Unrecognized bytes
/// named with one of these are lying about what they are.
const RECOGNIZED_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "avif", "mp4", "m4v", "mov", "m4a", "aac",
    "mp3", "ogg", "oga", "opus", "wav", "wave", "pdf", "txt", "zip", "apk",
];

/// Extensions an unarchiver opens. A ZIP copy carries `zip` unless it is a
/// ZIP-based document format; bytes of no recognized kind keep the sender's
/// archive name.
const ARCHIVE_EXTENSIONS: &[&str] = &[
    "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "tbz", "tbz2", "xz", "txz", "zst", "tzst", "lz",
    "lzma", "z", "cab", "cpio", "ar", "arj", "lzh", "lha", "sit", "sitx", "zipx",
];

/// Extensions whose files run code, install software, mount, redirect or
/// change settings when opened on macOS, iOS, Windows, Linux or Android, or
/// render active content from a local file. The union of what White Noise's
/// macOS (`AttachmentOpenSafety`), iOS (`AttachmentHandoffWarning`) and
/// Android (package handoff) apps treated as risky before MDK owned it.
pub(crate) const RUNS_CODE_EXTENSIONS: &[&str] = &[
    // Apple platforms.
    "action",
    "app",
    "appex",
    "applescript",
    "bundle",
    "command",
    "configprofile",
    "dmg",
    "dylib",
    "fileloc",
    "inetloc",
    "ipa",
    "kext",
    "mdimporter",
    "mobileconfig",
    "mobileprovision",
    "mpkg",
    "osax",
    "pkg",
    "plugin",
    "prefpane",
    "qlgenerator",
    "saver",
    "scpt",
    "scptd",
    "shortcut",
    "terminal",
    "tool",
    "webloc",
    "workflow",
    "xpc",
    // Web content that runs script where it is opened.
    "htm",
    "html",
    "xhtml",
    "shtml",
    "mht",
    "mhtml",
    "webarchive",
    "svg",
    "svgz",
    "js",
    "hta",
    // Scripts.
    "sh",
    "bash",
    "zsh",
    "csh",
    "ksh",
    "fish",
    "py",
    "pl",
    "rb",
    "php",
    "jar",
    "jnlp",
    // Windows.
    "exe",
    "msi",
    "msix",
    "appx",
    "bat",
    "cmd",
    "com",
    "scr",
    "pif",
    "cpl",
    "msc",
    "dll",
    "lnk",
    "url",
    "reg",
    "ps1",
    "psm1",
    "vbs",
    "vbe",
    "jse",
    "wsf",
    "wsh",
    "iso",
    "img",
    "vhd",
    "vhdx",
    // Android and Linux.
    "apk",
    "apks",
    "aab",
    "xapk",
    "deb",
    "rpm",
    "appimage",
    "run",
    "desktop",
    // Office documents that can carry macros: the macro-enabled formats,
    // and every legacy binary document, template and add-in, which Office
    // opens with its macros whatever its contents.
    "docm",
    "dotm",
    "xlsm",
    "xltm",
    "xlam",
    "xlsb",
    "xll",
    "pptm",
    "potm",
    "ppam",
    "ppsm",
    "sldm",
    "doc",
    "dot",
    "xls",
    "xlt",
    "xla",
    "ppt",
    "pot",
    "pps",
    "ppa",
];

#[cfg(test)]
#[path = "attachment_type/tests.rs"]
pub(crate) mod tests;

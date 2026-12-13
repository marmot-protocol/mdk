use super::*;
use std::cell::Cell;

/// A stored (uncompressed) ZIP of `entries`, with an optional archive
/// comment. CRCs are left zero: the sniffer reads names, not contents.
pub(crate) fn zip(entries: &[(&str, &[u8])], comment: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for (name, body) in entries {
        let offset = out.len() as u32;
        let size = body.len() as u32;
        let name_len = name.len() as u16;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(body);
        directory.extend_from_slice(b"PK\x01\x02");
        directory.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        directory.extend_from_slice(&size.to_le_bytes());
        directory.extend_from_slice(&size.to_le_bytes());
        directory.extend_from_slice(&name_len.to_le_bytes());
        directory.extend_from_slice(&[0; 12]);
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let directory_offset = out.len() as u32;
    out.extend_from_slice(&directory);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&directory_offset.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

/// A first Ogg page carrying one packet.
fn ogg(packet: &[u8]) -> Vec<u8> {
    let mut page = b"OggS\0\x02".to_vec();
    page.extend_from_slice(&[0; 20]);
    page.push(1);
    page.push(packet.len() as u8);
    page.extend_from_slice(packet);
    with_tail(&page, 64)
}

fn with_tail(head: &[u8], len: usize) -> Vec<u8> {
    let mut bytes = head.to_vec();
    bytes.resize(len, 0x00);
    bytes
}

/// Each recognized signature, from a minimal body, gives its kind and the
/// extension a copy carries.
#[test]
fn signatures_name_their_kind_and_extension() {
    let mut pe = with_tail(b"MZ", 0x200);
    pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    let mut dmg = vec![0x42; 4096];
    let trailer = dmg.len() - 512;
    dmg[trailer..trailer + 4].copy_from_slice(b"koly");
    let cases: &[(&str, Vec<u8>, AttachmentKind, &str)] = &[
        (
            "jpeg",
            with_tail(&[0xFF, 0xD8, 0xFF, 0xE0], 64),
            AttachmentKind::Jpeg,
            "jpg",
        ),
        (
            "png",
            with_tail(b"\x89PNG\r\n\x1a\n", 64),
            AttachmentKind::Png,
            "png",
        ),
        ("gif", with_tail(b"GIF89a", 64), AttachmentKind::Gif, "gif"),
        (
            "webp",
            with_tail(b"RIFF\0\0\0\0WEBPVP8 ", 64),
            AttachmentKind::Webp,
            "webp",
        ),
        (
            "heic",
            with_tail(b"\0\0\0\x18ftypheic", 64),
            AttachmentKind::Heic,
            "heic",
        ),
        (
            "heif",
            with_tail(b"\0\0\0\x18ftypmif1", 64),
            AttachmentKind::Heic,
            "heic",
        ),
        (
            "heif avc",
            with_tail(b"\0\0\0\x18ftypavci", 64),
            AttachmentKind::Heic,
            "heic",
        ),
        (
            "avif",
            with_tail(b"\0\0\0\x1cftypavif", 64),
            AttachmentKind::Avif,
            "avif",
        ),
        (
            "mp4",
            with_tail(b"\0\0\0\x18ftypisom", 64),
            AttachmentKind::Mp4,
            "mp4",
        ),
        (
            "mp4 by compatible brand",
            with_tail(b"\0\0\0\x18ftypXYZW\0\0\0\0isommp42", 64),
            AttachmentKind::Mp4,
            "mp4",
        ),
        // A brand naming no kind is not taken for video.
        (
            "unknown brand",
            with_tail(b"\0\0\0\x14ftypcrx \0\0\0\x01", 64),
            AttachmentKind::Unknown,
            "bin",
        ),
        (
            "mov",
            with_tail(b"\0\0\0\x14ftypqt  ", 64),
            AttachmentKind::Mp4,
            "mov",
        ),
        (
            "classic mov",
            with_tail(b"\0\0\0\x08wide", 64),
            AttachmentKind::Mp4,
            "mov",
        ),
        (
            "m4a",
            with_tail(b"\0\0\0\x1cftypM4A ", 64),
            AttachmentKind::M4a,
            "m4a",
        ),
        (
            "adts",
            with_tail(&[0xFF, 0xF1, 0x50, 0x80], 64),
            AttachmentKind::M4a,
            "aac",
        ),
        (
            "id3",
            with_tail(b"ID3\x04\0", 64),
            AttachmentKind::Mp3,
            "mp3",
        ),
        (
            "mpeg frame",
            with_tail(&[0xFF, 0xFB, 0x90, 0x64], 64),
            AttachmentKind::Mp3,
            "mp3",
        ),
        (
            "ogg opus",
            ogg(b"OpusHead\x01\x02"),
            AttachmentKind::Ogg,
            "ogg",
        ),
        (
            "ogg vorbis",
            ogg(b"\x01vorbis\0\0\0\0"),
            AttachmentKind::Ogg,
            "ogg",
        ),
        // Ogg video is not audio.
        (
            "ogg theora",
            ogg(b"\x80theora\x03\x02"),
            AttachmentKind::Unknown,
            "bin",
        ),
        (
            "wave",
            with_tail(b"RIFF\0\0\0\0WAVEfmt ", 64),
            AttachmentKind::Wave,
            "wav",
        ),
        (
            "pdf",
            with_tail(b"%PDF-1.7\n", 64),
            AttachmentKind::Pdf,
            "pdf",
        ),
        (
            "text",
            "plain words\n".as_bytes().to_vec(),
            AttachmentKind::PlainText,
            "txt",
        ),
        (
            "zip",
            zip(&[("a.txt", b"a")], b""),
            AttachmentKind::Zip,
            "zip",
        ),
        (
            "apk",
            zip(&[("AndroidManifest.xml", b"m"), ("classes.dex", b"d")], b""),
            AttachmentKind::Apk,
            "apk",
        ),
        (
            "elf",
            with_tail(b"\x7fELF\x02", 64),
            AttachmentKind::Executable,
            "bin",
        ),
        (
            "mach-o",
            with_tail(&[0xCF, 0xFA, 0xED, 0xFE], 64),
            AttachmentKind::Executable,
            "bin",
        ),
        ("pe", pe, AttachmentKind::Executable, "exe"),
        (
            "script",
            b"#!/bin/sh\necho hi\n".to_vec(),
            AttachmentKind::Executable,
            "txt",
        ),
        (
            "applescript",
            with_tail(b"FasdUAS 1.101.10", 64),
            AttachmentKind::Executable,
            "scpt",
        ),
        (
            "xar",
            with_tail(b"xar!\0\x1c", 64),
            AttachmentKind::Executable,
            "pkg",
        ),
        ("dmg", dmg, AttachmentKind::Executable, "dmg"),
        (
            "binary",
            with_tail(&[0x00, 0x01, 0x02], 64),
            AttachmentKind::Unknown,
            "bin",
        ),
        ("empty", Vec::new(), AttachmentKind::Unknown, "bin"),
    ];
    for (name, bytes, kind, extension) in cases {
        let sniffed = sniff_bytes(bytes);
        assert_eq!(
            (sniffed.kind, sniffed.extension),
            (*kind, *extension),
            "{name}"
        );
    }
}

/// Text is recognized by content, and text that happens to begin like a
/// binary signature stays text.
#[test]
fn text_is_judged_by_content_not_by_a_lucky_prefix() {
    for text in [
        "the free software movement\n",
        "MZ is a pair of initials\n",
        "\u{FEFF}with a byte-order mark",
        "tabs\tand\r\nform feeds\x0c and \x1b[0m escapes",
    ] {
        assert_eq!(
            sniff_bytes(text.as_bytes()).kind,
            AttachmentKind::PlainText,
            "{text:?}"
        );
    }
    // A multi-byte character cut by the end of the 4 KiB head is still text
    // when the body goes on, but not when the body ends there.
    let mut cut = "a".repeat(4095).into_bytes();
    cut.extend_from_slice("é and more".as_bytes());
    assert_eq!(sniff_bytes(&cut).kind, AttachmentKind::PlainText);
    assert_eq!(sniff_bytes(&cut[..4096]).kind, AttachmentKind::Unknown);
    for binary in [&b"nul\0inside"[..], b"bell\x07", b"\xC3\x28 invalid"] {
        assert_eq!(
            sniff_bytes(binary).kind,
            AttachmentKind::Unknown,
            "{binary:?}"
        );
    }
}

/// An app bundle anywhere in a ZIP's directory marks it, as a zipped macOS
/// app or an iOS app archive holds one, and an archive comment does not hide
/// the directory. A directory the scan cannot pin down or read gives no
/// finding, never a claim that the archive is clean (the verdict tests show a
/// `.zip` stays an archive whatever the scan saw).
#[test]
fn zip_directories_reveal_packages_and_app_bundles() {
    let comment = vec![b'c'; 1000];
    for (entries, apk, app) in [
        (
            &[("Payload/Evil.app/Info.plist", &b"p"[..])][..],
            false,
            true,
        ),
        (
            &[("Evil.APP/Contents/MacOS/Evil", &b"x"[..])][..],
            false,
            true,
        ),
        (&[("docs/app/readme.txt", &b"r"[..])][..], false, false),
        (
            &[("notes.app", &b"a file, not a bundle"[..])][..],
            false,
            false,
        ),
        (&[("lib/AndroidManifest.xml", &b"m"[..])][..], false, false),
        (&[("AndroidManifest.xml", &b"m"[..])][..], true, false),
    ] {
        let sniffed = sniff_bytes(&zip(entries, &comment));
        assert_eq!(
            (
                sniffed.kind == AttachmentKind::Apk,
                sniffed.holds_app_bundle
            ),
            (apk, app),
            "{entries:?}"
        );
    }
    let manifest: &[(&str, &[u8])] = &[("AndroidManifest.xml", b"m")];
    // A comment ending in the record's signature does not stand in for it.
    assert_eq!(
        sniff_bytes(&zip(manifest, b"see PK\x05\x06")).kind,
        AttachmentKind::Apk
    );
    // A second, well-formed record forged in the comment, bytes after the
    // record, and ZIP64 or out-of-range offsets: still a ZIP, with nothing
    // found.
    let mut forged = b"PK\x05\x06".to_vec();
    forged.extend_from_slice(&[0; 18]);
    let mut trailing = zip(manifest, b"");
    trailing.extend_from_slice(b"appended");
    let with_offset = |offset: u32| {
        let mut bytes = zip(manifest, b"");
        let at = bytes.len() - 6;
        bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        bytes
    };
    // Two archives end to end, the manifest in the first: the last record's
    // offsets land on the first directory, which does not end at the record.
    let mut concatenated = zip(manifest, b"");
    concatenated.extend(zip(&[("AndroidManifesX.xml", b"m")], b""));
    // An entry whose comment runs past the directory.
    let mut overrun = zip(manifest, b"");
    let directory_at = overrun.len() - 22 - (46 + "AndroidManifest.xml".len());
    overrun[directory_at + 32..directory_at + 34].copy_from_slice(&1u16.to_le_bytes());
    for (bytes, why) in [
        (concatenated, "another archive's directory"),
        (overrun, "an entry past the directory"),
        (zip(manifest, &forged), "two records"),
        (trailing, "no record reaches the end"),
        (with_offset(u32::MAX), "ZIP64 offset"),
        (with_offset(u32::MAX - 1), "offset past the body"),
    ] {
        let sniffed = sniff_bytes(&bytes);
        assert_eq!(
            (sniffed.kind, sniffed.holds_app_bundle),
            (AttachmentKind::Zip, false),
            "{why}"
        );
    }
}

/// Sniffing reads a bounded header, plus for a ZIP its tail and a bounded
/// part of its directory: never the whole body.
#[test]
fn sniffing_reads_a_bounded_part_of_large_bodies() {
    let read_of = |bytes: &[u8]| {
        let read = Cell::new(0usize);
        let sniffed = sniff(bytes.len() as u64, |offset, out| {
            let start = offset as usize;
            let n = out.len().min(bytes.len() - start);
            out[..n].copy_from_slice(&bytes[start..start + n]);
            read.set(read.get() + n);
            Ok::<_, ()>(Some(n))
        })
        .unwrap()
        .unwrap();
        (sniffed.kind, read.get())
    };
    let jpeg = with_tail(&[0xFF, 0xD8, 0xFF], 8 << 20);
    assert_eq!(read_of(&jpeg), (AttachmentKind::Jpeg, 4096));
    let big = vec![0u8; 1 << 20];
    let mut entries = vec![("big.bin".to_owned(), big.as_slice())];
    entries.extend((0..20_000).map(|i| (format!("entry-{i:05}.txt"), &b""[..])));
    entries.push(("AndroidManifest.xml".to_owned(), b"m"));
    let borrowed: Vec<(&str, &[u8])> = entries.iter().map(|(n, b)| (n.as_str(), *b)).collect();
    let archive = zip(&borrowed, b"");
    let (kind, read) = read_of(&archive);
    // A directory over the 256 KiB scan is not read: the archive is a ZIP,
    // which a copy names `.zip` and the verdict calls an archive.
    assert_eq!(kind, AttachmentKind::Zip);
    assert!(read <= 4096 + 22 + 0xFFFF, "{read}");
    assert!(archive.len() > 2 * read);
}

/// A body that stops being available part way ends the sniff with nothing,
/// and a read error is the caller's.
#[test]
fn an_unavailable_body_is_not_judged() {
    let jpeg = with_tail(&[0xFF, 0xD8, 0xFF], 8192);
    assert_eq!(
        sniff(jpeg.len() as u64, |_, _| Ok::<_, ()>(None)).unwrap(),
        None
    );
    assert_eq!(
        sniff(jpeg.len() as u64, |_, _| Err::<Option<usize>, _>("io")),
        Err("io")
    );
    // A body shorter than its recorded length ends early: not judged.
    assert_eq!(
        sniff(jpeg.len() as u64 + 10, |offset, out| {
            let start = (offset as usize).min(jpeg.len());
            let n = out.len().min(jpeg.len() - start);
            out[..n].copy_from_slice(&jpeg[start..start + n]);
            Ok::<_, ()>(Some(n))
        })
        .map(|sniffed| sniffed.map(|s| s.kind)),
        Ok(Some(AttachmentKind::Jpeg)),
        "a head inside the body is enough"
    );
}

/// Bytes, declared type and sender's name, then the expected kind, match,
/// open class and written name.
type VerdictCase<'a> = (
    &'a [u8],
    &'a str,
    &'a str,
    AttachmentKind,
    AttachmentDeclaredMatch,
    AttachmentOpenClass,
    &'a str,
);

fn verify(bytes: &[u8], declared: &str, name: &str) -> AttachmentVerification {
    AttachmentVerification::of_bytes(bytes, declared, name)
}

/// The verdict pairs the bytes' kind with what the sender declared, and the
/// copy's extension comes from the kind, never from the sender's name alone.
#[test]
fn verdicts_take_type_and_extension_from_the_bytes() {
    use AttachmentDeclaredMatch::{Differs, Matches, Unrecognized};
    use AttachmentOpenClass::{Archive, Document, Media, RunsCode};
    let jpeg = with_tail(&[0xFF, 0xD8, 0xFF, 0xE0], 64);
    let apk = zip(&[("AndroidManifest.xml", b"m")], b"");
    let app_zip = zip(&[("Payload/Evil.app/Evil", b"x")], b"");
    let docx = zip(&[("[Content_Types].xml", b"x")], b"");
    // Two archives end to end: read from the start of the body, the last
    // record's offsets land on the first, harmless directory, while a reader
    // that rebases them opens the second. The scan finds nothing; the copy is
    // still an archive.
    let mut concatenated = zip(&[("safe-file.txt", b"s")], b"");
    concatenated.extend(zip(&[("Evil.app/file", b"x")], b""));
    let macho = with_tail(&[0xCF, 0xFA, 0xED, 0xFE], 64);
    let binary = with_tail(&[0x00, 0x01, 0x02], 64);
    let text = b"plain words\n".to_vec();
    let apk_type = "application/vnd.android.package-archive";
    let cases: &[VerdictCase] = &[
        (
            &jpeg,
            "image/jpeg",
            "photo.jpeg",
            AttachmentKind::Jpeg,
            Matches,
            Media,
            "photo.jpeg",
        ),
        // A PNG declaration over JPEG bytes is the same family.
        (
            &jpeg,
            "image/png",
            "photo.png",
            AttachmentKind::Jpeg,
            Matches,
            Media,
            "photo.jpg",
        ),
        // The issue's case, both ways round.
        (
            &apk,
            "image/jpeg",
            "cat.jpg",
            AttachmentKind::Apk,
            Differs,
            RunsCode,
            "cat.apk",
        ),
        (
            &jpeg,
            apk_type,
            "x.apk",
            AttachmentKind::Jpeg,
            Differs,
            Media,
            "x.jpg",
        ),
        (
            &apk,
            apk_type,
            "update",
            AttachmentKind::Apk,
            Matches,
            RunsCode,
            "update.apk",
        ),
        (
            &macho,
            "application/pdf",
            "Invoice.pdf",
            AttachmentKind::Executable,
            Differs,
            RunsCode,
            "Invoice.bin",
        ),
        (
            &macho,
            "application/octet-stream",
            "tool.command",
            AttachmentKind::Executable,
            Matches,
            RunsCode,
            "tool.command",
        ),
        // Text keeps a name the system runs, and says so.
        (
            &text,
            "application/pdf",
            "Invoice.command",
            AttachmentKind::PlainText,
            Differs,
            RunsCode,
            "Invoice.command",
        ),
        (
            &text,
            "text/html",
            "page.html",
            AttachmentKind::PlainText,
            Matches,
            RunsCode,
            "page.html",
        ),
        (
            &text,
            "text/markdown",
            "README.md",
            AttachmentKind::PlainText,
            Matches,
            Document,
            "README.md",
        ),
        (
            &text,
            "image/jpeg",
            "cat.jpg",
            AttachmentKind::PlainText,
            Differs,
            Document,
            "cat.txt",
        ),
        (
            &docx,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "a.docx",
            AttachmentKind::Zip,
            Matches,
            Document,
            "a.docx",
        ),
        (
            &docx,
            "application/zip",
            "macro.xlsm",
            AttachmentKind::Zip,
            Matches,
            RunsCode,
            "macro.xlsm",
        ),
        (
            &docx,
            "application/vnd.apple.pages",
            "notes.pages",
            AttachmentKind::Zip,
            Matches,
            Document,
            "notes.pages",
        ),
        // Not every Apple type is a ZIP.
        (
            &docx,
            "application/vnd.apple.installer+xml",
            "setup.zip",
            AttachmentKind::Zip,
            Differs,
            Archive,
            "setup.zip",
        ),
        (
            &app_zip,
            "application/zip",
            "photos.zip",
            AttachmentKind::Zip,
            Matches,
            RunsCode,
            "photos.zip",
        ),
        (
            &concatenated,
            "application/zip",
            "photos.zip",
            AttachmentKind::Zip,
            Matches,
            Archive,
            "photos.zip",
        ),
        // A ZIP sent as a photo is copied as an archive, not as the document
        // format it might be.
        (
            &docx,
            "image/jpeg",
            "photos.jpg",
            AttachmentKind::Zip,
            Differs,
            Archive,
            "photos.zip",
        ),
        // Unrecognized bytes keep a name unless it claims a recognized kind;
        // a legacy Office document can carry macros.
        (
            &binary,
            "application/msword",
            "report.doc",
            AttachmentKind::Unknown,
            Unrecognized,
            RunsCode,
            "report.doc",
        ),
        (
            &binary,
            "image/jpeg",
            "fake.jpg",
            AttachmentKind::Unknown,
            Unrecognized,
            Document,
            "fake.bin",
        ),
        (
            &binary,
            "application/octet-stream",
            "backup.7z",
            AttachmentKind::Unknown,
            Unrecognized,
            Archive,
            "backup.7z",
        ),
        (
            &binary,
            "application/octet-stream",
            "Open Me.webloc",
            AttachmentKind::Unknown,
            Unrecognized,
            RunsCode,
            "Open Me.webloc",
        ),
        (
            &binary,
            "application/octet-stream",
            "profile.mobileconfig",
            AttachmentKind::Unknown,
            Unrecognized,
            RunsCode,
            "profile.mobileconfig",
        ),
        // An image never keeps a name that runs.
        (
            &jpeg,
            "image/jpeg",
            "photo.terminal",
            AttachmentKind::Jpeg,
            Matches,
            Media,
            "photo.jpg",
        ),
        (
            &jpeg,
            "",
            "",
            AttachmentKind::Jpeg,
            Matches,
            Media,
            "attachment.jpg",
        ),
    ];
    for (bytes, declared, name, kind, declared_match, open_class, file_name) in cases {
        let verdict = verify(bytes, declared, name);
        assert_eq!(
            (
                verdict.kind,
                verdict.declared_match,
                verdict.open_class,
                verdict.file_name.as_str(),
                verdict.declared_media_type.as_str()
            ),
            (*kind, *declared_match, *open_class, *file_name, *declared),
            "{name} declared {declared}"
        );
    }
    // A declaration that could not be read back is never a match.
    let unread = AttachmentVerification::new(&sniff_bytes(&jpeg), None, "photo.jpg");
    assert_eq!(
        (
            unread.kind,
            unread.declared_match,
            unread.open_class,
            unread.file_name.as_str(),
            unread.declared_media_type.as_str()
        ),
        (AttachmentKind::Jpeg, Unrecognized, Media, "photo.jpg", "")
    );
}

/// A display name is the sender's last path component without control,
/// bidirectional or invisible characters, bounded with its extension kept;
/// copies carry the same stem with the verified extension.
#[test]
fn names_are_made_safe_to_show_and_to_write() {
    for (name, display) in [
        ("photo.JPG", "photo.JPG"),
        ("../../etc/passwd", "passwd"),
        ("C:\\Users\\me\\report.pdf", "report.pdf"),
        ("..hidden.png", "hidden.png"),
        // Dots and whitespace interleaved at either end, found by the
        // attachment_sniff fuzz target (mdk#4221).
        ("a/. .profile", "profile"),
        (" . .secret.txt", "secret.txt"),
        ("\u{7}.\u{200B} .hidden.png", "hidden.png"),
        ("notes. . ", "notes"),
        ("...", "attachment"),
        ("", "attachment"),
        ("tab\tand\nnewline.txt", "tabandnewline.txt"),
        ("a:b.mp4", "ab.mp4"),
        ("safe\u{202E}txt.apk", "safetxt.apk"),
        ("\u{2067}invoice\u{2069}.pdf", "invoice.pdf"),
        ("zero\u{200B}width\u{FEFF}.pdf", "zerowidth.pdf"),
        ("line\u{2028}break.txt", "linebreak.txt"),
    ] {
        assert_eq!(display_file_name(name), display, "{name:?}");
    }
    let long = format!("{}.apk", "x".repeat(300));
    let shown = display_file_name(&long);
    assert!(shown.len() <= MAX_FILE_NAME_BYTES && shown.ends_with(".apk"));
    let wide = format!("{}.png", "é".repeat(200));
    let shown = display_file_name(&wide);
    assert!(shown.len() <= MAX_FILE_NAME_BYTES && shown.ends_with(".png"));
    assert_eq!(
        display_file_name(&"y".repeat(300)).len(),
        MAX_FILE_NAME_BYTES
    );
    let jpeg = with_tail(&[0xFF, 0xD8, 0xFF], 64);
    let written = verify(&jpeg, "image/jpeg", &format!("{}.jpeg", "é".repeat(200))).file_name;
    assert!(written.len() <= MAX_FILE_NAME_BYTES && written.ends_with(".jpeg"));
    assert_eq!(
        verify(&jpeg, "image/jpeg", "safe\u{202E}gpj.exe").file_name,
        "safegpj.jpg"
    );
    assert_eq!(
        verify(b"export A=1\n", "text/plain", ". .profile").file_name,
        "profile.txt",
        "a written copy is never a hidden file"
    );
    // The written extension is chosen from the whole name before the stem
    // is cut: a cut must not leave `.csv` of `.csv-backup` as an extension.
    let backup = format!("{}.csv-backup", "a".repeat(124));
    let written = verify(b"a,b\n", "text/plain", &backup).file_name;
    assert!(
        written.len() <= MAX_FILE_NAME_BYTES && written.ends_with(".txt"),
        "{written}"
    );
}

/// A name with no extension is cut without showing one it never had, while
/// the written copy still takes the verified kind's extension (mdk#4263).
#[test]
fn a_cut_display_name_invents_no_extension() {
    let name = format!("{}.command-notes", "a".repeat(120));
    assert_eq!(display_file_name(&name), "a".repeat(120));
    let verdict = verify(b"notes\n", "text/plain", &name);
    assert!(verdict.file_name.ends_with(".txt"), "{}", verdict.file_name);
    assert_eq!(verdict.open_class, AttachmentOpenClass::Document);
    // Every dot-suffix a cut leaves is dropped, not only the last.
    let nested = format!("{}.tar.command.notes-z", "b".repeat(110));
    assert_eq!(display_file_name(&nested), "b".repeat(110));
    // A space before an inner dot neither stops the dropping nor is left
    // at the end of the name.
    let spaced = format!("{}.command .notes-backup", "a".repeat(113));
    assert_eq!(display_file_name(&spaced), "a".repeat(113));
    // A cut just past a dot leaves no trailing dot.
    let dotted = format!("{}.notes-backup", "c".repeat(127));
    assert_eq!(display_file_name(&dotted), "c".repeat(127));
    // A name that fits is shown whole, dots and all.
    assert_eq!(
        display_file_name("notes.command-notes"),
        "notes.command-notes"
    );
}

/// Ogg names follow the stream: `.opus` only for Opus, and an Ogg stream
/// that is not audio keeps an Ogg name but no other recognized one
/// (mdk#4263).
#[test]
fn ogg_names_follow_the_stream() {
    let opus = ogg(b"OpusHead\x01\x02");
    let vorbis = ogg(b"\x01vorbis\0\0\0\0");
    let theora = ogg(b"\x80theora\x03\x02");
    for (bytes, name, kind, written) in [
        (&opus, "voice.opus", AttachmentKind::Ogg, "voice.opus"),
        (&opus, "voice.ogg", AttachmentKind::Ogg, "voice.ogg"),
        (
            &vorbis,
            "recording.opus",
            AttachmentKind::Ogg,
            "recording.ogg",
        ),
        (
            &vorbis,
            "recording.oga",
            AttachmentKind::Ogg,
            "recording.oga",
        ),
        (&theora, "clip.ogg", AttachmentKind::Unknown, "clip.ogg"),
        (&theora, "clip.ogv", AttachmentKind::Unknown, "clip.ogv"),
        (&theora, "clip.oga", AttachmentKind::Unknown, "clip.oga"),
        (&theora, "clip.mp4", AttachmentKind::Unknown, "clip.bin"),
        (&theora, "clip.opus", AttachmentKind::Unknown, "clip.bin"),
        (&theora, "clip", AttachmentKind::Unknown, "clip.bin"),
    ] {
        let verdict = verify(bytes, "video/ogg", name);
        assert_eq!(
            (verdict.kind, verdict.file_name.as_str()),
            (kind, written),
            "{name}"
        );
    }
    // An Ogg-looking head over a disk image is still the disk image.
    let mut disguised = ogg(b"\x80theora\x03\x02");
    disguised.resize(4096, 0x42);
    let trailer = disguised.len() - 512;
    disguised[trailer..trailer + 4].copy_from_slice(b"koly");
    let verdict = verify(&disguised, "video/ogg", "clip.ogg");
    assert_eq!(verdict.kind, AttachmentKind::Executable);
    assert_eq!(verdict.file_name, "clip.dmg");
    assert_eq!(verdict.open_class, AttachmentOpenClass::RunsCode);
}

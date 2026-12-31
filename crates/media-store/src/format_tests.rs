use std::io::{Cursor, Read, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::format::*;

const FILE_ID: [u8; FILE_ID_BYTES] = *b"0123456789abcdef";
const OTHER_ID: [u8; FILE_ID_BYTES] = [8; FILE_ID_BYTES];
const SEGMENT: usize = SEGMENT_PLAINTEXT_BYTES;

fn key() -> FileKey {
    FileKey::from_bytes([0x42; FILE_KEY_BYTES])
}

fn plaintext(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}

fn seal(body: &[u8]) -> Vec<u8> {
    let mut writer = MediaFileWriter::new(Vec::new(), &key(), &FILE_ID).unwrap();
    // Uneven writes cross segment boundaries mid-call.
    for chunk in body.chunks(10_007) {
        writer.write_all(chunk).unwrap();
    }
    assert_eq!(writer.plaintext_bytes(), body.len() as u64);
    writer.finish().unwrap()
}

fn open_reader(file: Vec<u8>) -> MediaFormatResult<MediaFileReader<Cursor<Vec<u8>>>> {
    MediaFileReader::open(Cursor::new(file), &key(), &FILE_ID)
}

fn open_all(file: Vec<u8>) -> MediaFormatResult<Vec<u8>> {
    let mut reader = open_reader(file)?;
    let mut out = vec![0; reader.plaintext_bytes() as usize];
    assert_eq!(reader.read_at(0, &mut out)?, out.len());
    Ok(out)
}

struct AgeVector {
    name: String,
    expect_success: bool,
    payload_sha256: Option<String>,
    file_key: Vec<u8>,
    /// Everything after the header's MAC line: 16-byte nonce, then payload.
    body: Vec<u8>,
}

fn parse_age_vector(path: &Path) -> AgeVector {
    let raw = std::fs::read(path).unwrap();
    let split = raw
        .windows(2)
        .position(|w| w == b"\n\n")
        .expect("vector metadata ends with a blank line");
    let metadata = std::str::from_utf8(&raw[..split]).unwrap();
    let field = |name: &str| {
        metadata
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}: ")))
            .map(str::to_owned)
    };
    let encoded = &raw[split + 2..];
    let inflated;
    let file = if field("compressed").as_deref() == Some("zlib") {
        inflated = miniz_oxide::inflate::decompress_to_vec_zlib(encoded).unwrap();
        inflated.as_slice()
    } else {
        encoded
    };
    // The header ends with the line "--- <mac>\n"; stanza lines never start
    // with "---", so the first such line is the MAC line.
    let mac = file
        .windows(5)
        .position(|w| w == b"\n--- ")
        .expect("age header has a MAC line")
        + 1;
    let end = mac + file[mac..].iter().position(|b| *b == b'\n').unwrap() + 1;
    let expect = field("expect").unwrap();
    AgeVector {
        name: path.file_name().unwrap().to_string_lossy().into_owned(),
        expect_success: match expect.as_str() {
            "success" => true,
            "payload failure" => false,
            other => panic!("unexpected vector class {other}"),
        },
        payload_sha256: field("payload"),
        file_key: hex::decode(field("file key").unwrap()).unwrap(),
        body: file[end..].to_vec(),
    }
}

fn age_vectors() -> Vec<AgeVector> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/age");
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_none())
        .collect();
    paths.sort();
    paths.iter().map(|path| parse_age_vector(path)).collect()
}

/// The C2SP CCTV age vectors whose outcome depends only on the payload: the
/// payload key is HKDF(file key, nonce, "payload"), the same derivation local
/// files use with the header as salt. Successful payloads must also reseal to
/// the identical ciphertext, which checks the writer's segmenting.
#[test]
fn age_payload_vectors_open_and_reseal_identically() {
    let vectors = age_vectors();
    let successes = vectors.iter().filter(|v| v.expect_success).count();
    assert!(
        successes >= 19 && vectors.len() - successes >= 18,
        "vector set shrank"
    );
    for vector in &vectors {
        let name = &vector.name;
        let opened = (vector.body.len() >= 16).then(|| {
            let (nonce, payload) = vector.body.split_at(16);
            let key = PayloadKey::derive(&vector.file_key, nonce);
            (open_payload(&key, payload), key, payload)
        });
        match (vector.expect_success, opened) {
            (true, Some((Ok(plaintext), key, payload))) => {
                assert_eq!(
                    Some(hex::encode(Sha256::digest(&plaintext))),
                    vector.payload_sha256,
                    "{name}"
                );
                let mut writer = MediaFileWriter::with_payload_key(Vec::new(), &key).unwrap();
                writer.write_all(&plaintext).unwrap();
                assert_eq!(writer.finish().unwrap(), payload, "{name} reseal");
            }
            (false, None) | (false, Some((Err(_), _, _))) => {}
            (expected, opened) => panic!(
                "{name}: expected success={expected}, opened={:?}",
                opened.map(|(result, _, _)| result.map(|p| p.len()))
            ),
        }
    }
}

#[test]
fn round_trips_at_segment_boundaries() {
    for len in [
        0,
        1,
        SEGMENT - 1,
        SEGMENT,
        SEGMENT + 1,
        2 * SEGMENT,
        3 * SEGMENT + 5,
    ] {
        let body = plaintext(len);
        let file = seal(&body);
        assert_eq!(file.len() as u64, file_bytes(len as u64), "{len}");
        let segments = len.div_ceil(SEGMENT).max(1);
        assert_eq!(
            file.len(),
            HEADER_BYTES + len + segments * TAG_BYTES,
            "{len}"
        );
        assert_eq!(open_all(file).unwrap(), body, "{len}");
    }
}

#[test]
fn header_binds_magic_version_and_file_id() {
    let file = seal(b"body");
    assert_eq!(&file[..HEADER_BYTES], b"mdkmedia\x010123456789abcdef");
    assert!(matches!(
        MediaFileReader::open(Cursor::new(file.clone()), &key(), &OTHER_ID),
        Err(MediaFormatError::FileIdMismatch)
    ));
    let mut wrong_magic = file.clone();
    wrong_magic[0] ^= 1;
    assert!(matches!(
        open_reader(wrong_magic),
        Err(MediaFormatError::InvalidHeader)
    ));
    let mut wrong_version = file.clone();
    wrong_version[8] = 2;
    assert!(matches!(
        open_reader(wrong_version),
        Err(MediaFormatError::UnsupportedVersion)
    ));
    assert!(matches!(
        open_reader(file[..HEADER_BYTES - 1].to_vec()),
        Err(MediaFormatError::InvalidHeader)
    ));
    assert!(matches!(
        open_reader(file[..HEADER_BYTES].to_vec()),
        Err(MediaFormatError::InvalidLength)
    ));

    // Rewriting the file id in the header changes the payload key too, so a
    // file cannot be passed off as another row's even with the header fixed up.
    let mut relabelled = file;
    relabelled[9..HEADER_BYTES].copy_from_slice(&OTHER_ID);
    let mut reader = MediaFileReader::open(Cursor::new(relabelled), &key(), &OTHER_ID).unwrap();
    assert!(matches!(
        reader.read_at(0, &mut [0; 4]),
        Err(MediaFormatError::Authentication)
    ));
}

#[test]
fn offset_reads_span_segments_and_stop_at_the_end() {
    let body = plaintext(3 * SEGMENT + 123);
    let mut reader = open_reader(seal(&body)).unwrap();
    assert_eq!(reader.plaintext_bytes(), body.len() as u64);
    for (offset, len) in [
        (0, 10),
        (SEGMENT - 3, 7),
        (SEGMENT, SEGMENT),
        (2 * SEGMENT + 9, 2 * SEGMENT),
        (body.len() - 1, 5),
    ] {
        let mut out = vec![0; len];
        let read = reader.read_at(offset as u64, &mut out).unwrap();
        let expected = &body[offset..(offset + len).min(body.len())];
        assert_eq!(&out[..read], expected, "{offset}+{len}");
    }
    assert_eq!(reader.read_at(body.len() as u64, &mut [0; 8]).unwrap(), 0);
    let mut streamed = Vec::new();
    reader.read_to_end(&mut streamed).unwrap();
    assert_eq!(streamed, body);
}

#[test]
fn tampering_truncation_extension_and_wrong_keys_fail_closed() {
    let body = plaintext(3 * SEGMENT + 123);
    let file = seal(&body);

    // A flipped byte fails its own segment only.
    let mut flipped = file.clone();
    flipped[HEADER_BYTES + SEGMENT_CIPHERTEXT_BYTES + 5] ^= 1;
    let mut reader = open_reader(flipped).unwrap();
    assert_eq!(reader.read_at(0, &mut [0; 16]).unwrap(), 16);
    assert!(matches!(
        reader.read_at(SEGMENT as u64, &mut [0; 16]),
        Err(MediaFormatError::Authentication)
    ));
    assert!(matches!(
        reader.read_at(0, &mut vec![0; body.len()]),
        Err(MediaFormatError::Authentication)
    ));

    // Truncating at a segment boundary makes a non-final segment last.
    let truncated = file[..HEADER_BYTES + 2 * SEGMENT_CIPHERTEXT_BYTES].to_vec();
    let mut reader = open_reader(truncated).unwrap();
    assert!(matches!(
        reader.read_at(SEGMENT as u64, &mut [0; 1]),
        Err(MediaFormatError::Authentication)
    ));

    let mut extended = file.clone();
    extended.push(0);
    assert!(open_all(extended).is_err());

    let other_key = FileKey::from_bytes([0x43; FILE_KEY_BYTES]);
    let mut reader = MediaFileReader::open(Cursor::new(file), &other_key, &FILE_ID).unwrap();
    assert!(matches!(
        reader.read_at(0, &mut [0; 1]),
        Err(MediaFormatError::Authentication)
    ));
}

#[test]
fn empty_and_whole_segment_plaintexts_have_one_final_segment() {
    let empty = seal(&[]);
    assert_eq!(empty.len(), HEADER_BYTES + TAG_BYTES);
    let mut reader = open_reader(empty.clone()).unwrap();
    assert_eq!(reader.read_at(0, &mut [0; 4]).unwrap(), 0);
    let mut forged = empty;
    forged[HEADER_BYTES] ^= 1;
    let mut reader = open_reader(forged).unwrap();
    assert!(
        reader.read_at(0, &mut [0; 4]).is_err(),
        "empty plaintext is still authenticated"
    );

    // Exactly one segment of plaintext is one full final segment, not a full
    // segment followed by an empty final one.
    let whole = seal(&plaintext(SEGMENT));
    assert_eq!(whole.len(), HEADER_BYTES + SEGMENT_CIPHERTEXT_BYTES);
    let mut with_empty_final = whole;
    with_empty_final.extend_from_slice(&[0; TAG_BYTES]);
    assert!(matches!(
        open_reader(with_empty_final),
        Err(MediaFormatError::InvalidLength)
    ));
}

/// A sink that accepts `remaining` bytes and then fails like a full disk.
struct FailingSink {
    remaining: usize,
    flushed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Write for FailingSink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Err(std::io::Error::other("disk full"));
        }
        let accepted = data.len().min(self.remaining);
        self.remaining -= accepted;
        Ok(accepted)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flushed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn a_failed_segment_write_poisons_the_writer() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    // Room for the header and part of the first segment only.
    let flushed = Arc::new(AtomicBool::new(false));
    let sink = FailingSink {
        remaining: HEADER_BYTES + 100,
        flushed: Arc::clone(&flushed),
    };
    let mut writer = MediaFileWriter::new(sink, &key(), &FILE_ID).unwrap();
    let body = plaintext(3 * SEGMENT);
    assert!(writer.write_all(&body).is_err());
    // Neither more data, flush, nor `finish` may act on a poisoned writer.
    assert!(writer.write(&body[..10]).is_err());
    assert!(writer.flush().is_err());
    assert!(!flushed.load(Ordering::SeqCst));
    assert!(matches!(writer.finish(), Err(MediaFormatError::Poisoned)));
}

#[test]
fn file_bytes_saturates_on_overflow_without_panicking() {
    assert_eq!(checked_file_bytes(u64::MAX), None);
    assert_eq!(checked_file_bytes(u64::MAX - HEADER_BYTES as u64), None);
    assert_eq!(file_bytes(u64::MAX), u64::MAX);
    assert_eq!(file_bytes(u64::MAX - HEADER_BYTES as u64), u64::MAX);
}

#[test]
fn reader_open_rejects_concurrent_truncation_below_header_length() {
    use std::io::{Seek, SeekFrom};

    struct TruncatingAfterHeader {
        header: [u8; HEADER_BYTES],
        pos: usize,
        truncated_len: u64,
    }

    impl Read for TruncatingAfterHeader {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let available = &self.header[self.pos..];
            let n = available.len().min(out.len());
            out[..n].copy_from_slice(&available[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    impl Seek for TruncatingAfterHeader {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            match pos {
                SeekFrom::Start(offset) => {
                    self.pos = offset as usize;
                    Ok(offset)
                }
                SeekFrom::End(0) => Ok(self.truncated_len),
                _ => unreachable!(),
            }
        }
    }

    let source = TruncatingAfterHeader {
        header: header_bytes(&FILE_ID),
        pos: 0,
        truncated_len: (HEADER_BYTES - 1) as u64,
    };
    assert!(matches!(
        MediaFileReader::open(source, &key(), &FILE_ID),
        Err(MediaFormatError::InvalidLength)
    ));
}

/// Golden cross-implementation vectors sealed with the prior OpenSSL 3/4
/// `EVP_chacha20_poly1305` writer (`file_key = [0x37; 32]`, `file_id = [0x91; 16]`,
/// deterministic pattern `(i * 131 + 17) & 0xff`). Verifies `chacha20poly1305`
/// seals to the exact same on-disk bytes and decrypts them back across segment
/// boundaries.
#[test]
fn matches_golden_openssl_sealed_media_files_byte_for_byte() {
    let file_key = FileKey::from_bytes([0x37; FILE_KEY_BYTES]);
    let file_id = [0x91u8; FILE_ID_BYTES];
    let cases: &[(usize, usize, &str)] = &[
        (
            0,
            41,
            "8a6686ab0e51f29ba86db2eab40cf6d912eaec131348c2cd0fbfb55279f3dcbe",
        ),
        (
            1,
            42,
            "376d037eb3f37e710c9bf7b576355f72d06d34c54129f3c966a58a2f864397f3",
        ),
        (
            65_535,
            65_576,
            "fb752cd8a97a18725d28040660ddfe0bd6001d3bd506a5a1604cbb36224d5f1e",
        ),
        (
            65_536,
            65_577,
            "c40bf4069c9754c07c8a5b9248191912c7c10c17d20bfc5ed9c5e2ebad10fa93",
        ),
        (
            65_537,
            65_594,
            "e2a83678b4f60af5473e660fde27bf4f662f06869af1b7dea6228673d27132e7",
        ),
        (
            200_000,
            200_089,
            "9b0faf4246c5a938a503ac34b62f721da7f61fa8fd4c816f035841cc6984abec",
        ),
    ];

    for &(len, expected_sealed_len, expected_sealed_sha256) in cases {
        let pt: Vec<u8> = (0..len)
            .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8)
            .collect();
        let mut writer = MediaFileWriter::new(Vec::new(), &file_key, &file_id).unwrap();
        writer.write_all(&pt).unwrap();
        let sealed = writer.finish().unwrap();
        assert_eq!(sealed.len(), expected_sealed_len, "len={len}");
        assert_eq!(
            hex::encode(Sha256::digest(&sealed)),
            expected_sealed_sha256,
            "sealed bytes drifted from OpenSSL golden vector for len={len}"
        );

        let mut reader = MediaFileReader::open(Cursor::new(sealed), &file_key, &file_id).unwrap();
        assert_eq!(reader.plaintext_bytes(), len as u64);
        let mut roundtrip = vec![0u8; len];
        assert_eq!(reader.read_at(0, &mut roundtrip).unwrap(), len);
        assert_eq!(roundtrip, pt, "roundtrip len={len}");
    }
}

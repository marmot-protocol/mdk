use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use url::Url;

use super::blossom::{
    BlossomHttpTransport, DnsResolver, MAX_BLOSSOM_DESCRIPTOR_BYTES,
    MAX_ENCRYPTED_MEDIA_BLOB_BYTES, fetch_blossom_blob_with_observer,
    fetch_blossom_blob_with_transport, fetch_http_with_bounded_redirects,
    read_limited_blossom_body,
};
use super::host_safety::validate_blossom_fetch_url;
use super::mirror::{BatchMirrorBudget, mirror_candidates_for_winning_server};

#[test]
fn media_plaintext_limit_accounts_for_the_aead_tag_without_allocating_the_boundary() {
    assert_eq!(
        MAX_ENCRYPTED_MEDIA_BLOB_BYTES,
        storage_sqlite::MAX_RETAINED_ATTACHMENT_BYTES as u64,
        "media blob limit must agree with SQLite retained attachment CHECK constraints"
    );
    let max_plaintext = 512 * 1024 * 1024 - 16;
    assert!(validate_media_plaintext_len(max_plaintext).is_ok());
    assert!(validate_media_plaintext_len(max_plaintext + 1).is_err());
}

#[test]
fn media_upload_batch_enforces_the_aggregate_blob_bound() {
    let max_plaintext = MAX_ENCRYPTED_MEDIA_BLOB_BYTES - 16;
    assert!(validate_media_upload_batch_lengths([max_plaintext]).is_ok());
    assert!(validate_media_upload_batch_lengths([max_plaintext - 3, 3]).is_ok());
    assert!(validate_media_upload_batch_lengths([max_plaintext, 1]).is_err());
    assert!(validate_media_upload_batch_lengths([u64::MAX, 1]).is_err());
}

fn valid_imeta_tag() -> Vec<String> {
    vec![
        "imeta".to_owned(),
        "v encrypted-media-v1".to_owned(),
        format!(
            "locator blossom-v1 https://media.example/{}.bin",
            "11".repeat(32)
        ),
        format!("ciphertext_sha256 {}", "11".repeat(32)),
        format!("plaintext_sha256 {}", "22".repeat(32)),
        "nonce 333333333333333333333333".to_owned(),
        "m image/png".to_owned(),
        "filename diagram.png".to_owned(),
    ]
}

fn valid_hash() -> String {
    "11".repeat(32)
}

#[test]
fn chat_list_attachment_projection_is_bounded_and_typed() {
    let image = valid_imeta_tag();
    let mut video = valid_imeta_tag();
    video[6] = "m video/mp4".to_owned();
    video[7] = "filename clip.mp4".to_owned();
    for count in [1, 2] {
        let videos = serde_json::json!({ "imeta": vec![&video; count] }).to_string();
        assert_eq!(
            classify_chat_list_attachments(Some(&videos)),
            (Some(ChatListAttachmentKind::Video), count as u32)
        );
    }
    let raw = serde_json::json!({ "imeta": [image, video] }).to_string();

    assert_eq!(
        classify_chat_list_attachments(Some(&raw)),
        (Some(ChatListAttachmentKind::Mixed), 2)
    );
}

#[test]
fn chat_list_attachment_projection_counts_rejected_siblings_as_generic_files() {
    // A rejected attachment is still an attachment: the timeline shows a
    // placeholder for it, so the list preview must agree that the message
    // carries one. Its declared media type is not trusted (the tag failed
    // validation), so it classifies as the generic `File` glyph.
    let valid = valid_imeta_tag();
    let malformed = vec!["imeta".to_owned(), "m audio/mpeg".to_owned()];
    let raw = serde_json::json!({ "imeta": [malformed.clone(), valid] }).to_string();

    assert_eq!(
        classify_chat_list_attachments(Some(&raw)),
        (Some(ChatListAttachmentKind::Mixed), 2)
    );
    // The reported #1787 case: a message whose only attachment is the legacy
    // shape must not look like a text-only row.
    let legacy_only = serde_json::json!({ "imeta": [legacy_mip04_tag(false)] }).to_string();
    assert_eq!(
        classify_chat_list_attachments(Some(&legacy_only)),
        (Some(ChatListAttachmentKind::File), 1)
    );
    // A media column that no longer parses is corruption of a message that
    // did carry an attachment; it previews as one generic file, not as text.
    assert_eq!(
        classify_chat_list_attachments(Some("{not-json")),
        (Some(ChatListAttachmentKind::File), 1)
    );
    assert_eq!(classify_chat_list_attachments(None), (None, 0));
}

#[test]
fn encrypted_media_integrity_accepts_uppercase_hex() {
    let encrypted = b"encrypted media bytes";
    let uppercase_hash = hex::encode(Sha256::digest(encrypted)).to_ascii_uppercase();

    assert!(encrypted_media_hash_matches(encrypted, &uppercase_hash));
}

fn valid_v2_imeta_tag() -> Vec<String> {
    let mut tag = valid_imeta_tag();
    tag[1] = "v encrypted-media-v2".to_owned();
    tag
}

#[test]
fn encrypted_media_v2_media_type_profile_is_exact() {
    assert_eq!(
        canonical_media_type_v2("\t\n\u{000c}\r IMAGE/JPG ; charset=utf-8 ")
            .expect("the exact V2 trim set and alias are valid"),
        "image/jpeg"
    );
    assert!(canonical_media_type_v2("\u{000b}image/png").is_err());
    assert!(canonical_media_type_v2("\u{00a0}image/png").is_err());
    assert!(canonical_media_type_v2("image/png/extra").is_err());
    assert!(canonical_media_type_v2("image").is_err());
    assert!(canonical_media_type_v2(&format!("{}/{}", "a".repeat(64), "b".repeat(64))).is_err());
    assert_eq!(
        canonical_media_type_v2("application/vnd.test+json").unwrap(),
        "application/vnd.test+json"
    );
}

#[test]
fn encrypted_media_v2_reference_validation_is_version_specific() {
    let mut v2 = valid_v2_imeta_tag();
    v2[2] = "locator blossom-v1 http://10.0.0.1/blob".to_owned();
    media_attachment_from_imeta_tag(&v2, Some(7), false)
        .expect("V2 locator validity is independent of local destination policy");

    let mut noncanonical_m = v2.clone();
    noncanonical_m[6] = "m Image/JPG".to_owned();
    assert!(media_attachment_from_imeta_tag(&noncanonical_m, Some(7), false).is_err());

    let mut exact_filename = v2.clone();
    exact_filename[7] = "filename  ".to_owned();
    assert_eq!(
        media_attachment_from_imeta_tag(&exact_filename, Some(7), false)
            .expect("a nonempty V2 filename is preserved exactly")
            .file_name,
        " "
    );

    let mut too_long = v2.clone();
    too_long[7] = format!("filename {}", "a".repeat(256));
    assert!(media_attachment_from_imeta_tag(&too_long, Some(7), false).is_err());
    let mut nul = v2;
    nul[7] = "filename bad\0name".to_owned();
    assert!(media_attachment_from_imeta_tag(&nul, Some(7), false).is_err());
}

#[test]
fn outbound_media_never_crosses_group_version() {
    let v1 = media_attachment_from_imeta_tag(&valid_imeta_tag(), Some(1), false).unwrap();
    let v2 = media_attachment_from_imeta_tag(&valid_v2_imeta_tag(), Some(1), false).unwrap();
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    assert!(
        v1.validate_outbound(EncryptedMediaVersion::V2, &allowed, false)
            .is_err()
    );
    assert!(
        v2.validate_outbound(EncryptedMediaVersion::V1, &allowed, false)
            .is_err()
    );
    assert!(
        v1.build_imeta_tag(EncryptedMediaVersion::V2, &allowed, false)
            .is_err()
    );
    assert!(
        v2.build_imeta_tag(EncryptedMediaVersion::V1, &allowed, false)
            .is_err()
    );
}

#[test]
fn checked_v1_builder_rejects_noncanonical_media_type_while_ingest_stays_tolerant() {
    let mut noncanonical = valid_imeta_tag();
    noncanonical[6] = "m Image/JPG; charset=utf-8".to_owned();
    let reference = media_attachment_from_imeta_tag(&noncanonical, Some(1), false)
        .expect("legacy V1 ingest still accepts a noncanonical m field");
    assert_eq!(reference.media_type, "Image/JPG; charset=utf-8");

    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let err = reference
        .build_imeta_tag(EncryptedMediaVersion::V1, &allowed, false)
        .expect_err("checked outbound V1 builder must reject noncanonical m");
    assert!(
        err.to_string()
            .contains("media type is not canonical for encrypted-media-v1"),
        "unexpected error: {err}"
    );
}

#[test]
fn retained_media_version_selects_its_historical_component_cache() {
    assert_eq!(
        EncryptedMediaVersion::V1.component_id(),
        GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID
    );
    assert_eq!(
        EncryptedMediaVersion::V2.component_id(),
        GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID
    );
}

/// `dim` and `thumbhash` are sender-controlled render hints: a hint out of
/// bounds is dropped before it reaches a host, and never rejects the
/// attachment it rides on.
#[test]
fn render_hints_out_of_bounds_are_dropped_not_the_attachment() {
    let parsed = |extra: &[&str]| {
        let mut tag = valid_imeta_tag();
        tag.extend(extra.iter().map(|field| (*field).to_owned()));
        let reference = parse_media_attachment(&tag, Some(1), false).expect("accepted");
        (reference.dim, reference.thumbhash)
    };
    let kept = "1QcSHQRnh493V4dIh4eXh1h4kJUI";
    assert_eq!(
        parsed(&["dim 1920x1080", &format!("thumbhash {kept}")]),
        (Some("1920x1080".to_owned()), Some(kept.to_owned()))
    );
    assert_eq!(
        parsed(&["dim 65535x1", "thumbhash ab-_+/=="]),
        (Some("65535x1".to_owned()), Some("ab-_+/==".to_owned()))
    );
    for (dim, thumbhash) in [
        ("0x10", "a b"),
        ("65536x10", &"A".repeat(65)),
        ("99999999999999999999x1", "abc==="),
        ("-1x10", "=abc"),
        ("10X10", "<script>"),
        ("10x10x10", "\u{202E}"),
        ("1e3x10", "==="),
    ] {
        assert_eq!(
            parsed(&[&format!("dim {dim}"), &format!("thumbhash {thumbhash}")]),
            (None, None),
            "{dim:?} {thumbhash:?}"
        );
    }
}

#[test]
fn checked_imeta_builder_preserves_version_and_present_empty_optional_fields() {
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let v1 = media_attachment_from_imeta_tag(&valid_imeta_tag(), Some(1), false).unwrap();
    let v1_tag = v1
        .build_imeta_tag(EncryptedMediaVersion::V1, &allowed, false)
        .unwrap();
    assert!(v1_tag.iter().any(|field| field == "v encrypted-media-v1"));

    let mut v2 = media_attachment_from_imeta_tag(&valid_v2_imeta_tag(), Some(2), false).unwrap();
    v2.dim = Some(String::new());
    v2.thumbhash = Some(String::new());
    let v2_tag = v2
        .build_imeta_tag(EncryptedMediaVersion::V2, &allowed, false)
        .unwrap();
    assert!(v2_tag.iter().any(|field| field == "v encrypted-media-v2"));
    assert!(v2_tag.iter().any(|field| field == "dim "));
    assert!(v2_tag.iter().any(|field| field == "thumbhash "));

    let round_trip = media_attachment_from_imeta_tag(&v2_tag, Some(2), false).unwrap();
    assert_eq!(round_trip.version, ENCRYPTED_MEDIA_FORMAT_V2);
    assert_eq!(round_trip.dim.as_deref(), Some(""));
    assert_eq!(round_trip.thumbhash.as_deref(), Some(""));
}

#[test]
fn encrypted_media_v2_kdf_and_aad_are_independent_from_v1() {
    let secret = [7_u8; 32];
    let hash = [0x22_u8; 32];
    let v1_key = derive_media_file_key(
        &secret,
        EncryptedMediaVersion::V1,
        &hash,
        "image/jpeg",
        " Photo.JPG ",
    )
    .unwrap();
    let v2_key = derive_media_file_key(
        &secret,
        EncryptedMediaVersion::V2,
        &hash,
        "image/jpeg",
        " Photo.JPG ",
    )
    .unwrap();
    assert_ne!(v1_key, v2_key);
    assert_eq!(
        hex::encode(v2_key),
        "5fcb5672b9cb2b3ac7915fd9c97697877837f7fb1312034486f400f601cd16b5"
    );
    assert_eq!(
        hex::encode(media_aad(
            EncryptedMediaVersion::V2,
            &hash,
            "image/jpeg",
            " Photo.JPG "
        )),
        "656e637279707465642d6d656469612d763200222222222222222222222222222222222222222222222222222222222222222200696d6167652f6a706567002050686f746f2e4a504720"
    );
}

#[test]
fn invalid_media_attachment_is_local_to_that_attachment() {
    let mut invalid = valid_v2_imeta_tag();
    invalid.retain(|field| !field.starts_with("nonce "));
    assert!(media_attachment_from_imeta_tag(&invalid, None, false).is_err());
    assert!(media_imeta_tags_are_valid(
        &[invalid, valid_v2_imeta_tag()],
        false
    ));
}

fn tag_with_locator(locator: String) -> Vec<String> {
    let mut tag = valid_imeta_tag();
    tag[2] = format!("locator blossom-v1 {locator}");
    tag
}

#[test]
fn imeta_parser_rejects_duplicate_single_occurrence_field() {
    // Baseline valid tag parses.
    assert!(media_attachment_from_imeta_tag(&valid_imeta_tag(), None, false).is_ok());
    // A duplicate of a single-occurrence field MUST be rejected, especially the
    // key/AAD-determining ones (m, filename, plaintext_sha256).
    for dup in [
        "m image/jpeg".to_owned(),
        "filename evil.png".to_owned(),
        format!("plaintext_sha256 {}", "44".repeat(32)),
        format!("ciphertext_sha256 {}", "55".repeat(32)),
        "nonce 444444444444444444444444".to_owned(),
    ] {
        let mut tag = valid_imeta_tag();
        tag.push(dup.clone());
        assert!(
            media_attachment_from_imeta_tag(&tag, None, false).is_err(),
            "duplicate field {dup:?} must be rejected"
        );
    }
    // A repeated `locator` is allowed (locator is one-or-more).
    let mut multi = valid_imeta_tag();
    multi.push(format!(
        "locator blossom-v1 https://media2.example/{}.bin",
        "11".repeat(32)
    ));
    assert!(media_attachment_from_imeta_tag(&multi, None, false).is_ok());
}

pub(super) fn spawn_http_responses(responses: Vec<Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
    let addr = listener.local_addr().expect("test server addr");
    thread::spawn(move || {
        for response in responses {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0_u8; 1024];
                let _ = stream.read(&mut request);
                let _ = stream.write_all(&response);
            }
        }
    });
    format!("http://{addr}")
}

pub(super) fn spawn_http_response(response: Vec<u8>) -> String {
    spawn_http_responses(vec![response])
}

pub(crate) async fn read_headers(reader: &mut (impl tokio::io::AsyncBufRead + Unpin)) -> String {
    use tokio::io::AsyncBufReadExt;
    let mut headers = String::new();
    while !headers.ends_with("\r\n\r\n") {
        assert!(
            reader.read_line(&mut headers).await.unwrap() > 0,
            "client closed before headers"
        );
    }
    headers
}

pub(crate) async fn read_upload_body(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    headers: &str,
) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let size = headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .expect("fixed-length upload body")
        .1
        .trim()
        .parse::<usize>()
        .unwrap();
    let mut body = vec![0; size];
    reader
        .read_exact(&mut body)
        .await
        .expect("truncated upload body");
    body
}

async fn spawn_keep_alive_http_server(
    body: &'static [u8],
    requests_expected: usize,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let accepted = Arc::new(AtomicUsize::new(0));
    let server_accepted = accepted.clone();
    let server = tokio::spawn(async move {
        let (request_tx, mut request_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut requests = 0_usize;
        while requests < requests_expected {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    server_accepted.fetch_add(1, Ordering::SeqCst);
                    let request_tx = request_tx.clone();
                    tokio::spawn(async move {
                        loop {
                            let mut request = Vec::new();
                            let mut buffer = [0_u8; 1024];
                            loop {
                                let read = stream.read(&mut buffer).await.unwrap();
                                if read == 0 {
                                    break;
                                }
                                request.extend_from_slice(&buffer[..read]);
                                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            if request.is_empty() {
                                break;
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                body.len()
                            );
                            stream.write_all(response.as_bytes()).await.unwrap();
                            stream.write_all(body).await.unwrap();
                            let _ = request_tx.send(());
                        }
                    });
                }
                request = request_rx.recv() => {
                    if request.is_some() {
                        requests += 1;
                    }
                }
            }
        }
    });
    (url, accepted, server)
}

async fn spawn_stalled_http_server() -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0_u8; 1024];
        let _ = stream.read(&mut buffer).await;
        std::future::pending::<()>().await;
    });
    (url, server)
}

/// Observe a complete real HTTP request, then hold its response until released.
pub(crate) async fn spawn_observed_http_response(
    response: Vec<u8>,
) -> (
    String,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    spawn_observed_http_response_on(listener, response)
}

/// Observe a complete real HTTP request on a pre-bound listener, then hold its
/// response until released.
pub(crate) fn spawn_observed_http_response_on(
    listener: tokio::net::TcpListener,
    response: Vec<u8>,
) -> (
    String,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::AsyncWriteExt;

    let url = format!("http://{}", listener.local_addr().unwrap());
    let (seen, request_seen) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_headers(&mut tokio::io::BufReader::new(&mut stream)).await;
        seen.send(()).unwrap();
        if released.await.is_ok() {
            stream.write_all(&response).await.unwrap();
        }
    });
    (url, request_seen, release, server)
}

/// Poll real I/O without letting an idle paused runtime advance policy time.
pub(crate) async fn drive_with_manual_time<F: std::future::Future>(future: F) -> F::Output {
    let wall_started = Instant::now();
    tokio::pin!(future);
    loop {
        if let std::task::Poll::Ready(output) = futures::poll!(future.as_mut()) {
            return output;
        }
        assert!(
            wall_started.elapsed() < Duration::from_secs(10),
            "real I/O observations did not finish with virtual time held"
        );
        tokio::task::yield_now().await;
    }
}

#[derive(Clone, Copy)]
enum BodyTiming {
    /// Stream a complete response in bounded intervals and count every accepted request.
    Progress(Duration),
    /// Send a first byte promptly, then pause a live body without stalling headers.
    Gap(Duration),
}

async fn spawn_timed_http_server(
    body: Arc<Vec<u8>>,
    timing: BodyTiming,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(AtomicUsize::new(0));
    let accepted = requests.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            if matches!(timing, BodyTiming::Gap(_)) {
                stream.set_nodelay(true).unwrap();
            }
            accepted.fetch_add(1, Ordering::SeqCst);
            let body = body.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                loop {
                    let Ok(read) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let headers = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if stream.write_all(headers.as_bytes()).await.is_err() {
                    return;
                }
                let transfer_time = match timing {
                    BodyTiming::Gap(gap) => {
                        if stream.write_all(&body[..1]).await.is_ok() {
                            tokio::time::sleep(gap).await;
                            let _ = stream.write_all(&body[1..]).await;
                        }
                        return;
                    }
                    BodyTiming::Progress(duration) => duration,
                };
                const CHUNKS: usize = 15;
                let delay = transfer_time / CHUNKS as u32;
                for chunk in body.chunks(body.len().div_ceil(CHUNKS)) {
                    tokio::time::sleep(delay).await;
                    if stream.write_all(chunk).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (url, requests, server)
}

async fn spawn_progressing_http_server(
    body: Arc<Vec<u8>>,
    transfer_time: Duration,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    spawn_timed_http_server(body, BodyTiming::Progress(transfer_time)).await
}

fn upload_length(reader: &mut impl BufRead, mut headers: Option<&mut String>) -> u64 {
    let mut length = None;
    let mut line = String::new();
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).expect("read upload header"), 0);
        if line == "\r\n" {
            return length.expect("upload content length header");
        }
        if let Some(value) = line
            .strip_prefix("content-length:")
            .or_else(|| line.strip_prefix("Content-Length:"))
        {
            length = Some(value.trim().parse().expect("content length"));
        }
        if let Some(headers) = &mut headers {
            headers.push_str(&line);
        }
    }
}

fn spawn_roundtrip_blob_server() -> (String, mpsc::Receiver<(u64, String)>) {
    spawn_blob_server_with_downloads(1)
}

fn spawn_blob_server_with_downloads(downloads: usize) -> (String, mpsc::Receiver<(u64, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upload test server");
    let addr = listener.local_addr().expect("upload test server addr");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept upload");
        let mut stream = BufReader::new(stream);
        let content_length = upload_length(&mut stream, None);
        let mut body = vec![0; content_length as usize];
        stream
            .read_exact(&mut body)
            .expect("read complete upload body");
        let digest = hex::encode(Sha256::digest(&body));
        stream
            .get_mut()
            .write_all(&http_json_response("{}"))
            .expect("write upload descriptor");
        drop(stream);
        let response = http_ok_response(&body);
        for _ in 0..downloads {
            let (download, _) = listener.accept().expect("accept download");
            let mut download = BufReader::new(download);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(download.read_line(&mut request).unwrap(), 0);
            }
            assert!(request.starts_with("GET "));
            download
                .get_mut()
                .write_all(&response)
                .expect("write encrypted blob");
        }
        tx.send((content_length, digest))
            .expect("report upload body");
    });
    (format!("http://{addr}"), rx)
}

pub(crate) fn blossom_upload_author(
    headers: &str,
    server: &str,
    hash: &str,
) -> nostr::prelude::PublicKey {
    use base64::Engine as _;
    let token = headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, value)| value.trim().strip_prefix("Nostr "))
        .expect("signed Blossom authorization");
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .unwrap();
    let event: nostr::prelude::Event = serde_json::from_slice(&json).unwrap();
    event.verify().unwrap();
    assert_eq!(event.kind.as_u16(), 24242);
    let server = url::Url::parse(server).unwrap();
    for (tag, expected) in [
        ("t", "upload"),
        ("x", hash),
        ("server", server.host_str().unwrap()),
    ] {
        assert!(
            event
                .tags
                .iter()
                .any(|item| item.as_slice() == [tag, expected]),
            "missing signed {tag} scope"
        );
    }
    event.pubkey
}

fn spawn_hashing_upload_response(
    host: &str,
    response: Vec<u8>,
) -> (
    String,
    mpsc::Receiver<(u64, String, nostr::prelude::PublicKey)>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind upload test server");
    let addr = listener.local_addr().expect("upload test server addr");
    let url = format!("http://{host}:{}", addr.port());
    let server_url = url.clone();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept upload");
        let mut stream = BufReader::new(stream);
        let mut headers = String::new();
        let content_length = upload_length(&mut stream, Some(&mut headers));
        let mut hash = Sha256::new();
        let mut buf = [0u8; 8192];
        let mut received = 0u64;
        let mut limited = stream.by_ref().take(content_length);
        loop {
            let n = limited.read(&mut buf).expect("read complete upload body");
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            received += n as u64;
        }
        assert_eq!(received, content_length);
        stream
            .get_mut()
            .write_all(&response)
            .expect("write upload response");
        let hash = hex::encode(hash.finalize());
        let author = blossom_upload_author(&headers, &server_url, &hash);
        tx.send((content_length, hash, author))
            .expect("report upload body");
    });
    (url, rx)
}

#[derive(Clone, Copy)]
enum SlowUploadIngest {
    PauseAfterFirstChunk(Duration),
    Continuous { delay_per_chunk: Duration },
}

fn spawn_slow_upload_response(ingest: SlowUploadIngest) -> (String, mpsc::Receiver<u64>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind slow upload test server");
    let addr = listener.local_addr().expect("slow upload test server addr");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept slow upload");
        let mut stream = BufReader::new(stream);
        let content_length = upload_length(&mut stream, None);
        let mut received = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        while received < content_length {
            let take = (content_length - received).min(buffer.len() as u64) as usize;
            let Ok(count) = stream.read(&mut buffer[..take]) else {
                return;
            };
            if count == 0 {
                return;
            }
            received += count as u64;
            match ingest {
                SlowUploadIngest::PauseAfterFirstChunk(delay) if received == count as u64 => {
                    thread::sleep(delay);
                }
                SlowUploadIngest::Continuous { delay_per_chunk } => {
                    thread::sleep(delay_per_chunk);
                }
                SlowUploadIngest::PauseAfterFirstChunk(_) => {}
            }
        }
        stream
            .get_mut()
            .write_all(&http_json_response("{}"))
            .expect("write slow upload descriptor");
        tx.send(received).expect("report slow upload body");
    });
    (format!("http://{addr}"), rx)
}

pub(super) fn http_redirect_response(location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

pub(crate) fn http_ok_response(body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

fn http_json_response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

fn http_status_response(status: u16, reason: &str) -> Vec<u8> {
    http_error_response(status, reason, &[], "")
}

fn http_error_response(status: u16, reason: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let headers = headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect::<String>();
    format!(
        "HTTP/1.1 {status} {reason}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

pub(super) fn blossom_endpoint(base_url: String) -> crate::AppBlobEndpoint {
    crate::AppBlobEndpoint {
        locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
        base_url,
    }
}

/// Uploads `request` and settles its copies, as the client does.
async fn upload_and_mirror(
    request: MediaUploadRequest,
    epoch: u64,
    secret: &[u8],
    policy: MediaOperationPolicy<'_>,
    transport: &BlossomHttpTransport,
) -> Result<MediaUploadResult, AppError> {
    let (result, mirrors) =
        upload_encrypted_media(request, epoch, secret, policy, transport).await?;
    let copying = mirrors
        .settle(
            Arc::default(),
            &crate::runtime::account_worker::WorkerTaskScope::new(),
        )
        .await?;
    assert!(copying.is_none(), "a payload of bytes waits for its copy");
    Ok(result)
}

async fn upload_v1(
    transport: &BlossomHttpTransport,
    endpoints: &[crate::AppBlobEndpoint],
    server: Option<String>,
    allowed: &[String],
) -> Result<MediaUploadResult, AppError> {
    upload_and_mirror(
        media_upload_request(server),
        42,
        &media_secret(),
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V1,
            default_endpoints: endpoints,
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: allowed,
            allow_loopback_http: true,
        },
        transport,
    )
    .await
}

pub(super) async fn upload_v2(
    request: MediaUploadRequest,
    epoch: u64,
    endpoints: &[crate::AppBlobEndpoint],
    allowed: &[String],
) -> Result<MediaUploadResult, AppError> {
    upload_and_mirror(
        request,
        epoch,
        &media_secret(),
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: endpoints,
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: allowed,
            allow_loopback_http: true,
        },
        &BlossomHttpTransport::new(true),
    )
    .await
}

pub(super) fn media_upload_request(blossom_server: Option<String>) -> MediaUploadRequest {
    MediaUploadRequest {
        message_tags: Vec::new(),
        attachments: vec![MediaUploadAttachmentRequest {
            file_name: "diagram.png".to_owned(),
            media_type: "image/png".to_owned(),
            plaintext: b"hello encrypted media".to_vec(),
            dim: None,
            thumbhash: None,
        }],
        caption: None,
        send: false,
        blossom_server,
    }
}

fn signing_keys() -> nostr::prelude::Keys {
    nostr::prelude::Keys::generate()
}

fn media_secret() -> [u8; 32] {
    [7_u8; 32]
}

fn http_not_found_response() -> Vec<u8> {
    http_status_response(404, "Not Found")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_falls_back_to_second_blossom_endpoint() {
    let failing = spawn_http_response(http_status_response(500, "Internal Server Error"));
    let succeeding = spawn_http_response(http_json_response("{}"));
    let endpoints = [
        blossom_endpoint(failing.clone()),
        blossom_endpoint(succeeding.clone()),
    ];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];

    let result = upload_v1(&BlossomHttpTransport::new(true), &endpoints, None, &allowed)
        .await
        .expect("second Blossom endpoint should absorb first endpoint failure");

    let locator = &result.attachments[0].reference.locators[0];
    assert_eq!(locator.kind, BLOSSOM_LOCATOR_KIND_V1);
    assert!(
        locator.value.starts_with(&format!("{succeeding}/")),
        "upload locator should come from fallback server, got {}",
        locator.value
    );
    assert!(
        !locator.value.starts_with(&failing),
        "upload must not use the failed server locator"
    );
}

/// Account-signed Blossom paths (public profile images and backups) still use
/// the account's signer. A refusal, signer timeout, or expired 180-second
/// signing deadline must surface `ExternalSignerUnanswered` (stopping fallback
/// on the first refusal) with `SyncErrorClass::Timeout`.
#[tokio::test(start_paused = true)]
async fn an_unanswered_signer_fails_account_signed_blossom_auth() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let keys = nostr::prelude::Keys::generate();
    let refusals = [
        None,
        Some(crate::nip46::Nip46Error::Timeout.signer_error().to_string()),
        Some(format!(
            "host refused Blossom authorization: {}",
            crate::EXTERNAL_SIGNER_UNANSWERED
        )),
    ];
    let hash_hex = hex::encode([7u8; 32]);
    let transport = BlossomHttpTransport::new(true);
    for refusal in refusals {
        let never_answered = refusal.is_none();

        let upload_signer = crate::media::outgoing::tests::StubSigner::new(&keys, refusal.clone());
        let started = tokio::time::Instant::now();
        let upload_err = tokio::time::timeout(
            Duration::from_secs(400),
            upload_blossom_blob(
                &server,
                bytes::Bytes::from_static(b"backup"),
                &hash_hex,
                &upload_signer,
                &transport,
            ),
        )
        .await
        .expect("the signing deadline ends the upload")
        .unwrap_err();
        assert!(
            matches!(&upload_err, AppError::ExternalSignerUnanswered(account) if *account == keys.public_key().to_hex()),
            "{upload_err:?}"
        );
        if never_answered {
            assert_eq!(started.elapsed(), Duration::from_secs(180));
        }
        assert_eq!(
            upload_err.sync_error_class(),
            crate::SyncErrorClass::Timeout
        );
        assert!(upload_err.stops_server_fallback());
        assert_eq!(upload_signer.signs.load(Ordering::SeqCst), 1);

        let delete_signer = crate::media::outgoing::tests::StubSigner::new(&keys, refusal);
        let started = tokio::time::Instant::now();
        let delete_err = tokio::time::timeout(
            Duration::from_secs(400),
            delete_blossom_blob(&server, &hash_hex, &delete_signer, &transport),
        )
        .await
        .expect("the signing deadline ends the delete")
        .unwrap_err();
        assert!(
            matches!(&delete_err, AppError::ExternalSignerUnanswered(account) if *account == keys.public_key().to_hex()),
            "{delete_err:?}"
        );
        if never_answered {
            assert_eq!(started.elapsed(), Duration::from_secs(180));
        }
        assert_eq!(
            delete_err.sync_error_class(),
            crate::SyncErrorClass::Timeout
        );
        assert!(delete_err.stops_server_fallback());
        assert_eq!(delete_signer.signs.load(Ordering::SeqCst), 1);
    }
}

/// History bundle uploads use a fresh ephemeral Blossom key per ciphertext
/// bundle (reused across fallback servers for the same bundle) and do not stop
/// server fallback on HTTP auth rejections.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn history_upload_uses_fresh_ephemeral_key_per_bundle_and_falls_back_on_auth_rejection() {
    let transport = BlossomHttpTransport::new(true);

    let (first_reject, first_reject_seen) =
        spawn_hashing_upload_response("127.0.0.1", http_status_response(401, "Unauthorized"));
    let (first_ok, first_ok_seen) =
        spawn_hashing_upload_response("localhost", http_json_response("{}"));
    let body_a = bytes::Bytes::from_static(b"history bundle a");
    let hash_a = hex::encode(Sha256::digest(&body_a));
    let chosen_a = upload_history_blob(
        &[first_reject, first_ok.clone()],
        body_a,
        &hash_a,
        &transport,
    )
    .await
    .expect("401 on first server must fall back to the second server");
    assert_eq!(chosen_a, first_ok);
    let (_, _, first_reject_key) = first_reject_seen.recv().unwrap();
    let (_, _, first_ok_key) = first_ok_seen.recv().unwrap();
    assert_eq!(
        first_reject_key, first_ok_key,
        "fallback for one history bundle reuses the same ephemeral upload key"
    );

    let (second_ok, second_ok_seen) =
        spawn_hashing_upload_response("127.0.0.1", http_json_response("{}"));
    let body_b = bytes::Bytes::from_static(b"history bundle b");
    let hash_b = hex::encode(Sha256::digest(&body_b));
    let chosen_b = upload_history_blob(
        std::slice::from_ref(&second_ok),
        body_b,
        &hash_b,
        &transport,
    )
    .await
    .expect("second history bundle upload succeeds");
    assert_eq!(chosen_b, second_ok);
    let (_, _, second_key) = second_ok_seen.recv().unwrap();
    assert_ne!(
        first_ok_key, second_key,
        "each history bundle must authenticate with a distinct ephemeral upload key"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blossom_fallback_reuses_the_identical_encrypted_body() {
    let (failing, first_body) =
        spawn_hashing_upload_response("127.0.0.1", http_status_response(401, "Unauthorized"));
    let (succeeding, second_body) =
        spawn_hashing_upload_response("localhost", http_json_response("{}"));
    let endpoints = [blossom_endpoint(failing), blossom_endpoint(succeeding)];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];

    upload_v1(&BlossomHttpTransport::new(true), &endpoints, None, &allowed)
        .await
        .expect("second Blossom endpoint should accept the retry body");

    assert_eq!(
        first_body.recv().unwrap(),
        second_body.recv().unwrap(),
        "an auth rejection tries the next server with the same ciphertext and upload key"
    );
}

async fn assert_slow_ingest(ingest: SlowUploadIngest, expectation: &str) {
    let (server, received) = spawn_slow_upload_response(ingest);
    let encrypted = bytes::Bytes::from(vec![0x5a; 40_405_416]);
    let encrypted_hash = hex::encode(Sha256::digest(&encrypted));

    upload_blossom_blob(
        &server,
        encrypted.clone(),
        &encrypted_hash,
        &signing_keys(),
        &BlossomHttpTransport::new(true),
    )
    .await
    .expect(expectation);

    assert_eq!(received.recv().unwrap(), encrypted.len() as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blossom_upload_allows_response_gap_longer_than_read_timeout() {
    assert_slow_ingest(
        SlowUploadIngest::PauseAfterFirstChunk(Duration::from_secs(16)),
        "a bounded upload may wait more than the response read timeout while sending",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blossom_upload_allows_continuous_slow_body_ingest() {
    assert_slow_ingest(
        SlowUploadIngest::Continuous {
            delay_per_chunk: Duration::from_millis(30),
        },
        "continuous request-body progress may exceed the response read timeout",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_media_round_trip_crosses_the_previous_64_mib_limit() {
    let (server, received) = spawn_roundtrip_blob_server();
    let endpoints = [blossom_endpoint(server)];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let secret = media_secret();
    let plaintext_len = 64 * 1024 * 1024 + 1;
    let request = MediaUploadRequest {
        message_tags: Vec::new(),
        attachments: vec![MediaUploadAttachmentRequest {
            file_name: "release.apk".to_owned(),
            media_type: "application/vnd.android.package-archive".to_owned(),
            plaintext: vec![0x5a; plaintext_len],
            dim: None,
            thumbhash: None,
        }],
        caption: None,
        send: false,
        blossom_server: None,
    };

    let result = upload_v2(request, 42, &endpoints, &allowed)
        .await
        .expect("payload above the previous limit should upload");

    let attachment = &result.attachments[0];
    let downloaded = download_encrypted_media(
        attachment.reference.clone(),
        &secret,
        &endpoints,
        &allowed,
        true,
    )
    .await
    .expect("payload above the previous limit should download and decrypt");
    let (received_len, received_hash) = received.recv().expect("upload body report");
    assert_eq!(received_len, plaintext_len as u64 + 16);
    assert_eq!(attachment.encrypted_size_bytes, received_len);
    assert_eq!(attachment.reference.ciphertext_sha256, received_hash);
    assert_eq!(downloaded.plaintext, vec![0x5a; plaintext_len]);
}

/// A successful round trip records transport, integrity, and crypto phases
/// without changing the downloaded result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_media_download_records_network_integrity_and_crypto_phases() {
    let (server, _received) = spawn_roundtrip_blob_server();
    let endpoints = [blossom_endpoint(server)];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let secret = media_secret();
    let upload = upload_v2(media_upload_request(None), 42, &endpoints, &allowed)
        .await
        .expect("fixture upload should succeed");
    let telemetry = marmot_observability::PerformanceRecorder::default();
    let transport = download_transport();

    download_encrypted_media_with_transport(
        upload.attachments[0].reference.clone(),
        MediaKey::EpochSecret(&secret),
        &endpoints,
        &allowed,
        &transport,
        Some(&telemetry),
    )
    .await
    .expect("fixture download should succeed");

    let snapshot = telemetry.snapshot();
    for phase in [
        snapshot.media_download_host_setup,
        snapshot.media_download_response_headers,
        snapshot.media_download_first_byte,
        snapshot.media_download_body_transfer,
        snapshot.media_download_ciphertext_verify,
        snapshot.media_download_decrypt,
        snapshot.media_download_plaintext_verify,
    ] {
        assert_eq!(phase.attempts, 1);
        assert_eq!(phase.successes, 1);
        assert_eq!(phase.failures, 0);
    }
    assert_eq!(snapshot.media_download_locator_failover.attempts, 0);
}

/// A device that imported a message holds the file's key, not its epoch's
/// secret (mdk#2628 4.2a): that key alone opens the download, and a wrong one
/// fails it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_imported_file_key_opens_the_download_without_the_epoch_secret() {
    let (server, received) = spawn_blob_server_with_downloads(2);
    let endpoints = [blossom_endpoint(server)];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let secret = media_secret();
    let upload = upload_v2(media_upload_request(None), 42, &endpoints, &allowed)
        .await
        .expect("fixture upload should succeed");
    let reference = upload.attachments[0].reference.clone();
    let file_key = media_file_key_for_reference(&secret, &reference).unwrap();
    let transport = BlossomHttpTransport::new(true);

    let downloaded = download_encrypted_media_with_transport(
        reference.clone(),
        MediaKey::File(&file_key),
        &endpoints,
        &allowed,
        &transport,
        None,
    )
    .await
    .expect("the file key opens the download");
    assert_eq!(
        downloaded.plaintext,
        media_upload_request(None).attachments[0].plaintext
    );

    let wrong = [0x77; 32];
    let error = download_encrypted_media_with_transport(
        reference,
        MediaKey::File(&wrong),
        &endpoints,
        &allowed,
        &transport,
        None,
    )
    .await
    .expect_err("a wrong file key fails the download");
    assert!(
        matches!(error, AppError::MediaDownloadFailed(reason) if reason == "media decryption failed")
    );
    assert_eq!(
        received.recv_timeout(Duration::from_secs(5)).unwrap().1,
        upload.attachments[0].reference.ciphertext_sha256
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_media_v2_upload_emits_v2_and_fresh_nonces() {
    let server = spawn_http_responses(vec![http_json_response("{}"), http_json_response("{}")]);
    let endpoints = [blossom_endpoint(server)];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let mut request = media_upload_request(None);
    request.attachments[0].file_name = " Diagram.PNG ".to_owned();
    request.attachments[0].media_type = " IMAGE/JPG ; charset=utf-8".to_owned();

    let first = upload_v2(request.clone(), 42, &endpoints, &allowed)
        .await
        .unwrap();
    let second = upload_v2(request, 42, &endpoints, &allowed).await.unwrap();
    let first = &first.attachments[0].reference;
    let second = &second.attachments[0].reference;
    assert_eq!(first.version, ENCRYPTED_MEDIA_FORMAT_V2);
    assert_eq!(first.media_type, "image/jpeg");
    assert_eq!(first.file_name, " Diagram.PNG ");
    assert_ne!(first.nonce_hex, second.nonce_hex);
    assert_ne!(first.ciphertext_sha256, second.ciphertext_sha256);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blossom_upload_rejects_oversized_descriptor_before_buffering() {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        MAX_BLOSSOM_DESCRIPTOR_BYTES + 1
    );
    let server = spawn_http_response(response.into_bytes());
    let encrypted = b"encrypted bytes";
    let encrypted_hash = hex::encode(Sha256::digest(encrypted));

    let error = upload_blossom_blob(
        &server,
        bytes::Bytes::from_static(encrypted),
        &encrypted_hash,
        &signing_keys(),
        &BlossomHttpTransport::new(true),
    )
    .await
    .unwrap_err();

    assert_eq!(
        error.to_string(),
        "blob store request failed: upload descriptor exceeds size limit"
    );
}

#[derive(Debug)]
struct CountingNostrSigner {
    calls: Arc<AtomicUsize>,
}

pub(super) type SignerReply<'a, T> =
    transport_nostr_peeler::SignerFuture<'a, Result<T, transport_nostr_peeler::MarmotSignerError>>;

impl transport_nostr_peeler::MarmotNostrSigner for CountingNostrSigner {
    fn get_public_key(&self) -> SignerReply<'_, nostr::prelude::PublicKey> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err("signer must not be invoked for unsafe URLs".into()) })
    }

    fn sign_event(
        &self,
        _unsigned: nostr::prelude::UnsignedEvent,
    ) -> SignerReply<'_, nostr::prelude::Event> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err("signer must not be invoked for unsafe URLs".into()) })
    }

    fn nip04_encrypt<'a>(
        &'a self,
        _public_key: &'a nostr::prelude::PublicKey,
        _content: &'a str,
    ) -> SignerReply<'a, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err("unused".into()) })
    }

    fn nip04_decrypt<'a>(
        &'a self,
        _public_key: &'a nostr::prelude::PublicKey,
        _payload: &'a str,
    ) -> SignerReply<'a, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err("unused".into()) })
    }

    fn nip44_encrypt<'a>(
        &'a self,
        _public_key: &'a nostr::prelude::PublicKey,
        _content: &'a str,
    ) -> SignerReply<'a, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err("unused".into()) })
    }

    fn nip44_decrypt<'a>(
        &'a self,
        _public_key: &'a nostr::prelude::PublicKey,
        _payload: &'a str,
    ) -> SignerReply<'a, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err("unused".into()) })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blossom_upload_and_delete_reject_unsafe_urls_without_invoking_signer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = CountingNostrSigner {
        calls: calls.clone(),
    };
    let body = bytes::Bytes::from_static(b"encrypted bytes");
    let hash = hex::encode(Sha256::digest(&body));

    let assert_unsafe = async |server: &str, transport: &BlossomHttpTransport| {
        let upload_err = upload_blossom_blob(server, body.clone(), &hash, &signer, transport)
            .await
            .unwrap_err();
        assert!(
            matches!(upload_err, AppError::UnsafeMediaFetch(_)),
            "upload to {server} must fail with UnsafeMediaFetch, got {upload_err:?}"
        );
        let delete_err = delete_blossom_blob(server, &hash, &signer, transport)
            .await
            .unwrap_err();
        assert!(
            matches!(delete_err, AppError::UnsafeMediaFetch(_)),
            "delete on {server} must fail with UnsafeMediaFetch, got {delete_err:?}"
        );
    };
    let literal_transport = BlossomHttpTransport::new(false);
    for server in [
        "http://127.0.0.1:8080",
        "https://10.0.0.1",
        "https://user:pass@blossom.example",
    ] {
        assert_unsafe(server, &literal_transport).await;
    }

    let private_resolver: DnsResolver = Arc::new(|_host, port| {
        Box::pin(async move { Ok(vec![std::net::SocketAddr::from(([10, 0, 0, 1], port))]) })
    });
    let dns_transport = BlossomHttpTransport::for_test_with_resolver(
        false,
        Duration::from_secs(60),
        Duration::from_secs(5),
        private_resolver,
    );
    assert_unsafe("https://private.example", &dns_transport).await;

    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "unsafe Blossom endpoints must never invoke the signer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_image_upload_rejects_non_raster_and_oversized_inputs_before_network() {
    let signer = signing_keys();
    let svg = upload_profile_image(
        b"<svg/>",
        "image/svg+xml",
        "https://blossom.example",
        &signer,
    )
    .await
    .unwrap_err();
    assert_eq!(
        svg.to_string(),
        "blob store request failed: profile image must be JPEG, PNG, WebP, or GIF"
    );

    let oversized = vec![0_u8; MAX_PROFILE_IMAGE_BYTES + 1];
    let error = upload_profile_image(&oversized, "image/png", "https://blossom.example", &signer)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "blob store request failed: profile image exceeds 10 MiB limit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_image_upload_rejects_empty_inputs_before_network() {
    let error = upload_profile_image(
        &[],
        "image/jpeg",
        "https://blossom.example",
        &signing_keys(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "blob store request failed: profile image cannot be empty"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_image_upload_rejects_mismatched_raster_bytes_before_network() {
    let error = upload_profile_image(
        b"<svg/>",
        "image/png",
        "https://blossom.example",
        &signing_keys(),
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "blob store request failed: profile image bytes do not match the declared media type"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_image_upload_uses_media_extension_and_accepts_test_loopback_policy() {
    let png = test_png_bytes();
    let server = spawn_http_response(http_json_response("{}"));
    let url = upload_profile_image_with_policy(
        &png,
        " IMAGE/PNG ; charset=binary",
        &server,
        &signing_keys(),
        true,
    )
    .await
    .expect("profile upload should accept the explicit test loopback policy");

    assert!(url.ends_with(".png"), "unexpected profile image URL: {url}");
    assert!(!url.ends_with(".bin"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_image_upload_rejects_cross_site_descriptor_url() {
    let png = test_png_bytes();
    let hash = hex::encode(Sha256::digest(&png));
    let descriptor = serde_json::json!({
        "url": format!("https://attacker.example/{hash}.png"),
        "sha256": hash,
    });
    let server = spawn_http_response(http_json_response(&descriptor.to_string()));
    let error = upload_profile_image_with_policy(&png, "image/png", &server, &signing_keys(), true)
        .await
        .unwrap_err();

    assert!(
        error.to_string().contains("unsafe upload descriptor host"),
        "unexpected error: {error}"
    );
}

fn test_png_bytes() -> Vec<u8> {
    include_bytes!("../../tests/fixtures/images/1x1.png").to_vec()
}

pub(crate) fn test_jpeg_with_exif_secret(orientation: u8, secret: &[u8]) -> Vec<u8> {
    let base = include_bytes!("../../tests/fixtures/images/2x1.jpg");
    let mut out = vec![0xFF, 0xD8];
    // Big-endian TIFF IFD0 with Orientation + trailing secret ASCII tag payload.
    let mut exif = b"Exif\0\0MM\0*\0\0\0\x08\0\x02".to_vec();
    exif.extend_from_slice(&[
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
    ]);
    exif.extend_from_slice(&[0x01, 0x0F, 0x00, 0x02]);
    exif.extend_from_slice(&(secret.len() as u32).to_be_bytes());
    exif.extend_from_slice(&38_u32.to_be_bytes());
    exif.extend_from_slice(&0_u32.to_be_bytes());
    exif.extend_from_slice(secret);
    out.extend_from_slice(&[0xFF, 0xE1]);
    out.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(&exif);
    let com = b"SecretJpegComment";
    out.extend_from_slice(&[0xFF, 0xFE]);
    out.extend_from_slice(&((com.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(com);
    out.extend_from_slice(&base[2..]);
    out.extend_from_slice(b"TrailingMotionSecret");
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_image_upload_strips_exif_metadata_and_rejects_malformed_containers() {
    use tokio::io::AsyncWriteExt;

    // Truncated PNG must be rejected before any network call.
    let err = upload_profile_image(
        b"\x89PNG\r\n\x1a\n",
        "image/png",
        "https://blossom.example",
        &signing_keys(),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("profile image is invalid"),
        "unexpected error: {err}"
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let capture = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut reader = tokio::io::BufReader::new(&mut stream);
        let headers = read_headers(&mut reader).await;
        let body = read_upload_body(&mut reader, &headers).await;
        stream.write_all(&http_json_response("{}")).await.unwrap();
        body
    });

    let jpeg = test_jpeg_with_exif_secret(6, b"GPS:37.7749,-122.4194;ProfileCam\0");
    let url = upload_profile_image_with_policy(&jpeg, "image/jpeg", &server, &signing_keys(), true)
        .await
        .expect("EXIF-bearing profile JPEG should upload after stripping");
    let uploaded = capture.await.unwrap();

    for secret in [
        b"GPS:37.7749" as &[u8],
        b"ProfileCam",
        b"SecretJpegComment",
        b"TrailingMotionSecret",
    ] {
        assert!(!uploaded.windows(secret.len()).any(|w| w == secret));
    }
    assert!(url.contains(&hex::encode(Sha256::digest(&uploaded))));
    let canonical_orient6 =
        b"\xFF\xE1\x00\x22Exif\0\0MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\x06\0\0\0\0\0\0";
    assert!(
        uploaded
            .windows(canonical_orient6.len())
            .any(|w| w == canonical_orient6),
        "sanitized profile JPEG must retain canonical Orientation=6 APP1"
    );
    let inspected = crate::image_inspect::inspect_image(&uploaded).unwrap();
    assert_eq!(inspected.mime, "image/jpeg");
    assert_eq!((inspected.width, inspected.height), (2, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_strips_exif_from_images_and_rejects_malformed_images() {
    use tokio::io::AsyncWriteExt;

    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let secret = media_secret();

    // Malformed JPEG fails closed before any network call.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    probe.set_nonblocking(true).unwrap();
    let bad_request = MediaUploadRequest {
        attachments: vec![MediaUploadAttachmentRequest {
            file_name: "broken.jpg".into(),
            media_type: "image/jpeg".into(),
            plaintext: b"\xFF\xD8\xFF\xE1\x00\x10short".to_vec(),
            dim: None,
            thumbhash: None,
        }],
        caption: None,
        send: false,
        blossom_server: Some(format!("http://{}", probe.local_addr().unwrap())),
        message_tags: Vec::new(),
    };
    let malformed = upload_v2(bad_request, 7, &[], &allowed).await;
    assert!(
        matches!(malformed, Err(AppError::InvalidEncryptedMedia(reason)) if reason == "invalid JPEG segment length")
    );
    assert_eq!(
        probe.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    // Upload one EXIF-bearing JPEG (even declared as application/octet-stream)
    // and one plain non-raster payload, then download and verify both.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_url = format!("http://{}", listener.local_addr().unwrap());
    let server_base = server_url.clone();
    let server = tokio::spawn(async move {
        let mut blobs = std::collections::HashMap::new();
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut reader = tokio::io::BufReader::new(&mut stream);
            let headers = read_headers(&mut reader).await;
            let first_line = headers.lines().next().unwrap_or_default();
            if first_line.starts_with("PUT ") {
                let body = read_upload_body(&mut reader, &headers).await;
                let hash = hex::encode(Sha256::digest(&body));
                blobs.insert(hash.clone(), body);
                let desc = serde_json::json!({
                    "url": format!("{server_base}/{hash}.bin"),
                    "sha256": hash,
                })
                .to_string();
                stream.write_all(&http_json_response(&desc)).await.unwrap();
            } else if first_line.starts_with("GET ") {
                let path = first_line.split_whitespace().nth(1).unwrap_or_default();
                let hash = path
                    .trim_start_matches('/')
                    .strip_suffix(".bin")
                    .unwrap_or_default();
                let body = blobs.get(hash).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
                stream.write_all(body).await.unwrap();
            }
        }
    });

    let jpeg = test_jpeg_with_exif_secret(1, b"GPS:48.8566,2.3522;ChatCam\0");
    let raw_doc = b"%PDF-1.7\nhello world".to_vec();
    let upload = upload_v2(
        MediaUploadRequest {
            attachments: vec![
                MediaUploadAttachmentRequest {
                    file_name: "photo.jpg".into(),
                    media_type: "application/octet-stream".into(),
                    plaintext: jpeg.clone(),
                    dim: Some("4x3".into()),
                    thumbhash: None,
                },
                MediaUploadAttachmentRequest {
                    file_name: "doc.pdf".into(),
                    media_type: "application/pdf".into(),
                    plaintext: raw_doc.clone(),
                    dim: None,
                    thumbhash: None,
                },
            ],
            caption: None,
            send: false,
            blossom_server: Some(server_url),
            message_tags: Vec::new(),
        },
        7,
        &[],
        &allowed,
    )
    .await
    .unwrap();

    let downloaded_jpeg = download_encrypted_media(
        upload.attachments[0].reference.clone(),
        &secret,
        &[],
        &allowed,
        true,
    )
    .await
    .unwrap();
    for secret_bytes in [
        b"GPS:48.8566" as &[u8],
        b"ChatCam",
        b"SecretJpegComment",
        b"TrailingMotionSecret",
        b"Exif\0\0",
    ] {
        assert!(
            !downloaded_jpeg
                .plaintext
                .windows(secret_bytes.len())
                .any(|w| w == secret_bytes)
        );
    }
    assert_eq!(
        upload.attachments[0].reference.plaintext_sha256,
        hex::encode(Sha256::digest(&downloaded_jpeg.plaintext))
    );
    let inspected = crate::image_inspect::inspect_image(&downloaded_jpeg.plaintext).unwrap();
    assert_eq!(inspected.mime, "image/jpeg");
    assert_eq!((inspected.width, inspected.height), (2, 1));

    let downloaded_doc = download_encrypted_media(
        upload.attachments[1].reference.clone(),
        &secret,
        &[],
        &allowed,
        true,
    )
    .await
    .unwrap();
    assert_eq!(downloaded_doc.plaintext, raw_doc);
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_reports_all_blossom_endpoint_failures() {
    let first = spawn_http_response(http_status_response(500, "Internal Server Error"));
    let second = spawn_http_response(http_status_response(502, "Bad Gateway"));
    let endpoints = [
        blossom_endpoint(first.clone()),
        blossom_endpoint(second.clone()),
    ];

    let err = upload_v1(&BlossomHttpTransport::new(true), &endpoints, None, &[])
        .await
        .expect_err("all failing endpoints should aggregate their failures");

    let AppError::BlobStore(message) = err else {
        panic!("expected aggregated BlobStore error");
    };
    assert!(
        message.contains("upload failed for all Blossom servers"),
        "unexpected error: {message}"
    );
    assert!(message.contains("server 1: upload returned HTTP 500"));
    assert!(message.contains("server 2: upload returned HTTP 502"));
    assert!(
        !message.contains(&first) && !message.contains(&second),
        "aggregated error must not embed Blossom server URLs: {message}"
    );
}

async fn upload_rejection(
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> String {
    let server = spawn_http_response(http_error_response(status, reason, headers, body));
    upload_v1(
        &BlossomHttpTransport::new(true),
        &[blossom_endpoint(server)],
        None,
        &[],
    )
    .await
    .expect_err("the server rejection should fail the upload")
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_preserves_privacy_safe_blossom_rejection_reason() {
    let message = upload_rejection(
        415,
        "Unsupported Media Type",
        &[],
        "upload rejected: unsupported media type application/octet-stream",
    )
    .await;

    assert_eq!(
        message,
        "blob store request failed: upload failed for all Blossom servers: server 1: upload returned HTTP 415: upload rejected: unsupported media type application/octet-stream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_drops_sensitive_blossom_rejection_reason() {
    let secret_value = "11".repeat(32);
    let message = upload_rejection(
        403,
        "Forbidden",
        &[(
            "X-Reason",
            &format!("blob https://media.example/{secret_value} is forbidden"),
        )],
        "",
    )
    .await;

    assert!(message.contains("upload returned HTTP 403"));
    assert!(!message.contains("media.example"));
    assert!(!message.contains(&secret_value));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_drops_punctuated_hash_rejection_reason() {
    let secret_value = "11".repeat(32);
    let message = upload_rejection(
        409,
        "Conflict",
        &[(
            "X-Reason",
            &format!("duplicate-blob-{secret_value}-already-exists"),
        )],
        "",
    )
    .await;

    assert!(message.contains("upload returned HTTP 409"));
    assert!(!message.contains(&secret_value));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_drops_uuid_rejection_reason() {
    let message = upload_rejection(
        403,
        "Forbidden",
        &[(
            "X-Reason",
            "upload id 123e4567-e89b-12d3-a456-426614174000 already used",
        )],
        "",
    )
    .await;

    assert!(message.contains("upload returned HTTP 403"));
    assert!(!message.contains("123e4567"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_drops_non_http_url_scheme_rejection_reason() {
    let message = upload_rejection(
        403,
        "Forbidden",
        &[("X-Reason", "denied, use relay wss://relay.example instead")],
        "",
    )
    .await;

    assert!(message.contains("upload returned HTTP 403"));
    assert!(!message.contains("relay.example"));
}

#[test]
fn white_noise_blossom_endpoints_are_ciphertext_compatible() {
    let deployment = crate::MarmotDeployment::white_noise();
    assert_eq!(
        deployment.group_image_endpoint.as_deref(),
        deployment
            .new_group_media_endpoints
            .first()
            .map(String::as_str),
        "the group-image server is the first new-group media server"
    );
    // primal's server is media-only: it refuses opaque ciphertext.
    assert!(
        !deployment
            .new_group_media_endpoints
            .iter()
            .any(|endpoint| endpoint == "https://blossom.primal.net")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_blossom_server_override_skips_default_endpoint_failover() {
    let override_server = spawn_http_response(http_status_response(500, "Internal Server Error"));
    let default_server = spawn_http_response(http_json_response("{}"));
    let endpoints = [blossom_endpoint(default_server.clone())];

    let err = upload_v1(
        &BlossomHttpTransport::new(true),
        &endpoints,
        Some(override_server.clone()),
        &[],
    )
    .await
    .expect_err("explicit override must remain a single-server bypass");

    let AppError::BlobStore(message) = err else {
        panic!("expected single override BlobStore error");
    };
    assert!(message.contains("server 1: upload returned HTTP 500"));
    assert!(
        !message.contains("server 2") && !message.contains(&default_server),
        "override failure should not include default endpoint fallback: {message}"
    );
}

#[test]
fn imeta_parser_rejects_legacy_version_even_when_later_current_version_present() {
    let mut tag = valid_imeta_tag();
    tag.insert(1, "v legacy-media-v0".to_owned());

    assert!(media_attachment_from_imeta_tag(&tag, None, false).is_err());
    assert!(!media_imeta_tags_are_valid(&[tag], false));
}

#[test]
fn imeta_parser_rejects_duplicate_current_version_fields() {
    let mut tag = valid_imeta_tag();
    tag.insert(1, "v encrypted-media-v1".to_owned());

    assert!(media_attachment_from_imeta_tag(&tag, None, false).is_err());
    assert!(!media_imeta_tags_are_valid(&[tag], false));
}

#[test]
fn out_of_policy_locator_kind_is_kept_not_dropped_on_ingest() {
    // PR #328 review Finding 2 (the reviewer's "delayed old media message
    // rejected after a policy update" regression): ingest is purely
    // structural, so a structurally well-formed locator whose kind is NOT in
    // the group's current `allowed_locator_kinds` MUST NOT invalidate the
    // reference or drop the containing kind-9 message. Media is authenticated
    // by its hashes + AEAD independent of the locator, so an out-of-policy
    // locator cannot forge content; it only becomes unfetchable at download
    // time. (The ingest parser no longer takes a policy at all.)
    let mut tag = valid_imeta_tag();
    // A non-blossom locator that is not in any default policy. It is
    // structurally well-formed (parseable URL), so ingest keeps it.
    tag.insert(2, "locator ipfs-v1 ipfs://bafybeigdyrexample".to_owned());

    let reference = media_attachment_from_imeta_tag(&tag, None, false)
        .expect("an out-of-policy but well-formed locator must not drop the message");
    assert_eq!(reference.locators.len(), 2);
    assert!(media_imeta_tags_are_valid(&[tag], false));
}

#[test]
fn structurally_malformed_reference_is_rejected_on_ingest() {
    // PR #328 review Finding 2: structural malformation (here a non-hex
    // ciphertext hash) still invalidates the reference and drops the message,
    // exactly as before. The "never drop" rule applies only to locator-kind
    // policy, never to structural integrity.
    let mut tag = valid_imeta_tag();
    // Replace the valid `ciphertext_sha256` with a non-hex value.
    let bad = tag
        .iter_mut()
        .find(|field| field.starts_with("ciphertext_sha256 "))
        .expect("fixture has a ciphertext_sha256 field");
    *bad = "ciphertext_sha256 not-a-valid-hash".to_owned();

    assert!(media_attachment_from_imeta_tag(&tag, None, false).is_err());
    assert!(!media_imeta_tags_are_valid(&[tag], false));
}

#[track_caller]
fn assert_invalid_locator(locator: String, reason: &str) {
    let tag = tag_with_locator(locator);
    let err = media_attachment_from_imeta_tag(&tag, None, false).unwrap_err();
    assert!(err.to_string().contains(reason), "{err}");
    assert!(!media_imeta_tags_are_valid(&[tag], false));
}

#[test]
fn imeta_parser_rejects_non_https_media_locator() {
    assert_invalid_locator(
        format!("http://media.example/{}.bin", valid_hash()),
        "scheme must be https",
    );
}

#[test]
fn locator_with_unparseable_url_is_rejected_on_ingest() {
    // A locator value that does not parse as a URL is structural malformation
    // and MUST invalidate the reference even though the kind is `blossom-v1`.
    let mut tag = valid_imeta_tag();
    let locator = tag
        .iter_mut()
        .find(|field| field.starts_with("locator "))
        .expect("fixture has a locator field");
    *locator = "locator blossom-v1 not a url".to_owned();

    assert!(media_attachment_from_imeta_tag(&tag, None, false).is_err());
}

fn blossom_reference() -> MediaAttachmentReference {
    let mut reference = loopback_reference();
    reference.locators = vec![MediaLocator {
        kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
        // The blossom locator URL must carry the ciphertext hash (= the
        // reference's `ciphertext_sha256`, `11`*32) per the merged blossom
        // content-hash binding.
        value: format!("https://media.example/{}.bin", "11".repeat(32)),
    }];
    reference
}

#[test]
fn media_fetch_candidates_deduplicate_non_adjacent_fallback_urls() {
    let mut reference = blossom_reference();
    let duplicate_url = reference.locators[0].value.clone();
    let other_url = format!("https://other.example/{}.bin", reference.ciphertext_sha256);
    reference.locators.insert(
        0,
        MediaLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
            value: other_url.clone(),
        },
    );
    let fallback = [blossom_endpoint("https://media.example".into())];
    let candidates = encrypted_media_fetch_candidates_with_policy(&reference, &[], &fallback, true);

    assert_eq!(candidates, [duplicate_url, other_url]);
}

#[test]
fn encrypted_media_fetch_candidates_with_policy_enforces_trusted_servers_only_and_explicit_order() {
    let mut reference = blossom_reference();
    let sender_url = format!("https://sender.example/{}.bin", reference.ciphertext_sha256);
    reference.locators = vec![MediaLocator {
        kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
        value: sender_url.clone(),
    }];
    let trusted = [blossom_endpoint("https://trusted.example".into())];
    let group_fallback = [blossom_endpoint("https://group.example".into())];

    // Automatic under TrustedServersOnly (allow_untrusted_locators = false):
    // ONLY deployment-trusted endpoints by hash; zero group or sender locators.
    let auto_candidates =
        encrypted_media_fetch_candidates_with_policy(&reference, &trusted, &group_fallback, false);
    let trusted_url = format!(
        "https://trusted.example/{}.bin",
        reference.ciphertext_sha256
    );
    assert_eq!(auto_candidates, std::slice::from_ref(&trusted_url));

    // Explicit tap or AllowSenderLocators (allow_untrusted_locators = true):
    // trusted first, then group fallback, then sender imeta locator last.
    let explicit_candidates =
        encrypted_media_fetch_candidates_with_policy(&reference, &trusted, &group_fallback, true);
    assert_eq!(
        explicit_candidates,
        vec![
            trusted_url,
            format!("https://group.example/{}.bin", reference.ciphertext_sha256),
            sender_url,
        ]
    );
}

#[test]
fn resolve_default_upload_plan_preserves_group_order_prefers_shared_mirrors_and_validates_v2_bases()
{
    let ep = |kind: &str, url: &str| crate::AppBlobEndpoint {
        locator_kind: kind.to_owned(),
        base_url: url.to_owned(),
    };
    let max_len = cgka_traits::app_components::ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN;
    let prefix = "https://boundary.example/";
    // Base URL whose extensionless `/<64-char-hash>` is EXACTLY `max_len` (2,048 bytes),
    // while `/<64-char-hash>.bin` would be 2,052 bytes: accepted for upload, rejected for
    // receiver `.bin` auto-fetch usability.
    let exact_boundary_path = format!("{prefix}{}", "a".repeat(max_len - prefix.len() - 1 - 64));
    assert_eq!(exact_boundary_path.len() + 1 + 64, max_len);
    // Base URL whose `/<64-char-hash>.bin` is EXACTLY `max_len` (2,048 bytes): accepted
    // for both upload and receiver `.bin` auto-fetch.
    let exact_bin_boundary_path = format!(
        "{prefix}{}",
        "c".repeat(max_len - prefix.len() - 1 - 64 - 4)
    );
    assert_eq!(exact_bin_boundary_path.len() + 1 + 64 + 4, max_len);
    // One byte longer makes `/<64-char-hash>` 2,049 bytes: rejected for media upload.
    let over_boundary_path = format!("{exact_boundary_path}b");
    assert_eq!(over_boundary_path.len() + 1 + 64, max_len + 1);
    // Base URL of ~2,000 bytes: `/<64-char-hash>` is 2,065 bytes (> 2,048 media limit,
    // <= 2,176 ratchet-tree limit): rejected for media, accepted for ratchet-tree uploads.
    let ratchet_tree_long_base = format!("{prefix}{}", "r".repeat(2000 - prefix.len()));
    assert_eq!(ratchet_tree_long_base.len(), 2000);
    assert!(ratchet_tree_long_base.len() + 1 + 64 > max_len);
    assert!(
        ratchet_tree_long_base.len() + 1 + 64 <= cgka_traits::RATCHET_TREE_MAX_LOCATOR_VALUE_LEN
    );

    // 1. Deployment endpoints with query, fragment, credentials, private/HTTPS-loopback IPs,
    //    or overlong paths are rejected BEFORE `blossom_endpoint` strips query/fragment.
    let trusted = vec![
        ep(
            BLOSSOM_LOCATOR_KIND_V1,
            "https://media.example/store?tenant=blue",
        ),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://media.example/store#frag"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://user:pass@media.example"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://192.168.1.1"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://127.0.0.1"),
        ep(BLOSSOM_LOCATOR_KIND_V1, &over_boundary_path),
        ep(BLOSSOM_LOCATOR_KIND_V1, &exact_boundary_path),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://blossom.divine.video"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://blossom.ditto.pub/"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "http://127.0.0.1:8080"),
        ep("ipfs-v1", "https://ignored-non-blossom.example"),
    ];
    // Partial overlap: deployment lists [exact_boundary (2048 extless / 2052 .bin), divine, ditto],
    // group signs [Media, media, ditto, exact_boundary].
    // `exact_boundary_path` is excluded from `mirror_trusted` because receivers cannot `.bin`-fetch it.
    let group = vec![
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://group.example/Media"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://group.example/Media/"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://group.example/media"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://BLOSSOM.DITTO.PUB:443"),
        ep(BLOSSOM_LOCATOR_KIND_V1, &exact_boundary_path),
        ep(BLOSSOM_LOCATOR_KIND_V1, &over_boundary_path),
        ep(BLOSSOM_LOCATOR_KIND_V1, "http://127.0.0.1:9090"),
        ep("ipfs-v1", "https://ipfs.example"),
    ];

    // Production mode (allow_loopback_http = false):
    // - `primary`: preserves exact group policy order (`Media`, `media`, `ditto`,
    //   `exact_boundary_path`), followed by remaining deployment fallback (`divine`).
    // - `mirror_trusted`: prefers shared deployment server (`ditto`) FIRST, then
    //   remaining deployment server (`divine`); invalid entries dropped.
    let prod = resolve_default_upload_plan(&trusted, &group, false);
    assert_eq!(
        prod.primary
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec![
            "https://group.example/Media",
            "https://group.example/media",
            "https://BLOSSOM.DITTO.PUB:443",
            exact_boundary_path.as_str(),
            "https://blossom.divine.video",
        ]
    );
    assert_eq!(
        prod.mirror_trusted
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec!["https://blossom.ditto.pub/", "https://blossom.divine.video"]
    );

    // Partial overlap `[b1, a2]` with deployment `[a1, a2]`:
    // primary preserves `[b1, a2, a1]` (so B receivers still auto-fetch from `b1`),
    // while `mirror_trusted` puts shared `a2` ahead of `a1`.
    let a_b = vec![
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://a.example"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://b.example"),
    ];
    let partial_overlap = vec![
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://custom-b1.example"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://b.example/"),
    ];
    let overlap_plan = resolve_default_upload_plan(&a_b, &partial_overlap, false);
    assert_eq!(
        overlap_plan
            .primary
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec![
            "https://custom-b1.example",
            "https://b.example/",
            "https://a.example",
        ]
    );
    assert_eq!(
        overlap_plan
            .mirror_trusted
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec!["https://b.example", "https://a.example"]
    );

    // Narrow intersection case: deployment lists [A, B] and group signs [B] ->
    // primary tries B first (already trusted -> zero double-upload), with A only as fallback.
    let only_b = vec![ep(BLOSSOM_LOCATOR_KIND_V1, "https://b.example/")];
    let shared_b = resolve_default_upload_plan(&a_b, &only_b, false);
    assert_eq!(
        shared_b
            .primary
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec!["https://b.example/", "https://a.example"]
    );

    // Disjoint deployments: group endpoints come FIRST (preserving admin choice and
    // cross-deployment auto-fetch), deployment endpoints follow as outage fallback and
    // as best-effort mirror targets.
    let disjoint_group = vec![
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://custom.example"),
        ep(BLOSSOM_LOCATOR_KIND_V1, "https://backup.example"),
    ];
    let disjoint = resolve_default_upload_plan(&a_b, &disjoint_group, false);
    assert_eq!(
        disjoint
            .primary
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec![
            "https://custom.example",
            "https://backup.example",
            "https://a.example",
            "https://b.example",
        ]
    );
    assert_eq!(
        disjoint
            .mirror_trusted
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec!["https://a.example", "https://b.example"]
    );

    // Dev/test loopback mode (allow_loopback_http = true): cleartext HTTP loopback is
    // admitted, while private IPs, HTTPS loopback, queries, and fragments stay rejected.
    let dev = resolve_default_upload_plan(&trusted, &group, true);
    assert_eq!(
        dev.mirror_trusted
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec![
            "https://blossom.ditto.pub/",
            "https://blossom.divine.video",
            "http://127.0.0.1:8080",
        ]
    );
    assert!(
        dev.primary
            .iter()
            .any(|e| e.base_url == "http://127.0.0.1:9090")
    );
    assert!(
        !dev.primary
            .iter()
            .any(|e| e.base_url.contains("?tenant=blue") || e.base_url.contains("#frag"))
    );

    // Neutral deployment (empty trusted endpoints): group endpoints only, no mirror targets.
    let neutral = resolve_default_upload_plan(&[], &disjoint_group, false);
    assert_eq!(
        neutral
            .primary
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec!["https://custom.example", "https://backup.example"]
    );
    assert!(neutral.mirror_trusted.is_empty());

    // Mirror candidate selection: winning on a trusted server (even with different
    // host case/port/slash) returns empty; winning on a non-trusted server skips
    // already-tried failed trusted servers.
    let mirror_list = vec![
        "https://a.example".to_owned(),
        "https://b.example/".to_owned(),
    ];
    let tried_none = std::collections::HashSet::new();
    assert!(
        mirror_candidates_for_winning_server(
            "https://B.EXAMPLE:443",
            &tried_none,
            &mirror_list,
            false
        )
        .is_empty()
    );
    let mut tried_b = std::collections::HashSet::new();
    tried_b.insert(
        blossom::canonical_deployment_blossom_upload_url("https://b.example/", false).unwrap(),
    );
    assert_eq!(
        mirror_candidates_for_winning_server(
            "https://custom.example",
            &tried_b,
            &mirror_list,
            false
        ),
        vec!["https://a.example".to_owned()]
    );

    // Ratchet-tree endpoint eligibility preserves the 2,176-byte tree locator bound
    // while media upload eligibility keeps the 2,048-byte media bound.
    assert!(!blossom_upload_endpoint_allowed(
        &ratchet_tree_long_base,
        false
    ));
    assert!(ratchet_tree_upload_endpoint_allowed(
        &ratchet_tree_long_base,
        false
    ));

    // Receiver `.bin` fetch usability & normalization:
    // - query/fragment bases are rejected
    // - a base where `/<hash>` is 2,048 bytes (`.bin` = 2,052) is rejected for `.bin` fetch
    // - a base where `/<hash>.bin` is exactly 2,048 bytes is accepted and normalized
    // - a mixed list drops invalid entries and normalizes host case/default port/trailing slash
    let invalid_deployment_config =
        crate::MarmotAppConfig::default().with_deployment(crate::MarmotDeployment {
            new_group_media_endpoints: vec![
                "https://media.example/store?tenant=blue".to_owned(),
                "https://media.example/store#frag".to_owned(),
                exact_boundary_path.clone(),
            ],
            ..crate::MarmotDeployment::neutral()
        });
    assert!(
        !crate::runtime::attachment_permission::deployment_has_usable_media_endpoint(
            &invalid_deployment_config
        )
    );
    let exact_bin_config =
        crate::MarmotAppConfig::default().with_deployment(crate::MarmotDeployment {
            new_group_media_endpoints: vec![exact_bin_boundary_path.clone()],
            ..crate::MarmotDeployment::neutral()
        });
    assert!(
        crate::runtime::attachment_permission::deployment_has_usable_media_endpoint(
            &exact_bin_config
        )
    );
    let normalized_fetch = usable_deployment_fetch_endpoints(
        &[
            "https://bad.example/store?tenant=blue".to_owned(),
            exact_boundary_path,
            "https://GOOD.EXAMPLE:443/".to_owned(),
            "https://good.example".to_owned(),
            exact_bin_boundary_path.clone(),
        ],
        false,
    );
    assert_eq!(
        normalized_fetch
            .iter()
            .map(|e| e.base_url.as_str())
            .collect::<Vec<_>>(),
        vec!["https://good.example/", exact_bin_boundary_path.as_str()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_fails_over_when_descriptor_url_fails_outbound_validation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_descriptor_server(bad_kind: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server_url = url.clone();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&req[..header_end]).to_string();
                let content_len: usize = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while req.len() < header_end + content_len {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                let body = &req[header_end..header_end + content_len];
                let hash = hex::encode(Sha256::digest(body));
                let descriptor_url = match bad_kind {
                    "fragment" => format!("{server_url}/{hash}#frag"),
                    "overlong" => format!(
                        "{server_url}/{}/{hash}",
                        "a".repeat(
                            cgka_traits::app_components::ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN
                        )
                    ),
                    "dot_segment_overlong" => {
                        format!("{server_url}/{}/{hash}", "a/../".repeat(500))
                    }
                    _ => format!("{server_url}/{hash}"),
                };
                let json = serde_json::json!({
                    "url": descriptor_url,
                    "sha256": hash,
                    "size": body.len(),
                })
                .to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                    json.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        url
    }

    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    for bad_kind in ["fragment", "overlong", "dot_segment_overlong"] {
        let bad_server = spawn_descriptor_server(bad_kind).await;
        let good_server = spawn_descriptor_server("valid").await;
        let endpoints = [
            blossom_endpoint(bad_server.clone()),
            blossom_endpoint(good_server.clone()),
        ];

        // V1 byte upload fails over past invalid same-host descriptor URL to server 2.
        let v1 = upload_v1(&BlossomHttpTransport::new(true), &endpoints, None, &allowed)
            .await
            .expect("V1 byte upload must fail over on invalid descriptor URL");
        assert!(
            v1.attachments[0].reference.locators[0]
                .value
                .starts_with(&format!("{good_server}/")),
            "V1 failover ({bad_kind}) must land on second server, got {}",
            v1.attachments[0].reference.locators[0].value
        );

        // V2 byte upload also fails over past invalid same-host descriptor URL to server 2.
        let v2 = upload_v2(media_upload_request(None), 42, &endpoints, &allowed)
            .await
            .expect("V2 byte upload must fail over on invalid descriptor URL");
        assert!(
            v2.attachments[0].reference.locators[0]
                .value
                .starts_with(&format!("{good_server}/")),
            "V2 failover ({bad_kind}) must land on second server, got {}",
            v2.attachments[0].reference.locators[0].value
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_encrypted_media_mirrors_exact_ciphertext_and_key_to_first_trusted_server() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_recording_blossom(
        status: u16,
    ) -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, nostr::prelude::PublicKey)>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server_url = url.clone();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break 0;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                if header_end == 0 {
                    continue;
                }
                let headers = String::from_utf8_lossy(&req[..header_end]).to_string();
                let content_len: usize = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while req.len() < header_end + content_len {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                let body = req[header_end..header_end + content_len].to_vec();
                let hash = hex::encode(Sha256::digest(&body));
                let author = blossom_upload_author(&headers, &server_url, &hash);
                let _ = tx.send((body, author));
                let resp_body = if status == 200 {
                    serde_json::json!({
                        "url": format!("{server_url}/{hash}"),
                        "sha256": hash,
                        "size": content_len,
                    })
                    .to_string()
                } else {
                    "unavailable".to_owned()
                };
                let resp = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (url, rx)
    }

    let (group_url, mut group_rx) = spawn_recording_blossom(200).await;
    let (failing_trusted_url, mut failing_trusted_rx) = spawn_recording_blossom(500).await;
    let (healthy_trusted_url, mut healthy_trusted_rx) = spawn_recording_blossom(200).await;
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let plan = resolve_default_upload_plan(
        &[
            blossom_endpoint(failing_trusted_url.clone()),
            blossom_endpoint(healthy_trusted_url.clone()),
        ],
        &[blossom_endpoint(group_url.clone())],
        true,
    );

    let result = upload_and_mirror(
        media_upload_request(None),
        42,
        &media_secret(),
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &plan.primary,
            mirror_trusted_endpoints: &plan.mirror_trusted,
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &BlossomHttpTransport::new(true),
    )
    .await
    .expect("primary group upload + mirror failover must succeed");

    // Primary locator stays on the group's endpoint.
    assert!(
        result.attachments[0].reference.locators[0]
            .value
            .starts_with(&format!("{group_url}/"))
    );
    // Primary, failed mirror #1, and succeeded mirror #2 all received the EXACT same
    // ciphertext bytes and EXACT same ephemeral upload pubkey.
    let primary_put = group_rx
        .try_recv()
        .expect("primary group upload must have completed before return");
    let mirror_fail_put = failing_trusted_rx
        .try_recv()
        .expect("first mirror server must have been attempted before return");
    let mirror_ok_put = healthy_trusted_rx
        .try_recv()
        .expect("second mirror server must have received mirrored blob before return");
    assert_eq!(mirror_fail_put, primary_put);
    assert_eq!(mirror_ok_put, primary_put);
    assert_eq!(
        hex::encode(Sha256::digest(&primary_put.0)),
        result.attachments[0].reference.ciphertext_sha256
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_mirror_server_is_bounded_and_skipped_for_remaining_attachments_in_batch() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_ok_blossom() -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server_url = url.clone();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break 0;
                    }
                    req.extend_from_slice(&buf[..n]);
                    if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                if header_end == 0 {
                    continue;
                }
                let headers = String::from_utf8_lossy(&req[..header_end]).to_string();
                let content_len: usize = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while req.len() < header_end + content_len {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                let body = req[header_end..header_end + content_len].to_vec();
                let hash = hex::encode(Sha256::digest(&body));
                let _ = tx.send(body);
                let resp_body = serde_json::json!({
                    "url": format!("{server_url}/{hash}"),
                    "sha256": hash,
                    "size": content_len,
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (url, rx, task)
    }

    async fn spawn_stalled_mirror() -> (
        String,
        Arc<AtomicUsize>,
        tokio::sync::oneshot::Receiver<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = Arc::clone(&hits);
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut seen_tx = Some(seen_tx);
            let mut held_streams = Vec::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                hits_task.fetch_add(1, Ordering::SeqCst);
                let _ = read_headers(&mut tokio::io::BufReader::new(&mut stream)).await;
                if let Some(tx) = seen_tx.take() {
                    let _ = tx.send(());
                }
                held_streams.push(stream);
            }
        });
        (url, hits, seen_rx, task)
    }

    let (group_url, mut group_rx, group_task) = spawn_ok_blossom().await;
    let (stalled_url, stalled_hits, stalled_seen, stalled_task) = spawn_stalled_mirror().await;
    let (healthy_url, mut healthy_rx, healthy_task) = spawn_ok_blossom().await;
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let plan = resolve_default_upload_plan(
        &[
            blossom_endpoint(stalled_url.clone()),
            blossom_endpoint(healthy_url.clone()),
        ],
        &[blossom_endpoint(group_url.clone())],
        true,
    );
    let request = MediaUploadRequest {
        message_tags: Vec::new(),
        attachments: vec![
            MediaUploadAttachmentRequest {
                file_name: "one.txt".to_owned(),
                media_type: "text/plain".to_owned(),
                plaintext: b"first attachment".to_vec(),
                dim: None,
                thumbhash: None,
            },
            MediaUploadAttachmentRequest {
                file_name: "two.txt".to_owned(),
                media_type: "text/plain".to_owned(),
                plaintext: b"second attachment".to_vec(),
                dim: None,
                thumbhash: None,
            },
        ],
        caption: None,
        send: false,
        blossom_server: None,
    };
    let secret = media_secret();
    let transport = BlossomHttpTransport::new(true);
    let started = tokio::time::Instant::now();
    let upload = upload_and_mirror(
        request,
        42,
        &secret,
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &plan.primary,
            mirror_trusted_endpoints: &plan.mirror_trusted,
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
    );
    tokio::pin!(upload);

    // Hold virtual time frozen while attachment #1 completes its primary PUT and
    // connects to the stalled mirror server.
    drive_with_manual_time(async {
        tokio::select! {
            biased;
            result = &mut upload => panic!("upload finished before stalled mirror was hit: {result:?}"),
            seen = stalled_seen => seen.expect("stalled mirror task exited before seeing request"),
        }
    })
    .await;
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(stalled_hits.load(Ordering::SeqCst), 1);

    // Advance virtual time just past the per-attempt mirror deadline (10 s + 1 s for a small
    // blob, well below the 30 s batch budget).
    tokio::time::advance(Duration::from_secs(12)).await;

    // Attachment #1 fails over to healthy mirror #2, and attachment #2 skips the
    // dead mirror completely so the rest of the batch finishes with zero further
    // virtual-time stalls.
    let result = drive_with_manual_time(upload)
        .await
        .expect("batch upload must succeed even when mirror #1 stalls");
    let elapsed = started.elapsed();

    group_task.abort();
    stalled_task.abort();
    healthy_task.abort();

    assert_eq!(result.attachments.len(), 2);
    assert!(
        elapsed <= blossom::BEST_EFFORT_MIRROR_BATCH_BUDGET,
        "batch mirror latency must stay within budget, got {elapsed:?}"
    );
    assert_eq!(
        elapsed,
        Duration::from_secs(12),
        "attachment #2 must not stall again on dead mirror"
    );
    assert_eq!(
        stalled_hits.load(Ordering::SeqCst),
        1,
        "stalled mirror server must be skipped for subsequent attachments in the same batch"
    );
    assert!(group_rx.try_recv().is_ok());
    assert!(group_rx.try_recv().is_ok());
    assert!(group_rx.try_recv().is_err());
    assert!(healthy_rx.try_recv().is_ok());
    assert!(healthy_rx.try_recv().is_ok());
    assert!(healthy_rx.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn stalled_mirrors_hit_fair_share_deadline_and_exhaust_30s_batch_budget() {
    use tokio::io::AsyncWriteExt;

    async fn spawn_primary(
        fail_first: bool,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server_url = url.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut reader = tokio::io::BufReader::new(&mut stream);
                let headers = read_headers(&mut reader).await;
                let body = read_upload_body(&mut reader, &headers).await;
                if count.fetch_add(1, Ordering::SeqCst) == 0 && fail_first {
                    stream
                        .write_all(&http_status_response(413, "Content Too Large"))
                        .await
                        .unwrap();
                    continue;
                }
                let hash = hex::encode(Sha256::digest(&body));
                let resp_body = serde_json::json!({
                    "url": format!("{server_url}/{hash}"),
                    "sha256": hash,
                    "size": body.len(),
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (url, hits, task)
    }

    async fn spawn_stalled_mirror() -> (
        String,
        Arc<AtomicUsize>,
        tokio::sync::oneshot::Receiver<tokio::net::TcpStream>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = Arc::clone(&hits);
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut seen_tx = Some(seen_tx);
            while let Ok((mut stream, _)) = listener.accept().await {
                hits_task.fetch_add(1, Ordering::SeqCst);
                let mut reader = tokio::io::BufReader::new(&mut stream);
                let headers = read_headers(&mut reader).await;
                read_upload_body(&mut reader, &headers).await;
                if let Some(tx) = seen_tx.take() {
                    tx.send(stream).unwrap();
                }
            }
        });
        (url, hits, seen_rx, task)
    }

    for finish_at in [14, 29, 30] {
        let (first_url, first_hits, first_task) = spawn_primary(true).await;
        let (shared_url, shared_hits, shared_task) = spawn_primary(true).await;
        let (group_url, group_hits, group_task) = spawn_primary(false).await;
        let (stalled_1_url, stalled_1_hits, stalled_1_seen, stalled_1_task) =
            spawn_stalled_mirror().await;
        let (stalled_2_url, stalled_2_hits, stalled_2_seen, stalled_2_task) =
            spawn_stalled_mirror().await;
        let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
        let plan = resolve_default_upload_plan(
            &[
                blossom_endpoint(shared_url.clone()),
                blossom_endpoint(stalled_1_url),
                blossom_endpoint(stalled_2_url),
            ],
            &[
                blossom_endpoint(first_url),
                blossom_endpoint(shared_url),
                blossom_endpoint(group_url),
            ],
            true,
        );
        // 2 MiB plaintext (+ 16-byte AEAD tag): `best_effort_mirror_attempt_timeout` is
        // 10s + 9s = 19s, so the 30s / 2 = 15s fair-share split is binding for mirror #1,
        // and mirror #2 gets the remaining 15s (exhausting the full 30s batch budget).
        let payload = vec![0x5a; 2 * 1024 * 1024];
        let mut budget = BatchMirrorBudget::new();
        assert_eq!(
            budget.attempt_deadline(payload.len() as u64 + 16, 2),
            Some(Duration::from_secs(15))
        );
        budget.consume(Duration::from_secs(15));
        assert_eq!(
            budget.attempt_deadline(payload.len() as u64 + 16, 1),
            Some(Duration::from_secs(15))
        );
        let request = MediaUploadRequest {
            message_tags: Vec::new(),
            attachments: vec![
                MediaUploadAttachmentRequest {
                    file_name: "large-a.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    plaintext: payload.clone(),
                    dim: None,
                    thumbhash: None,
                },
                MediaUploadAttachmentRequest {
                    file_name: "large-b.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    plaintext: payload,
                    dim: None,
                    thumbhash: None,
                },
            ],
            caption: None,
            send: false,
            blossom_server: None,
        };
        let secret = media_secret();
        let transport = BlossomHttpTransport::new(true);
        let started = tokio::time::Instant::now();
        let upload = upload_and_mirror(
            request,
            42,
            &secret,
            MediaOperationPolicy {
                version: EncryptedMediaVersion::V2,
                default_endpoints: &plan.primary,
                mirror_trusted_endpoints: &plan.mirror_trusted,
                allowed_locator_kinds: &allowed,
                allow_loopback_http: true,
            },
            &transport,
        );
        tokio::pin!(upload);

        let mut first = drive_with_manual_time(async {
        tokio::select! {
            biased;
            result = &mut upload => panic!("upload finished before mirror #1 was hit: {result:?}"),
            seen = stalled_1_seen => seen.expect("stalled mirror #1 exited early"),
        }
    })
    .await;
        assert_eq!(started.elapsed(), Duration::ZERO);

        for step in [10, 4] {
            tokio::time::advance(Duration::from_secs(step)).await;
            assert!(futures::poll!(&mut upload).is_pending());
            assert_eq!(stalled_2_hits.load(Ordering::SeqCst), 0);
        }
        let result = if finish_at == 14 {
        first.write_all(&http_json_response("{}")).await.unwrap();
        drive_with_manual_time(async {
            tokio::select! {
                result = &mut upload => result,
                _ = stalled_2_seen => panic!("first mirror timed out before its 15 s share"),
            }
        }).await
    } else {
        tokio::time::advance(Duration::from_secs(1)).await;
        let mut second = drive_with_manual_time(async {
            tokio::select! {
                biased;
                result = &mut upload => panic!("upload finished before mirror #2 was hit: {result:?}"),
                seen = stalled_2_seen => seen.expect("stalled mirror #2 exited early"),
            }
        }).await;
        assert_eq!(started.elapsed(), Duration::from_secs(15));
        tokio::time::advance(Duration::from_secs(14)).await;
        assert!(futures::poll!(&mut upload).is_pending());
        assert_eq!(
            first_hits.load(Ordering::SeqCst),
            2,
            "every attachment is uploaded before the first is mirrored"
        );
        if finish_at == 29 {
            second.write_all(&http_status_response(413, "Content Too Large")).await.unwrap();
        } else {
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        drive_with_manual_time(upload).await
    }.expect("both primary uploads must succeed");
        let elapsed = started.elapsed();

        first_task.abort();
        shared_task.abort();
        group_task.abort();
        assert_eq!(first_hits.load(Ordering::SeqCst), 2);
        assert_eq!(group_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            shared_hits.load(Ordering::SeqCst),
            if finish_at == 30 { 1 } else { 2 },
            "attachment two should mirror to the previously rejected primary only with budget left at {finish_at}s"
        );
        stalled_1_task.abort();
        stalled_2_task.abort();

        assert_eq!(result.attachments.len(), 2);
        assert_eq!(elapsed, Duration::from_secs(finish_at));
        if finish_at == 30 {
            assert_eq!(elapsed, blossom::BEST_EFFORT_MIRROR_BATCH_BUDGET);
        }
        assert_eq!(stalled_1_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            stalled_2_hits.load(Ordering::SeqCst),
            usize::from(finish_at != 14)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_ratchet_tree_blob_allows_2176_byte_locator_above_2048_media_limit() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    // Construct a base URL of length 2,042 so BOTH:
    // - `<base>/upload` is 2,049 bytes (> 2,048 media transport limit, <= 2,176 tree limit)
    // - `<base>/<64-hex>` is 2,107 bytes (> 2,048 media limit, <= 2,176 tree limit)
    let prefix = format!("{origin}/");
    let server_root = format!("{prefix}{}", "t".repeat(2042 - prefix.len()));
    assert_eq!(server_root.len(), 2042);
    assert!(
        server_root.len() + "/upload".len()
            > cgka_traits::app_components::ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN
    );
    assert!(ratchet_tree_upload_endpoint_allowed(&server_root, true));
    assert!(!blossom_upload_endpoint_allowed(&server_root, true));

    let server_root_task = server_root.clone();
    let server = tokio::spawn(async move {
        let mut stored_len = 0usize;
        let mut descriptor_len = 2176;
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break 0;
                }
                req.extend_from_slice(&buf[..n]);
                if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            if header_end == 0 {
                continue;
            }
            let headers = String::from_utf8_lossy(&req[..header_end]).to_string();
            let first_line = headers.lines().next().unwrap_or_default();
            let content_len: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while req.len() < header_end + content_len {
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            if first_line.starts_with("PUT ") {
                let body = &req[header_end..header_end + content_len];
                stored_len = body.len();
                let hash = hex::encode(Sha256::digest(body));
                let padding = "x".repeat(descriptor_len - server_root_task.len() - hash.len() - 2);
                let url = format!("{server_root_task}/{padding}/{hash}");
                assert_eq!(url.len(), descriptor_len);
                descriptor_len += 1;
                let json = serde_json::json!({
                    "url": url,
                    "sha256": hash,
                    "size": body.len(),
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                    json.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if first_line.starts_with("HEAD ") {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {stored_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else if first_line.starts_with("DELETE ") {
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        }
    });

    let transport = BlossomHttpTransport::new(true);
    let ciphertext = bytes::Bytes::from_static(b"ratchet tree payload");
    let sha256: [u8; 32] = Sha256::digest(&ciphertext).into();
    let locator = super::blossom::upload_ratchet_tree_blob(
        &server_root,
        ciphertext.clone(),
        &sha256,
        &[9u8; 32],
        &transport,
    )
    .await
    .expect("ratchet-tree PUT must allow >2,048-byte /upload and <=2,176-byte locators");
    assert_eq!(
        locator.value,
        format!("{server_root}/{}", hex::encode(sha256))
    );
    assert!(
        locator.value.len() > cgka_traits::app_components::ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN
    );
    assert!(locator.value.len() <= cgka_traits::RATCHET_TREE_MAX_LOCATOR_VALUE_LEN);

    // HEAD repair and DELETE custody must also honor the 2,176-byte tree transport bound.
    assert_eq!(
        super::blossom::head_ratchet_tree_blob(&locator, ciphertext.len() as u64, &transport).await,
        super::blossom::RatchetTreeHeadStatus::Present
    );
    super::blossom::delete_ratchet_tree_blob(&locator, &sha256, &[9u8; 32], &transport)
        .await
        .expect("ratchet-tree DELETE must allow locators up to 2,176 bytes");
    let error = super::blossom::upload_ratchet_tree_blob(
        &server_root,
        ciphertext,
        &sha256,
        &[9u8; 32],
        &transport,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, AppError::BlobStore(detail) if detail == "unsafe upload descriptor URL: URL exceeds 2176 bytes")
    );
    server.abort();
}

/// Regression for review-local R3 (`codex #1`): under `TrustedServersOnly`,
/// an HTTP redirect from a trusted deployment server to an origin absent from
/// `new_group_media_endpoints` (even on a different port of the same host)
/// must be refused before dialing the redirect destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_redirect_outside_trusted_origins_never_dials_target() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let untrusted = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let untrusted_port = untrusted.local_addr().unwrap().port();
    let untrusted_hits = Arc::new(AtomicUsize::new(0));
    let untrusted_hits_task = Arc::clone(&untrusted_hits);
    let untrusted_server = tokio::spawn(async move {
        if let Ok((mut socket, _)) = untrusted.accept().await {
            untrusted_hits_task.fetch_add(1, Ordering::SeqCst);
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let trusted = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trusted_port = trusted.local_addr().unwrap().port();
    let hash = "aa".repeat(32);
    let redirect_target = format!("http://127.0.0.1:{untrusted_port}/{hash}.bin");
    let trusted_server = tokio::spawn(async move {
        if let Ok((mut socket, _)) = trusted.accept().await {
            let mut buf = [0u8; 512];
            let _ = socket.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {redirect_target}\r\nContent-Length: 0\r\n\r\n"
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        }
    });

    let trusted_origin = format!("http://127.0.0.1:{trusted_port}");
    let url = format!("{trusted_origin}/{hash}.bin");
    let transport = blossom::BlossomHttpTransport::new(true);
    let result = blossom::fetch_blossom_blob_classified_until_with_origins(
        &url,
        &transport,
        None,
        tokio::time::Instant::now() + std::time::Duration::from_secs(5),
        Some(vec![trusted_origin]),
    )
    .await;
    assert!(result.is_err(), "out-of-origin redirect must be rejected");
    let _ = trusted_server.await;
    untrusted_server.abort();
    assert_eq!(
        untrusted_hits.load(Ordering::SeqCst),
        0,
        "untrusted redirect target must receive zero connections"
    );
}

#[test]
fn outbound_validation_rejects_blossom_reference_when_policy_disallows_blossom() {
    // PR #328 review Finding 1: the sender MUST NOT emit a `blossom-v1`
    // reference to a group whose policy does not allow `blossom-v1`, since
    // receivers would treat the locator as unfetchable. A non-empty policy
    // that omits `blossom-v1` must fail outbound validation.
    let reference = blossom_reference();
    let allowed = vec!["ipfs-v1".to_owned()];
    assert!(
        reference
            .validate_outbound(EncryptedMediaVersion::V1, &allowed, false)
            .is_err(),
        "a blossom reference must be rejected when the policy omits blossom-v1"
    );
    // The same reference is valid against a policy that does allow blossom-v1.
    let allowed = vec![BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    reference
        .validate_outbound(EncryptedMediaVersion::V1, &allowed, false)
        .expect("a blossom reference is valid when the policy allows blossom-v1");
}

/// A draft holds the host's own strings while a reference carries what its
/// version's upload made of them, so sending matches the two after that
/// normalization: a V1 upload trims the name, both canonicalize the type.
#[test]
fn a_draft_attachment_matches_its_reference_after_upload_normalization() {
    use super::outgoing::describes_draft_attachment;
    let mut reference = loopback_reference();
    reference.file_name = "clip.mp4".to_owned();
    reference.media_type = "video/mp4".to_owned();
    for version in [EncryptedMediaVersion::V1, EncryptedMediaVersion::V2] {
        reference.version = version.as_str().to_owned();
        assert!(describes_draft_attachment(
            "clip.mp4",
            "Video/MP4",
            &reference
        ));
        assert!(!describes_draft_attachment(
            "other.mp4",
            "video/mp4",
            &reference
        ));
        assert!(!describes_draft_attachment(
            "clip.mp4",
            "video/webm",
            &reference
        ));
    }
    reference.version = EncryptedMediaVersion::V1.as_str().to_owned();
    assert!(describes_draft_attachment(
        " clip.mp4 ",
        "video/mp4",
        &reference
    ));
    reference.version = EncryptedMediaVersion::V2.as_str().to_owned();
    assert!(
        !describes_draft_attachment(" clip.mp4 ", "video/mp4", &reference),
        "a V2 upload keeps the name as given"
    );
    reference.version = "unknown".to_owned();
    assert!(!describes_draft_attachment(
        "clip.mp4",
        "video/mp4",
        &reference
    ));
}

#[test]
fn canonical_media_type_trims_ascii_whitespace_only() {
    // ASCII whitespace on the edges is stripped per the V1 algorithm.
    assert_eq!(
        canonical_media_type_v1("  image/png \t").expect("ascii-trimmed type is valid"),
        "image/png",
    );

    // A leading U+00A0 (non-breaking space) is Unicode whitespace but NOT
    // ASCII whitespace, so it MUST be preserved: trimming it would derive a
    // different file_key/AAD than a spec-conformant peer that keeps it.
    let canonical =
        canonical_media_type_v1("\u{00A0}image/png").expect("non-empty MIME type is valid");
    assert_eq!(canonical, "\u{00A0}image/png");
    assert!(canonical.starts_with('\u{00A0}'));
}

#[test]
fn is_loopback_http_endpoint_classifies_only_cleartext_loopback() {
    // Cleartext loopback hosts are loopback-HTTP endpoints.
    assert!(is_loopback_http_endpoint("http://127.0.0.1:8080/up"));
    assert!(is_loopback_http_endpoint("http://localhost:3000"));
    assert!(is_loopback_http_endpoint("http://sub.localhost/blob"));
    assert!(is_loopback_http_endpoint("http://[::1]:8080"));
    // HTTPS (even to loopback) and routable HTTP hosts are not.
    assert!(!is_loopback_http_endpoint("https://127.0.0.1:8080"));
    assert!(!is_loopback_http_endpoint("http://media.example/blob"));
    assert!(!is_loopback_http_endpoint("https://blossom.example"));
    assert!(!is_loopback_http_endpoint("not a url"));
}

fn loopback_reference() -> MediaAttachmentReference {
    MediaAttachmentReference {
        locators: vec![MediaLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
            value: format!("http://127.0.0.1:8080/{}.bin", "11".repeat(32)),
        }],
        ciphertext_sha256: "11".repeat(32),
        plaintext_sha256: "22".repeat(32),
        nonce_hex: "33".repeat(12),
        file_name: "diagram.png".to_owned(),
        media_type: "image/png".to_owned(),
        version: ENCRYPTED_MEDIA_VERSION.to_owned(),
        source_epoch: 0,
        source_epoch_identity: None,
        dim: None,
        thumbhash: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_prepare_stays_local() {
    let dir = tempfile::tempdir().unwrap();
    marmot_account::AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = std::sync::Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let app = crate::MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("media", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let mut reference = loopback_reference();
    reference.source_epoch = client.runtime.group_record(&group).unwrap().epoch.0;
    client
        .prepare_encrypted_media_download(&group, reference.clone())
        .await
        .unwrap();
    client
        .update_group_profile(&group, Some("advanced media"), None)
        .await
        .unwrap();
    assert!(client.runtime.group_record(&group).unwrap().epoch.0 > reference.source_epoch);
    let subscriptions = relay.subscription_count();
    relay.fail_next_subscribe();
    client
        .prepare_encrypted_media_download(&group, reference.clone())
        .await
        .unwrap();
    client
        .prepare_encrypted_media_download(&group, reference.clone())
        .await
        .unwrap();
    // Remove only the historical cache entries. The current exporter cannot
    // recover this original reference after the group has advanced, but the
    // source epoch's retained MLS anchor can, without leaving the device.
    let path = app.account_storage_path("alice");
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let key = app
        .sqlcipher_key("alice", &keys, &path, crate::SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&path);
    let connection = rusqlite::Connection::open(path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    let forget_source_epoch = || {
        assert!(
            connection
                .execute(
                    "DELETE FROM encrypted_media_epoch_secrets WHERE group_id_hex = ?1 AND source_epoch = ?2",
                    rusqlite::params![
                        hex::encode(group.as_slice()),
                        i64::try_from(reference.source_epoch).unwrap(),
                    ],
                )
                .unwrap()
                > 0
        );
    };
    forget_source_epoch();
    client
        .prepare_encrypted_media_download(&group, reference.clone())
        .await
        .expect("the source epoch's retained anchor recovers the secret");
    assert_eq!(relay.subscription_count(), subscriptions);

    // Past the five-epoch anchor horizon nothing on the device holds it.
    for step in 0..5 {
        client
            .update_group_profile(&group, Some(&format!("advanced media {step}")), None)
            .await
            .unwrap();
    }
    forget_source_epoch();
    let subscriptions = relay.subscription_count();
    let error = client
        .prepare_encrypted_media_download(&group, reference)
        .await
        .err()
        .expect("the historical secret is unavailable");
    assert!(
        matches!(error, crate::AppError::InvalidEncryptedMedia(detail)
        if detail.contains("missing encrypted media secret"))
    );
    assert_eq!(relay.subscription_count(), subscriptions);
}

#[test]
fn loopback_locator_validation_follows_runtime_flag_not_build_profile() {
    // Issue #341 regression: the runtime `allow_loopback_http` flag (driven by
    // `MarmotAppConfig::allow_loopback_blob_endpoints`) is now the SOLE
    // authority for accepting a cleartext-`http` loopback `blossom-v1` locator,
    // replacing the old compile-time `cfg!(debug_assertions)` gate. The
    // reference carries a hash-bearing loopback URL so it clears the Blossom
    // content-hash binding and the loopback host is the only thing under test.
    // Outcome must depend on the flag in EVERY build profile (this test runs
    // under `debug_assertions`, where the old gate would have force-allowed it).
    let reference = loopback_reference();
    assert!(
        reference.validate(false).is_err(),
        "a loopback-HTTP blossom locator must be rejected when the flag is off",
    );
    reference
        .validate(true)
        .expect("a loopback-HTTP blossom locator must be accepted when the flag is on");

    // The same authority must hold on the ingest parser path
    // (`media_attachment_from_imeta_tag` / `media_imeta_tags_are_valid`).
    let tag = reference.imeta_tag();
    let tags = std::slice::from_ref(&tag);
    assert!(
        media_attachment_from_imeta_tag(&tag, None, false).is_err(),
        "ingest must reject a loopback-HTTP blossom locator when the flag is off",
    );
    assert!(!media_imeta_tags_are_valid(tags, false));
    media_attachment_from_imeta_tag(&tag, None, true)
        .expect("ingest must accept a loopback-HTTP blossom locator when the flag is on");
    assert!(media_imeta_tags_are_valid(tags, true));
}

async fn assert_no_supported_locators(
    reference: &MediaAttachmentReference,
    endpoints: &[crate::AppBlobEndpoint],
    allowed: &[String],
    loopback: bool,
    expectation: &str,
) {
    let transport = BlossomHttpTransport::new(loopback);
    let err =
        fetch_encrypted_media_blob_with_observer(reference, endpoints, allowed, &transport, None)
            .await
            .expect_err(expectation);
    match err {
        AppError::MediaUnfetchable(message) => assert!(
            message.contains("no supported locators"),
            "expected unfetchable error, got: {message}"
        ),
        other => panic!("expected MediaUnfetchable, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_config_does_not_fetch_loopback_endpoint() {
    // With the dev/test gate off, a loopback-HTTP locator is dropped from the
    // candidate set, so no GET is issued and the fetch fails as "no supported
    // locators" rather than attempting to reach the local host.
    let reference = loopback_reference();
    assert_no_supported_locators(
        &reference,
        &[],
        &[],
        false,
        "loopback-only reference must be unfetchable in production",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_fallback_endpoint_is_skipped_in_production() {
    // The same gate applies to remote-admin policy fallback endpoints. With
    // no supported locator on the message, a loopback-HTTP fallback is the
    // only candidate; in production it is filtered out, so the fetch fails as
    // unfetchable instead of GETting the local host.
    let mut reference = loopback_reference();
    // Drop the message-carried locator so the loopback fallback is the only
    // candidate under test, keeping one policy-allowed-but-unsupported
    // locator so the reference stays structurally valid.
    reference.locators.clear();
    reference.locators.push(MediaLocator {
        kind: "ipfs-v1".to_owned(),
        value: "ipfs://bafyexample".to_owned(),
    });
    let fallback = [blossom_endpoint("http://127.0.0.1:8080".to_owned())];
    assert_no_supported_locators(
        &reference,
        &fallback,
        &[],
        false,
        "loopback fallback must be unfetchable in production",
    )
    .await;
    // The loopback fallback would survive the candidate filter only when the
    // dev/test gate is on; assert the classifier agrees so the gate stays the
    // single decision point.
    assert!(is_loopback_http_endpoint(&blossom_blob_url(
        &fallback[0].base_url,
        &reference.ciphertext_sha256,
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn out_of_policy_blossom_locator_is_unfetchable_not_a_hard_error() {
    // PR #328 review Finding 2: when the group's CURRENT policy does not allow
    // `blossom-v1`, a blossom locator is out of policy and this client cannot
    // fetch it. The fetch MUST degrade to the unfetchable outcome ("no
    // supported locators") rather than a hard error that looks like content
    // corruption. The reference itself stays structurally valid and the
    // message was already delivered at ingest.
    // Use a routable https locator so loopback gating is not what skips it;
    // the only reason it is unfetchable is the out-of-policy locator kind.
    let reference = blossom_reference();
    // A non-empty policy that allows only a non-blossom kind: blossom is out
    // of policy, so there is no fetchable locator for this client.
    let allowed = vec!["ipfs-v1".to_owned()];
    assert_no_supported_locators(
        &reference,
        &[],
        &allowed,
        true,
        "an out-of-policy blossom locator must be unfetchable",
    )
    .await;
    // The reference is still structurally valid: out-of-policy is a
    // fetchability concern, not a structural one.
    reference
        .validate(false)
        .expect("an out-of-policy reference is still structurally valid");
}

#[test]
fn imeta_parser_rejects_private_ip_media_locator() {
    assert_invalid_locator(
        format!("https://10.0.0.5/{}.bin", valid_hash()),
        "public unicast",
    );
}

#[test]
fn imeta_parser_rejects_ipv6_transition_prefix_media_locators() {
    for locator in [
        // 6to4 wraps 10.0.0.5 in the two segments after 2002::/16.
        format!("https://[2002:a00:5::]/{}.bin", valid_hash()),
        // Teredo carries the obfuscated client IPv4 in the low 32 bits: !10.0.0.5.
        format!(
            "https://[2001:0:4136:e378:8000:63bf:f5ff:fffa]/{}.bin",
            valid_hash()
        ),
    ] {
        assert_invalid_locator(locator, "public unicast");
    }
}

#[test]
fn imeta_parser_rejects_ipv6_documentation_3fff_media_locator() {
    // 3fff::/20 (RFC 9637) is documentation space that sits inside global-unicast
    // 2000::/3, so it must be rejected explicitly (canonical unsafe-host set).
    assert_invalid_locator(
        format!("https://[3fff::1]/{}.bin", valid_hash()),
        "public unicast",
    );
}

#[test]
fn imeta_parser_accepts_public_ipv6_media_locator() {
    let tag = tag_with_locator(format!("https://[2606:4700::]/{}.bin", valid_hash()));

    assert!(media_attachment_from_imeta_tag(&tag, None, false).is_ok());
    assert!(media_imeta_tags_are_valid(&[tag], false));
}

#[test]
fn imeta_parser_rejects_locator_without_content_hash() {
    assert_invalid_locator(
        "https://media.example/download.bin".to_owned(),
        "must include the encrypted blob hash",
    );
}

#[test]
fn imeta_parser_rejects_locator_hash_mismatch() {
    assert_invalid_locator(
        format!("https://media.example/{}.bin", "33".repeat(32)),
        "hash does not match",
    );
}

#[test]
fn media_fetch_url_policy_allows_loopback_http_only_when_explicitly_enabled() {
    let url = Url::parse(&format!("http://127.0.0.1:3000/{}.bin", valid_hash())).unwrap();

    assert!(validate_blossom_fetch_url(&url, true).is_ok());
    assert!(validate_blossom_fetch_url(&url, false).is_err());
}

#[test]
fn blossom_redirect_validation_allows_same_registrable_domain() {
    let current = Url::parse(&format!("https://blossom.primal.net/{}.bin", valid_hash())).unwrap();
    let next = Url::parse(&format!(
        "https://r2a.primal.net/uploads/{}.bin",
        valid_hash()
    ))
    .unwrap();

    super::blossom::validate_blossom_redirect_target(&current, &next, false)
        .expect("same registrable domain redirect must be allowed");
}

#[test]
fn blossom_redirect_validation_rejects_cross_scheme_private_ip_and_cross_domain() {
    let current = Url::parse(&format!("https://media.example/{}.bin", valid_hash())).unwrap();
    for (next, expected) in [
        (
            format!("http://media.example/{}.bin", valid_hash()),
            "scheme must be https",
        ),
        (
            format!("https://10.0.0.5/{}.bin", valid_hash()),
            "public unicast",
        ),
        (
            format!("https://cdn.attacker.net/{}.bin", valid_hash()),
            "same host or registrable domain",
        ),
    ] {
        let next = Url::parse(&next).unwrap();
        let err = super::blossom::validate_blossom_redirect_target(&current, &next, false)
            .expect_err("unsafe redirect must be rejected");
        assert!(
            err.to_string().contains(expected),
            "expected {expected:?}, got {err}"
        );
    }
}

fn download_transport() -> BlossomHttpTransport {
    BlossomHttpTransport::for_test(true, Duration::from_secs(60), Duration::from_secs(1))
}

async fn fetch_blob(
    reference: &MediaAttachmentReference,
    transport: &BlossomHttpTransport,
) -> Result<Vec<u8>, AppError> {
    fetch_encrypted_media_blob_with_observer(
        reference,
        &[],
        &[BLOSSOM_LOCATOR_KIND_V1.to_owned()],
        transport,
        None,
    )
    .await
}

fn blob_reference_for_servers(body: &[u8], servers: &[String]) -> MediaAttachmentReference {
    let hash = hex::encode(Sha256::digest(body));
    let mut reference = blossom_reference();
    reference.ciphertext_sha256 = hash.clone();
    reference.locators = servers
        .iter()
        .map(|server| MediaLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
            value: format!("{server}/{hash}.bin"),
        })
        .collect();
    reference
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewed_lease_keeps_pool() {
    let (server_url, _accepted, server) = spawn_keep_alive_http_server(b"hello", 2).await;
    let transport = BlossomHttpTransport::for_test(true, Duration::ZERO, Duration::from_secs(1));
    let url = format!("{server_url}/{}.bin", valid_hash());
    for _ in 0..2 {
        assert_eq!(
            fetch_blossom_blob_with_transport(&url, &transport)
                .await
                .unwrap(),
            b"hello"
        );
    }
    server.await.unwrap();
    assert_eq!(transport.pools_built(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploads_reuse_renewed_pool() {
    let (url, _accepted, server) = spawn_keep_alive_http_server(b"{}", 2).await;
    let transport = BlossomHttpTransport::for_test(true, Duration::ZERO, Duration::from_secs(1));
    for _ in 0..2 {
        upload_blossom_blob(
            &url,
            Bytes::new(),
            &valid_hash(),
            &signing_keys(),
            &transport,
        )
        .await
        .unwrap();
    }
    server.await.unwrap();
    assert_eq!(transport.pools_built(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_same_origin_downloads_reuse_one_vetted_pool() {
    let (server_url, accepted, server) = spawn_keep_alive_http_server(b"hello", 3).await;
    let transport = download_transport();
    let url = format!("{server_url}/{}.bin", valid_hash());

    for _ in 0..2 {
        assert_eq!(
            fetch_blossom_blob_with_transport(&url, &transport)
                .await
                .unwrap(),
            b"hello"
        );
    }

    assert_eq!(
        transport.pools_built(),
        1,
        "compatible same-origin downloads should reuse the vetted pool"
    );

    // The server counts a connection before it answers on it, so each count
    // below is settled once the fetch returns.
    let accepted_before_other = accepted.load(Ordering::SeqCst);
    let other = download_transport();
    assert_eq!(
        fetch_blossom_blob_with_transport(&url, &other)
            .await
            .unwrap(),
        b"hello"
    );
    assert_eq!(other.pools_built(), 1, "each transport needs its own pool");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        accepted_before_other + 1,
        "account-scoped transports must not share connections"
    );
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_same_origin_client_setup_resolves_and_vets_once() {
    let resolutions = Arc::new(AtomicUsize::new(0));
    let resolver_resolutions = resolutions.clone();
    let resolver: DnsResolver = Arc::new(move |_domain, port| {
        resolver_resolutions.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            Ok(vec![format!("1.1.1.1:{port}").parse().unwrap()])
        })
    });
    let transport = BlossomHttpTransport::for_test_with_resolver(
        false,
        Duration::from_secs(60),
        Duration::from_secs(1),
        resolver,
    );
    let url = Url::parse(&format!("https://media.example/{}.bin", valid_hash())).unwrap();

    let clients = futures::future::join_all((0..4).map(|_| transport.client_for_url(&url))).await;

    assert!(clients.into_iter().all(|client| client.is_ok()));
    assert_eq!(
        resolutions.load(Ordering::SeqCst),
        1,
        "concurrent setup for one origin should share resolution and vetting"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_origin_lease_is_resolved_and_vetted_again() {
    let resolutions = Arc::new(AtomicUsize::new(0));
    let resolver_resolutions = resolutions.clone();
    let resolver: DnsResolver = Arc::new(move |_domain, port| {
        let attempt = resolver_resolutions.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let ip = if attempt == 0 { "1.1.1.1" } else { "127.0.0.1" };
            Ok(vec![format!("{ip}:{port}").parse().unwrap()])
        })
    });
    let transport = BlossomHttpTransport::for_test_with_resolver(
        false,
        Duration::ZERO,
        Duration::from_secs(1),
        resolver,
    );
    let url = Url::parse(&format!("https://media.example/{}.bin", valid_hash())).unwrap();

    transport
        .client_for_url(&url)
        .await
        .expect("first public address set should be accepted");
    let error = transport
        .client_for_url(&url)
        .await
        .expect_err("expired lease must reject the newly resolved loopback address");

    assert_eq!(resolutions.load(Ordering::SeqCst), 2);
    assert!(error.to_string().contains("public unicast"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_first_locator_reaches_healthy_fallback_within_startup_bound() {
    let body = b"healthy ciphertext";
    let (stalled_url, stalled_server) = spawn_stalled_http_server().await;
    let healthy_url = spawn_http_response(http_ok_response(body));
    let reference = blob_reference_for_servers(body, &[stalled_url, healthy_url]);
    let transport =
        BlossomHttpTransport::for_test(true, Duration::from_secs(60), Duration::from_millis(500));

    let downloaded =
        tokio::time::timeout(Duration::from_secs(2), fetch_blob(&reference, &transport))
            .await
            .expect("healthy fallback must be reached promptly")
            .expect("healthy fallback must succeed");
    stalled_server.abort();

    assert_eq!(downloaded, body);
}

/// Stalled locators reserve time for the remaining fallback candidates.
#[tokio::test(start_paused = true)]
async fn locator_failover_shares_one_end_to_end_transfer_deadline() {
    const TRANSFER_DEADLINE: Duration = Duration::from_millis(130);

    let body = b"healthy ciphertext";
    let (first_url, first_seen, first_release, first_server) =
        spawn_observed_http_response(http_ok_response(body)).await;
    let (second_url, second_seen, second_release, second_server) =
        spawn_observed_http_response(http_ok_response(body)).await;
    let (healthy_url, healthy_seen, healthy_release, healthy_server) =
        spawn_observed_http_response(http_ok_response(body)).await;
    let reference = blob_reference_for_servers(body, &[first_url, second_url, healthy_url]);
    let transport = BlossomHttpTransport::for_test_with_transfer_timeout(
        true,
        Duration::from_secs(60),
        Duration::from_millis(80),
        TRANSFER_DEADLINE,
    );
    let started = tokio::time::Instant::now();
    let download = fetch_blob(&reference, &transport);
    let driver = async move {
        first_seen.await.unwrap();
        // The first startup allowance is 80 ms. One extra virtual millisecond
        // covers timer tick rounding; real socket work advances no policy time.
        tokio::time::advance(Duration::from_millis(81)).await;
        second_seen.await.unwrap();
        // Only 49 ms of the original budget remains. The second candidate must
        // reserve half for the healthy locator, rather than start a fresh 130 ms.
        tokio::time::advance(Duration::from_millis(25)).await;
        healthy_seen.await.unwrap();
        healthy_release.send(()).unwrap();
        healthy_server.await.unwrap();
    };

    let (downloaded, ()) = drive_with_manual_time(async { tokio::join!(download, driver) }).await;
    let downloaded =
        downloaded.expect("stalled candidates must leave time for the healthy locator");
    first_server.abort();
    second_server.abort();
    drop((first_release, second_release));

    assert_eq!(downloaded, body);
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(106),
        "HTTP scheduling must not consume the original 130 ms policy budget"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_progressing_locator_is_not_cut_off_by_equal_fallback_share() {
    const GLOBAL_DEADLINE: Duration = Duration::from_millis(600);
    const FORMER_EQUAL_SHARE: Duration = Duration::from_millis(200);

    let body = Arc::new(vec![0x5a; 192 * 1024]);
    let (primary_url, primary_requests, primary) =
        spawn_progressing_http_server(body.clone(), Duration::from_millis(300)).await;
    let (fallback_a_url, fallback_a_requests, fallback_a) =
        spawn_progressing_http_server(body.clone(), Duration::from_millis(20)).await;
    let (fallback_b_url, fallback_b_requests, fallback_b) =
        spawn_progressing_http_server(body.clone(), Duration::from_millis(20)).await;
    let reference = blob_reference_for_servers(
        body.as_slice(),
        &[primary_url, fallback_a_url, fallback_b_url],
    );
    let transport = BlossomHttpTransport::for_test_with_transfer_timeout(
        true,
        Duration::from_secs(60),
        Duration::from_millis(80),
        GLOBAL_DEADLINE,
    );
    let started = Instant::now();

    let downloaded = fetch_blob(&reference, &transport)
        .await
        .expect("continuous valid progress must outlive the former equal share");
    let elapsed = started.elapsed();
    primary.abort();
    fallback_a.abort();
    fallback_b.abort();

    assert_eq!(downloaded.as_slice(), body.as_slice());
    assert!(
        elapsed > FORMER_EQUAL_SHARE,
        "fixture must cross the old cutoff"
    );
    assert!(
        elapsed < GLOBAL_DEADLINE,
        "the acquisition stays globally bounded"
    );
    assert_eq!(primary_requests.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_a_requests.load(Ordering::SeqCst), 0);
    assert_eq!(fallback_b_requests.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn media_download_client_does_not_short_circuit_the_body_idle_policy() {
    use super::attachment_resume::BODY_IDLE_TIMEOUT;

    assert_eq!(
        BlossomHttpTransport::new(true).read_timeout,
        BODY_IDLE_TIMEOUT
    );
    assert!(BODY_IDLE_TIMEOUT > super::blossom::MEDIA_HTTP_READ_TIMEOUT);

    // A 40 MiB encrypted blob matches the reported received-APK size band.
    let body = Arc::new(vec![0x5a; 40 * 1024 * 1024]);
    let (url, _, server) =
        spawn_timed_http_server(body.clone(), BodyTiming::Gap(Duration::from_millis(800))).await;
    let reference = blob_reference_for_servers(&body, &[url]);

    let short = download_transport().with_read_timeout_for_test(Duration::from_millis(250));
    let short_error = fetch_blob(&reference, &short)
        .await
        .expect_err("the shorter client timeout must interrupt the delayed body");
    // The first yielded chunk may be coalesced with headers: either timeout
    // branch is a download failure caused by the shorter HTTP read bound.
    assert!(
        matches!(&short_error, AppError::MediaDownloadFailed(detail) if detail == "request timed out" || detail == "body transfer failed"),
        "expected a body-read failure, got {short_error:?}"
    );

    let viable = download_transport().with_read_timeout_for_test(Duration::from_secs(2));
    let downloaded = fetch_blob(&reference, &viable)
        .await
        .expect("a progressing body must survive a gap below the native idle bound");
    server.abort();
    assert_eq!(downloaded.as_slice(), body.as_slice());
}

/// Expiring the shared deadline while a later locator is active must leave a
/// failed sample for the transport phase that consumed the remaining budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_deadline_timeout_records_the_active_later_locator_phase() {
    let body = b"healthy ciphertext";
    let (first_url, first_server) = spawn_stalled_http_server().await;
    let (second_url, second_server) = spawn_stalled_http_server().await;
    let reference = blob_reference_for_servers(body, &[first_url, second_url]);
    let transport = BlossomHttpTransport::for_test_with_transfer_timeout(
        true,
        Duration::from_secs(60),
        Duration::from_millis(80),
        Duration::from_millis(130),
    );
    let telemetry = marmot_observability::PerformanceRecorder::default();
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];

    let error = fetch_encrypted_media_blob_with_observer(
        &reference,
        &[],
        &allowed,
        &transport,
        Some(&telemetry),
    )
    .await
    .expect_err("the shared transfer deadline must still expire");
    first_server.abort();
    second_server.abort();

    assert!(error.to_string().contains("timed out"));
    let response_headers = telemetry.snapshot().media_download_response_headers;
    assert_eq!(response_headers.attempts, 2);
    assert_eq!(response_headers.successes, 0);
    assert_eq!(response_headers.failures, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_get_retries_once() {
    for first_status in [502, 503] {
        let server = spawn_http_responses(vec![
            http_status_response(first_status, "Unavailable"),
            http_ok_response(b"hello"),
        ]);
        let transport = BlossomHttpTransport::new(true);
        let started = Instant::now();
        let body = fetch_blossom_blob_with_transport(
            &format!("{server}/{}.bin", valid_hash()),
            &transport,
        )
        .await
        .unwrap();
        assert_eq!(body, b"hello");
        assert!(started.elapsed() >= Duration::from_millis(500));
    }
    let server = spawn_http_responses(vec![
        http_status_response(503, "Unavailable"),
        http_status_response(503, "Unavailable"),
    ]);
    let error = fetch_blossom_blob_with_transport(
        &format!("{server}/{}.bin", valid_hash()),
        &BlossomHttpTransport::new(true),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("HTTP 503"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trickle_yields_to_fallback() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nx")
            .await
            .unwrap();
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if stream.write_all(b"x").await.is_err() {
                return;
            }
        }
    });
    let body = b"healthy ciphertext";
    let healthy = spawn_http_response(http_ok_response(body));
    let reference = blob_reference_for_servers(body, &[url, healthy]);
    let transport = BlossomHttpTransport::for_test_with_transfer_timeout(
        true,
        Duration::from_secs(60),
        Duration::from_secs(1),
        Duration::from_millis(600),
    );
    let downloaded = fetch_blob(&reference, &transport).await.unwrap();
    server.abort();
    assert_eq!(downloaded, body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_first_locator_does_not_prevent_integrity_valid_fallback() {
    let body = b"integrity-valid ciphertext";
    let corrupt_url = spawn_http_response(http_ok_response(b"corrupt"));
    let healthy_url = spawn_http_response(http_ok_response(body));
    let reference = blob_reference_for_servers(body, &[corrupt_url, healthy_url]);
    let transport = download_transport();

    let downloaded = fetch_blob(&reference, &transport)
        .await
        .expect("corrupt first candidate must fall through to the healthy locator");

    assert_eq!(downloaded, body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_blossom_blob_follows_hashless_redirect_targets() {
    let final_server = spawn_http_response(http_ok_response(b"hello"));
    let final_url = format!("{final_server}/signed/opaque-key?X-Amz-Signature=test");
    let redirecting_server = spawn_http_response(http_redirect_response(&final_url));
    let url = format!("{redirecting_server}/{}.bin", valid_hash());

    let bytes = fetch_blossom_blob(&url, true)
        .await
        .expect("valid redirect should fetch final blob");

    assert_eq!(bytes, b"hello");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_blossom_blob_rejects_redirect_chain_over_limit() {
    let responses = (0..6)
        .map(|idx| http_redirect_response(&format!("/hop-{idx}/{}.bin", valid_hash())))
        .collect::<Vec<_>>();
    let server = spawn_http_responses(responses);
    let url = format!("{server}/{}.bin", valid_hash());
    let err = fetch_blossom_blob(&url, true).await.unwrap_err();

    assert!(err.to_string().contains("exceeded 5 hops"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_blossom_blob_rejects_redirect_without_location() {
    let server = spawn_http_response(
        b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    );
    let url = format!("{server}/{}.bin", valid_hash());
    let err = fetch_blossom_blob(&url, true).await.unwrap_err();

    assert!(
        err.to_string()
            .contains("redirect response did not include Location")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_blossom_blob_reports_terminal_status_after_redirect() {
    let server = spawn_http_responses(vec![
        http_redirect_response("/missing-opaque-key"),
        http_not_found_response(),
    ]);
    let url = format!("{server}/{}.bin", valid_hash());
    let err = fetch_blossom_blob(&url, true).await.unwrap_err();

    assert!(
        err.to_string().contains("download returned HTTP 404"),
        "expected terminal status, got: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_blossom_blob_follows_redirect_target_with_different_path_hash() {
    let final_server = spawn_http_response(http_ok_response(b"hello"));
    let final_url = format!("{final_server}/{}.bin", "22".repeat(32));
    let redirecting_server = spawn_http_response(http_redirect_response(&final_url));
    let url = format!("{redirecting_server}/{}.bin", valid_hash());

    let bytes = fetch_blossom_blob(&url, true)
        .await
        .expect("redirect target path hash is not authoritative for content integrity");

    assert_eq!(bytes, b"hello");
}

fn oversized_blob_url() -> String {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        MAX_ENCRYPTED_MEDIA_BLOB_BYTES + 1
    );
    let server = spawn_http_response(response.into_bytes());
    format!("{server}/{}.bin", valid_hash())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_blossom_blob_rejects_oversized_content_length() {
    let url = oversized_blob_url();
    let err = fetch_blossom_blob(&url, true).await.unwrap_err();

    assert!(err.to_string().contains("download exceeds"));
}

/// Rejecting a declared oversized body happens before transfer and must not
/// contribute an artificial zero-duration sample to the transfer histogram.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_content_length_does_not_record_body_transfer_timing() {
    let url = oversized_blob_url();
    let transport = BlossomHttpTransport::new(true);
    let telemetry = marmot_observability::PerformanceRecorder::default();

    let err = fetch_blossom_blob_with_observer(&url, &transport, Some(&telemetry))
        .await
        .expect_err("oversized declared bodies must be rejected");

    assert!(err.to_string().contains("download exceeds"));
    let snapshot = telemetry.snapshot();
    assert_eq!(snapshot.media_download_response_headers.attempts, 1);
    assert_eq!(snapshot.media_download_body_transfer.attempts, 0);
}

/// EOF before any body bytes is a failed first-byte phase, not a successful
/// zero-duration transfer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_response_records_first_byte_failure_without_body_transfer_timing() {
    let server = spawn_http_response(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    );
    let url = format!("{server}/{}.bin", valid_hash());
    let transport = BlossomHttpTransport::new(true);
    let telemetry = marmot_observability::PerformanceRecorder::default();

    let body = fetch_blossom_blob_with_observer(&url, &transport, Some(&telemetry))
        .await
        .expect("an empty response remains available for integrity validation");

    assert!(body.is_empty());
    let snapshot = telemetry.snapshot();
    assert_eq!(snapshot.media_download_response_headers.successes, 1);
    assert_eq!(snapshot.media_download_first_byte.attempts, 1);
    assert_eq!(snapshot.media_download_first_byte.successes, 0);
    assert_eq!(snapshot.media_download_first_byte.failures, 1);
    assert_eq!(snapshot.media_download_body_transfer.attempts, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::disallowed_methods,
    reason = "the test builds a raw reqwest client against a local server"
)]
async fn limited_body_reader_rejects_chunked_body_over_cap() {
    let server = spawn_http_response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nabcdef\r\n0\r\n\r\n"
            .to_vec(),
    );
    let response = reqwest::Client::new()
        .get(format!("{server}/{}.bin", valid_hash()))
        .send()
        .await
        .expect("fetch chunked test body");
    let err = read_limited_blossom_body(response, 5).await.unwrap_err();

    assert!(err.to_string().contains("download exceeds 5 bytes"));
}

/// Load the shared golden imeta fixture file used by marmot-app, marmot-uniffi,
/// and wn-cli agreement tests.
fn shared_media_fixture_cases(file: &str) -> Vec<serde_json::Value> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/encrypted-media")
        .join(file);
    let doc: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read media fixture {}: {err}", path.display())),
    )
    .expect("media fixture file is valid JSON");
    doc["cases"].as_array().expect("fixture cases").clone()
}

fn fixture_tag(case: &serde_json::Value) -> Vec<String> {
    case["tag"]
        .as_array()
        .expect("fixture tag")
        .iter()
        .map(|field| field.as_str().expect("fixture tag field").to_owned())
        .collect()
}

/// `null`/absent means the optional wire field is absent; `""` (or any string)
/// means it is present with exactly that value. The distinction is part of the
/// fixture contract because build -> parse must not collapse it.
fn fixture_optional(value: &serde_json::Value, key: &str) -> Option<String> {
    match &value[key] {
        serde_json::Value::Null => None,
        serde_json::Value::String(text) => Some(text.clone()),
        other => panic!("fixture optional field {key} must be null or string, got {other}"),
    }
}

fn assert_shared_media_fixture_file(file: &str) {
    let cases = shared_media_fixture_cases(file);
    assert!(!cases.is_empty(), "{file} must contain cases");
    for case in cases {
        let name = case["name"].as_str().expect("fixture case name");
        let tag = fixture_tag(&case);
        let source_epoch = case["source_epoch"].as_u64().expect("fixture source_epoch");
        let result = media_attachment_from_imeta_tag(&tag, Some(source_epoch), false);
        if case["valid"].as_bool().expect("fixture valid flag") {
            let reference = result
                .unwrap_or_else(|err| panic!("{file}/{name} must parse as a valid tag: {err}"));
            let expected = &case["expected"];
            assert_eq!(
                reference.version,
                expected["version"].as_str().unwrap(),
                "{file}/{name} version"
            );
            let expected_locators: Vec<MediaLocator> = expected["locators"]
                .as_array()
                .unwrap()
                .iter()
                .map(|locator| MediaLocator {
                    kind: locator["kind"].as_str().unwrap().to_owned(),
                    value: locator["value"].as_str().unwrap().to_owned(),
                })
                .collect();
            assert_eq!(
                reference.locators, expected_locators,
                "{file}/{name} locators"
            );
            for (field, actual) in [
                ("ciphertext_sha256", &reference.ciphertext_sha256),
                ("plaintext_sha256", &reference.plaintext_sha256),
                ("nonce_hex", &reference.nonce_hex),
                ("media_type", &reference.media_type),
                ("file_name", &reference.file_name),
            ] {
                assert_eq!(
                    actual,
                    expected[field].as_str().unwrap(),
                    "{file}/{name} {field}"
                );
            }
            assert_eq!(
                reference.source_epoch, source_epoch,
                "{file}/{name} source_epoch"
            );
            assert_eq!(
                reference.dim,
                fixture_optional(expected, "dim"),
                "{file}/{name} dim absent-vs-present-empty"
            );
            assert_eq!(
                reference.thumbhash,
                fixture_optional(expected, "thumbhash"),
                "{file}/{name} thumbhash absent-vs-present-empty"
            );
            // Exact wire round-trip through the checked outbound builder: the
            // group-version gate and locator policy accept the reference, and
            // the rebuilt tag is byte-identical to the golden fixture.
            let version = EncryptedMediaVersion::parse(&reference.version).unwrap();
            let allowed: Vec<String> = reference
                .locators
                .iter()
                .map(|locator| locator.kind.clone())
                .collect();
            let rebuilt = reference
                .build_imeta_tag(version, &allowed, false)
                .unwrap_or_else(|err| panic!("{file}/{name} must rebuild: {err}"));
            assert_eq!(rebuilt, tag, "{file}/{name} exact round-trip");
        } else {
            let err = result.expect_err(&format!("{file}/{name} must be rejected"));
            let needle = case["error_contains"].as_str().expect("error_contains");
            assert!(
                err.to_string().contains(needle),
                "{file}/{name} error must mention {needle:?}, got: {err}"
            );
            // The typed parser and the `AppError` wrapper must agree on the
            // stable category and carry the same presentation text.
            let rejection = parse_media_attachment(&tag, Some(source_epoch), false).expect_err(
                &format!("{file}/{name} must be rejected by the typed parser"),
            );
            assert_eq!(
                rejection.kind,
                fixture_rejection_kind(&case),
                "{file}/{name} stable rejection kind"
            );
            assert!(
                rejection.detail.contains(needle),
                "{file}/{name} rejection detail must mention {needle:?}, got: {}",
                rejection.detail
            );
            assert!(
                matches!(&err, AppError::MediaAttachmentRejected(wrapped) if *wrapped == rejection),
                "{file}/{name} AppError must wrap the identical typed rejection, got: {err:?}"
            );
        }
    }
}

/// Map a fixture's `rejection_kind` label onto the stable category enum.
pub(super) fn fixture_rejection_kind(case: &serde_json::Value) -> MediaAttachmentRejectionKind {
    match case["rejection_kind"]
        .as_str()
        .expect("rejection fixture names its rejection_kind")
    {
        "invalid_structure" => MediaAttachmentRejectionKind::InvalidStructure,
        "unsupported_format" => MediaAttachmentRejectionKind::UnsupportedFormat,
        "missing_field" => MediaAttachmentRejectionKind::MissingField,
        "duplicate_field" => MediaAttachmentRejectionKind::DuplicateField,
        "malformed_field" => MediaAttachmentRejectionKind::MalformedField,
        other => panic!("unknown fixture rejection_kind {other:?}"),
    }
}

#[test]
fn shared_golden_v1_fixtures_parse_validate_and_round_trip_exactly() {
    assert_shared_media_fixture_file("imeta-v1.json");
}

#[test]
fn shared_golden_v2_fixtures_parse_validate_and_round_trip_exactly() {
    assert_shared_media_fixture_file("imeta-v2.json");
}

fn legacy_mip04_tag(version_first: bool) -> Vec<String> {
    // The MIP-era shape Amethyst's writer produced before the adopted format:
    // `url` / `x` / `n` with a `blurhash` and a `v mip04-v2` marker. Neither
    // field order may change the verdict a client is told about.
    let mut fields = vec![
        "url https://media.example/legacy-upload.bin".to_owned(),
        "blurhash LEHV6nWB2yk8pyo0adR*.7kCMdnj".to_owned(),
        "m image/jpeg".to_owned(),
        "filename photo.jpg".to_owned(),
        format!("x {}", "cd".repeat(32)),
        "n efefefefefefefefefefefef".to_owned(),
    ];
    if version_first {
        fields.insert(0, "v mip04-v2".to_owned());
    } else {
        fields.push("v mip04-v2".to_owned());
    }
    let mut tag = vec!["imeta".to_owned()];
    tag.extend(fields);
    tag
}

#[test]
fn legacy_mip04_shape_is_unsupported_format_regardless_of_field_order() {
    for tag in [legacy_mip04_tag(false), legacy_mip04_tag(true)] {
        let rejection = parse_media_attachment(&tag, Some(3), false)
            .expect_err("the legacy shape must be rejected");
        assert_eq!(
            rejection.kind,
            MediaAttachmentRejectionKind::UnsupportedFormat,
            "legacy shape {tag:?} must classify as an unsupported format, got {rejection:?}"
        );
        assert!(rejection.detail.contains("version"), "{}", rejection.detail);
        assert!(
            !rejection.detail.contains("media.example"),
            "rejection detail must never echo tag content: {}",
            rejection.detail
        );
    }
}

#[test]
fn parser_rejections_carry_stable_kinds() {
    use MediaAttachmentRejectionKind::*;

    let mut missing_version = valid_imeta_tag();
    missing_version.retain(|field| !field.starts_with("v "));
    let mut unknown_version = valid_imeta_tag();
    unknown_version[1] = "v encrypted-media-v9".to_owned();
    let mut duplicate_media_type = valid_imeta_tag();
    duplicate_media_type.push("m image/jpeg".to_owned());
    let mut duplicate_version = valid_imeta_tag();
    duplicate_version.push("v encrypted-media-v1".to_owned());
    let mut missing_nonce = valid_imeta_tag();
    missing_nonce.retain(|field| !field.starts_with("nonce "));
    let mut missing_locator = valid_imeta_tag();
    missing_locator.retain(|field| !field.starts_with("locator "));
    let mut bad_hash = valid_imeta_tag();
    bad_hash[3] = "ciphertext_sha256 not-hex".to_owned();
    let mut blurhash = valid_imeta_tag();
    blurhash.push("blurhash LEHV6nWB2yk8pyo0adR*.7kCMdnj".to_owned());
    let mut bare_field = valid_imeta_tag();
    bare_field.push("dim".to_owned());
    let mut locator_without_value = valid_imeta_tag();
    locator_without_value[2] = "locator blossom-v1".to_owned();
    let mut not_imeta = valid_imeta_tag();
    not_imeta[0] = "notimeta".to_owned();

    for (label, tag, expected) in [
        ("missing version", missing_version, UnsupportedFormat),
        ("unknown version", unknown_version, UnsupportedFormat),
        ("duplicate media type", duplicate_media_type, DuplicateField),
        ("duplicate version", duplicate_version, DuplicateField),
        ("missing nonce", missing_nonce, MissingField),
        ("missing locator", missing_locator, MissingField),
        ("non-hex hash", bad_hash, MalformedField),
        ("blurhash present", blurhash, MalformedField),
        ("field without value", bare_field, InvalidStructure),
        (
            "locator without value",
            locator_without_value,
            InvalidStructure,
        ),
        ("not an imeta tag", not_imeta, InvalidStructure),
    ] {
        let rejection = parse_media_attachment(&tag, None, false)
            .err()
            .unwrap_or_else(|| panic!("{label}: tag must be rejected"));
        assert_eq!(rejection.kind, expected, "{label}: {rejection:?}");
        assert!(
            !rejection.detail.is_empty(),
            "{label}: detail must be presentable"
        );
    }
}

#[test]
fn typed_rejection_converts_to_app_error_without_losing_the_reason() {
    let mut missing_nonce = valid_imeta_tag();
    missing_nonce.retain(|field| !field.starts_with("nonce "));

    let rejection = parse_media_attachment(&missing_nonce, None, false).unwrap_err();
    let err: AppError = rejection.clone().into();

    assert!(matches!(&err, AppError::MediaAttachmentRejected(wrapped) if *wrapped == rejection));
    assert!(err.to_string().contains("nonce"), "{err}");
    assert_eq!(
        media_attachment_from_imeta_tag(&missing_nonce, None, false)
            .unwrap_err()
            .to_string(),
        err.to_string(),
        "the AppError entry point must report the identical rejection"
    );
}

#[test]
fn media_attachment_outcomes_preserve_position_and_skip_non_imeta_tags() {
    let mut broken = valid_imeta_tag();
    broken.retain(|field| !field.starts_with("nonce "));
    let tags = vec![
        vec!["p".to_owned(), "aa".repeat(32)],
        valid_imeta_tag(),
        broken,
        valid_v2_imeta_tag(),
        vec!["q".to_owned(), "bb".repeat(32)],
    ];

    let outcomes = media_attachment_outcomes_from_tags(&tags, Some(7), false);

    assert_eq!(
        outcomes.len(),
        3,
        "only imeta tags are attachments: {outcomes:?}"
    );
    match &outcomes[0] {
        MediaAttachmentOutcome::Accepted {
            attachment_index,
            reference,
        } => {
            assert_eq!(*attachment_index, 0);
            assert_eq!(reference.file_name, "diagram.png");
            assert_eq!(reference.source_epoch, 7);
        }
        other => panic!("first attachment must be accepted, got {other:?}"),
    }
    match &outcomes[1] {
        MediaAttachmentOutcome::Rejected {
            attachment_index,
            rejection,
        } => {
            assert_eq!(*attachment_index, 1);
            assert_eq!(rejection.kind, MediaAttachmentRejectionKind::MissingField);
            assert!(rejection.detail.contains("nonce"));
        }
        other => panic!("second attachment must be rejected, got {other:?}"),
    }
    match &outcomes[2] {
        MediaAttachmentOutcome::Accepted {
            attachment_index,
            reference,
        } => {
            assert_eq!(*attachment_index, 2);
            assert_eq!(reference.version, ENCRYPTED_MEDIA_FORMAT_V2);
        }
        other => panic!("third attachment must be accepted, got {other:?}"),
    }
    // A message with no imeta tags has no attachments and no rejections.
    assert!(media_attachment_outcomes_from_tags(&tags[..1], Some(7), false).is_empty());
}

#[test]
fn media_attachment_outcomes_from_media_json_report_undecodable_entries() {
    let media = serde_json::json!({
        "imeta": [
            valid_imeta_tag(),
            42,
            ["notimeta", "m image/png"],
            legacy_mip04_tag(false),
        ]
    });

    let outcomes = media_attachment_outcomes_from_media_json(Some(&media), Some(5), false);

    assert_eq!(outcomes.len(), 4);
    assert!(matches!(
        &outcomes[0],
        MediaAttachmentOutcome::Accepted { attachment_index: 0, reference }
            if reference.source_epoch == 5
    ));
    assert!(matches!(
        &outcomes[1],
        MediaAttachmentOutcome::Rejected { attachment_index: 1, rejection }
            if rejection.kind == MediaAttachmentRejectionKind::InvalidStructure
    ));
    assert!(matches!(
        &outcomes[2],
        MediaAttachmentOutcome::Rejected { attachment_index: 2, rejection }
            if rejection.kind == MediaAttachmentRejectionKind::InvalidStructure
    ));
    assert!(matches!(
        &outcomes[3],
        MediaAttachmentOutcome::Rejected { attachment_index: 3, rejection }
            if rejection.kind == MediaAttachmentRejectionKind::UnsupportedFormat
    ));

    // No metadata, an object without an imeta list, or an empty imeta list
    // means no attachments.
    assert!(media_attachment_outcomes_from_media_json(None, Some(5), false).is_empty());
    for empty in [serde_json::json!({}), serde_json::json!({ "imeta": [] })] {
        assert!(
            media_attachment_outcomes_from_media_json(Some(&empty), Some(5), false).is_empty(),
            "{empty} must project as no attachments"
        );
    }
    // A present container that cannot be indexed (an imeta value that is not a
    // list, or a container that is not an object, which is how storage hands
    // through a corrupt column) is reported once so the host still learns the
    // row carried undisplayable media.
    for corrupt in [
        serde_json::json!({ "imeta": "nope" }),
        serde_json::json!([42]),
        serde_json::json!("broken"),
        serde_json::Value::Null,
        serde_json::Value::String("{not-json".to_owned()),
    ] {
        let outcomes = media_attachment_outcomes_from_media_json(Some(&corrupt), Some(5), false);
        assert!(
            matches!(
                outcomes.as_slice(),
                [MediaAttachmentOutcome::Rejected { attachment_index: 0, rejection }]
                    if rejection.kind == MediaAttachmentRejectionKind::InvalidStructure
            ),
            "{corrupt} must project as one undecodable attachment, got {outcomes:?}"
        );
    }
}

#[test]
fn media_attachment_outcomes_agree_between_tags_and_media_json() {
    // The storage row's `media.imeta` is exactly the message's imeta tags in
    // order, so both entry points must yield identical outcomes and indices.
    let mut broken = valid_v2_imeta_tag();
    broken.push("m image/jpeg".to_owned());
    let tags = vec![
        vec!["e".to_owned(), "cc".repeat(32)],
        valid_imeta_tag(),
        broken,
        valid_v2_imeta_tag(),
    ];
    let imeta: Vec<&Vec<String>> = tags
        .iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        .collect();
    let media = serde_json::json!({ "imeta": imeta });

    assert_eq!(
        media_attachment_outcomes_from_tags(&tags, Some(9), false),
        media_attachment_outcomes_from_media_json(Some(&media), Some(9), false),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ciphertext_mismatch_on_every_locator_is_a_download_failure_not_a_reference_error() {
    // The reference is structurally valid and its locator is fetchable; only
    // the bytes served do not verify. Per encrypted-media.md that is an
    // attachment-availability failure, which must not be reported to hosts as
    // an invalid reference.
    let body = b"integrity-valid ciphertext";
    let corrupt_url = spawn_http_response(http_ok_response(b"corrupt"));
    let reference = blob_reference_for_servers(body, &[corrupt_url]);
    let transport = download_transport();

    let err = fetch_blob(&reference, &transport)
        .await
        .expect_err("a blob that does not verify must fail the download");

    assert!(
        matches!(&err, AppError::MediaDownloadFailed(message) if message.contains("hash does not match")),
        "expected MediaDownloadFailed, got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transport_rejection_is_a_download_failure() {
    let body = b"never served";
    let missing_url = spawn_http_response(http_not_found_response());
    let reference = blob_reference_for_servers(body, &[missing_url]);
    let transport = download_transport();

    let err = fetch_blob(&reference, &transport)
        .await
        .expect_err("a 404 must fail the download");

    assert!(
        matches!(err, AppError::MediaDownloadFailed(_)),
        "expected MediaDownloadFailed, got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decryption_failure_is_a_download_failure_not_a_reference_error() {
    let (server, _received) = spawn_roundtrip_blob_server();
    let endpoints = [blossom_endpoint(server)];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let upload = upload_v2(media_upload_request(None), 42, &endpoints, &allowed)
        .await
        .expect("fixture upload should succeed");
    let transport = download_transport();
    let wrong_secret = [0x77_u8; 32];

    let err = download_encrypted_media_with_transport(
        upload.attachments[0].reference.clone(),
        MediaKey::EpochSecret(&wrong_secret),
        &endpoints,
        &allowed,
        &transport,
        None,
    )
    .await
    .expect_err("a wrong epoch secret cannot decrypt the blob");

    assert!(
        matches!(&err, AppError::MediaDownloadFailed(message) if message.contains("decryption")),
        "expected MediaDownloadFailed, got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attempted_download_failure_outranks_an_unusable_locator_in_either_order() {
    // A permitted server was contacted and answered 503; a sibling locator
    // commits to a different blob and is never dialed. The attachment's class
    // must be the retryable download failure whichever locator comes first,
    // because `MediaUnfetchable` promises hosts that nothing was dialed.
    assert_attempted_download_failure(
        download_transport(),
        Some("77".repeat(32)),
        "a 503 with no other usable locator must fail the download",
    )
    .await;
}

async fn assert_attempted_download_failure(
    transport: BlossomHttpTransport,
    other_hash: Option<String>,
    expectation: &str,
) {
    for other_first in [false, true] {
        let unavailable = spawn_http_response(http_status_response(503, "Service Unavailable"));
        let mut reference = blob_reference_for_servers(
            b"never served",
            &[unavailable, "https://media.example".into()],
        );
        if let Some(hash) = &other_hash {
            reference.locators[1].value = format!("https://media.example/{hash}.bin");
        }
        if other_first {
            reference.locators.reverse();
        }
        let err = fetch_blob(&reference, &transport)
            .await
            .expect_err(expectation);
        assert!(
            matches!(err, AppError::MediaDownloadFailed(_)),
            "other_first={other_first}: expected MediaDownloadFailed, got {err:?}"
        );
    }
}

fn private_address_resolver() -> DnsResolver {
    Arc::new(move |_domain, port| {
        Box::pin(async move { Ok(vec![format!("10.0.0.5:{port}").parse().unwrap()]) })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_destination_policy_rejection_is_unfetchable_not_a_download_failure() {
    // The locator's hostname passes the literal-host prefilter, but DNS resolves
    // it to a private address, so the dial policy refuses it before any request
    // is sent. That is the same verdict as a private-IP literal: unfetchable.
    let transport = BlossomHttpTransport::for_test_with_resolver(
        false,
        Duration::from_secs(60),
        Duration::from_secs(1),
        private_address_resolver(),
    );
    let reference = blossom_reference();

    let err = fetch_blob(&reference, &transport)
        .await
        .expect_err("a hostname resolving to a private address must not be fetched");

    assert!(
        matches!(&err, AppError::MediaUnfetchable(message) if message.contains("public unicast")),
        "expected MediaUnfetchable, got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_lookup_failure_is_a_download_failure() {
    let resolver: DnsResolver = Arc::new(move |_domain, _port| {
        Box::pin(async move { Err(AppError::BlobStore("media host DNS lookup failed".into())) })
    });
    let transport = BlossomHttpTransport::for_test_with_resolver(
        false,
        Duration::from_secs(60),
        Duration::from_secs(1),
        resolver,
    );
    let reference = blossom_reference();

    let err = fetch_blob(&reference, &transport)
        .await
        .expect_err("an unresolvable host cannot serve the blob");

    assert!(
        matches!(err, AppError::MediaDownloadFailed(_)),
        "expected MediaDownloadFailed, got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_refused_and_attempted_candidates_classify_as_a_download_failure() {
    // One locator is refused by destination policy (DNS -> private address),
    // the other is a permitted loopback server answering 503. Because a server
    // was contacted, the outcome is a download failure in either order.
    let transport = BlossomHttpTransport::for_test_with_resolver(
        true,
        Duration::from_secs(60),
        Duration::from_secs(1),
        private_address_resolver(),
    );
    assert_attempted_download_failure(transport, None, "neither candidate can serve the blob")
        .await;
}

/// Drive the bounded-redirect loop with a client factory that refuses the
/// hop at `refused_hop` the way DNS destination-policy validation does.
#[expect(
    clippy::disallowed_methods,
    reason = "the test client factory builds raw reqwest clients against local servers"
)]
async fn redirect_loop_with_policy_refusal_at(refused_hop: usize) -> AppError {
    let hash = valid_hash();
    let redirecting = spawn_http_response(http_redirect_response(&format!(
        "https://cdn.example/{hash}.bin"
    )));
    let start = Url::parse(&format!("{redirecting}/{hash}.bin")).unwrap();
    let mut hop = 0_usize;
    fetch_http_with_bounded_redirects(
        start,
        MAX_ENCRYPTED_MEDIA_BLOB_BYTES,
        tokio::time::Instant::now() + Duration::from_secs(5),
        Some(Duration::from_secs(5)),
        None,
        move |_url| {
            let this_hop = hop;
            hop += 1;
            async move {
                if this_hop == refused_hop {
                    Err(AppError::UnsafeMediaFetch(
                        "unsafe media host address: address is not public unicast".into(),
                    ))
                } else {
                    // The loop owns redirect handling, exactly like the pinned
                    // production clients, so the test client must not follow.
                    Ok(reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .no_proxy()
                        .build()
                        .unwrap())
                }
            }
        },
        |current, location| Ok(current.join(location).unwrap()),
    )
    .await
    .expect_err("a refused hop must fail the fetch")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_refusal_on_a_redirect_hop_is_a_download_failure_not_unfetchable() {
    // The origin server was contacted and answered with a redirect whose target
    // resolves to a forbidden address. Hosts must not be told nothing was
    // dialed: the server may redirect elsewhere or serve the blob on retry.
    let err = redirect_loop_with_policy_refusal_at(1).await;
    assert!(
        matches!(&err, AppError::BlobStore(message) if message.contains("after a permitted request")),
        "expected a transfer failure, got {err:?}"
    );
    assert!(
        matches!(
            media_download_failure(err),
            AppError::MediaDownloadFailed(_)
        ),
        "the encrypted-media path must classify it as a download failure"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_refusal_on_the_first_hop_stays_unfetchable() {
    let err = redirect_loop_with_policy_refusal_at(0).await;
    assert!(
        matches!(&err, AppError::UnsafeMediaFetch(_)),
        "an initial refusal means nothing was dialed, got {err:?}"
    );
    assert!(matches!(
        media_download_failure(err),
        AppError::MediaUnfetchable(_)
    ));
}

/// Shared runtime/media fixture: valid v2 ciphertext with a deterministic nonce.
pub(crate) fn attachment_worker_fixture(plaintext: &[u8]) -> (MediaAttachmentReference, Vec<u8>) {
    attachment_worker_fixture_with_secret(plaintext, &[7; 32])
}

/// `attachment_worker_fixture` encrypted under a caller-chosen epoch secret.
pub(crate) fn attachment_worker_fixture_with_secret(
    plaintext: &[u8],
    media_secret: &[u8],
) -> (MediaAttachmentReference, Vec<u8>) {
    let hash: [u8; 32] = Sha256::digest(plaintext).into();
    let mime = "application/octet-stream";
    let name = "fixture.bin";
    let nonce = [3; 12];
    let key =
        derive_media_file_key(media_secret, EncryptedMediaVersion::V2, &hash, mime, name).unwrap();
    let aad = media_aad(EncryptedMediaVersion::V2, &hash, mime, name);
    let mut encrypted = plaintext.to_vec();
    ChaCha20Poly1305::new_from_slice(&key)
        .unwrap()
        .encrypt_in_place((&nonce).into(), &aad, &mut encrypted)
        .unwrap();
    (
        MediaAttachmentReference {
            locators: vec![],
            ciphertext_sha256: hex::encode(Sha256::digest(&encrypted)),
            plaintext_sha256: hex::encode(hash),
            nonce_hex: hex::encode(nonce),
            file_name: name.into(),
            media_type: mime.into(),
            version: EncryptedMediaVersion::V2.as_str().into(),
            source_epoch: 3,
            source_epoch_identity: None,
            dim: None,
            thumbhash: None,
        },
        encrypted,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_attachment_classifies_integrity_and_streaming_size_failures_without_changing_explicit_limit()
 {
    let download = async |mut reference: MediaAttachmentReference,
                          response,
                          secret,
                          transport: BlossomHttpTransport| {
        let server = spawn_http_response(response);
        reference.locators = vec![MediaLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.into(),
            value: format!("{server}/{}", reference.ciphertext_sha256),
        }];
        download_encrypted_media_classified(
            reference,
            MediaKey::EpochSecret(&[secret; 32]),
            &[],
            &[BLOSSOM_LOCATOR_KIND_V1.into()],
            &transport,
            None,
        )
        .await
    };
    let (reference, body) = attachment_worker_fixture(b"authenticated plaintext");
    let corrupt = download(
        reference.clone(),
        http_ok_response(b"bad ciphertext"),
        7,
        BlossomHttpTransport::new(true),
    )
    .await;
    assert!(
        matches!(corrupt, Err(AttachmentDownloadFailure::Stop(AppError::MediaDownloadFailed(reason))) if reason == "encrypted blob hash does not match media reference")
    );
    let mut chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
        body.len()
    )
    .into_bytes();
    chunked.extend_from_slice(&body);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    for response in [http_ok_response(&body), chunked] {
        let limited = download(
            reference.clone(),
            response.clone(),
            7,
            BlossomHttpTransport::new(true).with_download_limit(32),
        )
        .await;
        assert!(
            matches!(limited, Err(AttachmentDownloadFailure::Stop(AppError::MediaDownloadFailed(reason))) if reason == "download exceeds 32 bytes")
        );
        let explicit = download(
            reference.clone(),
            response,
            7,
            BlossomHttpTransport::new(true),
        )
        .await
        .unwrap();
        assert_eq!(explicit.plaintext, b"authenticated plaintext");
    }

    let wrong_key = download(
        reference,
        http_ok_response(&body),
        8,
        BlossomHttpTransport::new(true),
    )
    .await;
    assert!(
        matches!(wrong_key, Err(AttachmentDownloadFailure::Stop(AppError::MediaDownloadFailed(reason))) if reason == "media decryption failed")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_attachment_stops_only_when_every_locator_reports_the_blob_missing() {
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.into()];
    let status = |line: &str| {
        format!("HTTP/1.1 {line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
    };
    let missing = || vec![status("404 Not Found")];
    let gone = || vec![status("410 Gone")];
    let limited = || vec![status("429 Too Many Requests")];
    // Server errors are retried once within the candidate.
    let unavailable = || vec![status("503 Service Unavailable"); 2];
    for (servers, expected_stop) in [
        (vec![missing()], true),
        (vec![gone()], true),
        (vec![missing(), gone()], true),
        (vec![limited()], false),
        (vec![vec![status("403 Forbidden")]], false),
        (vec![unavailable()], false),
        (vec![missing(), limited()], false),
        (vec![unavailable(), missing()], false),
    ] {
        let (mut reference, _) = attachment_worker_fixture(b"plaintext");
        reference.locators = servers
            .into_iter()
            .map(|responses| MediaLocator {
                kind: BLOSSOM_LOCATOR_KIND_V1.into(),
                value: format!(
                    "{}/{}",
                    spawn_http_responses(responses),
                    reference.ciphertext_sha256
                ),
            })
            .collect();
        let result = download_encrypted_media_classified(
            reference,
            MediaKey::EpochSecret(&[7; 32]),
            &[],
            &allowed,
            &BlossomHttpTransport::new(true),
            None,
        )
        .await;
        match result {
            Err(AttachmentDownloadFailure::Stop(_)) => assert!(expected_stop),
            Err(AttachmentDownloadFailure::Retry(_)) => assert!(!expected_stop),
            other => panic!("unexpected classification: {other:?}"),
        }
    }
}

#[test]
fn large_file_upload_deadline_allows_progress_at_mobile_upload_rates() {
    assert_eq!(
        super::blossom::file_upload_timeout(1024),
        Duration::from_secs(15 * 60)
    );
    assert_eq!(
        super::blossom::file_upload_timeout(758_000_016),
        Duration::from_secs(2892)
    );
    assert!(super::blossom::file_upload_timeout(900 * 1024 * 1024) >= Duration::from_secs(3600));
}

/// mdk#4199: a ratchet-tree upload holds its account's worker, so an
/// endpoint that takes the request and never answers fails it after a
/// minute, not the 15 minutes a media file may take.
#[tokio::test(start_paused = true)]
async fn a_ratchet_tree_upload_to_a_stalled_endpoint_gives_up_after_a_minute() {
    let (server, request_seen, release, stalled) = spawn_observed_http_response(Vec::new()).await;
    let ciphertext = bytes::Bytes::from_static(b"ratchet tree ciphertext");
    let blob_sha256: [u8; 32] = Sha256::digest(&ciphertext).into();
    let transport = BlossomHttpTransport::new(true);
    let started = tokio::time::Instant::now();

    let upload = super::blossom::upload_ratchet_tree_blob(
        &server,
        ciphertext,
        &blob_sha256,
        &[7; 32],
        &transport,
    );
    tokio::pin!(upload);
    // Keep virtual time frozen while the loopback TCP connect and HTTP request
    // headers finish so an idle paused runtime cannot auto-advance straight
    // into `MEDIA_HTTP_CONNECT_TIMEOUT` (5 s) before the endpoint accepts.
    drive_with_manual_time(async {
        tokio::select! {
            biased;
            result = &mut upload => panic!(
                "upload ended before the endpoint observed the request: {result:?}"
            ),
            seen = request_seen => seen.expect(
                "stalled endpoint task exited before observing the request"
            ),
        }
    })
    .await;
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "loopback connect and request headers must not advance virtual time"
    );

    let result = upload.await;
    stalled.abort();
    drop(release);

    assert!(
        matches!(result, Err(AppError::MediaUploadTimedOut)),
        "{result:?}"
    );
    let waited = started.elapsed();
    assert!(
        (Duration::from_secs(60)..Duration::from_secs(62)).contains(&waited),
        "{waited:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn file_upload_idle_watchdog_allows_setup_then_rejects_a_stalled_body() {
    let (progress, observer) = tokio::sync::watch::channel(0);
    let watchdog = tokio::spawn(super::blossom::upload_stalled(observer));
    tokio::task::yield_now().await;
    // Longer than the largest idle limit.
    tokio::time::advance(Duration::from_secs(125)).await;
    tokio::task::yield_now().await;
    assert!(
        !watchdog.is_finished(),
        "setup must use the request deadline"
    );
    progress.send_replace(1024);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(!watchdog.is_finished());
    progress.send_replace(1024);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(
        !watchdog.is_finished(),
        "body progress resets the idle clock"
    );
    let last_second = tokio::time::Instant::now();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), watchdog)
            .await
            .expect("idle deadline exceeded")
            .unwrap(),
        AppError::MediaUploadTimedOut
    ));
    assert!(
        (Duration::from_secs(1)..=Duration::from_millis(1001)).contains(&last_second.elapsed())
    );
}

/// A server that takes the request and never answers fails an in-memory
/// upload after the time its body needs, not after the transfer deadline.
#[tokio::test(start_paused = true)]
async fn a_stalled_byte_upload_ends_after_the_time_its_body_needs() {
    const MIB: u64 = 1024 * 1024;
    for (sent, seconds) in [(20 * 1024, 61), (3 * MIB, 108), (100 * MIB, 124)] {
        let (progress, observer) = tokio::sync::watch::channel(0);
        let stalled = tokio::spawn(super::blossom::upload_stalled(observer));
        tokio::task::yield_now().await;
        progress.send_replace(sent);
        let started = tokio::time::Instant::now();
        assert!(matches!(
            stalled.await.unwrap(),
            AppError::MediaUploadTimedOut
        ));
        let waited = started.elapsed();
        assert!(
            (Duration::from_secs(seconds)..Duration::from_secs(seconds + 1)).contains(&waited),
            "{sent} bytes: {waited:?}"
        );
    }
}

/// The server takes the whole body and never answers. The clock is paused from
/// then on, so it jumps to the first limit that ends the upload.
#[tokio::test]
async fn byte_upload_gives_up_on_a_server_that_never_answers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let silent = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut reader = tokio::io::BufReader::new(&mut socket);
        let headers = read_headers(&mut reader).await;
        read_upload_body(&mut reader, &headers).await;
        tokio::time::pause();
        (socket, tokio::time::Instant::now())
    });
    let error = upload_v2(
        media_upload_request(None),
        42,
        &[blossom_endpoint(server)],
        &["blossom-v1".to_owned()],
    )
    .await
    .unwrap_err();
    let (_socket, taken_at) = silent.await.unwrap();
    assert!(matches!(error, AppError::MediaUploadTimedOut), "{error}");
    // About 61 s. The last chunk left shortly before the clock was paused.
    let waited = taken_at.elapsed();
    assert!(
        (std::time::Duration::from_secs(50)..std::time::Duration::from_secs(120)).contains(&waited),
        "{waited:?}"
    );
}

/// Sticker-sized fetches share the media transfer bound: a body that keeps
/// progressing after candidate startup must not be cut off by that shorter
/// startup bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limited_fetch_survives_a_body_that_outlasts_candidate_startup() {
    let body = Arc::new(vec![7_u8; 64 * 1024]);
    let (url, _requests, server) =
        spawn_progressing_http_server(body.clone(), Duration::from_millis(900)).await;
    let transport = BlossomHttpTransport::for_test_with_transfer_timeout(
        true,
        Duration::from_secs(60),
        Duration::from_millis(200),
        Duration::from_secs(5),
    )
    .with_download_limit(1024 * 1024);

    let fetched = super::blossom::fetch_blossom_blob_limited_with_transport(
        &format!("{url}/blob"),
        &transport,
    )
    .await
    .expect("a progressing body inside the transfer bound completes");
    server.abort();
    assert_eq!(fetched, *body);
}

/// The overall deadline is the transfer bound, not a fixed startup interval.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limited_fetch_is_bounded_by_the_transport_transfer_deadline() {
    let body = Arc::new(vec![7_u8; 64 * 1024]);
    let (url, requests, server) =
        spawn_progressing_http_server(body, Duration::from_millis(900)).await;
    let transport = BlossomHttpTransport::for_test_with_transfer_timeout(
        true,
        Duration::from_secs(60),
        Duration::from_millis(200),
        Duration::from_millis(500),
    )
    .with_download_limit(1024 * 1024);

    let started = Instant::now();
    let result = super::blossom::fetch_blossom_blob_limited_with_transport(
        &format!("{url}/blob"),
        &transport,
    )
    .await;
    server.abort();
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert!(matches!(result, Err(AppError::BlobStore(detail)) if detail == "request timed out"));
    let elapsed = started.elapsed();
    assert!(
        (Duration::from_millis(500)..Duration::from_secs(2)).contains(&elapsed),
        "{elapsed:?}"
    );
}

/// The byte ceiling the transport carries is the one enforced on the body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limited_fetch_enforces_the_transport_download_limit() {
    let transport = BlossomHttpTransport::for_test_with_transfer_timeout(
        true,
        Duration::from_secs(60),
        Duration::from_millis(500),
        Duration::from_secs(5),
    )
    .with_download_limit(1024);

    for size in [1024, 1025] {
        let body = &[7_u8; 1025][..size];
        let (url, requests, server) = spawn_keep_alive_http_server(body, 1).await;
        let result = super::blossom::fetch_blossom_blob_limited_with_transport(
            &format!("{url}/blob"),
            &transport,
        )
        .await;
        server.abort();
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        if size == 1024 {
            assert_eq!(result.unwrap(), body);
        } else {
            assert!(
                matches!(result, Err(AppError::BlobStore(detail)) if detail == "download exceeds 1024 bytes")
            );
        }
    }
}

// Paused clock advances straight through the startup DNS bound without wall-clock waits.
#[tokio::test(start_paused = true)]
async fn blossom_upload_dns_lookup_times_out_at_startup_bound() {
    let never: super::blossom::DnsResolver = Arc::new(|_, _| Box::pin(std::future::pending()));
    let bound = super::blossom::BLOSSOM_CANDIDATE_STARTUP_TIMEOUT;
    let transport =
        BlossomHttpTransport::for_test_with_resolver(true, Duration::from_secs(60), bound, never);
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];

    let started = tokio::time::Instant::now();
    let error = upload_v1(
        &transport,
        &[],
        Some("http://localhost:9".to_owned()),
        &allowed,
    )
    .await
    .expect_err("a stalled DNS lookup must fail at the startup bound");

    assert!(
        error.to_string().contains("media host DNS lookup failed"),
        "{error:?}"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= bound && elapsed < bound + Duration::from_secs(1),
        "elapsed={elapsed:?}"
    );
}

// Paused clock advances straight through one shared startup bound without wall-clock waits.
#[tokio::test(start_paused = true)]
async fn blossom_concurrent_same_origin_uploads_all_fail_within_one_startup_bound() {
    let lookups = Arc::new(AtomicUsize::new(0));
    let resolver_lookups = Arc::clone(&lookups);
    let never: super::blossom::DnsResolver = Arc::new(move |_, _| {
        resolver_lookups.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    });
    let bound = super::blossom::BLOSSOM_CANDIDATE_STARTUP_TIMEOUT;
    let transport =
        BlossomHttpTransport::for_test_with_resolver(true, Duration::from_secs(60), bound, never);
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];

    let started = tokio::time::Instant::now();
    let results = futures::future::join_all((0..4).map(|_| {
        upload_v1(
            &transport,
            &[],
            Some("http://localhost:9".to_owned()),
            &allowed,
        )
    }))
    .await;

    for result in results {
        let error = result.expect_err("each concurrent stalled DNS upload must fail at the bound");
        assert!(
            error.to_string().contains("media host DNS lookup failed"),
            "{error:?}"
        );
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= bound && elapsed < bound + Duration::from_secs(1),
        "concurrent same-origin uploads serialized past one startup bound: elapsed={elapsed:?}"
    );
    assert_eq!(
        lookups.load(Ordering::SeqCst),
        1,
        "expired lock waiters must not launch redundant DNS lookups"
    );
}

fn stalled_primary(bound: Duration) -> (BlossomHttpTransport, Arc<AtomicUsize>) {
    let stalled_lookups = Arc::new(AtomicUsize::new(0));
    let resolver_lookups = Arc::clone(&stalled_lookups);
    let resolver: super::blossom::DnsResolver = Arc::new(move |domain, _port| {
        assert_eq!(domain, "localhost", "only the stalled host should use DNS");
        resolver_lookups.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    });
    let transport = BlossomHttpTransport::for_test_with_resolver(
        true,
        Duration::from_secs(60),
        bound,
        resolver,
    );
    (transport, stalled_lookups)
}

fn assert_fallback(uploaded: &MediaUploadResult, succeeding: &str) {
    assert_eq!(uploaded.attachments.len(), 1);
    assert!(
        uploaded.attachments[0].reference.locators[0]
            .value
            .starts_with(succeeding),
        "{}",
        uploaded.attachments[0].reference.locators[0].value
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blossom_upload_fails_over_past_stalled_dns_host() {
    let (succeeding, _body) = spawn_hashing_upload_response("127.0.0.1", http_json_response("{}"));
    let (transport, stalled_lookups) = stalled_primary(Duration::from_millis(50));
    let endpoints = [
        blossom_endpoint("http://localhost:9".to_owned()),
        blossom_endpoint(succeeding.clone()),
    ];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];

    let result = upload_v1(&transport, &endpoints, None, &allowed)
        .await
        .expect("upload should fail over past the stalled DNS host");

    assert_eq!(
        stalled_lookups.load(Ordering::SeqCst),
        1,
        "upload must attempt DNS resolution for the stalled primary before failing over"
    );
    assert_fallback(&result, &succeeding);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blossom_concurrent_same_origin_uploads_both_fall_back_within_one_startup_bound() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fallback upload server");
    let succeeding = format!("http://{}", listener.local_addr().expect("server addr"));
    thread::spawn(move || {
        for _ in 0..2 {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            thread::spawn(move || {
                let mut stream = BufReader::new(stream);
                let mut content_length = 0_u64;
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line
                        .strip_prefix("content-length:")
                        .or_else(|| line.strip_prefix("Content-Length:"))
                    {
                        content_length = value.trim().parse::<u64>().unwrap_or(0);
                    }
                }
                let mut remaining = content_length;
                let mut buffer = [0_u8; 8 * 1024];
                while remaining > 0 {
                    let take = remaining.min(buffer.len() as u64) as usize;
                    if stream.read_exact(&mut buffer[..take]).is_err() {
                        return;
                    }
                    remaining -= take as u64;
                }
                let _ = stream.get_mut().write_all(&http_json_response("{}"));
            });
        }
    });
    let bound = Duration::from_secs(1);
    let (transport, stalled_lookups) = stalled_primary(bound);
    let endpoints = [
        blossom_endpoint("http://localhost:9".to_owned()),
        blossom_endpoint(succeeding.clone()),
    ];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];

    let started = tokio::time::Instant::now();
    let (first, second) = tokio::join!(
        upload_v1(&transport, &endpoints, None, &allowed),
        upload_v1(&transport, &endpoints, None, &allowed),
    );
    let elapsed = started.elapsed();

    for result in [first, second] {
        let uploaded = result.expect("concurrent upload should fail over to fallback server");
        assert_fallback(&uploaded, &succeeding);
    }
    // On a real clock two joined tasks can straddle a millisecond timer tick
    // and start a second lookup just before the second deadline expires; the
    // paused-clock test above asserts the exact single-lookup invariant.
    let lookup_count = stalled_lookups.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&lookup_count),
        "expected at least one stalled lookup and no unbounded retry loop, got {lookup_count}"
    );
    assert!(
        elapsed >= bound && elapsed < bound * 2,
        "both concurrent uploads must fall back within one startup budget: elapsed={elapsed:?}"
    );
}

// Current-thread runtime allows pausing and advancing the clock after the OS lookup thread enters.
#[tokio::test(flavor = "current_thread")]
async fn blossom_dns_pool_bounds_stalled_lookups_and_skips_expired_waiters() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let lookup_calls = Arc::clone(&calls);
    let pool = super::BoundedDnsLookupPool::new_with_lookup(
        1,
        Arc::new(move |_domain, port| {
            let call = lookup_calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                if let Some(tx) = entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().unwrap().recv();
            }
            Ok(vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))])
        }),
    );

    // Wait for the OS thread to enter the injected lookup before advancing the
    // deadline so a slow scheduler cannot drop the caller before entry.
    let lookup_bound = Duration::from_secs(10);
    let pool1 = pool.clone();
    let task1 = tokio::spawn(async move {
        pool1
            .lookup(
                "stalled.example".into(),
                443,
                tokio::time::Instant::now() + lookup_bound,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .expect("first lookup entered its OS thread")
        .expect("entry channel did not drop");

    tokio::time::pause();
    tokio::time::advance(lookup_bound + Duration::from_secs(1)).await;
    tokio::time::resume();

    let err1 = tokio::time::timeout(Duration::from_secs(5), task1)
        .await
        .expect("held lookup timed out after deadline advance")
        .expect("lookup1 task joined")
        .expect_err("held lookup must time out");
    assert!(
        err1.to_string().contains("media host DNS lookup failed"),
        "{err1:?}"
    );

    // While lookup 1 is still stuck in the OS thread, the single permit stays
    // occupied and lookup 2 expires in the queue without starting.
    let pool2 = pool.clone();
    let task2 = tokio::spawn(async move {
        pool2
            .lookup(
                "queued-expired.example".into(),
                443,
                tokio::time::Instant::now() + lookup_bound,
            )
            .await
    });
    tokio::task::yield_now().await;
    tokio::time::pause();
    tokio::time::advance(lookup_bound + Duration::from_secs(1)).await;
    tokio::time::resume();

    let err2 = tokio::time::timeout(Duration::from_secs(5), task2)
        .await
        .expect("queued lookup timed out after deadline advance")
        .expect("lookup2 task joined")
        .expect_err("queued lookup must time out while pool permit is held");
    assert!(
        err2.to_string().contains("media host DNS lookup failed"),
        "{err2:?}"
    );

    // Release lookup 1: expired lookup 2 must never run, and a fresh lookup 3
    // must acquire the freed permit and succeed.
    release_tx.send(()).unwrap();
    let addrs = pool
        .lookup(
            "fresh.example".into(),
            443,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("fresh lookup succeeds once held lookup exits");
    assert_eq!(
        addrs,
        vec![std::net::SocketAddr::from(([127, 0, 0, 1], 443))]
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "only the first and fresh lookups may run; the expired waiter must never start"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_dns_pool_exhaustion_does_not_block_blossom_lookups() {
    assert!(
        super::BoundedDnsLookupPool::blossom_and_profile_pools_are_distinct(),
        "production Blossom and profile-image DNS lookups must use separate bounded pools"
    );
    let (succeeding, _body) = spawn_hashing_upload_response("localhost", http_json_response("{}"));

    let (profile_entered_tx, profile_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let profile_entered_tx = Arc::new(std::sync::Mutex::new(Some(profile_entered_tx)));
    let (profile_release_tx, profile_release_rx) = std::sync::mpsc::channel::<()>();
    let profile_release_rx = Arc::new(std::sync::Mutex::new(profile_release_rx));
    let profile_pool = super::BoundedDnsLookupPool::new_with_lookup(
        1,
        Arc::new(move |_domain, _port| {
            if let Some(tx) = profile_entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = profile_release_rx.lock().unwrap().recv();
            Ok(Vec::new())
        }),
    );
    let blossom_pool = super::BoundedDnsLookupPool::new_with_lookup(
        1,
        Arc::new(move |_domain, port| Ok(vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))])),
    );

    let transport = BlossomHttpTransport::for_test_with_resolvers(
        true,
        Duration::from_secs(60),
        Duration::from_secs(5),
        blossom_pool.resolver(Duration::from_secs(5)),
        profile_pool.resolver(Duration::from_secs(30)),
    );

    // Exhaust the 1-permit profile DNS pool and confirm its OS thread is
    // actively holding the only permit before starting the Blossom upload.
    let profile_transport = transport.clone();
    let profile_task = tokio::spawn(async move {
        super::blossom::fetch_profile_image_with_transport_and_origins(
            "https://stalled-avatar.example/pic.jpg",
            1024,
            &profile_transport,
            None,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), profile_entered_rx)
        .await
        .expect("profile lookup entered its OS thread")
        .expect("profile entry channel did not drop");

    // While the profile DNS pool has zero free permits, a Blossom upload that
    // requires DNS resolution must still succeed immediately on its own pool.
    let endpoints = [blossom_endpoint(succeeding)];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let uploaded = tokio::time::timeout(
        Duration::from_secs(5),
        upload_v1(&transport, &endpoints, None, &allowed),
    )
    .await
    .expect("Blossom DNS resolution must not wait behind an exhausted profile DNS pool")
    .expect("Blossom upload should succeed on its own DNS pool");
    assert_eq!(uploaded.attachments.len(), 1);

    let _ = profile_release_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), profile_task)
        .await
        .expect("profile task exited after release");
}

/// mdk#5255: `fetch_encrypted_media_blob` classifies trusted HTTP 404 as
/// `UntrustedHost { missing_on_trusted: true }`, while HTTP 410 and corrupted
/// ciphertext (integrity mismatch) set `missing_on_trusted: false`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_encrypted_media_blob_distinguishes_trusted_404_from_410_and_integrity_mismatch() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn serve_fixed(response: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(&response).await;
            }
        });
        (origin, handle)
    }

    let transport = BlossomHttpTransport::new(true);
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let expected_cipher = b"authentic-encrypted-payload";
    let cipher_hash = hex::encode(sha2::Sha256::digest(expected_cipher));
    let reference = MediaAttachmentReference {
        version: ENCRYPTED_MEDIA_VERSION.to_owned(),
        file_name: "clip.mp4".into(),
        media_type: "video/mp4".into(),
        plaintext_sha256: hex::encode([0x11u8; 32]),
        ciphertext_sha256: cipher_hash.clone(),
        nonce_hex: hex::encode([0x22u8; 12]),
        dim: None,
        thumbhash: None,
        locators: vec![MediaLocator {
            kind: BLOSSOM_LOCATOR_KIND_V1.into(),
            value: format!("http://127.0.0.1:9/{cipher_hash}.bin"),
        }],
        source_epoch: 1,
        source_epoch_identity: None,
    };

    let (origin_404, server_404) =
        serve_fixed(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    let err_404 = fetch_encrypted_media_blob(
        &reference,
        &[blossom_endpoint(origin_404)],
        &[],
        false,
        &allowed,
        &transport,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err_404,
            AttachmentDownloadFailure::UntrustedHost {
                missing_on_trusted: true,
                ..
            }
        ),
        "trusted HTTP 404 must report missing_on_trusted = true, got {err_404:?}"
    );
    server_404.abort();

    let (origin_410, server_410) =
        serve_fixed(b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    let err_410 = fetch_encrypted_media_blob(
        &reference,
        &[blossom_endpoint(origin_410)],
        &[],
        false,
        &allowed,
        &transport,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err_410,
            AttachmentDownloadFailure::UntrustedHost {
                missing_on_trusted: false,
                ..
            }
        ),
        "trusted HTTP 410 must report missing_on_trusted = false, got {err_410:?}"
    );
    server_410.abort();

    let corrupt_body = b"tampered-bytes";
    let corrupt_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        corrupt_body.len()
    );
    let mut corrupt_wire = corrupt_resp.into_bytes();
    corrupt_wire.extend_from_slice(corrupt_body);
    let (origin_corrupt, server_corrupt) = serve_fixed(corrupt_wire).await;
    let err_corrupt = fetch_encrypted_media_blob(
        &reference,
        &[blossom_endpoint(origin_corrupt)],
        &[],
        false,
        &allowed,
        &transport,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err_corrupt,
            AttachmentDownloadFailure::UntrustedHost {
                missing_on_trusted: false,
                ..
            }
        ),
        "trusted integrity mismatch must report missing_on_trusted = false, got {err_corrupt:?}"
    );
    server_corrupt.abort();
}

pub(super) fn open_test_v5_recorder(
    dir: &tempfile::TempDir,
) -> (std::path::PathBuf, marmot_forensics::SharedRecorder) {
    let path = dir.path().join("audit-v5.jsonl");
    let recorder = marmot_forensics::JsonlRecorder::open_v5_with_account_ref(
        &path,
        "11".repeat(16),
        Some("22".repeat(16)),
        marmot_forensics::v5::Producer {
            mdk_revision: None,
            build_profile: marmot_forensics::v5::BuildProfile::Debug,
            platform: marmot_forensics::v5::Platform::Other,
            host_build: None,
        },
    )
    .unwrap();
    (
        path,
        marmot_forensics::SharedRecorder::new(Box::new(recorder)),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_and_download_v5_audit_outcomes_omit_urls_filenames_and_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (audit_path, recorder) = open_test_v5_recorder(&dir);
    let group_hex = "ab".repeat(16);
    let audit = super::audit::AttachmentAuditRecorder::new(recorder.clone(), group_hex)
        .expect("v5 recorder must enable attachment audit");

    assert!(
        super::audit::AttachmentAuditRecorder::new(
            marmot_forensics::SharedRecorder::disabled(),
            "ab".repeat(16),
        )
        .is_none(),
        "disabled NoopRecorder must produce no attachment audit recorder"
    );

    let failing_server = spawn_http_response(http_status_response(500, "Internal Server Error"));
    let succeeding_server = spawn_http_response(http_json_response("{}"));
    let endpoints = [
        blossom_endpoint(failing_server.clone()),
        blossom_endpoint(succeeding_server.clone()),
    ];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let secret_filename = "confidential-audit-evidence.png";
    let secret_plaintext = b"TOP-SECRET-PLAINTEXT-PAYLOAD-4093".to_vec();
    let request = MediaUploadRequest {
        message_tags: Vec::new(),
        attachments: vec![MediaUploadAttachmentRequest {
            file_name: secret_filename.to_owned(),
            media_type: "image/png".to_owned(),
            plaintext: secret_plaintext.clone(),
            dim: None,
            thumbhash: None,
        }],
        caption: None,
        send: false,
        blossom_server: None,
    };

    let transport = BlossomHttpTransport::new(true);
    let (uploaded, _mirrors) = upload_encrypted_media_with_audit(
        request,
        42,
        &media_secret(),
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &endpoints,
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        Some(&audit),
    )
    .await
    .expect("fallback server should accept upload");
    assert_eq!(uploaded.attachments.len(), 1);

    // Pre-upload validation failure at encrypt stage.
    let empty_req = MediaUploadRequest {
        message_tags: Vec::new(),
        attachments: vec![MediaUploadAttachmentRequest {
            file_name: secret_filename.to_owned(),
            media_type: "image/png".to_owned(),
            plaintext: Vec::new(),
            dim: None,
            thumbhash: None,
        }],
        caption: None,
        send: false,
        blossom_server: None,
    };
    let err = upload_encrypted_media_with_audit(
        empty_req,
        42,
        &media_secret(),
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &endpoints,
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        Some(&audit),
    )
    .await
    .err()
    .expect("empty upload must fail");
    assert!(matches!(err, AppError::InvalidEncryptedMedia(_)));

    // Observed download failure against a 404 server.
    let missing_server = spawn_http_response(http_not_found_response());
    let obs = super::audit::new_download_observation(&recorder)
        .expect("v5 recorder must create download observation");
    let mut reference = uploaded.attachments[0].reference.clone();
    reference.locators = vec![MediaLocator {
        kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
        value: blossom::blossom_blob_url(&missing_server, &reference.ciphertext_sha256),
    }];
    let dl_err = download_encrypted_media_classified_with_policy_and_observation(
        reference,
        MediaKey::EpochSecret(&media_secret()),
        &[],
        &[],
        true,
        &allowed,
        &transport,
        None,
        Some(&obs),
    )
    .await
    .unwrap_err();
    let snap = super::audit::snapshot_download_observation(Some(&obs));
    let category =
        super::audit::classify_download_failure(&dl_err, snap.effective_failure_category());
    audit.record_download(
        snap.endpoint_url,
        marmot_forensics::AttachmentDownloadStatus::TerminalFailure,
        Some(category),
        snap.http_status,
        0,
        15,
    );

    let raw_log = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!raw_log.contains("http://"));
    assert!(!raw_log.contains(secret_filename));
    assert!(!raw_log.contains("image/png"));
    assert!(!raw_log.contains("TOP-SECRET-PLAINTEXT-PAYLOAD-4093"));
    assert!(!raw_log.contains(&hex::encode(media_secret())));
    assert!(!raw_log.contains("endpoint_url"));

    let mut upload_rows = Vec::new();
    let mut download_rows = Vec::new();
    for line in raw_log.lines() {
        let parsed = marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        match value["event"]["type"].as_str() {
            Some("attachment_upload_outcome") => upload_rows.push((parsed, value)),
            Some("attachment_download_outcome") => download_rows.push((parsed, value)),
            _ => {}
        }
    }

    assert_eq!(upload_rows.len(), 3);
    let expected_failing_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &super::audit::normalized_blossom_endpoint_url(&failing_server).unwrap(),
    )
    .unwrap();
    let expected_succeeding_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &super::audit::normalized_blossom_endpoint_url(&succeeding_server).unwrap(),
    )
    .unwrap();
    let expected_missing_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &super::audit::normalized_blossom_endpoint_url(&missing_server).unwrap(),
    )
    .unwrap();

    assert_eq!(upload_rows[0].1["event"]["stage"], "http");
    assert_eq!(upload_rows[0].1["event"]["outcome"], "failed");
    assert_eq!(
        upload_rows[0].1["event"]["failure_category"],
        "server_error"
    );
    assert_eq!(upload_rows[0].1["event"]["http_status_class"], "5xx");
    assert_eq!(
        upload_rows[0].1["event"]["endpoint_ref"],
        expected_failing_ref.as_str()
    );
    assert_eq!(
        upload_rows[0].1["event"]["byte_size_bucket"],
        "under_64_kib"
    );

    assert_eq!(upload_rows[1].1["event"]["stage"], "verify");
    assert_eq!(upload_rows[1].1["event"]["outcome"], "succeeded");
    assert_eq!(upload_rows[1].1["event"]["http_status_class"], "2xx");
    assert!(upload_rows[1].1["event"].get("failure_category").is_none());
    assert_eq!(
        upload_rows[1].1["event"]["endpoint_ref"],
        expected_succeeding_ref.as_str()
    );

    assert_eq!(upload_rows[2].1["event"]["stage"], "encrypt");
    assert_eq!(upload_rows[2].1["event"]["outcome"], "failed");
    assert_eq!(upload_rows[2].1["event"]["failure_category"], "validation");
    assert!(upload_rows[2].1["event"].get("endpoint_ref").is_none());
    assert!(upload_rows[2].1["event"].get("http_status_class").is_none());

    assert_eq!(download_rows.len(), 1);
    assert_eq!(download_rows[0].1["event"]["outcome"], "terminal_failure");
    assert_eq!(
        download_rows[0].1["event"]["failure_category"],
        "client_rejected"
    );
    assert_eq!(download_rows[0].1["event"]["http_status_class"], "4xx");
    assert_eq!(download_rows[0].1["event"]["retry_count"], 0);
    assert_eq!(
        download_rows[0].1["event"]["endpoint_ref"],
        expected_missing_ref.as_str()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirected_download_preserves_blossom_endpoint_ref_and_retry_clears_stale_status() {
    let dir = tempfile::tempdir().unwrap();
    let (audit_path, recorder) = open_test_v5_recorder(&dir);
    let audit = super::audit::AttachmentAuditRecorder::new(recorder.clone(), "cd".repeat(16))
        .expect("v5 recorder must enable attachment audit");

    // 1. Upload to Blossom server A, then download via server A redirecting to
    //    sharded CDN path on server B: upload and download MUST hash to the
    //    identical `endpoint_ref` for server A with zero hash/shard leakage.
    let (reference, encrypted_blob) = attachment_worker_fixture(b"redirect-endpoint-identity-4093");
    let cdn_server = spawn_http_response(http_ok_response(&encrypted_blob));
    let sharded_cdn_location = format!("{cdn_server}/uploads2/a/b/{}", reference.ciphertext_sha256);
    let blossom_server = spawn_http_responses(vec![
        http_json_response("{}"),
        http_redirect_response(&sharded_cdn_location),
    ]);
    let endpoints = [blossom_endpoint(blossom_server.clone())];
    let allowed = [BLOSSOM_LOCATOR_KIND_V1.to_owned()];
    let transport = BlossomHttpTransport::new(true);

    let (_uploaded, _mirrors) = upload_encrypted_media_with_audit(
        MediaUploadRequest {
            message_tags: Vec::new(),
            attachments: vec![MediaUploadAttachmentRequest {
                file_name: "fixture.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                plaintext: b"redirect-endpoint-identity-4093".to_vec(),
                dim: None,
                thumbhash: None,
            }],
            caption: None,
            send: false,
            blossom_server: None,
        },
        3,
        &[7; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &endpoints,
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        Some(&audit),
    )
    .await
    .expect("upload to blossom_server succeeds");

    let mut redirect_reference = reference.clone();
    redirect_reference.locators = vec![MediaLocator {
        kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
        value: format!(
            "{blossom_server}/blobs/{}/download",
            reference.ciphertext_sha256
        ),
    }];
    let obs = super::audit::new_download_observation(&recorder).unwrap();
    let downloaded = download_encrypted_media_classified_with_policy_and_observation(
        redirect_reference,
        MediaKey::EpochSecret(&[7; 32]),
        &[],
        &[],
        true,
        &allowed,
        &transport,
        None,
        Some(&obs),
    )
    .await
    .expect("redirected download succeeds");
    assert_eq!(downloaded.plaintext, b"redirect-endpoint-identity-4093");

    let snap = super::audit::snapshot_download_observation(Some(&obs));
    audit.record_download(
        snap.endpoint_url,
        marmot_forensics::AttachmentDownloadStatus::Completed,
        None,
        snap.http_status,
        0,
        12,
    );

    let raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!raw.contains(&reference.ciphertext_sha256));
    assert!(!raw.contains("uploads2"));
    let rows: Vec<serde_json::Value> = raw
        .lines()
        .filter_map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            matches!(
                v["event"]["type"].as_str(),
                Some("attachment_upload_outcome" | "attachment_download_outcome")
            )
            .then_some(v)
        })
        .collect();
    assert_eq!(rows.len(), 2);
    let expected_blossom_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &super::audit::normalized_blossom_endpoint_url(&blossom_server).unwrap(),
    )
    .unwrap();
    let unexpected_cdn_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &super::audit::normalized_blossom_endpoint_url(&cdn_server).unwrap(),
    )
    .unwrap();
    assert_ne!(expected_blossom_ref, unexpected_cdn_ref);
    assert_eq!(
        rows[0]["event"]["endpoint_ref"],
        expected_blossom_ref.as_str()
    );
    assert_eq!(
        rows[1]["event"]["endpoint_ref"],
        expected_blossom_ref.as_str(),
        "redirected download must keep the selected Blossom server endpoint_ref"
    );
    assert_eq!(rows[1]["event"]["http_status_class"], "2xx");

    // 2. In-place retry after HTTP 503 followed by connection refused must
    //    clear the stale 5xx status so it never pairs with a connect error.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let flaky_addr = listener.local_addr().unwrap();
    let flaky_server = format!("http://{flaky_addr}");
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(&http_status_response(503, "Service Unavailable"));
        }
        // Drop listener immediately so the in-place retry gets connection refused.
        drop(listener);
    });
    let mut flaky_reference = reference;
    flaky_reference.locators = vec![MediaLocator {
        kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
        value: blossom::blossom_blob_url(&flaky_server, &flaky_reference.ciphertext_sha256),
    }];
    let flaky_obs = super::audit::new_download_observation(&recorder).unwrap();
    let err = download_encrypted_media_classified_with_policy_and_observation(
        flaky_reference,
        MediaKey::EpochSecret(&[7; 32]),
        &[],
        &[],
        true,
        &allowed,
        &transport,
        None,
        Some(&flaky_obs),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, AttachmentDownloadFailure::Retry(_)));
    let flaky_snap = super::audit::snapshot_download_observation(Some(&flaky_obs));
    assert_eq!(
        flaky_snap.http_status, None,
        "in-place retry must clear stale 503 before the second attempt"
    );
    assert_eq!(
        flaky_snap.failure_category,
        Some(marmot_forensics::AttachmentFailureCategory::Connect)
    );
}

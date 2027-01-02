#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use super::*;
use crate::media::UploadRules;
use crate::media::file_transfer::MediaFileTransferProgress;
use crate::media::tests::{
    SignerReply, blossom_endpoint, media_upload_request, read_headers, read_upload_body, upload_v2,
};
use crate::runtime::account_worker::WorkerTaskScope;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use media_store::memory::MemoryCatalog;
use std::path::PathBuf;
use transport_nostr_peeler::MarmotNostrSigner;

fn store() -> (tempfile::TempDir, MemoryCatalog, MediaStore<MemoryCatalog>) {
    let directory = tempfile::tempdir().unwrap();
    let catalog = MemoryCatalog::default();
    let media = MediaStore::new(directory.path().join("media"), catalog.clone());
    (directory, catalog, media)
}

fn generated_source(directory: &Path, len: usize) -> (PathBuf, Vec<u8>) {
    let path = directory.join("source.bin");
    let plain = (0..len).map(|i| (i % 253) as u8).collect::<Vec<_>>();
    std::fs::write(&path, &plain).unwrap();
    (path, plain)
}

fn descriptor() -> OutgoingDescriptor {
    OutgoingDescriptor::new(
        "generated.bin".into(),
        "application/octet-stream",
        None,
        None,
        EncryptedMediaVersion::V2,
    )
    .unwrap()
}

/// Stages a generated file as slot `slot`'s upload.
fn stage_generated(
    catalog: &MemoryCatalog,
    media: &MediaStore<MemoryCatalog>,
    path: &Path,
    slot: u32,
) -> StagedSource {
    let control = Arc::new(MediaFileTransferControl::default());
    let source = HostSource::open(path, None, control).unwrap();
    let len = source.len();
    let (file, digest) = stage_host_source(media, &catalog.stage_target(slot), source).unwrap();
    descriptor().staged(file, len, digest)
}

fn wire_bytes(plain: &[u8], key: &[u8; 32], nonce: &[u8; 12], aad: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .encrypt(nonce.into(), Payload { msg: plain, aad })
        .unwrap()
}

#[test]
fn encrypting_reader_matches_the_in_memory_cipher_across_chunk_boundaries() {
    let key = [9u8; 32];
    let nonce = [7u8; 12];
    for len in [0, 1, 15, 16, 17, 65535, 65536, 65537, 131079] {
        let plain = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let expected = wire_bytes(&plain, &key, &nonce, b"aad");
        // Large reads, and reads smaller than a tag, give the same bytes.
        for read_size in [FILE_TRANSFER_BUFFER_BYTES * 2, 7] {
            let mut reader =
                EncryptingReader::new(plain.as_slice(), len as u64, &key, &nonce, b"aad").unwrap();
            let mut wire = Vec::new();
            let mut buffer = vec![0; read_size];
            loop {
                let read = reader.read(&mut buffer).unwrap();
                if read == 0 {
                    break;
                }
                wire.extend_from_slice(&buffer[..read]);
            }
            assert_eq!(wire, expected, "length {len}, reads of {read_size}");
        }
    }
}

#[test]
fn encrypting_reader_refuses_a_body_shorter_or_longer_than_declared() {
    let plain = [3u8; 100];
    let mut short = EncryptingReader::new(&plain[..], 101, &[1; 32], &[2; 12], b"").unwrap();
    assert!(std::io::copy(&mut short, &mut std::io::sink()).is_err());
    let mut long = EncryptingReader::new(&plain[..], 99, &[1; 32], &[2; 12], b"").unwrap();
    assert!(std::io::copy(&mut long, &mut std::io::sink()).is_err());
}

#[test]
fn host_sources_must_be_nonempty_regular_files_of_the_declared_length() {
    let directory = tempfile::tempdir().unwrap();
    let control = Arc::new(MediaFileTransferControl::default());
    let (path, _) = generated_source(directory.path(), 500);
    assert!(HostSource::open(&path, Some(501), control.clone()).is_err());
    assert_eq!(
        HostSource::open(&path, Some(500), control.clone())
            .unwrap()
            .len(),
        500
    );
    assert!(HostSource::open(directory.path(), None, control.clone()).is_err());
    let empty = directory.path().join("empty");
    std::fs::write(&empty, b"").unwrap();
    assert!(HostSource::open(&empty, None, control.clone()).is_err());
    let oversized = directory.path().join("oversized");
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(MAX_FILE_MEDIA_CIPHERTEXT_BYTES)
        .unwrap();
    assert!(HostSource::open(&oversized, None, control.clone()).is_err());
    #[cfg(unix)]
    {
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(HostSource::open(&link, None, control.clone()).is_err());
    }
    control.cancel();
    assert!(HostSource::open(&path, None, control).is_err());
}

#[test]
fn staging_a_host_file_reports_progress_and_a_cancelled_one_keeps_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, plain) = generated_source(directory.path(), 3 * FILE_TRANSFER_BUFFER_BYTES + 5);
    let control = Arc::new(MediaFileTransferControl::default());
    let source = HostSource::open(&path, None, control.clone()).unwrap();
    let (file, digest) = stage_host_source(&media, &catalog.stage_target(0), source).unwrap();
    assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&plain)));
    assert_eq!(control.processed_bytes(), plain.len() as u64);
    assert_eq!(
        control.progress(),
        MediaFileTransferProgress {
            phase: MediaFileTransferPhase::Preparing,
            phase_bytes: plain.len() as u64,
            phase_total_bytes: plain.len() as u64,
            attempt: 0,
        }
    );
    let mut staged = Vec::new();
    media
        .open_staged_reader(&file)
        .unwrap()
        .unwrap()
        .read_to_end(&mut staged)
        .unwrap();
    assert_eq!(staged, plain);

    let control = Arc::new(MediaFileTransferControl::default());
    let source = HostSource::open(&path, None, control.clone()).unwrap();
    control.cancel();
    assert!(stage_host_source(&media, &catalog.stage_target(1), source).is_err());
    assert_eq!(
        crate::tests::files_under(&media_root(&_store_dir)),
        1,
        "only the first staged file is on disk"
    );
}

fn media_root(directory: &tempfile::TempDir) -> PathBuf {
    directory.path().join("media")
}

/// Scripted Blossom PUT outcomes for fallback tests.
#[derive(Clone, Copy)]
enum Reply {
    Status(u16),
    Descriptor,
    DescriptorWithoutHash,
    DescriptorWrongSize,
    DescriptorWithFragment,
    DescriptorOverlong,
    DescriptorDotSegmentOverlong,
    /// `{}`: a server that omits every BUD-02 field.
    BareDescriptor,
}

/// One connection per scripted reply, in order. Every request body is read
/// completely and its SHA-256 reported, so tests can prove identical retries.
async fn scripted_upload_server(
    replies: Vec<Reply>,
) -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<(String, nostr::prelude::PublicKey)>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let received = serve_uploads(listener, replies);
    (url, received)
}

fn serve_uploads(
    listener: tokio::net::TcpListener,
    replies: Vec<Reply>,
) -> tokio::sync::mpsc::UnboundedReceiver<(String, nostr::prelude::PublicKey)> {
    serve_uploads_watched(listener, replies, || {})
}

/// [`serve_uploads`] that calls `watch` once it has a whole body, before it
/// answers.
fn serve_uploads_watched(
    listener: tokio::net::TcpListener,
    replies: Vec<Reply>,
    watch: impl Fn() + Send + 'static,
) -> tokio::sync::mpsc::UnboundedReceiver<(String, nostr::prelude::PublicKey)> {
    use tokio::io::AsyncWriteExt;
    let server_url = format!("http://{}", listener.local_addr().unwrap());
    let (bodies, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        for reply in replies {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut reader = tokio::io::BufReader::new(&mut socket);
            let headers = read_headers(&mut reader).await;
            assert!(headers.starts_with("PUT /upload "));
            let body = read_upload_body(&mut reader, &headers).await;
            let size = body.len();
            watch();
            let hash = hex::encode(Sha256::digest(&body));
            let author = crate::media::tests::blossom_upload_author(&headers, &server_url, &hash);
            let _ = bodies.send((hash.clone(), author));
            let (status, body) = match reply {
                Reply::Status(status) => (status, String::new()),
                Reply::Descriptor => (200, serde_json::json!({"url": format!("{server_url}/{hash}"), "sha256": hash, "size": size}).to_string()),
                Reply::DescriptorWithoutHash => (200, serde_json::json!({"url": format!("{server_url}/{hash}"), "size": size}).to_string()),
                Reply::DescriptorWrongSize => (200, serde_json::json!({"url": format!("{server_url}/{hash}"), "sha256": hash, "size": size + 1}).to_string()),
                Reply::DescriptorWithFragment => (200, serde_json::json!({"url": format!("{server_url}/{hash}#frag"), "sha256": hash, "size": size}).to_string()),
                Reply::DescriptorOverlong => (
                    200,
                    serde_json::json!({
                        "url": format!(
                            "{server_url}/{}/{hash}",
                            "a".repeat(cgka_traits::app_components::ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN)
                        ),
                        "sha256": hash,
                        "size": size
                    })
                    .to_string(),
                ),
                Reply::DescriptorDotSegmentOverlong => (
                    200,
                    serde_json::json!({
                        "url": format!(
                            "{server_url}/{}/{hash}",
                            "a/../".repeat(500)
                        ),
                        "sha256": hash,
                        "size": size
                    })
                    .to_string(),
                ),
                Reply::BareDescriptor => (200, "{}".to_owned()),
            };
            let _ = socket
                .write_all(format!("HTTP/1.1 {status} Scripted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
                .await;
        }
    });
    received
}

/// Uploads `sources` and waits for their copies, as the client does for a
/// small batch.
#[expect(
    clippy::too_many_arguments,
    reason = "takes what the upload it wraps takes"
)]
async fn upload_staged_and_mirror(
    media: &MediaStore<MemoryCatalog>,
    sources: Vec<StagedSource>,
    targets: &super::super::UploadTargets,
    source_epoch: u64,
    media_secret: &[u8; 32],
    policy: MediaOperationPolicy<'_>,
    transport: &BlossomHttpTransport,
    control: Arc<MediaFileTransferControl>,
    rules: UploadRules,
    tasks: &WorkerTaskScope,
) -> Result<MediaUploadResult, AppError> {
    let (result, mirrors) = upload_staged(
        media,
        sources,
        targets,
        source_epoch,
        media_secret,
        policy,
        transport,
        control.clone(),
        rules,
        tasks,
    )
    .await?;
    assert!(mirrors.settle(control, tasks).await?.is_none());
    Ok(result)
}

async fn upload_with(
    media: &MediaStore<MemoryCatalog>,
    servers: &[String],
    sources: Vec<StagedSource>,
    control: Arc<MediaFileTransferControl>,
) -> Result<MediaUploadResult, AppError> {
    upload_with_rules(media, servers, sources, control, UploadRules::File).await
}

async fn upload_with_rules(
    media: &MediaStore<MemoryCatalog>,
    servers: &[String],
    sources: Vec<StagedSource>,
    control: Arc<MediaFileTransferControl>,
    rules: UploadRules,
) -> Result<MediaUploadResult, AppError> {
    let allowed = ["blossom-v1".to_owned()];
    let targets = super::super::UploadTargets {
        primary: servers.to_vec(),
        mirror_trusted: Vec::new(),
    };
    upload_staged_and_mirror(
        media,
        sources,
        &targets,
        42,
        &[7u8; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &[],
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &BlossomHttpTransport::new(true),
        control,
        rules,
        &WorkerTaskScope::new(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staged_upload_fails_over_413_then_500_then_succeeds_with_identical_ciphertext() {
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, plain) = generated_source(directory.path(), 3 * FILE_TRANSFER_BUFFER_BYTES + 5);
    let staged = stage_generated(&catalog, &media, &path, 0);
    let file = staged.file;
    let (too_large, mut first) = scripted_upload_server(vec![Reply::Status(413)]).await;
    let (broken, mut second) = scripted_upload_server(vec![Reply::Status(500)]).await;
    let (healthy, mut third) = scripted_upload_server(vec![Reply::Descriptor]).await;
    let control = Arc::new(MediaFileTransferControl::default());
    let result = upload_with(
        &media,
        &[too_large, broken, healthy.clone()],
        vec![staged],
        control.clone(),
    )
    .await
    .unwrap();
    let reference = &result.attachments[0].reference;
    assert!(reference.locators[0].value.starts_with(&healthy));
    let bodies = [
        first
            .try_recv()
            .expect("first server must have received upload before failover"),
        second
            .try_recv()
            .expect("second server must have received upload before failover"),
        third
            .try_recv()
            .expect("third server must have received winning upload before return"),
    ];
    assert_eq!(bodies[0].0, reference.ciphertext_sha256);
    assert_eq!(bodies[1], bodies[0]);
    assert_eq!(bodies[2], bodies[0]);
    let digest = <[u8; 32]>::from(Sha256::digest(&plain));
    assert_eq!(reference.plaintext_sha256, hex::encode(digest));
    // The streamed body is exactly the in-memory cipher's wire bytes.
    let key = super::super::crypto::derive_media_file_key(
        &[7u8; 32],
        EncryptedMediaVersion::V2,
        &digest,
        "application/octet-stream",
        "generated.bin",
    )
    .unwrap();
    let nonce: [u8; 12] = hex::decode(&reference.nonce_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let aad = super::super::crypto::media_aad(
        EncryptedMediaVersion::V2,
        &digest,
        "application/octet-stream",
        "generated.bin",
    );
    assert_eq!(
        reference.ciphertext_sha256,
        hex::encode(Sha256::digest(wire_bytes(&plain, &key, &nonce, &aad)))
    );
    assert_eq!(
        result.attachments[0].encrypted_size_bytes,
        plain.len() as u64 + 16
    );
    assert!(control.processed_bytes() >= 2 * plain.len() as u64);
    assert_eq!(
        media.file_state(&file).unwrap(),
        Some(FileState::Staged),
        "the staged body stays for promotion"
    );
    assert_eq!(
        crate::tests::files_under(&media_root(&_store_dir)),
        1,
        "no ciphertext is written"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staged_upload_fails_over_missing_or_mismatched_descriptor_and_reports_all_failures() {
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), 1024);
    let (no_hash, _a) = scripted_upload_server(vec![Reply::DescriptorWithoutHash]).await;
    let (wrong_size, _b) = scripted_upload_server(vec![Reply::DescriptorWrongSize]).await;
    let (healthy, _c) = scripted_upload_server(vec![Reply::Descriptor]).await;
    let result = upload_with(
        &media,
        &[no_hash, wrong_size, healthy.clone()],
        vec![stage_generated(&catalog, &media, &path, 0)],
        Arc::default(),
    )
    .await
    .unwrap();
    assert!(
        result.attachments[0].reference.locators[0]
            .value
            .starts_with(&healthy)
    );

    let (first, _d) = scripted_upload_server(vec![Reply::Status(413)]).await;
    let (second, _e) = scripted_upload_server(vec![Reply::Status(500)]).await;
    let failure = upload_with(
        &media,
        &[first, second],
        vec![stage_generated(&catalog, &media, &path, 1)],
        Arc::default(),
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(&failure, AppError::BlobStore(detail) if detail.contains("server 1") && detail.contains("server 2")),
        "aggregate failure keeps per-server summaries"
    );
}

/// A server that refused the body, and one that is busy for a moment. Asked
/// again, the first would take the body, so an upload that repeats a refused
/// request ends there.
async fn refusing_and_busy_servers() -> (
    [String; 2],
    [tokio::sync::mpsc::UnboundedReceiver<(String, nostr::prelude::PublicKey)>; 2],
) {
    let (refusing, first) =
        scripted_upload_server(vec![Reply::Status(413), Reply::Descriptor]).await;
    let (busy, second) = scripted_upload_server(vec![Reply::Status(503), Reply::Descriptor]).await;
    ([refusing, busy], [first, second])
}

fn assert_only_the_busy_server_was_asked_again(
    reference: &crate::media::MediaAttachmentReference,
    servers: &[String; 2],
    received: &mut [tokio::sync::mpsc::UnboundedReceiver<(String, nostr::prelude::PublicKey)>; 2],
) {
    assert!(reference.locators[0].value.starts_with(&servers[1]));
    let refused = received[0].try_recv().expect("the first server was asked");
    assert!(
        received[0].try_recv().is_err(),
        "a refusal must not be repeated"
    );
    let busy = received[1].try_recv().expect("the second server was asked");
    let again = received[1]
        .try_recv()
        .expect("a busy server is asked again");
    assert_eq!(refused.0, reference.ciphertext_sha256);
    assert_eq!(busy, refused);
    assert_eq!(again, refused, "the same ciphertext and upload key");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staged_upload_asks_a_busy_server_again_with_identical_ciphertext() {
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), 1024);
    let (servers, mut received) = refusing_and_busy_servers().await;
    let result = upload_with(
        &media,
        &servers,
        vec![stage_generated(&catalog, &media, &path, 0)],
        Arc::default(),
    )
    .await
    .unwrap();
    assert_only_the_busy_server_was_asked_again(
        &result.attachments[0].reference,
        &servers,
        &mut received,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn byte_upload_asks_a_busy_server_again_with_identical_ciphertext() {
    let (servers, mut received) = refusing_and_busy_servers().await;
    let endpoints = servers.clone().map(blossom_endpoint);
    let result = upload_v2(
        media_upload_request(None),
        42,
        &endpoints,
        &["blossom-v1".to_owned()],
    )
    .await
    .unwrap();
    assert_only_the_busy_server_was_asked_again(
        &result.attachments[0].reference,
        &servers,
        &mut received,
    );
}

/// The wait for a silent server must not use up the time in which the next
/// one, busy for a moment, is asked again.
#[tokio::test]
async fn a_busy_server_is_asked_again_after_a_silent_one() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = format!("http://{}", listener.local_addr().unwrap());
    let _silent = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut reader = tokio::io::BufReader::new(&mut socket);
        let headers = read_headers(&mut reader).await;
        read_upload_body(&mut reader, &headers).await;
        // Past the idle limit of a small body, which is 61 s.
        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(62)).await;
        tokio::time::resume();
        std::future::pending::<()>().await;
    });
    let (busy, mut received) =
        scripted_upload_server(vec![Reply::Status(503), Reply::Descriptor]).await;
    let result = upload_v2(
        media_upload_request(None),
        42,
        &[silent, busy.clone()].map(blossom_endpoint),
        &["blossom-v1".to_owned()],
    )
    .await
    .unwrap();
    assert!(
        result.attachments[0].reference.locators[0]
            .value
            .starts_with(&busy)
    );
    assert_eq!(received.try_recv().unwrap(), received.try_recv().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_during_the_pause_asks_no_server_again() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), 1024);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let servers = [format!("http://{}", listener.local_addr().unwrap())];
    let (answered, mut answers) = tokio::sync::mpsc::unbounded_channel();
    let _busy = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = tokio::io::BufReader::new(&mut socket);
            let headers = read_headers(&mut reader).await;
            read_upload_body(&mut reader, &headers).await;
            socket
                .write_all(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            // The client hangs up once it has the answer: the pause begins.
            let _ = socket.read(&mut [0]).await;
            let _ = answered.send(());
        }
    });
    let control = Arc::new(MediaFileTransferControl::default());
    let (cancelled, cancelled_at) = tokio::join!(
        upload_with(
            &media,
            &servers,
            vec![stage_generated(&catalog, &media, &path, 0)],
            control.clone(),
        ),
        async {
            // Into the second pause, which lasts 3 s.
            for _ in 0..2 {
                tokio::time::timeout(Duration::from_secs(10), answers.recv())
                    .await
                    .expect("the busy server is asked twice")
                    .expect("the server answered");
            }
            control.cancel();
            tokio::time::Instant::now()
        }
    );
    assert!(
        matches!(cancelled, Err(AppError::InvalidEncryptedMedia(reason)) if reason == "media transfer cancelled")
    );
    assert!(
        cancelled_at.elapsed() < Duration::from_millis(1500),
        "a cancel must not wait for the pause to end"
    );
    assert!(answers.try_recv().is_err());
}

/// A host sees each attempt from its first byte on: the next server, the pause
/// before a busy server is asked again, that try and the deployment's copy.
/// The monotonic count shows none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn progress_starts_again_with_each_attempt() {
    use MediaFileTransferPhase::{Mirroring, Retrying, Uploading};
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), 3 * FILE_TRANSFER_BUFFER_BYTES + 5);
    let len = 3 * FILE_TRANSFER_BUFFER_BYTES as u64 + 5 + MEDIA_AEAD_TAG_BYTES;
    let control = Arc::new(MediaFileTransferControl::default());
    let (seen, mut seen_at) = tokio::sync::mpsc::unbounded_channel();
    let mut servers = Vec::new();
    for replies in [
        vec![Reply::Status(413)],
        vec![Reply::Status(503), Reply::Descriptor],
        vec![Reply::Descriptor],
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        servers.push(format!("http://{}", listener.local_addr().unwrap()));
        let (control, seen) = (control.clone(), seen.clone());
        serve_uploads_watched(listener, replies, move || {
            let _ = seen.send((control.progress(), control.processed_bytes()));
        });
    }
    let trusted = servers.pop().unwrap();
    let targets = super::super::UploadTargets {
        primary: servers,
        mirror_trusted: vec![trusted],
    };
    let allowed = ["blossom-v1".to_owned()];
    let (transport, tasks) = (BlossomHttpTransport::new(true), WorkerTaskScope::new());
    let upload = upload_staged_and_mirror(
        &media,
        vec![stage_generated(&catalog, &media, &path, 0)],
        &targets,
        42,
        &[7u8; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &[],
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        control.clone(),
        UploadRules::File,
        &tasks,
    );
    let mut phases = Vec::new();
    let result = {
        tokio::pin!(upload);
        loop {
            let now = control.progress();
            if phases.last() != Some(&(now.phase, now.attempt)) {
                phases.push((now.phase, now.attempt));
            }
            tokio::select! {
                biased;
                result = &mut upload => break result,
                () = tokio::task::yield_now() => {}
            }
        }
    };
    result.unwrap();

    let sent = |phase, attempt| MediaFileTransferProgress {
        phase,
        phase_bytes: len,
        phase_total_bytes: len,
        attempt,
    };
    for expected in [
        sent(Uploading, 1),
        sent(Uploading, 2),
        sent(Uploading, 3),
        sent(Mirroring, 1),
    ] {
        assert_eq!(seen_at.recv().await, Some((expected, 3 * len)));
    }
    assert!(phases.contains(&(Retrying, 2)), "{phases:?}");
}

/// A staged upload keeps the rules of the payload the host handed over: file
/// rules refuse a descriptor without `sha256` and `size`, while byte rules
/// accept it at the server's blob URL, as the first byte upload did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn byte_rules_accept_a_bare_descriptor_that_file_rules_refuse() {
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), 1024);
    let (bare, _a) = scripted_upload_server(vec![Reply::BareDescriptor]).await;
    let refused = upload_with_rules(
        &media,
        &[bare],
        vec![stage_generated(&catalog, &media, &path, 0)],
        Arc::default(),
        UploadRules::File,
    )
    .await
    .err()
    .unwrap();
    assert!(
        matches!(&refused, AppError::BlobStore(detail) if detail.contains("omitted size or hash")),
        "{refused:?}"
    );
    let (bare, _b) = scripted_upload_server(vec![Reply::BareDescriptor]).await;
    let result = upload_with_rules(
        &media,
        std::slice::from_ref(&bare),
        vec![stage_generated(&catalog, &media, &path, 1)],
        Arc::default(),
        UploadRules::Bytes,
    )
    .await
    .unwrap();
    let reference = &result.attachments[0].reference;
    assert_eq!(
        reference.locators[0].value,
        format!("{bare}/{}", reference.ciphertext_sha256)
    );
}

/// An account signer whose signature requests never answer, or, with a
/// `refusal`, fail with it at once. It counts the requests it gets.
#[derive(Debug)]
pub(crate) struct StubSigner {
    keys: nostr::prelude::Keys,
    refusal: Option<String>,
    /// Signature requests received so far.
    pub(crate) signs: std::sync::atomic::AtomicUsize,
}

impl StubSigner {
    /// A signer for `keys` that never answers, or fails with `refusal`.
    pub(crate) fn new(keys: &nostr::prelude::Keys, refusal: Option<String>) -> Self {
        Self {
            keys: keys.clone(),
            refusal,
            signs: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl MarmotNostrSigner for StubSigner {
    fn get_public_key(&self) -> SignerReply<'_, nostr::prelude::PublicKey> {
        MarmotNostrSigner::get_public_key(&self.keys)
    }

    fn sign_event(
        &self,
        _unsigned: nostr::prelude::UnsignedEvent,
    ) -> SignerReply<'_, nostr::prelude::Event> {
        self.signs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match &self.refusal {
            Some(refusal) => {
                let refusal = refusal.clone();
                Box::pin(
                    async move { Err(transport_nostr_peeler::MarmotSignerError::from(refusal)) },
                )
            }
            None => Box::pin(std::future::pending()),
        }
    }

    fn nip04_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> SignerReply<'a, String> {
        MarmotNostrSigner::nip04_encrypt(&self.keys, public_key, content)
    }

    fn nip04_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> SignerReply<'a, String> {
        MarmotNostrSigner::nip04_decrypt(&self.keys, public_key, payload)
    }

    fn nip44_encrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        content: &'a str,
    ) -> SignerReply<'a, String> {
        MarmotNostrSigner::nip44_encrypt(&self.keys, public_key, content)
    }

    fn nip44_decrypt<'a>(
        &'a self,
        public_key: &'a nostr::prelude::PublicKey,
        payload: &'a str,
    ) -> SignerReply<'a, String> {
        MarmotNostrSigner::nip44_decrypt(&self.keys, public_key, payload)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_upload_or_a_lost_staged_file_never_dials() {
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), 2048);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let servers = [format!("http://{}", listener.local_addr().unwrap())];
    let control = Arc::new(MediaFileTransferControl::default());
    control.cancel();
    let cancelled = upload_with(
        &media,
        &servers,
        vec![stage_generated(&catalog, &media, &path, 0)],
        control,
    )
    .await;
    assert!(
        matches!(cancelled, Err(AppError::InvalidEncryptedMedia(reason)) if reason == "media transfer cancelled")
    );
    let lost = stage_generated(&catalog, &media, &path, 1);
    std::fs::remove_file(media.path(&lost.file)).unwrap();
    let file = lost.file;
    let missing = upload_with(&media, &servers, vec![lost], Arc::default()).await;
    assert!(
        matches!(missing, Err(AppError::InvalidEncryptedMedia(reason)) if reason == "staged media unavailable")
    );
    assert_eq!(media.file_state(&file).unwrap(), Some(FileState::Lost));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn a_full_disk_refuses_staging_with_the_storage_full_error() {
    let (_store_dir, catalog, media) = store();
    media.simulate_full_disk_for_test(true);
    let error = stage_body(
        &media,
        &catalog.stage_target(0),
        &mut &[1u8; 10][..],
        10,
        &|| false,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        AppError::Storage(cgka_traits::StorageError::Capacity(_))
    ));
}

#[test]
fn staging_a_host_image_file_strips_exif_and_matches_plaintext_digest() {
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let jpeg =
        crate::media::tests::test_jpeg_with_exif_secret(6, b"GPS:37.3346,-122.0090;HostFile\0");
    let path = directory.path().join("photo.jpg");
    std::fs::write(&path, &jpeg).unwrap();

    let control = Arc::new(MediaFileTransferControl::default());
    let mut source = HostSource::open(&path, Some(jpeg.len() as u64), control.clone()).unwrap();
    let (plan, sanitized_len) = source.plan_sanitization().unwrap();
    assert!(sanitized_len < jpeg.len() as u64);
    let (file, staged_digest) =
        stage_host_source_with_plan(&media, &catalog.stage_target(0), source, plan).unwrap();
    assert_eq!(control.processed_bytes(), sanitized_len);

    let mut staged = Vec::new();
    media
        .open_staged_reader(&file)
        .unwrap()
        .unwrap()
        .read_to_end(&mut staged)
        .unwrap();
    assert_eq!(staged.len() as u64, sanitized_len);
    for secret in [
        b"GPS:37.3346" as &[u8],
        b"HostFile",
        b"SecretJpegComment",
        b"TrailingMotionSecret",
    ] {
        assert!(!staged.windows(secret.len()).any(|w| w == secret));
    }

    // `HostSource::plaintext_digest` (used for client-token replay) matches the
    // sanitized bytes staged into the media store.
    let replay_source = HostSource::open(&path, Some(jpeg.len() as u64), Arc::default()).unwrap();
    let (replay_len, replay_digest) = replay_source.plaintext_digest().unwrap();
    assert_eq!(replay_len, sanitized_len);
    assert_eq!(replay_digest, hex::encode(staged_digest));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_staged_fails_over_when_descriptor_url_fails_outbound_validation() {
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), 4096);
    for (idx, bad_reply) in [
        Reply::DescriptorWithFragment,
        Reply::DescriptorOverlong,
        Reply::DescriptorDotSegmentOverlong,
    ]
    .into_iter()
    .enumerate()
    {
        let staged = stage_generated(&catalog, &media, &path, idx as u32);
        let (bad_server, mut first) = scripted_upload_server(vec![bad_reply]).await;
        let (good_server, mut second) = scripted_upload_server(vec![Reply::Descriptor]).await;
        let control = Arc::new(MediaFileTransferControl::default());
        let result = upload_with(
            &media,
            &[bad_server, good_server.clone()],
            vec![staged],
            control,
        )
        .await
        .expect("file upload must fail over when descriptor URL fails outbound validation");
        let reference = &result.attachments[0].reference;
        assert!(
            reference.locators[0]
                .value
                .starts_with(&format!("{good_server}/")),
            "expected failover to good server, got {}",
            reference.locators[0].value
        );
        let first_put = first
            .try_recv()
            .expect("first server must have received upload before failover");
        let second_put = second
            .try_recv()
            .expect("second server must have received failover upload before return");
        assert_eq!(first_put, second_put);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_staged_mirrors_exact_ciphertext_and_key_to_first_trusted_server() {
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), FILE_TRANSFER_BUFFER_BYTES + 123);
    let staged = stage_generated(&catalog, &media, &path, 0);
    let (group_server, mut group_rx) = scripted_upload_server(vec![Reply::Descriptor]).await;
    let (failing_trusted, mut failing_rx) = scripted_upload_server(vec![Reply::Status(500)]).await;
    let (healthy_trusted, mut healthy_rx) = scripted_upload_server(vec![Reply::Descriptor]).await;
    let allowed = ["blossom-v1".to_owned()];
    let targets = super::super::UploadTargets {
        primary: vec![
            group_server.clone(),
            failing_trusted.clone(),
            healthy_trusted.clone(),
        ],
        mirror_trusted: vec![failing_trusted, healthy_trusted],
    };
    let control = Arc::new(MediaFileTransferControl::default());
    let result = upload_staged_and_mirror(
        &media,
        vec![staged],
        &targets,
        42,
        &[7u8; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &[],
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &BlossomHttpTransport::new(true),
        control,
        UploadRules::File,
        &WorkerTaskScope::new(),
    )
    .await
    .expect("file upload primary + best-effort mirror failover must succeed");

    let reference = &result.attachments[0].reference;
    assert!(
        reference.locators[0]
            .value
            .starts_with(&format!("{group_server}/"))
    );
    let primary_put = group_rx
        .try_recv()
        .expect("primary group upload must have completed before return");
    let mirror_fail_put = failing_rx
        .try_recv()
        .expect("first mirror server must have been attempted before return");
    let mirror_ok_put = healthy_rx
        .try_recv()
        .expect("second mirror server must have received mirrored blob before return");
    assert_eq!(primary_put.0, reference.ciphertext_sha256);
    assert_eq!(mirror_fail_put, primary_put);
    assert_eq!(mirror_ok_put, primary_put);
}

#[tokio::test(start_paused = true)]
async fn upload_staged_bounds_stalled_mirror_and_skips_it_for_rest_of_batch() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path_a, _) = generated_source(directory.path(), 4096);
    let (path_b, _) = generated_source(directory.path(), 4096);
    let staged_a = stage_generated(&catalog, &media, &path_a, 0);
    let staged_b = stage_generated(&catalog, &media, &path_b, 1);

    let (group_server, mut group_rx) =
        scripted_upload_server(vec![Reply::Descriptor, Reply::Descriptor]).await;
    let (healthy_mirror, mut healthy_rx) =
        scripted_upload_server(vec![Reply::Descriptor, Reply::Descriptor]).await;

    let stalled_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_mirror = format!("http://{}", stalled_listener.local_addr().unwrap());
    let stalled_hits = Arc::new(AtomicUsize::new(0));
    let stalled_hits_task = Arc::clone(&stalled_hits);
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let stalled_task = tokio::spawn(async move {
        let mut seen_tx = Some(seen_tx);
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = stalled_listener.accept().await {
            stalled_hits_task.fetch_add(1, Ordering::SeqCst);
            let _ = read_headers(&mut tokio::io::BufReader::new(&mut stream)).await;
            if let Some(tx) = seen_tx.take() {
                let _ = tx.send(());
            }
            held.push(stream);
        }
    });

    let allowed = ["blossom-v1".to_owned()];
    let targets = super::super::UploadTargets {
        primary: vec![
            group_server.clone(),
            stalled_mirror.clone(),
            healthy_mirror.clone(),
        ],
        mirror_trusted: vec![stalled_mirror, healthy_mirror],
    };
    let control = Arc::new(MediaFileTransferControl::default());
    let transport = BlossomHttpTransport::new(true);
    let tasks = WorkerTaskScope::new();
    let started = tokio::time::Instant::now();
    let upload = upload_staged_and_mirror(
        &media,
        vec![staged_a, staged_b],
        &targets,
        42,
        &[7u8; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &[],
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        control,
        UploadRules::File,
        &tasks,
    );
    tokio::pin!(upload);

    crate::media::tests::drive_with_manual_time(async {
        tokio::select! {
            biased;
            result = &mut upload => panic!("staged upload finished before stalled mirror was hit: {result:?}"),
            seen = seen_rx => seen.expect("stalled mirror exited before seeing request"),
        }
    })
    .await;
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(stalled_hits.load(Ordering::SeqCst), 1);

    // Advance past the per-attempt mirror deadline (10 s + 1 s for a 4 KiB body).
    tokio::time::advance(Duration::from_secs(12)).await;

    let result = crate::media::tests::drive_with_manual_time(upload)
        .await
        .expect("staged batch upload must succeed when mirror #1 stalls");
    let elapsed = started.elapsed();
    stalled_task.abort();

    assert_eq!(result.attachments.len(), 2);
    assert_eq!(elapsed, Duration::from_secs(12));
    assert_eq!(
        stalled_hits.load(Ordering::SeqCst),
        1,
        "stalled mirror must be skipped for the second staged attachment"
    );
    assert!(group_rx.try_recv().is_ok());
    assert!(group_rx.try_recv().is_ok());
    assert!(group_rx.try_recv().is_err());
    assert!(healthy_rx.try_recv().is_ok());
    assert!(healthy_rx.try_recv().is_ok());
    assert!(healthy_rx.try_recv().is_err());
}

/// Ciphertext one byte over what a batch waits for.
const BACKGROUND_COPY_LEN: usize =
    crate::media::mirror::FOREGROUND_MIRROR_MAX_BYTES as usize + 1 - 16;

/// A staged file uploaded to its group's server, with its copy still to come.
/// The trusted server listens but answers nothing until it is served.
struct CopyFixture {
    catalog: MemoryCatalog,
    _dirs: [tempfile::TempDir; 2],
    media: MediaStore<MemoryCatalog>,
    file: FileId,
    primary_put: (String, nostr::prelude::PublicKey),
    trusted: tokio::net::TcpListener,
    transport: BlossomHttpTransport,
    tasks: WorkerTaskScope,
    mirrors: crate::media::mirror::MirrorBatch,
}

async fn uploaded_with_copy_to_come(len: usize, rules: UploadRules) -> CopyFixture {
    let directory = tempfile::tempdir().unwrap();
    let (store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), len);
    let staged = stage_generated(&catalog, &media, &path, 0);
    let file = staged.file;
    let (group_server, mut group_rx) = scripted_upload_server(vec![Reply::Descriptor]).await;
    let trusted = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let transport = BlossomHttpTransport::new(true);
    let tasks = WorkerTaskScope::new();
    let allowed = ["blossom-v1".to_owned()];
    let (_, mirrors) = upload_staged(
        &media,
        vec![staged],
        &super::super::UploadTargets {
            primary: vec![group_server],
            mirror_trusted: vec![format!("http://{}", trusted.local_addr().unwrap())],
        },
        42,
        &[7u8; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &[],
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        Arc::default(),
        rules,
        &tasks,
    )
    .await
    .unwrap();
    CopyFixture {
        catalog,
        _dirs: [directory, store_dir],
        media,
        file,
        primary_put: group_rx.try_recv().unwrap(),
        trusted,
        transport,
        tasks,
        mirrors,
    }
}

/// mdk#5255: a large file is handed on while the trusted server has not even
/// answered. Its copy then arrives, with the same ciphertext and key, although
/// the staged file is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_file_does_not_wait_for_its_copy() {
    let fixture = uploaded_with_copy_to_come(BACKGROUND_COPY_LEN, UploadRules::File).await;
    let control = Arc::new(MediaFileTransferControl::default());
    let copying = fixture
        .mirrors
        .settle(control.clone(), &fixture.tasks)
        .await
        .unwrap()
        .expect("the copy runs in the background");

    let mut uploads = OutgoingUploads {
        handles: None,
        tasks: fixture.tasks.clone(),
        tokens: Vec::new(),
        mirror: None,
    };
    uploads.set_mirror(Some(copying));
    uploads.into_tokens();
    // Nothing the host still holds stops it.
    control.cancel();
    let target = fixture.catalog.stage_target(0);
    assert!(fixture.media.release_staged(&target, fixture.file).unwrap());
    assert!(
        fixture
            .media
            .open_staged_reader(&fixture.file)
            .unwrap()
            .is_none()
    );

    let mut copies = serve_uploads(fixture.trusted, vec![Reply::Descriptor]);
    assert_eq!(copies.recv().await.unwrap(), fixture.primary_put);
}

/// Released uploads take their copy with them, and a worker that ends does not
/// wait for one a server never answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_copy_ends_with_its_uploads_or_the_worker() {
    for worker_ends in [false, true] {
        let fixture = uploaded_with_copy_to_come(BACKGROUND_COPY_LEN, UploadRules::File).await;
        let copying = fixture
            .mirrors
            .settle(Arc::default(), &fixture.tasks)
            .await
            .unwrap();
        assert!(copying.is_some());
        let (held, _) = fixture.trusted.accept().await.unwrap();
        assert!(fixture.tasks.in_flight_count() > 0);
        let mut uploads = OutgoingUploads {
            handles: None,
            tasks: fixture.tasks.clone(),
            tokens: Vec::new(),
            mirror: None,
        };
        uploads.set_mirror(copying);
        // Well before the copy's own 30 s limit would end it.
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            if worker_ends {
                uploads.into_tokens();
                fixture.tasks.end().await;
            } else {
                uploads.release().await;
                while fixture.tasks.in_flight_count() > 0 {
                    tokio::task::yield_now().await;
                }
            }
        })
        .await
        .expect("the copy is stopped");
        drop(held);
    }
}

/// A small file, a payload handed over as bytes, and any batch while the
/// background slots are taken all wait for their copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn small_bytes_and_surplus_batches_wait_for_their_copy() {
    for (len, rules, slots_taken) in [
        (BACKGROUND_COPY_LEN - 1, UploadRules::File, false),
        (BACKGROUND_COPY_LEN, UploadRules::Bytes, false),
        (BACKGROUND_COPY_LEN, UploadRules::File, true),
    ] {
        let fixture = uploaded_with_copy_to_come(len, rules).await;
        let slots = slots_taken.then(|| {
            std::iter::from_fn(|| fixture.transport.background_mirror_slot()).collect::<Vec<_>>()
        });
        let mut copies = serve_uploads(fixture.trusted, vec![Reply::Descriptor]);
        let copying = fixture
            .mirrors
            .settle(Arc::default(), &fixture.tasks)
            .await
            .unwrap();
        assert!(copying.is_none());
        assert_eq!(copies.try_recv().unwrap(), fixture.primary_put);
        drop(slots);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mirror_puts_emit_v5_audit_rows_for_failed_and_succeeded_foreground_and_detached_mirrors() {
    let audit_dir = tempfile::tempdir().unwrap();
    let (audit_path, recorder) = crate::media::tests::open_test_v5_recorder(&audit_dir);
    let audit =
        super::super::audit::AttachmentAuditRecorder::new(recorder.clone(), "aa".repeat(16))
            .expect("v5 recorder enables attachment audit");

    // 1. Foreground mirror: primary succeeds, first mirror returns 503, second succeeds 200.
    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), 4096);
    let staged = stage_generated(&catalog, &media, &path, 0);
    let (primary_server, _primary_rx) = scripted_upload_server(vec![Reply::Descriptor]).await;
    let (failing_mirror, _fail_rx) = scripted_upload_server(vec![Reply::Status(503)]).await;
    let (ok_mirror, _ok_rx) = scripted_upload_server(vec![Reply::Descriptor]).await;
    let allowed = ["blossom-v1".to_owned()];
    let transport = BlossomHttpTransport::new(true);
    let tasks = WorkerTaskScope::new();
    let (_uploaded, mirrors) = upload_staged_with_audit(
        &media,
        vec![staged],
        &super::super::UploadTargets {
            primary: vec![primary_server.clone()],
            mirror_trusted: vec![failing_mirror.clone(), ok_mirror.clone()],
        },
        1,
        &[9u8; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &[],
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        Arc::default(),
        UploadRules::File,
        &tasks,
        Some(&audit),
    )
    .await
    .expect("primary upload succeeds");
    assert!(
        mirrors
            .settle(Arc::default(), &tasks)
            .await
            .expect("best-effort foreground mirror preserves success")
            .is_none()
    );

    // 2. Detached background mirror (>8 MiB): primary succeeds, first mirror fails 500,
    //    second succeeds 200 asynchronously after `let_go()`.
    let (bg_path, _) = generated_source(directory.path(), BACKGROUND_COPY_LEN);
    let bg_staged = stage_generated(&catalog, &media, &bg_path, 1);
    let (bg_primary, _bg_primary_rx) = scripted_upload_server(vec![Reply::Descriptor]).await;
    let (bg_fail_mirror, _bg_fail_rx) = scripted_upload_server(vec![Reply::Status(500)]).await;
    let bg_ok_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bg_ok_mirror = format!("http://{}", bg_ok_listener.local_addr().unwrap());
    let mut bg_ok_rx = serve_uploads(bg_ok_listener, vec![Reply::Descriptor]);
    let (_bg_uploaded, bg_mirrors) = upload_staged_with_audit(
        &media,
        vec![bg_staged],
        &super::super::UploadTargets {
            primary: vec![bg_primary.clone()],
            mirror_trusted: vec![bg_fail_mirror.clone(), bg_ok_mirror.clone()],
        },
        1,
        &[9u8; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &[],
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        Arc::default(),
        UploadRules::File,
        &tasks,
        Some(&audit),
    )
    .await
    .expect("large primary upload succeeds");
    let bg_handle = bg_mirrors
        .settle(Arc::default(), &tasks)
        .await
        .expect("detached mirror starts")
        .expect("large file runs mirror in background");
    bg_handle.let_go();
    // Wait for the detached mirror PUT to arrive and settle its audit row.
    tokio::time::timeout(std::time::Duration::from_secs(15), bg_ok_rx.recv())
        .await
        .expect("detached mirror reaches healthy server")
        .expect("detached mirror payload received");
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while tasks.in_flight_count() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("detached mirror task settles");
    tasks.end().await;

    let raw = std::fs::read_to_string(&audit_path).unwrap();
    let rows: Vec<serde_json::Value> = raw
        .lines()
        .filter_map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            (v["event"]["type"] == "attachment_upload_outcome").then_some(v)
        })
        .collect();
    assert_eq!(
        rows.len(),
        6,
        "expected 2 primary + 4 mirror rows: {rows:#?}"
    );

    let endpoint_ref = |url: &str| {
        marmot_forensics::v5::EndpointRef::from_normalized_url(
            &super::super::audit::normalized_blossom_endpoint_url(url).unwrap(),
        )
        .unwrap()
    };

    // Foreground: primary ok, mirror #1 503 failed, mirror #2 200 ok.
    assert_eq!(
        rows[0]["event"]["endpoint_ref"],
        endpoint_ref(&primary_server).as_str()
    );
    assert_eq!(rows[0]["event"]["outcome"], "succeeded");
    assert_eq!(
        rows[1]["event"]["endpoint_ref"],
        endpoint_ref(&failing_mirror).as_str()
    );
    assert_eq!(rows[1]["event"]["outcome"], "failed");
    assert_eq!(rows[1]["event"]["failure_category"], "server_error");
    assert_eq!(rows[1]["event"]["http_status_class"], "5xx");
    assert_eq!(
        rows[2]["event"]["endpoint_ref"],
        endpoint_ref(&ok_mirror).as_str()
    );
    assert_eq!(rows[2]["event"]["stage"], "verify");
    assert_eq!(rows[2]["event"]["outcome"], "succeeded");
    assert_eq!(rows[2]["event"]["http_status_class"], "2xx");

    // Detached background: primary ok, mirror #1 500 failed, mirror #2 200 ok.
    assert_eq!(
        rows[3]["event"]["endpoint_ref"],
        endpoint_ref(&bg_primary).as_str()
    );
    assert_eq!(rows[3]["event"]["outcome"], "succeeded");
    assert_eq!(
        rows[4]["event"]["endpoint_ref"],
        endpoint_ref(&bg_fail_mirror).as_str()
    );
    assert_eq!(rows[4]["event"]["outcome"], "failed");
    assert_eq!(rows[4]["event"]["failure_category"], "server_error");
    assert_eq!(rows[4]["event"]["http_status_class"], "5xx");
    assert_eq!(
        rows[5]["event"]["endpoint_ref"],
        endpoint_ref(&bg_ok_mirror).as_str()
    );
    assert_eq!(rows[5]["event"]["stage"], "verify");
    assert_eq!(rows[5]["event"]["outcome"], "succeeded");
    assert_eq!(rows[5]["event"]["http_status_class"], "2xx");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_start_upload_cancellation_records_no_endpoint_and_zero_http_duration() {
    let audit_dir = tempfile::tempdir().unwrap();
    let (audit_path, recorder) = crate::media::tests::open_test_v5_recorder(&audit_dir);
    let audit =
        super::super::audit::AttachmentAuditRecorder::new(recorder.clone(), "bb".repeat(16))
            .expect("v5 recorder enables attachment audit");

    let directory = tempfile::tempdir().unwrap();
    let (_store_dir, catalog, media) = store();
    let (path, _) = generated_source(directory.path(), 4096);
    let staged = stage_generated(&catalog, &media, &path, 0);
    let (retry_server, _retry_rx) = scripted_upload_server(vec![Reply::Status(503)]).await;
    let allowed = ["blossom-v1".to_owned()];
    let transport = BlossomHttpTransport::new(true);
    let tasks = WorkerTaskScope::new();

    // Cancel as soon as pass 1 enters retry backoff so the next HTTP attempt
    // never starts and records cancellation without an endpoint or HTTP duration.
    let control = Arc::new(MediaFileTransferControl::default());
    let watcher_control = control.clone();
    let cancel_task = tokio::spawn(async move {
        loop {
            if watcher_control.progress().phase == MediaFileTransferPhase::Retrying {
                watcher_control.cancel();
                return;
            }
            tokio::task::yield_now().await;
        }
    });
    let err = upload_staged_with_audit(
        &media,
        vec![staged],
        &super::super::UploadTargets {
            primary: vec![retry_server.clone()],
            mirror_trusted: vec![],
        },
        1,
        &[7u8; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &[],
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        control,
        UploadRules::File,
        &tasks,
        Some(&audit),
    )
    .await
    .err()
    .expect("cancelled upload must fail");
    assert!(matches!(err, AppError::InvalidEncryptedMedia(_)));
    cancel_task.await.unwrap();

    // Also verify pre-cancelled control before upload starts emits no endpoint and 0ms.
    let staged2 = stage_generated(&catalog, &media, &path, 1);
    let pre_cancelled = Arc::new(MediaFileTransferControl::default());
    pre_cancelled.cancel();
    let err2 = upload_staged_with_audit(
        &media,
        vec![staged2],
        &super::super::UploadTargets {
            primary: vec![retry_server],
            mirror_trusted: vec![],
        },
        1,
        &[7u8; 32],
        MediaOperationPolicy {
            version: EncryptedMediaVersion::V2,
            default_endpoints: &[],
            mirror_trusted_endpoints: &[],
            allowed_locator_kinds: &allowed,
            allow_loopback_http: true,
        },
        &transport,
        pre_cancelled,
        UploadRules::File,
        &tasks,
        Some(&audit),
    )
    .await
    .err()
    .expect("pre-cancelled upload must fail");
    assert!(matches!(err2, AppError::InvalidEncryptedMedia(_)));
    tasks.end().await;

    let raw = std::fs::read_to_string(&audit_path).unwrap();
    let rows: Vec<serde_json::Value> = raw
        .lines()
        .filter_map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            (v["event"]["type"] == "attachment_upload_outcome").then_some(v)
        })
        .collect();
    assert_eq!(
        rows.len(),
        3,
        "expected 503 + backoff cancel + pre-cancel rows: {rows:#?}"
    );
    assert_eq!(rows[0]["event"]["failure_category"], "server_error");
    assert_eq!(rows[1]["event"]["stage"], "http");
    assert_eq!(rows[1]["event"]["outcome"], "failed");
    assert_eq!(rows[1]["event"]["failure_category"], "cancelled");
    assert!(
        rows[1]["event"].get("endpoint_ref").is_none(),
        "pre-start HTTP cancellation must omit endpoint_ref: {}",
        rows[1]
    );
    assert_eq!(rows[1]["event"]["duration_ms"], 0);
    assert_eq!(rows[2]["event"]["stage"], "encrypt");
    assert_eq!(rows[2]["event"]["outcome"], "failed");
    assert_eq!(rows[2]["event"]["failure_category"], "cancelled");
    assert_eq!(rows[2]["event"]["duration_ms"], 0);
    assert!(
        rows[2]["event"].get("endpoint_ref").is_none(),
        "pre-start encrypt cancellation must omit endpoint_ref: {}",
        rows[2]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_mirror_cancellation_after_put_start_records_cancelled_audit_row() {
    use tokio::io::AsyncReadExt;

    for cancel_via_shutdown in [true, false] {
        let audit_dir = tempfile::tempdir().unwrap();
        let (audit_path, recorder) = crate::media::tests::open_test_v5_recorder(&audit_dir);
        let audit =
            super::super::audit::AttachmentAuditRecorder::new(recorder.clone(), "cc".repeat(16))
                .expect("v5 recorder enables attachment audit");

        let directory = tempfile::tempdir().unwrap();
        let (_store_dir, catalog, media) = store();
        let (bg_path, _) = generated_source(directory.path(), BACKGROUND_COPY_LEN);
        let bg_staged = stage_generated(&catalog, &media, &bg_path, 0);
        let (primary_server, _primary_rx) = scripted_upload_server(vec![Reply::Descriptor]).await;

        // Hold the mirror PUT connection open after reading request bytes so we
        // cancel the detached mirror strictly after the server has received PUT.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hold_mirror = format!("http://{}", listener.local_addr().unwrap());
        let (hit_tx, mut hit_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        let server_task = tokio::spawn(async move {
            let mut release_rx = release_rx;
            while let Ok((mut stream, _)) = listener.accept().await {
                let hit_tx = hit_tx.clone();
                let mut rx = release_rx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let _ = hit_tx.send(());
                    let _ = rx.wait_for(|done| *done).await;
                });
                let _ = &mut release_rx;
            }
        });

        let allowed = ["blossom-v1".to_owned()];
        let transport = BlossomHttpTransport::new(true);
        let tasks = WorkerTaskScope::new();
        let host_control = Arc::new(MediaFileTransferControl::default());
        let (_uploaded, mirrors) = upload_staged_with_audit(
            &media,
            vec![bg_staged],
            &super::super::UploadTargets {
                primary: vec![primary_server.clone()],
                mirror_trusted: vec![hold_mirror.clone()],
            },
            1,
            &[9u8; 32],
            MediaOperationPolicy {
                version: EncryptedMediaVersion::V2,
                default_endpoints: &[],
                mirror_trusted_endpoints: &[],
                allowed_locator_kinds: &allowed,
                allow_loopback_http: true,
            },
            &transport,
            host_control.clone(),
            UploadRules::File,
            &tasks,
            Some(&audit),
        )
        .await
        .expect("large primary upload succeeds");

        let bg_handle = mirrors
            .settle(host_control.clone(), &tasks)
            .await
            .expect("detached mirror starts")
            .expect("large file runs mirror in background");

        if cancel_via_shutdown {
            bg_handle.let_go();
            tokio::time::timeout(std::time::Duration::from_secs(10), hit_rx.recv())
                .await
                .expect("detached mirror reached hold server")
                .unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(10), tasks.end())
                .await
                .expect("worker shutdown cancels detached mirror promptly");
        } else {
            tokio::time::timeout(std::time::Duration::from_secs(10), hit_rx.recv())
                .await
                .expect("detached mirror reached hold server")
                .unwrap();
            host_control.cancel();
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while tasks.in_flight_count() > 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("host cancellation stops detached mirror promptly");
            drop(bg_handle);
            tasks.end().await;
        }

        let _ = release_tx.send(true);
        server_task.abort();

        let raw = std::fs::read_to_string(&audit_path).unwrap();
        let rows: Vec<serde_json::Value> = raw
            .lines()
            .filter_map(|line| {
                marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                (v["event"]["type"] == "attachment_upload_outcome").then_some(v)
            })
            .collect();
        assert_eq!(
            rows.len(),
            2,
            "cancel_via_shutdown={cancel_via_shutdown}: expected primary + cancelled mirror rows: {rows:#?}"
        );
        let mirror_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
            &super::super::audit::normalized_blossom_endpoint_url(&hold_mirror).unwrap(),
        )
        .unwrap();
        assert_eq!(rows[0]["event"]["outcome"], "succeeded");
        assert_eq!(rows[1]["event"]["endpoint_ref"], mirror_ref.as_str());
        assert_eq!(rows[1]["event"]["stage"], "http");
        assert_eq!(rows[1]["event"]["outcome"], "failed");
        assert_eq!(rows[1]["event"]["failure_category"], "cancelled");
        assert!(
            rows[1]["event"].get("http_status_class").is_none(),
            "cancelled mirror PUT without response must omit http_status_class: {}",
            rows[1]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_mirror_cancellation_records_single_cancelled_audit_row() {
    use tokio::io::AsyncReadExt;

    for cancel_via_shutdown in [true, false] {
        let audit_dir = tempfile::tempdir().unwrap();
        let (audit_path, recorder) = crate::media::tests::open_test_v5_recorder(&audit_dir);
        let audit =
            super::super::audit::AttachmentAuditRecorder::new(recorder.clone(), "dd".repeat(16))
                .expect("v5 recorder enables attachment audit");

        let directory = tempfile::tempdir().unwrap();
        let (_store_dir, catalog, media) = store();
        let (fg_path, _) = generated_source(directory.path(), 4096);
        let fg_staged = stage_generated(&catalog, &media, &fg_path, 0);
        let (primary_server, _primary_rx) = scripted_upload_server(vec![Reply::Descriptor]).await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hold_mirror = format!("http://{}", listener.local_addr().unwrap());
        let (hit_tx, mut hit_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        let server_task = tokio::spawn(async move {
            let mut release_rx = release_rx;
            while let Ok((mut stream, _)) = listener.accept().await {
                let hit_tx = hit_tx.clone();
                let mut rx = release_rx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let _ = hit_tx.send(());
                    let _ = rx.wait_for(|done| *done).await;
                });
                let _ = &mut release_rx;
            }
        });

        let allowed = ["blossom-v1".to_owned()];
        let transport = BlossomHttpTransport::new(true);
        let tasks = WorkerTaskScope::new();
        let host_control = Arc::new(MediaFileTransferControl::default());
        let (_uploaded, mirrors) = upload_staged_with_audit(
            &media,
            vec![fg_staged],
            &super::super::UploadTargets {
                primary: vec![primary_server.clone()],
                mirror_trusted: vec![hold_mirror.clone()],
            },
            1,
            &[9u8; 32],
            MediaOperationPolicy {
                version: EncryptedMediaVersion::V2,
                default_endpoints: &[],
                mirror_trusted_endpoints: &[],
                allowed_locator_kinds: &allowed,
                allow_loopback_http: true,
            },
            &transport,
            host_control.clone(),
            UploadRules::File,
            &tasks,
            Some(&audit),
        )
        .await
        .expect("small primary upload succeeds");

        let settle_tasks = tasks.clone();
        let settle_control = host_control.clone();
        let settle_task =
            tokio::spawn(async move { mirrors.settle(settle_control, &settle_tasks).await });

        tokio::time::timeout(std::time::Duration::from_secs(10), hit_rx.recv())
            .await
            .expect("foreground mirror reached hold server")
            .unwrap();

        if cancel_via_shutdown {
            tokio::time::timeout(std::time::Duration::from_secs(10), tasks.end())
                .await
                .expect("worker shutdown cancels foreground mirror promptly");
        } else {
            host_control.cancel();
        }

        let Err(err) = tokio::time::timeout(std::time::Duration::from_secs(10), settle_task)
            .await
            .expect("foreground mirror settles promptly after cancellation")
            .unwrap()
        else {
            panic!("cancelled foreground mirror must return cancelled error");
        };
        assert!(
            matches!(&err, crate::AppError::InvalidEncryptedMedia(msg) if msg.contains("cancelled")),
            "unexpected foreground mirror cancellation error: {err:?}"
        );
        if !cancel_via_shutdown {
            tasks.end().await;
        }

        let _ = release_tx.send(true);
        server_task.abort();

        let raw = std::fs::read_to_string(&audit_path).unwrap();
        let rows: Vec<serde_json::Value> = raw
            .lines()
            .filter_map(|line| {
                marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
                let v: serde_json::Value = serde_json::from_str(line).unwrap();
                (v["event"]["type"] == "attachment_upload_outcome").then_some(v)
            })
            .collect();
        assert_eq!(
            rows.len(),
            2,
            "cancel_via_shutdown={cancel_via_shutdown}: expected primary + single cancelled mirror row (no duplicate verify/cancelled): {rows:#?}"
        );
        let mirror_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
            &super::super::audit::normalized_blossom_endpoint_url(&hold_mirror).unwrap(),
        )
        .unwrap();
        assert_eq!(rows[0]["event"]["outcome"], "succeeded");
        assert_eq!(rows[1]["event"]["endpoint_ref"], mirror_ref.as_str());
        assert_eq!(rows[1]["event"]["stage"], "http");
        assert_eq!(rows[1]["event"]["outcome"], "failed");
        assert_eq!(rows[1]["event"]["failure_category"], "cancelled");
    }
}

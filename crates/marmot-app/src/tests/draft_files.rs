//! File-backed composer draft attachments through the public runtime
//! (mdk#3431): staged once from a host file, kept by id through text saves
//! and a restart, read back in chunks or a handoff, uploaded from MDK's own
//! copy and sent with the draft.

#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use super::*;
use sha2::{Digest, Sha256};

const RELAY: &str = "wss://relay.example";

fn open_app(dir: &std::path::Path) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        dir,
        RELAY,
        crate::MarmotAppConfig::default()
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec!["http://127.0.0.1:9".into()],
                ..crate::MarmotDeployment::neutral()
            })
            .with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()))
}

async fn group_fixture(app: &MarmotApp) -> GroupId {
    app.client("alice")
        .await
        .unwrap()
        .create_group("file-backed draft", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
}

fn file_request(path: &std::path::Path, len: u64) -> crate::MessageDraftAttachmentFileRequest {
    crate::MessageDraftAttachmentFileRequest {
        id: "video".into(),
        source_path: path.to_string_lossy().into_owned(),
        expected_size: Some(len),
        file_name: "clip.mp4".into(),
        // Not canonical: staging stores what the upload will describe.
        media_type: "Video/MP4".into(),
        dim: Some("640x360".into()),
        thumbhash: None,
        duration_seconds: Some(3.5),
        waveform_samples: vec![],
    }
}

fn new_draft(dir: &tempfile::TempDir) -> impl Future<Output = (MarmotApp, GroupId, String)> {
    crate::client::boxed(move || async move {
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = open_app(dir.path());
        let group = group_fixture(&app).await;
        let group_hex = hex::encode(group.as_slice());
        (app, group, group_hex)
    })
}

#[track_caller]
fn assert_draft_cleared(app: &MarmotApp, group_hex: &str) {
    assert!(
        app.selected_message_draft("alice", group_hex)
            .unwrap()
            .draft
            .is_none()
    );
}

/// The staged files the group's draft owns now.
fn draft_files(app: &MarmotApp, group_hex: &str) -> Vec<media_store::FileId> {
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .message_draft_attachment_files(group_hex)
        .unwrap()
}

/// Whether every one of `files` lost its key row.
fn released(app: &MarmotApp, files: &[media_store::FileId]) -> bool {
    let storage = app.account_storage("alice").unwrap();
    let media = app.account_media_store("alice", &storage).unwrap();
    files
        .iter()
        .all(|file| media.file_state(file).unwrap().is_none())
}

async fn read_all(
    runtime: &MarmotAppRuntime,
    revision: &crate::MessageDraftRevision,
    len: usize,
) -> Vec<u8> {
    let mut copied = Vec::new();
    loop {
        let chunk = runtime
            .read_message_draft_attachment(
                "alice",
                revision.clone(),
                "video".into(),
                copied.len() as u64,
                64 * 1024,
            )
            .await
            .unwrap()
            .expect("the attachment is in the draft");
        if chunk.is_empty() {
            break;
        }
        copied.extend_from_slice(&chunk);
    }
    assert_eq!(copied.len(), len);
    copied
}

/// The acceptance journey: no full-size buffer crosses the runtime boundary
/// after staging, the attachment survives text-only saves and a restart, its
/// digest backs captured-media admission, and `send_message_draft` sends the
/// uploaded references and releases the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_staged_draft_file_survives_saves_and_restart_and_sends_with_the_draft() {
    let dir = tempfile::tempdir().unwrap();
    let (app, group, group_hex) = new_draft(&dir).await;
    let source_dir = tempfile::tempdir().unwrap();
    let plain = (0..(300 * 1024 + 7))
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let path = source_dir.path().join("pick.mp4");
    std::fs::write(&path, &plain).unwrap();

    let runtime = MarmotAppRuntime::new(app.clone());
    let started = app.selected_message_draft("alice", &group_hex).unwrap();
    let control = Arc::new(crate::MediaFileTransferControl::default());
    let staged = runtime
        .stage_message_draft_attachment_file(
            "alice",
            started.revision.clone(),
            file_request(&path, plain.len() as u64),
            control.clone(),
        )
        .await
        .unwrap();
    assert!(control.processed_bytes() >= plain.len() as u64);
    std::fs::remove_file(&path).unwrap();
    let attachment = &staged.draft.as_ref().unwrap().media_attachments[0];
    assert_eq!(
        (
            attachment.plaintext_size,
            attachment.file_backed,
            attachment.media_type.as_str()
        ),
        (plain.len() as u64, true, "video/mp4")
    );
    assert!(
        matches!(
            app.message_draft_attachment_if_revision("alice", &staged.revision, "video"),
            Err(AppError::InvalidMessageDraft(_))
        ),
        "a file-backed attachment is never hydrated whole"
    );

    let mut revision = staged.revision;
    for caption in ["c", "ca", "caption"] {
        revision = app
            .save_message_draft_inputs_if_revision(
                "alice",
                &revision,
                caption,
                None,
                vec![crate::MessageDraftAttachmentInput::Retained("video".into())],
            )
            .unwrap()
            .revision;
    }
    runtime.shutdown_and_close().await.unwrap();
    drop(app);

    let app = open_app(dir.path());
    let runtime = MarmotAppRuntime::new(app.clone());
    let restored = app.selected_message_draft("alice", &group_hex).unwrap();
    assert_eq!(restored.revision, revision);
    assert_eq!(restored.draft.as_ref().unwrap().content, "caption");
    assert_eq!(read_all(&runtime, &revision, plain.len()).await, plain);
    let handoff = runtime
        .open_message_draft_attachment_handoff(
            "alice",
            revision.clone(),
            "video".into(),
            Arc::new(crate::MediaFileTransferControl::default()),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(std::fs::read(&handoff.path).unwrap(), plain);
    runtime
        .release_attachment_handoff(&handoff.lease)
        .await
        .unwrap();

    let (url, puts, server) = crate::client::upload_cleanup_tests::upload_endpoint().await;
    let uploaded = runtime
        .upload_message_draft_attachments(
            "alice",
            revision.clone(),
            vec!["video".into()],
            Some(url),
            Arc::new(crate::MediaFileTransferControl::default()),
        )
        .await
        .unwrap();
    assert_eq!(puts.load(std::sync::atomic::Ordering::SeqCst), 1);
    let references = uploaded
        .attachments
        .into_iter()
        .map(|attachment| attachment.reference)
        .collect::<Vec<_>>();
    assert_eq!(
        references[0].plaintext_sha256,
        hex::encode(Sha256::digest(&plain))
    );
    assert!(
        app.selected_message_draft("alice", &group_hex)
            .unwrap()
            .draft
            .is_some(),
        "uploading keeps the draft and its file"
    );
    let files = draft_files(&app, &group_hex);
    assert_eq!(files.len(), 1);

    // Captured-media admission checks every reference against the draft's
    // plaintext digests, file-backed ones included.
    let mut forged = references.clone();
    forged[0].plaintext_sha256 = hex::encode(Sha256::digest(b"other bytes"));
    assert!(matches!(
        runtime
            .send_message_draft("alice", &group, revision.clone(), forged.clone())
            .await,
        Err(AppError::InvalidMessageDraft(_))
    ));
    assert_eq!(
        app.selected_message_draft("alice", &group_hex)
            .unwrap()
            .revision,
        revision
    );
    assert!(matches!(
        runtime
            .submit_prepared_media_snapshot(
                "alice",
                &group,
                forged,
                Some("caption".into()),
                "forged".into(),
                Some(revision.clone()),
            )
            .await,
        Err(AppError::InvalidMessageDraft(_))
    ));
    runtime
        .send_message_draft("alice", &group, revision, references)
        .await
        .unwrap();
    assert_draft_cleared(&app, &group_hex);
    assert!(
        released(&app, &files),
        "sending the draft released its file"
    );
    runtime.shutdown_and_close().await.unwrap();
    server.abort();
}

/// Staging refuses what the draft could never upload before copying it, and
/// a cancelled copy leaves no file, no row and no change to the draft. A
/// save that leaves a staged attachment out keeps it; one that removes it
/// unlinks its file at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staging_refuses_oversize_and_cancelled_copies_and_saves_release_files() {
    let dir = tempfile::tempdir().unwrap();
    let (app, _, group_hex) = new_draft(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());
    let source_dir = tempfile::tempdir().unwrap();
    let media_files = || {
        fn walk(path: &std::path::Path) -> usize {
            std::fs::read_dir(path)
                .map(|entries| {
                    entries
                        .flatten()
                        .map(|entry| {
                            if entry.file_type().unwrap().is_dir() {
                                walk(&entry.path())
                            } else {
                                1
                            }
                        })
                        .sum()
                })
                .unwrap_or(0)
        }
        walk(&app.account_dir("alice").join(media_store::MEDIA_DIRECTORY))
    };
    let initial = app.selected_message_draft("alice", &group_hex).unwrap();

    // Sparse: one byte past the blob limit costs no disk.
    let oversize = source_dir.path().join("oversize.bin");
    let len = crate::MAX_MESSAGE_DRAFT_ATTACHMENT_FILE_BYTES + 1;
    std::fs::File::create(&oversize)
        .unwrap()
        .set_len(len)
        .unwrap();
    let control = Arc::new(crate::MediaFileTransferControl::default());
    assert!(matches!(
        runtime
            .stage_message_draft_attachment_file(
                "alice",
                initial.revision.clone(),
                file_request(&oversize, len),
                control.clone(),
            )
            .await,
        Err(AppError::InvalidEncryptedMedia(_))
    ));
    let mut unsized_request = file_request(&oversize, len);
    unsized_request.expected_size = None;
    assert!(matches!(
        runtime
            .stage_message_draft_attachment_file(
                "alice",
                initial.revision.clone(),
                unsized_request,
                control.clone(),
            )
            .await,
        Err(AppError::InvalidEncryptedMedia(_))
    ));
    let mut unnamed = file_request(&oversize, 1);
    unnamed.file_name = "   ".into();
    std::fs::write(&oversize, b"x").unwrap();
    assert!(
        matches!(
            runtime
                .stage_message_draft_attachment_file(
                    "alice",
                    initial.revision.clone(),
                    unnamed,
                    control.clone(),
                )
                .await,
            Err(AppError::InvalidEncryptedMedia(_))
        ),
        "a name a V1 upload would refuse is refused before copying"
    );
    assert_eq!(control.processed_bytes(), 0, "nothing was copied");

    let large = source_dir.path().join("large.bin");
    let len = 96 * 1024 * 1024u64;
    std::fs::File::create(&large).unwrap().set_len(len).unwrap();
    let control = Arc::new(crate::MediaFileTransferControl::default());
    let staging = tokio::spawn({
        let runtime = runtime.clone();
        let revision = initial.revision.clone();
        let request = file_request(&large, len);
        let control = control.clone();
        async move {
            runtime
                .stage_message_draft_attachment_file("alice", revision, request, control)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        // The copy runs on the blocking pool; yield until it reports bytes.
        while control.processed_bytes() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    control.cancel();
    assert!(staging.await.unwrap().is_err());
    assert!(control.processed_bytes() < len, "cancelled mid-copy");
    let after = app.selected_message_draft("alice", &group_hex).unwrap();
    assert_eq!(
        (after.revision, after.draft),
        (initial.revision.clone(), None),
        "a cancelled stage leaves the draft as it was"
    );
    assert_eq!(media_files(), 0, "a cancelled stage leaves no file");

    let small = source_dir.path().join("small.bin");
    std::fs::write(&small, b"small body").unwrap();
    let staged = runtime
        .stage_message_draft_attachment_file(
            "alice",
            initial.revision.clone(),
            file_request(&small, 10),
            Arc::new(crate::MediaFileTransferControl::default()),
        )
        .await
        .unwrap();
    assert_eq!(media_files(), 1);
    let files = draft_files(&app, &group_hex);
    // A composer that never learned of the file saves without it (mdk#3586).
    let saved = app
        .save_message_draft_inputs_if_revision("alice", &staged.revision, "typed", None, vec![])
        .unwrap();
    assert_eq!(
        draft_files(&app, &group_hex),
        files,
        "the save kept the file"
    );
    assert_eq!(media_files(), 1);
    app.save_message_draft_inputs_if_revision(
        "alice",
        &saved.revision,
        "typed",
        None,
        vec![crate::MessageDraftAttachmentInput::Removed("video".into())],
    )
    .unwrap();
    assert!(released(&app, &files));
    assert_eq!(media_files(), 0, "the save unlinked the released file");
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn draft_image_attachments_strip_exif_on_staging_upload_and_captured_admission() {
    let dir = tempfile::tempdir().unwrap();
    let (app, group, group_hex) = new_draft(&dir).await;
    let runtime = MarmotAppRuntime::new(app.clone());

    let jpeg =
        crate::media::tests::test_jpeg_with_exif_secret(1, b"GPS:37.7749,-122.4194;DraftCam\0");
    let contains =
        |bytes: &[u8], marker: &[u8]| bytes.windows(marker.len()).any(|window| window == marker);
    let expected_clean = crate::media::image_sanitize::sanitize_image_bytes(&jpeg)
        .unwrap()
        .into_owned();
    let source_dir = tempfile::tempdir().unwrap();
    let path = source_dir.path().join("photo.jpg");
    std::fs::write(&path, &jpeg).unwrap();

    // 1. New file-backed draft strips EXIF on ingress, uploads cleanly, and
    // matches `submit_prepared_media_snapshot` draft consumption.
    let started = app.selected_message_draft("alice", &group_hex).unwrap();
    let staged = runtime
        .stage_message_draft_attachment_file(
            "alice",
            started.revision,
            crate::MessageDraftAttachmentFileRequest {
                id: "photo".into(),
                source_path: path.to_string_lossy().into_owned(),
                expected_size: Some(jpeg.len() as u64),
                file_name: "photo.jpg".into(),
                media_type: "image/jpeg".into(),
                dim: Some("4x3".into()),
                thumbhash: None,
                duration_seconds: None,
                waveform_samples: vec![],
            },
            Arc::new(crate::MediaFileTransferControl::default()),
        )
        .await
        .unwrap();
    let read_back = runtime
        .read_message_draft_attachment(
            "alice",
            staged.revision.clone(),
            "photo".into(),
            0,
            expected_clean.len() + 64,
        )
        .await
        .unwrap()
        .unwrap();
    for marker in [b"GPS:37.7749,-122.4194".as_slice(), b"DraftCam"] {
        assert!(contains(&jpeg, marker));
        assert!(!contains(&read_back, marker));
    }
    assert_eq!(read_back.as_slice(), expected_clean.as_slice());

    let (url, puts, server) = crate::client::upload_cleanup_tests::upload_endpoint().await;
    let uploaded = runtime
        .upload_message_draft_attachments(
            "alice",
            staged.revision.clone(),
            vec!["photo".into()],
            Some(url.clone()),
            Arc::new(crate::MediaFileTransferControl::default()),
        )
        .await
        .unwrap();
    assert_eq!(puts.load(std::sync::atomic::Ordering::SeqCst), 1);
    let refs: Vec<_> = uploaded
        .attachments
        .into_iter()
        .map(|a| a.reference)
        .collect();
    assert_eq!(
        refs[0].plaintext_sha256,
        hex::encode(Sha256::digest(&expected_clean))
    );
    runtime
        .submit_prepared_media_snapshot(
            "alice",
            &group,
            refs,
            None,
            "draft-photo-token".into(),
            Some(staged.revision),
        )
        .await
        .unwrap();
    assert_draft_cleared(&app, &group_hex);

    // 2. Inline draft save strips EXIF immediately on ingress.
    let inline = app
        .save_message_draft(
            "alice",
            &group_hex,
            "inline",
            None,
            vec![crate::MessageDraftAttachment {
                id: "inline-photo".into(),
                file_name: "photo.jpg".into(),
                media_type: "image/jpeg".into(),
                plaintext: jpeg.clone(),
                dim: Some("4x3".into()),
                thumbhash: None,
                duration_seconds: None,
                waveform_samples: vec![],
            }],
        )
        .unwrap();
    assert_eq!(inline.media_attachments[0].plaintext, expected_clean);

    // 3. Simulated pre-upgrade draft (raw EXIF JPEG persisted directly in
    // SQLite) is still stripped on upload AND accepted by captured-media
    // consumption while rejecting forged digests.
    app.account_storage("alice")
        .unwrap()
        .app_storage()
        .save_message_draft(
            &group_hex,
            "pre-upgrade",
            None,
            &[storage_sqlite::StoredMessageDraftAttachment {
                id: "legacy-photo".into(),
                file_name: "photo.jpg".into(),
                media_type: "image/jpeg".into(),
                plaintext: jpeg,
                dim: Some("4x3".into()),
                thumbhash: None,
                duration_seconds: None,
                waveform_samples: vec![],
            }],
        )
        .unwrap();
    let legacy = app.selected_message_draft("alice", &group_hex).unwrap();
    let legacy_uploaded = runtime
        .upload_message_draft_attachments(
            "alice",
            legacy.revision.clone(),
            vec!["legacy-photo".into()],
            Some(url.clone()),
            Arc::new(crate::MediaFileTransferControl::default()),
        )
        .await
        .unwrap();
    let legacy_refs: Vec<_> = legacy_uploaded
        .attachments
        .into_iter()
        .map(|a| a.reference)
        .collect();
    assert_eq!(
        legacy_refs[0].plaintext_sha256,
        hex::encode(Sha256::digest(&expected_clean))
    );
    let mut forged = legacy_refs.clone();
    forged[0].plaintext_sha256 = hex::encode(Sha256::digest(b"forged"));
    assert!(matches!(
        runtime
            .send_message_draft("alice", &group, legacy.revision.clone(), forged.clone())
            .await,
        Err(AppError::InvalidMessageDraft(_))
    ));
    assert!(matches!(
        runtime
            .submit_message_draft(
                "alice",
                &group,
                legacy.revision.clone(),
                forged.clone(),
                "legacy-draft-forged".into(),
            )
            .await,
        Err(AppError::InvalidMessageDraft(_))
    ));
    assert!(matches!(
        runtime
            .submit_prepared_media_snapshot(
                "alice",
                &group,
                forged,
                Some("pre-upgrade".into()),
                "legacy-forged".into(),
                Some(legacy.revision.clone()),
            )
            .await,
        Err(AppError::InvalidMessageDraft(_))
    ));
    runtime
        .submit_prepared_media_snapshot(
            "alice",
            &group,
            legacy_refs,
            Some("pre-upgrade".into()),
            "legacy-ok".into(),
            Some(legacy.revision),
        )
        .await
        .unwrap();
    assert_draft_cleared(&app, &group_hex);

    // 4. Saving an inline draft with a malformed JPEG preserves the user's text
    // while upload staging still fails closed before any bytes leave the device.
    let malformed = b"\xFF\xD8\xFF\xE1\x00\x10truncated".to_vec();
    let saved_malformed = app
        .save_message_draft(
            "alice",
            &group_hex,
            "keep my typed text",
            None,
            vec![crate::MessageDraftAttachment {
                id: "malformed-inline".into(),
                file_name: "broken.jpg".into(),
                media_type: "image/jpeg".into(),
                plaintext: malformed.clone(),
                dim: None,
                thumbhash: None,
                duration_seconds: None,
                waveform_samples: vec![],
            }],
        )
        .unwrap();
    assert_eq!(saved_malformed.content, "keep my typed text");
    assert_eq!(saved_malformed.media_attachments[0].plaintext, malformed);
    let malformed_selected = app.selected_message_draft("alice", &group_hex).unwrap();
    let upload_err = runtime
        .upload_message_draft_attachments(
            "alice",
            malformed_selected.revision,
            vec!["malformed-inline".into()],
            Some(url),
            Arc::new(crate::MediaFileTransferControl::default()),
        )
        .await
        .unwrap_err();
    assert!(matches!(upload_err, AppError::InvalidEncryptedMedia(_)));

    runtime.shutdown_and_close().await.unwrap();
    server.abort();
}

/// mdk#5256: staging an inline draft attachment after a file-backed one resets
/// and advances `progress()` in `Preparing` (instead of leaving the previous
/// file's completed counts visible) while preserving `processed_bytes()` for
/// existing callers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_draft_inline_attachment_resets_preparing_progress_and_preserves_processed_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let (app, group, group_hex) = new_draft(&dir).await;

    let file_len = 64usize;
    let inline_len = 128usize; // larger than `file_len` to prove `processed_bytes` stays at `file_len`
    let source_dir = tempfile::tempdir().unwrap();
    let file_path = source_dir.path().join("first.bin");
    std::fs::write(&file_path, vec![0x41u8; file_len]).unwrap();

    let runtime = MarmotAppRuntime::new(app.clone());
    let started = app.selected_message_draft("alice", &group_hex).unwrap();
    let staged = runtime
        .stage_message_draft_attachment_file(
            "alice",
            started.revision.clone(),
            crate::MessageDraftAttachmentFileRequest {
                id: "file".into(),
                source_path: file_path.to_string_lossy().into_owned(),
                expected_size: Some(file_len as u64),
                file_name: "first.bin".into(),
                media_type: "application/octet-stream".into(),
                dim: None,
                thumbhash: None,
                duration_seconds: None,
                waveform_samples: vec![],
            },
            Arc::new(crate::MediaFileTransferControl::default()),
        )
        .await
        .unwrap();
    let saved = app
        .save_message_draft_inputs_if_revision(
            "alice",
            &staged.revision,
            "mixed draft",
            None,
            vec![
                crate::MessageDraftAttachmentInput::Retained("file".into()),
                crate::MessageDraftAttachmentInput::Inline(crate::MessageDraftAttachment {
                    id: "inline".into(),
                    file_name: "second.bin".into(),
                    media_type: "application/octet-stream".into(),
                    plaintext: vec![0x42u8; inline_len],
                    dim: None,
                    thumbhash: None,
                    duration_seconds: None,
                    waveform_samples: vec![],
                }),
            ],
        )
        .unwrap();

    let staging = crate::media::outgoing::SendStaging::open(&app, "alice", &group, 0).unwrap();
    let mut tokens = Vec::new();
    let control = crate::MediaFileTransferControl::default();
    let sources = crate::media::outgoing::stage_draft_sources(
        &staging,
        &mut tokens,
        crate::media::file_transfer::DraftUploadRequest {
            revision: saved.revision,
            attachment_ids: vec!["file".into(), "inline".into()],
            blossom_server: None,
        },
        crate::EncryptedMediaVersion::V2,
        &control,
    )
    .unwrap();
    assert_eq!(sources.len(), 2);
    assert_eq!(
        control.progress(),
        crate::MediaFileTransferProgress {
            phase: crate::MediaFileTransferPhase::Preparing,
            phase_bytes: inline_len as u64,
            phase_total_bytes: inline_len as u64,
            attempt: 0,
        },
        "inline draft attachment must reset and report Preparing progress for its own size"
    );
    assert_eq!(
        control.processed_bytes(),
        file_len as u64,
        "inline draft copy must preserve processed_bytes for existing callers"
    );

    runtime.shutdown_and_close().await.unwrap();
}

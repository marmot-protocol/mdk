//! Seam 4 fuzz target: `marmot-uniffi` media/public-event parser boundaries,
//! including an offline synthetic `Marmot::build_media_imeta_tag` and
//! `Marmot::list_media` boundary arm.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::{Once, OnceLock};

use fs_private::{create_dir_all_private, write_private};
use marmot_account::AccountHome;
use marmot_app::{
    EncryptedMediaVersion, MarmotApp, MarmotAppConfig, MediaAttachmentOutcome,
    MediaAttachmentReference, TimelineMessageRecord, TimelineReactionSummary, TimelineReplyPreview,
    media_attachment_outcomes_from_media_json, parse_media_attachment,
};
use marmot_uniffi::conversions::{
    TimelineMessageRecordFfi, TimelineReplyPreviewFfi, group_id_from_hex,
};
use marmot_uniffi::{
    EncryptedMediaVersionFfi, Marmot, MarmotDeploymentFfi, MarmotKitError,
    MediaAttachmentOutcomeFfi, MediaAttachmentReferenceFfi, MediaAttachmentRejectionKindFfi,
    MediaLocatorFfi, MediaRecordFfi, MessageTagFfi, marmot_deployment_neutral,
    parse_media_imeta_tag, verify_public_nostr_event_json,
};
use storage_sqlite::StoredAppEvent;
use tokio::runtime::{Builder, Runtime};

use super::marmot_media_events::build_fuzzed_tag;
use crate::cursor::BoundedCursor;
use crate::json_bounds::validate_default_json_bounds;
use crate::{MAX_COLLECTION_ELEMENTS, MAX_INPUT_BYTES};

const CANARY_HOST: &str = "canary-media-host-99.example";
const CANARY_FILE: &str = "canary_secret_file_77.bin";
const CANARY_KEY: &str = "canary_unknown_token_88";
const OFFLINE_SYNTHETIC_SECRET_BYTE: u8 = 0x37;
/// Default closed-port loopback endpoint port for deterministic offline fixtures.
pub const OFFLINE_LOOPBACK_PORT: u16 = 9;

thread_local! {
    static UNIFFI_RT: RefCell<Runtime> = RefCell::new(
        Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("build current-thread runtime for offline uniffi fuzzing"),
    );
}

/// Pre-seeded offline account/group SQLite template parameterized by loopback port.
pub struct OfflineUniffiTemplate {
    account_label: String,
    group_id_hex: String,
    deployment: MarmotDeploymentFfi,
    files: Vec<(PathBuf, Vec<u8>)>,
}

impl OfflineUniffiTemplate {
    /// Account label in the materialized [`AccountHome`].
    #[must_use]
    pub fn account_label(&self) -> &str {
        &self.account_label
    }

    /// Hex-encoded MLS group id of the seeded solo V2 group.
    #[must_use]
    pub fn group_id_hex(&self) -> &str {
        &self.group_id_hex
    }

    /// Deployment configuration matching the seeded solo V2 group.
    #[must_use]
    pub fn deployment(&self) -> &MarmotDeploymentFfi {
        &self.deployment
    }

    /// Materialize this pre-seeded fixture into a fresh `0700`/`0600` temp dir.
    #[must_use]
    pub fn materialize(&self) -> tempfile::TempDir {
        materialize_template(self)
    }
}

/// Install the in-memory mock keyring store once per process so `AccountHome`
/// never touches the platform keychain during fuzzing or tests.
pub fn install_mock_keyring() {
    static KEYRING_INIT: Once = Once::new();
    KEYRING_INIT.call_once(|| {
        if keyring_core::get_default_store().is_none() {
            let store = keyring_core::mock::Store::new().expect("create mock keyring store");
            keyring_core::set_default_store(store);
        }
    });
}

/// IPv4 loopback `wss://` relay literal parameterized by `port` (zero DNS).
#[must_use]
pub fn offline_relay_url_for_port(port: u16) -> String {
    format!("wss://127.0.0.1:{port}")
}

/// IPv4 loopback `https://` Blossom endpoint parameterized by `port` (zero DNS).
#[must_use]
pub fn offline_media_endpoint_for_port(port: u16) -> String {
    format!("https://127.0.0.1:{port}")
}

/// Synthetic deployment configured only with a loopback media server on `port`
/// and zero external discovery, recovery, ranking, or moderation endpoints.
#[must_use]
pub fn offline_media_deployment_for_port(port: u16) -> MarmotDeploymentFfi {
    let mut deployment = marmot_deployment_neutral();
    deployment.new_group_media_endpoints = vec![offline_media_endpoint_for_port(port)];
    deployment
}

/// Synthetic deployment configured with [`OFFLINE_LOOPBACK_PORT`] and zero
/// external discovery, recovery, ranking, or moderation endpoints.
#[must_use]
pub fn offline_media_deployment() -> MarmotDeploymentFfi {
    offline_media_deployment_for_port(OFFLINE_LOOPBACK_PORT)
}

/// Open a [`Marmot`] handle against `root` configured with `wss://127.0.0.1:{port}`,
/// `AllowLoopback` relay safety (so any accidental leaked dial hits a test
/// `TcpListener`), disabled public avatar acquisition, and an in-memory no-op
/// relay/directory client (zero DNS, zero sockets).
pub fn open_offline_marmot_for_port(
    root: &Path,
    port: u16,
    deployment: MarmotDeploymentFfi,
) -> std::sync::Arc<Marmot> {
    let account_home = AccountHome::open_with_keychain(root, deployment.keychain_service.clone())
        .expect("open offline AccountHome");
    let app = MarmotApp::try_with_relays_and_account_home_and_config(
        root,
        vec![offline_relay_url_for_port(port)],
        account_home,
        MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_public_avatar_acquisition(false)
            .with_deployment(deployment.into()),
    )
    .expect("open offline MarmotApp")
    .with_offline_noop_relay_client_for_test();
    Marmot::from_app_for_test(app).expect("wrap offline MarmotApp in Marmot")
}

/// Construct a valid synthetic V2 `MediaAttachmentReferenceFfi` pointing at the
/// loopback media endpoint on `port`.
#[must_use]
pub fn synthetic_v2_reference_for_port(
    port: u16,
    tag_byte: u8,
    file_name: &str,
    media_type: &str,
) -> MediaAttachmentReferenceFfi {
    let endpoint = offline_media_endpoint_for_port(port);
    let cipher_hex = hex::encode([tag_byte; 32]);
    let plain_hex = hex::encode([tag_byte.wrapping_add(1); 32]);
    let nonce_hex = hex::encode([tag_byte.wrapping_add(2); 12]);
    MediaAttachmentReferenceFfi {
        locators: vec![MediaLocatorFfi {
            kind: "blossom-v1".to_owned(),
            value: format!("{endpoint}/{cipher_hex}.bin"),
        }],
        ciphertext_sha256: cipher_hex,
        plaintext_sha256: plain_hex,
        nonce_hex,
        file_name: file_name.to_owned(),
        media_type: media_type.to_owned(),
        version: EncryptedMediaVersionFfi::V2,
        source_epoch: 0,
        source_epoch_identity: None,
        dim: Some("320x240".to_owned()),
        thumbhash: None,
        display_name: String::new(),
    }
}

/// Construct a valid synthetic V2 `MediaAttachmentReferenceFfi` fixture using
/// [`OFFLINE_LOOPBACK_PORT`].
#[must_use]
pub fn synthetic_v2_reference(
    tag_byte: u8,
    file_name: &str,
    media_type: &str,
) -> MediaAttachmentReferenceFfi {
    synthetic_v2_reference_for_port(OFFLINE_LOOPBACK_PORT, tag_byte, file_name, media_type)
}

/// Canonical `imeta` tag vector corresponding to `reference` for seeding synthetic
/// stored app events.
#[must_use]
pub fn imeta_tag_for_reference(reference: &MediaAttachmentReferenceFfi) -> Vec<String> {
    MediaAttachmentReference::from(reference.clone())
        .build_imeta_tag(EncryptedMediaVersion::V2, &["blossom-v1".to_owned()], false)
        .expect("synthetic V2 reference builds canonical imeta tag")
}

fn run_offline_async<F, T>(make_future: impl FnOnce() -> F + Send) -> T
where
    F: std::future::Future<Output = T>,
    T: Send,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            scope
                .spawn(move || UNIFFI_RT.with(|rt| rt.borrow().block_on(make_future())))
                .join()
                .expect("offline uniffi async helper thread joined cleanly")
        })
    } else {
        UNIFFI_RT.with(|rt| rt.borrow().block_on(make_future()))
    }
}

fn offline_template() -> &'static OfflineUniffiTemplate {
    static TEMPLATE: OnceLock<OfflineUniffiTemplate> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        build_offline_template_for_port(
            OFFLINE_LOOPBACK_PORT,
            Some([OFFLINE_SYNTHETIC_SECRET_BYTE; 32]),
        )
    })
}

/// Seed a solo V2 group and mixed accepted/rejected `imeta` event offline
/// without starting network transport or opening any sockets.
#[must_use]
pub fn build_offline_template_for_port(
    port: u16,
    import_secret: Option<[u8; 32]>,
) -> OfflineUniffiTemplate {
    install_mock_keyring();
    let dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-uniffi-tpl-")
        .tempdir()
        .expect("create private temp dir for offline uniffi template");
    let deployment = offline_media_deployment_for_port(port);
    let home = AccountHome::open_with_keychain(dir.path(), deployment.keychain_service.clone())
        .expect("open template AccountHome");
    let account = match import_secret {
        Some(secret_bytes) => home
            .import_nostr_account(&hex::encode(secret_bytes))
            .expect("import synthetic offline account"),
        None => home
            .create_nostr_account()
            .expect("create synthetic offline account"),
    };

    let group_id_hex = {
        let dir_path = dir.path().to_path_buf();
        let deployment_clone = deployment.clone();
        let label = account.label.clone();
        run_offline_async(|| async move {
            let kit = open_offline_marmot_for_port(&dir_path, port, deployment_clone);
            kit.start().await.expect("start template offline kit");
            let created = kit
                .create_group(label, "offline-media-group".to_owned(), Vec::new(), None)
                .await
                .expect("create offline solo group");
            kit.shutdown_and_close()
                .await
                .expect("shutdown and close template kit");
            drop(kit);
            created
                .group_id_hex
                .expect("solo offline group creation yields group_id_hex")
        })
    };

    let app = MarmotApp::try_with_relays_and_account_home_and_config(
        dir.path(),
        vec![offline_relay_url_for_port(port)],
        AccountHome::open_with_keychain(dir.path(), deployment.keychain_service.clone())
            .expect("reopen template AccountHome"),
        MarmotAppConfig::default()
            .with_allow_loopback_relay_endpoints(true)
            .with_public_avatar_acquisition(false)
            .with_deployment(deployment.clone().into()),
    )
    .expect("open template MarmotApp for offline fixture seed")
    .with_offline_noop_relay_client_for_test();

    let first_tag = imeta_tag_for_reference(&synthetic_v2_reference_for_port(
        port,
        0x21,
        "first.png",
        "image/png",
    ));
    let rejected_tag = vec!["imeta".to_owned(), "v future".to_owned()];
    let third_tag = imeta_tag_for_reference(&synthetic_v2_reference_for_port(
        port,
        0x43,
        "third.pdf",
        "application/pdf",
    ));
    app.record_app_event_for_test(
        &account.label,
        &StoredAppEvent {
            group_id_hex: group_id_hex.clone(),
            message_id_hex: "aa".repeat(32),
            source_message_id_hex: Some("bb".repeat(32)),
            source_epoch: Some(0),
            direction: "received".to_owned(),
            sender: account.account_id_hex.clone(),
            plaintext: "synthetic offline gallery message".to_owned(),
            kind: 9,
            tags: vec![first_tag, rejected_tag, third_tag],
            recorded_at: 1_700_000_010,
            received_at: 1_700_000_011,
            origin_commit_id: None,
            moderation_grant: false,
            sender_signature_key: None,
        },
    )
    .expect("seed mixed accepted/rejected imeta StoredAppEvent");
    app.close_storage().expect("close template app storage");
    drop(app);

    let files = collect_template_files(dir.path(), dir.path());
    drop(dir);

    OfflineUniffiTemplate {
        account_label: account.label,
        group_id_hex,
        deployment,
        files,
    }
}

fn collect_template_files(root: &Path, dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .expect("read template dir")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            out.extend(collect_template_files(root, &path));
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with("-wal") || name.ends_with("-shm") || name.ends_with(".lock") {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .expect("template child under root")
            .to_path_buf();
        let bytes = std::fs::read(&path).expect("read template file bytes");
        out.push((rel, bytes));
    }
    out
}

fn materialize_template(tpl: &OfflineUniffiTemplate) -> tempfile::TempDir {
    let dir = tempfile::Builder::new()
        .prefix("marmot-fuzz-uniffi-run-")
        .tempdir()
        .expect("create private runtime tempdir");
    for (rel, bytes) in &tpl.files {
        let dest = dir.path().join(rel);
        if let Some(parent) = dest.parent() {
            create_dir_all_private(parent).expect("create private subdir");
        }
        write_private(&dest, bytes).expect("write private cloned file");
    }
    dir
}

fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in bytes {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Bounded entrypoint for Seam 4 (`marmot-uniffi` media/FFI parser boundary).
pub fn fuzz_uniffi_media(raw: &[u8]) {
    let bounded = &raw[..raw.len().min(MAX_INPUT_BYTES)];
    let mut cursor = BoundedCursor::new(bounded);
    let selector = cursor.take_u8();
    if selector % 4 == 3 && fnv1a_32(bounded).is_multiple_of(64) {
        fuzz_offline_marmot_media_boundary(&mut cursor);
        return;
    }
    match selector % 3 {
        0 => fuzz_parse_media_imeta_tag_boundary(&mut cursor),
        1 => fuzz_timeline_media_projection_boundary(&mut cursor),
        _ => fuzz_public_event_and_reference_conversions(&mut cursor),
    }
}

fn fuzz_parse_media_imeta_tag_boundary(cursor: &mut BoundedCursor<'_>) {
    let source_epoch = cursor.take_u64();
    let inject_canary = cursor.take_u8().is_multiple_of(4);
    let mut values = build_fuzzed_tag(cursor);
    if inject_canary {
        if values.is_empty() {
            values.push("imeta".to_owned());
        }
        if values.len() < MAX_COLLECTION_ELEMENTS {
            values.push(format!("locator blossom-v1 https://{CANARY_HOST}/x"));
        }
        if values.len() < MAX_COLLECTION_ELEMENTS {
            values.push(format!("filename {CANARY_FILE}"));
        }
        if values.len() < MAX_COLLECTION_ELEMENTS {
            values.push(format!("{CANARY_KEY} secret-value"));
        }
    }

    let ffi_result = parse_media_imeta_tag(
        MessageTagFfi {
            values: values.clone(),
        },
        source_epoch,
    );
    let app_result = parse_media_attachment(&values, Some(source_epoch), false);

    match (ffi_result, app_result) {
        (Ok(ffi_ref), Ok(app_ref)) => {
            let round = MediaAttachmentReference::from(ffi_ref);
            assert_eq!(round, app_ref);
            let rewrapped = MediaAttachmentReferenceFfi::try_from(round.clone())
                .expect("accepted MediaAttachmentReference converts back to FFI");
            assert_eq!(MediaAttachmentReference::from(rewrapped), round);
        }
        (Err(MarmotKitError::MediaAttachmentRejected { kind, details }), Err(app_rej)) => {
            assert_eq!(
                kind,
                MediaAttachmentRejectionKindFfi::from(app_rej.kind),
                "FFI rejection kind must match marmot-app"
            );
            assert_eq!(details, app_rej.detail);
            assert_payload_free_error(&details);
        }
        (Err(err), Err(_)) => {
            panic!("unexpected FFI error variant for imeta parse failure: {err}");
        }
        _ => panic!("FFI parse_media_imeta_tag disagreed with marmot-app parse_media_attachment"),
    }
}

pub(crate) fn assert_payload_free_error(details: &str) {
    assert!(
        details.len() <= 256,
        "sanitized FFI media rejection details exceeded bound: {} chars",
        details.len()
    );
    for canary in [CANARY_HOST, CANARY_FILE, CANARY_KEY] {
        assert!(
            !details.contains(canary),
            "FFI rejection details must never echo caller/wire payload content"
        );
    }
}

fn fuzz_timeline_media_projection_boundary(cursor: &mut BoundedCursor<'_>) {
    let source_epoch = if cursor.take_bool() {
        Some(cursor.take_u64())
    } else {
        None
    };

    let media_value = if cursor.take_bool() {
        let count = cursor.take_collection_len(8);
        let tags: Vec<Vec<String>> = (0..count).map(|_| build_fuzzed_tag(cursor)).collect();
        Some(serde_json::json!({ "imeta": tags }))
    } else if cursor.take_bool() {
        Some(cursor.take_json_value(0))
    } else {
        None
    };

    let expected: Vec<MediaAttachmentOutcome> =
        media_attachment_outcomes_from_media_json(media_value.as_ref(), source_epoch, false);

    let reply_preview = TimelineReplyPreview {
        message_id_hex: "aa".repeat(32),
        reply_to_message_id_hex: None,
        sender: "bb".repeat(32),
        plaintext: cursor.take_string(64),
        tags: Vec::new(),
        kind: 9,
        source_epoch,
        retention_seconds: None,
        retention_expires_at: None,
        media: media_value.clone(),
        deleted: false,
        deletion_source: Default::default(),
        invalidation_status: None,
        thread: None,
    };

    let record = TimelineMessageRecord {
        client_token: None,
        has_reports: false,
        group_system: None,
        poll: None,
        message_id_hex: "cc".repeat(32),
        source_message_id_hex: None,
        source_epoch,
        retention_seconds: None,
        retention_expires_at: None,
        direction: "received".to_owned(),
        group_id_hex: "dd".repeat(16),
        sender: "ee".repeat(32),
        plaintext: cursor.take_string(128),
        kind: 9,
        tags: Vec::new(),
        timeline_at: 1_700_000_000,
        received_at: 1_700_000_001,
        reply_to_message_id_hex: None,
        reply_preview: Some(reply_preview),
        thread: None,
        media: media_value,
        reactions: TimelineReactionSummary::default(),
        edit: None,
        deleted: false,
        deletion_source: Default::default(),
        deleted_by_message_id_hex: None,
        invalidation_status: None,
        recipient_confirmed: false,
        imported_from: None,
        history_import_provenance: None,
        agent_item: None,
        agent_item_first_event_missing: false,
        timeline_order_seq: 0,
        lineage_hop_index: 0,
    };

    let ffi_record = TimelineMessageRecordFfi::from(record);

    let expected_ffi: Vec<MediaAttachmentOutcomeFfi> =
        expected.into_iter().map(Into::into).collect();
    assert_outcomes_equal(&ffi_record.media, &expected_ffi);

    let preview_ffi: &TimelineReplyPreviewFfi = ffi_record
        .reply_preview
        .as_ref()
        .expect("reply preview is preserved");
    assert_outcomes_equal(&preview_ffi.media, &expected_ffi);
}

fn assert_outcomes_equal(left: &[MediaAttachmentOutcomeFfi], right: &[MediaAttachmentOutcomeFfi]) {
    assert_eq!(left.len(), right.len());
    for (a, b) in left.iter().zip(right.iter()) {
        match (a, b) {
            (
                MediaAttachmentOutcomeFfi::Accepted {
                    attachment_index: ia,
                    reference: ra,
                },
                MediaAttachmentOutcomeFfi::Accepted {
                    attachment_index: ib,
                    reference: rb,
                },
            ) => {
                assert_eq!(ia, ib);
                assert_eq!(
                    MediaAttachmentReference::from(ra.clone()),
                    MediaAttachmentReference::from(rb.clone())
                );
            }
            (
                MediaAttachmentOutcomeFfi::Rejected {
                    attachment_index: ia,
                    rejection: ra,
                },
                MediaAttachmentOutcomeFfi::Rejected {
                    attachment_index: ib,
                    rejection: rb,
                },
            ) => {
                assert_eq!(ia, ib);
                assert_eq!(ra, rb);
            }
            _ => panic!("FFI media attachment outcomes diverged between timeline and parser"),
        }
    }
}

/// Check structural raw-JSON bounds (`<= MAX_INPUT_BYTES`, nesting depth
/// `<= MAX_NESTING_DEPTH`, collection elements `<= MAX_COLLECTION_ELEMENTS`)
/// before decoding UTF-8 or invoking `verify_public_nostr_event_json`. Returns
/// `false` if the structural bound check rejected `raw_bytes`.
pub fn fuzz_raw_public_event_json_bytes(raw_bytes: &[u8]) -> bool {
    if validate_default_json_bounds(raw_bytes).is_err() {
        return false;
    }
    let raw_json = String::from_utf8_lossy(raw_bytes).into_owned();
    let one = verify_public_nostr_event_json(raw_json.clone());
    let two = verify_public_nostr_event_json(raw_json);
    assert_eq!(one, two);
    true
}

fn fuzz_public_event_and_reference_conversions(cursor: &mut BoundedCursor<'_>) {
    let hex_candidate = cursor.take_string(300);
    let gid_first = group_id_from_hex(&hex_candidate);
    let gid_second = group_id_from_hex(&hex_candidate);
    assert_eq!(
        gid_first.as_ref().map_err(ToString::to_string),
        gid_second.as_ref().map_err(ToString::to_string)
    );
    if let Err(err) = gid_first {
        assert_payload_free_error(&err.to_string());
    }

    let _ = fuzz_raw_public_event_json_bytes(cursor.rest());

    let version = if cursor.take_bool() {
        EncryptedMediaVersion::V1
    } else {
        EncryptedMediaVersion::V2
    };
    let ffi_version = EncryptedMediaVersionFfi::from(version);
    assert_eq!(EncryptedMediaVersion::from(ffi_version), version);
}

fn fuzz_offline_marmot_media_boundary(cursor: &mut BoundedCursor<'_>) {
    let tpl = offline_template();
    let dir = materialize_template(tpl);

    let steps = (cursor.take_u8() as usize % 8) + 1;
    let mut candidates = Vec::with_capacity(steps);
    for _ in 0..steps {
        let mut candidate =
            synthetic_v2_reference(cursor.take_u8().max(1), "sample.png", "image/png");
        let mode = cursor.take_u8() % 6;
        let expect_invalid_version_only = mode == 1;
        match mode {
            0 => {}
            1 => {
                // Valid fields except mismatched version V1 against V2 group.
                // Use a public IPv4 literal (parsed purely in memory with zero
                // DNS/sockets) so V1 loopback rejection does not shadow the
                // V1-vs-V2 group policy check.
                candidate.version = EncryptedMediaVersionFfi::V1;
                candidate.locators = vec![MediaLocatorFfi {
                    kind: "blossom-v1".to_owned(),
                    value: format!("https://1.1.1.1/{}.bin", candidate.ciphertext_sha256),
                }];
            }
            2 => {
                candidate.ciphertext_sha256 = cursor.take_string(64);
            }
            3 => {
                candidate.locators = vec![MediaLocatorFfi {
                    kind: cursor.take_string(24),
                    value: format!("https://{CANARY_HOST}/{}", CANARY_FILE),
                }];
            }
            4 => {
                candidate.file_name = if cursor.take_bool() {
                    String::new()
                } else {
                    format!("{CANARY_FILE}-{}", cursor.take_string(32))
                };
            }
            _ => {
                candidate.media_type = cursor.take_string(48);
            }
        }
        candidates.push((candidate, expect_invalid_version_only));
    }

    let dir_path = dir.path().to_path_buf();
    let deployment = tpl.deployment.clone();
    let account_label = tpl.account_label.clone();
    let group_id_hex = tpl.group_id_hex.clone();
    run_offline_async(|| async move {
        let kit = open_offline_marmot_for_port(&dir_path, OFFLINE_LOOPBACK_PORT, deployment);
        let gallery: Vec<MediaRecordFfi> = kit
            .list_media(account_label.clone(), group_id_hex.clone(), Some(8))
            .expect("list_media against synthetic offline group succeeds");
        assert_eq!(gallery.len(), 2);
        assert_eq!(gallery[0].attachment_index, 0);
        assert_eq!(gallery[1].attachment_index, 2);

        kit.start().await.expect("start cloned offline kit");
        for (candidate, expect_invalid_version_only) in candidates {
            let built = kit
                .build_media_imeta_tag(
                    account_label.clone(),
                    group_id_hex.clone(),
                    candidate.clone(),
                )
                .await;
            match built {
                Ok(tag) => {
                    assert!(!expect_invalid_version_only);
                    let reparsed = parse_media_imeta_tag(tag, candidate.source_epoch)
                        .expect("built imeta tag round-trips via parse_media_imeta_tag");
                    assert_eq!(
                        MediaAttachmentReference::from(reparsed),
                        MediaAttachmentReference::from(candidate.clone())
                    );
                }
                Err(err) => {
                    if expect_invalid_version_only {
                        assert!(
                            matches!(err, MarmotKitError::InvalidMediaReference { .. }),
                            "V1 reference on V2 group must fail as InvalidMediaReference, got {err:?}"
                        );
                    }
                    if let MarmotKitError::MediaAttachmentRejected { details, .. }
                    | MarmotKitError::InvalidMediaReference { details } = &err
                    {
                        assert_payload_free_error(details);
                    }
                }
            }
        }
        kit.shutdown_and_close()
            .await
            .expect("shutdown and close cloned offline kit");
    });
    drop(dir);
}

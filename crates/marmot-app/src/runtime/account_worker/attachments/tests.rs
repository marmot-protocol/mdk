#![expect(
    clippy::disallowed_methods,
    reason = "test fixtures create files, directories and sockets under temporary directories"
)]

use super::*;
use crate::client::boxed;
use crate::client::upload_cleanup_tests::{prepare_file_upload, upload_group};
use storage_sqlite::SqliteAppStorage;

#[test]
fn attachment_capacity_reserves_disk_overhead_and_never_evicts() {
    let p =
        super::super::super::attachment_controls::default_policy(&MarmotAppConfig::white_noise());
    assert_eq!(p.retained_bytes, 2 * 1024 * 1024 * 1024);
    assert_eq!(p.disk_reserve, 256 * 1024 * 1024);
    assert_eq!(p.transfer_limit, 64 * 1024 * 1024);
    // The reserve plus a wire checkpoint and a store file (mdk#2314).
    let free = p.disk_reserve + 2 * p.transfer_limit;
    assert!(capacity(&p, p.transfer_limit, None, free));
    assert!(!capacity(&p, p.transfer_limit, None, free - 1));
    assert!(!capacity(&p, u64::MAX, None, u64::MAX));
    // A checkpoint is already on disk, and so may be one unrecorded append
    // a crash left: a resumed download is credited both, and needs at least
    // its store file.
    let saved = p.transfer_limit / 2;
    let credit = saved + media_store::CHECKPOINT_APPEND_MAX as u64;
    assert!(capacity(&p, p.transfer_limit, Some(saved), free - credit));
    assert!(!capacity(
        &p,
        p.transfer_limit,
        Some(saved),
        free - credit - 1
    ));
    let floor = p.disk_reserve + p.transfer_limit;
    assert!(capacity(
        &p,
        p.transfer_limit,
        Some(2 * p.transfer_limit),
        floor
    ));
    assert!(!capacity(
        &p,
        p.transfer_limit,
        Some(2 * p.transfer_limit),
        floor - 1
    ));
}

/// Readmission's checkpoint threshold admits exactly the parked jobs worker
/// admission would let start, whatever their recorded checkpoint.
#[test]
fn readmission_threshold_agrees_with_worker_admission() {
    let mib = 1024 * 1024;
    let slack = media_store::CHECKPOINT_APPEND_MAX as u64;
    for limit in [mib, 3 * mib, 64 * mib] {
        let mut policy = super::super::super::attachment_controls::default_policy(
            &MarmotAppConfig::white_noise(),
        );
        policy.transfer_limit = limit;
        policy.disk_reserve = 7 * mib;
        for available in [
            0,
            slack - 1,
            limit - 1,
            limit,
            limit + slack,
            2 * limit - 1,
            2 * limit,
            3 * limit,
        ] {
            let free = policy.disk_reserve + available;
            let threshold = readmit_admission(&policy, free);
            for recorded in [
                None,
                Some(0),
                Some(1),
                Some(limit / 2),
                Some(limit - slack),
                Some(limit),
                Some(2 * limit),
            ] {
                assert_eq!(
                    threshold.admits(recorded),
                    capacity(&policy, limit, recorded, free),
                    "limit {limit} available {available} recorded {recorded:?}"
                );
            }
        }
        assert_eq!(
            readmit_admission(&policy, policy.disk_reserve - 1),
            storage_sqlite::ReadmitAdmission::NONE
        );
    }
}

use crate::tests::ScriptedPushRelayClient;
use crate::{MarmotApp, MarmotAppConfig};
use marmot_account::AccountHome;
use storage_sqlite::{StoredAccountGroup, StoredAccountState, StoredAppEvent};

fn alice_cached(app: &MarmotApp) -> bool {
    app.account_storage_cached_for_test("alice")
}

fn attachment_app(dir: &std::path::Path, config: MarmotAppConfig) -> MarmotApp {
    AccountHome::open(dir).create_account("alice").unwrap();
    MarmotApp::with_relay_and_config(
        dir,
        "wss://relay.example",
        MarmotAppConfig {
            attachment_acquisition: Some(crate::AttachmentAcquisitionPolicy::default()),
            ..config
        },
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()))
}

fn allow_file_fetches(storage: &SqliteAccountStorage, now: u64) {
    storage
        .app_storage()
        .set_automatic_fetch_policy(
            &storage_sqlite::AutomaticFetchPolicy {
                files: storage_sqlite::AutoFetchNetworkRule::Always,
                host_policy: storage_sqlite::AutoFetchHostPolicy::AllowSenderLocators,
                ..Default::default()
            },
            now,
        )
        .unwrap();
}

fn cache_epoch_secret(storage: &SqliteAccountStorage) {
    storage
        .app_storage()
        .remember_encrypted_media_epoch_secret(
            GROUP,
            crate::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
            3,
            &[7; 32],
        )
        .unwrap();
}

fn first_attachment(storage: &SqliteAccountStorage) -> storage_sqlite::AttachmentHistoryEntry {
    storage
        .app_storage()
        .attachment_history_page(GROUP, 100, None)
        .unwrap()
        .entries
        .remove(0)
}

fn schedule_through_permit(
    client: &AppClient,
    shared: &RuntimeSharedServices,
    http: &MediaHttpContext,
    admission: &mut Admission,
) -> impl Future<Output = ()> {
    crate::client::boxed(move || async move {
        schedule(client, shared, http, admission).unwrap();
        admission.ready().await;
        schedule(client, shared, http, admission).unwrap();
    })
}

fn transfer_status(
    app: &SqliteAppStorage,
    group: &str,
    now: u64,
) -> storage_sqlite::AttachmentTransferStatus {
    app.attachment_transfer_status(group, &"11".repeat(32), &"22".repeat(32), 0, now, true)
        .unwrap()
        .unwrap()
}

fn claim(store: &SqliteAccountStorage) -> AttachmentAcquisition {
    let app = store.app_storage();
    let now = crate::unix_now_seconds();
    app.resume_attachment_acquisitions(now, 64).unwrap();
    admit_demands(&app, now, true).unwrap();
    let asset = first_due(store, now);
    app.claim_attachment_acquisition(&asset, now, now + 1200)
        .unwrap()
        .unwrap()
}

fn acquisition_status(
    storage: &SqliteAccountStorage,
    asset: &storage_sqlite::AttachmentAssetRef,
) -> storage_sqlite::AttachmentAcquisitionStatus {
    storage
        .app_storage()
        .attachment_acquisition_status(asset)
        .unwrap()
        .unwrap()
}

fn first_due(storage: &SqliteAccountStorage, now: u64) -> storage_sqlite::AttachmentAssetRef {
    storage
        .app_storage()
        .due_attachment_acquisitions(now, 1)
        .unwrap()
        .remove(0)
}

fn claim_due(
    storage: &SqliteAccountStorage,
    asset: &storage_sqlite::AttachmentAssetRef,
    now: u64,
) -> AttachmentAcquisition {
    storage
        .app_storage()
        .claim_attachment_acquisition(asset, now, now + LEASE_SECONDS)
        .unwrap()
        .unwrap()
}

fn defer_five_times(
    storage: &SqliteAccountStorage,
    mut at: u64,
) -> (storage_sqlite::AttachmentAssetRef, u64) {
    let asset = first_due(storage, at);
    for _ in 0..5 {
        assert!(
            !storage
                .app_storage()
                .defer_attachment_preparation(&asset, at)
                .unwrap()
        );
        at = acquisition_status(storage, &asset).due.unwrap();
    }
    (asset, at)
}

fn complete_fixture(client: &AppClient, job: &AttachmentAcquisition) {
    complete(
        client,
        job,
        Ok(MediaDownloadResult {
            plaintext: b"retained worker bytes".to_vec(),
            size_bytes: 21,
            file_name: "fixture.bin".into(),
            media_type: "application/octet-stream".into(),
        }),
    )
    .unwrap();
}

fn retained_fixture_bytes(
    storage: &SqliteAccountStorage,
    client: &AppClient,
    asset: &storage_sqlite::AttachmentAssetRef,
    now: u64,
) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    read_retained(
        storage,
        &client.app,
        &client.state.label,
        asset,
        now,
        0,
        100,
    )
    .unwrap()
}

fn loopback_locator(
    listener: &tokio::net::TcpListener,
    digest: &str,
    suffix: &str,
) -> crate::MediaLocator {
    crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://{}/{digest}{suffix}", listener.local_addr().unwrap()),
    }
}

async fn request_headers(socket: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    loop {
        bytes.push(socket.read_u8().await.unwrap());
        assert!(bytes.len() < 16384);
        if bytes.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8(bytes).unwrap().to_ascii_lowercase()
}

async fn send_body(socket: &mut tokio::net::TcpStream, body: &[u8]) {
    use tokio::io::AsyncWriteExt;
    socket
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    socket.write_all(body).await.unwrap();
}

fn fixture_tag(reference: &crate::MediaAttachmentReference) -> Vec<String> {
    vec![
        "imeta".into(),
        format!("v {}", reference.version),
        format!("locator blossom-v1 {}", reference.locators[0].value),
        format!("ciphertext_sha256 {}", reference.ciphertext_sha256),
        format!("plaintext_sha256 {}", reference.plaintext_sha256),
        format!("nonce {}", reference.nonce_hex),
        format!("m {}", reference.media_type),
        format!("filename {}", reference.file_name),
    ]
}

fn received_attachment(message_id_hex: String, source: String, tag: Vec<String>) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: GROUP.into(),
        message_id_hex,
        source_message_id_hex: Some(source),
        source_epoch: Some(3),
        direction: "received".into(),
        sender: "33".repeat(32),
        plaintext: String::new(),
        kind: 9,
        tags: vec![tag],
        recorded_at: 10,
        received_at: 10,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn native_loopback_config() -> MarmotAppConfig {
    crate::MarmotAppConfig {
        allow_loopback_blob_endpoints: true,
        attachment_acquisition_mode: crate::AttachmentAcquisitionMode::NativeAutomatic,
        deployment: crate::MarmotDeployment {
            new_group_media_endpoints: vec!["http://127.0.0.1:9".into()],
            ..crate::MarmotDeployment::neutral()
        },
        ..crate::MarmotAppConfig::default()
    }
}

const GROUP: &str = "abababababababababababababababab";
/// Build a stored group whose invitation state can be varied without an MLS engine.
fn group(pending: bool) -> StoredAccountGroup {
    StoredAccountGroup {
        group_id_hex: GROUP.into(),
        endpoint: String::new(),
        profile_name: String::new(),
        profile_description: String::new(),
        image_hash_hex: String::new(),
        image_key_hex: String::new(),
        image_nonce_hex: String::new(),
        image_upload_key_hex: String::new(),
        image_media_type: None,
        admin_keys_hex: String::new(),
        archived: false,
        pending_confirmation: pending,
        member_count: None,
        direct_member_ids_hex: None,
        presentation_member_ids_hex: None,
        welcomer_account_id_hex: None,
        via_welcome_message_id_hex: None,
        nostr_routing_last_epoch: 0,
        prior_nostr_routes: vec![],
        self_membership: Default::default(),
        reinitialized: false,
        components: vec![storage_sqlite::StoredAccountGroupComponent {
            component_id: crate::NOSTR_ROUTING_COMPONENT_ID,
            component_name: "marmot.group.nostr.routing.v1".into(),
            component_data_hex: hex::encode(
                cgka_traits::app_components::encode_nostr_routing_v1(
                    &cgka_traits::app_components::NostrRoutingV1::new(
                        [0xaa; 32],
                        vec!["wss://relay.example".into()],
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
        }],
    }
}
/// Seed the default received-source projection used by adjacent worker tests.
fn seed(
    storage: &SqliteAccountStorage,
    reference: &crate::MediaAttachmentReference,
    pending: bool,
) {
    seed_direction(&storage.app_storage(), reference, pending, "received");
}

/// Seed an accepted source row with an explicit direction under the same attachment identity.
fn seed_direction(
    storage: &SqliteAppStorage,
    reference: &crate::MediaAttachmentReference,
    pending: bool,
    direction: &str,
) {
    storage
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".into(),
                groups: vec![group(pending)],
                ..Default::default()
            },
            100,
            300,
        )
        .unwrap();
    let tag = fixture_tag(reference);
    storage
        .record_app_event(&StoredAppEvent {
            group_id_hex: GROUP.into(),
            message_id_hex: "11".repeat(32),
            source_message_id_hex: Some("22".repeat(32)),
            source_epoch: Some(3),
            direction: direction.into(),
            sender: "33".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![tag, vec!["imeta".into(), "v future".into()]],
            recorded_at: 10,
            received_at: 10,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
}
/// Give worker tests a group policy that points to the attachment fixture's Blossom endpoint.
fn projection(reference: &crate::MediaAttachmentReference) -> crate::AppGroupRecord {
    let mut projection = crate::conversions::app_group_from_stored_group(group(false)).unwrap();
    projection.encrypted_media = crate::AppGroupEncryptedMediaComponent {
        component_id: crate::GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
        component: "marmot.encrypted-media.v2".into(),
        required: true,
        media_format: "encrypted-media-v2".into(),
        allowed_locator_kinds: vec!["blossom-v1".into()],
        default_blob_endpoints: vec![crate::AppBlobEndpoint {
            locator_kind: "blossom-v1".into(),
            base_url: reference.locators[0]
                .value
                .rsplit_once('/')
                .unwrap()
                .0
                .into(),
        }],
        data_hex: String::new(),
    };
    projection
}

/// Create a local account and accepted attachment source without a live media endpoint.
async fn offline_fixture() -> (
    tempfile::TempDir,
    AppClient,
    SqliteAccountStorage,
    crate::MediaAttachmentReference,
) {
    offline_fixture_with(b"retained worker bytes").await
}

/// [`offline_fixture`] with a received attachment of `plaintext`.
async fn offline_fixture_with(
    plaintext: &[u8],
) -> (
    tempfile::TempDir,
    AppClient,
    SqliteAccountStorage,
    crate::MediaAttachmentReference,
) {
    let dir = tempfile::tempdir().unwrap();
    let app = attachment_app(dir.path(), MarmotAppConfig::default());
    let mut client = app.client("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    allow_file_fetches(&storage, crate::unix_now_seconds());
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(plaintext);
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    client.state.groups.push(projection(&reference));
    (dir, client, storage, reference)
}

/// Supply a bounded media HTTP lane and its completion receiver to worker tests.
fn context() -> (MediaHttpContext, mpsc::UnboundedReceiver<MediaHttpDone>) {
    context_with_audit_sink(crate::media::audit::MediaAuditSink::disabled())
}

fn context_with_audit(
    app: &MarmotApp,
    recorder: marmot_forensics::SharedRecorder,
) -> (MediaHttpContext, mpsc::UnboundedReceiver<MediaHttpDone>) {
    context_with_audit_sink(crate::media::audit::MediaAuditSink::live(
        recorder,
        app.audit_consent_tracker(),
    ))
}

fn context_with_audit_sink(
    audit: crate::media::audit::MediaAuditSink,
) -> (MediaHttpContext, mpsc::UnboundedReceiver<MediaHttpDone>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (
        MediaHttpContext {
            product: Default::default(),
            tx,
            permits: Arc::new(Semaphore::new(4)),
            prepared_group_image_uploads: Arc::new(Mutex::new(HashSet::new())),
            history_blobs: Default::default(),
            pending_confirm_rejoins: Mutex::new(std::collections::VecDeque::new()),
            pending_accept_external_tree_invites: Mutex::new(std::collections::VecDeque::new()),
            backup_background_conditions: watch::channel(
                crate::runtime::BackupBackgroundConditions::default(),
            )
            .0,
            tasks: super::WorkerTaskScope::new(),
            audit,
        },
        rx,
    )
}

/// Build a two-worker runtime with one blocking thread, so blocking tasks run
/// one at a time in the order they were spawned.
fn one_blocking_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(8 * 1024 * 1024)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

async fn hold_blocking_thread() -> std::sync::mpsc::Sender<()> {
    let (entered, ready) = oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    tokio::task::spawn_blocking(move || {
        entered.send(()).unwrap();
        let _ = released.recv();
    });
    ready.await.unwrap();
    release
}

/// Reserve an outgoing upload in [`GROUP`] and stage its body as a media file.
fn stage_upload(app: &SqliteAppStorage, media: &AccountMediaStore) -> Vec<u8> {
    let body = b"retained worker bytes";
    let token = app
        .reserve_attachment_upload(GROUP, 3, crate::unix_now_seconds())
        .unwrap()
        .unwrap();
    crate::media::outgoing::stage_body(
        media,
        &app.attachment_upload_stage(&token),
        &mut body.as_slice(),
        body.len() as u64,
        &|| false,
    )
    .unwrap();
    token
}

fn bind_upload(
    app: &SqliteAppStorage,
    tokens: &[Vec<u8>],
    reference: &crate::MediaAttachmentReference,
) {
    app.bind_attachment_uploads(
        tokens,
        &[(
            serde_json::to_value(reference.imeta_tag()).unwrap(),
            crate::media::media_hash_from_reference(reference).unwrap(),
        )],
    )
    .unwrap();
}

/// Record a sent message in [`GROUP`] carrying `tag`, and protect the upload
/// it names, which makes that upload a promotion owner.
fn record_sent(
    app: &SqliteAppStorage,
    message: &str,
    tag: &[String],
    retention: Option<crate::AppMessageRetentionDecision>,
) {
    app.record_app_event_with_retention(
        &StoredAppEvent {
            group_id_hex: GROUP.into(),
            message_id_hex: message.into(),
            source_message_id_hex: Some(message.into()),
            source_epoch: Some(3),
            direction: "sent".into(),
            sender: "33".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![tag.to_vec()],
            recorded_at: 10,
            received_at: 10,
            origin_commit_id: None,
            moderation_grant: false,
        },
        retention,
    )
    .unwrap();
    app.protect_attachment_uploads(GROUP, message, &[tag.to_vec()])
        .unwrap();
}

/// Assert the sent `message`'s first slot is Ready.
fn assert_sent_slot_ready(app: &SqliteAppStorage, message: &str) {
    let status = app
        .attachment_transfer_status(GROUP, message, message, 0, crate::unix_now_seconds(), true)
        .unwrap();
    assert_eq!(
        status.map(|status| status.state),
        Some(storage_sqlite::AttachmentTransferState::Ready)
    );
}

fn stage_promotion(
    app: &SqliteAppStorage,
    media: &AccountMediaStore,
    reference: &crate::MediaAttachmentReference,
) -> media_store::FileId {
    let token = stage_upload(app, media);
    // One unbound upload keeps the final empty pass reachable.
    stage_upload(app, media);
    bind_upload(app, std::slice::from_ref(&token), reference);
    app.attachment_upload_file(&token).unwrap().unwrap()
}

#[test]
fn promotion_resumes_after_skip() {
    one_blocking_thread_runtime().block_on(async {
        let (_dir, client, storage, reference) = offline_fixture().await;
        let app = storage.app_storage();
        let media = client.app.account_media_store("alice", &storage).unwrap();
        let staged = stage_promotion(&app, &media, &reference);
        let tag = reference.imeta_tag();
        // Expired sources fill the first page without promoting a body.
        // Only the next page can publish the final source.
        for index in 0..=crate::media::outgoing::UPLOAD_PROMOTION_BATCH {
            let retention = (index < crate::media::outgoing::UPLOAD_PROMOTION_BATCH)
                .then(|| crate::AppMessageRetentionDecision::new(10, 1));
            record_sent(&app, &format!("{index:064x}"), &tag, retention);
        }
        let shared = RuntimeSharedServices::default();
        let mut admission = Admission::default();
        let (release, held) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            held.recv().unwrap();
        });
        let spawn = |admission: &mut Admission| {
            spawn_upload_promotion(
                admission,
                storage.clone(),
                media.clone(),
                shared.attachment_updates.clone(),
                shared.observer.performance(),
            )
        };
        spawn(&mut admission);
        // The only blocking thread is held, so this pass must skip the batch.
        spawn(&mut admission);
        assert!(!admission.upload_promotion.as_ref().unwrap().is_finished());
        release.send(()).unwrap();
        blocker.await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            for (index, expected) in [true, true, false].into_iter().enumerate() {
                assert!(
                    admission.is_waiting(),
                    "promotion completion was not observed"
                );
                let more = admission.ready().await;
                assert_eq!(more, expected);
                if index == 0 {
                    assert_eq!(
                        media.file_state(&staged).unwrap(),
                        Some(media_store::FileState::Staged)
                    );
                }
                if more {
                    spawn(&mut admission);
                }
            }
        })
        .await
        .unwrap();
        assert!(
            !admission.is_waiting(),
            "an idle batch must stop rescheduling"
        );
        assert_sent_slot_ready(
            &app,
            &format!("{:064x}", crate::media::outgoing::UPLOAD_PROMOTION_BATCH),
        );
    });
}

/// A pass that skips a batch whose owner read came before a new owner gets a
/// follow-up pass, even when that batch promoted nothing and left no page
/// (mdk#3378). The follow-up ends once a batch no pass skipped finds nothing.
#[test]
fn promotion_skipped_while_its_batch_ends_idle_runs_a_follow_up_pass() {
    one_blocking_thread_runtime().block_on(async {
        let (_dir, client, storage, reference) = offline_fixture().await;
        let app = storage.app_storage();
        let media = client.app.account_media_store("alice", &storage).unwrap();
        let staged = stage_promotion(&app, &media, &reference);
        let shared = RuntimeSharedServices::default();
        let mut admission = Admission::default();
        let spawn = |admission: &mut Admission| {
            spawn_upload_promotion(
                admission,
                storage.clone(),
                media.clone(),
                shared.attachment_updates.clone(),
                shared.observer.performance(),
            )
        };
        // No message is sent yet, so this batch reads no owner.
        spawn(&mut admission);
        // The only blocking thread runs tasks in order: once this one ran,
        // the batch has read its owners and finished.
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert!(admission.upload_promotion.as_ref().unwrap().is_finished());
        // The send makes the upload an owner. Its pass finds the batch not
        // yet consumed by the worker, so it skips it.
        let message = "44".repeat(32);
        record_sent(&app, &message, &reference.imeta_tag(), None);
        spawn(&mut admission);
        assert_eq!(
            media.file_state(&staged).unwrap(),
            Some(media_store::FileState::Staged)
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            // The idle batch still owes the skipped pass; the follow-up
            // promotes; the next batch, skipped by no pass, finds nothing.
            for (index, expected) in [true, true, false].into_iter().enumerate() {
                assert!(
                    admission.is_waiting(),
                    "promotion completion was not observed"
                );
                let more = admission.ready().await;
                assert_eq!(more, expected, "worker wakeup after batch {index}");
                if more {
                    spawn(&mut admission);
                }
            }
        })
        .await
        .unwrap();
        assert!(
            !admission.is_waiting(),
            "a follow-up that finds nothing must stop rescheduling"
        );
        assert_sent_slot_ready(&app, &message);
    });
}

/// Count loopback response bytes once, then prove the retained asset survives a client restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_worker_downloads_without_engine_group_or_screen_and_retains_through_restart() {
    download_without_engine_and_retain(false, "received", false).await;
    download_without_engine_and_retain(true, "received", false).await;
    download_without_engine_and_retain(false, "sent", false).await;
}

/// Exercise received or sent-source rows without a second HTTP body on local re-open.
async fn download_without_engine_and_retain(
    explicit: bool,
    direction: &str,
    outgoing_faults: bool,
) {
    use tokio::io::AsyncReadExt;
    let (mut reference, ciphertext) =
        crate::media::tests::attachment_worker_fixture(b"retained worker bytes");
    let expected_body_bytes = ciphertext.len();
    let served_body_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let server_body_bytes = Arc::clone(&served_body_bytes);
    let (stop_observing, observation_complete) = oneshot::channel::<()>();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    reference.locators = vec![loopback_locator(
        &listener,
        &reference.ciphertext_sha256,
        "",
    )];
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        send_body(&mut socket, &ciphertext).await;
        server_body_bytes.fetch_add(ciphertext.len(), std::sync::atomic::Ordering::SeqCst);
        drop(socket);
        tokio::select! {
            biased;
            connection = listener.accept() => panic!("retained return requested another ciphertext body: {connection:?}"),
            _ = observation_complete => {}
        }
    });
    let dir = tempfile::tempdir().unwrap();
    // Room for concurrent transfers, so only explicit work runs alone.
    crate::media::attachment_resume::test_free_space::set(dir.path(), 1 << 40);
    // An explicit download runs alone, holding every global permit.
    let held = if explicit {
        crate::runtime::ATTACHMENT_TRANSFER_LIMIT
    } else {
        1
    };
    let app = attachment_app(
        dir.path(),
        MarmotAppConfig {
            allow_loopback_blob_endpoints: true,
            ..MarmotAppConfig::default()
        },
    );
    let mut client = app.client("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    allow_file_fetches(&storage, crate::unix_now_seconds());
    seed_direction(&storage.app_storage(), &reference, true, direction);
    let projection = projection(&reference);
    client.state.groups.push(projection);
    cache_epoch_secret(&storage);
    let shared = RuntimeSharedServices::default();
    let (http, mut completions) = context();
    let mut admission = Admission::default();
    schedule(&client, &shared, &http, &mut admission).unwrap();
    assert!(
        storage
            .app_storage()
            .due_attachment_acquisitions(crate::unix_now_seconds(), 32)
            .unwrap()
            .is_empty()
    );
    // Accept the invitation, without creating or hydrating an MLS group.
    seed_direction(&storage.app_storage(), &reference, false, direction);
    assert!(
        client
            .prepare_background_attachment_download(
                &GroupId::new(vec![0xab; 16]),
                reference.clone(),
                64 * 1024 * 1024
            )
            .unwrap()
            .is_some(),
        "retained source secret"
    );
    assert!(
        !storage
            .app_storage()
            .attachment_worker_demands(32)
            .unwrap()
            .is_empty(),
        "accepted source demand"
    );
    if explicit && direction == "sent" {
        let connection = retention_fault_connection(&app);
        // A pending sibling keeps the shared quarantine marker alive through Retry.
        storage
            .app_storage()
            .record_app_event(&StoredAppEvent {
                group_id_hex: GROUP.into(),
                message_id_hex: "55".repeat(32),
                source_message_id_hex: None,
                source_epoch: None,
                direction: "sent".into(),
                sender: "33".repeat(32),
                plaintext: String::new(),
                kind: 9,
                tags: vec![reference.imeta_tag()],
                recorded_at: 10,
                received_at: 10,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        let tokens = storage
            .app_storage()
            .stage_attachment_uploads(GROUP, 3, &[b"retained worker bytes"], 10, 1_000_000)
            .unwrap();
        bind_upload(&storage.app_storage(), &tokens, &reference);
        connection
            .execute(
                "UPDATE outgoing_attachment_uploads SET bytes=x'00' WHERE token=?1",
                [&tokens[0]],
            )
            .unwrap();
        assert_eq!(
            storage
                .app_storage()
                .promote_attachment_uploads(
                    GROUP,
                    &"11".repeat(32),
                    crate::unix_now_seconds(),
                    1_000_000
                )
                .unwrap(),
            0
        );
    }
    let _fault_connection = outgoing_faults.then(|| {
        let connection = retention_fault_connection(&app);
        let tag = reference.imeta_tag();
        storage.app_storage().record_app_event(&StoredAppEvent {
            group_id_hex: GROUP.into(), message_id_hex: "55".repeat(32),
            source_message_id_hex: Some("66".repeat(32)), source_epoch: Some(3),
            direction: "sent".into(), sender: "33".repeat(32), plaintext: String::new(),
            kind: 9, tags: vec![tag], recorded_at: 10, received_at: 10,
            origin_commit_id: None, moderation_grant: false,
        }).unwrap();
        let tokens = storage.app_storage().stage_attachment_uploads(GROUP,3,&[b"retained worker bytes"],10,1_000_000).unwrap();
        bind_upload(&storage.app_storage(), &tokens, &reference);
        storage.app_storage().protect_attachment_uploads(GROUP,&"55".repeat(32),&[reference.imeta_tag()]).unwrap();
        storage.app_storage().stage_attachment_uploads(GROUP,3,&[b"orphan"],0,1_000_000).unwrap();
        connection.execute_batch(&format!("CREATE TRIGGER fail_outgoing_prune BEFORE DELETE ON outgoing_attachment_uploads WHEN OLD.slot_json IS NULL BEGIN SELECT RAISE(ABORT,'generated prune fault'); END;
        CREATE TRIGGER fail_outgoing_promotion BEFORE INSERT ON retained_attachment_bytes WHEN EXISTS(SELECT 1 FROM attachment_acquisition q WHERE q.token=NEW.token AND q.message_id_hex='{}') BEGIN SELECT RAISE(ABORT,'generated promotion fault'); END;", "55".repeat(32))).unwrap();
        connection
    });
    let policy = client.app.inner_mut().config.attachment_acquisition.take();
    schedule(&client, &shared, &http, &mut admission).unwrap();
    assert!(!admission.is_waiting(), "disabled automatic work");
    client.app.inner_mut().config.attachment_acquisition = policy;
    client.app.inner_mut().config.cursor_persistence = crate::CursorPersistence::Frozen;
    schedule(&client, &shared, &http, &mut admission).unwrap();
    assert!(
        !admission.is_waiting(),
        "short-lived frozen runtimes skip acquisition"
    );
    client.app.inner_mut().config.cursor_persistence = crate::CursorPersistence::Advance;
    schedule(&client, &shared, &http, &mut admission).unwrap();
    assert_eq!(
        admission.is_waiting(),
        !(explicit && direction == "sent"),
        "automatic work must not fetch a quarantined outgoing body"
    );
    if explicit {
        // Pure explicit work must retain native retry behavior in HostManaged,
        // even though it passes through the same worker as automatic demand.
        client.app.inner_mut().config.attachment_acquisition_mode =
            crate::AttachmentAcquisitionMode::HostManaged;
        let now = crate::unix_now_seconds();
        let asset = if direction == "sent" {
            transfer_status(&storage.app_storage(), GROUP, now)
                .reference
                .unwrap()
        } else {
            storage
                .app_storage()
                .attachment_transfer_candidates(now, 1, true)
                .unwrap()
                .remove(0)
        };
        storage
            .app_storage()
            .explicitly_retry_attachment(&asset, now)
            .unwrap();
        let mut policy =
            super::super::super::attachment_controls::default_policy(&client.app.inner.config);
        policy.automatic = false;
        // Enough quota for the default admission reservation, but not the
        // explicit 512 MiB ceiling. A tiny explicit file must still finish.
        policy.retained_bytes = policy.transfer_limit;
        storage
            .app_storage()
            .set_attachment_download_policy(&policy, now)
            .unwrap();
    }
    if explicit && direction == "sent" {
        schedule(&client, &shared, &http, &mut admission).unwrap();
        assert!(
            admission.is_waiting(),
            "deliberate Retry survives quarantine recovery and enters HTTP admission"
        );
    }
    admission.ready().await;
    schedule(&client, &shared, &http, &mut admission).unwrap();
    assert_eq!(
        shared.attachment_transfer.available_permits(),
        crate::runtime::ATTACHMENT_TRANSFER_LIMIT - held
    );
    assert_eq!(http.permits.available_permits(), 3);
    let done = tokio::time::timeout(Duration::from_secs(5), completions.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        shared.attachment_transfer.available_permits(),
        crate::runtime::ATTACHMENT_TRANSFER_LIMIT - held,
        "queued plaintext still owns global capacity"
    );
    let asset = match &done.completion {
        MediaHttpCompletion::Attachment { job, .. } => job.reference.clone(),
        _ => panic!("attachment"),
    };
    if explicit {
        let MediaHttpCompletion::Attachment { job, .. } = &done.completion else {
            panic!("attachment");
        };
        // A receipt on an opted-in job forbids any further automatic attempt.
        // This pure explicit job must not have acquired that contract.
        assert_eq!(
            storage
                .app_storage()
                .begin_attachment_network_attempt(job, crate::unix_now_seconds())
                .unwrap(),
            direction != "sent",
            "a deliberately retried outgoing receipt remains single-body; pure explicit received work keeps its existing contract"
        );
    }
    complete_and_settle(&mut client, done, &shared, &http, &mut completions).await;
    assert_eq!(
        shared.attachment_transfer.available_permits(),
        crate::runtime::ATTACHMENT_TRANSFER_LIMIT
    );
    assert_eq!(
        &*retained_fixture_bytes(&storage, &client, &asset, crate::unix_now_seconds()).unwrap(),
        b"retained worker bytes"
    );
    schedule(&client, &shared, &http, &mut admission).unwrap();
    assert!(
        completions.try_recv().is_err(),
        "ready source must not download twice"
    );
    assert!(
        storage
            .app_storage()
            .attachment_worker_demands(32)
            .unwrap()
            .is_empty(),
        "invalid sibling was acknowledged"
    );
    drop(client);
    drop(storage);
    drop(app);
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
    let storage = app.account_storage("alice").unwrap();
    assert_eq!(
        &*read_retained(
            &storage,
            &app,
            "alice",
            &asset,
            crate::unix_now_seconds(),
            0,
            100
        )
        .unwrap()
        .unwrap(),
        b"retained worker bytes"
    );
    stop_observing.send(()).unwrap();
    server.await.unwrap();
    assert_eq!(
        served_body_bytes.load(std::sync::atomic::Ordering::SeqCst),
        expected_body_bytes,
    );
    crate::media::attachment_resume::test_free_space::clear(dir.path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_worker_exit_cancels_transfer_and_releases_global_capacity() {
    let shared = RuntimeSharedServices::default();
    let (http, mut completions) = context();
    let global = shared
        .attachment_transfer
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let permit = http.permits.clone().acquire_owned().await.unwrap();
    let permits = http.permits.clone();
    let (started, ready) = oneshot::channel();
    spawn_media_http(
        &http,
        permit,
        async move {
            let _global = global;
            let _ = started.send(());
            std::future::pending::<MediaHttpCompletion>().await
        },
        |completion| completion,
    );
    ready.await.unwrap();
    assert_eq!(
        shared.attachment_transfer.available_permits(),
        crate::runtime::ATTACHMENT_TRANSFER_LIMIT - 1
    );
    drop(http);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), completions.recv())
            .await
            .unwrap()
            .is_none()
    );
    // The cancelled task drops its completion sender and its permits as it
    // ends, in no promised order, so wait for the capacity to come back
    // before counting it. The bound only catches a hang.
    tokio::time::timeout(Duration::from_secs(10), async {
        let _global = shared
            .attachment_transfer
            .acquire_many(crate::runtime::ATTACHMENT_TRANSFER_LIMIT as u32)
            .await
            .unwrap();
        let _http = permits.acquire_many(4).await.unwrap();
    })
    .await
    .expect("the cancelled transfer releases global and HTTP capacity");
    assert_eq!(
        shared.attachment_transfer.available_permits(),
        crate::runtime::ATTACHMENT_TRANSFER_LIMIT
    );
    assert_eq!(permits.available_permits(), 4);
}

fn assert_missing_secret(client: &AppClient, reference: crate::MediaAttachmentReference) {
    assert!(
        client
            .prepare_background_attachment_download(&GroupId::new(vec![0xab; 16]), reference, 1024)
            .unwrap()
            .is_none()
    );
}

fn seed_siblings(
    storage: &SqliteAccountStorage,
    siblings: impl IntoIterator<Item = (String, String)>,
) {
    let entry = first_attachment(storage);
    for (message, source) in siblings {
        storage
            .app_storage()
            .record_app_event(&received_attachment(
                message,
                source,
                serde_json::from_value(entry.slot.clone()).unwrap(),
            ))
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_missing_secret_does_not_claim_or_back_off_a_page_of_siblings() {
    let (_dir, client, storage, reference) = offline_fixture().await;
    seed_siblings(
        &storage,
        (1..20).map(|n| (format!("{n:064x}"), format!("{:064x}", n + 1000))),
    );
    assert_missing_secret(&client, reference);
    let now = crate::unix_now_seconds();
    while admit_demands(&storage.app_storage(), now, false).unwrap() {}
    let jobs = storage
        .app_storage()
        .due_attachment_acquisitions(now, 32)
        .unwrap();
    assert_eq!(jobs.len(), 20);
    let shared = RuntimeSharedServices::default();
    let (http, mut completions) = context();
    let mut admission = Admission::default();
    schedule_through_permit(&client, &shared, &http, &mut admission).await;
    assert_eq!(
        storage
            .app_storage()
            .due_attachment_acquisitions(now, 32)
            .unwrap()
            .len(),
        19
    );
    for job in jobs {
        assert_eq!(acquisition_status(&storage, &job).attempts, 0);
    }
    assert!(completions.try_recv().is_err());
    assert_eq!(
        shared.attachment_transfer.available_permits(),
        crate::runtime::ATTACHMENT_TRANSFER_LIMIT
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_missing_secret_deferral_is_bounded_and_explicit_retry_readmits() {
    let (_dir, client, storage, reference) = offline_fixture().await;
    assert_missing_secret(&client, reference);
    let now = crate::unix_now_seconds();
    // Earlier worker ticks already found the source-epoch material missing.
    let at = now - 10_000;
    admit_demands(&storage.app_storage(), at, false).unwrap();
    let (asset, at) = defer_five_times(&storage, at);
    assert!(at <= now);
    let shared = RuntimeSharedServices::default();
    let (http, mut completions) = context();
    let mut admission = Admission::default();
    schedule_through_permit(&client, &shared, &http, &mut admission).await;
    let status = acquisition_status(&storage, &asset);
    assert_eq!(
        status.state,
        storage_sqlite::AttachmentAcquisitionState::Blocked
    );
    assert_eq!(status.attempts, 0);
    assert!(status.due.is_none());
    let transfer = || transfer_status(&storage.app_storage(), GROUP, now).state;
    assert_eq!(transfer(), storage_sqlite::AttachmentTransferState::Failed);
    assert!(completions.try_recv().is_err());
    assert!(
        storage
            .app_storage()
            .explicitly_retry_attachment(&asset, now)
            .unwrap()
    );
    assert_eq!(transfer(), storage_sqlite::AttachmentTransferState::Queued);
}

/// Rows projected before projection cached the source epoch's key stay
/// uncached. Retry must derive it from the epoch's retained anchor rather than
/// repeat the same six misses and fail again.
#[test]
fn attachment_explicit_retry_derives_an_uncached_source_epoch_key() {
    crate::tests::run_composed_app_runtime_test("attachment-retry-anchor", || async {
        use cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY;
        use cgka_traits::engine::SendIntent;
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let app = attachment_app(
            dir.path(),
            MarmotAppConfig {
                allow_loopback_blob_endpoints: true,
                deployment: crate::MarmotDeployment {
                    new_group_media_endpoints: vec![base_url.clone()],
                    ..crate::MarmotDeployment::neutral()
                },
                ..MarmotAppConfig::default()
            },
        );
        let mut client = app.client("alice").await.unwrap();
        let storage = app.account_storage("alice").unwrap();
        allow_file_fetches(&storage, crate::unix_now_seconds());
        let group_id = client
            .create_group("retry media", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let group_hex = hex::encode(group_id.as_slice());
        // Group creation caches its founding epoch; the source epoch is the
        // next one, and the group has left it by the time the row exists.
        let self_update = SendIntent::SelfUpdate {
            group_id: group_id.clone(),
        };
        client.runtime.send(self_update.clone()).await.unwrap();
        let (source_epoch, secret) = client
            .runtime
            .exporter_secret_with_epoch(&group_id, GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY, 32)
            .unwrap();
        client.runtime.send(self_update).await.unwrap();

        let (mut reference, ciphertext) =
            crate::media::tests::attachment_worker_fixture_with_secret(
                b"anchored bytes",
                secret.as_ref(),
            );
        reference.source_epoch = source_epoch.0;
        reference.locators = vec![crate::MediaLocator {
            kind: "blossom-v1".into(),
            value: format!("{base_url}/{}", reference.ciphertext_sha256),
        }];
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            send_body(&mut socket, &ciphertext).await;
        });
        // No fallback dial may leave the loopback server.
        client
            .state
            .groups
            .get_hex_mut(&group_hex)
            .unwrap()
            .encrypted_media
            .default_blob_endpoints = vec![crate::AppBlobEndpoint {
            locator_kind: "blossom-v1".into(),
            base_url,
        }];
        storage
            .app_storage()
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: "11".repeat(32),
                source_message_id_hex: Some("22".repeat(32)),
                source_epoch: Some(source_epoch.0),
                direction: "received".into(),
                sender: "33".repeat(32),
                plaintext: String::new(),
                kind: 9,
                tags: vec![fixture_tag(&reference)],
                recorded_at: 10,
                received_at: 10,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();

        // Automatic work only reads the cache: five earlier misses, then the
        // sixth in this pass fails the job.
        let now = crate::unix_now_seconds();
        let at = now - 10_000;
        admit_demands(&storage.app_storage(), at, true).unwrap();
        let (asset, _) = defer_five_times(&storage, at);
        let shared = RuntimeSharedServices::default();
        let (http, mut completions) = context();
        let mut admission = Admission::default();
        schedule_through_permit(&client, &shared, &http, &mut admission).await;
        let transfer = || {
            transfer_status(
                &storage.app_storage(),
                &group_hex,
                crate::unix_now_seconds(),
            )
            .state
        };
        assert_eq!(transfer(), storage_sqlite::AttachmentTransferState::Failed);
        assert!(completions.try_recv().is_err());

        assert!(
            storage
                .app_storage()
                .explicitly_retry_attachment(&asset, now)
                .unwrap()
        );
        schedule_through_permit(&client, &shared, &http, &mut admission).await;
        let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
            .await
            .expect("Retry must start the transfer")
            .unwrap();
        server.await.unwrap();
        complete_and_settle(&mut client, done, &shared, &http, &mut completions).await;
        assert_eq!(transfer(), storage_sqlite::AttachmentTransferState::Ready);
        assert_eq!(
            &*retained_fixture_bytes(&storage, &client, &asset, crate::unix_now_seconds()).unwrap(),
            b"anchored bytes"
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_restart_reclaims_inflight_and_late_publication_cannot_win() {
    let (_dir, client, storage, _) = offline_fixture().await;
    let now = crate::unix_now_seconds();
    admit_demands(&storage.app_storage(), now, false).unwrap();
    let asset = first_due(&storage, now);
    let old = claim_due(&storage, &asset, now);
    assert!(
        storage
            .app_storage()
            .due_attachment_acquisitions(now, 1)
            .unwrap()
            .is_empty()
    );
    let (http, _completions) = context();
    let shared = RuntimeSharedServices::default();
    let mut restarted = Admission::default();
    schedule(&client, &shared, &http, &mut restarted).unwrap();
    let now = crate::unix_now_seconds();
    assert_eq!(
        storage
            .app_storage()
            .due_attachment_acquisitions(now, 1)
            .unwrap(),
        vec![asset.clone()]
    );
    complete_fixture(&client, &old);
    assert!(retained_fixture_bytes(&storage, &client, &asset, now).is_none());
    let next = claim_due(&storage, &asset, now);
    storage
        .app_storage()
        .remove_local_attachment(GROUP, &"11".repeat(32), 0)
        .unwrap();
    complete_fixture(&client, &next);
    assert!(retained_fixture_bytes(&storage, &client, &asset, now).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_publication_digest_bug_is_terminal_and_native_default_is_on() {
    assert!(
        MarmotAppConfig::white_noise()
            .attachment_acquisition
            .is_some()
    );
    let (_dir, client, storage, _) = offline_fixture().await;
    let now = crate::unix_now_seconds();
    let entry = first_attachment(&storage);
    let storage_sqlite::AttachmentDemand::Requested(asset) = storage
        .app_storage()
        .request_attachment_acquisition(GROUP, &entry, [0; 32], now)
        .unwrap()
    else {
        panic!("demand");
    };
    let job = claim_due(&storage, &asset, now);
    complete_fixture(&client, &job);
    let status = acquisition_status(&storage, &asset);
    assert_eq!(
        status.state,
        storage_sqlite::AttachmentAcquisitionState::Blocked
    );
    assert!(status.due.is_none());
}

mod legacy_migration;
mod resume;
mod storage_block;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_worker_disk_pause_does_not_consume_attempts() {
    let (dir, mut client, store, _reference) = offline_fixture().await;
    crate::media::attachment_resume::test_free_space::set(dir.path(), 1 << 40);
    let now = crate::unix_now_seconds();
    admit_demands(&store.app_storage(), now, false).unwrap();
    let asset = first_due(&store, now);
    client
        .app
        .inner_mut()
        .config
        .attachment_acquisition
        .as_mut()
        .unwrap()
        .minimum_free_disk_bytes =
        i64::MAX as u64 - 4 * crate::media::MAX_ENCRYPTED_MEDIA_BLOB_BYTES;
    let (http, _rx) = context();
    let shared = RuntimeSharedServices::default();
    let mut admission = Admission::default();
    schedule_through_permit(&client, &shared, &http, &mut admission).await;
    let status = acquisition_status(&store, &asset);
    assert_eq!(status.attempts, 0);
    // A disk refusal parks the job for storage, with no timer: readmission
    // releases it once free space covers its target (mdk#3414).
    assert_eq!(status.due, None);
    let progress = transfer_status(&store.app_storage(), GROUP, now);
    assert_eq!(
        progress.state,
        storage_sqlite::AttachmentTransferState::StorageBlocked
    );
    assert_eq!(
        shared.attachment_transfer.available_permits(),
        crate::runtime::ATTACHMENT_TRANSFER_LIMIT
    );
    // Its target is what admission needs, so it is released exactly when the
    // device can fund it: once the reserve comes back within reach.
    let policy = super::super::super::attachment_controls::default_policy(&client.app.inner.config);
    let target: i64 = retention_fault_connection(&client.app)
        .query_row(
            "SELECT storage_blocked_headroom FROM attachment_acquisition WHERE state=4",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(target as u64, admission_need(policy.transfer_limit, None));
    client
        .app
        .inner_mut()
        .config
        .attachment_acquisition
        .as_mut()
        .unwrap()
        .minimum_free_disk_bytes = 0;
    schedule(&client, &shared, &http, &mut admission).unwrap();
    assert_ne!(
        transfer_status(&store.app_storage(), GROUP, now).state,
        storage_sqlite::AttachmentTransferState::StorageBlocked,
        "readmitted once free space covers its target"
    );
    crate::media::attachment_resume::test_free_space::clear(dir.path());
}

// A single thread lets the watch-loop proof freeze time after real database setup.
#[tokio::test(flavor = "current_thread")]
async fn attachment_cancellation_observation_error_is_not_cancellation() {
    let (_dir, _client, store, _reference) = offline_fixture().await;
    let now = crate::unix_now_seconds();
    admit_demands(&store.app_storage(), now, false).unwrap();
    let asset = first_due(&store, now);
    let job = claim_due(&store, &asset, now);
    store.close().unwrap();
    // Only bound a stuck read: the completed observation, not elapsed time,
    // proves an unavailable store did not become a cancellation.
    let observed = tokio::time::timeout(
        Duration::from_secs(5),
        cancellation_observed(&super::WorkerTaskScope::new(), &store, &job, None),
    )
    .await
    .expect("cancellation observation must complete");
    assert!(
        !observed,
        "an unobservable store must not masquerade as a durable cancel"
    );

    // A closed read fails before the explicit-request lookup, so each failed
    // connection attempt comes from a fresh observation of this isolated store.
    let (observations, mut reads) = mpsc::unbounded_channel();
    store.set_timing_observer(Some(Arc::new(move |operation, _, success| {
        if operation == storage_sqlite::SqliteTimingOperation::ConnectionWait && !success {
            let _ = observations.send(());
        }
    })));
    let (wake, updates) = watch::channel(());
    tokio::time::pause();
    let frozen_at = tokio::time::Instant::now();
    crate::media::tests::drive_with_manual_time(async {
        let watcher = cancelled(
            super::WorkerTaskScope::new(),
            store.clone(),
            job,
            updates,
            None,
        );
        tokio::pin!(watcher);
        let reobserved = async {
            reads
                .recv()
                .await
                .expect("the watcher must attempt its first read");
            wake.send(()).expect("the watcher must remain subscribed");
            reads.recv().await.expect("a wake must recheck storage");
        };
        // The second real read proves a wake did not finish the watcher.
        // Frozen time excludes the one-second recheck as an alternative cause.
        tokio::select! {
            biased;
            _ = &mut watcher => panic!("a wake without durable cancellation must keep watching"),
            _ = reobserved => {},
        }
    })
    .await;
    assert_eq!(
        tokio::time::Instant::now(),
        frozen_at,
        "the notification, not the periodic timer, must cause the second read"
    );
    store.set_timing_observer(None);
}

fn automatic_target() -> crate::AttachmentLocalTarget {
    crate::AttachmentLocalTarget {
        message_id_hex: "11".repeat(32),
        source_message_id_hex: "22".repeat(32),
        attachment_index: 0,
    }
}
fn all_attachment_permission() -> crate::AttachmentAutomaticPermission {
    crate::AttachmentAutomaticPermission {
        images: true,
        videos: true,
        audio: true,
        files: true,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_host_managed_requires_demand_and_fences_permission_generations() {
    let (_dir, mut client, storage, reference) = offline_fixture().await;
    assert!(matches!(
        client
            .app
            .runtime()
            .begin_attachment_permission_update("alice")
            .await,
        Err(AppError::AttachmentModeRequired)
    ));
    client.app.inner_mut().config.attachment_acquisition_mode =
        crate::AttachmentAcquisitionMode::HostManaged;
    let runtime = client.app.runtime();
    let group = GroupId::new(vec![0xab; 16]);
    let (http, _completions) = context();
    let mut admission = Admission::default();
    // Startup cannot turn projection demand into network acquisition.
    schedule(&client, &runtime.shared, &http, &mut admission).unwrap();
    assert!(
        storage
            .app_storage()
            .due_attachment_acquisitions(crate::unix_now_seconds(), 64)
            .unwrap()
            .is_empty()
    );
    let denied = runtime
        .request_automatic_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(!denied.newly_queued);
    assert_eq!(
        denied.status.unwrap().state,
        storage_sqlite::AttachmentTransferState::PolicyBlocked
    );
    let stale = runtime
        .begin_attachment_permission_update("alice")
        .await
        .unwrap();
    let current = runtime
        .begin_attachment_permission_update("alice")
        .await
        .unwrap();
    assert!(
        !runtime
            .set_attachment_automatic_permission("alice", stale, all_attachment_permission())
            .await
            .unwrap()
    );
    assert!(
        runtime
            .set_attachment_automatic_permission(
                "alice",
                current.clone(),
                all_attachment_permission()
            )
            .await
            .unwrap()
    );
    assert!(
        !runtime
            .set_attachment_automatic_permission("alice", current, all_attachment_permission())
            .await
            .unwrap()
    );
    schedule(&client, &runtime.shared, &http, &mut admission).unwrap();
    assert!(
        storage
            .app_storage()
            .due_attachment_acquisitions(crate::unix_now_seconds(), 64)
            .unwrap()
            .is_empty(),
        "permission alone is not demand"
    );
    let result = runtime
        .request_automatic_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(result.newly_queued);
    let updates = runtime.shared.attachment_updates.subscribe();
    let repeated = runtime
        .request_automatic_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(!repeated.newly_queued);
    assert!(
        !updates.has_changed().unwrap(),
        "unchanged demand must not create a presentation wake loop"
    );
    let asset = result.status.unwrap().reference.unwrap();
    let now = crate::unix_now_seconds();
    let job = storage
        .app_storage()
        .claim_attachment_acquisition(&asset, now, now + 100)
        .unwrap()
        .unwrap();
    let lease = runtime
        .shared
        .attachment_permissions
        .lease(
            &storage.app_storage().attachment_store_identity().unwrap(),
            crate::AttachmentAcquisitionMode::HostManaged,
            storage.app_storage().automatic_fetch_policy().unwrap(),
            &reference.media_type,
        )
        .unwrap();
    assert!(lease.allowed());
    let next = runtime
        .begin_attachment_permission_update("alice")
        .await
        .unwrap();
    assert!(!lease.allowed());
    assert!(
        !storage
            .app_storage()
            .begin_attachment_network_attempt(&job, now)
            .unwrap()
    );
    assert!(
        !storage
            .app_storage()
            .attachment_transfer_is_active(&job, now)
            .unwrap()
    );
    assert!(
        runtime
            .set_attachment_automatic_permission("alice", next.clone(), all_attachment_permission())
            .await
            .unwrap()
    );
    assert!(
        !lease.allowed(),
        "reapproval must not revive an old transfer"
    );
    let replacement = client.app.runtime();
    assert!(
        !replacement
            .set_attachment_automatic_permission("alice", next, all_attachment_permission())
            .await
            .unwrap()
    );
    assert_eq!(
        replacement
            .request_automatic_attachment("alice", &group, automatic_target())
            .await
            .unwrap()
            .status
            .unwrap()
            .state,
        storage_sqlite::AttachmentTransferState::Paused
    );
    let pending_callback = runtime
        .begin_attachment_permission_update("alice")
        .await
        .unwrap();
    runtime.accounts.deactivate_account("alice").await.unwrap();
    assert!(matches!(
        runtime.begin_attachment_permission_update("alice").await,
        Err(AppError::AttachmentAccountSignedOut)
    ));
    assert!(
        !runtime
            .set_attachment_automatic_permission(
                "alice",
                pending_callback.clone(),
                all_attachment_permission()
            )
            .await
            .unwrap()
    );
    // Reopening the same retained account store must not revive its old approval.
    AccountHome::open(_dir.path())
        .set_account_signed_out("alice", false)
        .unwrap();
    assert!(
        !runtime
            .set_attachment_automatic_permission(
                "alice",
                pending_callback,
                all_attachment_permission()
            )
            .await
            .unwrap()
    );
    assert_eq!(
        runtime
            .request_automatic_attachment("alice", &group, automatic_target())
            .await
            .unwrap()
            .status
            .unwrap()
            .state,
        storage_sqlite::AttachmentTransferState::Paused
    );
    AccountHome::open(_dir.path())
        .create_account("bob")
        .unwrap();
    let bob = client.app.account_storage("bob").unwrap();
    seed(&bob, &reference, false);
    assert_eq!(
        runtime
            .request_automatic_attachment("bob", &group, automatic_target())
            .await
            .unwrap()
            .status
            .unwrap()
            .state,
        storage_sqlite::AttachmentTransferState::PolicyBlocked
    );
}

/// Explicit promotion detaches automatic permission while retaining the same
/// transport lease; later deliberate cancellation still stops that attempt.
// A single thread lets the watcher proof freeze time after real database setup.
#[tokio::test(flavor = "current_thread")]
async fn promoted_attempt_survives_automatic_revocation_without_extending_lease() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            attachment_acquisition_mode: crate::AttachmentAcquisitionMode::HostManaged,
            ..MarmotAppConfig::white_noise()
        },
    );
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let generation = runtime
        .begin_attachment_permission_update("alice")
        .await
        .unwrap();
    assert!(
        runtime
            .set_attachment_automatic_permission(
                "alice",
                generation,
                crate::AttachmentAutomaticPermission {
                    images: true,
                    ..Default::default()
                }
            )
            .await
            .unwrap()
    );
    let storage = app.account_storage("alice").unwrap();
    let app = storage.app_storage();
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"promotion bytes");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://blob.example/{}", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    let now = crate::unix_now_seconds();
    let selected = app
        .attachment_history_page(GROUP, 1, None)
        .unwrap()
        .entries
        .remove(0);
    let storage_sqlite::AttachmentDemand::Requested(asset) = app
        .request_attachment_acquisition(
            GROUP,
            &selected,
            crate::media::media_hash_from_reference(&reference).unwrap(),
            now,
        )
        .unwrap()
    else {
        panic!("request")
    };
    let job = app
        .claim_attachment_acquisition(&asset, now, now + 180)
        .unwrap()
        .unwrap();
    let deadline = app
        .attachment_acquisition_status(&asset)
        .unwrap()
        .unwrap()
        .due;
    let identity = app.attachment_store_identity().unwrap();
    let permission = runtime
        .shared
        .attachment_permissions
        .lease(
            &identity,
            crate::AttachmentAcquisitionMode::HostManaged,
            app.automatic_fetch_policy().unwrap(),
            "image/png",
        )
        .unwrap();
    assert!(app.promote_attachment_demand(&asset, now).unwrap());
    runtime
        .begin_attachment_permission_update("alice")
        .await
        .unwrap();
    assert!(!permission.allowed());
    // Await the actual read and classification; a timer cannot prove that
    // the promoted attempt was observed after automatic permission revoked.
    let observed = tokio::time::timeout(
        Duration::from_secs(5),
        cancellation_observed(
            &super::WorkerTaskScope::new(),
            &storage,
            &job,
            Some(&permission),
        ),
    )
    .await
    .expect("promoted attempt cancellation observation must complete");
    assert!(
        !observed,
        "revoking automatic permission must not cancel an explicit attempt"
    );

    let (observations, mut reads) = mpsc::unbounded_channel();
    storage.set_timing_observer(Some(Arc::new(move |operation, _, success| {
        if operation == storage_sqlite::SqliteTimingOperation::ConnectionWait && success {
            let _ = observations.send(());
        }
    })));
    let (wake, updates) = watch::channel(());
    tokio::time::pause();
    let frozen_at = tokio::time::Instant::now();
    crate::media::tests::drive_with_manual_time(async {
        // Keep the original revoked lease on this same watcher through the
        // spurious notification, lease check, and final durable cancellation.
        let watcher = cancelled(
            super::WorkerTaskScope::new(),
            storage.clone(),
            job,
            updates,
            Some(permission),
        );
        tokio::pin!(watcher);
        let reobserved = async {
            // Each successful observation locks once for active state and once
            // for explicit demand. A third lock must follow the watch wake.
            reads.recv().await.expect("the watcher must read active state");
            reads.recv().await.expect("the watcher must read explicit demand");
            wake.send(()).expect("the promoted watcher must remain subscribed");
            reads.recv().await.expect("a wake must recheck the promoted attempt");
        };
        tokio::select! {
            biased;
            _ = &mut watcher => panic!("revoked automatic permission must not end the promoted watcher"),
            _ = reobserved => {},
        }
        storage.set_timing_observer(None);
        assert_eq!(
            tokio::time::Instant::now(),
            frozen_at,
            "the watch wake, not the periodic timer, must cause the third read"
        );
        assert_eq!(
            app.attachment_acquisition_status(&asset)
                .unwrap()
                .unwrap()
                .due,
            deadline
        );
        app.cancel_attachment_acquisition(&asset).unwrap();
        wake.send(()).expect("durable cancellation must wake the same watcher");
        watcher.await;
    })
    .await;
}

/// Keep the real incoming GET and verified local read independent of outgoing SQL failures.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_worker_downloads_despite_outgoing_maintenance_failures() {
    download_without_engine_and_retain(false, "received", true).await;
}

/// Open a second encrypted connection only to inject deterministic test faults.
fn retention_fault_connection(app: &MarmotApp) -> rusqlite::Connection {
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
    connection
}

/// Every core source entry point must commit despite a deterministic optional byte-write failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outgoing_retention_failure_preserves_all_source_projection_paths() {
    let (_dir, client, storage, reference) = offline_fixture().await;
    let connection = retention_fault_connection(&client.app);
    let token = storage
        .app_storage()
        .stage_attachment_uploads(GROUP, 3, &[b"retained worker bytes"], 10, 1_000_000)
        .unwrap();
    bind_upload(&storage.app_storage(), &token, &reference);
    connection.execute_batch("CREATE TRIGGER fail_optional_bytes BEFORE INSERT ON retained_attachment_bytes BEGIN SELECT RAISE(ABORT,'generated optional retention fault'); END;").unwrap();
    let mut message = crate::AppMessageProjection {
        authority: None,
        message_id_hex: "55".repeat(32),
        source_message_id_hex: Some("66".repeat(32)),
        direction: "sent".into(),
        group_id_hex: GROUP.into(),
        sender: "33".repeat(32),
        plaintext: "accepted".into(),
        kind: 9,
        tags: vec![reference.imeta_tag()],
        source_epoch: Some(3),
        retention: None,
        recorded_at: Some(10),
        origin_commit_id: None,
        moderation_grant: false,
    };
    client
        .app
        .record_account_app_event_at("alice", &message, 10)
        .unwrap();
    message.message_id_hex = "77".repeat(32);
    message.source_message_id_hex = None;
    message.source_epoch = None;
    client
        .app
        .record_account_app_event_refreshing_moderation_grant("alice", &message)
        .unwrap();
    client
        .app
        .finalize_account_app_event_source_retention(
            "alice",
            GROUP,
            &message.message_id_hex,
            Some(&"88".repeat(32)),
            3,
            crate::AppMessageRetentionDecision::new(10, 0),
            None,
        )
        .unwrap();
    let rows: i64 = connection.query_row("SELECT count(*) FROM app_events WHERE direction='sent' AND source_message_id_hex IS NOT NULL",[],|row|row.get(0)).unwrap();
    assert_eq!(
        rows, 2,
        "both confirmed sources survive the retention fault"
    );
    assert_eq!(
        connection
            .query_row(
                "SELECT count(*) FROM retained_attachment_bytes",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    assert!(
        connection
            .query_row(
                "SELECT count(*) FROM chat_list_rows WHERE group_id_hex=?1",
                [GROUP],
                |row| row.get::<_, i64>(0)
            )
            .unwrap()
            > 0
    );
    connection
        .execute_batch("DROP TRIGGER fail_optional_bytes")
        .unwrap();
    assert!(
        storage
            .app_storage()
            .recover_attachment_uploads(11, 64, 1_000_000)
            .unwrap()
            > 0
    );
}

/// Deliberate Retry may fetch a replacement even when a pending sibling holds a quarantine marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_worker_quarantined_outgoing_retry_downloads_once_and_retains() {
    download_without_engine_and_retain(true, "sent", false).await;
}

/// Reads a retained body the way the runtime does: the database authorizes
/// and locates it, and a media-file body is read through the account's store.
pub(super) fn read_retained(
    storage: &SqliteAccountStorage,
    app: &crate::MarmotApp,
    label: &str,
    reference: &storage_sqlite::AttachmentAssetRef,
    now: u64,
    offset: u64,
    limit: usize,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, AppError> {
    match storage
        .app_storage()
        .retained_attachment_read(reference, now, offset, limit)?
    {
        None => Ok(None),
        Some(storage_sqlite::RetainedAttachmentRead::Bytes(bytes)) => Ok(Some(bytes)),
        Some(storage_sqlite::RetainedAttachmentRead::MediaFile(id)) => {
            let media = app.account_media_store(label, storage)?;
            let mut bytes = zeroize::Zeroizing::new(vec![0; limit]);
            let Some(read) = media
                .read_at(&id, offset, &mut bytes)
                .map_err(storage_sqlite::media_storage_error)?
            else {
                return Ok(None);
            };
            bytes.truncate(read);
            Ok(Some(bytes))
        }
    }
}

/// Processes a media completion the way the worker loop does, including the
/// follow-up that a body's publication on the blocking pool sends back.
pub(super) async fn complete_and_settle(
    client: &mut AppClient,
    done: MediaHttpDone,
    shared: &RuntimeSharedServices,
    http: &MediaHttpContext,
    completions: &mut mpsc::UnboundedReceiver<MediaHttpDone>,
) {
    let publishes = matches!(
        &done.completion,
        MediaHttpCompletion::Attachment { result: Ok(_), .. }
    );
    complete_media_http(client, done, shared, http).await;
    if publishes {
        let retained = tokio::time::timeout(Duration::from_secs(60), completions.recv())
            .await
            .expect("publication finishes on the blocking pool")
            .expect("publication completion");
        assert!(matches!(
            retained.completion,
            MediaHttpCompletion::AttachmentRetained { .. }
        ));
        complete_media_http(client, retained, shared, http).await;
    }
}

/// Records a second message carrying the same attachment as `seed`, then
/// downloads it "elsewhere": its body is retained in the media store directly.
fn retain_twin(
    client: &AppClient,
    storage: &SqliteAccountStorage,
    reference: &crate::MediaAttachmentReference,
) {
    let tag = fixture_tag(reference);
    let (message, source) = ("44".repeat(32), "55".repeat(32));
    storage
        .app_storage()
        .record_app_event(&StoredAppEvent {
            group_id_hex: GROUP.into(),
            message_id_hex: message.clone(),
            source_message_id_hex: Some(source.clone()),
            source_epoch: Some(3),
            direction: "received".into(),
            sender: "33".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![tag],
            recorded_at: 11,
            received_at: 11,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
    let now = crate::unix_now_seconds();
    admit_demands(&storage.app_storage(), now, false).unwrap();
    let twin = storage
        .app_storage()
        .attachment_transfer_status(GROUP, &message, &source, 0, now, true)
        .unwrap()
        .unwrap()
        .reference
        .unwrap();
    let job = storage
        .app_storage()
        .claim_attachment_acquisition(&twin, now, now + 600)
        .unwrap()
        .unwrap();
    let body = b"retained worker bytes";
    let media = client
        .app
        .account_media_store(&client.state.label, storage)
        .unwrap();
    let clock = crate::unix_now_seconds;
    assert!(matches!(
        media
            .publish(
                &storage.app_storage().attachment_publication(&job, &clock),
                media_store::Category::Retained,
                &mut std::io::Cursor::new(&body[..]),
                body.len() as u64,
                job.plaintext_digest().unwrap(),
                now,
                &|| false,
            )
            .unwrap(),
        media_store::PublishOutcome::Published(_)
    ));
}

/// Content another slot already retains is attached before the download-only
/// gates, so neither low disk (no room for a new body) nor missing
/// source-epoch material (no way to decrypt one) can defer or fail the slot.
async fn reuse_skips_download_gates(low_disk: bool) {
    let (dir, mut client, storage, reference) = offline_fixture().await;
    // The source epoch's key is missing: a download could not be prepared.
    assert_missing_secret(&client, reference.clone());
    retain_twin(&client, &storage, &reference);
    if low_disk {
        crate::media::attachment_resume::test_free_space::set(dir.path(), 0);
    }
    let now = crate::unix_now_seconds();
    let shared = RuntimeSharedServices::default();
    allow_file_fetches(&storage, now);
    admit_demands(&storage.app_storage(), now, false).unwrap();
    let (http, mut completions) = context();
    let mut admission = Admission::default();
    schedule_through_permit(&client, &shared, &http, &mut admission).await;
    let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
        .await
        .expect("the retained twin is attached without waiting on a download")
        .unwrap();
    assert!(matches!(
        &done.completion,
        MediaHttpCompletion::Attachment {
            result: Ok(crate::client::AcquiredMediaBody::Retained),
            ..
        }
    ));
    complete_and_settle(&mut client, done, &shared, &http, &mut completions).await;
    let status = transfer_status(&storage.app_storage(), GROUP, now);
    assert_eq!(status.state, storage_sqlite::AttachmentTransferState::Ready);
    assert_eq!(
        &*retained_fixture_bytes(
            &storage,
            &client,
            &status.reference.unwrap(),
            crate::unix_now_seconds()
        )
        .unwrap(),
        b"retained worker bytes"
    );
    if low_disk {
        crate::media::attachment_resume::test_free_space::clear(dir.path());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_reuse_attaches_a_retained_twin_despite_low_disk() {
    reuse_skips_download_gates(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_reuse_attaches_a_retained_twin_without_source_epoch_material() {
    reuse_skips_download_gates(false).await;
}

/// A media store is created like a database open: refused once storage
/// closes, even by a caller still holding a database handle, and every store
/// created before the close is closed with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn media_stores_close_with_storage_and_are_refused_afterwards() {
    let (_dir, client, storage, _) = offline_fixture().await;
    let media = client.app.account_media_store("alice", &storage).unwrap();
    assert!(!media.is_closed());
    client.app.close_storage().unwrap();
    assert!(media.is_closed());
    assert!(client.app.account_media_store("alice", &storage).is_err());
}

/// A caller still holding a database handle that removal evicted can neither
/// recreate the account's media store afterwards nor, once the account is
/// opened again, replace and close the new store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evicted_database_handles_cannot_create_or_replace_media_stores() {
    let (_dir, client, stale, _) = offline_fixture().await;
    let app = &client.app;
    let evicted = app.account_media_store("alice", &stale).unwrap();
    app.drop_account_caches("alice");
    assert!(evicted.is_closed());
    assert!(app.account_media_store("alice", &stale).is_err());

    let reopened = app.account_storage("alice").unwrap();
    assert!(!reopened.shares_connection_with(&stale));
    let current = app.account_media_store("alice", &reopened).unwrap();
    assert!(app.account_media_store("alice", &stale).is_err());
    assert!(
        !current.is_closed(),
        "a stale handle must not close the current store"
    );
    assert!(
        !app.account_media_store("alice", &reopened)
            .unwrap()
            .is_closed()
    );
}

/// Automatic demand does not fetch an attachment already past the "Keep
/// media" window (mdk#2314 step 10): it shows as cleaned by the setting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keep_media_skips_automatic_demand_past_the_window() {
    let (_dir, _client, store, _reference) = offline_fixture().await;
    let app_storage = store.app_storage();
    app_storage
        .set_attachment_keep_media(storage_sqlite::AttachmentKeepMedia::ThirtyDays)
        .unwrap();
    let now = crate::unix_now_seconds();
    admit_demands(&app_storage, now, false).unwrap();
    assert!(
        app_storage
            .due_attachment_acquisitions(now, 1)
            .unwrap()
            .is_empty(),
        "nothing to fetch"
    );
    let status = transfer_status(&app_storage, GROUP, now);
    assert_eq!(
        status.state,
        storage_sqlite::AttachmentTransferState::CleanedBySetting
    );
}

/// The maintenance batch at worker start applies "Keep media" to retained
/// attachments, waking observers with a state change, then waits an hour
/// before sweeping again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_maintenance_batch_cleans_past_the_keep_media_window() {
    let (_dir, client, store, _reference) = offline_fixture().await;
    let app_storage = store.app_storage();
    let now = crate::unix_now_seconds();
    admit_demands(&app_storage, now, false).unwrap();
    let asset = first_due(&store, now);
    let job = claim_due(&store, &asset, now);
    assert_eq!(
        app_storage
            .complete_attachment_acquisition(&job, b"retained worker bytes", now, 10_000_000)
            .unwrap(),
        storage_sqlite::AttachmentPublishResult::Published
    );
    app_storage
        .set_attachment_keep_media(storage_sqlite::AttachmentKeepMedia::OneYear)
        .unwrap();

    let shared = RuntimeSharedServices::default();
    let updates = shared.attachment_updates.subscribe();
    let mut admission = Admission::default();
    spawn_legacy_migration(&client, &shared, &mut admission, false);
    admission.legacy_migration.take().unwrap().await.unwrap();
    let status = transfer_status(&app_storage, GROUP, now);
    assert_eq!(
        status.state,
        storage_sqlite::AttachmentTransferState::CleanedBySetting
    );
    assert!(updates.has_changed().unwrap(), "observers are woken");
    assert!(
        *updates.borrow() > 0,
        "leaving Ready for CleanedBySetting is a state change"
    );
    assert!(
        admission.keep_media_due.unwrap()
            > tokio::time::Instant::now() + KEEP_MEDIA_SWEEP_INTERVAL - Duration::from_secs(60)
    );
    assert!(
        !admission
            .keep_media_more
            .load(std::sync::atomic::Ordering::Acquire)
    );
}

/// Starts nothing new until the media sweep task this admission holds, if
/// any, has finished.
async fn finish_media_sweep(admission: &mut Admission) {
    if let Some(task) = admission.media_sweep.take() {
        task.await.unwrap();
    }
}

struct Sweep {
    telemetry: marmot_observability::PerformanceRecorder,
    storage: SqliteAppStorage,
    media: AccountMediaStore,
}

impl Sweep {
    fn new(client: &AppClient, storage: &SqliteAccountStorage) -> Self {
        Self {
            telemetry: Default::default(),
            storage: storage.app_storage(),
            media: client.app.account_media_store("alice", storage).unwrap(),
        }
    }

    fn completed(&self) -> u64 {
        self.telemetry
            .snapshot()
            .runtime_operations
            .into_iter()
            .find(|snapshot| snapshot.operation == RuntimeOp::WorkerMediaSweep)
            .unwrap()
            .completed
    }

    fn run(&self, admission: &mut Admission, until_complete: bool) -> impl Future<Output = ()> {
        self.run_with_storage_work(admission, 0, until_complete)
    }

    fn run_with_storage_work(
        &self,
        admission: &mut Admission,
        storage_work_cleanup: u64,
        until_complete: bool,
    ) -> impl Future<Output = ()> {
        spawn_media_sweep(
            admission,
            &self.storage,
            self.media.clone(),
            storage_work_cleanup,
            until_complete,
            &self.telemetry,
        );
        finish_media_sweep(admission)
    }
}

fn insert_pending(
    catalog: &impl media_store::MediaCatalog,
    id: media_store::FileId,
    digest: [u8; 32],
) {
    catalog
        .insert_pending(&media_store::NewFile {
            id,
            key: media_store::FileKey::from_bytes([1; 32]),
            category: Category::Retained,
            byte_len: 1,
            digest,
            created_at: 1,
        })
        .unwrap();
}

/// The media sweep runs to completion when a worker takes ownership, then
/// again only once something may have left work for it: here, a deleted
/// media row. With nothing changed it starts no batch at all (mdk#2923 §4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_media_sweep_runs_again_only_once_a_media_row_was_deleted() {
    use media_store::MediaCatalog;
    let (_dir, client, storage, _) = offline_fixture().await;
    let sweep = Sweep::new(&client, &storage);
    let mut admission = Admission::default();
    sweep.run(&mut admission, true).await;
    assert_eq!(sweep.completed(), 1, "the ownership sweep runs");
    for _ in 0..3 {
        sweep.run(&mut admission, false).await;
    }
    assert_eq!(sweep.completed(), 1, "nothing changed, so no batch starts");

    let catalog = storage_sqlite::SqliteMediaCatalog::new(sweep.storage.clone());
    let id = media_store::FileId([7; 16]);
    insert_pending(&catalog, id, [2; 32]);
    assert!(catalog.abandon_pending(id).unwrap());
    // The deletion owes batches until one reaches the end of the store.
    let mut batches = 0;
    loop {
        let before = sweep.completed();
        sweep.run(&mut admission, false).await;
        if sweep.completed() == before {
            break;
        }
        batches += 1;
        assert!(batches < 1000, "the sweep settles");
    }
    assert!(batches >= 1, "a deleted media row owes a sweep");
}

/// What housekeeping derived from one opened database is dropped when the
/// account's database is another one: a reopened, reset or replaced
/// database starts unlatched (mdk#2923 §4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn housekeeping_latches_reset_for_another_opened_database() {
    use std::sync::atomic::Ordering;
    let (_dir, client, stale, _) = offline_fixture().await;
    let app = &client.app;
    let mut latches = HousekeepingLatches::default();
    latches.bind(&stale.app_storage());
    latches.legacy_bodies_done.store(true, Ordering::Release);
    latches.database_avatars_done.store(true, Ordering::Release);
    latches.compaction_settled.store(true, Ordering::Release);
    latches.sweep_cleanup_seen = Some(0);
    latches.bind(&stale.app_storage());
    assert!(
        latches.legacy_bodies_done.load(Ordering::Acquire),
        "same database keeps them"
    );

    app.drop_account_caches("alice");
    let reopened = app.account_storage("alice").unwrap();
    latches.bind(&reopened.app_storage());
    assert!(!latches.legacy_bodies_done.load(Ordering::Acquire));
    assert!(!latches.database_avatars_done.load(Ordering::Acquire));
    assert!(!latches.compaction_settled.load(Ordering::Acquire));
    assert_eq!(latches.sweep_cleanup_seen, None, "a sweep is owed again");
}

/// The housekeeping batch spawns while any part of it is owed and not
/// otherwise (mdk#2923 §4). Finished one-time work (no legacy bodies or
/// database-held avatars on a fresh account, an incremental database, the
/// startup truncate) latches; a deferred outcome never does: keep-media
/// `more`, the hourly recheck and a deletion each owe another batch. An owed
/// WAL truncate waits for the recheck, so a reader that keeps blocking it
/// costs one batch per recheck, not one per tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_housekeeping_batch_runs_only_while_a_part_is_owed() {
    use media_store::MediaCatalog;
    use std::sync::atomic::Ordering;
    let (_dir, client, storage, _) = offline_fixture().await;
    let runtime = crate::MarmotAppRuntime::new(client.app.clone());
    let shared = runtime.shared_services();
    let mut admission = Admission::default();
    let batches = || {
        shared
            .observer
            .performance()
            .snapshot()
            .runtime_operations
            .into_iter()
            .find(|snapshot| snapshot.operation == RuntimeOp::WorkerMaintenanceHousekeepingBatch)
            .unwrap()
            .completed
    };
    let run = async |admission: &mut Admission| {
        spawn_legacy_migration(&client, &shared, admission, false);
        if let Some(task) = admission.legacy_migration.take() {
            task.await.unwrap();
        }
    };
    run(&mut admission).await;
    assert_eq!(batches(), 1, "the first batch derives everything");
    assert!(admission.latches.legacy_bodies_done.load(Ordering::Acquire));
    assert!(
        admission
            .latches
            .database_avatars_done
            .load(Ordering::Acquire)
    );
    assert!(admission.latches.compaction_settled.load(Ordering::Acquire));
    for _ in 0..3 {
        run(&mut admission).await;
    }
    assert_eq!(batches(), 1, "nothing owed, so no batch");

    admission.keep_media_more.store(true, Ordering::Release);
    run(&mut admission).await;
    run(&mut admission).await;
    assert_eq!(batches(), 2, "keep-media more owes one batch");

    admission.latches.recheck_due = Some(tokio::time::Instant::now() - Duration::from_secs(1));
    run(&mut admission).await;
    run(&mut admission).await;
    assert_eq!(batches(), 3, "the deferred recheck owes one batch");

    let catalog = storage_sqlite::SqliteMediaCatalog::new(storage.app_storage());
    let id = media_store::FileId([9; 16]);
    insert_pending(&catalog, id, [3; 32]);
    assert!(catalog.abandon_pending(id).unwrap());
    run(&mut admission).await;
    run(&mut admission).await;
    assert_eq!(
        batches(),
        4,
        "a deletion frees pages, so reclaim checks once"
    );

    // A reader on another connection holds a snapshot of a non-empty WAL,
    // so the truncate stays owed.
    insert_pending(&catalog, media_store::FileId([10; 16]), [4; 32]);
    let reader = retention_fault_connection(&client.app);
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
        .unwrap();
    let app_storage = storage.app_storage();
    assert!(!app_storage.truncate_wal().unwrap(), "the reader blocks it");
    assert!(app_storage.wal_truncate_pending());
    for _ in 0..3 {
        run(&mut admission).await;
    }
    assert_eq!(batches(), 4, "an owed truncate alone owes no batch");

    reader.execute_batch("COMMIT").unwrap();
    admission.latches.recheck_due = Some(tokio::time::Instant::now() - Duration::from_secs(1));
    run(&mut admission).await;
    assert_eq!(batches(), 5, "the recheck retries it");
    assert!(!app_storage.wal_truncate_pending(), "and it truncates");
    runtime.shutdown().await;
}

/// A sweep batch that fails on a row has already moved its cursor past it,
/// so the rest of that pass would skip the row. A full rescan from the start
/// is owed instead, on the hourly recheck, and finishing the pass does not
/// clear it: the row is visited again then. A row that keeps failing costs
/// one pass per recheck, never one per tick (mdk#2923).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_sweep_row_is_revisited_by_the_hourly_rescan_not_every_tick() {
    use media_store::{FileState, MediaCatalog};
    let (_dir, client, storage, _) = offline_fixture().await;
    let sweep = Sweep::new(&client, &storage);
    let mut admission = Admission::default();
    // A pending row is one the sweep removes: whether it is still there
    // shows whether a pass got to it.
    let catalog = storage_sqlite::SqliteMediaCatalog::new(sweep.storage.clone());
    let id = media_store::FileId([6; 16]);
    insert_pending(&catalog, id, [4; 32]);
    sweep.media.fail_sweep_row_for_test(Some(id));
    let recheck_now = |admission: &mut Admission| {
        admission.latches.sweep_rescan_due =
            Some(tokio::time::Instant::now() - Duration::from_secs(1));
    };

    sweep.run(&mut admission, true).await;
    assert_eq!(sweep.completed(), 1);
    assert_eq!(catalog.file_state(id).unwrap(), Some(FileState::Pending));
    for _ in 0..5 {
        sweep.run(&mut admission, false).await;
    }
    assert_eq!(sweep.completed(), 1, "a failure is not retried every tick");
    assert!(
        admission.latches.sweep_rescan_due.is_some(),
        "a rescan is owed"
    );

    // Another deletion owes the sweep again, and it finishes the current
    // pass. That pass resumes past the failed row, so it does not settle
    // the rescan.
    let other = media_store::FileId([8; 16]);
    insert_pending(&catalog, other, [5; 32]);
    assert!(catalog.abandon_pending(other).unwrap());
    for _ in 0..1000 {
        let before = sweep.completed();
        sweep.run(&mut admission, false).await;
        if sweep.completed() == before {
            break;
        }
    }
    assert!(sweep.completed() > 1, "the deletion owed a batch");
    assert_eq!(catalog.file_state(id).unwrap(), Some(FileState::Pending));
    assert!(
        admission
            .latches
            .sweep_rescan
            .load(std::sync::atomic::Ordering::Acquire),
        "finishing the pass leaves the rescan owed"
    );
    let base = sweep.completed();

    // A row that keeps failing: one pass per recheck.
    for round in 1..=2 {
        recheck_now(&mut admission);
        sweep.run(&mut admission, false).await;
        assert_eq!(sweep.completed(), base + round, "one rescan on the recheck");
        for _ in 0..3 {
            sweep.run(&mut admission, false).await;
        }
        assert_eq!(
            sweep.completed(),
            base + round,
            "and nothing until the next"
        );
    }

    // Once the row no longer fails, the next recheck's rescan reaches it.
    sweep.media.fail_sweep_row_for_test(None);
    recheck_now(&mut admission);
    for _ in 0..1000 {
        let before = sweep.completed();
        sweep.run(&mut admission, false).await;
        if sweep.completed() == before {
            break;
        }
    }
    assert_eq!(
        catalog.file_state(id).unwrap(),
        None,
        "the rescan removed it"
    );
}

/// Every media store call runs on the blocking pool: the sweep lock may be
/// held by an earlier batch (for example one waiting on a compacting
/// connection), so starting a sweep, even one that restarts the cursor,
/// never takes it on the async worker (mdk#2923).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn starting_a_sweep_never_waits_for_the_store_sweep_lock() {
    let (_dir, client, storage, _) = offline_fixture().await;
    let sweep = Sweep::new(&client, &storage);
    let (release, released) = std::sync::mpsc::channel();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let holder = {
        let media = sweep.media.clone();
        std::thread::spawn(move || {
            let _hold = media.hold_sweep_for_test();
            held_tx.send(()).unwrap();
            released
                .recv_timeout(Duration::from_secs(5))
                .expect("the worker must return before the sweep lock is released");
        })
    };
    held_rx.recv().unwrap();
    let mut admission = Admission::default();
    spawn_media_sweep(
        &mut admission,
        &sweep.storage,
        sweep.media.clone(),
        0,
        true,
        &sweep.telemetry,
    );
    assert!(
        admission
            .media_sweep
            .as_ref()
            .is_some_and(|task| !task.is_finished())
    );
    assert_eq!(sweep.completed(), 0);
    release.send(()).unwrap();
    holder.join().unwrap();
    finish_media_sweep(&mut admission).await;
    assert_eq!(sweep.completed(), 1);
}

/// A file a failed best-effort unlink leaves behind may lie behind the
/// cursor of a pass already in progress, so resuming that pass would never
/// reach it. The store reporting it owes a pass from the start, which
/// removes it (mdk#2923).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_left_behind_mid_pass_is_reached_by_a_restarted_sweep() {
    use media_store::MediaCatalog;
    let (_dir, client, storage, _) = offline_fixture().await;
    let sweep = Sweep::new(&client, &storage);
    let mut admission = Admission::default();
    let plant = |id: media_store::FileId| {
        let path = sweep.media.path(&id);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"orphan").unwrap();
    };
    sweep.run(&mut admission, true).await;

    // More orphans in a late shard than one batch takes, so a pass stops
    // part-way through that shard, past every earlier one.
    for index in 0..(MEDIA_SWEEP_BATCH + 40) as u16 {
        let mut id = [0xf0; 16];
        id[1..3].copy_from_slice(&index.to_be_bytes());
        plant(media_store::FileId(id));
    }
    let catalog = storage_sqlite::SqliteMediaCatalog::new(sweep.storage.clone());
    let deleted = media_store::FileId([0x30; 16]);
    insert_pending(&catalog, deleted, [6; 32]);
    assert!(catalog.abandon_pending(deleted).unwrap());
    sweep.run(&mut admission, false).await;
    assert!(
        admission
            .latches
            .sweep_unfinished
            .load(std::sync::atomic::Ordering::Acquire),
        "the pass stopped part-way"
    );

    // An early-shard file is left behind, and a failed unlink reports it.
    let left = media_store::FileId([0x01; 16]);
    plant(left);
    let blocked = media_store::FileId([0x02; 16]);
    std::fs::create_dir_all(sweep.media.path(&blocked).join("held")).unwrap();
    sweep.media.unlink_released(&[blocked]);
    std::fs::remove_dir_all(sweep.media.path(&blocked)).unwrap();

    for _ in 0..1000 {
        sweep.run(&mut admission, false).await;
        if !admission
            .latches
            .sweep_unfinished
            .load(std::sync::atomic::Ordering::Acquire)
        {
            break;
        }
    }
    assert!(
        !sweep.media.path(&left).exists(),
        "the restarted pass reached the file behind the old cursor"
    );
}

/// A trigger-driven media deletion (on this connection or via the per-account
/// post-commit counter from another connection) arriving mid-pass queues one
/// follow-up pass once the current pass finishes, so files orphaned in
/// already-visited shards are reached without starving forward progress
/// (mdk#2923, mdk#3265).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trigger_driven_deletion_mid_pass_queues_a_follow_up_sweep() {
    use media_store::MediaCatalog;
    let (_dir, client, storage, _) = offline_fixture().await;
    let sweep = Sweep::new(&client, &storage);
    let mut admission = Admission::default();
    let plant = |id: media_store::FileId| {
        let path = sweep.media.path(&id);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs_private::write_private(&path, b"orphan").unwrap();
    };
    sweep.run_with_storage_work(&mut admission, 0, true).await;

    // Case 1: app-connection deletion (`media_cleanup_epoch`) mid-pass.
    // Stop part-way through shard 0xf0, past shard 0x01.
    for index in 0..(MEDIA_SWEEP_BATCH + 40) as u16 {
        let mut id = [0xf0; 16];
        id[1..3].copy_from_slice(&index.to_be_bytes());
        plant(media_store::FileId(id));
    }
    let catalog = storage_sqlite::SqliteMediaCatalog::new(sweep.storage.clone());
    let trigger = media_store::FileId([0x30; 16]);
    insert_pending(&catalog, trigger, [6; 32]);
    assert!(catalog.abandon_pending(trigger).unwrap());
    sweep.run_with_storage_work(&mut admission, 0, false).await;
    assert!(
        admission
            .latches
            .sweep_unfinished
            .load(std::sync::atomic::Ordering::Acquire),
        "the first batch stopped mid-pass"
    );

    // Delete a media row whose file sits in already-visited shard 0x01, with
    // no failed unlink (`take_sweep_owed` stays false).
    let early = media_store::FileId([0x01; 16]);
    plant(early);
    insert_pending(&catalog, early, [7; 32]);
    assert!(catalog.abandon_pending(early).unwrap());

    for _ in 0..1000 {
        sweep.run_with_storage_work(&mut admission, 0, false).await;
        if !admission
            .latches
            .sweep_unfinished
            .load(std::sync::atomic::Ordering::Acquire)
        {
            break;
        }
    }
    assert!(
        !sweep.media.path(&early).exists(),
        "the follow-up pass reached the file orphaned behind the cursor"
    );
    assert!(
        !admission
            .latches
            .sweep_again
            .load(std::sync::atomic::Ordering::Acquire),
        "follow-up latch clears once the follow-up pass completes"
    );

    // Case 2: cross-connection post-commit `storage_work_cleanup` counter
    // advancing mid-pass (leaving `media_cleanup_epoch` and
    // `foreign_commit_version` untouched).
    for index in 0..(MEDIA_SWEEP_BATCH + 40) as u16 {
        let mut id = [0xf1; 16];
        id[1..3].copy_from_slice(&index.to_be_bytes());
        plant(media_store::FileId(id));
    }
    sweep.run_with_storage_work(&mut admission, 1, false).await;
    assert!(
        admission
            .latches
            .sweep_unfinished
            .load(std::sync::atomic::Ordering::Acquire),
        "the cross-connection pass stopped mid-pass"
    );

    let early_cross = media_store::FileId([0x02; 16]);
    plant(early_cross);
    for _ in 0..1000 {
        sweep.run_with_storage_work(&mut admission, 2, false).await;
        if !admission
            .latches
            .sweep_unfinished
            .load(std::sync::atomic::Ordering::Acquire)
        {
            break;
        }
    }
    assert!(
        !sweep.media.path(&early_cross).exists(),
        "a cross-connection storage_work increment mid-pass must queue a follow-up pass reaching earlier shards"
    );
}

/// Unrelated foreign commits (which advance `PRAGMA data_version`) between
/// bounded sweep batches must not reset the cursor mid-pass and starve cleanup
/// on accounts with more than `MEDIA_SWEEP_BATCH` (256) live media rows
/// (mdk#2923, mdk#3265).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unrelated_foreign_commits_between_batches_do_not_starve_media_sweep() {
    let (_dir, client, storage, _) = offline_fixture().await;
    let sweep = Sweep::new(&client, &storage);
    let mut admission = Admission::default();
    let catalog = storage_sqlite::SqliteMediaCatalog::new(sweep.storage.clone());
    let valid_payload = vec![0u8; media_store::format::file_bytes(1) as usize];

    // Seed more live Ready media rows than one bounded sweep batch (256) so
    // the row scan itself takes multiple batches before file cleanup begins.
    let live_count = (MEDIA_SWEEP_BATCH + 40) as u16;
    for index in 0..live_count {
        let mut id = [0x10; 16];
        id[1..3].copy_from_slice(&index.to_be_bytes());
        let file_id = media_store::FileId(id);
        let path = sweep.media.path(&file_id);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs_private::write_private(&path, &valid_payload).unwrap();
        let mut digest = [0u8; 32];
        digest[..2].copy_from_slice(&index.to_be_bytes());
        insert_pending(&catalog, file_id, digest);
    }
    let foreign_conn = retention_fault_connection(&client.app);
    foreign_conn
        .execute("UPDATE media_files SET state = 1", [])
        .unwrap();
    assert_eq!(
        media_store::MediaCatalog::file_state(
            &catalog,
            media_store::FileId([
                0x10, 0, 0, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
                0x10
            ])
        )
        .unwrap(),
        Some(media_store::FileState::Ready),
        "seeded live rows must be Ready"
    );
    sweep.run(&mut admission, true).await;

    // Plant an orphan in the final shard (0xff) so it is only reached after
    // both row batches and all earlier shards complete.
    let late_orphan = media_store::FileId([0xff; 16]);
    let late_path = sweep.media.path(&late_orphan);
    std::fs::create_dir_all(late_path.parent().unwrap()).unwrap();
    fs_private::write_private(&late_path, b"late-orphan").unwrap();

    // Commit an unrelated write on a second connection before every single
    // bounded batch, moving `PRAGMA data_version` each time.
    foreign_conn
        .execute_batch("CREATE TABLE IF NOT EXISTS test_foreign_commits (n INTEGER);")
        .unwrap();
    let mut batches = 0usize;
    let mut prev_foreign = sweep.storage.foreign_commit_version().unwrap();
    while late_path.exists() {
        foreign_conn
            .execute(
                "INSERT INTO test_foreign_commits (n) VALUES (?1)",
                [batches as i64],
            )
            .unwrap();
        let next_foreign = sweep.storage.foreign_commit_version().unwrap();
        assert_ne!(
            next_foreign, prev_foreign,
            "each unrelated commit must advance PRAGMA data_version"
        );
        prev_foreign = next_foreign;

        sweep.run(&mut admission, false).await;
        batches += 1;
        assert!(
            batches <= 8,
            "unrelated foreign commits between batches starved media sweep (still present after {batches} batches)"
        );
    }
    assert!(
        !late_path.exists(),
        "bounded sweep reached and removed the final-shard orphan despite foreign commits between batches"
    );
}

/// The default policy's disk figures: the reserve, and what one download at
/// the automatic limit may write.
fn default_disk() -> (storage_sqlite::AttachmentDownloadPolicy, u64) {
    let policy =
        super::super::super::attachment_controls::default_policy(&MarmotAppConfig::white_noise());
    let need = media_store::DiskPolicy::download_need(policy.transfer_limit, 0);
    (policy, need)
}

/// One account's backlog runs [`crate::runtime::ATTACHMENT_TRANSFER_LIMIT`]
/// downloads at once when free space covers them all: each pass starts one
/// and asks for another while candidates remain, the global permits bound the
/// total, and the per-account HTTP slot reserved for foreground work stays
/// free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_worker_runs_the_transfer_limit_concurrently() {
    let limit = crate::runtime::ATTACHMENT_TRANSFER_LIMIT;
    let (policy, need) = default_disk();
    let mut backlog = HeldBacklog::new(policy.disk_reserve + limit as u64 * need).await;
    backlog.drive().await;
    backlog.expect_started(limit).await;
    assert_eq!(backlog.shared.attachment_transfer.available_permits(), 0);
    assert_eq!(
        backlog.http.permits.available_permits(),
        1,
        "the foreground slot stays free"
    );
    assert_eq!(backlog.still_due(), 1);
}

/// Below room for every concurrent transfer, the worker runs one at a time,
/// as with a single slot: that transfer holds every global permit, and the
/// rest stay queued and due rather than taking a retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_worker_runs_one_transfer_at_a_time_on_a_tight_disk() {
    let limit = crate::runtime::ATTACHMENT_TRANSFER_LIMIT;
    let (policy, need) = default_disk();
    let mut backlog = HeldBacklog::new(policy.disk_reserve + limit as u64 * need - 1).await;
    backlog.drive().await;
    backlog.expect_started(1).await;
    assert_eq!(backlog.shared.attachment_transfer.available_permits(), 0);
    assert_eq!(backlog.still_due(), limit, "the rest wait queued and due");
}

/// On a tight disk, a transfer in flight elsewhere (another account's) is
/// waited for in the semaphore's queue, with every candidate left queued and
/// due; the next starts alone as soon as it finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tight_disk_waits_for_transfers_in_flight_then_runs_alone() {
    let limit = crate::runtime::ATTACHMENT_TRANSFER_LIMIT;
    let (policy, need) = default_disk();
    let mut backlog = HeldBacklog::new(policy.disk_reserve + need).await;
    let other = backlog
        .shared
        .attachment_transfer
        .clone()
        .try_acquire_owned()
        .unwrap();
    assert!(
        backlog.drive().await <= 2,
        "it waits in the queue instead of passing again"
    );
    backlog.expect_started(0).await;
    assert!(backlog.admission.is_waiting(), "it waits for every permit");
    assert_eq!(backlog.still_due(), limit + 1);
    drop(other);
    backlog.drive().await;
    backlog.expect_started(1).await;
    assert_eq!(backlog.shared.attachment_transfer.available_permits(), 0);
}

/// The concurrent-room rule prices transfers at the largest limit any account
/// admitted under: another account's larger limit makes this one's disk
/// tight where its own limit alone would not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_room_uses_the_largest_account_limit() {
    let limit = crate::runtime::ATTACHMENT_TRANSFER_LIMIT;
    let (policy, need) = default_disk();
    let mut backlog = HeldBacklog::new(policy.disk_reserve + limit as u64 * need).await;
    backlog.shared.attachment_limit_bound.store(
        4 * policy.transfer_limit,
        std::sync::atomic::Ordering::Release,
    );
    backlog.drive().await;
    backlog.expect_started(1).await;
    assert_eq!(backlog.still_due(), limit);
}

/// An explicit download may be far larger than the automatic limit the
/// concurrent-room rule prices, so it runs alone even with room for four
/// automatic ones; the rest stay queued and due behind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_download_runs_alone_even_with_concurrent_room() {
    let limit = crate::runtime::ATTACHMENT_TRANSFER_LIMIT;
    let (policy, need) = default_disk();
    let mut backlog = HeldBacklog::new(policy.disk_reserve + limit as u64 * need).await;
    let now = crate::unix_now_seconds();
    while admit_demands(&backlog.storage.app_storage(), now, true).unwrap() {}
    let tapped = backlog
        .storage
        .app_storage()
        .attachment_transfer_candidates(now, 1, true)
        .unwrap()
        .remove(0);
    assert!(
        backlog
            .storage
            .app_storage()
            .explicitly_retry_attachment(&tapped, now)
            .unwrap()
    );
    backlog.drive().await;
    backlog.expect_started(1).await;
    assert_eq!(backlog.shared.attachment_transfer.available_permits(), 0);
    assert_eq!(backlog.still_due(), limit, "the rest wait queued and due");
}

/// One more attachment than the transfer limit, against a server that holds
/// every request open so each admitted transfer stays in flight, with free
/// space pinned for the account.
struct HeldBacklog {
    dir: tempfile::TempDir,
    client: AppClient,
    storage: SqliteAccountStorage,
    shared: RuntimeSharedServices,
    http: MediaHttpContext,
    _completions: mpsc::UnboundedReceiver<MediaHttpDone>,
    admission: Admission,
    requests: mpsc::UnboundedReceiver<()>,
    /// Transfers the test has seen start so far.
    started: usize,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for HeldBacklog {
    fn drop(&mut self) {
        crate::media::attachment_resume::test_free_space::clear(self.dir.path());
        self.server.abort();
    }
}

impl HeldBacklog {
    async fn new(free: u64) -> Self {
        use tokio::io::AsyncReadExt;
        let limit = crate::runtime::ATTACHMENT_TRANSFER_LIMIT;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (requested, requests) = mpsc::unbounded_channel::<()>();
        // Hold every request open, so each admitted transfer stays in flight.
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 4096];
                assert!(socket.read(&mut request).await.unwrap() > 0);
                requested.send(()).unwrap();
                held.push(socket);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        crate::media::attachment_resume::test_free_space::set(dir.path(), free);
        let app = attachment_app(
            dir.path(),
            MarmotAppConfig {
                allow_loopback_blob_endpoints: true,
                ..MarmotAppConfig::default()
            },
        );
        let mut client = app.client("alice").await.unwrap();
        let storage = app.account_storage("alice").unwrap();
        allow_file_fetches(&storage, crate::unix_now_seconds());
        let mut first = None;
        for message in 0..=limit {
            let (mut reference, _) = crate::media::tests::attachment_worker_fixture(
                format!("image {message}").as_bytes(),
            );
            reference.locators = vec![crate::MediaLocator {
                kind: "blossom-v1".into(),
                value: format!("http://{address}/{}", reference.ciphertext_sha256),
            }];
            if message == 0 {
                // The accepted group plus its first attachment message.
                seed_direction(&storage.app_storage(), &reference, false, "received");
                first = Some(reference);
                continue;
            }
            let id = format!("{:02x}", 0x40 + message).repeat(32);
            storage
                .app_storage()
                .record_app_event(&StoredAppEvent {
                    group_id_hex: GROUP.into(),
                    message_id_hex: id.clone(),
                    source_message_id_hex: Some(id),
                    source_epoch: Some(3),
                    direction: "received".into(),
                    sender: "33".repeat(32),
                    plaintext: String::new(),
                    kind: 9,
                    tags: vec![reference.imeta_tag()],
                    recorded_at: 10,
                    received_at: 10 + message as u64,
                    origin_commit_id: None,
                    moderation_grant: false,
                })
                .unwrap();
        }
        client.state.groups.push(projection(&first.unwrap()));
        cache_epoch_secret(&storage);
        let (mut http, completions) = context();
        http.permits = Arc::new(Semaphore::new(super::super::MEDIA_HTTP_IN_FLIGHT_LIMIT));
        Self {
            dir,
            client,
            storage,
            shared: RuntimeSharedServices::default(),
            http,
            _completions: completions,
            admission: Admission::default(),
            requests,
            started: 0,
            server,
        }
    }

    /// Drive the worker loop: run a pass while one is asked for, and take
    /// the next permits when a pass parked on global capacity and they are
    /// free now (a wait still pending is the loop going idle). Returns the
    /// passes run.
    async fn drive(&mut self) -> usize {
        let mut due = true;
        let mut passes = 0;
        for _ in 0..64 {
            if due {
                passes += 1;
                due =
                    schedule(&self.client, &self.shared, &self.http, &mut self.admission).unwrap();
            } else if self.admission.is_waiting() {
                match futures::FutureExt::now_or_never(self.admission.ready()) {
                    Some(more) => due = more,
                    None => break,
                }
            } else {
                break;
            }
        }
        passes
    }

    /// Exactly `expected` more transfers start: their requests reach the
    /// server, and the worker has claimed no transfer beyond them (claims
    /// happen inside the pass, before any request is sent).
    async fn expect_started(&mut self, expected: usize) {
        for started in 0..expected {
            tokio::time::timeout(Duration::from_secs(5), self.requests.recv())
                .await
                .unwrap_or_else(|_| panic!("transfer {} of {expected} never started", started + 1))
                .unwrap();
        }
        self.started += expected;
        let claimed: i64 = retention_fault_connection(&self.client.app)
            .query_row(
                "SELECT count(*) FROM attachment_acquisition WHERE state=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            claimed as usize, self.started,
            "a transfer past {expected} started"
        );
    }

    /// Candidates still queued and due: none took a retry.
    fn still_due(&self) -> usize {
        self.storage
            .app_storage()
            .due_attachment_acquisitions(crate::unix_now_seconds(), 32)
            .unwrap()
            .len()
    }
}

/// A pass whose candidate stays due must not ask for another pass. Deferral
/// moves only queued rows, so an expired lease whose preparation fails stays
/// first on the due page; asking again would select it at once, forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_pass_does_not_repeat_a_candidate_that_stays_due() {
    let (_dir, client, storage, reference) = offline_fixture().await;
    // A sibling, so the page holds a candidate after the stuck one.
    seed_siblings(&storage, [("44".repeat(32), "45".repeat(32))]);
    // Create the demand without caching a source-epoch secret, so
    // preparation fails for every candidate.
    assert_missing_secret(&client, reference);
    let now = crate::unix_now_seconds();
    while admit_demands(&storage.app_storage(), now, false).unwrap() {}
    let shared = RuntimeSharedServices::default();
    let (http, _completions) = context();
    let mut admission = Admission::default();
    schedule(&client, &shared, &http, &mut admission).unwrap();
    // After the worker's one resume of leases (first pass): the first
    // message's job holds a lease that has expired, still due, ordered first.
    let connection = retention_fault_connection(&client.app);
    let leased = connection
        .execute(
            "UPDATE attachment_acquisition SET state=1,attempt=randomblob(16),due=?1,priority_at=?2
             WHERE message_id_hex=?3",
            rusqlite::params![now as i64 - 1, now as i64 + 1000, "11".repeat(32)],
        )
        .unwrap();
    assert_eq!(leased, 1);
    admission.ready().await;
    assert!(
        !schedule(&client, &shared, &http, &mut admission).unwrap(),
        "a candidate that stayed due asked for another pass"
    );
    let state: i64 = connection
        .query_row(
            "SELECT state FROM attachment_acquisition WHERE message_id_hex=?1 AND due<=?2",
            rusqlite::params!["11".repeat(32), now as i64],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, 1, "the stuck candidate is still due");
}

/// A request that moves queued work ahead wakes the worker, whose next pass
/// may start it at once (an idle worker with free slots gets no completion to
/// run one), without reporting a transfer state change. A request that
/// changes nothing wakes nothing, so a screen re-requesting what it shows
/// cannot loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reordering_queued_work_wakes_the_worker_only_when_the_order_changes() {
    let (_dir, mut client, storage, _reference) = offline_fixture().await;
    seed_siblings(&storage, [("44".repeat(32), "45".repeat(32))]);
    client.app.inner_mut().config.attachment_acquisition_mode =
        crate::AttachmentAcquisitionMode::HostManaged;
    let runtime = client.app.runtime();
    let group = GroupId::new(vec![0xab; 16]);
    let generation = runtime
        .begin_attachment_permission_update("alice")
        .await
        .unwrap();
    assert!(
        runtime
            .set_attachment_automatic_permission("alice", generation, all_attachment_permission())
            .await
            .unwrap()
    );
    let sibling = crate::AttachmentLocalTarget {
        message_id_hex: "44".repeat(32),
        source_message_id_hex: "45".repeat(32),
        attachment_index: 0,
    };
    // Both queued; the sibling, requested last, leads.
    for target in [automatic_target(), sibling] {
        assert!(
            runtime
                .request_automatic_attachment("alice", &group, target)
                .await
                .unwrap()
                .newly_queued
        );
    }
    let mut work = client.app.inner.presentation_signals.subscribe_work();
    work.mark_unchanged();
    let updates = runtime.shared.attachment_updates.subscribe();
    let moved = runtime
        .request_automatic_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(!moved.newly_queued);
    assert!(work.has_changed().unwrap(), "the reorder wakes the worker");
    assert!(
        !updates.has_changed().unwrap(),
        "a reorder is not a transfer state change"
    );
    work.mark_unchanged();
    runtime
        .request_automatic_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(
        !work.has_changed().unwrap(),
        "repeating the leading request changes nothing and wakes nothing"
    );
}

/// Teardown (`deactivate_account` / `remove_account`) must wait for every
/// worker-spawned blocking housekeeping task (`media_sweep`, `legacy_migration`,
/// `upload_promotion`, `wipe_stale`) to drain before dropping caches and
/// finishing teardown, so zero tasks outlive teardown and zero SQLite handles
/// are reopened after cache eviction (mdk#3801).
#[test]
fn teardown_waits_for_in_flight_blocking_housekeeping_tasks_to_drain() {
    one_blocking_thread_runtime().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
        let app =
            MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
        let runtime = crate::MarmotAppRuntime::new(app.clone());
        let telemetry = runtime.shared_services().observer.performance().clone();
        let upload_promotion_in_flight = || {
            telemetry
                .snapshot()
                .runtime_operations
                .into_iter()
                .find(|sample| sample.operation == RuntimeOp::WorkerUploadPromotion)
                .map_or(0, |sample| sample.in_flight)
        };
        runtime.reconcile_accounts().await.unwrap();
        crate::worker_fences::worker_startup_finished(&runtime, "alice")
            .await
            .unwrap();
        let group = runtime
            .create_group("alice", "housekeeping-drain", &[], None)
            .await
            .unwrap()
            .operation
            .expect("group created");
        let group_id_hex = hex::encode(group.as_slice());
        // Ensure startup housekeeping has finished once so the single blocking
        // thread is free before we block it.
        tokio::task::spawn_blocking(|| ()).await.unwrap();

        // Occupy the single blocking thread, then stage a file-backed upload
        // and wake the worker so `upload_promotion` queues behind `blocker`.
        // `deactivate_account` itself uses no `spawn_blocking`, so waiting here
        // proves the worker explicitly drains its tracked blocking tasks.
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = entered_tx.send(());
            release_rx.recv().unwrap();
        });
        entered_rx.await.unwrap();

        {
            let storage = app.account_storage("alice").unwrap();
            let app_storage = storage.app_storage();
            let media = app.account_media_store("alice", &storage).unwrap();
            let token = app_storage
                .reserve_attachment_upload(&group_id_hex, 0, crate::unix_now_seconds())
                .unwrap()
                .unwrap();
            let body = b"retained worker bytes";
            crate::media::outgoing::stage_body(
                &media,
                &app_storage.attachment_upload_stage(&token),
                &mut body.as_slice(),
                body.len() as u64,
                &|| false,
            )
            .unwrap();
        }
        app.inner.presentation_signals.wake_account("alice");
        // Confirm deterministically that `upload_promotion` was actually
        // spawned and is queued behind `blocker` on the blocking pool.
        tokio::time::timeout(Duration::from_secs(5), async {
            while upload_promotion_in_flight() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("upload_promotion must be queued behind the blocker");

        let lane = runtime.accounts().worker_lane("alice").await.unwrap();
        let accounts = runtime.accounts();
        let teardown = tokio::spawn({
            let accounts = accounts.clone();
            async move { accounts.deactivate_account("alice").await }
        });
        // Wait until `deactivate_account` has removed the worker from the live
        // map and is actively awaiting worker exit / task drain.
        tokio::time::timeout(Duration::from_secs(5), async {
            while !runtime.accounts.workers.lock().await.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("deactivate_account reaches worker reaping");
        // Pump across yields: while `blocker` holds the single blocking thread,
        // the worker's queued blocking task cannot finish, so the worker must
        // stay open in `media_http.tasks.end().await` and teardown must wait.
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        let completed_early = teardown.is_finished() || lane.commands.is_closed();
        release_tx.send(()).unwrap();
        blocker.await.unwrap();
        assert!(
            !completed_early,
            "teardown returned while a worker-spawned blocking task was still in flight"
        );
        tokio::time::timeout(Duration::from_secs(5), teardown)
            .await
            .expect("teardown finishes once blocking tasks drain")
            .unwrap()
            .unwrap();
        assert_eq!(
            upload_promotion_in_flight(),
            0,
            "upload_promotion must have drained before teardown returned"
        );
        // No SQLite handle may have been reopened after cache eviction.
        assert!(
            !alice_cached(&app),
            "deactivated account must not have a reopened storage handle"
        );
        accounts.remove_account("alice").await.unwrap();
        assert!(
            !alice_cached(&app),
            "removed account must not have a reopened storage handle"
        );
        runtime.shutdown_and_close().await.unwrap();
    });
}

/// Even when `ManagedAccountWorker::shutdown_with_timeout` hits its deadline
/// and aborts the worker task, it must still cancel and drain every tracked
/// blocking task owned by the worker before returning (mdk#3801).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forced_worker_shutdown_drains_tracked_blocking_tasks_after_abort() {
    let tasks = super::WorkerTaskScope::new();
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let finished_in_task = finished.clone();
    let cancel_token = tasks.token();
    let _blocking = tasks.spawn_blocking(move || {
        let _ = entered_tx.send(());
        release_rx.recv().unwrap();
        assert!(
            cancel_token.is_cancelled(),
            "forced shutdown must cancel the shared WorkerTaskScope token"
        );
        finished_in_task.store(true, std::sync::atomic::Ordering::Release);
    });
    entered_rx.await.unwrap();

    let (commands, _rx) = crate::runtime::test_worker_channel(1);
    let (shutdown, _shutdown_rx) = oneshot::channel();
    // Simulate a stuck worker that ignores the graceful shutdown signal so
    // `shutdown_with_timeout` aborts it immediately at the deadline.
    let worker = crate::runtime::account_worker::ManagedAccountWorker {
        ready: true,
        handle: tokio::spawn(std::future::pending::<()>()),
        commands,
        media_admission: Arc::new(Semaphore::new(1)),
        shutdown,
        unit: Default::default(),
        read_state: Default::default(),
        relay_checks: watch::channel(Default::default()).1,
        tasks: tasks.clone(),
        media_audit: crate::media::audit::MediaAuditSink::disabled(),
    };
    let draining = tokio::spawn(worker.shutdown_with_timeout(Duration::ZERO));
    let cancelled = tasks.token();
    tokio::time::timeout(Duration::from_secs(5), cancelled.cancelled())
        .await
        .expect("forced shutdown cancels WorkerTaskScope");
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert!(
        !draining.is_finished(),
        "forced worker shutdown returned while a tracked blocking task was still running"
    );
    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), draining)
        .await
        .expect("forced shutdown finishes once tracked blocking task completes")
        .unwrap();
    assert!(
        finished.load(std::sync::atomic::Ordering::Acquire),
        "blocking task must have finished before shutdown_with_timeout returned"
    );
}

/// Worker cancellation/teardown must track and drain blocking upload-staging
/// and release-on-drop descendants without reopening account storage by label
/// after cache eviction (mdk#3801).
#[test]
fn upload_staging_and_release_drain_without_reopening_storage() {
    one_blocking_thread_runtime().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::default()
                .with_deployment(crate::MarmotDeployment {
                    new_group_media_endpoints: vec!["http://127.0.0.1:9".into()],
                    ..crate::MarmotDeployment::neutral()
                })
                .with_allow_loopback_relay_endpoints(true),
        )
        .with_test_relay_client(relay);
        let (mut client, group) = upload_group(&app, "staging-drain").await;

        // 1. Prepare an encrypted media upload, occupy the single blocking
        // thread so `SendStaging::open` queues behind `blocker`, evict caches,
        // and verify `WorkerTaskScope::end()` waits for staging to drain
        // without reopening the account's storage.
        let (upload_http, _finish) = client
            .prepare_encrypted_media_upload(
                &group,
                crate::MediaUploadRequest {
                    attachments: vec![crate::MediaUploadAttachmentRequest {
                        plaintext: b"upload staging body".to_vec(),
                        file_name: "note.txt".into(),
                        media_type: "text/plain".into(),
                        dim: None,
                        thumbhash: None,
                    }],
                    caption: None,
                    message_tags: Vec::new(),
                    send: false,
                    blossom_server: Some("http://127.0.0.1:9".into()),
                },
            )
            .await
            .unwrap();
        let (http, _completions) = context();
        let tasks = http.tasks.clone();
        let permit = http.permits.clone().acquire_owned().await.unwrap();

        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            let _ = entered_tx.send(());
            release_rx.recv().unwrap();
        });
        entered_rx.await.unwrap();

        let (respond, _rx) = oneshot::channel();
        spawn_media_http(
            &http,
            permit,
            upload_http.with_tasks(http.tasks.clone()).run(),
            move |result| MediaHttpCompletion::Upload {
                finish: _finish,
                result: result.map(|(r, u)| (r, Box::new(u))),
                respond,
                started_at: std::time::Instant::now(),
            },
        );
        // Wait until both the outer media HTTP task and its blocking staging
        // descendant are tracked by `tasks` (queued behind `blocker`).
        tokio::time::timeout(Duration::from_secs(5), async {
            while tasks.in_flight_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("upload staging blocking task registered in WorkerTaskScope");
        // Evict caches while staging is queued behind `blocker`.
        app.drop_account_caches("alice");
        assert!(!alice_cached(&app));

        let draining = tokio::spawn({
            let tasks = tasks.clone();
            async move { tasks.end().await }
        });
        tokio::time::timeout(Duration::from_secs(5), tasks.token().cancelled())
            .await
            .expect("WorkerTaskScope::end cancelled scope before checking drain");
        tokio::task::yield_now().await;
        assert!(
            tasks.in_flight_count() > 0,
            "upload staging blocking task must remain tracked while blocked"
        );
        let completed_early = draining.is_finished();
        release_tx.send(()).unwrap();
        blocker.await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), draining)
            .await
            .expect("task scope drains once staging finishes")
            .unwrap();
        assert!(
            !completed_early,
            "WorkerTaskScope::end returned while upload staging blocking task was still in flight"
        );
        // Fence behind the blocking pool to observe any untracked task's side effects.
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert!(
            !alice_cached(&app),
            "upload staging descendant must not repopulate evicted account storage cache"
        );

        // 2. Dropping an armed `OutgoingUploads` after cache eviction must not
        // reopen account storage by label.
        let staging = crate::media::outgoing::SendStaging::open(&app, "alice", &group, 0).unwrap();
        let mut uploads = crate::media::outgoing::OutgoingUploads::new(app.clone(), "alice".into());
        staging
            .stage(uploads.tokens_mut(), 4, |media, target| {
                crate::media::outgoing::stage_body(media, target, &mut &b"body"[..], 4, &|| false)
            })
            .unwrap();
        drop(staging);
        app.drop_account_caches("alice");
        assert!(!alice_cached(&app));
        drop(uploads);
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert!(
            !alice_cached(&app),
            "OutgoingUploads::drop must not reopen evicted account storage by label"
        );

        // 3. `AttachmentResume` blocking tasks (checkpoint/progress/capacity)
        // must be tracked by `WorkerTaskScope` so `tasks.end()` waits for them
        // to drain.
        let (_dir2, _client2, storage2, reference2) = offline_fixture().await;
        let job = claim(&storage2);
        let tasks3 = super::WorkerTaskScope::new();
        let resume = crate::media::attachment_resume::AttachmentResume {
            storage: storage2.clone(),
            job,
            ciphertext_digest: hex::decode(&reference2.ciphertext_sha256)
                .unwrap()
                .try_into()
                .unwrap(),
            media: _client2
                .app
                .account_media_store("alice", &storage2)
                .unwrap(),
            directory: _dir2.path().to_path_buf(),
            policy: storage_sqlite::AttachmentDownloadPolicy {
                automatic: true,
                retained_bytes: 128 * 1024 * 1024,
                disk_reserve: 0,
                transfer_limit: 64 * 1024 * 1024,
            },
            automatic: true,
            explicit_permission: Default::default(),
            permission: None,
            finishing: Default::default(),
            updates: None,
            tasks: tasks3.clone(),
        };
        let (entered3_tx, entered3_rx) = oneshot::channel();
        let (release3_tx, release3_rx) = std::sync::mpsc::channel();
        let blocker3 = tokio::task::spawn_blocking(move || {
            let _ = entered3_tx.send(());
            release3_rx.recv().unwrap();
        });
        entered3_rx.await.unwrap();

        let progress_task = tokio::spawn(async move { resume.progress(16, Some(64), false).await });
        // Wait until `AttachmentResume::progress` actually registers its
        // blocking task in `tasks3` (queued behind `blocker3`) before calling
        // `tasks3.end()`.
        tokio::time::timeout(Duration::from_secs(5), async {
            while tasks3.in_flight_count() < 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("AttachmentResume blocking task registered in WorkerTaskScope");
        let draining3 = tokio::spawn({
            let tasks3 = tasks3.clone();
            async move { tasks3.end().await }
        });
        tokio::time::timeout(Duration::from_secs(5), tasks3.token().cancelled())
            .await
            .expect("WorkerTaskScope::end cancelled scope before checking drain");
        tokio::task::yield_now().await;
        assert!(
            tasks3.in_flight_count() > 0,
            "AttachmentResume blocking task must remain tracked while blocked"
        );
        let completed_early3 = draining3.is_finished();
        release3_tx.send(()).unwrap();
        blocker3.await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), draining3)
            .await
            .expect("task scope drains once attachment resume blocking task finishes")
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), progress_task)
            .await
            .expect("attachment resume progress finishes");
        assert!(
            !completed_early3,
            "WorkerTaskScope::end returned while AttachmentResume blocking task was still in flight"
        );
    });
}

/// Cancelling a media upload *after* blocking staging has already reserved an
/// `outgoing_attachment_uploads` row must release that reservation
/// synchronously inside the tracked blocking closure BEFORE
/// `WorkerTaskScope::end()` returns, without spawning post-drain cleanup or
/// reopening evicted storage caches (mdk#3801).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_staging_cancellation_after_reservation_releases_before_scope_end() {
    let dir = tempfile::tempdir().unwrap();
    let home = marmot_account::AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::default()
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec!["http://127.0.0.1:9".into()],
                ..crate::MarmotDeployment::neutral()
            })
            .with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(relay);
    let (mut client, group) = upload_group(&app, "staging-cancel-after-reserve").await;

    let source_dir = tempfile::tempdir().unwrap();
    let path = source_dir.path().join("large.bin");
    let len = 64 * 1024 * 1024u64;
    std::fs::File::create(&path).unwrap().set_len(len).unwrap();
    let control = Arc::new(crate::MediaFileTransferControl::default());
    let (upload_http, finish) = prepare_file_upload(
        &mut client,
        &group,
        &path,
        len,
        "http://127.0.0.1:9".into(),
        &control,
    )
    .await
    .unwrap();
    // Hold a pre-opened handle for post-drain verification so we can verify
    // the account's cached storage stayed evicted without repopulating it.
    let verify_storage = app.account_storage("alice").unwrap();

    let (http, _completions) = context();
    let tasks = http.tasks.clone();
    let permit = http.permits.clone().acquire_owned().await.unwrap();
    let (respond, _rx) = oneshot::channel();
    spawn_media_http(
        &http,
        permit,
        upload_http.with_tasks(http.tasks.clone()).run(),
        move |result| MediaHttpCompletion::Upload {
            finish,
            result: result.map(|(r, u)| (r, Box::new(u))),
            respond,
            started_at: std::time::Instant::now(),
        },
    );

    // Wait until staging has created the reservation row and started copying bytes.
    tokio::time::timeout(Duration::from_secs(10), async {
        while control.processed_bytes() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("staging reserves and begins processing bytes");

    app.drop_account_caches("alice");
    assert!(!alice_cached(&app));

    // End the scope while blocking staging holds an active reservation.
    tokio::time::timeout(Duration::from_secs(10), tasks.end())
        .await
        .expect("WorkerTaskScope::end drains staging and its synchronous release");

    // Immediately on return from `tasks.end()` — with zero sleep or extra
    // blocking fence — the reservation must already be released and caches
    // must remain evicted.
    assert!(
        !alice_cached(&app),
        "post-cancellation upload release must not reopen evicted account storage"
    );
    let remaining_uploads = verify_storage
        .app_storage()
        .prune_attachment_uploads(u64::MAX, 64)
        .unwrap();
    assert_eq!(
        remaining_uploads, 0,
        "reserved upload must be released BEFORE WorkerTaskScope::end returns"
    );
}

/// mdk#4225 + mdk#2512 (Decisions 1A, 2A, 5A):
/// - TrustedServersOnly blocks automatic fetches when no deployment server is
///   configured (PolicyBlockReason::UntrustedHost, zero network polls).
/// - TrustedOnly gates automatic fetches by authenticated message sender,
///   exempts self-sent messages, fails closed on unknown/empty senders, and
///   isolates trust per account with restart persistence.
/// - Explicit one-item tap downloads without trusting the sender or releasing
///   their other attachments.
/// - RuntimeNetworkClass (including Restricted / R9 Lockdown Mode) enforces
///   the category × network matrix with a single-use generation fence and
///   immediate in-flight lease revocation on policy/trust/network tightening.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unified_automatic_fetch_policy_enforces_host_sender_network_and_revocation() {
    use storage_sqlite::{
        AutoFetchHostPolicy, AutoFetchNetworkRule, AutoFetchSenderAudience, AutomaticFetchPolicy,
        PolicyBlockReason, RuntimeNetworkClass,
    };

    let dir = tempfile::tempdir().unwrap();
    let alice = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    AccountHome::open(dir.path()).create_account("bob").unwrap();

    // Neutral deployment => empty `new_group_media_endpoints` => UntrustedHost under default policy.
    let neutral_app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            attachment_acquisition_mode: crate::AttachmentAcquisitionMode::HostManaged,
            deployment: crate::MarmotDeployment::neutral(),
            ..MarmotAppConfig::default()
        },
    );
    let neutral_runtime = neutral_app.runtime();
    let storage = neutral_app.account_storage("alice").unwrap();
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"image payload");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    reference.media_type = "image/png".into();
    seed(&storage, &reference, false);

    let group = GroupId::new(hex::decode(GROUP).unwrap());
    // HostManaged starts Unknown -> NetworkOrCategory.
    let before_net = neutral_runtime
        .request_automatic_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(!before_net.newly_queued);
    let status = before_net.status.unwrap();
    assert_eq!(
        status.state,
        storage_sqlite::AttachmentTransferState::PolicyBlocked
    );
    assert_eq!(
        status.policy_block_reason,
        Some(PolicyBlockReason::NetworkOrCategory)
    );

    // Report Unmetered -> images allowed, sender AllMembers, but neutral deployment has no trusted host.
    let gen1 = neutral_runtime
        .begin_network_class_update("alice")
        .await
        .unwrap();
    assert!(
        neutral_runtime
            .set_runtime_network_class("alice", gen1, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    let untrusted_host = neutral_runtime
        .request_automatic_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(!untrusted_host.newly_queued);
    let status = untrusted_host.status.unwrap();
    assert_eq!(
        status.state,
        storage_sqlite::AttachmentTransferState::PolicyBlocked
    );
    assert_eq!(
        status.policy_block_reason,
        Some(PolicyBlockReason::UntrustedHost)
    );

    // Now test with a deployment-trusted media endpoint configured (white_noise()).
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            attachment_acquisition_mode: crate::AttachmentAcquisitionMode::HostManaged,
            ..MarmotAppConfig::white_noise()
        },
    );
    let runtime = app.runtime();

    // Report Restricted (iOS/macOS Lockdown Mode, R9) -> denies images too.
    let gen_r = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen_r, RuntimeNetworkClass::Restricted)
            .await
            .unwrap()
    );
    let restricted = runtime
        .request_automatic_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(!restricted.newly_queued);
    assert_eq!(
        restricted.status.as_ref().unwrap().policy_block_reason,
        Some(PolicyBlockReason::NetworkOrCategory)
    );

    // Switch to TrustedOnly and report Unmetered.
    let trusted_only = AutomaticFetchPolicy {
        sender_audience: AutoFetchSenderAudience::TrustedOnly,
        host_policy: AutoFetchHostPolicy::TrustedServersOnly,
        ..AutomaticFetchPolicy::default()
    };
    runtime
        .set_automatic_fetch_policy("alice", trusted_only)
        .await
        .unwrap();
    let gen_u = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen_u, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );

    // Sender "33..33" is not trusted -> UntrustedSender.
    let untrusted = runtime
        .request_automatic_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(!untrusted.newly_queued);
    let status = untrusted.status.unwrap();
    assert_eq!(
        status.state,
        storage_sqlite::AttachmentTransferState::PolicyBlocked
    );
    assert_eq!(
        status.policy_block_reason,
        Some(PolicyBlockReason::UntrustedSender)
    );

    // Explicit tap on the untrusted sender's attachment succeeds without trusting the sender.
    let explicit_ref = runtime
        .request_explicit_attachment("alice", &group, automatic_target())
        .await
        .unwrap();
    assert!(explicit_ref.is_some());
    assert!(
        runtime
            .trusted_fetch_senders("alice")
            .await
            .unwrap()
            .is_empty()
    );

    // Trust sender "33..33" on alice: bob remains isolated (empty trusted list).
    let sender = "33".repeat(32);
    assert!(
        runtime
            .set_trusted_fetch_sender("alice", sender.clone(), true)
            .await
            .unwrap()
    );
    assert_eq!(
        runtime.trusted_fetch_senders("alice").await.unwrap(),
        vec![sender.clone()]
    );
    assert!(
        runtime
            .trusted_fetch_senders("bob")
            .await
            .unwrap()
            .is_empty()
    );

    // Lease captured before revocation is immediately revoked when sender trust is removed.
    let store_id = storage.app_storage().attachment_store_identity().unwrap();
    let lease = runtime
        .shared
        .attachment_permissions
        .lease(
            &store_id,
            crate::AttachmentAcquisitionMode::HostManaged,
            trusted_only,
            "image/png",
        )
        .unwrap();
    assert!(lease.allowed());
    assert!(
        runtime
            .set_trusted_fetch_sender("alice", sender.clone(), false)
            .await
            .unwrap()
    );
    assert!(
        !lease.allowed(),
        "removing sender trust must immediately revoke in-flight automatic approval"
    );

    // Self-sent / own-device message is exempt even under TrustedOnly with empty allowlist.
    let own_msg_id = "aa".repeat(32);
    let tag = vec![
        "imeta".into(),
        format!("v {}", reference.version),
        format!("locator blossom-v1 {}", reference.locators[0].value),
        format!("ciphertext_sha256 {}", reference.ciphertext_sha256),
        format!("plaintext_sha256 {}", reference.plaintext_sha256),
        format!("nonce {}", reference.nonce_hex),
        "m image/png".into(),
        "filename own.png".into(),
    ];
    storage
        .app_storage()
        .record_app_event(&StoredAppEvent {
            group_id_hex: GROUP.into(),
            message_id_hex: own_msg_id.clone(),
            source_message_id_hex: Some(own_msg_id.clone()),
            source_epoch: Some(3),
            direction: "received".into(),
            sender: alice.account_id_hex.clone(),
            plaintext: String::new(),
            kind: 9,
            tags: vec![tag],
            recorded_at: 11,
            received_at: 11,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
    let own_target = crate::AttachmentLocalTarget {
        message_id_hex: own_msg_id.clone(),
        source_message_id_hex: own_msg_id,
        attachment_index: 0,
    };
    let own_req = runtime
        .request_automatic_attachment("alice", &group, own_target)
        .await
        .unwrap();
    assert!(
        own_req.newly_queued,
        "own-device messages must remain exempt under TrustedOnly"
    );

    // Restart persistence: a fresh runtime reads back the persisted policy.
    let reopened = app.runtime();
    assert_eq!(
        reopened.automatic_fetch_policy("alice").await.unwrap(),
        trusted_only
    );
    // Videos on Metered -> NetworkOrCategory (default UnmeteredOnly).
    let video_policy = AutomaticFetchPolicy {
        images: AutoFetchNetworkRule::Always,
        videos: AutoFetchNetworkRule::UnmeteredOnly,
        ..AutomaticFetchPolicy::default()
    };
    reopened
        .set_automatic_fetch_policy("alice", video_policy)
        .await
        .unwrap();
    let gen_m = reopened.begin_network_class_update("alice").await.unwrap();
    assert!(
        reopened
            .set_runtime_network_class("alice", gen_m, RuntimeNetworkClass::Metered)
            .await
            .unwrap()
    );
    assert!(
        !reopened
            .shared
            .attachment_permissions
            .allows_remote_avatars(
                &store_id,
                crate::AttachmentAcquisitionMode::HostManaged,
                AutomaticFetchPolicy {
                    remote_avatars: AutoFetchNetworkRule::UnmeteredOnly,
                    ..video_policy
                },
            )
    );

    // Stale-policy interleaving fence: if a policy/trust update bumps the
    // revocation epoch after policy was read, lease_if_unchanged and
    // avatar_lease_if_unchanged must refuse admission.
    let gen_u2 = reopened.begin_network_class_update("alice").await.unwrap();
    assert!(
        reopened
            .set_runtime_network_class("alice", gen_u2, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    let captured_epoch = reopened
        .shared
        .attachment_permissions
        .revocation_epoch(&store_id);
    let live_avatar_lease = reopened
        .shared
        .attachment_permissions
        .avatar_lease_if_unchanged(
            &store_id,
            crate::AttachmentAcquisitionMode::HostManaged,
            video_policy,
            captured_epoch,
        )
        .expect("avatar lease allowed at captured epoch");
    assert!(live_avatar_lease.allowed());
    // Concurrent policy update bumps revocation_epoch.
    reopened
        .set_automatic_fetch_policy("alice", AutomaticFetchPolicy::default())
        .await
        .unwrap();
    assert!(
        !live_avatar_lease.allowed(),
        "avatar lease must be revoked immediately on policy change"
    );
    assert!(
        reopened
            .shared
            .attachment_permissions
            .lease_if_unchanged(
                &store_id,
                crate::AttachmentAcquisitionMode::HostManaged,
                video_policy,
                "image/png",
                captured_epoch,
            )
            .is_none(),
        "stale epoch must refuse attachment lease acquisition"
    );
    assert!(
        reopened
            .shared
            .attachment_permissions
            .avatar_lease_if_unchanged(
                &store_id,
                crate::AttachmentAcquisitionMode::HostManaged,
                video_policy,
                captured_epoch,
            )
            .is_none(),
        "stale epoch must refuse avatar lease acquisition"
    );
}

/// Regression tests for review-local round 1 findings:
/// 1. NativeAutomatic parks blocked demands (e.g. video on Metered) instead of
///    discarding them, surfaces `PolicyBlockReason` in snapshots, and
///    automatically readmits them when connectivity becomes `Unmetered`.
/// 2. `block_attachment_untrusted_host` surfaces `PolicyBlocked(UntrustedHost)`
///    in snapshots with zero retries, and explicit tap clears the block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_automatic_parks_blocked_demand_and_untrusted_host_stops_retries() {
    use crate::{AutoFetchNetworkRule, PolicyBlockReason, RuntimeNetworkClass};
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let config = native_loopback_config();
    let app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config);
    let runtime = app.runtime();
    let client = app.client("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let group = GroupId::new(hex::decode(GROUP).unwrap());

    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"video payload");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
    }];
    reference.media_type = "video/mp4".into();
    seed(&storage, &reference, false);

    // Report Metered: default videos = UnmeteredOnly blocks automatic admission.
    let gen_m = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen_m, RuntimeNetworkClass::Metered)
            .await
            .unwrap()
    );
    let store_id = app_storage.attachment_store_identity().unwrap();
    let fetch_policy = app_storage.automatic_fetch_policy().unwrap();
    assert_eq!(fetch_policy.videos, AutoFetchNetworkRule::UnmeteredOnly);
    let now = crate::unix_now_seconds();
    admit_demands_with_policy(
        &client,
        &runtime.shared,
        &app_storage,
        &store_id,
        true,
        fetch_policy,
        now,
        true,
    )
    .unwrap();
    // Demand was parked (not discarded): snapshot shows Paused + NetworkOrCategory,
    // and zero due candidates exist while Metered.
    let video_target = automatic_target();
    let snap_metered = runtime
        .attachment_transfer_snapshot("alice", &group, vec![video_target.clone()])
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(
        snap_metered.state,
        storage_sqlite::AttachmentTransferState::Paused
    );
    assert_eq!(
        snap_metered.policy_block_reason,
        Some(PolicyBlockReason::NetworkOrCategory)
    );
    assert!(
        app_storage
            .attachment_transfer_candidates(now, 8, true)
            .unwrap()
            .is_empty()
    );

    // Switch to Unmetered: resume_permitted_attachments readmits the parked video
    // with no explicit tap or new source event.
    let gen_u = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen_u, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    let cats = runtime.shared.attachment_permissions.categories(
        &store_id,
        crate::AttachmentAcquisitionMode::NativeAutomatic,
        fetch_policy,
    );
    app_storage
        .resume_permitted_attachments(now + 1, cats)
        .unwrap();
    let candidates = app_storage
        .attachment_transfer_candidates(now + 1, 8, true)
        .unwrap();
    assert_eq!(
        candidates.len(),
        1,
        "parked video must readmit on Unmetered"
    );

    // Claim and park as UntrustedHost (as happens on trusted-server 404 when
    // untrusted sender locators exist): snapshot reports PolicyBlocked(UntrustedHost)
    // with zero further retries, and explicit tap re-queues it.
    let job = app_storage
        .claim_attachment_acquisition(&candidates[0], now + 1, now + 61)
        .unwrap()
        .unwrap();
    app_storage
        .block_attachment_untrusted_host(&job, now + 2)
        .unwrap();
    let snap_untrusted = runtime
        .attachment_transfer_snapshot("alice", &group, vec![video_target.clone()])
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(
        snap_untrusted.state,
        storage_sqlite::AttachmentTransferState::PolicyBlocked
    );
    assert_eq!(
        snap_untrusted.policy_block_reason,
        Some(PolicyBlockReason::UntrustedHost)
    );
    assert!(
        app_storage
            .attachment_transfer_candidates(now + 2, 8, true)
            .unwrap()
            .is_empty()
    );
    let explicit_ref = runtime
        .request_explicit_attachment("alice", &group, video_target.clone())
        .await
        .unwrap();
    assert!(explicit_ref.is_some());
    let snap_explicit = runtime
        .attachment_transfer_snapshot("alice", &group, vec![video_target])
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(
        snap_explicit.state,
        storage_sqlite::AttachmentTransferState::Queued
    );
    assert_eq!(snap_explicit.policy_block_reason, None);
    runtime.shutdown_and_close().await.unwrap();
}

/// Regression test for review-local round 2 (`claude S1` + `codex #3`):
/// Under `TrustedOnly`, >= 64 parked attachments from untrusted senders stay
/// parked at `state = 5` with zero readmit/re-park churn, and a lower-priority
/// attachment from a trusted sender is still admitted without starvation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_only_parked_backlog_does_not_busy_loop_or_starve_trusted_sender() {
    use crate::{AutoFetchSenderAudience, AutomaticFetchPolicy, RuntimeNetworkClass};
    let dir = tempfile::tempdir().unwrap();
    let alice = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let config = native_loopback_config();
    let app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config);
    let runtime = app.runtime();
    let client = app.client("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"img payload");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
    }];
    reference.media_type = "image/png".into();
    seed(&storage, &reference, false);

    let trusted_only = AutomaticFetchPolicy {
        sender_audience: AutoFetchSenderAudience::TrustedOnly,
        ..AutomaticFetchPolicy::default()
    };
    runtime
        .set_automatic_fetch_policy("alice", trusted_only)
        .await
        .unwrap();
    let gen_u = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen_u, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );

    let untrusted_sender = "44".repeat(32);
    let trusted_sender = "55".repeat(32);
    let now = crate::unix_now_seconds();
    // Seed 70 untrusted-sender image attachments (more than ATTACHMENT_ACQUISITION_BATCH_LIMIT = 64).
    for idx in 0..70u32 {
        let msg_id = format!("{idx:064x}");
        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: GROUP.into(),
                message_id_hex: msg_id.clone(),
                source_message_id_hex: Some(msg_id),
                source_epoch: Some(3),
                direction: "received".into(),
                sender: untrusted_sender.clone(),
                plaintext: String::new(),
                kind: 9,
                tags: vec![reference.imeta_tag()],
                recorded_at: 20 + idx as u64,
                received_at: 20 + idx as u64,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
    }
    // Seed 1 trusted-sender image attachment at the end (lower priority).
    let trusted_msg = format!("{:064x}", 999u32);
    app_storage
        .record_app_event(&StoredAppEvent {
            group_id_hex: GROUP.into(),
            message_id_hex: trusted_msg.clone(),
            source_message_id_hex: Some(trusted_msg.clone()),
            source_epoch: Some(3),
            direction: "received".into(),
            sender: trusted_sender.clone(),
            plaintext: String::new(),
            kind: 9,
            tags: vec![reference.imeta_tag()],
            recorded_at: 100,
            received_at: 100,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();

    let store_id = app_storage.attachment_store_identity().unwrap();
    while admit_demands_with_policy(
        &client,
        &runtime.shared,
        &app_storage,
        &store_id,
        true,
        trusted_only,
        now,
        true,
    )
    .unwrap()
    {}

    // With no trusted senders yet, resume_permitted_attachments_with_policy returns 0
    // (no readmit/re-park churn or busy loop despite >64 parked rows).
    assert_eq!(
        app_storage
            .resume_permitted_attachments_with_policy(
                now + 1,
                [true, true, true, false],
                true,
                &alice.account_id_hex,
                true,
            )
            .unwrap(),
        0
    );

    // Trust only `trusted_sender`: exactly 1 row (trusted_msg) is readmitted,
    // while all 70 untrusted-sender rows stay parked at state = 5.
    runtime
        .set_trusted_fetch_sender("alice", trusted_sender, true)
        .await
        .unwrap();
    let resumed = app_storage
        .resume_permitted_attachments_with_policy(
            now + 2,
            [true, true, true, false],
            true,
            &alice.account_id_hex,
            true,
        )
        .unwrap();
    assert_eq!(
        resumed, 1,
        "only the trusted sender's attachment must readmit"
    );
    // Second call returns 0 (no busy loop).
    assert_eq!(
        app_storage
            .resume_permitted_attachments_with_policy(
                now + 3,
                [true, true, true, false],
                true,
                &alice.account_id_hex,
                true,
            )
            .unwrap(),
        0
    );
    // And when host_allowed == false (no deployment media endpoints), returns 0.
    assert_eq!(
        app_storage
            .resume_permitted_attachments_with_policy(
                now + 4,
                [true, true, true, false],
                false,
                &alice.account_id_hex,
                false,
            )
            .unwrap(),
        0
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// Regression for review-local R3 (`codex #2`): dropping/cancelling the outer
/// async future of `set_automatic_fetch_policy`, `begin_network_class_update`,
/// or `set_trusted_fetch_sender` once the blocking mutation has started must
/// still broadcast the revocation wake on `attachment_cancellations`.
#[test]
fn cancelled_policy_mutation_still_broadcasts_revocation_wake() {
    one_blocking_thread_runtime().block_on(async {
        use crate::AutomaticFetchPolicy;

        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let runtime = app.runtime();

        let release = hold_blocking_thread().await;
        let mut cancel_rx = runtime.shared.attachment_cancellations.subscribe();
        let mut fut = Box::pin(runtime.set_automatic_fetch_policy(
            "alice",
            AutomaticFetchPolicy {
                images: crate::AutoFetchNetworkRule::Never,
                ..AutomaticFetchPolicy::default()
            },
        ));
        assert!(futures::poll!(&mut fut).is_pending());
        drop(fut);
        assert!(!cancel_rx.has_changed().unwrap());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), cancel_rx.changed())
            .await
            .expect("revocation wake must still fire even when caller future is cancelled")
            .unwrap();
        assert_eq!(
            runtime
                .automatic_fetch_policy("alice")
                .await
                .unwrap()
                .images,
            crate::AutoFetchNetworkRule::Never
        );
        runtime.shutdown_and_close().await.unwrap();
    });
}

/// Regression for mdk#4661: automatic size-cap blocks (`policy.transfer_limit`,
/// `explicit_request = 0`) project as `PolicyBlocked(SizeLimit)` and promote via
/// `request_explicit_attachment`, while explicit hard-ceiling size failures
/// (`MAX_FILE_MEDIA_CIPHERTEXT_BYTES`, `explicit_request = 1`) project as
/// `Failed` (`policy_block_reason: None`), survive runtime reopen, and refuse
/// promotion or automatic cap-raise readmission until deliberate `Retry`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_size_cap_vs_explicit_hard_ceiling_status_and_promotion() {
    use crate::{AttachmentControl, PolicyBlockReason, RuntimeNetworkClass};
    use storage_sqlite::AttachmentTransferState;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let config = native_loopback_config();
    let app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config.clone());
    let runtime = app.runtime();
    let client = app.client("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let group_id = GroupId::new(hex::decode(GROUP).unwrap());

    let (mut auto_ref, _) = crate::media::tests::attachment_worker_fixture(b"auto oversized body");
    auto_ref.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:10/{}", auto_ref.ciphertext_sha256),
    }];
    auto_ref.media_type = "image/png".into();
    let (mut hard_ref, _) = crate::media::tests::attachment_worker_fixture(b"hard ceiling body");
    hard_ref.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:10/{}", hard_ref.ciphertext_sha256),
    }];
    hard_ref.media_type = "video/mp4".into();
    seed(&storage, &auto_ref, false);
    let hard_msg_id = "44".repeat(32);
    let hard_source_id = "55".repeat(32);
    app_storage
        .record_app_event(&StoredAppEvent {
            group_id_hex: GROUP.into(),
            message_id_hex: hard_msg_id.clone(),
            source_message_id_hex: Some(hard_source_id.clone()),
            source_epoch: Some(3),
            direction: "received".into(),
            sender: "33".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![fixture_tag(&hard_ref)],
            recorded_at: 10,
            received_at: 10,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();

    let auto_target = automatic_target();
    let hard_target = crate::AttachmentLocalTarget {
        message_id_hex: hard_msg_id.clone(),
        source_message_id_hex: hard_source_id.clone(),
        attachment_index: 0,
    };

    let net_gen = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", net_gen, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );

    // 1. Automatic demand hits the automatic transfer limit (< 900 MiB).
    let now = crate::unix_now_seconds();
    let auto_entry = app_storage
        .attachment_control_entry(
            GROUP,
            &auto_target.message_id_hex,
            &auto_target.source_message_id_hex,
            0,
            now,
        )
        .unwrap()
        .unwrap();
    let auto_digest = crate::media::media_hash_from_reference(&auto_ref).unwrap();
    let storage_sqlite::AttachmentDemand::Requested(auto_asset) = app_storage
        .request_attachment_acquisition(GROUP, &auto_entry, auto_digest, now)
        .unwrap()
    else {
        panic!("expected automatic demand");
    };
    let auto_job = app_storage
        .claim_attachment_acquisition(&auto_asset, now, now + 60)
        .unwrap()
        .unwrap();
    complete_acquired(
        &client,
        &auto_job,
        Err(AttachmentDownloadFailure::SizeLimit(
            AppError::BlobStore("download exceeds size limit".into()),
            64 * 1024 * 1024,
        )),
    )
    .unwrap();

    // 2. Explicit demand hits the 900 MiB hard ceiling.
    let hard_asset = runtime
        .request_explicit_attachment("alice", &group_id, hard_target.clone())
        .await
        .unwrap()
        .expect("explicit hard-ceiling demand");
    let claim_now = crate::unix_now_seconds();
    let hard_job = app_storage
        .claim_attachment_acquisition(&hard_asset, claim_now, claim_now + 60)
        .unwrap()
        .unwrap();
    complete_acquired(
        &client,
        &hard_job,
        Err(AttachmentDownloadFailure::SizeLimit(
            AppError::BlobStore("file download exceeds transfer bound".into()),
            crate::MAX_FILE_MEDIA_CIPHERTEXT_BYTES,
        )),
    )
    .unwrap();

    let snap = runtime
        .attachment_transfer_snapshot(
            "alice",
            &group_id,
            vec![auto_target.clone(), hard_target.clone()],
        )
        .await
        .unwrap();
    assert_eq!(
        snap[0].as_ref().unwrap().state,
        AttachmentTransferState::PolicyBlocked
    );
    assert_eq!(
        snap[0].as_ref().unwrap().policy_block_reason,
        Some(PolicyBlockReason::SizeLimit)
    );
    assert_eq!(
        snap[1].as_ref().unwrap().state,
        AttachmentTransferState::Failed
    );
    assert_eq!(snap[1].as_ref().unwrap().policy_block_reason, None);

    // Reopen runtime to verify both persisted states survive restart.
    drop(client);
    drop(storage);
    runtime.shutdown_and_close().await.unwrap();

    let reopened_app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config);
    let reopened = reopened_app.runtime();
    let reopened_gen = reopened.begin_network_class_update("alice").await.unwrap();
    assert!(
        reopened
            .set_runtime_network_class("alice", reopened_gen, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    let reopened_snap = reopened
        .attachment_transfer_snapshot(
            "alice",
            &group_id,
            vec![auto_target.clone(), hard_target.clone()],
        )
        .await
        .unwrap();
    assert_eq!(
        reopened_snap[0].as_ref().unwrap().state,
        AttachmentTransferState::PolicyBlocked
    );
    assert_eq!(
        reopened_snap[0].as_ref().unwrap().policy_block_reason,
        Some(PolicyBlockReason::SizeLimit)
    );
    assert_eq!(
        reopened_snap[1].as_ref().unwrap().state,
        AttachmentTransferState::Failed
    );
    assert_eq!(reopened_snap[1].as_ref().unwrap().policy_block_reason, None);

    // Explicit tap promotes the automatic size-cap row, but refuses to restart the
    // explicit hard-ceiling failure.
    assert!(
        reopened
            .request_explicit_attachment("alice", &group_id, auto_target.clone())
            .await
            .unwrap()
            .is_some()
    );
    let hard_ref_after = reopened
        .request_explicit_attachment("alice", &group_id, hard_target.clone())
        .await
        .unwrap()
        .expect("existing ref returned without restarting failed row");
    let after_tap = reopened
        .attachment_transfer_snapshot(
            "alice",
            &group_id,
            vec![auto_target.clone(), hard_target.clone()],
        )
        .await
        .unwrap();
    assert_eq!(
        after_tap[0].as_ref().unwrap().state,
        AttachmentTransferState::Queued
    );
    assert_eq!(after_tap[0].as_ref().unwrap().policy_block_reason, None);
    assert_eq!(
        after_tap[1].as_ref().unwrap().state,
        AttachmentTransferState::Failed
    );
    assert_eq!(after_tap[1].as_ref().unwrap().policy_block_reason, None);

    // Raising the automatic transfer cap must not readmit the explicit hard-ceiling failure.
    let mut policy = reopened.attachment_download_policy("alice").await.unwrap();
    policy.transfer_limit = 128 * 1024 * 1024;
    reopened
        .set_attachment_download_policy("alice", policy)
        .await
        .unwrap();
    let after_cap = reopened
        .attachment_transfer_snapshot("alice", &group_id, vec![hard_target.clone()])
        .await
        .unwrap();
    assert_eq!(
        after_cap[0].as_ref().unwrap().state,
        AttachmentTransferState::Failed
    );

    // Deliberate Retry still requeues the hard-ceiling failure.
    assert!(
        reopened
            .control_attachment("alice", hard_ref_after, AttachmentControl::Retry)
            .await
            .unwrap()
    );
    let after_retry = reopened
        .attachment_transfer_snapshot("alice", &group_id, vec![hard_target])
        .await
        .unwrap();
    assert_eq!(
        after_retry[0].as_ref().unwrap().state,
        AttachmentTransferState::Queued
    );
    reopened.shutdown_and_close().await.unwrap();
}

fn assert_app_failed_with<T>(result: Result<T, AppError>, message: &str) {
    match result {
        Err(AppError::Storage(cgka_traits::storage::StorageError::Backend(actual)))
            if actual.contains(message) => {}
        Err(other) => panic!("expected storage backend error naming {message:?}, got {other:?}"),
        Ok(_) => panic!("expected storage backend error naming {message:?}, got success"),
    }
}

/// Regression test (#4714): `set_automatic_fetch_policy` holds the
/// `attachment_permissions` lock across the storage transaction and publishes a
/// bumped revocation epoch only after commit, so a rolled-back write keeps live
/// leases valid while a committed switch rejects pre-switch epochs for resumed
/// rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_automatic_fetch_policy_bumps_epoch_before_resumed_rows_can_lease() {
    use crate::{
        AutoFetchHostPolicy, AutomaticFetchPolicy, PolicyBlockReason, RuntimeNetworkClass,
    };
    use storage_sqlite::AttachmentTransferState;
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        native_loopback_config(),
    );
    let runtime = app.runtime();
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let group = GroupId::new(hex::decode(GROUP).unwrap());

    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"epoch fence payload");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
    }];
    reference.media_type = "image/png".into();
    seed(&storage, &reference, false);

    let gen_u = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen_u, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    let now = crate::unix_now_seconds();
    admit_demands(&app_storage, now, true).unwrap();
    let asset = first_due(&storage, now);
    let job = app_storage
        .claim_attachment_acquisition(&asset, now, now + 60)
        .unwrap()
        .unwrap();
    app_storage
        .block_attachment_untrusted_host(&job, now + 1)
        .unwrap();

    let target = automatic_target();
    let before = runtime
        .attachment_transfer_snapshot("alice", &group, vec![target.clone()])
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(before.state, AttachmentTransferState::PolicyBlocked);
    assert_eq!(
        before.policy_block_reason,
        Some(PolicyBlockReason::UntrustedHost)
    );

    let store_id = app_storage.attachment_store_identity().unwrap();
    let old_policy = app_storage.automatic_fetch_policy().unwrap();
    let old_epoch = runtime
        .shared
        .attachment_permissions
        .revocation_epoch(&store_id);
    let original_lease = runtime
        .shared
        .attachment_permissions
        .lease_if_unchanged(
            &store_id,
            crate::AttachmentAcquisitionMode::NativeAutomatic,
            old_policy,
            "image/png",
            old_epoch,
        )
        .expect("pre-switch lease must succeed");
    assert!(original_lease.allowed());

    let allow_sender = AutomaticFetchPolicy {
        host_policy: AutoFetchHostPolicy::AllowSenderLocators,
        ..AutomaticFetchPolicy::default()
    };

    // If the SQLite policy write rolls back, the revocation epoch must NOT
    // advance and existing in-flight leases must remain valid.
    let fault_conn = retention_fault_connection(&app);
    fault_conn
        .execute_batch(
            "CREATE TRIGGER fail_policy_resume
             BEFORE UPDATE ON attachment_acquisition
             WHEN OLD.state = 4 AND OLD.untrusted_host_blocked = 1
             BEGIN
                 SELECT RAISE(ABORT, 'injected policy resume fault');
             END;",
        )
        .unwrap();
    // Pin the fence: `with_policy_revocation` holds the permissions mutex
    // across the storage write and bumps the epoch before releasing it.
    let fence_store = b"fence-pin-store";
    let fence_before = runtime
        .shared
        .attachment_permissions
        .revocation_epoch(fence_store);
    let probe_perms = runtime.shared.attachment_permissions.clone();
    runtime
        .shared
        .attachment_permissions
        .with_policy_revocation(fence_store, "alice", || {
            assert!(
                probe_perms.is_locked_for_test(),
                "with_policy_revocation must hold permissions lock across write"
            );
            Ok::<_, ()>(())
        })
        .unwrap();
    assert_ne!(
        runtime
            .shared
            .attachment_permissions
            .revocation_epoch(fence_store),
        fence_before
    );
    assert!(
        !probe_perms.is_locked_for_test(),
        "with_policy_revocation must release permissions lock after bump"
    );

    let failed = runtime
        .set_automatic_fetch_policy("alice", allow_sender)
        .await;
    assert_app_failed_with(failed, "injected policy resume fault");
    assert_eq!(
        app_storage.automatic_fetch_policy().unwrap().host_policy,
        AutoFetchHostPolicy::TrustedServersOnly
    );
    assert_eq!(
        runtime
            .shared
            .attachment_permissions
            .revocation_epoch(&store_id),
        old_epoch,
        "rolled-back policy write must not advance revocation epoch"
    );
    assert!(
        original_lease.allowed(),
        "rolled-back policy write must keep existing in-flight lease valid"
    );
    assert!(
        runtime
            .shared
            .attachment_permissions
            .lease_if_unchanged(
                &store_id,
                crate::AttachmentAcquisitionMode::NativeAutomatic,
                old_policy,
                "image/png",
                old_epoch,
            )
            .is_some(),
        "old epoch must still acquire a lease after rolled-back policy write"
    );
    fault_conn
        .execute_batch("DROP TRIGGER fail_policy_resume;")
        .unwrap();
    drop(fault_conn);

    runtime
        .set_automatic_fetch_policy("alice", allow_sender)
        .await
        .unwrap();

    // Resumed row is now queued, the original lease is revoked, and any worker
    // pass still holding `old_epoch` is rejected by `lease_if_unchanged`.
    assert!(
        !original_lease.allowed(),
        "committed policy write must revoke existing in-flight lease"
    );
    let after = runtime
        .attachment_transfer_snapshot("alice", &group, vec![target])
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(after.state, AttachmentTransferState::Queued);
    assert_eq!(after.policy_block_reason, None);
    assert_eq!(
        app_storage
            .attachment_transfer_candidates(crate::unix_now_seconds() + 1, 8, true)
            .unwrap(),
        vec![asset]
    );
    assert!(
        runtime
            .shared
            .attachment_permissions
            .lease_if_unchanged(
                &store_id,
                crate::AttachmentAcquisitionMode::NativeAutomatic,
                old_policy,
                "image/png",
                old_epoch,
            )
            .is_none(),
        "stale pre-switch epoch must fail lease_if_unchanged for resumed row"
    );
    let new_epoch = runtime
        .shared
        .attachment_permissions
        .revocation_epoch(&store_id);
    assert_ne!(new_epoch, old_epoch);
    assert!(
        runtime
            .shared
            .attachment_permissions
            .lease_if_unchanged(
                &store_id,
                crate::AttachmentAcquisitionMode::NativeAutomatic,
                allow_sender,
                "image/png",
                new_epoch,
            )
            .is_some()
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// Regression test (#4714): on account worker startup, accounts already set to
/// `AllowSenderLocators` heal pre-upgrade stranded `UntrustedHost` rows (even
/// with stale `permission_paused = 1`) back to `Queued` while leaving exhausted
/// automatic-history rows parked as `RetryExhausted`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worker_startup_heals_pre_upgrade_stranded_untrusted_host_rows() {
    use crate::{
        AutoFetchHostPolicy, AutomaticFetchPolicy, PolicyBlockReason, RuntimeNetworkClass,
    };
    use storage_sqlite::AttachmentTransferState;
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        native_loopback_config(),
    );
    let runtime = app.runtime();
    let mut client = app.client("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let group = GroupId::new(hex::decode(GROUP).unwrap());

    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"startup heal body");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
    }];
    reference.media_type = "image/png".into();
    seed(&storage, &reference, false);

    // Seed a second attachment message for the exhausted control row.
    let stranded_target = automatic_target();
    let exhausted_msg_id = "44".repeat(32);
    app_storage
        .record_app_event(&StoredAppEvent {
            group_id_hex: GROUP.into(),
            message_id_hex: exhausted_msg_id.clone(),
            source_message_id_hex: Some(exhausted_msg_id.clone()),
            source_epoch: Some(3),
            direction: "received".into(),
            sender: "33".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![reference.imeta_tag()],
            recorded_at: 20,
            received_at: 20,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();

    let gen_u = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen_u, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    let allow_sender = AutomaticFetchPolicy {
        host_policy: AutoFetchHostPolicy::AllowSenderLocators,
        ..AutomaticFetchPolicy::default()
    };
    runtime
        .set_automatic_fetch_policy("alice", allow_sender)
        .await
        .unwrap();

    let now = crate::unix_now_seconds();
    admit_demands(&app_storage, now, true).unwrap();
    // Simulate pre-upgrade stranded state under AllowSenderLocators:
    // - stranded_target: eligible automatic-history row stranded in state=4 with
    //   untrusted_host_blocked=1 and stale permission_paused=1.
    // - exhausted_msg_id: exhausted automatic-history row (acquisition_attempts=4).
    let connection = retention_fault_connection(&client.app);
    assert_eq!(
        connection
            .execute(
                "UPDATE attachment_acquisition
                 SET state=4, due=NULL, untrusted_host_blocked=1, permission_paused=1,
                     automatic_history=1, acquisition_attempts=2, network_attempts=10
                 WHERE message_id_hex=?1",
                [&stranded_target.message_id_hex],
            )
            .unwrap(),
        1
    );
    assert_eq!(
        connection
            .execute(
                "UPDATE attachment_acquisition
                 SET state=4, due=NULL, untrusted_host_blocked=1, permission_paused=1,
                     automatic_history=1, acquisition_attempts=4, network_attempts=10
                 WHERE message_id_hex=?1",
                [&exhausted_msg_id],
            )
            .unwrap(),
        1
    );

    let exhausted_target = crate::AttachmentLocalTarget {
        message_id_hex: exhausted_msg_id.clone(),
        source_message_id_hex: exhausted_msg_id.clone(),
        attachment_index: 0,
    };
    let before = runtime
        .attachment_transfer_snapshot(
            "alice",
            &group,
            vec![stranded_target.clone(), exhausted_target.clone()],
        )
        .await
        .unwrap();
    assert_eq!(
        before[0].as_ref().unwrap().state,
        AttachmentTransferState::PolicyBlocked
    );
    assert_eq!(
        before[0].as_ref().unwrap().policy_block_reason,
        Some(PolicyBlockReason::UntrustedHost)
    );
    assert_eq!(
        before[1].as_ref().unwrap().state,
        AttachmentTransferState::RetryExhausted
    );
    assert_eq!(before[1].as_ref().unwrap().policy_block_reason, None);

    // Run a single startup pass on a fresh worker Admission: heals the eligible
    // stranded row back to Queued and leaves the exhausted row in RetryExhausted.
    let (http, _completions) = context();
    let mut restarted = Admission::default();
    run_transfer_pass(
        TransferPass::Startup(&mut client),
        &runtime.shared,
        &http,
        &mut restarted,
    )
    .unwrap();
    assert!(restarted.attempts_reclaimed);

    let after = runtime
        .attachment_transfer_snapshot(
            "alice",
            &group,
            vec![stranded_target.clone(), exhausted_target],
        )
        .await
        .unwrap();
    assert_eq!(
        after[0].as_ref().unwrap().state,
        AttachmentTransferState::Queued
    );
    assert_eq!(after[0].as_ref().unwrap().policy_block_reason, None);
    let healed_flags: (i64, i64, i64) = connection
        .query_row(
            "SELECT state, untrusted_host_blocked, permission_paused
             FROM attachment_acquisition WHERE message_id_hex=?1",
            [&stranded_target.message_id_hex],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(healed_flags, (0, 0, 0));
    drop(connection);
    assert_eq!(
        app_storage
            .attachment_transfer_candidates(crate::unix_now_seconds() + 1, 8, true)
            .unwrap()
            .len(),
        1
    );

    assert_eq!(
        after[1].as_ref().unwrap().state,
        AttachmentTransferState::RetryExhausted
    );
    assert_eq!(after[1].as_ref().unwrap().policy_block_reason, None);
    runtime.shutdown_and_close().await.unwrap();

    // Under TrustedServersOnly, worker startup must leave a stranded row parked.
    let dir_trusted = tempfile::tempdir().unwrap();
    AccountHome::open(dir_trusted.path())
        .create_account("alice")
        .unwrap();
    let app_trusted = MarmotApp::with_relay_and_config(
        dir_trusted.path(),
        "wss://relay.example",
        native_loopback_config(),
    );
    let runtime_trusted = app_trusted.runtime();
    let mut client_trusted = app_trusted.client("alice").await.unwrap();
    let storage_trusted = app_trusted.account_storage("alice").unwrap();
    let app_storage_trusted = storage_trusted.app_storage();
    seed(&storage_trusted, &reference, false);
    let now_trusted = crate::unix_now_seconds();
    admit_demands(&app_storage_trusted, now_trusted, true).unwrap();
    let conn_trusted = retention_fault_connection(&client_trusted.app);
    assert_eq!(
        conn_trusted
            .execute(
                "UPDATE attachment_acquisition
                 SET state=4, due=NULL, untrusted_host_blocked=1, permission_paused=1,
                     automatic_history=1, acquisition_attempts=2, network_attempts=10
                 WHERE message_id_hex=?1",
                [&automatic_target().message_id_hex],
            )
            .unwrap(),
        1
    );
    drop(conn_trusted);
    let (http_trusted, _completions_trusted) = context();
    let mut restarted_trusted = Admission::default();
    run_transfer_pass(
        TransferPass::Startup(&mut client_trusted),
        &runtime_trusted.shared,
        &http_trusted,
        &mut restarted_trusted,
    )
    .unwrap();
    assert!(restarted_trusted.attempts_reclaimed);
    let trusted_after = runtime_trusted
        .attachment_transfer_snapshot("alice", &group, vec![automatic_target()])
        .await
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(trusted_after.state, AttachmentTransferState::PolicyBlocked);
    assert_eq!(
        trusted_after.policy_block_reason,
        Some(PolicyBlockReason::UntrustedHost)
    );
    runtime_trusted.shutdown_and_close().await.unwrap();
}

/// Regression test (#4714): `set_trusted_fetch_sender(..., false)` and
/// `clear_trusted_fetch_senders` wrap the trust delete and
/// `pause_automatic_attachments` in one SQLite transaction under the
/// permissions lock so a pause failure rolls back the trust delete (allowing
/// retry) without advancing the revocation epoch, and a subsequent commit
/// removes trust and revokes live leases atomically.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_sender_removal_and_clear_roll_back_on_pause_failure() {
    use crate::{AutoFetchSenderAudience, AutomaticFetchPolicy, RuntimeNetworkClass};
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        native_loopback_config(),
    );
    let runtime = app.runtime();
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();

    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"trust rollback");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
    }];
    reference.media_type = "image/png".into();
    seed(&storage, &reference, false);

    let trusted_only = AutomaticFetchPolicy {
        sender_audience: AutoFetchSenderAudience::TrustedOnly,
        ..AutomaticFetchPolicy::default()
    };
    runtime
        .set_automatic_fetch_policy("alice", trusted_only)
        .await
        .unwrap();
    let gen_u = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen_u, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );

    let bob = "55".repeat(32);
    assert!(
        runtime
            .set_trusted_fetch_sender("alice", bob.clone(), true)
            .await
            .unwrap()
    );
    let now = crate::unix_now_seconds();
    admit_demands(&app_storage, now, true).unwrap();

    let store_id = app_storage.attachment_store_identity().unwrap();
    let old_epoch = runtime
        .shared
        .attachment_permissions
        .revocation_epoch(&store_id);
    let live_lease = runtime
        .shared
        .attachment_permissions
        .lease_if_unchanged(
            &store_id,
            crate::AttachmentAcquisitionMode::NativeAutomatic,
            trusted_only,
            "image/png",
            old_epoch,
        )
        .expect("initial lease must succeed");
    assert!(live_lease.allowed());

    let fault_conn = retention_fault_connection(&app);
    fault_conn
        .execute_batch(
            "CREATE TRIGGER fail_pause_on_trust_revoke
             BEFORE UPDATE ON attachment_acquisition
             BEGIN
                 SELECT RAISE(ABORT, 'injected trust pause fault');
             END;",
        )
        .unwrap();

    // 1. Removing a trusted sender rolls back both the delete and epoch bump on pause failure.
    assert_app_failed_with(
        runtime
            .set_trusted_fetch_sender("alice", bob.clone(), false)
            .await,
        "injected trust pause fault",
    );
    assert_eq!(
        runtime.trusted_fetch_senders("alice").await.unwrap(),
        vec![bob.clone()],
        "trust delete must roll back when pause_automatic_attachments fails"
    );
    assert_eq!(
        runtime
            .shared
            .attachment_permissions
            .revocation_epoch(&store_id),
        old_epoch
    );
    assert!(live_lease.allowed());

    // 2. Clearing all trusted senders also rolls back both the delete and epoch bump.
    assert_app_failed_with(
        runtime.clear_trusted_fetch_senders("alice").await,
        "injected trust pause fault",
    );
    assert_eq!(
        runtime.trusted_fetch_senders("alice").await.unwrap(),
        vec![bob.clone()]
    );
    assert_eq!(
        runtime
            .shared
            .attachment_permissions
            .revocation_epoch(&store_id),
        old_epoch
    );
    assert!(live_lease.allowed());

    // 3. After clearing the fault, retrying removal succeeds, deletes trust, and revokes the lease.
    fault_conn
        .execute_batch("DROP TRIGGER fail_pause_on_trust_revoke;")
        .unwrap();
    drop(fault_conn);

    assert!(
        runtime
            .set_trusted_fetch_sender("alice", bob.clone(), false)
            .await
            .unwrap()
    );
    assert!(
        runtime
            .trusted_fetch_senders("alice")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(!live_lease.allowed());
    assert_ne!(
        runtime
            .shared
            .attachment_permissions
            .revocation_epoch(&store_id),
        old_epoch
    );

    // 4. Clearing trusted senders commits delete + pause + lease revocation atomically.
    assert!(
        runtime
            .set_trusted_fetch_sender("alice", bob, true)
            .await
            .unwrap()
    );
    let mid_epoch = runtime
        .shared
        .attachment_permissions
        .revocation_epoch(&store_id);
    let second_lease = runtime
        .shared
        .attachment_permissions
        .lease_if_unchanged(
            &store_id,
            crate::AttachmentAcquisitionMode::NativeAutomatic,
            trusted_only,
            "image/png",
            mid_epoch,
        )
        .expect("second lease must succeed");
    assert!(second_lease.allowed());
    assert!(runtime.clear_trusted_fetch_senders("alice").await.unwrap());
    assert!(
        runtime
            .trusted_fetch_senders("alice")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(!second_lease.allowed());
    runtime.shutdown_and_close().await.unwrap();
}

/// Contract test: `begin_network_class_update` and
/// `begin_attachment_permission_update` fail closed on runtime approval and
/// invalidate outstanding generations even if `pause_automatic_attachments`
/// fails in SQLite.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn begin_network_and_permission_updates_fail_closed_on_pause_failure() {
    use crate::{AttachmentAutomaticPermission, AutomaticFetchPolicy, RuntimeNetworkClass};

    // 1. begin_network_class_update (NativeAutomatic).
    {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            native_loopback_config(),
        );
        let runtime = app.runtime();
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();

        let (mut reference, _) =
            crate::media::tests::attachment_worker_fixture(b"network fail closed");
        reference.locators = vec![crate::MediaLocator {
            kind: "blossom-v1".into(),
            value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
        }];
        reference.media_type = "image/png".into();
        seed(&storage, &reference, false);

        let gen_1 = runtime.begin_network_class_update("alice").await.unwrap();
        assert!(
            runtime
                .set_runtime_network_class("alice", gen_1, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap()
        );
        let now = crate::unix_now_seconds();
        admit_demands(&app_storage, now, true).unwrap();

        let store_id = app_storage.attachment_store_identity().unwrap();
        let policy = app_storage.automatic_fetch_policy().unwrap();
        let epoch_1 = runtime
            .shared
            .attachment_permissions
            .revocation_epoch(&store_id);
        let lease_1 = runtime
            .shared
            .attachment_permissions
            .lease_if_unchanged(
                &store_id,
                crate::AttachmentAcquisitionMode::NativeAutomatic,
                policy,
                "image/png",
                epoch_1,
            )
            .expect("lease before transition must succeed");
        assert!(lease_1.allowed());

        // Inject a pause failure: begin_network_class_update fails, yet the live
        // lease is revoked immediately.
        let fault_conn = retention_fault_connection(&app);
        fault_conn
            .execute_batch(
                "CREATE TRIGGER fail_pause_network
                 BEFORE UPDATE ON attachment_acquisition
                 BEGIN
                     SELECT RAISE(ABORT, 'injected network pause fault');
                 END;",
            )
            .unwrap();
        assert_app_failed_with(
            runtime.begin_network_class_update("alice").await,
            "injected network pause fault",
        );
        assert!(
            !lease_1.allowed(),
            "begin_network_class_update must revoke live leases even when pause fails"
        );
        fault_conn
            .execute_batch("DROP TRIGGER fail_pause_network;")
            .unwrap();

        // Now verify an outstanding pending generation is ALSO invalidated on a
        // subsequent begin_network_class_update whose pause fails.
        let gen_pending = runtime.begin_network_class_update("alice").await.unwrap();
        // Reset row back to state=0 so pause_automatic_attachments touches it again.
        fault_conn
            .execute(
                "UPDATE attachment_acquisition SET state=0, due=?1, permission_paused=0",
                [now as i64],
            )
            .unwrap();
        fault_conn
            .execute_batch(
                "CREATE TRIGGER fail_pause_network_gen
                 BEFORE UPDATE ON attachment_acquisition
                 BEGIN
                     SELECT RAISE(ABORT, 'injected network pause fault 2');
                 END;",
            )
            .unwrap();
        assert_app_failed_with(
            runtime.begin_network_class_update("alice").await,
            "injected network pause fault 2",
        );
        assert!(
            !runtime
                .set_runtime_network_class("alice", gen_pending, RuntimeNetworkClass::Unmetered)
                .await
                .unwrap(),
            "pending generation must be invalidated when begin_network_class_update fails on pause"
        );
        fault_conn
            .execute_batch("DROP TRIGGER fail_pause_network_gen;")
            .unwrap();
        drop(fault_conn);
        runtime.shutdown_and_close().await.unwrap();
    }

    // 2. begin_attachment_permission_update (HostManaged).
    {
        let dir = tempfile::tempdir().unwrap();
        AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let mut config = native_loopback_config();
        config.attachment_acquisition_mode = crate::AttachmentAcquisitionMode::HostManaged;
        let app = MarmotApp::with_relay_and_config(dir.path(), "wss://relay.example", config);
        let runtime = app.runtime();
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();

        let (mut reference, _) =
            crate::media::tests::attachment_worker_fixture(b"host managed fail closed");
        reference.locators = vec![crate::MediaLocator {
            kind: "blossom-v1".into(),
            value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
        }];
        reference.media_type = "image/png".into();
        seed(&storage, &reference, false);

        let all_allowed = AttachmentAutomaticPermission {
            images: true,
            videos: true,
            audio: true,
            files: true,
        };
        let gen_1 = runtime
            .begin_attachment_permission_update("alice")
            .await
            .unwrap();
        assert!(
            runtime
                .set_attachment_automatic_permission("alice", gen_1, all_allowed)
                .await
                .unwrap()
        );
        let now = crate::unix_now_seconds();
        admit_demands(&app_storage, now, true).unwrap();

        let store_id = app_storage.attachment_store_identity().unwrap();
        let epoch_1 = runtime
            .shared
            .attachment_permissions
            .revocation_epoch(&store_id);
        let lease_1 = runtime
            .shared
            .attachment_permissions
            .lease_if_unchanged(
                &store_id,
                crate::AttachmentAcquisitionMode::HostManaged,
                AutomaticFetchPolicy::default(),
                "image/png",
                epoch_1,
            )
            .expect("host-managed lease before transition must succeed");
        assert!(lease_1.allowed());

        let fault_conn = retention_fault_connection(&app);
        fault_conn
            .execute_batch(
                "CREATE TRIGGER fail_pause_perm
                 BEFORE UPDATE ON attachment_acquisition
                 BEGIN
                     SELECT RAISE(ABORT, 'injected perm pause fault');
                 END;",
            )
            .unwrap();
        assert_app_failed_with(
            runtime.begin_attachment_permission_update("alice").await,
            "injected perm pause fault",
        );
        assert!(
            !lease_1.allowed(),
            "begin_attachment_permission_update must revoke live leases even when pause fails"
        );
        fault_conn
            .execute_batch("DROP TRIGGER fail_pause_perm;")
            .unwrap();

        let gen_pending = runtime
            .begin_attachment_permission_update("alice")
            .await
            .unwrap();
        fault_conn
            .execute(
                "UPDATE attachment_acquisition SET state=0, due=?1, permission_paused=0",
                [now as i64],
            )
            .unwrap();
        fault_conn
            .execute_batch(
                "CREATE TRIGGER fail_pause_perm_gen
                 BEFORE UPDATE ON attachment_acquisition
                 BEGIN
                     SELECT RAISE(ABORT, 'injected perm pause fault 2');
                 END;",
            )
            .unwrap();
        assert_app_failed_with(
            runtime.begin_attachment_permission_update("alice").await,
            "injected perm pause fault 2",
        );
        assert!(
            !runtime
                .set_attachment_automatic_permission("alice", gen_pending, all_allowed)
                .await
                .unwrap(),
            "pending generation must be invalidated when begin_attachment_permission_update fails on pause"
        );
        fault_conn
            .execute_batch("DROP TRIGGER fail_pause_perm_gen;")
            .unwrap();
        drop(fault_conn);
        runtime.shutdown_and_close().await.unwrap();
    }
}

/// mdk#5255: if automatic permission is revoked in SQLite between the
/// in-memory lease check and `begin_attachment_network_attempt`, `before_network`
/// must return `Retry` (not `Stop`, which file downloads convert into
/// `UntrustedHost` with `missing_on_trusted = false` and spend attempt 4).
/// When `network_attempts >= 64`, `before_network` must still return `Stop` so
/// the network cap holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn before_network_revocation_between_checks_returns_retry_while_network_cap_holds() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        native_loopback_config(),
    );
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"before-network body");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
    }];
    reference.media_type = "image/png".into();
    seed(&storage, &reference, false);
    let msg_id = automatic_target().message_id_hex;
    let now = crate::unix_now_seconds();
    admit_demands(&app_storage, now, true).unwrap();
    let candidate = app_storage
        .attachment_transfer_candidates(now, 8, true)
        .unwrap()
        .remove(0);
    app_storage
        .enable_attachment_automatic_history(&candidate)
        .unwrap();
    let conn = retention_fault_connection(&app);
    conn.execute(
        "UPDATE attachment_acquisition
         SET state=2, due=?1, untrusted_host_blocked=1, attempts=3,
             acquisition_attempts=3, network_attempts=5
         WHERE message_id_hex=?2",
        rusqlite::params![now as i64, &msg_id],
    )
    .unwrap();
    let job = app_storage
        .claim_attachment_acquisition(&candidate, now, now + 60)
        .unwrap()
        .expect("claim delayed lookup");
    // Revoke permission in SQLite while leaving the in-memory `permission`
    // lease unrevoked (`None`), reproducing revocation between the two checks.
    app_storage.pause_automatic_attachments(now).unwrap();

    let media = app.account_media_store("alice", &storage).unwrap();
    let resume = crate::media::attachment_resume::AttachmentResume {
        storage: storage.clone(),
        job: job.clone(),
        ciphertext_digest: [0x11; 32],
        media: media.clone(),
        directory: dir.path().to_path_buf(),
        policy: storage_sqlite::AttachmentDownloadPolicy {
            automatic: true,
            retained_bytes: 128 * 1024 * 1024,
            disk_reserve: 0,
            transfer_limit: 64 * 1024 * 1024,
        },
        automatic: true,
        explicit_permission: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        permission: None,
        finishing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        updates: None,
        tasks: crate::runtime::account_worker::WorkerTaskScope::new(),
    };
    let err = resume
        .before_network()
        .await
        .expect_err("revoked SQLite permission must reject admission");
    assert!(
        matches!(err, crate::media::AttachmentDownloadFailure::Retry(_)),
        "revocation between checks must yield Retry so settlement takes the refund path, got {err:?}"
    );

    // Control: when `network_attempts >= 64` AND permission is paused on that
    // same active lease, the network cap must still hold (`Stop`, not `Retry`).
    conn.execute(
        "UPDATE attachment_acquisition SET network_attempts=64 WHERE message_id_hex=?1",
        [&msg_id],
    )
    .unwrap();
    let cap_err = resume
        .before_network()
        .await
        .expect_err("exhausted network cap must reject admission");
    assert!(
        matches!(cap_err, crate::media::AttachmentDownloadFailure::Stop(_)),
        "exhausted network cap must still yield Stop even when permission is paused, got {cap_err:?}"
    );

    // Restore network_attempts < 64 and settle the Retry: refunds both
    // counters into state=5 while preserving untrusted_host_blocked=1.
    conn.execute(
        "UPDATE attachment_acquisition SET network_attempts=5 WHERE message_id_hex=?1",
        [&msg_id],
    )
    .unwrap();
    assert!(
        app_storage
            .fail_attachment_acquisition(&job, Some(now + 30))
            .unwrap()
            .applied()
    );
    let row: (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT state, untrusted_host_blocked, attempts, acquisition_attempts
             FROM attachment_acquisition WHERE message_id_hex=?1",
            [&msg_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(row, (5, 1, 3, 3));
}

/// mdk#5255: a waiting mirror lookup (`PolicyBlocked(UntrustedHost)` with a
/// future `retry_at`) must overlay the effective permission reason when policy
/// changes AND notify active subscribers when the worker parks it without any
/// other transfer driving a refresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_mirror_lookup_overlays_permission_reason_and_notifies_subscriber_on_park() {
    use crate::{AutoFetchNetworkRule, AutomaticFetchPolicy, RuntimeNetworkClass};
    use storage_sqlite::{AttachmentTransferState, PolicyBlockReason};

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        native_loopback_config(),
    );
    let runtime = app.runtime();
    let client = app.client("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let group = GroupId::new(hex::decode(GROUP).unwrap());
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"waiting-mirror body");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
    }];
    reference.media_type = "image/png".into();
    seed(&storage, &reference, false);
    let now = crate::unix_now_seconds();
    admit_demands(&app_storage, now, true).unwrap();
    let conn = retention_fault_connection(&app);
    // Put the row in a waiting mirror lookup (`state=2, untrusted_host_blocked=1, due=now+60`).
    assert_eq!(
        conn.execute(
            "UPDATE attachment_acquisition
             SET state=2, due=?1, untrusted_host_blocked=1, attempts=1, acquisition_attempts=1
             WHERE message_id_hex=?2",
            rusqlite::params![(now + 60) as i64, &automatic_target().message_id_hex],
        )
        .unwrap(),
        1
    );

    // Subscribe to ONLY this waiting mirror lookup (no other transfer).
    let stream = runtime
        .subscribe_attachment_transfers("alice", &group, vec![automatic_target()])
        .await
        .unwrap();
    let initial = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(initial.state, AttachmentTransferState::PolicyBlocked);
    assert_eq!(
        initial.policy_block_reason,
        Some(PolicyBlockReason::UntrustedHost)
    );
    assert_eq!(initial.retry_at, None);

    // Policy change to images = Never overlays Paused(Disabled) immediately on
    // the subscriber without needing the worker to run first.
    runtime
        .set_automatic_fetch_policy(
            "alice",
            AutomaticFetchPolicy {
                images: AutoFetchNetworkRule::Never,
                ..AutomaticFetchPolicy::default()
            },
        )
        .await
        .unwrap();
    let overlaid = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(overlaid.state, AttachmentTransferState::Paused);
    assert_eq!(
        overlaid.policy_block_reason,
        Some(PolicyBlockReason::NetworkOrCategory)
    );
    assert_eq!(overlaid.retry_at, None);

    // Restore images = Always, re-arm due=now so the worker pass itself sees
    // the row when network class is Offline, and verify worker parking wakes
    // the subscriber even with no other transfer driving a refresh.
    runtime
        .set_automatic_fetch_policy("alice", AutomaticFetchPolicy::default())
        .await
        .unwrap();
    let restored = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(restored.state, AttachmentTransferState::PolicyBlocked);
    assert_eq!(
        restored.policy_block_reason,
        Some(PolicyBlockReason::UntrustedHost)
    );

    // Make the waiting lookup due now, switch sender_audience to TrustedOnly
    // (keeping automatic=true so the worker evaluates the candidate and parks
    // it via `park_attachment_permission`), and verify worker parking notifies
    // attachment subscribers even with no other transfer driving a refresh.
    conn.execute(
        "UPDATE attachment_acquisition SET due=?1 WHERE message_id_hex=?2",
        rusqlite::params![now as i64, &automatic_target().message_id_hex],
    )
    .unwrap();
    let net_gen = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", net_gen, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    runtime
        .set_automatic_fetch_policy(
            "alice",
            AutomaticFetchPolicy {
                sender_audience: crate::AutoFetchSenderAudience::TrustedOnly,
                ..AutomaticFetchPolicy::default()
            },
        )
        .await
        .unwrap();
    let untrusted_frame = tokio::time::timeout(std::time::Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .remove(0)
        .unwrap();
    assert_eq!(untrusted_frame.state, AttachmentTransferState::Paused);
    assert_eq!(
        untrusted_frame.policy_block_reason,
        Some(PolicyBlockReason::UntrustedSender)
    );
    let updates_rx = runtime.shared.attachment_updates.subscribe();
    let before_changes = *updates_rx.borrow();
    let (http, _completions) = context();
    let mut admission = Admission {
        permit: Some(
            runtime
                .shared
                .attachment_transfer
                .clone()
                .try_acquire_owned()
                .unwrap(),
        ),
        ..Admission::default()
    };
    run_transfer_pass(
        TransferPass::Scheduled(&client),
        &runtime.shared,
        &http,
        &mut admission,
    )
    .unwrap();
    assert!(
        *updates_rx.borrow() > before_changes,
        "worker parking a waiting mirror lookup must notify attachment subscribers"
    );
    let stored_state: i64 = conn
        .query_row(
            "SELECT state FROM attachment_acquisition WHERE message_id_hex=?1",
            [&automatic_target().message_id_hex],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(stored_state, 5);
    drop(conn);
    runtime.shutdown_and_close().await.unwrap();
}

/// mdk#5255: revoking automatic fetch permission (via `set_automatic_fetch_policy`
/// or `begin_network_class_update`) after the worker's in-memory permission check
/// and before its SQLite claim must never spend slot 4 on an unpaused waiting
/// mirror lookup (`state=2, untrusted_host_blocked=1, attempts=3,
/// acquisition_attempts=3`), even when `attachment_download_policy.automatic`
/// remains true. Restoring permission must then admit slot 4 cleanly, and a
/// revocation immediately after `while_allowed` claims slot 4 must pause the
/// claimed row so settlement refunds it back to 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_revocation_between_permission_check_and_claim_preserves_waiting_mirror_fourth_slot()
{
    use storage_sqlite::{AutoFetchNetworkRule, AutomaticFetchPolicy, RuntimeNetworkClass};

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        native_loopback_config(),
    );
    let runtime = app.runtime();
    let mut client = app.client("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"waiting-mirror-slot-4");
    reference.locators = vec![
        crate::MediaLocator {
            kind: "blossom-v1".into(),
            value: format!("http://127.0.0.1:9/{}", reference.ciphertext_sha256),
        },
        crate::MediaLocator {
            kind: "blossom-v1".into(),
            value: format!("http://127.0.0.1:10/{}", reference.ciphertext_sha256),
        },
    ];
    reference.media_type = "image/png".into();
    seed(&storage, &reference, false);
    client.state.groups.push(projection(&reference));
    cache_epoch_secret(&storage);
    let now = crate::unix_now_seconds();
    admit_demands(&app_storage, now, true).unwrap();

    let candidates = app_storage
        .attachment_transfer_candidates(now, 16, true)
        .unwrap();
    assert_eq!(candidates.len(), 1);
    let candidate = candidates[0].clone();
    app_storage
        .enable_attachment_automatic_history(&candidate)
        .unwrap();

    let conn = retention_fault_connection(&app);
    let row_state = |conn: &rusqlite::Connection| -> (i64, i64, i64, i64, i64, i64) {
        conn.query_row(
            "SELECT state, untrusted_host_blocked, permission_paused, attempts, acquisition_attempts, network_attempts
             FROM attachment_acquisition WHERE message_id_hex=?1",
            [&automatic_target().message_id_hex],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .unwrap()
    };
    assert_eq!(
        conn.execute(
            "UPDATE attachment_acquisition
             SET state=2, due=?1, untrusted_host_blocked=1, permission_paused=0,
                 attempts=3, acquisition_attempts=3, network_attempts=0
             WHERE message_id_hex=?2",
            rusqlite::params![now as i64, &automatic_target().message_id_hex],
        )
        .unwrap(),
        1
    );

    // 1. Exercise the real worker claim path (`run_transfer_pass`) with a
    //    policy tightening landing between permission approval / preparation
    //    and `claim()` while `attachment_download_policy.automatic` stays true.
    let (before_claim_gate, mut before_claim_guard) = HousekeepingBlockingGate::new();
    let (http1, mut completions1) = context();
    let shared1 = runtime.shared.clone();
    let permit1 = runtime
        .shared
        .attachment_transfer
        .clone()
        .try_acquire_owned()
        .unwrap();
    let pass1 = tokio::task::spawn_blocking(move || {
        let mut admission = Admission {
            permit: Some(permit1),
            before_claim_gate: Some(before_claim_gate),
            ..Admission::default()
        };
        let more = run_transfer_pass(
            TransferPass::Scheduled(&client),
            &shared1,
            &http1,
            &mut admission,
        )
        .unwrap();
        (client, more)
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        &mut before_claim_guard.arrived,
    )
    .await
    .expect("worker must reach before_claim_gate after permission approval")
    .unwrap();

    runtime
        .set_automatic_fetch_policy(
            "alice",
            AutomaticFetchPolicy {
                images: AutoFetchNetworkRule::Never,
                ..AutomaticFetchPolicy::default()
            },
        )
        .await
        .unwrap();
    // Waiting mirror row stays unpaused in state 2 after policy tightening.
    assert_eq!(row_state(&conn), (2, 1, 0, 3, 3, 0));

    before_claim_guard.gate.release();
    let (client, more1) = pass1.await.unwrap();
    assert!(
        more1,
        "refused worker claim after concurrent revocation must request an immediate follow-up pass"
    );
    assert!(
        completions1.try_recv().is_err(),
        "revoked worker pass must not spawn a transfer"
    );
    assert_eq!(
        row_state(&conn),
        (2, 1, 0, 3, 3, 0),
        "refused worker claim must preserve state=2, untrusted_host_blocked=1, and 3/4 counters"
    );

    // Follow-up worker pass under the tightened policy parks the row without spending slot 4.
    let (http_park, _completions_park) = context();
    let mut admission_park = Admission {
        permit: Some(
            runtime
                .shared
                .attachment_transfer
                .clone()
                .try_acquire_owned()
                .unwrap(),
        ),
        ..Admission::default()
    };
    run_transfer_pass(
        TransferPass::Scheduled(&client),
        &runtime.shared,
        &http_park,
        &mut admission_park,
    )
    .unwrap();
    assert_eq!(row_state(&conn), (5, 1, 1, 3, 3, 0));

    // 2. Restore automatic image fetches, resume the parked row, and race a
    //    policy update right inside the worker's `run_claim` (between
    //    permission confirmation and `claim_attachment_acquisition_matching`).
    //    Because `while_allowed` holds the permissions mutex across the SQLite
    //    claim, `set_automatic_fetch_policy` must serialize behind the claim,
    //    then set `permission_paused=1` on the newly claimed `state=1` row so
    //    settlement refunds slot 4 back to 3 instead of exhausting it.
    //    Restoring a separate unlocked check-then-claim fails both the lock
    //    serialization check and the refunded-settlement check.
    runtime
        .set_automatic_fetch_policy("alice", AutomaticFetchPolicy::default())
        .await
        .unwrap();
    assert_eq!(
        app_storage
            .resume_permitted_attachments(now, [true; 4])
            .unwrap(),
        1
    );
    assert_eq!(row_state(&conn), (2, 1, 0, 3, 3, 0));

    let (before_sqlite_gate, mut before_sqlite_guard) = HousekeepingBlockingGate::new();
    let (before_attach_gate, mut before_attach_guard) = HousekeepingBlockingGate::new();
    let (http2, mut completions2) = context();
    let shared2 = runtime.shared.clone();
    let permit2 = runtime
        .shared
        .attachment_transfer
        .clone()
        .try_acquire_owned()
        .unwrap();
    let pass2 = tokio::task::spawn_blocking(move || {
        let mut admission = Admission {
            permit: Some(permit2),
            before_sqlite_claim_gate: Some(before_sqlite_gate),
            before_attach_gate: Some(before_attach_gate),
            ..Admission::default()
        };
        let more = run_transfer_pass(
            TransferPass::Scheduled(&client),
            &shared2,
            &http2,
            &mut admission,
        )
        .unwrap();
        (client, more, http2)
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        &mut before_sqlite_guard.arrived,
    )
    .await
    .expect("worker must enter run_claim before SQLite claim")
    .unwrap();
    assert!(
        runtime.shared.attachment_permissions.is_locked_for_test(),
        "worker claim path must hold permissions lock across SQLite claim"
    );

    let policy_runtime = runtime.clone();
    let policy_task = tokio::spawn(async move {
        policy_runtime
            .set_automatic_fetch_policy(
                "alice",
                AutomaticFetchPolicy {
                    images: AutoFetchNetworkRule::Never,
                    ..AutomaticFetchPolicy::default()
                },
            )
            .await
    });

    before_sqlite_guard.gate.release();
    let (client, _, _http2) = pass2.await.unwrap();
    // Hold the spawned blocking attach check until revocation has committed
    // `permission_paused=1` in SQLite, proving
    // `ExistingBodyAttach::StillOwnedNeedsSettlement` deterministically without
    // racing against network startup.
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        &mut before_attach_guard.arrived,
    )
    .await
    .expect("spawned transfer must reach before_attach_gate")
    .unwrap();
    policy_task.await.unwrap().unwrap();
    assert_eq!(
        row_state(&conn),
        (1, 1, 1, 4, 4, 0),
        "serialized revocation after claim must mark the claimed slot 4 row permission_paused=1"
    );
    before_attach_guard.gate.release();

    let MediaHttpCompletion::Attachment {
        job,
        result,
        background_permit: _permit,
        ..
    } = tokio::time::timeout(std::time::Duration::from_secs(5), completions2.recv())
        .await
        .expect("revoked transfer completes promptly")
        .unwrap()
        .completion
    else {
        panic!("expected attachment completion");
    };
    assert!(
        matches!(result, Err(AttachmentDownloadFailure::Retry(_))),
        "revoked lease must settle via Retry, got err={:?}",
        result.as_ref().err()
    );
    complete_acquired(&client, &job, result).unwrap();
    assert_eq!(
        row_state(&conn),
        (5, 1, 1, 3, 3, 0),
        "settlement must refund slot 4 back to 3 and preserve untrusted_host_blocked=1"
    );

    // 3. Restoring permission again allows slot 4 to be claimed cleanly via
    //    `begin_network_class_update` + `Unmetered`, and a network revocation
    //    right after claim also pauses and refunds slot 4.
    runtime
        .set_automatic_fetch_policy("alice", AutomaticFetchPolicy::default())
        .await
        .unwrap();
    assert_eq!(
        app_storage
            .resume_permitted_attachments(now + 2, [true; 4])
            .unwrap(),
        1
    );
    assert_eq!(row_state(&conn), (2, 1, 0, 3, 3, 0));

    let net_gen = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", net_gen, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    let store_id = app_storage.attachment_store_identity().unwrap();
    let mode = app.inner.config.attachment_acquisition_mode;
    let epoch_live = runtime
        .shared
        .attachment_permissions
        .revocation_epoch(&store_id);
    let live_lease = runtime
        .shared
        .attachment_permissions
        .lease_if_unchanged(
            &store_id,
            mode,
            AutomaticFetchPolicy::default(),
            "image/png",
            epoch_live,
        )
        .expect("lease valid on Unmetered");
    let claim_now: i64 = conn
        .query_row(
            "SELECT due FROM attachment_acquisition WHERE message_id_hex=?1",
            [&automatic_target().message_id_hex],
            |r| r.get(0),
        )
        .unwrap();
    let claim_now = (claim_now as u64).max(now + 2);
    let claimed = live_lease
        .while_allowed(|| {
            app_storage.claim_attachment_acquisition_matching(
                &candidate,
                claim_now,
                claim_now + 60,
                false,
            )
        })
        .unwrap()
        .expect("restored policy must allow claiming slot 4");
    assert_eq!(row_state(&conn), (1, 1, 0, 4, 4, 0));

    let net_gen2 = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(!live_lease.allowed());
    assert_eq!(row_state(&conn), (1, 1, 1, 4, 4, 0));
    assert!(
        app_storage
            .fail_attachment_acquisition(&claimed, Some(now + 17))
            .unwrap()
            .applied()
    );
    assert_eq!(row_state(&conn), (5, 1, 1, 3, 3, 0));

    // 4. Durable `set_attachment_download_policy(automatic: false)` after
    //    worker claim pauses the SQLite row without invalidating the in-memory
    //    `PermissionLease`. Holding `before_attach_gate` until the durable
    //    policy write commits proves `attach_existing_body` inspects SQLite's
    //    `permission_paused` flag and settles via `Retry` (parking and
    //    refunding slot 4) instead of treating `Superseded` as `Retained`.
    assert!(
        runtime
            .set_runtime_network_class("alice", net_gen2, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    assert_eq!(
        app_storage
            .resume_permitted_attachments(now + 20, [true; 4])
            .unwrap(),
        1
    );
    assert_eq!(
        conn.execute(
            "UPDATE attachment_acquisition SET due=?1 WHERE message_id_hex=?2",
            rusqlite::params![now as i64, &automatic_target().message_id_hex],
        )
        .unwrap(),
        1
    );
    let (durable_attach_gate, mut durable_attach_guard) = HousekeepingBlockingGate::new();
    let (http4, mut completions4) = context();
    let shared4 = runtime.shared.clone();
    let permit4 = runtime
        .shared
        .attachment_transfer
        .clone()
        .try_acquire_owned()
        .unwrap();
    let pass4 = tokio::task::spawn_blocking(move || {
        let mut admission = Admission {
            permit: Some(permit4),
            before_attach_gate: Some(durable_attach_gate),
            ..Admission::default()
        };
        let more = run_transfer_pass(
            TransferPass::Scheduled(&client),
            &shared4,
            &http4,
            &mut admission,
        )
        .unwrap();
        (client, more, http4)
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        &mut durable_attach_guard.arrived,
    )
    .await
    .expect("step 4 transfer must reach before_attach_gate")
    .unwrap();
    let (client, _, _http4) = pass4.await.unwrap();
    assert_eq!(row_state(&conn), (1, 1, 0, 4, 4, 0));

    let mut disabled_policy =
        crate::runtime::attachment_controls::default_policy(&app.inner.config);
    disabled_policy.automatic = false;
    runtime
        .set_attachment_download_policy("alice", disabled_policy)
        .await
        .unwrap();
    assert_eq!(row_state(&conn), (1, 1, 1, 4, 4, 0));
    durable_attach_guard.gate.release();

    let MediaHttpCompletion::Attachment {
        job: job4,
        result: result4,
        background_permit: _permit4,
        ..
    } = tokio::time::timeout(std::time::Duration::from_secs(5), completions4.recv())
        .await
        .expect("durable-policy-paused transfer completes promptly")
        .unwrap()
        .completion
    else {
        panic!("expected attachment completion");
    };
    assert!(
        matches!(result4, Err(AttachmentDownloadFailure::Retry(_))),
        "durable download-policy pause must settle via Retry, got err={:?}",
        result4.as_ref().err()
    );
    complete_acquired(&client, &job4, result4).unwrap();
    assert_eq!(
        row_state(&conn),
        (5, 1, 1, 3, 3, 0),
        "durable download-policy pause must park and refund slot 4 back to 3"
    );

    // 5. User tap (`promote_attachment_demand`) landing between
    //    `media.attach_existing` returning `PublishOutcome::Superseded` (from
    //    `permission_paused=1`) and the follow-up ownership check in
    //    `attach_existing_body`. Clearing `permission_paused=0` while the
    //    attempt still owns `state=1, body_completed=0` must still settle via
    //    `Retry` -> `fail_attachment_acquisition` (refunding slot 4 and leaving
    //    the promoted row in `state=2` for explicit admission) instead of
    //    misclassifying `Superseded` as `Retained` and stranding `state=1`
    //    until lease expiry.
    let enabled_policy = crate::runtime::attachment_controls::default_policy(&app.inner.config);
    runtime
        .set_attachment_download_policy("alice", enabled_policy)
        .await
        .unwrap();
    assert_eq!(
        app_storage
            .resume_permitted_attachments(now + 40, [true; 4])
            .unwrap(),
        1
    );
    assert_eq!(
        conn.execute(
            "UPDATE attachment_acquisition SET due=?1 WHERE message_id_hex=?2",
            rusqlite::params![now as i64, &automatic_target().message_id_hex],
        )
        .unwrap(),
        1
    );
    let (tap_before_attach_gate, mut tap_before_attach_guard) = HousekeepingBlockingGate::new();
    let (tap_after_superseded_gate, mut tap_after_superseded_guard) =
        HousekeepingBlockingGate::new();
    let (http5, mut completions5) = context();
    let shared5 = runtime.shared.clone();
    let permit5 = runtime
        .shared
        .attachment_transfer
        .clone()
        .try_acquire_owned()
        .unwrap();
    let pass5 = tokio::task::spawn_blocking(move || {
        let mut admission = Admission {
            permit: Some(permit5),
            before_attach_gate: Some(tap_before_attach_gate),
            after_attach_superseded_gate: Some(tap_after_superseded_gate),
            ..Admission::default()
        };
        let more = run_transfer_pass(
            TransferPass::Scheduled(&client),
            &shared5,
            &http5,
            &mut admission,
        )
        .unwrap();
        (client, more, http5)
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        &mut tap_before_attach_guard.arrived,
    )
    .await
    .expect("step 5 transfer must reach before_attach_gate")
    .unwrap();
    let (client, _, _http5) = pass5.await.unwrap();
    assert_eq!(row_state(&conn), (1, 1, 0, 4, 4, 0));

    let mut disabled_policy =
        crate::runtime::attachment_controls::default_policy(&app.inner.config);
    disabled_policy.automatic = false;
    runtime
        .set_attachment_download_policy("alice", disabled_policy)
        .await
        .unwrap();
    assert_eq!(row_state(&conn), (1, 1, 1, 4, 4, 0));
    tap_before_attach_guard.gate.release();

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        &mut tap_after_superseded_guard.arrived,
    )
    .await
    .expect("step 5 transfer must observe PublishOutcome::Superseded before follow-up read")
    .unwrap();
    assert!(
        app_storage
            .promote_attachment_demand(&candidate, now + 41)
            .unwrap(),
        "user tap must promote the paused active attempt in place"
    );
    assert_eq!(
        row_state(&conn),
        (1, 1, 0, 4, 4, 0),
        "tap clears permission_paused=0 while keeping state=1 and untrusted_host_blocked=1"
    );
    tap_after_superseded_guard.gate.release();

    let MediaHttpCompletion::Attachment {
        job: job5,
        result: result5,
        background_permit: _permit5,
        ..
    } = tokio::time::timeout(std::time::Duration::from_secs(5), completions5.recv())
        .await
        .expect("tapped superseded transfer completes promptly")
        .unwrap()
        .completion
    else {
        panic!("expected attachment completion");
    };
    assert!(
        matches!(result5, Err(AttachmentDownloadFailure::Retry(_))),
        "tap after PublishOutcome::Superseded must still settle via Retry instead of Retained, got err={:?}",
        result5.as_ref().err()
    );
    complete_acquired(&client, &job5, result5).unwrap();
    assert_eq!(
        row_state(&conn),
        (2, 0, 0, 3, 3, 0),
        "settlement after mid-attach tap must clear state=1 and refund slot 4 back to 3"
    );
    assert!(
        app_storage
            .attachment_request_is_explicit(&candidate)
            .unwrap(),
        "tapped row must retain explicit_request=1 for explicit admission"
    );

    // 6. If the follow-up ownership read itself errors after
    //    `PublishOutcome::Superseded`, `attach_existing_body` must fail closed
    //    to `StillOwnedNeedsSettlement` rather than assuming `Superseded`.
    drop(conn);
    drop(client);
    let media = app.account_media_store("alice", &storage).unwrap();
    let (err_gate, mut err_guard) = HousekeepingBlockingGate::new();
    let check_storage = storage.clone();
    let err_check = tokio::task::spawn_blocking(move || {
        attach_existing_body(&media, &check_storage.app_storage(), &job5, Some(err_gate))
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), &mut err_guard.arrived)
        .await
        .expect("err check must reach after_superseded_gate")
        .unwrap();
    storage.close().unwrap();
    err_guard.gate.release();
    assert_eq!(
        err_check.await.unwrap(),
        ExistingBodyAttach::StillOwnedNeedsSettlement,
        "storage error during follow-up ownership check must fail closed to settlement"
    );

    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attachment_settlement_audit_records_v5_outcomes_and_retry_count() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        native_loopback_config(),
    );
    let runtime = app.runtime();
    let client = app.client("alice").await.unwrap();
    let recorder = app.build_audit_recorder("alice", true);
    let audit_path = recorder.audit_log_path().expect("v5 audit path");
    client.audit.swap(recorder);

    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"attachment settlement audit plaintext");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!(
            "https://blossom.settlement.example/{}.bin",
            reference.ciphertext_sha256
        ),
    }];
    seed(&storage, &reference, false);
    let target = automatic_target();
    let entry = app_storage
        .attachment_control_entry(
            GROUP,
            &target.message_id_hex,
            &target.source_message_id_hex,
            0,
            now,
        )
        .unwrap()
        .unwrap();
    let digest = crate::media::media_hash_from_reference(&reference).unwrap();

    let storage_sqlite::AttachmentDemand::Requested(asset) = app_storage
        .request_attachment_acquisition(GROUP, &entry, digest, now)
        .unwrap()
    else {
        panic!("expected demand");
    };

    // First claim (retry_count = 0) fails retryably on HTTP 503.
    let job1 = app_storage
        .claim_attachment_acquisition(&asset, now, now + 60)
        .unwrap()
        .unwrap();
    let obs1 = crate::media::audit::new_download_observation(&client.audit).unwrap();
    crate::media::audit::record_download_endpoint(Some(&obs1), &reference.locators[0].value);
    crate::media::audit::record_download_http_status(Some(&obs1), 503);
    complete_acquired_with_audit(
        &client,
        &job1,
        Err(AttachmentDownloadFailure::Retry(AppError::BlobStore(
            "download returned HTTP 503".into(),
        ))),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: Some(&obs1),
        }),
    )
    .unwrap();

    // Second claim (retry_count = 1) completes via retained copy.
    let status = app_storage
        .attachment_acquisition_status(&asset)
        .unwrap()
        .unwrap();
    let due = status.due.unwrap();
    let job2 = app_storage
        .claim_attachment_acquisition(&asset, due, due + 60)
        .unwrap()
        .unwrap();
    let obs2 = crate::media::audit::new_download_observation(&client.audit).unwrap();
    crate::media::audit::record_download_endpoint(Some(&obs2), &reference.locators[0].value);
    crate::media::audit::record_download_http_status(Some(&obs2), 200);
    complete_acquired_with_audit(
        &client,
        &job2,
        Ok(crate::client::AcquiredMediaBody::Retained),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: Some(&obs2),
        }),
    )
    .unwrap();

    // Superseded reuse and a lost-lease retry must not emit any extra audit rows.
    complete_acquired_with_audit(
        &client,
        &job2,
        Ok(crate::client::AcquiredMediaBody::Superseded),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: Some(&obs2),
        }),
    )
    .unwrap();
    complete_acquired_with_audit(
        &client,
        &job1,
        Err(AttachmentDownloadFailure::Retry(AppError::BlobStore(
            "download returned HTTP 503".into(),
        ))),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: Some(&obs1),
        }),
    )
    .unwrap();

    let raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!raw.contains("https://"));
    assert!(!raw.contains(&reference.file_name));
    assert!(!raw.contains("blossom.settlement.example"));
    assert!(!raw.contains(&reference.ciphertext_sha256));
    let rows: Vec<serde_json::Value> = raw
        .lines()
        .filter_map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            (value["event"]["type"] == "attachment_download_outcome").then_some(value)
        })
        .collect();
    assert_eq!(rows.len(), 2);
    let expected_endpoint = marmot_forensics::v5::EndpointRef::from_normalized_url(
        "https://blossom.settlement.example",
    )
    .unwrap();
    assert_eq!(rows[0]["event"]["outcome"], "retryable_failure");
    assert_eq!(rows[0]["event"]["failure_category"], "server_error");
    assert_eq!(rows[0]["event"]["http_status_class"], "5xx");
    assert_eq!(rows[0]["event"]["retry_count"], 0);
    assert_eq!(rows[0]["event"]["endpoint_ref"], expected_endpoint.as_str());

    assert_eq!(rows[1]["event"]["outcome"], "completed");
    assert!(rows[1]["event"].get("failure_category").is_none());
    assert_eq!(rows[1]["event"]["http_status_class"], "2xx");
    assert_eq!(rows[1]["event"]["retry_count"], 1);
    assert_eq!(rows[1]["event"]["endpoint_ref"], expected_endpoint.as_str());
    runtime.shutdown_and_close().await.unwrap();
}

fn read_attachment_v5_rows(path: &std::path::Path) -> (String, Vec<serde_json::Value>) {
    let raw = std::fs::read_to_string(path).unwrap();
    let rows = raw
        .lines()
        .filter_map(|line| {
            marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            matches!(
                value["event"]["type"].as_str(),
                Some("attachment_upload_outcome" | "attachment_download_outcome")
            )
            .then_some(value)
        })
        .collect();
    (raw, rows)
}

async fn spawn_scripted_blossom_server(
    handler: impl Fn(String, Vec<u8>) -> Vec<u8> + Send + Sync + 'static,
) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut headers = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    headers.push_str(&line);
                    if headers.ends_with("\r\n\r\n") {
                        break;
                    }
                }
                let content_length = headers
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; content_length];
                if content_length > 0 && reader.read_exact(&mut body).await.is_err() {
                    return;
                }
                let response = handler(headers, body);
                let mut stream = reader.into_inner();
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (url, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_upload_and_interactive_download_v5_audit_wiring() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let stored_blob: Arc<std::sync::Mutex<Option<Vec<u8>>>> = Arc::new(std::sync::Mutex::new(None));
    let download_mode = Arc::new(AtomicUsize::new(0));

    let cdn_blob = stored_blob.clone();
    let (cdn_server, cdn_task) = spawn_scripted_blossom_server(move |_headers, _body| {
        let bytes = cdn_blob.lock().unwrap().clone().unwrap_or_default();
        crate::media::tests::http_ok_response(&bytes)
    })
    .await;

    let fail_mode = download_mode.clone();
    let (failing_server, fail_task) = spawn_scripted_blossom_server(move |headers, _body| {
        if headers.starts_with("PUT ") {
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec()
        } else {
            match fail_mode.load(Ordering::Acquire) {
                0 => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
                _ => b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            }
        }
    })
    .await;

    let ok_blob = stored_blob.clone();
    let ok_mode = download_mode.clone();
    let ok_cdn = cdn_server.clone();
    let (succeeding_server, ok_task) = spawn_scripted_blossom_server(move |headers, body| {
        use sha2::Digest as _;
        if headers.starts_with("PUT ") {
            let hash = hex::encode(sha2::Sha256::digest(&body));
            let json = format!(r#"{{"sha256":"{hash}","size":{}}}"#, body.len());
            *ok_blob.lock().unwrap() = Some(body);
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            )
            .into_bytes()
        } else {
            match ok_mode.load(Ordering::Acquire) {
                0 => {
                    let hash = headers
                        .lines()
                        .next()
                        .and_then(|req| req.split_whitespace().nth(1))
                        .unwrap_or("/blob")
                        .trim_start_matches('/')
                        .trim_end_matches(".bin");
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: {ok_cdn}/uploads2/a/b/{hash}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes()
                }
                1 => b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
                _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_vec(),
            }
        }
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::default()
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec![failing_server.clone(), succeeding_server.clone()],
                ..crate::MarmotDeployment::neutral()
            })
            .with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = app.runtime();

    let group = crate::client::boxed(|| runtime.create_group("alice", "audit-wiring", &[], None))
        .await
        .unwrap()
        .operation
        .unwrap();

    // 1. File-backed upload with failover through the real runtime worker.
    let source_dir = tempfile::tempdir().unwrap();
    let secret_file = source_dir.path().join("top-secret-runtime-wiring.bin");
    let plaintext = b"runtime-wiring-file-upload-payload-4093";
    std::fs::write(&secret_file, plaintext).unwrap();
    let control = Arc::new(crate::MediaFileTransferControl::default());
    let uploaded = crate::client::boxed(|| {
        runtime.upload_media_files(
            "alice",
            &group,
            crate::MediaFileUploadRequest {
                attachments: vec![crate::MediaFileUploadAttachmentRequest {
                    source_path: secret_file.to_string_lossy().into_owned(),
                    expected_size: Some(plaintext.len() as u64),
                    file_name: "top-secret-runtime-wiring.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: None,
                message_tags: Vec::new(),
            },
            control,
        )
    })
    .await
    .expect("file upload should fail over to succeeding_server");
    let reference = uploaded.attachments[0].reference.clone();
    let sent_msg_id = uploaded.sent.as_ref().unwrap().message_ids[0].clone();

    // 2. Interactive download success across a sharded 302 redirect.
    download_mode.store(0, Ordering::Release);
    let downloaded = crate::client::boxed(|| {
        runtime.download_media("alice", &group, Some(&sent_msg_id), reference.clone())
    })
    .await
    .expect("redirected interactive download must succeed");
    assert_eq!(downloaded.plaintext, plaintext);

    // 3. Interactive download HTTP 503 failure -> RetryableFailure + ServerError + 5xx.
    download_mode.store(1, Ordering::Release);
    let err_503 = crate::client::boxed(|| {
        runtime.download_media("alice", &group, Some(&sent_msg_id), reference.clone())
    })
    .await
    .unwrap_err();
    assert!(matches!(err_503, AppError::MediaDownloadFailed(_)));

    // 4. Interactive download with Server A = 503 and Server B = 404:
    //    downloader classifies as Retry, so audit must report RetryableFailure
    //    (not TerminalFailure from Server B's 404).
    download_mode.store(2, Ordering::Release);
    let err_mixed = crate::client::boxed(|| {
        runtime.download_media("alice", &group, Some(&sent_msg_id), reference.clone())
    })
    .await
    .unwrap_err();
    assert!(matches!(err_mixed, AppError::MediaDownloadFailed(_)));

    runtime.shutdown_and_close().await.unwrap();
    fail_task.abort();
    ok_task.abort();
    cdn_task.abort();

    let audit_files = app.audit_log_files().unwrap();
    assert_eq!(audit_files.len(), 1);
    let (raw, rows) = read_attachment_v5_rows(std::path::Path::new(&audit_files[0].path));
    assert!(!raw.contains("http://"));
    assert!(!raw.contains("top-secret-runtime-wiring.bin"));
    assert!(!raw.contains(&reference.ciphertext_sha256));
    assert!(!raw.contains("uploads2"));

    let upload_rows: Vec<_> = rows
        .iter()
        .filter(|r| r["event"]["type"] == "attachment_upload_outcome")
        .collect();
    let download_rows: Vec<_> = rows
        .iter()
        .filter(|r| r["event"]["type"] == "attachment_download_outcome")
        .collect();
    assert_eq!(upload_rows.len(), 2, "upload rows: {upload_rows:#?}");
    assert_eq!(download_rows.len(), 3, "download rows: {download_rows:#?}");

    let expected_fail_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &crate::media::audit::normalized_blossom_endpoint_url(&failing_server).unwrap(),
    )
    .unwrap();
    let expected_ok_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &crate::media::audit::normalized_blossom_endpoint_url(&succeeding_server).unwrap(),
    )
    .unwrap();

    assert_eq!(upload_rows[0]["event"]["stage"], "http");
    assert_eq!(upload_rows[0]["event"]["outcome"], "failed");
    assert_eq!(upload_rows[0]["event"]["failure_category"], "server_error");
    assert_eq!(upload_rows[0]["event"]["http_status_class"], "5xx");
    assert_eq!(
        upload_rows[0]["event"]["endpoint_ref"],
        expected_fail_ref.as_str()
    );

    assert_eq!(upload_rows[1]["event"]["stage"], "verify");
    assert_eq!(upload_rows[1]["event"]["outcome"], "succeeded");
    assert_eq!(upload_rows[1]["event"]["http_status_class"], "2xx");
    assert_eq!(
        upload_rows[1]["event"]["endpoint_ref"],
        expected_ok_ref.as_str()
    );

    // Redirected download matches succeeding_server's upload endpoint_ref.
    assert_eq!(download_rows[0]["event"]["outcome"], "completed");
    assert_eq!(download_rows[0]["event"]["http_status_class"], "2xx");
    assert_eq!(download_rows[0]["event"]["retry_count"], 0);
    assert_eq!(
        download_rows[0]["event"]["endpoint_ref"],
        expected_ok_ref.as_str()
    );

    // Interactive 503 failure on both servers (aggregate across two servers).
    assert_eq!(download_rows[1]["event"]["outcome"], "retryable_failure");
    assert_eq!(
        download_rows[1]["event"]["failure_category"],
        "server_error"
    );
    assert_eq!(download_rows[1]["event"]["http_status_class"], "5xx");
    assert!(
        download_rows[1]["event"].get("endpoint_ref").is_none(),
        "aggregate 503 across two distinct servers must omit ambiguous endpoint_ref: {}",
        download_rows[1]
    );
    assert_eq!(download_rows[1]["event"]["retry_count"], 0);

    // Interactive mixed 503 (failing_server) + 404 (succeeding_server):
    // keeps failing_server's retryable cause (5xx + server_error + endpoint_ref),
    // never pairing the later 4xx with retryable_failure.
    assert_eq!(download_rows[2]["event"]["outcome"], "retryable_failure");
    assert_eq!(
        download_rows[2]["event"]["failure_category"],
        "server_error"
    );
    assert_eq!(download_rows[2]["event"]["http_status_class"], "5xx");
    assert_eq!(
        download_rows[2]["event"]["endpoint_ref"],
        expected_fail_ref.as_str()
    );
    assert_eq!(download_rows[2]["event"]["retry_count"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_upload_message_send_failure_emits_no_failed_upload_audit_row() {
    let (succeeding_server, ok_task) = spawn_scripted_blossom_server(move |headers, body| {
        use sha2::Digest as _;
        assert!(
            headers.starts_with("PUT "),
            "unexpected Blossom request: {headers}"
        );
        let hash = hex::encode(sha2::Sha256::digest(&body));
        let json = format!(r#"{{"sha256":"{hash}","size":{}}}"#, body.len());
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        )
        .into_bytes()
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::default()
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec![succeeding_server.clone()],
                ..crate::MarmotDeployment::neutral()
            })
            .with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(relay.clone());
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = app.runtime();

    let group =
        crate::client::boxed(|| runtime.create_group("alice", "audit-send-fail", &[], None))
            .await
            .unwrap()
            .operation
            .unwrap();

    // Reject the post-upload group message publish after Blossom PUT succeeds.
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 1);

    let source_dir = tempfile::tempdir().unwrap();
    let secret_file = source_dir.path().join("send-fail-after-put.bin");
    let plaintext = b"blossom-put-succeeded-before-relay-rejection-4093";
    std::fs::write(&secret_file, plaintext).unwrap();
    let control = Arc::new(crate::MediaFileTransferControl::default());
    let err = crate::client::boxed(|| {
        runtime.upload_media_files(
            "alice",
            &group,
            crate::MediaFileUploadRequest {
                attachments: vec![crate::MediaFileUploadAttachmentRequest {
                    source_path: secret_file.to_string_lossy().into_owned(),
                    expected_size: Some(plaintext.len() as u64),
                    file_name: "send-fail-after-put.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: None,
                message_tags: Vec::new(),
            },
            control,
        )
    })
    .await
    .expect_err("rejected group message publish must fail upload_media_files(send: true)");
    assert!(
        !matches!(
            err,
            AppError::MediaReferenceStaleEpoch { .. }
                | AppError::MediaAttachmentRejected(_)
                | AppError::InvalidEncryptedMedia(_)
        ),
        "expected message-send error after successful Blossom PUT, got {err:?}",
    );

    runtime.shutdown_and_close().await.unwrap();
    ok_task.abort();

    let audit_files = app.audit_log_files().unwrap();
    assert_eq!(audit_files.len(), 1);
    let (_raw, rows) = read_attachment_v5_rows(std::path::Path::new(&audit_files[0].path));
    let upload_rows: Vec<_> = rows
        .iter()
        .filter(|r| r["event"]["type"] == "attachment_upload_outcome")
        .collect();
    assert_eq!(
        upload_rows.len(),
        1,
        "message-send failure after Blossom PUT must not emit a failed upload row: {upload_rows:#?}"
    );
    let expected_ok_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &crate::media::audit::normalized_blossom_endpoint_url(&succeeding_server).unwrap(),
    )
    .unwrap();
    assert_eq!(upload_rows[0]["event"]["stage"], "verify");
    assert_eq!(upload_rows[0]["event"]["outcome"], "succeeded");
    assert_eq!(upload_rows[0]["event"]["http_status_class"], "2xx");
    assert_eq!(
        upload_rows[0]["event"]["endpoint_ref"],
        expected_ok_ref.as_str()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_acquisition_run_transfer_pass_v5_audit_wiring() {
    use crate::{AutomaticFetchPolicy, RuntimeNetworkClass};
    let (trusted_server, trusted_task) = spawn_scripted_blossom_server(|_headers, _body| {
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            allow_loopback_blob_endpoints: true,
            attachment_acquisition_mode: crate::AttachmentAcquisitionMode::NativeAutomatic,
            deployment: crate::MarmotDeployment {
                new_group_media_endpoints: vec![trusted_server.clone()],
                ..crate::MarmotDeployment::neutral()
            },
            ..MarmotAppConfig::default()
        },
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let runtime = app.runtime();
    let mut client = app.client("alice").await.unwrap();
    let recorder = app.build_audit_recorder("alice", true);
    let audit_path = recorder.audit_log_path().expect("v5 audit path");
    client.audit.swap(recorder);

    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"background-acquisition-audit-wiring");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:9/{}.bin", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    let mut group_proj = projection(&reference);
    group_proj.encrypted_media.default_blob_endpoints = vec![crate::AppBlobEndpoint {
        locator_kind: "blossom-v1".into(),
        base_url: trusted_server.clone(),
    }];
    client.state.groups.push(group_proj);
    cache_epoch_secret(&storage);
    // Keep `recorded_at` recent so `TrustedServersOnly` enters the bounded
    // trusted-copy wait (`state = 2`) on 404.
    {
        let conn = retention_fault_connection(&client.app);
        conn.execute(
            "UPDATE app_events SET recorded_at=?1 WHERE message_id_hex=?2",
            rusqlite::params![now as i64, automatic_target().message_id_hex],
        )
        .unwrap();
    }
    let net_gen = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", net_gen, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    runtime
        .set_automatic_fetch_policy(
            "alice",
            AutomaticFetchPolicy {
                files: storage_sqlite::AutoFetchNetworkRule::Always,
                host_policy: storage_sqlite::AutoFetchHostPolicy::TrustedServersOnly,
                ..AutomaticFetchPolicy::default()
            },
        )
        .await
        .unwrap();
    admit_demands(&app_storage, now, true).unwrap();

    // 1. Real `run_transfer_pass` under `TrustedServersOnly` hits 404 on
    //    trusted_server -> enters trusted-copy wait (`state = 2`) -> MUST emit
    //    `retryable_failure` (not `blocked`) with trusted_server's endpoint_ref.
    let (http, mut completions) = context_with_audit_sink(
        crate::media::audit::MediaAuditSink::standalone(client.audit.clone()),
    );
    let mut admission = Admission {
        permit: Some(
            runtime
                .shared
                .attachment_transfer
                .clone()
                .try_acquire_owned()
                .unwrap(),
        ),
        ..Admission::default()
    };
    run_transfer_pass(
        TransferPass::Scheduled(&client),
        &runtime.shared,
        &http,
        &mut admission,
    )
    .unwrap();
    let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
        .await
        .expect("background acquisition completes")
        .unwrap();
    let MediaHttpCompletion::Attachment {
        job: wait_job,
        result: wait_result,
        started_at: wait_started,
        audit_observation: wait_obs,
        ..
    } = done.completion
    else {
        panic!("expected attachment completion");
    };
    assert!(matches!(
        wait_result,
        Err(AttachmentDownloadFailure::UntrustedHost {
            missing_on_trusted: true,
            ..
        })
    ));
    complete_acquired_with_audit(
        &client,
        &wait_job,
        wait_result,
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: wait_started,
            observation: wait_obs.as_ref(),
        }),
    )
    .unwrap();
    let after_wait = app_storage
        .attachment_acquisition_status(&wait_job.reference)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_wait.state,
        storage_sqlite::AttachmentAcquisitionState::RetryScheduled
    );

    // 2. Mid-flight policy switch to `AllowSenderLocators` causes
    //    `block_attachment_untrusted_host_with_wait` to requeue (`state = 0`)
    //    -> MUST emit `retryable_failure` (not `blocked`).
    let wait_due = after_wait.due.unwrap();
    let policy_job = app_storage
        .claim_attachment_acquisition(&wait_job.reference, wait_due, wait_due + 60)
        .unwrap()
        .unwrap();
    app_storage
        .set_automatic_fetch_policy(
            &AutomaticFetchPolicy {
                files: storage_sqlite::AutoFetchNetworkRule::Always,
                host_policy: storage_sqlite::AutoFetchHostPolicy::AllowSenderLocators,
                ..AutomaticFetchPolicy::default()
            },
            wait_due + 1,
        )
        .unwrap();
    complete_acquired_with_audit(
        &client,
        &policy_job,
        Err(AttachmentDownloadFailure::UntrustedHost {
            error: AppError::MediaDownloadFailed("missing on trusted".into()),
            missing_on_trusted: true,
        }),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: None,
        }),
    )
    .unwrap();
    assert_eq!(
        app_storage
            .attachment_acquisition_status(&policy_job.reference)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentAcquisitionState::Queued
    );

    // 3. Lost-lease settlements on a superseded job must emit ZERO audit rows.
    for stale_failure in [
        AttachmentDownloadFailure::SizeLimit(AppError::BlobStore("too large".into()), 64),
        AttachmentDownloadFailure::UntrustedHost {
            error: AppError::MediaDownloadFailed("untrusted".into()),
            missing_on_trusted: false,
        },
        AttachmentDownloadFailure::StorageBlocked { headroom: 4096 },
        AttachmentDownloadFailure::Retry(AppError::BlobStore("stale retry".into())),
    ] {
        complete_acquired_with_audit(
            &client,
            &policy_job,
            Err(stale_failure),
            Some(AttachmentSettlementAudit {
                sink: client.audit.clone().into(),
                started_at: Instant::now(),
                observation: None,
            }),
        )
        .unwrap();
    }

    // 4. Third attempt hitting `StorageBlocked` (which refunds SQLite `attempts`
    //    from 3 back to 2) MUST report `retry_count == 2` (not off-by-one `1`),
    //    and a permission-paused `Retry` (`state = 5`) MUST report `blocked`.
    let asset = policy_job.reference.clone();
    let mut t = wait_due + 20;
    for _ in 0..2 {
        let j = app_storage
            .claim_attachment_acquisition(&asset, t, t + 60)
            .unwrap()
            .unwrap();
        assert!(
            app_storage
                .fail_attachment_acquisition(&j, Some(t + 5))
                .unwrap()
                .applied()
        );
        t += 5;
    }
    let attempt3 = app_storage
        .claim_attachment_acquisition(&asset, t, t + 60)
        .unwrap()
        .unwrap();
    assert_eq!(attempt3.claimed_attempt, 3);
    complete_acquired_with_audit(
        &client,
        &attempt3,
        Err(AttachmentDownloadFailure::StorageBlocked { headroom: 8192 }),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: None,
        }),
    )
    .unwrap();
    assert_eq!(
        app_storage
            .attachment_acquisition_status(&asset)
            .unwrap()
            .unwrap()
            .attempts,
        2,
        "storage park refunds SQLite attempts from 3 back to 2"
    );

    // Permission-paused `fail_attachment_acquisition` sets `state = 5` -> `blocked`.
    assert!(
        app_storage
            .retry_attachment_acquisition(&asset, t + 10)
            .unwrap()
    );
    let paused_job = app_storage
        .claim_attachment_acquisition(&asset, t + 10, t + 70)
        .unwrap()
        .unwrap();
    app_storage.pause_automatic_attachments(t + 11).unwrap();
    complete_acquired_with_audit(
        &client,
        &paused_job,
        Err(AttachmentDownloadFailure::Retry(AppError::BlobStore(
            "attachment transfer cancelled".into(),
        ))),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: None,
        }),
    )
    .unwrap();
    assert_eq!(
        app_storage
            .attachment_acquisition_status(&asset)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentAcquisitionState::Parked
    );

    // 5. Unparseable reference during `run_transfer_pass` finishes preparation
    //    and emits `terminal_failure` + `validation` + `retry_count = 0`.
    {
        let conn = retention_fault_connection(&client.app);
        conn.execute(
            "UPDATE attachment_history
             SET slot_json='{}'
             WHERE message_id_hex=?1 AND attachment_index=0",
            rusqlite::params![automatic_target().message_id_hex],
        )
        .unwrap();
        conn.execute(
            "UPDATE attachment_acquisition
             SET state=0, due=?1, permission_paused=0, slot_json='{}'
             WHERE message_id_hex=?2",
            rusqlite::params![now as i64, automatic_target().message_id_hex],
        )
        .unwrap();
    }
    let mut bad_ref_admission = Admission {
        permit: Some(
            runtime
                .shared
                .attachment_transfer
                .clone()
                .try_acquire_owned()
                .unwrap(),
        ),
        ..Admission::default()
    };
    run_transfer_pass(
        TransferPass::Scheduled(&client),
        &runtime.shared,
        &http,
        &mut bad_ref_admission,
    )
    .unwrap();

    trusted_task.abort();
    runtime.shutdown_and_close().await.unwrap();

    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert_eq!(rows.len(), 5, "unexpected audit rows: {rows:#?}");

    let expected_trusted_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &crate::media::audit::normalized_blossom_endpoint_url(&trusted_server).unwrap(),
    )
    .unwrap();

    // Row 0: Trusted-copy wait (`state = 2`) preserves the trusted server's 404 category.
    assert_eq!(rows[0]["event"]["outcome"], "retryable_failure");
    assert_eq!(rows[0]["event"]["failure_category"], "client_rejected");
    assert_eq!(rows[0]["event"]["http_status_class"], "4xx");
    assert_eq!(rows[0]["event"]["retry_count"], 0);
    assert_eq!(
        rows[0]["event"]["endpoint_ref"],
        expected_trusted_ref.as_str()
    );

    // Row 1: Requeued after policy change (`state = 0`).
    assert_eq!(rows[1]["event"]["outcome"], "retryable_failure");
    assert_eq!(rows[1]["event"]["failure_category"], "policy_blocked");

    // Row 2: Refunded StorageBlocked on 3rd attempt keeps retry_count = 2.
    assert_eq!(rows[2]["event"]["outcome"], "blocked");
    assert_eq!(rows[2]["event"]["failure_category"], "storage_full");
    assert_eq!(rows[2]["event"]["retry_count"], 2);

    // Row 3: Permission-paused settlement (`state = 5`) reports `blocked` + `policy_blocked`.
    assert_eq!(rows[3]["event"]["outcome"], "blocked");
    assert_eq!(rows[3]["event"]["failure_category"], "policy_blocked");

    // Row 4: Unparseable reference in `run_transfer_pass`.
    assert_eq!(rows[4]["event"]["outcome"], "terminal_failure");
    assert_eq!(rows[4]["event"]["failure_category"], "validation");
    assert_eq!(rows[4]["event"]["retry_count"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_download_audit_is_locator_order_independent() {
    let (retry_server, retry_task) = spawn_scripted_blossom_server(|_headers, _body| {
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec()
    })
    .await;
    let (missing_server, missing_task) = spawn_scripted_blossom_server(|headers, body| {
        if headers.starts_with("PUT ") {
            use sha2::Digest as _;
            let hash = hex::encode(sha2::Sha256::digest(&body));
            let json = format!(r#"{{"sha256":"{hash}","size":{}}}"#, body.len());
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            )
            .into_bytes()
        } else {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        }
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let mut deployment = crate::MarmotDeployment::neutral();
    deployment.new_group_media_endpoints = vec![missing_server.clone()];
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::default()
            .with_deployment(deployment)
            .with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = app.runtime();

    let group = crate::client::boxed(|| runtime.create_group("alice", "order-audit", &[], None))
        .await
        .unwrap()
        .operation
        .unwrap();

    let source_dir = tempfile::tempdir().unwrap();
    let secret_file = source_dir.path().join("order-test.bin");
    let plaintext = b"locator-order-independence-4093";
    std::fs::write(&secret_file, plaintext).unwrap();
    let uploaded = crate::client::boxed(|| {
        runtime.upload_media_files(
            "alice",
            &group,
            crate::MediaFileUploadRequest {
                attachments: vec![crate::MediaFileUploadAttachmentRequest {
                    source_path: secret_file.to_string_lossy().into_owned(),
                    expected_size: Some(plaintext.len() as u64),
                    file_name: "order-test.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: Some(missing_server.clone()),
                message_tags: Vec::new(),
            },
            Arc::new(crate::MediaFileTransferControl::default()),
        )
    })
    .await
    .unwrap();
    let base_ref = uploaded.attachments[0].reference.clone();
    let sent_msg_id = uploaded.sent.as_ref().unwrap().message_ids[0].clone();
    let hash = &base_ref.ciphertext_sha256;
    let wrong_hash = "00".repeat(32);

    let retry_loc = crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{retry_server}/{hash}.bin"),
    };
    let missing_loc = crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{missing_server}/{hash}.bin"),
    };
    let refusal_loc = crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{missing_server}/{wrong_hash}.bin"),
    };

    // 1. [503, 404] and [404, 503]: identical retryable_failure attributed to retry_server.
    // 2. [404, hash_mismatch] and [hash_mismatch, 404]: identical terminal_failure attributed
    //    to missing_server (never turned into `blocked` by the unrelated locator refusal).
    for locators in [
        vec![retry_loc.clone(), missing_loc.clone()],
        vec![missing_loc.clone(), retry_loc],
        vec![missing_loc.clone(), refusal_loc.clone()],
        vec![refusal_loc, missing_loc],
    ] {
        let mut r = base_ref.clone();
        r.locators = locators;
        let _ =
            crate::client::boxed(|| runtime.download_media("alice", &group, Some(&sent_msg_id), r))
                .await
                .unwrap_err();
    }

    runtime.shutdown_and_close().await.unwrap();
    retry_task.abort();
    missing_task.abort();

    let audit_files = app.audit_log_files().unwrap();
    assert_eq!(audit_files.len(), 1);
    let (_raw, rows) = read_attachment_v5_rows(std::path::Path::new(&audit_files[0].path));
    let dl: Vec<_> = rows
        .iter()
        .filter(|r| r["event"]["type"] == "attachment_download_outcome")
        .collect();
    assert_eq!(dl.len(), 4, "download rows: {dl:#?}");

    let expected_retry_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &crate::media::audit::normalized_blossom_endpoint_url(&retry_server).unwrap(),
    )
    .unwrap();
    let expected_missing_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &crate::media::audit::normalized_blossom_endpoint_url(&missing_server).unwrap(),
    )
    .unwrap();

    for idx in [0, 1] {
        assert_eq!(dl[idx]["event"]["outcome"], "retryable_failure");
        assert_eq!(dl[idx]["event"]["failure_category"], "server_error");
        assert_eq!(dl[idx]["event"]["http_status_class"], "5xx");
        assert_eq!(
            dl[idx]["event"]["endpoint_ref"],
            expected_retry_ref.as_str()
        );
    }
    for idx in [2, 3] {
        assert_eq!(dl[idx]["event"]["outcome"], "terminal_failure");
        assert_eq!(dl[idx]["event"]["failure_category"], "client_rejected");
        assert_eq!(dl[idx]["event"]["http_status_class"], "4xx");
        assert_eq!(
            dl[idx]["event"]["endpoint_ref"],
            expected_missing_ref.as_str()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_download_classifies_truncated_body_per_candidate_before_combining() {
    let plaintext = vec![0x5au8; 4096];
    let (base_ref, encrypted) = crate::media::tests::attachment_worker_fixture(&plaintext);
    let truncated_body = encrypted[..encrypted.len() / 2].to_vec();
    let declared_len = encrypted.len();

    let (missing_server, missing_task) = spawn_scripted_blossom_server(|_headers, _body| {
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
    })
    .await;
    let (server_err_server, err_task) = spawn_scripted_blossom_server(|_headers, _body| {
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec()
    })
    .await;
    let trunc_bytes = truncated_body.clone();
    let (truncated_server, trunc_task) = spawn_scripted_blossom_server(move |_headers, _body| {
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {declared_len}\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        resp.extend_from_slice(&trunc_bytes);
        resp
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::default().with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let recorder = marmot_forensics::SharedRecorder::new(app.build_audit_recorder("alice", true));
    let storage = app.account_storage("alice").unwrap();
    let media = app.account_media_store("alice", &storage).unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let mut seed_ref = base_ref.clone();
    seed_ref.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{missing_server}/{}.bin", base_ref.ciphertext_sha256),
    }];
    seed(&storage, &seed_ref, false);
    admit_demands(&app_storage, now, true).unwrap();
    let asset = first_due(&storage, now);
    let job = app_storage
        .claim_attachment_acquisition(&asset, now, now + 120)
        .unwrap()
        .unwrap();
    let ciphertext_digest: [u8; 32] = hex::decode(&base_ref.ciphertext_sha256)
        .unwrap()
        .try_into()
        .unwrap();
    let policy = super::super::super::attachment_controls::default_policy(&app.inner.config);
    let tasks = super::super::WorkerTaskScope::new();
    let resume = Arc::new(crate::media::attachment_resume::AttachmentResume {
        explicit_permission: Default::default(),
        storage: storage.clone(),
        job,
        ciphertext_digest,
        media,
        directory: app.account_dir("alice"),
        policy,
        automatic: false,
        permission: None,
        finishing: Default::default(),
        updates: None,
        tasks: tasks.clone(),
    });
    let transport = crate::media::BlossomHttpTransport::new(true);
    let allowed = ["blossom-v1".to_owned()];
    let hash = &base_ref.ciphertext_sha256;
    let missing_loc = crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{missing_server}/{hash}.bin"),
    };
    let err_loc = crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{server_err_server}/{hash}.bin"),
    };
    let trunc_loc = crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{truncated_server}/{hash}.bin"),
    };
    let expected_trunc_endpoint =
        crate::media::audit::normalized_blossom_endpoint_url(&truncated_server);

    // 1. Earlier 404 followed by 200 truncated (and reversed): must pair
    //    truncated_server's 2xx with `InvalidResponse`, never the 404's `ClientRejected`.
    for locators in [
        vec![missing_loc.clone(), trunc_loc.clone()],
        vec![trunc_loc.clone(), missing_loc],
    ] {
        let mut r = base_ref.clone();
        r.locators = locators;
        let obs = crate::media::audit::new_download_observation(&recorder).unwrap();
        let failure = crate::media::file_transfer::download_file_with_observation(
            r,
            crate::media::MediaKey::EpochSecret(&[7; 32]),
            &[],
            &[],
            true,
            &allowed,
            &transport,
            crate::media::file_transfer::media_staging_directory(&app, "alice"),
            crate::MAX_FILE_MEDIA_CIPHERTEXT_BYTES,
            Arc::new(crate::MediaFileTransferControl::default()),
            resume.clone(),
            Some(&obs),
        )
        .await
        .err()
        .expect("truncated file download must fail");
        assert!(matches!(failure, AttachmentDownloadFailure::Retry(_)));
        let snap = crate::media::audit::snapshot_download_observation(Some(&obs));
        assert_eq!(snap.endpoint_url, expected_trunc_endpoint);
        assert_eq!(snap.http_status, Some(200));
        assert_eq!(
            snap.effective_failure_category(),
            Some(marmot_forensics::AttachmentFailureCategory::InvalidResponse)
        );
        assert_eq!(
            crate::media::audit::classify_download_failure(
                &failure,
                snap.effective_failure_category()
            ),
            marmot_forensics::AttachmentFailureCategory::InvalidResponse
        );
    }

    // 2. Earlier 503 followed by 200 truncated (two distinct retryable causes):
    //    must omit ambiguous endpoint and 2xx status rather than pairing
    //    truncated_server + 2xx with ServerError.
    let mut mixed_ref = base_ref;
    mixed_ref.locators = vec![err_loc, trunc_loc];
    let mixed_obs = crate::media::audit::new_download_observation(&recorder).unwrap();
    let mixed_failure = crate::media::file_transfer::download_file_with_observation(
        mixed_ref,
        crate::media::MediaKey::EpochSecret(&[7; 32]),
        &[],
        &[],
        true,
        &allowed,
        &transport,
        crate::media::file_transfer::media_staging_directory(&app, "alice"),
        crate::MAX_FILE_MEDIA_CIPHERTEXT_BYTES,
        Arc::new(crate::MediaFileTransferControl::default()),
        resume,
        Some(&mixed_obs),
    )
    .await
    .err()
    .expect("mixed 503 + truncated download must fail");
    assert!(matches!(mixed_failure, AttachmentDownloadFailure::Retry(_)));
    let mixed_snap = crate::media::audit::snapshot_download_observation(Some(&mixed_obs));
    assert_eq!(mixed_snap.endpoint_url, None);
    assert_eq!(mixed_snap.http_status, None);
    assert_eq!(
        mixed_snap.effective_failure_category(),
        Some(marmot_forensics::AttachmentFailureCategory::Other)
    );

    tasks.end().await;
    missing_task.abort();
    err_task.abort();
    trunc_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_keeps_audit_recorder_open_through_already_started_storage_publication() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::default().with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let runtime = app.runtime();
    let mut client = app.client("alice").await.unwrap();
    let recorder = app.build_audit_recorder("alice", true);
    let audit_path = recorder.audit_log_path().expect("v5 audit path");
    client.audit.swap(recorder);

    let storage = app.account_storage("alice").unwrap();
    let media = app.account_media_store("alice", &storage).unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let plaintext = b"durable-publication-during-shutdown-4093".to_vec();
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(&plaintext);
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:9/{}.bin", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    admit_demands(&app_storage, now, true).unwrap();
    let asset = first_due(&storage, now);
    let job = app_storage
        .claim_attachment_acquisition(&asset, now, now + 120)
        .unwrap()
        .unwrap();

    let media_http_tasks = super::super::WorkerTaskScope::new();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let pub_storage = storage.clone();
    let pub_media = media.clone();
    let pub_fallback = super::super::super::attachment_controls::default_policy(&app.inner.config);
    let pub_dir = app.account_dir("alice");
    let pub_audit = client.audit.clone();
    let pub_job = job.clone();
    let pub_body = crate::client::AcquiredMediaBody::Memory(crate::MediaDownloadResult {
        plaintext: plaintext.clone(),
        file_name: reference.file_name.clone(),
        media_type: reference.media_type.clone(),
        size_bytes: plaintext.len() as u64,
    });
    let pub_obs = crate::media::audit::new_download_observation(&pub_audit).unwrap();
    crate::media::audit::record_download_endpoint(Some(&pub_obs), "https://blossom.shutdown.test");
    crate::media::audit::record_download_http_status(Some(&pub_obs), 200);

    media_http_tasks.spawn_blocking(move || {
        started_tx.send(()).unwrap();
        let _ = release_rx.recv();
        complete_acquired_stored_with_audit(
            &pub_storage,
            &pub_media,
            &pub_fallback,
            &pub_dir,
            &pub_job,
            Ok(pub_body),
            &|| false,
            Some(AttachmentSettlementAudit {
                sink: pub_audit.clone().into(),
                started_at: Instant::now(),
                observation: Some(&pub_obs),
            }),
        )
        .unwrap();
    });
    started_rx.recv().unwrap();

    let account_id_hex = app.account_home().account("alice").unwrap().account_id_hex;
    let (events, _) = super::super::RuntimeEventSender::channel(4);
    let mut push_trigger_runs = super::super::push_triggers::PushTriggerRuns::default();
    let mut welcome_runs = super::super::welcome_runs::WelcomeRuns::default();
    let mut fanout_tail_runs = super::super::fanout_tails::FanoutTailRuns::default();
    let mut recovery_runner = None;
    {
        let mut stop = std::pin::pin!(super::super::stop_worker(
            super::super::WorkerStop::Shutdown {
                deadline: None,
                shared: &runtime.shared,
            },
            &mut client,
            super::super::WorkerEvents::new(&events, &account_id_hex, "alice"),
            &mut push_trigger_runs,
            &mut welcome_runs,
            &mut fanout_tail_runs,
            &mut recovery_runner,
            &media_http_tasks,
        ));
        assert!(
            futures::poll!(stop.as_mut()).is_pending(),
            "stop_worker must wait for in-flight storage settlement before closing the recorder"
        );
        release_tx.send(()).unwrap();
        stop.await;
    }
    // Durable publication succeeded.
    assert_eq!(
        app_storage
            .attachment_acquisition_status(&job.reference)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentAcquisitionState::Ready
    );
    runtime.shutdown_and_close().await.unwrap();

    // The `completed` attachment_download_outcome row MUST appear before
    // `recording_session_stopped`.
    let raw = std::fs::read_to_string(&audit_path).unwrap();
    let mut completed_idx = None;
    let mut stopped_idx = None;
    for (idx, line) in raw.lines().enumerate() {
        marmot_forensics::v5::Record::from_json(line.as_bytes()).unwrap();
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        match value["event"]["type"].as_str() {
            Some("attachment_download_outcome") if value["event"]["outcome"] == "completed" => {
                completed_idx = Some(idx);
            }
            Some("recording_session_stopped") => stopped_idx = Some(idx),
            _ => {}
        }
    }
    let completed_idx = completed_idx.expect("durable settlement must emit completed audit row");
    let stopped_idx = stopped_idx.expect("clean shutdown must emit recording_session_stopped");
    assert!(
        completed_idx < stopped_idx,
        "completed row ({completed_idx}) must precede recording_session_stopped ({stopped_idx})"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_permission_change_audits_committed_park_and_inflight_revocation_as_policy_blocked() {
    use crate::{AutomaticFetchPolicy, RuntimeNetworkClass};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Slow server that holds the GET open until the test releases it so we can
    // exercise a real network-class permission revocation while the transfer is in flight.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_server = format!("http://{}", listener.local_addr().unwrap());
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
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
            let _ = &mut release_rx;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            allow_loopback_blob_endpoints: true,
            attachment_acquisition_mode: crate::AttachmentAcquisitionMode::NativeAutomatic,
            deployment: crate::MarmotDeployment {
                new_group_media_endpoints: vec![hold_server.clone()],
                ..crate::MarmotDeployment::neutral()
            },
            ..MarmotAppConfig::default()
        },
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let runtime = app.runtime();
    let mut client = app.client("alice").await.unwrap();
    let recorder = app.build_audit_recorder("alice", true);
    let audit_path = recorder.audit_log_path().expect("v5 audit path");
    client.audit.swap(recorder);

    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"permission-change-audit-4093");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{hold_server}/{}.bin", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    let mut group_proj = projection(&reference);
    group_proj.encrypted_media.default_blob_endpoints = vec![crate::AppBlobEndpoint {
        locator_kind: "blossom-v1".into(),
        base_url: hold_server.clone(),
    }];
    client.state.groups.push(group_proj);
    cache_epoch_secret(&storage);

    // Configure Wi-Fi-only automatic downloads on a Metered network before
    // admitting the queued transfer candidate so `run_transfer_pass` itself
    // evaluates the policy and commits `park_attachment_permission`.
    runtime
        .set_automatic_fetch_policy(
            "alice",
            AutomaticFetchPolicy {
                files: storage_sqlite::AutoFetchNetworkRule::UnmeteredOnly,
                host_policy: storage_sqlite::AutoFetchHostPolicy::AllowSenderLocators,
                ..AutomaticFetchPolicy::default()
            },
        )
        .await
        .unwrap();
    let gen1 = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen1, RuntimeNetworkClass::Metered)
            .await
            .unwrap()
    );
    admit_demands(&app_storage, now, true).unwrap();
    let asset = first_due(&storage, now);

    // Part A: `run_transfer_pass` under Metered + UnmeteredOnly commits
    // `park_attachment_permission` and emits `blocked` + `policy_blocked`.
    let (http, mut completions) = context_with_audit_sink(
        crate::media::audit::MediaAuditSink::standalone(client.audit.clone()),
    );
    let mut admission = Admission {
        permit: Some(
            runtime
                .shared
                .attachment_transfer
                .clone()
                .try_acquire_owned()
                .unwrap(),
        ),
        ..Admission::default()
    };
    run_transfer_pass(
        TransferPass::Scheduled(&client),
        &runtime.shared,
        &http,
        &mut admission,
    )
    .unwrap();
    assert_eq!(
        app_storage
            .attachment_acquisition_status(&asset)
            .unwrap()
            .unwrap()
            .state,
        storage_sqlite::AttachmentAcquisitionState::Parked
    );

    // Part B: Restore Unmetered so transfer starts against hold_server, then
    // switch to Metered while HTTP is in flight -> settles as PermissionPaused
    // and emits `blocked` + `policy_blocked` (never `other` or `cancelled`).
    let gen3 = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen3, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    let mut admission2 = Admission {
        permit: Some(
            runtime
                .shared
                .attachment_transfer
                .clone()
                .try_acquire_owned()
                .unwrap(),
        ),
        ..Admission::default()
    };
    run_transfer_pass(
        TransferPass::Scheduled(&client),
        &runtime.shared,
        &http,
        &mut admission2,
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), hit_rx.recv())
        .await
        .expect("in-flight download reached hold_server")
        .unwrap();

    let gen4 = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen4, RuntimeNetworkClass::Metered)
            .await
            .unwrap()
    );
    let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
        .await
        .expect("in-flight permission revocation interrupts download")
        .unwrap();
    let MediaHttpCompletion::Attachment {
        job,
        result,
        started_at,
        audit_observation,
        ..
    } = done.completion
    else {
        panic!("expected attachment completion");
    };
    complete_acquired_with_audit(
        &client,
        &job,
        result,
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at,
            observation: audit_observation.as_ref(),
        }),
    )
    .unwrap();
    let paused_status = app_storage
        .attachment_acquisition_status(&job.reference)
        .unwrap()
        .unwrap();
    assert_eq!(
        paused_status.state,
        storage_sqlite::AttachmentAcquisitionState::Parked
    );
    assert_eq!(
        paused_status.attempts, 1,
        "ordinary in-flight permission revocation preserves SQLite attempts for backoff while refunding acquisition_attempts"
    );

    // Part C: Restore Unmetered, readmit the paused row, and claim it again
    // once its pause cooldown elapses -> claimed_attempt advances from the
    // retained SQLite `attempts` counter (2), so `retry_count == 1`.
    let gen5 = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen5, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    assert_eq!(
        app_storage
            .resume_permitted_attachments(crate::unix_now_seconds(), [true; 4])
            .unwrap(),
        1
    );
    let readmitted = app_storage
        .attachment_acquisition_status(&asset)
        .unwrap()
        .unwrap();
    assert_eq!(
        readmitted.state,
        storage_sqlite::AttachmentAcquisitionState::Queued
    );
    assert_eq!(readmitted.attempts, 1);
    let resumed_due = readmitted.due.expect("readmitted row carries due time");
    let resumed_job = app_storage
        .claim_attachment_acquisition(&asset, resumed_due, resumed_due + 120)
        .unwrap()
        .expect("readmitted row claims cleanly after pause cooldown");
    assert_eq!(
        resumed_job.claimed_attempt, 2,
        "resumed claim after ordinary permission pause reflects SQLite's retained attempts counter"
    );
    complete_acquired_with_audit(
        &client,
        &resumed_job,
        Err(AttachmentDownloadFailure::Retry(AppError::BlobStore(
            "download returned HTTP 503".into(),
        ))),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: None,
        }),
    )
    .unwrap();

    let _ = release_tx.send(true);
    server_task.abort();
    runtime.shutdown_and_close().await.unwrap();

    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert_eq!(
        rows.len(),
        3,
        "expected pre-claim park + in-flight revocation + resumed claim rows: {rows:#?}"
    );
    for (idx, row) in rows[..2].iter().enumerate() {
        assert_eq!(row["event"]["outcome"], "blocked", "row {idx}: {row}");
        assert_eq!(
            row["event"]["failure_category"], "policy_blocked",
            "row {idx}: {row}"
        );
        assert_eq!(row["event"]["retry_count"], 0, "row {idx}: {row}");
    }
    assert_eq!(rows[2]["event"]["outcome"], "retryable_failure");
    assert_eq!(rows[2]["event"]["failure_category"], "server_error");
    assert_eq!(
        rows[2]["event"]["retry_count"], 1,
        "resumed claim reports claimed_attempt - 1 (prior persisted SQLite attempts): {}",
        rows[2]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_capacity_read_audits_local_io_distinct_from_measured_storage_full() {
    use crate::{AutomaticFetchPolicy, RuntimeNetworkClass};

    struct ClearFreeSpaceGuard(std::path::PathBuf);
    impl Drop for ClearFreeSpaceGuard {
        fn drop(&mut self) {
            crate::media::attachment_resume::test_free_space::clear(&self.0);
        }
    }

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            allow_loopback_blob_endpoints: true,
            attachment_acquisition_mode: crate::AttachmentAcquisitionMode::NativeAutomatic,
            ..MarmotAppConfig::default()
        },
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let runtime = app.runtime();
    let mut client = app.client("alice").await.unwrap();
    let recorder = app.build_audit_recorder("alice", true);
    let audit_path = recorder.audit_log_path().expect("v5 audit path");
    client.audit.swap(recorder);

    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"capacity-read-vs-exhaustion-4093");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:9/{}.bin", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    client.state.groups.push(projection(&reference));
    cache_epoch_secret(&storage);
    let gen1 = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen1, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    runtime
        .set_automatic_fetch_policy(
            "alice",
            AutomaticFetchPolicy {
                files: storage_sqlite::AutoFetchNetworkRule::Always,
                host_policy: storage_sqlite::AutoFetchHostPolicy::AllowSenderLocators,
                ..AutomaticFetchPolicy::default()
            },
        )
        .await
        .unwrap();
    admit_demands(&app_storage, now, true).unwrap();
    let asset = first_due(&storage, now);

    let account_dir = app.account_dir("alice");
    let _clear_guard = ClearFreeSpaceGuard(account_dir.clone());
    let (http, _completions) = context_with_audit_sink(
        crate::media::audit::MediaAuditSink::standalone(client.audit.clone()),
    );

    // 1. Failed capacity probe -> blocked + `local_io` (NOT `storage_full`).
    crate::media::attachment_resume::test_free_space::set_unavailable(&account_dir);
    let mut admission1 = Admission {
        permit: Some(
            runtime
                .shared
                .attachment_transfer
                .clone()
                .try_acquire_owned()
                .unwrap(),
        ),
        ..Admission::default()
    };
    run_transfer_pass(
        TransferPass::Scheduled(&client),
        &runtime.shared,
        &http,
        &mut admission1,
    )
    .unwrap();

    // 2. Re-queue (due immediately at `now`) and pin measured 0 free bytes ->
    //    blocked + `storage_full`.
    assert!(
        app_storage
            .retry_attachment_acquisition(&asset, now)
            .unwrap()
    );
    crate::media::attachment_resume::test_free_space::set(&account_dir, 0);
    let mut admission2 = Admission {
        permit: Some(
            runtime
                .shared
                .attachment_transfer
                .clone()
                .try_acquire_owned()
                .unwrap(),
        ),
        ..Admission::default()
    };
    run_transfer_pass(
        TransferPass::Scheduled(&client),
        &runtime.shared,
        &http,
        &mut admission2,
    )
    .unwrap();

    runtime.shutdown_and_close().await.unwrap();

    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert_eq!(
        rows.len(),
        2,
        "expected unknown-capacity + storage-full rows: {rows:#?}"
    );
    assert_eq!(rows[0]["event"]["outcome"], "blocked");
    assert_eq!(rows[0]["event"]["failure_category"], "local_io");
    assert_eq!(rows[1]["event"]["outcome"], "blocked");
    assert_eq!(rows[1]["event"]["failure_category"], "storage_full");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retry_count_counts_prior_charged_attempts_across_refunded_park_and_retry() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::default().with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let client = app.client("alice").await.unwrap();
    let recorder = app.build_audit_recorder("alice", true);
    let audit_path = recorder.audit_log_path().expect("v5 audit path");
    client.audit.swap(recorder);

    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"retry-count-refunded-park-4093");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:9/{}.bin", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    admit_demands(&app_storage, now, true).unwrap();
    let asset = first_due(&storage, now);

    // Attempt 1: charged retryable failure -> retry_count = 0, stored attempts = 1.
    let job1 = app_storage
        .claim_attachment_acquisition(&asset, now, now + 60)
        .unwrap()
        .unwrap();
    assert_eq!(job1.claimed_attempt, 1);
    complete_acquired_with_audit(
        &client,
        &job1,
        Err(AttachmentDownloadFailure::Retry(AppError::BlobStore(
            "download returned HTTP 503".into(),
        ))),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: None,
        }),
    )
    .unwrap();
    let after1 = app_storage
        .attachment_acquisition_status(&asset)
        .unwrap()
        .unwrap();
    assert_eq!(after1.attempts, 1);

    // Attempt 2: refunded StorageBlocked park -> retry_count = 1, stored attempts refunded to 1.
    let t2 = after1.due.unwrap();
    let job2 = app_storage
        .claim_attachment_acquisition(&asset, t2, t2 + 60)
        .unwrap()
        .unwrap();
    assert_eq!(job2.claimed_attempt, 2);
    complete_acquired_with_audit(
        &client,
        &job2,
        Err(AttachmentDownloadFailure::StorageBlocked { headroom: 4096 }),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: None,
        }),
    )
    .unwrap();
    assert_eq!(
        app_storage
            .attachment_acquisition_status(&asset)
            .unwrap()
            .unwrap()
            .attempts,
        1,
        "refunded park restores stored charged attempts to 1"
    );

    // Readmit the refunded storage-blocked row (preserving charged attempts = 1):
    // claimed_attempt is again 2 -> retry_count = 1 (prior charged attempts),
    // then charged failure increments attempts to 2.
    let t3 = t2 + 10;
    let policy = super::super::super::attachment_controls::default_policy(&app.inner.config);
    let ample_free = policy.disk_reserve + 4 * policy.transfer_limit;
    assert_eq!(
        app_storage
            .readmit_storage_blocked_attachments(
                t3,
                policy.disk_reserve,
                ample_free,
                true,
                readmit_admission(&policy, ample_free),
                |recorded| admission_need(policy.transfer_limit, recorded),
            )
            .unwrap(),
        1
    );
    let job3 = app_storage
        .claim_attachment_acquisition(&asset, t3, t3 + 60)
        .unwrap()
        .unwrap();
    assert_eq!(job3.claimed_attempt, 2);
    complete_acquired_with_audit(
        &client,
        &job3,
        Err(AttachmentDownloadFailure::Retry(AppError::BlobStore(
            "download returned HTTP 503".into(),
        ))),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: None,
        }),
    )
    .unwrap();
    let after3 = app_storage
        .attachment_acquisition_status(&asset)
        .unwrap()
        .unwrap();
    assert_eq!(after3.attempts, 2);

    // Next retry after the charged failure: claimed_attempt = 3 -> retry_count = 2.
    let t4 = after3.due.unwrap();
    let job4 = app_storage
        .claim_attachment_acquisition(&asset, t4, t4 + 60)
        .unwrap()
        .unwrap();
    assert_eq!(job4.claimed_attempt, 3);
    complete_acquired_with_audit(
        &client,
        &job4,
        Ok(crate::client::AcquiredMediaBody::Retained),
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at: Instant::now(),
            observation: None,
        }),
    )
    .unwrap();

    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert_eq!(rows.len(), 4, "expected 4 download audit rows: {rows:#?}");
    assert_eq!(rows[0]["event"]["outcome"], "retryable_failure");
    assert_eq!(rows[0]["event"]["retry_count"], 0);
    assert_eq!(rows[1]["event"]["outcome"], "blocked");
    assert_eq!(rows[1]["event"]["failure_category"], "storage_full");
    assert_eq!(rows[1]["event"]["retry_count"], 1);
    assert_eq!(rows[2]["event"]["outcome"], "retryable_failure");
    assert_eq!(rows[2]["event"]["retry_count"], 1);
    assert_eq!(rows[3]["event"]["outcome"], "completed");
    assert_eq!(rows[3]["event"]["retry_count"], 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_swap_closes_old_audit_recorder_and_blocks_post_opt_out_writes() {
    use marmot_forensics::ForensicRecorder as _;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::default().with_allow_loopback_blob_endpoints(true),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let client1 = app.client("alice").await.unwrap();
    let audit_path = client1
        .audit
        .audit_log_path()
        .expect("initial client opens v5 audit log");
    assert!(client1.audit.is_enabled());

    // Simulate an off-worker media task on `media_http.tasks` that outlives
    // `client1` across reconnect and holds a clone of the old `SharedRecorder`.
    let media_http_tasks = super::super::WorkerTaskScope::new();
    let old_audit = client1.audit.clone();
    let old_attachment_audit =
        crate::media::audit::AttachmentAuditRecorder::new(old_audit.clone(), "aa".repeat(16))
            .expect("v5 recorder enables attachment audit");
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let task_attachment_audit = old_attachment_audit.clone();
    media_http_tasks.spawn(async move {
        let _ = started_tx.send(());
        let _ = release_rx.await;
        task_attachment_audit.record_upload(crate::media::audit::UploadAuditOutcome {
            endpoint_url: Some("https://stale-mirror.example"),
            stage: marmot_forensics::AttachmentUploadStage::Verify,
            outcome: marmot_forensics::AttachmentUploadStatus::Succeeded,
            failure_category: None,
            http_status: Some(200),
            payload_bytes: Some(1024),
            duration_ms: 5,
        });
        task_attachment_audit.record_download(
            Some("https://stale-download.example".into()),
            marmot_forensics::AttachmentDownloadStatus::Completed,
            None,
            Some(200),
            0,
            5,
        );
    });
    started_rx.await.unwrap();

    // Reconnect teardown closes and silences `client1.audit` before dropping
    // `client1`, while `media_http_tasks` (and `old_audit`) still live.
    assert!(client1.close_audit_recording());
    assert!(
        !old_audit.is_enabled(),
        "reconnect swap must immediately disable surviving clones"
    );
    assert_eq!(
        old_audit.audit_log_path(),
        None,
        "reconnect swap must close the old file handle before the replacement client opens"
    );
    assert!(
        app.audit_recorder_slot("alice")
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_none(),
        "reconnect swap must clear the stale recorder registration"
    );
    drop(client1);

    // Reopen the replacement client on the same audit log: only one live writer
    // exists, and the surviving old clone cannot write concurrently to it.
    let mut client2 = app.client("alice").await.unwrap();
    assert!(client2.audit.is_enabled());
    assert_eq!(
        client2.audit.audit_log_path().as_deref(),
        Some(audit_path.as_path())
    );
    assert_eq!(old_audit.audit_log_path(), None);

    let raw_while_reopened = std::fs::read_to_string(&audit_path).unwrap();
    old_attachment_audit.record_upload(crate::media::audit::UploadAuditOutcome {
        endpoint_url: Some("https://dual-writer.example"),
        stage: marmot_forensics::AttachmentUploadStage::Verify,
        outcome: marmot_forensics::AttachmentUploadStatus::Succeeded,
        failure_category: None,
        http_status: Some(200),
        payload_bytes: Some(512),
        duration_ms: 1,
    });
    assert_eq!(
        std::fs::read_to_string(&audit_path).unwrap(),
        raw_while_reopened,
        "stale pre-reconnect handle must never write concurrently alongside reopened client"
    );

    // User disables audit logging on the replacement client, then the old media
    // task finishes and attempts to record both upload and download rows.
    client2.set_audit_recording(false);
    assert!(!client2.audit.is_enabled());
    assert_eq!(client2.audit.audit_log_path(), None);
    let raw_after_opt_out = std::fs::read_to_string(&audit_path).unwrap();

    release_tx.send(()).unwrap();
    media_http_tasks.end().await;

    assert_eq!(
        std::fs::read_to_string(&audit_path).unwrap(),
        raw_after_opt_out,
        "surviving pre-reconnect media task must write ZERO rows after opt-out"
    );
    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert!(
        rows.is_empty(),
        "stale handle must not emit any attachment audit rows: {rows:#?}"
    );
    drop(client2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_copy_commit_across_reconnect_emits_exactly_one_completed_audit_row() {
    use marmot_forensics::ForensicRecorder as _;

    let dir = tempfile::tempdir().unwrap();
    let app = attachment_app(dir.path(), MarmotAppConfig::default());
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let mut client1 = app.client("alice").await.unwrap();
    let audit_path = client1
        .audit
        .audit_log_path()
        .expect("initial client opens v5 audit log");
    let storage = app.account_storage("alice").unwrap();
    let now = crate::unix_now_seconds();
    allow_file_fetches(&storage, now);
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"retained worker bytes");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    client1.state.groups.push(projection(&reference));
    retain_twin(&client1, &storage, &reference);
    admit_demands(&storage.app_storage(), now, false).unwrap();

    let shared = RuntimeSharedServices::default();
    let (http, mut completions) = context_with_audit(&app, client1.audit.clone());
    let (before_attach_gate, mut before_attach_guard) = HousekeepingBlockingGate::new();
    let mut admission = Admission {
        before_attach_gate: Some(before_attach_gate),
        ..Admission::default()
    };
    schedule_through_permit(&client1, &shared, &http, &mut admission).await;
    tokio::time::timeout(Duration::from_secs(10), &mut before_attach_guard.arrived)
        .await
        .expect("retained-copy task must reach before_attach_gate")
        .unwrap();

    // Reconnect swaps out `client1` and switches the worker's media audit sink
    // to its reconnect buffer while the retained-copy blocking task is still in
    // flight and audit logging stays on.
    http.audit
        .begin_reconnect(|| client1.close_audit_recording());
    drop(client1);

    // Release the retained-copy task so it commits while reconnecting.
    before_attach_guard.release();
    let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
        .await
        .expect("retained-copy task completes across reconnect")
        .unwrap();
    assert!(matches!(
        &done.completion,
        MediaHttpCompletion::Attachment {
            result: Ok(crate::client::AcquiredMediaBody::Retained),
            audit_recorded: true,
            ..
        }
    ));
    assert_eq!(
        transfer_status(&storage.app_storage(), GROUP, now).state,
        storage_sqlite::AttachmentTransferState::Ready
    );
    let (_raw, rows_before_reopen) = read_attachment_v5_rows(&audit_path);
    assert!(
        rows_before_reopen.is_empty(),
        "closed pre-reconnect recorder must not write directly: {rows_before_reopen:#?}"
    );

    // Replacement client opens, attaches to the sink (flushing the buffered
    // row once), and settles the completion without duplicating it.
    let mut client2 = app.client("alice").await.unwrap();
    assert!(client2.audit.is_enabled());
    assert_eq!(
        client2.audit.audit_log_path().as_deref(),
        Some(audit_path.as_path())
    );
    http.audit.finish_reconnect(client2.audit.clone());
    complete_and_settle(&mut client2, done, &shared, &http, &mut completions).await;
    http.tasks.end().await;
    assert_eq!(
        transfer_status(&storage.app_storage(), GROUP, now).state,
        storage_sqlite::AttachmentTransferState::Ready
    );
    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert_eq!(
        rows.len(),
        1,
        "retained-copy commit across reconnect must emit exactly one audit row: {rows:#?}"
    );
    assert_eq!(rows[0]["event"]["type"], "attachment_download_outcome");
    assert_eq!(rows[0]["event"]["outcome"], "completed");
    assert_eq!(rows[0]["event"]["retry_count"], 0);
    drop(client2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_copy_commit_before_reconnect_does_not_duplicate_completed_audit_row() {
    use marmot_forensics::ForensicRecorder as _;

    let dir = tempfile::tempdir().unwrap();
    let app = attachment_app(dir.path(), MarmotAppConfig::default());
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let mut client1 = app.client("alice").await.unwrap();
    let audit_path = client1
        .audit
        .audit_log_path()
        .expect("initial client opens v5 audit log");
    let storage = app.account_storage("alice").unwrap();
    let now = crate::unix_now_seconds();
    allow_file_fetches(&storage, now);
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"retained worker bytes");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    client1.state.groups.push(projection(&reference));
    retain_twin(&client1, &storage, &reference);
    admit_demands(&storage.app_storage(), now, false).unwrap();

    let shared = RuntimeSharedServices::default();
    let (http, mut completions) = context_with_audit(&app, client1.audit.clone());
    let mut admission = Admission::default();
    schedule_through_permit(&client1, &shared, &http, &mut admission).await;

    // Task commits while `client1`'s recorder is still open, then reconnect
    // happens before the worker processes the completion.
    let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
        .await
        .expect("retained-copy task finishes before reconnect")
        .unwrap();
    assert!(matches!(
        &done.completion,
        MediaHttpCompletion::Attachment {
            result: Ok(crate::client::AcquiredMediaBody::Retained),
            audit_recorded: true,
            ..
        }
    ));

    http.audit
        .begin_reconnect(|| client1.close_audit_recording());
    drop(client1);
    let mut client2 = app.client("alice").await.unwrap();
    http.audit.finish_reconnect(client2.audit.clone());

    complete_and_settle(&mut client2, done, &shared, &http, &mut completions).await;
    http.tasks.end().await;
    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert_eq!(
        rows.len(),
        1,
        "already-recorded retained-copy commit must not be duplicated after reconnect: {rows:#?}"
    );
    assert_eq!(rows[0]["event"]["type"], "attachment_download_outcome");
    assert_eq!(rows[0]["event"]["outcome"], "completed");
    drop(client2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_copy_commit_across_reconnect_respects_opt_out() {
    use marmot_forensics::ForensicRecorder as _;

    let dir = tempfile::tempdir().unwrap();
    let app = attachment_app(dir.path(), MarmotAppConfig::default());
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let mut client1 = app.client("alice").await.unwrap();
    let audit_path = client1
        .audit
        .audit_log_path()
        .expect("initial client opens v5 audit log");
    let storage = app.account_storage("alice").unwrap();
    let now = crate::unix_now_seconds();
    allow_file_fetches(&storage, now);
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"retained worker bytes");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    client1.state.groups.push(projection(&reference));
    retain_twin(&client1, &storage, &reference);
    admit_demands(&storage.app_storage(), now, false).unwrap();

    let shared = RuntimeSharedServices::default();
    let (http, mut completions) = context_with_audit(&app, client1.audit.clone());
    let (before_attach_gate, mut before_attach_guard) = HousekeepingBlockingGate::new();
    let mut admission = Admission {
        before_attach_gate: Some(before_attach_gate),
        ..Admission::default()
    };
    schedule_through_permit(&client1, &shared, &http, &mut admission).await;
    tokio::time::timeout(Duration::from_secs(10), &mut before_attach_guard.arrived)
        .await
        .expect("retained-copy task must reach before_attach_gate")
        .unwrap();

    // User disables audit logging across reconnect before replacement opens.
    http.audit
        .begin_reconnect(|| client1.close_audit_recording());
    drop(client1);
    before_attach_guard.release();
    let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
        .await
        .expect("retained-copy task completes across reconnect")
        .unwrap();

    app.set_audit_log_settings(crate::AuditLogSettings { enabled: false })
        .unwrap();
    let mut client2 = app.client("alice").await.unwrap();
    assert!(!client2.audit.is_enabled());
    http.audit.finish_reconnect(client2.audit.clone());

    complete_and_settle(&mut client2, done, &shared, &http, &mut completions).await;
    http.tasks.end().await;

    assert_eq!(
        transfer_status(&storage.app_storage(), GROUP, now).state,
        storage_sqlite::AttachmentTransferState::Ready
    );
    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert!(
        rows.is_empty(),
        "buffered retained-copy settlement must emit zero rows when audit logging is disabled: {rows:#?}"
    );
    drop(client2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_copy_commit_while_disabled_does_not_emit_retroactively_after_opt_in() {
    use marmot_forensics::ForensicRecorder as _;

    let dir = tempfile::tempdir().unwrap();
    let app = attachment_app(dir.path(), MarmotAppConfig::default());
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: false })
        .unwrap();

    let mut client = app.client("alice").await.unwrap();
    assert!(!client.audit.is_enabled());
    let storage = app.account_storage("alice").unwrap();
    let now = crate::unix_now_seconds();
    allow_file_fetches(&storage, now);
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"retained worker bytes");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    client.state.groups.push(projection(&reference));
    retain_twin(&client, &storage, &reference);
    admit_demands(&storage.app_storage(), now, false).unwrap();

    let shared = RuntimeSharedServices::default();
    let (http, mut completions) = context_with_audit(&app, client.audit.clone());
    let mut admission = Admission::default();
    schedule_through_permit(&client, &shared, &http, &mut admission).await;

    // Retained-copy commits while audit logging is explicitly disabled.
    let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
        .await
        .expect("retained-copy task finishes while audit logging is disabled")
        .unwrap();
    assert!(matches!(
        &done.completion,
        MediaHttpCompletion::Attachment {
            result: Ok(crate::client::AcquiredMediaBody::Retained),
            audit_recorded: true,
            ..
        }
    ));
    assert_eq!(
        transfer_status(&storage.app_storage(), GROUP, now).state,
        storage_sqlite::AttachmentTransferState::Ready
    );

    // User enables audit logging BEFORE the worker processes the completion.
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    client.set_audit_recording(true);
    http.audit.sync_active(client.audit.clone());
    assert!(
        http.audit.is_accepting_v5(),
        "test must activate http.audit so complete_and_settle exercises audit_recorded suppression"
    );
    let audit_path = client
        .audit
        .audit_log_path()
        .expect("opt-in opens v5 audit log");

    complete_and_settle(&mut client, done, &shared, &http, &mut completions).await;
    http.tasks.end().await;

    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert!(
        rows.is_empty(),
        "activity committed while audit logging was disabled must NEVER be recorded retroactively: {rows:#?}"
    );
    drop(client);
}

#[test]
fn storage_publication_across_reconnect_emits_exactly_one_completed_audit_row() {
    use marmot_forensics::ForensicRecorder as _;

    // Use a single blocking thread so the production storage-publication
    // blocking task spawned by `complete_media_http` waits deterministically
    // until after reconnect closes `client1`'s recorder.
    one_blocking_thread_runtime().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let app = attachment_app(dir.path(), MarmotAppConfig::default());
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();

        let mut client1 = app.client("alice").await.unwrap();
        let audit_path = client1
            .audit
            .audit_log_path()
            .expect("initial client opens v5 audit log");
        let storage = app.account_storage("alice").unwrap();
        let app_storage = storage.app_storage();
        let now = crate::unix_now_seconds();
        let plaintext = b"storage-publication-across-reconnect-4093".to_vec();
        let (mut reference, _) = crate::media::tests::attachment_worker_fixture(&plaintext);
        reference.locators = vec![crate::MediaLocator {
            kind: "blossom-v1".into(),
            value: format!(
                "https://blossom.reconnect.example/{}.bin",
                reference.ciphertext_sha256
            ),
        }];
        seed(&storage, &reference, false);
        admit_demands(&app_storage, now, false).unwrap();
        let asset = first_due(&storage, now);
        let job = app_storage
            .claim_attachment_acquisition(&asset, now, now + 120)
            .unwrap()
            .unwrap();

        let obs = crate::media::audit::new_download_observation(&client1.audit).unwrap();
        crate::media::audit::record_download_endpoint(
            Some(&obs),
            "https://blossom.reconnect.example/blob",
        );
        crate::media::audit::record_download_http_status(Some(&obs), 200);

        let shared = RuntimeSharedServices::default();
        let (http, mut completions) = context_with_audit(&app, client1.audit.clone());
        let permit = http.permits.clone().try_acquire_owned().unwrap();
        let background_permit = shared
            .attachment_transfer
            .clone()
            .try_acquire_owned()
            .unwrap();

        // Hold the blocking thread and drive the real production
        // `complete_media_http` storage-publication spawn path.
        let release_blocking = hold_blocking_thread().await;
        complete_media_http(
            &mut client1,
            MediaHttpDone {
                permit,
                completion: MediaHttpCompletion::Attachment {
                    job: Box::new(job.clone()),
                    result: Ok(crate::client::AcquiredMediaBody::Memory(
                        crate::MediaDownloadResult {
                            plaintext: plaintext.clone(),
                            file_name: reference.file_name.clone(),
                            media_type: reference.media_type.clone(),
                            size_bytes: plaintext.len() as u64,
                        },
                    )),
                    background_permit,
                    started_at: Instant::now(),
                    audit_observation: Some(obs),
                    audit_recorded: false,
                },
                cancellation: None,
            },
            &shared,
            &http,
        )
        .await;

        // Reconnect closes `client1`'s recorder before the queued blocking
        // storage-publication task executes.
        http.audit
            .begin_reconnect(|| client1.close_audit_recording());
        drop(client1);

        // Release the blocking thread so production storage publication commits
        // while the sink is in `Reconnecting`.
        drop(release_blocking);
        let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
            .await
            .expect("storage publication finishes across reconnect")
            .unwrap();
        assert!(matches!(
            &done.completion,
            MediaHttpCompletion::AttachmentRetained { result: Ok(()), .. }
        ));
        assert_eq!(
            app_storage
                .attachment_acquisition_status(&job.reference)
                .unwrap()
                .unwrap()
                .state,
            storage_sqlite::AttachmentAcquisitionState::Ready
        );
        let (_raw, rows_before_reopen) = read_attachment_v5_rows(&audit_path);
        assert!(rows_before_reopen.is_empty());

        let mut client2 = app.client("alice").await.unwrap();
        http.audit.finish_reconnect(client2.audit.clone());
        complete_media_http(&mut client2, done, &shared, &http).await;
        http.tasks.end().await;

        let (_raw, rows) = read_attachment_v5_rows(&audit_path);
        assert_eq!(
            rows.len(),
            1,
            "storage publication across reconnect must emit exactly one audit row: {rows:#?}"
        );
        let expected_endpoint = marmot_forensics::v5::EndpointRef::from_normalized_url(
            "https://blossom.reconnect.example",
        )
        .unwrap();
        assert_eq!(rows[0]["event"]["type"], "attachment_download_outcome");
        assert_eq!(rows[0]["event"]["outcome"], "completed");
        assert_eq!(rows[0]["event"]["http_status_class"], "2xx");
        assert_eq!(rows[0]["event"]["endpoint_ref"], expected_endpoint.as_str());
        drop(client2);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_copy_commit_during_reconnect_shutdown_flushes_on_teardown_and_respects_opt_out() {
    use marmot_forensics::ForensicRecorder as _;

    for opt_out_before_shutdown in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let app = attachment_app(dir.path(), MarmotAppConfig::default());
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();

        let mut client1 = app.client("alice").await.unwrap();
        let audit_path = client1
            .audit
            .audit_log_path()
            .expect("initial client opens v5 audit log");
        let storage = app.account_storage("alice").unwrap();
        let now = crate::unix_now_seconds();
        allow_file_fetches(&storage, now);
        let (mut reference, _) =
            crate::media::tests::attachment_worker_fixture(b"retained worker bytes");
        reference.locators = vec![crate::MediaLocator {
            kind: "blossom-v1".into(),
            value: format!("https://media.example/{}", reference.ciphertext_sha256),
        }];
        seed(&storage, &reference, false);
        client1.state.groups.push(projection(&reference));
        retain_twin(&client1, &storage, &reference);
        admit_demands(&storage.app_storage(), now, false).unwrap();

        let shared = RuntimeSharedServices::default();
        let (http, mut completions) = context_with_audit(&app, client1.audit.clone());
        let (before_attach_gate, mut before_attach_guard) = HousekeepingBlockingGate::new();
        let mut admission = Admission {
            before_attach_gate: Some(before_attach_gate),
            ..Admission::default()
        };
        schedule_through_permit(&client1, &shared, &http, &mut admission).await;
        tokio::time::timeout(Duration::from_secs(10), &mut before_attach_guard.arrived)
            .await
            .expect("retained-copy task must reach before_attach_gate")
            .unwrap();

        // Worker closes `client1` for reconnect and drops it without opening a
        // replacement client.
        http.audit
            .begin_reconnect(|| client1.close_audit_recording());
        drop(client1);

        // Release the blocking task so it commits while reconnecting, then
        // simulate graceful shutdown cancelling `media_http.tasks` and draining
        // `media_http_rx` without ever processing completions on a new client.
        before_attach_guard.release();
        let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
            .await
            .expect("retained-copy task commits before shutdown")
            .unwrap();
        drop(done);
        http.tasks.end().await;
        completions.close();
        while completions.try_recv().is_ok() {}
        assert_eq!(
            transfer_status(&storage.app_storage(), GROUP, now).state,
            storage_sqlite::AttachmentTransferState::Ready
        );
        let (_raw, rows_before_flush) = read_attachment_v5_rows(&audit_path);
        assert!(rows_before_flush.is_empty());

        if opt_out_before_shutdown {
            app.set_audit_log_settings(crate::AuditLogSettings { enabled: false })
                .unwrap();
        }
        let pending = http.audit.take_pending_on_shutdown();
        if opt_out_before_shutdown {
            assert!(
                pending.is_none(),
                "opt-out before reconnect shutdown must discard buffered rows at drain time"
            );
        } else {
            let pending = pending.expect("buffered retained-copy row");
            assert_eq!(pending.records.len(), 1);
            let account_id_hex = hex::encode(app.member_id("alice").unwrap().as_slice());
            super::super::flush_pending_media_audit_on_shutdown(
                &app,
                "alice",
                &account_id_hex,
                pending,
                true,
            );
        }

        let (raw, rows) = read_attachment_v5_rows(&audit_path);
        if opt_out_before_shutdown {
            assert!(
                rows.is_empty(),
                "opt-out before reconnect shutdown must flush zero rows: {rows:#?}"
            );
        } else {
            assert_eq!(
                rows.len(),
                1,
                "graceful shutdown during reconnect must flush committed retained-copy row: {rows:#?}"
            );
            assert_eq!(rows[0]["event"]["type"], "attachment_download_outcome");
            assert_eq!(rows[0]["event"]["outcome"], "completed");
            assert_eq!(rows[0]["event"]["retry_count"], 0);
            let parsed: Vec<serde_json::Value> = raw
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(
                parsed.last().unwrap()["event"]["type"],
                "recording_session_stopped"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_copy_off_then_on_during_reconnect_reopen_and_shutdown_emits_zero_rows() {
    use marmot_forensics::ForensicRecorder as _;

    for shutdown_before_reopen in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let app = attachment_app(dir.path(), MarmotAppConfig::default());
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();

        let mut client1 = app.client("alice").await.unwrap();
        let audit_path = client1
            .audit
            .audit_log_path()
            .expect("initial client opens v5 audit log");
        let storage = app.account_storage("alice").unwrap();
        let now = crate::unix_now_seconds();
        allow_file_fetches(&storage, now);
        let (mut reference, _) =
            crate::media::tests::attachment_worker_fixture(b"retained worker bytes");
        reference.locators = vec![crate::MediaLocator {
            kind: "blossom-v1".into(),
            value: format!("https://media.example/{}", reference.ciphertext_sha256),
        }];
        seed(&storage, &reference, false);
        client1.state.groups.push(projection(&reference));
        retain_twin(&client1, &storage, &reference);
        admit_demands(&storage.app_storage(), now, false).unwrap();

        let shared = RuntimeSharedServices::default();
        let (http, mut completions) = context_with_audit(&app, client1.audit.clone());
        let (before_attach_gate, mut before_attach_guard) = HousekeepingBlockingGate::new();
        let mut admission = Admission {
            before_attach_gate: Some(before_attach_gate),
            ..Admission::default()
        };
        schedule_through_permit(&client1, &shared, &http, &mut admission).await;
        tokio::time::timeout(Duration::from_secs(10), &mut before_attach_guard.arrived)
            .await
            .expect("retained-copy task must reach before_attach_gate")
            .unwrap();

        // Enter reconnect with logging enabled, disable logging during backoff,
        // let the retained-copy commit during opt-out, then re-enable logging
        // before reopening (or shutting down).
        http.audit
            .begin_reconnect(|| client1.close_audit_recording());
        drop(client1);

        app.set_audit_log_settings(crate::AuditLogSettings { enabled: false })
            .unwrap();
        before_attach_guard.release();
        let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
            .await
            .expect("retained-copy task commits during opt-out")
            .unwrap();
        assert_eq!(
            transfer_status(&storage.app_storage(), GROUP, now).state,
            storage_sqlite::AttachmentTransferState::Ready
        );

        // User re-enables logging before replacement open / shutdown.
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();

        if shutdown_before_reopen {
            drop(done);
            http.tasks.end().await;
            completions.close();
            while completions.try_recv().is_ok() {}
            assert!(
                http.audit.take_pending_on_shutdown().is_none(),
                "off-then-on toggle during reconnect must discard rows on shutdown"
            );
        } else {
            let mut client2 = app.client("alice").await.unwrap();
            assert!(client2.audit.is_enabled());
            http.audit.finish_reconnect(client2.audit.clone());
            complete_and_settle(&mut client2, done, &shared, &http, &mut completions).await;
            http.tasks.end().await;
            drop(client2);
        }

        let (_raw, rows) = read_attachment_v5_rows(&audit_path);
        assert!(
            rows.is_empty(),
            "off-then-on toggle during reconnect (shutdown={shutdown_before_reopen}) must emit zero rows: {rows:#?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_media_publication_audits_cancelled_not_staging() {
    use marmot_forensics::ForensicRecorder as _;

    let dir = tempfile::tempdir().unwrap();
    let app = attachment_app(dir.path(), MarmotAppConfig::default());
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let client = app.client("alice").await.unwrap();
    let audit_path = client
        .audit
        .audit_log_path()
        .expect("v5 audit log should open");
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let plaintext = b"cancelled-publication-audit-payload-4093";
    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(plaintext);
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    admit_demands(&app_storage, now, false).unwrap();
    let asset = first_due(&storage, now);
    let job = app_storage
        .claim_attachment_acquisition(&asset, now, now + LEASE_SECONDS)
        .unwrap()
        .expect("claimed attachment job");

    let media = app.account_media_store("alice", &storage).unwrap();
    let fallback = crate::runtime::attachment_controls::default_policy(&app.inner.config);
    let account_dir = app.account_dir("alice");
    let obs = crate::media::audit::new_download_observation(&client.audit).unwrap();
    let sink = crate::media::audit::MediaAuditSink::live(
        client.audit.clone(),
        app.audit_consent_tracker(),
    );
    complete_acquired_stored_with_audit(
        &storage,
        &media,
        &fallback,
        &account_dir,
        &job,
        Ok(crate::client::AcquiredMediaBody::Memory(
            crate::MediaDownloadResult {
                plaintext: plaintext.to_vec(),
                file_name: reference.file_name.clone(),
                media_type: reference.media_type.clone(),
                size_bytes: plaintext.len() as u64,
            },
        )),
        &|| true,
        Some(AttachmentSettlementAudit {
            sink,
            observation: Some(&obs),
            started_at: Instant::now(),
        }),
    )
    .unwrap();
    drop(client);

    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert_eq!(rows.len(), 1, "expected 1 download audit row: {rows:#?}");
    assert_eq!(rows[0]["event"]["type"], "attachment_download_outcome");
    assert_eq!(rows[0]["event"]["outcome"], "retryable_failure");
    assert_eq!(rows[0]["event"]["failure_category"], "cancelled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permission_blocked_demand_parked_at_admission_emits_policy_blocked_audit() {
    use crate::{AutomaticFetchPolicy, RuntimeNetworkClass};
    use marmot_forensics::ForensicRecorder as _;
    use storage_sqlite::AutoFetchNetworkRule;

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            attachment_acquisition_mode: crate::AttachmentAcquisitionMode::NativeAutomatic,
            ..MarmotAppConfig::default()
        },
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let runtime = app.runtime();
    let client = app.client("alice").await.unwrap();
    let audit_path = client
        .audit
        .audit_log_path()
        .expect("v5 audit log should open");
    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"admission-park-audit-4093");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("https://media.example/{}", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);

    let policy = AutomaticFetchPolicy {
        images: AutoFetchNetworkRule::UnmeteredOnly,
        videos: AutoFetchNetworkRule::UnmeteredOnly,
        audio: AutoFetchNetworkRule::UnmeteredOnly,
        files: AutoFetchNetworkRule::UnmeteredOnly,
        ..AutomaticFetchPolicy::default()
    };
    runtime
        .set_automatic_fetch_policy("alice", policy)
        .await
        .unwrap();
    let gen_m = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", gen_m, RuntimeNetworkClass::Metered)
            .await
            .unwrap()
    );

    let store_identity = app_storage.attachment_store_identity().unwrap();
    admit_demands_with_policy(
        &client,
        &runtime.shared,
        &app_storage,
        &store_identity,
        true,
        policy,
        now,
        false,
    )
    .unwrap();
    drop(client);

    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert_eq!(
        rows.len(),
        1,
        "expected 1 admission-parked audit row: {rows:#?}"
    );
    assert_eq!(rows[0]["event"]["type"], "attachment_download_outcome");
    assert_eq!(rows[0]["event"]["outcome"], "blocked");
    assert_eq!(rows[0]["event"]["failure_category"], "policy_blocked");
    assert!(rows[0]["event"].get("endpoint_ref").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_cancelled_public_file_upload_emits_cancelled_audit_row() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            allow_loopback_blob_endpoints: true,
            ..MarmotAppConfig::default()
        },
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("pre-cancel-4093", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");
    drop(client);

    let source_dir = tempfile::tempdir().unwrap();
    let path = source_dir.path().join("pre-cancelled.bin");
    std::fs::write(&path, b"pre-cancelled-upload-payload").unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let control = Arc::new(crate::MediaFileTransferControl::default());
    control.cancel();
    let err = crate::client::boxed(|| {
        runtime.upload_media_files(
            "alice",
            &group,
            crate::MediaFileUploadRequest {
                attachments: vec![crate::MediaFileUploadAttachmentRequest {
                    source_path: path.to_string_lossy().into_owned(),
                    expected_size: Some(28),
                    file_name: "pre-cancelled.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: None,
                message_tags: Vec::new(),
            },
            control,
        )
    })
    .await
    .expect_err("pre-cancelled upload_media_files must fail with cancellation");
    assert!(
        matches!(&err, AppError::InvalidEncryptedMedia(msg) if msg.contains("cancelled")),
        "unexpected error: {err:?}"
    );
    let unknown_public_group = GroupId::new(vec![0xed; 32]);
    let unknown_public_control = Arc::new(crate::MediaFileTransferControl::default());
    unknown_public_control.cancel();
    let _ = boxed(|| {
        runtime.upload_media_files(
            "alice",
            &unknown_public_group,
            crate::MediaFileUploadRequest {
                attachments: vec![crate::MediaFileUploadAttachmentRequest {
                    source_path: path.to_string_lossy().into_owned(),
                    expected_size: None,
                    file_name: "pre-cancelled-unknown.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: None,
                message_tags: Vec::new(),
            },
            unknown_public_control,
        )
    })
    .await
    .expect_err("pre-cancelled unknown group public upload must fail");
    runtime.shutdown_and_close().await.unwrap();

    let audit_files = app.audit_log_files().unwrap();
    assert_eq!(audit_files.len(), 1);
    let (_raw, rows) = read_attachment_v5_rows(std::path::Path::new(&audit_files[0].path));
    let upload_rows: Vec<_> = rows
        .iter()
        .filter(|r| r["event"]["type"] == "attachment_upload_outcome")
        .collect();
    assert_eq!(
        upload_rows.len(),
        1,
        "pre-cancelled public file upload must emit 1 cancelled audit row: {upload_rows:#?}"
    );
    assert_eq!(upload_rows[0]["event"]["outcome"], "failed");
    assert_eq!(upload_rows[0]["event"]["failure_category"], "cancelled");
    assert_eq!(upload_rows[0]["event"]["duration_ms"], 0);
    assert!(upload_rows[0]["event"].get("endpoint_ref").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_cancelled_upload_media_files_with_client_token_emits_cancelled_audit_row() {
    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise().with_device_groups(false),
    )
    .with_test_relay_client(relay);
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let mut client = boxed(|| app.client("alice")).await.unwrap();
    let group = boxed(|| client.create_group("pre-cancelled-token-upload", &[]))
        .await
        .unwrap()
        .operation
        .unwrap();
    drop(client);

    let source_path = dir.path().join("pre-cancelled-token.bin");
    std::fs::write(&source_path, b"pre-cancelled client-token upload payload").unwrap();

    // Cold `MarmotAppRuntime::new(app)` without `reconcile_accounts()` first:
    // pre-cancelled `upload_media_files_with_client_token` must still emit 1
    // cancelled audit row, while an unknown group emits 0 rows.
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let unknown_control = Arc::new(crate::MediaFileTransferControl::default());
    unknown_control.cancel();
    let unknown_group = GroupId::new(vec![0xee; 32]);
    let _ = boxed(|| {
        runtime.upload_media_files_with_client_token(
            "alice",
            &unknown_group,
            crate::MediaFileUploadRequest {
                attachments: vec![crate::MediaFileUploadAttachmentRequest {
                    source_path: source_path.to_string_lossy().into_owned(),
                    expected_size: None,
                    file_name: "pre-cancelled-token.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: None,
                message_tags: Vec::new(),
            },
            unknown_control,
            "pre-cancelled-unknown-group".to_owned(),
        )
    })
    .await
    .expect_err("pre-cancelled unknown group must fail");

    let control = Arc::new(crate::MediaFileTransferControl::default());
    control.cancel();
    let err = boxed(|| {
        runtime.upload_media_files_with_client_token(
            "alice",
            &group,
            crate::MediaFileUploadRequest {
                attachments: vec![crate::MediaFileUploadAttachmentRequest {
                    source_path: source_path.to_string_lossy().into_owned(),
                    expected_size: None,
                    file_name: "pre-cancelled-token.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: None,
                message_tags: Vec::new(),
            },
            control,
            "pre-cancelled-token-1".to_owned(),
        )
    })
    .await
    .expect_err("pre-cancelled upload_media_files_with_client_token must fail with cancellation");
    assert!(
        matches!(&err, AppError::InvalidEncryptedMedia(msg) if msg.contains("cancelled")),
        "unexpected error: {err:?}"
    );
    let unknown_public_group = GroupId::new(vec![0xed; 32]);
    let unknown_public_control = Arc::new(crate::MediaFileTransferControl::default());
    unknown_public_control.cancel();
    let _ = boxed(|| {
        runtime.upload_media_files(
            "alice",
            &unknown_public_group,
            crate::MediaFileUploadRequest {
                attachments: vec![crate::MediaFileUploadAttachmentRequest {
                    source_path: source_path.to_string_lossy().into_owned(),
                    expected_size: None,
                    file_name: "pre-cancelled-unknown.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: true,
                blossom_server: None,
                message_tags: Vec::new(),
            },
            unknown_public_control,
        )
    })
    .await
    .expect_err("pre-cancelled unknown group public upload must fail");
    runtime.shutdown_and_close().await.unwrap();

    let audit_files = app.audit_log_files().unwrap();
    assert_eq!(audit_files.len(), 1);
    let (_raw, rows) = read_attachment_v5_rows(std::path::Path::new(&audit_files[0].path));
    let upload_rows: Vec<_> = rows
        .iter()
        .filter(|r| r["event"]["type"] == "attachment_upload_outcome")
        .collect();
    assert_eq!(
        upload_rows.len(),
        1,
        "pre-cancelled upload_media_files_with_client_token on cold runtime must emit 1 cancelled row (and 0 for unknown group): {upload_rows:#?}"
    );
    assert_eq!(upload_rows[0]["event"]["outcome"], "failed");
    assert_eq!(upload_rows[0]["event"]["failure_category"], "cancelled");
    assert_eq!(upload_rows[0]["event"]["duration_ms"], 0);
    assert!(upload_rows[0]["event"].get("endpoint_ref").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_during_foreground_put_emits_cancelled_audit_row() {
    use tokio::io::AsyncReadExt;

    for use_files in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        let put_entered = Arc::new(tokio::sync::Notify::new());
        let put_entered_srv = put_entered.clone();
        let put_release = Arc::new(tokio::sync::Notify::new());
        let put_release_srv = put_release.clone();
        let server_task = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                put_entered_srv.notify_one();
                put_release_srv.notified().await;
                drop(socket);
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let home = crate::AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
        let app = crate::MarmotApp::with_relay_and_config(
            dir.path(),
            "wss://relay.example",
            crate::MarmotAppConfig::white_noise()
                .with_deployment(crate::MarmotDeployment {
                    new_group_media_endpoints: vec![server_url.clone()],
                    ..crate::MarmotDeployment::neutral()
                })
                .with_allow_loopback_blob_endpoints(true)
                .with_device_groups(false),
        )
        .with_test_relay_client(relay);
        app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();
        let mut client = boxed(|| app.client("alice")).await.unwrap();
        let group = boxed(|| client.create_group("shutdown-put-audit", &[]))
            .await
            .unwrap()
            .operation
            .unwrap();
        drop(client);

        let runtime = crate::MarmotAppRuntime::new(app.clone());
        boxed(|| runtime.reconcile_accounts()).await.unwrap();
        boxed(|| crate::worker_fences::worker_startup_finished(&runtime, "alice"))
            .await
            .unwrap();

        let source_path = dir.path().join("shutdown-put.bin");
        std::fs::write(&source_path, vec![0x42u8; 2048]).unwrap();

        let entered = put_entered.notified();
        let upload_runtime = runtime.clone();
        let upload_group = group.clone();
        let upload_server = server_url.clone();
        let upload_handle = tokio::spawn(async move {
            if use_files {
                let control = Arc::new(crate::MediaFileTransferControl::default());
                boxed(|| {
                    upload_runtime.upload_media_files(
                        "alice",
                        &upload_group,
                        crate::MediaFileUploadRequest {
                            attachments: vec![crate::MediaFileUploadAttachmentRequest {
                                source_path: source_path.to_string_lossy().into_owned(),
                                expected_size: None,
                                file_name: "shutdown-put.bin".to_owned(),
                                media_type: "application/octet-stream".to_owned(),
                                dim: None,
                                thumbhash: None,
                            }],
                            caption: None,
                            send: false,
                            blossom_server: Some(upload_server),
                            message_tags: Vec::new(),
                        },
                        control,
                    )
                })
                .await
            } else {
                boxed(|| {
                    upload_runtime.upload_media(
                        "alice",
                        &upload_group,
                        crate::MediaUploadRequest {
                            attachments: vec![crate::MediaUploadAttachmentRequest {
                                file_name: "shutdown-put.bin".to_owned(),
                                media_type: "application/octet-stream".to_owned(),
                                plaintext: vec![0x42; 2048],
                                dim: None,
                                thumbhash: None,
                            }],
                            caption: None,
                            send: false,
                            blossom_server: Some(upload_server),
                            message_tags: Vec::new(),
                        },
                    )
                })
                .await
            }
        });

        tokio::time::timeout(Duration::from_secs(10), entered)
            .await
            .expect("foreground PUT reached server");
        tokio::time::timeout(Duration::from_secs(10), runtime.shutdown())
            .await
            .expect("shutdown completes promptly during held PUT");
        put_release.notify_one();
        let _ = upload_handle.await;
        server_task.abort();

        let audit_files = app.audit_log_files().unwrap();
        assert_eq!(audit_files.len(), 1);
        let (_raw, rows) = read_attachment_v5_rows(std::path::Path::new(&audit_files[0].path));
        let upload_rows: Vec<_> = rows
            .iter()
            .filter(|r| r["event"]["type"] == "attachment_upload_outcome")
            .collect();
        assert_eq!(
            upload_rows.len(),
            1,
            "shutdown during held foreground PUT (use_files={use_files}) must emit 1 cancelled audit row: {upload_rows:#?}"
        );
        assert_eq!(upload_rows[0]["event"]["outcome"], "failed");
        assert_eq!(upload_rows[0]["event"]["failure_category"], "cancelled");
        assert!(
            upload_rows[0]["event"].get("endpoint_ref").is_some(),
            "in-flight PUT shutdown (use_files={use_files}) must record endpoint_ref: {upload_rows:#?}"
        );
        assert_ne!(
            upload_rows[0]["event"]["byte_size_bucket"], "unknown",
            "in-flight PUT shutdown (use_files={use_files}) must record payload byte_size_bucket: {upload_rows:#?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_trusted_body_under_untrusted_host_audits_integrity_mismatch() {
    use crate::{AutomaticFetchPolicy, RuntimeNetworkClass};
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trusted_server = format!("http://{}", listener.local_addr().unwrap());
    let corrupt_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(&mut stream);
                let _ = crate::media::tests::read_headers(&mut reader).await;
                let body = b"definitely-wrong-ciphertext-bytes";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            allow_loopback_blob_endpoints: true,
            attachment_acquisition_mode: crate::AttachmentAcquisitionMode::NativeAutomatic,
            deployment: crate::MarmotDeployment {
                new_group_media_endpoints: vec![trusted_server.clone()],
                ..crate::MarmotDeployment::neutral()
            },
            ..MarmotAppConfig::default()
        },
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let runtime = app.runtime();
    let mut client = app.client("alice").await.unwrap();
    let recorder = app.build_audit_recorder("alice", true);
    let audit_path = recorder.audit_log_path().expect("v5 audit path");
    client.audit.swap(recorder);

    let storage = app.account_storage("alice").unwrap();
    let app_storage = storage.app_storage();
    let now = crate::unix_now_seconds();
    let (mut reference, _) =
        crate::media::tests::attachment_worker_fixture(b"corrupt-trusted-audit-payload");
    // Sender's locator is on another (untrusted) host, while the trusted
    // server serves 200 with corrupt bytes -> `UntrustedHost { missing_on_trusted: false }`.
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("http://127.0.0.1:9/{}.bin", reference.ciphertext_sha256),
    }];
    seed(&storage, &reference, false);
    let mut group_proj = projection(&reference);
    group_proj.encrypted_media.default_blob_endpoints = vec![crate::AppBlobEndpoint {
        locator_kind: "blossom-v1".into(),
        base_url: trusted_server.clone(),
    }];
    client.state.groups.push(group_proj);
    cache_epoch_secret(&storage);
    let net_gen = runtime.begin_network_class_update("alice").await.unwrap();
    assert!(
        runtime
            .set_runtime_network_class("alice", net_gen, RuntimeNetworkClass::Unmetered)
            .await
            .unwrap()
    );
    runtime
        .set_automatic_fetch_policy(
            "alice",
            AutomaticFetchPolicy {
                files: storage_sqlite::AutoFetchNetworkRule::Always,
                host_policy: storage_sqlite::AutoFetchHostPolicy::TrustedServersOnly,
                ..AutomaticFetchPolicy::default()
            },
        )
        .await
        .unwrap();
    admit_demands(&app_storage, now, true).unwrap();

    let (http, mut completions) = context();
    let mut admission = Admission {
        permit: Some(
            runtime
                .shared
                .attachment_transfer
                .clone()
                .try_acquire_owned()
                .unwrap(),
        ),
        ..Admission::default()
    };
    run_transfer_pass(
        TransferPass::Scheduled(&client),
        &runtime.shared,
        &http,
        &mut admission,
    )
    .unwrap();
    let done = tokio::time::timeout(Duration::from_secs(10), completions.recv())
        .await
        .expect("background acquisition completes")
        .unwrap();
    let MediaHttpCompletion::Attachment {
        job,
        result,
        started_at,
        audit_observation,
        ..
    } = done.completion
    else {
        panic!("expected attachment completion");
    };
    assert!(matches!(
        result,
        Err(AttachmentDownloadFailure::UntrustedHost {
            missing_on_trusted: false,
            ..
        })
    ));
    complete_acquired_with_audit(
        &client,
        &job,
        result,
        Some(AttachmentSettlementAudit {
            sink: client.audit.clone().into(),
            started_at,
            observation: audit_observation.as_ref(),
        }),
    )
    .unwrap();

    corrupt_task.abort();
    runtime.shutdown_and_close().await.unwrap();

    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    assert_eq!(rows.len(), 1, "expected 1 download audit row: {rows:#?}");
    let expected_trusted_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &crate::media::audit::normalized_blossom_endpoint_url(&trusted_server).unwrap(),
    )
    .unwrap();
    assert_eq!(rows[0]["event"]["type"], "attachment_download_outcome");
    assert_eq!(rows[0]["event"]["outcome"], "blocked");
    assert_eq!(rows[0]["event"]["failure_category"], "integrity_mismatch");
    assert_eq!(rows[0]["event"]["http_status_class"], "2xx");
    assert_eq!(
        rows[0]["event"]["endpoint_ref"],
        expected_trusted_ref.as_str()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_put_upload_across_reconnect_emits_failed_audit_row() {
    use marmot_forensics::ForensicRecorder as _;
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let server_for_task = server.clone();
    let (put_arrived_tx, put_arrived_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_put_tx, release_put_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        // Attempt 1: read the PUT, hold until reconnect finishes, then return 500.
        let (mut stream1, _) = listener.accept().await.unwrap();
        let mut reader1 = tokio::io::BufReader::new(&mut stream1);
        let headers1 = crate::media::tests::read_headers(&mut reader1).await;
        let _body1 = crate::media::tests::read_upload_body(&mut reader1, &headers1).await;
        let _ = put_arrived_tx.send(());
        let _ = release_put_rx.await;
        let _ = stream1
            .write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom",
            )
            .await;
        drop(stream1);

        // Attempt 2 (retry after 500): return 200 with a valid descriptor so the
        // test completes promptly without burning all retry windows.
        if let Ok((mut stream2, _)) = listener.accept().await {
            let mut reader2 = tokio::io::BufReader::new(&mut stream2);
            let headers2 = crate::media::tests::read_headers(&mut reader2).await;
            let body2 = crate::media::tests::read_upload_body(&mut reader2, &headers2).await;
            let sha256 = hex::encode(Sha256::digest(&body2));
            let descriptor = format!(
                r#"{{"url":"{server_for_task}/{sha256}","sha256":"{sha256}","size":{}}}"#,
                body2.len()
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{descriptor}",
                descriptor.len()
            );
            let _ = stream2.write_all(response.as_bytes()).await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig {
            allow_loopback_blob_endpoints: true,
            deployment: crate::MarmotDeployment {
                new_group_media_endpoints: vec![server.clone()],
                ..crate::MarmotDeployment::neutral()
            },
            ..MarmotAppConfig::default()
        },
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let mut client1 = app.client("alice").await.unwrap();
    let audit_path = client1
        .audit
        .audit_log_path()
        .expect("initial client opens v5 audit log");
    let group = client1
        .create_group("held-put-reconnect-4093", &[])
        .await
        .unwrap()
        .operation
        .expect("group created");

    let (http, _completions) = context_with_audit(&app, client1.audit.clone());
    let (upload_http, _finish) = client1
        .prepare_encrypted_media_upload(
            &group,
            crate::MediaUploadRequest {
                attachments: vec![crate::MediaUploadAttachmentRequest {
                    file_name: "held-reconnect.bin".into(),
                    media_type: "application/octet-stream".into(),
                    plaintext: b"held-put-reconnect-audit-payload".to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: Some(server.clone()),
                message_tags: Vec::new(),
            },
        )
        .await
        .unwrap();

    let upload_handle = tokio::spawn(
        upload_http
            .with_tasks(http.tasks.clone())
            .with_audit(http.audit.clone())
            .run(),
    );

    // Wait until the PUT is actively held on the Blossom server.
    tokio::time::timeout(Duration::from_secs(10), put_arrived_rx)
        .await
        .expect("held PUT must reach the Blossom server")
        .unwrap();

    // Perform the worker's reconnect swap while the PUT is in flight.
    http.audit
        .begin_reconnect(|| client1.close_audit_recording());
    drop(client1);
    let client2 = app.client("alice").await.unwrap();
    assert!(client2.audit.is_enabled());
    http.audit.finish_reconnect(client2.audit.clone());

    // Release the held PUT with 500; the running upload must still emit its
    // failed audit row through the worker-owned sink onto `client2`'s log.
    release_put_tx.send(()).unwrap();
    let (_uploaded, uploads) = tokio::time::timeout(Duration::from_secs(10), upload_handle)
        .await
        .expect("upload completes after reconnect")
        .unwrap()
        .unwrap();
    uploads.release().await;
    http.tasks.end().await;
    server_task.abort();
    drop(client2);

    let (_raw, rows) = read_attachment_v5_rows(&audit_path);
    let failed_rows: Vec<_> = rows
        .iter()
        .filter(|r| {
            r["event"]["type"] == "attachment_upload_outcome" && r["event"]["outcome"] == "failed"
        })
        .collect();
    assert_eq!(
        failed_rows.len(),
        1,
        "held PUT returning 500 across reconnect must emit exactly 1 failed upload audit row: {rows:#?}"
    );
    let expected_ref = marmot_forensics::v5::EndpointRef::from_normalized_url(
        &crate::media::audit::normalized_blossom_endpoint_url(&server).unwrap(),
    )
    .unwrap();
    assert_eq!(failed_rows[0]["event"]["failure_category"], "server_error");
    assert_eq!(failed_rows[0]["event"]["http_status_class"], "5xx");
    assert_eq!(
        failed_rows[0]["event"]["endpoint_ref"],
        expected_ref.as_str()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_cancelled_client_token_upload_during_worker_startup_emits_cancelled_audit_row() {
    let dir = tempfile::tempdir().unwrap();
    let home = crate::AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let app = crate::MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        crate::MarmotAppConfig::white_noise().with_device_groups(false),
    )
    .with_test_relay_client(relay);
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let mut client = boxed(|| app.client("alice")).await.unwrap();
    let group = boxed(|| client.create_group("startup-gated-cancelled-upload", &[]))
        .await
        .unwrap()
        .operation
        .unwrap();
    drop(client);

    let source_path = dir.path().join("startup-gated.bin");
    std::fs::write(&source_path, b"startup-gated pre-cancelled upload payload").unwrap();

    // Hold worker startup while the worker is registered in `workers` with
    // `ready == false` so `media_audit_sink()` must wait for readiness rather
    // than returning a pre-activation `Disabled` sink.
    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let (proceed_tx, proceed_rx) = std::sync::mpsc::channel();
    app.install_local_open_gate(
        "alice",
        crate::AccountStartupStage::SessionOpen,
        reached_tx,
        proceed_rx,
    )
    .unwrap();

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let reconcile_runtime = runtime.clone();
    let reconcile_task = tokio::spawn(async move { reconcile_runtime.reconcile_accounts().await });
    tokio::task::spawn_blocking(move || {
        reached_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("worker startup must reach SessionOpen gate");
    })
    .await
    .unwrap();

    let upload_runtime = runtime.clone();
    let upload_group = group.clone();
    let upload_path = source_path.to_string_lossy().into_owned();
    let upload_task = tokio::spawn(async move {
        let control = Arc::new(crate::MediaFileTransferControl::default());
        control.cancel();
        upload_runtime
            .upload_media_files_with_client_token(
                "alice",
                &upload_group,
                crate::MediaFileUploadRequest {
                    attachments: vec![crate::MediaFileUploadAttachmentRequest {
                        source_path: upload_path,
                        expected_size: None,
                        file_name: "startup-gated.bin".to_owned(),
                        media_type: "application/octet-stream".to_owned(),
                        dim: None,
                        thumbhash: None,
                    }],
                    caption: None,
                    send: true,
                    blossom_server: None,
                    message_tags: Vec::new(),
                },
                control,
                "startup-gated-token-1".to_owned(),
            )
            .await
    });

    // Release startup; both reconcile and the pre-cancelled upload complete.
    proceed_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(30), reconcile_task)
        .await
        .expect("reconcile finishes after gate release")
        .unwrap()
        .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(30), upload_task)
        .await
        .expect("pre-cancelled upload finishes after startup readiness")
        .unwrap()
        .expect_err("pre-cancelled upload must fail");
    assert!(matches!(&err, AppError::InvalidEncryptedMedia(msg) if msg.contains("cancelled")));

    runtime.shutdown_and_close().await.unwrap();

    let audit_files = app.audit_log_files().unwrap();
    assert_eq!(audit_files.len(), 1);
    let (_raw, rows) = read_attachment_v5_rows(std::path::Path::new(&audit_files[0].path));
    let upload_rows: Vec<_> = rows
        .iter()
        .filter(|r| r["event"]["type"] == "attachment_upload_outcome")
        .collect();
    assert_eq!(
        upload_rows.len(),
        1,
        "pre-cancelled upload during worker startup must emit exactly 1 cancelled row: {rows:#?}"
    );
    assert_eq!(upload_rows[0]["event"]["outcome"], "failed");
    assert_eq!(upload_rows[0]["event"]["failure_category"], "cancelled");
    assert_eq!(upload_rows[0]["event"]["duration_ms"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_media_http_context_and_client_releases_recorder_despite_held_sink_clone() {
    let dir = tempfile::tempdir().unwrap();
    let app = attachment_app(dir.path(), MarmotAppConfig::default());
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let client = boxed(|| app.client("alice")).await.unwrap();
    let slot = app.audit_recorder_slot("alice");
    assert!(
        slot.lock()
            .unwrap()
            .as_ref()
            .and_then(|weak| weak.upgrade())
            .is_some(),
        "live client registers active recorder in audit slot"
    );

    let (http, _completions) = context_with_audit(&app, client.audit.clone());
    let held_sink = http.audit.clone();
    assert!(held_sink.is_accepting_v5());

    // Dropping `MediaHttpContext` calls `self.audit.disable()`, so dropping
    // `client` releases the last `SharedRecorder` ref even though `held_sink`
    // is still alive.
    drop(http);
    drop(client);

    assert!(
        !held_sink.is_accepting_v5(),
        "held sink clone must be disabled once MediaHttpContext drops"
    );
    assert!(
        slot.lock()
            .unwrap()
            .as_ref()
            .and_then(|weak| weak.upgrade())
            .is_none(),
        "dropping MediaHttpContext and client must release the underlying recorder even with a held sink clone"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_download_through_pre_reinit_group_id_records_lineage_head() {
    use cgka_traits::GroupStorage as _;
    use cgka_traits::{EpochId, GroupReInitLineageEdge, Timestamp};
    use marmot_forensics::v5::GroupRef;
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut reader = tokio::io::BufReader::new(&mut stream);
            let _ = crate::media::tests::read_headers(&mut reader).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        "wss://relay.example",
        MarmotAppConfig::white_noise()
            .with_allow_loopback_blob_endpoints(true)
            .with_device_groups(false)
            .with_deployment(crate::MarmotDeployment {
                new_group_media_endpoints: vec![server.clone()],
                ..crate::MarmotDeployment::neutral()
            }),
    )
    .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();

    let mut client = boxed(|| app.client("alice")).await.unwrap();
    let old_group = boxed(|| client.create_group("reinit-predecessor", &[]))
        .await
        .unwrap()
        .operation
        .unwrap();
    let head_group = boxed(|| client.create_group("reinit-lineage-head", &[]))
        .await
        .unwrap()
        .operation
        .unwrap();
    app.account_storage("alice")
        .unwrap()
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: old_group.clone(),
            successor_group_id: head_group.clone(),
            old_group_epoch: EpochId(0),
            new_ciphersuite: 0x0001,
            authenticated_at: Timestamp(crate::unix_now_seconds()),
        })
        .unwrap();
    client.stitch_reinit_continuity_and_sync().unwrap();
    assert_eq!(client.resolve_group_id(&old_group).unwrap(), head_group);

    let (mut reference, _) = crate::media::tests::attachment_worker_fixture(b"reinit-dl");
    reference.locators = vec![crate::MediaLocator {
        kind: "blossom-v1".into(),
        value: format!("{server}/{}", reference.ciphertext_sha256),
    }];
    drop(client);

    let runtime = crate::MarmotAppRuntime::new(app.clone());
    boxed(|| runtime.reconcile_accounts()).await.unwrap();
    let _ = boxed(|| runtime.download_media("alice", &old_group, None, reference))
        .await
        .expect_err("404 Blossom response must fail interactive download");
    server_task.abort();
    runtime.shutdown_and_close().await.unwrap();

    let audit_files = app.audit_log_files().unwrap();
    assert_eq!(audit_files.len(), 1);
    let (_raw, rows) = read_attachment_v5_rows(std::path::Path::new(&audit_files[0].path));
    let dl_rows: Vec<_> = rows
        .iter()
        .filter(|r| r["event"]["type"] == "attachment_download_outcome")
        .collect();
    assert_eq!(
        dl_rows.len(),
        1,
        "download through pre-ReInit group id must emit 1 download outcome row: {rows:#?}"
    );
    let expected_head_ref = GroupRef::from_group_id(head_group.as_slice()).unwrap();
    let old_ref = GroupRef::from_group_id(old_group.as_slice()).unwrap();
    assert_eq!(
        dl_rows[0]["group_ref"].as_str(),
        Some(expected_head_ref.as_str()),
        "download through pre-ReInit group id must attribute to lineage head, not predecessor"
    );
    assert_ne!(dl_rows[0]["group_ref"].as_str(), Some(old_ref.as_str()));
}

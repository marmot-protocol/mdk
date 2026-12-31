use super::*;
use crate::SqliteAccountStorage;
use crate::{SqlCipherKey, StoredAppEvent};

const GROUP: &str = "abababababababababababababababab";
const BODY: &[u8] = b"private retained attachment plaintext";
fn digest() -> [u8; 32] {
    Sha256::digest(BODY).into()
}
fn source(message: &str) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: GROUP.into(),
        message_id_hex: message.into(),
        source_message_id_hex: Some(format!("source-{message}")),
        source_epoch: Some(3),
        direction: "received".into(),
        sender: "author".into(),
        plaintext: "caption".into(),
        kind: 9,
        tags: vec![vec![
            "imeta".into(),
            "m image/png".into(),
            format!("x {}", hex::encode(digest())),
        ]],
        recorded_at: 10,
        received_at: 10,
        origin_commit_id: None,
        moderation_grant: false,
    }
}
/// Build the acquisition descriptor without gallery-only source metadata.
fn selected(message: &str) -> crate::AttachmentHistoryEntry {
    let event = source(message);
    crate::AttachmentHistoryEntry {
        reaction_artwork: false,
        emoji_tags: Vec::new(),
        message_id_hex: message.into(),
        attachment_index: 0,
        source_message_id_hex: event.source_message_id_hex.unwrap(),
        source_epoch: event.source_epoch,
        sender: event.sender,
        timeline_at: 10,
        received_at: 10,
        slot: serde_json::to_value(&event.tags[0]).unwrap(),
    }
}
fn seed(store: &SqliteAccountStorage, message: &str) {
    execute(
        store,
        "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0) ON CONFLICT DO NOTHING",
        [GROUP],
    );
    store
        .app_storage()
        .record_app_event(&source(message))
        .unwrap();
}

#[test]
fn comment_attachment_is_live() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "parent");
    let app = store.app_storage();
    let mut comment = source("comment");
    comment.kind = 1111;
    comment.tags[0].push("v encrypted-media-v2".into());
    comment.tags.extend([
        vec!["k".into(), "9".into()],
        vec!["e".into(), "parent".into()],
    ]);
    app.record_app_event(&comment).unwrap();
    for rebuild in [false, true] {
        if rebuild {
            app.rebuild_message_timeline_for_group(GROUP).unwrap();
        }
        let slot = control_entry(&app, "comment", "source-comment", 12);
        assert_eq!(slot.slot, serde_json::json!(comment.tags[0]));
        assert_eq!(slot.source_epoch, Some(3));
        assert!(matches!(
            app.request_attachment_acquisition(GROUP, &slot, digest(), 12)
                .unwrap(),
            AttachmentDemand::Requested(_)
        ));
    }

    let mut unmarked = source("unmarked");
    unmarked.kind = 1111;
    app.record_app_event(&unmarked).unwrap();
    assert!(
        app.attachment_control_entry(GROUP, "unmarked", "source-unmarked", 0, 12)
            .unwrap()
            .is_none()
    );
}

fn control_entry(
    app: &SqliteAppStorage,
    message: &str,
    source: &str,
    now: u64,
) -> crate::AttachmentHistoryEntry {
    app.attachment_control_entry(GROUP, message, source, 0, now)
        .unwrap()
        .unwrap()
}

fn request(store: &SqliteAppStorage, message: &str) -> AttachmentAssetRef {
    match store
        .request_attachment_acquisition(GROUP, &selected(message), digest(), 11)
        .unwrap()
    {
        AttachmentDemand::Requested(r) => r,
        other => panic!("expected requested, got {other:?}"),
    }
}
fn memory() -> (SqliteAccountStorage, SqliteAppStorage) {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    (store, app)
}

fn requested(message: &str) -> (SqliteAccountStorage, SqliteAppStorage, AttachmentAssetRef) {
    let (store, app) = memory();
    seed(&store, message);
    let asset = request(&app, message);
    (store, app, asset)
}

fn park_with_prefix(message: &str) -> (SqliteAccountStorage, SqliteAppStorage, AttachmentAssetRef) {
    let (store, app, asset) = requested(message);
    let job = claim(&app, &asset, 12, 100);
    checkpoint(&app, &job, &partial_identity(10), 0, b"abc", 12).unwrap();
    park(&app, &job, 8192, 12);
    (store, app, asset)
}

fn requested_automatically(
    message: &str,
) -> (SqliteAccountStorage, SqliteAppStorage, AttachmentAssetRef) {
    let (store, app) = memory();
    seed(&store, message);
    let asset = automatic_asset(&app, message);
    (store, app, asset)
}

fn automatic_asset(app: &SqliteAppStorage, message: &str) -> AttachmentAssetRef {
    automatic_request(app, message, true)
        .0
        .unwrap()
        .reference
        .unwrap()
}

#[track_caller]
fn assert_no_claim(app: &SqliteAppStorage, asset: &AttachmentAssetRef, now: u64, lease_until: u64) {
    assert!(
        app.claim_attachment_acquisition(asset, now, lease_until)
            .unwrap()
            .is_none()
    );
}

#[track_caller]
fn claim(
    app: &SqliteAppStorage,
    asset: &AttachmentAssetRef,
    now: u64,
    lease_until: u64,
) -> AttachmentAcquisition {
    app.claim_attachment_acquisition(asset, now, lease_until)
        .unwrap()
        .unwrap()
}

#[track_caller]
fn assert_completion(
    app: &SqliteAppStorage,
    job: &AttachmentAcquisition,
    now: u64,
    budget: u64,
    expected: AttachmentPublishResult,
) {
    assert_eq!(
        app.complete_attachment_acquisition(job, BODY, now, budget)
            .unwrap(),
        expected
    );
}

fn publish_reader(
    app: &SqliteAppStorage,
    job: &AttachmentAcquisition,
    bytes: &[u8],
    now: u64,
    budget: u64,
    cancelled: bool,
) -> StorageResult<AttachmentPublishResult> {
    app.complete_attachment_acquisition_from_reader(
        job,
        &mut std::io::Cursor::new(bytes),
        bytes.len() as u64,
        now,
        budget,
        &|| cancelled,
    )
}

#[track_caller]
fn acquisition_status(
    app: &SqliteAppStorage,
    asset: &AttachmentAssetRef,
) -> AttachmentAcquisitionStatus {
    app.attachment_acquisition_status(asset).unwrap().unwrap()
}

fn candidates(app: &SqliteAppStorage, now: u64, automatic: bool) -> Vec<AttachmentAssetRef> {
    app.attachment_transfer_candidates(now, 64, automatic)
        .unwrap()
}

fn body_visible(
    app: &SqliteAppStorage,
    asset: &AttachmentAssetRef,
    now: u64,
    limit: usize,
) -> bool {
    app.read_retained_attachment(asset, now, 0, limit)
        .unwrap()
        .is_some()
}

#[track_caller]
fn assert_transfer(
    app: &SqliteAppStorage,
    message: &str,
    automatic: bool,
    expected: AttachmentTransferState,
) {
    assert_eq!(
        transfer(app, message, automatic).state,
        expected,
        "{message}"
    );
}

#[track_caller]
fn scalar<T: rusqlite::types::FromSql>(
    store: &SqliteAccountStorage,
    query: &str,
    params: impl rusqlite::Params,
) -> T {
    store
        .lock()
        .unwrap()
        .query_row(query, params, |row| row.get(0))
        .unwrap()
}

#[track_caller]
fn execute(store: &SqliteAccountStorage, statement: &str, params: impl rusqlite::Params) {
    store.lock().unwrap().execute(statement, params).unwrap();
}

fn promote_upload(app: &SqliteAppStorage, message: &str, now: u64, budget: u64) -> usize {
    app.promote_attachment_uploads(GROUP, message, now, budget)
        .unwrap()
}

fn publish(store: &SqliteAppStorage, r: &AttachmentAssetRef) {
    let job = claim(store, r, 12, 100);
    assert_completion(store, &job, 12, 10000, AttachmentPublishResult::Published);
}

#[track_caller]
fn assert_read(store: &SqliteAppStorage, asset: &AttachmentAssetRef) {
    let body = store
        .read_retained_attachment(asset, 12, 0, 100)
        .unwrap()
        .unwrap();
    assert_eq!(body.as_slice(), BODY);
}

/// The runtime's checkpoint flow without its wire file (mdk#2314 step 2b): a
/// zero offset begins a new checkpoint, and each write records the new
/// length once its bytes are durable in the wire file. `false` where the
/// attempt is fenced or the write does not extend this checkpoint.
fn checkpoint(
    store: &SqliteAppStorage,
    job: &AttachmentAcquisition,
    identity: &AttachmentPartialIdentity,
    offset: u64,
    bytes: &[u8],
    now: u64,
) -> StorageResult<bool> {
    if offset == 0
        && store
            .begin_attachment_partial(job, identity, now)?
            .is_none()
    {
        return Ok(false);
    }
    let Some(part) = store.load_attachment_partial(job, now, u64::MAX, None)? else {
        return Ok(false);
    };
    if part.received != offset || part.identity != *identity {
        return Ok(false);
    }
    store.record_attachment_partial(
        job,
        identity,
        &part.wire_file,
        offset + bytes.len() as u64,
        now,
    )
}
fn sql(store: &SqliteAccountStorage, s: &str) {
    store.lock().unwrap().execute_batch(s).unwrap();
}

/// Asserts `result` failed with the backend error naming `message`. Several
/// guards share `StorageError::Backend`, and a write that joins its caller's
/// transaction fails with one too, so a rollback check must know the fault it
/// injected was the one that fired.
#[track_caller]
fn assert_failed_with<T>(result: StorageResult<T>, message: &str) {
    match result {
        Err(StorageError::Backend(actual)) if actual.contains(message) => {}
        Err(other) => panic!("expected a backend error naming {message:?}, got {other:?}"),
        Ok(_) => panic!("expected a backend error naming {message:?}, got success"),
    }
}

/// The lane's at-rest proof: jobs, leases and bytes come back from the
/// encrypted file after a close, which holds neither plaintext nor the
/// SQLite header and is readable by its owner only.
#[test]
fn attachment_jobs_and_bytes_survive_encrypted_reopen_and_fence_old_leases() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::raw([0x5a; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    seed(&store, "one");
    let r = request(&app, "one");
    let old = claim(&app, &r, 11, 20);
    assert_no_claim(&app, &r, 12, 30);
    assert_eq!(request(&app, "one"), r);
    store.close().unwrap();
    let closed = app.attachment_acquisition_status(&r);
    assert!(matches!(closed, Err(StorageError::Closed(_))), "{closed:?}");
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    assert!(app.due_attachment_acquisitions(19, 64).unwrap().is_empty());
    assert_eq!(
        app.due_attachment_acquisitions(20, 1).unwrap(),
        vec![r.clone()]
    );
    let new = claim(&app, &r, 20, 30);
    assert_completion(&app, &old, 21, 10000, AttachmentPublishResult::Superseded);
    assert!(!app.fail_attachment_acquisition(&old, Some(99)).unwrap());
    assert_completion(&app, &new, 21, 10000, AttachmentPublishResult::Published);
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    assert_read(&app, &r);
    let status = acquisition_status(&app, &r);
    assert_eq!(status.state, AttachmentAcquisitionState::Ready);
    assert_eq!(status.attempts, 2);
    assert!(
        app.due_attachment_acquisitions(1000, 64)
            .unwrap()
            .is_empty()
    );
    let other = SqliteAccountStorage::in_memory().unwrap().app_storage();
    assert!(!body_visible(&other, &r, 12, 100));
    assert!(!other.retry_attachment_acquisition(&r, 12).unwrap());
    store.close().unwrap();
    let file = std::fs::read(&path).unwrap();
    assert!(!file.starts_with(b"SQLite format 3"));
    assert!(!file.windows(BODY.len()).any(|b| b == BODY));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn attachment_removal_survives_rebuild_revalidation_and_requires_explicit_download_again() {
    let (store, app) = memory();
    seed(&store, "one");
    seed(&store, "two");
    let one = request(&app, "one");
    let two = request(&app, "two");
    publish(&app, &one);
    publish(&app, &two);
    app.rebuild_message_timeline_for_group(GROUP).unwrap();
    assert_read(&app, &one);
    assert_read(&app, &two);
    assert!(!app.remove_local_attachment(GROUP, "one", u32::MAX).unwrap());
    assert!(app.remove_local_attachment(GROUP, "one", 0).unwrap());
    assert!(app.remove_local_attachment(GROUP, "one", 0).unwrap());
    app.rebuild_message_timeline_for_group(GROUP).unwrap();
    app.invalidate_app_event_by_message_id(GROUP, "one", "branch_selection_withdrawn")
        .unwrap();
    app.record_app_event(&source("one")).unwrap();
    assert_eq!(
        app.request_attachment_acquisition(GROUP, &selected("one"), digest(), 12)
            .unwrap(),
        AttachmentDemand::Suppressed
    );
    assert_read(&app, &two);
    assert_eq!(
        app.retained_attachment_byte_count().unwrap(),
        BODY.len() as u64
    );
    // Re-recording does not necessarily revalidate an invalidated raw event. Use
    // the same durable revalidation state transition before requesting again.
    sql(
        &store,
        "UPDATE app_events SET invalidated=0,invalidation_reason=NULL WHERE message_id_hex='one'",
    );
    app.rebuild_message_timeline_for_group(GROUP).unwrap();
    let AttachmentDemand::Requested(new) = app
        .request_attachment_download_again(GROUP, &selected("one"), digest(), 12)
        .unwrap()
    else {
        panic!("request")
    };
    assert_ne!(new, one);
    publish(&app, &new);
    assert_read(&app, &new);
    assert!(!body_visible(&app, &one, 12, 100));
}

#[test]
fn attachment_invite_visibility_and_source_changes_gate_admission_and_completion() {
    let (store, app) = memory();
    seed(&store, "one");
    sql(&store, "UPDATE account_groups SET pending_confirmation=1");
    assert_eq!(
        app.request_attachment_acquisition(GROUP, &selected("one"), digest(), 11)
            .unwrap(),
        AttachmentDemand::Unavailable
    );
    sql(&store, "UPDATE account_groups SET pending_confirmation=0");
    let r = request(&app, "one");
    let job = claim(&app, &r, 11, 100);
    sql(&store, "UPDATE account_groups SET pending_confirmation=1");
    assert_completion(&app, &job, 12, 1000, AttachmentPublishResult::Superseded);
    assert_no_claim(&app, &r, 100, 200);
    assert!(app.due_attachment_acquisitions(101, 64).unwrap().is_empty());
    sql(&store, "UPDATE account_groups SET pending_confirmation=0");
    assert!(app.retry_attachment_acquisition(&r, 11).unwrap());
    publish(&app, &r);
    sql(
        &store,
        "UPDATE message_timeline SET received_at=received_at+1",
    );
    assert_read(&app, &r);
    // Blocking hides local access without physically evicting retained bytes.
    sql(&store, "UPDATE attachment_history SET visible=0");
    assert!(!body_visible(&app, &r, 12, 100));
    assert_eq!(
        app.retained_attachment_byte_count().unwrap(),
        BODY.len() as u64
    );
    sql(&store, "UPDATE attachment_history SET visible=1");
    sql(
        &store,
        "UPDATE message_timeline SET media_json='{\"imeta\":[[\"imeta\",\"m audio/ogg\"]]}'",
    );
    assert!(app.attachment_acquisition_status(&r).unwrap().is_none());
    assert_eq!(app.retained_attachment_byte_count().unwrap(), 0);
}

#[test]
fn attachment_deletion_invalidation_and_expiry_erase_bytes_and_reject_late_results() {
    let (store, app) = memory();
    seed(&store, "one");
    seed(&store, "two");
    let r = request(&app, "one");
    publish(&app, &r);
    app.invalidate_app_event_by_message_id(GROUP, "one", "branch_selection_withdrawn")
        .unwrap();
    assert!(app.attachment_acquisition_status(&r).unwrap().is_none());
    assert_eq!(app.retained_attachment_byte_count().unwrap(), 0);
    let r = request(&app, "two");
    let job = claim(&app, &r, 11, 100);
    let mut deletion = source("deletion");
    deletion.kind = 5;
    deletion.tags = vec![vec!["e".into(), "two".into()]];
    app.record_app_event(&deletion).unwrap();
    assert_completion(&app, &job, 12, 1000, AttachmentPublishResult::Superseded);
    seed(&store, "three");
    let r = request(&app, "three");
    publish(&app, &r);
    sql(
        &store,
        "UPDATE app_events SET retention_expires_at=20 WHERE message_id_hex='three'",
    );
    assert!(body_visible(&app, &r, 19, 100));
    assert!(!body_visible(&app, &r, 20, 100));
    assert_eq!(app.prune_expired_attachment_acquisitions(20, 1).unwrap(), 1);
    assert_eq!(app.retained_attachment_byte_count().unwrap(), 0);
    assert_eq!(
        app.request_attachment_acquisition(GROUP, &selected("three"), digest(), 20)
            .unwrap(),
        AttachmentDemand::Unavailable
    );
    seed(&store, "four");
    let r = request(&app, "four");
    let job = claim(&app, &r, 11, 100);
    sql(
        &store,
        "UPDATE app_events SET retention_expires_at=12 WHERE message_id_hex='four'",
    );
    assert_completion(&app, &job, 12, 1000, AttachmentPublishResult::Superseded);
}

#[test]
fn attachment_retry_deadlines_capacity_integrity_and_transaction_rollback() {
    let (store, app) = memory();
    seed(&store, "one");
    seed(&store, "two");
    let one = request(&app, "one");
    let two = request(&app, "two");
    publish(&app, &one);
    let job = claim(&app, &two, 11, 100);
    assert_failed_with(
        app.complete_attachment_acquisition(&job, b"wrong", 12, 10000),
        "attachment plaintext digest mismatch",
    );
    assert_completion(
        &app,
        &job,
        12,
        BODY.len() as u64,
        AttachmentPublishResult::CapacityBlocked,
    );
    assert_read(&app, &one);
    assert_eq!(
        app.retained_attachment_byte_count().unwrap(),
        BODY.len() as u64
    );
    assert!(app.fail_attachment_acquisition(&job, Some(50)).unwrap());
    assert_eq!(request(&app, "two"), two);
    assert!(app.due_attachment_acquisitions(49, 64).unwrap().is_empty());
    assert_eq!(
        app.due_attachment_acquisitions(50, 64).unwrap(),
        vec![two.clone()]
    );
    let job = claim(&app, &two, 50, 100);
    sql(
        &store,
        "CREATE TRIGGER fail_attachment_insert BEFORE INSERT ON retained_attachment_bytes BEGIN SELECT RAISE(ABORT,'injected'); END;",
    );
    assert_failed_with(
        app.complete_attachment_acquisition(&job, BODY, 51, 10000),
        "injected",
    );
    assert_eq!(
        app.retained_attachment_byte_count().unwrap(),
        BODY.len() as u64
    );
    assert_eq!(
        acquisition_status(&app, &two).state,
        AttachmentAcquisitionState::Fetching
    );
    sql(&store, "DROP TRIGGER fail_attachment_insert");
    assert_completion(&app, &job, 51, 10000, AttachmentPublishResult::Published);
}

#[test]
fn attachment_local_reads_are_bounded_and_account_group_cleanup_is_authoritative() {
    let (store, app, r) = requested("one");
    publish(&app, &r);
    let mut actual = Vec::new();
    for offset in (0..BODY.len()).step_by(3) {
        actual.extend_from_slice(
            &app.read_retained_attachment(&r, 12, offset as u64, 3)
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(actual, BODY);
    for limit in [0, MAX_ATTACHMENT_LOCAL_READ_BYTES + 1] {
        assert_failed_with(
            app.read_retained_attachment(&r, 12, 0, limit),
            "invalid attachment local read limit",
        );
    }
    let offset = app.read_retained_attachment(&r, 12, u64::MAX, 1);
    assert!(
        matches!(offset, Err(StorageError::Serialization(_))),
        "{offset:?}"
    );
    // Group-list removal (e.g. retained left history) is not source deletion.
    sql(&store, "DELETE FROM account_groups");
    assert_read(&app, &r);
    assert!(app.remove_local_attachment(GROUP, "one", 0).unwrap());
    store.delete_local_group_data(GROUP).unwrap();
    let suppressed: i64 = scalar(
        &store,
        "SELECT count(*) FROM attachment_removal_suppression",
        [],
    );
    assert_eq!(suppressed, 0);
    seed(&store, "one");
    let new = request(&app, "one");
    publish(&app, &new);
    sql(
        &store,
        "UPDATE chat_presentation_meta SET store_epoch=randomblob(16)",
    );
    assert!(!body_visible(&app, &new, 12, 100));
    assert_eq!(app.retained_attachment_byte_count().unwrap(), 0);
    assert_eq!(format!("{new:?}"), "AttachmentAssetRef { .. }");
}

#[test]
fn attachment_removal_during_download_fences_completion_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::raw([0x3b; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    seed(&store, "one");
    let r = request(&store.app_storage(), "one");
    let job = claim(&store.app_storage(), &r, 11, 100);
    assert_eq!(format!("{job:?}"), "AttachmentAcquisition { .. }");
    store
        .app_storage()
        .remove_local_attachment(GROUP, "one", 0)
        .unwrap();
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key)
        .unwrap()
        .app_storage();
    store.rebuild_message_timeline_for_group(GROUP).unwrap();
    assert_completion(&store, &job, 12, 10000, AttachmentPublishResult::Superseded);
    assert_eq!(
        store
            .request_attachment_acquisition(GROUP, &selected("one"), digest(), 12)
            .unwrap(),
        AttachmentDemand::Suppressed
    );
    assert_eq!(store.retained_attachment_byte_count().unwrap(), 0);
}

#[test]
fn attachment_job_candidate_pages_and_expiry_cleanup_use_bounded_indexes() {
    let (store, app) = memory();
    for i in 0..70 {
        let id = format!("m-{i}");
        seed(&store, &id);
        request(&app, &id);
    }
    assert_eq!(app.due_attachment_acquisitions(12, 1).unwrap().len(), 1);
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    thread_local! {
        static DUE: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    store
        .lock()
        .unwrap()
        .trace_v2(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(|event: TraceEvent<'_>| {
                if let TraceEvent::Stmt(statement, _) = event {
                    let sql = statement.sql();
                    if sql.contains("FROM attachment_acquisition") {
                        DUE.with_borrow_mut(|due| due.push(sql.into_owned()));
                    }
                }
            }),
        )
        .unwrap();
    assert_eq!(app.due_attachment_acquisitions(12, 64).unwrap().len(), 64);
    store
        .lock()
        .unwrap()
        .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
        .unwrap();
    let queries = DUE.with_borrow_mut(std::mem::take);
    let [due] = queries.as_slice() else {
        panic!("expected one due query, got {}", queries.len());
    };
    assert_failed_with(
        app.due_attachment_acquisitions(12, 65),
        "invalid attachment job page limit",
    );
    let conn = store.lock().unwrap();
    for (query, index) in [
        (
            &format!("EXPLAIN QUERY PLAN {due}"),
            "attachment_acquisition_due",
        ),
        (
            &format!("EXPLAIN QUERY PLAN {EXPIRED_ACQUISITION_PRUNE}"),
            "attachment_acquisition_expiry",
        ),
        // The idle probes run on every attachment pass (mdk#2923); a scan
        // here would cost what the probe exists to avoid.
        (
            &format!("EXPLAIN QUERY PLAN {EXPIRED_ACQUISITION_PROBE}"),
            "attachment_acquisition_expiry",
        ),
        (
            &format!(
                "EXPLAIN QUERY PLAN {}",
                super::partial::EXPIRED_PARTIAL_PROBE
            ),
            "attachment_partial_expiry",
        ),
    ] {
        let mut statement = conn.prepare(query).unwrap();
        let bound = statement.parameter_count();
        let rows = statement
            .query_map(
                rusqlite::params_from_iter(std::iter::repeat_n(12, bound)),
                |r| r.get::<_, String>(3),
            )
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        // A range search on the index, not a scan of it: a covering-index
        // scan still names the index but reads every row.
        assert!(
            rows.iter()
                .any(|s| s.starts_with("SEARCH") && s.contains(index)),
            "{rows:?}"
        );
    }
    drop(conn);
    sql(&store, "UPDATE app_events SET retention_expires_at=12");
    assert_eq!(
        app.prune_expired_attachment_acquisitions(12, 64).unwrap(),
        64
    );
    assert_eq!(
        app.prune_expired_attachment_acquisitions(12, 64).unwrap(),
        6
    );
}

#[test]
fn attachment_admission_rejects_source_changed_since_shared_parser_validation() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "one");
    let old = selected("one");
    sql(
        &store,
        "UPDATE message_timeline SET media_json='{\"imeta\":[[\"imeta\",\"m audio/ogg\"]]}'",
    );
    assert_eq!(
        store
            .app_storage()
            .request_attachment_acquisition(GROUP, &old, digest(), 11)
            .unwrap(),
        AttachmentDemand::Unavailable
    );
    assert!(
        store
            .app_storage()
            .due_attachment_acquisitions(12, 64)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn attachment_small_reads_do_not_materialize_the_whole_blob() {
    let (store, app) = memory();
    seed(&store, "one");
    seed(&store, "legacy");
    let bytes = vec![7u8; 2 * 1024 * 1024];
    let job = claim_body(&app, "one", &bytes);
    app.complete_attachment_acquisition(&job, &bytes, 12, 2 * bytes.len() as u64)
        .unwrap();
    // A large array row as upgraded databases still hold one: bound whole and
    // left at the migration's `byte_len=-1` sentinel, so sizing reads `bytes`.
    let legacy = claim_body(&app, "legacy", &bytes);
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO retained_attachment_bytes(token,bytes) VALUES(?1,?2)",
            params![legacy.reference.token, bytes],
        )
        .unwrap();
        conn.execute(
            "UPDATE retained_attachment_bytes SET byte_len=-1 WHERE token=?1",
            [&legacy.reference.token],
        )
        .unwrap();
        conn.execute(
            "UPDATE attachment_acquisition SET state=3,due=NULL,attempt=NULL WHERE token=?1",
            [&legacy.reference.token],
        )
        .unwrap();
    }
    {
        let conn = store.lock().unwrap();
        // SAFETY: the guard exclusively owns this live connection. Lowering its
        // value-size limit makes full-value materialization fail deterministically.
        unsafe {
            rusqlite::ffi::sqlite3_limit(
                conn.handle(),
                rusqlite::ffi::SQLITE_LIMIT_LENGTH,
                64 * 1024,
            );
        }
    }
    // Sizing and a small read of the chunked body and of the legacy array row
    // (through `blob_open`) never build a whole-body value.
    for (message, job) in [("one", &job), ("legacy", &legacy)] {
        assert_eq!(
            app.retained_attachment_asset(GROUP, message, &format!("source-{message}"), 0, 12)
                .unwrap()
                .unwrap()
                .byte_count,
            bytes.len() as u64,
        );
        assert_eq!(
            app.read_retained_attachment(&job.reference, 12, 1024 * 1024, 17)
                .unwrap()
                .unwrap()
                .as_slice(),
            &[7; 17]
        );
    }
}

fn request_body(store: &SqliteAppStorage, message: &str, hash: [u8; 32]) -> AttachmentDemand {
    let mut event = source(message);
    event.tags[0][2] = format!("x {}", hex::encode(hash));
    store.record_app_event(&event).unwrap();
    let mut selection = selected(message);
    selection.slot = serde_json::to_value(&event.tags[0]).unwrap();
    store
        .request_attachment_acquisition(GROUP, &selection, hash, 11)
        .unwrap()
}

/// Request and claim one slot whose source declares `bytes` as its plaintext.
fn claim_body(store: &SqliteAppStorage, message: &str, bytes: &[u8]) -> AttachmentAcquisition {
    let AttachmentDemand::Requested(reference) =
        request_body(store, message, Sha256::digest(bytes).into())
    else {
        panic!("missing demand")
    };
    claim(store, &reference, 11, 100)
}

#[test]
fn attachment_publication_never_holds_more_than_one_chunk_in_a_sqlite_value() {
    const CHUNK: usize = ATTACHMENT_STAGING_CHUNK_BYTES;
    let (store, app) = memory();
    seed(&store, "array");
    seed(&store, "chunked");
    let array: Vec<u8> = (0..CHUNK).map(|i| (i % 251) as u8).collect();
    let chunked: Vec<u8> = (0..3 * CHUNK + 5).map(|i| (i % 241) as u8).collect();
    let array_job = claim_body(&app, "array", &array);
    let chunked_job = claim_body(&app, "chunked", &chunked);
    {
        let conn = store.lock().unwrap();
        // SAFETY: the guard exclusively owns this live connection. Any value
        // longer than one staging chunk, such as a whole-body zeroblob or
        // record, now fails deterministically instead of being allocated.
        unsafe {
            rusqlite::ffi::sqlite3_limit(
                conn.handle(),
                rusqlite::ffi::SQLITE_LIMIT_LENGTH,
                CHUNK as i32 + 1024,
            );
        }
    }
    for (job, body) in [(&array_job, &array), (&chunked_job, &chunked)] {
        assert_eq!(
            app.complete_attachment_acquisition(job, body, 12, 1 << 30)
                .unwrap(),
            AttachmentPublishResult::Published
        );
    }
    let (files, chunks): (i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT (SELECT count(*) FROM retained_attachment_files WHERE completed=1),
                    (SELECT count(*) FROM retained_attachment_chunks)",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    // One staging chunk stays an array row; a larger body is one sealed file.
    assert_eq!((files, chunks), (1, 4));
    assert_eq!(
        app.retained_attachment_byte_count().unwrap(),
        (array.len() + chunked.len()) as u64
    );
    for (message, body) in [("array", &array), ("chunked", &chunked)] {
        let asset = app
            .retained_attachment_asset(GROUP, message, &format!("source-{message}"), 0, 12)
            .unwrap()
            .unwrap();
        assert_eq!(asset.byte_count, body.len() as u64);
        for (offset, len) in [(0, 17), (CHUNK - 6, 20), (body.len() - 3, 3)] {
            assert_eq!(
                app.read_retained_attachment(&asset.reference, 12, offset as u64, len)
                    .unwrap()
                    .unwrap()
                    .as_slice(),
                &body[offset..(offset + len).min(body.len())]
            );
        }
    }
    assert!(app.remove_local_attachment(GROUP, "chunked", 0).unwrap());
    assert_eq!(
        app.retained_attachment_byte_count().unwrap(),
        array.len() as u64
    );
    let bodies: i64 = scalar(
        &store,
        "SELECT (SELECT count(*) FROM attachment_chunk_bodies)+(SELECT count(*) FROM retained_attachment_chunks)",
        [],
    );
    assert_eq!(bodies, 0);
}

#[test]
fn chunk_publication_failing_mid_body_commits_nothing() {
    let (store, app) = memory();
    seed(&store, "one");
    let body: Vec<u8> = (0..3 * ATTACHMENT_STAGING_CHUNK_BYTES + 5)
        .map(|i| (i % 239) as u8)
        .collect();
    let job = claim_body(&app, "one", &body);
    sql(
        &store,
        "CREATE TEMP TRIGGER fail_second_chunk BEFORE INSERT ON main.retained_attachment_chunks
         WHEN NEW.offset>0 BEGIN SELECT RAISE(ABORT,'injected chunk failure'); END;",
    );
    assert_failed_with(
        app.complete_attachment_acquisition(&job, &body, 12, 1 << 30),
        "injected chunk failure",
    );
    let rows: i64 = scalar(
        &store,
        "SELECT (SELECT count(*) FROM retained_attachment_bytes)
              + (SELECT count(*) FROM retained_attachment_files)
              + (SELECT count(*) FROM attachment_chunk_bodies)
              + (SELECT count(*) FROM retained_attachment_chunks)",
        [],
    );
    assert_eq!(rows, 0);
    assert_eq!(app.retained_attachment_byte_count().unwrap(), 0);
    // The rolled-back attempt still owns its lease and publishes once the
    // fault is gone.
    sql(&store, "DROP TRIGGER temp.fail_second_chunk");
    assert_eq!(
        app.complete_attachment_acquisition(&job, &body, 12, 1 << 30)
            .unwrap(),
        AttachmentPublishResult::Published
    );
    assert_eq!(
        app.retained_attachment_byte_count().unwrap(),
        body.len() as u64
    );
}

#[test]
fn attachment_policy_park_resumes_on_readmission_but_terminal_failure_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::raw([0x32; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    seed(&store, "one");
    let reference = request(&store.app_storage(), "one");
    sql(&store, "UPDATE account_groups SET pending_confirmation=1");
    assert_no_claim(&store.app_storage(), &reference, 11, 20);
    assert!(
        store
            .app_storage()
            .due_attachment_acquisitions(11, 64)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        acquisition_status(&store.app_storage(), &reference).state,
        AttachmentAcquisitionState::Parked,
    );
    assert_eq!(
        store
            .app_storage()
            .request_attachment_acquisition(GROUP, &selected("one"), digest(), 11)
            .unwrap(),
        AttachmentDemand::Unavailable,
    );
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    sql(&store, "UPDATE account_groups SET pending_confirmation=0");
    assert_eq!(request(&app, "one"), reference);
    assert_eq!(
        app.due_attachment_acquisitions(11, 64).unwrap(),
        vec![reference.clone()]
    );
    let job = claim(&app, &reference, 11, 20);
    assert!(app.fail_attachment_acquisition(&job, None).unwrap());
    assert_eq!(request(&app, "one"), reference);
    assert!(app.due_attachment_acquisitions(11, 64).unwrap().is_empty());
    assert_eq!(
        acquisition_status(&app, &reference).state,
        AttachmentAcquisitionState::Blocked
    );
    assert!(app.retry_attachment_acquisition(&reference, 12).unwrap());
    assert_eq!(
        app.due_attachment_acquisitions(12, 64).unwrap(),
        vec![reference]
    );
}

#[test]
fn attachment_background_demand_tracks_sources_and_acceptance() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "one");
    let pending = || {
        store
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM attachment_worker_demand", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
    };
    assert_eq!(pending(), 1);
    sql(
        &store,
        "DELETE FROM attachment_worker_demand;
        UPDATE account_groups SET pending_confirmation=1;",
    );
    seed(&store, "two");
    assert_eq!(pending(), 0, "pending invitations never auto-download");
    sql(&store, "UPDATE account_groups SET pending_confirmation=0;");
    assert_eq!(
        pending(),
        2,
        "acceptance discovers retained history without opening a screen"
    );
    sql(&store, "DELETE FROM app_events;");
    assert_eq!(pending(), 0);
}

#[test]
fn attachment_worker_acknowledgement_cannot_lose_source_updates_and_removal_stays_suppressed() {
    let (store, app) = memory();
    seed(&store, "one");
    let first = app.attachment_worker_demands(1).unwrap().pop().unwrap();
    // A repair can recreate the same slot while the caller holds a work item.
    sql(
        &store,
        "UPDATE attachment_history SET timeline_at=timeline_at+1;",
    );
    app.acknowledge_attachment_worker_demand(&first).unwrap();
    let next = app.attachment_worker_demands(1).unwrap().pop().unwrap();
    assert_eq!(next.entry.source_epoch, Some(3));
    app.remove_local_attachment(GROUP, "one", 0).unwrap();
    assert_eq!(
        app.request_attachment_acquisition(GROUP, &next.entry, digest(), 11)
            .unwrap(),
        AttachmentDemand::Suppressed
    );
    app.acknowledge_attachment_worker_demand(&next).unwrap();
    assert!(app.attachment_worker_demands(32).unwrap().is_empty());
    // Routine account saves must not enqueue the whole retained history again.
    sql(&store, "UPDATE account_groups SET updated_at=updated_at+1;");
    assert!(app.attachment_worker_demands(32).unwrap().is_empty());
}

#[test]
fn attachment_worker_pending_demand_survives_encrypted_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("worker.sqlite");
    let key = SqlCipherKey::raw([0x23; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    for i in 0..35 {
        seed(&store, &format!("{i:064x}"));
    }
    let app = store.app_storage();
    for limit in [0, ATTACHMENT_ACQUISITION_BATCH_LIMIT + 1] {
        assert_failed_with(
            app.attachment_worker_demands(limit),
            "invalid attachment demand limit",
        );
    }
    assert_eq!(app.attachment_worker_demands(32).unwrap().len(), 32);
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    for demand in app.attachment_worker_demands(32).unwrap() {
        app.acknowledge_attachment_worker_demand(&demand).unwrap();
    }
    assert_eq!(app.attachment_worker_demands(32).unwrap().len(), 3);
}

#[test]
fn attachment_startup_reclaims_only_abandoned_attempts_in_bounded_batches() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("resume.sqlite");
    let key = SqlCipherKey::raw([0x22; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    for name in ["active", "second", "retry", "ready", "blocked"] {
        seed(&store, name);
    }
    let active = request(&app, "active");
    let old = claim(&app, &active, 12, 1200);
    let second = request(&app, "second");
    claim(&app, &second, 12, 1200);
    let retry = request(&app, "retry");
    let job = claim(&app, &retry, 12, 1200);
    app.fail_attachment_acquisition(&job, Some(100)).unwrap();
    let ready = request(&app, "ready");
    publish(&app, &ready);
    let blocked = request(&app, "blocked");
    let job = claim(&app, &blocked, 12, 1200);
    app.fail_attachment_acquisition(&job, None).unwrap();
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    for limit in [0, ATTACHMENT_ACQUISITION_BATCH_LIMIT + 1] {
        assert_failed_with(
            app.resume_attachment_acquisitions(13, limit),
            "invalid attachment resume limit",
        );
    }
    // Two abandoned attempts, reclaimed one batch of one at a time.
    assert_eq!(app.resume_attachment_acquisitions(13, 1).unwrap(), 1);
    assert_eq!(app.resume_attachment_acquisitions(13, 1).unwrap(), 1);
    assert_eq!(app.resume_attachment_acquisitions(13, 1).unwrap(), 0);
    let mut due = app.due_attachment_acquisitions(13, 64).unwrap();
    due.sort_by(|a, b| a.token.cmp(&b.token));
    let mut expected = vec![active.clone(), second];
    expected.sort_by(|a, b| a.token.cmp(&b.token));
    assert_eq!(due, expected);
    assert_completion(&app, &old, 13, 10000, AttachmentPublishResult::Superseded);
    let new = claim(&app, &active, 13, 100);
    assert_completion(&app, &new, 13, 10000, AttachmentPublishResult::Published);
    assert_eq!(acquisition_status(&app, &retry).due, Some(100));
    assert_eq!(
        acquisition_status(&app, &blocked).state,
        AttachmentAcquisitionState::Blocked
    );
    assert_read(&app, &ready);
}

/// Worker admission as the app hands it to readmission: room for a download
/// of up to `limit` bytes less its recorded checkpoint, as one threshold.
fn admission(reserve: u64, free: u64, limit: u64) -> ReadmitAdmission {
    match free
        .checked_sub(reserve)
        .and_then(|available| media_store::DiskPolicy::checkpoint_needed(limit, available))
    {
        Some(needed) => ReadmitAdmission {
            checkpointed_at_least: needed,
            uncheckpointed: needed == 0,
        },
        None => ReadmitAdmission::NONE,
    }
}

fn partial_identity(total: u64) -> AttachmentPartialIdentity {
    AttachmentPartialIdentity {
        ciphertext_digest: [1; 32],
        locator_digest: [2; 32],
        etag: "\"v1\"".into(),
        total,
    }
}

fn partial_usage(store: &SqliteAccountStorage) -> u64 {
    store
        .lock()
        .unwrap()
        .query_row(
            "SELECT coalesce(sum(received),0) FROM attachment_partial",
            [],
            |r| nonnegative(r, 0),
        )
        .unwrap()
}
#[test]
fn attachment_partial_reopen_preserves_prefix_and_fences_old_attempts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partial.sqlite");
    let key = SqlCipherKey::raw([0x21; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    seed(&store, "one");
    let asset = request(&app, "one");
    let old = claim(&app, &asset, 12, 100);
    let identity = partial_identity(10);
    assert!(checkpoint(&app, &old, &identity, 0, b"abc", 12).unwrap());
    let wire = app
        .load_attachment_partial(&old, 12, 10, None)
        .unwrap()
        .unwrap()
        .wire_file;
    assert!(
        !app.record_attachment_partial(&old, &identity, &wire, 3, 12)
            .unwrap(),
        "a record that does not grow the checkpoint"
    );
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    app.resume_attachment_acquisitions(13, 64).unwrap();
    let job = claim(&app, &asset, 13, 100);
    assert!(
        !app.record_attachment_partial(&old, &identity, &wire, 6, 13)
            .unwrap(),
        "the reclaimed attempt cannot grow the checkpoint"
    );
    assert!(
        app.load_attachment_partial(&old, 13, 10, None)
            .unwrap()
            .is_none(),
        "the reclaimed attempt cannot resume the prefix"
    );
    assert!(
        !app.clear_attachment_partial(&old, 13, None)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        app.load_attachment_partial(&job, 13, 10, None)
            .unwrap()
            .unwrap()
            .received,
        3
    );
    assert!(checkpoint(&app, &job, &identity, 3, b"def", 13).unwrap());
    assert_eq!(
        app.load_attachment_partial(&job, 13, 10, None)
            .unwrap()
            .unwrap()
            .received,
        6
    );
    app.remove_local_attachment(GROUP, "one", 0).unwrap();
    assert_eq!(partial_usage(&store), 0);
    assert!(!checkpoint(&app, &job, &identity, 0, b"late", 13).unwrap());
}
/// A checkpoint append the database has no room to record (`SQLITE_FULL`)
/// reaches the media store as a full disk, which the app parks on, and the
/// store cuts the appended bytes off again: the recorded length and the
/// file both stay where they were.
#[test]
fn a_checkpoint_append_on_a_full_database_reports_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let (store, app) = memory();
    let media = media_store::MediaStore::new(
        dir.path().join(media_store::MEDIA_DIRECTORY),
        crate::SqliteMediaCatalog::new(app.clone()),
    );
    seed(&store, "full");
    let asset = request(&app, "full");
    let job = claim(&app, &asset, 12, 100);
    let target = app.attachment_checkpoint(&job, partial_identity(10), || 12);
    assert!(media.checkpoint_append(&target, 0, b"abc").unwrap());
    // Recording the length needs more pages than the database may grow.
    sql(
        &store,
        "CREATE TABLE filler(b BLOB);
         CREATE TRIGGER fill_on_record AFTER UPDATE OF received ON attachment_partial
         BEGIN INSERT INTO filler VALUES(zeroblob(1048576)); END;",
    );
    app.limit_database_pages_for_test(16).unwrap();
    assert_eq!(
        media.checkpoint_append(&target, 3, b"defg"),
        Err(media_store::MediaError::Capacity)
    );
    app.limit_database_pages_for_test(1 << 30).unwrap();
    let part = app
        .load_attachment_partial(&job, 12, 10, None)
        .unwrap()
        .unwrap();
    assert_eq!(part.received, 3);
    assert_eq!(
        std::fs::metadata(media.wire_path(&part.wire_file))
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn attachment_partial_record_rollback_and_terminal_cleanup() {
    let (store, app, a) = requested("one");
    let job = claim(&app, &a, 12, 100);
    let identity = partial_identity(10);
    assert!(checkpoint(&app, &job, &identity, 0, b"abcdef", 12).unwrap());
    // A record that fails leaves the recorded length where it was.
    sql(
        &store,
        "CREATE TRIGGER refuse_record BEFORE UPDATE OF received ON attachment_partial BEGIN SELECT RAISE(ABORT,'injected'); END;",
    );
    assert_failed_with(checkpoint(&app, &job, &identity, 6, b"xyz", 12), "injected");
    assert_eq!(
        app.load_attachment_partial(&job, 12, 10, None)
            .unwrap()
            .unwrap()
            .received,
        6
    );
    sql(&store, "DROP TRIGGER refuse_record;");
    // A terminal failure releases the checkpoint row (its wire file follows
    // through the media sweep).
    app.fail_attachment_acquisition(&job, None).unwrap();
    assert_eq!(partial_usage(&store), 0);
    let rows: i64 = scalar(&store, "SELECT count(*) FROM attachment_partial", []);
    assert_eq!(rows, 0);
}
#[test]
fn attachment_partial_expiry_is_bounded_and_shrinking_limit_discards() {
    let (store, app) = memory();
    for name in ["one", "two"] {
        seed(&store, name);
        let asset = request(&app, name);
        let job = claim(&app, &asset, 12, 100000);
        assert!(checkpoint(&app, &job, &partial_identity(10), 0, b"abc", 12).unwrap());
    }
    assert_eq!(partial_usage(&store), 6);
    assert_eq!(app.prune_attachment_partials(86412, 1).unwrap(), 1);
    assert_eq!(app.prune_attachment_partials(86412, 1).unwrap(), 1);
    assert_eq!(partial_usage(&store), 0);
    seed(&store, "three");
    let asset = request(&app, "three");
    let job = claim(&app, &asset, 12, 100);
    assert!(checkpoint(&app, &job, &partial_identity(10), 0, b"abc", 12).unwrap());
    assert_eq!(partial_usage(&store), 3);
    assert!(
        app.load_attachment_partial(&job, 12, 9, None)
            .unwrap()
            .is_none()
    );
    assert_eq!(partial_usage(&store), 0);
}

#[test]
fn attachment_partial_locator_mismatch_does_not_discard_the_checkpoint() {
    let (store, app, asset) = requested("one");
    let job = claim(&app, &asset, 12, 100);
    let identity = partial_identity(10);
    assert!(checkpoint(&app, &job, &identity, 0, b"abc", 12).unwrap());
    assert!(
        app.load_attachment_partial(&job, 12, 10, Some((&[1; 32], &[3; 32])))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        partial_usage(&store),
        3,
        "a mismatched locator must not discard the checkpoint"
    );
    assert_eq!(
        app.load_attachment_partial(&job, 12, 10, Some((&[1; 32], &[2; 32])))
            .unwrap()
            .unwrap()
            .received,
        3,
        "the matching locator resumes it"
    );
}

#[test]
fn attachment_partial_cleanup_is_locator_ciphertext_and_attempt_scoped() {
    let (store, app, asset) = requested("one");
    let old = claim(&app, &asset, 12, 100);
    let identity = partial_identity(10);
    assert!(checkpoint(&app, &old, &identity, 0, b"abc", 12).unwrap());
    for pair in [([1; 32], [3; 32]), ([4; 32], [2; 32])] {
        assert!(
            !app.clear_attachment_partial(&old, 12, Some((&pair.0, &pair.1)))
                .unwrap()
                .is_some()
        );
        assert_eq!(partial_usage(&store), 3);
    }
    app.resume_attachment_acquisitions(13, 64).unwrap();
    let current = claim(&app, &asset, 13, 100);
    assert!(
        !app.clear_attachment_partial(&old, 13, Some((&[1; 32], &[2; 32])))
            .unwrap()
            .is_some()
    );
    assert_eq!(partial_usage(&store), 3);
    assert!(
        app.clear_attachment_partial(&current, 13, Some((&[1; 32], &[2; 32])))
            .unwrap()
            .is_some()
    );
    assert_eq!(partial_usage(&store), 0);
    // Whole-job cleanup clears whatever checkpoint the job holds and hands
    // back its wire file once, for the store to unlink.
    assert!(checkpoint(&app, &current, &identity, 0, b"abc", 13).unwrap());
    let wire = app
        .load_attachment_partial(&current, 13, u64::MAX, None)
        .unwrap()
        .unwrap()
        .wire_file;
    assert_eq!(
        app.clear_attachment_partial(&current, 13, None).unwrap(),
        Some(wire)
    );
    assert_eq!(partial_usage(&store), 0);
    assert_eq!(
        app.clear_attachment_partial(&current, 13, None).unwrap(),
        None
    );
}

#[test]
fn attachment_local_metadata_is_read_only_and_follows_byte_visibility() {
    let (store, app) = memory();
    seed(&store, "one");
    let lookup = |now| {
        app.retained_attachment_asset(GROUP, "one", "source-one", 0, now)
            .unwrap()
    };
    assert!(lookup(12).is_none());
    assert!(app.due_attachment_acquisitions(12, 64).unwrap().is_empty());
    let reference = request(&app, "one");
    assert!(lookup(12).is_none());
    publish(&app, &reference);
    let asset = lookup(12).expect("published bytes must be discoverable without requesting them");
    assert_eq!(asset.reference, reference);
    assert_eq!(asset.byte_count, BODY.len() as u64);
    assert!(
        app.retained_attachment_asset(GROUP, "one", "obsolete-source", 0, 12)
            .unwrap()
            .is_none()
    );
    assert!(
        app.retained_attachment_asset(GROUP, "one", "source-one", 1, 12)
            .unwrap()
            .is_none()
    );
    sql(&store, "UPDATE app_events SET retention_expires_at=20");
    assert!(lookup(19).is_some());
    assert!(lookup(20).is_none());
    assert!(!body_visible(&app, &reference, 20, 1));
    sql(&store, "UPDATE app_events SET retention_expires_at=NULL");
    app.remove_local_attachment(GROUP, "one", 0).unwrap();
    assert!(lookup(12).is_none());
    assert!(!body_visible(&app, &reference, 12, 1));
}

#[test]
fn attachment_asset_opaque_references_are_bounded_and_store_scoped() {
    let (store, app, reference) = requested("one");
    publish(&app, &reference);
    let opaque = reference.to_opaque();
    assert_eq!(AttachmentAssetRef::from_opaque(&opaque).unwrap(), reference);
    for input in [
        "".to_owned(),
        "x".repeat(1000),
        opaque.replacen("1:", "2:", 1),
        opaque.replace(':', "/"),
        format!("{opaque}:extra"),
    ] {
        assert!(AttachmentAssetRef::from_opaque(&input).is_err());
    }
    let other = SqliteAccountStorage::in_memory().unwrap();
    assert!(!body_visible(&other.app_storage(), &reference, 12, 1));
    sql(
        &store,
        "UPDATE chat_presentation_meta SET store_epoch=randomblob(16)",
    );
    assert!(!body_visible(&app, &reference, 12, 1));
    assert!(
        app.retained_attachment_asset(GROUP, "one", "source-one", 0, 12)
            .unwrap()
            .is_none()
    );
}

#[test]
fn attachment_cancellation_is_durable_and_only_explicit_retry_readmits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cancel.db");
    let key = SqlCipherKey::raw([0x31; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    seed(&store, "cancel");
    let reference = request(&store.app_storage(), "cancel");
    let old = claim(&store.app_storage(), &reference, 12, 100);
    assert!(
        store
            .app_storage()
            .cancel_attachment_acquisition(&reference)
            .unwrap(),
        "cancel must persist user intent"
    );
    assert_completion(
        &store.app_storage(),
        &old,
        13,
        10000,
        AttachmentPublishResult::Superseded,
    );
    drop(store);
    let store = SqliteAccountStorage::open_encrypted(&path, &key)
        .unwrap()
        .app_storage();
    request(&store, "cancel");
    store.resume_attachment_acquisitions(200, 64).unwrap();
    assert!(
        store
            .due_attachment_acquisitions(200, 64)
            .unwrap()
            .is_empty()
    );
    assert!(store.retry_attachment_acquisition(&reference, 201).unwrap());
    assert!(
        store
            .claim_attachment_acquisition(&reference, 201, 300)
            .unwrap()
            .is_some()
    );
}

fn policy(automatic: bool, limit: u64) -> AttachmentDownloadPolicy {
    AttachmentDownloadPolicy {
        automatic,
        retained_bytes: 10000,
        disk_reserve: 0,
        transfer_limit: limit,
    }
}
fn transfer(store: &SqliteAppStorage, message: &str, automatic: bool) -> AttachmentTransferStatus {
    store
        .attachment_transfer_status(
            GROUP,
            message,
            &format!("source-{message}"),
            0,
            20,
            automatic,
        )
        .unwrap()
        .unwrap()
}
#[test]
fn cancellation_preserves_partial_until_expiry_and_never_removes_ready_bytes() {
    let (store, app, asset) = requested("partial");
    let job = claim(&app, &asset, 12, 100);
    checkpoint(&app, &job, &partial_identity(10), 0, b"abc", 12).unwrap();
    assert_eq!(partial_usage(&store), 3);
    app.cancel_attachment_acquisition(&asset).unwrap();
    assert_eq!(partial_usage(&store), 3);
    assert_transfer(&app, "partial", true, AttachmentTransferState::Cancelled);
    app.set_attachment_download_policy(&policy(false, 64), 13)
        .unwrap();
    app.set_attachment_download_policy(&policy(true, 128), 14)
        .unwrap();
    assert_transfer(&app, "partial", true, AttachmentTransferState::Cancelled);
    assert!(candidates(&app, 20, true).is_empty());
    app.prune_attachment_partials(12 + 24 * 3600 + 1, 64)
        .unwrap();
    assert_eq!(partial_usage(&store), 0);
    app.explicitly_retry_attachment(&asset, 20).unwrap();
    let job = claim(&app, &asset, 20, 100);
    assert_completion(&app, &job, 21, 10000, AttachmentPublishResult::Published);
    assert!(!app.cancel_attachment_acquisition(&asset).unwrap());
    assert_transfer(&app, "partial", true, AttachmentTransferState::Ready);
    assert_eq!(
        &*app
            .read_retained_attachment(&asset, 21, 0, 100)
            .unwrap()
            .unwrap(),
        BODY
    );
}
#[test]
fn disabled_policy_fences_automatic_completion_but_preserves_promoted_explicit_work() {
    let (store, app) = memory();
    for m in ["automatic", "explicit"] {
        seed(&store, m);
    }
    let automatic = request(&app, "automatic");
    let explicit = request(&app, "explicit");
    let automatic_job = claim(&app, &automatic, 12, 100);
    let explicit_job = claim(&app, &explicit, 12, 100);
    // Promotion must preserve an already-running attempt, not start a duplicate.
    app.explicitly_retry_attachment(&explicit, 13).unwrap();
    app.set_attachment_download_policy(&policy(false, 64), 14)
        .unwrap();
    assert!(
        !app.attachment_transfer_is_active(&automatic_job, 15)
            .unwrap()
    );
    assert!(
        app.attachment_transfer_is_active(&explicit_job, 15)
            .unwrap()
    );
    assert_transfer(&app, "automatic", false, AttachmentTransferState::Paused);
    assert_completion(
        &app,
        &automatic_job,
        15,
        10000,
        AttachmentPublishResult::Superseded,
    );
    assert_completion(
        &app,
        &explicit_job,
        15,
        10000,
        AttachmentPublishResult::Published,
    );
    assert!(candidates(&app, 20, false).is_empty());
    assert_eq!(
        app.attachment_download_policy(&policy(true, 100)).unwrap(),
        policy(false, 64)
    );
}
#[test]
fn cap_increase_readmits_size_failures_but_not_integrity_or_cancelled_work() {
    let (store, app) = memory();
    for m in ["size", "integrity", "cancel"] {
        seed(&store, m);
        let asset = request(&app, m);
        let job = claim(&app, &asset, 12, 100);
        match m {
            "size" => app.block_attachment_size_policy(&job, 64, 13).unwrap(),
            "integrity" => {
                app.fail_attachment_acquisition(&job, None).unwrap();
            }
            _ => {
                // Size-blocked first, so only the cancellation keeps it out.
                app.block_attachment_size_policy(&job, 64, 13).unwrap();
                app.cancel_attachment_acquisition(&asset).unwrap();
            }
        }
    }
    app.set_attachment_download_policy(&policy(true, 64), 13)
        .unwrap();
    assert!(candidates(&app, 20, true).is_empty());
    app.set_attachment_download_policy(&policy(true, 128), 14)
        .unwrap();
    assert_eq!(candidates(&app, 20, true), vec![request(&app, "size")]);
    assert_transfer(&app, "integrity", true, AttachmentTransferState::Failed);
    assert_transfer(&app, "cancel", true, AttachmentTransferState::Cancelled);
    // The cancelled job stays parked off the due index the readmission seeks.
    let cancelled: (i64, Option<i64>, Option<i64>) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT state,due,size_blocked_max FROM attachment_acquisition WHERE message_id_hex='cancel'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(cancelled, (4, None, Some(64)));
}
#[test]
fn progress_is_monotonic_per_http_generation_and_fenced_by_attempt() {
    let (_store, app, asset) = requested("progress");
    let job = claim(&app, &asset, 12, 100);
    let update = |now, received, total, reset| {
        app.update_attachment_progress(&job, now, 1, received, total, reset)
            .unwrap()
    };
    assert!(update(13, 8, Some(12), true));
    assert!(!update(13, 7, Some(12), false));
    let first = transfer(&app, "progress", true);
    assert_eq!((first.attempt, first.received), (1, 8));
    assert!(update(14, 0, None, true));
    assert!(update(14, 12, Some(12), false));
    app.update_attachment_phase(&job, 15, 2).unwrap();
    let second = transfer(&app, "progress", true);
    assert_eq!((second.attempt, second.received), (2, 12));
    assert_eq!(second.state, AttachmentTransferState::VerifyingCiphertext);
    app.cancel_attachment_acquisition(&asset).unwrap();
    assert!(!app.update_attachment_phase(&job, 16, 4).unwrap());
    assert!(!update(16, 0, None, true));
}
#[test]
fn explicit_then_recent_candidates_precede_backfill() {
    let (store, app) = memory();
    for (m, t) in [("old", 1), ("new", 30), ("explicit", 2)] {
        seed(&store, m);
        execute(
            &store,
            "UPDATE attachment_history SET received_at=?2 WHERE message_id_hex=?1",
            params![m, t],
        );
        request(&app, m);
    }
    let explicit = request(&app, "explicit");
    app.explicitly_retry_attachment(&explicit, 12).unwrap();
    assert_eq!(
        candidates(&app, 20, true),
        vec![explicit, request(&app, "new"), request(&app, "old")]
    );
}
#[test]
fn stale_download_again_does_not_clear_removal_and_valid_request_is_explicit() {
    let (store, app) = memory();
    seed(&store, "removed");
    request(&app, "removed");
    app.remove_local_attachment(GROUP, "removed", 0).unwrap();
    let mut stale = selected("removed");
    stale.source_epoch = Some(4);
    assert!(matches!(
        app.request_attachment_download_again(GROUP, &stale, digest(), 12)
            .unwrap(),
        AttachmentDemand::Unavailable
    ));
    assert_transfer(&app, "removed", true, AttachmentTransferState::Removed);
    let AttachmentDemand::Requested(asset) = app
        .request_attachment_download_again(GROUP, &selected("removed"), digest(), 13)
        .unwrap()
    else {
        panic!("request missing")
    };
    assert_eq!(candidates(&app, 20, false), vec![asset]);
}

#[test]
fn attachment_promoted_explicit_transfer_retries_with_full_limit_after_old_cap() {
    let (_store, app, asset) = requested("promoted");
    let job = claim(&app, &asset, 12, 100);
    app.explicitly_retry_attachment(&asset, 13).unwrap();
    app.block_attachment_size_policy(&job, 64, 14).unwrap();
    assert_eq!(candidates(&app, 20, false), vec![asset]);
    assert_transfer(&app, "promoted", false, AttachmentTransferState::Queued);
}

#[test]
fn attachment_retry_claim_resets_progress_before_any_response_body() {
    let (_store, app, asset) = requested("retry-progress");
    let old = claim(&app, &asset, 12, 100);
    app.update_attachment_progress(&old, 13, 1, 8, Some(12), true)
        .unwrap();
    let previous = transfer(&app, "retry-progress", true);
    app.fail_attachment_acquisition(&old, Some(14)).unwrap();
    let current = claim(&app, &asset, 14, 100);
    let claimed = transfer(&app, "retry-progress", true);
    assert_eq!(claimed.state, AttachmentTransferState::Downloading);
    assert!(
        claimed.attempt > previous.attempt,
        "claim must identify the new attempt before HTTP starts"
    );
    assert_eq!((claimed.received, claimed.total), (0, None));
    app.update_attachment_progress(&current, 15, 1, 8, Some(12), true)
        .unwrap();
    let resumed = transfer(&app, "retry-progress", true);
    assert_eq!(
        resumed.attempt, claimed.attempt,
        "first body belongs to the claimed generation"
    );
    assert_eq!(resumed.received, 8);
    app.update_attachment_progress(&current, 16, 1, 0, None, true)
        .unwrap();
    assert!(
        transfer(&app, "retry-progress", true).attempt > resumed.attempt,
        "locator fallback explicitly resets generation"
    );
}

/// Each bound `AttachmentDownloadPolicy::validate` enforces refuses the
/// policy and leaves the stored one unchanged.
#[test]
fn attachment_policy_rejects_each_invalid_bound_without_mutating() {
    let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
    let original = policy(true, 64);
    store.set_attachment_download_policy(&original, 12).unwrap();
    let max = MAX_RETAINED_ATTACHMENT_BYTES as u64;
    for (name, invalid) in [
        (
            "quota below the transfer limit",
            AttachmentDownloadPolicy {
                retained_bytes: 63,
                ..original.clone()
            },
        ),
        (
            "quota past SQLite's integer range",
            AttachmentDownloadPolicy {
                retained_bytes: i64::MAX as u64 + 1,
                ..original.clone()
            },
        ),
        (
            "disk reserve past the bound",
            AttachmentDownloadPolicy {
                disk_reserve: (i64::MAX as u64) - 4 * max + 1,
                ..original.clone()
            },
        ),
        ("zero transfer limit", policy(false, 0)),
        (
            "transfer limit past one retained body",
            AttachmentDownloadPolicy {
                retained_bytes: max + 1,
                ..policy(true, max + 1)
            },
        ),
    ] {
        assert_failed_with(
            store.set_attachment_download_policy(&invalid, 13),
            "invalid attachment download policy",
        );
        assert_eq!(
            store
                .attachment_download_policy(&policy(false, 10))
                .unwrap(),
            original,
            "{name}"
        );
    }
}

#[test]
fn attachment_transfer_snapshot_does_not_take_the_writer_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot.sqlite");
    let key = SqlCipherKey::raw([0x51; 32]);
    let options = crate::SqliteStorageOptions {
        busy_timeout_ms: 0,
        ..Default::default()
    };
    let store =
        SqliteAccountStorage::open_encrypted_with_options(&path, &key, options.clone()).unwrap();
    let app = store.app_storage();
    seed(&store, "snapshot");
    request(&app, "snapshot");
    let other = SqliteAccountStorage::open_encrypted_with_options(&path, &key, options).unwrap();
    let conn = other.lock().unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    let frame =
        app.attachment_transfer_snapshot(GROUP, &[("snapshot", "source-snapshot", 0)], 20, true);
    let single = app.attachment_transfer_status(GROUP, "snapshot", "source-snapshot", 0, 20, true);
    conn.execute_batch("ROLLBACK").unwrap();
    assert!(
        frame.is_ok(),
        "read snapshot must coexist with a separate WAL writer: {frame:?}"
    );
    assert!(
        single.is_ok(),
        "single read must coexist with a separate WAL writer: {single:?}"
    );
}

#[test]
fn attachment_transfer_candidates_seek_past_future_backoff() {
    use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measure};
    let _guard = QUERY_MEASUREMENT.lock().unwrap();
    let (store, app, ready) = requested("future");
    store.lock().unwrap().execute_batch("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<20000)
        INSERT INTO attachment_acquisition(token,group_id_hex,message_id_hex,attachment_index,source_message_id_hex,source_epoch,slot_json,plaintext_digest,due,explicit_request)
        SELECT randomblob(16),group_id_hex,message_id_hex,i,source_message_id_hex,source_epoch,slot_json,plaintext_digest,100000,1
        FROM attachment_acquisition CROSS JOIN n WHERE attachment_index=0;").unwrap();
    for automatic in [true, false] {
        app.explicitly_retry_attachment(&ready, 11).unwrap();
        let (result, steps) = measure(&store, || {
            app.attachment_transfer_candidates(20, 32, automatic)
                .unwrap()
        });
        assert_eq!(result, vec![ready.clone()]);
        assert!(
            steps < 500,
            "future backoff must be skipped by a range seek: {steps}"
        );
    }
}

#[test]
fn attachment_partial_forward_progress_resets_backoff_but_replay_does_not() {
    let (store, app, asset) = requested("slow");
    let job = claim(&app, &asset, 12, 100);
    let identity = partial_identity(12);
    checkpoint(&app, &job, &identity, 0, b"abcd", 13).unwrap();
    execute(
        &store,
        "UPDATE attachment_acquisition SET attempts=9 WHERE token=?1",
        [&asset.token],
    );
    checkpoint(&app, &job, &identity, 0, b"abcd", 14).unwrap();
    assert_eq!(acquisition_status(&app, &asset).attempts, 9);
    checkpoint(&app, &job, &identity, 4, b"ef", 15).unwrap();
    assert_eq!(
        acquisition_status(&app, &asset).attempts,
        1,
        "new resumable bytes must break a failure streak"
    );
}

#[test]
fn attachment_transfer_snapshot_reports_expiry_even_for_ready_rows() {
    let (store, app, asset) = requested("expiry");
    let job = claim(&app, &asset, 12, 100);
    app.complete_attachment_acquisition(&job, BODY, 13, 1000)
        .unwrap();
    sql(&store, "UPDATE app_events SET retention_expires_at=25");
    let AttachmentTransferFrame {
        rows,
        next_expiry: next,
        ..
    } = app
        .attachment_transfer_snapshot(GROUP, &[("expiry", "source-expiry", 0)], 20, true)
        .unwrap();
    assert_eq!(
        rows[0].as_ref().unwrap().state,
        AttachmentTransferState::Ready
    );
    assert_eq!(next, Some(25));
    let AttachmentTransferFrame {
        rows,
        next_expiry: next,
        ..
    } = app
        .attachment_transfer_snapshot(GROUP, &[("expiry", "source-expiry", 0)], 25, true)
        .unwrap();
    assert!(rows[0].is_none());
    assert_eq!(next, None);
}

fn automatic_request(
    store: &SqliteAppStorage,
    message: &str,
    allowed: bool,
) -> (Option<AttachmentTransferStatus>, bool) {
    store
        .request_automatic_attachment(
            GROUP,
            &selected(message),
            digest(),
            12,
            (&policy(true, 100), allowed),
        )
        .map(|(status, queued, _)| (status, queued))
        .unwrap()
}

#[test]
fn automatic_demand_preserves_acquisition_history_after_authoritative_bytes_are_lost() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::raw([0x34; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let messages = ["one", "two", "three", "four", "five", "six", "seven"];
    for message in messages {
        seed(&store, message);
        let (state, queued) = automatic_request(&store.app_storage(), message, true);
        assert!(queued);
        publish(&store.app_storage(), &state.unwrap().reference.unwrap());
    }
    // Remove the authoritative SQLCipher bytes, not the Android presentation cache.
    sql(&store, "DELETE FROM retained_attachment_bytes");
    assert_eq!(
        store
            .app_storage()
            .retained_attachment_byte_count()
            .unwrap(),
        0
    );
    store
        .app_storage()
        .rebuild_message_timeline_for_group(GROUP)
        .unwrap();
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key)
        .unwrap()
        .app_storage();
    for _ in 0..10 {
        for message in messages {
            let (state, queued) = automatic_request(&store, message, true);
            assert!(!queued);
            assert_eq!(
                state.unwrap().state,
                AttachmentTransferState::PreviouslyAcquiredUnavailable
            );
        }
        assert!(candidates(&store, 1000, true).is_empty());
    }
    let reference = request(&store, "one");
    assert!(store.explicitly_retry_attachment(&reference, 12).unwrap());
    publish(&store, &reference);
    assert_eq!(
        automatic_request(&store, "one", true).0.unwrap().state,
        AttachmentTransferState::Ready
    );
}

#[test]
fn automatic_demand_preserves_suppression_deadlines_and_policy() {
    let (store, app) = memory();
    seed(&store, "one");
    assert_eq!(
        automatic_request(&app, "one", false).0.unwrap().state,
        AttachmentTransferState::PolicyBlocked
    );
    assert!(app.due_attachment_acquisitions(12, 64).unwrap().is_empty());
    let (status, queued) = automatic_request(&app, "one", true);
    assert!(queued);
    let reference = status.unwrap().reference.unwrap();
    let job = claim(&app, &reference, 12, 100);
    app.fail_attachment_acquisition(&job, Some(50)).unwrap();
    for _ in 0..10 {
        let (status, queued) = automatic_request(&app, "one", true);
        assert!(!queued);
        assert_eq!(status.unwrap().retry_at, Some(50));
    }
    app.cancel_attachment_acquisition(&reference).unwrap();
    assert_eq!(
        automatic_request(&app, "one", true).0.unwrap().state,
        AttachmentTransferState::Cancelled
    );
    app.remove_attachment_reference(&reference).unwrap();
    assert_eq!(
        automatic_request(&app, "one", true).0.unwrap().state,
        AttachmentTransferState::Removed
    );
}

#[test]
fn automatic_network_budget_survives_progress_reopen_and_repeated_demand() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::raw([0x35; 32]);
    let mut store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    seed(&store, "one");
    let reference = automatic_asset(&store.app_storage(), "one");
    for attempt in 0..4 {
        let app = store.app_storage();
        let now = 12 + attempt;
        let job = claim(&app, &reference, now, 100);
        for _ in 0..2 {
            assert!(app.begin_attachment_network_attempt(&job, now).unwrap());
        }
        assert!(
            checkpoint(
                &store.app_storage(),
                &job,
                &partial_identity(100),
                attempt,
                b"x",
                now
            )
            .unwrap()
        );
        assert_eq!(acquisition_status(&app, &reference).attempts, 1);
        app.fail_attachment_acquisition(&job, Some(now + 1))
            .unwrap();
        for _ in 0..10 {
            assert!(!automatic_request(&app, "one", true).1);
        }
        store.close().unwrap();
        store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        store
            .app_storage()
            .resume_attachment_acquisitions(now + 1, 64)
            .unwrap();
        let starts: i64 = scalar(
            &store,
            "SELECT network_attempts FROM attachment_acquisition WHERE token=?1",
            [&reference.token],
        );
        assert_eq!(starts, 2 * (attempt as i64 + 1));
    }
    let app = store.app_storage();
    assert_no_claim(&app, &reference, 100, 200);
    assert_eq!(
        automatic_request(&app, "one", true).0.unwrap().state,
        AttachmentTransferState::RetryExhausted
    );
    assert!(app.explicitly_retry_attachment(&reference, 100).unwrap());
    let job = claim(&app, &reference, 100, 200);
    assert!(app.begin_attachment_network_attempt(&job, 100).unwrap());
}

#[test]
fn automatic_completed_body_is_terminal_after_capacity_failure_or_process_death() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = SqlCipherKey::raw([0x33; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    for message in ["capacity", "crash"] {
        seed(&store, message);
        let app = store.app_storage();
        let reference = automatic_asset(&app, message);
        let job = claim(&app, &reference, 12, 100);
        assert!(app.mark_attachment_body_completed(&job, 12).unwrap());
        if message == "capacity" {
            assert_completion(&app, &job, 12, 0, AttachmentPublishResult::CapacityBlocked);
        }
    }
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key)
        .unwrap()
        .app_storage();
    store.resume_attachment_acquisitions(13, 64).unwrap();
    for message in ["capacity", "crash"] {
        let (status, queued) = automatic_request(&store, message, true);
        assert!(!queued);
        assert_eq!(
            status.unwrap().state,
            AttachmentTransferState::CompletedUnretained
        );
        assert!(
            store
                .retained_attachment_asset(GROUP, message, &format!("source-{message}"), 0, 13)
                .unwrap()
                .is_none()
        );
    }
    assert!(candidates(&store, 1000, true).is_empty());
}

#[test]
fn automatic_history_replacement_is_independent_but_slot_removal_stays_suppressed() {
    let (store, app, original) = requested("one");
    publish(&app, &original);
    // Simulate an authoritative source-selection update, not another rendering.
    sql(
        &store,
        "UPDATE message_timeline SET source_message_id_hex='replacement',source_epoch=4 WHERE message_id_hex='one'",
    );
    let entry = control_entry(&app, "one", "replacement", 12);
    let policy = policy(true, 100);
    let (status, queued, _) = app
        .request_automatic_attachment(GROUP, &entry, digest(), 12, (&policy, true))
        .unwrap();
    assert!(queued);
    let replacement = status.unwrap().reference.unwrap();
    assert_ne!(replacement, original);
    assert!(!body_visible(&app, &original, 12, 100));
    app.remove_attachment_reference(&replacement).unwrap();
    sql(
        &store,
        "UPDATE message_timeline SET source_message_id_hex='third-source' WHERE message_id_hex='one'",
    );
    let entry = control_entry(&app, "one", "third-source", 12);
    let (status, queued, _) = app
        .request_automatic_attachment(GROUP, &entry, digest(), 12, (&policy, true))
        .unwrap();
    assert!(!queued);
    assert_eq!(status.unwrap().state, AttachmentTransferState::Removed);
}

#[test]
fn automatic_request_can_readmit_eligible_parked_work_without_replacing_identity() {
    let (store, app, reference) = requested_automatically("one");
    sql(&store, "UPDATE attachment_acquisition SET state=5,due=NULL");
    assert!(!automatic_request(&app, "one", false).1);
    let (state, queued) = automatic_request(&app, "one", true);
    assert!(queued);
    let state = state.unwrap();
    assert_eq!(state.reference, Some(reference));
    assert_eq!(state.state, AttachmentTransferState::Queued);
}

fn final_automatic_attempt(
    app: &SqliteAppStorage,
    asset: &AttachmentAssetRef,
) -> AttachmentAcquisition {
    let job = claim(app, asset, 12, 100);
    for _ in 0..64 {
        assert!(app.begin_attachment_network_attempt(&job, 12).unwrap());
    }
    job
}

#[test]
fn automatic_budget_does_not_invalidate_a_live_final_attempt() {
    let (_store, app, asset) = requested_automatically("one");
    let job = final_automatic_attempt(&app, &asset);
    assert_no_claim(&app, &asset, 13, 200);
    assert!(app.attachment_transfer_is_active(&job, 13).unwrap());
    assert!(app.mark_attachment_body_completed(&job, 13).unwrap());
    assert_no_claim(&app, &asset, 13, 200);
    assert_completion(&app, &job, 13, 10000, AttachmentPublishResult::Published);
}

#[test]
fn automatic_retry_budget_also_bounds_failures_before_networking() {
    let (_store, app, asset) = requested_automatically("one");
    for now in 12..16 {
        let job = claim(&app, &asset, now, 100);
        assert!(
            app.fail_attachment_acquisition(&job, Some(now + 1))
                .unwrap()
        );
        assert_eq!(request(&app, "one"), asset);
    }
    assert_no_claim(&app, &asset, 16, 100);
    assert_eq!(
        automatic_request(&app, "one", true).0.unwrap().state,
        AttachmentTransferState::RetryExhausted
    );
}

#[test]
fn automatic_permission_flaps_preserve_partial_and_do_not_spend_claim_budget() {
    let (store, app, asset) = requested_automatically("one");
    for round in 0..6 {
        let now = 100 + round * 60;
        let job = claim(&app, &asset, now, now + 180);
        assert!(app.begin_attachment_network_attempt(&job, now).unwrap());
        assert!(checkpoint(&app, &job, &partial_identity(100), 0, b"prefix", now).unwrap());
        app.pause_automatic_attachments(now + 1).unwrap();
        app.pause_automatic_attachments(now + 1).unwrap();
        assert!(!app.begin_attachment_network_attempt(&job, now + 1).unwrap());
        assert!(
            app.fail_attachment_acquisition(&job, Some(now + 20))
                .unwrap()
        );
        assert_eq!(partial_usage(&store), 6);
        assert_eq!(
            automatic_request(&app, "one", false).0.unwrap().state,
            AttachmentTransferState::Paused
        );
        assert!(!automatic_request(&app, "one", false).1);
        assert!(candidates(&app, now + 1000, true).is_empty());
        assert_eq!(
            app.resume_permitted_attachments(now + 2, [false; 4])
                .unwrap(),
            0
        );
        assert_eq!(
            app.resume_permitted_attachments(now + 2, [true; 4])
                .unwrap(),
            1
        );
        assert_no_claim(&app, &asset, now + 19, now + 180);
        let counters = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT acquisition_attempts,network_attempts FROM attachment_acquisition",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .unwrap();
        assert_eq!(counters, (0, (round + 1) as i64));
    }
    let job = claim(&app, &asset, 1000, 1200);
    assert!(app.mark_attachment_body_completed(&job, 1000).unwrap());
    assert_completion(&app, &job, 1000, 10000, AttachmentPublishResult::Published);
}

#[test]
fn automatic_verified_publication_survives_revocation_in_either_receipt_order() {
    for receipt_first in [false, true] {
        for durable_policy in [false, true] {
            let (_store, app, asset) = requested_automatically("one");
            let job = claim(&app, &asset, 12, 100);
            if receipt_first {
                assert!(app.mark_attachment_body_completed(&job, 13).unwrap());
            }
            if durable_policy {
                app.set_attachment_download_policy(&policy(false, 64), 14)
                    .unwrap();
            } else {
                app.pause_automatic_attachments(14).unwrap();
            }
            if !receipt_first {
                assert!(app.mark_attachment_body_completed(&job, 15).unwrap());
            }
            assert!(!app.begin_attachment_network_attempt(&job, 15).unwrap());
            assert_completion(&app, &job, 15, 10000, AttachmentPublishResult::Published);
            assert_eq!(
                &*app
                    .read_retained_attachment(&asset, 15, 0, 100)
                    .unwrap()
                    .unwrap(),
                BODY
            );
        }
    }
}

#[test]
fn automatic_publication_receipt_does_not_override_cancel_or_removal() {
    for remove in [false, true] {
        let (_store, app, asset) = requested_automatically("one");
        let job = claim(&app, &asset, 12, 100);
        assert!(app.mark_attachment_body_completed(&job, 13).unwrap());
        if remove {
            app.remove_attachment_reference(&asset).unwrap();
        } else {
            app.cancel_attachment_acquisition(&asset).unwrap();
        }
        assert_completion(&app, &job, 15, 10000, AttachmentPublishResult::Superseded);
    }
}

#[test]
fn native_attachment_retry_and_retention_failures_do_not_acquire_host_limits() {
    let (_store, app, asset) = requested("one");
    for now in 12..22 {
        let job = claim(&app, &asset, now, 100);
        for _ in 0..8 {
            assert!(app.begin_attachment_network_attempt(&job, now).unwrap());
        }
        assert!(app.mark_attachment_body_completed(&job, now).unwrap());
        assert_completion(&app, &job, now, 0, AttachmentPublishResult::CapacityBlocked);
        assert!(
            app.fail_attachment_acquisition(&job, Some(now + 1))
                .unwrap()
        );
        assert_transfer(&app, "one", true, AttachmentTransferState::RetryScheduled);
    }
    let job = claim(&app, &asset, 30, 100);
    assert_completion(&app, &job, 30, 10000, AttachmentPublishResult::Published);
}

#[test]
fn attachment_preparation_deferral_backs_off_then_fails_until_explicit_retry() {
    let (_store, app, asset) = requested("one");
    let status = || acquisition_status(&app, &asset);
    let mut now = 11;
    for delay in [15, 30, 60, 120, 240] {
        assert!(!app.defer_attachment_preparation(&asset, now).unwrap());
        let deferred = status();
        assert_eq!(deferred.state, AttachmentAcquisitionState::RetryScheduled);
        assert_eq!(deferred.due, Some(now + delay));
        assert_eq!(deferred.attempts, 0, "deferral is not a transfer attempt");
        // A job that is not yet due is left untouched.
        assert!(
            !app.defer_attachment_preparation(&asset, now + delay - 1)
                .unwrap()
        );
        assert_eq!(status().due, Some(now + delay));
        now += delay;
    }
    assert!(app.defer_attachment_preparation(&asset, now).unwrap());
    assert_eq!(status().state, AttachmentAcquisitionState::Blocked);
    assert_transfer(&app, "one", true, AttachmentTransferState::Failed);
    assert_eq!(request(&app, "one"), asset);
    assert!(
        app.due_attachment_acquisitions(u32::MAX.into(), 64)
            .unwrap()
            .is_empty()
    );
    // Explicit retry starts a fresh window; a claim also ends the streak.
    assert!(app.explicitly_retry_attachment(&asset, now).unwrap());
    for _ in 0..(MAX_PREPARATION_DEFERRALS - 1) {
        assert!(!app.defer_attachment_preparation(&asset, now).unwrap());
        now = status().due.unwrap();
    }
    let job = claim(&app, &asset, now, now + 100);
    assert!(app.fail_attachment_acquisition(&job, Some(now)).unwrap());
    assert!(!app.defer_attachment_preparation(&asset, now).unwrap());
    assert_eq!(status().due, Some(now + 15));
}

#[test]
fn automatic_transport_budget_counts_each_attempt_and_projects_retry_exhausted_when_spent() {
    let (_store, app, asset) = requested_automatically("one");
    let job = final_automatic_attempt(&app, &asset);
    assert!(!app.begin_attachment_network_attempt(&job, 12).unwrap());
    app.block_attachment_size_policy(&job, 64, 12).unwrap();
    assert_transfer(&app, "one", true, AttachmentTransferState::RetryExhausted);
    app.set_attachment_download_policy(&policy(true, 128), 13)
        .unwrap();
    assert_no_claim(&app, &asset, 14, 100);
    assert_transfer(&app, "one", true, AttachmentTransferState::RetryExhausted);
}

#[test]
fn attachment_permission_readmission_is_bounded_and_skips_denied_categories() {
    let (store, app) = memory();
    execute(
        &store,
        "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)",
        [GROUP],
    );
    for i in 0..70 {
        let message = format!("slot-{i:03}");
        let mut event = source(&message);
        for field in &mut event.tags[0] {
            if field.starts_with("m ") {
                *field = if i < 65 {
                    "m image/png"
                } else {
                    "m application/octet-stream"
                }
                .to_owned();
            }
        }
        app.record_app_event(&event).unwrap();
        let entry = control_entry(&app, &message, &format!("source-{message}"), 12);
        let AttachmentDemand::Requested(asset) = app
            .request_attachment_acquisition(GROUP, &entry, digest(), 12)
            .unwrap()
        else {
            panic!("expected demand");
        };
        app.park_attachment_permission(&asset).unwrap();
    }
    assert!(candidates(&app, 1000, true).is_empty());
    let still_parked = || -> Vec<i64> {
        let conn = store.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT permission_category FROM attachment_acquisition
                 WHERE permission_paused=1 ORDER BY permission_category",
            )
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert_eq!(app.resume_permitted_attachments(13, [false; 4]).unwrap(), 0);
    // One page across every category: the images fill it, and the other
    // category gets no room in the same call.
    assert_eq!(app.resume_permitted_attachments(13, [true; 4]).unwrap(), 64);
    assert_eq!(candidates(&app, 13, true).len(), 64);
    let left = still_parked();
    assert_eq!(left.len(), 6);
    // A denied category is skipped: only the five others readmit.
    assert_eq!(
        app.resume_permitted_attachments(13, [false, false, false, true])
            .unwrap(),
        5
    );
    assert_eq!(still_parked(), vec![left[0]]);
    assert_eq!(app.resume_permitted_attachments(13, [true; 4]).unwrap(), 1);
    assert_eq!(app.resume_permitted_attachments(13, [true; 4]).unwrap(), 0);
}

#[test]
fn attachment_terminal_failure_clears_permission_pause() {
    for opted_in in [false, true] {
        for exhausted in [false, true] {
            let (store, app, asset) = requested("one");
            if opted_in {
                app.enable_attachment_automatic_history(&asset).unwrap();
            }
            let job = claim(&app, &asset, 12, 100);
            if exhausted {
                for _ in 0..64 {
                    assert!(app.begin_attachment_network_attempt(&job, 12).unwrap());
                }
            }
            app.pause_automatic_attachments(13).unwrap();
            // Cover hard failure and the exhausted-budget terminal arm.
            let retry = (opted_in && exhausted).then_some(30);
            assert!(app.fail_attachment_acquisition(&job, retry).unwrap());
            let paused: bool = scalar(
                &store,
                "SELECT permission_paused FROM attachment_acquisition",
                [],
            );
            assert!(!paused);
            assert_eq!(
                transfer(&app, "one", true).state,
                if opted_in && exhausted {
                    AttachmentTransferState::RetryExhausted
                } else {
                    AttachmentTransferState::Failed
                }
            );
            assert_eq!(app.resume_permitted_attachments(40, [true; 4]).unwrap(), 0);
            assert!(app.due_attachment_acquisitions(40, 64).unwrap().is_empty());
        }
    }
}

/// Attempts paused while running that never record a result stay charged and
/// wait out the retry delay of their pause, so they cannot restart in a loop.
#[test]
fn an_expired_paused_lease_keeps_its_retry_delay_and_its_charge() {
    let (_store, app, asset) = requested_automatically("one");
    let mut now = 12;
    for attempt in 1..=4 {
        claim(&app, &asset, now, now + 10);
        app.pause_automatic_attachments(now + 9).unwrap();
        let (lease_over, retry_at) = (now + 10, now + 9 + 15);
        assert_eq!(
            app.resume_permitted_attachments(lease_over - 1, [true; 4])
                .unwrap(),
            0
        );
        assert_eq!(
            app.resume_permitted_attachments(lease_over, [false; 4])
                .unwrap(),
            0
        );
        let exhausted = attempt == 4;
        assert_eq!(
            app.resume_permitted_attachments(lease_over, [true; 4])
                .unwrap(),
            usize::from(!exhausted)
        );
        assert_eq!(due(&app, &asset), (!exhausted).then_some(retry_at));
        now = retry_at;
    }
    assert_eq!(
        acquisition_status(&app, &asset).state,
        AttachmentAcquisitionState::Blocked
    );
    assert_transfer(&app, "one", true, AttachmentTransferState::RetryExhausted);
    assert!(candidates(&app, now, true).is_empty());
}

#[test]
fn permission_resume_settles_spent_network_budgets_and_completed_bodies() {
    for parked in [false, true] {
        let (store, app, exhausted) = requested_automatically("exhausted");
        final_automatic_attempt(&app, &exhausted);
        seed(&store, "completed");
        let completed = automatic_asset(&app, "completed");
        let completed_job = claim(&app, &completed, 12, 100);
        app.pause_automatic_attachments(13).unwrap();
        assert!(
            app.mark_attachment_body_completed(&completed_job, 14)
                .unwrap()
        );

        assert_eq!(app.resume_permitted_attachments(99, [true; 4]).unwrap(), 0);
        // Preparation can park the expired leases before permission returns.
        if parked {
            for asset in [&exhausted, &completed] {
                assert!(
                    app.prepare_attachment_acquisition(asset, 100)
                        .unwrap()
                        .is_none()
                );
            }
        }
        assert_eq!(app.resume_permitted_attachments(100, [true; 4]).unwrap(), 0);
        assert!(candidates(&app, 100, true).is_empty());
        for asset in [&exhausted, &completed] {
            let status = acquisition_status(&app, asset);
            assert_eq!(status.state, AttachmentAcquisitionState::Blocked);
            assert_eq!(status.due, None);
            assert!(!app.park_attachment_admission(asset, 1024, 100).unwrap());
        }
        assert_transfer(
            &app,
            "exhausted",
            true,
            AttachmentTransferState::RetryExhausted,
        );
        assert_transfer(
            &app,
            "completed",
            true,
            AttachmentTransferState::CompletedUnretained,
        );
    }
}

#[test]
fn attachment_repeated_demand_does_not_rewrite_permission_category() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "one");
    request(&store.app_storage(), "one");
    let before = store.lock().unwrap().total_changes();
    request(&store.app_storage(), "one");
    assert_eq!(store.lock().unwrap().total_changes(), before);
}

#[test]
fn attachment_idle_permission_resume_is_read_only() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "one");
    request(&store.app_storage(), "one");
    sql(&store, "PRAGMA query_only=ON");
    assert_eq!(
        store
            .app_storage()
            .resume_permitted_attachments(12, [true; 4])
            .unwrap(),
        0
    );
}

/// Free space beyond the reserve that readmits a job parked with `headroom`.
fn fits(headroom: u64) -> u64 {
    headroom + STORAGE_READMIT_MARGIN_BYTES
}
fn parked_headroom(store: &SqliteAccountStorage, asset: &AttachmentAssetRef) -> Option<i64> {
    column(store, asset, "storage_blocked_headroom")
}
fn column(store: &SqliteAccountStorage, asset: &AttachmentAssetRef, name: &str) -> Option<i64> {
    scalar(
        store,
        &format!("SELECT {name} FROM attachment_acquisition WHERE token=?1"),
        [&asset.token],
    )
}
fn park(store: &SqliteAppStorage, job: &AttachmentAcquisition, headroom: u64, now: u64) {
    assert!(store.block_attachment_storage(job, headroom, now).unwrap());
}
fn due(store: &SqliteAppStorage, asset: &AttachmentAssetRef) -> Option<u64> {
    acquisition_status(store, asset).due
}
/// Readmit with a transfer limit small enough that admission never interferes.
fn readmit(store: &SqliteAppStorage, now: u64, reserve: u64, free: u64, automatic: bool) -> usize {
    readmit_with_limit(store, now, reserve, free, automatic, 1)
}

fn readmit_with_limit(
    store: &SqliteAppStorage,
    now: u64,
    reserve: u64,
    free: u64,
    automatic: bool,
    limit: u64,
) -> usize {
    store
        .readmit_storage_blocked_attachments(
            now,
            reserve,
            free,
            automatic,
            admission(reserve, free, limit),
            |_| 0,
        )
        .unwrap()
}

/// mdk#2239: a storage-parked job keeps its checkpoint, never rejoins the due
/// page on its own, readmits exactly when its recorded headroom plus the margin
/// fits below the free space, and clears on either retry path.
#[test]
fn storage_block_parks_until_space_or_retry_and_keeps_checkpoints() {
    let (store, app) = memory();
    for m in ["disk", "cancel", "size"] {
        seed(&store, m);
    }
    let asset = request(&app, "disk");
    let job = claim(&app, &asset, 12, 100);
    checkpoint(&app, &job, &partial_identity(10), 0, b"abc", 12).unwrap();
    park(&app, &job, 8192, 12);
    assert!(
        !app.block_attachment_storage(&job, 8192, 12).unwrap(),
        "only the live attempt parks"
    );
    assert_transfer(&app, "disk", true, AttachmentTransferState::StorageBlocked);
    assert_eq!(transfer(&app, "disk", true).retry_at, None);
    assert_eq!(partial_usage(&store), 3, "checkpoints survive parking");
    assert!(candidates(&app, 20, true).is_empty());
    // Cancelled and size-blocked work stays parked whatever the free space.
    let cancelled = request(&app, "cancel");
    let cancelled_job = claim(&app, &cancelled, 12, 100);
    app.cancel_attachment_acquisition(&cancelled).unwrap();
    assert!(!app.block_attachment_storage(&cancelled_job, 1, 12).unwrap());
    let sized = request(&app, "size");
    let sized_job = claim(&app, &sized, 12, 100);
    app.block_attachment_size_policy(&sized_job, 64, 13)
        .unwrap();
    assert_eq!(
        readmit(&app, 21, 1000, 1000 + fits(8192) - 1, true),
        0,
        "one byte short of the target plus margin keeps the job parked"
    );
    assert_eq!(readmit(&app, 21, 1000, 999, true), 0);
    assert_eq!(
        readmit(&app, 21, 1000, 1000 + fits(8192), false),
        0,
        "an automatic row waits for automatic acquisition to be enabled"
    );
    assert_eq!(readmit(&app, 21, 1000, 1000 + fits(8192), true), 1);
    assert_transfer(&app, "disk", true, AttachmentTransferState::Queued);
    assert_eq!(parked_headroom(&store, &asset), None);
    assert_eq!(
        candidates(&app, 21, true),
        vec![asset.clone()],
        "a first park readmits without delay"
    );
    assert_eq!(partial_usage(&store), 3, "readmission keeps the prefix");
    assert_transfer(&app, "cancel", true, AttachmentTransferState::Cancelled);
    assert_transfer(&app, "size", true, AttachmentTransferState::PolicyBlocked);
    assert_eq!(
        readmit(&app, 23, 0, u64::MAX, true),
        0,
        "nothing else is storage-parked"
    );
    // A second and third park wait out the park streak before they are due
    // again, so a target that free space keeps crossing cannot drive a hot loop.
    let job = claim(&app, &asset, 24, 100);
    park(&app, &job, 8192, 24);
    assert_eq!(readmit(&app, 30, 0, fits(8192), true), 1);
    assert_eq!(due(&app, &asset), Some(45), "second park: 15 s");
    assert!(candidates(&app, 44, true).is_empty());
    let job = claim(&app, &asset, 45, 100);
    park(&app, &job, 8192, 45);
    assert_eq!(readmit(&app, 50, 0, fits(8192), true), 1);
    assert_eq!(due(&app, &asset), Some(80), "third park: 30 s");
    // Checkpoint progress ends the park streak: the next park is immediate.
    let job = claim(&app, &asset, 80, 100);
    checkpoint(&app, &job, &partial_identity(10), 3, b"de", 80).unwrap();
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(0));
    park(&app, &job, 8192, 80);
    assert_eq!(readmit(&app, 81, 0, fits(8192), true), 1);
    assert_eq!(due(&app, &asset), Some(81), "progress reset the streak");
    // Explicit retry readmits at once, clears the parked marker on both paths
    // and forgets earlier parks, so a user who freed space is not made to wait.
    let job = claim(&app, &asset, 81, 100);
    park(&app, &job, 8192, 81);
    let job = {
        assert_eq!(readmit(&app, 82, 0, fits(8192), true), 1);
        claim(&app, &asset, 97, 200)
    };
    park(&app, &job, 8192, 97);
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(3));
    assert!(app.retry_attachment_acquisition(&asset, 98).unwrap());
    assert_transfer(&app, "disk", true, AttachmentTransferState::Queued);
    assert_eq!(parked_headroom(&store, &asset), None);
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(0));
    let job = claim(&app, &asset, 98, 200);
    park(&app, &job, 8192, 98);
    assert_eq!(readmit(&app, 99, 0, fits(8192), true), 1);
    assert_eq!(
        due(&app, &asset),
        Some(99),
        "no inherited backoff after retry"
    );
    let job = claim(&app, &asset, 99, 200);
    park(&app, &job, 8192, 99);
    assert!(app.explicitly_retry_attachment(&asset, 100).unwrap());
    assert_transfer(&app, "disk", false, AttachmentTransferState::Queued);
    assert_eq!(parked_headroom(&store, &asset), None);
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(0));
    assert_eq!(
        readmit(&app, 101, 0, u64::MAX, true),
        0,
        "retry cleared the parked marker"
    );
    // Retry racing readmission in either order leaves one queued row.
    let job = claim(&app, &asset, 101, 200);
    park(&app, &job, 8192, 101);
    assert_eq!(
        readmit(&app, 102, 0, fits(8192), false),
        1,
        "an explicitly retried row readmits while automatic work is disabled"
    );
    assert!(app.explicitly_retry_attachment(&asset, 102).unwrap());
    assert_eq!(
        acquisition_status(&app, &asset).state,
        AttachmentAcquisitionState::Queued
    );
    assert_eq!(parked_headroom(&store, &asset), None);
}

/// Readmission never outruns admission: a parked row whose target fits is left
/// parked while free space is still below the reserve plus two transfer
/// limits (worker admission), instead of being bounced back to a retry timer.
#[test]
fn storage_readmission_waits_for_admission_capacity() {
    let (_store, app, asset) = requested("small");
    let job = claim(&app, &asset, 12, 100);
    park(&app, &job, 1024, 12);
    let limit = 4 * 1024 * 1024;
    assert!(
        fits(1024) < 2 * limit,
        "the target fits before admission would"
    );
    assert_eq!(
        readmit_with_limit(&app, 13, 1000, 1000 + 2 * limit - 1, true, limit),
        0
    );
    assert_transfer(&app, "small", true, AttachmentTransferState::StorageBlocked);
    assert_eq!(
        readmit_with_limit(&app, 13, 1000, 1000 + 2 * limit, true, limit),
        1
    );
}

/// Readmission credits a parked row's checkpoint as worker admission does: a
/// job whose saved bytes cover most of the limit is readmitted with free
/// space below two transfer limits once its own discounted need fits, while a
/// row without a checkpoint keeps waiting for the whole two limits.
#[test]
fn storage_readmission_credits_the_saved_checkpoint() {
    let (_store, app, asset) = requested("saved");
    let job = claim(&app, &asset, 12, 100);
    let limit = 8 * 1024 * 1024;
    let saved = 6 * 1024 * 1024;
    let identity = partial_identity(limit);
    assert!(checkpoint(&app, &job, &identity, 0, &vec![7; saved as usize], 12).unwrap());
    park(&app, &job, 1024, 12);
    // Discounted admission: two limits less the checkpoint.
    let needed = 2 * limit - saved;
    assert!(needed < 2 * limit && fits(1024) < needed);
    assert_eq!(
        readmit_with_limit(&app, 13, 1000, 1000 + needed - 1, true, limit),
        0
    );
    assert_eq!(
        readmit_with_limit(&app, 13, 1000, 1000 + needed, true, limit),
        1
    );
    assert_transfer(&app, "saved", true, AttachmentTransferState::Queued);
}

/// Admission filters parked rows before the page is limited: a full page of
/// higher-priority jobs that admission refuses (no checkpoint, so they need
/// two whole limits) cannot hide a lower-priority checkpointed job that fits.
#[test]
fn readmission_is_not_starved_by_a_page_admission_refuses() {
    let (store, app) = memory();
    let limit = 8 * 1024 * 1024;
    let saved = 6 * 1024 * 1024;
    for index in 0..ATTACHMENT_ACQUISITION_BATCH_LIMIT {
        let message = format!("busy{index}");
        seed(&store, &message);
        let asset = request(&app, &message);
        let job = claim(&app, &asset, 12, 100);
        park(&app, &job, 1024, 12);
        prioritize(&store, &asset, 100);
    }
    seed(&store, "saved");
    let asset = request(&app, "saved");
    let job = claim(&app, &asset, 12, 100);
    let identity = partial_identity(limit);
    assert!(checkpoint(&app, &job, &identity, 0, &vec![7; saved as usize], 12).unwrap());
    park(&app, &job, 1024, 12);
    prioritize(&store, &asset, 0);
    // Room for the saved job's remaining checkpoint and store file only.
    let free = 1000 + 2 * limit - saved;
    let admission = admission(1000, free, limit);
    assert!(!admission.admits(None) && admission.admits(Some(saved)));
    assert_eq!(
        app.readmit_storage_blocked_attachments(13, 1000, free, true, admission, |_| 0)
            .unwrap(),
        1
    );
    assert_transfer(&app, "saved", true, AttachmentTransferState::Queued);
    assert_transfer(&app, "busy0", true, AttachmentTransferState::StorageBlocked);
}

/// Cancelling a storage-parked job clears its marker, so the kept prefix
/// expires and is pruned like any other cancelled checkpoint instead of
/// pinning quota forever.
#[test]
fn cancelled_storage_park_releases_its_prefix_on_expiry() {
    let (store, app, asset) = park_with_prefix("parked");
    app.cancel_attachment_acquisition(&asset).unwrap();
    assert_eq!(parked_headroom(&store, &asset), None);
    assert_transfer(&app, "parked", true, AttachmentTransferState::Cancelled);
    assert_eq!(readmit(&app, 13, 0, u64::MAX, true), 0);
    assert_eq!(
        partial_usage(&store),
        3,
        "cancellation keeps the prefix until expiry"
    );
    let later = 12 + 48 * 60 * 60;
    assert_eq!(app.prune_attachment_partials(later, 64).unwrap(), 1);
    assert_eq!(
        partial_usage(&store),
        0,
        "an expired cancelled prefix is reclaimed"
    );
}

/// A park under a permission pause records no storage target and does not
/// extend the park streak, and a later ordinary failure renders as `Failed`.
#[test]
fn permission_owned_parks_record_no_storage_target_or_streak() {
    let (store, app, asset) = requested("paused");
    let job = claim(&app, &asset, 12, 100);
    app.pause_automatic_attachments(13).unwrap();
    park(&app, &job, 8192, 13);
    assert_eq!(
        parked_headroom(&store, &asset),
        None,
        "a permission-owned park carries no storage target"
    );
    assert_eq!(app.resume_permitted_attachments(40, [true; 4]).unwrap(), 1);
    let job = claim(&app, &asset, 41, 100);
    park(&app, &job, 8192, 41);
    assert_eq!(parked_headroom(&store, &asset), Some(8192));
    assert_eq!(readmit(&app, 42, 0, u64::MAX, true), 1);
    app.park_attachment_permission(&asset).unwrap();
    assert_eq!(app.resume_permitted_attachments(43, [true; 4]).unwrap(), 1);
    let now = due(&app, &asset).unwrap();
    assert_eq!(
        now, 43,
        "a permission-owned park does not count toward the park streak"
    );
    let job = claim(&app, &asset, now, now + 100);
    app.fail_attachment_acquisition(&job, None).unwrap();
    assert_eq!(
        transfer(&app, "paused", true).state,
        AttachmentTransferState::Failed,
        "a plain failure after a park is not a storage park"
    );
}

/// A storage park refunds the automatic-history claim it consumed: a row that
/// parks four times is still attempted, and its prefix is not discarded as
/// exhausted work.
#[test]
fn storage_parks_do_not_spend_the_automatic_history_budget() {
    let (store, app, asset) = requested("auto");
    app.enable_attachment_automatic_history(&asset).unwrap();
    let mut now = 12;
    for _ in 0..4 {
        let job = app
            .claim_attachment_acquisition(&asset, now, now + 100)
            .unwrap()
            .expect("claim");
        park(&app, &job, 8192, now);
        assert_eq!(column(&store, &asset, "acquisition_attempts"), Some(0));
        now += 5000;
        assert_eq!(readmit(&app, now, 0, u64::MAX, true), 1);
        now = due(&app, &asset).unwrap();
    }
    assert_transfer(&app, "auto", true, AttachmentTransferState::Queued);
    assert!(
        app.claim_attachment_acquisition(&asset, now, now + 100)
            .unwrap()
            .is_some(),
        "readmitted work must be attempted"
    );
}

/// Each park records the need its own check proved, even below an earlier
/// park's, and readmissions are spaced by the park streak, 15 s doubling to an
/// hour, so a body that keeps starting over cannot refetch faster than that.
/// Explicit retry forgets the streak.
#[test]
fn repeated_parks_record_their_own_need_and_back_off() {
    let (store, app, asset) = requested("chunked");
    let mib = 1024 * 1024;
    let mut now = 12;
    let mut delays = vec![];
    for target in [445, 470, 460, 480, 485, 486, 487, 488, 489, 490, 491, 492] {
        let job = claim(&app, &asset, now, now + 100);
        assert!(
            app.block_attachment_storage(&job, target * mib, now)
                .unwrap()
        );
        assert_eq!(parked_headroom(&store, &asset), Some((target * mib) as i64));
        assert_eq!(readmit(&app, now, 0, fits(target * mib) - 1, true), 0);
        assert_eq!(readmit(&app, now, 0, fits(target * mib), true), 1);
        let next = due(&app, &asset).unwrap();
        delays.push(next - now);
        now = next;
    }
    assert_eq!(
        delays,
        [0, 15, 30, 60, 120, 240, 480, 960, 1920, 3600, 3600, 3600],
        "readmissions are spaced by the park streak, at most one an hour once it saturates"
    );
    let job = claim(&app, &asset, now, now + 100);
    assert!(app.block_attachment_storage(&job, 7 * mib, now).unwrap());
    assert!(app.retry_attachment_acquisition(&asset, now + 1).unwrap());
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(0));
}

/// An explicit Retry of a job parked for longer than the idle expiry resumes
/// from its kept prefix through either retry API, instead of pruning it and
/// refetching the body from zero.
#[test]
fn retry_after_a_park_longer_than_a_day_keeps_the_prefix() {
    for explicit in [false, true] {
        let (_store, app, asset) = park_with_prefix("parked");
        let later = 12 + 72 * 60 * 60;
        assert_eq!(
            app.prune_attachment_partials(later, 64).unwrap(),
            0,
            "parked prefixes are exempt"
        );
        if explicit {
            assert!(app.explicitly_retry_attachment(&asset, later).unwrap());
        } else {
            assert!(app.retry_attachment_acquisition(&asset, later).unwrap());
        }
        assert_eq!(
            app.prune_attachment_partials(later, 64).unwrap(),
            0,
            "the next tick prunes nothing once the row is queued"
        );
        let job = claim(&app, &asset, later, later + 100);
        assert_eq!(
            app.attachment_partial_extent(&job, later, (&[1; 32], &[2; 32]))
                .unwrap(),
            Some((10, 3)),
            "explicit={explicit}"
        );
        assert_eq!(
            app.load_attachment_partial(&job, later, 100, Some((&[1; 32], &[2; 32])))
                .unwrap()
                .unwrap()
                .received,
            3
        );
    }
}

/// A storage-parked prefix is kept for at most a week after its latest park:
/// past that it is pruned, while the row
/// stays parked and simply starts the body over when it is readmitted.
#[test]
fn storage_parked_prefixes_expire_after_the_maximum_parked_age() {
    let (store, app, asset) = park_with_prefix("stale");
    let limit = 12 + STORAGE_PARKED_PREFIX_MAX_AGE_SECONDS;
    assert_eq!(app.prune_attachment_partials(limit - 1, 64).unwrap(), 0);
    assert_eq!(partial_usage(&store), 3);
    assert_eq!(app.prune_attachment_partials(limit, 64).unwrap(), 1);
    assert_eq!(partial_usage(&store), 0);
    assert_eq!(
        parked_headroom(&store, &asset),
        Some(8192),
        "the target is unchanged; a next attempt that needs more parks again"
    );
    assert_eq!(
        transfer(&app, "stale", true).state,
        AttachmentTransferState::StorageBlocked,
        "the row stays parked without its prefix"
    );
    assert_eq!(readmit(&app, limit, 0, u64::MAX, true), 1);
}

/// A permission-owned park does not advance the storage park streak,
/// cancellation clears it, and every park refunds the claim streak
/// so a later network failure backs off as if the parks never happened.
#[test]
fn storage_park_streak_counts_only_storage_owned_parks() {
    let (store, app, asset) = requested("streak");
    for now in [12, 13] {
        let job = claim(&app, &asset, now, now + 100);
        assert_eq!(column(&store, &asset, "attempts"), Some(1));
        assert!(app.block_attachment_storage(&job, 8192, now).unwrap());
        assert_eq!(
            column(&store, &asset, "attempts"),
            Some(0),
            "the park refunds its claim"
        );
        assert_eq!(readmit(&app, now, 0, u64::MAX, true), 1);
        sql(&store, "UPDATE attachment_acquisition SET due=0");
    }
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(2));
    let job = claim(&app, &asset, 14, 100);
    app.pause_automatic_attachments(14).unwrap();
    assert!(app.block_attachment_storage(&job, 1 << 20, 14).unwrap());
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(2));
    assert_eq!(column(&store, &asset, "attempts"), Some(0));
    assert_eq!(app.resume_permitted_attachments(15, [true; 4]).unwrap(), 1);
    sql(&store, "UPDATE attachment_acquisition SET due=0");
    // A network failure after the parks backs off from one claim, not four.
    let job = claim(&app, &asset, 15, 100);
    assert_eq!(column(&store, &asset, "attempts"), Some(1));
    app.fail_attachment_acquisition(&job, Some(30)).unwrap();
    app.cancel_attachment_acquisition(&asset).unwrap();
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(0));
}

/// A verified-body shortage under a revoked automatic permission parks under
/// the permission owner: the row waits as `Paused`, keeps its prefix, and the
/// permission readmission path requeues it for a fresh capacity check.
#[test]
fn storage_block_under_permission_pause_stays_permission_owned() {
    let (store, app, asset) = requested("paused");
    let job = claim(&app, &asset, 12, 100);
    checkpoint(&app, &job, &partial_identity(10), 0, b"abc", 12).unwrap();
    app.pause_automatic_attachments(13).unwrap();
    park(&app, &job, 8192, 13);
    assert_transfer(&app, "paused", true, AttachmentTransferState::Paused);
    assert_eq!(partial_usage(&store), 3);
    assert_eq!(
        readmit(&app, 14, 0, u64::MAX, true),
        0,
        "permission, not space, owns the row"
    );
    assert_eq!(app.resume_permitted_attachments(40, [true; 4]).unwrap(), 1);
    assert_transfer(&app, "paused", true, AttachmentTransferState::Queued);
    assert_eq!(partial_usage(&store), 3);
    let job = claim(&app, &asset, 41, 100);
    assert_eq!(
        parked_headroom(&store, &asset),
        None,
        "the permission-owned park recorded no storage target"
    );
    park(&app, &job, 8192, 41);
    assert_transfer(
        &app,
        "paused",
        true,
        AttachmentTransferState::StorageBlocked,
    );
}

/// The 24-hour checkpoint expiry skips storage-parked jobs, and parking and
/// readmission refresh it, so a prefix kept through a park longer than a day
/// still loads for the readmitted attempt.
#[test]
fn storage_parked_checkpoints_are_exempt_from_idle_expiry() {
    let (store, app) = memory();
    for m in ["parked", "idle"] {
        seed(&store, m);
    }
    let parked = request(&app, "parked");
    let job = claim(&app, &parked, 12, 100);
    checkpoint(&app, &job, &partial_identity(10), 0, b"abc", 12).unwrap();
    park(&app, &job, 8192, 12);
    let idle = request(&app, "idle");
    let idle_job = claim(&app, &idle, 12, 100);
    checkpoint(&app, &idle_job, &partial_identity(10), 0, b"abcd", 12).unwrap();
    assert_eq!(partial_usage(&store), 7);
    let far_future = 12 + 48 * 60 * 60;
    assert_eq!(app.prune_attachment_partials(far_future, 64).unwrap(), 1);
    assert_eq!(partial_usage(&store), 3, "only the idle prefix expired");
    // The pruning probe shares the exemption: a parked prefix still inside
    // it does not send every attachment pass into the DELETE (mdk#2923).
    let probe = |now: u64| -> bool {
        let exempt_after = (now + super::partial::PARTIAL_TTL_SECONDS)
            .saturating_sub(STORAGE_PARKED_PREFIX_MAX_AGE_SECONDS);
        store
            .lock()
            .unwrap()
            .query_row(
                super::partial::EXPIRED_PARTIAL_PROBE,
                rusqlite::named_params! {
                    ":now": now as i64,
                    ":exempt_after": exempt_after as i64,
                },
                |row| row.get(0),
            )
            .unwrap()
    };
    assert!(!probe(far_future), "the exempt prefix is not due");
    assert!(
        probe(12 + STORAGE_PARKED_PREFIX_MAX_AGE_SECONDS + 48 * 60 * 60),
        "until its exemption ends"
    );
    assert_eq!(readmit(&app, far_future, 0, u64::MAX, true), 1);
    let job = claim(&app, &parked, far_future, far_future + 100);
    assert_eq!(
        app.attachment_partial_extent(&job, far_future + 1, (&[1; 32], &[2; 32]))
            .unwrap(),
        Some((10, 3)),
        "the kept checkpoint is usable by the readmitted attempt"
    );
    let restored = app
        .load_attachment_partial(&job, far_future + 1, 100, Some((&[1; 32], &[2; 32])))
        .unwrap()
        .unwrap();
    assert_eq!(restored.received, 3);
    app.fail_attachment_acquisition(&job, Some(far_future + 2))
        .unwrap();
    assert!(
        app.retry_attachment_acquisition(&parked, far_future + 2)
            .unwrap()
    );
    let much_later = far_future + 48 * 60 * 60;
    assert_eq!(app.prune_attachment_partials(much_later, 64).unwrap(), 1);
    assert_eq!(
        partial_usage(&store),
        0,
        "a retried job's prefix expires normally"
    );
}

/// A full database during publication is a capacity error that commits
/// nothing and leaves the attempt live, so the worker can park the job; once
/// room exists the same attempt publishes.
#[test]
fn publication_into_a_full_database_commits_nothing_and_reports_capacity() {
    let (store, app, asset) = requested("full");
    let job = claim(&app, &asset, 12, 100);
    let body = large_body(&store);
    let job = {
        // Reclaim the attempt under the corrected digest.
        app.fail_attachment_acquisition(&job, Some(13)).unwrap();
        claim(&app, &asset, 13, 100)
    };
    app.limit_database_pages_for_test(0).unwrap();
    assert!(matches!(
        app.complete_attachment_acquisition(&job, &body, 13, 1 << 40),
        Err(StorageError::Capacity(_))
    ));
    assert_eq!(app.retained_attachment_byte_count().unwrap(), 0);
    assert!(!body_visible(&app, &asset, 13, 10));
    assert!(app.attachment_transfer_is_active(&job, 13).unwrap());
    app.limit_database_pages_for_test(1 << 30).unwrap();
    assert_eq!(
        app.complete_attachment_acquisition(&job, &body, 14, 1 << 40)
            .unwrap(),
        AttachmentPublishResult::Published
    );
    assert_eq!(
        app.retained_attachment_byte_count().unwrap(),
        body.len() as u64
    );
}

fn large_body(store: &SqliteAccountStorage) -> Vec<u8> {
    let body: Vec<u8> = (0..2 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let digest: [u8; 32] = Sha256::digest(&body).into();
    sql(
        store,
        &format!(
            "UPDATE attachment_acquisition SET plaintext_digest=x'{}'",
            hex::encode(digest)
        ),
    );
    body
}

/// On a database that cannot grow by a single page, a refused publication
/// still parks: the park rewrites fixed-size columns of an existing row and
/// the checkpoint's expiry, and needs no new page.
#[test]
fn storage_park_needs_no_new_page_after_a_full_publication() {
    let (store, app, asset) = requested("full");
    let body = large_body(&store);
    let job = claim(&app, &asset, 12, 100);
    checkpoint(&app, &job, &partial_identity(10), 0, b"abc", 12).unwrap();
    app.limit_database_pages_for_test(0).unwrap();
    assert!(matches!(
        app.complete_attachment_acquisition(&job, &body, 13, 1 << 40),
        Err(StorageError::Capacity(_))
    ));
    assert!(
        app.block_attachment_storage(&job, 4 * body.len() as u64, 13)
            .unwrap(),
        "the park write fits without a new page"
    );
    assert_transfer(&app, "full", true, AttachmentTransferState::StorageBlocked);
    assert_eq!(partial_usage(&store), 3);
    app.limit_database_pages_for_test(1 << 30).unwrap();
}

/// The per-tick readmission probe is read-only while no parked row fits: no
/// write statement runs, so the common tick never takes the write lock. A
/// query-only connection proves it, since any write statement fails there.
#[test]
fn storage_readmission_probe_is_read_only_while_nothing_fits() {
    let (store, app, asset) = requested("probe");
    let job = claim(&app, &asset, 12, 100);
    park(&app, &job, 8192, 12);
    sql(&store, "PRAGMA query_only=1");
    assert_eq!(
        readmit(&app, 13, 0, fits(8192) - 1, true),
        0,
        "a target that does not fit is never written"
    );
    assert_eq!(
        readmit(&app, 13, 0, u64::MAX, false),
        0,
        "an automatic row is never written while automatic work is disabled"
    );
    // A row that fits does write, so the guard is effective.
    assert_failed_with(
        app.readmit_storage_blocked_attachments(
            13,
            0,
            u64::MAX,
            true,
            admission(0, u64::MAX, 1),
            |_| 0,
        ),
        "attempt to write a readonly database",
    );
    sql(&store, "PRAGMA query_only=0");
    assert_eq!(readmit(&app, 13, 0, u64::MAX, true), 1);
}

/// A full database can refuse publication after the completed-body receipt.
/// Parking withdraws that receipt, so an automatic-history job readmits and is
/// attempted again instead of ending as an unretained completed body, and its
/// eventual completion ends the park streak.
#[test]
fn storage_park_after_a_receipt_keeps_automatic_history_attemptable() {
    let (store, app, asset) = requested("receipt");
    app.enable_attachment_automatic_history(&asset).unwrap();
    let job = claim(&app, &asset, 12, 100);
    assert!(app.mark_attachment_body_completed(&job, 12).unwrap());
    park(&app, &job, 8192, 12);
    assert_eq!(column(&store, &asset, "body_completed"), Some(0));
    assert_transfer(
        &app,
        "receipt",
        true,
        AttachmentTransferState::StorageBlocked,
    );
    assert_eq!(readmit(&app, 13, 0, u64::MAX, true), 1);
    assert_eq!(
        transfer(&app, "receipt", true).state,
        AttachmentTransferState::Queued,
        "a withdrawn receipt is not an unretained completed body"
    );
    let job = app
        .claim_attachment_acquisition(&asset, 13, 100)
        .unwrap()
        .expect("readmitted work is attempted");
    park(&app, &job, 8192, 13);
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(2));
    assert_eq!(readmit(&app, 14, 0, u64::MAX, true), 1);
    let due = due(&app, &asset).unwrap();
    let job = claim(&app, &asset, due, due + 100);
    assert_completion(&app, &job, due, 10000, AttachmentPublishResult::Published);
    assert_eq!(column(&store, &asset, "storage_park_count"), Some(0));
    assert_read(&app, &asset);
}

/// mdk#2241: a body of at most one staging chunk publishes as an array row that
/// declares `byte_len` on insert, so the insert trigger charges the quota
/// without rewriting the row.
#[test]
fn array_publication_declares_length_and_skips_the_trigger_rewrite() {
    let (store, app, asset) = requested("array");
    let job = claim(&app, &asset, 12, 100);
    let before = store.lock().unwrap().total_changes();
    assert_completion(&app, &job, 12, 10000, AttachmentPublishResult::Published);
    // Exactly the row insert, the usage charge and the job state change: the
    // `byte_len<0` normalizing UPDATE in the insert trigger matched no row.
    assert_eq!(store.lock().unwrap().total_changes() - before, 3);
    let (byte_len, stored_len): (i64, i64) = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT byte_len,length(bytes) FROM retained_attachment_bytes WHERE token=?1",
            [&asset.token],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        (byte_len, stored_len),
        (BODY.len() as i64, BODY.len() as i64)
    );
    assert_eq!(
        app.retained_attachment_byte_count().unwrap(),
        BODY.len() as u64
    );
    assert_read(&app, &asset);
    // The retired bind-the-whole-body form pays the trigger rewrite inside one
    // statement: insert, row rewrite and usage charge also count three, which
    // is the copy the publication path no longer makes.
    seed(&store, "legacy");
    let legacy = request(&app, "legacy");
    let before = store.lock().unwrap().total_changes();
    execute(
        &store,
        "INSERT INTO retained_attachment_bytes(token,bytes) VALUES(?1,?2)",
        params![legacy.token, BODY],
    );
    assert_eq!(store.lock().unwrap().total_changes() - before, 3);
}

/// A body receipt from a superseded attempt never marks the job's body
/// completed; the live attempt still can.
#[test]
fn a_stale_attempt_cannot_mark_the_body_completed() {
    let (store, app, asset) = requested("one");
    let old = claim(&app, &asset, 12, 100);
    app.resume_attachment_acquisitions(13, 64).unwrap();
    let current = claim(&app, &asset, 13, 100);
    let body_completed = || -> i64 {
        scalar(
            &store,
            "SELECT body_completed FROM attachment_acquisition WHERE token=?1",
            [&asset.token],
        )
    };
    assert!(!app.mark_attachment_body_completed(&old, 13).unwrap());
    assert_eq!(body_completed(), 0);
    assert!(app.mark_attachment_body_completed(&current, 13).unwrap());
    assert_eq!(body_completed(), 1);
}

/// A due job whose source became hidden or unaccepted is parked when the
/// worker prepares it, so it cannot hold the head of the due page.
#[test]
fn preparation_parks_due_jobs_whose_source_became_ineligible() {
    for mutation in [
        "UPDATE attachment_history SET visible=0",
        "UPDATE account_groups SET pending_confirmation=1",
    ] {
        let (store, app, asset) = requested("one");
        assert!(
            app.prepare_attachment_acquisition(&asset, 12)
                .unwrap()
                .is_some()
        );
        sql(&store, mutation);
        assert!(
            app.prepare_attachment_acquisition(&asset, 12)
                .unwrap()
                .is_none(),
            "{mutation}"
        );
        let parked: (i64, Option<i64>) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT state,due FROM attachment_acquisition WHERE token=?1",
                [&asset.token],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(parked, (5, None), "{mutation}");
        assert!(candidates(&app, 12, true).is_empty(), "{mutation}");
    }
}

fn sent_source(message: &str) -> StoredAppEvent {
    StoredAppEvent {
        direction: "sent".into(),
        ..source(message)
    }
}

/// Create an accepted outgoing source without bypassing the storage projection.
fn sent(store: &SqliteAccountStorage, message: &str) {
    seed(store, message);
    store
        .app_storage()
        .record_app_event(&sent_source(message))
        .unwrap();
}

/// Count all canonical and upload staging bytes under the shared quota.
fn usage(store: &SqliteAccountStorage) -> u64 {
    store
        .lock()
        .unwrap()
        .query_row(
            "SELECT byte_count FROM attachment_retention_usage WHERE id=1",
            [],
            |r| nonnegative(r, 0),
        )
        .unwrap()
}

fn pending_event(message: &str) -> StoredAppEvent {
    StoredAppEvent {
        source_message_id_hex: None,
        source_epoch: None,
        ..sent_source(message)
    }
}

fn upload_count(store: &SqliteAccountStorage, token: &[u8]) -> i64 {
    scalar(
        store,
        "SELECT count(*) FROM outgoing_attachment_uploads WHERE token=?1",
        [token],
    )
}

fn ownerless_uploads(
    store: &SqliteAccountStorage,
    stage: impl Fn(&SqliteAppStorage, &str) -> Vec<u8>,
) {
    let app = store.app_storage();
    seed(store, "seed");
    for (id, pending) in [("pending-ownerless", true), ("confirmed-ownerless", false)] {
        let event = if pending {
            pending_event(id)
        } else {
            sent_source(id)
        };
        app.record_app_event(&event).unwrap();
        let token = stage(&app, id);
        sql(
            store,
            "CREATE TRIGGER fail_owner BEFORE INSERT ON outgoing_attachment_upload_owners BEGIN SELECT RAISE(ABORT,'generated owner fault'); END;",
        );
        assert_failed_with(
            app.protect_attachment_uploads(GROUP, id, &event.tags),
            "generated owner fault",
        );
        sql(store, "DROP TRIGGER fail_owner");
        app.abandon_attachment_uploads(&[token]).unwrap();
        app.abandon_bound_attachment_uploads(GROUP, &[selected(id).slot])
            .unwrap();
    }
}

mod blocked_sender;
mod body_removals;
mod outgoing;
mod outgoing_files;
mod outgoing_media;
mod promotion;

#[test]
fn automatic_request_moves_queued_work_ahead_of_newer_backlog_but_not_taps() {
    let (store, app) = memory();
    for (message, received_at) in [("shown", 10), ("newer", 20), ("tapped", 5)] {
        execute(
            &store,
            "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0) ON CONFLICT DO NOTHING",
            [GROUP],
        );
        app.record_app_event(&StoredAppEvent {
            received_at,
            ..source(message)
        })
        .unwrap();
        request(&app, message);
    }
    let order = |now| -> Vec<String> {
        app.attachment_transfer_candidates(now, 32, true)
            .unwrap()
            .iter()
            .map(|r| {
                scalar(
                    &store,
                    "SELECT message_id_hex FROM attachment_acquisition WHERE token=?1",
                    [&r.token],
                )
            })
            .collect()
    };
    // Background demand follows message recency.
    assert_eq!(order(30), ["newer", "shown", "tapped"]);
    let tapped = control_entry(&app, "tapped", "source-tapped", 25);
    app.request_explicit_attachment(GROUP, &tapped, digest(), 25)
        .unwrap();
    let policy = policy(true, 100);
    let shown = control_entry(&app, "shown", "source-shown", 30);
    let (status, newly_queued, reprioritized) = app
        .request_automatic_attachment(GROUP, &shown, digest(), 30, (&policy, true))
        .unwrap();
    assert!(!newly_queued, "already queued work is not queued again");
    assert!(reprioritized, "the order changed");
    assert_eq!(status.unwrap().state, AttachmentTransferState::Queued);
    // The shown image overtakes newer background work; a tap stays first.
    assert_eq!(order(30), ["tapped", "shown", "newer"]);
    // A later request in the same clock second still goes first, and
    // repeating the leading request leaves its priority where it is.
    let priority = |message: &str| -> i64 {
        scalar(
            &store,
            "SELECT priority_at FROM attachment_acquisition WHERE message_id_hex=?1",
            [message],
        )
    };
    let newer = control_entry(&app, "newer", "source-newer", 30);
    let moved: Vec<bool> = (0..3)
        .map(|_| {
            app.request_automatic_attachment(GROUP, &newer, digest(), 30, (&policy, true))
                .unwrap()
                .2
        })
        .collect();
    assert_eq!(
        moved,
        [true, false, false],
        "only the request that changes the order reports it"
    );
    assert_eq!(order(30), ["tapped", "newer", "shown"]);
    assert_eq!(priority("newer"), priority("shown") + 1);
    app.request_automatic_attachment(GROUP, &shown, digest(), 30, (&policy, true))
        .unwrap();
    assert_eq!(order(30), ["tapped", "shown", "newer"]);
    // Repeating the leading request seconds later leaves it where it is.
    let leading = priority("shown");
    let (_, _, moved) = app
        .request_automatic_attachment(GROUP, &shown, digest(), 45, (&policy, true))
        .unwrap();
    assert!(!moved, "the leader does not climb with the clock");
    assert_eq!(priority("shown"), leading);
}

/// mdk#3414: readmission releases only the parked jobs free space can fund
/// together, in the order the worker starts them. Each one's charge comes out
/// of what is left for the next, and the first that does not fit ends the
/// batch, so a smaller job behind it cannot take its space. Jobs left out stay
/// storage-blocked with their targets.
#[test]
fn storage_readmission_funds_parked_jobs_together_in_start_order() {
    let (store, app) = memory();
    let floor = STORAGE_READMIT_MARGIN_BYTES;
    let first = park_with_priority(&store, "first", 1000, 30);
    let second = park_with_priority(&store, "second", 1000, 20);
    let small = park_with_priority(&store, "small", 100, 10);
    // Room for each on its own, not for the first two together.
    assert_eq!(readmit_funded(&app, floor + 1500, |_| 0), 1);
    assert_eq!(parked_target(&store, &first), None, "the first leaves");
    assert_eq!(
        parked_target(&store, &second),
        Some(1000),
        "keeps its target"
    );
    assert_eq!(parked_target(&store, &small), Some(100), "cannot overtake");
    // The first is readmitted but has not finished, so its need still counts
    // against the same free space: nothing more is released.
    assert_eq!(readmit_funded(&app, floor + 1500, |_| 1000), 0);
    // With room for the first's need and the second's charge, the second
    // readmits; the small one, charged its need of 1000, does not fit after.
    assert_eq!(readmit_funded(&app, floor + 2100, |_| 1000), 1);
    assert_eq!(parked_target(&store, &second), None);
    assert_eq!(parked_target(&store, &small), Some(100));
    assert_eq!(readmit_funded(&app, floor + 2100, |_| 0), 1);
    assert_eq!(parked_target(&store, &small), None);
}

/// The worker starts explicit work first, so readmission funds it first too:
/// an older tap is released before a newer automatic job that would take its
/// space.
#[test]
fn storage_readmission_funds_explicit_work_first() {
    let (store, app) = memory();
    let tapped = park_with_priority(&store, "tapped", 1000, 5);
    execute(
        &store,
        "UPDATE attachment_acquisition SET explicit_request=1 WHERE token=?1",
        [&tapped.token],
    );
    let newer = park_with_priority(&store, "newer", 1000, 50);
    assert_eq!(
        readmit_funded(&app, STORAGE_READMIT_MARGIN_BYTES + 1500, |_| 0),
        1
    );
    assert_eq!(parked_target(&store, &tapped), None);
    assert_eq!(parked_target(&store, &newer), Some(1000));
}

/// A job is charged what admission needs for its checkpoint now when that
/// exceeds its recorded target (its prefix was pruned, or the limit rose), so
/// a second job is not released into space the first will use.
#[test]
fn storage_readmission_charges_the_live_admission_need() {
    let (store, app) = memory();
    let stale = park_with_priority(&store, "stale", 100, 30);
    let next = park_with_priority(&store, "next", 100, 20);
    let floor = STORAGE_READMIT_MARGIN_BYTES;
    // Both targets fit, but the first now needs 1000.
    assert_eq!(readmit_funded(&app, floor + 1050, |_| 1000), 1);
    assert_eq!(parked_target(&store, &stale), None);
    assert_eq!(parked_target(&store, &next), Some(100));
}

/// Park one requested job with `headroom` and a priority.
fn park_with_priority(
    store: &SqliteAccountStorage,
    message: &str,
    headroom: u64,
    priority: i64,
) -> AttachmentAssetRef {
    let app = store.app_storage();
    seed(store, message);
    let asset = request(&app, message);
    let job = claim(&app, &asset, 12, 100);
    park(&app, &job, headroom, 12);
    prioritize(store, &asset, priority);
    asset
}

fn prioritize(store: &SqliteAccountStorage, asset: &AttachmentAssetRef, priority: i64) {
    execute(
        store,
        "UPDATE attachment_acquisition SET priority_at=?2 WHERE token=?1",
        params![asset.token, priority],
    );
}

/// The parked job's recorded target, or `None` once it left `StorageBlocked`.
fn parked_target(store: &SqliteAccountStorage, asset: &AttachmentAssetRef) -> Option<i64> {
    store
        .lock()
        .unwrap()
        .query_row(
            "SELECT storage_blocked_headroom FROM attachment_acquisition WHERE token=?1 AND state=4",
            [&asset.token],
            |row| row.get::<_, Option<i64>>(0),
        )
        .optional()
        .unwrap()
        .flatten()
}

/// Readmit with no reserve and admission that admits every checkpoint, so
/// only the funding rule and `need` decide.
fn readmit_funded(store: &SqliteAppStorage, free: u64, need: impl Fn(Option<u64>) -> u64) -> usize {
    store
        .readmit_storage_blocked_attachments(
            13,
            0,
            free,
            true,
            ReadmitAdmission {
                checkpointed_at_least: 0,
                uncheckpointed: true,
            },
            need,
        )
        .unwrap()
}

/// A readmitted job's need keeps counting after it records progress, which
/// clears its park streak: while it is in flight, and once it falls back to a
/// retry holding its checkpoint. A second job is not released into space the
/// first still needs.
#[test]
fn storage_readmission_counts_a_readmitted_job_through_checkpoint_progress() {
    let (store, app) = memory();
    let floor = STORAGE_READMIT_MARGIN_BYTES;
    let first = park_with_priority(&store, "first", 1000, 30);
    let second = park_with_priority(&store, "second", 1000, 20);
    assert_eq!(readmit_funded(&app, floor + 1500, |_| 1000), 1);
    let job = claim(&app, &first, 13, 100);
    let identity = partial_identity(4096);
    assert!(checkpoint(&app, &job, &identity, 0, &[7; 64], 13).unwrap());
    let streak: i64 = scalar(
        &store,
        "SELECT storage_park_count FROM attachment_acquisition WHERE token=?1",
        [&first.token],
    );
    assert_eq!(streak, 0, "progress clears the park streak");
    assert_eq!(
        readmit_funded(&app, floor + 1500, |_| 1000),
        0,
        "in flight, it still counts"
    );
    sql(
        &store,
        "UPDATE attachment_acquisition SET state=2,attempt=NULL,due=0 WHERE message_id_hex='first'",
    );
    assert_eq!(
        readmit_funded(&app, floor + 1500, |_| 1000),
        0,
        "retrying with its checkpoint, it still counts"
    );
    assert_eq!(parked_target(&store, &second), Some(1000));
}

/// Only jobs readmission released reserve space while queued or retrying: an
/// unrelated download in network backoff with a checkpoint reserves nothing,
/// so it cannot keep a parked job blocked while the worker could start it.
#[test]
fn storage_readmission_ignores_retrying_jobs_it_did_not_release() {
    let (store, app, busy) = requested("backoff");
    let job = claim(&app, &busy, 12, 100);
    assert!(checkpoint(&app, &job, &partial_identity(4096), 0, &[7; 64], 12).unwrap());
    sql(
        &store,
        "UPDATE attachment_acquisition SET state=2,attempt=NULL,due=100000 WHERE message_id_hex='backoff'",
    );
    let image = park_with_priority(&store, "image", 1000, 20);
    assert_eq!(
        readmit_funded(&app, STORAGE_READMIT_MARGIN_BYTES + 1500, |_| 1000),
        1
    );
    assert_eq!(parked_target(&store, &image), None);
}

/// The attachment pass's schedule names the earliest timed row among its
/// candidates: a request due now, a claim's lease end, a failure's retry,
/// and none once the body is published; an explicit-only policy skips
/// automatic rows (mdk#2923).
#[test]
fn attachment_work_schedule_names_the_earliest_timed_candidate() {
    let (store, app) = memory();
    let next = |automatic| app.attachment_work_schedule(automatic).unwrap().next_at;
    assert_eq!(
        app.attachment_work_schedule(true).unwrap(),
        crate::AttachmentWorkSchedule::default()
    );
    seed(&store, "one");
    let one = request(&app, "one");
    assert_eq!(next(true), Some(11), "requested");
    assert_eq!(
        next(false),
        None,
        "an automatic row is no explicit candidate"
    );
    assert!(
        app.attachment_work_schedule(true).unwrap().pending_now,
        "its demand"
    );
    let job = claim(&app, &one, 11, 100);
    assert_eq!(next(true), Some(100), "the lease end");
    assert!(app.fail_attachment_acquisition(&job, Some(50)).unwrap());
    assert_eq!(next(true), Some(50), "the retry");
    seed(&store, "two");
    let two = request(&app, "two");
    assert_eq!(next(true), Some(11), "new request before retry");
    let other = claim(&app, &two, 12, 100);
    assert_eq!(next(true), Some(50), "retry before later lease");
    assert!(app.fail_attachment_acquisition(&other, Some(40)).unwrap());
    assert_eq!(next(true), Some(40), "second job retries first");
    let other = claim(&app, &two, 40, 100);
    assert!(app.fail_attachment_acquisition(&other, Some(75)).unwrap());
    assert_eq!(next(true), Some(50), "first job retries first");
    let job = claim(&app, &one, 50, 100);
    app.complete_attachment_acquisition(&job, BODY, 50, 10000)
        .unwrap();
    assert_eq!(next(true), Some(75), "remaining retry");
    let job = claim(&app, &two, 75, 100);
    app.complete_attachment_acquisition(&job, BODY, 75, 10000)
        .unwrap();
    assert_eq!(next(true), None, "published");
    assert!(!app.attachment_work_schedule(true).unwrap().polling);
}

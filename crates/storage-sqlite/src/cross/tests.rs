//! Crossing contracts the protocol and app owners cannot prove alone.

use crate::SqliteAccountStorage;
use crate::app::account_projection::DeleteLocalGroupDataResult;
use rusqlite::params;

fn count(store: &SqliteAccountStorage, sql: &str) -> i64 {
    store
        .lock()
        .unwrap()
        .query_row(sql, [], |row| row.get(0))
        .unwrap()
}

/// The logical wipe has committed when the checkpoint finish runs, so a
/// failed finish reports that wipe instead of an error that would invite the
/// caller to restore erased state, and keeps the intent so a retry erases the
/// WAL.
#[test]
fn a_failed_checkpoint_finish_reports_the_committed_wipe_and_keeps_its_intent() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    store
        .lock()
        .unwrap()
        .execute_batch(
            "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('aa', '', 0);
             CREATE TRIGGER fail_finish BEFORE DELETE ON secure_delete_checkpoint_intents
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();

    assert_eq!(
        store.delete_local_group_data("aa").unwrap(),
        DeleteLocalGroupDataResult {
            deleted_rows: 1,
            completed_pending_checkpoint: false,
            erasure_pending: true,
        }
    );
    assert_eq!(count(&store, "SELECT count(*) FROM account_groups"), 0);
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secure_delete_checkpoint_intents"
        ),
        1
    );

    store
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_finish")
        .unwrap();
    assert_eq!(
        store.delete_local_group_data("aa").unwrap(),
        DeleteLocalGroupDataResult {
            deleted_rows: 1,
            completed_pending_checkpoint: true,
            erasure_pending: false,
        }
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secure_delete_checkpoint_intents"
        ),
        0
    );
}

/// The app queues an engine authority request only for a message the engine
/// still holds in that group, once.
#[test]
fn an_authority_backfill_is_queued_once_and_only_for_a_message_the_engine_holds() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let conn = store.lock().unwrap();
    conn.execute_batch(
        "INSERT INTO cgka_groups(id, epoch, record) VALUES (x'01', 7, x'00'), (x'02', 7, x'00');
         INSERT INTO cgka_messages(id, group_id, epoch, state, record)
         VALUES (x'aa', x'01', 7, 0, x'00');",
    )
    .unwrap();
    for (message, group) in [(b"\xaa", b"\x02"), (b"\xbb", b"\x01")] {
        super::authority::request_authority_backfill(&conn, message, group, b"stray").unwrap();
    }
    super::authority::request_authority_backfill(&conn, b"\xaa", b"\x01", b"first").unwrap();
    super::authority::request_authority_backfill(&conn, b"\xaa", b"\x01", b"again").unwrap();

    let queued = conn
        .prepare("SELECT message_id, group_id, record FROM pending_application_authority")
        .unwrap()
        .query_map(params![], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(queued, [(vec![0xaa], vec![0x01], b"first".to_vec())]);
}

/// Both the retained chat and a device-group association are private group
/// data, even when a terminal local delete keeps the disband tombstone.
#[test]
fn terminal_local_delete_removes_sibling_welcome_timing_associations() {
    let store = SqliteAccountStorage::in_memory_for_test().unwrap();
    store.lock().unwrap().execute_batch(
        "INSERT INTO cgka_groups(id, epoch, record) VALUES(x'aa', 1, x'00');
         INSERT INTO cgka_disband_tombstones(group_id, record) VALUES(x'aa', x'00');
         INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES('aa', '', 0);
         INSERT INTO sibling_welcome_resends(welcome_id, chat_id, device_group_id, target_slot, carrier, prepared_carrier, last_carrier_created_at)
         VALUES(x'01', x'aa', x'bb', zeroblob(32), x'11', x'11', 1),
               (x'02', x'bb', x'aa', zeroblob(32), x'12', x'12', 1),
               (x'03', x'bb', x'cc', zeroblob(32), x'13', x'13', 1);"
    ).unwrap();
    store.delete_local_group_data("aa").unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM sibling_welcome_resends"),
        1
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM sibling_welcome_resends WHERE welcome_id=x'03'"
        ),
        1
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM cgka_groups WHERE id=x'aa'"),
        0
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM cgka_disband_tombstones WHERE group_id=x'aa'"
        ),
        1
    );
}

/// A commit refusal (mdk#2333) and a change not delivered (mdk#2332) go with
/// their group's local state, by each wipe branch: forgetting the group and
/// deleting a terminal one remove them, while wiping an active chat keeps the
/// group live, so the warning stays.
#[test]
fn commit_outcome_records_go_with_a_forgotten_or_terminal_group_and_outlive_an_active_wipe() {
    for ((case, tombstone, forget, kept), (table, key)) in [
        ("active wipe", false, false, 1),
        ("terminal delete", true, false, 0),
        ("forget", false, true, 0),
    ]
    .into_iter()
    .flat_map(|wipe| {
        [
            ("cgka_commit_refusals", "fanout_id"),
            ("cgka_changes_not_delivered", "commit_id"),
        ]
        .map(|table| (wipe, table))
    }) {
        let store = SqliteAccountStorage::in_memory_for_test().unwrap();
        store
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES(x'aa', 1, x'00');
                 INSERT INTO {table}({key}, group_id, record) VALUES(x'01', x'aa', x'00');"
            ))
            .unwrap();
        if tombstone {
            store
                .lock()
                .unwrap()
                .execute_batch(
                    "INSERT INTO cgka_disband_tombstones(group_id, record) VALUES(x'aa', x'00');",
                )
                .unwrap();
        }
        if forget {
            store
                .forget_group_local_data("aa", cgka_traits::Timestamp(1))
                .unwrap();
        } else {
            store.delete_local_group_data("aa").unwrap();
        }
        assert_eq!(
            count(&store, &format!("SELECT count(*) FROM {table}")),
            kept,
            "{table}: {case}"
        );
    }
}

/// Regression for #3798: uppercase or mixed-case `group_id_hex` inputs must
/// normalize to lowercase once before deleting across all app tables and
/// recording the deletion frontier.
#[test]
fn delete_local_group_data_and_forget_normalize_uppercase_group_id_hex() {
    let store = SqliteAccountStorage::in_memory_for_test().unwrap();
    store
        .lock()
        .unwrap()
        .execute_batch(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES(x'aabb', 1, x'00'), (x'ccdd', 1, x'00');
             INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
             VALUES('aabb', '', 0), ('ccdd', '', 0);
             INSERT INTO app_events(group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
             VALUES('aabb', 'm1', 'received', 's', 'secret', 9, '[]', 1, 1);
             INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES('aabb', 1), ('ccdd', 1);
             INSERT INTO encrypted_media_epoch_secrets(group_id_hex, component_id, source_epoch, secret, created_at_unix_seconds)
             VALUES('aabb', 0, 1, x'0102', 1);
             INSERT INTO device_groups(group_id_hex, trust, key_package_ref_hex, recorded_at)
             VALUES('ccdd', 'untrusted', NULL, 1);
             INSERT INTO message_drafts(group_id_hex, content, created_at_ms, updated_at_ms)
             VALUES('ccdd', 'draft', 1, 1);
             INSERT INTO chat_pin_positions(group_id_hex, ordinal) VALUES('ccdd', 1);",
        )
        .unwrap();

    let wiped = store.delete_local_group_data("AABB").unwrap();
    assert!(wiped.did_delete(), "uppercase wipe must delete app rows");
    for table in [
        "account_groups",
        "app_events",
        "chat_list_rows",
        "encrypted_media_epoch_secrets",
    ] {
        assert_eq!(
            count(
                &store,
                &format!("SELECT count(*) FROM {table} WHERE group_id_hex = 'aabb'")
            ),
            0,
            "{table} still retained rows after uppercase delete_local_group_data"
        );
    }
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM local_group_deletion_frontiers WHERE group_id_hex = 'aabb'"
        ),
        1
    );

    assert!(
        store
            .forget_group_local_data("CcDd", cgka_traits::Timestamp(10))
            .unwrap()
    );
    for table in [
        "account_groups",
        "chat_list_rows",
        "device_groups",
        "message_drafts",
        "chat_pin_positions",
    ] {
        assert_eq!(
            count(
                &store,
                &format!("SELECT count(*) FROM {table} WHERE group_id_hex = 'ccdd'")
            ),
            0,
            "{table} still retained rows after mixed-case forget_group_local_data"
        );
    }
}

/// Regression for PR #3818 review: migration 0228 canonicalizes pre-existing
/// mixed-case rows and pending WAL checkpoint intents on upgrade so plain
/// indexed lowercase wipes and checkpoint retries handle them without loose
/// index scans or `LOWER(...)` runtime predicates.
#[test]
fn delete_local_group_data_wipes_persisted_mixed_case_rows_and_pre_upgrade_intents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mixed-case-wipe.sqlite");
    let key = crate::SqlCipherKey::raw([0x77; 32]);
    let op = crate::app::account_projection::SECURE_DELETE_LOCAL_GROUP_OPERATION;

    // Seed a pre-0228 encrypted database containing mixed-case/uppercase rows
    // and pre-upgrade uppercase/colliding pending WAL checkpoint intents.
    {
        let mut raw = rusqlite::Connection::open(&path).unwrap();
        crate::open_hardened_sqlcipher(&raw, &key, crate::SqlCipherHardening::live_cache())
            .unwrap();
        crate::base::migrations::run_through(&mut raw, 227).unwrap();
        raw.execute_batch(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES(x'aabb', 1, x'00'), (x'ccdd', 1, x'00');
             INSERT INTO account_groups(group_id_hex, endpoint, updated_at)
             VALUES('AABB', '', 0), ('CcDd', '', 0), ('DD01', '', 0);
             INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES('AABB', 1), ('CcDd', 1);
             INSERT INTO app_events(
                 group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                 tags_json, recorded_at, received_at
             ) VALUES('AABB', 'm1', 'received', 'alice', 'persisted uppercase', 9, '[]', 1, 1);
             INSERT INTO message_timeline(
                 group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                 tags_json, timeline_at, received_at, reactions_json
             ) VALUES('AABB', 'm1', 'received', 'alice', 'persisted uppercase', 9, '[]', 1, 1, '[]');
             INSERT INTO encrypted_media_epoch_secrets(
                 group_id_hex, component_id, source_epoch, secret, created_at_unix_seconds
             ) VALUES('AABB', 0, 1, x'0102', 1);
             INSERT INTO device_groups(group_id_hex, trust, key_package_ref_hex, recorded_at)
             VALUES('CcDd', 'untrusted', NULL, 1);
             INSERT INTO message_drafts(group_id_hex, content, created_at_ms, updated_at_ms)
             VALUES('CcDd', 'draft', 1, 1);",
        )
        .unwrap();
        raw.execute(
            r#"INSERT INTO secure_delete_checkpoint_intents(operation_kind, scope, intent_nonce, result_json)
               VALUES(?1, 'EEFF', randomblob(16), '{"deleted_rows":4,"completed_pending_checkpoint":false,"erasure_pending":false}'),
                     (?1, 'DD01', randomblob(16), '{"deleted_rows":3,"completed_pending_checkpoint":false,"erasure_pending":false}'),
                     (?1, 'FF01', randomblob(16), '{"deleted_rows":2,"completed_pending_checkpoint":false,"erasure_pending":false}'),
                     (?1, 'ff01', randomblob(16), '{"deleted_rows":5,"completed_pending_checkpoint":false,"erasure_pending":false}')"#,
            params![op],
        )
        .unwrap();
    }

    // Opening runs migration 0228 and canonicalizes every persisted group id
    // and checkpoint scope to lowercase ASCII.
    let store = SqliteAccountStorage::open_encrypted_with_options(
        &path,
        &key,
        crate::SqliteStorageOptions {
            busy_timeout_ms: 0,
            ..crate::SqliteStorageOptions::default()
        },
    )
    .unwrap();

    // 1. Public app-event write with uppercase group id also stores canonical
    //    lowercase on disk, and lowercase wipe deletes both migrated and new rows.
    let update = store
        .app_storage()
        .record_app_event(&crate::StoredAppEvent {
            group_id_hex: "AABB".to_owned(),
            message_id_hex: "m2".to_owned(),
            source_message_id_hex: None,
            source_epoch: None,
            direction: "received".to_owned(),
            sender: "alice".to_owned(),
            plaintext: "written after upgrade".to_owned(),
            kind: 9,
            tags: Vec::new(),
            recorded_at: 2,
            received_at: 2,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
    assert_eq!(update.group_id_hex, "aabb");
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM app_events WHERE group_id_hex = 'aabb'"
        ),
        2
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM app_events WHERE group_id_hex != lower(group_id_hex)"
        ),
        0
    );

    let wiped = store.delete_local_group_data("aabb").unwrap();
    assert!(
        wiped.did_delete(),
        "wipe must delete migrated and newly written rows"
    );
    for table in [
        "app_events",
        "message_timeline",
        "account_groups",
        "chat_list_rows",
        "encrypted_media_epoch_secrets",
    ] {
        assert_eq!(
            count(
                &store,
                &format!("SELECT count(*) FROM {table} WHERE LOWER(group_id_hex) = 'aabb'")
            ),
            0,
            "{table} still retained rows after lowercase wipe"
        );
    }
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM encrypted_media_epoch_secret_retirement_watermarks WHERE group_id_hex = 'aabb'"
        ),
        1
    );

    assert!(
        store
            .forget_group_local_data("ccdd", cgka_traits::Timestamp(10))
            .unwrap()
    );
    for table in [
        "account_groups",
        "chat_list_rows",
        "device_groups",
        "message_drafts",
    ] {
        assert_eq!(
            count(
                &store,
                &format!("SELECT count(*) FROM {table} WHERE LOWER(group_id_hex) = 'ccdd'")
            ),
            0,
            "{table} still retained rows after lowercase forget"
        );
    }

    // 2. Pre-upgrade pending WAL checkpoint intent migrated from `'EEFF'` -> `'eeff'`:
    //    an empty retry while WAL checkpoint is blocked reports `erasure_pending = true`,
    //    and a retry after the reader releases consumes it and reports completion.
    let reader = rusqlite::Connection::open(&path).unwrap();
    crate::open_hardened_sqlcipher(&reader, &key, crate::SqlCipherHardening::cipher_only())
        .unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM sqlite_master;")
        .unwrap();

    let blocked_retry = store.delete_local_group_data("eeff").unwrap();
    assert_eq!(
        blocked_retry,
        DeleteLocalGroupDataResult {
            deleted_rows: 4,
            completed_pending_checkpoint: false,
            erasure_pending: true,
        },
        "empty retry must preserve migrated pending checkpoint intent while reader blocks WAL truncate"
    );

    reader.execute_batch("COMMIT;").unwrap();
    drop(reader);

    let completed_retry = store.delete_local_group_data("EEFF").unwrap();
    assert_eq!(
        completed_retry,
        DeleteLocalGroupDataResult {
            deleted_rows: 4,
            completed_pending_checkpoint: true,
            erasure_pending: false,
        },
        "empty retry after reader releases must consume migrated pending intent"
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secure_delete_checkpoint_intents WHERE scope = 'eeff'"
        ),
        0
    );

    // 3. Merging a new deletion onto a migrated intent (`'DD01'` -> `'dd01'`)
    //    accumulates the deleted row count under canonical lowercase scope.
    let reader = rusqlite::Connection::open(&path).unwrap();
    crate::open_hardened_sqlcipher(&reader, &key, crate::SqlCipherHardening::cipher_only())
        .unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM sqlite_master;")
        .unwrap();

    let merged_blocked = store.delete_local_group_data("dd01").unwrap();
    assert_eq!(
        merged_blocked,
        DeleteLocalGroupDataResult {
            deleted_rows: 4,
            completed_pending_checkpoint: false,
            erasure_pending: true,
        }
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secure_delete_checkpoint_intents WHERE scope = 'dd01'"
        ),
        1
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secure_delete_checkpoint_intents WHERE scope = 'DD01'"
        ),
        0
    );
    reader.execute_batch("COMMIT;").unwrap();
    drop(reader);

    let merged_done = store.delete_local_group_data("DD01").unwrap();
    assert_eq!(
        merged_done,
        DeleteLocalGroupDataResult {
            deleted_rows: 4,
            completed_pending_checkpoint: true,
            erasure_pending: false,
        }
    );

    // 4. Colliding pre-upgrade uppercase (`'FF01'`, 2) and lowercase (`'ff01'`, 5)
    //    intents were folded by migration 0228 into a single lowercase row (7)
    //    that completes atomically on retry.
    let combined_done = store.delete_local_group_data("ff01").unwrap();
    assert_eq!(
        combined_done,
        DeleteLocalGroupDataResult {
            deleted_rows: 7,
            completed_pending_checkpoint: true,
            erasure_pending: false,
        }
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM secure_delete_checkpoint_intents"
        ),
        0
    );
}

/// Regression for #3798 / PR #3818 review: wiping an uppercase or mixed-case
/// group must leave a canonical retirement barrier that fences subsequent
/// `remember_encrypted_media_epoch_secret`, `encrypted_media_epoch_secret`, and
/// `encrypted_media_epoch_secret_may_be_served` calls made with any casing,
/// and migration 0228 canonicalizes pre-existing non-lowercase watermarks.
#[test]
fn uppercase_wipe_retirement_watermark_fences_uppercase_secret_restoration() {
    let mut raw = rusqlite::Connection::open_in_memory().unwrap();
    raw.pragma_update(None, "foreign_keys", true).unwrap();
    crate::base::migrations::run_through(&mut raw, 227).unwrap();
    raw.execute(
        "INSERT INTO encrypted_media_epoch_secret_retirement_watermarks(
             group_id_hex, retired_through_epoch, retired_at_unix_seconds
         ) VALUES('EE01', 10, 1), ('EeFf', 10, 1)",
        [],
    )
    .unwrap();
    let store = SqliteAccountStorage::from_connection_with_options(
        raw,
        crate::SqliteStorageOptions::default(),
    )
    .unwrap();
    let app = store.app_storage();

    app.remember_encrypted_media_epoch_secret("AABB", 1, 5, b"original-secret")
        .unwrap();
    assert_eq!(
        app.encrypted_media_epoch_secret("AABB", 1, 5)
            .unwrap()
            .as_deref(),
        Some(b"original-secret".as_slice())
    );
    assert!(
        app.encrypted_media_epoch_secret_may_be_served("AABB", 5)
            .unwrap()
    );

    let wiped = store.delete_local_group_data("AABB").unwrap();
    assert!(wiped.did_delete());

    // Attempting to re-insert the wiped epoch secret with uppercase or
    // mixed-case group id must be fenced by the retirement watermark.
    app.remember_encrypted_media_epoch_secret("AABB", 1, 5, b"resurrected")
        .unwrap();
    app.remember_encrypted_media_epoch_secret("AaBb", 1, 5, b"resurrected")
        .unwrap();
    for casing in ["AABB", "AaBb", "aabb"] {
        assert_eq!(
            app.encrypted_media_epoch_secret(casing, 1, 5).unwrap(),
            None,
            "wiped secret must not be restorable under casing {casing}"
        );
        assert!(
            !app.encrypted_media_epoch_secret_may_be_served(casing, 5)
                .unwrap(),
            "may_be_served must remain false under casing {casing}"
        );
    }

    // Pre-existing uppercase/mixed-case watermarks migrated by 0228 must fence
    // both lowercase and uppercase callers.
    for (target, probe) in [
        ("ee01", "ee01"),
        ("eeff", "eeff"),
        ("EEFF", "eeff"),
        ("EeFf", "eeff"),
    ] {
        app.remember_encrypted_media_epoch_secret(target, 1, 5, b"blocked")
            .unwrap();
        assert_eq!(
            app.encrypted_media_epoch_secret(probe, 1, 5).unwrap(),
            None,
            "migrated watermark must fence secret restoration for {target} -> {probe}"
        );
        assert!(
            !app.encrypted_media_epoch_secret_may_be_served(probe, 5)
                .unwrap(),
            "migrated watermark must keep may_be_served false for {probe}"
        );
    }
}

/// Regression for #3798 / PR #3818 review: mixed-case secrets and app events
/// without matching `account_groups` / `chat_list_rows` rows (both via public
/// API canonicalization and upgraded from pre-0228 storage) are wiped and
/// fenced by `delete_local_group_data`.
#[test]
fn wipe_discovers_and_fences_mixed_case_secrets_and_events_without_projection_rows() {
    let mut raw = rusqlite::Connection::open_in_memory().unwrap();
    raw.pragma_update(None, "foreign_keys", true).unwrap();
    crate::base::migrations::run_through(&mut raw, 227).unwrap();
    raw.execute_batch(
        "INSERT INTO encrypted_media_epoch_secrets(
             group_id_hex, component_id, source_epoch, secret, created_at_unix_seconds
         ) VALUES('CcDd', 1, 7, x'9988', 1);
         INSERT INTO app_events(
             group_id_hex, message_id_hex, direction, sender, plaintext, kind,
             tags_json, recorded_at, received_at
         ) VALUES('CcDd', 'm-mixed', 'received', 'alice', 'secret plaintext', 9, '[]', 1, 1);",
    )
    .unwrap();
    let store = SqliteAccountStorage::from_connection_with_options(
        raw,
        crate::SqliteStorageOptions::default(),
    )
    .unwrap();
    let app = store.app_storage();

    // 1. Mixed-case secret persisted via the public API with no projection row.
    app.remember_encrypted_media_epoch_secret("AaBb", 1, 5, b"mixed-api-secret")
        .unwrap();
    assert_eq!(
        app.encrypted_media_epoch_secret("AaBb", 1, 5)
            .unwrap()
            .as_deref(),
        Some(b"mixed-api-secret".as_slice())
    );

    let wiped_ab = store.delete_local_group_data("aabb").unwrap();
    assert!(
        wiped_ab.did_delete(),
        "wipe must delete mixed-case secret even without a projection row"
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM encrypted_media_epoch_secrets WHERE LOWER(group_id_hex) = 'aabb'"
        ),
        0
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM encrypted_media_epoch_secret_retirement_watermarks WHERE group_id_hex = 'aabb'"
        ),
        1
    );
    app.remember_encrypted_media_epoch_secret("AaBb", 1, 5, b"resurrected")
        .unwrap();
    assert_eq!(
        app.encrypted_media_epoch_secret("AaBb", 1, 5).unwrap(),
        None
    );
    assert!(
        !app.encrypted_media_epoch_secret_may_be_served("AaBb", 5)
            .unwrap()
    );

    // 2. Pre-0228 mixed-case secret and app event with no projection row.
    let wiped_cd = store.delete_local_group_data("ccdd").unwrap();
    assert!(
        wiped_cd.did_delete(),
        "wipe must delete migrated mixed-case rows without projection rows"
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM encrypted_media_epoch_secrets WHERE LOWER(group_id_hex) = 'ccdd'"
        ),
        0
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM app_events WHERE LOWER(group_id_hex) = 'ccdd'"
        ),
        0
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM encrypted_media_epoch_secret_retirement_watermarks WHERE group_id_hex = 'ccdd'"
        ),
        1
    );
}

/// Regression for #3798 / PR #3818 review: with migration 0228 + boundary
/// canonicalization enforcing lowercase `group_id_hex` on disk,
/// `delete_local_group_data` must use direct single-seek indexed `group_id_hex = ?1`
/// queries on large message tables without loose-index-scan CTEs or `LOWER(...)`.
#[test]
fn delete_local_group_data_uses_group_id_indexes_on_large_tables() {
    thread_local! {
        static TRACED_SQLS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    fn record_queries(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Stmt(_, sql) = event
            && (sql.contains("FROM app_events")
                || sql.contains("FROM message_timeline")
                || sql.contains("FROM encrypted_media_epoch_secrets")
                || sql.contains("FROM secure_delete_checkpoint_intents"))
        {
            TRACED_SQLS.with_borrow_mut(|sqls| sqls.push(sql.to_owned()));
        }
    }

    let store = SqliteAccountStorage::in_memory_for_test().unwrap();
    store
        .lock()
        .unwrap()
        .execute_batch(
            "INSERT INTO app_events(
                 group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                 tags_json, recorded_at, received_at
             ) VALUES ('aabb', 'm1', 'received', 'alice', 'hi', 9, '[]', 1, 1);
             INSERT INTO message_timeline(
                 group_id_hex, message_id_hex, direction, sender, plaintext, kind,
                 tags_json, timeline_at, received_at, reactions_json
             ) VALUES ('aabb', 'm1', 'received', 'alice', 'hi', 9, '[]', 1, 1, '[]');",
        )
        .unwrap();
    TRACED_SQLS.with_borrow_mut(Vec::clear);
    store
        .lock()
        .unwrap()
        .trace_v2(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(record_queries),
        )
        .unwrap();
    store.delete_local_group_data("AABB").unwrap();
    store
        .lock()
        .unwrap()
        .trace_v2(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();

    let sqls = TRACED_SQLS.take();
    assert!(
        sqls.iter().any(|s| s.contains("DELETE FROM app_events "))
            && sqls
                .iter()
                .any(|s| s.contains("DELETE FROM message_timeline ")),
        "expected direct DELETEs for app_events and message_timeline: {sqls:?}"
    );
    assert!(
        sqls.iter()
            .all(|s| !s.contains("WITH RECURSIVE") && !s.to_ascii_lowercase().contains("lower(")),
        "wipe must not emit recursive CTEs or LOWER() predicates: {sqls:?}"
    );
    let conn = store.lock().unwrap();
    for sql in sqls {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let params_vec = vec!["aabb"; stmt.parameter_count()];
        let details: Vec<String> = stmt
            .query_map(rusqlite::params_from_iter(params_vec), |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details.iter().any(|line| {
                line.contains("SEARCH app_events USING ")
                    || line.contains("SEARCH message_timeline USING ")
                    || line.contains("SEARCH encrypted_media_epoch_secrets USING ")
                    || line.contains("SEARCH secure_delete_checkpoint_intents USING ")
            }),
            "expected indexed SEARCH plan for `{sql}`, got {details:?}"
        );
        assert!(
            !details.iter().any(|line| {
                line.contains("SCAN app_events")
                    || line.contains("SCAN message_timeline")
                    || line.contains("SCAN encrypted_media_epoch_secrets")
                    || line.contains("SCAN secure_delete_checkpoint_intents")
            }),
            "must not full-table SCAN for `{sql}`, got {details:?}"
        );
    }
}

/// Regression for #3798 / PR #3818 review: public read/write boundaries
/// canonicalize uppercase/mixed-case `group_id_hex` inputs to lowercase ASCII
/// on disk and return consistent results regardless of caller casing.
#[test]
fn public_api_boundaries_canonicalize_uppercase_group_ids_on_write_and_read() {
    let store = SqliteAccountStorage::in_memory_for_test().unwrap();
    let app = store.app_storage();

    // Timeline write & read boundaries.
    let update = app
        .record_app_event(&crate::StoredAppEvent {
            group_id_hex: "AbCd01".to_owned(),
            message_id_hex: "m1".to_owned(),
            source_message_id_hex: Some("src1".to_owned()),
            source_epoch: Some(3),
            direction: "received".to_owned(),
            sender: "alice".to_owned(),
            plaintext: "hello".to_owned(),
            kind: 9,
            tags: Vec::new(),
            recorded_at: 10,
            received_at: 10,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
    assert_eq!(update.group_id_hex, "abcd01");
    for casing in ["ABCD01", "AbCd01", "abcd01"] {
        let msg = app.timeline_message(casing, "m1").unwrap().unwrap();
        assert_eq!(msg.group_id_hex, "abcd01");
        let target = app.timeline_message_target(casing, "m1").unwrap().unwrap();
        assert_eq!(target.plaintext, "hello");
        let page = app
            .message_timeline(crate::TimelineMessageQuery {
                group_id_hex: Some(casing.to_owned()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].group_id_hex, "abcd01");
        let exported = app.history_export_page(casing, None, 20, 10).unwrap();
        assert_eq!(exported.len(), 1);
    }

    // Link chat report (`group_id` column) boundary.
    app.save_link_chat_report(
        "AbCd01",
        &crate::LinkChatReport {
            slot: "slot-1".to_owned(),
            link_ref: "ref-1".to_owned(),
            digest: vec![1, 2, 3],
            total: 2,
            remaining: 1,
            closed: 0,
            expires_at: 1_000,
        },
    )
    .unwrap();
    for casing in ["ABCD01", "AbCd01", "abcd01"] {
        assert_eq!(app.link_chat_reports(casing, 500).unwrap().len(), 1);
    }

    // Blocked notification suppression (`group_id` column) boundary.
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES('mallory', 0, 1)",
            [],
        )
        .unwrap();
    assert!(
        app.suppress_blocked_notification("mallory", "AbCd01", "m-blk")
            .unwrap()
    );
    for casing in ["ABCD01", "AbCd01", "abcd01"] {
        assert!(
            app.blocked_notification_suppressed(casing, "m-blk")
                .unwrap()
        );
    }

    // Verify zero non-lowercase rows exist on disk in any written table.
    for (table, column) in [
        ("app_events", "group_id_hex"),
        ("message_timeline", "group_id_hex"),
        ("link_chat_reports", "group_id"),
        ("blocked_notification_suppressions", "group_id"),
    ] {
        assert_eq!(
            count(
                &store,
                &format!("SELECT count(*) FROM {table} WHERE {column} != lower({column})")
            ),
            0,
            "{table}.{column} must only store canonical lowercase group ids"
        );
    }
}

fn seed_route_recovery_state(
    store: &SqliteAccountStorage,
    group_id: &[u8],
    route_id: [u8; 32],
    relays: &[&str],
    now: u64,
    event_seed: u8,
) {
    use crate::{
        CopyFloorReason, RecoveryCoverageProof, RecoveryCoverageRange, RecoveryCoverageSlice,
        RecoveryRelayCaps, RecoveryUnitOutcome, RecoveryUnitPolicy, TransportReconciliationItem,
        TransportReconciliationRoute,
    };
    let app = store.app_storage();
    let route = TransportReconciliationRoute::Group(route_id);
    let policy = RecoveryUnitPolicy {
        backoff_base_seconds: 30,
        backoff_cap_seconds: 300,
        break_after_no_progress: 3,
        unreachable_retry_seconds: 30,
        cooldown_after_unreachable: 3,
        cooldown_base_seconds: 60,
        cooldown_cap_seconds: 3_600,
        max_attempts_per_hour: 120,
        max_event_bytes_per_hour: 64 * 1024 * 1024,
        recheck_interval_seconds: 86_400,
        recheck_after_cooldown_seconds: 3_600,
        recheck_cooldown_skew_seconds: 900,
        probe_base_seconds: 3_600,
        probe_cap_seconds: 86_400,
        max_broken_probes: 10,
        slow_route_demote_streak: 2,
        slow_route_backoff_streak: 4,
        slow_route_backoff_base_seconds: 30,
        slow_route_backoff_cap_seconds: 1_800,
        max_route_attempts_per_hour: 240,
        max_route_event_bytes_per_hour: 128 << 20,
    };
    app.widen_recovery_coverage_goals(
        std::slice::from_ref(&route),
        now - 1_000,
        CopyFloorReason::Clamp,
    )
    .unwrap();
    app.record_reconciliation_items(std::iter::once((
        &route,
        &TransportReconciliationItem {
            event_id: [event_seed; 32],
            created_at: now - 500,
        },
    )))
    .unwrap();
    app.uncover_recovery_coverage(
        std::slice::from_ref(&route),
        now - 900,
        CopyFloorReason::Loss,
    )
    .unwrap();
    let mark = app.recovery_coverage_mark().unwrap();
    for relay in relays {
        app.record_recovery_relay_caps(
            relay,
            Some(RecoveryRelayCaps {
                max_limit: Some(500),
                negentropy: true,
            }),
            now,
        )
        .unwrap();
        let slice = RecoveryCoverageSlice {
            route: &route,
            relay,
            since_seconds: now - 800,
            until_seconds: now - 700,
            proof: RecoveryCoverageProof::SweepSlice,
        };
        app.record_recovery_coverage_since(&[slice], now, mark)
            .unwrap();
        app.begin_recovery_unit_attempt(&route, relay, None, now)
            .unwrap();
        app.settle_recovery_unit_with_pacing(
            &route,
            relay,
            RecoveryUnitOutcome::NoProgress,
            None,
            crate::RecoveryRoutePacingUpdate::Slow,
            &policy,
            now + 10,
        )
        .unwrap();
        app.set_recovery_unit_fences(
            &route,
            relay,
            &[RecoveryCoverageRange {
                since_seconds: now - 600,
                until_seconds: now - 550,
            }],
        )
        .unwrap();
    }
    let staged_id = [event_seed.wrapping_add(1); 32];
    let conn = store.lock().unwrap();
    conn.execute(
        "INSERT INTO account_recovery_staged
         (event_id, route_kind, route_id, relay, created_at_seconds, payload, metadata, format, bytes, staged_at_seconds)
         VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8)",
        params![
            staged_id.as_slice(),
            route_id.as_slice(),
            relays[0],
            (now - 400) as i64,
            b"sensitive-group-payload".as_slice(),
            b"sensitive-group-meta".as_slice(),
            43_i64,
            now as i64
        ],
    )
    .unwrap();
    conn.execute_batch(
        "INSERT OR IGNORE INTO account_state(label, local_account_id_hex, updated_at)
         VALUES ('default', 'aa', 1);
         INSERT OR IGNORE INTO account_delivery_loss_evidence
         (account_label, cause, marker_token, pending_since, dropped_count)
         VALUES ('default', 1, 1, 100, 1);",
    )
    .unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO account_delivery_loss_evidence_routes
         (account_label, cause, marker_token, route_kind, route_id, bound_seconds)
         VALUES ('default', 1, 1, 1, ?1, ?2)",
        params![route_id.as_slice(), (now - 500) as i64],
    )
    .unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO account_recovery_coverage_released (route_kind, route_id, second)
         VALUES (1, ?1, ?2)",
        params![route_id.as_slice(), (now - 450) as i64],
    )
    .unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO account_recovery_coverage_remainders
         (route_kind, route_id, since_seconds, until_seconds, park_revision, parked_at_seconds)
         VALUES (1, ?1, ?2, ?3, 1, ?4)",
        params![
            route_id.as_slice(),
            (now - 950) as i64,
            (now - 900) as i64,
            now as i64
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO account_recovery_unit_spans
         (route_kind, route_id, relay, kind, since_seconds, until_seconds, reason)
         VALUES (1, ?1, ?2, 0, ?3, ?4, NULL)",
        params![
            route_id.as_slice(),
            relays[0],
            (now - 650) as i64,
            (now - 620) as i64
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO account_recovery_copies (group_id, install_epoch, floor_seconds)
         VALUES (?1, 2, ?2)",
        params![group_id, (now - 1_000) as i64],
    )
    .unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO account_recovery_copy_routes (group_id, route_kind, route_id)
         VALUES (?1, 1, ?2)",
        params![group_id, route_id.as_slice()],
    )
    .unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO account_recovery_copy_units (group_id, route_kind, route_id, relay)
         VALUES (?1, 1, ?2, ?3)",
        params![group_id, route_id.as_slice(), relays[0]],
    )
    .unwrap();
}

const ROUTE_RECOVERY_TABLES: &[&str] = &[
    "transport_reconciliation_items",
    "transport_reconciliation_route_state",
    "account_recovery_coverage",
    "account_recovery_coverage_goals",
    "account_recovery_coverage_released",
    "account_recovery_coverage_remainders",
    "account_recovery_coverage_uncovers",
    "account_recovery_units",
    "account_recovery_route_budget",
    "account_recovery_route_pacing",
    "account_recovery_unit_spans",
    "account_recovery_unit_fences",
    "account_recovery_staged",
    "account_delivery_loss_evidence_routes",
    "account_recovery_copy_routes",
    "account_recovery_copy_units",
];

fn count_for_route(store: &SqliteAccountStorage, table: &str, route_id: &[u8; 32]) -> i64 {
    store
        .lock()
        .unwrap()
        .query_row(
            &format!("SELECT count(*) FROM {table} WHERE route_kind = 1 AND route_id = ?1"),
            params![route_id.as_slice()],
            |row| row.get(0),
        )
        .unwrap()
}

/// Forgetting a group locally must erase every route-keyed recovery table row
/// (including staged payloads/metadata), its copy tracking, and any relay used
/// exclusively by the forgotten group, while leaving surviving groups, shared
/// relays, and account-wide uncover entries intact.
#[test]
fn forget_group_local_erases_all_route_recovery_state_and_exclusive_relays() {
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::types::EpochId;

    let store = SqliteAccountStorage::in_memory().unwrap();
    let now = crate::base::codec::unix_now_seconds_i64() as u64;
    let forgotten = cgka_traits::GroupId::new(vec![0x11; 16]);
    let survivor = cgka_traits::GroupId::new(vec![0x22; 16]);
    let route_forgotten = [0xA1; 32];
    let route_survivor = [0xB2; 32];

    {
        let conn = store.lock().unwrap();
        for group in [&forgotten, &survivor] {
            conn.execute(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, 1, x'00')",
                params![group.as_slice()],
            )
            .unwrap();
        }
    }
    store
        .put_transport_group_route(&route_forgotten, &forgotten, EpochId(1))
        .unwrap();
    store
        .put_transport_group_route(&route_survivor, &survivor, EpochId(1))
        .unwrap();

    let exclusive = "wss://forgotten-only.example";
    let shared = "wss://shared.example";
    // Capture a fetch mark before the forgotten route's loss + forget to prove
    // a stale completion cannot re-create coverage after the uncover row goes.
    let stale_mark = store.app_storage().recovery_coverage_mark().unwrap();
    seed_route_recovery_state(
        &store,
        forgotten.as_slice(),
        route_forgotten,
        &[exclusive, shared],
        now,
        0x10,
    );
    seed_route_recovery_state(
        &store,
        survivor.as_slice(),
        route_survivor,
        &[shared],
        now,
        0x20,
    );
    // Add an account-wide uncover row (`route_kind IS NULL`) to prove erasure
    // only removes route-scoped rows.
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO account_recovery_coverage_uncovers
             (generation, route_kind, route_id, since_seconds, until_seconds, recorded_at_seconds)
             VALUES (999, NULL, NULL, ?1, NULL, ?2)",
            params![(now - 500) as i64, now as i64],
        )
        .unwrap();

    assert!(
        store
            .forget_group_local(&forgotten, cgka_traits::Timestamp(now))
            .unwrap()
    );

    for table in ROUTE_RECOVERY_TABLES {
        assert_eq!(
            count_for_route(&store, table, &route_forgotten),
            0,
            "{table} still retained rows for forgotten route"
        );
        assert!(
            count_for_route(&store, table, &route_survivor) > 0,
            "{table} lost rows for surviving route"
        );
    }
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM account_recovery_copies WHERE group_id = ?1",
                params![forgotten.as_slice()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM account_recovery_relays WHERE relay = ?1",
                params![exclusive],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0,
        "relay exclusive to forgotten group must be erased"
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM account_recovery_relays WHERE relay = ?1",
                params![shared],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        1,
        "shared relay must stay for surviving group"
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM account_recovery_coverage_uncovers WHERE route_kind IS NULL"
        ),
        1,
        "account-wide uncover row must stay intact"
    );

    // A stale fetch whose mark predates the forgotten route's loss must be
    // rejected instead of re-creating coverage for the forgotten route.
    let stale_slice = crate::RecoveryCoverageSlice {
        route: &crate::TransportReconciliationRoute::Group(route_forgotten),
        relay: exclusive,
        since_seconds: now - 900,
        until_seconds: now - 800,
        proof: crate::RecoveryCoverageProof::SweepSlice,
    };
    assert!(
        !store
            .app_storage()
            .record_recovery_coverage_since(&[stale_slice], now, stale_mark)
            .unwrap(),
        "stale fetch predating deleted route's uncover must be rejected"
    );
    assert_eq!(
        count_for_route(&store, "account_recovery_coverage", &route_forgotten),
        0,
        "rejected stale fetch must not recreate deleted route coverage"
    );
}

/// Terminal local group deletion (disbanded/left group) and single-route
/// deletion both purge all route-keyed recovery rows and exclusive relays.
#[test]
fn terminal_local_delete_and_route_deletes_purge_route_recovery_state() {
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::types::EpochId;

    let store = SqliteAccountStorage::in_memory().unwrap();
    let now = crate::base::codec::unix_now_seconds_i64() as u64;
    let terminal_group = cgka_traits::GroupId::new(vec![0x33; 16]);
    let active_group = cgka_traits::GroupId::new(vec![0x44; 16]);
    let route_terminal = [0xC3; 32];
    let route_old = [0xD4; 32];
    let route_current = [0xE5; 32];

    {
        let conn = store.lock().unwrap();
        for group in [&terminal_group, &active_group] {
            conn.execute(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, 1, x'00')",
                params![group.as_slice()],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO cgka_disband_tombstones(group_id, record) VALUES (?1, x'00')",
            params![terminal_group.as_slice()],
        )
        .unwrap();
    }
    for (route, group, epoch) in [
        (route_terminal, &terminal_group, 1),
        (route_old, &active_group, 1),
        (route_current, &active_group, 2),
    ] {
        store
            .put_transport_group_route(&route, group, EpochId(epoch))
            .unwrap();
    }

    let relay_terminal = "wss://terminal-only.example";
    let relay_old = "wss://old-route-only.example";
    let relay_current = "wss://current-route.example";
    seed_route_recovery_state(
        &store,
        terminal_group.as_slice(),
        route_terminal,
        &[relay_terminal],
        now,
        0x30,
    );
    seed_route_recovery_state(
        &store,
        active_group.as_slice(),
        route_old,
        &[relay_old],
        now,
        0x40,
    );
    seed_route_recovery_state(
        &store,
        active_group.as_slice(),
        route_current,
        &[relay_current],
        now,
        0x50,
    );

    // 1. Terminal delete_local_group_data wipes route recovery state before
    //    `DELETE FROM cgka_groups` cascades `cgka_transport_group_routes`.
    store
        .delete_local_group_data(&hex::encode(terminal_group.as_slice()))
        .unwrap();
    for table in ROUTE_RECOVERY_TABLES {
        assert_eq!(
            count_for_route(&store, table, &route_terminal),
            0,
            "{table} still retained rows after terminal delete_local_group_data"
        );
    }
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM account_recovery_relays WHERE relay = ?1",
                params![relay_terminal],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );

    // 2. Deleting a rotated old route purges its recovery rows and exclusive
    //    relay while preserving the group's current route.
    store.delete_transport_group_route(&route_old).unwrap();
    for table in ROUTE_RECOVERY_TABLES {
        assert_eq!(
            count_for_route(&store, table, &route_old),
            0,
            "{table} still retained rows after delete_transport_group_route"
        );
        assert!(
            count_for_route(&store, table, &route_current) > 0,
            "{table} lost rows for surviving current route"
        );
    }
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM account_recovery_relays WHERE relay = ?1",
                params![relay_old],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM account_recovery_relays WHERE relay = ?1",
                params![relay_current],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        1
    );
}

#[test]
fn forget_and_terminal_delete_wipe_durable_invite_plans() {
    use crate::{
        StoredInvitePlan, StoredInvitePlanMember, StoredInvitePlanMemberStatus,
        StoredInvitePlanSource, StoredInvitePlanStatus, StoredInviteTreeMode,
    };

    let store = SqliteAccountStorage::in_memory_for_test().unwrap();
    let app = store.app_storage();

    let make_plan = |plan_id: &str, group_hex: &str| StoredInvitePlan {
        plan_id: plan_id.to_owned(),
        group_id_hex: group_hex.to_owned(),
        source: StoredInvitePlanSource::Invite,
        status: StoredInvitePlanStatus::Active,
        held_reason: None,
        created_at_ms: 100,
        updated_at_ms: 100,
        next_attempt_at_ms: 0,
        retry_attempts: 0,
        directory_incomplete_attempts: 0,
        next_batch_seq: 1,
        in_flight: None,
        pending_batches: Vec::new(),
        terminal_failure_kind: None,
        members: vec![StoredInvitePlanMember {
            position: 0,
            account_id_hex: "11".repeat(32),
            initial_admin: false,
            tree_mode: StoredInviteTreeMode::Inline,
            status: StoredInvitePlanMemberStatus::Pending,
            updated_at_ms: 100,
        }],
    };

    // 1. Terminal delete_local_group_data wipes plans and cascades member rows.
    store
        .lock()
        .unwrap()
        .execute_batch(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES(x'aabb', 1, x'00');
             INSERT INTO cgka_disband_tombstones(group_id, record) VALUES(x'aabb', x'00');",
        )
        .unwrap();
    app.create_invite_plan(&make_plan("plan-terminal", "AABB"))
        .unwrap();
    store.delete_local_group_data("AABB").unwrap();
    assert!(app.get_invite_plan("plan-terminal").unwrap().is_none());
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM app_invite_plan_members WHERE plan_id = 'plan-terminal'"
        ),
        0
    );

    // 2. forget_group_local_data wipes plans and cascades member rows.
    store
        .lock()
        .unwrap()
        .execute_batch("INSERT INTO cgka_groups(id, epoch, record) VALUES(x'ccdd', 1, x'00');")
        .unwrap();
    app.create_invite_plan(&make_plan("plan-forget", "ccdd"))
        .unwrap();
    assert!(
        store
            .forget_group_local_data("CCDD", cgka_traits::Timestamp(10))
            .unwrap()
    );
    assert!(app.get_invite_plan("plan-forget").unwrap().is_none());
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM app_invite_plan_members WHERE plan_id = 'plan-forget'"
        ),
        0
    );
}

#[test]
fn reinit_lineage_terminal_wipe_retains_guard_and_forget_clears_edges() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let g1 = GroupId::new(vec![0x11; 16]);
    let g2 = GroupId::new(vec![0x22; 16]);
    let g3 = GroupId::new(vec![0x33; 16]);

    store
        .lock()
        .unwrap()
        .execute_batch(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES
                (x'11111111111111111111111111111111', 4, x'00'),
                (x'22222222222222222222222222222222', 1, x'00'),
                (x'33333333333333333333333333333333', 1, x'00');",
        )
        .unwrap();
    let e12 = GroupReInitLineageEdge {
        predecessor_group_id: g1.clone(),
        successor_group_id: g2.clone(),
        old_group_epoch: EpochId(4),
        new_ciphersuite: 0x0021,
        authenticated_at: Timestamp(100),
    };
    let e23 = GroupReInitLineageEdge {
        predecessor_group_id: g2.clone(),
        successor_group_id: g3.clone(),
        old_group_epoch: EpochId(1),
        new_ciphersuite: 0x0021,
        authenticated_at: Timestamp(200),
    };
    store.record_group_reinit_lineage(&e12).unwrap();
    store.record_group_reinit_lineage(&e23).unwrap();

    // Terminal local wipe of G1 removes cgka_groups(G1) without writing a deletion
    // frontier, while retaining G1 -> G2 as the durable ReInit anti-rollback guard.
    assert!(
        store
            .delete_local_group_data(&hex::encode(g1.as_slice()))
            .unwrap()
            .did_delete()
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM cgka_groups WHERE id = x'11111111111111111111111111111111'"
        ),
        0
    );
    assert_eq!(
        store.list_group_reinit_lineage().unwrap(),
        vec![e12.clone(), e23]
    );
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM local_group_deletion_frontiers WHERE group_id_hex = '11111111111111111111111111111111'"
        ),
        0
    );

    // Forgetting successor G2 removes only G2 -> G3 and preserves wiped G1 -> G2.
    assert!(
        store
            .forget_group_local_data(&hex::encode(g2.as_slice()), Timestamp(250))
            .unwrap()
    );
    assert_eq!(
        store.list_group_reinit_lineage().unwrap(),
        vec![e12.clone()]
    );

    // Forgetting terminal successor G3 likewise leaves G1 -> G2 intact.
    assert!(
        store
            .forget_group_local_data(&hex::encode(g3.as_slice()), Timestamp(275))
            .unwrap()
    );
    assert_eq!(store.list_group_reinit_lineage().unwrap(), vec![e12]);

    // Explicit forget of G1 itself removes G1 -> G2.
    assert!(
        store
            .forget_group_local_data(&hex::encode(g1.as_slice()), Timestamp(300))
            .unwrap()
    );
    assert!(store.list_group_reinit_lineage().unwrap().is_empty());
}

#[test]
fn stitched_reinit_head_wipe_clears_predecessor_and_retains_lineage_guard() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let g1 = GroupId::new(vec![0x41; 16]);
    let g2 = GroupId::new(vec![0x42; 16]);
    let g1_hex = hex::encode(g1.as_slice());
    let g2_hex = hex::encode(g2.as_slice());

    store
        .lock()
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES
                (x'{g1_hex}', 4, x'00'),
                (x'{g2_hex}', 1, x'00');
             INSERT INTO cgka_messages(id, group_id, epoch, state, insert_order, record) VALUES
                (x'aa', x'{g2_hex}', 1, 0, 7, x'00');
             INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES
                ('{g1_hex}', '', 100),
                ('{g2_hex}', '', 200);
             INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES
                ('{g1_hex}', 100),
                ('{g2_hex}', 200);
             INSERT INTO conversation_read_state(group_id_hex, initialized_at, updated_at) VALUES
                ('{g1_hex}', 10, 100);"
        ))
        .unwrap();
    let edge = GroupReInitLineageEdge {
        predecessor_group_id: g1.clone(),
        successor_group_id: g2.clone(),
        old_group_epoch: EpochId(4),
        new_ciphersuite: 0x0021,
        authenticated_at: Timestamp(300),
    };
    store.record_group_reinit_lineage(&edge).unwrap();
    store
        .stitch_all_pending_reinit_continuity(400, "", &|_, _| false)
        .unwrap();

    assert!(store.delete_local_group_data(&g2_hex).unwrap().did_delete());
    assert_eq!(count(&store, "SELECT count(*) FROM account_groups"), 0);
    assert_eq!(count(&store, "SELECT count(*) FROM chat_list_rows"), 0);
    assert_eq!(
        count(&store, "SELECT count(*) FROM conversation_read_state"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_continuity"),
        0
    );
    assert_eq!(
        count(
            &store,
            &format!("SELECT count(*) FROM cgka_groups WHERE id = x'{g1_hex}'")
        ),
        0,
        "terminal predecessor cgka_groups row must be wiped"
    );
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT count(*) FROM local_group_deletion_frontiers WHERE group_id_hex = '{g1_hex}'"
            )
        ),
        0
    );
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT message_insert_order FROM local_group_deletion_frontiers WHERE group_id_hex = '{g2_hex}'"
            )
        ),
        7
    );
    assert_eq!(
        store.list_group_reinit_lineage().unwrap(),
        vec![edge],
        "non-forget wipe on stitched head must preserve cgka_group_reinit_lineage anti-rollback guard"
    );
}

#[test]
fn stitched_reinit_predecessor_wipe_detaches_prefix_and_reanchors_surviving_head() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let g1 = GroupId::new(vec![0x51; 16]);
    let g2 = GroupId::new(vec![0x52; 16]);
    let g3 = GroupId::new(vec![0x53; 16]);
    let g1_hex = hex::encode(g1.as_slice());
    let g2_hex = hex::encode(g2.as_slice());
    let g3_hex = hex::encode(g3.as_slice());
    let msg_g2 = "22".repeat(32);
    let msg_g3 = "33".repeat(32);

    store
        .lock()
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES
                (x'{g1_hex}', 4, x'00'),
                (x'{g2_hex}', 2, x'00'),
                (x'{g3_hex}', 1, x'00');
             INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES
                ('{g1_hex}', '', 100),
                ('{g2_hex}', '', 200),
                ('{g3_hex}', '', 300);
             INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES
                ('{g1_hex}', 100),
                ('{g2_hex}', 200),
                ('{g3_hex}', 300);
             INSERT INTO app_events(group_id_hex, message_id_hex, direction, kind, sender, plaintext, tags_json, source_epoch, recorded_at, received_at) VALUES
                ('{g2_hex}', '{msg_g2}', 'received', 9, 'peer', 'm2', '[]', 1, 200, 200),
                ('{g3_hex}', '{msg_g3}', 'received', 9, 'peer', 'm3', '[]', 1, 300, 300);
             INSERT INTO conversation_read_state(group_id_hex, last_read_message_id_hex, last_read_timeline_at, initialized_at, updated_at, manually_marked_unread, last_read_order_class, last_read_order_primary, last_read_order_phase, last_read_order_at) VALUES
                ('{g3_hex}', '{msg_g3}', 300, 10, 300, 0, 9, 1, 1, 300);
             INSERT INTO chat_list_unread_ready_groups(group_id_hex) VALUES ('{g3_hex}');"
        ))
        .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: g1,
            successor_group_id: g2.clone(),
            old_group_epoch: EpochId(4),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(200),
        })
        .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: g2,
            successor_group_id: g3,
            old_group_epoch: EpochId(2),
            new_ciphersuite: 0x0022,
            authenticated_at: Timestamp(300),
        })
        .unwrap();
    store
        .stitch_all_pending_reinit_continuity(400, "", &|_, _| false)
        .unwrap();

    // Case A: wiping G1 detaches G1 -> G2 while [G2, G3] survives and shifts G3 read order class 9 -> 5.
    assert!(store.delete_local_group_data(&g1_hex).unwrap().did_delete());
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_continuity"),
        1
    );
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT last_read_order_class FROM conversation_read_state WHERE group_id_hex = '{g3_hex}'"
            )
        ),
        5
    );
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT count(*) FROM chat_list_unread_ready_groups WHERE group_id_hex = '{g3_hex}'"
            )
        ),
        0
    );

    // Case B: move G3's read marker onto G2's message, then wipe G2 so G3 is isolated and its
    // read floor resets to 0.
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE conversation_read_state
             SET last_read_message_id_hex = ?2, last_read_order_class = 1
             WHERE group_id_hex = ?1",
            rusqlite::params![&g3_hex, &msg_g2],
        )
        .unwrap();
    assert!(store.delete_local_group_data(&g2_hex).unwrap().did_delete());
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_continuity"),
        0
    );
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT last_read_order_class FROM conversation_read_state WHERE group_id_hex = '{g3_hex}'"
            )
        ),
        0
    );
    assert_eq!(
        count(
            &store,
            &format!("SELECT count(*) FROM account_groups WHERE group_id_hex = '{g3_hex}'")
        ),
        1
    );
}

#[test]
fn stitched_reinit_predecessor_forget_clears_edge_forgets_pred_and_reanchors_head() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let g1 = GroupId::new(vec![0x61; 16]);
    let g2 = GroupId::new(vec![0x62; 16]);
    let g1_hex = hex::encode(g1.as_slice());
    let g2_hex = hex::encode(g2.as_slice());
    let msg_g2 = "66".repeat(32);

    store
        .lock()
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES
                (x'{g1_hex}', 4, x'00'),
                (x'{g2_hex}', 1, x'00');
             INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES
                ('{g1_hex}', '', 100),
                ('{g2_hex}', '', 200);
             INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES
                ('{g1_hex}', 100),
                ('{g2_hex}', 200);
             INSERT INTO app_events(group_id_hex, message_id_hex, direction, kind, sender, plaintext, tags_json, recorded_at, received_at) VALUES
                ('{g2_hex}', '{msg_g2}', 'received', 9, 'peer', 'm2', '[]', 200, 200);
             INSERT INTO conversation_read_state(group_id_hex, last_read_message_id_hex, last_read_timeline_at, initialized_at, updated_at, manually_marked_unread, last_read_order_class, last_read_order_primary, last_read_order_phase, last_read_order_at) VALUES
                ('{g2_hex}', '{msg_g2}', 200, 10, 200, 0, 5, 1, 1, 200);"
        ))
        .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: g1.clone(),
            successor_group_id: g2.clone(),
            old_group_epoch: EpochId(4),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(300),
        })
        .unwrap();
    store
        .stitch_all_pending_reinit_continuity(350, "", &|_, _| false)
        .unwrap();

    assert!(
        store
            .forget_group_local_data(&g1_hex, Timestamp(400))
            .unwrap()
    );
    assert!(store.is_group_forgotten(&g1).unwrap());
    assert!(!store.is_group_forgotten(&g2).unwrap());
    assert!(store.list_group_reinit_lineage().unwrap().is_empty());
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_continuity"),
        0
    );
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT last_read_order_class FROM conversation_read_state WHERE group_id_hex = '{g2_hex}'"
            )
        ),
        1
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_detached"),
        0
    );
}

#[test]
fn detached_reinit_predecessor_blocks_restitch_and_is_cleared_by_import_or_forget() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    let g1 = GroupId::new(vec![0x71; 16]);
    let g2 = GroupId::new(vec![0x72; 16]);
    let g1_hex = hex::encode(g1.as_slice());
    let g2_hex = hex::encode(g2.as_slice());

    store
        .lock()
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES
                (x'{g1_hex}', 4, x'00'),
                (x'{g2_hex}', 1, x'00');
             INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES
                ('{g1_hex}', '', 100),
                ('{g2_hex}', '', 200);
             INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES
                ('{g1_hex}', 100),
                ('{g2_hex}', 200);"
        ))
        .unwrap();
    let edge = GroupReInitLineageEdge {
        predecessor_group_id: g1.clone(),
        successor_group_id: g2,
        old_group_epoch: EpochId(4),
        new_ciphersuite: 0x0021,
        authenticated_at: Timestamp(300),
    };
    store.record_group_reinit_lineage(&edge).unwrap();
    assert_eq!(
        store
            .stitch_all_pending_reinit_continuity(350, "", &|_, _| false)
            .unwrap()
            .len(),
        1
    );

    // Local wipe on stitched predecessor G1 detaches G1 from app continuity while retaining the
    // durable cgka_group_reinit_lineage anti-rollback guard.
    assert!(store.delete_local_group_data(&g1_hex).unwrap().did_delete());
    assert_eq!(
        store.list_group_reinit_lineage().unwrap(),
        vec![edge.clone()]
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_continuity"),
        0
    );
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT count(*) FROM app_group_reinit_detached WHERE predecessor_group_id_hex = '{g1_hex}'"
            )
        ),
        1
    );
    assert!(
        store
            .stitch_all_pending_reinit_continuity(400, "", &|_, _| false)
            .unwrap()
            .is_empty(),
        "detached predecessor must not re-stitch while durable lineage guard persists"
    );

    // Explicit history/backup import clears app_group_reinit_detached and re-stitches cleanly.
    store
        .ensure_hidden_reinit_predecessor_for_import(
            &g1_hex,
            &g2_hex,
            4,
            0x0021,
            450,
            ("", &|_, _| false),
        )
        .unwrap();
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_detached"),
        0
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_continuity"),
        1
    );

    // Local wipe detaches again, and explicit forget clears both app_group_reinit_detached and
    // cgka_group_reinit_lineage.
    assert!(store.delete_local_group_data(&g1_hex).unwrap().did_delete());
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_detached"),
        1
    );
    assert!(
        store
            .forget_group_local_data(&g1_hex, Timestamp(500))
            .unwrap()
    );
    assert_eq!(
        count(&store, "SELECT count(*) FROM app_group_reinit_detached"),
        0
    );
    assert!(store.list_group_reinit_lineage().unwrap().is_empty());
    assert!(!store.list_group_reinit_lineage().unwrap().contains(&edge));
}

#[test]
fn stitched_reinit_prefix_wipe_and_forget_purge_head_preview_and_unread_rows() {
    use crate::base::test_support::sample_group;
    use crate::{
        ChatListQuery, SelfMembership, StoredAccountGroup, StoredAccountState, StoredAppEvent,
    };
    use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage as _;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let no_mentions = |_plaintext: &str, _tags: &[Vec<String>]| false;
    let mk_group = |group_id_hex: &str| StoredAccountGroup {
        group_id_hex: group_id_hex.to_owned(),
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
        pending_confirmation: false,
        member_count: None,
        direct_member_ids_hex: None,
        presentation_member_ids_hex: None,
        welcomer_account_id_hex: None,
        via_welcome_message_id_hex: None,
        nostr_routing_last_epoch: 0,
        prior_nostr_routes: Vec::new(),
        self_membership: SelfMembership::Member,
        reinitialized: false,
        components: Vec::new(),
    };
    let mk_msg = |group_id_hex: &str, id: &str, epoch: u64, at: u64, text: &str| StoredAppEvent {
        group_id_hex: group_id_hex.to_owned(),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("src-{id}")),
        source_epoch: Some(epoch),
        direction: "received".to_owned(),
        sender: "bb".to_owned(),
        plaintext: text.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        recorded_at: at,
        received_at: at,
        origin_commit_id: Some(format!("commit-{id}")),
        moderation_grant: false,
    };

    // Case 1: G1 -> G2 where G2's stored preview & unread row come solely from G1.
    // Both delete_local_group_data(G1) and forget_group_local_data(G1) must scrub G1
    // plaintext from G2's chat_list_rows and chat_list_unread_messages immediately.
    for use_forget in [false, true] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let g1 = GroupId::new(vec![0x71; 16]);
        let g2 = GroupId::new(vec![0x72; 16]);
        let g1_hex = hex::encode(g1.as_slice());
        let g2_hex = hex::encode(g2.as_slice());
        store.put_group(&sample_group(g1.clone(), 4, 1)).unwrap();
        store.put_group(&sample_group(g2.clone(), 1, 1)).unwrap();
        app.save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![mk_group(&g1_hex), mk_group(&g2_hex)],
                ..StoredAccountState::default()
            },
            256,
            300,
        )
        .unwrap();
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1,
                successor_group_id: g2,
                old_group_epoch: EpochId(4),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(100),
            })
            .unwrap();
        store
            .stitch_all_pending_reinit_continuity(120, "", &|_, _| false)
            .unwrap();

        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO conversation_read_state(group_id_hex, initialized_at, updated_at)
                 VALUES (?1, 10, 10)",
                params![&g2_hex],
            )
            .unwrap();
        app.record_app_event(&mk_msg(
            &g1_hex,
            "g1-secret-msg",
            4,
            200,
            "secret-g1-preview",
        ))
        .unwrap();
        let before = app
            .refresh_chat_list_row("aa", &g2_hex, &no_mentions)
            .unwrap()
            .unwrap();
        assert_eq!(before.unread_count, 1);
        assert_eq!(
            before.last_message.as_ref().map(|m| m.plaintext.as_str()),
            Some("secret-g1-preview")
        );

        if use_forget {
            assert!(
                store
                    .forget_group_local_data(&g1_hex, Timestamp(400))
                    .unwrap()
            );
        } else {
            assert!(store.delete_local_group_data(&g1_hex).unwrap().did_delete());
        }

        let (persisted_id, persisted_preview, persisted_unread, persisted_first): (
            Option<String>,
            Option<String>,
            i64,
            Option<String>,
        ) = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT last_message_id_hex, last_message_preview, unread_count, first_unread_message_id_hex
                 FROM chat_list_rows WHERE group_id_hex = ?1",
                params![&g2_hex],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(persisted_id, None);
        assert_eq!(persisted_preview, None);
        assert_eq!(persisted_unread, 0);
        assert_eq!(persisted_first, None);
        assert_eq!(
            count(
                &store,
                &format!(
                    "SELECT count(*) FROM chat_list_unread_messages WHERE group_id_hex = '{g2_hex}'"
                )
            ),
            0
        );

        let after_row = app.chat_list_row(&g2_hex).unwrap().unwrap();
        assert!(after_row.last_message.is_none());
        assert_eq!(after_row.unread_count, 0);
        assert!(after_row.first_unread_message_id_hex.is_none());
        let rows = app.chat_list_rows(ChatListQuery::default()).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].last_message.is_none());
        assert_eq!(rows[0].unread_count, 0);
    }

    // Case 2: 3-hop chain G1 -> G2 -> G3 where all three hops have unread messages.
    // Forgetting G1 purges G1's unread row from G3, shifts G2/G3 unread order classes
    // from [5, 9] down to [1, 5], and keeps surviving G2/G3 messages intact.
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let g1 = GroupId::new(vec![0x81; 16]);
    let g2 = GroupId::new(vec![0x82; 16]);
    let g3 = GroupId::new(vec![0x83; 16]);
    let g1_hex = hex::encode(g1.as_slice());
    let g2_hex = hex::encode(g2.as_slice());
    let g3_hex = hex::encode(g3.as_slice());
    store.put_group(&sample_group(g1.clone(), 4, 1)).unwrap();
    store.put_group(&sample_group(g2.clone(), 2, 1)).unwrap();
    store.put_group(&sample_group(g3.clone(), 1, 1)).unwrap();
    app.save_account_projection_state(
        &StoredAccountState {
            label: "alice".to_owned(),
            groups: vec![mk_group(&g1_hex), mk_group(&g2_hex), mk_group(&g3_hex)],
            ..StoredAccountState::default()
        },
        256,
        300,
    )
    .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: g1.clone(),
            successor_group_id: g2.clone(),
            old_group_epoch: EpochId(4),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(100),
        })
        .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: g2,
            successor_group_id: g3,
            old_group_epoch: EpochId(2),
            new_ciphersuite: 0x0022,
            authenticated_at: Timestamp(200),
        })
        .unwrap();
    store
        .stitch_all_pending_reinit_continuity(250, "", &|_, _| false)
        .unwrap();
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO conversation_read_state(group_id_hex, initialized_at, updated_at)
             VALUES (?1, 10, 10)",
            params![&g3_hex],
        )
        .unwrap();
    app.record_app_event(&mk_msg(
        &g1_hex,
        "msg-g1-forgot",
        4,
        100,
        "secret-g1-forgotten",
    ))
    .unwrap();
    app.record_app_event(&mk_msg(&g2_hex, "msg-g2-keep", 2, 200, "surviving-g2"))
        .unwrap();
    app.record_app_event(&mk_msg(&g3_hex, "msg-g3-keep", 1, 300, "unread-g3"))
        .unwrap();
    let g3_before = app
        .refresh_chat_list_row("aa", &g3_hex, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(g3_before.unread_count, 3);

    assert!(
        store
            .forget_group_local_data(&g1_hex, Timestamp(400))
            .unwrap()
    );
    assert_eq!(
        count(
            &store,
            &format!("SELECT count(*) FROM app_events WHERE group_id_hex = '{g1_hex}'")
        ),
        0
    );
    let unread_classes: Vec<(String, i64)> = {
        let conn = store.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT message_id_hex, timeline_order_class
                 FROM chat_list_unread_messages
                 WHERE group_id_hex = ?1
                 ORDER BY timeline_order_class ASC, message_id_hex ASC",
            )
            .unwrap();
        stmt.query_map(params![&g3_hex], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    assert_eq!(
        unread_classes,
        vec![("msg-g2-keep".to_owned(), 1), ("msg-g3-keep".to_owned(), 5),]
    );
    let g3_after = app.chat_list_row(&g3_hex).unwrap().unwrap();
    assert_eq!(g3_after.unread_count, 2);
    assert_eq!(
        g3_after.first_unread_message_id_hex.as_deref(),
        Some("msg-g2-keep")
    );
    assert_eq!(
        g3_after.last_message.as_ref().map(|m| m.plaintext.as_str()),
        Some("unread-g3")
    );
}

#[test]
fn stitch_batch_interrupted_after_a_commit_returns_the_committed_edges() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};
    use rusqlite::functions::FunctionFlags;

    let store = SqliteAccountStorage::in_memory().unwrap();
    let ids: Vec<GroupId> = (0x51..=0x53).map(|b| GroupId::new(vec![b; 16])).collect();
    let hexes: Vec<String> = ids.iter().map(|g| hex::encode(g.as_slice())).collect();
    let (g1, g2, g3) = (&hexes[0], &hexes[1], &hexes[2]);
    {
        let conn = store.lock().unwrap();
        conn.execute_batch(&format!(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES
                (x'{g1}', 4, x'00'), (x'{g2}', 5, x'00'), (x'{g3}', 1, x'00');
             INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES
                ('{g1}', '', 100), ('{g2}', '', 200), ('{g3}', '', 300);
             INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES
                ('{g1}', 100), ('{g2}', 200), ('{g3}', 300);"
        ))
        .unwrap();
        // Fail the second hop's continuity insert with SQLITE_FULL (`Capacity`),
        // after the first hop's transaction has committed.
        conn.create_scalar_function("fail_disk_full", 0, FunctionFlags::SQLITE_UTF8, |_| {
            Err::<i64, _>(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                None,
            ))
        })
        .unwrap();
        conn.execute_batch(&format!(
            "CREATE TEMP TRIGGER fail_second_hop BEFORE INSERT ON app_group_reinit_continuity
             WHEN NEW.predecessor_group_id_hex = '{g2}'
             BEGIN SELECT fail_disk_full(); END;"
        ))
        .unwrap();
    }
    for (pred, succ, epoch) in [(0, 1, 4), (1, 2, 5)] {
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: ids[pred].clone(),
                successor_group_id: ids[succ].clone(),
                old_group_epoch: EpochId(epoch),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(300),
            })
            .unwrap();
    }

    let first = store
        .stitch_all_pending_reinit_continuity(400, "", &|_, _| false)
        .unwrap();
    assert_eq!(
        first
            .iter()
            .map(|e| (
                e.predecessor_group_id_hex.as_str(),
                e.successor_group_id_hex.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![(g1.as_str(), g2.as_str())],
        "the committed hop must be handed back, not dropped with the error"
    );

    store
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER fail_second_hop;")
        .unwrap();
    let retried = store
        .stitch_all_pending_reinit_continuity(401, "", &|_, _| false)
        .unwrap();
    assert_eq!(
        retried
            .iter()
            .map(|e| (
                e.predecessor_group_id_hex.as_str(),
                e.successor_group_id_hex.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![(g2.as_str(), g3.as_str())],
        "the interrupted hop stays pending for the next pass"
    );
}

/// Regression for #4433: `forget_group_local_data` must clean up
/// `small_state_items`, `invitation_decisions`, and `attachment_body_removals`
/// (both pre-existing rows and rows newly emitted by the `attachment_acquisition`
/// delete trigger during `wipe_hop_app_tables_tx`) across the head and any
/// stitched `ReInit` predecessor hops, while leaving surviving groups and
/// non-forget `delete_local_group_data` state intact.
#[test]
fn forget_group_local_data_cleans_small_state_invitation_decisions_and_attachment_removals() {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory_for_test().unwrap();
    let cursor_at_zero = store
        .app_storage()
        .attachment_removals(None, 64)
        .unwrap()
        .next_cursor;
    let g_pred = GroupId::new(vec![0x61; 16]);
    let g_forget = GroupId::new(vec![0x62; 16]);
    let g_keep = GroupId::new(vec![0x63; 16]);
    let g_local_del = GroupId::new(vec![0x64; 16]);
    let g_pred_hex = hex::encode(g_pred.as_slice());
    let g_forget_hex = hex::encode(g_forget.as_slice());
    let g_keep_hex = hex::encode(g_keep.as_slice());
    let g_local_del_hex = hex::encode(g_local_del.as_slice());

    // Stitch g_pred -> g_forget before seeding live attachment_acquisition rows
    // so stitch's timeline rebuild does not prune the synthetic non-imeta rows
    // before forget_group_local_data runs.
    {
        let conn = store.lock().unwrap();
        for (idx, (gid, hex_id)) in [
            (&g_pred, &g_pred_hex),
            (&g_forget, &g_forget_hex),
            (&g_keep, &g_keep_hex),
            (&g_local_del, &g_local_del_hex),
        ]
        .into_iter()
        .enumerate()
        {
            let tag = (idx as u8) + 1;
            let generation = [tag; 32];
            let change_id = [tag; 16];
            conn.execute(
                "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, 2, x'00')",
                params![gid.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES (?1, '', 100)",
                params![hex_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO app_events(
                    group_id_hex, message_id_hex, source_message_id_hex, source_epoch,
                    direction, sender, plaintext, kind, tags_json, recorded_at, received_at
                 ) VALUES (?1, ?2, ?3, 1, 'received', 'alice', 'body', 9, '[]', 100, 100)",
                params![hex_id, format!("msg-{tag}"), format!("src-{tag}")],
            )
            .unwrap();
            // Seed pre-existing rows in all three target tables.
            conn.execute(
                "INSERT INTO small_state_items(
                    group_id_hex, item, version, change_id, flag, mute_until,
                    read_epoch, read_at, read_message_id_hex, observed, unsent, updated_at
                 ) VALUES (?1, 'pin', 1, ?2, 1, NULL, NULL, NULL, NULL, NULL, 1, 100)",
                params![hex_id, change_id.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO small_state_items(
                    group_id_hex, item, version, change_id, flag, mute_until,
                    read_epoch, read_at, read_message_id_hex, observed, unsent, updated_at
                 ) VALUES (?1, 'read', NULL, NULL, NULL, NULL, 1, 100, ?2, NULL, 0, 100)",
                params![hex_id, format!("msg-{tag}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO invitation_decisions(
                    group_id_hex, generation, version, declined, unsent, apply_owed, decline_owed
                 ) VALUES (?1, ?2, 1, 1, 1, 0, 1)",
                params![hex_id, generation.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO attachment_body_removals(
                    sequence, group_id_hex, message_id_hex, source_message_id_hex,
                    attachment_index, state
                 ) VALUES (
                    (SELECT high_water FROM attachment_body_removal_meta WHERE id = 1) + 1,
                    ?1, ?2, ?3, 0, 3
                 )",
                params![hex_id, format!("pre-msg-{tag}"), format!("pre-src-{tag}")],
            )
            .unwrap();
        }
    }

    // Stitch g_pred -> g_forget so forget_group_local_data walks both hops.
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: g_pred.clone(),
            successor_group_id: g_forget.clone(),
            old_group_epoch: EpochId(2),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(150),
        })
        .unwrap();
    store
        .stitch_all_pending_reinit_continuity(160, "", &|_, _| false)
        .unwrap();

    // Seed retained attachments after stitching so deleting `app_events` fires
    // the `attachment_body_acquisition_removed` BEFORE DELETE trigger during
    // local delete and forget.
    {
        let conn = store.lock().unwrap();
        for (idx, hex_id) in [&g_pred_hex, &g_forget_hex, &g_keep_hex, &g_local_del_hex]
            .into_iter()
            .enumerate()
        {
            let tag = (idx as u8) + 1;
            let tok = [tag; 16];
            let digest = [tag; 32];
            conn.execute(
                "INSERT INTO attachment_acquisition(
                    token, group_id_hex, message_id_hex, attachment_index,
                    source_message_id_hex, source_epoch, slot_json, plaintext_digest, state, due
                 ) VALUES (?1, ?2, ?3, 0, ?4, 1, '{}', ?5, 3, NULL)",
                params![
                    tok.as_slice(),
                    hex_id,
                    format!("msg-{tag}"),
                    format!("src-{tag}"),
                    digest.as_slice()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO retained_attachment_bytes(token, bytes, byte_len)
                 VALUES (?1, x'deadbeef', 4)",
                params![tok.as_slice()],
            )
            .unwrap();
        }
    }

    // Non-forget local delete preserves small_state_items, invitation_decisions,
    // and attachment_body_removals (and emits the trigger removal for the wiped attachment).
    assert!(
        store
            .delete_local_group_data(&g_local_del_hex)
            .unwrap()
            .did_delete()
    );
    for table in [
        "small_state_items",
        "invitation_decisions",
        "attachment_body_removals",
    ] {
        assert!(
            count(
                &store,
                &format!("SELECT count(*) FROM {table} WHERE group_id_hex = '{g_local_del_hex}'")
            ) > 0,
            "{table} must survive non-forget delete_local_group_data"
        );
    }

    // Capture a cursor after seeding + local delete, before forgetting g_forget.
    let cursor_before_forget = store
        .app_storage()
        .attachment_removals(None, 64)
        .unwrap()
        .next_cursor;
    let hw_before: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT high_water FROM attachment_body_removal_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();

    // Explicit forget_group_local_data must leave zero rows for g_forget AND g_pred.
    assert!(
        store
            .forget_group_local_data(&g_forget_hex, Timestamp(500))
            .unwrap()
    );
    let hw_after: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT high_water FROM attachment_body_removal_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        hw_after > hw_before,
        "forgetting retained attachments must advance high_water ({hw_before} -> {hw_after})"
    );
    for hex_id in [&g_forget_hex, &g_pred_hex] {
        for table in [
            "small_state_items",
            "invitation_decisions",
            "attachment_body_removals",
        ] {
            assert_eq!(
                count(
                    &store,
                    &format!("SELECT count(*) FROM {table} WHERE group_id_hex = '{hex_id}'")
                ),
                0,
                "{table} still retained rows for forgotten group {hex_id}"
            );
        }
    }

    // Unrelated surviving group keeps its small_state_items and invitation_decisions
    // intact, while the attachment_body_removals journal was cleared (keeping
    // high_water) so no forgotten group IDs remain AND any pre-forget host cursor
    // receives reset_required=true to evict forgotten derivative caches.
    for table in ["small_state_items", "invitation_decisions"] {
        assert!(
            count(
                &store,
                &format!("SELECT count(*) FROM {table} WHERE group_id_hex = '{g_keep_hex}'")
            ) > 0,
            "{table} lost rows for unrelated surviving group"
        );
    }
    assert_eq!(
        count(&store, "SELECT count(*) FROM attachment_body_removals"),
        0,
        "journal must be cleared when a forgotten group had removal rows"
    );

    // Both an old cursor and the pre-forget cursor (which sits behind the
    // trigger-emitted high_water bump) receive reset_required=true without
    // leaking forgotten group IDs.
    for stale_cursor in [&cursor_at_zero, &cursor_before_forget] {
        let reset = store
            .app_storage()
            .attachment_removals(Some(stale_cursor), 64)
            .unwrap();
        assert!(
            reset.reset_required,
            "pre-forget cursor {stale_cursor} must trigger derivative-cache reconciliation (got next_cursor={})",
            reset.next_cursor
        );
        assert!(reset.removals.is_empty());
    }

    // Reconciling from the fresh reset cursor resumes normal incremental reads
    // for surviving groups.
    let reset_cursor = store
        .app_storage()
        .attachment_removals(Some(&cursor_before_forget), 64)
        .unwrap()
        .next_cursor;
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO attachment_body_removals(
                sequence, group_id_hex, message_id_hex, source_message_id_hex,
                attachment_index, state
             ) VALUES (
                (SELECT high_water FROM attachment_body_removal_meta WHERE id = 1) + 1,
                ?1, 'post-msg-keep', 'post-src-keep', 0, 3
             )",
            params![&g_keep_hex],
        )
        .unwrap();
    // Even with a new surviving-group row appended after the forget, the
    // pre-forget cursor must still request a reset so forgotten thumbnails
    // cannot be missed.
    let still_stale = store
        .app_storage()
        .attachment_removals(Some(&cursor_before_forget), 64)
        .unwrap();
    assert!(still_stale.reset_required);
    assert!(still_stale.removals.is_empty());

    let live_feed = store
        .app_storage()
        .attachment_removals(Some(&reset_cursor), 64)
        .unwrap();
    assert!(!live_feed.reset_required);
    assert_eq!(live_feed.removals.len(), 1);
    assert_eq!(live_feed.removals[0].group_id_hex, g_keep_hex);
    assert_eq!(live_feed.removals[0].message_id_hex, "post-msg-keep");

    // Forgetting an unrelated group that has NO attachment_body_removals rows
    // leaves surviving groups' journal rows untouched.
    let g_empty = GroupId::new(vec![0x99; 16]);
    let g_empty_hex = hex::encode(g_empty.as_slice());
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO cgka_groups(id, epoch, record) VALUES (?1, 1, x'00')",
            params![g_empty.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES (?1, '', 100)",
            params![&g_empty_hex],
        )
        .unwrap();
    }
    assert!(
        store
            .forget_group_local_data(&g_empty_hex, Timestamp(600))
            .unwrap()
    );
    assert_eq!(
        count(
            &store,
            &format!(
                "SELECT count(*) FROM attachment_body_removals WHERE group_id_hex = '{g_keep_hex}'"
            )
        ),
        1,
        "forgetting a group with no removal records must not clear unrelated journal entries"
    );
}

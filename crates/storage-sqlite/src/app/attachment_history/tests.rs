use super::*;
#[cfg(test)]
use crate::SqliteAccountStorage;
use rusqlite::params;

fn seed(store: &SqliteAccountStorage, id: usize, slots: usize) {
    store.lock().unwrap().execute(
        "INSERT INTO message_timeline(group_id_hex,message_id_hex,source_message_id_hex,source_epoch,
            direction,sender,plaintext,kind,tags_json,timeline_at,received_at,reactions_json,media_json)
         VALUES('aa',?1,?1,?2,'received','alice','',9,'[]',7,?3,'[]',?4)",
        params![format!("{id:06}"), (id / 100) as i64, (10000-id) as i64,
            serde_json::json!({"imeta": (0..slots).map(|n| serde_json::json!(["imeta",format!("slot {n}")])).collect::<Vec<_>>()}).to_string()],
    ).unwrap();
}
fn page(store: &SqliteAppStorage) -> AttachmentHistoryPage {
    store.attachment_history_page("aa", 1, None).unwrap()
}
fn sql(store: &SqliteAccountStorage, text: &str) {
    store.lock().unwrap().execute_batch(text).unwrap();
}

#[test]
fn sparse_history_albums_and_equal_times_traverse_once_in_canonical_order() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    for n in 0..350 {
        seed(&store, n, if n % 7 == 0 { 3 } else { 0 });
    }
    let expected: Vec<_> = (0..350)
        .rev()
        .filter(|n| n % 7 == 0)
        .flat_map(|n| (0..3).map(move |i| (format!("{n:06}"), i)))
        .collect();
    for limit in [1, 2, 13, 100] {
        let mut cursor = None;
        let mut actual = Vec::new();
        loop {
            let p = store
                .app_storage()
                .attachment_history_page("aa", limit, cursor.as_ref())
                .unwrap();
            assert!(p.entries.len() <= limit);
            actual.extend(
                p.entries
                    .into_iter()
                    .map(|e| (e.message_id_hex, e.attachment_index)),
            );
            cursor = p.next_cursor;
            if cursor.is_none() {
                break;
            }
            assert!(actual.len() <= expected.len());
        }
        assert_eq!(actual, expected);
    }
    assert!(
        store
            .app_storage()
            .attachment_history_page("bb", 1, None)
            .unwrap()
            .entries
            .is_empty()
    );
    for limit in [0, MAX_ATTACHMENT_HISTORY_PAGE + 1, usize::MAX] {
        assert!(matches!(
            store
                .app_storage()
                .attachment_history_page("aa", limit, None),
            Err(AttachmentHistoryError::InvalidLimit)
        ));
    }
}

#[test]
fn source_changes_invalidate_pages_but_unrelated_rows_and_reactions_do_not() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    for n in 0..4 {
        seed(&store, n, 2);
    }
    let initial = page(&app);
    let cursor = initial.next_cursor.unwrap();
    let second = app.attachment_history_page("aa", 1, Some(&cursor)).unwrap();
    assert_eq!(second.entries[0].attachment_index, 1);
    sql(
        &store,
        "UPDATE message_timeline SET reactions_json='[1]' WHERE message_id_hex='000003'",
    );
    seed(&store, 10, 0);
    assert_eq!(
        app.attachment_history_version("aa").unwrap(),
        initial.version
    );
    for change in [
        "UPDATE message_timeline SET deleted=1 WHERE message_id_hex='000003'",
        "UPDATE message_timeline SET invalidation_status='branch_selection_withdrawn' WHERE message_id_hex='000002'",
        "UPDATE message_timeline SET media_json='{}' WHERE message_id_hex='000001'",
    ] {
        sql(&store, change);
        assert!(matches!(
            app.attachment_history_page("aa", 1, Some(&cursor)),
            Err(AttachmentHistoryError::StaleCursor)
        ));
    }
    let remaining = app.attachment_history_page("aa", 100, None).unwrap();
    assert_eq!(remaining.entries.len(), 2);
    assert!(
        remaining
            .entries
            .iter()
            .all(|e| e.message_id_hex == "000000")
    );
    let before = remaining.version;
    sql(
        &store,
        "UPDATE message_timeline SET invalidation_status=NULL WHERE message_id_hex='000002'",
    );
    assert_ne!(app.attachment_history_version("aa").unwrap(), before);
    assert_eq!(
        app.attachment_history_page("aa", 100, None)
            .unwrap()
            .entries
            .len(),
        4
    );
}

#[test]
fn malformed_slots_legacy_epochs_and_pending_sends() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, 1, 1);
    sql(
        &store,
        "UPDATE message_timeline SET source_epoch=NULL,media_json='{\"imeta\":[[\"imeta\"],null,17,\"bad\",{},true,false]}'",
    );
    let p = app.attachment_history_page("aa", 100, None).unwrap();
    assert_eq!(p.entries.len(), 7);
    assert!(p.entries.iter().all(|e| e.source_epoch.is_none()));
    assert_eq!(p.entries[2].slot, serde_json::json!(17));
    assert_eq!(p.entries[3].slot, serde_json::json!("bad"));
    assert_eq!(p.entries[5].slot, serde_json::json!(true));
    assert_eq!(p.entries[6].slot, serde_json::json!(false));
    for bad in ["'corrupt'", "'[]'", "'{\"imeta\":null}'", "zeroblob(10)"] {
        sql(
            &store,
            &format!("UPDATE message_timeline SET media_json={bad}"),
        );
        assert_eq!(page(&app).entries[0].slot, serde_json::Value::Null);
    }
    sql(
        &store,
        "UPDATE message_timeline SET source_message_id_hex=NULL",
    );
    assert!(page(&app).entries.is_empty());
}

#[test]
fn blocking_and_invite_visibility_are_revisioned_without_read_time_scans() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, 1, 3);
    let before = page(&app);
    sql(&store, "INSERT INTO user_blocks VALUES('alice',0,0)");
    assert!(page(&app).entries.is_empty());
    assert_ne!(page(&app).version, before.version);
    sql(
        &store,
        "INSERT INTO blocked_pending_invites VALUES('aa'); DELETE FROM user_blocks",
    );
    assert!(page(&app).entries.is_empty());
    sql(&store, "DELETE FROM blocked_pending_invites");
    assert_eq!(
        app.attachment_history_page("aa", 100, None)
            .unwrap()
            .entries
            .len(),
        3
    );
    sql(
        &store,
        "INSERT INTO user_blocks VALUES('bob',0,0); UPDATE user_blocks SET public_key='alice'",
    );
    assert!(page(&app).entries.is_empty());
}

#[test]
fn account_group_fences_and_atomic_rollback() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, 1, 3);
    let before = page(&app);
    let cursor = before.next_cursor.unwrap();
    let other = SqliteAccountStorage::in_memory().unwrap();
    seed(&other, 1, 3);
    assert!(matches!(
        other
            .app_storage()
            .attachment_history_page("aa", 1, Some(&cursor)),
        Err(AttachmentHistoryError::CursorMismatch)
    ));
    assert!(matches!(
        app.attachment_history_page("bb", 1, Some(&cursor)),
        Err(AttachmentHistoryError::CursorMismatch)
    ));
    sql(
        &store,
        "CREATE TRIGGER fail_attachment_removal BEFORE DELETE ON attachment_history BEGIN SELECT RAISE(ABORT,'test'); END",
    );
    let refused = store
        .lock()
        .unwrap()
        .execute("UPDATE message_timeline SET deleted=1", []);
    assert!(
        matches!(&refused, Err(rusqlite::Error::SqliteFailure(_, Some(message))) if message == "test"),
        "{refused:?}"
    );
    assert_eq!(page(&app).version, before.version);
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row("SELECT deleted FROM message_timeline", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    sql(
        &store,
        "DROP TRIGGER fail_attachment_removal; INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES('aa','',0); DELETE FROM account_groups; DELETE FROM message_timeline",
    );
    seed(&store, 1, 3);
    assert!(matches!(
        app.attachment_history_page("aa", 1, Some(&cursor)),
        Err(AttachmentHistoryError::StaleCursor)
    ));
}

#[test]
fn page_work_is_bounded_even_with_large_hidden_history() {
    let _guard = crate::base::query_work_test_support::QUERY_MEASUREMENT
        .lock()
        .unwrap();
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, 0, 3);
    let cursor = page(&app).next_cursor.unwrap();
    sql(&store, "INSERT INTO user_blocks VALUES('bob',0,0)");
    sql(&store, "BEGIN");
    for n in 1..3000 {
        seed(&store, n, 1);
    }
    sql(
        &store,
        "UPDATE message_timeline SET sender='bob' WHERE message_id_hex!='000000'; COMMIT",
    );
    // The original cursor must restart after the mutations; both first page and
    // subsequent seek are bounded despite thousands of hidden, newer slots.
    assert!(matches!(
        app.attachment_history_page("aa", 1, Some(&cursor)),
        Err(AttachmentHistoryError::StaleCursor)
    ));
    let first =
        crate::base::query_work_test_support::measured(&store, "attachment first", 1000, || {
            page(&app)
        });
    crate::base::query_work_test_support::measured(&store, "attachment seek", 1000, || {
        app.attachment_history_page("aa", 1, first.next_cursor.as_ref())
            .unwrap()
    });
    crate::base::query_work_test_support::measured(
        &store,
        "block small sender amid unrelated history",
        2000,
        || {
            sql(&store, "INSERT INTO user_blocks VALUES('alice',0,0)");
        },
    );
}

#[test]
fn production_projection_rebuild_invalidation_expiry_and_encrypted_reopen() {
    use cgka_traits::app_event::AppMessageRetentionDecision;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attachments.sqlite3");
    let key = crate::SqlCipherKey::raw([0x4a; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let event = crate::StoredAppEvent {
        group_id_hex: "aa".into(),
        message_id_hex: "message".into(),
        source_message_id_hex: Some("source".into()),
        source_epoch: Some(7),
        direction: "received".into(),
        sender: "alice".into(),
        plaintext: "body".into(),
        kind: 9,
        tags: vec![
            vec!["imeta".into(), "url https://example.com/a".into()],
            vec!["imeta".into(), "url https://example.com/b".into()],
            vec![
                "emoji".into(),
                "wave".into(),
                "https://example.com/a".into(),
            ],
        ],
        recorded_at: 10,
        received_at: 10,
        origin_commit_id: None,
        moderation_grant: false,
    };
    store
        .app_storage()
        .record_app_event_with_source(
            &event,
            Some(AppMessageRetentionDecision {
                retention_seconds: 10,
                expires_at: Some(20),
            }),
            None,
        )
        .unwrap();
    let initial = page(&store.app_storage());
    let cursor = initial.next_cursor.unwrap();
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    assert_eq!(page(&store.app_storage()).version, initial.version);
    assert_eq!(
        store
            .app_storage()
            .attachment_history_page("aa", 1, Some(&cursor))
            .unwrap()
            .entries[0]
            .attachment_index,
        1
    );
    // Change the retained event without touching the materialized timeline. Rebuild
    // uses DELETE + INSERT, so the emoji UPDATE trigger cannot supply this fence.
    assert_eq!(page(&store.app_storage()).entries[0].emoji_tags.len(), 1);
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE app_events SET tags_json=?1 WHERE group_id_hex='aa' AND message_id_hex='message'",
            [serde_json::to_string(&event.tags[..2]).unwrap()],
        )
        .unwrap();
    assert_eq!(page(&store.app_storage()).version, initial.version);
    assert_eq!(page(&store.app_storage()).entries[0].emoji_tags.len(), 1);
    store
        .app_storage()
        .rebuild_message_timeline_for_group("aa")
        .unwrap();
    let rebuilt = page(&store.app_storage());
    assert!(rebuilt.entries[0].emoji_tags.is_empty());
    assert!(rebuilt.version.requires_restart_since(&initial.version));
    assert_eq!(
        store
            .app_storage()
            .attachment_history_page("aa", 100, None)
            .unwrap()
            .entries
            .len(),
        2
    );
    assert!(matches!(
        store
            .app_storage()
            .attachment_history_page("aa", 1, Some(&cursor)),
        Err(AttachmentHistoryError::StaleCursor)
    ));
    store
        .app_storage()
        .invalidate_app_event_by_source("source", "branch_selection_withdrawn")
        .unwrap();
    assert!(page(&store.app_storage()).entries.is_empty());
    let mut second = event.clone();
    second.message_id_hex = "second".into();
    second.source_message_id_hex = Some("source-second".into());
    store
        .app_storage()
        .record_app_event_with_source(
            &second,
            Some(AppMessageRetentionDecision {
                retention_seconds: 10,
                expires_at: Some(20),
            }),
            None,
        )
        .unwrap();
    assert_eq!(
        store
            .app_storage()
            .attachment_history_page("aa", 100, None)
            .unwrap()
            .entries
            .len(),
        2
    );
    store
        .app_storage()
        .secure_prune_expired_app_events("aa", 20, "self", &|_, _| false)
        .unwrap();
    assert!(page(&store.app_storage()).entries.is_empty());
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    assert!(page(&store.app_storage()).entries.is_empty());
}

#[test]
fn changes_in_another_group_do_not_restart_this_group() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, 1, 2);
    // Pin incarnation bytes so privacy checks use independent literal markers.
    sql(&store, "UPDATE chat_presentation_meta SET store_epoch=x'89d3fdf189d3fdf189d3fdf189d3fdf1' WHERE id=1;
        UPDATE attachment_history_versions SET generation=x'8bd5fbef8bd5fbef8bd5fbef8bd5fbef' WHERE group_id_hex='aa'");
    let before = page(&app);
    sql(
        &store,
        "INSERT INTO message_timeline(group_id_hex,message_id_hex,source_message_id_hex,direction,sender,plaintext,kind,tags_json,timeline_at,received_at,reactions_json,media_json) VALUES('bb','other','source-other','received','bob','',9,'[]',1,1,'[]','{\"imeta\":[[\"imeta\"]]}')",
    );
    sql(
        &store,
        "UPDATE message_timeline SET deleted=1 WHERE group_id_hex='bb'",
    );
    assert_eq!(page(&app).version, before.version);
    assert!(
        app.attachment_history_page("aa", 1, before.next_cursor.as_ref())
            .is_ok()
    );
    let current = page(&app);
    let cursor = current.next_cursor.as_ref().expect("nonempty continuation");
    for debug in [
        format!("{current:?}"),
        format!("{:?}", current.version),
        format!("{cursor:?}"),
    ] {
        for private in [
            "alice", "000001", "aa", "137", "211", "253", "139", "213", "251",
        ] {
            assert!(
                !debug.contains(private),
                "attachment history debug leaked {private}: {debug}"
            );
        }
    }
}

#[test]
fn authenticated_epoch_order_wins_over_wall_clock_and_legacy_rows() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, 1, 2);
    seed(&store, 2, 1);
    seed(&store, 3, 1);
    sql(
        &store,
        "UPDATE message_timeline SET source_epoch=9,timeline_at=1 WHERE message_id_hex='000001'; UPDATE message_timeline SET source_epoch=2,timeline_at=9999 WHERE message_id_hex='000002'; UPDATE message_timeline SET source_epoch=NULL,timeline_at=99999 WHERE message_id_hex='000003'",
    );
    let rows = store
        .app_storage()
        .attachment_history_page("aa", 100, None)
        .unwrap();
    assert_eq!(
        rows.entries
            .iter()
            .map(|e| (e.message_id_hex.as_str(), e.attachment_index))
            .collect::<Vec<_>>(),
        [("000001", 0), ("000001", 1), ("000002", 0), ("000003", 0)]
    );
}

#[test]
fn hidden_attachment_changes_preserve_visible_cursors_and_unblock_still_invalidates() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, 1, 2);
    sql(&store, "INSERT INTO user_blocks VALUES('bob',0,0)");
    let before = page(&app);
    sql(
        &store,
        "INSERT INTO message_timeline(group_id_hex,message_id_hex,source_message_id_hex,direction,sender,plaintext,kind,tags_json,timeline_at,received_at,reactions_json,media_json) VALUES('aa','hidden','source-hidden','received','bob','',9,'[]',1,1,'[]','{\"imeta\":[[\"imeta\"]]}')",
    );
    assert_eq!(page(&app).version, before.version);
    sql(
        &store,
        "UPDATE message_timeline SET media_json='{\"imeta\":[[\"imeta\",\"changed\"]]}' WHERE message_id_hex='hidden'",
    );
    assert_eq!(page(&app).version, before.version);
    assert!(
        app.attachment_history_page("aa", 1, before.next_cursor.as_ref())
            .is_ok()
    );
    sql(&store, "DELETE FROM user_blocks");
    assert_ne!(page(&app).version, before.version);
    assert_eq!(
        app.attachment_history_page("aa", 100, None)
            .unwrap()
            .entries
            .len(),
        3
    );
    // A group whose first and only attachments are hidden still needs a durable
    // version row so unblocking can announce the newly visible source.
    sql(
        &store,
        "INSERT INTO user_blocks VALUES('bob',0,0); UPDATE message_timeline SET group_id_hex='bb' WHERE message_id_hex='hidden'",
    );
    let hidden = app.attachment_history_version("bb").unwrap();
    sql(&store, "DELETE FROM user_blocks");
    assert_ne!(app.attachment_history_version("bb").unwrap(), hidden);
    assert_eq!(
        app.attachment_history_page("bb", 100, None)
            .unwrap()
            .entries
            .len(),
        1
    );
}

#[test]
fn removing_account_group_projection_preserves_retained_attachment_sources() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    sql(
        &store,
        "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES('aa','',0)",
    );
    seed(&store, 1, 3);
    let before = page(&app);
    // Full account-snapshot reconciliation can remove this row without deleting
    // app_events or message_timeline. Retained discovery must follow its source.
    sql(&store, "DELETE FROM account_groups WHERE group_id_hex='aa'");
    let after = app.attachment_history_page("aa", 100, None).unwrap();
    assert_eq!(after.entries.len(), 3);
    assert_ne!(after.version, before.version);
    assert!(matches!(
        app.attachment_history_page("aa", 1, before.next_cursor.as_ref()),
        Err(AttachmentHistoryError::StaleCursor)
    ));
    sql(&store, "INSERT INTO user_blocks VALUES('alice',0,0)");
    assert!(page(&app).entries.is_empty());
    assert_ne!(page(&app).version, after.version);
    sql(
        &store,
        "DELETE FROM user_blocks; DELETE FROM message_timeline",
    );
    assert!(page(&app).entries.is_empty());
}

#[test]
fn new_attachments_signal_refresh_without_restarting_inflight_pagination() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    for id in [100, 300, 500] {
        seed(&store, id, 2);
    }
    let initial = page(&app);
    let mut cursor = initial.next_cursor;
    seed(&store, 600, 1); // New head, outside the saved older-page boundary.
    seed(&store, 400, 1); // Backfill below the boundary, discovered while paging.
    seed(&store, 0, 1);
    assert_ne!(
        app.attachment_history_version("aa").unwrap(),
        initial.version
    );
    assert!(
        !app.attachment_history_version("aa")
            .unwrap()
            .requires_restart_since(&initial.version)
    );
    let mut actual = Vec::new();
    while let Some(boundary) = cursor {
        seed(&store, 700 + actual.len(), 1); // Ongoing traffic must not starve paging.
        let p = app
            .attachment_history_page("aa", 1, Some(&boundary))
            .unwrap();
        actual.extend(
            p.entries
                .into_iter()
                .map(|e| (e.message_id_hex, e.attachment_index)),
        );
        cursor = p.next_cursor;
        assert!(actual.len() <= 7);
    }
    assert_eq!(
        actual,
        [
            (500, 1),
            (400, 0),
            (300, 0),
            (300, 1),
            (100, 0),
            (100, 1),
            (0, 0)
        ]
        .map(|(id, index)| (format!("{id:06}"), index))
    );
    assert_eq!(page(&app).entries[0].message_id_hex, "000706");
}

#[test]
fn damaged_index_json_is_a_storage_error_not_a_rejected_attachment_slot() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, 1, 1);
    sql(
        &store,
        "UPDATE attachment_history SET slot_json='private-corrupt-index-payload'",
    );
    let result = store.app_storage().attachment_history_page("aa", 1, None);
    assert!(matches!(result, Err(AttachmentHistoryError::Storage(_))));
    assert!(
        !result
            .unwrap_err()
            .to_string()
            .contains("private-corrupt-index-payload")
    );
}

#[test]
fn materialized_visibility_matches_the_canonical_timeline_view_after_mutations() {
    fn assert_parity(store: &SqliteAccountStorage) {
        let conn = store.lock().unwrap();
        let keys = |query: &str| {
            conn.prepare(query)
                .unwrap()
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let expected = keys(
            "SELECT t.group_id_hex,t.message_id_hex,CAST(j.key AS INTEGER) FROM visible_message_timeline t,json_each(t.media_json,'$.imeta') j WHERE t.kind=9 AND t.source_message_id_hex IS NOT NULL AND t.deleted=0 AND t.invalidation_status IS NULL ORDER BY 1,2,3",
        );
        let actual = keys(
            "SELECT group_id_hex,message_id_hex,attachment_index FROM attachment_history WHERE visible=1 ORDER BY 1,2,3",
        );
        assert_eq!(actual, expected);
    }
    let store = SqliteAccountStorage::in_memory().unwrap();
    sql(
        &store,
        "INSERT INTO account_groups(group_id_hex,endpoint,updated_at,pending_confirmation,welcomer_account_id_hex) VALUES('aa','',0,1,'bob'),('bb','',0,0,'bob'),('cc','',0,1,'charlie')",
    );
    for id in 1..=3 {
        seed(&store, id, 2);
    }
    sql(
        &store,
        "UPDATE message_timeline SET sender='bob' WHERE message_id_hex='000002'; UPDATE message_timeline SET sender='charlie' WHERE message_id_hex='000003'; INSERT INTO message_timeline(group_id_hex,message_id_hex,source_message_id_hex,direction,sender,plaintext,kind,tags_json,timeline_at,received_at,reactions_json,media_json) SELECT g.group_id_hex,t.message_id_hex,t.source_message_id_hex,t.direction,t.sender,t.plaintext,t.kind,t.tags_json,t.timeline_at,t.received_at,t.reactions_json,t.media_json FROM message_timeline t,account_groups g WHERE t.group_id_hex='aa' AND g.group_id_hex!='aa'",
    );
    assert_parity(&store);
    for mutation in [
        "INSERT INTO user_blocks VALUES('bob',0,0)",
        "UPDATE account_groups SET pending_confirmation=0 WHERE group_id_hex='aa'",
        "INSERT INTO user_blocks VALUES('charlie',0,0)",
        "DELETE FROM user_blocks WHERE public_key='bob'",
        "UPDATE account_groups SET pending_confirmation=1,welcomer_account_id_hex='charlie' WHERE group_id_hex='aa'",
        "DELETE FROM account_groups WHERE group_id_hex='cc'",
        "UPDATE message_timeline SET sender='charlie' WHERE group_id_hex='bb' AND message_id_hex='000001'",
        "DELETE FROM user_blocks WHERE public_key='charlie'",
        "UPDATE account_groups SET pending_confirmation=0",
        "INSERT INTO user_blocks VALUES('bob',0,0)",
        "UPDATE user_blocks SET public_key='alice' WHERE public_key='bob'",
        "UPDATE message_timeline SET invalidation_status='branch_selection_withdrawn' WHERE message_id_hex='000003'",
        "DELETE FROM user_blocks",
        "DELETE FROM message_timeline WHERE message_id_hex='000002'",
    ] {
        sql(&store, mutation);
        assert_parity(&store);
    }
}

#[test]
fn destructive_changes_still_require_restart_after_safe_additions() {
    for mutation in [
        "UPDATE message_timeline SET deleted=1 WHERE message_id_hex='000100'",
        "UPDATE message_timeline SET source_epoch=9 WHERE message_id_hex='000100'",
        "UPDATE message_timeline SET media_json='{\"imeta\":[[\"imeta\",\"changed\"]]}' WHERE message_id_hex='000100'",
        "INSERT INTO user_blocks VALUES('alice',0,0)",
    ] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        seed(&store, 100, 2);
        seed(&store, 200, 2);
        let initial = page(&app);
        seed(&store, 300, 1);
        let added = app.attachment_history_version("aa").unwrap();
        assert!(!added.requires_restart_since(&initial.version));
        sql(&store, mutation);
        assert!(
            app.attachment_history_version("aa")
                .unwrap()
                .requires_restart_since(&added)
        );
        assert!(matches!(
            app.attachment_history_page("aa", 1, initial.next_cursor.as_ref()),
            Err(AttachmentHistoryError::StaleCursor)
        ));
    }
}

/// Emoji-only metadata changes must invalidate already displayed attachment roles.
#[test]
fn emoji_tag_changes_invalidate_attachment_history() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, 1, 2);
    let first = page(&app);
    sql(
        &store,
        "UPDATE message_timeline SET tags_json='[[\"emoji\",\"wave\",\"https://media.example/emoji\"]]' WHERE message_id_hex='000001'",
    );
    assert!(
        app.attachment_history_version("aa")
            .unwrap()
            .requires_restart_since(&first.version)
    );
    assert!(matches!(
        app.attachment_history_page("aa", 1, first.next_cursor.as_ref()),
        Err(AttachmentHistoryError::StaleCursor)
    ));
}

/// Discovery projects only source emoji arrays, tolerating malformed unrelated metadata.
#[test]
fn attachment_history_metadata_is_source_scoped_and_not_an_album_copy() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, 1, 2);
    for (tags, expected) in [
        (
            r#"[["imeta","large album metadata"],["emoji","wave","https://example.com/a"],["emoji",null,"bad"],"emoji",{"a":"b"}]"#,
            1,
        ),
        (r#"{"tag":["emoji","wave","https://example.com/a"]}"#, 0),
        ("corrupt", 0),
    ] {
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE message_timeline SET tags_json=?1 WHERE message_id_hex='000001'",
                [tags],
            )
            .unwrap();
        let result = page(&store.app_storage());
        assert_eq!(result.entries[0].emoji_tags.len(), expected);
        assert_eq!(result.entries[0].attachment_index, 0);
        assert!(result.next_cursor.is_some());
    }
}

// #2151: reactions are modifier events, never standalone timeline rows. Their
// image slots must still follow the real event projection and author deletion.
#[test]
fn reaction_attachment_sources_follow_event_lifecycle_without_timeline_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reactions.sqlite3");
    let key = crate::SqlCipherKey::raw([0x42; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    sql(
        &store,
        "INSERT INTO account_groups(group_id_hex,endpoint,updated_at,pending_confirmation) VALUES('aa','',0,0)",
    );
    let mut event = crate::StoredAppEvent {
        group_id_hex: "aa".into(),
        message_id_hex: "chat".into(),
        source_message_id_hex: Some("source-chat".into()),
        source_epoch: Some(7),
        direction: "received".into(),
        sender: "alice".into(),
        plaintext: "hello".into(),
        kind: 9,
        tags: Vec::new(),
        recorded_at: 10,
        received_at: 10,
        origin_commit_id: None,
        moderation_grant: false,
    };
    app.record_app_event(&event).unwrap();
    let root = event.clone();
    event.message_id_hex = "reaction".into();
    event.source_message_id_hex = Some("source-reaction".into());
    event.kind = 7;
    event.plaintext = ":party:".into();
    event.tags = vec![
        vec!["e".into(), "chat".into()],
        vec![
            "emoji".into(),
            "party".into(),
            "https://example.com/party".into(),
        ],
        vec![
            "imeta".into(),
            "v encrypted-media-v2".into(),
            "m image/png".into(),
            "locator blossom-v1 https://example.com/party".into(),
            format!("ciphertext_sha256 {}", "11".repeat(32)),
            format!("plaintext_sha256 {}", "22".repeat(32)),
            format!("nonce {}", "33".repeat(12)),
            "filename party.png".into(),
        ],
    ];
    // A reaction carries artwork, never an otherwise unrepresented shared file.
    for (i, (content, tags)) in [
        (
            "+",
            vec![vec![
                "imeta",
                "m video/mp4",
                "locator blossom-v1 https://example.com/video",
            ]],
        ),
        (
            ":party:",
            vec![
                vec![
                    "imeta",
                    "m image/png",
                    "locator blossom-v1 https://example.com/unrelated",
                ],
                vec!["emoji", "party", "https://example.com/party"],
            ],
        ),
        (
            ":party:",
            vec![
                vec![
                    "imeta",
                    "m video/mp4",
                    "locator blossom-v1 https://example.com/party",
                ],
                vec!["emoji", "party", "https://example.com/party"],
            ],
        ),
        (
            ":party\0!:",
            vec![
                vec![
                    "imeta",
                    "m image/png",
                    "locator blossom-v1 https://example.com/party",
                ],
                vec!["emoji", "party\0!", "https://example.com/party"],
            ],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut unrelated = event.clone();
        unrelated.message_id_hex = format!("unrelated-reaction-{i}");
        unrelated.source_message_id_hex = Some(format!("source-unrelated-reaction-{i}"));
        unrelated.plaintext = content.into();
        unrelated.tags = vec![vec!["e".into(), "chat".into()]];
        unrelated.tags.extend(
            tags.into_iter()
                .map(|t| t.into_iter().map(str::to_owned).collect()),
        );
        // Keep each negative slot structurally valid: the source-role filter,
        // rather than a downstream media-parser rejection, must exclude it.
        for slot in unrelated
            .tags
            .iter_mut()
            .filter(|tag| tag.first().map(String::as_str) == Some("imeta"))
        {
            slot.extend(
                event.tags[2]
                    .iter()
                    .skip(1)
                    .filter(|field| !field.starts_with("m ") && !field.starts_with("locator "))
                    .cloned(),
            );
        }
        app.record_app_event(&unrelated).unwrap();
        assert!(
            page(&app).entries.is_empty(),
            "unrelated reaction slot {i} entered discovery"
        );
        assert_eq!(
            store
                .lock()
                .unwrap()
                .query_row("SELECT count(*) FROM attachment_worker_demand", [], |r| r
                    .get::<_, i64>(
                    0
                ))
                .unwrap(),
            0,
            "unrelated reaction slot {i} created automatic demand"
        );
    }
    app.record_app_event(&event).unwrap();
    let original = event.clone();
    // The public resolver's database read is a point lookup even in a chat
    // with substantial unrelated retained event history.
    sql(&store,"WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<1000)
        INSERT INTO app_events(group_id_hex,message_id_hex,direction,sender,plaintext,kind,tags_json,recorded_at,received_at)
        SELECT 'aa',printf('unrelated-%04d',i),'received','alice','',9,'[]',1,1 FROM n");
    let candidates = crate::base::query_work_test_support::measured(
        &store,
        "reaction attachment point lookup",
        2000,
        || {
            app.reaction_attachment_candidates("aa", "reaction", 10)
                .unwrap()
        },
    );
    assert_eq!(candidates.len(), 1);
    // A busy target can have many plain reactions. Adding one more must not
    // reprocess every sibling's attachment state during catch-up.
    sql(&store, "WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<499)
        INSERT INTO app_events(group_id_hex,message_id_hex,source_message_id_hex,source_epoch,direction,sender,plaintext,kind,tags_json,recorded_at,received_at)
        SELECT 'aa',printf('plain-%04d',i),printf('source-plain-%04d',i),7,'received','bob','+',7,'[[\"e\",\"chat\"]]',10,10 FROM n;
        INSERT INTO message_modifier_edges(group_id_hex,modifier_message_id_hex,target_message_id_hex,kind,sender,recorded_at)
        SELECT 'aa',message_id_hex,'chat',7,sender,recorded_at FROM app_events WHERE message_id_hex GLOB 'plain-*'");
    let mut newest = event.clone();
    newest.message_id_hex = "newest-plain".into();
    newest.source_message_id_hex = Some("source-newest-plain".into());
    newest.plaintext = "+".into();
    newest.tags = vec![vec!["e".into(), "chat".into()]];
    crate::base::query_work_test_support::measured(
        &store,
        "adding a plain reaction to a busy target",
        400_000,
        || app.record_app_event(&newest).unwrap(),
    );
    let p = page(&app);
    assert_eq!(
        p.entries.len(),
        1,
        "a kind-7 event must own an acquirable slot"
    );
    assert_eq!(p.entries[0].message_id_hex, "reaction");
    assert_eq!(p.entries[0].source_message_id_hex, "source-reaction");
    assert_eq!(p.entries[0].attachment_index, 0);
    assert_eq!(p.entries[0].emoji_tags, vec![event.tags[1].clone()]);
    assert_eq!(
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM message_timeline WHERE message_id_hex='reaction'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    app.rebuild_message_timeline_for_group("aa").unwrap();
    let rebuilt = page(&app);
    assert_eq!(rebuilt.entries.len(), 1);
    assert_eq!(
        rebuilt.version, p.version,
        "unchanged reaction slots survive timeline rebuilds"
    );
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let app = store.app_storage();
    assert_eq!(page(&app).entries[0].message_id_hex, "reaction");
    event.message_id_hex = "forged-delete".into();
    event.source_message_id_hex = Some("source-forged-delete".into());
    event.kind = 5;
    event.sender = "mallory".into();
    event.tags = vec![vec!["e".into(), "reaction".into()]];
    app.record_app_event(&event).unwrap();
    assert_eq!(
        page(&app).entries.len(),
        1,
        "a different author cannot revoke the source"
    );
    event.message_id_hex = "delete".into();
    event.source_message_id_hex = Some("source-delete".into());
    event.sender = "alice".into();
    app.record_app_event(&event).unwrap();
    assert!(
        page(&app).entries.is_empty(),
        "author retraction revokes its reaction artwork"
    );
    app.invalidate_app_event_by_message_id("aa", "delete", "branch_selection_withdrawn")
        .unwrap();
    assert_eq!(
        page(&app).entries.len(),
        1,
        "withdrawn deletion no longer revokes artwork"
    );
    app.invalidate_app_event_by_message_id("aa", "reaction", "branch_selection_withdrawn")
        .unwrap();
    assert!(
        page(&app).entries.is_empty(),
        "withdrawn reaction has no live source"
    );
    let mut other = root.clone();
    other.message_id_hex = "other-target".into();
    other.source_message_id_hex = Some("source-other-target".into());
    app.record_app_event(&other).unwrap();
    let mut retained = original;
    retained.tags.push(vec!["e".into(), other.message_id_hex]);
    retained.message_id_hex = "second-reaction".into();
    retained.source_message_id_hex = Some("source-second-reaction".into());
    app.record_app_event(&retained).unwrap();
    assert_eq!(page(&app).entries.len(), 1);
    app.record_app_event_with_retention(
        &root,
        Some(cgka_traits::app_event::AppMessageRetentionDecision {
            retention_seconds: 10,
            expires_at: Some(20),
        }),
    )
    .unwrap();
    app.secure_prune_expired_app_events("aa", 20, "self", &|_, _| false)
        .unwrap();
    assert!(
        page(&app).entries.is_empty(),
        "retention of the first target revokes artwork despite a live second e target"
    );
}

/// One message `id` in `group` with `slots` attachments, each naming its own ciphertext.
fn seed_in(store: &SqliteAccountStorage, group: &str, id: usize, slots: usize) {
    store.lock().unwrap().execute(
        "INSERT INTO message_timeline(group_id_hex,message_id_hex,source_message_id_hex,source_epoch,
            direction,sender,plaintext,kind,tags_json,timeline_at,received_at,reactions_json,media_json)
         VALUES(?1,?2,?2,3,'received','alice','',9,'[]',7,?3,'[]',?4)",
        params![group, format!("{id:06}"), (10000 - id) as i64,
            serde_json::json!({"imeta": (0..slots).map(|n| serde_json::json!(
                ["imeta", format!("ciphertext_sha256 {:064x}", id * 10 + n)])).collect::<Vec<_>>()}).to_string()],
    ).unwrap();
}

/// Every `(message, slot)` of `chat`'s history, paging `limit` at a time.
fn all_slots(app: &SqliteAppStorage, chat: &str, limit: usize) -> Vec<(String, usize)> {
    let mut cursor = None;
    let mut slots = Vec::new();
    loop {
        let page = app
            .attachment_history_page(chat, limit, cursor.as_ref())
            .unwrap();
        assert!(page.entries.len() <= limit);
        slots.extend(
            page.entries
                .into_iter()
                .map(|e| (e.message_id_hex, e.attachment_index)),
        );
        cursor = page.next_cursor;
        if cursor.is_none() {
            return slots;
        }
    }
}

#[test]
fn stitched_chat_history_pages_every_hop_newest_hop_first() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    for id in 0..5 {
        seed_in(&store, "aa", id, 1);
    }
    let before = store
        .app_storage()
        .attachment_history_page("aa", 2, None)
        .unwrap();
    for id in 100..103 {
        seed_in(&store, "bb", id, 2);
    }
    store.stitch_reinit_chat_for_test("aa", "bb");
    let app = store.app_storage();

    let expected: Vec<_> = (100..103)
        .rev()
        .flat_map(|id| (0..2).map(move |slot| (format!("{id:06}"), slot)))
        .chain((0..5).rev().map(|id| (format!("{id:06}"), 0)))
        .collect();
    for chat in ["bb", "aa"] {
        for limit in [1, 2, 5, 100] {
            assert_eq!(all_slots(&app, chat, limit), expected);
        }
    }
    let version = app.attachment_history_version("aa").unwrap();
    assert!(version == app.attachment_history_version("bb").unwrap());
    // A page loaded before the stitch is replaced, not continued.
    assert!(version.requires_restart_since(&before.version));
    assert!(matches!(
        app.attachment_history_page("aa", 2, before.next_cursor.as_ref()),
        Err(AttachmentHistoryError::StaleCursor)
    ));
    // Another chat's cursor still does not fit this one.
    seed_in(&store, "cc", 200, 3);
    let other = app.attachment_history_page("cc", 1, None).unwrap();
    assert!(matches!(
        app.attachment_history_page("bb", 1, other.next_cursor.as_ref()),
        Err(AttachmentHistoryError::CursorMismatch)
    ));
}

#[test]
fn ciphertext_hop_names_the_chain_hop_whose_history_holds_the_file() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed_in(&store, "aa", 1, 1);
    seed_in(&store, "bb", 2, 1);
    seed_in(&store, "cc", 3, 1);
    let app = store.app_storage();
    // An unstitched chat needs no lookup.
    assert_eq!(
        app.attachment_ciphertext_hop("aa", 3, &format!("{:064x}", 10))
            .unwrap(),
        None
    );
    store.stitch_reinit_chat_for_test("aa", "bb");
    for chat in ["bb", "aa"] {
        // Both hops use epoch 3; the file's own history picks the hop.
        for (file, hop) in [(10, "aa"), (20, "bb")] {
            assert_eq!(
                app.attachment_ciphertext_hop(chat, 3, &format!("{file:064X}"))
                    .unwrap()
                    .as_deref(),
                Some(hop)
            );
        }
        assert_eq!(
            app.attachment_ciphertext_hop(chat, 4, &format!("{:064x}", 10))
                .unwrap(),
            None
        );
        assert_eq!(
            app.attachment_ciphertext_hop(chat, 3, &format!("{:064x}", 30))
                .unwrap(),
            None
        );
    }
}

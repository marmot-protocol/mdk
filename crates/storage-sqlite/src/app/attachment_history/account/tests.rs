use super::*;
#[cfg(test)]
use crate::SqliteAccountStorage;
use rusqlite::params;
fn seed(s: &SqliteAccountStorage, group: &str, id: usize, slots: usize, at: i64) {
    s.lock().unwrap().execute("INSERT INTO message_timeline(group_id_hex,message_id_hex,source_message_id_hex,
        source_epoch,direction,sender,plaintext,kind,tags_json,timeline_at,received_at,reactions_json,media_json)
        VALUES(?1,?2,?2,0,'received',?3,'private body',9,'[]',?4,?4,'[]',?5)",
        params![group,format!("{id:064x}"),"11".repeat(32),at,
            serde_json::json!({"imeta":(0..slots).map(|_|serde_json::json!(["imeta","v future"])).collect::<Vec<_>>()}).to_string()]).unwrap();
}
#[test]
fn global_albums_equal_times_and_sparse_chats_page_once() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    for (group, at) in [("aa", 9), ("bb", 9), ("cc", 8)] {
        for id in 0..12 {
            seed(&s, group, id, 3, at);
        }
    }
    for limit in [1, 2, 7, 100] {
        let mut cursor = None;
        let mut result = Vec::new();
        loop {
            let page = s
                .app_storage()
                .account_attachment_history_page(
                    &AccountAttachmentQuery::default(),
                    limit,
                    cursor.as_ref(),
                )
                .unwrap();
            assert!(page.entries.len() <= limit);
            for entry in &page.entries {
                let attachment = &entry.attachment;
                assert_eq!(attachment.sender, "11".repeat(32));
                assert_eq!(attachment.source_message_id_hex, attachment.message_id_hex);
                assert_eq!(attachment.source_epoch, Some(0));
                let expected_at = if entry.group_id_hex == "cc" { 8 } else { 9 };
                assert_eq!(attachment.timeline_at, expected_at);
                assert_eq!(attachment.received_at, expected_at);
                assert_eq!(attachment.slot, serde_json::json!(["imeta", "v future"]));
                assert!(attachment.emoji_tags.is_empty());
            }
            result.extend(page.entries.iter().map(|e| {
                (
                    e.group_id_hex.clone(),
                    e.attachment.message_id_hex.clone(),
                    e.attachment.attachment_index,
                )
            }));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let expected: Vec<_> = ["bb", "aa", "cc"]
            .into_iter()
            .flat_map(|g| {
                (0..12).rev().flat_map(move |id| {
                    (0..3).map(move |slot| (g.to_owned(), format!("{id:064x}"), slot))
                })
            })
            .collect();
        assert_eq!(result, expected);
    }
}
#[test]
fn filtered_empty_page_keeps_its_authoritative_continuation() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    let s_app = s.app_storage();
    seed(&s, "aa", 1, 3, 1_712_345_678);
    seed(&s, "bb", 2, 2, 1_612_345_678);
    // Pin incarnation bytes so privacy checks use independent literal markers.
    s.lock().unwrap().execute_batch(
        "UPDATE chat_presentation_meta SET store_epoch=x'89d3fdf189d3fdf189d3fdf189d3fdf1' WHERE id=1"
    ).unwrap();
    let query = AccountAttachmentQuery {
        groups: vec!["BB".into(), "bb".into()],
        senders: vec!["11".repeat(32)],
        min_timeline_at: Some(1_612_345_678),
        max_timeline_at: Some(1_712_345_678),
    };
    let first = s_app
        .account_attachment_history_page(&query, 3, None)
        .unwrap();
    assert!(first.entries.is_empty());
    let cursor = first.next_cursor.as_ref().expect("nonempty continuation");
    for debug in [
        format!("{:?}", first.version),
        format!("{cursor:?}"),
        format!("{query:?}"),
    ] {
        for private in [
            "aa",
            "bb",
            "BB",
            "11111111",
            "0000000000000001",
            "137",
            "211",
            "253",
            "1612345678",
            "1712345678",
        ] {
            assert!(
                !debug.contains(private),
                "account attachment debug leaked {private}: {debug}"
            );
        }
    }

    let next = s_app
        .account_attachment_history_page(&query, 3, first.next_cursor.as_ref())
        .unwrap();
    assert_eq!(next.entries.len(), 2);
    assert!(next.next_cursor.is_none());
    assert!(next.entries.iter().all(|e| e.group_id_hex == "bb"));
    let other = AccountAttachmentQuery {
        groups: vec!["aa".into()],
        ..query.clone()
    };
    assert!(matches!(
        s_app.account_attachment_history_page(&other, 3, first.next_cursor.as_ref()),
        Err(AccountAttachmentHistoryError::CursorMismatch)
    ));
}
#[test]
fn every_source_visibility_role_and_incarnation_change_fences_old_pages() {
    for mutation in [
        "UPDATE message_timeline SET deleted=1 WHERE group_id_hex='bb'",
        "UPDATE message_timeline SET invalidation_status='branch_selection_withdrawn' WHERE group_id_hex='bb'",
        "UPDATE message_timeline SET media_json='{}' WHERE group_id_hex='bb'",
        "UPDATE message_timeline SET tags_json='[[\"emoji\",\"x\",\"https://example.com/a\"]]' WHERE group_id_hex='bb'",
        "DELETE FROM attachment_history_versions WHERE group_id_hex='bb'",
    ] {
        let s = SqliteAccountStorage::in_memory().unwrap();
        let s_app = s.app_storage();
        seed(&s, "aa", 1, 1, 12);
        seed(&s, "bb", 2, 1, 11);
        let first = s_app
            .account_attachment_history_page(&AccountAttachmentQuery::default(), 1, None)
            .unwrap();
        s.lock().unwrap().execute_batch(mutation).unwrap();
        assert!(matches!(
            s_app.account_attachment_history_page(
                &AccountAttachmentQuery::default(),
                1,
                first.next_cursor.as_ref()
            ),
            Err(AccountAttachmentHistoryError::RestartRequired)
        ));
        assert_ne!(
            s_app.account_attachment_history_version().unwrap(),
            first.version
        );
    }
    let s = SqliteAccountStorage::in_memory().unwrap();
    seed(&s, "aa", 1, 2, 1);
    let first = s
        .app_storage()
        .account_attachment_history_page(&AccountAttachmentQuery::default(), 1, None)
        .unwrap();
    let other = SqliteAccountStorage::in_memory().unwrap();
    assert!(matches!(
        other.app_storage().account_attachment_history_page(
            &AccountAttachmentQuery::default(),
            1,
            first.next_cursor.as_ref()
        ),
        Err(AccountAttachmentHistoryError::CursorMismatch)
    ));
}
#[test]
fn reactions_are_quiet_and_additions_keep_old_seek_boundaries() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    let s_app = s.app_storage();
    seed(&s, "aa", 1, 2, 1);
    let first = s_app
        .account_attachment_history_page(&AccountAttachmentQuery::default(), 1, None)
        .unwrap();
    s.lock()
        .unwrap()
        .execute_batch("UPDATE message_timeline SET reactions_json='[1]'")
        .unwrap();
    assert_eq!(
        s_app.account_attachment_history_version().unwrap(),
        first.version
    );
    seed(&s, "bb", 2, 1, 2);
    assert!(
        !s_app
            .account_attachment_history_version()
            .unwrap()
            .requires_restart_since(&first.version)
    );
    let next = s_app
        .account_attachment_history_page(
            &AccountAttachmentQuery::default(),
            1,
            first.next_cursor.as_ref(),
        )
        .unwrap();
    assert_eq!(next.entries[0].attachment.attachment_index, 1);
    let refresh = s_app
        .account_attachment_history_page(&AccountAttachmentQuery::default(), 1, None)
        .unwrap();
    assert_eq!(refresh.entries[0].group_id_hex, "bb");
}
#[test]
fn invalid_limits_and_queries_fail_and_oversized_metadata_comes_back_limited() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    let s_app = s.app_storage();
    for limit in [0, 101, usize::MAX] {
        assert!(matches!(
            s_app.account_attachment_history_page(&AccountAttachmentQuery::default(), limit, None),
            Err(AccountAttachmentHistoryError::InvalidLimit)
        ));
    }
    for query in [
        AccountAttachmentQuery {
            groups: vec!["not-hex".into()],
            ..Default::default()
        },
        AccountAttachmentQuery {
            senders: vec!["aa".into()],
            ..Default::default()
        },
        AccountAttachmentQuery {
            groups: vec!["aa".into(); 101],
            ..Default::default()
        },
        AccountAttachmentQuery {
            senders: vec!["bb".repeat(32); 101],
            ..Default::default()
        },
        AccountAttachmentQuery {
            min_timeline_at: Some(10),
            max_timeline_at: Some(9),
            ..Default::default()
        },
        // Above i64::MAX the SQL bounds would wrap negative and match nothing.
        AccountAttachmentQuery {
            min_timeline_at: Some(i64::MAX as u64 + 1),
            ..Default::default()
        },
        AccountAttachmentQuery {
            max_timeline_at: Some(u64::MAX),
            ..Default::default()
        },
    ] {
        assert!(matches!(
            s_app.account_attachment_history_page(&query, 100, None),
            Err(AccountAttachmentHistoryError::InvalidQuery)
        ));
    }
    seed(&s, "aa", 1, 1, 1);
    s.lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET media_json=?1",
            [serde_json::json!({"imeta":[["imeta","x".repeat(40000)]]}).to_string()],
        )
        .unwrap();
    let page = s_app
        .account_attachment_history_page(&AccountAttachmentQuery::default(), 100, None)
        .unwrap();
    assert_eq!(page.entries.len(), 1);
    assert!(page.entries[0].metadata_limited);
    assert!(page.entries[0].attachment.slot.is_null());
}
#[test]
fn account_seek_uses_index_without_a_history_sized_sort() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    for id in 0..2000 {
        seed(&s, "aa", id, 1, id as i64);
    }
    let conn = s.lock().unwrap();
    let explain = format!("EXPLAIN QUERY PLAN {}", sql(true));
    let mut stmt = conn.prepare(&explain).unwrap();
    let plan: Vec<String> = stmt
        .query_map(params![0, i64::MAX, 51, 1999, "aa", "ff", 0], |r| r.get(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|line| line.contains("idx_account_attachment_history_page"))
    );
    assert!(
        !plan.iter().any(|line| line.contains("TEMP B-TREE")),
        "{plan:?}"
    );
}

#[test]
fn expiry_fences_existing_cursors_before_maintenance_erases_sources() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    let s_app = s.app_storage();
    for id in [1u64, 2] {
        s_app
            .record_app_event(&crate::StoredAppEvent {
                group_id_hex: "aa".into(),
                message_id_hex: format!("{id:064x}"),
                source_message_id_hex: Some(format!("{id:064x}")),
                source_epoch: Some(0),
                direction: "received".into(),
                sender: "11".repeat(32),
                plaintext: "private".into(),
                kind: 9,
                tags: vec![vec!["imeta".into(), "v future".into()]],
                recorded_at: id,
                received_at: id,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
    }
    s.lock()
        .unwrap()
        .execute(
            "UPDATE app_events SET retention_expires_at=11 WHERE message_id_hex=?1",
            [format!("{:064x}", 2)],
        )
        .unwrap();
    let first = s_app
        .account_attachment_history_page_at(&AccountAttachmentQuery::default(), 1, None, 10)
        .unwrap();
    assert_eq!(first.version.next_expiry, Some(11));
    assert!(matches!(
        s_app.account_attachment_history_page_at(
            &AccountAttachmentQuery::default(),
            1,
            first.next_cursor.as_ref(),
            11
        ),
        Err(AccountAttachmentHistoryError::RestartRequired)
    ));
    let fresh = s_app
        .account_attachment_history_page_at(&AccountAttachmentQuery::default(), 10, None, 11)
        .unwrap();
    assert_eq!(fresh.entries.len(), 1);
    assert_eq!(
        fresh.entries[0].attachment.message_id_hex,
        format!("{:064x}", 1)
    );
}

#[test]
fn oversized_slots_and_page_budgets_never_block_older_files() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    for id in 0..20 {
        seed(&s, "aa", id, 1, id as i64);
    }
    s.lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET media_json=?1 WHERE message_id_hex=?2",
            params![
                serde_json::json!({"imeta":[["imeta","x".repeat(40000)]]}).to_string(),
                format!("{:064x}", 10)
            ],
        )
        .unwrap();
    // Many legal but large rows also exceed a full-page budget; its continuation must not skip one.
    for id in (0..20).filter(|id| *id != 10) {
        s.lock()
            .unwrap()
            .execute(
                "UPDATE message_timeline SET media_json=?1 WHERE message_id_hex=?2",
                params![
                    serde_json::json!({"imeta":[["imeta","x".repeat(30000)]]}).to_string(),
                    format!("{id:064x}")
                ],
            )
            .unwrap();
    }
    let mut cursor = None;
    let mut ids = Vec::new();
    let mut limited = 0;
    let mut pages = 0;
    loop {
        let page = s
            .app_storage()
            .account_attachment_history_page(
                &AccountAttachmentQuery::default(),
                100,
                cursor.as_ref(),
            )
            .unwrap();
        pages += 1;
        for entry in page.entries {
            ids.push(entry.attachment.message_id_hex);
            limited += usize::from(entry.metadata_limited);
        }
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        ids,
        (0..20)
            .rev()
            .map(|id| format!("{id:064x}"))
            .collect::<Vec<_>>()
    );
    assert_eq!(limited, 1);
    assert!(pages > 1);
}
#[test]
fn blocked_senders_and_blocked_welcomers_are_excluded_and_fence_existing_pages() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    let s_app = s.app_storage();
    seed(&s, "aa", 1, 2, 1);
    seed(&s, "bb", 2, 1, 2);
    let first = s_app
        .account_attachment_history_page(&AccountAttachmentQuery::default(), 1, None)
        .unwrap();
    s.lock()
        .unwrap()
        .execute("INSERT INTO user_blocks VALUES(?1,0,0)", ["11".repeat(32)])
        .unwrap();
    assert!(matches!(
        s_app.account_attachment_history_page(
            &AccountAttachmentQuery::default(),
            1,
            first.next_cursor.as_ref()
        ),
        Err(AccountAttachmentHistoryError::RestartRequired)
    ));
    assert!(
        s_app
            .account_attachment_history_page(&AccountAttachmentQuery::default(), 100, None)
            .unwrap()
            .entries
            .is_empty()
    );
    s.lock()
        .unwrap()
        .execute("DELETE FROM user_blocks", [])
        .unwrap();
    assert_eq!(
        s_app
            .account_attachment_history_page(&AccountAttachmentQuery::default(), 100, None)
            .unwrap()
            .entries
            .len(),
        3
    );
    let first = s_app
        .account_attachment_history_page(&AccountAttachmentQuery::default(), 1, None)
        .unwrap();
    s.lock().unwrap().execute("INSERT INTO account_groups(group_id_hex,endpoint,pending_confirmation,welcomer_account_id_hex,updated_at) VALUES('aa','wss://relay.example',1,?1,0)",["22".repeat(32)]).unwrap();
    s.lock()
        .unwrap()
        .execute("INSERT INTO user_blocks VALUES(?1,0,0)", ["22".repeat(32)])
        .unwrap();
    assert!(matches!(
        s_app.account_attachment_history_page(
            &AccountAttachmentQuery::default(),
            1,
            first.next_cursor.as_ref()
        ),
        Err(AccountAttachmentHistoryError::RestartRequired)
    ));
    let page = s_app
        .account_attachment_history_page(&AccountAttachmentQuery::default(), 100, None)
        .unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].group_id_hex, "bb");
}
#[test]
fn same_group_additions_keep_seek_and_non_attachment_expiry_is_quiet() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    seed(&s, "aa", 1, 2, 1);
    let first = s
        .app_storage()
        .account_attachment_history_page_at(&AccountAttachmentQuery::default(), 1, None, 10)
        .unwrap();
    seed(&s, "aa", 2, 1, 2);
    let next = s
        .app_storage()
        .account_attachment_history_page_at(
            &AccountAttachmentQuery::default(),
            1,
            first.next_cursor.as_ref(),
            10,
        )
        .unwrap();
    assert_eq!(next.entries[0].attachment.attachment_index, 1);
    assert!(!next.version.requires_restart_since(&first.version));
    assert_ne!(next.version, first.version);
    // Deadline scheduling data is not an attachment mutation or an additions count.
    let mut a = next.version.clone();
    let mut b = a.clone();
    a.next_expiry = Some(12);
    b.next_expiry = Some(13);
    assert_eq!(a, b);
}

#[test]
fn record_time_retention_copies_expiry_before_any_maintenance_or_update() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    let s_app = s.app_storage();
    for id in [1u64, 2] {
        s_app
            .record_app_event_with_source(
                &crate::StoredAppEvent {
                    group_id_hex: "aa".into(),
                    message_id_hex: format!("{id:064x}"),
                    source_message_id_hex: Some(format!("{id:064x}")),
                    source_epoch: Some(0),
                    direction: "received".into(),
                    sender: "11".repeat(32),
                    plaintext: "private".into(),
                    kind: 9,
                    tags: vec![vec!["imeta".into(), "v future".into()]],
                    recorded_at: id,
                    received_at: id,
                    origin_commit_id: None,
                    moderation_grant: false,
                },
                Some(cgka_traits::app_event::AppMessageRetentionDecision::new(
                    id, 10,
                )),
                None,
            )
            .unwrap();
    }
    let copied: Vec<i64> = s
        .lock()
        .unwrap()
        .prepare("SELECT retention_expires_at FROM attachment_history ORDER BY message_id_hex")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(copied, vec![11, 12]);
    let first = s_app
        .account_attachment_history_page_at(&AccountAttachmentQuery::default(), 1, None, 10)
        .unwrap();
    assert_eq!(first.entries.len(), 1);
    assert_eq!(first.version.next_expiry, Some(11));
    assert!(matches!(
        s_app.account_attachment_history_page_at(
            &AccountAttachmentQuery::default(),
            1,
            first.next_cursor.as_ref(),
            11
        ),
        Err(AccountAttachmentHistoryError::RestartRequired)
    ));
    let remaining = s_app
        .account_attachment_history_page_at(&AccountAttachmentQuery::default(), 10, None, 11)
        .unwrap();
    assert_eq!(remaining.entries.len(), 1);
    assert_eq!(
        remaining.entries[0].attachment.message_id_hex,
        format!("{:064x}", 2)
    );
    assert_eq!(remaining.version.next_expiry, Some(12));
    let expired = s_app
        .account_attachment_history_page_at(&AccountAttachmentQuery::default(), 10, None, 12)
        .unwrap();
    assert!(expired.entries.is_empty());
    assert!(expired.next_cursor.is_none());
    assert_eq!(
        s.lock()
            .unwrap()
            .query_row("SELECT count(*) FROM app_events", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
}

#[test]
fn canonical_filters_match_historical_row_casing_without_changing_cursor_order() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    seed(&s, "AA", 1, 3, 10);
    s.lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET sender=?1 WHERE group_id_hex='AA'",
            ["AB".repeat(32)],
        )
        .unwrap();
    let query = AccountAttachmentQuery {
        groups: vec!["aa".into()],
        senders: vec!["ab".repeat(32)],
        ..Default::default()
    };
    let first = s
        .app_storage()
        .account_attachment_history_page(&query, 1, None)
        .unwrap();
    assert_eq!(first.entries.len(), 1);
    assert_eq!(first.entries[0].group_id_hex, "AA");
    assert_eq!(first.entries[0].attachment.sender, "AB".repeat(32));
    let mut cursor = first.next_cursor;
    let mut slots = vec![first.entries[0].attachment.attachment_index];
    while let Some(next) = cursor {
        let page = s
            .app_storage()
            .account_attachment_history_page(&query, 1, Some(&next))
            .unwrap();
        assert_eq!(page.entries.len(), 1);
        slots.push(page.entries[0].attachment.attachment_index);
        cursor = page.next_cursor;
    }
    assert_eq!(slots, vec![0, 1, 2]);
}

#[test]
fn a_stitched_chat_selects_every_hop_and_names_its_head() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    seed(&s, "aa", 1, 1, 8);
    seed(&s, "bb", 2, 1, 9);
    seed(&s, "cc", 3, 1, 7);
    s.stitch_reinit_chat_for_test("aa", "bb");
    for chat in ["aa", "bb"] {
        let page = s
            .app_storage()
            .account_attachment_history_page(
                &AccountAttachmentQuery {
                    groups: vec![chat.into()],
                    ..Default::default()
                },
                100,
                None,
            )
            .unwrap();
        let entries: Vec<_> = page
            .entries
            .iter()
            .map(|e| (e.group_id_hex.as_str(), e.attachment.message_id_hex.clone()))
            .collect();
        assert_eq!(
            entries,
            [("bb", format!("{:064x}", 2)), ("bb", format!("{:064x}", 1))]
        );
    }
    let all = s
        .app_storage()
        .account_attachment_history_page(&AccountAttachmentQuery::default(), 100, None)
        .unwrap();
    assert_eq!(
        all.entries
            .iter()
            .map(|e| e.group_id_hex.as_str())
            .collect::<Vec<_>>(),
        ["bb", "bb", "cc"]
    );
}

#[test]
fn a_stitch_restarts_account_cursors_taken_before_it() {
    let s = SqliteAccountStorage::in_memory().unwrap();
    for id in 0..3 {
        seed(&s, "aa", id, 1, 8);
    }
    let all = AccountAttachmentQuery::default();
    let selected = AccountAttachmentQuery {
        groups: vec!["bb".into()],
        ..Default::default()
    };
    let app = s.app_storage();
    let before_all = app.account_attachment_history_page(&all, 1, None).unwrap();
    let before_selected = app
        .account_attachment_history_page(&selected, 1, None)
        .unwrap();
    // The successor holds no attachments, so no attachment row changes.
    s.stitch_reinit_chat_for_test("aa", "bb");
    let version = app.account_attachment_history_version().unwrap();
    for (query, before) in [(&all, &before_all), (&selected, &before_selected)] {
        // The selection's page scanned past A's rows before they joined it.
        assert!(before.next_cursor.is_some());
        assert!(version.requires_restart_since(&before.version));
        assert!(matches!(
            app.account_attachment_history_page(query, 1, before.next_cursor.as_ref()),
            Err(AccountAttachmentHistoryError::RestartRequired)
        ));
    }
    assert_eq!(
        app.account_attachment_history_page(&selected, 100, None)
            .unwrap()
            .entries
            .len(),
        3
    );
}

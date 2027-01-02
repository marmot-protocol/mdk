use super::super::tests::{batch_sql, query_plan, seed_engine_group, write_sql};
use super::*;
use crate::{SqliteAccountStorage, SqliteAppStorage};
use cgka_traits::storage::{DisbandFailureReason, DisbandRequestStorage, LeaveRequestStorage};
use cgka_traits::types::GroupId;
use rusqlite::params;

fn seed(
    store: &SqliteAccountStorage,
    id: &str,
    archived: bool,
    membership: &str,
    unread: i64,
    pending: bool,
) {
    let conn = store.lock().unwrap();
    conn.execute("INSERT INTO account_groups(group_id_hex, endpoint, updated_at, archived, self_membership, pending_confirmation) VALUES (?1, '', 0, ?2, ?3, ?4)", params![id, archived, membership, pending]).unwrap();
    conn.execute("INSERT INTO chat_list_rows(group_id_hex, updated_at, archived, self_membership, unread_count, pending_confirmation) VALUES (?1, 0, ?2, ?3, ?4, ?5)", params![id, archived, membership, unread, pending]).unwrap();
}
/// One keyset seek in its own read snapshot, as the window composes them.
fn read(store: &SqliteAppStorage, query: PageQuery) -> Result<ChatListPage, ChatListPageError> {
    store
        .connection
        .with_deferred_read(|conn| read_page_tx(conn, query, None))
}
fn read_from_anchor(
    store: &SqliteAppStorage,
    view: ChatListView,
    anchor: &str,
    limit: usize,
    direction: ChatListPageDirection,
) -> Result<ChatListPage, ChatListPageError> {
    store.connection.with_deferred_read(|conn| {
        read_page_tx(conn, query(view, limit, direction, None), Some(anchor))
    })
}
fn page(store: &SqliteAppStorage, view: ChatListView) -> ChatListPage {
    read(
        store,
        query(view, 100, ChatListPageDirection::Forward, None),
    )
    .unwrap()
}
fn ids(page: &ChatListPage) -> Vec<&str> {
    page.rows.iter().map(|r| r.group_id_hex.as_str()).collect()
}

fn leave_request(group_id: GroupId) -> LeaveRequest {
    LeaveRequest {
        group_id,
        requested_at_ms: 123,
        last_proposed_epoch: None,
        last_proposal: None,
        blocked: None,
        retry: None,
    }
}

fn disband_request(group_id: GroupId, requested_at_ms: u64) -> DisbandRequest {
    DisbandRequest {
        group_id,
        requested_at_ms,
        status: DisbandRequestStatus::Pending,
        last_prepared_epoch: None,
    }
}

fn query(
    view: ChatListView,
    limit: usize,
    direction: ChatListPageDirection,
    boundary: Option<SortKey>,
) -> PageQuery {
    PageQuery {
        query: view.into(),
        limit,
        direction,
        boundary,
        now_ms: 0,
    }
}

#[test]
fn mixed_case_ids_follow_engine_lifecycle_writes_and_read_operation_overlays() {
    let set_archived = |store: &SqliteAccountStorage, id: &str, archived: bool| {
        batch_sql(
            store,
            &format!(
                "UPDATE account_groups SET archived = {archived} WHERE group_id_hex = '{id}';
                 UPDATE chat_list_rows SET archived = {archived} WHERE group_id_hex = '{id}';"
            ),
        );
    };
    for id in ["ABCD", "aBcD"] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        seed(&store, id, false, "member", 4, false);
        let group = seed_engine_group(&store, id);
        // An anchor accepts the normalized id in both directions; a view
        // without the row has no anchor.
        for direction in [
            ChatListPageDirection::Forward,
            ChatListPageDirection::Backward,
        ] {
            let anchored =
                read_from_anchor(&app, ChatListView::Chats, "abcd", 10, direction).unwrap();
            assert_eq!(ids(&anchored), [id]);
            assert!(matches!(
                read_from_anchor(&app, ChatListView::Archived, "abcd", 10, direction),
                Err(ChatListPageError::AnchorUnavailable)
            ));
        }
        store
            .put_leave_request(&leave_request(group.clone()))
            .unwrap();
        assert!(page(&app, ChatListView::Chats).rows.is_empty(), "{id}");
        let left = page(&app, ChatListView::Left);
        assert_eq!(left.rows[0].leave_requested_at_ms, Some(123));
        assert_eq!(left.rows[0].self_membership, crate::SelfMembership::Member);
        // A queued leave keeps an archived row in Left, not Archived.
        set_archived(&store, id, true);
        assert!(page(&app, ChatListView::Archived).rows.is_empty());
        assert_eq!(
            page(&app, ChatListView::Left).rows[0].leave_requested_at_ms,
            Some(123)
        );
        set_archived(&store, id, false);
        store.clear_leave_request(&group).unwrap();
        assert_eq!(ids(&page(&app, ChatListView::Chats)), [id]);
        let mut request = disband_request(group.clone(), 124);
        store.put_disband_request(&request).unwrap();
        assert!(page(&app, ChatListView::Left).rows[0].disbanding);
        request.status = DisbandRequestStatus::Failed(DisbandFailureReason::NoLongerAdmin);
        store.put_disband_request(&request).unwrap();
        let active = page(&app, ChatListView::Chats);
        assert!(!active.rows[0].disbanding);
        assert_eq!(active.rows[0].disband_request, Some(request));
        // An authenticated candidate gates work even when our own request failed.
        write_sql(
            &store,
            "INSERT INTO cgka_disband_candidates VALUES (?1, x'01', x'00')",
            [group.as_slice()],
        );
        assert!(page(&app, ChatListView::Left).rows[0].disbanding);
        write_sql(
            &store,
            "DELETE FROM cgka_disband_candidates WHERE group_id = ?1",
            [group.as_slice()],
        );
        assert_eq!(ids(&page(&app, ChatListView::Chats)), [id]);
        write_sql(
            &store,
            "INSERT INTO cgka_disband_tombstones VALUES (?1, x'00')",
            [group.as_slice()],
        );
        assert!(page(&app, ChatListView::Chats).rows.is_empty());
        assert_eq!(
            page(&app, ChatListView::Left).rows[0].lifecycle_state,
            cgka_traits::GroupLifecycleState::Disbanded
        );
        write_sql(
            &store,
            "DELETE FROM cgka_disband_tombstones WHERE group_id = ?1",
            [group.as_slice()],
        );
        assert_eq!(ids(&page(&app, ChatListView::Chats)), [id]);
    }
}

/// A queued leave keeps an archived chat in Left across a restart.
#[test]
fn a_queued_leave_still_lists_as_left_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite3");
    let key = crate::SqlCipherKey::raw([0x07; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    seed(&store, "01", true, "member", 3, false);
    let group = seed_engine_group(&store, "01");
    store.put_leave_request(&leave_request(group)).unwrap();
    store.close().unwrap();
    let store = SqliteAccountStorage::open_encrypted(&path, &key)
        .unwrap()
        .app_storage();
    assert!(page(&store, ChatListView::Archived).rows.is_empty());
    assert_eq!(
        page(&store, ChatListView::Left).rows[0].leave_requested_at_ms,
        Some(123)
    );
}

/// A blocked leave lists with its marker, read from the same engine row as
/// the leave stamp (mdk#3014).
#[test]
fn a_blocked_leave_lists_as_blocked() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "01", true, "member", 3, false);
    let group = seed_engine_group(&store, "01");
    store
        .put_leave_request(&LeaveRequest {
            group_id: group,
            requested_at_ms: 123,
            last_proposed_epoch: None,
            last_proposal: None,
            blocked: Some(cgka_traits::storage::LeaveBlockReason::LastActiveAdmin),
            retry: None,
        })
        .unwrap();
    let rows = page(&store.app_storage(), ChatListView::Left).rows;
    assert_eq!(rows[0].leave_requested_at_ms, Some(123));
    assert!(rows[0].leave_blocked);
}

#[test]
fn pins_filter_before_paging_and_keep_normalized_positions_with_gaps() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    for id in ["01", "02", "03", "04", "05"] {
        seed(
            &store,
            id,
            false,
            "member",
            if id == "02" { 0 } else { 1 },
            false,
        );
    }
    {
        let conn = store.lock().unwrap();
        conn.execute_batch(
            "INSERT INTO chat_pin_positions VALUES ('03', 10), ('02', 20), ('01', 30);
            UPDATE chat_list_rows SET activity_sort_at = 50 WHERE group_id_hex = '05';",
        )
        .unwrap();
    }
    let all = page(&app, ChatListView::Chats);
    assert_eq!(ids(&all), ["03", "02", "01", "05", "04"]);
    assert_eq!(
        all.rows
            .iter()
            .map(|r| r.pinned_position)
            .collect::<Vec<_>>(),
        [Some(0), Some(1), Some(2), None, None]
    );
    assert_eq!(
        ids(&page(&app, ChatListView::Unread)),
        ["03", "01", "05", "04"]
    );
    write_sql(
        &store,
        "UPDATE account_groups SET archived = 1 WHERE group_id_hex = '02'",
        [],
    );
    let all = page(&app, ChatListView::Chats);
    assert_eq!(all.rows[1].pinned_position, Some(1));
    // Changing ordinal and inserting ahead maintain ranks without a read-time pin scan.
    write_sql(
        &store,
        "UPDATE chat_pin_positions SET ordinal = 5 WHERE group_id_hex = '01'",
        [],
    );
    write_sql(
        &store,
        "INSERT INTO chat_pin_positions VALUES ('04', 1)",
        [],
    );
    let all = page(&app, ChatListView::Chats);
    assert_eq!(ids(&all), ["04", "01", "03", "05"]);
    assert_eq!(all.rows[2].pinned_position, Some(2));
    let first = read(
        &app,
        query(ChatListView::Chats, 2, ChatListPageDirection::Forward, None),
    )
    .unwrap();
    assert_eq!(ids(&first), ["04", "01"]);
    assert!(!first.has_more_before && first.has_more_after);
    let second = read(
        &app,
        query(
            ChatListView::Chats,
            2,
            ChatListPageDirection::Forward,
            first.last.clone(),
        ),
    )
    .unwrap();
    assert_eq!(ids(&second), ["03", "05"]);
    assert!(second.has_more_before && !second.has_more_after);
    let back = read(
        &app,
        query(
            ChatListView::Chats,
            2,
            ChatListPageDirection::Backward,
            second.first,
        ),
    )
    .unwrap();
    assert_eq!(ids(&back), ids(&first));
    let tail = read(
        &app,
        query(
            ChatListView::Chats,
            2,
            ChatListPageDirection::Backward,
            None,
        ),
    )
    .unwrap();
    assert_eq!(ids(&tail), ["03", "05"]);
    let empty = read(
        &app,
        query(
            ChatListView::Chats,
            2,
            ChatListPageDirection::Forward,
            tail.last,
        ),
    )
    .unwrap();
    assert!(empty.rows.is_empty() && empty.has_more_before && !empty.has_more_after);
}

#[test]
fn manual_unread_invite_acceptance_and_source_membership_change_are_immediate() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "01", false, "member", 0, false);
    seed(&store, "02", false, "member", 8, true);
    let conn = store.lock().unwrap();
    conn.execute(
        "UPDATE chat_list_rows SET manually_marked_unread = 1 WHERE group_id_hex = '01'",
        [],
    )
    .unwrap();
    drop(conn);
    assert_eq!(ids(&page(&app, ChatListView::Unread)), ["01"]);
    write_sql(
        &store,
        "UPDATE account_groups SET pending_confirmation = 0 WHERE group_id_hex = '02'",
        [],
    );
    let unread = page(&app, ChatListView::Unread);
    assert_eq!(ids(&unread), ["01", "02"]);
    assert!(!unread.rows[1].pending_confirmation);
    assert_eq!(unread.rows[1].unread_count, 8);
    // A source membership update is visible before the legacy chat row is refreshed.
    app.set_group_self_membership("01", crate::SelfMembership::Removed)
        .unwrap();
    assert_eq!(ids(&page(&app, ChatListView::Unread)), ["02"]);
    assert_eq!(
        page(&app, ChatListView::Left).rows[0].self_membership,
        crate::SelfMembership::Removed
    );
    app.set_group_self_membership("01", crate::SelfMembership::Member)
        .unwrap();
    assert_eq!(ids(&page(&app, ChatListView::Unread)), ["01", "02"]);
}

#[test]
fn list_membership_rolls_back_with_failed_source_write() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "01", false, "member", 1, false);
    {
        let conn = store.lock().unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute("UPDATE account_groups SET archived = 1", [])
            .unwrap();
        assert_eq!(
            tx.query_row("SELECT list_scope FROM chat_list_rows", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        // Dropping without commit simulates an aborted source mutation.
    }
    assert_eq!(ids(&page(&app, ChatListView::Chats)), ["01"]);
}

#[test]
fn page_does_not_decode_unrelated_operation_records() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "01", false, "member", 0, false);
    let group = seed_engine_group(&store, "02");
    write_sql(
        &store,
        "INSERT INTO cgka_leave_requests VALUES (?1, x'00')",
        [group.as_slice()],
    );
    write_sql(
        &store,
        "INSERT INTO cgka_disband_requests VALUES (?1, x'00')",
        [group.as_slice()],
    );
    assert_eq!(
        ids(&page(&store.app_storage(), ChatListView::Chats)),
        ["01"]
    );
}

#[test]
fn filtered_page_query_work_stays_bounded_with_unrelated_rows_and_history() {
    use crate::base::query_work_test_support::measure;
    for (count, pin_cap) in [(256, 8), (4096, 8), (256, 256), (4096, 4096)] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!("CREATE TEMP TABLE numbers(x INTEGER PRIMARY KEY);
                WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < {count}) INSERT INTO numbers SELECT x FROM n;
                INSERT INTO account_groups(group_id_hex, endpoint, updated_at, archived, self_membership)
                    SELECT printf('%032x',x), '', 0, x % 4 = 0, CASE WHEN x % 4 = 1 THEN 'left' ELSE 'member' END FROM numbers;
                INSERT INTO chat_list_rows(group_id_hex, updated_at, activity_sort_at, unread_count)
                    SELECT printf('%032x',x), 0, x, x % 7 = 0 FROM numbers;
                INSERT INTO chat_pin_positions(group_id_hex, ordinal) SELECT printf('%032x',x), x FROM numbers WHERE x % 4 = 2 AND x <= {pin_cap};
                INSERT INTO app_events(group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                    SELECT 'unrelated', printf('%064x',x), 'received', 'sender', 'text', 9, '[]', x, x FROM numbers;
                INSERT INTO cgka_groups(id, epoch, record) SELECT CAST(printf('unrelated-%06d',x) AS BLOB), 0, x'00' FROM numbers;
                INSERT INTO cgka_leave_requests SELECT id, x'00' FROM cgka_groups;
                INSERT INTO cgka_disband_requests SELECT id, x'00' FROM cgka_groups;
                INSERT INTO cgka_disband_candidates SELECT id, x'01', x'00' FROM cgka_groups;
                DROP TABLE numbers;")).unwrap();
        }
        for view in [
            ChatListView::Chats,
            ChatListView::Unread,
            ChatListView::Archived,
            ChatListView::Left,
        ] {
            let tail = read(&app, query(view, 10, ChatListPageDirection::Backward, None)).unwrap();
            let (_, anchor_steps) = measure(&store, || {
                read_from_anchor(
                    &app,
                    view,
                    &tail.rows.last().unwrap().group_id_hex,
                    10,
                    ChatListPageDirection::Backward,
                )
                .unwrap()
            });
            assert!(
                anchor_steps < 2400,
                "{count} pins={pin_cap} {view:?}: anchor used {anchor_steps} VM steps"
            );
            for limit in [10, 100] {
                for (direction, cursor) in [
                    (ChatListPageDirection::Forward, None),
                    (ChatListPageDirection::Backward, tail.first.clone()),
                ] {
                    let (result, steps) = measure(&store, || {
                        read(&app, query(view, limit, direction, cursor.clone())).unwrap()
                    });
                    assert!(
                        steps < if limit == 10 { 2200 } else { 19000 },
                        "{count} pins={pin_cap} limit={limit} {view:?} {direction:?}: {steps} VM steps"
                    );
                    assert!(!result.rows.is_empty() && result.rows.len() <= limit);
                    eprintln!(
                        "rows={count} pins={pin_cap} limit={limit} view={view:?} direction={direction:?} vm_steps={steps}"
                    );
                    let relation = cursor.as_ref().map(|_| "<");
                    let sql = format!(
                        "EXPLAIN QUERY PLAN {}",
                        navigation_sql(
                            &ChatListViewQuery::from(view)
                                .compile(0, crate::app::chat_list::query::QueryScope::Window)
                                .unwrap(),
                            relation,
                            direction,
                            false
                        )
                    );
                    let limit = limit as i64;
                    let values = cursor
                        .iter()
                        .flat_map(key_params)
                        .chain([&limit as &dyn ToSql]);
                    let conn = store.lock().unwrap();
                    let plan = query_plan(&conn, &sql, params_from_iter(values));
                    assert!(!plan.contains("TEMP B-TREE"), "{plan}");
                    if cursor.is_some() {
                        assert!(plan.contains("SEARCH"), "{plan}");
                        assert!(!plan.contains("SCAN"), "{plan}");
                    }
                }
            }
        }
        // Pin commands return/rewrite the complete pin set. Measure this separately from
        // bounded page and ordinary-write work; the budget rejects per-pin rank rebuilds.
        let new_pin = format!("{:032x}", count - 1);
        let (pin_state, pin_steps) =
            measure(&store, || app.set_chat_pinned(&new_pin, true).unwrap());
        let mut reordered = pin_state.ordered_group_ids.clone();
        reordered.reverse();
        let (_, reorder_steps) = measure(&store, || app.set_pinned_chat_order(&reordered).unwrap());
        let (_, unpin_steps) = measure(&store, || app.set_chat_pinned(&new_pin, false).unwrap());
        eprintln!(
            "rows={count} pins={} pin_vm_steps={pin_steps} reorder_vm_steps={reorder_steps} unpin_vm_steps={unpin_steps}",
            pin_state.ordered_group_ids.len()
        );
        for steps in [pin_steps, reorder_steps, unpin_steps] {
            assert!(
                steps < 5000 + 1500 * pin_state.ordered_group_ids.len() as i64,
                "pin command: {steps}"
            );
        }
        // Test late pinned and unpinned rows: ordinary message/read writes must not
        // scan pin ranks or unrelated conversations while maintaining the navigation keys.
        for id in [count - 2, count - 1] {
            let group = format!("{id:032x}");
            let (_, steps) = measure(&store, || {
                store.lock().unwrap().execute(
                    "UPDATE chat_list_rows SET unread_count = unread_count + 1, activity_sort_at = activity_sort_at + 1 WHERE group_id_hex = ?1", [&group]).unwrap();
            });
            eprintln!("rows={count} source_update_vm_steps={steps}");
            assert!(steps < 1000, "{count} source write: {steps} VM steps");
            let group = seed_engine_group(&store, &group);
            let (_, steps) = measure(&store, || {
                store
                    .put_leave_request(&leave_request(group.clone()))
                    .unwrap();
            });
            eprintln!("rows={count} engine_write_vm_steps={steps}");
            assert!(steps < 1000, "{count} engine write: {steps} VM steps");
        }
    }
}

#[test]
fn missing_projected_pin_and_row_recreation_keep_authoritative_global_pin_ranks() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    for id in ["01", "02", "03"] {
        seed(&store, id, false, "member", 1, false);
    }
    batch_sql(
        &store,
        "INSERT INTO chat_pin_positions VALUES ('01',0), ('02',5), ('03',9);
        DELETE FROM chat_list_rows WHERE group_id_hex = '02';",
    );
    assert_eq!(
        page(&app, ChatListView::Chats).rows[1].pinned_position,
        Some(2)
    );
    write_sql(
        &store,
        "DELETE FROM chat_pin_positions WHERE group_id_hex = '02'",
        [],
    );
    assert_eq!(
        page(&app, ChatListView::Chats).rows[1].pinned_position,
        Some(1)
    );
    batch_sql(
        &store,
        "INSERT INTO chat_pin_positions VALUES ('02',5);
        INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES('02',0);",
    );
    let result = page(&app, ChatListView::Chats);
    assert_eq!(ids(&result), ["01", "02", "03"]);
    assert_eq!(
        result
            .rows
            .iter()
            .map(|r| r.pinned_position)
            .collect::<Vec<_>>(),
        [Some(0), Some(1), Some(2)]
    );
}

#[test]
fn legacy_disband_record_without_status_retains_pending_semantics() {
    assert_eq!(
        serde_json::to_value(DisbandRequestStatus::Pending).unwrap(),
        serde_json::json!("pending"),
        "migration 0072 freezes this durable status literal in trigger DDL"
    );
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store, "01", false, "member", 0, false);
    let group = seed_engine_group(&store, "01");
    store
        .put_disband_request(&disband_request(group, 123))
        .unwrap();
    store.lock().unwrap().execute_batch("UPDATE cgka_disband_requests SET record = CAST(json_remove(CAST(record AS TEXT),'$.status') AS BLOB)").unwrap();
    assert!(page(&store.app_storage(), ChatListView::Left).rows[0].disbanding);
    assert!(
        page(&store.app_storage(), ChatListView::Chats)
            .rows
            .is_empty()
    );
}

#[test]
fn stable_anchor_recovers_deep_page_after_unrelated_traffic_without_restarting_at_top() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    for n in 1..=260 {
        seed(&store, &format!("{n:04x}"), false, "member", 1, false);
    }
    for tick in 1..=3 {
        write_sql(
            &store,
            "UPDATE chat_list_rows SET activity_sort_at = ?1 WHERE group_id_hex = '0001'",
            [tick],
        );
        let anchored = read_from_anchor(
            &app,
            ChatListView::Chats,
            "00c8",
            50,
            ChatListPageDirection::Forward,
        )
        .unwrap();
        assert_eq!(anchored.rows.first().unwrap().group_id_hex, "00c8");
        assert_eq!(anchored.rows.len(), 50);
        assert!(anchored.has_more_before && anchored.has_more_after);
        let preceding = read_from_anchor(
            &app,
            ChatListView::Chats,
            "00c8",
            50,
            ChatListPageDirection::Backward,
        )
        .unwrap();
        assert_eq!(preceding.rows.last().unwrap().group_id_hex, "00c8");
    }
    assert!(matches!(
        read_from_anchor(
            &app,
            ChatListView::Archived,
            "00c8",
            50,
            ChatListPageDirection::Forward
        ),
        Err(ChatListPageError::AnchorUnavailable)
    ));
    write_sql(
        &store,
        "DELETE FROM chat_list_rows WHERE group_id_hex = '00c8'",
        [],
    );
    assert!(matches!(
        read_from_anchor(
            &app,
            ChatListView::Chats,
            "00c8",
            50,
            ChatListPageDirection::Forward
        ),
        Err(ChatListPageError::AnchorUnavailable)
    ));
}

#[test]
fn accepting_an_archived_invite_preserves_archive_and_source_fields() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "01", true, "member", 7, true);
    write_sql(
        &store,
        "UPDATE account_groups SET pending_confirmation = 0 WHERE group_id_hex = '01'",
        [],
    );
    let archived = page(&app, ChatListView::Archived);
    assert_eq!(ids(&archived), ["01"]);
    assert!(archived.rows[0].archived);
    assert!(!archived.rows[0].pending_confirmation);
    assert_eq!(archived.rows[0].unread_count, 7);
    assert!(page(&app, ChatListView::Chats).rows.is_empty());
    assert!(page(&app, ChatListView::Unread).rows.is_empty());
    write_sql(
        &store,
        "UPDATE account_groups SET archived = 0 WHERE group_id_hex = '01'",
        [],
    );
    let active = page(&app, ChatListView::Unread);
    assert!(!active.rows[0].archived);
    // The source overlay is observable even before the legacy row is refreshed.
    assert!(app.chat_list_row("01").unwrap().unwrap().archived);
}

#[test]
fn batched_pin_rewrite_preserves_missing_rows_and_rolls_back_inside_outer_transaction() {
    use cgka_traits::StorageProvider;
    let store = SqliteAccountStorage::in_memory().unwrap();
    for id in ["01", "02", "03", "04"] {
        seed(&store, id, false, "member", 1, false);
    }
    for id in ["01", "02", "03"] {
        store.app_storage().set_chat_pinned(id, true).unwrap();
    }
    write_sql(
        &store,
        "DELETE FROM chat_list_rows WHERE group_id_hex = '02'",
        [],
    );
    let order = ["01", "02", "03"].map(String::from);
    store.app_storage().set_pinned_chat_order(&order).unwrap();
    let current = page(&store.app_storage(), ChatListView::Chats);
    assert_eq!(ids(&current), ["01", "03", "04"]);
    assert_eq!(
        current
            .rows
            .iter()
            .map(|r| r.pinned_position)
            .collect::<Vec<_>>(),
        [Some(0), Some(2), None]
    );
    batch_sql(
        &store,
        "CREATE TRIGGER reject_pin_rebuild BEFORE UPDATE OF list_pin_ordinal ON chat_list_rows
        WHEN NEW.group_id_hex = '04' AND NEW.list_pin_ordinal = 0
        BEGIN SELECT RAISE(ABORT, 'injected pin rebuild failure'); END;",
    );
    StorageProvider::with_transaction(&store, |store| -> Result<(), StorageError> {
        let err = store.app_storage().set_chat_pinned("04", true).unwrap_err();
        assert!(
            matches!(
                &err,
                crate::ChatPinError::Storage(StorageError::Backend(message))
                    if message.contains("injected pin rebuild failure")
            ),
            "unexpected pin error: {err:?}"
        );
        // Catching the command error must not commit a disabled trigger or half-rebuilt pins.
        assert_eq!(
            store
                .lock()?
                .query_row(
                    "SELECT pin_rewrite_in_progress FROM chat_list_navigation_meta",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .storage()?,
            0
        );
        assert_eq!(
            store
                .app_storage()
                .set_chat_pinned("01", true)
                .unwrap()
                .ordered_group_ids,
            order
        );
        Ok(())
    })
    .unwrap();
    batch_sql(
        &store,
        "DROP TRIGGER reject_pin_rebuild;
        INSERT INTO chat_list_rows(group_id_hex, updated_at) VALUES ('02',0);",
    );
    store.app_storage().set_chat_pinned("03", false).unwrap();
    let current = page(&store.app_storage(), ChatListView::Chats);
    assert_eq!(ids(&current), ["01", "02", "03", "04"]);
    assert_eq!(
        current
            .rows
            .iter()
            .map(|r| r.pinned_position)
            .collect::<Vec<_>>(),
        [Some(0), Some(1), None, None]
    );
    // Ordinary source writes still maintain ranks after the batched path, without a caller.
    write_sql(
        &store,
        "DELETE FROM chat_pin_positions WHERE group_id_hex = '01'",
        [],
    );
    let current = page(&store.app_storage(), ChatListView::Chats);
    assert_eq!(current.rows[0].group_id_hex, "02");
    assert_eq!(current.rows[0].pinned_position, Some(0));
}

fn window_query(
    limit: usize,
    anchors: &[&str],
    before_anchor: usize,
) -> crate::ChatListWindowQuery {
    crate::ChatListWindowQuery {
        query: ChatListView::Chats.into(),
        limit,
        anchors: anchors.iter().map(|s| (*s).into()).collect(),
        before_anchor,
        now_ms: 0,
    }
}
fn prepare_window_fixture(store: &SqliteAppStorage, id: &str) {
    use crate::{
        ConversationPresentation, PresentationResolution, PresentationSource, PresentationText,
        SelectedAvatar, StoredChatPresentation,
    };
    let input = store.chat_presentation_input(id).unwrap().unwrap();
    store
        .store_chat_presentation(
            &input,
            &StoredChatPresentation {
                presentation: ConversationPresentation {
                    title: PresentationText::Literal("Fixture".into()),
                    avatar: SelectedAvatar::Placeholder {
                        stable_seed: "fixture".into(),
                        source: PresentationSource::GroupFallback,
                    },
                    title_source: PresentationSource::Group,
                    avatar_source: PresentationSource::GroupFallback,
                    peer_id: None,
                    resolution: PresentationResolution::Cached,
                },
                profile_version: None,
            },
        )
        .unwrap();
}

#[test]
fn window_read_shares_one_snapshot_and_limits_only_required_selected_preparation() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    for i in 0..250 {
        seed(&store, &format!("{i:04x}"), false, "member", 1, false);
    }
    prepare_window_fixture(&app, "0000");
    let read = app.read_chat_list_window(window_query(2, &[], 0)).unwrap();
    assert!(read.snapshot.is_none());
    assert_eq!(read.pending_presentations, ["0001"]);
    prepare_window_fixture(&app, "0001");
    let read = app.read_chat_list_window(window_query(2, &[], 0)).unwrap();
    assert_eq!(read.snapshot.unwrap().rows.len(), 2);
    assert!(read.pending_presentations.is_empty());
    assert_eq!(ids(&read.page), ["0000", "0001"]);
    // Fallback anchors are resolved in the same snapshot as both sides of the window.
    let read = app
        .read_chat_list_window(window_query(200, &["ffff", "007d"], 50))
        .unwrap();
    assert_eq!(read.anchor.as_deref(), Some("007d"));
    assert_eq!(read.page.rows.len(), 200);
    assert_eq!(
        read.page.rows[75].group_id_hex, "007d",
        "end fill retains the anchor while using available capacity"
    );
    assert!(!read.page.has_more_after);
    assert!(read.page.has_more_before);
    let reset = app
        .read_chat_list_window(window_query(20, &["ffff"], 4))
        .unwrap();
    assert!(reset.anchor.is_none());
    assert_eq!(reset.page.rows[0].group_id_hex, "0000");
}

#[test]
fn bounded_window_composes_with_caller_transaction_and_rolls_back_as_one_unit() {
    use cgka_traits::storage::{StorageError, StorageProvider};
    let store = SqliteAccountStorage::in_memory().unwrap();
    for i in 0..20 {
        let id = format!("{i:04x}");
        seed(&store, &id, false, "member", 1, false);
        prepare_window_fixture(&store.app_storage(), &id);
    }
    let result: Result<(), StorageError> = store.with_transaction(|s| {
        s.lock()?
            .execute(
                "UPDATE account_groups SET archived=1 WHERE group_id_hex='0004'",
                [],
            )
            .storage()?;
        let read = s
            .app_storage()
            .read_chat_list_window(window_query(10, &["0004", "0005"], 4))
            .unwrap();
        assert_eq!(read.anchor.as_deref(), Some("0005"));
        assert_eq!(read.snapshot.unwrap().rows[4].row.group_id_hex, "0005");
        Err(StorageError::NotFound)
    });
    assert!(result.is_err());
    let read = store
        .app_storage()
        .read_chat_list_window(window_query(10, &["0004"], 4))
        .unwrap();
    assert_eq!(read.anchor.as_deref(), Some("0004"));
}

#[test]
fn ready_window_sql_work_is_bounded_across_account_and_history_sizes() {
    use crate::base::query_work_test_support::measure;
    let mut measurements = Vec::new();
    for count in [20, 100, 200, 4096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        for i in 0..count {
            let id = format!("{i:04x}");
            seed(&store, &id, false, "member", 1, false);
            prepare_window_fixture(&store.app_storage(), &id);
        }
        // Real retained app-event history in a visible conversation must not be hydrated by this read.
        store.lock().unwrap().execute_batch("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<5000) INSERT INTO app_events(group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, recorded_at, received_at) SELECT '0000', printf('%064x',x), 'received', 'sender', 'retained history', 9, '[]', x, x FROM n;").unwrap();
        let (read, steps) = measure(&store, || {
            store
                .app_storage()
                .read_chat_list_window(window_query(20, &[], 0))
                .unwrap()
        });
        assert_eq!(read.snapshot.unwrap().rows.len(), 20);
        assert!(
            steps < 6500,
            "20-row window: {steps} SQL steps for {count} conversations"
        );
        measurements.push(steps);
        if count >= 200 {
            let (read, steps) = measure(&store, || {
                store
                    .app_storage()
                    .read_chat_list_window(window_query(200, &["0096"], 150))
                    .unwrap()
            });
            assert_eq!(read.snapshot.unwrap().rows.len(), 200);
            assert!(
                steps < 60000,
                "200-row window: {steps} SQL steps for {count} conversations"
            );
        }
    }
    assert!(
        measurements.iter().max().unwrap() - measurements.iter().min().unwrap() < 500,
        "work should depend on window size: {measurements:?}"
    );
}

#[test]
fn authoritative_self_arrival_restores_departed_archive_once_and_preserves_ordinary_archive() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "01", true, "left", 4, false);
    seed(&store, "02", true, "removed", 3, false);
    seed(&store, "03", true, "member", 2, true);
    for id in ["01", "02"] {
        assert!(app.restore_group_self_membership(id).unwrap());
        assert_eq!(
            app.group_self_membership(id).unwrap(),
            Some(crate::SelfMembership::Member)
        );
    }
    assert!(!app.restore_group_self_membership("03").unwrap());
    assert_eq!(ids(&page(&app, ChatListView::Chats)), ["01", "02"]);
    assert_eq!(ids(&page(&app, ChatListView::Archived)), ["03"]);
    write_sql(
        &store,
        "UPDATE account_groups SET archived=1 WHERE group_id_hex='01'",
        [],
    );
    assert!(!app.restore_group_self_membership("01").unwrap());
    assert_eq!(ids(&page(&app, ChatListView::Archived)), ["01", "03"]);
}

#[test]
fn account_attention_adds_invites_without_changing_unread_list_or_mute_policy() {
    for archived in [false, true] {
        for pending in [false, true] {
            for membership in ["member", "left", "removed"] {
                for unread in [0, 3] {
                    for manual in [false, true] {
                        let store = SqliteAccountStorage::in_memory().unwrap();
                        let app = store.app_storage();
                        seed(&store, "01", archived, membership, unread, pending);
                        store.lock().unwrap().execute("UPDATE chat_list_rows SET manually_marked_unread=?1 WHERE group_id_hex='01'", [manual]).unwrap();
                        store.lock().unwrap().execute("UPDATE account_groups SET pending_confirmation=?1 WHERE group_id_hex='01'",[pending]).unwrap();
                        store.lock().unwrap().execute("UPDATE chat_list_rows SET unread_mention_count=?1 WHERE group_id_hex='01'",[if unread>0 {2} else {0}]).unwrap();
                        app.set_chat_muted("01", Some(crate::unix_now_ms() + 100000))
                            .unwrap();
                        let total = app.account_attention_total().unwrap();
                        let rows = page(&app, ChatListView::Unread).rows;
                        let invite = !archived && pending && membership == "member";
                        assert_eq!(
                            total.unread_conversations,
                            rows.len() as u64 + u64::from(invite)
                        );
                        let eligible = !archived
                            && !pending
                            && membership == "member"
                            && (unread > 0 || manual);
                        assert_eq!(total.has_unread(), eligible || invite);
                        assert_eq!(total.unread_count, if eligible { unread as u64 } else { 0 });
                        assert_eq!(
                            total.unread_mention_count,
                            if eligible && unread > 0 { 2 } else { 0 }
                        );
                        assert_eq!(
                            total.attention_only_conversations,
                            u64::from(invite || (eligible && unread == 0))
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn account_attention_tracks_queued_departure_cancellation_and_caller_rollback() {
    use cgka_traits::storage::{StorageError, StorageProvider};
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "01", false, "member", 3, false);
    let group = seed_engine_group(&store, "01");
    let baseline = app.account_attention_total().unwrap();
    let result = store.with_transaction(|s| -> Result<(), StorageError> {
        s.put_leave_request(&leave_request(group.clone()))?;
        assert!(!s.app_storage().account_attention_total()?.has_unread());
        Err(StorageError::NotFound)
    });
    assert!(result.is_err());
    assert_eq!(app.account_attention_total().unwrap(), baseline);
    let mut request = disband_request(group.clone(), 123);
    store.put_disband_request(&request).unwrap();
    assert!(!app.account_attention_total().unwrap().has_unread());
    request.status = DisbandRequestStatus::Failed(DisbandFailureReason::NoLongerAdmin);
    store.put_disband_request(&request).unwrap();
    assert_eq!(app.account_attention_total().unwrap(), baseline);
}

#[test]
fn account_attention_query_work_is_independent_of_retained_history_and_skips_quiet_rows() {
    use crate::base::query_work_test_support::measure;
    let mut work = vec![];
    for count in [20, 4096] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        store.lock().unwrap().execute_batch(&format!("CREATE TEMP TABLE numbers(x INTEGER PRIMARY KEY);
            WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<{count}) INSERT INTO numbers SELECT x FROM n;
            INSERT INTO account_groups(group_id_hex,endpoint,updated_at) SELECT printf('%032x',x),'',0 FROM numbers;
            INSERT INTO chat_list_rows(group_id_hex,updated_at,unread_count) SELECT printf('%032x',x),0,CASE WHEN x<=2 THEN 3 ELSE 0 END FROM numbers;
            WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<5000)
            INSERT INTO app_events(group_id_hex,message_id_hex,direction,sender,plaintext,kind,tags_json,recorded_at,received_at)
                SELECT printf('%032x',1),printf('%064x',x),'received','sender','large retained history',9,'[]',x,x FROM n;")).unwrap();
        seed(&store, "invite", false, "member", 30, true);
        store.lock().unwrap().execute_batch("UPDATE account_groups SET pending_confirmation=1, archived=1 WHERE group_id_hex IN (SELECT printf('%032x',x) FROM numbers WHERE x>10);").unwrap();
        let (total, steps) = measure(&store, || {
            store.app_storage().account_attention_total().unwrap()
        });
        assert_eq!(total.unread_count, 6);
        assert_eq!(total.unread_conversations, 3);
        assert_eq!(total.attention_only_conversations, 1);
        assert!(
            steps < 500,
            "summary must use attention indexes; steps={steps}"
        );
        work.push(steps);
    }
    assert!(work[0].abs_diff(work[1]) < 100);
}

#[test]
fn invite_attention_follows_source_acceptance_archive_and_departure_before_row_refresh() {
    use cgka_traits::storage::{StorageError, StorageProvider};
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "01", false, "member", 3, true);
    let group = seed_engine_group(&store, "01");
    let invite = app.account_attention_total().unwrap();
    assert_eq!(invite.unread_count, 0);
    assert_eq!(invite.attention_only_conversations, 1);
    // Keep a deliberately stale invitation display row through each source update.
    for (pending, archived, messages, attention) in [
        (false, false, 3, 0),
        (true, false, 0, 1),
        (true, true, 0, 0),
        (true, false, 0, 1),
    ] {
        store.lock().unwrap().execute("UPDATE account_groups SET pending_confirmation=?1, archived=?2 WHERE group_id_hex='01'", params![pending, archived]).unwrap();
        let total = app.account_attention_total().unwrap();
        assert_eq!(total.unread_count, messages);
        assert_eq!(total.attention_only_conversations, attention);
    }
    let result = store.with_transaction(|s| -> Result<(), StorageError> {
        s.put_leave_request(&leave_request(group.clone()))?;
        assert!(!s.app_storage().account_attention_total()?.has_unread());
        Err(StorageError::NotFound)
    });
    assert!(result.is_err());
    assert_eq!(app.account_attention_total().unwrap(), invite);
    store
        .put_disband_request(&disband_request(group, 123))
        .unwrap();
    assert!(!app.account_attention_total().unwrap().has_unread());
}

#[test]
fn window_reads_reject_invalid_queries_and_missing_base_rows() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let too_many = (0..201).map(|i| format!("{i:04x}")).collect();
    for query in [
        window_query(0, &[], 0),
        window_query(201, &[], 0),
        window_query(10, &[], 10),
        crate::ChatListWindowQuery {
            anchors: too_many,
            ..window_query(10, &[], 0)
        },
    ] {
        assert!(matches!(
            app.read_chat_list_window(query),
            Err(ChatListPageError::InvalidWindowQuery)
        ));
    }

    // A group without its base chat row: the window is unavailable, not empty.
    write_sql(
        &store,
        "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('01', '', 0)",
        [],
    );
    assert!(matches!(
        app.read_chat_list_window(window_query(10, &[], 0)),
        Err(ChatListPageError::Storage(
            cgka_traits::storage::StorageError::NotFound
        ))
    ));
}

#[test]
fn window_read_batches_row_metadata_and_matches_per_row_presentations() {
    use crate::{
        AvatarAcquisitionState, AvatarAvailability, AvatarImage, AvatarImageFormat,
        ChatListAttachmentKind, ConversationPresentation, PresentationResolution,
        PresentationSource, PresentationText, SelectedAvatar, SelectedChatPreview,
        StoredChatPresentation, StoredMessageDraftAttachment,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let peer = "bb".repeat(32);

    let store_avatar_presentation = |id: &str, avatar: SelectedAvatar, peer_id: Option<String>| {
        let input = app.chat_presentation_input(id).unwrap().unwrap();
        let avatar_source = match &avatar {
            SelectedAvatar::RemoteImage { .. } => PresentationSource::PeerProfile,
            _ => PresentationSource::GroupFallback,
        };
        app.store_chat_presentation(
            &input,
            &StoredChatPresentation {
                presentation: ConversationPresentation {
                    title: PresentationText::Literal(format!("Chat {id}")),
                    avatar,
                    title_source: PresentationSource::Group,
                    avatar_source,
                    peer_id,
                    resolution: PresentationResolution::Cached,
                },
                profile_version: None,
            },
        )
        .unwrap();
    };

    for i in 0..50 {
        let id = format!("{i:04x}");
        seed(&store, &id, false, "member", 1, false);
        if i == 4 {
            prepare_window_fixture(&app, &id);
        } else {
            let avatar = SelectedAvatar::RemoteImage {
                url: format!("https://example.com/{id}.png"),
                cache_key: format!("key-{id}"),
            };
            let peer_id = (i == 2).then(|| peer.clone());
            if i == 2 {
                write_sql(
                    &store,
                    "UPDATE account_groups SET member_count = 2 WHERE group_id_hex = ?1",
                    [&id],
                );
                app.set_chat_presentation_members(&id, &["aa".repeat(32), peer.clone()])
                    .unwrap();
            }
            store_avatar_presentation(&id, avatar, peer_id);
        }
    }

    // 0000: ready cached remote avatar + text & photo draft.
    let target_0 = app
        .avatar_target_presentation(
            "0000",
            None,
            &SelectedAvatar::RemoteImage {
                url: "https://example.com/0000.png".into(),
                cache_key: "key-0000".into(),
            },
            0,
        )
        .unwrap()
        .unwrap()
        .target;
    let owner_0 = format!(
        "chat:{}",
        target_0.to_opaque().split(':').nth(2).expect("row epoch")
    );
    let ref_0 = app.bind_avatar_source(&owner_0, "key-0000").unwrap();
    app.publish_avatar(
        &ref_0,
        0,
        &AvatarImage::new(vec![1, 2, 3, 4], AvatarImageFormat::Png, 16, 16).unwrap(),
        None,
    )
    .unwrap();
    app.save_message_draft(
        "0000",
        "  draft hello  ",
        None,
        &[StoredMessageDraftAttachment {
            id: "att-1".into(),
            file_name: "pic.png".into(),
            media_type: "image/png".into(),
            plaintext: vec![9; 8],
            dim: None,
            thumbhash: None,
            duration_seconds: None,
            waveform_samples: Vec::new(),
        }],
    )
    .unwrap();

    // 0001: queued remote avatar + whitespace-only draft (keeps draft_version, no draft preview).
    let target_1 = app
        .avatar_target_presentation(
            "0001",
            None,
            &SelectedAvatar::RemoteImage {
                url: "https://example.com/0001.png".into(),
                cache_key: "key-0001".into(),
            },
            0,
        )
        .unwrap()
        .unwrap()
        .target;
    app.request_avatar_target(
        &target_1,
        &SelectedAvatar::RemoteImage {
            url: "https://example.com/0001.png".into(),
            cache_key: "key-0001".into(),
        },
        None,
        0,
    )
    .unwrap();
    app.save_message_draft("0001", "   \n\t  ", None, &[])
        .unwrap();

    // 0002: blocked peer holds avatar acquisition.
    write_sql(
        &store,
        "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 1)",
        [&peer],
    );

    // 0003: avatar_assets row exists for same owner_key but different source_key (must not match).
    let target_3 = app
        .avatar_target_presentation(
            "0003",
            None,
            &SelectedAvatar::RemoteImage {
                url: "https://example.com/0003.png".into(),
                cache_key: "key-0003".into(),
            },
            0,
        )
        .unwrap()
        .unwrap()
        .target;
    let owner_3 = format!(
        "chat:{}",
        target_3.to_opaque().split(':').nth(2).expect("row epoch")
    );
    app.bind_avatar_source(&owner_3, "stale-other-key").unwrap();

    // 0004: placeholder avatar + cleared draft (revision exists, draft row absent).
    app.save_message_draft("0004", "temporary", None, &[])
        .unwrap();
    app.delete_message_draft("0004").unwrap();

    let statements = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&statements);
    store
        .lock()
        .unwrap()
        .trace_v2(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(move |_: rusqlite::trace::TraceEvent<'_>| {
                counter.fetch_add(1, Ordering::Relaxed);
            }),
        )
        .unwrap();

    let read = app
        .read_chat_list_window(window_query(50, &["ffff", "0010"], 16))
        .unwrap();
    let stmt_count = statements.load(Ordering::Relaxed);
    store
        .lock()
        .unwrap()
        .trace_v2(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            None::<fn(rusqlite::trace::TraceEvent<'_>)>,
        )
        .unwrap();

    assert_eq!(read.anchor.as_deref(), Some("0010"));
    assert!(read.pending_presentations.is_empty());
    let snapshot = read.snapshot.expect("complete snapshot");
    assert_eq!(snapshot.rows.len(), 50);

    // Batched window read must not issue per-row presentation/draft/avatar queries.
    assert!(
        stmt_count <= 30,
        "50-row window with avatars should use batched SQL, ran {stmt_count} statements"
    );

    let row = |id: &str| {
        snapshot
            .rows
            .iter()
            .find(|r| r.row.group_id_hex == id)
            .expect("row present")
    };

    // 0000: ready avatar + trimmed draft with attachment summary.
    let r0 = row("0000");
    let a0 = r0.avatar_asset.as_ref().expect("0000 avatar");
    assert_eq!(a0.status.availability, AvatarAvailability::Ready);
    assert_eq!(a0.status.byte_count, 4);
    assert!(a0.reference.is_some());
    assert!(r0.draft_version.is_some());
    match &r0.preview {
        SelectedChatPreview::Draft(draft) => {
            assert_eq!(draft.text, "draft hello");
            assert!(!draft.text_truncated);
            assert_eq!(draft.attachment_count, 1);
            assert_eq!(draft.attachment_kind, Some(ChatListAttachmentKind::Photo));
        }
        other => panic!("expected draft preview for 0000, got {other:?}"),
    }

    // 0001: queued avatar + whitespace-only draft falls back to Empty while keeping draft_version.
    let r1 = row("0001");
    let a1 = r1.avatar_asset.as_ref().expect("0001 avatar");
    assert_eq!(a1.acquisition, Some(AvatarAcquisitionState::Queued));
    assert!(r1.draft_version.is_some());
    assert_eq!(r1.preview, SelectedChatPreview::Empty);

    // 0002: blocked peer holds avatar.
    let r2 = row("0002");
    let a2 = r2.avatar_asset.as_ref().expect("0002 avatar");
    assert_eq!(
        a2.acquisition,
        Some(AvatarAcquisitionState::HeldForBlockedAccount)
    );

    // 0003: mismatched source_key in avatar_assets must not leak a stale reference.
    let r3 = row("0003");
    let a3 = r3.avatar_asset.as_ref().expect("0003 avatar");
    assert!(a3.reference.is_none());
    assert_eq!(a3.status.availability, AvatarAvailability::Missing);
    assert_eq!(a3.acquisition, None);

    // 0004: placeholder avatar + cleared draft revision retained.
    let r4 = row("0004");
    assert!(r4.avatar_asset.is_none());
    assert!(r4.draft_version.is_some());
    assert_eq!(r4.preview, SelectedChatPreview::Empty);

    // Every row's batched avatar_asset matches single-row avatar_target_presentation.
    let now = crate::base::codec::unix_now_seconds();
    for id in ["0000", "0001", "0002", "0003", "0004", "0005"] {
        let presented = row(id);
        let single = app
            .avatar_target_presentation(id, None, &presented.presentation.avatar, now)
            .unwrap();
        assert_eq!(presented.avatar_asset, single, "avatar mismatch for {id}");
    }
}

#[test]
fn page_query_work_stays_bounded_with_unrelated_reinitialized_groups_and_continuity_edges() {
    use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measure};
    let _serial = QUERY_MEASUREMENT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let mut page_steps = Vec::new();
    let mut single_row_steps = Vec::new();
    for count in [20usize, 2000] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "CREATE TEMP TABLE numbers(x INTEGER PRIMARY KEY);
                 WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < {count})
                 INSERT INTO numbers SELECT x FROM n;
                 INSERT INTO account_groups(group_id_hex, endpoint, updated_at, reinitialized)
                     SELECT printf('aa%030x', x), '', 0, 1 FROM numbers;
                 INSERT INTO account_groups(group_id_hex, endpoint, updated_at, reinitialized)
                     SELECT printf('bb%030x', x), '', 0, 0 FROM numbers;
                 INSERT INTO app_group_reinit_continuity(
                     predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at
                 )
                     SELECT printf('aa%030x', x), printf('bb%030x', x), 5, 32, x FROM numbers;
                 INSERT INTO chat_list_rows(
                     group_id_hex, updated_at, activity_sort_at,
                     last_message_id_hex, last_message_sender, last_message_preview,
                     last_message_kind, last_message_tags_json, last_message_timeline_at
                 )
                     SELECT printf('bb%030x', x), 0, x,
                            printf('m%031x', x), 'sender', 'hi', 9, '[]', x FROM numbers;
                 DROP TABLE numbers;"
            ))
            .unwrap();

            // 10 hot active chats at the top of the window (highest activity_sort_at),
            // including one stitched successor whose last_message lives on its predecessor hop.
            let top_base = 1_000_000_i64;
            for idx in 1..=9_i64 {
                let id = format!("cc{idx:030x}");
                let mid = format!("msg{idx:029x}");
                conn.execute(
                    "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES (?1, '', 0)",
                    [&id],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO chat_list_rows(
                         group_id_hex, updated_at, activity_sort_at,
                         last_message_id_hex, last_message_sender, last_message_preview,
                         last_message_kind, last_message_tags_json, last_message_timeline_at
                     ) VALUES (?1, 0, ?2, ?3, 'sender', 'hello', 9, '[]', ?2)",
                    params![&id, top_base + idx, &mid],
                )
                .unwrap();
            }

            let pred = format!("dd{:030x}", 1);
            let succ = format!("ee{:030x}", 1);
            let stitched_mid = format!("stitched{:024x}", 1);
            let sys_plaintext =
                serde_json::to_string(&cgka_traits::app_event::GroupSystemEvent::new(
                    cgka_traits::app_event::GROUP_SYSTEM_TYPE_MEMBER_ADDED,
                    "a added b",
                    None,
                ))
                .unwrap();
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at, reinitialized)
                 VALUES (?1, '', 0, 1)",
                [&pred],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, updated_at, reinitialized)
                 VALUES (?1, '', 0, 0)",
                [&succ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO app_group_reinit_continuity(
                     predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at
                 ) VALUES (?1, ?2, 3, 32, 99)",
                params![&pred, &succ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO app_events(
                     group_id_hex, message_id_hex, source_message_id_hex, direction, sender,
                     plaintext, kind, tags_json, recorded_at, received_at,
                     retention_seconds, retention_expires_at, origin_commit_id
                 ) VALUES (?1, ?2, NULL, 'system', 'system', ?3, 1210, '[]', ?4, ?4, 3600, ?5, 'commit1')",
                params![&pred, &stitched_mid, sys_plaintext, top_base + 20, top_base + 3620],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO chat_list_rows(
                     group_id_hex, updated_at, activity_sort_at,
                     last_message_id_hex, last_message_sender, last_message_preview,
                     last_message_kind, last_message_tags_json, last_message_timeline_at
                 ) VALUES (?1, 0, ?2, ?3, 'system', ?4, 1210, '[]', ?2)",
                params![&succ, top_base + 20, &stitched_mid, sys_plaintext],
            )
            .unwrap();

            // Un-stitched dismissed reinitialized group in Left (must decode as Reinitialized),
            // and a disbanded+reinitialized group in Left (Disbanded takes precedence).
            let lonely_reinit = format!("ff{:030x}", 1);
            let disbanded_reinit = format!("ff{:030x}", 2);
            for (id, act) in [
                (&lonely_reinit, top_base + 30),
                (&disbanded_reinit, top_base + 29),
            ] {
                conn.execute(
                    "INSERT INTO account_groups(group_id_hex, endpoint, updated_at, reinitialized, reinit_dismissed)
                     VALUES (?1, '', 0, 1, 1)",
                    [id],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO chat_list_rows(group_id_hex, updated_at, activity_sort_at)
                     VALUES (?1, 0, ?2)",
                    params![id, act],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO cgka_disband_tombstones(group_id, record) VALUES (?1, x'00')",
                [hex::decode(&disbanded_reinit).unwrap()],
            )
            .unwrap();
        }

        let (chats_page, steps) = measure(&store, || {
            read(
                &app,
                query(
                    ChatListView::Chats,
                    10,
                    ChatListPageDirection::Forward,
                    None,
                ),
            )
            .unwrap()
        });
        assert_eq!(chats_page.rows.len(), 10);
        let stitched_row = &chats_page.rows[0];
        assert_eq!(stitched_row.group_id_hex, format!("ee{:030x}", 1));
        assert_eq!(
            stitched_row.lifecycle_state,
            cgka_traits::GroupLifecycleState::Stable
        );
        let preview = stitched_row.last_message.as_ref().expect("preview");
        assert_eq!(preview.retention_seconds, Some(3600));
        assert_eq!(preview.retention_expires_at, Some(1_003_620));
        assert_eq!(
            preview
                .group_system
                .as_ref()
                .map(|system| system.provenance),
            Some(crate::GroupSystemEventProvenance::AuthenticatedGroupState),
            "stitched predecessor authenticated group_system must hydrate"
        );
        page_steps.push(steps);

        // Verify the bounded continuity lookup uses the unique successor index, never a table scan.
        let plan = query_plan(
            &store.lock().unwrap(),
            &format!(
                "EXPLAIN QUERY PLAN {}",
                crate::app::chat_list::STITCHED_SUCCESSOR_HEADS_BATCH_SQL
            ),
            [r#"["01"]"#],
        );
        assert!(
            plan.contains("USING COVERING INDEX")
                && !plan.contains("SCAN app_group_reinit_continuity"),
            "expected covering index seek on app_group_reinit_continuity(successor_group_id_hex), got: {plan}"
        );

        let left_page = read(
            &app,
            query(ChatListView::Left, 2, ChatListPageDirection::Forward, None),
        )
        .unwrap();
        assert_eq!(left_page.rows[0].group_id_hex, format!("ff{:030x}", 1));
        assert_eq!(
            left_page.rows[0].lifecycle_state,
            cgka_traits::GroupLifecycleState::Reinitialized
        );
        assert_eq!(left_page.rows[1].group_id_hex, format!("ff{:030x}", 2));
        assert_eq!(
            left_page.rows[1].lifecycle_state,
            cgka_traits::GroupLifecycleState::Disbanded
        );

        let succ = format!("ee{:030x}", 1);
        let (single_row, single_steps) = measure(&store, || {
            let conn = store.lock().unwrap();
            crate::app::chat_list::chat_list_row_tx(&conn, &succ)
                .unwrap()
                .unwrap()
        });
        assert_eq!(
            single_row.last_message.as_ref().unwrap().retention_seconds,
            Some(3600)
        );
        assert!(
            single_row
                .last_message
                .as_ref()
                .unwrap()
                .group_system
                .is_some()
        );
        single_row_steps.push(single_steps);

        if count == 20 {
            let conn = store.lock().unwrap();
            let all_rows = crate::app::chat_list::chat_list_rows_tx(
                &conn,
                crate::ChatListQuery {
                    include_archived: true,
                },
            )
            .unwrap();
            let pred = format!("dd{:030x}", 1);
            assert!(
                all_rows.iter().all(|row| row.group_id_hex != pred),
                "full chat list must still omit superseded predecessors"
            );
            let full_reinit = all_rows
                .iter()
                .find(|row| row.group_id_hex == format!("ff{:030x}", 1))
                .expect("unstitched reinitialized row");
            assert_eq!(
                full_reinit.lifecycle_state,
                cgka_traits::GroupLifecycleState::Reinitialized
            );
            let full_disbanded = all_rows
                .iter()
                .find(|row| row.group_id_hex == format!("ff{:030x}", 2))
                .expect("disbanded reinitialized row");
            assert_eq!(
                full_disbanded.lifecycle_state,
                cgka_traits::GroupLifecycleState::Disbanded
            );
            let full_stitched = all_rows
                .iter()
                .find(|row| row.group_id_hex == succ)
                .expect("stitched successor row");
            assert_eq!(
                full_stitched
                    .last_message
                    .as_ref()
                    .unwrap()
                    .retention_seconds,
                Some(3600)
            );
        }
    }

    assert!(
        page_steps[1].abs_diff(page_steps[0]) < 400,
        "10-row page work must not scale with unrelated reinitialized groups/continuity edges: 20 -> {}, 2000 -> {}",
        page_steps[0],
        page_steps[1]
    );
    assert!(
        single_row_steps[1].abs_diff(single_row_steps[0]) < 200,
        "single-row lookup work must not scale with unrelated reinitialized groups/continuity edges: 20 -> {}, 2000 -> {}",
        single_row_steps[0],
        single_row_steps[1]
    );
}

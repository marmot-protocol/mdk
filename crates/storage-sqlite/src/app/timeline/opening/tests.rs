use super::*;
use crate::SqliteAccountStorage;
const GROUP: &str = "00112233445566778899aabbccddeeff";
const LOCAL: &str = "aa";
fn no_mentions(_: &str, _: &[Vec<String>]) -> bool {
    false
}
fn seed(store: &SqliteAccountStorage) {
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES (?1, '', 0)",
            [GROUP],
        )
        .unwrap();
    store.lock().unwrap().execute("INSERT INTO conversation_read_state(group_id_hex, initialized_at, updated_at) VALUES (?1, 0, 0)", [GROUP]).unwrap();
    refresh(&store.app_storage());
}
fn refresh(store: &SqliteAppStorage) {
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
}
fn event(id: &str, epoch: u64, at: u64) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: GROUP.into(),
        message_id_hex: id.into(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: Some(epoch),
        direction: "received".into(),
        sender: "bb".into(),
        plaintext: id.into(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: vec![],
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}
fn add(store: &SqliteAppStorage, id: &str, epoch: u64, at: u64) {
    store.record_app_event(&event(id, epoch, at)).unwrap();
    refresh(store);
}
fn ids(snapshot: &ConversationOpenSnapshot) -> Vec<&str> {
    snapshot
        .page
        .messages
        .iter()
        .map(|m| m.message_id_hex.as_str())
        .collect()
}
fn seeded() -> (SqliteAccountStorage, SqliteAppStorage) {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store);
    (store, app)
}

fn window(target: ConversationOpenTarget, limit: usize, before: usize) -> ConversationWindowQuery {
    ConversationWindowQuery {
        opening: ConversationOpenQuery { target, limit },
        before_anchor: Some(before),
    }
}

#[test]
fn opening_uses_first_unread_in_canonical_order_without_changing_read_state() {
    let (_, app) = seeded();
    add(&app, "old", 1, 900);
    add(&app, "unread", 2, 100);
    add(&app, "new", 3, 50);
    app.mark_timeline_message_read(LOCAL, GROUP, "old", &no_mentions)
        .unwrap();
    let before = app.chat_list_row(GROUP).unwrap().unwrap();
    let opened = open(&app, ConversationOpenTarget::Automatic, 3);
    assert_eq!(ids(&opened), ["old", "unread", "new"]);
    assert_eq!(
        opened.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { index: 1 }
    );
    assert_eq!(opened.read_state.unread_count, 2);
    assert_eq!(app.chat_list_row(GROUP).unwrap().unwrap(), before);
    assert!(!opened.page.has_more_before && !opened.page.has_more_after);
}

#[test]
fn coherent_read_state_does_not_depend_on_wall_clock_order() {
    let (store, app) = seeded();
    add(&app, "read", 1, 1);
    add(&app, "unread", 2, 2);
    app.mark_timeline_message_read(LOCAL, GROUP, "read", &no_mentions)
        .unwrap();
    // A backwards wall-clock adjustment between source/projection timestamps
    // must not invalidate structurally identical durable read markers.
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE chat_list_rows SET updated_at = 0 WHERE group_id_hex = ?1",
            [GROUP],
        )
        .unwrap();
    let snapshot = open(&app, ConversationOpenTarget::Automatic, 50);
    assert_eq!(snapshot.read_state.unread_count, 1);
    assert_eq!(
        snapshot.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { index: 1 }
    );
    // A real source/projection marker mismatch must still fail closed.
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE conversation_read_state SET manually_marked_unread = 1 WHERE group_id_hex = ?1",
            [GROUP],
        )
        .unwrap();
    assert!(matches!(
        app.conversation_open(GROUP, ConversationOpenQuery::default()),
        Err(ConversationOpenError::ReadStateNotReady)
    ));
}

fn open(
    store: &SqliteAppStorage,
    target: ConversationOpenTarget,
    limit: usize,
) -> ConversationOpenSnapshot {
    store
        .conversation_open(GROUP, ConversationOpenQuery { target, limit })
        .unwrap()
}
fn remove(store: &SqliteAccountStorage, id: &str) {
    store
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![GROUP, id],
        )
        .unwrap();
    refresh(&store.app_storage());
}
#[test]
fn page_budgets_fill_at_both_edges_and_report_exact_boundaries() {
    let (_, app) = seeded();
    for n in 0..9 {
        add(&app, &format!("m{n}"), 1, 100);
    }
    for limit in [1, 2, 3, 4, 8, 9, 50, 200] {
        for n in 0..9 {
            let snapshot = open(
                &app,
                ConversationOpenTarget::Message(format!("m{n}")),
                limit,
            );
            assert_eq!(snapshot.page.messages.len(), limit.min(9));
            let ConversationOpenAnchorOutcome::Message { index } = snapshot.anchor else {
                panic!("message anchor required")
            };
            let page = ids(&snapshot);
            assert_eq!(page[index], format!("m{n}"));
            let number = |id: &str| id.strip_prefix('m').unwrap().parse::<usize>().unwrap();
            let first = number(page[0]);
            let last = number(page.last().unwrap());
            assert_eq!(last - first + 1, snapshot.page.messages.len());
            assert_eq!(snapshot.page.has_more_before, first > 0);
            assert_eq!(snapshot.page.has_more_after, last < 8);
            assert_eq!(snapshot.anchors.len(), snapshot.page.messages.len());
            for (anchor, message) in snapshot.anchors.iter().zip(&snapshot.page.messages) {
                assert_eq!(anchor.message_id_hex(), message.message_id_hex);
            }
        }
    }
}
#[test]
fn manual_unread_does_not_invent_a_message_anchor_or_change_retained_history_eligibility() {
    let (store, app) = seeded();
    add(&app, "a", 1, 1);
    add(&app, "b", 2, 2);
    app.mark_timeline_message_read(LOCAL, GROUP, "b", &no_mentions)
        .unwrap();
    app.set_chat_manually_unread(LOCAL, GROUP, true, &no_mentions)
        .unwrap();
    let snapshot = open(&app, ConversationOpenTarget::Automatic, 1);
    assert_eq!(ids(&snapshot), ["b"]);
    assert_eq!(
        snapshot.anchor,
        ConversationOpenAnchorOutcome::Latest { index: 0 }
    );
    assert!(snapshot.read_state.manually_marked_unread);
    assert_eq!(snapshot.read_state.unread_count, 0);
    add(&app, "c", 3, 3);
    for membership in ["member", "left", "removed"] {
        store.lock().unwrap().execute("UPDATE account_groups SET archived = 1, self_membership = ?1 WHERE group_id_hex = ?2", params![membership, GROUP]).unwrap();
        refresh(&app);
        let snapshot = open(&app, ConversationOpenTarget::Automatic, 1);
        assert_eq!(ids(&snapshot), ["c"]);
        assert_eq!(
            snapshot.anchor,
            ConversationOpenAnchorOutcome::FirstUnread { index: 0 }
        );
        assert_eq!(snapshot.read_state.unread_count, 1);
    }
}
#[test]
fn pending_invite_opens_at_latest_without_erasing_raw_unread() {
    let (store, app) = seeded();
    add(&app, "a", 1, 1);
    add(&app, "b", 2, 2);
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE account_groups SET pending_confirmation = 1 WHERE group_id_hex = ?1",
            [GROUP],
        )
        .unwrap();
    refresh(&app);
    let pending = open(&app, ConversationOpenTarget::Automatic, 1);
    assert!(pending.pending_confirmation);
    assert_eq!(ids(&pending), ["b"]);
    assert_eq!(pending.read_state.unread_count, 2);
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE account_groups SET pending_confirmation = 0 WHERE group_id_hex = ?1",
            [GROUP],
        )
        .unwrap();
    refresh(&app);
    let accepted = open(&app, ConversationOpenTarget::Automatic, 1);
    assert!(!accepted.pending_confirmation);
    assert_eq!(ids(&accepted), ["a"]);
    assert_eq!(
        accepted.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { index: 0 }
    );
    assert!(pending.read_state == accepted.read_state);
}
#[test]
fn missing_anchor_recovers_next_then_previous_then_empty_and_explicit_missing_is_an_error() {
    let (store, app) = seeded();
    for (id, epoch) in [("a", 1), ("b", 2), ("c", 3)] {
        add(&app, id, epoch, 100 - epoch);
    }
    let original = open(&app, ConversationOpenTarget::Message("b".into()), 1)
        .anchors
        .remove(0);
    remove(&store, "b");
    assert!(matches!(
        app.conversation_open(
            GROUP,
            ConversationOpenQuery {
                target: ConversationOpenTarget::Message("b".into()),
                limit: 1
            }
        ),
        Err(ConversationOpenError::MessageNotFound)
    ));
    let next = open(&app, ConversationOpenTarget::Anchor(original.clone()), 1);
    assert_eq!(ids(&next), ["c"]);
    assert_eq!(
        next.anchor,
        ConversationOpenAnchorOutcome::RecoveredNext { index: 0 }
    );
    remove(&store, "c");
    let previous = open(&app, ConversationOpenTarget::Anchor(original.clone()), 1);
    assert_eq!(ids(&previous), ["a"]);
    assert_eq!(
        previous.anchor,
        ConversationOpenAnchorOutcome::RecoveredPrevious { index: 0 }
    );
    remove(&store, "a");
    let empty = open(&app, ConversationOpenTarget::Anchor(original), 1);
    assert_eq!(empty.anchor, ConversationOpenAnchorOutcome::Empty);
    assert!(empty.page.messages.is_empty() && empty.anchors.is_empty());
    assert!(!empty.page.has_more_before && !empty.page.has_more_after);
}
#[test]
fn retained_identity_follows_canonical_reordering_and_keeps_tombstones() {
    let (store, app) = seeded();
    add(&app, "a", 1, 900);
    let mut pending = event("pending", 2, 100);
    pending.source_epoch = None;
    pending.source_message_id_hex = None;
    pending.direction = "sent".into();
    pending.sender = LOCAL.into();
    app.record_app_event(&pending).unwrap();
    refresh(&app);
    let anchor = open(&app, ConversationOpenTarget::Latest, 1)
        .anchors
        .remove(0);
    add(&app, "b", 3, 10);
    store.lock().unwrap().execute("UPDATE message_timeline SET source_epoch = 2, source_message_id_hex = 'confirmed' WHERE group_id_hex = ?1 AND message_id_hex = 'pending'", [GROUP]).unwrap();
    refresh(&app);
    let retained = open(&app, ConversationOpenTarget::Anchor(anchor.clone()), 3);
    assert_eq!(ids(&retained), ["a", "pending", "b"]);
    assert_eq!(
        retained.anchor,
        ConversationOpenAnchorOutcome::Retained { index: 1 }
    );
    store.lock().unwrap().execute("UPDATE message_timeline SET deleted = 1, plaintext = '', invalidation_status = 'test' WHERE group_id_hex = ?1 AND message_id_hex = 'pending'", [GROUP]).unwrap();
    refresh(&app);
    let retained = open(&app, ConversationOpenTarget::Anchor(anchor), 1);
    assert!(retained.page.messages[0].deleted);
    assert!(retained.page.messages[0].plaintext.is_empty());
    assert_eq!(
        retained.anchor,
        ConversationOpenAnchorOutcome::Retained { index: 0 }
    );
}
#[test]
fn dirty_unread_refuses_read_only_until_source_owner_refreshes() {
    let (store, app) = seeded();
    app.record_app_event(&event("a", 1, 1)).unwrap();
    let changes = store.lock().unwrap().total_changes();
    assert!(matches!(
        app.conversation_open(GROUP, Default::default()),
        Err(ConversationOpenError::ReadStateNotReady)
    ));
    assert_eq!(store.lock().unwrap().total_changes(), changes);
    refresh(&app);
    let opened = open(&app, ConversationOpenTarget::Automatic, 1);
    assert_eq!(ids(&opened), ["a"]);
    app.invalidate_app_event_by_message_id(GROUP, "a", "test")
        .unwrap();
    assert!(matches!(
        app.conversation_open(GROUP, Default::default()),
        Err(ConversationOpenError::ReadStateNotReady)
    ));
    refresh(&app);
    let opened = open(&app, ConversationOpenTarget::Automatic, 1);
    assert_eq!(opened.read_state.unread_count, 0);
    assert_eq!(
        opened.anchor,
        ConversationOpenAnchorOutcome::Latest { index: 0 }
    );
    assert!(opened.page.messages[0].invalidation_status.is_some());
    store
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1",
            [GROUP],
        )
        .unwrap();
    assert!(matches!(
        app.conversation_open(GROUP, Default::default()),
        Err(ConversationOpenError::ReadStateNotReady)
    ));
}
#[test]
fn query_only_and_nested_transaction_preserve_ownership_and_rollback() {
    use cgka_traits::StorageProvider;
    let (store, _) = seeded();
    add(&store.app_storage(), "a", 1, 1);
    store
        .lock()
        .unwrap()
        .pragma_update(None, "query_only", true)
        .unwrap();
    assert_eq!(
        ids(&open(
            &store.app_storage(),
            ConversationOpenTarget::Automatic,
            1
        )),
        ["a"]
    );
    store
        .lock()
        .unwrap()
        .pragma_update(None, "query_only", false)
        .unwrap();
    let result: StorageResult<()> = store.with_transaction(|store| {
        store
            .app_storage()
            .mark_timeline_message_read(LOCAL, GROUP, "a", &no_mentions)?;
        assert_eq!(
            open(&store.app_storage(), ConversationOpenTarget::Automatic, 1)
                .read_state
                .unread_count,
            0
        );
        assert!(!store.lock()?.is_autocommit());
        Err(StorageError::Backend("intentional rollback".into()))
    });
    assert!(
        matches!(result, Err(StorageError::Backend(reason)) if reason == "intentional rollback")
    );
    assert_eq!(
        open(&store.app_storage(), ConversationOpenTarget::Automatic, 1)
            .read_state
            .unread_count,
        1
    );
    assert!(store.lock().unwrap().is_autocommit());
}
#[test]
fn anchors_are_scoped_and_limits_and_storage_errors_are_explicit() {
    let (store, app) = seeded();
    add(&app, "a", 1, 1);
    for limit in [0, 201, usize::MAX] {
        assert!(matches!(
            app.conversation_open(
                GROUP,
                ConversationOpenQuery {
                    limit,
                    ..Default::default()
                }
            ),
            Err(ConversationOpenError::InvalidLimit)
        ));
    }
    assert!(matches!(
        app.conversation_open("missing", Default::default()),
        Err(ConversationOpenError::Storage(StorageError::NotFound))
    ));
    let other = SqliteAccountStorage::in_memory().unwrap();
    seed(&other);
    add(&other.app_storage(), "a", 1, 1);
    let anchor = open(&app, ConversationOpenTarget::Latest, 1)
        .anchors
        .remove(0);
    assert!(matches!(
        other.app_storage().conversation_open(
            GROUP,
            ConversationOpenQuery {
                target: ConversationOpenTarget::Anchor(anchor.clone()),
                limit: 1
            }
        ),
        Err(ConversationOpenError::AnchorScopeMismatch)
    ));
    store.lock().unwrap().execute("INSERT INTO account_groups(group_id_hex, endpoint, updated_at) VALUES ('other', '', 0)", []).unwrap();
    assert!(matches!(
        app.conversation_open(
            "other",
            ConversationOpenQuery {
                target: ConversationOpenTarget::Anchor(anchor),
                limit: 1
            }
        ),
        Err(ConversationOpenError::AnchorScopeMismatch)
    ));
    store.close().unwrap();
    assert!(matches!(
        app.conversation_open(GROUP, Default::default()),
        Err(ConversationOpenError::Storage(StorageError::Closed(_)))
    ));
}
#[test]
fn opening_and_retained_tokens_survive_encrypted_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = crate::SqlCipherKey::raw([0x08; 32]);
    let store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    seed(&store);
    add(&store.app_storage(), "a", 1, 1);
    let before = open(&store.app_storage(), ConversationOpenTarget::Automatic, 1);
    let anchor = before.anchors[0].clone();
    store.close().unwrap();
    drop(store);
    let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let after = open(
        &reopened.app_storage(),
        ConversationOpenTarget::Anchor(anchor),
        1,
    );
    assert_eq!(after.page, before.page);
    assert!(after.read_state == before.read_state);
    assert_eq!(
        after.anchor,
        ConversationOpenAnchorOutcome::Retained { index: 0 }
    );
}

thread_local! {
    static AFTER_SOURCE_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

fn read_with_concurrent_writer<T>(
    reader: &SqliteAccountStorage,
    writer: SqliteAccountStorage,
    write: impl FnOnce(SqliteAccountStorage) + 'static,
    read: impl FnOnce() -> T,
) -> T {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    AFTER_SOURCE_READ.with(|hook| *hook.borrow_mut() = Some(Box::new(move || write(writer))));
    reader
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(|event| {
                if let TraceEvent::Profile(statement, _) = event
                    && statement
                        .sql()
                        .starts_with("SELECT pending_confirmation FROM account_groups")
                    && let Some(hook) = AFTER_SOURCE_READ.with(|slot| slot.borrow_mut().take())
                {
                    hook();
                }
            }),
        )
        .unwrap();
    let value = read();
    reader
        .trace_queries_for_test(TraceEventCodes::empty(), None)
        .unwrap();
    // Fail if the statement hook stops matching: an unexecuted writer must
    // never turn these race tests into ordinary single-connection reads.
    assert!(AFTER_SOURCE_READ.with(|hook| hook.borrow().is_none()));
    value
}

#[test]
fn opening_read_state_and_history_share_one_wal_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = crate::SqlCipherKey::raw([0x09; 32]);
    let reader = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let reader_app = reader.app_storage();
    seed(&reader);
    add(&reader_app, "a", 1, 1);
    let writer = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let during = read_with_concurrent_writer(
        &reader,
        writer,
        |writer| {
            add(&writer.app_storage(), "b", 2, 2);
            writer
                .app_storage()
                .mark_timeline_message_read(LOCAL, GROUP, "b", &no_mentions)
                .unwrap();
        },
        || open(&reader_app, ConversationOpenTarget::Automatic, 50),
    );
    assert_eq!(ids(&during), ["a"]);
    assert_eq!(during.read_state.unread_count, 1);
    assert!(during.read_state.last_read_message_id_hex.is_none());
    let after = open(&reader_app, ConversationOpenTarget::Automatic, 50);
    assert_eq!(ids(&after), ["a", "b"]);
    assert_eq!(after.read_state.unread_count, 0);
    assert_eq!(
        after.read_state.last_read_message_id_hex.as_deref(),
        Some("b")
    );
}

#[test]
fn opening_query_work_is_bounded_for_deep_anchors_and_unrelated_groups() {
    use crate::base::query_work_test_support::measure;
    for count in [200, 20_000] {
        let (store, app) = seeded();
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!("CREATE TEMP TABLE numbers(x INTEGER PRIMARY KEY);
                INSERT INTO numbers WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x < {count}) SELECT x FROM n;
                INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex, source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at, received_at, reactions_json)
                    SELECT '{GROUP}', printf('m%06d',x), printf('source%06d',x), x, 'received', 'bb', 'message', 9, '[]', 1, 1, '{{\"by_emoji\":{{}},\"user_reactions\":[]}}' FROM numbers;
                INSERT INTO account_groups(group_id_hex, endpoint, updated_at) SELECT printf('other-%06d',x), '', 0 FROM numbers;
                INSERT INTO app_events(group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
                    SELECT 'unrelated', printf('event-%06d',x), 'received', 'bb', 'message', 9, '[]', 1, 1 FROM numbers;
                DROP TABLE numbers;")).unwrap();
        }
        refresh(&app);
        let middle = format!("m{:06}", count / 2);
        app.mark_timeline_message_read(LOCAL, GROUP, &middle, &no_mentions)
            .unwrap();
        let saved = open(&app, ConversationOpenTarget::Message(middle.clone()), 1)
            .anchors
            .remove(0);
        for target in [
            ConversationOpenTarget::Automatic,
            ConversationOpenTarget::Latest,
            ConversationOpenTarget::Message(middle.clone()),
            ConversationOpenTarget::Anchor(saved.clone()),
        ] {
            let (result, steps) = measure(&store, || {
                app.conversation_open(GROUP, ConversationOpenQuery { target, limit: 50 })
                    .unwrap()
            });
            assert_eq!(result.page.messages.len(), 50);
            eprintln!("history={count}, opening_vm_steps={steps}");
            assert!(
                steps < 12_000,
                "{count} rows: {steps} VM steps for a 50-row window"
            );
        }
        let (captured, steps) = measure(&store, || {
            app.conversation_account_snapshot(
                GROUP,
                window(ConversationOpenTarget::Anchor(saved.clone()), 50, 10),
            )
            .unwrap()
        });
        assert_eq!(captured.page.page().messages.len(), 50);
        eprintln!("history={count}, account_capture_vm_steps={steps}");
        assert!(
            steps < 14_000,
            "{count} rows: capture used {steps} VM steps"
        );
        remove(&store, &middle);
        let (recovered, steps) = measure(&store, || {
            open(&app, ConversationOpenTarget::Anchor(saved), 50)
        });
        assert!(matches!(
            recovered.anchor,
            ConversationOpenAnchorOutcome::RecoveredNext { .. }
        ));
        assert!(
            steps < 12_000,
            "{count} rows: recovery used {steps} VM steps"
        );
    }
}

#[test]
fn live_window_placement_pages_both_ways_without_moving_the_retained_anchor() {
    let (_, app) = seeded();
    for i in 0..12 {
        add(&app, &format!("m{i:02}"), i, i);
    }
    let opened = open(&app, ConversationOpenTarget::Message("m05".into()), 3);
    let anchor = opened.anchors[1].clone();
    for (limit, before, first, last) in [
        (5, 3, "m02", "m06"),
        (7, 3, "m02", "m08"),
        (7, 5, "m00", "m06"),
    ] {
        let read = app
            .conversation_window(
                GROUP,
                window(
                    ConversationOpenTarget::Anchor(anchor.clone()),
                    limit,
                    before,
                ),
            )
            .unwrap();
        assert_eq!(read.page.messages.len(), limit);
        assert_eq!(ids(&read).first().copied(), Some(first));
        assert_eq!(ids(&read).last().copied(), Some(last));
        assert_eq!(
            read.anchor,
            ConversationOpenAnchorOutcome::Retained { index: before }
        );
        assert_eq!(read.anchors[before].message_id_hex(), "m05");
    }
    // Window navigation does not acknowledge any messages.
    assert_eq!(
        app.conversation_open(GROUP, ConversationOpenQuery::default())
            .unwrap()
            .read_state
            .unread_count,
        opened.read_state.unread_count
    );
}

#[test]
fn live_window_placement_fills_edges_and_recovers_deleted_anchor() {
    let (store, app) = seeded();
    for i in 0..8 {
        add(&app, &format!("m{i}"), i, i);
    }
    let opened = open(&app, ConversationOpenTarget::Message("m1".into()), 3);
    let anchor = opened.anchors[1].clone();
    let query = window(ConversationOpenTarget::Anchor(anchor), 5, 4);
    let read = app.conversation_window(GROUP, query.clone()).unwrap();
    assert_eq!(ids(&read), ["m0", "m1", "m2", "m3", "m4"]);
    assert_eq!(
        read.anchor,
        ConversationOpenAnchorOutcome::Retained { index: 1 }
    );
    remove(&store, "m1");
    let read = app.conversation_window(GROUP, query).unwrap();
    assert_eq!(ids(&read), ["m0", "m2", "m3", "m4", "m5"]);
    assert_eq!(
        read.anchor,
        ConversationOpenAnchorOutcome::RecoveredNext { index: 1 }
    );
    let error = app.conversation_window(
        GROUP,
        ConversationWindowQuery {
            opening: ConversationOpenQuery {
                limit: 5,
                ..Default::default()
            },
            before_anchor: Some(5),
        },
    );
    assert!(matches!(
        error,
        Err(ConversationOpenError::InvalidAnchorPosition)
    ));
}

#[test]
fn account_capture_keeps_prepared_rows_controls_and_draft_descriptors_together() {
    let (store, app) = seeded();
    let message_id = "ab".repeat(32);
    add(&app, &message_id, 1, 1);
    app.save_message_draft(GROUP, "unsent", Some(message_id.as_str()), &[])
        .unwrap();
    store.lock().unwrap().execute(
        "UPDATE account_groups SET archived = 1, profile_name = 'Selected title', admin_keys_hex = 'aa' WHERE group_id_hex = ?1",
        [GROUP],
    ).unwrap();
    let before = app
        .conversation_open(GROUP, Default::default())
        .unwrap()
        .read_state;
    let captured = app
        .conversation_account_snapshot(GROUP, Default::default())
        .unwrap();
    assert_eq!(captured.page.page().messages.len(), 1);
    assert_eq!(captured.page.page().messages[0].message_id_hex, message_id);
    assert_eq!(captured.presentation_input.group_name, "Selected title");
    assert_eq!(
        captured.page.store_epoch(),
        captured.presentation_input.source_version.store_epoch
    );
    assert!(captured.archived);
    assert!(!captured.leave_request_pending);
    assert_eq!(captured.admin_keys_hex, "aa");
    assert_eq!(captured.draft.draft.as_ref().unwrap().content, "unsent");
    assert_eq!(
        captured
            .draft
            .draft
            .as_ref()
            .unwrap()
            .reply_to_message_id_hex
            .as_deref(),
        Some(message_id.as_str())
    );
    assert!(captured.read_state == before);
    assert!(
        app.conversation_open(GROUP, Default::default())
            .unwrap()
            .read_state
            == before
    );
}

#[test]
fn account_capture_joins_a_caller_transaction_without_committing_it() {
    use cgka_traits::StorageProvider;
    let (store, _) = seeded();
    let original = store.app_storage().selected_message_draft(GROUP).unwrap();
    let result: Result<(), StorageError> = store.with_transaction(|store| {
        store
            .app_storage()
            .save_message_draft(GROUP, "rolled back", None, &[])?;
        let captured = store
            .app_storage()
            .conversation_account_snapshot(GROUP, Default::default())
            .unwrap();
        assert_eq!(captured.draft.draft.unwrap().content, "rolled back");
        assert!(!store.lock()?.is_autocommit());
        Err(StorageError::NotFound)
    });
    assert!(matches!(result, Err(StorageError::NotFound)));
    let after = store.app_storage().selected_message_draft(GROUP).unwrap();
    assert!(after.draft.is_none());
    assert!(after.revision == original.revision);
    assert!(store.lock().unwrap().is_autocommit());
}

#[test]
fn account_capture_rejects_unprepared_state_without_writing() {
    let (store, _) = seeded();
    store
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1",
            [GROUP],
        )
        .unwrap();
    let before = store.lock().unwrap().total_changes();
    assert!(matches!(
        store
            .app_storage()
            .conversation_account_snapshot(GROUP, Default::default()),
        Err(ConversationOpenError::ReadStateNotReady)
    ));
    let conn = store.lock().unwrap();
    assert!(conn.is_autocommit());
    assert_eq!(conn.total_changes(), before);
}

#[test]
fn account_capture_keeps_all_fields_on_one_snapshot_while_another_connection_commits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite");
    let key = crate::SqlCipherKey::raw([0x0a; 32]);
    let reader = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let reader_app = reader.app_storage();
    seed(&reader);
    add(&reader_app, "a", 1, 1);
    reader_app
        .save_message_draft(GROUP, "before", None, &[])
        .unwrap();
    let original_draft = reader_app.selected_message_draft(GROUP).unwrap();
    let original_input = reader_app.chat_presentation_input(GROUP).unwrap().unwrap();
    let writer = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let during = read_with_concurrent_writer(
        &reader,
        writer,
        |writer| {
            add(&writer.app_storage(), "b", 2, 2);
            writer
                .app_storage()
                .mark_timeline_message_read(LOCAL, GROUP, "b", &no_mentions)
                .unwrap();
            writer
                .app_storage()
                .save_message_draft(GROUP, "after", None, &[])
                .unwrap();
            writer.lock().unwrap().execute(
                "UPDATE account_groups SET archived = 1, profile_name = 'new name', admin_keys_hex = 'new admins', pending_confirmation = 1 WHERE group_id_hex = ?1",
                [GROUP],
            ).unwrap();
        },
        || {
            reader_app
                .conversation_account_snapshot(GROUP, Default::default())
                .unwrap()
        },
    );
    assert_eq!(during.page.page().messages.len(), 1);
    assert_eq!(during.read_state.unread_count, 1);
    assert!(during.read_state.last_read_message_id_hex.is_none());
    assert!(!during.archived && !during.pending_confirmation);
    assert!(during.admin_keys_hex.is_empty());
    assert_eq!(
        during.presentation_input.group_name,
        original_input.group_name
    );
    assert!(during.presentation_input.source_version == original_input.source_version);
    assert_eq!(during.draft.draft.unwrap().content, "before");
    assert!(during.draft.revision == original_draft.revision);

    let after = reader_app
        .conversation_account_snapshot(GROUP, Default::default())
        .unwrap();
    assert_eq!(after.page.page().messages.len(), 2);
    assert_eq!(after.read_state.unread_count, 0);
    assert_eq!(
        after.read_state.last_read_message_id_hex.as_deref(),
        Some("b")
    );
    assert!(after.archived && after.pending_confirmation);
    assert_eq!(after.admin_keys_hex, "new admins");
    assert_eq!(after.presentation_input.group_name, "new name");
    assert_eq!(after.draft.draft.unwrap().content, "after");
    assert!(after.draft.revision != original_draft.revision);
}

#[test]
fn account_capture_and_selected_input_work_on_a_query_only_connection() {
    let (store, app) = seeded();
    add(&app, "a", 1, 1);
    store
        .lock()
        .unwrap()
        .execute_batch("PRAGMA query_only = ON")
        .unwrap();
    let changes = store.lock().unwrap().total_changes();
    let snapshot = app
        .conversation_account_snapshot(GROUP, Default::default())
        .unwrap();
    assert_eq!(snapshot.page.page().messages.len(), 1);
    assert!(app.chat_presentation_input(GROUP).unwrap().is_some());
    assert_eq!(store.lock().unwrap().total_changes(), changes);
    assert!(store.lock().unwrap().is_autocommit());
    store.close().unwrap();
    assert!(matches!(
        app.conversation_account_snapshot(GROUP, Default::default()),
        Err(ConversationOpenError::Storage(StorageError::Closed(_)))
    ));
}

#[test]
fn account_capture_tracks_only_its_groups_durable_leave_request() {
    use crate::base::test_support::sample_group;
    use cgka_traits::{
        GroupId,
        storage::{LeaveRequest, LeaveRequestStorage},
    };
    let (store, app) = seeded();
    let group = GroupId::new(hex::decode(GROUP).unwrap());
    let other = GroupId::new(vec![0x99; 16]);
    for id in [&group, &other] {
        store.put_group(&sample_group(id.clone(), 1, 2)).unwrap();
    }
    let request = |id| LeaveRequest {
        group_id: id,
        requested_at_ms: 123,
        last_proposed_epoch: None,
        last_proposal: None,
        blocked: None,
        retry: None,
    };
    store.put_leave_request(&request(other)).unwrap();
    assert!(
        !app.conversation_account_snapshot(GROUP, Default::default())
            .unwrap()
            .leave_request_pending
    );
    store.put_leave_request(&request(group.clone())).unwrap();
    assert!(
        app.conversation_account_snapshot(GROUP, Default::default())
            .unwrap()
            .leave_request_pending
    );
    store.clear_leave_request(&group).unwrap();
    assert!(
        !app.conversation_account_snapshot(GROUP, Default::default())
            .unwrap()
            .leave_request_pending
    );
}

#[test]
fn latest_targets_keep_the_tail_regardless_of_requested_anchor_placement() {
    let (_, app) = seeded();
    for i in 1..=6 {
        add(&app, &format!("m{i}"), 1, i);
    }
    for target in [
        ConversationOpenTarget::Latest,
        ConversationOpenTarget::Automatic,
    ] {
        if matches!(target, ConversationOpenTarget::Automatic) {
            app.mark_timeline_message_read(LOCAL, GROUP, "m6", &no_mentions)
                .unwrap();
        }
        let snapshot = app
            .conversation_window(GROUP, window(target, 3, 0))
            .unwrap();
        assert_eq!(ids(&snapshot), ["m4", "m5", "m6"]);
        assert_eq!(
            snapshot.anchor,
            ConversationOpenAnchorOutcome::Latest { index: 2 }
        );
        assert!(snapshot.page.has_more_before);
        assert!(!snapshot.page.has_more_after);
    }
}

#[test]
fn user_blocks_recompute_counts_clear_preview_and_restore_retained_messages() {
    let (store, app) = seeded();
    add(&app, "old", 1, 1);
    app.mark_timeline_message_read(LOCAL, GROUP, "old", &no_mentions)
        .unwrap();
    add(&app, "new", 2, 2);
    let before = app.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(before.unread_count, 1);
    assert!(before.last_message.is_some());
    let policy = |id: &str, at, entries: Vec<(String, bool)>| {
        app.adopt_block_list(
            &crate::StoredBlockList {
                event_id: id.into(),
                event_created_at: at,
                ..Default::default()
            },
            &entries,
            100,
            LOCAL,
            &no_mentions,
        )
        .unwrap();
    };
    app.set_chat_manually_unread(LOCAL, GROUP, true, &no_mentions)
        .unwrap();
    policy("a", 1, vec![("bb".into(), true)]);
    let hidden = app.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(hidden.unread_count, 0);
    assert!(hidden.manually_marked_unread);
    assert_eq!(
        app.account_attention_total()
            .unwrap()
            .attention_only_conversations,
        1
    );
    assert!(hidden.last_message.is_none());
    let opened = open(&app, ConversationOpenTarget::Automatic, 2);
    assert!(opened.page.messages.is_empty());
    assert_eq!(opened.read_state.unread_count, 0);
    policy("b", 2, vec![]);
    assert_eq!(
        ids(&open(&app, ConversationOpenTarget::Automatic, 2)),
        ["old", "new"]
    );
    let restored = app.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(restored.unread_count, 1);
    assert!(restored.last_message.is_some());
    store.lock().unwrap().execute("UPDATE account_groups SET pending_confirmation=1,welcomer_account_id_hex='bb' WHERE group_id_hex=?1",[GROUP]).unwrap();
    policy("c", 3, vec![("bb".into(), true)]);
    assert!(app.chat_list_row(GROUP).unwrap().is_none());
    policy("d", 4, vec![]);
    assert!(app.chat_list_row(GROUP).unwrap().is_some());
}

fn stitched_storage(g1: &str, g2: &str, epoch: u64) -> SqliteAccountStorage {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = SqliteAccountStorage::in_memory().unwrap();
    for g in [g1, g2] {
        store
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', 100)",
                [g],
            )
            .unwrap();
    }
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(g2).unwrap()),
            old_group_epoch: EpochId(epoch),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(150),
        })
        .unwrap();
    store
        .stitch_all_pending_reinit_continuity(200, "", &|_, _| false)
        .unwrap();
    store
}

#[test]
fn reinit_stitched_conversation_window_anchors_and_read_state_across_hops() {
    let g1 = GROUP;
    let g2 = "112233445566778899aabbccddeeff00";
    let store = stitched_storage(g1, g2, 2);
    let app = store.app_storage();

    for (g, id, at) in [
        (g1, "m1", 10),
        (g1, "m2", 20),
        (g2, "m3", 30),
        (g2, "m4", 40),
    ] {
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g.to_owned(),
            ..event(id, 1, at)
        })
        .unwrap();
    }
    app.mark_timeline_message_read(LOCAL, g1, "m2", &no_mentions)
        .unwrap();
    app.refresh_chat_list_row(LOCAL, g2, &no_mentions).unwrap();

    let snapshot = app
        .conversation_window(g2, window(ConversationOpenTarget::Automatic, 2, 0))
        .unwrap();
    assert_eq!(ids(&snapshot), ["m3", "m4"]);
    assert_eq!(
        snapshot.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { index: 0 }
    );
    assert!(snapshot.page.has_more_before);
    assert!(!snapshot.page.has_more_after);
    assert_eq!(snapshot.read_state.unread_count, 2);

    // Querying via predecessor hex resolves transparently to head g2.
    let via_legacy = app
        .conversation_window(g1, window(ConversationOpenTarget::Automatic, 2, 0))
        .unwrap();
    assert_eq!(ids(&via_legacy), ["m3", "m4"]);
}

#[test]
fn reinit_anchor_recovers_after_retroactive_predecessor_prepend_across_epoch_reset() {
    let g1 = GROUP;
    let g2 = "fedcba9876543210fedcba9876543210";
    let store = stitched_storage(g1, g2, 5);
    let app = store.app_storage();

    // Seed m1 on G1 (epoch 5) and m2 on G2 (epoch 0 after reset).
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g1.to_owned(),
        ..event("m1", 5, 10)
    })
    .unwrap();
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g2.to_owned(),
        ..event("m2", 0, 20)
    })
    .unwrap();
    app.initialize_chat_read_state(LOCAL, g2, &no_mentions)
        .unwrap();
    app.refresh_chat_list_row(LOCAL, g2, &no_mentions).unwrap();

    // Open anchored on m2 in G2 with limit 1; before retroactive G1 prepend m1 is the only earlier row.
    let initial = app
        .conversation_window(
            g2,
            window(ConversationOpenTarget::Message("m2".to_owned()), 1, 0),
        )
        .unwrap();
    assert_eq!(ids(&initial), ["m2"]);
    assert!(initial.page.has_more_before);

    // Retroactively prepend m_late into G1 at higher epoch 6, chronologically before G2's epoch 0.
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g1.to_owned(),
        ..event("m_late", 6, 15)
    })
    .unwrap();
    app.refresh_chat_list_row(LOCAL, g2, &no_mentions).unwrap();

    // Re-open anchored at m2 with limit 2 and before_anchor 1 so the window spans [m_late, m2].
    let recovered = app
        .conversation_window(
            g2,
            window(ConversationOpenTarget::Message("m2".to_owned()), 2, 1),
        )
        .unwrap();
    assert_eq!(ids(&recovered), ["m_late", "m2"]);
    assert_eq!(recovered.page.messages[0].lineage_hop_index, 0);
    assert_eq!(recovered.page.messages[1].lineage_hop_index, 1);
    assert!(
        recovered.page.messages[0].canonical_order_key()
            < recovered.page.messages[1].canonical_order_key()
    );
    assert!(recovered.page.has_more_before);
    assert!(!recovered.page.has_more_after);
}

#[test]
fn reinit_three_hop_anchor_recovery_skips_empty_middle_hop_in_both_directions() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let g1 = GROUP;
    let g2 = "22222222222222222222222222222222";
    let g3 = "33333333333333333333333333333333";
    {
        let conn = store.lock().unwrap();
        for g in [g1, g2, g3] {
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', 100)",
                [g],
            )
            .unwrap();
        }
        conn.execute_batch(&format!(
            "INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES
                ('{g1}', '{g2}', 5, 32, 200),
                ('{g2}', '{g3}', 5, 32, 300);"
        ))
        .unwrap();
    }
    for (g, id, epoch, at) in [
        (g1, "m1", 1, 10),
        (g1, "m2-drop", 2, 20),
        (g3, "m3-drop", 1, 30),
    ] {
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g.to_owned(),
            ..event(id, epoch, at)
        })
        .unwrap();
    }
    app.initialize_chat_read_state(LOCAL, g3, &no_mentions)
        .unwrap();
    app.refresh_chat_list_row(LOCAL, g3, &no_mentions).unwrap();

    // Capture anchors for m2-drop (end of g1) and m3-drop (only row in g3).
    let snap = app
        .conversation_window(
            g3,
            ConversationWindowQuery {
                opening: ConversationOpenQuery {
                    target: ConversationOpenTarget::Latest,
                    limit: 10,
                },
                before_anchor: None,
            },
        )
        .unwrap();
    assert_eq!(ids(&snap), ["m1", "m2-drop", "m3-drop"]);
    let anchor_g1 = snap.anchors[1].clone();
    let anchor_g3 = snap.anchors[2].clone();

    // Delete m2-drop in g1 -> RecoveredNext must skip empty g2 and land on m3-drop in g3.
    store
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = 'm2-drop'",
            [g1],
        )
        .unwrap();
    app.refresh_chat_list_row(LOCAL, g3, &no_mentions).unwrap();
    let next_recovered = app
        .conversation_window(
            g3,
            ConversationWindowQuery {
                opening: ConversationOpenQuery {
                    target: ConversationOpenTarget::Anchor(anchor_g1),
                    limit: 10,
                },
                before_anchor: None,
            },
        )
        .unwrap();
    assert_eq!(ids(&next_recovered), ["m1", "m3-drop"]);
    assert_eq!(
        next_recovered.anchor,
        ConversationOpenAnchorOutcome::RecoveredNext { index: 1 }
    );

    // Delete m3-drop in g3 -> g3 and g2 are empty; RecoveredPrevious must skip empty g2 and land on m1 in g1.
    store
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = 'm3-drop'",
            [g3],
        )
        .unwrap();
    app.refresh_chat_list_row(LOCAL, g3, &no_mentions).unwrap();
    let prev_recovered = app
        .conversation_window(
            g3,
            ConversationWindowQuery {
                opening: ConversationOpenQuery {
                    target: ConversationOpenTarget::Anchor(anchor_g3),
                    limit: 10,
                },
                before_anchor: None,
            },
        )
        .unwrap();
    assert_eq!(ids(&prev_recovered), ["m1"]);
    assert_eq!(
        prev_recovered.anchor,
        ConversationOpenAnchorOutcome::RecoveredPrevious { index: 0 }
    );
}

#[test]
fn conversation_account_snapshot_or_refresh_reads_clean_without_writes_and_repairs_dirty() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store);
    let app = store.app_storage();
    add(&app, "m1", 1, 10);
    add(&app, "m2", 2, 20);
    app.mark_timeline_message_read(LOCAL, GROUP, "m2", &no_mentions)
        .unwrap();

    // Clean snapshot returns on read-only path with zero SQLite writes.
    let changes_before = store.lock().unwrap().total_changes();
    let clean = app
        .conversation_account_snapshot_or_refresh(
            LOCAL,
            GROUP,
            ConversationWindowQuery::default(),
            &no_mentions,
        )
        .unwrap();
    assert_eq!(store.lock().unwrap().total_changes(), changes_before);
    assert_eq!(clean.page.page().messages.len(), 2);

    // Record a new remote message without refreshing chat_list_rows -> raw snapshot returns ReadStateNotReady.
    app.record_app_event(&event("m3", 3, 30)).unwrap();
    assert!(matches!(
        app.conversation_account_snapshot(GROUP, ConversationWindowQuery::default()),
        Err(ConversationOpenError::ReadStateNotReady)
    ));

    // conversation_account_snapshot_or_refresh repairs and captures atomically in one transaction.
    let repaired = app
        .conversation_account_snapshot_or_refresh(
            LOCAL,
            GROUP,
            ConversationWindowQuery::default(),
            &no_mentions,
        )
        .unwrap();
    assert_eq!(repaired.read_state.unread_count, 1);
    assert_eq!(
        repaired.read_state.first_unread_message_id_hex.as_deref(),
        Some("m3")
    );
    assert_eq!(
        repaired.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { index: 2 }
    );
    assert_eq!(repaired.page.page().messages.len(), 3);

    // Subsequent clean read performs zero writes again.
    let changes_after = store.lock().unwrap().total_changes();
    let second_clean = app
        .conversation_account_snapshot_or_refresh(
            LOCAL,
            GROUP,
            ConversationWindowQuery::default(),
            &no_mentions,
        )
        .unwrap();
    assert_eq!(store.lock().unwrap().total_changes(), changes_after);
    assert_eq!(second_clean.read_state.unread_count, 1);

    // Also prove on a WAL-backed database that a clean call completes on the
    // read-only path without waiting for the writer slot held by a second connection.
    use cgka_traits::storage::StorageProvider;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot-or-refresh-wal.sqlite");
    let key = crate::SqlCipherKey::raw([0x5a; 32]);
    let wal_store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    seed(&wal_store);
    let wal_app = wal_store.app_storage();
    add(&wal_app, "w1", 1, 10);
    wal_app
        .mark_timeline_message_read(LOCAL, GROUP, "w1", &no_mentions)
        .unwrap();

    let writer_store = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
    let (tx_entered_tx, tx_entered_rx) = std::sync::mpsc::channel();
    let (tx_release_tx, tx_release_rx) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        writer_store
            .with_transaction(|s| -> cgka_traits::storage::StorageResult<()> {
                s.lock()?
                    .execute(
                        "UPDATE account_groups SET endpoint = 'held' WHERE group_id_hex = ?1",
                        [GROUP],
                    )
                    .unwrap();
                let _ = tx_entered_tx.send(());
                tx_release_rx
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .expect("writer must wait for explicit release");
                Ok(())
            })
            .unwrap();
    });
    tx_entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("writer transaction did not start");

    let wal_changes_before = wal_store.lock().unwrap().total_changes();
    let reader_app = wal_app.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let snap = reader_app
            .conversation_account_snapshot_or_refresh(
                LOCAL,
                GROUP,
                ConversationWindowQuery::default(),
                &no_mentions,
            )
            .unwrap();
        let _ = done_tx.send(snap.page.page().messages.len());
    });
    let message_count = done_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("clean conversation_account_snapshot_or_refresh blocked on WAL writer");
    let _ = tx_release_tx.send(());
    reader.join().unwrap();
    writer.join().unwrap();
    assert_eq!(message_count, 1);
    assert_eq!(
        wal_store.lock().unwrap().total_changes(),
        wal_changes_before
    );
}

#[test]
fn conversation_account_snapshot_or_refresh_commits_repair_even_when_capture_returns_message_not_found()
 {
    let store = SqliteAccountStorage::in_memory().unwrap();
    seed(&store);
    let app = store.app_storage();
    add(&app, "m1", 1, 10);
    app.mark_timeline_message_read(LOCAL, GROUP, "m1", &no_mentions)
        .unwrap();

    // Dirty the unread projection with a new incoming message.
    app.record_app_event(&event("m2", 2, 20)).unwrap();
    assert!(matches!(
        app.conversation_account_snapshot(GROUP, ConversationWindowQuery::default()),
        Err(ConversationOpenError::ReadStateNotReady)
    ));

    // Open at a missing message ID (e.g. notification tap for a deleted message):
    // capture fails with MessageNotFound, yet the chat-list repair MUST commit
    // rather than rolling back and leaving the projection dirty.
    let result = app.conversation_account_snapshot_or_refresh(
        LOCAL,
        GROUP,
        ConversationWindowQuery {
            opening: ConversationOpenQuery {
                target: ConversationOpenTarget::Message("deleted-notification-target".to_owned()),
                limit: 20,
            },
            before_anchor: None,
        },
        &no_mentions,
    );
    assert!(
        matches!(result, Err(ConversationOpenError::MessageNotFound)),
        "expected MessageNotFound, got {result:?}"
    );

    let dirty_remaining: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM chat_list_unread_dirty_messages WHERE group_id_hex = ?1",
            [GROUP],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        dirty_remaining, 0,
        "repair must commit and clear dirty markers even when capture fails with MessageNotFound"
    );
    let row = app
        .chat_list_row(GROUP)
        .unwrap()
        .expect("repaired chat list row");
    assert_eq!(row.unread_count, 1);
    assert_eq!(row.first_unread_message_id_hex.as_deref(), Some("m2"));

    // Subsequent read-only snapshot succeeds immediately with zero repair work.
    let snap = app
        .conversation_account_snapshot(GROUP, ConversationWindowQuery::default())
        .expect("subsequent RO snapshot must succeed after committed repair");
    assert_eq!(snap.read_state.unread_count, 1);
    assert_eq!(
        snap.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { index: 1 }
    );
}

#[test]
fn neighbor_key_hop_by_hop_matches_case_fallback_across_multihop_edges() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let hops: Vec<String> = (0..5u8)
        .map(|i| format!("{:02x}", i + 1).repeat(16))
        .collect();
    {
        let conn = store.lock().unwrap();
        for g in &hops {
            conn.execute(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES (?1, '', 'member', 100)",
                [g],
            )
            .unwrap();
        }
        for pair in hops.windows(2) {
            conn.execute(
                "INSERT INTO app_group_reinit_continuity
                 (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                 VALUES (?1, ?2, 5, 32, 200)",
                params![&pair[0], &pair[1]],
            )
            .unwrap();
        }
    }

    // Leave hops[1] and hops[3] completely empty; populate hops[0], hops[2], hops[4]
    // across all three canonical order classes: legacy epochless rows (class 0),
    // delivered epoch-ordered ties with identical epoch/at and distinct IDs (class 1),
    // and unresolved local sends — both pending and invalidated tombstones (class 2).
    let mut probe_keys: Vec<OwnedTimelineOrderKey> = Vec::new();
    for (hop_idx, hop_hex) in [(0usize, &hops[0]), (2, &hops[2]), (4, &hops[4])] {
        for (id, epoch, at, pending, invalid, expected_local_class) in [
            (format!("h{hop_idx}-legacy"), None, 80u64, false, false, 0u8),
            (format!("h{hop_idx}-a"), Some(1u64), 100u64, false, false, 1),
            (format!("h{hop_idx}-b"), Some(1u64), 100u64, false, false, 1),
            (format!("h{hop_idx}-c"), Some(2u64), 110u64, false, false, 1),
            (format!("h{hop_idx}-pending"), None, 120u64, true, false, 2),
            (format!("h{hop_idx}-invalid"), None, 130u64, false, true, 2),
        ] {
            let mut ev = event(&id, epoch.unwrap_or(0), at);
            ev.group_id_hex = hop_hex.clone();
            ev.source_epoch = epoch;
            if pending || invalid {
                ev.direction = "sent".to_owned();
                ev.sender = LOCAL.to_owned();
                ev.source_message_id_hex = None;
            }
            app.record_app_event(&ev).unwrap();
            if invalid {
                app.invalidate_app_event_by_message_id(hop_hex, &id, "local_publish_failed")
                    .unwrap();
            }
            let key = timeline_order_cursor_tx(&store.lock().unwrap(), &hops[4], Some(&hops), &id)
                .unwrap();
            assert_eq!(
                key.0,
                crate::app::reinit_lineage::hop_class_offset(hop_idx) + expected_local_class,
                "fixture row {id} should produce canonical local class {expected_local_class}"
            );
            probe_keys.push(key);
        }
    }
    // Also probe synthetic keys before hop 0, inside empty hops 1 and 3, and past hop 4.
    probe_keys.push((0, 0, 0, 0, 0, String::new()));
    probe_keys.push((
        crate::app::reinit_lineage::hop_class_offset(1),
        1,
        1,
        100,
        0,
        "empty-hop-1".to_owned(),
    ));
    probe_keys.push((
        crate::app::reinit_lineage::hop_class_offset(3) + 2,
        1,
        1,
        100,
        0,
        "empty-hop-3".to_owned(),
    ));
    probe_keys.push((
        255,
        i64::MAX as u64,
        255,
        i64::MAX as u64,
        i64::MAX as u64,
        "zzz".to_owned(),
    ));

    let conn = store.lock().unwrap();
    for key in &probe_keys {
        for next in [true, false] {
            let fast = neighbor_key_hop_by_hop(&conn, &hops, key, next).unwrap();
            let slow = neighbor_key_case_fallback(&conn, &hops, key, next).unwrap();
            assert_eq!(
                fast, slow,
                "neighbor_key_hop_by_hop diverged from CASE fallback for key={key:?} next={next}"
            );
        }
    }
}

#[test]
fn conversation_open_handles_64_hop_fast_path_and_65_hop_case_fallback() {
    for chain_len in [
        crate::app::reinit_lineage::MAX_DISJOINT_HOP_CHAIN_LEN,
        crate::app::reinit_lineage::MAX_DISJOINT_HOP_CHAIN_LEN + 1,
    ] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let hops: Vec<String> = (0..chain_len).map(|i| format!("{i:032x}")).collect();
        {
            let conn = store.lock().unwrap();
            for (i, g) in hops.iter().enumerate() {
                conn.execute(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES (?1, '', 'member', ?2)",
                    params![g, 100 + i as i64],
                )
                .unwrap();
            }
            for (i, pair) in hops.windows(2).enumerate() {
                conn.execute(
                    "INSERT INTO app_group_reinit_continuity
                     (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                     VALUES (?1, ?2, 5, 32, ?3)",
                    params![&pair[0], &pair[1], 200 + i as i64],
                )
                .unwrap();
            }
        }

        // Interleave epochs across the penultimate and final hops (`penult` gets
        // epochs 10 & 30; `last` gets epochs 20 & 40):
        // - At `chain_len == 64` (disjoint offsets 248 vs 252), hop-by-hop sorts
        //   strictly by hop: [h0-e1, h0-e2, h62-e10, h62-e30, h63-e20, h63-e40].
        // - At `chain_len == 65` (saturated offset 252 collision between hops 63 & 64),
        //   the CASE fallback interleaves by epoch: [h0-e1, h0-e2, h63-e10, h64-e20, h63-e30, h64-e40].
        let penult = chain_len - 2;
        let last = chain_len - 1;
        let seeded = [
            (0usize, 1u64, 1_001u64),
            (0, 2, 1_002),
            (penult, 10, 1_010),
            (penult, 30, 1_030),
            (last, 20, 1_020),
            (last, 40, 1_040),
        ];
        for (hop_idx, epoch, at) in seeded {
            let id = format!("len{chain_len}-h{hop_idx}-e{epoch}");
            let mut ev = event(&id, epoch, at);
            ev.group_id_hex = hops[hop_idx].clone();
            app.record_app_event(&ev).unwrap();
        }
        let head = hops.last().unwrap();
        app.initialize_chat_read_state(LOCAL, head, &no_mentions)
            .unwrap();

        let latest = app
            .conversation_open(
                head,
                ConversationOpenQuery {
                    target: ConversationOpenTarget::Latest,
                    limit: 10,
                },
            )
            .unwrap();
        let is_disjoint = chain_len <= crate::app::reinit_lineage::MAX_DISJOINT_HOP_CHAIN_LEN;
        let expected_ids: Vec<String> = if is_disjoint {
            vec![
                format!("len{chain_len}-h0-e1"),
                format!("len{chain_len}-h0-e2"),
                format!("len{chain_len}-h{penult}-e10"),
                format!("len{chain_len}-h{penult}-e30"),
                format!("len{chain_len}-h{last}-e20"),
                format!("len{chain_len}-h{last}-e40"),
            ]
        } else {
            vec![
                format!("len{chain_len}-h0-e1"),
                format!("len{chain_len}-h0-e2"),
                format!("len{chain_len}-h{penult}-e10"),
                format!("len{chain_len}-h{last}-e20"),
                format!("len{chain_len}-h{penult}-e30"),
                format!("len{chain_len}-h{last}-e40"),
            ]
        };
        assert_eq!(ids(&latest), expected_ids, "chain_len={chain_len}");

        // Delete `last-e20` and verify anchor recovery lands on the exact next
        // row in canonical order:
        // - 64 hops (disjoint): index 4 -> `h63-e40`
        // - 65 hops (colliding): index 3 -> `h63-e30` (crosses back into hop 63!)
        let mid_id = format!("len{chain_len}-h{last}-e20");
        let tail_id = format!("len{chain_len}-h{last}-e40");
        let expected_next_id = if is_disjoint {
            tail_id.clone()
        } else {
            format!("len{chain_len}-h{penult}-e30")
        };
        let expected_next_index = if is_disjoint { 4 } else { 3 };
        let expected_prev_id = format!("len{chain_len}-h{penult}-e30");
        let mid_anchor = latest
            .anchors
            .iter()
            .find(|a| a.message_id_hex() == mid_id)
            .cloned()
            .expect("mid anchor");
        let tail_anchor = latest
            .anchors
            .iter()
            .find(|a| a.message_id_hex() == tail_id)
            .cloned()
            .expect("tail anchor");
        store
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![head, &mid_id],
            )
            .unwrap();
        app.refresh_chat_list_row(LOCAL, head, &no_mentions)
            .unwrap();

        let recovered_next = app
            .conversation_open(
                head,
                ConversationOpenQuery {
                    target: ConversationOpenTarget::Anchor(mid_anchor),
                    limit: 10,
                },
            )
            .unwrap();
        assert_eq!(
            recovered_next.anchor,
            ConversationOpenAnchorOutcome::RecoveredNext {
                index: expected_next_index
            },
            "chain_len={chain_len} must recover exact next across colliding/disjoint hop boundary"
        );
        assert_eq!(
            recovered_next.page.messages[expected_next_index].message_id_hex, expected_next_id,
            "chain_len={chain_len}"
        );

        // Delete the tail message (`last-e40`) and verify anchor recovery falls
        // back across the hop boundary to `penult-e30`.
        store
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                params![head, &tail_id],
            )
            .unwrap();
        app.refresh_chat_list_row(LOCAL, head, &no_mentions)
            .unwrap();

        let recovered_prev = app
            .conversation_open(
                head,
                ConversationOpenQuery {
                    target: ConversationOpenTarget::Anchor(tail_anchor),
                    limit: 10,
                },
            )
            .unwrap();
        assert_eq!(
            recovered_prev.anchor,
            ConversationOpenAnchorOutcome::RecoveredPrevious { index: 3 },
            "chain_len={chain_len} must recover previous across hop boundary"
        );
        assert_eq!(
            recovered_prev.page.messages[3].message_id_hex, expected_prev_id,
            "chain_len={chain_len}"
        );
    }
}

#[test]
fn conversation_open_65_hop_first_unread_aligns_when_hop_64_sorts_before_hop_63() {
    let chain_len = crate::app::reinit_lineage::MAX_DISJOINT_HOP_CHAIN_LEN + 1;
    let hops: Vec<String> = (0..chain_len).map(|i| format!("{i:032x}")).collect();
    let head = hops.last().unwrap();

    // Exercise both read-cursor modes when hop 63 and hop 64 share the saturated
    // `hop_class_offset` (252) and hop 64's unread row (epoch 20) sorts before
    // hop 63's unread row (epoch 30):
    // - `with_baseline == true`: read state established at hop 63 epoch 10 before
    //   seeding the unread rows (shifted canonical read cursor).
    // - `with_baseline == false`: read state initialized on an empty 65-hop chain
    //   before seeding the unread rows (direct `initialized_at = 0` cursor).
    for with_baseline in [true, false] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        {
            let conn = store.lock().unwrap();
            for (i, g) in hops.iter().enumerate() {
                conn.execute(
                    "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                     VALUES (?1, '', 'member', ?2)",
                    params![g, 100 + i as i64],
                )
                .unwrap();
            }
            for (i, pair) in hops.windows(2).enumerate() {
                conn.execute(
                    "INSERT INTO app_group_reinit_continuity
                     (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                     VALUES (?1, ?2, 5, 32, ?3)",
                    params![&pair[0], &pair[1], 200 + i as i64],
                )
                .unwrap();
            }
        }

        if with_baseline {
            let mut baseline = event("h63-e10", 10, 1_010);
            baseline.group_id_hex = hops[63].clone();
            app.record_app_event(&baseline).unwrap();
        }
        // Establish the durable read baseline, then seed unread messages on hop 63
        // (epoch 30) and hop 64 (epoch 20) so hop 64's unread sorts before hop 63's.
        app.initialize_chat_read_state(LOCAL, head, &no_mentions)
            .unwrap();

        let mut hop63_unread = event("h63-e30", 30, 1_030);
        hop63_unread.group_id_hex = hops[63].clone();
        app.record_app_event(&hop63_unread).unwrap();

        let mut hop64_unread = event("h64-e20", 20, 1_020);
        hop64_unread.group_id_hex = hops[64].clone();
        app.record_app_event(&hop64_unread).unwrap();

        // Force a full rebuild after seeding (matching `initialize_chat_read_state`
        // and `refresh_chat_list_row`): the stored `first_unread_message_id_hex`
        // must match `FIRST_UNREAD_SQL` (`h64-e20`, not `h63-e30`).
        let initialized = app
            .initialize_chat_read_state(LOCAL, head, &no_mentions)
            .unwrap()
            .expect("head chat row");
        assert_eq!(initialized.unread_count, 2);
        assert_eq!(
            initialized.first_unread_message_id_hex.as_deref(),
            Some("h64-e20"),
            "with_baseline={with_baseline}: rebuild must pick hop 64's earlier first unread"
        );

        // Read-only `conversation_open` must succeed cleanly and anchor at `h64-e20`.
        let expected_first_unread_index = usize::from(with_baseline);
        let opened = app
            .conversation_open(
                head,
                ConversationOpenQuery {
                    target: ConversationOpenTarget::Automatic,
                    limit: 10,
                },
            )
            .expect("65-hop conversation_open must not return ReadStateNotReady");
        assert_eq!(opened.read_state.unread_count, 2);
        assert_eq!(
            opened.read_state.first_unread_message_id_hex.as_deref(),
            Some("h64-e20")
        );
        assert_eq!(
            opened.anchor,
            ConversationOpenAnchorOutcome::FirstUnread {
                index: expected_first_unread_index
            }
        );
        assert_eq!(
            opened.page.messages[expected_first_unread_index].message_id_hex,
            "h64-e20"
        );

        // `ensure_chat_read_state_initialized` must see the aligned row and
        // short-circuit on the read-only path with zero writes.
        let changes_before = store.lock().unwrap().total_changes();
        let ensured = app
            .ensure_chat_read_state_initialized(LOCAL, head, &no_mentions)
            .unwrap()
            .expect("ensured head row");
        assert_eq!(
            store.lock().unwrap().total_changes(),
            changes_before,
            "with_baseline={with_baseline}: aligned 65-hop ensure_chat_read_state_initialized must short-circuit"
        );
        assert_eq!(
            ensured.first_unread_message_id_hex.as_deref(),
            Some("h64-e20")
        );

        // Clear readiness and verify `conversation_account_snapshot_or_refresh`
        // repairs and captures cleanly in one shot without looping on `ReadStateNotReady`.
        store
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM chat_list_unread_ready_groups WHERE group_id_hex = ?1",
                params![head],
            )
            .unwrap();
        let repaired = app
            .conversation_account_snapshot_or_refresh(
                LOCAL,
                head,
                ConversationWindowQuery {
                    opening: ConversationOpenQuery {
                        target: ConversationOpenTarget::Automatic,
                        limit: 10,
                    },
                    before_anchor: None,
                },
                &no_mentions,
            )
            .expect("65-hop conversation_account_snapshot_or_refresh must repair and open cleanly");
        assert_eq!(repaired.read_state.unread_count, 2);
        assert_eq!(
            repaired.read_state.first_unread_message_id_hex.as_deref(),
            Some("h64-e20")
        );
        assert_eq!(
            repaired.anchor,
            ConversationOpenAnchorOutcome::FirstUnread {
                index: expected_first_unread_index
            }
        );
    }
}

#[test]
fn nested_failed_repair_rolls_back_savepoint_and_preserves_unread_count() {
    let (store, app) = seeded();

    // Establish baseline with message A ("m1") unread (count = 1).
    app.initialize_chat_read_state(LOCAL, GROUP, &no_mentions)
        .unwrap();
    app.record_app_event(&event("m1", 1, 100)).unwrap();
    let baseline = app
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("baseline chat row");
    assert_eq!(baseline.unread_count, 1);
    assert_eq!(baseline.first_unread_message_id_hex.as_deref(), Some("m1"));

    // Record message B ("m2") so the projection is dirty.
    app.record_app_event(&event("m2", 2, 200)).unwrap();

    // Inject a failure on `chat_list_rows` update so `rebuild_unread_membership_tx`
    // writes `{m1, m2}` into `chat_list_unread_messages` before the row update aborts.
    store
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_chat_list_rows_update
             BEFORE UPDATE ON chat_list_rows
             BEGIN
                 SELECT RAISE(ABORT, 'injected_chat_list_row_failure');
             END;",
        )
        .unwrap();

    // Inside an outer transaction, catch failures from both
    // `conversation_account_snapshot_or_refresh` and `ensure_chat_read_state_initialized`
    // and commit unrelated work in the outer transaction.
    app.with_transaction(|| -> StorageResult<()> {
        let snap_err = app
            .conversation_account_snapshot_or_refresh(
                LOCAL,
                GROUP,
                ConversationWindowQuery::default(),
                &no_mentions,
            )
            .expect_err("injected chat_list_rows update abort must surface as storage error");
        assert!(
            matches!(&snap_err, ConversationOpenError::Storage(err) if err.to_string().contains("injected_chat_list_row_failure")),
            "expected Storage error from injected abort, got {snap_err:?}"
        );
        let init_err = app
            .ensure_chat_read_state_initialized(LOCAL, GROUP, &no_mentions)
            .expect_err("injected chat_list_rows update abort must fail nested initialization");
        assert!(
            matches!(&init_err, StorageError::Backend(msg) if msg.contains("injected_chat_list_row_failure")),
            "expected Backend error from injected abort, got {init_err:?}"
        );
        // Commit unrelated work inside the same outer transaction.
        app.set_group_self_membership(GROUP, crate::SelfMembership::Member)?;
        Ok(())
    })
    .unwrap();

    store
        .lock()
        .unwrap()
        .execute_batch("DROP TRIGGER temp.fail_chat_list_rows_update;")
        .unwrap();

    // Savepoint rollback must have undone the partial `chat_list_unread_messages`
    // rebuild so membership still has only `m1` (matching `unread_count == 1`).
    let membership_count: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM chat_list_unread_messages WHERE group_id_hex = ?1",
            params![GROUP],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        membership_count, 1,
        "failed nested repair must roll back its savepoint rather than leaking membership rows"
    );

    // Incremental refresh must now process dirty `m2` cleanly and reach count = 2.
    let synced = app
        .sync_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap()
        .expect("synced chat row");
    assert_eq!(synced.unread_count, 2);
    assert_eq!(synced.first_unread_message_id_hex.as_deref(), Some("m1"));

    // Verify the complementary contract inside a nested transaction: when the
    // repair succeeds but the subsequent capture returns `MessageNotFound`, the
    // savepoint commits the repair into the outer transaction.
    app.record_app_event(&event("m3", 3, 300)).unwrap();
    app.with_transaction(|| -> StorageResult<()> {
        let missing = app.conversation_account_snapshot_or_refresh(
            LOCAL,
            GROUP,
            ConversationWindowQuery {
                opening: ConversationOpenQuery {
                    target: ConversationOpenTarget::Message("missing-id".to_owned()),
                    limit: 10,
                },
                before_anchor: None,
            },
            &no_mentions,
        );
        assert!(
            matches!(missing, Err(ConversationOpenError::MessageNotFound)),
            "expected MessageNotFound after nested repair, got {missing:?}"
        );
        Ok(())
    })
    .unwrap();
    let after_nested_repair = app
        .conversation_account_snapshot(GROUP, ConversationWindowQuery::default())
        .expect("repaired projection must remain committed after outer tx commits");
    assert_eq!(after_nested_repair.read_state.unread_count, 3);
    assert_eq!(
        after_nested_repair
            .read_state
            .first_unread_message_id_hex
            .as_deref(),
        Some("m1")
    );
}

#[test]
fn conversation_open_ignores_unread_on_blocked_pending_predecessor_hop() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    let pred = "11".repeat(16);
    let head = "22".repeat(16);
    let blocked_inviter = "cc".repeat(32);
    let unblocked_member = "dd".repeat(32);

    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, pending_confirmation, welcomer_account_id_hex, updated_at)
             VALUES (?1, '', 'member', 1, ?2, 100)",
            params![&pred, &blocked_inviter],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, pending_confirmation, updated_at)
             VALUES (?1, '', 'member', 0, 101)",
            params![&head],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_group_reinit_continuity
             (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES (?1, ?2, 5, 32, 200)",
            params![&pred, &head],
        )
        .unwrap();
    }

    app.initialize_chat_read_state(LOCAL, &head, &no_mentions)
        .unwrap();

    // Blocking the pending predecessor's inviter adds `pred` to `blocked_pending_invites`,
    // hiding all rows in `pred` from `visible_message_timeline`.
    app.adopt_block_list(
        &crate::StoredBlockList {
            event_id: "block-evt-1".to_owned(),
            event_created_at: 300,
            ..Default::default()
        },
        &[(blocked_inviter.clone(), false)],
        300_000,
        LOCAL,
        &no_mentions,
    )
    .unwrap();

    // Record a message from an unblocked participant on the hidden predecessor hop.
    let mut pred_msg = event("pred-hidden-msg", 2, 400);
    pred_msg.group_id_hex = pred.clone();
    pred_msg.sender = unblocked_member.clone();
    app.record_app_event(&pred_msg).unwrap();

    // Full rebuild and incremental refresh must both exclude the hidden predecessor
    // message so automatic opening succeeds cleanly instead of looping on `ReadStateNotReady`.
    let rebuilt = app
        .refresh_chat_list_row(LOCAL, &head, &no_mentions)
        .unwrap()
        .expect("rebuilt head row");
    assert_eq!(rebuilt.unread_count, 0);
    assert_eq!(rebuilt.first_unread_message_id_hex, None);

    let incremental = app
        .refresh_chat_list_row_for_messages(
            LOCAL,
            &head,
            &["pred-hidden-msg".to_owned()],
            &no_mentions,
        )
        .unwrap()
        .expect("incremental head row");
    assert_eq!(incremental.unread_count, 0);
    assert_eq!(incremental.first_unread_message_id_hex, None);

    let opened_empty = app
        .conversation_account_snapshot_or_refresh(
            LOCAL,
            &head,
            ConversationWindowQuery {
                opening: ConversationOpenQuery {
                    target: ConversationOpenTarget::Automatic,
                    limit: 10,
                },
                before_anchor: None,
            },
            &no_mentions,
        )
        .expect("automatic open must succeed when only hidden predecessor has messages");
    assert_eq!(opened_empty.read_state.unread_count, 0);
    assert_eq!(opened_empty.read_state.first_unread_message_id_hex, None);

    // Transition 1 (blocked -> visible via projection update, no timeline write
    // or block-list adoption): change the pending predecessor's inviter to an
    // unblocked account while leaving group-system eligibility unchanged
    // (`profile_name` empty, `member_count = Some(2)`). Head readiness must be
    // invalidated so opening discovers `pred-hidden-msg` as `FirstUnread`.
    let mut pred_unblocked = crate::StoredAccountGroup {
        group_id_hex: pred.clone(),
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
        pending_confirmation: true,
        member_count: Some(2),
        direct_member_ids_hex: None,
        presentation_member_ids_hex: None,
        welcomer_account_id_hex: Some(unblocked_member.clone()),
        via_welcome_message_id_hex: None,
        nostr_routing_last_epoch: 0,
        prior_nostr_routes: Vec::new(),
        self_membership: crate::SelfMembership::Member,
        reinitialized: true,
        components: Vec::new(),
    };
    let head_group = crate::StoredAccountGroup {
        group_id_hex: head.clone(),
        pending_confirmation: false,
        welcomer_account_id_hex: None,
        reinitialized: false,
        ..pred_unblocked.clone()
    };
    app.save_account_projection_state(
        &crate::StoredAccountState {
            groups: vec![pred_unblocked.clone(), head_group.clone()],
            ..crate::StoredAccountState::default()
        },
        450,
        0,
    )
    .unwrap();
    let opened_unblocked = app
        .conversation_account_snapshot_or_refresh(
            LOCAL,
            &head,
            ConversationWindowQuery {
                opening: ConversationOpenQuery {
                    target: ConversationOpenTarget::Automatic,
                    limit: 10,
                },
                before_anchor: None,
            },
            &no_mentions,
        )
        .expect("automatic open must surface predecessor unread after inviter becomes unblocked");
    assert_eq!(opened_unblocked.read_state.unread_count, 1);
    assert_eq!(
        opened_unblocked
            .read_state
            .first_unread_message_id_hex
            .as_deref(),
        Some("pred-hidden-msg")
    );
    assert_eq!(
        opened_unblocked.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { index: 0 }
    );

    // Transition 2 (visible -> blocked via projection update, no timeline write
    // or block-list adoption): switch the pending predecessor's inviter back to
    // `blocked_inviter`. Head readiness must be invalidated again so opening
    // drops the hidden predecessor unread cleanly instead of looping.
    pred_unblocked.welcomer_account_id_hex = Some(blocked_inviter);
    app.save_account_projection_state(
        &crate::StoredAccountState {
            groups: vec![pred_unblocked, head_group],
            ..crate::StoredAccountState::default()
        },
        460,
        0,
    )
    .unwrap();
    let opened_reblocked = app
        .conversation_account_snapshot_or_refresh(
            LOCAL,
            &head,
            ConversationWindowQuery {
                opening: ConversationOpenQuery {
                    target: ConversationOpenTarget::Automatic,
                    limit: 10,
                },
                before_anchor: None,
            },
            &no_mentions,
        )
        .expect("automatic open must drop predecessor unread when inviter becomes blocked again");
    assert_eq!(opened_reblocked.read_state.unread_count, 0);
    assert_eq!(
        opened_reblocked.read_state.first_unread_message_id_hex,
        None
    );

    // An unread message on the visible accepted head still opens at `FirstUnread`.
    let mut head_msg = event("head-visible-msg", 6, 500);
    head_msg.group_id_hex = head.clone();
    head_msg.sender = unblocked_member;
    app.record_app_event(&head_msg).unwrap();
    let opened_head = app
        .conversation_account_snapshot_or_refresh(
            LOCAL,
            &head,
            ConversationWindowQuery {
                opening: ConversationOpenQuery {
                    target: ConversationOpenTarget::Automatic,
                    limit: 10,
                },
                before_anchor: None,
            },
            &no_mentions,
        )
        .expect("automatic open must anchor on visible head unread");
    assert_eq!(opened_head.read_state.unread_count, 1);
    assert_eq!(
        opened_head
            .read_state
            .first_unread_message_id_hex
            .as_deref(),
        Some("head-visible-msg")
    );
    assert_eq!(
        opened_head.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { index: 0 }
    );
}

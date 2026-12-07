//! The latest agent session title on chat-list rows (mdk#3892).
use super::*;
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_DELETE, MARMOT_APP_EVENT_KIND_EDIT};

const AGENT_A: &str = "a1";
const AGENT_B: &str = "b2";

fn id(byte: char) -> String {
    byte.to_string().repeat(64)
}

fn tag(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

/// The tags of one version of an agent item whose `fields` JSON is given.
fn item_tags(version: u64, fields: &str) -> Vec<Vec<String>> {
    vec![
        tag(&["v", &version.to_string()]),
        tag(&["state", "running"]),
        tag(&["title", "Session"]),
        tag(&["harness", "codex"]),
        tag(&["item_id", "item-1"]),
        tag(&["seq", "1"]),
        tag(&["fields", fields]),
    ]
}

fn session_fields(title: &str) -> String {
    format!(r#"{{"type":"session","body":{{"title":"{title}"}}}}"#)
}

fn app_event(
    message_id: &str,
    sender: &str,
    at: u64,
    kind: u64,
    tags: Vec<Vec<String>>,
) -> StoredAppEvent {
    StoredAppEvent {
        kind,
        tags,
        ..chat(message_id, sender, at, "")
    }
}

fn session(message_id: &str, sender: &str, at: u64, version: u64, title: &str) -> StoredAppEvent {
    app_event(
        message_id,
        sender,
        at,
        cgka_traits::MARMOT_APP_EVENT_KIND_AGENT_ITEM,
        item_tags(version, &session_fields(title)),
    )
}

fn session_edit(
    message_id: &str,
    target: &str,
    sender: &str,
    at: u64,
    version: u64,
    title: &str,
) -> StoredAppEvent {
    let mut tags = vec![tag(&["e", target])];
    tags.extend(item_tags(version, &session_fields(title)));
    app_event(message_id, sender, at, MARMOT_APP_EVENT_KIND_EDIT, tags)
}

fn tool(message_id: &str, sender: &str, at: u64, version: u64) -> StoredAppEvent {
    app_event(
        message_id,
        sender,
        at,
        cgka_traits::MARMOT_APP_EVENT_KIND_AGENT_ITEM,
        item_tags(
            version,
            r#"{"type":"tool","body":{"title":"Not a session"}}"#,
        ),
    )
}

fn delete(message_id: &str, target: &str, sender: &str, at: u64) -> StoredAppEvent {
    app_event(
        message_id,
        sender,
        at,
        MARMOT_APP_EVENT_KIND_DELETE,
        vec![tag(&["e", target])],
    )
}

/// Record an event and refresh the row the way the runtime does: only for the
/// messages the projection changed.
fn apply(store: &SqliteAppStorage, event: &StoredAppEvent) -> ChatListRow {
    let update = store.record_app_event(event).unwrap();
    let changed = update
        .changes
        .iter()
        .map(|change| match change {
            crate::TimelineMessageChange::Upsert { message, .. } => message.message_id_hex.clone(),
            crate::TimelineMessageChange::Remove { message_id_hex, .. } => message_id_hex.clone(),
        })
        .collect::<Vec<_>>();
    store
        .refresh_chat_list_row_for_messages(LOCAL, GROUP, &changed, &no_mentions)
        .unwrap()
        .expect("chat row")
}

fn store_with_row() -> SqliteAppStorage {
    let store = setup_store().app_storage();
    store
        .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    store
}

fn rank_count(store: &SqliteAppStorage) -> i64 {
    store
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM chat_list_agent_session_ranks",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn titled(row: &ChatListRow) -> Option<(&str, u64, &str)> {
    row.agent_session
        .as_ref()
        .map(|s| (s.title.as_str(), s.started_at, s.agent_pubkey_hex.as_str()))
}

/// A full rebuild reads what the incremental refresh stored.
fn assert_rebuild_agrees(store: &SqliteAppStorage, row: &ChatListRow) {
    store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let rebuilt = store.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(rebuilt.agent_session, row.agent_session);
}

#[test]
fn a_session_title_reaches_the_row_with_its_agent_and_time() {
    let store = store_with_row();
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );
    let row = apply(&store, &session(&id('1'), AGENT_A, 100, 1, "A"));
    assert_eq!(titled(&row), Some(("A", 100, AGENT_A)));
    assert_eq!(store.chat_list_row(GROUP).unwrap().unwrap(), row);
    // The chat's own title is untouched.
    assert_eq!(row.title, "Marmot Lab");
    assert_eq!(row.group_name, "Marmot Lab");
    assert_rebuild_agrees(&store, &row);
}

#[test]
fn an_edit_updates_the_title_and_an_older_version_leaves_it() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 2, "First"));
    let row = apply(
        &store,
        &session_edit(&id('2'), &id('1'), AGENT_A, 110, 3, "Renamed"),
    );
    assert_eq!(titled(&row), Some(("Renamed", 100, AGENT_A)));
    let row = apply(
        &store,
        &session_edit(&id('3'), &id('1'), AGENT_A, 120, 2, "Stale"),
    );
    assert_eq!(titled(&row), Some(("Renamed", 100, AGENT_A)));
    assert_rebuild_agrees(&store, &row);
}

#[test]
fn the_newest_session_across_agents_wins() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "From A"));
    let row = apply(&store, &session(&id('2'), AGENT_B, 200, 1, "From B"));
    assert_eq!(titled(&row), Some(("From B", 200, AGENT_B)));
    // An older session arriving late does not take over.
    let row = apply(&store, &session(&id('3'), AGENT_A, 150, 1, "Late A"));
    assert_eq!(titled(&row), Some(("From B", 200, AGENT_B)));
    assert_rebuild_agrees(&store, &row);
}

#[test]
fn deleting_or_invalidating_the_newest_session_falls_back() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Oldest"));
    apply(&store, &session(&id('2'), AGENT_B, 200, 1, "Middle"));
    apply(&store, &session(&id('3'), AGENT_A, 300, 1, "Newest"));
    let row = apply(&store, &delete(&id('d'), &id('3'), AGENT_A, 310));
    assert_eq!(titled(&row), Some(("Middle", 200, AGENT_B)));
    assert_rebuild_agrees(&store, &row);

    let update = store
        .invalidate_app_event_by_message_id(GROUP, &id('2'), "test")
        .unwrap()
        .expect("projection update");
    let changed = update
        .changes
        .iter()
        .map(|change| match change {
            crate::TimelineMessageChange::Upsert { message, .. } => message.message_id_hex.clone(),
            crate::TimelineMessageChange::Remove { message_id_hex, .. } => message_id_hex.clone(),
        })
        .collect::<Vec<_>>();
    let row = store
        .refresh_chat_list_row_for_messages(LOCAL, GROUP, &changed, &no_mentions)
        .unwrap()
        .unwrap();
    assert_eq!(titled(&row), Some(("Oldest", 100, AGENT_A)));
    assert_rebuild_agrees(&store, &row);

    let row = apply(&store, &delete(&id('e'), &id('1'), AGENT_A, 320));
    assert_eq!(row.agent_session, None);
    assert_rebuild_agrees(&store, &row);
}

#[test]
fn a_missing_blank_or_non_string_title_is_no_title() {
    for (n, fields) in [
        r#"{"type":"session","body":{}}"#,
        r#"{"type":"session"}"#,
        r#"{"type":"session","body":{"title":"   "}}"#,
        r#"{"type":"session","body":{"title":7}}"#,
    ]
    .into_iter()
    .enumerate()
    {
        let store = store_with_row();
        // An older titled session does not fill in for the newest, untitled one.
        apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Older"));
        let row = apply(
            &store,
            &app_event(
                &id('2'),
                AGENT_A,
                200,
                cgka_traits::MARMOT_APP_EVENT_KIND_AGENT_ITEM,
                item_tags(1, fields),
            ),
        );
        assert_eq!(row.agent_session, None, "case {n}");
        assert_rebuild_agrees(&store, &row);
    }
}

#[test]
fn other_agent_items_never_set_or_move_the_title() {
    let store = store_with_row();
    let row = apply(&store, &tool(&id('1'), AGENT_A, 100, 1));
    assert_eq!(row.agent_session, None);
    apply(&store, &session(&id('2'), AGENT_A, 110, 1, "Title"));
    let row = apply(&store, &tool(&id('3'), AGENT_B, 300, 1));
    assert_eq!(titled(&row), Some(("Title", 110, AGENT_A)));
}

#[test]
fn session_items_leave_activity_unread_and_preview_alone() {
    let without = store_with_row();
    apply(&without, &chat("m1", REMOTE, 10, "hello"));
    let before = apply(&without, &chat("m2", REMOTE, 20, "there"));

    let with = store_with_row();
    apply(&with, &chat("m1", REMOTE, 10, "hello"));
    apply(&with, &session(&id('1'), AGENT_A, 15, 1, "Title"));
    apply(&with, &chat("m2", REMOTE, 20, "there"));
    let after = apply(&with, &session(&id('2'), AGENT_B, 30, 1, "Newer title"));
    assert_eq!(titled(&after), Some(("Newer title", 30, AGENT_B)));

    let strip = |mut row: ChatListRow| {
        row.agent_session = None;
        row.updated_at = 0;
        row.conversation_created_at = 0;
        row
    };
    assert_eq!(strip(after), strip(before));
}

#[test]
fn a_session_in_one_group_leaves_other_rows_alone() {
    let store = store_with_row();
    let row = apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Here"));
    assert_eq!(titled(&row), Some(("Here", 100, AGENT_A)));
    // Another group's row reads no title.
    let mut other = group();
    other.group_id_hex = "22".to_owned();
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![group(), other],
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_eq!(
        store.chat_list_row("22").unwrap().unwrap().agent_session,
        None
    );
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Here", 100, AGENT_A))
    );
}

/// mdk#3892: an upgraded account whose rows are otherwise current reads them
/// as they are, with no rebuild, while its title backfill is pending. The
/// rows show no title until the backfill reaches their group.
#[test]
fn a_cold_upgrade_reads_current_rows_without_a_rebuild() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Kept"));
    forget_ranks_and_titles(&store);
    // A rebuild would recount the stored unread count, which the
    // completeness check does not compare.
    store
        .lock()
        .unwrap()
        .execute_batch("UPDATE chat_list_rows SET unread_count = 77")
        .unwrap();
    assert!(chat_list_projection_complete_tx(&store.lock().unwrap()).unwrap());
    store.ensure_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let row = store.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(row.unread_count, 77);
    assert_eq!(row.agent_session, None);
    assert_eq!(backfill_ready(&store), 0);

    assert_eq!(backfill_until_done(&store), (1, vec![GROUP.to_owned()]));
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Kept", 100, AGENT_A))
    );
}

#[test]
fn editing_an_older_session_brings_it_back_in_front() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "A"));
    let row = apply(&store, &session(&id('2'), AGENT_B, 200, 1, "B"));
    assert_eq!(titled(&row), Some(("B", 200, AGENT_B)));
    let row = apply(
        &store,
        &session_edit(&id('3'), &id('1'), AGENT_A, 300, 2, "A renamed"),
    );
    assert_eq!(titled(&row), Some(("A renamed", 100, AGENT_A)));
    assert_rebuild_agrees(&store, &row);

    // Edits that do not replace B's shown version leave A in front: an equal
    // version, and one from an agent that did not send B.
    let row = apply(
        &store,
        &session_edit(&id('4'), &id('2'), AGENT_B, 400, 1, "B stale"),
    );
    assert_eq!(titled(&row), Some(("A renamed", 100, AGENT_A)));
    let row = apply(
        &store,
        &session_edit(&id('5'), &id('2'), AGENT_A, 500, 2, "Not B's"),
    );
    assert_eq!(titled(&row), Some(("A renamed", 100, AGENT_A)));
    assert_rebuild_agrees(&store, &row);

    let row = apply(
        &store,
        &session_edit(&id('6'), &id('2'), AGENT_B, 600, 2, "B renamed"),
    );
    assert_eq!(titled(&row), Some(("B renamed", 200, AGENT_B)));
    assert_rebuild_agrees(&store, &row);
}

#[test]
fn sessions_at_the_same_time_rank_by_message_id() {
    for order in [['1', '2'], ['2', '1']] {
        let store = store_with_row();
        for byte in order {
            apply(
                &store,
                &session(&id(byte), AGENT_A, 100, 1, &format!("S{byte}")),
            );
        }
        let row = store.chat_list_row(GROUP).unwrap().unwrap();
        assert_eq!(titled(&row), Some(("S2", 100, AGENT_A)), "{order:?}");
        assert_rebuild_agrees(&store, &row);
    }
}

#[test]
fn pruning_the_session_item_clears_the_title() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 10, 1, "Pruned"));
    let row = apply(&store, &chat("m1", REMOTE, 30, "kept"));
    assert_eq!(titled(&row), Some(("Pruned", 10, AGENT_A)));
    let pruned = store
        .secure_prune_app_events_before(GROUP, 20, LOCAL, &no_mentions)
        .unwrap();
    assert!(pruned.agent_session_changed, "{pruned:?}");
    let row = store.chat_list_row(GROUP).unwrap().unwrap();
    assert_eq!(row.agent_session, None);
    assert_eq!(rank_count(&store), 0, "the prune deleted the item's rank");
    // Pruning what never held the title reports no change.
    let pruned = store
        .secure_prune_app_events_before(GROUP, 31, LOCAL, &no_mentions)
        .unwrap();
    assert!(!pruned.agent_session_changed, "{pruned:?}");
    assert_eq!(
        row.last_message.as_ref().map(|m| m.message_id_hex.as_str()),
        Some("m1")
    );
    assert_rebuild_agrees(&store, &row);
}

#[test]
fn a_blocked_agents_title_is_hidden_on_rows_and_presentation_input() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Secret"));
    let set_blocked = |blocked: bool| {
        let conn = store.lock().unwrap();
        let sql = if blocked {
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 0)"
        } else {
            "DELETE FROM user_blocks WHERE public_key = ?1"
        };
        conn.execute(sql, [AGENT_A]).unwrap();
    };
    let input_title = || {
        store
            .chat_presentation_input(GROUP)
            .unwrap()
            .expect("presentation input")
            .agent_session
            .map(|session| session.title)
    };
    assert_eq!(input_title().as_deref(), Some("Secret"));

    set_blocked(true);
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );
    assert_eq!(input_title(), None);

    set_blocked(false);
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Secret", 100, AGENT_A))
    );
    assert_eq!(input_title().as_deref(), Some("Secret"));
}

#[test]
fn an_edit_refreshes_only_its_own_groups_row() {
    const OTHER: &str = "22";
    let store = store_with_row();
    let mut other = group();
    other.group_id_hex = OTHER.to_owned();
    store
        .save_account_projection_state(
            &StoredAccountState {
                label: "alice".to_owned(),
                groups: vec![group(), other],
                ..StoredAccountState::default()
            },
            256,
            MAX_FUTURE_SKEW_SECS,
        )
        .unwrap();
    store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    let mut elsewhere = session(&id('9'), AGENT_B, 50, 1, "Elsewhere");
    elsewhere.group_id_hex = OTHER.to_owned();
    store.record_app_event(&elsewhere).unwrap();
    store
        .refresh_chat_list_row_for_messages(LOCAL, OTHER, &[id('9')], &no_mentions)
        .unwrap();
    let other_before = store.chat_list_row(OTHER).unwrap().unwrap();
    assert_eq!(
        other_before
            .agent_session
            .as_ref()
            .map(|s| s.title.as_str()),
        Some("Elsewhere")
    );

    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Here"));
    let row = apply(
        &store,
        &session_edit(&id('2'), &id('1'), AGENT_A, 110, 2, "Here renamed"),
    );
    assert_eq!(titled(&row), Some(("Here renamed", 100, AGENT_A)));
    assert_eq!(store.chat_list_row(OTHER).unwrap().unwrap(), other_before);
}

#[test]
fn a_title_leaves_the_avatar_and_title_fields_alone() {
    let store = store_with_row();
    let before = store.chat_list_row(GROUP).unwrap().unwrap();
    let after = apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Title"));
    assert!(after.agent_session.is_some());
    assert_eq!(after.avatar, before.avatar);
    assert_eq!(after.avatar_url, before.avatar_url);
    assert_eq!(after.title, before.title);
    assert_eq!(after.group_name, before.group_name);
}

/// An upgraded database: session items projected before the rank existed
/// and empty title columns.
fn forget_ranks_and_titles(store: &SqliteAppStorage) {
    store.restart_agent_session_backfill_for_test().unwrap();
}

fn backfill_until_done(store: &SqliteAppStorage) -> (usize, Vec<String>) {
    let (mut steps, mut changed) = (0, Vec::new());
    loop {
        let step = store.backfill_chat_list_agent_sessions().unwrap();
        steps += 1;
        changed.extend(step.changed_groups);
        if !step.more {
            return (steps, changed);
        }
        assert!(steps < 100, "the backfill must finish");
    }
}

fn backfill_ready(store: &SqliteAppStorage) -> i64 {
    store
        .lock()
        .unwrap()
        .query_row(
            "SELECT agent_sessions_ready FROM chat_list_agent_session_backfill WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn agent_session_backfill_fills_rows_once_without_a_rebuild() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Older"));
    apply(&store, &session(&id('2'), AGENT_A, 200, 1, "Renamed later"));
    // The edit moves the older session in front, so the rank must come from
    // the edit's time, not the item's own.
    apply(
        &store,
        &session_edit(&id('3'), &id('1'), AGENT_A, 300, 2, "Kept"),
    );
    forget_ranks_and_titles(&store);
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );
    assert_eq!(backfill_until_done(&store), (1, vec![GROUP.to_owned()]));
    assert_eq!(backfill_ready(&store), 1);
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Kept", 100, AGENT_A))
    );

    // A filled database is left alone.
    store
        .lock()
        .unwrap()
        .execute_batch("UPDATE chat_list_rows SET agent_session_title = 'untouched'")
        .unwrap();
    assert_eq!(
        store.backfill_chat_list_agent_sessions().unwrap(),
        crate::AgentSessionBackfillStep::default()
    );
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("untouched", 100, AGENT_A))
    );
}

#[test]
fn agent_session_backfill_fills_rows_behind_an_older_projection() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Kept"));
    // An upgrade from a chat list older than cache version 5 is filled too,
    // and the full rebuild that chat list needs is left to `install_caches`.
    forget_ranks_and_titles(&store);
    store
        .lock()
        .unwrap()
        .execute_batch(
            "INSERT INTO cache_schema_versions (cache, version) VALUES ('chat_list', 3)
             ON CONFLICT(cache) DO UPDATE SET version = 3",
        )
        .unwrap();
    assert_eq!(backfill_until_done(&store), (1, vec![GROUP.to_owned()]));
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Kept", 100, AGENT_A))
    );
    assert_eq!(backfill_ready(&store), 1);
}

/// Each step reads a bounded slice of the timeline and resumes where the
/// last one stopped. A backfilled rank is display-only, so it marks no row
/// for an unread recount.
#[test]
fn agent_session_backfill_resumes_across_bounded_steps() {
    let store = store_with_row();
    // Six hundred rows sort before the session item, more than one step reads.
    store
        .lock()
        .unwrap()
        .execute(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < 600)
             INSERT INTO message_timeline(group_id_hex, message_id_hex, direction, sender,
                 plaintext, kind, tags_json, timeline_at, received_at, reactions_json)
             SELECT ?1, printf('0%063d', x), 'received', 'cc', 'text', 9, '[]', x, x, '{}'
             FROM n",
            [GROUP],
        )
        .unwrap();
    apply(&store, &session(&id('1'), AGENT_A, 700, 1, "Last"));
    forget_ranks_and_titles(&store);
    store
        .lock()
        .unwrap()
        .execute_batch("DELETE FROM chat_list_unread_dirty_messages")
        .unwrap();

    let first = store.backfill_chat_list_agent_sessions().unwrap();
    assert_eq!(
        first,
        crate::AgentSessionBackfillStep {
            changed_groups: Vec::new(),
            more: true
        }
    );
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );
    assert_eq!(backfill_ready(&store), 0);
    // The next step resumes from the stored cursor.
    assert_eq!(backfill_until_done(&store), (1, vec![GROUP.to_owned()]));
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Last", 700, AGENT_A))
    );
    let dirty: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM chat_list_unread_dirty_messages",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(dirty, 0);
}

/// Plain timeline rows in `GROUP` whose message ids sort between the session
/// items the tests use (`1…` and `3…`), so a backfill step boundary falls
/// between them.
fn insert_filler_rows(store: &SqliteAppStorage, count: i64) {
    store
        .lock()
        .unwrap()
        .execute(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < ?2)
             INSERT INTO message_timeline(group_id_hex, message_id_hex, direction, sender,
                 plaintext, kind, tags_json, timeline_at, received_at, reactions_json)
             SELECT ?1, printf('2%063d', x), 'received', 'cc', 'text', 9, '[]', 50, 50, '{}'
             FROM n",
            params![GROUP, count],
        )
        .unwrap();
}

fn untitled_session(message_id: &str, at: u64) -> StoredAppEvent {
    app_event(
        message_id,
        AGENT_B,
        at,
        cgka_traits::MARMOT_APP_EVENT_KIND_AGENT_ITEM,
        item_tags(1, r#"{"type":"session","body":{}}"#),
    )
}

/// mdk#3892: an older titled session ranked in one backfill step and the
/// newer untitled one left for the next must never show the older title.
/// The group shows no title until the cursor has passed it, through a full
/// rebuild, new activity and a prune in between, and then shows the newest
/// session's: none.
#[test]
fn a_group_split_across_backfill_steps_shows_no_partial_winner() {
    let store = store_with_row();
    apply(&store, &chat("m0", REMOTE, 10, "early"));
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Old title"));
    insert_filler_rows(&store, 600);
    let row = apply(&store, &untitled_session(&id('3'), 200));
    assert_eq!(row.agent_session, None);
    forget_ranks_and_titles(&store);
    let rank = |message_id: &str| -> Option<i64> {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT ranked_at FROM chat_list_agent_session_ranks
                 WHERE group_id_hex = ?1 AND message_id_hex = ?2",
                [GROUP, message_id],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    };

    // The first step ranks the titled item and stops among the filler rows.
    let first = store.backfill_chat_list_agent_sessions().unwrap();
    assert_eq!(
        first,
        crate::AgentSessionBackfillStep {
            changed_groups: Vec::new(),
            more: true
        }
    );
    assert_eq!((rank(&id('1')), rank(&id('3'))), (Some(100), None));
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );

    // Nothing else that refreshes the row may pick the partial winner: not
    // a regular refresh, nor the chat-list cache rebuild an older chat list
    // gets at open.
    store.refresh_chat_list_rows(LOCAL, &no_mentions).unwrap();
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );
    force_cache_rebuild(&store, "chat_list");
    assert_eq!(backfill_ready(&store), 0);
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );
    assert_eq!(
        apply(&store, &chat("m1", REMOTE, 300, "new")).agent_session,
        None
    );
    let pruned = store
        .secure_prune_app_events_before(GROUP, 20, LOCAL, &no_mentions)
        .unwrap();
    assert_eq!(pruned.pruned_messages, 1);
    assert!(!pruned.agent_session_changed);
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );

    // The last step ranks the newest session, which has no title. The row
    // now records that session as its source, so the group is reported.
    assert_eq!(backfill_until_done(&store), (1, vec![GROUP.to_owned()]));
    assert_eq!(rank(&id('3')), Some(200));
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );
    assert_eq!(backfill_ready(&store), 1);
}

/// Forget a cache's installed version and install the caches, as an account
/// open after that cache's version bump does.
fn force_cache_rebuild(store: &SqliteAppStorage, cache: &str) {
    store
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM cache_schema_versions WHERE cache = ?1",
            [cache],
        )
        .unwrap();
    store
        .install_caches(&crate::app::caches::CacheRebuildContext {
            local_account_id_hex: LOCAL,
            mention_classifier: &no_mentions,
        })
        .unwrap();
}

fn force_timeline_cache_rebuild(store: &SqliteAppStorage) {
    force_cache_rebuild(store, "timeline");
}

/// A timeline cache rebuild during the upgrade backfill, with an older titled
/// session ranked and the newer one not, rewrites every rank and ends the
/// backfill: the row shows the newest session's title, never the older one.
#[test]
fn a_timeline_cache_rebuild_mid_backfill_shows_the_newest_title() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Old title"));
    insert_filler_rows(&store, 600);
    apply(&store, &session(&id('3'), AGENT_B, 200, 1, "New title"));
    forget_ranks_and_titles(&store);
    assert!(store.backfill_chat_list_agent_sessions().unwrap().more);
    assert_eq!(rank_count(&store), 1, "only the older session is ranked");
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );

    force_timeline_cache_rebuild(&store);
    assert_eq!(rank_count(&store), 2);
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("New title", 200, AGENT_B))
    );
    assert_eq!(backfill_ready(&store), 1);
    assert_eq!(
        store.backfill_chat_list_agent_sessions().unwrap(),
        crate::AgentSessionBackfillStep::default()
    );
}

/// A rebuild after the backfill finished gives back the same ranks and title,
/// and a rank whose timeline row is gone never wins.
#[test]
fn a_timeline_cache_rebuild_keeps_ranks_and_drops_stale_ones() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Kept"));
    apply(&store, &session(&id('3'), AGENT_B, 200, 1, "Newest"));
    let ranks = |store: &SqliteAppStorage| {
        store
            .lock()
            .unwrap()
            .prepare("SELECT message_id_hex, ranked_at FROM chat_list_agent_session_ranks")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let before = ranks(&store);
    assert_eq!(before.len(), 2);
    // A timeline row deleted with foreign keys off leaves its rank behind.
    {
        let conn = store.lock().unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        conn.execute(
            "DELETE FROM message_timeline WHERE group_id_hex = ?1 AND message_id_hex = ?2",
            params![GROUP, id('3')],
        )
        .unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        assert!(crate::app::chat_list::refresh_agent_session_tx(&conn, GROUP).unwrap());
    }
    assert_eq!(ranks(&store), before);
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Kept", 100, AGENT_A))
    );

    force_timeline_cache_rebuild(&store);
    assert_eq!(ranks(&store), before);
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Newest", 200, AGENT_B))
    );
}

/// next step, which reads none of its rows, completes it and reports it.
#[test]
fn a_group_ending_on_a_step_boundary_gets_its_title_in_the_next_step() {
    let store = store_with_row();
    apply(&store, &session(&id('1'), AGENT_A, 100, 1, "Kept"));
    insert_filler_rows(&store, 499);
    let rows: i64 = store
        .lock()
        .unwrap()
        .query_row("SELECT count(*) FROM message_timeline", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        rows,
        super::super::agent_session::AGENT_SESSION_BACKFILL_BATCH
    );
    forget_ranks_and_titles(&store);
    let first = store.backfill_chat_list_agent_sessions().unwrap();
    assert!(first.more && first.changed_groups.is_empty(), "{first:?}");
    assert_eq!(
        store.chat_list_row(GROUP).unwrap().unwrap().agent_session,
        None
    );
    assert_eq!(backfill_until_done(&store), (1, vec![GROUP.to_owned()]));
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Kept", 100, AGENT_A))
    );
}

/// The item type is matched on the decoded `fields` value, so a `session`
/// type spelled with a JSON escape ranks and titles exactly like the plain
/// spelling, through both the projection and the upgrade backfill.
#[test]
fn an_escaped_session_type_counts_like_the_plain_one() {
    let store = store_with_row();
    let plain = session(&id('1'), AGENT_A, 100, 1, "Plain");
    let escaped = app_event(
        &id('2'),
        AGENT_B,
        200,
        cgka_traits::MARMOT_APP_EVENT_KIND_AGENT_ITEM,
        item_tags(1, r#"{"type":"sess\u0069on","body":{"title":"Escaped"}}"#),
    );
    assert_eq!(
        titled(&apply(&store, &plain)),
        Some(("Plain", 100, AGENT_A))
    );
    let row = apply(&store, &escaped);
    assert_eq!(titled(&row), Some(("Escaped", 200, AGENT_B)));
    let ranks = store
        .lock()
        .unwrap()
        .prepare(
            "SELECT ranks.ranked_at FROM message_timeline AS item
             LEFT JOIN chat_list_agent_session_ranks AS ranks
               ON ranks.group_id_hex = item.group_id_hex AND ranks.message_id_hex = item.message_id_hex
             WHERE item.group_id_hex = ?1 AND item.kind = 1201 ORDER BY item.message_id_hex",
        )
        .unwrap()
        .query_map([GROUP], |row| row.get::<_, Option<i64>>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(ranks, [Some(100), Some(200)]);
    assert_rebuild_agrees(&store, &row);

    forget_ranks_and_titles(&store);
    backfill_until_done(&store);
    assert_eq!(
        titled(&store.chat_list_row(GROUP).unwrap().unwrap()),
        Some(("Escaped", 200, AGENT_B))
    );
}

#[test]
fn only_a_title_change_is_reported_as_such() {
    let store = store_with_row();
    let changed = |store: &SqliteAppStorage, event: &StoredAppEvent| {
        store.record_app_event(event).unwrap();
        let (_, _, only_session) = store
            .refresh_chat_list_row_for_messages_with_content_change(
                LOCAL,
                GROUP,
                std::slice::from_ref(&event.message_id_hex),
                &no_mentions,
            )
            .unwrap();
        only_session
    };
    assert!(changed(&store, &session(&id('1'), AGENT_A, 100, 1, "T")));
    assert!(!changed(&store, &chat("m1", REMOTE, 200, "hello")));
}

#[test]
fn session_lookup_is_one_ordered_index_probe() {
    let store = store_with_row();
    let conn = store.lock().unwrap();
    let plan = conn
        .prepare(&format!(
            "EXPLAIN QUERY PLAN {}",
            super::super::agent_session::LATEST_SESSION_SQL
        ))
        .unwrap()
        .query_map([GROUP], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join("\n");
    assert!(plan.contains("idx_chat_list_agent_session_ranks"), "{plan}");
    assert!(!plan.contains("TEMP B-TREE"), "{plan}");
}

/// Recomputing a group's title reads its top-ranked session item and nothing
/// else: the work is the same with 64 or 1024 sessions, each with an edit.
#[test]
fn the_title_refresh_work_stays_flat_as_sessions_grow() {
    use crate::base::query_work_test_support::{QUERY_MEASUREMENT, measure};
    let _measurement = QUERY_MEASUREMENT.lock().unwrap();
    let mut previous = None;
    for count in [64_u64, 1024] {
        let account = setup_store();
        let store = account.app_storage();
        store
            .refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
            .unwrap();
        for n in 0..count {
            let item = format!("{:064x}", 2 * n + 1);
            store
                .record_app_event(&session(&item, AGENT_A, 10 + n, 1, &format!("S{n}")))
                .unwrap();
            store
                .record_app_event(&session_edit(
                    &format!("{:064x}", 2 * n + 2),
                    &item,
                    AGENT_A,
                    10 + n,
                    2,
                    &format!("S{n} renamed"),
                ))
                .unwrap();
        }
        let (changed, work) = measure(&account, || {
            let conn = store.lock().unwrap();
            super::super::agent_session::refresh_agent_session_tx(&conn, GROUP).unwrap()
        });
        assert!(changed);
        assert_eq!(
            store
                .chat_list_row(GROUP)
                .unwrap()
                .unwrap()
                .agent_session
                .map(|session| session.title),
            Some(format!("S{} renamed", count - 1))
        );
        assert!(work < 200, "{count} sessions: {work} steps");
        if let Some(previous) = previous.replace(work) {
            assert_eq!(work, previous, "title work must not grow with sessions");
        }
    }
}

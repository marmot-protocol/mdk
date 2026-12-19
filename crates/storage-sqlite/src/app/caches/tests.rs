use super::{CACHES, CHAT_LIST, CacheRebuildContext, CacheSchema, TIMELINE, install};
use crate::app::timeline::StoredAppEvent;
use crate::base::connection::strict_storage_test_enabled;
use crate::base::table_owners::{TABLE_OWNERS, TableClass};
use crate::{SqliteAccountStorage, SqliteStorageOptions};
use cgka_traits::app_event::{
    EVENT_REF_TAG, MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_DELETE,
    MARMOT_APP_EVENT_KIND_REACTION,
};
use cgka_traits::storage::StorageError;
use rusqlite::Connection;
use rusqlite::types::Value;
use std::collections::BTreeSet;

const FIXTURES: &[(&str, &str)] = &[
    (
        "v0.10.4",
        include_str!("../../../fixtures/account-v0.10.4.sql"),
    ),
    (
        "v0.14.0",
        include_str!("../../../fixtures/account-v0.14.0.sql"),
    ),
    (
        "v0.17.0",
        include_str!("../../../fixtures/account-v0.17.0.sql"),
    ),
    (
        "v0.19.0",
        include_str!("../../../fixtures/account-v0.19.0.sql"),
    ),
];

/// The rows the caches' rebuilds write, which a forced rebuild must leave
/// equal. `chat_list_rows` leaves out `updated_at`, the time of the write.
const REBUILT_ROWS: &[&str] = &[
    "SELECT * FROM message_timeline",
    "SELECT * FROM attachment_history",
    "SELECT * FROM chat_list_navigation_meta",
    "SELECT * FROM chat_list_unread_dirty_messages",
    "SELECT * FROM chat_list_unread_messages",
    "SELECT * FROM chat_list_unread_ready_groups",
];

fn no_mentions(_: &str, _: &[Vec<String>]) -> bool {
    false
}

fn context() -> CacheRebuildContext<'static> {
    CacheRebuildContext {
        local_account_id_hex: "aa",
        mention_classifier: &no_mentions,
    }
}

fn migrate(conn: Connection) -> SqliteAccountStorage {
    let options = SqliteStorageOptions {
        cipher_memory_security: strict_storage_test_enabled(),
        ..SqliteStorageOptions::default()
    };
    SqliteAccountStorage::from_connection_with_options(conn, options).unwrap()
}

/// Migrate and install the caches, as an account open does.
fn open(conn: Connection) -> SqliteAccountStorage {
    let store = migrate(conn);
    store.app_storage().install_caches(&context()).unwrap();
    store
}

fn fresh() -> SqliteAccountStorage {
    let store = SqliteAccountStorage::in_memory().unwrap();
    store.app_storage().install_caches(&context()).unwrap();
    store
}

/// The persistent schema and this connection's TEMP triggers, which a drop
/// of their table removes too.
fn schema(store: &SqliteAccountStorage) -> Vec<Vec<Value>> {
    rows(
        store,
        "SELECT 'main', type, name, tbl_name, sql FROM sqlite_master
         UNION ALL SELECT 'temp', type, name, tbl_name, sql FROM sqlite_temp_master",
    )
}

fn rows(store: &SqliteAccountStorage, sql: &str) -> Vec<Vec<Value>> {
    let conn = store.lock().unwrap();
    let mut statement = conn.prepare(sql).unwrap();
    let width = statement.column_count();
    let mut rows: Vec<Vec<Value>> = statement
        .query_map([], |row| (0..width).map(|index| row.get(index)).collect())
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    // `Value` has no order; its debug text gives one that ignores row order.
    rows.sort_by_cached_key(|row| format!("{row:?}"));
    rows
}

fn table_rows(store: &SqliteAccountStorage) -> Vec<Vec<Vec<Value>>> {
    let chat_list_columns = rows(
        store,
        "SELECT name FROM pragma_table_info('chat_list_rows') WHERE name != 'updated_at'",
    )
    .into_iter()
    .map(|row| match &row[0] {
        Value::Text(name) => name.clone(),
        other => panic!("unexpected column {other:?}"),
    })
    .collect::<Vec<_>>()
    .join(", ");
    REBUILT_ROWS
        .iter()
        .map(|sql| rows(store, sql))
        .chain([rows(
            store,
            &format!("SELECT {chat_list_columns} FROM chat_list_rows"),
        )])
        .collect()
}

fn installed_version(store: &SqliteAccountStorage, cache: &str) -> Option<i64> {
    let conn = store.lock().unwrap();
    rusqlite::OptionalExtension::optional(conn.query_row(
        "SELECT version FROM cache_schema_versions WHERE cache = ?1",
        [cache],
        |row| row.get(0),
    ))
    .unwrap()
}

/// Forget every cache's installed version, so the next install rebuilds them.
fn force_rebuild(store: &SqliteAccountStorage) {
    store
        .lock()
        .unwrap()
        .execute("DELETE FROM cache_schema_versions", [])
        .unwrap();
    store.app_storage().install_caches(&context()).unwrap();
    for cache in CACHES {
        assert_eq!(installed_version(store, cache.name), Some(cache.version));
    }
}

/// A timeline row with no event behind it: a rebuild deletes it.
fn insert_unsourced_row(conn: &Connection) {
    conn.execute(
        "INSERT INTO message_timeline (group_id_hex, message_id_hex, direction, sender,
                 plaintext, kind, tags_json, timeline_at, received_at, reactions_json)
             VALUES ('aa', 'unsourced', 'received', 'alice', 'kept', 9, '[]', 1, 1, '[]')",
        [],
    )
    .unwrap();
}

fn has_unsourced_row(store: &SqliteAccountStorage) -> bool {
    !rows(
        store,
        "SELECT 1 FROM message_timeline WHERE message_id_hex = 'unsourced'",
    )
    .is_empty()
}

fn event(id: &str, kind: u64, at: u64, plaintext: &str, tags: Vec<Vec<String>>) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: "11".repeat(32),
        message_id_hex: id.to_owned(),
        source_message_id_hex: Some(format!("source-{id}")),
        source_epoch: Some(3),
        direction: "received".to_owned(),
        sender: "alice".to_owned(),
        plaintext: plaintext.to_owned(),
        kind,
        tags,
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

fn refers_to(target: &str) -> Vec<Vec<String>> {
    vec![vec![EVENT_REF_TAG.to_owned(), target.to_owned()]]
}

#[test]
fn every_cache_table_is_in_exactly_one_cache() {
    let classed: BTreeSet<&str> = TABLE_OWNERS
        .iter()
        .filter(|(.., class)| *class == TableClass::Cache)
        .map(|(table, ..)| *table)
        .collect();
    let registered: Vec<&str> = CACHES
        .iter()
        .flat_map(|cache| cache.tables.iter().copied())
        .collect();
    let distinct: BTreeSet<&str> = registered.iter().copied().collect();
    assert_eq!(distinct.len(), registered.len(), "a table is in two caches");
    assert_eq!(
        distinct, classed,
        "the Cache tables of src/base/table_owners.rs must be the tables of CACHES"
    );
}

/// Each cache's DDL recreates exactly the shape the migrations leave, which a
/// database adopts without a rebuild: compared before any install.
#[test]
fn a_forced_cache_rebuild_recreates_the_migrated_schema() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let migrated = schema(&store);
    force_rebuild(&store);
    assert_eq!(schema(&store), migrated);
}

/// A real writer's history, rebuilt, gives back the rows the projector and
/// the migrations wrote.
#[test]
fn a_forced_cache_rebuild_keeps_every_fixture_row() {
    for (release, fixture) in FIXTURES {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(fixture).unwrap();
        let store = open(conn);
        // Settle the dirty unread marks the fixture left, which a rebuild
        // clears.
        store
            .app_storage()
            .ensure_chat_list_rows("aa", &no_mentions)
            .unwrap();
        let before = table_rows(&store);
        assert!(!before[0].is_empty(), "{release} has no timeline rows");
        force_rebuild(&store);
        assert_eq!(table_rows(&store), before, "{release}");
    }
}

#[test]
fn a_forced_cache_rebuild_keeps_media_reactions_and_deletions() {
    let store = fresh();
    let app = store.app_storage();
    let imeta = |n: usize| {
        vec![
            "imeta".to_owned(),
            format!("url https://example.com/{n}.png"),
            "m image/png".to_owned(),
        ]
    };
    for event in [
        event(
            "album",
            MARMOT_APP_EVENT_KIND_CHAT,
            1,
            "two",
            vec![imeta(1), imeta(2)],
        ),
        event(
            "photo",
            MARMOT_APP_EVENT_KIND_CHAT,
            2,
            "one",
            vec![imeta(3)],
        ),
        event(
            "plus",
            MARMOT_APP_EVENT_KIND_REACTION,
            3,
            "+",
            refers_to("album"),
        ),
        event(
            "gone",
            MARMOT_APP_EVENT_KIND_DELETE,
            4,
            "",
            refers_to("photo"),
        ),
    ] {
        app.record_app_event(&event).unwrap();
    }
    let before = table_rows(&store);
    assert_eq!(
        before[1].len(),
        2,
        "the album's two slots are in the history"
    );
    force_rebuild(&store);
    assert_eq!(table_rows(&store), before);
}

#[test]
fn an_existing_database_adopts_its_timeline_without_a_rebuild() {
    let mut conn = Connection::open_in_memory().unwrap();
    crate::base::migrations::run_through(&mut conn, 241).unwrap();
    insert_unsourced_row(&conn);
    let store = migrate(conn);
    assert_eq!(installed_version(&store, "timeline"), Some(1));
    let version_one = CacheSchema {
        version: 1,
        ..TIMELINE
    };
    install(&store.app_storage(), &[version_one], &context()).unwrap();
    assert!(has_unsourced_row(&store));
}

#[test]
fn a_failed_cache_rebuild_keeps_the_old_tables_and_version() {
    fn fail(
        _: &Connection,
        _: &CacheRebuildContext<'_>,
    ) -> cgka_traits::storage::StorageResult<()> {
        Err(StorageError::Backend("rebuild failed".to_owned()))
    }
    let store = fresh();
    insert_unsourced_row(&store.lock().unwrap());
    let schema_before = schema(&store);
    let bumped = CacheSchema {
        version: TIMELINE.version + 1,
        rebuild: fail,
        ..TIMELINE
    };
    let err = install(&store.app_storage(), &[bumped], &context()).unwrap_err();
    assert!(matches!(&err, StorageError::Backend(reason) if reason == "rebuild failed"));
    assert!(has_unsourced_row(&store));
    assert_eq!(
        installed_version(&store, "timeline"),
        Some(TIMELINE.version)
    );
    assert_eq!(schema(&store), schema_before);
}

/// The chat list's order, as its pages read it, and when each row was last
/// written, which a rebuild moves to now.
fn chat_order(conn: &Connection) -> Vec<(String, i64, i64)> {
    conn.prepare(
        "SELECT group_id_hex, activity_sort_at, updated_at FROM chat_list_rows
         ORDER BY list_scope, list_pin_section, list_pin_order, list_activity_order, group_id_hex",
    )
    .unwrap()
    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// A database whose chat list is at the current version keeps every chat's
/// place: the upgrade moves the anchors and adopts the tables. One built at an
/// older version is rebuilt at its first open, as its first chat-list read
/// rebuilt it before (v0.17.0's thread reply then counts as activity), and
/// ends at the current version.
#[test]
fn an_existing_database_keeps_its_chat_order_through_the_upgrade() {
    let mut adopted = 0;
    for (release, fixture) in FIXTURES {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(fixture).unwrap();
        crate::base::migrations::run_through(&mut conn, 242).unwrap();
        let before = chat_order(&conn);
        assert!(!before.is_empty(), "{release} has no chats");
        let built_at: i64 = conn
            .query_row(
                "SELECT mention_counts_version FROM chat_list_projection_meta",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let store = open(conn);
        if built_at == CHAT_LIST.version {
            assert_eq!(chat_order(&store.lock().unwrap()), before, "{release}");
            adopted += 1;
        }
        assert_eq!(
            installed_version(&store, CHAT_LIST.name),
            Some(CHAT_LIST.version),
            "{release}"
        );
    }
    assert!(adopted > 0, "no fixture holds a current chat list");
}

#[test]
fn stitched_reinit_lineage_forced_rebuild_preserves_timeline_and_chat_list_rows() {
    use cgka_traits::app_event::{
        MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_DELETE, MARMOT_APP_EVENT_KIND_REACTION,
    };
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = fresh();
    let app = store.app_storage();
    let g1 = "01".repeat(16);
    let g2 = "02".repeat(16);
    for g in [&g1, &g2] {
        store
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES ('{g}', '', 'member', 10);
                 INSERT INTO chat_list_rows(group_id_hex, updated_at)
                 VALUES ('{g}', 10);"
            ))
            .unwrap();
    }
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(3),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(15),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(20).unwrap();

    app.record_app_event(&StoredAppEvent {
        group_id_hex: g1.clone(),
        recorded_at: 10,
        received_at: 10,
        source_epoch: Some(1),
        ..event(
            "g1-m1",
            MARMOT_APP_EVENT_KIND_CHAT,
            10,
            "origin",
            Vec::new(),
        )
    })
    .unwrap();
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g2.clone(),
        recorded_at: 20,
        received_at: 20,
        source_epoch: Some(1),
        ..event(
            "g2-react",
            MARMOT_APP_EVENT_KIND_REACTION,
            20,
            "+1",
            refers_to("g1-m1"),
        )
    })
    .unwrap();
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g2.clone(),
        recorded_at: 25,
        received_at: 25,
        source_epoch: Some(1),
        ..event("g2-m2", MARMOT_APP_EVENT_KIND_CHAT, 25, "after", Vec::new())
    })
    .unwrap();
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g2.clone(),
        recorded_at: 30,
        received_at: 30,
        source_epoch: Some(1),
        ..event(
            "g2-del",
            MARMOT_APP_EVENT_KIND_DELETE,
            30,
            "",
            refers_to("g1-m1"),
        )
    })
    .unwrap();

    // Prime unread/navigation projections before forced cache rebuild.
    app.refresh_chat_list_rows("alice", &no_mentions).unwrap();
    let before = table_rows(&store);

    force_rebuild(&store);

    assert_eq!(table_rows(&store), before);
    let head = app
        .chat_list_row(&g2)
        .unwrap()
        .expect("head row exists after rebuild");
    assert_eq!(
        head.last_message
            .as_ref()
            .map(|p| p.message_id_hex.as_str()),
        Some("g2-m2")
    );
    let visible_ids: Vec<String> = app
        .chat_list_rows(crate::ChatListQuery {
            include_archived: true,
        })
        .unwrap()
        .into_iter()
        .map(|row| row.group_id_hex)
        .collect();
    assert_eq!(visible_ids, vec![g2]);
}

#[test]
fn stitched_reinit_lineage_forced_rebuild_preserves_quiet_head_predecessor_history() {
    use cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT;
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = fresh();
    let app = store.app_storage();
    let g1 = "11".repeat(16);
    let g2 = "12".repeat(16);
    for g in [&g1, &g2] {
        store
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, updated_at)
                 VALUES ('{g}', '', 'member', 10);
                 INSERT INTO chat_list_rows(group_id_hex, updated_at)
                 VALUES ('{g}', 10);"
            ))
            .unwrap();
    }
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&g1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&g2).unwrap()),
            old_group_epoch: EpochId(2),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(15),
        })
        .unwrap();
    store.stitch_all_pending_reinit_continuity(20).unwrap();

    // Only G1 has events; head G2 is quiet (0 rows in app_events).
    app.record_app_event(&StoredAppEvent {
        group_id_hex: g1.clone(),
        recorded_at: 10,
        received_at: 10,
        source_epoch: Some(1),
        ..event(
            "quiet-g1-m1",
            MARMOT_APP_EVENT_KIND_CHAT,
            10,
            "quiet chain history",
            Vec::new(),
        )
    })
    .unwrap();
    app.refresh_chat_list_rows("alice", &no_mentions).unwrap();
    let before = table_rows(&store);

    force_rebuild(&store);

    assert_eq!(table_rows(&store), before);
    let timeline = app
        .message_timeline(crate::TimelineMessageQuery {
            group_id_hex: Some(g2.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(timeline.messages.len(), 1);
    assert_eq!(timeline.messages[0].message_id_hex, "quiet-g1-m1");
    assert_eq!(timeline.messages[0].group_id_hex, g2);
}

#[test]
fn reopen_reprojects_preexisting_stitched_reinit_chains_once_without_touching_other_groups() {
    use crate::SqlCipherKey;
    use cgka_traits::MARMOT_APP_EVENT_KIND_POLL;
    use cgka_traits::app_event::{
        MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_EDIT, QUOTE_REF_TAG,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite3");
    let key = SqlCipherKey::new("reinit-caches-reopen-key").unwrap();
    let options = SqliteStorageOptions {
        cipher_memory_security: strict_storage_test_enabled(),
        ..SqliteStorageOptions::default()
    };
    let g1 = "21".repeat(16);
    let g2 = "22".repeat(16);
    let unrelated = "29".repeat(16);
    let imeta_tag = vec![
        "imeta".to_owned(),
        "url https://example.com/photo.bin".to_owned(),
        "m image/png".to_owned(),
        format!("x {}", "ab".repeat(32)),
    ];
    let mut poll_tags = cgka_traits::poll_tags(
        85,
        "Drink?",
        &["Tea".to_owned(), "Coffee".to_owned()],
        cgka_traits::PollType::SingleChoice,
        None,
    )
    .unwrap();
    poll_tags.push(vec!["p".to_owned(), "bob".to_owned()]);
    let reply_tags = vec![
        vec![QUOTE_REF_TAG.to_owned(), "m1".to_owned()],
        vec!["p".to_owned(), "bob".to_owned()],
    ];

    {
        let store = SqliteAccountStorage::open_encrypted_with_options(&path, &key, options.clone())
            .unwrap();
        let app = store.app_storage();

        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, reinitialized, updated_at) VALUES
                    ('{g1}', '', 'member', 0, 100),
                    ('{g2}', '', 'member', 0, 200),
                    ('{unrelated}', '', 'member', 0, 50);
                 INSERT INTO chat_list_rows(group_id_hex, list_scope, updated_at) VALUES
                    ('{g1}', 0, 100),
                    ('{g2}', 0, 200),
                    ('{unrelated}', 0, 50);"
            ))
            .unwrap();
        }

        // Record G1 media, poll, root, chat replies, and G2 cross-hop edits + reaction before
        // continuity exists, matching a pre-2.3b-3b database where G2 modifiers never projected
        // onto G1.
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g1.clone(),
            ..event(
                "m_media",
                MARMOT_APP_EVENT_KIND_CHAT,
                80,
                "photo",
                vec![imeta_tag.clone()],
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g1.clone(),
            ..event(
                "m_poll",
                MARMOT_APP_EVENT_KIND_POLL,
                85,
                "Drink?",
                poll_tags.clone(),
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g1.clone(),
            ..event("m1", MARMOT_APP_EVENT_KIND_CHAT, 90, "original", Vec::new())
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g1.clone(),
            ..event(
                "m_reply_fallback",
                MARMOT_APP_EVENT_KIND_CHAT,
                95,
                "fallback reply",
                vec![vec![QUOTE_REF_TAG.to_owned(), "m1".to_owned()]],
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g1.clone(),
            ..event(
                "m_reply",
                MARMOT_APP_EVENT_KIND_CHAT,
                100,
                "original reply",
                reply_tags.clone(),
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g2.clone(),
            ..event(
                "e2",
                MARMOT_APP_EVENT_KIND_EDIT,
                200,
                "edited across hop",
                refers_to("m1"),
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g2.clone(),
            sender: "bob".to_owned(),
            ..event(
                "r2",
                MARMOT_APP_EVENT_KIND_REACTION,
                210,
                "+",
                refers_to("m1"),
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: g2.clone(),
            ..event(
                "e_reply",
                MARMOT_APP_EVENT_KIND_EDIT,
                220,
                "edited reply",
                refers_to("m_reply"),
            )
        })
        .unwrap();
        app.refresh_chat_list_rows("alice", &no_mentions).unwrap();

        // Simulate an already-stitched PR 2.3b-3a database without
        // `reinit_timeline_continuity`, damage source `tags_json` on `m_media`, `m_poll`,
        // `m_reply`, `m_reply_fallback`, and `r2` (and clear `message_timeline.tags_json` on
        // `m_reply_fallback` while keeping `reply_to_message_id_hex` intact), and add an
        // unsourced sentinel row on `unrelated`.
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "UPDATE account_groups SET reinitialized = 1 WHERE group_id_hex = '{g1}';
                 UPDATE chat_list_rows SET list_scope = 3, last_message_id_hex = NULL, last_message_preview = NULL
                 WHERE group_id_hex = '{g1}';
                 INSERT INTO app_group_reinit_continuity(predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
                 VALUES ('{g1}', '{g2}', 3, 33, 150);
                 UPDATE app_events SET tags_json = 'not-json'
                 WHERE (group_id_hex = '{g1}' AND message_id_hex IN ('m_media', 'm_poll', 'm_reply_fallback', 'm_reply'))
                    OR (group_id_hex = '{g2}' AND message_id_hex = 'r2');
                 UPDATE message_timeline SET tags_json = '[]'
                 WHERE group_id_hex = '{g1}' AND message_id_hex = 'm_reply_fallback';
                 INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex, source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at, received_at, reactions_json) VALUES
                    ('{unrelated}', 'keep-me', 'src-keep', 1, 'received', 'alice', 'untouched', 9, '[]', 50, 50, '{{}}');"
            ))
            .unwrap();
        }
        assert_eq!(
            app.timeline_message(&g2, "m1").unwrap().unwrap().plaintext,
            "original"
        );
        assert_eq!(
            app.timeline_message(&g1, "m_media").unwrap().unwrap().media,
            Some(serde_json::json!({ "imeta": [imeta_tag] }))
        );
    }

    // Reopen Session 2: automatic one-shot upgrade reprojects stitched chains and preserves
    // materialized attachment metadata, poll definitions, chat reply links, mentions, and
    // modifier edges despite damaged `app_events.tags_json`.
    {
        let store = SqliteAccountStorage::open_encrypted_with_options(&path, &key, options.clone())
            .unwrap();
        let app = store.app_storage();
        app.install_caches(&context()).unwrap();

        assert_eq!(
            installed_version(&store, "reinit_timeline_continuity"),
            Some(1)
        );
        let row = app
            .timeline_message(&g2, "m1")
            .unwrap()
            .expect("stitched root row present");
        assert_eq!(row.plaintext, "edited across hop");
        assert!(row.edit.is_some());
        assert_eq!(row.reactions.user_reactions.len(), 1);
        let media_row = app
            .timeline_message(&g2, "m_media")
            .unwrap()
            .expect("stitched media row present");
        assert_eq!(
            media_row.media,
            Some(serde_json::json!({ "imeta": [imeta_tag] }))
        );
        assert_eq!(media_row.tags, vec![imeta_tag]);
        let poll_row = app
            .timeline_message(&g2, "m_poll")
            .unwrap()
            .expect("stitched poll row present");
        assert_eq!(poll_row.tags, poll_tags);
        let poll = poll_row.poll.expect("poll definition survives repair");
        let option_labels: Vec<&str> = poll.options.iter().map(|opt| opt.label.as_str()).collect();
        assert_eq!(option_labels, ["Tea", "Coffee"]);
        let reply_row = app
            .timeline_message(&g2, "m_reply")
            .unwrap()
            .expect("stitched edited reply present");
        assert_eq!(reply_row.plaintext, "edited reply");
        assert!(reply_row.edit.is_some());
        assert_eq!(reply_row.reply_to_message_id_hex.as_deref(), Some("m1"));
        assert_eq!(
            reply_row
                .reply_preview
                .as_ref()
                .map(|preview| preview.plaintext.as_str()),
            Some("edited across hop")
        );
        assert_eq!(reply_row.tags, reply_tags);
        let fallback_reply_row = app
            .timeline_message(&g2, "m_reply_fallback")
            .unwrap()
            .expect("stitched fallback reply present");
        assert_eq!(
            fallback_reply_row.reply_to_message_id_hex.as_deref(),
            Some("m1")
        );
        assert_eq!(
            fallback_reply_row
                .reply_preview
                .as_ref()
                .map(|preview| preview.plaintext.as_str()),
            Some("edited across hop")
        );
        let head_preview = app.chat_list_row(&g2).unwrap().expect("head row exists");
        assert_eq!(
            head_preview
                .last_message
                .as_ref()
                .map(|p| p.plaintext.as_str()),
            Some("edited reply")
        );
        assert!(
            !rows(
                &store,
                &format!("SELECT 1 FROM message_timeline WHERE group_id_hex = '{unrelated}' AND message_id_hex = 'keep-me'")
            )
            .is_empty(),
            "unrelated non-ReInit group timeline must not be rebuilt on upgrade"
        );

        // Mutate projected plaintext before closing so Session 3 proves the persisted marker
        // prevents re-running the upgrade rebuild on subsequent reopens.
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE message_timeline SET plaintext = 'sentinel' WHERE group_id_hex = ?1 AND message_id_hex = 'm1'",
                [&g1],
            )
            .unwrap();
    }

    // Reopen Session 3: persisted `reinit_timeline_continuity` marker makes install a no-op.
    let store = SqliteAccountStorage::open_encrypted_with_options(&path, &key, options).unwrap();
    let app = store.app_storage();
    app.install_caches(&context()).unwrap();
    assert_eq!(
        app.timeline_message(&g2, "m1").unwrap().unwrap().plaintext,
        "sentinel"
    );
}

#[test]
fn reopen_repairs_phantom_group_system_unreads_once_without_touching_named_groups() {
    use crate::SqlCipherKey;
    use cgka_traits::app_event::{
        GROUP_SYSTEM_TYPE_ADMIN_ADDED, GROUP_SYSTEM_TYPE_TAG, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
    };
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite3");
    let key = SqlCipherKey::new("group-system-unread-repair-key").unwrap();
    let options = SqliteStorageOptions {
        cipher_memory_security: strict_storage_test_enabled(),
        ..SqliteStorageOptions::default()
    };
    let direct_chat = "31".repeat(16);
    let unaffected_direct = "35".repeat(16);
    let named = "32".repeat(16);
    let p1 = "33".repeat(16);
    let p2 = "34".repeat(16);
    let sys_tags = vec![vec![
        GROUP_SYSTEM_TYPE_TAG.to_owned(),
        GROUP_SYSTEM_TYPE_ADMIN_ADDED.to_owned(),
    ]];

    {
        let store = SqliteAccountStorage::open_encrypted_with_options(&path, &key, options.clone())
            .unwrap();
        let app = store.app_storage();
        app.install_caches(&context()).unwrap();
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, member_count, self_membership, updated_at) VALUES
                    ('{direct_chat}', '', '', 2, 'member', 100),
                    ('{unaffected_direct}', '', '', 2, 'member', 100),
                    ('{named}', '', 'Team', 2, 'member', 100),
                    ('{p1}', '', '', 2, 'member', 100),
                    ('{p2}', '', 'Migrated', 2, 'member', 100);
                 INSERT INTO chat_list_rows(group_id_hex, list_scope, updated_at) VALUES
                    ('{direct_chat}', 0, 100),
                    ('{unaffected_direct}', 0, 100),
                    ('{named}', 0, 100),
                    ('{p1}', 0, 100),
                    ('{p2}', 0, 100);
                 INSERT INTO conversation_read_state(group_id_hex, initialized_at, updated_at) VALUES
                    ('{direct_chat}', 1, 1),
                    ('{unaffected_direct}', 1, 1),
                    ('{named}', 1, 1),
                    ('{p2}', 1, 1);"
            ))
            .unwrap();
        }
        store
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: GroupId::new(hex::decode(&p1).unwrap()),
                successor_group_id: GroupId::new(hex::decode(&p2).unwrap()),
                old_group_epoch: EpochId(2),
                new_ciphersuite: 0x0021,
                authenticated_at: Timestamp(15),
            })
            .unwrap();
        store.stitch_all_pending_reinit_continuity(20).unwrap();

        app.record_app_event(&StoredAppEvent {
            group_id_hex: direct_chat.clone(),
            sender: "bob".to_owned(),
            ..event(
                "sys-direct",
                MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
                50,
                "bob added admin",
                sys_tags.clone(),
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: unaffected_direct.clone(),
            sender: "bob".to_owned(),
            ..event(
                "sys-unaffected",
                MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
                52,
                "bob added admin",
                sys_tags.clone(),
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: unaffected_direct.clone(),
            sender: "bob".to_owned(),
            ..event(
                "chat-unaffected",
                MARMOT_APP_EVENT_KIND_CHAT,
                55,
                "real unread",
                Vec::new(),
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: named.clone(),
            sender: "bob".to_owned(),
            ..event(
                "sys-named",
                MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
                60,
                "bob added admin",
                sys_tags.clone(),
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: p1.clone(),
            sender: "bob".to_owned(),
            ..event(
                "sys-p1",
                MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
                70,
                "bob added admin",
                sys_tags,
            )
        })
        .unwrap();
        app.record_app_event(&StoredAppEvent {
            group_id_hex: p2.clone(),
            sender: "bob".to_owned(),
            ..event(
                "chat-p2",
                MARMOT_APP_EVENT_KIND_CHAT,
                80,
                "hello",
                Vec::new(),
            )
        })
        .unwrap();
        app.refresh_chat_list_rows("aa", &no_mentions).unwrap();

        // Simulate a pre-fix upgraded database at `chat_list` v5 (without the
        // `group_system_unread_correlation` marker) holding phantom unread rows
        // produced by the old uncorrelated `account_groups` subquery.
        {
            let conn = store.lock().unwrap();
            conn.execute_batch(&format!(
                "DELETE FROM cache_schema_versions WHERE cache = 'group_system_unread_correlation';
                 INSERT OR REPLACE INTO chat_list_unread_messages(
                     group_id_hex, message_id_hex, mentions_local,
                     timeline_order_class, timeline_order_primary, timeline_order_phase, timeline_order_at
                 ) VALUES
                    ('{direct_chat}', 'sys-direct', 0, 1, 3, 1, 50),
                    ('{p2}', 'sys-p1', 0, 1, 3, 1, 70);
                 UPDATE chat_list_rows
                 SET unread_count = 1, first_unread_message_id_hex = 'sys-direct'
                 WHERE group_id_hex = '{direct_chat}';
                 UPDATE chat_list_rows
                 SET unread_count = 2, first_unread_message_id_hex = 'sys-p1'
                 WHERE group_id_hex = '{p2}';
                 UPDATE chat_list_rows
                 SET updated_at = 42
                 WHERE group_id_hex IN ('{named}', '{unaffected_direct}');"
            ))
            .unwrap();
        }
    }

    // Reopen Session 2: one-shot `install_caches` repair clears phantom unreads
    // on `direct_chat` and `p1 -> p2` without rebuilding unaffected `named`.
    {
        let store = SqliteAccountStorage::open_encrypted_with_options(&path, &key, options.clone())
            .unwrap();
        let app = store.app_storage();
        app.install_caches(&context()).unwrap();

        assert_eq!(
            installed_version(&store, "group_system_unread_correlation"),
            Some(1)
        );
        let direct_row = app
            .chat_list_row(&direct_chat)
            .unwrap()
            .expect("direct chat row exists");
        assert_eq!(direct_row.unread_count, 0);
        assert_eq!(direct_row.unread_mention_count, 0);
        assert_eq!(direct_row.first_unread_message_id_hex, None);
        assert!(
            rows(
                &store,
                &format!(
                    "SELECT message_id_hex FROM chat_list_unread_messages WHERE group_id_hex = '{direct_chat}'"
                )
            )
            .is_empty(),
            "phantom unread row must be removed from chat_list_unread_messages"
        );

        let p2_row = app.chat_list_row(&p2).unwrap().expect("p2 row exists");
        assert_eq!(p2_row.unread_count, 1);
        assert_eq!(
            p2_row.first_unread_message_id_hex.as_deref(),
            Some("chat-p2")
        );
        assert_eq!(
            rows(
                &store,
                &format!(
                    "SELECT message_id_hex FROM chat_list_unread_messages WHERE group_id_hex = '{p2}'"
                )
            ),
            vec![vec![Value::Text("chat-p2".to_owned())]],
            "stitched head must keep real unread chat message and drop phantom predecessor kind=1210"
        );

        let named_row = app
            .chat_list_row(&named)
            .unwrap()
            .expect("named row exists");
        assert_eq!(named_row.unread_count, 1);
        assert_eq!(
            named_row.first_unread_message_id_hex.as_deref(),
            Some("sys-named")
        );
        let named_updated_at: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT updated_at FROM chat_list_rows WHERE group_id_hex = ?1",
                [&named],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            named_updated_at, 42,
            "unaffected named group must not be rebuilt during one-shot unread repair"
        );

        let unaffected_row = app
            .chat_list_row(&unaffected_direct)
            .unwrap()
            .expect("unaffected direct chat row exists");
        assert_eq!(unaffected_row.unread_count, 1);
        assert_eq!(
            unaffected_row.first_unread_message_id_hex.as_deref(),
            Some("chat-unaffected")
        );
        let unaffected_updated_at: i64 = store
            .lock()
            .unwrap()
            .query_row(
                "SELECT updated_at FROM chat_list_rows WHERE group_id_hex = ?1",
                [&unaffected_direct],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            unaffected_updated_at, 42,
            "unaffected direct chat whose kind=1210 event is not in chat_list_unread_messages must not be rebuilt"
        );

        // Reseed a phantom unread row on `direct_chat` and stamp a sentinel
        // `updated_at` so Session 3 fails if the persisted marker check is
        // removed and the repair re-runs.
        store
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "INSERT OR REPLACE INTO chat_list_unread_messages(
                     group_id_hex, message_id_hex, mentions_local,
                     timeline_order_class, timeline_order_primary, timeline_order_phase, timeline_order_at
                 ) VALUES ('{direct_chat}', 'sys-direct', 0, 1, 3, 1, 50);
                 UPDATE chat_list_rows
                 SET unread_count = 1, first_unread_message_id_hex = 'sys-direct', updated_at = 77
                 WHERE group_id_hex = '{direct_chat}';"
            ))
            .unwrap();
    }

    // Reopen Session 3: persisted `group_system_unread_correlation` marker makes
    // install a no-op, leaving the reseeded sentinel intact.
    let store = SqliteAccountStorage::open_encrypted_with_options(&path, &key, options).unwrap();
    let app = store.app_storage();
    app.install_caches(&context()).unwrap();
    let direct_updated_at: i64 = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT updated_at FROM chat_list_rows WHERE group_id_hex = ?1",
            [&direct_chat],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(direct_updated_at, 77);
    assert_eq!(
        app.chat_list_row(&direct_chat)
            .unwrap()
            .expect("direct row")
            .unread_count,
        1
    );
}

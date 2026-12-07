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

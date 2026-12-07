use super::{CACHES, CacheSchema, TIMELINE, install};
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

/// The rows a timeline rebuild writes, and the tables it must leave equal.
const REBUILT_TABLES: &[&str] = &["message_timeline", "attachment_history"];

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
    store.app_storage().install_caches().unwrap();
    store
}

fn fresh() -> SqliteAccountStorage {
    let store = SqliteAccountStorage::in_memory().unwrap();
    store.app_storage().install_caches().unwrap();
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
    REBUILT_TABLES
        .iter()
        .map(|table| rows(store, &format!("SELECT * FROM {table}")))
        .collect()
}

fn installed_version(store: &SqliteAccountStorage) -> Option<i64> {
    rows(
        store,
        "SELECT version FROM cache_schema_versions WHERE cache = 'timeline'",
    )
    .into_iter()
    .next()
    .map(|row| match &row[0] {
        Value::Integer(version) => *version,
        other => panic!("unexpected version {other:?}"),
    })
}

/// Forget the timeline's installed version, so the next install rebuilds it.
fn force_rebuild(store: &SqliteAccountStorage) {
    store
        .lock()
        .unwrap()
        .execute(
            "DELETE FROM cache_schema_versions WHERE cache = 'timeline'",
            [],
        )
        .unwrap();
    store.app_storage().install_caches().unwrap();
    assert_eq!(installed_version(store), Some(TIMELINE.version));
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

/// While the timeline is at version 1, installing changes nothing, so this
/// also holds the DDL to the shape the migrations leave.
#[test]
fn a_forced_cache_rebuild_recreates_the_installed_schema() {
    let store = fresh();
    let installed = schema(&store);
    force_rebuild(&store);
    assert_eq!(schema(&store), installed);
}

/// A real writer's history, rebuilt, gives back the rows the projector and
/// the migrations wrote.
#[test]
fn a_forced_cache_rebuild_keeps_every_fixture_row() {
    for (release, fixture) in FIXTURES {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(fixture).unwrap();
        let store = open(conn);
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
    assert_eq!(installed_version(&store), Some(1));
    let version_one = CacheSchema {
        version: 1,
        ..TIMELINE
    };
    install(&store.app_storage(), &[version_one]).unwrap();
    assert!(has_unsourced_row(&store));
}

#[test]
fn a_failed_cache_rebuild_keeps_the_old_tables_and_version() {
    fn fail(_: &Connection) -> cgka_traits::storage::StorageResult<()> {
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
    let err = install(&store.app_storage(), &[bumped]).unwrap_err();
    assert!(matches!(&err, StorageError::Backend(reason) if reason == "rebuild failed"));
    assert!(has_unsourced_row(&store));
    assert_eq!(installed_version(&store), Some(TIMELINE.version));
    assert_eq!(schema(&store), schema_before);
}

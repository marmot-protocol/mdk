use super::{CACHES, CHAT_LIST, CacheRebuildContext, CacheSchema, TIMELINE, install};
use crate::app::timeline::StoredAppEvent;
use crate::base::connection::strict_storage_test_enabled;
use crate::base::table_owners::{TABLE_OWNERS, TableClass};
use crate::{SqliteAccountStorage, SqliteResultExt, SqliteStorageOptions};
use cgka_traits::app_event::{
    EVENT_REF_TAG, MARMOT_APP_EVENT_KIND_CHAT as CHAT, MARMOT_APP_EVENT_KIND_DELETE as DELETE,
    MARMOT_APP_EVENT_KIND_REACTION as REACTION,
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
    let timeline_rebuilt = install(&store.app_storage(), CACHES, &context()).unwrap();
    assert!(
        timeline_rebuilt,
        "deleting cache_schema_versions must trigger a full timeline rebuild rather than an in-place upgrade"
    );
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

fn event(
    group: &str,
    id: &str,
    kind: u64,
    at: u64,
    plaintext: &str,
    tags: Vec<Vec<String>>,
) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: group.to_owned(),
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

#[test]
fn every_in_place_cache_upgrade_targets_the_current_version_step() {
    for cache in CACHES {
        if let Some(upgrade) = cache.in_place_upgrade {
            assert_eq!(
                upgrade.from_version,
                cache.version - 1,
                "cache {} in-place upgrade must step from version - 1",
                cache.name
            );
            assert_eq!(
                upgrade.to_version, cache.version,
                "cache {} in-place upgrade must target its current registered version",
                cache.name
            );
        }
    }
}

#[test]
fn in_place_cache_upgrade_is_skipped_when_cache_version_advances_past_to_version() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    assert_eq!(installed_version(&store, "timeline"), Some(1));
    insert_unsourced_row(&store.lock().unwrap());

    // Simulate a future version bump (v3) that forgot to remove the v1->v2
    // `in_place_upgrade` entry: `install` must not take the stale in-place
    // path and stamp v3 without rebuilding.
    let bumped = CacheSchema {
        version: TIMELINE.version + 1,
        ..TIMELINE
    };
    let rebuilt = install(&store.app_storage(), &[bumped], &context()).unwrap();
    assert!(
        rebuilt,
        "mismatched to_version must fall back to full rebuild"
    );
    assert_eq!(
        installed_version(&store, "timeline"),
        Some(TIMELINE.version + 1)
    );
    assert!(
        !has_unsourced_row(&store),
        "full rebuild must drop unsourced sentinel row when in-place target version does not match"
    );
}

#[test]
fn in_place_cache_upgrade_is_skipped_when_installed_version_is_missing_or_mismatched() {
    for installed_state in [None, Some(TIMELINE.version + 1)] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        {
            let conn = store.lock().unwrap();
            match installed_state {
                None => {
                    conn.execute(
                        "DELETE FROM cache_schema_versions WHERE cache = ?1",
                        [TIMELINE.name],
                    )
                    .unwrap();
                }
                Some(version) => {
                    conn.execute(
                        "UPDATE cache_schema_versions SET version = ?1 WHERE cache = ?2",
                        rusqlite::params![version, TIMELINE.name],
                    )
                    .unwrap();
                }
            }
            insert_unsourced_row(&conn);
        }

        let rebuilt = install(&store.app_storage(), &[TIMELINE], &context()).unwrap();
        assert!(
            rebuilt,
            "installed={installed_state:?} must fall back to full timeline rebuild"
        );
        assert_eq!(
            installed_version(&store, TIMELINE.name),
            Some(TIMELINE.version)
        );
        assert!(
            !has_unsourced_row(&store),
            "full rebuild must drop unsourced sentinel row for installed={installed_state:?}"
        );
    }
}

/// Each cache's DDL recreates the schema a database holds after upgrading
/// `TIMELINE` in place while keeping `chat_list` at its migrated shape:
/// catches drift in either `timeline_v2.sql` or a migration touching `chat_list`.
#[test]
fn a_forced_cache_rebuild_recreates_the_installed_schema() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    install(&store.app_storage(), &[TIMELINE], &context()).unwrap();
    let before = schema(&store);
    force_rebuild(&store);
    assert_eq!(schema(&store), before);
}

#[test]
fn timeline_v1_to_v2_replaces_attachment_acquisition_triggers_in_place_without_rebuilding_rows() {
    use rusqlite::params;

    let store = SqliteAccountStorage::in_memory().unwrap();
    assert_eq!(installed_version(&store, "timeline"), Some(1));

    let imeta_a = r#"["imeta","url https://example.com/a.bin","m image/png"]"#;
    let imeta_b = r#"["imeta","url https://example.com/b.bin","m image/png"]"#;
    let media_a = format!(r#"{{"imeta":[{imeta_a}]}}"#);
    let media_b = format!(r#"{{"imeta":[{imeta_b}]}}"#);
    let reaction_slot = r#"["imeta","v encrypted-media-v2","m image/png","locator blossom-v1 https://example.com/party.bin"]"#;
    let reaction_tags = format!(
        r#"[["e","root-msg"],{reaction_slot},["emoji","party","https://example.com/party.bin"]]"#
    );

    {
        let conn = store.lock().unwrap();
        // Sentinel unsourced row proves v1 -> v2 never drops or rebuilds `message_timeline`.
        insert_unsourced_row(&conn);
        conn.execute_batch(
            "INSERT INTO account_groups(group_id_hex, endpoint, updated_at, pending_confirmation)
             VALUES ('aa', '', 0, 0);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_events(group_id_hex, message_id_hex, source_message_id_hex,
                 source_epoch, direction, sender, plaintext, kind, tags_json, recorded_at, received_at)
             VALUES ('aa', 'root-msg', 'src-root', 1, 'received', 'alice', 'root', 9, '[]', 1, 1),
                    ('aa', 'chat-msg', 'src-chat', 3, 'received', 'alice', 'pic', 9, '[]', 2, 2),
                    ('aa', 'import-msg', NULL, 4, 'received', 'alice', 'imp', 9, '[]', 3, 3),
                    ('aa', 'react-msg', 'src-react', 5, 'received', 'alice', ':party:', 7, ?1, 4, 4)",
            [&reaction_tags],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_event_imports(group_id_hex, message_id_hex, imported_at, source_slot)
             VALUES ('aa', 'import-msg', 10, zeroblob(32))",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                 source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at,
                 received_at, media_json, reactions_json)
             VALUES ('aa', 'root-msg', 'src-root', 1, 'received', 'alice', 'root', 9, '[]', 1, 1, NULL, '{}'),
                    ('aa', 'chat-msg', 'src-chat', 3, 'received', 'alice', 'pic', 9, '[]', 2, 2, ?1, '{}'),
                    ('aa', 'import-msg', NULL, 4, 'received', 'alice', 'imp', 9, '[]', 3, 3, ?1, '{}')",
            [&media_a],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                 attachment_index, source_message_id_hex, source_epoch, slot_json,
                 plaintext_digest, state, due)
             VALUES (x'01010101010101010101010101010101', 'aa', 'chat-msg', 0, 'src-chat', 3, ?1, zeroblob(32), 0, 0),
                    (x'02020202020202020202020202020202', 'aa', 'import-msg', 0, 'import-msg', 4, ?1, zeroblob(32), 0, 0),
                    (x'03030303030303030303030303030303', 'aa', 'react-msg', 0, 'src-react', 5, ?2, zeroblob(32), 0, 0)",
            params![imeta_a, reaction_slot],
        )
        .unwrap();
    }

    // A failed in-place upgrade rolls back partial DDL mutations cleanly and
    // keeps version 1 and the original triggers.
    let schema_before = schema(&store);
    fn fail_in_place(conn: &Connection) -> cgka_traits::storage::StorageResult<()> {
        conn.execute_batch("DROP TRIGGER attachment_acquisition_source_INSERT;")
            .storage()?;
        Err(StorageError::Backend("in-place upgrade failed".to_owned()))
    }
    let failing = CacheSchema {
        in_place_upgrade: Some(super::InPlaceCacheUpgrade {
            from_version: 1,
            to_version: 2,
            apply: fail_in_place,
        }),
        ..TIMELINE
    };
    let err = install(&store.app_storage(), &[failing], &context()).unwrap_err();
    assert!(matches!(&err, StorageError::Backend(reason) if reason == "in-place upgrade failed"));
    assert_eq!(installed_version(&store, "timeline"), Some(1));
    assert_eq!(schema(&store), schema_before);

    // Real upgrade advances v1 -> v2 in place without dropping or rebuilding rows.
    store.app_storage().install_caches(&context()).unwrap();
    assert_eq!(installed_version(&store, "timeline"), Some(2));
    assert!(
        has_unsourced_row(&store),
        "v1 -> v2 trigger upgrade must not drop or rebuild message_timeline rows"
    );

    let acquisition_count = |message: &str| -> i64 {
        store
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM attachment_acquisition
                 WHERE group_id_hex = 'aa' AND message_id_hex = ?1",
                [message],
                |row| row.get(0),
            )
            .unwrap()
    };

    // 1. Matching chat and imported rows survive both UPDATE and DELETE+INSERT rebuilds.
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET plaintext = 'edited-caption'
             WHERE group_id_hex = 'aa' AND message_id_hex IN ('chat-msg', 'import-msg')",
            [],
        )
        .unwrap();
    assert_eq!(acquisition_count("chat-msg"), 1);
    assert_eq!(acquisition_count("import-msg"), 1);

    {
        let conn = store.lock().unwrap();
        conn.execute(
            "DELETE FROM message_timeline WHERE group_id_hex = 'aa' AND message_id_hex = 'chat-msg'",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                 source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at,
                 received_at, media_json, reactions_json)
             VALUES ('aa', 'chat-msg', 'src-chat', 3, 'received', 'alice', 'rebuilt', 9, '[]', 2, 2, ?1, '{}')",
            [&media_a],
        )
        .unwrap();
    }
    assert_eq!(acquisition_count("chat-msg"), 1);

    // 2. Reaction artwork acquisition survives while `reaction_attachment_history_source`
    //    still matches and is deleted once the reaction source is invalidated.
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                 source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at,
                 received_at, media_json, reactions_json)
             VALUES ('aa', 'react-msg', 'src-react', 5, 'received', 'alice', ':party:', 7, '[]', 4, 4, NULL, '{}')",
            [],
        )
        .unwrap();
    }
    assert_eq!(acquisition_count("react-msg"), 1);
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "UPDATE app_events SET invalidated = 1
             WHERE group_id_hex = 'aa' AND message_id_hex = 'react-msg'",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE message_timeline SET plaintext = ':party:!'
             WHERE group_id_hex = 'aa' AND message_id_hex = 'react-msg'",
            [],
        )
        .unwrap();
    }
    assert_eq!(acquisition_count("react-msg"), 0);

    // 3. Mutating slot material, deleting, or invalidating a chat message drops its acquisition.
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET media_json = ?1
             WHERE group_id_hex = 'aa' AND message_id_hex = 'chat-msg'",
            [&media_b],
        )
        .unwrap();
    assert_eq!(acquisition_count("chat-msg"), 0);

    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET deleted = 1
             WHERE group_id_hex = 'aa' AND message_id_hex = 'import-msg'",
            [],
        )
        .unwrap();
    assert_eq!(acquisition_count("import-msg"), 0);

    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                 attachment_index, source_message_id_hex, source_epoch, slot_json,
                 plaintext_digest, state, due)
             VALUES (x'05050505050505050505050505050505', 'aa', 'chat-msg', 0, 'src-chat', 3, ?1, zeroblob(32), 0, 0)",
            [imeta_b],
        )
        .unwrap();
        conn.execute(
            "UPDATE message_timeline SET invalidation_status = 'SupersededByBranchSelection'
             WHERE group_id_hex = 'aa' AND message_id_hex = 'chat-msg'",
            [],
        )
        .unwrap();
    }
    assert_eq!(acquisition_count("chat-msg"), 0);

    // 4. Re-inserting with changed source_epoch invalidates via the INSERT trigger.
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO attachment_acquisition(token, group_id_hex, message_id_hex,
                 attachment_index, source_message_id_hex, source_epoch, slot_json,
                 plaintext_digest, state, due)
             VALUES (x'04040404040404040404040404040404', 'aa', 'chat-msg', 0, 'src-chat', 3, ?1, zeroblob(32), 0, 0)",
            [imeta_b],
        )
        .unwrap();
        conn.execute(
            "DELETE FROM message_timeline WHERE group_id_hex = 'aa' AND message_id_hex = 'chat-msg'",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message_timeline(group_id_hex, message_id_hex, source_message_id_hex,
                 source_epoch, direction, sender, plaintext, kind, tags_json, timeline_at,
                 received_at, media_json, reactions_json)
             VALUES ('aa', 'chat-msg', 'src-chat', 99, 'received', 'alice', 'rebuilt', 9, '[]', 2, 2, ?1, '{}')",
            [&media_b],
        )
        .unwrap();
    }
    assert_eq!(acquisition_count("chat-msg"), 0);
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
    let group = "11".repeat(32);
    for event in [
        event(&group, "album", CHAT, 1, "two", vec![imeta(1), imeta(2)]),
        event(&group, "photo", CHAT, 2, "one", vec![imeta(3)]),
        event(&group, "plus", REACTION, 3, "+", refers_to("album")),
        event(&group, "gone", DELETE, 4, "", refers_to("photo")),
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

/// A database whose chat list matches a registered version adopts its tables
/// without a rebuild; upgrading a version-5 database to the current chat-list
/// cache version rebuilds the cache while preserving every chat's place and
/// activity timestamp.
#[test]
fn an_existing_database_keeps_its_chat_order_through_the_upgrade() {
    let mut adopted_v5 = 0;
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
        if built_at == 5 {
            // Verify the version-5 adoption path still avoids rebuilding when
            // the registered version matches.
            let adopt_conn = Connection::open_in_memory().unwrap();
            adopt_conn.execute_batch(fixture).unwrap();
            let adopt_store = migrate(adopt_conn);
            let version_five = CacheSchema {
                version: 5,
                ..CHAT_LIST
            };
            install(&adopt_store.app_storage(), &[version_five], &context()).unwrap();
            assert_eq!(
                chat_order(&adopt_store.lock().unwrap()),
                before,
                "{release} v5 adoption"
            );
            adopted_v5 += 1;
        }
        let store = open(conn);
        if built_at == 5 {
            let before_order: Vec<(String, i64)> =
                before.iter().map(|(g, at, _)| (g.clone(), *at)).collect();
            let after_order: Vec<(String, i64)> = chat_order(&store.lock().unwrap())
                .into_iter()
                .map(|(g, at, _)| (g, at))
                .collect();
            assert_eq!(after_order, before_order, "{release}");
        }
        assert_eq!(
            installed_version(&store, CHAT_LIST.name),
            Some(CHAT_LIST.version),
            "{release}"
        );
    }
    assert!(adopted_v5 > 0, "no fixture holds a version-5 chat list");
}

fn stitched_chat(
    predecessor: &str,
    successor: &str,
    old_epoch: u64,
) -> (SqliteAccountStorage, String, String) {
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = fresh();
    let g1 = predecessor.repeat(16);
    let g2 = successor.repeat(16);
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
            old_group_epoch: EpochId(old_epoch),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(15),
        })
        .unwrap();
    store
        .stitch_all_pending_reinit_continuity(20, "aa", &no_mentions)
        .unwrap();
    (store, g1, g2)
}

#[test]
fn stitched_reinit_lineage_forced_rebuild_preserves_timeline_and_chat_list_rows() {
    let (store, g1, g2) = stitched_chat("01", "02", 3);
    let app = store.app_storage();

    for mut event in [
        event(&g1, "g1-m1", CHAT, 10, "origin", Vec::new()),
        event(&g2, "g2-react", REACTION, 20, "+1", refers_to("g1-m1")),
        event(&g2, "g2-m2", CHAT, 25, "after", Vec::new()),
        event(&g2, "g2-del", DELETE, 30, "", refers_to("g1-m1")),
    ] {
        event.source_epoch = Some(1);
        app.record_app_event(&event).unwrap();
    }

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
    let (store, g1, g2) = stitched_chat("11", "12", 2);
    let app = store.app_storage();

    // Only G1 has events; head G2 is quiet (0 rows in app_events).
    app.record_app_event(&StoredAppEvent {
        source_epoch: Some(1),
        ..event(
            &g1,
            "quiet-g1-m1",
            CHAT,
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
    use cgka_traits::MARMOT_APP_EVENT_KIND_POLL as POLL;
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_EDIT as EDIT, QUOTE_REF_TAG};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite3");
    let key = SqlCipherKey::raw([0x92; 32]);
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
        for event in [
            event(&g1, "m_media", CHAT, 80, "photo", vec![imeta_tag.clone()]),
            event(&g1, "m_poll", POLL, 85, "Drink?", poll_tags.clone()),
            event(&g1, "m1", CHAT, 90, "original", Vec::new()),
            event(
                &g1,
                "m_reply_fallback",
                CHAT,
                95,
                "fallback reply",
                vec![vec![QUOTE_REF_TAG.to_owned(), "m1".to_owned()]],
            ),
            event(
                &g1,
                "m_reply",
                CHAT,
                100,
                "original reply",
                reply_tags.clone(),
            ),
            event(&g2, "e2", EDIT, 200, "edited across hop", refers_to("m1")),
            StoredAppEvent {
                sender: "bob".to_owned(),
                ..event(&g2, "r2", REACTION, 210, "+", refers_to("m1"))
            },
            event(
                &g2,
                "e_reply",
                EDIT,
                220,
                "edited reply",
                refers_to("m_reply"),
            ),
        ] {
            app.record_app_event(&event).unwrap();
        }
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

/// A database from before marmot#461 stored the highest id of edits tied for
/// the newest second. The first open afterwards corrects that text, and the
/// chat-list preview of it, in those rows alone.
#[test]
fn reopen_corrects_stored_edit_ties_once_and_leaves_other_rows_alone() {
    use crate::SqlCipherKey;
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_EDIT as EDIT, QUOTE_REF_TAG};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("account.sqlite3");
    let key = SqlCipherKey::raw([0x93; 32]);
    let options = SqliteStorageOptions {
        cipher_memory_security: strict_storage_test_enabled(),
        ..SqliteStorageOptions::default()
    };
    let reopen =
        || SqliteAccountStorage::open_encrypted_with_options(&path, &key, options.clone()).unwrap();
    let (old, new, other) = ("21".repeat(16), "22".repeat(16), "29".repeat(16));
    let row = |store: &SqliteAccountStorage, group: &str, id: &str| {
        let row = store.app_storage().timeline_message(group, id).unwrap();
        row.unwrap()
    };

    let store = reopen();
    store.app_storage().install_caches(&context()).unwrap();
    store
        .lock()
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO account_groups(group_id_hex, endpoint, self_membership, reinitialized, updated_at) VALUES
                ('{old}', '', 'member', 1, 100), ('{new}', '', 'member', 0, 200), ('{other}', '', 'member', 0, 300);
             INSERT INTO app_group_reinit_continuity(predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
             VALUES ('{old}', '{new}', 3, 33, 150);"
        ))
        .unwrap();
    for event in [
        // Tied across the group's change of ciphersuite.
        event(&old, "crossing", CHAT, 1, "original", Vec::new()),
        event(&old, "crossing-z", EDIT, 9, "high", refers_to("crossing")),
        event(&new, "crossing-a", EDIT, 9, "low", refers_to("crossing")),
        // A tie below the newest edit decides nothing.
        event(&new, "settled", CHAT, 20, "original", Vec::new()),
        event(&new, "settled-a", EDIT, 21, "low", refers_to("settled")),
        event(&new, "settled-b", EDIT, 21, "high", refers_to("settled")),
        event(&new, "settled-c", EDIT, 22, "newest", refers_to("settled")),
        event(&new, "damaged", CHAT, 25, "original", Vec::new()),
        event(&new, "damaged-a", EDIT, 26, "low", refers_to("damaged")),
        event(&new, "damaged-z", EDIT, 26, "high", refers_to("damaged")),
        event(
            &new,
            "latest",
            CHAT,
            30,
            "original",
            vec![vec![QUOTE_REF_TAG.to_owned(), "settled".to_owned()]],
        ),
        event(&new, "latest-a", EDIT, 31, "low", refers_to("latest")),
        event(&new, "latest-z", EDIT, 31, "high", refers_to("latest")),
        // The same messages sent to an unrelated chat have the same ids.
        event(&other, "latest", CHAT, 30, "original", Vec::new()),
        event(&other, "latest-a", EDIT, 31, "low", refers_to("latest")),
        event(&other, "latest-z", EDIT, 31, "high", refers_to("latest")),
    ] {
        let source = format!("{}-{}", event.group_id_hex, event.message_id_hex);
        store
            .app_storage()
            .record_app_event(&StoredAppEvent {
                source_message_id_hex: Some(source),
                ..event
            })
            .unwrap();
    }
    store
        .app_storage()
        .refresh_chat_list_rows("aa", &no_mentions)
        .unwrap();
    // What the older version stored, damaged source tags of a tied reply and of
    // an edit newer than a tie, an edit summary that is not text, and a row the
    // repair must not touch. No unread work is queued.
    store
        .lock()
        .unwrap()
        .execute_batch(
            "UPDATE message_timeline SET plaintext = 'high',
                 edit_json = json_set(edit_json, '$.latest_edit_message_id_hex', message_id_hex || '-z')
             WHERE message_id_hex IN ('crossing', 'latest');
             UPDATE chat_list_rows SET last_message_preview = 'high'
             WHERE last_message_id_hex = 'latest';
             UPDATE app_events SET tags_json = 'not-json' WHERE message_id_hex IN ('latest', 'settled-c');
             UPDATE message_timeline SET plaintext = 'untouched' WHERE message_id_hex = 'settled';
             UPDATE message_timeline SET plaintext = 'high', edit_json = x'ff' WHERE message_id_hex = 'damaged';
             DELETE FROM chat_list_unread_dirty_messages;
             DELETE FROM cache_schema_versions WHERE cache = 'edit_ties';",
        )
        .unwrap();
    store.close().unwrap();

    let store = reopen();
    store.app_storage().install_caches(&context()).unwrap();
    assert!(
        rows(&store, "SELECT * FROM chat_list_unread_dirty_messages").is_empty(),
        "queued unread work makes the first chat-list read rebuild every group"
    );
    assert_eq!(
        rows(
            &store,
            "SELECT 1 FROM message_timeline WHERE message_id_hex = 'damaged' AND plaintext = 'high'"
        )
        .len(),
        1
    );
    assert_eq!(row(&store, &new, "crossing").plaintext, "low");
    let latest = row(&store, &new, "latest");
    assert_eq!(latest.plaintext, "low");
    assert_eq!(latest.edit.unwrap().latest_edit_message_id_hex, "latest-a");
    assert_eq!(latest.reply_to_message_id_hex.as_deref(), Some("settled"));
    assert_eq!(row(&store, &other, "latest").plaintext, "low");
    assert_eq!(row(&store, &new, "settled").plaintext, "untouched");
    for group in [&new, &other] {
        let chat = store.app_storage().chat_list_row(group).unwrap().unwrap();
        assert_eq!(chat.last_message.unwrap().plaintext, "low");
    }

    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE message_timeline SET plaintext = 'sentinel', edit_json = json_set(edit_json, '$.latest_edit_message_id_hex', 'latest-z')
             WHERE message_id_hex = 'latest'",
            [],
        )
        .unwrap();
    store.app_storage().install_caches(&context()).unwrap();
    assert_eq!(
        row(&store, &new, "latest").plaintext,
        "sentinel",
        "the repair runs once"
    );
}

#[test]
fn install_caches_cleans_premature_unstitched_reinit_dividers_once() {
    let mut conn = Connection::open_in_memory().unwrap();
    crate::base::migrations::run_through(&mut conn, 264).unwrap();

    let g_awaiting = hex::encode([0x31; 16]);
    let g_stitched = hex::encode([0x32; 16]);
    let g_succ = hex::encode([0x33; 16]);
    let reinit_tags = format!(
        r#"[["{}","{}"]]"#,
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_TAG,
        cgka_traits::app_event::GROUP_SYSTEM_TYPE_GROUP_REINITIALIZED,
    );
    let reinit_body = r#"{"v":1,"system_type":"group_reinitialized","text":"Group reinitialized"}"#;

    for (group_hex, reinitialized) in [(&g_awaiting, 1), (&g_stitched, 1), (&g_succ, 0)] {
        conn.execute(
            "INSERT INTO account_groups (group_id_hex, endpoint, archived, reinitialized, updated_at)
             VALUES (?1, '', 0, ?2, 100)",
            rusqlite::params![group_hex, reinitialized],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO app_group_reinit_continuity
         (predecessor_group_id_hex, successor_group_id_hex, old_group_epoch, new_ciphersuite, stitched_at)
         VALUES (?1, ?2, 2, 32, 150)",
        rusqlite::params![&g_stitched, &g_succ],
    )
    .unwrap();

    for (group_hex, msg_id) in [(&g_awaiting, "sys-awaiting"), (&g_stitched, "sys-stitched")] {
        conn.execute(
            "INSERT INTO app_events
             (group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, recorded_at, received_at, source_epoch)
             VALUES (?1, ?2, 'system', 'aa', ?3, 1210, ?4, 100, 100, 2)",
            rusqlite::params![group_hex, msg_id, reinit_body, &reinit_tags],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO message_timeline
             (group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, timeline_at, received_at, reactions_json, source_epoch)
             VALUES (?1, ?2, 'system', 'aa', ?3, 1210, ?4, 100, 100, '{}', 2)",
            rusqlite::params![group_hex, msg_id, reinit_body, &reinit_tags],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO app_events
         (group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, recorded_at, received_at, source_epoch)
         VALUES (?1, 'chat-awaiting', 'received', 'aa', 'hello', 9, '[]', 90, 90, 1)",
        rusqlite::params![&g_awaiting],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO message_timeline
         (group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, timeline_at, received_at, reactions_json, source_epoch)
         VALUES (?1, 'chat-awaiting', 'received', 'aa', 'hello', 9, '[]', 90, 90, '{}', 1)",
        rusqlite::params![&g_awaiting],
    )
    .unwrap();

    // Migrate to head (runs 0265 on `app_events`), then install caches (cleans `message_timeline`).
    let store = open(conn);
    assert_eq!(
        installed_version(&store, "reinit_unstitched_divider_cleanup"),
        Some(1)
    );
    assert!(
        rows(
            &store,
            &format!("SELECT 1 FROM message_timeline WHERE group_id_hex = '{g_awaiting}' AND message_id_hex = 'sys-awaiting'")
        )
        .is_empty(),
        "premature unstitched divider must be removed from message_timeline"
    );
    assert!(
        !rows(
            &store,
            &format!("SELECT 1 FROM message_timeline WHERE group_id_hex = '{g_awaiting}' AND message_id_hex = 'chat-awaiting'")
        )
        .is_empty(),
        "ordinary chat message on awaiting predecessor must survive"
    );
    assert!(
        !rows(
            &store,
            &format!("SELECT 1 FROM message_timeline WHERE group_id_hex = '{g_stitched}' AND message_id_hex = 'sys-stitched'")
        )
        .is_empty(),
        "stitched predecessor divider must survive"
    );

    // Re-running install_caches is a no-op once the marker is recorded.
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO message_timeline
             (group_id_hex, message_id_hex, direction, sender, plaintext, kind, tags_json, timeline_at, received_at, reactions_json, source_epoch)
             VALUES (?1, 'sentinel-after-marker', 'system', 'aa', ?2, 1210, ?3, 101, 101, '{}', 2)",
            rusqlite::params![&g_awaiting, reinit_body, &reinit_tags],
        )
        .unwrap();
    store.app_storage().install_caches(&context()).unwrap();
    assert!(
        !rows(
            &store,
            &format!("SELECT 1 FROM message_timeline WHERE group_id_hex = '{g_awaiting}' AND message_id_hex = 'sentinel-after-marker'")
        )
        .is_empty(),
        "recorded marker must skip cleanup on subsequent opens"
    );
}

#[test]
fn upgrading_chat_list_v5_to_v6_clears_phantom_group_system_unreads() {
    use cgka_traits::app_event::{
        GROUP_SYSTEM_TYPE_ADMIN_ADDED, GROUP_SYSTEM_TYPE_TAG, MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
    };
    use cgka_traits::group::GroupReInitLineageEdge;
    use cgka_traits::storage::GroupStorage;
    use cgka_traits::transport::Timestamp;
    use cgka_traits::types::{EpochId, GroupId};

    let store = fresh();
    let app = store.app_storage();
    let direct_chat = "31".repeat(16);
    let named = "32".repeat(16);
    let p1 = "33".repeat(16);
    let p2 = "34".repeat(16);
    let sys_tags = vec![vec![
        GROUP_SYSTEM_TYPE_TAG.to_owned(),
        GROUP_SYSTEM_TYPE_ADMIN_ADDED.to_owned(),
    ]];

    store
        .lock()
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, member_count, self_membership, updated_at) VALUES
                ('{direct_chat}', '', '', 2, 'member', 100),
                ('{named}', '', 'Team', 2, 'member', 100),
                ('{p1}', '', '', 2, 'member', 100),
                ('{p2}', '', 'Migrated', 2, 'member', 100);
             INSERT INTO chat_list_rows(group_id_hex, list_scope, updated_at) VALUES
                ('{direct_chat}', 0, 100),
                ('{named}', 0, 100),
                ('{p1}', 0, 100),
                ('{p2}', 0, 100);
             INSERT INTO conversation_read_state(group_id_hex, initialized_at, updated_at) VALUES
                ('{direct_chat}', 1, 1),
                ('{named}', 1, 1),
                ('{p2}', 1, 1);"
        ))
        .unwrap();
    store
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: GroupId::new(hex::decode(&p1).unwrap()),
            successor_group_id: GroupId::new(hex::decode(&p2).unwrap()),
            old_group_epoch: EpochId(2),
            new_ciphersuite: 0x0021,
            authenticated_at: Timestamp(15),
        })
        .unwrap();
    store
        .stitch_all_pending_reinit_continuity(20, "aa", &no_mentions)
        .unwrap();

    for ev in [
        StoredAppEvent {
            sender: "bob".to_owned(),
            ..event(
                &direct_chat,
                "sys-direct",
                MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
                50,
                "bob added admin",
                sys_tags.clone(),
            )
        },
        StoredAppEvent {
            sender: "bob".to_owned(),
            ..event(
                &named,
                "sys-named",
                MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
                60,
                "bob added admin",
                sys_tags.clone(),
            )
        },
        StoredAppEvent {
            sender: "bob".to_owned(),
            ..event(
                &p1,
                "sys-p1",
                MARMOT_APP_EVENT_KIND_GROUP_SYSTEM,
                70,
                "bob added admin",
                sys_tags,
            )
        },
        StoredAppEvent {
            sender: "bob".to_owned(),
            ..event(&p2, "chat-p2", CHAT, 80, "hello", Vec::new())
        },
    ] {
        app.record_app_event(&ev).unwrap();
    }
    app.refresh_chat_list_rows("aa", &no_mentions).unwrap();

    // Simulate a pre-fix database at `chat_list` v5 holding phantom unread rows
    // produced by the old uncorrelated `account_groups` subquery.
    store
        .lock()
        .unwrap()
        .execute_batch(&format!(
            "UPDATE cache_schema_versions SET version = 5 WHERE cache = 'chat_list';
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
             WHERE group_id_hex = '{p2}';"
        ))
        .unwrap();

    app.install_caches(&context()).unwrap();
    assert_eq!(
        installed_version(&store, CHAT_LIST.name),
        Some(CHAT_LIST.version)
    );

    let direct_row = app.chat_list_row(&direct_chat).unwrap().unwrap();
    assert_eq!(direct_row.unread_count, 0);
    assert_eq!(direct_row.first_unread_message_id_hex, None);

    let p2_row = app.chat_list_row(&p2).unwrap().unwrap();
    assert_eq!(p2_row.unread_count, 1);
    assert_eq!(
        p2_row.first_unread_message_id_hex.as_deref(),
        Some("chat-p2")
    );

    let named_row = app.chat_list_row(&named).unwrap().unwrap();
    assert_eq!(named_row.unread_count, 1);
    assert_eq!(
        named_row.first_unread_message_id_hex.as_deref(),
        Some("sys-named")
    );
}

#[test]
fn upgrading_chat_list_v6_to_v7_repairs_stale_pending_reconcile_unread() {
    let store = fresh();
    let app = store.app_storage();
    let group_hex = "99".repeat(16);

    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, member_count, self_membership, updated_at)
             VALUES (?1, '', 'Team', 3, 'member', 100)",
            [&group_hex],
        )
        .unwrap();

    // Seed confirmed local send P (epoch 5) and later remote message M (epoch 10).
    let mut confirmed_p = event(&group_hex, "pending-p", CHAT, 100, "local", Vec::new());
    confirmed_p.direction = "sent".into();
    confirmed_p.sender = "aa".into();
    confirmed_p.source_epoch = Some(5);
    confirmed_p.source_message_id_hex = Some("src-p".into());
    app.record_app_event(&confirmed_p).unwrap();

    let mut remote_m = event(&group_hex, "remote-m", CHAT, 200, "remote", Vec::new());
    remote_m.sender = "bb".into();
    remote_m.source_epoch = Some(10);
    remote_m.source_message_id_hex = Some("src-m".into());
    app.record_app_event(&remote_m).unwrap();

    app.initialize_chat_read_state("aa", &group_hex, &no_mentions)
        .unwrap();

    // Simulate a pre-fix v6 database where P was the read marker while pending,
    // M arrived before P reconciled, and P's reconciliation updated the marker
    // to epoch 5 while leaving `chat_list_rows` at zero unread, empty
    // `chat_list_unread_messages`, and `chat_list_unread_ready_groups` marked ready.
    store
        .lock()
        .unwrap()
        .execute_batch(&format!(
            "UPDATE cache_schema_versions SET version = 6 WHERE cache = 'chat_list';
             UPDATE conversation_read_state
             SET last_read_message_id_hex = 'pending-p',
                 last_read_timeline_at = 100,
                 last_read_order_class = 1,
                 last_read_order_primary = 5,
                 last_read_order_phase = 1,
                 last_read_order_at = 100
             WHERE group_id_hex = '{group_hex}';
             DELETE FROM chat_list_unread_messages WHERE group_id_hex = '{group_hex}';
             DELETE FROM chat_list_unread_dirty_messages WHERE group_id_hex = '{group_hex}';
             UPDATE chat_list_rows
             SET unread_count = 0,
                 unread_mention_count = 0,
                 first_unread_message_id_hex = NULL,
                 last_read_message_id_hex = 'pending-p',
                 last_read_timeline_at = 100
             WHERE group_id_hex = '{group_hex}';
             INSERT OR IGNORE INTO chat_list_unread_ready_groups (group_id_hex)
             VALUES ('{group_hex}');"
        ))
        .unwrap();

    // Upgrading v6 -> v7 rebuilds the chat-list cache once so the fast path
    // observes the true unread message `remote-m` instead of stale zero unread.
    app.install_caches(&context()).unwrap();
    assert_eq!(installed_version(&store, CHAT_LIST.name), Some(7));

    let ensured = app
        .ensure_chat_read_state_initialized("aa", &group_hex, &no_mentions)
        .unwrap()
        .expect("upgraded chat row");
    assert_eq!(ensured.unread_count, 1);
    assert_eq!(
        ensured.first_unread_message_id_hex.as_deref(),
        Some("remote-m")
    );
}

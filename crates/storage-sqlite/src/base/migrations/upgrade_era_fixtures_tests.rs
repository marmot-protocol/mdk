//! Compatibility upgrade tests over real-writer SQLite fixtures exported from
//! historical release tags (`v0.14.0` @ `0116`, `v0.17.0` @ `0207`, `v0.19.0` @ `0218`).

use std::path::PathBuf;

use cgka_traits::storage::{GroupStorage as _, StorageError};
use cgka_traits::types::GroupId;
use rusqlite::Connection;

use super::{MIGRATIONS, run};
use crate::base::connection::strict_storage_test_enabled;
use crate::{
    AttachmentKeepMedia, DeviceGroupTrust, SmallStateItemName, SqlCipherKey, SqliteAccountStorage,
    SqliteStorageOptions,
};

const FIXTURE_V0_14_0: &str = include_str!("../../../fixtures/account-v0.14.0.sql");
const FIXTURE_V0_17_0: &str = include_str!("../../../fixtures/account-v0.17.0.sql");
const FIXTURE_V0_19_0: &str = include_str!("../../../fixtures/account-v0.19.0.sql");

const GEN2_DROPPED_TABLES: [&str; 6] = [
    "account_recovery_scopes",
    "account_recovery_obligations",
    "account_recovery_state",
    "account_recovery_comparison",
    "account_recovery_conversion_counts",
    "account_recovery_conversion",
];

const EPOCH_GAP_DROPPED_TABLES: [&str; 3] = [
    "account_recovery_epoch_gap_retries",
    "app_epoch_stall_evidence",
    "app_group_recovery_failures",
];

fn hydrate_plaintext_in_memory(sql: &str) -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(sql).unwrap();
    conn
}

fn export_encrypted_fixture(
    plain: &Connection,
    key_byte: u8,
) -> (tempfile::TempDir, PathBuf, SqlCipherKey) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("account.sqlite");
    let raw_key = [key_byte; 32];
    let key = SqlCipherKey::raw(raw_key);
    let key_hex = hex::encode(raw_key);
    plain
        .execute_batch(&format!(
            "ATTACH DATABASE '{}' AS encrypted KEY \"x'{key_hex}'\";
             PRAGMA encrypted.cipher_compatibility = 4;
             SELECT sqlcipher_export('encrypted');
             DETACH DATABASE encrypted;",
            db_path.display()
        ))
        .unwrap();
    (dir, db_path, key)
}

fn table_exists(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        [table],
        |row| row.get(0),
    )
    .unwrap()
}

fn scalar_i64(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn expected_migrations_after(tag_version: i64) -> usize {
    MIGRATIONS
        .iter()
        .filter(|migration| migration.version > tag_version)
        .count()
}

fn downgrade_slice_len(tag_version: i64) -> usize {
    MIGRATIONS
        .iter()
        .take_while(|migration| migration.version <= tag_version)
        .count()
}

fn assert_common_post_upgrade_invariants(
    store: &SqliteAccountStorage,
    db_path: &std::path::Path,
    key: &SqlCipherKey,
    tag_version: i64,
    expected_created_empty: bool,
) {
    assert_eq!(
        store.migration_summary().0,
        expected_migrations_after(tag_version)
    );
    assert_eq!(store.was_created_empty().unwrap(), expected_created_empty);

    {
        let mut conn = store.lock().unwrap();
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");

        let fk_violations = {
            let mut fk_stmt = conn.prepare("PRAGMA foreign_key_check").unwrap();
            fk_stmt.query_map([], |_| Ok(())).unwrap().count()
        };
        assert_eq!(fk_violations, 0);

        for dropped in GEN2_DROPPED_TABLES {
            assert!(
                !table_exists(&conn, dropped),
                "Gen-2 table {dropped} must be dropped after migration 0233"
            );
        }
        for dropped in EPOCH_GAP_DROPPED_TABLES {
            assert!(
                !table_exists(&conn, dropped),
                "legacy epoch-gap table {dropped} must be dropped after migration 0232"
            );
        }
        assert!(table_exists(&conn, "account_recovery_epoch_gaps"));
        assert!(table_exists(&conn, "small_state_broadcast_devices"));
        assert!(table_exists(&conn, "cgka_openmls_write_epoch"));
        assert_eq!(
            scalar_i64(
                &conn,
                "SELECT count(*) FROM cgka_openmls_write_epoch WHERE singleton = 1 AND generation >= 0"
            ),
            1
        );

        let head_version = MIGRATIONS.last().expect("non-empty MIGRATIONS").version;
        let older_len = downgrade_slice_len(tag_version);
        let err = run(&mut conn, &MIGRATIONS[..older_len]).unwrap_err();
        assert!(
            matches!(
                err,
                StorageError::UnsupportedSchemaVersion {
                    found,
                    latest_supported,
                } if found == head_version && latest_supported == tag_version
            ),
            "unexpected downgrade error: {err:?}"
        );
    }

    drop(store.app_storage());
    store.close().unwrap();

    let reopened = SqliteAccountStorage::open_encrypted(db_path, key).unwrap();
    assert_eq!(reopened.migration_summary().0, 0);
    assert_eq!(
        reopened.was_created_empty().unwrap(),
        expected_created_empty
    );
    reopened.close().unwrap();
}

#[test]
fn v0_14_0_media_and_recovery_account_upgrades_to_head() {
    let plain = hydrate_plaintext_in_memory(FIXTURE_V0_14_0);
    assert_eq!(
        scalar_i64(&plain, "SELECT max(version) FROM cgka_schema_migrations"),
        116
    );
    let (_dir, db_path, key) = export_encrypted_fixture(&plain, 0x14);
    drop(plain);

    let store = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
    let app = store.app_storage();

    let group_id = GroupId::new(vec![0x14; 16]);
    let group_hex = hex::encode([0x14_u8; 16]);
    let group = store.get_group(&group_id).unwrap();
    assert_eq!(group.name, "v0.14.0 Fixture Chat");
    assert_eq!(group.epoch.0, 3);
    assert_eq!(group.members.len(), 2);

    assert_eq!(
        app.attachment_keep_media().unwrap(),
        AttachmentKeepMedia::OneYear
    );
    assert!(app.avatar_reference(&"22".repeat(32)).unwrap().is_some());
    let draft = app
        .selected_message_draft(&group_hex)
        .unwrap()
        .draft
        .unwrap();
    assert_eq!(draft.content, "draft from v0.14.0");
    assert_eq!(draft.media_attachments.len(), 1);
    assert!(!draft.media_attachments[0].file_backed);
    let sub = app
        .local_submission(&group_hex, "token-v014-1")
        .unwrap()
        .unwrap();
    assert_eq!(sub.state, 0);
    {
        let conn = store.lock().unwrap();
        assert_eq!(
            scalar_i64(&conn, "SELECT count(*) FROM media_files WHERE state = 1"),
            1
        );
        assert_eq!(
            scalar_i64(
                &conn,
                "SELECT count(*) FROM message_timeline WHERE kind = 9"
            ),
            1
        );
    }

    assert_common_post_upgrade_invariants(&store, &db_path, &key, 116, false);
}

#[test]
fn v0_17_0_device_groups_backups_small_state_and_nip22_account_upgrades_to_head() {
    let plain = hydrate_plaintext_in_memory(FIXTURE_V0_17_0);
    assert_eq!(
        scalar_i64(&plain, "SELECT max(version) FROM cgka_schema_migrations"),
        207
    );
    // Confirm the kind-1111 NIP-22 comment row starts with NULL parent before migration 0208.
    let pre_reply: Option<String> = plain
        .query_row(
            "SELECT reply_to_message_id_hex FROM message_timeline WHERE kind = 1111",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(pre_reply, None);

    let (_dir, db_path, key) = export_encrypted_fixture(&plain, 0x17);
    drop(plain);

    let store = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
    let app = store.app_storage();

    let group_id = GroupId::new(vec![0x17; 16]);
    let group_hex = hex::encode([0x17_u8; 16]);
    assert_eq!(
        store.get_group(&group_id).unwrap().name,
        "v0.17.0 Fixture Chat"
    );

    // Migration 0208 must repair the NIP-22 kind-1111 parent link.
    {
        let conn = store.lock().unwrap();
        let repaired_reply: Option<String> = conn
            .query_row(
                "SELECT reply_to_message_id_hex FROM message_timeline WHERE kind = 1111",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(repaired_reply.as_deref(), Some("b7".repeat(32).as_str()));
    }

    let dev_groups = app.device_groups().unwrap();
    assert_eq!(dev_groups.len(), 1);
    assert_eq!(dev_groups[0].group_id_hex, "27".repeat(16));
    assert_eq!(dev_groups[0].trust, DeviceGroupTrust::Created);

    assert!(app.small_state_started().unwrap());
    let items = app.small_state_items().unwrap();
    assert!(
        items
            .iter()
            .any(|item| item.group_id_hex == group_hex && item.name() == SmallStateItemName::Pin)
    );
    assert!(
        items
            .iter()
            .any(|item| item.group_id_hex == group_hex && item.name() == SmallStateItemName::Mute)
    );

    assert_eq!(app.kept_recovery_key().unwrap(), Some(vec![0xB7; 32]));
    assert_eq!(app.backup_schedule().unwrap().next_pass_at, 1_770_005_000);
    assert_eq!(app.backup_runs().unwrap().len(), 1);
    assert_eq!(
        app.due_condemned_backup_blobs(&[0xB7; 32], 1_770_000_060)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        app.backup_restore_archives_for_chat(&group_id)
            .unwrap()
            .len(),
        1
    );

    let draft = app
        .selected_message_draft(&group_hex)
        .unwrap()
        .draft
        .unwrap();
    assert_eq!(draft.content, "inline draft from v0.17.0");
    assert_eq!(draft.media_attachments.len(), 1);
    assert!(!draft.media_attachments[0].file_backed);
    assert_eq!(
        app.attachment_keep_media().unwrap(),
        AttachmentKeepMedia::SixMonths
    );

    assert_common_post_upgrade_invariants(&store, &db_path, &key, 207, false);
}

#[test]
fn v0_19_0_gen3_epoch_gap_and_gen2_drop_upgrades_to_head() {
    let plain = hydrate_plaintext_in_memory(FIXTURE_V0_19_0);
    assert_eq!(
        scalar_i64(&plain, "SELECT max(version) FROM cgka_schema_migrations"),
        218
    );
    assert_eq!(
        scalar_i64(
            &plain,
            "SELECT count(*) FROM account_recovery_epoch_gap_retries"
        ),
        1
    );
    assert_eq!(
        scalar_i64(&plain, "SELECT count(*) FROM app_epoch_stall_evidence"),
        1
    );
    assert_eq!(
        scalar_i64(&plain, "SELECT count(*) FROM account_recovery_coverage"),
        3
    );
    assert_eq!(
        scalar_i64(&plain, "SELECT count(*) FROM account_recovery_units"),
        3
    );

    let (_dir, db_path, key) = export_encrypted_fixture(&plain, 0x19);
    drop(plain);

    let store = SqliteAccountStorage::open_encrypted(&db_path, &key).unwrap();
    let app = store.app_storage();

    let group_id = GroupId::new(vec![0x19; 16]);
    let group_hex = hex::encode([0x19_u8; 16]);
    assert_eq!(
        store.get_group(&group_id).unwrap().name,
        "v0.19.0 Fixture Chat"
    );

    // Migration 0228 canonicalizes the mixed-case device group id to lowercase.
    let dev_groups = app.device_groups().unwrap();
    assert_eq!(dev_groups.len(), 2);
    assert!(
        dev_groups.iter().any(
            |row| row.group_id_hex == "29".repeat(16) && row.trust == DeviceGroupTrust::Created
        )
    );
    assert!(dev_groups.iter().any(
        |row| row.group_id_hex == "abcd".repeat(8) && row.trust == DeviceGroupTrust::Untrusted
    ));

    // File-backed draft attachment (0209) + rebuilt local_message_submissions (0226).
    let draft = app
        .selected_message_draft(&group_hex)
        .unwrap()
        .draft
        .unwrap();
    assert_eq!(draft.media_attachments.len(), 1);
    assert!(draft.media_attachments[0].file_backed);
    assert_eq!(
        app.message_draft_attachment_files(&group_hex)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        app.local_submission(&group_hex, "token-v019-1")
            .unwrap()
            .unwrap()
            .state,
        0
    );

    // Gen-3 epoch-gap table (0232) retains migrated demand, while registered + Inbox
    // coverage & units survive 0233 and unregistered leaked group-route rows are purged.
    {
        let conn = store.lock().unwrap();
        assert_eq!(
            scalar_i64(
                &conn,
                "SELECT count(*) FROM account_recovery_epoch_gaps WHERE stalled_epoch = 4 AND visits = 1"
            ),
            1
        );
        assert_eq!(
            scalar_i64(&conn, "SELECT count(*) FROM account_recovery_coverage"),
            2
        );
        assert_eq!(
            scalar_i64(&conn, "SELECT count(*) FROM account_recovery_units"),
            2
        );
        let leaked_route_hex = "49".repeat(32);
        assert_eq!(
            scalar_i64(
                &conn,
                &format!(
                    "SELECT count(*) FROM account_recovery_coverage
                     WHERE route_kind = 1 AND route_id = x'{leaked_route_hex}'"
                )
            ),
            0
        );
        assert_eq!(
            scalar_i64(
                &conn,
                &format!(
                    "SELECT count(*) FROM account_recovery_units
                     WHERE route_kind = 1 AND route_id = x'{leaked_route_hex}'"
                )
            ),
            0
        );
    }

    assert_common_post_upgrade_invariants(&store, &db_path, &key, 218, true);
}

#[test]
fn historical_era_fixtures_upgrade_on_plaintext_in_memory_and_encrypted_open_refuses_plaintext_files()
 {
    for (tag_version, expected_created_empty, fixture_sql) in [
        (116_i64, false, FIXTURE_V0_14_0),
        (207_i64, false, FIXTURE_V0_17_0),
        (218_i64, true, FIXTURE_V0_19_0),
    ] {
        let conn = hydrate_plaintext_in_memory(fixture_sql);
        let options = SqliteStorageOptions {
            cipher_memory_security: strict_storage_test_enabled(),
            ..SqliteStorageOptions::default()
        };
        let store = SqliteAccountStorage::from_connection_with_options(conn, options).unwrap();
        assert_eq!(
            store.migration_summary().0,
            expected_migrations_after(tag_version)
        );
        assert_eq!(store.was_created_empty().unwrap(), expected_created_empty);
        {
            let guard = store.lock().unwrap();
            let integrity: String = guard
                .query_row("PRAGMA integrity_check", [], |row| row.get(0))
                .unwrap();
            assert_eq!(integrity, "ok");
        }
        store.close().unwrap();
    }

    // Encrypted open must refuse plaintext files and encrypted files with the wrong key.
    let dir = tempfile::tempdir().unwrap();
    let plaintext_path = dir.path().join("plaintext-v019.sqlite");
    let plain_conn = Connection::open(&plaintext_path).unwrap();
    plain_conn.execute_batch(FIXTURE_V0_19_0).unwrap();
    drop(plain_conn);
    let err = SqliteAccountStorage::open_encrypted(&plaintext_path, &SqlCipherKey::raw([0x19; 32]))
        .err()
        .expect("open_encrypted must refuse plaintext fixture file");
    assert!(!matches!(
        err,
        StorageError::UnsupportedSchemaVersion { .. }
    ));

    let plain = hydrate_plaintext_in_memory(FIXTURE_V0_19_0);
    let (_enc_dir, enc_path, _right_key) = export_encrypted_fixture(&plain, 0x19);
    let wrong_key = SqlCipherKey::raw([0x99; 32]);
    let wrong_err = SqliteAccountStorage::open_encrypted(&enc_path, &wrong_key)
        .err()
        .expect("open_encrypted must fail closed on wrong key");
    assert!(!matches!(
        wrong_err,
        StorageError::UnsupportedSchemaVersion { .. }
    ));
}

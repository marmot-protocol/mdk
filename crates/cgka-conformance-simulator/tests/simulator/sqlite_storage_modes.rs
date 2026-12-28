use std::cell::Cell;

use cgka_conformance_simulator::{ClientBuilder, HarnessStorageMode, TransportBus};
use cgka_traits::engine::GroupEvent;
use cgka_traits::storage::GroupStorage;
use rusqlite::trace::{TraceEvent, TraceEventCodes};
use storage_sqlite::{
    SqlCipherHardening, SqlCipherKey, SqliteAccountStorage, SqliteStorageOptions,
    open_hardened_sqlcipher,
};

use super::pad32;

#[tokio::test]
async fn encrypted_file_restart_closes_reopens_and_hydrates_group_state() {
    let dir = tempfile::tempdir().expect("storage directory");
    let path = dir.path().join("alice.sqlite3");
    let key = SqlCipherKey::raw([0x62; 32]);
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice"))
        .file_backed_storage(&path, key, SqliteStorageOptions::default())
        .attach(&bus);
    let member_id = alice.member_id();

    let (group_id, pending) = alice
        .create_group("file-backed", Vec::new(), Vec::new())
        .await;
    alice.confirm(pending).await;
    let before = alice
        .storage()
        .get_group(&group_id)
        .expect("group persisted before restart");

    let original_writer = alice.storage().closer();
    assert!(
        !original_writer.is_released(),
        "writer must be live before restart"
    );
    alice.restart();
    assert!(
        original_writer.is_released(),
        "restart must release the original writer"
    );
    alice
        .storage()
        .execute_batch_for_test(
            "CREATE TEMP TABLE writer_mode (mode INTEGER NOT NULL CHECK (mode = 2));
             INSERT INTO writer_mode VALUES ((SELECT synchronous FROM pragma_synchronous));
             DROP TABLE writer_mode;",
        )
        .expect("reopened writer must use synchronous=FULL");

    assert_eq!(alice.member_id(), member_id);
    assert_eq!(alice.epoch(), before.epoch);
    assert_eq!(
        alice
            .storage()
            .get_group(&group_id)
            .expect("group persisted after restart"),
        before
    );
    assert_eq!(alice.database_path(), Some(path.as_path()));

    let bytes = std::fs::read(&path).expect("read encrypted database");
    assert!(
        !bytes.starts_with(b"SQLite format 3\0"),
        "SQLCipher database must not expose a plaintext SQLite header"
    );

    let inspection = rusqlite::Connection::open(&path).expect("open inspection connection");
    let inspection_key = SqlCipherKey::raw([0x62; 32]);
    open_hardened_sqlcipher(
        &inspection,
        &inspection_key,
        SqlCipherHardening::cipher_only(),
    )
    .expect("key inspection connection");
    let journal_mode: String = inspection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .expect("read journal mode");
    let synchronous: i64 = inspection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .expect("read synchronous mode");
    assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(synchronous, 2, "production default must be FULL");
}

#[tokio::test]
async fn captured_application_events_are_not_replayed_after_restart() {
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice-outbox")).attach(&bus);
    let mut bob = ClientBuilder::new(pad32(b"bob-outbox")).attach(&bus);
    let bob_key_package = bob.fresh_key_package().await;

    let (_group_id, pending) = alice
        .create_group("outbox-ack", vec![bob_key_package], Vec::new())
        .await;
    alice.confirm(pending).await;
    bus.deliver_all();
    bob.tick().await;
    assert_eq!(
        bob.drain_events()
            .iter()
            .filter(|event| matches!(event, GroupEvent::GroupJoined { .. }))
            .count(),
        1,
    );

    bob.restart();
    assert!(
        bob.drain_events()
            .iter()
            .all(|event| !matches!(event, GroupEvent::GroupJoined { .. })),
        "captured Welcome delivery must be acknowledged before restart",
    );

    alice.send_app(b"fresh chat".to_vec()).await;
    bus.deliver_all();
    bob.tick().await;
    let delivered = bob.drain_events();
    assert_eq!(
        delivered
            .iter()
            .filter(|event| matches!(event, GroupEvent::MessageReceived { .. }))
            .count(),
        1,
    );

    bob.restart();
    assert!(
        bob.drain_events()
            .iter()
            .all(|event| !matches!(event, GroupEvent::MessageReceived { .. })),
        "captured application delivery must be acknowledged before restart",
    );
}

#[tokio::test]
async fn encrypted_file_harness_write_retries_a_busy_writer() {
    let dir = tempfile::tempdir().expect("storage directory");
    let path = dir.path().join("busy.sqlite3");
    let options = SqliteStorageOptions {
        busy_timeout_ms: 50,
        ..SqliteStorageOptions::default()
    };
    let key = SqlCipherKey::raw([0x63; 32]);
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice-busy"))
        .file_backed_storage(&path, key, options.clone())
        .attach(&bus);

    let peer_key = SqlCipherKey::raw([0x63; 32]);
    let peer = SqliteAccountStorage::open_encrypted_with_options(&path, &peer_key, options)
        .expect("peer storage opens");
    peer.execute_batch_for_test("BEGIN IMMEDIATE")
        .expect("peer holds writer lock");
    thread_local! {
        static BLOCKER: Cell<Option<SqliteAccountStorage>> = const { Cell::new(None) };
        static ATTEMPTS: Cell<usize> = const { Cell::new(0) };
    }
    ATTEMPTS.set(0);
    BLOCKER.set(Some(peer));
    alice
        .storage()
        .trace_queries_for_test(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(|event| {
                if let TraceEvent::Stmt(_, sql) = event
                    && sql == "BEGIN IMMEDIATE"
                {
                    ATTEMPTS.set(ATTEMPTS.get() + 1);
                    if ATTEMPTS.get() == 2 {
                        drop(BLOCKER.take());
                    }
                }
            }),
        )
        .expect("observe retries on the harness writer");
    let key_package = alice.fresh_key_package().await;
    assert!(
        ATTEMPTS.get() >= 2,
        "writer must retry while peer holds the lock"
    );
    assert!(!key_package.bytes().is_empty());
}

#[test]
fn storage_mode_parser_accepts_cli_names() {
    for alias in ["memory", "in-memory", "sqlite-memory"] {
        assert_eq!(
            HarnessStorageMode::parse(alias).unwrap_or_else(|err| panic!("{alias}: {err}")),
            HarnessStorageMode::InMemorySqlite,
            "alias {alias:?} must map to in-memory sqlite"
        );
    }
    for alias in ["file", "file-backed", "tempfile"] {
        assert_eq!(
            HarnessStorageMode::parse(alias).unwrap_or_else(|err| panic!("{alias}: {err}")),
            HarnessStorageMode::TempFileBackedSqlite,
            "alias {alias:?} must map to file-backed sqlite"
        );
    }
    for invalid in ["", "MEMORY", "disk", "memory "] {
        let err = HarnessStorageMode::parse(invalid).expect_err(&format!(
            "invalid storage mode {invalid:?} must be rejected"
        ));
        assert!(
            err.contains("--storage") && err.contains(&format!("{invalid:?}")),
            "rejection for {invalid:?} must name accepted modes and input: {err}"
        );
    }
}

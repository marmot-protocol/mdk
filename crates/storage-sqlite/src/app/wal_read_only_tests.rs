use crate::app::chat_list::{
    ChatListFilter, ChatListQuery, ChatListView, ChatListViewQuery, ChatListWindowQuery,
};
use crate::app::chat_presentation::{
    ChatPresentationVersion, ConversationPresentation, PresentationResolution, PresentationSource,
    PresentationText, SelectedAvatar, StoredChatPresentation,
};
use crate::app::emoji_sets::{StoredEmojiSet, StoredEmojiSetEntry, StoredEmojiSetVersion};
use crate::app::stickers::{StoredSticker, StoredStickerPack, StoredStickerPackVersion};
use crate::app::timeline::{ConversationWindowQuery, ImportedAppEvent, TimelineMessageQuery};
use crate::{
    AccountAttachmentQuery, SqlCipherKey, SqliteAccountStorage, SqliteAppStorage,
    SqliteJournalMode, SqliteStorageOptions, StoredAppEvent,
};
use cgka_traits::MARMOT_APP_EVENT_KIND_CHAT;
use cgka_traits::app_components::DeviceSlotId;
use cgka_traits::storage::{StorageError, StorageProvider, StorageResult};
use std::sync::{Arc, mpsc};
use std::time::Duration;

const LOCAL: &str = "aa";
const GROUP: &str = "00112233445566778899aabbccddeeff";

fn key() -> SqlCipherKey {
    SqlCipherKey::raw([0x6b; 32])
}

fn no_mentions(_: &str, _: &[Vec<String>]) -> bool {
    false
}

fn seed_rich_account(store: &SqliteAccountStorage) {
    let app = store.app_storage();
    let peer = "bb".repeat(32);
    let local = "aa".repeat(32);
    {
        let conn = store.lock().unwrap();
        conn.execute(
            "INSERT INTO account_groups(group_id_hex, endpoint, profile_name, updated_at, member_count)
             VALUES (?1, '', 'Alpha Room', 7, 2)",
            [GROUP],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_read_state(group_id_hex, initialized_at, updated_at)
             VALUES (?1, 0, 0)",
            [GROUP],
        )
        .unwrap();
    }
    app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();
    app.set_chat_presentation_members(GROUP, &[local, peer.clone()])
        .unwrap();
    let input = app.chat_presentation_input(GROUP).unwrap().unwrap();
    app.store_chat_presentation(
        &input,
        &StoredChatPresentation {
            presentation: ConversationPresentation {
                title: PresentationText::Literal("Alpha Room".into()),
                avatar: SelectedAvatar::Placeholder {
                    stable_seed: "alpha".into(),
                    source: PresentationSource::Group,
                },
                title_source: PresentationSource::Group,
                avatar_source: PresentationSource::GroupFallback,
                peer_id: Some(peer.clone()),
                resolution: PresentationResolution::Cached,
                agent_session: None,
            },
            profile_version: Some(ChatPresentationVersion {
                store_epoch: app.chat_presentation_version().unwrap().store_epoch,
                revision: 1,
            }),
        },
    )
    .unwrap();

    let message_id = format!("{:064x}", 1);
    app.record_app_event(&StoredAppEvent {
        group_id_hex: GROUP.to_owned(),
        message_id_hex: message_id.clone(),
        source_message_id_hex: Some(format!("src-{message_id}")),
        source_epoch: Some(1),
        direction: "received".to_owned(),
        sender: peer,
        plaintext: "unique search needle".to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: vec![vec![
            "imeta".to_owned(),
            "url https://cdn.example/img.png".to_owned(),
            "m image/png".to_owned(),
        ]],
        recorded_at: 100,
        received_at: 100,
        origin_commit_id: None,
        moderation_grant: false,
    })
    .unwrap();
    app.refresh_chat_list_row(LOCAL, GROUP, &no_mentions)
        .unwrap();

    app.replace_emoji_set_if_newer(&StoredEmojiSet {
        coordinate: format!("30030:{}:pack", "aa".repeat(32)),
        kind: 30030,
        author_pubkey_hex: "aa".repeat(32),
        identifier: "pack".to_owned(),
        version: StoredEmojiSetVersion {
            event_id_hex: "cc".repeat(32),
            created_at: 10,
        },
        title: Some("Alpha Emoji".to_owned()),
        description: None,
        image_url: None,
        emoji: vec![StoredEmojiSetEntry {
            shortcode: "wave".to_owned(),
            url: "https://cdn.example/wave.png".to_owned(),
        }],
        skipped: Vec::new(),
        skipped_count: 0,
    })
    .unwrap();

    app.replace_sticker_pack_if_newer(&StoredStickerPack {
        coordinate: format!("30031:{}:stickers", "aa".repeat(32)),
        author_pubkey_hex: "aa".repeat(32),
        identifier: "stickers".to_owned(),
        version: StoredStickerPackVersion {
            event_id_hex: "dd".repeat(32),
            created_at: 10,
        },
        title: "Alpha Stickers".to_owned(),
        description: None,
        cover: None,
        stickers: vec![StoredSticker {
            shortcode: "spark".to_owned(),
            url: "https://cdn.example/spark.webp".to_owned(),
            sha256: "ee".repeat(32),
            mime: "image/webp".to_owned(),
            width: None,
            height: None,
            alt: None,
            emoji: None,
        }],
        license: None,
    })
    .unwrap();
    app.backfill_chat_list_agent_sessions().unwrap();
}

fn assert_all_ui_reads_succeed(app: &SqliteAppStorage) {
    app.backfill_chat_list_agent_sessions().unwrap();
    let message_id = format!("{:064x}", 1);
    let window = app
        .read_chat_list_window(ChatListWindowQuery {
            query: ChatListViewQuery {
                view: ChatListView::Chats,
                filter: Some(ChatListFilter::Text("alpha".into())),
            },
            limit: 10,
            anchors: Vec::new(),
            before_anchor: 0,
            now_ms: 1_000,
        })
        .unwrap();
    assert_eq!(window.page.rows.len(), 1);
    assert_eq!(
        app.chat_list_rows(ChatListQuery::default()).unwrap().len(),
        1
    );
    assert!(app.chat_list_row(GROUP).unwrap().is_some());
    assert_eq!(app.account_attention_total().unwrap().unread_count, 1);
    assert_eq!(app.account_unread_total().unwrap().unread_count, 1);
    assert!(app.chat_presentation(GROUP).is_ok());
    assert!(!app.chat_presentation_work_pending().unwrap());
    assert!(app.pending_chat_presentation_rows().unwrap().is_empty());
    assert!(app.chat_presentation_input(GROUP).unwrap().is_some());
    assert!(app.chat_presentation_checkpoint().is_ok());

    let ids_text = app
        .chat_list_ids(
            ChatListViewQuery {
                view: ChatListView::Chats,
                filter: Some(ChatListFilter::Text("alpha".into())),
            },
            1_000,
        )
        .unwrap();
    assert_eq!(ids_text, [GROUP]);
    let ids_msg = app
        .chat_list_ids(
            ChatListViewQuery {
                view: ChatListView::Chats,
                filter: Some(ChatListFilter::MessageText("needle".into())),
            },
            1_000,
        )
        .unwrap();
    assert_eq!(ids_msg, [GROUP]);

    let conv_window = app
        .conversation_window(GROUP, ConversationWindowQuery::default())
        .unwrap();
    assert_eq!(conv_window.page.messages.len(), 1);
    let snapshot = app
        .conversation_account_snapshot(GROUP, ConversationWindowQuery::default())
        .unwrap();
    assert_eq!(snapshot.page.page().messages.len(), 1);

    let timeline = app
        .message_timeline(TimelineMessageQuery {
            group_id_hex: Some(GROUP.to_owned()),
            search: Some("needle".to_owned()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(timeline.messages.len(), 1);
    assert!(app.timeline_message(GROUP, &message_id).unwrap().is_some());
    assert!(
        app.timeline_message_target(GROUP, &message_id)
            .unwrap()
            .is_some()
    );
    assert!(
        app.message_edit_history(GROUP, &message_id, None, 10)
            .unwrap()
            .versions
            .is_empty()
    );
    assert_eq!(
        app.attachment_history_page(GROUP, 10, None)
            .unwrap()
            .entries
            .len(),
        1
    );
    assert_eq!(
        app.account_attachment_history_page(&AccountAttachmentQuery::default(), 10, None)
            .unwrap()
            .entries
            .len(),
        1
    );
    assert_eq!(app.emoji_sets(false, Some("alpha"), 10).unwrap().len(), 1);
    assert_eq!(
        app.sticker_packs(false, Some("alpha"), 10).unwrap().len(),
        1
    );
}

#[test]
fn ui_reads_complete_concurrently_while_write_tx_or_compaction_holds_rw() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("concurrent-ro.sqlite");
    let store = SqliteAccountStorage::open_encrypted(&path, &key()).unwrap();
    seed_rich_account(&store);

    // 1. Hold an active RW write transaction on one thread while running every
    //    pure UI read on another thread.
    let (tx_entered_tx, tx_entered_rx) = mpsc::channel();
    let (tx_release_tx, tx_release_rx) = mpsc::channel();
    let writer = store.clone();
    let writer_handle = std::thread::spawn(move || {
        writer
            .with_transaction(|s| -> StorageResult<()> {
                s.lock()?
                    .execute(
                        "UPDATE account_groups SET endpoint = 'held' WHERE group_id_hex = ?1",
                        [GROUP],
                    )
                    .unwrap();
                let _ = tx_entered_tx.send(());
                tx_release_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("holder must wait for explicit release");
                Ok(())
            })
            .unwrap();
    });
    tx_entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("RW transaction did not start");

    let reader_app = store.app_storage();
    let (done_tx, done_rx) = mpsc::channel();
    let reader_handle = std::thread::spawn(move || {
        assert_all_ui_reads_succeed(&reader_app);
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("UI reads blocked behind active RW transaction");
    let _ = tx_release_tx.send(());
    reader_handle.join().unwrap();
    writer_handle.join().unwrap();

    // 2. Hold RW inside `compact_database_pausing_for_test`, verify UI reads
    //    complete concurrently, then release compaction and confirm WAL
    //    truncates cleanly (`Ok(true)`) alongside the idle RO companion.
    store.app_storage().make_non_incremental_for_test().unwrap();
    let (compact_entered_tx, compact_entered_rx) = mpsc::channel();
    let (compact_release_tx, compact_release_rx) = mpsc::channel();
    let compact_release_rx = Arc::new(std::sync::Mutex::new(compact_release_rx));
    let compactor = store.app_storage();
    let compact_handle = std::thread::spawn(move || {
        compactor.compact_database_pausing_for_test(&|| {
            let _ = compact_entered_tx.send(());
            compact_release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .expect("holder must wait for explicit release");
        })
    });
    compact_entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("compaction did not pause");

    let reader_app = store.app_storage();
    let (done_tx, done_rx) = mpsc::channel();
    let reader_handle = std::thread::spawn(move || {
        assert_all_ui_reads_succeed(&reader_app);
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("UI reads blocked behind held compaction");
    let _ = compact_release_tx.send(());
    reader_handle.join().unwrap();
    assert!(
        compact_handle.join().unwrap().unwrap(),
        "idle RO companion must not block WAL truncation after compaction"
    );
}

#[test]
fn same_thread_ui_reads_inside_transaction_see_uncommitted_writes_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tx-read-own-writes.sqlite");
    let store = SqliteAccountStorage::open_encrypted(&path, &key()).unwrap();
    seed_rich_account(&store);
    let app = store.app_storage();
    let slot = DeviceSlotId::from([9u8; 32]);
    let committed_id = format!("{:064x}", 98);
    let imported_id = format!("{:064x}", 99);

    app.set_device_labels(&[(slot, "Committed Phone".to_owned())])
        .unwrap();
    app.import_app_events(
        GROUP,
        &slot,
        &[ImportedAppEvent {
            message_id_hex: committed_id.clone(),
            source_epoch: 1,
            sender: "cc".repeat(32),
            plaintext: "committed tx message".to_owned(),
            kind: MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            created_at: 150,
            retention: None,
            moderation_grant: None,
            file_keys: Vec::new(),
        }],
        150,
    )
    .unwrap();
    assert_eq!(
        app.timeline_message(GROUP, &committed_id)
            .unwrap()
            .unwrap()
            .imported_from
            .unwrap()
            .device_label,
        "Committed Phone"
    );
    assert_eq!(
        app.latest_history_imports().unwrap()[0].source.device_label,
        "Committed Phone"
    );

    let outcome: Result<(), StorageError> = app.with_transaction(|| {
        app.set_device_labels(&[(slot, "Staging Phone".to_owned())])?;
        app.import_app_events(
            GROUP,
            &slot,
            &[ImportedAppEvent {
                message_id_hex: imported_id.clone(),
                source_epoch: 2,
                sender: "cc".repeat(32),
                plaintext: "uncommitted tx message".to_owned(),
                kind: MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                created_at: 200,
                retention: None,
                moderation_grant: None,
                file_keys: Vec::new(),
            }],
            200,
        )?;
        let msg = app
            .timeline_message(GROUP, &imported_id)?
            .expect("same-thread read inside tx must see uncommitted timeline row");
        assert_eq!(msg.plaintext, "uncommitted tx message");
        assert_eq!(
            msg.imported_from
                .as_ref()
                .map(|src| src.device_label.as_str()),
            Some("Staging Phone")
        );
        assert_eq!(
            app.timeline_message(GROUP, &committed_id)?
                .and_then(|m| m.imported_from)
                .map(|src| src.device_label),
            Some("Staging Phone".to_owned())
        );
        let imports = app.latest_history_imports()?;
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].source.device_label, "Staging Phone");
        Err(StorageError::Backend("force rollback".into()))
    });
    assert!(outcome.is_err());

    // After rollback, RO reads see neither the rolled-back row nor the
    // uncommitted device-label publish (`after_commit` discarded it).
    assert!(app.timeline_message(GROUP, &imported_id).unwrap().is_none());
    assert_eq!(
        app.timeline_message(GROUP, &committed_id)
            .unwrap()
            .unwrap()
            .imported_from
            .unwrap()
            .device_label,
        "Committed Phone"
    );
    let imports = app.latest_history_imports().unwrap();
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].source.device_label, "Committed Phone");
}

#[test]
fn device_labels_sync_to_read_only_connection_when_idle_and_when_busy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device-labels-sync.sqlite");
    let store = SqliteAccountStorage::open_encrypted(&path, &key()).unwrap();
    seed_rich_account(&store);
    let app = store.app_storage();
    let slot = DeviceSlotId::from([7u8; 32]);
    let imported_id = format!("{:064x}", 77);

    app.set_device_labels(&[(slot, "Phone 1".to_owned())])
        .unwrap();
    app.import_app_events(
        GROUP,
        &slot,
        &[ImportedAppEvent {
            message_id_hex: imported_id.clone(),
            source_epoch: 2,
            sender: "cc".repeat(32),
            plaintext: "imported".to_owned(),
            kind: MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            created_at: 200,
            retention: None,
            moderation_grant: None,
            file_keys: Vec::new(),
        }],
        200,
    )
    .unwrap();
    assert_eq!(
        app.timeline_message(GROUP, &imported_id)
            .unwrap()
            .unwrap()
            .imported_from
            .unwrap()
            .device_label,
        "Phone 1"
    );
    assert_eq!(
        app.latest_history_imports().unwrap()[0].source.device_label,
        "Phone 1"
    );

    // Hold the RO lock on a background thread while `set_device_labels` commits
    // a rename on RW: the writer must NOT block on the held RO lock, and the
    // next RO read after releasing must pick up the new label lazily.
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let holder_conn = store.connection.clone();
    let holder = std::thread::spawn(move || {
        let _guard = holder_conn.lock_read_only().unwrap();
        let _ = held_tx.send(());
        release_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("holder must wait for explicit release");
    });
    held_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let writer_app = app.clone();
    let (wrote_tx, wrote_rx) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        writer_app
            .set_device_labels(&[(slot, "Laptop 2".to_owned())])
            .unwrap();
        let _ = wrote_tx.send(());
    });
    wrote_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("set_device_labels must not wait for a held RO connection");
    writer.join().unwrap();

    let _ = release_tx.send(());
    holder.join().unwrap();

    assert_eq!(
        app.timeline_message(GROUP, &imported_id)
            .unwrap()
            .unwrap()
            .imported_from
            .unwrap()
            .device_label,
        "Laptop 2"
    );
    assert_eq!(
        app.latest_history_imports().unwrap()[0].source.device_label,
        "Laptop 2"
    );
}

#[test]
fn read_only_companion_hardening_and_mode_gating() {
    assert!(
        !SqliteAccountStorage::in_memory()
            .unwrap()
            .connection
            .has_read_only_companion()
    );

    let dir = tempfile::tempdir().unwrap();
    let delete_path = dir.path().join("delete-journal.sqlite");
    let delete_store = SqliteAccountStorage::open_encrypted_with_options(
        &delete_path,
        &key(),
        SqliteStorageOptions {
            journal_mode: SqliteJournalMode::Delete,
            ..SqliteStorageOptions::default()
        },
    )
    .unwrap();
    assert!(!delete_store.connection.has_read_only_companion());

    let wal_path = dir.path().join("wal.sqlite");
    let wal_store = SqliteAccountStorage::open_encrypted(&wal_path, &key()).unwrap();
    assert!(wal_store.connection.has_read_only_companion());

    let ro = wal_store.connection.lock_read_only().unwrap();
    let pragma_i64 = |name: &str| -> i64 {
        ro.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(pragma_i64("query_only"), 1);
    assert_eq!(pragma_i64("temp_store"), 2);
    assert_eq!(pragma_i64("trusted_schema"), 0);

    let err = ro
        .execute_batch("CREATE TABLE main.ro_write_probe (id INTEGER)")
        .unwrap_err();
    assert_eq!(
        err.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ReadOnly),
        "unexpected error under query_only: {err}"
    );
    // Even if `query_only` were turned off locally, `SQLITE_OPEN_READ_ONLY`
    // rejects writes to `main` at the VFS layer.
    ro.pragma_update(None, "query_only", false).unwrap();
    let vfs_err = ro
        .execute_batch("CREATE TABLE main.ro_write_probe (id INTEGER)")
        .unwrap_err();
    ro.pragma_update(None, "query_only", true).unwrap();
    assert_eq!(
        vfs_err.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ReadOnly),
        "SQLITE_OPEN_READ_ONLY must reject writes to main: {vfs_err}"
    );
}

#[test]
fn close_and_closer_and_drop_fail_closed_for_ui_reads() {
    let dir = tempfile::tempdir().unwrap();
    let wal_len = |path: &std::path::Path| {
        std::fs::metadata(format!("{}-wal", path.display()))
            .map(|m| m.len())
            .unwrap_or(0)
    };

    // 1. `store.close()` closes RO + checkpoints/truncates RW WAL and fails subsequent UI reads.
    let path1 = dir.path().join("close1.sqlite");
    let store = SqliteAccountStorage::open_encrypted(&path1, &key()).unwrap();
    let app = store.app_storage();
    let closer = store.closer();
    seed_rich_account(&store);
    assert_all_ui_reads_succeed(&app);
    assert!(wal_len(&path1) > 0);
    store.close().unwrap();
    assert!(store.is_closed());
    assert!(closer.is_released());
    assert_eq!(wal_len(&path1), 0);
    assert!(matches!(
        app.read_chat_list_window(ChatListWindowQuery {
            query: ChatListView::Chats.into(),
            limit: 10,
            anchors: Vec::new(),
            before_anchor: 0,
            now_ms: 0,
        }),
        Err(crate::ChatListPageError::Storage(StorageError::Closed(_)))
    ));
    assert!(matches!(
        app.conversation_window(GROUP, ConversationWindowQuery::default()),
        Err(crate::ConversationOpenError::Storage(StorageError::Closed(
            _
        )))
    ));
    assert!(matches!(
        app.message_timeline(TimelineMessageQuery::default()),
        Err(StorageError::Closed(_))
    ));
    assert!(matches!(
        app.attachment_history_page(GROUP, 10, None),
        Err(crate::AttachmentHistoryError::Storage(
            StorageError::Closed(_)
        ))
    ));
    assert!(matches!(
        app.account_attention_total(),
        Err(StorageError::Closed(_))
    ));

    // 2. `DatabaseCloser::begin_close()` + `close()` waits out an active RO reader,
    //    truncates WAL, and marks `is_released()` true.
    let path2 = dir.path().join("close2.sqlite");
    let store2 = SqliteAccountStorage::open_encrypted(&path2, &key()).unwrap();
    seed_rich_account(&store2);
    let closer2 = store2.closer();
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let conn2 = store2.connection.clone();
    let reader = std::thread::spawn(move || {
        let _ro = conn2.lock_read_only().unwrap();
        let _ = held_tx.send(());
        release_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("holder must wait for explicit release");
    });
    held_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    closer2.begin_close();
    assert!(matches!(
        store2.app_storage().chat_presentation_version(),
        Err(StorageError::Closed(_))
    ));
    let closing = {
        let closer2 = closer2.clone();
        std::thread::spawn(move || closer2.close())
    };
    let _ = release_tx.send(());
    reader.join().unwrap();
    closing.join().unwrap().unwrap();
    assert!(closer2.is_released());
    assert_eq!(wal_len(&path2), 0);

    // 3. Dropping the last handle without `.close()` drops RO before RW and marks released.
    let path3 = dir.path().join("close3.sqlite");
    let closer3 = {
        let store3 = SqliteAccountStorage::open_encrypted(&path3, &key()).unwrap();
        seed_rich_account(&store3);
        assert_all_ui_reads_succeed(&store3.app_storage());
        store3.closer()
    };
    assert!(closer3.is_released());

    // 4. Unilateral RO retirement while RW stays open falls back cleanly to RW,
    //    and a subsequent `close()` still fails closed for UI reads.
    let path4 = dir.path().join("close4.sqlite");
    let store4 = SqliteAccountStorage::open_encrypted(&path4, &key()).unwrap();
    seed_rich_account(&store4);
    store4.connection.close_read_only_for_test().unwrap();
    assert_all_ui_reads_succeed(&store4.app_storage());
    store4.close().unwrap();
    assert!(matches!(
        store4.app_storage().account_attention_total(),
        Err(StorageError::Closed(_))
    ));
}

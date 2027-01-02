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
use crate::base::test_support::{member_id, mid, sample_group};
use crate::{
    AccountAttachmentQuery, SqlCipherKey, SqliteAccountStorage, SqliteAppStorage,
    SqliteJournalMode, SqliteStorageOptions, SqliteTimingOperation, StoredAppEvent,
};
use cgka_traits::app_components::DeviceSlotId;
use cgka_traits::storage::{
    DisbandCandidate, DisbandCandidateStorage, DisbandRequest, DisbandRequestStatus,
    DisbandRequestStorage, DisbandTombstoneStorage, LeaveRequest, LeaveRequestStorage,
    StorageError, StorageProvider, StorageResult,
};
use cgka_traits::types::{EpochId, GroupId};
use cgka_traits::{DisbandTombstone, MARMOT_APP_EVENT_KIND_CHAT};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

const LOCAL: &str = "aa";
const GROUP: &str = "00112233445566778899aabbccddeeff";

fn group_id() -> GroupId {
    GroupId::new(hex::decode(GROUP).unwrap())
}

fn remote_avatar(cache_key: &str) -> SelectedAvatar {
    SelectedAvatar::RemoteImage {
        url: format!("https://cdn.example/{cache_key}.png"),
        cache_key: cache_key.to_owned(),
    }
}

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
    let blocked_peer = "dd".repeat(32);
    store.put_group(&sample_group(group_id(), 1, 2)).unwrap();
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
        conn.execute(
            "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 100)",
            [&blocked_peer],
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
}

fn assert_all_ui_reads_succeed(app: &SqliteAppStorage) {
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
    assert!(
        app.ensure_chat_read_state_initialized(LOCAL, GROUP, &no_mentions)
            .unwrap()
            .is_some()
    );
    assert_eq!(app.account_attention_total().unwrap().unread_count, 1);
    assert!(app.selected_message_draft(GROUP).unwrap().draft.is_none());
    assert_eq!(app.account_unread_total().unwrap().unread_count, 1);
    assert!(app.chat_presentation(GROUP).is_ok());
    assert!(!app.chat_presentation_work_pending().unwrap());
    assert!(app.pending_chat_presentation_rows().unwrap().is_empty());
    assert!(app.chat_presentation_input(GROUP).unwrap().is_some());
    assert!(app.chat_presentation_checkpoint().is_ok());

    for filter in [
        ChatListFilter::Text("alpha".into()),
        ChatListFilter::MessageText("needle".into()),
    ] {
        let query = ChatListViewQuery {
            view: ChatListView::Chats,
            filter: Some(filter),
        };
        assert_eq!(app.chat_list_ids(query, 1_000).unwrap(), [GROUP]);
    }

    let conv_window = app
        .conversation_window(GROUP, ConversationWindowQuery::default())
        .unwrap();
    assert_eq!(conv_window.page.messages.len(), 1);
    let snapshot = app
        .conversation_account_snapshot(GROUP, ConversationWindowQuery::default())
        .unwrap();
    assert_eq!(snapshot.page.page().messages.len(), 1);
    let snapshot_or_refresh = app
        .conversation_account_snapshot_or_refresh(
            LOCAL,
            GROUP,
            ConversationWindowQuery::default(),
            &no_mentions,
        )
        .unwrap();
    assert_eq!(snapshot_or_refresh.page.page().messages.len(), 1);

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
    let peer = "bb".repeat(32);
    let blocked_peer = "dd".repeat(32);
    assert!(app.is_user_blocked(&blocked_peer).unwrap());
    assert!(!app.is_user_blocked(&peer).unwrap());
    let avatar = remote_avatar("avatar-alpha");
    let avatars = app
        .avatar_target_presentations(GROUP, &[(None, &avatar), (Some(&peer), &avatar)], 1_000)
        .unwrap();
    assert_eq!(avatars.len(), 2);
    assert!(avatars[0].is_some());
    assert!(avatars[1].is_some());
    let group_state = app.account_group_state(GROUP).unwrap().unwrap();
    assert_eq!(group_state.group.group_id_hex, GROUP);
    assert_eq!(group_state.group.profile_name, "Alpha Room");
    assert!(group_state.leave_request.is_none());
    assert!(group_state.disband_request.is_none());
    assert!(!group_state.has_disband_candidates);
    assert!(!group_state.disbanded);
}

fn read_while_held(app: SqliteAppStorage, release: mpsc::Sender<()>, failure: &str) {
    let (done_tx, done_rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        assert_all_ui_reads_succeed(&app);
        let _ = done_tx.send(());
    });
    done_rx.recv_timeout(Duration::from_secs(5)).expect(failure);
    let _ = release.send(());
    reader.join().unwrap();
}

fn hold_reader(store: &SqliteAccountStorage) -> (mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let conn = store.connection.clone();
    let reader = std::thread::spawn(move || {
        let _guard = conn.lock_read_only().unwrap();
        let _ = held_tx.send(());
        release_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("holder must wait for explicit release");
    });
    held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    (release_tx, reader)
}

/// The account worker asks for the next send in every pass that has one ready,
/// so the answer waits neither for another thread's write transaction nor for a
/// long read, such as a search. With both under way it is busy, at once. The
/// whole row, which it reads right before the send writes, is busy during any
/// write.
#[test]
fn next_submission_waits_for_no_other_thread() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("next-submission.sqlite");
    let store = SqliteAccountStorage::open_encrypted(&path, &key()).unwrap();
    seed_rich_account(&store);
    let app = store.app_storage();
    assert_eq!(app.next_local_submission_identity().unwrap(), None);
    for token in ["first", "second"] {
        app.insert_local_submission(&crate::LocalSubmission {
            group_id_hex: GROUP.to_owned(),
            client_token: token.to_owned(),
            message_id_hex: format!("message-{token}"),
            request_hash: vec![1; 32],
            payload_hash: vec![2; 32],
            payload: Some(vec![3]),
            request_json: Some("{}".to_owned()),
            media_upload_receipt_json: None,
            state: 0,
            outcome_json: None,
        })
        .unwrap();
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let writer = store.clone();
    let writing = std::thread::spawn(move || {
        writer
            .with_transaction(|s| -> StorageResult<()> {
                s.app_storage()
                    .finish_local_submission(GROUP, "first", None)?;
                let _ = entered_tx.send(());
                release_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("holder must wait for explicit release");
                Ok(())
            })
            .unwrap();
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let identity = |id: &str| Some((GROUP.to_owned(), id.to_owned()));
    assert_eq!(
        next_identity_meanwhile(&store)
            .expect("the look waited for a writer")
            .unwrap(),
        identity("message-first"),
        "uncommitted work is not visible to another thread"
    );
    let row = next_row_meanwhile(&store).expect("the read before a send waited for a writer");
    assert!(matches!(row, Err(StorageError::Busy(_))), "{row:?}");
    let (release_reader, reader) = hold_reader(&store);
    let both_taken =
        next_identity_meanwhile(&store).expect("the look waited for a reader and a writer");
    assert!(
        matches!(both_taken, Err(StorageError::Busy(_))),
        "{both_taken:?}"
    );
    let _ = release_tx.send(());
    writing.join().unwrap();
    assert_eq!(
        next_identity_meanwhile(&store)
            .expect("the look waited for a reader")
            .unwrap(),
        identity("message-second")
    );
    assert_eq!(
        next_row_meanwhile(&store)
            .expect("the read before a send waited for a reader")
            .unwrap(),
        identity("message-second")
    );
    let _ = release_reader.send(());
    reader.join().unwrap();
}

/// What another thread learns of the next send within five seconds.
fn next_identity_meanwhile(
    store: &SqliteAccountStorage,
) -> Result<StorageResult<Option<(String, String)>>, mpsc::RecvTimeoutError> {
    answer_meanwhile(store, SqliteAppStorage::next_local_submission_identity)
}

/// The same for the read of the whole row, by its ids.
fn next_row_meanwhile(
    store: &SqliteAccountStorage,
) -> Result<StorageResult<Option<(String, String)>>, mpsc::RecvTimeoutError> {
    answer_meanwhile(store, |app| {
        let row = app.try_next_local_submission()?;
        Ok(row.map(|row| (row.group_id_hex, row.message_id_hex)))
    })
}

/// What `ask` answers on another thread within five seconds.
fn answer_meanwhile<T: Send + 'static>(
    store: &SqliteAccountStorage,
    ask: impl FnOnce(&SqliteAppStorage) -> T + Send + 'static,
) -> Result<T, mpsc::RecvTimeoutError> {
    let (tx, rx) = mpsc::channel();
    let app = store.app_storage();
    std::thread::spawn(move || {
        let _ = tx.send(ask(&app));
    });
    rx.recv_timeout(Duration::from_secs(5))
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

    read_while_held(
        store.app_storage(),
        tx_release_tx,
        "UI reads blocked behind active RW transaction",
    );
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

    read_while_held(
        store.app_storage(),
        compact_release_tx,
        "UI reads blocked behind held compaction",
    );
    assert!(
        compact_handle.join().unwrap().unwrap(),
        "idle RO companion must not block WAL truncation after compaction"
    );
}

fn import_chat(
    app: &SqliteAppStorage,
    slot: &DeviceSlotId,
    id: &str,
    source_epoch: u64,
    body: &str,
    created_at: u64,
) -> StorageResult<()> {
    let event = ImportedAppEvent {
        message_id_hex: id.to_owned(),
        source_epoch,
        sender: "cc".repeat(32),
        plaintext: body.to_owned(),
        kind: MARMOT_APP_EVENT_KIND_CHAT,
        tags: Vec::new(),
        created_at,
        retention: None,
        moderation_grant: None,
        file_keys: Vec::new(),
    };
    app.import_app_events(GROUP, slot, &[event], created_at)?;
    Ok(())
}

fn imported_label(app: &SqliteAppStorage, id: &str) -> String {
    app.timeline_message(GROUP, id)
        .unwrap()
        .unwrap()
        .imported_from
        .unwrap()
        .device_label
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
    import_chat(&app, &slot, &committed_id, 1, "committed tx message", 150).unwrap();
    assert_eq!(imported_label(&app, &committed_id), "Committed Phone");
    assert_eq!(
        app.latest_history_imports().unwrap()[0].source.device_label,
        "Committed Phone"
    );

    let tx_blocked = "ee".repeat(32);
    let tx_avatar = remote_avatar("tx-staging-avatar");
    let initial_avatar = app
        .avatar_target_presentations(GROUP, &[(None, &tx_avatar)], 1_000)
        .unwrap()[0]
        .clone()
        .unwrap();
    assert!(initial_avatar.reference.is_none());
    let row_epoch: Vec<u8> = store
        .lock()
        .unwrap()
        .query_row(
            "SELECT presentation_row_epoch FROM chat_list_rows WHERE group_id_hex = ?1",
            [GROUP],
            |row| row.get(0),
        )
        .unwrap();
    let chat_owner = format!("chat:{}", hex::encode(row_epoch));

    let outcome: Result<(), StorageError> = store.with_transaction(|s| {
        app.set_device_labels(&[(slot, "Staging Phone".to_owned())])?;
        import_chat(&app, &slot, &imported_id, 2, "uncommitted tx message", 200)?;
        s.lock()?
            .execute(
                "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES (?1, 0, 200)",
                [&tx_blocked],
            )
            .unwrap();
        let staged_avatar_ref = app
            .request_avatar_acquisition(&chat_owner, &tx_avatar, true)?
            .expect("remote avatar acquisition must bind an asset reference");
        s.lock()?
            .execute(
                "UPDATE account_groups SET profile_name = 'Staging Room' WHERE group_id_hex = ?1",
                [GROUP],
            )
            .unwrap();
        let gid = group_id();
        s.put_leave_request(&LeaveRequest {
            group_id: gid.clone(),
            requested_at_ms: 4242,
            last_proposed_epoch: Some(EpochId(1)),
            last_proposal: None,
            blocked: None,
            retry: None,
        })?;
        s.put_disband_request(&DisbandRequest {
            group_id: gid.clone(),
            requested_at_ms: 5151,
            status: DisbandRequestStatus::Pending,
            last_prepared_epoch: Some(EpochId(1)),
        })?;
        s.put_disband_candidate(&DisbandCandidate {
            group_id: gid.clone(),
            source_epoch: EpochId(1),
            commit_id: mid(9),
            content_commit_id: mid(10),
            commit_digest: [0xA5; 32],
            actor: member_id(0),
            local_was_committer_leaf: false,
            former_members: Vec::new(),
        })?;
        s.put_disband_tombstone(
            &gid,
            &DisbandTombstone {
                epoch: EpochId(2),
                actor: member_id(0),
                origin_commit_id: None,
                commit_digest: [0x5A; 32],
                local_was_committer_leaf: false,
                former_members: Vec::new(),
                announced: false,
            },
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
        assert!(
            app.is_user_blocked(&tx_blocked)?,
            "same-thread read inside tx must see uncommitted user block"
        );
        let in_tx_avatar = app
            .avatar_target_presentations(GROUP, &[(None, &tx_avatar)], 1_000)?
            .pop()
            .flatten()
            .expect("same-thread avatar presentation must exist");
        assert_eq!(in_tx_avatar.reference, Some(staged_avatar_ref));
        let in_tx_group = app
            .account_group_state(GROUP)?
            .expect("same-thread composite group read must exist");
        assert_eq!(in_tx_group.group.profile_name, "Staging Room");
        assert_eq!(
            in_tx_group
                .leave_request
                .as_ref()
                .map(|req| req.requested_at_ms),
            Some(4242)
        );
        assert_eq!(
            in_tx_group
                .disband_request
                .as_ref()
                .map(|req| req.requested_at_ms),
            Some(5151)
        );
        assert!(in_tx_group.has_disband_candidates);
        assert!(in_tx_group.disbanded);
        Err(StorageError::Backend("force rollback".into()))
    });
    assert!(
        matches!(&outcome, Err(StorageError::Backend(detail)) if detail == "force rollback"),
        "{outcome:?}"
    );

    // After rollback, RO reads see neither the rolled-back rows nor the
    // uncommitted device-label publish (`after_commit` discarded it).
    assert!(app.timeline_message(GROUP, &imported_id).unwrap().is_none());
    assert_eq!(imported_label(&app, &committed_id), "Committed Phone");
    let imports = app.latest_history_imports().unwrap();
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].source.device_label, "Committed Phone");
    assert!(!app.is_user_blocked(&tx_blocked).unwrap());
    let after_rollback_avatar = app
        .avatar_target_presentations(GROUP, &[(None, &tx_avatar)], 1_000)
        .unwrap()
        .pop()
        .flatten()
        .unwrap();
    assert!(after_rollback_avatar.reference.is_none());
    let after_rollback_group = app.account_group_state(GROUP).unwrap().unwrap();
    assert_eq!(after_rollback_group.group.profile_name, "Alpha Room");
    assert!(after_rollback_group.leave_request.is_none());
    assert!(after_rollback_group.disband_request.is_none());
    assert!(!after_rollback_group.has_disband_candidates);
    assert!(!after_rollback_group.disbanded);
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
    import_chat(&app, &slot, &imported_id, 2, "imported", 200).unwrap();
    assert_eq!(imported_label(&app, &imported_id), "Phone 1");
    assert_eq!(
        app.latest_history_imports().unwrap()[0].source.device_label,
        "Phone 1"
    );

    // Hold the RO lock on a background thread while `set_device_labels` commits
    // a rename on RW: the writer must NOT block on the held RO lock, and the
    // next RO read after releasing must pick up the new label lazily.
    let (release_tx, holder) = hold_reader(&store);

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

    assert_eq!(imported_label(&app, &imported_id), "Laptop 2");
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
    assert!(matches!(
        app.is_user_blocked(&"dd".repeat(32)),
        Err(StorageError::Closed(_))
    ));
    assert!(matches!(
        app.avatar_target_presentations(GROUP, &[(None, &remote_avatar("avatar-alpha"))], 1_000),
        Err(StorageError::Closed(_))
    ));
    assert!(matches!(
        app.account_group_state(GROUP),
        Err(StorageError::Closed(_))
    ));

    // 2. `DatabaseCloser::begin_close()` + `close()` waits out an active RO reader,
    //    truncates WAL, and marks `is_released()` true.
    let path2 = dir.path().join("close2.sqlite");
    let store2 = SqliteAccountStorage::open_encrypted(&path2, &key()).unwrap();
    seed_rich_account(&store2);
    let closer2 = store2.closer();
    let (release_tx, reader) = hold_reader(&store2);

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

#[test]
fn account_group_state_reads_group_and_leave_request_from_one_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("group-state-snapshot.sqlite");
    let store = SqliteAccountStorage::open_encrypted(&path, &key()).unwrap();
    seed_rich_account(&store);

    let reader_app = store.app_storage();
    let done = Arc::new(AtomicBool::new(false));
    let reader_done = done.clone();
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let (started_tx, started_rx) = mpsc::channel();
    let (committed_tx, committed_rx) = mpsc::channel();
    let (leaving_tx, leaving_rx) = mpsc::channel();
    let mut pause = Some(started_tx);
    store
        .connection
        .lock_read_only()
        .unwrap()
        .authorizer(Some(move |ctx: AuthContext<'_>| {
            if matches!(
                ctx.action,
                AuthAction::Read {
                    table_name: "cgka_leave_requests",
                    ..
                }
            ) && let Some(started) = pause.take()
                && (started.send(()).is_err()
                    || committed_rx.recv_timeout(Duration::from_secs(5)).is_err())
            {
                return Authorization::Deny;
            }
            Authorization::Allow
        }))
        .unwrap();
    let reader = std::thread::spawn(move || {
        let mut reads = 0usize;
        loop {
            let state = reader_app
                .account_group_state(GROUP)
                .unwrap()
                .expect("seeded group must exist");
            if let Some(rest) = state.group.profile_name.strip_prefix("Leaving ") {
                let expected_ms: u64 = rest.parse().unwrap();
                assert_eq!(
                    state.leave_request.as_ref().map(|r| r.requested_at_ms),
                    Some(expected_ms),
                    "group row and leave request must come from the same WAL snapshot"
                );
                assert_eq!(
                    state.disband_request.as_ref().map(|r| r.requested_at_ms),
                    Some(expected_ms),
                    "group row and disband request must come from the same WAL snapshot"
                );
            } else {
                assert!(
                    state.group.profile_name == "Alpha Room"
                        || state.group.profile_name.starts_with("Active "),
                    "unexpected group profile_name: {}",
                    state.group.profile_name
                );
                assert!(
                    state.leave_request.is_none(),
                    "active group row must not observe a torn leave request: {state:?}"
                );
                assert!(
                    state.disband_request.is_none(),
                    "active group row must not observe a torn disband request: {state:?}"
                );
            }
            reads += 1;
            if reads == 1 {
                assert_eq!(state.group.profile_name, "Alpha Room");
            } else if reads == 2 {
                assert_eq!(state.group.profile_name, "Leaving 1");
                leaving_tx.send(()).unwrap();
            }
            if reader_done.load(Ordering::Acquire) {
                break;
            }
        }
        reads
    });
    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("reader did not reach the leave request");

    let gid = group_id();
    for step in 1u64..=50 {
        store
            .with_transaction(|s| -> StorageResult<()> {
                let leaving = step % 2 == 1;
                let name = if leaving {
                    format!("Leaving {step}")
                } else {
                    format!("Active {step}")
                };
                s.lock()?
                    .execute(
                        "UPDATE account_groups SET profile_name = ?1 WHERE group_id_hex = ?2",
                        rusqlite::params![name, GROUP],
                    )
                    .unwrap();
                if leaving {
                    s.put_leave_request(&LeaveRequest {
                        group_id: gid.clone(),
                        requested_at_ms: step,
                        last_proposed_epoch: None,
                        last_proposal: None,
                        blocked: None,
                        retry: None,
                    })?;
                    s.put_disband_request(&DisbandRequest {
                        group_id: gid.clone(),
                        requested_at_ms: step,
                        status: DisbandRequestStatus::Pending,
                        last_prepared_epoch: None,
                    })?;
                } else {
                    s.clear_leave_request(&gid)?;
                    s.clear_disband_request(&gid)?;
                }
                Ok(())
            })
            .unwrap();
        if step == 1 {
            committed_tx.send(()).unwrap();
            leaving_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("reader did not see Leaving 1");
        }
    }

    done.store(true, Ordering::Release);
    let reads = reader.join().unwrap();
    assert!(reads >= 2);
    let final_state = store
        .app_storage()
        .account_group_state(GROUP)
        .unwrap()
        .unwrap();
    assert_eq!(final_state.group.profile_name, "Active 50");
    assert!(final_state.leave_request.is_none());
    assert!(final_state.disband_request.is_none());
}

#[test]
fn read_only_companion_wait_emits_distinct_timing_operation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ro-timing.sqlite");
    let store = SqliteAccountStorage::open_encrypted(&path, &key()).unwrap();
    seed_rich_account(&store);
    let app = store.app_storage();

    let events: Arc<Mutex<Vec<(SqliteTimingOperation, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded = events.clone();
    store.set_timing_observer(Some(Arc::new(move |op, _duration, success| {
        recorded.lock().unwrap().push((op, success));
    })));
    let take_counts = || {
        let mut lock = events.lock().unwrap();
        let rw = lock
            .iter()
            .filter(|(op, _)| *op == SqliteTimingOperation::ConnectionWait)
            .count();
        let ro = lock
            .iter()
            .filter(|(op, _)| *op == SqliteTimingOperation::ReadOnlyConnectionWait)
            .count();
        lock.clear();
        (rw, ro)
    };

    // 1. Pure WAL read-only reads emit ReadOnlyConnectionWait, never ConnectionWait.
    let avatar = remote_avatar("avatar-alpha");
    assert!(app.is_user_blocked(&"dd".repeat(32)).unwrap());
    assert_eq!(
        app.avatar_target_presentations(GROUP, &[(None, &avatar)], 1_000)
            .unwrap()
            .len(),
        1
    );
    assert!(app.account_group_state(GROUP).unwrap().is_some());
    let (rw, ro) = take_counts();
    assert_eq!(rw, 0, "WAL RO reads must not emit RW ConnectionWait");
    assert_eq!(ro, 3, "each WAL RO read must emit ReadOnlyConnectionWait");

    // 2. Same-thread reads inside an active RW transaction fall back to RW ConnectionWait.
    store
        .with_transaction(|_| -> StorageResult<()> {
            assert!(app.is_user_blocked(&"dd".repeat(32))?);
            assert!(app.account_group_state(GROUP)?.is_some());
            Ok(())
        })
        .unwrap();
    let (rw, ro) = take_counts();
    assert!(
        rw >= 2,
        "same-thread tx fallback must emit RW ConnectionWait"
    );
    assert_eq!(
        ro, 0,
        "same-thread tx fallback must not emit ReadOnlyConnectionWait"
    );

    // 3. Unilateral RO retirement falls back to RW ConnectionWait.
    store.connection.close_read_only_for_test().unwrap();
    assert!(app.is_user_blocked(&"dd".repeat(32)).unwrap());
    let (rw, ro) = take_counts();
    assert_eq!(rw, 1, "RO fallback to RW must emit RW ConnectionWait");
    assert_eq!(
        ro, 0,
        "RO fallback to RW must not emit ReadOnlyConnectionWait"
    );

    // 4. In-memory stores (no RO companion) emit RW ConnectionWait.
    let mem = SqliteAccountStorage::in_memory().unwrap();
    let mem_events: Arc<Mutex<Vec<SqliteTimingOperation>>> = Arc::new(Mutex::new(Vec::new()));
    let mem_recorded = mem_events.clone();
    mem.set_timing_observer(Some(Arc::new(move |op, _duration, _success| {
        mem_recorded.lock().unwrap().push(op);
    })));
    assert!(!mem.app_storage().is_user_blocked(&"dd".repeat(32)).unwrap());
    let mem_ops = mem_events.lock().unwrap();
    assert!(mem_ops.contains(&SqliteTimingOperation::ConnectionWait));
    assert!(!mem_ops.contains(&SqliteTimingOperation::ReadOnlyConnectionWait));
}

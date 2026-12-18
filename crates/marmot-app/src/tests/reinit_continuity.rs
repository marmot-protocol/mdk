//! PR 2.3b-3c (`marmot-protocol/mdk#3976`) continuity & lineage integration tests.
//!
//! Covers non-device SQLite `ReInit` lineage continuity, multi-hop chat stitching,
//! conversation state carry-over (drafts, file-backed draft attachments, pin, mute,
//! archive, read markers, unread counts, moderation & encrypted media origin secrets),
//! legacy `group_id_hex` resolution across runtime/client/subscription/window
//! boundaries, `ReadState` responsiveness under held SQLite locks, stale queued
//! submission rejection, and full
//! cryptographic `0x0001 -> 0x0020` `ReInit` with sibling auto-accept and push
//! rotation.

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::media::{EncryptedMediaVersion, MediaAttachmentReference, MediaLocator};
use crate::messages::AppMessageIntent;
use cgka_traits::DEFAULT_CIPHERSUITE_ID;
use cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID;
use cgka_traits::group::{Group, GroupReInitLineage, GroupReInitLineageEdge, ReInitTombstone};
use cgka_traits::storage::GroupStorage as _;
use cgka_traits::types::{EpochId, GroupId, MemberId};
use storage_sqlite::TimelinePagination;

const RELAY: &str = "wss://relay.example";

fn hex_of(group_id: &GroupId) -> String {
    hex::encode(group_id.as_slice())
}

async fn send_text_msg(client: &mut AppClient, chat: &GroupId, content: &str) -> String {
    client
        .send_app_event(
            chat,
            AppMessageIntent::Chat {
                content: content.to_owned(),
            },
        )
        .await
        .unwrap()
        .0
        .id
}

async fn send_distinct_second_text(
    client: &mut AppClient,
    chat: &GroupId,
    content: &str,
    last_sec: &mut u64,
) -> String {
    let next_second = async {
        while unix_now_seconds() <= *last_sec {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), next_second)
        .await
        .expect("the wall clock reaches the next second");
    let id = send_text_msg(client, chat, content).await;
    *last_sec = unix_now_seconds();
    id
}

fn synthetic_reinit_tombstone(
    old_group: &Group,
    new_group_id: &GroupId,
    new_ciphersuite: u16,
) -> ReInitTombstone {
    ReInitTombstone {
        old_group_epoch: old_group.epoch,
        old_ciphersuite: DEFAULT_CIPHERSUITE_ID,
        new_group_id: new_group_id.clone(),
        new_version: 1,
        new_ciphersuite,
        new_extensions_tls: Vec::new(),
        primary_creator: MemberId::new(vec![0x11; 32]),
        old_creator_leaf_index: 0,
        primary_creator_signature_key: vec![0x22; 32],
        local_was_committer_leaf: true,
        old_leaf_keys: Vec::new(),
        former_members: old_group.members.clone(),
        origin_commit_id: None,
        commit_digest: [0x33; 32],
        openmls_reinit_info: None,
        resumption_psk_erased: true,
        staged_creator_offers: None,
        settled_at: unix_now_seconds(),
        abandonment_deadline: unix_now_seconds().saturating_add(7 * 24 * 60 * 60),
        dismissed: false,
        announced: true,
        accepted_reinit_welcomes: Vec::new(),
    }
}

/// Record on `client`'s copy of `new` the `ReInit` origin MLS reports when a
/// device joins a group a `ReInit` created: the `0x8010` group context names
/// the group it replaced and that group's last epoch.
#[cfg(feature = "test-policy-overrides")]
pub(in crate::tests) fn record_reinit_origin(
    client: &AppClient,
    new_group_id: &GroupId,
    old_group_id: &GroupId,
    old_group_epoch: u64,
) {
    let storage = client.app.account_storage(&client.state.label).unwrap();
    let mut new_group = storage.get_group(new_group_id).unwrap();
    new_group.reinit_origin = Some(GroupReInitLineage {
        old_group_id: old_group_id.clone(),
        old_group_epoch: EpochId(old_group_epoch),
        welcome_digest: Some([0x44; 32]),
        epoch1_external_ratchet_tree: None,
        reinit_welcome_verified: false,
    });
    storage.put_group(&new_group).unwrap();
}

/// Seed an `old -> new` non-device `ReInit` lineage edge in SQLite storage, as
/// if MLS had authenticated the transition, and run the production stitch for
/// `client`. The edge is written directly: tests using this cover continuity
/// after authentication, not the authentication itself.
pub(in crate::tests) fn record_and_stitch_reinit(
    client: &mut AppClient,
    old_group_id: &GroupId,
    new_group_id: &GroupId,
    new_ciphersuite: u16,
) -> Vec<AppProjectionUpdate> {
    let storage = client.app.account_storage(&client.state.label).unwrap();
    record_reinit(&storage, old_group_id, new_group_id, new_ciphersuite);
    client.stitch_reinit_continuity_and_sync().unwrap()
}

/// The storage half of [`record_and_stitch_reinit`]: end `old` in a `ReInit`
/// tombstone naming `new` and record the authenticated lineage edge, leaving
/// the stitch to the caller.
pub(crate) fn record_reinit(
    storage: &storage_sqlite::SqliteAccountStorage,
    old_group_id: &GroupId,
    new_group_id: &GroupId,
    new_ciphersuite: u16,
) {
    let mut old_group = storage.get_group(old_group_id).unwrap();
    let old_epoch = EpochId(old_group.epoch.0.saturating_add(1));
    let mut tombstone = synthetic_reinit_tombstone(&old_group, new_group_id, new_ciphersuite);
    tombstone.old_group_epoch = old_epoch;
    old_group.reinitialized = Some(tombstone);
    storage.put_group(&old_group).unwrap();

    if let Ok(mut new_group) = storage.get_group(new_group_id) {
        new_group.reinit_origin = Some(GroupReInitLineage {
            old_group_id: old_group_id.clone(),
            old_group_epoch: old_epoch,
            welcome_digest: Some([0x44; 32]),
            epoch1_external_ratchet_tree: None,
            reinit_welcome_verified: true,
        });
        storage.put_group(&new_group).unwrap();
    }

    storage
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: old_group_id.clone(),
            successor_group_id: new_group_id.clone(),
            old_group_epoch: old_epoch,
            new_ciphersuite,
            authenticated_at: cgka_traits::Timestamp(unix_now_seconds()),
        })
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_continuity_stitches_multihop_timeline_state_legacy_resolution_and_runtime_windows()
{
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let open_app = || {
        MarmotApp::with_relay_and_config(
            dir.path(),
            RELAY,
            MarmotAppConfig::default()
                .with_deployment(MarmotDeployment {
                    new_group_media_endpoints: vec!["http://127.0.0.1:9".into()],
                    ..MarmotDeployment::neutral()
                })
                .with_allow_loopback_blob_endpoints(true),
        )
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()))
    };

    // Phase 1: create G1, send messages, react, and moderate-delete using AppClient.
    let mut last_sec = 0u64;
    let (g1, m1, m2, m3) = {
        let app = open_app();
        let mut client = app.client("alice").await.unwrap();
        let g1 = client
            .create_group("Upgrading Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("G1");
        let m1 = send_distinct_second_text(&mut client, &g1, "hop1-first", &mut last_sec).await;
        let m2 = send_distinct_second_text(&mut client, &g1, "hop1-deleted", &mut last_sec).await;
        let m3 = send_distinct_second_text(&mut client, &g1, "hop1-third", &mut last_sec).await;
        client
            .send_app_event(
                &g1,
                AppMessageIntent::Reaction {
                    target_message_id: m1.clone(),
                    emoji: "🔥".into(),
                    attachments: vec![],
                    tags: vec![],
                },
            )
            .await
            .unwrap();
        client.delete_message(&g1, &m2).await.unwrap();
        (g1, m1, m2, m3)
    };
    let g1_hex = hex_of(&g1);

    // Phase 2: stage a file-backed draft attachment, set pin/mute/read/unread, and open pre-ReInit runtime window.
    let draft_dir = tempfile::tempdir().unwrap();
    let file_path = draft_dir.path().join("note.mp4");
    let file_bytes = b"reinit-draft-video-payload".to_vec();
    fs_private::write_private(&file_path, &file_bytes).unwrap();
    {
        let app = open_app();
        let runtime = MarmotAppRuntime::new(app.clone());
        runtime.reconcile_accounts().await.unwrap();
        let started_draft = app.selected_message_draft("alice", &g1_hex).unwrap();
        let control = Arc::new(crate::MediaFileTransferControl::default());
        let staged = runtime
            .stage_message_draft_attachment_file(
                "alice",
                started_draft.revision.clone(),
                crate::MessageDraftAttachmentFileRequest {
                    id: "clip".into(),
                    source_path: file_path.to_string_lossy().into_owned(),
                    expected_size: Some(file_bytes.len() as u64),
                    file_name: "note.mp4".into(),
                    media_type: "video/mp4".into(),
                    dim: Some("320x240".into()),
                    thumbhash: None,
                    duration_seconds: Some(1.5),
                    waveform_samples: vec![],
                },
                control,
            )
            .await
            .unwrap();
        let _rev = app
            .save_message_draft_inputs_if_revision(
                "alice",
                &staged.revision,
                "unsent draft text across reinit",
                None,
                vec![crate::MessageDraftAttachmentInput::Retained("clip".into())],
            )
            .unwrap();

        app.set_chat_pinned("alice", &g1_hex, true).unwrap();
        app.set_chat_muted("alice", &g1_hex, Some(i64::MAX))
            .unwrap();
        app.mark_timeline_message_read("alice", &g1_hex, &m1)
            .unwrap();
        app.set_chat_manually_unread("alice", &g1_hex, true)
            .unwrap();

        let pre_window = runtime
            .open_conversation_window("alice", &g1, Default::default())
            .await
            .unwrap();
        assert_eq!(pre_window.snapshot.page.page().messages.len(), 3);
        drop(pre_window);
        runtime.shutdown_and_close().await.unwrap();
    }

    // Phase 3: stitch G1 -> G2 -> G3, send cross-hop reaction/messages, legacy send, and media secret check.
    let (g2_hex, g3, g3_hex, m4, m5, m6_via_legacy) = {
        let app = open_app();
        let mut client = app.client("alice").await.unwrap();
        let g2 = client
            .create_group("Upgrading Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("G2");
        let g2_hex = hex_of(&g2);
        let updates_1_2 = record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
        assert!(updates_1_2.iter().any(|u| {
            u.group_id_hex == g1_hex
                && matches!(u.chat_list_trigger, ChatListUpdateTrigger::Removed)
        }));
        assert!(updates_1_2.iter().any(|u| {
            u.group_id_hex == g2_hex
                && matches!(u.chat_list_trigger, ChatListUpdateTrigger::SnapshotRefresh)
        }));
        let carried_g2 = app.chat_list_row("alice", &g2_hex).unwrap().unwrap();
        assert!(carried_g2.pinned);
        assert!(carried_g2.manually_marked_unread);
        assert_eq!(
            carried_g2.last_read_message_id_hex.as_deref(),
            Some(m3.as_str())
        );
        // Verify direct `MarmotApp::set_chat_pinned` resolves legacy `g1_hex` to head `g2_hex`.
        app.set_chat_pinned("alice", &g1_hex, false).unwrap();
        assert!(!app.chat_list_row("alice", &g2_hex).unwrap().unwrap().pinned);
        app.set_chat_pinned("alice", &g1_hex, true).unwrap();
        assert!(app.chat_list_row("alice", &g2_hex).unwrap().unwrap().pinned);

        let m4 = send_text_msg(&mut client, &g2, "hop2-fourth").await;
        client
            .send_app_event(
                &g2,
                AppMessageIntent::Reaction {
                    target_message_id: m3.clone(),
                    emoji: "💜".into(),
                    attachments: vec![],
                    tags: vec![],
                },
            )
            .await
            .unwrap();
        app.set_chat_manually_unread("alice", &g2_hex, true)
            .unwrap();

        let g3 = client
            .create_group("Upgrading Chat", &[])
            .await
            .unwrap()
            .operation
            .expect("G3");
        let g3_hex = hex_of(&g3);
        record_and_stitch_reinit(&mut client, &g2, &g3, 0x0021);
        let carried_g3 = app.chat_list_row("alice", &g3_hex).unwrap().unwrap();
        assert!(carried_g3.manually_marked_unread);
        assert_eq!(
            carried_g3.last_read_message_id_hex.as_deref(),
            Some(m4.as_str())
        );
        let m5 = send_text_msg(&mut client, &g3, "hop3-fifth").await;
        let mut hop3_sec = unix_now_seconds();
        let m6_via_legacy =
            send_distinct_second_text(&mut client, &g1, "sent via legacy g1 id", &mut hop3_sec)
                .await;

        let storage = app.account_storage("alice").unwrap().app_storage();
        let g1_epoch1_secret = vec![0x7a; 32];
        storage
            .remember_encrypted_media_epoch_secret(
                &g1_hex,
                GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
                1,
                &g1_epoch1_secret,
            )
            .unwrap();
        let reference = MediaAttachmentReference {
            locators: vec![MediaLocator {
                kind: "url".into(),
                value: "http://127.0.0.1:9/blob.bin".into(),
            }],
            ciphertext_sha256: "ab".repeat(32),
            plaintext_sha256: "cd".repeat(32),
            nonce_hex: "ef".repeat(12),
            file_name: "photo.jpg".into(),
            media_type: "image/jpeg".into(),
            version: EncryptedMediaVersion::V1.as_str().to_owned(),
            source_epoch: 1,
            source_epoch_identity: None,
            dim: None,
            thumbhash: None,
        };
        let prepared = client
            .prepare_background_attachment_download_for_message(
                &g3,
                Some(&m1),
                reference,
                1024 * 1024,
                true,
            )
            .unwrap();
        assert!(
            prepared.is_some(),
            "must resolve origin G1 encrypted media epoch secret when called via G3"
        );
        (g2_hex, g3, g3_hex, m4, m5, m6_via_legacy)
    };
    let _ = g2_hex;

    // Phase 4: runtime reads, pagination, state carry-over, legacy hex writes, and live window/subscriptions.
    {
        let app = open_app();
        let runtime = MarmotAppRuntime::new(app.clone());
        runtime.reconcile_accounts().await.unwrap();

        let groups = app.groups("alice").unwrap();
        let group_hexes: Vec<_> = groups.iter().map(|g| g.group_id_hex.clone()).collect();
        assert_eq!(group_hexes, vec![g3_hex.clone()]);
        let presented = runtime.presented_chat_list("alice", false).await.unwrap();
        assert_eq!(presented.rows.len(), 1);
        assert_eq!(presented.rows[0].row.group_id_hex, g3_hex);

        let page_via_g3 = runtime
            .timeline_messages_with_query(
                "alice",
                TimelineMessageQuery {
                    group_id_hex: Some(g3_hex.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        let page_via_g1 = runtime
            .timeline_messages_with_query(
                "alice",
                TimelineMessageQuery {
                    group_id_hex: Some(g1_hex.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(page_via_g3.messages.len(), page_via_g1.messages.len());
        let contents: Vec<Option<&str>> = page_via_g3
            .messages
            .iter()
            .map(|m| {
                if m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                    && m.plaintext.contains("\"group_reinitialized\"")
                {
                    Some("[reinitialized]")
                } else {
                    m.deleted
                        .then_some("[deleted]")
                        .or(Some(m.plaintext.as_str()))
                }
            })
            .collect();
        assert_eq!(
            contents,
            vec![
                Some("hop1-first"),
                Some("[deleted]"),
                Some("hop1-third"),
                Some("[reinitialized]"),
                Some("hop2-fourth"),
                Some("[reinitialized]"),
                Some("hop3-fifth"),
                Some("sent via legacy g1 id"),
            ],
            "expected chronological 3-hop timeline with G1 delete, stitched reinit dividers, & legacy send preserved"
        );
        assert_eq!(page_via_g3.messages[0].message_id_hex, m1);
        assert!(
            page_via_g3.messages[0]
                .reactions
                .by_emoji
                .contains_key("🔥")
        );
        assert!(
            page_via_g3.messages[2]
                .reactions
                .by_emoji
                .contains_key("💜"),
            "reaction sent in G2 targeting G1 message must attach seamlessly"
        );

        let page1 = app
            .timeline_messages_with_query(
                "alice",
                TimelineMessageQuery {
                    group_id_hex: Some(g3_hex.clone()),
                    pagination: TimelinePagination {
                        limit: Some(2),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .unwrap();
        let page1_ids: Vec<_> = page1
            .messages
            .iter()
            .map(|m| m.message_id_hex.clone())
            .collect();
        assert_eq!(page1_ids, vec![m5.clone(), m6_via_legacy.clone()]);
        assert!(page1.has_more_before);
        let oldest_in_page1 = &page1.messages[0];
        let page2 = app
            .timeline_messages_with_query(
                "alice",
                TimelineMessageQuery {
                    group_id_hex: Some(g3_hex.clone()),
                    pagination: TimelinePagination {
                        before: Some(oldest_in_page1.timeline_at),
                        before_message_id: Some(oldest_in_page1.message_id_hex.clone()),
                        limit: Some(10),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .unwrap();
        let page2_chat_ids: Vec<_> = page2
            .messages
            .iter()
            .filter(|m| m.kind != cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM)
            .map(|m| m.message_id_hex.clone())
            .collect();
        assert_eq!(
            page2_chat_ids,
            vec![m1.clone(), m2.clone(), m3.clone(), m4.clone()]
        );
        assert_eq!(
            page2
                .messages
                .iter()
                .filter(
                    |m| m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                        && m.plaintext.contains("\"group_reinitialized\"")
                )
                .count(),
            2,
            "both stitched hops carry their group_reinitialized system row"
        );

        let carried_draft = app
            .selected_message_draft("alice", &g3_hex)
            .unwrap()
            .draft
            .expect("draft carried to G3");
        assert_eq!(carried_draft.content, "unsent draft text across reinit");
        assert_eq!(carried_draft.media_attachments.len(), 1);
        assert_eq!(carried_draft.media_attachments[0].id, "clip");
        assert!(carried_draft.media_attachments[0].file_backed);
        assert_eq!(
            app.selected_message_draft("alice", &g1_hex)
                .unwrap()
                .draft
                .as_ref()
                .map(|d| d.content.as_str()),
            Some("unsent draft text across reinit")
        );
        let storage = app.account_storage("alice").unwrap().app_storage();
        assert!(
            !storage
                .message_draft_attachment_files(&g3_hex)
                .unwrap()
                .is_empty(),
            "file-backed draft attachment must move to G3"
        );

        let row_g3 = app.chat_list_row("alice", &g3_hex).unwrap().unwrap();
        assert!(row_g3.pinned);
        assert!(!row_g3.manually_marked_unread);
        assert_eq!(
            row_g3.last_read_message_id_hex.as_deref(),
            Some(m6_via_legacy.as_str())
        );
        assert_eq!(
            row_g3
                .last_message
                .as_ref()
                .map(|msg| msg.message_id_hex.as_str()),
            Some(m6_via_legacy.as_str())
        );
        let notif = app.chat_notification_settings("alice", &g3_hex).unwrap();
        assert_eq!(notif.muted_until_ms, Some(i64::MAX));

        runtime
            .set_group_archived("alice", &g1_hex, true)
            .await
            .unwrap();
        assert!(
            app.chat_list_row("alice", &g3_hex)
                .unwrap()
                .unwrap()
                .archived
        );
        runtime
            .set_group_archived("alice", &g1_hex, false)
            .await
            .unwrap();
        app.set_chat_manually_unread("alice", &g1_hex, true)
            .unwrap();
        assert!(
            app.chat_list_row("alice", &g3_hex)
                .unwrap()
                .unwrap()
                .manually_marked_unread
        );
        runtime
            .mark_timeline_message_read("alice", &g1_hex, &m6_via_legacy)
            .unwrap();
        assert!(
            !app.chat_list_row("alice", &g3_hex)
                .unwrap()
                .unwrap()
                .manually_marked_unread
        );
        assert_eq!(
            app.chat_list_row("alice", &g3_hex)
                .unwrap()
                .unwrap()
                .last_read_message_id_hex
                .as_deref(),
            Some(m6_via_legacy.as_str())
        );
        app.delete_message_draft("alice", &g1_hex).unwrap();
        assert!(app.message_draft("alice", &g3_hex).unwrap().is_none());

        // Legacy G1 conversation window and subscriptions resolve transparently to G3.
        let window = runtime
            .open_conversation_window("alice", &g1, Default::default())
            .await
            .unwrap();
        assert_eq!(window.snapshot.page.page().messages.len(), 8);
        assert!(window.snapshot.draft.draft.is_none());
        let updated_win = window
            .window_handle()
            .return_to_latest(&window.snapshot.revision)
            .await;
        assert!(
            updated_win.is_ok(),
            "window opened via legacy G1 must resolve to G3: {updated_win:?}"
        );
        let _msg_sub = runtime
            .subscribe_messages(
                "alice",
                AppMessageQuery {
                    group_id_hex: Some(g1_hex.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let _tl_sub = runtime
            .subscribe_timeline_messages(
                "alice",
                TimelineMessageQuery {
                    group_id_hex: Some(g1_hex.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let _state_sub = runtime
            .subscribe_group_state("alice", &g1_hex)
            .await
            .unwrap();
        let _chats_sub = runtime.subscribe_chats("alice", false).await.unwrap();
        drop(window);

        // Leave a live file-backed draft on the head for Phase 5's forget.
        let head_draft = app.selected_message_draft("alice", &g3_hex).unwrap();
        runtime
            .stage_message_draft_attachment_file(
                "alice",
                head_draft.revision,
                crate::MessageDraftAttachmentFileRequest {
                    id: "clip-before-forget".into(),
                    source_path: file_path.to_string_lossy().into_owned(),
                    expected_size: Some(file_bytes.len() as u64),
                    file_name: "note.mp4".into(),
                    media_type: "video/mp4".into(),
                    dim: None,
                    thumbhash: None,
                    duration_seconds: None,
                    waveform_samples: vec![],
                },
                Arc::new(crate::MediaFileTransferControl::default()),
            )
            .await
            .unwrap();
        assert!(
            !app.account_storage("alice")
                .unwrap()
                .app_storage()
                .message_draft_attachment_files(&g3_hex)
                .unwrap()
                .is_empty()
        );
        runtime.shutdown_and_close().await.unwrap();
    }

    // Phase 5: forgetting G3 clears the full 3-hop chain and draft files.
    let app = open_app();
    let mut client = app.client("alice").await.unwrap();
    client.forget_group_local(&g3).await.unwrap();
    assert!(app.groups("alice").unwrap().is_empty());
    assert!(
        app.account_storage("alice")
            .unwrap()
            .app_storage()
            .message_draft_attachment_files(&g3_hex)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_published_group_reads_stay_responsive_while_sqlite_connection_is_held() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let (g1, _g2, g2_hex) = {
        let mut client = app.client("alice").await.unwrap();
        let g1 = client
            .create_group("Locked DB Published Reads", &[])
            .await
            .unwrap()
            .operation
            .expect("G1");
        let g2 = client
            .create_group("Locked DB Published Reads", &[])
            .await
            .unwrap()
            .operation
            .expect("G2");
        let updates = record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
        assert!(!updates.is_empty());
        let g2_hex = hex_of(&g2);
        (g1, g2, g2_hex)
    };

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    // Ensure the worker has published at least one ReadState snapshot with
    // `reinit_lineage_heads` populated before locking SQLite connections.
    let warmed = runtime
        .group_conversation_snapshot("alice", &g1)
        .await
        .unwrap();
    assert_eq!(warmed.group.group_id_hex, g2_hex);

    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let app_storage = app.account_storage("alice").unwrap().app_storage();
    let holder = std::thread::spawn(move || {
        app_storage.hold_all_connections_for_test(&held_tx, &release_rx);
    });
    held_rx.recv().unwrap();

    let wait = Duration::from_secs(5);
    let members = tokio::time::timeout(wait, runtime.group_members("alice", &g1))
        .await
        .expect("group_members answers from ReadState without blocking on SQLite")
        .unwrap();
    assert_eq!(members.len(), 1);

    let page = tokio::time::timeout(
        wait,
        runtime.group_member_ids_page("alice", std::slice::from_ref(&g1)),
    )
    .await
    .expect("group_member_ids_page answers from ReadState without blocking on SQLite")
    .unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].group_id_hex, g2_hex);

    let mls = tokio::time::timeout(wait, runtime.group_mls_state("alice", &g1))
        .await
        .expect("group_mls_state answers from ReadState without blocking on SQLite")
        .unwrap();
    assert_eq!(mls.epoch, warmed.mls_state.epoch);

    let snap = tokio::time::timeout(wait, runtime.group_conversation_snapshot("alice", &g1))
        .await
        .expect("group_conversation_snapshot answers from ReadState without blocking on SQLite")
        .unwrap();
    assert_eq!(snap.group.group_id_hex, g2_hex);

    tokio::time::timeout(wait, runtime.group_recovery_status("alice", &g1))
        .await
        .expect("group_recovery_status answers from ReadState without blocking on SQLite")
        .unwrap();

    tokio::time::timeout(wait, runtime.group_commit_delivery("alice", &g1))
        .await
        .expect("group_commit_delivery answers from ReadState without blocking on SQLite")
        .unwrap();

    let comp = tokio::time::timeout(wait, runtime.group_app_component("alice", &g1, 0xf001))
        .await
        .expect("group_app_component answers from ReadState without blocking on SQLite")
        .unwrap();
    assert_eq!(comp, None);

    tokio::time::timeout(wait, runtime.maintenance_status("alice", &g1))
        .await
        .expect("maintenance_status answers from ReadState without blocking on SQLite")
        .unwrap();

    release_tx.send(()).unwrap();
    holder.join().unwrap();
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_live_conversation_window_orders_stitched_epochs_and_retroactive_prepend() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let (g1, g2, g1_hex, g2_hex) = {
        let mut client = app.client("alice").await.unwrap();
        let g1 = client
            .create_group("Epoch Reset Window", &[])
            .await
            .unwrap()
            .operation
            .expect("G1");
        let g2 = client
            .create_group("Epoch Reset Window", &[])
            .await
            .unwrap()
            .operation
            .expect("G2");
        let g1_hex = hex_of(&g1);
        let g2_hex = hex_of(&g2);
        // Advance G1's epoch above the epoch 5/6 messages injected below so the
        // ReInit tombstone epoch (7) sits strictly after all G1 history, matching
        // real Phase 1 settlement.
        let storage = app.account_storage("alice").unwrap();
        let mut g1_rec = storage.get_group(&g1).unwrap();
        g1_rec.epoch = EpochId(6);
        storage.put_group(&g1_rec).unwrap();
        let updates = record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
        assert!(!updates.is_empty());
        (g1, g2, g1_hex, g2_hex)
    };

    let msg_id = |n: u8| format!("{n:064x}");
    let make_msg =
        |group_hex: &str, id_byte: u8, epoch: u64, at: u64, text: &str| AppMessageProjection {
            authority: None,
            message_id_hex: msg_id(id_byte),
            source_message_id_hex: Some(msg_id(id_byte.saturating_add(100))),
            group_id_hex: group_hex.to_owned(),
            sender: "bb".repeat(32),
            plaintext: text.to_owned(),
            kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            direction: "received".to_owned(),
            source_epoch: Some(epoch),
            retention: None,
            recorded_at: Some(at),
            origin_commit_id: None,
            moderation_grant: false,
        };

    // High epoch on G1 (epoch 5) vs reset epoch on G2 (epoch 0).
    let g1_old = msg_id(1);
    let g1_retro = msg_id(2);
    let g2_first = msg_id(3);
    let g2_live = msg_id(4);
    app.record_account_app_event(&account.label, &make_msg(&g1_hex, 1, 5, 100, "g1-old"))
        .unwrap();
    app.record_account_app_event(&account.label, &make_msg(&g2_hex, 3, 0, 200, "g2-first"))
        .unwrap();

    let runtime = MarmotAppRuntime::new(app.clone());
    let mut tl_sub = runtime
        .subscribe_timeline_messages(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(g2_hex.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let initial_page = tl_sub.take_snapshot();
    let reinit_sys_id = initial_page
        .messages
        .iter()
        .find(|m| {
            m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && m.plaintext.contains("\"group_reinitialized\"")
        })
        .expect("stitched timeline carries the group_reinitialized system row")
        .message_id_hex
        .clone();
    assert_eq!(
        initial_page
            .messages
            .iter()
            .map(|m| m.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![g1_old.as_str(), reinit_sys_id.as_str(), g2_first.as_str()]
    );
    assert_eq!(initial_page.messages[0].lineage_hop_index, 0);
    assert_eq!(initial_page.messages[1].lineage_hop_index, 0);
    assert_eq!(initial_page.messages[2].lineage_hop_index, 1);
    assert!(
        initial_page.messages[0].canonical_order_key()
            < initial_page.messages[1].canonical_order_key()
    );
    assert!(
        initial_page.messages[1].canonical_order_key()
            < initial_page.messages[2].canonical_order_key()
    );

    let initial_window = runtime
        .open_conversation_window("alice", &g2, Default::default())
        .await
        .unwrap();
    assert_eq!(
        initial_window
            .snapshot
            .page
            .page()
            .messages
            .iter()
            .map(|m| m.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![g1_old.as_str(), reinit_sys_id.as_str(), g2_first.as_str()]
    );
    drop(initial_window);

    // Inject retroactive higher-epoch message into G1 (epoch 6 > G2 epoch 0) and then a live G2 message (epoch 1).
    let retro_update = app
        .record_account_app_event(&account.label, &make_msg(&g1_hex, 2, 6, 150, "g1-retro"))
        .unwrap();
    assert_eq!(retro_update.group_id_hex, g2_hex);
    assert_eq!(retro_update.timeline_messages[0].lineage_hop_index, 0);

    let mut direct_page = initial_page.clone();
    crate::runtime::apply_projection_to_window(
        &mut direct_page,
        &retro_update,
        50,
        crate::runtime::TimelineOrder::GroupCanonical,
    );
    assert_eq!(
        direct_page
            .messages
            .iter()
            .map(|m| m.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![
            g1_old.as_str(),
            g1_retro.as_str(),
            reinit_sys_id.as_str(),
            g2_first.as_str(),
        ],
        "apply_projection_to_window must place retroactive G1 epoch 6 before reinit divider and G2 epoch 0"
    );

    runtime
        .events
        .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            update: retro_update,
        }))
        .unwrap();
    let recv1 = tokio::time::timeout(Duration::from_secs(5), tl_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        recv1,
        crate::RuntimeTimelineMessageUpdate::Projection(_)
    ));

    let live_update = app
        .record_account_app_event(&account.label, &make_msg(&g2_hex, 4, 1, 250, "g2-live"))
        .unwrap();
    runtime
        .events
        .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            update: live_update,
        }))
        .unwrap();
    let recv2 = tokio::time::timeout(Duration::from_secs(5), tl_sub.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        recv2,
        crate::RuntimeTimelineMessageUpdate::Projection(_)
    ));
    let after_live = tl_sub.take_snapshot();
    assert_eq!(
        after_live
            .messages
            .iter()
            .map(|m| m.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![
            g1_old.as_str(),
            g1_retro.as_str(),
            reinit_sys_id.as_str(),
            g2_first.as_str(),
            g2_live.as_str(),
        ]
    );
    assert_eq!(
        after_live
            .messages
            .iter()
            .map(|m| m.lineage_hop_index)
            .collect::<Vec<_>>(),
        vec![0, 0, 0, 1, 1]
    );

    // Empty SnapshotRefresh on head triggers Refresh page re-materialization instead of being dropped.
    runtime
        .events
        .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account.account_id_hex,
            account_label: account.label,
            update: AppProjectionUpdate {
                group_id_hex: g2_hex.clone(),
                timeline_messages: Vec::new(),
                timeline_changes: Vec::new(),
                chat_list_row: None,
                chat_list_trigger: ChatListUpdateTrigger::SnapshotRefresh,
            },
        }))
        .unwrap();
    let refresh_evt = tokio::time::timeout(Duration::from_secs(5), tl_sub.recv())
        .await
        .unwrap()
        .unwrap();
    let crate::RuntimeTimelineMessageUpdate::Page { page } = refresh_evt else {
        panic!("empty SnapshotRefresh must emit Page refresh");
    };
    assert_eq!(
        page.messages
            .iter()
            .map(|m| m.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![
            g1_old.as_str(),
            g1_retro.as_str(),
            reinit_sys_id.as_str(),
            g2_first.as_str(),
            g2_live.as_str(),
        ]
    );

    // Opening window via legacy G1 resolves to G2 and preserves exact monotonic order.
    let via_legacy = runtime
        .open_conversation_window("alice", &g1, Default::default())
        .await
        .unwrap();
    let final_msgs = &via_legacy.snapshot.page.page().messages;
    assert_eq!(
        final_msgs
            .iter()
            .map(|m| m.message_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![
            g1_old.as_str(),
            g1_retro.as_str(),
            reinit_sys_id.as_str(),
            g2_first.as_str(),
            g2_live.as_str(),
        ]
    );
    for pair in final_msgs.windows(2) {
        assert!(pair[0].canonical_order_key() < pair[1].canonical_order_key());
    }
    drop(via_legacy);
    drop(tl_sub);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_premature_protocol_edge_keeps_live_predecessor_healthy() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let g1 = {
        let mut client = app.client("alice").await.unwrap();
        let g1 = client
            .create_group("Premature Protocol Edge", &[])
            .await
            .unwrap()
            .operation
            .expect("G1");
        let g2_unprojected = GroupId::new(vec![0x77; 16]);
        let storage = app.account_storage("alice").unwrap();
        storage
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: g1.clone(),
                successor_group_id: g2_unprojected,
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0020,
                authenticated_at: cgka_traits::Timestamp(unix_now_seconds()),
            })
            .unwrap();
        // Successor is not projected into `account_groups` or `ReadState` yet:
        // stitch stays empty and client resolves G1 to G1 itself.
        assert!(
            client
                .stitch_reinit_continuity_and_sync()
                .unwrap()
                .is_empty()
        );
        assert_eq!(client.resolve_group_id(&g1).unwrap(), g1);
        g1
    };
    let g1_hex = hex_of(&g1);

    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let snap = runtime
        .group_conversation_snapshot("alice", &g1)
        .await
        .unwrap();
    assert_eq!(snap.group.group_id_hex, g1_hex);
    let win = runtime
        .open_conversation_window("alice", &g1, Default::default())
        .await
        .unwrap();
    assert!(matches!(
        win.snapshot.presentation.header.selected.title,
        storage_sqlite::PresentationText::Literal(ref title)
            if title == "Premature Protocol Edge"
    ));
    win.window_handle()
        .return_to_latest(&win.snapshot.revision)
        .await
        .unwrap();
    drop(win);
    runtime.shutdown_and_close().await.unwrap();

    // Partial multi-hop stitch: A1 -> A2 stitched while A2 -> A3_unprojected stays unstitched
    // must keep A2 live and resolve A1 -> A2.
    {
        let reopened = MarmotApp::with_relay(dir.path(), RELAY)
            .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
        let mut client = reopened.client("alice").await.unwrap();
        client.forget_group_local(&g1).await.unwrap();
        assert!(reopened.groups("alice").unwrap().is_empty());
        assert!(
            reopened
                .account_storage("alice")
                .unwrap()
                .list_group_reinit_lineage()
                .unwrap()
                .is_empty()
        );

        let a1 = client
            .create_group("Partial Chain", &[])
            .await
            .unwrap()
            .operation
            .expect("A1");
        let a2 = client
            .create_group("Partial Chain", &[])
            .await
            .unwrap()
            .operation
            .expect("A2");
        let updates = record_and_stitch_reinit(&mut client, &a1, &a2, 0x0020);
        assert!(!updates.is_empty());
        let a3_unprojected = GroupId::new(vec![0x88; 16]);
        reopened
            .account_storage("alice")
            .unwrap()
            .record_group_reinit_lineage(&GroupReInitLineageEdge {
                predecessor_group_id: a2.clone(),
                successor_group_id: a3_unprojected,
                old_group_epoch: EpochId(1),
                new_ciphersuite: 0x0021,
                authenticated_at: cgka_traits::Timestamp(unix_now_seconds()),
            })
            .unwrap();
        assert!(
            client
                .stitch_reinit_continuity_and_sync()
                .unwrap()
                .is_empty()
        );
        assert_eq!(client.resolve_group_id(&a1).unwrap(), a2);
        assert_eq!(client.resolve_group_id(&a2).unwrap(), a2);
        assert_eq!(
            reopened
                .groups("alice")
                .unwrap()
                .into_iter()
                .map(|g| g.group_id_hex)
                .collect::<Vec<_>>(),
            vec![hex_of(&a2)]
        );
        client.forget_group_local(&a2).await.unwrap();
        assert!(reopened.groups("alice").unwrap().is_empty());
        assert!(
            reopened
                .account_storage("alice")
                .unwrap()
                .list_group_reinit_lineage()
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_stale_local_submission_rejected_and_cross_hop_actions_route_via_head() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let runtime = MarmotAppRuntime::new(app.clone());

    let (g1, g1_hex, m1, pending_sub, failed_id) = {
        let mut client = app.client("alice").await.unwrap();
        let g1 = client
            .create_group("Cross Hop Actions", &[])
            .await
            .unwrap()
            .operation
            .expect("G1");
        let g1_hex = hex_of(&g1);
        let m1 = send_text_msg(&mut client, &g1, "anchor on g1").await;

        // Admit a still-pending local submission on G1 before G2 arrives.
        let (pending_acc, _) = app
            .admit_local_message_at(
                "alice",
                &g1,
                "stale-tok".to_owned(),
                crate::local_submissions::LocalMessageRequest {
                    content: "queued on g1".to_owned(),
                    ..Default::default()
                },
                None,
                unix_now_seconds(),
            )
            .unwrap();
        let pending_sub = app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .local_submission(&g1_hex, &pending_acc.client_token)
            .unwrap()
            .expect("pending local submission");

        // Admit and fail a second local send on G1 so discard_failed_send can clear it via G1/head.
        let (failed_acc, _) = app
            .admit_local_message_at(
                "alice",
                &g1,
                "failed-tok".to_owned(),
                crate::local_submissions::LocalMessageRequest {
                    content: "failed on g1".to_owned(),
                    ..Default::default()
                },
                None,
                unix_now_seconds(),
            )
            .unwrap();
        let failed_sub = app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .local_submission(&g1_hex, &failed_acc.client_token)
            .unwrap()
            .expect("failed local submission");
        app.finish_local_message(
            "alice",
            &failed_sub,
            &Err(AppError::RelayDirectory("offline".into())),
        )
        .unwrap();

        (g1, g1_hex, m1, pending_sub, failed_sub.message_id_hex)
    };

    // Subscribe to chats BEFORE G2 is stitched while G1 is active in the snapshot.
    let mut chats_sub = runtime.subscribe_chats("alice", false).await.unwrap();
    assert_eq!(
        chats_sub
            .snapshot
            .iter()
            .map(|g| g.group_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![g1_hex.as_str()]
    );

    let (mut client, g2, g2_hex, stitched_updates) = {
        let mut client = app.client("alice").await.unwrap();
        let g2 = client
            .create_group("Cross Hop Actions", &[])
            .await
            .unwrap()
            .operation
            .expect("G2");
        let g2_hex = hex_of(&g2);
        let stitched_updates = record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
        (client, g2, g2_hex, stitched_updates)
    };

    // Broadcast stitch projection updates; subscribe_chats must evict superseded G1 and surface G2 without duplicating.
    for update in stitched_updates {
        runtime
            .events
            .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                update,
            }))
            .unwrap();
    }
    let mut saw_g1_superseded = false;
    let mut saw_g2_visible = false;
    for _ in 0..4 {
        let Ok(Some(item)) = tokio::time::timeout(Duration::from_secs(2), chats_sub.recv()).await
        else {
            break;
        };
        if item.group_id_hex == g1_hex {
            assert!(item.reinitialized);
            assert!(item.archived);
            saw_g1_superseded = true;
        } else if item.group_id_hex == g2_hex {
            assert!(!item.reinitialized);
            saw_g2_visible = true;
        }
        if saw_g1_superseded && saw_g2_visible {
            break;
        }
    }
    assert!(
        saw_g1_superseded,
        "subscribe_chats must evict superseded G1"
    );
    assert!(saw_g2_visible, "subscribe_chats must surface canonical G2");

    // 1. Stale G1 local submission is rejected with UnknownGroup and invalidated via finish_local_message.
    let err = client
        .publish_local_submission(&pending_sub, |_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::UnknownGroup(ref g) if g == &g1_hex));
    let invalid_upd = app
        .finish_local_message("alice", &pending_sub, &Err(err))
        .unwrap()
        .expect("invalidated stale local send projection");
    assert!(!invalid_upd.timeline_messages.is_empty());

    // 2. React and discard-failed-send called with legacy G1 resolve through G2.
    let mut react_updates = Vec::new();
    let summary = client
        .react_to_message_with_local_projection(&g1, &m1, "🎉", vec![], vec![], |u| {
            react_updates.push(u)
        })
        .await
        .unwrap();
    assert_eq!(summary.published, 1);
    let m1_row = app
        .timeline_message("alice", &g2_hex, &m1)
        .unwrap()
        .unwrap();
    assert!(m1_row.reactions.by_emoji.contains_key("🎉"));

    let mut discard_updates = Vec::new();
    let discarded = client
        .discard_failed_send_with_local_projection(&g1, &failed_id, |u| discard_updates.push(u))
        .unwrap();
    assert_eq!(
        discarded.outcome,
        crate::DiscardFailedSendOutcome::Discarded
    );
    assert!(
        app.timeline_message("alice", &g2_hex, &failed_id)
            .unwrap()
            .is_none()
    );

    // 3. routing_for skips reinitialized G1 while keeping G2.
    let routing = app.routing_for(&client.state).unwrap();
    let routed_groups: Vec<GroupId> = routing
        .inner
        .state
        .read()
        .unwrap()
        .group_routes
        .iter()
        .map(|route| route.group_id.clone())
        .collect();
    assert!(!routed_groups.contains(&g1));
    assert!(routed_groups.contains(&g2));

    // 4. GroupReinitialized event clears push repair / announce tracking maps on client.
    client.accepted_push_announces.insert(
        g2.clone(),
        crate::client::push::AcceptedPushAnnounce {
            joining_since_ms: Some(100),
            app_event_ids: vec!["announce-1".to_owned()],
            settles_owed: None,
        },
    );
    client.pending_member_add_push_shares.insert(g2.clone());
    client.pending_own_add_push_snapshots.insert(g2.clone(), 2);
    client.pending_push_leaf_reconciliations.insert(g2.clone());
    let mut sync_summary = crate::SyncSummary::default();
    let reinit_evt = cgka_traits::engine::GroupEvent::GroupStateChanged {
        group_id: g2.clone(),
        epoch: EpochId(1),
        actor: Some(cgka_traits::types::MemberId::new(vec![0x11; 32])),
        origin_commit_id: None,
        change: cgka_traits::engine::GroupStateChange::GroupReinitialized {
            new_group_id: GroupId::new(vec![0x88; 16]),
            new_ciphersuite: 0x0021,
        },
    };
    let routes_dirty = client
        .observe_event_projection_effects(&reinit_evt, &mut sync_summary)
        .unwrap();
    assert!(routes_dirty);
    assert!(!client.accepted_push_announces.contains_key(&g2));
    assert!(!client.pending_member_add_push_shares.contains(&g2));
    assert!(!client.pending_own_add_push_snapshots.contains_key(&g2));
    assert!(!client.pending_push_leaf_reconciliations.contains(&g2));
    assert!(!client.push_repairs.holds_asks());

    drop(chats_sub);
    drop(client);
    runtime.shutdown_and_close().await.unwrap();
}

/// mdk#4181: a draft send accepted on a chat's predecessor and retried after a
/// `ReInit` stitch returns the stored acceptance. The runtime resolves the
/// retry to the head, which the draft revision taken before the stitch does
/// not name, so the replay must be found before the revision is checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_draft_send_retried_after_a_stitch_returns_the_stored_acceptance() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let mut create = async |name| {
        client
            .create_group(name, &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    };
    let g1 = create("Draft Retry").await;
    let g2 = create("Draft Retry").await;
    app.save_message_draft("alice", &hex_of(&g1), "sent from g1", None, Vec::new())
        .unwrap();
    let revision = app
        .selected_message_draft("alice", &hex_of(&g1))
        .unwrap()
        .revision;
    let admit = |group: &GroupId| {
        app.admit_local_message_at(
            "alice",
            group,
            "draft-tok".to_owned(),
            crate::local_submissions::LocalMessageRequest::default(),
            Some(revision.clone()),
            unix_now_seconds(),
        )
    };
    let (accepted, _) = admit(&g1).unwrap();
    record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);

    let (retried, update) = admit(&g2).expect("the retry replays the stored acceptance");
    assert_eq!(retried.message_id_hex, accepted.message_id_hex);
    assert!(update.is_none());
}

/// mdk#4181: a caller that stops waiting on an archive cannot separate the
/// commit from its notifications. The archive runs to completion and hosts
/// still hear `ArchiveChanged` for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_archive_whose_caller_stops_waiting_still_notifies_hosts() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let group = app
        .client("alice")
        .await
        .unwrap()
        .create_group("Archive", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let group_hex = hex_of(&group);
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let mut events = runtime.subscribe();

    let call = runtime.set_group_archived("alice", &group_hex, true);
    assert!(
        tokio::time::timeout(Duration::ZERO, call).await.is_err(),
        "the caller stops waiting before the archive completes"
    );

    let announced = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::ProjectionUpdated(update))
                    if update.update.chat_list_trigger == ChatListUpdateTrigger::ArchiveChanged =>
                {
                    return update.update.group_id_hex;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed")
                }
            }
        }
    })
    .await
    .expect("hosts hear the archive their caller stopped waiting on");
    assert_eq!(announced, group_hex);
    assert!(
        app.chat_list_row("alice", &group_hex)
            .unwrap()
            .unwrap()
            .archived
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// mdk#4181: discarding a failed send waits on the hop the send was made in.
/// A send that failed on a chat's predecessor, with an intent the engine may
/// still publish queued there, stays while that intent is queued, even when
/// the discard names the chat's head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_failed_send_discard_waits_on_the_hop_the_send_was_made_in() {
    use cgka_traits::storage::{OutboundIntentStorage, QueuedOutboundIntent};

    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let g1 = client
        .create_group("Failed Send Discard", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g1_hex = hex_of(&g1);
    let failed = "44".repeat(32);
    app.record_account_app_event(
        "alice",
        &AppMessageProjection {
            authority: None,
            message_id_hex: failed.clone(),
            source_message_id_hex: None,
            direction: "sent".to_owned(),
            group_id_hex: g1_hex.clone(),
            sender: account.account_id_hex.clone(),
            plaintext: "never left g1".to_owned(),
            kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            source_epoch: None,
            retention: None,
            recorded_at: Some(unix_now_seconds()),
            origin_commit_id: None,
            moderation_grant: false,
        },
    )
    .unwrap();
    app.invalidate_timeline_app_event(
        "alice",
        &g1_hex,
        &failed,
        crate::LOCAL_PUBLISH_FAILED_REASON,
    )
    .unwrap();
    app.account_storage("alice")
        .unwrap()
        .put_queued_outbound_intent(&QueuedOutboundIntent {
            id: cgka_traits::MessageId::new(vec![5; 32]),
            group_id: g1.clone(),
            intent: cgka_traits::SendIntent::AppMessage {
                group_id: g1.clone(),
                payload: b"held".to_vec(),
                expected_epoch: None,
                only_to_members: None,
            },
            created_at_ms: 1,
            reissue_attempts: 0,
        })
        .unwrap();
    let g2 = client
        .create_group("Failed Send Discard", &[])
        .await
        .unwrap()
        .operation
        .expect("G2");
    record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);

    let refused = client
        .discard_failed_send_with_local_projection(&g2, &failed, |_| {})
        .unwrap();
    assert_eq!(
        refused.outcome,
        crate::DiscardFailedSendOutcome::StillSending
    );
    assert!(
        app.timeline_message("alice", &hex_of(&g2), &failed)
            .unwrap()
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_multihop_stitch_syncs_client_archive_mirror_across_saves() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));

    // Late multi-hop predecessor stitch (A1 -> A2 stitched after A2 -> A3) carries
    // archive onto terminal head A3 AND syncs A3's `client.state.groups` mirror across saves.
    let mut client = app.client("alice").await.unwrap();
    let a1 = client
        .create_group("Archived Late Pred", &[])
        .await
        .unwrap()
        .operation
        .expect("A1");
    client.set_group_archived(&a1, true).unwrap();
    let a2 = client
        .create_group("Mid Hop", &[])
        .await
        .unwrap()
        .operation
        .expect("A2");
    let a3 = client
        .create_group("Terminal Head", &[])
        .await
        .unwrap()
        .operation
        .expect("A3");
    let a1_hex = hex_of(&a1);
    let a2_hex = hex_of(&a2);
    let a3_hex = hex_of(&a3);

    // First stitch A2 -> A3 while both are unarchived.
    record_and_stitch_reinit(&mut client, &a2, &a3, 0x0020);
    assert!(!client.state.groups.get_hex(&a3_hex).unwrap().archived);

    // Now stitch late predecessor A1 -> A2; carry-over reaches A3 and client mirror syncs A3.
    record_and_stitch_reinit(&mut client, &a1, &a2, 0x0020);
    assert!(client.state.groups.get_hex(&a1_hex).unwrap().reinitialized);
    assert!(client.state.groups.get_hex(&a2_hex).unwrap().reinitialized);
    assert!(
        client.state.groups.get_hex(&a3_hex).unwrap().archived,
        "late multi-hop stitch must sync archive on terminal head A3"
    );
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    assert!(app.group("alice", &a3_hex).unwrap().unwrap().archived);
    assert!(
        app.chat_list_row("alice", &a3_hex)
            .unwrap()
            .unwrap()
            .archived
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_late_stitch_winning_unarchive_syncs_client_mirror_across_saves() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let pred = client
        .create_group("Unarchived Pred", &[])
        .await
        .unwrap()
        .operation
        .expect("pred");
    let head = client
        .create_group("Archived Head", &[])
        .await
        .unwrap()
        .operation
        .expect("head");
    client.set_group_archived(&head, true).unwrap();
    let (pred_hex, head_hex) = (hex_of(&pred), hex_of(&head));

    // The predecessor's newer versioned `Archive(false)` beats the head's
    // `Archive(true)`, so carry-over unarchives the head in storage.
    app.account_storage("alice")
        .unwrap()
        .execute_batch_for_test(&format!(
            "INSERT OR REPLACE INTO small_state_items
                (group_id_hex, item, version, change_id, flag, observed, unsent, updated_at)
             VALUES
                ('{pred_hex}', 'archive', 5, x'{}', 0, '0', 0, 1),
                ('{head_hex}', 'archive', 1, x'{}', 1, '1', 0, 1);",
            "11".repeat(16),
            "22".repeat(16),
        ))
        .unwrap();
    assert!(client.state.groups.get_hex(&head_hex).unwrap().archived);

    record_and_stitch_reinit(&mut client, &pred, &head, 0x0020);
    assert!(
        !client.state.groups.get_hex(&head_hex).unwrap().archived,
        "a winning unarchive must reach the head's client mirror"
    );
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .unwrap();
    assert!(!app.group("alice", &head_hex).unwrap().unwrap().archived);
    assert!(
        !app.chat_list_row("alice", &head_hex)
            .unwrap()
            .unwrap()
            .archived
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_forget_respects_unstitched_protocol_lineage_guards() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();

    // Part 1 (codex #1): Wiping G1 locally while G1 -> G2 is unstitched leaves the
    // protocol lineage guard in `cgka_group_reinit_lineage`. Forgetting G2 must NOT
    // traverse backward across that unstitched edge or forget G1.
    let g1 = client
        .create_group("Wiped Predecessor", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g2 = client
        .create_group("Unstitched Successor", &[])
        .await
        .unwrap()
        .operation
        .expect("G2");
    let storage = app.account_storage("alice").unwrap();
    let g1_epoch = storage.get_group(&g1).unwrap().epoch;
    storage
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: g1.clone(),
            successor_group_id: g2.clone(),
            old_group_epoch: g1_epoch,
            new_ciphersuite: 0x0020,
            authenticated_at: cgka_traits::Timestamp(unix_now_seconds()),
        })
        .unwrap();
    assert!(client.delete_group_local(&g1).await.unwrap());
    assert!(
        storage
            .list_group_reinit_lineage()
            .unwrap()
            .iter()
            .any(|e| e.predecessor_group_id == g1 && e.successor_group_id == g2),
        "deleting G1 locally must preserve its protocol anti-rollback guard"
    );

    assert!(client.forget_group_local(&g2).await.unwrap());
    assert!(client.is_group_forgotten(&g2).unwrap());
    assert!(
        !client.is_group_forgotten(&g1).unwrap(),
        "forgetting unstitched G2 must not forget wiped predecessor G1"
    );
    assert!(
        storage
            .list_group_reinit_lineage()
            .unwrap()
            .iter()
            .any(|e| e.predecessor_group_id == g1 && e.successor_group_id == g2),
        "forgetting unstitched G2 must preserve G1 -> G2 anti-rollback guard"
    );

    // Part 2 (claude #4): Forgetting terminal G3 while G4 Welcome is still in flight
    // (unstitched protocol edge G3 -> G4) must forget G3 without setting a reset cutoff
    // on G4.
    let g3 = client
        .create_group("Terminal Predecessor", &[])
        .await
        .unwrap()
        .operation
        .expect("G3");
    let g4_unjoined = GroupId::new(vec![0x9a; 16]);
    storage
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: g3.clone(),
            successor_group_id: g4_unjoined.clone(),
            old_group_epoch: EpochId(1),
            new_ciphersuite: 0x0020,
            authenticated_at: cgka_traits::Timestamp(unix_now_seconds()),
        })
        .unwrap();
    assert!(client.forget_group_local(&g3).await.unwrap());
    assert!(client.is_group_forgotten(&g3).unwrap());
    assert!(
        !client.is_group_forgotten(&g4_unjoined).unwrap(),
        "forgetting unstitched G3 must not pre-forget unjoined successor G4"
    );
    assert!(
        storage
            .list_group_reinit_lineage()
            .unwrap()
            .iter()
            .all(|e| e.predecessor_group_id != g3)
    );
}

// Single-threaded runtime keeps the 1200-event burst deterministic so the subscriber hits RecvError::Lagged before draining.
#[tokio::test(flavor = "current_thread")]
async fn reinit_chats_subscription_lag_emits_superseded_predecessor_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let (g1, g1_hex) = {
        let mut client = app.client("alice").await.unwrap();
        let g1 = client
            .create_group("Chats Lag Stitch", &[])
            .await
            .unwrap()
            .operation
            .expect("G1");
        let g1_hex = hex_of(&g1);
        (g1, g1_hex)
    };

    let runtime = MarmotAppRuntime::new(app.clone());
    let mut chats_sub = runtime.subscribe_chats("alice", false).await.unwrap();
    assert_eq!(
        chats_sub
            .snapshot
            .iter()
            .map(|g| g.group_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![g1_hex.as_str()]
    );

    let g2_hex = {
        let mut client = app.client("alice").await.unwrap();
        let g2 = client
            .create_group("Chats Lag Stitch", &[])
            .await
            .unwrap()
            .operation
            .expect("G2");
        let g2_hex = hex_of(&g2);
        let updates = record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
        assert!(!updates.is_empty());
        g2_hex
    };

    // Overflow `runtime.events` (capacity 1024) synchronously on current_thread so
    // `chats_sub` deterministically enters `RecvError::Lagged`.
    for i in 0..1200 {
        let _ = runtime.events.send(MarmotAppEvent::AccountError(
            crate::runtime::RuntimeAccountError {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                message: format!("lag-{i}"),
            },
        ));
    }

    let mut saw_g1_tombstone = false;
    let mut saw_g2 = false;
    for _ in 0..6 {
        let Ok(Some(item)) = tokio::time::timeout(Duration::from_secs(3), chats_sub.recv()).await
        else {
            break;
        };
        if item.group_id_hex == g1_hex {
            assert!(
                item.reinitialized && item.archived,
                "lag recovery must emit superseded G1 with reinitialized=true, archived=true"
            );
            saw_g1_tombstone = true;
        } else if item.group_id_hex == g2_hex {
            assert!(!item.reinitialized);
            saw_g2 = true;
        }
        if saw_g1_tombstone && saw_g2 {
            break;
        }
    }
    assert!(
        saw_g1_tombstone,
        "subscribe_chats lag recovery must emit G1 removal tombstone"
    );
    assert!(saw_g2, "subscribe_chats lag recovery must emit head G2");
    drop(chats_sub);
    runtime.shutdown_and_close().await.unwrap();
}

// Single-threaded runtime keeps the 1200-event burst deterministic so the subscriber hits RecvError::Lagged before draining.
#[tokio::test(flavor = "current_thread")]
async fn reinit_chats_subscription_lag_with_archived_head_emits_predecessor_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let (g1, g1_hex, sentinel_hex) = {
        let mut client = app.client("alice").await.unwrap();
        let g1 = client
            .create_group("Archived Head Lag Stitch", &[])
            .await
            .unwrap()
            .operation
            .expect("G1");
        let sentinel = client
            .create_group("Unrelated Sentinel", &[])
            .await
            .unwrap()
            .operation
            .expect("sentinel");
        let g1_hex = hex_of(&g1);
        (g1, g1_hex, hex_of(&sentinel))
    };

    let runtime = MarmotAppRuntime::new(app.clone());
    let mut chats_sub = runtime.subscribe_chats("alice", false).await.unwrap();
    let mut snapshot_ids = chats_sub
        .snapshot
        .iter()
        .map(|g| g.group_id_hex.clone())
        .collect::<Vec<_>>();
    snapshot_ids.sort();
    let mut expected_ids = vec![g1_hex.clone(), sentinel_hex.clone()];
    expected_ids.sort();
    assert_eq!(snapshot_ids, expected_ids);

    let g2_hex = {
        let mut client = app.client("alice").await.unwrap();
        let g2 = client
            .create_group("Archived Head Lag Stitch", &[])
            .await
            .unwrap()
            .operation
            .expect("G2");
        let g2_hex = hex_of(&g2);
        let updates = record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
        assert!(!updates.is_empty());
        g2_hex
    };
    app.set_group_archived("alice", &g2_hex, true).unwrap();
    assert_eq!(
        app.listed_groups("alice", false)
            .unwrap()
            .into_iter()
            .map(|g| g.group_id_hex)
            .collect::<Vec<_>>(),
        vec![sentinel_hex.clone()],
        "archived head G2 must be hidden when include_archived=false"
    );

    for i in 0..1200 {
        let _ = runtime.events.send(MarmotAppEvent::AccountError(
            crate::runtime::RuntimeAccountError {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                message: format!("archived-lag-{i}"),
            },
        ));
    }

    let got = tokio::time::timeout(Duration::from_secs(3), chats_sub.recv())
        .await
        .expect("subscribe_chats lag recovery must emit G1 tombstone")
        .unwrap();
    assert_eq!(got.group_id_hex, g1_hex);
    assert!(
        got.reinitialized && got.archived,
        "lag recovery with hidden archived head must emit G1 removal tombstone"
    );
    // The lag-recovery batch is sent before the loop reads another event, so an
    // update for the sentinel sent now is the next item unless that batch also
    // emitted the hidden head G2.
    app.set_group_archived("alice", &sentinel_hex, true)
        .unwrap();
    let _ = runtime
        .events
        .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            update: AppProjectionUpdate {
                group_id_hex: sentinel_hex.clone(),
                timeline_messages: Vec::new(),
                timeline_changes: Vec::new(),
                chat_list_row: None,
                // Routed by group id; the loop re-reads the now-archived sentinel.
                chat_list_trigger: ChatListUpdateTrigger::Removed,
            },
        }));
    let next = tokio::time::timeout(Duration::from_secs(3), chats_sub.recv())
        .await
        .expect("sentinel update must arrive")
        .unwrap();
    assert_eq!(
        next.group_id_hex, sentinel_hex,
        "hidden archived head G2 must not be emitted on include_archived=false lag recovery"
    );
    drop(chats_sub);
    runtime.shutdown_and_close().await.unwrap();
}

// Single-threaded runtime keeps the broadcast-lag burst and locked-SQLite subscriber scheduling deterministic.
#[tokio::test(flavor = "current_thread")]
async fn reinit_filtered_subscriptions_advance_without_blocking_on_unrelated_groups() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));

    let (g1, g1_hex, g_other, g_other_hex) = {
        let mut client = app.client("alice").await.unwrap();
        let g1 = client
            .create_group("Filtered Target", &[])
            .await
            .unwrap()
            .operation
            .expect("G1");
        let g_other = client
            .create_group("Unrelated Traffic", &[])
            .await
            .unwrap()
            .operation
            .expect("G_other");
        let g1_hex = hex_of(&g1);
        let g_other_hex = hex_of(&g_other);
        (g1, g1_hex, g_other, g_other_hex)
    };

    let runtime = MarmotAppRuntime::new(app.clone());
    let mut msg_sub = runtime
        .subscribe_messages(
            "alice",
            AppMessageQuery {
                group_id_hex: Some(g1_hex.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mut tl_sub = runtime
        .subscribe_timeline_messages(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(g1_hex.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Hold BOTH SQLite RW and RO connections: unrelated-group events must be ignored
    // purely in memory using `reinit_lineage_generation`, never calling SQLite.
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let app_storage = app.account_storage("alice").unwrap().app_storage();
    let holder = std::thread::spawn(move || {
        app_storage.hold_all_connections_for_test(&held_tx, &release_rx);
    });
    held_rx.recv().unwrap();

    for idx in 0..8_u8 {
        let msg_hex = format!("{:064x}", 10 + idx);
        let _ = runtime.events.send(MarmotAppEvent::MessageReceived(
            crate::runtime::RuntimeMessageReceived {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                message: ReceivedMessage {
                    authority: None,
                    message_id_hex: msg_hex.clone(),
                    source_message_id_hex: msg_hex,
                    sender: "bb".repeat(32),
                    sender_display_name: None,
                    group_id: g_other.clone(),
                    source_epoch: 1,
                    retention: None,
                    plaintext: format!("other-{idx}"),
                    kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
                    tags: Vec::new(),
                    recorded_at: 100 + u64::from(idx),
                    received_at: 100 + u64::from(idx),
                },
            },
        ));
        let _ = runtime
            .events
            .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                update: AppProjectionUpdate {
                    group_id_hex: g_other_hex.clone(),
                    timeline_messages: Vec::new(),
                    timeline_changes: Vec::new(),
                    chat_list_row: None,
                    chat_list_trigger: ChatListUpdateTrigger::NewLastMessage,
                },
            }));
    }
    // Now send live events for `g1` while BOTH SQLite RW+RO connections remain locked.
    // Both subscriber loops must deliver them promptly instead of being blocked behind the
    // earlier unrelated-group events, and the first message delivered must be the `g1` one
    // (no unrelated-group event leaks through ahead of it).
    let live_g1_msg_hex = format!("{:064x}", 99);
    let _ = runtime.events.send(MarmotAppEvent::MessageReceived(
        crate::runtime::RuntimeMessageReceived {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            message: ReceivedMessage {
                authority: None,
                message_id_hex: live_g1_msg_hex.clone(),
                source_message_id_hex: live_g1_msg_hex.clone(),
                sender: "cc".repeat(32),
                sender_display_name: None,
                group_id: g1.clone(),
                source_epoch: 1,
                retention: None,
                plaintext: "live-on-g1-while-locked".to_string(),
                kind: cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT,
                tags: Vec::new(),
                recorded_at: 200,
                received_at: 200,
            },
        },
    ));
    let _ = runtime
        .events
        .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            update: AppProjectionUpdate {
                group_id_hex: g1_hex.clone(),
                timeline_messages: Vec::new(),
                timeline_changes: Vec::new(),
                chat_list_row: None,
                chat_list_trigger: ChatListUpdateTrigger::SnapshotRefresh,
            },
        }));

    let got_live_msg = tokio::time::timeout(Duration::from_secs(2), msg_sub.updates.recv())
        .await
        .expect("subscribe_messages must deliver live G1 event while SQLite stays locked")
        .unwrap();
    assert_eq!(got_live_msg.message().message_id_hex, live_g1_msg_hex);
    assert_eq!(got_live_msg.message().plaintext, "live-on-g1-while-locked");

    let got_live_tl = tokio::time::timeout(Duration::from_secs(2), tl_sub.updates.recv())
        .await
        .expect("subscribe_timeline_messages must deliver live G1 signal while SQLite stays locked")
        .unwrap();
    assert!(matches!(
        got_live_tl,
        crate::runtime::TimelineSubscriptionSignal::Refresh
    ));

    release_tx.send(()).unwrap();
    holder.join().unwrap();

    // Now stitch G1 -> G2, record a G2 message, and force broadcast lag so both
    // subscriptions advance `wanted_hex` on wake without missing G2's new message.
    let (g2, g2_hex, g2_msg_id) = {
        let mut client = app.client("alice").await.unwrap();
        let g2 = client
            .create_group("Filtered Target", &[])
            .await
            .unwrap()
            .operation
            .expect("G2");
        let g2_hex = hex_of(&g2);
        let updates = record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
        assert!(!updates.is_empty());
        let g2_msg_id = send_text_msg(&mut client, &g2, "arrived on G2 across lag").await;
        (g2, g2_hex, g2_msg_id)
    };
    let _ = (&g2, &g2_hex);

    for i in 0..1200 {
        let _ = runtime.events.send(MarmotAppEvent::AccountError(
            crate::runtime::RuntimeAccountError {
                account_id_hex: account.account_id_hex.clone(),
                account_label: account.label.clone(),
                message: format!("lag-{i}"),
            },
        ));
    }

    let mut recovered = Vec::new();
    for _ in 0..2 {
        let got = tokio::time::timeout(Duration::from_secs(3), msg_sub.recv())
            .await
            .expect("subscribe_messages must wake after lag and recover stitched G1/G2 events")
            .unwrap();
        recovered.push(got);
    }
    assert!(
        recovered.iter().any(|ev| {
            ev.message().kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && ev.message().plaintext.contains("\"group_reinitialized\"")
        }),
        "lag recovery must include the stitched group_reinitialized system row"
    );
    let got_msg = recovered
        .iter()
        .find(|ev| ev.message().message_id_hex == g2_msg_id)
        .expect("lag recovery must include G2 message");
    assert_eq!(got_msg.message().group_id, g2);

    let got_tl = tokio::time::timeout(Duration::from_secs(3), tl_sub.recv())
        .await
        .expect("subscribe_timeline_messages must emit refresh across lag")
        .unwrap();
    let crate::RuntimeTimelineMessageUpdate::Page { page } = got_tl else {
        panic!("expected timeline Page refresh across lag, got {got_tl:?}");
    };
    assert!(
        page.messages
            .iter()
            .any(|m| m.message_id_hex == g2_msg_id && m.plaintext == "arrived on G2 across lag"),
        "refreshed timeline page must advance to G2 and include new G2 message"
    );

    drop(msg_sub);
    drop(tl_sub);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_post_stitch_failure_retains_projection_updates_across_retry() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();

    let g1 = client
        .create_group("Retry Post Stitch", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g2 = client
        .create_group("Retry Post Stitch", &[])
        .await
        .unwrap()
        .operation
        .expect("G2");
    let g1_hex = hex_of(&g1);
    let g2_hex = hex_of(&g2);

    let storage = app.account_storage("alice").unwrap();
    let mut old_group = storage.get_group(&g1).unwrap();
    let old_epoch = old_group.epoch;
    old_group.reinitialized = Some(synthetic_reinit_tombstone(&old_group, &g2, 0x0020));
    storage.put_group(&old_group).unwrap();
    let mut new_group = storage.get_group(&g2).unwrap();
    new_group.reinit_origin = Some(GroupReInitLineage {
        old_group_id: g1.clone(),
        old_group_epoch: old_epoch,
        welcome_digest: Some([0x44; 32]),
        epoch1_external_ratchet_tree: None,
        reinit_welcome_verified: true,
    });
    storage.put_group(&new_group).unwrap();
    storage
        .record_group_reinit_lineage(&GroupReInitLineageEdge {
            predecessor_group_id: g1.clone(),
            successor_group_id: g2.clone(),
            old_group_epoch: old_epoch,
            new_ciphersuite: 0x0020,
            authenticated_at: cgka_traits::Timestamp(unix_now_seconds()),
        })
        .unwrap();

    // Hide `<account_dir>/account.json` so SQLite continuity commit succeeds via the cached
    // storage handle while post-stitch push share / chat-list refresh fails cleanly.
    let account_record_path = app.account_dir("alice").join("account.json");
    let backup_record_path = app.account_dir("alice").join("account.json.bak");
    std::fs::rename(&account_record_path, &backup_record_path).unwrap();
    // A checkpoint save that stitches after committing must stay successful:
    // the failed post-stitch work stays buffered for the next stitch pass.
    client.mark_group_projection_dirty(&g2);
    client
        .save_state_with_pending_local_group_deletion_frontier_clears()
        .expect("a committed checkpoint must not fail on a post-stitch error");
    let first_err = client.stitch_reinit_continuity_and_sync().unwrap_err();
    assert!(matches!(first_err, AppError::AccountHome(_)));
    assert!(
        !client.pending_stitch_projection_updates.is_empty(),
        "predecessor Removed update must be retained across post-stitch failure"
    );
    assert!(
        !client.pending_stitch_head_syncs.is_empty(),
        "head SnapshotRefresh work must be retained across post-stitch failure"
    );

    std::fs::rename(&backup_record_path, &account_record_path).unwrap();
    let recovered_updates = client.stitch_reinit_continuity_and_sync().unwrap();
    assert!(
        client.pending_stitch_reinit_system_rows.is_empty()
            && client.pending_stitch_retire_hops.is_empty()
            && client.pending_stitch_head_syncs.is_empty()
            && client.pending_stitch_projection_updates.is_empty()
    );
    assert!(recovered_updates.iter().any(|u| {
        u.group_id_hex == g1_hex && matches!(u.chat_list_trigger, ChatListUpdateTrigger::Removed)
    }));
    assert!(recovered_updates.iter().any(|u| {
        u.group_id_hex == g2_hex
            && matches!(u.chat_list_trigger, ChatListUpdateTrigger::SnapshotRefresh)
    }));
    assert!(client.state.groups.get_hex(&g1_hex).unwrap().reinitialized);
}

/// If writing the `group_reinitialized` system divider fails after
/// `stitch_all_pending_reinit_continuity` commits (or the process restarts
/// between the two writes), reopening the client reconciles the stitched
/// continuity edge and restores the exact single divider row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stitched_reinit_system_row_survives_write_failure_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let g1 = client
        .create_group("Divider Failure Recovery", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g2 = client
        .create_group("Divider Failure Recovery", &[])
        .await
        .unwrap()
        .operation
        .expect("G2");
    let g2_hex = hex_of(&g2);
    let storage = app.account_storage("alice").unwrap();
    record_reinit(&storage, &g1, &g2, 0x0020);

    // Fail the `group_reinitialized` insert into `app_events` right after the
    // continuity edge commits.
    let db_path = app.account_storage_path("alice");
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let key = app
        .sqlcipher_key("alice", &keys, &db_path, SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&db_path);
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &conn,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_reinit_divider_insert BEFORE INSERT ON app_events
         WHEN NEW.kind = 1210
         BEGIN SELECT RAISE(ABORT, 'injected reinit divider failure'); END;",
    )
    .unwrap();

    assert!(
        client.stitch_reinit_continuity_and_sync().is_err(),
        "divider write failure must surface rather than silently dropping the divider"
    );
    assert!(
        !client.pending_stitch_reinit_system_rows.is_empty(),
        "failed divider projection stays queued for same-session retry"
    );
    let count_dividers = || {
        app.timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(g2_hex.clone()),
                ..Default::default()
            },
        )
        .unwrap()
        .messages
        .into_iter()
        .filter(|m| {
            m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && m.plaintext.contains("\"group_reinitialized\"")
        })
        .count()
    };
    assert_eq!(count_dividers(), 0);

    // 1. Same-session retry after the transient storage fault clears drains the
    // queued divider and inserts exactly one row.
    conn.execute_batch("DROP TRIGGER fail_reinit_divider_insert;")
        .unwrap();
    let updates = client
        .stitch_reinit_continuity_and_sync()
        .expect("same-session retry must drain pending divider");
    assert!(
        client.pending_stitch_reinit_system_rows.is_empty(),
        "same-session retry must clear pending_stitch_reinit_system_rows"
    );
    assert!(
        !updates.is_empty(),
        "same-session retry must emit the projection update for the restored divider"
    );
    assert_eq!(count_dividers(), 1);

    // 2. Simulate crash before same-session retry (and a transient failure on
    // the first reopen): reopen queues the missing divider for same-session
    // retry, and a subsequent clean reopen restores it idempotently.
    let g3 = client
        .create_group("Divider Reopen Recovery", &[])
        .await
        .unwrap()
        .operation
        .expect("G3");
    let g4 = client
        .create_group("Divider Reopen Recovery", &[])
        .await
        .unwrap()
        .operation
        .expect("G4");
    let g4_hex = hex_of(&g4);
    record_reinit(&storage, &g3, &g4, 0x0020);
    conn.execute_batch(
        "CREATE TRIGGER fail_reinit_divider_insert BEFORE INSERT ON app_events
         WHEN NEW.kind = 1210
         BEGIN SELECT RAISE(ABORT, 'injected reinit divider failure'); END;",
    )
    .unwrap();
    assert!(client.stitch_reinit_continuity_and_sync().is_err());
    drop(client);

    let count_g4_dividers = || {
        app.timeline_messages_with_query(
            "alice",
            TimelineMessageQuery {
                group_id_hex: Some(g4_hex.clone()),
                ..Default::default()
            },
        )
        .unwrap()
        .messages
        .into_iter()
        .filter(|m| {
            m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                && m.plaintext.contains("\"group_reinitialized\"")
        })
        .count()
    };
    assert_eq!(count_g4_dividers(), 0);

    // Reopen while the trigger is still active: reconciliation queues the
    // failed divider for same-session retry instead of dropping it.
    let reopened_failing = app.client("alice").await.unwrap();
    assert!(
        !reopened_failing
            .pending_stitch_reinit_system_rows
            .is_empty(),
        "reopen reconciliation failure must queue the divider for same-session retry"
    );
    drop(reopened_failing);

    conn.execute_batch("DROP TRIGGER fail_reinit_divider_insert;")
        .unwrap();
    drop(conn);

    let reopened = app.client("alice").await.unwrap();
    assert!(reopened.pending_stitch_reinit_system_rows.is_empty());
    assert_eq!(
        count_g4_dividers(),
        1,
        "reopen reconciliation must restore the missing group_reinitialized divider"
    );
    drop(reopened);

    // A second reopen is idempotent and never duplicates either divider.
    let _reopened_again = app.client("alice").await.unwrap();
    assert_eq!(count_dividers(), 1);
    assert_eq!(count_g4_dividers(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_stale_decline_never_leaves_an_accepted_successor() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let g1 = client
        .create_group("Stale Decline", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g2 = client
        .create_group("Stale Decline", &[])
        .await
        .unwrap()
        .operation
        .expect("G2");
    record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
    let g2_hex = hex_of(&g2);
    assert!(
        !app.exact_group("alice", &g2_hex)
            .unwrap()
            .unwrap()
            .pending_confirmation
    );

    // A decline naming the stitched predecessor resolves to accepted head G2:
    // it must be refused instead of leaving G2.
    assert!(matches!(
        client.decline_group_invite(&g1).await,
        Err(AppError::GroupInviteNotPending)
    ));
    let head = app.exact_group("alice", &g2_hex).unwrap().unwrap();
    assert_eq!(head.self_membership, SelfMembership::Member);
    assert!(!head.archived);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_forget_clears_whole_chain_in_one_wipe_even_if_post_wipe_sync_fails() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), RELAY).with_test_relay_client(relay.clone());
    let mut client = app.client("alice").await.unwrap();

    let g1 = client
        .create_group("Forget Single Wipe", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g2 = client
        .create_group("Forget Single Wipe", &[])
        .await
        .unwrap()
        .operation
        .expect("G2");
    let g_kept = client
        .create_group("Kept Unrelated Chat", &[])
        .await
        .unwrap()
        .operation
        .expect("G_kept");
    let g1_hex = hex_of(&g1);
    let g2_hex = hex_of(&g2);
    let g_kept_hex = hex_of(&g_kept);

    // Schedule a manual self-update obligation and install active routes for both G1
    // and G2 before G1 is marked Reinitialized (so `refresh_group_routes` subscribes
    // both hops before `record_and_stitch_reinit` retires G1).
    let _ob_g1 = client.runtime.schedule_manual_self_update(&g1).unwrap();
    client.refresh_group_routes().unwrap();
    client.sync_runtime_groups().await.unwrap();

    let updates = record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
    assert!(!updates.is_empty());

    // Seed remaining predecessor G1 / head G2 client state alongside stitched routes.
    client.pending_convergence_groups.insert(g1.clone());
    client.pending_projection_updates.push(AppProjectionUpdate {
        group_id_hex: g1_hex.clone(),
        timeline_messages: Vec::new(),
        timeline_changes: Vec::new(),
        chat_list_row: None,
        chat_list_trigger: ChatListUpdateTrigger::SnapshotRefresh,
    });
    client
        .pending_stitch_projection_updates
        .push(AppProjectionUpdate {
            group_id_hex: g2_hex.clone(),
            timeline_messages: Vec::new(),
            timeline_changes: Vec::new(),
            chat_list_row: None,
            chat_list_trigger: ChatListUpdateTrigger::SnapshotRefresh,
        });
    assert!(!client.routing.group_subscriptions_for_group(&g1).is_empty());
    assert!(!client.routing.group_subscriptions_for_group(&g2).is_empty());

    let prev_rev = client.reinit_lineage_revision;
    let prev_gen = app
        .inner
        .reinit_lineage_generation
        .load(std::sync::atomic::Ordering::Acquire);

    // Force post-wipe transport route repack (for `g_kept`) inside
    // `sync_runtime_groups` to fail synchronously. The durable whole-chain wipe
    // and every in-memory cleanup across G1 and G2 must still complete cleanly
    // in one call.
    relay.refuse_group_subscribes(true);
    assert!(client.forget_group_local(&g1).await.unwrap());
    assert!(
        client.has_pending_runtime_group_subscription_refresh(),
        "post-wipe sync failure must leave retry edge armed while wipe succeeds"
    );

    assert_eq!(
        app.groups("alice")
            .unwrap()
            .iter()
            .map(|group| group.group_id_hex.as_str())
            .collect::<Vec<_>>(),
        vec![g_kept_hex.as_str()]
    );
    assert!(client.state.groups.get_hex(&g_kept_hex).is_some());
    assert!(client.state.groups.get_hex(&g1_hex).is_none());
    assert!(client.state.groups.get_hex(&g2_hex).is_none());
    assert!(client.routing.group_subscriptions_for_group(&g1).is_empty());
    assert!(client.routing.group_subscriptions_for_group(&g2).is_empty());
    assert!(!client.pending_convergence_groups.contains(&g1));
    assert!(!client.pending_convergence_groups.contains(&g2));
    assert!(client.pending_projection_updates.is_empty());
    assert!(client.pending_stitch_projection_updates.is_empty());
    assert!(client.pending_stitch_retire_hops.is_empty());
    assert!(client.pending_stitch_head_syncs.is_empty());
    assert_eq!(client.reinit_lineage_revision, prev_rev.wrapping_add(1));
    assert_eq!(
        app.inner
            .reinit_lineage_generation
            .load(std::sync::atomic::Ordering::Acquire),
        prev_gen.wrapping_add(1)
    );
    let app_storage = app.account_storage("alice").unwrap().app_storage();
    assert!(
        app_storage
            .list_reinit_continuity_edges()
            .unwrap()
            .is_empty()
    );
    assert!(
        cgka_traits::storage::MaintenanceStorage::list_maintenance_obligations_for_group(
            &app.account_storage("alice").unwrap(),
            &g1,
        )
        .unwrap()
        .is_empty(),
        "single-wipe forget must erase G1's pre-reinit maintenance obligation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_group_state_subscription_follows_head_after_missed_stitch_event() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let (g1, g1_hex) = {
        let mut client = app.client("alice").await.unwrap();
        let g1 = client
            .create_group("Group State Head", &[])
            .await
            .unwrap()
            .operation
            .expect("G1");
        let g1_hex = hex_of(&g1);
        (g1, g1_hex)
    };

    let runtime = MarmotAppRuntime::new(app.clone());
    let mut state_sub = runtime
        .subscribe_group_state("alice", &g1_hex)
        .await
        .unwrap();
    assert_eq!(state_sub.snapshot.group_id_hex, g1_hex);

    // Stitch G1 -> G2 through a client the runtime does not own, so the
    // subscription never sees G1's `Removed` projection (as if its head lookup
    // had failed). Only the lineage-generation retry can move it to G2.
    let g2_hex = {
        let mut client = app.client("alice").await.unwrap();
        let g2 = client
            .create_group("Group State Head", &[])
            .await
            .unwrap()
            .operation
            .expect("G2");
        let updates = record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
        assert!(!updates.is_empty());
        hex_of(&g2)
    };

    let _ = runtime
        .events
        .send(MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate {
            account_id_hex: account.account_id_hex.clone(),
            account_label: account.label.clone(),
            update: AppProjectionUpdate {
                group_id_hex: g2_hex.clone(),
                timeline_messages: Vec::new(),
                timeline_changes: Vec::new(),
                chat_list_row: None,
                chat_list_trigger: ChatListUpdateTrigger::SnapshotRefresh,
            },
        }));
    let got = tokio::time::timeout(Duration::from_secs(3), state_sub.recv())
        .await
        .expect("group-state subscription must follow the stitched head G2")
        .unwrap();
    assert_eq!(got.group_id_hex, g2_hex);
    drop(state_sub);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_media_download_named_by_head_opens_with_the_hop_that_sent_the_file() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let g1 = client
        .create_group("Media Download", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g2 = client
        .create_group("Media Download", &[])
        .await
        .unwrap()
        .operation
        .expect("G2");
    record_and_stitch_reinit(&mut client, &g1, &g2, 0x0020);
    let g1_hex = hex_of(&g1);
    // G1's history names this file at an epoch only G1 has a secret for.
    const EPOCH: u64 = 7;
    let storage = app.account_storage("alice").unwrap().app_storage();
    storage
        .remember_encrypted_media_epoch_secret(
            &g1_hex,
            GROUP_ENCRYPTED_MEDIA_V1_COMPONENT_ID,
            EPOCH,
            &[0x7a; 32],
        )
        .unwrap();
    storage
        .record_app_event(&storage_sqlite::StoredAppEvent {
            group_id_hex: g1_hex,
            message_id_hex: "71".repeat(32),
            source_message_id_hex: Some("71".repeat(32)),
            source_epoch: Some(EPOCH),
            direction: "received".into(),
            sender: "72".repeat(32),
            plaintext: String::new(),
            kind: 9,
            tags: vec![vec![
                "imeta".into(),
                "m image/jpeg".into(),
                format!("ciphertext_sha256 {}", "ab".repeat(32)),
            ]],
            recorded_at: 10,
            received_at: 10,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
    let reference = |ciphertext_sha256: String| MediaAttachmentReference {
        locators: vec![MediaLocator {
            kind: "url".into(),
            value: "http://127.0.0.1:9/blob.bin".into(),
        }],
        ciphertext_sha256,
        plaintext_sha256: "cd".repeat(32),
        nonce_hex: "ef".repeat(12),
        file_name: "photo.jpg".into(),
        media_type: "image/jpeg".into(),
        version: EncryptedMediaVersion::V1.as_str().to_owned(),
        source_epoch: EPOCH,
        source_epoch_identity: None,
        dim: None,
        thumbhash: None,
    };
    for chat in [&g2, &g1] {
        assert!(
            client
                .prepare_encrypted_media_download(chat, reference("AB".repeat(32)))
                .await
                .is_ok(),
            "a file G1 sent opens with G1's secret, whichever hop names the chat"
        );
        // No hop's history names this file, so only the head is asked.
        assert!(
            client
                .prepare_encrypted_media_download(chat, reference("ac".repeat(32)))
                .await
                .is_err()
        );
    }
}

mod pq_e2e {
    use super::*;
    use cgka_engine::{Ciphersuite, DEFAULT_CIPHERSUITE, EngineBuilder};
    use cgka_traits::engine::{CgkaEngine as _, GroupStateChange, SendIntent, SendResult};
    use transport_nostr_peeler::NostrTransportEvent;

    async fn publish_kp(
        client: &mut AppClient,
        relay: &ScriptedPushRelayClient,
    ) -> cgka_traits::KeyPackage {
        let mut kp = client.publish_key_package().await.unwrap();
        kp.source = Some(cgka_traits::engine::KeyPackageSource {
            event_id: crate::tests::key_package_event_id(relay, &kp),
        });
        kp
    }

    async fn deliver_from(
        client: &mut AppClient,
        relay: &ScriptedPushRelayClient,
        cursor: &mut usize,
    ) {
        let events = relay.published_events.lock().unwrap().clone();
        let account = client
            .app
            .account_home()
            .account(&client.state.label)
            .unwrap();
        for event in &events[*cursor..] {
            let plane = match event.kind {
                1059 if event.tags.iter().any(|tag| {
                    tag.first().is_some_and(|v| v == "p")
                        && tag.get(1) == Some(&account.account_id_hex)
                }) =>
                {
                    cgka_traits::TransportDeliveryPlane::AccountInbox
                }
                transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE => {
                    cgka_traits::TransportDeliveryPlane::Group
                }
                _ => continue,
            };
            client
                .ingest_received_delivery(cgka_traits::TransportDelivery {
                    account_id: MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
                    group_id_hint: None,
                    message: event.to_transport_message().unwrap(),
                    received_at: cgka_traits::Timestamp(unix_now_seconds()),
                    source: cgka_traits::TransportDeliverySource {
                        transport: cgka_traits::transport::TransportSource("nostr".into()),
                        plane,
                        endpoint: None,
                        subscription_id: None,
                        wire: None,
                    },
                })
                .await
                .unwrap();
        }
        *cursor = events.len();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reinit_pq_e2e_commit_welcome_sibling_auto_accept_and_push_rotation() {
        const PQ_ID: u16 = 0x0020;
        let pq_suite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

        let relay = Arc::new(ScriptedPushRelayClient::default());
        let alice_dir = tempfile::tempdir().unwrap();
        let sibling_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();

        let alice_home = AccountHome::open(alice_dir.path());
        let alice_id = alice_home.create_account("alice").unwrap().account_id_hex;
        let alice_secret = alice_home
            .load_signing_keys("alice")
            .unwrap()
            .secret_key()
            .to_secret_hex();
        AccountHome::open(sibling_dir.path())
            .import_account("alice", &alice_secret)
            .unwrap();
        let bob_id = AccountHome::open(bob_dir.path())
            .create_account("bob")
            .unwrap()
            .account_id_hex;

        let open_pq_app = |dir: &tempfile::TempDir| {
            MarmotApp::with_relay_and_config(
                dir.path(),
                RELAY,
                MarmotAppConfig::white_noise()
                    .with_supported_ciphersuites([DEFAULT_CIPHERSUITE_ID, PQ_ID])
                    .with_device_groups(true),
            )
            .with_test_relay_client(relay.clone())
        };
        let alice_app = open_pq_app(&alice_dir);
        let sibling_app = open_pq_app(&sibling_dir);
        let bob_app = open_pq_app(&bob_dir);
        for a in [&alice_app, &sibling_app, &bob_app] {
            remember_test_member_inbox(a, &alice_id, RELAY);
            remember_test_member_inbox(a, &bob_id, RELAY);
        }

        let mut alice = alice_app.client("alice").await.unwrap();
        alice.test_push_device_can_fetch = Some(true);
        alice.push_announce_timing.catch_up_settle = Duration::ZERO;
        alice.advance_push_join_windows().await;
        let mut sibling = sibling_app.client("alice").await.unwrap();
        let mut bob = bob_app.client("bob").await.unwrap();
        publish_kp(&mut alice, &relay).await;
        let sibling_kp = publish_kp(&mut sibling, &relay).await;
        publish_kp(&mut bob, &relay).await;
        // Bob's first 0x0020 KeyPackage is not out yet (it waits for his
        // siblings, #3973), so the chat founds on 0x0001 and ReInits later.
        let bob_primary = bob
            .key_package_maintenance_status()
            .unwrap()
            .and_then(|lifecycle| lifecycle.authored_event_id)
            .unwrap();
        relay.published_events.lock().unwrap().retain(|event| {
            event.kind != 30443
                || event.pubkey != bob_id
                || hex::decode(&event.id).unwrap() == bob_primary.as_slice()
        });

        let mut cursor_bob = 0;
        let g_old = alice
            .create_group("PQ ReInit Live", &[&bob_id])
            .await
            .unwrap()
            .operation
            .unwrap();
        let g_old_hex = hex_of(&g_old);
        deliver_from(&mut bob, &relay, &mut cursor_bob).await;
        bob.sync().await.unwrap();
        bob.accept_group_invite(&g_old).unwrap();

        let server = nostr::prelude::Keys::generate();
        alice_app.set_native_push_enabled("alice", true).unwrap();
        alice_app
            .upsert_push_registration(
                "alice",
                crate::PushPlatform::Fcm,
                "pq-reinit-token",
                &server.public_key().to_hex(),
                Some(RELAY.to_owned()),
            )
            .unwrap();
        alice.share_push_registration().await.unwrap();
        let m_old = send_text_msg(&mut alice, &g_old, "classical 0x0001 message").await;
        alice_app
            .set_chat_pinned("alice", &g_old_hex, true)
            .unwrap();
        alice_app
            .save_message_draft("alice", &g_old_hex, "draft before 0x0020", None, vec![])
            .unwrap();

        let mut cursor_sib = relay.published_events.lock().unwrap().len();
        let invite_sib = alice
            .runtime
            .send(SendIntent::Invite {
                group_id: g_old.clone(),
                key_packages: vec![sibling_kp],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        alice
            .observe_drained_session_events(&invite_sib)
            .await
            .unwrap();
        deliver_from(&mut sibling, &relay, &mut cursor_sib).await;
        sibling.sync().await.unwrap();
        sibling.accept_group_invite(&g_old).unwrap();
        deliver_from(&mut bob, &relay, &mut cursor_bob).await;
        bob.sync().await.unwrap();

        drop(alice);
        drop(sibling);
        drop(bob);

        let open_engine = |app: &MarmotApp, label: &str| {
            let storage = app.account_storage(label).unwrap();
            let keys = app.account_home().load_signing_keys(label).unwrap();
            let id = keys.public_key().to_bytes().to_vec();
            let signer = crate::external_signer::AccountSigner::Local(keys);
            let peeler: Box<dyn cgka_traits::peeler::TransportPeeler> =
                Box::new(transport_nostr_peeler::NostrMlsPeeler::new(
                    Arc::new(cgka_traits::OsEntropy),
                    Arc::new(cgka_traits::SystemWallClock),
                ));
            let mut engine = EngineBuilder::new(storage)
                .identity(id)
                .account_identity_proof_signer(signer.as_proof_signer())
                .peeler(peeler)
                .feature_registry(crate::app_feature_registry())
                .supported_app_components(app.supported_app_component_ids())
                .supported_ciphersuites([DEFAULT_CIPHERSUITE, pq_suite])
                .build()
                .unwrap();
            engine.hydrate_all_stored_groups().unwrap();
            let _ = engine.drain_events();
            engine
        };
        let mut alice_eng = open_engine(&alice_app, "alice");
        let mut sib_eng = open_engine(&sibling_app, "alice");
        let mut bob_eng = open_engine(&bob_app, "bob");
        alice_eng
            .converge_stored_openmls_messages_at(&g_old, u64::MAX)
            .unwrap();
        sib_eng
            .converge_stored_openmls_messages_at(&g_old, u64::MAX)
            .unwrap();
        bob_eng
            .converge_stored_openmls_messages_at(&g_old, u64::MAX)
            .unwrap();

        let SendResult::ApplicationMessage { msg: req_462, .. } = alice_eng
            .send_reinit_key_package_request(&g_old, pq_suite, None)
            .unwrap()
        else {
            panic!("expected kind 462 request");
        };
        let mut offers = Vec::new();
        for peer in [&mut sib_eng, &mut bob_eng] {
            let outcome = peer.ingest(req_462.clone()).unwrap();
            assert!(
                matches!(outcome, cgka_traits::ingest::IngestOutcome::Processed),
                "req_462 ingest outcome: {outcome:?}"
            );
            for ev in peer.drain_events() {
                if let cgka_traits::engine::GroupEvent::MessageReceived {
                    group_id,
                    sender,
                    sender_leaf_index: Some(leaf),
                    payload,
                    ..
                } = ev
                    && group_id == g_old
                    && let Ok(app_event) = cgka_traits::MarmotAppEvent::decode(&payload)
                    && app_event.kind == cgka_engine::reinit::KIND_REINIT_KEY_PACKAGE_REQUEST
                    && let Some(SendResult::ApplicationMessage { msg, .. }) = peer
                        .respond_to_reinit_request(&g_old, leaf, &sender, &app_event)
                        .unwrap()
                {
                    offers.push(msg);
                }
            }
        }
        assert_eq!(
            offers.len(),
            2,
            "both sibling and bob must emit kind-463 PQ offers"
        );
        for offer in offers {
            let outcome = alice_eng.ingest(offer).unwrap();
            assert!(
                matches!(outcome, cgka_traits::ingest::IngestOutcome::Processed),
                "offer ingest outcome: {outcome:?}"
            );
        }

        let SendResult::GroupEvolution {
            msg: commit_msg,
            pending,
            ..
        } = alice_eng
            .prepare_reinit_commit(&g_old, pq_suite, None)
            .unwrap()
        else {
            panic!("expected ReInit GroupEvolution");
        };
        alice_eng.confirm_published(pending).unwrap();
        alice_eng
            .converge_stored_openmls_messages_at(&g_old, u64::MAX)
            .unwrap();
        assert!(alice_eng.drain_events().iter().any(|ev| matches!(
            ev,
            cgka_traits::engine::GroupEvent::GroupStateChanged {
                change: GroupStateChange::GroupReinitialized { .. },
                ..
            }
        )));
        let phase2 = alice_eng.complete_reinit_phase2(&g_old).unwrap();
        let g_new = phase2.new_group_id.clone();
        assert_ne!(g_new, g_old);

        sib_eng.ingest(commit_msg.clone()).unwrap();
        sib_eng
            .converge_stored_openmls_messages_at(&g_old, u64::MAX)
            .unwrap();
        bob_eng.ingest(commit_msg).unwrap();
        bob_eng
            .converge_stored_openmls_messages_at(&g_old, u64::MAX)
            .unwrap();

        drop(alice_eng);
        drop(sib_eng);
        drop(bob_eng);

        // Opening `alice2` exercises the automatic open-time `reconcile_hydrated_account_state`
        // stitch seam without calling `stitch_reinit_continuity_and_sync` manually.
        let alice2 = alice_app.client("alice").await.unwrap();
        let sealed_welcomes = alice2
            .runtime
            .session()
            .seal_welcomes(&phase2.welcomes)
            .await
            .unwrap();
        for sealed in sealed_welcomes {
            let transport_ev =
                NostrTransportEvent::from_transport_message(&sealed.message).unwrap();
            assert_eq!(transport_ev.kind, 1059);
            relay.published_events.lock().unwrap().push(transport_ev);
        }

        let g_new_hex = hex_of(&g_new);
        let alice_groups = alice_app.groups("alice").unwrap();
        assert_eq!(
            alice_groups
                .iter()
                .map(|g| g.group_id_hex.as_str())
                .collect::<Vec<_>>(),
            vec![g_new_hex.as_str()]
        );
        let tl = alice_app
            .timeline_messages_with_query(
                "alice",
                TimelineMessageQuery {
                    group_id_hex: Some(g_old_hex.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(tl.messages.iter().any(|m| m.message_id_hex == m_old));
        let reinit_rows: Vec<_> = tl
            .messages
            .iter()
            .filter(|m| {
                m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM
                    && m.plaintext.contains("\"group_reinitialized\"")
            })
            .collect();
        assert_eq!(
            reinit_rows.len(),
            1,
            "stitched successor timeline must synthesize exactly one group_reinitialized system row"
        );
        let old_pos = tl
            .messages
            .iter()
            .position(|m| m.message_id_hex == m_old)
            .unwrap();
        let reinit_pos = tl
            .messages
            .iter()
            .position(|m| m.message_id_hex == reinit_rows[0].message_id_hex)
            .unwrap();
        assert!(
            old_pos < reinit_pos,
            "group_reinitialized divider must sort after G_old messages"
        );
        assert!(
            alice_app
                .chat_list_row("alice", &g_new_hex)
                .unwrap()
                .unwrap()
                .pinned
        );
        assert_eq!(
            alice_app
                .message_draft("alice", &g_new_hex)
                .unwrap()
                .unwrap()
                .content,
            "draft before 0x0020"
        );
        assert!(
            alice_app
                .group_push_tokens("alice", &g_old_hex)
                .unwrap()
                .is_empty()
        );

        let mut sibling2 = sibling_app.client("alice").await.unwrap();
        deliver_from(&mut sibling2, &relay, &mut cursor_sib).await;
        sibling2.sync().await.unwrap();
        let sib_group = sibling_app.group("alice", &g_new_hex).unwrap().unwrap();
        assert!(
            !sib_group.pending_confirmation,
            "sibling ReInit Welcome with kind-444 i-tag must auto-accept"
        );
        assert_eq!(
            sibling_app
                .groups("alice")
                .unwrap()
                .iter()
                .map(|g| g.group_id_hex.as_str())
                .collect::<Vec<_>>(),
            vec![g_new_hex.as_str()]
        );
    }
}

/// Stitching a ReInit lineage edge updates the predecessor and stitched head in
/// place without invalidating the whole account's warmed chat-list projection,
/// so the very next `chat_list` read does not run `refresh_chat_list_rows`
/// across unrelated chats (mdk#4517).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_stitch_keeps_warmed_chat_list_projection_without_full_account_rebuild() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), RELAY)
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let g1 = client
        .create_group("Predecessor Chat", &[])
        .await
        .unwrap()
        .operation
        .expect("G1");
    let g2 = client
        .create_group("Successor Chat", &[])
        .await
        .unwrap()
        .operation
        .expect("G2");
    let unrelated = client
        .create_group("Unrelated Chat", &[])
        .await
        .unwrap()
        .operation
        .expect("unrelated");
    let g1_hex = hex_of(&g1);
    let g2_hex = hex_of(&g2);
    let unrelated_hex = hex_of(&unrelated);

    // Warm the chat-list projection before the ReInit stitch.
    let before = app.chat_list("alice", true).unwrap();
    assert_eq!(before.len(), 3);

    let full_rebuild_ran = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&full_rebuild_ran);
    crate::CHAT_LIST_REFRESH_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            flag.store(true, Ordering::SeqCst);
        }));
    });

    let storage = app.account_storage("alice").unwrap();
    record_reinit(&storage, &g1, &g2, 0x0021);
    let updates = client.stitch_reinit_continuity_and_sync().unwrap();
    assert!(!updates.is_empty());

    let after = app.chat_list("alice", true).unwrap();
    // Clear the hook if it was never invoked.
    crate::CHAT_LIST_REFRESH_HOOK.with(|hook| {
        *hook.borrow_mut() = None;
    });
    assert!(
        !full_rebuild_ran.load(Ordering::SeqCst),
        "first chat_list read after ReInit stitch must not trigger a full-account chat-list rebuild"
    );
    let visible: Vec<&str> = after.iter().map(|row| row.group_id_hex.as_str()).collect();
    assert!(!visible.contains(&g1_hex.as_str()));
    assert!(visible.contains(&g2_hex.as_str()));
    assert!(visible.contains(&unrelated_hex.as_str()));
}

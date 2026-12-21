//! Attachment slots of a chat continued through `ReInit` (`marmot-protocol/mdk#3976`
//! PR 2.3b-4): rows stay keyed by the hop each message was sent in, while
//! callers name the chat by its head or any earlier hop.
use super::*;
use crate::{SqliteAccountStorage, StoredAppEvent};

/// The predecessor hop.
const OLD: &str = "abababababababababababababababab";
/// The successor (head) hop.
const NEW: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const BODY: &[u8] = b"retained attachment plaintext";

fn source(group: &str, message: &str) -> StoredAppEvent {
    StoredAppEvent {
        group_id_hex: group.into(),
        message_id_hex: message.into(),
        source_message_id_hex: Some(format!("source-{message}")),
        source_epoch: Some(3),
        direction: "received".into(),
        sender: format!("author-{message}"),
        plaintext: String::new(),
        kind: 9,
        tags: vec![vec![
            "imeta".into(),
            "m image/png".into(),
            format!("x {}", hex::encode(Sha256::digest(BODY))),
        ]],
        recorded_at: 10,
        received_at: 10,
        origin_commit_id: None,
        moderation_grant: false,
    }
}

/// Retain one attachment sent in `group` and return its reference.
fn retain(store: &SqliteAccountStorage, group: &str, message: &str) -> AttachmentAssetRef {
    store
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO account_groups(group_id_hex,endpoint,updated_at) VALUES(?1,'',0)
             ON CONFLICT DO NOTHING",
            [group],
        )
        .unwrap();
    let app = store.app_storage();
    app.record_app_event(&source(group, message)).unwrap();
    let entry = app
        .attachment_control_entry(group, message, &format!("source-{message}"), 0, 11)
        .unwrap()
        .unwrap();
    let AttachmentDemand::Requested(reference) = app
        .request_attachment_acquisition(group, &entry, Sha256::digest(BODY).into(), 11)
        .unwrap()
    else {
        panic!("demand")
    };
    let job = app
        .claim_attachment_acquisition(&reference, 12, 100)
        .unwrap()
        .unwrap();
    assert_eq!(
        app.complete_attachment_acquisition(&job, BODY, 12, 10_000)
            .unwrap(),
        AttachmentPublishResult::Published
    );
    reference
}

/// `OLD -> NEW`, each holding one retained attachment (`old`, `new`).
fn stitched_chat() -> (SqliteAccountStorage, AttachmentAssetRef, AttachmentAssetRef) {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let old = retain(&store, OLD, "old");
    let new = retain(&store, NEW, "new");
    store.stitch_reinit_chat_for_test(OLD, NEW);
    (store, old, new)
}

#[test]
fn attachment_slot_lookups_by_any_hop_reach_the_hop_the_message_was_sent_in() {
    let (store, old, new) = stitched_chat();
    let app = store.app_storage();
    for chat in [NEW, OLD] {
        for (message, reference) in [("old", &old), ("new", &new)] {
            let source = format!("source-{message}");
            assert_eq!(
                app.retained_attachment_asset(chat, message, &source, 0, 13)
                    .unwrap()
                    .map(|asset| asset.reference),
                Some(reference.clone())
            );
            assert!(
                app.retained_attachment_descriptor(chat, message, &source, 0, 13)
                    .unwrap()
                    .is_some()
            );
            let entry = app
                .attachment_control_entry(chat, message, &source, 0, 13)
                .unwrap()
                .unwrap();
            // Asking again joins the existing job in the message's hop.
            assert_eq!(
                app.request_explicit_attachment(chat, &entry, Sha256::digest(BODY).into(), 13)
                    .unwrap(),
                AttachmentDemand::Requested(reference.clone())
            );
        }
        let frame = app
            .attachment_transfer_snapshot(
                chat,
                &[("old", "source-old", 0), ("new", "source-new", 0)],
                13,
                false,
            )
            .unwrap();
        assert_eq!(frame.rows.len(), 2);
        assert_eq!(frame.row_senders.len(), 2);
        for (index, reference, sender) in [(0, &old, "author-old"), (1, &new, "author-new")] {
            let status = frame.rows[index].as_ref().unwrap();
            assert_eq!(status.state, AttachmentTransferState::Ready);
            assert_eq!(status.reference.as_ref(), Some(reference));
            assert_eq!(frame.row_senders[index].as_deref(), Some(sender));
        }
    }
    // No request created a second job outside the message's own hop.
    let jobs: i64 = store
        .lock()
        .unwrap()
        .query_row("SELECT count(*) FROM attachment_acquisition", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(jobs, 2);
}

#[test]
fn stitched_chat_storage_counts_once_under_its_head_and_removal_covers_every_hop() {
    let (store, _, _) = stitched_chat();
    let app = store.app_storage();
    let chats = app.attachment_storage_by_chat(13, None, 10).unwrap();
    assert_eq!(chats.len(), 1);
    assert_eq!(chats[0].group_id_hex, NEW);
    assert_eq!(chats[0].attachment_count, 2);
    for chat in [NEW, OLD] {
        let largest = app
            .largest_retained_attachments(13, Some(chat), None, 10)
            .unwrap();
        assert_eq!(largest.len(), 2);
        assert!(largest.iter().all(|entry| entry.group_id_hex == NEW));
    }
    let removal = app
        .remove_retained_attachments(13, Some(NEW), None)
        .unwrap();
    assert_eq!(removal.removed, 2);
    assert!(
        app.attachment_storage_by_chat(13, None, 10)
            .unwrap()
            .is_empty()
    );
}

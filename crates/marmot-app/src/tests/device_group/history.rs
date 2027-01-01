//! A chat's history moved between devices as history bundles (mdk#2628 4.2a),
//! before their transport exists. The sender leaves out what a bundle must not
//! carry; the receiver only adds rows, marks each with the sending device's
//! slot, never counts them as unread, and never moves its read position. No
//! device group gives or takes history.

use super::*;
use crate::history_bundle::{
    BundledEvent, ChatPosition, HISTORY_BUNDLE_MAX_PLAINTEXT, HistoryBundle, ReInitLink,
    seal_history_bundle,
};
use crate::messages::AppMessageIntent;
use cgka_traits::MarmotAppEvent;
use cgka_traits::app_event::{
    EVENT_REF_TAG, MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_REACTION,
};

const PHONE_SLOT: [u8; 32] = [0x11; 32];

fn sealed(bundle: &HistoryBundle) -> crate::client::DevSealedHistoryBundle {
    let sealed = seal_history_bundle(bundle).unwrap();
    crate::client::DevSealedHistoryBundle {
        key: *sealed.key,
        ciphertext_sha256: sealed.ciphertext_sha256,
        ciphertext: sealed.ciphertext,
    }
}

fn refusal<T: std::fmt::Debug>(result: Result<T, AppError>) -> &'static str {
    match result {
        Err(AppError::DeviceGroupRefused(reason)) => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

async fn send(client: &mut AppClient, chat: &GroupId, intent: AppMessageIntent) -> String {
    client.send_app_event(chat, intent).await.unwrap().0.id
}

fn text(content: &str) -> AppMessageIntent {
    AppMessageIntent::Chat {
        content: content.to_owned(),
    }
}
pub(super) fn alice_and_bob() -> impl std::future::Future<
    Output = (
        tempfile::TempDir,
        Arc<ScriptedPushRelayClient>,
        MarmotApp,
        String,
        AppClient,
        AppClient,
    ),
> {
    boxed(|| async {
        let dir = tempfile::tempdir().unwrap();
        let home = AccountHome::open(dir.path());
        home.create_account("alice").unwrap();
        let bob_id = home.create_account("bob").unwrap().account_id_hex;
        let relay = Arc::new(ScriptedPushRelayClient::default());
        let app = device_group_app_at(&dir, relay.clone());
        remember_test_member_inbox(&app, &bob_id, "wss://relay.example");
        let mut bob = app.client("bob").await.unwrap();
        bob.publish_key_package().await.unwrap();
        let alice = app.client("alice").await.unwrap();
        (dir, relay, app, bob_id, bob, alice)
    })
}

/// Bob joins Alice's chat after it has history. Alice's bundle gives him what
/// he missed, except the message she deleted and the reaction to it, and
/// leaves the message he received live as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_who_joined_later_imports_the_history_it_missed() {
    let (_dir, relay, app, bob_id, mut bob, mut alice) = alice_and_bob().await;
    let chat = create_chat(&mut alice, "book club", &[]).await;
    let chat_hex = hex::encode(chat.as_slice());

    let first = send(&mut alice, &chat, text("first")).await;
    let gone = send(&mut alice, &chat, text("deleted later")).await;
    let reaction = alice
        .react_to_message(&chat, &gone, "+")
        .await
        .unwrap()
        .message_ids;
    assert_eq!(reaction.len(), 1);
    let deletion = send(
        &mut alice,
        &chat,
        AppMessageIntent::Delete {
            target_message_id: gone.clone(),
        },
    )
    .await;
    alice
        .invite_members(&chat, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let mut cursor = 0;
    deliver_and_sync(&mut bob, &relay, &mut cursor).await;
    bob.accept_group_invite(&chat).unwrap();
    let live = send(&mut alice, &chat, text("after bob joined")).await;
    deliver_and_sync(&mut bob, &relay, &mut cursor).await;
    let storage = app.account_storage("bob").unwrap();
    let storage = storage.app_storage();
    assert!(!has_message(&storage, &chat_hex, &first));
    let unread = |storage: &storage_sqlite::SqliteAppStorage| {
        storage
            .refresh_chat_list_row(&bob_id, &chat_hex, &|_, _| false)
            .unwrap()
            .unwrap()
            .unread_count
    };
    let live_unread = unread(&storage);

    let bundles = alice.dev_export_chat_history(&chat).unwrap();
    assert_eq!(bundles.len(), 1);
    bob.cache_current_encrypted_media_epoch_secrets();
    assert!(bob.group_facts.media_settled(&chat));
    let update = bob
        .dev_import_history_bundle(&chat, &PHONE_SLOT, &bundles[0])
        .unwrap()
        .expect("the history is new");
    // An imported message may refer to a media secret not stored (mdk#4833).
    assert!(!bob.group_facts.media_settled(&chat));
    assert_eq!(update.chat_list_row.unwrap().unread_count, live_unread);
    let imported = storage
        .timeline_message(&chat_hex, &first)
        .unwrap()
        .expect("imported");
    assert_eq!(imported.plaintext, "first");
    assert_eq!(imported.source_message_id_hex, None);
    assert_eq!(
        storage.app_event_import_source(&chat_hex, &first).unwrap(),
        Some(PHONE_SLOT)
    );
    // The deletion travels; the message it deleted and the reaction do not.
    assert!(!has_message(&storage, &chat_hex, &gone));
    assert_eq!(
        storage
            .app_event_import_source(&chat_hex, &deletion)
            .unwrap(),
        Some(PHONE_SLOT)
    );
    let rows = storage
        .history_export_page(&chat_hex, None, unix_now_seconds(), 100)
        .unwrap();
    assert!(rows.iter().all(|row| row.message_id_hex != gone));
    assert_eq!(
        rows.iter()
            .filter(|row| row
                .event
                .as_ref()
                .is_some_and(|event| event.event.kind == 7))
            .count(),
        0,
        "no reaction reached bob"
    );
    let live_row = storage.timeline_message(&chat_hex, &live).unwrap().unwrap();
    assert!(live_row.source_message_id_hex.is_some());
    assert_eq!(
        storage.app_event_import_source(&chat_hex, &live).unwrap(),
        None
    );
    // Imported rows are never unread, and importing reads nothing.
    assert_eq!(unread(&storage), live_unread);
    assert_eq!(
        app.chat_list_row("bob", &chat_hex)
            .unwrap()
            .unwrap()
            .last_read_message_id_hex,
        None
    );

    // The same bundle again changes nothing.
    assert!(
        bob.dev_import_history_bundle(&chat, &PHONE_SLOT, &bundles[0])
            .unwrap()
            .is_none()
    );

    // A reaction to a message Bob lacks, from another device, changes no
    // timeline row, yet names a new latest import, so hosts are told
    // (mdk#2628 4.2d).
    bob.take_chat_history_imports_changed();
    const TABLET_SLOT: [u8; 32] = [0x22; 32];
    let orphan = MarmotAppEvent::new(
        bob_id.clone(),
        3,
        MARMOT_APP_EVENT_KIND_REACTION,
        vec![vec![EVENT_REF_TAG.to_owned(), "99".repeat(32)]],
        "+",
    );
    let mut reaction_only = HistoryBundle::new(
        chat.as_slice(),
        &[],
        ChatPosition::of(&orphan, 0),
        ChatPosition::of(&orphan, 0),
    );
    reaction_only.events = vec![BundledEvent {
        event: orphan.clone(),
        epoch: 0,
        retention: None,
        grant: None,
        keys: None,
    }];
    assert!(
        bob.dev_import_history_bundle(&chat, &TABLET_SLOT, &sealed(&reaction_only))
            .unwrap()
            .is_none(),
        "no timeline row changed"
    );
    assert_eq!(
        storage
            .app_event_import_source(&chat_hex, &orphan.id)
            .unwrap(),
        Some(TABLET_SLOT)
    );
    assert!(bob.take_chat_history_imports_changed());
    assert!(matches!(
        &bob.chat_history_imports().unwrap()[..],
        [crate::ChatHistoryImport {
            state: crate::ChatHistoryImportState::Imported { from, .. },
            ..
        }] if from.device_slot_id_hex == hex::encode(TABLET_SLOT)
    ));
    bob.dev_import_history_bundle(&chat, &TABLET_SLOT, &sealed(&reaction_only))
        .unwrap();
    assert!(!bob.take_chat_history_imports_changed(), "nothing new");

    // A bundle for another chat, or whose hash its message did not vouch for,
    // is refused whole. An event whose id does not match its content is
    // dropped alone.
    let honest = MarmotAppEvent::new(
        bob_id.clone(),
        1,
        MARMOT_APP_EVENT_KIND_CHAT,
        Vec::new(),
        "honest",
    );
    let mut forged = MarmotAppEvent::new(
        bob_id.clone(),
        2,
        MARMOT_APP_EVENT_KIND_CHAT,
        Vec::new(),
        "said",
    );
    forged.content = "rewritten".to_owned();
    let device_group_control = MarmotAppEvent::new(
        bob_id.clone(),
        3,
        crate::small_state::KIND_SMALL_STATE_UPDATE,
        Vec::new(),
        r#"{"v":1,"items":[]}"#,
    );
    let malformed_media = vec![
        "imeta".to_owned(),
        format!("v {}", crate::media::EncryptedMediaVersion::V1.as_str()),
    ];
    let rejected_comment = MarmotAppEvent::new(
        bob_id.clone(),
        2,
        1111,
        vec![vec!["k".into(), "1".into()], malformed_media.clone()],
        "malformed legacy comment attachment",
    );
    let custom_events = [
        (1111, vec!["k".into(), "not-a-kind".into()]),
        (1111, vec!["K".into(), "1".into()]),
        (42, vec!["k".into(), "1".into()]),
    ]
    .map(|(kind, marker)| {
        MarmotAppEvent::new(
            bob_id.clone(),
            2,
            kind,
            vec![marker, malformed_media.clone()],
            "app-defined metadata stays unchanged",
        )
    });
    let mut bundle = HistoryBundle::new(
        chat.as_slice(),
        &[],
        ChatPosition::of(&honest, 0),
        ChatPosition::of(&device_group_control, 0),
    );
    bundle.events = [&honest, &forged, &device_group_control, &rejected_comment]
        .into_iter()
        .chain(custom_events.iter())
        .map(|event| BundledEvent {
            event: event.clone(),
            epoch: 0,
            retention: None,
            grant: None,
            keys: None,
        })
        .collect();
    let mut elsewhere = bundle.clone();
    elsewhere.chat = "77".repeat(16);
    assert_eq!(
        refusal(bob.dev_import_history_bundle(&chat, &PHONE_SLOT, &sealed(&elsewhere))),
        "history_bundle_chat"
    );
    let mut unvouched = sealed(&bundle);
    unvouched.ciphertext_sha256[0] ^= 1;
    assert_eq!(
        refusal(bob.dev_import_history_bundle(&chat, &PHONE_SLOT, &unvouched)),
        "history_bundle_hash"
    );
    bob.dev_import_history_bundle(&chat, &PHONE_SLOT, &sealed(&bundle))
        .unwrap()
        .expect("the honest event is new");
    assert!(has_message(&storage, &chat_hex, &honest.id));
    for (case, event) in [
        ("rewritten event", &forged),
        ("device-group control", &device_group_control),
        ("malformed comment attachment", &rejected_comment),
    ] {
        assert!(
            !has_message(&storage, &chat_hex, &event.id),
            "projected {case}"
        );
        assert_eq!(
            storage
                .app_event_import_provenance(&chat_hex, &event.id)
                .unwrap(),
            None,
            "recorded provenance for {case}"
        );
    }
    for event in custom_events {
        let imported = storage
            .timeline_message(&chat_hex, &event.id)
            .unwrap()
            .expect("custom imeta metadata is not interpreted as an attachment");
        assert_eq!(imported.plaintext, event.content);
        assert_eq!(imported.tags, event.tags);
    }
}

/// Bob joins after Alice sent a photo, reaction artwork and a comment image.
/// Their bundle supplies attachment slots and per-file keys so he can decrypt
/// without the source epoch. Unnamed keys and custom-event metadata acquire
/// no attachment semantics, and later exports preserve the imported keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_imported_photo_comes_with_its_attachment_key() {
    let (_dir, relay, app, bob_id, mut bob, mut alice) = alice_and_bob().await;
    let chat = create_chat(&mut alice, "photos", &[]).await;
    let chat_hex = hex::encode(chat.as_slice());

    let blossom = super::history_delivery::local_blossom();
    let plaintext = b"history comment image";
    let uploaded = alice
        .upload_media(
            &chat,
            MediaUploadRequest {
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "photo.jpg".into(),
                    media_type: "image/jpeg".into(),
                    plaintext: plaintext.to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: Some(blossom.url.clone()),
                message_tags: Vec::new(),
            },
        )
        .await
        .unwrap();
    let reference = uploaded.attachments[0].reference.clone();
    let ciphertext_sha256 = reference.ciphertext_sha256.clone();
    let photo = send(
        &mut alice,
        &chat,
        AppMessageIntent::Media {
            message_tags: Vec::new(),
            caption: None,
            attachments: vec![reference.clone()],
        },
    )
    .await;
    let reaction = send(
        &mut alice,
        &chat,
        AppMessageIntent::Reaction {
            target_message_id: photo.clone(),
            emoji: ":photo:".into(),
            tags: vec![vec![
                "emoji".into(),
                "photo".into(),
                reference.locators[0].value.clone(),
            ]],
            attachments: vec![reference.clone()],
        },
    )
    .await;
    let alice_storage = app.account_storage("alice").unwrap();
    let alice_storage = alice_storage.app_storage();
    let epoch = alice_storage
        .timeline_message(&chat_hex, &photo)
        .unwrap()
        .unwrap()
        .source_epoch
        .unwrap();
    let secret = alice_storage
        .encrypted_media_epoch_secret(
            &chat_hex,
            crate::media::EncryptedMediaVersion::V2.component_id(),
            epoch,
        )
        .unwrap()
        .expect("upload cached its source epoch secret");
    let file_key =
        hex::encode(crate::media::media_file_key_for_reference(&secret, &reference).unwrap());
    let comment = send(
        &mut alice,
        &chat,
        AppMessageIntent::Custom {
            kind: 1111,
            tags: vec![
                vec!["k".into(), "not-a-kind".into()],
                vec!["k".into(), "01".into()],
                reference.imeta_tag(),
            ],
            content: "comment image".into(),
        },
    )
    .await;
    let custom = send(
        &mut alice,
        &chat,
        AppMessageIntent::Custom {
            kind: 1111,
            tags: vec![vec!["K".into(), "1".into()], reference.imeta_tag()],
            content: "app-defined image metadata".into(),
        },
    )
    .await;

    alice
        .invite_members(&chat, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    deliver_all(&mut bob, &relay).await;
    bob.accept_group_invite(&chat).unwrap();
    let source = crate::media::MediaAttachmentReference {
        source_epoch: epoch,
        source_epoch_identity: None,
        ..reference.clone()
    };
    assert!(
        bob.cache_attachment_source_epoch_secret(&chat, &photo, &source)
            .is_err()
    );

    let mut bundle = alice
        .export_chat_history(&chat, None, HISTORY_BUNDLE_MAX_PLAINTEXT)
        .unwrap()
        .unwrap()
        .bundle;
    for id in [&reaction, &comment] {
        assert_eq!(
            bundle
                .events
                .iter()
                .find(|event| &event.event.id == id)
                .unwrap()
                .keys,
            Some(vec![crate::history_bundle::FileKey {
                ciphertext_sha256: ciphertext_sha256.clone(),
                key: file_key.clone(),
            }]),
            "reaction artwork and comment images carry their per-file keys"
        );
    }
    let custom_event = bundle
        .events
        .iter_mut()
        .find(|event| event.event.id == custom)
        .unwrap();
    assert_eq!(custom_event.keys, None);
    custom_event.keys = Some(vec![crate::history_bundle::FileKey {
        ciphertext_sha256: ciphertext_sha256.clone(),
        key: file_key.clone(),
    }]);
    let event = bundle
        .events
        .iter_mut()
        .find(|event| event.event.id == photo)
        .unwrap();
    assert_eq!(
        event.keys,
        Some(vec![crate::history_bundle::FileKey {
            ciphertext_sha256: ciphertext_sha256.clone(),
            key: file_key.clone(),
        }])
    );
    event
        .keys
        .as_mut()
        .unwrap()
        .push(crate::history_bundle::FileKey {
            ciphertext_sha256: "44".repeat(32),
            key: "55".repeat(32),
        });
    bob.dev_import_history_bundle(&chat, &PHONE_SLOT, &sealed(&bundle))
        .unwrap()
        .expect("the photo is new");

    let storage = app.account_storage("bob").unwrap();
    let storage = storage.app_storage();
    assert_eq!(
        storage
            .imported_media_file_keys(&chat_hex, &photo)
            .unwrap()
            .iter()
            .map(|key| (key.ciphertext_sha256.clone(), hex::encode(*key.key)))
            .collect::<Vec<_>>(),
        vec![(ciphertext_sha256.clone(), file_key.clone())]
    );
    let slots = storage
        .attachment_history_page(&chat_hex, 10, None)
        .unwrap()
        .entries;
    assert_eq!(slots.len(), 3);
    for id in [&photo, &reaction, &comment] {
        let slot = slots
            .iter()
            .find(|slot| &slot.message_id_hex == id)
            .unwrap();
        assert_eq!(&slot.source_message_id_hex, id);
        assert_eq!(slot.source_epoch, Some(epoch));
        assert!(
            storage
                .imported_media_file_keys(&chat_hex, id)
                .unwrap()
                .iter()
                .map(|key| hex::encode(*key.key))
                .collect::<Vec<_>>()
                == vec![file_key.clone()],
            "the imported source retains exactly its named file key"
        );
    }
    bob.cache_attachment_source_epoch_secret(&chat, &reaction, &source)
        .expect("the imported key opens reaction artwork");
    bob.cache_attachment_source_epoch_secret(&chat, &photo, &source)
        .expect("the imported key opens the photo");
    bob.cache_attachment_source_epoch_secret(&chat, &comment, &source)
        .expect("the imported key opens the comment image");
    assert!(
        storage
            .imported_media_file_keys(&chat_hex, &custom)
            .unwrap()
            .is_empty(),
        "unmarked kind 1111 does not acquire attachment semantics"
    );
    let prepare = |bob: &AppClient, id: &str| {
        bob.prepare_background_attachment_download_for_message(
            &chat,
            Some(id),
            source.clone(),
            1024,
            true,
        )
        .unwrap()
    };
    let prepared_comment =
        prepare(&bob, &comment).expect("the imported comment key permits acquisition");
    assert!(prepared_comment.opens_with_imported_key());
    assert_eq!(
        storage
            .encrypted_media_epoch_secret(
                &chat_hex,
                crate::media::EncryptedMediaVersion::V2.component_id(),
                epoch,
            )
            .unwrap(),
        None,
        "the importing sibling has no source epoch secret"
    );
    assert_eq!(
        prepared_comment.run(None).await.unwrap().plaintext,
        plaintext.as_slice(),
        "the sibling decrypts comment image bytes without the source epoch"
    );
    let prepared = prepare(&bob, &photo).expect("the imported key opens the photo");
    assert!(prepared.opens_with_imported_key());

    // The key belongs to the imported photo. A message Bob received himself
    // that names the same file waits for its epoch's secret instead.
    let received = "ee".repeat(32);
    assert!(prepare(&bob, &received).is_none());
    assert!(
        bob.cache_attachment_source_epoch_secret(&chat, &received, &source)
            .is_err()
    );
    // Bob's own secret for that epoch number can come from a branch he left,
    // so the imported photo still opens with the key that came with it.
    storage
        .remember_encrypted_media_epoch_secret(
            &chat_hex,
            crate::media::EncryptedMediaVersion::V2.component_id(),
            epoch,
            &[0x66; 32],
        )
        .unwrap();
    for id in [&photo, &reaction, &comment] {
        let prepared = prepare(&bob, id).expect("the imported key permits acquisition");
        assert_eq!(
            prepared.run(None).await.unwrap().plaintext,
            plaintext.as_slice(),
            "a secret from another branch does not displace the imported key"
        );
    }
    let prepared = bob
        .prepare_encrypted_media_download(&chat, source.clone())
        .await
        .unwrap();
    assert_eq!(
        prepared.run(None).await.unwrap().plaintext,
        plaintext.as_slice(),
        "a download that names no message uses the imported key too"
    );
    // The name goes into a file's key, so the same ciphertext under another
    // name is another file, which that key does not open.
    let renamed = crate::media::MediaAttachmentReference {
        file_name: "renamed.jpg".into(),
        ..source.clone()
    };
    assert!(
        !bob.prepare_encrypted_media_download(&chat, renamed)
            .await
            .unwrap()
            .opens_with_imported_key()
    );
    // A message Bob received himself still opens with his own secret.
    assert!(
        !prepare(&bob, &received)
            .expect("the epoch secret permits acquisition")
            .opens_with_imported_key()
    );

    let passed_on = bob
        .export_chat_history(&chat, None, HISTORY_BUNDLE_MAX_PLAINTEXT)
        .unwrap()
        .unwrap()
        .bundle;
    for id in [&reaction, &comment] {
        assert_eq!(
            passed_on
                .events
                .iter()
                .find(|event| &event.event.id == id)
                .unwrap()
                .keys,
            Some(vec![crate::history_bundle::FileKey {
                ciphertext_sha256: ciphertext_sha256.clone(),
                key: file_key.clone(),
            }]),
            "a later export preserves reaction and comment keys"
        );
    }
    let event = passed_on
        .events
        .iter()
        .find(|event| event.event.id == photo)
        .unwrap();
    assert_eq!(
        event.keys,
        Some(vec![crate::history_bundle::FileKey {
            ciphertext_sha256,
            key: file_key,
        }])
    );
}

/// A comment names one ciphertext under two names, the wrong one first. Its
/// one exported key is for that first name and does not open the file under
/// its own, so Bob's secret for the epoch does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_sent_for_another_name_of_a_file_does_not_displace_the_epoch_secret() {
    let (_dir, relay, app, bob_id, mut bob, mut alice) = alice_and_bob().await;
    let chat = create_chat(&mut alice, "two names", &[]).await;
    let chat_hex = hex::encode(chat.as_slice());
    let blossom = super::history_delivery::local_blossom();
    let plaintext = b"one file, two names";
    let uploaded = alice
        .upload_media(
            &chat,
            MediaUploadRequest {
                attachments: vec![MediaUploadAttachmentRequest {
                    file_name: "photo.jpg".into(),
                    media_type: "image/jpeg".into(),
                    plaintext: plaintext.to_vec(),
                    dim: None,
                    thumbhash: None,
                }],
                caption: None,
                send: false,
                blossom_server: Some(blossom.url.clone()),
                message_tags: Vec::new(),
            },
        )
        .await
        .unwrap();
    let reference = uploaded.attachments[0].reference.clone();
    let renamed = crate::media::MediaAttachmentReference {
        file_name: "renamed.jpg".into(),
        ..reference.clone()
    };
    let comment = send(
        &mut alice,
        &chat,
        AppMessageIntent::Custom {
            kind: 1111,
            tags: vec![
                vec!["k".into(), "1".into()],
                renamed.imeta_tag(),
                reference.imeta_tag(),
            ],
            content: "one file, two names".into(),
        },
    )
    .await;
    alice
        .invite_members(&chat, &[&bob_id])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    deliver_all(&mut bob, &relay).await;
    bob.accept_group_invite(&chat).unwrap();
    let bundle = alice
        .export_chat_history(&chat, None, HISTORY_BUNDLE_MAX_PLAINTEXT)
        .unwrap()
        .unwrap()
        .bundle;
    bob.dev_import_history_bundle(&chat, &PHONE_SLOT, &sealed(&bundle))
        .unwrap()
        .expect("the comment is new");

    let component = crate::media::EncryptedMediaVersion::V2.component_id();
    let storage = |label| app.account_storage(label).unwrap().app_storage();
    let epoch = storage("bob")
        .app_message(&chat_hex, &comment)
        .unwrap()
        .unwrap()
        .source_epoch
        .unwrap();
    assert_eq!(
        storage("bob")
            .imported_media_file_keys(&chat_hex, &comment)
            .unwrap()
            .len(),
        1,
        "the comment came with one key"
    );
    let source = crate::media::MediaAttachmentReference {
        source_epoch: epoch,
        source_epoch_identity: None,
        ..reference
    };
    bob.cache_attachment_source_epoch_secret(&chat, &comment, &source)
        .expect_err("the imported key is not this file's");

    let secret = storage("alice")
        .encrypted_media_epoch_secret(&chat_hex, component, epoch)
        .unwrap()
        .expect("upload cached its source epoch secret");
    storage("bob")
        .remember_encrypted_media_epoch_secret(&chat_hex, component, epoch, &secret)
        .unwrap();

    let named = bob
        .prepare_background_attachment_download_for_message(
            &chat,
            Some(&comment),
            source.clone(),
            1024,
            true,
        )
        .unwrap()
        .expect("the epoch secret permits acquisition");
    let unnamed = bob
        .prepare_encrypted_media_download(&chat, source)
        .await
        .unwrap();
    for download in [named, unnamed] {
        assert_eq!(
            download.run(None).await.unwrap().plaintext,
            plaintext.as_slice()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_group_never_gives_or_takes_history() {
    let Devices {
        _dirs,
        relay,
        phone_app: _phone_app,
        laptop_app: _laptop_app,
        mut phone,
        mut laptop,
        link,
    } = phone_and_laptop().await;
    laptop
        .dev_record_confirmed_device_link(link.clone())
        .unwrap();
    let device_group = phone.dev_create_device_group(link).await.unwrap();
    let mut cursor = 0;
    deliver_and_sync(&mut laptop, &relay, &mut cursor).await;
    let event = MarmotAppEvent::new(
        "bb".repeat(32),
        1,
        MARMOT_APP_EVENT_KIND_CHAT,
        Vec::new(),
        "hi",
    );
    let position = ChatPosition::of(&event, 0);
    let bundle = sealed(&HistoryBundle::new(
        device_group.as_slice(),
        &[],
        position.clone(),
        position.clone(),
    ));

    for client in [&mut phone, &mut laptop] {
        assert_eq!(
            refusal(client.dev_export_chat_history(&device_group)),
            "history_of_device_group"
        );
        assert_eq!(
            refusal(client.dev_import_history_bundle(&device_group, &PHONE_SLOT, &bundle)),
            "history_of_device_group"
        );
    }
    let unknown = GroupId::new(vec![0x77; 16]);
    match laptop.dev_export_chat_history(&unknown) {
        Err(AppError::UnknownGroup(_)) => {}
        other => panic!("expected an unknown group, got {other:?}"),
    }

    // Nor does a chat take the device group's history as a `ReInit`
    // predecessor's, even where its MLS group context names it: the bundle
    // is refused, not retried.
    let chat = create_chat(&mut phone, "team", &[]).await;
    crate::tests::reinit_continuity::record_reinit_origin(&phone, &chat, &device_group, 1);
    let lineage = [ReInitLink {
        predecessor: hex::encode(device_group.as_slice()),
        successor: hex::encode(chat.as_slice()),
        old_epoch: 1,
        ciphersuite: 0x0021,
    }];
    let bundle = sealed(&HistoryBundle::new(
        device_group.as_slice(),
        &lineage,
        position.clone(),
        position,
    ));
    assert_eq!(
        refusal(phone.dev_import_history_bundle(&chat, &PHONE_SLOT, &bundle)),
        "history_bundle_lineage"
    );
}

/// A bundle of a `ReInit` predecessor links into the chat's conversation only
/// along the `ReInit` the chat's MLS group context names, and only when no
/// link this device holds contradicts it. A refused bundle writes nothing:
/// neither its rows nor any of its links.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_predecessor_bundle_that_mls_or_a_held_link_contradicts_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = device_group_app_at(&dir, Arc::new(ScriptedPushRelayClient::default()));
    let mut alice = app.client("alice").await.unwrap();
    let chat = create_chat(&mut alice, "upgraded", &[]).await;
    let chat_hex = hex::encode(chat.as_slice());
    let (old, older, stray) = ("a1".repeat(16), "b2".repeat(16), "c3".repeat(16));
    crate::tests::reinit_continuity::record_reinit_origin(
        &alice,
        &chat,
        &GroupId::new(hex::decode(&old).unwrap()),
        4,
    );
    let link = |predecessor: &str, successor: &str, old_epoch| ReInitLink {
        predecessor: predecessor.into(),
        successor: successor.into(),
        old_epoch,
        ciphersuite: 0x0021,
    };
    let bundle_of = |group: &str, lineage: Vec<ReInitLink>| {
        let event = MarmotAppEvent::new(
            "bb".repeat(32),
            10,
            MARMOT_APP_EVENT_KIND_CHAT,
            Vec::new(),
            format!("in {group}"),
        );
        let position = ChatPosition::of(&event, 1);
        let mut bundle = HistoryBundle::new(
            &hex::decode(group).unwrap(),
            &lineage,
            position.clone(),
            position,
        );
        bundle.events.push(BundledEvent {
            event: event.clone(),
            epoch: 1,
            retention: None,
            grant: None,
            keys: None,
        });
        (sealed(&bundle), event.id)
    };
    let storage = app.account_storage("alice").unwrap().app_storage();
    let wrote_nothing = |group: &str, id: &str, chain: &[&String]| {
        assert!(storage.timeline_message(group, id).unwrap().is_none());
        assert!(storage.account_groups(Some(group)).unwrap().is_empty());
        assert_eq!(
            storage.reinit_lineage_chain_hex(&chat_hex).unwrap(),
            chain
                .iter()
                .map(|group| (*group).clone())
                .collect::<Vec<_>>()
        );
    };

    // MLS says the chat replaced `old` at its epoch 4: neither another group
    // nor another epoch of `old` links in.
    for (group, lineage) in [
        (&older, vec![link(&older, &chat_hex, 4)]),
        (&old, vec![link(&old, &chat_hex, 5)]),
    ] {
        let (bundle, id) = bundle_of(group, lineage);
        assert_eq!(
            refusal(alice.dev_import_history_bundle(&chat, &PHONE_SLOT, &bundle)),
            "history_bundle_lineage"
        );
        wrote_nothing(group, &id, &[&chat_hex]);
    }
    // A bundle of `old` sent without its lineage names another chat.
    let (bundle, id) = bundle_of(&old, Vec::new());
    assert_eq!(
        refusal(alice.dev_import_history_bundle(&chat, &PHONE_SLOT, &bundle)),
        "history_bundle_chat"
    );
    wrote_nothing(&old, &id, &[&chat_hex]);

    // Two `ReInit`s back: `older` links in through `old`.
    let (bundle, older_id) = bundle_of(
        &older,
        vec![link(&older, &old, 2), link(&old, &chat_hex, 4)],
    );
    alice
        .dev_import_history_bundle(&chat, &PHONE_SLOT, &bundle)
        .unwrap()
        .expect("the history is new");
    assert!(has_message(&storage, &older, &older_id));
    assert_eq!(
        storage.reinit_lineage_chain_hex(&chat_hex).unwrap(),
        vec![older.clone(), old.clone(), chat_hex.clone()]
    );

    // `stray` also claims to have become `old`, which `older` did: the link
    // the bundle shares with the held chain changes nothing, and its own
    // conflicting link refuses the whole import, once and for all.
    let (bundle, stray_id) = bundle_of(
        &stray,
        vec![link(&stray, &old, 2), link(&old, &chat_hex, 4)],
    );
    assert_eq!(
        refusal(alice.dev_import_history_bundle(&chat, &PHONE_SLOT, &bundle)),
        "history_bundle_lineage"
    );
    wrote_nothing(&stray, &stray_id, &[&older, &old, &chat_hex]);

    // A group this device is in never takes rows through a link it does
    // not hold itself.
    let other = create_chat(&mut alice, "other", &[]).await;
    let other_hex = hex::encode(other.as_slice());
    let (bundle, other_id) = bundle_of(
        &other_hex,
        vec![link(&other_hex, &old, 3), link(&old, &chat_hex, 4)],
    );
    assert_eq!(
        refusal(alice.dev_import_history_bundle(&chat, &PHONE_SLOT, &bundle)),
        "history_bundle_lineage"
    );
    assert!(!has_message(&storage, &other_hex, &other_id));
    assert_eq!(
        storage.reinit_lineage_chain_hex(&chat_hex).unwrap(),
        vec![older.clone(), old.clone(), chat_hex.clone()]
    );
}

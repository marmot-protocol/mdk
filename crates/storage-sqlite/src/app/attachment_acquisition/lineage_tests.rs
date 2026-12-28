//! Attachment slots of a chat continued through `ReInit` (`marmot-protocol/mdk#3976`
//! PR 2.3b-4): rows stay keyed by the hop each message was sent in, while
//! callers name the chat by its head or any earlier hop.
use super::*;
use crate::{SqliteAccountStorage, StoredAppEvent};
use media_store::PublishTarget;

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

fn set_pending(store: &SqliteAccountStorage, group: &str, pending: bool) {
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE account_groups SET pending_confirmation=?2 WHERE group_id_hex=?1",
            (group, pending),
        )
        .unwrap();
}

fn announced(app: &SqliteAppStorage) -> Vec<String> {
    let mut messages: Vec<_> = app
        .attachment_worker_demands(32)
        .unwrap()
        .into_iter()
        .map(|demand| demand.entry.message_id_hex)
        .collect();
    messages.sort();
    messages
}

fn acknowledge_all(app: &SqliteAppStorage) {
    for demand in app.attachment_worker_demands(32).unwrap() {
        app.acknowledge_attachment_worker_demand(&demand).unwrap();
    }
}

fn enqueue(app: &SqliteAppStorage, message: &str) -> AttachmentAssetRef {
    app.record_app_event(&source(OLD, message)).unwrap();
    let entry = app
        .attachment_control_entry(NEW, message, &format!("source-{message}"), 0, 11)
        .unwrap()
        .unwrap();
    let AttachmentDemand::Requested(reference) = app
        .request_attachment_acquisition(OLD, &entry, Sha256::digest(BODY).into(), 11)
        .unwrap()
    else {
        panic!("an accepted head admits its earlier hops' attachments");
    };
    reference
}

/// Work on an earlier hop waits, undamaged, while the chat's head is a pending
/// invitation, and continues once that invitation is accepted.
#[test]
fn inherited_attachments_wait_for_the_pending_head() {
    let (store, _, _) = stitched_chat();
    let app = store.app_storage();
    let queued = enqueue(&app, "queued");
    let running = enqueue(&app, "running");
    let parked = enqueue(&app, "parked");
    let claim = |reference: &AttachmentAssetRef| {
        app.claim_attachment_acquisition(reference, 12, 100)
            .unwrap()
            .unwrap()
    };
    let job = claim(&running);
    let full = claim(&parked);
    assert!(app.block_attachment_storage(&full, 1, 12).unwrap());
    let selected = app
        .attachment_control_entry(NEW, "queued", "source-queued", 0, 13)
        .unwrap()
        .unwrap();
    let readmit = || {
        let everything = ReadmitAdmission {
            checkpointed_at_least: 0,
            uncheckpointed: true,
        };
        app.readmit_storage_blocked_attachments(200, 0, u64::MAX, true, everything, |_| 0)
            .unwrap()
    };

    assert!(!announced(&app).is_empty());
    set_pending(&store, NEW, true);
    app.record_app_event(&source(OLD, "late")).unwrap();
    assert!(announced(&app).is_empty());
    assert!(
        app.attachment_control_entry(NEW, "queued", "source-queued", 0, 13)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        app.request_attachment_acquisition(OLD, &selected, Sha256::digest(BODY).into(), 13)
            .unwrap(),
        AttachmentDemand::Unavailable
    );
    assert_eq!(
        app.complete_attachment_acquisition(&job, BODY, 13, 10_000)
            .unwrap(),
        AttachmentPublishResult::Superseded
    );
    assert!(
        app.attachment_transfer_candidates(200, 64, true)
            .unwrap()
            .is_empty()
    );
    assert_eq!(readmit(), 0);
    assert_eq!(
        app.attachment_work_schedule(true).unwrap(),
        crate::AttachmentWorkSchedule::default(),
        "held work must not keep the pass awake"
    );

    set_pending(&store, NEW, false);
    assert_eq!(
        announced(&app),
        ["late", "new", "old", "parked", "queued", "running"]
    );
    assert_eq!(readmit(), 1);
    let candidates = app.attachment_transfer_candidates(200, 64, true).unwrap();
    assert_eq!(candidates.len(), 3);
    for reference in [&queued, &running, &parked] {
        assert!(candidates.contains(reference));
        assert!(
            app.claim_attachment_acquisition(reference, 200, 300)
                .unwrap()
                .is_some()
        );
    }
}

/// A new invitation can refuse an earlier hop's download at any point after its
/// selection. The job then waits with its last attempt unspent, and runs again
/// once the invitation is accepted, without another request.
#[test]
fn a_download_interrupted_by_a_pending_head_continues_after_acceptance() {
    for refused_at in ["claim", "stop", "retry", "receipt", "publication", "store"] {
        let (store, _, _) = stitched_chat();
        let app = store.app_storage();
        let reference = enqueue(&app, "running");
        app.enable_attachment_automatic_history(&reference).unwrap();
        store
            .lock()
            .unwrap()
            .execute(
                "UPDATE attachment_acquisition SET acquisition_attempts=3 WHERE token=?1",
                [&reference.token],
            )
            .unwrap();
        if refused_at == "claim" {
            set_pending(&store, NEW, true);
            assert!(
                app.prepare_attachment_acquisition(&reference, 12)
                    .unwrap()
                    .is_none()
            );
        }
        let job = app
            .claim_attachment_acquisition(&reference, 12, 100)
            .unwrap();
        assert_eq!(job.is_none(), refused_at == "claim");
        if let Some(job) = job {
            if refused_at == "publication" || refused_at == "store" {
                assert!(app.mark_attachment_body_completed(&job, 13).unwrap());
            }
            set_pending(&store, NEW, true);
            match refused_at {
                "stop" => assert!(app.fail_attachment_acquisition(&job, None).unwrap()),
                "retry" => assert!(app.fail_attachment_acquisition(&job, Some(50)).unwrap()),
                "store" => assert!(
                    app.attachment_publication(&job, &|| 13)
                        .superseded()
                        .unwrap()
                ),
                "receipt" => assert!(!app.mark_attachment_body_completed(&job, 13).unwrap()),
                _ => assert_eq!(
                    app.complete_attachment_acquisition(&job, BODY, 13, 10_000)
                        .unwrap(),
                    AttachmentPublishResult::Superseded
                ),
            }
            // Each refusal requeued the job itself: this attempt no longer owns it.
            assert!(!app.fail_attachment_acquisition(&job, None).unwrap());
        }
        assert!(
            app.attachment_transfer_candidates(200, 64, true)
                .unwrap()
                .is_empty(),
            "{refused_at}"
        );
        set_pending(&store, NEW, false);
        if refused_at == "retry" {
            let schedule = app.attachment_work_schedule(true).unwrap();
            assert_eq!(schedule.next_at, Some(50), "the retry deadline stays");
        }
        let job = app
            .claim_attachment_acquisition(&reference, 200, 300)
            .unwrap()
            .expect(refused_at);
        assert_eq!(
            app.complete_attachment_acquisition(&job, BODY, 201, 10_000)
                .unwrap(),
            AttachmentPublishResult::Published,
            "{refused_at}"
        );
    }
}

/// A running download can lose its network permission as well. It then waits
/// for both: acceptance alone does not start it, and neither strands it.
#[test]
fn a_paused_download_interrupted_by_a_pending_head_resumes_with_permission() {
    let (store, _, _) = stitched_chat();
    let app = store.app_storage();
    let reference = enqueue(&app, "running");
    let job = app
        .claim_attachment_acquisition(&reference, 12, 100)
        .unwrap()
        .unwrap();
    app.pause_automatic_attachments(13).unwrap();
    set_pending(&store, NEW, true);
    assert!(app.fail_attachment_acquisition(&job, Some(50)).unwrap());
    set_pending(&store, NEW, false);
    assert!(
        app.attachment_transfer_candidates(200, 64, true)
            .unwrap()
            .is_empty()
    );
    assert_eq!(app.resume_permitted_attachments(40, [true; 4]).unwrap(), 1);
    assert!(
        app.attachment_transfer_candidates(49, 64, true)
            .unwrap()
            .is_empty(),
        "the retry deadline stays"
    );
    assert!(
        app.claim_attachment_acquisition(&reference, 50, 100)
            .unwrap()
            .is_some()
    );
}

/// A departure withdraws what a chat announced. A membership restored without
/// a new invitation offers what is not acquired yet again, on every hop.
#[test]
fn a_restored_membership_announces_what_the_departure_withdrew() {
    let (store, _, _) = stitched_chat();
    let app = store.app_storage();
    acknowledge_all(&app);
    app.record_app_event(&source(OLD, "before")).unwrap();
    app.set_group_self_membership(NEW, crate::SelfMembership::Left)
        .unwrap();
    app.record_app_event(&source(NEW, "during")).unwrap();
    assert!(announced(&app).is_empty());

    app.restore_canonical_self_membership(NEW, false).unwrap();
    assert!(announced(&app).is_empty());
    app.set_group_self_membership(NEW, crate::SelfMembership::Left)
        .unwrap();
    app.restore_canonical_self_membership(NEW, true).unwrap();
    assert_eq!(announced(&app), ["before", "during"]);
}

/// A Welcome back that is already confirmed is never saved as pending.
#[test]
fn a_confirmed_welcome_back_announces_what_the_departure_withdrew() {
    let (store, _, _) = stitched_chat();
    let app = store.app_storage();
    acknowledge_all(&app);
    app.set_group_self_membership(NEW, crate::SelfMembership::DeviceRemoved)
        .unwrap();
    app.record_app_event(&source(OLD, "during")).unwrap();
    app.restore_group_self_membership(NEW).unwrap();
    assert!(announced(&app).is_empty());
    store
        .lock()
        .unwrap()
        .execute(
            "UPDATE account_groups SET via_welcome_message_id_hex='77' WHERE group_id_hex=?1",
            [NEW],
        )
        .unwrap();
    assert_eq!(announced(&app), ["during", "new", "old"]);
}

/// The user answers the head's invitation, so accepting it announces what an
/// earlier hop's own unanswered invitation held, whichever comes first.
#[test]
fn an_accepted_head_announces_a_hop_that_was_never_confirmed() {
    for accepted_before_stitch in [false, true] {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        for group in [OLD, NEW] {
            store
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO account_groups(group_id_hex,endpoint,updated_at,pending_confirmation)
                     VALUES(?1,'',0,1)",
                    [group],
                )
                .unwrap();
        }
        app.record_app_event(&source(OLD, "held")).unwrap();
        if accepted_before_stitch {
            set_pending(&store, NEW, false);
            assert!(announced(&app).is_empty());
            store.stitch_reinit_chat_for_test(OLD, NEW);
        } else {
            store.stitch_reinit_chat_for_test(OLD, NEW);
            assert!(announced(&app).is_empty());
            set_pending(&store, NEW, false);
        }
        assert_eq!(announced(&app), ["held"], "{accepted_before_stitch}");
        // A message recovered later on the never confirmed hop follows too.
        app.record_app_event(&source(OLD, "late")).unwrap();
        assert_eq!(announced(&app), ["held", "late"]);
    }
}

const LAST: &str = "efefefefefefefefefefefefefefefef";

/// What a pending group in the middle of a chain held is announced when the
/// chain is joined to a head that was accepted first.
#[test]
fn a_new_accepted_head_announces_what_the_former_head_held() {
    let (store, _, _) = stitched_chat();
    let app = store.app_storage();
    set_pending(&store, NEW, true);
    app.record_app_event(&source(OLD, "held")).unwrap();
    assert!(announced(&app).is_empty());
    store.stitch_reinit_chat_for_test(NEW, LAST);
    assert_eq!(announced(&app), ["held", "new", "old"]);
}

/// Joining an accepted chat to a pending head withdraws what it announced, and
/// declining that head brings nothing back.
#[test]
fn a_new_pending_head_withdraws_announcements() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    retain(&store, OLD, "old");
    retain(&store, NEW, "new");
    set_pending(&store, NEW, true);
    assert_eq!(announced(&app), ["old"]);
    store.stitch_reinit_chat_for_test(OLD, NEW);
    assert!(announced(&app).is_empty());
    app.set_group_self_membership(NEW, crate::SelfMembership::Left)
        .unwrap();
    set_pending(&store, NEW, false);
    assert!(announced(&app).is_empty());
}

/// A `ReInit` of an accepted chat does not announce its whole history again.
#[test]
fn stitching_an_accepted_chat_announces_nothing_again() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    retain(&store, OLD, "old");
    retain(&store, NEW, "new");
    acknowledge_all(&app);
    store.stitch_reinit_chat_for_test(OLD, NEW);
    assert!(announced(&app).is_empty());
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

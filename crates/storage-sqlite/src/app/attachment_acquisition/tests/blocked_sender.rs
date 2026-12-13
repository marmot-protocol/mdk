//! mdk#4230: blocking a sender hides its attachment sources
//! (`attachment_history.visible`), and every acquisition gate requires a
//! visible source. So no network attempt is admitted for its queued or running
//! work from the block on, and an explicit request finds nothing to fetch.
use super::*;

#[test]
fn blocking_the_sender_refuses_queued_running_and_explicit_work() {
    let store = SqliteAccountStorage::in_memory().unwrap();
    let app = store.app_storage();
    seed(&store, "running");
    seed(&store, "queued");
    let reference = |message| {
        automatic_request(&app, message, true)
            .0
            .unwrap()
            .reference
            .unwrap()
    };
    let running = reference("running");
    let queued = reference("queued");
    let job = app
        .claim_attachment_acquisition(&running, 12, 100)
        .unwrap()
        .unwrap();
    assert!(app.begin_attachment_network_attempt(&job, 12).unwrap());

    sql(
        &store,
        "INSERT INTO user_blocks(public_key, is_private, created_at_ms) VALUES ('author', 0, 1)",
    );
    // The running transfer's next attempt (a range restart, a locator
    // fallback) is refused, and its cancellation watcher sees it inactive.
    assert!(!app.begin_attachment_network_attempt(&job, 13).unwrap());
    assert!(!app.attachment_transfer_is_active(&job, 13).unwrap());
    assert!(
        app.prepare_attachment_acquisition(&queued, 30)
            .unwrap()
            .is_none()
    );
    assert!(
        app.claim_attachment_acquisition(&queued, 30, 100)
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        app.request_explicit_attachment(GROUP, &selected("queued"), digest(), 30),
        Ok(AttachmentDemand::Unavailable)
    ));
}

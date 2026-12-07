use super::*;
use crate::*;
use marmot_account::AccountHome;
use storage_sqlite::{ChatPresentationRead, SqliteAccountStorage, StoredAccountState};

struct Fixture {
    _dir: tempfile::TempDir,
    app: MarmotApp,
    runtime: MarmotAppRuntime,
    account_id: String,
    store: SqliteAccountStorage,
}
impl Fixture {
    fn new(count: usize) -> Self {
        Self::with_base_rows(count, true)
    }
    fn with_base_rows(count: usize, prepared: bool) -> Self {
        Self::build(count, prepared, None)
    }
    /// Chat-list time starts at `base_ms` and follows tokio's paused clock.
    fn at(count: usize, base_ms: i64) -> Self {
        Self::build(count, true, Some(base_ms))
    }
    fn build(count: usize, prepared: bool, clock_base_ms: Option<i64>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        if let Some(base_ms) = clock_base_ms {
            app = app.with_virtual_chat_list_clock(base_ms);
        }
        app.ensure_account_state("alice").unwrap();
        let store = app.account_storage("alice").unwrap();
        let groups = (0..count)
            .map(|i| {
                let mut group = AppGroupRecord::new(
                    format!("{i:04x}"),
                    AppGroupNostrRoutingComponent::new(
                        cgka_traits::app_components::NostrRoutingV1 {
                            nostr_group_id: [1; 32],
                            relays: vec!["wss://relay.example".into()],
                        },
                    )
                    .unwrap(),
                    format!("Chat {i}"),
                    String::new(),
                    AppGroupImageInput::default(),
                    AppGroupAdminPolicyComponent::new(vec![]),
                    AppGroupMessageRetentionComponent::disabled(),
                );
                group.member_count = Some(3);
                if i % 3 == 1 {
                    group.profile.name.clear();
                    group.member_count = Some(2);
                    group.presentation_member_ids_hex =
                        Some(vec![account.account_id_hex.clone(), "bb".repeat(32)]);
                } else {
                    group.avatar_url = AppGroupAvatarUrlComponent::new(
                        "https://example.com/avatar.png".into(),
                        None,
                        None,
                    )
                    .unwrap();
                    if i % 3 == 0 {
                        group.image = AppGroupImageComponent::new(AppGroupImageInput {
                            image_hash_hex: "11".repeat(32),
                            image_key_hex: "22".repeat(32),
                            image_nonce_hex: "33".repeat(12),
                            image_upload_key_hex: "44".repeat(32),
                            media_type: Some("image/png".into()),
                        });
                    }
                }
                crate::conversions::stored_group_from_app_group(&group)
            })
            .collect();
        store
            .app_storage()
            .save_account_projection_state(
                &StoredAccountState {
                    label: "alice".into(),
                    groups,
                    ..Default::default()
                },
                100,
                120,
            )
            .unwrap();
        if prepared {
            store
                .app_storage()
                .refresh_chat_list_rows(&account.account_id_hex, &|_, _| false)
                .unwrap();
        }
        let runtime = MarmotAppRuntime::new(app.clone());
        Self {
            _dir: dir,
            app,
            runtime,
            account_id: account.account_id_hex,
            store,
        }
    }
    fn signal(&self) {
        let _ = self
            .app
            .inner
            .presentation_signals
            .updates
            .send(PresentationInvalidation {
                account_label: "alice".into(),
                version: self
                    .store
                    .app_storage()
                    .chat_presentation_version()
                    .unwrap(),
            });
    }
    fn mutate(&self, id: &str, change: impl FnMut(&mut storage_sqlite::StoredAccountGroup)) {
        self.mutate_all(&[id], change);
    }
    /// One background change to several groups, saved and signalled once.
    fn mutate_all(
        &self,
        ids: &[&str],
        mut change: impl FnMut(&mut storage_sqlite::StoredAccountGroup),
    ) {
        let mut state = self
            .store
            .app_storage()
            .load_account_projection_state("alice", 100)
            .unwrap();
        for id in ids {
            change(
                state
                    .groups
                    .iter_mut()
                    .find(|g| g.group_id_hex == *id)
                    .unwrap(),
            );
        }
        self.store
            .app_storage()
            .save_account_projection_state(&state, 100, 120)
            .unwrap();
        self.signal();
    }
    /// Background content change: a visible row's badge changes in place.
    fn mark_unread(&self, id: &str) {
        self.store
            .app_storage()
            .set_chat_manually_unread(&self.account_id, id, true, &|_, _| false)
            .unwrap();
        self.signal();
    }
}
async fn next(sub: &mut RuntimeChatListWindowSubscription) -> ChatListWindowSnapshot {
    tokio::time::timeout(Duration::from_secs(10), sub.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}
async fn next_with_unread(
    sub: &mut RuntimeChatListWindowSubscription,
    id: &str,
) -> ChatListWindowSnapshot {
    loop {
        let window = next(sub).await;
        if window
            .rows
            .iter()
            .any(|r| r.row.group_id_hex == id && r.row.has_unread)
        {
            return window;
        }
    }
}
/// The subscription keeps only the latest window, so a refresh that lands
/// between two signals may be observed on its own; wait for the window that
/// reflects the change instead of taking the next one.
async fn next_where(
    sub: &mut RuntimeChatListWindowSubscription,
    reflects: impl Fn(&ChatListWindowSnapshot) -> bool,
) -> ChatListWindowSnapshot {
    loop {
        let window = next(sub).await;
        if reflects(&window) {
            return window;
        }
    }
}
fn ids(window: &ChatListWindowSnapshot) -> Vec<&str> {
    window
        .rows
        .iter()
        .map(|r| r.row.group_id_hex.as_str())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_window_prepares_only_selected_rows_and_never_opens_legacy_list() {
    let f = Fixture::new(240);
    let before = f.runtime.events.receiver_count();
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(20))
        .await
        .unwrap();
    assert_eq!(sub.snapshot.rows.len(), 20);
    assert!(
        matches!(
            sub.snapshot.rows[0].presentation.avatar,
            SelectedAvatar::EncryptedGroupImage { .. }
        ),
        "encrypted avatar wins over the simultaneous URL"
    );
    assert!(
        sub.snapshot.rows[1].presentation.peer_id.is_some(),
        "unnamed direct chats use selected peer presentation"
    );
    assert!(matches!(
        sub.snapshot.rows[2].presentation.avatar,
        SelectedAvatar::RemoteImage { .. }
    ));
    assert!(!sub.snapshot.has_more_before);
    assert!(sub.snapshot.has_more_after);
    assert_eq!(f.runtime.events.receiver_count(), before + 1);
    assert!(
        f.app
            .inner
            .chat_list_projection_warmed
            .lock()
            .unwrap()
            .is_empty(),
        "bounded path must not warm a legacy full list"
    );
    assert!(matches!(
        f.store.app_storage().chat_presentation("0013").unwrap(),
        ChatPresentationRead::Ready(_)
    ));
    assert!(matches!(
        f.store.app_storage().chat_presentation("0014").unwrap(),
        ChatPresentationRead::Pending
    ));
    // Commit after initial snapshot, before receiver begins: no handoff gap.
    f.store
        .app_storage()
        .set_chat_manually_unread(&f.account_id, "0000", true, &|_, _| false)
        .unwrap();
    f.signal();
    let update = next(&mut sub).await;
    assert!(update.rows[0].row.has_unread);
    assert!(update.sequence > 0);
    assert_eq!(
        update.subscription_generation,
        sub.snapshot.subscription_generation
    );
    let handle = sub.window_handle();
    drop(sub);
    tokio::time::timeout(Duration::from_secs(5), async {
        while f.runtime.events.receiver_count() != before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        handle.return_to_top(update.sequence).await,
        Err(ChatListWindowError::Closed)
    ));
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paging_while_recv_waits_slides_capped_window_and_rejects_old_commands() {
    let f = Fixture::new(450);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(100))
        .await
        .unwrap();
    let handle = sub.window_handle();
    let (paged, received) = tokio::join!(
        handle.page(0, ChatListPageDirection::Forward, 100),
        next(&mut sub)
    );
    let paged = paged.unwrap();
    assert_eq!(paged, received);
    assert_eq!(paged.rows.len(), 200);
    assert_eq!(paged.anchor, ChatListAnchorOutcome::Top);
    assert!(matches!(
        handle.return_to_top(0).await,
        Err(ChatListWindowError::StaleWindow)
    ));
    assert!(matches!(
        handle
            .page(paged.sequence, ChatListPageDirection::Forward, 101)
            .await,
        Err(ChatListWindowError::InvalidLimit)
    ));
    let anchor = paged.rows[150].row.group_id_hex.clone();
    let anchored = handle
        .set_visible_anchor(paged.sequence, &anchor)
        .await
        .unwrap();
    let paged = handle
        .page(anchored.sequence, ChatListPageDirection::Forward, 100)
        .await
        .unwrap();
    assert_eq!(paged.rows.len(), 200);
    assert_eq!(paged.rows[50].row.group_id_hex, anchor);
    assert_eq!(ids(&paged).first().copied(), Some("0064"));
    assert!(paged.has_more_before && paged.has_more_after);
    let backwards = handle
        .page(paged.sequence, ChatListPageDirection::Backward, 100)
        .await
        .unwrap();
    assert_eq!(backwards.rows[150].row.group_id_hex, anchor);
    assert_eq!(ids(&backwards).first().copied(), Some("0000"));
    // Anchor cannot be evicted even when a request would overflow both sides.
    let protected = handle
        .set_visible_anchor(backwards.sequence, "00c7")
        .await
        .unwrap();
    let backwards = handle
        .page(protected.sequence, ChatListPageDirection::Backward, 100)
        .await
        .unwrap();
    assert!(ids(&backwards).contains(&"00c7"));
    let top = handle.return_to_top(backwards.sequence).await.unwrap();
    assert_eq!(top.anchor, ChatListAnchorOutcome::Top);
    assert_eq!(top.rows.len(), 200);
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_quoting_a_sequence_replaced_only_by_new_content_apply_to_the_current_viewport() {
    let f = Fixture::new(20);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    let handle = sub.window_handle();
    f.mark_unread("0000");
    next_with_unread(&mut sub, "0000").await;
    let paged = handle
        .page(0, ChatListPageDirection::Forward, 5)
        .await
        .unwrap();
    assert_eq!(ids(&paged).len(), 10);
    assert!(paged.rows[0].row.has_unread);
    f.mark_unread("0001");
    next_with_unread(&mut sub, "0001").await;
    let anchored = handle
        .set_visible_anchor(paged.sequence, "0007")
        .await
        .unwrap();
    assert!(
        matches!(&anchored.anchor, ChatListAnchorOutcome::Retained { group_id_hex, index: 7 } if group_id_hex == "0007")
    );
    f.mark_unread("0002");
    next_with_unread(&mut sub, "0002").await;
    let top = handle.return_to_top(anchored.sequence).await.unwrap();
    assert_eq!(top.anchor, ChatListAnchorOutcome::Top);
    assert!(top.rows[2].row.has_unread);
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_that_leaves_the_viewport_in_place_does_not_supersede_sequences() {
    let f = Fixture::new(20);
    let sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    let handle = sub.window_handle();
    let top = handle.return_to_top(0).await.unwrap();
    assert!(top.sequence > 0);
    let anchored = handle.set_visible_anchor(0, "0003").await.unwrap();
    let again = handle
        .set_visible_anchor(anchored.sequence, "0003")
        .await
        .unwrap();
    assert!(again.sequence > anchored.sequence);
    let paged = handle
        .page(anchored.sequence, ChatListPageDirection::Forward, 5)
        .await
        .unwrap();
    assert_eq!(ids(&paged).len(), 10);
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anchor_dropped_by_a_background_replacement_is_stale_for_an_older_sequence() {
    let f = Fixture::new(20);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    let handle = sub.window_handle();
    f.mutate("0004", |g| g.archived = true);
    let replacement = next(&mut sub).await;
    assert_eq!(ids(&replacement), ["0000", "0001", "0002", "0003", "0005"]);
    assert!(matches!(
        handle.set_visible_anchor(0, "0004").await,
        Err(ChatListWindowError::StaleWindow)
    ));
    assert!(matches!(
        handle
            .set_visible_anchor(replacement.sequence, "0004")
            .await,
        Err(ChatListWindowError::AnchorOutsideWindow)
    ));
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_quoting_an_unpublished_sequence_are_stale() {
    let f = Fixture::new(5);
    let sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(3))
        .await
        .unwrap();
    assert!(matches!(
        sub.window_handle().return_to_top(1).await,
        Err(ChatListWindowError::StaleWindow)
    ));
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn archive_and_anchor_loss_recover_neighbors_then_reset_without_stale_splicing() {
    let f = Fixture::new(20);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    let h = sub.window_handle();
    let anchored = h.set_visible_anchor(0, "0002").await.unwrap();
    let _ = next(&mut sub).await;
    f.mutate("0002", |g| g.archived = true);
    let recovered = next_where(&mut sub, |w| !ids(w).contains(&"0002")).await;
    assert!(recovered.sequence > anchored.sequence);
    assert!(
        matches!(&recovered.anchor,ChatListAnchorOutcome::Recovered{group_id_hex,index:2} if group_id_hex == "0003"),
        "{:?} {:?}",
        recovered.anchor,
        ids(&recovered)
    );
    assert_eq!(ids(&recovered), ["0000", "0001", "0003", "0004", "0005"]);
    // Remove anchor and every following prior neighbor: prefer the previous neighbor.
    f.mutate_all(&["0003", "0004", "0005"], |g| g.archived = true);
    let recovered = next_where(&mut sub, |w| !ids(w).contains(&"0003")).await;
    assert!(
        matches!(&recovered.anchor,ChatListAnchorOutcome::Recovered{group_id_hex,..} if group_id_hex == "0001"),
        "{:?} {:?}",
        recovered.anchor,
        ids(&recovered)
    );
    let first = ids(&recovered)[0].to_owned();
    f.mutate_all(&ids(&recovered), |g| g.archived = true);
    let reset = next_where(&mut sub, |w| !ids(w).contains(&first.as_str())).await;
    assert_eq!(reset.anchor, ChatListAnchorOutcome::Reset);
    assert!(!reset.has_more_before);
    f.runtime.shutdown_and_close().await.unwrap();
}

// Overflows the invalidation broadcast without yielding so the window must
// recover from lag; only one thread guarantees it cannot drain meanwhile.
#[tokio::test(flavor = "current_thread")]
async fn lag_and_cancelled_receiver_recover_without_new_events() {
    let f = Fixture::new(20);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(10))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), sub.recv())
            .await
            .is_err()
    );
    f.store
        .app_storage()
        .set_chat_manually_unread(&f.account_id, "0000", true, &|_, _| false)
        .unwrap();
    // Overflow with unrelated account events. The lost invalidation must still refresh.
    for _ in 0..1000 {
        let _ = f
            .app
            .inner
            .presentation_signals
            .updates
            .send(PresentationInvalidation {
                account_label: "other".into(),
                version: f.store.app_storage().chat_presentation_version().unwrap(),
            });
    }
    let unread = next(&mut sub).await;
    assert!(unread.rows[0].row.has_unread);
    f.runtime.shutdown_and_close().await.unwrap();
    assert!(sub.recv().await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn four_views_suppress_invite_and_left_badges_without_erasing_read_intent() {
    let f = Fixture::new(4);
    for id in ["0000", "0001", "0002", "0003"] {
        f.store
            .app_storage()
            .set_chat_manually_unread(&f.account_id, id, true, &|_, _| false)
            .unwrap();
    }
    f.mutate("0001", |g| g.pending_confirmation = true);
    f.mutate("0002", |g| g.archived = true);
    f.store
        .app_storage()
        .set_group_self_membership("0003", storage_sqlite::SelfMembership::Removed)
        .unwrap();
    for (view, expected) in [
        (ChatListView::Chats, vec!["0000", "0001"]),
        (ChatListView::Unread, vec!["0000"]),
        (ChatListView::Archived, vec!["0002"]),
        (ChatListView::Left, vec!["0003"]),
    ] {
        let sub = f
            .runtime
            .open_chat_list_window("alice", view, Some(10))
            .await
            .unwrap();
        assert_eq!(sub.snapshot.view, view);
        assert_eq!(ids(&sub.snapshot), expected);
        for row in &sub.snapshot.rows {
            assert_eq!(
                row.row.has_unread,
                !row.row.pending_confirmation && view != ChatListView::Left
            );
        }
    }
    assert!(
        f.store
            .app_storage()
            .chat_list_row("0001")
            .unwrap()
            .unwrap()
            .manually_marked_unread
    );
    assert!(
        f.store
            .app_storage()
            .chat_list_row("0003")
            .unwrap()
            .unwrap()
            .manually_marked_unread
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_local_preparation_retries_without_another_invalidation() {
    let f = Fixture::new(20);
    let peer = "cc".repeat(32);
    let mut profile = storage_sqlite::PublicDirectoryUserRecord {
        account_id_hex: peer.clone(),
        npub: "fixture".into(),
        profile_json: Some("broken json".into()),
        relay_lists_json: "{}".into(),
        key_package_json: None,
        event_id_hex: None,
        event_kind: None,
        event_created_at: None,
        follows: vec![],
        follows_created_at: 0,
    };
    f.app
        .shared_storage()
        .unwrap()
        .put_public_directory_user(&profile)
        .unwrap();
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(10))
        .await
        .unwrap();
    f.mutate("0000", |g| {
        g.profile_name.clear();
        g.member_count = Some(2);
        g.presentation_member_ids_hex = Some(vec![f.account_id.clone(), peer.clone()]);
    });
    let error = tokio::time::timeout(Duration::from_secs(5), sub.recv())
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(error, ChatListWindowError::App(_)));
    // Shared persistence does not send a runtime/presentation notification. Recovery
    // must be driven by the retained failed-read obligation, not a new event.
    profile.profile_json = Some(r#"{"display_name":"Recovered peer"}"#.into());
    f.app
        .shared_storage()
        .unwrap()
        .put_public_directory_user(&profile)
        .unwrap();
    let recovered = next(&mut sub).await;
    assert!(
        matches!(&recovered.rows[0].presentation.title,PresentationText::Literal(t) if t=="Recovered peer")
    );
    assert!(recovered.sequence > sub.snapshot.sequence);
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_command_outlives_caller_and_reopen_uses_new_generation() {
    let f = Fixture::new(20);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    let generation = sub.snapshot.subscription_generation.clone();
    let (reply, reply_rx) = oneshot::channel();
    sub.window_handle()
        .commands
        .send(Command {
            action: Action::Page(ChatListPageDirection::Forward, 5),
            sequence: 0,
            reply,
        })
        .await
        .unwrap();
    drop(reply_rx);
    let completed = next(&mut sub).await;
    assert_eq!(completed.rows.len(), 10);
    assert_eq!(completed.sequence, 1);
    drop(sub);
    f.runtime.shutdown_and_close().await.unwrap();
    // A new runtime/database incarnation invalidates old handles, but durable rows survive.
    let runtime = MarmotAppRuntime::new(
        MarmotApp::with_relay(f._dir.path(), "wss://relay.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default())),
    );
    let reopened = runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(10))
        .await
        .unwrap();
    assert_ne!(reopened.snapshot.subscription_generation, generation);
    assert_eq!(reopened.snapshot.sequence, 0);
    assert_eq!(reopened.snapshot.rows, completed.rows);
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_projection_and_lifecycle_routes_update_each_view_directly() {
    let f = Fixture::new(20);
    let mut chats = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(10))
        .await
        .unwrap();
    let mut unread = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Unread, Some(10))
        .await
        .unwrap();
    let mut left = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Left, Some(10))
        .await
        .unwrap();
    f.runtime
        .set_chat_manually_unread("alice", "0000", true)
        .unwrap();
    assert!(next(&mut chats).await.rows[0].row.has_unread);
    assert_eq!(ids(&next(&mut unread).await), ["0000"]);
    // The durable operation overlay alone moves a row immediately; no full-list
    // subscription refresh or changed selected-presentation revision is needed.
    f.store
        .app_storage()
        .set_group_self_membership("0000", storage_sqlite::SelfMembership::Left)
        .unwrap();
    let _ = f.runtime.events.send(MarmotAppEvent::GroupStateUpdated {
        account_id_hex: f.account_id.clone(),
        account_label: "alice".into(),
        group_id: cgka_traits::GroupId::new(hex::decode("0000").unwrap()),
    });
    assert_eq!(ids(&next(&mut left).await), ["0000"]);
    assert!(next(&mut unread).await.rows.is_empty());
    assert!(!ids(&next(&mut chats).await).contains(&"0000"));
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_deactivation_closes_idle_window_even_with_surviving_command_handle() {
    let f = Fixture::new(20);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    let handle = sub.window_handle();
    f.runtime
        .accounts
        .deactivate_account("alice")
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), sub.recv())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        handle.return_to_top(0).await,
        Err(ChatListWindowError::Closed)
    ));
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initial_subscription_is_attached_before_a_concurrent_storage_commit() {
    type PauseGate = (oneshot::Sender<()>, std::sync::mpsc::Receiver<()>);
    static GATE: std::sync::Mutex<Option<PauseGate>> = std::sync::Mutex::new(None);
    struct ClearTrace<'a>(&'a SqliteAccountStorage);
    impl Drop for ClearTrace<'_> {
        fn drop(&mut self) {
            let _ = GATE.lock().unwrap().take();
            let _ = self
                .0
                .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None);
        }
    }
    fn pause_after_window_read(event: rusqlite::trace::TraceEvent<'_>) {
        let rusqlite::trace::TraceEvent::Profile(statement, _) = event else {
            return;
        };
        let sql = statement.sql();
        if !sql.trim_start().starts_with("SELECT") || !sql.contains("chat_list_rows") {
            return;
        }
        let Some((entered_tx, release_rx)) = GATE.lock().unwrap().take() else {
            return;
        };
        let _ = entered_tx.send(());
        let _ = release_rx.recv();
    }

    let f = Fixture::new(20);
    // Declare `clear_trace` before `release_tx` so panics drop `release_tx` first and unblock RO.
    let clear_trace = ClearTrace(&f.store);
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    *GATE.lock().unwrap() = Some((entered_tx, release_rx));
    f.store
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(pause_after_window_read),
        )
        .unwrap();

    let before = f.runtime.events.receiver_count();
    let runtime = f.runtime.clone();
    let opening = tokio::spawn(async move {
        runtime
            .open_chat_list_window("alice", ChatListView::Unread, Some(10))
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        f.runtime.events.receiver_count(),
        before + 1,
        "subscription receivers must attach before the initial read"
    );
    assert!(
        !opening.is_finished(),
        "initial read must still be paused inside storage"
    );
    // Commit and broadcast concurrently while the WAL RO snapshot read is paused.
    let runtime_for_write = f.runtime.clone();
    let write = tokio::task::spawn_blocking(move || {
        runtime_for_write
            .set_chat_manually_unread("alice", "0000", true)
            .unwrap();
    });
    match tokio::time::timeout(Duration::from_secs(5), write).await {
        Ok(join_res) => join_res.unwrap(),
        Err(_) => {
            let _ = release_tx.send(());
            panic!("concurrent write blocked behind paused initial UI read");
        }
    }
    release_tx.send(()).unwrap();
    let mut sub = opening.await.unwrap().unwrap();
    drop(clear_trace);
    assert!(
        ids(&sub.snapshot).is_empty(),
        "paused RO read must observe the pre-commit snapshot"
    );
    assert_eq!(ids(&next(&mut sub).await), ["0000"]);
    f.store
        .app_storage()
        .set_chat_manually_unread(&f.account_id, "0001", true, &|_, _| false)
        .unwrap();
    f.signal();
    assert_eq!(ids(&next(&mut sub).await), ["0000", "0001"]);
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authoritative_worker_acceptance_preserves_archive_and_rejoin_restores_owner_state() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("Invite", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let id = hex::encode(group.as_slice());
    // Install the invitation's persisted confirmation state, as inbound projection does.
    client.state.groups[0].pending_confirmation = true;
    app.save_state(&client.state).unwrap();
    client.set_group_archived(&group, true).unwrap();
    let accepted = client.accept_group_invite(&group).unwrap();
    assert!(accepted.archived);
    assert!(!accepted.pending_confirmation);
    let storage = app.account_storage("alice").unwrap().app_storage();
    storage
        .set_group_self_membership(&id, storage_sqlite::SelfMembership::Removed)
        .unwrap();
    let mut summary = SyncSummary::default();
    client
        .observe_event_projection_effects(
            &cgka_traits::engine::GroupEvent::GroupJoined {
                group_id: group.clone(),
                via_welcome: cgka_traits::MessageId::new(vec![2; 32]),
                welcomer: None,
                explicitly_confirmed: false,
                forwarded: Default::default(),
            },
            &mut summary,
        )
        .unwrap();
    assert!(!client.state.groups[0].archived);
    app.save_state(&client.state).unwrap();
    assert!(!app.group("alice", &id).unwrap().unwrap().archived);
    assert_eq!(
        storage.group_self_membership(&id).unwrap(),
        Some(storage_sqlite::SelfMembership::Member)
    );
    // An ordinary self-arrival replay must not undo an explicit subsequent archive.
    client.set_group_archived(&group, true).unwrap();
    client
        .observe_event_projection_effects(
            &cgka_traits::engine::GroupEvent::GroupJoined {
                group_id: group,
                via_welcome: cgka_traits::MessageId::new(vec![2; 32]),
                welcomer: None,
                explicitly_confirmed: false,
                forwarded: Default::default(),
            },
            &mut summary,
        )
        .unwrap();
    assert!(client.state.groups[0].archived);
    MarmotAppRuntime::new(app)
        .shutdown_and_close()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_storage_directly_terminates_an_idle_window() {
    let f = Fixture::new(20);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(10))
        .await
        .unwrap();
    f.app.close_storage().unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), sub.recv())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preview_sender_profile_commits_refresh_at_unchanged_selected_revision() {
    let f = Fixture::new(20);
    let sender = nostr::prelude::Keys::generate().public_key().to_hex();
    // Newer than the fixture's empty chats, so the row stays in the window.
    let now = crate::notifications::unix_now_seconds();
    f.store
        .app_storage()
        .record_app_event(&storage_sqlite::StoredAppEvent {
            group_id_hex: "0000".into(),
            message_id_hex: "11".repeat(32),
            source_message_id_hex: None,
            source_epoch: None,
            direction: "received".into(),
            sender: sender.clone(),
            plaintext: "Preview".into(),
            kind: 9,
            tags: vec![],
            recorded_at: now,
            received_at: now,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
    f.store
        .app_storage()
        .refresh_chat_list_row(&f.account_id, "0000", &|_, _| false)
        .unwrap();
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(10))
        .await
        .unwrap();
    let version = f.store.app_storage().chat_presentation_version().unwrap();
    f.app
        .directory()
        .save_directory_entry_for_test(&UserDirectoryRecord {
            account_id_hex: sender.clone(),
            npub: "fixture".into(),
            local_account: None,
            profile: Some(UserProfileMetadata {
                display_name: Some("New sender name".into()),
                created_at: 200,
                ..Default::default()
            }),
            follows: vec![],
            follow_source_relays: vec![],
            follows_created_at: 0,
            relay_lists: AccountRelayListStatus::empty(),
            key_package: None,
        })
        .unwrap();
    let updated = next(&mut sub).await;
    assert_eq!(
        f.store.app_storage().chat_presentation_version().unwrap(),
        version,
        "group selection did not change"
    );
    assert_eq!(
        updated.rows[0]
            .row
            .last_message
            .as_ref()
            .unwrap()
            .sender_display_name
            .as_deref(),
        Some("New sender name")
    );
    // Pin the invalidation boundary independently of the producer's current
    // lowercase normalization, using a committed profile with no other wakeup.
    let shared = f.app.shared_storage().unwrap();
    let mut record = shared.public_directory_user(&sender).unwrap().unwrap();
    record.profile_json = Some(
        serde_json::to_string(&UserProfileMetadata {
            display_name: Some("Case-insensitive update".into()),
            created_at: 201,
            ..Default::default()
        })
        .unwrap(),
    );
    shared.put_public_directory_user(&record).unwrap();
    let _ = f
        .app
        .inner
        .presentation_signals
        .profile_updates
        .send(sender.to_uppercase());
    let updated = next(&mut sub).await;
    assert_eq!(
        updated.rows[0]
            .row
            .last_message
            .as_ref()
            .unwrap()
            .sender_display_name
            .as_deref(),
        Some("Case-insensitive update")
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outside_view_navigation_changes_do_not_invalidate_visible_window_sequences() {
    let f = Fixture::new(20);
    f.mutate("0013", |g| g.archived = true);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    f.store
        .app_storage()
        .set_group_self_membership("0013", storage_sqlite::SelfMembership::Left)
        .unwrap();
    f.signal();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), sub.recv())
            .await
            .is_err(),
        "boundary revision alone must not redraw an unchanged window"
    );
    let current = sub.window_handle().return_to_top(0).await.unwrap();
    assert_eq!(current.sequence, 1);
    assert_eq!(current.rows, sub.snapshot.rows);
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initial_open_repairs_multiple_base_batches_without_a_worker_or_full_list_warm() {
    let f = Fixture::with_base_rows(120, false);
    assert!(
        !f.store
            .app_storage()
            .pending_chat_presentation_rows()
            .unwrap()
            .is_empty()
    );
    let sub = tokio::time::timeout(
        Duration::from_secs(10),
        f.runtime
            .open_chat_list_window("alice", ChatListView::Chats, Some(20)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(sub.snapshot.rows.len(), 20);
    assert_eq!(ids(&sub.snapshot).first().copied(), Some("0000"));
    assert!(sub.snapshot.has_more_after);
    assert!(
        f.store
            .app_storage()
            .pending_chat_presentation_rows()
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        f.store.app_storage().chat_presentation("0014").unwrap(),
        ChatPresentationRead::Pending
    ));
    assert!(
        f.app
            .inner
            .chat_list_projection_warmed
            .lock()
            .unwrap()
            .is_empty()
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_window_query_is_distinct_from_readiness() {
    let f = Fixture::new(20);
    let reader = Reader {
        app: f.app.clone(),
        label: "alice".into(),
        account_id: f.account_id.clone(),
        store_epoch: vec![],
        query: ChatListView::Chats.into(),
        drafts_anywhere: false,
        profiles_anywhere: false,
    };
    let result = reader
        .read(
            &Position {
                limit: 5,
                before: 5,
                anchor: None,
            },
            &[],
        )
        .await;
    assert!(matches!(result, Err(ChatListWindowError::Query(error))
        if matches!(error.as_ref(), storage_sqlite::ChatListPageError::InvalidWindowQuery)));
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_reset_signal_closes_window_even_when_the_durable_epoch_is_unchanged() {
    let f = Fixture::new(20);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    let epoch = f
        .store
        .app_storage()
        .chat_presentation_version()
        .unwrap()
        .store_epoch;
    // Eviction of the same account database must end this handle, even when
    // its signal is subsequently overwritten by unrelated account teardowns.
    f.app.drop_account_caches("alice");
    for i in 0..100 {
        let _ = f
            .app
            .inner
            .presentation_signals
            .account_resets
            .send(format!("other-{i}"));
    }
    assert_eq!(
        f.app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .chat_presentation_version()
            .unwrap()
            .store_epoch,
        epoch
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(5), sub.recv())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_source_changes_refresh_selected_display_without_legacy_rebuild() {
    let f = Fixture::new(20);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    f.mutate("0000", |g| g.profile_name = "Renamed group".into());
    crate::chat_presentation::maintenance::prepare_window(
        &f.store.app_storage(),
        &f.app.shared_storage().unwrap(),
        &f.account_id,
        &["0000".into()],
    )
    .unwrap();
    f.signal();
    // The mutation's own signal may publish a window before the display is
    // prepared.
    next_where(&mut sub, |w| {
        matches!(&w.rows[0].presentation.title, PresentationText::Literal(name) if name == "Renamed group")
    })
    .await;
    assert!(
        f.app
            .inner
            .chat_list_projection_warmed
            .lock()
            .unwrap()
            .is_empty()
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declined_invitation_rejoins_through_real_client_flow_and_restores_chats() {
    use crate::tests::{ScriptedPushRelayClient, remember_test_member_inbox};
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    remember_test_member_inbox(&app, &bob.account_id_hex, "wss://relay.example");
    let plane = MarmotRelayPlane::new(None, relay.clone());
    // This scripted participant has no socket forwarder to report EOSE.
    // Let ordinary native ingress release its initial stored-event batches.
    let mut alice = app
        .client_with_relay_plane("alice", &plane, None)
        .await
        .unwrap();
    let mut bob_client = app
        .client_with_relay_plane("bob", &plane, None)
        .await
        .unwrap();
    bob_client.sync().await.unwrap();
    let group = alice
        .create_group("Invite", &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert!(
        bob_client
            .sync()
            .await
            .unwrap()
            .joined_groups
            .contains(&group)
    );
    let id = hex::encode(group.as_slice());
    let first = app.group("bob", &id).unwrap().unwrap();
    assert!(first.pending_confirmation);
    bob_client.decline_group_invite(&group).await.unwrap();
    let departed = app.group("bob", &id).unwrap().unwrap();
    assert!(departed.archived);
    assert_eq!(departed.self_membership, SelfMembership::Left);
    let runtime = MarmotAppRuntime::new(app.clone());
    let mut chats = runtime
        .open_chat_list_window("bob", ChatListView::Chats, Some(5))
        .await
        .unwrap();
    let mut left = runtime
        .open_chat_list_window("bob", ChatListView::Left, Some(5))
        .await
        .unwrap();
    assert!(chats.snapshot.rows.is_empty());
    assert_eq!(ids(&left.snapshot), [id.as_str()]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !bob_client.runtime.group_record(&group).unwrap().removed {
        alice.sync().await.unwrap();
        alice.retry_group_convergence(&group).await.unwrap();
        bob_client.sync().await.unwrap();
        bob_client
            .advance_convergence_after_runtime_sync(&group)
            .await
            .unwrap();
        assert!(tokio::time::Instant::now() < deadline, "leave must settle");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bob_client.rotate_key_package().await.unwrap();
    alice
        .invite_members(&group, &[&bob.account_id_hex])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    assert!(
        bob_client
            .sync()
            .await
            .unwrap()
            .joined_groups
            .contains(&group)
    );
    let rejoined = app.group("bob", &id).unwrap().unwrap();
    assert!(rejoined.pending_confirmation);
    assert!(!rejoined.archived);
    assert_eq!(rejoined.self_membership, SelfMembership::Member);
    assert_ne!(
        rejoined.via_welcome_message_id_hex,
        first.via_welcome_message_id_hex
    );
    // Direct AppClient use has no runtime event relay; notify the already-open
    // windows after the real engine and worker projection path has committed.
    let _ = app
        .inner
        .presentation_signals
        .updates
        .send(PresentationInvalidation {
            account_label: "bob".into(),
            version: app
                .account_storage("bob")
                .unwrap()
                .app_storage()
                .chat_presentation_version()
                .unwrap(),
        });
    assert_eq!(ids(&next(&mut chats).await), [id.as_str()]);
    assert!(next(&mut left).await.rows.is_empty());
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn system_preview_resolves_subject_fallback_and_refreshes_profile_without_new_activity() {
    let f = Fixture::new(1);
    let actor = "bb".repeat(32);
    let subject = "cc".repeat(32);
    f.store.app_storage().record_app_event(&storage_sqlite::StoredAppEvent {
        group_id_hex: "0000".into(), message_id_hex: "system-preview".into(),
        source_message_id_hex: None, source_epoch: Some(2), direction: "system".into(),
        sender: actor.clone(), kind: 1210,
        plaintext: serde_json::json!({"v":1,"system_type":"member_added","text":"Member added", "data":{"actor":actor,"subject":subject}}).to_string(),
        tags: vec![vec!["system".into(), "member_added".into()]],
        recorded_at: 100, received_at: 100, origin_commit_id: Some("commit".into()), moderation_grant: false,
    }).unwrap();
    f.store
        .app_storage()
        .refresh_chat_list_row(&f.account_id, "0000", &|_, _| false)
        .unwrap();
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(10))
        .await
        .unwrap();
    let preview = sub.snapshot.rows[0].row.last_message.as_ref().unwrap();
    let system = preview.group_system.as_ref().unwrap();
    assert_eq!(
        system.provenance,
        GroupSystemEventProvenance::AuthenticatedGroupState
    );
    assert_eq!(
        system.subject_account_id_hex.as_deref(),
        Some(subject.as_str())
    );
    assert_eq!(
        system.subject_display_name.as_deref(),
        Some(crate::profile_pseudonyms::default_profile_pseudonym(&subject).as_str())
    );
    let activity = sub.snapshot.rows[0].row.activity_sort_at;
    f.app
        .directory()
        .save_directory_entry_for_test(&UserDirectoryRecord {
            account_id_hex: subject.clone(),
            npub: "fixture".into(),
            local_account: None,
            profile: Some(UserProfileMetadata {
                display_name: Some("  New member  ".into()),
                created_at: 200,
                ..Default::default()
            }),
            follows: vec![],
            follow_source_relays: vec![],
            follows_created_at: 0,
            relay_lists: AccountRelayListStatus::empty(),
            key_package: None,
        })
        .unwrap();
    let updated = next(&mut sub).await;
    let preview = updated.rows[0].row.last_message.as_ref().unwrap();
    let system = preview.group_system.as_ref().unwrap();
    assert_eq!(system.subject_display_name.as_deref(), Some("New member"));
    assert_eq!(system.actor_account_id_hex.as_deref(), Some(actor.as_str()));
    assert_eq!(preview.message_id_hex, "system-preview");
    assert_eq!(updated.rows[0].row.activity_sort_at, activity);
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn avatar_batches_are_local_bounded_and_update_attached_windows_after_lag() {
    let f = Fixture::new(3);
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(3))
        .await
        .unwrap();
    let asset = sub
        .snapshot
        .rows
        .iter()
        .find_map(|r| r.avatar_asset.clone())
        .unwrap();
    let requested = f
        .runtime
        .request_avatar_assets("alice", vec![asset.target.clone()])
        .await
        .unwrap();
    let reference = requested[0].reference.clone().unwrap();
    let mut signals = f.app.inner.presentation_signals.avatars.subscribe();
    for _ in 0..3 {
        f.runtime
            .request_avatar_assets("alice", vec![asset.target.clone()])
            .await
            .unwrap();
        let missing = f
            .runtime
            .read_avatar_assets("alice", vec![reference.clone()], 16)
            .await
            .unwrap();
        assert_eq!(
            missing[0].result.status.availability,
            AvatarAvailability::Missing
        );
        assert!(!missing[0].result.repaired);
    }
    f.runtime
        .request_avatar_assets("alice", vec![])
        .await
        .unwrap();
    assert!(matches!(
        signals.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));

    let image =
        storage_sqlite::AvatarImage::new(vec![8; 16], storage_sqlite::AvatarImageFormat::Png, 1, 1)
            .unwrap();
    f.store
        .app_storage()
        .publish_avatar(&reference, 0, &image, None)
        .unwrap();
    // A paused consumer loses individual notifications, then converges from storage.
    for _ in 0..100 {
        let _ = f
            .app
            .inner
            .presentation_signals
            .avatars
            .send("alice".into());
    }
    let update = next(&mut sub).await;
    assert!(update.rows.iter().any(|r| {
        r.avatar_asset
            .as_ref()
            .is_some_and(|a| a.status.availability == AvatarAvailability::Ready)
    }));
    let reads = f
        .runtime
        .read_avatar_assets("alice", vec![reference.clone(), reference.clone()], 16)
        .await
        .unwrap();
    assert_eq!(reads[0].result.image, Some(image.clone()));
    assert!(reads[1].deferred);
    assert!(reads[1].result.image.is_none());
    assert_eq!(
        reads[1].result.status.availability,
        AvatarAvailability::Ready
    );
    assert!(
        f.runtime
            .read_avatar_assets("alice", vec![reference.clone(); 17], 16)
            .await
            .is_err()
    );
    assert!(
        f.runtime
            .read_avatar_assets("alice", vec![], MAX_AVATAR_BATCH_BYTES + 1)
            .await
            .is_err()
    );
    assert!(
        f.runtime
            .request_avatar_assets("alice", vec![asset.target.clone(); 17])
            .await
            .is_err()
    );
    f.runtime.clear_avatar_cache("alice").await.unwrap();
    let cleared = next(&mut sub).await;
    assert!(
        cleared
            .rows
            .iter()
            .filter_map(|r| r.avatar_asset.as_ref())
            .all(|a| a.reference.is_none())
    );
    assert_eq!(
        f.runtime
            .read_avatar_assets("alice", vec![reference], 16)
            .await
            .unwrap()[0]
            .result
            .status
            .availability,
        AvatarAvailability::Invalidated
    );
    let new = f
        .runtime
        .request_avatar_assets("alice", vec![asset.target])
        .await
        .unwrap();
    let restored = new[0].reference.clone().unwrap();
    f.store
        .app_storage()
        .publish_avatar(&restored, 0, &image, None)
        .unwrap();
    f.runtime.shutdown_and_close().await.unwrap();
    assert!(sub.recv().await.unwrap().is_none());
    // Reconstruct only the local app/runtime. No worker or relay is started.
    let reopened = MarmotApp::with_relay(f._dir.path(), "wss://relay.example").runtime();
    let retained = reopened
        .read_avatar_assets("alice", vec![restored], 16)
        .await
        .unwrap();
    assert_eq!(retained[0].result.image, Some(image));
    reopened.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn draft_preview_updates_both_list_contracts_without_reordering_or_network() {
    let f = Fixture::with_base_rows(3, true);
    let mut window = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(3))
        .await
        .unwrap();
    let mut legacy = f
        .runtime
        .open_presented_chat_list("alice", false)
        .await
        .unwrap();
    let original = window.snapshot.clone();
    let group = original.rows[0].row.group_id_hex.clone();
    f.app
        .save_message_draft("alice", &group, "first draft", None, vec![])
        .unwrap();
    let changed = next(&mut window).await;
    assert_eq!(ids(&changed), ids(&original));
    assert_eq!(
        changed.rows[0].row.activity_sort_at,
        original.rows[0].row.activity_sort_at
    );
    assert_eq!(
        changed.rows[0].row.unread_count,
        original.rows[0].row.unread_count
    );
    assert!(
        matches!(&changed.rows[0].preview, crate::SelectedChatPreview::Draft(d) if d.text == "first draft")
    );
    let update = tokio::time::timeout(Duration::from_secs(5), legacy.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(update.snapshot.rows.iter().any(|r| r.row.group_id_hex == group && matches!(&r.preview, crate::SelectedChatPreview::Draft(d) if d.text == "first draft")));
    // Revision protection is shared with the composer, not a second list cache.
    let old = f.app.selected_message_draft("alice", &group).unwrap();
    f.app
        .save_message_draft("alice", &group, "newer edit", None, vec![])
        .unwrap();
    assert!(
        f.app
            .clear_message_draft_if_revision("alice", &old.revision)
            .is_err()
    );
    assert!(
        matches!(&next(&mut window).await.rows[0].preview, crate::SelectedChatPreview::Draft(d) if d.text == "newer edit")
    );
    f.app.delete_message_draft("alice", &group).unwrap();
    let cleared = next(&mut window).await;
    assert_eq!(cleared.rows[0].preview, original.rows[0].preview);
    assert_eq!(ids(&cleared), ids(&original));
    // A one-shot keyed read has exactly the same selection contract.
    f.app
        .save_message_draft("alice", &group, "after reopen", None, vec![])
        .unwrap();
    let row = f
        .runtime
        .presented_chat_list_row("alice", &group)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(&row.preview, crate::SelectedChatPreview::Draft(d) if d.text == "after reopen")
    );
    drop(window);
    let reopened = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(3))
        .await
        .unwrap();
    assert_eq!(reopened.snapshot.rows[0].preview, row.preview);
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chat_list_draft_acceptance_rollback_and_lag_use_authoritative_store() {
    use cgka_traits::storage::{OutboundIntentStorage, QueuedOutboundIntent, StorageProvider};
    use cgka_traits::{GroupId, MessageId, SendIntent};
    let f = Fixture::new(1);
    f.app
        .save_message_draft("alice", "0000", "send", None, vec![])
        .unwrap();
    let selected = f.app.selected_message_draft("alice", "0000").unwrap();
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(1))
        .await
        .unwrap();
    let group_id = GroupId::new(vec![0, 0]);
    f.store
        .put_group(&cgka_traits::group::Group {
            id: group_id.clone(),
            name: "fixture".into(),
            description: String::new(),
            epoch: cgka_traits::EpochId(0),
            members: vec![],
            required_capabilities: Default::default(),
            protocol_profile: cgka_traits::group::ProtocolProfile::Legacy,
            removed: false,
            unrecoverable: false,
            disbanded: None,
            join_epoch: cgka_traits::EpochId(0),
            local_copy_install_epoch: cgka_traits::EpochId(0),
            self_removed_sibling_slots: Default::default(),
            local_copy_welcome_created_at: None,
            device_roster_departures: Vec::new(),
        })
        .unwrap();
    let intent = QueuedOutboundIntent {
        id: MessageId::new(vec![3; 32]),
        group_id: group_id.clone(),
        intent: SendIntent::AppMessage {
            group_id,
            payload: b"payload".to_vec(),
            expected_epoch: None,
            only_to_members: None,
        },
        created_at_ms: 1,
        reissue_attempts: 0,
    };
    // Production draft send installs this observer on the accepting engine session.
    f.store
        .set_message_draft_commit_observer(f.app.draft_commit_observer("alice"));
    f.store
        .app_storage()
        .stage_message_draft_submission(&selected.revision, "event", b"payload")
        .unwrap();
    let result: Result<(), cgka_traits::storage::StorageError> = f.store.with_transaction(|s| {
        s.put_queued_outbound_intent(&intent)?;
        assert!(
            s.app_storage()
                .selected_message_draft("0000")?
                .draft
                .is_none()
        );
        Err(cgka_traits::storage::StorageError::Backend(
            "rollback".into(),
        ))
    });
    assert!(result.is_err());
    assert!(
        f.app
            .selected_message_draft("alice", "0000")
            .unwrap()
            .draft
            .is_some()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), sub.recv())
            .await
            .is_err()
    );
    // Acceptance commits the queue+clear and invokes the existing after-commit observer.
    f.store.put_queued_outbound_intent(&intent).unwrap();
    assert_eq!(
        next(&mut sub).await.rows[0].preview,
        crate::SelectedChatPreview::Empty
    );
    // Saturate the draft channel without relying on another external message to wake it.
    for _ in 0..2048 {
        let _ =
            f.app
                .inner
                .presentation_signals
                .drafts
                .send(crate::drafts::MessageDraftInvalidation {
                    account_label: "alice".into(),
                    group_id_hex: "0000".into(),
                });
    }
    f.app
        .save_message_draft("alice", "0000", "after lag", None, vec![])
        .unwrap();
    assert!(
        matches!(&next(&mut sub).await.rows[0].preview, crate::SelectedChatPreview::Draft(d) if d.text == "after lag")
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

#[test]
fn chat_list_leave_hint_agrees_with_conversation_authority_for_projected_states() {
    use crate::conversation_presentation::{ConversationAuthority, ConversationParticipation};
    use cgka_traits::GroupLifecycleState as L;
    let f = Fixture::new(1);
    let mut row = f
        .store
        .app_storage()
        .chat_list_row("0000")
        .unwrap()
        .unwrap();
    // Compare availability when Leave is eligible for either role. A coarse row
    // does not load the admin roster; the detailed capability refuses a last admin.
    // Engine-only facts are deliberately tested separately below: list rendering
    // must not hydrate an engine just to obtain those facts.
    for membership in [
        SelfMembership::Member,
        SelfMembership::Left,
        SelfMembership::Removed,
    ] {
        for lifecycle in [
            L::Stable,
            L::PendingPublish,
            L::Merging,
            L::Recovering,
            L::Unrecoverable,
            L::Disbanded,
        ] {
            for pending in [false, true] {
                for leaving in [false, true] {
                    for disbanding in [false, true] {
                        for admin in [false, true] {
                            row.self_membership = membership;
                            row.lifecycle_state = lifecycle;
                            row.pending_confirmation = pending;
                            row.leave_requested_at_ms = leaving.then_some(1);
                            row.disbanding = disbanding;
                            let authority = ConversationAuthority {
                                is_member: membership == SelfMembership::Member,
                                self_membership: membership,
                                is_admin: admin,
                                admin_count: 2,
                                pending_confirmation: pending,
                                leave_request_pending: leaving,
                                leave_blocked: false,
                                lifecycle: lifecycle.into(),
                                unrecoverable: false,
                                disbanding,
                                disbanding_enabled: false,
                                has_disbanding_blockers: false,
                                admin_leave_steps_down: false,
                            };
                            let capabilities = authority.capabilities();
                            // A pending invitation departs through Decline,
                            // which an admin invitee also demotes before.
                            assert_eq!(
                                ChatListRowActions::for_row(&row).can_start_leave,
                                capabilities.participation
                                    != ConversationParticipation::PendingInvitation
                                    && (capabilities.can_leave
                                        || capabilities.requires_self_demote_before_leave),
                                "{authority:?}"
                            );
                        }
                    }
                }
            }
        }
    }
    let row = f
        .store
        .app_storage()
        .chat_list_row("0000")
        .unwrap()
        .unwrap();
    assert!(ChatListRowActions::for_row(&row).can_start_leave);
    for (is_member, unrecoverable, participation) in [
        (false, false, ConversationParticipation::Unavailable),
        (true, true, ConversationParticipation::Active),
    ] {
        let capabilities = ConversationAuthority {
            is_member,
            self_membership: row.self_membership,
            is_admin: false,
            admin_count: 1,
            pending_confirmation: false,
            leave_request_pending: false,
            leave_blocked: false,
            lifecycle: row.lifecycle_state.into(),
            unrecoverable,
            disbanding: false,
            disbanding_enabled: false,
            has_disbanding_blockers: false,
            admin_leave_steps_down: false,
        }
        .capabilities();
        assert_eq!(capabilities.participation, participation);
        assert!(!capabilities.can_leave && !capabilities.requires_self_demote_before_leave);
    }
}

fn filtered(filter: ChatListFilter) -> ChatListViewQuery {
    ChatListViewQuery {
        view: ChatListView::Chats,
        filter: Some(filter),
    }
}

/// Drafts otherwise wake a window only for visible rows. A filter on drafts
/// must re-read when a chat off screen gains or loses one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_draft_filtered_window_rereads_on_an_off_screen_draft_change() {
    let f = Fixture::new(5);
    let mut window = f
        .runtime
        .open_chat_list_window(
            "alice",
            filtered(ChatListFilter::Condition(ChatListCondition::HasDraft)),
            Some(3),
        )
        .await
        .unwrap();
    assert!(window.snapshot.rows.is_empty());
    f.app
        .save_message_draft("alice", "0003", "later", None, vec![])
        .unwrap();
    assert_eq!(ids(&next(&mut window).await), ["0003"]);
    f.app.delete_message_draft("alice", "0003").unwrap();
    assert!(next(&mut window).await.rows.is_empty());
    f.runtime.shutdown_and_close().await.unwrap();
}

/// A text window opens once the view's search text is ready, and when a peer
/// renames, the chats that now match enter the window, though none was on
/// screen before. No account worker runs here: the text read catches search
/// text up itself, for a live window and for a one-shot ID read. A named
/// direct chat, titled by its group name, matches by its peer's profile name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_text_filtered_window_picks_up_an_off_screen_peer_profile_change() {
    // Every third chat is a direct chat with the same peer and no group name.
    let f = Fixture::new(12);
    f.mutate("0004", |group| group.profile_name = "Book club".into());
    let query = filtered(ChatListFilter::Text("zebra".into()));
    let mut window = f
        .runtime
        .open_chat_list_window("alice", query.clone(), Some(3))
        .await
        .unwrap();
    assert!(window.snapshot.rows.is_empty());
    let rename = |name: &str, created_at| {
        f.app
            .directory()
            .save_directory_entry_for_test(&UserDirectoryRecord {
                account_id_hex: "bb".repeat(32),
                npub: "fixture".into(),
                local_account: None,
                profile: Some(UserProfileMetadata {
                    name: Some(name.into()),
                    created_at,
                    ..Default::default()
                }),
                follows: vec![],
                follow_source_relays: vec![],
                follows_created_at: 0,
                relay_lists: AccountRelayListStatus::empty(),
                key_package: None,
            })
            .unwrap()
    };
    rename("Zebra Crossing", 200);
    let direct = ["0001", "0004", "0007", "000a"];
    let updated = next_where(&mut window, |w| !w.rows.is_empty()).await;
    let all = f
        .runtime
        .chat_list_ids("alice", query.clone())
        .await
        .unwrap();
    let mut sorted = all.clone();
    sorted.sort();
    assert_eq!(sorted, direct);
    assert_eq!(ids(&updated), all[..3]);
    // An ID read straight after a rename sees it, whether or not the window
    // has caught up yet.
    rename("Yak", 300);
    assert_eq!(
        f.runtime.chat_list_ids("alice", query).await.unwrap(),
        Vec::<String>::new()
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

/// Search readiness follows the committed catch-up checkpoint, not a step's
/// result: once a step has selected a renamed peer for fan-out, its chats are
/// neither refreshed nor marked pending, and only the checkpoint shows the
/// catch-up is still owed. A text read that lost that step to another caller
/// must see the same.
#[test]
fn search_catch_up_is_owed_until_a_selected_peer_is_fanned_out() {
    use crate::chat_presentation::maintenance::{maintain, search_catch_up_owed};
    let f = Fixture::new(6);
    let shared = f.app.shared_storage().unwrap();
    let app = f.store.app_storage();
    while maintain(&f.store, &shared, &f.account_id).unwrap() {}
    assert!(!search_catch_up_owed(&app, &shared).unwrap());
    f.app
        .directory()
        .save_directory_entry_for_test(&UserDirectoryRecord {
            account_id_hex: "bb".repeat(32),
            npub: "fixture".into(),
            local_account: None,
            profile: Some(UserProfileMetadata {
                name: Some("Zebra".into()),
                created_at: 200,
                ..Default::default()
            }),
            follows: vec![],
            follow_source_relays: vec![],
            follows_created_at: 0,
            relay_lists: AccountRelayListStatus::empty(),
            key_package: None,
        })
        .unwrap();
    assert!(search_catch_up_owed(&app, &shared).unwrap());
    assert!(maintain(&f.store, &shared, &f.account_id).unwrap());
    assert!(
        app.chat_presentation_checkpoint()
            .unwrap()
            .state
            .active
            .is_some()
    );
    assert!(
        app.chat_list_pending_search_text(ChatListView::Chats, 100)
            .unwrap()
            .is_empty(),
        "the selected peer's chats are not pending"
    );
    assert!(search_catch_up_owed(&app, &shared).unwrap());
    while maintain(&f.store, &shared, &f.account_id).unwrap() {}
    assert!(!search_catch_up_owed(&app, &shared).unwrap());
}

/// A window's preparation stores nothing once the catch-up checkpoint has
/// moved since it read profiles: the step that moved it may have passed a
/// change to a peer the pending chat did not depend on yet. The chat stays
/// pending and a fresh read stores it.
#[test]
fn a_window_batch_read_before_a_catch_up_step_is_read_again() {
    use crate::chat_presentation::maintenance::{commit_window_batch, maintain, read_window_batch};
    let f = Fixture::new(6);
    let shared = f.app.shared_storage().unwrap();
    let app = f.store.app_storage();
    while maintain(&f.store, &shared, &f.account_id).unwrap() {}
    f.mutate("0001", |group| group.profile_name = "Pals".into());
    let pending = || {
        app.chat_list_pending_search_text(ChatListView::Chats, 100)
            .unwrap()
    };
    assert_eq!(pending(), ["0001"]);
    let batch = read_window_batch(&app, &shared, &f.account_id, &["0001".into()]).unwrap();
    // Meanwhile another caller's catch-up step passes a directory change.
    f.app
        .directory()
        .save_directory_entry_for_test(&UserDirectoryRecord {
            account_id_hex: "cc".repeat(32),
            npub: "fixture".into(),
            local_account: None,
            profile: Some(UserProfileMetadata {
                name: Some("Zebra".into()),
                created_at: 200,
                ..Default::default()
            }),
            follows: vec![],
            follow_source_relays: vec![],
            follows_created_at: 0,
            relay_lists: AccountRelayListStatus::empty(),
            key_package: None,
        })
        .unwrap();
    let checkpoint = app.chat_presentation_checkpoint().unwrap();
    let mut next = checkpoint.state.clone();
    next.revision = shared.directory_presentation_version().unwrap().revision;
    assert!(
        app.commit_chat_presentation_batch(&checkpoint, &next, &[])
            .unwrap()
    );
    assert!(!commit_window_batch(&app, &batch).unwrap(), "read again");
    assert_eq!(pending(), ["0001"]);
    let batch = read_window_batch(&app, &shared, &f.account_id, &["0001".into()]).unwrap();
    assert!(commit_window_batch(&app, &batch).unwrap());
    assert!(pending().is_empty());
}

/// Chats enter and leave a filtered window as the filtered fact changes, the
/// window always equals the head of the same query's complete ID set, and no
/// row appears twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filtered_window_tracks_chats_entering_and_leaving_without_duplicates() {
    let f = Fixture::new(30);
    let query = filtered(ChatListFilter::All(vec![
        ChatListFilter::Condition(ChatListCondition::ManualUnread),
        // Host IDs are normalized before the read.
        ChatListFilter::Not(Box::new(ChatListFilter::GroupIds(vec!["001A".into()]))),
    ]));
    let mut window = f
        .runtime
        .open_chat_list_window("alice", query.clone(), Some(4))
        .await
        .unwrap();
    assert!(window.snapshot.rows.is_empty());
    let check = |snapshot: &ChatListWindowSnapshot, all: &[String]| {
        let shown = ids(snapshot);
        let unique = shown.iter().collect::<std::collections::HashSet<_>>();
        assert_eq!(unique.len(), shown.len(), "duplicate rows: {shown:?}");
        assert_eq!(
            shown,
            all[..shown.len()]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        );
        assert_eq!(snapshot.has_more_after, all.len() > shown.len());
    };
    let mut entered = Vec::new();
    let mut current = window.snapshot.clone();
    for id in ["0012", "0003", "001a", "0017", "0008", "001c"] {
        f.mark_unread(id);
        if id != "001a" {
            entered.push(id);
        }
        let all = f
            .runtime
            .chat_list_ids("alice", query.clone())
            .await
            .unwrap();
        let mut expected = entered.clone();
        expected.sort();
        assert_eq!(all, expected);
        let head = all[..all.len().min(4)]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let more = all.len() > head.len();
        // An excluded chat changes nothing, so no replacement is published.
        if ids(&current) != head || current.has_more_after != more {
            current = next_where(&mut window, |w| ids(w) == head && w.has_more_after == more).await;
        }
        check(&current, &all);
    }
    // Hold the second row as the anchor, then make it leave the filter: the
    // window recovers on a neighbor rather than splicing a stale page.
    let handle = window.window_handle();
    let anchored = handle
        .set_visible_anchor(current.sequence, "0008")
        .await
        .unwrap();
    assert!(matches!(
        anchored.anchor,
        ChatListAnchorOutcome::Retained { index: 1, .. }
    ));
    f.store
        .app_storage()
        .set_chat_manually_unread(&f.account_id, "0008", false, &|_, _| false)
        .unwrap();
    f.signal();
    let left = next_where(&mut window, |w| !ids(w).contains(&"0008")).await;
    assert!(matches!(
        left.anchor,
        ChatListAnchorOutcome::Recovered { .. }
    ));
    let all = f
        .runtime
        .chat_list_ids("alice", query.clone())
        .await
        .unwrap();
    assert_eq!(all, ["0003", "0012", "0017", "001c"]);
    check(&left, &all);
    assert_eq!(
        f.runtime
            .revalidate_chat_list_ids(
                "alice",
                query,
                vec!["001C".into(), "0008".into(), "001a".into()]
            )
            .await
            .unwrap(),
        ["001c"]
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_queries_fail_before_any_read() {
    let f = Fixture::new(2);
    let too_many = filtered(ChatListFilter::GroupIds(vec![
        "00".into();
        MAX_CHAT_LIST_FILTER_GROUP_IDS
            + 1
    ]));
    assert!(matches!(
        f.runtime.open_chat_list_window("alice", too_many.clone(), None).await,
        Err(ChatListWindowError::App(error))
            if matches!(error.as_ref(), AppError::InvalidChatListQuery(ChatListQueryError::TooManyGroupIds))
    ));
    assert!(matches!(
        f.runtime.chat_list_ids("alice", too_many).await,
        Err(AppError::InvalidChatListQuery(
            ChatListQueryError::TooManyGroupIds
        ))
    ));
    assert!(matches!(
        f.runtime
            .chat_list_ids(
                "alice",
                filtered(ChatListFilter::GroupIds(vec!["zz".into()]))
            )
            .await,
        Err(AppError::Hex(_))
    ));
    // Message text scans history: select-all accepts it, a window refuses it.
    let messages = filtered(ChatListFilter::Not(Box::new(ChatListFilter::MessageText(
        "anything".into(),
    ))));
    assert!(matches!(
        f.runtime.open_chat_list_window("alice", messages.clone(), None).await,
        Err(ChatListWindowError::App(error))
            if matches!(error.as_ref(), AppError::InvalidChatListQuery(ChatListQueryError::MessageTextInWindow))
    ));
    assert_eq!(
        f.runtime
            .chat_list_ids("alice", messages)
            .await
            .unwrap()
            .len(),
        2
    );
    f.runtime.shutdown_and_close().await.unwrap();
}

/// Nothing is written when a mute expires. A visible row's mute icon, a Muted
/// window and an unmuted window still change at the expiry, in virtual time:
/// never before it, and within the window's invalidation coalescing after it.
/// The unmuted window never showed the chat, so only the expiry its read
/// reported for the whole view can wake it.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn mute_expiry_changes_windows_at_expiry_even_off_screen() {
    const BASE_MS: i64 = 1_700_000_000_000;
    const EXPIRY: Duration = Duration::from_secs(60);
    // The window waits this long after an invalidation before it re-reads.
    const COALESCED: Duration = Duration::from_millis(10);
    let f = Fixture::at(20, BASE_MS);
    let store = f.store.app_storage();
    store
        .set_chat_muted("0000", Some(BASE_MS + EXPIRY.as_millis() as i64))
        .unwrap();
    store.set_chat_muted("0001", None).unwrap();
    let started = tokio::time::Instant::now();
    let open = |query: ChatListViewQuery| f.runtime.open_chat_list_window("alice", query, Some(5));
    let mut plain = open(ChatListView::Chats.into()).await.unwrap();
    let mut muted = open(filtered(ChatListFilter::Condition(
        ChatListCondition::Muted,
    )))
    .await
    .unwrap();
    let mut unmuted = open(filtered(ChatListFilter::Not(Box::new(
        ChatListFilter::Condition(ChatListCondition::Muted),
    ))))
    .await
    .unwrap();
    assert!(plain.snapshot.rows[0].row.muted);
    assert_eq!(ids(&muted.snapshot), ["0000", "0001"]);
    assert!(!ids(&unmuted.snapshot).contains(&"0000"));
    let at_expiry = |elapsed: Duration| (EXPIRY..=EXPIRY + COALESCED).contains(&elapsed);
    // A millisecond early, nothing has changed.
    assert!(
        tokio::time::timeout(EXPIRY - Duration::from_millis(1), muted.recv())
            .await
            .is_err()
    );
    let left = next(&mut muted).await;
    assert!(at_expiry(started.elapsed()), "{:?}", started.elapsed());
    assert_eq!(ids(&left), ["0001"]);
    let entered = next(&mut unmuted).await;
    assert!(at_expiry(started.elapsed()), "{:?}", started.elapsed());
    assert_eq!(ids(&entered)[0], "0000");
    let row = next(&mut plain).await;
    assert!(at_expiry(started.elapsed()), "{:?}", started.elapsed());
    assert!(!row.rows[0].row.muted);
    f.runtime.shutdown_and_close().await.unwrap();
}

/// A `session` agent item with `fields`, recorded in `group` with
/// `retention`. Its message id repeats `id`.
fn record_session_item(
    f: &Fixture,
    group: &str,
    id: &str,
    at: u64,
    fields: &str,
    retention: Option<cgka_traits::AppMessageRetentionDecision>,
) {
    let tag = |parts: &[&str]| parts.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
    let session = storage_sqlite::StoredAppEvent {
        group_id_hex: group.into(),
        message_id_hex: id.repeat(32),
        source_message_id_hex: Some(format!("{id}{id}").repeat(16)),
        source_epoch: Some(0),
        direction: "received".into(),
        sender: "ee".repeat(32),
        plaintext: String::new(),
        kind: cgka_traits::MARMOT_APP_EVENT_KIND_AGENT_ITEM,
        tags: vec![
            tag(&["v", "1"]),
            tag(&["state", "running"]),
            tag(&["title", "Session"]),
            tag(&["harness", "codex"]),
            tag(&["item_id", "item-1"]),
            tag(&["seq", "1"]),
            tag(&["fields", fields]),
        ],
        recorded_at: at,
        received_at: at,
        origin_commit_id: None,
        moderation_grant: false,
    };
    f.store
        .app_storage()
        .record_app_event_with_retention(&session, retention)
        .unwrap();
}

fn session_fields(title: &str) -> String {
    format!(r#"{{"type":"session","body":{{"title":"{title}"}}}}"#)
}

/// Project the recorded items onto the chat-list rows and finish the title
/// backfill.
fn project_sessions(f: &Fixture) {
    let storage = f.store.app_storage();
    storage
        .refresh_chat_list_rows(&f.account_id, &|_, _| false)
        .unwrap();
    while storage.backfill_chat_list_agent_sessions().unwrap().more {}
}

/// A titled session item in group `0000`, recorded with `retention` and
/// projected onto its chat-list row.
fn record_titled_session(f: &Fixture, retention: Option<cgka_traits::AppMessageRetentionDecision>) {
    record_session_item(
        f,
        "0000",
        "01",
        1,
        &session_fields("Fix the build"),
        retention,
    );
    project_sessions(f);
}

fn session_title(rows: &[storage_sqlite::ChatListRow]) -> Option<String> {
    rows.iter()
        .find(|row| row.group_id_hex == "0000")
        .and_then(|row| row.agent_session.as_ref())
        .map(|session| session.title.clone())
}

/// Start the account worker with a command on another group, so its first
/// passes are not what refreshes a view opened afterwards.
async fn start_account_worker(f: &Fixture) {
    f.runtime
        .secure_delete_expired_plaintext("alice", &GroupId::new(vec![0, 1]))
        .await
        .unwrap();
}

/// mdk#3892: a prune that removes the item a row's agent session title came
/// from is the only change, so the open window must hear of it from the
/// prune itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pruning_a_session_title_updates_an_open_chat_list_window() {
    let f = Fixture::new(3);
    // Long expired: the prune below removes it.
    record_titled_session(
        &f,
        Some(cgka_traits::AppMessageRetentionDecision::new(1, 1)),
    );
    let title = |window: &ChatListWindowSnapshot| {
        session_title(
            &window
                .rows
                .iter()
                .map(|r| r.row.clone())
                .collect::<Vec<_>>(),
        )
    };
    start_account_worker(&f).await;
    let mut sub = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(20))
        .await
        .unwrap();
    assert_eq!(title(&sub.snapshot).as_deref(), Some("Fix the build"));

    let mut events = f.runtime.subscribe();
    f.runtime
        .secure_delete_expired_plaintext("alice", &GroupId::new(vec![0, 0]))
        .await
        .unwrap();
    // The row goes out after the prune commits and before its reply.
    let mut published = None;
    while let Ok(event) = events.try_recv() {
        if let MarmotAppEvent::ProjectionUpdated(update) = event
            && update.account_id_hex == f.account_id
            && update.update.group_id_hex == "0000"
        {
            published = Some(update.update);
        }
    }
    let published = published.expect("the prune publishes the group's row");
    assert_eq!(
        published.chat_list_trigger,
        ChatListUpdateTrigger::SnapshotRefresh
    );
    assert_eq!(
        published.chat_list_row.expect("chat row").agent_session,
        None
    );
    let pruned = next_where(&mut sub, |window| title(window).is_none()).await;
    assert!(ids(&pruned).contains(&"0000"));
    f.runtime.shutdown_and_close().await.unwrap();
}

/// mdk#3892: after the upgrade, an account whose rows are otherwise current
/// opens its chat list on the stored rows, with no rebuild and no title,
/// before the backfill runs. The titles the backfill then fills reach the
/// open list, the legacy one included, which hears only row updates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backfilled_session_titles_reach_an_open_legacy_chat_list() {
    let f = Fixture::new(3);
    record_titled_session(&f, None);
    // The upgraded state: nothing ranked or titled until the backfill runs.
    // The account worker, which runs the backfill, starts only after both
    // views are open.
    let storage = f.store.app_storage();
    storage.restart_agent_session_backfill_for_test().unwrap();
    // A rebuild would recount the stored unread count, which the
    // completeness check does not compare.
    storage
        .execute_batch_for_test(
            "UPDATE chat_list_rows SET unread_count = 77 WHERE group_id_hex = '0000'",
        )
        .unwrap();
    let mut legacy = f.runtime.subscribe_chat_list("alice", false).await.unwrap();
    let row = legacy
        .snapshot
        .iter()
        .find(|row| row.group_id_hex == "0000")
        .expect("the stored row");
    assert_eq!(row.unread_count, 77);
    assert_eq!(row.agent_session, None);
    let window = f
        .runtime
        .open_chat_list_window("alice", ChatListView::Chats, Some(20))
        .await
        .unwrap();
    let rows = window
        .snapshot
        .rows
        .iter()
        .map(|r| r.row.clone())
        .collect::<Vec<_>>();
    assert_eq!(session_title(&rows), None);
    start_account_worker(&f).await;
    f.app.inner.presentation_signals.wake();
    loop {
        let update = tokio::time::timeout(Duration::from_secs(10), legacy.recv())
            .await
            .expect("the backfill publishes the row")
            .expect("subscription open");
        if let RuntimeChatListUpdate::Row { trigger, row } = update
            && row.group_id_hex == "0000"
        {
            assert_eq!(trigger, ChatListUpdateTrigger::SnapshotRefresh);
            assert_eq!(
                row.agent_session.map(|session| session.title).as_deref(),
                Some("Fix the build")
            );
            break;
        }
    }
    f.runtime.shutdown_and_close().await.unwrap();
}

/// mdk#3892: an older titled session the backfill ranks in one step and the
/// newer untitled one it ranks in a later step never put the older title on
/// an open chat list, though the worker publishes after every step. Group
/// `0002`'s title arriving shows the backfill has passed group `0000`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backfill_split_inside_a_group_never_publishes_its_older_title() {
    let f = Fixture::new(3);
    record_session_item(&f, "0000", "01", 1, &session_fields("Old title"), None);
    record_session_item(&f, "0000", "03", 2, r#"{"type":"session","body":{}}"#, None);
    record_session_item(&f, "0002", "05", 1, &session_fields("Marker"), None);
    // Rows between the two session items, more than one step reads.
    let storage = f.store.app_storage();
    storage
        .execute_batch_for_test(
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x + 1 FROM n WHERE x < 600)
             INSERT INTO message_timeline(group_id_hex, message_id_hex, direction, sender,
                 plaintext, kind, tags_json, timeline_at, received_at, reactions_json)
             SELECT '0000', printf('02%062d', x), 'received', 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', 'text', 9, '[]', 1, 1, '{}'
             FROM n;",
        )
        .unwrap();
    project_sessions(&f);
    storage.restart_agent_session_backfill_for_test().unwrap();
    // Subscribed before the account worker, which runs the backfill, starts.
    let mut legacy = f.runtime.subscribe_chat_list("alice", false).await.unwrap();
    assert!(
        legacy
            .snapshot
            .iter()
            .all(|row| row.agent_session.is_none())
    );
    start_account_worker(&f).await;
    f.app.inner.presentation_signals.wake();
    loop {
        let update = tokio::time::timeout(Duration::from_secs(10), legacy.recv())
            .await
            .expect("the backfill publishes group 0002's row")
            .expect("subscription open");
        let RuntimeChatListUpdate::Row { row, .. } = update else {
            continue;
        };
        let title = row.agent_session.map(|session| session.title);
        match row.group_id_hex.as_str() {
            "0000" => assert_eq!(title, None, "a partial winner was published"),
            "0002" if title.is_some() => {
                assert_eq!(title.as_deref(), Some("Marker"));
                break;
            }
            _ => {}
        }
    }
    let row = storage.chat_list_row("0000").unwrap().expect("chat row");
    assert_eq!(row.agent_session, None);
    f.runtime.shutdown_and_close().await.unwrap();
}

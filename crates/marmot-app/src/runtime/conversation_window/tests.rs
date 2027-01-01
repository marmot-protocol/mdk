use super::*;
use crate::runtime::account_worker::{
    AccountWorkerCommand, LifecycleCommand, ManagedAccountWorker, ReadReply, WorkerCommands,
    serve_conversation_capture,
};
use marmot_account::AccountHome;
use std::sync::atomic::{AtomicUsize, Ordering};
use storage_sqlite::{SqliteAccountStorage, StoredAppEvent};
use tokio::sync::{Notify, Semaphore};
use tokio::time::timeout;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_open_does_not_start_readiness_waits() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = MarmotAppRuntime::new(MarmotApp::with_relay(dir.path(), "wss://relay.example"));
    let result = runtime
        .open_conversation_window(
            "unknown",
            &GroupId::new(vec![1; 16]),
            ConversationOpenQuery {
                limit: 0,
                ..Default::default()
            },
        )
        .await;
    assert!(matches!(result, Err(ConversationWindowError::InvalidLimit)));
    let snapshot = runtime.shared.app_performance_telemetry().snapshot();
    for operation in [
        RuntimeOp::ConversationAuthorityReady,
        RuntimeOp::ConversationSendReady,
    ] {
        let sample = snapshot
            .runtime_operations
            .iter()
            .find(|s| s.operation == operation)
            .unwrap();
        assert_eq!(sample.started, 0);
        assert_eq!(sample.cancelled, 0);
    }
    let open = snapshot
        .runtime_operations
        .iter()
        .find(|s| s.operation == RuntimeOp::ConversationOpen)
        .unwrap();
    assert_eq!((open.started, open.failures), (1, 1));
}

struct Fixture {
    _dir: tempfile::TempDir,
    app: MarmotApp,
    runtime: MarmotAppRuntime,
    group: GroupId,
    account: String,
    store: SqliteAccountStorage,
    mode: Arc<AtomicUsize>,
    captures: Arc<AtomicUsize>,
    capture_seen: Arc<Notify>,
    captured: Arc<Notify>,
    release: Arc<Notify>,
}
impl Fixture {
    async fn new(count: usize) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let account = AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()));
        let mut client = app.client("alice").await.unwrap();
        let group = client
            .create_group("window test", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        let store = app.account_storage("alice").unwrap();
        let runtime = MarmotAppRuntime::new(app.clone());
        let mode = Arc::new(AtomicUsize::new(0));
        let captures = Arc::new(AtomicUsize::new(0));
        let capture_seen = Arc::new(Notify::new());
        let captured = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let (commands, mut rx) = crate::runtime::test_worker_channel(8);
        let (shutdown, mut stop) = oneshot::channel();
        let m = mode.clone();
        let n = captures.clone();
        let seen = capture_seen.clone();
        let reached = captured.clone();
        let resume = release.clone();
        // Exercise the real worker capture, with controllable contention and
        // delivery barriers. Separate dispatch tests cover actual sync arbitration.
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop => return,
                    command = rx.recv() => match command {
                        Some(AccountWorkerCommand::Messaging(cmd))
                            if matches!(cmd.as_ref(), MessagingCommand::CaptureConversation { .. }) =>
                        {
                            let MessagingCommand::CaptureConversation { group_id, query, store_epoch, observer, respond, queued } = *cmd else {
                                unreachable!("checked above");
                            };
                            n.fetch_add(1, Ordering::SeqCst);
                            seen.notify_waiters();
                            let mode = m.load(Ordering::SeqCst);
                            if mode == 6 {
                                // A busy worker: it takes the request up only
                                // once nobody waits for the reply.
                                while !respond.is_closed() {
                                    tokio::select! {
                                        biased;
                                        _ = &mut stop => return,
                                        _ = tokio::task::yield_now() => {},
                                    }
                                }
                                serve_conversation_capture(&mut client, queued, &group_id, *query, &store_epoch, observer, respond);
                                continue;
                            }
                            client.register_conversation_capture(observer);
                            if mode == 5 {
                                reached.notify_one();
                                tokio::select! { _ = resume.notified() => {}, _ = &mut stop => return }
                            }
                            let result = match mode {
                                1 => Err(ConversationWindowError::NotReady),
                                2 => Err(StorageError::Busy("test contention".into()).into()),
                                4 => Err(AppError::BlockingTask("test task failure".into()).into()),
                                _ => capture_conversation(&mut client, &group_id, *query, &store_epoch),
                            };
                            if mode == 3 {
                                reached.notify_one();
                                tokio::select! { _ = resume.notified() => {}, _ = &mut stop => return }
                            }
                            if let Some(queued) = queued { (*queued).finish(telemetry_outcome(&result)); }
                            let _ = respond.send(result);
                        }
                        None => return,
                        _ => panic!("unexpected fixture command"),
                    }
                }
            }
        });
        runtime.accounts.workers.lock().await.insert(
            account.account_id_hex.clone(),
            ManagedAccountWorker {
                ready: true,
                handle,
                commands,
                media_admission: Arc::new(Semaphore::new(1)),
                shutdown,
                unit: Default::default(),
                read_state: Default::default(),
                relay_checks: tokio::sync::watch::channel(Default::default()).1,
                tasks: Default::default(),
            },
        );
        let f = Self {
            _dir: dir,
            app,
            runtime,
            group,
            account: account.account_id_hex,
            store,
            mode,
            captures,
            capture_seen,
            captured,
            release,
        };
        for i in 0..count {
            f.add(i);
        }
        f
    }
    fn group_hex(&self) -> String {
        hex::encode(self.group.as_slice())
    }
    fn add(&self, i: usize) {
        self.add_sender(i, &"bb".repeat(32));
    }
    fn add_sender(&self, i: usize, sender: &str) {
        self.store
            .app_storage()
            .record_app_event(&StoredAppEvent {
                group_id_hex: self.group_hex(),
                message_id_hex: id(i),
                source_message_id_hex: Some(id(i + 10000)),
                source_epoch: Some(1),
                direction: "received".into(),
                sender: sender.to_owned(),
                plaintext: format!("message {i}"),
                kind: 9,
                tags: vec![],
                recorded_at: 100 + i as u64,
                received_at: 100 + i as u64,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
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
    fn projection_event(&self, account_id: &str, group_hex: &str) {
        self.runtime
            .events
            .send(MarmotAppEvent::ProjectionUpdated(
                crate::RuntimeProjectionUpdate {
                    account_id_hex: account_id.to_owned(),
                    account_label: "alice".into(),
                    update: crate::AppProjectionUpdate {
                        group_id_hex: group_hex.to_owned(),
                        timeline_messages: vec![],
                        timeline_changes: vec![],
                        chat_list_row: None,
                        chat_list_trigger: Default::default(),
                    },
                },
            ))
            .unwrap();
    }
    fn draft(&self, text: &str) {
        self.app
            .save_message_draft("alice", &self.group_hex(), text, None, vec![])
            .unwrap();
    }
    async fn latest_window(
        &self,
        limit: usize,
    ) -> (
        ConversationWindowSnapshot,
        WorkerCommands,
        ConversationWindowQuery,
        Vec<u8>,
    ) {
        let initial = self
            .open(ConversationOpenTarget::Latest, limit)
            .await
            .snapshot;
        let worker = self.runtime.accounts.workers.lock().await[&self.account]
            .commands
            .clone();
        let query = ConversationWindowQuery {
            opening: ConversationOpenQuery {
                target: ConversationOpenTarget::Latest,
                limit,
            },
            before_anchor: None,
        };
        let epoch = self
            .store
            .app_storage()
            .chat_presentation_version()
            .unwrap()
            .store_epoch;
        (initial, worker, query, epoch)
    }

    fn reader_and_sources(
        &self,
        worker: WorkerCommands,
        epoch: Vec<u8>,
        telemetry: PerformanceRecorder,
        capture: Arc<SendCapture>,
    ) -> (Reader, Sources) {
        let reader = Reader {
            telemetry,
            authority_ready: None,
            send_ready: None,
            app: self.app.clone(),
            label: "alice".into(),
            account_id: self.account.clone(),
            group: self.group.clone(),
            store_epoch: epoch,
            worker: watch::channel(Some(Ok(worker.into()))).1,
            send_capture: capture,
        };
        let sources = Sources {
            avatars: self.app.inner.presentation_signals.avatars.subscribe(),
            events: self.runtime.events.subscribe(),
            profiles: self
                .app
                .inner
                .presentation_signals
                .profile_updates
                .subscribe(),
            presentation: self.app.inner.presentation_signals.updates.subscribe(),
            drafts: self.app.inner.presentation_signals.drafts.subscribe(),
            stopping: self.runtime.shared.lifecycle().subscribe_shutdown(),
        };
        (reader, sources)
    }

    async fn open(
        &self,
        target: ConversationOpenTarget,
        limit: usize,
    ) -> RuntimeConversationWindowSubscription {
        let mut subscription = timeout(
            Duration::from_secs(10),
            self.runtime.open_conversation_window(
                "alice",
                &self.group,
                ConversationOpenQuery { target, limit },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        // Existing tests exercise the live-authority contract; dedicated cold
        // tests assert the immediately returned local-only initial snapshot.
        while subscription.snapshot.presentation.header.epoch.is_none() {
            subscription.snapshot = next(&mut subscription).await;
        }
        subscription
    }
    async fn wait_captures(&self, min: usize) {
        timeout(Duration::from_secs(5), async {
            loop {
                let notified = self.capture_seen.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.captures.load(Ordering::SeqCst) >= min {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("expected conversation capture to run");
    }
    /// Returns once the window's actor has nothing left to refresh. Needs a
    /// `current_thread` test: paused time moves on only while nothing runs.
    async fn settled(&self, sub: &RuntimeConversationWindowSubscription) {
        tokio::time::pause();
        tokio::time::sleep(10 * REFRESH_DELAY).await;
        // The actor answers a stale command only between reads.
        let stale = ConversationWindowRevision {
            generation: format!("{}-sync", sub.snapshot.revision.generation),
            ..sub.snapshot.revision.clone()
        };
        assert!(matches!(
            sub.window_handle().return_to_latest(&stale).await,
            Err(ConversationWindowError::StaleWindow)
        ));
        tokio::time::resume();
    }
    async fn close(self) {
        self.runtime.shutdown_and_close().await.unwrap();
    }
}
fn id(i: usize) -> String {
    format!("{i:064x}")
}
fn ids(s: &ConversationWindowSnapshot) -> Vec<String> {
    s.page
        .page()
        .messages
        .iter()
        .map(|m| m.message_id_hex.clone())
        .collect()
}
async fn next_with_draft(sub: &mut RuntimeConversationWindowSubscription, content: &str) {
    while next(sub)
        .await
        .draft
        .draft
        .is_none_or(|draft| draft.content != content)
    {}
}
async fn next(sub: &mut RuntimeConversationWindowSubscription) -> ConversationWindowSnapshot {
    timeout(Duration::from_secs(5), sub.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}
/// The subscription keeps only the latest window, so an earlier refresh may
/// be observed on its own; wait for the window that reflects the change.
async fn next_where(
    sub: &mut RuntimeConversationWindowSubscription,
    reflects: impl Fn(&ConversationWindowSnapshot) -> bool,
) -> ConversationWindowSnapshot {
    loop {
        let window = next(sub).await;
        if reflects(&window) {
            return window;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_combines_first_unread_draft_identity_and_permissions_without_marking_read() {
    let f = Fixture::new(12).await;
    f.store
        .app_storage()
        .refresh_chat_list_row(&f.account, &f.group_hex(), &|_, _| false)
        .unwrap();
    f.store
        .app_storage()
        .mark_timeline_message_read(&f.account, &f.group_hex(), &id(3), &|_, _| false)
        .unwrap();
    f.draft("unsent");
    let mut sub = f
        .runtime
        .open_conversation_window(
            "alice",
            &f.group,
            ConversationOpenQuery {
                target: ConversationOpenTarget::Automatic,
                limit: 5,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        sub.snapshot.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { .. }
    ));
    let index = anchor_index(sub.snapshot.anchor).unwrap();
    assert_eq!(sub.snapshot.anchors[index].message_id_hex(), id(4));
    assert_eq!(sub.snapshot.read_state.unread_count, 8);
    assert_eq!(sub.snapshot.draft.draft.as_ref().unwrap().content, "unsent");
    assert!(!sub.snapshot.presentation.header.capabilities.is_self_admin);
    assert!(
        sub.snapshot
            .presentation
            .identities
            .contains_key(&"bb".repeat(32))
    );
    assert_eq!(sub.snapshot.page.page().messages.len(), 5);
    while sub.snapshot.presentation.header.epoch.is_none() {
        sub.snapshot = next(&mut sub).await;
    }
    assert!(sub.snapshot.presentation.header.capabilities.is_self_admin);
    let handle = sub.window_handle();
    let page = handle
        .page(&sub.snapshot.revision, ConversationPageDirection::Older, 3)
        .await
        .unwrap();
    assert_eq!(page.read_state.last_read_message_id_hex, Some(id(3)));
    assert_eq!(page.read_state.unread_count, 8);
    assert_eq!(
        page.anchors[anchor_index(page.anchor).unwrap()].message_id_hex(),
        id(4)
    );
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receive_and_commands_are_independent_and_paging_retains_anchor_with_a_row_cap() {
    let f = Fixture::new(230).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 50).await;
    let handle = sub.window_handle();
    let anchored = handle
        .set_visible_anchor(&sub.snapshot.revision, &id(210))
        .await
        .unwrap();
    let _ = next(&mut sub).await;
    let (received, paged) = tokio::join!(
        sub.recv(),
        handle.page(&anchored.revision, ConversationPageDirection::Older, 200)
    );
    let paged = paged.unwrap();
    assert_eq!(
        received.unwrap().unwrap().revision.sequence,
        paged.revision.sequence
    );
    assert_eq!(paged.page.page().messages.len(), 200);
    assert_eq!(
        paged.anchors[anchor_index(paged.anchor).unwrap()].message_id_hex(),
        id(210)
    );
    assert!(matches!(
        handle.return_to_latest(&anchored.revision).await,
        Err(ConversationWindowError::StaleWindow)
    ));
    let newer = handle
        .page(&paged.revision, ConversationPageDirection::Newer, 40)
        .await
        .unwrap();
    assert_eq!(newer.page.page().messages.len(), 200);
    assert_eq!(
        newer.anchors[anchor_index(newer.anchor).unwrap()].message_id_hex(),
        id(210)
    );
    assert_eq!(ids(&newer).last(), Some(&id(229)));
    let latest = handle.return_to_latest(&newer.revision).await.unwrap();
    assert_eq!(ids(&latest).last(), Some(&id(229)));
    assert!(!latest.page.page().has_more_after);
    let mut alien = latest.revision.clone();
    alien.generation.push('x');
    assert!(matches!(
        handle.return_to_latest(&alien).await,
        Err(ConversationWindowError::StaleWindow)
    ));
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_quoting_a_revision_replaced_only_by_new_content_apply_to_the_current_viewport() {
    let f = Fixture::new(20).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    let handle = sub.window_handle();
    let quoted = sub.snapshot.revision.clone();
    f.draft("first");
    next_with_draft(&mut sub, "first").await;
    let paged = handle
        .page(&quoted, ConversationPageDirection::Older, 5)
        .await
        .unwrap();
    assert_eq!(ids(&paged), (10..20).map(id).collect::<Vec<_>>());
    assert_eq!(paged.draft.draft.unwrap().content, "first");
    f.draft("second");
    next_with_draft(&mut sub, "second").await;
    let latest = handle.return_to_latest(&paged.revision).await.unwrap();
    assert!(matches!(
        latest.anchor,
        ConversationOpenAnchorOutcome::Latest { .. }
    ));
    assert_eq!(ids(&latest).last(), Some(&id(19)));
    f.draft("third");
    next_with_draft(&mut sub, "third").await;
    let anchored = handle
        .set_visible_anchor(&latest.revision, &id(17))
        .await
        .unwrap();
    assert_eq!(
        anchored.anchors[anchor_index(anchored.anchor).unwrap()].message_id_hex(),
        id(17)
    );
    f.close().await;
}

/// Saving a draft re-reads the draft alone: no worker capture, and no rows
/// read or presented again (mdk#4829).
#[tokio::test(flavor = "current_thread")]
async fn draft_saves_alone_deliver_the_draft_without_a_capture() {
    let f = Fixture::new(12).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    f.settled(&sub).await;
    let reads = || {
        let operations = f
            .runtime
            .shared
            .app_performance_telemetry()
            .snapshot()
            .runtime_operations;
        [
            RuntimeOp::ConversationLocalRead,
            RuntimeOp::ConversationPresentation,
        ]
        .map(|operation| {
            operations
                .iter()
                .find(|sample| sample.operation == operation)
                .map_or(0, |sample| sample.started)
        })
    };
    let before = (f.captures.load(Ordering::SeqCst), reads());
    let mut shown = sub.snapshot.clone();
    for content in ["h", "he", "hello"] {
        f.draft(content);
        let update = next(&mut sub).await;
        assert_eq!(update.draft.draft.as_ref().unwrap().content, content);
        assert_eq!(update.revision.sequence, shown.revision.sequence + 1);
        assert_eq!(ids(&update), ids(&shown));
        shown = update;
    }
    assert_eq!((f.captures.load(Ordering::SeqCst), reads()), before);
    // The delivered revision is the current one, so it authorizes a clear.
    // A send can clear the draft and add the message in one write, so the two
    // must arrive together even before the message's own signal.
    f.add(12);
    f.app
        .clear_message_draft_if_revision("alice", &shown.draft.revision)
        .unwrap();
    let update = next(&mut sub).await;
    assert!(update.draft.draft.is_none());
    assert_eq!(ids(&update).last(), Some(&id(12)));
    f.close().await;
}

/// A command may interrupt the draft read. The draft still arrives, without a
/// capture (mdk#4829).
#[test]
fn a_command_during_the_draft_read_does_not_lose_the_draft() {
    // With the only blocking thread occupied, the draft read waits.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let f = Fixture::new(5).await;
            let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
            f.settled(&sub).await;
            let before = f.captures.load(Ordering::SeqCst);
            let (entered, blocked) = oneshot::channel();
            let (release, hold) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                let _ = hold.recv();
            });
            blocked.await.unwrap();
            tokio::time::pause();
            f.draft("read twice");
            // The window hears the save, waits its delay and starts the read.
            for _ in 0..20 {
                tokio::time::advance(REFRESH_DELAY).await;
            }
            let stale = ConversationWindowRevision {
                generation: "another window".into(),
                ..sub.snapshot.revision.clone()
            };
            assert!(matches!(
                sub.window_handle().return_to_latest(&stale).await,
                Err(ConversationWindowError::StaleWindow)
            ));
            tokio::time::resume();
            release.send(()).unwrap();
            blocker.await.unwrap();
            next_with_draft(&mut sub, "read twice").await;
            assert_eq!(f.captures.load(Ordering::SeqCst), before);
            f.close().await;
        });
}

/// A draft from a store that replaced the window's is not shown under the old
/// rows. The window ends, as for any other change (mdk#4829).
#[tokio::test(flavor = "current_thread")]
async fn a_draft_save_in_a_replaced_store_closes_the_window() {
    let f = Fixture::new(5).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    f.settled(&sub).await;
    f.store
        .execute_batch_for_test(
            "UPDATE chat_presentation_meta SET store_epoch = randomblob(16) WHERE id = 1",
        )
        .unwrap();
    f.draft("belongs to the other store");
    assert!(matches!(
        timeout(Duration::from_secs(5), sub.recv()).await.unwrap(),
        Err(ConversationWindowError::Closed)
    ));
    assert!(sub.recv().await.unwrap().is_none());
    f.close().await;
}

/// A jump discards the signals queued before its read. If the jump then fails,
/// the change they announced must still arrive.
#[tokio::test(flavor = "current_thread")]
async fn a_failed_jump_does_not_hide_a_message_that_arrived_before_it() {
    let f = Fixture::new(5).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    f.settled(&sub).await;
    // Nothing awaits before the jump is queued, so the window sees both.
    f.add(5);
    f.projection_event(&f.account, &f.group_hex());
    let revision = sub.snapshot.revision.clone();
    assert!(matches!(
        sub.window_handle()
            .jump_to_message(&revision, &id(77))
            .await,
        Err(ConversationWindowError::Query(_))
    ));
    assert_eq!(ids(&next(&mut sub).await).last(), Some(&id(5)));
    f.close().await;
}

/// Anything else that changed in the same interval needs a full capture, which
/// brings the draft with it, whichever signal came first (mdk#4829).
#[tokio::test(flavor = "current_thread")]
async fn a_message_arriving_with_a_draft_save_is_captured_with_the_draft() {
    let f = Fixture::new(5).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    f.settled(&sub).await;
    let arrive = |i| {
        f.add(i);
        f.projection_event(&f.account, &f.group_hex());
    };
    // Nothing awaits between the two changes, so the window sees both at once.
    f.draft("draft first");
    arrive(5);
    let update = next(&mut sub).await;
    assert_eq!(update.draft.draft.as_ref().unwrap().content, "draft first");
    assert_eq!(ids(&update).last(), Some(&id(5)));
    arrive(6);
    f.draft("message first");
    let update = next(&mut sub).await;
    assert_eq!(
        update.draft.draft.as_ref().unwrap().content,
        "message first"
    );
    assert_eq!(ids(&update).last(), Some(&id(6)));
    f.close().await;
}

/// A draft saved while a capture runs is not in that capture, and still
/// arrives without another one (mdk#4829).
#[tokio::test(flavor = "current_thread")]
async fn a_draft_saved_during_a_capture_is_delivered_after_it() {
    let f = Fixture::new(5).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    f.settled(&sub).await;
    let before = f.captures.load(Ordering::SeqCst);
    f.mode.store(3, Ordering::SeqCst);
    f.signal();
    timeout(Duration::from_secs(5), f.captured.notified())
        .await
        .unwrap();
    f.draft("saved during the capture");
    f.mode.store(0, Ordering::SeqCst);
    f.release.notify_one();
    next_with_draft(&mut sub, "saved during the capture").await;
    assert_eq!(f.captures.load(Ordering::SeqCst), before + 1);
    f.close().await;
}

/// A send's checkpoint can predate a draft the window already shows. Its rows
/// are used, and its older draft is not (mdk#4829).
#[tokio::test(flavor = "current_thread")]
async fn an_older_checkpoint_does_not_bring_back_an_older_draft() {
    let f = Fixture::new(5).await;
    f.draft("older");
    let (initial, worker, query, epoch) = f.latest_window(50).await;
    let capture = Arc::new(SendCapture::new(
        f.group.clone(),
        epoch.clone(),
        query.clone(),
    ));
    let (reader, sources) = f.reader_and_sources(
        worker.clone(),
        epoch.clone(),
        f.runtime.shared.observer.performance().clone(),
        capture.clone(),
    );
    let resets = f.app.inner.presentation_signals.account_resets.subscribe();
    let (commands, command_rx) = mpsc::channel(8);
    let (updates, mut changes) = watch::channel(Ok(initial.clone()));
    let captures = f.captures.load(Ordering::SeqCst);
    let actor = tokio::spawn(run(
        reader,
        query.clone(),
        initial,
        sources,
        resets,
        command_rx,
        updates,
        tokio_util::sync::CancellationToken::new(),
    ));
    f.wait_captures(captures + 1).await;
    // The window hears of neither the row nor the capture that holds it.
    f.add(99);
    let (respond, response) = ReadReply::unobserved();
    worker
        .send(
            MessagingCommand::CaptureConversation {
                queued: None,
                group_id: f.group.clone(),
                query: Box::new(query),
                store_epoch: epoch,
                observer: None,
                respond,
            }
            .into(),
        )
        .await
        .unwrap();
    let checkpoint = response.await.unwrap().unwrap();
    f.draft("newer");
    let mut next_change = async || {
        timeout(Duration::from_secs(5), changes.changed())
            .await
            .unwrap()
            .unwrap();
        changes.borrow_and_update().clone().unwrap()
    };
    while next_change().await.draft.draft.unwrap().content != "newer" {}
    // Hold the follow-up capture, so the checkpoint is what the window shows.
    f.mode.store(5, Ordering::SeqCst);
    {
        let mut state = capture.state.lock().unwrap();
        state.generation += 1;
        state.pending = Some(checkpoint);
    }
    capture.changed.send_replace(());
    let shown = next_change().await;
    assert_eq!(ids(&shown).last(), Some(&id(99)));
    assert_eq!(shown.draft.draft.unwrap().content, "newer");
    drop(commands);
    drop(changes);
    actor.await.unwrap();
    f.close().await;
}

/// Without live state the window keeps asking the worker on its own timer.
/// Typing neither adds a request nor puts the next one off (mdk#4829).
#[tokio::test(flavor = "current_thread")]
async fn typing_in_a_window_without_live_state_leaves_its_retry_alone() {
    let f = Fixture::new(5).await;
    f.mode.store(1, Ordering::SeqCst);
    let mut sub = f
        .runtime
        .open_conversation_window("alice", &f.group, ConversationOpenQuery::default())
        .await
        .unwrap();
    f.wait_captures(1).await;
    f.settled(&sub).await;
    let before = f.captures.load(Ordering::SeqCst);
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let mut typed = 0;
    while f.captures.load(Ordering::SeqCst) == before {
        typed += 1;
        f.draft(&format!("draft {typed}"));
        next_with_draft(&mut sub, &format!("draft {typed}")).await;
        assert!(
            started.elapsed() < 2 * RETRY_DELAY,
            "typing must not put off the next request for live state"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        typed > 5,
        "each save must not ask the worker (typed={typed})"
    );
    tokio::time::resume();
    f.close().await;
}

/// A draft save on a window whose worker is gone ends the window as any other
/// change does (mdk#4829).
#[tokio::test(flavor = "current_thread")]
async fn a_draft_save_after_the_worker_stopped_closes_the_window() {
    let f = Fixture::new(5).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    f.settled(&sub).await;
    let worker = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap();
    worker.shutdown().await;
    f.draft("nobody can capture this");
    assert!(matches!(
        timeout(Duration::from_secs(5), sub.recv()).await.unwrap(),
        Err(ConversationWindowError::Closed)
    ));
    assert!(sub.recv().await.unwrap().is_none());
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anchor_dropped_by_a_background_replacement_is_stale_for_an_older_revision() {
    let f = Fixture::new(20).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    let handle = sub.window_handle();
    let quoted = sub.snapshot.revision.clone();
    assert_eq!(ids(&sub.snapshot), (15..20).map(id).collect::<Vec<_>>());

    f.add(20);
    f.signal();
    let mut replacement = next(&mut sub).await;
    while ids(&replacement).last() != Some(&id(20)) {
        replacement = next(&mut sub).await;
    }
    assert_eq!(ids(&replacement), (16..21).map(id).collect::<Vec<_>>());
    assert!(matches!(
        handle.set_visible_anchor(&quoted, &id(15)).await,
        Err(ConversationWindowError::StaleWindow)
    ));
    assert!(matches!(
        handle
            .set_visible_anchor(&replacement.revision, &id(15))
            .await,
        Err(ConversationWindowError::AnchorOutsideWindow)
    ));
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_that_leaves_the_viewport_in_place_does_not_supersede_revisions() {
    let f = Fixture::new(20).await;
    let sub = f.open(ConversationOpenTarget::Latest, 5).await;
    let handle = sub.window_handle();
    let quoted = sub.snapshot.revision.clone();
    let latest = handle.return_to_latest(&quoted).await.unwrap();
    assert!(latest.revision.sequence > quoted.sequence);
    let paged = handle
        .page(&quoted, ConversationPageDirection::Older, 5)
        .await
        .unwrap();
    assert_eq!(ids(&paged), (10..20).map(id).collect::<Vec<_>>());
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_quoting_an_unpublished_sequence_are_stale() {
    let f = Fixture::new(5).await;
    let sub = f.open(ConversationOpenTarget::Latest, 3).await;
    let mut ahead = sub.snapshot.revision.clone();
    ahead.sequence += 1;
    assert!(matches!(
        sub.window_handle().return_to_latest(&ahead).await,
        Err(ConversationWindowError::StaleWindow)
    ));
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutations_during_initial_capture_are_reconciled_after_delivery() {
    let f = Fixture::new(5).await;
    f.mode.store(3, Ordering::SeqCst);
    let open =
        f.runtime
            .open_conversation_window("alice", &f.group, ConversationOpenQuery::default());
    let mutate = async {
        timeout(Duration::from_secs(5), f.captured.notified())
            .await
            .unwrap();
        f.add_sender(5, &"cc".repeat(32));
        f.signal();
        f.draft("arrived during capture");
        f.mode.store(0, Ordering::SeqCst);
        f.release.notify_one();
    };
    let (sub, ()) = tokio::join!(open, mutate);
    let mut sub = sub.unwrap();
    assert!(sub.snapshot.draft.draft.is_none());
    // A coherent live-authority upgrade captured before the mutation may
    // arrive first. It must not consume invalidations queued during capture.
    let updated = loop {
        let update = next(&mut sub).await;
        if update.draft.draft.is_some() {
            break update;
        }
    };
    assert_eq!(
        updated.draft.draft.as_ref().unwrap().content,
        "arrived during capture"
    );
    assert!(
        updated
            .presentation
            .identities
            .contains_key(&"cc".repeat(32))
    );
    assert_eq!(ids(&updated).last(), Some(&id(5)));
    f.close().await;
}

// Only the display-budget wait uses the paused clock; fixture open/present use real time.
#[tokio::test(flavor = "current_thread")]
async fn quiet_busy_retries_keep_cancelled_command_position() {
    let f = Fixture::new(20).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    let handle = sub.window_handle();
    f.mode.store(3, Ordering::SeqCst);
    let revision = sub.snapshot.revision.clone();
    let caller = tokio::spawn(async move { handle.jump_to_message(&revision, &id(4)).await });
    timeout(Duration::from_secs(5), f.captured.notified())
        .await
        .unwrap();
    caller.abort();
    let _ = caller.await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(100)).await; // exceed the display budget
    tokio::time::resume();
    f.mode.store(0, Ordering::SeqCst);
    f.release.notify_one();
    let jumped = next(&mut sub).await;
    assert_eq!(
        jumped.anchors[anchor_index(jumped.anchor).unwrap()].message_id_hex(),
        id(4)
    );
    f.mode.store(2, Ordering::SeqCst);
    f.draft("retry me");
    f.signal(); // a draft alone needs no capture
    assert!(matches!(
        timeout(Duration::from_secs(3), sub.recv()).await.unwrap(),
        Err(ConversationWindowError::App(_))
    ));
    f.mode.store(0, Ordering::SeqCst); // no further signal
    let recovered = next(&mut sub).await;
    assert_eq!(recovered.draft.draft.unwrap().content, "retry me");
    assert_eq!(
        recovered.anchors[anchor_index(recovered.anchor).unwrap()].message_id_hex(),
        id(4)
    );
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_command_failure_keeps_target_until_quiet_retry() {
    let f = Fixture::new(20).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    f.mode.store(2, Ordering::SeqCst);
    assert!(matches!(
        sub.window_handle()
            .jump_to_message(&sub.snapshot.revision, &id(3))
            .await,
        Err(ConversationWindowError::App(_))
    ));
    assert!(matches!(
        sub.recv().await,
        Err(ConversationWindowError::App(_))
    ));
    f.mode.store(0, Ordering::SeqCst);
    let recovered = next(&mut sub).await;
    assert_eq!(
        recovered.anchors[anchor_index(recovered.anchor).unwrap()].message_id_hex(),
        id(3)
    );
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewport_move_kept_through_a_transient_failure_supersedes_revisions_once_published() {
    let f = Fixture::new(20).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    let handle = sub.window_handle();
    let before_move = sub.snapshot.revision.clone();
    f.mode.store(2, Ordering::SeqCst);
    for _ in 0..2 {
        // Until the move is published, the installed revision stays current.
        assert!(matches!(
            handle
                .page(&before_move, ConversationPageDirection::Older, 5)
                .await,
            Err(ConversationWindowError::App(_))
        ));
    }
    assert!(matches!(
        sub.recv().await,
        Err(ConversationWindowError::App(_))
    ));
    f.mode.store(0, Ordering::SeqCst);
    let moved = next(&mut sub).await;
    assert_eq!(ids(&moved), (5..20).map(id).collect::<Vec<_>>());
    assert!(matches!(
        handle.return_to_latest(&before_move).await,
        Err(ConversationWindowError::StaleWindow)
    ));
    let paged = handle
        .page(&moved.revision, ConversationPageDirection::Older, 5)
        .await
        .unwrap();
    assert_eq!(ids(&paged), (0..20).map(id).collect::<Vec<_>>());
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewport_moves_undone_before_publication_do_not_supersede_revisions() {
    let f = Fixture::new(20).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    let handle = sub.window_handle();
    let quoted = sub.snapshot.revision.clone();
    f.mode.store(2, Ordering::SeqCst);
    assert!(matches!(
        handle.set_visible_anchor(&quoted, &id(17)).await,
        Err(ConversationWindowError::App(_))
    ));
    assert!(matches!(
        handle.return_to_latest(&quoted).await,
        Err(ConversationWindowError::App(_))
    ));
    assert!(matches!(
        sub.recv().await,
        Err(ConversationWindowError::App(_))
    ));
    f.draft("saved after returning to the published viewport");
    f.mode.store(0, Ordering::SeqCst);
    next_with_draft(&mut sub, "saved after returning to the published viewport").await;
    let paged = handle
        .page(&quoted, ConversationPageDirection::Older, 5)
        .await
        .unwrap();
    assert_eq!(ids(&paged), (10..20).map(id).collect::<Vec<_>>());
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewport_move_abandoned_after_its_target_expires_does_not_supersede_revisions() {
    let f = Fixture::new(20).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    let handle = sub.window_handle();
    let before_jump = sub.snapshot.revision.clone();
    f.mode.store(2, Ordering::SeqCst);
    assert!(matches!(
        handle.jump_to_message(&before_jump, &id(3)).await,
        Err(ConversationWindowError::App(_))
    ));
    assert!(sub.recv().await.is_err());
    f.store
        .app_storage()
        .prune_app_events_before(&f.group_hex(), 105, &f.account, &|_, _| false)
        .unwrap();
    f.draft("saved while the jump target expired");
    f.mode.store(0, Ordering::SeqCst);
    assert!(matches!(
        timeout(Duration::from_secs(3), sub.recv()).await.unwrap(),
        Err(ConversationWindowError::Query(_))
    ));
    next_with_draft(&mut sub, "saved while the jump target expired").await;
    let paged = handle
        .page(&before_jump, ConversationPageDirection::Older, 5)
        .await
        .unwrap();
    assert_eq!(ids(&paged), (10..20).map(id).collect::<Vec<_>>());
    f.close().await;
}

// One thread: the window cannot read a signal before the queue overflows.
#[tokio::test(flavor = "current_thread")]
async fn lag_recovers_newer_draft_and_missing_explicit_target_does_not_close_handle() {
    let f = Fixture::new(12).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    let handle = sub.window_handle();
    assert!(matches!(
        handle
            .jump_to_message(&sub.snapshot.revision, &id(999))
            .await,
        Err(ConversationWindowError::Query(_))
    ));
    // Let the capture that follows the failed jump finish. Any erroneous stream
    // publication would then be visible on `sub.recv()`.
    f.settled(&sub).await;
    assert!(futures::FutureExt::now_or_never(sub.recv()).is_none());
    let captures = f.captures.load(Ordering::SeqCst);
    f.store
        .app_storage()
        .save_message_draft(&f.group_hex(), "newest", None, &[])
        .unwrap();
    // Overwrite the relevant signal with unrelated traffic. Lag itself requires a read.
    for _ in 0..1500 {
        let _ = f
            .app
            .inner
            .presentation_signals
            .drafts
            .send(MessageDraftInvalidation {
                account_label: "other".into(),
                group_id_hex: "other".into(),
            });
    }
    let refreshed = next(&mut sub).await;
    assert_eq!(refreshed.draft.draft.unwrap().content, "newest");
    assert!(
        f.captures.load(Ordering::SeqCst) > captures,
        "a missed signal needs a full capture"
    );
    let latest = handle.return_to_latest(&refreshed.revision).await.unwrap();
    assert_eq!(ids(&latest).last(), Some(&id(11)));
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_and_subscription_drop_close_surviving_command_handles() {
    let f = Fixture::new(5).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 3).await;
    let handle = sub.window_handle();
    let _ = f
        .app
        .inner
        .presentation_signals
        .account_resets
        .send("alice".into());
    assert!(
        timeout(Duration::from_secs(2), sub.recv())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        handle.return_to_latest(&sub.snapshot.revision).await,
        Err(ConversationWindowError::Closed)
    ));
    let sub = f.open(ConversationOpenTarget::Latest, 3).await;
    let handle = sub.window_handle();
    let revision = sub.snapshot.revision.clone();
    drop(sub);
    assert!(matches!(
        timeout(Duration::from_secs(2), handle.return_to_latest(&revision))
            .await
            .unwrap(),
        Err(ConversationWindowError::Closed)
    ));
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_anchor_recovers_after_expiry_and_profile_only_updates_refresh_header_dictionary()
{
    let f = Fixture::new(15).await;
    let mut sub = f.open(ConversationOpenTarget::Message(id(5)), 5).await;
    f.store
        .app_storage()
        .prune_app_events_before(&f.group_hex(), 106, &f.account, &|_, _| false)
        .unwrap();
    f.signal();
    let recovered = next(&mut sub).await;
    assert!(matches!(
        recovered.anchor,
        ConversationOpenAnchorOutcome::RecoveredNext { .. }
    ));
    assert_eq!(
        recovered.anchors[anchor_index(recovered.anchor).unwrap()].message_id_hex(),
        id(6)
    );
    let mut record = f
        .app
        .directory()
        .empty_directory_record_for_test(&"bb".repeat(32));
    record.profile = Some(crate::UserProfileMetadata {
        display_name: Some("Updated sender".into()),
        created_at: 42,
        ..Default::default()
    });
    f.app
        .directory()
        .save_directory_entry_for_test(&record)
        .unwrap();
    let refreshed = next(&mut sub).await;
    assert_eq!(
        refreshed.presentation.identities[&"bb".repeat(32)].display_name,
        "Updated sender"
    );
    assert_eq!(
        refreshed.anchors[anchor_index(refreshed.anchor).unwrap()].message_id_hex(),
        id(6)
    );
    f.close().await;
}

// Only the quiet no-redraw check uses the paused clock; fixture open/present use real time.
#[tokio::test(flavor = "current_thread")]
async fn draft_acceptance_cannot_erase_newer_edit_and_unrelated_signals_do_not_redraw() {
    let f = Fixture::new(6).await;
    f.draft("accepted draft");
    let mut sub = f.open(ConversationOpenTarget::Latest, 3).await;
    let accepted = sub.snapshot.draft.revision.clone();
    f.draft("new edit");
    assert!(
        f.store
            .app_storage()
            .clear_message_draft_if_revision(&accepted)
            .is_err()
    );
    let refreshed = next(&mut sub).await;
    assert_eq!(refreshed.draft.draft.unwrap().content, "new edit");
    // An unchanged account-wide invalidation may read once but must not create a redraw loop.
    let before = f.captures.load(Ordering::SeqCst);
    let telemetry = f.runtime.shared.app_performance_telemetry();
    let presentation_successes = || {
        telemetry
            .snapshot()
            .runtime_operations
            .into_iter()
            .find(|s| s.operation == RuntimeOp::ConversationPresentation)
            .map_or(0, |s| s.successes)
    };
    let presentations_before = presentation_successes();
    f.signal();
    f.wait_captures(before + 1).await;
    // Wait for that single read (including its blocking presentation task) to
    // return to the actor before pausing the clock and checking for redraws.
    timeout(Duration::from_secs(5), async {
        while presentation_successes() <= presentations_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("unchanged invalidation read finishes");
    // Perform an explicit actor round-trip after presentation completes so the
    // actor is guaranteed back in its idle select loop before pausing time.
    let stale = ConversationWindowRevision {
        generation: format!("{}-sync", refreshed.revision.generation),
        ..refreshed.revision.clone()
    };
    assert!(matches!(
        sub.window_handle().return_to_latest(&stale).await,
        Err(ConversationWindowError::StaleWindow)
    ));
    tokio::time::pause();
    assert!(
        timeout(Duration::from_millis(100), sub.recv())
            .await
            .is_err()
    );
    tokio::time::resume();
    assert_eq!(f.captures.load(Ordering::SeqCst), before + 1);
    f.close().await;
}

/// Removing an account or signing it out closes its windows before the worker
/// stops, so a refresh during the teardown cannot end one with an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_teardown_closes_windows_before_its_worker_stops() {
    for remove in [true, false] {
        let f = Fixture::new(3).await;
        let mut sub = f.open(ConversationOpenTarget::Latest, 3).await;
        // Hold the teardown at the point where the worker has stopped.
        let stopped = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        {
            let mut workers = f.runtime.accounts.workers.lock().await;
            let worker = workers.get_mut(&f.account).unwrap();
            let running = std::mem::replace(&mut worker.handle, tokio::spawn(async {}));
            let (stopped, resume) = (stopped.clone(), resume.clone());
            worker.handle = tokio::spawn(async move {
                let _ = running.await;
                stopped.notify_one();
                resume.notified().await;
            });
        }
        let accounts = f.runtime.accounts.clone();
        let teardown = tokio::spawn(async move {
            if remove {
                accounts.remove_account("alice").await
            } else {
                accounts.deactivate_account("alice").await
            }
        });
        timeout(Duration::from_secs(5), stopped.notified())
            .await
            .unwrap();
        f.add(3);
        f.signal();
        let end = timeout(Duration::from_secs(5), async {
            loop {
                match sub.recv().await {
                    Ok(Some(_)) => {}
                    end => return end,
                }
            }
        })
        .await
        .unwrap();
        resume.notify_one();
        teardown.await.unwrap().unwrap();
        assert!(matches!(end, Ok(None)), "remove: {remove}");
        f.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_worker_opens_and_shutdown_closes_window() {
    let f = Fixture::new(8).await;
    let worker = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap();
    worker.shutdown().await; // releases the real AppClient before ordinary worker startup
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    assert_eq!(ids(&sub.snapshot).last(), Some(&id(7)));
    assert!(sub.snapshot.presentation.header.capabilities.can_send);
    f.runtime.shutdown_and_close().await.unwrap();
    assert!(sub.recv().await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invitation_acceptance_archive_and_departure_refresh_capabilities_with_retained_history() {
    use crate::conversation_presentation::ConversationParticipation;
    let f = Fixture::new(9).await;
    let mut state = f.app.load_state("alice").unwrap();
    state.groups[0].pending_confirmation = true;
    state.groups[0].archived = true;
    f.app.save_state(&state).unwrap();
    let mut sub = f.open(ConversationOpenTarget::Automatic, 4).await;
    assert!(matches!(
        sub.snapshot.anchor,
        ConversationOpenAnchorOutcome::Latest { .. }
    ));
    assert_eq!(
        sub.snapshot.presentation.header.capabilities.participation,
        ConversationParticipation::PendingInvitation
    );
    assert!(!sub.snapshot.presentation.header.capabilities.can_send);
    state.groups[0].pending_confirmation = false;
    f.app.save_state(&state).unwrap();
    f.signal();
    let accepted = next(&mut sub).await;
    assert!(!accepted.pending_confirmation);
    assert!(accepted.presentation.header.archived);
    assert!(accepted.presentation.header.capabilities.can_send);
    f.app
        .set_group_self_membership("alice", &f.group_hex(), crate::SelfMembership::Left)
        .unwrap();
    f.signal();
    let left = next(&mut sub).await;
    assert_eq!(
        left.presentation.header.capabilities.participation,
        ConversationParticipation::Left
    );
    assert!(!left.presentation.header.capabilities.can_send);
    assert_eq!(ids(&left), ids(&accepted));
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eviction_and_lost_reset_are_terminal_even_if_same_store_can_reopen() {
    let f = Fixture::new(3).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 3).await;
    f.app.drop_account_caches("alice");
    for i in 0..100 {
        let _ = f
            .app
            .inner
            .presentation_signals
            .account_resets
            .send(format!("other-{i}"));
    }
    let _ = f.app.account_storage("alice").unwrap();
    assert!(
        timeout(Duration::from_secs(2), sub.recv())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        sub.window_handle()
            .return_to_latest(&sub.snapshot.revision)
            .await,
        Err(ConversationWindowError::Closed)
    ));
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_session_storage_terminates_retry_and_missing_jump_recovers_original_viewport() {
    let f = Fixture::new(20).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    f.mode.store(2, Ordering::SeqCst);
    assert!(matches!(
        sub.window_handle()
            .jump_to_message(&sub.snapshot.revision, &id(3))
            .await,
        Err(ConversationWindowError::App(_))
    ));
    assert!(sub.recv().await.is_err());
    f.store
        .app_storage()
        .prune_app_events_before(&f.group_hex(), 105, &f.account, &|_, _| false)
        .unwrap();
    f.mode.store(0, Ordering::SeqCst);
    assert!(matches!(
        timeout(Duration::from_secs(3), sub.recv()).await.unwrap(),
        Err(ConversationWindowError::Query(_))
    ));
    let recovered = next(&mut sub).await;
    assert_eq!(ids(&recovered).last(), Some(&id(19)));
    f.store.close().unwrap();
    let _ = f
        .app
        .inner
        .presentation_signals
        .drafts
        .send(MessageDraftInvalidation {
            account_label: "alice".into(),
            group_id_hex: f.group_hex(),
        });
    assert!(
        timeout(Duration::from_secs(3), sub.recv())
            .await
            .unwrap()
            .is_err()
    );
    assert!(sub.recv().await.unwrap().is_none());
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latest_follows_arrivals_but_history_paging_retains_the_viewport() {
    let f = Fixture::new(12).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    f.add_sender(12, &"cc".repeat(32));
    let captures = f.captures.load(Ordering::SeqCst);
    // Matching labels must not accidentally cross account or group boundaries.
    f.projection_event("alice", &f.group_hex());
    f.projection_event(&f.account, &hex::encode([99; 16]));
    assert!(
        timeout(Duration::from_millis(100), sub.recv())
            .await
            .is_err()
    );
    assert_eq!(f.captures.load(Ordering::SeqCst), captures);
    // This is the production projection event bus, with no presentation/draft wakeup.
    f.projection_event(&f.account, &f.group_hex());
    let latest = next(&mut sub).await;
    assert_eq!(ids(&latest), (8..=12).map(id).collect::<Vec<_>>());
    assert!(
        latest
            .presentation
            .identities
            .contains_key(&"cc".repeat(32))
    );
    assert!(!latest.page.page().has_more_after);
    let handle = sub.window_handle();
    let older = handle
        .page(&latest.revision, ConversationPageDirection::Older, 5)
        .await
        .unwrap();
    assert_eq!(
        older.anchors[anchor_index(older.anchor).unwrap()].message_id_hex(),
        id(12)
    );
    let _ = next(&mut sub).await;
    f.add(13);
    f.runtime
        .events
        .send(MarmotAppEvent::GroupStateUpdated {
            account_id_hex: f.account.clone(),
            account_label: "alice".into(),
            group_id: f.group.clone(),
        })
        .unwrap();
    let held = next(&mut sub).await;
    assert_eq!(ids(&held), ids(&older));
    assert!(held.page.page().has_more_after);
    let tail = handle.return_to_latest(&held.revision).await.unwrap();
    assert_eq!(ids(&tail).last(), Some(&id(13)));
    f.close().await;
}

/// Paging grows the window, but the tail opens as small as the window did
/// (mdk#4678).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn return_to_latest_restores_the_opening_row_limit() {
    let f = Fixture::new(60).await;
    let sub = f.open(ConversationOpenTarget::Message(id(30)), 10).await;
    let handle = sub.window_handle();
    let mut window = sub.snapshot.clone();
    for direction in [
        ConversationPageDirection::Older,
        ConversationPageDirection::Newer,
    ] {
        let paged = handle.page(&window.revision, direction, 20).await.unwrap();
        assert!(paged.anchors.len() > 10);
        // A mention jump keeps the grown window.
        let jumped = handle
            .jump_to_message(&paged.revision, &id(25))
            .await
            .unwrap();
        assert!(jumped.anchors.len() > 10);
        window = handle.return_to_latest(&jumped.revision).await.unwrap();
        assert_eq!(ids(&window), (50..60).map(id).collect::<Vec<_>>());
        assert!(window.page.page().has_more_before);
    }
    // Older history still expands on demand.
    let older = handle
        .page(&window.revision, ConversationPageDirection::Older, 20)
        .await
        .unwrap();
    assert_eq!(ids(&older), (30..60).map(id).collect::<Vec<_>>());
    f.close().await;
}

/// While a failed return to latest waits for its retry, the grown window stays
/// installed. A command that names one of its rows past the opening limit moves
/// that window and does not end it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_return_to_latest_keeps_the_grown_window_usable() {
    for scrolls in [true, false] {
        let f = Fixture::new(60).await;
        let mut sub = f.open(ConversationOpenTarget::Latest, 10).await;
        let handle = sub.window_handle();
        let grown = handle
            .page(&sub.snapshot.revision, ConversationPageDirection::Older, 20)
            .await
            .unwrap();
        assert_eq!(ids(&next(&mut sub).await), ids(&grown));
        f.mode.store(2, Ordering::SeqCst);
        assert!(matches!(
            handle.return_to_latest(&grown.revision).await,
            Err(ConversationWindowError::App(_))
        ));
        let moved = if scrolls {
            handle.set_visible_anchor(&grown.revision, &id(45)).await
        } else {
            handle
                .page(&grown.revision, ConversationPageDirection::Older, 5)
                .await
        };
        assert!(matches!(moved, Err(ConversationWindowError::App(_))));
        assert!(matches!(
            sub.recv().await,
            Err(ConversationWindowError::App(_))
        ));
        f.mode.store(0, Ordering::SeqCst);
        let kept = next(&mut sub).await;
        let first = if scrolls { 30 } else { 25 };
        assert_eq!(ids(&kept), (first..60).map(id).collect::<Vec<_>>());
        f.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provenance_only_change_is_not_suppressed_as_unchanged_content() {
    let f = Fixture::new(1).await;
    let sub = f.open(ConversationOpenTarget::Latest, 1).await;
    let mut raw = sub.snapshot.page.page().clone();
    let row = &mut raw.messages[0];
    row.message_id_hex = id(100);
    row.kind = cgka_traits::app_event::MARMOT_APP_EVENT_KIND_GROUP_SYSTEM;
    row.direction = "system".into();
    row.source_message_id_hex = None;
    row.plaintext = "unrecognized future system payload".into();
    let event = StoredAppEvent {
        group_id_hex: row.group_id_hex.clone(),
        message_id_hex: row.message_id_hex.clone(),
        source_message_id_hex: None,
        source_epoch: row.source_epoch,
        direction: row.direction.clone(),
        sender: row.sender.clone(),
        plaintext: row.plaintext.clone(),
        kind: row.kind,
        tags: vec![],
        recorded_at: 200,
        received_at: 200,
        origin_commit_id: Some(id(900)),
        moderation_grant: false,
    };
    let untrusted = f
        .store
        .app_storage()
        .conversation_presentation_page(raw.clone())
        .unwrap();
    f.store.app_storage().record_app_event(&event).unwrap();
    let trusted = f
        .store
        .app_storage()
        .conversation_presentation_page(raw)
        .unwrap();
    assert!(untrusted.authenticated_system_content(0).is_none());
    assert!(trusted.authenticated_system_content(0).is_some());
    // Even if the presentation parser does not yet interpret this system payload,
    // the provenance-bearing page has changed and must reach its consumer.
    let mut before = sub.snapshot.clone();
    before.page = untrusted;
    let mut after = before.clone();
    after.page = trusted;
    assert!(!after.same_content(&before));
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saturated_history_paging_continues_after_reporting_the_new_visible_anchor() {
    let f = Fixture::new(430).await;
    let sub = f.open(ConversationOpenTarget::Latest, 50).await;
    let handle = sub.window_handle();
    let mut page = sub.snapshot.clone();
    for _ in 0..4 {
        page = handle
            .page(&page.revision, ConversationPageDirection::Older, 50)
            .await
            .unwrap();
    }
    assert_eq!(page.anchors.len(), CONVERSATION_WINDOW_MAX_ROWS);
    assert!(page.page.page().has_more_before);
    let saturated = handle
        .page(&page.revision, ConversationPageDirection::Older, 50)
        .await
        .unwrap();
    assert_eq!(ids(&saturated), ids(&page));
    let visible = handle
        .set_visible_anchor(&saturated.revision, &id(230))
        .await
        .unwrap();
    let advanced = handle
        .page(&visible.revision, ConversationPageDirection::Older, 50)
        .await
        .unwrap();
    assert_eq!(ids(&advanced).first(), Some(&id(180)));
    assert_eq!(
        advanced.anchors[anchor_index(advanced.anchor).unwrap()].message_id_hex(),
        id(230)
    );
    assert_eq!(advanced.anchors.len(), CONVERSATION_WINDOW_MAX_ROWS);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_task_failure_after_transient_failure_is_reported_and_stops_retrying() {
    let f = Fixture::new(3).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 3).await;
    f.mode.store(2, Ordering::SeqCst);
    f.signal();
    assert!(matches!(
        timeout(Duration::from_secs(3), sub.recv()).await.unwrap(),
        Err(ConversationWindowError::App(_))
    ));
    f.mode.store(4, Ordering::SeqCst);
    assert!(
        matches!(timeout(Duration::from_secs(3), sub.recv()).await.unwrap(), Err(ConversationWindowError::App(e)) if matches!(e.as_ref(), AppError::BlockingTask(_)))
    );
    assert!(sub.recv().await.unwrap().is_none());
    assert!(matches!(
        sub.window_handle()
            .return_to_latest(&sub.snapshot.revision)
            .await,
        Err(ConversationWindowError::Closed)
    ));
    f.close().await;
}

// Pauses the clock, which needs the current-thread runtime.
#[tokio::test(flavor = "current_thread")]
async fn production_reconnect_backoff_keeps_conversation_captures_retryable() {
    let f = Fixture::new(3).await;
    let worker = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap();
    worker.shutdown().await;
    let sub = f.open(ConversationOpenTarget::Latest, 3).await;
    let commands = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .get(&f.account)
        .unwrap()
        .commands
        .clone();
    tokio::time::pause();
    f.runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        match f.runtime.unhydrated_group_count_for_test("alice").await {
            Err(AppError::TransportClosed) => break,
            Ok(_) => tokio::task::yield_now().await,
            Err(error) => panic!("unexpected reconnect probe error: {error:?}"),
        }
        assert!(
            std::time::Instant::now() < deadline,
            "worker did not enter reconnect backoff"
        );
    }
    let capture = || {
        let (respond, response) = ReadReply::unobserved();
        commands
            .try_send(
                MessagingCommand::CaptureConversation {
                    queued: None,
                    group_id: f.group.clone(),
                    query: Box::default(),
                    store_epoch: f
                        .store
                        .app_storage()
                        .chat_presentation_version()
                        .unwrap()
                        .store_epoch,
                    observer: None,
                    respond,
                }
                .into(),
            )
            .unwrap();
        response
    };
    // The ordinary backoff arm must not close the responder.
    assert!(matches!(
        capture().await.unwrap(),
        Err(ConversationWindowError::NotReady)
    ));
    let (respond, recovery) = oneshot::channel();
    commands
        .try_send(
            LifecycleCommand::CatchUp {
                respond,
                background: false,
            }
            .into(),
        )
        .unwrap();
    // Queue without yielding so capture is drained by the recovery coalesce arm.
    let response = capture();
    assert!(matches!(
        response.await.unwrap(),
        Err(ConversationWindowError::NotReady)
    ));
    tokio::time::resume();
    timeout(Duration::from_secs(10), recovery)
        .await
        .unwrap()
        .unwrap()
        .result
        .unwrap();
    let recovered = sub
        .window_handle()
        .return_to_latest(&sub.snapshot.revision)
        .await
        .unwrap();
    assert_eq!(ids(&recovered), ids(&sub.snapshot));
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conversation_viewer_reaction_updates_after_add_and_remove() {
    use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_DELETE, MARMOT_APP_EVENT_KIND_REACTION};
    let f = Fixture::new(1).await;
    let record = |number: usize, sender: &str, kind: u64, target: String| {
        f.store
            .app_storage()
            .record_app_event(&StoredAppEvent {
                group_id_hex: f.group_hex(),
                message_id_hex: id(number),
                source_message_id_hex: Some(id(number + 10000)),
                source_epoch: Some(1),
                direction: "received".into(),
                sender: sender.into(),
                plaintext: if kind == MARMOT_APP_EVENT_KIND_REACTION {
                    "👍".into()
                } else {
                    String::new()
                },
                kind,
                tags: vec![vec!["e".into(), target]],
                recorded_at: number as u64 + 200,
                received_at: number as u64 + 200,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
    };
    let peer = id(1);
    record(20, &peer, MARMOT_APP_EVENT_KIND_REACTION, id(0));
    let mut sub = f.open(ConversationOpenTarget::Latest, 1).await;
    assert!(!sub.snapshot.presentation.messages[0].reactions.items[0].viewer_reacted);
    let initial = sub.snapshot.revision.sequence;
    record(21, &f.account, MARMOT_APP_EVENT_KIND_REACTION, id(0));
    f.projection_event(&f.account, &f.group_hex());
    let added = next(&mut sub).await;
    assert!(added.revision.sequence > initial);
    assert!(added.presentation.messages[0].reactions.items[0].viewer_reacted);
    assert_eq!(added.presentation.messages[0].reactions.items[0].count, 2);
    record(22, &f.account, MARMOT_APP_EVENT_KIND_DELETE, id(21));
    f.projection_event(&f.account, &f.group_hex());
    let removed = next(&mut sub).await;
    assert!(removed.revision.sequence > added.revision.sequence);
    assert!(!removed.presentation.messages[0].reactions.items[0].viewer_reacted);
    assert_eq!(removed.presentation.messages[0].reactions.items[0].count, 1);
    assert_eq!(
        removed.presentation.messages[0].reactions.items[0].reactors,
        vec![peer]
    );
    drop(sub);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conversation_mentions_viewer_survives_paging_edits_and_live_updates() {
    use crate::conversation_presentation::MAX_CONVERSATION_MENTIONS;
    use cgka_traits::app_event::{
        MARMOT_APP_EVENT_KIND_CHAT, MARMOT_APP_EVENT_KIND_DELETE, MARMOT_APP_EVENT_KIND_EDIT,
    };

    let f = Fixture::new(1).await;
    let viewer = f.account.clone();
    let viewer_npub = crate::npub_for_account_id(&viewer).unwrap();
    let peer = id(999);
    let classifier = MarmotApp::chat_list_mention_classifier(&viewer);
    f.store
        .app_storage()
        .initialize_chat_read_state(&viewer, &f.group_hex(), &classifier)
        .unwrap();
    // Mark the initial seed message read so only messages we record below are unread.
    f.store
        .app_storage()
        .mark_timeline_message_read(&viewer, &f.group_hex(), &id(0), &classifier)
        .unwrap();

    let record = |number: usize, kind: u64, plaintext: String, tags: Vec<Vec<String>>| {
        f.store
            .app_storage()
            .record_app_event(&StoredAppEvent {
                group_id_hex: f.group_hex(),
                message_id_hex: id(number),
                source_message_id_hex: Some(id(number + 10000)),
                source_epoch: Some(1),
                direction: "received".into(),
                sender: peer.clone(),
                plaintext,
                kind,
                tags,
                recorded_at: number as u64 + 500,
                received_at: number as u64 + 500,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
    };

    // Row 10 (older): protocol-tag-only mention with viewer past MAX_CONVERSATION_MENTIONS.
    let mut overflow_tags: Vec<Vec<String>> = (0..MAX_CONVERSATION_MENTIONS)
        .map(|i| vec!["p".into(), id(500 + i)])
        .collect();
    overflow_tags.push(vec!["p".into(), viewer.clone()]);
    record(
        10,
        MARMOT_APP_EVENT_KIND_CHAT,
        "plain tag-only overflow".into(),
        overflow_tags,
    );
    // Row 11: ordinary message.
    record(11, MARMOT_APP_EVENT_KIND_CHAT, "ordinary".into(), vec![]);
    // Row 12: inline mention.
    record(
        12,
        MARMOT_APP_EVENT_KIND_CHAT,
        format!("ping @{viewer_npub}"),
        vec![],
    );
    f.store
        .app_storage()
        .refresh_chat_list_row(&viewer, &f.group_hex(), &classifier)
        .unwrap();

    // Open only the latest 2 rows (11 and 12), then page older to reach row 10.
    let mut sub = f.open(ConversationOpenTarget::Latest, 2).await;
    assert_eq!(sub.snapshot.read_state.unread_mention_count, 2);
    assert_eq!(ids(&sub.snapshot), vec![id(11), id(12)]);
    assert!(!sub.snapshot.presentation.messages[0].mentions_viewer);
    assert!(sub.snapshot.presentation.messages[1].mentions_viewer);

    let older = sub
        .window_handle()
        .page(&sub.snapshot.revision, ConversationPageDirection::Older, 2)
        .await
        .unwrap();
    let row_10_idx = older
        .page
        .page()
        .messages
        .iter()
        .position(|m| m.message_id_hex == id(10))
        .expect("row 10 loaded by paging");
    let row_10_refs = &older.presentation.messages[row_10_idx];
    assert!(row_10_refs.mentions_viewer);
    assert!(row_10_refs.mentions_truncated);
    assert!(!row_10_refs.mentions.contains(&viewer));

    // All unread eligible rows in the combined window agree with unread_mention_count.
    let unread_mentions = older
        .page
        .page()
        .messages
        .iter()
        .zip(&older.presentation.messages)
        .filter(|(row, refs)| row.message_id_hex != id(0) && refs.mentions_viewer)
        .count() as u64;
    assert_eq!(unread_mentions, older.read_state.unread_mention_count);

    // Return to latest and observe live tag-only arrival, edit, and deletion updates.
    let latest = sub
        .window_handle()
        .return_to_latest(&older.revision)
        .await
        .unwrap();
    let mut seen_sequence = sub.snapshot.revision.sequence;
    while seen_sequence < latest.revision.sequence {
        seen_sequence = next(&mut sub).await.revision.sequence;
    }

    // Live edit on row 12 removing inline text preserves original mention classification.
    record(
        13,
        MARMOT_APP_EVENT_KIND_EDIT,
        "edited without handle".into(),
        vec![vec!["e".into(), id(12)]],
    );
    f.store
        .app_storage()
        .refresh_chat_list_row(&viewer, &f.group_hex(), &classifier)
        .unwrap();
    f.projection_event(&viewer, &f.group_hex());
    let edited = next(&mut sub).await;
    assert!(edited.revision.sequence > latest.revision.sequence);
    let edited_12 = edited
        .presentation
        .messages
        .iter()
        .find(|m| m.message_id_hex == id(12))
        .expect("row 12 present");
    assert!(edited_12.mentions_viewer);
    assert_eq!(edited.read_state.unread_mention_count, 2);

    // Live arrival of a tag-only mention updates mentions_viewer and unread_mention_count.
    record(
        14,
        MARMOT_APP_EVENT_KIND_CHAT,
        "live tag-only".into(),
        vec![vec!["p".into(), viewer.clone()]],
    );
    f.store
        .app_storage()
        .refresh_chat_list_row(&viewer, &f.group_hex(), &classifier)
        .unwrap();
    f.projection_event(&viewer, &f.group_hex());
    let arrived = next(&mut sub).await;
    assert_eq!(arrived.read_state.unread_mention_count, 3);
    let arrived_14 = arrived
        .presentation
        .messages
        .iter()
        .find(|m| m.message_id_hex == id(14))
        .expect("row 14 present");
    assert!(arrived_14.mentions_viewer);

    // Deleting row 14 clears mentions_viewer and decrements unread_mention_count.
    record(
        15,
        MARMOT_APP_EVENT_KIND_DELETE,
        String::new(),
        vec![vec!["e".into(), id(14)]],
    );
    f.store
        .app_storage()
        .refresh_chat_list_row(&viewer, &f.group_hex(), &classifier)
        .unwrap();
    f.projection_event(&viewer, &f.group_hex());
    let deleted = next(&mut sub).await;
    assert_eq!(deleted.read_state.unread_mention_count, 2);
    let deleted_14 = deleted
        .presentation
        .messages
        .iter()
        .find(|m| m.message_id_hex == id(14))
        .expect("row 14 tombstone present");
    assert!(!deleted_14.mentions_viewer);

    drop(sub);
    f.close().await;
}

// The window must render retained local rows even when a live capture cannot
// run. This is the public first-open boundary, not just a SQL paging test.
// Only the quiet-retry preemption check uses the paused clock; SQLite opens use real time.
#[tokio::test(flavor = "current_thread")]
async fn cold_open_returns_stored_history_while_authority_is_not_ready() {
    let f = Fixture::new(200).await;
    f.store
        .app_storage()
        .refresh_chat_list_row(&f.account, &f.group_hex(), &|_, _| false)
        .unwrap();
    f.mode.store(1, Ordering::SeqCst);
    let started = std::time::Instant::now();
    tokio::time::pause();
    let paused_open = tokio::time::Instant::now();
    let result = f
        .runtime
        .open_conversation_window(
            "alice",
            &f.group,
            ConversationOpenQuery {
                target: ConversationOpenTarget::Latest,
                limit: 50,
            },
        )
        .await;
    let open_delay = paused_open.elapsed();
    tokio::time::resume();
    eprintln!(
        "cold local open: history=200 elapsed_ms={} virtual_ms={} completed={}",
        started.elapsed().as_millis(),
        open_delay.as_millis(),
        result.is_ok()
    );
    assert!(
        open_delay < Duration::from_millis(500),
        "stored messages must not wait for quiet retry or engine/relay readiness (elapsed={open_delay:?})"
    );
    let mut sub = result.expect("stored messages must not wait for engine/relay readiness");
    assert_eq!(sub.snapshot.page.page().messages.len(), 50);
    assert_eq!(ids(&sub.snapshot).last(), Some(&id(199)));
    assert!(!sub.snapshot.presentation.header.capabilities.can_send);
    assert!(sub.snapshot.presentation.header.epoch.is_none());
    let telemetry = f.runtime.shared.app_performance_telemetry();
    let sample = |op| {
        telemetry
            .snapshot()
            .runtime_operations
            .into_iter()
            .find(|s| s.operation == op)
            .unwrap()
    };
    assert_eq!(sample(RuntimeOp::ConversationOpen).successes, 1);
    assert_eq!(sample(RuntimeOp::ConversationAuthorityReady).in_flight, 1);
    assert_eq!(sample(RuntimeOp::ConversationSendReady).successes, 0);
    // Wait for the first authority attempt to settle into quiet retry, then
    // ensure local draft invalidation is not held behind that one-second timer.
    // Initial open does one local read (successes == 1); the first background
    // authority attempt runs capture_live (NotReady) then a second local read
    // before parking on its one-second quiet retry timer.
    timeout(Duration::from_secs(5), async {
        while sample(RuntimeOp::ConversationAuthorityAttempt).not_ready == 0
            || sample(RuntimeOp::ConversationLocalRead).successes < 2
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first authority attempt settles into quiet retry");
    let stale = ConversationWindowRevision {
        generation: format!("{}-sync", sub.snapshot.revision.generation),
        ..sub.snapshot.revision.clone()
    };
    assert!(matches!(
        sub.window_handle().return_to_latest(&stale).await,
        Err(ConversationWindowError::StaleWindow)
    ));
    let captures_before_draft = f.captures.load(Ordering::SeqCst);
    tokio::time::pause();
    let paused_start = tokio::time::Instant::now();
    f.draft("local update during catch-up");
    let local = next(&mut sub).await;
    let draft_delay = paused_start.elapsed();
    tokio::time::resume();
    assert!(
        draft_delay < Duration::from_millis(500),
        "local draft invalidation must fire before the one-second quiet retry timer (elapsed={draft_delay:?})"
    );
    assert_eq!(f.captures.load(Ordering::SeqCst), captures_before_draft);
    assert_eq!(
        local.draft.draft.as_ref().unwrap().content,
        "local update during catch-up"
    );
    assert!(local.presentation.header.epoch.is_none());
    f.mode.store(0, Ordering::SeqCst);
    let ready = next(&mut sub).await;
    assert!(ready.presentation.header.capabilities.can_send);
    assert!(ready.presentation.header.epoch.is_some());
    assert_eq!(ids(&ready), ids(&sub.snapshot));
    assert_eq!(sample(RuntimeOp::ConversationAuthorityReady).successes, 1);
    assert_eq!(sample(RuntimeOp::ConversationAuthorityReady).in_flight, 0);
    assert_eq!(sample(RuntimeOp::ConversationSendReady).successes, 1);
    assert!(sample(RuntimeOp::ConversationAuthorityAttempt).not_ready > 0);
    f.close().await;
}

/// An opening window waits only briefly for the worker before it shows what is
/// stored. A worker too busy to answer any request in that time still gives
/// the window its live state, so sending does not stay disabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_worker_that_reaches_every_request_late_still_enables_sending() {
    let f = Fixture::new(3).await;
    f.mode.store(6, Ordering::SeqCst);
    let mut sub = f
        .runtime
        .open_conversation_window("alice", &f.group, Default::default())
        .await
        .unwrap();
    assert!(!sub.snapshot.presentation.header.capabilities.can_send);
    let ready = next_where(&mut sub, |snapshot| {
        snapshot.presentation.header.epoch.is_some()
    })
    .await;
    assert!(ready.presentation.header.capabilities.can_send);
    assert_eq!(ids(&ready), ids(&sub.snapshot));
    drop(sub);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_capture_does_not_force_group_hydration() {
    let f = Fixture::new(200).await;
    let worker = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap();
    worker.shutdown().await;
    let plane = f.runtime.shared_services().relay_plane().clone();
    let mut client = f
        .app
        .local_client_with_relay_plane_and_hydration("alice", &plane, None, true, None)
        .await
        .unwrap();
    assert_eq!(
        client.runtime.session().unhydrated_group_ids(),
        vec![f.group.clone()]
    );
    let result = capture_conversation(
        &mut client,
        &f.group,
        Default::default(),
        &f.store
            .app_storage()
            .chat_presentation_version()
            .unwrap()
            .store_epoch,
    );
    assert!(matches!(result, Err(ConversationWindowError::NotReady)));
    assert_eq!(
        client.runtime.session().unhydrated_group_ids(),
        vec![f.group.clone()]
    );
    drop(client);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_checkpoints_are_query_scoped_coherent_and_released_on_close() {
    let f = Fixture::new(20).await;
    let worker = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap();
    worker.shutdown().await;
    let mut client = f.app.client("alice").await.unwrap();
    let query = ConversationWindowQuery {
        opening: ConversationOpenQuery {
            target: ConversationOpenTarget::Latest,
            limit: 5,
        },
        before_anchor: None,
    };
    let observer = Arc::new(SendCapture::new(
        f.group.clone(),
        f.store
            .app_storage()
            .chat_presentation_version()
            .unwrap()
            .store_epoch,
        query.clone(),
    ));
    client.register_conversation_capture(Some(Arc::downgrade(&observer)));
    client.register_conversation_capture(Some(Arc::downgrade(&observer)));
    assert_eq!(client.conversation_captures.len(), 1);
    client.publish_conversation_captures(&f.group);
    let captured = observer.take().unwrap();
    assert!(captured.authority.is_some());
    assert_eq!(captured.account.page.page().messages.len(), 5);

    client.publish_conversation_captures(&f.group);
    let (_, generation) = observer.checkpoint().unwrap();
    client.publish_conversation_captures(&f.group);
    observer.acknowledge(generation);
    assert!(
        observer.take().is_some(),
        "old presentation cannot clear a newer send"
    );

    let mut history = query.clone();
    history.opening.target = ConversationOpenTarget::Message(id(10));
    observer.set_query(&history);
    client.publish_conversation_captures(&f.group);
    assert!(observer.take().is_some());
    observer.set_query(&query);
    assert!(
        observer.take().is_some(),
        "matching tail query consumes checkpoint"
    );
    observer.set_query(&history);
    client.publish_conversation_captures(&f.group);
    history.opening.target = ConversationOpenTarget::Message(id(11));
    observer.set_query(&history);
    assert!(
        observer.take().is_none(),
        "another viewport cannot consume the tail capture"
    );
    observer.set_query(&query);
    assert!(
        observer.take().is_none(),
        "intermediate navigation invalidates the speculative tail capture"
    );

    let other_group = client
        .create_group("unrelated window", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    f.store
        .app_storage()
        .refresh_chat_list_row(&f.account, &hex::encode(other_group.as_slice()), &|_, _| {
            false
        })
        .unwrap();
    let other = Arc::new(SendCapture::new(
        other_group.clone(),
        f.store
            .app_storage()
            .chat_presentation_version()
            .unwrap()
            .store_epoch,
        query.clone(),
    ));
    client.register_conversation_capture(Some(Arc::downgrade(&other)));
    client.publish_conversation_captures(&f.group);
    assert!(
        other.take().is_none(),
        "sending must not recapture unrelated groups"
    );
    client.publish_conversation_captures(&other_group);
    assert!(
        other.take().is_some(),
        "the unrelated window is a valid registered capture"
    );
    drop(other);

    // A viewport change invalidates the previous capture, including a change
    // that fails to resolve. It must not fall back to the previous viewport.
    client.publish_conversation_captures(&f.group);
    let mut missing = query.clone();
    missing.opening.target = ConversationOpenTarget::Message("ff".repeat(32));
    observer.set_query(&missing);
    assert!(observer.take().is_none());
    client.publish_conversation_captures(&f.group);
    assert!(observer.take().is_none());
    observer.set_query(&query);
    f.app
        .set_group_self_membership("alice", &f.group_hex(), crate::SelfMembership::Removed)
        .unwrap();
    client.publish_conversation_captures(&f.group);
    let captured = observer.take().unwrap();
    assert_eq!(
        captured.account.presentation_input.self_membership,
        crate::SelfMembership::Removed
    );
    assert!(captured.authority.is_some());
    client.publish_conversation_captures(&f.group);
    client.register_conversation_capture(Some(Arc::downgrade(&observer)));
    assert!(
        observer.take().is_none(),
        "normal reads supersede earlier checkpoints"
    );
    let weak = Arc::downgrade(&observer);
    drop(observer);
    client.publish_conversation_captures(&f.group);
    assert!(weak.upgrade().is_none());
    assert!(client.conversation_captures.is_empty());
    drop(client);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_window_hints_its_groups_recovery_routes() {
    let f = Fixture::new(1).await;
    let worker = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap();
    worker.shutdown().await;
    let mut client = f.app.client("alice").await.unwrap();
    let group = f.group.as_slice().to_vec();
    let hinted = |client: &AppClient| {
        let routes: Vec<_> = client
            .recovery_runner_routes()
            .into_iter()
            .filter(|route| route.group_id.as_ref() == Some(&group))
            .collect();
        assert!(!routes.is_empty(), "the group has a route");
        routes.iter().all(|route| route.window)
    };
    assert!(!hinted(&client));

    let capture = Arc::new(SendCapture::new(
        f.group.clone(),
        f.store
            .app_storage()
            .chat_presentation_version()
            .unwrap()
            .store_epoch,
        ConversationWindowQuery {
            opening: ConversationOpenQuery {
                target: ConversationOpenTarget::Latest,
                limit: 5,
            },
            before_anchor: None,
        },
    ));
    client.register_conversation_capture(Some(Arc::downgrade(&capture)));
    assert!(hinted(&client));
    drop(capture);
    assert!(!hinted(&client), "a closed window hints nothing");
    drop(client);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_older_than_drained_draft_invalidation_is_followed_by_a_fresh_read() {
    let f = Fixture::new(5).await;
    let (initial, worker, query, epoch) = f.latest_window(5).await;
    let (respond, response) = ReadReply::unobserved();
    worker
        .send(
            MessagingCommand::CaptureConversation {
                queued: None,
                group_id: f.group.clone(),
                query: Box::new(query.clone()),
                store_epoch: epoch.clone(),
                observer: None,
                respond,
            }
            .into(),
        )
        .await
        .unwrap();
    let checkpoint = response.await.unwrap().unwrap();
    let capture = Arc::new(SendCapture::new(
        f.group.clone(),
        epoch.clone(),
        query.clone(),
    ));
    capture.state.lock().unwrap().pending = Some(checkpoint);
    let (reader, sources) = f.reader_and_sources(
        worker,
        epoch,
        f.runtime.shared.observer.performance().clone(),
        capture,
    );
    let resets = f.app.inner.presentation_signals.account_resets.subscribe();
    // Deliberately enqueue this between the checkpoint and run's first drain.
    // No subsequent invalidation or send completion will rescue a stale read.
    f.draft("written after checkpoint");
    let (commands, command_rx) = mpsc::channel(8);
    let (updates, mut changes) = watch::channel(Ok(initial.clone()));
    let actor = tokio::spawn(run(
        reader,
        query,
        initial,
        sources,
        resets,
        command_rx,
        updates,
        tokio_util::sync::CancellationToken::new(),
    ));
    let updated = timeout(Duration::from_secs(3), async {
        loop {
            changes.changed().await.unwrap();
            let snapshot = changes.borrow_and_update().clone().unwrap();
            if snapshot
                .draft
                .draft
                .as_ref()
                .is_some_and(|draft| draft.content == "written after checkpoint")
            {
                return snapshot;
            }
        }
    })
    .await;
    drop(commands);
    drop(changes);
    actor.await.unwrap();
    f.close().await;
    assert!(
        updated.is_ok(),
        "a checkpoint must not swallow a later draft invalidation"
    );
}

// Only the held-capture quiet checks use the paused clock; fixture reads use real time.
#[tokio::test(flavor = "current_thread")]
async fn busy_live_window_keeps_complete_snapshot_until_coherent_membership_update() {
    let f = Fixture::new(8).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    assert!(sub.snapshot.presentation.header.capabilities.can_send);
    f.mode.store(5, Ordering::SeqCst);
    let handle = sub.window_handle();
    let revision = sub.snapshot.revision.clone();
    let mut read = tokio::spawn(async move { handle.return_to_latest(&revision).await });
    timeout(Duration::from_secs(5), f.captured.notified())
        .await
        .unwrap();
    f.app
        .set_group_self_membership("alice", &f.group_hex(), crate::SelfMembership::Removed)
        .unwrap();
    tokio::time::pause();
    assert!(
        timeout(Duration::from_millis(100), &mut read)
            .await
            .is_err()
    );
    // A delayed live capture must not publish either downgraded permissions
    // or fresh membership combined with the old live authority.
    assert!(
        timeout(Duration::from_millis(100), sub.recv())
            .await
            .is_err()
    );
    tokio::time::resume();
    f.mode.store(0, Ordering::SeqCst);
    f.release.notify_one();
    let updated = timeout(Duration::from_secs(5), read)
        .await
        .expect("live capture finishes once released")
        .unwrap()
        .unwrap();
    assert!(updated.presentation.header.epoch.is_some());
    assert!(!updated.presentation.header.capabilities.can_send);
    assert_eq!(
        updated.presentation.header.capabilities.participation,
        crate::conversation_presentation::ConversationParticipation::Removed
    );
    let streamed = next(&mut sub).await;
    assert_eq!(streamed.revision.sequence, updated.revision.sequence);
    assert!(!streamed.presentation.header.capabilities.can_send);
    f.close().await;
}

// Only the quiet NotReady/retry timers use the paused clock; fixture reads use real time.
#[tokio::test(flavor = "current_thread")]
async fn busy_live_window_does_not_disable_composer() {
    let f = Fixture::new(8).await;
    let mut sub = f.open(ConversationOpenTarget::Latest, 5).await;
    tokio::time::pause();
    f.mode.store(1, Ordering::SeqCst);
    f.draft("changed while sync is busy");
    f.signal(); // a draft alone needs no capture
    assert!(
        timeout(Duration::from_millis(150), sub.recv())
            .await
            .is_err()
    );
    assert!(sub.snapshot.presentation.header.capabilities.can_send);
    f.mode.store(2, Ordering::SeqCst);
    assert!(
        matches!(
            timeout(Duration::from_secs(3), sub.recv()).await.unwrap(),
            Err(ConversationWindowError::App(_))
        ),
        "quiet NotReady must not hide a later storage failure"
    );
    tokio::time::resume();
    f.mode.store(0, Ordering::SeqCst);
    let updated = next(&mut sub).await;
    assert!(updated.presentation.header.capabilities.can_send);
    assert!(updated.presentation.header.epoch.is_some());
    assert_eq!(
        updated.draft.draft.as_ref().unwrap().content,
        "changed while sync is busy"
    );
    f.close().await;
}

// Only the tearing-down quiet retry check uses the paused clock; opens use real time.
#[tokio::test(flavor = "current_thread")]
async fn transient_worker_acquisition_failure_retries_without_closing_local_window() {
    let f = Fixture::new(8).await;
    let worker = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap();
    worker.shutdown().await;
    f.runtime
        .accounts
        .set_account_tearing_down(&f.account, true);
    let mut sub = f
        .runtime
        .open_conversation_window(
            "alice",
            &f.group,
            ConversationOpenQuery {
                target: ConversationOpenTarget::Latest,
                limit: 5,
            },
        )
        .await
        .unwrap();
    // Reconcile deliberately cannot start this account yet. That temporary
    // missing-worker result must not become a terminal stream error.
    tokio::time::pause();
    assert!(
        timeout(Duration::from_millis(150), sub.recv())
            .await
            .is_err()
    );
    tokio::time::resume();
    f.draft("still usable locally");
    let local = next(&mut sub).await;
    assert!(local.presentation.header.epoch.is_none());
    assert_eq!(
        local.draft.draft.as_ref().unwrap().content,
        "still usable locally"
    );
    f.runtime
        .accounts
        .set_account_tearing_down(&f.account, false);
    let live = next(&mut sub).await;
    assert!(live.presentation.header.epoch.is_some());
    assert!(live.presentation.header.capabilities.can_send);
    f.close().await;
}

// Only the held-teardown shutdown check uses the paused clock; opens use real time.
#[tokio::test(flavor = "current_thread")]
async fn closing_window_cannot_abandon_reconcile_worker_teardown() {
    let f = Fixture::new(8).await;
    // A missing requested worker forces reconciliation of the stale worker.
    f.runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap()
        .shutdown()
        .await;
    let (commands, _rx) = crate::runtime::test_worker_channel(8);
    let (shutdown, stopping) = oneshot::channel();
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered_task = entered.clone();
    let release_task = release.clone();
    let handle = tokio::spawn(async move {
        let _ = stopping.await;
        entered_task.notify_one();
        release_task.notified().await;
    });
    f.runtime.accounts.workers.lock().await.insert(
        "stale account".into(),
        ManagedAccountWorker {
            ready: true,
            handle,
            commands,
            shutdown,
            media_admission: Arc::new(Semaphore::new(1)),
            unit: Default::default(),
            read_state: Default::default(),
            relay_checks: tokio::sync::watch::channel(Default::default()).1,
            tasks: Default::default(),
        },
    );
    let mut sub = timeout(
        Duration::from_secs(5),
        f.runtime.open_conversation_window(
            "alice",
            &f.group,
            ConversationOpenQuery {
                target: ConversationOpenTarget::Latest,
                limit: 5,
            },
        ),
    )
    .await
    .expect("local open must not wait for stale worker teardown")
    .unwrap();
    timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    // Reconcile is awaiting stale-worker teardown inside worker_transactions.
    // Local invalidations must stay usable while that lifecycle work progresses.
    f.draft("local during worker teardown");
    let local = next(&mut sub).await;
    assert!(local.presentation.header.epoch.is_none());
    assert_eq!(
        local.draft.draft.as_ref().unwrap().content,
        "local during worker teardown"
    );
    drop(sub);
    let runtime = f.runtime.clone();
    tokio::time::pause();
    let mut closing = tokio::spawn(async move { runtime.shutdown_and_close().await });
    assert!(
        timeout(Duration::from_millis(150), &mut closing)
            .await
            .is_err(),
        "shutdown must still own the stale worker until its teardown finishes"
    );
    tokio::time::resume();
    release.notify_one();
    timeout(Duration::from_secs(10), closing)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

// Only the queue-capacity wait and closure checks use the paused clock; opens/presents use real time.
#[tokio::test(flavor = "current_thread")]
async fn live_window_waits_for_queue_capacity_without_a_display_retry_delay() {
    let f = Fixture::new(8).await;
    let sub = f.open(ConversationOpenTarget::Latest, 5).await;
    let sender = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .get(&f.account)
        .unwrap()
        .commands
        .clone();
    let permits = sender.reserve_many(8).await.unwrap();
    let handle = sub.window_handle();
    let revision = sub.snapshot.revision.clone();
    let captures_before_release = f.captures.load(Ordering::SeqCst);
    tokio::time::pause();
    let mut read = tokio::spawn(async move { handle.return_to_latest(&revision).await });
    assert!(
        timeout(Duration::from_millis(100), &mut read)
            .await
            .is_err(),
        "an established window must retain its queued capture beyond the display budget"
    );
    f.add(8);
    f.draft("stored while command queue was full");
    let released_at = tokio::time::Instant::now();
    drop(permits);
    f.wait_captures(captures_before_release + 1).await;
    let dispatch_delay = released_at.elapsed();
    tokio::time::resume();
    assert!(
        dispatch_delay < Duration::from_millis(500),
        "freeing queue capacity must dispatch the queued capture without a retry delay (elapsed={dispatch_delay:?})"
    );
    let updated = timeout(Duration::from_secs(5), read)
        .await
        .expect("queued capture finishes once queue capacity frees")
        .unwrap()
        .unwrap();
    assert!(updated.presentation.header.capabilities.can_send);
    assert!(updated.presentation.header.epoch.is_some());
    assert_eq!(ids(&updated).last(), Some(&id(8)));
    assert_eq!(
        updated.draft.draft.as_ref().unwrap().content,
        "stored while command queue was full"
    );

    // Waiting for capacity is still interrupted by window closure, even if
    // an outstanding command clone keeps its own channel alive.
    let permits = sender.reserve_many(8).await.unwrap();
    let handle = sub.window_handle();
    tokio::time::pause();
    let mut closing_read =
        tokio::spawn(async move { handle.return_to_latest(&updated.revision).await });
    assert!(
        timeout(Duration::from_millis(100), &mut closing_read)
            .await
            .is_err()
    );
    drop(sub);
    assert!(matches!(
        timeout(Duration::from_millis(500), closing_read)
            .await
            .unwrap()
            .unwrap(),
        Err(ConversationWindowError::Closed)
    ));
    tokio::time::resume();
    drop(permits);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn avatar_identity_sidecar_tracks_local_bytes_without_new_timeline_activity() {
    let f = Fixture::new(2).await;
    let member = "bb".repeat(32);
    let mut record = f.app.directory().empty_directory_record_for_test(&member);
    record.profile = Some(crate::UserProfileMetadata {
        picture: Some("https://example.com/avatar.png".into()),
        created_at: 42,
        ..Default::default()
    });
    f.app
        .directory()
        .save_directory_entry_for_test(&record)
        .unwrap();
    let mut sub = f.open(ConversationOpenTarget::Latest, 2).await;
    let asset = sub.snapshot.presentation.identities[&member]
        .avatar_asset
        .clone()
        .unwrap();
    assert!(asset.reference.is_none());
    let requested = f
        .runtime
        .request_avatar_assets("alice", vec![asset.target])
        .await
        .unwrap();
    let reference = requested[0].reference.clone().unwrap();
    let image =
        storage_sqlite::AvatarImage::new(vec![1; 8], storage_sqlite::AvatarImageFormat::Png, 1, 1)
            .unwrap();
    f.store
        .app_storage()
        .publish_avatar(&reference, 0, &image, None)
        .unwrap();
    for _ in 0..100 {
        let _ = f
            .app
            .inner
            .presentation_signals
            .avatars
            .send("alice".into());
    }
    // The avatar request may publish its own refresh before the bytes land.
    let update = next_where(&mut sub, |w| {
        w.presentation.identities[&member]
            .avatar_asset
            .as_ref()
            .unwrap()
            .status
            .availability
            == storage_sqlite::AvatarAvailability::Ready
    })
    .await;
    assert_eq!(update.page.page(), sub.snapshot.page.page());
    let bytes = f
        .runtime
        .read_avatar_assets("alice", vec![reference.clone()], 8)
        .await
        .unwrap();
    assert_eq!(bytes[0].result.image, Some(image));
    f.runtime.clear_avatar_cache("alice").await.unwrap();
    next_where(&mut sub, |w| {
        w.presentation.identities[&member]
            .avatar_asset
            .as_ref()
            .unwrap()
            .reference
            .is_none()
    })
    .await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_a_cold_window_accounts_for_unfinished_readiness() {
    let f = Fixture::new(1).await;
    f.mode.store(1, Ordering::SeqCst);
    let sub = f
        .runtime
        .open_conversation_window("alice", &f.group, ConversationOpenQuery::default())
        .await
        .unwrap();
    let handle = sub.window_handle();
    let revision = sub.snapshot.revision.clone();
    let telemetry = f.runtime.shared.app_performance_telemetry();
    drop(sub);
    assert!(matches!(
        timeout(Duration::from_secs(2), handle.return_to_latest(&revision))
            .await
            .unwrap(),
        Err(ConversationWindowError::Closed)
    ));
    // The actor closes commands as it exits; allow its remaining fields to drop.
    timeout(Duration::from_secs(2), async {
        loop {
            let snapshots = telemetry.snapshot().runtime_operations;
            if snapshots
                .iter()
                .filter(|s| {
                    matches!(
                        s.operation,
                        RuntimeOp::ConversationAuthorityReady | RuntimeOp::ConversationSendReady
                    )
                })
                .all(|s| s.in_flight == 0 && s.cancelled == 1 && s.successes == 0)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authoritative_removed_conversation_finishes_send_readiness_as_unavailable() {
    let f = Fixture::new(1).await;
    f.app
        .set_group_self_membership("alice", &f.group_hex(), crate::SelfMembership::Removed)
        .unwrap();
    let sub = f.open(ConversationOpenTarget::Latest, 50).await;
    assert!(!sub.snapshot.presentation.header.capabilities.can_send);
    let snapshot = f.runtime.shared.app_performance_telemetry().snapshot();
    let readiness = snapshot
        .runtime_operations
        .iter()
        .find(|s| s.operation == RuntimeOp::ConversationSendReady)
        .unwrap();
    assert_eq!(
        (
            readiness.started,
            readiness.not_ready,
            readiness.in_flight,
            readiness.successes
        ),
        (1, 1, 0, 0)
    );
    f.close().await;
}

#[test]
fn return_to_latest_reuses_checkpoint_when_background_presentation_is_cancelled() {
    // Occupy the only blocking thread after setup, so presentation suspends
    // after acquiring its at-tail checkpoint. No timing race or production hook.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let f = Fixture::new(5).await;
            let (initial, worker, query, epoch) = f.latest_window(5).await;
            f.draft("checkpoint composer");
            let (respond, response) = ReadReply::unobserved();
            worker
                .send(
                    MessagingCommand::CaptureConversation {
                        queued: None,
                        group_id: f.group.clone(),
                        query: Box::new(query.clone()),
                        store_epoch: epoch.clone(),
                        observer: None,
                        respond,
                    }
                    .into(),
                )
                .await
                .unwrap();
            let capture = Arc::new(SendCapture::new(
                f.group.clone(),
                epoch.clone(),
                query.clone(),
            ));
            capture.state.lock().unwrap().pending = Some(response.await.unwrap().unwrap());
            assert!(capture.state.lock().unwrap().latest.is_none());
            // Any fallback worker read stays blocked, like relay publication.
            f.mode.store(5, Ordering::SeqCst);
            let telemetry = f.runtime.shared.observer.performance().clone();
            let (reader, sources) =
                f.reader_and_sources(worker, epoch, telemetry.clone(), capture.clone());
            let resets = f.app.inner.presentation_signals.account_resets.subscribe();
            let (commands, command_rx) = mpsc::channel(8);
            let (updates, changes) = watch::channel(Ok(initial.clone()));
            let (entered, blocked) = oneshot::channel();
            let (release, hold) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                let _ = hold.recv();
            });
            blocked.await.unwrap();
            let actor = tokio::spawn(run(
                reader,
                query,
                initial.clone(),
                sources,
                resets,
                command_rx,
                updates,
                tokio_util::sync::CancellationToken::new(),
            ));
            timeout(Duration::from_secs(10), async {
                loop {
                    if telemetry
                        .snapshot()
                        .runtime_operations
                        .iter()
                        .any(|metric| {
                            metric.operation == RuntimeOp::ConversationPresentation
                                && metric.in_flight > 0
                        })
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let (reply, response) = oneshot::channel();
            commands
                .send(Command {
                    revision: initial.revision,
                    action: Action::Latest,
                    reply,
                })
                .await
                .unwrap();
            // Wait until run has cancelled the suspended background read and
            // begun presentation for the explicit Latest command.
            timeout(Duration::from_secs(10), async {
                loop {
                    if telemetry
                        .snapshot()
                        .runtime_operations
                        .iter()
                        .any(|metric| {
                            metric.operation == RuntimeOp::ConversationPresentation
                                && metric.cancelled > 0
                        })
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            release.send(()).unwrap();
            blocker.await.unwrap();
            let result = timeout(Duration::from_secs(10), response).await;
            drop(commands);
            drop(changes);
            actor.await.unwrap();
            f.close().await;
            let snapshot = result
                .expect("Latest waited for a worker read")
                .unwrap()
                .unwrap();
            assert_eq!(snapshot.draft.draft.unwrap().content, "checkpoint composer");
            assert!(
                capture.checkpoint().is_none(),
                "completed presentation consumes its checkpoint"
            );
        });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "workstation capture-cost diagnostic; not a device latency threshold"]
async fn send_checkpoint_capture_cost() {
    let f = Fixture::new(200).await;
    let worker = f
        .runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap();
    worker.shutdown().await;
    let mut client = f.app.client("alice").await.unwrap();
    let epoch = f
        .store
        .app_storage()
        .chat_presentation_version()
        .unwrap()
        .store_epoch;
    for (label, target) in [
        ("tail", ConversationOpenTarget::Latest),
        ("history", ConversationOpenTarget::Message(id(50))),
    ] {
        let query = ConversationWindowQuery {
            opening: ConversationOpenQuery { target, limit: 50 },
            before_anchor: None,
        };
        let observer = Arc::new(SendCapture::new(
            f.group.clone(),
            epoch.clone(),
            query.clone(),
        ));
        client.register_conversation_capture(Some(Arc::downgrade(&observer)));
        let mut baseline = Vec::new();
        let mut checkpoint = Vec::new();
        for trial in 0..105 {
            let start = std::time::Instant::now();
            let captured =
                capture_conversation(&mut client, &f.group, query.clone(), &epoch).unwrap();
            let single_us = start.elapsed().as_micros();
            drop(captured);
            let start = std::time::Instant::now();
            client.publish_conversation_captures(&f.group);
            let publish_us = start.elapsed().as_micros();
            assert!(observer.take().is_some());
            if trial >= 5 {
                baseline.push(single_us);
                checkpoint.push(publish_us);
            }
        }
        baseline.sort_unstable();
        checkpoint.sort_unstable();
        eprintln!(
            "{label}: single capture p50/p95={}/{} us; send checkpoints p50/p95={}/{} us",
            baseline[49], baseline[94], checkpoint[49], checkpoint[94]
        );
    }
    drop(client);
    f.close().await;
}

/// Progress uses current engine authority, repairs only keyed local read state,
/// and refuses another store generation or a session whose authority is cold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publication_checkpoint_refreshes_epoch_and_dirty_rows_without_reviving_authority() {
    let f = Fixture::new(1).await;
    f.runtime
        .accounts
        .workers
        .lock()
        .await
        .remove(&f.account)
        .unwrap()
        .shutdown()
        .await;
    let mut client = f.app.client("alice").await.unwrap();
    let query = ConversationWindowQuery::default();
    let store_epoch = f
        .store
        .app_storage()
        .chat_presentation_version()
        .unwrap()
        .store_epoch;
    let observer = Arc::new(SendCapture::new(
        f.group.clone(),
        store_epoch.clone(),
        query.clone(),
    ));
    let observers = vec![Arc::downgrade(&observer)];
    publish_conversation_captures_from_session(
        &observers,
        client.runtime.group_authority_view(),
        &f.app,
        "alice",
        &f.group,
    );
    let old_epoch = observer.take().unwrap().authority.unwrap().facts.epoch;
    client
        .update_group_profile(&f.group, Some("new epoch"), None)
        .await
        .unwrap();
    let current_epoch = client
        .runtime
        .session()
        .group_authority(&f.group)
        .unwrap()
        .facts
        .epoch;
    assert!(current_epoch > old_epoch);
    // Direct source insertion dirties the read projection without going through
    // the app's normal refresh. The checkpoint owns exactly the same repair as
    // a regular coherent window read, outside its immutable snapshot.
    f.add(2);
    assert!(matches!(
        f.store
            .app_storage()
            .conversation_account_snapshot(&f.group_hex(), query.clone()),
        Err(ConversationOpenError::ReadStateNotReady)
    ));
    publish_conversation_captures_from_session(
        &observers,
        client.runtime.group_authority_view(),
        &f.app,
        "alice",
        &f.group,
    );
    let captured = observer
        .take()
        .expect("dirty projection is repaired at the live boundary");
    assert_eq!(captured.authority.unwrap().facts.epoch, current_epoch);
    assert!(
        captured
            .account
            .page
            .page()
            .messages
            .iter()
            .any(|row| row.message_id_hex == id(2))
    );
    f.app
        .set_group_self_membership("alice", &f.group_hex(), crate::SelfMembership::Removed)
        .unwrap();
    publish_conversation_captures_from_session(
        &observers,
        client.runtime.group_authority_view(),
        &f.app,
        "alice",
        &f.group,
    );
    assert_eq!(
        observer
            .take()
            .unwrap()
            .account
            .presentation_input
            .self_membership,
        crate::SelfMembership::Removed
    );
    let wrong_store = Arc::new(SendCapture::new(
        f.group.clone(),
        vec![0xff; store_epoch.len() + 1],
        query.clone(),
    ));
    publish_conversation_captures_from_session(
        &[Arc::downgrade(&wrong_store)],
        client.runtime.group_authority_view(),
        &f.app,
        "alice",
        &f.group,
    );
    assert!(wrong_store.take().is_none());
    drop(client);
    let cold = f
        .app
        .local_client_with_relay_plane_and_hydration(
            "alice",
            &f.app.inner.relay_plane,
            None,
            true,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        cold.runtime.session().group_authority(&f.group),
        Err(marmot_session::SessionError::Engine(
            cgka_traits::EngineError::GroupNotHydrated(_)
        ))
    ));
    f.add(3);
    publish_conversation_captures_from_session(
        &observers,
        cold.runtime.group_authority_view(),
        &f.app,
        "alice",
        &f.group,
    );
    assert!(
        observer.take().is_none(),
        "cold authority cannot reuse the preceding live capture"
    );
    assert!(
        matches!(
            f.store
                .app_storage()
                .conversation_account_snapshot(&f.group_hex(), query),
            Err(ConversationOpenError::ReadStateNotReady)
        ),
        "cold capture must not even repair the projection or hydrate the engine"
    );
    drop(cold);
    f.close().await;
}

/// Exercise the production actor with a continuously ready checkpoint watch,
/// so timer postponement cannot be mistaken for a slow producer or relay.
async fn assert_hot_checkpoints_do_not_postpone_refresh(prior_not_ready: bool) {
    let f = Fixture::new(5).await;
    let (initial, worker, query, epoch) = f.latest_window(50).await;
    f.add(99);
    let (respond, response) = ReadReply::unobserved();
    worker
        .send(
            MessagingCommand::CaptureConversation {
                queued: None,
                group_id: f.group.clone(),
                query: Box::new(query.clone()),
                store_epoch: epoch.clone(),
                observer: None,
                respond,
            }
            .into(),
        )
        .await
        .unwrap();
    let checkpoint = response.await.unwrap().unwrap();
    assert!(checkpoint.authority.is_some());
    assert!(
        checkpoint
            .account
            .page
            .page()
            .messages
            .iter()
            .any(|row| row.message_id_hex == id(99))
    );
    assert!(
        !initial
            .page
            .page()
            .messages
            .iter()
            .any(|row| row.message_id_hex == id(99))
    );
    let capture = Arc::new(SendCapture::new(
        f.group.clone(),
        epoch.clone(),
        query.clone(),
    ));
    let telemetry = f.runtime.shared.observer.performance().clone();
    let not_ready_count = || {
        telemetry
            .snapshot()
            .runtime_operations
            .iter()
            .find(|sample| sample.operation == RuntimeOp::ConversationCaptureQueue)
            .unwrap()
            .not_ready
    };
    let before_not_ready = not_ready_count();
    f.mode.store(1, Ordering::SeqCst);
    let (reader, sources) = f.reader_and_sources(worker, epoch, telemetry.clone(), capture.clone());
    let resets = f.app.inner.presentation_signals.account_resets.subscribe();
    let (commands, command_rx) = mpsc::channel(8);
    let (updates, mut changes) = watch::channel(Ok(initial.clone()));
    let actor = tokio::spawn(run(
        reader,
        query,
        initial,
        sources,
        resets,
        command_rx,
        updates,
        tokio_util::sync::CancellationToken::new(),
    ));
    if prior_not_ready {
        timeout(Duration::from_secs(3), async {
            while not_ready_count() == before_not_ready {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the actor must receive NotReady before checkpoint production");
        // A quiet unavailable owner must not turn into a busy read loop.
        let captures = f.captures.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(f.captures.load(Ordering::SeqCst), captures);
    }
    let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let produced = Arc::new(AtomicUsize::new(0));
    let producer_stop = stopping.clone();
    let producer_count = produced.clone();
    let producer = tokio::spawn(async move {
        while !producer_stop.load(Ordering::SeqCst) {
            // Follow the real producer's bounded replacement and generation
            // contract; authority/account rows came from one production read.
            {
                let mut state = capture.state.lock().unwrap();
                state.generation += 1;
                state.pending = Some(checkpoint.clone());
                state.latest = None;
            }
            capture.changed.send_replace(());
            producer_count.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
        }
    });
    // On a multi-thread runtime the refresh can land within a few checkpoints,
    // so make the watch hot before observing rather than counting afterwards.
    timeout(Duration::from_secs(2), async {
        while produced.load(Ordering::SeqCst) <= 100 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the checkpoint watch is hot before the refresh is observed");
    let observed = timeout(Duration::from_millis(250), async {
        loop {
            changes.changed().await.unwrap();
            let snapshot = changes.borrow_and_update().clone().unwrap();
            if snapshot
                .page
                .page()
                .messages
                .iter()
                .any(|row| row.message_id_hex == id(99))
            {
                break snapshot;
            }
        }
    })
    .await;
    stopping.store(true, Ordering::SeqCst);
    producer.await.unwrap();
    drop(commands);
    drop(changes);
    actor.await.unwrap();
    f.close().await;
    let observed = observed
        .expect("a continuing checkpoint producer must not postpone a ready refresh until quiet");
    assert!(observed.presentation.header.epoch.is_some());
    assert!(observed.presentation.header.capabilities.can_send);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_checkpoints_do_not_postpone_not_ready_retry() {
    assert_hot_checkpoints_do_not_postpone_refresh(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_checkpoints_do_not_postpone_normal_refresh() {
    assert_hot_checkpoints_do_not_postpone_refresh(false).await;
}

/// A stale `Member` row reads as `DeviceRemoved` when the removed copy still
/// lists the account, and as `Removed` when it does not (mdk#2628 D62).
#[test]
fn a_stale_member_row_reads_a_device_removal_apart_from_an_account_removal() {
    let snapshot = |is_member, account_listed, removed| GroupAuthoritySnapshot {
        facts: cgka_engine::group_authority::GroupAuthorityFacts {
            epoch: cgka_traits::EpochId(2),
            member_count: 2,
            is_member,
            account_listed,
            is_admin: false,
            admin_count: 0,
            removed,
            unrecoverable: false,
            disbanded: false,
            reinitialized: false,
            disbanding_enabled: false,
            has_disbanding_blockers: false,
        },
        lifecycle: cgka_traits::GroupLifecycleState::Stable,
        disbanding: false,
    };
    for (is_member, account_listed, removed, expected) in [
        (true, true, false, None),
        (
            false,
            true,
            true,
            Some(crate::SelfMembership::DeviceRemoved),
        ),
        (false, false, true, Some(crate::SelfMembership::Removed)),
        (false, false, false, Some(crate::SelfMembership::Removed)),
    ] {
        assert_eq!(
            stale_member_departure(&snapshot(is_member, account_listed, removed)),
            expected
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_and_group_state_reads_bypass_held_rw_and_record_ro_wait_telemetry() {
    use cgka_traits::storage::{LeaveRequest, LeaveRequestStorage};

    let relay = Arc::new(crate::tests::ScriptedPushRelayClient::default());
    let bob_dir = tempfile::tempdir().unwrap();
    let bob = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let bob_app = MarmotApp::with_relay(bob_dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let mut bob_client = bob_app.client("bob").await.unwrap();
    bob_client.publish_key_package().await.unwrap();
    drop(bob_client);

    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app =
        MarmotApp::with_relay(dir.path(), "wss://relay.example").with_test_relay_client(relay);
    let mut client = app.client("alice").await.unwrap();
    let group = client
        .create_group("", &[bob.account_id_hex.as_str()])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    drop(client);

    let group_hex = hex::encode(group.as_slice());
    let peer = bob.account_id_hex;
    let store = app.account_storage("alice").unwrap();
    let app_storage = store.app_storage();
    app_storage
        .set_chat_presentation_members(&group_hex, &[account.account_id_hex.clone(), peer.clone()])
        .unwrap();
    // Cache a peer profile with a remote picture URL so conversation_window_presentation
    // exercises both `is_user_blocked(peer)` and `avatar_target_presentations` with a real URL.
    let mut record = app.directory().empty_directory_record_for_test(&peer);
    record.profile = Some(crate::UserProfileMetadata {
        display_name: Some("Bob".to_owned()),
        picture: Some("https://cdn.example/bob.png".to_owned()),
        created_at: 10,
        ..Default::default()
    });
    app.directory()
        .save_directory_entry_for_test(&record)
        .unwrap();
    app_storage
        .record_app_event(&StoredAppEvent {
            group_id_hex: group_hex.clone(),
            message_id_hex: id(1),
            source_message_id_hex: None,
            source_epoch: Some(1),
            direction: "received".to_owned(),
            sender: peer.clone(),
            plaintext: "hello from catch-up".to_owned(),
            kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            recorded_at: 100,
            received_at: 100,
            origin_commit_id: None,
            moderation_grant: false,
        })
        .unwrap();
    app_storage
        .refresh_chat_list_row(
            &account.account_id_hex,
            &group_hex,
            &MarmotApp::chat_list_mention_classifier(&account.account_id_hex),
        )
        .unwrap();
    store
        .put_leave_request(&LeaveRequest {
            group_id: group.clone(),
            requested_at_ms: 777,
            last_proposed_epoch: None,
            blocked: None,
        })
        .unwrap();

    // Start the real runtime so `install_storage_telemetry` attaches to the account DB.
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.start().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    // Warm the in-memory `ensure_account_state` cache as normal post-startup opens do.
    assert!(app.group("alice", &group_hex).unwrap().is_some());

    let completed = |op: RuntimeOp| -> u64 {
        runtime
            .shared
            .app_performance_telemetry()
            .snapshot()
            .runtime_operations
            .into_iter()
            .find(|sample| sample.operation == op)
            .expect("operation present in snapshot")
            .completed
    };

    // Hold an active RW write transaction on a background thread (simulating catch-up writes).
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let writer_app = store.app_storage();
    let writer_group = group_hex.clone();
    let writer = std::thread::spawn(move || {
        writer_app
            .with_transaction(|| -> cgka_traits::storage::StorageResult<()> {
                writer_app
                    .set_group_self_membership(&writer_group, crate::SelfMembership::Member)?;
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(10));
                Ok(())
            })
            .unwrap();
    });
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("RW transaction did not start");

    let before_ro = completed(RuntimeOp::StorageReadOnlyConnectionWait);
    let before_rw = completed(RuntimeOp::StorageConnectionWait);

    // Both conversation open (local_read + presentation) and subscribe_group_state
    // must complete immediately via the WAL read-only companion while RW is held.
    let window = timeout(
        Duration::from_secs(5),
        runtime.open_conversation_window("alice", &group, ConversationOpenQuery::default()),
    )
    .await
    .expect("open_conversation_window blocked behind active RW transaction")
    .unwrap();
    let group_sub = timeout(
        Duration::from_secs(5),
        runtime.subscribe_group_state("alice", &group_hex),
    )
    .await
    .expect("subscribe_group_state blocked behind active RW transaction")
    .unwrap();

    let after_ro = completed(RuntimeOp::StorageReadOnlyConnectionWait);
    let after_rw = completed(RuntimeOp::StorageConnectionWait);

    let _ = release_tx.send(());
    writer.join().unwrap();

    assert_eq!(window.snapshot.page.page().messages.len(), 1);
    assert!(window.snapshot.presentation.header.avatar_asset.is_some());
    assert_eq!(group_sub.snapshot.group_id_hex, group_hex);
    assert_eq!(group_sub.snapshot.leave_requested_at_ms, Some(777));
    assert!(
        after_ro >= before_ro + 5,
        "expected >= 5 WAL RO companion waits during open + subscribe_group_state, got {} -> {}",
        before_ro,
        after_ro
    );
    assert_eq!(
        after_rw, before_rw,
        "open_conversation_window and subscribe_group_state must not wait on RW connection"
    );
    assert!(completed(RuntimeOp::ConversationLocalRead) >= 1);
    assert!(completed(RuntimeOp::ConversationPresentation) >= 1);

    // After releasing RW, an RW write records under StorageConnectionWait separately.
    store.clear_leave_request(&group).unwrap();
    assert!(
        completed(RuntimeOp::StorageConnectionWait) > after_rw,
        "RW writes must still record under StorageConnectionWait"
    );

    drop(window);
    drop(group_sub);
    runtime.shutdown_and_close().await.unwrap();
}

// Only the capped NotReady retry timers use the paused clock; fixture setup uses real time.
#[tokio::test(flavor = "current_thread")]
async fn open_conversation_window_retries_past_two_seconds_until_readable_before_deadline() {
    let f = Fixture::new(2).await;
    f.app
        .initialize_chat_read_state("alice", &f.group_hex())
        .unwrap();
    // Keep `chat_list_unread_ready_groups` cleared for the first 12 refresh
    // attempts (~2.2 s virtual time, past 2 seconds) and allow attempt 13 to
    // keep the ready marker. Under the native 30-second deadline, opening must
    // succeed instead of giving up early.
    let path = f.app.account_storage_path("alice");
    let keys = f.app.account_home().load_signing_keys("alice").unwrap();
    let key = f
        .app
        .sqlcipher_key("alice", &keys, &path, crate::SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&path);
    let fault_conn = rusqlite::Connection::open(&path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &fault_conn,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    fault_conn
        .execute_batch(
            "CREATE TABLE open_retry_audit (n INTEGER NOT NULL);
             DELETE FROM chat_list_unread_ready_groups;
             CREATE TRIGGER delay_ready_for_test
             AFTER INSERT ON chat_list_unread_ready_groups
             BEGIN
                 INSERT INTO open_retry_audit(n) VALUES (1);
                 DELETE FROM chat_list_unread_ready_groups
                 WHERE group_id_hex = NEW.group_id_hex
                   AND (SELECT COUNT(*) FROM open_retry_audit) <= 12;
             END;",
        )
        .unwrap();

    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let opened = timeout(
        Duration::from_secs(30),
        f.runtime.open_conversation_window(
            "alice",
            &f.group,
            ConversationOpenQuery {
                target: ConversationOpenTarget::Automatic,
                limit: 20,
            },
        ),
    )
    .await
    .expect("opening must recover before the 30-second deadline")
    .expect("opening must succeed once projection becomes readable after >2 s");
    let elapsed = start.elapsed();
    tokio::time::resume();

    assert!(
        elapsed >= Duration::from_millis(2_215) && elapsed < Duration::from_secs(5),
        "opening should recover after ~2.215 s of capped backoff, got {elapsed:?}"
    );
    let attempts: i64 = fault_conn
        .query_row("SELECT COUNT(*) FROM open_retry_audit", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        attempts, 13,
        "expected 12 NotReady retries plus 1 succeeding attempt"
    );
    assert_eq!(opened.snapshot.page.page().messages.len(), 2);
    drop(opened);
    drop(fault_conn);
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_local_repairs_dirty_unread_and_captures_atomically_in_one_transaction() {
    let f = Fixture::new(3).await;
    f.app
        .initialize_chat_read_state("alice", &f.group_hex())
        .unwrap();
    f.add(4);
    // Warm up cleanly first to measure the clean RO connection-wait baseline
    // for a single `Reader::read_local` call.
    f.store
        .app_storage()
        .refresh_chat_list_row(
            &f.account,
            &f.group_hex(),
            &MarmotApp::chat_list_mention_classifier(&f.account),
        )
        .unwrap();
    let epoch = f
        .store
        .app_storage()
        .chat_presentation_version()
        .unwrap()
        .store_epoch;
    let position = ConversationWindowQuery {
        opening: ConversationOpenQuery {
            target: ConversationOpenTarget::Automatic,
            limit: 20,
        },
        before_anchor: None,
    };
    let (_ready, worker) = watch::channel(None);
    let mut reader = Reader {
        telemetry: f.runtime.shared.observer.performance().clone(),
        authority_ready: None,
        send_ready: None,
        send_capture: Arc::new(SendCapture::new(
            f.group.clone(),
            epoch.clone(),
            position.clone(),
        )),
        app: f.app.clone(),
        label: "alice".to_owned(),
        account_id: f.account.clone(),
        group: f.group.clone(),
        store_epoch: epoch,
        worker,
    };
    let ro_waits = Arc::new(AtomicUsize::new(0));
    let rw_waits = Arc::new(AtomicUsize::new(0));
    let transactions = Arc::new(AtomicUsize::new(0));
    {
        let ro = ro_waits.clone();
        let rw = rw_waits.clone();
        let tx = transactions.clone();
        f.store
            .set_timing_observer(Some(Arc::new(
                move |operation, _duration, _success| match operation {
                    storage_sqlite::SqliteTimingOperation::ReadOnlyConnectionWait => {
                        ro.fetch_add(1, Ordering::SeqCst);
                    }
                    storage_sqlite::SqliteTimingOperation::ConnectionWait => {
                        rw.fetch_add(1, Ordering::SeqCst);
                    }
                    storage_sqlite::SqliteTimingOperation::Transaction => {
                        tx.fetch_add(1, Ordering::SeqCst);
                    }
                    storage_sqlite::SqliteTimingOperation::WriteBegin => {}
                },
            )));
    }
    let rev = |sequence: u64| ConversationWindowRevision {
        generation: "gen".to_owned(),
        sequence,
    };

    let ro_before_clean = ro_waits.load(Ordering::SeqCst);
    let rw_before_clean = rw_waits.load(Ordering::SeqCst);
    let tx_before_clean = transactions.load(Ordering::SeqCst);
    let clean_snap = reader.read_local(&position, rev(0)).await.unwrap();
    let ro_clean = ro_waits.load(Ordering::SeqCst) - ro_before_clean;
    let rw_clean = rw_waits.load(Ordering::SeqCst) - rw_before_clean;
    let tx_clean = transactions.load(Ordering::SeqCst) - tx_before_clean;
    assert!(ro_clean > 0, "clean read_local must observe RO waits");
    assert_eq!(rw_clean, 0, "clean read_local must not acquire RW lock");
    assert_eq!(
        tx_clean, 0,
        "clean read_local must not open a write transaction"
    );
    assert_eq!(clean_snap.read_state.unread_count, 1);

    // Dirty the unread projection with a new message: raw read-only snapshot
    // returns ReadStateNotReady.
    f.add(5);
    assert!(matches!(
        f.store
            .app_storage()
            .conversation_account_snapshot(&f.group_hex(), position.clone()),
        Err(ConversationOpenError::ReadStateNotReady)
    ));

    // Atomic refresh-plus-capture executes the initial RO probe (same RO wait
    // count as clean read_local) and then refreshes AND captures inside ONE RW
    // transaction — never issuing a second post-refresh RO snapshot read where
    // a concurrent ingest could interleave and re-dirty.
    let ro_before_dirty = ro_waits.load(Ordering::SeqCst);
    let rw_before_dirty = rw_waits.load(Ordering::SeqCst);
    let tx_before_dirty = transactions.load(Ordering::SeqCst);
    let dirty_snap = reader.read_local(&position, rev(1)).await.unwrap();
    let ro_dirty = ro_waits.load(Ordering::SeqCst) - ro_before_dirty;
    let rw_dirty = rw_waits.load(Ordering::SeqCst) - rw_before_dirty;
    let tx_dirty = transactions.load(Ordering::SeqCst) - tx_before_dirty;
    assert_eq!(
        ro_dirty, ro_clean,
        "atomic refresh-plus-capture must not perform an extra post-refresh RO snapshot read (clean={ro_clean}, dirty={ro_dirty})"
    );
    assert_eq!(
        tx_dirty, 1,
        "dirty read_local must refresh and capture in exactly one RW transaction (rw_waits={rw_dirty})"
    );
    assert!(rw_dirty >= 1, "dirty repair must acquire the RW connection");
    assert_eq!(dirty_snap.read_state.unread_count, 2);
    assert_eq!(
        dirty_snap.read_state.first_unread_message_id_hex.as_deref(),
        Some(id(4).as_str())
    );
    assert_eq!(
        dirty_snap.anchor,
        ConversationOpenAnchorOutcome::FirstUnread { index: 3 }
    );
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conversation_window_records_identity_hydration_and_remaining_presentation_phases() {
    let f = Fixture::new(4).await;
    let telemetry = f.runtime.shared.app_performance_telemetry();
    let read_ops = || {
        let snapshot = telemetry.snapshot();
        let find = |op: RuntimeOp| {
            snapshot
                .runtime_operations
                .iter()
                .find(|sample| sample.operation == op)
                .cloned()
                .expect("closed RuntimePerformanceOperation should be present in snapshot")
        };
        (
            find(RuntimeOp::ConversationPresentation),
            find(RuntimeOp::ConversationPresentationIdentityHydration),
            find(RuntimeOp::ConversationPresentationRemaining),
        )
    };

    let mut sub = f.open(ConversationOpenTarget::Latest, 4).await;
    let sender = sub
        .snapshot
        .presentation
        .identities
        .keys()
        .next()
        .expect("window should reference at least one sender identity")
        .clone();
    let (presentation, hydration, remaining) = read_ops();
    assert!(presentation.successes >= 1);
    assert!(hydration.successes >= 1);
    assert!(remaining.successes >= 1);
    assert_eq!(hydration.failures, 0);
    assert_eq!(remaining.failures, 0);
    assert_eq!(hydration.in_flight, 0);
    assert_eq!(remaining.in_flight, 0);

    // Updating a referenced identity's profile triggers a re-presentation that records both phases.
    let mut record = f.app.directory().empty_directory_record_for_test(&sender);
    record.profile = Some(crate::UserProfileMetadata {
        display_name: Some("Telemetry Peer".to_owned()),
        created_at: 20,
        ..Default::default()
    });
    f.app
        .directory()
        .save_directory_entry_for_test(&record)
        .unwrap();
    let refreshed = next(&mut sub).await;
    assert_eq!(
        refreshed.presentation.identities[&sender].display_name,
        "Telemetry Peer"
    );

    let (after_presentation, after_hydration, after_remaining) = read_ops();
    assert!(after_presentation.successes > presentation.successes);
    assert!(after_hydration.successes > hydration.successes);
    assert!(after_remaining.successes > remaining.successes);
    assert_eq!(after_hydration.failures, 0);
    assert_eq!(after_remaining.failures, 0);
    assert_eq!(after_hydration.in_flight, 0);
    assert_eq!(after_remaining.in_flight, 0);

    drop(sub);

    // Exercise direct `Reader::present` error/cancellation exits to prove phase
    // telemetry aligns outcomes with the parent `ConversationPresentation` span
    // and never drops `ConversationPresentationRemaining`.
    let epoch = f
        .store
        .app_storage()
        .chat_presentation_version()
        .unwrap()
        .store_epoch;
    let position = ConversationWindowQuery {
        opening: ConversationOpenQuery {
            target: ConversationOpenTarget::Latest,
            limit: 4,
        },
        before_anchor: None,
    };
    let (_ready, worker) = watch::channel(None);
    let reader = Reader {
        telemetry: f.runtime.shared.observer.performance().clone(),
        authority_ready: None,
        send_ready: None,
        send_capture: Arc::new(SendCapture::new(
            f.group.clone(),
            epoch.clone(),
            position.clone(),
        )),
        app: f.app.clone(),
        label: "alice".to_owned(),
        account_id: f.account.clone(),
        group: f.group.clone(),
        store_epoch: epoch,
        worker,
    };
    let rev = |sequence: u64| ConversationWindowRevision {
        generation: "telemetry".to_owned(),
        sequence,
    };
    let account_snapshot = f
        .store
        .app_storage()
        .conversation_account_snapshot(&f.group_hex(), position)
        .unwrap();

    // 1) Pre-hydration StoreMismatch -> Closed -> Cancelled on parent + remaining,
    //    with no hydration record because hydration never started.
    let (before_p, before_h, before_r) = read_ops();
    let mut mismatch_account = account_snapshot.clone();
    mismatch_account
        .presentation_input
        .source_version
        .store_epoch = vec![0x99; 32];
    let mismatch_err = reader
        .present(
            CapturedConversation {
                account: mismatch_account,
                authority: None,
            },
            rev(1),
        )
        .await
        .unwrap_err();
    assert!(matches!(mismatch_err, ConversationWindowError::Closed));
    let (after_mismatch_p, after_mismatch_h, after_mismatch_r) = read_ops();
    assert_eq!(after_mismatch_p.cancelled, before_p.cancelled + 1);
    assert_eq!(after_mismatch_r.cancelled, before_r.cancelled + 1);
    assert_eq!(after_mismatch_h.successes, before_h.successes);
    assert_eq!(after_mismatch_h.failures, before_h.failures);
    assert_eq!(after_mismatch_h.cancelled, before_h.cancelled);
    assert_eq!(after_mismatch_h.not_ready, before_h.not_ready);
    assert_eq!(after_mismatch_r.in_flight, 0);

    // 2) Hydration failure (closed directory cache) -> Failure on parent,
    //    hydration, AND remaining phases together.
    let caches = f.app.directory_caches().unwrap();
    caches[0].closer().close().unwrap();
    let hydration_err = reader
        .present(
            CapturedConversation {
                account: account_snapshot,
                authority: None,
            },
            rev(2),
        )
        .await
        .unwrap_err();
    assert!(matches!(hydration_err, ConversationWindowError::App(_)));
    let (after_fail_p, after_fail_h, after_fail_r) = read_ops();
    assert_eq!(after_fail_p.failures, after_mismatch_p.failures + 1);
    assert_eq!(after_fail_h.failures, after_mismatch_h.failures + 1);
    assert_eq!(after_fail_r.failures, after_mismatch_r.failures + 1);
    assert_eq!(after_fail_h.in_flight, 0);
    assert_eq!(after_fail_r.in_flight, 0);

    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conversation_window_drop_during_hydration_omits_phase_samples() {
    type HydrationGate = (
        oneshot::Sender<()>,
        std::sync::mpsc::Receiver<()>,
        oneshot::Sender<()>,
    );
    static GATE: std::sync::Mutex<Option<HydrationGate>> = std::sync::Mutex::new(None);

    fn pause_hydration(event: rusqlite::trace::TraceEvent<'_>) {
        if let rusqlite::trace::TraceEvent::Stmt(stmt, _) = event
            && stmt.sql().contains("directory_users")
            && let Some((entered_tx, release_rx, done_tx)) =
                GATE.lock().unwrap_or_else(|e| e.into_inner()).take()
        {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            let _ = done_tx.send(());
        }
    }

    struct TraceCleanup {
        release: Option<std::sync::mpsc::Sender<()>>,
        cache: nostr_directory::DirectoryCache,
    }
    impl Drop for TraceCleanup {
        fn drop(&mut self) {
            // Release any waiting hydration callback first so clearing the
            // trace cannot deadlock on the cache's SQLite mutex.
            let _ = self.release.take();
            let _ = GATE.lock().unwrap_or_else(|e| e.into_inner()).take();
            let _ = self
                .cache
                .trace_queries_for_test(rusqlite::trace::TraceEventCodes::empty(), None);
        }
    }

    let f = Fixture::new(4).await;
    f.app
        .initialize_chat_read_state("alice", &f.group_hex())
        .unwrap();
    f.store
        .app_storage()
        .refresh_chat_list_row(
            &f.account,
            &f.group_hex(),
            &MarmotApp::chat_list_mention_classifier(&f.account),
        )
        .unwrap();
    let telemetry = f.runtime.shared.app_performance_telemetry();
    let read_ops = || {
        let snapshot = telemetry.snapshot();
        let find = |op: RuntimeOp| {
            snapshot
                .runtime_operations
                .iter()
                .find(|sample| sample.operation == op)
                .cloned()
                .expect("closed RuntimePerformanceOperation should be present in snapshot")
        };
        (
            find(RuntimeOp::ConversationPresentation),
            find(RuntimeOp::ConversationPresentationIdentityHydration),
            find(RuntimeOp::ConversationPresentationRemaining),
        )
    };

    let epoch = f
        .store
        .app_storage()
        .chat_presentation_version()
        .unwrap()
        .store_epoch;
    let position = ConversationWindowQuery {
        opening: ConversationOpenQuery {
            target: ConversationOpenTarget::Latest,
            limit: 4,
        },
        before_anchor: None,
    };
    let (_ready, worker) = watch::channel(None);
    let reader = Reader {
        telemetry: f.runtime.shared.observer.performance().clone(),
        authority_ready: None,
        send_ready: None,
        send_capture: Arc::new(SendCapture::new(
            f.group.clone(),
            epoch.clone(),
            position.clone(),
        )),
        app: f.app.clone(),
        label: "alice".to_owned(),
        account_id: f.account.clone(),
        group: f.group.clone(),
        store_epoch: epoch,
        worker,
    };
    let account_snapshot = f
        .store
        .app_storage()
        .conversation_account_snapshot(&f.group_hex(), position)
        .unwrap();

    let caches = f.app.directory_caches().unwrap();
    assert!(!caches.is_empty(), "fixture should have a directory cache");
    let cache = caches[0].clone();

    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = oneshot::channel();
    *GATE.lock().unwrap_or_else(|e| e.into_inner()) = Some((entered_tx, release_rx, done_tx));
    cache
        .trace_queries_for_test(
            rusqlite::trace::TraceEventCodes::SQLITE_TRACE_STMT,
            Some(pause_hydration),
        )
        .unwrap();
    let mut cleanup = TraceCleanup {
        release: Some(release_tx),
        cache: cache.clone(),
    };

    let (before_p, before_h, before_r) = read_ops();
    {
        let present = reader.present(
            CapturedConversation {
                account: account_snapshot,
                authority: None,
            },
            ConversationWindowRevision {
                generation: "drop-during-hydration".to_owned(),
                sequence: 1,
            },
        );
        tokio::pin!(present);
        tokio::select! {
            biased;
            res = &mut present => panic!("present completed before hydration gate fired: {res:?}"),
            entered = tokio::time::timeout(Duration::from_secs(5), entered_rx) => {
                entered
                    .expect("hydration query should start before timeout")
                    .expect("hydration gate should notify entry");
            }
        }
        // Dropping `present` here models switching conversations while the
        // background read is blocked inside directory hydration.
    }

    // Parent `ConversationPresentation` records `Cancelled`, while both phase
    // metrics omit the dropped sample instead of misattributing hydration time
    // to `ConversationPresentationRemaining`.
    let (after_drop_p, after_drop_h, after_drop_r) = read_ops();
    assert_eq!(after_drop_p.cancelled, before_p.cancelled + 1);
    assert_eq!(after_drop_p.successes, before_p.successes);
    assert_eq!(after_drop_p.failures, before_p.failures);
    assert_eq!(after_drop_p.in_flight, 0);
    assert_eq!(after_drop_h.successes, before_h.successes);
    assert_eq!(after_drop_h.failures, before_h.failures);
    assert_eq!(after_drop_h.cancelled, before_h.cancelled);
    assert_eq!(after_drop_h.not_ready, before_h.not_ready);
    assert_eq!(after_drop_h.in_flight, 0);
    assert_eq!(after_drop_r.successes, before_r.successes);
    assert_eq!(after_drop_r.failures, before_r.failures);
    assert_eq!(after_drop_r.cancelled, before_r.cancelled);
    assert_eq!(after_drop_r.not_ready, before_r.not_ready);
    assert_eq!(after_drop_r.in_flight, 0);

    // Unblock the orphaned blocking hydration query and wait for its SQLite
    // lock to release, confirming no delayed phase sample is recorded either.
    let _ = cleanup.release.take();
    tokio::time::timeout(Duration::from_secs(5), done_rx)
        .await
        .expect("hydration callback should finish after release")
        .expect("hydration callback should signal completion");
    drop(cleanup);

    let (after_finish_p, after_finish_h, after_finish_r) = read_ops();
    assert_eq!(after_finish_p.cancelled, before_p.cancelled + 1);
    assert_eq!(after_finish_h.successes, before_h.successes);
    assert_eq!(after_finish_h.failures, before_h.failures);
    assert_eq!(after_finish_h.cancelled, before_h.cancelled);
    assert_eq!(after_finish_r.successes, before_r.successes);
    assert_eq!(after_finish_r.failures, before_r.failures);
    assert_eq!(after_finish_r.cancelled, before_r.cancelled);

    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_conversation_window_aborts_actor_task_independently_of_close_token() {
    let f = Fixture::new(1).await;
    let (_keep_updates, _keep_handle, _keep_close_guard, actor_abort) = {
        let mut sub = f
            .runtime
            .open_conversation_window("alice", &f.group, ConversationOpenQuery::default())
            .await
            .unwrap();
        // Keep cloned update/command channels and the original `_close_on_drop`
        // guard alive outside this block so neither channel closure nor
        // `closed.cancel()` can stop the actor when `sub` drops; only `_task`
        // (`AbortOnDropHandle`) can abort it.
        let keep_updates = sub.updates.clone();
        let keep_handle = sub.handle.clone();
        let keep_close_guard = std::mem::replace(
            &mut sub._close_on_drop,
            tokio_util::sync::CancellationToken::new().drop_guard(),
        );
        let actor_abort = sub._task.abort_handle();
        assert!(!actor_abort.is_finished());
        // Partial move of `snapshot` still drops `_task` at block exit.
        let _snapshot = sub.snapshot;
        (keep_updates, keep_handle, keep_close_guard, actor_abort)
    };

    timeout(Duration::from_secs(5), async {
        while !actor_abort.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropping conversation window subscription must abort owned actor task");

    // Once `conversation_window_acquire_tasks` stops accepting new tasks,
    // opening another window returns `Closed` without spawning an actor.
    f.runtime
        .accounts
        .conversation_window_acquire_tasks
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .accepting = false;
    let closed_open = f
        .runtime
        .open_conversation_window("alice", &f.group, ConversationOpenQuery::default())
        .await;
    assert!(matches!(closed_open, Err(ConversationWindowError::Closed)));

    f.close().await;
}

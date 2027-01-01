//! A, the account's published read state, on the account worker (mdk#3273
//! PR 2). A host that awaited a mutation's reply, or saw an event, reads at
//! least the state it describes: the worker's two exits, `reply` and `emit`,
//! publish A before the answer or event leaves, and every reply and event in
//! the worker goes through one of them or names why it does not. The backup
//! restore watch wakes only once A holds the status it announces.

use super::*;
use crate::client::read_state::{ReadState, UploadsInFlight, read_state_channel};
use std::sync::atomic::{AtomicBool, Ordering};

/// How long a step of the restore watch test may take.
const SETTLE: Duration = Duration::from_secs(30);

/// A client that publishes A, with the receiver a host would read.
async fn publishing_client(app: &MarmotApp) -> (AppClient, watch::Receiver<Arc<ReadState>>) {
    let mut client = app.client("alice").await.unwrap();
    client.start_read_state(read_state_channel().0, UploadsInFlight::default());
    let state = client
        .subscribe_read_state()
        .expect("the client publishes A");
    (client, state)
}

fn app(dir: &tempfile::TempDir) -> MarmotApp {
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()))
}

// Sample the published state inside the channel send. By the time the
// sender returns, a publish after the send would look identical.
struct GroupAtWake {
    state: watch::Receiver<Arc<ReadState>>,
    group: GroupId,
    visible: std::sync::OnceLock<bool>,
}

impl std::task::Wake for GroupAtWake {
    fn wake(self: Arc<Self>) {
        self.visible
            .get_or_init(|| self.state.borrow().groups.contains_key(&self.group));
    }
}

fn observe_delivery(
    state: &watch::Receiver<Arc<ReadState>>,
    group: &GroupId,
    receiver: std::pin::Pin<&mut impl std::future::Future>,
) -> Arc<GroupAtWake> {
    let observation = Arc::new(GroupAtWake {
        state: state.clone(),
        group: group.clone(),
        visible: Default::default(),
    });
    let waker = std::task::Waker::from(observation.clone());
    assert!(
        receiver
            .poll(&mut std::task::Context::from_waker(&waker))
            .is_pending()
    );
    observation
}

/// A reply leaves after the publish that holds the write before it: the
/// group a unit created is in A when its caller has the answer.
#[tokio::test]
async fn a_reply_follows_the_publish_that_holds_its_write() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir);
    let (mut client, state) = publishing_client(&app).await;
    let group = client
        .create_group("replied", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    assert!(!state.borrow().groups.contains_key(&group));

    let (respond, mut answer) = oneshot::channel();
    let wake = observe_delivery(&state, &group, std::pin::Pin::new(&mut answer));
    reply(respond, group.clone(), &client).unwrap();
    assert_eq!(wake.visible.get(), Some(&true));

    let answered = answer.try_recv().unwrap();
    assert_eq!(answered, group);
    assert!(state.borrow().groups.contains_key(&answered));
}

/// An event at a quiescent point leaves after the publish that holds the
/// write before it; one emitted mid-unit leaves without a publish.
#[tokio::test]
async fn an_event_follows_the_publish_that_holds_its_write() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir);
    let (mut client, state) = publishing_client(&app).await;
    let (events, mut received) = RuntimeEventSender::channel(4);

    let echoed = client
        .create_group("echoed", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let mut receive = |at| {
        let mut event = std::pin::pin!(received.recv());
        let wake = observe_delivery(&state, &echoed, event.as_mut());
        publish_app_runtime_group_state_updated(at, &events, "account", "alice", &echoed);
        let MarmotAppEvent::GroupStateUpdated { group_id, .. } =
            futures::FutureExt::now_or_never(event).unwrap().unwrap()
        else {
            panic!("one group state event");
        };
        assert_eq!(group_id, echoed);
        *wake.visible.get().expect("the event woke the receiver")
    };
    assert!(!receive(Emit::Unpublished(Unpublished::LocalEcho)));
    assert!(!state.borrow().groups.contains_key(&echoed));
    assert!(receive(Emit::Quiescent(&client)));
    assert!(state.borrow().groups.contains_key(&echoed));
}

/// Every reply and every host event the worker sends goes through `reply`
/// or `emit`, which publish A first, or through a helper that names why it
/// does not. A new raw send fails here.
#[test]
fn every_reply_and_event_leaves_the_worker_through_a_named_exit() {
    let source = include_str!("../../account_worker.rs");
    let worker_main = source
        .split("\n#[cfg(test)]\nmod tests {")
        .next()
        .expect("the worker module has a test module");
    let worker = format!(
        "{worker_main}\n{}\n{}",
        include_str!("../command.rs"),
        include_str!("../dispatch.rs"),
    );
    let raw_events: Vec<_> = worker
        .match_indices("events.send(")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(raw_events.len(), 1, "only `emit` sends a host event");
    let emit = worker.find("fn emit(").expect("the worker has an `emit`");
    assert!(raw_events[0] > emit && raw_events[0] - emit < 600);
    for raw in ["respond.send(", "respond.send_with(", ".send_reply("] {
        let sites: Vec<_> = worker.match_indices(raw).collect();
        let allowed = match raw {
            // `answer_off_quiescent`'s own send.
            "respond.send(" => 1,
            // `reply`'s own send.
            ".send_reply(" => 1,
            _ => 0,
        };
        assert_eq!(
            sites.len(),
            allowed,
            "a reply that bypasses `reply`, `respond_diagnosed` and the named exemptions: {raw}"
        );
    }
}

/// On the worker, A is live: a host that awaited a create's reply finds
/// the group in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_worker_publishes_a() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir);
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let (respond, subscribed) = oneshot::channel();
    runtime
        .accounts()
        .worker_commands("alice")
        .await
        .unwrap()
        .send(LifecycleCommand::SubscribeReadStateForTest { respond }.into())
        .await
        .unwrap();
    let state = subscribed.await.unwrap().expect("the worker publishes A");
    let group = runtime
        .create_group("alice", "replied", &[], None)
        .await
        .unwrap()
        .operation
        .unwrap();
    assert!(state.borrow().groups.contains_key(&group));
    runtime.shutdown().await;
}

/// A discarded failed send's removal reaches the host's subscription by the
/// time the discard's reply does: the worker holds the update until the
/// discard returns, emits it at that quiescent point, then replies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_discarded_sends_removal_is_heard_by_its_reply() {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    let group = runtime
        .create_group("alice", "discard", &[], None)
        .await
        .unwrap()
        .operation
        .unwrap();
    let group_id_hex = hex::encode(group.as_slice());
    let failed = "44".repeat(32);
    app.record_account_app_event(
        "alice",
        &crate::AppMessageProjection {
            authority: None,
            message_id_hex: failed.clone(),
            source_message_id_hex: None,
            direction: "sent".to_owned(),
            group_id_hex: group_id_hex.clone(),
            sender: account.account_id_hex.clone(),
            plaintext: "never left".to_owned(),
            kind: cgka_traits::MARMOT_APP_EVENT_KIND_CHAT,
            tags: Vec::new(),
            source_epoch: None,
            retention: None,
            recorded_at: Some(1),
            origin_commit_id: None,
            moderation_grant: false,
        },
    )
    .unwrap();
    app.invalidate_timeline_app_event(
        "alice",
        &group_id_hex,
        &failed,
        crate::LOCAL_PUBLISH_FAILED_REASON,
    )
    .unwrap();
    let mut received = runtime.subscribe();

    let discarded = runtime
        .discard_failed_send("alice", &group, &failed)
        .await
        .unwrap();

    assert_eq!(
        discarded.outcome,
        crate::DiscardFailedSendOutcome::Discarded
    );
    let heard = std::iter::from_fn(|| received.try_recv().ok()).any(|event| {
        matches!(
            event,
            MarmotAppEvent::ProjectionUpdated(RuntimeProjectionUpdate { update, .. })
                if update.timeline_changes.iter().any(|change| matches!(
                    change,
                    crate::TimelineMessageChange::Remove {
                        message_id_hex,
                        reason: storage_sqlite::TimelineRemoveReason::Cleared,
                    } if message_id_hex == &failed
                ))
        )
    });
    assert!(heard, "the removal is out when the reply arrives");
    runtime.shutdown().await;
}

/// Holds a restore's backup pointer read while `holding`, so the restore
/// stays in Discovering until cancelled or released.
struct HeldPointerFetcher {
    relay: Arc<ScriptedPushRelayClient>,
    holding: AtomicBool,
    /// How many pointer reads reached the hold.
    entered: watch::Sender<usize>,
    release: tokio::sync::Notify,
}

impl HeldPointerFetcher {
    async fn hold(&self, request: &transport_nostr::DirectoryFetchRequest) {
        if !request
            .queries
            .iter()
            .any(|query| query.kind == crate::client::backup_writer::KIND_BACKUP_POINTER)
        {
            return;
        }
        let released = self.release.notified();
        tokio::pin!(released);
        released.as_mut().enable();
        if !self.holding.load(Ordering::SeqCst) {
            return;
        }
        self.entered.send_modify(|entered| *entered += 1);
        released.await;
    }
}

#[async_trait::async_trait]
impl transport_nostr::DirectoryRelayFetcher for HeldPointerFetcher {
    async fn fetch_directory_events(
        &self,
        request: transport_nostr::DirectoryFetchRequest,
    ) -> Result<Vec<transport_nostr::DirectoryRelayEventRecord>, String> {
        self.hold(&request).await;
        self.relay.fetch_directory_events(request).await
    }

    async fn fetch_directory_events_with_completion(
        &self,
        request: transport_nostr::DirectoryFetchRequest,
    ) -> Result<transport_nostr::DirectoryFetchOutcome, String> {
        self.hold(&request).await;
        self.relay
            .fetch_directory_events_with_completion(request)
            .await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Observer {
    /// A task on the runtime the worker runs on.
    SameRuntime,
    /// A host thread, as a binding's `next()` polls on the caller and its
    /// status call is spawned onto the runtime.
    HostThread,
}

/// What a host saw: the status the watch woke with, the status it read
/// right after, and how long after the wake a read first matched it.
type Observation = (
    crate::BackupRestoreStatus,
    crate::BackupRestoreStatus,
    Duration,
);

/// How long after `woke_at` the status read first reaches `woke`.
async fn caught_up(
    runtime: &crate::MarmotAppRuntime,
    woke: &crate::BackupRestoreStatus,
    woke_at: std::time::Instant,
) -> Duration {
    loop {
        let read = runtime.backup_restore_status("alice").await.unwrap();
        if read.revision >= woke.revision || woke_at.elapsed() > Duration::from_secs(5) {
            return woke_at.elapsed();
        }
        tokio::task::yield_now().await;
    }
}

/// Park an observer on `watch` (marked seen first); it wakes on the next
/// change, even one made before it waits, reads `backup_restore_status` at
/// once, and hands the watch back.
async fn park_observer(
    runtime: &crate::MarmotAppRuntime,
    mut watch: crate::BackupRestoreWatch,
    observer: Observer,
) -> tokio::sync::oneshot::Receiver<(crate::BackupRestoreWatch, Observation)> {
    drop(watch.receiver.borrow_and_update());
    let (done, observed) = oneshot::channel();
    let (parked, is_parked) = oneshot::channel();
    match observer {
        Observer::SameRuntime => {
            let runtime = runtime.clone();
            tokio::spawn(async move {
                parked.send(()).unwrap();
                let woke = watch.changed().await.unwrap();
                let woke_at = std::time::Instant::now();
                let read = runtime.backup_restore_status("alice").await.unwrap();
                let lag = caught_up(&runtime, &woke, woke_at).await;
                let _ = done.send((watch, (woke, read, lag)));
            });
        }
        Observer::HostThread => {
            let runtime = runtime.clone();
            let handle = tokio::runtime::Handle::current();
            std::thread::spawn(move || {
                // Simulates an independent single-threaded host observer outside the MDK runtime.
                let host = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                host.block_on(async move {
                    parked.send(()).unwrap();
                    let woke = watch.changed().await.unwrap();
                    let woke_at = std::time::Instant::now();
                    let reader = runtime.clone();
                    let read = handle
                        .spawn(async move { reader.backup_restore_status("alice").await })
                        .await
                        .unwrap()
                        .unwrap();
                    let target = woke.clone();
                    let lag = handle
                        .spawn(async move { caught_up(&runtime, &target, woke_at).await })
                        .await
                        .unwrap();
                    let _ = done.send((watch, (woke, read, lag)));
                });
            });
        }
    }
    is_parked.await.unwrap();
    observed
}

/// Whether the status read after the wake is older than the wake's.
fn stale((woke, read, _): &Observation) -> bool {
    read.revision < woke.revision
}

/// The restore watch is an exit from the account worker: it wakes only once
/// A holds the status it announces, so a host that reads the status when the
/// watch wakes reads that status, never the one before. A status a host
/// missed this way stays on screen: no further wake follows the final
/// Cancelled or Complete. Checked for begin (wakes on Discovering), cancel
/// (wakes on Cancelled) and completion (the discovery finishing), over many
/// rounds, from a task on the worker's runtime and from a host thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_restore_watch_wakes_once_the_status_reads_its_change() {
    const ROUNDS: usize = 40;
    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                         abandon abandon abandon about";
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(HeldPointerFetcher {
        relay: relay.clone(),
        holding: AtomicBool::new(true),
        entered: watch::Sender::new(0),
        release: tokio::sync::Notify::new(),
    });
    let mut app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    app.inner_mut().relay_plane = crate::MarmotRelayPlane::new_with_directory_fetcher_for_test(
        None,
        relay.clone(),
        fetcher.clone(),
        app.inner.config.allow_loopback_relay_endpoints,
    );
    let runtime = crate::MarmotAppRuntime::new(app);
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    let mut watch = runtime.watch_backup_restore("alice").await.unwrap();

    // (observer, step) -> (stale, total)
    let mut tally: std::collections::BTreeMap<(String, &str), (usize, usize)> =
        std::collections::BTreeMap::new();
    let mut examples: Vec<String> = Vec::new();
    let mut lags: Vec<Duration> = Vec::new();
    let mut record = |observer: Observer, step: &'static str, observation: &Observation| {
        let entry = tally.entry((format!("{observer:?}"), step)).or_default();
        entry.1 += 1;
        lags.push(observation.2);
        if stale(observation) {
            entry.0 += 1;
            if examples.len() < 6 {
                examples.push(format!(
                    "{observer:?}/{step}: woke {:?}@{} read {:?}@{}",
                    observation.0.phase,
                    observation.0.revision,
                    observation.1.phase,
                    observation.1.revision
                ));
            }
        }
    };
    let wait_entered = |count: usize| {
        let mut entered = fetcher.entered.subscribe();
        async move {
            timeout(SETTLE, entered.wait_for(|entered| *entered >= count))
                .await
                .expect("the restore's pointer read reaches the hold")
                .unwrap();
        }
    };

    for round in 0..ROUNDS {
        let observer = if round % 2 == 0 {
            Observer::HostThread
        } else {
            Observer::SameRuntime
        };
        // Begin: the watch wakes on Discovering.
        let observed = park_observer(&runtime, watch, observer).await;
        let entered_before = *fetcher.entered.borrow();
        let operation = runtime
            .begin_backup_restore("alice", crate::BackupRestoreWords::new(WORDS.to_owned()))
            .await
            .unwrap()
            .operation
            .unwrap();
        let (returned, observation) = timeout(SETTLE, observed).await.unwrap().unwrap();
        watch = returned;
        record(observer, "begin", &observation);
        if round == 0 {
            // The relay plane coalesces later rounds' identical pointer reads
            // onto the one held here, so only the first one reaches it.
            wait_entered(entered_before + 1).await;
        }

        if round % 4 < 2 {
            // Cancel: the watch wakes on Cancelled.
            let observed = park_observer(&runtime, watch, observer).await;
            assert!(
                runtime
                    .cancel_backup_restore("alice", operation)
                    .await
                    .unwrap(),
                "the held restore is still running"
            );
            let (returned, observation) = timeout(SETTLE, observed).await.unwrap().unwrap();
            watch = returned;
            assert_eq!(observation.0.phase, crate::BackupRestorePhase::Cancelled);
            record(observer, "cancel", &observation);
        } else {
            // Completion: release the pointer read; the worker settles the
            // discovery off a media completion.
            let observed = park_observer(&runtime, watch, observer).await;
            fetcher.holding.store(false, Ordering::SeqCst);
            fetcher.release.notify_waiters();
            let (returned, observation) = timeout(SETTLE, observed).await.unwrap().unwrap();
            watch = returned;
            record(observer, "complete", &observation);
            fetcher.holding.store(true, Ordering::SeqCst);
        }
        // Let the worker settle the round before the next begin.
        crate::worker_fences::worker_round_trip(&runtime, "alice")
            .await
            .unwrap();
    }
    fetcher.holding.store(false, Ordering::SeqCst);
    fetcher.release.notify_waiters();
    runtime.shutdown().await;

    let total_stale: usize = tally.values().map(|(stale, _)| stale).sum();
    let summary = tally
        .iter()
        .map(|((observer, step), (stale, total))| format!("{observer}/{step}: {stale}/{total}"))
        .collect::<Vec<_>>()
        .join(", ");
    lags.sort();
    assert_eq!(
        total_stale,
        0,
        "a status read on the watch's wake read the previous status: {summary}; \
         {examples:?}; wake-to-A lag median {:?} max {:?}",
        lags[lags.len() / 2],
        lags[lags.len() - 1]
    );
}

struct JoinedChat {
    app: MarmotApp,
    runtime: crate::MarmotAppRuntime,
    alice: marmot_account::AccountSummary,
    bob: marmot_account::AccountSummary,
    group: GroupId,
}

async fn joined_chat(dir: &tempfile::TempDir, url: &str, name: &str) -> JoinedChat {
    let home = AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let app = MarmotApp::with_relay_and_config(
        dir.path(),
        url.to_owned(),
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    );
    crate::tests::remember_test_member_inbox(&app, &bob.account_id_hex, url);
    let runtime = super::super::super::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.publish_key_package(&bob.label).await.unwrap();
    let group = runtime
        .create_group_with_options(
            &alice.label,
            name,
            std::slice::from_ref(&bob.account_id_hex),
            AppCreateGroupOptions {
                relays: Some(vec![url.to_owned()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    timeout(SETTLE, async {
        loop {
            runtime.catch_up_accounts().await.unwrap();
            if app
                .group(&bob.label, &hex::encode(&group))
                .unwrap()
                .is_some()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bob joins");

    JoinedChat {
        app,
        runtime,
        alice,
        bob,
        group,
    }
}

async fn settled_counts(
    chat: &JoinedChat,
    url: &str,
    reason: &str,
) -> (
    Arc<crate::client::read_state::PublishCounts>,
    storage_sqlite::TransportReconciliationRoute,
    String,
    storage_sqlite::SqliteAccountStorage,
) {
    let JoinedChat {
        app,
        runtime,
        alice,
        group,
        ..
    } = chat;
    // Read from the lane's reader: asking the worker would be a turn, and so
    // a publish, of its own.
    let counts = runtime
        .accounts()
        .worker_lane(&alice.label)
        .await
        .unwrap()
        .read_state
        .counts();

    runtime.drain_in_flight_work().await.unwrap();

    let group_route = storage_sqlite::TransportReconciliationRoute::Group(
        hex::decode(
            &app.group(&alice.label, &hex::encode(group))
                .unwrap()
                .expect("alice has the group")
                .nostr_routing
                .nostr_group_id_hex,
        )
        .unwrap()
        .try_into()
        .expect("32-byte nostr group id"),
    );
    let canonical_relay = transport_nostr::canonical_relay(url);
    let alice_storage = app.account_storage(&alice.label).unwrap();
    timeout(
        SETTLE,
        counts.until(|counts| {
            let storage = alice_storage.app_storage();
            storage
                .recovery_coverage_goal(&group_route)
                .unwrap()
                .is_some()
                && !storage
                    .recovery_coverage_ranges(&group_route, &canonical_relay)
                    .unwrap()
                    .is_empty()
                && counts.recovery_surveyed_idle()
        }),
    )
    .await
    .expect(reason);
    (counts, group_route, canonical_relay, alice_storage)
}

/// The live worker reads nothing for a turn that only wakes it, and a plain
/// message from a peer rebuilds its read state with the account answers
/// kept (mdk#3805): the publisher's counts, read from the lane with no turn
/// of the worker, move as each says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_worker_skips_idle_wakes_and_keeps_account_answers_for_a_message() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let relay = crate::tests::limited_relay::app_relay().await;
    let url = relay.url().await.to_string();
    let dir = tempfile::tempdir().unwrap();
    let chat = crate::client::boxed(|| joined_chat(&dir, &url, "marked reads")).await;
    // Wait for alice's in-flight Welcome wave and the new group's initial
    // recovery-runner survey to settle into A, so neither lands concurrently
    // with the idle wake or Bob's plain message under load.
    let (counts, _, _, _) =
        settled_counts(&chat, &url, "alice's recovery runner settled the new group").await;
    let JoinedChat {
        app,
        runtime,
        alice,
        bob,
        group,
    } = chat;

    // A device-group wake for another account changes nothing here: once
    // the worker is idle (its recovery runner, say, done with the new group),
    // the publish after such a turn, which the worker tags, reads nothing.
    // Only tagged turns count, so without the wakes this times out.
    timeout(SETTLE, async {
        loop {
            let (skipped, read) = (counts.wake_skipped(), counts.wake_read());
            app.inner
                .device_group_wakes
                .sign_in_nudged(&"ff".repeat(32));
            counts
                .until(|counts| counts.wake_skipped() > skipped || counts.wake_read() > read)
                .await;
            if counts.wake_skipped() > skipped {
                break;
            }
        }
    })
    .await
    .expect("an idle wake publishes without reading");

    // Bob's message reaches alice's worker: a group-scoped build, the
    // account answers kept.
    let (clean, full) = (counts.delivery_account_clean(), counts.delivery_full());
    runtime
        .send_message(&bob.label, &group, b"scoped".to_vec())
        .await
        .unwrap();
    timeout(
        SETTLE,
        counts.until(|_| {
            app.messages(&alice.label)
                .unwrap()
                .iter()
                .any(|message| message.plaintext == "scoped")
        }),
    )
    .await
    .expect("alice receives the message");
    // The delivery's own publishes keep the account answers (the turn's
    // recheck lands at the loop top that follows it).
    timeout(
        SETTLE,
        counts.until(|counts| {
            counts.delivery_account_clean() > clean || counts.delivery_full() > full
        }),
    )
    .await
    .expect("the message's publish kept the account answers");
    assert!(
        counts.delivery_account_clean() > clean && counts.delivery_full() == full,
        "the plain message delivery publish must keep account answers (clean {} -> {}, full {} -> {})",
        clean,
        counts.delivery_account_clean(),
        full,
        counts.delivery_full(),
    );
    runtime.shutdown().await;
}

/// Recovery runner turns scope read-state dirtying instead of opening a full
/// read-state unit on every turn (mdk#3941): bookkeeping (`Bookkeeping`/`Begin`)
/// and unchanged `Debt` turns skip without full rebuilds, `recovery_catching_up`
/// and plain `Admit` turns use scoped builds with account answers kept, and a
/// recovery-changing `Debt` turn (parking an epoch gap) updates `ReadState`
/// cleanly through the scoped recovery path while live `read_state::oracle`
/// checks every publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_turns_scope_read_state_dirtying_without_full_rebuilds() {
    let _serial = BOUNDED_WORKER_FIXTURE_LOCK.lock().await;
    let (_relay, url) = crate::tests::limited_relay::mock_relay().await;
    let dir = tempfile::tempdir().unwrap();
    let chat = crate::client::boxed(|| joined_chat(&dir, &url, "scoped runner turns")).await;
    let JoinedChat {
        app,
        runtime,
        alice,
        bob,
        group,
    } = &chat;
    // Seed a plain message on the relay so Alice's recovery pass below sweeps,
    // stages, and exercises `Admit` as well as `Debt`/`Begin`/`Bookkeeping`.
    runtime
        .send_message(&bob.label, group, b"runner-scoped-plain".to_vec())
        .await
        .unwrap();
    timeout(SETTLE, async {
        loop {
            if app
                .messages(&alice.label)
                .unwrap()
                .iter()
                .any(|message| message.plaintext == "runner-scoped-plain")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("alice receives initial message");

    let (counts, group_route, canonical_relay, alice_storage) =
        settled_counts(&chat, &url, "alice's initial recovery survey settled").await;

    let run_pass = || async {
        let (respond, report) = oneshot::channel();
        runtime
            .accounts()
            .worker_commands(&alice.label)
            .await
            .unwrap()
            .send(
                LifecycleCommand::RecoveryRunnerPassForTest {
                    budget: Duration::from_secs(10),
                    respond,
                }
                .into(),
            )
            .await
            .unwrap();
        timeout(SETTLE, report)
            .await
            .expect("runner pass completes")
            .unwrap()
            .expect("worker has a recovery runner")
    };

    // Part 1: Uncover the group route and run a real runner pass (`Debt` ->
    // `Begin` -> `Bookkeeping` stage/settle -> `Debt` survey -> `catching_up`
    // changes). Zero runner turns or `catching_up` events may trigger a
    // `Scope::All` full rebuild, and bookkeeping/begin/unchanged debt turns
    // skip without reading. (`catching_up` may either run a scoped build or
    // coalesce `{route} -> {}` and skip cleanly, so Part 2 below tests the
    // non-coalescing scoped recovery rebuild deterministically.)
    let (full_before, skipped_before) = (counts.runner_turn_full(), counts.runner_turn_skipped());
    alice_storage
        .app_storage()
        .uncover_recovery_coverage(
            std::slice::from_ref(&group_route),
            crate::unix_now_seconds() - 3_600,
            storage_sqlite::CopyFloorReason::Loss,
        )
        .unwrap();
    let report = run_pass().await;
    assert!(
        report.quanta >= 1,
        "uncovered route must run at least one sweep quantum"
    );
    timeout(
        SETTLE,
        counts.until(|counts| {
            let storage = alice_storage.app_storage();
            storage.staged_recovery_total().unwrap().events == 0
                && !storage
                    .recovery_coverage_ranges(&group_route, &canonical_relay)
                    .unwrap()
                    .is_empty()
                && counts.recovery_surveyed_idle()
        }),
    )
    .await
    .expect("runner pass settled back to idle");
    assert_eq!(
        counts.runner_turn_full(),
        full_before,
        "runner turns and catching_up must not trigger Scope::All rebuilds \
         (runner_turn_full: {full_before} -> {}, runner_turn_skipped: {skipped_before} -> {})",
        counts.runner_turn_full(),
        counts.runner_turn_skipped(),
    );
    assert!(
        counts.runner_turn_skipped() > skipped_before,
        "bookkeeping/begin/unchanged debt turns must skip without reading \
         (runner_turn_skipped: {skipped_before} -> {})",
        counts.runner_turn_skipped(),
    );

    // Part 2: A `Debt` turn that exhausts and parks an epoch gap updates both
    // `AccountRecoveryStatus` and `GroupRecoveryStatus` in `ReadState` through
    // the scoped recovery path (zero runner-turn full rebuilds), and live
    // `read_state::oracle` validates every publish.
    assert!(
        runtime
            .account_recovery_status(&alice.label)
            .await
            .unwrap()
            .notices
            .is_empty(),
        "no parked notice before the gap exhausts"
    );
    use cgka_traits::GroupStorage as _;
    let epoch = alice_storage.get_group(group).unwrap().epoch.0;
    alice_storage
        .app_storage()
        .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(group.as_slice()),
            stalled_epoch: epoch,
        }])
        .unwrap();
    let break_after =
        crate::client::history_recovery::recovery_runner::RecoveryRunnerPolicy::default()
            .unit
            .break_after_no_progress;
    let visit_until = crate::unix_now_seconds();
    alice_storage
        .app_storage()
        .execute_batch_for_test(&format!(
            "UPDATE account_recovery_epoch_gaps
             SET in_progress = 1, visits = {break_after}, visit_until_seconds = {visit_until},
                 next_retry_at_seconds = 0, exhausted = 0, parked_at_ms = NULL;"
        ))
        .unwrap();
    let (full_before_park, scoped_before_park) =
        (counts.runner_turn_full(), counts.runner_turn_scoped());
    let _ = run_pass().await;
    timeout(SETTLE, async {
        loop {
            let account_status = runtime.account_recovery_status(&alice.label).await.unwrap();
            let group_status = runtime
                .group_recovery_status(&alice.label, group)
                .await
                .unwrap();
            if !account_status.notices.is_empty()
                && group_status.history_may_be_incomplete
                && !group_status.history_notice_ids.is_empty()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("parked epoch-gap notice must publish into ReadState");
    assert_eq!(
        counts.runner_turn_full(),
        full_before_park,
        "parking an epoch gap in a Debt turn must update ReadState via scoped recovery build, \
         not Scope::All (runner_turn_full: {full_before_park} -> {}, runner_turn_scoped: {scoped_before_park} -> {})",
        counts.runner_turn_full(),
        counts.runner_turn_scoped(),
    );
    assert!(
        counts.runner_turn_scoped() > scoped_before_park,
        "parking an epoch gap must run a scoped recovery build (runner_turn_scoped: {scoped_before_park} -> {})",
        counts.runner_turn_scoped(),
    );
    runtime.shutdown().await;
}

/// After a transient storage failure causes A to publish a cached error
/// (`unsettled_account`), an idle worker heals once the fault clears with an
/// empty command queue, via `ReadStatePublisher::deadline`'s 15 s retry — not
/// by relying on the 15 s watchdog or a host read waking the worker
/// (mdk#2923, mdk#3265).
#[tokio::test(start_paused = true)]
async fn idle_worker_heals_cached_read_state_error_without_commands_or_watchdog() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir);
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .expect("startup finished");

    let op_count = |operation| {
        runtime
            .app_performance_snapshot()
            .runtime_operations
            .into_iter()
            .find(|s| s.operation == operation)
            .expect("runtime op")
            .completed
    };

    // Align right after a 15 s watchdog tick so the next watchdog tick is a
    // full 15 s away.
    let ticks_before = op_count(RuntimeOp::WorkerMaintenance);
    tokio::time::advance(Duration::from_secs(15)).await;
    for _ in 0..16 {
        tokio::time::sleep_until(TokioInstant::now() + Duration::from_millis(1)).await;
        if op_count(RuntimeOp::WorkerMaintenance) > ticks_before {
            break;
        }
    }
    assert!(
        op_count(RuntimeOp::WorkerMaintenance) > ticks_before,
        "aligned on a watchdog tick"
    );

    // Advance 5 s into the tick interval (next watchdog tick is ~10 s away).
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::time::sleep_until(TokioInstant::now() + Duration::from_millis(1)).await;

    // Inject a transient storage read failure on `peer_pq_key_alerts` and
    // flip `maintenance_paused` so A publishes the failure and sets
    // `unsettled_account`, arming a 15 s unsettled retry (~5 s past the next
    // watchdog tick).
    let app_storage = app.account_storage("alice").unwrap().app_storage();
    app_storage
        .execute_batch_for_test(
            "ALTER TABLE peer_pq_key_alerts RENAME TO peer_pq_key_alerts_fault;",
        )
        .unwrap();
    runtime.pause_maintenance("alice").await.unwrap();

    // Host read serves the cached StorageError straight from A without
    // waking the worker.
    assert!(
        matches!(
            runtime.peer_pq_key_alerts("alice").await,
            Err(AppError::Storage(_))
        ),
        "A must cache and serve the transient storage failure"
    );

    // Let the next watchdog tick fire at +10 s while the fault is still
    // active: because `now < next_retry_at`, this unrelated worker turn must
    // keep the retry armed for +5 s rather than pushing it back or backing
    // off prematurely.
    let ticks_mid = op_count(RuntimeOp::WorkerMaintenance);
    tokio::time::advance(Duration::from_secs(10)).await;
    for _ in 0..16 {
        tokio::time::sleep_until(TokioInstant::now() + Duration::from_millis(1)).await;
        if op_count(RuntimeOp::WorkerMaintenance) > ticks_mid {
            break;
        }
    }
    let ticks_after_mid = op_count(RuntimeOp::WorkerMaintenance);
    assert!(
        ticks_after_mid > ticks_mid,
        "watchdog tick fired while fault was still active"
    );

    // Clear the transient storage fault while leaving the command queue empty.
    app_storage
        .execute_batch_for_test(
            "ALTER TABLE peer_pq_key_alerts_fault RENAME TO peer_pq_key_alerts;",
        )
        .unwrap();

    // Before the retry fires, host reads still receive the cached error from
    // A without waking the worker.
    assert!(
        matches!(
            runtime.peer_pq_key_alerts("alice").await,
            Err(AppError::Storage(_))
        ),
        "host read must not wake the worker before the retry deadline"
    );

    // Advance 5.5 s to cross the 15 s unsettled retry (~9.5 s BEFORE the next
    // watchdog tick). The idle worker must wake on `read_state_deadline` and
    // heal A with zero commands sent and zero watchdog ticks.
    tokio::time::advance(Duration::from_millis(5_500)).await;
    for _ in 0..16 {
        tokio::time::sleep_until(TokioInstant::now() + Duration::from_millis(1)).await;
        if runtime.peer_pq_key_alerts("alice").await.is_ok() {
            break;
        }
    }
    assert_eq!(
        op_count(RuntimeOp::WorkerMaintenance),
        ticks_after_mid,
        "healing must come from ReadStatePublisher::deadline, not a watchdog tick"
    );
    assert_eq!(
        runtime
            .peer_pq_key_alerts("alice")
            .await
            .expect("idle worker must heal cached read-state error after fault clears"),
        Vec::new(),
    );

    drop(app_storage);
    runtime.shutdown_and_close().await.unwrap();
}

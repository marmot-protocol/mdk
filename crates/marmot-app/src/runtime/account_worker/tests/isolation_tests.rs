//! A fresh inbound chat must reach B while A holds a SQLite write (mdk#4040).
use super::*;
use crate::client::boxed;
use crate::tests::limited_relay::relay_publishing_with;
use crate::{AppMessageQuery, MarmotAppConfig, MarmotAppRuntime};
use cgka_traits::storage::{GroupStorage, MessageStorage};
use cgka_traits::{SendAcceptDisposition, StorageError};
use futures::future::BoxFuture;
use marmot_account::AccountHome;
use nostr_memory::MemoryDatabase;
use nostr_sdk::local_relay::{WritePolicy, WritePolicyResult};
use nostr_sdk::prelude::{Event, EventId, Kind, NostrDatabase};
use rusqlite::trace::{TraceEvent, TraceEventCodes};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{OnceLock, mpsc as gate};
use storage_sqlite::SqliteAccountStorage;
use tokio::runtime::{Builder, Handle};

const SETUP: Duration = Duration::from_secs(30);
const WINDOW: Duration = Duration::from_secs(10);

#[test]
fn receives_during_sqlite_hold_one_worker() {
    // A spare async worker can hide a synchronous wipe that stalls the scheduler.
    // Negative control: in AppClient::forget_group_local replace
    // `crate::runtime::run_blocking_in_place(|| { ... })?` with `(|| { ... })()?`.
    // `cargo nextest run -p marmot-app --lib --retries 0 -E 'test(receives_during_sqlite_hold_one_worker)'`
    // must see relay=true but pulse, live, public and readback=false before release.
    run_isolation(1);
}

#[test]
fn receives_during_sqlite_hold_two_workers() {
    run_isolation(2);
}

fn run_isolation(io_workers: usize) {
    let executor = |workers| {
        Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_stack_size(8 * 1024 * 1024)
            .enable_all()
            .build()
            .unwrap()
    };
    let root = tempfile::tempdir().unwrap();
    let peer_root = tempfile::tempdir().unwrap();
    let app = executor(io_workers);
    let controller = executor(2);
    controller.block_on(boxed(|| async {
        let database = Arc::new(MemoryDatabase::bounded(NonZeroUsize::new(8192).unwrap()));
        let arrivals = Arrivals::default();
        let (_relay, url) = relay_publishing_with(
            crate::tests::limited_relay::app_relay_builder()
                .database(database.clone())
                .write_policy(arrivals.clone()),
            Some(500),
        )
        .await;
        let handle = app.handle();
        let (runtime, abandoned, bob) = timeout(
            SETUP,
            handle.spawn(boxed(|| {
                start_accounts(root.path().to_owned(), url.clone())
            })),
        )
        .await
        .expect("A/B startup")
        .unwrap();
        let (peer, carol, group) =
            timeout(SETUP, boxed(|| start_peer(peer_root.path(), &url, &bob)))
                .await
                .expect("sender startup");
        let receiver = runtime.clone();
        let invited = group.clone();
        let events = timeout(
            SETUP,
            handle.spawn(boxed(move || async move {
                accept(&receiver, &invited).await;
                receiver.catch_up_accounts().await.unwrap();
                receiver.drain_in_flight_work().await.unwrap();
                receiver.subscribe()
            })),
        )
        .await
        .expect("B saved and accepted the Welcome")
        .unwrap();
        let chat = Chat {
            handle,
            runtime,
            peer,
            bob,
            carol,
            group,
            arrivals,
            database,
        };
        chat.exercise(io_workers, abandoned, root.path(), url, events)
            .await;
    }));
}

#[derive(Clone, Debug, Default)]
struct Arrivals(Arc<Mutex<HashMap<EventId, Instant>>>);

impl WritePolicy for Arrivals {
    fn admit_event<'a>(
        &'a self,
        event: &'a Event,
        _: &'a SocketAddr,
    ) -> BoxFuture<'a, WritePolicyResult> {
        Box::pin(async move {
            if event.kind == Kind::MlsGroupMessage {
                self.0
                    .lock()
                    .unwrap()
                    .entry(event.id)
                    .or_insert_with(Instant::now);
            }
            WritePolicyResult::Accept
        })
    }
}

fn open(root: &Path, url: String) -> MarmotApp {
    MarmotApp::with_relay_and_config(
        root,
        url,
        MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
}

async fn start(app: MarmotApp, labels: &[&str]) -> MarmotAppRuntime {
    let runtime = MarmotAppRuntime::new(app);
    runtime.reconcile_accounts().await.unwrap();
    for label in labels {
        runtime
            .accounts()
            .wait_for_account_network_startup_to_settle(label)
            .await
            .unwrap();
    }
    runtime
}

async fn start_accounts(
    root: std::path::PathBuf,
    url: String,
) -> (MarmotAppRuntime, GroupId, String) {
    let home = AccountHome::open(&root);
    home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap().account_id_hex;
    let runtime = start(open(&root, url), &["alice", "bob"]).await;
    let group = runtime
        .create_group("alice", "abandoned", &[], None)
        .await
        .unwrap()
        .operation
        .unwrap();
    runtime.publish_key_package("bob").await.unwrap();
    (runtime, group, bob)
}

async fn start_peer(root: &Path, url: &str, bob: &str) -> (MarmotAppRuntime, String, GroupId) {
    let carol = AccountHome::open(root)
        .create_account("carol")
        .unwrap()
        .account_id_hex;
    let app = open(root, url.to_owned());
    crate::tests::remember_test_member_inbox(&app, bob, url);
    let peer = start(app, &["carol"]).await;
    let group = peer
        .create_group_with_options(
            "carol",
            "inbound",
            &[bob.to_owned()],
            AppCreateGroupOptions {
                relays: Some(vec![url.to_owned()]),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .expect("B has a published KeyPackage");
    peer.drain_in_flight_work().await.unwrap();
    (peer, carol, group)
}

async fn accept(runtime: &MarmotAppRuntime, group: &GroupId) {
    let hex = hex::encode(group.as_slice());
    let mut check = interval(Duration::from_millis(10));
    check.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        check.tick().await;
        match runtime.subscribe_group_state("bob", &hex).await {
            Ok(_) => match runtime.accept_group_invite("bob", group).await {
                Ok(_) => return,
                Err(AppError::UnknownGroup(_) | AppError::AccountWorkerBusy) => (),
                Err(error) => panic!("B invite acceptance: {error}"),
            },
            Err(AppError::UnknownGroup(_) | AppError::AccountWorkerBusy) => (),
            Err(error) => panic!("B group lookup: {error}"),
        }
    }
}

struct Chat<'a> {
    handle: &'a Handle,
    runtime: MarmotAppRuntime,
    peer: MarmotAppRuntime,
    bob: String,
    carol: String,
    group: GroupId,
    arrivals: Arrivals,
    database: Arc<MemoryDatabase>,
}

tokio::task_local! { static PROBE: Arc<Probe>; }

// With replay ingress open, the adapter also sends live subscription frames
// through native batches. Scope only the worker turn, never an explicit sync.
pub(super) fn observe_native_turn<F: Future>(
    shared: &RuntimeSharedServices,
    turn: F,
) -> impl Future<Output = F::Output> + use<F> {
    match shared.isolation_probe.get() {
        Some(probe) => PROBE.scope(probe.clone(), turn).left_future(),
        None => turn.right_future(),
    }
}

pub(crate) fn native_delivery(label: &str, delivery: &cgka_traits::TransportDelivery) {
    if delivery.source.subscription_id.is_some()
        && let Ok(id) = delivery.message.id.as_slice().try_into()
    {
        let _ = PROBE.try_with(|probe| probe.delivery(label, id));
    }
}

type Gate = (oneshot::Sender<Instant>, gate::Receiver<()>);

pub(crate) struct Probe {
    group: GroupId,
    receiver: &'static str,
    companions: Vec<Arc<Self>>,
    pending: tokio::sync::Notify,
    gate: Mutex<Option<Gate>>,
    deliveries: Mutex<HashMap<[u8; 32], Instant>>,
    admitted: OnceLock<Instant>,
    engine: OnceLock<(Instant, Instant)>,
    taken: OnceLock<Instant>,
    exit: OnceLock<(Instant, bool)>,
    storage: OnceLock<SqliteAccountStorage>,
}

impl Probe {
    fn arm(group: GroupId) -> (Arc<Self>, oneshot::Receiver<Instant>, gate::Sender<()>) {
        let (entered, entry) = oneshot::channel();
        let (release, wait) = gate::channel();
        let probe = Arc::new(Self {
            group,
            receiver: "bob",
            companions: Vec::new(),
            pending: tokio::sync::Notify::new(),
            gate: Mutex::new(Some((entered, wait))),
            deliveries: Mutex::default(),
            admitted: OnceLock::new(),
            engine: OnceLock::new(),
            taken: OnceLock::new(),
            exit: OnceLock::new(),
            storage: OnceLock::new(),
        });
        (probe, entry, release)
    }

    pub(super) fn delivery(&self, label: &str, id: [u8; 32]) {
        if label == self.receiver {
            self.deliveries
                .lock()
                .unwrap()
                .entry(id)
                .or_insert_with(Instant::now);
        }
    }

    fn begin(
        self: &Arc<Self>,
        handle: &Handle,
        runtime: MarmotAppRuntime,
    ) -> JoinHandle<Result<bool, AppError>> {
        self.begin_for(handle, runtime, "alice")
    }

    fn begin_for(
        self: &Arc<Self>,
        handle: &Handle,
        runtime: MarmotAppRuntime,
        label: &'static str,
    ) -> JoinHandle<Result<bool, AppError>> {
        let group = self.group.clone();
        handle.spawn(PROBE.scope(self.clone(), async move {
            runtime.forget_group_local(label, &group).await
        }))
    }
}

// PROFILE runs after the marker write, before the transaction deletes the group and commits.
fn pause(event: TraceEvent<'_>) {
    if let TraceEvent::Profile(statement, _) = event
        && statement
            .sql()
            .trim_start()
            .starts_with("INSERT INTO locally_forgotten_groups")
    {
        let _ = PROBE.try_with(|probe| {
            let gate = probe.gate.lock().ok().and_then(|mut gate| gate.take());
            if let Some((entered, wait)) = gate {
                let _ = entered.send(Instant::now());
                let explicit = wait.recv_timeout(Duration::from_secs(15)).is_ok();
                let _ = probe.exit.set((Instant::now(), explicit));
            }
        });
    }
}

struct ClearTrace<'a>(&'a SqliteAccountStorage);

impl Drop for ClearTrace<'_> {
    fn drop(&mut self) {
        let _ = self
            .0
            .trace_queries_for_test(TraceEventCodes::empty(), None);
    }
}

pub(super) fn admitted(group: &GroupId) {
    let _ = PROBE.try_with(|probe| {
        if &probe.group == group {
            let _ = probe.admitted.set(Instant::now());
        }
    });
}

pub(super) async fn forget(
    shared: &RuntimeSharedServices,
    client: &mut AppClient,
    group: &GroupId,
    taken: Instant,
) -> Result<bool, AppError> {
    let Some(probe) = shared
        .isolation_probe
        .get()
        .and_then(|probe| {
            std::iter::once(probe)
                .chain(&probe.companions)
                .find(|p| &p.group == group)
        })
        .filter(|p| p.taken.set(taken).is_ok())
    else {
        return client.forget_group_local(group).await;
    };
    let storage = probe.storage.get_or_init(|| client.engine_storage.clone());
    let _clear = ClearTrace(storage);
    storage
        .trace_queries_for_test(TraceEventCodes::SQLITE_TRACE_PROFILE, Some(pause))
        .unwrap();
    client
        .runtime
        .session_mut()
        .take_forget_engine_window_for_test();
    // The worker does not inherit the host caller's task local.
    let result = {
        let call = PROBE.scope(probe.clone(), client.forget_group_local(group));
        tokio::pin!(call);
        std::future::poll_fn(|cx| {
            let poll = call.as_mut().poll(cx);
            if poll.is_pending() {
                probe.pending.notify_one();
            }
            poll
        })
        .await
    };
    if let Some((start, end, ok)) = client
        .runtime
        .session_mut()
        .take_forget_engine_window_for_test()
    {
        probe.engine.set((start, end)).unwrap();
        let recorder = shared.observer.performance();
        if let Some(admitted) = probe.admitted.get() {
            recorder.record_runtime(
                RuntimeOp::ForgetAdmissionToEngine,
                start - *admitted,
                TelemetryOutcome::Success,
            );
        }
        recorder.record_runtime(
            RuntimeOp::ForgetEngine,
            end - start,
            if ok {
                TelemetryOutcome::Success
            } else {
                TelemetryOutcome::Failure
            },
        );
    }
    result
}

fn recorded_once(runtime: &MarmotAppRuntime) -> bool {
    let snapshot = runtime.app_performance_snapshot();
    [RuntimeOp::ForgetAdmissionToEngine, RuntimeOp::ForgetEngine]
        .iter()
        .all(|op| {
            snapshot
                .runtime_operations
                .iter()
                .any(|row| row.operation == *op && row.completed == 1 && row.successes == 1)
        })
}

struct Exchange {
    text: String,
    inner: Option<String>,
    sent: Instant,
    relay: Option<Instant>,
    live: Option<Instant>,
    public: Option<Instant>,
    read: Option<Instant>,
}

impl Exchange {
    fn ordered(&self) -> bool {
        matches!((self.relay, self.live, self.public, self.read),
            (Some(relay), Some(live), Some(public), Some(read))
                if self.sent <= relay && relay <= live && live <= public && public <= read)
    }

    fn report(&self, stage: &str, origin: Instant) {
        let elapsed = |time: Instant| time.duration_since(origin);
        eprintln!(
            "{stage} B send={:?} published={} relay={:?} live={:?} public={:?} readback={:?}",
            elapsed(self.sent),
            self.inner.is_some(),
            self.relay.map(elapsed),
            self.live.map(elapsed),
            self.public.map(elapsed),
            self.read.map(elapsed)
        );
    }
}

impl Chat<'_> {
    // The sender stores the signed wrapper by Nostr id. The receiver deduplicates
    // rewraps by SHA-256 of the MLS wire bytes inside that same wrapper.
    fn received_source(&self, outer: &EventId) -> Option<String> {
        let storage = self.peer.accounts.app.account_storage("carol").ok()?;
        let record = storage
            .get_message(&cgka_traits::MessageId::new(outer.to_bytes()))
            .ok()?;
        let payload = cgka_traits::StoredMessagePayload::decode(&record.payload).ok()?;
        Some(hex::encode(Sha256::digest(
            &payload.as_openmls_wire()?.payload,
        )))
    }

    async fn publish(&self, text: &str) -> Option<(String, EventId, Instant)> {
        let summary = self
            .peer
            .send_message("carol", &self.group, text.as_bytes().to_vec())
            .await
            .ok()?;
        let [inner] = summary.message_ids.as_slice() else {
            return None;
        };
        if summary.accept_disposition != SendAcceptDisposition::Published || summary.published != 1
        {
            return None;
        }
        let source = self
            .peer
            .timeline_message("carol", &hex::encode(self.group.as_slice()), inner)
            .ok()??
            .source_message_id_hex?;
        let id = EventId::from_hex(&source).ok()?;
        let event = self.database.event_by_id(&id).await.ok()??;
        let arrival = *self.arrivals.0.lock().unwrap().get(&id)?;
        (event.kind == Kind::MlsGroupMessage).then(|| (inner.clone(), id, arrival))
    }

    async fn exchange(
        &self,
        probe: &Probe,
        deadline: TokioInstant,
        events: &mut broadcast::Receiver<MarmotAppEvent>,
        reads: &mut tokio::task::JoinSet<bool>,
    ) -> Exchange {
        let text = format!("isolation-{:016x}", UnwrapErr(SysRng).next_u64());
        let sent = Instant::now();
        let mut publication = None;
        let mut receipt = None;
        let mut read = None;
        let receiver = async {
            loop {
                let event = match events.recv().await {
                    Ok(event) => event,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if let MarmotAppEvent::MessageReceived(event) = event
                    && event.account_label == probe.receiver
                    && event.account_id_hex == self.bob
                    && event.message.group_id == self.group
                    && event.message.sender == self.carol
                    && event.message.kind == 9
                    && event.message.plaintext == text
                {
                    receipt = Some((Instant::now(), event.message));
                    break;
                }
            }
        };
        let _ = tokio::time::timeout_at(deadline, async {
            tokio::join!(
                async {
                    publication = self.publish(&text).await;
                },
                receiver
            );
        })
        .await;
        let mut live = None;
        let mut public = None;
        if let Some((inner, id, _)) = &publication {
            live = probe.deliveries.lock().unwrap().get(id.as_bytes()).copied();
            if let Some((at, message)) = receipt
                && message.message_id_hex == *inner
                && self.received_source(id).as_ref() == Some(&message.source_message_id_hex)
            {
                public = Some(at);
                let runtime = self.runtime.clone();
                let group = hex::encode(self.group.as_slice());
                reads.spawn_on(
                    async move {
                        runtime
                            .message_by_id("bob", &group, &message.message_id_hex)
                            .is_ok_and(|row| {
                                row.is_some_and(|row| {
                                    row.message_id_hex == message.message_id_hex
                                        && row.group_id_hex == group
                                        && row.sender == message.sender
                                        && row.kind == 9
                                        && row.plaintext == message.plaintext
                                        && !row.invalidated
                                })
                            })
                    },
                    self.handle,
                );
                if matches!(
                    tokio::time::timeout_at(deadline, reads.join_next()).await,
                    Ok(Some(Ok(true)))
                ) {
                    read = Some(Instant::now());
                }
            }
        }
        Exchange {
            text,
            sent,
            live,
            public,
            read,
            relay: publication.as_ref().map(|p| p.2),
            inner: publication.map(|p| p.0),
        }
    }

    async fn hold_alice_wave(&self, url: String) -> Arc<crate::client::welcome_waves::WaveStart> {
        self.peer.publish_key_package("carol").await.unwrap();
        let runtime = self.runtime.clone();
        let carol = self.carol.clone();
        self.handle
            .spawn(boxed(move || async move {
                let app = &runtime.accounts.app;
                crate::tests::remember_test_member_inbox(app, &carol, &url);
                let wave = app.inner.welcome_waves_in_flight.hold_next_start();
                runtime
                    .create_group_with_options(
                        "alice",
                        "invitation",
                        &[carol],
                        AppCreateGroupOptions {
                            relays: Some(vec![url]),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap()
                    .operation
                    .expect("Alice can invite Carol");
                wave.ready.notified().await;
                wave
            }))
            .await
            .unwrap()
    }

    async fn exercise(
        &self,
        workers: usize,
        abandoned: GroupId,
        root: &Path,
        url: String,
        mut events: broadcast::Receiver<MarmotAppEvent>,
    ) {
        let (probe, entry, release) = Probe::arm(abandoned);
        let runtime = self.runtime.clone();
        let armed = probe.clone();
        self.handle
            .spawn(async move {
                assert!(runtime.shared.isolation_probe.set(armed).is_ok());
            })
            .await
            .unwrap();

        let mut reads = tokio::task::JoinSet::new();
        let warm = self
            .exchange(&probe, TokioInstant::now() + SETUP, &mut events, &mut reads)
            .await;
        warm.report("warm-up", warm.sent);
        if !warm.ordered() {
            self.close().await;
            panic!("invalid live B route before A's write");
        }

        let wave = timeout(SETUP, self.hold_alice_wave(url.clone()))
            .await
            .expect("Alice's detached Welcome did not start");
        let origin = Instant::now();
        let forget = probe.begin(self.handle, self.runtime.clone());
        let entered = timeout(SETUP, entry).await.ok().and_then(Result::ok);
        wave.resume.notify_one();
        let Some(sql) = entered else {
            drop(release);
            let _ = timeout(SETUP, forget).await;
            self.close().await;
            panic!("workers={workers}: A never entered the SQLite marker write");
        };
        let deadline = (sql + WINDOW).into();
        let mut pulse = self.handle.spawn(async { Instant::now() });
        let (measured, pulse_result, wave_result) = tokio::join!(
            self.exchange(&probe, deadline, &mut events, &mut reads),
            tokio::time::timeout_at(deadline, &mut pulse),
            tokio::time::timeout_at(deadline, wave.polled.notified()),
        );
        let pending = !forget.is_finished();
        let polled = matches!(pulse_result, Ok(Ok(at)) if at < sql + WINDOW);
        let released = Instant::now();
        let signalled = release.send(()).is_ok();

        let settled = timeout(SETUP, async {
            let result = forget.await;
            if pulse_result.is_err() {
                let _ = pulse.await;
            }
            while reads.join_next().await.is_some() {}
            matches!(result, Ok(Ok(true)))
        })
        .await
        .unwrap_or(false);
        let admitted = probe.admitted.get().copied();
        let taken = probe.taken.get().copied();
        let engine = probe.engine.get().copied();
        let exit = probe.exit.get().copied();
        let elapsed = |time: Instant| time.duration_since(origin);
        eprintln!(
            "workers={workers} A admitted={:?} taken={:?} engine_start={:?} sql={:?} release={:?} exit={:?} returned={:?} admission_to_engine={:?} engine={:?} settled={settled}",
            admitted.map(elapsed),
            taken.map(elapsed),
            engine.map(|(start, _)| elapsed(start)),
            elapsed(sql),
            elapsed(released),
            exit.map(|(end, _)| elapsed(end)),
            engine.map(|(_, end)| elapsed(end)),
            admitted
                .zip(engine)
                .map(|(a, (start, _))| start.duration_since(a)),
            engine.map(|(start, end)| end - start)
        );
        measured.report("probe", origin);
        eprintln!(
            "pre-release: A_pending={pending} pulse={polled} relay={} live={} public={} readback={} explicit_release={}",
            measured.relay.is_some(),
            measured.live.is_some(),
            measured.public.is_some(),
            measured.read.is_some(),
            signalled && matches!(exit, Some((_, true)))
        );
        let ordered = matches!((admitted, taken, engine, exit, measured.read),
            (Some(a), Some(t), Some((start, end)), Some((left, true)), Some(read))
                if a <= t && t <= start && start <= sql && sql <= measured.sent
                    && read < released && released <= left && left <= end && read < sql + WINDOW);
        let valid = ordered && settled && signalled && pending && measured.ordered();
        let durable = self.finish(&probe, root, url, [warm, measured]).await;
        assert!(polled, "app executor did not poll the pulse before release");
        assert!(
            wave_result.is_ok(),
            "Alice's Welcome blocked its async worker"
        );
        assert!(
            valid,
            "workers={workers}: B must receive and read the exact live publication during A's SQLite write"
        );
        assert!(
            durable,
            "forget, telemetry, close fence or reopened messages differed"
        );
    }

    async fn close(&self) {
        let runtime = self.runtime.clone();
        // Stop the workers' test-only live read comparisons before closing their
        // databases. The original engine handle must still be fenced by close.
        let local = self.handle.spawn(boxed(move || async move {
            runtime.shutdown().await;
            runtime.shutdown_and_close().await.unwrap();
            assert!(runtime.storage_is_closed());
        }));
        timeout(SETUP, async {
            self.peer.shutdown().await;
            let (local, peer) = tokio::join!(local, self.peer.shutdown_and_close());
            local.unwrap();
            peer.unwrap();
            assert!(self.peer.storage_is_closed());
        })
        .await
        .expect("terminal close");
    }

    async fn finish(
        &self,
        probe: &Arc<Probe>,
        root: &Path,
        url: String,
        messages: [Exchange; 2],
    ) -> bool {
        let runtime = self.runtime.clone();
        let group = probe.group.clone();
        let after = self.handle.spawn(boxed(move || async move {
            let alice = runtime.accounts.app.account_storage("alice").unwrap();
            let bob = runtime.accounts.app.account_storage("bob").unwrap();
            let cutoff = alice.group_local_reset_cutoff(&group).unwrap();
            let repeat = runtime.forget_group_local("alice", &group).await;
            let valid = matches!(repeat, Ok(false))
                && recorded_once(&runtime)
                && cutoff.is_some_and(|at| forgotten(&alice, &group, at));
            (alice, bob, cutoff, valid)
        }));
        let after = timeout(SETUP, after).await;
        self.close().await;
        let Ok(Ok((alice, bob, Some(cutoff), valid))) = after else {
            return false;
        };
        let probe = probe.clone();
        let root = root.to_owned();
        let chat = hex::encode(self.group.as_slice());
        let reopen = self.handle.spawn(boxed(move || async move {
            let engine = probe.storage.get().expect("original engine handle");
            let closed = alice.is_closed() && bob.is_closed() && engine.is_closed()
                && matches!(engine.forget_group_local(&probe.group, cutoff), Err(StorageError::Closed(_)));

            // No workers or network replay can repair the rows before these reads.
            let fresh = MarmotAppRuntime::new(open(&root, url));
            let storage = fresh.accounts.app.account_storage("alice").unwrap();
            let persisted = forgotten(&storage, &probe.group, cutoff);
            let rows = fresh.messages_after_insert_order("bob", AppMessageQuery {
                group_id_hex: Some(chat), ..Default::default()
            }, 0).unwrap();
            let mut previous = 0;
            let received = messages.iter().all(|message| {
                let Some(id) = message.inner.as_ref() else { return false };
                let mut matching = rows.iter().filter(|row| row.message_id_hex == *id);
                let Some(row) = matching.next() else { return false };
                let ok = matching.next().is_none() && !row.invalidated && row.kind == 9
                    && row.plaintext == message.text && row.insert_order > previous;
                previous = row.insert_order;
                ok
            });
            fresh.shutdown_and_close().await.unwrap();
            assert!(fresh.storage_is_closed());
            eprintln!("repeat_and_samples={valid} closed={closed} reopened_reset={persisted} reopened_chats={received}");
            valid && closed && persisted && received
        }));
        timeout(SETUP, reopen)
            .await
            .expect("reopen and close")
            .unwrap()
    }
}

fn forgotten(
    storage: &SqliteAccountStorage,
    group: &GroupId,
    cutoff: cgka_traits::Timestamp,
) -> bool {
    matches!(storage.get_group(group), Err(StorageError::NotFound))
        && storage.is_group_forgotten(group).unwrap()
        && storage.group_local_reset_cutoff(group).unwrap() == Some(cutoff)
}

fn scripted_app(root: &Path) -> MarmotApp {
    MarmotApp::with_relay(root, "wss://relay.example")
        .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()))
}

async fn managed_groups<const N: usize>(
    root: &Path,
    labels: [&str; N],
) -> (MarmotAppRuntime, [GroupId; N]) {
    let home = AccountHome::open(root);
    for label in labels {
        home.create_account(label).unwrap();
    }
    let runtime = start(scripted_app(root), &labels).await;
    let mut groups = Vec::with_capacity(N);
    for label in labels {
        let created = boxed(|| runtime.create_group(label, "abandoned", &[], None))
            .await
            .unwrap();
        groups.push(created.operation.unwrap());
    }
    (runtime, groups.try_into().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forget_waits_for_capacity_without_mutating() {
    let root = tempfile::tempdir().unwrap();
    let (runtime, [a, b, c]) =
        boxed(|| managed_groups(root.path(), ["alice", "bob", "carol"])).await;
    let storage = runtime.accounts.app.account_storage("carol").unwrap();
    let commands = runtime.accounts.worker_commands("carol").await.unwrap();
    let (mut alice, entry_a, release_a) = Probe::arm(a);
    let (bob, entry_b, release_b) = Probe::arm(b);
    let (carol, mut entry_c, release_c) = Probe::arm(c);
    Arc::get_mut(&mut alice).unwrap().companions = vec![bob.clone(), carol.clone()];
    assert!(runtime.shared.isolation_probe.set(alice.clone()).is_ok());
    let handle = Handle::current();
    let first = alice.begin(&handle, runtime.clone());
    let second = bob.begin_for(&handle, runtime.clone(), "bob");
    timeout(WINDOW, async {
        tokio::try_join!(entry_a, entry_b).unwrap();
        let third = carol.begin_for(&handle, runtime.clone(), "carol");
        // The worker must poll the client and yield before entering SQLite.
        tokio::select! {
            biased;
            _ = &mut entry_c => panic!("Carol entered SQLite with both slots held"),
            _ = carol.pending.notified() => {}
        }
        let (respond, mut repeat) = oneshot::channel();
        commands
            .try_send(
                GroupCommand::ForgetGroupLocal {
                    group_id: carol.group.clone(),
                    respond,
                }
                .into(),
            )
            .unwrap();
        assert_eq!(
            runtime.accounts.app.inner.forget_slots.available_permits(),
            0
        );
        assert!(!third.is_finished());
        assert!(matches!(
            repeat.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        storage
            .get_group(&carol.group)
            .expect("waiting must not erase the group");
        assert_eq!(
            storage.group_local_reset_cutoff(&carol.group).unwrap(),
            None
        );

        release_a.send(()).unwrap();
        let entered = entry_c.await.unwrap();
        assert!(first.await.unwrap().unwrap());
        assert!(matches!(
            repeat.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        release_c.send(()).unwrap();
        assert!(third.await.unwrap().unwrap());
        assert!(!repeat.await.unwrap().unwrap());
        let (start, _) = carol.engine.get().unwrap();
        assert!(alice.exit.get().unwrap().0 <= *start && *start <= entered);
        let cutoff = storage
            .group_local_reset_cutoff(&carol.group)
            .unwrap()
            .unwrap();
        assert!(forgotten(&storage, &carol.group, cutoff));
        assert!(
            !runtime
                .forget_group_local("carol", &carol.group)
                .await
                .unwrap()
        );
        assert!(forgotten(&storage, &carol.group, cutoff));
        assert!(!second.is_finished());
        release_b.send(()).unwrap();
        assert!(second.await.unwrap().unwrap());
    })
    .await
    .expect("Carol's queued forget and repeat must finish with Bob still in SQLite");
    for probe in [&alice, &bob, &carol] {
        assert!(matches!(probe.exit.get(), Some((_, true))));
    }
    assert_eq!(
        runtime.accounts.app.inner.forget_slots.available_permits(),
        2
    );
    runtime.shutdown().await;
    runtime.shutdown_and_close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_close_waits_for_forget_after_caller_cancellation() {
    let root = tempfile::tempdir().unwrap();
    let (runtime, [group]) = boxed(|| managed_groups(root.path(), ["alice"])).await;
    let (probe, entry, release) = Probe::arm(group);
    assert!(runtime.shared.isolation_probe.set(probe.clone()).is_ok());
    let caller = probe.begin(&Handle::current(), runtime.clone());
    timeout(WINDOW, entry).await.unwrap().unwrap();
    let engine = probe.storage.get().unwrap();
    let closer = engine.closer();
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    let closing = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.shutdown_and_close().await }
    });
    // The engine rejects new operations before close can take its connection.
    timeout(WINDOW, async {
        while !engine.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("terminal close must reach the held engine");
    assert!(!closing.is_finished());
    assert!(!runtime.storage_is_closed());
    assert!(!closer.is_released());
    release.send(()).unwrap();
    timeout(SETUP, closing).await.unwrap().unwrap().unwrap();
    assert!(matches!(probe.exit.get(), Some((_, true))));
    assert!(runtime.storage_is_closed() && closer.is_released());

    let fresh = MarmotAppRuntime::new(scripted_app(root.path()));
    let storage = fresh.accounts.app.account_storage("alice").unwrap();
    let cutoff = storage
        .group_local_reset_cutoff(&probe.group)
        .unwrap()
        .unwrap();
    assert!(forgotten(&storage, &probe.group, cutoff));
    assert!(matches!(
        engine.forget_group_local(&probe.group, cutoff),
        Err(StorageError::Closed(_))
    ));
    fresh.shutdown_and_close().await.unwrap();
}

//! Real managed-worker scheduling under overdue confirmed relay replication.
use super::*;
use cgka_traits::storage::StorageProvider;

#[derive(Clone, Debug)]
enum Observation {
    Turn {
        pending: usize,
        buffered: usize,
        yielded: bool,
    },
    Command(bool),
    /// The worker looked for a durable send to owe a turn. `busy` when it could
    /// not tell, `woken` when a wake brought the look.
    Look {
        busy: bool,
        woken: bool,
        at: TokioInstant,
    },
    /// The worker looked for a durable send to run. It may find none, or no turn.
    Drain(TokioInstant),
    /// The worker selected this durable send and runs it.
    Sent(String),
    /// A unit of background work, which a durable send takes turns with. The
    /// worker can also force a "scheduled" one ahead of a send.
    Background(&'static str),
    /// A recovery turn the top of the loop served before it looked for a send.
    RecoveryTurn,
    /// A catch-up slice started.
    Slice,
    /// A catch-up slice saw a waiting durable send, so it ends after a delivery.
    SliceSawSend,
    Pass,
}

/// Something a test holds until this is dropped.
type Held = Box<dyn std::any::Any + Send>;
type Hold = Box<dyn FnOnce() -> Held + Send>;

struct Probe {
    observations: Mutex<Vec<Observation>>,
    tail_barrier: Mutex<Option<Arc<tokio::sync::Barrier>>>,
    tail_delay: Duration,
    /// Wake the recovery runner in every pass, so it always has a turn to send.
    recovery_busy: std::sync::atomic::AtomicBool,
    /// Runs once, when the worker next looks for a durable send. What it returns
    /// lasts until the worker has looked.
    before_look: Mutex<Option<Hold>>,
    /// Runs once, when the worker next gives a durable send its turn. What it
    /// returns lasts until that turn is over.
    before_send: Mutex<Option<Hold>>,
    /// Allow no convergence pass after the next one.
    last_pass: std::sync::atomic::AtomicBool,
}

static PROBES: std::sync::LazyLock<Mutex<HashMap<String, Arc<Probe>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn probe(account: &str) -> Option<Arc<Probe>> {
    PROBES.lock().unwrap().get(account).cloned()
}

pub(in crate::runtime::account_worker) fn record_turn(
    account: &str,
    pending: usize,
    buffered: usize,
    yielded: bool,
) {
    if let Some(probe) = probe(account) {
        probe.observations.lock().unwrap().push(Observation::Turn {
            pending,
            buffered,
            yielded,
        });
    }
}

pub(in crate::runtime::account_worker) fn record_command(
    account: &str,
    command: &AccountWorkerCommand,
) {
    if let AccountWorkerCommand::Group(cmd) = command
        && let GroupCommand::SetGroupArchived { archived, .. } = cmd.as_ref()
        && let Some(probe) = probe(account)
    {
        probe
            .observations
            .lock()
            .unwrap()
            .push(Observation::Command(*archived));
    }
}

pub(in crate::runtime::account_worker) fn record_drain(account: &str) {
    if let Some(probe) = probe(account) {
        probe
            .observations
            .lock()
            .unwrap()
            .push(Observation::Drain(TokioInstant::now()));
    }
}

pub(in crate::runtime::account_worker) fn before_look(account: &str) -> Option<Held> {
    let before_look = probe(account)?.before_look.lock().unwrap().take()?;
    Some(before_look())
}

pub(in crate::runtime::account_worker) fn after_look(
    account: &str,
    held: Option<Held>,
    busy: bool,
    woken: bool,
) {
    drop(held);
    if let Some(probe) = probe(account) {
        probe.observations.lock().unwrap().push(Observation::Look {
            busy,
            woken,
            at: TokioInstant::now(),
        });
    }
}

pub(in crate::runtime::account_worker) fn before_send(account: &str) -> Option<Held> {
    let before_send = probe(account)?.before_send.lock().unwrap().take()?;
    Some(before_send())
}

pub(in crate::runtime::account_worker) fn record_sent(account: &str, message_id_hex: &str) {
    if let Some(probe) = probe(account) {
        probe
            .observations
            .lock()
            .unwrap()
            .push(Observation::Sent(message_id_hex.to_owned()));
    }
}

pub(in crate::runtime::account_worker) fn record_slice(account: &str) {
    if let Some(probe) = probe(account) {
        probe.observations.lock().unwrap().push(Observation::Slice);
    }
}

pub(in crate::runtime::account_worker) fn record_background(account: &str, unit: &'static str) {
    if let Some(probe) = probe(account) {
        probe
            .observations
            .lock()
            .unwrap()
            .push(Observation::Background(unit));
    }
}

pub(in crate::runtime::account_worker) fn keep_recovery_busy(
    account: &str,
    routing: &crate::AppTransportRouting,
) {
    if let Some(probe) = probe(account)
        && probe
            .recovery_busy
            .load(std::sync::atomic::Ordering::SeqCst)
    {
        routing.wake_recovery_runner();
    }
}

pub(in crate::runtime::account_worker) fn record_recovery_turn(account: &str) {
    if let Some(probe) = probe(account) {
        probe
            .observations
            .lock()
            .unwrap()
            .push(Observation::RecoveryTurn);
    }
}

pub(in crate::runtime::account_worker) fn record_slice_saw_send(account: &str) {
    if let Some(probe) = probe(account) {
        probe
            .observations
            .lock()
            .unwrap()
            .push(Observation::SliceSawSend);
    }
}

pub(in crate::runtime::account_worker) async fn pass_tail(account: &str) {
    if let Some(probe) = probe(account) {
        probe.observations.lock().unwrap().push(Observation::Pass);
        if probe
            .last_pass
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
                .lock()
                .unwrap()
                .insert(account.to_owned());
        }
        let barrier = probe.tail_barrier.lock().unwrap().take();
        if let Some(barrier) = barrier {
            barrier.wait().await;
            barrier.wait().await;
        }
        // Model ordinary local tail work exceeding the existing 10ms floor;
        // no production interval or frozen retry timestamp is changed.
        sleep(probe.tail_delay).await;
    }
}

struct ProbeGuard(String);
impl Drop for ProbeGuard {
    fn drop(&mut self) {
        PROBES.lock().unwrap().remove(&self.0);
        HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
            .lock()
            .unwrap()
            .remove(&self.0);
    }
}

/// Counts account-worker loop turns recorded via [`record_turn`] for one
/// account until dropped.
pub(in crate::runtime) struct TurnObserver {
    _guard: ProbeGuard,
    probe: Arc<Probe>,
}

impl TurnObserver {
    pub(in crate::runtime) fn install(account_id_hex: String) -> Self {
        let probe = Arc::new(Probe {
            observations: Mutex::new(Vec::new()),
            tail_barrier: Mutex::new(None),
            tail_delay: Duration::ZERO,
            recovery_busy: std::sync::atomic::AtomicBool::new(false),
            before_look: Mutex::new(None),
            before_send: Mutex::new(None),
            last_pass: std::sync::atomic::AtomicBool::new(false),
        });
        PROBES
            .lock()
            .unwrap()
            .insert(account_id_hex.clone(), probe.clone());
        Self {
            _guard: ProbeGuard(account_id_hex),
            probe,
        }
    }

    pub(in crate::runtime) fn turns(&self) -> usize {
        self.probe
            .observations
            .lock()
            .unwrap()
            .iter()
            .filter(|obs| matches!(obs, Observation::Turn { .. }))
            .count()
    }
}

fn queue_archive(
    commands: &WorkerCommands,
    group: &GroupId,
    archived: bool,
) -> oneshot::Receiver<Result<AppGroupRecord, AppError>> {
    let (respond, response) = oneshot::channel();
    commands
        .try_send(
            GroupCommand::SetGroupArchived {
                group_id: group.clone(),
                archived,
                respond,
            }
            .into(),
        )
        .unwrap();

    response
}

fn queue_send(
    commands: &WorkerCommands,
    group: &GroupId,
    text: &str,
) -> oneshot::Receiver<Result<SendSummary, AppError>> {
    let (respond, response) = oneshot::channel();
    commands
        .try_send(
            MessagingCommand::SendMessage {
                enqueued_at: PerformanceTimer::start(),
                queued: None,
                group_id: group.clone(),
                payload: text.as_bytes().to_vec(),
                respond,
            }
            .into(),
        )
        .unwrap();
    response
}

async fn queue_state_read(
    commands: &WorkerCommands,
    group: &GroupId,
) -> oneshot::Receiver<Result<AppGroupMlsState, AppError>> {
    let (respond, reply) = ReadReply::unobserved();
    commands
        .send(
            GroupCommand::GroupMlsState {
                group_id: group.clone(),
                respond,
            }
            .into(),
        )
        .await
        .unwrap();

    reply
}

async fn start_caught_up(app: &MarmotApp) -> crate::MarmotAppRuntime {
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();

    runtime
}

async fn ready_window(
    runtime: &crate::MarmotAppRuntime,
    group: &GroupId,
    wait: Duration,
) -> (WorkerCommands, crate::RuntimeConversationWindowSubscription) {
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let mut window = runtime
        .open_conversation_window("alice", group, Default::default())
        .await
        .unwrap();
    while window.snapshot.presentation.header.epoch.is_none() {
        window.snapshot = timeout(wait, window.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    (commands, window)
}

fn register_probe(
    alice: &str,
    barrier: Option<Arc<tokio::sync::Barrier>>,
    delay: Duration,
) -> Arc<Probe> {
    let probe = Arc::new(Probe {
        observations: Mutex::new(Vec::new()),
        tail_barrier: Mutex::new(barrier),
        tail_delay: delay,
        recovery_busy: Default::default(),
        before_look: Default::default(),
        before_send: Default::default(),
        last_pass: Default::default(),
    });
    PROBES
        .lock()
        .unwrap()
        .insert(alice.to_owned(), probe.clone());

    probe
}

pub(super) async fn hold_startup(runtime: &crate::MarmotAppRuntime) -> Arc<tokio::sync::Barrier> {
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(barrier.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(5), barrier.wait())
        .await
        .unwrap();

    barrier
}

async fn hold_catch_up(
    runtime: &crate::MarmotAppRuntime,
    alice: &str,
    reason: &str,
) -> (
    Arc<tokio::sync::Barrier>,
    tokio::task::JoinHandle<Result<(), AppError>>,
) {
    let pin = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_catch_up_barrier(alice, pin.clone());
    let catch_up = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.catch_up_accounts().await }
    });
    timeout(Duration::from_secs(15), pin.wait())
        .await
        .expect(reason);

    (pin, catch_up)
}

fn before_first_drain(observations: &[Observation]) -> &[Observation] {
    let first_drain = observations
        .iter()
        .position(|event| matches!(event, Observation::Drain(_)))
        .expect("durable submission drain must be observed");

    &observations[..first_drain]
}

fn commands_before_drain(observations: &[Observation]) -> Vec<bool> {
    before_first_drain(observations)
        .iter()
        .filter_map(|event| match event {
            Observation::Command(value) => Some(*value),
            _ => None,
        })
        .collect::<Vec<_>>()
}

fn assert_delivered(app: &MarmotApp, group_id_hex: &str, texts: &[String], phase: &str) {
    let stored_messages: std::collections::HashSet<String> = app
        .messages("alice")
        .unwrap()
        .into_iter()
        .filter(|msg| msg.group_id_hex == group_id_hex)
        .map(|msg| msg.plaintext)
        .collect();
    for expected in texts {
        assert!(
            stored_messages.contains(expected),
            "every delivery taken during {phase} must be applied: missing {expected}"
        );
    }
}

/// Both queued commands and confirmed secondary retries precede this durable
/// send. Overdue local passes must eventually give the durable owner a turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overdue_secondary_groups_service_durable_send_after_deferred_predecessors() {
    overdue_secondary_groups_service_durable_send(2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overdue_secondary_groups_service_durable_send_after_buffered_predecessors() {
    overdue_secondary_groups_service_durable_send(0).await;
}

async fn overdue_secondary_groups_service_durable_send(deferred_count: usize) {
    let dir = tempfile::tempdir().unwrap();
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://progress.example")
        .with_test_relay_client(relay.clone());
    let mut client = client_on_app_relay_plane(&app, "alice").await;
    let mut groups = Vec::new();
    // A copy cut off by a send backs off for 30 s. Three groups keep one overdue
    // to the last phase below.
    for name in ["first due group", "second due group", "third due group"] {
        groups.push(
            client
                .create_group_with_options(
                    name,
                    &[],
                    AppCreateGroupOptions {
                        relays: Some(vec![
                            "wss://index.example".into(),
                            "wss://progress.example".into(),
                        ]),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .operation
                .expect("eligible fixture members"),
        );
    }
    relay
        .block_indexer_publish
        .store(true, std::sync::atomic::Ordering::SeqCst);
    // The fixture's messages, which a second relay is still owed.
    let mut overdue = Vec::new();
    for group in &groups {
        let attempts = relay.attempted_event_ids().len();
        client
            .send(group, b"confirmed secondary fixture")
            .await
            .unwrap();
        overdue.extend(relay.attempted_event_ids().split_off(attempts));
        let retained = client
            .runtime
            .session()
            .outbound_fanouts_for_group(group)
            .unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].outcome().accepted_targets, 1);
        assert_eq!(retained[0].outcome().outstanding_targets, 1);
    }
    let last_seed = TokioInstant::now();
    drop(client);
    HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
        .lock()
        .unwrap()
        .insert(account.account_id_hex.clone());
    let probe_guard = ProbeGuard(account.account_id_hex.clone());
    let runtime = start_caught_up(&app).await;
    let (commands, mut window) = ready_window(&runtime, &groups[0], Duration::from_secs(5)).await;
    // Every real persisted 30s fanout cutoff must expire before the held pass.
    tokio::time::sleep_until(last_seed + Duration::from_secs(31)).await;
    let first_pass = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_scheduled_convergence_barrier(first_pass.clone());
    let tail = Arc::new(tokio::sync::Barrier::new(2));
    let probe = register_probe(
        &account.account_id_hex,
        Some(tail.clone()),
        Duration::from_millis(25),
    );
    HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
        .lock()
        .unwrap()
        .remove(&account.account_id_hex);
    let (respond, _response) = ReadReply::unobserved();
    commands
        .try_send(
            GroupCommand::GroupRecoveryStatus {
                group_id: groups[0].clone(),
                respond,
            }
            .into(),
        )
        .unwrap();
    timeout(Duration::from_secs(5), first_pass.wait())
        .await
        .unwrap();
    let mut predecessors = Vec::new();
    for archived in [true, false].into_iter().take(deferred_count) {
        predecessors.push(queue_archive(&commands, &groups[0], archived));
    }
    // This fences the two mutation commands into the deferred FIFO.
    held_unit_took_queued_commands(&commands).await;
    let accepted = runtime
        .submit_text(
            "alice",
            &groups[0],
            "durable after command predecessors".into(),
            "overdue-durable".into(),
        )
        .await
        .unwrap();
    let direct_response = queue_send(&commands, &groups[0], "direct and durable overlap");
    // Fence the direct command into the deferred FIFO before releasing the
    // pass, so both foreground signals are ready at its secondary retry.
    held_unit_took_queued_commands(&commands).await;
    let admission_gate = runtime
        .shared_services()
        .local_submission_gate(&account.account_id_hex);
    let held_admission = admission_gate.lock().await;
    first_pass.wait().await;
    timeout(Duration::from_secs(5), tail.wait()).await.unwrap();
    // These are still buffered in the channel when the finished pass returns.
    for archived in [true, false, true, false]
        .into_iter()
        .take(4 - deferred_count)
    {
        predecessors.push(queue_archive(&commands, &groups[0], archived));
    }
    tail.wait().await;
    // Repeated optional passes must preserve the ordinary 100ms gate-contention backoff.
    sleep(Duration::from_millis(700)).await;
    // A loaded machine may fit fewer looks into that sleep than the
    // assertions below need; hold admission until two have run.
    timeout(Duration::from_secs(5), async {
        while probe
            .observations
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, Observation::Look { busy: true, .. }))
            .count()
            < 2
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the held admission gate makes the worker look again");
    let admission_released = TokioInstant::now();
    drop(held_admission);
    let observed = timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = window.recv().await.unwrap().unwrap();
            if snapshot.page.page().messages.iter().any(|row| {
                row.message_id_hex == accepted.message_id_hex && row.source_message_id_hex.is_some()
            }) {
                break;
            }
        }
    })
    .await;
    let observations = probe.observations.lock().unwrap().clone();
    drop(probe_guard);
    // An open window reads after every send, and passes also take turns with
    // those commands.
    drop(window);
    // A group stays overdue, so a pass is ready again after every one.
    let mut attempts_before = 0;
    let mut last_send = String::new();
    let more = turns_after_hold(
        &app,
        &runtime,
        &account.account_id_hex,
        &groups[0],
        async || {
            let sends = submit_texts(&runtime, &groups[0], "durable amid overdue passes", 3).await;
            attempts_before = relay.attempted_event_ids().len();
            last_send = sends.last().unwrap().clone();
            sends
        },
    )
    .await;
    let last_send = app
        .timeline_message("alice", &hex::encode(groups[0].as_slice()), &last_send)
        .unwrap()
        .and_then(|row| row.source_message_id_hex)
        .expect("the last send published");
    // A pass between two sends tries no overdue copy. The copies wait until no
    // send is queued, then go out.
    let copies_around_last_send = || {
        let attempts = relay.attempted_event_ids().split_off(attempts_before);
        let last = attempts
            .iter()
            .position(|id| *id == last_send)
            .expect("the relay saw the last send");
        let copied = |ids: &[String]| ids.iter().any(|id| overdue.contains(id));
        (copied(&attempts[..last]), copied(&attempts[last..]))
    };
    // A pass can also yield while a send waits out the backoff of a held gate.
    // The turn it owes has no row, and ending that backoff costs no second one.
    let backed_off = turns_after_hold(
        &app,
        &runtime,
        &account.account_id_hex,
        &groups[0],
        async || {
            let sends = submit_texts(&runtime, &groups[0], "durable behind a held gate", 1).await;
            let admission = runtime
                .shared_services()
                .local_submission_gate(&account.account_id_hex)
                .lock_owned()
                .await;
            let probe = self::probe(&account.account_id_hex).unwrap();
            *probe.before_look.lock().unwrap() = Some(Box::new(move || Box::new(admission)));
            *probe.before_send.lock().unwrap() = Some(Box::new({
                let probe = probe.clone();
                move || {
                    probe
                        .last_pass
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    Box::new(())
                }
            }));
            sends
        },
    )
    .await;
    let copies_resumed = timeout(Duration::from_secs(10), async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        while !copies_around_last_send().1 {
            tick.tick().await;
        }
    })
    .await;
    let copied_early = copies_around_last_send().0;
    relay
        .block_indexer_publish
        .store(false, std::sync::atomic::Ordering::SeqCst);
    relay.indexer_publish_release.notify_waiters();
    runtime.shutdown_and_close().await.unwrap();
    observed.expect("overdue confirmed secondary groups must service the durable send while their ACKs remain held");
    let direct = direct_response.await.unwrap().unwrap();
    assert_eq!(
        direct.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    assert_eq!(direct.published, 1);
    for response in predecessors {
        response.await.unwrap().unwrap();
    }
    assert_turns_alternate(&more, 3, "convergence");
    assert!(
        !copied_early,
        "an overdue copy was tried while a send was queued"
    );
    copies_resumed.expect("overdue copies go out once no send is queued");
    assert!(
        backed_off
            .iter()
            .any(|event| matches!(event, Observation::Look { busy: true, .. })),
        "fixture must exercise a look at a held gate: {backed_off:?}"
    );
    let drains = backed_off
        .iter()
        .filter(|event| matches!(event, Observation::Drain(_) | Observation::Sent(_)))
        .collect::<Vec<_>>();
    assert!(
        matches!(drains[..], [Observation::Drain(_), Observation::Sent(_)]),
        "a turn owed during a backoff cost the send another one: {backed_off:?}"
    );
    let prior_commands = commands_before_drain(&observations);
    assert_eq!(
        prior_commands,
        vec![true, false, true, false],
        "all deferred and buffered predecessors must run before durable execution"
    );
    if deferred_count > 0 {
        assert!(observations.iter().any(|event| matches!(event, Observation::Turn { pending, .. } if *pending >= deferred_count)), "fixture must exercise the deferred FIFO");
    } else {
        assert!(observations.iter().any(|event| matches!(event, Observation::Turn { pending: 0, buffered, yielded: true } if *buffered > 0)), "fixture must exercise a buffered predecessor while the command arm is fairness-gated");
    }
    assert!(
        !observations
            .iter()
            .any(|event| matches!(event, Observation::Drain(at) if *at < admission_released)),
        "no send drains before a look has found its row"
    );
    let blocked_looks = observations
        .iter()
        .filter_map(|event| match event {
            Observation::Look { busy: true, at, .. } if *at < admission_released => Some(*at),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        blocked_looks.len() >= 2,
        "fixture must exercise repeated looks at a held gate"
    );
    assert!(
        blocked_looks
            .windows(2)
            .all(|times| times[1].duration_since(times[0]) >= Duration::from_millis(100)),
        "secondary pressure must not reset the ordinary 100ms retry backoff"
    );
    assert!(
        observations
            .iter()
            .filter(|event| matches!(event, Observation::Pass))
            .count()
            >= 2
    );
}

pub(super) async fn setup_continuous_delivery_catch_up_fixture(
    message_count: usize,
) -> (
    tempfile::TempDir,
    String,
    Arc<ScriptedPushRelayClient>,
    MarmotApp,
    GroupId,
    Vec<transport_nostr_peeler::NostrTransportEvent>,
    Vec<String>,
) {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice = home.create_account("alice").unwrap();
    let bob = home.create_account("bob").unwrap();
    let (group, published_events, texts) = {
        let setup_relay = Arc::new(ScriptedPushRelayClient::default());
        let setup_app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(setup_relay.clone());
        setup_relay.connect_relays(&["wss://relay.example"]).await;
        crate::tests::remember_test_member_inbox(
            &setup_app,
            &bob.account_id_hex,
            "wss://relay.example",
        );

        let mut bob_client = client_on_app_relay_plane(&setup_app, "bob").await;
        bob_client.publish_key_package().await.unwrap();
        let mut alice_client = client_on_app_relay_plane(&setup_app, "alice").await;
        let group = alice_client
            .create_group("catch-up-fairness", &[bob.account_id_hex.as_str()])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members");
        bob_client.sync().await.unwrap();
        drop(alice_client);

        let published_before = setup_relay.published_events.lock().unwrap().len();
        let mut texts = Vec::with_capacity(message_count);
        for index in 0..message_count {
            let text = format!("continuous-catch-up-msg-{index}");
            bob_client.send(&group, text.as_bytes()).await.unwrap();
            texts.push(text);
        }
        let published_events: Vec<transport_nostr_peeler::NostrTransportEvent> = setup_relay
            .published_events
            .lock()
            .unwrap()
            .iter()
            .skip(published_before)
            .filter(|event| event.kind == 445)
            .cloned()
            .collect();
        assert_eq!(published_events.len(), message_count);
        drop(bob_client);
        setup_app.close_storage().unwrap();
        (group, published_events, texts)
    };
    // Remove Bob's local account so the managed runtime runs only Alice's worker,
    // and open Alice on a fresh relay so none of Bob's pre-generated messages are
    // replayed during initial catch-up before controlled delivery begins.
    home.remove_account("bob").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    relay.connect_relays(&["wss://relay.example"]).await;
    (
        dir,
        alice.account_id_hex,
        relay,
        app,
        group,
        published_events,
        texts,
    )
}

pub(super) fn active_group_subscription(
    relay: &ScriptedPushRelayClient,
    group: &GroupId,
) -> (cgka_traits::TransportEndpoint, String) {
    let sub = relay
        .accepted_subscriptions()
        .into_iter()
        .rev()
        .find(|sub| sub.carries_group(group))
        .expect("active group subscription exists on scripted relay");
    let endpoint = sub
        .endpoints()
        .first()
        .expect("group subscription carries an endpoint")
        .clone();
    (endpoint, sub.subscription_id())
}

const CONTINUOUS_DELIVERY_TICK: Duration = Duration::from_millis(35);
const CONTINUOUS_DELIVERY_MAX_IN_FLIGHT: usize = 6;

pub(super) struct PacedNovelDeliveryConfig {
    pub(super) app: MarmotApp,
    pub(super) relay: Arc<ScriptedPushRelayClient>,
    pub(super) endpoint: cgka_traits::TransportEndpoint,
    pub(super) subscription_id: String,
    pub(super) group_id_hex: String,
    pub(super) events: Vec<transport_nostr_peeler::NostrTransportEvent>,
    pub(super) batch_texts: std::collections::HashSet<String>,
    pub(super) initial_sent: usize,
    pub(super) first_sent: Option<Arc<tokio::sync::Notify>>,
}

pub(super) struct PacedNovelDeliveryStream {
    stop: Arc<std::sync::atomic::AtomicBool>,
    sent: Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl PacedNovelDeliveryStream {
    /// Stream strictly novel relay events faster than `EOSE_QUIET_WAIT` (100ms),
    /// while bounding uningested in-flight deliveries to `CONTINUOUS_DELIVERY_MAX_IN_FLIGHT`.
    ///
    /// Bounding in-flight deliveries against Alice's ingested rows keeps the relay
    /// queue non-empty throughout catch-up without exhausting the finite novel event
    /// budget when the worker is paused servicing deferred commands/durable sends or
    /// preempted under heavy CPU load (#4083). If catch-up fails to yield between
    /// slices, it keeps ingesting and the stream drains the full budget before the
    /// blocked command can run.
    pub(super) fn spawn(config: PacedNovelDeliveryConfig) -> Self {
        let PacedNovelDeliveryConfig {
            app,
            relay,
            endpoint,
            subscription_id,
            group_id_hex,
            events,
            batch_texts,
            initial_sent,
            first_sent,
        } = config;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(initial_sent));
        let mut cursor = app
            .latest_message_insert_order("alice", Some(&group_id_hex))
            .unwrap_or(0);
        let query = crate::AppMessageQuery {
            group_id_hex: Some(group_id_hex),
            ..Default::default()
        };
        let task = tokio::spawn({
            let stop = stop.clone();
            let sent = sent.clone();
            async move {
                let mut ticker = tokio::time::interval(CONTINUOUS_DELIVERY_TICK);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut ingested = 0usize;
                let mut sent_in_batch = initial_sent;
                let mut events = events.into_iter().enumerate().peekable();
                while !stop.load(std::sync::atomic::Ordering::Acquire) && events.peek().is_some() {
                    ticker.tick().await;
                    if stop.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    match app.messages_after_insert_order("alice", query.clone(), cursor) {
                        Ok(new_rows) => {
                            for row in new_rows {
                                cursor = cursor.max(row.insert_order);
                                if batch_texts.contains(&row.plaintext) {
                                    ingested += 1;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                    if sent_in_batch.saturating_sub(ingested) >= CONTINUOUS_DELIVERY_MAX_IN_FLIGHT {
                        continue;
                    }
                    if let Some((index, event)) = events.next() {
                        // Count the delivery before handing it to the relay: a concurrent
                        // publication must not mistake the final event for remaining budget.
                        sent_in_batch += 1;
                        sent.store(sent_in_batch, std::sync::atomic::Ordering::Release);
                        relay.deliver_relay_event(&endpoint, &subscription_id, &event);
                        if index == 1
                            && let Some(notify) = &first_sent
                        {
                            notify.notify_one();
                        }
                    }
                }
            }
        });
        Self { stop, sent, task }
    }

    pub(super) fn sent_count(&self) -> usize {
        self.sent.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) async fn stop(self) -> usize {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        self.task.await.unwrap();
        self.sent.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_drain_services_commands_before_due_session_maintenance() {
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let (chat, maintenance_group) = {
        let fixture = MarmotApp::with_relay(dir.path(), "wss://relay.example")
            .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
        let mut client = fixture.client("alice").await.unwrap();
        let chat = client
            .create_group("send", &[])
            .await
            .unwrap()
            .operation
            .unwrap();
        let maintenance_group = client
            .create_group("maintenance", &[])
            .await
            .unwrap()
            .operation
            .unwrap();
        client
            .schedule_manual_self_update(&maintenance_group)
            .unwrap();
        let session = client.runtime.session();
        let mut owed = session
            .maintenance_obligations_for_group(&maintenance_group)
            .unwrap()
            .pop()
            .unwrap();
        owed.phase = cgka_traits::MaintenancePhase::Retry;
        session.put_maintenance_obligation(&owed).unwrap();
        (chat, maintenance_group)
    };
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let runtime = crate::MarmotAppRuntime::new(app);
    let startup = hold_startup(&runtime).await;
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    // Fill the command prefix past the scheduled-work fairness threshold.
    for index in 0..SCHEDULED_FAIRNESS_TURN_LIMIT + 2 {
        let (respond, _response) = oneshot::channel();
        commands
            .send(
                GroupCommand::SetGroupArchived {
                    group_id: chat.clone(),
                    archived: index % 2 == 0,
                    respond,
                }
                .into(),
            )
            .await
            .unwrap();
    }
    let (respond, sent) = oneshot::channel();
    commands
        .send(
            MessagingCommand::SendMessage {
                enqueued_at: PerformanceTimer::start(),
                queued: None,
                group_id: chat.clone(),
                payload: b"before background maintenance".to_vec(),
                respond,
            }
            .into(),
        )
        .await
        .unwrap();
    crate::worker_fences::startup_sync_took_queued_commands(&runtime, "alice")
        .await
        .unwrap();
    startup.wait().await;
    let sent = timeout(Duration::from_secs(5), sent)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .find(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .unwrap()
        .id
        .clone();
    let message = runtime
        .timeline_message("alice", &hex::encode(&chat), &sent.message_ids[0])
        .unwrap()
        .unwrap();
    let order = message.source_message_id_hex.as_deref() == Some(first.as_str());
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        let mut tick = interval(Duration::from_millis(10));
        while runtime
            .group_mls_state("alice", &maintenance_group)
            .await
            .unwrap()
            .epoch
            == 0
        {
            tick.tick().await;
        }
    })
    .await
    .expect("the deferred self-update publishes after startup");
    runtime.shutdown_and_close().await.unwrap();
    assert!(
        order,
        "maintenance published ahead of a command during the initial drain"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_handoff_publishes_an_owed_send_before_later_commands() {
    let (_dir, _, relay, app, group, _, _) = setup_continuous_delivery_catch_up_fixture(0).await;
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut updates = runtime.subscribe_events();
    let barrier = hold_startup(&runtime).await;

    // Model a committed outbox row whose wake predates the worker's watch.
    app.admit_local_message(
        "alice",
        &group,
        "owed-at-handoff".into(),
        crate::local_submissions::LocalMessageRequest {
            content: "owed at handoff".into(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let direct_send = |text| queue_send(&commands, &group, text);
    let (entered, release) =
        relay.hold_next_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE);
    let earlier = direct_send("queued before handoff");
    crate::worker_fences::startup_sync_took_queued_commands(&runtime, "alice")
        .await
        .unwrap();
    barrier.wait().await;
    timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    let later = direct_send("queued after handoff");
    release.notify_one();

    let publication_order = timeout(Duration::from_secs(5), async {
        earlier.await.unwrap().unwrap();
        later.await.unwrap().unwrap();
        let query = crate::TimelineMessageQuery {
            group_id_hex: Some(hex::encode(&group)),
            ..Default::default()
        };
        loop {
            let page = app
                .timeline_messages_with_query("alice", query.clone())
                .unwrap();
            let source = |text| {
                page.messages
                    .iter()
                    .find(|row| row.plaintext == text)
                    .and_then(|row| row.source_message_id_hex.as_deref())
            };
            if let (Some(earlier), Some(owed), Some(later)) = (
                source("queued before handoff"),
                source("owed at handoff"),
                source("queued after handoff"),
            ) {
                let ids = relay.published_event_ids();
                let position = |id| ids.iter().position(|published| published == id).unwrap();
                break [position(earlier), position(owed), position(later)];
            }
            updates.recv().await.unwrap();
        }
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
    let [earlier, owed, later] = publication_order.expect("all three sends publish");
    assert!(
        earlier < owed && owed < later,
        "relay order: {earlier}, {owed}, {later}"
    );
}

/// Before startup connects, it asks whether a durable send waits. Another thread
/// can hold both of the store's connections then. The worker waits for them, so
/// a command queued after the send still runs after it (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_store_at_startup_keeps_a_waiting_sends_place() {
    let (_dir, alice, relay, app, group, _, _) =
        setup_continuous_delivery_catch_up_fixture(1).await;
    let (waiting, _) = app
        .admit_local_message(
            "alice",
            &group,
            "waiting-at-startup".into(),
            crate::local_submissions::LocalMessageRequest {
                content: "waiting at startup".into(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let _probe_guard = ProbeGuard(alice.clone());
    let probe = register_probe(&alice, None, Duration::ZERO);
    let storage = app.account_storage("alice").unwrap();
    let (looking, look) = oneshot::channel();
    let (queued, later_queued) = std::sync::mpsc::channel::<()>();
    *probe.before_look.lock().unwrap() = Some(Box::new(move || {
        let held = [
            hold_reader(&storage.app_storage()),
            futures::executor::block_on(hold_database(storage)),
        ];
        looking.send(()).unwrap();
        later_queued.recv_timeout(Duration::from_secs(10)).unwrap();
        // Held past the look: a worker that did not wait would by then have
        // taken the later command.
        std::thread::spawn(move || {
            let (_open, nothing) = std::sync::mpsc::channel::<()>();
            let _ = nothing.recv_timeout(Duration::from_secs(2));
            drop(held);
        });
        Box::new(())
    }));
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(10), look)
        .await
        .expect("startup looks for a waiting send")
        .unwrap();
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let later = queue_send(&commands, &group, "queued after the send");
    queued.send(()).unwrap();

    let group_id_hex = hex::encode(group.as_slice());
    let published = timeout(Duration::from_secs(20), async {
        let later = later.await.unwrap().unwrap().message_ids.remove(0);
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        loop {
            tick.tick().await;
            let source = |id: &str| {
                app.timeline_message("alice", &group_id_hex, id)
                    .unwrap()
                    .and_then(|row| row.source_message_id_hex)
            };
            if let (Some(waiting), Some(later)) = (source(&waiting.message_id_hex), source(&later))
            {
                break [waiting, later];
            }
        }
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
    let ids = relay.published_event_ids();
    let [waiting, later] = published
        .expect("both sends publish")
        .map(|source| ids.iter().position(|id| *id == source).unwrap());
    assert!(
        waiting < later,
        "the later command went first: {waiting}, {later}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_drain_services_a_durable_send_before_going_quiet() {
    let (_dir, _, relay, app, group, events, texts) =
        setup_continuous_delivery_catch_up_fixture(128).await;
    let group_id_hex = hex::encode(group.as_slice());
    // Leave the inbox reply incomplete so a temporary gap in the group
    // stream cannot look like settled inventory. Answer group EOSE normally
    // so the producer's messages arrive on a live group subscription.
    relay.hold_replies(Some(|subscription, _| {
        matches!(
            subscription,
            transport_nostr_adapter::NostrSubscription::AccountInbox { .. }
        )
    }));
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let mut updates = runtime.subscribe_events();
    let barrier = hold_startup(&runtime).await;
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let (respond, mut caught_up) = oneshot::channel();
    commands
        .try_send(LifecycleCommand::CatchUp { respond }.into())
        .unwrap();
    let (respond, mut network_settled) = oneshot::channel();
    commands
        .try_send(LifecycleCommand::NetworkStartupSettled { respond }.into())
        .unwrap();
    crate::worker_fences::startup_sync_took_queued_commands(&runtime, "alice")
        .await
        .unwrap();
    barrier.wait().await;
    timeout(Duration::from_secs(5), async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        while !relay
            .accepted_subscriptions()
            .iter()
            .any(|subscription| subscription.carries_group(&group))
        {
            tick.tick().await;
        }
    })
    .await
    .unwrap();
    relay.replies_handled().await;
    let (endpoint, subscription_id) = active_group_subscription(&relay, &group);
    let total = events.len();
    let started = Arc::new(tokio::sync::Notify::new());
    let producer = PacedNovelDeliveryStream::spawn(PacedNovelDeliveryConfig {
        app: app.clone(),
        relay: relay.clone(),
        endpoint,
        subscription_id,
        group_id_hex: group_id_hex.clone(),
        events,
        batch_texts: texts.into_iter().collect(),
        initial_sent: 0,
        first_sent: Some(started.clone()),
    });
    let sent_during_startup = timeout(Duration::from_secs(5), async {
        started.notified().await;
        let send = runtime
            .submit_text(
                "alice",
                &group,
                "send during initial drain".into(),
                "startup-drain".into(),
            )
            .await
            .unwrap();
        assert!(
            matches!(
                network_settled.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "startup settled before durable send admission"
        );
        loop {
            if let Some(source) = app
                .timeline_message("alice", &group_id_hex, &send.message_id_hex)
                .unwrap()
                .and_then(|row| row.source_message_id_hex)
            {
                assert!(relay.published_event_ids().contains(&source));
                break (
                    matches!(
                        network_settled.try_recv(),
                        Err(oneshot::error::TryRecvError::Empty)
                    ),
                    matches!(
                        caught_up.try_recv(),
                        Err(oneshot::error::TryRecvError::Empty)
                    ),
                    producer.sent_count(),
                );
            }
            updates.recv().await.unwrap();
        }
    })
    .await;
    producer.stop().await;
    relay.hold_replies(None);
    relay.answer_held_replies().await;
    if matches!(sent_during_startup, Ok((true, true, _))) {
        timeout(Duration::from_secs(5), caught_up)
            .await
            .expect("catch-up did not settle once the relay went quiet")
            .unwrap()
            .result
            .unwrap();
        timeout(Duration::from_secs(5), network_settled)
            .await
            .expect("network startup did not settle once the relay went quiet")
            .unwrap();
    }
    runtime.shutdown_and_close().await.unwrap();
    let (network_waiting, catch_up_waiting, delivered) =
        sent_during_startup.expect("send did not publish during the initial relay drain");
    assert!(
        network_waiting,
        "network startup settled before publication"
    );
    assert!(catch_up_waiting, "catch-up answered before publication");
    assert!(
        delivered < total,
        "all relay deliveries ran before publication"
    );
}

/// Continuous deliveries arriving faster than `EOSE_QUIET_WAIT` (100ms) must
/// yield between bounded catch-up slices so queued mutations, snapshot reads,
/// and shutdown all stay responsive without dropping any taken delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuous_deliveries_service_queued_mutation_and_shutdown_between_catch_up_slices() {
    let (_dir, alice, relay, app, group, events, texts) =
        setup_continuous_delivery_catch_up_fixture(160).await;
    let runtime = start_caught_up(&app).await;
    assert!(
        app.messages("alice").unwrap().is_empty(),
        "alice must start with 0 stored messages before controlled delivery stream"
    );
    let (group_endpoint, group_sub_id) = active_group_subscription(&relay, &group);
    let group_id_hex = hex::encode(group.as_slice());

    // Phase 1: enter catch-up deterministically via the barrier, then stream
    // strictly novel relay events faster than EOSE_QUIET_WAIT (35ms < 100ms)
    // without cycling released event IDs.
    let (entry_pin, catch_up) = hold_catch_up(
        &runtime,
        &alice,
        "catch-up enters its hold before stream starts",
    )
    .await;

    let first_sent = Arc::new(tokio::sync::Notify::new());
    let first_sent_wait = first_sent.notified();
    tokio::pin!(first_sent_wait);
    first_sent_wait.as_mut().enable();

    let novel_batch = events[..96].to_vec();
    let novel_batch_len = novel_batch.len();
    let novel_batch_texts: std::collections::HashSet<String> =
        texts[..novel_batch_len].iter().cloned().collect();
    let producer = PacedNovelDeliveryStream::spawn(PacedNovelDeliveryConfig {
        app: app.clone(),
        relay: relay.clone(),
        endpoint: group_endpoint.clone(),
        subscription_id: group_sub_id.clone(),
        group_id_hex: group_id_hex.clone(),
        events: novel_batch,
        batch_texts: novel_batch_texts,
        initial_sent: 0,
        first_sent: Some(first_sent.clone()),
    });
    entry_pin.wait().await;
    timeout(Duration::from_secs(15), first_sent_wait)
        .await
        .expect("continuous stream started");

    // Snapshot reads must continue answering while catch-up slices run.
    let mls_state = timeout(
        Duration::from_secs(15),
        runtime.group_mls_state("alice", &group),
    )
    .await
    .expect("snapshot read must not stall during continuous catch-up")
    .unwrap();
    assert_eq!(mls_state.member_count, 2);

    // A queued mutation command must be serviced between drain slices while
    // novel deliveries are still arriving and before catch-up completes.
    let archived = timeout(
        Duration::from_secs(15),
        runtime.set_group_archived("alice", &group_id_hex, true),
    )
    .await
    .expect("queued mutation must run between catch-up slices under continuous deliveries")
    .unwrap();
    assert!(archived.archived);
    let sent_at_mutation = producer.sent_count();
    assert!(
        sent_at_mutation < novel_batch_len,
        "mutation must run while novel events are still arriving ({sent_at_mutation}/{novel_batch_len})"
    );
    assert!(
        !catch_up.is_finished(),
        "catch-up responder must not reply Ok(()) on a yielded slice while deliveries keep arriving"
    );

    // Stop the stream and confirm catch-up finishes cleanly with every sent
    // novel delivery applied (zero dropped).
    let applied_count = producer.stop().await;
    relay.replies_handled().await;
    timeout(Duration::from_secs(15), catch_up)
        .await
        .expect("catch-up finishes once deliveries go quiet")
        .unwrap()
        .unwrap();

    assert!(applied_count >= 2);
    assert_delivered(
        &app,
        &group_id_hex,
        &texts[..applied_count],
        "sliced catch-up",
    );

    // Phase 2: shutdown responsiveness during continuous novel catch-up traffic.
    let (tail_endpoint, tail_sub_id) = active_group_subscription(&relay, &group);
    let mut app_events = runtime.subscribe_events();
    let (shutdown_pin, shutdown_catch_up) =
        hold_catch_up(&runtime, &alice, "second catch-up enters").await;
    let tail_events = events[applied_count..].to_vec();
    let tail_events_len = tail_events.len();
    let tail_texts: std::collections::HashSet<String> =
        texts[applied_count..].iter().cloned().collect();
    assert!(
        tail_events_len >= 64,
        "expected enough remaining novel tail events for shutdown test, got {tail_events_len}",
    );
    let producer2 = PacedNovelDeliveryStream::spawn(PacedNovelDeliveryConfig {
        app: app.clone(),
        relay: relay.clone(),
        endpoint: tail_endpoint,
        subscription_id: tail_sub_id.clone(),
        group_id_hex: group_id_hex.clone(),
        events: tail_events,
        batch_texts: tail_texts.clone(),
        initial_sent: 0,
        first_sent: None,
    });
    shutdown_pin.wait().await;
    // Wait for a worker-side delivery checkpoint confirming the busy drain has
    // ingested at least one tail event before requesting shutdown.
    timeout(Duration::from_secs(15), async {
        loop {
            match app_events.recv().await {
                Some(crate::MarmotAppEvent::MessageReceived(event))
                    if tail_texts.contains(&event.message.plaintext) =>
                {
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .expect("busy drain should ingest a tail delivery before shutdown");

    let shutdown_started = std::time::Instant::now();
    timeout(Duration::from_secs(15), runtime.shutdown_and_close())
        .await
        .expect("shutdown must not hang behind continuous catch-up deliveries")
        .unwrap();
    assert!(
        shutdown_started.elapsed() < Duration::from_secs(3),
        "cooperative shutdown should stop promptly without hitting graceful timeout, took {:?}",
        shutdown_started.elapsed()
    );
    let _ = producer2.stop().await;
    let catch_up_outcome = timeout(Duration::from_secs(5), shutdown_catch_up)
        .await
        .expect("in-flight catch-up task must settle on shutdown")
        .expect("catch-up task must not panic");
    // On shutdown during a yielded slice the worker exits without hanging;
    // callers observe either completion or a dropped/closed error.
    let _ = catch_up_outcome;
}

/// Under continuous deliveries arriving faster than `EOSE_QUIET_WAIT` (100ms),
/// a durable local submission (`submit_text`) submitted mid-catch-up must end
/// the current drain slice at the next turn, publish after earlier deferred
/// commands in FIFO and #2849 same-group queue order before the catch-up
/// responder replies, and leave every taken delivery applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuous_deliveries_service_durable_local_send_mid_catch_up_in_fifo_order() {
    let (_dir, alice, relay, app, group, events, texts) =
        setup_continuous_delivery_catch_up_fixture(128).await;
    let probe_guard = ProbeGuard(alice.clone());
    let runtime = start_caught_up(&app).await;
    assert!(
        app.messages("alice").unwrap().is_empty(),
        "alice must start with 0 stored messages before controlled delivery stream"
    );
    let (group_endpoint, group_sub_id) = active_group_subscription(&relay, &group);
    let group_id_hex = hex::encode(group.as_slice());

    let (commands, mut window) = ready_window(&runtime, &group, Duration::from_secs(15)).await;

    let probe = register_probe(&alice, None, Duration::ZERO);

    // Hold catch-up at entry so we can deterministically queue earlier deferred
    // commands (including a direct same-group send) ahead of the durable send.
    let pin = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_catch_up_barrier(&alice, pin.clone());
    let (respond, catch_up) = oneshot::channel();
    let catch_up = Arc::new(catch_up);
    commands
        .try_send(LifecycleCommand::CatchUp { respond }.into())
        .unwrap();
    timeout(Duration::from_secs(15), pin.wait())
        .await
        .expect("catch-up enters its hold");

    let mut predecessors = Vec::new();
    for archived in [true, false] {
        predecessors.push(queue_archive(&commands, &group, archived));
    }
    let direct_response = queue_send(&commands, &group, "direct predecessor ahead of durable");
    // Fence all deferred command predecessors into the catch-up's deferred FIFO
    // before admitting the durable submission.
    held_unit_took_queued_commands(&commands).await;

    let accepted = runtime
        .submit_text(
            "alice",
            &group,
            "durable submitted mid-catch-up".into(),
            "catch-up-durable-mid-drain".into(),
        )
        .await
        .unwrap();

    // Start continuous strictly novel deliveries arriving every 35ms
    // (< EOSE_QUIET_WAIT = 100ms) without cycling released event IDs, and
    // release catch-up. Seed 2 immediately so the first slice processes real
    // deliveries before yielding, and bound in-flight uningested deliveries so
    // CPU load cannot exhaust the novel budget while deferred commands run.
    for event in &events[..2] {
        relay.deliver_relay_event(&group_endpoint, &group_sub_id, event);
    }
    relay.replies_handled().await;
    let stream_events = events[2..].to_vec();
    let total_novel_budget = events.len();
    let novel_texts: std::collections::HashSet<String> = texts.iter().cloned().collect();
    let producer = PacedNovelDeliveryStream::spawn(PacedNovelDeliveryConfig {
        app: app.clone(),
        relay: relay.clone(),
        endpoint: group_endpoint.clone(),
        subscription_id: group_sub_id.clone(),
        group_id_hex: group_id_hex.clone(),
        events: stream_events,
        batch_texts: novel_texts,
        initial_sent: 2,
        first_sent: None,
    });

    let published_before = relay.published_events.lock().unwrap().len();
    // Sample both independent clocks at relay acceptance. A window refresh can
    // be NotReady during a slice, and a suspended receiver may wake even later.
    let (report, mut publications) = tokio::sync::mpsc::unbounded_channel();
    *relay.on_published.lock().unwrap() = Some(Box::new({
        let sent = producer.sent.clone();
        let catch_up = catch_up.clone();
        move |event| {
            if event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE {
                let _ = report.send((
                    event.id.clone(),
                    sent.load(std::sync::atomic::Ordering::Acquire),
                    catch_up.is_empty(),
                ));
            }
        }
    }));
    pin.wait().await;

    // The projected row identifies the durable send; it does not timestamp it.
    let durable_published = timeout(Duration::from_secs(15), async {
        let source_id = loop {
            if let Some(source_id) = window
                .snapshot
                .page
                .page()
                .messages
                .iter()
                .find(|row| row.message_id_hex == accepted.message_id_hex)
                .and_then(|row| row.source_message_id_hex.as_ref())
            {
                break source_id;
            }
            window.snapshot = window.recv().await.unwrap().unwrap();
        };
        loop {
            let (id, sent, catch_up_pending) = publications.recv().await.unwrap();
            if &id == source_id {
                break (id, sent, catch_up_pending);
            }
        }
    })
    .await;
    let observations = probe.observations.lock().unwrap().clone();
    drop(probe_guard);
    *relay.on_published.lock().unwrap() = None;
    let catch_up = Arc::try_unwrap(catch_up).unwrap();

    let total_sent = producer.stop().await;
    relay.replies_handled().await;

    let (durable_source_id, sent_at_durable, catch_up_pending_at_durable) = durable_published
        .expect("durable local send submitted mid-drain must publish between catch-up slices");
    assert!(
        sent_at_durable < total_novel_budget,
        "durable send must publish while novel deliveries are still arriving ({sent_at_durable}/{total_novel_budget})"
    );
    assert!(
        catch_up_pending_at_durable,
        "durable local send must publish before the catch-up responder replies"
    );

    let direct = timeout(Duration::from_secs(15), direct_response)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        direct.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    for response in predecessors {
        response.await.unwrap().unwrap();
    }

    // Verify FIFO ordering: earlier deferred commands ran before durable drain.
    let prior_commands = commands_before_drain(&observations);
    assert_eq!(
        prior_commands,
        vec![true, false],
        "earlier deferred commands must execute in FIFO order before the durable local send"
    );

    // Verify #2849 same-group publish order: direct predecessor published before durable send.
    let direct_source_id = window
        .snapshot
        .page
        .page()
        .messages
        .iter()
        .find(|row| row.plaintext == "direct predecessor ahead of durable")
        .and_then(|row| row.source_message_id_hex.clone())
        .expect("direct send has published source message id");
    let published_ids: Vec<String> = relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .skip(published_before)
        .map(|event| event.id.clone())
        .collect();
    let direct_pos = published_ids
        .iter()
        .position(|id| id == &direct_source_id)
        .expect("direct send published on relay");
    let durable_pos = published_ids
        .iter()
        .position(|id| id == &durable_source_id)
        .expect("durable send published on relay");
    assert!(
        direct_pos < durable_pos,
        "same-group direct predecessor must publish before durable send (#2849): {published_ids:?}"
    );

    // Once deliveries stop, catch-up completes and every delivery taken is applied.
    timeout(Duration::from_secs(15), catch_up)
        .await
        .expect("catch-up completes once deliveries go quiet")
        .unwrap()
        .result
        .unwrap();

    assert_delivered(
        &app,
        &group_id_hex,
        &texts[..total_sent],
        "mid-drain durable send",
    );

    runtime.shutdown_and_close().await.unwrap();
}

/// A durable send that came in while catch-up held the client runs once the
/// commands queued ahead of it have, in order, even while newer commands keep
/// the queue from ever emptying (a conversation window re-reading after every
/// delivery does this on a loaded device).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owed_durable_send_runs_while_newer_commands_keep_the_queue_full() {
    const READERS: usize = 8;
    let (_dir, alice, _relay, app, group, _events, _texts) =
        setup_continuous_delivery_catch_up_fixture(1).await;
    let probe_guard = ProbeGuard(alice.clone());
    let runtime = start_caught_up(&app).await;
    let (commands, mut window) = ready_window(&runtime, &group, Duration::from_secs(15)).await;
    let probe = register_probe(&alice, None, Duration::ZERO);

    let (pin, catch_up) = hold_catch_up(&runtime, &alice, "catch-up enters its hold").await;
    let accepted = runtime
        .submit_text(
            "alice",
            &group,
            "durable behind a full queue".into(),
            "owed-durable-full-queue".into(),
        )
        .await
        .unwrap();
    let predecessor = queue_archive(&commands, &group, true);
    // Each reader keeps one read queued, so the worker always finds others
    // waiting when it finishes one.
    let reading = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (served, mut served_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut readers = Vec::with_capacity(READERS);
    for _ in 0..READERS {
        // The held catch-up takes queued commands as the lane fills.
        let mut reply = queue_state_read(&commands, &group).await;
        readers.push(tokio::spawn({
            let commands = commands.clone();
            let group = group.clone();
            let reading = reading.clone();
            let served = served.clone();
            async move {
                loop {
                    reply.await.unwrap().unwrap();
                    let _ = served.send(());
                    if !reading.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    reply = queue_state_read(&commands, &group).await;
                }
            }
        }));
    }
    held_unit_took_queued_commands(&commands).await;
    pin.wait().await;

    let published = timeout(Duration::from_secs(10), async {
        while !window.snapshot.page.page().messages.iter().any(|row| {
            row.message_id_hex == accepted.message_id_hex && row.source_message_id_hex.is_some()
        }) {
            window.snapshot = window.recv().await.unwrap().unwrap();
        }
    })
    .await;
    // Reads still being served afterwards show the queue never emptied.
    while served_rx.try_recv().is_ok() {}
    let still_served = timeout(Duration::from_secs(5), async {
        for _ in 0..READERS {
            served_rx.recv().await.unwrap();
        }
    })
    .await;
    reading.store(false, std::sync::atomic::Ordering::Release);
    for reader in readers {
        timeout(Duration::from_secs(10), reader)
            .await
            .unwrap()
            .unwrap();
    }
    timeout(Duration::from_secs(15), catch_up)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let observations = probe.observations.lock().unwrap().clone();
    drop(probe_guard);
    runtime.shutdown_and_close().await.unwrap();

    published.expect("the owed durable send publishes while newer reads keep arriving");
    predecessor.await.unwrap().unwrap();
    assert!(
        before_first_drain(&observations)
            .iter()
            .any(|event| matches!(event, Observation::Command(true))),
        "the command queued ahead of the durable send runs first"
    );
    still_served.expect("the reads kept the queue full after the durable send");
}

/// Regression test: an active catch-up with exhausted media HTTP permits
/// (media commands parked in `pending`) and a due durable local submission
/// must not spin zero-work catch-up slices, must still publish the durable
/// submission without waiting behind the parked media, and must finish
/// catch-up with a bounded number of `sync_drain` audit rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parked_media_and_due_durable_send_do_not_spin_catch_up_slices() {
    let (_dir, alice, relay, app, group, events, _texts) =
        setup_continuous_delivery_catch_up_fixture(2).await;
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = start_caught_up(&app).await;
    assert!(
        app.messages("alice").unwrap().is_empty(),
        "alice must start with 0 stored messages before controlled delivery stream"
    );
    let (group_endpoint, group_sub_id) = active_group_subscription(&relay, &group);

    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let mut window = runtime
        .open_conversation_window("alice", &group, Default::default())
        .await
        .unwrap();
    let admission = Arc::new(tokio::sync::Semaphore::new(MEDIA_HTTP_IN_FLIGHT_LIMIT + 4));

    // Exhaust every media HTTP slot so subsequent media commands stay parked
    // in `pending` (`pending.len() > parked` with `ready_command == None`).
    let mut held_media = Vec::new();
    for _ in 0..MEDIA_HTTP_IN_FLIGHT_LIMIT {
        let (started, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        let (respond, response) = oneshot::channel();
        commands
            .try_send(
                MediaCommand::HoldMediaHttp {
                    admission: admission.clone().try_acquire_owned().unwrap(),
                    started,
                    release: release_rx,
                    respond,
                }
                .into(),
            )
            .unwrap();
        timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("held media slot starts")
            .unwrap();
        held_media.push((release_tx, response));
    }

    // Park two account-wide media commands (`UploadPreparedGroupImage`, whose
    // `waits_behind_sign_in_check` is true even when `sign_in_held` is false)
    // behind the exhausted media permits so `pending.len() > parked` with no
    // ready command.
    let mut parked_media_responses = Vec::new();
    for idx in 0..2 {
        let (respond, response) = oneshot::channel();
        commands
            .try_send(
                MediaCommand::UploadPreparedGroupImage {
                    admission: admission.clone().try_acquire_owned().unwrap(),
                    upload_id: format!("parked-media-{idx}"),
                    server: None,
                    respond,
                }
                .into(),
            )
            .unwrap();
        parked_media_responses.push(response);
    }

    // Hold catch-up at entry, seed 1 delivery so Slice 1 does work and yields
    // when the durable send wakes it, then leave the relay quiet so Slice 2
    // runs with parked media + due durable send + quiet relay.
    let (pin, catch_up) = hold_catch_up(&runtime, &alice, "catch-up enters its hold").await;

    let drain_rows_before = crate::client::recorded_v5_rows(&app, "sync_drain").len();
    let published_before = relay.published_events.lock().unwrap().len();

    let accepted = runtime
        .submit_text(
            "alice",
            &group,
            "durable send with parked media".into(),
            "catch-up-parked-media-durable".into(),
        )
        .await
        .unwrap();
    relay.deliver_relay_event(&group_endpoint, &group_sub_id, &events[0]);
    relay.replies_handled().await;

    pin.wait().await;

    // Catch-up must finish promptly (no zero-work slice spin) even while all
    // media slots remain held.
    timeout(Duration::from_secs(15), catch_up)
        .await
        .expect("catch-up must not spin when media commands are parked and a durable send is due")
        .unwrap()
        .unwrap();

    // The durable local submission must publish while media slots are still
    // held (not blocked behind parked media commands).
    timeout(Duration::from_secs(15), async {
        loop {
            if window.snapshot.page.page().messages.iter().any(|row| {
                row.message_id_hex == accepted.message_id_hex && row.source_message_id_hex.is_some()
            }) {
                break;
            }
            window.snapshot = window.recv().await.unwrap().unwrap();
        }
    })
    .await
    .expect("durable send must publish even while media commands remain parked");
    assert!(
        relay.published_events.lock().unwrap().len() > published_before,
        "durable send should have published to relay while media slots remain held"
    );

    let drain_rows_added = crate::client::recorded_v5_rows(&app, "sync_drain")
        .len()
        .saturating_sub(drain_rows_before);
    assert!(
        (1..=4).contains(&drain_rows_added),
        "catch-up must finish in bounded slices without audit-log spin, recorded {drain_rows_added} sync_drain rows"
    );

    // Release held media slots and shut down cleanly.
    for (release_tx, response) in held_media {
        let _ = release_tx.send(());
        let _ = timeout(Duration::from_secs(5), response).await;
    }
    for response in parked_media_responses {
        let _ = timeout(Duration::from_secs(5), response).await;
    }
    runtime.shutdown_and_close().await.unwrap();
}

/// Hold the idle worker at the top of its loop while `queue` fills its queues,
/// then return what it did up to its last durable send, in order.
async fn turns_after_hold(
    app: &MarmotApp,
    runtime: &crate::MarmotAppRuntime,
    alice: &str,
    group: &GroupId,
    queue: impl AsyncFnOnce() -> Vec<String>,
) -> Vec<Observation> {
    let hold = || super::welcome_wave_tests::hold_after_notice_drain(alice);
    let (mut entered, mut release) = hold();
    // Hold again at each top of the loop until the commands queued so far ran. A
    // send is the last of them, since it also ends a pass that waits on a relay.
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let mut fence = queue_send(&commands, group, "ahead of the held worker");
    loop {
        timeout(Duration::from_secs(10), entered.notified())
            .await
            .expect("the worker is held at the top of its loop");
        if let Ok(ran) = fence.try_recv() {
            ran.unwrap();
            break;
        }
        let next = hold();
        release.notify_one();
        (entered, release) = next;
    }
    let probe_guard = ProbeGuard(alice.to_owned());
    let probe = register_probe(alice, None, Duration::ZERO);
    let sends = timeout(Duration::from_secs(10), queue())
        .await
        .expect("the queues fill while the worker is held");
    release.notify_one();
    let group_id_hex = hex::encode(group.as_slice());
    timeout(Duration::from_secs(20), async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        loop {
            tick.tick().await;
            if sends.iter().all(|id| {
                app.timeline_message("alice", &group_id_hex, id)
                    .unwrap()
                    .is_some_and(|row| row.source_message_id_hex.is_some())
            }) {
                break;
            }
        }
    })
    .await
    .expect("every durable send publishes");
    let turns = probe.observations.lock().unwrap().clone();
    drop(probe_guard);
    turns
}

async fn submit_texts(
    runtime: &crate::MarmotAppRuntime,
    group: &GroupId,
    text: &str,
    count: usize,
) -> Vec<String> {
    let mut sends = Vec::with_capacity(count);
    for index in 0..count {
        let accepted = runtime
            .submit_text(
                "alice",
                group,
                format!("{text} {index}"),
                format!("{}-{index}", text.replace(' ', "-")),
            )
            .await
            .unwrap();
        sends.push(accepted.message_id_hex);
    }
    sends
}

/// `sends` durable sends each waited for at most one unit of background work,
/// two replay changes, or one of each, plus a scheduled block, and each after
/// the first let some go first. `backlog` is the kind of unit always ready.
fn assert_turns_alternate(turns: &[Observation], sends: usize, backlog: &str) {
    let mut ahead = vec![Vec::new()];
    for turn in turns {
        match turn {
            Observation::Sent(_) => ahead.push(Vec::new()),
            Observation::Background(unit) => ahead.last_mut().unwrap().push(*unit),
            _ => {}
        }
    }
    ahead.truncate(sends);
    let count = |units: &[&str], kind| units.iter().filter(|unit| **unit == kind).count();
    assert!(
        ahead.iter().all(|units| {
            let (scheduled, replays) = (count(units, "scheduled"), count(units, "replay"));
            let others = units.len() - scheduled - replays;
            scheduled <= 1 && others <= 1 && others + replays <= 2
        }),
        "a send waited for more than its turn: {ahead:?}"
    );
    assert!(
        ahead[1..].iter().all(|units| !units.is_empty()),
        "a send did not let background work go first: {ahead:?}"
    );
    assert!(
        ahead[1..].iter().any(|units| units.contains(&backlog)),
        "no {backlog} unit took a turn: {ahead:?}"
    );
}

/// With no catch-up running, a backlog of live group messages does not hold
/// back durable sends: each waits for its turn only (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_messages_and_durable_sends_take_turns() {
    const SENDS: usize = 4;
    let (_dir, alice, relay, app, group, events, texts) =
        setup_continuous_delivery_catch_up_fixture(96).await;
    let runtime = start_caught_up(&app).await;
    let (endpoint, subscription_id) = active_group_subscription(&relay, &group);

    let turns = turns_after_hold(&app, &runtime, &alice, &group, async || {
        for event in &events {
            relay.deliver_relay_event(&endpoint, &subscription_id, event);
        }
        relay.replies_handled().await;
        submit_texts(&runtime, &group, "durable amid live messages", SENDS).await
    })
    .await;
    timeout(Duration::from_secs(20), async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        loop {
            let rows = app.messages("alice").unwrap();
            if texts
                .iter()
                .all(|text| rows.iter().any(|row| &row.plaintext == text))
            {
                break;
            }
            tick.tick().await;
        }
    })
    .await
    .expect("every live message is still applied");
    runtime.shutdown_and_close().await.unwrap();
    assert_turns_alternate(&turns, SENDS, "replay");
}

/// A catch-up asked for before a durable send goes first, but does not keep the
/// send waiting for more deliveries once it has taken one: it hands over, then
/// resumes (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_catch_up_ahead_of_a_durable_send_hands_over_instead_of_waiting() {
    let (_dir, alice, relay, app, group, events, _texts) =
        setup_continuous_delivery_catch_up_fixture(1).await;
    app.set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    let runtime = start_caught_up(&app).await;
    let (endpoint, subscription_id) = active_group_subscription(&relay, &group);
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let (respond, caught_up) = oneshot::channel();
    let drains = || crate::client::recorded_v5_rows(&app, "sync_drain");
    let mut before = 0;
    let pin = Arc::new(tokio::sync::Barrier::new(2));

    let turns = turns_after_hold(&app, &runtime, &alice, &group, async || {
        before = drains().len();
        runtime
            .shared_services()
            .set_next_catch_up_barrier(&alice, pin.clone());
        commands
            .try_send(LifecycleCommand::CatchUp { respond }.into())
            .unwrap();
        submit_texts(&runtime, &group, "durable behind a catch-up", 1).await
    });
    // Deliver only inside the first slice, or the worker takes the message
    // before it. Any queued command ends a slice too, so check that the send did.
    let delivery = async {
        timeout(Duration::from_secs(20), pin.wait())
            .await
            .expect("the catch-up starts");
        let saw_send = || {
            let probe = probe(&alice).expect("the probe is registered before the catch-up");
            let observations = probe.observations.lock().unwrap();
            observations
                .iter()
                .any(|event| matches!(event, Observation::SliceSawSend))
        };
        timeout(Duration::from_secs(10), async {
            let mut tick = tokio::time::interval(Duration::from_millis(10));
            while !saw_send() {
                tick.tick().await;
            }
        })
        .await
        .expect("the first slice sees the send it ran ahead of");
        relay.deliver_relay_event(&endpoint, &subscription_id, &events[0]);
        relay.replies_handled().await;
        pin.wait().await;
    };
    let (turns, ()) = tokio::join!(turns, delivery);
    timeout(Duration::from_secs(20), caught_up)
        .await
        .expect("the catch-up finishes")
        .unwrap()
        .result
        .unwrap();
    let slices = drains().split_off(before);
    runtime.shutdown_and_close().await.unwrap();
    assert_eq!(slices[0]["event"]["deliveries"], 1);
    assert!(
        slices.len() > 1,
        "the catch-up waited for a quiet relay before the send: {slices:?}"
    );
    let order = turns
        .iter()
        .filter(|event| matches!(event, Observation::Slice | Observation::Sent(_)))
        .take(2)
        .collect::<Vec<_>>();
    assert!(
        matches!(order[..], [Observation::Slice, Observation::Sent(_)]),
        "the send did not run between the first two slices: {turns:?}"
    );
}

/// A wake without a row, such as another account's, reserves no place among the
/// commands for a send admitted later (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wake_without_a_row_reserves_no_place_among_commands() {
    a_later_send_runs_after_the_commands_before_it(Gone::Never).await;
}

/// The place a send had among the commands goes when its row does, as when the
/// group is forgotten: the next send does not inherit it (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_row_leaves_its_place_among_commands_to_nobody() {
    a_later_send_runs_after_the_commands_before_it(Gone::OtherText).await;
}

/// Nor does a send with the dropped one's message id: the same text sent to two
/// groups in one second has one id (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_row_leaves_its_place_to_no_send_with_its_message_id() {
    a_later_send_runs_after_the_commands_before_it(Gone::SameText).await;
}

/// The row a turn was owed to, gone before a later send.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gone {
    /// There was a wake alone.
    Never,
    /// It said something else than the later send.
    OtherText,
    /// It said the same in another group, in the same second.
    SameText,
}

/// `first` is queued with a row that is gone by the time it has run, or with a
/// wake alone. `second` and then a send follow, and run in that order.
async fn a_later_send_runs_after_the_commands_before_it(gone: Gone) {
    let (_dir, alice, _relay, app, group, _events, _texts) =
        setup_continuous_delivery_catch_up_fixture(1).await;
    let runtime = start_caught_up(&app).await;
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let elsewhere = runtime
        .create_group("alice", "elsewhere", &[], None)
        .await
        .unwrap()
        .operation
        .expect("a group with nobody else in it");
    let sent_at = crate::unix_now_seconds();
    // As `submit_text` admits a send, at one fixed second.
    let submit = |group: &GroupId, text: &str| {
        let gate = runtime.shared_services().local_submission_gate(&alice);
        let admission = gate.try_lock().expect("the held worker reads no sends");
        let (accepted, _) = app
            .admit_local_message_with_draft_policy_at(
                "alice",
                group,
                "durable-token".into(),
                crate::local_submissions::LocalMessageRequest {
                    content: text.into(),
                    ..Default::default()
                },
                None,
                None,
                sent_at,
            )
            .unwrap();
        drop(admission);
        accepted.message_id_hex
    };
    let wake = || {
        runtime
            .shared_services()
            .local_submission_wakeups
            .send_replace(())
    };
    const TEXT: &str = "durable after both commands";
    let hold = || super::welcome_wave_tests::hold_after_notice_drain(&alice);
    let held = |entered: Arc<tokio::sync::Notify>| async move {
        timeout(Duration::from_secs(10), entered.notified())
            .await
            .expect("the worker is held at the top of its loop");
    };

    let (entered, release) = hold();
    let nudge = super::welcome_wave_tests::read_pending(&runtime).await;
    held(entered).await;
    let probe_guard = ProbeGuard(alice.clone());
    let probe = register_probe(&alice, None, Duration::ZERO);
    let first = queue_archive(&commands, &group, true);
    let dropped = match gone {
        Gone::Never => None,
        Gone::OtherText => Some(submit(&elsewhere, "dropped with its group")),
        Gone::SameText => Some(submit(&elsewhere, TEXT)),
    };
    wake();
    // The worker takes the nudge and `first`, one at each top of its loop.
    let mut release = release;
    let mut first = first;
    while first.try_recv().is_err() {
        let (entered, next) = hold();
        release.notify_one();
        held(entered).await;
        release = next;
    }
    if dropped.is_some() {
        app.account_storage("alice")
            .unwrap()
            .app_storage()
            .finish_local_submission(&hex::encode(elsewhere.as_slice()), "durable-token", None)
            .unwrap();
    }
    let second = queue_archive(&commands, &group, false);
    let sent = submit(&group, TEXT);
    wake();
    assert_eq!(gone == Gone::SameText, dropped.as_ref() == Some(&sent));
    release.notify_one();
    timeout(Duration::from_secs(10), async {
        nudge.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        while app
            .timeline_message("alice", &hex::encode(group.as_slice()), &sent)
            .unwrap()
            .is_none_or(|row| row.source_message_id_hex.is_none())
        {
            tick.tick().await;
        }
    })
    .await
    .expect("the commands and the send finish");
    let turns = probe.observations.lock().unwrap().clone();
    drop(probe_guard);
    runtime.shutdown_and_close().await.unwrap();
    assert_eq!(commands_before_drain(&turns), [true, false]);
}

/// A catch-up slice that finds the admission gate held owes a turn before any
/// send has a row. A send admitted after a command does not use that turn to run
/// ahead of the command (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_turn_without_a_row_is_not_spent_on_a_send_admitted_after_a_command() {
    a_send_admitted_after_a_command_stays_behind_it(true).await;
}

/// Neither does the retry of a look that found the gate held, with no turn owed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_without_a_row_is_not_spent_on_a_send_admitted_after_a_command() {
    a_send_admitted_after_a_command_stays_behind_it(false).await;
}

async fn a_send_admitted_after_a_command_stays_behind_it(owed: bool) {
    let (_dir, alice, _relay, app, group, _events, _texts) =
        setup_continuous_delivery_catch_up_fixture(1).await;
    let runtime = start_caught_up(&app).await;
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let (entered, release) = super::welcome_wave_tests::hold_after_notice_drain(&alice);
    let nudge = super::welcome_wave_tests::read_pending(&runtime).await;
    timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("the worker is held at the top of its loop");
    let probe_guard = ProbeGuard(alice.clone());
    let probe = register_probe(&alice, None, Duration::ZERO);
    let admission = runtime
        .shared_services()
        .local_submission_gate(&alice)
        .lock_owned()
        .await;
    let wakeups = runtime.shared_services().local_submission_wakeups.clone();
    let caught_up = if owed {
        let (respond, caught_up) = oneshot::channel();
        commands
            .try_send(LifecycleCommand::CatchUp { respond }.into())
            .unwrap();
        Some(caught_up)
    } else {
        wakeups.send_replace(());
        None
    };
    // Between the loop top's look at the gate and the send's turn: a command is
    // queued, then the admission that held the gate commits its row.
    let (admitted, sent) = oneshot::channel();
    *probe.before_send.lock().unwrap() = Some(Box::new({
        let (app, group) = (app.clone(), group.clone());
        move || {
            let archived = queue_archive(&commands, &group, true);
            let (accepted, _) = app
                .admit_local_message_with_draft_policy_at(
                    "alice",
                    &group,
                    "durable-token".into(),
                    crate::local_submissions::LocalMessageRequest {
                        content: "durable after the command".into(),
                        ..Default::default()
                    },
                    None,
                    None,
                    crate::unix_now_seconds(),
                )
                .unwrap();
            drop(admission);
            wakeups.send_replace(());
            let _ = admitted.send((archived, accepted.message_id_hex));
            Box::new(())
        }
    }));

    release.notify_one();
    let sent = timeout(Duration::from_secs(20), async {
        let (archived, sent) = sent.await.expect("the worker looks for a send");
        nudge.await.unwrap().unwrap();
        if let Some(caught_up) = caught_up {
            caught_up.await.unwrap().result.unwrap();
        }
        archived.await.unwrap().unwrap();
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        while app
            .timeline_message("alice", &hex::encode(group.as_slice()), &sent)
            .unwrap()
            .is_none_or(|row| row.source_message_id_hex.is_none())
        {
            tick.tick().await;
        }
        sent
    })
    .await
    .expect("the catch-up, the command and the send finish");
    let turns = probe.observations.lock().unwrap().clone();
    drop(probe_guard);
    runtime.shutdown_and_close().await.unwrap();
    assert_eq!(
        turns
            .iter()
            .take_while(|event| !matches!(event, Observation::Command(_) | Observation::Sent(_)))
            .any(|event| matches!(event, Observation::SliceSawSend)),
        owed,
        "only a slice owes a turn while the gate is held: {turns:?}"
    );
    let order = turns
        .iter()
        .filter(|event| matches!(event, Observation::Command(_) | Observation::Sent(_)))
        .collect::<Vec<_>>();
    assert!(
        matches!(order[..], [Observation::Command(true), Observation::Sent(id)] if *id == sent),
        "the send ran ahead of the command queued before it: {turns:?}"
    );
}

/// A long search and a draft save hold both of the store's connections when a
/// send is owed its turn. The worker does not wait for them in the send's own
/// read, where it could not see a stop: it sees one before it sends, with the
/// search still under way (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_comes_before_an_owed_send_that_found_the_store_busy() {
    let owed = OwedSend::new().await;
    let lifecycle = owed.runtime.shared_services().lifecycle().clone();
    let storage = owed.app.account_storage("alice").unwrap();
    let (searching, search) = std::sync::mpsc::channel();
    let stop = move || {
        searching.send(hold_reader(&storage.app_storage())).unwrap();
        lifecycle.begin_shutdown();
    };
    owed.meet_a_busy_store(|| {}, stop);
    let stopped = timeout(Duration::from_secs(10), owed.commands.closed()).await;
    drop(search.recv().unwrap());
    owed.runtime.shutdown_and_close().await.unwrap();
    let turns = owed.after_the_busy_look();
    assert!(stopped.is_ok(), "the stop waited for the search: {turns:?}");
    assert!(
        !turns
            .iter()
            .any(|event| matches!(event, Observation::Drain(_))),
        "the send went ahead of the stop: {turns:?}"
    );
}

/// A stop that arrives right after `select!` selected a ready owed send must
/// beat the send without running it or waiting for a held reader (mdk#5380).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_right_before_a_ready_owed_send_beats_the_send_without_waiting_for_a_reader() {
    let owed = OwedSend::new().await;
    let lifecycle = owed.runtime.shared_services().lifecycle().clone();
    let storage = owed.app.account_storage("alice").unwrap().app_storage();
    let (searching, search) = std::sync::mpsc::channel();
    owed.before_send(move || {
        // Dropping `search` on timeout causes any late `send` to return `Err`
        // and drop its `HeldDatabase` immediately instead of leaking across close.
        if searching.send(hold_reader(&storage)).is_ok() {
            lifecycle.begin_shutdown();
        }
        Box::new(())
    });
    owed.worker.release.notify_one();
    let stopped = timeout(Duration::from_secs(10), owed.commands.closed()).await;
    let reader = search.try_recv().ok();
    let reader_acquired = reader.is_some();
    drop((reader, search));
    owed.runtime.shutdown_and_close().await.unwrap();
    let turns = owed.probe.observations.lock().unwrap().clone();
    assert!(
        reader_acquired,
        "before_send must acquire the reader before shutdown: {turns:?}"
    );
    assert!(stopped.is_ok(), "the stop waited for the search: {turns:?}");
    assert!(
        !turns
            .iter()
            .any(|event| matches!(event, Observation::Drain(_))),
        "the send went ahead of the stop: {turns:?}"
    );
}

/// After a durable send attempt finishes (leaving an open read-state unit), a
/// stop arriving while a search holds the WAL read-only companion must not
/// block in the loop-top read-state publish (mdk#5380; oracle is paused by
/// `OwedSend::new`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_after_a_send_attempt_finishes_does_not_wait_for_a_held_reader_in_read_state_publish()
 {
    struct StopOnDrop {
        storage: storage_sqlite::SqliteAppStorage,
        lifecycle: RuntimeLifecycle,
        searching: std::sync::mpsc::Sender<HeldDatabase>,
    }

    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            if self.searching.send(hold_reader(&self.storage)).is_ok() {
                self.lifecycle.begin_shutdown();
            }
        }
    }

    let owed = OwedSend::new().await;
    let lifecycle = owed.runtime.shared_services().lifecycle().clone();
    let storage = owed.app.account_storage("alice").unwrap().app_storage();
    let (searching, search) = std::sync::mpsc::channel();
    owed.before_send(move || {
        Box::new(StopOnDrop {
            storage,
            lifecycle,
            searching,
        })
    });
    owed.worker.release.notify_one();
    let stopped = timeout(Duration::from_secs(10), owed.commands.closed()).await;
    let reader = search.try_recv().ok();
    let reader_acquired = reader.is_some();
    drop((reader, search));
    let send_finished = owed
        .app
        .timeline_message("alice", &hex::encode(owed.group.as_slice()), &owed.sent)
        .unwrap()
        .is_some_and(|row| row.source_message_id_hex.is_some());
    let queue_empty = owed
        .app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .next_local_submission()
        .unwrap()
        .is_none();
    owed.runtime.shutdown_and_close().await.unwrap();
    let turns = owed.probe.observations.lock().unwrap().clone();
    assert!(
        reader_acquired,
        "StopOnDrop must fire after publish_next_local_submission returns: {turns:?}"
    );
    assert!(
        send_finished && queue_empty,
        "the send attempt must have finished durably before shutdown began (send_finished={send_finished}, queue_empty={queue_empty}): {turns:?}"
    );
    assert!(
        stopped.is_ok(),
        "the stop waited for the search in loop-top read-state publish after the send finished: {turns:?}"
    );
}

/// The wait for a busy store keeps the send's place. The worker looks again
/// before it sends, and a command that was queued by the time the wait began,
/// but after the send, still runs after it (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owed_send_keeps_its_place_while_the_store_is_busy() {
    an_owed_send_goes_before_a_later_command(false).await;
}

/// Another account's send can wake the worker before that wait is over. The wake
/// brings a look, which finds the send, and it runs in its place too (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_while_the_store_is_busy_keeps_an_owed_sends_place() {
    an_owed_send_goes_before_a_later_command(true).await;
}

/// `woken`: a wake comes in during the look that finds the store busy.
async fn an_owed_send_goes_before_a_later_command(woken: bool) {
    let owed = OwedSend::new().await;
    let (queued, later) = oneshot::channel();
    let (commands, group) = (owed.commands.clone(), owed.group.clone());
    let wakeups = owed
        .runtime
        .shared_services()
        .local_submission_wakeups
        .clone();
    let queue_a_command = move || {
        let _ = queued.send(queue_archive(&commands, &group, true));
        if woken {
            wakeups.send_replace(());
        }
    };
    owed.meet_a_busy_store(queue_a_command, || {});
    timeout(Duration::from_secs(20), async {
        later.await.unwrap().await.unwrap().unwrap();
    })
    .await
    .expect("the command queued after the send runs");
    owed.runtime.shutdown_and_close().await.unwrap();
    let turns = owed.after_the_busy_look();
    assert!(
        matches!(
            looks_and_turns(&turns)[..],
            [
                Observation::Look { busy: true, .. },
                Observation::Look { busy: false, woken: by_wake, .. },
                Observation::Drain(_),
                Observation::Sent(id),
                ..,
            ] if *id == owed.sent && (*by_wake || !woken)
        ),
        "the worker looks again, then sends: {turns:?}"
    );
}

/// The worker's looks for a send, its drains and sends, and the commands it ran.
fn looks_and_turns(turns: &[Observation]) -> Vec<&Observation> {
    turns
        .iter()
        .filter(|event| {
            matches!(
                event,
                Observation::Look { .. }
                    | Observation::Drain(_)
                    | Observation::Command(_)
                    | Observation::Sent(_)
            )
        })
        .collect()
}

/// Between the look and the send's turn another thread can take the admission
/// gate, or the read-write connection for a draft save. The worker waits for
/// neither, and the send keeps its place until it can be read: a command queued
/// after it still runs after it (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_that_cannot_be_read_at_its_turn_keeps_its_place() {
    for draft_save in [false, true] {
        let owed = OwedSend::new().await;
        let storage = owed.app.account_storage("alice").unwrap();
        let gate = owed
            .runtime
            .shared_services()
            .local_submission_gate(&owed.worker.account_id_hex);
        let (queued, later) = oneshot::channel();
        let (commands, group) = (owed.commands.clone(), owed.group.clone());
        owed.before_send(move || {
            let _ = queued.send(queue_archive(&commands, &group, true));
            if draft_save {
                Box::new(futures::executor::block_on(hold_database(storage)))
            } else {
                Box::new(gate.try_lock_owned().expect("nothing else is admitted"))
            }
        });
        owed.worker.release.notify_one();
        timeout(Duration::from_secs(20), async {
            later.await.unwrap().await.unwrap().unwrap();
        })
        .await
        .expect("the command queued after the send runs");
        owed.runtime.shutdown_and_close().await.unwrap();

        let turns = owed.probe.observations.lock().unwrap().clone();
        let unread = turns
            .iter()
            .position(|event| matches!(event, Observation::Drain(_)))
            .expect("the worker comes to the send's turn");
        let turns = looks_and_turns(&turns[unread..]);
        assert!(
            matches!(
                turns[..],
                [
                    Observation::Drain(unread),
                    Observation::Look { busy: false, at: again, .. },
                    Observation::Drain(_),
                    Observation::Sent(id),
                    ..,
                ] if *id == owed.sent && *again >= *unread + Duration::from_millis(100)
            ),
            "draft save {draft_save}, the send kept its place: {turns:?}"
        );
    }
}

/// When a yielded catch-up slice hands off to an owed durable send and a busy
/// write connection triggers the 100 ms `busy_look` retry, catch-up must wait
/// behind `predecessors_only` instead of resuming early and rejecting a
/// post-cutoff `AcceptGroupInvite` with `AccountWorkerBusy` (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn yielded_catch_up_waits_behind_busy_owed_send_and_keeps_invite_queued() {
    let (_dir, alice, relay, app, group, events, _texts) =
        setup_continuous_delivery_catch_up_fixture(2).await;
    let probe_guard = ProbeGuard(alice.clone());
    let probe = register_probe(&alice, None, Duration::ZERO);
    let runtime = start_caught_up(&app).await;
    let mut recovery_idle = app.inner.recovery_runner_paused_idle.subscribe();
    recovery_idle.borrow_and_update();
    runtime.pause_maintenance("alice").await.unwrap();
    timeout(Duration::from_secs(10), recovery_idle.changed())
        .await
        .expect("paused recovery runner goes idle")
        .unwrap();

    let (group_endpoint, group_sub_id) = active_group_subscription(&relay, &group);

    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let storage = app.account_storage("alice").unwrap();
    let (invite_tx, invite_rx) = oneshot::channel();
    let (pin, catch_up) = hold_catch_up(&runtime, &alice, "catch-up enters its hold").await;

    // On the owed send's drain turn (right after Slice 1 yields with
    // `active_catch_up.is_some()`), queue a post-cutoff `AcceptGroupInvite`
    // and hold the read-write database so `try_next_local_submission` returns
    // `Busy` and arms the 100 ms `busy_look` retry.
    *probe.before_send.lock().unwrap() = Some(Box::new({
        let commands = commands.clone();
        let group = group.clone();
        move || {
            let (respond, response) = oneshot::channel();
            commands
                .try_send(
                    GroupCommand::AcceptGroupInvite {
                        group_id: group,
                        respond,
                    }
                    .into(),
                )
                .unwrap();
            let _ = invite_tx.send(response);
            Box::new(futures::executor::block_on(hold_database(storage)))
        }
    }));

    // Seed one delivery so Slice 1 does work and yields on the durable send.
    relay.deliver_relay_event(&group_endpoint, &group_sub_id, &events[0]);
    relay.replies_handled().await;
    let accepted = runtime
        .submit_text(
            "alice",
            &group,
            "durable send during yielded catch-up busy retry".into(),
            "catch-up-busy-retry-invite".into(),
        )
        .await
        .unwrap();

    pin.wait().await;

    let invite_result = timeout(Duration::from_secs(20), async {
        let response = invite_rx.await.expect("invite queued on busy send turn");
        let invite_result = response.await.expect("invite response delivered");
        catch_up
            .await
            .expect("catch-up task completed")
            .expect("catch-up succeeded");
        invite_result
    })
    .await
    .expect("busy owed send, queued invite, and yielded catch-up all finish");

    assert!(
        !matches!(invite_result, Err(AppError::AccountWorkerBusy)),
        "post-cutoff AcceptGroupInvite must stay queued through the 100 ms busy retry instead of being rejected by resumed catch-up: {invite_result:?}"
    );

    let turns = probe.observations.lock().unwrap().clone();
    drop(probe_guard);
    runtime.shutdown_and_close().await.unwrap();

    let unread = turns
        .iter()
        .position(|event| matches!(event, Observation::Drain(_)))
        .expect("worker reaches the owed send drain");
    assert!(
        turns[..unread]
            .iter()
            .any(|event| matches!(event, Observation::SliceSawSend)),
        "catch-up must yield with an active slice before the busy owed send: {turns:?}"
    );
    let after_unread_slice_and_send = turns[unread..]
        .iter()
        .filter(|event| matches!(event, Observation::Slice | Observation::Sent(_)))
        .collect::<Vec<_>>();
    assert!(
        matches!(
            after_unread_slice_and_send[..],
            [Observation::Sent(id), Observation::Slice, ..] if *id == accepted.message_id_hex
        ),
        "yielded catch-up must stay paused until the busy owed send completes: {turns:?}"
    );
    let after_unread = looks_and_turns(&turns[unread..]);
    assert!(
        matches!(
            after_unread[..],
            [
                Observation::Drain(unread),
                Observation::Look { busy: false, at: again, .. },
                Observation::Drain(_),
                Observation::Sent(id),
                ..,
            ] if *id == accepted.message_id_hex && *again >= *unread + Duration::from_millis(100)
        ),
        "owed send must retry after 100 ms and send before resumed catch-up preempts it: {after_unread:?}"
    );
}

/// A worker held at the top of its loop.
struct HeldWorker {
    account_id_hex: String,
    release: Arc<tokio::sync::Notify>,
}

impl HeldWorker {
    async fn new(runtime: &crate::MarmotAppRuntime, account_id_hex: &str) -> Self {
        let mut worker = Self {
            account_id_hex: account_id_hex.to_owned(),
            release: Default::default(),
        };
        let read = super::welcome_wave_tests::read_pending(runtime).await;
        worker.pass().await;
        drop(read);
        worker
    }

    /// Lets the worker run one pass of its loop.
    async fn pass(&mut self) {
        let (entered, release) =
            super::welcome_wave_tests::hold_after_notice_drain(&self.account_id_hex);
        std::mem::replace(&mut self.release, release).notify_one();
        timeout(Duration::from_secs(10), entered.notified())
            .await
            .expect("the worker comes back to the top of its loop");
    }

    async fn pass_until(&mut self, mut done: impl FnMut() -> bool) {
        while !done() {
            self.pass().await;
        }
    }
}

/// A worker that owes a send its turn, held at the top of its loop.
struct OwedSend {
    _dir: tempfile::TempDir,
    _probe_guard: ProbeGuard,
    app: MarmotApp,
    runtime: crate::MarmotAppRuntime,
    commands: WorkerCommands,
    group: GroupId,
    probe: Arc<Probe>,
    sent: String,
    worker: HeldWorker,
}

impl OwedSend {
    async fn new() -> Self {
        let (dir, alice, _relay, app, group, _events, _texts) =
            setup_continuous_delivery_catch_up_fixture(1).await;
        let probe_guard = ProbeGuard(alice.clone());
        let probe = register_probe(&alice, None, Duration::ZERO);
        let runtime = start_caught_up(&app).await;
        // A recovery turn reads the store before the worker looks for a send.
        let mut recovery_idle = app.inner.recovery_runner_paused_idle.subscribe();
        recovery_idle.borrow_and_update();
        runtime.pause_maintenance("alice").await.unwrap();
        timeout(Duration::from_secs(10), recovery_idle.changed())
            .await
            .expect("the paused recovery runner goes idle")
            .unwrap();
        let commands = runtime.accounts().worker_commands("alice").await.unwrap();

        let mut worker = HeldWorker::new(&runtime, &alice).await;
        let read = || super::welcome_wave_tests::read_pending(&runtime);
        // The first scheduled turn makes the worker look for a send. Let it find
        // none, so that no retry of that look is left.
        let scheduled = |event: &_| matches!(event, Observation::Background("scheduled"));
        worker
            .pass_until(|| probe.observations.lock().unwrap().iter().any(scheduled))
            .await;
        let mut looked = read().await;
        worker.pass_until(|| looked.try_recv().is_ok()).await;

        let accepted = {
            let gate = runtime.shared_services().local_submission_gate(&alice);
            let _admission = gate.try_lock().expect("the held worker reads no sends");
            app.admit_local_message_with_draft_policy_at(
                "alice",
                &group,
                "durable-token".into(),
                crate::local_submissions::LocalMessageRequest {
                    content: "owed while the store is busy".into(),
                    ..Default::default()
                },
                None,
                None,
                crate::unix_now_seconds(),
            )
            .unwrap()
            .0
        };
        // The send's turn comes after this read, so the worker owes it one.
        let mut before = read().await;
        runtime
            .shared_services()
            .local_submission_wakeups
            .send_replace(());
        worker.pass_until(|| before.try_recv().is_ok()).await;
        // Only tests run the oracle, which reads the store at every pass.
        let lane = runtime.accounts().worker_lane("alice").await.unwrap();
        lane.read_state.counts().pause_oracle();
        Self {
            _dir: dir,
            _probe_guard: probe_guard,
            app,
            runtime,
            commands,
            group,
            probe,
            sent: accepted.message_id_hex,
            worker,
        }
    }

    /// Lets the worker look for the send while a long search and a draft save
    /// hold the store. Runs `during` right before that look, and `then` when the
    /// worker next comes to the send's turn.
    fn meet_a_busy_store(
        &self,
        during: impl FnOnce() + Send + 'static,
        then: impl FnOnce() + Send + 'static,
    ) {
        self.before_send(move || {
            then();
            Box::new(())
        });
        let storage = self.app.account_storage("alice").unwrap();
        *self.probe.before_look.lock().unwrap() = Some(Box::new(move || {
            during();
            Box::new([
                hold_reader(&storage.app_storage()),
                futures::executor::block_on(hold_database(storage)),
            ])
        }));
        self.worker.release.notify_one();
    }

    /// Runs `then` when the worker next comes to the send's turn, and holds what
    /// it returns until that turn is over.
    fn before_send(&self, then: impl FnOnce() -> Held + Send + 'static) {
        *self.probe.before_send.lock().unwrap() = Some(Box::new(then));
    }

    /// What the worker did from the look that found the store busy.
    fn after_the_busy_look(&self) -> Vec<Observation> {
        let turns = self.probe.observations.lock().unwrap().clone();
        let busy = turns
            .iter()
            .position(|event| matches!(event, Observation::Look { busy: true, .. }))
            .expect("the worker finds the store busy");
        turns[busy..].to_vec()
    }
}

pub(in crate::runtime::account_worker) struct HeldDatabase {
    release: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for HeldDatabase {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Hold a write transaction on `storage` until the result is dropped.
pub(super) async fn hold_database(storage: storage_sqlite::SqliteAccountStorage) -> HeldDatabase {
    let (entered, entered_wait) = oneshot::channel();
    let (release, release_wait) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        StorageProvider::with_transaction(&storage, |_| {
            entered.send(()).unwrap();
            release_wait
                .recv_timeout(Duration::from_secs(10))
                .expect("fixture releases blocked database");
            Ok::<_, AppError>(())
        })
        .unwrap();
    });
    entered_wait.await.unwrap();
    HeldDatabase {
        release: Some(release),
        thread: Some(thread),
    }
}

/// Hold `storage`'s reader, as a long search does, until the result is dropped.
pub(super) fn hold_reader(storage: &storage_sqlite::SqliteAppStorage) -> HeldDatabase {
    let (held, held_wait) = std::sync::mpsc::channel();
    let (release, release_wait) = std::sync::mpsc::channel();
    let storage = storage.clone();
    let thread = std::thread::spawn(move || storage.hold_reader_for_test(&held, &release_wait));
    held_wait.recv_timeout(Duration::from_secs(10)).unwrap();
    HeldDatabase {
        release: Some(release),
        thread: Some(thread),
    }
}

/// Live input that overflowed into the durable spill takes turns with durable
/// sends too, although a spilled delivery pends once before it is ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spilled_deliveries_and_durable_sends_take_turns() {
    // Spilled and live deliveries alternate, so allow several turns for one.
    const SENDS: usize = 8;
    let (_dir, alice, relay, app, group, _events, _texts) =
        setup_continuous_delivery_catch_up_fixture(1).await;
    let runtime = start_caught_up(&app).await;
    let inbox = relay
        .accepted_subscriptions()
        .into_iter()
        .rev()
        .find(|subscription| {
            matches!(
                subscription,
                transport_nostr_adapter::NostrSubscription::AccountInbox { .. }
            )
        })
        .expect("the live inbox subscription");
    let endpoint = inbox.endpoints()[0].clone();
    let wraps = unreadable_gift_wraps(&alice, transport_nostr::ACCOUNT_DELIVERY_BUFFER + 32);

    let turns = turns_after_hold(&app, &runtime, &alice, &group, async || {
        for wrap in &wraps {
            relay.deliver_relay_event(&endpoint, &inbox.subscription_id(), wrap);
        }
        relay.replies_handled().await;
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        while app
            .inner
            .relay_plane
            .relay_health()
            .await
            .account_delivery_spilled
            == 0
        {
            tick.tick().await;
        }
        submit_texts(&runtime, &group, "durable amid spilled deliveries", SENDS).await
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
    assert_turns_alternate(&turns, SENDS, "spilled");
}

/// Gift wraps to `recipient` that nobody can open.
fn unreadable_gift_wraps(
    recipient: &str,
    count: usize,
) -> Vec<transport_nostr_peeler::NostrTransportEvent> {
    use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag};
    let keys = Keys::generate();
    (0..count)
        .map(|index| {
            let event = EventBuilder::new(Kind::GiftWrap, format!("unreadable {index}"))
                .tags([Tag::custom("p", [recipient.to_owned()])])
                .finalize(&keys)
                .unwrap();
            transport_nostr_peeler::NostrTransportEvent::from_nostr_event(&event).unwrap()
        })
        .collect()
}

/// The top of the loop serves a ready recovery turn in every pass before it
/// looks for a send. A recovery backlog so adds one turn per pass between two
/// sends, and never holds them back (mdk#4187).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_backlog_adds_only_a_few_turns_between_durable_sends() {
    const SENDS: usize = 8;
    let (_dir, alice, _relay, app, group, _events, _texts) =
        setup_continuous_delivery_catch_up_fixture(1).await;
    let runtime = start_caught_up(&app).await;

    let turns = turns_after_hold(&app, &runtime, &alice, &group, async || {
        probe(&alice)
            .expect("the probe is registered while the worker is held")
            .recovery_busy
            .store(true, std::sync::atomic::Ordering::SeqCst);
        submit_texts(&runtime, &group, "durable amid recovery turns", SENDS).await
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();

    let mut ahead = vec![0];
    for turn in &turns {
        match turn {
            Observation::Sent(_) => ahead.push(0),
            Observation::RecoveryTurn => *ahead.last_mut().unwrap() += 1,
            _ => {}
        }
    }
    ahead.truncate(SENDS);
    // Usually four or five passes: the two a send yields, a scheduled block,
    // the send's own, and a wake. The rest is room for more wakes.
    assert!(
        ahead.iter().all(|turns| (1..=10).contains(turns)),
        "each send waits for a few turns of a lasting recovery backlog: {ahead:?}"
    );
}

// One thread: nothing else can turn the runtime's timer between the two reads.
#[tokio::test]
async fn a_reached_deadline_is_ready_on_its_first_poll() {
    let at = TokioInstant::now();
    while TokioInstant::now() < at + Duration::from_millis(3) {
        std::hint::spin_loop();
    }
    assert!(reached(at).now_or_never().is_some());
    assert!(
        reached(TokioInstant::now() + Duration::from_secs(60))
            .now_or_never()
            .is_none()
    );
}

/// Avatar passes over many requested identities take turns with durable sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn avatar_passes_and_durable_sends_take_turns() {
    const SENDS: usize = 10;
    let (_dir, alice, _relay, app, group, _events, _texts) =
        setup_continuous_delivery_catch_up_fixture(1).await;
    let runtime = start_caught_up(&app).await;
    let group_id_hex = hex::encode(group.as_slice());

    let turns = turns_after_hold(&app, &runtime, &alice, &group, async || {
        for index in 0..SENDS * storage_sqlite::AVATAR_IDENTITY_BATCH_LIMIT {
            app.request_identity_avatar("alice", &group_id_hex, &format!("{index:064x}"))
                .unwrap();
        }
        // A pass reads every requested identity again once the directory moves.
        app.shared_storage()
            .unwrap()
            .put_public_directory_user(&storage_sqlite::PublicDirectoryUserRecord {
                account_id_hex: "bb".repeat(32),
                npub: "fixture".into(),
                profile_json: None,
                relay_lists_json: "{}".into(),
                key_package_json: None,
                event_id_hex: None,
                event_kind: None,
                event_created_at: None,
                follows: vec![],
                follows_created_at: 0,
            })
            .unwrap();
        submit_texts(&runtime, &group, "durable amid avatar passes", SENDS).await
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
    assert_turns_alternate(&turns, SENDS, "avatar");
}

/// A due presentation pass, which comes after a due avatar pass, does not wait
/// until every durable send has run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_presentation_pass_takes_a_turn_among_durable_sends() {
    const SENDS: usize = 8;
    let (_dir, alice, _relay, app, group, _events, _texts) =
        setup_continuous_delivery_catch_up_fixture(1).await;
    let runtime = start_caught_up(&app).await;

    let turns = turns_after_hold(&app, &runtime, &alice, &group, async || {
        app.inner.presentation_signals.wake_account("alice");
        submit_texts(&runtime, &group, "durable amid presentation passes", SENDS).await
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
    assert_turns_alternate(&turns, SENDS, "presentation");
}

//! Real managed-worker scheduling under overdue confirmed relay replication.
use super::*;

#[derive(Clone, Debug)]
enum Observation {
    Turn {
        pending: usize,
        buffered: usize,
        yielded: bool,
    },
    Command(bool),
    Drain(TokioInstant),
    Pass,
}

struct Probe {
    observations: Mutex<Vec<Observation>>,
    tail_barrier: Mutex<Option<Arc<tokio::sync::Barrier>>>,
    tail_delay: Duration,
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
    if let AccountWorkerCommand::SetGroupArchived { archived, .. } = command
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

pub(in crate::runtime::account_worker) async fn pass_tail(account: &str) {
    if let Some(probe) = probe(account) {
        probe.observations.lock().unwrap().push(Observation::Pass);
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
    for name in ["first due group", "second due group"] {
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
    for group in &groups {
        client
            .send(group, b"confirmed secondary fixture")
            .await
            .unwrap();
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
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let mut window = runtime
        .open_conversation_window("alice", &groups[0], Default::default())
        .await
        .unwrap();
    while window.snapshot.presentation.header.epoch.is_none() {
        window.snapshot = timeout(Duration::from_secs(5), window.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    // Both real persisted 30s fanout cutoffs must expire before the held pass.
    tokio::time::sleep_until(last_seed + Duration::from_secs(31)).await;
    let first_pass = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_scheduled_convergence_barrier(first_pass.clone());
    let tail = Arc::new(tokio::sync::Barrier::new(2));
    let probe = Arc::new(Probe {
        observations: Mutex::new(Vec::new()),
        tail_barrier: Mutex::new(Some(tail.clone())),
        tail_delay: Duration::from_millis(25),
    });
    PROBES
        .lock()
        .unwrap()
        .insert(account.account_id_hex.clone(), probe.clone());
    HELD_SCHEDULED_CONVERGENCE_ACCOUNTS
        .lock()
        .unwrap()
        .remove(&account.account_id_hex);
    let (respond, _response) = ReadReply::unobserved();
    commands
        .try_send(AccountWorkerCommand::GroupRecoveryStatus {
            group_id: groups[0].clone(),
            respond,
        })
        .unwrap();
    timeout(Duration::from_secs(5), first_pass.wait())
        .await
        .unwrap();
    let mut predecessors = Vec::new();
    for archived in [true, false].into_iter().take(deferred_count) {
        let (respond, response) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::SetGroupArchived {
                group_id: groups[0].clone(),
                archived,
                respond,
            })
            .unwrap();
        predecessors.push(response);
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
    let (respond, direct_response) = oneshot::channel();
    commands
        .try_send(AccountWorkerCommand::SendMessage {
            enqueued_at: PerformanceTimer::start(),
            queued: None,
            group_id: groups[0].clone(),
            payload: b"direct and durable overlap".to_vec(),
            respond,
        })
        .unwrap();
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
        let (respond, response) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::SetGroupArchived {
                group_id: groups[0].clone(),
                archived,
                respond,
            })
            .unwrap();
        predecessors.push(response);
    }
    tail.wait().await;
    // Repeated optional passes must preserve the ordinary 100ms gate-contention backoff.
    sleep(Duration::from_millis(700)).await;
    // A loaded machine may fit fewer drains into that sleep than the
    // assertions below need; hold admission until two have run.
    timeout(Duration::from_secs(5), async {
        while probe
            .observations
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, Observation::Drain(_)))
            .count()
            < 2
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the held admission gate makes the durable drain retry");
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
    let first_drain = observations
        .iter()
        .position(|event| matches!(event, Observation::Drain(_)))
        .unwrap();
    let prior_commands = observations[..first_drain]
        .iter()
        .filter_map(|event| match event {
            Observation::Command(value) => Some(*value),
            _ => None,
        })
        .collect::<Vec<_>>();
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
    let blocked_drains = observations
        .iter()
        .filter_map(|event| match event {
            Observation::Drain(at) if *at < admission_released => Some(*at),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        blocked_drains.len() >= 2,
        "fixture must exercise repeated unavailable-row drains"
    );
    assert!(
        blocked_drains
            .windows(2)
            .all(|times| times[1].duration_since(times[0]) >= Duration::from_millis(100)),
        "secondary pressure must not reset the ordinary drain's 100ms retry backoff"
    );
    assert!(
        observations
            .iter()
            .filter(|event| matches!(event, Observation::Pass))
            .count()
            >= 2
    );
}

async fn setup_continuous_delivery_catch_up_fixture(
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

fn active_group_subscription(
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

struct PacedNovelDeliveryConfig {
    app: MarmotApp,
    relay: Arc<ScriptedPushRelayClient>,
    endpoint: cgka_traits::TransportEndpoint,
    subscription_id: String,
    group_id_hex: String,
    events: Vec<transport_nostr_peeler::NostrTransportEvent>,
    batch_texts: std::collections::HashSet<String>,
    initial_sent: usize,
    first_sent: Option<Arc<tokio::sync::Notify>>,
}

struct PacedNovelDeliveryStream {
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
    fn spawn(config: PacedNovelDeliveryConfig) -> Self {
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

    fn sent_count(&self) -> usize {
        self.sent.load(std::sync::atomic::Ordering::Acquire)
    }

    async fn stop(self) -> usize {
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
    let startup = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(startup.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(5), startup.wait())
        .await
        .unwrap();
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    // Fill the command prefix past the scheduled-work fairness threshold.
    for index in 0..SCHEDULED_FAIRNESS_TURN_LIMIT + 2 {
        let (respond, _response) = oneshot::channel();
        commands
            .send(AccountWorkerCommand::SetGroupArchived {
                group_id: chat.clone(),
                archived: index % 2 == 0,
                respond,
            })
            .await
            .unwrap();
    }
    let (respond, sent) = oneshot::channel();
    commands
        .send(AccountWorkerCommand::SendMessage {
            enqueued_at: PerformanceTimer::start(),
            queued: None,
            group_id: chat.clone(),
            payload: b"before background maintenance".to_vec(),
            respond,
        })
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
        let mut tick = tokio::time::interval(Duration::from_millis(10));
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
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(barrier.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(5), barrier.wait())
        .await
        .unwrap();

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
    let direct_send = |text: &str| {
        let (respond, response) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::SendMessage {
                enqueued_at: PerformanceTimer::start(),
                queued: None,
                group_id: group.clone(),
                payload: text.as_bytes().to_vec(),
                respond,
            })
            .unwrap();
        response
    };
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
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_startup_sync_barrier(barrier.clone());
    runtime.reconcile_accounts().await.unwrap();
    timeout(Duration::from_secs(5), barrier.wait())
        .await
        .unwrap();
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let (respond, mut caught_up) = oneshot::channel();
    commands
        .try_send(AccountWorkerCommand::CatchUp { respond })
        .unwrap();
    let (respond, mut network_settled) = oneshot::channel();
    commands
        .try_send(AccountWorkerCommand::NetworkStartupSettled { respond })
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
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    assert!(
        app.messages("alice").unwrap().is_empty(),
        "alice must start with 0 stored messages before controlled delivery stream"
    );
    let (group_endpoint, group_sub_id) = active_group_subscription(&relay, &group);
    let group_id_hex = hex::encode(group.as_slice());

    // Phase 1: enter catch-up deterministically via the barrier, then stream
    // strictly novel relay events faster than EOSE_QUIET_WAIT (35ms < 100ms)
    // without cycling released event IDs.
    let entry_pin = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_catch_up_barrier(&alice, entry_pin.clone());
    let catch_up = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.catch_up_accounts().await }
    });
    timeout(Duration::from_secs(15), entry_pin.wait())
        .await
        .expect("catch-up enters its hold before stream starts");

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
    let stored_messages: std::collections::HashSet<String> = app
        .messages("alice")
        .unwrap()
        .into_iter()
        .filter(|msg| msg.group_id_hex == group_id_hex)
        .map(|msg| msg.plaintext)
        .collect();
    for expected in &texts[..applied_count] {
        assert!(
            stored_messages.contains(expected),
            "every delivery taken during sliced catch-up must be applied: missing {expected}"
        );
    }

    // Phase 2: shutdown responsiveness during continuous novel catch-up traffic.
    let (tail_endpoint, tail_sub_id) = active_group_subscription(&relay, &group);
    let mut app_events = runtime.subscribe_events();
    let shutdown_pin = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_catch_up_barrier(&alice, shutdown_pin.clone());
    let shutdown_catch_up = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.catch_up_accounts().await }
    });
    timeout(Duration::from_secs(15), shutdown_pin.wait())
        .await
        .expect("second catch-up enters");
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
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    assert!(
        app.messages("alice").unwrap().is_empty(),
        "alice must start with 0 stored messages before controlled delivery stream"
    );
    let (group_endpoint, group_sub_id) = active_group_subscription(&relay, &group);
    let group_id_hex = hex::encode(group.as_slice());

    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let mut window = runtime
        .open_conversation_window("alice", &group, Default::default())
        .await
        .unwrap();
    while window.snapshot.presentation.header.epoch.is_none() {
        window.snapshot = timeout(Duration::from_secs(15), window.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    let probe = Arc::new(Probe {
        observations: Mutex::new(Vec::new()),
        tail_barrier: Mutex::new(None),
        tail_delay: Duration::ZERO,
    });
    PROBES.lock().unwrap().insert(alice.clone(), probe.clone());

    // Hold catch-up at entry so we can deterministically queue earlier deferred
    // commands (including a direct same-group send) ahead of the durable send.
    let pin = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_catch_up_barrier(&alice, pin.clone());
    let (respond, catch_up) = oneshot::channel();
    let catch_up = Arc::new(catch_up);
    commands
        .try_send(AccountWorkerCommand::CatchUp { respond })
        .unwrap();
    timeout(Duration::from_secs(15), pin.wait())
        .await
        .expect("catch-up enters its hold");

    let mut predecessors = Vec::new();
    for archived in [true, false] {
        let (respond, response) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::SetGroupArchived {
                group_id: group.clone(),
                archived,
                respond,
            })
            .unwrap();
        predecessors.push(response);
    }
    let (respond, direct_response) = oneshot::channel();
    commands
        .try_send(AccountWorkerCommand::SendMessage {
            enqueued_at: PerformanceTimer::start(),
            queued: None,
            group_id: group.clone(),
            payload: b"direct predecessor ahead of durable".to_vec(),
            respond,
        })
        .unwrap();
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
    let first_drain = observations
        .iter()
        .position(|event| matches!(event, Observation::Drain(_)))
        .expect("durable submission drain must be observed");
    let prior_commands: Vec<bool> = observations[..first_drain]
        .iter()
        .filter_map(|event| match event {
            Observation::Command(value) => Some(*value),
            _ => None,
        })
        .collect();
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
        .unwrap();

    let stored_messages: std::collections::HashSet<String> = app
        .messages("alice")
        .unwrap()
        .into_iter()
        .filter(|msg| msg.group_id_hex == group_id_hex)
        .map(|msg| msg.plaintext)
        .collect();
    for expected in &texts[..total_sent] {
        assert!(
            stored_messages.contains(expected),
            "every delivery taken during mid-drain durable send must be applied: missing {expected}"
        );
    }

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
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
    let commands = runtime.accounts().worker_commands("alice").await.unwrap();
    let mut window = runtime
        .open_conversation_window("alice", &group, Default::default())
        .await
        .unwrap();
    while window.snapshot.presentation.header.epoch.is_none() {
        window.snapshot = timeout(Duration::from_secs(15), window.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
    let probe = Arc::new(Probe {
        observations: Mutex::new(Vec::new()),
        tail_barrier: Mutex::new(None),
        tail_delay: Duration::ZERO,
    });
    PROBES.lock().unwrap().insert(alice.clone(), probe.clone());

    let pin = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_catch_up_barrier(&alice, pin.clone());
    let catch_up = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.catch_up_accounts().await }
    });
    timeout(Duration::from_secs(15), pin.wait())
        .await
        .expect("catch-up enters its hold");
    let accepted = runtime
        .submit_text(
            "alice",
            &group,
            "durable behind a full queue".into(),
            "owed-durable-full-queue".into(),
        )
        .await
        .unwrap();
    let (respond, predecessor) = oneshot::channel();
    commands
        .try_send(AccountWorkerCommand::SetGroupArchived {
            group_id: group.clone(),
            archived: true,
            respond,
        })
        .unwrap();

    // Each reader keeps one read queued, so the worker always finds others
    // waiting when it finishes one.
    let reading = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (served, mut served_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut readers = Vec::with_capacity(READERS);
    for _ in 0..READERS {
        let (respond, mut reply) = ReadReply::unobserved();
        // The held catch-up takes queued commands as the lane fills.
        commands
            .send(AccountWorkerCommand::GroupMlsState {
                group_id: group.clone(),
                respond,
            })
            .await
            .unwrap();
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
                    let (respond, next) = ReadReply::unobserved();
                    commands
                        .send(AccountWorkerCommand::GroupMlsState {
                            group_id: group.clone(),
                            respond,
                        })
                        .await
                        .unwrap();
                    reply = next;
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
    let first_drain = observations
        .iter()
        .position(|event| matches!(event, Observation::Drain(_)))
        .expect("the durable drain ran");
    assert!(
        observations[..first_drain]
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
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    runtime.catch_up_accounts().await.unwrap();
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
            .try_send(AccountWorkerCommand::HoldMediaHttp {
                admission: admission.clone().try_acquire_owned().unwrap(),
                started,
                release: release_rx,
                respond,
            })
            .unwrap();
        timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("held media slot starts")
            .unwrap();
        held_media.push((release_tx, response));
    }

    // Park two account-wide media commands (`UploadPreparedGroupImage`, whose
    // `waits_behind_sign_in_check()` is true even when `sign_in_held` is false)
    // behind the exhausted media permits so `pending.len() > parked` with no
    // ready command.
    let mut parked_media_responses = Vec::new();
    for idx in 0..2 {
        let (respond, response) = oneshot::channel();
        commands
            .try_send(AccountWorkerCommand::UploadPreparedGroupImage {
                admission: admission.clone().try_acquire_owned().unwrap(),
                upload_id: format!("parked-media-{idx}"),
                server: None,
                respond,
            })
            .unwrap();
        parked_media_responses.push(response);
    }

    // Hold catch-up at entry, seed 1 delivery so Slice 1 does work and yields
    // when the durable send wakes it, then leave the relay quiet so Slice 2
    // runs with parked media + due durable send + quiet relay.
    let pin = Arc::new(tokio::sync::Barrier::new(2));
    runtime
        .shared_services()
        .set_next_catch_up_barrier(&alice, pin.clone());
    let catch_up = tokio::spawn({
        let runtime = runtime.clone();
        async move { runtime.catch_up_accounts().await }
    });
    timeout(Duration::from_secs(15), pin.wait())
        .await
        .expect("catch-up enters its hold");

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

//! The account worker's holds that step 3 of the runtime-concurrency pass
//! moves off it (step 3 PR 0). Each test pins one hold as it is today: while
//! one step waits on a relay or a server, the worker takes no other work, or
//! keeps what it takes for later. The PR that moves the step flips its test.
//! The hold of a full set of media transfer permits is pinned by
//! `full_media_capacity_queues` beside the worker. Two holds have no test. A
//! manual reconnect's only hold is its own 5 s wait when no connection
//! attempt starts, which no fixture reaches without a test-only seam. An own
//! echo of a pending commit never reaches ingest on the worker: each publish
//! pass marks its event seen, so the worker skips the echo, and the echo's
//! drive of the group's fanouts (#3430) does not run there today. An image
//! update holds the worker in a command that enters no unit and gets no
//! test of its own: it awaits a group image upload, which the plan's hold
//! list leaves out. A host-requested sign-in check reads beside the worker,
//! as the maintenance tick's does (mdk#3466 PR 2); `sign_in_read_tests`
//! owns what it keeps back.
//!
//! Each hold is read from the worker's own series, never from a wall-clock
//! wait. A held step's span stays in flight. A command queued behind it stays
//! in flight in `mutation_queue_behind_<unit>`, or in its own host span when
//! no long unit is running. A delivery doesn't start `worker_unit_delivery`.
//!
//! Most of these holds take no command at all while held: the worker is
//! inside one command's future, and nothing in it acknowledges progress. So
//! these tests read each hold at the point where the step is held and the
//! other work is queued and unanswered. A test's flip asserts the positive,
//! the other work answered while the step is still held, which needs no such
//! boundary. A Welcome fanout's unit answers hydration requests while held,
//! so its test also fences on one.
//! Every held set includes an account-key command: a KeyPackage publish,
//! keyed on the account rather than a group, a peer or a new group. After a
//! test's PR flips it, that command still waits for the held step (rule 6),
//! except for holds 4 and 8: their flips move the wave and the read off the
//! worker, which leaves no held step for the command to wait behind.
//! The media permit hold parks only the media command, so its test holds no
//! other command.

use marmot_observability::{PerformanceRecorder, RuntimePerformanceSnapshot};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::*;

pub(super) const SETTLE: Duration = Duration::from_secs(10);

pub(super) async fn fail_worker_receive(
    runtime: &crate::MarmotAppRuntime,
) -> tokio::sync::broadcast::Receiver<MarmotAppEvent> {
    let mut events = runtime.subscribe();
    runtime
        .shared_services()
        .relay_plane()
        .simulate_notification_consumer_exit_for_test();
    timeout(SETTLE, async {
        loop {
            match events.recv().await {
                Ok(MarmotAppEvent::AccountError(error))
                    if error.message.starts_with("runtime receive failed") =>
                {
                    break;
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("runtime events closed before the failed receive")
                }
            }
        }
    })
    .await
    .expect("the consumer exit fails the worker's receive");
    events
}

pub(super) fn sample(
    telemetry: &PerformanceRecorder,
    operation: RuntimeOp,
) -> RuntimePerformanceSnapshot {
    telemetry
        .snapshot()
        .runtime_operations
        .into_iter()
        .find(|sample| sample.operation == operation)
        .unwrap()
}

/// Wait until `ready` holds, checked again at each yield. If it doesn't
/// hold within the settle bound, the test fails with `what`.
pub(super) async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    timeout(SETTLE, async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// A host call on its own task, whose answer the test awaits later.
pub(super) type HostCall = JoinHandle<Result<(), AppError>>;

pub(super) fn send(runtime: &crate::MarmotAppRuntime, group: &GroupId) -> HostCall {
    let (runtime, group) = (runtime.clone(), group.clone());
    tokio::spawn(async move {
        runtime
            .send_message("alice", &group, b"held behind".to_vec())
            .await
            .map(drop)
    })
}

fn rename(runtime: &crate::MarmotAppRuntime, group: &GroupId) -> HostCall {
    let (runtime, group) = (runtime.clone(), group.clone());
    tokio::spawn(async move {
        runtime
            .update_group_profile("alice", &group, Some("renamed".into()), None)
            .await
            .map(drop)
    })
}

/// The account-key command each held set includes.
pub(super) fn publish_key_package(runtime: &crate::MarmotAppRuntime) -> HostCall {
    let runtime = runtime.clone();
    tokio::spawn(async move { runtime.publish_key_package("alice").await.map(drop) })
}

/// A read the worker answers in its main loop and keeps there: an exporter
/// secret (mdk#3273 leaves secrets on the writer).
fn exporter_secret(runtime: &crate::MarmotAppRuntime, group: &GroupId) -> HostCall {
    let (accounts, group) = (runtime.accounts(), group.clone());
    tokio::spawn(async move {
        accounts
            .exporter_secret(
                "alice",
                &group,
                cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY,
                32,
            )
            .await
            .map(drop)
    })
}

pub(super) fn none_answered(calls: &[HostCall], hold: &str) {
    let answered = calls.iter().filter(|call| call.is_finished()).count();
    assert_eq!(answered, 0, "{answered} commands answered through {hold}");
}

pub(super) async fn all_answered(calls: Vec<HostCall>) {
    for call in calls {
        timeout(SETTLE, call)
            .await
            .expect("a held command is answered once its hold ends")
            .unwrap()
            .unwrap();
    }
}

/// Every mutation queued behind a unit counts once in its series, and none
/// is still waiting there or was dropped.
fn mutations_taken_up(
    telemetry: &PerformanceRecorder,
    series: RuntimeOp,
    before: &RuntimePerformanceSnapshot,
    queued: u64,
) {
    let after = sample(telemetry, series);
    assert_eq!(after.successes - before.successes, queued, "{series:?}");
    assert_eq!(after.cancelled, before.cancelled, "{series:?}");
    assert_eq!(after.in_flight, before.in_flight, "{series:?}");
}

/// A group event for `group` from another key, tagged as the group's live
/// traffic is: the worker has no receipt for it, so it admits it as a
/// delivery. Its content needn't decrypt.
pub(super) fn foreign_group_event(
    app: &MarmotApp,
    group: &GroupId,
) -> transport_nostr_peeler::NostrTransportEvent {
    use nostr_sdk::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag};
    let routing = app
        .group("alice", &hex::encode(group.as_slice()))
        .unwrap()
        .expect("local group projection")
        .nostr_routing;
    let event = EventBuilder::new(Kind::MlsGroupMessage, "held delivery")
        .tag(Tag::custom("h", [routing.nostr_group_id_hex]))
        .finalize(&Keys::generate())
        .unwrap();
    transport_nostr_peeler::NostrTransportEvent::from_nostr_event(&event).unwrap()
}

/// Route `event` to the account's worker as a live delivery for `group`.
pub(super) fn deliver(
    app: &MarmotApp,
    account: &marmot_account::AccountSummary,
    group: &GroupId,
    event: &transport_nostr_peeler::NostrTransportEvent,
) {
    app.inner
        .relay_plane
        .route_account_delivery_for_test(cgka_traits::TransportDelivery {
            account_id: cgka_traits::MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
            group_id_hint: Some(group.clone()),
            message: event.to_transport_message().unwrap(),
            received_at: cgka_traits::Timestamp(crate::unix_now_seconds()),
            source: cgka_traits::TransportDeliverySource {
                transport: cgka_traits::transport::TransportSource("nostr".into()),
                plane: cgka_traits::TransportDeliveryPlane::Group,
                endpoint: None,
                subscription_id: None,
                wire: None,
            },
        });
}

/// Alice's runtime over a scripted relay, with these groups created first,
/// memberless, and her worker past startup.
pub(super) struct Alice<const N: usize> {
    pub(super) app: MarmotApp,
    pub(super) account: marmot_account::AccountSummary,
    pub(super) relay: Arc<ScriptedPushRelayClient>,
    pub(super) runtime: crate::MarmotAppRuntime,
    pub(super) groups: [GroupId; N],
}

pub(super) async fn alice_with_groups<const N: usize>(
    dir: &tempfile::TempDir,
    names: [&str; N],
) -> Alice<N> {
    let account = AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let mut groups = Vec::new();
    {
        let mut client = app.client("alice").await.unwrap();
        for name in names {
            let created = client.create_group(name, &[]).await.unwrap();
            groups.push(created.operation.expect("eligible fixture members"));
        }
    }
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    let groups = <[GroupId; N]>::try_from(groups).unwrap();
    Alice {
        app,
        account,
        relay,
        runtime,
        groups,
    }
}

/// Hold 1, flipped by step 3 PR 4: a send waiting on its relays keeps the
/// worker inside the send. A send to another group, a change to that
/// group, a KeyPackage publish and a delivery all wait until the relays
/// answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_send_holds_another_groups_work_and_a_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let Alice {
        app,
        account,
        relay,
        runtime,
        groups: [x, y],
    } = alice_with_groups(&dir, ["x", "y"]).await;
    let telemetry = runtime.shared_services().observer.performance().clone();
    let delivered = foreign_group_event(&app, &y);

    relay.block_next_publish();
    let held = send(&runtime, &x);
    timeout(SETTLE, relay.wait_for_blocked_publish())
        .await
        .expect("the send to X reaches its relays");
    assert_eq!(sample(&telemetry, RuntimeOp::WorkerUnitSend).in_flight, 1);
    let receives = sample(&telemetry, RuntimeOp::WorkerUnitDelivery);
    deliver(&app, &account, &y, &delivered);
    let before = sample(&telemetry, RuntimeOp::MutationQueueBehindSend);
    let waiting = vec![
        send(&runtime, &y),
        rename(&runtime, &y),
        publish_key_package(&runtime),
    ];
    until("each command queues behind the held send", || {
        sample(&telemetry, RuntimeOp::MutationQueueBehindSend).in_flight == before.in_flight + 3
    })
    .await;
    none_answered(&waiting, "a held send");
    assert_eq!(
        sample(&telemetry, RuntimeOp::WorkerUnitDelivery).started,
        receives.started,
        "the worker took a delivery inside a held send"
    );

    relay.release_publish();
    all_answered(vec![held]).await;
    all_answered(waiting).await;
    mutations_taken_up(&telemetry, RuntimeOp::MutationQueueBehindSend, &before, 3);
    until("the worker takes the delivery once the send ends", || {
        sample(&telemetry, RuntimeOp::WorkerUnitDelivery).started > receives.started
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
}

/// Hold 2, flipped by step 3 PR 1: a create whose member KeyPackage lookup
/// waits on the directory relays keeps the worker inside the create. Every
/// command waits: a send, a KeyPackage publish and a read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_key_package_resolution_holds_every_command() {
    let (_dir, app, members, fetcher) = crate::tests::member_resolution_fixture(1, false).await;
    app.account_home().create_account("alice").unwrap();
    let group = {
        let mut client = app.client("alice").await.unwrap();
        client
            .create_group("other", &[])
            .await
            .unwrap()
            .operation
            .expect("eligible fixture members")
    };
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let telemetry = runtime.shared_services().observer.performance().clone();
    runtime.reconcile_accounts().await.unwrap();
    for account in ["alice", members[0].label.as_str()] {
        crate::worker_fences::worker_startup_finished(&runtime, account)
            .await
            .unwrap();
        // Device groups are on by default, so each worker's opening maintenance
        // pass runs a detached sign-in slot read over the shared directory
        // fetcher. Drive (or join) that check now so its schedule advances past
        // the test and no background slot read can steal the fetch gate meant
        // for `create_group` (mdk#4096).
        runtime.check_sign_ins(account).await.unwrap();
    }

    let (entered, release) = fetcher.hold_fetches();
    let creating = tokio::spawn({
        let runtime = runtime.clone();
        let member = members[0].account_id_hex.clone();
        async move {
            runtime
                .create_group("alice", "held", &[member], None)
                .await
                .map(drop)
        }
    });
    timeout(SETTLE, entered.notified())
        .await
        .expect("the create reaches the directory relays");
    assert_eq!(
        sample(&telemetry, RuntimeOp::KeyPackageResolution).in_flight,
        1
    );
    assert_eq!(
        sample(&telemetry, RuntimeOp::WorkerUnitInviteOrCreate).in_flight,
        1
    );
    let mutations = sample(&telemetry, RuntimeOp::MutationQueueBehindInviteOrCreate);
    let reads = sample(&telemetry, RuntimeOp::ReadQueueBehindInviteOrCreate);
    let waiting = vec![
        send(&runtime, &group),
        publish_key_package(&runtime),
        exporter_secret(&runtime, &group),
    ];
    until("each command queues behind the held lookup", || {
        sample(&telemetry, RuntimeOp::MutationQueueBehindInviteOrCreate).in_flight
            == mutations.in_flight + 2
            && sample(&telemetry, RuntimeOp::ReadQueueBehindInviteOrCreate).in_flight
                == reads.in_flight + 1
    })
    .await;
    none_answered(&waiting, "a held KeyPackage lookup");

    release.notify_one();
    all_answered(vec![creating]).await;
    all_answered(waiting).await;
    mutations_taken_up(
        &telemetry,
        RuntimeOp::MutationQueueBehindInviteOrCreate,
        &mutations,
        2,
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// A relay's HTTP side that accepts each request for its NIP-11 document
/// and answers only once released.
struct HeldDocument {
    relay: String,
    requested: Arc<std::sync::atomic::AtomicBool>,
    release: watch::Sender<bool>,
}

impl HeldDocument {
    async fn start() -> Self {
        const DOCUMENT: &str = r#"{"limitation":{"max_message_length":2097152}}"#;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = format!("ws://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let requested = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (release, released) = watch::channel(false);
        let requests = requested.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut released = released.clone();
                let requests = requests.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0; 1024];
                    while !head.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => head.extend_from_slice(&buf[..read]),
                        }
                    }
                    requests.store(true, std::sync::atomic::Ordering::SeqCst);
                    if released.wait_for(|released| *released).await.is_err() {
                        return;
                    }
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/nostr+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{DOCUMENT}",
                        DOCUMENT.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        Self {
            relay,
            requested,
            release,
        }
    }

    fn requested(&self) -> bool {
        self.requested.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn release(&self) {
        self.release.send_replace(true);
    }
}

/// Hold 3, flipped by step 3 PR 1: an invite whose Welcome is over 64 KiB
/// reads the invitee's inbox relay's NIP-11 document for its limit, and while
/// that read waits, the worker stays inside the invite. Every command waits:
/// a send, a KeyPackage publish and a read. The group's profile, routing and
/// app state fill its context, which every Welcome carries, so the Welcome
/// is large while each commit stays under 64 KiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_relay_document_in_an_invites_size_check_holds_every_command() {
    let document = HeldDocument::start().await;
    let dir = tempfile::tempdir().unwrap();
    AccountHome::open(dir.path())
        .create_account("alice")
        .unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // Each member publishes its relay lists beside its KeyPackage, and Alice
    // routes its Welcome by the inbox list she resolves with that KeyPackage.
    // The invitee's names the held relay.
    let members_dir = tempfile::tempdir().unwrap();
    let members_app = MarmotApp::with_relay(members_dir.path(), "wss://relay.example")
        .with_test_relay_client(relay.clone());
    let invitee_dir = tempfile::tempdir().unwrap();
    let invitee_app = MarmotApp::with_relay(invitee_dir.path(), &document.relay)
        .with_test_relay_client(relay.clone());
    let mut members = Vec::new();
    for (label, home, member_app) in [
        ("bob", &members_dir, &members_app),
        ("carol", &members_dir, &members_app),
        ("dave", &members_dir, &members_app),
        ("erin", &invitee_dir, &invitee_app),
    ] {
        let member = AccountHome::open(home.path())
            .create_account(label)
            .unwrap();
        crate::tests::client_on_app_relay_plane(member_app, label)
            .await
            .publish_key_package()
            .await
            .unwrap();
        members.push(member.account_id_hex);
    }
    // Sixteen group relays of the longest URL the routing component takes.
    let group_relays = (0..cgka_traits::app_components::NOSTR_ROUTING_MAX_RELAYS)
        .map(|index| {
            let host = format!("wss://relay{index:02}.example/");
            let length = cgka_traits::app_components::NOSTR_RELAY_URL_MAX_LEN - host.len();
            format!("{host}{}", "a".repeat(length))
        })
        .collect();
    let app = MarmotApp::with_relays_and_config(
        dir.path(),
        group_relays,
        crate::MarmotAppConfig::white_noise().with_allow_loopback_relay_endpoints(true),
    )
    .with_test_relay_client(relay.clone());
    let (invitee, founders) = members.split_last().unwrap();
    let [large, other] = {
        let mut client = app.client("alice").await.unwrap();
        let founders: Vec<&str> = founders.iter().map(String::as_str).collect();
        let mut groups = Vec::new();
        for (name, members) in [("large", &founders[..]), ("other", &[][..])] {
            let created = client.create_group(name, members).await.unwrap();
            groups.push(created.operation.expect("eligible fixture members"));
        }
        <[GroupId; 2]>::try_from(groups).unwrap()
    };
    let runtime = crate::MarmotAppRuntime::new(app.clone());
    let telemetry = runtime.shared_services().observer.performance().clone();
    runtime.reconcile_accounts().await.unwrap();
    crate::worker_fences::worker_startup_finished(&runtime, "alice")
        .await
        .unwrap();
    let description = "d".repeat(cgka_traits::app_components::GROUP_PROFILE_DESCRIPTION_MAX_LEN);
    runtime
        .update_group_profile("alice", &large, None, Some(description))
        .await
        .unwrap();
    // Two entries fill the 8192 encoded bytes of app-owned state, each
    // with its two-byte id and two-byte length prefix.
    for offset in 0..2 {
        let component = cgka_traits::app_components::APP_OWNED_APP_COMPONENT_ID_START + offset;
        runtime
            .update_app_component("alice", &large, component, vec![0x5a; 4092])
            .await
            .unwrap();
    }
    let largest_commit = relay
        .attempted_events()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .map(|event| serde_json::to_vec(event).unwrap().len())
        .max()
        .unwrap();
    assert!(
        largest_commit <= 64 * 1024,
        "a {largest_commit}-byte commit would read its group relays' documents"
    );
    assert_eq!(sample(&telemetry, RuntimeOp::RelayLimitLookup).started, 0);

    let inviting = tokio::spawn({
        let runtime = runtime.clone();
        let (large, invitee) = (large.clone(), invitee.clone());
        async move {
            runtime
                .invite_members("alice", &large, &[invitee])
                .await
                .map(drop)
        }
    });
    until(
        "the invite's size check reads the inbox relay's document",
        || document.requested() && sample(&telemetry, RuntimeOp::RelayLimitLookup).in_flight == 1,
    )
    .await;
    assert_eq!(
        sample(&telemetry, RuntimeOp::WorkerUnitInviteOrCreate).in_flight,
        1
    );
    let mutations = sample(&telemetry, RuntimeOp::MutationQueueBehindInviteOrCreate);
    let reads = sample(&telemetry, RuntimeOp::ReadQueueBehindInviteOrCreate);
    let waiting = vec![
        send(&runtime, &other),
        publish_key_package(&runtime),
        exporter_secret(&runtime, &other),
    ];
    until("each command queues behind the held document", || {
        sample(&telemetry, RuntimeOp::MutationQueueBehindInviteOrCreate).in_flight
            == mutations.in_flight + 2
            && sample(&telemetry, RuntimeOp::ReadQueueBehindInviteOrCreate).in_flight
                == reads.in_flight + 1
    })
    .await;
    none_answered(&waiting, "a held relay document");

    document.release();
    all_answered(vec![inviting]).await;
    all_answered(waiting).await;
    mutations_taken_up(
        &telemetry,
        RuntimeOp::MutationQueueBehindInviteOrCreate,
        &mutations,
        2,
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// Hold 4, flipped by mdk#3466 PR 1: a create's founding Welcomes publish
/// beside the worker once the create answers. While the gift wrap waits on
/// the relays, a send to another group and a KeyPackage publish answer. The
/// KeyPackage publish answers too: the wave is not on the worker at all, so
/// rule 6 has no held step to keep it behind. The worker settles the wave
/// when the relay answers, and a `Drain` waits for that. So does a read of
/// the pending deliveries (W8), beside the writer: a send answers while it
/// waits, and it answers with the wave settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_welcome_wave_holds_no_command() {
    let dir = tempfile::tempdir().unwrap();
    let bob = AccountHome::open(dir.path()).create_account("bob").unwrap();
    let Alice {
        app,
        relay,
        runtime,
        groups: [other],
        ..
    } = alice_with_groups(&dir, ["other"]).await;
    crate::tests::remember_test_member_inbox(&app, &bob.account_id_hex, "wss://relay.example");
    runtime.publish_key_package("bob").await.unwrap();

    relay.block_next_publish_of_kind(transport_nostr_peeler::KIND_NIP59_GIFT_WRAP);
    let group = runtime
        .create_group(
            "alice",
            "held welcome",
            std::slice::from_ref(&bob.account_id_hex),
            None,
        )
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    timeout(SETTLE, relay.wait_for_blocked_publish())
        .await
        .expect("the founding Welcome reaches its relays");
    all_answered(vec![send(&runtime, &other), publish_key_package(&runtime)]).await;
    let lane = runtime.accounts().worker_lane("alice").await.unwrap();
    let (respond, mut drained) = oneshot::channel();
    lane.commands
        .send(AccountWorkerCommand::Drain { respond })
        .await
        .unwrap();
    let mut listed = super::welcome_wave_tests::read_pending(&runtime).await;
    // The worker takes commands in order: once a later send answers, it has
    // taken the Drain and the read, which still wait for the held wave.
    all_answered(vec![send(&runtime, &other)]).await;
    assert!(
        matches!(drained.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
        "a Drain waits for the held wave"
    );
    assert!(
        matches!(listed.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
        "a pending-deliveries read waits for the held wave"
    );

    relay.release_publish();
    timeout(SETTLE, drained).await.unwrap().unwrap();
    assert!(
        timeout(SETTLE, listed)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .iter()
            .all(|pending| pending.group_id_hex != hex::encode(group.as_slice())),
        "the read answers with the settled wave, which delivered the founding Welcome"
    );
    super::welcome_wave_tests::close(&runtime).await;
}

/// What stays on the worker of a create's Welcome delivery holds it as
/// before: while the founding route sync waits on the relays, a send to
/// another group waits behind the unit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_founding_route_sync_holds_a_send_to_another_group() {
    let dir = tempfile::tempdir().unwrap();
    let Alice {
        relay,
        runtime,
        groups: [other],
        ..
    } = alice_with_groups(&dir, ["other"]).await;
    let telemetry = runtime.shared_services().observer.performance().clone();

    relay.block_next_subscribe();
    runtime
        .create_group("alice", "held route", &[], None)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    timeout(SETTLE, relay.wait_for_blocked_subscribe())
        .await
        .expect("the founding route sync subscribes");
    assert_eq!(
        sample(&telemetry, RuntimeOp::WorkerUnitWelcomeFanout).in_flight,
        1
    );
    let before = sample(&telemetry, RuntimeOp::MutationQueueBehindWelcomeFanout);
    let waiting = vec![send(&runtime, &other)];
    until("the send queues behind the route sync", || {
        sample(&telemetry, RuntimeOp::MutationQueueBehindWelcomeFanout).in_flight
            == before.in_flight + 1
    })
    .await;
    none_answered(&waiting, "a held founding route sync");

    relay.release_subscribe();
    all_answered(waiting).await;
    runtime.shutdown_and_close().await.unwrap();
}

/// Hold 5, flipped by step 3 PR 2: a group subscription refresh waiting on
/// the relays holds `BuildMediaImetaTag`, which refreshes the account's
/// group routes before it answers. The group's route was refused when it
/// was made, which arms the worker's retry of it. The tag and a KeyPackage
/// publish are sent only once that retry's subscribe is held, so both queue
/// behind it.
///
/// The create's own catch-up retries the refused route too, on a clock of
/// its own. Should that retry send the held subscribe, the refresh runs
/// inside a catch-up unit, which takes the tag and the publish off the lane
/// to answer after it. So the catch-up waits until both are seen held.
#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_subscription_refresh_holds_the_media_imeta_tag() {
    let dir = tempfile::tempdir().unwrap();
    let Alice { relay, runtime, .. } = alice_with_groups(&dir, []).await;
    let telemetry = runtime.shared_services().observer.performance().clone();
    let create_catch_up = Arc::new(tokio::sync::Notify::new());
    runtime
        .shared_services()
        .set_create_group_catch_up_barrier(Some(create_catch_up.clone()));
    relay.refuse_group_subscribes(true);
    let group = runtime
        .create_group("alice", "unrouted", &[], None)
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    // The create's founding fanout routes the group too; a worker round trip
    // waits it out.
    crate::worker_fences::worker_round_trip(&runtime, "alice")
        .await
        .unwrap();

    relay.block_next_subscribe();
    relay.refuse_group_subscribes(false);
    timeout(SETTLE, relay.wait_for_blocked_subscribe())
        .await
        .expect("the worker's retry subscribes the refused route");
    assert_eq!(sample(&telemetry, RuntimeOp::RouteRefresh).in_flight, 1);
    let lane = runtime.accounts().worker_lane("alice").await.unwrap();
    let free = lane.commands.capacity();
    let reads = sample(&telemetry, RuntimeOp::ReadQueueR8);
    let tag = tokio::spawn({
        let runtime = runtime.clone();
        async move {
            runtime
                .build_media_imeta_tag("alice", &group, imeta_reference())
                .await
        }
    });
    let key_package = publish_key_package(&runtime);
    // Both sit in the lane, and the tag's read is not taken up.
    until(
        "the tag and the KeyPackage publish queue behind the refresh",
        || {
            lane.commands.capacity() + 2 <= free
                && sample(&telemetry, RuntimeOp::ReadQueueR8).in_flight == reads.in_flight + 1
        },
    )
    .await;
    assert_eq!(sample(&telemetry, RuntimeOp::RouteRefresh).in_flight, 1);
    assert!(
        !tag.is_finished(),
        "the tag answered through a held refresh"
    );
    none_answered(std::slice::from_ref(&key_package), "a held refresh");
    create_catch_up.notify_one();

    relay.release_subscribe();
    // The reference names no upload, so the tag may refuse it: the answer,
    // not its content, is what waited.
    let _ = timeout(SETTLE, tag)
        .await
        .expect("the tag answers once the refresh ends")
        .unwrap();
    all_answered(vec![key_package]).await;
    assert_eq!(
        sample(&telemetry, RuntimeOp::ReadQueueR8).in_flight,
        reads.in_flight
    );
    runtime.shutdown_and_close().await.unwrap();
}

/// Hold 8, flipped by mdk#3466 PR 2: a scheduled sign-in check reads the
/// account's KeyPackage slots beside the worker, and its continuation runs
/// on the worker once the read returns. While the read waits on the relays,
/// a send, a KeyPackage publish and an account read answer, and a delivery
/// is ingested. The KeyPackage publish answers too: the read is not on the
/// worker and parks nothing, so rule 6 has no held step to keep it behind.
///
/// Sign-in checks run only with device groups on.
#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_sign_in_slot_read_holds_no_command() {
    let dir = tempfile::tempdir().unwrap();
    let super::sign_in_read_tests::HeldRead {
        app,
        account,
        runtime,
        telemetry,
        group,
        release,
        ..
    } = super::sign_in_read_tests::held_scheduled_read(&dir).await;
    assert_eq!(sample(&telemetry, RuntimeOp::SignInSlotRead).in_flight, 1);
    let receives = sample(&telemetry, RuntimeOp::WorkerUnitDelivery);
    deliver(&app, &account, &group, &foreign_group_event(&app, &group));
    let unrecognized = {
        let runtime = runtime.clone();
        tokio::spawn(async move { runtime.unrecognized_sign_ins("alice").await.map(drop) })
    };
    all_answered(vec![
        send(&runtime, &group),
        publish_key_package(&runtime),
        unrecognized,
    ])
    .await;
    until("the worker ingests a delivery while the read waits", || {
        sample(&telemetry, RuntimeOp::WorkerUnitDelivery).started > receives.started
    })
    .await;
    assert_eq!(
        sample(&telemetry, RuntimeOp::SignInSlotRead).in_flight,
        1,
        "the read still waits on the relays"
    );
    assert!(!super::sign_in_read_tests::baseline_taken(&app));

    release.notify_one();
    until("the read's continuation records the baseline", || {
        super::sign_in_read_tests::baseline_taken(&app)
    })
    .await;
    runtime.shutdown_and_close().await.unwrap();
}

#[cfg(feature = "test-policy-overrides")]
fn imeta_reference() -> MediaAttachmentReference {
    MediaAttachmentReference {
        locators: Vec::new(),
        ciphertext_sha256: "00".repeat(32),
        plaintext_sha256: "00".repeat(32),
        nonce_hex: "00".repeat(12),
        file_name: "held.png".into(),
        media_type: "image/png".into(),
        version: "held".into(),
        source_epoch: 0,
        source_epoch_identity: None,
        dim: None,
        thumbhash: None,
    }
}

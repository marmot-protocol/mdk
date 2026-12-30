//! Multi-device integration tests for trusted device-group sibling chat healing
//! (`kind 479`, `marmot-protocol/mdk#5252`, Wave 2A Phase 1).

use super::canonical_membership::{
    deliver_events, deliver_new, published_key_package, published_primary_key_package,
};
use super::history_delivery::{local_blossom, use_blossom};
use super::*;
use crate::client::sibling_recovery::{
    AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS, AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MIN_SECS,
    AUTOMATIC_RETRY_BACKOFF_MAX_SECS, AUTOMATIC_RETRY_BACKOFF_MIN_SECS,
    COORDINATOR_COMMIT_COOLDOWN_SECS, COORDINATOR_GROUP_COMMIT_RATE_CAP,
    COORDINATOR_GROUP_COMMIT_WINDOW_SECS, GRANT_TTL_SECS, MAX_AUTOMATIC_EPISODES,
    PROBE_MAX_WAIT_SECS, SETTLE_WINDOW_MS,
};
use crate::messages::AppMessageIntent;
use crate::{SiblingChatRecoveryState, SiblingChatRecoveryTrigger, TimelineMessageQuery};
use cgka_traits::WallClock as _;
use cgka_traits::app_components::{
    BLOSSOM_LOCATOR_KIND_V1, DeviceEntryV1, DeviceRosterOperationV1, DeviceRosterUpdateV1,
    DeviceSettingsV1, DeviceStatusV1, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1,
    encode_device_roster_update_v1,
};
use cgka_traits::storage::GroupStorage as _;
use marmot_session::KIND_SIBLING_RECOVERY;
use storage_sqlite::SIBLING_RECOVERY_FORK_UNDELIVERED_REASON;

fn event_h_tag(event: &NostrTransportEvent) -> Option<&str> {
    event.tags.iter().find_map(|tag| {
        (tag.first().map(String::as_str) == Some("h"))
            .then(|| tag.get(1).map(String::as_str))
            .flatten()
    })
}

fn chat_h_hex(client: &AppClient, chat: &GroupId) -> String {
    client
        .state_group_record(chat)
        .expect("chat projection exists")
        .nostr_routing
        .nostr_group_id_hex
        .clone()
}

fn send_chat<'a>(
    client: &'a mut AppClient,
    chat: &'a GroupId,
    content: &'a str,
) -> impl std::future::Future<Output = String> + 'a {
    boxed(move || async move {
        client
            .send_app_event(
                chat,
                AppMessageIntent::Chat {
                    content: content.to_owned(),
                },
            )
            .await
            .unwrap()
            .0
            .id
    })
}

fn timeline_for(app: &MarmotApp, label: &str, chat: &GroupId) -> Vec<crate::TimelineMessageRecord> {
    app.timeline_messages_with_query(
        label,
        TimelineMessageQuery {
            group_id_hex: Some(hex::encode(chat.as_slice())),
            ..TimelineMessageQuery::default()
        },
    )
    .unwrap()
    .messages
}

/// Deliver every published relay event from `*cursor..` EXCEPT group messages
/// targeting `excluded_h_hex` (simulating a device partitioned from one chat
/// while remaining connected to the trusted device group).
async fn deliver_excluding_group(
    client: &mut AppClient,
    relay: &ScriptedPushRelayClient,
    cursor: &mut usize,
    excluded_h_hex: &str,
) -> SyncSummary {
    let events: Vec<NostrTransportEvent> = {
        let all = relay.published_events.lock().unwrap();
        let slice = all[*cursor..].to_vec();
        *cursor = all.len();
        slice
    };
    let filtered: Vec<NostrTransportEvent> = events
        .into_iter()
        .filter(|event| event_h_tag(event) != Some(excluded_h_hex))
        .collect();
    deliver_events(client, &filtered).await
}

fn count_group_events_since(relay: &ScriptedPushRelayClient, since: usize, h_hex: &str) -> usize {
    relay.published_events.lock().unwrap()[since..]
        .iter()
        .filter(|e| {
            e.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE
                && event_h_tag(e) == Some(h_hex)
        })
        .count()
}

fn count_nip59_since(relay: &ScriptedPushRelayClient, since: usize) -> usize {
    relay.published_events.lock().unwrap()[since..]
        .iter()
        .filter(|e| e.kind == 1059)
        .count()
}

struct PeerAccount {
    _dir: tempfile::TempDir,
    app: MarmotApp,
    client: AppClient,
    account_id_hex: String,
    cursor: usize,
}

async fn setup_peer_bob(
    relay: &Arc<ScriptedPushRelayClient>,
    clock: Option<ManualSessionClock>,
    alice_apps: &[&MarmotApp],
) -> PeerAccount {
    let dir = tempfile::tempdir().unwrap();
    let bob_acc = AccountHome::open(dir.path()).create_account("bob").unwrap();
    let mut app = device_group_app_at(&dir, relay.clone());
    if let Some(clock) = clock {
        app = app.with_session_clock_for_test(clock);
    }
    remember_test_member_inbox(&app, &bob_acc.account_id_hex, "wss://relay.example");
    for alice_app in alice_apps {
        let alice_hex = alice_app
            .account_home()
            .account("alice")
            .unwrap()
            .account_id_hex;
        remember_test_member_inbox(&app, &alice_hex, "wss://relay.example");
        remember_test_member_inbox(alice_app, &bob_acc.account_id_hex, "wss://relay.example");
    }
    let mut client = boxed(|| app.client("bob")).await.unwrap();
    let _ = boxed(|| published_key_package(&mut client, relay)).await;
    let cursor = published_count(relay);
    PeerAccount {
        _dir: dir,
        app,
        client,
        account_id_hex: bob_acc.account_id_hex,
        cursor,
    }
}

/// Create a chat on `client` with `bob_hex` as an initial admin so Bob can
/// author corroborated canonical commits in multi-device recovery tests.
async fn create_chat_with_admin_bob(client: &mut AppClient, name: &str, bob_hex: &str) -> GroupId {
    let options = crate::AppCreateGroupOptions {
        initial_admins: vec![bob_hex.to_owned()],
        ..Default::default()
    };
    let members = [bob_hex];
    boxed(|| client.create_group_with_options(name, &members, options))
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members")
}

/// Minimal loopback Blossom server returning full BUD-02 JSON (`sha256`, `url`,
/// `size`) required by `upload_ratchet_tree_blob` and serving `GET /<hash>`.
struct RatchetTreeBlossom {
    url: String,
    blobs: Arc<Mutex<std::collections::HashMap<String, Vec<u8>>>>,
    reads: Arc<Mutex<Vec<String>>>,
}

fn local_ratchet_tree_blossom() -> RatchetTreeBlossom {
    use sha2::{Digest as _, Sha256};
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let blobs = Arc::new(Mutex::new(
        std::collections::HashMap::<String, Vec<u8>>::new(),
    ));
    let reads = Arc::new(Mutex::new(Vec::<String>::new()));
    let blobs_bg = Arc::clone(&blobs);
    let reads_bg = Arc::clone(&reads);
    let url_bg = base_url.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let blobs = Arc::clone(&blobs_bg);
            let reads = Arc::clone(&reads_bg);
            let base = url_bg.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut request = String::new();
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    if request.is_empty() {
                        request = line;
                    } else if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut body).is_err() {
                    return;
                }
                let mut parts = request.split_whitespace();
                let (status, resp_body) = match (parts.next(), parts.next()) {
                    (Some("PUT"), Some("/upload")) => {
                        let hash = hex::encode(Sha256::digest(&body));
                        let size = body.len();
                        blobs.lock().unwrap().insert(hash.clone(), body);
                        let json =
                            format!(r#"{{"sha256":"{hash}","url":"{base}/{hash}","size":{size}}}"#);
                        ("200 OK", json.into_bytes())
                    }
                    (Some("GET"), Some(path)) => {
                        let hash = path
                            .trim_start_matches('/')
                            .strip_suffix(".bin")
                            .unwrap_or(path.trim_start_matches('/'));
                        reads.lock().unwrap().push(hash.to_owned());
                        match blobs.lock().unwrap().get(hash) {
                            Some(blob) => ("200 OK", blob.clone()),
                            None => ("404 Not Found", Vec::new()),
                        }
                    }
                    _ => ("404 Not Found", Vec::new()),
                };
                let mut stream = reader.into_inner();
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_body);
                let _ = stream.flush();
            });
        }
    });
    RatchetTreeBlossom {
        url: base_url,
        blobs,
        reads,
    }
}

/// Set up linked, tagged `phone` + `laptop` + peer `bob`, all members of one
/// `account-devices.v1` chat (`chat`), with private key packages exchanged and
/// all three synced at the same canonical epoch.
async fn setup_linked_chat_with_bob(
    clock: ManualSessionClock,
) -> (Devices, GroupId, PeerAccount, GroupId, usize, usize) {
    let (mut devices, dg) = tagging_devices_with_clock(Some(clock.clone())).await;
    let mut bob = setup_peer_bob(
        &devices.relay,
        Some(clock),
        &[&devices.phone_app, &devices.laptop_app],
    )
    .await;

    let mut phone_cursor = published_count(&devices.relay);
    let mut laptop_cursor = published_count(&devices.relay);
    for _ in 0..2 {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    }

    // Create chat on laptop (founder with history floor epoch 0) inviting Bob
    // as an initial admin; laptop adds phone via founding/sibling add.
    let chat = create_chat_with_admin_bob(&mut devices.laptop, "team", &bob.account_id_hex).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    for _ in 0..3 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }

    assert!(
        devices.phone.state_group_record(&chat).is_some(),
        "phone must hold chat"
    );
    assert!(
        devices.laptop.state_group_record(&chat).is_some(),
        "laptop must hold chat"
    );
    assert!(
        bob.client.state_group_record(&chat).is_some(),
        "bob must hold chat"
    );
    assert_eq!(
        devices.phone.runtime.group_record(&chat).unwrap().epoch,
        devices.laptop.runtime.group_record(&chat).unwrap().epoch
    );
    (devices, dg, bob, chat, phone_cursor, laptop_cursor)
}

/// Drive a full device-group-only round between `requester` (partitioned from
/// `chat_h`) and `coordinator` (connected to everything), plus any pending
/// off-worker ratchet-tree fetches on `requester`.
async fn drive_recovery_round_partitioned(
    requester: &mut AppClient,
    requester_cursor: &mut usize,
    coordinator: &mut AppClient,
    coordinator_cursor: &mut usize,
    relay: &ScriptedPushRelayClient,
    chat_h: &str,
) {
    boxed(|| deliver_new(coordinator, relay, coordinator_cursor)).await;
    boxed(|| coordinator.run_due_maintenance()).await.unwrap();
    boxed(|| deliver_excluding_group(requester, relay, requester_cursor, chat_h)).await;
    boxed(|| requester.run_due_maintenance()).await.unwrap();
    while let Some(fetch) = requester.prepare_ratchet_tree_fetch().unwrap() {
        let outcome = fetch.run().await;
        let _ = requester.finish_ratchet_tree_fetch(outcome).await;
    }
}

/// Scenario 1: Manual `request_sibling_chat_resync` auto-heals a clean
/// corroborated fork, catches up to canonical epoch, and resumes bidirectional
/// messaging across phone, laptop, and Bob.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_resync_auto_heals_clean_corroborated_fork_and_resumes_messaging() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    devices
        .phone_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.phone.set_audit_recording(true);
    devices
        .laptop_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.laptop.set_audit_recording(true);
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Bob advances the chat (non-self-account corroboration above phone's epoch)
    // and sends a canonical message while phone is partitioned from `chat`.
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("team-v2"), None)
    })
    .await
    .unwrap();
    let _ = send_chat(&mut bob.client, &chat, "hello from bob on canonical").await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let canonical_epoch = devices.laptop.runtime.group_record(&chat).unwrap().epoch;
    let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
    assert!(canonical_epoch.0 > stuck_epoch.0);

    // Phone manually requests sibling chat resync.
    let status = boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    let sr = status.sibling_recovery.expect("sibling recovery status");
    assert_eq!(sr.state, SiblingChatRecoveryState::Probing);
    assert_eq!(sr.trigger, SiblingChatRecoveryTrigger::Manual);

    // Round 1: laptop answers Probe -> phone receives ProbeResponse (only 1 sibling
    // in roster so settle closes immediately and issues Grant).
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;
    let status = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        status.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Granted
    );

    // Round 2: laptop stages + publishes RecoverMembers Commit and sends
    // RecoveryWelcome -> phone auto-installs (corroborated + clean fork).
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = status.sibling_recovery.expect("healed status");
    assert_eq!(sr.state, SiblingChatRecoveryState::Healed);
    assert!(status.rejoin_invitations.is_empty());
    assert!(sr.confirmed_missing_own_message_ids.is_empty());
    assert!(!sr.delivery_unverified);
    let healed_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
    assert!(healed_epoch.0 > canonical_epoch.0);

    // Messaging resumes cleanly between phone, laptop, and Bob.
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let _ = send_chat(&mut devices.phone, &chat, "phone is back!").await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    let bob_msgs = timeline_for(&bob.app, "bob", &chat);
    assert!(
        bob_msgs.iter().any(|m| m.plaintext == "phone is back!"),
        "Bob must receive post-heal message from phone"
    );
    let laptop_msgs = timeline_for(&devices.laptop_app, "alice", &chat);
    assert!(
        laptop_msgs.iter().any(|m| m.plaintext == "phone is back!"),
        "Laptop must receive post-heal message from phone"
    );

    // Verify live V5 audit events emitted on both requester and coordinator
    // pass JSON schema validation and contain zero raw group_id/slot leaks.
    let phone_audit =
        crate::client::recorded_v5_rows(&devices.phone_app, "sibling_recovery_changed");
    let laptop_audit =
        crate::client::recorded_v5_rows(&devices.laptop_app, "sibling_recovery_changed");
    let phone_stages: Vec<&str> = phone_audit
        .iter()
        .filter_map(|row| row["event"]["stage"].as_str())
        .collect();
    let laptop_stages: Vec<&str> = laptop_audit
        .iter()
        .filter_map(|row| row["event"]["stage"].as_str())
        .collect();
    assert!(
        phone_stages.contains(&"probe_sent")
            && phone_stages.contains(&"grant_issued")
            && phone_stages.contains(&"welcome_installed"),
        "requester V5 audit rows must record probe_sent, grant_issued, welcome_installed: {phone_stages:?}"
    );
    assert!(
        laptop_stages.contains(&"probe_received")
            && laptop_stages.contains(&"commit_staged")
            && laptop_stages.contains(&"welcome_sent"),
        "coordinator V5 audit rows must record probe_received, commit_staged, welcome_sent: {laptop_stages:?}"
    );
    let raw_chat_hex = hex::encode(chat.as_slice());
    let raw_phone_slot = own_slot(&devices.phone);
    for row in phone_audit.iter().chain(laptop_audit.iter()) {
        let serialized = row.to_string();
        assert!(!serialized.contains(&raw_chat_hex), "raw group_id leaked");
        assert!(!serialized.contains(&raw_phone_slot), "raw slot leaked");
    }
}

/// Scenario 2: Uncorroborated sibling (no non-self-account activity above
/// requester's epoch) lands in `rejoin_invitations` (`AwaitingConfirmation`),
/// keeping the active copy untouched until explicit `confirm_group_rejoin`
/// (exercising `Engine::peel_stored_sibling_recovery_welcome`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncorroborated_and_losing_fork_land_in_rejoin_invitations_until_confirmed() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    devices
        .phone_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.phone.set_audit_recording(true);
    devices
        .laptop_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.laptop.set_audit_recording(true);
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Laptop advances the chat alone (own-account profile edit, ZERO Bob
    // activity above phone's epoch -> uncorroborated!).
    boxed(|| {
        devices
            .laptop
            .update_group_profile(&chat, Some("own-only-epoch"), None)
    })
    .await
    .unwrap();
    let epoch_before = devices.phone.runtime.group_record(&chat).unwrap().epoch;

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        status.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AwaitingConfirmation
    );
    assert_eq!(
        status.rejoin_invitations.len(),
        1,
        "uncorroborated sibling recovery must land in rejoin_invitations"
    );
    assert_eq!(
        devices.phone.runtime.group_record(&chat).unwrap().epoch,
        epoch_before,
        "usable copy must NOT be replaced before user confirmation"
    );

    // Explicit one-tap confirm_group_rejoin installs the stored sibling
    // recovery offer via `peel_stored_sibling_recovery_welcome`.
    let offer = &status.rejoin_invitations[0];
    let welcome_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
    let token = hex::decode(&offer.local_state_token).unwrap();
    let after = boxed(|| devices.phone.confirm_group_rejoin(&welcome_id, &token))
        .await
        .unwrap();
    assert!(after.rejoin_invitations.is_empty());
    assert_eq!(
        after.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Healed
    );
    assert!(
        devices.phone.runtime.group_record(&chat).unwrap().epoch.0 > epoch_before.0,
        "confirmed rejoin must advance phone to the canonical branch"
    );

    // Messaging resumes cleanly.
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    let _ = send_chat(&mut devices.phone, &chat, "confirmed rejoin msg").await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    let bob_msgs = timeline_for(&bob.app, "bob", &chat);
    assert!(
        bob_msgs
            .iter()
            .any(|m| m.plaintext == "confirmed rejoin msg")
    );
}

/// Scenario 3: Spam-induced false stall where the requester is already at the
/// canonical tip -> coordinator responds `AlreadyConverged` with ZERO Commit
/// and ZERO Welcome, and requester surfaces `AlreadyConverged`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spam_induced_false_stall_at_canonical_tip_returns_already_converged_with_zero_commit() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, _bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);
    let epoch_before = devices.laptop.runtime.group_record(&chat).unwrap().epoch;
    let relay_mark = published_count(&devices.relay);

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        status.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AlreadyConverged
    );
    assert!(status.rejoin_invitations.is_empty());
    assert_eq!(
        devices.laptop.runtime.group_record(&chat).unwrap().epoch,
        epoch_before,
        "coordinator must emit ZERO Commit when already converged"
    );
    assert_eq!(
        count_group_events_since(&devices.relay, relay_mark, &chat_h),
        0,
        "no chat group Commit/Welcome traffic may be emitted for AlreadyConverged"
    );
}

/// Scenario 4: Fork-local own messages:
/// - Part A: Confirmed missing fork-local own message triggers
///   `AwaitingConfirmation`, is preserved in local transcript marked
///   `sibling_recovery_fork_undelivered` on confirm, is never auto-resent, and
///   is excluded from future history exports.
/// - Part B: Own message predating coordinator's history floor triggers
///   `AwaitingConfirmation` + `delivery_unverified = true` WITHOUT falsely
///   marking the uncovered message `undelivered`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fork_local_own_messages_marked_undelivered_and_uncovered_floor_triggers_confirmation_without_false_marking()
 {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, _initial_laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Part A: Phone sends a fork-local own message that never reaches laptop,
    // while Bob corroborates laptop's canonical branch.
    let fork_msg_id = send_chat(&mut devices.phone, &chat, "fork-only message").await;
    let mut laptop_cursor = published_count(&devices.relay);
    bob.cursor = published_count(&devices.relay);

    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("canonical-bob"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = status.sibling_recovery.as_ref().unwrap();
    assert_eq!(sr.state, SiblingChatRecoveryState::AwaitingConfirmation);
    assert_eq!(
        sr.confirmed_missing_own_message_ids,
        vec![fork_msg_id.clone()]
    );
    assert!(!sr.delivery_unverified);
    assert_eq!(status.rejoin_invitations.len(), 1);

    let offer = &status.rejoin_invitations[0];
    let welcome_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
    let token = hex::decode(&offer.local_state_token).unwrap();
    let after = boxed(|| devices.phone.confirm_group_rejoin(&welcome_id, &token))
        .await
        .unwrap();
    assert_eq!(
        after.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Healed
    );

    let phone_msgs = timeline_for(&devices.phone_app, "alice", &chat);
    let fork_row = phone_msgs
        .iter()
        .find(|m| m.message_id_hex == fork_msg_id)
        .expect("confirmed-missing fork message must remain preserved in transcript");
    assert_eq!(
        fork_row.invalidation_status.as_deref(),
        Some(SIBLING_RECOVERY_FORK_UNDELIVERED_REASON)
    );

    let exported = devices.phone.dev_export_chat_history(&chat).unwrap();
    for bundle in &exported {
        let opened = crate::history_bundle::open_history_bundle(
            &bundle.key,
            &bundle.ciphertext_sha256,
            &bundle.ciphertext,
        )
        .unwrap();
        assert!(
            !opened.events.iter().any(|ev| ev.event.id == fork_msg_id),
            "confirmed-missing undelivered message must be excluded from future history export"
        );
    }

    // Part B: Uncovered history floor triggers AwaitingConfirmation +
    // delivery_unverified WITHOUT falsely marking the uncovered message.
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    let early_msg_id = send_chat(&mut devices.phone, &chat, "old own message").await;
    laptop_cursor = published_count(&devices.relay);
    bob.cursor = published_count(&devices.relay);
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("epoch-bump-1"), None)
    })
    .await
    .unwrap();
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("epoch-bump-2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let laptop_epoch_now = devices.laptop.runtime.group_record(&chat).unwrap().epoch;
    let laptop_store = devices.laptop_app.account_storage("alice").unwrap();
    let mut rec = laptop_store.get_group(&chat).unwrap();
    rec.local_copy_install_epoch = laptop_epoch_now;
    laptop_store.put_group(&rec).unwrap();

    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }

    let status_b = devices.phone.group_recovery_status(&chat).unwrap();
    let sr_b = status_b.sibling_recovery.as_ref().unwrap();
    assert_eq!(sr_b.state, SiblingChatRecoveryState::AwaitingConfirmation);
    assert!(
        sr_b.delivery_unverified,
        "uncovered history floor must set delivery_unverified"
    );
    assert!(
        !sr_b
            .confirmed_missing_own_message_ids
            .contains(&early_msg_id),
        "uncovered message must NOT be classified as confirmed missing"
    );
    let offer_b = &status_b.rejoin_invitations[0];
    let w_b = MessageId::new(hex::decode(&offer_b.welcome_id_hex).unwrap());
    let t_b = hex::decode(&offer_b.local_state_token).unwrap();
    boxed(|| devices.phone.confirm_group_rejoin(&w_b, &t_b))
        .await
        .unwrap();

    let phone_msgs_after = timeline_for(&devices.phone_app, "alice", &chat);
    let early_row = phone_msgs_after
        .iter()
        .find(|m| m.message_id_hex == early_msg_id)
        .expect("early message still in transcript");
    assert_ne!(
        early_row.invalidation_status.as_deref(),
        Some(SIBLING_RECOVERY_FORK_UNDELIVERED_REASON),
        "uncovered message must NEVER be falsely marked undelivered"
    );
}

/// Scenario 5: Multi-sibling race with 3 linked devices (phone, laptop,
/// tablet): laptop replies first (lower epoch), phone waits through the 4 s
/// settle window, tablet replies with higher corroborated epoch -> phone picks
/// tablet as single winner, emits EXACTLY ONE Grant and ONE RecoverMembers
/// Commit, and laptop emits ZERO Commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_sibling_race_settle_window_picks_single_winner_and_emits_one_grant_and_commit() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, dg) = tagging_devices_with_clock(Some(clock.clone())).await;

    // Link a 3rd device (`tablet`) into the same trusted device group BEFORE
    // creating the chat so laptop has private stock for both phone and tablet.
    let tablet_dir = tempfile::tempdir().unwrap();
    let secret = devices
        .laptop_app
        .account_home()
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let alice_hex = account_id_hex(&devices.laptop_app);
    AccountHome::open(tablet_dir.path())
        .import_account("alice", &secret)
        .unwrap();
    let tablet_app = device_group_app_at(&tablet_dir, devices.relay.clone())
        .with_session_clock_for_test(clock.clone());
    remember_test_member_inbox(&tablet_app, &alice_hex, "wss://relay.example");
    let mut bob = setup_peer_bob(
        &devices.relay,
        Some(clock.clone()),
        &[&devices.phone_app, &devices.laptop_app, &tablet_app],
    )
    .await;
    let mut tablet = boxed(|| tablet_app.client("alice")).await.unwrap();
    let tablet_kp = boxed(|| published_key_package(&mut tablet, &devices.relay)).await;
    let tablet_meta = marmot_session::key_package_metadata(&tablet_kp).unwrap();
    let tablet_slot = slot_of(&tablet);
    let phone_sender_key = devices
        .phone
        .runtime
        .own_signature_key_for_ciphersuite(tablet_meta.ciphersuite)
        .unwrap();
    tablet
        .dev_record_confirmed_device_link(ConfirmedDeviceLink {
            key_package_event_id_hex: hex::encode(
                tablet_kp.source.as_ref().unwrap().event_id.as_slice(),
            ),
            key_package_ref_hex: tablet_meta.key_package_ref_hex.clone(),
            device_group_id: dg.clone(),
            welcome_sender_key: phone_sender_key,
        })
        .unwrap();
    let roster_update = encode_device_roster_update_v1(
        &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
            tablet_slot,
            DeviceEntryV1 {
                label: "Tablet".into(),
                client: String::new(),
                platform: String::new(),
                status: DeviceStatusV1::Active,
                settings: DeviceSettingsV1 {
                    add_to_all_chats: true,
                    bring_history: true,
                    keep_while_inactive: false,
                },
                announced_key_package: Some(hex::decode(&tablet_meta.key_package_ref_hex).unwrap()),
                tag_signature_key: Some(tablet_meta.leaf_signature_key.clone()),
                history_key: None,
                linked_by: Some(slot_of(&devices.phone)),
                linked_at: clock.now().0,
                rename_id: Some([0x77; 16]),
            },
        )])
        .unwrap(),
    )
    .unwrap();
    let mut phone_cursor = published_count(&devices.relay);
    let mut laptop_cursor = published_count(&devices.relay);
    let link_effects = boxed(|| {
        devices.phone.runtime.send(SendIntent::LinkDevice {
            group_id: dg.clone(),
            key_package: tablet_kp,
            roster_update,
            deliver_until: cgka_traits::Timestamp(u64::MAX),
        })
    })
    .await
    .unwrap();
    devices
        .phone
        .observe_drained_session_events(&link_effects)
        .await
        .unwrap();

    let mut tablet_cursor = 0;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
    boxed(|| tablet.sync()).await.unwrap();
    assert_eq!(
        trust(&tablet_app, &dg),
        Some(DeviceGroupTrust::Linked),
        "tablet must trust device group after LinkDevice welcome"
    );
    // Step 1: Let tablet commit its tag key and have phone & laptop observe it,
    // and let phone hand off the account PQ seed so tablet exits PQ seed hold.
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    assert!(
        tablet.device_group_exchange().unwrap().unwrap().tagged,
        "tablet must be tagged"
    );
    assert!(
        devices
            .laptop
            .device_group_exchange()
            .unwrap()
            .unwrap()
            .link_made(&tablet_slot),
        "tablet link must be made before stock exchange"
    );
    // Step 2: Exchange account PQ seed + private KeyPackage stock across all 3 devices.
    for _ in 0..4 {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    }

    // Create chat on laptop (adds phone & tablet via founding/sibling adds).
    let chat =
        create_chat_with_admin_bob(&mut devices.laptop, "race-chat", &bob.account_id_hex).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    for _ in 0..4 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }
    assert!(
        devices.phone.state_group_record(&chat).is_some(),
        "phone must join chat before race test"
    );
    assert!(
        tablet.state_group_record(&chat).is_some(),
        "tablet must join chat before race test"
    );
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Partition phone from chat. Bob advances 1 epoch (seen by BOTH laptop and
    // tablet -> laptop corroborated at E+1), then Bob advances 2 MORE epochs
    // (seen ONLY by tablet -> tablet corroborated at E+3!).
    boxed(|| bob.client.update_group_profile(&chat, Some("step-1"), None))
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
    let laptop_epoch = devices.laptop.runtime.group_record(&chat).unwrap().epoch;

    boxed(|| bob.client.update_group_profile(&chat, Some("step-2"), None))
        .await
        .unwrap();
    boxed(|| bob.client.update_group_profile(&chat, Some("step-3"), None))
        .await
        .unwrap();
    boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
    let tablet_epoch = tablet.runtime.group_record(&chat).unwrap().epoch;
    assert!(tablet_epoch.0 > laptop_epoch.0);

    // Phone broadcasts Probe.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();

    // Laptop replies FIRST (without seeing Bob's step-2/step-3).
    boxed(|| {
        deliver_excluding_group(
            &mut devices.laptop,
            &devices.relay,
            &mut laptop_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    // Because 2 siblings exist and only 1 replied, phone MUST stay in `Probing`
    // during the 4s settle window (ZERO Grant issued yet!).
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Probing,
        "phone must wait during 4s settle window for second sibling"
    );

    // 1 second later (within 4s settle window), tablet replies with higher epoch!
    clock.advance_ms(1_000);
    boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    clock.advance_ms(SETTLE_WINDOW_MS);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    let ep = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_episode(&hex::encode(chat.as_slice()))
        .unwrap()
        .unwrap();
    assert_eq!(
        ep.phase,
        storage_sqlite::SiblingRecoveryEpisodePhase::Granted
    );
    assert_eq!(
        ep.grant_coordinator_slot,
        Some(tablet_slot),
        "winner must be higher-epoch corroborated tablet"
    );

    // Deliver Grant to BOTH laptop and tablet; ONLY tablet commits!
    let mark = published_count(&devices.relay);
    boxed(|| {
        deliver_excluding_group(
            &mut devices.laptop,
            &devices.relay,
            &mut laptop_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    assert_eq!(
        count_group_events_since(&devices.relay, mark, &chat_h),
        0,
        "losing sibling laptop must emit ZERO commits"
    );

    boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    assert_eq!(
        count_group_events_since(&devices.relay, mark, &chat_h),
        1,
        "winning sibling tablet must emit EXACTLY ONE RecoverMembers commit"
    );

    // Phone receives RecoveryWelcome from tablet and auto-heals!
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );
    assert!(devices.phone.runtime.group_record(&chat).unwrap().epoch.0 > tablet_epoch.0);
}

/// Scenario 6: `Unrecoverable` copy in a trusted device group tries
/// `KIND_SIBLING_RECOVERY` (`479`) FIRST and heals via healthy sibling with
/// zero NIP-59 traffic; when sibling is offline/ineligible, cleanly falls back
/// to `#2672` NIP-59 (`kind 1159`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unrecoverable_device_group_copy_tries_sibling_recovery_first_then_falls_back_to_nip59() {
    // Part A: Healthy sibling heals Unrecoverable copy via kind 479 with ZERO NIP-59.
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, _bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    {
        let store = devices.phone_app.account_storage("alice").unwrap();
        let mut rec = store.get_group(&chat).unwrap();
        rec.unrecoverable = true;
        store.put_group(&rec).unwrap();
    }
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    assert!(
        devices
            .phone
            .runtime
            .group_record(&chat)
            .unwrap()
            .unrecoverable
    );

    let nip59_before = count_nip59_since(&devices.relay, 0);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    boxed(|| devices.phone.recover_superseded_invites_best_effort()).await;
    assert_eq!(
        count_nip59_since(&devices.relay, 0),
        nip59_before,
        "#2672 NIP-59 must stay deferred while kind 479 Unrecoverable fast-path is active"
    );
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .trigger,
        SiblingChatRecoveryTrigger::Unrecoverable
    );

    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    assert!(
        !devices
            .phone
            .runtime
            .group_record(&chat)
            .unwrap()
            .unrecoverable,
        "Unrecoverable copy must be healed via kind 479 sibling recovery"
    );
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );
    assert_eq!(
        count_nip59_since(&devices.relay, 0),
        nip59_before,
        "zero NIP-59 requests needed when sibling heals Unrecoverable copy"
    );

    // Part B: Sibling offline -> after 20s probe timeout, transitions to
    // `FallbackNip59` and releases `#2672` deferral so NIP-59 proceeds!
    let clock_b = ManualSessionClock::from_system_now();
    let (mut dev_b, _dg_b, _bob_b, chat_b, _pc_b, _lc_b) =
        setup_linked_chat_with_bob(clock_b.clone()).await;
    {
        let store = dev_b.phone_app.account_storage("alice").unwrap();
        let mut rec = store.get_group(&chat_b).unwrap();
        rec.unrecoverable = true;
        store.put_group(&rec).unwrap();
    }
    drop(dev_b.phone);
    dev_b.phone = boxed(|| dev_b.phone_app.client("alice")).await.unwrap();
    let nip59_mark = published_count(&dev_b.relay);
    boxed(|| dev_b.phone.run_due_maintenance()).await.unwrap();
    boxed(|| dev_b.phone.recover_superseded_invites_best_effort()).await;
    assert_eq!(
        count_nip59_since(&dev_b.relay, nip59_mark),
        0,
        "#2672 deferred while probing offline sibling"
    );

    clock_b.advance_secs(PROBE_MAX_WAIT_SECS + 5);
    boxed(|| dev_b.phone.run_due_maintenance()).await.unwrap();
    assert_eq!(
        dev_b
            .phone
            .group_recovery_status(&chat_b)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::FallbackNip59
    );

    boxed(|| dev_b.phone.recover_superseded_invites_best_effort()).await;
    assert!(
        count_nip59_since(&dev_b.relay, nip59_mark) > 0,
        "after sibling probe expires, #2672 NIP-59 fallback must emit recovery request"
    );
}

/// Scenario 7: Large group (`SiblingWelcomeV4` + Policy A Blossom ratchet-tree
/// upload/fetch) via `KIND_SIBLING_RECOVERY`, testing BOTH auto-install AND
/// external-tree `confirm_group_rejoin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_group_blossom_ratchet_tree_sibling_recovery_and_external_confirm_rejoin() {
    let clock = ManualSessionClock::from_system_now();
    let blossom = local_ratchet_tree_blossom();
    let deployment = MarmotDeployment {
        new_group_media_endpoints: vec![blossom.url.clone()],
        ..MarmotDeployment::neutral()
    };
    let config = device_group_config(deployment.clone());
    let link_suite = crate::client::device_group::device_group_founding_ciphersuite(
        &config.supported_ciphersuites,
    );
    let mut devices = phone_and_laptop_with_clock(config, link_suite, Some(clock.clone())).await;
    devices.laptop_app = devices
        .laptop_app
        .with_ratchet_tree_inline_threshold_for_test(1);
    drop(devices.laptop);
    devices.laptop = boxed(|| devices.laptop_app.client("alice")).await.unwrap();

    let dg = found_device_group(
        &mut devices.phone,
        &mut devices.laptop,
        devices.link.clone(),
    )
    .await;
    let mut cursor = 0;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut cursor)).await;
    boxed(|| devices.laptop.sync()).await.unwrap();
    let (mut devices, _dg) = tag_linked_devices(devices, dg).await;

    let bob_dir = tempfile::tempdir().unwrap();
    let bob_acc = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let bob_app = device_group_app_on(&bob_dir, devices.relay.clone(), deployment)
        .with_session_clock_for_test(clock.clone());
    let alice_hex = account_id_hex(&devices.phone_app);
    remember_test_member_inbox(&bob_app, &bob_acc.account_id_hex, "wss://relay.example");
    remember_test_member_inbox(&bob_app, &alice_hex, "wss://relay.example");
    remember_test_member_inbox(
        &devices.phone_app,
        &bob_acc.account_id_hex,
        "wss://relay.example",
    );
    remember_test_member_inbox(
        &devices.laptop_app,
        &bob_acc.account_id_hex,
        "wss://relay.example",
    );
    let mut bob_client = boxed(|| bob_app.client("bob")).await.unwrap();
    let _ = boxed(|| published_key_package(&mut bob_client, &devices.relay)).await;
    let mut bob = PeerAccount {
        _dir: bob_dir,
        app: bob_app,
        client: bob_client,
        account_id_hex: bob_acc.account_id_hex,
        cursor: published_count(&devices.relay),
    };
    let mut phone_cursor = published_count(&devices.relay);
    let mut laptop_cursor = published_count(&devices.relay);
    for _ in 0..2 {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    }

    let chat =
        create_chat_with_admin_bob(&mut devices.laptop, "big-chat", &bob.account_id_hex).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    while let Some(fetch) = bob.client.prepare_ratchet_tree_fetch().unwrap() {
        let out = fetch.run().await;
        let _ = bob.client.finish_ratchet_tree_fetch(out).await;
    }
    for _ in 0..3 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        while let Some(fetch) = devices.phone.prepare_ratchet_tree_fetch().unwrap() {
            let out = fetch.run().await;
            let _ = devices.phone.finish_ratchet_tree_fetch(out).await;
        }
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }
    assert!(devices.phone.state_group_record(&chat).is_some());
    assert!(bob.client.state_group_record(&chat).is_some());
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Part A: Corroborated clean fork -> Blossom upload -> Blossom off-worker
    // fetch -> auto-install!
    boxed(|| bob.client.update_group_profile(&chat, Some("big-v2"), None))
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let blobs_before = blossom.blobs.lock().unwrap().len();
    let reads_before = blossom.reads.lock().unwrap().len();

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    assert!(
        blossom.blobs.lock().unwrap().len() > blobs_before,
        "Policy A must upload ratchet tree blob to Blossom"
    );
    assert!(
        blossom.reads.lock().unwrap().len() > reads_before,
        "requester must fetch ratchet tree blob from Blossom"
    );
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );

    // Part B: Uncorroborated fork -> Blossom upload -> lands in
    // `AwaitingConfirmation` -> external-tree `confirm_group_rejoin` fetches
    // from Blossom and installs!
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);
    boxed(|| {
        devices
            .laptop
            .update_group_profile(&chat, Some("big-own-only"), None)
    })
    .await
    .unwrap();
    let blobs_b = blossom.blobs.lock().unwrap().len();
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    assert!(blossom.blobs.lock().unwrap().len() > blobs_b);
    let status = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        status.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AwaitingConfirmation
    );
    assert_eq!(status.rejoin_invitations.len(), 1);
    let offer = &status.rejoin_invitations[0];
    let w_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
    let tok = hex::decode(&offer.local_state_token).unwrap();
    let confirmed = boxed(|| devices.phone.confirm_group_rejoin(&w_id, &tok))
        .await
        .unwrap();
    assert_eq!(
        confirmed.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Healed
    );
}

/// Scenario 8: Mid-recovery crash/restart:
/// - Durable Grant survives requester restart without minting a duplicate Grant.
/// - Stored offer deadline is enforced across downtime/restart.
/// - Durable 600 s coordinator Commit cooldown survives coordinator restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mid_recovery_crash_restart_preserves_grant_enforces_offer_deadline_and_persists_cooldown()
{
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    devices
        .phone_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.phone.set_audit_recording(true);
    devices
        .laptop_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.laptop.set_audit_recording(true);
    let chat_h = chat_h_hex(&devices.phone, &chat);

    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("crash-v1"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    let chat_hex = hex::encode(chat.as_slice());
    let ep_before = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_episode(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(
        ep_before.phase,
        storage_sqlite::SiblingRecoveryEpisodePhase::Granted
    );
    let saved_request_id = ep_before.request_id;
    let saved_kp_ref = ep_before.grant_kp_ref.clone().unwrap();

    // Simulate crash & restart of requester BEFORE welcome arrives!
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    let ep_after_restart = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_episode(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(ep_after_restart.request_id, saved_request_id);
    assert_eq!(ep_after_restart.grant_kp_ref, Some(saved_kp_ref));

    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );

    // Part B: Durable 600s coordinator cooldown survives coordinator restart!
    drop(devices.laptop);
    devices.laptop = boxed(|| devices.laptop_app.client("alice")).await.unwrap();
    devices.laptop.set_audit_recording(true);
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("during-cooldown"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    clock.advance_secs(60);
    let commit_mark = published_count(&devices.relay);
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    // Drive 2 full rounds so the second Grant actually reaches the restarted
    // coordinator and exercises its durable 600s commit cooldown check.
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    assert_eq!(
        count_group_events_since(&devices.relay, commit_mark, &chat_h),
        0,
        "durable 600s coordinator cooldown must hold across restart"
    );
    let laptop_audit =
        crate::client::recorded_v5_rows(&devices.laptop_app, "sibling_recovery_changed");
    assert!(
        laptop_audit.iter().any(|row| {
            row["event"]["stage"].as_str() == Some("refused")
                && row["event"]["outcome_reason"].as_str() == Some("commit_cooldown")
        }),
        "restarted coordinator must record commit_cooldown refusal when Grant arrives within 600s: {laptop_audit:?}"
    );

    // Advance past the 600s cooldown and prove a subsequent resync DOES commit
    // and heal!
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);
    let post_cooldown_mark = published_count(&devices.relay);
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    assert!(
        count_group_events_since(&devices.relay, post_cooldown_mark, &chat_h) >= 1,
        "coordinator must commit once the 600s cooldown expires"
    );
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );

    // Part C: Sync phone up to Bob's epoch so laptop's next own-only update is
    // strictly uncorroborated (landing in AwaitingConfirmation), then advance
    // past cooldown and test downtime offer expiry across restart!
    let mut sync_from = 0;
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut sync_from)).await;
    phone_cursor = published_count(&devices.relay);
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    boxed(|| {
        devices
            .laptop
            .update_group_profile(&chat, Some("own-expire-test"), None)
    })
    .await
    .unwrap();
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    let st = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(st.rejoin_invitations.len(), 1);
    let expired_offer = st.rejoin_invitations[0].clone();

    drop(devices.phone);
    clock.advance_secs(GRANT_TTL_SECS + 10);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    let st_after_downtime = devices.phone.group_recovery_status(&chat).unwrap();
    assert!(
        st_after_downtime.rejoin_invitations.is_empty(),
        "expired stored sibling recovery offer must be retired on startup/rehydration"
    );
    assert_eq!(
        st_after_downtime.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Failed
    );
    let w_id = MessageId::new(hex::decode(&expired_offer.welcome_id_hex).unwrap());
    let tok = hex::decode(&expired_offer.local_state_token).unwrap();
    assert!(
        boxed(|| devices.phone.confirm_group_rejoin(&w_id, &tok))
            .await
            .is_err(),
        "confirming a downtime-expired offer must fail"
    );
}

/// Scenario 9: Post-heal scoped delta `KIND_HISTORY_DELIVERY` catch-up:
/// - Inline delta delivers messages missed during the fork starting from
///   `probe_epoch - 1` without re-exporting earlier chat history.
/// - Respects `bring_history = false` setting (sends zero history).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_heal_scoped_delta_history_delivery_inline_blossom_and_settings() {
    let clock = ManualSessionClock::from_system_now();
    let blossom = local_blossom();
    let (mut devices, dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    use_blossom(
        &mut devices.laptop,
        &chat,
        BLOSSOM_LOCATOR_KIND_V1,
        &blossom.url,
    )
    .await;
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    let early_id = send_chat(&mut bob.client, &chat, "ancient epoch message").await;
    boxed(|| bob.client.update_group_profile(&chat, Some("gap-1"), None))
        .await
        .unwrap();
    boxed(|| bob.client.update_group_profile(&chat, Some("gap-2"), None))
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    let fork_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch.0;

    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("missed-ep"), None)
    })
    .await
    .unwrap();
    let missed_id = send_chat(&mut bob.client, &chat, "missed during fork!").await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    let coord_state = devices
        .laptop_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_coordinator_state(
            &hex::encode(chat.as_slice()),
            &own_slot(&devices.phone),
        )
        .unwrap()
        .unwrap();
    assert!(
        coord_state.delta_history_queued,
        "coordinator must queue scoped delta history after RecoverMembers confirms"
    );
    assert_eq!(coord_state.last_probe_epoch, fork_epoch);

    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    let phone_msgs = timeline_for(&devices.phone_app, "alice", &chat);
    assert!(
        phone_msgs.iter().any(|m| m.message_id_hex == missed_id),
        "phone must receive missed message via scoped delta KIND_HISTORY_DELIVERY"
    );
    assert!(
        phone_msgs.iter().any(|m| m.message_id_hex == early_id),
        "phone keeps its pre-fork history"
    );
    let laptop_account = devices.laptop_app.account_storage("alice").unwrap();
    let delta_bundle = crate::client::export_history(
        &laptop_account,
        &chat,
        &hex::encode(chat.as_slice()),
        &[],
        None,
        Some((fork_epoch.saturating_sub(1), 0)),
        crate::history_bundle::HISTORY_BUNDLE_MAX_PLAINTEXT,
        true,
    )
    .unwrap()
    .expect("delta bundle");
    assert!(
        delta_bundle
            .bundle
            .events
            .iter()
            .any(|e| e.event.id == missed_id),
        "scoped delta must contain missed message"
    );
    assert!(
        !delta_bundle
            .bundle
            .events
            .iter()
            .any(|e| e.event.id == early_id),
        "scoped delta must NOT re-send ancient pre-fork message"
    );

    // Part B: Blossom fallback delta when missed delta exceeds inline limits.
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("blossom-delta-ep"), None)
    })
    .await
    .unwrap();
    // Send a single message larger than `INLINE_BUNDLE_MAX_PLAINTEXT` so
    // `inline_history_deliveries` switches to Blossom fallback for the delta!
    let big_body = "x".repeat(crate::history_delivery::INLINE_BUNDLE_MAX_PLAINTEXT + 2_048);
    let big_missed_id = send_chat(&mut bob.client, &chat, &big_body).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    let blobs_before_delta = blossom.blobs.lock().unwrap().len();
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    // Coordinator moves oversized delta to Blossom, uploads it, and sends
    // the Blossom KIND_HISTORY_DELIVERY pointer; requester fetches & imports!
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    let upload = devices
        .laptop
        .prepare_history_upload()
        .unwrap()
        .expect("oversized scoped delta must schedule Blossom upload");
    let upload_outcome = upload.run().await;
    assert!(devices.laptop.finish_history_upload(upload_outcome).await);
    assert!(
        blossom.blobs.lock().unwrap().len() > blobs_before_delta,
        "scoped delta Blossom fallback must upload blob"
    );
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    let fetch = devices
        .phone
        .prepare_history_fetch()
        .unwrap()
        .expect("requester must prepare Blossom delta fetch");
    let fetch_outcome = fetch.run().await;
    assert!(devices.phone.finish_history_fetch(fetch_outcome));
    let phone_msgs_blossom = timeline_for(&devices.phone_app, "alice", &chat);
    assert!(
        phone_msgs_blossom
            .iter()
            .any(|m| m.message_id_hex == big_missed_id),
        "requester must import oversized missed message via Blossom delta fallback"
    );

    // Part C: Verify `bring_history = false` is respected.
    let phone_slot_hex = own_slot(&devices.phone);
    boxed(|| {
        devices
            .phone
            .update_linked_device_settings(&phone_slot_hex, None, Some(false), None)
    })
    .await
    .unwrap();
    let mut cursors = (phone_cursor, laptop_cursor);
    devices.exchange(&dg, &mut cursors).await;
    phone_cursor = cursors.0;
    laptop_cursor = cursors.1;

    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("no-hist-ep"), None)
    })
    .await
    .unwrap();
    let no_hist_id = send_chat(&mut bob.client, &chat, "should not be synced").await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..3 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    let phone_msgs_no_hist = timeline_for(&devices.phone_app, "alice", &chat);
    assert!(
        !phone_msgs_no_hist
            .iter()
            .any(|m| m.message_id_hex == no_hist_id),
        "bring_history = false must prevent coordinator from sending delta history"
    );
}

/// Scenario 10: Non-`account-devices.v1` chat with only non-admin sibling ->
/// surfaces `RequiresAdminResync` (`requires_admin_resync: true`) directing
/// host to `#4107` admin re-sync, with zero Grant and zero Commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_account_devices_chat_with_non_admin_sibling_surfaces_requires_admin_resync() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg) = tagging_devices_with_clock(Some(clock.clone())).await;

    // Bob creates a non-`account-devices.v1` chat where ONLY Bob is admin and
    // invites BOTH of Alice's devices (phone and laptop) as non-admin members.
    let bob_dir = tempfile::tempdir().unwrap();
    let bob_acc = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let bob_config = MarmotAppConfig::default()
        .with_dev_settlement_quiescence_ms(0)
        .with_dev_scheduled_convergence_delay_ms(0)
        .with_device_groups(false)
        .with_allow_loopback_blob_endpoints(true)
        .with_deployment(loopback_media_deployment());
    let bob_app = device_group_app_with(&bob_dir, devices.relay.clone(), bob_config)
        .with_session_clock_for_test(clock.clone());
    let alice_hex = account_id_hex(&devices.phone_app);
    remember_test_member_inbox(&bob_app, &bob_acc.account_id_hex, "wss://relay.example");
    remember_test_member_inbox(&bob_app, &alice_hex, "wss://relay.example");
    remember_test_member_inbox(
        &devices.phone_app,
        &bob_acc.account_id_hex,
        "wss://relay.example",
    );
    remember_test_member_inbox(
        &devices.laptop_app,
        &bob_acc.account_id_hex,
        "wss://relay.example",
    );

    let mut bob = boxed(|| bob_app.client("bob")).await.unwrap();
    let phone_kp =
        boxed(|| published_primary_key_package(&mut devices.phone, &devices.relay)).await;
    let laptop_kp =
        boxed(|| published_primary_key_package(&mut devices.laptop, &devices.relay)).await;
    // Include one founding member (Carol) whose KeyPackage omits
    // `ACCOUNT_DEVICES_COMPONENT_ID` (mirroring `found_chat_without_account_devices`)
    // so the group is created without requiring `marmot.group.account-devices.v1`.
    let carol_dir = tempfile::tempdir().unwrap();
    let carol_acc = AccountHome::open(carol_dir.path())
        .create_account("carol")
        .unwrap();
    let carol_app = device_group_app_at(&carol_dir, devices.relay.clone());
    let carol_components: Vec<u16> = carol_app
        .supported_app_component_ids()
        .into_iter()
        .filter(|id| *id != cgka_traits::app_components::ACCOUNT_DEVICES_COMPONENT_ID)
        .collect();
    let mut carol_kp = crate::tests::fresh_key_package_with_components(
        &carol_app,
        &carol_acc,
        false,
        carol_components,
    )
    .await;
    carol_kp.source = Some(cgka_traits::engine::KeyPackageSource {
        event_id: MessageId::new(vec![0x66; 32]),
    });
    let route = NostrRoutingV1::new([0x55; 32], vec!["wss://relay.example".to_owned()]).unwrap();
    let (chat, effects) = bob
        .runtime
        .create_group(cgka_traits::engine::CreateGroupRequest {
            name: "admin-only-chat".into(),
            description: String::new(),
            members: vec![phone_kp, laptop_kp, carol_kp],
            required_features: Vec::new(),
            app_components: vec![cgka_traits::app_components::AppComponentData {
                component_id: NOSTR_ROUTING_COMPONENT_ID,
                data: cgka_traits::app_components::encode_nostr_routing_v1(&route).unwrap(),
            }],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    bob.observe_drained_session_events(&effects).await.unwrap();

    let mut phone_cursor = 0;
    let mut laptop_cursor = 0;
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    assert!(devices.phone.state_group_record(&chat).is_some());
    assert!(devices.laptop.state_group_record(&chat).is_some());
    assert!(
        !devices
            .phone
            .runtime
            .group_requires_account_devices(&chat)
            .unwrap()
    );

    let chat_h = chat_h_hex(&devices.phone, &chat);
    boxed(|| bob.update_group_profile(&chat, Some("admin-v2"), None))
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    let mark = published_count(&devices.relay);
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    clock.advance_secs(PROBE_MAX_WAIT_SECS + 5);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = status.sibling_recovery.expect("status present");
    assert_eq!(sr.state, SiblingChatRecoveryState::RequiresAdminResync);
    assert!(
        sr.requires_admin_resync,
        "non-account-devices chat with non-admin sibling must direct host to #4107 admin re-sync"
    );
    assert!(status.rejoin_invitations.is_empty());
    assert_eq!(
        count_group_events_since(&devices.relay, mark, &chat_h),
        0,
        "non-admin sibling must emit ZERO commits"
    );
    assert!(crate::client::device_group::is_device_group_kind(
        KIND_SIBLING_RECOVERY
    ));
}

/// Regression (C1): Confirming or declining an unrelated ordinary rejoin
/// invitation on the same group must not abandon or settle the active
/// sibling-recovery episode; exact `welcome_id` match is required.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_and_decline_require_exact_welcome_id_match_with_simultaneous_ordinary_offer() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, _) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Fork phone with an uncorroborated laptop update + a confirmed-missing
    // own message so sibling recovery lands in AwaitingConfirmation.
    let fork_msg_id = send_chat(&mut devices.phone, &chat, "fork-only-c1").await;
    // Partition Laptop from Phone's fork-local message so Laptop reports it missing.
    let mut laptop_cursor = published_count(&devices.relay);
    boxed(|| {
        devices
            .laptop
            .update_group_profile(&chat, Some("uncorroborated-c1"), None)
    })
    .await
    .unwrap();
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    let st1 = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        st1.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AwaitingConfirmation
    );
    assert_eq!(st1.rejoin_invitations.len(), 1);
    let sibling_offer = st1.rejoin_invitations[0].clone();

    // Now have Bob send a separate ordinary rejoin Welcome for Phone on the
    // same group (Bob removes Alice and re-invites Phone + Laptop while Phone
    // is partitioned from chat_h, so Phone sees Bob's NIP-59 Welcome as a
    // second ordinary rejoin offer alongside Laptop's sibling-recovery offer).
    let phone_pub_kp = boxed(|| published_key_package(&mut devices.phone, &devices.relay)).await;
    let laptop_pub_kp = boxed(|| published_key_package(&mut devices.laptop, &devices.relay)).await;
    let alice_member_id = devices.phone.runtime.self_id().clone();
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    let remove_effects = boxed(|| {
        bob.client.runtime.send(SendIntent::RemoveMembers {
            group_id: chat.clone(),
            members: vec![alice_member_id.clone()],
        })
    })
    .await
    .unwrap();
    bob.client
        .observe_drained_session_events(&remove_effects)
        .await
        .unwrap();
    let add_effects = boxed(|| {
        bob.client.runtime.send(SendIntent::Invite {
            group_id: chat.clone(),
            key_packages: vec![phone_pub_kp, laptop_pub_kp],
            initial_admins: Vec::new(),
        })
    })
    .await
    .unwrap();
    bob.client
        .observe_drained_session_events(&add_effects)
        .await
        .unwrap();
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    let st2 = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        st2.rejoin_invitations.len(),
        2,
        "group must hold both the sibling recovery offer and the ordinary offer"
    );
    let ordinary_offer = st2
        .rejoin_invitations
        .iter()
        .find(|o| o.welcome_id_hex != sibling_offer.welcome_id_hex)
        .expect("ordinary offer present")
        .clone();

    // Part A: Declining the ordinary offer must leave the sibling episode
    // `AwaitingConfirmation` and keep its KP and offer intact.
    let ordinary_w_id = MessageId::new(hex::decode(&ordinary_offer.welcome_id_hex).unwrap());
    devices.phone.decline_group_rejoin(&ordinary_w_id).unwrap();
    let st_after_decline = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        st_after_decline.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AwaitingConfirmation
    );
    assert_eq!(st_after_decline.rejoin_invitations.len(), 1);
    assert_eq!(
        st_after_decline.rejoin_invitations[0].welcome_id_hex,
        sibling_offer.welcome_id_hex
    );

    // Confirming the exact sibling offer must still succeed and mark the
    // confirmed-missing fork-local own message.
    let sibling_w_id = MessageId::new(hex::decode(&sibling_offer.welcome_id_hex).unwrap());
    let sibling_tok = hex::decode(&sibling_offer.local_state_token).unwrap();
    let confirmed = boxed(|| {
        devices
            .phone
            .confirm_group_rejoin(&sibling_w_id, &sibling_tok)
    })
    .await
    .unwrap();
    assert_eq!(
        confirmed.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Healed
    );
    let timeline = timeline_for(&devices.phone_app, "alice", &chat);
    let marked = timeline
        .iter()
        .find(|m| m.message_id_hex == fork_msg_id)
        .unwrap();
    assert_eq!(
        marked.invalidation_status.as_deref(),
        Some(SIBLING_RECOVERY_FORK_UNDELIVERED_REASON)
    );

    // Part B (converse): On a fresh second chat with a confirmed-missing own
    // message, confirming an UNRELATED ordinary offer must NOT falsely mark the
    // sibling episode Healed or invalidate messages using the sibling
    // coordinator's evidence.
    let chat_2 =
        create_chat_with_admin_bob(&mut devices.laptop, "c1-part-b", &bob.account_id_hex).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    for _ in 0..3 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }
    assert!(devices.phone.state_group_record(&chat_2).is_some());
    let chat_2_h = chat_h_hex(&devices.phone, &chat_2);

    let fork_msg_2 = send_chat(&mut devices.phone, &chat_2, "fork-only-c1-part-b").await;
    // Advance laptop cursor past Phone's fork-local message so Laptop does not see it.
    laptop_cursor = published_count(&devices.relay);
    boxed(|| {
        devices
            .laptop
            .update_group_profile(&chat_2, Some("uncorroborated-c1-b"), None)
    })
    .await
    .unwrap();
    boxed(|| devices.phone.request_sibling_chat_resync(&chat_2))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_2_h,
        )
        .await;
    }
    let st3 = devices.phone.group_recovery_status(&chat_2).unwrap();
    assert_eq!(st3.rejoin_invitations.len(), 1);
    let sibling_offer_2 = st3.rejoin_invitations[0].clone();

    let phone_pub_kp_2 = boxed(|| published_key_package(&mut devices.phone, &devices.relay)).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    let remove_effects_2 = boxed(|| {
        bob.client.runtime.send(SendIntent::RemoveMembers {
            group_id: chat_2.clone(),
            members: vec![alice_member_id],
        })
    })
    .await
    .unwrap();
    bob.client
        .observe_drained_session_events(&remove_effects_2)
        .await
        .unwrap();
    let add_effects_2 = boxed(|| {
        bob.client.runtime.send(SendIntent::Invite {
            group_id: chat_2.clone(),
            key_packages: vec![phone_pub_kp_2],
            initial_admins: Vec::new(),
        })
    })
    .await
    .unwrap();
    bob.client
        .observe_drained_session_events(&add_effects_2)
        .await
        .unwrap();
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_2_h,
        )
    })
    .await;
    let st4 = devices.phone.group_recovery_status(&chat_2).unwrap();
    let ordinary_offer_2 = st4
        .rejoin_invitations
        .iter()
        .find(|o| o.welcome_id_hex != sibling_offer_2.welcome_id_hex)
        .expect("second ordinary offer present")
        .clone();
    let ord_w_id_2 = MessageId::new(hex::decode(&ordinary_offer_2.welcome_id_hex).unwrap());
    let ord_tok_2 = hex::decode(&ordinary_offer_2.local_state_token).unwrap();
    let confirmed_ord = boxed(|| devices.phone.confirm_group_rejoin(&ord_w_id_2, &ord_tok_2))
        .await
        .unwrap();
    assert_eq!(
        confirmed_ord.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Failed,
        "confirming an unrelated ordinary offer must supersede and retire the sibling episode out of AwaitingConfirmation (not Healed or stranded)"
    );
    assert!(
        confirmed_ord.rejoin_invitations.is_empty(),
        "confirming the ordinary offer removes older rejoin offers for the group"
    );
    // Restart Phone and verify the superseded sibling episode stays Failed
    // (never stranded in AwaitingConfirmation) and fork_msg_2 stays unmarked.
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    let restarted_ord = devices.phone.group_recovery_status(&chat_2).unwrap();
    assert_eq!(
        restarted_ord.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Failed,
        "superseded sibling episode must remain terminal across restart"
    );
    let tl2 = timeline_for(&devices.phone_app, "alice", &chat_2);
    let msg2 = tl2.iter().find(|m| m.message_id_hex == fork_msg_2).unwrap();
    assert!(
        msg2.invalidation_status.is_none(),
        "confirming an unrelated ordinary offer must not mark messages using sibling coordinator evidence"
    );
}

/// Regression (C2 + L3): An own message sent AFTER the Probe (between Probe
/// and Welcome) must prevent auto-install, land in `AwaitingConfirmation` with
/// `delivery_unverified = true`, and never be falsely marked undelivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_probe_own_message_blocks_auto_install_and_marks_delivery_unverified() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Corroborated clean fork (zero own messages at probe time).
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("post-probe-v2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    // Round 1: Probe -> ProbeResponse -> Grant issued (allow_auto_install = true).
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;
    let chat_hex = hex::encode(chat.as_slice());
    let ep_after_grant = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_episode(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(
        ep_after_grant.phase,
        storage_sqlite::SiblingRecoveryEpisodePhase::Granted
    );
    assert!(ep_after_grant.grant_allow_auto_install);

    // BEFORE RecoveryWelcome arrives, user sends a new message on the losing branch!
    let post_probe_id = send_chat(&mut devices.phone, &chat, "sent-after-probe-and-grant").await;

    // Round 2: Laptop stages & sends RecoveryWelcome; Phone receives it and
    // MUST recheck own messages before install -> AwaitingConfirmation + delivery_unverified!
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = status.sibling_recovery.as_ref().unwrap();
    assert_eq!(
        sr.state,
        SiblingChatRecoveryState::AwaitingConfirmation,
        "post-probe own message must block auto-install"
    );
    assert!(
        sr.delivery_unverified,
        "post-probe own message must set delivery_unverified"
    );
    assert_eq!(status.rejoin_invitations.len(), 1);
    let offer = &status.rejoin_invitations[0];
    let w_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
    let tok = hex::decode(&offer.local_state_token).unwrap();

    // Explicit user confirm heals the copy without falsely marking the
    // unchecked post-probe message undelivered.
    let confirmed = boxed(|| devices.phone.confirm_group_rejoin(&w_id, &tok))
        .await
        .unwrap();
    let confirmed_sr = confirmed.sibling_recovery.as_ref().unwrap();
    assert_eq!(confirmed_sr.state, SiblingChatRecoveryState::Healed);
    assert!(confirmed_sr.delivery_unverified);
    let tl = timeline_for(&devices.phone_app, "alice", &chat);
    let post_probe_msg = tl
        .iter()
        .find(|m| m.message_id_hex == post_probe_id)
        .unwrap();
    assert!(
        post_probe_msg.invalidation_status.is_none(),
        "unchecked post-probe own message must NOT be falsely marked undelivered"
    );
}

/// Regression (C3): A genuinely large group whose inline `RecoveryWelcome`
/// JSON exceeds `MAX_SIBLING_RECOVERY_BODY_BYTES` (256 KiB) must select
/// external Blossom delivery upfront WITHOUT lowering the inline threshold and
/// WITHOUT failing on inline encoding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_a_exceeding_256kib_inline_cap_uploads_external_ratchet_tree_without_threshold_override()
 {
    let clock = ManualSessionClock::from_system_now();
    let blossom = local_ratchet_tree_blossom();
    let deployment = MarmotDeployment {
        new_group_media_endpoints: vec![blossom.url.clone()],
        ..MarmotDeployment::neutral()
    };
    let config = device_group_config(deployment.clone());
    let link_suite = crate::client::device_group::device_group_founding_ciphersuite(
        &config.supported_ciphersuites,
    );
    let mut devices = phone_and_laptop_with_clock(config, link_suite, Some(clock.clone())).await;
    // Deliberately raise the inline threshold ABOVE the 256 KiB `kind 479`
    // envelope cap so ONLY the 256 KiB cap forces external Blossom upload!
    devices.laptop_app = devices
        .laptop_app
        .with_ratchet_tree_inline_threshold_for_test(512 * 1024);
    drop(devices.laptop);
    devices.laptop = boxed(|| devices.laptop_app.client("alice")).await.unwrap();

    let dg = found_device_group(
        &mut devices.phone,
        &mut devices.laptop,
        devices.link.clone(),
    )
    .await;
    let mut cursor = 0;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut cursor)).await;
    boxed(|| devices.laptop.sync()).await.unwrap();
    let (mut devices, _dg) = tag_linked_devices(devices, dg).await;

    let bob_dir = tempfile::tempdir().unwrap();
    let bob_acc = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let bob_app = device_group_app_on(&bob_dir, devices.relay.clone(), deployment.clone())
        .with_session_clock_for_test(clock.clone());
    let alice_hex = account_id_hex(&devices.phone_app);
    remember_test_member_inbox(&bob_app, &bob_acc.account_id_hex, "wss://relay.example");
    remember_test_member_inbox(&bob_app, &alice_hex, "wss://relay.example");
    remember_test_member_inbox(
        &devices.phone_app,
        &bob_acc.account_id_hex,
        "wss://relay.example",
    );
    remember_test_member_inbox(
        &devices.laptop_app,
        &bob_acc.account_id_hex,
        "wss://relay.example",
    );
    let mut bob = boxed(|| bob_app.client("bob")).await.unwrap();
    let _ = boxed(|| published_key_package(&mut bob, &devices.relay)).await;
    let mut bob_cursor = published_count(&devices.relay);
    let mut phone_cursor = published_count(&devices.relay);
    let mut laptop_cursor = published_count(&devices.relay);
    for _ in 0..2 {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    }

    let chat = create_chat_with_admin_bob(
        &mut devices.laptop,
        "huge-tree-chat",
        &bob_acc.account_id_hex,
    )
    .await;
    boxed(|| deliver_new(&mut bob, &devices.relay, &mut bob_cursor)).await;
    for _ in 0..3 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut bob, &devices.relay, &mut bob_cursor)).await;
    }
    assert!(devices.phone.state_group_record(&chat).is_some());

    // Grow the PQ group's ratchet tree with ~24 real PQ members (each leaf
    // carries ~3.9 KiB `0x8011` proof + ML-KEM/ML-DSA keys) until the inline
    // `RecoveryWelcome` JSON strictly exceeds `MAX_SIBLING_RECOVERY_BODY_BYTES`
    // (256 KiB).
    let filler_dir = tempfile::tempdir().unwrap();
    let filler_app = device_group_app_on(&filler_dir, devices.relay.clone(), deployment)
        .with_session_clock_for_test(clock.clone());
    let filler_home = filler_app.account_home();
    let mut filler_idx = 0usize;
    loop {
        let est = devices
            .laptop
            .runtime
            .estimate_inline_sibling_recovery_welcome_bytes(&chat)
            .unwrap();
        if est.saturating_mul(4) / 3 > marmot_session::MAX_SIBLING_RECOVERY_BODY_BYTES + 16_384 {
            break;
        }
        let mut kps = Vec::with_capacity(4);
        for _ in 0..4 {
            let label = format!("filler-{filler_idx}");
            filler_idx += 1;
            let acc = filler_home.create_account(&label).unwrap();
            remember_test_member_inbox(
                &devices.laptop_app,
                &acc.account_id_hex,
                "wss://relay.example",
            );
            let mut client = boxed(|| filler_app.client(&label)).await.unwrap();
            let kp = boxed(|| published_key_package(&mut client, &devices.relay)).await;
            kps.push(kp);
        }
        let effects = boxed(|| {
            devices.laptop.runtime.send(SendIntent::Invite {
                group_id: chat.clone(),
                key_packages: kps,
                initial_admins: Vec::new(),
            })
        })
        .await
        .unwrap();
        devices
            .laptop
            .observe_drained_session_events(&effects)
            .await
            .unwrap();
        assert!(
            filler_idx <= 64,
            "PQ ratchet tree should exceed 256 KiB within 64 members"
        );
    }
    boxed(|| deliver_new(&mut bob, &devices.relay, &mut bob_cursor)).await;
    boxed(|| bob.update_group_profile(&chat, Some("huge-corroborated"), None))
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    let chat_h = chat_h_hex(&devices.phone, &chat);
    let blobs_before = blossom.blobs.lock().unwrap().len();
    let reads_before = blossom.reads.lock().unwrap().len();

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    assert!(
        blossom.blobs.lock().unwrap().len() > blobs_before,
        "group exceeding 256 KiB inline cap must upload ratchet tree to Blossom"
    );
    assert!(
        blossom.reads.lock().unwrap().len() > reads_before,
        "requester must fetch ratchet tree blob from Blossom"
    );
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );
    drop(bob_dir);
}

/// Regression (C4 + L2): Crashing immediately after MLS replacement install
/// (and midway through fork-local message invalidation) reconciles idempotently
/// on restart, settling the episode to `Healed` and marking every remaining
/// confirmed-missing own message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crash_between_mls_install_and_app_settlement_reconciles_idempotently_on_restart() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, _) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    let missing_1 = send_chat(&mut devices.phone, &chat, "crash-missing-1").await;
    let missing_2 = send_chat(&mut devices.phone, &chat, "crash-missing-2").await;
    // Partition Laptop from Phone's fork-local messages before Bob advances the
    // canonical branch so Laptop confirms both messages are missing.
    let mut laptop_cursor = published_count(&devices.relay);
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("crash-settle-v2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    let st = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        st.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AwaitingConfirmation
    );
    let offer = &st.rejoin_invitations[0];
    let w_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
    let tok = hex::decode(&offer.local_state_token).unwrap();

    // Fault injection: execute ONLY the MLS confirm_group_rejoin install and
    // mark only 1 of the 2 confirmed-missing messages, simulating a crash
    // before `finish_confirmed_sibling_recovery_episode` completes!
    boxed(|| devices.phone.runtime.confirm_group_rejoin(&w_id, &tok))
        .await
        .unwrap();
    devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .invalidate_app_event_by_message_id(
            &hex::encode(chat.as_slice()),
            &missing_1,
            SIBLING_RECOVERY_FORK_UNDELIVERED_REASON,
        )
        .unwrap();

    // Restart Phone client: startup reconciliation must finish settling the
    // episode to Healed and idempotently mark BOTH missing_1 and missing_2.
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();

    let st_restarted = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        st_restarted.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Healed,
        "startup reconciliation must settle interrupted post-install episode to Healed"
    );
    assert!(st_restarted.rejoin_invitations.is_empty());
    let tl = timeline_for(&devices.phone_app, "alice", &chat);
    for id in [&missing_1, &missing_2] {
        let msg = tl.iter().find(|m| &m.message_id_hex == id).unwrap();
        assert_eq!(
            msg.invalidation_status.as_deref(),
            Some(SIBLING_RECOVERY_FORK_UNDELIVERED_REASON),
            "message {id} must be marked undelivered"
        );
    }
    let exported = devices.phone.dev_export_chat_history(&chat).unwrap();
    for bundle in &exported {
        let opened = crate::history_bundle::open_history_bundle(
            &bundle.key,
            &bundle.ciphertext_sha256,
            &bundle.ciphertext,
        )
        .unwrap();
        assert!(!opened.events.iter().any(|ev| ev.event.id == missing_1));
        assert!(!opened.events.iter().any(|ev| ev.event.id == missing_2));
    }
}

/// Regression (C5 + L8): Scoped delta vs full history delivery is decided by
/// exact commit classification (`publish.rs` skips `SiblingAdd` on
/// `RecoverMembers`), NOT a 600s time window:
/// - A `RecoverMembers` commit confirmed >600s after staging still queues a
///   scoped delta (not full history).
/// - An ordinary sibling Add within 600s of a recovery still queues full history.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_delta_vs_full_history_matched_by_commit_id_across_delayed_confirm_and_ordinary_add()
{
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    let ancient_id = send_chat(&mut bob.client, &chat, "ancient-epoch-0-msg").await;
    boxed(|| bob.client.update_group_profile(&chat, Some("e1"), None))
        .await
        .unwrap();
    boxed(|| bob.client.update_group_profile(&chat, Some("e2"), None))
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    let fork_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch.0;

    boxed(|| bob.client.update_group_profile(&chat, Some("e3"), None))
        .await
        .unwrap();
    let missed_id = send_chat(&mut bob.client, &chat, "missed-after-fork").await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // Phone probes & issues Grant.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    // Delay confirmation of Laptop's RecoverMembers commit past 600s: mark
    // the relay unavailable while Laptop stages the commit (so read-back gets
    // NoAnswer and keeps the commit pending), advance clock by 720s (>600s
    // cooldown!), then restore the relay so retry publishes and confirms!
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    devices.relay.fail_publishes_as_unavailable();
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 120);
    devices
        .relay
        .fail_publish_unavailable
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let resumed = boxed(|| devices.laptop.runtime.resume_outbound_fanouts())
        .await
        .unwrap();
    devices
        .laptop
        .observe_drained_session_events(&resumed)
        .await
        .unwrap();
    for _ in 0..2 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    }

    // Verify coordinator queued a SCOPED DELTA (`delta_history_queued = true`,
    // zero `SiblingAdd` rows from `RecoverMembers`) even though confirmation
    // happened >600s after staging, and verify the scoped delta export includes
    // `missed_id` while omitting `ancient_id`!
    let phone_slot_hex = own_slot(&devices.phone);
    let chat_hex = hex::encode(chat.as_slice());
    let laptop_account = devices.laptop_app.account_storage("alice").unwrap();
    let coord_state = laptop_account
        .app_storage()
        .sibling_recovery_coordinator_state(&chat_hex, &phone_slot_hex)
        .unwrap()
        .unwrap();
    assert!(
        coord_state.delta_history_queued,
        "delayed confirmation >600s must still queue scoped delta history delivery"
    );
    assert_eq!(coord_state.last_probe_epoch, fork_epoch);
    assert!(
        cgka_traits::storage::SiblingAddStorage::sibling_adds(&laptop_account)
            .unwrap()
            .is_empty(),
        "RecoverMembers commit must not record an ordinary SiblingAdd row"
    );
    let delta_bundle = crate::client::export_history(
        &laptop_account,
        &chat,
        &chat_hex,
        &[],
        None,
        Some((fork_epoch.saturating_sub(1), 0)),
        crate::history_delivery::INLINE_BUNDLE_MAX_PLAINTEXT,
        true,
    )
    .unwrap()
    .expect("scoped delta export must produce a bundle");
    let delta_ids: std::collections::HashSet<String> = delta_bundle
        .bundle
        .events
        .into_iter()
        .map(|ev| ev.event.id)
        .collect();
    assert!(
        delta_ids.contains(&missed_id),
        "scoped delta export must contain missed post-fork message"
    );
    assert!(
        !delta_ids.contains(&ancient_id),
        "scoped delta export must NOT re-export ancient epoch-0 message"
    );

    // Part B: Within 10s of a sibling recovery on the SAME `(chat, phone_slot)`
    // (well inside the 600s cooldown window where a time-window heuristic
    // would wrongly downgrade to a delta!), an ordinary sibling Add of `phone`
    // MUST still queue FULL history (`from_epoch == None`), not a delta!
    let chat_2 = create_chat_with_admin_bob(
        &mut devices.laptop,
        "ordinary-add-near-rec",
        &bob.account_id_hex,
    )
    .await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    for _ in 0..3 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }
    let chat_2_h = chat_h_hex(&devices.phone, &chat_2);
    let _ancient_2 = send_chat(&mut bob.client, &chat_2, "ancient-chat2-msg").await;
    boxed(|| {
        bob.client
            .update_group_profile(&chat_2, Some("c2-e1"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    boxed(|| {
        bob.client
            .update_group_profile(&chat_2, Some("c2-e2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // Run a normal sibling recovery on `(chat_2, phone_slot)` so
    // `coord.commit_started_at` is set to `now`.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat_2))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_2_h,
        )
        .await;
    }
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat_2)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );
    // Drain the recovery delta history delivery first.
    for _ in 0..2 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    }

    // Only 10s later (well inside the 600s cooldown window!), an ordinary
    // sibling Add for `(chat_2, phone_slot)` is recorded and processed by
    // `owe_added_siblings_history` — it MUST queue FULL history (`from_epoch = None`),
    // NOT a delta!
    clock.advance_secs(10);
    let phone_slot_bytes = slot_of(&devices.phone);
    let chat_2_hex = hex::encode(chat_2.as_slice());
    devices
        .laptop
        .dev_record_sibling_add(&chat_2, &phone_slot_bytes)
        .unwrap();
    // Refuse device-group publishes while running maintenance so
    // `owe_added_siblings_history` queues the `OwedHistoryDelivery` row and
    // `send_owed_history_deliveries` leaves it unsent for exact inspection!
    devices.relay.refuse_publishes_of_kind_at(
        transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        "wss://relay.example",
        cgka_traits::TransportEndpointRejectionCategory::Invalid,
    );
    let _ = boxed(|| devices.laptop.run_due_maintenance()).await;
    devices.relay.stop_refusing_publishes();
    let owed_after_ordinary_add = devices
        .laptop_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .unsent_history_deliveries()
        .unwrap();
    let ordinary_row = owed_after_ordinary_add
        .iter()
        .find(|row| row.group_id_hex == chat_2_hex && row.receiver_slot_hex == phone_slot_hex)
        .expect("ordinary sibling Add within 600s of recovery must queue history delivery");
    assert_eq!(
        ordinary_row.from_epoch, None,
        "ordinary Add within 600s of a sibling recovery must queue FULL history (from_epoch = None), not a delta"
    );
    assert_eq!(
        ordinary_row.from_timestamp, None,
        "ordinary Add within 600s of a sibling recovery must queue FULL history (from_timestamp = None)"
    );
}

/// Regression (L1 + L9):
/// - An `Unrecoverable` chat that cannot be probed (leave in progress) must NOT
///   block sibling recovery on another `Unrecoverable` chat, nor wedge `#2672`.
/// - After a chat heals via sibling recovery, becoming `Unrecoverable` again
///   triggers sibling-first recovery a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unrecoverable_ineligible_chat_does_not_block_other_unrecoverable_chat_and_rehealed_chat_retries()
 {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat_a, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;

    // Create a second chat (chat_b) shared by Phone, Laptop, and Bob.
    let chat_b =
        create_chat_with_admin_bob(&mut devices.laptop, "unrec-chat-b", &bob.account_id_hex).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    for _ in 0..3 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }
    assert!(devices.phone.state_group_record(&chat_b).is_some());
    let chat_b_h = chat_h_hex(&devices.phone, &chat_b);

    // Make chat_a Unrecoverable AND start a pending leave on chat_a (relay
    // fails as possibly exposed so leave stays in progress -> unprobeable!).
    devices.relay.fail_publishes_as_possibly_exposed();
    let _ = boxed(|| devices.phone.leave_group(&chat_a)).await;
    devices
        .relay
        .fail_publish_possibly_exposed
        .store(false, std::sync::atomic::Ordering::SeqCst);
    {
        let store = devices.phone_app.account_storage("alice").unwrap();
        for g in [&chat_a, &chat_b] {
            let mut rec = store.get_group(g).unwrap();
            rec.unrecoverable = true;
            store.put_group(&rec).unwrap();
        }
    }
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();

    // Drive recovery: chat_a's leave-in-progress error must NOT block chat_b!
    for _ in 0..3 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_b_h,
        )
        .await;
    }
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat_b)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed,
        "ineligible Unrecoverable chat A must not block sibling recovery of chat B"
    );
    assert!(
        !devices
            .phone
            .runtime
            .group_record(&chat_b)
            .unwrap()
            .unrecoverable
    );

    // L9: Force chat_b Unrecoverable a SECOND time after it healed, advance
    // past coordinator cooldown, and prove sibling-first recovery runs again!
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);
    {
        let store = devices.phone_app.account_storage("alice").unwrap();
        let mut rec = store.get_group(&chat_b).unwrap();
        rec.unrecoverable = true;
        store.put_group(&rec).unwrap();
    }
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    for _ in 0..3 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_b_h,
        )
        .await;
    }
    assert!(
        !devices
            .phone
            .runtime
            .group_record(&chat_b)
            .unwrap()
            .unrecoverable,
        "previously healed chat must get sibling-first recovery again if it becomes Unrecoverable a second time"
    );
}

/// Regression (L4): A retryable join error (such as an unsettled local group
/// with an in-flight pending commit when the RecoveryWelcome arrives) must
/// preserve the stashed Welcome until the group settles instead of discarding it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retryable_join_error_preserves_stashed_welcome_until_group_settles() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("l4-target"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // Round 1: Phone probes & issues Grant.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    // Laptop stages RecoverMembers commit and publishes RecoveryWelcome.
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();

    // Put Phone into an unsettled state: stage a local commit that fails as
    // unavailable (`possible_exposure == false`, staying pending until rolled
    // back / settled).
    devices.relay.fail_publishes_as_unavailable();
    let _ = boxed(|| {
        devices
            .phone
            .update_group_profile(&chat, Some("phone-in-flight"), None)
    })
    .await;
    devices
        .relay
        .fail_publish_unavailable
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // Deliver the RecoveryWelcome to Phone while Phone is unsettled.
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    // Stashed Welcome MUST still be retained (not discarded on retryable error).
    let stashed_while_unsettled = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .list_stashed_sibling_recovery_welcomes()
        .unwrap();
    assert_eq!(
        stashed_while_unsettled.len(),
        1,
        "retryable join error while group is unsettled must preserve stashed RecoveryWelcome"
    );

    // Now roll back Phone's unexposed pending commit by having the relay
    // refuse its retry with Invalid (without poisoning size limits) so Phone
    // returns cleanly to its pre-commit settled branch token.
    clock.advance_secs(60);
    devices.relay.refuse_publishes_of_kind_at(
        transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        "wss://relay.example",
        cgka_traits::TransportEndpointRejectionCategory::Invalid,
    );
    let resumed = boxed(|| devices.phone.runtime.resume_outbound_fanouts()).await;
    devices.relay.stop_refusing_publishes();
    if let Ok(resumed) = resumed {
        let _ = devices.phone.observe_drained_session_events(&resumed).await;
    }

    // Maintenance must retry the preserved stashed Welcome and heal Phone!
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed,
        "preserved stashed RecoveryWelcome must install once group settles"
    );
    assert!(
        devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .list_stashed_sibling_recovery_welcomes()
            .unwrap()
            .is_empty()
    );
}

/// Regression (L5 + L7): A coordinator `RecoverMembers` commit refused by
/// relays (unexposed rollback) must clear `commit_id` (stopping 15s polling)
/// and restore cooldown so an immediate retry succeeds once relays recover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_coordinator_commit_clears_pending_tracking_and_restores_cooldown() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("l5-target"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // Round 1: Phone probes & issues Grant.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    // Refuse relay publishes terminally (Invalid, without poisoning event size
    // limits) when Laptop stages the RecoverMembers commit (zero accepted
    // targets -> RolledBackUnexposed)!
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    devices.relay.refuse_publishes_of_kind_at(
        transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        "wss://relay.example",
        cgka_traits::TransportEndpointRejectionCategory::Invalid,
    );
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    devices.relay.stop_refusing_publishes();

    let chat_hex = hex::encode(chat.as_slice());
    let phone_slot_hex = own_slot(&devices.phone);
    let laptop_storage = devices
        .laptop_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let coord_after_refusal = laptop_storage
        .sibling_recovery_coordinator_state(&chat_hex, &phone_slot_hex)
        .unwrap()
        .unwrap();
    assert!(
        coord_after_refusal.commit_id.is_none(),
        "refused unexposed commit must clear commit_id so maintenance does not spin"
    );
    assert!(
        coord_after_refusal.commit_started_at.is_none(),
        "refused unexposed commit must restore coordinator cooldown"
    );
    assert!(
        !laptop_storage.device_group_work_owed().unwrap(),
        "refused commit must not keep coordinator maintenance due every 15s"
    );
    assert_eq!(
        laptop_storage
            .sibling_recovery_group_commit_count_in_window(
                &chat_hex,
                clock.now().0,
                COORDINATOR_GROUP_COMMIT_WINDOW_SECS,
            )
            .unwrap(),
        0,
        "refused unexposed commit must compensate its per-group rate-cap reservation"
    );

    // Expire Phone's first Grant and immediately request resync again WITHOUT
    // waiting 600s of coordinator cooldown — Laptop must commit and heal!
    clock.advance_secs(10);
    // Abandon Phone's active Grant episode via expiry or start a fresh one
    // after Grant TTL? Actually GRANT_TTL_SECS == 600s, so check directly that
    // advancing 5s and clearing Phone's episode lets Laptop serve immediately
    // while only 15s have elapsed since the refused publish (< 600s)!
    devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .delete_sibling_recovery_episode(&chat_hex)
        .unwrap();
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed,
        "coordinator must serve new Grant immediately after an unexposed commit refusal"
    );
}

/// Regression (R2 #1): An external ratchet-tree `RecoveryWelcome`
/// (`SiblingWelcomeV4`) arriving while the requester's local group is
/// unsettled MUST be preserved across BOTH pre-fetch inspection (stashed) AND
/// post-fetch inspection (`DeferredSibling` on held row + cached blob),
/// healing cleanly once the group settles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_ratchet_tree_unsettled_group_preserves_welcome_before_and_during_fetch() {
    let clock = ManualSessionClock::from_system_now();
    let blossom = local_ratchet_tree_blossom();
    let deployment = MarmotDeployment {
        new_group_media_endpoints: vec![blossom.url.clone()],
        ..MarmotDeployment::neutral()
    };
    let config = device_group_config(deployment.clone());
    let link_suite = crate::client::device_group::device_group_founding_ciphersuite(
        &config.supported_ciphersuites,
    );
    let mut devices = phone_and_laptop_with_clock(config, link_suite, Some(clock.clone())).await;
    devices.laptop_app = devices
        .laptop_app
        .with_ratchet_tree_inline_threshold_for_test(64);
    drop(devices.laptop);
    devices.laptop = boxed(|| devices.laptop_app.client("alice")).await.unwrap();

    let dg = found_device_group(
        &mut devices.phone,
        &mut devices.laptop,
        devices.link.clone(),
    )
    .await;
    let mut cursor = 0;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut cursor)).await;
    boxed(|| devices.laptop.sync()).await.unwrap();
    let (mut devices, _dg) = tag_linked_devices(devices, dg).await;

    let bob_dir = tempfile::tempdir().unwrap();
    let bob_acc = AccountHome::open(bob_dir.path())
        .create_account("bob")
        .unwrap();
    let bob_app = device_group_app_on(&bob_dir, devices.relay.clone(), deployment)
        .with_session_clock_for_test(clock.clone());
    let alice_hex = account_id_hex(&devices.phone_app);
    remember_test_member_inbox(&bob_app, &bob_acc.account_id_hex, "wss://relay.example");
    remember_test_member_inbox(&bob_app, &alice_hex, "wss://relay.example");
    remember_test_member_inbox(
        &devices.phone_app,
        &bob_acc.account_id_hex,
        "wss://relay.example",
    );
    remember_test_member_inbox(
        &devices.laptop_app,
        &bob_acc.account_id_hex,
        "wss://relay.example",
    );
    let mut bob_client = boxed(|| bob_app.client("bob")).await.unwrap();
    let _ = boxed(|| published_key_package(&mut bob_client, &devices.relay)).await;
    let mut bob = PeerAccount {
        _dir: bob_dir,
        app: bob_app,
        client: bob_client,
        account_id_hex: bob_acc.account_id_hex,
        cursor: published_count(&devices.relay),
    };
    let mut phone_cursor = published_count(&devices.relay);
    let mut laptop_cursor = published_count(&devices.relay);
    for _ in 0..2 {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    }

    let chat = create_chat_with_admin_bob(
        &mut devices.laptop,
        "v4-unsettled-chat",
        &bob.account_id_hex,
    )
    .await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    while let Some(fetch) = bob.client.prepare_ratchet_tree_fetch().unwrap() {
        let out = fetch.run().await;
        let _ = bob.client.finish_ratchet_tree_fetch(out).await;
    }
    for _ in 0..3 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        while let Some(fetch) = devices.phone.prepare_ratchet_tree_fetch().unwrap() {
            let out = fetch.run().await;
            let _ = devices.phone.finish_ratchet_tree_fetch(out).await;
        }
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }
    assert!(devices.phone.state_group_record(&chat).is_some());
    assert!(bob.client.state_group_record(&chat).is_some());
    let chat_h = chat_h_hex(&devices.phone, &chat);
    let blobs_before = blossom.blobs.lock().unwrap().len();
    let reads_before = blossom.reads.lock().unwrap().len();

    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("v4-unsettled-v2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // Round 1: Phone probes & issues Grant; Laptop uploads external tree to
    // Blossom and publishes SiblingWelcomeV4 RecoveryWelcome.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    assert!(
        blossom.blobs.lock().unwrap().len() > blobs_before,
        "coordinator must upload external ratchet tree to Blossom"
    );

    // Phase A: Put Phone into an unsettled state BEFORE inspecting the
    // stashed SiblingWelcomeV4.
    devices.relay.fail_publishes_as_unavailable();
    let _ = boxed(|| {
        devices
            .phone
            .update_group_profile(&chat, Some("phone-unsettled-1"), None)
    })
    .await;
    devices
        .relay
        .fail_publish_unavailable
        .store(false, std::sync::atomic::Ordering::SeqCst);

    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let phone_storage = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    assert_eq!(
        phone_storage
            .list_stashed_sibling_recovery_welcomes()
            .unwrap()
            .len(),
        1,
        "pre-fetch inspection on unsettled group must retain stashed SiblingWelcomeV4"
    );
    assert_eq!(
        blossom.reads.lock().unwrap().len(),
        reads_before,
        "unsettled pre-fetch inspection must not start an unnecessary Blossom download"
    );

    // Roll back Phone's first pending commit so pre-fetch inspection promotes
    // the stashed Welcome into `held_ratchet_tree_welcomes`.
    clock.advance_secs(10);
    devices.relay.refuse_publishes_of_kind_at(
        transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        "wss://relay.example",
        cgka_traits::TransportEndpointRejectionCategory::Invalid,
    );
    let resumed = boxed(|| devices.phone.runtime.resume_outbound_fanouts()).await;
    devices.relay.stop_refusing_publishes();
    if let Ok(resumed) = resumed {
        let _ = devices.phone.observe_drained_session_events(&resumed).await;
    }

    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    assert!(
        phone_storage
            .list_stashed_sibling_recovery_welcomes()
            .unwrap()
            .is_empty(),
        "once settled, stashed V4 Welcome moves to held_ratchet_tree_welcomes"
    );

    // Phase B: Prepare and run the off-worker Blossom fetch, then unsettle
    // Phone BEFORE `finish_ratchet_tree_fetch` runs `inspect_held_payload`!
    let fetch = devices
        .phone
        .prepare_ratchet_tree_fetch()
        .unwrap()
        .expect("external ratchet-tree fetch must be prepared");
    let outcome = fetch.run().await;
    assert_eq!(blossom.reads.lock().unwrap().len(), reads_before + 1);

    devices.relay.fail_publishes_as_unavailable();
    let _ = boxed(|| {
        devices
            .phone
            .update_group_profile(&chat, Some("phone-unsettled-2"), None)
    })
    .await;
    devices
        .relay
        .fail_publish_unavailable
        .store(false, std::sync::atomic::Ordering::SeqCst);

    let joined_while_unsettled = devices.phone.finish_ratchet_tree_fetch(outcome).await;
    assert!(
        !joined_while_unsettled,
        "unsettled group must defer finishing fetched V4 Welcome"
    );
    assert_eq!(
        phone_storage
            .due_held_ratchet_tree_welcomes(clock.now_ms() / 1000 + 120, 16)
            .unwrap()
            .len(),
        1,
        "post-fetch inspection on unsettled group must defer (NOT drop) held V4 Welcome"
    );

    // Roll back Phone's second pending commit, advance past the 60s defer
    // window, and finish from the preserved held row + cached blob!
    clock.advance_secs(65);
    devices.relay.refuse_publishes_of_kind_at(
        transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        "wss://relay.example",
        cgka_traits::TransportEndpointRejectionCategory::Invalid,
    );
    let resumed2 = boxed(|| devices.phone.runtime.resume_outbound_fanouts()).await;
    devices.relay.stop_refusing_publishes();
    if let Ok(resumed2) = resumed2 {
        let _ = devices
            .phone
            .observe_drained_session_events(&resumed2)
            .await;
    }

    while let Some(cached_fetch) = devices.phone.prepare_ratchet_tree_fetch().unwrap() {
        let cached_outcome = cached_fetch.run().await;
        let _ = devices
            .phone
            .finish_ratchet_tree_fetch(cached_outcome)
            .await;
    }
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed,
        "preserved held V4 Welcome must heal cleanly once group settles"
    );
    assert_eq!(
        blossom.reads.lock().unwrap().len(),
        reads_before + 1,
        "retry after defer must reuse the cached ratchet-tree blob without re-downloading"
    );
}

/// Regression (R2 #4): A locally authored own message that is still pending
/// publication (`source_epoch IS NULL`) when the `RecoveryWelcome` arrives
/// must block auto-install and set `delivery_unverified = true` without being
/// falsely marked undelivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_unsent_own_message_blocks_auto_install_and_sets_delivery_unverified() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("pending-send-v2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // Round 1: Phone probes & issues Grant (clean fork -> allow_auto_install = true).
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    // Laptop publishes RecoveryWelcome before Phone creates a pending send.
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();

    // Phone authors a message while relays are unavailable so it sits in
    // `app_events` with `source_epoch IS NULL` (pending send).
    devices.relay.fail_publishes_as_unavailable();
    let pending_id = send_chat(&mut devices.phone, &chat, "still-pending-local-send").await;
    devices
        .relay
        .fail_publish_unavailable
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .has_pending_own_sent_messages_for_sibling_recovery(
                &hex::encode(chat.as_slice()),
                &account_id_hex(&devices.phone_app),
            )
            .unwrap(),
        "offline local send must be detected as a pending own message"
    );

    // Deliver RecoveryWelcome to Phone (without resuming the pending send):
    // must downgrade auto-install to AwaitingConfirmation + delivery_unverified.
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = status.sibling_recovery.as_ref().unwrap();
    assert_eq!(
        sr.state,
        SiblingChatRecoveryState::AwaitingConfirmation,
        "pending unsent own message must block auto-install"
    );
    assert!(
        sr.delivery_unverified,
        "pending unsent own message must set delivery_unverified"
    );
    let offer = &status.rejoin_invitations[0];
    let w_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
    let tok = hex::decode(&offer.local_state_token).unwrap();
    let confirmed = boxed(|| devices.phone.confirm_group_rejoin(&w_id, &tok))
        .await
        .unwrap();
    assert_eq!(
        confirmed.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Healed
    );
    let tl = timeline_for(&devices.phone_app, "alice", &chat);
    let pending_msg = tl.iter().find(|m| m.message_id_hex == pending_id).unwrap();
    assert!(
        pending_msg.invalidation_status.is_none(),
        "pending unsent own message must NOT be falsely marked undelivered"
    );
}

/// Regression (R2 #2 + #5):
/// - On a second recovery for the same `(chat, device)` after the first
///   completed (`delta_history_queued = true`), an uncertain/pending publish
///   preserves the NEW 600 s cooldown and keeps `delta_history_queued = false`
///   so scoped delta history STILL queues once the second commit confirms.
/// - If an `Unrecoverable` chat falls back to `FallbackNip59` and heals back
///   to a usable state (clearing `unrecoverable`), becoming `Unrecoverable`
///   again retries sibling-first recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_recovery_preserves_new_cooldown_and_delta_handoff_and_fallback_resets_after_heal() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);
    let chat_hex = hex::encode(chat.as_slice());
    let phone_slot_hex = own_slot(&devices.phone);

    // First recovery completes cleanly (`delta_history_queued = true`).
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("r2-first-heal"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    let laptop_storage = devices
        .laptop_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let coord_first = laptop_storage
        .sibling_recovery_coordinator_state(&chat_hex, &phone_slot_hex)
        .unwrap()
        .unwrap();
    assert!(coord_first.delta_history_queued);
    let first_started_at = coord_first.commit_started_at.unwrap();

    // Advance past the 600 s cooldown and create a second fork with a missed
    // message.
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 30);
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("r2-second-heal"), None)
    })
    .await
    .unwrap();
    let _missed_second = send_chat(&mut bob.client, &chat, "missed-on-second-recovery").await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // Phone probes & issues second Grant.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    // Deliver second Grant to Laptop while relays return possibly-exposed
    // failure (commit uncertain / pending).
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    devices.relay.fail_publishes_as_possibly_exposed();
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    devices
        .relay
        .fail_publish_possibly_exposed
        .store(false, std::sync::atomic::Ordering::SeqCst);

    let coord_uncertain = laptop_storage
        .sibling_recovery_coordinator_state(&chat_hex, &phone_slot_hex)
        .unwrap()
        .unwrap();
    assert!(
        coord_uncertain.commit_started_at.unwrap() > first_started_at,
        "second recovery must persist its NEW cooldown timestamp (not restore expired first timestamp)"
    );
    assert!(
        coord_uncertain.commit_id.is_some(),
        "uncertain/pending second commit must retain its commit_id"
    );
    assert!(
        !coord_uncertain.delta_history_queued,
        "second recovery must keep delta_history_queued = false until the second commit confirms"
    );

    // Advance past fanout retry backoff, resume fanout, and deliver echo so
    // the second commit confirms -> scoped delta history MUST now queue!
    clock.advance_secs(60);
    let resumed = boxed(|| devices.laptop.runtime.resume_outbound_fanouts())
        .await
        .unwrap();
    devices
        .laptop
        .observe_drained_session_events(&resumed)
        .await
        .unwrap();
    for _ in 0..2 {
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
    }
    let coord_confirmed = laptop_storage
        .sibling_recovery_coordinator_state(&chat_hex, &phone_slot_hex)
        .unwrap()
        .unwrap();
    assert!(
        coord_confirmed.delta_history_queued,
        "second recovery must queue scoped delta history once its commit confirms"
    );

    // Part B (R2 #5): Simulate an earlier `FallbackNip59` episode on a group
    // that has since healed (`!unrecoverable`), verify startup/maintenance
    // reconciliation clears `episode.unrecoverable = false`, and verify a new
    // `Unrecoverable` transition retries sibling-first recovery!
    let phone_storage = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let mut ep = phone_storage
        .sibling_recovery_episode(&chat_hex)
        .unwrap()
        .unwrap();
    ep.phase = storage_sqlite::SiblingRecoveryEpisodePhase::FallbackNip59;
    ep.unrecoverable = true;
    phone_storage.put_sibling_recovery_episode(&ep).unwrap();

    // Group is currently usable (`!unrecoverable`): maintenance reconciles the
    // stale `FallbackNip59` flag so a future `Unrecoverable` state retries.
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let ep_after_reconcile = phone_storage
        .sibling_recovery_episode(&chat_hex)
        .unwrap()
        .unwrap();
    assert!(
        !ep_after_reconcile.unrecoverable,
        "reconciliation must clear FallbackNip59 unrecoverable flag once group is usable again"
    );

    // Now force `chat` Unrecoverable again past cooldown -> sibling-first
    // recovery must start and heal!
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 30);
    {
        let store = devices.phone_app.account_storage("alice").unwrap();
        let mut rec = store.get_group(&chat).unwrap();
        rec.unrecoverable = true;
        store.put_group(&rec).unwrap();
    }
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    for _ in 0..3 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    assert!(
        !devices
            .phone
            .runtime
            .group_record(&chat)
            .unwrap()
            .unrecoverable,
        "group that previously fell back to NIP-59 and healed must get sibling-first recovery on a later Unrecoverable state"
    );
}

fn account_database_for_fault_injection(app: &MarmotApp) -> rusqlite::Connection {
    let path = app.account_storage_path("alice");
    let keys = app.account_home().load_signing_keys("alice").unwrap();
    let key = app
        .sqlcipher_key("alice", &keys, &path, SqlcipherDatabaseKind::Session)
        .unwrap();
    storage_sqlite::expect_uncounted_writes_for_test(&path);
    let connection = rusqlite::Connection::open(path).unwrap();
    storage_sqlite::open_hardened_sqlcipher(
        &connection,
        &key,
        storage_sqlite::SqlCipherHardening::cipher_only(),
    )
    .unwrap();
    connection
}

/// Regression (Arbiter Round 4): Inject a SQLite abort on the coordinator's
/// post-accept `cgka_messages` confirmation write (`state = 2` / `Processed`)
/// during a SECOND recovery for the same `(chat, device)` after the first
/// completed (`delta_history_queued = true`).
///
/// Proves `stage_and_publish_sibling_recovery_grant` enters
/// `SiblingRecoveryPublishOutcome::UncertainPostPublish` (emitting
/// `Failed / PublishFailed` instead of `CommitStaged`) AND preserves:
/// - the NEW 600 s cooldown timestamp (`> first_started_at`),
/// - the exact second `commit_id` (`!= first_commit_id`),
/// - cleared `pending_grant_json`, and
/// - `delta_history_queued == false` until the fault is removed and the second
///   commit confirms, at which point scoped delta history delivers the missed
///   message.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_accept_commit_confirm_failure_hits_uncertain_post_publish_and_preserves_cooldown_and_delta()
 {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    devices
        .laptop_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.laptop.set_audit_recording(true);
    let chat_h = chat_h_hex(&devices.phone, &chat);
    let chat_hex = hex::encode(chat.as_slice());
    let phone_slot_hex = own_slot(&devices.phone);

    // 1. Complete first recovery cleanly (`delta_history_queued = true`).
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("fault-r1-heal"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    let laptop_storage = devices
        .laptop_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let coord_first = laptop_storage
        .sibling_recovery_coordinator_state(&chat_hex, &phone_slot_hex)
        .unwrap()
        .unwrap();
    assert!(coord_first.delta_history_queued);
    let first_started_at = coord_first.commit_started_at.unwrap();
    let first_commit_id = coord_first.commit_id.clone().expect("first commit_id");

    // Drain first recovery delta history and sync Bob to the post-recovery
    // epoch so Bob's second-round commit advances the canonical chain.
    for _ in 0..2 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }

    // 2. Advance past the 600 s cooldown, create a second fork with a missed
    //    message, and have Phone probe + issue its second Grant.
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 30);
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("fault-r2-heal"), None)
    })
    .await
    .unwrap();
    let missed_second_id = send_chat(&mut bob.client, &chat, "missed-during-fault-r2").await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    drive_recovery_round_partitioned(
        &mut devices.phone,
        &mut phone_cursor,
        &mut devices.laptop,
        &mut laptop_cursor,
        &devices.relay,
        &chat_h,
    )
    .await;

    // Deliver Phone's second Grant to Laptop.
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let group_events_before = count_group_events_since(&devices.relay, 0, &chat_h);

    // 3. Inject a SQLite trigger that aborts the coordinator's post-accept
    //    commit confirmation write (`cgka_messages.state -> 2` / `Processed`)
    //    AFTER the relay has already accepted the commit!
    let conn = account_database_for_fault_injection(&devices.laptop_app);
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_recovery_commit_confirm BEFORE UPDATE ON cgka_messages
         WHEN NEW.group_id = X'{chat_hex}' AND NEW.state = 2 AND OLD.state <> 2
         BEGIN SELECT RAISE(ABORT, 'injected post-accept confirm failure'); END;"
    ))
    .unwrap();

    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();

    // Relay MUST have accepted the second RecoverMembers commit before the
    // confirmation write aborted.
    assert!(
        count_group_events_since(&devices.relay, 0, &chat_h) > group_events_before,
        "relay must have accepted the second RecoverMembers commit before confirmation write aborted"
    );

    // Confirm `UncertainPostPublish` ran (emitting `Failed / publish_failed`
    // rather than `CommitStaged` for this second request).
    let laptop_audit =
        crate::client::recorded_v5_rows(&devices.laptop_app, "sibling_recovery_changed");
    assert!(
        laptop_audit.iter().any(|row| {
            row["event"]["role"] == "coordinator"
                && row["event"]["stage"] == "failed"
                && row["event"]["outcome_reason"] == "publish_failed"
        }),
        "injected post-accept confirm abort must take the UncertainPostPublish path: {laptop_audit:?}"
    );

    // Assert durable coordinator state preserved NEW cooldown, exact second
    // commit_id, cleared pending grant, and `delta_history_queued = false`.
    let coord_after_fault = laptop_storage
        .sibling_recovery_coordinator_state(&chat_hex, &phone_slot_hex)
        .unwrap()
        .unwrap();
    assert!(
        coord_after_fault.commit_started_at.unwrap() > first_started_at,
        "UncertainPostPublish must preserve the NEW 600s cooldown timestamp (not restore expired first timestamp)"
    );
    let second_commit_id = coord_after_fault
        .commit_id
        .clone()
        .expect("UncertainPostPublish must retain exact second commit_id");
    assert_ne!(
        second_commit_id, first_commit_id,
        "retained commit_id must be the second recovery commit, not the first"
    );
    assert!(
        coord_after_fault.pending_grant_json.is_none(),
        "UncertainPostPublish must clear pending_grant_json"
    );
    assert!(
        !coord_after_fault.delta_history_queued,
        "UncertainPostPublish must keep delta_history_queued = false until confirmation succeeds"
    );

    // 4. Remove the fault, resume confirmation, and verify scoped delta
    //    history queues and delivers the missed message to Phone!
    conn.execute_batch("DROP TRIGGER fail_recovery_commit_confirm")
        .unwrap();
    let resumed = boxed(|| devices.laptop.runtime.resume_outbound_fanouts())
        .await
        .unwrap();
    devices
        .laptop
        .observe_drained_session_events(&resumed)
        .await
        .unwrap();
    for _ in 0..3 {
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| {
            deliver_excluding_group(
                &mut devices.phone,
                &devices.relay,
                &mut phone_cursor,
                &chat_h,
            )
        })
        .await;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    }

    let coord_confirmed = laptop_storage
        .sibling_recovery_coordinator_state(&chat_hex, &phone_slot_hex)
        .unwrap()
        .unwrap();
    assert!(
        coord_confirmed.delta_history_queued,
        "after clearing fault and confirming commit, coordinator must queue scoped delta history"
    );
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .as_ref()
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );
    let phone_tl = timeline_for(&devices.phone_app, "alice", &chat);
    assert!(
        phone_tl
            .iter()
            .any(|msg| msg.message_id_hex == missed_second_id),
        "scoped delta history after UncertainPostPublish confirmation must deliver missed message to Phone"
    );
}

/// Regression (Post-rebase R1 #1): Requesting a second resync while an
/// unexpired `AwaitingConfirmation` episode with a live rejoin offer is active
/// must be idempotent (preserving `grant_confirmed_missing_json` and
/// `pending_offer_welcome_id_hex`), so confirming the offer still settles to
/// `Healed` and marks confirmed-missing fork-local own messages undelivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resync_during_awaiting_confirmation_preserves_episode_and_undelivered_marking_on_confirm()
{
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, _) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Phone sends a fork-local own message while partitioned from Laptop.
    let fork_msg_id = send_chat(&mut devices.phone, &chat, "fork-local-before-second-tap").await;
    let mut laptop_cursor = published_count(&devices.relay);

    // Bob advances canonical branch (seen by Laptop).
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("awaiting-idempotent-v2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // First resync lands in `AwaitingConfirmation` with `fork_msg_id`
    // confirmed missing.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    let st_before = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        st_before.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AwaitingConfirmation
    );
    assert_eq!(st_before.rejoin_invitations.len(), 1);
    let offer = st_before.rejoin_invitations[0].clone();

    // User taps resync a SECOND time while `AwaitingConfirmation` is active:
    // must NOT overwrite the episode or issue a new probe!
    let relay_count_before = published_count(&devices.relay);
    let st_after_second_tap = boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    assert_eq!(
        st_after_second_tap.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AwaitingConfirmation,
        "second resync during AwaitingConfirmation must preserve AwaitingConfirmation"
    );
    assert_eq!(
        published_count(&devices.relay),
        relay_count_before,
        "second resync during AwaitingConfirmation must not emit a duplicate Probe"
    );

    // Fault-injection (Post-rebase R2): If the `cgka_welcomes` read fails
    // during a second resync tap, the error MUST propagate instead of treating
    // the live offer as gone, preserving the original episode and emitting zero
    // Probe.
    let phone_conn = account_database_for_fault_injection(&devices.phone_app);
    phone_conn
        .execute_batch("ALTER TABLE cgka_welcomes RENAME TO held_aside_welcomes")
        .unwrap();
    let resync_err = boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .expect_err("failed welcome read during resync must propagate instead of overwriting active episode");
    assert!(
        resync_err.to_string().contains("cgka_welcomes"),
        "expected storage error naming cgka_welcomes, got: {resync_err}"
    );
    assert_eq!(
        published_count(&devices.relay),
        relay_count_before,
        "failed welcome read during resync must not emit a duplicate Probe"
    );
    phone_conn
        .execute_batch("ALTER TABLE held_aside_welcomes RENAME TO cgka_welcomes")
        .unwrap();
    let st_after_fault = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        st_after_fault.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AwaitingConfirmation,
        "original AwaitingConfirmation episode must remain intact after transient read failure"
    );

    // Confirming the offer must still settle to `Healed` and mark the
    // confirmed-missing fork-local own message as undelivered (excluded from
    // future history exports).
    let w_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
    let tok = hex::decode(&offer.local_state_token).unwrap();
    let confirmed = boxed(|| devices.phone.confirm_group_rejoin(&w_id, &tok))
        .await
        .unwrap();
    assert_eq!(
        confirmed.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::Healed,
        "confirming live offer after second resync tap must settle episode to Healed"
    );
    let tl = timeline_for(&devices.phone_app, "alice", &chat);
    let msg = tl
        .iter()
        .find(|m| m.message_id_hex == fork_msg_id)
        .expect("fork-local message preserved in timeline");
    assert_eq!(
        msg.invalidation_status.as_deref(),
        Some(SIBLING_RECOVERY_FORK_UNDELIVERED_REASON),
        "fork-local own message must still be marked undelivered after second resync tap"
    );
}

/// Regression (Post-rebase R1 #2): When one healthy sibling replies
/// `already_converged` and a second sibling on a stale/losing uncorroborated
/// branch replies eligible, the requester MUST resolve to `AlreadyConverged`
/// with zero `Grant` and zero `RecoverMembers` commit instead of replacing its
/// healthy copy with the stale sibling's fork.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn already_converged_reply_beats_stale_uncorroborated_sibling_in_mixed_reply() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, dg) = tagging_devices_with_clock(Some(clock.clone())).await;

    // Link a 3rd device (`tablet`) for Alice into the same trusted device group.
    let alice_hex = account_id_hex(&devices.phone_app);
    let alice_secret = devices
        .phone_app
        .account_home()
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let tablet_dir = tempfile::tempdir().unwrap();
    let tablet_home = AccountHome::open(tablet_dir.path());
    tablet_home.import_account("alice", &alice_secret).unwrap();
    crate::tests::share_account_pq_key(&devices.phone_app.account_home(), &tablet_home, "alice");
    let tablet_app = device_group_app_at(&tablet_dir, devices.relay.clone())
        .with_session_clock_for_test(clock.clone());
    remember_test_member_inbox(&tablet_app, &alice_hex, "wss://relay.example");

    let mut bob = setup_peer_bob(
        &devices.relay,
        Some(clock.clone()),
        &[&devices.phone_app, &devices.laptop_app, &tablet_app],
    )
    .await;
    let mut tablet = boxed(|| tablet_app.client("alice")).await.unwrap();
    let tablet_kp = boxed(|| published_key_package(&mut tablet, &devices.relay)).await;
    let tablet_meta = marmot_session::key_package_metadata(&tablet_kp).unwrap();
    let tablet_slot = slot_of(&tablet);
    let phone_sender_key = devices
        .phone
        .runtime
        .own_signature_key_for_ciphersuite(tablet_meta.ciphersuite)
        .unwrap();
    tablet
        .dev_record_confirmed_device_link(ConfirmedDeviceLink {
            key_package_event_id_hex: hex::encode(
                tablet_kp.source.as_ref().unwrap().event_id.as_slice(),
            ),
            key_package_ref_hex: tablet_meta.key_package_ref_hex.clone(),
            device_group_id: dg.clone(),
            welcome_sender_key: phone_sender_key,
        })
        .unwrap();
    let roster_update = encode_device_roster_update_v1(
        &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
            tablet_slot,
            DeviceEntryV1 {
                label: "Tablet".into(),
                client: String::new(),
                platform: String::new(),
                status: DeviceStatusV1::Active,
                settings: DeviceSettingsV1 {
                    add_to_all_chats: true,
                    bring_history: true,
                    keep_while_inactive: false,
                },
                announced_key_package: Some(hex::decode(&tablet_meta.key_package_ref_hex).unwrap()),
                tag_signature_key: Some(tablet_meta.leaf_signature_key.clone()),
                history_key: None,
                linked_by: Some(slot_of(&devices.phone)),
                linked_at: clock.now().0,
                rename_id: Some([0x88; 16]),
            },
        )])
        .unwrap(),
    )
    .unwrap();
    let mut phone_cursor = published_count(&devices.relay);
    let mut laptop_cursor = published_count(&devices.relay);
    let link_effects = boxed(|| {
        devices.phone.runtime.send(SendIntent::LinkDevice {
            group_id: dg.clone(),
            key_package: tablet_kp,
            roster_update,
            deliver_until: cgka_traits::Timestamp(u64::MAX),
        })
    })
    .await
    .unwrap();
    devices
        .phone
        .observe_drained_session_events(&link_effects)
        .await
        .unwrap();

    let mut tablet_cursor = 0;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
    boxed(|| tablet.sync()).await.unwrap();
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    for _ in 0..4 {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    }

    let chat = create_chat_with_admin_bob(
        &mut devices.laptop,
        "mixed-converged-chat",
        &bob.account_id_hex,
    )
    .await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    for _ in 0..4 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Bob advances canonical tip and BOTH Phone and Laptop receive it.
    // Tablet is partitioned from `chat` and commits on its own stale fork!
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("canonical-v2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    // Skip chat events on Tablet and have Tablet author a stale-fork commit.
    boxed(|| deliver_excluding_group(&mut tablet, &devices.relay, &mut tablet_cursor, &chat_h))
        .await;
    boxed(|| tablet.update_group_profile(&chat, Some("tablet-stale-fork"), None))
        .await
        .unwrap();
    let canonical_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
    let chat_events_before = count_group_events_since(&devices.relay, 0, &chat_h);

    // Phone requests resync: Laptop replies `already_converged`, Tablet replies
    // eligible on its stale uncorroborated branch.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    boxed(|| {
        deliver_excluding_group(
            &mut devices.laptop,
            &devices.relay,
            &mut laptop_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    boxed(|| deliver_excluding_group(&mut tablet, &devices.relay, &mut tablet_cursor, &chat_h))
        .await;
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    // Let Tablet process any follow-up (there must be ZERO Grant!).
    boxed(|| deliver_excluding_group(&mut tablet, &devices.relay, &mut tablet_cursor, &chat_h))
        .await;
    boxed(|| tablet.run_due_maintenance()).await.unwrap();

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = status.sibling_recovery.as_ref().unwrap();
    assert_eq!(
        sr.state,
        SiblingChatRecoveryState::AlreadyConverged,
        "already_converged sibling must win over stale uncorroborated sibling"
    );
    assert!(
        status.rejoin_invitations.is_empty(),
        "no rejoin offer may be created from the stale sibling"
    );
    assert_eq!(
        count_group_events_since(&devices.relay, 0, &chat_h),
        chat_events_before,
        "zero RecoverMembers commits may be emitted when AlreadyConverged"
    );
    assert_eq!(
        devices.phone.runtime.group_record(&chat).unwrap().epoch,
        canonical_epoch
    );
    let phone_ep = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_episode(&hex::encode(chat.as_slice()))
        .unwrap()
        .unwrap();
    assert!(
        phone_ep.grant_coordinator_slot.is_none(),
        "zero Grant may be issued when AlreadyConverged"
    );
}

fn arm_open_epoch_gap(
    app: &MarmotApp,
    chat: &GroupId,
    stalled_epoch: u64,
) -> storage_sqlite::RecoveryEpochGap {
    let storage = app.account_storage("alice").unwrap().app_storage();
    storage
        .arm_epoch_backfill_intents(&[storage_sqlite::StoredEpochBackfillIntent {
            group_id_hex: hex::encode(chat.as_slice()),
            stalled_epoch,
        }])
        .unwrap();
    storage
        .recovery_epoch_gap(chat.as_slice())
        .unwrap()
        .expect("open epoch gap armed")
}

fn park_epoch_gap_needs_deep_repair(
    app: &MarmotApp,
    route_h_hex: String,
    chat: &GroupId,
    stalled_epoch: u64,
    now_secs: u64,
) {
    let gap = arm_open_epoch_gap(app, chat, stalled_epoch);
    let route_bytes: [u8; 32] = hex::decode(&route_h_hex)
        .unwrap()
        .try_into()
        .expect("32-byte route id");
    let route = storage_sqlite::TransportReconciliationRoute::Group(route_bytes);
    let storage = app.account_storage("alice").unwrap().app_storage();
    let scope = storage_sqlite::RecoveryEpochGapScope {
        route: &route,
        since_seconds: now_secs.saturating_sub(60),
        relays: &["wss://relay.example".to_owned()],
    };
    assert!(
        storage
            .begin_recovery_epoch_gap_retry_scoped(gap.ticket, &[scope], now_secs)
            .unwrap()
    );
    assert!(
        storage
            .finish_recovery_epoch_gap_retry(gap.ticket, 1, now_secs, 0, true)
            .unwrap()
    );
    let parked = storage
        .recovery_epoch_gap(chat.as_slice())
        .unwrap()
        .unwrap();
    assert!(parked.exhausted && parked.parked_at_ms.is_some());
}

/// Phase 2 test 1: Open (non-parked) epoch gaps NEVER trigger automatic sibling
/// recovery; the device group itself NEVER schedules automatic recovery;
/// `CursorPersistence::Frozen` / `MaintenancePasses::Frozen` NEVER schedules or
/// probes; and under `Advance` an `Automatic` probe fires ONLY after
/// `NeedsDeepRepair` parks AND the durable 30–180 s jitter elapses (surfaced
/// cleanly through `device_group_due` without spin-polling).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_automatic_trigger_gated_by_needs_deep_repair_jitter_and_frozen_runtime() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, dg, mut bob, chat, _phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_hex = hex::encode(chat.as_slice());
    let dg_hex = hex::encode(dg.as_slice());
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Bob advances chat while phone is partitioned.
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("phase2-gate"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // 1. Open (non-parked) epoch gap must NOT arm jitter or fire any probe.
    let phone_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch.0;
    let _ = arm_open_epoch_gap(&devices.phone_app, &chat, phone_epoch);
    let before_open_gap = published_count(&devices.relay);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    clock.advance_secs(AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS + 60);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let phone_store = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    assert_eq!(
        phone_store.sibling_recovery_auto_state(&chat_hex).unwrap(),
        None
    );
    assert_eq!(
        phone_store.sibling_recovery_episode(&chat_hex).unwrap(),
        None
    );
    assert_eq!(
        phone_store.sibling_recovery_next_deadline_secs().unwrap(),
        None
    );
    assert_eq!(
        devices
            .phone
            .sibling_recovery_next_due_secs(&phone_store)
            .unwrap(),
        None
    );
    assert_eq!(
        published_count(&devices.relay),
        before_open_gap,
        "open non-parked epoch gap must emit zero probes"
    );

    // 2. Parked NeedsDeepRepair on the device group itself must NEVER schedule.
    let dg_epoch = devices.phone.runtime.group_record(&dg).unwrap().epoch.0;
    let dg_h = hex::encode([0xdd; 32]);
    park_epoch_gap_needs_deep_repair(&devices.phone_app, dg_h, &dg, dg_epoch, clock.now().0);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    assert_eq!(
        phone_store.sibling_recovery_auto_state(&dg_hex).unwrap(),
        None,
        "device group itself must never arm automatic sibling recovery"
    );

    // 3. Park chat as NeedsDeepRepair, then reopen phone under
    //    `CursorPersistence::Frozen` (iOS NSE posture): must NEVER schedule,
    //    arm jitter, or probe.
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h,
        &chat,
        phone_epoch,
        clock.now().0,
    );
    drop(devices.phone);
    let frozen_app = MarmotApp::with_relay_and_config(
        devices.phone_app.account_home().root(),
        "wss://relay.example",
        device_group_defaults().with_cursor_persistence(crate::CursorPersistence::Frozen),
    )
    .with_test_relay_client(devices.relay.clone())
    .with_session_clock_for_test(clock.clone());
    let mut frozen_phone = boxed(|| frozen_app.client("alice")).await.unwrap();
    let frozen_mark = published_count(&devices.relay);
    let frozen_due = frozen_phone.device_group_due(&[]).unwrap();
    assert_eq!(
        frozen_due.at, None,
        "Frozen runtime must not schedule device_group_due work"
    );
    assert!(!frozen_due.owed);
    let frozen_store = frozen_app.account_storage("alice").unwrap().app_storage();
    assert_eq!(
        frozen_phone
            .sibling_recovery_next_due_secs(&frozen_store)
            .unwrap(),
        None
    );
    boxed(|| frozen_phone.run_due_maintenance()).await.unwrap();
    clock.advance_secs(AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS + 60);
    boxed(|| frozen_phone.run_due_maintenance()).await.unwrap();
    assert_eq!(
        frozen_store.sibling_recovery_auto_state(&chat_hex).unwrap(),
        None,
        "Frozen runtime must never arm Phase 2 automatic state"
    );
    assert_eq!(
        frozen_store.sibling_recovery_episode(&chat_hex).unwrap(),
        None
    );
    assert_eq!(
        published_count(&devices.relay),
        frozen_mark,
        "Frozen runtime must emit zero automatic probes"
    );
    drop(frozen_phone);
    drop(frozen_app);

    // 4. Reopen phone in normal `Advance` mode: `device_group_due` wakes once
    //    to sample 30-180s jitter, sleeps cleanly until `due_at`, and probes
    //    ONLY once `due_at` elapses.
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    let t0 = clock.now().0;
    let store = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    assert_eq!(
        devices
            .phone
            .sibling_recovery_next_due_secs(&store)
            .unwrap(),
        Some(0),
        "unscheduled parked NeedsDeepRepair must wake once to arm jitter"
    );
    let arm_mark = published_count(&devices.relay);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let auto_state = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .expect("jitter schedule persisted");
    assert_eq!(auto_state.attempts_used, 0);
    assert_eq!(auto_state.parked_reason, None);
    let due_at = auto_state.next_due_at.expect("jitter due_at persisted");
    assert!(
        due_at >= t0 + AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MIN_SECS
            && due_at <= t0 + AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS,
        "jitter due_at {due_at} must lie in [{}, {}]",
        t0 + AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MIN_SECS,
        t0 + AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS
    );
    assert_eq!(
        store.sibling_recovery_episode(&chat_hex).unwrap(),
        None,
        "no probe may fire before jitter elapses"
    );
    assert_eq!(
        published_count(&devices.relay),
        arm_mark,
        "arming jitter must emit zero network events"
    );
    assert_eq!(
        devices
            .phone
            .sibling_recovery_next_due_secs(&store)
            .unwrap(),
        Some(due_at),
        "worker_due must surface persisted jitter due_at cleanly without spin-polling"
    );

    // Advance to 1 second before due_at: still zero probes!
    clock.advance_secs(due_at - t0 - 1);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    assert_eq!(store.sibling_recovery_episode(&chat_hex).unwrap(), None);

    // Advance the final second to `due_at`: automatic Probe fires!
    clock.advance_secs(1);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let status = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = status
        .sibling_recovery
        .expect("automatic sibling recovery started at due_at");
    assert_eq!(sr.trigger, SiblingChatRecoveryTrigger::Automatic);
    assert_eq!(sr.state, SiblingChatRecoveryState::Probing);
    let auto_after = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(auto_after.attempts_used, 1);
    assert_eq!(auto_after.next_due_at, None);
}

/// Phase 2 test 2: Silently forked usable copy hits `NeedsDeepRepair` ->
/// jitter elapses -> automatically probes, grants, installs replacement
/// Welcome, and catches up missed messages via scoped delta
/// `KIND_HISTORY_DELIVERY`, with ZERO user action.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_automatic_needs_deep_repair_heals_clean_corroborated_fork_with_delta_history() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    devices
        .phone_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.phone.set_audit_recording(true);
    let chat_hex = hex::encode(chat.as_slice());
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Bob advances chat (corroborated) and sends messages while phone is partitioned.
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("auto-healed-v2"), None)
    })
    .await
    .unwrap();
    let _ = send_chat(&mut bob.client, &chat, "missed msg 1 during partition").await;
    let _ = send_chat(&mut bob.client, &chat, "missed msg 2 during partition").await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let canonical_epoch = devices.laptop.runtime.group_record(&chat).unwrap().epoch;
    let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
    assert!(canonical_epoch.0 > stuck_epoch.0);

    // Park NeedsDeepRepair on phone (zero manual resync calls!).
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h.clone(),
        &chat,
        stuck_epoch.0,
        clock.now().0,
    );
    let t0 = clock.now().0;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let store = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let due_at = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .expect("auto state armed")
        .next_due_at
        .expect("jitter armed");
    clock.advance_secs(due_at - t0);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    // Drive automatic Probe -> ProbeResponse -> Grant -> Commit -> Welcome ->
    // delta KIND_HISTORY_DELIVERY without any manual call!
    for _ in 0..4 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = status.sibling_recovery.expect("healed automatic status");
    assert_eq!(sr.trigger, SiblingChatRecoveryTrigger::Automatic);
    assert_eq!(sr.state, SiblingChatRecoveryState::Healed);
    assert!(status.rejoin_invitations.is_empty());
    assert!(
        devices.phone.runtime.group_record(&chat).unwrap().epoch.0 > canonical_epoch.0,
        "phone must advance onto the canonical tip automatically"
    );
    assert_eq!(
        store.sibling_recovery_auto_state(&chat_hex).unwrap(),
        None,
        "auto state must clear once healed"
    );

    // Verify missed messages arrived via scoped delta KIND_HISTORY_DELIVERY.
    let phone_msgs = timeline_for(&devices.phone_app, "alice", &chat);
    assert!(
        phone_msgs
            .iter()
            .any(|m| m.plaintext == "missed msg 1 during partition")
            && phone_msgs
                .iter()
                .any(|m| m.plaintext == "missed msg 2 during partition"),
        "scoped delta history must deliver missed canonical messages: {:?}",
        phone_msgs.iter().map(|m| &m.plaintext).collect::<Vec<_>>()
    );

    // Verify V5 audit records `automatic` trigger.
    let phone_audit =
        crate::client::recorded_v5_rows(&devices.phone_app, "sibling_recovery_changed");
    assert!(
        phone_audit.iter().any(|row| {
            row["event"]["trigger"].as_str() == Some("automatic")
                && row["event"]["stage"].as_str() == Some("welcome_installed")
        }),
        "v5 audit must record automatic welcome_installed: {phone_audit:?}"
    );
}

/// Phase 2 test 3: Hybrid install consent is preserved identically in Phase 2 —
/// an automatic probe on an uncorroborated sibling, a fork with fork-local own
/// messages, or a fork with `authored_group_mutation == Some(true)` ALWAYS
/// lands in `AwaitingConfirmation` (`GroupRejoinInvitation`) and never
/// auto-installs silently.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_automatic_preserves_hybrid_consent_for_uncorroborated_fork_local_and_authored_mutation()
 {
    // Subcase A: Uncorroborated sibling (own-account activity only above phone's epoch).
    {
        let clock = ManualSessionClock::from_system_now();
        let (mut devices, _dg, _bob, chat, mut phone_cursor, mut laptop_cursor) =
            setup_linked_chat_with_bob(clock.clone()).await;
        let chat_hex = hex::encode(chat.as_slice());
        let chat_h = chat_h_hex(&devices.phone, &chat);

        boxed(|| {
            devices
                .laptop
                .update_group_profile(&chat, Some("uncorrob-only"), None)
        })
        .await
        .unwrap();
        let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
        park_epoch_gap_needs_deep_repair(
            &devices.phone_app,
            chat_h.clone(),
            &chat,
            stuck_epoch.0,
            clock.now().0,
        );
        let t0 = clock.now().0;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        let due_at = devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sibling_recovery_auto_state(&chat_hex)
            .unwrap()
            .unwrap()
            .next_due_at
            .unwrap();
        clock.advance_secs(due_at - t0);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        for _ in 0..3 {
            drive_recovery_round_partitioned(
                &mut devices.phone,
                &mut phone_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
        }
        let status = devices.phone.group_recovery_status(&chat).unwrap();
        let sr = status.sibling_recovery.as_ref().unwrap();
        assert_eq!(sr.trigger, SiblingChatRecoveryTrigger::Automatic);
        assert_eq!(
            sr.state,
            SiblingChatRecoveryState::AwaitingConfirmation,
            "uncorroborated sibling must land in AwaitingConfirmation under Phase 2"
        );
        assert_eq!(status.rejoin_invitations.len(), 1);
        assert_eq!(
            devices.phone.runtime.group_record(&chat).unwrap().epoch,
            stuck_epoch,
            "active copy must stay untouched until confirmed"
        );
    }

    // Subcase B: Corroborated sibling + fork-local own message.
    {
        let clock = ManualSessionClock::from_system_now();
        let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
            setup_linked_chat_with_bob(clock.clone()).await;
        let chat_hex = hex::encode(chat.as_slice());
        let chat_h = chat_h_hex(&devices.phone, &chat);

        boxed(|| {
            bob.client
                .update_group_profile(&chat, Some("corrob-fork-msg"), None)
        })
        .await
        .unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

        // Phone sends a fork-local own message while partitioned from `chat`
        // (advance laptop's cursor past `chat_h` so laptop never receives it).
        let fork_msg_id = send_chat(&mut devices.phone, &chat, "fork-local own message").await;
        let _ = deliver_excluding_group(
            &mut devices.laptop,
            &devices.relay,
            &mut laptop_cursor,
            &chat_h,
        )
        .await;
        let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
        park_epoch_gap_needs_deep_repair(
            &devices.phone_app,
            chat_h.clone(),
            &chat,
            stuck_epoch.0,
            clock.now().0,
        );
        let t0 = clock.now().0;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        let due_at = devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sibling_recovery_auto_state(&chat_hex)
            .unwrap()
            .unwrap()
            .next_due_at
            .unwrap();
        clock.advance_secs(due_at - t0);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        for _ in 0..3 {
            drive_recovery_round_partitioned(
                &mut devices.phone,
                &mut phone_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
        }
        let status = devices.phone.group_recovery_status(&chat).unwrap();
        let sr = status.sibling_recovery.as_ref().unwrap();
        assert_eq!(sr.trigger, SiblingChatRecoveryTrigger::Automatic);
        assert_eq!(
            sr.state,
            SiblingChatRecoveryState::AwaitingConfirmation,
            "fork-local own message must block Phase 2 auto-install"
        );
        assert_eq!(status.rejoin_invitations.len(), 1);
        assert!(sr.confirmed_missing_own_message_ids.contains(&fork_msg_id));

        // Explicit confirm installs and marks the fork-local own message undelivered.
        let offer = &status.rejoin_invitations[0];
        let welcome_id = MessageId::new(hex::decode(&offer.welcome_id_hex).unwrap());
        let token = hex::decode(&offer.local_state_token).unwrap();
        boxed(|| devices.phone.confirm_group_rejoin(&welcome_id, &token))
            .await
            .unwrap();
        assert_eq!(
            devices
                .phone
                .group_recovery_status(&chat)
                .unwrap()
                .sibling_recovery
                .unwrap()
                .state,
            SiblingChatRecoveryState::Healed
        );
        let fork_row = timeline_for(&devices.phone_app, "alice", &chat)
            .into_iter()
            .find(|m| m.message_id_hex == fork_msg_id)
            .expect("fork-local message preserved");
        assert_eq!(
            fork_row.invalidation_status.as_deref(),
            Some(SIBLING_RECOVERY_FORK_UNDELIVERED_REASON)
        );
    }

    // Subcase C: Corroborated sibling + zero fork-local chat messages, but
    // `authored_group_mutation == Some(true)` (phone authored a local profile edit).
    {
        let clock = ManualSessionClock::from_system_now();
        let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
            setup_linked_chat_with_bob(clock.clone()).await;
        devices
            .phone_app
            .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
            .unwrap();
        devices.phone.set_audit_recording(true);
        let chat_hex = hex::encode(chat.as_slice());
        let chat_h = chat_h_hex(&devices.phone, &chat);

        // Phone authors a group profile mutation on its isolated branch (sets
        // `authored_group_mutation == Some(true)`), while Bob advances the
        // canonical branch on laptop.
        boxed(|| {
            devices
                .phone
                .update_group_profile(&chat, Some("phone-fork-name"), None)
        })
        .await
        .unwrap();
        // Skip phone's forked event on laptop & Bob so laptop takes Bob's branch.
        let _ = deliver_excluding_group(
            &mut devices.laptop,
            &devices.relay,
            &mut laptop_cursor,
            &chat_h,
        )
        .await;
        let _ = deliver_excluding_group(&mut bob.client, &devices.relay, &mut bob.cursor, &chat_h)
            .await;
        boxed(|| {
            bob.client
                .update_group_profile(&chat, Some("bob-canonical-1"), None)
        })
        .await
        .unwrap();
        boxed(|| {
            bob.client
                .update_group_profile(&chat, Some("bob-canonical-2"), None)
        })
        .await
        .unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

        let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
        assert!(devices.laptop.runtime.group_record(&chat).unwrap().epoch.0 > stuck_epoch.0);
        park_epoch_gap_needs_deep_repair(
            &devices.phone_app,
            chat_h.clone(),
            &chat,
            stuck_epoch.0,
            clock.now().0,
        );
        let t0 = clock.now().0;
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        let due_at = devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sibling_recovery_auto_state(&chat_hex)
            .unwrap()
            .unwrap()
            .next_due_at
            .unwrap();
        clock.advance_secs(due_at - t0);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        for _ in 0..3 {
            drive_recovery_round_partitioned(
                &mut devices.phone,
                &mut phone_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
        }
        let status = devices.phone.group_recovery_status(&chat).unwrap();
        let sr = status.sibling_recovery.as_ref().unwrap();
        assert_eq!(sr.trigger, SiblingChatRecoveryTrigger::Automatic);
        assert_eq!(
            sr.state,
            SiblingChatRecoveryState::AwaitingConfirmation,
            "authored_group_mutation == Some(true) must block Phase 2 auto-install"
        );
        assert_eq!(status.rejoin_invitations.len(), 1);
        assert_eq!(
            devices.phone.runtime.group_record(&chat).unwrap().epoch,
            stuck_epoch
        );
        let phone_audit =
            crate::client::recorded_v5_rows(&devices.phone_app, "sibling_recovery_changed");
        assert!(
            phone_audit.iter().any(|row| {
                row["event"]["stage"].as_str() == Some("awaiting_confirmation")
                    && row["event"]["outcome_reason"].as_str() == Some("authored_group_mutation")
            }),
            "v5 audit must record authored_group_mutation downgrade: {phone_audit:?}"
        );
    }
}

/// Phase 2 test 4: Spam-induced false stall (`NeedsDeepRepair` parked on an
/// already-converged copy) -> automatic probe -> coordinator replies
/// `AlreadyConverged` with ZERO Commit and ZERO Welcome -> Phase 2 stops
/// automatic attempts cleanly and stays quiescent across restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_automatic_spam_false_stall_already_converged_stops_cleanly_with_zero_commit() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, _bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_hex = hex::encode(chat.as_slice());
    let chat_h = chat_h_hex(&devices.phone, &chat);
    let canonical_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
    assert_eq!(
        devices.laptop.runtime.group_record(&chat).unwrap().epoch,
        canonical_epoch
    );

    let chat_events_before = count_group_events_since(&devices.relay, 0, &chat_h);
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h.clone(),
        &chat,
        canonical_epoch.0,
        clock.now().0,
    );
    let t0 = clock.now().0;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let store = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let due_at = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap()
        .next_due_at
        .unwrap();
    clock.advance_secs(due_at - t0);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }

    let status = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = status.sibling_recovery.as_ref().unwrap();
    assert_eq!(sr.trigger, SiblingChatRecoveryTrigger::Automatic);
    assert_eq!(sr.state, SiblingChatRecoveryState::AlreadyConverged);
    assert_eq!(
        count_group_events_since(&devices.relay, 0, &chat_h),
        chat_events_before,
        "zero RecoverMembers commits may be emitted on AlreadyConverged"
    );
    assert!(status.rejoin_invitations.is_empty());

    let auto_state = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(
        auto_state.parked_reason,
        Some(storage_sqlite::SiblingRecoveryAutoParkedReason::AlreadyConverged)
    );
    assert_eq!(auto_state.next_due_at, None);
    assert_eq!(
        devices
            .phone
            .sibling_recovery_next_due_secs(&store)
            .unwrap(),
        None
    );

    // Survives clock advance + full restart with ZERO further automatic probes.
    let quiet_mark = published_count(&devices.relay);
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    clock.advance_secs(AUTOMATIC_RETRY_BACKOFF_MAX_SECS + 600);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    assert_eq!(
        published_count(&devices.relay),
        quiet_mark,
        "AlreadyConverged must stop automatic probing permanently for the same stalled state"
    );
}

/// Phase 2 test 5: A21 finite automatic episode budget (`MAX_AUTOMATIC_EPISODES = 2`)
/// and persisted jitter `due_at` survive full restart with zero rearm
/// (`NoBudgetRearmOnRestart`), explicit manual `request_sibling_chat_resync`
/// still works after automatic exhaustion, and advancing to a genuinely new
/// stalled `(epoch, local_state_token)` re-arms a fresh budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_automatic_a21_budget_and_jitter_survive_restart_while_manual_resync_still_works() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    devices
        .phone_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.phone.set_audit_recording(true);
    let chat_hex = hex::encode(chat.as_slice());
    let chat_h = chat_h_hex(&devices.phone, &chat);

    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("budget-v1"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h.clone(),
        &chat,
        stuck_epoch.0,
        clock.now().0,
    );

    // 1. Arm jitter and verify `due_at` survives restart without resetting or accelerating.
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let due_at_1 = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap()
        .next_due_at
        .expect("initial jitter persisted");
    clock.advance_secs(10);
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    devices.phone.set_audit_recording(true);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let after_restart_jitter = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_restart_jitter.next_due_at,
        Some(due_at_1),
        "restart must never reset or accelerate persisted jitter due_at"
    );
    assert_eq!(after_restart_jitter.attempts_used, 0);

    // 2. Laptop stays offline: exhaust attempt 1 -> backoff -> attempt 2 -> Exhausted.
    clock.advance_secs(due_at_1 - clock.now().0);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let auto_1 = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(auto_1.attempts_used, 1);

    clock.advance_secs(PROBE_MAX_WAIT_SECS + 1);
    let t_after_1 = clock.now().0;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let auto_backoff = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(auto_backoff.attempts_used, 1);
    assert_eq!(auto_backoff.parked_reason, None);
    let due_at_2 = auto_backoff
        .next_due_at
        .expect("retry backoff scheduled between attempt 1 and attempt 2");
    assert!(
        due_at_2 >= t_after_1 + AUTOMATIC_RETRY_BACKOFF_MIN_SECS
            && due_at_2 <= t_after_1 + AUTOMATIC_RETRY_BACKOFF_MAX_SECS,
        "retry backoff {due_at_2} must lie in [{}, {}]",
        t_after_1 + AUTOMATIC_RETRY_BACKOFF_MIN_SECS,
        t_after_1 + AUTOMATIC_RETRY_BACKOFF_MAX_SECS
    );

    clock.advance_secs(due_at_2 - clock.now().0);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    clock.advance_secs(PROBE_MAX_WAIT_SECS + 1);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    let store = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let auto_exhausted = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(auto_exhausted.attempts_used, MAX_AUTOMATIC_EPISODES);
    assert_eq!(
        auto_exhausted.parked_reason,
        Some(storage_sqlite::SiblingRecoveryAutoParkedReason::Exhausted)
    );
    assert_eq!(auto_exhausted.next_due_at, None);
    assert_eq!(
        devices
            .phone
            .sibling_recovery_next_due_secs(&store)
            .unwrap(),
        None
    );
    let phone_audit =
        crate::client::recorded_v5_rows(&devices.phone_app, "sibling_recovery_changed");
    assert!(
        phone_audit.iter().any(|row| {
            row["event"]["trigger"].as_str() == Some("automatic")
                && row["event"]["outcome_reason"].as_str() == Some("automatic_budget_exhausted")
        }),
        "exhausting A21 automatic budget must emit automatic_budget_exhausted audit row: {phone_audit:?}"
    );

    // 3. Full client reopen/restart MUST NEVER rearm or decrement attempts_used.
    let exhausted_req_id = store
        .sibling_recovery_episode(&chat_hex)
        .unwrap()
        .unwrap()
        .request_id;
    let probes_before_restart =
        crate::client::recorded_v5_rows(&devices.phone_app, "sibling_recovery_changed")
            .iter()
            .filter(|row| row["event"]["stage"].as_str() == Some("probe_sent"))
            .count();
    assert_eq!(probes_before_restart, MAX_AUTOMATIC_EPISODES as usize);
    drop(devices.phone);
    devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
    devices.phone.set_audit_recording(true);
    clock.advance_secs(3_600);
    for _ in 0..3 {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    }
    let after_restart_store = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let after_restart_exhausted = after_restart_store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_restart_exhausted.attempts_used,
        MAX_AUTOMATIC_EPISODES
    );
    assert_eq!(
        after_restart_exhausted.parked_reason,
        Some(storage_sqlite::SiblingRecoveryAutoParkedReason::Exhausted)
    );
    assert_eq!(
        after_restart_store
            .sibling_recovery_episode(&chat_hex)
            .unwrap()
            .unwrap()
            .request_id,
        exhausted_req_id,
        "restart must never start a fresh automatic probe episode"
    );
    let probes_after_restart =
        crate::client::recorded_v5_rows(&devices.phone_app, "sibling_recovery_changed")
            .iter()
            .filter(|row| row["event"]["stage"].as_str() == Some("probe_sent"))
            .count();
    assert_eq!(
        probes_after_restart, probes_before_restart,
        "restart must never rearm automatic budget or send extra probes"
    );

    // 4. Explicit manual `request_sibling_chat_resync` STILL works after exhaustion!
    let manual_status = boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    assert_eq!(
        manual_status.sibling_recovery.as_ref().unwrap().trigger,
        SiblingChatRecoveryTrigger::Manual
    );
    for _ in 0..3 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );

    // 5. Advancing to a genuinely new stalled `(epoch, local_state_token)` that
    //    later parks `NeedsDeepRepair` again re-arms a fresh automatic budget.
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let new_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
    assert!(new_epoch.0 > stuck_epoch.0);
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("budget-v2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h,
        &chat,
        new_epoch.0,
        clock.now().0,
    );
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let rearmed = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .expect("new stalled epoch re-arms fresh automatic budget");
    assert_eq!(rearmed.stalled_epoch, new_epoch.0);
    assert_eq!(rearmed.attempts_used, 0);
    assert_eq!(rearmed.parked_reason, None);
    assert!(rearmed.next_due_at.is_some());
}

/// Phase 2 test 6: Multi-device / relay-outage anti-storm chaos test.
/// Multiple stalled sibling devices (`phone` and `tablet`) hit `NeedsDeepRepair`
/// concurrently; coordinator (`laptop`) enforces BOTH the durable 600 s
/// per-`(group, target)` cooldown AND the durable rolling-window per-group
/// Commit rate cap (`COORDINATOR_GROUP_COMMIT_RATE_CAP = 3` per
/// `COORDINATOR_GROUP_COMMIT_WINDOW_SECS = 3600` s) across a coordinator
/// restart, bounding total `RecoverMembers` commits and emitting clean v5
/// `commit_cooldown` and `group_commit_rate_cap` audit rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_multi_device_anti_storm_chaos_enforces_cooldown_and_per_group_rate_cap_across_restart()
 {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, dg) = tagging_devices_with_clock(Some(clock.clone())).await;

    // Link a 3rd device (`tablet`) into the same trusted device group so
    // `laptop` acts as coordinator for two distinct stalled siblings (`phone`
    // and `tablet`).
    let tablet_dir = tempfile::tempdir().unwrap();
    let secret = devices
        .laptop_app
        .account_home()
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let alice_hex = account_id_hex(&devices.laptop_app);
    AccountHome::open(tablet_dir.path())
        .import_account("alice", &secret)
        .unwrap();
    let tablet_app = device_group_app_at(&tablet_dir, devices.relay.clone())
        .with_session_clock_for_test(clock.clone());
    remember_test_member_inbox(&tablet_app, &alice_hex, "wss://relay.example");
    let mut bob = setup_peer_bob(
        &devices.relay,
        Some(clock.clone()),
        &[&devices.phone_app, &devices.laptop_app, &tablet_app],
    )
    .await;
    let mut tablet = boxed(|| tablet_app.client("alice")).await.unwrap();
    let tablet_kp = boxed(|| published_key_package(&mut tablet, &devices.relay)).await;
    let tablet_meta = marmot_session::key_package_metadata(&tablet_kp).unwrap();
    let tablet_slot = slot_of(&tablet);
    let phone_sender_key = devices
        .phone
        .runtime
        .own_signature_key_for_ciphersuite(tablet_meta.ciphersuite)
        .unwrap();
    tablet
        .dev_record_confirmed_device_link(ConfirmedDeviceLink {
            key_package_event_id_hex: hex::encode(
                tablet_kp.source.as_ref().unwrap().event_id.as_slice(),
            ),
            key_package_ref_hex: tablet_meta.key_package_ref_hex.clone(),
            device_group_id: dg.clone(),
            welcome_sender_key: phone_sender_key,
        })
        .unwrap();
    let roster_update = encode_device_roster_update_v1(
        &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
            tablet_slot,
            DeviceEntryV1 {
                label: "Tablet".into(),
                client: String::new(),
                platform: String::new(),
                status: DeviceStatusV1::Active,
                settings: DeviceSettingsV1 {
                    add_to_all_chats: true,
                    bring_history: true,
                    keep_while_inactive: false,
                },
                announced_key_package: Some(hex::decode(&tablet_meta.key_package_ref_hex).unwrap()),
                tag_signature_key: Some(tablet_meta.leaf_signature_key.clone()),
                history_key: None,
                linked_by: Some(slot_of(&devices.phone)),
                linked_at: clock.now().0,
                rename_id: Some([0x88; 16]),
            },
        )])
        .unwrap(),
    )
    .unwrap();
    let mut phone_cursor = published_count(&devices.relay);
    let mut laptop_cursor = published_count(&devices.relay);
    let link_effects = boxed(|| {
        devices.phone.runtime.send(SendIntent::LinkDevice {
            group_id: dg.clone(),
            key_package: tablet_kp,
            roster_update,
            deliver_until: cgka_traits::Timestamp(u64::MAX),
        })
    })
    .await
    .unwrap();
    devices
        .phone
        .observe_drained_session_events(&link_effects)
        .await
        .unwrap();
    let mut tablet_cursor = 0;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
    boxed(|| tablet.sync()).await.unwrap();
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    for _ in 0..4 {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    }

    let chat =
        create_chat_with_admin_bob(&mut devices.laptop, "chaos-chat", &bob.account_id_hex).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    for _ in 0..4 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }
    assert!(devices.phone.state_group_record(&chat).is_some());
    assert!(tablet.state_group_record(&chat).is_some());

    devices
        .laptop_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.laptop.set_audit_recording(true);
    let chat_hex = hex::encode(chat.as_slice());
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // Relay outage: Bob advances chat while BOTH phone and tablet are partitioned
    // from `chat` (laptop remains healthy at canonical tip).
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("post-outage-v1"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    let phone_stuck = devices.phone.runtime.group_record(&chat).unwrap().epoch.0;
    let tablet_stuck = tablet.runtime.group_record(&chat).unwrap().epoch.0;
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h.clone(),
        &chat,
        phone_stuck,
        clock.now().0,
    );
    park_epoch_gap_needs_deep_repair(
        &tablet_app,
        chat_h.clone(),
        &chat,
        tablet_stuck,
        clock.now().0,
    );

    // Both stalled devices arm randomized 30-180s jitter.
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    let phone_due = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap()
        .next_due_at
        .expect("phone jitter due_at");
    let tablet_due = tablet_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap()
        .next_due_at
        .expect("tablet jitter due_at");

    // Advance to the earlier jitter deadline and heal that stalled device
    // (Commit #1), then advance to the second jitter deadline and heal the
    // second stalled device (Commit #2), filling 2 of the 3 per-group slots in
    // the rolling window while staying well inside the 600s cooldown.
    let first_is_phone = phone_due <= tablet_due;
    let (first_due, second_due) = if first_is_phone {
        (phone_due, tablet_due)
    } else {
        (tablet_due, phone_due)
    };
    clock.advance_secs(first_due.saturating_sub(clock.now().0));
    if first_is_phone {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        for _ in 0..4 {
            drive_recovery_round_partitioned(
                &mut devices.phone,
                &mut phone_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
            clock.advance_ms(SETTLE_WINDOW_MS + 500);
            boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        }
        clock.advance_secs(second_due.saturating_sub(clock.now().0));
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        for _ in 0..4 {
            drive_recovery_round_partitioned(
                &mut tablet,
                &mut tablet_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
            clock.advance_ms(SETTLE_WINDOW_MS + 500);
            boxed(|| tablet.run_due_maintenance()).await.unwrap();
        }
    } else {
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        for _ in 0..4 {
            drive_recovery_round_partitioned(
                &mut tablet,
                &mut tablet_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
            clock.advance_ms(SETTLE_WINDOW_MS + 500);
            boxed(|| tablet.run_due_maintenance()).await.unwrap();
        }
        clock.advance_secs(second_due.saturating_sub(clock.now().0));
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        for _ in 0..4 {
            drive_recovery_round_partitioned(
                &mut devices.phone,
                &mut phone_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
            clock.advance_ms(SETTLE_WINDOW_MS + 500);
            boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        }
    }
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed,
        "phone must heal via commit #1"
    );
    assert_eq!(
        tablet
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed,
        "tablet must heal via commit #2"
    );
    let laptop_store = devices
        .laptop_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    assert_eq!(
        laptop_store
            .sibling_recovery_group_commit_count_in_window(
                &chat_hex,
                clock.now().0,
                COORDINATOR_GROUP_COMMIT_WINDOW_SECS,
            )
            .unwrap(),
        2,
        "coordinator must durably record 2 commits in the rolling group window"
    );

    // Sync Bob & laptop, then Bob advances again while phone & tablet stay partitioned.
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("post-outage-v2"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    // 1. Within 600 s cooldown: phone probes -> laptop enforces `commit_cooldown`.
    clock.advance_secs(60);
    let cooldown_mark = published_count(&devices.relay);
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
        clock.advance_ms(SETTLE_WINDOW_MS + 500);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    }
    assert_eq!(
        count_group_events_since(&devices.relay, cooldown_mark, &chat_h),
        0,
        "per-(group, target) 600s cooldown must block commit while cooling"
    );

    // 2. Advance past both devices' 600 s cooldowns (still inside the 3600 s
    //    per-group rolling window). Tablet heals via Commit #3, filling
    //    `COORDINATOR_GROUP_COMMIT_RATE_CAP` (3). Then restart coordinator
    //    (`laptop`) and prove phone — whose own 600 s cooldown has ALREADY
    //    expired — is blocked by the durable per-group Commit rate cap across
    //    the coordinator restart!
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);
    let tablet_ep2 = tablet.runtime.group_record(&chat).unwrap().epoch.0;
    park_epoch_gap_needs_deep_repair(
        &tablet_app,
        chat_h.clone(),
        &chat,
        tablet_ep2,
        clock.now().0,
    );
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    let tablet_due_2 = tablet_app
        .account_storage("alice")
        .unwrap()
        .app_storage()
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap()
        .next_due_at
        .expect("tablet second jitter due_at");
    clock.advance_secs(tablet_due_2.saturating_sub(clock.now().0));
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    for _ in 0..4 {
        drive_recovery_round_partitioned(
            &mut tablet,
            &mut tablet_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
        clock.advance_ms(SETTLE_WINDOW_MS + 500);
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
    }
    assert_eq!(
        tablet
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed,
        "tablet must heal via commit #3 (reaching per-group cap)"
    );
    assert_eq!(
        laptop_store
            .sibling_recovery_group_commit_count_in_window(
                &chat_hex,
                clock.now().0,
                COORDINATOR_GROUP_COMMIT_WINDOW_SECS,
            )
            .unwrap(),
        COORDINATOR_GROUP_COMMIT_RATE_CAP,
        "coordinator must durably record 3 commits in the rolling group window"
    );

    // Restart coordinator (`laptop`) while at the per-group Commit rate cap.
    drop(devices.laptop);
    devices.laptop = boxed(|| devices.laptop_app.client("alice")).await.unwrap();
    devices.laptop.set_audit_recording(true);

    // Phone (past its own 600 s cooldown!) hits NeedsDeepRepair and probes:
    // restarted laptop must refuse with `group_commit_rate_cap` and emit ZERO
    // RecoverMembers commits!
    let cap_mark = published_count(&devices.relay);
    let phone_ep2 = devices.phone.runtime.group_record(&chat).unwrap().epoch.0;
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h.clone(),
        &chat,
        phone_ep2,
        clock.now().0,
    );
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    clock.advance_secs(AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS + 1);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
        clock.advance_secs(PROBE_MAX_WAIT_SECS + 1);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    }
    assert_eq!(
        count_group_events_since(&devices.relay, cap_mark, &chat_h),
        0,
        "durable per-group Commit rate cap must survive coordinator restart and emit zero commits"
    );

    let laptop_audit =
        crate::client::recorded_v5_rows(&devices.laptop_app, "sibling_recovery_changed");
    assert!(
        laptop_audit.iter().any(|row| {
            row["event"]["stage"].as_str() == Some("refused")
                && row["event"]["outcome_reason"].as_str() == Some("commit_cooldown")
        }),
        "coordinator must emit commit_cooldown refusal row: {laptop_audit:?}"
    );
    assert!(
        laptop_audit.iter().any(|row| {
            row["event"]["stage"].as_str() == Some("refused")
                && row["event"]["outcome_reason"].as_str() == Some("group_commit_rate_cap")
        }),
        "restarted coordinator must emit group_commit_rate_cap refusal row: {laptop_audit:?}"
    );

    // 3. Once the rolling per-group window expires, recovery commits succeed again.
    clock.advance_secs(COORDINATOR_GROUP_COMMIT_WINDOW_SECS + 10);
    let post_window_mark = published_count(&devices.relay);
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..3 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
        clock.advance_ms(SETTLE_WINDOW_MS + 500);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    }
    assert!(
        count_group_events_since(&devices.relay, post_window_mark, &chat_h) >= 1,
        "once rolling window slides, coordinator must allow RecoverMembers commit again"
    );
    assert_eq!(
        devices
            .phone
            .group_recovery_status(&chat)
            .unwrap()
            .sibling_recovery
            .unwrap()
            .state,
        SiblingChatRecoveryState::Healed
    );
}

/// Phase 2 regression (Round 2 #1): Coordinator per-group Commit rate cap uses
/// independent coordinator-minted `reservation_id`s (never requester-supplied
/// `request_id`s), so:
/// 1. Reusing a `request_id` after the 600 s cooldown neither aliases/overwrites
///    an earlier commit's slot nor allows a later refusal to delete an earlier
///    commit's slot.
/// 2. Two concurrently staged `pending_grant_json` entries arriving when the
///    rolling count is `COORDINATOR_GROUP_COMMIT_RATE_CAP - 1` allow only one
///    commit and atomically refuse the second at staging time with
///    `group_commit_rate_cap`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_coordinator_rate_cap_uses_independent_reservations_and_enforces_concurrent_staging_cap()
 {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, dg) = tagging_devices_with_clock(Some(clock.clone())).await;

    // Link a 3rd device (`tablet`) so laptop can receive concurrent Grants from
    // both `phone` and `tablet` in one maintenance pass.
    let tablet_dir = tempfile::tempdir().unwrap();
    let secret = devices
        .laptop_app
        .account_home()
        .load_signing_keys("alice")
        .unwrap()
        .secret_key()
        .to_secret_hex();
    let alice_hex = account_id_hex(&devices.laptop_app);
    AccountHome::open(tablet_dir.path())
        .import_account("alice", &secret)
        .unwrap();
    let tablet_app = device_group_app_at(&tablet_dir, devices.relay.clone())
        .with_session_clock_for_test(clock.clone());
    remember_test_member_inbox(&tablet_app, &alice_hex, "wss://relay.example");
    let mut bob = setup_peer_bob(
        &devices.relay,
        Some(clock.clone()),
        &[&devices.phone_app, &devices.laptop_app, &tablet_app],
    )
    .await;
    let mut tablet = boxed(|| tablet_app.client("alice")).await.unwrap();
    let tablet_kp = boxed(|| published_key_package(&mut tablet, &devices.relay)).await;
    let tablet_meta = marmot_session::key_package_metadata(&tablet_kp).unwrap();
    let tablet_slot = slot_of(&tablet);
    let phone_sender_key = devices
        .phone
        .runtime
        .own_signature_key_for_ciphersuite(tablet_meta.ciphersuite)
        .unwrap();
    tablet
        .dev_record_confirmed_device_link(ConfirmedDeviceLink {
            key_package_event_id_hex: hex::encode(
                tablet_kp.source.as_ref().unwrap().event_id.as_slice(),
            ),
            key_package_ref_hex: tablet_meta.key_package_ref_hex.clone(),
            device_group_id: dg.clone(),
            welcome_sender_key: phone_sender_key,
        })
        .unwrap();
    let roster_update = encode_device_roster_update_v1(
        &DeviceRosterUpdateV1::new(vec![DeviceRosterOperationV1::SetDevice(
            tablet_slot,
            DeviceEntryV1 {
                label: "Tablet".into(),
                client: String::new(),
                platform: String::new(),
                status: DeviceStatusV1::Active,
                settings: DeviceSettingsV1 {
                    add_to_all_chats: true,
                    bring_history: true,
                    keep_while_inactive: false,
                },
                announced_key_package: Some(hex::decode(&tablet_meta.key_package_ref_hex).unwrap()),
                tag_signature_key: Some(tablet_meta.leaf_signature_key.clone()),
                history_key: None,
                linked_by: Some(slot_of(&devices.phone)),
                linked_at: clock.now().0,
                rename_id: Some([0x77; 16]),
            },
        )])
        .unwrap(),
    )
    .unwrap();
    let mut phone_cursor = published_count(&devices.relay);
    let mut laptop_cursor = published_count(&devices.relay);
    let link_effects = boxed(|| {
        devices.phone.runtime.send(SendIntent::LinkDevice {
            group_id: dg.clone(),
            key_package: tablet_kp,
            roster_update,
            deliver_until: cgka_traits::Timestamp(u64::MAX),
        })
    })
    .await
    .unwrap();
    devices
        .phone
        .observe_drained_session_events(&link_effects)
        .await
        .unwrap();
    let mut tablet_cursor = 0;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
    boxed(|| tablet.sync()).await.unwrap();
    boxed(|| tablet.run_due_maintenance()).await.unwrap();
    boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    for _ in 0..4 {
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
    }

    let chat =
        create_chat_with_admin_bob(&mut devices.laptop, "res-cap-chat", &bob.account_id_hex).await;
    boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    for _ in 0..4 {
        boxed(|| devices.laptop.run_due_maintenance())
            .await
            .unwrap();
        boxed(|| deliver_new(&mut tablet, &devices.relay, &mut tablet_cursor)).await;
        boxed(|| deliver_new(&mut devices.phone, &devices.relay, &mut phone_cursor)).await;
        boxed(|| tablet.run_due_maintenance()).await.unwrap();
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
        boxed(|| deliver_new(&mut bob.client, &devices.relay, &mut bob.cursor)).await;
    }
    assert!(devices.phone.state_group_record(&chat).is_some());
    assert!(tablet.state_group_record(&chat).is_some());
    devices
        .laptop_app
        .set_audit_log_settings(crate::AuditLogSettings { enabled: true })
        .unwrap();
    devices.laptop.set_audit_recording(true);
    let chat_hex = hex::encode(chat.as_slice());
    let chat_h = chat_h_hex(&devices.phone, &chat);
    let laptop_store = devices
        .laptop_app
        .account_storage("alice")
        .unwrap()
        .app_storage();

    // Part A: Fill 2 commits using the SAME requester-supplied `request_id`
    // across cooldown + prove a 3rd refused attempt reusing that `request_id`
    // does NOT overwrite or delete the earlier commit slots!
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("reuse-req-v1"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let reused_req_id = [0x42; 32];
    let phone_slot_hex = own_slot(&devices.phone);
    async fn send_custom_probe_and_grant(
        phone: &mut crate::AppClient,
        laptop: &mut crate::AppClient,
        laptop_cursor: &mut usize,
        chat: &GroupId,
        dg: &GroupId,
        relay: &ScriptedPushRelayClient,
        req_id: [u8; 32],
    ) {
        let phone_slot = slot_of(phone);
        let laptop_slot = slot_of(laptop);
        let now = phone.wall_now_seconds();
        let (probe_msg, tok) = phone
            .runtime
            .build_sibling_recovery_probe(chat, req_id, now + 60, Vec::new(), false)
            .unwrap();
        let probe_ev = phone
            .device_group_event(KIND_SIBLING_RECOVERY, probe_msg.encode().unwrap())
            .unwrap();
        let dg_pin = phone.runtime.epoch_pin(dg).unwrap();
        phone
            .send_device_group_event_at(dg, probe_ev, Some(dg_pin))
            .await
            .unwrap();
        deliver_new(laptop, relay, laptop_cursor).await;
        laptop.run_due_maintenance().await.unwrap();
        let roster = laptop.device_group_exchange().unwrap().unwrap().roster;
        let probe = match &probe_msg {
            marmot_session::SiblingRecoveryMessage::Probe(p) => p,
            _ => unreachable!(),
        };
        let eval = laptop
            .runtime
            .evaluate_sibling_recovery_probe(chat, &roster, phone_slot, probe)
            .unwrap();
        let source = match eval {
            marmot_session::SiblingRecoveryProbeEvaluation::Eligible { source, .. } => source,
            other => panic!("expected eligible probe eval, got {other:?}"),
        };
        let (kp, _kp_ref) = phone
            .runtime
            .issue_sibling_recovery_key_package(chat, &laptop_slot)
            .unwrap();
        let grant = phone
            .runtime
            .sign_sibling_recovery_grant(
                chat,
                laptop_slot,
                req_id,
                now + GRANT_TTL_SECS,
                &tok,
                &source,
                &kp,
            )
            .unwrap();
        let grant_ev = phone
            .device_group_event(KIND_SIBLING_RECOVERY, grant.encode().unwrap())
            .unwrap();
        let dg_pin2 = phone.runtime.epoch_pin(dg).unwrap();
        phone
            .send_device_group_event_at(dg, grant_ev, Some(dg_pin2))
            .await
            .unwrap();
        deliver_new(laptop, relay, laptop_cursor).await;
    }

    // Commit #1 with `reused_req_id` -> succeeds.
    send_custom_probe_and_grant(
        &mut devices.phone,
        &mut devices.laptop,
        &mut laptop_cursor,
        &chat,
        &dg,
        &devices.relay,
        reused_req_id,
    )
    .await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    assert_eq!(
        laptop_store
            .sibling_recovery_group_commit_count_in_window(
                &chat_hex,
                clock.now().0,
                COORDINATOR_GROUP_COMMIT_WINDOW_SECS,
            )
            .unwrap(),
        1
    );

    // Advance past 600 s cooldown; Commit #2 with the EXACT SAME `reused_req_id`
    // MUST increment the rolling count to 2 (never overwrite commit #1's slot!).
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);
    send_custom_probe_and_grant(
        &mut devices.phone,
        &mut devices.laptop,
        &mut laptop_cursor,
        &chat,
        &dg,
        &devices.relay,
        reused_req_id,
    )
    .await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    assert_eq!(
        laptop_store
            .sibling_recovery_group_commit_count_in_window(
                &chat_hex,
                clock.now().0,
                COORDINATOR_GROUP_COMMIT_WINDOW_SECS,
            )
            .unwrap(),
        2,
        "reusing request_id across cooldown must consume a distinct reservation slot"
    );

    // Advance past 600 s cooldown again and send a refused attempt with the
    // SAME `reused_req_id`: compensating the refused attempt must leave the 2
    // earlier commit slots completely intact!
    clock.advance_secs(COORDINATOR_COMMIT_COOLDOWN_SECS + 10);
    send_custom_probe_and_grant(
        &mut devices.phone,
        &mut devices.laptop,
        &mut laptop_cursor,
        &chat,
        &dg,
        &devices.relay,
        reused_req_id,
    )
    .await;
    devices.relay.refuse_publishes_of_kind_at(
        transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        "wss://relay.example",
        cgka_traits::TransportEndpointRejectionCategory::Invalid,
    );
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    devices.relay.stop_refusing_publishes();
    assert_eq!(
        laptop_store
            .sibling_recovery_group_commit_count_in_window(
                &chat_hex,
                clock.now().0,
                COORDINATOR_GROUP_COMMIT_WINDOW_SECS,
            )
            .unwrap(),
        2,
        "compensating a refused attempt with a reused request_id must NOT delete earlier slots"
    );

    // Part B: With count == 2 (one below cap == 3), deliver BOTH phone's and
    // tablet's Grants BEFORE laptop runs `drive_coordinator_sibling_recovery`
    // so BOTH `pending_grant_json` rows are queued concurrently. A single
    // coordinator pass must allow ONLY 1 commit (count -> 3) and atomically
    // refuse the 2nd at staging time with `group_commit_rate_cap`!
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| deliver_excluding_group(&mut tablet, &devices.relay, &mut tablet_cursor, &chat_h))
        .await;
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    boxed(|| tablet.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    // Deliver both Probes to Laptop and let Laptop send both ProbeResponses.
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    // Deliver ProbeResponses to Phone and Tablet, let settle window elapse, and
    // let BOTH send their Grants before Laptop runs maintenance.
    boxed(|| {
        deliver_excluding_group(
            &mut devices.phone,
            &devices.relay,
            &mut phone_cursor,
            &chat_h,
        )
    })
    .await;
    boxed(|| deliver_excluding_group(&mut tablet, &devices.relay, &mut tablet_cursor, &chat_h))
        .await;
    clock.advance_ms(SETTLE_WINDOW_MS + 500);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    boxed(|| tablet.run_due_maintenance()).await.unwrap();

    // Deliver BOTH Grants to Laptop at once (before staging either!).
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let tablet_slot_hex = own_slot(&tablet);
    assert!(
        laptop_store
            .sibling_recovery_coordinator_state(&chat_hex, &phone_slot_hex)
            .unwrap()
            .unwrap()
            .pending_grant_json
            .is_some()
    );
    assert!(
        laptop_store
            .sibling_recovery_coordinator_state(&chat_hex, &tablet_slot_hex)
            .unwrap()
            .unwrap()
            .pending_grant_json
            .is_some()
    );

    let stage_mark = published_count(&devices.relay);
    boxed(|| devices.laptop.run_due_maintenance())
        .await
        .unwrap();
    assert_eq!(
        count_group_events_since(&devices.relay, stage_mark, &chat_h),
        1,
        "at count=2 of cap=3, concurrent Grants must emit at most ONE RecoverMembers commit"
    );
    assert_eq!(
        laptop_store
            .sibling_recovery_group_commit_count_in_window(
                &chat_hex,
                clock.now().0,
                COORDINATOR_GROUP_COMMIT_WINDOW_SECS,
            )
            .unwrap(),
        COORDINATOR_GROUP_COMMIT_RATE_CAP
    );
    let laptop_audit =
        crate::client::recorded_v5_rows(&devices.laptop_app, "sibling_recovery_changed");
    assert!(
        laptop_audit.iter().any(|row| {
            row["event"]["stage"].as_str() == Some("refused")
                && row["event"]["outcome_reason"].as_str() == Some("group_commit_rate_cap")
        }),
        "second concurrent Grant must be refused at staging time with group_commit_rate_cap: {laptop_audit:?}"
    );
}

/// Phase 2 regression (Round 2 #2): A stale manual `AlreadyConverged` episode
/// at `(epoch, local_state_token)` MUST NOT suppress a later genuine stall at
/// that same `(epoch, local_state_token)` when `NeedsDeepRepair` parks later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_stale_manual_already_converged_does_not_suppress_later_automatic_stall() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, mut phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_hex = hex::encode(chat.as_slice());
    let chat_h = chat_h_hex(&devices.phone, &chat);

    // 1. Both devices converged at epoch E: manual resync records `AlreadyConverged`.
    boxed(|| devices.phone.request_sibling_chat_resync(&chat))
        .await
        .unwrap();
    for _ in 0..2 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    let manual_status = devices.phone.group_recovery_status(&chat).unwrap();
    assert_eq!(
        manual_status.sibling_recovery.as_ref().unwrap().trigger,
        SiblingChatRecoveryTrigger::Manual
    );
    assert_eq!(
        manual_status.sibling_recovery.as_ref().unwrap().state,
        SiblingChatRecoveryState::AlreadyConverged
    );

    // 2. Later, Bob advances chat while Phone remains partitioned at the EXACT
    //    same `(E, local_state_token)`, and Phone's epoch gap parks `NeedsDeepRepair`.
    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("later-genuine-stall"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;
    let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch;
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h.clone(),
        &chat,
        stuck_epoch.0,
        clock.now().0,
    );

    // 3. Phase 2 MUST NOT park as AlreadyConverged from the stale manual row:
    //    it must arm jitter, launch an Automatic probe, and heal Phone!
    let t0 = clock.now().0;
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let store = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let auto_state = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .expect("fresh auto_state armed despite stale manual AlreadyConverged");
    assert_eq!(auto_state.parked_reason, None);
    let due_at = auto_state.next_due_at.expect("jitter scheduled");
    clock.advance_secs(due_at - t0);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

    for _ in 0..4 {
        drive_recovery_round_partitioned(
            &mut devices.phone,
            &mut phone_cursor,
            &mut devices.laptop,
            &mut laptop_cursor,
            &devices.relay,
            &chat_h,
        )
        .await;
    }
    let healed = devices.phone.group_recovery_status(&chat).unwrap();
    let sr = healed.sibling_recovery.expect("healed status");
    assert_eq!(sr.trigger, SiblingChatRecoveryTrigger::Automatic);
    assert_eq!(sr.state, SiblingChatRecoveryState::Healed);
}

/// Phase 2 regression (Round 2 #3): Declining an `AwaitingConfirmation`
/// sibling-recovery offer — whether `Automatic` OR `Manual`, and even if a
/// crash interrupts right after `runtime.decline_group_rejoin` — durably parks
/// `sibling_recovery_auto_state` so Phase 2 never re-probes or re-offers that
/// declined `(epoch, local_state_token)`, while explicit manual resync still works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_declining_automatic_or_manual_offer_parks_auto_state_including_crash_boundary() {
    // Subcase A: Declining an Automatic AwaitingConfirmation offer parks auto_state.
    {
        let clock = ManualSessionClock::from_system_now();
        let (mut devices, _dg, _bob, chat, mut phone_cursor, mut laptop_cursor) =
            setup_linked_chat_with_bob(clock.clone()).await;
        let chat_hex = hex::encode(chat.as_slice());
        let chat_h = chat_h_hex(&devices.phone, &chat);

        boxed(|| {
            devices
                .laptop
                .update_group_profile(&chat, Some("decline-auto-v1"), None)
        })
        .await
        .unwrap();
        let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch.0;
        park_epoch_gap_needs_deep_repair(
            &devices.phone_app,
            chat_h.clone(),
            &chat,
            stuck_epoch,
            clock.now().0,
        );
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        let due_at = devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sibling_recovery_auto_state(&chat_hex)
            .unwrap()
            .unwrap()
            .next_due_at
            .unwrap();
        clock.advance_secs(due_at - clock.now().0);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        for _ in 0..3 {
            drive_recovery_round_partitioned(
                &mut devices.phone,
                &mut phone_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
        }
        let status = devices.phone.group_recovery_status(&chat).unwrap();
        assert_eq!(
            status.sibling_recovery.as_ref().unwrap().state,
            SiblingChatRecoveryState::AwaitingConfirmation
        );
        let offer_id =
            MessageId::new(hex::decode(&status.rejoin_invitations[0].welcome_id_hex).unwrap());
        devices.phone.decline_group_rejoin(&offer_id).unwrap();

        let store = devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage();
        let auto_state = store
            .sibling_recovery_auto_state(&chat_hex)
            .unwrap()
            .unwrap();
        assert_eq!(
            auto_state.parked_reason,
            Some(storage_sqlite::SiblingRecoveryAutoParkedReason::Exhausted)
        );
        assert_eq!(
            devices
                .phone
                .sibling_recovery_next_due_secs(&store)
                .unwrap(),
            None
        );

        // Survives clock advance + restart with zero automatic re-probes.
        let mark = published_count(&devices.relay);
        drop(devices.phone);
        devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
        clock.advance_secs(AUTOMATIC_RETRY_BACKOFF_MAX_SECS + 600);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        assert_eq!(published_count(&devices.relay), mark);
    }

    // Subcase B: Declining a Manual AwaitingConfirmation offer ALSO parks
    // auto_state so a parked NeedsDeepRepair at the same `(epoch, token)` does
    // not immediately re-offer it automatically.
    {
        let clock = ManualSessionClock::from_system_now();
        let (mut devices, _dg, _bob, chat, mut phone_cursor, mut laptop_cursor) =
            setup_linked_chat_with_bob(clock.clone()).await;
        let chat_h = chat_h_hex(&devices.phone, &chat);

        boxed(|| {
            devices
                .laptop
                .update_group_profile(&chat, Some("decline-manual-v1"), None)
        })
        .await
        .unwrap();
        let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch.0;
        boxed(|| devices.phone.request_sibling_chat_resync(&chat))
            .await
            .unwrap();
        for _ in 0..3 {
            drive_recovery_round_partitioned(
                &mut devices.phone,
                &mut phone_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
        }
        let status = devices.phone.group_recovery_status(&chat).unwrap();
        assert_eq!(
            status.sibling_recovery.as_ref().unwrap().trigger,
            SiblingChatRecoveryTrigger::Manual
        );
        assert_eq!(
            status.sibling_recovery.as_ref().unwrap().state,
            SiblingChatRecoveryState::AwaitingConfirmation
        );
        let offer_id =
            MessageId::new(hex::decode(&status.rejoin_invitations[0].welcome_id_hex).unwrap());
        devices.phone.decline_group_rejoin(&offer_id).unwrap();

        // Even after NeedsDeepRepair parks for the exact same `(epoch, token)`,
        // Phase 2 must stay parked and emit zero automatic probes!
        park_epoch_gap_needs_deep_repair(
            &devices.phone_app,
            chat_h,
            &chat,
            stuck_epoch,
            clock.now().0,
        );
        let mark = published_count(&devices.relay);
        clock.advance_secs(AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS + 60);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        assert_eq!(
            published_count(&devices.relay),
            mark,
            "declining a manual offer must prevent Phase 2 from auto-re-offering the same state"
        );
    }

    // Subcase C: Crash boundary — crash right after `record_sibling_recovery_decline_intent`
    // + `runtime.decline_group_rejoin`, BEFORE `decline_sibling_recovery_episode` runs.
    // On restart, episode reconciles to Failed and auto_state remains durably parked.
    {
        let clock = ManualSessionClock::from_system_now();
        let (mut devices, _dg, _bob, chat, mut phone_cursor, mut laptop_cursor) =
            setup_linked_chat_with_bob(clock.clone()).await;
        let chat_hex = hex::encode(chat.as_slice());
        let chat_h = chat_h_hex(&devices.phone, &chat);

        boxed(|| {
            devices
                .laptop
                .update_group_profile(&chat, Some("decline-crash-v1"), None)
        })
        .await
        .unwrap();
        let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch.0;
        park_epoch_gap_needs_deep_repair(
            &devices.phone_app,
            chat_h.clone(),
            &chat,
            stuck_epoch,
            clock.now().0,
        );
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        let due_at = devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sibling_recovery_auto_state(&chat_hex)
            .unwrap()
            .unwrap()
            .next_due_at
            .unwrap();
        clock.advance_secs(due_at - clock.now().0);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
        for _ in 0..3 {
            drive_recovery_round_partitioned(
                &mut devices.phone,
                &mut phone_cursor,
                &mut devices.laptop,
                &mut laptop_cursor,
                &devices.relay,
                &chat_h,
            )
            .await;
        }
        let status = devices.phone.group_recovery_status(&chat).unwrap();
        let offer_id =
            MessageId::new(hex::decode(&status.rejoin_invitations[0].welcome_id_hex).unwrap());

        // Simulate crash between `runtime.decline_group_rejoin` and
        // `decline_sibling_recovery_episode`.
        let intent = devices
            .phone
            .record_sibling_recovery_decline_intent(&chat, &offer_id)
            .unwrap();
        assert!(intent.is_some());
        devices
            .phone
            .runtime
            .decline_group_rejoin(&offer_id)
            .unwrap();
        drop(devices.phone);

        // Reopen client after simulated crash.
        devices.phone = boxed(|| devices.phone_app.client("alice")).await.unwrap();
        let mark = published_count(&devices.relay);
        clock.advance_secs(AUTOMATIC_RETRY_BACKOFF_MAX_SECS + 600);
        boxed(|| devices.phone.run_due_maintenance()).await.unwrap();

        let post_crash = devices.phone.group_recovery_status(&chat).unwrap();
        assert_eq!(
            post_crash.sibling_recovery.as_ref().unwrap().state,
            SiblingChatRecoveryState::Failed,
            "episode must reconcile out of AwaitingConfirmation after crash"
        );
        let auto_state = devices
            .phone_app
            .account_storage("alice")
            .unwrap()
            .app_storage()
            .sibling_recovery_auto_state(&chat_hex)
            .unwrap()
            .unwrap();
        assert_eq!(
            auto_state.parked_reason,
            Some(storage_sqlite::SiblingRecoveryAutoParkedReason::Exhausted)
        );
        assert_eq!(
            published_count(&devices.relay),
            mark,
            "crash during decline must never allow Phase 2 to re-probe"
        );
    }
}

/// Phase 2 regression (Round 2 #4): When `rearm_all_recovery_units`
/// (`rearm_all_epoch_gaps_tx`) unparks a gap and it later re-parks at the same
/// `(stalled_epoch, local_state_token)` with a higher `gap.ticket.revision`,
/// Phase 2 MUST preserve `attempts_used` (never rearming the A21 budget) while
/// enforcing a fresh 30–180 s jitter delay from the new park time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phase2_reparked_epoch_gap_preserves_a21_budget_and_enforces_fresh_jitter() {
    let clock = ManualSessionClock::from_system_now();
    let (mut devices, _dg, mut bob, chat, _phone_cursor, mut laptop_cursor) =
        setup_linked_chat_with_bob(clock.clone()).await;
    let chat_hex = hex::encode(chat.as_slice());
    let chat_h = chat_h_hex(&devices.phone, &chat);

    boxed(|| {
        bob.client
            .update_group_profile(&chat, Some("repark-v1"), None)
    })
    .await
    .unwrap();
    boxed(|| deliver_new(&mut devices.laptop, &devices.relay, &mut laptop_cursor)).await;

    let stuck_epoch = devices.phone.runtime.group_record(&chat).unwrap().epoch.0;
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h.clone(),
        &chat,
        stuck_epoch,
        clock.now().0,
    );
    let store = devices
        .phone_app
        .account_storage("alice")
        .unwrap()
        .app_storage();
    let rev1 = store
        .recovery_epoch_gap(chat.as_slice())
        .unwrap()
        .unwrap()
        .ticket
        .revision;

    // Arm jitter and exhaust automatic attempt #1 (laptop stays offline).
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let due_1 = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap()
        .next_due_at
        .unwrap();
    clock.advance_secs(due_1 - clock.now().0);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    clock.advance_secs(PROBE_MAX_WAIT_SECS + 1);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    let after_attempt_1 = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(after_attempt_1.attempts_used, 1);
    assert_eq!(after_attempt_1.gap_revision, rev1);
    let old_due = after_attempt_1.next_due_at.expect("retry backoff set");

    // Explicit repair rearms the epoch gap; time advances PAST `old_due` while
    // the gap is open, and then the gap re-parks with a higher revision!
    store.rearm_all_recovery_units().unwrap();
    clock.advance_secs(old_due.saturating_sub(clock.now().0) + 60);
    let t_repark = clock.now().0;
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h.clone(),
        &chat,
        stuck_epoch,
        t_repark,
    );
    let rev2 = store
        .recovery_epoch_gap(chat.as_slice())
        .unwrap()
        .unwrap()
        .ticket
        .revision;
    assert!(rev2 > rev1, "re-parked gap must advance revision");

    // Worker wakes once (`Some(0)`) to observe the new revision, preserves
    // `attempts_used == 1`, and enforces a FRESH 30–180 s jitter instead of
    // firing immediately on the stale `old_due`!
    assert_eq!(
        devices
            .phone
            .sibling_recovery_next_due_secs(&store)
            .unwrap(),
        Some(0)
    );
    let repark_mark = published_count(&devices.relay);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    assert_eq!(
        published_count(&devices.relay),
        repark_mark,
        "re-parked gap must NOT fire immediately without fresh 30-180s jitter"
    );
    let after_repark = store
        .sibling_recovery_auto_state(&chat_hex)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_repark.attempts_used, 1,
        "re-parked gap must preserve attempts_used and never rearm the A21 budget"
    );
    assert_eq!(after_repark.gap_revision, rev2);
    let fresh_due = after_repark
        .next_due_at
        .expect("fresh 30-180s jitter sampled");
    assert!(
        fresh_due >= t_repark + AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MIN_SECS
            && fresh_due <= t_repark + AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS,
        "fresh jitter {fresh_due} must lie in [{}, {}]",
        t_repark + AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MIN_SECS,
        t_repark + AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS
    );

    // Exhaust attempt #2 -> Exhausted; another re-park (rev3) must stay
    // permanently Exhausted with zero wakes and zero probes!
    clock.advance_secs(fresh_due - clock.now().0);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    clock.advance_secs(PROBE_MAX_WAIT_SECS + 1);
    boxed(|| devices.phone.run_due_maintenance()).await.unwrap();
    assert_eq!(
        store
            .sibling_recovery_auto_state(&chat_hex)
            .unwrap()
            .unwrap()
            .parked_reason,
        Some(storage_sqlite::SiblingRecoveryAutoParkedReason::Exhausted)
    );

    store.rearm_all_recovery_units().unwrap();
    park_epoch_gap_needs_deep_repair(
        &devices.phone_app,
        chat_h,
        &chat,
        stuck_epoch,
        clock.now().0,
    );
    assert_eq!(
        devices
            .phone
            .sibling_recovery_next_due_secs(&store)
            .unwrap(),
        None,
        "exhausted auto_state must never wake or rearm on another gap re-park"
    );
}

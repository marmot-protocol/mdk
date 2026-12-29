//! Multi-device integration tests for trusted device-group sibling chat healing
//! (`kind 479`, `marmot-protocol/mdk#5252`, Wave 2A Phase 1).

use super::canonical_membership::{
    deliver_events, deliver_new, published_key_package, published_primary_key_package,
};
use super::history_delivery::{local_blossom, use_blossom};
use super::*;
use crate::client::sibling_recovery::{
    COORDINATOR_COMMIT_COOLDOWN_SECS, GRANT_TTL_SECS, PROBE_MAX_WAIT_SECS, SETTLE_WINDOW_MS,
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
                settings: DeviceSettingsV1::default(),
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
        count_group_events_since(&devices.relay, commit_mark, &chat_h),
        0,
        "durable 600s coordinator cooldown must hold across restart"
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

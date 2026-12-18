//! Integration tests for durable size-driven batched invite plans (mdk#3516 PR 4).

use super::*;
use std::collections::BTreeSet;

/// A group-relay limit that admits a one-invitee Add Commit event, with or
/// without an admin grant, but not a two-invitee one. Groups here are
/// post-quantum (`0x0020`), the shipped default: a one-invitee Add is about
/// 22.5 KB of event JSON and a two-invitee one about 41 KB
/// (`tests/fixtures/pq_wire_sizes.json`).
const ONE_ADD_LIMIT: u64 = 32_000;

/// A group-relay limit that admits a two-invitee Add Commit event but not a
/// three-invitee one (about 41 KB and 60 KB at `0x0020`).
const TWO_ADD_LIMIT: u64 = 50_000;

fn app_with_limits(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    group_relays: &[&str],
    limits: &[(&str, u64)],
) -> MarmotApp {
    let deployment = MarmotDeployment {
        relay_event_limits: limits
            .iter()
            .map(|(url, max_event_bytes)| RelayEventLimit {
                relay: (*url).to_owned(),
                max_event_bytes: *max_event_bytes,
            })
            .collect(),
        ..MarmotDeployment::white_noise()
    };
    MarmotApp::with_relays_and_config(
        dir.path(),
        group_relays.iter().map(|url| (*url).to_owned()).collect(),
        MarmotAppConfig::white_noise()
            .with_deployment(deployment)
            .with_allow_loopback_relay_endpoints(true)
            .with_open_ranking_provider(None, Vec::new()),
    )
    .with_test_relay_client(relay)
}

fn app_with_directory_fetcher_and_limits(
    dir: &tempfile::TempDir,
    relay: Arc<ScriptedPushRelayClient>,
    fetcher: Arc<MemberResolutionDirectoryFetcher>,
    relays: &[&str],
    limits: &[(&str, u64)],
) -> MarmotApp {
    let mut app = app_with_limits(dir, relay.clone(), relays, limits);
    app.inner_mut().relay_plane = MarmotRelayPlane::new_with_directory_fetcher_for_test(
        Some(Duration::from_secs(120)),
        relay,
        fetcher,
        false,
    );
    app
}

async fn setup_account_with_kp(
    home: &AccountHome,
    app: &MarmotApp,
    label: &str,
    inbox_relay: &str,
) -> AccountSummary {
    let account = home.create_account(label).unwrap();
    remember_test_member_inbox(app, &account.account_id_hex, inbox_relay);
    app.client(label)
        .await
        .unwrap()
        .publish_key_package()
        .await
        .unwrap();
    account
}

fn populate_directory_fetcher_member(
    fetcher: &MemberResolutionDirectoryFetcher,
    account: &AccountSummary,
    key_package: KeyPackage,
    relay: &str,
) {
    let mut events = fetcher.events.lock().unwrap();
    events.push(member_resolution_key_package_event(account, key_package));
    events.push(NostrTransportEvent::new_unsigned(
        account.account_id_hex.clone(),
        KIND_NIP65_RELAY_LIST,
        vec![vec!["r".into(), relay.into()]],
        String::new(),
        &cgka_traits::SystemWallClock,
    ));
    events.push(NostrTransportEvent::new_unsigned(
        account.account_id_hex.clone(),
        KIND_MARMOT_INBOX_RELAY_LIST,
        vec![vec!["relay".into(), relay.into()]],
        String::new(),
        &cgka_traits::SystemWallClock,
    ));
}

/// Ingest the relay's publications since `cursor` into `client`, as the
/// group and inbox planes would deliver them, and move `cursor` past them.
pub(crate) async fn deliver_new(
    client: &mut AppClient,
    relay: &ScriptedPushRelayClient,
    cursor: &mut usize,
) {
    let events = relay.published_events.lock().unwrap().clone();
    let account = client
        .app
        .account_home()
        .account(&client.state.label)
        .unwrap();
    for event in &events[*cursor..] {
        let plane = match event.kind {
            1059 if event.tags.iter().any(|tag| {
                tag.first().is_some_and(|v| v == "p") && tag.get(1) == Some(&account.account_id_hex)
            }) =>
            {
                cgka_traits::TransportDeliveryPlane::AccountInbox
            }
            transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE => {
                cgka_traits::TransportDeliveryPlane::Group
            }
            _ => continue,
        };
        client
            .ingest_received_delivery(cgka_traits::TransportDelivery {
                account_id: MemberId::new(hex::decode(&account.account_id_hex).unwrap()),
                group_id_hint: None,
                message: event.to_transport_message().unwrap(),
                received_at: cgka_traits::Timestamp(crate::unix_now_seconds()),
                source: cgka_traits::TransportDeliverySource {
                    transport: cgka_traits::transport::TransportSource("nostr".into()),
                    plane,
                    endpoint: None,
                    subscription_id: None,
                    wire: None,
                },
            })
            .await
            .unwrap();
    }
    *cursor = events.len();
}

async fn deliver_and_join(
    app: &MarmotApp,
    label: &str,
    relay: &ScriptedPushRelayClient,
    group: &GroupId,
) {
    let mut client = app.client(label).await.unwrap();
    let mut cursor = 0;
    deliver_new(&mut client, relay, &mut cursor).await;
    client.sync().await.unwrap();
    client.accept_group_invite(group).unwrap();
    assert!(
        client
            .members(group)
            .unwrap()
            .iter()
            .any(|m| m.member_id_hex
                == client
                    .app
                    .account_home()
                    .account(label)
                    .unwrap()
                    .account_id_hex),
        "{label} should have joined group after accept"
    );
}

fn signed_key_package_deletion(
    app: &MarmotApp,
    account: &AccountSummary,
    kp_event_id: &str,
    created_at: u64,
) -> NostrTransportEvent {
    let event = EventBuilder::new(Kind::from(5), "")
        .tags([
            Tag::parse(vec!["e".to_owned(), kp_event_id.to_owned()]).unwrap(),
            Tag::parse(vec!["k".to_owned(), KIND_MARMOT_KEY_PACKAGE.to_string()]).unwrap(),
        ])
        .custom_created_at(NostrTimestamp::from_secs(created_at))
        .finalize(
            &app.account_home()
                .load_signing_keys(&account.label)
                .unwrap(),
        )
        .unwrap();
    NostrTransportEvent::from_nostr_event(&event).unwrap()
}

fn published_commit_event_ids(relay: &ScriptedPushRelayClient) -> Vec<String> {
    relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .map(|event| event.id.clone())
        .collect()
}

fn attempted_commit_event_ids(relay: &ScriptedPushRelayClient) -> Vec<String> {
    relay
        .attempted_events()
        .into_iter()
        .filter(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .map(|event| event.id)
        .collect()
}

/// Normal small invites fit in one Add Commit and take the direct fast path
/// without inserting an `app_invite_plans` row in SQLite.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_commit_fast_path_creates_no_invite_plan_row() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(&dir, relay.clone(), &["wss://relay.example"], &[]);
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://relay.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://relay.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("fast-path", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let res = alice
        .invite_members(
            &group,
            &[bob.account_id_hex.as_str(), carol.account_id_hex.as_str()],
        )
        .await
        .unwrap();
    assert_eq!(
        res.operation.unwrap().accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    assert!(
        alice.invite_plans(Some(&group)).unwrap().is_empty(),
        "fast path must not persist an app_invite_plans row"
    );
    assert!(alice.invite_plans(None).unwrap().is_empty());
    assert_eq!(published_commit_event_ids(&relay).len(), 1);

    deliver_and_join(&app, "bob", &relay, &group).await;
    deliver_and_join(&app, "carol", &relay, &group).await;
}

/// Large or size-constrained invites split cleanly into sequential inline Add
/// Commits, persist the plan in SQLite, co-locate `initial_admins` with the
/// batch that adds them, and complete cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_invite_splits_sequentially_and_colocates_initial_admins() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acct = home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    // ONE_ADD_LIMIT on the group relay admits 1-member Add Commits (with optional
    // admin grant) while splitting 4 invitees into multiple sequential batches.
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", ONE_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;
    let erin = setup_account_with_kp(&home, &app, "erin", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("batched", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    let result = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
                erin.account_id_hex.as_str(),
            ],
            &[carol.account_id_hex.as_str(), erin.account_id_hex.as_str()],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();

    let summary = result.result.operation.expect("batched invite operation");
    let direct_plan = result
        .plan
        .expect("batched invite must return durable plan");
    assert_eq!(
        summary.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    assert!(
        summary.published >= 2,
        "expected multiple sequential batches, got {}",
        summary.published
    );
    assert_eq!(published_commit_event_ids(&relay).len(), summary.published);

    let plans = alice.invite_plans(Some(&group)).unwrap();
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].plan_id, direct_plan.plan_id);
    let plan = &plans[0];
    assert_eq!(plan.status, AppInvitePlanStatus::Completed);
    assert!(plan.in_flight.is_none());
    assert!(plan.pending_batches.is_empty());
    assert_eq!(plan.members.len(), 4);
    let mut distinct_commits = BTreeSet::new();
    for member in &plan.members {
        match &member.status {
            AppInvitePlanMemberStatus::Confirmed { commit_id_hex } => {
                distinct_commits.insert(commit_id_hex.clone());
            }
            other => panic!("unexpected member status: {other:?}"),
        }
    }
    assert!(distinct_commits.len() >= 2);
    assert!(plan.members[1].initial_admin);
    assert!(plan.members[3].initial_admin);

    // Every invitee joins and the promoted initial admins hold admin authority.
    for label in ["bob", "carol", "dave", "erin"] {
        deliver_and_join(&app, label, &relay, &group).await;
    }
    let admins: BTreeSet<[u8; 32]> = alice
        .runtime
        .admin_pubkeys(&group)
        .unwrap()
        .into_iter()
        .collect();
    let expected_admins: BTreeSet<[u8; 32]> = [
        alice_acct.account_id_hex.as_str(),
        carol.account_id_hex.as_str(),
        erin.account_id_hex.as_str(),
    ]
    .into_iter()
    .map(|hex_id| hex::decode(hex_id).unwrap().try_into().unwrap())
    .collect();
    assert_eq!(admins, expected_admins);
}

/// If publishing a batch leaves relay completion uncertain (`CompletionUnknown`),
/// the plan holds on that in-flight commit, refuses to stage subsequent
/// batches even across maintenance ticks, and resumes once confirmed without
/// creating duplicate Add Commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncertain_publish_holds_in_flight_and_resumes_without_duplicate_commits() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", ONE_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("uncertain-hold", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    relay.fail_publishes_as_possibly_exposed();
    let initial = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    let summary = initial.result.operation.unwrap();
    assert_eq!(
        summary.accept_disposition,
        cgka_traits::SendAcceptDisposition::CompletionUnknown
    );
    assert_eq!(summary.published, 0);

    let held_plan = alice.invite_plans(Some(&group)).unwrap().pop().unwrap();
    assert_eq!(held_plan.status, AppInvitePlanStatus::Active);
    let in_flight = held_plan.in_flight.expect("batch 1 must be in flight");
    assert_eq!(in_flight.state, AppInvitePlanInFlightState::Publishing);
    let held_commit_id = in_flight.commit_id_hex.expect("exact commit id persisted");
    assert!(!held_plan.pending_batches.is_empty());
    assert_eq!(attempted_commit_event_ids(&relay).len(), 1);

    // Running maintenance or convergence while relay still leaves completion
    // uncertain must keep holding batch 1 and never stage batch 2.
    alice.note_connectivity_restored().unwrap();
    let _ = alice.advance_convergence_after_runtime_sync(&group).await;
    alice.run_due_maintenance().await.unwrap();
    let still_held = alice.invite_plan(&held_plan.plan_id).unwrap().unwrap();
    assert_eq!(still_held.status, AppInvitePlanStatus::Active);
    assert_eq!(
        still_held
            .in_flight
            .as_ref()
            .unwrap()
            .commit_id_hex
            .as_deref(),
        Some(held_commit_id.as_str())
    );
    let distinct_while_uncertain: BTreeSet<String> =
        attempted_commit_event_ids(&relay).into_iter().collect();
    assert_eq!(
        distinct_while_uncertain,
        BTreeSet::from([held_commit_id.clone()]),
        "must not mint a duplicate Add Commit while batch 1 is uncertain"
    );

    // Restore connectivity: pending fanout confirms batch 1 and convergence +
    // maintenance stage and complete the remaining batch(es) cleanly.
    relay.allow_publishes();
    alice.note_connectivity_restored().unwrap();
    alice
        .advance_convergence_after_runtime_sync(&group)
        .await
        .unwrap();
    for _ in 0..2 {
        if alice
            .invite_plan(&held_plan.plan_id)
            .unwrap()
            .unwrap()
            .status
            == AppInvitePlanStatus::Completed
        {
            break;
        }
        alice.run_due_maintenance().await.unwrap();
    }

    let finished = alice.invite_plan(&held_plan.plan_id).unwrap().unwrap();
    assert_eq!(finished.status, AppInvitePlanStatus::Completed);
    assert_eq!(finished.held_reason, None);
    assert!(finished.in_flight.is_none());
    assert!(finished.pending_batches.is_empty());

    let commit_ids = published_commit_event_ids(&relay);
    let unique_commits: BTreeSet<String> = commit_ids.iter().cloned().collect();
    assert_eq!(
        commit_ids.len(),
        unique_commits.len(),
        "no duplicate commits"
    );
    assert!(unique_commits.contains(&held_commit_id));
    assert!(unique_commits.len() >= 2);

    for label in ["bob", "carol", "dave"] {
        deliver_and_join(&app, label, &relay, &group).await;
    }
}

/// Crash/reopen between batch 1 confirmation and batch 2, including the torn
/// case where `MessageState::Processed` landed in SQLite before the plan row
/// cleared batch 1's `in_flight` state, reconciles cleanly on reopen without
/// re-adding confirmed members.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crash_and_restart_between_batches_and_torn_post_confirm_reconcile() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", TWO_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;
    let erin = setup_account_with_kp(&home, &app, "erin", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("crash-reopen", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    // Batch 1 (bob, carol) Commit + 2 Welcomes succeed; Batch 2 Commit fails cleanly.
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    let partial = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
                erin.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    assert_eq!(partial.result.operation.unwrap().published, 1);

    let storage = app.account_storage("alice").unwrap().app_storage();
    let mut stored = storage
        .list_invite_plans_for_group(&hex::encode(group.as_slice()))
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(
        stored.status,
        storage_sqlite::StoredInvitePlanStatus::Active
    );
    assert!(
        stored.in_flight.is_none(),
        "rolled-back batch 2 must clear in_flight"
    );
    assert!(
        !stored.pending_batches.is_empty(),
        "batch 2 must remain in pending_batches"
    );
    let batch1_cid = match &stored.members[0].status {
        storage_sqlite::StoredInvitePlanMemberStatus::Confirmed { commit_id_hex } => {
            commit_id_hex.clone()
        }
        other => panic!("expected bob confirmed in batch 1, got {other:?}"),
    };

    // Simulate torn crash: MLS/engine already committed `batch1_cid` as
    // Processed, while `app_invite_plans` still shows batch 1 Publishing.
    stored.in_flight = Some(storage_sqlite::StoredInvitePlanInFlight {
        batch_seq: 1,
        state: storage_sqlite::StoredInvitePlanInFlightState::Publishing,
        tree_mode: storage_sqlite::StoredInviteTreeMode::Inline,
        commit_id_hex: Some(batch1_cid.clone()),
        members: vec![bob.account_id_hex.clone(), carol.account_id_hex.clone()],
        initial_admins: Vec::new(),
    });
    stored.members[0].status = storage_sqlite::StoredInvitePlanMemberStatus::InFlight;
    stored.members[1].status = storage_sqlite::StoredInvitePlanMemberStatus::InFlight;
    stored.next_attempt_at_ms = 0;
    storage.save_invite_plan(&stored).unwrap();
    let plan_id = stored.plan_id.clone();

    drop(storage);
    drop(alice);
    app.close_storage().unwrap();
    drop(app);

    let reopened_app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", TWO_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let mut reopened_alice = reopened_app.client("alice").await.unwrap();
    reopened_alice.run_due_maintenance().await.unwrap();

    let completed = reopened_alice.invite_plan(&plan_id).unwrap().unwrap();
    assert_eq!(completed.status, AppInvitePlanStatus::Completed);
    assert_eq!(
        completed.members[0].status,
        AppInvitePlanMemberStatus::Confirmed {
            commit_id_hex: batch1_cid.clone(),
        }
    );
    assert_eq!(
        completed.members[1].status,
        AppInvitePlanMemberStatus::Confirmed {
            commit_id_hex: batch1_cid.clone(),
        }
    );
    assert_eq!(published_commit_event_ids(&relay).len(), 2);

    for label in ["bob", "carol", "dave", "erin"] {
        deliver_and_join(&reopened_app, label, &relay, &group).await;
    }
}

/// If the inviter loses group admin authority between batches, pre-batch
/// recheck keeps already-confirmed invitees intact and fails remaining
/// unconfirmed invitees with typed `NotGroupAdmin`.
#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_admin_before_batch_two_fails_remaining_invitees_typed() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acct = home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", TWO_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let zoe = setup_account_with_kp(&home, &app, "zoe", "wss://inbox.example").await;
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;
    let erin = setup_account_with_kp(&home, &app, "erin", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group_with_options(
            "demote-mid-plan",
            &[zoe.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                initial_admins: vec![zoe.account_id_hex.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .unwrap();

    let mut zoe_client = app.client("zoe").await.unwrap();
    let mut zoe_cursor = 0;
    let mut alice_cursor = relay.published_events.lock().unwrap().len();
    deliver_new(&mut zoe_client, &relay, &mut zoe_cursor).await;
    zoe_client.sync().await.unwrap();
    zoe_client.accept_group_invite(&group).unwrap();

    // Batch 1 (bob, carol) succeeds; batch 2 (dave, erin) Commit fails cleanly.
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    let partial = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
                erin.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    assert_eq!(partial.result.operation.unwrap().published, 1);
    let after_partial = alice.invite_plans(Some(&group)).unwrap().pop().unwrap();
    assert!(after_partial.in_flight.is_none());
    assert!(!after_partial.pending_batches.is_empty());
    let commits_after_batch1 = published_commit_event_ids(&relay).len();

    // Zoe catches up, demotes Alice, and Alice observes her demotion.
    deliver_new(&mut zoe_client, &relay, &mut zoe_cursor).await;
    zoe_client.sync().await.unwrap();
    zoe_client
        .demote_admin(&group, &alice_acct.account_id_hex)
        .await
        .unwrap();
    let commits_after_demote = published_commit_event_ids(&relay).len();
    assert_eq!(commits_after_demote, commits_after_batch1 + 1);

    deliver_new(&mut alice, &relay, &mut alice_cursor).await;
    alice.sync().await.unwrap();
    alice.note_connectivity_restored().unwrap();
    alice.run_due_maintenance().await.unwrap();

    let plan = alice.invite_plans(Some(&group)).unwrap().pop().unwrap();
    assert_eq!(plan.status, AppInvitePlanStatus::CompletedWithFailures);
    assert_eq!(
        plan.terminal_failure_kind.as_deref(),
        Some("not_group_admin")
    );
    assert!(matches!(
        plan.members[0].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert!(matches!(
        plan.members[1].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert_eq!(
        plan.members[2].status,
        AppInvitePlanMemberStatus::Failed(AppInvitePlanMemberFailure::NotGroupAdmin)
    );
    assert_eq!(
        plan.members[3].status,
        AppInvitePlanMemberStatus::Failed(AppInvitePlanMemberFailure::NotGroupAdmin)
    );
    assert_eq!(
        published_commit_event_ids(&relay).len(),
        commits_after_demote,
        "must not attempt batch 2 after losing admin authority"
    );
}

/// If a pending batch invitee already joined through another admin between
/// batches, pre-batch recheck marks them `AlreadyMember` without re-adding them
/// while still adding remaining valid targets in the plan.
#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn already_joined_invitee_skipped_on_pre_batch_recheck() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", TWO_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let zoe = setup_account_with_kp(&home, &app, "zoe", "wss://inbox.example").await;
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;
    let erin = setup_account_with_kp(&home, &app, "erin", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group_with_options(
            "concurrent-join",
            &[zoe.account_id_hex.as_str()],
            crate::AppCreateGroupOptions {
                initial_admins: vec![zoe.account_id_hex.clone()],
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .operation
        .unwrap();

    let mut zoe_client = app.client("zoe").await.unwrap();
    let mut zoe_cursor = 0;
    let mut alice_cursor = relay.published_events.lock().unwrap().len();
    deliver_new(&mut zoe_client, &relay, &mut zoe_cursor).await;
    zoe_client.sync().await.unwrap();
    zoe_client.accept_group_invite(&group).unwrap();

    // Batch 1 (bob, carol) succeeds; batch 2 fails cleanly so dave & erin stay pending.
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
                erin.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    let after_partial = alice.invite_plans(Some(&group)).unwrap().pop().unwrap();
    assert!(after_partial.in_flight.is_none());
    assert!(!after_partial.pending_batches.is_empty());

    // Zoe catches up and directly invites dave.
    deliver_new(&mut zoe_client, &relay, &mut zoe_cursor).await;
    zoe_client.sync().await.unwrap();
    zoe_client
        .invite_members(&group, &[dave.account_id_hex.as_str()])
        .await
        .unwrap();

    // Alice observes Zoe's commit adding dave, then resumes her plan.
    deliver_new(&mut alice, &relay, &mut alice_cursor).await;
    alice.sync().await.unwrap();
    alice.note_connectivity_restored().unwrap();
    alice.run_due_maintenance().await.unwrap();

    let plan = alice.invite_plans(Some(&group)).unwrap().pop().unwrap();
    assert_eq!(plan.status, AppInvitePlanStatus::Completed);
    assert!(matches!(
        plan.members[0].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert!(matches!(
        plan.members[1].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert_eq!(
        plan.members[2].status,
        AppInvitePlanMemberStatus::AlreadyMember
    );
    assert!(matches!(
        plan.members[3].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    deliver_and_join(&app, "erin", &relay, &group).await;
}

/// If a later batch's invitee loses a valid KeyPackage between batches,
/// pre-batch recheck records a typed per-invitee failure for that account
/// while still adding remaining valid targets cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_package_missing_on_pre_batch_recheck_fails_only_that_invitee() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let fetcher = Arc::new(MemberResolutionDirectoryFetcher::default());
    let app = app_with_directory_fetcher_and_limits(
        &dir,
        relay.clone(),
        fetcher.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", TWO_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("kp-recheck", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    // Each invitee's directory KeyPackage is in the chat's suite.
    let suite = alice.runtime.group_ciphersuite_id(&group).unwrap();
    let bob = home.create_account("bob").unwrap();
    let carol = home.create_account("carol").unwrap();
    let dave = home.create_account("dave").unwrap();
    let erin = home.create_account("erin").unwrap();
    for acct in [&bob, &carol, &dave, &erin] {
        let kp = fresh_key_package_for_account_in_suite(&app, acct, suite);
        populate_directory_fetcher_member(&fetcher, acct, kp, "wss://inbox.example");
    }

    // Batch 1 (bob, carol) succeeds; batch 2 fails cleanly before confirm.
    relay.reject_nth_publish_of_kind(transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE, 2);
    alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
                erin.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    let after_partial = alice.invite_plans(Some(&group)).unwrap().pop().unwrap();
    assert!(after_partial.in_flight.is_none());
    assert!(!after_partial.pending_batches.is_empty());

    // Dave withdraws her published KeyPackage from relays before batch 2 runs.
    let dave_kp_event_id = fetcher
        .events
        .lock()
        .unwrap()
        .iter()
        .find(|event| event.kind == KIND_MARMOT_KEY_PACKAGE && event.pubkey == dave.account_id_hex)
        .expect("dave key package event")
        .id
        .clone();
    {
        let mut events = fetcher.events.lock().unwrap();
        events.retain(|event| {
            !(event.kind == KIND_MARMOT_KEY_PACKAGE && event.pubkey == dave.account_id_hex)
        });
        events.push(signed_key_package_deletion(
            &app,
            &dave,
            &dave_kp_event_id,
            crate::unix_now_seconds().saturating_add(1),
        ));
    }

    alice.note_connectivity_restored().unwrap();
    alice.run_due_maintenance().await.unwrap();

    let plan = alice.invite_plans(Some(&group)).unwrap().pop().unwrap();
    assert_eq!(plan.status, AppInvitePlanStatus::CompletedWithFailures);
    assert!(matches!(
        plan.members[0].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert!(matches!(
        plan.members[1].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert_eq!(
        plan.members[2].status,
        AppInvitePlanMemberStatus::Failed(AppInvitePlanMemberFailure::MissingKeyPackage)
    );
    assert!(matches!(
        plan.members[3].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
}

/// Legacy `invite_members` refuses mixed-limit invites atomically without
/// partial execution, while `invite_members_with_plan` isolates an oversized
/// singleton, records a typed `EventTooLarge` refusal on that invitee, and
/// completes valid invitees in the same invite.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_oversized_invitee_refused_typed_without_blocking_valid_invitees() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    let alice_acct = home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://tiny-inbox.example", 200),
            ("wss://open.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://open.example").await;
    let tiny = setup_account_with_kp(&home, &app, "tiny", "wss://tiny-inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://open.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("mixed-limits", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    // Legacy `invite_members` cannot return per-invitee execution failures or a
    // plan handle, so mixed-limit invites refuse atomically with zero commits.
    let legacy_err = alice
        .invite_members(
            &group,
            &[
                bob.account_id_hex.as_str(),
                tiny.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
            ],
        )
        .await
        .unwrap_err();
    // The inline Welcome does not fit Tiny's 200-byte inbox, so the invite
    // tries a referenced tree; that smaller Welcome does not fit either.
    assert!(matches!(
        legacy_err,
        AppError::EventTooLarge {
            artifact: OversizedArtifact::Welcome,
            size_class: EventSizeClass::Under64Kib,
        }
    ));
    assert!(alice.invite_plans(Some(&group)).unwrap().is_empty());
    assert_eq!(published_commit_event_ids(&relay).len(), 0);
    assert_eq!(
        alice
            .members(&group)
            .unwrap()
            .into_iter()
            .map(|m| m.member_id_hex)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([alice_acct.account_id_hex.clone()])
    );

    let outcome = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                tiny.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.result.operation.unwrap().accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );

    let plan = outcome.plan.expect("mixed-limit plan returned directly");
    assert_eq!(plan.status, AppInvitePlanStatus::CompletedWithFailures);
    assert_eq!(plan.held_reason, None);
    assert!(matches!(
        plan.members[0].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert_eq!(
        plan.members[1].status,
        AppInvitePlanMemberStatus::Failed(AppInvitePlanMemberFailure::EventTooLarge {
            artifact: OversizedArtifact::Welcome,
            size_class: EventSizeClass::Under64Kib,
        })
    );
    assert!(matches!(
        plan.members[2].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));

    let roster: BTreeSet<String> = alice
        .members(&group)
        .unwrap()
        .into_iter()
        .map(|member| member.member_id_hex)
        .collect();
    assert_eq!(
        roster,
        BTreeSet::from([
            alice_acct.account_id_hex,
            bob.account_id_hex,
            carol.account_id_hex,
        ])
    );

    deliver_and_join(&app, "bob", &relay, &group).await;
    deliver_and_join(&app, "carol", &relay, &group).await;
}

/// When a multi-relay batch 1 Commit confirms on one relay while another group
/// relay permanently refuses it, `ensure_group_change_admitted` gates batch 2
/// (`GroupCommitUndelivered`) across maintenance attempts until
/// `acknowledge_group_commit_undelivered` is called, then completes batch 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undelivered_commit_refusal_gates_batch_two_until_acknowledged() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay-a.example", "wss://relay-b.example"],
        &[
            ("wss://relay-a.example", TWO_ADD_LIMIT),
            ("wss://relay-b.example", TWO_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;
    let erin = setup_account_with_kp(&home, &app, "erin", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    alice.commit_delivery_gate_grace_secs = 0;
    let group = alice
        .create_group("undelivered-gate", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    // Relay B permanently refuses group commits while Relay A still accepts.
    relay.refuse_publishes_of_kind_at(
        transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE,
        "wss://relay-b.example",
        cgka_traits::TransportEndpointRejectionCategory::Restricted,
    );

    let initial = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
                erin.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    let summary = initial.result.operation.unwrap();
    assert_eq!(summary.published, 1);
    assert_eq!(
        summary.accept_disposition,
        cgka_traits::SendAcceptDisposition::AcceptedPending
    );

    let held_plan = initial.plan.expect("durable plan returned");
    assert_eq!(held_plan.status, AppInvitePlanStatus::Active);
    assert_eq!(
        held_plan.held_reason,
        Some(AppInvitePlanHoldReason::GroupCommitUndelivered)
    );
    assert!(held_plan.in_flight.is_none());
    assert!(!held_plan.pending_batches.is_empty());
    assert!(matches!(
        held_plan.members[0].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert!(matches!(
        held_plan.members[1].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert_eq!(
        held_plan.members[2].status,
        AppInvitePlanMemberStatus::Pending
    );
    assert_eq!(
        held_plan.members[3].status,
        AppInvitePlanMemberStatus::Pending
    );

    let commits_after_b1 = published_commit_event_ids(&relay).len();

    // Maintenance must remain blocked until the undelivered/refused commit is acknowledged.
    alice.note_connectivity_restored().unwrap();
    alice.run_due_maintenance().await.unwrap();
    assert_eq!(
        published_commit_event_ids(&relay).len(),
        commits_after_b1,
        "batch 2 must remain gated before acknowledge_group_commit_undelivered"
    );
    assert_eq!(
        alice
            .invite_plan(&held_plan.plan_id)
            .unwrap()
            .unwrap()
            .status,
        AppInvitePlanStatus::Active
    );

    // Acknowledge the batch-1 refusal; maintenance wakes and completes remaining batch(es).
    for _ in 0..3 {
        if alice
            .invite_plan(&held_plan.plan_id)
            .unwrap()
            .unwrap()
            .status
            == AppInvitePlanStatus::Completed
        {
            break;
        }
        assert!(
            alice.acknowledge_group_commit_undelivered(&group).unwrap(),
            "refused batch commit must require acknowledgement before next batch"
        );
        alice.run_due_maintenance().await.unwrap();
    }

    let finished = alice.invite_plan(&held_plan.plan_id).unwrap().unwrap();
    assert_eq!(finished.status, AppInvitePlanStatus::Completed);
    assert_eq!(finished.held_reason, None);
    for label in ["bob", "carol", "dave", "erin"] {
        deliver_and_join(&app, label, &relay, &group).await;
    }
}

/// Conservative size estimates must only guide batch splitting, never pre-refuse
/// an invitee: when the true serialized Commit fits a tight limit below the
/// conservative estimate, the singleton batch is still attempted and admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conservative_estimate_above_limit_still_attempts_and_admits_fitting_singleton() {
    // 1. Measure actual 1-member inline Commit size vs conservative estimate.
    let probe_dir = tempfile::tempdir().unwrap();
    let probe_home = AccountHome::open(probe_dir.path());
    probe_home.create_account("alice").unwrap();
    let probe_relay = Arc::new(ScriptedPushRelayClient::default());
    let probe_app = app_with_limits(
        &probe_dir,
        probe_relay.clone(),
        &["wss://probe-relay.example"],
        &[
            ("wss://probe-relay.example", 262_144),
            ("wss://probe-inbox.example", 262_144),
        ],
    );
    let probe_bob =
        setup_account_with_kp(&probe_home, &probe_app, "bob", "wss://probe-inbox.example").await;
    let mut probe_alice = probe_app.client("alice").await.unwrap();
    let probe_group = probe_alice
        .create_group("probe", &[])
        .await
        .unwrap()
        .operation
        .unwrap();
    let requirements = probe_alice
        .runtime
        .invite_key_package_requirements(&probe_group)
        .unwrap();
    let probe_kp_len = probe_app
        .directory()
        .resolve_compatible_member_key_packages(
            vec![probe_bob.account_id_hex.clone()],
            &requirements,
            nostr_directory::MemberResolutionPurpose::Commit,
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap()
        .key_packages[0]
        .bytes
        .len();
    probe_alice
        .invite_members_with_plan(
            &probe_group,
            &[probe_bob.account_id_hex.as_str()],
            // With the admin grant `tight`'s Commit carries. In a post-quantum
            // (`0x0020`) group that is the larger of the two one-member
            // shapes: an Add without it carries no UpdatePath, so the limit
            // below admits `carol`'s Commit too.
            &[probe_bob.account_id_hex.as_str()],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    let measured_commit_bytes = probe_relay
        .published_events
        .lock()
        .unwrap()
        .iter()
        .rfind(|event| event.kind == transport_nostr_peeler::KIND_MARMOT_GROUP_MESSAGE)
        .map(|event| serde_json::to_vec(event).unwrap().len())
        .expect("published group Commit event");
    // The model production sizes this group's Commit with.
    let model = crate::client::invite_plans::InviteSizeModel::for_ciphersuite(
        probe_alice
            .runtime
            .group_ciphersuite_id(&probe_group)
            .unwrap(),
    );
    let estimated_commit_bytes = crate::client::invite_plans::estimate_add_commit_json_bytes(
        model,
        1,
        1,
        &[probe_kp_len],
        true,
    );
    assert!(
        measured_commit_bytes + 64 < estimated_commit_bytes,
        "expected conservative Commit estimate ({estimated_commit_bytes}) to exceed measured event bytes ({measured_commit_bytes}) for {model:?}"
    );
    let tight_group_limit =
        u64::try_from(measured_commit_bytes + (estimated_commit_bytes - measured_commit_bytes) / 2)
            .unwrap();

    // 2. Invite `[tight, carol]` where the group relay limit is strictly below
    // the conservative Commit estimate yet safely above the true Commit size.
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", tight_group_limit),
            ("wss://inbox.example", 262_144),
        ],
    );
    let tight = setup_account_with_kp(&home, &app, "tight", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("probe", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    let outcome = alice
        .invite_members_with_plan(
            &group,
            &[tight.account_id_hex.as_str(), carol.account_id_hex.as_str()],
            &[tight.account_id_hex.as_str()],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    let summary = outcome.result.operation.unwrap();
    assert_eq!(
        summary.accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    assert_eq!(summary.published, 2);

    let plan = outcome.plan.expect("isolated tight singleton creates plan");
    assert_eq!(plan.status, AppInvitePlanStatus::Completed);
    assert!(matches!(
        plan.members[0].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert!(matches!(
        plan.members[1].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));

    deliver_and_join(&app, "tight", &relay, &group).await;
    deliver_and_join(&app, "carol", &relay, &group).await;
}

/// While batch 1 of an active plan remains unresolved (`CompletionUnknown`),
/// a follow-up single-member invite queues cleanly as a second durable plan
/// behind the active plan instead of failing with `GroupCommitPending`, and
/// both finish in order once relay delivery recovers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_member_invite_queues_behind_unresolved_active_plan() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", ONE_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;
    let erin = setup_account_with_kp(&home, &app, "erin", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("queue-behind-unresolved", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    relay.fail_publishes_as_possibly_exposed();
    let first = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    assert_eq!(
        first.result.operation.as_ref().unwrap().accept_disposition,
        cgka_traits::SendAcceptDisposition::CompletionUnknown
    );
    let first_plan = first.plan.expect("first plan persisted");

    // Second single-member invite arrives while batch 1's commit is still unresolved.
    let second = alice
        .invite_members_with_plan(
            &group,
            &[erin.account_id_hex.as_str()],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .expect("follow-up invite must queue behind unresolved active plan");
    let second_summary = second.result.operation.unwrap();
    assert_eq!(second_summary.published, 0);
    assert_eq!(
        second_summary.accept_disposition,
        cgka_traits::SendAcceptDisposition::AcceptedPending
    );
    let queued_plan = second.plan.expect("queued plan returned");
    assert_ne!(queued_plan.plan_id, first_plan.plan_id);
    assert_eq!(queued_plan.status, AppInvitePlanStatus::Active);
    assert!(queued_plan.in_flight.is_none());

    relay.allow_publishes();
    alice.note_connectivity_restored().unwrap();
    alice
        .advance_convergence_after_runtime_sync(&group)
        .await
        .unwrap();
    for _ in 0..4 {
        let p1_done = alice
            .invite_plan(&first_plan.plan_id)
            .unwrap()
            .unwrap()
            .status
            == AppInvitePlanStatus::Completed;
        let p2_done = alice
            .invite_plan(&queued_plan.plan_id)
            .unwrap()
            .unwrap()
            .status
            == AppInvitePlanStatus::Completed;
        if p1_done && p2_done {
            break;
        }
        alice.run_due_maintenance().await.unwrap();
    }

    assert_eq!(
        alice
            .invite_plan(&first_plan.plan_id)
            .unwrap()
            .unwrap()
            .status,
        AppInvitePlanStatus::Completed
    );
    assert_eq!(
        alice
            .invite_plan(&queued_plan.plan_id)
            .unwrap()
            .unwrap()
            .status,
        AppInvitePlanStatus::Completed
    );
    for label in ["bob", "carol", "dave", "erin"] {
        deliver_and_join(&app, label, &relay, &group).await;
    }
}

/// If a local error occurs after batch 1 has already been canonically
/// confirmed, `invite_members_with_plan` must NOT return `Err` (which would hide
/// canonical changes); instead it returns `Ok` with `AcceptedPending` and the
/// persisted plan, and background maintenance completes the remaining batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_batch_one_local_error_returns_ok_pending_and_resumes_batch_two() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", TWO_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;
    let erin = setup_account_with_kp(&home, &app, "erin", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("post-batch1-error", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    alice.test_fail_invite_plan_pre_batch_at_confirmed = Some(1);
    let outcome = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
                erin.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .expect("canonical batch 1 must return Ok(AcceptedPending) despite batch 2 setup error");
    let summary = outcome.result.operation.unwrap();
    assert_eq!(summary.published, 1);
    assert_eq!(
        summary.accept_disposition,
        cgka_traits::SendAcceptDisposition::AcceptedPending
    );

    let plan = outcome.plan.expect("durable plan returned");
    assert_eq!(plan.status, AppInvitePlanStatus::Active);
    assert!(plan.in_flight.is_none());
    assert!(!plan.pending_batches.is_empty());
    assert!(matches!(
        plan.members[0].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert!(matches!(
        plan.members[1].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    assert_eq!(plan.members[2].status, AppInvitePlanMemberStatus::Pending);
    assert_eq!(plan.members[3].status, AppInvitePlanMemberStatus::Pending);

    alice.note_connectivity_restored().unwrap();
    alice.run_due_maintenance().await.unwrap();

    let finished = alice.invite_plan(&plan.plan_id).unwrap().unwrap();
    assert_eq!(finished.status, AppInvitePlanStatus::Completed);
    for label in ["bob", "carol", "dave", "erin"] {
        deliver_and_join(&app, label, &relay, &group).await;
    }
}

/// Repeating non-typed stage/publish errors hit `MAX_STAGE_OR_PUBLISH_RETRIES`,
/// mark that batch's members `StageFailed`, finish remaining batches, and unblock
/// queued follow-up plans on the same group instead of starving forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeating_non_typed_stage_error_caps_retries_and_unblocks_queued_follow_up_plan() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", ONE_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("retry-cap", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    // Inject repeating non-typed stage error for `bob` in batch 1 (`[bob, carol]`);
    // after `MAX_STAGE_OR_PUBLISH_RETRIES`, batch 1 fails typed as `StageFailed`,
    // batch 2 (`erin`) completes, and queued Plan 2 (`dave`) wakes and completes.
    let erin = setup_account_with_kp(&home, &app, "erin", "wss://inbox.example").await;
    alice.test_fail_invite_plan_stage_for_account_hex = Some(bob.account_id_hex.clone());

    let p1 = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                erin.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .expect("attempt 1 backs off cleanly")
        .plan
        .expect("durable plan 1 persisted");
    assert_eq!(p1.status, AppInvitePlanStatus::Active);
    assert_eq!(p1.retry_attempts, 1);

    // Queue follow-up Plan 2 for `dave` while Plan 1 is in backoff.
    let p2 = alice
        .invite_members_with_plan(
            &group,
            &[dave.account_id_hex.as_str()],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .expect("follow-up plan queues behind Plan 1")
        .plan
        .expect("durable queued plan 2 persisted");
    assert_eq!(p2.status, AppInvitePlanStatus::Active);

    // Drive retries 2..=5: on attempt 5, Plan 1 fails the stuck batch typed
    // (`StageFailed`), advances batch 2 (`erin`) to Confirmed, and wakes Plan 2.
    for _ in 0..5 {
        alice.note_connectivity_restored().unwrap();
        alice.run_due_maintenance().await.unwrap();
    }

    let p1_done = alice.invite_plan(&p1.plan_id).unwrap().unwrap();
    assert_eq!(p1_done.status, AppInvitePlanStatus::CompletedWithFailures);
    assert_eq!(p1_done.held_reason, None);
    assert_eq!(
        p1_done.members[0].status,
        AppInvitePlanMemberStatus::Failed(AppInvitePlanMemberFailure::StageFailed)
    );
    assert!(matches!(
        p1_done.members[2].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));

    let p2_done = alice.invite_plan(&p2.plan_id).unwrap().unwrap();
    assert_eq!(p2_done.status, AppInvitePlanStatus::Completed);
    assert!(matches!(
        p2_done.members[0].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));

    deliver_and_join(&app, "erin", &relay, &group).await;
    deliver_and_join(&app, "dave", &relay, &group).await;
}

/// Maintenance counts failed/oversized singleton attempts (not just confirmed
/// batches) against `MAX_BATCH_ATTEMPTS_PER_MAINTENANCE_PASS`, yielding with
/// `invite_plan_wake_due` instead of spinning unboundedly in one worker turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maintenance_pass_yields_after_batch_attempt_budget_on_failing_singletons() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", ONE_ADD_LIMIT),
            ("wss://tiny-inbox.example", 200),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;
    let mut tiny_accounts = Vec::new();
    for idx in 0..10 {
        let acct = setup_account_with_kp(
            &home,
            &app,
            &format!("tiny-{idx}"),
            "wss://tiny-inbox.example",
        )
        .await;
        tiny_accounts.push(acct);
    }

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("attempt-budget", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    // Hold Plan 1 on CompletionUnknown so Plan 2 (10 failing singletons) queues
    // directly for maintenance without running inside the human call turn.
    relay.fail_publishes_as_possibly_exposed();
    let p1 = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap()
        .plan
        .expect("plan 1 persisted");
    let tiny_refs: Vec<&str> = tiny_accounts
        .iter()
        .map(|acct| acct.account_id_hex.as_str())
        .collect();
    let p2 = alice
        .invite_members_with_plan(
            &group,
            &tiny_refs,
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap()
        .plan
        .expect("plan 2 queued");
    assert_eq!(p2.pending_batches.len(), 10);

    // Finish Plan 1 cleanly.
    relay.allow_publishes();
    alice.note_connectivity_restored().unwrap();
    alice
        .advance_convergence_after_runtime_sync(&group)
        .await
        .unwrap();
    for _ in 0..2 {
        if alice.invite_plan(&p1.plan_id).unwrap().unwrap().status == AppInvitePlanStatus::Completed
        {
            break;
        }
        alice.run_due_maintenance().await.unwrap();
    }
    assert_eq!(
        alice.invite_plan(&p1.plan_id).unwrap().unwrap().status,
        AppInvitePlanStatus::Completed
    );

    // First maintenance pass on Plan 2 hits MAX_BATCH_ATTEMPTS_PER_MAINTENANCE_PASS (8)
    // and yields the remaining 2 singletons with `invite_plan_wake_due = true`.
    let _ = alice.take_invite_plan_wake_due();
    alice.run_due_maintenance().await.unwrap();
    let mid = alice.invite_plan(&p2.plan_id).unwrap().unwrap();
    assert_eq!(mid.status, AppInvitePlanStatus::Active);
    assert_eq!(mid.pending_batches.len(), 2);
    assert!(
        alice.take_invite_plan_wake_due(),
        "yielding on attempt budget must arm immediate wake for remaining batches"
    );

    // Next maintenance pass finishes the remaining 2 singletons cleanly.
    alice.run_due_maintenance().await.unwrap();
    let done = alice.invite_plan(&p2.plan_id).unwrap().unwrap();
    assert_eq!(done.status, AppInvitePlanStatus::Failed);
    assert!(done.pending_batches.is_empty());
    assert!(done.members.iter().all(|member| matches!(
        member.status,
        AppInvitePlanMemberStatus::Failed(AppInvitePlanMemberFailure::EventTooLarge { .. })
    )));
}

/// An unstarted caller-turn non-typed error must mark remaining pending members
/// as `StageFailed` (never leaving them `Pending` on a `Failed` plan) and must
/// not leave an active plan blocking subsequent invites.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unstarted_caller_turn_non_typed_error_marks_members_stage_failed() {
    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", ONE_ADD_LIMIT),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;
    let erin = setup_account_with_kp(&home, &app, "erin", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("unstarted-non-typed", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    alice.test_fail_invite_plan_pre_batch_at_confirmed = Some(0);
    let err = alice
        .invite_members_with_plan(
            &group,
            &[
                bob.account_id_hex.as_str(),
                carol.account_id_hex.as_str(),
                dave.account_id_hex.as_str(),
                erin.account_id_hex.as_str(),
            ],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppError::Publish(_)),
        "expected AppError::Publish, got {err:?}"
    );

    let plans = alice.invite_plans(Some(&group)).unwrap();
    assert_eq!(plans.len(), 1);
    let failed = &plans[0];
    assert_eq!(failed.status, AppInvitePlanStatus::Failed);
    assert!(failed.pending_batches.is_empty());
    assert_eq!(failed.terminal_failure_kind.as_deref(), Some("publish"));
    assert!(failed.members.iter().all(|member| {
        member.status == AppInvitePlanMemberStatus::Failed(AppInvitePlanMemberFailure::StageFailed)
    }));

    // No orphaned Active plan blocks follow-up invites on the same group.
    let follow_up = alice
        .invite_members_with_plan(
            &group,
            &[bob.account_id_hex.as_str()],
            &[],
            crate::MemberResolutionPolicy::Partial,
        )
        .await
        .unwrap();
    assert_eq!(
        follow_up.result.operation.unwrap().accept_disposition,
        cgka_traits::SendAcceptDisposition::Published
    );
    deliver_and_join(&app, "bob", &relay, &group).await;
}

/// On interrupted size-refusal recovery, a multi-member batch that shrank to
/// one remaining invitee via roster reconciliation must re-queue that lone
/// invitee as a singleton rather than failing immediately with `EventTooLarge`,
/// while a batch that started as a singleton fails typed as `EventTooLarge`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_multi_member_size_refusal_shrunk_to_singleton_requeues_instead_of_failing() {
    use cgka_traits::storage::{ChangeNotDelivered, ChangeOrigin, OutboundIntentStorage as _};
    use storage_sqlite::{
        StoredInvitePlan, StoredInvitePlanInFlight, StoredInvitePlanInFlightState,
        StoredInvitePlanMember, StoredInvitePlanMemberStatus, StoredInvitePlanSource,
        StoredInvitePlanStatus, StoredInviteTreeMode,
    };

    let dir = tempfile::tempdir().unwrap();
    let home = AccountHome::open(dir.path());
    home.create_account("alice").unwrap();
    let relay = Arc::new(ScriptedPushRelayClient::default());
    let app = app_with_limits(
        &dir,
        relay.clone(),
        &["wss://relay.example"],
        &[
            ("wss://relay.example", 262_144),
            ("wss://inbox.example", 262_144),
        ],
    );
    let bob = setup_account_with_kp(&home, &app, "bob", "wss://inbox.example").await;
    let carol = setup_account_with_kp(&home, &app, "carol", "wss://inbox.example").await;
    let dave = setup_account_with_kp(&home, &app, "dave", "wss://inbox.example").await;

    let mut alice = app.client("alice").await.unwrap();
    let group = alice
        .create_group("size-refusal-cardinality", &[])
        .await
        .unwrap()
        .operation
        .unwrap();

    // Put `bob` on Alice's live roster while `carol` and `dave` remain outside.
    alice
        .invite_members(&group, &[bob.account_id_hex.as_str()])
        .await
        .unwrap();
    let group_hex = hex::encode(group.as_slice());
    let app_storage = app.account_storage("alice").unwrap().app_storage();

    // Scenario A: multi-member batch `[bob, carol]` interrupted on `event_too_large`
    // and shrunk to singleton `[carol]` during roster reconciliation must requeue
    // and succeed for `carol`.
    let multi_cid = MessageId::new(vec![0xA1; 32]);
    alice
        .engine_storage
        .put_change_not_delivered(&ChangeNotDelivered {
            group_id: group.clone(),
            commit_id: multi_cid.clone(),
            origin: ChangeOrigin::Direct,
            intent_kind: "invite".into(),
            reason: "event_too_large".into(),
            at_ms: 1,
        })
        .unwrap();
    let multi_plan_id = "plan-multi-shrunk".to_owned();
    app_storage
        .create_invite_plan(&StoredInvitePlan {
            plan_id: multi_plan_id.clone(),
            group_id_hex: group_hex.clone(),
            source: StoredInvitePlanSource::Invite,
            status: StoredInvitePlanStatus::Active,
            held_reason: None,
            created_at_ms: 1,
            updated_at_ms: 1,
            next_attempt_at_ms: 0,
            retry_attempts: 0,
            directory_incomplete_attempts: 0,
            next_batch_seq: 2,
            in_flight: Some(StoredInvitePlanInFlight {
                batch_seq: 1,
                state: StoredInvitePlanInFlightState::Publishing,
                tree_mode: StoredInviteTreeMode::Inline,
                commit_id_hex: Some(hex::encode(multi_cid.as_slice())),
                members: vec![bob.account_id_hex.clone(), carol.account_id_hex.clone()],
                initial_admins: Vec::new(),
            }),
            pending_batches: Vec::new(),
            terminal_failure_kind: None,
            members: vec![
                StoredInvitePlanMember {
                    position: 0,
                    account_id_hex: bob.account_id_hex.clone(),
                    initial_admin: false,
                    tree_mode: StoredInviteTreeMode::Inline,
                    status: StoredInvitePlanMemberStatus::InFlight,
                    updated_at_ms: 1,
                },
                StoredInvitePlanMember {
                    position: 1,
                    account_id_hex: carol.account_id_hex.clone(),
                    initial_admin: false,
                    tree_mode: StoredInviteTreeMode::Inline,
                    status: StoredInvitePlanMemberStatus::InFlight,
                    updated_at_ms: 1,
                },
            ],
        })
        .unwrap();

    alice.note_connectivity_restored().unwrap();
    alice.run_due_maintenance().await.unwrap();

    let plan_multi = alice.invite_plan(&multi_plan_id).unwrap().unwrap();
    assert_eq!(plan_multi.status, AppInvitePlanStatus::Completed);
    assert_eq!(
        plan_multi.members[0].status,
        AppInvitePlanMemberStatus::AlreadyMember
    );
    assert!(matches!(
        plan_multi.members[1].status,
        AppInvitePlanMemberStatus::Confirmed { .. }
    ));
    deliver_and_join(&app, "carol", &relay, &group).await;

    // Scenario B: true singleton batch `[dave]` interrupted on `event_too_large`
    // must still fail typed as `EventTooLarge`.
    let single_cid = MessageId::new(vec![0xB2; 32]);
    alice
        .engine_storage
        .put_change_not_delivered(&ChangeNotDelivered {
            group_id: group.clone(),
            commit_id: single_cid.clone(),
            origin: ChangeOrigin::Direct,
            intent_kind: "invite".into(),
            reason: "event_too_large".into(),
            at_ms: 2,
        })
        .unwrap();
    let single_plan_id = "plan-true-singleton".to_owned();
    app_storage
        .create_invite_plan(&StoredInvitePlan {
            plan_id: single_plan_id.clone(),
            group_id_hex: group_hex,
            source: StoredInvitePlanSource::Invite,
            status: StoredInvitePlanStatus::Active,
            held_reason: None,
            created_at_ms: 2,
            updated_at_ms: 2,
            next_attempt_at_ms: 0,
            retry_attempts: 0,
            directory_incomplete_attempts: 0,
            next_batch_seq: 2,
            in_flight: Some(StoredInvitePlanInFlight {
                batch_seq: 1,
                state: StoredInvitePlanInFlightState::Publishing,
                tree_mode: StoredInviteTreeMode::Inline,
                commit_id_hex: Some(hex::encode(single_cid.as_slice())),
                members: vec![dave.account_id_hex.clone()],
                initial_admins: Vec::new(),
            }),
            pending_batches: Vec::new(),
            terminal_failure_kind: None,
            members: vec![StoredInvitePlanMember {
                position: 0,
                account_id_hex: dave.account_id_hex.clone(),
                initial_admin: false,
                tree_mode: StoredInviteTreeMode::Inline,
                status: StoredInvitePlanMemberStatus::InFlight,
                updated_at_ms: 2,
            }],
        })
        .unwrap();

    alice.note_connectivity_restored().unwrap();
    alice.run_due_maintenance().await.unwrap();

    let plan_single = alice.invite_plan(&single_plan_id).unwrap().unwrap();
    assert_eq!(plan_single.status, AppInvitePlanStatus::Failed);
    assert!(matches!(
        plan_single.members[0].status,
        AppInvitePlanMemberStatus::Failed(AppInvitePlanMemberFailure::EventTooLarge {
            artifact: OversizedArtifact::Commit,
            ..
        })
    ));
}

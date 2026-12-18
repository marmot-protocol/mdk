use super::*;
use cgka_traits::{DisbandFailureReason, DisbandRequest, DisbandTombstone, EpochId, LeaveRequest};

async fn group_fixture() -> (tempfile::TempDir, MarmotApp, GroupId, GroupId) {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.account_home().create_account("alice").unwrap();
    let mut client = app.client("alice").await.unwrap();
    let group_id = client
        .create_group("target", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let other_id = client
        .create_group("other", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    drop(client);
    let id_hex = hex::encode(group_id.as_slice());
    let mut state = app.load_state("alice").unwrap();
    for group in &mut state.groups {
        group.archived = true;
        group.pending_confirmation = true;
        group.member_count = Some(2);
        group.direct_member_ids_hex = Some(vec!["11".repeat(32), "22".repeat(32)]);
        group.presentation_member_ids_hex = group.direct_member_ids_hex.clone();
        group.unknown_components.push(AppGroupOpaqueComponent {
            component_id: 0x9000,
            component: "test.opaque".into(),
            data_hex: "1234".into(),
        });
    }
    app.save_state(&state).unwrap();
    let storage = app.account_storage("alice").unwrap();
    storage
        .app_storage()
        .set_group_self_membership(&id_hex, SelfMembership::Removed)
        .unwrap();
    (dir, app, group_id, other_id)
}

fn group_connection(app: &MarmotApp) -> rusqlite::Connection {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyed_group_matches_list() {
    let (_dir, app, group_id, _) = group_fixture().await;
    let id_hex = hex::encode(group_id.as_slice());
    let storage = app.account_storage("alice").unwrap();
    let parity = || {
        let keyed = app.group("alice", &id_hex).unwrap().unwrap();
        let keyed_upper = app
            .group("alice", &id_hex.to_ascii_uppercase())
            .unwrap()
            .unwrap();
        let listed = app
            .groups("alice")
            .unwrap()
            .into_iter()
            .find(|group| group.group_id_hex == id_hex)
            .unwrap();
        // AppGroupRecord deliberately omits Debug, so assert_eq! is unavailable.
        assert!(keyed == listed);
        assert!(keyed_upper == listed);
        keyed
    };
    let initial = parity();
    assert!(initial.archived && initial.pending_confirmation);
    assert_eq!(initial.self_membership, SelfMembership::Removed);
    assert_eq!(initial.member_count, Some(2));
    assert_eq!(initial.unknown_components.len(), 1);
    storage
        .put_leave_request(&LeaveRequest {
            group_id: group_id.clone(),
            requested_at_ms: 42,
            last_proposed_epoch: None,
            blocked: None,
        })
        .unwrap();
    for status in [
        DisbandRequestStatus::Pending,
        DisbandRequestStatus::Failed(DisbandFailureReason::NoLongerAdmin),
    ] {
        storage
            .put_disband_request(&DisbandRequest {
                group_id: group_id.clone(),
                requested_at_ms: 51,
                status,
                last_prepared_epoch: None,
            })
            .unwrap();
        let group = parity();
        assert_eq!(group.leave_requested_at_ms, Some(42));
        assert_eq!(group.disbanding, status == DisbandRequestStatus::Pending);
        assert!(!group.disbanded);
    }

    let connection = group_connection(&app);
    // Candidate existence gates the composer without decoding the unused blob.
    connection.execute(
        "INSERT INTO cgka_disband_candidates(group_id,commit_id,record) VALUES (?1,X'01',X'00')",
        [group_id.as_slice()],
    ).unwrap();
    assert!(parity().disbanding);
    storage
        .put_disband_tombstone(
            &group_id,
            &DisbandTombstone {
                epoch: EpochId(0),
                actor: MemberId::new(vec![1; 32]),
                origin_commit_id: None,
                commit_digest: [0; 32],
                local_was_committer_leaf: false,
                former_members: vec![],
                announced: false,
            },
        )
        .unwrap();
    assert!(parity().disbanded);
    storage.clear_leave_request(&group_id).unwrap();
    storage.clear_disband_request(&group_id).unwrap();
    assert_eq!(parity().leave_requested_at_ms, None);
    assert!(parity().disband_request.is_none());
    assert!(app.group("alice", "missing' OR 1=1 --").unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_reads_skip_seen_events() {
    let (_dir, app, group_id, _) = group_fixture().await;
    let id_hex = hex::encode(group_id.as_slice());
    let mut state = app.load_state("alice").unwrap();
    state.seen_events = (0..MAX_SEEN_EVENT_IDS)
        .map(|id| format!("{id:064x}"))
        .collect();
    app.save_state(&state).unwrap();
    let listed = app.groups("alice").unwrap();
    let keyed = app.group("alice", &id_hex).unwrap();
    let connection = group_connection(&app);
    connection.execute_batch("DROP TABLE seen_events").unwrap();
    assert!(app.load_state("alice").is_err());
    assert!(app.groups("alice").unwrap() == listed);
    assert!(app.visible_groups("alice").unwrap().is_empty());
    assert!(app.group("alice", &id_hex).unwrap() == keyed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyed_read_ignores_other_rows() {
    let (_dir, app, group_id, other_id) = group_fixture().await;
    let id_hex = hex::encode(group_id.as_slice());
    let keyed = app.group("alice", &id_hex).unwrap();
    let connection = group_connection(&app);
    // Corrupt unrelated rows must not be read by the keyed path.
    connection
        .execute(
            "UPDATE account_groups SET prior_nostr_routes_json='invalid' WHERE group_id_hex=?1",
            [hex::encode(other_id.as_slice())],
        )
        .unwrap();
    assert!(app.groups("alice").is_err());
    assert!(app.group("alice", &id_hex).unwrap() == keyed);
}

/// A group created before the agent text stream retirement holds `0x8006`
/// (an older build's commit put it there); a metadata update keeps it in the
/// group record as an opaque component.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_holding_the_retired_stream_component_keeps_it_through_a_rename() {
    let dir = tempfile::tempdir().unwrap();
    let app = MarmotApp::with_relay(dir.path(), "wss://relay.example")
        .with_test_relay_client(Arc::new(ScriptedPushRelayClient::default()));
    app.account_home().create_account("alice").unwrap();
    let mut client = app.client("alice").await.unwrap();
    let group_id = client
        .create_group("agent", &[])
        .await
        .unwrap()
        .operation
        .expect("eligible fixture members");
    let policy =
        cgka_traits::agent_text_stream::AgentTextStreamQuicPolicyV1::user_to_agent_default()
            .to_app_component_data()
            .unwrap();
    client
        .runtime
        .send(cgka_traits::engine::SendIntent::UpdateAppComponents {
            group_id: group_id.clone(),
            updates: vec![policy.clone()],
        })
        .await
        .unwrap();
    client.refresh_group(&group_id);

    client
        .update_group_profile(&group_id, Some("renamed"), None)
        .await
        .unwrap();

    let group = app
        .group("alice", &hex::encode(group_id.as_slice()))
        .unwrap()
        .unwrap();
    assert_eq!(group.profile.name, "renamed");
    let retired = group
        .unknown_components
        .iter()
        .find(|component| component.component_id == policy.component_id)
        .map(|component| component.data_hex.clone());
    assert_eq!(retired, Some(hex::encode(&policy.data)));
}

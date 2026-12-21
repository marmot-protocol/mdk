//! Long-lived coverage for the versioned convergence-node protocol.

use std::collections::BTreeMap;
use std::time::Duration;

use cgka_conformance_simulator::node_protocol::{
    MAX_NODE_JSONL_BYTES, NODE_OBSERVATION_SCHEMA_VERSION, NodeCommandV1, NodeRequestV1,
    NodeResponseBodyV1, NodeResponseV1, NodeServer, run_node_jsonl,
};
use nostr_sdk::local_relay::MockRelay;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// About five seconds of 100 ms observations.
const OBSERVATIONS_UNTIL_QUIET: u32 = 50;

async fn request(server: &mut NodeServer, id: &str, command: NodeCommandV1) -> NodeResponseBodyV1 {
    server.handle(NodeRequestV1::new(id, command)).await.body
}

async fn expect_ack(server: &mut NodeServer, id: &str, command: NodeCommandV1) {
    assert!(
        matches!(
            request(server, id, command).await,
            NodeResponseBodyV1::Ack { .. }
        ),
        "{id}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_wraps_one_runtime_and_defines_observable_quiescence() {
    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let root = tempfile::tempdir().unwrap();
    let mut server = NodeServer::new();

    let account_id = match request(
        &mut server,
        "initialize",
        NodeCommandV1::Initialize {
            participant: "alice".into(),
            root: root.path().to_path_buf(),
            relay_urls: vec![relay_url],
            blossom_endpoints: Vec::new(),
            relay_max_event_bytes: None,
            import_nsec: None,
        },
    )
    .await
    {
        NodeResponseBodyV1::Initialized { account_id } => account_id,
        other => panic!("unexpected initialize response: {other:?}"),
    };
    expect_ack(
        &mut server,
        "peers",
        NodeCommandV1::ConfigurePeers {
            accounts_by_participant: BTreeMap::from([("alice".into(), account_id.clone())]),
        },
    )
    .await;
    expect_ack(
        &mut server,
        "catch-up-before-group",
        NodeCommandV1::CatchUp {
            action_id: "step-0:tick".into(),
            full_history: false,
        },
    )
    .await;
    expect_ack(
        &mut server,
        "pause-maintenance",
        NodeCommandV1::PauseMaintenance {
            action_id: "step-0:create_group@main".into(),
        },
    )
    .await;
    assert!(matches!(
        request(
            &mut server,
            "create",
            NodeCommandV1::CreateGroup {
                action_id: "step-0:create_group@main".into(),
                group: "main".into(),
                name: "node group".into(),
                member_accounts: Vec::new(),
                initial_admin_accounts: vec![account_id],
            },
        )
        .await,
        NodeResponseBodyV1::Ack {
            group_id_hex: Some(_),
            ..
        }
    ));
    expect_ack(
        &mut server,
        "resume-maintenance",
        NodeCommandV1::ResumeMaintenance {
            action_id: "step-0:create_group@main".into(),
        },
    )
    .await;
    expect_ack(
        &mut server,
        "catch-up",
        NodeCommandV1::CatchUp {
            action_id: "step-1:tick".into(),
            full_history: false,
        },
    )
    .await;

    // The recovery runner publishes its status in the background, so its event
    // can land after catch-up's Ack, between two observations. Observe until
    // two consecutive checkpoints match, as the process orchestrator does.
    let mut previous = None;
    let mut settled = None;
    for attempt in 0..OBSERVATIONS_UNTIL_QUIET {
        let observation = match request(
            &mut server,
            &format!("observe-{attempt}"),
            NodeCommandV1::Observe {
                action_id: "step-2:observe".into(),
            },
        )
        .await
        {
            NodeResponseBodyV1::Observation { observation, .. } => observation,
            other => panic!("unexpected observation response: {other:?}"),
        };
        if observation.progress.observably_quiescent() {
            settled = Some((previous.expect("quiet needs two observations"), observation));
            break;
        }
        previous = Some(observation);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (first, second) = settled.expect("the node reaches observable quiescence");
    assert_eq!(first.schema_version, NODE_OBSERVATION_SCHEMA_VERSION);
    assert_eq!(
        first.protocol.state_commitment_sha256,
        second.protocol.state_commitment_sha256
    );
    assert!(second.progress.stable_checkpoint_observations >= 2);
    assert_eq!(second.protocol.member_identities, vec!["alice"]);
    cgka_conformance_simulator::assert_default_protocol_projection_pq(&second.protocol);

    server.shutdown().await;
}

#[tokio::test]
async fn node_errors_do_not_echo_controlled_identifiers() {
    let mut server = NodeServer::new();
    let marker = "sensitive-controlled-value";
    let invalid_group = || NodeCommandV1::SelectGroup {
        group: marker.into(),
        group_id_hex: marker.into(),
    };
    let assert_private_error = |response: NodeResponseV1, expected: &str| {
        assert!(!serde_json::to_string(&response).unwrap().contains(marker));
        let NodeResponseBodyV1::Error(error) = response.body else {
            panic!("expected {expected}");
        };
        assert_eq!(error.code, expected);
    };
    assert_private_error(
        server
            .handle(NodeRequestV1::new("before-init", invalid_group()))
            .await,
        "not_initialized",
    );

    let relay = MockRelay::run().await.unwrap();
    let root = tempfile::tempdir().unwrap();
    assert!(matches!(
        request(
            &mut server,
            "initialize",
            NodeCommandV1::Initialize {
                participant: "alice".into(),
                root: root.path().to_path_buf(),
                relay_urls: vec![relay.url().await.to_string()],
                blossom_endpoints: Vec::new(),
                relay_max_event_bytes: None,
                import_nsec: None,
            }
        )
        .await,
        NodeResponseBodyV1::Initialized { .. }
    ));
    assert_private_error(
        server
            .handle(NodeRequestV1::new("after-init", invalid_group()))
            .await,
        "invalid_group_id",
    );
    server.shutdown().await;
}

#[tokio::test]
async fn oversized_jsonl_frame_is_discarded_as_one_request() {
    let (client, server) = tokio::io::duplex(4096);
    let (server_read, server_write) = tokio::io::split(server);
    let server_task = tokio::spawn(async move {
        run_node_jsonl(BufReader::new(server_read), server_write)
            .await
            .unwrap();
    });
    let (client_read, mut client_write) = tokio::io::split(client);
    let writer = tokio::spawn(async move {
        client_write
            .write_all(&vec![b'x'; MAX_NODE_JSONL_BYTES + 32])
            .await
            .unwrap();
        client_write.write_all(b"\n").await.unwrap();
        let shutdown = NodeRequestV1::new("shutdown", NodeCommandV1::Shutdown);
        client_write
            .write_all(&serde_json::to_vec(&shutdown).unwrap())
            .await
            .unwrap();
        client_write.write_all(b"\n").await.unwrap();
        client_write.shutdown().await.unwrap();
    });

    let mut responses = BufReader::new(client_read).lines();
    let oversized: NodeResponseV1 =
        serde_json::from_str(&responses.next_line().await.unwrap().unwrap()).unwrap();
    assert!(matches!(
        oversized.body,
        NodeResponseBodyV1::Error(ref error) if error.code == "frame_too_large"
    ));
    let shutdown: NodeResponseV1 =
        serde_json::from_str(&responses.next_line().await.unwrap().unwrap()).unwrap();
    assert!(matches!(shutdown.body, NodeResponseBodyV1::Shutdown));
    assert!(responses.next_line().await.unwrap().is_none());
    writer.await.unwrap();
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_protocol_supports_shared_account_devices_and_canonical_labels() {
    use nostr::prelude::{Keys, ToBech32 as _};

    let relay = MockRelay::run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let shared_nsec = Keys::generate().secret_key().to_bech32().unwrap();
    let phone_root = tempfile::tempdir().unwrap();
    let laptop_root = tempfile::tempdir().unwrap();
    let mut phone = NodeServer::new();
    let mut laptop = NodeServer::new();

    let phone_account = match request(
        &mut phone,
        "init-phone",
        NodeCommandV1::Initialize {
            participant: "alice:phone".into(),
            root: phone_root.path().to_path_buf(),
            relay_urls: vec![relay_url.clone()],
            blossom_endpoints: Vec::new(),
            relay_max_event_bytes: None,
            import_nsec: Some(shared_nsec.clone()),
        },
    )
    .await
    {
        NodeResponseBodyV1::Initialized { account_id } => account_id,
        other => panic!("unexpected phone init: {other:?}"),
    };
    let laptop_account = match request(
        &mut laptop,
        "init-laptop",
        NodeCommandV1::Initialize {
            participant: "alice:laptop".into(),
            root: laptop_root.path().to_path_buf(),
            relay_urls: vec![relay_url],
            blossom_endpoints: Vec::new(),
            relay_max_event_bytes: None,
            import_nsec: Some(shared_nsec),
        },
    )
    .await
    {
        NodeResponseBodyV1::Initialized { account_id } => account_id,
        other => panic!("unexpected laptop init: {other:?}"),
    };
    assert_eq!(phone_account, laptop_account);

    // ConfigurePeers must accept multiple participant labels sharing an account.
    let peers = BTreeMap::from([
        ("alice:phone".into(), phone_account.clone()),
        ("alice:laptop".into(), laptop_account.clone()),
    ]);
    expect_ack(
        &mut phone,
        "peers-phone",
        NodeCommandV1::ConfigurePeers {
            accounts_by_participant: peers.clone(),
        },
    )
    .await;
    expect_ack(
        &mut laptop,
        "peers-laptop",
        NodeCommandV1::ConfigurePeers {
            accounts_by_participant: peers,
        },
    )
    .await;

    // DeviceSecurityStatus works over the JSONL node protocol.
    let status = match request(
        &mut phone,
        "sec-phone",
        NodeCommandV1::DeviceSecurityStatus {
            action_id: "sec".into(),
        },
    )
    .await
    {
        NodeResponseBodyV1::DeviceSecurityStatus { status, .. } => status,
        other => panic!("unexpected security status response: {other:?}"),
    };
    assert!(status.account_pq_key_hash_hex.is_some());

    // Create a group and verify canonical multi-device account label in observe_node.
    assert!(matches!(
        request(
            &mut phone,
            "create",
            NodeCommandV1::CreateGroup {
                action_id: "create".into(),
                group: "main".into(),
                name: "shared account group".into(),
                member_accounts: Vec::new(),
                initial_admin_accounts: vec![phone_account],
            },
        )
        .await,
        NodeResponseBodyV1::Ack {
            group_id_hex: Some(_),
            ..
        }
    ));
    let obs = match request(
        &mut phone,
        "observe",
        NodeCommandV1::Observe {
            action_id: "observe".into(),
        },
    )
    .await
    {
        NodeResponseBodyV1::Observation { observation, .. } => observation,
        other => panic!("unexpected observe response: {other:?}"),
    };
    assert_eq!(
        obs.protocol.member_identities,
        vec!["alice:laptop+alice:phone"]
    );
    assert_eq!(
        obs.protocol.admin_identities,
        vec!["alice:laptop+alice:phone"]
    );
    cgka_conformance_simulator::assert_default_protocol_projection_pq(&obs.protocol);

    phone.shutdown().await;
    laptop.shutdown().await;
}

//! Offline process-level mixed classical + PQ and rolling-upgrade campaign
//! coverage over the real `cgka-conformance-node` binary.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use cgka_conformance_simulator::process_orchestrator::{ProcessNodeLaunchV1, ProcessOrchestrator};
use cgka_conformance_simulator::{
    LoopbackBlossomServer, QuiescencePolicy, ScenarioAccountV2, ScenarioDeviceV2,
    ScenarioProcessV2, ScenarioRelayV2, ScenarioSpec, ScenarioStep, ScenarioTopologyV2,
    expected_default_app_ciphersuite_id, harness_relay_builder,
};
use nostr_relay_builder::LocalRelay;

use crate::node_driver::{
    CLASSICAL_CIPHERSUITE_ID, GROUP_REINIT_COMPONENT_ID, NodeClient, assert_converged_pair,
    run_rolling_upgrade_reinit_journey, wait_for_pair,
};

fn node_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cgka-conformance-node"))
}

fn in_group(action: ScenarioStep) -> ScenarioStep {
    ScenarioStep::InGroup {
        group: "main".into(),
        action: Box::new(action),
    }
}

fn mixed_pq_offline_and_restart_scenario() -> ScenarioSpec {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    ScenarioSpec {
        name: "mixed-classical-pq-offline-restart/v1".into(),
        spec_version: "2".into(),
        clients: clients.clone(),
        topology: ScenarioTopologyV2 {
            accounts: clients
                .iter()
                .map(|id| ScenarioAccountV2 {
                    id: id.clone(),
                    roles: vec!["member".into()],
                })
                .collect(),
            devices: clients
                .iter()
                .map(|id| ScenarioDeviceV2 {
                    id: format!("device:{id}"),
                    account: id.clone(),
                    process: format!("process:{id}"),
                    client: id.clone(),
                })
                .collect(),
            processes: clients
                .iter()
                .map(|id| ScenarioProcessV2 {
                    id: format!("process:{id}"),
                    binary_version: "process-current".into(),
                    policy_version: "marmot-convergence-v1".into(),
                    relays: vec!["relay:primary".into()],
                })
                .collect(),
            groups: Vec::new(),
            relays: vec![ScenarioRelayV2 {
                id: "relay:primary".into(),
                implementation_version: "retained-local-v1".into(),
                policy_version: "retain-all-v1".into(),
            }],
        },
        steps: vec![
            in_group(ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "mixed classical pq".into(),
                invitees: vec!["bob".into()],
                required_features: Vec::new(),
                initial_admins: Some(vec!["alice".into()]),
                pending: "create".into(),
            }),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            in_group(ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: "pre-partition-from-pq-alice".into(),
            }),
            in_group(ScenarioStep::SendAppMessage {
                sender: "bob".into(),
                payload: "pre-partition-from-classical-bob".into(),
            }),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            ScenarioStep::SetClientOffline {
                client: "bob".into(),
            },
            in_group(ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: "while-bob-offline-1".into(),
            }),
            in_group(ScenarioStep::UpdateGroupData {
                client: "alice".into(),
                name: "mixed classical pq updated".into(),
                pending: "rename".into(),
            }),
            in_group(ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: "while-bob-offline-2".into(),
            }),
            ScenarioStep::ReconnectClient {
                client: "bob".into(),
            },
            ScenarioStep::RestartClient {
                client: "bob".into(),
            },
            in_group(ScenarioStep::SendAppMessage {
                sender: "bob".into(),
                payload: "post-restart-from-classical-bob".into(),
            }),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            ScenarioStep::AwaitQuiescence {
                policy: QuiescencePolicy::default(),
            },
        ],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_classical_and_pq_process_campaign_converges_on_classical_across_offline_and_restart()
{
    let artifacts = tempfile::tempdir().unwrap();
    let scenario = mixed_pq_offline_and_restart_scenario();
    let mut launch = ProcessNodeLaunchV1::executable(node_binary());
    launch
        .args_by_participant
        .insert("alice".into(), Vec::new());
    launch
        .args_by_participant
        .insert("bob".into(), vec!["--classical-only".into()]);

    let mut orchestrator =
        ProcessOrchestrator::launch_with(launch, None, &scenario, artifacts.path())
            .await
            .unwrap();
    let report = orchestrator.run().await.unwrap();
    orchestrator.shutdown().await;

    assert!(report.completed, "{report:#?}");
    assert!(report.failure_capsules.is_empty(), "{report:#?}");
    let terminal: Vec<_> = report.observations.iter().rev().take(2).collect();
    assert_eq!(terminal.len(), 2);
    let alice = terminal
        .iter()
        .find(|obs| obs.participant == "alice")
        .copied()
        .unwrap();
    let bob = terminal
        .iter()
        .find(|obs| obs.participant == "bob")
        .copied()
        .unwrap();
    assert_converged_pair(
        alice,
        bob,
        CLASSICAL_CIPHERSUITE_ID,
        &[
            "pre-partition-from-pq-alice",
            "pre-partition-from-classical-bob",
            "while-bob-offline-1",
            "while-bob-offline-2",
            "post-restart-from-classical-bob",
        ],
    );
    assert_eq!(alice.protocol.group_name, "mixed classical pq updated");
    assert!(
        !alice
            .protocol
            .required_app_components
            .contains(&GROUP_REINIT_COMPONENT_ID),
        "mixed classical+PQ group must not prematurely trigger ReInit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rolling_upgrade_reopens_persisted_classical_node_with_pq_without_losing_state() {
    let root = tempfile::tempdir().unwrap();
    let alice_root = root.path().join("alice");
    let bob_root = root.path().join("bob");
    let log_dir = root.path().join("logs");
    fs_private::create_dir_all_private(&alice_root).unwrap();
    fs_private::create_dir_all_private(&bob_root).unwrap();
    fs_private::create_dir_all_private(&log_dir).unwrap();

    let relay = LocalRelay::new(harness_relay_builder().addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let blossom = LoopbackBlossomServer::start().await.unwrap();
    let blossom_urls = vec![blossom.url().to_owned()];

    let mut alice = NodeClient::spawn("alice", node_binary(), &[], &log_dir.join("alice.log"));
    let mut bob = NodeClient::spawn(
        "bob",
        node_binary(),
        &["--classical-only".into()],
        &log_dir.join("bob-classical.log"),
    );

    let alice_id = alice
        .initialize(
            alice_root.clone(),
            vec![relay_url.clone()],
            blossom_urls.clone(),
        )
        .await;
    let bob_id = bob
        .initialize(
            bob_root.clone(),
            vec![relay_url.clone()],
            blossom_urls.clone(),
        )
        .await;
    let peers = BTreeMap::from([
        ("alice".to_owned(), alice_id.clone()),
        ("bob".to_owned(), bob_id.clone()),
    ]);
    alice.configure_peers(peers.clone()).await;
    bob.configure_peers(peers.clone()).await;

    let group_id_hex = alice
        .create_group(
            "create",
            "main",
            "rolling-reopen",
            vec![bob_id.clone()],
            vec![alice_id.clone()],
        )
        .await;
    bob.select_group("main", &group_id_hex).await;
    alice
        .send_application("pre-alice", "pre-upgrade-alice")
        .await;
    let (a_pre, b_pre) = wait_for_pair(&mut alice, &mut bob, "pre-upgrade", false, |a, b| {
        a.protocol.state_commitment_sha256 == b.protocol.state_commitment_sha256
            && b.application
                .visible_plaintexts
                .iter()
                .any(|text| text == "pre-upgrade-alice")
    })
    .await;
    assert_converged_pair(
        &a_pre,
        &b_pre,
        CLASSICAL_CIPHERSUITE_ID,
        &["pre-upgrade-alice"],
    );

    // Rolling upgrade: shut down classical-only Bob and relaunch PQ-enabled
    // against the exact same persisted account home directory.
    bob.shutdown().await;
    let mut bob = NodeClient::spawn("bob", node_binary(), &[], &log_dir.join("bob-pq.log"));
    let bob_id_after = bob
        .initialize(
            bob_root.clone(),
            vec![relay_url.clone()],
            blossom_urls.clone(),
        )
        .await;
    assert_eq!(
        bob_id_after, bob_id,
        "rolling upgrade must preserve Bob's persisted account identity"
    );
    bob.configure_peers(peers).await;
    bob.select_group("main", &group_id_hex).await;

    alice
        .send_application("post-alice", "post-reopen-from-alice")
        .await;
    bob.send_application("post-bob", "post-reopen-from-bob")
        .await;
    let (a_post, b_post) = wait_for_pair(&mut alice, &mut bob, "post-reopen", false, |a, b| {
        a.protocol.state_commitment_sha256 == b.protocol.state_commitment_sha256
            && [
                "pre-upgrade-alice",
                "post-reopen-from-alice",
                "post-reopen-from-bob",
            ]
            .into_iter()
            .all(|expected| {
                a.application
                    .visible_plaintexts
                    .iter()
                    .any(|t| t == expected)
                    && b.application
                        .visible_plaintexts
                        .iter()
                        .any(|t| t == expected)
            })
    })
    .await;
    assert_converged_pair(
        &a_post,
        &b_post,
        CLASSICAL_CIPHERSUITE_ID,
        &[
            "pre-upgrade-alice",
            "post-reopen-from-alice",
            "post-reopen-from-bob",
        ],
    );

    alice.shutdown().await;
    bob.shutdown().await;
    drop(blossom);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(
    not(feature = "test-policy-overrides"),
    ignore = "waits out production ReInit upgrade delays; run with --features test-policy-overrides"
)]
async fn rolling_upgrade_classical_to_pq_converges_on_single_reinit_successor() {
    assert!(
        cgka_conformance_simulator::node_protocol::honors_immediate_maintenance_override(),
        "rolling upgrade ReInit test requires test-policy-overrides"
    );
    let expected_pq = expected_default_app_ciphersuite_id();
    assert_ne!(
        expected_pq, CLASSICAL_CIPHERSUITE_ID,
        "default build must operate a post-quantum ciphersuite"
    );

    let root = tempfile::tempdir().unwrap();
    let alice_root = root.path().join("alice");
    let bob_root = root.path().join("bob");
    let log_dir = root.path().join("logs");
    fs_private::create_dir_all_private(&alice_root).unwrap();
    fs_private::create_dir_all_private(&bob_root).unwrap();
    fs_private::create_dir_all_private(&log_dir).unwrap();

    let relay = LocalRelay::new(harness_relay_builder().addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let blossom = LoopbackBlossomServer::start().await.unwrap();
    let blossom_urls = vec![blossom.url().to_owned()];

    run_rolling_upgrade_reinit_journey(
        "process",
        expected_pq,
        vec![relay_url],
        blossom_urls,
        alice_root,
        bob_root,
        |participant, classical_only, phase| {
            let mut args = vec!["--immediate-maintenance".to_owned()];
            if classical_only {
                args.push("--classical-only".to_owned());
            }
            NodeClient::spawn(
                participant,
                node_binary(),
                &args,
                &log_dir.join(format!("{participant}-{phase}.log")),
            )
        },
    )
    .await;

    drop(blossom);
}

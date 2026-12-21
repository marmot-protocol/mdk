//! Offline process-level mixed classical + PQ and rolling-upgrade campaign
//! coverage over the real `cgka-conformance-node` binary.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use cgka_conformance_simulator::process_orchestrator::{ProcessNodeLaunchV1, ProcessOrchestrator};
use cgka_conformance_simulator::{
    LoopbackBlossomServer, ScenarioSpec, ScenarioStep, expected_default_app_ciphersuite_id,
    harness_relay_builder,
};

use crate::node_driver::{
    CLASSICAL_CIPHERSUITE_ID, GROUP_REINIT_COMPONENT_ID, NodeClient, assert_converged_pair,
    run_rolling_upgrade_reinit_journey, terminal_pair, wait_for_classical_join, wait_for_messages,
};
use crate::{in_group, message, tick, two_party_scenario};

fn node_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cgka-conformance-node"))
}

fn mixed_pq_offline_and_restart_scenario() -> ScenarioSpec {
    two_party_scenario(
        "mixed-classical-pq-offline-restart/v1",
        "mixed classical pq",
        "process-current",
        "retained-local-v1",
        [
            message("alice", "pre-partition-from-pq-alice"),
            message("bob", "pre-partition-from-classical-bob"),
            ScenarioStep::DeliverAll,
            tick(),
            ScenarioStep::SetClientOffline {
                client: "bob".into(),
            },
            message("alice", "while-bob-offline-1"),
            in_group(ScenarioStep::UpdateGroupData {
                client: "alice".into(),
                name: "mixed classical pq updated".into(),
                pending: "rename".into(),
            }),
            message("alice", "while-bob-offline-2"),
            ScenarioStep::ReconnectClient {
                client: "bob".into(),
            },
            ScenarioStep::RestartClient {
                client: "bob".into(),
            },
            message("bob", "post-restart-from-classical-bob"),
            ScenarioStep::DeliverAll,
            tick(),
        ],
    )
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
    let mut actions = report.actions.iter();
    let mut lifecycle = report
        .lifecycle
        .iter()
        .filter(|event| event.participant == "bob" && event.event != "launched");
    for (kind, events) in [
        ("set_client_offline", &["disconnected"][..]),
        ("reconnect_client", &["reconnected"][..]),
        ("restart_client", &["killed", "restarted"][..]),
    ] {
        let action = actions.find(|action| action.action_type == kind).unwrap();
        assert_eq!(action.participants, ["bob"]);
        for expected in events {
            let event = lifecycle.next().expect("missing Bob lifecycle event");
            assert_eq!(event.event, *expected);
            assert_eq!(event.action_id, action.action_id);
        }
    }
    assert_eq!(lifecycle.next(), None);
    let (alice, bob) = terminal_pair(&report.observations);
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

fn node_directories(root: &std::path::Path) -> (PathBuf, PathBuf, PathBuf) {
    let alice_root = root.join("alice");
    let bob_root = root.join("bob");
    let log_dir = root.join("logs");
    fs_private::create_dir_all_private(&alice_root).unwrap();
    fs_private::create_dir_all_private(&bob_root).unwrap();
    fs_private::create_dir_all_private(&log_dir).unwrap();
    (alice_root, bob_root, log_dir)
}

async fn loopback_servers() -> (
    nostr_sdk::local_relay::LocalRelay,
    String,
    LoopbackBlossomServer,
) {
    let relay = harness_relay_builder()
        .addr(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .build();
    relay.run().await.unwrap();
    let relay_url = relay.url().await.to_string();
    let blossom = LoopbackBlossomServer::start().await.unwrap();
    (relay, relay_url, blossom)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rolling_upgrade_reopens_persisted_classical_node_with_pq_without_losing_state() {
    let root = tempfile::tempdir().unwrap();
    let (alice_root, bob_root, log_dir) = node_directories(root.path());
    let (_relay, relay_url, blossom) = loopback_servers().await;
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
    wait_for_classical_join(&mut alice, &mut bob, "pre-upgrade", "pre-upgrade-alice").await;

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
    wait_for_messages(
        &mut alice,
        &mut bob,
        "post-reopen",
        &[
            "pre-upgrade-alice",
            "post-reopen-from-alice",
            "post-reopen-from-bob",
        ],
    )
    .await;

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
    let (alice_root, bob_root, log_dir) = node_directories(root.path());
    let (_relay, relay_url, blossom) = loopback_servers().await;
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

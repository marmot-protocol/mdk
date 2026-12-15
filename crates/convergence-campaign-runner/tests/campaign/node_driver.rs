//! Shared JSONL stdio driver for `cgka-conformance-node` process and container
//! campaign tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use cgka_conformance_simulator::node_protocol::{
    NODE_PROTOCOL_VERSION, NodeCommandV1, NodeObservationV1, NodeRequestV1, NodeResponseBodyV1,
    NodeResponseV1,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::{Instant, timeout};

pub const CLASSICAL_CIPHERSUITE_ID: u16 = 0x0001;
pub const GROUP_REINIT_COMPONENT_ID: u16 = 0x8010;
pub const ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID: u16 = 0x8011;

const NODE_RPC_TIMEOUT: Duration = Duration::from_secs(60);
const NODE_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);
pub const CONVERGENCE_STEP_BUDGET: Duration = Duration::from_secs(120);

pub struct NodeClient {
    participant: String,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_request: u64,
}

impl NodeClient {
    pub fn spawn(
        participant: &str,
        program: impl AsRef<Path>,
        args: &[String],
        stderr_log: &Path,
    ) -> Self {
        let stderr = fs_private::open_private_append(stderr_log).unwrap();
        let mut command = Command::new(program.as_ref());
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr))
            .kill_on_drop(true);
        let mut child = command.spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            participant: participant.to_owned(),
            child,
            stdin,
            stdout,
            next_request: 0,
        }
    }

    pub async fn send(&mut self, command: NodeCommandV1) -> NodeResponseBodyV1 {
        self.next_request = self.next_request.saturating_add(1);
        let request_id = format!("{}:{}", self.participant, self.next_request);
        let request = NodeRequestV1::new(request_id.clone(), command);
        self.stdin
            .write_all(&serde_json::to_vec(&request).unwrap())
            .await
            .unwrap();
        self.stdin.write_all(b"\n").await.unwrap();
        self.stdin.flush().await.unwrap();
        let mut line = String::new();
        let bytes = timeout(NODE_RPC_TIMEOUT, self.stdout.read_line(&mut line))
            .await
            .expect("node RPC timed out")
            .unwrap();
        assert!(
            bytes > 0,
            "node {} closed stdout unexpectedly",
            self.participant
        );
        let response: NodeResponseV1 = serde_json::from_str(&line).unwrap();
        assert_eq!(response.protocol, NODE_PROTOCOL_VERSION);
        assert_eq!(response.request_id, request_id);
        response.body
    }

    pub async fn initialize(
        &mut self,
        root: PathBuf,
        relay_urls: Vec<String>,
        blossom_endpoints: Vec<String>,
    ) -> String {
        match self
            .send(NodeCommandV1::Initialize {
                participant: self.participant.clone(),
                root,
                relay_urls,
                blossom_endpoints,
                relay_max_event_bytes: None,
                import_nsec: None,
            })
            .await
        {
            NodeResponseBodyV1::Initialized { account_id } => account_id,
            other => panic!(
                "unexpected initialize response for {}: {other:?}",
                self.participant
            ),
        }
    }

    pub async fn configure_peers(&mut self, peers: BTreeMap<String, String>) {
        match self
            .send(NodeCommandV1::ConfigurePeers {
                accounts_by_participant: peers,
            })
            .await
        {
            NodeResponseBodyV1::Ack { .. } => {}
            other => panic!(
                "unexpected configure_peers response for {}: {other:?}",
                self.participant
            ),
        }
    }

    pub async fn select_group(&mut self, group: &str, group_id_hex: &str) {
        match self
            .send(NodeCommandV1::SelectGroup {
                group: group.to_owned(),
                group_id_hex: group_id_hex.to_owned(),
            })
            .await
        {
            NodeResponseBodyV1::Ack { .. } => {}
            other => panic!(
                "unexpected select_group response for {}: {other:?}",
                self.participant
            ),
        }
    }

    pub async fn create_group(
        &mut self,
        action_id: &str,
        group: &str,
        name: &str,
        member_accounts: Vec<String>,
        initial_admin_accounts: Vec<String>,
    ) -> String {
        match self
            .send(NodeCommandV1::CreateGroup {
                action_id: action_id.to_owned(),
                group: group.to_owned(),
                name: name.to_owned(),
                member_accounts,
                initial_admin_accounts,
            })
            .await
        {
            NodeResponseBodyV1::Ack {
                group_id_hex: Some(group_id_hex),
                ..
            } => group_id_hex,
            other => panic!(
                "unexpected create_group response for {}: {other:?}",
                self.participant
            ),
        }
    }

    pub async fn send_application(&mut self, action_id: &str, payload: &str) {
        match self
            .send(NodeCommandV1::SendApplication {
                action_id: action_id.to_owned(),
                payload: payload.to_owned(),
            })
            .await
        {
            NodeResponseBodyV1::Ack { .. } => {}
            other => panic!(
                "unexpected send_application response for {}: {other:?}",
                self.participant
            ),
        }
    }

    pub async fn catch_up_allowing_retryable(&mut self, action_id: &str) {
        match self
            .send(NodeCommandV1::CatchUp {
                action_id: action_id.to_owned(),
                full_history: false,
            })
            .await
        {
            NodeResponseBodyV1::Ack { .. } => {}
            NodeResponseBodyV1::Error(error) if error.retryable => {}
            other => panic!(
                "unexpected catch_up response for {}: {other:?}",
                self.participant
            ),
        }
    }

    pub async fn run_due_maintenance_allowing_retryable(&mut self, action_id: &str) {
        match self
            .send(NodeCommandV1::RunDueMaintenance {
                action_id: action_id.to_owned(),
            })
            .await
        {
            NodeResponseBodyV1::Ack { .. } => {}
            NodeResponseBodyV1::Error(error) if error.retryable => {}
            other => panic!(
                "unexpected run_due_maintenance response for {}: {other:?}",
                self.participant
            ),
        }
    }

    pub async fn observe(&mut self, action_id: &str) -> NodeObservationV1 {
        match self
            .send(NodeCommandV1::Observe {
                action_id: action_id.to_owned(),
            })
            .await
        {
            NodeResponseBodyV1::Observation { observation, .. } => *observation,
            other => panic!(
                "unexpected observe response for {}: {other:?}",
                self.participant
            ),
        }
    }

    pub async fn shutdown(mut self) {
        let _ = self.send(NodeCommandV1::Shutdown).await;
        if timeout(NODE_SHUTDOWN_TIMEOUT, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
        }
    }
}

pub fn assert_converged_pair(
    alice: &NodeObservationV1,
    bob: &NodeObservationV1,
    expected_ciphersuite: u16,
    expected_messages: &[&str],
) {
    assert_eq!(
        alice.protocol.state_commitment_sha256, bob.protocol.state_commitment_sha256,
        "alice and bob diverged:\nalice={:#?}\nbob={:#?}",
        alice.protocol, bob.protocol
    );
    for obs in [alice, bob] {
        assert_eq!(
            obs.protocol.ciphersuite, expected_ciphersuite,
            "{} ciphersuite mismatch (got 0x{:04x}, expected 0x{:04x})",
            obs.participant, obs.protocol.ciphersuite, expected_ciphersuite
        );
        assert_eq!(obs.protocol.member_count, 2, "{}", obs.participant);
        assert!(
            obs.protocol.leaf_count >= 2,
            "{} leaf_count={} < 2",
            obs.participant,
            obs.protocol.leaf_count
        );
        for message in expected_messages {
            assert!(
                obs.application
                    .visible_plaintexts
                    .iter()
                    .any(|text| text == message),
                "{} missing message {message:?}; visible={:?}",
                obs.participant,
                obs.application.visible_plaintexts
            );
        }
    }
}

pub fn has_reinit_pq_successor(
    alice: &NodeObservationV1,
    bob: &NodeObservationV1,
    expected_pq_ciphersuite: u16,
) -> bool {
    alice.protocol.state_commitment_sha256 == bob.protocol.state_commitment_sha256
        && [alice, bob].into_iter().all(|obs| {
            obs.protocol.ciphersuite == expected_pq_ciphersuite
                && obs
                    .protocol
                    .required_app_components
                    .contains(&GROUP_REINIT_COMPONENT_ID)
                && obs
                    .protocol
                    .required_app_components
                    .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
                && obs.protocol.member_count == 2
                && obs.protocol.leaf_count >= 2
        })
}

pub async fn wait_for_pair(
    alice: &mut NodeClient,
    bob: &mut NodeClient,
    step_prefix: &str,
    drive_maintenance: bool,
    predicate: impl Fn(&NodeObservationV1, &NodeObservationV1) -> bool,
) -> (NodeObservationV1, NodeObservationV1) {
    let deadline = Instant::now() + CONVERGENCE_STEP_BUDGET;
    let mut pass = 0u64;
    loop {
        pass = pass.saturating_add(1);
        alice
            .catch_up_allowing_retryable(&format!("{step_prefix}-catchup-a-{pass}"))
            .await;
        bob.catch_up_allowing_retryable(&format!("{step_prefix}-catchup-b-{pass}"))
            .await;
        if drive_maintenance {
            bob.run_due_maintenance_allowing_retryable(&format!("{step_prefix}-maint-b-{pass}"))
                .await;
            alice
                .run_due_maintenance_allowing_retryable(&format!("{step_prefix}-maint-a-{pass}"))
                .await;
            alice
                .catch_up_allowing_retryable(&format!("{step_prefix}-postmaint-a-{pass}"))
                .await;
            bob.catch_up_allowing_retryable(&format!("{step_prefix}-postmaint-b-{pass}"))
                .await;
        }
        let alice_obs = alice.observe(&format!("{step_prefix}-obs-a-{pass}")).await;
        let bob_obs = bob.observe(&format!("{step_prefix}-obs-b-{pass}")).await;
        if predicate(&alice_obs, &bob_obs) {
            return (alice_obs, bob_obs);
        }
        assert!(
            Instant::now() < deadline,
            "{step_prefix}: timed out waiting for convergence\nalice={alice_obs:#?}\nbob={bob_obs:#?}"
        );
    }
}

/// Shared rolling-upgrade ReInit driver for both local process and OCI
/// container tests: starts Alice (PQ-default) and Bob (classical-only),
/// verifies classical convergence, upgrades Bob against his persisted data
/// directory, drives automatic ReInit to the single PQ successor (`0x0020`,
/// `0x8010` + `0x8011`), and proves bidirectional post-upgrade continuity.
pub async fn run_rolling_upgrade_reinit_journey(
    prefix: &str,
    expected_pq: u16,
    relay_urls: Vec<String>,
    blossom_urls: Vec<String>,
    alice_state_root: PathBuf,
    bob_state_root: PathBuf,
    mut spawn_node: impl FnMut(&str, bool, &str) -> NodeClient,
) {
    let mut alice = spawn_node("alice", false, "phase1");
    let mut bob = spawn_node("bob", true, "classical");

    let alice_id = alice
        .initialize(
            alice_state_root.clone(),
            relay_urls.clone(),
            blossom_urls.clone(),
        )
        .await;
    let bob_id = bob
        .initialize(
            bob_state_root.clone(),
            relay_urls.clone(),
            blossom_urls.clone(),
        )
        .await;
    let peers = BTreeMap::from([
        ("alice".to_owned(), alice_id.clone()),
        ("bob".to_owned(), bob_id.clone()),
    ]);
    alice.configure_peers(peers.clone()).await;
    bob.configure_peers(peers.clone()).await;

    let pre_alice = format!("{prefix}-pre-upgrade-alice");
    let pre_bob = format!("{prefix}-pre-upgrade-bob");
    let post_alice = format!("{prefix}-post-reinit-alice");
    let post_bob = format!("{prefix}-post-reinit-bob");

    let group_id_hex = alice
        .create_group(
            "create",
            "main",
            &format!("{prefix}-rolling-reinit"),
            vec![bob_id.clone()],
            vec![alice_id.clone()],
        )
        .await;
    bob.select_group("main", &group_id_hex).await;
    alice.send_application("pre-alice", &pre_alice).await;
    let (a_join, b_join) = wait_for_pair(
        &mut alice,
        &mut bob,
        &format!("{prefix}-initial-join"),
        false,
        |a, b| {
            a.protocol.state_commitment_sha256 == b.protocol.state_commitment_sha256
                && b.application
                    .visible_plaintexts
                    .iter()
                    .any(|t| t == &pre_alice)
        },
    )
    .await;
    assert_converged_pair(&a_join, &b_join, CLASSICAL_CIPHERSUITE_ID, &[&pre_alice]);

    bob.send_application("pre-bob", &pre_bob).await;
    let (a_pre, b_pre) = wait_for_pair(
        &mut alice,
        &mut bob,
        &format!("{prefix}-pre-both"),
        false,
        |a, b| {
            a.protocol.state_commitment_sha256 == b.protocol.state_commitment_sha256
                && [&pre_alice, &pre_bob].into_iter().all(|expected| {
                    a.application
                        .visible_plaintexts
                        .iter()
                        .any(|t| t == expected)
                        && b.application
                            .visible_plaintexts
                            .iter()
                            .any(|t| t == expected)
                })
        },
    )
    .await;
    assert_converged_pair(
        &a_pre,
        &b_pre,
        CLASSICAL_CIPHERSUITE_ID,
        &[&pre_alice, &pre_bob],
    );
    let classical_epoch = a_pre.protocol.epoch;

    // Phase 2: rolling upgrade Bob from classical-only to PQ-default against
    // the exact same persisted account home directory.
    bob.shutdown().await;
    let mut bob = spawn_node("bob", false, "pq");
    let bob_id_after = bob
        .initialize(bob_state_root, relay_urls.clone(), blossom_urls.clone())
        .await;
    assert_eq!(
        bob_id_after, bob_id,
        "rolling upgrade must preserve Bob's persisted account identity"
    );
    bob.configure_peers(peers.clone()).await;
    bob.select_group("main", &group_id_hex).await;

    let (a_mid, b_mid) = wait_for_pair(
        &mut alice,
        &mut bob,
        &format!("{prefix}-bob-leaf-refresh"),
        true,
        |a, b| {
            has_reinit_pq_successor(a, b, expected_pq)
                || (a.protocol.state_commitment_sha256 == b.protocol.state_commitment_sha256
                    && a.protocol.epoch > classical_epoch)
        },
    )
    .await;

    // Reopen Alice against her persisted root so her first maintenance pass
    // immediately reads readiness (avoiding the 10-minute recheck cadence).
    if !has_reinit_pq_successor(&a_mid, &b_mid, expected_pq) {
        alice.shutdown().await;
        alice = spawn_node("alice", false, "phase2");
        let alice_id_after = alice
            .initialize(alice_state_root, relay_urls, blossom_urls)
            .await;
        assert_eq!(alice_id_after, alice_id);
        alice.configure_peers(peers).await;
        alice.select_group("main", &group_id_hex).await;
    }

    let (a_upgraded, b_upgraded) = wait_for_pair(
        &mut alice,
        &mut bob,
        &format!("{prefix}-reinit-upgrade"),
        true,
        |a, b| has_reinit_pq_successor(a, b, expected_pq),
    )
    .await;
    assert_converged_pair(
        &a_upgraded,
        &b_upgraded,
        expected_pq,
        &[&pre_alice, &pre_bob],
    );

    // Phase 3: bidirectional messaging across the ReInit successor proves both
    // participants share one single 0x0020 successor group with full continuity.
    alice.send_application("post-alice", &post_alice).await;
    bob.send_application("post-bob", &post_bob).await;
    let (a_final, b_final) = wait_for_pair(
        &mut alice,
        &mut bob,
        &format!("{prefix}-post-reinit-continuity"),
        false,
        |a, b| {
            has_reinit_pq_successor(a, b, expected_pq)
                && [&pre_alice, &pre_bob, &post_alice, &post_bob]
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
        },
    )
    .await;
    assert_converged_pair(
        &a_final,
        &b_final,
        expected_pq,
        &[&pre_alice, &pre_bob, &post_alice, &post_bob],
    );
    for obs in [&a_final, &b_final] {
        assert!(
            obs.protocol
                .required_app_components
                .contains(&GROUP_REINIT_COMPONENT_ID)
        );
        assert!(
            obs.protocol
                .required_app_components
                .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        );
    }

    alice.shutdown().await;
    bob.shutdown().await;
}

//! Real OCI runtime coverage. Kept ignored in the default lane because it
//! requires a prebuilt Linux campaign image and a Docker/Podman daemon.

use std::path::{Path, PathBuf};

use cgka_conformance_simulator::process_orchestrator::ProcessScenarioReportV1;
use cgka_conformance_simulator::{
    QuiescencePolicy, ScenarioAccountV2, ScenarioDeviceV2, ScenarioProcessV2, ScenarioRelayV2,
    ScenarioSpec, ScenarioStep, ScenarioTopologyV2, assert_default_protocol_projection_pq,
    canonical_scenario_ir_sha256, cross_route_app_runtime_recovery_public_scenario,
    validate_cross_route_public_process_report,
};
use convergence_campaign_runner::{
    ContainerBackendV1, DistributedBackendV1, DistributedCampaignManifestV1, DistributedFaultV1,
    DistributedParticipantV1, FaultPeerV1, OciRuntimeV1, ParticipantCiphersuiteModeV1,
    ScenarioArtifactV1, ScheduledFaultV1, run_manifest,
};
use sha2::Digest;

use crate::node_driver::{
    CLASSICAL_CIPHERSUITE_ID, GROUP_REINIT_COMPONENT_ID, assert_converged_pair,
};

struct ContainerArtifactRoot {
    _temporary: Option<tempfile::TempDir>,
    path: PathBuf,
}

impl ContainerArtifactRoot {
    fn for_campaign(campaign: &str) -> Self {
        Self::for_campaign_in(
            std::env::var_os("CGKA_DISTRIBUTED_ARTIFACTS_DIR").map(PathBuf::from),
            campaign,
        )
    }

    fn for_campaign_in(base: Option<PathBuf>, campaign: &str) -> Self {
        if let Some(base) = base {
            let path = base.join(campaign);
            fs_private::create_dir_all_private(&path).unwrap();
            return Self {
                _temporary: None,
                path,
            };
        }
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().to_path_buf();
        Self {
            _temporary: Some(temporary),
            path,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

fn in_group(action: ScenarioStep) -> ScenarioStep {
    ScenarioStep::InGroup {
        group: "main".into(),
        action: Box::new(action),
    }
}

fn smoke_scenario() -> ScenarioSpec {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    ScenarioSpec {
        name: "distributed-container-smoke/v1".into(),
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
                    binary_version: "container-current".into(),
                    policy_version: "marmot-convergence-v1".into(),
                    relays: vec!["relay:primary".into()],
                })
                .collect(),
            groups: Vec::new(),
            relays: vec![ScenarioRelayV2 {
                id: "relay:primary".into(),
                implementation_version: "retained-container-v1".into(),
                policy_version: "retain-all-v1".into(),
            }],
        },
        steps: vec![
            in_group(ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "container smoke".into(),
                invitees: vec!["bob".into()],
                required_features: Vec::new(),
                initial_admins: Some(vec!["alice".into()]),
                pending: "create".into(),
            }),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            ScenarioStep::Barrier {
                name: "shape-network".into(),
            },
            in_group(ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: "synthetic-container-message".into(),
            }),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            ScenarioStep::Barrier {
                name: "reset-network".into(),
            },
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            // The marmot_app_process adapter deliberately omits
            // ExactConformanceObservation. AwaitQuiescence is its supported
            // exactness gate: it fails unless every node reports one shared
            // state_commitment_sha256 and an observably quiescent projection.
            ScenarioStep::AwaitQuiescence {
                policy: QuiescencePolicy::default(),
            },
        ],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires `docker build -f Dockerfile.convergence-campaign -t marmot-conformance:local .`"]
async fn real_container_nodes_survive_network_shaping_and_reach_exact_state() {
    let root = tempfile::tempdir().unwrap();
    let scenario_path = root.path().join("scenario.json");
    let scenario_bytes = serde_json::to_vec_pretty(&smoke_scenario()).unwrap();
    fs_private::write_private(&scenario_path, &scenario_bytes).unwrap();
    let image = std::env::var("CGKA_CONVERGENCE_IMAGE")
        .unwrap_or_else(|_| "marmot-conformance:local".into());
    let manifest = DistributedCampaignManifestV1 {
        schema_version: "1".into(),
        campaign_id: "distributed-container-smoke-v1".into(),
        scenario: ScenarioArtifactV1 {
            path: scenario_path,
            sha256: hex::encode(sha2::Sha256::digest(&scenario_bytes)),
            canonical_ir_sha256: None,
        },
        participants: ["alice", "bob"]
            .into_iter()
            .map(|id| DistributedParticipantV1 {
                id: id.into(),
                build_id: "current".into(),
                container_image: None,
                ciphersuite_mode: Default::default(),
            })
            .collect(),
        backend: DistributedBackendV1::Container(ContainerBackendV1 {
            runtime: OciRuntimeV1::Docker,
            namespace: format!("marmot-smoke-{}", std::process::id()),
            allow_mutable_image_references: true,
            allow_cleartext_isolated_relay: true,
            enable_retained_relay_control: false,
            enable_blossom_sidecar: false,
            default_participant_image: image.clone(),
            relay_image: image,
            relay_command: vec![
                "cgka-conformance-relay".into(),
                "--bind".into(),
                "0.0.0.0:8080".into(),
            ],
            node_command: vec!["cgka-conformance-node".into()],
        }),
        faults: vec![
            ScheduledFaultV1 {
                at_barrier: "shape-network".into(),
                action: DistributedFaultV1::NetworkShape {
                    participant: "bob".into(),
                    latency_ms: 50,
                    jitter_ms: 5,
                    loss_basis_points: 0,
                    bandwidth_kbit: 10_000,
                },
            },
            ScheduledFaultV1 {
                at_barrier: "reset-network".into(),
                action: DistributedFaultV1::NetworkReset {
                    participant: "bob".into(),
                },
            },
        ],
        output_dir: root.path().join("output"),
    };
    let receipt = run_manifest(&manifest).await.unwrap();
    assert!(receipt.completed, "{receipt:#?}");
    let process_report: ProcessScenarioReportV1 =
        serde_json::from_slice(&std::fs::read(receipt.process_report.as_ref().unwrap()).unwrap())
            .unwrap();
    assert!(process_report.completed);
    assert!(!process_report.observations.is_empty());
    for observation in &process_report.observations {
        assert_default_protocol_projection_pq(&observation.protocol);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires `docker build -f Dockerfile.convergence-campaign -t marmot-conformance:local .`"]
async fn four_party_cross_route_recovery_containers_match_unified_route() {
    let root = ContainerArtifactRoot::for_campaign("cross-route-container-v1");
    let scenario = cross_route_app_runtime_recovery_public_scenario();
    let scenario_path = root.path().join("canonical-scenario.json");
    let scenario_bytes = serde_json::to_vec_pretty(&scenario).unwrap();
    fs_private::write_private(&scenario_path, &scenario_bytes).unwrap();
    let canonical_ir_sha256 = canonical_scenario_ir_sha256(&scenario).unwrap();
    let image = std::env::var("CGKA_CONVERGENCE_IMAGE")
        .unwrap_or_else(|_| "marmot-conformance:local".into());
    let manifest = DistributedCampaignManifestV1 {
        schema_version: "1".into(),
        campaign_id: "cross-route-container-v1".into(),
        scenario: ScenarioArtifactV1 {
            path: scenario_path,
            sha256: hex::encode(sha2::Sha256::digest(&scenario_bytes)),
            canonical_ir_sha256: Some(canonical_ir_sha256.clone()),
        },
        participants: scenario
            .clients
            .iter()
            .map(|id| DistributedParticipantV1 {
                id: id.clone(),
                build_id: "current".into(),
                container_image: None,
                ciphersuite_mode: Default::default(),
            })
            .collect(),
        backend: DistributedBackendV1::Container(ContainerBackendV1 {
            runtime: OciRuntimeV1::Docker,
            namespace: format!("marmot-cross-route-{}", std::process::id()),
            allow_mutable_image_references: true,
            allow_cleartext_isolated_relay: true,
            enable_retained_relay_control: true,
            enable_blossom_sidecar: false,
            default_participant_image: image.clone(),
            relay_image: image,
            relay_command: vec![
                "cgka-conformance-relay".into(),
                "--bind".into(),
                "0.0.0.0:8080".into(),
            ],
            node_command: vec!["cgka-conformance-node".into()],
        }),
        faults: Vec::new(),
        output_dir: root.path().join("output"),
    };

    let receipt = run_manifest(&manifest).await.unwrap();
    assert!(receipt.completed, "{receipt:#?}");
    assert_eq!(receipt.backend, "container");
    assert!(receipt.cleanup_failures.is_empty(), "{receipt:#?}");
    let process_report: ProcessScenarioReportV1 =
        serde_json::from_slice(&std::fs::read(receipt.process_report.as_ref().unwrap()).unwrap())
            .unwrap();
    validate_cross_route_public_process_report(&scenario, &process_report).unwrap();
    assert!(!process_report.observations.is_empty());
    for observation in &process_report.observations {
        assert_default_protocol_projection_pq(&observation.protocol);
    }
    assert_eq!(
        process_report.executed_scenario_ir_sha256.as_deref(),
        Some(canonical_ir_sha256.as_str())
    );

    let normalized: DistributedCampaignManifestV1 = serde_json::from_slice(
        &std::fs::read(manifest.output_dir.join("normalized-manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        normalized.scenario.canonical_ir_sha256.as_deref(),
        Some(canonical_ir_sha256.as_str())
    );
}

fn mixed_classical_pq_container_scenario() -> ScenarioSpec {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    ScenarioSpec {
        name: "mixed-classical-pq-container-faults/v1".into(),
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
                    binary_version: "container-current".into(),
                    policy_version: "marmot-convergence-v1".into(),
                    relays: vec!["relay:primary".into()],
                })
                .collect(),
            groups: Vec::new(),
            relays: vec![ScenarioRelayV2 {
                id: "relay:primary".into(),
                implementation_version: "retained-container-v1".into(),
                policy_version: "retain-all-v1".into(),
            }],
        },
        steps: vec![
            in_group(ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "mixed container pq".into(),
                invitees: vec!["bob".into()],
                required_features: Vec::new(),
                initial_admins: Some(vec!["alice".into()]),
                pending: "create".into(),
            }),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            ScenarioStep::Barrier {
                name: "shape-loss".into(),
            },
            in_group(ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: "pre-partition-under-loss".into(),
            }),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            ScenarioStep::Barrier {
                name: "reset-shape".into(),
            },
            ScenarioStep::Barrier {
                name: "partition-bob".into(),
            },
            in_group(ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: "while-bob-partitioned".into(),
            }),
            ScenarioStep::Barrier {
                name: "heal-bob".into(),
            },
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            ScenarioStep::Barrier {
                name: "crash-bob".into(),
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
#[ignore = "requires `docker build -f Dockerfile.convergence-campaign -t marmot-conformance:local .`"]
async fn mixed_classical_and_pq_containers_converge_on_classical_under_faults_and_restart() {
    let root = ContainerArtifactRoot::for_campaign("mixed-classical-pq-container-v1");
    let scenario = mixed_classical_pq_container_scenario();
    let scenario_path = root.path().join("scenario.json");
    let scenario_bytes = serde_json::to_vec_pretty(&scenario).unwrap();
    fs_private::write_private(&scenario_path, &scenario_bytes).unwrap();
    let image = std::env::var("CGKA_CONVERGENCE_IMAGE")
        .unwrap_or_else(|_| "marmot-conformance:local".into());
    let manifest = DistributedCampaignManifestV1 {
        schema_version: "1".into(),
        campaign_id: "mixed-classical-pq-container-v1".into(),
        scenario: ScenarioArtifactV1 {
            path: scenario_path,
            sha256: hex::encode(sha2::Sha256::digest(&scenario_bytes)),
            canonical_ir_sha256: None,
        },
        participants: vec![
            DistributedParticipantV1 {
                id: "alice".into(),
                build_id: "pq-default".into(),
                container_image: None,
                ciphersuite_mode: ParticipantCiphersuiteModeV1::Default,
            },
            DistributedParticipantV1 {
                id: "bob".into(),
                build_id: "classical-only".into(),
                container_image: None,
                ciphersuite_mode: ParticipantCiphersuiteModeV1::ClassicalOnly,
            },
        ],
        backend: DistributedBackendV1::Container(ContainerBackendV1 {
            runtime: OciRuntimeV1::Docker,
            namespace: format!("marmot-mixed-pq-{}", std::process::id()),
            allow_mutable_image_references: true,
            allow_cleartext_isolated_relay: true,
            enable_retained_relay_control: false,
            enable_blossom_sidecar: true,
            default_participant_image: image.clone(),
            relay_image: image,
            relay_command: vec![
                "cgka-conformance-relay".into(),
                "--bind".into(),
                "0.0.0.0:8080".into(),
            ],
            node_command: vec!["cgka-conformance-node".into()],
        }),
        faults: vec![
            ScheduledFaultV1 {
                at_barrier: "shape-loss".into(),
                action: DistributedFaultV1::NetworkShape {
                    participant: "bob".into(),
                    latency_ms: 40,
                    jitter_ms: 5,
                    loss_basis_points: 500,
                    bandwidth_kbit: 10_000,
                },
            },
            ScheduledFaultV1 {
                at_barrier: "reset-shape".into(),
                action: DistributedFaultV1::NetworkReset {
                    participant: "bob".into(),
                },
            },
            ScheduledFaultV1 {
                at_barrier: "partition-bob".into(),
                action: DistributedFaultV1::NetworkPartition {
                    participant: "bob".into(),
                    peer: FaultPeerV1::Relay,
                },
            },
            ScheduledFaultV1 {
                at_barrier: "heal-bob".into(),
                action: DistributedFaultV1::NetworkHeal {
                    participant: "bob".into(),
                    peer: FaultPeerV1::Relay,
                },
            },
            ScheduledFaultV1 {
                at_barrier: "crash-bob".into(),
                action: DistributedFaultV1::CrashParticipantHost {
                    participant: "bob".into(),
                },
            },
        ],
        output_dir: root.path().join("output"),
    };

    let receipt = run_manifest(&manifest).await.unwrap();
    assert!(receipt.completed, "{receipt:#?}");
    assert!(receipt.cleanup_failures.is_empty(), "{receipt:#?}");
    let process_report: ProcessScenarioReportV1 =
        serde_json::from_slice(&std::fs::read(receipt.process_report.as_ref().unwrap()).unwrap())
            .unwrap();
    assert!(process_report.completed, "{process_report:#?}");
    let terminal: Vec<_> = process_report.observations.iter().rev().take(2).collect();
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
            "pre-partition-under-loss",
            "while-bob-partitioned",
            "post-restart-from-classical-bob",
        ],
    );
    assert!(
        !alice
            .protocol
            .required_app_components
            .contains(&GROUP_REINIT_COMPONENT_ID),
        "mixed classical+PQ container campaign must not prematurely upgrade"
    );
}

#[cfg(feature = "test-policy-overrides")]
struct DockerResourcesGuard {
    network: String,
    containers: Vec<String>,
    cleaned: bool,
}

#[cfg(feature = "test-policy-overrides")]
impl DockerResourcesGuard {
    async fn cleanup_and_verify(mut self) {
        let budget = convergence_campaign_runner::INFRASTRUCTURE_COMMAND_TIMEOUT;
        for container in &self.containers {
            let output = tokio::time::timeout(
                budget,
                tokio::process::Command::new("docker")
                    .args(["rm", "--force", container])
                    .output(),
            )
            .await
            .expect("docker rm timed out")
            .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() || stderr.contains("No such container"),
                "failed to remove container {container}: {stderr}"
            );
            let inspect = tokio::time::timeout(
                budget,
                tokio::process::Command::new("docker")
                    .args(["inspect", container])
                    .output(),
            )
            .await
            .expect("docker inspect timed out")
            .unwrap();
            assert!(
                !inspect.status.success(),
                "container {container} still exists after cleanup"
            );
        }
        let output = tokio::time::timeout(
            budget,
            tokio::process::Command::new("docker")
                .args(["network", "rm", &self.network])
                .output(),
        )
        .await
        .expect("docker network rm timed out")
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() || stderr.contains("not found"),
            "failed to remove network {}: {stderr}",
            self.network
        );
        let inspect = tokio::time::timeout(
            budget,
            tokio::process::Command::new("docker")
                .args(["network", "inspect", &self.network])
                .output(),
        )
        .await
        .expect("docker network inspect timed out")
        .unwrap();
        assert!(
            !inspect.status.success(),
            "network {} still exists after cleanup",
            self.network
        );
        self.cleaned = true;
    }
}

#[cfg(feature = "test-policy-overrides")]
impl Drop for DockerResourcesGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        for container in &self.containers {
            let _ = std::process::Command::new("docker")
                .args(["rm", "--force", container])
                .status();
        }
        let _ = std::process::Command::new("docker")
            .args(["network", "rm", &self.network])
            .status();
    }
}

#[cfg(all(unix, feature = "test-policy-overrides"))]
fn container_non_root_user() -> String {
    // SAFETY: libc exposes these host identity getters without preconditions.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    assert_ne!(uid, 0, "container participants must run non-root");
    format!("{uid}:{gid}")
}

#[cfg(all(not(unix), feature = "test-policy-overrides"))]
fn container_non_root_user() -> String {
    "65532:65532".into()
}

#[cfg(feature = "test-policy-overrides")]
struct RollingContainerEnv<'a> {
    token: &'a str,
    network: &'a str,
    user: &'a str,
    image: &'a str,
    alice_host_dir: &'a Path,
    bob_host_dir: &'a Path,
    log_dir: &'a Path,
}

#[cfg(feature = "test-policy-overrides")]
impl RollingContainerEnv<'_> {
    fn spawn(
        &self,
        participant: &str,
        classical_only: bool,
        phase: &str,
    ) -> crate::node_driver::NodeClient {
        let host_state_dir = if participant == "alice" {
            self.alice_host_dir
        } else {
            self.bob_host_dir
        };
        let container_name = format!("{}-{participant}-{phase}", self.token);
        let mount = format!(
            "type=bind,src={},dst=/campaign",
            host_state_dir.to_str().expect("UTF-8 state dir")
        );
        let mut args = vec![
            "run".into(),
            "--rm".into(),
            "--interactive".into(),
            "--init".into(),
            "--name".into(),
            container_name,
            "--network".into(),
            self.network.into(),
            "--user".into(),
            self.user.into(),
            "--mount".into(),
            mount,
            self.image.into(),
            "cgka-conformance-node".into(),
            "--allow-cleartext-isolated-relay".into(),
            "--relay-proxy-listen".into(),
            "127.0.0.1:18080".into(),
            "--blossom-proxy-listen".into(),
            "127.0.0.1:18081".into(),
            "--blossom-url".into(),
            "http://127.0.0.1:18081".into(),
            "--immediate-maintenance".into(),
        ];
        if classical_only {
            args.push("--classical-only".into());
        }
        crate::node_driver::NodeClient::spawn(
            participant,
            "docker",
            &args,
            &self.log_dir.join(format!("{participant}-{phase}.log")),
        )
    }
}

#[cfg(feature = "test-policy-overrides")]
struct RollingContainerPaths {
    artifact_root: ContainerArtifactRoot,
    // Kept outside `artifact_root` (`CGKA_DISTRIBUTED_ARTIFACTS_DIR`) so
    // bind-mounted account homes (`secret.json` and SQLCipher DBs) never enter
    // uploaded CI evidence, even if a container step fails or unwinds.
    _state_root: tempfile::TempDir,
    alice_host_dir: PathBuf,
    bob_host_dir: PathBuf,
    log_dir: PathBuf,
}

#[cfg(feature = "test-policy-overrides")]
impl RollingContainerPaths {
    fn new(artifact_root: ContainerArtifactRoot) -> Self {
        let state_root = tempfile::Builder::new()
            .prefix("mdk-rolling-container-state-")
            .tempdir()
            .unwrap();
        let alice_host_dir = state_root.path().join("alice");
        let bob_host_dir = state_root.path().join("bob");
        let log_dir = artifact_root.path().join("logs");
        fs_private::create_dir_all_private(&alice_host_dir).unwrap();
        fs_private::create_dir_all_private(&bob_host_dir).unwrap();
        fs_private::create_dir_all_private(&log_dir).unwrap();
        let canonical_artifact_root = std::fs::canonicalize(artifact_root.path()).unwrap();
        let alice_host_dir = std::fs::canonicalize(&alice_host_dir).unwrap();
        let bob_host_dir = std::fs::canonicalize(&bob_host_dir).unwrap();
        assert!(
            !alice_host_dir.starts_with(&canonical_artifact_root),
            "alice account home must stay outside uploaded artifact root"
        );
        assert!(
            !bob_host_dir.starts_with(&canonical_artifact_root),
            "bob account home must stay outside uploaded artifact root"
        );
        Self {
            artifact_root,
            _state_root: state_root,
            alice_host_dir,
            bob_host_dir,
            log_dir,
        }
    }
}

#[cfg(feature = "test-policy-overrides")]
#[test]
fn rolling_container_paths_keep_account_homes_outside_artifact_root() {
    let retained_parent = tempfile::tempdir().unwrap();
    let artifact_root = ContainerArtifactRoot::for_campaign_in(
        Some(retained_parent.path().to_path_buf()),
        "rolling-upgrade-pq-container-v1",
    );
    let artifact_dir = artifact_root.path().to_path_buf();
    let (alice_secret, bob_secret, log_file);
    {
        let paths = RollingContainerPaths::new(artifact_root);
        let canonical_artifact = std::fs::canonicalize(paths.artifact_root.path()).unwrap();
        assert!(!paths.alice_host_dir.starts_with(&canonical_artifact));
        assert!(!paths.bob_host_dir.starts_with(&canonical_artifact));
        assert!(paths.log_dir.starts_with(&artifact_dir));

        alice_secret = paths.alice_host_dir.join("accounts/alice/secret.json");
        bob_secret = paths.bob_host_dir.join("accounts/bob/secret.json");
        fs_private::create_dir_all_private(alice_secret.parent().unwrap()).unwrap();
        fs_private::create_dir_all_private(bob_secret.parent().unwrap()).unwrap();
        fs_private::write_private(&alice_secret, b"{\"synthetic\":true}").unwrap();
        fs_private::write_private(&bob_secret, b"{\"synthetic\":true}").unwrap();
        log_file = paths.log_dir.join("alice-phase1.log");
        fs_private::write_private(&log_file, b"ok\n").unwrap();

        assert!(alice_secret.is_file());
        assert!(bob_secret.is_file());
    }
    assert!(
        !alice_secret.exists() && !bob_secret.exists(),
        "ephemeral container account homes must be removed on drop"
    );
    assert!(log_file.is_file(), "sanitized stderr log stays retained");
    let retained_entries: Vec<_> = std::fs::read_dir(&artifact_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(retained_entries, vec![std::ffi::OsString::from("logs")]);
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires `docker build -f Dockerfile.convergence-campaign --build-arg CARGO_FEATURES=test-policy-overrides -t marmot-conformance:local-fast .`"]
async fn rolling_upgrade_classical_to_pq_containers_converge_on_reinit_successor() {
    let expected_pq = cgka_conformance_simulator::expected_default_app_ciphersuite_id();
    assert_ne!(expected_pq, CLASSICAL_CIPHERSUITE_ID);

    // Declared before `DockerResourcesGuard` so unwind drops containers before
    // deleting the ephemeral bind-mounted account homes in `_state_root`.
    let paths = RollingContainerPaths::new(ContainerArtifactRoot::for_campaign(
        "rolling-upgrade-pq-container-v1",
    ));

    let image = std::env::var("CGKA_CONVERGENCE_FAST_IMAGE")
        .unwrap_or_else(|_| "marmot-conformance:local-fast".into());
    let token = format!(
        "marmot-rolling-{}-{}",
        std::process::id(),
        hex::encode(
            &sha2::Sha256::digest(paths.artifact_root.path().to_string_lossy().as_bytes())[..4]
        )
    );
    let network = format!("{token}-net");
    let relay_name = format!("{token}-relay");
    let guard = DockerResourcesGuard {
        network: network.clone(),
        containers: vec![
            format!("{token}-bob-pq"),
            format!("{token}-bob-classical"),
            format!("{token}-alice-phase2"),
            format!("{token}-alice-phase1"),
            relay_name.clone(),
        ],
        cleaned: false,
    };

    let status = tokio::process::Command::new("docker")
        .args(["network", "create", &network])
        .status()
        .await
        .unwrap();
    assert!(status.success(), "docker network create failed");

    let status = tokio::process::Command::new("docker")
        .args([
            "run",
            "--detach",
            "--rm",
            "--name",
            &relay_name,
            "--network",
            &network,
            "--network-alias",
            convergence_campaign_runner::ISOLATED_RELAY_NETWORK_ALIAS,
            &image,
            "cgka-conformance-relay",
            "--bind",
            "0.0.0.0:8080",
            "--blossom-bind",
            &format!(
                "0.0.0.0:{}",
                convergence_campaign_runner::ISOLATED_BLOSSOM_PORT
            ),
            "--blossom-advertise-url",
            "http://127.0.0.1:18081",
        ])
        .status()
        .await
        .unwrap();
    assert!(status.success(), "docker relay start failed");

    let user = container_non_root_user();
    let env = RollingContainerEnv {
        token: &token,
        network: &network,
        user: &user,
        image: &image,
        alice_host_dir: &paths.alice_host_dir,
        bob_host_dir: &paths.bob_host_dir,
        log_dir: &paths.log_dir,
    };
    let container_state_root = PathBuf::from("/campaign");
    crate::node_driver::run_rolling_upgrade_reinit_journey(
        "container",
        expected_pq,
        vec!["ws://127.0.0.1:18080".to_owned()],
        vec!["http://127.0.0.1:18081".to_owned()],
        container_state_root.clone(),
        container_state_root,
        |participant, classical_only, phase| env.spawn(participant, classical_only, phase),
    )
    .await;
    guard.cleanup_and_verify().await;
}

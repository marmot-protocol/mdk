use std::collections::BTreeMap;
use std::path::PathBuf;

use cgka_conformance_simulator::process_orchestrator::{
    ProcessNodeLaunchV1, process_participant_token,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest::{
    ContainerBackendV1, DistributedBackendV1, DistributedCampaignManifestV1, DistributedFaultV1,
    FaultPeerV1, ParticipantCiphersuiteModeV1,
};
use crate::{ISOLATED_BLOSSOM_PORT, ISOLATED_RELAY_NETWORK_ALIAS, RunnerError};

pub const DISTRIBUTED_EXECUTION_PLAN_VERSION: &str = "1";
pub(crate) const NODE_RELAY_PROXY_LISTEN: &str = "127.0.0.1:18080";
pub(crate) const NODE_BLOSSOM_PROXY_LISTEN: &str = "127.0.0.1:18081";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributedExecutionPlanV1 {
    pub schema_version: String,
    pub campaign_id: String,
    pub backend: String,
    pub setup: Vec<PlannedCommandV1>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub faults: BTreeMap<String, Vec<PlannedFaultV1>>,
    pub cleanup: Vec<PlannedCommandV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_driver: Option<PlannedCommandV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedFaultV1 {
    pub manifest_index: usize,
    pub commands: Vec<PlannedCommandV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rollbacks: Vec<PlannedCommandV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedCommandV1 {
    pub purpose: String,
    pub program: String,
    pub args: Vec<String>,
    #[serde(default = "default_success_codes")]
    pub success_exit_codes: Vec<i32>,
}

fn default_success_codes() -> Vec<i32> {
    vec![0]
}

impl PlannedCommandV1 {
    fn exact(purpose: impl Into<String>, program: impl Into<String>, args: Vec<String>) -> Self {
        Self::accepting(purpose, program, args, vec![0])
    }

    fn accepting(
        purpose: impl Into<String>,
        program: impl Into<String>,
        args: Vec<String>,
        success_exit_codes: Vec<i32>,
    ) -> Self {
        Self {
            purpose: purpose.into(),
            program: program.into(),
            args,
            success_exit_codes,
        }
    }

    fn idempotent(
        purpose: impl Into<String>,
        program: impl Into<String>,
        args: Vec<String>,
    ) -> Self {
        Self::accepting(purpose, program, args, vec![0, 1, 2])
    }
}

pub fn build_execution_plan(
    manifest: &DistributedCampaignManifestV1,
) -> Result<DistributedExecutionPlanV1, RunnerError> {
    manifest.validate()?;
    match &manifest.backend {
        DistributedBackendV1::Container(container) => container_plan(manifest, container),
        DistributedBackendV1::VirtualMachine(vm) => {
            let normalized_manifest = manifest.output_dir.join("normalized-manifest.json");
            let normalized_manifest = utf8_path(&normalized_manifest, "normalized_manifest")?;
            let scenario_path = manifest.output_dir.join("canonical-scenario.json");
            let scenario = utf8_path(&scenario_path, "scenario")?;
            let output_dir = utf8_path(&manifest.output_dir, "output_dir")?;
            let driver = utf8_path(&vm.driver, "vm_driver")?;
            let participant_count = manifest.participants.len().to_string();
            let render_args = |args: &[String]| {
                args.iter()
                    .map(|argument| {
                        argument
                            .replace("{manifest}", normalized_manifest)
                            .replace("{scenario}", scenario)
                            .replace("{output_dir}", output_dir)
                            .replace("{campaign_id}", &manifest.campaign_id)
                            .replace("{participant_count}", &participant_count)
                    })
                    .collect()
            };
            let args = render_args(&vm.driver_args);
            let cleanup_args = render_args(&vm.cleanup_args);
            Ok(DistributedExecutionPlanV1 {
                schema_version: DISTRIBUTED_EXECUTION_PLAN_VERSION.into(),
                campaign_id: manifest.campaign_id.clone(),
                backend: "virtual_machine".into(),
                setup: Vec::new(),
                faults: BTreeMap::new(),
                cleanup: vec![PlannedCommandV1::exact(
                    "cleanup_external_vm_campaign",
                    driver,
                    cleanup_args,
                )],
                vm_driver: Some(PlannedCommandV1::exact(
                    "run_external_vm_campaign",
                    driver,
                    args,
                )),
            })
        }
    }
}

fn container_plan(
    manifest: &DistributedCampaignManifestV1,
    container: &ContainerBackendV1,
) -> Result<DistributedExecutionPlanV1, RunnerError> {
    let runtime = container.runtime.executable();
    let network = format!("{}-{{resource_token}}-network", container.namespace);
    let relay = format!("{}-{{resource_token}}-relay", container.namespace);
    let label = format!("io.marmot.convergence={}", manifest.campaign_id);
    let mut relay_args = vec![
        "run".into(),
        "--detach".into(),
        "--rm".into(),
        "--name".into(),
        relay.clone(),
        "--network".into(),
        network.clone(),
        "--network-alias".into(),
        ISOLATED_RELAY_NETWORK_ALIAS.into(),
        "--label".into(),
        label.clone(),
    ];
    if container.enable_retained_relay_control {
        relay_args.extend([
            "--user".into(),
            participant_container_user()?,
            "--mount".into(),
            "type=bind,src={relay_control_root},dst=/campaign-relay-control".into(),
        ]);
    }
    relay_args.push(container.relay_image.clone());
    relay_args.extend_from_slice(&container.relay_command);
    if container.enable_retained_relay_control {
        relay_args.extend(["--control-root".into(), "/campaign-relay-control".into()]);
    }
    if container.enable_blossom_sidecar {
        relay_args.extend([
            "--blossom-bind".into(),
            format!("0.0.0.0:{ISOLATED_BLOSSOM_PORT}"),
            "--blossom-advertise-url".into(),
            format!("http://{NODE_BLOSSOM_PROXY_LISTEN}"),
        ]);
    }
    let setup = vec![
        PlannedCommandV1::exact(
            "create_isolated_network",
            runtime,
            vec![
                "network".into(),
                "create".into(),
                "--label".into(),
                label,
                network.clone(),
            ],
        ),
        PlannedCommandV1::exact("start_retained_relay", runtime, relay_args),
    ];

    let mut faults = BTreeMap::<String, Vec<PlannedFaultV1>>::new();
    for (manifest_index, fault) in manifest.faults.iter().enumerate() {
        let (commands, rollbacks) = container_fault_commands(
            runtime,
            &relay,
            &container.default_participant_image,
            &fault.action,
        );
        faults
            .entry(fault.at_barrier.clone())
            .or_default()
            .push(PlannedFaultV1 {
                manifest_index,
                commands,
                rollbacks,
            });
    }
    let cleanup = vec![
        PlannedCommandV1::idempotent(
            "remove_retained_relay",
            runtime,
            vec!["rm".into(), "--force".into(), relay],
        ),
        PlannedCommandV1::idempotent(
            "remove_isolated_network",
            runtime,
            vec!["network".into(), "rm".into(), network],
        ),
    ];
    Ok(DistributedExecutionPlanV1 {
        schema_version: DISTRIBUTED_EXECUTION_PLAN_VERSION.into(),
        campaign_id: manifest.campaign_id.clone(),
        backend: "container".into(),
        setup,
        faults,
        cleanup,
        vm_driver: None,
    })
}

pub fn container_node_launch(
    manifest: &DistributedCampaignManifestV1,
    resource_token: &str,
) -> Result<ProcessNodeLaunchV1, RunnerError> {
    manifest.validate()?;
    if resource_token.is_empty()
        || resource_token.len() > 64
        || !resource_token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(RunnerError::validation(
            "unsafe_resource_token",
            "container resource token must use 1-64 alphanumeric or hyphen characters",
        ));
    }
    let DistributedBackendV1::Container(container) = &manifest.backend else {
        return Err(RunnerError::validation(
            "container_backend_required",
            "container node launch is unavailable for VM manifests",
        ));
    };
    let runtime = container.runtime.executable();
    let network = format!("{}-{resource_token}-network", container.namespace);
    let participant_user = participant_container_user()?;
    let mut args_by_participant = BTreeMap::new();
    for participant in &manifest.participants {
        let image = participant
            .container_image
            .as_ref()
            .unwrap_or(&container.default_participant_image);
        let mut node_args = vec![
            "run".into(),
            "--rm".into(),
            "--interactive".into(),
            "--init".into(),
            "--name".into(),
            "{run_token}-{participant}".into(),
            "--network".into(),
            network.clone(),
            "--user".into(),
            participant_user.clone(),
            "--mount".into(),
            "type=bind,src={host_run_root},dst={child_run_root}".into(),
            image.clone(),
        ];
        node_args.extend_from_slice(&container.node_command);
        node_args.extend([
            "--allow-cleartext-isolated-relay".into(),
            "--relay-proxy-listen".into(),
            NODE_RELAY_PROXY_LISTEN.into(),
        ]);
        if container.enable_blossom_sidecar {
            node_args.extend([
                "--blossom-proxy-listen".into(),
                NODE_BLOSSOM_PROXY_LISTEN.into(),
                "--blossom-url".into(),
                format!("http://{NODE_BLOSSOM_PROXY_LISTEN}"),
            ]);
        }
        if participant.ciphersuite_mode == ParticipantCiphersuiteModeV1::ClassicalOnly {
            node_args.push("--classical-only".into());
        }
        args_by_participant.insert(participant.id.clone(), node_args);
    }
    Ok(ProcessNodeLaunchV1 {
        program: PathBuf::from(runtime),
        args: Vec::new(),
        args_by_participant,
        child_run_root: Some(PathBuf::from("/campaign")),
        blossom_endpoints: if container.enable_blossom_sidecar {
            vec![format!("http://{NODE_BLOSSOM_PROXY_LISTEN}")]
        } else {
            Vec::new()
        },
        relay_max_event_bytes: None,
    })
}

fn container_fault_commands(
    runtime: &str,
    relay: &str,
    fault_injector_image: &str,
    fault: &DistributedFaultV1,
) -> (Vec<PlannedCommandV1>, Vec<PlannedCommandV1>) {
    let commands = match fault {
        DistributedFaultV1::NetworkPartition { participant, peer }
        | DistributedFaultV1::NetworkHeal { participant, peer } => {
            let partitioning = matches!(fault, DistributedFaultV1::NetworkPartition { .. });
            let peer_id = peer_container(peer, relay);
            let peer_ip = match peer {
                FaultPeerV1::Relay => "{relay_ip}",
                FaultPeerV1::Participant(_) => &peer_id,
            };
            return partition_and_heal(
                runtime,
                fault_injector_image,
                participant,
                &peer_id,
                peer_ip,
                partitioning,
            );
        }
        DistributedFaultV1::NetworkShape {
            participant,
            latency_ms,
            jitter_ms,
            loss_basis_points,
            bandwidth_kbit,
        } => vec![network_exec(
            runtime,
            fault_injector_image,
            &participant_container(participant),
            "shape_network",
            vec![
                "tc".into(),
                "qdisc".into(),
                "replace".into(),
                "dev".into(),
                "eth0".into(),
                "root".into(),
                "netem".into(),
                "delay".into(),
                format!("{latency_ms}ms"),
                format!("{jitter_ms}ms"),
                "loss".into(),
                format_basis_points(*loss_basis_points),
                "rate".into(),
                format!("{bandwidth_kbit}kbit"),
            ],
            vec![0],
        )],
        DistributedFaultV1::NetworkReset { participant } => {
            vec![network_exec(
                runtime,
                fault_injector_image,
                &participant_container(participant),
                "reset_network_shape",
                vec![
                    "tc".into(),
                    "qdisc".into(),
                    "del".into(),
                    "dev".into(),
                    "eth0".into(),
                    "root".into(),
                ],
                vec![0, 2],
            )]
        }
        DistributedFaultV1::RestartRelay => vec![PlannedCommandV1::exact(
            "restart_relay_host",
            runtime,
            vec!["restart".into(), relay.into()],
        )],
        // The process orchestrator must own the crash/relaunch so its JSONL
        // stdio handles are replaced with the new container process. The
        // runner lowers this manifest fault into CrashProcess + RestartProcess.
        DistributedFaultV1::CrashParticipantHost { .. } => Vec::new(),
        DistributedFaultV1::FillDisk { participant, bytes } => vec![PlannedCommandV1::exact(
            "fill_participant_disk",
            runtime,
            vec![
                "exec".into(),
                participant_container(participant),
                "fallocate".into(),
                "-l".into(),
                bytes.to_string(),
                participant_pressure_path(participant),
            ],
        )],
        DistributedFaultV1::ReleaseDisk { participant } => vec![PlannedCommandV1::idempotent(
            "release_participant_disk",
            "rm",
            vec![
                "-f".into(),
                format!(
                    "{{host_run_root}}/participants/{}/.disk-pressure",
                    process_participant_token(participant)
                ),
            ],
        )],
        DistributedFaultV1::DatabaseContention {
            participant,
            workers,
            bytes_per_worker,
            duration_ms,
        } => vec![PlannedCommandV1::exact(
            "start_database_contention",
            runtime,
            vec![
                "exec".into(),
                "--detach".into(),
                participant_container(participant),
                "stress-ng".into(),
                "--hdd".into(),
                workers.to_string(),
                "--hdd-bytes".into(),
                bytes_per_worker.to_string(),
                "--temp-path".into(),
                participant_state_path(participant),
                "--timeout".into(),
                format!("{}s", duration_ms / 1_000),
            ],
        )],
        DistributedFaultV1::StopDatabaseContention { participant } => {
            vec![PlannedCommandV1::accepting(
                "stop_database_contention",
                runtime,
                vec![
                    "exec".into(),
                    participant_container(participant),
                    "pkill".into(),
                    "-x".into(),
                    "stress-ng".into(),
                ],
                vec![0, 1],
            )]
        }
        DistributedFaultV1::SlowBlockDevice { .. } => Vec::new(),
    };
    (commands, Vec::new())
}

fn partition_and_heal(
    runtime: &str,
    image: &str,
    participant: &str,
    peer: &str,
    peer_ip: &str,
    partitioning: bool,
) -> (Vec<PlannedCommandV1>, Vec<PlannedCommandV1>) {
    let container = participant_container(participant);
    let chain = partition_chain(participant, peer);
    let iptables = |purpose: &str, args: &[&str], codes: &[i32]| {
        let argv = std::iter::once("iptables")
            .chain(args.iter().copied())
            .map(String::from)
            .collect();
        network_exec(runtime, image, &container, purpose, argv, codes.to_vec())
    };
    let chain_op = |purpose, op: &str, codes: &[i32]| iptables(purpose, &[op, &chain], codes);
    let rule = |purpose, op: &str, direction: &str| {
        iptables(
            purpose,
            &[op, &chain, direction, peer_ip, "-j", "REJECT"],
            &[0],
        )
    };
    let jump = |purpose, op: &str, target: &str, codes: &[i32]| {
        iptables(purpose, &[op, target, "-j", &chain], codes)
    };

    let partition = vec![
        chain_op("create_network_partition_chain", "-N", &[0, 1]),
        chain_op("reset_network_partition_chain", "-F", &[0]),
        rule("partition_network_inbound", "-A", "-s"),
        rule("partition_network_outbound", "-A", "-d"),
        jump(
            "remove_stale_inbound_partition_jump",
            "-D",
            "INPUT",
            &[0, 1],
        ),
        jump(
            "remove_stale_outbound_partition_jump",
            "-D",
            "OUTPUT",
            &[0, 1],
        ),
        jump("activate_inbound_partition", "-I", "INPUT", &[0]),
        jump("activate_outbound_partition", "-I", "OUTPUT", &[0]),
        rule("verify_network_partition_inbound_rule", "-C", "-s"),
        rule("verify_network_partition_outbound_rule", "-C", "-d"),
        jump("verify_inbound_partition_active", "-C", "INPUT", &[0]),
        jump("verify_outbound_partition_active", "-C", "OUTPUT", &[0]),
    ];
    let mutation_codes: &[i32] = if partitioning { &[0, 1] } else { &[0] };
    let heal = vec![
        jump(
            "heal_inbound_network_partition",
            "-D",
            "INPUT",
            mutation_codes,
        ),
        jump(
            "heal_outbound_network_partition",
            "-D",
            "OUTPUT",
            mutation_codes,
        ),
        jump("verify_inbound_partition_healed", "-C", "INPUT", &[1]),
        jump("verify_outbound_partition_healed", "-C", "OUTPUT", &[1]),
        chain_op("flush_network_partition_chain", "-F", mutation_codes),
        chain_op("remove_network_partition_chain", "-X", mutation_codes),
        chain_op("verify_network_partition_chain_removed", "-L", &[1]),
    ];
    if partitioning {
        (partition, heal)
    } else {
        (heal, partition)
    }
}

/// Run a network mutation from a short-lived, capability-scoped container
/// sharing the participant's network namespace. Participant processes remain
/// unprivileged; only this dedicated injector receives `NET_ADMIN`.
fn network_exec(
    runtime: &str,
    image: &str,
    participant_container: &str,
    purpose: &str,
    command: Vec<String>,
    success_exit_codes: Vec<i32>,
) -> PlannedCommandV1 {
    let mut args = vec![
        "run".into(),
        "--rm".into(),
        "--network".into(),
        format!("container:{participant_container}"),
        "--user".into(),
        "0:0".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--cap-add".into(),
        "NET_ADMIN".into(),
        image.into(),
    ];
    args.extend(command);
    PlannedCommandV1::accepting(purpose, runtime, args, success_exit_codes)
}

#[cfg(unix)]
fn participant_container_user() -> Result<String, RunnerError> {
    // SAFETY: libc exposes these process identity getters without preconditions.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid == 0 {
        return Err(RunnerError::validation(
            "root_participant_unsupported",
            "container participants must run as a non-root host identity",
        ));
    }
    Ok(format!("{uid}:{gid}"))
}

#[cfg(not(unix))]
fn participant_container_user() -> Result<String, RunnerError> {
    Ok("65532:65532".into())
}

fn participant_container(participant: &str) -> String {
    format!("{{run_token}}-{}", process_participant_token(participant))
}

fn participant_state_path(participant: &str) -> String {
    format!(
        "/campaign/participants/{}",
        process_participant_token(participant)
    )
}

fn participant_pressure_path(participant: &str) -> String {
    format!("{}/.disk-pressure", participant_state_path(participant))
}

fn peer_container(peer: &FaultPeerV1, relay: &str) -> String {
    match peer {
        FaultPeerV1::Relay => relay.into(),
        FaultPeerV1::Participant(participant) => participant_container(participant),
    }
}

fn partition_chain(participant: &str, peer: &str) -> String {
    let digest = Sha256::digest(format!("{participant}\0{peer}"));
    format!("MARMOT_{}", hex::encode(&digest[..8]).to_ascii_uppercase())
}

fn utf8_path<'a>(path: &'a std::path::Path, field: &str) -> Result<&'a str, RunnerError> {
    path.to_str().ok_or_else(|| {
        RunnerError::validation(
            "non_utf8_path",
            format!("{field} must be representable as UTF-8 argv"),
        )
    })
}

fn format_basis_points(value: u16) -> String {
    format!("{}.{:02}%", value / 100, value % 100)
}

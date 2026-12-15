use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use cgka_conformance_simulator::process_orchestrator::{
    ProcessBarrierHook, ProcessOrchestrator, ProcessOrchestratorError, ProcessRelayControl,
    ProcessScenarioReportV1, process_participant_token,
};
use cgka_conformance_simulator::{
    ResolvedScenarioInputV1, ScenarioInputFormatV1, ScenarioSpec, compile_scenario,
    resolve_scenario_input_bytes,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tokio::time::timeout;

use crate::manifest::{DistributedBackendV1, DistributedCampaignManifestV1};
use crate::plan::{
    DistributedExecutionPlanV1, NODE_RELAY_PROXY_LISTEN, PlannedCommandV1, PlannedFaultV1,
    build_execution_plan,
};
use crate::{
    FileProcessRelayControl, RunnerError, container_node_launch, record_distributed_failure,
    verify_manifest_inputs,
};

pub const DISTRIBUTED_RUN_RECEIPT_VERSION: &str = "1";
pub const INFRASTRUCTURE_COMMAND_TIMEOUT: Duration = Duration::from_secs(90);

struct ContainerResourceLease {
    _guard: tempfile::TempDir,
    token: String,
}

impl ContainerResourceLease {
    fn acquire() -> Result<Self, RunnerError> {
        let guard = tempfile::Builder::new()
            .prefix("marmot-campaign-resource-")
            .tempdir()
            .map_err(|error| RunnerError::environment("container_resource_token", error))?;
        let name = guard
            .path()
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| {
                RunnerError::validation(
                    "container_resource_token",
                    "container resource lease has no UTF-8 name",
                )
            })?;
        let digest = Sha256::digest(name.as_bytes());
        Ok(Self {
            _guard: guard,
            token: format!("run-{}", hex::encode(&digest[..16])),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributedRunReceiptV1 {
    pub schema_version: String,
    pub campaign_id: String,
    pub backend: String,
    pub command_receipts: Vec<CommandReceiptV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_report: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cleanup_failures: Vec<String>,
    pub completed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandReceiptV1 {
    pub purpose: String,
    pub exit_code: Option<i32>,
    pub accepted: bool,
}

pub async fn run_manifest(
    manifest: &DistributedCampaignManifestV1,
) -> Result<DistributedRunReceiptV1, RunnerError> {
    let scenario_bytes = verify_manifest_inputs(manifest)?;
    let scenario_input = validate_scenario_bytes(manifest, &scenario_bytes)?;
    let mut normalized_manifest = manifest.clone();
    normalized_manifest.scenario.canonical_ir_sha256 =
        Some(scenario_input.provenance.canonical_ir_sha256.clone());
    let plan = build_execution_plan(&normalized_manifest)?;
    fs_private::create_dir_all_private(&normalized_manifest.output_dir)
        .map_err(|error| RunnerError::environment("output_directory", error))?;
    if matches!(
        &normalized_manifest.backend,
        DistributedBackendV1::VirtualMachine(_)
    ) {
        fs_private::write_private(
            &normalized_manifest
                .output_dir
                .join("canonical-scenario.json"),
            &serde_json::to_vec(&scenario_input.scenario)
                .map_err(|error| RunnerError::environment("scenario_serialize", error))?,
        )
        .map_err(|error| RunnerError::environment("scenario_write", error))?;
    }
    fs_private::write_private(
        &normalized_manifest
            .output_dir
            .join("normalized-manifest.json"),
        &serde_json::to_vec_pretty(&normalized_manifest)
            .map_err(|error| RunnerError::environment("manifest_serialize", error))?,
    )
    .map_err(|error| RunnerError::environment("manifest_write", error))?;
    let result = match &normalized_manifest.backend {
        DistributedBackendV1::Container(_) => {
            run_container(&normalized_manifest, &plan, &scenario_input).await
        }
        DistributedBackendV1::VirtualMachine(_) => run_vm(&normalized_manifest, &plan).await,
    };
    match result {
        Ok(receipt) => Ok(receipt),
        Err(error) => {
            let corpus_error =
                record_distributed_failure(&normalized_manifest, &error, &scenario_input.scenario)
                    .err();
            Err(with_secondary_corpus_error(error, corpus_error.as_ref()))
        }
    }
}

fn with_secondary_corpus_error(
    mut primary: RunnerError,
    corpus_error: Option<&RunnerError>,
) -> RunnerError {
    if let Some(corpus_error) = corpus_error {
        primary.message.push_str(&format!(
            "; secondary failure corpus recording error: {}",
            corpus_error.code
        ));
    }
    primary
}

/// Parse the pinned canonical scenario and run all cross-manifest scheduling
/// checks used by both CLI validation and execution.
pub fn validate_scenario_bytes(
    manifest: &DistributedCampaignManifestV1,
    scenario_bytes: &[u8],
) -> Result<ResolvedScenarioInputV1, RunnerError> {
    let input = resolve_scenario_input_bytes(scenario_bytes)
        .map_err(|error| RunnerError::environment(error.code, error))?;
    if input.provenance.format == ScenarioInputFormatV1::GeneratedScenarioInputV1
        && manifest.scenario.canonical_ir_sha256.is_none()
    {
        return Err(RunnerError::validation(
            "canonical_scenario_ir_digest_required",
            "generated scenario inputs require canonical_ir_sha256 in the distributed manifest",
        ));
    }
    if manifest
        .scenario
        .canonical_ir_sha256
        .as_ref()
        .is_some_and(|expected| {
            !expected.eq_ignore_ascii_case(&input.provenance.canonical_ir_sha256)
        })
    {
        return Err(RunnerError::validation(
            "canonical_scenario_ir_digest_mismatch",
            "resolved canonical Scenario IR does not match the distributed manifest digest",
        ));
    }
    validate_scenario_binding(manifest, &input.scenario)?;
    Ok(input)
}

fn validate_scenario_binding(
    manifest: &DistributedCampaignManifestV1,
    scenario: &ScenarioSpec,
) -> Result<(), RunnerError> {
    let manifest_clients = manifest
        .participants
        .iter()
        .map(|participant| participant.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let scenario_clients = scenario
        .clients
        .iter()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    if manifest_clients != scenario_clients {
        return Err(RunnerError::validation(
            "scenario_participant_mismatch",
            "manifest participants must exactly match canonical scenario clients",
        ));
    }
    let compiled = compile_scenario(scenario)
        .map_err(|error| RunnerError::environment("scenario_compile", error))?;
    let mut barriers = std::collections::BTreeSet::new();
    for action in &compiled.actions {
        if let cgka_conformance_simulator::ScenarioStep::Barrier { name } = &action.step
            && !barriers.insert(name.as_str())
        {
            return Err(RunnerError::validation(
                "duplicate_scenario_barrier",
                "canonical scenario barrier names must be unique",
            ));
        }
    }
    for fault in &manifest.faults {
        if !barriers.contains(fault.at_barrier.as_str()) {
            return Err(RunnerError::validation(
                "unknown_fault_barrier",
                "every scheduled fault must bind to a canonical scenario barrier",
            ));
        }
    }
    if matches!(manifest.backend, DistributedBackendV1::Container(_))
        && compiled.topology.relays.len() > 1
    {
        return Err(RunnerError::validation(
            "multiple_container_relays_unsupported",
            "container campaigns currently require zero or one declared relay",
        ));
    }
    validate_partition_restart_order(manifest, &compiled)?;
    Ok(())
}

fn validate_partition_restart_order(
    manifest: &DistributedCampaignManifestV1,
    compiled: &cgka_conformance_simulator::CompiledScenarioV2,
) -> Result<(), RunnerError> {
    let barrier_order = compiled
        .actions
        .iter()
        .enumerate()
        .filter_map(|(index, action)| match &action.step {
            cgka_conformance_simulator::ScenarioStep::Barrier { name } => {
                Some((name.as_str(), index))
            }
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let mut faults = manifest.faults.iter().collect::<Vec<_>>();
    faults.sort_by_key(|fault| barrier_order.get(fault.at_barrier.as_str()).copied());
    let mut active = std::collections::BTreeSet::<(String, String)>::new();
    for fault in faults {
        match &fault.action {
            crate::DistributedFaultV1::NetworkPartition { participant, peer }
                if !active.insert((participant.clone(), fault_peer_key(peer))) =>
            {
                return Err(RunnerError::validation(
                    "duplicate_network_partition",
                    "a participant/peer partition cannot be applied again before it is healed",
                ));
            }
            crate::DistributedFaultV1::NetworkHeal { participant, peer }
                if !active.remove(&(participant.clone(), fault_peer_key(peer))) =>
            {
                return Err(RunnerError::validation(
                    "unmatched_network_heal",
                    "a network heal requires a preceding active partition for the same participant and peer",
                ));
            }
            crate::DistributedFaultV1::CrashParticipantHost { participant }
                if active.iter().any(|(subject, peer)| {
                    subject == participant || peer == &format!("participant:{participant}")
                }) =>
            {
                return Err(RunnerError::validation(
                    "partition_peer_restart_unsupported",
                    "heal participant partitions before recreating either endpoint",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn fault_peer_key(peer: &crate::FaultPeerV1) -> String {
    match peer {
        crate::FaultPeerV1::Relay => "relay".into(),
        crate::FaultPeerV1::Participant(participant) => format!("participant:{participant}"),
    }
}

async fn run_container(
    manifest: &DistributedCampaignManifestV1,
    plan: &DistributedExecutionPlanV1,
    input: &ResolvedScenarioInputV1,
) -> Result<DistributedRunReceiptV1, RunnerError> {
    let resource_lease = ContainerResourceLease::acquire()?;
    let resource_token = resource_lease.token.as_str();
    let (relay_control_root, relay_control) = match &manifest.backend {
        DistributedBackendV1::Container(container) if container.enable_retained_relay_control => {
            let root = resource_lease._guard.path().join("relay-control");
            fs_private::create_dir_all_private(&root)
                .map_err(|error| RunnerError::environment("relay_control_directory", error))?;
            let root = std::fs::canonicalize(&root).map_err(|error| {
                RunnerError::environment("relay_control_directory_canonicalize", error)
            })?;
            let control: Arc<dyn ProcessRelayControl> = Arc::new(
                FileProcessRelayControl::new(&root)
                    .map_err(|error| RunnerError::environment("relay_control_open", error))?,
            );
            (Some(root), Some(control))
        }
        _ => (None, None),
    };
    let mut receipts = Vec::new();
    let mut cleanup_failures = Vec::new();
    for command in &plan.setup {
        match execute(
            command,
            CommandContext {
                resource_token: Some(resource_token),
                relay_control_root: relay_control_root.as_deref(),
                ..Default::default()
            },
        )
        .await
        {
            Ok(receipt) => receipts.push(receipt),
            Err(failure) => {
                if let Some(receipt) = failure.receipt {
                    receipts.push(receipt);
                }
                cleanup(
                    plan,
                    resource_token,
                    None,
                    &mut receipts,
                    &mut cleanup_failures,
                )
                .await;
                let receipt = DistributedRunReceiptV1 {
                    schema_version: DISTRIBUTED_RUN_RECEIPT_VERSION.into(),
                    campaign_id: manifest.campaign_id.clone(),
                    backend: "container".into(),
                    command_receipts: receipts,
                    process_report: None,
                    cleanup_failures,
                    completed: false,
                };
                write_receipt(manifest, &receipt)?;
                return Err(failure.error);
            }
        }
    }

    let result = run_container_scenario(
        manifest,
        plan,
        input,
        resource_token,
        relay_control,
        &mut receipts,
    )
    .await;
    let run_token = match &result {
        Ok(result) => Some(result.run_token.as_str()),
        Err(failure) => failure.run_token.as_deref(),
    };
    if let Some(run_token) = run_token {
        cleanup_participants(manifest, run_token, &mut receipts, &mut cleanup_failures).await;
    }
    cleanup(
        plan,
        resource_token,
        run_token,
        &mut receipts,
        &mut cleanup_failures,
    )
    .await;

    let process_report = if let Ok(result) = &result {
        let path = manifest.output_dir.join("process-report.json");
        match serde_json::to_vec_pretty(&result.report) {
            Ok(bytes) => match fs_private::write_private(&path, &bytes) {
                Ok(()) => Some(path),
                Err(_) => {
                    cleanup_failures.push("report_write".into());
                    None
                }
            },
            Err(_) => {
                cleanup_failures.push("report_serialize".into());
                None
            }
        }
    } else {
        None
    };
    let completed = result
        .as_ref()
        .map(|result| result.report.completed)
        .unwrap_or(false)
        && cleanup_failures.is_empty();
    let receipt = DistributedRunReceiptV1 {
        schema_version: DISTRIBUTED_RUN_RECEIPT_VERSION.into(),
        campaign_id: manifest.campaign_id.clone(),
        backend: "container".into(),
        command_receipts: receipts,
        process_report,
        cleanup_failures,
        completed,
    };
    write_receipt(manifest, &receipt)?;
    result.map_err(|error| error.error)?;
    Ok(receipt)
}

struct ContainerScenarioResult {
    report: ProcessScenarioReportV1,
    run_token: String,
}

struct ContainerScenarioFailure {
    error: RunnerError,
    run_token: Option<String>,
}

async fn run_container_scenario(
    manifest: &DistributedCampaignManifestV1,
    plan: &DistributedExecutionPlanV1,
    input: &ResolvedScenarioInputV1,
    resource_token: &str,
    relay_control: Option<Arc<dyn ProcessRelayControl>>,
    receipts: &mut Vec<CommandReceiptV1>,
) -> Result<ContainerScenarioResult, ContainerScenarioFailure> {
    let node_launch = container_node_launch(manifest, resource_token).map_err(|error| {
        ContainerScenarioFailure {
            error,
            run_token: None,
        }
    })?;
    let (scenario, crash_cleanup_faults) = lower_container_host_faults(manifest, &input.scenario)
        .map_err(|error| ContainerScenarioFailure {
        error,
        run_token: None,
    })?;
    let compiled = compile_scenario(&scenario).map_err(|error| ContainerScenarioFailure {
        error: RunnerError::environment("scenario_compile", error),
        run_token: None,
    })?;
    let relay_labels = if compiled.topology.relays.is_empty() {
        vec!["relay:shared".to_owned()]
    } else {
        compiled
            .topology
            .relays
            .iter()
            .map(|relay| relay.id.clone())
            .collect()
    };
    let relay_urls = relay_labels
        .iter()
        .cloned()
        .map(|label| (label, format!("ws://{NODE_RELAY_PROXY_LISTEN}")))
        .collect::<BTreeMap<_, _>>();
    let resolved = ResolvedScenarioInputV1 {
        scenario,
        expected_outcomes: input.expected_outcomes.clone(),
        provenance: input.provenance.clone(),
        generated_case: input.generated_case.clone(),
    };
    let controls = relay_control.map(|control| {
        relay_labels
            .iter()
            .cloned()
            .map(|label| (label, Arc::clone(&control)))
            .collect::<BTreeMap<_, _>>()
    });
    let launch = match controls {
        Some(controls) => {
            ProcessOrchestrator::launch_resolved_with_relay_controls(
                node_launch,
                relay_urls,
                controls,
                &resolved,
                &manifest.output_dir,
            )
            .await
        }
        None => {
            ProcessOrchestrator::launch_resolved_with(
                node_launch,
                Some(relay_urls),
                &resolved,
                &manifest.output_dir,
            )
            .await
        }
    };
    let mut orchestrator = launch.map_err(|error| ContainerScenarioFailure {
        error: RunnerError::environment("container_node_launch", error),
        run_token: None,
    })?;
    let run_token = orchestrator
        .run_token()
        .map_err(|error| ContainerScenarioFailure {
            error: RunnerError::environment("container_run_token", error),
            run_token: None,
        })?
        .to_owned();
    let (runtime_executable, relay_container) = match &manifest.backend {
        DistributedBackendV1::Container(container) => (
            container.runtime.executable().to_owned(),
            format!("{}-{resource_token}-relay", container.namespace),
        ),
        DistributedBackendV1::VirtualMachine(_) => {
            return Err(ContainerScenarioFailure {
                error: RunnerError::validation(
                    "container_backend_required",
                    "container scenario execution requires a container backend",
                ),
                run_token: Some(run_token),
            });
        }
    };
    let host_run_root = orchestrator.run_root().to_path_buf();
    let mut hook_faults = plan.faults.clone();
    for (barrier, faults) in crash_cleanup_faults {
        hook_faults.entry(barrier).or_default().extend(faults);
    }
    let mut hook = ContainerFaultHook {
        faults: hook_faults,
        runtime: runtime_executable,
        relay_container,
        resource_token: resource_token.to_owned(),
        run_token: run_token.clone(),
        host_run_root,
        receipts,
    };
    let report = orchestrator
        .run_with_barrier_hook(&mut hook)
        .await
        .map_err(|error| ContainerScenarioFailure {
            error: RunnerError::environment("container_scenario", error),
            run_token: Some(run_token.clone()),
        });
    orchestrator.shutdown().await;
    report.map(|report| ContainerScenarioResult { report, run_token })
}

fn lower_container_host_faults(
    manifest: &DistributedCampaignManifestV1,
    scenario: &ScenarioSpec,
) -> Result<(ScenarioSpec, BTreeMap<String, Vec<PlannedFaultV1>>), RunnerError> {
    let runtime = match &manifest.backend {
        DistributedBackendV1::Container(container) => container.runtime.executable(),
        DistributedBackendV1::VirtualMachine(_) => {
            return Err(RunnerError::validation(
                "container_backend_required",
                "host crash lowering requires a container backend",
            ));
        }
    };
    let process_by_participant = scenario
        .topology
        .devices
        .iter()
        .map(|device| (device.client.as_str(), device.process.as_str()))
        .collect::<BTreeMap<_, _>>();
    let mut crashes = BTreeMap::<&str, Vec<(usize, &str, &str)>>::new();
    for (manifest_index, fault) in manifest.faults.iter().enumerate() {
        if let crate::DistributedFaultV1::CrashParticipantHost { participant } = &fault.action {
            let process = process_by_participant
                .get(participant.as_str())
                .copied()
                .ok_or_else(|| {
                    RunnerError::validation(
                        "crash_process_mapping",
                        "crashed participant has no topology process",
                    )
                })?;
            crashes.entry(fault.at_barrier.as_str()).or_default().push((
                manifest_index,
                participant.as_str(),
                process,
            ));
        }
    }
    let mut cleanup_faults = BTreeMap::<String, Vec<PlannedFaultV1>>::new();
    let mut lowered = scenario.clone();
    lowered.steps = Vec::with_capacity(scenario.steps.len() + crashes.len() * 3);
    for step in &scenario.steps {
        lowered.steps.push(step.clone());
        if let cgka_conformance_simulator::ScenarioStep::Barrier { name } = step
            && let Some(entries) = crashes.get(name.as_str())
        {
            for &(manifest_index, participant, process) in entries {
                let participant_token = process_participant_token(participant);
                let cleanup_barrier =
                    format!("__marmot_remove_crashed_{manifest_index}_{participant_token}");
                lowered
                    .steps
                    .push(cgka_conformance_simulator::ScenarioStep::CrashProcess {
                        process: process.into(),
                    });
                lowered
                    .steps
                    .push(cgka_conformance_simulator::ScenarioStep::Barrier {
                        name: cleanup_barrier.clone(),
                    });
                lowered
                    .steps
                    .push(cgka_conformance_simulator::ScenarioStep::RestartProcess {
                        process: process.into(),
                    });
                // Killing the host `docker run` client does not guarantee the
                // container daemon has finished releasing `{run_token}-{participant}`
                // before `RestartProcess` recreates that container name.
                cleanup_faults
                    .entry(cleanup_barrier)
                    .or_default()
                    .push(PlannedFaultV1 {
                        manifest_index,
                        commands: vec![PlannedCommandV1 {
                            purpose: "remove_crashed_participant_container".into(),
                            program: runtime.into(),
                            args: vec![
                                "rm".into(),
                                "--force".into(),
                                format!("{{run_token}}-{participant_token}"),
                            ],
                            success_exit_codes: vec![0, 1],
                        }],
                        rollbacks: Vec::new(),
                    });
            }
        }
    }
    Ok((lowered, cleanup_faults))
}

struct ContainerFaultHook<'a> {
    faults: BTreeMap<String, Vec<PlannedFaultV1>>,
    runtime: String,
    relay_container: String,
    resource_token: String,
    run_token: String,
    host_run_root: PathBuf,
    receipts: &'a mut Vec<CommandReceiptV1>,
}

#[async_trait::async_trait]
impl ProcessBarrierHook for ContainerFaultHook<'_> {
    async fn before_barrier(&mut self, name: &str) -> Result<(), ProcessOrchestratorError> {
        let faults = self.faults.remove(name).unwrap_or_default();
        let mut applied_rollbacks = Vec::<Vec<PlannedCommandV1>>::new();
        for fault in faults {
            for command in &fault.commands {
                match self.execute_fault_command(command).await {
                    Ok(()) => {}
                    Err(original_error) => {
                        applied_rollbacks.push(fault.rollbacks);
                        let rollback_failed = self.rollback_faults(applied_rollbacks).await;
                        if rollback_failed {
                            return Err(ProcessOrchestratorError::new(
                                "distributed_fault_rollback",
                                "distributed fault failed and compensation did not restore the prior state",
                            ));
                        }
                        return Err(ProcessOrchestratorError::new(
                            "distributed_fault",
                            original_error.to_string(),
                        ));
                    }
                }
            }
            applied_rollbacks.push(fault.rollbacks);
        }
        Ok(())
    }
}

impl ContainerFaultHook<'_> {
    async fn execute_fault_command(
        &mut self,
        command: &PlannedCommandV1,
    ) -> Result<(), RunnerError> {
        let resolved_relay_ip = if command.args.iter().any(|arg| arg.contains("{relay_ip}")) {
            Some(resolve_container_ipv4(&self.runtime, &self.relay_container).await?)
        } else {
            None
        };
        match execute(
            command,
            CommandContext {
                resource_token: Some(&self.resource_token),
                run_token: Some(&self.run_token),
                host_run_root: Some(&self.host_run_root),
                relay_ip: resolved_relay_ip.as_deref(),
                ..Default::default()
            },
        )
        .await
        {
            Ok(receipt) => {
                self.receipts.push(receipt);
                Ok(())
            }
            Err(failure) => {
                if let Some(receipt) = failure.receipt {
                    self.receipts.push(receipt);
                }
                Err(failure.error)
            }
        }
    }

    async fn rollback_faults(&mut self, applied: Vec<Vec<PlannedCommandV1>>) -> bool {
        let mut rollback_failed = false;
        for rollbacks in applied.into_iter().rev() {
            for rollback in &rollbacks {
                if self.execute_fault_command(rollback).await.is_err() {
                    rollback_failed = true;
                }
            }
        }
        rollback_failed
    }
}

async fn run_vm(
    manifest: &DistributedCampaignManifestV1,
    plan: &DistributedExecutionPlanV1,
) -> Result<DistributedRunReceiptV1, RunnerError> {
    let command = plan.vm_driver.as_ref().ok_or_else(|| {
        RunnerError::validation("vm_plan", "VM plan is missing its external driver")
    })?;
    let (timeout_seconds, cleanup_timeout_seconds) = match &manifest.backend {
        DistributedBackendV1::VirtualMachine(vm) => {
            (vm.timeout_seconds, vm.cleanup_timeout_seconds)
        }
        DistributedBackendV1::Container(_) => {
            return Err(RunnerError::validation(
                "vm_backend",
                "VM runner requires a virtual-machine backend",
            ));
        }
    };
    if plan.cleanup.is_empty() {
        return Err(RunnerError::validation(
            "vm_cleanup_plan",
            "VM plan is missing its required cleanup command",
        ));
    }
    let executed = execute_with_timeout(
        command,
        CommandContext::default(),
        Duration::from_secs(timeout_seconds),
    )
    .await;
    let (mut command_receipts, error) = match executed {
        Ok(receipt) => (vec![receipt], None),
        Err(failure) => (failure.receipt.into_iter().collect(), Some(failure.error)),
    };
    let mut cleanup_failures = Vec::new();
    for cleanup in &plan.cleanup {
        match execute_with_timeout(
            cleanup,
            CommandContext::default(),
            Duration::from_secs(cleanup_timeout_seconds),
        )
        .await
        {
            Ok(receipt) => command_receipts.push(receipt),
            Err(failure) => {
                if let Some(receipt) = failure.receipt {
                    command_receipts.push(receipt);
                }
                cleanup_failures.push(failure.error.code);
            }
        }
    }
    let completed = error.is_none() && cleanup_failures.is_empty();
    let receipt = DistributedRunReceiptV1 {
        schema_version: DISTRIBUTED_RUN_RECEIPT_VERSION.into(),
        campaign_id: manifest.campaign_id.clone(),
        backend: "virtual_machine".into(),
        command_receipts,
        process_report: None,
        cleanup_failures,
        completed,
    };
    write_receipt(manifest, &receipt)?;
    if !receipt.cleanup_failures.is_empty() {
        return Err(RunnerError::validation(
            "vm_cleanup_failed",
            "virtual-machine cleanup did not complete successfully",
        ));
    }
    if let Some(error) = error {
        return Err(error);
    }
    Ok(receipt)
}

async fn cleanup_participants(
    manifest: &DistributedCampaignManifestV1,
    run_token: &str,
    receipts: &mut Vec<CommandReceiptV1>,
    failures: &mut Vec<String>,
) {
    let DistributedBackendV1::Container(container) = &manifest.backend else {
        return;
    };
    for participant in &manifest.participants {
        remove_participant_container(
            container.runtime.executable(),
            format!("{run_token}-{}", process_participant_token(&participant.id)),
            receipts,
            failures,
        )
        .await;
    }
}

async fn remove_participant_container(
    program: &str,
    name: String,
    receipts: &mut Vec<CommandReceiptV1>,
    failures: &mut Vec<String>,
) {
    let remove = PlannedCommandV1 {
        purpose: "remove_participant_container".into(),
        program: program.into(),
        args: vec!["rm".into(), "--force".into(), name],
        success_exit_codes: vec![0],
    };
    let mut failure = match execute(&remove, CommandContext::default()).await {
        Ok(receipt) => {
            receipts.push(receipt);
            return;
        }
        Err(failure) => failure,
    };
    if let Some(mut receipt) = failure.receipt.take() {
        if receipt.exit_code == Some(1) {
            // Both runtimes can report an already-absent container as code 1.
            let check = verify_participant_absent(program, &remove.args[2]).await;
            receipt.accepted = check.accepted;
            receipts.push(receipt);
            let absent = check.accepted;
            receipts.push(check);
            if absent {
                return;
            }
        } else {
            receipts.push(receipt);
        }
    }
    failures.push(failure.error.code);
}

async fn verify_participant_absent(program: &str, name: &str) -> CommandReceiptV1 {
    let mut list = Command::new(program);
    list.args(["container", "ls", "--all", "--quiet", "--filter"])
        .arg(format!("name=^/?{name}$"))
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = timeout(INFRASTRUCTURE_COMMAND_TIMEOUT, list.output())
        .await
        .ok()
        .and_then(Result::ok);
    CommandReceiptV1 {
        purpose: "verify_participant_container_absent".into(),
        exit_code: output.as_ref().and_then(|output| output.status.code()),
        accepted: output.is_some_and(|output| output.status.success() && output.stdout.is_empty()),
    }
}

async fn cleanup(
    plan: &DistributedExecutionPlanV1,
    resource_token: &str,
    run_token: Option<&str>,
    receipts: &mut Vec<CommandReceiptV1>,
    failures: &mut Vec<String>,
) {
    for command in &plan.cleanup {
        match execute(
            command,
            CommandContext {
                resource_token: Some(resource_token),
                run_token,
                host_run_root: None,
                ..Default::default()
            },
        )
        .await
        {
            Ok(receipt) => receipts.push(receipt),
            Err(failure) => {
                if let Some(receipt) = failure.receipt {
                    receipts.push(receipt);
                }
                failures.push(failure.error.code);
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct CommandContext<'a> {
    resource_token: Option<&'a str>,
    run_token: Option<&'a str>,
    host_run_root: Option<&'a Path>,
    relay_control_root: Option<&'a Path>,
    relay_ip: Option<&'a str>,
}

async fn resolve_container_ipv4(runtime: &str, container: &str) -> Result<String, RunnerError> {
    let mut command = Command::new(runtime);
    command
        .args([
            "inspect",
            "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            container,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let output = timeout(INFRASTRUCTURE_COMMAND_TIMEOUT, command.output())
        .await
        .map_err(|_| {
            RunnerError::validation(
                "relay_ip_inspect_timeout",
                "timed out inspecting campaign relay IP address",
            )
        })?
        .map_err(|error| RunnerError::environment("relay_ip_inspect", error))?;
    if !output.status.success() {
        return Err(RunnerError::validation(
            "relay_ip_inspect_failed",
            "failed to inspect campaign relay IP address",
        ));
    }
    let raw = String::from_utf8(output.stdout)
        .map_err(|_| {
            RunnerError::validation("relay_ip_non_utf8", "campaign relay IP must be UTF-8")
        })?
        .trim()
        .to_owned();
    let parsed: std::net::Ipv4Addr = raw.parse().map_err(|_| {
        RunnerError::validation(
            "relay_ip_invalid",
            "campaign relay inspect did not return a single IPv4 address",
        )
    })?;
    if !parsed.is_private() {
        return Err(RunnerError::validation(
            "relay_ip_non_private",
            "campaign relay IP must be a private container address",
        ));
    }
    Ok(parsed.to_string())
}

#[derive(Debug)]
struct CommandFailure {
    error: RunnerError,
    receipt: Option<CommandReceiptV1>,
}

async fn execute(
    command: &PlannedCommandV1,
    context: CommandContext<'_>,
) -> Result<CommandReceiptV1, CommandFailure> {
    execute_with_timeout(command, context, INFRASTRUCTURE_COMMAND_TIMEOUT).await
}

fn render_command_args(
    command: &PlannedCommandV1,
    context: CommandContext<'_>,
) -> Result<Vec<String>, CommandFailure> {
    let mut args = Vec::with_capacity(command.args.len());
    for argument in &command.args {
        let mut rendered = argument.clone();
        if rendered.contains("{resource_token}") {
            let token = context.resource_token.ok_or_else(|| CommandFailure {
                error: RunnerError::validation(
                    "missing_resource_token",
                    format!("{} requires an unavailable resource token", command.purpose),
                ),
                receipt: None,
            })?;
            rendered = rendered.replace("{resource_token}", token);
        }
        if rendered.contains("{run_token}") {
            let token = context.run_token.ok_or_else(|| CommandFailure {
                error: RunnerError::validation(
                    "missing_run_token",
                    format!("{} requires an unavailable run token", command.purpose),
                ),
                receipt: None,
            })?;
            rendered = rendered.replace("{run_token}", token);
        }
        if rendered.contains("{relay_ip}") {
            let ip = context.relay_ip.ok_or_else(|| CommandFailure {
                error: RunnerError::validation(
                    "missing_relay_ip",
                    format!("{} requires an unavailable relay IP", command.purpose),
                ),
                receipt: None,
            })?;
            rendered = rendered.replace("{relay_ip}", ip);
        }
        if rendered.contains("{host_run_root}") {
            let root = context.host_run_root.ok_or_else(|| CommandFailure {
                error: RunnerError::validation(
                    "missing_host_run_root",
                    format!("{} requires an unavailable host run root", command.purpose),
                ),
                receipt: None,
            })?;
            let root = root.to_str().ok_or_else(|| CommandFailure {
                error: RunnerError::validation(
                    "non_utf8_host_run_root",
                    "host run root must be valid UTF-8",
                ),
                receipt: None,
            })?;
            rendered = rendered.replace("{host_run_root}", root);
        }
        if rendered.contains("{relay_control_root}") {
            let root = context.relay_control_root.ok_or_else(|| CommandFailure {
                error: RunnerError::validation(
                    "missing_relay_control_root",
                    format!(
                        "{} requires an unavailable relay control root",
                        command.purpose
                    ),
                ),
                receipt: None,
            })?;
            let root = root.to_str().ok_or_else(|| CommandFailure {
                error: RunnerError::validation(
                    "non_utf8_relay_control_root",
                    "relay control root must be valid UTF-8",
                ),
                receipt: None,
            })?;
            rendered = rendered.replace("{relay_control_root}", root);
        }
        args.push(rendered);
    }
    Ok(args)
}

async fn execute_with_timeout(
    command: &PlannedCommandV1,
    context: CommandContext<'_>,
    command_timeout: Duration,
) -> Result<CommandReceiptV1, CommandFailure> {
    let args = render_command_args(command, context)?;
    let mut child = Command::new(&command.program);
    child
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let status = timeout(command_timeout, child.status())
        .await
        .map_err(|_| CommandFailure {
            error: RunnerError::validation("command_timeout", &command.purpose),
            receipt: Some(CommandReceiptV1 {
                purpose: command.purpose.clone(),
                exit_code: None,
                accepted: false,
            }),
        })?
        .map_err(|error| CommandFailure {
            error: RunnerError::environment("command_spawn", error),
            receipt: None,
        })?;
    let exit_code = status.code();
    let accepted = exit_code.is_some_and(|code| command.success_exit_codes.contains(&code));
    let receipt = CommandReceiptV1 {
        purpose: command.purpose.clone(),
        exit_code,
        accepted,
    };
    if !accepted {
        return Err(CommandFailure {
            error: RunnerError::validation(
                "command_failed",
                format!("{} exited outside its accepted status set", command.purpose),
            ),
            receipt: Some(receipt),
        });
    }
    Ok(receipt)
}

fn write_receipt(
    manifest: &DistributedCampaignManifestV1,
    receipt: &DistributedRunReceiptV1,
) -> Result<(), RunnerError> {
    let path = manifest.output_dir.join("distributed-run.json");
    fs_private::write_private(
        &path,
        &serde_json::to_vec_pretty(receipt)
            .map_err(|error| RunnerError::environment("receipt_serialize", error))?,
    )
    .map_err(|error| RunnerError::environment("receipt_write", error))
}

pub fn receipt_path(output_dir: &Path) -> PathBuf {
    output_dir.join("distributed-run.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ContainerBackendV1, DistributedFaultV1, DistributedParticipantV1, OciRuntimeV1,
        ScenarioArtifactV1, ScheduledFaultV1, VirtualMachineBackendV1,
    };
    use std::collections::BTreeSet;

    fn manifest(root: &Path, backend: DistributedBackendV1) -> DistributedCampaignManifestV1 {
        DistributedCampaignManifestV1 {
            schema_version: "1".into(),
            campaign_id: "receipt-test".into(),
            scenario: ScenarioArtifactV1 {
                path: root.join("scenario.json"),
                sha256: "00".repeat(32),
                canonical_ir_sha256: None,
            },
            participants: ["alice", "bob"]
                .into_iter()
                .map(|id| DistributedParticipantV1 {
                    id: id.into(),
                    build_id: "test".into(),
                    container_image: None,
                    ciphersuite_mode: Default::default(),
                })
                .collect(),
            backend,
            faults: Vec::new(),
            output_dir: root.join("output"),
        }
    }

    fn planned(purpose: &str, program: &str, args: Vec<String>) -> PlannedCommandV1 {
        PlannedCommandV1 {
            purpose: purpose.into(),
            program: program.into(),
            args,
            success_exit_codes: vec![0],
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn participant_cleanup_requires_absence_after_ambiguous_removal() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let runtime = root.path().join("oci-runtime");
        fs_private::write_private(
            &runtime,
            br#"#!/bin/sh
case "$*" in
    'rm --force removed') exit 0 ;;
    'rm --force '*) exit 1 ;;
    'container ls --all --quiet --filter name=^/?absent$') exit 0 ;;
    'container ls --all --quiet --filter name=^/?present$') printf 'container-id\n'; exit 0 ;;
    'container ls --all --quiet --filter name=^/?unknown$') exit 125 ;;
    *) exit 2 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();

        for (name, remove_code, listed_code, accepted) in [
            ("removed", 0, None, true),
            ("absent", 1, Some(0), true),
            ("present", 1, Some(0), false),
            ("unknown", 1, Some(125), false),
        ] {
            let mut receipts = Vec::new();
            let mut failures = Vec::new();
            remove_participant_container(
                runtime.to_str().unwrap(),
                name.into(),
                &mut receipts,
                &mut failures,
            )
            .await;
            assert_eq!(receipts[0].exit_code, Some(remove_code), "{name}");
            assert_eq!(receipts[0].accepted, accepted, "{name}");
            assert_eq!(
                receipts.get(1).and_then(|row| row.exit_code),
                listed_code,
                "{name}"
            );
            assert_eq!(
                failures,
                if accepted {
                    &[][..]
                } else {
                    &["command_failed"][..]
                },
                "{name}"
            );
        }
    }

    #[test]
    fn corpus_recording_failure_keeps_campaign_error_primary() {
        let primary = RunnerError {
            code: "command_timeout".into(),
            message: "campaign timed out".into(),
        };
        let secondary = RunnerError {
            code: "failure_corpus_write".into(),
            message: "omitted".into(),
        };
        let combined = with_secondary_corpus_error(primary, Some(&secondary));
        assert_eq!(combined.code, "command_timeout");
        assert!(combined.message.contains("failure_corpus_write"));
        assert!(!combined.message.contains("omitted"));
    }

    #[test]
    fn concurrent_container_leases_render_disjoint_resource_names() {
        let first = ContainerResourceLease::acquire().unwrap();
        let second = ContainerResourceLease::acquire().unwrap();
        assert_ne!(first.token, second.token);
        let command = planned(
            "resource_name",
            "unused",
            vec!["campaign-{resource_token}-network".into()],
        );
        let first_args = render_command_args(
            &command,
            CommandContext {
                resource_token: Some(&first.token),
                ..Default::default()
            },
        )
        .unwrap();
        let second_args = render_command_args(
            &command,
            CommandContext {
                resource_token: Some(&second.token),
                ..Default::default()
            },
        )
        .unwrap();
        assert_ne!(first_args, second_args);
    }

    #[tokio::test]
    async fn missing_run_token_fails_before_spawning_a_command() {
        let command = planned(
            "requires_token",
            "definitely-not-a-real-program",
            vec!["{run_token}".into()],
        );
        let failure = execute(&command, CommandContext::default())
            .await
            .unwrap_err();
        assert_eq!(failure.error.code, "missing_run_token");
        assert!(failure.receipt.is_none());
    }

    #[tokio::test]
    async fn failed_fault_runs_its_compensation_and_records_every_attempt() {
        let root = tempfile::tempdir().unwrap();
        let mut receipts = Vec::new();
        let mut hook = ContainerFaultHook {
            faults: BTreeMap::from([(
                "fault".into(),
                vec![PlannedFaultV1 {
                    manifest_index: 0,
                    commands: vec![
                        planned("completed_mutation", "true", Vec::new()),
                        planned("failed_mutation", "false", Vec::new()),
                    ],
                    rollbacks: vec![planned("restore_prior_state", "true", Vec::new())],
                }],
            )]),
            runtime: "docker".into(),
            relay_container: "test-relay".into(),
            resource_token: "resource-test".into(),
            run_token: "test-run".into(),
            host_run_root: root.path().into(),
            receipts: &mut receipts,
        };

        let error = hook.before_barrier("fault").await.unwrap_err();
        assert_eq!(error.code, "distributed_fault");
        assert_eq!(
            receipts
                .iter()
                .map(|receipt| (receipt.purpose.as_str(), receipt.accepted))
                .collect::<Vec<_>>(),
            [
                ("completed_mutation", true),
                ("failed_mutation", false),
                ("restore_prior_state", true),
            ]
        );
    }

    #[tokio::test]
    async fn failed_fault_reports_when_compensation_cannot_restore_state() {
        let root = tempfile::tempdir().unwrap();
        let mut receipts = Vec::new();
        let mut hook = ContainerFaultHook {
            faults: BTreeMap::from([(
                "fault".into(),
                vec![PlannedFaultV1 {
                    manifest_index: 0,
                    commands: vec![planned("failed_mutation", "false", Vec::new())],
                    rollbacks: vec![
                        planned("failed_restore", "false", Vec::new()),
                        planned("remaining_restore", "true", Vec::new()),
                    ],
                }],
            )]),
            runtime: "docker".into(),
            relay_container: "test-relay".into(),
            resource_token: "resource-test".into(),
            run_token: "test-run".into(),
            host_run_root: root.path().into(),
            receipts: &mut receipts,
        };

        let error = hook.before_barrier("fault").await.unwrap_err();
        assert_eq!(error.code, "distributed_fault_rollback");
        assert_eq!(
            receipts
                .iter()
                .map(|receipt| (receipt.purpose.as_str(), receipt.accepted))
                .collect::<Vec<_>>(),
            [
                ("failed_mutation", false),
                ("failed_restore", false),
                ("remaining_restore", true),
            ]
        );
    }

    #[tokio::test]
    async fn shared_barrier_rolls_back_only_started_faults_in_reverse_order() {
        let root = tempfile::tempdir().unwrap();
        let mut receipts = Vec::new();
        let mut hook = ContainerFaultHook {
            faults: BTreeMap::from([(
                "fault".into(),
                vec![
                    PlannedFaultV1 {
                        manifest_index: 0,
                        commands: vec![planned("first_mutation", "true", Vec::new())],
                        rollbacks: vec![planned("undo_first", "true", Vec::new())],
                    },
                    PlannedFaultV1 {
                        manifest_index: 1,
                        commands: vec![planned("second_mutation", "false", Vec::new())],
                        rollbacks: vec![planned("undo_second", "true", Vec::new())],
                    },
                    PlannedFaultV1 {
                        manifest_index: 2,
                        commands: vec![planned("unstarted_mutation", "true", Vec::new())],
                        rollbacks: vec![planned("must_not_run", "false", Vec::new())],
                    },
                ],
            )]),
            runtime: "docker".into(),
            relay_container: "test-relay".into(),
            resource_token: "resource-test".into(),
            run_token: "test-run".into(),
            host_run_root: root.path().into(),
            receipts: &mut receipts,
        };

        let error = hook.before_barrier("fault").await.unwrap_err();
        assert_eq!(error.code, "distributed_fault");
        assert_eq!(
            receipts
                .iter()
                .map(|receipt| receipt.purpose.as_str())
                .collect::<Vec<_>>(),
            [
                "first_mutation",
                "second_mutation",
                "undo_second",
                "undo_first",
            ]
        );
    }

    #[tokio::test]
    async fn failed_vm_command_writes_an_incomplete_receipt() {
        let root = tempfile::tempdir().unwrap();
        let manifest = manifest(
            root.path(),
            DistributedBackendV1::VirtualMachine(VirtualMachineBackendV1 {
                driver_contract_version: "1".into(),
                driver: "false".into(),
                driver_args: Vec::new(),
                cleanup_args: vec!["cleanup".into()],
                timeout_seconds: 5,
                cleanup_timeout_seconds: 5,
                capabilities: BTreeSet::new(),
            }),
        );
        fs_private::create_dir_all_private(&manifest.output_dir).unwrap();
        let plan = DistributedExecutionPlanV1 {
            schema_version: "1".into(),
            campaign_id: manifest.campaign_id.clone(),
            backend: "virtual_machine".into(),
            setup: Vec::new(),
            faults: BTreeMap::new(),
            cleanup: vec![planned("cleanup_vm_driver", "true", Vec::new())],
            vm_driver: Some(planned("failing_vm_driver", "false", Vec::new())),
        };
        let error = run_vm(&manifest, &plan).await.unwrap_err();
        assert_eq!(error.code, "command_failed");
        let receipt: DistributedRunReceiptV1 =
            serde_json::from_slice(&std::fs::read(receipt_path(&manifest.output_dir)).unwrap())
                .unwrap();
        assert!(!receipt.completed);
        assert_eq!(receipt.command_receipts.len(), 2);
        assert!(!receipt.command_receipts[0].accepted);
        assert!(receipt.command_receipts[1].accepted);
        assert!(receipt.cleanup_failures.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timed_out_vm_driver_runs_and_records_bounded_cleanup() {
        let root = tempfile::tempdir().unwrap();
        let manifest = manifest(
            root.path(),
            DistributedBackendV1::VirtualMachine(VirtualMachineBackendV1 {
                driver_contract_version: "1".into(),
                driver: "sleep".into(),
                driver_args: vec!["5".into()],
                cleanup_args: vec!["cleanup".into()],
                timeout_seconds: 1,
                cleanup_timeout_seconds: 5,
                capabilities: BTreeSet::new(),
            }),
        );
        fs_private::create_dir_all_private(&manifest.output_dir).unwrap();
        let plan = DistributedExecutionPlanV1 {
            schema_version: "1".into(),
            campaign_id: manifest.campaign_id.clone(),
            backend: "virtual_machine".into(),
            setup: Vec::new(),
            faults: BTreeMap::new(),
            cleanup: vec![planned("cleanup_vm_driver", "true", Vec::new())],
            vm_driver: Some(planned("timed_vm_driver", "sleep", vec!["5".into()])),
        };
        let error = run_vm(&manifest, &plan).await.unwrap_err();
        assert_eq!(error.code, "command_timeout");
        let receipt: DistributedRunReceiptV1 =
            serde_json::from_slice(&std::fs::read(receipt_path(&manifest.output_dir)).unwrap())
                .unwrap();
        assert!(!receipt.completed);
        assert_eq!(receipt.command_receipts.len(), 2);
        assert_eq!(receipt.command_receipts[0].exit_code, None);
        assert!(!receipt.command_receipts[0].accepted);
        assert!(receipt.command_receipts[1].accepted);
        assert!(receipt.cleanup_failures.is_empty());
    }

    #[tokio::test]
    async fn failed_vm_cleanup_is_recorded_and_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let manifest = manifest(
            root.path(),
            DistributedBackendV1::VirtualMachine(VirtualMachineBackendV1 {
                driver_contract_version: "1".into(),
                driver: "true".into(),
                driver_args: Vec::new(),
                cleanup_args: vec!["cleanup".into()],
                timeout_seconds: 5,
                cleanup_timeout_seconds: 5,
                capabilities: BTreeSet::new(),
            }),
        );
        fs_private::create_dir_all_private(&manifest.output_dir).unwrap();
        let plan = DistributedExecutionPlanV1 {
            schema_version: "1".into(),
            campaign_id: manifest.campaign_id.clone(),
            backend: "virtual_machine".into(),
            setup: Vec::new(),
            faults: BTreeMap::new(),
            cleanup: vec![planned("cleanup_vm_driver", "false", Vec::new())],
            vm_driver: Some(planned("successful_vm_driver", "true", Vec::new())),
        };
        let error = run_vm(&manifest, &plan).await.unwrap_err();
        assert_eq!(error.code, "vm_cleanup_failed");
        let receipt: DistributedRunReceiptV1 =
            serde_json::from_slice(&std::fs::read(receipt_path(&manifest.output_dir)).unwrap())
                .unwrap();
        assert!(!receipt.completed);
        assert_eq!(receipt.cleanup_failures, ["command_failed"]);
        assert!(receipt.command_receipts[0].accepted);
        assert!(!receipt.command_receipts[1].accepted);
    }

    #[tokio::test]
    async fn failed_container_setup_writes_an_incomplete_receipt() {
        let root = tempfile::tempdir().unwrap();
        let manifest = manifest(
            root.path(),
            DistributedBackendV1::Container(ContainerBackendV1 {
                runtime: OciRuntimeV1::Docker,
                namespace: "receipt-test".into(),
                allow_mutable_image_references: true,
                allow_cleartext_isolated_relay: true,
                enable_retained_relay_control: false,
                enable_blossom_sidecar: false,
                default_participant_image: "unused".into(),
                relay_image: "unused".into(),
                relay_command: vec!["unused".into()],
                node_command: vec!["unused".into()],
            }),
        );
        fs_private::create_dir_all_private(&manifest.output_dir).unwrap();
        let plan = DistributedExecutionPlanV1 {
            schema_version: "1".into(),
            campaign_id: manifest.campaign_id.clone(),
            backend: "container".into(),
            setup: vec![planned("failing_setup", "false", Vec::new())],
            faults: BTreeMap::new(),
            cleanup: Vec::new(),
            vm_driver: None,
        };
        let scenario = ScenarioSpec {
            name: "unused".into(),
            spec_version: "2".into(),
            clients: Vec::new(),
            topology: cgka_conformance_simulator::ScenarioTopologyV2::default(),
            steps: Vec::new(),
        };
        let scenario =
            resolve_scenario_input_bytes(&serde_json::to_vec(&scenario).unwrap()).unwrap();
        let error = run_container(&manifest, &plan, &scenario)
            .await
            .unwrap_err();
        assert_eq!(error.code, "command_failed");
        let receipt: DistributedRunReceiptV1 =
            serde_json::from_slice(&std::fs::read(receipt_path(&manifest.output_dir)).unwrap())
                .unwrap();
        assert!(!receipt.completed);
        assert_eq!(receipt.command_receipts.len(), 1);
        assert!(!receipt.command_receipts[0].accepted);
    }

    #[test]
    fn host_crash_fault_lowers_to_owned_process_crash_and_restart() {
        let root = tempfile::tempdir().unwrap();
        let mut manifest = manifest(
            root.path(),
            DistributedBackendV1::Container(ContainerBackendV1 {
                runtime: OciRuntimeV1::Docker,
                namespace: "crash-lowering".into(),
                allow_mutable_image_references: true,
                allow_cleartext_isolated_relay: true,
                enable_retained_relay_control: false,
                enable_blossom_sidecar: false,
                default_participant_image: "unused".into(),
                relay_image: "unused".into(),
                relay_command: vec!["unused".into()],
                node_command: vec!["unused".into()],
            }),
        );
        manifest.faults = vec![ScheduledFaultV1 {
            at_barrier: "crash".into(),
            action: DistributedFaultV1::CrashParticipantHost {
                participant: "alice".into(),
            },
        }];
        let scenario = ScenarioSpec {
            name: "crash".into(),
            spec_version: "2".into(),
            clients: vec!["alice".into(), "bob".into()],
            topology: cgka_conformance_simulator::ScenarioTopologyV2 {
                devices: vec![
                    cgka_conformance_simulator::ScenarioDeviceV2 {
                        id: "device:alice".into(),
                        account: "alice".into(),
                        process: "process:alice".into(),
                        client: "alice".into(),
                    },
                    cgka_conformance_simulator::ScenarioDeviceV2 {
                        id: "device:bob".into(),
                        account: "bob".into(),
                        process: "process:bob".into(),
                        client: "bob".into(),
                    },
                ],
                ..Default::default()
            },
            steps: vec![cgka_conformance_simulator::ScenarioStep::Barrier {
                name: "crash".into(),
            }],
        };
        let (lowered, cleanup_faults) = lower_container_host_faults(&manifest, &scenario).unwrap();
        assert_ne!(
            cgka_conformance_simulator::canonical_scenario_ir_sha256(&scenario).unwrap(),
            cgka_conformance_simulator::canonical_scenario_ir_sha256(&lowered).unwrap(),
            "selected and executed digests must distinguish host-crash lowering"
        );
        assert!(matches!(
            &lowered.steps[1],
            cgka_conformance_simulator::ScenarioStep::CrashProcess { process }
                if process == "process:alice"
        ));
        let cleanup_barrier = match &lowered.steps[2] {
            cgka_conformance_simulator::ScenarioStep::Barrier { name } => name.as_str(),
            other => panic!("expected crash-cleanup barrier, got {other:?}"),
        };
        assert!(cleanup_faults.contains_key(cleanup_barrier));
        assert!(matches!(
            &lowered.steps[3],
            cgka_conformance_simulator::ScenarioStep::RestartProcess { process }
                if process == "process:alice"
        ));
    }

    #[test]
    fn container_binding_rejects_multi_relay_topologies() {
        let root = tempfile::tempdir().unwrap();
        let mut scenario = ScenarioSpec {
            name: "multi-relay-binding".into(),
            spec_version: "2".into(),
            clients: vec!["alice".into()],
            topology: cgka_conformance_simulator::ScenarioTopologyV2 {
                accounts: vec![cgka_conformance_simulator::ScenarioAccountV2 {
                    id: "alice".into(),
                    roles: vec!["member".into()],
                }],
                devices: vec![cgka_conformance_simulator::ScenarioDeviceV2 {
                    id: "device:alice".into(),
                    account: "alice".into(),
                    process: "process:alice".into(),
                    client: "alice".into(),
                }],
                processes: vec![cgka_conformance_simulator::ScenarioProcessV2 {
                    id: "process:alice".into(),
                    binary_version: "test".into(),
                    policy_version: "test".into(),
                    relays: vec!["relay:primary".into()],
                }],
                relays: vec![cgka_conformance_simulator::ScenarioRelayV2 {
                    id: "relay:primary".into(),
                    implementation_version: "test".into(),
                    policy_version: "test".into(),
                }],
                ..Default::default()
            },
            steps: Vec::new(),
        };
        scenario
            .topology
            .relays
            .push(cgka_conformance_simulator::ScenarioRelayV2 {
                id: "relay:secondary".into(),
                implementation_version: "test".into(),
                policy_version: "test".into(),
            });
        let mut manifest = manifest(
            root.path(),
            DistributedBackendV1::Container(ContainerBackendV1 {
                runtime: OciRuntimeV1::Docker,
                namespace: "relay-validation".into(),
                allow_mutable_image_references: true,
                allow_cleartext_isolated_relay: true,
                enable_retained_relay_control: false,
                enable_blossom_sidecar: false,
                default_participant_image: "unused".into(),
                relay_image: "unused".into(),
                relay_command: vec!["unused".into()],
                node_command: vec!["unused".into()],
            }),
        );
        manifest.participants = scenario
            .clients
            .iter()
            .map(|id| DistributedParticipantV1 {
                id: id.clone(),
                build_id: "test".into(),
                container_image: None,
                ciphersuite_mode: Default::default(),
            })
            .collect();
        let error = validate_scenario_binding(&manifest, &scenario).unwrap_err();
        assert_eq!(error.code, "multiple_container_relays_unsupported");
    }

    #[test]
    fn container_binding_rejects_duplicate_barrier_names() {
        let root = tempfile::tempdir().unwrap();
        let mut scenario = ScenarioSpec {
            name: "duplicate-barrier".into(),
            spec_version: "2".into(),
            clients: vec!["alice".into(), "bob".into()],
            topology: Default::default(),
            steps: vec![
                cgka_conformance_simulator::ScenarioStep::Barrier {
                    name: "repeat".into(),
                },
                cgka_conformance_simulator::ScenarioStep::Barrier {
                    name: "repeat".into(),
                },
            ],
        };
        let manifest = manifest(
            root.path(),
            DistributedBackendV1::Container(ContainerBackendV1 {
                runtime: OciRuntimeV1::Docker,
                namespace: "duplicate-barrier".into(),
                allow_mutable_image_references: true,
                allow_cleartext_isolated_relay: true,
                enable_retained_relay_control: false,
                enable_blossom_sidecar: false,
                default_participant_image: "unused".into(),
                relay_image: "unused".into(),
                relay_command: vec!["unused".into()],
                node_command: vec!["unused".into()],
            }),
        );
        scenario.clients = manifest
            .participants
            .iter()
            .map(|participant| participant.id.clone())
            .collect();
        let error = validate_scenario_binding(&manifest, &scenario).unwrap_err();
        assert_eq!(error.code, "duplicate_scenario_barrier");
    }

    #[test]
    fn container_binding_rejects_unmatched_network_heal() {
        let root = tempfile::tempdir().unwrap();
        let scenario = ScenarioSpec {
            name: "unmatched-heal".into(),
            spec_version: "2".into(),
            clients: vec!["alice".into(), "bob".into()],
            topology: Default::default(),
            steps: vec![cgka_conformance_simulator::ScenarioStep::Barrier {
                name: "heal".into(),
            }],
        };
        let mut manifest = manifest(
            root.path(),
            DistributedBackendV1::Container(ContainerBackendV1 {
                runtime: OciRuntimeV1::Docker,
                namespace: "unmatched-heal".into(),
                allow_mutable_image_references: true,
                allow_cleartext_isolated_relay: true,
                enable_retained_relay_control: false,
                enable_blossom_sidecar: false,
                default_participant_image: "unused".into(),
                relay_image: "unused".into(),
                relay_command: vec!["unused".into()],
                node_command: vec!["unused".into()],
            }),
        );
        manifest.faults = vec![ScheduledFaultV1 {
            at_barrier: "heal".into(),
            action: DistributedFaultV1::NetworkHeal {
                participant: "alice".into(),
                peer: crate::FaultPeerV1::Relay,
            },
        }];
        let scenario_bytes = serde_json::to_vec(&scenario).unwrap();
        let error = validate_scenario_bytes(&manifest, &scenario_bytes).unwrap_err();
        assert_eq!(error.code, "unmatched_network_heal");
    }

    #[test]
    fn container_binding_rejects_duplicate_active_partition() {
        let root = tempfile::tempdir().unwrap();
        let scenario = ScenarioSpec {
            name: "duplicate-partition".into(),
            spec_version: "2".into(),
            clients: vec!["alice".into(), "bob".into()],
            topology: Default::default(),
            steps: vec![
                cgka_conformance_simulator::ScenarioStep::Barrier {
                    name: "partition-one".into(),
                },
                cgka_conformance_simulator::ScenarioStep::Barrier {
                    name: "partition-two".into(),
                },
            ],
        };
        let mut manifest = manifest(
            root.path(),
            DistributedBackendV1::Container(ContainerBackendV1 {
                runtime: OciRuntimeV1::Docker,
                namespace: "duplicate-partition".into(),
                allow_mutable_image_references: true,
                allow_cleartext_isolated_relay: true,
                enable_retained_relay_control: false,
                enable_blossom_sidecar: false,
                default_participant_image: "unused".into(),
                relay_image: "unused".into(),
                relay_command: vec!["unused".into()],
                node_command: vec!["unused".into()],
            }),
        );
        manifest.faults = ["partition-one", "partition-two"]
            .into_iter()
            .map(|at_barrier| ScheduledFaultV1 {
                at_barrier: at_barrier.into(),
                action: DistributedFaultV1::NetworkPartition {
                    participant: "alice".into(),
                    peer: crate::FaultPeerV1::Relay,
                },
            })
            .collect();
        let error = validate_scenario_binding(&manifest, &scenario).unwrap_err();
        assert_eq!(error.code, "duplicate_network_partition");
    }
}

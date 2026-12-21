use crate::{container, participants};
use cgka_conformance_simulator::{
    GeneratedScenarioCase, GeneratedScenarioInputV1, GeneratedSubjectKind, ScenarioInputFormatV1,
    ScenarioSpec, canonical_scenario_ir_sha256, cross_route_app_runtime_recovery_public_scenario,
};
use convergence_campaign_runner::PlannedCommandV1;
use convergence_campaign_runner::{
    ContainerBackendV1, DistributedBackendV1, DistributedCampaignManifestV1, DistributedFaultV1,
    DistributedParticipantV1, FaultPeerV1, OciRuntimeV1, ParticipantCiphersuiteModeV1,
    ScenarioArtifactV1, ScheduledFaultV1, build_execution_plan, container_node_launch,
    load_manifest, validate_scenario_bytes, verify_manifest_inputs,
};
use sha2::Digest;
fn command<'a>(commands: &'a [PlannedCommandV1], purpose: &str) -> &'a PlannedCommandV1 {
    commands.iter().find(|c| c.purpose == purpose).unwrap()
}

fn has_pair(args: &[String], flag: &str, value: &str) -> bool {
    args.windows(2).any(|pair| pair == [flag, value])
}

fn container_manifest() -> (tempfile::TempDir, DistributedCampaignManifestV1) {
    let root = tempfile::tempdir().unwrap();
    let scenario = root.path().join("scenario.json");
    let bytes = br#"{"name":"distributed-smoke"}"#;
    fs_private::write_private(&scenario, bytes).unwrap();
    let sha256 = hex::encode(sha2::Sha256::digest(bytes));
    let manifest = DistributedCampaignManifestV1 {
        schema_version: "1".into(),
        campaign_id: "distributed-smoke-v1".into(),
        scenario: ScenarioArtifactV1 {
            path: scenario,
            sha256,
            canonical_ir_sha256: None,
        },
        participants: vec![
            DistributedParticipantV1 {
                id: "alice".into(),
                build_id: "current".into(),
                container_image: None,
                ciphersuite_mode: Default::default(),
            },
            DistributedParticipantV1 {
                id: "bob".into(),
                build_id: "previous".into(),
                container_image: Some("marmot-conformance:previous".into()),
                ciphersuite_mode: Default::default(),
            },
        ],
        backend: DistributedBackendV1::Container(ContainerBackendV1 {
            runtime: OciRuntimeV1::Docker,
            namespace: "marmot-campaign-test".into(),
            allow_mutable_image_references: true,
            allow_cleartext_isolated_relay: true,
            enable_retained_relay_control: false,
            enable_blossom_sidecar: false,
            default_participant_image: "marmot-conformance:current".into(),
            relay_image: "marmot-conformance:current".into(),
            relay_command: vec!["cgka-conformance-relay".into()],
            node_command: vec!["cgka-conformance-node".into()],
        }),
        faults: vec![
            ScheduledFaultV1 {
                at_barrier: "partition".into(),
                action: DistributedFaultV1::NetworkPartition {
                    participant: "alice".into(),
                    peer: FaultPeerV1::Relay,
                },
            },
            ScheduledFaultV1 {
                at_barrier: "heal".into(),
                action: DistributedFaultV1::NetworkHeal {
                    participant: "alice".into(),
                    peer: FaultPeerV1::Relay,
                },
            },
            ScheduledFaultV1 {
                at_barrier: "shape".into(),
                action: DistributedFaultV1::NetworkShape {
                    participant: "bob".into(),
                    latency_ms: 250,
                    jitter_ms: 25,
                    loss_basis_points: 125,
                    bandwidth_kbit: 512,
                },
            },
            ScheduledFaultV1 {
                at_barrier: "relay-restart".into(),
                action: DistributedFaultV1::RestartRelay,
            },
            ScheduledFaultV1 {
                at_barrier: "disk-full".into(),
                action: DistributedFaultV1::FillDisk {
                    participant: "alice".into(),
                    bytes: 1024,
                },
            },
            ScheduledFaultV1 {
                at_barrier: "disk-release".into(),
                action: DistributedFaultV1::ReleaseDisk {
                    participant: "alice".into(),
                },
            },
            ScheduledFaultV1 {
                at_barrier: "database-contention".into(),
                action: DistributedFaultV1::DatabaseContention {
                    participant: "bob".into(),
                    workers: 2,
                    bytes_per_worker: 4096,
                    duration_ms: 5_000,
                },
            },
            ScheduledFaultV1 {
                at_barrier: "database-contention-stop".into(),
                action: DistributedFaultV1::StopDatabaseContention {
                    participant: "bob".into(),
                },
            },
            ScheduledFaultV1 {
                at_barrier: "host-crash".into(),
                action: DistributedFaultV1::CrashParticipantHost {
                    participant: "bob".into(),
                },
            },
        ],
        output_dir: root.path().join("output"),
    };
    (root, manifest)
}

fn fault_commands<'a>(
    plan: &'a convergence_campaign_runner::DistributedExecutionPlanV1,
    barrier: &str,
) -> &'a [convergence_campaign_runner::PlannedCommandV1] {
    &plan.faults[barrier][0].commands
}

fn fault_rollbacks<'a>(
    plan: &'a convergence_campaign_runner::DistributedExecutionPlanV1,
    barrier: &str,
) -> &'a [convergence_campaign_runner::PlannedCommandV1] {
    &plan.faults[barrier][0].rollbacks
}

#[test]
fn container_plan_covers_network_restart_disk_and_contention_without_shell() {
    let (_root, manifest) = container_manifest();
    verify_manifest_inputs(&manifest).unwrap();
    let plan = build_execution_plan(&manifest).unwrap();
    assert_eq!(plan.backend, "container");
    assert_eq!(plan.setup.len(), 2);
    assert_eq!(plan.cleanup.len(), 2);
    for commands in [&plan.setup, &plan.cleanup] {
        assert!(commands.iter().all(|command| {
            command
                .args
                .iter()
                .any(|arg| arg.contains("{resource_token}"))
        }));
    }
    assert!(has_pair(
        &plan.setup[1].args,
        "--network-alias",
        "marmot-campaign-relay"
    ));
    for barrier in [
        "partition",
        "heal",
        "shape",
        "relay-restart",
        "disk-full",
        "disk-release",
        "database-contention",
        "database-contention-stop",
        "host-crash",
    ] {
        assert!(plan.faults.contains_key(barrier), "{barrier}");
    }
    let restart = command(fault_commands(&plan, "relay-restart"), "restart_relay_host");
    assert_eq!(restart.program, "docker");
    assert_eq!(
        restart.args,
        ["restart", "marmot-campaign-test-{resource_token}-relay"]
    );
    assert_eq!(restart.success_exit_codes, [0]);
    let fill = command(fault_commands(&plan, "disk-full"), "fill_participant_disk");
    assert_eq!(fill.program, "docker");
    assert_eq!(
        fill.args,
        [
            "exec",
            "{run_token}-participant-2bd806c97f0e00af",
            "fallocate",
            "-l",
            "1024",
            "/campaign/participants/participant-2bd806c97f0e00af/.disk-pressure"
        ]
    );
    assert_eq!(fill.success_exit_codes, [0]);
    let release = command(
        fault_commands(&plan, "disk-release"),
        "release_participant_disk",
    );
    assert_eq!(release.program, "rm");
    assert_eq!(
        release.args,
        [
            "-f",
            "{host_run_root}/participants/participant-2bd806c97f0e00af/.disk-pressure"
        ]
    );
    let contention = &fault_commands(&plan, "database-contention")[0];
    let timeout_index = contention
        .args
        .iter()
        .position(|argument| argument == "--timeout")
        .unwrap();
    assert_eq!(contention.args[timeout_index + 1], "5s");
    assert_eq!(
        fault_commands(&plan, "database-contention-stop")[0].success_exit_codes,
        [0, 1]
    );
    for command in plan
        .setup
        .iter()
        .chain(
            plan.faults
                .values()
                .flatten()
                .flat_map(|fault| fault.commands.iter().chain(fault.rollbacks.iter())),
        )
        .chain(&plan.cleanup)
    {
        assert_ne!(command.program, "sh");
        assert_ne!(command.program, "bash");
        assert!(!command.args.iter().any(|arg| arg == "-c"));
    }
    let shape = &fault_commands(&plan, "shape")[0];
    assert!(shape.args.contains(&"1.25%".into()));
    assert!(shape.args.contains(&"512kbit".into()));
    let partition = fault_commands(&plan, "partition");
    assert!(partition.iter().all(|command| {
        has_pair(&command.args, "--cap-add", "NET_ADMIN")
            && command.args.windows(2).any(|pair| {
                pair[0] == "--network" && pair[1].starts_with("container:{run_token}-participant-")
            })
    }));
    for target in ["INPUT", "OUTPUT"] {
        assert!(
            partition
                .iter()
                .any(|c| c.args.iter().any(|arg| arg == target))
        );
    }
    assert!(partition.iter().all(|c| has_pair(&c.args, "--user", "0:0")));
    let inbound = command(partition, "partition_network_inbound");
    let outbound = command(partition, "partition_network_outbound");
    assert!(
        has_pair(&inbound.args, "-s", "{relay_ip}"),
        "inbound partition must match resolved numeric relay IP with NET_ADMIN only"
    );
    assert!(
        has_pair(&outbound.args, "-d", "{relay_ip}"),
        "outbound partition must match resolved numeric relay IP with NET_ADMIN only"
    );
    let heal = fault_commands(&plan, "heal");
    assert!(
        partition
            .iter()
            .chain(heal)
            .chain(fault_rollbacks(&plan, "partition"))
            .chain(fault_rollbacks(&plan, "heal"))
            .all(|command| command.success_exit_codes != [0, 1, 2])
    );
    for purpose in [
        "reset_network_partition_chain",
        "partition_network_inbound",
        "partition_network_outbound",
        "activate_inbound_partition",
        "activate_outbound_partition",
        "verify_network_partition_inbound_rule",
        "verify_network_partition_outbound_rule",
        "verify_inbound_partition_active",
        "verify_outbound_partition_active",
    ] {
        assert_eq!(
            command(partition, purpose).success_exit_codes,
            [0],
            "{purpose}"
        );
    }
    for purpose in [
        "heal_inbound_network_partition",
        "heal_outbound_network_partition",
        "flush_network_partition_chain",
        "remove_network_partition_chain",
    ] {
        assert_eq!(command(heal, purpose).success_exit_codes, [0], "{purpose}");
    }
    for purpose in [
        "verify_inbound_partition_healed",
        "verify_outbound_partition_healed",
        "verify_network_partition_chain_removed",
    ] {
        assert_eq!(command(heal, purpose).success_exit_codes, [1], "{purpose}");
    }
    assert!(
        fault_rollbacks(&plan, "partition")
            .iter()
            .any(|command| command.purpose == "verify_outbound_partition_healed")
    );
    assert!(
        fault_rollbacks(&plan, "heal")
            .iter()
            .any(|command| command.purpose == "verify_outbound_partition_active")
    );
    let release = &fault_commands(&plan, "disk-release")[0];
    assert_eq!(release.program, "rm");
    assert!(
        release
            .args
            .iter()
            .any(|argument| argument.contains("{host_run_root}"))
    );
}

#[test]
fn scenario_digest_accepts_uppercase_hex() {
    let (_root, mut manifest) = container_manifest();
    manifest.scenario.sha256.make_ascii_uppercase();
    verify_manifest_inputs(&manifest).unwrap();
}

#[test]
fn distributed_manifest_selects_a_generated_input_and_pins_its_canonical_ir() {
    let (_root, mut manifest) = container_manifest();
    manifest.faults.clear();
    let scenario = ScenarioSpec {
        name: "saved-distributed-input".into(),
        spec_version: "2".into(),
        clients: vec!["alice".into(), "bob".into()],
        topology: Default::default(),
        steps: Vec::new(),
    };
    let input = GeneratedScenarioInputV1::new(GeneratedScenarioCase {
        family_name: "saved-distributed/v1".into(),
        generator_version: "7".into(),
        seed: 41,
        case_index: 9,
        workload_profile: None,
        subject: GeneratedSubjectKind::Engine,
        scenario: scenario.clone(),
        expected_outcomes: Vec::new(),
    });
    let bytes = serde_json::to_vec_pretty(&input).unwrap();
    fs_private::write_private(&manifest.scenario.path, &bytes).unwrap();
    manifest.scenario.sha256 = hex::encode(sha2::Sha256::digest(&bytes));
    let resolved = cgka_conformance_simulator::resolve_scenario_input_bytes(&bytes).unwrap();
    manifest.scenario.canonical_ir_sha256 = Some(resolved.provenance.canonical_ir_sha256.clone());

    let selected = validate_scenario_bytes(&manifest, &bytes).unwrap();
    assert_eq!(selected.scenario, scenario);
    assert_eq!(
        selected.provenance.format,
        ScenarioInputFormatV1::GeneratedScenarioInputV1
    );
    assert_eq!(
        selected.provenance.generated.unwrap().family_name,
        "saved-distributed/v1"
    );

    manifest.scenario.canonical_ir_sha256 = None;
    assert_eq!(
        validate_scenario_bytes(&manifest, &bytes).unwrap_err().code,
        "canonical_scenario_ir_digest_required"
    );
    manifest.scenario.canonical_ir_sha256 = Some("ff".repeat(32));
    assert_eq!(
        validate_scenario_bytes(&manifest, &bytes).unwrap_err().code,
        "canonical_scenario_ir_digest_mismatch"
    );
}

#[test]
fn container_manifest_selects_the_shared_four_party_cross_route_ir() {
    let (_root, mut manifest) = container_manifest();
    manifest.faults.clear();
    container(&mut manifest).enable_retained_relay_control = true;
    let scenario = cross_route_app_runtime_recovery_public_scenario();
    let bytes = serde_json::to_vec_pretty(&scenario).unwrap();
    fs_private::write_private(&manifest.scenario.path, &bytes).unwrap();
    manifest.scenario.sha256 = hex::encode(sha2::Sha256::digest(&bytes));
    let canonical_ir_sha256 = canonical_scenario_ir_sha256(&scenario).unwrap();
    manifest.scenario.canonical_ir_sha256 = Some(canonical_ir_sha256.clone());
    manifest.participants = participants(&scenario, "current");

    let selected = validate_scenario_bytes(&manifest, &bytes).unwrap();
    assert_eq!(selected.scenario, scenario);
    assert_eq!(selected.provenance.canonical_ir_sha256, canonical_ir_sha256);
    let plan = build_execution_plan(&manifest).unwrap();
    assert_eq!(plan.backend, "container");
    let relay = command(&plan.setup, "start_retained_relay");
    assert!(relay.args.iter().any(|arg| arg == "--user"));
    assert!(
        relay
            .args
            .iter()
            .any(|arg| { arg == "type=bind,src={relay_control_root},dst=/campaign-relay-control" })
    );
    assert!(has_pair(
        &relay.args,
        "--control-root",
        "/campaign-relay-control"
    ));
}

#[cfg(unix)]
#[test]
fn uppercase_yaml_extension_uses_the_yaml_parser() {
    let (root, manifest) = container_manifest();
    let path = root.path().join("campaign.YAML");
    fs_private::write_private(
        &path,
        serde_yaml_ng::to_string(&manifest).unwrap().as_bytes(),
    )
    .unwrap();
    assert_eq!(load_manifest(&path).unwrap(), manifest);
}

#[test]
fn manifest_rejects_empty_output_and_participant_image_override() {
    let (_root, mut manifest) = container_manifest();
    manifest.output_dir = std::path::PathBuf::new();
    assert_eq!(manifest.validate().unwrap_err().code, "output_dir");

    let (root, mut manifest) = container_manifest();
    manifest.participants[0].container_image = Some("  ".into());
    assert_eq!(
        manifest.validate().unwrap_err().code,
        "participant_container_image"
    );
    drop(root);
}

#[test]
fn container_namespace_rejects_docker_name_separators_and_edge_punctuation() {
    let (_root, mut manifest) = container_manifest();
    for invalid in ["campaign:one", "-campaign", "campaign-"] {
        container(&mut manifest).namespace = invalid.into();
        assert_eq!(
            manifest.validate().unwrap_err().code,
            "unsafe_container_namespace"
        );
    }
}

#[test]
fn cleartext_isolated_relay_requires_manifest_level_operator_approval() {
    let (_root, mut manifest) = container_manifest();
    container(&mut manifest).allow_cleartext_isolated_relay = false;
    assert_eq!(
        manifest.validate().unwrap_err().code,
        "cleartext_isolated_relay_not_approved"
    );
}

#[test]
fn retained_relay_control_requires_the_repo_owned_relay_command() {
    let (_root, mut manifest) = container_manifest();
    let container = container(&mut manifest);
    container.enable_retained_relay_control = true;
    container.relay_command = vec!["third-party-relay".into()];
    assert_eq!(
        manifest.validate().unwrap_err().code,
        "retained_relay_control_command"
    );
}

#[test]
fn container_backend_rejects_vacuous_participant_partitions() {
    let (_root, mut manifest) = container_manifest();
    manifest.faults = vec![ScheduledFaultV1 {
        at_barrier: "partition".into(),
        action: DistributedFaultV1::NetworkPartition {
            participant: "alice".into(),
            peer: FaultPeerV1::Participant("bob".into()),
        },
    }];
    assert_eq!(
        manifest.validate().unwrap_err().code,
        "container_participant_partition_unsupported"
    );
}

#[test]
fn mutable_container_images_require_an_explicit_local_opt_out() {
    let (_root, mut manifest) = container_manifest();
    container(&mut manifest).allow_mutable_image_references = false;
    assert_eq!(
        manifest.validate().unwrap_err().code,
        "mutable_container_image"
    );

    let digest = "ab".repeat(32);
    for image in [
        format!("marmot-conformance@sha256:{digest}"),
        format!("sha256:{digest}"),
    ] {
        let backend = container(&mut manifest);
        backend.default_participant_image = image.clone();
        backend.relay_image = image.clone();
        for participant in &mut manifest.participants {
            participant.container_image = Some(image.clone());
        }
        manifest.validate().unwrap();
    }
}

#[test]
fn release_mixed_build_validation_requires_distinct_builds_and_images() {
    let (_root, mut manifest) = container_manifest();
    manifest.validate_mixed_builds().unwrap();

    manifest.participants[1].build_id = manifest.participants[0].build_id.clone();
    assert_eq!(
        manifest.validate_mixed_builds().unwrap_err().code,
        "mixed_build_ids"
    );

    manifest.participants[1].build_id = "previous".into();
    manifest.participants[1].container_image = None;
    assert_eq!(
        manifest.validate_mixed_builds().unwrap_err().code,
        "mixed_build_images"
    );
}

#[test]
fn faults_sharing_a_barrier_keep_distinct_compensation_boundaries() {
    let (_root, mut manifest) = container_manifest();
    manifest.faults = ["alice", "bob"]
        .map(|participant| {
            crate::scheduled(
                "shared",
                DistributedFaultV1::NetworkPartition {
                    participant: participant.into(),
                    peer: FaultPeerV1::Relay,
                },
            )
        })
        .into();
    let plan = build_execution_plan(&manifest).unwrap();
    let faults = &plan.faults["shared"];
    assert_eq!(faults.len(), 2);
    for (index, token) in ["2bd806c97f0e00af", "81b637d8fcd2c6da"].iter().enumerate() {
        let fault = &faults[index];
        assert_eq!(fault.manifest_index, index);
        let network = format!("container:{{run_token}}-participant-{token}");
        for operation in fault.commands.iter().chain(&fault.rollbacks) {
            assert!(
                has_pair(&operation.args, "--network", &network),
                "{operation:?}"
            );
        }
        for (activate, heal, direction) in [
            (
                "activate_inbound_partition",
                "heal_inbound_network_partition",
                "INPUT",
            ),
            (
                "activate_outbound_partition",
                "heal_outbound_network_partition",
                "OUTPUT",
            ),
        ] {
            let apply = command(&fault.commands, activate);
            let undo = command(&fault.rollbacks, heal);
            assert!(has_pair(&apply.args, "-I", direction));
            assert!(has_pair(&undo.args, "-D", direction));
            let chain = apply.args.last().unwrap();
            assert!(has_pair(&apply.args, "-j", chain));
            assert!(has_pair(&undo.args, "-j", chain));
            assert!(has_pair(
                &command(&fault.rollbacks, "remove_network_partition_chain").args,
                "-X",
                chain
            ));
        }
    }
}

#[cfg(unix)]
#[test]
fn mixed_builds_select_an_exact_image_per_participant() {
    let (_root, manifest) = container_manifest();
    assert_eq!(
        container_node_launch(&manifest, "bad:token")
            .unwrap_err()
            .code,
        "unsafe_resource_token"
    );
    let launch = container_node_launch(&manifest, "resource-test").unwrap();
    assert!(launch.args_by_participant["alice"].contains(&"marmot-conformance:current".into()));
    assert!(launch.args_by_participant["bob"].contains(&"marmot-conformance:previous".into()));
    assert_eq!(
        launch.child_run_root.as_deref(),
        Some(std::path::Path::new("/campaign"))
    );
    let all_args =
        |check: fn(&[String]) -> bool| launch.args_by_participant.values().all(|args| check(args));
    assert!(all_args(|args| !args.iter().any(|arg| arg == "NET_ADMIN")));
    assert!(all_args(|args| args
        .iter()
        .any(|arg| arg == "--allow-cleartext-isolated-relay")
        && !args.iter().any(|arg| arg == "--relay-proxy")));
    assert!(all_args(|args| has_pair(
        args,
        "--network",
        "marmot-campaign-test-resource-test-network"
    )));
    assert!(all_args(|args| args.windows(2).any(|pair| {
        pair[0] == "--user" && pair[1] != "0:0" && !pair[1].starts_with("0:")
    })));
    assert!(all_args(|args| has_pair(
        args,
        "--relay-proxy-listen",
        "127.0.0.1:18080"
    )));
}

#[test]
fn database_contention_requires_whole_second_duration() {
    let (_root, mut manifest) = container_manifest();
    let contention = manifest
        .faults
        .iter_mut()
        .find(|fault| fault.at_barrier == "database-contention")
        .unwrap();
    let DistributedFaultV1::DatabaseContention { duration_ms, .. } = &mut contention.action else {
        unreachable!();
    };
    *duration_ms = 1_500;
    let error = manifest.validate().unwrap_err();
    assert_eq!(error.code, "database_contention_duration");
}

#[test]
fn classical_only_participant_and_blossom_sidecar_wire_expected_container_argv() {
    let (_root, mut manifest) = container_manifest();
    manifest.faults.clear();
    manifest.participants[1].ciphersuite_mode = ParticipantCiphersuiteModeV1::ClassicalOnly;
    container(&mut manifest).enable_blossom_sidecar = true;

    let plan = build_execution_plan(&manifest).unwrap();
    let relay = command(&plan.setup, "start_retained_relay");
    assert!(has_pair(&relay.args, "--blossom-bind", "0.0.0.0:8081"));
    assert!(has_pair(
        &relay.args,
        "--blossom-advertise-url",
        "http://127.0.0.1:18081"
    ));

    let launch = container_node_launch(&manifest, "mixed-pq-test").unwrap();
    assert_eq!(launch.blossom_endpoints, vec!["http://127.0.0.1:18081"]);
    assert!(!launch.args_by_participant["alice"].contains(&"--classical-only".into()));
    assert!(launch.args_by_participant["bob"].contains(&"--classical-only".into()));
    for args in launch.args_by_participant.values() {
        assert!(has_pair(args, "--blossom-proxy-listen", "127.0.0.1:18081"));
        assert!(has_pair(args, "--blossom-url", "http://127.0.0.1:18081"));
        assert!(!args.iter().any(|arg| arg == "NET_ADMIN"));
    }

    let serialized = serde_json::to_string(&manifest).unwrap();
    assert!(serialized.contains("\"classical_only\""));
    let roundtrip: DistributedCampaignManifestV1 = serde_json::from_str(&serialized).unwrap();
    assert_eq!(roundtrip, manifest);

    container(&mut manifest).relay_command = vec!["third-party-relay".into()];
    assert_eq!(
        manifest.validate().unwrap_err().code,
        "blossom_sidecar_command"
    );
}

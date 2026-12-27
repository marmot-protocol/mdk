//! Offline process-level mixed-capability and multi-device interoperability
//! campaigns over `convergence-campaign-runner`'s real `cgka-conformance-node`
//! binary, alongside mixed-build / multi-device manifest contract checks.
//!
//! Note on scope: the offline process tests execute the single locally built
//! `cgka-conformance-node` binary with heterogeneous capability profiles
//! (PQ-default, explicit dual-suite, classical-only); cross-revision container
//! image separation is checked at the manifest/launch contract layer here and
//! executed in the real-container release-hardening lane.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use cgka_conformance_simulator::node_protocol::NodeObservationV1;
use cgka_conformance_simulator::process_orchestrator::{
    ProcessNodeLaunchV1, ProcessOrchestrator, ProcessScenarioReportV1,
};
use cgka_conformance_simulator::{
    ScenarioAccountV2, ScenarioAssertionV2, ScenarioDeviceV2, ScenarioMessageSelectorV2,
    ScenarioPredicateV2, ScenarioProcessV2, ScenarioRelaySyncModeV2, ScenarioRelayV2, ScenarioSpec,
    ScenarioStep, ScenarioTopologyV2, assert_default_protocol_projection_pq,
    canonical_scenario_ir_sha256, expected_default_app_ciphersuite_id, stable_action_id,
};
use convergence_campaign_runner::{
    ContainerBackendV1, DistributedBackendV1, DistributedCampaignManifestV1,
    DistributedParticipantV1, OciRuntimeV1, ParticipantCiphersuiteModeV1, ScenarioArtifactV1,
    build_execution_plan, container_node_launch, validate_scenario_bytes,
};
use sha2::Digest;

use crate::node_driver::{
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, CLASSICAL_CIPHERSUITE_ID, GROUP_REINIT_COMPONENT_ID,
};
use crate::{in_group, message, node_binary};

const ACCOUNT_DEVICES_COMPONENT_ID: u16 = 0x800d;
const DEVICE_ROSTER_COMPONENT_ID: u16 = 0x800c;
const MULTI_DEVICE_STEP_BUDGET: Duration = Duration::from_secs(120);

fn sync_and_tick(clients: &[String], sync: ScenarioRelaySyncModeV2) -> [ScenarioStep; 2] {
    [
        ScenarioStep::SyncRelayHistory {
            clients: clients.to_vec(),
            sync,
        },
        ScenarioStep::Tick {
            clients: clients.to_vec(),
        },
    ]
}

fn bind_relay_visibility_action_ids(steps: &mut [ScenarioStep]) {
    let publication_actions = steps
        .iter()
        .enumerate()
        .filter_map(|(step_index, step)| match step {
            ScenarioStep::InGroup { action, .. } => match action.as_ref() {
                ScenarioStep::UpdateGroupData { pending, .. } => {
                    Some((pending.clone(), stable_action_id(step_index, step)))
                }
                _ => None,
            },
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    for step in steps {
        let ScenarioStep::SetRelayEventVisibility { selector, .. } = step else {
            continue;
        };
        let Some(publication) = selector.publication.take() else {
            continue;
        };
        selector.action_id = Some(
            publication_actions
                .get(&publication)
                .unwrap_or_else(|| panic!("missing relay publication action {publication}"))
                .clone(),
        );
    }
}

fn mixed_capability_three_party_scenario() -> ScenarioSpec {
    use ScenarioRelaySyncModeV2::{FullHistory, Incremental};

    let clients = vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()];
    let versions = [
        ("alice", "head-default"),
        ("bob", "head-explicit-dual"),
        ("carol", "head-classical-only"),
    ];
    let topology = ScenarioTopologyV2 {
        accounts: clients
            .iter()
            .map(|id| ScenarioAccountV2 {
                id: format!("account:{id}"),
                roles: vec!["member".into()],
            })
            .collect(),
        devices: clients
            .iter()
            .map(|id| ScenarioDeviceV2 {
                id: format!("device:{id}"),
                account: format!("account:{id}"),
                process: format!("process:{id}"),
                client: id.clone(),
            })
            .collect(),
        processes: versions
            .iter()
            .map(|(id, version)| ScenarioProcessV2 {
                id: format!("process:{id}"),
                binary_version: (*version).into(),
                policy_version: "marmot-convergence-v1".into(),
                relays: vec!["relay:shared".into()],
            })
            .collect(),
        groups: Vec::new(),
        relays: vec![ScenarioRelayV2 {
            id: "relay:shared".into(),
            implementation_version: "retained-local-v1".into(),
            policy_version: "retain-all-v1".into(),
        }],
    };

    let mut steps = vec![
        in_group(ScenarioStep::CreateGroup {
            creator: "alice".into(),
            name: "mixed-interop-initial".into(),
            invitees: vec!["bob".into(), "carol".into()],
            required_features: Vec::new(),
            initial_admins: Some(vec!["alice".into()]),
            pending: "create".into(),
        }),
        ScenarioStep::accept_publication("alice", "create"),
    ];
    steps.extend(sync_and_tick(&clients[1..], FullHistory));
    for (pending, admins) in [
        ("promote-bob", &clients[..2]),
        ("promote-carol", &clients[..3]),
    ] {
        steps.push(in_group(ScenarioStep::UpdateAdminPolicy {
            client: "alice".into(),
            admins: admins.to_vec(),
            pending: pending.into(),
        }));
        steps.push(ScenarioStep::accept_publication("alice", pending));
        steps.extend(sync_and_tick(&clients, FullHistory));
    }
    steps.extend([
        message("alice", "pre-fault-from-pq-alice"),
        message("bob", "pre-fault-from-dual-bob"),
        message("carol", "pre-fault-from-classical-carol"),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: clients.clone(),
        },
        // Establish baseline epoch 3 (CreateGroup -> 1, promote-bob -> 2,
        // promote-carol -> 3) before partitioning so the delayed competing
        // branch forks cleanly.
        ScenarioStep::Assert {
            assertion: ScenarioAssertionV2::Eventually {
                predicate: ScenarioPredicateV2::ClientState {
                    client: "carol".into(),
                    epoch: Some(3),
                    member_count: Some(3),
                },
                max_iterations: 100,
            },
        },
        in_group(ScenarioStep::ClearEvents {
            clients: clients.clone(),
        }),
        // Partition bob and carol offline while PQ-default alice commits a
        // rename on her side of the split.
        ScenarioStep::SetClientOffline {
            client: "bob".into(),
        },
        ScenarioStep::SetClientOffline {
            client: "carol".into(),
        },
        in_group(ScenarioStep::UpdateGroupData {
            client: "alice".into(),
            name: "alice-losing-branch".into(),
            pending: "alice-branch".into(),
        }),
        ScenarioStep::accept_publication("alice", "alice-branch"),
        ScenarioStep::SetClientOffline {
            client: "alice".into(),
        },
        // Hide alice's commit on the retained relay to deterministically inject
        // a delayed/reordered commit relative to carol + bob's rival branch.
        ScenarioStep::SetRelayEventVisibility {
            relay: "relay:shared".into(),
            selector: ScenarioMessageSelectorV2 {
                publication: Some("alice-branch".into()),
                ..Default::default()
            },
            clients: vec!["bob".into(), "carol".into()],
            visible: false,
        },
        ScenarioStep::ReconnectClient {
            client: "carol".into(),
        },
        in_group(ScenarioStep::UpdateGroupData {
            client: "carol".into(),
            name: "carol-branch-root".into(),
            pending: "carol-root".into(),
        }),
        ScenarioStep::accept_publication("carol", "carol-root"),
        // SIGKILL crash classical-only carol immediately after her root commit,
        // before bob reconnects and extends carol's branch to depth 2.
        ScenarioStep::CrashProcess {
            process: "process:carol".into(),
        },
        ScenarioStep::ReconnectClient {
            client: "bob".into(),
        },
    ]);
    steps.extend(sync_and_tick(&["bob".into()], Incremental));
    steps.extend([
        ScenarioStep::Assert {
            assertion: ScenarioAssertionV2::Eventually {
                predicate: ScenarioPredicateV2::ClientState {
                    client: "bob".into(),
                    epoch: Some(4),
                    member_count: Some(3),
                },
                max_iterations: 100,
            },
        },
        in_group(ScenarioStep::UpdateGroupData {
            client: "bob".into(),
            name: "mixed-winning-depth-2".into(),
            pending: "bob-child".into(),
        }),
        ScenarioStep::accept_publication("bob", "bob-child"),
        message("bob", "winning-branch-from-dual-bob"),
        // Restart classical-only carol from persisted SQLite, make alice's
        // delayed commit visible again for full-history repair, and reconnect
        // alice so she must reorg off her losing branch onto carol+bob's
        // deeper branch.
        ScenarioStep::RestartProcess {
            process: "process:carol".into(),
        },
        ScenarioStep::SetRelayEventVisibility {
            relay: "relay:shared".into(),
            selector: ScenarioMessageSelectorV2 {
                publication: Some("alice-branch".into()),
                ..Default::default()
            },
            clients: vec!["bob".into(), "carol".into()],
            visible: true,
        },
        ScenarioStep::ReconnectClient {
            client: "alice".into(),
        },
    ]);
    for _ in 0..2 {
        steps.extend(sync_and_tick(&clients, FullHistory));
    }
    steps.extend([
        message("alice", "post-recovery-from-pq-alice"),
        message("bob", "post-recovery-from-dual-bob"),
        message("carol", "post-recovery-from-classical-carol"),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: clients.clone(),
        },
        ScenarioStep::AwaitQuiescence {
            policy: Default::default(),
        },
        in_group(ScenarioStep::Observe {
            clients: clients.clone(),
        }),
    ]);
    bind_relay_visibility_action_ids(&mut steps);
    ScenarioSpec {
        name: "mixed-capability-three-party-faults/v1".into(),
        spec_version: "3".into(),
        clients,
        topology,
        steps,
    }
}

fn multi_device_recovery_scenario() -> ScenarioSpec {
    use ScenarioRelaySyncModeV2::FullHistory;

    let clients = vec![
        "alice:phone".to_owned(),
        "alice:laptop".to_owned(),
        "bob:phone".to_owned(),
    ];
    let device_name = |client: &str| client.replace(':', "-");
    let topology = ScenarioTopologyV2 {
        accounts: ["alice", "bob"]
            .into_iter()
            .map(|account| ScenarioAccountV2 {
                id: format!("account:{account}"),
                roles: vec!["member".into()],
            })
            .collect(),
        devices: clients
            .iter()
            .map(|client| {
                let account = client
                    .split_once(':')
                    .map_or(client.as_str(), |(account, _)| account);
                let name = device_name(client);
                ScenarioDeviceV2 {
                    id: format!("device:{name}"),
                    account: format!("account:{account}"),
                    process: format!("process:{name}"),
                    client: client.clone(),
                }
            })
            .collect(),
        processes: clients
            .iter()
            .map(|client| ScenarioProcessV2 {
                id: format!("process:{}", device_name(client)),
                binary_version: "head-default".into(),
                policy_version: "marmot-convergence-v1".into(),
                relays: vec!["relay:shared".into()],
            })
            .collect(),
        groups: Vec::new(),
        relays: vec![ScenarioRelayV2 {
            id: "relay:shared".into(),
            implementation_version: "retained-local-v1".into(),
            policy_version: "retain-all-v1".into(),
        }],
    };

    let mut steps = vec![
        in_group(ScenarioStep::CreateGroup {
            creator: "alice:phone".into(),
            name: "multi-device-initial".into(),
            invitees: vec!["bob:phone".into()],
            required_features: Vec::new(),
            initial_admins: Some(vec!["alice:phone".into()]),
            pending: "create".into(),
        }),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: clients.clone(),
        },
        // Wait for sibling device alice:laptop to auto-join via account-devices
        // sibling Welcome and converge with alice:phone + bob:phone before
        // sending pre-fault traffic from all three devices.
        ScenarioStep::AwaitQuiescence {
            policy: Default::default(),
        },
        message("alice:phone", "pre-fault-from-phone"),
        message("alice:laptop", "pre-fault-from-laptop"),
        message("bob:phone", "pre-fault-from-bob"),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: clients.clone(),
        },
        // Take sibling device alice:laptop offline while normal traffic and a
        // group rename proceed, then SIGKILL crash and restart alice:phone.
        ScenarioStep::SetClientOffline {
            client: "alice:laptop".into(),
        },
        message("bob:phone", "while-laptop-offline-from-bob"),
        in_group(ScenarioStep::UpdateGroupData {
            client: "alice:phone".into(),
            name: "multi-device-recovered".into(),
            pending: "rename-while-laptop-offline".into(),
        }),
        message("alice:phone", "while-laptop-offline-from-phone"),
        ScenarioStep::CrashProcess {
            process: "process:alice-phone".into(),
        },
        ScenarioStep::RestartProcess {
            process: "process:alice-phone".into(),
        },
        ScenarioStep::ReconnectClient {
            client: "alice:laptop".into(),
        },
    ];
    steps.extend(sync_and_tick(&clients, FullHistory));
    steps.extend([
        message("alice:laptop", "post-recovery-from-laptop"),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: clients.clone(),
        },
        ScenarioStep::AwaitQuiescence {
            policy: Default::default(),
        },
        in_group(ScenarioStep::Observe {
            clients: clients.clone(),
        }),
    ]);

    ScenarioSpec {
        name: "multi-device-offline-crash-recovery/v1".into(),
        spec_version: "3".into(),
        clients,
        topology,
        steps,
    }
}

fn terminal_observations_by_participant(
    report: &ProcessScenarioReportV1,
    expected_count: usize,
) -> BTreeMap<String, &NodeObservationV1> {
    assert!(
        report.observations.len() >= expected_count,
        "expected at least {expected_count} observations, got {}",
        report.observations.len()
    );
    let terminal = &report.observations[report.observations.len() - expected_count..];
    let by_participant: BTreeMap<_, _> = terminal
        .iter()
        .map(|obs| (obs.participant.clone(), obs))
        .collect();
    assert_eq!(by_participant.len(), expected_count);
    by_participant
}

fn payload_set(obs: &NodeObservationV1) -> BTreeSet<&str> {
    obs.application
        .visible_plaintexts
        .iter()
        .map(String::as_str)
        .collect()
}

fn write_pinned_scenario(
    root: &std::path::Path,
    filename: &str,
    scenario: &ScenarioSpec,
) -> (ScenarioArtifactV1, Vec<u8>) {
    let path = root.join(filename);
    let bytes = serde_json::to_vec_pretty(scenario).unwrap();
    fs_private::write_private(&path, &bytes).unwrap();
    let artifact = ScenarioArtifactV1 {
        path,
        sha256: hex::encode(sha2::Sha256::digest(&bytes)),
        canonical_ir_sha256: Some(canonical_scenario_ir_sha256(scenario).unwrap()),
    };
    (artifact, bytes)
}

#[test]
fn mixed_build_and_multi_device_manifests_pin_capabilities_and_scenarios() {
    let root = tempfile::tempdir().unwrap();
    let head_image = format!("sha256:{}", "aa".repeat(32));
    let dual_image = format!("sha256:{}", "bb".repeat(32));
    let legacy_image = format!("sha256:{}", "cc".repeat(32));

    // 1. Digest-pinned 3-party mixed-build / mixed-capability manifest bound to
    //    the exact canonical Scenario IR shape used by the offline process campaign,
    //    with distinct release build labels matching the manifest's `build_id`s.
    let mut mixed_scenario = mixed_capability_three_party_scenario();
    mixed_scenario.topology.processes[0].binary_version = "mdk-head".into();
    mixed_scenario.topology.processes[1].binary_version = "mdk-prev-dual".into();
    mixed_scenario.topology.processes[2].binary_version = "mdk-v0.10-classical".into();
    let (mixed_artifact, mixed_bytes) =
        write_pinned_scenario(root.path(), "mixed-capability.json", &mixed_scenario);
    let mut mixed_manifest = DistributedCampaignManifestV1 {
        schema_version: "1".into(),
        campaign_id: "mixed-capability-three-party-v1".into(),
        scenario: mixed_artifact,
        participants: vec![
            DistributedParticipantV1 {
                id: "alice".into(),
                build_id: "mdk-head".into(),
                container_image: Some(head_image.clone()),
                ciphersuite_mode: ParticipantCiphersuiteModeV1::Default,
            },
            DistributedParticipantV1 {
                id: "bob".into(),
                build_id: "mdk-prev-dual".into(),
                container_image: Some(dual_image.clone()),
                ciphersuite_mode: ParticipantCiphersuiteModeV1::Default,
            },
            DistributedParticipantV1 {
                id: "carol".into(),
                build_id: "mdk-v0.10-classical".into(),
                container_image: Some(legacy_image.clone()),
                ciphersuite_mode: ParticipantCiphersuiteModeV1::ClassicalOnly,
            },
        ],
        backend: DistributedBackendV1::Container(ContainerBackendV1 {
            runtime: OciRuntimeV1::Docker,
            namespace: "marmot-mixed-interop".into(),
            allow_mutable_image_references: false,
            allow_cleartext_isolated_relay: true,
            enable_retained_relay_control: true,
            enable_blossom_sidecar: true,
            default_participant_image: head_image.clone(),
            relay_image: head_image.clone(),
            relay_command: vec![
                "cgka-conformance-relay".into(),
                "--bind".into(),
                "0.0.0.0:8080".into(),
            ],
            node_command: vec!["cgka-conformance-node".into()],
        }),
        faults: Vec::new(),
        output_dir: root.path().join("mixed-output"),
    };

    mixed_manifest.validate_mixed_builds().unwrap();
    let resolved = validate_scenario_bytes(&mixed_manifest, &mixed_bytes).unwrap();
    assert_eq!(resolved.scenario, mixed_scenario);
    let plan = build_execution_plan(&mixed_manifest).unwrap();
    assert_eq!(plan.backend, "container");

    let launch = container_node_launch(&mixed_manifest, "mixed-interop-token").unwrap();
    assert!(launch.args_by_participant["alice"].contains(&head_image));
    assert!(launch.args_by_participant["bob"].contains(&dual_image));
    assert!(launch.args_by_participant["carol"].contains(&legacy_image));
    assert!(!launch.args_by_participant["alice"].contains(&"--classical-only".into()));
    assert!(!launch.args_by_participant["bob"].contains(&"--classical-only".into()));
    assert!(launch.args_by_participant["carol"].contains(&"--classical-only".into()));

    // Negative contracts: mutable image ref is rejected when pinning is active,
    // and diverging convergence policies across mixed builds fail scenario binding.
    let mut mutable_manifest = mixed_manifest.clone();
    mutable_manifest.participants[2].container_image = Some("marmot-conformance:v0.10".into());
    assert_eq!(
        mutable_manifest.validate_mixed_builds().unwrap_err().code,
        "mutable_container_image"
    );

    let mut incompatible_scenario = mixed_scenario;
    incompatible_scenario.topology.processes[2].policy_version = "marmot-convergence-v0".into();
    let (bad_artifact, bad_bytes) = write_pinned_scenario(
        root.path(),
        "incompatible-policy.json",
        &incompatible_scenario,
    );
    mixed_manifest.scenario = bad_artifact;
    assert_eq!(
        validate_scenario_bytes(&mixed_manifest, &bad_bytes)
            .unwrap_err()
            .code,
        "scenario_compile"
    );

    // 2. Multi-device colon-scoped participant manifest binds to the exact
    //    multi-device scenario IR and fails closed if any sibling device is omitted.
    //    Note: `validate_scenario_binding` checks participant id equality rather
    //    than cross-checking `build_id` against `binary_version`, so we align
    //    both labels explicitly here.
    let mut multi_scenario = multi_device_recovery_scenario();
    multi_scenario.topology.processes[0].binary_version = "mdk-head".into();
    multi_scenario.topology.processes[1].binary_version = "mdk-prev-dual".into();
    multi_scenario.topology.processes[2].binary_version = "mdk-head".into();
    let (multi_artifact, multi_bytes) =
        write_pinned_scenario(root.path(), "multi-device.json", &multi_scenario);
    let mut multi_manifest = DistributedCampaignManifestV1 {
        schema_version: "1".into(),
        campaign_id: "multi-device-recovery-v1".into(),
        scenario: multi_artifact,
        participants: vec![
            DistributedParticipantV1 {
                id: "alice:phone".into(),
                build_id: "mdk-head".into(),
                container_image: Some(head_image.clone()),
                ciphersuite_mode: ParticipantCiphersuiteModeV1::Default,
            },
            DistributedParticipantV1 {
                id: "alice:laptop".into(),
                build_id: "mdk-prev-dual".into(),
                container_image: Some(dual_image),
                ciphersuite_mode: ParticipantCiphersuiteModeV1::Default,
            },
            DistributedParticipantV1 {
                id: "bob:phone".into(),
                build_id: "mdk-head".into(),
                container_image: Some(head_image.clone()),
                ciphersuite_mode: ParticipantCiphersuiteModeV1::Default,
            },
        ],
        backend: DistributedBackendV1::Container(ContainerBackendV1 {
            runtime: OciRuntimeV1::Docker,
            namespace: "marmot-multi-device".into(),
            allow_mutable_image_references: false,
            allow_cleartext_isolated_relay: true,
            enable_retained_relay_control: false,
            enable_blossom_sidecar: true,
            default_participant_image: head_image.clone(),
            relay_image: head_image,
            relay_command: vec![
                "cgka-conformance-relay".into(),
                "--bind".into(),
                "0.0.0.0:8080".into(),
            ],
            node_command: vec!["cgka-conformance-node".into()],
        }),
        faults: Vec::new(),
        output_dir: root.path().join("multi-output"),
    };

    multi_manifest.validate_mixed_builds().unwrap();
    let multi_resolved = validate_scenario_bytes(&multi_manifest, &multi_bytes).unwrap();
    assert_eq!(multi_resolved.scenario, multi_scenario);
    build_execution_plan(&multi_manifest).unwrap();
    let multi_launch = container_node_launch(&multi_manifest, "multi-device-token").unwrap();
    assert_eq!(multi_launch.args_by_participant.len(), 3);
    for device in ["alice:phone", "alice:laptop", "bob:phone"] {
        let args = &multi_launch.args_by_participant[device];
        assert!(args.contains(&"{run_token}-{participant}".into()));
        assert!(!args.iter().any(|arg| arg == "NET_ADMIN"));
    }

    multi_manifest
        .participants
        .retain(|participant| participant.id != "alice:laptop");
    assert_eq!(
        validate_scenario_bytes(&multi_manifest, &multi_bytes)
            .unwrap_err()
            .code,
        "scenario_participant_mismatch"
    );
}

async fn assert_published_ciphersuites(
    orchestrator: &mut ProcessOrchestrator,
    participant: &str,
    expected: &[u16],
    phase: &str,
) {
    let status = orchestrator
        .device_security_status(participant)
        .await
        .unwrap();
    let actual: BTreeSet<u16> = status
        .key_package_slots
        .iter()
        .map(|slot| slot.ciphersuite)
        .collect();
    let expected_set: BTreeSet<u16> = expected.iter().copied().collect();
    assert_eq!(
        actual, expected_set,
        "{participant} ({phase}) configured KeyPackage ciphersuites mismatch: {status:#?}"
    );
    assert!(
        status.key_package_slots.iter().all(|slot| slot.published),
        "{participant} ({phase}) has unpublished KeyPackage slot: {status:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_capability_three_party_campaign_converges_across_delayed_conflict_and_restart() {
    let expected_pq = expected_default_app_ciphersuite_id();
    assert_ne!(
        expected_pq, CLASSICAL_CIPHERSUITE_ID,
        "default build must operate a post-quantum ciphersuite"
    );

    let artifacts = tempfile::tempdir().unwrap();
    let scenario = mixed_capability_three_party_scenario();
    let mut launch = ProcessNodeLaunchV1::executable(node_binary());
    launch
        .args_by_participant
        .insert("alice".into(), Vec::new());
    launch.args_by_participant.insert(
        "bob".into(),
        vec!["--supported-ciphersuites".into(), "0x0001,0x0020".into()],
    );
    launch
        .args_by_participant
        .insert("carol".into(), vec!["--classical-only".into()]);

    let mut orchestrator =
        ProcessOrchestrator::launch_with(launch, None, &scenario, artifacts.path())
            .await
            .unwrap();
    let dual_suites = [CLASSICAL_CIPHERSUITE_ID, expected_pq];
    let classical_only = [CLASSICAL_CIPHERSUITE_ID];
    assert_published_ciphersuites(&mut orchestrator, "alice", &dual_suites, "pre-run").await;
    assert_published_ciphersuites(&mut orchestrator, "bob", &dual_suites, "pre-run").await;
    assert_published_ciphersuites(&mut orchestrator, "carol", &classical_only, "pre-run").await;

    let report = orchestrator.run().await.unwrap();
    assert_published_ciphersuites(&mut orchestrator, "alice", &dual_suites, "post-run").await;
    assert_published_ciphersuites(&mut orchestrator, "bob", &dual_suites, "post-run").await;
    assert_published_ciphersuites(&mut orchestrator, "carol", &classical_only, "post-restart")
        .await;
    orchestrator.shutdown().await;

    assert!(report.completed, "{report:#?}");
    assert!(report.failure_capsules.is_empty(), "{report:#?}");

    // Confirm real process lifecycle transitions for the faulted participants.
    let carol_events: Vec<&str> = report
        .lifecycle
        .iter()
        .filter(|event| event.participant == "carol" && event.event != "launched")
        .map(|event| event.event.as_str())
        .collect();
    assert_eq!(
        carol_events,
        ["disconnected", "reconnected", "killed", "restarted"]
    );
    let alice_events: Vec<&str> = report
        .lifecycle
        .iter()
        .filter(|event| event.participant == "alice" && event.event != "launched")
        .map(|event| event.event.as_str())
        .collect();
    assert_eq!(alice_events, ["disconnected", "reconnected"]);
    let bob_events: Vec<&str> = report
        .lifecycle
        .iter()
        .filter(|event| event.participant == "bob" && event.event != "launched")
        .map(|event| event.event.as_str())
        .collect();
    assert_eq!(bob_events, ["disconnected", "reconnected"]);

    let terminal = terminal_observations_by_participant(&report, 3);
    let alice = terminal["alice"];
    let bob = terminal["bob"];
    let carol = terminal["carol"];

    let expected_messages = BTreeSet::from([
        "pre-fault-from-pq-alice",
        "pre-fault-from-dual-bob",
        "pre-fault-from-classical-carol",
        "winning-branch-from-dual-bob",
        "post-recovery-from-pq-alice",
        "post-recovery-from-dual-bob",
        "post-recovery-from-classical-carol",
    ]);

    for obs in [alice, bob, carol] {
        assert_eq!(
            obs.protocol.state_commitment_sha256, alice.protocol.state_commitment_sha256,
            "{} diverged from alice:\nalice={:#?}\npeer={:#?}",
            obs.participant, alice.protocol, obs.protocol
        );
        // Epoch 5 = CreateGroup (1) -> promote-bob (2) -> promote-carol (3) ->
        // carol-root (4) -> bob-child (5).
        assert_eq!(obs.protocol.epoch, 5, "{}", obs.participant);
        assert_eq!(obs.protocol.ciphersuite, CLASSICAL_CIPHERSUITE_ID);
        assert!(
            !obs.protocol
                .required_app_components
                .contains(&GROUP_REINIT_COMPONENT_ID),
            "{} must remain on classical 0x0001 without ReInit extension 0x8010",
            obs.participant
        );
        assert_eq!(obs.protocol.member_count, 3, "{}", obs.participant);
        assert!(obs.protocol.leaf_count >= 3, "{}", obs.participant);
        assert_eq!(
            obs.protocol.member_identities,
            ["alice", "bob", "carol"],
            "{}",
            obs.participant
        );
        assert_eq!(
            obs.protocol.admin_identities,
            ["alice", "bob", "carol"],
            "{}",
            obs.participant
        );
        assert_eq!(
            obs.protocol.group_name, "mixed-winning-depth-2",
            "{}",
            obs.participant
        );
        assert!(
            !obs.application.pending_confirmation,
            "{} stuck pending confirmation",
            obs.participant
        );
        assert!(
            obs.progress.observably_quiescent(),
            "{} not quiescent: {:?}",
            obs.participant,
            obs.progress
        );
        let visible = payload_set(obs);
        for message in &expected_messages {
            assert!(
                visible.contains(message),
                "{} missing message {message:?}; visible={visible:?}",
                obs.participant
            );
        }
    }

    // Alice authored and confirmed the losing `alice-losing-branch` commit, so
    // reorging onto carol+bob's deeper branch must withdraw that one row and
    // exclude it from visible_message_ids.
    assert_eq!(
        alice.application.invalidated_message_ids.len(),
        1,
        "alice should withdraw her rolled-back losing-branch commit: {:#?}",
        alice.application
    );
    let alice_visible_ids: BTreeSet<&str> = alice
        .application
        .visible_message_ids
        .iter()
        .map(String::as_str)
        .collect();
    assert!(
        alice
            .application
            .invalidated_message_ids
            .iter()
            .all(|id| !alice_visible_ids.contains(id.as_str())),
        "alice projected a withdrawn losing-branch row as delivered"
    );
    assert!(
        bob.application.invalidated_message_ids.is_empty()
            && carol.application.invalidated_message_ids.is_empty(),
        "winning-branch peers must not withdraw rows: bob={:?}, carol={:?}",
        bob.application.invalidated_message_ids,
        carol.application.invalidated_message_ids
    );
}

async fn maintain(orchestrator: &mut ProcessOrchestrator, clients: &[String]) {
    orchestrator.run_due_maintenance(clients).await.unwrap();
    orchestrator.catch_up_participants(clients).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_device_process_campaign_converges_across_sibling_join_offline_crash_and_removal() {
    let expected_pq = expected_default_app_ciphersuite_id();
    let artifacts = tempfile::tempdir().unwrap();
    let scenario = multi_device_recovery_scenario();
    let alice_pair = vec!["alice:phone".to_owned(), "alice:laptop".to_owned()];

    let launch = ProcessNodeLaunchV1::executable(node_binary());
    let mut orchestrator =
        ProcessOrchestrator::launch_with(launch, None, &scenario, artifacts.path())
            .await
            .unwrap();

    // Separate OS roots sharing Alice's account identity.
    assert_eq!(
        orchestrator
            .participant_roots()
            .values()
            .collect::<BTreeSet<_>>()
            .len(),
        3
    );
    assert_eq!(
        orchestrator.account_id("alice:phone").unwrap(),
        orchestrator.account_id("alice:laptop").unwrap()
    );
    assert_ne!(
        orchestrator.account_id("alice:phone").unwrap(),
        orchestrator.account_id("bob:phone").unwrap()
    );

    // Pair alice:phone and alice:laptop across real OS processes and sync the
    // account PQ key seed before running the canonical fault scenario.
    let phone_key = orchestrator
        .device_security_status("alice:phone")
        .await
        .unwrap()
        .account_pq_key_hash_hex
        .expect("alice:phone PQ key hash");
    orchestrator
        .link_devices(
            "alice:phone",
            "alice:laptop",
            "Laptop",
            MULTI_DEVICE_STEP_BUDGET,
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + MULTI_DEVICE_STEP_BUDGET;
    loop {
        orchestrator
            .catch_up_participants(&alice_pair)
            .await
            .unwrap();
        maintain(&mut orchestrator, &alice_pair).await;
        let phone_sec = orchestrator
            .device_security_status("alice:phone")
            .await
            .unwrap();
        let laptop_sec = orchestrator
            .device_security_status("alice:laptop")
            .await
            .unwrap();
        let dg = phone_sec.device_group.as_ref().expect("PQ device group");
        assert_eq!(dg.ciphersuite, expected_pq);
        assert!(dg.post_quantum);
        for required in [
            DEVICE_ROSTER_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            ACCOUNT_DEVICES_COMPONENT_ID,
        ] {
            assert!(dg.required_app_components.contains(&required));
        }
        if laptop_sec.account_pq_key_hash_hex.as_deref() == Some(phone_key.as_str())
            && laptop_sec.key_package_slots.iter().all(|slot| {
                slot.published
                    && slot.account_pq_key_hash_hex.as_deref() == Some(phone_key.as_str())
            })
        {
            for _ in 0..2 {
                maintain(&mut orchestrator, &alice_pair).await;
            }
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "kind-478 PQ seed did not sync across OS processes: laptop={laptop_sec:?}"
        );
    }

    // Run canonical multi-device offline + primary SIGKILL crash/restart recovery.
    let report = orchestrator.run().await.unwrap();
    assert!(report.completed, "{report:#?}");
    assert!(report.failure_capsules.is_empty(), "{report:#?}");

    let laptop_events: Vec<&str> = report
        .lifecycle
        .iter()
        .filter(|event| event.participant == "alice:laptop" && event.event != "launched")
        .map(|event| event.event.as_str())
        .collect();
    assert_eq!(laptop_events, ["disconnected", "reconnected"]);
    let phone_events: Vec<&str> = report
        .lifecycle
        .iter()
        .filter(|event| event.participant == "alice:phone" && event.event != "launched")
        .map(|event| event.event.as_str())
        .collect();
    assert_eq!(phone_events, ["killed", "restarted"]);

    let expected_messages = [
        "pre-fault-from-phone",
        "pre-fault-from-laptop",
        "pre-fault-from-bob",
        "while-laptop-offline-from-bob",
        "while-laptop-offline-from-phone",
        "post-recovery-from-laptop",
    ];
    let terminal = terminal_observations_by_participant(&report, 3);
    let phone = terminal["alice:phone"];
    let laptop = terminal["alice:laptop"];
    let bob = terminal["bob:phone"];
    for obs in [phone, laptop, bob] {
        assert_default_protocol_projection_pq(&obs.protocol);
        assert_eq!(obs.protocol.ciphersuite, expected_pq);
        assert_eq!(
            obs.protocol.state_commitment_sha256, phone.protocol.state_commitment_sha256,
            "{} diverged after offline/crash recovery:\nphone={:#?}\npeer={:#?}",
            obs.participant, phone.protocol, obs.protocol
        );
        assert_eq!(obs.protocol.member_count, 2, "{}", obs.participant);
        assert_eq!(obs.protocol.leaf_count, 3, "{}", obs.participant);
        assert_eq!(
            obs.protocol.member_identities,
            ["alice:laptop+alice:phone", "bob:phone"],
            "{}",
            obs.participant
        );
        assert_eq!(
            obs.protocol.group_name, "multi-device-recovered",
            "{}",
            obs.participant
        );
        assert!(!obs.application.pending_confirmation, "{}", obs.participant);
        assert!(
            obs.application.invalidated_message_ids.is_empty(),
            "{}",
            obs.participant
        );
        assert!(obs.progress.observably_quiescent(), "{}", obs.participant);
        let visible = payload_set(obs);
        for message in expected_messages {
            assert!(
                visible.contains(message),
                "{} missing message {message:?}; visible={visible:?}",
                obs.participant
            );
        }
    }

    // Prove persisted device-group authority survived primary SIGKILL restart:
    // alice:phone removes alice:laptop (0x800d) and keeps chatting with bob:phone.
    let laptop_slot = orchestrator
        .device_security_status("alice:laptop")
        .await
        .unwrap()
        .key_package_slots[0]
        .slot_id_hex
        .clone()
        .expect("laptop primary slot");
    orchestrator
        .remove_linked_device("alice:phone", &laptop_slot)
        .await
        .unwrap();
    let remaining = vec!["alice:phone".to_owned(), "bob:phone".to_owned()];
    let deadline = tokio::time::Instant::now() + MULTI_DEVICE_STEP_BUDGET;
    loop {
        orchestrator
            .catch_up_participants(&remaining)
            .await
            .unwrap();
        maintain(&mut orchestrator, &remaining).await;
        let obs = orchestrator.observe_participants(&remaining).await.unwrap();
        let phone_devices = orchestrator.linked_devices("alice:phone").await.unwrap();
        if phone_devices.len() == 1
            && phone_devices[0].is_this_device
            && phone_devices[0].status == "active"
            && obs.iter().all(|o| {
                o.protocol.leaf_count == 2
                    && o.protocol.member_count == 2
                    && o.protocol.ciphersuite == expected_pq
                    && !o.application.pending_confirmation
                    && o.protocol.state_commitment_sha256 == obs[0].protocol.state_commitment_sha256
            })
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "post-crash 0x800d sibling removal did not settle: obs={obs:#?}, devices={phone_devices:?}"
        );
    }

    orchestrator
        .send_application_message("bob:phone", "main", "after-post-crash-sibling-removal")
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + MULTI_DEVICE_STEP_BUDGET;
    loop {
        orchestrator
            .catch_up_participants(&remaining)
            .await
            .unwrap();
        let obs = orchestrator.observe_participants(&remaining).await.unwrap();
        if obs.iter().all(|o| {
            o.protocol.state_commitment_sha256 == obs[0].protocol.state_commitment_sha256
                && o.protocol.leaf_count == 2
                && o.protocol.member_count == 2
                && o.protocol.ciphersuite == expected_pq
                && !o.application.pending_confirmation
                && o.application.invalidated_message_ids.is_empty()
                && o.progress.observably_quiescent()
                && payload_set(o).contains("after-post-crash-sibling-removal")
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "post-removal message did not reach quiescent convergence on surviving devices: {obs:#?}"
        );
    }

    orchestrator.shutdown().await;
}

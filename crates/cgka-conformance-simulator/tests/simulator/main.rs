use cgka_conformance_simulator::{
    ClientBuilder, HarnessClient, ScenarioSpec, ScenarioStep, TransportBus,
    engine_harness_feature_registry,
};
use cgka_traits::transport::TransportMessage;
use cgka_traits::types::GroupId;

#[path = "../support/offline_catchup.rs"]
mod offline_catchup;

mod app_history_repair_diagnostic;
mod app_large_group;
mod app_recovery_expansion;
mod asymmetric_relay_release;
mod candidate_state_graph;
mod canonical_scenarios;
mod canonicalization_contract;
mod failure_capsules;
mod generated_policy_cases;
mod issue_494_admin_promote_delivery;
mod large_group_family;
mod membership_reentry_family;
mod node_protocol;
mod offline_catchup_family;
mod offline_catchup_regression;
mod openmls_replay_probe;
mod policy_case_tamarin_drift;
mod pq_pressure_and_chaos;
mod process_campaign_runner;
mod reinit;
mod report_runner;
mod scenario_ir;
mod sqlite_storage_modes;
mod stateful_generator;
mod vector_artifacts;

use cgka_conformance_simulator::{
    GeneratedScenarioCase, GeneratedScenarioInputV1, HarnessStorageMode, ReportArgs, ReportInput,
    ScenarioReport, generate_family_case, resolve_scenario_input_bytes,
};
use cgka_conformance_simulator::{
    ScenarioAccountV2, ScenarioDeviceV2, ScenarioProcessV2, ScenarioTopologyV2,
};
use std::collections::BTreeSet;

fn report_args(
    input: ReportInput,
    out: impl Into<std::path::PathBuf>,
    strict_oracle: bool,
) -> ReportArgs {
    ReportArgs {
        input,
        out: out.into(),
        strict_oracle,
        storage_mode: HarnessStorageMode::InMemorySqlite,
        capture_sensitive_replay: false,
        minimization_budget: Default::default(),
    }
}

fn family_input(family: &str, seed: u64, cases: usize) -> ReportInput {
    ReportInput::GeneratedFamily {
        family: family.into(),
        seed,
        cases,
    }
}

fn assert_pressure_family(
    family: &str,
    registration_message: &str,
    seed: u64,
    generate: fn(u64, usize) -> Vec<GeneratedScenarioCase>,
) {
    let short = generate(seed, 6);
    let long = generate(seed, 12);
    assert_eq!(short, generate(seed, 6));
    assert_eq!(short, long[..short.len()]);
    assert_ne!(short, generate(seed + 1, 6));
    for (case_index, case) in short.iter().enumerate() {
        assert_eq!(
            case,
            &generate_family_case(family, seed, case_index as u64).expect(registration_message)
        );
    }
}

fn assert_workload_provenance(case: GeneratedScenarioCase) {
    let bytes = serde_json::to_vec(&GeneratedScenarioInputV1::new(case.clone())).unwrap();
    let resolved = resolve_scenario_input_bytes(&bytes).expect("generated input resolves");
    assert_eq!(resolved.generated_case.as_ref(), Some(&case));
    assert_eq!(
        resolved
            .provenance
            .generated
            .expect("generated provenance")
            .workload_profile,
        case.workload_profile
    );
}

fn assert_case_passed(name: &str, report: &ScenarioReport) {
    assert!(
        report.expectation_failures.is_empty(),
        "{name} expectation failures: {:#?}",
        report.expectation_failures
    );
    assert!(
        report.invariant_failures.is_empty(),
        "{name} invariant failures: {:#?}",
        report.invariant_failures
    );
}

fn application_count(steps: &[ScenarioStep]) -> usize {
    steps
        .iter()
        .filter(|step| matches!(step, ScenarioStep::SendAppMessage { .. }))
        .count()
}

fn topology_for_accounts(entries: &[(&str, &str)]) -> ScenarioTopologyV2 {
    let accounts = entries
        .iter()
        .map(|(_, account)| *account)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|account| ScenarioAccountV2 {
            id: account.into(),
            roles: vec!["member".into()],
        })
        .collect::<Vec<_>>();
    ScenarioTopologyV2 {
        accounts,
        devices: entries
            .iter()
            .map(|(client, account)| ScenarioDeviceV2 {
                id: format!("device:{client}"),
                account: (*account).into(),
                process: format!("process:{client}"),
                client: (*client).into(),
            })
            .collect(),
        processes: entries
            .iter()
            .map(|(client, _)| ScenarioProcessV2 {
                id: format!("process:{client}"),
                binary_version: "mdk-test".into(),
                policy_version: "marmot-convergence-v1".into(),
                relays: vec![],
            })
            .collect(),
        groups: vec![],
        relays: vec![],
    }
}

fn pad32(name: &[u8]) -> Vec<u8> {
    // MIP-01 admin pubkeys MUST be 32 bytes. Test identities get
    // zero-padded to 32 so engine-layer admin tracking works without
    // breaking ergonomic test names.
    let mut out = vec![0u8; 32];
    let n = name.len().min(32);
    out[..n].copy_from_slice(&name[..n]);
    out
}

fn self_remove_client(label: &str) -> ClientBuilder {
    ClientBuilder::new(pad32(label.as_bytes())).registry(engine_harness_feature_registry())
}

fn self_remove_clients<const N: usize>(
    bus: &TransportBus,
    labels: [&str; N],
) -> [HarnessClient; N] {
    labels.map(|label| self_remove_client(label).attach(bus))
}

async fn join_trio(
    bus: &TransportBus,
    name: &str,
    alice: &mut HarnessClient,
    bob: &mut HarnessClient,
    carol: &mut HarnessClient,
) -> GroupId {
    let (group_id, pending) = alice
        .create_group(
            name,
            vec![
                bob.fresh_key_package().await,
                carol.fresh_key_package().await,
            ],
            vec![],
        )
        .await;
    alice.confirm(pending).await;
    bus.deliver_all();
    bob.tick().await;
    carol.tick().await;
    group_id
}

async fn openmls_projection_messages(
    client: &HarnessClient,
    messages: Vec<TransportMessage>,
) -> Vec<TransportMessage> {
    let mut out = Vec::new();
    for message in messages {
        if let Ok(message) = client.openmls_projection_message(&message).await {
            out.push(message);
        }
    }
    out
}

fn labels(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).into()).collect()
}

fn scenario_v2(name: &str, clients: &[&str], steps: Vec<ScenarioStep>) -> ScenarioSpec {
    ScenarioSpec {
        name: name.into(),
        spec_version: "2".into(),
        topology: Default::default(),
        clients: labels(clients),
        steps,
    }
}

fn tick(clients: &[&str]) -> ScenarioStep {
    ScenarioStep::Tick {
        clients: labels(clients),
    }
}

fn observe(clients: &[&str]) -> ScenarioStep {
    ScenarioStep::Observe {
        clients: labels(clients),
    }
}

fn observe_exact(clients: &[&str]) -> ScenarioStep {
    ScenarioStep::ObserveExact {
        clients: labels(clients),
    }
}

fn send(sender: &str, payload: &str) -> ScenarioStep {
    ScenarioStep::SendAppMessage {
        sender: sender.into(),
        payload: payload.into(),
    }
}

fn create_group(
    name: &str,
    invitees: &[&str],
    admins: Option<&[&str]>,
    pending: &str,
) -> ScenarioStep {
    ScenarioStep::CreateGroup {
        creator: "alice".into(),
        name: name.into(),
        invitees: labels(invitees),
        required_features: vec![],
        initial_admins: admins.map(labels),
        pending: pending.into(),
    }
}

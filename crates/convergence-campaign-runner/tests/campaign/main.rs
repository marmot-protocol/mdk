mod container_runtime;
mod distributed_runner;
mod interop_campaigns;
mod lane_policy;
mod mixed_pq_campaigns;
mod node_driver;

use std::path::PathBuf;

use cgka_conformance_simulator::{
    ScenarioAccountV2, ScenarioDeviceV2, ScenarioProcessV2, ScenarioRelayV2, ScenarioSpec,
    ScenarioStep, ScenarioTopologyV2,
};
use convergence_campaign_runner::{
    ContainerBackendV1, DistributedBackendV1, DistributedCampaignManifestV1, DistributedFaultV1,
    DistributedParticipantV1, ScheduledFaultV1,
};

fn node_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cgka-conformance-node"))
}

fn container(manifest: &mut DistributedCampaignManifestV1) -> &mut ContainerBackendV1 {
    let DistributedBackendV1::Container(container) = &mut manifest.backend;
    container
}

fn scheduled(barrier: &str, action: DistributedFaultV1) -> ScheduledFaultV1 {
    ScheduledFaultV1 {
        at_barrier: barrier.into(),
        action,
    }
}

fn participants(scenario: &ScenarioSpec, build_id: &str) -> Vec<DistributedParticipantV1> {
    scenario
        .clients
        .iter()
        .map(|id| DistributedParticipantV1 {
            id: id.clone(),
            build_id: build_id.into(),
            container_image: None,
            ciphersuite_mode: Default::default(),
        })
        .collect()
}

fn in_group(action: ScenarioStep) -> ScenarioStep {
    ScenarioStep::InGroup {
        group: "main".into(),
        action: Box::new(action),
    }
}

fn message(sender: &str, payload: &str) -> ScenarioStep {
    in_group(ScenarioStep::SendAppMessage {
        sender: sender.into(),
        payload: payload.into(),
    })
}

fn tick() -> ScenarioStep {
    ScenarioStep::Tick {
        clients: vec!["alice".into(), "bob".into()],
    }
}

fn two_party_scenario(
    name: &str,
    group: &str,
    binary_version: &str,
    relay_version: &str,
    actions: impl IntoIterator<Item = ScenarioStep>,
) -> ScenarioSpec {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    let topology = ScenarioTopologyV2 {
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
                binary_version: binary_version.into(),
                policy_version: "marmot-convergence-v1".into(),
                relays: vec!["relay:primary".into()],
            })
            .collect(),
        groups: Vec::new(),
        relays: vec![ScenarioRelayV2 {
            id: "relay:primary".into(),
            implementation_version: relay_version.into(),
            policy_version: "retain-all-v1".into(),
        }],
    };
    let mut steps = vec![
        in_group(ScenarioStep::CreateGroup {
            creator: "alice".into(),
            name: group.into(),
            invitees: vec!["bob".into()],
            required_features: Vec::new(),
            initial_admins: Some(vec!["alice".into()]),
            pending: "create".into(),
        }),
        ScenarioStep::DeliverAll,
        tick(),
    ];
    steps.extend(actions);
    steps.push(ScenarioStep::AwaitQuiescence {
        policy: Default::default(),
    });
    ScenarioSpec {
        name: name.into(),
        spec_version: "2".into(),
        clients,
        topology,
        steps,
    }
}

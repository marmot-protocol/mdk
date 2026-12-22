use cgka_conformance_simulator::{ScenarioStep, semantic_reduction_units};

#[test]
fn dependency_aware_reducer_pairs_faults_with_their_recovery() {
    let steps = vec![
        ScenarioStep::SetPartition {
            allow: vec!["alice".into()],
        },
        ScenarioStep::SetClientOffline {
            client: "bob".into(),
        },
        ScenarioStep::ClearPartition,
        ScenarioStep::ReconnectClient {
            client: "bob".into(),
        },
        ScenarioStep::CrashProcess {
            process: "process:carol".into(),
        },
        ScenarioStep::RestartProcess {
            process: "process:carol".into(),
        },
    ];
    assert_eq!(
        semantic_reduction_units(&steps),
        vec![vec![0, 2], vec![1, 3], vec![4, 5]]
    );
}

fn in_group(group: &str, action: ScenarioStep) -> ScenarioStep {
    ScenarioStep::InGroup {
        group: group.into(),
        action: Box::new(action),
    }
}

#[test]
fn group_scoped_withheld_labels_do_not_cross_pair() {
    assert_scoped_pairing(in_group);
}

#[test]
fn nested_group_paths_do_not_cross_pair() {
    assert_scoped_pairing(|outer, action| in_group(outer, in_group("shared", action)));
}

fn assert_scoped_pairing(scope: impl Fn(&str, ScenarioStep) -> ScenarioStep) {
    let selector = cgka_conformance_simulator::ScenarioMessageSelectorV2 {
        action_id: Some("send".into()),
        ..Default::default()
    };
    let release = || ScenarioStep::ReleaseWithheld {
        label: "held".into(),
    };
    let steps = [
        scope(
            "one",
            ScenarioStep::WithholdMessage {
                selector,
                label: "held".into(),
            },
        ),
        scope("two", release()),
        scope("one", release()),
    ];
    assert_eq!(semantic_reduction_units(&steps), vec![vec![0, 2]]);
}

#[test]
fn repeated_same_key_faults_remain_paired() {
    let steps = vec![
        ScenarioStep::SetPartition {
            allow: vec!["alice".into()],
        },
        ScenarioStep::SetPartition {
            allow: vec!["bob".into()],
        },
        ScenarioStep::ClearPartition,
        ScenarioStep::ClearPartition,
    ];
    assert_eq!(
        semantic_reduction_units(&steps),
        vec![vec![1, 2], vec![0, 3]]
    );
}

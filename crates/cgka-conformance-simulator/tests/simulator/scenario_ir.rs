use std::collections::BTreeSet;

use cgka_conformance_simulator::{
    SCENARIO_IR_V3_ONLY_STEP_KINDS, ScenarioMessageSelectorV2, ScenarioSpec, ScenarioStep,
    ScenarioTransportClass, SubjectCapability, SubjectOutboundOutcome, compile_scenario,
    run_scenario_report,
};

#[test]
fn v2_schema_declares_every_v2_executable_step_kind() {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../../schemas/scenario-ir.v2.schema.json"))
            .expect("scenario IR schema parses");
    assert_eq!(schema["properties"]["spec_version"]["const"], "2");
    let schema_kinds = schema["$defs"]["step"]["oneOf"]
        .as_array()
        .expect("step variants")
        .iter()
        .map(|variant| {
            variant["properties"]["type"]["const"]
                .as_str()
                .expect("step kind")
        })
        .collect::<BTreeSet<_>>();
    let v3_only_kinds = SCENARIO_IR_V3_ONLY_STEP_KINDS
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let executable_kinds = ScenarioStep::KINDS
        .iter()
        .copied()
        .filter(|kind| !v3_only_kinds.contains(kind))
        .collect::<BTreeSet<_>>();
    assert_eq!(schema_kinds, executable_kinds);
}

#[test]
fn v3_schema_adds_post_v2_actions_without_rewriting_v2() {
    let v2_schema: serde_json::Value =
        serde_json::from_str(include_str!("../../schemas/scenario-ir.v2.schema.json"))
            .expect("scenario IR v2 schema parses");
    let v3_schema: serde_json::Value =
        serde_json::from_str(include_str!("../../schemas/scenario-ir.v3.schema.json"))
            .expect("scenario IR v3 schema parses");
    assert_eq!(v3_schema["properties"]["spec_version"]["const"], "3");
    assert_eq!(
        v3_schema["$defs"]["update_group_profile"]["properties"]["type"]["const"],
        "update_group_profile"
    );
    assert_eq!(
        v3_schema["$defs"]["step"]["oneOf"][0]["$ref"],
        "scenario-ir.v2.schema.json#/$defs/step"
    );

    let v2_kinds = v2_schema["$defs"]["step"]["oneOf"]
        .as_array()
        .expect("v2 step variants")
        .iter()
        .filter_map(|variant| variant["properties"]["type"]["const"].as_str())
        .collect::<BTreeSet<_>>();
    let mut v3_declared_kinds = BTreeSet::new();
    for variant in v3_schema["$defs"]["step"]["oneOf"]
        .as_array()
        .expect("v3 step variants")
    {
        let definition = variant["$ref"]
            .as_str()
            .and_then(|reference| reference.strip_prefix("#/$defs/"))
            .map(|name| &v3_schema["$defs"][name])
            .unwrap_or(variant);
        if let Some(kind) = definition["properties"]["type"]["const"].as_str() {
            v3_declared_kinds.insert(kind);
        }
    }
    let all_schema_kinds = v2_kinds
        .union(&v3_declared_kinds)
        .copied()
        .collect::<BTreeSet<_>>();
    assert_eq!(
        all_schema_kinds,
        ScenarioStep::KINDS.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        all_schema_kinds
            .difference(&v2_kinds)
            .copied()
            .collect::<BTreeSet<_>>(),
        SCENARIO_IR_V3_ONLY_STEP_KINDS
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
    );
}

#[test]
fn expected_tick_error_is_v3_only_and_validates_its_client() {
    let mut scenario = ScenarioSpec {
        name: "scenario-ir/expected-tick-error-v3".into(),
        spec_version: "3".into(),
        clients: vec!["alice".into()],
        topology: Default::default(),
        steps: vec![ScenarioStep::ExpectTickError {
            client: "alice".into(),
            error: "invalid_transition".into(),
        }],
    };

    let compiled = compile_scenario(&scenario).expect("v3 expected tick error compiles");
    assert_eq!(
        compiled.actions[0].schedule.action_type,
        "expect_tick_error"
    );
    assert_eq!(
        compiled.actions[0].schedule.required_capabilities,
        BTreeSet::from([
            SubjectCapability::TransportDelivery,
            SubjectCapability::ExpectedTransportErrorObservation,
        ])
    );

    scenario.spec_version = "2".into();
    let error = compile_scenario(&scenario).expect_err("v2 must reject the v3 action");
    assert!(error.message.contains("requires ScenarioSpec version 3"));

    scenario.spec_version = "3".into();
    scenario.steps = vec![ScenarioStep::ExpectTickError {
        client: "bob".into(),
        error: "invalid_transition".into(),
    }];
    let error = compile_scenario(&scenario).expect_err("unknown client must fail");
    assert!(error.message.contains("unknown client bob"));
}

#[test]
fn group_profile_update_is_v3_only_and_requires_at_least_one_field() {
    let mut scenario = ScenarioSpec {
        name: "scenario-ir/group-profile-v3".into(),
        spec_version: "3".into(),
        clients: vec!["alice".into()],
        topology: Default::default(),
        steps: vec![ScenarioStep::UpdateGroupProfile {
            client: "alice".into(),
            name: None,
            description: Some("new description".into()),
            pending: "profile".into(),
        }],
    };

    let compiled = compile_scenario(&scenario).expect("v3 profile update compiles");
    assert_eq!(
        compiled.actions[0].schedule.action_type,
        "update_group_profile"
    );

    scenario.spec_version = "2".into();
    let error = compile_scenario(&scenario).expect_err("v2 must reject the v3 action");
    assert_eq!(error.kind, "scenario_compile_error");
    assert!(error.message.contains("requires ScenarioSpec version 3"));

    scenario.spec_version = "3".into();
    scenario.steps = vec![ScenarioStep::UpdateGroupProfile {
        client: "alice".into(),
        name: None,
        description: None,
        pending: "profile".into(),
    }];
    let error = compile_scenario(&scenario).expect_err("empty profile update must fail");
    assert!(error.message.contains("must change a name or description"));
}

#[test]
fn nested_and_non_group_actions_fail_ir_preflight() {
    let base = ScenarioSpec {
        name: "scenario-ir/invalid-group-wrapper".into(),
        spec_version: "2".into(),
        clients: vec!["alice".into()],
        topology: Default::default(),
        steps: vec![],
    };
    let mut nested = base.clone();
    nested.steps.push(ScenarioStep::InGroup {
        group: "red".into(),
        action: Box::new(ScenarioStep::InGroup {
            group: "blue".into(),
            action: Box::new(ScenarioStep::ClearEvents {
                clients: vec!["alice".into()],
            }),
        }),
    });
    assert!(
        compile_scenario(&nested)
            .expect_err("nested wrapper fails")
            .message
            .contains("nested")
    );

    let mut nongroup = base;
    nongroup.steps.push(ScenarioStep::InGroup {
        group: "red".into(),
        action: Box::new(ScenarioStep::DeliverAll),
    });
    assert!(
        compile_scenario(&nongroup)
            .expect_err("transport action is not group scoped")
            .message
            .contains("not a group-scoped action")
    );
}

#[tokio::test]
async fn typoed_group_label_fails_closed_at_execution() {
    let scenario = ScenarioSpec {
        name: "scenario-ir/unknown-group".into(),
        spec_version: "2".into(),
        clients: vec!["alice".into()],
        topology: Default::default(),
        steps: vec![
            ScenarioStep::InGroup {
                group: "red".into(),
                action: Box::new(ScenarioStep::CreateGroup {
                    creator: "alice".into(),
                    name: "red".into(),
                    invitees: vec![],
                    required_features: vec![],
                    initial_admins: Some(vec!["alice".into()]),
                    pending: "red-create".into(),
                }),
            },
            ScenarioStep::InGroup {
                group: "reed".into(),
                action: Box::new(ScenarioStep::Observe {
                    clients: vec!["alice".into()],
                }),
            },
        ],
    };
    let report = run_scenario_report(&scenario, None)
        .await
        .expect("execution failures are reported structurally");
    assert!(report.step_log.iter().any(|step| matches!(
        &step.status,
        cgka_conformance_simulator::ScenarioStepStatus::Failed { kind, .. }
            if kind == "unknown_scenario_group"
    )));
}

#[tokio::test]
async fn refused_admin_leave_fails_the_step_without_unwinding() {
    // A sole admin may not self-remove (MIP-03 admin policy), so the engine
    // refuses this leave. The refusal must surface as a failed scenario step
    // in the report, not unwind the harness.
    let scenario = ScenarioSpec {
        name: "scenario-ir/refused-admin-leave".into(),
        spec_version: "2".into(),
        clients: vec!["alice".into()],
        topology: Default::default(),
        steps: vec![
            ScenarioStep::InGroup {
                group: "red".into(),
                action: Box::new(ScenarioStep::CreateGroup {
                    creator: "alice".into(),
                    name: "red".into(),
                    invitees: vec![],
                    required_features: vec![],
                    initial_admins: Some(vec!["alice".into()]),
                    pending: "red-create".into(),
                }),
            },
            ScenarioStep::InGroup {
                group: "red".into(),
                action: Box::new(ScenarioStep::Leave {
                    client: "alice".into(),
                }),
            },
        ],
    };
    let report = run_scenario_report(&scenario, None)
        .await
        .expect("engine refusals are reported structurally");
    assert!(report.step_log.iter().any(|step| matches!(
        &step.status,
        cgka_conformance_simulator::ScenarioStepStatus::Failed { kind, .. }
            if kind == "admin_policy"
    )));
}

#[tokio::test]
async fn wrapped_action_id_is_used_by_fault_selectors_and_the_runtime_ledger() {
    let in_group = |action| ScenarioStep::InGroup {
        group: "red".into(),
        action: Box::new(action),
    };
    let scenario = ScenarioSpec {
        name: "scenario-ir/wrapped-action-id".into(),
        spec_version: "2".into(),
        clients: vec!["alice".into(), "bob".into()],
        topology: Default::default(),
        steps: vec![
            in_group(ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "red".into(),
                invitees: vec!["bob".into()],
                required_features: vec![],
                initial_admins: Some(vec!["alice".into()]),
                pending: "create".into(),
            }),
            ScenarioStep::accept_publication("alice", "create"),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: vec!["bob".into()],
            },
            in_group(ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: "held".into(),
            }),
            ScenarioStep::WithholdMessage {
                selector: ScenarioMessageSelectorV2 {
                    action_id: Some("step-4:send_app_message@red".into()),
                    class: Some(ScenarioTransportClass::Application),
                    ..Default::default()
                },
                label: "held-red-app".into(),
            },
            ScenarioStep::AcknowledgeOutbound {
                client: "alice".into(),
                publication: None,
                selection: Default::default(),
                outcome: SubjectOutboundOutcome::Accepted,
            },
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: vec!["bob".into()],
            },
            in_group(ScenarioStep::Observe {
                clients: vec!["bob".into()],
            }),
            ScenarioStep::ReleaseWithheld {
                label: "held-red-app".into(),
            },
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: vec!["bob".into()],
            },
            in_group(ScenarioStep::ObserveExact {
                clients: vec!["bob".into()],
            }),
        ],
    };

    let report = run_scenario_report(&scenario, None)
        .await
        .expect("wrapped action scenario runs");
    let observations = &report.observed_trace.as_ref().unwrap().observations;
    assert!(observations[0].received_payloads.is_empty());
    assert_eq!(observations[1].received_payloads, vec!["held"]);
    assert!(observations[1].scenario_input_ledger.iter().any(|entry| {
        entry.scenario_id == "step-4:send_app_message@red" && entry.delivered == 1
    }));
}

#[test]
fn grouped_scenarios_reject_unwrapped_group_scoped_actions() {
    let scenario = ScenarioSpec {
        name: "scenario-ir/ambiguous-unwrapped-group-action".into(),
        spec_version: "2".into(),
        clients: vec!["alice".into()],
        topology: Default::default(),
        steps: vec![
            ScenarioStep::InGroup {
                group: "red".into(),
                action: Box::new(ScenarioStep::CreateGroup {
                    creator: "alice".into(),
                    name: "red".into(),
                    invitees: vec![],
                    required_features: vec![],
                    initial_admins: Some(vec!["alice".into()]),
                    pending: "create".into(),
                }),
            },
            ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "ambiguous".into(),
                invitees: vec![],
                required_features: vec![],
                initial_admins: Some(vec!["alice".into()]),
                pending: "ambiguous".into(),
            },
        ],
    };

    let error = compile_scenario(&scenario).expect_err("ambiguous action must fail preflight");
    assert_eq!(error.step_index, Some(1));
    assert!(error.message.contains("must use in_group"));
}

#[tokio::test]
async fn grouped_observe_of_non_member_is_a_structured_failure() {
    let in_group = |action| ScenarioStep::InGroup {
        group: "red".into(),
        action: Box::new(action),
    };
    let scenario = ScenarioSpec {
        name: "scenario-ir/non-member-observe".into(),
        spec_version: "2".into(),
        clients: vec!["alice".into(), "bob".into()],
        topology: Default::default(),
        steps: vec![
            in_group(ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "red".into(),
                invitees: vec![],
                required_features: vec![],
                initial_admins: Some(vec!["alice".into()]),
                pending: "create".into(),
            }),
            in_group(ScenarioStep::ObserveExact {
                clients: vec!["bob".into()],
            }),
        ],
    };

    let report = run_scenario_report(&scenario, None)
        .await
        .expect("subject failures are reported structurally");
    assert!(report.step_log.iter().any(|step| matches!(
        &step.status,
        cgka_conformance_simulator::ScenarioStepStatus::Failed { kind, .. }
            if kind == "client_not_in_scenario_group"
    )));
}

#[cfg(feature = "test-policy-overrides")]
use cgka_conformance_simulator::{
    ClientBuilder, EngineHarnessSubject, HarnessStorageMode, TransportBus,
    engine_harness_feature_registry, run_scenario_report_with_subject,
};
use cgka_conformance_simulator::{
    SubjectFailureCategory, compile_scenario, generate_adversarial_reliability_case,
    generate_adversarial_reliability_family, generate_adversarial_reliability_offline_regression,
    generate_adversarial_reliability_self_update_regression,
    generate_adversarial_reliability_sustained_regression, run_generated_case_report,
    run_generated_case_report_with_capture,
};
#[cfg(feature = "test-policy-overrides")]
use cgka_traits::group::ProtocolProfile;

#[test]
fn adversarial_reliability_catalog_covers_every_required_workload_shape() {
    use cgka_conformance_simulator::ScenarioStep;
    let shapes = [
        (
            "offline-retained-history-flood",
            "set_client_offline send_app_message update_group_data invite_members remove_members reconnect_client sync_relay_history",
        ),
        (
            "sustained-mixed-traffic",
            "send_app_message self_update send_app_message self_update leave",
        ),
        (
            "self-update-admin-race",
            "self_update self_update remove_members acknowledge_outbound acknowledge_outbound deliver_all",
        ),
        (
            "losing-invite-unrecoverable",
            "invite_members invite_members withhold_message withhold_message release_withheld release_withheld advance_time observe_exact",
        ),
        (
            "unequal-relay-reconciliation",
            "set_client_offline update_group_data reconnect_client sync_relay_history reconcile_relay_histories sync_relay_history",
        ),
        (
            "restart-boundaries",
            "restart_client update_group_data restart_client deliver_all restart_client",
        ),
        (
            "multi-group-noisy-neighbor",
            "create_group create_group send_app_message send_app_message",
        ),
        (
            "candidate-replay-pressure",
            "update_group_data update_group_data duplicate_message reorder_messages deliver_all",
        ),
        (
            "multi-device-account",
            "create_group send_app_message send_app_message",
        ),
        (
            "app-witness-value",
            "invite_members invite_members withhold_message withhold_message send_app_message send_app_message send_app_message release_withheld release_withheld",
        ),
        (
            "mixed-binary-compatibility-preflight",
            "create_group acknowledge_outbound deliver_all",
        ),
        (
            "clock-scheduler-cursor",
            "set_client_offline send_app_message advance_time reconnect_client configure_relay sync_relay_history sync_relay_history",
        ),
    ];
    let cases = generate_adversarial_reliability_family(7, shapes.len());
    assert_eq!(cases.len(), shapes.len());
    for (case, (name, required)) in cases.iter().zip(shapes) {
        assert_eq!(
            case.family_name,
            format!("adversarial-reliability/{name}/v1")
        );
        let compiled =
            compile_scenario(&case.scenario).unwrap_or_else(|error| panic!("{name}: {error}"));
        let mut steps = compiled.actions.iter();
        for kind in required.split_ascii_whitespace() {
            assert!(
                steps.any(|action| action.step.kind() == kind),
                "{name} missing or misplaced {kind}"
            );
        }
        let topology = &compiled.topology;
        match name {
            "multi-group-noisy-neighbor" => {
                let mut groups = compiled
                    .actions
                    .iter()
                    .filter(|a| matches!(a.step, ScenarioStep::SendAppMessage { .. }))
                    .map(|a| a.scenario_group.as_deref().unwrap());
                assert_eq!(groups.next_back(), Some("quiet"));
                assert_eq!(groups.filter(|group| *group == "noisy").count(), 10);
            }
            "multi-device-account" => {
                let mut devices = compiled.actions.iter().filter_map(|a| match &a.step {
                    ScenarioStep::SendAppMessage { sender, .. } => Some(
                        topology
                            .devices
                            .iter()
                            .find(|d| d.client == *sender)
                            .unwrap(),
                    ),
                    _ => None,
                });
                let first = devices.next().unwrap();
                let second = devices.next().unwrap();
                assert_ne!(first.id, second.id);
                assert_eq!(first.account, second.account);
            }
            "mixed-binary-compatibility-preflight" => {
                assert_ne!(
                    topology.processes[0].binary_version,
                    topology.processes[1].binary_version
                );
                assert_eq!(
                    topology.processes[0].policy_version,
                    topology.processes[1].policy_version
                );
            }
            _ => {}
        }
    }
}

#[test]
fn generator_versions_track_the_renamed_output_contract() {
    assert!(
        generate_adversarial_reliability_family(7, 12)
            .iter()
            .all(|case| case.generator_version == "4")
    );
    for case in [
        generate_adversarial_reliability_offline_regression(7),
        generate_adversarial_reliability_sustained_regression(7),
        generate_adversarial_reliability_self_update_regression(7),
    ] {
        assert_eq!(case.generator_version, "3-regression");
    }
}

#[test]
fn app_witness_case_pins_payload_multiplicity_without_cross_sender_order() {
    let case = generate_adversarial_reliability_case(7, 9);
    let carol_payload_order = case.expected_outcomes.iter().find_map(|expectation| {
        if let cgka_conformance_simulator::TraceExpectation::ClientState {
            client,
            received_payloads,
            ..
        } = expectation
            && client == "carol"
        {
            return Some(received_payloads);
        }
        None
    });
    assert_eq!(carol_payload_order, Some(&None));

    let payload_counts = case
        .scenario
        .steps
        .iter()
        .filter_map(|step| {
            if let cgka_conformance_simulator::ScenarioStep::Assert {
                assertion:
                    cgka_conformance_simulator::ScenarioAssertionV2::Exactly {
                        predicate:
                            cgka_conformance_simulator::ScenarioPredicateV2::PayloadCount {
                                client,
                                payload,
                                count,
                            },
                    },
            } = step
                && client == "carol"
                && payload.ends_with("-witness-9")
            {
                return Some((payload.as_str(), *count));
            }
            None
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        payload_counts,
        std::collections::BTreeMap::from([
            ("david-witness-9", 0),
            ("eve-witness-9", 1),
            ("frank-witness-9", 1),
        ])
    );
}

async fn assert_generated_case(case_index: usize) -> cgka_conformance_simulator::ScenarioReport {
    assert_case(&generate_adversarial_reliability_case(7, case_index as u64)).await
}

async fn assert_case(
    case: &cgka_conformance_simulator::GeneratedScenarioCase,
) -> cgka_conformance_simulator::ScenarioReport {
    let report = run_generated_case_report(case, None)
        .await
        .unwrap_or_else(|error| panic!("{}: {error}", case.family_name));
    assert_reliability_report(&case.family_name, &report);
    report
}

fn assert_reliability_report(family: &str, report: &cgka_conformance_simulator::ScenarioReport) {
    assert!(
        report.expectation_failures.is_empty(),
        "{} expectation failures: {:#?}; pending inputs: {:#?}",
        family,
        report.expectation_failures,
        report
            .observed_trace
            .as_ref()
            .into_iter()
            .flat_map(|trace| &trace.observations)
            .flat_map(|observation| &observation.scenario_input_ledger)
            .filter(|entry| entry.pending)
            .collect::<Vec<_>>()
    );
    assert!(
        report.invariant_failures.is_empty(),
        "{} invariant failures: {:#?}",
        family,
        report.invariant_failures
    );
}

#[tokio::test]
async fn offline_retained_history_flood_runs_as_a_small_regression() {
    let report = assert_case(&generate_adversarial_reliability_offline_regression(7)).await;
    let measurements = &report.campaign_measurements;
    assert_eq!(measurements.schema_version, "1");
    assert!(measurements.total_wall_us > 0);
    assert_eq!(measurements.steps.len(), report.step_log.len());
    assert!(measurements.pass_count > 0);
    assert!(measurements.max_observed_queue_depth > 0);
    assert!(!measurements.input_dispositions.is_empty());
    assert!(
        measurements
            .replay_probe_count
            .is_some_and(|count| count > 0)
    );
    assert!(measurements.reorg_rewind_depth.is_some());
    assert!(measurements.reorg_lateness_ms.is_some());
    assert!(
        measurements
            .unavailable_process_fields
            .iter()
            .any(|field| field == "cpu_time_us")
    );
}

#[tokio::test]
async fn retained_relay_rejects_unavailable_sensitive_checkpoint_capture() {
    let case = generate_adversarial_reliability_offline_regression(7);
    let error = run_generated_case_report_with_capture(
        &case,
        None,
        cgka_conformance_simulator::HarnessStorageMode::InMemorySqlite,
        true,
    )
    .await
    .expect_err("retained relay cannot produce an engine checkpoint");
    assert_eq!(error.kind, "sensitive_replay_capture_unsupported");
}

#[ignore = "multi-round retained-history flood; run explicitly"]
#[tokio::test]
async fn offline_retained_history_flood_campaign() {
    let _ = assert_generated_case(0).await;
}

#[tokio::test]
async fn sustained_mixed_traffic_runs_as_a_small_regression() {
    let case = generate_adversarial_reliability_sustained_regression(7);
    let report = run_generated_case_report(&case, None)
        .await
        .expect("sustained regression runs");
    assert!(
        report.expectation_failures.is_empty(),
        "{:#?}",
        report.expectation_failures
    );
    assert!(
        report.invariant_failures.is_empty(),
        "{:#?}",
        report.invariant_failures
    );
}

#[ignore = "multi-round sustained campaign; run explicitly"]
#[tokio::test]
async fn sustained_mixed_traffic_campaign() {
    let _ = assert_generated_case(1).await;
}

#[tokio::test]
async fn self_update_admin_race_runs_as_a_small_regression() {
    let _ = assert_case(&generate_adversarial_reliability_self_update_regression(7)).await;
}

#[ignore = "sustained self-update adversary; run explicitly"]
#[tokio::test]
async fn self_update_admin_race_campaign() {
    let _ = assert_generated_case(2).await;
}

#[tokio::test]
async fn losing_branch_invite_has_a_named_unrecoverable_outcome() {
    let _ = assert_generated_case(3).await;
}

#[tokio::test]
async fn remaining_catalog_workloads_execute_under_the_strict_oracle() {
    for case_index in [4, 5, 6, 7, 8, 9, 11] {
        let _ = assert_generated_case(case_index).await;
    }
}

#[tokio::test]
async fn mixed_binary_versions_run_but_mixed_policies_are_rejected() {
    let case = generate_adversarial_reliability_case(7, 10);
    let _ = assert_case(&case).await;

    let mut incompatible = case.scenario.clone();
    incompatible.topology.processes[1].policy_version = "marmot-convergence-v2".into();
    let error = compile_scenario(&incompatible).expect_err("mixed policies fail preflight");
    assert_eq!(error.kind, "incompatible_convergence_policy");
    assert_eq!(error.category, SubjectFailureCategory::Environment);
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test]
async fn full_engine_witness_ab_pair_can_select_different_canonical_branches() {
    use cgka_conformance_simulator::{
        ScenarioAssertionV2, ScenarioPredicateV2, ScenarioStep, TraceExpectation,
    };
    let mut case = generate_adversarial_reliability_case(7, 9);
    // Bob wins the committer tie. Put the two witnesses on Alice's branch.
    for step in &mut case.scenario.steps {
        if let ScenarioStep::InviteMembers {
            inviter, invitees, ..
        } = step
        {
            *invitees = match inviter.as_str() {
                "alice" => vec!["eve".into(), "frank".into()],
                "bob" => vec!["david".into()],
                other => panic!("unexpected inviter {other}"),
            };
        }
    }

    let mut standard = EngineHarnessSubject::new_with_topology(
        &case.scenario.clients,
        &case.scenario.topology,
        ProtocolProfile::Legacy,
        HarnessStorageMode::InMemorySqlite,
    )
    .expect("standard subject");
    let standard_report = run_scenario_report_with_subject(
        &case.scenario,
        None,
        case.expected_outcomes.clone(),
        &mut standard,
    )
    .await
    .expect("standard witness run");

    let mut disabled = EngineHarnessSubject::new_without_app_witnesses_for_tests(
        &case.scenario.clients,
        &case.scenario.topology,
        ProtocolProfile::Legacy,
        HarnessStorageMode::InMemorySqlite,
    )
    .expect("witness-disabled subject");
    for step in &mut case.scenario.steps {
        if let ScenarioStep::Assert {
            assertion:
                ScenarioAssertionV2::Exactly {
                    predicate: ScenarioPredicateV2::PayloadCount { payload, count, .. },
                },
        } = step
        {
            *count = usize::from(payload == "david-witness-9");
        }
    }
    for expectation in &mut case.expected_outcomes {
        if let TraceExpectation::ClientState {
            client,
            member_count,
            ..
        } = expectation
            && client == "carol"
        {
            *member_count = 4;
        }
    }
    let disabled_report = run_scenario_report_with_subject(
        &case.scenario,
        None,
        case.expected_outcomes.clone(),
        &mut disabled,
    )
    .await
    .expect("witness-disabled run");

    for (report, members, payloads, score, rule) in [
        (
            &standard_report,
            5,
            &["eve-witness-9", "frank-witness-9"][..],
            2,
            "effective_commit_depth",
        ),
        (
            &disabled_report,
            4,
            &["david-witness-9"][..],
            0,
            "tip_committer",
        ),
    ] {
        assert_reliability_report(&case.family_name, report);
        let carol = report
            .observed_trace
            .as_ref()
            .unwrap()
            .observations
            .iter()
            .find(|o| o.client == "carol" && o.canonical_state.is_some())
            .expect("carol exact state");
        assert_eq!(carol.member_count, members);
        let mut actual = carol
            .received_payloads
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        actual.sort_unstable();
        assert_eq!(actual, payloads);
        assert!(
            carol
                .convergence_decisions
                .iter()
                .rfind(|d| d.candidate_count > 0)
                .is_some_and(|d| d.candidate_count == 2
                    && d.selected_app_witness_score == Some(score)
                    && d.decisive_rule.as_deref() == Some(rule)),
            "{:?}",
            carol.convergence_decisions
        );
    }
    assert_eq!(
        standard_report.metadata.subject.as_ref().unwrap().adapter,
        "mdk-engine-harness"
    );
    assert_eq!(
        disabled_report.metadata.subject.as_ref().unwrap().adapter,
        "mdk-engine-harness-witness-disabled"
    );
}

#[cfg(feature = "test-policy-overrides")]
#[tokio::test]
async fn replay_budget_exhaustion_fails_closed_then_repairs_with_same_durable_inputs() {
    let bus = TransportBus::ordered();
    let registry = engine_harness_feature_registry();
    let mut alice = ClientBuilder::new(b"resource-alice".to_vec())
        .registry(registry.clone())
        .attach(&bus);
    let mut bob = ClientBuilder::new(b"resource-bob".to_vec())
        .registry(registry.clone())
        .attach(&bus);
    let mut observer = ClientBuilder::new(b"resource-observer".to_vec())
        .registry(registry)
        // Two probes cover the competing-commit BFS, but not the application-
        // witness fallback materialization. The pass must share one ceiling.
        .replay_probe_budget_for_tests(Some(2))
        .attach(&bus);

    let bob_kp = bob.fresh_key_package().await;
    let observer_kp = observer.fresh_key_package().await;
    let (group_id, pending) = alice
        .create_group_with_admins(
            "replay-budget-exhaustion",
            vec![bob_kp, observer_kp],
            vec![],
            vec![bob.member_id()],
        )
        .await;
    alice.confirm(pending).await;
    bus.deliver_all();
    assert!(bob.tick().await.iter().all(Result::is_ok));
    assert!(observer.tick().await.iter().all(Result::is_ok));

    // A pass leaves out delivered applications at or below its witness floor,
    // the rival's fork epoch (mdk#2330), and with no application it reuses the
    // BFS candidates instead of the fallback materialization. So Bob's rival
    // stays in flight while the observer adopts Alice's branch and delivers an
    // application sent on it, above the floor.
    let alice_pending = alice.self_update().await;
    bob.name_next_scenario_input("rival");
    let bob_pending = bob.self_update().await;
    alice.confirm(alice_pending).await;
    bob.confirm(bob_pending).await;
    assert_eq!(bus.queued_len(), 2, "both rival commits are in flight");
    assert!(bus.delay_queued(1, "bob-rival"));
    bus.deliver_all();
    assert!(observer.tick().await.iter().all(Result::is_ok));
    assert_eq!(observer.epoch().0, 2, "the observer adopts Alice's commit");

    alice.send_app(b"retained-witness".to_vec()).await;
    bus.deliver_all();
    assert!(observer.tick().await.iter().all(Result::is_ok));
    assert_eq!(
        observer.received_app_payloads(),
        vec![b"retained-witness".to_vec()]
    );

    assert!(bus.release_delayed("bob-rival"));
    bus.deliver_all();
    let outcomes = observer.tick().await;
    assert!(
        outcomes.iter().any(|outcome|matches!(outcome,Err(cgka_traits::EngineError::Backend(message)) if message.contains("replay budget exceeded"))),
        "the shared BFS-plus-fallback budget must surface a fail-closed backend error: {outcomes:?}"
    );
    assert!(
        observer.has_pending_convergence_inputs(),
        "a resource error must retain the frozen input set for retry"
    );

    observer.set_replay_probe_budget_for_tests(None);
    let repaired = observer
        .try_converge_stored_at(&group_id, 2_000_000)
        .expect("same durable inputs repair under the production budget");
    assert!(repaired.errors.is_empty(), "{:#?}", repaired.errors);
    assert!(!observer.has_pending_convergence_inputs());
    assert_eq!(repaired.candidate_count, 2);
    assert_eq!(repaired.selected_tip, Some(2));
    assert_eq!(
        observer.canonical_state_snapshot(),
        alice.canonical_state_snapshot()
    );
    let ledger = observer.scenario_input_ledger();
    let rival = ledger
        .iter()
        .find(|entry| entry.scenario_id == "rival")
        .unwrap();
    assert_eq!(rival.ingest_attempts, 1);
    assert_eq!(
        rival.disposition,
        cgka_conformance_simulator::ScenarioInputDisposition::Deferred
    );
    assert!(!rival.pending);
    assert_eq!(
        observer.received_app_payloads(),
        vec![b"retained-witness".to_vec()]
    );

    assert_eq!(observer.epoch().0, 2);
}

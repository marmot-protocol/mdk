//! Post-quantum (`0x0020` + `0x8011` + `0x8014`) pressure families, `RecoverMembers`,
//! `ReInit` chaos, and multi-device `RetainedRelaySubject` offline catch-up tests.

use std::collections::BTreeSet;

use cgka_conformance_simulator::{
    ApplicationProfileContract, ClientBuilder, ConvergenceSubject as _, GeneratedSubjectKind,
    HarnessClient, HarnessStorageMode, POST_QUANTUM_CIPHERSUITE, PQ_LARGE_GROUP_PRESSURE_FAMILY,
    PQ_OFFLINE_CATCHUP_PRESSURE_FAMILY, RetainedRelaySubject, ScenarioAccountV2, ScenarioDeviceV2,
    ScenarioOutboundSelection, ScenarioProcessV2, ScenarioRelaySyncModeV2, ScenarioRelayV2,
    ScenarioSpec, ScenarioStep, ScenarioStepStatus, ScenarioTopologyV2, SubjectCapability,
    SubjectOutboundOutcome, TraceExpectation, TransportBus, VectorFixture, compile_scenario,
    generate_family_case, generate_pq_large_group_pressure_case,
    generate_pq_large_group_pressure_family, generate_pq_offline_catchup_pressure_case,
    generate_pq_offline_catchup_pressure_family, preflight_compiled_scenario,
    run_generated_case_report_with_storage_mode, run_scenario_report_with_subject,
    run_vector_fixture_report,
};
use cgka_engine::provider::is_post_quantum_ciphersuite;
use cgka_engine::{Ciphersuite, DEFAULT_CIPHERSUITE};
use cgka_traits::app_components::{
    ACCOUNT_DEVICES_COMPONENT_ID, ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
    GROUP_REINIT_COMPONENT_ID, NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
};
use cgka_traits::engine::{CgkaEngine as _, SendIntent, SendResult};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::group_recovery::{GroupMemberRecovery, GroupRecoveryBody, GroupRecoveryMessage};
use cgka_traits::storage::GroupStorage as _;

use super::canonical_scenarios::pad32;

fn retained_topology_for_accounts(entries: &[(&str, &str)], relay_id: &str) -> ScenarioTopologyV2 {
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
                relays: vec![relay_id.into()],
            })
            .collect(),
        groups: vec![],
        relays: vec![ScenarioRelayV2 {
            id: relay_id.into(),
            implementation_version: "retained-memory/v1".into(),
            policy_version: "retain-all/v1".into(),
        }],
    }
}

fn assert_report_ok(report: &cgka_conformance_simulator::ScenarioReport) {
    let failed_steps: Vec<_> = report
        .step_log
        .iter()
        .filter(|entry| entry.status != ScenarioStepStatus::Completed)
        .collect();
    assert!(
        failed_steps.is_empty()
            && report.expectation_failures.is_empty()
            && report.invariant_failures.is_empty(),
        "scenario {} failed: failed_steps={failed_steps:?} expectation_failures={:?} invariant_failures={:?}",
        report.metadata.scenario_name,
        report.expectation_failures,
        report.invariant_failures,
    );
}

pub(super) fn assert_strict_report_passed(report: &cgka_conformance_simulator::ScenarioReport) {
    assert_report_ok(report);
    assert!(
        report.oracle.weak_oracle_warnings.is_empty(),
        "scenario {} had weak oracle warnings: {:?}",
        report.metadata.scenario_name,
        report.oracle.weak_oracle_warnings
    );
    assert!(
        report.oracle.missing_observed_behaviors.is_empty(),
        "scenario {} missed observed behaviors: {:?}",
        report.metadata.scenario_name,
        report.oracle.missing_observed_behaviors
    );
}

fn file_backed_pq_client(seed: &[u8], bus: &TransportBus) -> HarnessClient {
    ClientBuilder::new(pad32(seed))
        .storage_mode(HarnessStorageMode::TempFileBackedSqlite)
        .current_pq_defaults()
        .attach(bus)
}

fn configure_client(client: &str, suite: Ciphersuite) -> ScenarioStep {
    ScenarioStep::ConfigureClientCapabilities {
        client: client.into(),
        ciphersuite: Some(u16::from(suite)),
        supported_ciphersuites: Some(vec![
            u16::from(DEFAULT_CIPHERSUITE),
            u16::from(POST_QUANTUM_CIPHERSUITE),
        ]),
        reinit_supported: Some(true),
        welcome_wrap_key_supported: Some(true),
        account_identity_proof_v3_supported: Some(true),
    }
}

fn retained_scenario(name: &str, relay: &str, entries: &[(&str, &str)]) -> ScenarioSpec {
    ScenarioSpec {
        name: name.into(),
        spec_version: "3".into(),
        clients: entries.iter().map(|&(client, _)| client.into()).collect(),
        topology: retained_topology_for_accounts(entries, relay),
        steps: Vec::new(),
    }
}

fn founding_steps(group: &str, invitees: Vec<String>, admins: Vec<String>) -> [ScenarioStep; 4] {
    [
        ScenarioStep::CreateGroup {
            creator: "alice".into(),
            name: group.into(),
            invitees: invitees.clone(),
            required_features: vec![],
            initial_admins: Some(admins),
            pending: "create".into(),
        },
        ScenarioStep::AcknowledgeOutbound {
            client: "alice".into(),
            publication: None,
            selection: ScenarioOutboundSelection::Welcome,
            outcome: SubjectOutboundOutcome::Accepted,
        },
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick { clients: invitees },
    ]
}

fn sibling_scenario(name: &str, relay: &str, group: &str, suite: Ciphersuite) -> ScenarioSpec {
    let mut spec = retained_scenario(
        name,
        relay,
        &[
            ("alice", "alice"),
            ("bob-phone", "bob"),
            ("bob-laptop", "bob"),
        ],
    );
    for client in &spec.clients {
        spec.steps.push(ScenarioStep::SetAccountDevicesSupport {
            client: client.clone(),
            supported: true,
        });
        spec.steps.push(configure_client(client, suite));
    }
    spec.steps.extend(founding_steps(
        group,
        vec!["bob-phone".into(), "bob-laptop".into()],
        vec!["alice".into()],
    ));
    spec
}

fn retained_subject(spec: &ScenarioSpec) -> RetainedRelaySubject {
    RetainedRelaySubject::new(
        &spec.clients,
        &spec.topology,
        ProtocolProfile::Current,
        HarnessStorageMode::TempFileBackedSqlite,
    )
    .expect("retained relay subject builds")
}

fn reinit_ciphersuite(client: &str) -> TraceExpectation {
    TraceExpectation::GroupCiphersuite {
        client: client.into(),
        ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
        is_post_quantum: Some(true),
        required_app_components: vec![
            GROUP_REINIT_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
        ],
        leaf_advertised_app_components: vec![
            GROUP_REINIT_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
        ],
    }
}

#[test]
fn pq_v3_scenario_steps_require_v3_and_preflight_capabilities() {
    let steps = vec![
        configure_client("alice", POST_QUANTUM_CIPHERSUITE),
        ScenarioStep::ExchangeReinitOffers {
            requester: "alice".into(),
            target_ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
            peers: vec!["bob".into()],
        },
        ScenarioStep::PrepareReinitCommit {
            initiator: "alice".into(),
            target_ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
            pending: "reinit-p1".into(),
        },
        ScenarioStep::CompleteReinit {
            initiator: "alice".into(),
            inline_ratchet_tree: true,
            peers: vec!["bob".into()],
        },
        ScenarioStep::ObserveGroupCiphersuite {
            clients: vec!["alice".into(), "bob".into()],
        },
        ScenarioStep::ExpectInviteMembersError {
            inviter: "alice".into(),
            invitees: vec!["bob".into()],
            error: "other".into(),
        },
    ];
    for step in steps {
        use SubjectCapability::{
            CiphersuiteConfiguration, CrashReopen, GroupMutation, GroupReinit,
        };
        let required = match step {
            ScenarioStep::ConfigureClientCapabilities { .. } => {
                BTreeSet::from([CiphersuiteConfiguration, CrashReopen])
            }
            ScenarioStep::ExchangeReinitOffers { .. }
            | ScenarioStep::PrepareReinitCommit { .. }
            | ScenarioStep::CompleteReinit { .. } => BTreeSet::from([GroupReinit, GroupMutation]),
            ScenarioStep::ObserveGroupCiphersuite { .. } => {
                BTreeSet::from([CiphersuiteConfiguration])
            }
            ScenarioStep::ExpectInviteMembersError { .. } => BTreeSet::from([GroupMutation]),
            _ => panic!("missing capability contract for {}", step.kind()),
        };
        let mut spec = ScenarioSpec {
            name: format!("pq-ir-v3/{}", step.kind()),
            spec_version: "3".into(),
            clients: vec!["alice".into(), "bob".into()],
            topology: Default::default(),
            steps: vec![step],
        };
        let compiled = compile_scenario(&spec).expect("v3 PQ step compiles");
        let engine_subject = cgka_conformance_simulator::EngineHarnessSubject::new(
            &spec.clients,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject builds");
        preflight_compiled_scenario(&compiled, &engine_subject.descriptor())
            .expect("engine subject advertises PQ/ReInit capabilities");

        assert_eq!(
            compiled.actions[0].schedule.required_capabilities, required,
            "{}",
            spec.name
        );
        for capability in required {
            let mut stripped = engine_subject.descriptor();
            assert!(stripped.capabilities.remove(&capability));
            let err = preflight_compiled_scenario(&compiled, &stripped)
                .expect_err("missing required capability");
            assert_eq!(err.kind, "unsupported_subject_capability");
            assert_eq!(err.step_index, Some(0));
            assert!(err.message.contains(&capability.to_string()));
        }

        spec.spec_version = "2".into();
        let err = compile_scenario(&spec).expect_err("v2 must reject v3 PQ/ReInit step");
        assert!(err.message.contains("requires ScenarioSpec version 3"));
    }
}

#[tokio::test]
async fn pq_client_builder_v3_signer_persists_across_file_backed_restart() {
    let bus = TransportBus::ordered();
    let mut alice = file_backed_pq_client(b"pq-v3-restart-alice", &bus);
    let mut bob = file_backed_pq_client(b"pq-v3-restart-bob", &bus);

    let bob_kp = bob
        .fresh_key_package_for_ciphersuite(POST_QUANTUM_CIPHERSUITE)
        .await;
    let (_gid, pending) = alice
        .create_group_with_ciphersuite(
            "pq-restart-v3",
            vec![bob_kp],
            vec![],
            vec![],
            POST_QUANTUM_CIPHERSUITE,
        )
        .await;
    assert!(pending.is_none());
    bus.deliver_all();
    assert!(bob.tick().await.iter().all(Result::is_ok));

    // Restart both clients over encrypted file-backed SQLite and verify 0x0020 + 0x8011 + 0x8014 stay intact.
    alice.restart();
    bob.restart();

    let upd = bob.self_update().await;
    bob.confirm(upd).await;
    bus.deliver_all();
    assert!(alice.tick().await.iter().all(Result::is_ok));

    for client in [&alice, &bob] {
        let suite = client.group_ciphersuite().expect("0x0020 after restart");
        assert_eq!(suite, POST_QUANTUM_CIPHERSUITE);
        assert!(is_post_quantum_ciphersuite(suite));
        let snap = client.canonical_group_snapshot();
        assert!(
            snap.required_capabilities
                .app_components
                .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        );
        for leaf in &snap.leaves {
            assert!(
                leaf.capabilities
                    .app_components
                    .contains(&NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID)
            );
            assert!(
                leaf.capabilities
                    .app_components
                    .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
            );
        }
    }
    assert_eq!(
        alice.canonical_group_snapshot(),
        bob.canonical_group_snapshot()
    );
}

#[test]
fn pq_large_group_pressure_family_is_deterministic_prefix_stable_and_registered() {
    let first = generate_pq_large_group_pressure_family(41, 6);
    let repeat = generate_pq_large_group_pressure_family(41, 6);
    assert_eq!(first, repeat, "same seed must produce identical PQ cases");

    let extended = generate_pq_large_group_pressure_family(41, 12);
    assert_eq!(first, extended[..6], "prefix stability must hold");

    let other_seed = generate_pq_large_group_pressure_family(99, 6);
    assert_ne!(
        first[0].scenario, other_seed[0].scenario,
        "different seed must change generated PQ workload"
    );

    for index in 0..6u64 {
        let direct = generate_pq_large_group_pressure_case(41, index);
        let dispatched = generate_family_case(PQ_LARGE_GROUP_PRESSURE_FAMILY, 41, index)
            .expect("PQ large-group family must be registered");
        assert_eq!(direct, dispatched);
        assert_eq!(direct.family_name, PQ_LARGE_GROUP_PRESSURE_FAMILY);
        assert_eq!(direct.subject, GeneratedSubjectKind::Engine);
        assert!(
            direct.expected_outcomes.iter().any(|expectation| matches!(
                expectation,
                TraceExpectation::GroupCiphersuite { ciphersuite, .. }
                    if *ciphersuite == u16::from(POST_QUANTUM_CIPHERSUITE)
            )),
            "PQ large-group case {index} must assert 0x0020 ciphersuite"
        );
    }
}

#[tokio::test]
async fn pq_large_group_pressure_10_and_16_member_canaries_pass_strict_oracle() {
    // Case 0: 10-member bulk-application-fanout on native 0x0020 + 0x8011 + 0x8014.
    // Case 6: 16-member bulk-application-fanout on native 0x0020 + 0x8011 + 0x8014.
    for (case_index, expected_members) in [(0u64, 10usize), (6u64, 16usize)] {
        let case = generate_pq_large_group_pressure_case(7, case_index);
        assert_eq!(case.scenario.clients.len(), expected_members);
        let report = run_generated_case_report_with_storage_mode(
            &case,
            None,
            HarnessStorageMode::InMemorySqlite,
        )
        .await
        .expect("PQ large-group canary runs");
        assert_strict_report_passed(&report);
        let trace = report.observed_trace.expect("trace captured");
        assert!(
            trace
                .group_ciphersuites
                .iter()
                .all(|obs| obs.ciphersuite == u16::from(POST_QUANTUM_CIPHERSUITE)
                    && obs.is_post_quantum),
            "every client in {expected_members}-member PQ canary must observe 0x0020"
        );
    }
}

#[tokio::test]
#[ignore = "slow 32-member PQ large-group pressure stress; run explicitly outside default smoke"]
async fn pq_large_group_pressure_32_member_slow_stress() {
    // Case 18 is the 32-member bulk-application-fanout arm (slot 3 * 6 arms).
    let case = generate_pq_large_group_pressure_case(7, 18);
    assert_eq!(case.scenario.clients.len(), 32);
    let report = run_generated_case_report_with_storage_mode(
        &case,
        None,
        HarnessStorageMode::InMemorySqlite,
    )
    .await
    .expect("32-member PQ large-group stress runs");
    assert_strict_report_passed(&report);
}

#[test]
fn pq_offline_catchup_pressure_family_is_deterministic_prefix_stable_and_registered() {
    let first = generate_pq_offline_catchup_pressure_family(17, 6);
    let repeat = generate_pq_offline_catchup_pressure_family(17, 6);
    assert_eq!(first, repeat);

    let extended = generate_pq_offline_catchup_pressure_family(17, 12);
    assert_eq!(first, extended[..6]);

    let other_seed = generate_pq_offline_catchup_pressure_family(53, 6);
    assert_ne!(first[0].scenario, other_seed[0].scenario);

    for index in 0..6u64 {
        let direct = generate_pq_offline_catchup_pressure_case(17, index);
        let dispatched = generate_family_case(PQ_OFFLINE_CATCHUP_PRESSURE_FAMILY, 17, index)
            .expect("PQ offline-catchup family must be registered");
        assert_eq!(direct, dispatched);
        assert_eq!(direct.family_name, PQ_OFFLINE_CATCHUP_PRESSURE_FAMILY);
        assert_eq!(direct.subject, GeneratedSubjectKind::RetainedRelay);
    }
}

#[tokio::test]
async fn pq_offline_catchup_pressure_canaries_pass_strict_retained_relay_oracle() {
    // Case 0: smoke-24 natural-full-history; Case 2: smoke-24 reverse-duplicate-history (3x copies);
    // Case 5: smoke-24 competing-commit-waves (3x copies + rival commits) — exercises E3 byte budgets
    // with ML-DSA-44 + X-Wing commits/app payloads.
    for case_index in [0u64, 2u64, 5u64] {
        let case = generate_pq_offline_catchup_pressure_case(17, case_index);
        let report = run_generated_case_report_with_storage_mode(
            &case,
            None,
            HarnessStorageMode::TempFileBackedSqlite,
        )
        .await
        .expect("PQ offline-catchup canary runs");
        assert_strict_report_passed(&report);
    }
}

#[tokio::test]
async fn pq_recover_members_kind_442_welcome_restores_halted_member_on_0x0020() {
    let bus = TransportBus::ordered();
    let mut coordinator = file_backed_pq_client(b"pq-recover-coord", &bus);
    let mut target = file_backed_pq_client(b"pq-recover-target", &bus);
    let mut peer = file_backed_pq_client(b"pq-recover-peer", &bus);

    let target_kp = target
        .fresh_key_package_for_ciphersuite(POST_QUANTUM_CIPHERSUITE)
        .await;
    let peer_kp = peer
        .fresh_key_package_for_ciphersuite(POST_QUANTUM_CIPHERSUITE)
        .await;
    let (group_id, pending) = coordinator
        .create_group_with_ciphersuite(
            "pq-recovery",
            vec![target_kp, peer_kp],
            vec![],
            vec![],
            POST_QUANTUM_CIPHERSUITE,
        )
        .await;
    assert!(pending.is_none());
    bus.deliver_all();
    assert!(target.tick().await.iter().all(Result::is_ok));
    assert!(peer.tick().await.iter().all(Result::is_ok));

    // Mark `target` unrecoverable (simulating lost/diverged local epoch state) and reopen.
    for (_, welcome) in coordinator.engine().outstanding_sent_welcomes().unwrap() {
        coordinator
            .engine()
            .mark_sent_welcome_delivered(&welcome.id)
            .unwrap();
    }
    let source = coordinator
        .engine()
        .group_recovery_source(
            &group_id,
            &target.member_id(),
            &target.engine().own_recovery_key_hash(&group_id).unwrap(),
        )
        .expect("coordinator computes recovery source for target");
    let mut halted = target.storage().get_group(&group_id).unwrap();
    halted.unrecoverable = true;
    target.storage().put_group(&halted).unwrap();
    target.restart();

    let fresh_pq_kp = target
        .fresh_key_package_for_ciphersuite(POST_QUANTUM_CIPHERSUITE)
        .await;
    let grant = GroupRecoveryMessage {
        group_id: group_id.clone(),
        request_id: [0x5A; 32],
        expires_at: u64::MAX,
        body: GroupRecoveryBody::Grant {
            source: source.clone(),
            key_package: fresh_pq_kp.clone(),
            device_signature: Vec::new(),
        },
    };
    let device_signature = target
        .engine()
        .sign_group_recovery(&group_id, &coordinator.member_id(), &grant)
        .expect("target signs PQ recovery grant");

    let SendResult::GroupEvolution { welcomes, .. } = coordinator
        .engine_mut()
        .send(SendIntent::RecoverMembers {
            group_id: group_id.clone(),
            members: vec![GroupMemberRecovery {
                member: target.member_id(),
                source,
                key_package: fresh_pq_kp,
                request_id: grant.request_id,
                expires_at: grant.expires_at,
                device_signature,
            }],
        })
        .expect("coordinator stages 0x0020 RecoverMembers evolution")
    else {
        panic!("expected GroupEvolution from RecoverMembers");
    };
    assert_eq!(welcomes.len(), 1, "exactly one recovery Welcome produced");

    // Reopen coordinator over file-backed SQLite and tick so the harness sealer
    // drains auto-publish, binds, and emits the real 0x8014-wrapped Welcome on confirm.
    coordinator.restart();
    assert!(coordinator.tick().await.iter().all(Result::is_ok));
    let pending_refs = coordinator.pending_publication_refs();
    assert_eq!(pending_refs.len(), 1);
    coordinator.confirm(pending_refs[0]).await;
    bus.deliver_all();

    assert!(peer.tick().await.iter().all(Result::is_ok));
    assert!(target.tick().await.iter().all(Result::is_ok));

    // All three clients converge on 0x0020 with 0x8011 + 0x8014 and decrypt fresh traffic.
    assert_eq!(
        coordinator.canonical_group_snapshot(),
        peer.canonical_group_snapshot()
    );
    assert_eq!(
        coordinator.canonical_group_snapshot(),
        target.canonical_group_snapshot()
    );
    for client in [&coordinator, &peer, &target] {
        assert_eq!(
            client.group_ciphersuite().expect("0x0020 after recovery"),
            POST_QUANTUM_CIPHERSUITE
        );
        let snap = client.canonical_group_snapshot();
        assert!(
            snap.required_capabilities
                .app_components
                .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        );
    }

    target.send_app("pq-recovered-hello").await;
    bus.deliver_all();
    assert!(coordinator.tick().await.iter().all(Result::is_ok));
    assert!(peer.tick().await.iter().all(Result::is_ok));
    assert!(
        coordinator
            .received_app_payloads()
            .iter()
            .any(|p| p == b"pq-recovered-hello")
    );
    assert!(
        peer.received_app_payloads()
            .iter()
            .any(|p| p == b"pq-recovered-hello")
    );
}

#[tokio::test]
async fn pq_reinit_chaos_with_concurrent_commits_leave_and_restart_over_retained_relay() {
    let mut spec = retained_scenario(
        "pq-reinit-chaos/retained-relay",
        "relay:pq-reinit-chaos",
        &[
            ("alice", "alice"),
            ("bob", "bob"),
            ("carol", "carol"),
            ("david", "david"),
        ],
    );
    spec.steps.extend(
        spec.clients
            .iter()
            .map(|client| configure_client(client, DEFAULT_CIPHERSUITE)),
    );
    spec.steps.extend(founding_steps(
        "pq-reinit-chaos",
        vec!["bob".into(), "carol".into(), "david".into()],
        vec!["alice".into(), "bob".into()],
    ));
    spec.steps.extend([
        // David leaves and Alice auto-commits his departure before ReInit,
        // while Bob also lands a profile update.
        ScenarioStep::Leave {
            client: "david".into(),
        },
        ScenarioStep::AcknowledgeOutbound {
            client: "david".into(),
            publication: None,
            selection: ScenarioOutboundSelection::All,
            outcome: SubjectOutboundOutcome::Accepted,
        },
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: vec!["alice".into()],
        },
        ScenarioStep::AcknowledgeOutbound {
            client: "alice".into(),
            publication: None,
            selection: ScenarioOutboundSelection::All,
            outcome: SubjectOutboundOutcome::Accepted,
        },
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: vec!["alice".into(), "bob".into(), "carol".into(), "david".into()],
        },
        ScenarioStep::UpdateGroupProfile {
            client: "bob".into(),
            name: Some("pre-reinit-profile".into()),
            description: None,
            pending: "bob-pre-reinit".into(),
        },
        ScenarioStep::accept_publication("bob", "bob-pre-reinit"),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        },
        // Exchange ReInit offers among surviving members alice, bob, carol.
        ScenarioStep::ExchangeReinitOffers {
            requester: "alice".into(),
            target_ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
            peers: vec!["bob".into(), "carol".into()],
        },
        // Carol goes offline before Phase-1 commit lands and alice/bob race Phase-1 ReInit vs SelfUpdate.
        ScenarioStep::SetClientOffline {
            client: "carol".into(),
        },
        ScenarioStep::PrepareReinitCommit {
            initiator: "alice".into(),
            target_ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
            pending: "reinit-p1".into(),
        },
        ScenarioStep::SelfUpdate {
            client: "bob".into(),
            pending: "bob-racing-self-update".into(),
        },
        ScenarioStep::accept_publication("alice", "reinit-p1"),
        ScenarioStep::accept_publication("bob", "bob-racing-self-update"),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: vec!["alice".into(), "bob".into()],
        },
        // Restart Alice across the Phase-1 tombstone boundary, then settle.
        ScenarioStep::RestartClient {
            client: "alice".into(),
        },
        ScenarioStep::AdvanceTime { delta_ms: 5_000 },
        ScenarioStep::Tick {
            clients: vec!["alice".into(), "bob".into()],
        },
        // Complete Phase-2 ReInit while Carol is still offline; Bob joins immediately.
        ScenarioStep::CompleteReinit {
            initiator: "alice".into(),
            inline_ratchet_tree: true,
            peers: vec!["bob".into()],
        },
        // Carol reconnects, replays full retained relay history (Phase-1 tombstone + Phase-2 Welcome),
        // and joins G_new on 0x0020!
        ScenarioStep::ReconnectClient {
            client: "carol".into(),
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["carol".into()],
            sync: ScenarioRelaySyncModeV2::FullHistory,
        },
        ScenarioStep::Tick {
            clients: vec!["carol".into()],
        },
        ScenarioStep::AdvanceTime { delta_ms: 5_000 },
        ScenarioStep::Tick {
            clients: vec!["carol".into()],
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["carol".into()],
            sync: ScenarioRelaySyncModeV2::FullHistory,
        },
        ScenarioStep::Tick {
            clients: vec!["carol".into()],
        },
        // Post-ReInit SelfUpdate + bidirectional probe on G_new.
        ScenarioStep::SelfUpdate {
            client: "carol".into(),
            pending: "carol-pq-self-update".into(),
        },
        ScenarioStep::accept_publication("carol", "carol-pq-self-update"),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        },
        ScenarioStep::AdvanceTime { delta_ms: 5_000 },
        ScenarioStep::Tick {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        },
        ScenarioStep::ObserveExact {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        },
        ScenarioStep::ObserveGroupCiphersuite {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        },
        ScenarioStep::ProbeBidirectionalDecryptability {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        },
    ]);

    let expected = vec![
        TraceExpectation::ClientsExactlyEquivalent {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        },
        reinit_ciphersuite("alice"),
        reinit_ciphersuite("carol"),
        TraceExpectation::ClientsBidirectionallyDecryptable {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        },
    ];

    let mut subject = retained_subject(&spec);
    let report = run_scenario_report_with_subject(&spec, None, expected, &mut subject)
        .await
        .expect("PQ ReInit chaos scenario executes");
    assert_report_ok(&report);
}

#[tokio::test]
async fn multi_device_retained_relay_sibling_mutual_removal_and_offline_reinit_catchup() {
    // Part A: Sibling mutual-removal race over RetainedRelaySubject while Alice is offline,
    // then catches up via FullHistory and converges on the tip_digest winner.
    let mut spec = sibling_scenario(
        "multidevice-retained-relay/sibling-mutual-removal-race",
        "relay:multidevice-sibling-race",
        "sibling-race-pq",
        POST_QUANTUM_CIPHERSUITE,
    );
    spec.steps.extend([
        // Alice goes offline while bob-phone and bob-laptop mutually remove each other.
        ScenarioStep::SetClientOffline {
            client: "alice".into(),
        },
        ScenarioStep::RemoveOwnAccountDevices {
            client: "bob-phone".into(),
            devices: vec!["bob-laptop".into()],
            pending: "phone-removes-laptop".into(),
        },
        ScenarioStep::RemoveOwnAccountDevices {
            client: "bob-laptop".into(),
            devices: vec!["bob-phone".into()],
            pending: "laptop-removes-phone".into(),
        },
        ScenarioStep::accept_publication("bob-phone", "phone-removes-laptop"),
        ScenarioStep::accept_publication("bob-laptop", "laptop-removes-phone"),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: vec!["bob-phone".into(), "bob-laptop".into()],
        },
        // Alice reconnects and syncs full retained history, resolving the mutual removal via tip_digest.
        ScenarioStep::ReconnectClient {
            client: "alice".into(),
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["alice".into()],
            sync: ScenarioRelaySyncModeV2::FullHistory,
        },
        ScenarioStep::Tick {
            clients: vec!["alice".into()],
        },
        ScenarioStep::AdvanceTime { delta_ms: 5_000 },
        ScenarioStep::Tick {
            clients: vec!["alice".into(), "bob-phone".into(), "bob-laptop".into()],
        },
        ScenarioStep::ObserveExact {
            clients: vec!["alice".into()],
        },
        ScenarioStep::ObserveGroupCiphersuite {
            clients: vec!["alice".into()],
        },
    ]);
    let expected = vec![
        TraceExpectation::ConvergenceDecision {
            client: Some("alice".into()),
            selected_branch_id: None,
            selected_tip_epoch: Some(2),
            decisive_rule: Some("tip_digest".into()),
            witness_quorum_met: None,
            min_app_witness_score: None,
        },
        TraceExpectation::ClientState {
            client: "alice".into(),
            epoch: 2,
            member_count: 2,
            received_payloads: None,
            added_members: None,
            removed_members: None,
        },
        TraceExpectation::AccountDevicesState {
            client: "alice".into(),
            required: true,
        },
        TraceExpectation::GroupCiphersuite {
            client: "alice".into(),
            ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
            is_post_quantum: Some(true),
            required_app_components: vec![
                ACCOUNT_DEVICES_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            ],
            leaf_advertised_app_components: vec![
                ACCOUNT_DEVICES_COMPONENT_ID,
                GROUP_REINIT_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
                NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
            ],
        },
        TraceExpectation::NoPendingWork {
            clients: vec!["alice".into()],
        },
    ];
    let mut subject = retained_subject(&spec);
    let report = run_scenario_report_with_subject(&spec, None, expected, &mut subject)
        .await
        .expect("sibling mutual removal over retained relay executes");
    assert_report_ok(&report);

    // Part B: Multi-device (0x800d) + ReInit (0x0001 -> 0x0020) over RetainedRelaySubject
    // where bob-laptop is offline during Phase-2 and catches up to G_new on 0x0020.
    let mut spec_b = sibling_scenario(
        "multidevice-retained-relay/0x800d-reinit-offline-catchup",
        "relay:multidevice-reinit",
        "multidevice-reinit",
        DEFAULT_CIPHERSUITE,
    );
    let clients = &spec_b.clients;
    spec_b.steps.extend([
        ScenarioStep::ExchangeReinitOffers {
            requester: "alice".into(),
            target_ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
            peers: vec!["bob-phone".into(), "bob-laptop".into()],
        },
        ScenarioStep::PrepareReinitCommit {
            initiator: "alice".into(),
            target_ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
            pending: "reinit-p1".into(),
        },
        ScenarioStep::accept_publication("alice", "reinit-p1"),
        ScenarioStep::DeliverAll,
        ScenarioStep::Tick {
            clients: vec!["alice".into(), "bob-phone".into(), "bob-laptop".into()],
        },
        ScenarioStep::AdvanceTime { delta_ms: 5_000 },
        ScenarioStep::Tick {
            clients: vec!["alice".into(), "bob-phone".into(), "bob-laptop".into()],
        },
        // bob-laptop goes offline before Phase-2 Welcome is published.
        ScenarioStep::SetClientOffline {
            client: "bob-laptop".into(),
        },
        ScenarioStep::CompleteReinit {
            initiator: "alice".into(),
            inline_ratchet_tree: true,
            peers: vec!["bob-phone".into()],
        },
        // bob-laptop reconnects and pulls retained full history to join G_new on 0x0020.
        ScenarioStep::ReconnectClient {
            client: "bob-laptop".into(),
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["bob-laptop".into()],
            sync: ScenarioRelaySyncModeV2::FullHistory,
        },
        ScenarioStep::Tick {
            clients: vec!["bob-laptop".into()],
        },
        ScenarioStep::ObserveExact {
            clients: clients.clone(),
        },
        ScenarioStep::ObserveGroupCiphersuite {
            clients: clients.clone(),
        },
        ScenarioStep::ProbeBidirectionalDecryptability {
            clients: clients.clone(),
        },
    ]);
    let expected_b = vec![
        TraceExpectation::ClientsExactlyEquivalent {
            clients: clients.clone(),
        },
        TraceExpectation::AccountDevicesState {
            client: "bob-laptop".into(),
            required: true,
        },
        TraceExpectation::GroupCiphersuite {
            client: "bob-laptop".into(),
            ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
            is_post_quantum: Some(true),
            required_app_components: vec![
                ACCOUNT_DEVICES_COMPONENT_ID,
                GROUP_REINIT_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            ],
            leaf_advertised_app_components: vec![
                ACCOUNT_DEVICES_COMPONENT_ID,
                GROUP_REINIT_COMPONENT_ID,
                ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
                NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
            ],
        },
        TraceExpectation::ClientsBidirectionallyDecryptable {
            clients: clients.clone(),
        },
    ];
    let mut subject_b = retained_subject(&spec_b);
    let report_b = run_scenario_report_with_subject(&spec_b, None, expected_b, &mut subject_b)
        .await
        .expect("multi-device ReInit offline catch-up executes");
    assert_report_ok(&report_b);
}

#[tokio::test]
async fn pq_generated_case_exported_vector_fixture_preserves_current_profile_and_replays() {
    let case = generate_pq_large_group_pressure_case(7401, 0);
    let direct_report = run_generated_case_report_with_storage_mode(
        &case,
        None,
        HarnessStorageMode::InMemorySqlite,
    )
    .await
    .expect("direct generated PQ large-group case executes");
    assert_report_ok(&direct_report);

    let fixture = case.to_vector_fixture(env!("CARGO_PKG_VERSION"), None);
    assert_eq!(
        fixture.application_profile,
        Some(ApplicationProfileContract::current_pq()),
        "exported PQ generated fixtures must preserve ProtocolProfile::Current with 0x8011"
    );

    let encoded = serde_json::to_string(&fixture).expect("exported PQ fixture serializes");
    let decoded: VectorFixture =
        serde_json::from_str(&encoded).expect("exported PQ fixture deserializes");
    assert_eq!(
        decoded.application_profile,
        Some(ApplicationProfileContract::current_pq())
    );

    let replayed_report = run_vector_fixture_report(&decoded)
        .await
        .expect("replayed exported PQ fixture executes");
    assert_report_ok(&replayed_report);
    let observed_trace = replayed_report
        .observed_trace
        .as_ref()
        .expect("replayed exported PQ fixture must record an observed trace");
    assert!(
        !observed_trace.group_ciphersuites.is_empty(),
        "replayed exported PQ fixture must record ciphersuite observations"
    );
    assert!(
        observed_trace.group_ciphersuites.iter().all(|obs| {
            obs.is_post_quantum
                && obs
                    .required_app_components
                    .contains(&ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID)
        }),
        "replayed exported PQ fixture must preserve native 0x0020 and required 0x8011"
    );
}

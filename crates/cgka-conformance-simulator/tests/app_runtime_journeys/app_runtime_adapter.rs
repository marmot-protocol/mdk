//! Long-lived black-box coverage for the application-runtime adapter.

use std::collections::BTreeSet;
use std::time::Duration;

use cgka_conformance_simulator::{
    AppRuntimeHarness, ConvergenceSubject, GeneratedScenarioCase, GeneratedSubjectKind,
    HarnessStorageMode, ScenarioMessageSelectorV2, ScenarioOutboundSelection, ScenarioSpec,
    ScenarioStep, ScenarioStepStatus, SubjectFailureCategory, SubjectOutboundOutcome,
    TraceExpectation, run_generated_case_report_with_capture_on_subject,
    run_scenario_report_with_subject,
};

fn in_main(action: ScenarioStep) -> ScenarioStep {
    ScenarioStep::InGroup {
        group: "main".into(),
        action: Box::new(action),
    }
}

fn two_client_scenario() -> ScenarioSpec {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    ScenarioSpec {
        name: "app-runtime-black-box".into(),
        spec_version: "2".into(),
        clients: clients.clone(),
        topology: Default::default(),
        steps: vec![
            in_main(ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "reliable group".into(),
                invitees: vec!["bob".into()],
                required_features: Vec::new(),
                initial_admins: Some(vec!["alice".into()]),
                pending: "create".into(),
            }),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            in_main(ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: "hello from the app adapter".into(),
            }),
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick {
                clients: clients.clone(),
            },
            in_main(ScenarioStep::Observe {
                clients: clients.clone(),
            }),
        ],
    }
}

fn publication_acknowledgement_scenario(
    name: &str,
    publication: Option<&str>,
    outcome: SubjectOutboundOutcome,
) -> ScenarioSpec {
    ScenarioSpec {
        name: name.into(),
        spec_version: "2".into(),
        clients: vec!["alice".into()],
        topology: Default::default(),
        steps: vec![
            in_main(ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "publication contract".into(),
                invitees: Vec::new(),
                required_features: Vec::new(),
                initial_admins: Some(vec!["alice".into()]),
                pending: "create".into(),
            }),
            ScenarioStep::AcknowledgeOutbound {
                client: "alice".into(),
                publication: publication.map(str::to_owned),
                selection: ScenarioOutboundSelection::All,
                outcome,
            },
        ],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_runtime_subject_uses_distinct_private_encrypted_roots_and_public_projections() {
    let spec = two_client_scenario();
    let mut subject = AppRuntimeHarness::new(&spec.clients).await.unwrap();
    let layout = subject.process_layout();
    assert_eq!(layout["execution"], "participant_processes");
    let mut pids = layout["participants"]
        .as_object()
        .unwrap()
        .values()
        .map(|p| p.as_u64().unwrap())
        .collect::<BTreeSet<_>>();
    assert_eq!(pids.len(), spec.clients.len());
    assert!(pids.insert(layout["relay_pid"].as_u64().unwrap()));
    assert!(!pids.contains(&(std::process::id() as u64)));
    let roots = subject.participant_roots();
    assert_eq!(
        roots.values().collect::<BTreeSet<_>>().len(),
        spec.clients.len()
    );
    #[cfg(unix)]
    for root in roots.values() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(root).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    let report = run_scenario_report_with_subject(&spec, None, Vec::new(), &mut subject)
        .await
        .unwrap();
    assert_eq!(report.metadata.execution_layout.as_ref(), Some(&layout));
    assert!(report.invariant_failures.is_empty(), "{report:#?}");
    assert!(report.expectation_failures.is_empty(), "{report:#?}");

    let observations = subject.observations(&spec.clients).await.unwrap();
    assert_eq!(observations.len(), 2);
    let first_commitment = &observations[0].protocol.state_commitment_sha256;
    for observation in &observations {
        assert_eq!(
            &observation.protocol.state_commitment_sha256,
            first_commitment
        );
        assert_eq!(observation.protocol.member_count, 2);
        assert_eq!(observation.protocol.group_name, "reliable group");
        assert!(
            observation
                .application
                .visible_plaintexts
                .iter()
                .any(|payload| { payload == "hello from the app adapter" })
        );
        assert!(observation.application.invalidated_message_ids.is_empty());
        assert!(observation.local.database_exists);
        assert!(observation.local.database_encrypted);
        assert!(
            observation
                .local
                .database_bytes
                .is_some_and(|bytes| bytes > 0)
        );
    }
    subject.shutdown().await.expect("app shutdown");
    #[cfg(unix)]
    for pid in pids {
        assert!(
            !std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success(),
            "child {pid} survived shutdown"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_runtime_adapter_is_selectable_for_a_saved_generated_case() {
    let case = GeneratedScenarioCase {
        family_name: "selectable-app-runtime/v1".into(),
        generator_version: "2".into(),
        seed: 23,
        case_index: 5,
        workload_profile: None,
        subject: GeneratedSubjectKind::Engine,
        scenario: two_client_scenario(),
        expected_outcomes: vec![TraceExpectation::ClientsConverged {
            clients: vec!["alice".into(), "bob".into()],
            epoch: Some(1),
            member_count: Some(2),
        }],
    };

    let (report, _) = run_generated_case_report_with_capture_on_subject(
        &case,
        GeneratedSubjectKind::AppRuntime,
        None,
        HarnessStorageMode::InMemorySqlite,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        report.metadata.subject.as_ref().unwrap().adapter,
        "marmot_app_runtime"
    );
    assert!(report.expectation_failures.is_empty(), "{report:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_runtime_publication_acknowledgements_fail_closed_without_mid_run_capability_errors() {
    for (name, publication, outcome, expected_failure) in [
        (
            "accepted-publication-cannot-roll-back",
            Some("create"),
            SubjectOutboundOutcome::ReachedNoEndpoint,
            Some("publication_rollback_rejected"),
        ),
        (
            "unknown-publication-is-refused",
            Some("missing"),
            SubjectOutboundOutcome::Accepted,
            Some("publication_not_found"),
        ),
        (
            "unlabelled-publication-drain-is-idempotent",
            None,
            SubjectOutboundOutcome::Accepted,
            None,
        ),
    ] {
        let spec = publication_acknowledgement_scenario(name, publication, outcome);
        let mut subject = AppRuntimeHarness::new(&spec.clients).await.unwrap();
        let report = run_scenario_report_with_subject(&spec, None, Vec::new(), &mut subject)
            .await
            .unwrap();
        match expected_failure {
            Some(expected_kind) => assert!(matches!(
                &report.step_log[1].status,
                ScenarioStepStatus::Failed { kind, category, .. }
                    if kind == expected_kind
                        && *category == SubjectFailureCategory::ExpectedRefusal
            )),
            None => assert!(report.step_log[1].status.is_completed()),
        }
        subject.shutdown().await.expect("app shutdown");
    }
}

async fn create_pair(subject: &mut AppRuntimeHarness, name: &str) {
    subject.select_scenario_group("main", true).unwrap();
    create(subject, "create", name, &["bob".into()])
        .await
        .unwrap();
}

async fn create(
    subject: &mut AppRuntimeHarness,
    action_id: &str,
    name: &str,
    invitees: &[String],
) -> Result<(), cgka_conformance_simulator::SubjectError> {
    subject
        .create_group(cgka_conformance_simulator::SubjectCreateGroup {
            action_id,
            creator: "alice",
            name,
            invitees,
            required_features: &[],
            initial_admins: &["alice".into()],
            pending: action_id,
        })
        .await
}

async fn rename(
    subject: &mut AppRuntimeHarness,
    action_id: &str,
    name: &str,
    description: Option<&str>,
) {
    subject
        .update_group_data(cgka_conformance_simulator::SubjectUpdateGroupData {
            action_id,
            client: "alice",
            name: Some(name),
            description,
            pending: action_id,
        })
        .await
        .unwrap();
}

async fn send(subject: &mut AppRuntimeHarness, action_id: &str, payload: &str) {
    subject
        .send_application(cgka_conformance_simulator::SubjectSendApplication {
            action_id,
            sender: "alice",
            payload,
        })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observations_keep_pending_invites_until_an_explicit_tick() {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    let mut subject = AppRuntimeHarness::new(&clients).await.unwrap();
    create_pair(&mut subject, "pending invite").await;

    // A catch-up can finish before Bob processes the Welcome. Only the tick below may accept it.
    let group = subject.scenario_group_id("main").unwrap();
    super::wait_for_pending_invite_only(&mut subject, "bob", &group)
        .await
        .unwrap();
    // The chat row can commit before the worker publishes the group to readers.
    subject
        .probe("bob")
        .unwrap()
        .worker_round_trip()
        .await
        .unwrap();
    let pending = subject.observations(&clients).await.unwrap();
    assert!(
        pending
            .iter()
            .find(|item| item.participant == "bob")
            .unwrap()
            .application
            .pending_confirmation
    );

    subject.tick(&["bob".into()]).await.unwrap();
    let accepted = subject.observations(&clients).await.unwrap();
    assert!(
        !accepted
            .iter()
            .find(|item| item.participant == "bob")
            .unwrap()
            .application
            .pending_confirmation
    );
    subject.shutdown().await.expect("app shutdown");
}

/// Alice invites Bob only after the wait's first tick has finished, so that
/// tick cannot find the invite and accepting it takes at least one more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn awaiting_invites_accepts_one_published_after_the_wait_starts() {
    let bob = vec!["bob".to_owned()];
    let mut subject = AppRuntimeHarness::new(&["alice".into(), "bob".into()])
        .await
        .unwrap();
    let alice = subject.probe("alice").unwrap();
    let invitees = [subject.account_identity("bob").unwrap().to_owned()];
    let group = alice.create_group("late invite", &[]).await.unwrap();
    subject.register_scenario_group("main", group.clone());

    let mut ticks = subject.finished_ticks();
    tokio::try_join!(
        subject.await_invites_accepted(&bob, super::SETTLEMENT),
        async {
            ticks.changed().await.expect("the harness is still running");
            alice.invite_members(&group, &invitees).await
        },
    )
    .unwrap();

    let joined = subject.observations(&bob).await.unwrap();
    assert_eq!(joined[0].protocol.member_identities, ["alice", "bob"]);
    assert!(!joined[0].application.pending_confirmation);
    // Bob's cached roster still lists him, but nothing can reach him now.
    subject.set_online("bob", false).await.unwrap();
    let offline = subject
        .await_invites_accepted(&bob, Duration::ZERO)
        .await
        .unwrap_err();
    assert_eq!(offline.code, "app_runtime_invite_timeout");
    subject.shutdown().await.expect("app shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_relay_control_resolves_immediate_app_publication_action_ids() {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    let bob = vec!["bob".to_owned()];
    let selector = |action_id: &str| ScenarioMessageSelectorV2 {
        action_id: Some(action_id.into()),
        ..ScenarioMessageSelectorV2::default()
    };

    let mut subject = AppRuntimeHarness::new(&clients).await.unwrap();
    // Keep bob offline while alice creates the group so hiding "create"
    // demonstrably withholds the Welcome until it is restored.
    subject.set_online("bob", false).await.unwrap();
    create_pair(&mut subject, "relay action ids").await;
    subject.set_online("alice", false).await.unwrap();

    subject
        .set_relay_event_visibility("relay:shared", &selector("create"), &clients, false)
        .unwrap();
    subject.set_online("bob", true).await.unwrap();
    subject.repair_full_history(&bob).await.unwrap();
    subject.tick(&bob).await.unwrap();
    let hidden_create = subject
        .observations(&bob)
        .await
        .expect_err("bob must not join while the create Welcome is hidden");
    assert_eq!(hidden_create.code, "unknown_group");

    subject.set_online("bob", false).await.unwrap();
    subject
        .set_relay_event_visibility("relay:shared", &selector("create"), &clients, true)
        .unwrap();
    subject.set_online("bob", true).await.unwrap();
    subject.repair_full_history(&bob).await.unwrap();
    subject
        .await_invites_accepted(&bob, super::SETTLEMENT)
        .await
        .unwrap();
    let joined = subject.observations(&bob).await.unwrap();
    assert_eq!(joined[0].protocol.group_name, "relay action ids");

    // Publish rename + application while bob is offline, then hide both and
    // restore them one by one to prove each action_id addresses its own event.
    subject.set_online("bob", false).await.unwrap();
    subject.set_online("alice", true).await.unwrap();
    rename(&mut subject, "rename", "renamed", None).await;
    send(&mut subject, "send", "action-addressed application").await;
    subject.set_online("alice", false).await.unwrap();

    for action_id in ["rename", "send"] {
        subject
            .set_relay_event_visibility("relay:shared", &selector(action_id), &clients, false)
            .unwrap_or_else(|error| panic!("{action_id}: {error}"));
    }
    subject.set_online("bob", true).await.unwrap();
    subject.repair_full_history(&bob).await.unwrap();
    let both_hidden = subject.observations(&bob).await.unwrap();
    assert_eq!(both_hidden[0].protocol.group_name, "relay action ids");
    assert!(both_hidden[0].application.visible_plaintexts.is_empty());

    subject.set_online("bob", false).await.unwrap();
    subject
        .set_relay_event_visibility("relay:shared", &selector("rename"), &clients, true)
        .unwrap();
    subject.set_online("bob", true).await.unwrap();
    subject.repair_full_history(&bob).await.unwrap();
    // History repair admits the commit before the worker applies it. Observe
    // that one repair without fetching again or exposing the hidden send.
    tokio::time::timeout(super::SETTLEMENT, async {
        let mut poll = tokio::time::interval(Duration::from_millis(100));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            poll.tick().await;
            let observed = subject.observations(&bob).await.unwrap();
            assert!(observed[0].application.visible_plaintexts.is_empty());
            match observed[0].protocol.group_name.as_str() {
                "renamed" => break,
                "relay action ids" => continue,
                unexpected => panic!("unexpected group name: {unexpected}"),
            }
        }
    })
    .await
    .expect("Bob did not apply the restored rename");

    subject.set_online("bob", false).await.unwrap();
    subject
        .set_relay_event_visibility("relay:shared", &selector("send"), &clients, true)
        .unwrap();
    subject.set_online("bob", true).await.unwrap();
    subject.repair_full_history(&bob).await.unwrap();
    let all_restored = subject.observations(&bob).await.unwrap();
    assert_eq!(all_restored[0].protocol.group_name, "renamed");
    assert_eq!(
        all_restored[0].application.visible_plaintexts,
        ["action-addressed application"]
    );

    subject.set_online("bob", false).await.unwrap();
    let unknown = subject
        .set_relay_event_visibility("relay:shared", &selector("unknown-action"), &clients, false)
        .expect_err("unknown action id must fail closed");
    assert_eq!(unknown.code, "relay_event_not_found");

    subject.shutdown().await.expect("app shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_relay_control_restores_hidden_history_for_offline_repair() {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    let mut subject = AppRuntimeHarness::new(&clients).await.unwrap();
    create_pair(&mut subject, "reversible relay history").await;
    subject.tick(&clients).await.unwrap();

    subject.set_online("bob", false).await.unwrap();
    send(&mut subject, "offline-send", "restored relay history").await;
    subject.set_online("alice", false).await.unwrap();

    let selector = ScenarioMessageSelectorV2 {
        action_id: Some("offline-send".into()),
        ..ScenarioMessageSelectorV2::default()
    };
    subject
        .set_relay_event_visibility("relay:shared", &selector, &clients, false)
        .unwrap();
    subject.set_online("bob", true).await.unwrap();
    subject.repair_full_history(&["bob".into()]).await.unwrap();
    let hidden = subject.observations(&["bob".into()]).await.unwrap();
    assert_eq!(hidden[0].local.history_repairs_without_coverage, 1);
    assert!(hidden[0].application.visible_plaintexts.is_empty());

    subject
        .set_relay_event_visibility("relay:shared", &selector, &clients, true)
        .unwrap();
    subject.repair_full_history(&["bob".into()]).await.unwrap();
    let restored = subject.observations(&["bob".into()]).await.unwrap();
    assert_eq!(restored[0].local.history_repairs_without_coverage, 2);
    assert_eq!(
        restored[0].application.visible_plaintexts,
        ["restored relay history"]
    );
    subject.shutdown().await.expect("app shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_wide_removal_refuses_an_omitted_online_participant() {
    let clients = vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()];
    let mut subject = AppRuntimeHarness::new(&clients).await.unwrap();
    create_pair(&mut subject, "relay-wide removal").await;
    subject.tick(&["alice".into(), "bob".into()]).await.unwrap();
    send(&mut subject, "send", "relay-wide event").await;
    subject.set_online("alice", false).await.unwrap();
    subject.set_online("bob", false).await.unwrap();

    let selector = ScenarioMessageSelectorV2 {
        action_id: Some("send".into()),
        ..ScenarioMessageSelectorV2::default()
    };
    let named_subset = vec!["alice".into(), "bob".into()];
    let error = subject
        .set_relay_event_visibility("relay:shared", &selector, &named_subset, false)
        .unwrap_err();
    assert_eq!(
        error.code,
        "relay_removal_requires_all_participants_offline"
    );

    subject.set_online("carol", false).await.unwrap();
    subject
        .set_relay_event_visibility("relay:shared", &selector, &named_subset, false)
        .unwrap();
    subject
        .set_relay_event_visibility("relay:shared", &selector, &named_subset, true)
        .unwrap();
    subject.shutdown().await.expect("app shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_reopen_recovers_quiet_offline_history_without_a_live_trigger() {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    let mut subject = AppRuntimeHarness::new_with_pinned_settlement(&clients)
        .await
        .unwrap();
    create_pair(&mut subject, "before offline").await;
    subject
        .await_invites_accepted(&clients, super::SETTLEMENT)
        .await
        .unwrap();

    let original_pid = subject.process_layout()["participants"]["bob"].clone();
    let original_root = subject.participant_roots()["bob"].clone();
    let original_identity = subject.account_identity("bob").unwrap().to_owned();
    subject.set_online("bob", false).await.unwrap();
    rename(&mut subject, "rename-1", "offline epoch one", None).await;
    send(
        &mut subject,
        "offline-message",
        "retained while bob was offline",
    )
    .await;
    rename(
        &mut subject,
        "rename-2",
        "after quiet history",
        Some("after quiet description"),
    )
    .await;

    // No new event is published after Bob reconnects. Incremental catch-up has
    // no live trigger capable of proving or repairing the retained-history gap.
    subject.set_online("bob", true).await.unwrap();
    assert_ne!(
        subject.process_layout()["participants"]["bob"],
        original_pid
    );
    assert_eq!(subject.participant_roots()["bob"], original_root);
    assert_eq!(subject.account_identity("bob").unwrap(), original_identity);
    subject.catch_up(&["bob".into()]).await.unwrap();
    let incremental = subject.observations(&clients).await.unwrap();
    let incremental_alice = incremental
        .iter()
        .find(|item| item.participant == "alice")
        .unwrap();
    let incremental_bob = incremental
        .iter()
        .find(|item| item.participant == "bob")
        .unwrap();
    assert_ne!(
        incremental_bob.protocol.state_commitment_sha256,
        incremental_alice.protocol.state_commitment_sha256,
        "ordinary catch-up unexpectedly repaired the quiet retained-history gap"
    );

    subject.repair_full_history(&["bob".into()]).await.unwrap();
    let observations = match subject
        .await_observable_settlement(&clients, Duration::from_secs(15))
        .await
    {
        Ok(observations) => observations,
        Err(error) => panic!(
            "{error}; observations={:#?}",
            subject.observations(&clients).await.unwrap()
        ),
    };
    let alice = observations
        .iter()
        .find(|item| item.participant == "alice")
        .unwrap();
    let bob = observations
        .iter()
        .find(|item| item.participant == "bob")
        .unwrap();
    assert_eq!(
        bob.protocol.state_commitment_sha256, alice.protocol.state_commitment_sha256,
        "alice={alice:#?}\nbob={bob:#?}"
    );
    assert_eq!(bob.protocol.group_name, "after quiet history");
    assert_eq!(bob.protocol.group_description, "after quiet description");
    assert!(
        bob.application
            .visible_plaintexts
            .iter()
            .any(|payload| { payload == "retained while bob was offline" })
    );
    assert_eq!(bob.local.reopen_count, 1);
    subject.shutdown().await.expect("app shutdown");
}

#[tokio::test]
async fn blocking_subject_operations_refuse_current_thread_runtimes_without_panicking() {
    let clients = vec!["alice".to_owned()];
    let mut subject = AppRuntimeHarness::new(&clients).await.unwrap();
    let error = subject.deliver_all().unwrap_err();
    assert_eq!(error.code, "tokio_runtime_flavor_unsupported");
    subject.shutdown().await.expect("app shutdown");
}

#[tokio::test]
async fn dropping_app_harness_reaps_children_even_without_explicit_shutdown() {
    let subject = AppRuntimeHarness::new(&["alice".into(), "bob".into()])
        .await
        .unwrap();
    let layout = subject.process_layout();
    let roots = subject.participant_roots();
    let pids = layout["participants"]
        .as_object()
        .unwrap()
        .values()
        .chain(std::iter::once(&layout["relay_pid"]))
        .map(|p| p.as_u64().unwrap())
        .collect::<Vec<_>>();
    drop(subject);
    for root in roots.values() {
        assert!(!root.exists());
    }
    #[cfg(unix)]
    for pid in pids {
        assert!(
            !std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success(),
            "child {pid} survived drop"
        );
    }
}

/// A case deadline kills the coordinator without running its Drop implementation.
/// Keep the child's stdin open to prove cleanup comes from owner death, not EOF.
#[cfg(unix)]
#[test]
fn relay_child_exits_when_its_coordinator_is_killed() {
    for shell in ["/bin/sh", "/bin/dash"] {
        if std::path::Path::new(shell).exists() {
            assert_relay_child_exits_when_its_coordinator_is_killed(shell);
        }
    }
}

#[cfg(unix)]
fn assert_relay_child_exits_when_its_coordinator_is_killed(shell: &str) {
    use std::io::{BufRead, Write};
    use std::process::{Command, Stdio};
    let script = r#"export MDK_APP_PROCESS_PARENT_PID=$$
# Preserve the pipe before dash applies /dev/null to an asynchronous command.
exec 3<&0
"$1" --app-harness relay <&3 3<&- &
printf '%s\n' "$!"
wait
"#;
    let mut owner = Command::new(shell)
        .args([
            "-c",
            script,
            "app-owner",
            env!("CARGO_BIN_EXE_cgka-conformance-node"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut writer = owner.stdin.take().unwrap();
    let mut reader = std::io::BufReader::new(owner.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let pid: u32 = line.trim().parse().unwrap();
    writer.write_all(b"{\"protocol\":\"marmot-app-harness-process/v1\",\"id\":0,\"method\":\"hello\",\"args\":{}}\n").unwrap();
    writer.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let hello: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        hello["result"]["Ok"]["protocol"],
        "marmot-app-harness-process/v1"
    );
    owner.kill().unwrap();
    owner.wait().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let status = Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        let state = String::from_utf8_lossy(&status.stdout);
        // An orphan zombie has exited; its system reaper owns the wait status.
        if state.trim().is_empty() || state.trim().starts_with('Z') {
            break;
        }
        if std::time::Instant::now() >= deadline {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
            panic!("relay child survived coordinator death");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    drop(writer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_external_ratchet_tree_welcome_uses_loopback_blossom_and_recovers_from_faults() {
    let clients = vec![
        "alice".to_owned(),
        "bob".to_owned(),
        "carol".to_owned(),
        "dave".to_owned(),
    ];
    // 32 KiB fits PQ KeyPackages and external-reference Welcomes while forcing
    // a multi-member PQ 0x0020 Welcome's ratchet tree onto the loopback Blossom
    // server completely offline.
    let mut subject = AppRuntimeHarness::new_with_relay_event_limit(&clients, 32_768, true)
        .await
        .expect("harness with loopback blossom");
    assert!(
        subject
            .blossom_url()
            .is_some_and(|url| url.starts_with("http://127.0.0.1:")),
        "expected loopback Blossom URL"
    );

    subject.select_scenario_group("main", true).unwrap();

    // Fault 1: failing Blossom uploads blocks external ratchet-tree group
    // creation cleanly instead of falling back to live production hosts.
    subject
        .blossom_server()
        .expect("blossom server")
        .set_fail_uploads(true);
    let failed_create = create(
        &mut subject,
        "create-upload-fault",
        "offline blossom pq",
        &clients[1..3],
    )
    .await;
    assert!(
        failed_create.is_err(),
        "upload fault must fail external ratchet-tree PQ group creation"
    );
    let after_upload_fault = subject.blossom_server().unwrap().metrics();
    assert!(
        after_upload_fault.put_count >= 1 && after_upload_fault.failed_count >= 1,
        "expected failed PUT attempt against loopback Blossom: {after_upload_fault:?}"
    );
    assert_eq!(after_upload_fault.blob_count, 0);

    // Clear upload fault: creating the 3-member PQ group uploads the encrypted
    // ratchet tree to loopback Blossom and Bob + Carol fetch and join offline.
    subject.blossom_server().unwrap().set_fail_uploads(false);
    create(
        &mut subject,
        "create-ok",
        "offline blossom pq",
        &clients[1..3],
    )
    .await
    .expect("external ratchet-tree PQ group creation succeeds offline");
    let after_create = subject.blossom_server().unwrap().metrics();
    assert!(
        after_create.blob_count >= 1,
        "expected uploaded ratchet tree blob on loopback Blossom: {after_create:?}"
    );

    let founders = vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()];
    subject
        .await_invites_accepted(&founders, super::SETTLEMENT)
        .await
        .unwrap();
    subject
        .await_observable_settlement(&founders, Duration::from_secs(60))
        .await
        .unwrap();
    let after_join = subject.blossom_server().unwrap().metrics();
    assert!(
        after_join.get_count >= 2,
        "expected Bob and Carol to fetch external ratchet tree via loopback Blossom: {after_join:?}"
    );
    let observations = subject.observations(&founders).await.unwrap();
    for obs in &observations {
        cgka_conformance_simulator::assert_default_protocol_projection_pq(&obs.protocol);
        assert_eq!(obs.protocol.member_count, 3);
        assert_eq!(obs.protocol.leaf_count, 3);
    }

    // Fault 2: failing Blossom GETs prevents Dave from fetching the ratchet
    // tree; clearing the fault lets Dave recover and join on retry.
    subject.blossom_server().unwrap().set_fail_gets(true);
    let failed_before_dave = subject.blossom_server().unwrap().metrics().failed_count;
    subject
        .invite_members(cgka_conformance_simulator::SubjectInviteMembers {
            action_id: "invite-dave",
            inviter: "alice",
            invitees: &["dave".to_owned()],
            pending: "invite-dave",
        })
        .await
        .expect("inviting dave uploads external tree while GETs fail");
    let get_fault_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let _ = subject.catch_up(&["dave".to_owned()]).await;
        if subject.blossom_server().unwrap().metrics().failed_count > failed_before_dave {
            break;
        }
        assert!(
            tokio::time::Instant::now() < get_fault_deadline,
            "expected Dave's GET against loopback Blossom to fail under fault injection: {:?}",
            subject.blossom_server().unwrap().metrics()
        );
        tokio::task::yield_now().await;
    }
    match subject.observations(&["dave".to_owned()]).await {
        Err(error) => assert_eq!(
            error.code, "unknown_group",
            "expected Dave to not yet hold the group during GET fault, got {error}"
        ),
        Ok(obs) => assert!(
            obs[0].application.pending_confirmation,
            "Dave must not have joined while external ratchet-tree GET fails"
        ),
    }

    subject.blossom_server().unwrap().set_fail_gets(false);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let _ = subject.tick(&clients).await;
        if let Ok(all_obs) = subject.observations(&clients).await
            && all_obs.len() == 4
            && all_obs.iter().all(|o| {
                !o.application.pending_confirmation
                    && o.protocol.member_count == 4
                    && o.protocol.leaf_count == 4
                    && o.protocol.state_commitment_sha256
                        == all_obs[0].protocol.state_commitment_sha256
            })
        {
            for obs in &all_obs {
                cgka_conformance_simulator::assert_default_protocol_projection_pq(&obs.protocol);
            }
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Dave did not recover and join after clearing Blossom GET fault"
        );
        tokio::task::yield_now().await;
    }

    subject.shutdown().await.expect("harness shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subject_set_client_online_settles_startup_catch_up() {
    use cgka_conformance_simulator::ConvergenceSubject;

    let clients = vec!["alice".to_owned()];
    let mut subject = AppRuntimeHarness::new(&clients).await.unwrap();
    subject.select_scenario_group("main", true).unwrap();
    subject
        .create_group(cgka_conformance_simulator::SubjectCreateGroup {
            action_id: "create",
            creator: "alice",
            name: "catch-up-settle",
            invitees: &[],
            required_features: &[],
            initial_admins: &["alice".into()],
            pending: "create",
        })
        .await
        .unwrap();
    async fn catch_up_attempts(subject: &mut AppRuntimeHarness, clients: &[String]) -> u64 {
        subject.observations(clients).await.unwrap()[0]
            .local
            .catch_up_attempts
    }
    assert_eq!(catch_up_attempts(&mut subject, &clients).await, 0);

    // Direct `set_online` and `ConvergenceSubject::restart` keep cold-reopen
    // semantics (local readiness without waiting on startup catch-up).
    subject.set_online("alice", false).await.unwrap();
    subject.set_online("alice", true).await.unwrap();
    assert_eq!(catch_up_attempts(&mut subject, &clients).await, 0);
    ConvergenceSubject::restart(&mut subject, "alice").unwrap();
    assert_eq!(catch_up_attempts(&mut subject, &clients).await, 0);

    let completed = |subject: &AppRuntimeHarness| {
        subject.performance_snapshots().unwrap()["alice"]
            .account_catch_up
            .successes
    };
    assert_eq!(completed(&subject), 0);

    // Scenario-level `ReconnectClient` (`set_client_online(..., true)`)
    // settles startup catch-up before returning; going offline does not.
    ConvergenceSubject::set_client_online(&mut subject, "alice", false).unwrap();
    assert_eq!(catch_up_attempts(&mut subject, &clients).await, 0);
    ConvergenceSubject::set_client_online(&mut subject, "alice", true).unwrap();
    assert_eq!(completed(&subject), 1);
    assert_eq!(catch_up_attempts(&mut subject, &clients).await, 1);

    // `ReconnectClient` on an already-online participant reopens a fresh
    // runtime and settles that runtime's startup catch-up too.
    ConvergenceSubject::set_client_online(&mut subject, "alice", true).unwrap();
    assert_eq!(completed(&subject), 1);
    assert_eq!(catch_up_attempts(&mut subject, &clients).await, 2);

    subject.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_pause_refreshes_stale_mls_cache_and_converges_before_observe() {
    let clients = vec!["alice".to_owned(), "bob".to_owned()];
    let mut subject = AppRuntimeHarness::new(&clients).await.unwrap();
    create_pair(&mut subject, "pause-refresh").await;
    subject
        .await_invites_accepted(&clients, Duration::from_secs(30))
        .await
        .unwrap();
    let group_id = subject.scenario_group_id("main").unwrap();
    for client in &clients {
        assert_eq!(
            subject
                .probe(client)
                .unwrap()
                .epoch(&group_id)
                .await
                .unwrap(),
            1
        );
    }

    // Take Bob offline so Alice's out-of-band commits settle on Alice alone
    // while Bob stays at epoch 1 and `subject`'s `cached_mls` stays stale at 1
    // for both participants. Changing the name and restoring `"pause-refresh"`
    // leaves every non-epoch field of `PublicGroupState` identical so only the
    // epoch distinguishes the stale cache from live MLS state.
    subject.set_online("bob", false).await.unwrap();
    for (name, expected_epoch) in [("pause-refresh-mid", 2_u64), ("pause-refresh", 3_u64)] {
        subject
            .probe("alice")
            .unwrap()
            .update_group_profile(&group_id, Some(name.to_owned()), None)
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            if subject
                .probe("alice")
                .unwrap()
                .epoch(&group_id)
                .await
                .unwrap()
                == expected_epoch
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "Alice's out-of-band profile update did not settle to epoch {expected_epoch}"
            );
            tokio::task::yield_now().await;
        }
    }
    // Confirm `PublicGroupState` would falsely report convergence at stale
    // epoch 1 before terminal pause refreshes `cached_mls`.
    let public_state = cgka_conformance_simulator::ScenarioPredicateV2::PublicGroupState {
        clients: clients.clone(),
        members: clients.clone(),
        admins: vec!["alice".into()],
        name: "pause-refresh".into(),
        description: String::new(),
        minimum_epoch: 1,
    };
    let stale = subject.evaluate_predicate(&public_state).unwrap();
    assert!(
        stale.matched,
        "PublicGroupState must still see stale epoch 1 before terminal pause: {stale:?}"
    );

    let alice_epoch = cgka_conformance_simulator::ScenarioPredicateV2::ClientState {
        client: "alice".into(),
        epoch: Some(3),
        member_count: Some(2),
    };
    assert!(!subject.evaluate_predicate(&alice_epoch).unwrap().matched);
    subject.set_online("bob", true).await.unwrap();

    let spec = ScenarioSpec {
        name: "terminal-pause-stale-cache".into(),
        spec_version: "3".into(),
        topology: Default::default(),
        clients: clients.clone(),
        steps: vec![
            // Require the refreshed epoch before any catch-up tick or live
            // observation, even if Bob recovers independently on reopen.
            ScenarioStep::Assert {
                assertion: cgka_conformance_simulator::ScenarioAssertionV2::Exactly {
                    predicate: alice_epoch,
                },
            },
            ScenarioStep::Assert {
                assertion: cgka_conformance_simulator::ScenarioAssertionV2::Eventually {
                    predicate: public_state,
                    max_iterations: 30,
                },
            },
            ScenarioStep::Observe {
                clients: clients.clone(),
            },
        ],
    };
    let expected = vec![TraceExpectation::ClientsConverged {
        clients: clients.clone(),
        epoch: Some(3),
        member_count: Some(2),
    }];
    let report = run_scenario_report_with_subject(&spec, None, expected, &mut subject)
        .await
        .unwrap();
    assert_eq!(report.assertion_observations.len(), 2);
    assert!(
        report
            .assertion_observations
            .iter()
            .all(|sample| sample.passed)
    );
    assert!(
        report.expectation_failures.is_empty(),
        "participants must converge at epoch 3 before Observe: {:#?}",
        report.expectation_failures
    );

    subject.shutdown().await.unwrap();
}

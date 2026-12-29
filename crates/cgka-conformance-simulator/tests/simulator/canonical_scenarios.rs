//! Canonical scripted scenarios driven through the harness bus.
//!
//! These tests cover named multi-client histories that are too important to
//! leave only to generated scenarios. The proptest layer generalizes the same
//! behavior into seeded random send/leave sequences.

use cgka_conformance_simulator::{
    ClientBuilder, ClientObservation, ConformanceCanonicalStateSnapshot, EpochChangeObservation,
    GeneratedScenarioCase, GeneratedScenarioInputV1, GeneratedSubjectKind, HarnessClient,
    HarnessStorageMode, PendingResolutionObservation, RelayHistoryCompletenessClaimV2,
    ScenarioInputDisposition, ScenarioInputKind, ScenarioInputLedgerEntry,
    ScenarioMessageSelectorV2, ScenarioReport, ScenarioSpec, ScenarioStep, ScenarioTrace,
    ScenarioTransportClass, SubjectOutboundOutcome, TraceExpectation, TransportBus, VectorFixture,
    compare_trace_expectations, compile_scenario, generate_admin_churn_family,
    generate_bounded_convergence_pressure_family, generate_convergence_chaos_family,
    generate_convergence_e2e_delivery_case, generate_convergence_e2e_delivery_family,
    generate_send_leave_family, observe_client, observe_client_exact, run_generated_case_report,
    run_generated_case_report_with_storage_mode, run_scenario_report,
    run_scenario_report_with_outcomes, run_scenario_report_with_outcomes_and_storage_mode,
    run_scenario_spec, run_vector_fixture_report, run_vector_fixture_report_with_storage_mode,
};
use cgka_engine::ManualConvergenceClock;
use cgka_engine::openmls_projection::{OpenMlsContentKind, project_mls_message};
use cgka_traits::engine::GroupEvent;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::ingest::IngestOutcome;
use cgka_traits::message::MessageState;
use cgka_traits::storage::MessageStorage;
use cgka_traits::types::{EpochId, MemberId};

use super::{
    create_group, labels, observe, observe_exact, openmls_projection_messages, pad32,
    self_remove_client, self_remove_clients, send, tick,
};
use cgka_conformance_simulator::ExpectationFailure;

fn application_selector(sender: &str) -> ScenarioMessageSelectorV2 {
    ScenarioMessageSelectorV2 {
        sender: Some(sender.into()),
        class: Some(ScenarioTransportClass::Application),
        ..Default::default()
    }
}

async fn join_group(
    name: &str,
    bus: &TransportBus,
    alice: &mut HarnessClient,
    invitees: &mut [&mut HarnessClient],
    admins: Vec<MemberId>,
) {
    let mut packages = Vec::with_capacity(invitees.len());
    for peer in invitees.iter_mut() {
        packages.push(peer.fresh_key_package().await);
    }
    let (_, pending) = alice
        .create_group_with_admins(name, packages, vec![], admins)
        .await;
    alice.confirm(pending).await;
    bus.deliver_all();
    for peer in invitees {
        peer.tick().await;
    }
}

async fn race_invites(
    alice: &mut HarnessClient,
    bob: &mut HarnessClient,
    david: &mut HarnessClient,
    eve: &mut HarnessClient,
) {
    let david_kp = david.fresh_key_package().await;
    let eve_kp = eve.fresh_key_package().await;
    let alice_pending = alice.invite(vec![david_kp]).await;
    let bob_pending = bob.invite(vec![eve_kp]).await;
    alice.confirm(alice_pending).await;
    bob.confirm(bob_pending).await;
}

async fn tick_ok(client: &mut HarnessClient, label: &str) {
    let outcomes = client.tick().await;
    assert!(
        outcomes.iter().all(Result::is_ok),
        "{label} outcomes: {outcomes:?}"
    );
}

fn check_pending(trace: &ScenarioTrace, clients: &[&str]) -> Vec<ExpectationFailure> {
    compare_trace_expectations(
        None,
        &[TraceExpectation::NoPendingWork {
            clients: labels(clients),
        }],
        trace,
    )
}

fn observation_trace(name: &str, observations: Vec<ClientObservation>) -> ScenarioTrace {
    ScenarioTrace {
        name: name.into(),
        pending_resolutions: vec![],
        errors: vec![],
        admin_policies: vec![],
        group_ciphersuites: vec![],
        decryptability_probes: vec![],
        observations,
    }
}

fn joined_scenario(name: &str, group: &str, invitees: &[&str]) -> ScenarioSpec {
    ScenarioSpec {
        name: name.into(),
        spec_version: "2".into(),
        topology: Default::default(),
        clients: std::iter::once("alice")
            .chain(invitees.iter().copied())
            .map(str::to_owned)
            .collect(),
        steps: vec![
            create_group(group, invitees, None, "create"),
            ScenarioStep::accept_publication("alice", "create"),
            ScenarioStep::DeliverAll,
            tick(invitees),
        ],
    }
}

fn alice_resolution(step_index: usize, pending: &str, resolution: &str) -> TraceExpectation {
    TraceExpectation::PendingResolution {
        step_index,
        client: "alice".into(),
        pending: pending.into(),
        resolution: resolution.into(),
    }
}

#[tokio::test]
async fn exact_oracle_matches_full_canonical_state_after_join() {
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice")).attach(&bus);
    let mut bob = ClientBuilder::new(pad32(b"bob")).attach(&bus);
    join_group("exact-state", &bus, &mut alice, &mut [&mut bob], vec![]).await;

    let alice_snapshot = alice.canonical_group_snapshot();
    let bob_snapshot = bob.canonical_group_snapshot();
    assert_eq!(alice_snapshot, bob_snapshot);
    assert_eq!(alice_snapshot.leaves.len(), 2);
    assert_eq!(alice_snapshot.sorted_member_identities_hex.len(), 2);
    assert_eq!(alice_snapshot.exporter_commitment_sha256.len(), 64);
    assert_eq!(alice_snapshot.group_context_sha256.len(), 64);

    let trace = observation_trace(
        "exact-state-after-join/v1",
        vec![
            observe_client_exact("alice", &mut alice),
            observe_client_exact("bob", &mut bob),
        ],
    );
    let failures = compare_trace_expectations(
        None,
        &[
            TraceExpectation::ClientsExactlyEquivalent {
                clients: vec!["alice".into(), "bob".into()],
            },
            TraceExpectation::NoPendingWork {
                clients: vec!["alice".into(), "bob".into()],
            },
        ],
        &trace,
    );
    assert!(failures.is_empty(), "unexpected failures: {failures:#?}");
}

#[tokio::test]
async fn exact_oracle_projects_terminal_disband_tombstone_across_restart() {
    let bus = TransportBus::ordered();
    let clock = ManualConvergenceClock::new(0, 10_000);
    let mut alice = ClientBuilder::new(pad32(b"alice"))
        .protocol_profile(ProtocolProfile::Current)
        .convergence_clock(std::sync::Arc::new(clock.clone()))
        .attach(&bus);
    let (_group_id, pending) = alice
        .create_group_with_admins_maybe_pending("terminal", vec![], vec![], vec![])
        .await;
    assert!(
        pending.is_none(),
        "current founding group is immediately live"
    );
    alice.drain_events();

    alice.request_disband().await.expect("request disband");
    alice
        .advance_convergence()
        .await
        .expect("prepare disband commit");
    let pending = alice.pending_publication_refs();
    assert_eq!(pending.len(), 1, "disband prepares one publication");
    alice.confirm(pending[0]).await;
    alice
        .advance_convergence()
        .await
        .expect("open disband collecting pass");
    clock.advance_ms(1_000);
    alice
        .advance_convergence()
        .await
        .expect("settle disband convergence at quiescence");
    assert!(
        matches!(
            alice.canonical_state_snapshot(),
            ConformanceCanonicalStateSnapshot::Disbanded(_)
        ),
        "disband must reach terminal state at the pinned quiescence boundary"
    );
    bus.deliver_all();

    let before_restart = alice.canonical_state_snapshot();
    let ConformanceCanonicalStateSnapshot::Disbanded(tombstone) = &before_restart else {
        panic!("expected terminal tombstone, got {before_restart:#?}");
    };
    assert_eq!(tombstone.epoch, 1);
    assert_eq!(tombstone.former_member_identities_hex.len(), 1);
    assert_eq!(tombstone.commit_digest_hex.len(), 64);

    let trace = observation_trace(
        "exact-disband-tombstone",
        vec![observe_client_exact("alice", &mut alice)],
    );
    let failures = compare_trace_expectations(
        None,
        &[
            TraceExpectation::ClientsExactlyEquivalent {
                clients: vec!["alice".into()],
            },
            TraceExpectation::NoPendingWork {
                clients: vec!["alice".into()],
            },
        ],
        &trace,
    );
    assert!(failures.is_empty(), "unexpected failures: {failures:#?}");

    alice.restart();
    assert_eq!(alice.canonical_state_snapshot(), before_restart);
}

/// A convergence pass that is open when the device crashes must survive the
/// reopen, keep pinning the tip while a backlog piles up behind it, and then
/// walk the device all the way to the group tip.
///
/// This is the scenario-level companion to the engine's
/// `stale_pass_base_epoch_reopens_at_the_current_tip_instead_of_halting` family
/// (mdk#1182, over the durable passes mdk#1110 added). The field incident was a
/// durable pass whose `base_epoch` disagreed with the live tip, which durably
/// halted the group.
/// Those engine tests install the disagreement on the durable record directly,
/// because the engine keeps a single tip authority and an active pass gates every
/// path that could move it. This scenario pins that precondition from the public
/// boundary instead: carol holds an open pass at epoch 1 across a crash/reopen and
/// a three-commit backlog burst without her tip ever drifting off the base, so the
/// disagreement the incident needed never arises, and she still reaches exact
/// equivalence with alice.
///
/// The timing is load-bearing evidence that the *same* durable pass survived the
/// crash rather than a fresh one reopening afterwards. The pass opens at virtual
/// time 0 with a 1000ms quiescence deadline; the restart happens at 700ms, the
/// backlog arrives while the reopened engine holds the pass, and the settle tick
/// at exactly 1000ms clears the original deadline. A pass reopened after the
/// restart would carry a later deadline and leave carol behind at epoch 1, which
/// the pinned epoch walk rejects.
///
/// The subject adapter's `structural_wake_rebases_across_restart_without_granting_fresh_time`
/// already covers the deadline-rebase half of this on a lone client with an empty
/// group. This scenario is the version that matters for the incident: the deadline has
/// to survive a *backlog* landing on the reopened engine, which is the pressure
/// that could plausibly re-derive it.
///
/// Deliberately does not use `ScenarioStep::AwaitQuiescence`. That step drives
/// virtual time to a fixed point, which settles the recovered pass whenever it
/// happens to come due and so erases the exact-deadline evidence — with it
/// appended, shortening the settle tick to 900ms still passes. The manual
/// `AdvanceTime`/`Tick` walk is what makes the timing falsifiable.
#[tokio::test]
async fn open_convergence_pass_survives_restart_and_walks_the_backlog_to_the_tip() {
    let update = |name: &str, pending: &str| ScenarioStep::UpdateGroupData {
        client: "alice".into(),
        name: name.into(),
        pending: pending.into(),
    };
    let confirm = |pending: &str| ScenarioStep::accept_publication("alice", pending);
    let tick_carol = || tick(&["carol"]);
    let both = || vec!["alice".to_owned(), "carol".to_owned()];

    let spec = ScenarioSpec {
        name: "open-pass-restart-catchup/v1".into(),
        spec_version: "2".into(),
        topology: Default::default(),
        clients: both(),
        steps: vec![
            // 0-4: alice and carol settle at epoch 1.
            create_group("open-pass-restart-catchup", &["carol"], None, "create"),
            confirm("create"),
            ScenarioStep::DeliverAll,
            tick_carol(),
            ScenarioStep::ClearEvents { clients: both() },
            // 5: take the scenario onto virtual time so a pass can stay open
            // between ticks instead of settling through the far-future shortcut.
            ScenarioStep::AdvanceTime { delta_ms: 0 },
            // 6-9: one inbound commit edge opens carol's pass at base epoch 1.
            update("backlog-2", "u2"),
            confirm("u2"),
            ScenarioStep::DeliverAll,
            tick_carol(),
            // 10-12: crash and reopen 300ms short of the pass cutoff.
            ScenarioStep::AdvanceTime { delta_ms: 700 },
            tick_carol(),
            ScenarioStep::RestartClient {
                client: "carol".into(),
            },
            // 13-20: three more commits land on the reopened engine while the
            // recovered pass still holds the boundary.
            update("backlog-3", "u3"),
            confirm("u3"),
            update("backlog-4", "u4"),
            confirm("u4"),
            update("backlog-5", "u5"),
            confirm("u5"),
            ScenarioStep::DeliverAll,
            tick_carol(),
            // 21: alice is four epochs ahead; carol is still pinned to her base.
            ScenarioStep::Observe { clients: both() },
            // 22-29: the recovered pass settles on its original deadline, then
            // one generation per quiescence window walks carol to the tip.
            ScenarioStep::AdvanceTime { delta_ms: 300 },
            tick_carol(),
            ScenarioStep::AdvanceTime { delta_ms: 1_000 },
            tick_carol(),
            ScenarioStep::AdvanceTime { delta_ms: 1_000 },
            tick_carol(),
            ScenarioStep::AdvanceTime { delta_ms: 1_000 },
            tick_carol(),
            // 30-32: drain both runtimes and compare exact canonical state.
            ScenarioStep::DeliverAll,
            ScenarioStep::Tick { clients: both() },
            ScenarioStep::ObserveExact { clients: both() },
        ],
    };

    let epoch_walk = |from: u64| EpochChangeObservation { from, to: from + 1 };
    let report = run_scenario_report_with_outcomes_and_storage_mode(
        &spec,
        None,
        vec![
            alice_resolution(1, "create", "confirmed"),
            alice_resolution(7, "u2", "confirmed"),
            alice_resolution(18, "u5", "confirmed"),
            // Step 21, mid-history: the backlog burst never moved carol's tip
            // off the open pass's base epoch, across the crash and reopen.
            TraceExpectation::ClientState {
                client: "carol".into(),
                epoch: 1,
                member_count: 2,
                received_payloads: None,
                added_members: None,
                removed_members: None,
            },
            TraceExpectation::ClientState {
                client: "alice".into(),
                epoch: 5,
                member_count: 2,
                received_payloads: None,
                added_members: None,
                removed_members: None,
            },
            // Step 32: carol catches up one generation per pass, with no skipped
            // epoch and no halt.
            TraceExpectation::ClientEpochChanges {
                client: "carol".into(),
                changes: vec![epoch_walk(1), epoch_walk(2), epoch_walk(3), epoch_walk(4)],
            },
            TraceExpectation::ClientsExactlyEquivalent { clients: both() },
            TraceExpectation::NoPendingWork { clients: both() },
        ],
        // A real close-and-reopen of the encrypted database, not just a rebuilt
        // engine over a live handle.
        HarnessStorageMode::TempFileBackedSqlite,
    )
    .await
    .expect("run open-pass restart catch-up scenario");

    assert!(
        report.expectation_failures.is_empty(),
        "unexpected failures: {:#?}",
        report.expectation_failures
    );
    assert!(
        report.invariant_failures.is_empty(),
        "unexpected invariant failures: {:#?}",
        report.invariant_failures
    );
}

#[tokio::test]
async fn bidirectional_decryptability_probe_passes_for_settled_members() {
    let mut spec = joined_scenario(
        "bidirectional-decryptability/settled",
        "decryptability",
        &["bob", "carol"],
    );
    spec.steps.extend([
        ScenarioStep::ProbeBidirectionalDecryptability {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        },
        observe_exact(&["alice", "bob", "carol"]),
    ]);
    let report = run_scenario_report_with_outcomes(
        &spec,
        None,
        vec![
            TraceExpectation::ClientsExactlyEquivalent {
                clients: vec!["alice".into(), "bob".into(), "carol".into()],
            },
            TraceExpectation::ClientsBidirectionallyDecryptable {
                clients: vec!["alice".into(), "bob".into(), "carol".into()],
            },
            TraceExpectation::NoPendingWork {
                clients: vec!["alice".into(), "bob".into(), "carol".into()],
            },
        ],
    )
    .await
    .expect("run settled decryptability probe");

    assert!(
        report.expectation_failures.is_empty(),
        "unexpected failures: {:#?}",
        report.expectation_failures
    );
    let probe = &report
        .observed_trace
        .as_ref()
        .expect("trace")
        .decryptability_probes[0];
    assert!(probe.succeeded());
    assert_eq!(probe.probes.len(), 6);
}

#[tokio::test]
async fn bidirectional_decryptability_probe_exposes_asymmetric_epoch_reachability() {
    let mut spec = joined_scenario(
        "bidirectional-decryptability/asymmetric-epoch",
        "decryptability",
        &["bob"],
    );
    spec.steps.extend([
        ScenarioStep::UpdateGroupData {
            client: "alice".into(),
            name: "advanced-without-bob".into(),
            pending: "advance".into(),
        },
        ScenarioStep::accept_publication("alice", "advance"),
        ScenarioStep::OmitMessage {
            selector: ScenarioMessageSelectorV2 {
                publication: Some("advance".into()),
                class: Some(ScenarioTransportClass::Commit),
                ..Default::default()
            },
        },
        ScenarioStep::ProbeBidirectionalDecryptability {
            clients: vec!["alice".into(), "bob".into()],
        },
    ]);
    let report = run_scenario_report_with_outcomes(
        &spec,
        None,
        vec![TraceExpectation::ClientsBidirectionallyDecryptable {
            clients: vec!["alice".into(), "bob".into()],
        }],
    )
    .await
    .expect("run asymmetric decryptability probe");

    assert_eq!(report.expectation_failures.len(), 1);
    assert_eq!(
        report.expectation_failures[0].kind,
        "bidirectional_decryptability_failed"
    );
    let probe = &report
        .observed_trace
        .as_ref()
        .expect("trace")
        .decryptability_probes[0];
    let alice_to_bob = probe
        .probes
        .iter()
        .find(|edge| edge.sender == "alice" && edge.recipient == "bob")
        .expect("alice to bob edge");
    assert!(!alice_to_bob.succeeded());
    assert_eq!(
        alice_to_bob
            .recipient_ledger
            .as_ref()
            .expect("deferred ledger")
            .transport_deferred,
        1
    );
    assert!(
        probe
            .probes
            .iter()
            .find(|edge| edge.sender == "bob" && edge.recipient == "alice")
            .expect("bob to alice edge")
            .succeeded()
    );
}

#[tokio::test]
async fn bidirectional_decryptability_probe_rejects_a_named_nonmember() {
    let mut spec = joined_scenario(
        "bidirectional-decryptability/nonmember",
        "decryptability",
        &["bob"],
    );
    spec.clients.push("carol".into());
    spec.steps
        .push(ScenarioStep::ProbeBidirectionalDecryptability {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        });
    let report = run_scenario_report_with_outcomes(
        &spec,
        None,
        vec![TraceExpectation::ClientsBidirectionallyDecryptable {
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
        }],
    )
    .await
    .expect("run nonmember decryptability probe");

    assert_eq!(report.expectation_failures.len(), 1);
    let probe = &report
        .observed_trace
        .as_ref()
        .expect("trace")
        .decryptability_probes[0];
    assert!(!probe.succeeded());
    assert!(probe.probes.iter().any(|edge| {
        edge.sender == "carol"
            && matches!(
                edge.send_status,
                cgka_conformance_simulator::DecryptabilityProbeSendStatus::Failed { .. }
            )
    }));
}

#[tokio::test]
async fn no_pending_work_rejects_delayed_transport_then_accepts_drained_delivery() {
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice")).attach(&bus);
    let mut bob = ClientBuilder::new(pad32(b"bob")).attach(&bus);
    join_group("pending-delayed", &bus, &mut alice, &mut [&mut bob], vec![]).await;
    alice.drain_events();
    bob.drain_events();

    bob.send_app(b"held".to_vec()).await;
    assert!(bus.delay_queued(0, "held-message"));
    let held_trace = observation_trace(
        "pending-delayed/held",
        vec![observe_client_exact("alice", &mut alice)],
    );
    let failures = check_pending(&held_trace, &["alice"]);
    assert_eq!(failures.len(), 1, "expected delayed blocker: {failures:#?}");
    assert_eq!(failures[0].kind, "pending_work_remaining");
    assert!(
        failures[0].message.contains("bus_delayed"),
        "delayed subsystem should be named: {failures:#?}"
    );

    assert!(bus.release_delayed("held-message"));
    bus.deliver_all();
    alice.tick().await;
    let drained_trace = observation_trace(
        "pending-delayed/drained",
        vec![observe_client_exact("alice", &mut alice)],
    );
    let failures = check_pending(&drained_trace, &["alice"]);
    assert!(
        failures.is_empty(),
        "unexpected pending work: {failures:#?}"
    );
}

#[tokio::test]
async fn no_pending_work_rejects_bus_queue_and_unread_mailbox() {
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice")).attach(&bus);
    let mut bob = ClientBuilder::new(pad32(b"bob")).attach(&bus);
    join_group("pending-bus", &bus, &mut alice, &mut [&mut bob], vec![]).await;
    alice.drain_events();
    bob.drain_events();

    bob.send_app(b"queued".to_vec()).await;
    let queued_for_alice = observe_client_exact("alice", &mut alice);
    assert_eq!(
        queued_for_alice
            .pending_work
            .as_ref()
            .expect("exact pending snapshot")
            .bus_queued_messages,
        1
    );
    let sender_does_not_own_queued_delivery = observe_client_exact("bob", &mut bob);
    assert_eq!(
        sender_does_not_own_queued_delivery
            .pending_work
            .as_ref()
            .expect("exact pending snapshot")
            .bus_queued_messages,
        0
    );

    bus.deliver_all();
    let unread_for_alice = observe_client_exact("alice", &mut alice);
    assert_eq!(
        unread_for_alice
            .pending_work
            .as_ref()
            .expect("exact pending snapshot")
            .bus_mailbox_messages,
        1
    );
    let sender_mailbox_remains_empty = observe_client_exact("bob", &mut bob);
    assert_eq!(
        sender_mailbox_remains_empty
            .pending_work
            .as_ref()
            .expect("exact pending snapshot")
            .bus_mailbox_messages,
        0
    );

    alice.tick().await;
    let drained = observe_client_exact("alice", &mut alice);
    assert!(
        drained
            .pending_work
            .as_ref()
            .expect("exact pending snapshot")
            .is_empty(),
        "all transport and engine work should be drained: {drained:#?}"
    );
}

#[tokio::test]
async fn no_pending_work_does_not_claim_delivery_of_dropped_application_input() {
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice")).attach(&bus);
    let mut bob = ClientBuilder::new(pad32(b"bob")).attach(&bus);
    join_group(
        "dropped-is-not-pending",
        &bus,
        &mut alice,
        &mut [&mut bob],
        vec![],
    )
    .await;
    alice.drain_events();
    bob.drain_events();

    alice.send_app(b"intentionally-dropped".to_vec()).await;
    assert!(bus.drop_queued(0), "drop the application transport object");

    let alice_observation = observe_client_exact("alice", &mut alice);
    let bob_observation = observe_client_exact("bob", &mut bob);
    let sender_entry = alice_observation
        .scenario_input_ledger
        .iter()
        .find(|entry| entry.payload == "intentionally-dropped")
        .expect("sender records the published application input");
    assert_eq!(
        sender_entry.disposition,
        ScenarioInputDisposition::Accepted,
        "sender acceptance is not an end-to-end delivery claim"
    );
    assert!(
        bob_observation.scenario_input_ledger.is_empty(),
        "a recipient cannot classify an object the scenario removed before delivery"
    );

    let trace = observation_trace(
        "dropped-is-not-pending",
        vec![alice_observation, bob_observation],
    );
    let no_pending_failures = check_pending(&trace, &["alice", "bob"]);
    assert!(
        no_pending_failures.is_empty(),
        "NoPendingWork is local execution quiescence, not transport completeness: \
         {no_pending_failures:#?}"
    );

    let delivery_failures = compare_trace_expectations(
        None,
        &[TraceExpectation::ClientState {
            client: "bob".into(),
            epoch: 1,
            member_count: 2,
            received_payloads: Some(vec!["intentionally-dropped".into()]),
            added_members: None,
            removed_members: None,
        }],
        &trace,
    );
    assert_eq!(
        delivery_failures.len(),
        1,
        "delivery must be asserted independently from local quiescence"
    );
}

#[tokio::test]
async fn no_pending_work_rejects_unconfirmed_publish() {
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice")).attach(&bus);
    let mut bob = ClientBuilder::new(pad32(b"bob")).attach(&bus);
    let mut carol = ClientBuilder::new(pad32(b"carol")).attach(&bus);
    join_group("pending-publish", &bus, &mut alice, &mut [&mut bob], vec![]).await;
    alice.drain_events();
    bob.drain_events();

    let pending_invite = alice.invite(vec![carol.fresh_key_package().await]).await;
    let observation = observe_client_exact("alice", &mut alice);
    assert_eq!(
        observation
            .pending_work
            .as_ref()
            .expect("exact pending snapshot")
            .engine
            .non_stable_epoch_state,
        1
    );
    let trace = observation_trace("pending-publish/unconfirmed", vec![observation]);
    let failures = check_pending(&trace, &["alice"]);
    assert_eq!(failures.len(), 1, "expected publish blocker: {failures:#?}");
    assert!(
        failures[0].message.contains("engine"),
        "engine subsystem should be named: {failures:#?}"
    );

    alice.fail(pending_invite).await;
}

#[tokio::test]
async fn delayed_past_epoch_app_message_peels_from_retained_anchor() {
    let bus = TransportBus::ordered();
    let [mut alice, mut bob, mut carol, mut david] =
        self_remove_clients(&bus, ["alice", "bob", "carol", "david"]);

    join_group(
        "delayed-past-epoch-app",
        &bus,
        &mut alice,
        &mut [&mut bob, &mut carol],
        vec![],
    )
    .await;

    let delayed = bob.send_app_capture(b"epoch-one-delayed".to_vec()).await;
    assert!(bus.delay_queued(0, "old-app"));

    let david_kp = david.fresh_key_package().await;
    let invite = alice.invite(vec![david_kp]).await;
    alice.confirm(invite).await;
    bus.deliver_all();
    carol.tick().await;
    assert_eq!(carol.epoch().0, 2);

    assert!(bus.release_delayed("old-app"));
    bus.deliver_all();
    let outcomes = carol.tick().await;

    assert!(
        outcomes
            .iter()
            .all(|outcome| { !matches!(outcome, Ok(IngestOutcome::TransportDeferred { .. })) }),
        "past-epoch app should peel from the retained epoch context: {outcomes:?}"
    );
    // The delayed past-epoch app message is stored under its content-derived
    // dedup id (#238), not the outer transport id `delayed.id`, so assert on the
    // terminal storage state without keying on the transport id: it must have
    // reached `Processed`, and nothing may be left stuck in `PeelDeferred`.
    let _ = &delayed;
    let carol_records = carol
        .storage()
        .list_messages(&carol.group_id(), EpochId(0))
        .expect("carol lists stored messages");
    assert!(
        carol_records
            .iter()
            .any(|record| record.state == MessageState::Processed),
        "delayed past-epoch app should be Processed in storage: {carol_records:?}"
    );
    assert!(
        carol_records
            .iter()
            .all(|record| record.state != MessageState::PeelDeferred),
        "no message should remain stuck in PeelDeferred: {carol_records:?}"
    );
    let events = carol.drain_events();
    assert!(
        events.iter().any(|event| {
            matches!(
                event,
                GroupEvent::MessageReceived { payload, .. }
                    if cgka_conformance_simulator::client::decode_harness_app_payload(payload)
                        == b"epoch-one-delayed"
            )
        }),
        "expected delayed payload after retained-anchor peel, got {events:?}"
    );
}

#[tokio::test]
async fn scenario_spec_supports_publish_fail() {
    let spec = ScenarioSpec {
        name: "publish-fail/v1".into(),
        spec_version: "2".into(),
        topology: Default::default(),
        clients: vec!["alice".into(), "bob".into()],
        steps: vec![
            create_group("publish-fail", &["bob"], None, "create"),
            ScenarioStep::fail_publication("alice", "create"),
            observe(&["alice"]),
        ],
    };

    let trace = run_scenario_spec(&spec).await.expect("scenario runs");

    assert_eq!(trace.observations[0].client, "alice");
    assert_eq!(trace.observations[0].epoch, 0);
    assert_eq!(trace.observations[0].member_count, 1);
    assert_eq!(
        trace.pending_resolutions,
        vec![PendingResolutionObservation {
            step_index: 1,
            client: "alice".into(),
            pending: "create".into(),
            resolution: "rolled_back".into(),
        }]
    );
}

#[tokio::test]
async fn definite_publish_failure_retracts_commit_before_local_rollback() {
    let mut spec = joined_scenario(
        "transported-commit-after-local-rollback/minimal/v1",
        "before",
        &["bob"],
    );
    spec.steps.extend([
        ScenarioStep::UpdateGroupData {
            client: "alice".into(),
            name: "after".into(),
            pending: "update".into(),
        },
        ScenarioStep::fail_publication("alice", "update"),
        ScenarioStep::DeliverAll,
        tick(&["bob"]),
        observe_exact(&["alice", "bob"]),
    ]);

    let report = run_scenario_report_with_outcomes(
        &spec,
        None,
        vec![
            alice_resolution(1, "create", "confirmed"),
            alice_resolution(5, "update", "rolled_back"),
            TraceExpectation::ClientsExactlyEquivalent {
                clients: vec!["alice".into(), "bob".into()],
            },
            TraceExpectation::NoPendingWork {
                clients: vec!["alice".into(), "bob".into()],
            },
        ],
    )
    .await
    .expect("definite-failure scenario reports");

    assert!(
        report.expectation_failures.is_empty(),
        "definite failure must leave no transported commit: {:?}",
        report.expectation_failures
    );
    let trace = report.observed_trace.as_ref().expect("observed trace");
    assert!(
        trace
            .observations
            .iter()
            .all(|observation| observation.epoch == 1),
        "both clients must remain at the pre-publish epoch"
    );
    let bob = trace
        .observations
        .iter()
        .find(|observation| observation.client == "bob")
        .expect("bob observation");
    assert!(
        bob.scenario_input_ledger.is_empty(),
        "bob must never observe the retracted commit"
    );
}

#[tokio::test]
async fn definite_publish_failure_retracts_commit_and_welcome() {
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice")).attach(&bus);
    let mut bob = ClientBuilder::new(pad32(b"bob")).attach(&bus);
    let mut carol = ClientBuilder::new(pad32(b"carol")).attach(&bus);
    join_group(
        "retract-invite-artifacts",
        &bus,
        &mut alice,
        &mut [&mut bob],
        vec![],
    )
    .await;

    let invite_pending = alice.invite(vec![carol.fresh_key_package().await]).await;
    assert_eq!(bus.queued_len(), 2, "invite commit and Welcome are queued");
    assert!(
        bus.delay_queued(0, "pending-welcome"),
        "hold the Welcome in the delayed set"
    );
    alice.fail(invite_pending).await;
    assert_eq!(
        bus.queued_len(),
        0,
        "definite failure must retract the complete publication"
    );
    assert!(
        !bus.release_delayed("pending-welcome"),
        "definite failure must retract delayed publication artifacts too"
    );
    bus.deliver_all();
    carol.tick().await;
    assert_eq!(alice.epoch(), EpochId(1));
    assert_eq!(alice.members().len(), 2);
}

#[tokio::test]
async fn publication_failure_rejects_artifact_that_already_reached_a_recipient() {
    let bus = TransportBus::ordered();
    let mut alice = ClientBuilder::new(pad32(b"alice")).attach(&bus);
    let mut bob = ClientBuilder::new(pad32(b"bob")).attach(&bus);
    join_group(
        "ambiguous-exposure-guard",
        &bus,
        &mut alice,
        &mut [&mut bob],
        vec![],
    )
    .await;

    let pending = alice.update_group_data("after").await;
    bus.deliver_all();
    bob.tick().await;
    let error = alice
        .try_fail(pending)
        .await
        .expect_err("mailbox exposure is not a definite failure");
    assert!(
        error.to_string().contains("reached a recipient mailbox"),
        "unexpected error: {error}"
    );

    alice.confirm(pending).await;
    assert_eq!(alice.epoch(), EpochId(2));
    assert_eq!(bob.epoch(), EpochId(2));
    assert_eq!(alice.group_name(), "after");
    assert_eq!(bob.group_name(), "after");
}

#[tokio::test]
async fn scenario_spec_supports_leave_and_clear_partition() {
    let mut spec = joined_scenario("leave-and-clear-partition/v1", "partition", &["bob"]);
    spec.steps.extend([
        ScenarioStep::SetPartition {
            allow: vec!["bob".into()],
        },
        send("bob", "bob:hidden"),
        ScenarioStep::DeliverAll,
        tick(&["alice"]),
        ScenarioStep::ClearPartition,
        send("bob", "bob:visible"),
        ScenarioStep::DeliverAll,
        tick(&["alice"]),
        ScenarioStep::Leave {
            client: "bob".into(),
        },
        ScenarioStep::DeliverAll,
        tick(&["alice"]),
        ScenarioStep::DeliverAll,
        tick(&["bob"]),
        observe(&["alice"]),
    ]);

    let trace = run_scenario_spec(&spec).await.expect("scenario runs");
    let alice = &trace.observations[0];

    assert_eq!(alice.client, "alice");
    assert_eq!(alice.member_count, 1);
    assert_eq!(alice.received_payloads, vec!["bob:visible"]);
}

#[tokio::test]
async fn scenario_spec_can_omit_semantically_selected_message() {
    let mut spec = joined_scenario("drop-queued/v1", "drop", &["bob"]);
    spec.steps.extend([
        send("bob", "bob:dropped"),
        ScenarioStep::OmitMessage {
            selector: application_selector("bob"),
        },
        ScenarioStep::DeliverAll,
        tick(&["alice"]),
        observe(&["alice"]),
    ]);

    let trace = run_scenario_spec(&spec).await.expect("scenario runs");

    assert_eq!(
        trace.observations[0].received_payloads,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn scenario_spec_can_duplicate_withhold_and_reorder_selected_messages() {
    let mut spec = joined_scenario("queue-faults/v1", "faults", &["bob", "carol"]);
    spec.steps.extend([
        send("bob", "bob:first"),
        send("carol", "carol:second"),
        ScenarioStep::DuplicateMessage {
            selector: application_selector("bob"),
        },
        ScenarioStep::WithholdMessage {
            selector: ScenarioMessageSelectorV2 {
                occurrence: 1,
                ..application_selector("bob")
            },
            label: "delayed-copy".into(),
        },
        ScenarioStep::ReorderMessages {
            order: vec![application_selector("carol"), application_selector("bob")],
        },
        ScenarioStep::DeliverAll,
        tick(&["alice"]),
        ScenarioStep::ReleaseWithheld {
            label: "delayed-copy".into(),
        },
        ScenarioStep::DeliverAll,
        tick(&["alice"]),
        observe_exact(&["alice"]),
    ]);

    let trace = run_scenario_spec(&spec).await.expect("scenario runs");

    assert_eq!(
        trace.observations[0].received_payloads,
        vec!["carol:second", "bob:first"]
    );
    let bob_message = trace.observations[0]
        .scenario_input_ledger
        .iter()
        .find(|entry| entry.payload == "bob:first")
        .expect("bob's logical message is tracked");
    assert_eq!(bob_message.ingest_attempts, 2);
    assert_eq!(bob_message.ingest_accepted, 1);
    assert_eq!(bob_message.delivered, 1);
    assert_eq!(bob_message.deduplicated, 1);
    assert!(!bob_message.pending);
}

#[tokio::test]
async fn exact_observation_ledgers_commit_proposal_and_application_dispositions() {
    let mut spec = joined_scenario("generalized-scenario-input-ledger/v1", "ledger", &["bob"]);
    spec.steps.extend([
        ScenarioStep::UpdateGroupData {
            client: "alice".into(),
            name: "ledger-updated".into(),
            pending: "rename".into(),
        },
        ScenarioStep::accept_publication("alice", "rename"),
        ScenarioStep::DeliverAll,
        tick(&["bob"]),
        send("alice", "ledger-message"),
        ScenarioStep::DeliverAll,
        tick(&["bob"]),
        ScenarioStep::Leave {
            client: "bob".into(),
        },
        ScenarioStep::DeliverAll,
        tick(&["alice"]),
        observe_exact(&["alice"]),
    ]);

    let trace = run_scenario_spec(&spec).await.expect("scenario runs");
    let ledger = &trace.observations[0].scenario_input_ledger;

    let commit = ledger
        .iter()
        .find(|entry| entry.scenario_id == "step-4:update_group_data")
        .expect("named commit input");
    assert_eq!(commit.kind, ScenarioInputKind::Commit);
    assert_eq!(commit.disposition, ScenarioInputDisposition::Accepted);

    let application = ledger
        .iter()
        .find(|entry| entry.scenario_id == "step-8:send_app_message")
        .expect("named application input");
    assert_eq!(application.kind, ScenarioInputKind::Application);
    assert_eq!(application.payload, "ledger-message");
    assert_eq!(application.disposition, ScenarioInputDisposition::Accepted);

    let proposal = ledger
        .iter()
        .find(|entry| entry.scenario_id == "step-11:leave")
        .expect("named proposal input");
    assert_eq!(proposal.kind, ScenarioInputKind::Proposal);
    assert!(
        matches!(
            proposal.disposition,
            ScenarioInputDisposition::Pending
                | ScenarioInputDisposition::Deferred
                | ScenarioInputDisposition::Accepted
        ),
        "the ledger must expose the proposal's current durable disposition: {proposal:?}"
    );
}

#[tokio::test]
async fn send_leave_family_records_seed_and_runs_generated_cases() {
    let cases = generate_send_leave_family(42, 3);

    assert_eq!(cases, generate_send_leave_family(42, 3));
    assert_eq!(cases.len(), 3);
    for (case_index, case) in cases.iter().enumerate() {
        assert_eq!(case.family_name, "send-leave/v1");
        assert_eq!(case.generator_version, "2");
        assert_eq!(case.seed, 42);
        assert_eq!(case.case_index, case_index as u64);
    }

    let json = serde_json::to_value(&cases[0]).expect("case serializes");
    assert_eq!(json["seed"], 42);
    assert_eq!(json["generator_version"], "2");

    for case in cases {
        assert!(
            case.scenario
                .steps
                .iter()
                .any(|step| matches!(step, ScenarioStep::ObserveExact { .. }))
        );
        assert!(case.expected_outcomes.iter().any(|expectation| matches!(
            expectation,
            TraceExpectation::ClientsExactlyEquivalent { .. }
        )));
        assert!(
            case.expected_outcomes
                .iter()
                .any(|expectation| matches!(expectation, TraceExpectation::NoPendingWork { .. }))
        );
        let report = run_generated_case_report(&case, None)
            .await
            .expect("strict send/leave case report runs");
        assert!(
            report.expectation_failures.is_empty(),
            "send/leave case {} failed strict expectations: {:?}",
            case.case_index,
            report.expectation_failures
        );
    }
}

/// The bounded convergence-pressure campaign generates a deterministic,
/// schedule-legal case per seed index, and every case carries the full shape
/// the campaign is defined by: a same-epoch commit race, application sends
/// issued inside the quiescence window, a committer restart taken
/// mid-resolution, a finite self-update/profile/admin tail, a bounded-queue
/// resource assertion, and an active decryptability probe placed before the
/// terminal `observe_exact`.
#[test]
fn bounded_convergence_pressure_family_generates_the_declared_campaign_shape() {
    let cases = generate_bounded_convergence_pressure_family(2026, 6);

    assert_eq!(cases, generate_bounded_convergence_pressure_family(2026, 6));
    assert_eq!(cases.len(), 6);
    for (case_index, case) in cases.iter().enumerate() {
        assert_eq!(case.family_name, "bounded-convergence-pressure/v1");
        assert_eq!(case.generator_version, "2");
        assert_eq!(case.seed, 2026);
        assert_eq!(case.case_index, case_index as u64);
        compile_scenario(&case.scenario)
            .unwrap_or_else(|error| panic!("{}: {error}", case.scenario.name));
    }

    for case in &cases {
        let steps = &case.scenario.steps;
        let position = |predicate: fn(&ScenarioStep) -> bool| {
            steps.iter().position(predicate).unwrap_or_else(|| {
                panic!("{} is missing a required campaign step", case.scenario.name)
            })
        };

        // A same-epoch rival race, both branches withheld until release.
        assert_eq!(
            steps
                .iter()
                .filter(|step| matches!(step, ScenarioStep::WithholdMessage { .. }))
                .count(),
            2,
            "{} must withhold both rival commits",
            case.scenario.name
        );
        // Application sends land after the rival branch is ingested, so they sit
        // inside the quiescence window the committers wait out.
        let window_open = position(|step| matches!(step, ScenarioStep::ReleaseWithheld { .. }));
        let first_send = position(|step| matches!(step, ScenarioStep::SendAppMessage { .. }));
        let restart = position(|step| matches!(step, ScenarioStep::RestartClient { .. }));
        assert!(
            window_open < first_send && first_send < restart,
            "{}: sends must open inside the window and precede the mid-resolution restart",
            case.scenario.name
        );
        // Finite pressure, never an unbounded stream.
        assert_eq!(
            steps
                .iter()
                .filter(|step| matches!(step, ScenarioStep::SelfUpdate { .. }))
                .count(),
            3,
            "{} must apply exactly the finite self-update budget",
            case.scenario.name
        );
        assert!(
            steps
                .iter()
                .any(|step| matches!(step, ScenarioStep::UpdateAdminPolicy { .. })),
            "{} must apply an admin-policy commit",
            case.scenario.name
        );
        // Bounded queue behavior, and the bounded-time claim carried by the
        // quiescence driver's own watchdog budget.
        let queue_bounds = steps.iter().enumerate().filter_map(|(i,step)| matches!(step,
            ScenarioStep::Assert { assertion: cgka_conformance_simulator::ScenarioAssertionV2::Resource {
                metric: cgka_conformance_simulator::ScenarioResourceMetric::ScenarioInputsPending,
                comparison: cgka_conformance_simulator::ScenarioComparison::LessThanOrEqual,
                value: 24,
            }}).then_some(i)).collect::<Vec<_>>();
        let admin_observation =
            position(|step| matches!(step, ScenarioStep::ObserveAdminPolicy { .. }));
        assert_eq!(
            queue_bounds,
            [restart + 2, admin_observation - 1],
            "{}",
            case.scenario.name
        );
        assert!(
            steps
                .iter()
                .any(|step| matches!(step, ScenarioStep::AwaitQuiescence { .. })),
            "{} must settle through the bounded quiescence driver",
            case.scenario.name
        );
        // The probe mutates, so it must precede the terminal exact observation.
        let probe =
            position(|step| matches!(step, ScenarioStep::ProbeBidirectionalDecryptability { .. }));
        let observe_exact = steps
            .iter()
            .rposition(|step| matches!(step, ScenarioStep::ObserveExact { .. }))
            .expect("the strict oracle appends a terminal exact observation");
        assert!(
            probe < observe_exact,
            "{}: the mutating probe must run before the terminal observe_exact",
            case.scenario.name
        );

        assert!(
            case.expected_outcomes.iter().any(|expectation| matches!(
                expectation,
                TraceExpectation::ClientsExactlyEquivalent { .. }
            )),
            "{} must pin exact canonical equivalence",
            case.scenario.name
        );
        assert!(
            case.expected_outcomes
                .iter()
                .any(|expectation| matches!(expectation, TraceExpectation::NoPendingWork { .. })),
            "{} must pin no-pending-work",
            case.scenario.name
        );
    }
}

/// Runnable acceptance gate for the unified fork-resolution route under
/// **finite** pressure. Every seed must reach quiescence with exact canonical
/// equivalence, active bidirectional decryptability, and a bounded input queue.
/// It deliberately claims nothing about progress under an unbounded
/// self-update stream.
///
/// This gate was ignored while the engine stranded application sends accepted
/// inside the convergence quiescence window (mdk#1472): a drain that ran
/// before the pass settled consumed the one-shot schedule edge, pass
/// completion never re-armed it, and once the re-arm existed the repeated
/// drain re-prepared the still-unconfirmed intent and double-published it.
/// The engine now re-arms the drain when a pass closes with queued intents
/// outstanding and skips intents that are already regenerated and awaiting
/// the host's confirm or retry.
#[tokio::test(flavor = "multi_thread")]
async fn bounded_convergence_pressure_family_settles_every_seeded_permutation() {
    for case in &generate_bounded_convergence_pressure_family(2026, 6) {
        let report = assert_strict_generated_case(case).await;
        let trace = report.observed_trace.unwrap();
        let sends: Vec<_> = case
            .scenario
            .steps
            .iter()
            .filter_map(|step| match step {
                ScenarioStep::SendAppMessage { sender, payload } => Some((sender, payload)),
                _ => None,
            })
            .collect();
        assert_eq!(sends.len(), 5);
        for client in &case.scenario.clients {
            let observation = trace
                .observations
                .iter()
                .rev()
                .find(|o| &o.client == client)
                .unwrap();
            for (sender, payload) in &sends {
                let entry = observation
                    .scenario_input_ledger
                    .iter()
                    .find(|e| e.kind == ScenarioInputKind::Application && &e.payload == *payload)
                    .expect("window application");
                if *sender == client {
                    assert_eq!(entry.published, 1, "{payload}");
                } else {
                    assert_eq!(entry.delivered, 1, "{client}: {payload}");
                    assert_eq!(entry.disposition, ScenarioInputDisposition::Delivered);
                    assert_eq!(
                        observation
                            .received_payloads
                            .iter()
                            .filter(|p| *p == *payload)
                            .count(),
                        1,
                        "{client}: {payload}, {:?}",
                        observation.received_payloads
                    );
                }
            }
        }
    }
}

fn assert_completed(case: &GeneratedScenarioCase, report: &ScenarioReport) {
    assert_eq!(
        report.step_log.len(),
        case.scenario.steps.len(),
        "{}: {:?}",
        case.scenario.name,
        report.step_log.last()
    );
    for step in &report.step_log {
        assert!(
            matches!(
                step.status,
                cgka_conformance_simulator::ScenarioStepStatus::Completed
            ),
            "{}: {step:?}",
            case.scenario.name
        );
    }
}

async fn assert_strict_generated_case(case: &GeneratedScenarioCase) -> ScenarioReport {
    let report = run_generated_case_report(case, None)
        .await
        .unwrap_or_else(|error| panic!("{}: {error}", case.scenario.name));
    assert!(
        report.expectation_failures.is_empty(),
        "{} expectation failures: {:#?}",
        case.scenario.name,
        report.expectation_failures
    );
    assert!(
        report.invariant_failures.is_empty(),
        "{} invariant failures: {:#?}",
        case.scenario.name,
        report.invariant_failures
    );
    assert_completed(case, &report);
    report
}

#[tokio::test]
async fn convergence_e2e_delivery_family_runs_generated_variants() {
    let cases = generate_convergence_e2e_delivery_family(99, 12);

    assert_eq!(cases, generate_convergence_e2e_delivery_family(99, 12));
    assert_eq!(cases.len(), 12);
    let steps = || cases.iter().flat_map(|case| &case.scenario.steps);
    assert!(
        steps().any(|step| matches!(step, ScenarioStep::DuplicateMessage { .. })),
        "generated cases should include duplicate-delivery variants"
    );
    assert!(
        steps().any(|step| matches!(step, ScenarioStep::WithholdMessage { .. })),
        "generated cases should include delayed-delivery variants"
    );
    assert!(
        steps().any(|step| matches!(step, ScenarioStep::ReorderMessages { .. })),
        "generated cases should include reordered-delivery variants"
    );

    let mut schedules = Vec::new();
    for (case_index, case) in cases.iter().enumerate() {
        assert_eq!(case.family_name, "convergence-e2e-delivery/v1");
        assert_eq!(case.generator_version, "2");
        assert_eq!(case.seed, 99);
        assert_eq!(case.case_index, case_index as u64);

        assert_eq!(
            *case,
            generate_convergence_e2e_delivery_case(99, case.case_index)
        );

        // Compare the entire input, including selectors and expectations.
        // Only the replay index and its two labels vary between repeats.
        let mut schedule = case.clone();
        schedule.case_index = 0;
        schedule.scenario.name.clear();
        let ScenarioStep::CreateGroup { name, .. } = &mut schedule.scenario.steps[0] else {
            panic!("expected founding group")
        };
        name.clear();
        if schedules.contains(&schedule) {
            continue;
        }
        schedules.push(schedule);

        let report = assert_strict_generated_case(case).await;
        assert_real_peeler_convergence_trace(
            &report.observed_trace.as_ref().expect("trace").observations,
        );
        assert!(
            !report.epoch_change_observations.is_empty(),
            "case {case_index} produced no epoch-change observations; steps={:?}",
            report.step_log,
        );
    }
    assert!(schedules.len() >= 6, "seed 99 lost a delivery schedule");
}

/// Runs independent generated chaos cases concurrently across the multi-thread
/// runtime's worker threads, applying `check` to each `(case, report)` pair.
///
/// Each chaos case is a self-contained, CPU-bound simulation, so the previous
/// serial `for … .await` loops left every core but one idle (the 24-case suite
/// ran for 8+ minutes on CI). Spawning one task per case bounds real
/// concurrency at the runtime's worker-thread count. A panic inside any case
/// (e.g. an expectation assertion) is re-raised with its original message and
/// backtrace preserved, so failures read exactly as they did when serial.
async fn for_each_chaos_case_concurrently(
    cases: impl Iterator<Item = GeneratedScenarioCase>,
    check: fn(&GeneratedScenarioCase, &ScenarioReport),
) {
    let mut handles = Vec::with_capacity(cases.size_hint().0);
    for case in cases {
        handles.push(tokio::spawn(async move {
            let report = run_generated_case_report(&case, None)
                .await
                .expect("generated chaos case report runs");
            check(&case, &report);
        }));
    }
    for handle in handles {
        if let Err(err) = handle.await {
            // Re-raise the case's panic so the test fails with the original
            // assertion message rather than an opaque JoinError.
            match err.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(_) => panic!("chaos case task was cancelled before completion"),
            }
        }
    }
}

fn without_strict_reliability_outcomes(mut case: GeneratedScenarioCase) -> GeneratedScenarioCase {
    case.expected_outcomes.retain(|expectation| {
        !matches!(
            expectation,
            TraceExpectation::ClientsExactlyEquivalent { .. }
                | TraceExpectation::NoPendingWork { .. }
        )
    });
    case
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_churn_family_generates_deterministic_arms_that_pass() {
    let cases = generate_admin_churn_family(123, 4);

    assert_eq!(cases, generate_admin_churn_family(123, 4));
    assert_eq!(cases.len(), 4);
    assert!(
        cases.iter().all(|case| !case.expected_outcomes.is_empty()),
        "admin-churn cases should carry semantic expectations"
    );
    assert!(cases[..3].iter().all(|case| {
        case.scenario
            .steps
            .iter()
            .any(|step| matches!(step, ScenarioStep::UpdateAdminPolicy { .. }))
    }));
    assert!(
        cases[2]
            .scenario
            .steps
            .iter()
            .any(|step| matches!(step, ScenarioStep::RestartClient { .. }))
    );
    assert!(
        cases[3]
            .scenario
            .steps
            .iter()
            .any(|step| matches!(step, ScenarioStep::InviteMembers { .. }))
    );
    assert!(
        cases[3]
            .scenario
            .steps
            .iter()
            .any(|step| matches!(step, ScenarioStep::Assert { .. })),
        "the latecomer arm carries pre-join mailbox-isolation zero-count assertions"
    );
    let pending_scope = |case: &GeneratedScenarioCase| {
        case.expected_outcomes
            .iter()
            .find_map(|expectation| match expectation {
                TraceExpectation::NoPendingWork { clients } => Some(clients.clone()),
                _ => None,
            })
            .expect("every admin-churn case carries a no-pending-work expectation")
    };
    for case in &cases[..3] {
        let mut expected_clients = case.scenario.clients.clone();
        expected_clients.sort();
        let mut scoped_clients = pending_scope(case);
        scoped_clients.sort();
        assert_eq!(
            scoped_clients, expected_clients,
            "non-latecomer arms keep the whole-roster pending-work oracle"
        );
    }
    assert_eq!(
        pending_scope(&cases[3]),
        vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()],
        "the latecomer arm scopes strict pending work to the founders"
    );
    assert!(
        cases[3].expected_outcomes.iter().any(|expectation| matches!(
            expectation,
            TraceExpectation::NoPendingWorkExceptRetainedJoinCommit { client } if client == "dave"
        )),
        "the latecomer arm pins the joiner to exactly its retained join commit"
    );

    for case in &cases {
        let report = run_generated_case_report(case, None)
            .await
            .expect("admin-churn case reports");
        assert!(
            report.expectation_failures.is_empty(),
            "case {} failed: {:?}",
            case.case_index,
            report.expectation_failures
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn convergence_chaos_family_generates_specs_with_semantic_expectations() {
    let cases = generate_convergence_chaos_family(123, 24);

    assert_eq!(cases, generate_convergence_chaos_family(123, 24));
    assert_eq!(cases.len(), 24);
    let steps = || cases.iter().flat_map(|case| &case.scenario.steps);
    assert!(
        cases.iter().all(|case| !case.expected_outcomes.is_empty()),
        "chaos cases should carry semantic expectations"
    );
    assert!(cases.iter().all(|case| {
        case.scenario
            .steps
            .iter()
            .any(|step| matches!(step, ScenarioStep::ObserveExact { .. }))
    }));
    assert!(cases.iter().all(|case| {
        case.expected_outcomes
            .iter()
            .any(|expectation| matches!(expectation, TraceExpectation::NoPendingWork { .. }))
    }));
    assert!(
        steps().any(|step| matches!(step, ScenarioStep::SetPartition { .. })),
        "chaos cases should include partition windows"
    );
    assert!(
        steps().any(|step| matches!(step, ScenarioStep::InviteMembers { .. })),
        "chaos cases should include invite races"
    );
    assert!(
        steps().any(|step| matches!(step, ScenarioStep::UpdateGroupData { .. })),
        "chaos cases should include group-data races"
    );
    assert!(
        steps().any(|step| matches!(
            step,
            ScenarioStep::AcknowledgeOutbound {
                outcome: SubjectOutboundOutcome::ReachedNoEndpoint,
                ..
            }
        )),
        "chaos cases should include publish rollback"
    );
    assert!(
        steps().any(|step| matches!(
            step,
            ScenarioStep::DuplicateMessage { .. }
                | ScenarioStep::WithholdMessage { .. }
                | ScenarioStep::ReorderMessages { .. }
        )),
        "chaos cases should include queue schedule faults"
    );
    assert!(
        cases.iter().any(|case| case.scenario.clients.len() >= 21),
        "chaos cases should include 20+ client groups"
    );
    let message_storm = |case: &GeneratedScenarioCase| {
        case.scenario
            .steps
            .iter()
            .filter(|step| matches!(step, ScenarioStep::SendAppMessage { .. }))
            .count()
            >= 20
    };
    let commit_storm = |case: &GeneratedScenarioCase| {
        case.scenario
            .steps
            .iter()
            .filter(|step| matches!(step, ScenarioStep::UpdateGroupData { .. }))
            .count()
            >= 4
    };
    assert!(
        cases.iter().any(message_storm),
        "chaos cases should include large message storms"
    );
    assert!(
        cases.iter().any(commit_storm),
        "chaos cases should include multi-committer storms"
    );
    assert!(
        cases.iter().any(|case| case.scenario.clients.len() >= 21
            && message_storm(case)
            && commit_storm(case)),
        "chaos cases should include 20+ client mixed message and commit storms"
    );
    assert!(
        steps().any(|step| matches!(step, ScenarioStep::RestartClient { .. })),
        "chaos cases should include restart/reopen between delivery and observation"
    );

    for (case_index, case) in cases.iter().enumerate() {
        let Some(ScenarioStep::ObserveExact { clients }) = case.scenario.steps.last() else {
            panic!("missing terminal exact observation")
        };
        assert!(!clients.is_empty());
        if clients.len() > 1 {
            assert!(case.expected_outcomes.iter().any(|e| matches!(e, TraceExpectation::ClientsExactlyEquivalent {clients: scope} if scope == clients)));
        }
        assert_eq!(case.family_name, "convergence-chaos/v1");
        assert_eq!(case.generator_version, "6");
        assert_eq!(case.seed, 123);
        assert_eq!(case.case_index, case_index as u64);
    }

    for_each_chaos_case_concurrently(cases.into_iter(), |case, report| {
        assert_completed(case, report);
        assert_eq!(report.expected_outcomes, case.expected_outcomes);
        assert!(
            report.expectation_failures.is_empty(),
            "case {} failed expectations: {:?}",
            case.case_index,
            report.expectation_failures
        );
        assert!(report.invariant_failures.is_empty());
        assert_eq!(report.scenario, case.scenario);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn convergence_chaos_family_seed_changes_scenarios() {
    // Regression for mdk#166: distinct seeds must produce distinct
    // chaos scenarios. Before the fix, every shape except the rollback case was
    // a pure function of case_index, so seeded batches silently re-ran the same
    // fixed scenarios and coverage did not grow with seeds.
    let seed_a = generate_convergence_chaos_family(1, 11);
    let seed_b = generate_convergence_chaos_family(2, 11);
    assert_eq!(seed_a.len(), 11);
    assert_eq!(seed_b.len(), 11);

    // The two queue-fault/storm shapes that consume the rng must differ between
    // seeds (rollback delivery schedule, message storm, partitioned storm,
    // commit storm, mixed storm). Check the seed-driven shapes specifically.
    let seed_driven_arms = [2usize, 6, 7, 8, 9];
    for arm in seed_driven_arms {
        assert_ne!(
            seed_a[arm].scenario, seed_b[arm].scenario,
            "chaos arm {arm} should differ across seeds",
        );
    }

    // Arm 2 (rollback queue faults) must vary a real behavioral dimension, not
    // just the app payload string: the seed-driven delivery schedule (the
    // semantic reorder schedule) must differ across seeds. This is the
    // regression guard for mdk#166's blocking review finding — before
    // the fix, arm 2's only rng use was a random u16 appended to a payload, so
    // normalizing the payload made both seeds' scenarios identical.
    fn reorder_order(case: &GeneratedScenarioCase) -> &[ScenarioMessageSelectorV2] {
        case.scenario
            .steps
            .iter()
            .find_map(|step| match step {
                ScenarioStep::ReorderMessages { order } => Some(order.as_slice()),
                _ => None,
            })
            .expect("rollback arm should carry a seed-driven semantic reorder step")
    }
    assert_ne!(
        reorder_order(&seed_a[2]),
        reorder_order(&seed_b[2]),
        "arm 2 rollback delivery schedule must vary with the seed, not just the payload string",
    );

    // Every seed-driven scenario must still satisfy its pinned expectations,
    // so the divergence reflects real behavior variation, not breakage.
    let seeded_cases = seed_a
        .into_iter()
        .chain(seed_b)
        .map(without_strict_reliability_outcomes);
    for_each_chaos_case_concurrently(seeded_cases, |case, report| {
        assert!(
            report.expectation_failures.is_empty(),
            "case {} (seed {}) failed expectations: {:?}",
            case.case_index,
            case.seed,
            report.expectation_failures
        );
        assert!(report.invariant_failures.is_empty());
    })
    .await;
}

#[tokio::test]
async fn convergence_chaos_rollback_fault_duplicates_post_rollback_app_message() {
    // Regression for mdk#163: the rollback arm must duplicate and delay
    // a Bob app message that Alice actually ticks. The definitely failed
    // group-data commit must already have been retracted from the bus.
    let cases = generate_convergence_chaos_family(123, 3);
    let case = &cases[2];

    let duplicate_selector = case
        .scenario
        .steps
        .iter()
        .find_map(|step| match step {
            ScenarioStep::DuplicateMessage { selector } => Some(selector),
            _ => None,
        })
        .expect("rollback arm should duplicate a queued message");
    assert_eq!(
        duplicate_selector.class,
        Some(ScenarioTransportClass::Application)
    );
    assert_eq!(duplicate_selector.occurrence, 0);

    let delayed_copy = case
        .scenario
        .steps
        .iter()
        .find_map(|step| match step {
            ScenarioStep::WithholdMessage { selector, label } => Some((selector, label.as_str())),
            _ => None,
        })
        .expect("rollback arm should delay the duplicate copy");
    assert_eq!(delayed_copy.0.action_id, duplicate_selector.action_id);
    assert_eq!(delayed_copy.0.occurrence, 1);
    assert_eq!(delayed_copy.1, "duplicate-app");

    let report = run_generated_case_report(case, None)
        .await
        .expect("rollback duplicate-app case reports");
    assert!(
        report.expectation_failures.is_empty(),
        "rollback duplicate-app expectations failed: {:?}",
        report.expectation_failures
    );
    assert!(report.invariant_failures.is_empty());

    let trace = report.observed_trace.as_ref().expect("trace");
    let alice = trace
        .observations
        .iter()
        .find(|observation| observation.client == "alice")
        .expect("alice observation");
    assert_eq!(
        alice.received_payloads.len(),
        6,
        "Alice should receive the six unique post-rollback app payloads; the released duplicate must not emit a seventh",
    );
}

#[tokio::test]
async fn sender_ratchet_policy_preserves_reordered_rollback_floods_past_openmls_default() {
    // Seed 2001 places generation 5 ahead of generation 0 in both instances
    // of the rollback-fault family. OpenMLS's unconfigured tolerance of 5
    // irreversibly dropped generation 0 when it arrived sixth; Marmot's pinned
    // tolerance must retain all six application messages.
    let cases = generate_convergence_chaos_family(2001, 14);
    for case_index in [2, 13] {
        let report = run_generated_case_report(&cases[case_index], None)
            .await
            .expect("sender-ratchet regression case reports");
        assert!(
            report.expectation_failures.is_empty(),
            "case {case_index} failed expectations: {:?}",
            report.expectation_failures
        );
        assert!(
            report.invariant_failures.is_empty(),
            "case {case_index} failed invariants: {:?}",
            report.invariant_failures
        );
    }
}

#[tokio::test]
async fn strict_chaos_boundary_retires_pre_join_opaque_resource_work() {
    let cases = generate_convergence_chaos_family(123, 5);

    for (index, context, reason) in [
        (
            2,
            "repaired rollback case reports",
            "definite publish rollback must retract transport artifacts before the strict drain",
        ),
        (
            4,
            "strict pre-join case reports",
            "pre-join opaque input must leave no pending resource work after the controlled deadline",
        ),
        (
            3,
            "strict self-remove case reports",
            "strict self-remove case must retire consumed proposal work",
        ),
    ] {
        let report = run_generated_case_report(&cases[index], None)
            .await
            .expect(context);
        assert!(
            report.expectation_failures.is_empty(),
            "{reason}: {:?}",
            report.expectation_failures
        );
    }
}

#[tokio::test]
async fn failing_generated_case_records_bounded_minimization_outcome() {
    let mut scenario = joined_scenario(
        "convergence-chaos/minimizer-smoke/v1",
        "minimizer",
        &["bob"],
    );
    scenario.steps.push(ScenarioStep::ClearEvents {
        clients: vec!["alice".into(), "bob".into()],
    });
    for index in 0..24 {
        scenario.steps.push(ScenarioStep::SendAppMessage {
            sender: "bob".into(),
            payload: format!("irrelevant storm message {index}"),
        });
    }
    scenario.steps.extend([
        ScenarioStep::DeliverAll,
        tick(&["alice"]),
        observe(&["alice"]),
    ]);
    let case = GeneratedScenarioCase {
        family_name: "convergence-chaos/v1".into(),
        generator_version: "1".into(),
        seed: 99,
        case_index: 0,
        workload_profile: None,
        subject: cgka_conformance_simulator::GeneratedSubjectKind::Engine,
        expected_outcomes: vec![TraceExpectation::ClientState {
            client: "alice".into(),
            epoch: 1,
            member_count: 99,
            received_payloads: None,
            added_members: None,
            removed_members: None,
        }],
        scenario,
    };

    let report = run_generated_case_report(&case, None)
        .await
        .expect("failing generated case still reports");

    assert_eq!(report.expectation_failures.len(), 1);
    let generated = report
        .metadata
        .generated
        .as_ref()
        .expect("failing generated case should record generated metadata");
    assert!(matches!(
        generated.minimization.status,
        cgka_conformance_simulator::GeneratedScenarioMinimizationStatus::Complete
            | cgka_conformance_simulator::GeneratedScenarioMinimizationStatus::BudgetExhausted
    ));
    assert!(generated.minimization.trials >= 1);
    if generated.minimization.status
        == cgka_conformance_simulator::GeneratedScenarioMinimizationStatus::Complete
    {
        assert!(generated.minimization.trials > 1);
    }
    let Some(minimized) = generated.minimized_case.as_ref() else {
        assert_eq!(
            generated.minimization.status,
            cgka_conformance_simulator::GeneratedScenarioMinimizationStatus::BudgetExhausted,
            "only budget exhaustion may omit a reduced case"
        );
        return;
    };
    assert!(
        minimized.steps.len() < case.scenario.steps.len(),
        "minimized case should remove irrelevant delivery noise"
    );
    if generated.minimization.status
        == cgka_conformance_simulator::GeneratedScenarioMinimizationStatus::Complete
    {
        assert!(
            minimized
                .steps
                .iter()
                .all(|step| !matches!(step, ScenarioStep::SendAppMessage { .. })),
            "a completed semantic reduction should remove all irrelevant application-message noise"
        );
    }
    let minimized_report =
        run_scenario_report_with_outcomes(minimized, None, case.expected_outcomes)
            .await
            .expect("minimized report runs");
    assert!(
        minimized_report
            .expectation_failures
            .iter()
            .any(|failure| failure.kind == "client_state_mismatch"),
        "minimized case should reproduce the failure"
    );
}

#[tokio::test]
async fn vector_fixture_report_records_semantic_expectation_failures() {
    let fixture = VectorFixture {
        scenario_name: "group-data-fork-recovery/v1".into(),
        vector_version: "1".into(),
        conformance_version: env!("CARGO_PKG_VERSION").into(),
        seed: None,
        application_profile: None,
        scenario: group_data_fork_recovery_spec(),
        expected_trace: None,
        expected_outcomes: vec![TraceExpectation::ClientState {
            client: "bob".into(),
            epoch: 99,
            member_count: 2,
            received_payloads: Some(vec![]),
            added_members: None,
            removed_members: None,
        }],
    };

    let report = run_vector_fixture_report(&fixture)
        .await
        .expect("fixture report runs");

    assert_eq!(report.expected_outcomes, fixture.expected_outcomes);
    assert_eq!(report.expectation_failures.len(), 1);
    assert_eq!(report.expectation_failures[0].kind, "client_state_mismatch");
    assert_eq!(report.invariant_failures[0].kind, "client_state_mismatch");

    let json = serde_json::to_value(&report).expect("report serializes");
    assert_eq!(
        json["metadata"]["fixture"]["scenario_name"],
        "group-data-fork-recovery/v1"
    );
    assert_eq!(
        json["expectation_failures"][0]["kind"],
        "client_state_mismatch"
    );
    assert!(json["expectation_failures"][0]["expected"].is_object());
    assert!(json["expectation_failures"][0]["actual"].is_object());
}

fn group_data_fork_recovery_spec() -> ScenarioSpec {
    let mut spec = joined_scenario("group-data-fork-recovery/v1", "fork", &["bob"]);
    spec.steps.extend([
        ScenarioStep::ClearEvents {
            clients: vec!["alice".into(), "bob".into()],
        },
        ScenarioStep::UpdateGroupData {
            client: "alice".into(),
            name: "alice branch".into(),
            pending: "alice-update".into(),
        },
        ScenarioStep::UpdateGroupData {
            client: "bob".into(),
            name: "bob branch".into(),
            pending: "bob-update".into(),
        },
        ScenarioStep::accept_publication("alice", "alice-update"),
        ScenarioStep::accept_publication("bob", "bob-update"),
        ScenarioStep::DeliverAll,
        tick(&["alice", "bob"]),
        observe(&["alice", "bob"]),
    ]);
    spec
}

#[tokio::test]
async fn scenario_report_records_mismatch_as_invariant_failure() {
    let mut spec = joined_scenario("report-mismatch/v1", "report-mismatch", &["bob"]);
    spec.steps.push(observe(&["alice"]));
    let expected = observation_trace(&spec.name, vec![]);

    let report = run_scenario_report(&spec, Some(expected))
        .await
        .expect("scenario reports");

    assert_eq!(report.invariant_failures.len(), 1);
    assert_eq!(report.invariant_failures[0].kind, "trace_mismatch");
}

#[tokio::test]
async fn refused_leave_releases_named_scenario_input_reservation() {
    // A refused leave must release the id reserved by
    // name_next_scenario_input; otherwise the next named action panics on the
    // unconsumed-id assertion or inherits the failed leave's id.
    let bus = TransportBus::ordered();
    let [mut alice, mut bob] = self_remove_clients(&bus, ["alice", "bob"]);

    join_group("leave-refusal", &bus, &mut alice, &mut [&mut bob], vec![]).await;

    // Alice is the sole admin, so the engine refuses her SelfRemove.
    alice.name_next_scenario_input("refused-leave");
    alice
        .leave()
        .await
        .expect_err("sole admin self-remove must be refused");

    // Naming the next action must not trip the unconsumed-id assertion, and
    // the app send consumes the fresh reservation (proven by naming again).
    alice.name_next_scenario_input("post-refusal-app");
    alice.send_app(b"still alive".to_vec()).await;
    alice.name_next_scenario_input("post-refusal-consumed");
    alice.send_app(b"second".to_vec()).await;
}

#[tokio::test]
async fn add_then_self_remove_via_harness() {
    // Alice creates with Bob and Carol; Bob, a non-admin, leaves; remaining
    // members may both publish SelfRemove-only commits, and convergence handles
    // the same-epoch race.
    let bus = TransportBus::ordered();
    let [mut alice, mut bob, mut carol] = self_remove_clients(&bus, ["alice", "bob", "carol"]);

    join_group(
        "leave-test",
        &bus,
        &mut alice,
        &mut [&mut bob, &mut carol],
        vec![],
    )
    .await;

    // Bob (non-admin) leaves.
    bob.leave().await.expect("leave");
    bus.deliver_all();
    let alice_proposal_outcomes = alice.tick().await; // ingests proposal + auto-commits
    let carol_proposal_outcomes = carol.tick().await; // same: no deterministic election
    assert!(
        alice_proposal_outcomes.iter().all(Result::is_ok),
        "alice proposal outcomes: {alice_proposal_outcomes:?}"
    );
    assert!(
        carol_proposal_outcomes.iter().all(Result::is_ok),
        "carol proposal outcomes: {carol_proposal_outcomes:?}"
    );

    assert_eq!(alice_proposal_outcomes.len(), 1);
    assert_eq!(carol_proposal_outcomes.len(), 1);
    assert_eq!(alice.pending_publication_refs().len(), 1);
    assert_eq!(carol.pending_publication_refs().len(), 1);
    assert_eq!(bus.queued_len(), 2);

    alice.confirm(alice.pending_publication_refs()[0]).await;
    carol.confirm(carol.pending_publication_refs()[0]).await;
    // Both SelfRemove-only commits go onto the bus. Competing same-epoch
    // commits are expected; convergence chooses the canonical one.
    bus.deliver_all();
    let bob_outcomes = bob.tick().await; // ingests alice's commit
    let alice_outcomes = alice.tick().await;
    let carol_outcomes = carol.tick().await;

    assert!(
        alice_outcomes.iter().all(Result::is_ok),
        "alice outcomes: {alice_outcomes:?}"
    );
    assert_eq!(alice.epoch().0, 2);
    assert_eq!(alice.members().len(), 2);
    assert_eq!(bob.epoch().0, 2, "bob outcomes: {bob_outcomes:?}");
    assert_eq!(bob_outcomes.len(), 2);
    assert!(bob_outcomes.iter().all(Result::is_ok), "{bob_outcomes:?}");
    assert_eq!(alice_outcomes.len(), 1);
    assert_eq!(carol_outcomes.len(), 1);
    assert_eq!(carol.epoch().0, 2);
    assert_eq!(alice.canonical_group_snapshot().epoch, 2);
    assert_eq!(
        alice.canonical_group_snapshot(),
        carol.canonical_group_snapshot()
    );
    assert!(!alice.members().iter().any(|m| m.id == bob.member_id()));
    assert!(
        carol_outcomes.iter().all(Result::is_ok),
        "carol outcomes: {carol_outcomes:?}"
    );
}

#[tokio::test]
async fn deliberate_fork_via_harness() {
    // Alice and Bob each invite concurrently at the same epoch. The bus
    // partition keeps each side from seeing the other's commit until both
    // have committed locally. When the partition lifts, fork recovery rolls
    // both clients onto the same deterministic winner.
    let bus = TransportBus::ordered();
    let [mut alice, mut bob, mut david, mut eve] =
        self_remove_clients(&bus, ["alice", "bob", "david", "eve"]);

    let admins = vec![bob.member_id()];
    join_group("fork", &bus, &mut alice, &mut [&mut bob], admins).await;

    // Partition: drop everything queued so far (already delivered above)
    // and prevent David's & Eve's mailboxes from seeing the concurrent
    // commits — keeps the test focused on alice + bob's view.
    let alice_id = alice.bus_id;
    let bob_id = bob.bus_id;
    bus.set_partition(Some(vec![alice_id, bob_id]));

    // Both confirm so they're in Stable{2} (not PendingPublish — otherwise
    // can_ingest=false and inbound would short-circuit before fork detection).
    race_invites(&mut alice, &mut bob, &mut david, &mut eve).await;

    // Now deliver the cross-traffic. The lower transport ordering key wins;
    // the peer on the losing branch rolls back and applies that same winner.
    bus.deliver_all();
    let alice_outcomes = alice.tick().await;
    let bob_outcomes = bob.tick().await;

    let alice_forked = alice_outcomes
        .iter()
        .any(|o| matches!(o, Err(cgka_traits::EngineError::ForkedEpoch { .. })));
    let bob_forked = bob_outcomes
        .iter()
        .any(|o| matches!(o, Err(cgka_traits::EngineError::ForkedEpoch { .. })));
    assert!(
        !alice_forked,
        "alice should recover; got {alice_outcomes:?}"
    );
    assert!(!bob_forked, "bob should recover; got {bob_outcomes:?}");
    assert_eq!(alice.epoch().0, 2);
    assert_eq!(bob.epoch().0, 2);

    let alice_members = alice.members();
    let bob_members = bob.members();
    assert_eq!(
        alice_members, bob_members,
        "alice outcomes: {alice_outcomes:?}; bob outcomes: {bob_outcomes:?}"
    );
    let has_david = alice_members.iter().any(|m| m.id == david.member_id());
    let has_eve = alice_members.iter().any(|m| m.id == eve.member_id());
    assert_ne!(has_david, has_eve);
}

#[tokio::test]
async fn convergence_e2e_from_peeler_ingest_to_group_events() {
    let bus = TransportBus::ordered();
    let [mut alice, mut bob, mut carol, mut frank, mut david, mut eve] =
        self_remove_clients(&bus, ["alice", "bob", "carol", "frank", "david", "eve"]);

    let admins = vec![bob.member_id()];
    join_group(
        "convergence-e2e",
        &bus,
        &mut alice,
        &mut [&mut bob, &mut carol, &mut frank],
        admins,
    )
    .await;
    for client in [&mut alice, &mut bob, &mut carol, &mut frank] {
        client.drain_events();
    }

    race_invites(&mut alice, &mut bob, &mut david, &mut eve).await;
    alice
        .send_app_capture(b"alice branch payload".to_vec())
        .await;
    bob.send_app_capture(b"bob branch payload".to_vec()).await;

    let queued_messages = openmls_projection_messages(&carol, bus.queued_messages()).await;
    let commit_messages: Vec<_> = queued_messages
        .iter()
        .filter(|message| {
            project_mls_message(&message.payload)
                .is_ok_and(|projection| projection.kind == OpenMlsContentKind::Commit)
        })
        .collect();
    assert_eq!(
        commit_messages.len(),
        2,
        "expected exactly the two competing invite commits in the bus queue"
    );
    // Both competing commits are privileged admin invites, so the authenticated
    // committer identity selects the branch before the digest fallback.
    let (expected_member, losing_member, expected_payload, losing_payload) =
        if alice.member_id().as_slice() < bob.member_id().as_slice() {
            (
                david.member_id(),
                eve.member_id(),
                b"alice branch payload".as_slice(),
                b"bob branch payload".as_slice(),
            )
        } else {
            (
                eve.member_id(),
                david.member_id(),
                b"bob branch payload".as_slice(),
                b"alice branch payload".as_slice(),
            )
        };

    bus.deliver_all();
    let carol_outcomes = carol.tick().await;
    let frank_outcomes = frank.tick().await;
    assert_tick_reached_convergence("carol", &carol_outcomes);
    assert_tick_reached_convergence("frank", &frank_outcomes);
    for (name, client) in [("carol", &mut carol), ("frank", &mut frank)] {
        assert_canonical_scenario_input_ledger(
            name,
            &client.scenario_input_ledger(),
            expected_payload,
            losing_payload,
        );
    }
    for (name, client) in [("carol", &mut carol), ("frank", &mut frank)] {
        assert_canonical_application_event(
            name,
            client.drain_events(),
            expected_payload,
            losing_payload,
        );
    }
    assert_eq!(carol.epoch(), EpochId(2));
    assert_eq!(frank.epoch(), EpochId(2));
    for (name, members) in [("carol", carol.members()), ("frank", frank.members())] {
        assert!(
            members.iter().any(|member| member.id == expected_member),
            "{name} should contain the selected branch invitee"
        );
        assert!(
            !members.iter().any(|member| member.id == losing_member),
            "{name} should not contain the losing branch invitee"
        );
    }

    // The losing branch leaves nothing behind. Its transport object is peeled
    // under its own branch state, adjudicated, and resolved, so both observers
    // end the schedule fully quiescent.
    let settled_trace = observation_trace(
        "convergence-e2e/settled-losing-transport",
        vec![
            observe_client_exact("carol", &mut carol),
            observe_client_exact("frank", &mut frank),
        ],
    );
    for observation in &settled_trace.observations {
        let pending = observation
            .pending_work
            .as_ref()
            .expect("exact pending snapshot");
        assert_eq!(
            pending.engine.stored_transport_deferred_messages, 0,
            "{} should retain no unpeeled transport object: {pending:#?}",
            observation.client
        );
        assert_eq!(
            pending.scenario_inputs_pending, 0,
            "{} should leave no unresolved scenario input: {pending:#?}",
            observation.client
        );
    }
    let failures = check_pending(&settled_trace, &["carol", "frank"]);
    assert!(
        failures.is_empty(),
        "both observers should reach quiescence: {failures:#?}"
    );
}

#[tokio::test]
async fn scenario_report_records_convergence_e2e_group_events() {
    // Seed 99, generator 2. Keep the FIFO control and replay the reverse
    // schedule, where both application witnesses arrive before the commits.
    for (index, reversed) in [(2, false), (1, true)] {
        let mut spec = generate_convergence_e2e_delivery_case(99, index).scenario;
        spec.name = "convergence-e2e-group-events/v1".into();
        // Stop at the observers. The family tail drains the founders and
        // adds unrelated events to the flattened report.
        let checkpoint = spec
            .steps
            .iter()
            .position(|step| matches!(step, ScenarioStep::Observe { .. }))
            .expect("observer checkpoint");
        spec.steps.truncate(checkpoint);
        assert!(matches!(spec.steps.pop(), Some(ScenarioStep::Tick { .. })));
        assert!(matches!(spec.steps.pop(), Some(ScenarioStep::DeliverAll)));
        if reversed {
            let Some(ScenarioStep::ReorderMessages { order }) = spec.steps.last() else {
                panic!("expected application-first delivery")
            };
            assert_eq!(order.len(), 8);
            assert!(
                order[..2]
                    .iter()
                    .all(|selector| selector.class == Some(ScenarioTransportClass::Application))
            );
        } else {
            assert!(matches!(
                spec.steps.last(),
                Some(ScenarioStep::SendAppMessage { .. })
            ));
        }

        let observers = &["carol", "frank"];
        spec.steps.extend([
            ScenarioStep::DeliverAll,
            ScenarioStep::AdvanceTime { delta_ms: 0 },
            tick(observers),
            observe(observers),
            ScenarioStep::AdvanceTime { delta_ms: 1_000 },
            tick(observers),
            observe(observers),
        ]);
        let report = run_scenario_report(&spec, None)
            .await
            .expect("scenario reports");
        assert!(
            report.invariant_failures.is_empty(),
            "case {index}: {:?}",
            report.invariant_failures
        );
        let trace = report.observed_trace.as_ref().expect("trace");
        let (open, settled) = trace.observations.split_at(2);
        for observer in open {
            assert_eq!(observer.epoch, 1);
            assert!(observer.received_payloads.is_empty());
            assert!(observer.epoch_changes.is_empty());
            assert!(observer.added_members.is_empty());
            assert!(observer.removed_members.is_empty());
            assert!(observer.withdrawn_added_members.is_empty());
        }
        assert_eq!(settled.len(), 2);
        assert_real_peeler_convergence_trace(settled);
        assert_eq!(
            report
                .epoch_change_observations
                .iter()
                .map(|event| (event.client.as_str(), event.from, event.to))
                .collect::<Vec<_>>(),
            [("carol", 1, 3), ("frank", 1, 3)]
        );
        // Bob's payload was parked, never shown, so neither observer can retract it.
        assert!(report.app_invalidation_observations.is_empty());
        assert!(
            report
                .step_log
                .iter()
                .any(|entry| entry.step_type == "clear_events")
        );
    }
}

#[tokio::test]
async fn canonical_vector_fixtures_match_generated_traces() {
    // Exact traces remain useful when the observable output is naturally
    // stable. Fork-recovery fixtures use semantic expectations because commit
    // digest bytes come from randomized MLS envelopes.
    let vectors = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors");
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../vectors/manifest.v1.json")).unwrap();
    let mut inventory = manifest["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["kind"] == "scenario_vector")
        .map(|entry| vectors.join(entry["artifact"].as_str().unwrap()))
        .collect::<Vec<_>>();
    assert!(!inventory.is_empty());
    inventory.sort();
    let mut fixtures = std::fs::read_dir(&vectors)
        .expect("vectors dir exists")
        .map(|entry| entry.expect("vector entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".v1.json") && name != "manifest.v1.json")
        })
        .collect::<Vec<_>>();
    fixtures.extend(
        std::fs::read_dir(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/incidents"),
        )
        .expect("incident vectors dir exists")
        .map(|entry| entry.expect("incident vector entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".v1.json"))
        }),
    );
    fixtures.sort();
    assert_eq!(fixtures, inventory);

    for path in fixtures {
        let fixture_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("fixture file name");
        let fixture: VectorFixture =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("fixture contents"))
                .unwrap_or_else(|e| panic!("{fixture_name} parses: {e}"));
        let report = run_vector_fixture_report(&fixture)
            .await
            .expect("fixture scenario runs");
        assert!(
            report.step_log.iter().all(|step| !matches!(
                step.status,
                cgka_conformance_simulator::ScenarioStepStatus::Failed { .. }
            )),
            "fixture {fixture_name} failed before observation: {:#?}",
            report
                .step_log
                .iter()
                .filter(|step| matches!(
                    step.status,
                    cgka_conformance_simulator::ScenarioStepStatus::Failed { .. }
                ))
                .collect::<Vec<_>>()
        );
        assert!(
            report.oracle.weak_oracle_warnings.is_empty(),
            "fixture {fixture_name} failed strict oracle coverage: {:#?}",
            report.oracle.weak_oracle_warnings
        );
        assert!(
            report.oracle.missing_observed_behaviors.is_empty(),
            "fixture {fixture_name} missed observed oracle behaviors: {:#?}",
            report.oracle.missing_observed_behaviors
        );
        let observed_trace = report
            .observed_trace
            .expect("successful fixture report has an observed trace");
        assert_vector_fixture_matches(fixture_name, &fixture, observed_trace);
    }
}

fn assert_canonical_scenario_input_ledger(
    client: &str,
    ledger: &[ScenarioInputLedgerEntry],
    expected_payload: &[u8],
    losing_payload: &[u8],
) {
    let expected_payload = String::from_utf8_lossy(expected_payload);
    let losing_payload = String::from_utf8_lossy(losing_payload);
    let expected = ledger
        .iter()
        .find(|entry| entry.payload == expected_payload)
        .unwrap_or_else(|| panic!("{client} missing selected logical message: {ledger:#?}"));
    let losing = ledger
        .iter()
        .find(|entry| entry.payload == losing_payload)
        .unwrap_or_else(|| panic!("{client} missing losing logical message: {ledger:#?}"));

    assert_eq!(
        expected.delivered, 1,
        "{client} must deliver the selected branch exactly once: {ledger:#?}"
    );
    assert_eq!(
        losing.delivered, 0,
        "{client} must not project losing-branch application output: {ledger:#?}"
    );
    // A losing-branch payload has exactly two legitimate fates: a
    // `losing_branch` withdrawal when no branch it decrypts on can be revisited
    // any more, or no verdict at all while convergence keeps it parked for a
    // branch a later pass can still adopt. Anything else — expired, rejected,
    // stale, ignored — means the harness lost the message for the wrong reason.
    // (Parking itself is not distinguishable here: the ledger resolves the raw
    // transport alias first, and that wrapper is retired as soon as the peeled
    // copy enters convergence. The app-visible half is pinned by
    // `assert_canonical_application_event`, the parked state itself by
    // `cgka-engine`'s `a_reorg_delivers_the_application_that_rode_the_revived_branch`.)
    assert!(
        losing
            .invalidated
            .iter()
            .all(|reason| reason == "losing_branch"),
        "{client} may only withdraw losing output for losing-branch selection: {ledger:#?}"
    );
    assert!(
        !matches!(
            losing.disposition,
            ScenarioInputDisposition::Expired
                | ScenarioInputDisposition::Rejected
                | ScenarioInputDisposition::Stale
                | ScenarioInputDisposition::Ignored
                | ScenarioInputDisposition::ResourceRefused
        ),
        "{client} must not lose the losing-branch payload to an unrelated verdict: {ledger:#?}"
    );
}

fn assert_tick_reached_convergence(
    client: &str,
    outcomes: &[Result<cgka_traits::ingest::IngestOutcome, cgka_traits::EngineError>],
) {
    assert!(
        outcomes.iter().all(Result::is_ok),
        "{client} should not hit ingest errors: {outcomes:?}"
    );
    assert!(
        outcomes.iter().any(|outcome| {
            matches!(
                outcome,
                Ok(cgka_traits::ingest::IngestOutcome::Buffered { .. })
            )
        }),
        "{client} should have buffered convergence input from peeler ingest: {outcomes:?}"
    );
}

/// Pins this client's application timeline across branch selection: exactly the
/// selected branch's payload reaches the application, it is never taken back,
/// and the rival branch's payload is neither delivered nor retracted.
///
/// Branch-relative peel makes the rival branch's traffic decryptable under that
/// branch's own state, so the losing payload is decrypted and adjudicated
/// instead of sitting undecryptable — and because that branch is still inside
/// the rewind horizon, the adjudication is a park, not a withdrawal. A
/// retraction here would announce the loss of a payload the application was
/// never shown, and would strand it if the fork later healed the other way.
fn assert_canonical_application_event(
    client: &str,
    events: Vec<GroupEvent>,
    expected_payload: &[u8],
    losing_payload: &[u8],
) {
    let delivered: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            GroupEvent::MessageReceived {
                message_id,
                payload,
                ..
            } => Some((
                message_id,
                cgka_conformance_simulator::client::decode_harness_app_payload(payload),
            )),
            _ => None,
        })
        .collect();
    let retractions: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            GroupEvent::AppMessageInvalidated { message_id, .. } => Some(message_id),
            _ => None,
        })
        .collect();

    let received_payloads: Vec<&[u8]> = delivered
        .iter()
        .map(|(_, payload)| payload.as_slice())
        .collect();
    assert_eq!(
        received_payloads,
        [expected_payload],
        "{client} should receive exactly the selected branch payload: {events:?}"
    );
    assert!(
        !received_payloads.contains(&losing_payload),
        "{client} should not receive losing branch payload: {events:?}"
    );
    // A payload the application was shown and then lost is a failure here,
    // retracted or not: on this schedule the selected branch is the only one
    // that ever reaches delivery, so its delivery must stand. A schedule that
    // legitimately delivers the rival branch first trips this by design.
    for (message_id, _) in &delivered {
        assert!(
            !retractions.iter().any(|retracted| retracted == message_id),
            "{client} retracted a payload it had already delivered: {events:?}"
        );
    }
    // The rival branch forks inside the rewind horizon, so convergence parks
    // its payload for a later pass instead of retracting a payload this client
    // was never shown. Any retraction that does appear may only be a
    // losing-branch one.
    assert_eq!(
        retractions.len(),
        0,
        "{client} must not retract a payload it never delivered: {events:?}"
    );
    assert!(
        events.iter().any(|event| {
            matches!(
                event,
                GroupEvent::EpochChanged {
                    from: EpochId(1),
                    to: EpochId(2),
                    ..
                }
            )
        }),
        "{client} should observe the canonical epoch transition: {events:?}"
    );
}

/// Pins the settled branch every legacy observation in the convergence-E2E
/// shape must report: alice's branch carries two invites to bob's one, so
/// depth decides it for every observer that has been handed both.
fn assert_real_peeler_convergence_trace(observations: &[ClientObservation]) {
    // The settle tail observes the founders with `observe_client_exact` after
    // canonical branch selection; those snapshots must agree with each other,
    // and the family's own `clients_exactly_equivalent` expectation carries
    // the exact claim. The branch-shape checks below apply to the legacy
    // observations only.
    let mut settled = observations
        .iter()
        .filter(|observation| observation.canonical_state.is_some());
    if let Some(first) = settled.next() {
        for observation in settled {
            assert_eq!(observation.epoch, first.epoch);
            assert_eq!(observation.member_count, first.member_count);
        }
    }
    for observation in observations {
        if observation.canonical_state.is_some() {
            continue;
        }
        // Every observer here has been handed both branches and ticked, so it
        // has settled on the deeper one: alice's two invites, epoch 3, and her
        // payload as the only application output.
        assert_eq!(
            observation.received_payloads,
            vec!["alice canonical payload"],
            "{observation:?}"
        );
        assert_eq!(observation.epoch, 3, "{observation:?}");
        assert_eq!(observation.member_count, 6, "{observation:?}");
        // Contested deferred peeling recovers Alice's epoch-2->3 commit and
        // app witness before the pass converges, so observers jump directly to
        // epoch 3 in one pass instead of taking a blind 1->2 hop first.
        assert_eq!(
            observation.epoch_changes,
            vec![EpochChangeObservation { from: 1, to: 3 }],
            "{observation:?}"
        );
        // No intermediate losing branch is adopted when both branches and
        // deferred witnesses arrive together, so neither observer adds or
        // withdraws Bob's branch members ("eve").
        assert!(observation.removed_members.is_empty(), "{observation:?}");
        assert!(
            observation.withdrawn_added_members.is_empty(),
            "{observation:?}"
        );
        assert_eq!(
            observation.added_members,
            vec!["david", "grace"],
            "{observation:?}"
        );
        // The rival branch forks inside the rewind horizon, so it stays
        // adoptable and its payload is parked with its commits. Retracting a
        // payload this client was never shown would announce a withdrawal of
        // nothing, and would strand the payload if the fork later heals the
        // other way.
        assert_eq!(observation.app_invalidations, vec![], "{observation:?}");
    }
}

fn assert_vector_fixture_matches(
    fixture_name: &str,
    fixture: &VectorFixture,
    observed_trace: ScenarioTrace,
) {
    assert_eq!(
        fixture.conformance_version,
        env!("CARGO_PKG_VERSION"),
        "fixture {fixture_name} has stale conformance_version"
    );
    assert_eq!(
        fixture.scenario_name, fixture.scenario.name,
        "fixture {fixture_name} metadata scenario_name must match scenario.name"
    );
    if let Some(expected_trace) = &fixture.expected_trace {
        assert_eq!(
            fixture.scenario_name, expected_trace.name,
            "fixture {fixture_name} metadata scenario_name must match expected_trace.name"
        );
    }
    assert!(
        fixture.expected_trace.is_some() || !fixture.expected_outcomes.is_empty(),
        "fixture {fixture_name} must define an exact expected_trace or semantic expected_outcomes"
    );
    let mismatches = fixture.compare_observed_trace(&observed_trace);
    assert!(
        mismatches.is_empty(),
        "fixture {fixture_name} mismatch\nseed: {:?}\nmismatches:\n{:#?}\nobserved trace:\n{}",
        fixture.seed,
        mismatches,
        serde_json::to_string_pretty(&observed_trace).expect("observed trace JSON"),
    );
}

#[tokio::test]
async fn welcome_before_commit_rejects_commit_echo_cleanly_via_harness() {
    // With the real Nostr outer group envelope, a newly invited member joins
    // via the NIP-59 welcome and cannot decrypt the pre-join group wrapper
    // around the invite commit. The important behavior is fail-closed stale
    // handling, not a hard ingest error.
    let bus = TransportBus::ordered();
    let [mut alice, mut bob, mut carol] = self_remove_clients(&bus, ["alice", "bob", "carol"]);

    join_group("wbc", &bus, &mut alice, &mut [&mut bob], vec![]).await;

    let carol_kp = carol.fresh_key_package().await;
    let invite_pending = alice.invite(vec![carol_kp]).await;
    alice.confirm(invite_pending).await;

    // Both arrive in the same delivery. Carol processes the welcome, then
    // treats the group-message echo as transport-deferred because the
    // outer wrapper was encrypted for the pre-join epoch.
    bus.deliver_all();
    let outcomes = carol.tick().await;
    let saw_welcome = outcomes
        .iter()
        .any(|o| matches!(o, Ok(cgka_traits::ingest::IngestOutcome::Processed)));
    let saw_transport_deferred = outcomes.iter().any(|o| {
        matches!(
            o,
            Ok(cgka_traits::ingest::IngestOutcome::TransportDeferred { .. })
        )
    });
    assert!(
        saw_welcome,
        "expected welcome to be processed: {outcomes:?}"
    );
    assert!(
        saw_transport_deferred,
        "expected transport-deferred commit echo: {outcomes:?}"
    );
}

/// End-to-end #1176 coverage through the production-shaped Nostr wrapper. A
/// seven-member observer misses one epoch advance, retains 47 future-epoch
/// applications, and must durably queue its own send without emitting wire.
/// Restart preserves both work sets; the missing commit then unlocks the
/// complete backlog and regenerates the queued send.
#[tokio::test]
async fn seven_member_future_epoch_backlog_queues_send_and_regenerates_after_restart() {
    let bus = TransportBus::ordered();
    let [mut alice, mut observer] = self_remove_clients(&bus, ["alice", "observer"]);
    let mut additional = std::array::from_fn::<_, 5, _>(|index| {
        self_remove_client(&format!("member-{index}")).attach(&bus)
    });

    let mut key_packages = vec![observer.fresh_key_package().await];
    for client in &mut additional {
        key_packages.push(client.fresh_key_package().await);
    }
    let (_group_id, pending) = alice
        .create_group("foreground-deferred-budget", key_packages, vec![])
        .await;
    alice.confirm(pending).await;
    bus.deliver_all();
    observer.tick().await;
    assert_eq!(observer.members().len(), 7);

    let epoch_advance = alice.self_update().await;
    alice.confirm(epoch_advance).await;
    for index in 0..47 {
        alice
            .send_app(format!("future-epoch-application-{index}").into_bytes())
            .await;
    }
    assert_eq!(bus.queued_len(), 48, "one commit plus 47 applications");
    assert!(bus.delay_queued(0, "missing-epoch-advance"));
    bus.deliver_all();

    let outcomes = observer.tick_ingest_only().await;
    assert_eq!(outcomes.len(), 47);
    assert!(
        outcomes
            .iter()
            .all(|outcome| matches!(outcome, Ok(IngestOutcome::TransportDeferred { .. })))
    );
    assert_eq!(bus.queued_len(), 0);

    observer
        .send_app(b"observer-accepted-pending".to_vec())
        .await;
    assert_eq!(bus.queued_len(), 0, "queued acceptance must emit no wire");
    let pending_work = observer.pending_work_observation();
    assert_eq!(pending_work.engine.stored_transport_deferred_messages, 47);
    assert_eq!(pending_work.engine.queued_outbound_intents, 1);
    let metrics = observer.engine_metrics();
    assert_eq!(metrics.foreground_deferred_budget_exhausted, 1);
    assert_eq!(metrics.foreground_deferred_rows_attempted.sample_count(), 1);
    assert_eq!(
        metrics
            .foreground_deferred_rows_attempted
            .approx_percentile(1.0),
        Some(4)
    );
    assert_eq!(metrics.outbound_wire_prepare_ms.sample_count(), 0);
    assert_eq!(metrics.outbound_queue_accept_ms.sample_count(), 1);

    observer.restart();
    let after_restart = observer.pending_work_observation();
    assert_eq!(after_restart.engine.stored_transport_deferred_messages, 47);
    assert_eq!(after_restart.engine.queued_outbound_intents, 1);
    assert_eq!(
        observer
            .engine_metrics()
            .foreground_deferred_budget_exhausted,
        1,
        "foreground metrics survive the harness restart rollup"
    );

    assert!(bus.release_delayed("missing-epoch-advance"));
    bus.deliver_all();
    observer.tick().await;
    assert_eq!(observer.epoch(), EpochId(2));
    let drained = observer.pending_work_observation();
    assert_eq!(drained.engine.stored_transport_deferred_messages, 0);
    assert_eq!(
        drained.engine.queued_outbound_intents, 1,
        "durable intent remains until publication acknowledgement"
    );
    assert!(
        bus.queued_len() >= 1,
        "the regenerated observer application is now publishable"
    );
}

/// End-to-end proof of the convergence assert surface: an observer's engine
/// makes a real `convergence_decision`, the harness recorder captures it, and it
/// is asserted through `TraceExpectation::ConvergenceDecision`. Two admins invite
/// different members at the same epoch, so carol's convergence selects the
/// canonical branch by authenticated committer identity — deterministic, and
/// distinct from a witness-decided win (covered by the vector.rs unit tests).
#[tokio::test]
async fn harness_captures_and_asserts_convergence_decision() {
    let bus = TransportBus::ordered();
    let [mut alice, mut bob, mut carol, mut david, mut eve] =
        self_remove_clients(&bus, ["alice", "bob", "carol", "david", "eve"]);

    let admins = vec![bob.member_id()];
    join_group(
        "convergence-decision-capture",
        &bus,
        &mut alice,
        &mut [&mut bob, &mut carol],
        admins,
    )
    .await;
    // Discard setup-phase captures so the assertion sees only the contested
    // convergence decision under test.
    for client in [&mut alice, &mut bob, &mut carol] {
        client.drain_events();
        client.clear_audit_capture();
    }

    // Two admins invite different members at the same source epoch: two branches.
    race_invites(&mut alice, &mut bob, &mut david, &mut eve).await;

    // Carol ingests both commits and runs convergence, which selects the
    // canonical branch. Both commits are privileged admin invites with no
    // app-witness quorum, so the committer-identity rule is decisive.
    bus.deliver_all();
    let carol_outcomes = carol.tick().await;
    assert_tick_reached_convergence("carol", &carol_outcomes);

    let observed = observation_trace(
        "convergence-decision-capture",
        vec![observe_client("carol", &mut carol)],
    );
    let failures = compare_trace_expectations(
        None,
        &[TraceExpectation::ConvergenceDecision {
            client: Some("carol".into()),
            selected_branch_id: None,
            selected_tip_epoch: Some(2),
            decisive_rule: Some("tip_committer".into()),
            witness_quorum_met: Some(false),
            min_app_witness_score: None,
        }],
        &observed,
    );
    assert!(
        failures.is_empty(),
        "carol should observe the committer-decided convergence decision: {failures:#?}"
    );
}

#[tokio::test]
async fn cross_route_own_commit_recovery_survives_restart_with_exact_agreement() {
    let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors/cross-route-own-commit-recovery.v1.json");
    let fixture: VectorFixture = serde_json::from_str(
        &std::fs::read_to_string(&fixture_path).expect("cross-route fixture contents"),
    )
    .expect("cross-route fixture parses");

    let report = run_vector_fixture_report_with_storage_mode(
        &fixture,
        HarnessStorageMode::TempFileBackedSqlite,
    )
    .await
    .expect("cross-route fixture executes");

    assert_cross_route_passed(&report, "cross-route");

    let trace = report.observed_trace.expect("cross-route trace");
    assert_cross_route_ledger(&trace, "durable");
}

fn assert_cross_route_passed(report: &ScenarioReport, route: &str) {
    assert!(
        report.expectation_failures.is_empty(),
        "{route} expectations must pass: {:#?}",
        report.expectation_failures
    );
    assert!(
        report.invariant_failures.is_empty(),
        "{route} invariants must pass: {:#?}",
        report.invariant_failures
    );
}

fn assert_cross_route_ledger(trace: &ScenarioTrace, route: &str) {
    // Portable expectations cover recovery, restart progression, exact state,
    // and decryptability. Keep only this semantic ledger subset harness-local:
    // a complete portable ledger would also pin unrelated probe ids/counters.
    for observation in &trace.observations {
        for (scenario_id, disposition) in [
            (
                "step-5:update_group_data",
                ScenarioInputDisposition::Accepted,
            ),
            (
                "step-6:update_group_data",
                ScenarioInputDisposition::Invalidated,
            ),
            (
                "step-12:update_group_data",
                ScenarioInputDisposition::Accepted,
            ),
        ] {
            let entry = observation
                .scenario_input_ledger
                .iter()
                .find(|entry| entry.scenario_id == scenario_id)
                .unwrap_or_else(|| {
                    panic!(
                        "{} missing {route} disposition for {scenario_id}",
                        observation.client
                    )
                });
            assert_eq!(
                entry.disposition, disposition,
                "{} disposition for {scenario_id}",
                observation.client
            );
        }
    }
    assert_own_commit_was_withdrawn(trace, "alpha", "step-6:update_group_data");
}

/// Pin the own-commit withdrawal as the engine's event pair, not just as a
/// terminal disposition.
///
/// `Invalidated` alone is reachable from several ledger transitions (an epoch
/// invalidation observed on a peer, an expiry that lost its race). The property
/// a cross-route recovery vector claims is narrower: the displaced commit's own
/// author observed `GroupEvent::CommitRolledBack` *and*
/// `GroupEvent::GroupStateInvalidated { reason: SupersededByBranchSelection }`
/// for that exact commit. `client.rs` records those two events under the
/// reasons asserted here, so requiring both names the pair by the only
/// portable handle the ledger carries.
fn assert_own_commit_was_withdrawn(trace: &ScenarioTrace, committer: &str, scenario_id: &str) {
    let observation = trace
        .observations
        .iter()
        .rev()
        .find(|observation| observation.client == committer)
        .unwrap_or_else(|| panic!("missing observation for {committer}"));
    let entry = observation
        .scenario_input_ledger
        .iter()
        .find(|entry| entry.scenario_id == scenario_id)
        .unwrap_or_else(|| panic!("{committer} missing ledger entry for {scenario_id}"));
    for reason in ["commit_rolled_back", "group_state_invalidated_superseded"] {
        assert!(
            entry.invalidated.iter().any(|observed| observed == reason),
            "{committer}'s own {scenario_id} must record {reason}; recorded {:?}",
            entry.invalidated
        );
    }
}

#[tokio::test]
async fn cross_route_recovery_uses_retained_history_after_restart() {
    let input_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "vectors/generated-inputs/cross-route-retained-history-recovery.generated-input.json",
    );
    let input: GeneratedScenarioInputV1 = serde_json::from_str(
        &std::fs::read_to_string(&input_path).expect("retained cross-route input contents"),
    )
    .expect("retained cross-route input parses");
    input
        .validate()
        .expect("generated input version is supported");
    assert_eq!(input.case.subject, GeneratedSubjectKind::RetainedRelay);

    let report = run_generated_case_report_with_storage_mode(
        &input.case,
        None,
        HarnessStorageMode::TempFileBackedSqlite,
    )
    .await
    .expect("retained cross-route scenario executes");
    assert_cross_route_passed(&report, "retained cross-route");

    let full_history = report
        .relay_sync_observations
        .iter()
        .filter(|observation| {
            observation.completeness == RelayHistoryCompletenessClaimV2::FullHistoryQueried
        })
        .collect::<Vec<_>>();
    assert_eq!(
        full_history.len(),
        4,
        "every participant queries full history"
    );
    assert!(
        full_history
            .iter()
            .all(|observation| observation.injected_objects > 0),
        "the final settlement must consume retained relay objects: {full_history:#?}"
    );
    for (client, events_returned) in [("yankee", 1), ("zeta", 2)] {
        let partial_view = report
            .relay_sync_observations
            .iter()
            .rfind(|observation| {
                observation.client == client
                    && observation.completeness == RelayHistoryCompletenessClaimV2::RelayEoseOnly
            })
            .unwrap_or_else(|| panic!("{client} is missing its partial retained-history view"));
        assert_eq!(
            (partial_view.events_returned, partial_view.injected_objects),
            (events_returned, 1),
            "{client}'s last pre-full-history sync must be the deliberate partial view"
        );
    }

    let trace = report.observed_trace.expect("retained cross-route trace");
    assert_cross_route_ledger(&trace, "retained-route");
}

#[tokio::test]
async fn failed_invite_staging_does_not_poison_fork_detection_via_harness() {
    // Harness mirror of the cgka-engine regression test
    // `rejected_duplicate_invite_does_not_poison_fork_detection`: a refused
    // invite must leave no phantom "we committed from this epoch" bookkeeping
    // behind. Historically a staging failure did, and once the client advanced
    // past that epoch via a PEER's commit (settled through convergence, so
    // no fork-recovery incumbent of its own exists), a legitimate sibling
    // commit for the poisoned epoch failed closed with ForkedEpoch and stuck
    // the group in Recovering.
    let bus = TransportBus::ordered();
    let [mut alice, mut bob, mut carol, mut dave, mut erin] = self_remove_clients(
        &bus,
        [
            "phantom-alice",
            "phantom-bob",
            "phantom-carol",
            "phantom-dave",
            "phantom-erin",
        ],
    );

    // Bob and Dave are admins: each later commits an invite from epoch 1.
    let admins = vec![bob.member_id(), dave.member_id()];
    join_group(
        "phantom-committed-from",
        &bus,
        &mut alice,
        &mut [&mut bob, &mut dave],
        admins,
    )
    .await;
    assert_eq!(alice.epoch().0, 1);
    assert_eq!(bob.epoch().0, 1);
    assert_eq!(dave.epoch().0, 1);

    // The duplicate-Bob KeyPackage carries a signature key already on the
    // roster. Device filtering now refuses this empty invite before staging;
    // the test name retains the historical failure shape. Nothing reaches the bus.
    let duplicate_bob_kp = bob.fresh_key_package().await;
    let failed = alice.try_invite(vec![duplicate_bob_kp]).await;
    assert!(
        matches!(&failed, Err(cgka_traits::EngineError::Other(reason)) if reason == "the invite adds no device: each one is already in the group"),
        "{failed:?}"
    );
    assert_eq!(bus.queued_len(), 0);
    assert!(alice.pending_publication_refs().is_empty());

    // Partition Dave away so he stays at epoch 1 and never sees Bob's
    // commit. Bob invites Carol; Alice advances to epoch 2 purely by
    // settling Bob's commit through convergence (peer-driven advance — no
    // own commit, no fork-recovery incumbent at epoch 1).
    bus.set_partition(Some(vec![alice.bus_id, bob.bus_id, carol.bus_id]));
    let carol_kp = carol.fresh_key_package().await;
    let bob_pending = bob.invite(vec![carol_kp]).await;
    bob.confirm(bob_pending).await;
    bus.deliver_all();
    carol.tick().await;
    let alice_outcomes = alice.tick().await;
    assert_eq!(
        alice.epoch().0,
        2,
        "alice must settle bob's commit via convergence: {alice_outcomes:?}"
    );

    // Heal the partition. Dave — still at epoch 1 — commits a sibling
    // invite from the epoch Alice's failed staging attempt touched.
    bus.set_partition(None);
    let erin_kp = erin.fresh_key_package().await;
    let dave_pending = dave.invite(vec![erin_kp]).await;
    dave.confirm(dave_pending).await;
    bus.deliver_all();

    // Alice must classify the sibling (stale losing branch, or a
    // deterministic reorg onto the winning branch) — never fail closed with
    // ForkedEpoch, which left the group stuck in Recovering.
    let alice_outcomes = alice.tick().await;
    let alice_forked = alice_outcomes
        .iter()
        .any(|o| matches!(o, Err(cgka_traits::EngineError::ForkedEpoch { .. })));
    assert!(
        !alice_forked,
        "sibling commit after failed staging must not fail closed: {alice_outcomes:?}"
    );
    assert_eq!(alice.epoch().0, 2);

    // Whichever branch won deterministically, alice holds exactly one of
    // the two invitees and the group remains operational.
    let members = alice.members();
    let has_carol = members.iter().any(|m| m.id == carol.member_id());
    let has_erin = members.iter().any(|m| m.id == erin.member_id());
    assert_ne!(
        has_carol, has_erin,
        "exactly one branch must win: {members:?}"
    );
    // Usability probe: a fresh valid invite from Alice must stage normally.
    // A group stuck in Recovering rejects the send outright.
    let mut frank = self_remove_client("phantom-frank").attach(&bus);
    let frank_kp = frank.fresh_key_package().await;
    let probe_pending = alice
        .try_invite(vec![frank_kp])
        .await
        .expect("group must remain usable after failed staging + sibling commit");
    alice.confirm(probe_pending).await;
    assert_eq!(alice.epoch().0, 3);
}

#[tokio::test]
async fn removed_member_rejoins_via_fresh_welcome() {
    // Alice removes Carol, then re-invites her with a fresh KeyPackage. The
    // re-add is product-legal (leaver.rb re-add leg); Carol must land on the
    // new epoch and exchange application traffic again.
    let bus = TransportBus::ordered();
    let [mut alice, mut bob, mut carol] = self_remove_clients(&bus, ["alice", "bob", "carol"]);

    join_group(
        "readd",
        &bus,
        &mut alice,
        &mut [&mut bob, &mut carol],
        vec![],
    )
    .await;

    let pending = alice.remove_members(vec![carol.member_id()]).await;
    alice.confirm(pending).await;
    bus.deliver_all();
    tick_ok(&mut bob, "bob removal").await;
    tick_ok(&mut carol, "carol removal").await;
    assert_eq!(alice.members().len(), 2);

    let carol_kp2 = carol.fresh_key_package().await;
    let pending = alice.invite(vec![carol_kp2]).await;
    alice.confirm(pending).await;
    bus.deliver_all();
    tick_ok(&mut bob, "bob re-add").await;
    tick_ok(&mut carol, "carol re-add").await;

    assert_eq!(alice.epoch().0, 3);
    assert_eq!(carol.epoch().0, 3);
    assert_eq!(alice.members().len(), 3);
    assert_eq!(carol.members().len(), 3);

    carol.send_app(b"carol is back".to_vec()).await;
    bus.deliver_all();
    tick_ok(&mut alice, "alice app").await;
    let received = alice
        .drain_events()
        .into_iter()
        .filter(|e| matches!(e, GroupEvent::MessageReceived { .. }))
        .count();
    assert_eq!(
        received, 1,
        "alice must receive carol's post-rejoin message"
    );
}

#[tokio::test]
async fn commit_missing_proposal_defers_and_applies_after_proposal_backfill() {
    for (backfill, restart) in [(false, false), (true, false), (true, true)] {
        let bus = TransportBus::ordered();
        let [mut alice, mut bob, mut carol] = self_remove_clients(&bus, ["alice", "bob", "carol"]);
        join_group(
            "missing-proposal",
            &bus,
            &mut alice,
            &mut [&mut bob, &mut carol],
            vec![],
        )
        .await;
        if backfill {
            bus.set_partition(Some(vec![alice.bus_id]));
        }
        carol.name_next_scenario_input("carol-leave");
        let proposal = carol.leave_capture().await.unwrap();
        bus.deliver_all();
        bus.set_partition(None);
        alice.name_next_scenario_input("alice-removal");
        tick_ok(&mut alice, "alice").await;
        assert_eq!(bus.queued_len(), 1);
        let pending = alice.pending_publication_refs();
        assert_eq!(pending.len(), 1);
        alice.confirm(pending[0]).await;
        assert_eq!(alice.epoch().0, 2);
        let removal = |client: &mut HarnessClient| {
            let entry = client
                .scenario_input_ledger()
                .into_iter()
                .find(|e| e.scenario_id == "alice-removal")
                .expect("Alice's removal commit");
            assert_eq!(entry.kind, ScenarioInputKind::Commit);
            assert_eq!(entry.ingest_attempts, 1);
            entry.disposition
        };
        bus.deliver_all();
        let outcomes = bob.tick().await;
        if backfill {
            assert!(matches!(
                outcomes.as_slice(),
                [Ok(IngestOutcome::Buffered {
                    epoch: EpochId(1),
                    ..
                })]
            ));
            assert_eq!(bob.epoch().0, 1);
            assert!(!bob.has_pending_convergence_inputs());
            assert_eq!(removal(&mut bob), ScenarioInputDisposition::Deferred);
            if restart {
                bob.restart();
                assert_eq!(removal(&mut bob), ScenarioInputDisposition::Deferred);
                assert!(!bob.has_pending_convergence_inputs());
            }
            bus.send(carol.bus_id, proposal);
            bus.deliver_all();
            assert!(matches!(
                bob.tick().await.as_slice(),
                [Ok(IngestOutcome::Processed)]
            ));
            tick_ok(&mut bob, "bob settle").await;
        } else {
            assert!(matches!(
                outcomes.as_slice(),
                [
                    Ok(IngestOutcome::Processed),
                    Ok(IngestOutcome::Buffered {
                        epoch: EpochId(1),
                        ..
                    })
                ]
            ));
        }
        assert_eq!(
            removal(&mut bob),
            ScenarioInputDisposition::Accepted,
            "backfill={backfill}, restart={restart}"
        );
        let ledger = bob.scenario_input_ledger();
        let leave = ledger
            .iter()
            .find(|e| e.scenario_id == "carol-leave")
            .unwrap();
        assert_eq!(leave.kind, ScenarioInputKind::Proposal);
        assert_eq!(leave.ingest_attempts, 1);
        assert_eq!(leave.disposition, ScenarioInputDisposition::Accepted);
        assert!(bob.pending_publication_refs().is_empty());
        assert_eq!(bus.queued_len(), 0);
        assert_eq!(bob.epoch().0, 2);
        assert_eq!(bob.members().len(), 2);
        assert_eq!(
            bob.canonical_group_snapshot(),
            alice.canonical_group_snapshot()
        );
    }
}

#[tokio::test]
async fn late_welcome_join_catches_up_via_redelivered_commits() {
    // Dave's Welcome is delayed while the group advances, so the commits
    // reach him before he can resolve the group and are dropped without a
    // durable record (#740 unknown-route posture). Once he joins, relay
    // redelivery of those same events must process rather than dedup
    // against the pre-join drop.
    let bus = TransportBus::ordered();
    let [mut alice, mut bob, mut dave] = self_remove_clients(&bus, ["alice", "bob", "dave"]);

    join_group("late-welcome", &bus, &mut alice, &mut [&mut bob], vec![]).await;

    // Invite Dave but delay his Welcome; the invite commit still broadcasts.
    let dave_kp = dave.fresh_key_package().await;
    let pending = alice.invite(vec![dave_kp]).await;
    alice.confirm(pending).await;
    assert!(bus.delay_queued(0, "dave-welcome"), "welcome sits first");
    bus.deliver_all();
    bob.tick().await;
    dave.tick().await; // pre-join commit lands as unknown-group input

    // The group moves on without Dave. Keep a delayed duplicate of every
    // post-invite commit: it stands in for relay redelivery after his join.
    for (name, backfill) in [("rename-1", "bf-1"), ("rename-2", "bf-2")] {
        let pending = alice.update_group_data(name).await;
        alice.confirm(pending).await;
        assert!(bus.duplicate_queued(0), "commit sits first in the queue");
        assert!(bus.delay_queued(1, backfill));
        bus.deliver_all();
        bob.tick().await;
        dave.tick().await; // pre-join commit is dropped without a record
    }
    assert_eq!(alice.epoch().0, 4);

    // The Welcome finally arrives; Dave joins at the invite epoch.
    assert!(bus.release_delayed("dave-welcome"));
    bus.deliver_all();
    tick_ok(&mut dave, "dave join").await;
    assert_eq!(dave.epoch().0, 2);

    // Relay redelivery of the commits he dropped pre-join.
    assert!(bus.release_delayed("bf-1"));
    assert!(bus.release_delayed("bf-2"));
    bus.deliver_all();
    tick_ok(&mut dave, "dave catchup").await;
    assert_eq!(
        dave.epoch().0,
        4,
        "redelivered commits must catch dave up after his late join"
    );
    assert_eq!(dave.members().len(), 3);
}

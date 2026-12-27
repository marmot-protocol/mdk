//! Scenario oracle and coverage evidence.
//!
//! The simulator has two jobs: run scenario inputs and explain what behavior
//! those inputs actually checked. This module keeps that second job explicit.

use crate::{
    QuiescenceObservation, ScenarioAssertionObservationV2, ScenarioReport, ScenarioSpec,
    ScenarioStep, ScenarioTrace, TraceExpectation, compare_trace_expectations,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioStimulus {
    CreateGroup,
    InviteMembers,
    RemoveMembers,
    SelfUpdate,
    GroupDataUpdate,
    AdminPolicyUpdate,
    AccountDevicesActivation,
    GroupReinit,
    PublishConfirm,
    PublishFail,
    AppMessage,
    BidirectionalDecryptabilityProbe,
    Leave,
    QueueDrop,
    QueueDuplicate,
    QueueDelay,
    QueueReorder,
    Partition,
    Restart,
    OfflineReconnect,
    ProcessCrash,
    StorageFault,
    RetainedRelaySync,
    RelayHistoryControl,
    RelayHistoryReconciliation,
    VirtualTimeAdvance,
    LargeGroup,
    MessageStorm,
    CommitStorm,
    MixedMessageCommitStorm,
    CandidateGraph,
    CanonicalizationBatch,
    QuiescenceGate,
    CapabilityMatrix,
    DeliveryProfile,
    StorageRestart,
    Replay,
    PublishLifecycle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OracleBehavior {
    PendingConfirmed,
    PendingRolledBack,
    ExpectedError,
    AdminPolicyObserved,
    GroupCiphersuiteObserved,
    ClientState,
    ClientConvergence,
    ExactStateEquivalence,
    ExactStateNonEquivalence,
    ScenarioInputDisposition,
    NoPendingWorkObserved,
    BidirectionalDecryptabilityObserved,
    DeliveredPayload,
    MemberAdded,
    MemberRemoved,
    EpochChanged,
    ConvergenceDecisionObserved,
    AppInvalidated,
    LargeGroupObserved,
    SelectorDeterminism,
    CanonicalDisposition,
    IdempotentReplay,
    QuiescenceState,
    CapabilityNegotiation,
    RestartEquivalence,
    PublishLifecycleChecked,
    ReplayDeduplication,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorEvidenceSummary {
    pub observed_clients: usize,
    pub max_member_count: usize,
    pub pending_confirmed: usize,
    pub pending_rolled_back: usize,
    pub expected_errors: usize,
    pub admin_policy_observations: usize,
    pub delivered_payloads: usize,
    pub member_additions: usize,
    pub member_removals: usize,
    pub epoch_changes: usize,
    pub app_invalidations: usize,
    pub convergence_decisions: usize,
    pub scenario_input_entries: usize,
    pub scenario_inputs_deduplicated: usize,
    pub no_pending_work_observations: usize,
    pub decryptability_probe_edges: usize,
    pub decryptability_probe_edges_delivered: usize,
    pub bidirectional_decryptability_observations: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleCoverageWarning {
    pub stimulus: ScenarioStimulus,
    pub expected_any_of: Vec<OracleBehavior>,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioOracleReport {
    pub stimuli: Vec<ScenarioStimulus>,
    pub oracle_behaviors: Vec<OracleBehavior>,
    pub observed_behaviors: Vec<OracleBehavior>,
    pub missing_observed_behaviors: Vec<OracleBehavior>,
    pub evidence: BehaviorEvidenceSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weak_oracle_warnings: Vec<OracleCoverageWarning>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageMatrixEntry {
    pub scenario_name: String,
    pub source: String,
    pub stimuli: Vec<ScenarioStimulus>,
    pub oracle_behaviors: Vec<OracleBehavior>,
    pub observed_behaviors: Vec<OracleBehavior>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weak_oracle_warnings: Vec<OracleCoverageWarning>,
}

pub fn build_scenario_oracle_report(
    spec: &ScenarioSpec,
    expected_trace: Option<&ScenarioTrace>,
    expected_outcomes: &[TraceExpectation],
    observed_trace: &ScenarioTrace,
    assertion_observations: &[ScenarioAssertionObservationV2],
    quiescence_observations: &[QuiescenceObservation],
) -> ScenarioOracleReport {
    let timeline = StepTimeline::from_spec(spec);
    let stimuli = timeline.stimuli.iter().copied().collect::<Vec<_>>();
    let mut oracle_behaviors = expected_behavior_set(expected_trace, expected_outcomes);
    for &(_, behavior) in &timeline.declared_assert_behaviors {
        oracle_behaviors.insert(behavior);
    }
    if !timeline.quiescence_steps.is_empty() {
        oracle_behaviors.insert(OracleBehavior::QuiescenceState);
    }
    let evidence = behavior_evidence(observed_trace);
    let mut observed = trace_behavior_set(observed_trace, &evidence);
    let no_pending_cutoff = timeline.latest_cutoff_for_behavior(
        OracleBehavior::NoPendingWorkObserved,
        expected_trace,
        expected_outcomes,
    );
    let convergence_cutoff = timeline.latest_cutoff_for_behavior(
        OracleBehavior::ClientConvergence,
        expected_trace,
        expected_outcomes,
    );
    let exact_eq_cutoff = timeline.latest_cutoff_for_behavior(
        OracleBehavior::ExactStateEquivalence,
        expected_trace,
        expected_outcomes,
    );
    let decryptability_cutoff = timeline.latest_cutoff_for_behavior(
        OracleBehavior::BidirectionalDecryptabilityObserved,
        expected_trace,
        expected_outcomes,
    );
    let quiescence_cutoff = timeline.latest_cutoff_for_behavior(
        OracleBehavior::QuiescenceState,
        expected_trace,
        expected_outcomes,
    );

    // When a scenario declares a post-fault or post-AdvanceTime check for a
    // trace-derivable behavior, pre-cutoff observations in `observed_trace`
    // must not satisfy `observed` and hide a failed post-cutoff check.
    for (behavior, cutoff) in [
        (OracleBehavior::NoPendingWorkObserved, no_pending_cutoff),
        (OracleBehavior::ClientConvergence, convergence_cutoff),
        (OracleBehavior::ExactStateEquivalence, exact_eq_cutoff),
        (
            OracleBehavior::BidirectionalDecryptabilityObserved,
            decryptability_cutoff,
        ),
    ] {
        let Some(cutoff) = cutoff else {
            continue;
        };
        observed.remove(&behavior);
        if behavior == OracleBehavior::NoPendingWorkObserved {
            let post_no_pending_expectations: Vec<&TraceExpectation> = expected_outcomes
                .iter()
                .filter(|expectation| match expectation {
                    TraceExpectation::NoPendingWork { clients } => all_clients_observed_after(
                        &timeline.last_exact_observe_step_by_client,
                        clients,
                        cutoff,
                    ),
                    TraceExpectation::NoPendingWorkExceptRetainedJoinCommit { client } => timeline
                        .last_exact_observe_step_by_client
                        .get(client)
                        .is_some_and(|&step| step > cutoff),
                    _ => false,
                })
                .collect();
            if !post_no_pending_expectations.is_empty() {
                if let Some(post_trace) = timeline.trace_after(observed_trace, cutoff, false)
                    && post_no_pending_expectations.iter().all(|expectation| {
                        compare_trace_expectations(
                            None,
                            std::slice::from_ref(expectation),
                            &post_trace,
                        )
                        .is_empty()
                    })
                {
                    observed.insert(OracleBehavior::NoPendingWorkObserved);
                }
                continue;
            }
        }
        let mut post_behaviors = BTreeSet::new();
        timeline.add_trace_behaviors_after(observed_trace, cutoff, false, &mut post_behaviors);
        if post_behaviors.contains(&behavior) {
            observed.insert(behavior);
        }
    }

    for observation in assertion_observations
        .iter()
        .filter(|observation| observation.passed)
    {
        for &behavior in positive_assertion_behaviors(&observation.assertion) {
            let cutoff = match behavior {
                OracleBehavior::NoPendingWorkObserved => no_pending_cutoff,
                OracleBehavior::ClientConvergence => convergence_cutoff,
                OracleBehavior::ExactStateEquivalence => exact_eq_cutoff,
                OracleBehavior::BidirectionalDecryptabilityObserved => decryptability_cutoff,
                OracleBehavior::QuiescenceState => quiescence_cutoff,
                _ => None,
            };
            if cutoff.is_some_and(|cutoff| observation.step_index <= cutoff) {
                continue;
            }
            observed.insert(behavior);
        }
    }
    // The global heuristics in `trace_behaviors` compare every observation in
    // the trace, so they cannot see subset agreement when a scenario also
    // observes intentionally divergent branch devices or earlier mid-schedule
    // states. A passing equivalence/convergence expectation is direct observed
    // evidence for exactly that subset; both expectations fail on missing
    // observations, so they cannot pass vacuously.
    for expectation in expected_outcomes {
        let (behavior, cutoff) = match expectation {
            TraceExpectation::ClientsNotEquivalent { .. } => {
                (OracleBehavior::ExactStateNonEquivalence, None)
            }
            TraceExpectation::ClientsExactlyEquivalent { clients }
                if has_at_least_two_unique_clients(clients) =>
            {
                (OracleBehavior::ExactStateEquivalence, exact_eq_cutoff)
            }
            TraceExpectation::ClientsConverged { clients, .. }
                if has_at_least_two_unique_clients(clients) =>
            {
                (OracleBehavior::ClientConvergence, convergence_cutoff)
            }
            _ => continue,
        };
        if observed.contains(&behavior)
            && (behavior != OracleBehavior::ExactStateEquivalence
                || observed.contains(&OracleBehavior::ClientConvergence))
        {
            continue;
        }
        let passed = match cutoff {
            Some(cutoff) => timeline
                .trace_after(observed_trace, cutoff, false)
                .is_some_and(|post_trace| {
                    compare_trace_expectations(None, std::slice::from_ref(expectation), &post_trace)
                        .is_empty()
                }),
            None => {
                compare_trace_expectations(None, std::slice::from_ref(expectation), observed_trace)
                    .is_empty()
            }
        };
        if passed {
            observed.insert(behavior);
            if behavior == OracleBehavior::ExactStateEquivalence
                && convergence_cutoff.is_none_or(|c| exact_eq_cutoff.is_some_and(|e| e >= c))
            {
                observed.insert(OracleBehavior::ClientConvergence);
            }
        }
    }
    if quiescence_observations.iter().any(|observation| {
        observation.status.is_quiescent()
            && quiescence_cutoff.is_none_or(|cutoff| observation.step_index > cutoff)
    }) {
        observed.insert(OracleBehavior::QuiescenceState);
    }
    let missing_observed_behaviors = oracle_behaviors.difference(&observed).copied().collect();
    let oracle_behaviors = oracle_behaviors.into_iter().collect::<Vec<_>>();
    let observed_behaviors = observed.into_iter().collect();
    let weak_oracle_warnings = weak_oracle_warnings_for_timeline(
        &timeline,
        expected_trace,
        expected_outcomes,
        &oracle_behaviors,
    );

    ScenarioOracleReport {
        stimuli,
        oracle_behaviors,
        observed_behaviors,
        missing_observed_behaviors,
        evidence,
        weak_oracle_warnings,
    }
}

pub fn coverage_matrix_entry(
    source: impl Into<String>,
    report: &ScenarioReport,
) -> CoverageMatrixEntry {
    CoverageMatrixEntry {
        scenario_name: report.metadata.scenario_name.clone(),
        source: source.into(),
        stimuli: report.oracle.stimuli.clone(),
        oracle_behaviors: report.oracle.oracle_behaviors.clone(),
        observed_behaviors: report.oracle.observed_behaviors.clone(),
        weak_oracle_warnings: report.oracle.weak_oracle_warnings.clone(),
    }
}

pub fn property_test_coverage_entries() -> Vec<CoverageMatrixEntry> {
    vec![
        property_entry(
            "prop_candidate_graph_selection_is_order_invariant",
            vec![ScenarioStimulus::CandidateGraph],
            vec![OracleBehavior::SelectorDeterminism],
        ),
        property_entry(
            "prop_canonicalization_dispositions_are_order_invariant",
            vec![
                ScenarioStimulus::CanonicalizationBatch,
                ScenarioStimulus::QueueDuplicate,
                ScenarioStimulus::QueueReorder,
            ],
            vec![OracleBehavior::CanonicalDisposition],
        ),
        property_entry(
            "prop_canonicalization_replay_is_already_seen",
            vec![ScenarioStimulus::Replay],
            vec![OracleBehavior::IdempotentReplay],
        ),
        property_entry(
            "prop_quiescence_gate_controls_settlement",
            vec![ScenarioStimulus::QuiescenceGate],
            vec![OracleBehavior::QuiescenceState],
        ),
        property_entry(
            "prop_capability_negotiation_matches_matrix",
            vec![ScenarioStimulus::CapabilityMatrix],
            vec![OracleBehavior::CapabilityNegotiation],
        ),
        property_entry(
            "prop_convergence_under_intent_sequence",
            vec![
                ScenarioStimulus::AppMessage,
                ScenarioStimulus::SelfUpdate,
                ScenarioStimulus::GroupDataUpdate,
                ScenarioStimulus::AdminPolicyUpdate,
                ScenarioStimulus::InviteMembers,
                ScenarioStimulus::RemoveMembers,
                ScenarioStimulus::Leave,
                ScenarioStimulus::BidirectionalDecryptabilityProbe,
            ],
            vec![
                OracleBehavior::ClientConvergence,
                OracleBehavior::AdminPolicyObserved,
                OracleBehavior::DeliveredPayload,
                OracleBehavior::BidirectionalDecryptabilityObserved,
            ],
        ),
        property_entry(
            "prop_convergence_under_varied_delivery",
            vec![
                ScenarioStimulus::AppMessage,
                ScenarioStimulus::SelfUpdate,
                ScenarioStimulus::GroupDataUpdate,
                ScenarioStimulus::AdminPolicyUpdate,
                ScenarioStimulus::InviteMembers,
                ScenarioStimulus::RemoveMembers,
                ScenarioStimulus::Leave,
                ScenarioStimulus::DeliveryProfile,
                ScenarioStimulus::BidirectionalDecryptabilityProbe,
            ],
            vec![
                OracleBehavior::ClientConvergence,
                OracleBehavior::AdminPolicyObserved,
                OracleBehavior::BidirectionalDecryptabilityObserved,
            ],
        ),
        property_entry(
            "prop_stored_convergence_restart_equivalence",
            vec![
                ScenarioStimulus::CanonicalizationBatch,
                ScenarioStimulus::StorageRestart,
            ],
            vec![OracleBehavior::RestartEquivalence],
        ),
        property_entry(
            "prop_pq_convergence_under_varied_delivery",
            vec![
                ScenarioStimulus::AppMessage,
                ScenarioStimulus::SelfUpdate,
                ScenarioStimulus::GroupDataUpdate,
                ScenarioStimulus::AdminPolicyUpdate,
                ScenarioStimulus::InviteMembers,
                ScenarioStimulus::RemoveMembers,
                ScenarioStimulus::Leave,
                ScenarioStimulus::DeliveryProfile,
                ScenarioStimulus::BidirectionalDecryptabilityProbe,
            ],
            vec![
                OracleBehavior::ClientConvergence,
                OracleBehavior::AdminPolicyObserved,
                OracleBehavior::GroupCiphersuiteObserved,
                OracleBehavior::BidirectionalDecryptabilityObserved,
            ],
        ),
        property_entry(
            "prop_pq_multi_device_account_devices_convergence",
            vec![
                ScenarioStimulus::AppMessage,
                ScenarioStimulus::SelfUpdate,
                ScenarioStimulus::GroupDataUpdate,
                ScenarioStimulus::AdminPolicyUpdate,
                ScenarioStimulus::RemoveMembers,
                ScenarioStimulus::Leave,
                ScenarioStimulus::DeliveryProfile,
                ScenarioStimulus::BidirectionalDecryptabilityProbe,
            ],
            vec![
                OracleBehavior::ClientConvergence,
                OracleBehavior::AdminPolicyObserved,
                OracleBehavior::ExpectedError,
                OracleBehavior::GroupCiphersuiteObserved,
                OracleBehavior::BidirectionalDecryptabilityObserved,
            ],
        ),
        property_entry(
            "prop_pq_stored_convergence_restart_equivalence",
            vec![
                ScenarioStimulus::CanonicalizationBatch,
                ScenarioStimulus::StorageRestart,
            ],
            vec![
                OracleBehavior::RestartEquivalence,
                OracleBehavior::GroupCiphersuiteObserved,
            ],
        ),
        property_entry(
            "prop_group_data_update_publish_lifecycle",
            vec![
                ScenarioStimulus::GroupDataUpdate,
                ScenarioStimulus::PublishLifecycle,
            ],
            vec![OracleBehavior::PublishLifecycleChecked],
        ),
        property_entry(
            "prop_true_same_id_replay",
            vec![ScenarioStimulus::Replay],
            vec![OracleBehavior::ReplayDeduplication],
        ),
        property_entry(
            "prop_upgrade_confirm_or_fail_round_trip",
            vec![ScenarioStimulus::PublishLifecycle],
            vec![OracleBehavior::PublishLifecycleChecked],
        ),
    ]
}

fn property_entry(
    name: &str,
    stimuli: Vec<ScenarioStimulus>,
    oracle_behaviors: Vec<OracleBehavior>,
) -> CoverageMatrixEntry {
    CoverageMatrixEntry {
        scenario_name: name.into(),
        source: "property_test".into(),
        stimuli,
        oracle_behaviors: oracle_behaviors.clone(),
        observed_behaviors: oracle_behaviors,
        weak_oracle_warnings: vec![],
    }
}

pub fn scenario_stimuli(spec: &ScenarioSpec) -> Vec<ScenarioStimulus> {
    StepTimeline::from_spec(spec).stimuli.into_iter().collect()
}

struct StepTimeline {
    stimuli: BTreeSet<ScenarioStimulus>,
    last_stimulus_step: BTreeMap<ScenarioStimulus, usize>,
    last_advance_time_step: Option<usize>,
    last_legacy_observe_step_by_client: BTreeMap<String, usize>,
    last_exact_observe_step_by_client: BTreeMap<String, usize>,
    observation_slots: Vec<(usize, String, bool)>,
    probe_slots: Vec<(usize, Vec<String>)>,
    last_decryptability_probe_step: BTreeMap<BTreeSet<String>, usize>,
    quiescence_steps: Vec<usize>,
    declared_assert_behaviors: Vec<(usize, OracleBehavior)>,
}

impl StepTimeline {
    fn from_spec(spec: &ScenarioSpec) -> Self {
        let mut timeline = Self {
            stimuli: BTreeSet::new(),
            last_stimulus_step: BTreeMap::new(),
            last_advance_time_step: None,
            last_legacy_observe_step_by_client: BTreeMap::new(),
            last_exact_observe_step_by_client: BTreeMap::new(),
            observation_slots: Vec::new(),
            probe_slots: Vec::new(),
            last_decryptability_probe_step: BTreeMap::new(),
            quiescence_steps: Vec::new(),
            declared_assert_behaviors: Vec::new(),
        };
        let mut sends = 0usize;
        let mut commits = 0usize;

        if spec.clients.len() >= 20 {
            timeline.stimuli.insert(ScenarioStimulus::LargeGroup);
        }

        for (step_index, step) in spec.steps.iter().enumerate() {
            let mut record = |stimulus: ScenarioStimulus| {
                timeline.stimuli.insert(stimulus);
                timeline.last_stimulus_step.insert(stimulus, step_index);
            };
            match ungroup(step) {
                ScenarioStep::InGroup { .. } => unreachable!("all group wrappers were unwrapped"),
                ScenarioStep::CreateGroup { .. } => record(ScenarioStimulus::CreateGroup),
                ScenarioStep::InviteMembers { .. }
                | ScenarioStep::ExpectInviteMembersError { .. } => {
                    record(ScenarioStimulus::InviteMembers);
                }
                ScenarioStep::RemoveMembers { .. }
                | ScenarioStep::RemoveOwnAccountDevices { .. } => {
                    commits += 1;
                    record(ScenarioStimulus::RemoveMembers);
                }
                ScenarioStep::SelfUpdate { .. } => {
                    commits += 1;
                    record(ScenarioStimulus::SelfUpdate);
                }
                ScenarioStep::UpdateGroupData { .. } | ScenarioStep::UpdateGroupProfile { .. } => {
                    commits += 1;
                    record(ScenarioStimulus::GroupDataUpdate);
                }
                ScenarioStep::UpdateAdminPolicy { .. } => {
                    commits += 1;
                    record(ScenarioStimulus::AdminPolicyUpdate);
                }
                ScenarioStep::ExpectUpdateAdminPolicyError { .. } => {
                    record(ScenarioStimulus::AdminPolicyUpdate);
                }
                ScenarioStep::RequireAccountDevices { .. } => {
                    commits += 1;
                    record(ScenarioStimulus::AccountDevicesActivation);
                }
                ScenarioStep::ExpectRequireAccountDevicesError { .. } => {
                    record(ScenarioStimulus::AccountDevicesActivation);
                }
                ScenarioStep::AcknowledgeOutbound { outcome, .. } => match outcome {
                    crate::SubjectOutboundOutcome::Accepted => {
                        record(ScenarioStimulus::PublishConfirm);
                    }
                    crate::SubjectOutboundOutcome::ReachedNoEndpoint => {
                        record(ScenarioStimulus::PublishFail);
                    }
                },
                ScenarioStep::SendAppMessage { .. } => {
                    sends += 1;
                    record(ScenarioStimulus::AppMessage);
                }
                ScenarioStep::ProbeBidirectionalDecryptability { clients } => {
                    sends += clients.len();
                    record(ScenarioStimulus::AppMessage);
                    record(ScenarioStimulus::BidirectionalDecryptabilityProbe);
                    timeline.probe_slots.push((step_index, clients.clone()));
                    let client_set: BTreeSet<String> = clients.iter().cloned().collect();
                    if clients.len() >= 2 && client_set.len() == clients.len() {
                        timeline
                            .last_decryptability_probe_step
                            .insert(client_set, step_index);
                    }
                }
                ScenarioStep::Leave { .. } => record(ScenarioStimulus::Leave),
                ScenarioStep::OmitMessage { .. } => record(ScenarioStimulus::QueueDrop),
                ScenarioStep::DuplicateMessage { .. } => record(ScenarioStimulus::QueueDuplicate),
                ScenarioStep::WithholdMessage { .. } | ScenarioStep::ReleaseWithheld { .. } => {
                    record(ScenarioStimulus::QueueDelay);
                }
                ScenarioStep::ReorderMessages { .. } => record(ScenarioStimulus::QueueReorder),
                ScenarioStep::SetPartition { .. } | ScenarioStep::ClearPartition => {
                    record(ScenarioStimulus::Partition);
                }
                ScenarioStep::RaceInviteProfile { .. } => {
                    commits += 2;
                    record(ScenarioStimulus::InviteMembers);
                    record(ScenarioStimulus::GroupDataUpdate);
                }
                ScenarioStep::RaceGroupProfiles { updates } => {
                    commits += updates.len();
                    record(ScenarioStimulus::GroupDataUpdate);
                }
                ScenarioStep::InterruptRelay { .. } => record(ScenarioStimulus::OfflineReconnect),
                ScenarioStep::RestartClient { .. }
                | ScenarioStep::SetAccountDevicesSupport { .. }
                | ScenarioStep::ConfigureClientCapabilities { .. } => {
                    record(ScenarioStimulus::Restart);
                }
                ScenarioStep::ExchangeReinitOffers { .. } | ScenarioStep::CompleteReinit { .. } => {
                    record(ScenarioStimulus::GroupReinit);
                }
                ScenarioStep::PrepareReinitCommit { .. } => {
                    commits += 1;
                    record(ScenarioStimulus::GroupReinit);
                }
                ScenarioStep::SetClientOffline { .. } | ScenarioStep::ReconnectClient { .. } => {
                    record(ScenarioStimulus::OfflineReconnect);
                }
                ScenarioStep::SyncRelayHistory { .. } => {
                    record(ScenarioStimulus::RetainedRelaySync);
                }
                ScenarioStep::ConfigureRelay { .. }
                | ScenarioStep::SetRelayEventVisibility { .. } => {
                    record(ScenarioStimulus::RelayHistoryControl);
                }
                ScenarioStep::ReconcileRelayHistories { .. } => {
                    record(ScenarioStimulus::RelayHistoryReconciliation);
                }
                ScenarioStep::CrashProcess { .. } | ScenarioStep::RestartProcess { .. } => {
                    record(ScenarioStimulus::ProcessCrash);
                }
                ScenarioStep::InjectStorageFault { .. }
                | ScenarioStep::ClearStorageFault { .. } => {
                    record(ScenarioStimulus::StorageFault);
                }
                ScenarioStep::AdvanceTime { .. } => {
                    timeline.last_advance_time_step = Some(step_index);
                    record(ScenarioStimulus::VirtualTimeAdvance);
                }
                ScenarioStep::AwaitQuiescence { .. } => {
                    timeline.quiescence_steps.push(step_index);
                    record(ScenarioStimulus::QuiescenceGate);
                    record(ScenarioStimulus::VirtualTimeAdvance);
                }
                ScenarioStep::Observe { clients } => {
                    for client in clients {
                        timeline
                            .last_legacy_observe_step_by_client
                            .insert(client.clone(), step_index);
                        timeline
                            .observation_slots
                            .push((step_index, client.clone(), false));
                    }
                }
                ScenarioStep::ObserveExact { clients } => {
                    for client in clients {
                        timeline
                            .last_exact_observe_step_by_client
                            .insert(client.clone(), step_index);
                        timeline
                            .observation_slots
                            .push((step_index, client.clone(), true));
                    }
                }
                ScenarioStep::Assert { assertion } => {
                    for &behavior in positive_assertion_behaviors(assertion) {
                        timeline
                            .declared_assert_behaviors
                            .push((step_index, behavior));
                    }
                }
                ScenarioStep::DeliverAll
                | ScenarioStep::Tick { .. }
                | ScenarioStep::ExpectTickError { .. }
                | ScenarioStep::ObserveAdminPolicy { .. }
                | ScenarioStep::ObserveGroupCiphersuite { .. }
                | ScenarioStep::ClearEvents { .. }
                | ScenarioStep::Barrier { .. } => {}
            }
        }

        if sends >= 20 {
            timeline.stimuli.insert(ScenarioStimulus::MessageStorm);
        }
        if commits >= 4 {
            timeline.stimuli.insert(ScenarioStimulus::CommitStorm);
        }
        if sends >= 20 && commits >= 4 {
            timeline
                .stimuli
                .insert(ScenarioStimulus::MixedMessageCommitStorm);
        }

        timeline
    }

    fn declared_behaviors_after(
        &self,
        cutoff: usize,
        expected_trace: Option<&ScenarioTrace>,
        expected_outcomes: &[TraceExpectation],
    ) -> BTreeSet<OracleBehavior> {
        let mut behaviors = BTreeSet::new();
        if self.quiescence_steps.iter().any(|&step| step > cutoff) {
            behaviors.insert(OracleBehavior::QuiescenceState);
        }
        for &(step, behavior) in &self.declared_assert_behaviors {
            if step > cutoff {
                behaviors.insert(behavior);
            }
        }
        for expectation in expected_outcomes {
            match expectation {
                TraceExpectation::ClientsConverged { clients, .. }
                    if has_at_least_two_unique_clients(clients)
                        && clients.iter().all(|client| {
                            // Mirror `vector.rs::client_legacy_observation`:
                            // prefer the latest non-exact `Observe`, falling
                            // back to `ObserveExact` only when no legacy
                            // observation exists for that client.
                            self.last_legacy_observe_step_by_client
                                .get(client)
                                .or_else(|| self.last_exact_observe_step_by_client.get(client))
                                .is_some_and(|&step| step > cutoff)
                        }) =>
                {
                    behaviors.insert(OracleBehavior::ClientConvergence);
                }
                TraceExpectation::ClientsExactlyEquivalent { clients }
                    if has_at_least_two_unique_clients(clients)
                        && all_clients_observed_after(
                            &self.last_exact_observe_step_by_client,
                            clients,
                            cutoff,
                        ) =>
                {
                    behaviors.insert(OracleBehavior::ClientConvergence);
                    behaviors.insert(OracleBehavior::ExactStateEquivalence);
                }
                TraceExpectation::NoPendingWork { clients }
                    if all_clients_observed_after(
                        &self.last_exact_observe_step_by_client,
                        clients,
                        cutoff,
                    ) =>
                {
                    behaviors.insert(OracleBehavior::NoPendingWorkObserved);
                }
                TraceExpectation::NoPendingWorkExceptRetainedJoinCommit { client }
                    if self
                        .last_exact_observe_step_by_client
                        .get(client)
                        .is_some_and(|&step| step > cutoff) =>
                {
                    behaviors.insert(OracleBehavior::NoPendingWorkObserved);
                }
                TraceExpectation::ClientsBidirectionallyDecryptable { clients } => {
                    let client_set: BTreeSet<String> = clients.iter().cloned().collect();
                    if clients.len() >= 2
                        && client_set.len() == clients.len()
                        && self
                            .last_decryptability_probe_step
                            .get(&client_set)
                            .is_some_and(|&step| step > cutoff)
                    {
                        behaviors.insert(OracleBehavior::BidirectionalDecryptabilityObserved);
                    }
                }
                _ => {}
            }
        }
        if let Some(trace) = expected_trace {
            self.add_trace_behaviors_after(trace, cutoff, true, &mut behaviors);
        }
        behaviors
    }

    fn trace_after(
        &self,
        trace: &ScenarioTrace,
        cutoff: usize,
        require_full: bool,
    ) -> Option<ScenarioTrace> {
        let obs_len_ok = if require_full {
            trace.observations.len() == self.observation_slots.len()
        } else {
            trace.observations.len() <= self.observation_slots.len()
        };
        let observations = if obs_len_ok
            && trace.observations.iter().zip(&self.observation_slots).all(
                |(observation, (_, client, is_exact))| {
                    observation.client == *client
                        && observation.canonical_state.is_some() == *is_exact
                },
            ) {
            trace
                .observations
                .iter()
                .zip(&self.observation_slots)
                .filter_map(|(observation, (step, _, _))| (*step > cutoff).then_some(observation))
                .cloned()
                .collect()
        } else {
            return None;
        };

        let probes_len_ok = if require_full {
            trace.decryptability_probes.len() == self.probe_slots.len()
        } else {
            trace.decryptability_probes.len() <= self.probe_slots.len()
        };
        let decryptability_probes = if probes_len_ok
            && trace
                .decryptability_probes
                .iter()
                .zip(&self.probe_slots)
                .all(|(probe, (step, clients))| {
                    probe.step_index == *step && probe.matches_clients(clients)
                }) {
            trace
                .decryptability_probes
                .iter()
                .zip(&self.probe_slots)
                .filter_map(|(probe, (step, _))| (*step > cutoff).then_some(probe))
                .cloned()
                .collect()
        } else {
            return None;
        };

        Some(ScenarioTrace {
            name: trace.name.clone(),
            pending_resolutions: Vec::new(),
            errors: Vec::new(),
            admin_policies: Vec::new(),
            group_ciphersuites: Vec::new(),
            decryptability_probes,
            observations,
        })
    }

    fn add_trace_behaviors_after(
        &self,
        trace: &ScenarioTrace,
        cutoff: usize,
        require_full: bool,
        behaviors: &mut BTreeSet<OracleBehavior>,
    ) {
        let Some(post_trace) = self.trace_after(trace, cutoff, require_full) else {
            return;
        };

        let mut latest_by_client = BTreeMap::new();
        let mut latest_exact_by_client = BTreeMap::new();
        for observation in &post_trace.observations {
            latest_by_client.insert(observation.client.as_str(), observation);
            if observation.canonical_state.is_some() {
                latest_exact_by_client.insert(observation.client.as_str(), observation);
            }
        }

        if latest_by_client.len() >= 2 {
            let mut iter = latest_by_client.values();
            if let Some(first) = iter.next()
                && iter.all(|observation| {
                    observation.epoch == first.epoch
                        && observation.member_count == first.member_count
                        && observation.group_name == first.group_name
                        && observation.group_description == first.group_description
                })
            {
                behaviors.insert(OracleBehavior::ClientConvergence);
            }
        }
        if latest_exact_by_client.len() >= 2 {
            let mut iter = latest_exact_by_client
                .values()
                .filter_map(|observation| observation.canonical_state.as_ref());
            if let (Some(first), Some(second)) = (iter.next(), iter.next())
                && first == second
                && iter.all(|snapshot| snapshot == first)
            {
                behaviors.insert(OracleBehavior::ClientConvergence);
                behaviors.insert(OracleBehavior::ExactStateEquivalence);
            }
        }
        if !latest_exact_by_client.is_empty()
            && latest_exact_by_client.values().all(|observation| {
                observation
                    .pending_work
                    .as_ref()
                    .is_some_and(|pending| pending.is_empty())
            })
        {
            behaviors.insert(OracleBehavior::NoPendingWorkObserved);
        }

        if post_trace
            .decryptability_probes
            .iter()
            .any(crate::BidirectionalDecryptabilityObservation::succeeded)
        {
            behaviors.insert(OracleBehavior::BidirectionalDecryptabilityObserved);
        }
    }

    fn latest_cutoff_for_behavior(
        &self,
        behavior: OracleBehavior,
        expected_trace: Option<&ScenarioTrace>,
        expected_outcomes: &[TraceExpectation],
    ) -> Option<usize> {
        let mut cutoffs = Vec::new();
        if VIRTUAL_TIME_BEHAVIORS.contains(&behavior)
            && let Some(advance_step) = self.last_advance_time_step
        {
            cutoffs.push(advance_step);
        }
        if POST_FAULT_RECOVERY_BEHAVIORS.contains(&behavior) {
            for (&stimulus, &step) in &self.last_stimulus_step {
                if requires_post_fault_recovery(stimulus) {
                    cutoffs.push(step);
                }
            }
        }
        cutoffs
            .into_iter()
            .filter(|&cutoff| {
                self.declared_behaviors_after(cutoff, expected_trace, expected_outcomes)
                    .contains(&behavior)
            })
            .max()
    }
}

fn has_at_least_two_unique_clients(clients: &[String]) -> bool {
    clients.iter().collect::<BTreeSet<_>>().len() >= 2
}

fn all_clients_observed_after(
    steps: &BTreeMap<String, usize>,
    clients: &[String],
    cutoff: usize,
) -> bool {
    !clients.is_empty()
        && clients
            .iter()
            .all(|client| steps.get(client).is_some_and(|&step| step > cutoff))
}

fn ungroup(mut step: &ScenarioStep) -> &ScenarioStep {
    while let ScenarioStep::InGroup { action, .. } = step {
        step = action;
    }
    step
}

/// Executable scenario assertions are oracle evidence. Positive payload-count,
/// public group-state, exact-equivalence, and no-pending-work assertions
/// contribute expected coverage when declared, and observed coverage only when
/// their runtime observation passes.
fn positive_assertion_behaviors(
    assertion: &crate::ScenarioAssertionV2,
) -> &'static [OracleBehavior] {
    let predicate = match assertion {
        crate::ScenarioAssertionV2::Exactly { predicate }
        | crate::ScenarioAssertionV2::Eventually { predicate, .. }
        | crate::ScenarioAssertionV2::Within { predicate, .. } => predicate,
        crate::ScenarioAssertionV2::Never { .. } | crate::ScenarioAssertionV2::Resource { .. } => {
            return &[];
        }
    };
    match predicate {
        crate::ScenarioPredicateV2::PayloadCount { count, .. } if *count > 0 => {
            &[OracleBehavior::DeliveredPayload]
        }
        crate::ScenarioPredicateV2::PublicPayloadMultiset { payloads, .. }
            if !payloads.is_empty() =>
        {
            &[OracleBehavior::DeliveredPayload]
        }
        crate::ScenarioPredicateV2::PublicGroupState { clients, .. }
            if has_at_least_two_unique_clients(clients) =>
        {
            &[OracleBehavior::ClientConvergence]
        }
        crate::ScenarioPredicateV2::ClientsExactlyEquivalent { clients }
            if has_at_least_two_unique_clients(clients) =>
        {
            &[
                OracleBehavior::ClientConvergence,
                OracleBehavior::ExactStateEquivalence,
            ]
        }
        crate::ScenarioPredicateV2::NoPendingWork { clients } if !clients.is_empty() => {
            &[OracleBehavior::NoPendingWorkObserved]
        }
        _ => &[],
    }
}

pub fn expected_behaviors(
    expected_trace: Option<&ScenarioTrace>,
    expected_outcomes: &[TraceExpectation],
) -> Vec<OracleBehavior> {
    expected_behavior_set(expected_trace, expected_outcomes)
        .into_iter()
        .collect()
}

fn expected_behavior_set(
    expected_trace: Option<&ScenarioTrace>,
    expected_outcomes: &[TraceExpectation],
) -> BTreeSet<OracleBehavior> {
    let mut behaviors = expected_trace
        .map(|trace| trace_behavior_set(trace, &behavior_evidence(trace)))
        .unwrap_or_default();
    for expectation in expected_outcomes {
        add_expectation_behaviors(&mut behaviors, expectation);
    }
    behaviors
}

pub fn trace_behaviors(trace: &ScenarioTrace) -> Vec<OracleBehavior> {
    trace_behavior_set(trace, &behavior_evidence(trace))
        .into_iter()
        .collect()
}

fn trace_behavior_set(
    trace: &ScenarioTrace,
    evidence: &BehaviorEvidenceSummary,
) -> BTreeSet<OracleBehavior> {
    let mut behaviors = BTreeSet::new();
    if !trace.observations.is_empty() {
        behaviors.insert(OracleBehavior::ClientState);
    }

    if evidence.pending_confirmed > 0 {
        behaviors.insert(OracleBehavior::PendingConfirmed);
    }
    if evidence.pending_rolled_back > 0 {
        behaviors.insert(OracleBehavior::PendingRolledBack);
    }
    if evidence.expected_errors > 0 {
        behaviors.insert(OracleBehavior::ExpectedError);
    }
    if evidence.admin_policy_observations > 0 {
        behaviors.insert(OracleBehavior::AdminPolicyObserved);
    }
    if !trace.group_ciphersuites.is_empty() {
        behaviors.insert(OracleBehavior::GroupCiphersuiteObserved);
    }
    if evidence.delivered_payloads > 0 || evidence.decryptability_probe_edges_delivered > 0 {
        behaviors.insert(OracleBehavior::DeliveredPayload);
    }
    if evidence.member_additions > 0 {
        behaviors.insert(OracleBehavior::MemberAdded);
    }
    if evidence.member_removals > 0 {
        behaviors.insert(OracleBehavior::MemberRemoved);
    }
    if evidence.epoch_changes > 0 {
        behaviors.insert(OracleBehavior::EpochChanged);
    }
    if evidence.app_invalidations > 0 {
        behaviors.insert(OracleBehavior::AppInvalidated);
    }
    if evidence.convergence_decisions > 0 {
        behaviors.insert(OracleBehavior::ConvergenceDecisionObserved);
    }
    if evidence.scenario_input_entries > 0 {
        behaviors.insert(OracleBehavior::ScenarioInputDisposition);
    }
    if evidence.scenario_inputs_deduplicated > 0 {
        behaviors.insert(OracleBehavior::ReplayDeduplication);
    }
    if evidence.no_pending_work_observations > 0 {
        behaviors.insert(OracleBehavior::NoPendingWorkObserved);
    }
    if evidence.bidirectional_decryptability_observations > 0 {
        behaviors.insert(OracleBehavior::BidirectionalDecryptabilityObserved);
    }
    if evidence.max_member_count >= 20 {
        behaviors.insert(OracleBehavior::LargeGroupObserved);
    }
    if trace.observations.len() >= 2 {
        let first = &trace.observations[0];
        if trace.observations[1..].iter().all(|observation| {
            observation.epoch == first.epoch
                && observation.member_count == first.member_count
                && observation.group_name == first.group_name
                && observation.group_description == first.group_description
        }) {
            behaviors.insert(OracleBehavior::ClientConvergence);
        }
        let mut exact_states = trace
            .observations
            .iter()
            .filter_map(|observation| observation.canonical_state.as_ref());
        if let (Some(first), Some(second)) = (exact_states.next(), exact_states.next())
            && first == second
            && exact_states.all(|snapshot| snapshot == first)
        {
            behaviors.insert(OracleBehavior::ExactStateEquivalence);
        }
    }
    behaviors
}

pub fn behavior_evidence(trace: &ScenarioTrace) -> BehaviorEvidenceSummary {
    let mut evidence = BehaviorEvidenceSummary {
        observed_clients: trace.observations.len(),
        ..BehaviorEvidenceSummary::default()
    };
    for pending in &trace.pending_resolutions {
        match pending.resolution.as_str() {
            "confirmed" => evidence.pending_confirmed += 1,
            "rolled_back" => evidence.pending_rolled_back += 1,
            _ => {}
        }
    }
    evidence.expected_errors += trace.errors.len();
    evidence.admin_policy_observations += trace.admin_policies.len();
    for observation in &trace.decryptability_probes {
        evidence.decryptability_probe_edges += observation.probes.len();
        evidence.decryptability_probe_edges_delivered += observation
            .probes
            .iter()
            .filter(|probe| probe.succeeded())
            .count();
        if observation.succeeded() {
            evidence.bidirectional_decryptability_observations += 1;
        }
    }
    for observation in &trace.observations {
        evidence.max_member_count = evidence.max_member_count.max(observation.member_count);
        evidence.delivered_payloads += observation.received_payloads.len();
        evidence.member_additions += observation.added_members.len();
        evidence.member_removals += observation.removed_members.len();
        evidence.epoch_changes += observation.epoch_changes.len();
        evidence.app_invalidations += observation.app_invalidations.len();
        evidence.convergence_decisions += observation.convergence_decisions.len();
        evidence.scenario_input_entries += observation.scenario_input_ledger.len();
        evidence.scenario_inputs_deduplicated += observation
            .scenario_input_ledger
            .iter()
            .map(|entry| entry.deduplicated)
            .sum::<usize>();
        if observation
            .pending_work
            .as_ref()
            .is_some_and(|pending| pending.is_empty())
        {
            evidence.no_pending_work_observations += 1;
        }
    }
    evidence
}

fn add_expectation_behaviors(
    behaviors: &mut BTreeSet<OracleBehavior>,
    expectation: &TraceExpectation,
) {
    match expectation {
        TraceExpectation::PendingResolution { resolution, .. } => {
            match resolution.as_str() {
                "confirmed" => {
                    behaviors.insert(OracleBehavior::PendingConfirmed);
                }
                "rolled_back" => {
                    behaviors.insert(OracleBehavior::PendingRolledBack);
                }
                _ => {}
            };
        }
        TraceExpectation::ExpectedError { .. } => {
            behaviors.insert(OracleBehavior::ExpectedError);
        }
        TraceExpectation::AdminPolicy { .. } => {
            behaviors.insert(OracleBehavior::AdminPolicyObserved);
        }
        TraceExpectation::ClientState {
            member_count,
            received_payloads,
            added_members,
            removed_members,
            ..
        } => {
            behaviors.insert(OracleBehavior::ClientState);
            if *member_count >= 20 {
                behaviors.insert(OracleBehavior::LargeGroupObserved);
            }
            if received_payloads
                .as_ref()
                .is_some_and(|payloads| !payloads.is_empty())
            {
                behaviors.insert(OracleBehavior::DeliveredPayload);
            }
            if added_members
                .as_ref()
                .is_some_and(|members| !members.is_empty())
            {
                behaviors.insert(OracleBehavior::MemberAdded);
            }
            if removed_members
                .as_ref()
                .is_some_and(|members| !members.is_empty())
            {
                behaviors.insert(OracleBehavior::MemberRemoved);
            }
        }
        TraceExpectation::ApplicationPayloadMultiset { payloads, .. } => {
            behaviors.insert(OracleBehavior::ClientState);
            if !payloads.is_empty() {
                behaviors.insert(OracleBehavior::DeliveredPayload);
            }
        }
        TraceExpectation::GroupProfile { .. } | TraceExpectation::AccountDevicesState { .. } => {
            behaviors.insert(OracleBehavior::ClientState);
        }
        TraceExpectation::GroupCiphersuite { .. } => {
            behaviors.insert(OracleBehavior::GroupCiphersuiteObserved);
        }
        TraceExpectation::ClientsConverged {
            clients,
            member_count,
            ..
        } => {
            if has_at_least_two_unique_clients(clients) {
                behaviors.insert(OracleBehavior::ClientConvergence);
            }
            if member_count.is_some_and(|count| count >= 20) {
                behaviors.insert(OracleBehavior::LargeGroupObserved);
            }
        }
        TraceExpectation::ClientsExactlyEquivalent { clients } => {
            if has_at_least_two_unique_clients(clients) {
                behaviors.insert(OracleBehavior::ClientConvergence);
                behaviors.insert(OracleBehavior::ExactStateEquivalence);
            }
        }
        TraceExpectation::ClientsNotEquivalent { .. } => {
            behaviors.insert(OracleBehavior::ExactStateNonEquivalence);
        }
        TraceExpectation::ScenarioInputLedger { entries, .. } => {
            behaviors.insert(OracleBehavior::ScenarioInputDisposition);
            if entries.iter().any(|entry| entry.delivered > 0) {
                behaviors.insert(OracleBehavior::DeliveredPayload);
            }
            if entries.iter().any(|entry| entry.deduplicated > 0) {
                behaviors.insert(OracleBehavior::ReplayDeduplication);
            }
            if entries.iter().any(|entry| !entry.invalidated.is_empty()) {
                behaviors.insert(OracleBehavior::AppInvalidated);
            }
        }
        TraceExpectation::NoPendingWork { .. }
        | TraceExpectation::NoPendingWorkExceptRetainedJoinCommit { .. } => {
            behaviors.insert(OracleBehavior::NoPendingWorkObserved);
        }
        TraceExpectation::ClientsBidirectionallyDecryptable { .. } => {
            behaviors.insert(OracleBehavior::BidirectionalDecryptabilityObserved);
            // A successful active probe is itself application-message delivery
            // evidence in every requested direction. Do not require a second,
            // unrelated payload expectation merely because the probe sends app
            // messages internally.
            behaviors.insert(OracleBehavior::DeliveredPayload);
        }
        TraceExpectation::ClientEpochChanges { .. } => {
            behaviors.insert(OracleBehavior::EpochChanged);
        }
        TraceExpectation::ConvergenceDecision { .. } => {
            behaviors.insert(OracleBehavior::ConvergenceDecisionObserved);
        }
    }
}

const POST_FAULT_RECOVERY_BEHAVIORS: &[OracleBehavior] = &[
    OracleBehavior::ClientConvergence,
    OracleBehavior::ExactStateEquivalence,
    OracleBehavior::BidirectionalDecryptabilityObserved,
    OracleBehavior::NoPendingWorkObserved,
    OracleBehavior::QuiescenceState,
];

const VIRTUAL_TIME_BEHAVIORS: &[OracleBehavior] = &[
    OracleBehavior::QuiescenceState,
    OracleBehavior::NoPendingWorkObserved,
];

fn requires_post_fault_recovery(stimulus: ScenarioStimulus) -> bool {
    matches!(
        stimulus,
        ScenarioStimulus::QueueDrop
            | ScenarioStimulus::Partition
            | ScenarioStimulus::Restart
            | ScenarioStimulus::OfflineReconnect
            | ScenarioStimulus::ProcessCrash
            | ScenarioStimulus::StorageFault
            | ScenarioStimulus::RetainedRelaySync
            | ScenarioStimulus::RelayHistoryControl
            | ScenarioStimulus::RelayHistoryReconciliation
    )
}

fn weak_oracle_warnings_for_timeline(
    timeline: &StepTimeline,
    expected_trace: Option<&ScenarioTrace>,
    expected_outcomes: &[TraceExpectation],
    oracle_behaviors: &[OracleBehavior],
) -> Vec<OracleCoverageWarning> {
    timeline
        .stimuli
        .iter()
        .filter_map(|&stimulus| {
            if stimulus == ScenarioStimulus::VirtualTimeAdvance
                && let Some(advance_step) = timeline.last_advance_time_step
            {
                let post_advance = timeline.declared_behaviors_after(
                    advance_step,
                    expected_trace,
                    expected_outcomes,
                );
                if VIRTUAL_TIME_BEHAVIORS
                    .iter()
                    .any(|behavior| post_advance.contains(behavior))
                {
                    return None;
                }
                return Some(OracleCoverageWarning {
                    stimulus,
                    expected_any_of: VIRTUAL_TIME_BEHAVIORS.to_vec(),
                    message: format!(
                        "scenario advances virtual time at step {advance_step} without a subsequent quiescence or no-pending-work check"
                    ),
                });
            }

            if requires_post_fault_recovery(stimulus)
                && let Some(&fault_step) = timeline.last_stimulus_step.get(&stimulus)
            {
                let post_fault = timeline.declared_behaviors_after(
                    fault_step,
                    expected_trace,
                    expected_outcomes,
                );
                if POST_FAULT_RECOVERY_BEHAVIORS
                    .iter()
                    .any(|behavior| post_fault.contains(behavior))
                {
                    return None;
                }
                return Some(OracleCoverageWarning {
                    stimulus,
                    expected_any_of: POST_FAULT_RECOVERY_BEHAVIORS.to_vec(),
                    message: format!(
                        "scenario includes {stimulus:?} at step {fault_step} without a subsequent post-fault convergence, decryptability, no-pending-work, or quiescence check"
                    ),
                });
            }

            let expected_any_of = recommended_behaviors(stimulus);
            if expected_any_of.is_empty()
                || expected_any_of
                    .iter()
                    .any(|behavior| oracle_behaviors.contains(behavior))
            {
                return None;
            }
            Some(OracleCoverageWarning {
                stimulus,
                expected_any_of: expected_any_of.to_vec(),
                message: format!(
                    "scenario includes {stimulus:?} but no expectation checks the matching behavior"
                ),
            })
        })
        .collect()
}

fn recommended_behaviors(stimulus: ScenarioStimulus) -> &'static [OracleBehavior] {
    match stimulus {
        ScenarioStimulus::CreateGroup => &[
            OracleBehavior::PendingConfirmed,
            OracleBehavior::ClientState,
        ],
        ScenarioStimulus::InviteMembers => &[
            OracleBehavior::PendingConfirmed,
            OracleBehavior::MemberAdded,
            OracleBehavior::ClientConvergence,
            OracleBehavior::ClientState,
        ],
        ScenarioStimulus::RemoveMembers => &[
            OracleBehavior::PendingConfirmed,
            OracleBehavior::MemberRemoved,
            OracleBehavior::ClientConvergence,
            OracleBehavior::ClientState,
        ],
        ScenarioStimulus::SelfUpdate => &[
            OracleBehavior::PendingConfirmed,
            OracleBehavior::EpochChanged,
            OracleBehavior::ClientConvergence,
        ],
        ScenarioStimulus::GroupDataUpdate => &[
            OracleBehavior::PendingConfirmed,
            OracleBehavior::PendingRolledBack,
            OracleBehavior::EpochChanged,
            OracleBehavior::ClientConvergence,
        ],
        ScenarioStimulus::AdminPolicyUpdate => &[
            OracleBehavior::PendingConfirmed,
            OracleBehavior::ExpectedError,
            OracleBehavior::AdminPolicyObserved,
            OracleBehavior::ClientConvergence,
        ],
        ScenarioStimulus::AccountDevicesActivation => &[
            OracleBehavior::PendingConfirmed,
            OracleBehavior::ExpectedError,
            OracleBehavior::EpochChanged,
            OracleBehavior::ClientConvergence,
        ],
        ScenarioStimulus::GroupReinit => &[
            OracleBehavior::GroupCiphersuiteObserved,
            OracleBehavior::PendingConfirmed,
            OracleBehavior::ClientConvergence,
            OracleBehavior::ClientState,
        ],
        ScenarioStimulus::PublishConfirm => &[OracleBehavior::PendingConfirmed],
        ScenarioStimulus::PublishFail => &[OracleBehavior::PendingRolledBack],
        ScenarioStimulus::AppMessage => &[
            OracleBehavior::DeliveredPayload,
            OracleBehavior::AppInvalidated,
        ],
        ScenarioStimulus::BidirectionalDecryptabilityProbe => {
            &[OracleBehavior::BidirectionalDecryptabilityObserved]
        }
        ScenarioStimulus::Leave => &[
            OracleBehavior::MemberRemoved,
            OracleBehavior::ClientConvergence,
            OracleBehavior::ClientState,
        ],
        ScenarioStimulus::QueueDuplicate
        | ScenarioStimulus::QueueDelay
        | ScenarioStimulus::QueueReorder => &[
            OracleBehavior::ClientConvergence,
            OracleBehavior::ClientState,
            OracleBehavior::DeliveredPayload,
            OracleBehavior::AppInvalidated,
        ],
        ScenarioStimulus::QueueDrop
        | ScenarioStimulus::Partition
        | ScenarioStimulus::Restart
        | ScenarioStimulus::OfflineReconnect
        | ScenarioStimulus::ProcessCrash
        | ScenarioStimulus::StorageFault
        | ScenarioStimulus::RetainedRelaySync
        | ScenarioStimulus::RelayHistoryControl
        | ScenarioStimulus::RelayHistoryReconciliation => POST_FAULT_RECOVERY_BEHAVIORS,
        ScenarioStimulus::LargeGroup => &[
            OracleBehavior::LargeGroupObserved,
            OracleBehavior::ClientConvergence,
            OracleBehavior::ClientState,
        ],
        ScenarioStimulus::MessageStorm => &[OracleBehavior::DeliveredPayload],
        ScenarioStimulus::CommitStorm => &[
            OracleBehavior::ClientConvergence,
            OracleBehavior::EpochChanged,
        ],
        ScenarioStimulus::MixedMessageCommitStorm => &[
            OracleBehavior::DeliveredPayload,
            OracleBehavior::ClientConvergence,
        ],
        ScenarioStimulus::CandidateGraph => &[OracleBehavior::SelectorDeterminism],
        ScenarioStimulus::CanonicalizationBatch => &[OracleBehavior::CanonicalDisposition],
        ScenarioStimulus::QuiescenceGate => &[OracleBehavior::QuiescenceState],
        ScenarioStimulus::CapabilityMatrix => &[OracleBehavior::CapabilityNegotiation],
        ScenarioStimulus::DeliveryProfile => &[OracleBehavior::ClientConvergence],
        ScenarioStimulus::StorageRestart => &[OracleBehavior::RestartEquivalence],
        ScenarioStimulus::Replay => &[
            OracleBehavior::IdempotentReplay,
            OracleBehavior::ReplayDeduplication,
        ],
        ScenarioStimulus::PublishLifecycle => &[OracleBehavior::PublishLifecycleChecked],
        ScenarioStimulus::VirtualTimeAdvance => VIRTUAL_TIME_BEHAVIORS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClientEventCounts, ClientObservation, ConformanceCanonicalStateSnapshot};

    fn observation(
        client: &str,
        epoch: u64,
        member_count: usize,
        group_name: &str,
    ) -> ClientObservation {
        ClientObservation {
            client: client.into(),
            epoch,
            member_count,
            group_name: group_name.into(),
            group_description: String::new(),
            canonical_state: None,
            scenario_input_ledger: Vec::new(),
            pending_work: None,
            event_counts: ClientEventCounts::default(),
            received_payloads: Vec::new(),
            added_members: Vec::new(),
            withdrawn_added_members: Vec::new(),
            removed_members: Vec::new(),
            epoch_changes: Vec::new(),
            app_invalidations: Vec::new(),
            convergence_decisions: Vec::new(),
        }
    }

    fn trace(observations: Vec<ClientObservation>) -> ScenarioTrace {
        ScenarioTrace {
            name: "oracle-convergence".into(),
            pending_resolutions: Vec::new(),
            errors: Vec::new(),
            admin_policies: Vec::new(),
            group_ciphersuites: Vec::new(),
            decryptability_probes: Vec::new(),
            observations,
        }
    }

    #[test]
    fn trace_behaviors_rejects_group_data_branch_fork_as_client_convergence() {
        let observed = trace(vec![
            observation("alice", 2, 21, "alice branch"),
            observation("bob", 2, 21, "bob branch"),
        ]);

        let behaviors = trace_behaviors(&observed);

        assert!(
            !behaviors.contains(&OracleBehavior::ClientConvergence),
            "same epoch/member_count with different group names is a branch fork, not convergence: {behaviors:#?}"
        );
    }

    #[test]
    fn trace_behaviors_accepts_shared_group_name_as_client_convergence() {
        let observed = trace(vec![
            observation("alice", 2, 21, "winner branch"),
            observation("bob", 2, 21, "winner branch"),
        ]);

        let behaviors = trace_behaviors(&observed);

        assert!(
            behaviors.contains(&OracleBehavior::ClientConvergence),
            "same epoch/member_count/group_name should count as convergence: {behaviors:#?}"
        );
    }

    #[test]
    fn trace_behaviors_finds_exact_equivalence_after_legacy_observations() {
        let mut alice_exact = observation("alice", 2, 2, "winner");
        alice_exact.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::default()));
        let mut bob_exact = observation("bob", 2, 2, "winner");
        bob_exact.canonical_state = alice_exact.canonical_state.clone();
        let observed = trace(vec![
            observation("alice", 2, 2, "winner"),
            observation("bob", 2, 2, "winner"),
            alice_exact,
            bob_exact,
        ]);

        assert!(
            trace_behaviors(&observed).contains(&OracleBehavior::ExactStateEquivalence),
            "legacy observations must not hide a later equivalent exact sample"
        );
    }

    #[test]
    fn strict_oracle_records_satisfied_exact_non_equivalence() {
        let mut david = observation("david", 2, 3, "winner");
        david.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::default()));
        let mut eve = observation("eve", 2, 3, "loser");
        let mut eve_state =
            Box::<cgka_engine::conformance_snapshot::ConformanceGroupSnapshot>::default();
        eve_state.epoch = 9;
        eve.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(eve_state));
        let expectation = TraceExpectation::ClientsNotEquivalent {
            clients: vec!["david".into(), "eve".into()],
            reason: "named branch split".into(),
        };
        let spec = ScenarioSpec {
            name: "oracle/non-equivalence".into(),
            spec_version: "2".into(),
            clients: vec!["david".into(), "eve".into()],
            topology: Default::default(),
            steps: Vec::new(),
        };

        let report = build_scenario_oracle_report(
            &spec,
            None,
            std::slice::from_ref(&expectation),
            &trace(vec![david, eve]),
            &[],
            &[],
        );

        assert!(
            report
                .observed_behaviors
                .contains(&OracleBehavior::ExactStateNonEquivalence)
        );
        assert!(report.missing_observed_behaviors.is_empty());
    }

    #[test]
    fn strict_oracle_records_subset_exact_equivalence_beside_divergent_branch_devices() {
        // alice and bob share one exact snapshot; david stays on a divergent
        // branch. The global all-observations heuristic cannot see the
        // alice/bob agreement, so the passing subset expectation must carry
        // the observed-equivalence evidence.
        let mut alice = observation("alice", 2, 3, "winner");
        alice.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::default()));
        let mut bob = observation("bob", 2, 3, "winner");
        bob.canonical_state = alice.canonical_state.clone();
        let mut david = observation("david", 2, 3, "loser");
        let mut david_state =
            Box::<cgka_engine::conformance_snapshot::ConformanceGroupSnapshot>::default();
        david_state.epoch = 9;
        david.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(david_state));
        let expectation = TraceExpectation::ClientsExactlyEquivalent {
            clients: vec!["alice".into(), "bob".into()],
        };
        let spec = ScenarioSpec {
            name: "oracle/subset-equivalence".into(),
            spec_version: "2".into(),
            clients: vec!["alice".into(), "bob".into(), "david".into()],
            topology: Default::default(),
            steps: Vec::new(),
        };

        let report = build_scenario_oracle_report(
            &spec,
            None,
            std::slice::from_ref(&expectation),
            &trace(vec![alice, bob, david]),
            &[],
            &[],
        );

        assert!(
            report
                .observed_behaviors
                .contains(&OracleBehavior::ExactStateEquivalence)
        );
        assert!(
            report
                .observed_behaviors
                .contains(&OracleBehavior::ClientConvergence)
        );
        assert!(report.missing_observed_behaviors.is_empty());
    }

    #[test]
    fn bidirectional_probe_expectation_is_application_delivery_evidence() {
        let behaviors = expected_behaviors(
            None,
            &[TraceExpectation::ClientsBidirectionallyDecryptable {
                clients: vec!["alice".into(), "bob".into()],
            }],
        );

        assert!(behaviors.contains(&OracleBehavior::BidirectionalDecryptabilityObserved));
        assert!(behaviors.contains(&OracleBehavior::DeliveredPayload));
    }

    fn payload_count_assertion(
        client: &str,
        payload: &str,
        count: usize,
    ) -> crate::ScenarioAssertionV2 {
        crate::ScenarioAssertionV2::Exactly {
            predicate: crate::ScenarioPredicateV2::PayloadCount {
                client: client.into(),
                payload: payload.into(),
                count,
            },
        }
    }

    fn payload_count_observation(
        assertion: crate::ScenarioAssertionV2,
        passed: bool,
    ) -> crate::ScenarioAssertionObservationV2 {
        crate::ScenarioAssertionObservationV2 {
            step_index: 1,
            assertion,
            passed,
            samples: 1,
            elapsed_virtual_ms: 0,
            wall_timeout_ms: None,
            elapsed_wall_ms: None,
            final_actual: serde_json::json!(if passed { 1 } else { 0 }),
        }
    }

    fn passing_payload_count_observations(
        spec: &ScenarioSpec,
    ) -> Vec<crate::ScenarioAssertionObservationV2> {
        spec.steps
            .iter()
            .enumerate()
            .filter_map(|(step_index, step)| {
                let mut step = step;
                while let ScenarioStep::InGroup { action, .. } = step {
                    step = action.as_ref();
                }
                let ScenarioStep::Assert { assertion } = step else {
                    return None;
                };
                positive_assertion_behaviors(assertion)
                    .contains(&OracleBehavior::DeliveredPayload)
                    .then(|| crate::ScenarioAssertionObservationV2 {
                        step_index,
                        assertion: assertion.clone(),
                        passed: true,
                        samples: 1,
                        elapsed_virtual_ms: 0,
                        wall_timeout_ms: None,
                        elapsed_wall_ms: None,
                        final_actual: serde_json::json!(1),
                    })
            })
            .collect()
    }

    #[test]
    fn positive_payload_count_assert_covers_app_message() {
        let assertion = payload_count_assertion("carol", "eve-witness", 1);
        let spec = ScenarioSpec {
            name: "payload-count-covers-app".into(),
            spec_version: "2".into(),
            topology: Default::default(),
            clients: vec!["alice".into(), "carol".into()],
            steps: vec![
                ScenarioStep::SendAppMessage {
                    sender: "alice".into(),
                    payload: "eve-witness".into(),
                },
                ScenarioStep::Assert {
                    assertion: assertion.clone(),
                },
            ],
        };
        let undeclared_execution =
            build_scenario_oracle_report(&spec, None, &[], &trace(Vec::new()), &[], &[]);
        assert!(
            undeclared_execution
                .oracle_behaviors
                .contains(&OracleBehavior::DeliveredPayload),
            "{undeclared_execution:#?}"
        );
        assert!(
            undeclared_execution.weak_oracle_warnings.is_empty(),
            "{:#?}",
            undeclared_execution.weak_oracle_warnings
        );
        assert!(
            undeclared_execution
                .missing_observed_behaviors
                .contains(&OracleBehavior::DeliveredPayload),
            "a declared assert without a passing observation must remain missing: {undeclared_execution:#?}"
        );

        let failed = build_scenario_oracle_report(
            &spec,
            None,
            &[],
            &trace(Vec::new()),
            &[payload_count_observation(assertion.clone(), false)],
            &[],
        );
        assert!(
            failed
                .missing_observed_behaviors
                .contains(&OracleBehavior::DeliveredPayload),
            "a failed payload-count assert is not observed delivery: {failed:#?}"
        );

        let report = build_scenario_oracle_report(
            &spec,
            None,
            &[],
            &trace(Vec::new()),
            &[payload_count_observation(assertion, true)],
            &[],
        );
        assert!(
            report
                .observed_behaviors
                .contains(&OracleBehavior::DeliveredPayload),
            "{report:#?}"
        );
        assert!(report.missing_observed_behaviors.is_empty(), "{report:#?}");
        assert!(
            report.weak_oracle_warnings.is_empty(),
            "{:#?}",
            report.weak_oracle_warnings
        );
    }

    #[test]
    fn zero_payload_count_assert_does_not_cover_app_message() {
        let spec = ScenarioSpec {
            name: "payload-absent-does-not-cover-app".into(),
            spec_version: "2".into(),
            topology: Default::default(),
            clients: vec!["alice".into(), "carol".into()],
            steps: vec![
                ScenarioStep::SendAppMessage {
                    sender: "alice".into(),
                    payload: "david-witness".into(),
                },
                ScenarioStep::Assert {
                    assertion: payload_count_assertion("carol", "david-witness", 0),
                },
            ],
        };
        let report = build_scenario_oracle_report(&spec, None, &[], &trace(Vec::new()), &[], &[]);
        assert!(
            !report
                .oracle_behaviors
                .contains(&OracleBehavior::DeliveredPayload),
            "{report:#?}"
        );
        assert!(
            report
                .weak_oracle_warnings
                .iter()
                .any(|warning| warning.stimulus == ScenarioStimulus::AppMessage),
            "{:#?}",
            report.weak_oracle_warnings
        );
    }

    #[test]
    fn app_witness_value_family_covers_app_message_under_strict_oracle() {
        let generated = crate::generate_adversarial_reliability_case(7, 9);
        assert!(
            generated.scenario.name.contains("app-witness-value"),
            "{}",
            generated.scenario.name
        );
        let passing = passing_payload_count_observations(&generated.scenario);
        assert!(
            !passing.is_empty(),
            "app-witness-value must declare positive payload-count asserts"
        );
        let report = build_scenario_oracle_report(
            &generated.scenario,
            None,
            &generated.expected_outcomes,
            &trace(Vec::new()),
            &passing,
            &[],
        );
        assert!(
            report
                .weak_oracle_warnings
                .iter()
                .all(|warning| warning.stimulus != ScenarioStimulus::AppMessage),
            "{:#?}",
            report.weak_oracle_warnings
        );
        assert!(
            report
                .observed_behaviors
                .contains(&OracleBehavior::DeliveredPayload),
            "{report:#?}"
        );
        assert!(
            !report
                .missing_observed_behaviors
                .contains(&OracleBehavior::DeliveredPayload),
            "{report:#?}"
        );
    }

    #[test]
    fn virtual_time_accepts_fixed_point_or_exact_no_pending_evidence() {
        let with_quiescence = bare_spec(
            "oracle/vt-quiescence",
            &["alice"],
            vec![
                ScenarioStep::AdvanceTime { delta_ms: 1_000 },
                ScenarioStep::AwaitQuiescence {
                    policy: Default::default(),
                },
            ],
        );
        assert!(
            build_scenario_oracle_report(&with_quiescence, None, &[], &trace(Vec::new()), &[], &[])
                .weak_oracle_warnings
                .is_empty()
        );

        let only_quiescence = bare_spec(
            "oracle/vt-await-only",
            &["alice"],
            vec![ScenarioStep::AwaitQuiescence {
                policy: Default::default(),
            }],
        );
        assert!(
            build_scenario_oracle_report(&only_quiescence, None, &[], &trace(Vec::new()), &[], &[])
                .weak_oracle_warnings
                .is_empty()
        );

        let with_exact = bare_spec(
            "oracle/vt-no-pending",
            &["alice"],
            vec![
                ScenarioStep::AdvanceTime { delta_ms: 1_000 },
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into()],
                },
            ],
        );
        assert!(
            build_scenario_oracle_report(
                &with_exact,
                None,
                &[TraceExpectation::NoPendingWork {
                    clients: vec!["alice".into()],
                }],
                &trace(Vec::new()),
                &[],
                &[],
            )
            .weak_oracle_warnings
            .is_empty()
        );

        let bare_advance = bare_spec(
            "oracle/vt-missing",
            &["alice"],
            vec![ScenarioStep::AdvanceTime { delta_ms: 1_000 }],
        );
        assert_eq!(
            build_scenario_oracle_report(&bare_advance, None, &[], &trace(Vec::new()), &[], &[])
                .weak_oracle_warnings
                .first()
                .map(|warning| warning.expected_any_of.as_slice()),
            Some(VIRTUAL_TIME_BEHAVIORS)
        );
    }

    fn bare_spec(name: &str, clients: &[&str], steps: Vec<ScenarioStep>) -> ScenarioSpec {
        ScenarioSpec {
            name: name.into(),
            spec_version: "3".into(),
            topology: Default::default(),
            clients: clients.iter().map(|client| (*client).into()).collect(),
            steps,
        }
    }

    fn post_fault_step_cases() -> Vec<(ScenarioStimulus, ScenarioStep)> {
        vec![
            (
                ScenarioStimulus::QueueDrop,
                ScenarioStep::OmitMessage {
                    selector: crate::ScenarioMessageSelectorV2::default(),
                },
            ),
            (
                ScenarioStimulus::Partition,
                ScenarioStep::SetPartition {
                    allow: vec!["alice".into()],
                },
            ),
            (
                ScenarioStimulus::Restart,
                ScenarioStep::RestartClient {
                    client: "alice".into(),
                },
            ),
            (
                ScenarioStimulus::ProcessCrash,
                ScenarioStep::CrashProcess {
                    process: "process:alice".into(),
                },
            ),
            (
                ScenarioStimulus::StorageFault,
                ScenarioStep::InjectStorageFault {
                    fault: crate::ScenarioStorageFaultV2 {
                        target: "alice".into(),
                        kind: crate::ScenarioStorageFaultKind::ReadFailure,
                        operations: 1,
                    },
                },
            ),
            (
                ScenarioStimulus::RetainedRelaySync,
                ScenarioStep::SyncRelayHistory {
                    clients: vec!["alice".into()],
                    sync: crate::ScenarioRelaySyncModeV2::FullHistory,
                },
            ),
            (
                ScenarioStimulus::OfflineReconnect,
                ScenarioStep::ReconnectClient {
                    client: "alice".into(),
                },
            ),
            (
                ScenarioStimulus::RelayHistoryControl,
                ScenarioStep::ConfigureRelay {
                    relay: "relay:shared".into(),
                    order: crate::ScenarioRelayOrderV2::Natural,
                    duplicate_copies: 1,
                },
            ),
            (
                ScenarioStimulus::RelayHistoryReconciliation,
                ScenarioStep::ReconcileRelayHistories {
                    relays: vec!["relay:a".into(), "relay:b".into()],
                },
            ),
        ]
    }

    #[test]
    fn post_fault_stimuli_reject_bare_client_state_and_payload_only_expectations() {
        let client_state_with_payload = TraceExpectation::ClientState {
            client: "alice".into(),
            epoch: 1,
            member_count: 2,
            received_payloads: Some(vec!["post-fault".into()]),
            added_members: None,
            removed_members: None,
        };
        for (stimulus, fault_step) in post_fault_step_cases() {
            let spec = bare_spec(
                &format!("oracle/post-fault-bare-{stimulus:?}"),
                &["alice", "bob"],
                vec![
                    fault_step,
                    ScenarioStep::Observe {
                        clients: vec!["alice".into()],
                    },
                ],
            );
            let report = build_scenario_oracle_report(
                &spec,
                None,
                std::slice::from_ref(&client_state_with_payload),
                &trace(Vec::new()),
                &[],
                &[],
            );
            let warning = report
                .weak_oracle_warnings
                .iter()
                .find(|warning| warning.stimulus == stimulus)
                .unwrap_or_else(|| {
                    panic!(
                        "{stimulus:?} must not be satisfied by bare ClientState/DeliveredPayload: {:#?}",
                        report.weak_oracle_warnings
                    )
                });
            assert!(
                !warning
                    .expected_any_of
                    .contains(&OracleBehavior::ClientState)
                    && !warning
                        .expected_any_of
                        .contains(&OracleBehavior::DeliveredPayload),
                "{stimulus:?} warning must require post-fault recovery behaviors: {warning:#?}"
            );
        }
    }

    #[test]
    fn post_fault_stimuli_require_post_fault_step_order() {
        let outcomes = vec![
            TraceExpectation::ClientsConverged {
                clients: vec!["alice".into(), "bob".into()],
                epoch: None,
                member_count: Some(2),
            },
            TraceExpectation::ClientsExactlyEquivalent {
                clients: vec!["alice".into(), "bob".into()],
            },
            TraceExpectation::ClientsBidirectionallyDecryptable {
                clients: vec!["alice".into(), "bob".into()],
            },
            TraceExpectation::NoPendingWork {
                clients: vec!["alice".into(), "bob".into()],
            },
        ];

        for (stimulus, fault_step) in post_fault_step_cases() {
            let pre_fault_only = bare_spec(
                &format!("oracle/pre-fault-only-{stimulus:?}"),
                &["alice", "bob"],
                vec![
                    ScenarioStep::ObserveExact {
                        clients: vec!["alice".into(), "bob".into()],
                    },
                    ScenarioStep::ProbeBidirectionalDecryptability {
                        clients: vec!["alice".into(), "bob".into()],
                    },
                    ScenarioStep::AwaitQuiescence {
                        policy: Default::default(),
                    },
                    fault_step,
                ],
            );
            let report = build_scenario_oracle_report(
                &pre_fault_only,
                None,
                &outcomes,
                &trace(Vec::new()),
                &[],
                &[],
            );
            assert!(
                report
                    .weak_oracle_warnings
                    .iter()
                    .any(|warning| warning.stimulus == stimulus),
                "pre-fault observations/probes/quiescence must not satisfy {stimulus:?}: {:#?}",
                report.weak_oracle_warnings
            );

            let mut partial_post_fault = pre_fault_only.clone();
            partial_post_fault.steps.push(ScenarioStep::ObserveExact {
                clients: vec!["alice".into()],
            });
            let partial_report = build_scenario_oracle_report(
                &partial_post_fault,
                None,
                &[
                    TraceExpectation::ClientsExactlyEquivalent {
                        clients: vec!["alice".into(), "bob".into()],
                    },
                    TraceExpectation::NoPendingWork {
                        clients: vec!["alice".into(), "bob".into()],
                    },
                ],
                &trace(Vec::new()),
                &[],
                &[],
            );
            assert!(
                partial_report
                    .weak_oracle_warnings
                    .iter()
                    .any(|warning| warning.stimulus == stimulus),
                "post-fault ObserveExact covering only alice must not satisfy bob's expectation for {stimulus:?}: {:#?}",
                partial_report.weak_oracle_warnings
            );

            let mut complete_post_fault = pre_fault_only;
            complete_post_fault.steps.push(ScenarioStep::ObserveExact {
                clients: vec!["alice".into(), "bob".into()],
            });
            let complete_report = build_scenario_oracle_report(
                &complete_post_fault,
                None,
                &outcomes,
                &trace(Vec::new()),
                &[],
                &[],
            );
            assert!(
                complete_report
                    .weak_oracle_warnings
                    .iter()
                    .all(|warning| warning.stimulus != stimulus),
                "post-fault ObserveExact covering all clients must satisfy {stimulus:?}: {:#?}",
                complete_report.weak_oracle_warnings
            );
        }
    }

    #[test]
    fn legacy_observe_before_fault_is_not_credited_as_post_fault_convergence_after_observe_exact() {
        // `ClientsConverged` evaluates against `client_legacy_observation`,
        // which prefers the latest non-exact `Observe` and ignores a later
        // `ObserveExact`. A pre-fault `Observe` + post-fault `ObserveExact`
        // must therefore NOT let `ClientsConverged` satisfy the fault.
        let spec = bare_spec(
            "oracle/legacy-observe-before-restart",
            &["alice", "bob"],
            vec![
                ScenarioStep::Observe {
                    clients: vec!["alice".into(), "bob".into()],
                },
                ScenarioStep::RestartClient {
                    client: "alice".into(),
                },
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into(), "bob".into()],
                },
            ],
        );
        let outcomes = vec![TraceExpectation::ClientsConverged {
            clients: vec!["alice".into(), "bob".into()],
            epoch: None,
            member_count: Some(2),
        }];
        let report =
            build_scenario_oracle_report(&spec, None, &outcomes, &trace(Vec::new()), &[], &[]);
        assert!(
            report
                .weak_oracle_warnings
                .iter()
                .any(|warning| warning.stimulus == ScenarioStimulus::Restart),
            "ClientsConverged bound to pre-restart Observe must not satisfy Restart: {:#?}",
            report.weak_oracle_warnings
        );

        let mut with_post_legacy = spec;
        with_post_legacy.steps.push(ScenarioStep::Observe {
            clients: vec!["alice".into(), "bob".into()],
        });
        let post_report = build_scenario_oracle_report(
            &with_post_legacy,
            None,
            &outcomes,
            &trace(Vec::new()),
            &[],
            &[],
        );
        assert!(
            post_report
                .weak_oracle_warnings
                .iter()
                .all(|warning| warning.stimulus != ScenarioStimulus::Restart),
            "post-restart Observe must satisfy ClientsConverged: {:#?}",
            post_report.weak_oracle_warnings
        );
    }

    #[test]
    fn single_client_convergence_or_equivalence_does_not_satisfy_post_fault_recovery() {
        let base_steps = vec![
            ScenarioStep::RestartClient {
                client: "alice".into(),
            },
            ScenarioStep::ObserveExact {
                clients: vec!["alice".into()],
            },
        ];
        for (label, outcomes) in [
            (
                "single-client ClientsConverged",
                vec![TraceExpectation::ClientsConverged {
                    clients: vec!["alice".into()],
                    epoch: Some(1),
                    member_count: Some(2),
                }],
            ),
            (
                "duplicate single-client ClientsConverged",
                vec![TraceExpectation::ClientsConverged {
                    clients: vec!["alice".into(), "alice".into()],
                    epoch: Some(1),
                    member_count: Some(2),
                }],
            ),
            (
                "single-client ClientsExactlyEquivalent",
                vec![TraceExpectation::ClientsExactlyEquivalent {
                    clients: vec!["alice".into()],
                }],
            ),
        ] {
            let spec = bare_spec(label, &["alice", "bob"], base_steps.clone());
            let report =
                build_scenario_oracle_report(&spec, None, &outcomes, &trace(Vec::new()), &[], &[]);
            assert!(
                report
                    .weak_oracle_warnings
                    .iter()
                    .any(|warning| warning.stimulus == ScenarioStimulus::Restart),
                "{label} must not satisfy Restart: {:#?}",
                report.weak_oracle_warnings
            );
        }

        let single_client_assert_spec = bare_spec(
            "oracle/single-client-exact-assert",
            &["alice", "bob"],
            vec![
                ScenarioStep::RestartClient {
                    client: "alice".into(),
                },
                ScenarioStep::Assert {
                    assertion: crate::ScenarioAssertionV2::Exactly {
                        predicate: crate::ScenarioPredicateV2::ClientsExactlyEquivalent {
                            clients: vec!["alice".into()],
                        },
                    },
                },
            ],
        );
        let assert_report = build_scenario_oracle_report(
            &single_client_assert_spec,
            None,
            &[],
            &trace(Vec::new()),
            &[],
            &[],
        );
        assert!(
            assert_report
                .weak_oracle_warnings
                .iter()
                .any(|warning| warning.stimulus == ScenarioStimulus::Restart),
            "single-client ClientsExactlyEquivalent assert must not satisfy Restart: {:#?}",
            assert_report.weak_oracle_warnings
        );
    }

    #[test]
    fn expected_trace_pending_work_after_advance_time_does_not_satisfy_virtual_time() {
        let spec = bare_spec(
            "oracle/expected-trace-pending-after-advance",
            &["alice"],
            vec![
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into()],
                },
                ScenarioStep::AdvanceTime { delta_ms: 1_000 },
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into()],
                },
            ],
        );
        let mut pre_idle = observation("alice", 1, 1, "g");
        pre_idle.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::default()));
        pre_idle.pending_work = Some(crate::PendingWorkObservation::default());

        let mut post_busy = observation("alice", 1, 1, "g");
        post_busy.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::default()));
        let busy = crate::PendingWorkObservation {
            scenario_inputs_pending: 1,
            ..Default::default()
        };
        post_busy.pending_work = Some(busy);

        let busy_expected_trace = trace(vec![pre_idle.clone(), post_busy]);
        let busy_report = build_scenario_oracle_report(
            &spec,
            Some(&busy_expected_trace),
            &[],
            &busy_expected_trace,
            &[],
            &[],
        );
        assert!(
            busy_report
                .weak_oracle_warnings
                .iter()
                .any(|warning| warning.stimulus == ScenarioStimulus::VirtualTimeAdvance),
            "pre-advance empty pending_work must not satisfy AdvanceTime when post-advance snapshot still has pending work: {:#?}",
            busy_report.weak_oracle_warnings
        );

        let idle_expected_trace = trace(vec![pre_idle.clone(), pre_idle]);
        let idle_report = build_scenario_oracle_report(
            &spec,
            Some(&idle_expected_trace),
            &[],
            &idle_expected_trace,
            &[],
            &[],
        );
        assert!(
            idle_report
                .weak_oracle_warnings
                .iter()
                .all(|warning| warning.stimulus != ScenarioStimulus::VirtualTimeAdvance),
            "post-advance idle exact snapshot in expected_trace must satisfy AdvanceTime: {:#?}",
            idle_report.weak_oracle_warnings
        );
    }

    #[test]
    fn virtual_time_advance_requires_post_advance_quiescence_or_no_pending_work() {
        let no_pending_assert = crate::ScenarioAssertionV2::Exactly {
            predicate: crate::ScenarioPredicateV2::NoPendingWork {
                clients: vec!["alice".into()],
            },
        };
        let pre_advance_only = bare_spec(
            "oracle/pre-advance-only",
            &["alice"],
            vec![
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into()],
                },
                ScenarioStep::AwaitQuiescence {
                    policy: Default::default(),
                },
                ScenarioStep::Assert {
                    assertion: no_pending_assert.clone(),
                },
                ScenarioStep::AdvanceTime { delta_ms: 1_000 },
            ],
        );
        let no_pending_outcome = vec![TraceExpectation::NoPendingWork {
            clients: vec!["alice".into()],
        }];
        let pre_report = build_scenario_oracle_report(
            &pre_advance_only,
            None,
            &no_pending_outcome,
            &trace(Vec::new()),
            &[],
            &[],
        );
        assert!(
            pre_report
                .weak_oracle_warnings
                .iter()
                .any(|warning| warning.stimulus == ScenarioStimulus::VirtualTimeAdvance),
            "pre-advance quiescence/no-pending-work must not satisfy AdvanceTime: {:#?}",
            pre_report.weak_oracle_warnings
        );

        let mut with_post_exact = pre_advance_only.clone();
        with_post_exact.steps.push(ScenarioStep::ObserveExact {
            clients: vec!["alice".into()],
        });
        let exact_report = build_scenario_oracle_report(
            &with_post_exact,
            None,
            &no_pending_outcome,
            &trace(Vec::new()),
            &[],
            &[],
        );
        assert!(
            exact_report
                .weak_oracle_warnings
                .iter()
                .all(|warning| warning.stimulus != ScenarioStimulus::VirtualTimeAdvance),
            "post-advance ObserveExact + NoPendingWork must satisfy AdvanceTime: {:#?}",
            exact_report.weak_oracle_warnings
        );

        let mut with_post_quiescence = pre_advance_only.clone();
        with_post_quiescence
            .steps
            .push(ScenarioStep::AwaitQuiescence {
                policy: Default::default(),
            });
        let empty_progress = || crate::SubjectProgressSnapshot {
            schema_version: "1".into(),
            structural_token: "idle".into(),
            current_monotonic_ms: 0,
            runnable_engine_work: 0,
            runnable_work: 0,
            earliest_next_wake_monotonic_ms: None,
            deferred_retry_work: 0,
            outbound_awaiting_acknowledgement: 0,
            transport_queued_messages: 0,
            transport_delayed_messages: 0,
            transport_mailbox_messages: 0,
            scenario_inputs_pending: 0,
            terminal_blockers: Vec::new(),
            clients: Vec::new(),
        };
        let pre_only_quiescent = crate::QuiescenceObservation {
            step_index: 1,
            policy: Default::default(),
            status: crate::QuiescenceStatus::Quiescent,
            iterations: 1,
            work_units: 0,
            virtual_time_advanced_ms: 0,
            final_progress: empty_progress(),
        };
        let post_timed_out = crate::QuiescenceObservation {
            step_index: 4,
            policy: Default::default(),
            status: crate::QuiescenceStatus::TimedOut {
                watchdog: crate::QuiescenceWatchdog::Iterations,
                subsystems: vec!["engine".into()],
            },
            iterations: 10,
            work_units: 10,
            virtual_time_advanced_ms: 1_000,
            final_progress: empty_progress(),
        };
        let quiescence_failed_report = build_scenario_oracle_report(
            &with_post_quiescence,
            None,
            &[],
            &trace(Vec::new()),
            &[],
            &[pre_only_quiescent, post_timed_out],
        );
        assert!(
            quiescence_failed_report
                .weak_oracle_warnings
                .iter()
                .all(|warning| warning.stimulus != ScenarioStimulus::VirtualTimeAdvance),
            "declared post-advance AwaitQuiescence satisfies static oracle: {:#?}",
            quiescence_failed_report.weak_oracle_warnings
        );
        assert!(
            quiescence_failed_report
                .missing_observed_behaviors
                .contains(&OracleBehavior::QuiescenceState),
            "pre-advance quiescent observation must not hide failed post-advance quiescence: {quiescence_failed_report:#?}"
        );

        let mut with_post_assert = bare_spec(
            "oracle/post-advance-assert",
            &["alice"],
            vec![
                ScenarioStep::Assert {
                    assertion: no_pending_assert.clone(),
                },
                ScenarioStep::AdvanceTime { delta_ms: 1_000 },
                ScenarioStep::Assert {
                    assertion: no_pending_assert.clone(),
                },
            ],
        );
        let pre_assert_passed = crate::ScenarioAssertionObservationV2 {
            step_index: 0,
            assertion: no_pending_assert.clone(),
            passed: true,
            samples: 1,
            elapsed_virtual_ms: 0,
            wall_timeout_ms: None,
            elapsed_wall_ms: None,
            final_actual: serde_json::json!(true),
        };
        let post_assert_failed = crate::ScenarioAssertionObservationV2 {
            step_index: 2,
            assertion: no_pending_assert,
            passed: false,
            samples: 1,
            elapsed_virtual_ms: 1_000,
            wall_timeout_ms: None,
            elapsed_wall_ms: None,
            final_actual: serde_json::json!(false),
        };
        let assert_failed_report = build_scenario_oracle_report(
            &with_post_assert,
            None,
            &[],
            &trace(Vec::new()),
            &[pre_assert_passed, post_assert_failed],
            &[],
        );
        assert!(
            assert_failed_report
                .weak_oracle_warnings
                .iter()
                .all(|warning| warning.stimulus != ScenarioStimulus::VirtualTimeAdvance),
            "post-advance Assert(NoPendingWork) satisfies static oracle: {:#?}",
            assert_failed_report.weak_oracle_warnings
        );
        assert!(
            assert_failed_report
                .missing_observed_behaviors
                .contains(&OracleBehavior::NoPendingWorkObserved),
            "pre-advance passing Assert(NoPendingWork) must not hide failed post-advance assert: {assert_failed_report:#?}"
        );
        with_post_assert.steps.pop();
        let pre_assert_only_report = build_scenario_oracle_report(
            &with_post_assert,
            None,
            &[],
            &trace(Vec::new()),
            &[],
            &[],
        );
        assert!(
            pre_assert_only_report
                .weak_oracle_warnings
                .iter()
                .any(|warning| warning.stimulus == ScenarioStimulus::VirtualTimeAdvance),
            "pre-advance Assert(NoPendingWork) alone must fail VirtualTimeAdvance: {:#?}",
            pre_assert_only_report.weak_oracle_warnings
        );
    }

    #[test]
    fn public_app_post_fault_convergence_satisfies_recovery_without_engine_exact_steps() {
        let public_state_assert = crate::ScenarioAssertionV2::Eventually {
            predicate: crate::ScenarioPredicateV2::PublicGroupState {
                clients: vec!["alice".into(), "bob".into()],
                members: vec!["alice".into(), "bob".into()],
                admins: vec!["alice".into()],
                name: "group".into(),
                description: String::new(),
                minimum_epoch: 1,
            },
            max_iterations: 10,
        };
        let spec = bare_spec(
            "oracle/public-app-recovery",
            &["alice", "bob"],
            vec![
                ScenarioStep::RestartClient {
                    client: "bob".into(),
                },
                ScenarioStep::SyncRelayHistory {
                    clients: vec!["bob".into()],
                    sync: crate::ScenarioRelaySyncModeV2::FullHistory,
                },
                ScenarioStep::Assert {
                    assertion: public_state_assert.clone(),
                },
            ],
        );
        let report = build_scenario_oracle_report(
            &spec,
            None,
            &[],
            &trace(Vec::new()),
            &[crate::ScenarioAssertionObservationV2 {
                step_index: 2,
                assertion: public_state_assert,
                passed: true,
                samples: 1,
                elapsed_virtual_ms: 0,
                wall_timeout_ms: Some(1_000),
                elapsed_wall_ms: Some(10),
                final_actual: serde_json::json!(true),
            }],
            &[],
        );
        assert!(
            report.weak_oracle_warnings.is_empty(),
            "post-fault PublicGroupState assert across >=2 clients must satisfy public-app recovery: {:#?}",
            report.weak_oracle_warnings
        );
        assert!(
            report
                .observed_behaviors
                .contains(&OracleBehavior::ClientConvergence),
            "{report:#?}"
        );
        assert!(report.missing_observed_behaviors.is_empty(), "{report:#?}");
    }

    #[test]
    fn pre_cutoff_observe_exact_does_not_mask_failed_post_advance_or_post_fault_asserts() {
        let no_pending_assert = crate::ScenarioAssertionV2::Exactly {
            predicate: crate::ScenarioPredicateV2::NoPendingWork {
                clients: vec!["alice".into()],
            },
        };
        let advance_spec = bare_spec(
            "oracle/pre-advance-trace-does-not-mask-failed-assert",
            &["alice"],
            vec![
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into()],
                },
                ScenarioStep::AdvanceTime { delta_ms: 1_000 },
                ScenarioStep::Assert {
                    assertion: no_pending_assert.clone(),
                },
            ],
        );
        let mut pre_idle = observation("alice", 1, 1, "g");
        pre_idle.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::default()));
        pre_idle.pending_work = Some(crate::PendingWorkObservation::default());

        let failed_post_assert = crate::ScenarioAssertionObservationV2 {
            step_index: 2,
            assertion: no_pending_assert,
            passed: false,
            samples: 1,
            elapsed_virtual_ms: 1_000,
            wall_timeout_ms: None,
            elapsed_wall_ms: None,
            final_actual: serde_json::json!(false),
        };
        let advance_report = build_scenario_oracle_report(
            &advance_spec,
            None,
            &[],
            &trace(vec![pre_idle.clone()]),
            &[failed_post_assert],
            &[],
        );
        assert!(
            advance_report.weak_oracle_warnings.is_empty(),
            "{:#?}",
            advance_report.weak_oracle_warnings
        );
        assert!(
            advance_report
                .missing_observed_behaviors
                .contains(&OracleBehavior::NoPendingWorkObserved),
            "pre-advance idle ObserveExact must not mask a failed post-advance NoPendingWork assert: {advance_report:#?}"
        );

        let public_state_assert = crate::ScenarioAssertionV2::Eventually {
            predicate: crate::ScenarioPredicateV2::PublicGroupState {
                clients: vec!["alice".into(), "bob".into()],
                members: vec!["alice".into(), "bob".into()],
                admins: vec!["alice".into()],
                name: "g".into(),
                description: String::new(),
                minimum_epoch: 1,
            },
            max_iterations: 5,
        };
        let restart_spec = bare_spec(
            "oracle/pre-restart-trace-does-not-mask-failed-assert",
            &["alice", "bob"],
            vec![
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into(), "bob".into()],
                },
                ScenarioStep::RestartClient {
                    client: "alice".into(),
                },
                ScenarioStep::Assert {
                    assertion: public_state_assert.clone(),
                },
            ],
        );
        let mut bob_idle = pre_idle.clone();
        bob_idle.client = "bob".into();
        let failed_restart_assert = crate::ScenarioAssertionObservationV2 {
            step_index: 2,
            assertion: public_state_assert,
            passed: false,
            samples: 1,
            elapsed_virtual_ms: 0,
            wall_timeout_ms: Some(1_000),
            elapsed_wall_ms: Some(10),
            final_actual: serde_json::json!(false),
        };
        let restart_report = build_scenario_oracle_report(
            &restart_spec,
            None,
            &[],
            &trace(vec![pre_idle, bob_idle]),
            &[failed_restart_assert],
            &[],
        );
        assert!(
            restart_report
                .missing_observed_behaviors
                .contains(&OracleBehavior::ClientConvergence),
            "pre-restart converged ObserveExact must not mask a failed post-restart PublicGroupState assert: {restart_report:#?}"
        );
    }

    #[test]
    fn split_pre_and_post_cutoff_no_pending_expectations_only_evaluate_post_cutoff_on_trimmed_trace()
     {
        let spec = bare_spec(
            "oracle/split-no-pending-expectations",
            &["alice", "bob"],
            vec![
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into()],
                },
                ScenarioStep::RestartClient {
                    client: "bob".into(),
                },
                ScenarioStep::ObserveExact {
                    clients: vec!["bob".into()],
                },
            ],
        );
        let outcomes = vec![
            TraceExpectation::NoPendingWork {
                clients: vec!["alice".into()],
            },
            TraceExpectation::NoPendingWork {
                clients: vec!["bob".into()],
            },
        ];

        let mut alice_idle = observation("alice", 1, 2, "g");
        alice_idle.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::default()));
        alice_idle.pending_work = Some(crate::PendingWorkObservation::default());
        let mut bob_idle = alice_idle.clone();
        bob_idle.client = "bob".into();

        let pass_report = build_scenario_oracle_report(
            &spec,
            None,
            &outcomes,
            &trace(vec![alice_idle.clone(), bob_idle]),
            &[],
            &[],
        );
        assert!(
            pass_report.weak_oracle_warnings.is_empty(),
            "{pass_report:#?}"
        );
        assert!(
            pass_report.missing_observed_behaviors.is_empty(),
            "post-restart bob passing NoPendingWork must not fail because pre-restart alice is absent from post_trace: {pass_report:#?}"
        );

        let mut bob_busy = alice_idle.clone();
        bob_busy.client = "bob".into();
        bob_busy.pending_work = Some(crate::PendingWorkObservation {
            scenario_inputs_pending: 1,
            ..Default::default()
        });
        let fail_report = build_scenario_oracle_report(
            &spec,
            None,
            &outcomes,
            &trace(vec![alice_idle, bob_busy]),
            &[],
            &[],
        );
        assert!(
            fail_report
                .missing_observed_behaviors
                .contains(&OracleBehavior::NoPendingWorkObserved),
            "post-restart bob with pending work must still report missing NoPendingWorkObserved: {fail_report:#?}"
        );
    }

    #[test]
    fn expected_trace_partial_post_fault_observation_does_not_fail_strict_mode_on_exact_match() {
        let spec = bare_spec(
            "oracle/expected-trace-partial-post-fault",
            &["alice", "bob"],
            vec![
                ScenarioStep::Observe {
                    clients: vec!["alice".into(), "bob".into()],
                },
                ScenarioStep::RestartClient {
                    client: "alice".into(),
                },
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into()],
                },
            ],
        );
        let pre_alice = observation("alice", 1, 2, "g");
        let pre_bob = observation("bob", 1, 2, "g");
        let mut post_alice = observation("alice", 1, 2, "g");
        post_alice.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::default()));
        post_alice.pending_work = Some(crate::PendingWorkObservation::default());
        let expected = trace(vec![pre_alice, pre_bob, post_alice]);

        let report = build_scenario_oracle_report(&spec, Some(&expected), &[], &expected, &[], &[]);
        assert!(report.weak_oracle_warnings.is_empty(), "{report:#?}");
        assert!(
            report.missing_observed_behaviors.is_empty(),
            "exact expected_trace match with single-client post-restart NoPendingWork must not fail strict mode: {report:#?}"
        );
    }

    #[test]
    fn pre_fault_good_trace_does_not_mask_post_fault_equivalence_convergence_or_probe_failures() {
        // 1. Pre-restart identical ObserveExact + post-restart diverged ObserveExact with ClientsExactlyEquivalent.
        let eq_spec = bare_spec(
            "oracle/pre-fault-exact-eq-does-not-mask-post-fault-divergence",
            &["alice", "bob"],
            vec![
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into(), "bob".into()],
                },
                ScenarioStep::RestartClient {
                    client: "alice".into(),
                },
                ScenarioStep::ObserveExact {
                    clients: vec!["alice".into(), "bob".into()],
                },
            ],
        );
        let mut pre_alice = observation("alice", 1, 2, "g");
        pre_alice.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::default()));
        let mut pre_bob = pre_alice.clone();
        pre_bob.client = "bob".into();
        let mut post_alice = pre_alice.clone();
        post_alice.epoch = 2;
        let diverged_snapshot = cgka_engine::conformance_snapshot::ConformanceGroupSnapshot {
            epoch: 2,
            ..Default::default()
        };
        post_alice.canonical_state = Some(ConformanceCanonicalStateSnapshot::Live(Box::new(
            diverged_snapshot,
        )));
        let post_bob = pre_bob.clone();

        let eq_report = build_scenario_oracle_report(
            &eq_spec,
            None,
            &[TraceExpectation::ClientsExactlyEquivalent {
                clients: vec!["alice".into(), "bob".into()],
            }],
            &trace(vec![pre_alice, pre_bob, post_alice, post_bob]),
            &[],
            &[],
        );
        assert!(
            eq_report
                .missing_observed_behaviors
                .contains(&OracleBehavior::ExactStateEquivalence),
            "pre-restart exact equivalence must not mask post-restart divergence: {eq_report:#?}"
        );
        assert!(
            eq_report
                .missing_observed_behaviors
                .contains(&OracleBehavior::ClientConvergence),
            "pre-restart convergence must not mask post-restart divergence: {eq_report:#?}"
        );

        // 2. Pre-restart converged legacy Observe + post-restart diverged legacy Observe with ClientsConverged.
        let conv_spec = bare_spec(
            "oracle/pre-fault-convergence-does-not-mask-post-fault-divergence",
            &["alice", "bob"],
            vec![
                ScenarioStep::Observe {
                    clients: vec!["alice".into(), "bob".into()],
                },
                ScenarioStep::RestartClient {
                    client: "alice".into(),
                },
                ScenarioStep::Observe {
                    clients: vec!["alice".into(), "bob".into()],
                },
            ],
        );
        let conv_report = build_scenario_oracle_report(
            &conv_spec,
            None,
            &[TraceExpectation::ClientsConverged {
                clients: vec!["alice".into(), "bob".into()],
                epoch: None,
                member_count: None,
            }],
            &trace(vec![
                observation("alice", 1, 2, "g"),
                observation("bob", 1, 2, "g"),
                observation("alice", 2, 2, "g"),
                observation("bob", 1, 2, "g"),
            ]),
            &[],
            &[],
        );
        assert!(
            conv_report
                .missing_observed_behaviors
                .contains(&OracleBehavior::ClientConvergence),
            "pre-restart ClientsConverged observation must not mask post-restart divergence: {conv_report:#?}"
        );

        // 3. Pre-restart passing decryptability probe + post-restart failing probe with ClientsBidirectionallyDecryptable.
        let probe_spec = bare_spec(
            "oracle/pre-fault-probe-does-not-mask-post-fault-probe-failure",
            &["alice", "bob"],
            vec![
                ScenarioStep::ProbeBidirectionalDecryptability {
                    clients: vec!["alice".into(), "bob".into()],
                },
                ScenarioStep::RestartClient {
                    client: "alice".into(),
                },
                ScenarioStep::ProbeBidirectionalDecryptability {
                    clients: vec!["alice".into(), "bob".into()],
                },
            ],
        );
        let ok_edge =
            |sender: &str, recipient: &str, payload: &str| crate::DirectionalDecryptabilityProbe {
                sender: sender.into(),
                recipient: recipient.into(),
                payload: payload.into(),
                logical_id: None,
                send_status: crate::DecryptabilityProbeSendStatus::Published,
                recipient_ledger: Some(crate::ScenarioInputLedgerEntry {
                    sender: sender.into(),
                    payload: payload.into(),
                    delivered: 1,
                    ..Default::default()
                }),
            };
        let mut probe_trace = trace(Vec::new());
        probe_trace.decryptability_probes = vec![
            crate::BidirectionalDecryptabilityObservation {
                step_index: 0,
                clients: vec!["alice".into(), "bob".into()],
                probes: vec![
                    ok_edge("alice", "bob", "ok-ab"),
                    ok_edge("bob", "alice", "ok-ba"),
                ],
            },
            crate::BidirectionalDecryptabilityObservation {
                step_index: 2,
                clients: vec!["alice".into(), "bob".into()],
                probes: vec![
                    crate::DirectionalDecryptabilityProbe {
                        sender: "alice".into(),
                        recipient: "bob".into(),
                        payload: "fail-ab".into(),
                        logical_id: None,
                        send_status: crate::DecryptabilityProbeSendStatus::Failed {
                            error: "undelivered".into(),
                        },
                        recipient_ledger: None,
                    },
                    ok_edge("bob", "alice", "ok-ba-2"),
                ],
            },
        ];
        assert!(probe_trace.decryptability_probes[0].succeeded());
        assert!(!probe_trace.decryptability_probes[1].succeeded());
        let probe_report = build_scenario_oracle_report(
            &probe_spec,
            None,
            &[TraceExpectation::ClientsBidirectionallyDecryptable {
                clients: vec!["alice".into(), "bob".into()],
            }],
            &probe_trace,
            &[],
            &[],
        );
        assert!(
            probe_report
                .missing_observed_behaviors
                .contains(&OracleBehavior::BidirectionalDecryptabilityObserved),
            "pre-restart passing probe must not mask post-restart probe failure: {probe_report:#?}"
        );
    }
}

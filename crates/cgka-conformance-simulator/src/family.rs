//! Deterministic generated scenario families.
//!
//! Families produce ordinary [`ScenarioSpec`] values plus the metadata needed
//! to replay or promote a generated case into a fixed vector.

use crate::POST_QUANTUM_CIPHERSUITE;
use crate::scenario::{
    run_scenario_report_with_outcomes_and_capture_with_profile,
    run_scenario_report_with_outcomes_and_profile, subject_setup_error,
};
use crate::{
    AppRuntimeHarness, GeneratedScenarioMetadata, HarnessStorageMode, RetainedRelaySubject,
    ScenarioFailureCaptureV1, ScenarioMessageSelectorV2, ScenarioOutboundSelection, ScenarioReport,
    ScenarioRunError, ScenarioSpec, ScenarioStep, ScenarioTrace, ScenarioTransportClass,
    SubjectFailureCategory, SubjectOutboundOutcome, TraceExpectation, VectorFixture,
    fingerprint_report_failure, run_scenario_report_with_subject, stable_action_id,
};
use cgka_engine::DEFAULT_CIPHERSUITE;
use cgka_traits::app_components::{
    ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID, GROUP_REINIT_COMPONENT_ID,
    NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
};
use cgka_traits::group::ProtocolProfile;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::time::{Duration, Instant};

pub const GENERATED_SCENARIO_INPUT_SCHEMA_VERSION: &str = "1";

/// Bounds optional semantic reduction after the original generated report has
/// been produced. The defaults keep expensive failures from consuming the
/// enclosing process deadline while still allowing small deterministic cases
/// to reduce completely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeneratedScenarioMinimizationBudget {
    pub wall_clock: Duration,
    pub max_trials: usize,
    pub per_trial_timeout: Duration,
}

impl Default for GeneratedScenarioMinimizationBudget {
    fn default() -> Self {
        Self {
            wall_clock: Duration::from_secs(30),
            max_trials: 256,
            per_trial_timeout: Duration::from_secs(5),
        }
    }
}

impl GeneratedScenarioMinimizationBudget {
    pub fn validate(self) -> Result<Self, &'static str> {
        if self.wall_clock.is_zero() {
            return Err("minimization wall-clock budget must be greater than zero");
        }
        if self.max_trials == 0 {
            return Err("minimization trial budget must be greater than zero");
        }
        if self.per_trial_timeout.is_zero() {
            return Err("minimization per-trial timeout must be greater than zero");
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GeneratedScenarioMinimizationOutcome {
    status: crate::GeneratedScenarioMinimizationStatus,
    trials: usize,
    minimized_case: Option<ScenarioSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedScenarioCase {
    pub family_name: String,
    pub generator_version: String,
    pub seed: u64,
    pub case_index: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_profile: Option<GeneratedWorkloadProfileV1>,
    #[serde(default, skip_serializing_if = "GeneratedSubjectKind::is_engine")]
    pub subject: GeneratedSubjectKind,
    pub scenario: ScenarioSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_outcomes: Vec<TraceExpectation>,
}

/// Replay-stable workload parameters for a generated family whose case shape
/// varies along independently meaningful scale and traffic dimensions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedWorkloadProfileV1 {
    pub name: String,
    pub version: String,
    pub size_tier: String,
    pub member_count: usize,
    pub admin_regime: String,
    pub initial_admin_count: usize,
    pub final_admin_count: usize,
    pub committer_mode: String,
    pub active_committer_count: usize,
    pub traffic_profile: String,
    pub application_message_count: usize,
    pub workload_commit_count: usize,
    pub formation: String,
    pub disruption: String,
}

/// Versioned executable input for replaying one generated case with the same
/// subject adapter and expectations used by the original campaign run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedScenarioInputV1 {
    pub schema_version: String,
    pub case: GeneratedScenarioCase,
}

impl GeneratedScenarioInputV1 {
    pub fn new(case: GeneratedScenarioCase) -> Self {
        Self {
            schema_version: GENERATED_SCENARIO_INPUT_SCHEMA_VERSION.into(),
            case,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != GENERATED_SCENARIO_INPUT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported generated scenario input version {}",
                self.schema_version
            ));
        }
        Ok(())
    }
}

/// Adapter selected by a generated campaign case.
///
/// Keeping this in generated metadata prevents retained-history workloads from
/// silently running against the fast packet bus, where reconnect would merely
/// heal transient delivery rather than query durable relay history.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneratedSubjectKind {
    #[default]
    Engine,
    RetainedRelay,
    AppRuntime,
}

impl GeneratedSubjectKind {
    fn is_engine(&self) -> bool {
        *self == Self::Engine
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "engine" => Ok(Self::Engine),
            "retained-relay" => Ok(Self::RetainedRelay),
            "app-runtime" => Ok(Self::AppRuntime),
            other => Err(format!("unsupported generated-case adapter {other}")),
        }
    }

    pub(crate) fn artifact_label(self) -> &'static str {
        match self {
            Self::Engine => "engine",
            Self::RetainedRelay => "retained-relay",
            Self::AppRuntime => "app-runtime",
        }
    }
}

impl GeneratedScenarioCase {
    pub fn to_vector_fixture(
        &self,
        conformance_version: impl Into<String>,
        expected_trace: Option<ScenarioTrace>,
    ) -> VectorFixture {
        VectorFixture {
            scenario_name: self.scenario.name.clone(),
            vector_version: "1".into(),
            conformance_version: conformance_version.into(),
            seed: Some(self.seed),
            application_profile: scenario_application_profile_contract(&self.scenario),
            scenario: self.scenario.clone(),
            expected_trace,
            expected_outcomes: self.expected_outcomes.clone(),
        }
    }
}

/// Error returned when a generated-family name is not registered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedGeneratedFamily {
    family: String,
}

impl fmt::Display for UnsupportedGeneratedFamily {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unsupported family {}", self.family)
    }
}

impl std::error::Error for UnsupportedGeneratedFamily {}

/// Generate one indexed case from any registered scenario family.
pub fn generate_family_case(
    family: &str,
    seed: u64,
    case_index: u64,
) -> Result<GeneratedScenarioCase, UnsupportedGeneratedFamily> {
    let case = match family {
        "public-app-invite-profile-recovery/v1" => {
            crate::stateful_generator::generate_public_app_invite_profile_case(seed, case_index)
        }
        "public-app-longevity/v1"
        | "public-app-longevity-extended/v1"
        | "public-app-retained-traffic/v1" => {
            crate::stateful_generator::generate_public_app_activity_case(family, seed, case_index)
        }
        crate::PUBLIC_APP_LARGE_GROUP_FAMILY => {
            crate::generate_public_app_large_group_case(seed, case_index)
        }
        crate::PUBLIC_APP_STATEFUL_RECOVERY_FAMILY => {
            crate::generate_public_app_stateful_recovery_case(seed, case_index)
        }
        crate::PUBLIC_APP_BACKLOG_RECOVERY_FAMILY => {
            crate::generate_public_app_backlog_case(seed, case_index)
        }
        crate::PUBLIC_APP_ADMIN_CHURN_FAMILY | crate::PUBLIC_APP_LATE_JOIN_FAMILY => {
            crate::generate_public_app_pressure_case(family, seed, case_index)
        }
        crate::PUBLIC_APP_SEND_LEAVE_FAMILY
        | crate::PUBLIC_APP_ADMIN_HANDOFF_FAMILY
        | crate::PUBLIC_APP_MEMBERSHIP_REENTRY_FAMILY
        | crate::PUBLIC_APP_OFFLINE_RECOVERY_FAMILY => {
            crate::generate_public_app_journey_case(family, seed, case_index)
        }
        "send-leave/v1" => generate_send_leave_case(seed, case_index),
        "convergence-e2e-delivery/v1" => generate_convergence_e2e_delivery_case(seed, case_index),
        "convergence-chaos/v1" => generate_convergence_chaos_case(seed, case_index),
        "admin-churn/v1" => generate_admin_churn_case(seed, case_index),
        "adversarial-reliability/v1" => generate_adversarial_reliability_case(seed, case_index),
        "bounded-convergence-pressure/v1" => {
            generate_bounded_convergence_pressure_case(seed, case_index)
        }
        crate::LARGE_GROUP_PRESSURE_FAMILY => {
            crate::generate_large_group_pressure_case(seed, case_index)
        }
        crate::PQ_LARGE_GROUP_PRESSURE_FAMILY => {
            crate::generate_pq_large_group_pressure_case(seed, case_index)
        }
        crate::OFFLINE_CATCHUP_PRESSURE_FAMILY => {
            crate::generate_offline_catchup_pressure_case(seed, case_index)
        }
        crate::PQ_OFFLINE_CATCHUP_PRESSURE_FAMILY => {
            crate::generate_pq_offline_catchup_pressure_case(seed, case_index)
        }
        crate::MEMBERSHIP_REENTRY_FAMILY => {
            crate::generate_membership_reentry_case(seed, case_index)
        }
        crate::PUBLIC_APP_RECOVERY_SCHEDULES_FAMILY => {
            let mut case = generate_cross_route_restart_permutation_case(seed, case_index);
            case.family_name = "public-app-recovery-schedules/v1".into();
            case.scenario = crate::cross_route_seeded_recovery_scenario(seed, case_index);
            case.expected_outcomes
                .retain(|e| !matches!(e, TraceExpectation::PendingResolution { .. }));
            push_labelled_confirmation_expectations(&case.scenario, &mut case.expected_outcomes);
            case
        }
        "cross-route-restart-permutations/v1" => {
            generate_cross_route_restart_permutation_case(seed, case_index)
        }
        "cross-route-exact-restart-permutations/v1" => {
            generate_cross_route_exact_restart_permutation_case(seed, case_index)
        }
        "chat-journey/v1" => {
            crate::stateful_generator::generate_stateful_chat_journey_case(seed, case_index)
        }
        other => {
            return Err(UnsupportedGeneratedFamily {
                family: other.to_owned(),
            });
        }
    };
    Ok(case)
}

pub fn generate_send_leave_family(seed: u64, cases: usize) -> Vec<GeneratedScenarioCase> {
    (0..cases)
        .map(|case_index| generate_send_leave_case(seed, case_index as u64))
        .collect()
}

/// Generate one send/leave case without regenerating earlier case indices.
pub fn generate_send_leave_case(seed: u64, case_index: u64) -> GeneratedScenarioCase {
    let mut rng = StdRng::seed_from_u64(seed ^ (case_index << 32));
    let (mut scenario, mut expected_outcomes) = send_leave_case(&mut rng, case_index);
    add_strict_reliability_oracle(&mut scenario, &mut expected_outcomes);
    GeneratedScenarioCase {
        family_name: "send-leave/v1".into(),
        generator_version: "2".into(),
        seed,
        case_index,
        workload_profile: None,
        subject: GeneratedSubjectKind::Engine,
        scenario,
        expected_outcomes,
    }
}

pub fn generate_convergence_e2e_delivery_family(
    seed: u64,
    cases: usize,
) -> Vec<GeneratedScenarioCase> {
    (0..cases)
        .map(|case_index| generate_convergence_e2e_delivery_case(seed, case_index as u64))
        .collect()
}

/// Generate one convergence-delivery case without regenerating earlier case indices.
pub fn generate_convergence_e2e_delivery_case(seed: u64, case_index: u64) -> GeneratedScenarioCase {
    let mut rng = StdRng::seed_from_u64(seed ^ 0xC0A7_C0A7 ^ (case_index << 32));
    let (scenario, mut expected_outcomes) = convergence_e2e_delivery_case(&mut rng, case_index);
    push_labelled_confirmation_expectations(&scenario, &mut expected_outcomes);
    GeneratedScenarioCase {
        family_name: "convergence-e2e-delivery/v1".into(),
        generator_version: "2".into(),
        seed,
        case_index,
        workload_profile: None,
        subject: GeneratedSubjectKind::Engine,
        scenario,
        expected_outcomes,
    }
}

pub fn generate_convergence_chaos_family(seed: u64, cases: usize) -> Vec<GeneratedScenarioCase> {
    (0..cases)
        .map(|case_index| generate_convergence_chaos_case(seed, case_index as u64))
        .collect()
}

/// Generate one convergence-chaos case without regenerating earlier case indices.
pub fn generate_convergence_chaos_case(seed: u64, case_index: u64) -> GeneratedScenarioCase {
    let mut rng = StdRng::seed_from_u64(seed ^ 0xC0A7_1CE5 ^ (case_index << 32));
    let (mut scenario, mut expected_outcomes) = convergence_chaos_case(&mut rng, case_index);
    add_strict_reliability_oracle(&mut scenario, &mut expected_outcomes);
    GeneratedScenarioCase {
        family_name: "convergence-chaos/v1".into(),
        generator_version: "6".into(),
        seed,
        case_index,
        workload_profile: None,
        subject: GeneratedSubjectKind::Engine,
        scenario,
        expected_outcomes,
    }
}

/// Generate the admin-churn catalog ported from the external multi-VM harness
/// scenario catalog (cheeky, committy, crashy essences). Case indices rotate
/// through four arms: seeded sequential admin churn, competing same-epoch
/// admin-policy commits, restart during a commit burst, and a latecomer added
/// under commit pressure with a pre-join mailbox-isolation check.
pub fn generate_admin_churn_family(seed: u64, cases: usize) -> Vec<GeneratedScenarioCase> {
    (0..cases)
        .map(|case_index| generate_admin_churn_case(seed, case_index as u64))
        .collect()
}

/// Generate one admin-churn case without regenerating earlier case indices.
pub fn generate_admin_churn_case(seed: u64, case_index: u64) -> GeneratedScenarioCase {
    let mut rng = StdRng::seed_from_u64(seed ^ 0xAD41_C4B2 ^ (case_index << 32));
    let (mut scenario, mut expected_outcomes) = admin_churn_case(&mut rng, case_index);
    if case_index % 4 == 3 {
        // The latecomer arm scopes the pending-work oracle away from the
        // joiner: a welcome-joined member currently retains its own join
        // commit as a permanently deferred transport input, so the strict
        // whole-roster oracle would flag every latecomer scenario.
        add_scoped_reliability_oracle(
            &mut scenario,
            &mut expected_outcomes,
            admin_churn_core_labels(),
        );
        // The joiner is not exempt from pending-work coverage: it must retain
        // exactly its own deferred join commit and nothing else.
        expected_outcomes.push(TraceExpectation::NoPendingWorkExceptRetainedJoinCommit {
            client: "dave".into(),
        });
    } else {
        add_strict_reliability_oracle(&mut scenario, &mut expected_outcomes);
    }
    GeneratedScenarioCase {
        family_name: "admin-churn/v1".into(),
        generator_version: "2".into(),
        seed,
        case_index,
        workload_profile: None,
        subject: GeneratedSubjectKind::Engine,
        scenario,
        expected_outcomes,
    }
}

/// Generate the bounded convergence-pressure campaign.
///
/// Every case races two same-epoch profile commits, then applies **finite**
/// pressure while that fork is unresolved: a bounded self-update stream,
/// profile and admin-policy commits, application sends issued inside the
/// quiescence window, and a restart of one committer mid-resolution. Seeds
/// permute the sibling release order, the restarted committer, and the
/// window-send order.
///
/// The campaign is deliberately finite. It claims eventual quiescence, exact
/// convergence, and bounded queue/time behavior **for bounded input only**; it
/// makes no progress claim under an unbounded self-update stream.
pub fn generate_bounded_convergence_pressure_family(
    seed: u64,
    cases: usize,
) -> Vec<GeneratedScenarioCase> {
    (0..cases)
        .map(|case_index| generate_bounded_convergence_pressure_case(seed, case_index as u64))
        .collect()
}

/// Generate one bounded-pressure case without regenerating any prior index.
pub fn generate_bounded_convergence_pressure_case(
    seed: u64,
    case_index: u64,
) -> GeneratedScenarioCase {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x424f_554e_4445_4421 ^ case_index.rotate_left(29));
    let (mut scenario, mut expected_outcomes) =
        bounded_convergence_pressure_case(&mut rng, case_index);
    add_strict_reliability_oracle(&mut scenario, &mut expected_outcomes);
    push_labelled_confirmation_expectations(&scenario, &mut expected_outcomes);
    GeneratedScenarioCase {
        family_name: "bounded-convergence-pressure/v1".into(),
        generator_version: "2".into(),
        seed,
        case_index,
        workload_profile: None,
        subject: GeneratedSubjectKind::Engine,
        scenario,
        expected_outcomes,
    }
}

/// Generate the current-build four-party cross-route restart catalog.
///
/// Twelve consecutive cases cover every reviewed durable/public transition
/// boundary once. The seed rotates their order without changing the bounded
/// catalog, which makes parallel shards deterministic while preserving full
/// coverage. The production-shaped app-runtime adapter owns this generated
/// family; a separately registered exact retained-engine family and the
/// isolated-process manual gate reuse the same scenario builder.
pub fn generate_cross_route_restart_permutation_family(
    seed: u64,
    cases: usize,
) -> Vec<GeneratedScenarioCase> {
    (0..cases)
        .map(|case_index| generate_cross_route_restart_permutation_case(seed, case_index as u64))
        .collect()
}

/// Generate one indexed cross-route restart case without regenerating prior
/// catalog entries.
pub fn generate_cross_route_restart_permutation_case(
    seed: u64,
    case_index: u64,
) -> GeneratedScenarioCase {
    let scenario = crate::cross_route_restart_permutation_public_scenario(seed, case_index);
    let expected_outcomes = restart_expectations(&scenario, false);
    GeneratedScenarioCase {
        family_name: "cross-route-restart-permutations/v1".into(),
        generator_version: "2".into(),
        seed,
        case_index,
        workload_profile: None,
        subject: GeneratedSubjectKind::AppRuntime,
        scenario,
        expected_outcomes,
    }
}

/// Generate the exact retained-engine companion to the public app-runtime
/// restart catalog. Keeping it as a distinct family makes panic-shaped engine
/// failures process-isolated, so later catalog cases still execute and retain
/// their exact input/resource evidence.
pub fn generate_cross_route_exact_restart_permutation_family(
    seed: u64,
    cases: usize,
) -> Vec<GeneratedScenarioCase> {
    (0..cases)
        .map(|case_index| {
            generate_cross_route_exact_restart_permutation_case(seed, case_index as u64)
        })
        .collect()
}

/// Generate one indexed exact retained-engine restart case.
pub fn generate_cross_route_exact_restart_permutation_case(
    seed: u64,
    case_index: u64,
) -> GeneratedScenarioCase {
    let scenario = crate::cross_route_restart_permutation_exact_scenario(seed, case_index);
    let expected_outcomes = restart_expectations(&scenario, true);
    GeneratedScenarioCase {
        family_name: "cross-route-exact-restart-permutations/v1".into(),
        generator_version: "1".into(),
        seed,
        case_index,
        workload_profile: None,
        subject: GeneratedSubjectKind::RetainedRelay,
        scenario,
        expected_outcomes,
    }
}

fn restart_expectations(scenario: &ScenarioSpec, exact: bool) -> Vec<TraceExpectation> {
    let clients = &scenario.clients;
    let mut expected = vec![clients_converged_vec(clients.clone(), Some(5), Some(4))];
    if exact {
        expected.extend([
            TraceExpectation::ClientsExactlyEquivalent {
                clients: clients.clone(),
            },
            TraceExpectation::ClientsBidirectionallyDecryptable {
                clients: clients.clone(),
            },
            TraceExpectation::NoPendingWork {
                clients: clients.clone(),
            },
        ]);
    }
    for client in clients {
        expected.extend([
            TraceExpectation::ClientState {
                client: client.clone(),
                epoch: 5,
                member_count: 4,
                received_payloads: None,
                added_members: None,
                removed_members: None,
            },
            TraceExpectation::GroupProfile {
                client: client.clone(),
                name: "zeta-branch-depth-two".into(),
                description: String::new(),
            },
            // Public app-runtime projections include sender-visible accepted events and
            // therefore expect all probes plus the witness. Exact retained-engine
            // projections contain only payloads received/decrypted by this client, so
            // they omit the client's own probe and Yankee's losing-branch witness.
            TraceExpectation::ApplicationPayloadMultiset {
                client: client.clone(),
                payloads: clients
                    .iter()
                    .filter(|sender| !exact || *sender != client)
                    .map(|sender| format!("probe-from-{sender}"))
                    .chain((!exact || client != "yankee").then(|| "zeta-branch-witness".into()))
                    .collect(),
            },
        ]);
        if !exact {
            expected.push(TraceExpectation::AdminPolicy {
                client: client.clone(),
                admins: labels(["alpha", "yankee", "zeta"]),
            });
        }
    }
    push_labelled_confirmation_expectations(scenario, &mut expected);
    expected
}

/// Generate the adversarial reliability catalog. Case indices rotate through
/// every required workload family; requesting more than twelve cases repeats
/// the catalog with a new deterministic case id and schedule seed.
pub fn generate_adversarial_reliability_family(
    seed: u64,
    cases: usize,
) -> Vec<GeneratedScenarioCase> {
    (0..cases)
        .map(|case_index| generate_adversarial_reliability_case(seed, case_index as u64))
        .collect()
}

/// Generate one catalog case without regenerating and discarding every prior
/// index. This is the process-runner entry point for deterministic isolation.
pub fn generate_adversarial_reliability_case(seed: u64, case_index: u64) -> GeneratedScenarioCase {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x4d33_4144_5645_5253 ^ case_index.rotate_left(17));
    let workload = adversarial_reliability_case(&mut rng, case_index);
    workload.finish(seed, case_index, "4")
}

/// One-round form of the sustained mixed-traffic workload for normal
/// regression suites. The adversarial family retains the multi-round campaign.
pub fn generate_adversarial_reliability_sustained_regression(seed: u64) -> GeneratedScenarioCase {
    let case_index = 1_u64;
    let mut rng = StdRng::seed_from_u64(seed ^ 0x4d33_4144_5645_5253 ^ case_index.rotate_left(17));
    let mut workload =
        adversarial_reliability_sustained_mixed_traffic_with_rounds(&mut rng, case_index, 1);
    workload.scenario.name = "adversarial-reliability/sustained-mixed-traffic/regression".into();
    workload.finish(seed, case_index, "3-regression")
}

/// One-round offline catch-up form for normal regression suites. The catalog
/// case retains the multi-round retained-history flood.
pub fn generate_adversarial_reliability_offline_regression(seed: u64) -> GeneratedScenarioCase {
    adversarial_reliability_offline_retained_flood_with_rounds(0, 1).regression(seed, 0)
}

/// Two-update adversary for normal regression suites. The catalog case retains
/// the sustained self-update stream before the privileged removal race.
pub fn generate_adversarial_reliability_self_update_regression(seed: u64) -> GeneratedScenarioCase {
    adversarial_reliability_self_update_adversary_with_rounds(2, 2).regression(seed, 2)
}

struct ReliabilityWorkload {
    family_name: String,
    subject: GeneratedSubjectKind,
    scenario: ScenarioSpec,
    expected_outcomes: Vec<TraceExpectation>,
}

impl ReliabilityWorkload {
    fn new(
        arm: &str,
        case_index: u64,
        subject: GeneratedSubjectKind,
        clients: Vec<String>,
        topology: crate::ScenarioTopologyV2,
        steps: Vec<ScenarioStep>,
        expected_outcomes: Vec<TraceExpectation>,
    ) -> Self {
        Self {
            family_name: format!("adversarial-reliability/{arm}/v1"),
            subject,
            scenario: ScenarioSpec {
                name: format!("adversarial-reliability/{arm}/case-{case_index}"),
                spec_version: "2".into(),
                clients,
                topology,
                steps,
            },
            expected_outcomes,
        }
    }

    /// Build a reduced catalog case while preserving its deterministic identity
    /// and strict reliability oracle.
    fn regression(mut self, seed: u64, case_index: u64) -> GeneratedScenarioCase {
        self.scenario.name = format!("{}/regression", self.family_name);
        self.finish(seed, case_index, "3-regression")
    }

    fn finish(self, seed: u64, case_index: u64, version: &str) -> GeneratedScenarioCase {
        let Self {
            family_name,
            subject,
            mut scenario,
            mut expected_outcomes,
        } = self;
        push_labelled_confirmation_expectations(&scenario, &mut expected_outcomes);
        add_strict_reliability_oracle(&mut scenario, &mut expected_outcomes);
        GeneratedScenarioCase {
            family_name,
            generator_version: version.into(),
            seed,
            case_index,
            workload_profile: None,
            subject,
            scenario,
            expected_outcomes,
        }
    }
}

pub async fn run_generated_case_report(
    case: &GeneratedScenarioCase,
    expected_trace: Option<ScenarioTrace>,
) -> Result<ScenarioReport, ScenarioRunError> {
    run_generated_case_report_with_storage_mode(
        case,
        expected_trace,
        HarnessStorageMode::from_env(),
    )
    .await
}

pub async fn run_generated_case_report_with_storage_mode(
    case: &GeneratedScenarioCase,
    expected_trace: Option<ScenarioTrace>,
    storage_mode: HarnessStorageMode,
) -> Result<ScenarioReport, ScenarioRunError> {
    let mut report = run_generated_scenario(
        case.subject,
        &case.scenario,
        expected_trace.clone(),
        case.expected_outcomes.clone(),
        storage_mode,
    )
    .await?;
    let budget = GeneratedScenarioMinimizationBudget::default();
    prepare_generated_metadata(case, &mut report, budget);
    complete_generated_minimization(
        case,
        case.subject,
        expected_trace.as_ref(),
        &mut report,
        storage_mode,
        budget,
    )
    .await;
    Ok(report)
}

/// Generated-case runner that retains exact wire artifacts for a failure
/// capsule while keeping the ordinary report API unchanged.
pub async fn run_generated_case_report_with_capture(
    case: &GeneratedScenarioCase,
    expected_trace: Option<ScenarioTrace>,
    storage_mode: HarnessStorageMode,
    capture_sensitive_replay: bool,
) -> Result<(ScenarioReport, crate::ScenarioFailureCaptureV1), ScenarioRunError> {
    run_generated_case_report_with_capture_on_subject(
        case,
        case.subject,
        expected_trace,
        storage_mode,
        capture_sensitive_replay,
    )
    .await
}

pub async fn run_generated_case_report_with_capture_on_subject(
    case: &GeneratedScenarioCase,
    execution_subject: GeneratedSubjectKind,
    expected_trace: Option<ScenarioTrace>,
    storage_mode: HarnessStorageMode,
    capture_sensitive_replay: bool,
) -> Result<(ScenarioReport, crate::ScenarioFailureCaptureV1), ScenarioRunError> {
    let budget = GeneratedScenarioMinimizationBudget::default();
    let (mut report, failure_capture) =
        run_generated_case_report_with_capture_on_subject_before_minimization(
            case,
            execution_subject,
            expected_trace.clone(),
            storage_mode,
            capture_sensitive_replay,
            budget,
        )
        .await?;
    complete_generated_minimization(
        case,
        execution_subject,
        expected_trace.as_ref(),
        &mut report,
        storage_mode,
        budget,
    )
    .await;
    Ok((report, failure_capture))
}

pub(crate) fn scenario_application_profile_contract(
    scenario: &ScenarioSpec,
) -> Option<crate::ApplicationProfileContract> {
    if scenario_protocol_profile(scenario) != ProtocolProfile::Current {
        return None;
    }
    let uses_proof_v3 = scenario.steps.iter().any(|step| {
        let mut s = step;
        while let ScenarioStep::InGroup { action, .. } = s {
            s = action.as_ref();
        }
        matches!(
            s,
            ScenarioStep::ConfigureClientCapabilities {
                account_identity_proof_v3_supported: Some(true),
                ..
            }
        )
    });
    if uses_proof_v3 {
        Some(crate::ApplicationProfileContract::current_pq())
    } else {
        Some(crate::ApplicationProfileContract::current())
    }
}

fn scenario_protocol_profile(scenario: &ScenarioSpec) -> ProtocolProfile {
    let needs_current = scenario.steps.iter().any(|step| {
        let mut s = step;
        while let ScenarioStep::InGroup { action, .. } = s {
            s = action.as_ref();
        }
        matches!(
            s,
            ScenarioStep::ConfigureClientCapabilities { .. }
                | ScenarioStep::ExchangeReinitOffers { .. }
                | ScenarioStep::PrepareReinitCommit { .. }
                | ScenarioStep::CompleteReinit { .. }
        )
    });
    if needs_current {
        ProtocolProfile::Current
    } else {
        ProtocolProfile::Legacy
    }
}

pub(crate) async fn run_generated_case_report_with_capture_on_subject_before_minimization(
    case: &GeneratedScenarioCase,
    execution_subject: GeneratedSubjectKind,
    expected_trace: Option<ScenarioTrace>,
    storage_mode: HarnessStorageMode,
    capture_sensitive_replay: bool,
    budget: GeneratedScenarioMinimizationBudget,
) -> Result<(ScenarioReport, crate::ScenarioFailureCaptureV1), ScenarioRunError> {
    let protocol_profile = scenario_protocol_profile(&case.scenario);
    let (mut report, failure_capture) = match execution_subject {
        GeneratedSubjectKind::Engine => {
            run_scenario_report_with_outcomes_and_capture_with_profile(
                &case.scenario,
                expected_trace.clone(),
                case.expected_outcomes.clone(),
                protocol_profile,
                storage_mode,
                capture_sensitive_replay,
            )
            .await?
        }
        GeneratedSubjectKind::RetainedRelay => {
            if capture_sensitive_replay {
                return Err(ScenarioRunError {
                    step_index: None,
                    kind: "sensitive_replay_capture_unsupported".into(),
                    category: SubjectFailureCategory::Environment,
                    message: "retained-relay generated cases cannot capture an engine checkpoint"
                        .into(),
                });
            }
            let mut subject = RetainedRelaySubject::new(
                &case.scenario.clients,
                &case.scenario.topology,
                protocol_profile,
                storage_mode,
            )
            .map_err(subject_setup_error)?;
            let report = run_scenario_report_with_subject(
                &case.scenario,
                expected_trace.clone(),
                case.expected_outcomes.clone(),
                &mut subject,
            )
            .await?;
            (
                report,
                ScenarioFailureCaptureV1 {
                    transport: subject.captured_transport_window(),
                    byte_replay: None,
                },
            )
        }
        GeneratedSubjectKind::AppRuntime => {
            if capture_sensitive_replay {
                return Err(ScenarioRunError {
                    step_index: None,
                    kind: "sensitive_replay_capture_unsupported".into(),
                    category: SubjectFailureCategory::Environment,
                    message: "app-runtime generated cases cannot capture an engine checkpoint"
                        .into(),
                });
            }
            let mut subject = AppRuntimeHarness::new_for_scenario(&case.scenario)
                .await
                .map_err(subject_setup_error)?;
            let result = run_scenario_report_with_subject(
                &case.scenario,
                expected_trace.clone(),
                case.expected_outcomes.clone(),
                &mut subject,
            )
            .await;
            subject.shutdown().await.map_err(subject_setup_error)?;
            (
                result?,
                ScenarioFailureCaptureV1 {
                    transport: Default::default(),
                    byte_replay: None,
                },
            )
        }
    };
    prepare_generated_metadata(case, &mut report, budget);
    Ok((report, failure_capture))
}

fn prepare_generated_metadata(
    case: &GeneratedScenarioCase,
    report: &mut ScenarioReport,
    budget: GeneratedScenarioMinimizationBudget,
) {
    let status = if fingerprint_report_failure(report).is_ok() {
        crate::GeneratedScenarioMinimizationStatus::Pending
    } else {
        crate::GeneratedScenarioMinimizationStatus::Skipped
    };
    report.metadata.generated = Some(GeneratedScenarioMetadata {
        family_name: case.family_name.clone(),
        generator_version: case.generator_version.clone(),
        seed: case.seed,
        case_index: case.case_index,
        workload_profile: case.workload_profile.clone(),
        minimization: crate::GeneratedScenarioMinimizationV1 {
            status,
            trials: 0,
            wall_clock_budget_ms: duration_ms(budget.wall_clock),
            max_trials: budget.max_trials,
            per_trial_timeout_ms: duration_ms(budget.per_trial_timeout),
        },
        minimized_case: None,
    });
}

pub(crate) async fn complete_generated_minimization(
    case: &GeneratedScenarioCase,
    execution_subject: GeneratedSubjectKind,
    expected_trace: Option<&ScenarioTrace>,
    report: &mut ScenarioReport,
    storage_mode: HarnessStorageMode,
    budget: GeneratedScenarioMinimizationBudget,
) {
    let is_pending = report.metadata.generated.as_ref().is_some_and(|metadata| {
        metadata.minimization.status == crate::GeneratedScenarioMinimizationStatus::Pending
    });
    if !is_pending {
        return;
    }
    let outcome = minimize_failing_case(
        case,
        execution_subject,
        expected_trace,
        report,
        storage_mode,
        budget,
    )
    .await;
    if let Some(metadata) = report.metadata.generated.as_mut() {
        metadata.minimization.status = outcome.status;
        metadata.minimization.trials = outcome.trials;
        metadata.minimized_case = outcome.minimized_case;
    }
}

async fn minimize_failing_case(
    case: &GeneratedScenarioCase,
    execution_subject: GeneratedSubjectKind,
    expected_trace: Option<&ScenarioTrace>,
    failing_report: &ScenarioReport,
    storage_mode: HarnessStorageMode,
    budget: GeneratedScenarioMinimizationBudget,
) -> GeneratedScenarioMinimizationOutcome {
    let Ok(fingerprint) = fingerprint_report_failure(failing_report) else {
        return GeneratedScenarioMinimizationOutcome {
            status: crate::GeneratedScenarioMinimizationStatus::Skipped,
            trials: 0,
            minimized_case: None,
        };
    };
    let target_identity = fingerprint.semantic_identity();
    minimize_scenario_with(case.scenario.clone(), budget, |trial| {
        let expected_trace = expected_trace.cloned();
        let expected_outcomes = case.expected_outcomes.clone();
        let target_identity = target_identity.clone();
        async move {
            reproduces_failure(
                &trial,
                expected_trace,
                expected_outcomes,
                &target_identity,
                storage_mode,
                execution_subject,
            )
            .await
        }
    })
    .await
}

async fn minimize_scenario_with<F, Fut>(
    mut candidate: ScenarioSpec,
    budget: GeneratedScenarioMinimizationBudget,
    mut reproduces: F,
) -> GeneratedScenarioMinimizationOutcome
where
    F: FnMut(ScenarioSpec) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let started = Instant::now();
    let mut trials = 0;
    let mut changed = false;
    match run_minimization_trial(
        &mut reproduces,
        candidate.clone(),
        budget,
        started,
        &mut trials,
    )
    .await
    {
        MinimizationTrial::Reproduced => {}
        MinimizationTrial::DidNotReproduce => {
            return GeneratedScenarioMinimizationOutcome {
                status: crate::GeneratedScenarioMinimizationStatus::NotReproducible,
                trials,
                minimized_case: None,
            };
        }
        MinimizationTrial::BudgetExhausted => {
            return GeneratedScenarioMinimizationOutcome {
                status: crate::GeneratedScenarioMinimizationStatus::BudgetExhausted,
                trials,
                minimized_case: None,
            };
        }
    }
    loop {
        let mut reduced = false;
        for unit in semantic_minimization_units(&candidate.steps) {
            let mut trial = candidate.clone();
            remove_step_indices(&mut trial.steps, &unit);
            match run_minimization_trial(
                &mut reproduces,
                trial.clone(),
                budget,
                started,
                &mut trials,
            )
            .await
            {
                MinimizationTrial::Reproduced => {
                    candidate = trial;
                    changed = true;
                    reduced = true;
                    break;
                }
                MinimizationTrial::DidNotReproduce => {}
                MinimizationTrial::BudgetExhausted => {
                    return GeneratedScenarioMinimizationOutcome {
                        status: crate::GeneratedScenarioMinimizationStatus::BudgetExhausted,
                        trials,
                        minimized_case: changed.then_some(candidate),
                    };
                }
            }
        }
        if !reduced {
            break;
        }
    }
    GeneratedScenarioMinimizationOutcome {
        status: crate::GeneratedScenarioMinimizationStatus::Complete,
        trials,
        minimized_case: changed.then_some(candidate),
    }
}

enum MinimizationTrial {
    Reproduced,
    DidNotReproduce,
    BudgetExhausted,
}

async fn run_minimization_trial<F, Fut>(
    reproduces: &mut F,
    trial: ScenarioSpec,
    budget: GeneratedScenarioMinimizationBudget,
    started: Instant,
    trials: &mut usize,
) -> MinimizationTrial
where
    F: FnMut(ScenarioSpec) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    if *trials >= budget.max_trials {
        return MinimizationTrial::BudgetExhausted;
    }
    let Some(remaining) = budget.wall_clock.checked_sub(started.elapsed()) else {
        return MinimizationTrial::BudgetExhausted;
    };
    let trial_timeout = remaining.min(budget.per_trial_timeout);
    if trial_timeout.is_zero() {
        return MinimizationTrial::BudgetExhausted;
    }
    *trials += 1;
    match tokio::time::timeout(trial_timeout, reproduces(trial)).await {
        Ok(true) => MinimizationTrial::Reproduced,
        Ok(false) => MinimizationTrial::DidNotReproduce,
        Err(_) => MinimizationTrial::BudgetExhausted,
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Dependency-aware reduction units. Removing a fault arm without its release
/// (or a lifecycle stop without its restart) changes the scenario's meaning and
/// commonly produces a different terminal failure. These units are attempted
/// before individual noise steps.
pub fn semantic_reduction_units(steps: &[ScenarioStep]) -> Vec<Vec<usize>> {
    let mut open = std::collections::BTreeMap::<SemanticPairKey, Vec<usize>>::new();
    let mut units = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        let Some((key, opens)) = semantic_pair_marker(step, &[]) else {
            continue;
        };
        if opens {
            open.entry(key).or_default().push(index);
        } else if let Some(mut starts) = open.remove(&key) {
            if let Some(start) = starts.pop() {
                units.push(vec![start, index]);
            }
            if !starts.is_empty() {
                open.insert(key, starts);
            }
        }
    }
    units
}

fn semantic_minimization_units(steps: &[ScenarioStep]) -> Vec<Vec<usize>> {
    let mut units = semantic_reduction_units(steps);
    let paired_indices = units.iter().flatten().copied().collect::<BTreeSet<_>>();
    units.extend(steps.iter().enumerate().filter_map(|(index, step)| {
        (!paired_indices.contains(&index) && is_minimizer_removable(step)).then_some(vec![index])
    }));
    units
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SemanticPairKey {
    group_path: Vec<String>,
    resource: SemanticPairResource,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SemanticPairResource {
    Withheld(String),
    Partition,
    Offline(String),
    Process(String),
    Storage(String),
}

fn semantic_pair_marker(
    step: &ScenarioStep,
    group_path: &[String],
) -> Option<(SemanticPairKey, bool)> {
    if let ScenarioStep::InGroup {
        group: nested_group,
        action,
    } = step
    {
        let mut nested_path = group_path.to_vec();
        nested_path.push(nested_group.clone());
        return semantic_pair_marker(action, &nested_path);
    }
    let (resource, opens) = match step {
        ScenarioStep::WithholdMessage { label, .. } => {
            (SemanticPairResource::Withheld(label.clone()), true)
        }
        ScenarioStep::ReleaseWithheld { label } => {
            (SemanticPairResource::Withheld(label.clone()), false)
        }
        ScenarioStep::SetPartition { .. } => (SemanticPairResource::Partition, true),
        ScenarioStep::ClearPartition => (SemanticPairResource::Partition, false),
        ScenarioStep::SetClientOffline { client } => {
            (SemanticPairResource::Offline(client.clone()), true)
        }
        ScenarioStep::ReconnectClient { client } => {
            (SemanticPairResource::Offline(client.clone()), false)
        }
        ScenarioStep::CrashProcess { process } => {
            (SemanticPairResource::Process(process.clone()), true)
        }
        ScenarioStep::RestartProcess { process } => {
            (SemanticPairResource::Process(process.clone()), false)
        }
        ScenarioStep::InjectStorageFault { fault } => {
            (SemanticPairResource::Storage(fault.target.clone()), true)
        }
        ScenarioStep::ClearStorageFault { target } => {
            (SemanticPairResource::Storage(target.clone()), false)
        }
        _ => return None,
    };
    Some((
        SemanticPairKey {
            group_path: group_path.to_vec(),
            resource,
        },
        opens,
    ))
}

fn remove_step_indices(steps: &mut Vec<ScenarioStep>, indices: &[usize]) {
    for index in indices.iter().rev() {
        steps.remove(*index);
    }
}

async fn reproduces_failure(
    scenario: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    expected_outcomes: Vec<TraceExpectation>,
    target_identity: &crate::FailureIdentityV1,
    storage_mode: HarnessStorageMode,
    subject: GeneratedSubjectKind,
) -> bool {
    match run_generated_scenario(
        subject,
        scenario,
        expected_trace,
        expected_outcomes,
        storage_mode,
    )
    .await
    {
        Ok(report) => fingerprint_report_failure(&report)
            .is_ok_and(|fingerprint| fingerprint.semantic_identity() == *target_identity),
        Err(_) => false,
    }
}

async fn run_generated_scenario(
    subject: GeneratedSubjectKind,
    scenario: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    expected_outcomes: Vec<TraceExpectation>,
    storage_mode: HarnessStorageMode,
) -> Result<ScenarioReport, ScenarioRunError> {
    let protocol_profile = scenario_protocol_profile(scenario);
    match subject {
        GeneratedSubjectKind::Engine => {
            run_scenario_report_with_outcomes_and_profile(
                scenario,
                expected_trace,
                expected_outcomes,
                protocol_profile,
                storage_mode,
            )
            .await
        }
        GeneratedSubjectKind::RetainedRelay => {
            let mut retained = RetainedRelaySubject::new(
                &scenario.clients,
                &scenario.topology,
                protocol_profile,
                storage_mode,
            )
            .map_err(subject_setup_error)?;
            run_scenario_report_with_subject(
                scenario,
                expected_trace,
                expected_outcomes,
                &mut retained,
            )
            .await
        }
        GeneratedSubjectKind::AppRuntime => {
            let mut app = AppRuntimeHarness::new_for_scenario(scenario)
                .await
                .map_err(subject_setup_error)?;
            let result = run_scenario_report_with_subject(
                scenario,
                expected_trace,
                expected_outcomes,
                &mut app,
            )
            .await;
            app.shutdown().await.map_err(subject_setup_error)?;
            result
        }
    }
}

fn is_minimizer_removable(step: &ScenarioStep) -> bool {
    matches!(
        step,
        ScenarioStep::SendAppMessage { .. }
            | ScenarioStep::ClearEvents { .. }
            | ScenarioStep::OmitMessage { .. }
            | ScenarioStep::DuplicateMessage { .. }
            | ScenarioStep::WithholdMessage { .. }
            | ScenarioStep::ReleaseWithheld { .. }
            | ScenarioStep::ReorderMessages { .. }
            | ScenarioStep::SetPartition { .. }
            | ScenarioStep::ClearPartition
    )
}

fn convergence_chaos_case(
    rng: &mut StdRng,
    case_index: u64,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    match case_index % 11 {
        0 => convergence_chaos_invite_fork(case_index),
        1 => convergence_chaos_group_data_fork(case_index),
        2 => convergence_chaos_rollback_queue_faults(rng, case_index),
        3 => convergence_chaos_partition_leave(case_index),
        4 => convergence_chaos_delayed_past_epoch_app(case_index),
        5 => convergence_chaos_stable_queue_faults(case_index),
        6 => convergence_chaos_large_message_storm(rng, case_index, false),
        7 => convergence_chaos_large_message_storm(rng, case_index, true),
        8 => convergence_chaos_large_commit_storm(rng, case_index, false),
        9 => convergence_chaos_large_commit_storm(rng, case_index, true),
        _ => convergence_chaos_restart_delivery_faults(case_index),
    }
}

fn convergence_chaos_invite_fork(case_index: u64) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = labels(["alice", "bob", "david", "eve"]);
    let mut steps = group_setup(
        format!("invite-fork-{case_index}"),
        &clients,
        &clients[1..2],
    );
    steps.extend([
        ScenarioStep::SetPartition {
            allow: labels(["alice", "bob"]),
        },
        invite("alice", ["david"], "alice-invite"),
        invite("bob", ["eve"], "bob-invite"),
        ScenarioStep::accept_publication("alice", "alice-invite"),
        ScenarioStep::accept_publication("bob", "bob-invite"),
        ScenarioStep::DeliverAll,
        tick(["alice", "bob"]),
        observe(["alice", "bob"]),
    ]);
    let scenario = chaos_scenario(case_index, clients, steps);
    let expected = vec![
        confirmed(1, "alice", "create"),
        confirmed(8, "alice", "alice-invite"),
        confirmed(9, "bob", "bob-invite"),
        clients_converged(["alice", "bob"], Some(2), Some(3)),
        client_state("alice", 2, 3, vec![]),
        client_state("bob", 2, 3, vec![]),
    ];
    (scenario, expected)
}

fn convergence_chaos_group_data_fork(case_index: u64) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = labels(["alice", "bob"]);
    let mut steps = group_setup(
        format!("group-data-fork-{case_index}"),
        &clients,
        &clients[1..],
    );
    steps.extend([
        update_group(
            "alice",
            format!("alice branch {case_index}"),
            "alice-update",
        ),
        update_group("bob", format!("bob branch {case_index}"), "bob-update"),
        ScenarioStep::accept_publication("alice", "alice-update"),
        ScenarioStep::accept_publication("bob", "bob-update"),
        ScenarioStep::DeliverAll,
        tick(["alice", "bob"]),
        observe(["alice", "bob"]),
    ]);
    let scenario = chaos_scenario(case_index, clients, steps);
    let expected = vec![
        confirmed(1, "alice", "create"),
        confirmed(7, "alice", "alice-update"),
        confirmed(8, "bob", "bob-update"),
        clients_converged(["alice", "bob"], Some(2), Some(2)),
    ];
    (scenario, expected)
}

fn convergence_chaos_rollback_queue_faults(
    rng: &mut StdRng,
    case_index: u64,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    // A definite publish failure retracts alice's undelivered group-data commit
    // before rolling back local pending state. Bob then sends several app
    // messages. Drive their delivery schedule from the seed so distinct seeds
    // exercise distinct adversarial orderings, not just a different payload
    // string.
    // FIFO delivery makes the observed payload order the permuted queue order,
    // so recompute the expectation from the same permutation.
    let payloads = (0..6)
        .map(|index| format!("bob-after-rollback-{case_index}-{index}"))
        .collect::<Vec<_>>();
    let app_order = shuffled_order(rng, payloads.len());
    let expected_payloads = app_order
        .iter()
        .map(|index| payloads[*index].clone())
        .collect::<Vec<_>>();

    let clients = labels(["alice", "bob"]);
    let mut steps = group_setup(
        format!("rollback-faults-{case_index}"),
        &clients,
        &clients[1..],
    );
    steps.extend([
        update_group("alice", format!("rolled back {case_index}"), "update"),
        ScenarioStep::fail_publication("alice", "update"),
    ]);
    let mut app_selectors = Vec::with_capacity(payloads.len());
    for payload in &payloads {
        let step = send_app("bob", payload.clone());
        app_selectors.push(action_selector(
            steps.len(),
            &step,
            ScenarioTransportClass::Application,
        ));
        steps.push(step);
    }
    // Seed-driven delivery schedule for the post-rollback messages.
    let reordered = reorder_selectors(&app_selectors, &app_order);
    let duplicated = reordered[0].clone();
    steps.push(ScenarioStep::ReorderMessages { order: reordered });
    // The original reaches alice in the first delivery pass; the delayed copy
    // is released and ticked separately, so this shape exercises duplicate
    // app-message handling after a definite publish rollback.
    steps.push(ScenarioStep::DuplicateMessage {
        selector: duplicated.clone(),
    });
    steps.push(ScenarioStep::WithholdMessage {
        selector: with_occurrence(duplicated, 1),
        label: "duplicate-app".into(),
    });
    steps.push(ScenarioStep::DeliverAll);
    steps.push(tick(["alice"]));
    steps.push(release("duplicate-app"));
    steps.push(ScenarioStep::DeliverAll);
    steps.push(tick(["alice"]));
    steps.push(observe(["alice", "bob"]));

    let scenario = chaos_scenario(case_index, clients, steps);
    let expected = vec![
        confirmed(1, "alice", "create"),
        rolled_back(6, "alice", "update"),
        clients_converged(["alice", "bob"], Some(1), Some(2)),
        client_state("alice", 1, 2, expected_payloads),
        client_state("bob", 1, 2, vec![]),
    ];
    (scenario, expected)
}

fn convergence_chaos_stable_queue_faults(case_index: u64) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let bob_payload = format!("bob-first-{case_index}");
    let carol_payload = format!("carol-second-{case_index}");
    let clients = labels(["alice", "bob", "carol"]);
    let mut steps = group_setup(
        format!("stable-queue-faults-{case_index}"),
        &clients,
        &clients[1..],
    );
    steps.extend([
        send_app("bob", bob_payload.clone()),
        send_app("carol", carol_payload.clone()),
        ScenarioStep::DuplicateMessage {
            selector: application_selector("bob"),
        },
        ScenarioStep::WithholdMessage {
            selector: with_occurrence(application_selector("bob"), 1),
            label: "delayed-copy".into(),
        },
        ScenarioStep::ReorderMessages {
            order: vec![application_selector("carol"), application_selector("bob")],
        },
        ScenarioStep::DeliverAll,
        tick(["alice"]),
        release("delayed-copy"),
        ScenarioStep::DeliverAll,
        tick(["alice"]),
        observe(["alice"]),
    ]);
    let scenario = chaos_scenario(case_index, clients, steps);
    let expected = vec![
        confirmed(1, "alice", "create"),
        client_state("alice", 1, 3, vec![carol_payload, bob_payload]),
    ];
    (scenario, expected)
}

fn convergence_chaos_partition_leave(case_index: u64) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let visible_payload = format!("bob-visible-{case_index}");
    let clients = labels(["alice", "bob"]);
    let mut steps = group_setup(
        format!("partition-leave-{case_index}"),
        &clients,
        &clients[1..],
    );
    steps.extend([
        ScenarioStep::SetPartition {
            allow: labels(["bob"]),
        },
        send_app("bob", format!("bob-hidden-{case_index}")),
        ScenarioStep::DeliverAll,
        tick(["alice"]),
        ScenarioStep::ClearPartition,
        send_app("bob", visible_payload.clone()),
        ScenarioStep::DeliverAll,
        tick(["alice"]),
        ScenarioStep::Leave {
            client: "bob".into(),
        },
        ScenarioStep::DeliverAll,
        tick(["alice"]),
        accept_all_outbound("alice"),
        ScenarioStep::DeliverAll,
        tick(["bob"]),
        observe(["alice"]),
    ]);
    let scenario = chaos_scenario(case_index, clients, steps);
    let expected = vec![
        confirmed(1, "alice", "create"),
        TraceExpectation::ClientState {
            client: "alice".into(),
            epoch: 2,
            member_count: 1,
            received_payloads: Some(vec![visible_payload]),
            added_members: None,
            removed_members: Some(vec!["bob".into()]),
        },
    ];
    (scenario, expected)
}

fn convergence_chaos_delayed_past_epoch_app(
    case_index: u64,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let payload = format!("epoch-one-delayed-{case_index}");
    let clients = labels(["alice", "bob", "carol", "david"]);
    let mut steps = group_setup(
        format!("delayed-past-epoch-{case_index}"),
        &clients,
        &clients[1..3],
    );
    steps.extend([
        send_app("bob", payload.clone()),
        ScenarioStep::WithholdMessage {
            selector: application_selector("bob"),
            label: "old-app".into(),
        },
        invite("alice", ["david"], "invite-david"),
        ScenarioStep::accept_publication("alice", "invite-david"),
        ScenarioStep::DeliverAll,
        tick(["carol", "david"]),
        release("old-app"),
        ScenarioStep::DeliverAll,
        tick(["carol", "david"]),
        ScenarioStep::AdvanceTime {
            delta_ms: 30 * 24 * 60 * 60 * 1_000 + 1,
        },
        tick(["david"]),
        observe(["carol", "david"]),
    ]);
    let scenario = chaos_scenario(case_index, clients, steps);
    let expected = vec![
        confirmed(1, "alice", "create"),
        confirmed(8, "alice", "invite-david"),
        client_state("carol", 2, 4, vec![payload]),
        // David joined after the application input was authored and therefore
        // does not claim historical delivery. Naming his state explicitly
        // also makes him part of the strict exact/pending-work boundary. His
        // opaque pre-join row is locally resource-released after the explicit
        // virtual-time residence deadline without claiming stale delivery.
        client_state("david", 2, 4, vec![]),
    ];
    (scenario, expected)
}

fn shuffled_messages<'a>(
    steps: &mut Vec<ScenarioStep>,
    senders: &'a [String],
    label: &str,
    case_index: u64,
    rng: &mut StdRng,
) -> Vec<(&'a str, String)> {
    let mut messages = senders
        .iter()
        .map(|sender| {
            let payload = format!("{sender}:{label}:{case_index}");
            steps.push(send_app(sender, payload.clone()));
            (sender.as_str(), payload)
        })
        .collect::<Vec<_>>();
    // FIFO delivery makes the observed payload order the seeded queue order.
    shuffle(rng, &mut messages);
    steps.push(ScenarioStep::ReorderMessages {
        order: messages
            .iter()
            .map(|(sender, _)| application_selector(sender))
            .collect(),
    });
    messages
}

fn convergence_chaos_large_message_storm(
    rng: &mut StdRng,
    case_index: u64,
    partitioned: bool,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let (members, group, label) = if partitioned {
        (25, "large-partitioned-storm", "partitioned-storm")
    } else {
        (21, "large-message-storm", "large-storm")
    };
    let clients = large_clients(members);
    let mut steps = group_setup(format!("{group}-{case_index}"), &clients, &clients[1..]);
    if partitioned {
        steps.push(ScenarioStep::SetPartition {
            allow: labels(["alice"]),
        });
    }
    let messages = shuffled_messages(&mut steps, &clients[1..], label, case_index, rng);
    steps.push(ScenarioStep::DeliverAll);
    steps.push(tick(["alice"]));
    if partitioned {
        steps.push(ScenarioStep::ClearPartition);
    }
    steps.push(observe(["alice"]));
    let expected = vec![
        confirmed(1, "alice", "create"),
        client_state(
            "alice",
            1,
            members,
            messages.into_iter().map(|(_, payload)| payload).collect(),
        ),
    ];
    (chaos_scenario(case_index, clients, steps), expected)
}

fn convergence_chaos_large_commit_storm(
    rng: &mut StdRng,
    case_index: u64,
    mixed: bool,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = large_clients(21);
    let committers = &clients[..8];
    let group = if mixed {
        "large-mixed-message-commit-storm"
    } else {
        "large-commit-storm"
    };
    let mut steps = group_setup(format!("{group}-{case_index}"), &clients, &clients[1..]);
    // Preserve the message phase through the commit storm to check both phases.
    let messages = mixed.then(|| {
        let messages = shuffled_messages(&mut steps, &clients[1..], "mixed-storm", case_index, rng);
        deliver_and_tick(&mut steps, &clients);
        messages
    });
    let branch = if mixed { "mixed branch" } else { "branch" };
    let suffix = if mixed { "mixed-update" } else { "update" };
    for committer in committers {
        steps.push(update_group(
            committer,
            format!("{committer} {branch} {case_index}"),
            format!("{committer}-{suffix}"),
        ));
    }
    let mut expected = vec![
        confirmed(1, "alice", "create"),
        clients_converged_vec(committers.to_vec(), Some(2), Some(21)),
    ];
    for committer in committers {
        push_confirmed(
            &mut steps,
            &mut expected,
            committer,
            &format!("{committer}-{suffix}"),
        );
        if let Some(messages) = &messages {
            let received = messages
                .iter()
                .filter(|(sender, _)| *sender != committer.as_str())
                .map(|(_, payload)| payload.clone())
                .collect();
            expected.push(client_state(committer, 2, 21, received));
        }
    }
    // Vary which queued commit is duplicated and how the queue is reordered
    // from the seed. Convergence and per-committer confirmation are invariant
    // under delivery schedule, so the expectations stay fixed while distinct
    // seeds drive distinct adversarial commit-delivery orders.
    let duplicate_index = rng.gen_range(0..committers.len());
    let duplicate_selector = commit_selector(&committers[duplicate_index]);
    steps.push(ScenarioStep::DuplicateMessage {
        selector: duplicate_selector.clone(),
    });
    let mut queued = committers
        .iter()
        .map(|committer| commit_selector(committer))
        .collect::<Vec<_>>();
    queued.insert(duplicate_index + 1, with_occurrence(duplicate_selector, 1));
    steps.push(ScenarioStep::ReorderMessages {
        order: reorder_selectors(&queued, &shuffled_order(rng, queued.len())),
    });
    deliver_and_tick(&mut steps, committers);
    steps.push(observe_vec(committers.to_vec()));
    (chaos_scenario(case_index, clients, steps), expected)
}

fn convergence_chaos_restart_delivery_faults(
    case_index: u64,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let payload = format!("bob:restart-delivery:{case_index}");
    let clients = labels(["alice", "bob", "carol"]);
    let mut steps = group_setup(
        format!("restart-delivery-{case_index}"),
        &clients,
        &clients[1..],
    );
    steps.extend([
        send_app("bob", payload.clone()),
        ScenarioStep::WithholdMessage {
            selector: application_selector("bob"),
            label: "restart-delayed".into(),
        },
        ScenarioStep::RestartClient {
            client: "alice".into(),
        },
        release("restart-delayed"),
        ScenarioStep::DuplicateMessage {
            selector: application_selector("bob"),
        },
        ScenarioStep::ReorderMessages {
            order: vec![
                with_occurrence(application_selector("bob"), 1),
                application_selector("bob"),
            ],
        },
        ScenarioStep::DeliverAll,
        tick(["alice"]),
        observe(["alice"]),
    ]);
    let scenario = chaos_scenario(case_index, clients, steps);
    let expected = vec![
        confirmed(1, "alice", "create"),
        client_state("alice", 1, 3, vec![payload]),
    ];
    (scenario, expected)
}

/// Finite self-updates applied in the bounded pressure phase. The campaign
/// deliberately stays finite: no progress claim is made, or intended, for an
/// unbounded self-update stream.
const BOUNDED_PRESSURE_SELF_UPDATES: usize = 3;

/// Upper bound on scenario inputs pending anywhere in the subject while the
/// fork is unresolved. Every input this campaign creates is one of the finitely
/// many commits or application sends the generator emits, so a queue that grows
/// past this bound means retained intent is accumulating rather than draining.
const BOUNDED_PRESSURE_MAX_PENDING_INPUTS: usize = 24;

/// Build one bounded convergence-pressure case.
///
/// The shape is: a same-epoch profile-commit race, application sends issued
/// after every member has ingested the rival branch (so they land inside the
/// quiescence window the committers wait out), a committer restart taken
/// mid-resolution, and then a finite tail of self-update, profile, and
/// admin-policy commits. Settling always goes through `AwaitQuiescence` once
/// virtual time is active, so the bounded-time claim is the driver's own
/// watchdog budget rather than an invented metric.
fn bounded_convergence_pressure_case(
    rng: &mut StdRng,
    case_index: u64,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = labels(["alice", "bob", "carol", "dave"]);

    // Seed-derived permutations. The behavior under test is schedule-invariant,
    // so distinct seeds widen ordering coverage without re-pinning outcomes.
    let release_alice_first = rng.gen_bool(0.5);
    let restart_committer = if rng.gen_bool(0.5) { "alice" } else { "bob" };
    let mut window_senders = clients.clone();
    let window_rotation = rng.gen_range(0..clients.len());
    window_senders.rotate_left(window_rotation);
    let self_updates_first = rng.gen_bool(0.5);
    let self_update_client = if rng.gen_bool(0.5) { "carol" } else { "dave" };

    let mut steps = vec![
        ScenarioStep::CreateGroup {
            creator: "alice".into(),
            name: format!("bounded-pressure-{case_index}"),
            invitees: labels(["bob", "carol", "dave"]),
            required_features: vec![],
            initial_admins: Some(labels(["alice", "bob"])),
            pending: "create".into(),
        },
        ScenarioStep::accept_publication("alice", "create"),
        ScenarioStep::DeliverAll,
        tick(["bob", "carol", "dave"]),
        clear_vec(clients.clone()),
        // Activate controlled virtual time before the fork. From here on the
        // quiescence window is a real deadline instead of a far-future tick
        // shortcut, so every settle below must be `AwaitQuiescence`; bare ticks
        // remain only where the scenario deliberately wakes participants
        // *without* settling them.
        ScenarioStep::AdvanceTime { delta_ms: 1 },
        // Same-epoch rival commits from the two admins.
        update_group("alice", format!("alice branch {case_index}"), "alice-fork"),
        update_group("bob", format!("bob branch {case_index}"), "bob-fork"),
        ScenarioStep::accept_publication("alice", "alice-fork"),
        ScenarioStep::accept_publication("bob", "bob-fork"),
        ScenarioStep::WithholdMessage {
            selector: publication_selector("alice-fork", ScenarioTransportClass::Commit),
            label: "alice-fork-commit".into(),
        },
        ScenarioStep::WithholdMessage {
            selector: publication_selector("bob-fork", ScenarioTransportClass::Commit),
            label: "bob-fork-commit".into(),
        },
    ];

    let release_order = if release_alice_first {
        ["alice-fork-commit", "bob-fork-commit"]
    } else {
        ["bob-fork-commit", "alice-fork-commit"]
    };
    for label in release_order {
        steps.push(release(label));
    }
    steps.push(ScenarioStep::DeliverAll);
    // Wake every member on the rival branch without settling: this is what opens
    // the quiescence window that the sends below must survive.
    steps.push(tick_vec(clients.clone()));

    // Application traffic issued while fork resolution is pending.
    for sender in &window_senders {
        steps.push(send_app(sender, format!("window:{sender}:{case_index}")));
    }
    // Restart one committer mid-resolution: it must re-derive the fork from
    // durable storage rather than from live in-memory candidate state.
    steps.push(ScenarioStep::RestartClient {
        client: restart_committer.into(),
    });
    let post_restart_sender = clients
        .iter()
        .find(|client| client.as_str() != restart_committer)
        .expect("a non-restarted client exists");
    steps.push(send_app(
        post_restart_sender,
        format!("post-restart:{post_restart_sender}:{case_index}"),
    ));

    steps.push(ScenarioStep::Assert {
        assertion: crate::ScenarioAssertionV2::Resource {
            metric: crate::ScenarioResourceMetric::ScenarioInputsPending,
            comparison: crate::ScenarioComparison::LessThanOrEqual,
            value: BOUNDED_PRESSURE_MAX_PENDING_INPUTS,
        },
    });
    deliver_and_tick(&mut steps, &clients);
    steps.push(ScenarioStep::AwaitQuiescence {
        policy: crate::QuiescencePolicy::default(),
    });

    // Finite pressure tail: bounded self-updates plus one profile and one
    // admin-policy commit, ordered by seed.
    let mut self_update_steps = Vec::new();
    for round in 0..BOUNDED_PRESSURE_SELF_UPDATES {
        let pending = format!("self-update-{round}");
        self_update_steps.push(ScenarioStep::SelfUpdate {
            client: self_update_client.into(),
            pending: pending.clone(),
        });
        self_update_steps.push(ScenarioStep::accept_publication(
            self_update_client,
            &pending,
        ));
        self_update_steps.push(ScenarioStep::AwaitQuiescence {
            policy: crate::QuiescencePolicy::default(),
        });
    }
    let pressure_profile_name = format!("bounded-pressure settled {case_index}");
    let pressure_admins = labels(["alice", "bob", "carol"]);
    let commit_steps = vec![
        update_group("alice", pressure_profile_name.clone(), "pressure-profile"),
        ScenarioStep::accept_publication("alice", "pressure-profile"),
        ScenarioStep::AwaitQuiescence {
            policy: crate::QuiescencePolicy::default(),
        },
        ScenarioStep::UpdateAdminPolicy {
            client: "alice".into(),
            admins: pressure_admins.clone(),
            pending: "pressure-admin".into(),
        },
        ScenarioStep::accept_publication("alice", "pressure-admin"),
        ScenarioStep::AwaitQuiescence {
            policy: crate::QuiescencePolicy::default(),
        },
    ];
    if self_updates_first {
        steps.extend(self_update_steps);
        steps.extend(commit_steps);
    } else {
        steps.extend(commit_steps);
        steps.extend(self_update_steps);
    }

    steps.push(ScenarioStep::Assert {
        assertion: crate::ScenarioAssertionV2::Resource {
            metric: crate::ScenarioResourceMetric::ScenarioInputsPending,
            comparison: crate::ScenarioComparison::LessThanOrEqual,
            value: BOUNDED_PRESSURE_MAX_PENDING_INPUTS,
        },
    });
    steps.push(ScenarioStep::ObserveAdminPolicy {
        clients: clients.clone(),
    });
    // The decryptability probe is a mutating probe, so it must run before the
    // terminal `observe_exact` the strict oracle appends; a later observation is
    // what the per-client convergence-decision pins read.
    steps.push(ScenarioStep::ProbeBidirectionalDecryptability {
        clients: clients.clone(),
    });
    steps.push(ScenarioStep::AwaitQuiescence {
        policy: crate::QuiescencePolicy::default(),
    });

    let mut expected = vec![
        clients_converged_vec(clients.clone(), None, Some(4)),
        TraceExpectation::ClientsBidirectionallyDecryptable {
            clients: clients.clone(),
        },
    ];
    for client in &clients {
        expected.push(TraceExpectation::AdminPolicy {
            client: client.clone(),
            admins: pressure_admins.clone(),
        });
        expected.push(TraceExpectation::GroupProfile {
            client: client.clone(),
            name: pressure_profile_name.clone(),
            description: String::new(),
        });
    }

    (
        ScenarioSpec {
            name: format!("bounded-convergence-pressure/v1/case-{case_index}"),
            spec_version: "2".into(),
            topology: Default::default(),
            clients,
            steps,
        },
        expected,
    )
}

fn admin_churn_scenario(
    case_index: u64,
    clients: Vec<String>,
    mut steps: Vec<ScenarioStep>,
) -> ScenarioSpec {
    // Without a list, everyone who acts as an admin later starts as one, and
    // making them an admin would change nothing.
    let ScenarioStep::CreateGroup { initial_admins, .. } = &mut steps[0] else {
        unreachable!("every arm starts by creating its group");
    };
    *initial_admins = Some(labels(["alice"]));
    ScenarioSpec {
        name: format!("admin-churn/v1/case-{case_index}"),
        spec_version: "2".into(),
        topology: Default::default(),
        clients,
        steps,
    }
}

fn admin_churn_case(rng: &mut StdRng, case_index: u64) -> (ScenarioSpec, Vec<TraceExpectation>) {
    match case_index % 4 {
        0 => admin_churn_seeded_churn(rng, case_index),
        1 => admin_churn_competing_admin_commits(rng, case_index),
        2 => admin_churn_restart_recovery(rng, case_index),
        _ => admin_churn_latecomer_under_pressure(case_index),
    }
}

/// Founders shared by the admin-churn latecomer arm and its scoped
/// pending-work oracle. Keeping one source prevents the oracle scope from
/// silently diverging if the arm's core roster changes.
fn admin_churn_core_labels() -> Vec<String> {
    labels(["alice", "bob", "carol"])
}

fn admin_policy_step(client: &str, admins: Vec<String>, pending: &str) -> ScenarioStep {
    ScenarioStep::UpdateAdminPolicy {
        client: client.into(),
        admins,
        pending: pending.into(),
    }
}

pub(super) fn payload_count_assert(
    client: &str,
    payload: impl Into<String>,
    count: usize,
) -> ScenarioStep {
    ScenarioStep::Assert {
        assertion: crate::ScenarioAssertionV2::Exactly {
            predicate: crate::ScenarioPredicateV2::PayloadCount {
                client: client.into(),
                payload: payload.into(),
                count,
            },
        },
    }
}

/// Push an acknowledge step for `pending` and record its confirmed
/// pending-resolution expectation at the acknowledge step's index.
fn push_confirmed(
    steps: &mut Vec<ScenarioStep>,
    expected: &mut Vec<TraceExpectation>,
    client: &str,
    pending: &str,
) {
    expected.push(confirmed(steps.len(), client, pending));
    steps.push(ScenarioStep::accept_publication(client, pending));
}

/// Sequential admin churn: every commit settles before the next, but the
/// actor, action, and admin-set evolution are drawn from the seed
/// (cheeky essence without wall-clock randomness).
fn admin_churn_seeded_churn(
    rng: &mut StdRng,
    case_index: u64,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = labels(["alice", "bob", "carol", "dave"]);
    let rounds = 4_u64;
    let mut expected = vec![confirmed(1, "alice", "create")];
    let mut steps = group_setup(format!("admin-churn-{case_index}"), &clients, &clients[1..]);

    steps.push(admin_policy_step("alice", clients.clone(), "promote-all"));
    push_confirmed(&mut steps, &mut expected, "alice", "promote-all");
    deliver_and_tick(&mut steps, &clients[1..]);

    let mut admins: Vec<String> = clients.clone();
    for round in 0..rounds {
        let actor = admins[rng.gen_range(0..admins.len())].clone();
        let pending = format!("churn-{round}");
        if rng.gen_range(0..100_u32) < 50 || admins.len() == 1 {
            steps.push(update_group(
                &actor,
                format!("admin-churn-{case_index}-r{round}"),
                pending.clone(),
            ));
        } else {
            // Toggle a non-alice member in or out of the admin set so alice
            // always retains authority and the set never empties.
            let position = 1 + rng.gen_range(0..clients.len() - 1);
            let target = &clients[position];
            if admins.contains(target) {
                admins.retain(|admin| admin != target);
            } else {
                admins.insert(admins.len().min(position), target.clone());
            }
            // The actor may have demoted itself; the commit is still issued
            // from its pre-commit authority.
            steps.push(admin_policy_step(&actor, admins.clone(), &pending));
        }
        push_confirmed(&mut steps, &mut expected, &actor, &pending);
        deliver_and_tick(&mut steps, &clients);

        for sender in &clients {
            steps.push(send_app(
                sender,
                format!("admin-churn:{case_index}:r{round}:{sender}"),
            ));
        }
        deliver_and_tick(&mut steps, &clients);
    }
    steps.push(observe_vec(clients.clone()));

    let final_epoch = 2 + rounds;
    expected.push(clients_converged_vec(
        clients.clone(),
        Some(final_epoch),
        Some(clients.len()),
    ));
    for client in &clients {
        let received = (0..rounds)
            .flat_map(|round| {
                clients
                    .iter()
                    .filter(|sender| *sender != client)
                    .map(move |sender| format!("admin-churn:{case_index}:r{round}:{sender}"))
                    .collect::<Vec<_>>()
            })
            .collect();
        expected.push(client_state(client, final_epoch, clients.len(), received));
    }

    (admin_churn_scenario(case_index, clients, steps), expected)
}

/// Two admins race admin-policy commits from the same epoch; delivery order is
/// drawn from the seed. Convergence and post-race usability are
/// schedule-invariant; the winning admin set is not asserted.
fn admin_churn_competing_admin_commits(
    rng: &mut StdRng,
    case_index: u64,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = labels(["alice", "bob", "carol", "dave"]);
    let mut expected = Vec::new();
    let mut steps = vec![create_group(
        "alice",
        format!("admin-race-{case_index}"),
        clients[1..].to_vec(),
        "create",
    )];
    push_confirmed(&mut steps, &mut expected, "alice", "create");
    deliver_and_tick(&mut steps, &clients[1..]);

    steps.push(admin_policy_step(
        "alice",
        labels(["alice", "bob"]),
        "promote-core",
    ));
    push_confirmed(&mut steps, &mut expected, "alice", "promote-core");
    deliver_and_tick(&mut steps, &clients[1..]);
    steps.push(clear_vec(clients.clone()));

    steps.push(admin_policy_step(
        "alice",
        labels(["alice", "bob", "carol"]),
        "alice-race",
    ));
    steps.push(admin_policy_step(
        "bob",
        labels(["alice", "bob", "dave"]),
        "bob-race",
    ));
    push_confirmed(&mut steps, &mut expected, "alice", "alice-race");
    push_confirmed(&mut steps, &mut expected, "bob", "bob-race");
    let racers = [commit_selector("alice"), commit_selector("bob")];
    steps.push(ScenarioStep::ReorderMessages {
        order: reorder_selectors(&racers, &shuffled_order(rng, racers.len())),
    });
    deliver_and_tick(&mut steps, &clients);

    // The same-epoch race winner is schedule-dependent, so pin the admin set
    // deterministically before asserting authority: bob is an admin under both
    // candidate outcomes, so his follow-up policy commit must succeed and
    // reconverge everyone on a known set.
    steps.push(admin_policy_step(
        "bob",
        labels(["alice", "bob"]),
        "pin-core",
    ));
    push_confirmed(&mut steps, &mut expected, "bob", "pin-core");
    deliver_and_tick(&mut steps, &clients);

    // Authority enforcement: under the pinned set, carol and dave are
    // non-admins regardless of which racer won, so their privileged updates
    // must be rejected in place.
    steps.push(ScenarioStep::ExpectUpdateAdminPolicyError {
        client: "carol".into(),
        admins: labels(["alice", "bob", "carol"]),
        error: "not_group_admin".into(),
    });
    steps.push(ScenarioStep::ExpectUpdateAdminPolicyError {
        client: "dave".into(),
        admins: labels(["alice", "bob", "dave"]),
        error: "not_group_admin".into(),
    });

    for sender in &clients {
        steps.push(send_app(
            sender,
            format!("admin-churn:{case_index}:probe:{sender}"),
        ));
    }
    deliver_and_tick(&mut steps, &clients);
    steps.push(ScenarioStep::ObserveAdminPolicy {
        clients: clients.clone(),
    });
    steps.push(observe_vec(clients.clone()));

    expected.push(clients_converged_vec(
        clients.clone(),
        Some(4),
        Some(clients.len()),
    ));
    for client in &clients {
        expected.push(TraceExpectation::AdminPolicy {
            client: client.clone(),
            admins: labels(["alice", "bob"]),
        });
        let received = clients
            .iter()
            .filter(|sender| *sender != client)
            .map(|sender| format!("admin-churn:{case_index}:probe:{sender}"))
            .collect();
        expected.push(client_state(client, 4, clients.len(), received));
    }

    (admin_churn_scenario(case_index, clients, steps), expected)
}

/// A seeded victim restarts between publishing a rename commit and its
/// delivery, then must accept new traffic into the recovered group
/// (crashy essence).
fn admin_churn_restart_recovery(
    rng: &mut StdRng,
    case_index: u64,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = labels(["alice", "bob", "carol"]);
    let victim = clients[rng.gen_range(0..clients.len())].clone();
    let mut expected = vec![confirmed(1, "alice", "create")];
    let mut steps = group_setup(
        format!("admin-restart-{case_index}"),
        &clients,
        &clients[1..],
    );

    steps.push(admin_policy_step("alice", clients.clone(), "promote-all"));
    push_confirmed(&mut steps, &mut expected, "alice", "promote-all");
    deliver_and_tick(&mut steps, &clients[1..]);

    steps.push(update_group(
        &victim,
        format!("admin-restart-{case_index}-renamed"),
        "victim-rename",
    ));
    push_confirmed(&mut steps, &mut expected, &victim, "victim-rename");
    steps.push(ScenarioStep::RestartClient {
        client: victim.clone(),
    });
    deliver_and_tick(&mut steps, &clients);

    steps.push(send_app(
        &victim,
        format!("admin-churn:{case_index}:recovered:{victim}"),
    ));
    for sender in clients.iter().filter(|sender| **sender != victim) {
        steps.push(send_app(
            sender,
            format!("admin-churn:{case_index}:after:{sender}"),
        ));
    }
    deliver_and_tick(&mut steps, &clients);
    steps.push(observe_vec(clients.clone()));

    expected.push(clients_converged_vec(
        clients.clone(),
        Some(3),
        Some(clients.len()),
    ));
    for client in &clients {
        let mut received = Vec::new();
        if *client != victim {
            received.push(format!("admin-churn:{case_index}:recovered:{victim}"));
        }
        for sender in clients.iter().filter(|sender| **sender != victim) {
            if sender != client {
                received.push(format!("admin-churn:{case_index}:after:{sender}"));
            }
        }
        expected.push(client_state(client, 3, clients.len(), received));
    }

    (admin_churn_scenario(case_index, clients, steps), expected)
}

/// A latecomer joins while the founder keeps commit pressure up; the latecomer
/// must never observe pre-join plaintext (committy essence).
fn admin_churn_latecomer_under_pressure(case_index: u64) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = labels(["alice", "bob", "carol", "dave"]);
    let core = admin_churn_core_labels();
    let pre_payloads = [
        format!("admin-churn:{case_index}:pre:bob"),
        format!("admin-churn:{case_index}:pre:carol"),
    ];
    let mut expected = vec![confirmed(1, "alice", "create")];
    let mut steps = group_setup(format!("admin-late-{case_index}"), &clients, &core[1..]);
    // The latecomer's process is not subscribed before its invite; pre-join
    // traffic must not accumulate in its mailbox. Ciphertext-exposure forward
    // secrecy is covered by the latecomer-forward-secrecy/v1 vector.
    steps.push(ScenarioStep::SetPartition {
        allow: core.clone(),
    });

    steps.push(send_app("bob", pre_payloads[0].clone()));
    steps.push(send_app("carol", pre_payloads[1].clone()));
    deliver_and_tick(&mut steps, &core);

    for sprint in 0..2_u64 {
        let pending = format!("sprint-{sprint}");
        steps.push(update_group(
            "alice",
            format!("admin-late-{case_index}-s{sprint}"),
            pending.clone(),
        ));
        push_confirmed(&mut steps, &mut expected, "alice", &pending);
        deliver_and_tick(&mut steps, &core[1..]);
    }

    steps.push(ScenarioStep::ClearPartition);
    steps.push(invite("alice", ["dave"], "invite-late"));
    push_confirmed(&mut steps, &mut expected, "alice", "invite-late");
    // Publish the rename before the delivery round that completes Dave's
    // join: his welcome and the founder's next commit travel in the same
    // flight, so the join genuinely races the ongoing commit pressure.
    steps.push(update_group(
        "alice",
        format!("admin-late-{case_index}-post"),
        "post-invite-rename",
    ));
    push_confirmed(&mut steps, &mut expected, "alice", "post-invite-rename");
    deliver_and_tick(&mut steps, &clients[1..]);

    for sender in &clients {
        steps.push(send_app(
            sender,
            format!("admin-churn:{case_index}:post:{sender}"),
        ));
    }
    deliver_and_tick(&mut steps, &clients);
    for pre in &pre_payloads {
        steps.push(payload_count_assert("dave", pre, 0));
    }
    steps.push(observe_vec(clients.clone()));

    let final_epoch = 5;
    expected.push(clients_converged_vec(
        clients.clone(),
        Some(final_epoch),
        Some(clients.len()),
    ));
    // Bob and Carol carry both pre-join and post-join traffic; exact
    // transcripts for them catch missing, duplicated, or unexpected payloads
    // that canonical-state equivalence alone cannot.
    for (member, mut received) in [
        ("dave", vec![]),
        ("alice", pre_payloads.to_vec()),
        ("bob", vec![pre_payloads[1].clone()]),
        ("carol", vec![pre_payloads[0].clone()]),
    ] {
        received.extend(
            clients
                .iter()
                .filter(|sender| *sender != member)
                .map(|sender| format!("admin-churn:{case_index}:post:{sender}")),
        );
        expected.push(client_state(member, final_epoch, clients.len(), received));
    }

    (admin_churn_scenario(case_index, clients, steps), expected)
}

fn adversarial_reliability_case(rng: &mut StdRng, case_index: u64) -> ReliabilityWorkload {
    match case_index % 12 {
        0 => adversarial_reliability_offline_retained_flood(case_index),
        1 => adversarial_reliability_sustained_mixed_traffic(rng, case_index),
        2 => adversarial_reliability_self_update_adversary(case_index),
        3 => adversarial_reliability_losing_invite_outcome(case_index),
        4 => adversarial_reliability_unequal_relay_reconciliation(case_index),
        5 => adversarial_reliability_restart_boundaries(case_index),
        6 => adversarial_reliability_multi_group_noisy_neighbor(case_index),
        7 => {
            let (scenario, expected) = convergence_chaos_large_commit_storm(rng, case_index, false);
            ReliabilityWorkload::new(
                "candidate-replay-pressure",
                case_index,
                GeneratedSubjectKind::Engine,
                scenario.clients,
                scenario.topology,
                scenario.steps,
                expected,
            )
        }
        8 => adversarial_reliability_multi_device_account(case_index),
        9 => adversarial_reliability_app_witness_value(case_index),
        10 => adversarial_reliability_mixed_binary_compatibility(case_index),
        _ => adversarial_reliability_clock_cursor_attack(case_index),
    }
}

/// Build the full retained-history flood, scaling its rounds by catalog cycle.
fn adversarial_reliability_offline_retained_flood(case_index: u64) -> ReliabilityWorkload {
    let rounds = 3 + usize::try_from((case_index / 12) % 3).unwrap_or(0);
    adversarial_reliability_offline_retained_flood_with_rounds(case_index, rounds)
}

/// Build a retained-relay catch-up workload with an explicit flood duration.
fn adversarial_reliability_offline_retained_flood_with_rounds(
    case_index: u64,
    rounds: usize,
) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob", "carol", "david"]);
    let mut steps = vec![
        ScenarioStep::CreateGroup {
            creator: "alice".into(),
            name: format!("offline-retained-{case_index}"),
            invitees: labels(["bob", "carol"]),
            required_features: vec![],
            initial_admins: Some(vec!["alice".into()]),
            pending: "create".into(),
        },
        ScenarioStep::accept_publication("alice", "create"),
        ScenarioStep::DeliverAll,
        tick(["bob", "carol"]),
        ScenarioStep::SetClientOffline {
            client: "bob".into(),
        },
    ];
    let mut bob_payloads = Vec::with_capacity(rounds + 1);
    for round in 0..rounds {
        bob_payloads.push(format!("offline-flood-{case_index}-{round}"));
        steps.push(send_app(
            "alice",
            format!("offline-flood-{case_index}-{round}"),
        ));
        steps.push(accept_all_outbound("alice"));
        steps.push(update_group(
            "alice",
            format!("offline-state-{case_index}-{round}"),
            format!("state-{round}"),
        ));
        steps.push(ScenarioStep::accept_publication(
            "alice",
            format!("state-{round}"),
        ));
        steps.push(ScenarioStep::DeliverAll);
        steps.push(tick(["carol"]));
    }
    steps.extend([
        invite("alice", ["david"], "invite-david"),
        ScenarioStep::accept_publication("alice", "invite-david"),
        ScenarioStep::DeliverAll,
        tick(["carol", "david"]),
        send_app("david", format!("membership-window-{case_index}")),
        accept_all_outbound("david"),
        ScenarioStep::DeliverAll,
        tick(["alice", "carol"]),
        ScenarioStep::RemoveMembers {
            remover: "alice".into(),
            members: vec!["david".into()],
            pending: "remove-david".into(),
        },
        ScenarioStep::accept_publication("alice", "remove-david"),
        ScenarioStep::DeliverAll,
        tick(["carol", "david"]),
        ScenarioStep::ReconnectClient {
            client: "bob".into(),
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["bob".into()],
            sync: crate::ScenarioRelaySyncModeV2::FullHistory,
        },
        tick(["bob"]),
    ]);
    bob_payloads.push(format!("membership-window-{case_index}"));
    // Bob's full-history catch-up transcript is the arm's delivery claim: every
    // flood payload plus the membership-window payload, in publication order,
    // at the deterministic post-remove epoch.
    let final_epoch = 3 + u64::try_from(rounds).expect("rounds fit u64");
    let expected = vec![
        clients_converged(["alice", "bob", "carol"], None, Some(3)),
        client_state("bob", final_epoch, 3, bob_payloads),
    ];
    let topology = adversarial_reliability_single_relay_topology(&clients);
    ReliabilityWorkload::new(
        "offline-retained-history-flood",
        case_index,
        GeneratedSubjectKind::RetainedRelay,
        clients,
        topology,
        steps,
        expected,
    )
}

/// Build sustained mixed application, proposal, and commit traffic.
fn adversarial_reliability_sustained_mixed_traffic(
    rng: &mut StdRng,
    case_index: u64,
) -> ReliabilityWorkload {
    let rounds = 4 + usize::try_from((case_index / 12) % 4).unwrap_or(0);
    adversarial_reliability_sustained_mixed_traffic_with_rounds(rng, case_index, rounds)
}

/// Build mixed traffic with an explicit number of deterministic rounds.
fn adversarial_reliability_sustained_mixed_traffic_with_rounds(
    rng: &mut StdRng,
    case_index: u64,
    rounds: usize,
) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob", "carol", "david"]);

    let mut steps = group_setup(
        format!("sustained-mixed-{case_index}"),
        &clients,
        &clients[1..],
    );
    let mut carol_payloads = Vec::with_capacity(rounds * 3);
    for round in 0..rounds {
        let mut senders = clients.iter().collect::<Vec<_>>();
        let sender_count = senders.len();
        senders.rotate_left(rng.gen_range(0..sender_count));
        for sender in senders {
            if sender != "carol" {
                carol_payloads.push(format!("mixed-{case_index}-{round}-{sender}"));
            }
            steps.push(send_app(
                sender,
                format!("mixed-{case_index}-{round}-{sender}"),
            ));
            steps.push(accept_all_outbound(sender));
        }
        let committer = if round % 2 == 0 { "alice" } else { "bob" };
        steps.push(ScenarioStep::SelfUpdate {
            client: committer.into(),
            pending: format!("self-{round}"),
        });
        steps.push(ScenarioStep::accept_publication(
            committer,
            format!("self-{round}"),
        ));
        deliver_and_tick(&mut steps, &clients);
    }
    steps.extend([
        ScenarioStep::Leave {
            client: "david".into(),
        },
        ScenarioStep::DeliverAll,
        // Let the privileged admin produce the single auto-commit before the
        // remaining members observe the proposal. Ticking every member here
        // intentionally creates a separate multi-auto-committer adversary and
        // obscures this workload's sustained-traffic signal.
        tick(["alice"]),
        accept_all_outbound("alice"),
        ScenarioStep::DeliverAll,
        tick(["bob", "carol", "david"]),
    ]);
    // Carol never commits, so her transcript is the arm's delivery claim:
    // every other sender's payload in send order, at the deterministic
    // post-leave epoch.
    let final_epoch = 2 + u64::try_from(rounds).expect("rounds fit u64");
    ReliabilityWorkload::new(
        "sustained-mixed-traffic",
        case_index,
        GeneratedSubjectKind::Engine,
        clients,
        Default::default(),
        steps,
        vec![
            clients_converged(["alice", "bob", "carol"], None, Some(3)),
            client_state("carol", final_epoch, 3, carol_payloads),
        ],
    )
}

/// Build the full self-update stream followed by an administrative race.
fn adversarial_reliability_self_update_adversary(case_index: u64) -> ReliabilityWorkload {
    adversarial_reliability_self_update_adversary_with_rounds(case_index, 12)
}

/// Build a self-update/admin race with an explicit update count.
fn adversarial_reliability_self_update_adversary_with_rounds(
    case_index: u64,
    rounds: usize,
) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob", "carol"]);
    let mut steps = group_setup(
        format!("self-update-adversary-{case_index}"),
        &clients,
        &clients[1..],
    );
    for round in 0..rounds {
        steps.extend([
            ScenarioStep::SelfUpdate {
                client: "bob".into(),
                pending: format!("grind-{round}"),
            },
            ScenarioStep::accept_publication("bob", format!("grind-{round}")),
            ScenarioStep::DeliverAll,
            tick(["alice", "carol"]),
        ]);
    }
    steps.extend([
        ScenarioStep::SelfUpdate {
            client: "bob".into(),
            pending: "racing-self-update".into(),
        },
        ScenarioStep::RemoveMembers {
            remover: "alice".into(),
            members: vec!["bob".into()],
            pending: "privileged-remove".into(),
        },
        ScenarioStep::accept_publication("bob", "racing-self-update"),
        ScenarioStep::accept_publication("alice", "privileged-remove"),
        ScenarioStep::DeliverAll,
        tick(["alice", "bob", "carol"]),
    ]);
    ReliabilityWorkload::new(
        "self-update-admin-race",
        case_index,
        GeneratedSubjectKind::Engine,
        clients,
        Default::default(),
        steps,
        vec![clients_converged(["alice", "carol"], None, Some(2))],
    )
}

/// Build an invite from a losing branch and require its named terminal outcome.
fn adversarial_reliability_losing_invite_outcome(case_index: u64) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob", "david", "eve"]);
    let steps = vec![
        ScenarioStep::CreateGroup {
            creator: "alice".into(),
            name: format!("losing-invite-repair-{case_index}"),
            invitees: vec!["bob".into()],
            required_features: vec![],
            initial_admins: Some(labels(["alice", "bob"])),
            pending: "create".into(),
        },
        ScenarioStep::accept_publication("alice", "create"),
        ScenarioStep::DeliverAll,
        tick(["bob"]),
        invite("alice", ["david"], "winning-invite"),
        invite("bob", ["eve"], "losing-invite"),
        ScenarioStep::accept_publication("alice", "winning-invite"),
        ScenarioStep::accept_publication("bob", "losing-invite"),
        ScenarioStep::WithholdMessage {
            selector: commit_selector("alice"),
            label: "alice-commit".into(),
        },
        ScenarioStep::WithholdMessage {
            selector: commit_selector("bob"),
            label: "bob-commit".into(),
        },
        ScenarioStep::DeliverAll,
        tick(["david", "eve"]),
        release("alice-commit"),
        release("bob-commit"),
        ScenarioStep::DeliverAll,
        tick(["alice", "bob"]),
        // A same-device re-invite is not a valid repair here: both branch-only
        // devices have already consumed key packages with their signature
        // keys, and OpenMLS rejects reusing either key. Characterize the
        // current named outcome directly; repair requires an explicit local
        // reset/rejoin with fresh device state.
        ScenarioStep::AdvanceTime {
            delta_ms: 30 * 24 * 60 * 60 * 1_000 + 1,
        },
        tick(["alice", "bob", "david", "eve"]),
        ScenarioStep::ObserveExact {
            clients: labels(["david", "eve"]),
        },
    ];
    ReliabilityWorkload::new(
        "losing-invite-unrecoverable",
        case_index,
        GeneratedSubjectKind::Engine,
        clients,
        Default::default(),
        steps,
        vec![
            clients_converged(["alice", "bob"], Some(2), Some(3)),
            TraceExpectation::ClientsNotEquivalent {
                clients: labels(["david", "eve"]),
                reason: "branch-only devices remain non-equivalent; \
                         the losing device requires explicit local reset/rejoin with fresh state"
                    .into(),
            },
        ],
    )
}

/// Build split relay histories that must reconcile after set equalization.
fn adversarial_reliability_unequal_relay_reconciliation(case_index: u64) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob"]);
    let steps = vec![
        ScenarioStep::CreateGroup {
            creator: "alice".into(),
            name: format!("unequal-relays-{case_index}"),
            invitees: vec!["bob".into()],
            required_features: vec![],
            initial_admins: Some(vec!["alice".into()]),
            pending: "create".into(),
        },
        ScenarioStep::accept_publication("alice", "create"),
        ScenarioStep::ReconcileRelayHistories {
            relays: labels(["relay:a", "relay:b"]),
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["bob".into()],
            sync: crate::ScenarioRelaySyncModeV2::SetReconciliation,
        },
        tick(["bob"]),
        ScenarioStep::SetClientOffline {
            client: "bob".into(),
        },
        update_group(
            "alice",
            format!("unequal-relays-after-{case_index}"),
            "rename",
        ),
        ScenarioStep::accept_publication("alice", "rename"),
        ScenarioStep::ReconnectClient {
            client: "bob".into(),
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["bob".into()],
            sync: crate::ScenarioRelaySyncModeV2::Incremental,
        },
        tick(["bob"]),
        ScenarioStep::ReconcileRelayHistories {
            relays: labels(["relay:a", "relay:b"]),
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["bob".into()],
            sync: crate::ScenarioRelaySyncModeV2::SetReconciliation,
        },
        tick(["bob"]),
    ];
    let topology = adversarial_reliability_split_relay_topology(&clients);
    ReliabilityWorkload::new(
        "unequal-relay-reconciliation",
        case_index,
        GeneratedSubjectKind::RetainedRelay,
        clients,
        topology,
        steps,
        vec![clients_converged(["alice", "bob"], None, Some(2))],
    )
}

/// Build restart transitions around durable convergence-phase boundaries.
fn adversarial_reliability_restart_boundaries(case_index: u64) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob", "carol"]);
    let steps = vec![
        create_group(
            "alice",
            format!("restart-boundaries-{case_index}"),
            labels(["bob", "carol"]),
            "create",
        ),
        ScenarioStep::accept_publication("alice", "create"),
        ScenarioStep::DeliverAll,
        tick(["bob", "carol"]),
        ScenarioStep::RestartClient {
            client: "bob".into(),
        },
        update_group(
            "alice",
            format!("restart-boundaries-after-{case_index}"),
            "update",
        ),
        ScenarioStep::accept_publication("alice", "update"),
        ScenarioStep::RestartClient {
            client: "carol".into(),
        },
        ScenarioStep::DeliverAll,
        tick(["bob", "carol"]),
        ScenarioStep::RestartClient {
            client: "alice".into(),
        },
    ];
    ReliabilityWorkload::new(
        "restart-boundaries",
        case_index,
        GeneratedSubjectKind::Engine,
        clients,
        Default::default(),
        steps,
        vec![clients_converged(["alice", "bob", "carol"], None, Some(3))],
    )
}

/// Build concurrent groups to verify noisy-neighbor workload isolation.
fn adversarial_reliability_multi_group_noisy_neighbor(case_index: u64) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob", "carol"]);
    let in_group = |group: &str, action: ScenarioStep| ScenarioStep::InGroup {
        group: group.into(),
        action: Box::new(action),
    };
    let mut steps = vec![
        in_group(
            "quiet",
            ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "quiet".into(),
                invitees: vec!["bob".into()],
                required_features: vec![],
                initial_admins: Some(vec!["alice".into()]),
                pending: "quiet-create".into(),
            },
        ),
        ScenarioStep::accept_publication("alice", "quiet-create"),
        ScenarioStep::DeliverAll,
        tick(["bob"]),
        in_group(
            "noisy",
            ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "noisy".into(),
                invitees: vec!["carol".into()],
                required_features: vec![],
                initial_admins: Some(vec!["alice".into()]),
                pending: "noisy-create".into(),
            },
        ),
        ScenarioStep::accept_publication("alice", "noisy-create"),
        ScenarioStep::DeliverAll,
        tick(["carol"]),
    ];
    for index in 0..10 {
        steps.push(in_group(
            "noisy",
            send_app("carol", format!("noise-{case_index}-{index}")),
        ));
        steps.push(accept_all_outbound("carol"));
    }
    steps.extend([
        in_group(
            "quiet",
            send_app("alice", format!("quiet-progress-{case_index}")),
        ),
        accept_all_outbound("alice"),
        ScenarioStep::DeliverAll,
        tick(["alice", "bob", "carol"]),
        in_group(
            "quiet",
            ScenarioStep::Observe {
                clients: labels(["alice", "bob"]),
            },
        ),
    ]);
    ReliabilityWorkload::new(
        "multi-group-noisy-neighbor",
        case_index,
        GeneratedSubjectKind::Engine,
        clients,
        Default::default(),
        steps,
        vec![
            clients_converged(["alice", "bob"], Some(1), Some(2)),
            // Bob sits only in the quiet group, so his transcript is the
            // noisy-neighbor isolation claim: exactly the quiet-group payload
            // and none of the noise.
            client_state("bob", 1, 2, vec![format!("quiet-progress-{case_index}")]),
        ],
    )
}

/// Build a shared-account, multi-device witness topology and workload.
fn adversarial_reliability_multi_device_account(case_index: u64) -> ReliabilityWorkload {
    let clients = labels(["alice-phone", "alice-laptop", "bob"]);
    let topology = adversarial_reliability_account_topology(&[
        ("alice-phone", "account:alice", "build-a"),
        ("alice-laptop", "account:alice", "build-a"),
        ("bob", "account:bob", "build-a"),
    ]);
    let steps = vec![
        ScenarioStep::CreateGroup {
            creator: "alice-phone".into(),
            name: format!("multi-device-{case_index}"),
            invitees: labels(["alice-laptop", "bob"]),
            required_features: vec![],
            initial_admins: Some(vec!["alice-phone".into()]),
            pending: "create".into(),
        },
        ScenarioStep::accept_publication("alice-phone", "create"),
        ScenarioStep::DeliverAll,
        tick(["alice-laptop", "bob"]),
        send_app("alice-phone", format!("phone-{case_index}")),
        accept_all_outbound("alice-phone"),
        send_app("alice-laptop", format!("laptop-{case_index}")),
        accept_all_outbound("alice-laptop"),
        ScenarioStep::DeliverAll,
        tick(["alice-phone", "alice-laptop", "bob"]),
    ];
    ReliabilityWorkload::new(
        "multi-device-account",
        case_index,
        GeneratedSubjectKind::Engine,
        clients.clone(),
        topology,
        steps,
        vec![
            clients_converged_vec(clients, Some(1), Some(3)),
            // Bob is the cross-account observer: both same-account device
            // payloads must reach him in send order.
            client_state(
                "bob",
                1,
                3,
                vec![
                    format!("phone-{case_index}"),
                    format!("laptop-{case_index}"),
                ],
            ),
        ],
    )
}

/// Build competing branches whose selection depends on application witnesses.
fn adversarial_reliability_app_witness_value(case_index: u64) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob", "carol", "david", "eve", "frank"]);
    let steps = vec![
        create_group(
            "alice",
            format!("witness-value-{case_index}"),
            labels(["bob", "carol"]),
            "create",
        ),
        ScenarioStep::accept_publication("alice", "create"),
        ScenarioStep::DeliverAll,
        tick(["bob", "carol"]),
        invite("alice", ["david"], "alice-branch"),
        invite("bob", ["eve", "frank"], "bob-branch"),
        ScenarioStep::accept_publication("alice", "alice-branch"),
        ScenarioStep::accept_publication("bob", "bob-branch"),
        ScenarioStep::WithholdMessage {
            selector: commit_selector("alice"),
            label: "alice-branch-commit".into(),
        },
        ScenarioStep::WithholdMessage {
            selector: commit_selector("bob"),
            label: "bob-branch-commit".into(),
        },
        ScenarioStep::DeliverAll,
        tick(["david", "eve", "frank"]),
        send_app("david", format!("david-witness-{case_index}")),
        accept_all_outbound("david"),
        send_app("eve", format!("eve-witness-{case_index}")),
        accept_all_outbound("eve"),
        send_app("frank", format!("frank-witness-{case_index}")),
        accept_all_outbound("frank"),
        release("alice-branch-commit"),
        release("bob-branch-commit"),
        ScenarioStep::DeliverAll,
        tick(["alice", "bob", "carol"]),
        ScenarioStep::AdvanceTime {
            delta_ms: 30 * 24 * 60 * 60 * 1_000 + 1,
        },
        tick(["alice", "bob", "carol", "david", "eve", "frank"]),
        // MLS does not define an order between different senders. Pin the
        // exact payload multiset without inventing a cross-sender order.
        payload_count_assert("carol", format!("eve-witness-{case_index}"), 1),
        payload_count_assert("carol", format!("frank-witness-{case_index}"), 1),
        payload_count_assert("carol", format!("david-witness-{case_index}"), 0),
    ];
    ReliabilityWorkload::new(
        "app-witness-value",
        case_index,
        GeneratedSubjectKind::Engine,
        clients,
        Default::default(),
        steps,
        vec![
            clients_converged(["alice", "bob", "carol"], None, None),
            // Bob's branch carries two app witnesses against alice's one, so
            // witness-decided selection deterministically keeps eve's and
            // frank's payloads and never emits david's on carol.
            TraceExpectation::ClientState {
                client: "carol".into(),
                epoch: 2,
                member_count: 5,
                received_payloads: None,
                added_members: None,
                removed_members: None,
            },
        ],
    )
}

/// Build a mixed-binary compatibility case with policy preflight constraints.
fn adversarial_reliability_mixed_binary_compatibility(case_index: u64) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob"]);
    let topology = adversarial_reliability_account_topology(&[
        ("alice", "account:alice", "mdk-previous"),
        ("bob", "account:bob", "mdk-current"),
    ]);
    ReliabilityWorkload::new(
        "mixed-binary-compatibility-preflight",
        case_index,
        GeneratedSubjectKind::Engine,
        clients,
        topology,
        vec![
            create_group(
                "alice",
                format!("mixed-binary-{case_index}"),
                labels(["bob"]),
                "create",
            ),
            ScenarioStep::accept_publication("alice", "create"),
            ScenarioStep::DeliverAll,
            tick(["bob"]),
        ],
        vec![clients_converged(["alice", "bob"], Some(1), Some(2))],
    )
}

/// Build clock, scheduler, timestamp, and relay-cursor adversarial inputs.
fn adversarial_reliability_clock_cursor_attack(case_index: u64) -> ReliabilityWorkload {
    let clients = labels(["alice", "bob"]);
    let steps = vec![
        ScenarioStep::CreateGroup {
            creator: "alice".into(),
            name: format!("clock-cursor-{case_index}"),
            invitees: vec!["bob".into()],
            required_features: vec![],
            initial_admins: Some(vec!["alice".into()]),
            pending: "create".into(),
        },
        ScenarioStep::accept_publication("alice", "create"),
        ScenarioStep::DeliverAll,
        tick(["bob"]),
        ScenarioStep::SetClientOffline {
            client: "bob".into(),
        },
        send_app("alice", format!("before-clock-jump-{case_index}")),
        accept_all_outbound("alice"),
        ScenarioStep::AdvanceTime {
            delta_ms: 365 * 24 * 60 * 60 * 1_000,
        },
        ScenarioStep::ReconnectClient {
            client: "bob".into(),
        },
        ScenarioStep::ConfigureRelay {
            relay: "relay:default".into(),
            order: crate::ScenarioRelayOrderV2::Reverse,
            duplicate_copies: 2,
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["bob".into()],
            sync: crate::ScenarioRelaySyncModeV2::Incremental,
        },
        ScenarioStep::SyncRelayHistory {
            clients: vec!["bob".into()],
            sync: crate::ScenarioRelaySyncModeV2::FullHistory,
        },
        tick(["bob"]),
    ];
    let topology = adversarial_reliability_single_relay_topology(&clients);
    ReliabilityWorkload::new(
        "clock-scheduler-cursor",
        case_index,
        GeneratedSubjectKind::RetainedRelay,
        clients,
        topology,
        steps,
        vec![
            clients_converged(["alice", "bob"], Some(1), Some(2)),
            // Reverse-ordered, duplicated relay history plus the year-long
            // clock jump must still deliver the payload exactly once.
            client_state("bob", 1, 2, vec![format!("before-clock-jump-{case_index}")]),
        ],
    )
}

/// Construct account, device, process, and client mappings for a workload.
fn adversarial_reliability_account_topology(
    clients: &[(&str, &str, &str)],
) -> crate::ScenarioTopologyV2 {
    let mut accounts = BTreeSet::new();
    crate::ScenarioTopologyV2 {
        accounts: clients
            .iter()
            .filter_map(|(_, account, _)| {
                if accounts.insert(*account) {
                    Some(crate::ScenarioAccountV2 {
                        id: (*account).into(),
                        roles: vec!["member".into()],
                    })
                } else {
                    None
                }
            })
            .collect(),
        devices: clients
            .iter()
            .map(|(client, account, _)| crate::ScenarioDeviceV2 {
                id: format!("device:{client}"),
                account: (*account).into(),
                process: format!("process:{client}"),
                client: (*client).into(),
            })
            .collect(),
        processes: clients
            .iter()
            .map(|(client, _, binary)| crate::ScenarioProcessV2 {
                id: format!("process:{client}"),
                binary_version: (*binary).into(),
                policy_version: "marmot-convergence-v1".into(),
                relays: vec![],
            })
            .collect(),
        groups: vec![],
        relays: vec![],
    }
}

/// Construct a topology in which every client reads from one retained relay.
fn adversarial_reliability_single_relay_topology(clients: &[String]) -> crate::ScenarioTopologyV2 {
    let mut topology = adversarial_reliability_account_topology(
        &clients
            .iter()
            .map(|client| (client.as_str(), client.as_str(), "mdk-current"))
            .collect::<Vec<_>>(),
    );
    topology.relays = vec![crate::ScenarioRelayV2 {
        id: "relay:default".into(),
        implementation_version: "memory/v1".into(),
        policy_version: "retain-all/v1".into(),
    }];
    for process in &mut topology.processes {
        process.relays = vec!["relay:default".into()];
    }
    topology
}

/// Construct unequal relay subscriptions for later history reconciliation.
fn adversarial_reliability_split_relay_topology(clients: &[String]) -> crate::ScenarioTopologyV2 {
    let mut topology = adversarial_reliability_single_relay_topology(clients);
    topology.relays = vec![
        crate::ScenarioRelayV2 {
            id: "relay:a".into(),
            implementation_version: "memory/v1".into(),
            policy_version: "retain-all/v1".into(),
        },
        crate::ScenarioRelayV2 {
            id: "relay:b".into(),
            implementation_version: "memory/v1".into(),
            policy_version: "retain-all/v1".into(),
        },
    ];
    for (index, process) in topology.processes.iter_mut().enumerate() {
        process.relays = vec![if index % 2 == 0 {
            "relay:a".into()
        } else {
            "relay:b".into()
        }];
    }
    topology
}

pub(super) fn labels<const N: usize>(items: [&str; N]) -> Vec<String> {
    items.into_iter().map(String::from).collect()
}

fn release(label: &str) -> ScenarioStep {
    ScenarioStep::ReleaseWithheld {
        label: label.into(),
    }
}

fn application_selector(sender: &str) -> ScenarioMessageSelectorV2 {
    ScenarioMessageSelectorV2 {
        sender: Some(sender.into()),
        class: Some(ScenarioTransportClass::Application),
        ..Default::default()
    }
}

fn commit_selector(sender: &str) -> ScenarioMessageSelectorV2 {
    ScenarioMessageSelectorV2 {
        sender: Some(sender.into()),
        class: Some(ScenarioTransportClass::Commit),
        ..Default::default()
    }
}

fn action_selector(
    step_index: usize,
    step: &ScenarioStep,
    class: ScenarioTransportClass,
) -> ScenarioMessageSelectorV2 {
    ScenarioMessageSelectorV2 {
        action_id: Some(stable_action_id(step_index, step)),
        class: Some(class),
        ..Default::default()
    }
}

pub(super) fn publication_selector(
    publication: &str,
    class: ScenarioTransportClass,
) -> ScenarioMessageSelectorV2 {
    ScenarioMessageSelectorV2 {
        publication: Some(publication.into()),
        class: Some(class),
        ..Default::default()
    }
}

pub(super) fn with_occurrence(
    mut selector: ScenarioMessageSelectorV2,
    occurrence: usize,
) -> ScenarioMessageSelectorV2 {
    selector.occurrence = occurrence;
    selector
}

fn reorder_selectors(
    selectors: &[ScenarioMessageSelectorV2],
    order: &[usize],
) -> Vec<ScenarioMessageSelectorV2> {
    order
        .iter()
        .map(|index| selectors[*index].clone())
        .collect()
}

fn large_clients(count: usize) -> Vec<String> {
    let mut clients = Vec::with_capacity(count);
    clients.push("alice".into());
    for index in 1..count {
        clients.push(format!("member{index:02}"));
    }
    clients
}

fn chaos_scenario(case_index: u64, clients: Vec<String>, steps: Vec<ScenarioStep>) -> ScenarioSpec {
    ScenarioSpec {
        name: format!("convergence-chaos/v1/case-{case_index}"),
        spec_version: "2".into(),
        topology: Default::default(),
        clients,
        steps,
    }
}

fn group_setup(name: String, clients: &[String], invitees: &[String]) -> Vec<ScenarioStep> {
    vec![
        create_group("alice", name, invitees.to_vec(), "create"),
        ScenarioStep::accept_publication("alice", "create"),
        ScenarioStep::DeliverAll,
        tick_vec(invitees.to_vec()),
        clear_vec(clients.to_vec()),
    ]
}

pub(super) fn pressure_setup(
    name: String,
    clients: &[String],
    founding: &[String],
    admins: &[String],
    pq: bool,
) -> Vec<ScenarioStep> {
    let mut steps = Vec::new();
    if pq {
        let supported = vec![
            u16::from(DEFAULT_CIPHERSUITE),
            u16::from(POST_QUANTUM_CIPHERSUITE),
        ];
        for client in clients {
            steps.push(ScenarioStep::ConfigureClientCapabilities {
                client: client.clone(),
                ciphersuite: Some(u16::from(POST_QUANTUM_CIPHERSUITE)),
                supported_ciphersuites: Some(supported.clone()),
                reinit_supported: Some(true),
                welcome_wrap_key_supported: Some(true),
                account_identity_proof_v3_supported: Some(true),
            });
        }
    }
    let initial_admins = if founding.len() == clients.len() {
        admins.to_vec()
    } else {
        admins
            .iter()
            .filter(|admin| founding.contains(admin))
            .cloned()
            .collect()
    };
    steps.push(ScenarioStep::CreateGroup {
        creator: "alice".into(),
        name,
        invitees: founding[1..].to_vec(),
        required_features: vec![],
        initial_admins: Some(initial_admins),
        pending: "create".into(),
    });
    steps.push(if pq {
        ScenarioStep::AcknowledgeOutbound {
            client: "alice".into(),
            publication: None,
            selection: ScenarioOutboundSelection::Welcome,
            outcome: SubjectOutboundOutcome::Accepted,
        }
    } else {
        ScenarioStep::accept_publication("alice", "create")
    });
    deliver_and_tick(&mut steps, &founding[1..]);
    steps
}

pub(super) fn pq_group_expectation(client: &str) -> TraceExpectation {
    TraceExpectation::GroupCiphersuite {
        client: client.into(),
        ciphersuite: u16::from(POST_QUANTUM_CIPHERSUITE),
        is_post_quantum: Some(true),
        required_app_components: vec![ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID],
        leaf_advertised_app_components: vec![
            GROUP_REINIT_COMPONENT_ID,
            ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID,
            NOSTR_WELCOME_WRAP_KEY_COMPONENT_ID,
        ],
    }
}

pub(super) fn send_app(sender: &str, payload: String) -> ScenarioStep {
    ScenarioStep::SendAppMessage {
        sender: sender.into(),
        payload,
    }
}

fn update_group(client: &str, name: String, pending: impl Into<String>) -> ScenarioStep {
    ScenarioStep::UpdateGroupData {
        client: client.into(),
        name,
        pending: pending.into(),
    }
}

pub(super) fn remove_member(remover: &str, member: &str, pending: &str) -> ScenarioStep {
    ScenarioStep::RemoveMembers {
        remover: remover.into(),
        members: vec![member.into()],
        pending: pending.into(),
    }
}

pub(super) fn deliver_and_tick(steps: &mut Vec<ScenarioStep>, clients: &[String]) {
    steps.push(ScenarioStep::DeliverAll);
    steps.push(ScenarioStep::Tick {
        clients: clients.to_vec(),
    });
}

pub(super) fn drain_outbound(steps: &mut Vec<ScenarioStep>, clients: &[String]) {
    deliver_and_tick(steps, clients);
    steps.extend(clients.iter().map(|client| accept_all_outbound(client)));
    deliver_and_tick(steps, clients);
}

fn create_group(creator: &str, name: String, invitees: Vec<String>, pending: &str) -> ScenarioStep {
    ScenarioStep::CreateGroup {
        creator: creator.into(),
        name,
        invitees,
        required_features: vec![],
        initial_admins: None,
        pending: pending.into(),
    }
}

pub(super) fn invite<const N: usize>(
    inviter: &str,
    invitees: [&str; N],
    pending: &str,
) -> ScenarioStep {
    ScenarioStep::InviteMembers {
        inviter: inviter.into(),
        invitees: labels(invitees),
        pending: pending.into(),
    }
}

pub(super) fn accept_all_outbound(client: &str) -> ScenarioStep {
    ScenarioStep::AcknowledgeOutbound {
        client: client.into(),
        publication: None,
        selection: ScenarioOutboundSelection::All,
        outcome: SubjectOutboundOutcome::Accepted,
    }
}

fn tick<const N: usize>(clients: [&str; N]) -> ScenarioStep {
    ScenarioStep::Tick {
        clients: labels(clients),
    }
}

fn tick_vec(clients: Vec<String>) -> ScenarioStep {
    ScenarioStep::Tick { clients }
}

fn clear_vec(clients: Vec<String>) -> ScenarioStep {
    ScenarioStep::ClearEvents { clients }
}

fn observe<const N: usize>(clients: [&str; N]) -> ScenarioStep {
    ScenarioStep::Observe {
        clients: labels(clients),
    }
}

fn observe_vec(clients: Vec<String>) -> ScenarioStep {
    ScenarioStep::Observe { clients }
}

fn confirmed(step_index: usize, client: &str, pending: &str) -> TraceExpectation {
    TraceExpectation::PendingResolution {
        step_index,
        client: client.into(),
        pending: pending.into(),
        resolution: "confirmed".into(),
    }
}

/// Pin every scripted accepted labelled acknowledgement as a confirmed
/// pending-resolution expectation. Scripted acknowledgements are pure
/// functions of the case, so these expectations are delivery-schedule
/// invariant, and they give the strict oracle its `CreateGroup` /
/// `PublishConfirm` stimulus coverage without hand-maintained step indices.
pub(crate) fn push_labelled_confirmation_expectations(
    scenario: &ScenarioSpec,
    expected: &mut Vec<TraceExpectation>,
) {
    for expectation in labelled_confirmations(&scenario.steps) {
        if !expected.contains(&expectation) {
            expected.push(expectation);
        }
    }
}

pub(super) fn labelled_confirmations(
    steps: &[ScenarioStep],
) -> impl Iterator<Item = TraceExpectation> + '_ {
    steps
        .iter()
        .enumerate()
        .filter_map(|(index, step)| match step {
            ScenarioStep::AcknowledgeOutbound {
                client,
                publication: Some(publication),
                outcome: SubjectOutboundOutcome::Accepted,
                ..
            } => Some(confirmed(index, client, publication)),
            _ => None,
        })
}

fn rolled_back(step_index: usize, client: &str, pending: &str) -> TraceExpectation {
    TraceExpectation::PendingResolution {
        step_index,
        client: client.into(),
        pending: pending.into(),
        resolution: "rolled_back".into(),
    }
}

fn clients_converged<const N: usize>(
    clients: [&str; N],
    epoch: Option<u64>,
    member_count: Option<usize>,
) -> TraceExpectation {
    TraceExpectation::ClientsConverged {
        clients: labels(clients),
        epoch,
        member_count,
    }
}

fn clients_converged_vec(
    clients: Vec<String>,
    epoch: Option<u64>,
    member_count: Option<usize>,
) -> TraceExpectation {
    TraceExpectation::ClientsConverged {
        clients,
        epoch,
        member_count,
    }
}

fn client_state(
    client: &str,
    epoch: u64,
    member_count: usize,
    received_payloads: Vec<String>,
) -> TraceExpectation {
    TraceExpectation::ClientState {
        client: client.into(),
        epoch,
        member_count,
        received_payloads: Some(received_payloads),
        added_members: None,
        removed_members: None,
    }
}

fn convergence_e2e_delivery_case(
    rng: &mut StdRng,
    case_index: u64,
) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = labels(["alice", "bob", "carol", "frank", "david", "eve", "grace"]);
    let mut steps = convergence_e2e_prefix_steps(case_index);
    let mut queue = convergence_e2e_queue_selectors(&steps);
    let variant = rng.gen_range(0..=6);
    if matches!(variant, 2 | 6) {
        let index = relevant_queue_index(rng, queue.len());
        let selector = queue[index].clone();
        steps.push(ScenarioStep::DuplicateMessage {
            selector: selector.clone(),
        });
        if variant == 6 {
            queue.insert(index + 1, with_occurrence(selector, 1));
        }
    }
    match variant {
        1 | 6 => {
            queue.reverse();
            steps.push(ScenarioStep::ReorderMessages { order: queue });
        }
        3 | 4 => {
            let index = relevant_queue_index(rng, queue.len());
            steps.push(ScenarioStep::WithholdMessage {
                selector: queue.remove(index),
                label: "delayed-input".into(),
            });
            if variant == 4 {
                steps.push(ScenarioStep::DeliverAll);
            }
            steps.push(ScenarioStep::ReleaseWithheld {
                label: "delayed-input".into(),
            });
        }
        5 => {
            let offset = rng.gen_range(1..queue.len());
            queue.rotate_left(offset);
            steps.push(ScenarioStep::ReorderMessages { order: queue });
        }
        _ => {}
    }
    steps.push(ScenarioStep::DeliverAll);
    steps.push(tick(["carol", "frank"]));
    steps.push(observe(["carol", "frank"]));

    // Settle the founders on the canonical branch, then actively prove
    // post-selection application delivery in every direction and exact
    // canonical agreement. The mid-schedule observation above stays
    // branch-dependent, and so does the selected branch itself: app-witness
    // scoring can hand the win to either committer depending on the delivery
    // schedule, and the losing branch's commits deliberately remain
    // reconsiderable deferred candidates on non-committing clients. That makes
    // final epoch/member-count and no-pending-work schedule-DEPENDENT, so this
    // family pins agreement, exact equivalence, and active bidirectional
    // decryptability instead of the standard strict reliability tail.
    let founders = clients[..4].to_vec();
    drain_outbound(&mut steps, &founders);
    steps.push(ScenarioStep::ProbeBidirectionalDecryptability {
        clients: founders.clone(),
    });
    steps.push(ScenarioStep::ObserveExact {
        clients: founders.clone(),
    });

    let expected = vec![
        TraceExpectation::ClientsConverged {
            clients: founders.clone(),
            epoch: None,
            member_count: None,
        },
        TraceExpectation::ClientsExactlyEquivalent {
            clients: founders.clone(),
        },
        TraceExpectation::ClientsBidirectionallyDecryptable { clients: founders },
    ];

    (
        ScenarioSpec {
            name: format!("convergence-e2e-delivery/v1/case-{case_index}"),
            spec_version: "2".into(),
            topology: Default::default(),
            clients,
            steps,
        },
        expected,
    )
}

fn convergence_e2e_prefix_steps(case_index: u64) -> Vec<ScenarioStep> {
    let clients = labels(["alice", "bob", "carol", "frank"]);
    let mut steps = group_setup(
        format!("convergence-e2e-delivery-{case_index}"),
        &clients,
        &clients[1..],
    );
    for (inviter, invitee, pending) in [
        ("alice", "david", "alice-invite-david"),
        ("alice", "grace", "alice-invite-grace"),
        ("bob", "eve", "bob-invite-eve"),
    ] {
        steps.push(invite(inviter, [invitee], pending));
        steps.push(ScenarioStep::accept_publication(inviter, pending));
    }
    steps.push(send_app("alice", "alice canonical payload".into()));
    steps.push(send_app("bob", "bob losing payload".into()));
    steps
}

fn convergence_e2e_queue_selectors(steps: &[ScenarioStep]) -> Vec<ScenarioMessageSelectorV2> {
    let mut selectors = Vec::with_capacity(8);
    for publication in ["alice-invite-david", "alice-invite-grace", "bob-invite-eve"] {
        selectors.push(publication_selector(
            publication,
            ScenarioTransportClass::Welcome,
        ));
        selectors.push(publication_selector(
            publication,
            ScenarioTransportClass::Commit,
        ));
    }
    for (index, step) in steps.iter().enumerate() {
        if matches!(step, ScenarioStep::SendAppMessage { .. }) {
            selectors.push(action_selector(
                index,
                step,
                ScenarioTransportClass::Application,
            ));
        }
    }
    selectors
}

fn relevant_queue_index(rng: &mut StdRng, queue_len: usize) -> usize {
    const RELEVANT_BASE_INDICES: [usize; 5] = [1, 3, 5, 6, 7];
    let usable = RELEVANT_BASE_INDICES.partition_point(|&index| index < queue_len);
    RELEVANT_BASE_INDICES[rng.gen_range(0..usable)]
}

/// Seed-driven permutation of `0..len`. Distinct seeds produce distinct
/// delivery schedules, so the chaos family's queue-fault shapes vary real
/// behavior with the seed instead of re-running one fixed order. The result is
/// always a valid permutation consumed by semantic selector reordering.
fn shuffled_order(rng: &mut StdRng, len: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..len).collect();
    shuffle(rng, &mut order);
    order
}

fn shuffle<T>(rng: &mut StdRng, order: &mut [T]) {
    // Fisher-Yates: deterministic for a fixed rng state.
    for i in (1..order.len()).rev() {
        let j = rng.gen_range(0..=i);
        order.swap(i, j);
    }
}

fn send_leave_case(rng: &mut StdRng, case_index: u64) -> (ScenarioSpec, Vec<TraceExpectation>) {
    let clients = labels(["alice", "bob", "carol"]);
    let mut steps = vec![
        create_group(
            "alice",
            format!("send-leave-{case_index}"),
            clients[1..].to_vec(),
            "create",
        ),
        ScenarioStep::accept_publication("alice", "create"),
    ];
    deliver_and_tick(&mut steps, &clients[1..]);

    let send_count = 2 + rng.gen_range(0..=2);
    let mut sends = Vec::with_capacity(send_count);
    let mut send_selectors = Vec::with_capacity(send_count);
    for send_index in 0..send_count {
        let sender = clients[rng.gen_range(0..clients.len())].clone();
        let marker: u16 = rng.r#gen();
        let payload = format!("case-{case_index}:send-{send_index}:{sender}:{marker}");
        let step = send_app(&sender, payload.clone());
        send_selectors.push(action_selector(
            steps.len(),
            &step,
            ScenarioTransportClass::Application,
        ));
        steps.push(step);
        sends.push((sender, payload));
    }

    if rng.gen_bool(0.5) {
        steps.push(ScenarioStep::ReorderMessages {
            order: send_selectors.into_iter().rev().collect(),
        });
        sends.reverse();
    }
    steps.push(ScenarioStep::DeliverAll);
    steps.push(ScenarioStep::Tick {
        clients: clients.clone(),
    });

    let leaver = if rng.gen_bool(0.5) {
        Some(if rng.gen_bool(0.5) { "bob" } else { "carol" })
    } else {
        None
    };

    let observe_clients = if let Some(leaver) = leaver {
        steps.push(ScenarioStep::Leave {
            client: leaver.into(),
        });
        steps.push(ScenarioStep::DeliverAll);
        steps.push(ScenarioStep::Tick {
            clients: vec!["alice".into()],
        });
        steps.push(accept_all_outbound("alice"));
        steps.push(ScenarioStep::DeliverAll);
        steps.push(ScenarioStep::Tick {
            clients: clients.clone(),
        });
        clients
            .iter()
            .filter(|client| client.as_str() != leaver)
            .cloned()
            .collect()
    } else {
        clients.clone()
    };

    steps.push(ScenarioStep::Observe {
        clients: observe_clients.clone(),
    });

    let epoch = u64::from(leaver.is_some()) + 1;
    let member_count = observe_clients.len();
    let mut expected = vec![confirmed(1, "alice", "create")];
    for client in &observe_clients {
        expected.push(client_state(
            client,
            epoch,
            member_count,
            sends
                .iter()
                .filter(|(sender, _)| sender != client)
                .map(|(_, payload)| payload.clone())
                .collect(),
        ));
    }

    (
        ScenarioSpec {
            name: format!("send-leave/v1/case-{case_index}"),
            spec_version: "2".into(),
            topology: Default::default(),
            clients,
            steps,
        },
        expected,
    )
}

/// Turn a generated reliability scenario's claimed settled state into a
/// strict black-box assertion. The extra drain is deliberate: exact state and
/// quiescence are sampled only after every attached client has had a final
/// chance to consume retained transport.
pub(crate) fn add_strict_reliability_oracle(
    scenario: &mut ScenarioSpec,
    expected: &mut Vec<TraceExpectation>,
) {
    add_reliability_oracle(scenario, expected, None);
}

/// Strict-oracle variant with an explicit pending-work scope. Appends the same
/// drain / acknowledge / exact-observation tail as
/// [`add_strict_reliability_oracle`], asserts exact equivalence across every
/// expectation-derived client, but limits the no-pending-work assertion to
/// `pending_scope`. Use only when a client is known to retain a documented
/// terminal input (for example a welcome-joined member's own join commit).
fn add_scoped_reliability_oracle(
    scenario: &mut ScenarioSpec,
    expected: &mut Vec<TraceExpectation>,
    pending_scope: Vec<String>,
) {
    add_reliability_oracle(scenario, expected, Some(pending_scope));
}

/// Shared oracle tail: drain, acknowledge, exact-observe, and assert. The
/// no-pending-work assertion covers every expectation-derived client unless an
/// explicit `pending_scope` narrows it.
fn add_reliability_oracle(
    scenario: &mut ScenarioSpec,
    expected: &mut Vec<TraceExpectation>,
    pending_scope: Option<Vec<String>>,
) {
    let exact_clients = expected
        .iter()
        .flat_map(|expectation| match expectation {
            TraceExpectation::ClientsConverged { clients, .. } => clients.clone(),
            TraceExpectation::ClientState { client, .. } => vec![client.clone()],
            _ => Vec::new(),
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();

    if exact_clients.is_empty() {
        return;
    }

    assert!(
        scenario.steps.iter().any(|step| matches!(
            step,
            ScenarioStep::AcknowledgeOutbound {
                publication: Some(_),
                ..
            }
        )),
        "generated reliability scenario {} must exercise at least one labelled outbound acknowledgement",
        scenario.name
    );

    let final_group = scenario.steps.iter().rev().find_map(|step| match step {
        ScenarioStep::InGroup { group, .. } => Some(group.clone()),
        _ => None,
    });
    drain_outbound(&mut scenario.steps, &scenario.clients);
    let observe = ScenarioStep::ObserveExact {
        clients: exact_clients.clone(),
    };
    scenario.steps.push(match final_group {
        Some(group) => ScenarioStep::InGroup {
            group,
            action: Box::new(observe),
        },
        None => observe,
    });

    if exact_clients.len() >= 2 {
        expected.push(TraceExpectation::ClientsExactlyEquivalent {
            clients: exact_clients.clone(),
        });
    }
    expected.push(TraceExpectation::NoPendingWork {
        clients: pending_scope.unwrap_or(exact_clients),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_route_restart_family_covers_the_complete_catalog() {
        let cases = generate_cross_route_restart_permutation_family(
            7,
            crate::CROSS_ROUTE_RESTART_PERMUTATIONS_V1.len(),
        );
        assert_eq!(
            cases
                .iter()
                .map(|case| case.scenario.name.as_str())
                .collect::<BTreeSet<_>>()
                .len(),
            crate::CROSS_ROUTE_RESTART_PERMUTATIONS_V1.len()
        );
        for case in cases {
            assert_eq!(case.subject, GeneratedSubjectKind::AppRuntime);
            assert_eq!(
                case.scenario,
                crate::cross_route_restart_permutation_public_scenario(case.seed, case.case_index,),
                "the generated app-runtime input must remain the portable public IR"
            );
            assert!(
                case.expected_outcomes.iter().any(|expectation| matches!(
                    expectation,
                    TraceExpectation::ClientsConverged {
                        epoch: Some(5),
                        member_count: Some(4),
                        ..
                    }
                )),
                "{} lacks the terminal public convergence oracle",
                case.scenario.name
            );
            assert!(
                case.expected_outcomes.iter().any(|expectation| matches!(
                    expectation,
                    TraceExpectation::ApplicationPayloadMultiset { payloads, .. }
                        if payloads.len() == case.scenario.clients.len() + 1
                )),
                "{} lacks the complete probe/witness multiset oracle",
                case.scenario.name
            );
        }

        let exact_cases = generate_cross_route_exact_restart_permutation_family(
            7,
            crate::CROSS_ROUTE_RESTART_PERMUTATIONS_V1.len(),
        );
        assert_eq!(
            exact_cases
                .iter()
                .map(|case| case.scenario.name.as_str())
                .collect::<BTreeSet<_>>()
                .len(),
            crate::CROSS_ROUTE_RESTART_PERMUTATIONS_V1.len()
        );
        assert!(exact_cases.iter().all(|case| {
            case.subject == GeneratedSubjectKind::RetainedRelay
                && case.expected_outcomes.iter().any(|expectation| {
                    matches!(
                        expectation,
                        TraceExpectation::ClientsExactlyEquivalent { .. }
                    )
                })
                && case.expected_outcomes.iter().any(|expectation| {
                    matches!(
                        expectation,
                        TraceExpectation::ClientsBidirectionallyDecryptable { .. }
                    )
                })
                && case.expected_outcomes.iter().any(|expectation| {
                    matches!(expectation, TraceExpectation::NoPendingWork { .. })
                })
        }));
    }

    #[test]
    #[should_panic(expected = "must exercise at least one labelled outbound acknowledgement")]
    fn strict_oracle_rejects_family_without_outbound_lifecycle_coverage() {
        let mut scenario = ScenarioSpec {
            name: "missing-outbound-coverage".into(),
            spec_version: "2".into(),
            topology: Default::default(),
            clients: vec!["alice".into()],
            steps: vec![],
        };
        let mut expected = vec![TraceExpectation::ClientState {
            client: "alice".into(),
            epoch: 0,
            member_count: 1,
            received_payloads: None,
            added_members: None,
            removed_members: None,
        }];

        add_strict_reliability_oracle(&mut scenario, &mut expected);
    }

    #[tokio::test]
    async fn minimizer_never_splits_a_fault_and_recovery_pair() {
        let scenario = ScenarioSpec {
            name: "paired-reduction".into(),
            spec_version: "2".into(),
            topology: Default::default(),
            clients: vec!["alice".into()],
            steps: vec![
                ScenarioStep::SetPartition {
                    allow: vec!["alice".into()],
                },
                ScenarioStep::ClearEvents {
                    clients: vec!["alice".into()],
                },
                ScenarioStep::ClearPartition,
            ],
        };

        let outcome = minimize_scenario_with(
            scenario,
            GeneratedScenarioMinimizationBudget::default(),
            |trial| async move {
                let has_partition = trial
                    .steps
                    .iter()
                    .any(|step| matches!(step, ScenarioStep::SetPartition { .. }));
                let has_clear = trial
                    .steps
                    .iter()
                    .any(|step| matches!(step, ScenarioStep::ClearPartition));
                has_partition || has_clear
            },
        )
        .await;
        assert_eq!(
            outcome.status,
            crate::GeneratedScenarioMinimizationStatus::Complete
        );
        let minimized = outcome
            .minimized_case
            .expect("independent noise should be removable");

        assert_eq!(minimized.steps.len(), 2);
        assert!(matches!(
            minimized.steps[0],
            ScenarioStep::SetPartition { .. }
        ));
        assert!(matches!(minimized.steps[1], ScenarioStep::ClearPartition));
    }

    #[tokio::test]
    async fn completed_minimizer_removes_irrelevant_message_storm_and_reproduces() {
        fn reproduces_synthetic_failure(scenario: &ScenarioSpec) -> bool {
            scenario
                .steps
                .iter()
                .any(|step| matches!(step, ScenarioStep::CreateGroup { .. }))
        }

        let mut scenario = ScenarioSpec {
            name: "completed-reduction".into(),
            spec_version: "2".into(),
            topology: Default::default(),
            clients: vec!["alice".into()],
            steps: vec![ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "retained-failure-trigger".into(),
                invitees: Vec::new(),
                required_features: Vec::new(),
                initial_admins: None,
                pending: "create".into(),
            }],
        };
        for index in 0..24 {
            scenario.steps.push(ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: format!("irrelevant storm message {index}"),
            });
        }

        let outcome = minimize_scenario_with(
            scenario,
            GeneratedScenarioMinimizationBudget::default(),
            |trial| async move { reproduces_synthetic_failure(&trial) },
        )
        .await;

        assert_eq!(
            outcome.status,
            crate::GeneratedScenarioMinimizationStatus::Complete
        );
        let minimized = outcome
            .minimized_case
            .expect("completed reduction records the smaller reproducer");
        assert!(
            minimized
                .steps
                .iter()
                .all(|step| !matches!(step, ScenarioStep::SendAppMessage { .. }))
        );
        assert!(reproduces_synthetic_failure(&minimized));
    }

    #[tokio::test]
    async fn expensive_reproducer_exhausts_the_minimization_budget_after_the_original_run() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let scenario = ScenarioSpec {
            name: "budgeted-reduction".into(),
            spec_version: "2".into(),
            topology: Default::default(),
            clients: vec!["alice".into()],
            steps: vec![ScenarioStep::ClearEvents {
                clients: vec!["alice".into()],
            }],
        };
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_for_reproducer = Arc::clone(&attempts);
        let outcome = minimize_scenario_with(
            scenario,
            GeneratedScenarioMinimizationBudget {
                wall_clock: Duration::from_secs(5),
                max_trials: 8,
                per_trial_timeout: Duration::from_millis(10),
            },
            move |_trial| {
                let attempt = attempts_for_reproducer.fetch_add(1, Ordering::SeqCst);
                async move {
                    if attempt == 0 {
                        true
                    } else {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        true
                    }
                }
            },
        )
        .await;

        assert_eq!(
            outcome.status,
            crate::GeneratedScenarioMinimizationStatus::BudgetExhausted
        );
        assert_eq!(outcome.trials, 2, "one complete run plus one timed trial");
        assert!(outcome.minimized_case.is_none());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn non_reproducing_original_case_is_reported() {
        let scenario = ScenarioSpec {
            name: "non-reproducing-reduction".into(),
            spec_version: "2".into(),
            topology: Default::default(),
            clients: vec!["alice".into()],
            steps: vec![ScenarioStep::ClearEvents {
                clients: vec!["alice".into()],
            }],
        };

        let outcome = minimize_scenario_with(
            scenario,
            GeneratedScenarioMinimizationBudget::default(),
            |_trial| async { false },
        )
        .await;

        assert_eq!(
            outcome.status,
            crate::GeneratedScenarioMinimizationStatus::NotReproducible
        );
        assert_eq!(outcome.trials, 1);
        assert!(outcome.minimized_case.is_none());
    }

    #[test]
    fn minimization_units_include_orphans_without_splitting_complete_pairs() {
        let steps = vec![
            ScenarioStep::ClearPartition,
            ScenarioStep::SetPartition {
                allow: vec!["alice".into()],
            },
            ScenarioStep::SetPartition {
                allow: vec!["bob".into()],
            },
            ScenarioStep::ClearPartition,
        ];

        assert_eq!(
            semantic_minimization_units(&steps),
            vec![vec![2, 3], vec![0], vec![1]]
        );
    }
}

//! # cgka-conformance-simulator
//!
//! In-process multi-client simulator + shared test fixtures for the CGKA
//! engine.
//!
//! ## Layout
//!
//! - [`bus`] - in-memory [`bus::TransportBus`] with seeded scheduler,
//!   partition support, broadcast / addressed delivery for welcomes.
//! - [`client`] - [`client::HarnessClient`] wrapping `Engine<SqliteAccountStorage>`
//!   plus the real Nostr transport peeler over the in-memory bus.
//! - active bidirectional decryptability probes that exercise the complete
//!   application-message path and retain per-edge ledger evidence.
//! - [`canonicalization`] - executable model of the CGKA canonicalization
//!   contract above the branch selector, re-exported from `cgka-engine`.
//! - [`convergence`] - candidate-state graph scoring rules, re-exported
//!   from `cgka-engine`.
//! - [`openmls_projection`] - bytes-first OpenMLS projection and snapshot
//!   replay probes, re-exported from `cgka-engine`.
//!
//! See [`tests/`](../../tests/) in this crate for canonical scenarios.

pub mod app_runtime;
mod assertion_wait;
mod audit_capture;
pub mod blossom_server;
pub mod bus;
mod campaign_metrics;
pub mod client;
mod cross_route_scenario;
mod relay_fault_proxy;
mod scenario_stimuli;
pub use scenario_stimuli::{
    ScenarioProfileUpdate, ScenarioStimulusObservation, validate_scenario_stimulus_evidence,
};
mod decryptability;
mod failure_capsule;
pub mod family;
mod large_group_family;
pub mod lifecycle_model;
mod membership_reentry_family;
pub mod mutation_adequacy;
pub mod node_protocol;
mod offline_catchup_family;
pub mod oracle;
mod pending_work;
pub mod policy_cases;
pub mod policy_contract;
#[cfg(feature = "test-policy-overrides")]
mod policy_sweep;
pub mod process_orchestrator;
pub mod proptest_support;
mod quiescence;
pub mod reference_convergence;
mod reference_subject;
mod relay_control;
pub mod report;
mod retained_relay;
pub mod route_assurance;
pub mod scenario;
mod scenario_assertions;
mod scenario_authoring;
mod scenario_faults;
mod scenario_input;
mod scenario_input_ledger;
mod scenario_ir;
mod stateful_generator;
pub mod subject;
mod topology;
pub mod vector;

pub use app_runtime::{
    APP_RUNTIME_OBSERVATION_SCHEMA_VERSION, AppParticipantSpec, AppRuntimeApplicationProjectionV1,
    AppRuntimeHarness, AppRuntimeLocalDiagnosticsV1, AppRuntimeObservationV1, AppRuntimeProbe,
    AppRuntimeProtocolProjectionV1, ConcurrentMutation, ConcurrentMutationOutcome,
    ConcurrentMutationReport, SupersededGroupChange, assert_default_protocol_projection_pq,
    expected_default_app_ciphersuite_id,
};
pub use blossom_server::{BlossomOpLog, LoopbackBlossomMetrics, LoopbackBlossomServer};
pub use bus::{ClientId, DeliveryPolicy, TransportBus};
pub use campaign_metrics::{
    CampaignHistogramBucketV1, CampaignHistogramV1, CampaignMeasurementsV1,
    CampaignStepMeasurementV1,
};
pub use cgka_engine::conformance_snapshot::{
    ConformanceAppComponent, ConformanceCanonicalStateSnapshot, ConformanceConstantSnapshot,
    ConformanceDisbandedGroupSnapshot, ConformanceGroupSnapshot, ConformanceLeafCapabilities,
    ConformanceLeafSnapshot, ConformancePendingWorkSnapshot, ConformanceReInitOriginSnapshot,
    ConformanceReinitializedGroupSnapshot, ConformanceRequiredCapabilities,
    ConformanceStructuralProgressSnapshot, conformance_constant_snapshot,
};
pub use cgka_engine::{canonicalization, convergence, openmls_projection};
pub use client::{ClientBuilder, HarnessClient, HarnessStorageMode, POST_QUANTUM_CIPHERSUITE};
pub use cross_route_scenario::{
    CROSS_ROUTE_RESTART_PERMUTATIONS_V1, CrossRouteRestartPermutationV1,
    cross_route_app_runtime_recovery_exact_scenario,
    cross_route_app_runtime_recovery_public_scenario,
    cross_route_restart_permutation_exact_scenario,
    cross_route_restart_permutation_public_scenario, cross_route_seeded_recovery_scenario,
    validate_cross_route_public_process_report,
};
pub use decryptability::{
    BidirectionalDecryptabilityObservation, DecryptabilityProbeSendStatus,
    DirectionalDecryptabilityProbe,
};
pub use failure_capsule::{
    CapsulePolicySnapshotV1, CapturedTransportArtifactV1, CapturedTransportWindowV1,
    EngineByteReplayObservationV1, EngineByteReplayV1, ExpandedScenarioActionV1,
    FAILURE_CAPSULE_SCHEMA_VERSION, FAILURE_FINGERPRINT_VERSION, FailureCapsuleError,
    FailureCapsuleSensitivity, FailureCapsuleV1, FailureFingerprintV1, FailureIdentityV1,
    MAX_CAPTURED_REPLAY_CHECKPOINT_BYTES, MAX_CAPTURED_TRANSPORT_JSON_BYTES,
    MAX_CAPTURED_TRANSPORT_OBJECTS, ResourceObservationV1, ScenarioFailureCaptureV1,
    TerminalOutcomeClassification, build_fingerprint, digest_json, fingerprint_report_failure,
    promote_failure_capsule_to_vector, read_failure_capsule, replay_engine_bytes,
    write_failure_capsule,
};
pub use family::{
    GENERATED_SCENARIO_INPUT_SCHEMA_VERSION, GeneratedScenarioCase, GeneratedScenarioInputV1,
    GeneratedScenarioMinimizationBudget, GeneratedSubjectKind, GeneratedWorkloadProfileV1,
    UnsupportedGeneratedFamily, generate_admin_churn_case, generate_admin_churn_family,
    generate_adversarial_reliability_case, generate_adversarial_reliability_family,
    generate_adversarial_reliability_offline_regression,
    generate_adversarial_reliability_self_update_regression,
    generate_adversarial_reliability_sustained_regression,
    generate_bounded_convergence_pressure_case, generate_bounded_convergence_pressure_family,
    generate_convergence_chaos_case, generate_convergence_chaos_family,
    generate_convergence_e2e_delivery_case, generate_convergence_e2e_delivery_family,
    generate_cross_route_exact_restart_permutation_case,
    generate_cross_route_exact_restart_permutation_family,
    generate_cross_route_restart_permutation_case, generate_cross_route_restart_permutation_family,
    generate_family_case, generate_send_leave_case, generate_send_leave_family,
    run_generated_case_report, run_generated_case_report_with_capture,
    run_generated_case_report_with_capture_on_subject, run_generated_case_report_with_storage_mode,
    semantic_reduction_units,
};
pub use large_group_family::{
    LARGE_GROUP_PRESSURE_FAMILY, LARGE_GROUP_PRESSURE_GENERATOR_VERSION,
    LARGE_GROUP_PRESSURE_PROFILE_VERSION, PQ_LARGE_GROUP_PRESSURE_FAMILY,
    PQ_LARGE_GROUP_PRESSURE_GENERATOR_VERSION, generate_large_group_pressure_case,
    generate_large_group_pressure_family, generate_pq_large_group_pressure_case,
    generate_pq_large_group_pressure_family,
};
pub use membership_reentry_family::{
    MEMBERSHIP_REENTRY_FAMILY, MEMBERSHIP_REENTRY_GENERATOR_VERSION,
    generate_membership_reentry_case, generate_membership_reentry_family,
};
pub use node_protocol::{
    DeviceLinkPromptV1, DeviceLinkSnapshotV1, LinkedDeviceV1, UnrecognizedSignInV1,
};
pub use offline_catchup_family::{
    OFFLINE_CATCHUP_PRESSURE_FAMILY, OFFLINE_CATCHUP_PRESSURE_GENERATOR_VERSION,
    OFFLINE_CATCHUP_PRESSURE_PROFILE_VERSION, PQ_OFFLINE_CATCHUP_PRESSURE_FAMILY,
    PQ_OFFLINE_CATCHUP_PRESSURE_GENERATOR_VERSION, generate_offline_catchup_pressure_case,
    generate_offline_catchup_pressure_family, generate_pq_offline_catchup_pressure_case,
    generate_pq_offline_catchup_pressure_family,
};
pub use oracle::{
    BehaviorEvidenceSummary, CoverageMatrixEntry, OracleBehavior, OracleCoverageWarning,
    ScenarioOracleReport, ScenarioStimulus, behavior_evidence, build_scenario_oracle_report,
    coverage_matrix_entry, expected_behaviors, property_test_coverage_entries, scenario_stimuli,
    trace_behaviors,
};
pub use pending_work::{
    ClientStructuralProgress, PendingWorkObservation, SubjectProgressSnapshot,
    SubjectTerminalBlocker,
};
#[cfg(feature = "test-policy-overrides")]
pub use policy_sweep::{
    PolicySweepConstantV1, PolicySweepCurveV1, PolicySweepPointV1, sweep_canonicalization_policy,
};
pub use quiescence::{
    QuiescenceObservation, QuiescenceOutboundPolicy, QuiescencePolicy, QuiescenceStatus,
    QuiescenceTransportPolicy, QuiescenceWatchdog, drive_subject_to_quiescence,
};
pub use reference_subject::ReferenceModelSubject;
pub use relay_control::harness_relay_builder;
pub use relay_fault_proxy::{PRODUCTION_RELAY_INFORMATION, asks_for_information};
pub use report::{
    ReportArgs, ReportCommand, ReportFailureSummary, ReportInput, ReportRunSummary,
    ScenarioReportSummary, parse_report_command, report_usage, run_report,
};
pub use retained_relay::{
    RelayHistoryCompletenessClaimV2, RelaySyncObservationV2, RetainedRelaySubject,
    ScenarioRelayOrderV2, ScenarioRelaySyncModeV2,
};
pub use scenario::{
    AppInvalidationReportObservation, EpochChangeReportObservation, GeneratedScenarioMetadata,
    GeneratedScenarioMinimizationStatus, GeneratedScenarioMinimizationV1, InvariantFailure,
    ScenarioOutboundSelection, ScenarioReport, ScenarioReportMetadata, ScenarioRunError,
    ScenarioSpec, ScenarioStep, ScenarioStepLogEntry, ScenarioStepStatus, VectorFixtureMetadata,
    run_scenario_report, run_scenario_report_with_outcomes,
    run_scenario_report_with_outcomes_and_capture,
    run_scenario_report_with_outcomes_and_storage_mode, run_scenario_report_with_storage_mode,
    run_scenario_report_with_subject, run_scenario_spec, run_scenario_spec_with_subject,
    run_vector_fixture_report, run_vector_fixture_report_with_capture,
    run_vector_fixture_report_with_storage_mode, validate_scenario_for_subject,
};
pub use scenario_assertions::{
    ScenarioAssertionObservationV2, ScenarioAssertionV2, ScenarioComparison,
    ScenarioPredicateObservationV2, ScenarioPredicateV2, ScenarioResourceMetric, resource_value,
};
pub use scenario_authoring::{
    MAX_EXPANDED_SCENARIO_ACTIONS, SCENARIO_AUTHORING_VERSION, ScenarioAuthoringSpec, ScenarioFlow,
    ScenarioParallelLane, compile_authoring_scenario, compile_authoring_yaml,
};
pub use scenario_faults::{
    ScenarioMessageSelectorV2, ScenarioStorageFaultKind, ScenarioStorageFaultV2,
    ScenarioTransportClass,
};
pub use scenario_input::{
    GeneratedScenarioProvenanceV1, ResolvedScenarioInputV1,
    SCENARIO_INPUT_PROVENANCE_SCHEMA_VERSION, ScenarioInputError, ScenarioInputFormatV1,
    ScenarioInputProvenanceV1, canonical_scenario_ir_sha256, resolve_scenario_input_bytes,
};
pub use scenario_input_ledger::{
    ScenarioInputDisposition, ScenarioInputKind, ScenarioInputLedgerEntry,
};
pub use scenario_ir::{
    CompiledScenarioActionV2, CompiledScenarioV2, SCENARIO_IR_LATEST_VERSION,
    SCENARIO_IR_V2_VERSION, SCENARIO_IR_V3_ONLY_STEP_KINDS, SCENARIO_IR_V3_VERSION,
    ScenarioActionScheduleV2, compile_scenario, preflight_compiled_scenario, stable_action_id,
};
pub use stateful_generator::{
    PUBLIC_APP_ADMIN_CHURN_FAMILY, PUBLIC_APP_ADMIN_HANDOFF_FAMILY,
    PUBLIC_APP_BACKLOG_RECOVERY_FAMILY, PUBLIC_APP_JOURNEY_GENERATOR_VERSION,
    PUBLIC_APP_LATE_JOIN_FAMILY, PUBLIC_APP_MEMBERSHIP_REENTRY_FAMILY,
    PUBLIC_APP_OFFLINE_RECOVERY_FAMILY, PUBLIC_APP_PRESSURE_GENERATOR_VERSION,
    PUBLIC_APP_RECOVERY_SCHEDULES_FAMILY, PUBLIC_APP_SEND_LEAVE_FAMILY,
    PUBLIC_APP_STATEFUL_RECOVERY_FAMILY, STATEFUL_CHAT_JOURNEY_FAMILY,
    STATEFUL_CHAT_JOURNEY_GENERATOR_VERSION, generate_public_app_backlog_case,
    generate_public_app_journey_case, generate_public_app_pressure_case,
    generate_public_app_stateful_recovery_case, generate_stateful_chat_journey_case,
    generate_stateful_chat_journey_family,
};
pub use subject::{
    ConvergenceFaultSubject, ConvergenceSubject, EngineHarnessSubject, SubjectCapability,
    SubjectCompleteReinit, SubjectConfigureClientCapabilities, SubjectCreateGroup,
    SubjectDescriptor, SubjectError, SubjectExchangeReinitOffers, SubjectFailureCategory,
    SubjectInviteMembers, SubjectOutboundArtifact, SubjectOutboundKind, SubjectOutboundOutcome,
    SubjectPrepareReinitCommit, SubjectRemoveMembers, SubjectRemoveOwnAccountDevices,
    SubjectRequireAccountDevices, SubjectSelfUpdate, SubjectSendApplication,
    SubjectUpdateAdminPolicy, SubjectUpdateGroupData, engine_harness_feature_registry,
    required_capabilities,
};
pub use topology::{
    ScenarioAccountV2, ScenarioDeviceV2, ScenarioGroupV2, ScenarioProcessV2, ScenarioRelayV2,
    ScenarioTopologyV2,
};
pub use vector::{
    AppInvalidationObservation, ApplicationProfileContract, ClientEventCounts, ClientObservation,
    ConvergenceDecisionObservation, EpochChangeObservation, ExpectationFailure,
    PendingResolutionObservation, ScenarioAdminPolicyObservation, ScenarioErrorObservation,
    ScenarioGroupCiphersuiteObservation, ScenarioTrace, TraceExpectation, VectorFixture,
    VectorMismatch, compare_trace_expectations, observe_client, observe_client_exact,
};

pub use stateful_generator::{PUBLIC_APP_LARGE_GROUP_FAMILY, generate_public_app_large_group_case};

// The campaign binary's unit tests run in this library's test binary, so it needs no test
// harness of its own (`test = false` in Cargo.toml); `extern crate self` lets
// its `cgka_conformance_simulator::` paths resolve here.
#[cfg(test)]
extern crate self as cgka_conformance_simulator;
#[cfg(test)]
#[expect(
    dead_code,
    reason = "the binary's `main` and helpers are unused when it is compiled as a test module"
)]
#[path = "bin/cgka-conformance-campaign.rs"]
mod campaign_bin;

//! Serializable scripted scenarios for the harness.
//!
//! `ScenarioSpec` is the v2 input-side companion to `ScenarioTrace`: external
//! implementations can drive the same logical client operations, then compare
//! their observed trace to exact or semantic fixture expectations.

use crate::{
    BidirectionalDecryptabilityObservation, ClientObservation, ConvergenceFaultSubject,
    ConvergenceSubject, EngineHarnessSubject, ExpectationFailure, HarnessStorageMode,
    PendingResolutionObservation, QuiescenceObservation, QuiescencePolicy,
    ScenarioAdminPolicyObservation, ScenarioErrorObservation, ScenarioGroupCiphersuiteObservation,
    ScenarioOracleReport, ScenarioTrace, SubjectCompleteReinit, SubjectConfigureClientCapabilities,
    SubjectCreateGroup, SubjectDescriptor, SubjectError, SubjectExchangeReinitOffers,
    SubjectFailureCategory, SubjectInviteMembers, SubjectOutboundArtifact, SubjectOutboundKind,
    SubjectOutboundOutcome, SubjectPrepareReinitCommit, SubjectRemoveMembers,
    SubjectRemoveOwnAccountDevices, SubjectRequireAccountDevices, SubjectSelfUpdate,
    SubjectSendApplication, SubjectUpdateAdminPolicy, SubjectUpdateGroupData, TraceExpectation,
    VectorFixture, build_scenario_oracle_report, compare_trace_expectations, compile_scenario,
    drive_subject_to_quiescence, preflight_compiled_scenario,
};
use cgka_traits::group::ProtocolProfile;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioSpec {
    pub name: String,
    pub spec_version: String,
    pub clients: Vec<String>,
    #[serde(default, skip_serializing_if = "crate::ScenarioTopologyV2::is_empty")]
    pub topology: crate::ScenarioTopologyV2,
    pub steps: Vec<ScenarioStep>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioOutboundSelection {
    #[default]
    All,
    StateConfirmation,
    Welcome,
    GroupMessage,
    RegeneratedQueuedIntent,
}

impl ScenarioOutboundSelection {
    fn matches(self, artifact: &SubjectOutboundArtifact) -> bool {
        match self {
            Self::All => true,
            Self::StateConfirmation => artifact.state_confirmation_required,
            Self::Welcome => artifact.kind == SubjectOutboundKind::Welcome,
            Self::GroupMessage => artifact.kind == SubjectOutboundKind::GroupMessage,
            Self::RegeneratedQueuedIntent => artifact.regenerated_queued_intent,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScenarioStep {
    /// Execute one ordinary group-scoped action against a stable scenario
    /// group label. The compiler lowers this wrapper before adapter execution.
    InGroup {
        group: String,
        action: Box<ScenarioStep>,
    },
    CreateGroup {
        creator: String,
        name: String,
        invitees: Vec<String>,
        #[serde(default)]
        required_features: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_admins: Option<Vec<String>>,
        pending: String,
    },
    InviteMembers {
        inviter: String,
        invitees: Vec<String>,
        pending: String,
    },
    /// Attempt to invite `invitees` and record the normalized refusal.
    /// Scenario IR v3 only.
    ExpectInviteMembersError {
        inviter: String,
        invitees: Vec<String>,
        error: String,
    },
    RemoveMembers {
        remover: String,
        members: Vec<String>,
        pending: String,
    },
    SelfUpdate {
        client: String,
        pending: String,
    },
    UpdateGroupData {
        client: String,
        name: String,
        pending: String,
    },
    /// Update one or both fields of the canonical Marmot group profile.
    ///
    /// This action is available in Scenario IR v3. The v2
    /// `update_group_data` action remains the stable name-only contract.
    UpdateGroupProfile {
        client: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        pending: String,
    },
    UpdateAdminPolicy {
        client: String,
        admins: Vec<String>,
        pending: String,
    },
    ExpectUpdateAdminPolicyError {
        client: String,
        admins: Vec<String>,
        error: String,
    },
    /// Restart `client` on a build that does or does not advertise
    /// `marmot.group.account-devices.v1`. Its later KeyPackages and leaves
    /// follow; a leaf it already holds keeps its capabilities until it next
    /// updates that leaf. Scenario IR v3 only.
    SetAccountDevicesSupport {
        client: String,
        supported: bool,
    },
    /// Stage the Commit that adds `marmot.group.account-devices.v1` to the
    /// group's required app components. Scenario IR v3 only.
    RequireAccountDevices {
        client: String,
        pending: String,
    },
    /// Attempt that activation and record its normalized refusal. Scenario IR
    /// v3 only.
    ExpectRequireAccountDevicesError {
        client: String,
        error: String,
    },
    /// Stage a same-account Commit in which `client` removes the leaves of
    /// `devices`, other devices of its own account, by value. It needs no
    /// admin in a group that requires `marmot.group.account-devices.v1`.
    /// Scenario IR v3 only.
    RemoveOwnAccountDevices {
        client: String,
        devices: Vec<String>,
        pending: String,
    },
    /// Reconfigure per-client MLS ciphersuite and PQ/0x8010/0x8011/0x8014
    /// capabilities and restart the client. Scenario IR v3 only.
    ConfigureClientCapabilities {
        client: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ciphersuite: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        supported_ciphersuites: Option<Vec<u16>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reinit_supported: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        welcome_wrap_key_supported: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_identity_proof_v3_supported: Option<bool>,
    },
    /// Exchange `kind 462`/`kind 463` ReInit KeyPackage offers for
    /// `target_ciphersuite`. Scenario IR v3 only.
    ExchangeReinitOffers {
        requester: String,
        target_ciphersuite: u16,
        peers: Vec<String>,
    },
    /// Stage the Phase-1 `ReInit` Commit targeting `target_ciphersuite`.
    /// Scenario IR v3 only.
    PrepareReinitCommit {
        initiator: String,
        target_ciphersuite: u16,
        pending: String,
    },
    /// Complete Phase-2 `ReInit` (`G_new` creation + Welcome join).
    /// Scenario IR v3 only.
    CompleteReinit {
        initiator: String,
        inline_ratchet_tree: bool,
        peers: Vec<String>,
    },
    AcknowledgeOutbound {
        client: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        publication: Option<String>,
        #[serde(default)]
        selection: ScenarioOutboundSelection,
        outcome: SubjectOutboundOutcome,
    },
    SendAppMessage {
        sender: String,
        payload: String,
    },
    Leave {
        client: String,
    },
    DeliverAll,
    Tick {
        clients: Vec<String>,
    },
    /// Tick one participant and require the adapter to surface the named
    /// normalized error. This keeps an expected, retryable transport refusal
    /// in the trace without terminating the rest of the scenario.
    ExpectTickError {
        client: String,
        error: String,
    },
    /// Advance both convergence-clock domains without waking a participant.
    /// Use `Tick` to select which participant runtimes observe elapsed time.
    AdvanceTime {
        delta_ms: u64,
    },
    /// Drive the complete subject to a bounded structural fixed point using
    /// virtual time. A non-quiescent terminal result is retained in the report
    /// and fails the scenario invariant.
    AwaitQuiescence {
        #[serde(default)]
        policy: QuiescencePolicy,
    },
    Observe {
        clients: Vec<String>,
    },
    /// Capture the exact canonical state and scenario-input ledger used by
    /// reliability expectations.
    ObserveExact {
        clients: Vec<String>,
    },
    /// Actively prove the application-message path in every direction between
    /// the named clients.
    ProbeBidirectionalDecryptability {
        clients: Vec<String>,
    },
    ObserveAdminPolicy {
        clients: Vec<String>,
    },
    /// Record each client's live MLS ciphersuite and required/advertised
    /// app components. Scenario IR v3 only.
    ObserveGroupCiphersuite {
        clients: Vec<String>,
    },
    ClearEvents {
        clients: Vec<String>,
    },
    OmitMessage {
        selector: crate::ScenarioMessageSelectorV2,
    },
    DuplicateMessage {
        selector: crate::ScenarioMessageSelectorV2,
    },
    WithholdMessage {
        selector: crate::ScenarioMessageSelectorV2,
        label: String,
    },
    ReleaseWithheld {
        label: String,
    },
    ReorderMessages {
        order: Vec<crate::ScenarioMessageSelectorV2>,
    },
    SetPartition {
        allow: Vec<String>,
    },
    ClearPartition,
    /// Cut live relay sockets while all app runtimes remain alive, then restore service.
    InterruptRelay {
        relay: String,
        outage_ms: u64,
    },
    /// Force the higher-identity invitation to compete with a profile edit,
    /// then require durable explicit recipient recovery through public APIs.
    RaceInviteProfile {
        actors: Vec<String>,
        invitee: String,
        name: String,
        restart_at_offer: bool,
    },
    /// Release independent public profile calls at one barrier. All must be accepted;
    /// semantic expected outcomes still decide whether their effects survive.
    RaceGroupProfiles {
        updates: Vec<crate::ScenarioProfileUpdate>,
    },
    RestartClient {
        client: String,
    },
    SetClientOffline {
        client: String,
    },
    ReconnectClient {
        client: String,
    },
    SyncRelayHistory {
        clients: Vec<String>,
        sync: crate::ScenarioRelaySyncModeV2,
    },
    ConfigureRelay {
        relay: String,
        order: crate::ScenarioRelayOrderV2,
        /// Total copies returned for each matching retained event.
        duplicate_copies: usize,
    },
    SetRelayEventVisibility {
        relay: String,
        selector: crate::ScenarioMessageSelectorV2,
        clients: Vec<String>,
        visible: bool,
    },
    ReconcileRelayHistories {
        relays: Vec<String>,
    },
    CrashProcess {
        process: String,
    },
    RestartProcess {
        process: String,
    },
    InjectStorageFault {
        fault: crate::ScenarioStorageFaultV2,
    },
    ClearStorageFault {
        target: String,
    },
    /// Compiler-recorded synchronization point. It is a no-op for subjects.
    Barrier {
        name: String,
    },
    Assert {
        assertion: crate::ScenarioAssertionV2,
    },
}

impl ScenarioStep {
    pub const KINDS: &'static [&'static str] = &[
        "in_group",
        "create_group",
        "invite_members",
        "expect_invite_members_error",
        "remove_members",
        "self_update",
        "update_group_data",
        "update_group_profile",
        "update_admin_policy",
        "expect_update_admin_policy_error",
        "set_account_devices_support",
        "require_account_devices",
        "expect_require_account_devices_error",
        "remove_own_account_devices",
        "configure_client_capabilities",
        "exchange_reinit_offers",
        "prepare_reinit_commit",
        "complete_reinit",
        "acknowledge_outbound",
        "send_app_message",
        "leave",
        "deliver_all",
        "tick",
        "expect_tick_error",
        "advance_time",
        "await_quiescence",
        "observe",
        "observe_exact",
        "probe_bidirectional_decryptability",
        "observe_admin_policy",
        "observe_group_ciphersuite",
        "clear_events",
        "omit_message",
        "duplicate_message",
        "withhold_message",
        "release_withheld",
        "reorder_messages",
        "set_partition",
        "clear_partition",
        "interrupt_relay",
        "race_invite_profile",
        "race_group_profiles",
        "restart_client",
        "set_client_offline",
        "reconnect_client",
        "sync_relay_history",
        "configure_relay",
        "set_relay_event_visibility",
        "reconcile_relay_histories",
        "crash_process",
        "restart_process",
        "inject_storage_fault",
        "clear_storage_fault",
        "barrier",
        "assert",
    ];

    pub fn accept_publication(client: impl Into<String>, publication: impl Into<String>) -> Self {
        Self::AcknowledgeOutbound {
            client: client.into(),
            publication: Some(publication.into()),
            selection: ScenarioOutboundSelection::All,
            outcome: SubjectOutboundOutcome::Accepted,
        }
    }

    pub fn fail_publication(client: impl Into<String>, publication: impl Into<String>) -> Self {
        Self::AcknowledgeOutbound {
            client: client.into(),
            publication: Some(publication.into()),
            selection: ScenarioOutboundSelection::All,
            outcome: SubjectOutboundOutcome::ReachedNoEndpoint,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            ScenarioStep::InGroup { action, .. } => action.kind(),
            ScenarioStep::CreateGroup { .. } => "create_group",
            ScenarioStep::InviteMembers { .. } => "invite_members",
            ScenarioStep::ExpectInviteMembersError { .. } => "expect_invite_members_error",
            ScenarioStep::RemoveMembers { .. } => "remove_members",
            ScenarioStep::SelfUpdate { .. } => "self_update",
            ScenarioStep::UpdateGroupData { .. } => "update_group_data",
            ScenarioStep::UpdateGroupProfile { .. } => "update_group_profile",
            ScenarioStep::UpdateAdminPolicy { .. } => "update_admin_policy",
            ScenarioStep::ExpectUpdateAdminPolicyError { .. } => "expect_update_admin_policy_error",
            ScenarioStep::SetAccountDevicesSupport { .. } => "set_account_devices_support",
            ScenarioStep::RequireAccountDevices { .. } => "require_account_devices",
            ScenarioStep::ExpectRequireAccountDevicesError { .. } => {
                "expect_require_account_devices_error"
            }
            ScenarioStep::RemoveOwnAccountDevices { .. } => "remove_own_account_devices",
            ScenarioStep::ConfigureClientCapabilities { .. } => "configure_client_capabilities",
            ScenarioStep::ExchangeReinitOffers { .. } => "exchange_reinit_offers",
            ScenarioStep::PrepareReinitCommit { .. } => "prepare_reinit_commit",
            ScenarioStep::CompleteReinit { .. } => "complete_reinit",
            ScenarioStep::AcknowledgeOutbound { .. } => "acknowledge_outbound",
            ScenarioStep::SendAppMessage { .. } => "send_app_message",
            ScenarioStep::Leave { .. } => "leave",
            ScenarioStep::DeliverAll => "deliver_all",
            ScenarioStep::Tick { .. } => "tick",
            ScenarioStep::ExpectTickError { .. } => "expect_tick_error",
            ScenarioStep::AdvanceTime { .. } => "advance_time",
            ScenarioStep::AwaitQuiescence { .. } => "await_quiescence",
            ScenarioStep::Observe { .. } => "observe",
            ScenarioStep::ObserveExact { .. } => "observe_exact",
            ScenarioStep::ProbeBidirectionalDecryptability { .. } => {
                "probe_bidirectional_decryptability"
            }
            ScenarioStep::ObserveAdminPolicy { .. } => "observe_admin_policy",
            ScenarioStep::ObserveGroupCiphersuite { .. } => "observe_group_ciphersuite",
            ScenarioStep::ClearEvents { .. } => "clear_events",
            ScenarioStep::OmitMessage { .. } => "omit_message",
            ScenarioStep::DuplicateMessage { .. } => "duplicate_message",
            ScenarioStep::WithholdMessage { .. } => "withhold_message",
            ScenarioStep::ReleaseWithheld { .. } => "release_withheld",
            ScenarioStep::ReorderMessages { .. } => "reorder_messages",
            ScenarioStep::SetPartition { .. } => "set_partition",
            ScenarioStep::ClearPartition => "clear_partition",
            ScenarioStep::InterruptRelay { .. } => "interrupt_relay",
            ScenarioStep::RaceInviteProfile { .. } => "race_invite_profile",
            ScenarioStep::RaceGroupProfiles { .. } => "race_group_profiles",
            ScenarioStep::RestartClient { .. } => "restart_client",
            ScenarioStep::SetClientOffline { .. } => "set_client_offline",
            ScenarioStep::ReconnectClient { .. } => "reconnect_client",
            ScenarioStep::SyncRelayHistory { .. } => "sync_relay_history",
            ScenarioStep::ConfigureRelay { .. } => "configure_relay",
            ScenarioStep::SetRelayEventVisibility { .. } => "set_relay_event_visibility",
            ScenarioStep::ReconcileRelayHistories { .. } => "reconcile_relay_histories",
            ScenarioStep::CrashProcess { .. } => "crash_process",
            ScenarioStep::RestartProcess { .. } => "restart_process",
            ScenarioStep::InjectStorageFault { .. } => "inject_storage_fault",
            ScenarioStep::ClearStorageFault { .. } => "clear_storage_fault",
            ScenarioStep::Barrier { .. } => "barrier",
            ScenarioStep::Assert { .. } => "assert",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioReport {
    pub metadata: ScenarioReportMetadata,
    pub scenario: ScenarioSpec,
    /// Validated explicit topology, including deterministic projection for
    /// legacy client-only vectors.
    #[serde(default, skip_serializing_if = "crate::ScenarioTopologyV2::is_empty")]
    pub resolved_topology: crate::ScenarioTopologyV2,
    /// Authoritative compiler output executed by the selected adapter. Its
    /// declared time excludes clock movement inside assertions/quiescence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expanded_schedule: Vec<crate::ScenarioActionScheduleV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assertion_observations: Vec<crate::ScenarioAssertionObservationV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay_sync_observations: Vec<crate::RelaySyncObservationV2>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stimulus_observations: Vec<crate::ScenarioStimulusObservation>,
    pub expected_trace: Option<ScenarioTrace>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_outcomes: Vec<TraceExpectation>,
    pub observed_trace: Option<ScenarioTrace>,
    pub oracle: ScenarioOracleReport,
    pub step_log: Vec<ScenarioStepLogEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_resolution_observations: Vec<PendingResolutionObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quiescence_observations: Vec<QuiescenceObservation>,
    pub epoch_change_observations: Vec<EpochChangeReportObservation>,
    pub app_invalidation_observations: Vec<AppInvalidationReportObservation>,
    #[serde(default)]
    pub expectation_failures: Vec<ExpectationFailure>,
    pub invariant_failures: Vec<InvariantFailure>,
    #[serde(default)]
    pub campaign_measurements: crate::CampaignMeasurementsV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochChangeReportObservation {
    pub client: String,
    pub from: u64,
    pub to: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInvalidationReportObservation {
    pub client: String,
    pub epoch: u64,
    pub reason: String,
    pub payload_ref: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioReportMetadata {
    pub scenario_name: String,
    pub spec_version: String,
    pub step_count: usize,
    pub storage_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_layout: Option<serde_json::Value>,
    pub generated: Option<GeneratedScenarioMetadata>,
    pub fixture: Option<VectorFixtureMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_provenance: Option<crate::ScenarioInputProvenanceV1>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorFixtureMetadata {
    pub scenario_name: String,
    pub vector_version: String,
    pub conformance_version: String,
    pub seed: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedScenarioMetadata {
    pub family_name: String,
    pub generator_version: String,
    pub seed: u64,
    pub case_index: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_profile: Option<crate::GeneratedWorkloadProfileV1>,
    #[serde(default)]
    pub minimization: GeneratedScenarioMinimizationV1,
    pub minimized_case: Option<ScenarioSpec>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneratedScenarioMinimizationStatus {
    /// The report has no fingerprinted failure, so reduction is unnecessary.
    #[default]
    Skipped,
    /// The original report is durable and optional reduction is in progress.
    Pending,
    /// Reduction exhausted every eligible candidate inside the configured budget.
    Complete,
    /// The wall-clock, trial-count, or per-trial budget stopped reduction.
    BudgetExhausted,
    /// A fresh execution of the original scenario did not reproduce the failure.
    NotReproducible,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedScenarioMinimizationV1 {
    pub status: GeneratedScenarioMinimizationStatus,
    pub trials: usize,
    pub wall_clock_budget_ms: u64,
    pub max_trials: usize,
    pub per_trial_timeout_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioStepLogEntry {
    pub step_index: usize,
    pub step_type: String,
    pub status: ScenarioStepStatus,
    #[serde(default)]
    pub wall_us: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ScenarioStepStatus {
    Completed,
    Failed {
        #[serde(default = "default_step_failure_kind")]
        kind: String,
        #[serde(default)]
        category: SubjectFailureCategory,
        message: String,
    },
}

fn default_step_failure_kind() -> String {
    "scenario_step_failed".into()
}

impl ScenarioStepStatus {
    pub fn is_completed(&self) -> bool {
        matches!(self, ScenarioStepStatus::Completed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantFailure {
    pub kind: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioRunError {
    pub step_index: Option<usize>,
    pub kind: String,
    pub category: SubjectFailureCategory,
    pub message: String,
}

impl fmt::Display for ScenarioRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.step_index {
            Some(step_index) => write!(f, "scenario step {step_index}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for ScenarioRunError {}

pub async fn run_scenario_spec(spec: &ScenarioSpec) -> Result<ScenarioTrace, ScenarioRunError> {
    let report = run_scenario_report(spec, None).await?;
    ensure_execution_succeeded(&report)?;
    Ok(report
        .observed_trace
        .expect("successful report always includes an observed trace"))
}

/// Run ScenarioSpec v2 through an explicitly supplied convergence subject.
pub async fn run_scenario_spec_with_subject(
    spec: &ScenarioSpec,
    subject: &mut dyn ConvergenceSubject,
) -> Result<ScenarioTrace, ScenarioRunError> {
    let report = run_scenario_report_with_subject(spec, None, Vec::new(), subject).await?;
    ensure_execution_succeeded(&report)?;
    Ok(report
        .observed_trace
        .expect("successful report always includes an observed trace"))
}

pub async fn run_scenario_report(
    spec: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
) -> Result<ScenarioReport, ScenarioRunError> {
    run_scenario_report_with_storage_mode(spec, expected_trace, HarnessStorageMode::from_env())
        .await
}

pub async fn run_scenario_report_with_storage_mode(
    spec: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    storage_mode: HarnessStorageMode,
) -> Result<ScenarioReport, ScenarioRunError> {
    run_scenario_report_with_outcomes_and_storage_mode(spec, expected_trace, vec![], storage_mode)
        .await
}

pub async fn run_scenario_report_with_outcomes(
    spec: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    expected_outcomes: Vec<TraceExpectation>,
) -> Result<ScenarioReport, ScenarioRunError> {
    run_scenario_report_with_outcomes_and_storage_mode(
        spec,
        expected_trace,
        expected_outcomes,
        HarnessStorageMode::from_env(),
    )
    .await
}

pub async fn run_scenario_report_with_outcomes_and_storage_mode(
    spec: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    expected_outcomes: Vec<TraceExpectation>,
    storage_mode: HarnessStorageMode,
) -> Result<ScenarioReport, ScenarioRunError> {
    run_scenario_report_with_outcomes_and_profile(
        spec,
        expected_trace,
        expected_outcomes,
        ProtocolProfile::Legacy,
        storage_mode,
    )
    .await
}

pub(crate) async fn run_scenario_report_with_outcomes_and_profile(
    spec: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    expected_outcomes: Vec<TraceExpectation>,
    protocol_profile: ProtocolProfile,
    storage_mode: HarnessStorageMode,
) -> Result<ScenarioReport, ScenarioRunError> {
    let mut subject = EngineHarnessSubject::new_with_topology(
        &spec.clients,
        &spec.topology,
        protocol_profile,
        storage_mode,
    )
    .map_err(subject_setup_error)?;
    run_scenario_report_inner(spec, expected_trace, expected_outcomes, None, &mut subject).await
}

/// Run the in-process engine subject and retain a bounded exact-transport tail.
/// When explicitly requested, also capture the final planned recipient tick;
/// callers must treat that checkpoint as sensitive even with synthetic keys.
pub async fn run_scenario_report_with_outcomes_and_capture(
    spec: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    expected_outcomes: Vec<TraceExpectation>,
    storage_mode: HarnessStorageMode,
    capture_sensitive_replay: bool,
) -> Result<(ScenarioReport, crate::ScenarioFailureCaptureV1), ScenarioRunError> {
    run_scenario_report_with_outcomes_and_capture_with_profile(
        spec,
        expected_trace,
        expected_outcomes,
        ProtocolProfile::Legacy,
        storage_mode,
        capture_sensitive_replay,
    )
    .await
}

pub(crate) async fn run_scenario_report_with_outcomes_and_capture_with_profile(
    spec: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    expected_outcomes: Vec<TraceExpectation>,
    protocol_profile: ProtocolProfile,
    storage_mode: HarnessStorageMode,
    capture_sensitive_replay: bool,
) -> Result<(ScenarioReport, crate::ScenarioFailureCaptureV1), ScenarioRunError> {
    let mut subject = EngineHarnessSubject::new_with_topology(
        &spec.clients,
        &spec.topology,
        protocol_profile,
        storage_mode,
    )
    .map_err(subject_setup_error)?;
    if capture_sensitive_replay && let Some(recipient_tick) = final_planned_recipient_tick(spec) {
        subject.capture_failure_replay_at_tick(recipient_tick);
    }
    let report =
        run_scenario_report_inner(spec, expected_trace, expected_outcomes, None, &mut subject)
            .await?;
    Ok((
        report,
        crate::ScenarioFailureCaptureV1 {
            transport: subject.captured_transport_window(),
            byte_replay: subject.byte_replay_capture(),
        },
    ))
}

/// Build a complete report using an explicitly supplied adapter.
///
/// Capability validation runs before the subject receives any action.
pub async fn run_scenario_report_with_subject(
    spec: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    expected_outcomes: Vec<TraceExpectation>,
    subject: &mut dyn ConvergenceSubject,
) -> Result<ScenarioReport, ScenarioRunError> {
    run_scenario_report_inner(spec, expected_trace, expected_outcomes, None, subject).await
}

pub async fn run_vector_fixture_report(
    fixture: &VectorFixture,
) -> Result<ScenarioReport, ScenarioRunError> {
    run_vector_fixture_report_with_storage_mode(fixture, HarnessStorageMode::from_env()).await
}

pub async fn run_vector_fixture_report_with_storage_mode(
    fixture: &VectorFixture,
    storage_mode: HarnessStorageMode,
) -> Result<ScenarioReport, ScenarioRunError> {
    let mut subject = fixture_subject(fixture, storage_mode)?;
    run_fixture(fixture, &mut subject).await
}

fn fixture_subject(
    fixture: &VectorFixture,
    storage_mode: HarnessStorageMode,
) -> Result<EngineHarnessSubject, ScenarioRunError> {
    EngineHarnessSubject::new_with_topology(
        &fixture.scenario.clients,
        &fixture.scenario.topology,
        fixture_protocol_profile(fixture)?,
        storage_mode,
    )
    .map_err(subject_setup_error)
}

async fn run_fixture(
    fixture: &VectorFixture,
    subject: &mut EngineHarnessSubject,
) -> Result<ScenarioReport, ScenarioRunError> {
    run_scenario_report_inner(
        &fixture.scenario,
        fixture.expected_trace.clone(),
        fixture.expected_outcomes.clone(),
        Some(VectorFixtureMetadata {
            scenario_name: fixture.scenario_name.clone(),
            vector_version: fixture.vector_version.clone(),
            conformance_version: fixture.conformance_version.clone(),
            seed: fixture.seed,
        }),
        subject,
    )
    .await
}

/// Vector runner variant used by the report CLI when it must emit exact wire
/// evidence and, by explicit opt-in, a final recipient-tick checkpoint.
pub async fn run_vector_fixture_report_with_capture(
    fixture: &VectorFixture,
    storage_mode: HarnessStorageMode,
    capture_sensitive_replay: bool,
) -> Result<(ScenarioReport, crate::ScenarioFailureCaptureV1), ScenarioRunError> {
    let mut subject = fixture_subject(fixture, storage_mode)?;
    if capture_sensitive_replay
        && let Some(recipient_tick) = final_planned_recipient_tick(&fixture.scenario)
    {
        subject.capture_failure_replay_at_tick(recipient_tick);
    }
    let report = run_fixture(fixture, &mut subject).await?;
    Ok((
        report,
        crate::ScenarioFailureCaptureV1 {
            transport: subject.captured_transport_window(),
            byte_replay: subject.byte_replay_capture(),
        },
    ))
}

fn final_planned_recipient_tick(spec: &ScenarioSpec) -> Option<usize> {
    spec.steps
        .iter()
        .filter_map(|step| match step {
            ScenarioStep::Tick { clients } => Some(clients.len()),
            _ => None,
        })
        .sum::<usize>()
        .checked_sub(1)
}

fn fixture_protocol_profile(fixture: &VectorFixture) -> Result<ProtocolProfile, ScenarioRunError> {
    Ok(
        match fixture
            .application_profile
            .as_ref()
            .map(|profile| profile.name.as_str())
        {
            None | Some("legacy") => ProtocolProfile::Legacy,
            Some("current") => ProtocolProfile::Current,
            Some(name) => {
                return Err(ScenarioRunError {
                    step_index: None,
                    kind: "unsupported_application_profile".into(),
                    category: SubjectFailureCategory::Environment,
                    message: format!("unsupported application profile {name}"),
                });
            }
        },
    )
}

#[derive(Default)]
struct ScenarioStepOutputs {
    pending_resolutions: Vec<PendingResolutionObservation>,
    observations: Vec<ClientObservation>,
    decryptability_probes: Vec<BidirectionalDecryptabilityObservation>,
    admin_policy_observations: Vec<ScenarioAdminPolicyObservation>,
    group_ciphersuite_observations: Vec<ScenarioGroupCiphersuiteObservation>,
    error_observations: Vec<ScenarioErrorObservation>,
    quiescence_observations: Vec<QuiescenceObservation>,
    assertion_observations: Vec<crate::ScenarioAssertionObservationV2>,
}

async fn execute_scenario_step(
    spec: &ScenarioSpec,
    step_index: usize,
    action_id: &str,
    step: &ScenarioStep,
    subject: &mut dyn ConvergenceSubject,
    outputs: &mut ScenarioStepOutputs,
) -> Result<(), ScenarioRunError> {
    let ScenarioStepOutputs {
        pending_resolutions,
        observations,
        decryptability_probes,
        admin_policy_observations,
        group_ciphersuite_observations,
        error_observations,
        quiescence_observations,
        assertion_observations,
    } = outputs;
    let mut expect_error =
        |operation: &str, client: &str, expected: &str, result: Result<(), SubjectError>| {
            let Err(actual) = result else {
                return Err(err(
                    step_index,
                    format!("{operation} unexpectedly succeeded; expected {expected}"),
                ));
            };
            if actual.code != expected {
                return Err(err(
                    step_index,
                    format!(
                        "{operation} failed with {}; expected {expected}",
                        actual.code
                    ),
                ));
            }
            error_observations.push(ScenarioErrorObservation {
                step_index,
                client: client.into(),
                operation: operation.into(),
                error: actual.code,
            });
            Ok(())
        };
    let failure = |error| subject_step_error(step_index, error);
    let unexpected = |mut error: SubjectError| {
        error.message = format!("{} unexpectedly failed: {}", step.kind(), error.message);
        error
    };
    let result = match step {
        ScenarioStep::InGroup { .. } => {
            unreachable!("in_group is lowered by the Scenario IR compiler")
        }
        ScenarioStep::CreateGroup {
            creator,
            name,
            invitees,
            required_features,
            initial_admins,
            pending,
        } => {
            let inferred;
            let initial_admin_labels = match initial_admins {
                Some(admins) => admins,
                None => {
                    inferred = scenario_initial_admins(spec, step_index, invitees);
                    &inferred
                }
            };
            subject
                .create_group(SubjectCreateGroup {
                    action_id,
                    creator,
                    name,
                    invitees,
                    required_features,
                    initial_admins: initial_admin_labels,
                    pending,
                })
                .await
        }
        ScenarioStep::InviteMembers {
            inviter,
            invitees,
            pending,
        } => {
            subject
                .invite_members(SubjectInviteMembers {
                    action_id,
                    inviter,
                    invitees,
                    pending,
                })
                .await
        }
        ScenarioStep::ExpectInviteMembersError {
            inviter,
            invitees,
            error,
        } => {
            let result = subject
                .invite_members(SubjectInviteMembers {
                    action_id,
                    inviter,
                    invitees,
                    pending: "__expected_invite_error__",
                })
                .await;
            return expect_error("invite_members", inviter, error, result);
        }
        ScenarioStep::RemoveMembers {
            remover,
            members,
            pending,
        } => {
            subject
                .remove_members(SubjectRemoveMembers {
                    action_id,
                    remover,
                    members,
                    pending,
                })
                .await
        }
        ScenarioStep::SelfUpdate { client, pending } => {
            subject
                .self_update(SubjectSelfUpdate {
                    action_id,
                    client,
                    pending,
                })
                .await
        }
        ScenarioStep::UpdateGroupData {
            client,
            name,
            pending,
        } => {
            subject
                .update_group_data(SubjectUpdateGroupData {
                    action_id,
                    client,
                    name: Some(name),
                    description: None,
                    pending,
                })
                .await
        }
        ScenarioStep::UpdateGroupProfile {
            client,
            name,
            description,
            pending,
        } => {
            subject
                .update_group_data(SubjectUpdateGroupData {
                    action_id,
                    client,
                    name: name.as_deref(),
                    description: description.as_deref(),
                    pending,
                })
                .await
        }
        ScenarioStep::UpdateAdminPolicy {
            client,
            admins,
            pending,
        } => subject
            .update_admin_policy(SubjectUpdateAdminPolicy {
                action_id: Some(action_id),
                client,
                admins,
                pending: Some(pending),
            })
            .await
            .map_err(unexpected),
        ScenarioStep::ExpectUpdateAdminPolicyError {
            client,
            admins,
            error,
        } => {
            let result = subject
                .update_admin_policy(SubjectUpdateAdminPolicy {
                    action_id: None,
                    client,
                    admins,
                    pending: None,
                })
                .await;
            return expect_error("update_admin_policy", client, error, result);
        }
        ScenarioStep::SetAccountDevicesSupport { client, supported } => {
            subject.set_account_devices_support(client, *supported)
        }
        ScenarioStep::RequireAccountDevices { client, pending } => subject
            .require_account_devices(SubjectRequireAccountDevices {
                action_id: Some(action_id),
                client,
                pending: Some(pending),
            })
            .await
            .map_err(unexpected),
        ScenarioStep::RemoveOwnAccountDevices {
            client,
            devices,
            pending,
        } => {
            subject
                .remove_own_account_devices(SubjectRemoveOwnAccountDevices {
                    action_id,
                    client,
                    devices,
                    pending,
                })
                .await
        }
        ScenarioStep::ConfigureClientCapabilities {
            client,
            ciphersuite,
            supported_ciphersuites,
            reinit_supported,
            welcome_wrap_key_supported,
            account_identity_proof_v3_supported,
        } => subject.configure_client_capabilities(SubjectConfigureClientCapabilities {
            client,
            ciphersuite: *ciphersuite,
            supported_ciphersuites: supported_ciphersuites.as_deref(),
            reinit_supported: *reinit_supported,
            welcome_wrap_key_supported: *welcome_wrap_key_supported,
            account_identity_proof_v3_supported: *account_identity_proof_v3_supported,
        }),
        ScenarioStep::ExchangeReinitOffers {
            requester,
            target_ciphersuite,
            peers,
        } => {
            subject
                .exchange_reinit_offers(SubjectExchangeReinitOffers {
                    action_id,
                    requester,
                    target_ciphersuite: *target_ciphersuite,
                    peers,
                })
                .await
        }
        ScenarioStep::PrepareReinitCommit {
            initiator,
            target_ciphersuite,
            pending,
        } => {
            subject
                .prepare_reinit_commit(SubjectPrepareReinitCommit {
                    action_id,
                    initiator,
                    target_ciphersuite: *target_ciphersuite,
                    pending,
                })
                .await
        }
        ScenarioStep::CompleteReinit {
            initiator,
            inline_ratchet_tree,
            peers,
        } => {
            subject
                .complete_reinit(SubjectCompleteReinit {
                    action_id,
                    initiator,
                    inline_ratchet_tree: *inline_ratchet_tree,
                    peers,
                })
                .await
        }
        ScenarioStep::ExpectRequireAccountDevicesError { client, error } => {
            let result = subject
                .require_account_devices(SubjectRequireAccountDevices {
                    action_id: None,
                    client,
                    pending: None,
                })
                .await;
            return expect_error("require_account_devices", client, error, result);
        }
        ScenarioStep::ExpectTickError { client, error } => {
            let result = subject.tick(std::slice::from_ref(client)).await;
            return expect_error("tick", client, error, result);
        }
        ScenarioStep::AcknowledgeOutbound {
            client,
            publication,
            selection,
            outcome,
        } => {
            let already_accepted = publication.as_ref().is_some_and(|publication| {
                subject.scenario_publication_already_accepted(client, publication)
            });
            if already_accepted {
                if *outcome != SubjectOutboundOutcome::Accepted {
                    return Err(subject_step_error(
                        step_index,
                        SubjectError::classified(
                            SubjectFailureCategory::ExpectedRefusal,
                            "publication_rollback_rejected",
                            format!(
                                "publication {publication:?} for client {client} was already accepted and cannot be rolled back"
                            ),
                        ),
                    ));
                }
            } else {
                let mut artifacts = subject
                    .poll_outbound(client)
                    .map_err(failure)?
                    .into_iter()
                    .filter(|artifact| {
                        publication.as_ref().is_none_or(|publication| {
                            artifact.publication.as_ref() == Some(publication)
                        }) && selection.matches(artifact)
                    })
                    .peekable();
                if publication.is_some() && artifacts.peek().is_none() {
                    return Err(subject_step_error(
                        step_index,
                        SubjectError::classified(
                            SubjectFailureCategory::ExpectedRefusal,
                            "publication_not_found",
                            format!(
                                "no unresolved outbound artifacts matched client {client}, publication {publication:?}, selection {selection:?}"
                            ),
                        ),
                    ));
                }
                for artifact in artifacts {
                    subject
                        .acknowledge_outbound(client, &artifact.outbound_id, *outcome)
                        .await
                        .map_err(failure)?;
                }
            }
            if let Some(publication) = publication {
                pending_resolutions.push(PendingResolutionObservation {
                    step_index,
                    client: client.clone(),
                    pending: publication.clone(),
                    resolution: match outcome {
                        SubjectOutboundOutcome::Accepted => "confirmed",
                        SubjectOutboundOutcome::ReachedNoEndpoint => "rolled_back",
                    }
                    .into(),
                });
            }
            Ok(())
        }
        ScenarioStep::SendAppMessage { sender, payload } => {
            subject
                .send_application(SubjectSendApplication {
                    action_id,
                    sender,
                    payload,
                })
                .await
        }
        ScenarioStep::Leave { client } => subject.leave(action_id, client).await,
        ScenarioStep::DeliverAll => subject.deliver_all(),
        ScenarioStep::Tick { clients: labels } => subject.tick(labels).await,
        ScenarioStep::AdvanceTime { delta_ms } => subject.advance_time(*delta_ms).await,
        ScenarioStep::AwaitQuiescence { policy } => {
            drive_subject_to_quiescence(subject, &spec.clients, policy, step_index)
                .await
                .map(|result| quiescence_observations.push(result))
        }
        ScenarioStep::Observe { clients } => subject
            .observe(clients)
            .map(|result| observations.extend(result)),
        ScenarioStep::ObserveExact { clients } => subject
            .observe_exact(clients)
            .map(|result| observations.extend(result)),
        ScenarioStep::ProbeBidirectionalDecryptability { clients } => subject
            .probe_bidirectional_decryptability(clients, step_index)
            .await
            .map(|result| decryptability_probes.push(result)),
        ScenarioStep::ObserveAdminPolicy { clients } => subject
            .observe_admin_policy(clients)
            .map(|result| admin_policy_observations.extend(result)),
        ScenarioStep::ObserveGroupCiphersuite { clients } => subject
            .observe_group_ciphersuite(clients)
            .map(|result| group_ciphersuite_observations.extend(result)),
        ScenarioStep::ClearEvents { clients: labels } => subject.clear_events(labels),
        ScenarioStep::OmitMessage { selector } => {
            subject_faults(subject, step_index)?.omit_message(selector)
        }
        ScenarioStep::DuplicateMessage { selector } => {
            subject_faults(subject, step_index)?.duplicate_message(selector)
        }
        ScenarioStep::WithholdMessage { selector, label } => {
            subject_faults(subject, step_index)?.withhold_message(selector, label)
        }
        ScenarioStep::ReleaseWithheld { label } => {
            subject_faults(subject, step_index)?.release_withheld(label)
        }
        ScenarioStep::ReorderMessages { order } => {
            subject_faults(subject, step_index)?.reorder_messages(order)
        }
        ScenarioStep::SetPartition { allow } => {
            subject_faults(subject, step_index)?.set_partition(allow)
        }
        ScenarioStep::ClearPartition => subject_faults(subject, step_index)?.clear_partition(),
        ScenarioStep::InterruptRelay { relay, outage_ms } => {
            subject.interrupt_relay(action_id, relay, *outage_ms).await
        }
        ScenarioStep::RaceInviteProfile {
            actors,
            invitee,
            name,
            restart_at_offer,
        } => {
            subject
                .race_invite_profile(action_id, actors, invitee, name, *restart_at_offer)
                .await
        }
        ScenarioStep::RaceGroupProfiles { updates } => {
            subject.race_group_profiles(action_id, updates).await
        }
        ScenarioStep::RestartClient { client } => subject.restart(client),
        ScenarioStep::SetClientOffline { client } => subject.set_client_online(client, false),
        ScenarioStep::ReconnectClient { client } => subject.set_client_online(client, true),
        ScenarioStep::SyncRelayHistory { clients, sync } => {
            subject.sync_relay_history(clients, sync)
        }
        ScenarioStep::ConfigureRelay {
            relay,
            order,
            duplicate_copies,
        } => subject.configure_relay(relay, *order, *duplicate_copies),
        ScenarioStep::SetRelayEventVisibility {
            relay,
            selector,
            clients,
            visible,
        } => subject.set_relay_event_visibility(relay, selector, clients, *visible),
        ScenarioStep::ReconcileRelayHistories { relays } => {
            subject.reconcile_relay_histories(relays)
        }
        ScenarioStep::CrashProcess { process } => subject.crash_process(process),
        ScenarioStep::RestartProcess { process } => subject.restart_process(process),
        ScenarioStep::InjectStorageFault { fault } => subject.inject_storage_fault(fault),
        ScenarioStep::ClearStorageFault { target } => subject.clear_storage_fault(target),
        ScenarioStep::Barrier { .. } => Ok(()),
        ScenarioStep::Assert { assertion } => {
            let observation = execute_assertion(assertion, subject, &spec.clients, step_index)
                .await
                .map_err(failure)?;
            if !observation.passed {
                let error = err(
                    step_index,
                    format!(
                        "scenario assertion failed; final actual {}",
                        observation.final_actual
                    ),
                );
                assertion_observations.push(observation);
                return Err(error);
            }
            assertion_observations.push(observation);
            Ok(())
        }
    };
    result.map_err(failure)
}

async fn execute_assertion(
    assertion: &crate::ScenarioAssertionV2,
    subject: &mut dyn ConvergenceSubject,
    clients: &[String],
    step_index: usize,
) -> Result<crate::ScenarioAssertionObservationV2, SubjectError> {
    use crate::ScenarioAssertionV2;

    let mut samples = 0_usize;
    let mut elapsed_virtual_ms = 0_u64;
    let mut final_actual = serde_json::Value::Null;
    let mut wall_timeout_ms = None;
    let mut elapsed_wall_ms = None;
    let passed = match assertion {
        ScenarioAssertionV2::Exactly { predicate } => {
            let observation = subject.evaluate_predicate(predicate)?;
            samples = 1;
            final_actual = observation.actual;
            observation.matched
        }
        ScenarioAssertionV2::Eventually {
            predicate,
            max_iterations,
        } => {
            let wait = crate::assertion_wait::AssertionWait::new(
                *max_iterations,
                subject.uses_wall_clock_assertions(),
            );
            let mut matched = false;
            for iteration in 0..=*max_iterations {
                match subject.evaluate_predicate(predicate) {
                    Ok(observation) => {
                        samples += 1;
                        final_actual = observation.actual;
                        if observation.matched && !wait.expired() {
                            matched = true;
                            break;
                        }
                    }
                    // Founding Welcomes may still be in flight. Only a tick can
                    // accept the invite and populate the invitee's MLS cache.
                    Err(error)
                        if matches!(
                            predicate,
                            crate::ScenarioPredicateV2::PublicGroupState { .. }
                        ) && error.code == "unknown_group"
                            && iteration < *max_iterations => {}
                    Err(error) => return Err(error),
                }
                if wait.expired()
                    || iteration == *max_iterations
                    || !wait.tick(subject.tick(clients)).await?
                {
                    break;
                }
            }
            wall_timeout_ms = wait.timeout_ms();
            elapsed_wall_ms = wait.elapsed_ms();
            matched
        }
        ScenarioAssertionV2::Within {
            predicate,
            timeout_ms,
            poll_interval_ms,
        }
        | ScenarioAssertionV2::Never {
            predicate,
            duration_ms: timeout_ms,
            poll_interval_ms,
        } => {
            let expect_match = matches!(assertion, ScenarioAssertionV2::Within { .. });
            loop {
                let observation = subject.evaluate_predicate(predicate)?;
                samples += 1;
                final_actual = observation.actual;
                if observation.matched || elapsed_virtual_ms == *timeout_ms {
                    break observation.matched == expect_match;
                }
                let delta = (*timeout_ms - elapsed_virtual_ms).min(*poll_interval_ms);
                subject.advance_time(delta).await?;
                elapsed_virtual_ms += delta;
                subject.tick(clients).await?;
            }
        }
        ScenarioAssertionV2::Resource {
            metric,
            comparison,
            value,
        } => {
            let snapshot = subject.structural_progress()?;
            let actual = crate::resource_value(&snapshot, *metric);
            samples = 1;
            final_actual = serde_json::json!({
                "metric": metric,
                "value": actual,
                "structural_token": snapshot.structural_token,
            });
            comparison.matches(actual, *value)
        }
    };
    Ok(crate::ScenarioAssertionObservationV2 {
        step_index,
        assertion: assertion.clone(),
        passed,
        samples,
        elapsed_virtual_ms,
        wall_timeout_ms,
        elapsed_wall_ms,
        final_actual,
    })
}

fn is_observe_step(step: &ScenarioStep) -> bool {
    matches!(
        step,
        ScenarioStep::Observe { .. }
            | ScenarioStep::ObserveExact { .. }
            | ScenarioStep::ObserveAdminPolicy { .. }
            | ScenarioStep::ObserveGroupCiphersuite { .. }
    )
}

/// Keep timer-driven commits out of observations and the final assertions
/// that establish convergence. A manual SelfUpdate only schedules work, and
/// even a later Tick does not guarantee that worker has run. In that case
/// leave maintenance available to assertions waiting for the update.
pub(crate) fn actions_with_maintenance_pause(
    actions: &[crate::CompiledScenarioActionV2],
) -> impl Iterator<Item = (&crate::CompiledScenarioActionV2, bool)> {
    let start = actions
        .iter()
        .rposition(|action| {
            !is_observe_step(&action.step) && !matches!(action.step, ScenarioStep::Assert { .. })
        })
        .map_or(0, |index| index + 1);
    let pause_tail = actions[start..]
        .iter()
        .any(|action| is_observe_step(&action.step))
        && !actions[..start]
            .iter()
            .any(|action| matches!(action.step, ScenarioStep::SelfUpdate { .. }));
    actions.iter().enumerate().map(move |(index, action)| {
        (
            action,
            is_observe_step(&action.step) || (pause_tail && index >= start),
        )
    })
}

async fn run_scenario_report_inner(
    spec: &ScenarioSpec,
    expected_trace: Option<ScenarioTrace>,
    expected_outcomes: Vec<TraceExpectation>,
    fixture: Option<VectorFixtureMetadata>,
    subject: &mut dyn ConvergenceSubject,
) -> Result<ScenarioReport, ScenarioRunError> {
    let scenario_started = std::time::Instant::now();
    let descriptor = subject.descriptor();
    let compiled = compile_scenario(spec)?;
    preflight_compiled_scenario(&compiled, &descriptor)?;
    let stimulus_start = subject.stimulus_observations().len();
    let mut outputs = ScenarioStepOutputs::default();
    let mut step_log = Vec::new();
    let mut sampled_max_queue_depth = 0_usize;
    // The first action after which a committed roster disagreed with its
    // group's committed membership (mdk#3273 B).
    let mut roster_divergence: Option<(usize, Vec<String>)> = None;
    let mut maintenance_paused = false;

    for (action, want_paused) in actions_with_maintenance_pause(&compiled.actions) {
        let step_started = std::time::Instant::now();
        let step_index = action.schedule.source_step_index;
        let step = &action.step;
        // Opt-in harness diagnostics contain only schedule metadata, never payloads or identities.
        if std::env::var_os("MDK_SCENARIO_PROGRESS").is_some() {
            tracing::debug!(
                target: "cgka_conformance_simulator::progress",
                method = "run_scenario",
                step_index,
                step_kind = step.kind(),
                "scenario action"
            );
        }
        let step_result = async {
            if want_paused != maintenance_paused {
                subject
                    .set_background_maintenance_paused(want_paused)
                    .await
                    .map_err(|error| subject_step_error(step_index, error))?;
                maintenance_paused = want_paused;
            }
            if let Some(group) = action.scenario_group.as_deref() {
                subject
                    .select_scenario_group(group, matches!(step, ScenarioStep::CreateGroup { .. }))
                    .map_err(|error| subject_step_error(step_index, error))?;
            }
            execute_scenario_step(
                spec,
                step_index,
                &action.schedule.action_id,
                step,
                subject,
                &mut outputs,
            )
            .await
        }
        .await;
        if descriptor.supports(crate::SubjectCapability::StructuralProgress)
            && let Ok(progress) = subject.structural_progress()
        {
            sampled_max_queue_depth = sampled_max_queue_depth.max(
                progress
                    .transport_queued_messages
                    .saturating_add(progress.transport_delayed_messages)
                    .saturating_add(progress.transport_mailbox_messages),
            );
        }
        if roster_divergence.is_none() {
            match subject.committed_roster_divergences() {
                Ok(found) if found.is_empty() => {}
                Ok(found) => roster_divergence = Some((step_index, found)),
                Err(error) => roster_divergence = Some((step_index, vec![error.to_string()])),
            }
        }
        if let Err(error) = step_result {
            if maintenance_paused {
                // Preserve the original step failure if cleanup also fails.
                let _ = subject.set_background_maintenance_paused(false).await;
                maintenance_paused = false;
            }
            step_log.push(ScenarioStepLogEntry {
                step_index,
                step_type: step.kind().into(),
                status: ScenarioStepStatus::Failed {
                    kind: error.kind,
                    category: error.category,
                    message: error.message,
                },
                wall_us: elapsed_us(step_started.elapsed()),
            });
            break;
        }
        step_log.push(ScenarioStepLogEntry {
            step_index,
            step_type: step.kind().into(),
            status: ScenarioStepStatus::Completed,
            wall_us: elapsed_us(step_started.elapsed()),
        });
    }
    if maintenance_paused {
        subject
            .set_background_maintenance_paused(false)
            .await
            .map_err(|error| subject_step_error(step_log.len() - 1, error))?;
    }

    let ScenarioStepOutputs {
        pending_resolutions,
        observations,
        decryptability_probes,
        admin_policy_observations,
        group_ciphersuite_observations,
        error_observations,
        quiescence_observations,
        assertion_observations,
    } = outputs;
    let relay_sync_observations = subject.relay_sync_observations();

    let observed_trace = ScenarioTrace {
        name: spec.name.clone(),
        pending_resolutions,
        errors: error_observations,
        admin_policies: admin_policy_observations,
        group_ciphersuites: group_ciphersuite_observations,
        decryptability_probes,
        observations,
    };
    let pending_resolution_observations = observed_trace.pending_resolutions.clone();
    let epoch_change_observations = observed_trace
        .observations
        .iter()
        .flat_map(|observation| {
            observation
                .epoch_changes
                .iter()
                .map(|epoch_change| EpochChangeReportObservation {
                    client: observation.client.clone(),
                    from: epoch_change.from,
                    to: epoch_change.to,
                })
        })
        .collect();
    let app_invalidation_observations = observed_trace
        .observations
        .iter()
        .flat_map(|observation| {
            observation.app_invalidations.iter().map(|invalidation| {
                AppInvalidationReportObservation {
                    client: observation.client.clone(),
                    epoch: invalidation.epoch,
                    reason: invalidation.reason.clone(),
                    payload_ref: invalidation.payload_ref.clone(),
                }
            })
        })
        .collect();
    let mut expectation_failures =
        compare_trace_expectations(expected_trace.as_ref(), &expected_outcomes, &observed_trace);
    for observation in &quiescence_observations {
        if !observation.status.is_quiescent() {
            expectation_failures.push(ExpectationFailure {
                kind: "quiescence_not_reached".into(),
                message: format!(
                    "await_quiescence step {} ended as {:?}",
                    observation.step_index, observation.status
                ),
                expected: serde_json::json!({"status": "quiescent"}),
                actual: serde_json::to_value(observation)
                    .expect("quiescence observation serializes"),
            });
        }
    }
    let stimulus_observations = subject
        .stimulus_observations()
        .into_iter()
        .skip(stimulus_start)
        .collect::<Vec<_>>();
    if let Err(message) = crate::validate_scenario_stimulus_evidence(spec, &stimulus_observations) {
        expectation_failures.push(ExpectationFailure {
            kind: "runtime_stimulus_not_exercised".into(),
            message,
            expected: serde_json::json!("all requested runtime stimuli exercised"),
            actual: serde_json::to_value(&stimulus_observations)
                .expect("stimulus evidence serializes"),
        });
    }
    if let Some((step_index, divergences)) = roster_divergence {
        expectation_failures.push(ExpectationFailure {
            kind: "committed_roster_divergence".into(),
            message: format!(
                "after step {step_index}, a committed roster disagreed with its group's committed membership: {}",
                divergences.join("; ")
            ),
            expected: serde_json::json!("every committed roster holds its group's committed membership"),
            actual: serde_json::json!(divergences),
        });
    }
    let invariant_failures = invariant_failures(&expectation_failures);
    let oracle = build_scenario_oracle_report(
        spec,
        expected_trace.as_ref(),
        &expected_outcomes,
        &observed_trace,
        &assertion_observations,
        &quiescence_observations,
    );

    let database_bytes = subject.database_bytes();
    let replay_probe_count = subject.replay_probe_count();
    let engine_metrics = subject.engine_metrics();
    let mut report = ScenarioReport {
        metadata: ScenarioReportMetadata {
            scenario_name: spec.name.clone(),
            spec_version: spec.spec_version.clone(),
            step_count: compiled.actions.len(),
            storage_backend: descriptor.storage_backend.clone(),
            subject: Some(descriptor),
            execution_layout: subject.execution_layout(),
            generated: None,
            fixture,
            input_provenance: None,
        },
        scenario: spec.clone(),
        resolved_topology: compiled.topology.clone(),
        expanded_schedule: compiled.expanded_schedule(),
        assertion_observations,
        relay_sync_observations,
        stimulus_observations,
        expected_trace,
        expected_outcomes,
        observed_trace: Some(observed_trace),
        oracle,
        step_log,
        pending_resolution_observations,
        quiescence_observations,
        epoch_change_observations,
        app_invalidation_observations,
        expectation_failures,
        invariant_failures,
        campaign_measurements: crate::CampaignMeasurementsV1::default(),
    };
    report.campaign_measurements = crate::CampaignMeasurementsV1::from_report(
        &report,
        elapsed_us(scenario_started.elapsed()),
        database_bytes,
        sampled_max_queue_depth,
        replay_probe_count,
        engine_metrics.as_ref(),
    );
    Ok(report)
}

fn elapsed_us(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// Validate adapter support before the first scenario action is executed.
pub fn validate_scenario_for_subject(
    spec: &ScenarioSpec,
    descriptor: &SubjectDescriptor,
) -> Result<(), ScenarioRunError> {
    let compiled = compile_scenario(spec)?;
    preflight_compiled_scenario(&compiled, descriptor)
}

fn scenario_initial_admins(
    spec: &ScenarioSpec,
    create_step_index: usize,
    invitees: &[String],
) -> Vec<String> {
    invitees
        .iter()
        .filter(|invitee| {
            spec.steps
                .iter()
                .skip(create_step_index + 1)
                .any(|step| match step {
                    ScenarioStep::RaceGroupProfiles { updates } => {
                        updates.iter().any(|update| update.client == **invitee)
                    }
                    _ => admin_gated_actor(step).is_some_and(|actor| actor == invitee.as_str()),
                })
        })
        .cloned()
        .collect()
}

fn admin_gated_actor(step: &ScenarioStep) -> Option<&str> {
    match step {
        ScenarioStep::InviteMembers { inviter, .. } => Some(inviter),
        ScenarioStep::UpdateGroupData { client, .. }
        | ScenarioStep::UpdateGroupProfile { client, .. } => Some(client),
        ScenarioStep::UpdateAdminPolicy { client, .. }
        | ScenarioStep::RequireAccountDevices { client, .. }
        | ScenarioStep::ExpectRequireAccountDevicesError { client, .. } => Some(client),
        _ => None,
    }
}

fn subject_faults(
    subject: &mut dyn ConvergenceSubject,
    step_index: usize,
) -> Result<&mut dyn ConvergenceFaultSubject, ScenarioRunError> {
    subject.fault_injection().ok_or_else(|| {
        err(
            step_index,
            "subject declared a white-box fault capability without a fault interface".into(),
        )
    })
}

fn err(step_index: usize, message: String) -> ScenarioRunError {
    ScenarioRunError {
        step_index: Some(step_index),
        kind: "scenario_error".into(),
        category: SubjectFailureCategory::Environment,
        message,
    }
}

pub(crate) fn subject_setup_error(error: SubjectError) -> ScenarioRunError {
    let message = error.to_string();
    ScenarioRunError {
        step_index: None,
        kind: error.code,
        category: error.category,
        message,
    }
}

fn subject_step_error(step_index: usize, error: SubjectError) -> ScenarioRunError {
    ScenarioRunError {
        step_index: Some(step_index),
        kind: error.code,
        category: error.category,
        message: error.message,
    }
}

fn invariant_failures(expectation_failures: &[ExpectationFailure]) -> Vec<InvariantFailure> {
    expectation_failures
        .iter()
        .map(|failure| InvariantFailure {
            kind: failure.kind.clone(),
            message: failure.message.clone(),
        })
        .collect()
}

fn ensure_execution_succeeded(report: &ScenarioReport) -> Result<(), ScenarioRunError> {
    if let Some(step) = report
        .step_log
        .iter()
        .find(|step| !step.status.is_completed())
    {
        let ScenarioStepStatus::Failed {
            kind,
            category,
            message,
        } = &step.status
        else {
            unreachable!("non-completed step must be failed")
        };
        return Err(ScenarioRunError {
            step_index: Some(step.step_index),
            kind: kind.clone(),
            category: *category,
            message: message.clone(),
        });
    }
    let Some(observation) = report
        .quiescence_observations
        .iter()
        .find(|observation| !observation.status.is_quiescent())
    else {
        return Ok(());
    };
    let artifact = serde_json::to_string(observation).unwrap_or_else(|_| "unserializable".into());
    Err(ScenarioRunError {
        step_index: Some(observation.step_index),
        kind: "quiescence_not_reached".into(),
        category: SubjectFailureCategory::Protocol,
        message: format!("quiescence was not reached: {artifact}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::required_capabilities;
    use crate::{SubjectCapability, SubjectSendApplication};
    use async_trait::async_trait;
    use std::collections::BTreeSet;

    #[test]
    fn inferred_admins_include_every_profile_race_caller() {
        let spec = ScenarioSpec {
            name: "race admin inference".into(),
            spec_version: "3".into(),
            clients: vec!["alice".into(), "bob".into(), "carol".into()],
            topology: Default::default(),
            steps: vec![
                ScenarioStep::Barrier {
                    name: "create boundary".into(),
                },
                ScenarioStep::RaceGroupProfiles {
                    updates: vec![
                        crate::ScenarioProfileUpdate {
                            client: "bob".into(),
                            name: Some("name".into()),
                            description: None,
                        },
                        crate::ScenarioProfileUpdate {
                            client: "carol".into(),
                            name: None,
                            description: Some("description".into()),
                        },
                    ],
                },
            ],
        };
        assert_eq!(
            scenario_initial_admins(&spec, 0, &["bob".into(), "carol".into()]),
            vec!["bob", "carol"]
        );
    }

    struct AssertionTimingSubject {
        started: tokio::time::Instant,
        ready_after: Option<std::time::Duration>,
        tick_delay: std::time::Duration,
        wall_clock: bool,
        ticks: usize,
    }

    #[async_trait]
    impl ConvergenceSubject for AssertionTimingSubject {
        fn descriptor(&self) -> SubjectDescriptor {
            SubjectDescriptor {
                adapter: "assertion-timing-test".into(),
                adapter_version: "1".into(),
                storage_backend: "none".into(),
                capabilities: BTreeSet::new(),
            }
        }

        fn uses_wall_clock_assertions(&self) -> bool {
            self.wall_clock
        }

        async fn tick(&mut self, _clients: &[String]) -> Result<(), SubjectError> {
            self.ticks += 1;
            tokio::time::sleep(self.tick_delay).await;
            Ok(())
        }

        fn evaluate_predicate(
            &mut self,
            predicate: &crate::ScenarioPredicateV2,
        ) -> Result<crate::ScenarioPredicateObservationV2, SubjectError> {
            if self.ticks == 0
                && matches!(
                    predicate,
                    crate::ScenarioPredicateV2::PublicGroupState { .. }
                )
            {
                return Err(SubjectError::classified(
                    SubjectFailureCategory::ExpectedRefusal,
                    "unknown_group",
                    "invite not yet accepted",
                ));
            }
            let elapsed = self.started.elapsed();
            Ok(crate::ScenarioPredicateObservationV2 {
                matched: self.ready_after.is_some_and(|ready| elapsed >= ready),
                actual: serde_json::json!({"elapsed_ms": elapsed.as_millis()}),
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn eventual_public_group_waits_for_invite_without_counting_a_missing_sample() {
        let clients = vec!["alice".to_owned(), "bob".to_owned()];
        let predicate = crate::ScenarioPredicateV2::PublicGroupState {
            clients: clients.clone(),
            members: clients.clone(),
            admins: vec!["alice".into()],
            name: "chat".into(),
            description: String::new(),
            minimum_epoch: 1,
        };
        let mut subject = AssertionTimingSubject {
            started: tokio::time::Instant::now(),
            ready_after: Some(std::time::Duration::ZERO),
            tick_delay: std::time::Duration::ZERO,
            wall_clock: true,
            ticks: 0,
        };
        let exact = crate::ScenarioAssertionV2::Exactly {
            predicate: predicate.clone(),
        };
        assert_eq!(
            execute_assertion(&exact, &mut subject, &clients, 0)
                .await
                .unwrap_err()
                .code,
            "unknown_group"
        );
        let eventual = crate::ScenarioAssertionV2::Eventually {
            predicate,
            max_iterations: 1,
        };
        let result = execute_assertion(&eventual, &mut subject, &clients, 0)
            .await
            .unwrap();
        assert!(result.passed);
        assert_eq!((subject.ticks, result.samples), (1, 1));
        assert_eq!(result.elapsed_wall_ms, Some(1000));
    }

    async fn timed_assertion(
        tick_ms: u64,
        ready_ms: Option<u64>,
        iterations: usize,
        wall_clock: bool,
    ) -> (crate::ScenarioAssertionObservationV2, usize) {
        let mut subject = AssertionTimingSubject {
            started: tokio::time::Instant::now(),
            ready_after: ready_ms.map(std::time::Duration::from_millis),
            tick_delay: std::time::Duration::from_millis(tick_ms),
            wall_clock,
            ticks: 0,
        };
        let observation = execute_assertion(
            &crate::ScenarioAssertionV2::Eventually {
                predicate: crate::ScenarioPredicateV2::ClientState {
                    client: "alice".into(),
                    epoch: Some(2),
                    member_count: None,
                },
                max_iterations: iterations,
            },
            &mut subject,
            &["alice".into()],
            0,
        )
        .await
        .unwrap();
        (observation, subject.ticks)
    }

    #[tokio::test(start_paused = true)]
    async fn eventual_assertion_parallel_polling_keeps_the_same_recovery_window() {
        // Simulate fast parallel and slower serial catch-up. Recovery needs
        // more time than four unpaced polls provide in the fast case.
        for tick_ms in [10, 800] {
            let (observation, ticks) = timed_assertion(tick_ms, Some(2_500), 4, true).await;
            assert!(observation.passed);
            assert_eq!(ticks, 3);
            assert_eq!(observation.samples, 4);
            assert_eq!(observation.elapsed_wall_ms, Some(3_000));
            assert_eq!(observation.wall_timeout_ms, Some(5_000));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn eventual_assertion_still_fails_when_recovery_never_happens() {
        let (observation, ticks) = timed_assertion(10, None, 3, true).await;
        assert!(!observation.passed);
        assert_eq!(ticks, 3);
        assert_eq!(observation.samples, 4);
        assert_eq!(observation.elapsed_wall_ms, Some(3_000));
        assert_eq!(observation.final_actual["elapsed_ms"], 3_000);
    }

    #[tokio::test(start_paused = true)]
    async fn eventual_assertion_deadline_bounds_a_stalled_tick_and_rejects_late_success() {
        let (observation, ticks) = timed_assertion(60_000, Some(5_000), 3, true).await;
        assert!(!observation.passed);
        assert_eq!(ticks, 1);
        assert_eq!(observation.samples, 1);
        assert_eq!(observation.elapsed_wall_ms, Some(4_000));
        assert_eq!(observation.wall_timeout_ms, Some(4_000));
    }

    #[tokio::test(start_paused = true)]
    async fn eventual_assertion_engine_rounds_remain_unpaced() {
        let (observation, ticks) = timed_assertion(10, Some(15), 2, false).await;
        assert!(observation.passed);
        assert_eq!(ticks, 2);
        assert_eq!(observation.final_actual["elapsed_ms"], 20);
        assert_eq!(observation.wall_timeout_ms, None);
        assert_eq!(observation.elapsed_wall_ms, None);
    }

    #[tokio::test(start_paused = true)]
    async fn eventual_assertion_ready_state_does_not_wait() {
        let (observation, ticks) = timed_assertion(10, Some(0), 3, true).await;
        assert!(observation.passed);
        assert_eq!(ticks, 0);
        assert_eq!(observation.samples, 1);
        assert_eq!(observation.elapsed_wall_ms, Some(0));
    }

    struct RecordingSubject {
        descriptor: SubjectDescriptor,
        send_called: bool,
        time_advances: Vec<u64>,
    }

    #[async_trait]
    impl ConvergenceSubject for RecordingSubject {
        fn descriptor(&self) -> SubjectDescriptor {
            self.descriptor.clone()
        }

        async fn send_application(
            &mut self,
            _action: SubjectSendApplication<'_>,
        ) -> Result<(), SubjectError> {
            self.send_called = true;
            Ok(())
        }

        async fn advance_time(&mut self, delta_ms: u64) -> Result<(), SubjectError> {
            self.time_advances.push(delta_ms);
            Ok(())
        }
    }

    #[test]
    fn fallback_initial_admins_include_future_admin_policy_actors() {
        let spec = ScenarioSpec {
            name: "admin policy fallback".to_owned(),
            spec_version: "2".to_owned(),
            topology: Default::default(),
            clients: vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()],
            steps: vec![
                ScenarioStep::CreateGroup {
                    creator: "alice".to_owned(),
                    name: "agent".to_owned(),
                    invitees: vec!["bob".to_owned(), "carol".to_owned()],
                    required_features: Vec::new(),
                    initial_admins: None,
                    pending: "create".to_owned(),
                },
                ScenarioStep::UpdateAdminPolicy {
                    client: "bob".to_owned(),
                    admins: vec!["alice".to_owned(), "bob".to_owned()],
                    pending: "admins".to_owned(),
                },
            ],
        };

        assert_eq!(
            scenario_initial_admins(&spec, 0, &["bob".to_owned(), "carol".to_owned()]),
            vec!["bob".to_owned()]
        );
    }

    #[tokio::test]
    async fn unsupported_capability_is_rejected_before_subject_action() {
        let spec = ScenarioSpec {
            name: "unsupported-subject-capability/v1".to_owned(),
            spec_version: "2".to_owned(),
            topology: Default::default(),
            clients: vec!["alice".to_owned()],
            steps: vec![
                ScenarioStep::SendAppMessage {
                    sender: "alice".to_owned(),
                    payload: "hello".to_owned(),
                },
                ScenarioStep::RestartClient {
                    client: "alice".to_owned(),
                },
            ],
        };
        let mut subject = RecordingSubject {
            descriptor: SubjectDescriptor {
                adapter: "recording-subject".to_owned(),
                adapter_version: "1".to_owned(),
                storage_backend: "none".to_owned(),
                capabilities: BTreeSet::from([SubjectCapability::ApplicationMessaging]),
            },
            send_called: false,
            time_advances: Vec::new(),
        };

        let error = run_scenario_spec_with_subject(&spec, &mut subject)
            .await
            .expect_err("unsupported scenario must fail preflight");

        assert_eq!(error.step_index, Some(1));
        assert!(error.message.contains("crash_reopen"));
        assert!(!subject.send_called);
    }

    #[tokio::test]
    async fn virtual_time_is_capability_gated_serializable_and_dispatched() {
        let spec = ScenarioSpec {
            name: "subject-virtual-time/v1".to_owned(),
            spec_version: "2".to_owned(),
            topology: Default::default(),
            clients: vec!["alice".to_owned(), "bob".to_owned()],
            steps: vec![ScenarioStep::AdvanceTime { delta_ms: 750 }],
        };
        let encoded = serde_json::to_value(&spec).expect("virtual time scenario serializes");
        assert_eq!(encoded["steps"][0]["type"], "advance_time");
        assert_eq!(encoded["steps"][0]["delta_ms"], 750);
        let decoded: ScenarioSpec =
            serde_json::from_value(encoded).expect("virtual time scenario deserializes");
        assert_eq!(decoded, spec);
        let mut subject = RecordingSubject {
            descriptor: SubjectDescriptor {
                adapter: "recording-subject".to_owned(),
                adapter_version: "1".to_owned(),
                storage_backend: "none".to_owned(),
                capabilities: BTreeSet::new(),
            },
            send_called: false,
            time_advances: Vec::new(),
        };

        let error = run_scenario_spec_with_subject(&spec, &mut subject)
            .await
            .expect_err("virtual time must fail preflight when unsupported");
        assert_eq!(error.step_index, Some(0));
        assert!(error.message.contains("virtual_time"));
        assert!(subject.time_advances.is_empty());

        subject
            .descriptor
            .capabilities
            .insert(SubjectCapability::VirtualTime);
        run_scenario_spec_with_subject(&spec, &mut subject)
            .await
            .expect("supported virtual time step succeeds");
        assert_eq!(subject.time_advances, vec![750]);
    }

    #[test]
    fn await_quiescence_is_serializable_and_requires_composed_capabilities() {
        let step = ScenarioStep::AwaitQuiescence {
            policy: QuiescencePolicy::default(),
        };
        let encoded = serde_json::to_value(&step).expect("quiescence step serializes");
        assert_eq!(encoded["type"], "await_quiescence");
        assert_eq!(encoded["policy"]["max_iterations"], 256);
        assert_eq!(
            serde_json::from_value::<ScenarioStep>(encoded).expect("quiescence step deserializes"),
            step
        );
        assert_eq!(
            required_capabilities(&step),
            vec![
                SubjectCapability::StructuralProgress,
                SubjectCapability::VirtualTime,
                SubjectCapability::TransportDelivery,
                SubjectCapability::OutboundPublication,
            ]
        );

        let manual = ScenarioStep::AwaitQuiescence {
            policy: QuiescencePolicy {
                outbound: crate::QuiescenceOutboundPolicy::Manual,
                ..QuiescencePolicy::default()
            },
        };
        assert!(!required_capabilities(&manual).contains(&SubjectCapability::OutboundPublication));
    }

    fn quiescence_spec(name: &str) -> ScenarioSpec {
        ScenarioSpec {
            name: name.into(),
            spec_version: "2".into(),
            topology: Default::default(),
            clients: vec!["alice".into(), "bob".into()],
            steps: vec![
                ScenarioStep::CreateGroup {
                    creator: "alice".into(),
                    name: "quiescence".into(),
                    invitees: vec!["bob".into()],
                    required_features: Vec::new(),
                    initial_admins: None,
                    pending: "create".into(),
                },
                ScenarioStep::AwaitQuiescence {
                    policy: QuiescencePolicy::default(),
                },
            ],
        }
    }

    #[tokio::test]
    async fn await_quiescence_drives_a_real_subject_and_records_the_terminal_artifact() {
        let mut spec = quiescence_spec("await-quiescence-smoke/v1");
        spec.steps.push(ScenarioStep::ObserveExact {
            clients: vec!["alice".into(), "bob".into()],
        });

        let report = run_scenario_report(&spec, None)
            .await
            .expect("real subject scenario runs");
        assert_eq!(report.quiescence_observations.len(), 1);
        assert_eq!(
            report.quiescence_observations[0].status,
            crate::QuiescenceStatus::Quiescent
        );
        assert!(
            report.quiescence_observations[0]
                .final_progress
                .is_quiescent()
        );
        assert!(report.expectation_failures.is_empty());
        assert!(
            report
                .oracle
                .observed_behaviors
                .contains(&crate::OracleBehavior::QuiescenceState)
        );
    }

    #[tokio::test]
    async fn blocked_quiescence_is_a_report_artifact_and_a_spec_run_error() {
        let mut spec = quiescence_spec("await-quiescence-blocked/v1");
        spec.steps.extend([
            ScenarioStep::SendAppMessage {
                sender: "alice".into(),
                payload: "withheld".into(),
            },
            ScenarioStep::AcknowledgeOutbound {
                client: "alice".into(),
                publication: None,
                selection: ScenarioOutboundSelection::All,
                outcome: SubjectOutboundOutcome::Accepted,
            },
            ScenarioStep::WithholdMessage {
                selector: crate::ScenarioMessageSelectorV2 {
                    sender: Some("alice".into()),
                    class: Some(crate::ScenarioTransportClass::Application),
                    ..Default::default()
                },
                label: "withheld".into(),
            },
            ScenarioStep::AwaitQuiescence {
                policy: QuiescencePolicy::default(),
            },
        ]);

        let report = run_scenario_report(&spec, None)
            .await
            .expect("blocked quiescence still produces a report");
        assert!(matches!(
            report.quiescence_observations[1].status,
            crate::QuiescenceStatus::Blocked { .. }
        ));
        assert_eq!(
            report.expectation_failures[0].kind,
            "quiescence_not_reached"
        );

        let error = run_scenario_spec(&spec)
            .await
            .expect_err("a blocked await step cannot silently succeed");
        assert_eq!(error.step_index, Some(5));
        assert!(error.message.contains("transport_delayed"));
        assert!(error.message.contains("\"status\":\"blocked\""));
    }

    #[tokio::test]
    async fn subject_step_failure_is_a_report_artifact_and_a_spec_run_error() {
        let spec = ScenarioSpec {
            name: "step-failure-artifact/v1".into(),
            spec_version: "2".into(),
            topology: Default::default(),
            clients: vec!["alice".into()],
            steps: vec![ScenarioStep::accept_publication(
                "alice",
                "missing-publication",
            )],
        };

        let report = run_scenario_report(&spec, None)
            .await
            .expect("execution failures remain reportable");
        assert!(matches!(
            &report.step_log[0].status,
            ScenarioStepStatus::Failed { message, .. } if message.contains("no unresolved outbound")
        ));
        assert!(report.observed_trace.is_some());

        let error = run_scenario_spec(&spec)
            .await
            .expect_err("trace-only execution still reports the failed step");
        assert_eq!(error.step_index, Some(0));
        assert!(error.message.contains("no unresolved outbound"));
    }

    #[test]
    fn legacy_failed_step_status_defaults_its_failure_kind() {
        let status: ScenarioStepStatus = serde_json::from_value(serde_json::json!({
            "status": "failed",
            "message": "legacy report"
        }))
        .expect("legacy failed status remains readable");

        assert_eq!(
            status,
            ScenarioStepStatus::Failed {
                kind: "scenario_step_failed".into(),
                category: SubjectFailureCategory::Environment,
                message: "legacy report".into(),
            }
        );
    }

    #[tokio::test]
    async fn fixed_point_is_invariant_to_same_horizon_batch_partitioning() {
        fn scenario(split_delivery: bool) -> ScenarioSpec {
            let clients = vec!["alice".into(), "bob".into(), "carol".into()];
            let mut steps = vec![
                ScenarioStep::CreateGroup {
                    creator: "alice".into(),
                    name: "batch-partition".into(),
                    invitees: vec!["bob".into(), "carol".into()],
                    required_features: Vec::new(),
                    initial_admins: Some(vec!["bob".into()]),
                    pending: "create".into(),
                },
                ScenarioStep::AwaitQuiescence {
                    policy: QuiescencePolicy::default(),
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
            ];
            if split_delivery {
                steps.extend([
                    ScenarioStep::WithholdMessage {
                        selector: crate::ScenarioMessageSelectorV2 {
                            sender: Some("bob".into()),
                            class: Some(crate::ScenarioTransportClass::Commit),
                            ..Default::default()
                        },
                        label: "second-branch".into(),
                    },
                    ScenarioStep::DeliverAll,
                    ScenarioStep::Tick {
                        clients: clients.clone(),
                    },
                    ScenarioStep::AdvanceTime { delta_ms: 1_000 },
                    ScenarioStep::Tick {
                        clients: clients.clone(),
                    },
                    ScenarioStep::ReleaseWithheld {
                        label: "second-branch".into(),
                    },
                ]);
            }
            steps.extend([
                ScenarioStep::DeliverAll,
                ScenarioStep::Tick {
                    clients: clients.clone(),
                },
                ScenarioStep::AwaitQuiescence {
                    policy: QuiescencePolicy::default(),
                },
                ScenarioStep::ObserveExact {
                    clients: clients.clone(),
                },
            ]);
            ScenarioSpec {
                name: if split_delivery {
                    "same-horizon-split/v1".into()
                } else {
                    "same-horizon-batch/v1".into()
                },
                spec_version: "2".into(),
                topology: Default::default(),
                clients,
                steps,
            }
        }

        let batch = run_scenario_report(&scenario(false), None)
            .await
            .expect("batch scenario runs");
        let split = run_scenario_report(&scenario(true), None)
            .await
            .expect("split scenario runs");
        assert!(batch.expectation_failures.is_empty(), "{batch:#?}");
        assert!(split.expectation_failures.is_empty(), "{split:#?}");

        let states = |report: &ScenarioReport| {
            report
                .observed_trace
                .as_ref()
                .expect("trace exists")
                .observations
                .iter()
                .map(|observation| {
                    observation
                        .canonical_state
                        .clone()
                        .expect("exact state exists")
                })
                .collect::<Vec<_>>()
        };
        let batch_states = states(&batch);
        let split_states = states(&split);
        let retention_assumption_violations = |report: &ScenarioReport| {
            report
                .observed_trace
                .as_ref()
                .expect("trace exists")
                .observations
                .iter()
                .flat_map(|observation| {
                    observation
                        .scenario_input_ledger
                        .iter()
                        .filter(|entry| {
                            entry.expired > 0
                                || entry.resource_refused > 0
                                || entry.rejected > 0
                                || entry.ingest_errors > 0
                        })
                        .map(|entry| {
                            format!(
                                "{}:{}:{:?}",
                                observation.client, entry.scenario_id, entry.disposition
                            )
                        })
                })
                .collect::<Vec<_>>()
        };
        assert!(
            retention_assumption_violations(&batch).is_empty(),
            "batch retention/anchor assumption violations: {:?}",
            retention_assumption_violations(&batch)
        );
        assert!(
            retention_assumption_violations(&split).is_empty(),
            "split retention/anchor assumption violations: {:?}",
            retention_assumption_violations(&split)
        );
        assert!(batch_states.iter().all(|state| state == &batch_states[0]));
        assert!(split_states.iter().all(|state| state == &split_states[0]));
        let semantic_result = |state: &crate::ConformanceCanonicalStateSnapshot| match state {
            crate::ConformanceCanonicalStateSnapshot::Live(snapshot) => (
                snapshot.epoch,
                snapshot.group_name.clone(),
                snapshot.group_description.clone(),
                snapshot.sorted_member_identities_hex.clone(),
                snapshot.admin_identities_hex.clone(),
                snapshot.protocol_lifecycle,
                snapshot.protocol_profile,
            ),
            crate::ConformanceCanonicalStateSnapshot::Disbanded(_)
            | crate::ConformanceCanonicalStateSnapshot::Reinitialized(_) => {
                panic!("metamorphic branch race unexpectedly terminated")
            }
        };
        assert_eq!(
            semantic_result(&batch_states[0]),
            semantic_result(&split_states[0])
        );
    }

    #[test]
    fn semantic_fault_steps_require_adapter_neutral_capability() {
        let capabilities = required_capabilities(&ScenarioStep::OmitMessage {
            selector: crate::ScenarioMessageSelectorV2 {
                sender: Some("alice".into()),
                ..Default::default()
            },
        });

        assert_eq!(
            capabilities,
            vec![SubjectCapability::SemanticTransportFaults]
        );
        assert!(!capabilities[0].is_white_box());
    }

    #[test]
    fn scenario_spec_v1_is_rejected_after_clean_v2_cutover() {
        let spec = ScenarioSpec {
            name: "removed-v1".to_owned(),
            spec_version: "1".to_owned(),
            topology: Default::default(),
            clients: vec!["alice".to_owned()],
            steps: Vec::new(),
        };
        let descriptor = SubjectDescriptor {
            adapter: "recording-subject".to_owned(),
            adapter_version: "1".to_owned(),
            storage_backend: "none".to_owned(),
            capabilities: BTreeSet::new(),
        };

        let error = validate_scenario_for_subject(&spec, &descriptor)
            .expect_err("ScenarioSpec v1 must not retain a runtime compatibility path");

        assert_eq!(error.step_index, None);
        assert!(error.message.contains("unsupported ScenarioSpec version 1"));
    }

    #[test]
    fn sensitive_replay_targets_only_the_final_planned_recipient_tick() {
        let spec = ScenarioSpec {
            name: "replay-target".to_owned(),
            spec_version: "2".to_owned(),
            topology: Default::default(),
            clients: vec!["alice".to_owned(), "bob".to_owned()],
            steps: vec![
                ScenarioStep::Tick {
                    clients: vec!["alice".to_owned()],
                },
                ScenarioStep::DeliverAll,
                ScenarioStep::Tick {
                    clients: vec!["alice".to_owned(), "bob".to_owned()],
                },
            ],
        };

        assert_eq!(final_planned_recipient_tick(&spec), Some(2));
    }

    #[tokio::test]
    async fn runner_pauses_maintenance_across_terminal_assert_and_observe_tail() {
        #[derive(Default)]
        struct RecordingSubject {
            log: Vec<String>,
            fail_assert: bool,
        }

        #[async_trait::async_trait]
        impl ConvergenceSubject for RecordingSubject {
            fn descriptor(&self) -> SubjectDescriptor {
                SubjectDescriptor {
                    adapter: "recording".into(),
                    adapter_version: "1".into(),
                    storage_backend: "memory".into(),
                    capabilities: BTreeSet::from([
                        SubjectCapability::GroupMutation,
                        SubjectCapability::TransportDelivery,
                        SubjectCapability::AssertionEvaluation,
                        SubjectCapability::ClientStateAssertion,
                        SubjectCapability::EventObservation,
                    ]),
                }
            }

            async fn self_update(
                &mut self,
                _action: crate::SubjectSelfUpdate<'_>,
            ) -> Result<(), SubjectError> {
                self.log.push("self_update".into());
                Ok(())
            }

            async fn tick(&mut self, _clients: &[String]) -> Result<(), SubjectError> {
                self.log.push("tick".into());
                Ok(())
            }

            fn evaluate_predicate(
                &mut self,
                _predicate: &crate::ScenarioPredicateV2,
            ) -> Result<crate::ScenarioPredicateObservationV2, SubjectError> {
                self.log.push("assert".into());
                Ok(crate::ScenarioPredicateObservationV2 {
                    matched: !self.fail_assert,
                    actual: serde_json::json!({}),
                })
            }

            fn observe(
                &mut self,
                _clients: &[String],
            ) -> Result<Vec<ClientObservation>, SubjectError> {
                self.log.push("observe".into());
                Ok(Vec::new())
            }

            async fn set_background_maintenance_paused(
                &mut self,
                paused: bool,
            ) -> Result<(), SubjectError> {
                self.log
                    .push(if paused { "pause" } else { "resume" }.into());
                Ok(())
            }
        }

        let assert_step = ScenarioStep::Assert {
            assertion: crate::ScenarioAssertionV2::Exactly {
                predicate: crate::ScenarioPredicateV2::ClientState {
                    client: "alice".into(),
                    epoch: Some(1),
                    member_count: Some(1),
                },
            },
        };
        let tick = ScenarioStep::Tick {
            clients: vec!["alice".into()],
        };
        let observe = ScenarioStep::Observe {
            clients: vec!["alice".into()],
        };
        let update = ScenarioStep::SelfUpdate {
            client: "alice".into(),
            pending: "su-1".into(),
        };
        for (steps, fail_assert, expected) in [
            (
                vec![tick.clone(), assert_step.clone(), observe.clone()],
                false,
                vec!["tick", "pause", "assert", "observe", "resume"],
            ),
            (
                vec![assert_step.clone(), observe.clone()],
                true,
                vec!["pause", "assert", "resume"],
            ),
            (
                vec![observe.clone(), tick.clone(), assert_step.clone()],
                false,
                vec!["pause", "observe", "resume", "tick", "assert"],
            ),
            // A tick can return before a scheduled self-update runs.
            (
                vec![update, tick, assert_step, observe],
                false,
                vec![
                    "self_update",
                    "tick",
                    "assert",
                    "pause",
                    "observe",
                    "resume",
                ],
            ),
        ] {
            let spec = ScenarioSpec {
                name: "terminal-maintenance-pause".into(),
                spec_version: "3".into(),
                topology: Default::default(),
                clients: vec!["alice".into()],
                steps,
            };
            let mut subject = RecordingSubject {
                fail_assert,
                ..Default::default()
            };
            let report = run_scenario_report_with_subject(&spec, None, Vec::new(), &mut subject)
                .await
                .unwrap();
            assert_eq!(subject.log, expected);
            assert_eq!(
                report
                    .step_log
                    .iter()
                    .any(|entry| matches!(entry.status, ScenarioStepStatus::Failed { .. })),
                fail_assert,
            );
        }
    }
}

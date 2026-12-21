//! Adapter boundary between scenario semantics and a convergence implementation.
//!
//! The scenario runner owns step ordering, stable action ids, and report
//! construction. A [`ConvergenceSubject`] implements semantic operations using
//! only the public behavior available at its layer. Harness-only transport
//! mutation is exposed separately through [`ConvergenceFaultSubject`].

use crate::client::HarnessPublicationError;
use crate::{
    BidirectionalDecryptabilityObservation, CapturedTransportArtifactV1, CapturedTransportWindowV1,
    ClientBuilder, ClientObservation, DecryptabilityProbeSendStatus,
    DirectionalDecryptabilityProbe, EngineByteReplayV1, HarnessClient, HarnessStorageMode,
    ScenarioAdminPolicyObservation, ScenarioGroupCiphersuiteObservation, ScenarioInputLedgerEntry,
    ScenarioStep, SubjectProgressSnapshot, SubjectTerminalBlocker, TransportBus, observe_client,
    observe_client_exact,
};
use async_trait::async_trait;
use cgka_engine::Ciphersuite;
use cgka_engine::engine_metrics::EngineMetricsSnapshot;
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::{ConvergenceClock, ManualConvergenceClock};
use cgka_traits::EngineError;
use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
use cgka_traits::engine::KeyPackage;
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

/// A semantic or explicitly white-box operation an adapter can execute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectCapability {
    GroupMutation,
    ApplicationMessaging,
    TransportDelivery,
    ExpectedTransportErrorObservation,
    EventObservation,
    ExactConformanceObservation,
    ActiveDecryptabilityProbe,
    AdminPolicyObservation,
    CrashReopen,
    VirtualTime,
    OutboundPublication,
    StructuralProgress,
    WhiteBoxTransportPartition,
    WhiteBoxStorageFaults,
    SemanticTransportFaults,
    ParticipantConnectivity,
    RelayInterruption,
    ConcurrentGroupMutation,
    ProcessLifecycle,
    StorageFaultInjection,
    AssertionEvaluation,
    /// Exactly/eventually predicates over a client's public epoch and member count.
    ClientStateAssertion,
    PublicGroupStateObservation,
    MultiGroup,
    RetainedRelayHistory,
    RetainedRelayControl,
    RetainedRelayConfiguration,
    /// Per-client `marmot.group.account-devices.v1` support and activation.
    AccountDevices,
    /// Per-client ciphersuite and PQ/0x8010/0x8011/0x8014 capability
    /// configuration plus group ciphersuite observation.
    CiphersuiteConfiguration,
    /// Two-phase `marmot.group.reinit.v1` (`0x8010`) group ciphersuite upgrade.
    GroupReinit,
}

impl SubjectCapability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GroupMutation => "group_mutation",
            Self::ApplicationMessaging => "application_messaging",
            Self::TransportDelivery => "transport_delivery",
            Self::ExpectedTransportErrorObservation => "expected_transport_error_observation",
            Self::EventObservation => "event_observation",
            Self::ExactConformanceObservation => "exact_conformance_observation",
            Self::ActiveDecryptabilityProbe => "active_decryptability_probe",
            Self::AdminPolicyObservation => "admin_policy_observation",
            Self::CrashReopen => "crash_reopen",
            Self::VirtualTime => "virtual_time",
            Self::OutboundPublication => "outbound_publication",
            Self::StructuralProgress => "structural_progress",
            Self::WhiteBoxTransportPartition => "white_box_transport_partition",
            Self::WhiteBoxStorageFaults => "white_box_storage_faults",
            Self::SemanticTransportFaults => "semantic_transport_faults",
            Self::ParticipantConnectivity => "participant_connectivity",
            Self::RelayInterruption => "relay_interruption",
            Self::ConcurrentGroupMutation => "concurrent_group_mutation",
            Self::ProcessLifecycle => "process_lifecycle",
            Self::StorageFaultInjection => "storage_fault_injection",
            Self::AssertionEvaluation => "assertion_evaluation",
            Self::ClientStateAssertion => "client_state_assertion",
            Self::PublicGroupStateObservation => "public_group_state_observation",
            Self::MultiGroup => "multi_group",
            Self::RetainedRelayHistory => "retained_relay_history",
            Self::RetainedRelayControl => "retained_relay_control",
            Self::RetainedRelayConfiguration => "retained_relay_configuration",
            Self::AccountDevices => "account_devices",
            Self::CiphersuiteConfiguration => "ciphersuite_configuration",
            Self::GroupReinit => "group_reinit",
        }
    }

    pub const fn is_white_box(self) -> bool {
        matches!(
            self,
            Self::WhiteBoxTransportPartition | Self::WhiteBoxStorageFaults
        )
    }
}

impl fmt::Display for SubjectCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable adapter identity and its declared executable surface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectDescriptor {
    pub adapter: String,
    pub adapter_version: String,
    pub storage_backend: String,
    pub capabilities: BTreeSet<SubjectCapability>,
}

impl SubjectDescriptor {
    pub fn supports(&self, capability: SubjectCapability) -> bool {
        self.capabilities.contains(&capability)
    }
}

/// Adapter-level failure with a normalized code suitable for expectations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectFailureCategory {
    ExpectedRefusal,
    Protocol,
    Resource,
    #[default]
    Environment,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectError {
    pub code: String,
    pub message: String,
    pub category: SubjectFailureCategory,
}

impl SubjectError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            category: SubjectFailureCategory::Environment,
        }
    }

    pub fn classified(
        category: SubjectFailureCategory,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            category,
        }
    }

    pub(crate) fn unsupported(capability: SubjectCapability) -> Self {
        Self::new(
            "unsupported_capability",
            format!("subject does not support {capability}"),
        )
    }
}

impl fmt::Display for SubjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SubjectError {}

pub struct SubjectCreateGroup<'a> {
    pub action_id: &'a str,
    pub creator: &'a str,
    pub name: &'a str,
    pub invitees: &'a [String],
    pub required_features: &'a [String],
    pub initial_admins: &'a [String],
    pub pending: &'a str,
}

pub struct SubjectInviteMembers<'a> {
    pub action_id: &'a str,
    pub inviter: &'a str,
    pub invitees: &'a [String],
    pub pending: &'a str,
}

pub struct SubjectRemoveMembers<'a> {
    pub action_id: &'a str,
    pub remover: &'a str,
    pub members: &'a [String],
    pub pending: &'a str,
}

pub struct SubjectSelfUpdate<'a> {
    pub action_id: &'a str,
    pub client: &'a str,
    pub pending: &'a str,
}

pub struct SubjectUpdateGroupData<'a> {
    pub action_id: &'a str,
    pub client: &'a str,
    pub name: Option<&'a str>,
    pub description: Option<&'a str>,
    pub pending: &'a str,
}

/// Stage the Commit that makes the group require
/// `marmot.group.account-devices.v1`.
#[derive(Clone, Copy, Debug)]
pub struct SubjectRequireAccountDevices<'a> {
    /// Unset for an expected refusal, which produces no protocol input.
    pub action_id: Option<&'a str>,
    pub client: &'a str,
    pub pending: Option<&'a str>,
}

/// Stage a same-account Commit in which `client` removes the leaves of
/// `devices`, other devices of its own account, by value.
pub struct SubjectRemoveOwnAccountDevices<'a> {
    pub action_id: &'a str,
    pub client: &'a str,
    pub devices: &'a [String],
    pub pending: &'a str,
}

/// Reconfigure per-client ciphersuite and PQ/0x8010/0x8011/0x8014 capabilities
/// and restart the client so later KeyPackages and groups adopt them.
pub struct SubjectConfigureClientCapabilities<'a> {
    pub client: &'a str,
    pub ciphersuite: Option<u16>,
    pub supported_ciphersuites: Option<&'a [u16]>,
    pub reinit_supported: Option<bool>,
    pub welcome_wrap_key_supported: Option<bool>,
    pub account_identity_proof_v3_supported: Option<bool>,
}

/// Exchange `kind 462` / `kind 463` ReInit KeyPackage offers for `target_ciphersuite`.
pub struct SubjectExchangeReinitOffers<'a> {
    pub action_id: &'a str,
    pub requester: &'a str,
    pub target_ciphersuite: u16,
    pub peers: &'a [String],
}

/// Stage the Phase-1 `ReInit` Commit on the active group.
pub struct SubjectPrepareReinitCommit<'a> {
    pub action_id: &'a str,
    pub initiator: &'a str,
    pub target_ciphersuite: u16,
    pub pending: &'a str,
}

/// Complete Phase-2 `ReInit` (`G_new` creation + Welcome publication/join).
pub struct SubjectCompleteReinit<'a> {
    pub action_id: &'a str,
    pub initiator: &'a str,
    pub inline_ratchet_tree: bool,
    pub peers: &'a [String],
}

pub struct SubjectUpdateAdminPolicy<'a> {
    /// Stable input id for operations expected to produce protocol input.
    /// Expected validation failures leave this unset because no input should
    /// be produced or entered into the scenario-input ledger.
    pub action_id: Option<&'a str>,
    pub client: &'a str,
    pub admins: &'a [String],
    pub pending: Option<&'a str>,
}

pub struct SubjectSendApplication<'a> {
    pub action_id: &'a str,
    pub sender: &'a str,
    pub payload: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectOutboundKind {
    GroupMessage,
    Welcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectOutboundOutcome {
    Accepted,
    ReachedNoEndpoint,
}

/// One transport-ready artifact emitted by a subject participant.
///
/// `outbound_id` is an adapter-owned opaque acknowledgement handle. The
/// transport message is intentionally preserved as a cross-boundary value so
/// retained-relay and process adapters can publish the exact bytes without
/// gaining access to engine or harness storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectOutboundArtifact {
    pub outbound_id: String,
    pub client: String,
    /// Stable scenario publication label, when the emission belongs to a
    /// scenario-requested staged state transition. Engine-generated outbound
    /// work intentionally leaves this unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication: Option<String>,
    pub kind: SubjectOutboundKind,
    pub message: TransportMessage,
    pub state_confirmation_required: bool,
    pub regenerated_queued_intent: bool,
}

/// Normal convergence operations available to a scenario executor.
///
/// Default methods fail closed. A partial adapter can therefore declare only
/// the capabilities it truly supports; preflight rejects the scenario before
/// any method is invoked.
#[async_trait]
pub trait ConvergenceSubject: Send {
    fn descriptor(&self) -> SubjectDescriptor;

    /// Local execution receipt; it is not part of the protocol oracle.
    fn execution_layout(&self) -> Option<serde_json::Value> {
        None
    }

    fn database_bytes(&self) -> Option<u64> {
        None
    }

    fn replay_probe_count(&self) -> Option<u64> {
        None
    }

    fn engine_metrics(&self) -> Option<EngineMetricsSnapshot> {
        None
    }

    /// Every stored group, across every open client, whose committed roster
    /// disagrees with its stored committed membership (mdk#3273 B), each
    /// prefixed with its client label and naming no ids. Subjects without
    /// engine storage report none.
    fn committed_roster_divergences(&self) -> Result<Vec<String>, SubjectError> {
        Ok(Vec::new())
    }

    fn select_scenario_group(
        &mut self,
        _group: &str,
        _allow_create: bool,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::MultiGroup))
    }

    async fn create_group(&mut self, _action: SubjectCreateGroup<'_>) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupMutation))
    }

    async fn invite_members(
        &mut self,
        _action: SubjectInviteMembers<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupMutation))
    }

    async fn update_group_data(
        &mut self,
        _action: SubjectUpdateGroupData<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupMutation))
    }

    async fn remove_members(
        &mut self,
        _action: SubjectRemoveMembers<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupMutation))
    }

    async fn self_update(&mut self, _action: SubjectSelfUpdate<'_>) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupMutation))
    }

    async fn update_admin_policy(
        &mut self,
        _action: SubjectUpdateAdminPolicy<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupMutation))
    }

    /// Restart `client` on a build that does or does not advertise
    /// `marmot.group.account-devices.v1`.
    fn set_account_devices_support(
        &mut self,
        _client: &str,
        _supported: bool,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::AccountDevices))
    }

    async fn require_account_devices(
        &mut self,
        _action: SubjectRequireAccountDevices<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::AccountDevices))
    }

    async fn remove_own_account_devices(
        &mut self,
        _action: SubjectRemoveOwnAccountDevices<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::AccountDevices))
    }

    fn configure_client_capabilities(
        &mut self,
        _action: SubjectConfigureClientCapabilities<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::CiphersuiteConfiguration,
        ))
    }

    async fn exchange_reinit_offers(
        &mut self,
        _action: SubjectExchangeReinitOffers<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupReinit))
    }

    async fn prepare_reinit_commit(
        &mut self,
        _action: SubjectPrepareReinitCommit<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupReinit))
    }

    async fn complete_reinit(
        &mut self,
        _action: SubjectCompleteReinit<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupReinit))
    }

    async fn send_application(
        &mut self,
        _action: SubjectSendApplication<'_>,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::ApplicationMessaging,
        ))
    }

    async fn leave(&mut self, _action_id: &str, _client: &str) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::GroupMutation))
    }

    fn deliver_all(&mut self) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::TransportDelivery,
        ))
    }

    async fn tick(&mut self, _clients: &[String]) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::TransportDelivery,
        ))
    }

    /// Real app adapters pace eventual assertions against wall time. Engine
    /// subjects keep deterministic tick-count semantics by default.
    fn uses_wall_clock_assertions(&self) -> bool {
        false
    }

    /// Select controlled virtual-time behavior without advancing either clock
    /// domain. This makes the clock-mode transition explicit for adapters.
    fn activate_virtual_time(&mut self) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::VirtualTime))
    }

    /// Advance the subject's paired convergence clock without waking a
    /// participant runtime. A later `tick` selects which participants observe
    /// the elapsed deadline.
    async fn advance_time(&mut self, _delta_ms: u64) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::VirtualTime))
    }

    /// Return whether an adapter already published and accepted a named
    /// scenario action through its production-shaped command surface. Engine
    /// subjects return `false` and expose transport-ready artifacts for an
    /// explicit acknowledgement; auto-publishing app adapters override this
    /// so the same canonical IR can retain its publication checkpoint.
    fn scenario_publication_already_accepted(&self, _client: &str, _publication: &str) -> bool {
        false
    }

    fn poll_outbound(
        &mut self,
        _client: &str,
    ) -> Result<Vec<SubjectOutboundArtifact>, SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::OutboundPublication,
        ))
    }

    async fn acknowledge_outbound(
        &mut self,
        _client: &str,
        _outbound_id: &str,
        _outcome: SubjectOutboundOutcome,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::OutboundPublication,
        ))
    }

    fn structural_progress(&mut self) -> Result<SubjectProgressSnapshot, SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::StructuralProgress,
        ))
    }

    fn observe(&mut self, _clients: &[String]) -> Result<Vec<ClientObservation>, SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::EventObservation,
        ))
    }

    fn observe_exact(
        &mut self,
        _clients: &[String],
    ) -> Result<Vec<ClientObservation>, SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::ExactConformanceObservation,
        ))
    }

    async fn probe_bidirectional_decryptability(
        &mut self,
        _clients: &[String],
        _step_index: usize,
    ) -> Result<BidirectionalDecryptabilityObservation, SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::ActiveDecryptabilityProbe,
        ))
    }

    fn observe_admin_policy(
        &self,
        _clients: &[String],
    ) -> Result<Vec<ScenarioAdminPolicyObservation>, SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::AdminPolicyObservation,
        ))
    }

    fn observe_group_ciphersuite(
        &self,
        _clients: &[String],
    ) -> Result<Vec<ScenarioGroupCiphersuiteObservation>, SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::CiphersuiteConfiguration,
        ))
    }

    fn evaluate_predicate(
        &mut self,
        _predicate: &crate::ScenarioPredicateV2,
    ) -> Result<crate::ScenarioPredicateObservationV2, SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::AssertionEvaluation,
        ))
    }

    fn sync_relay_history(
        &mut self,
        _clients: &[String],
        _mode: &crate::ScenarioRelaySyncModeV2,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::RetainedRelayHistory,
        ))
    }

    fn configure_relay(
        &mut self,
        _relay: &str,
        _order: crate::ScenarioRelayOrderV2,
        _duplicate_copies: usize,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::RetainedRelayConfiguration,
        ))
    }

    fn set_relay_event_visibility(
        &mut self,
        _relay: &str,
        _selector: &crate::ScenarioMessageSelectorV2,
        _clients: &[String],
        _visible: bool,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::RetainedRelayControl,
        ))
    }

    fn reconcile_relay_histories(&mut self, _relays: &[String]) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::RetainedRelayControl,
        ))
    }

    fn relay_sync_observations(&self) -> Vec<crate::RelaySyncObservationV2> {
        Vec::new()
    }

    fn clear_events(&mut self, _clients: &[String]) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::EventObservation,
        ))
    }

    fn restart(&mut self, _client: &str) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(SubjectCapability::CrashReopen))
    }

    fn set_client_online(&mut self, _client: &str, _online: bool) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::ParticipantConnectivity,
        ))
    }

    async fn interrupt_relay(
        &mut self,
        _action_id: &str,
        _relay: &str,
        _outage_ms: u64,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::RelayInterruption,
        ))
    }

    async fn race_invite_profile(
        &mut self,
        _action_id: &str,
        _actors: &[String],
        _invitee: &str,
        _name: &str,
        _restart_at_offer: bool,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::ConcurrentGroupMutation,
        ))
    }

    async fn race_group_profiles(
        &mut self,
        _action_id: &str,
        _updates: &[crate::ScenarioProfileUpdate],
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::ConcurrentGroupMutation,
        ))
    }

    /// Append-only evidence for this subject's lifetime. Each report includes
    /// only observations appended during its own execution.
    fn stimulus_observations(&self) -> Vec<crate::ScenarioStimulusObservation> {
        Vec::new()
    }

    fn crash_process(&mut self, _process: &str) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::ProcessLifecycle,
        ))
    }

    fn restart_process(&mut self, _process: &str) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::ProcessLifecycle,
        ))
    }

    fn inject_storage_fault(
        &mut self,
        _fault: &crate::ScenarioStorageFaultV2,
    ) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::StorageFaultInjection,
        ))
    }

    fn clear_storage_fault(&mut self, _target: &str) -> Result<(), SubjectError> {
        Err(SubjectError::unsupported(
            SubjectCapability::StorageFaultInjection,
        ))
    }

    fn fault_injection(&mut self) -> Option<&mut dyn ConvergenceFaultSubject> {
        None
    }
}

/// Explicit harness-only transport mutation. Normal subjects need not expose it.
pub trait ConvergenceFaultSubject {
    fn set_partition(&mut self, allow: &[String]) -> Result<(), SubjectError>;
    fn clear_partition(&mut self) -> Result<(), SubjectError>;
    fn omit_message(
        &mut self,
        selector: &crate::ScenarioMessageSelectorV2,
    ) -> Result<(), SubjectError>;
    fn duplicate_message(
        &mut self,
        selector: &crate::ScenarioMessageSelectorV2,
    ) -> Result<(), SubjectError>;
    fn withhold_message(
        &mut self,
        selector: &crate::ScenarioMessageSelectorV2,
        label: &str,
    ) -> Result<(), SubjectError>;
    fn release_withheld(&mut self, label: &str) -> Result<(), SubjectError>;
    fn reorder_messages(
        &mut self,
        order: &[crate::ScenarioMessageSelectorV2],
    ) -> Result<(), SubjectError>;
}

/// Complete capability set used by a scenario step. Most operations need one
/// capability; fixed-point settling composes progress, time, delivery, and
/// optionally outbound acknowledgement without moving policy into the subject.
pub fn required_capabilities(step: &ScenarioStep) -> Vec<SubjectCapability> {
    if let ScenarioStep::InGroup { action, .. } = step {
        let mut capabilities = required_capabilities(action);
        capabilities.push(SubjectCapability::MultiGroup);
        capabilities.sort();
        capabilities.dedup();
        return capabilities;
    }
    if matches!(step, ScenarioStep::Barrier { .. }) {
        return Vec::new();
    }
    if let ScenarioStep::Assert { assertion } = step {
        let predicate = match assertion {
            crate::ScenarioAssertionV2::Exactly { predicate }
            | crate::ScenarioAssertionV2::Eventually { predicate, .. }
            | crate::ScenarioAssertionV2::Within { predicate, .. }
            | crate::ScenarioAssertionV2::Never { predicate, .. } => Some(predicate),
            crate::ScenarioAssertionV2::Resource { .. } => None,
        };
        let evaluation = if matches!(
            assertion,
            crate::ScenarioAssertionV2::Exactly {
                predicate: crate::ScenarioPredicateV2::ClientState { .. }
            } | crate::ScenarioAssertionV2::Eventually {
                predicate: crate::ScenarioPredicateV2::ClientState { .. },
                ..
            }
        ) {
            SubjectCapability::ClientStateAssertion
        } else {
            SubjectCapability::AssertionEvaluation
        };
        let mut capabilities = match assertion {
            crate::ScenarioAssertionV2::Exactly { .. } => {
                vec![evaluation]
            }
            crate::ScenarioAssertionV2::Eventually { .. } => {
                vec![evaluation, SubjectCapability::TransportDelivery]
            }
            crate::ScenarioAssertionV2::Within { .. }
            | crate::ScenarioAssertionV2::Never { .. } => vec![
                SubjectCapability::AssertionEvaluation,
                SubjectCapability::TransportDelivery,
                SubjectCapability::VirtualTime,
            ],
            crate::ScenarioAssertionV2::Resource { .. } => {
                vec![SubjectCapability::StructuralProgress]
            }
        };
        if matches!(
            predicate,
            Some(
                crate::ScenarioPredicateV2::ClientsExactlyEquivalent { .. }
                    | crate::ScenarioPredicateV2::NoPendingWork { .. }
            )
        ) {
            capabilities.push(SubjectCapability::ExactConformanceObservation);
        }
        if matches!(
            predicate,
            Some(
                crate::ScenarioPredicateV2::PublicGroupState { .. }
                    | crate::ScenarioPredicateV2::PublicPayloadMultiset { .. }
            )
        ) {
            capabilities.push(SubjectCapability::PublicGroupStateObservation);
        }
        return capabilities;
    }
    if matches!(step, ScenarioStep::RaceInviteProfile { .. }) {
        return vec![
            SubjectCapability::ConcurrentGroupMutation,
            SubjectCapability::GroupMutation,
            SubjectCapability::OutboundPublication,
            SubjectCapability::EventObservation,
            SubjectCapability::CrashReopen,
            SubjectCapability::TransportDelivery,
            SubjectCapability::PublicGroupStateObservation,
        ];
    }
    if let ScenarioStep::AwaitQuiescence { policy } = step {
        let mut capabilities = vec![
            SubjectCapability::StructuralProgress,
            SubjectCapability::VirtualTime,
            SubjectCapability::TransportDelivery,
        ];
        if policy.outbound == crate::QuiescenceOutboundPolicy::AcceptAll {
            capabilities.push(SubjectCapability::OutboundPublication);
        }
        capabilities
    } else if matches!(step, ScenarioStep::SetAccountDevicesSupport { .. }) {
        vec![
            SubjectCapability::AccountDevices,
            SubjectCapability::CrashReopen,
        ]
    } else if matches!(step, ScenarioStep::ConfigureClientCapabilities { .. }) {
        vec![
            SubjectCapability::CiphersuiteConfiguration,
            SubjectCapability::CrashReopen,
        ]
    } else if matches!(
        step,
        ScenarioStep::ExchangeReinitOffers { .. }
            | ScenarioStep::PrepareReinitCommit { .. }
            | ScenarioStep::CompleteReinit { .. }
    ) {
        vec![
            SubjectCapability::GroupReinit,
            SubjectCapability::GroupMutation,
        ]
    } else if matches!(
        step,
        ScenarioStep::RequireAccountDevices { .. }
            | ScenarioStep::ExpectRequireAccountDevicesError { .. }
            | ScenarioStep::RemoveOwnAccountDevices { .. }
    ) {
        vec![
            SubjectCapability::AccountDevices,
            SubjectCapability::GroupMutation,
        ]
    } else if matches!(step, ScenarioStep::ExpectTickError { .. }) {
        vec![
            SubjectCapability::TransportDelivery,
            SubjectCapability::ExpectedTransportErrorObservation,
        ]
    } else {
        vec![match step {
            ScenarioStep::CreateGroup { .. }
            | ScenarioStep::InviteMembers { .. }
            | ScenarioStep::ExpectInviteMembersError { .. }
            | ScenarioStep::RemoveMembers { .. }
            | ScenarioStep::SelfUpdate { .. }
            | ScenarioStep::UpdateGroupData { .. }
            | ScenarioStep::UpdateGroupProfile { .. }
            | ScenarioStep::UpdateAdminPolicy { .. }
            | ScenarioStep::ExpectUpdateAdminPolicyError { .. }
            | ScenarioStep::Leave { .. } => SubjectCapability::GroupMutation,
            ScenarioStep::ObserveGroupCiphersuite { .. } => {
                SubjectCapability::CiphersuiteConfiguration
            }
            ScenarioStep::AcknowledgeOutbound { .. } => SubjectCapability::OutboundPublication,
            ScenarioStep::SendAppMessage { .. } => SubjectCapability::ApplicationMessaging,
            ScenarioStep::DeliverAll | ScenarioStep::Tick { .. } => {
                SubjectCapability::TransportDelivery
            }
            ScenarioStep::AdvanceTime { .. } => SubjectCapability::VirtualTime,
            ScenarioStep::Observe { .. } | ScenarioStep::ClearEvents { .. } => {
                SubjectCapability::EventObservation
            }
            ScenarioStep::ObserveExact { .. } => SubjectCapability::ExactConformanceObservation,
            ScenarioStep::ProbeBidirectionalDecryptability { .. } => {
                SubjectCapability::ActiveDecryptabilityProbe
            }
            ScenarioStep::ObserveAdminPolicy { .. } => SubjectCapability::AdminPolicyObservation,
            ScenarioStep::InterruptRelay { .. } => SubjectCapability::RelayInterruption,
            ScenarioStep::RaceGroupProfiles { .. } => SubjectCapability::ConcurrentGroupMutation,
            ScenarioStep::RestartClient { .. } => SubjectCapability::CrashReopen,
            ScenarioStep::SetClientOffline { .. } | ScenarioStep::ReconnectClient { .. } => {
                SubjectCapability::ParticipantConnectivity
            }
            ScenarioStep::SyncRelayHistory { .. } => SubjectCapability::RetainedRelayHistory,
            ScenarioStep::ConfigureRelay { .. } => SubjectCapability::RetainedRelayConfiguration,
            ScenarioStep::SetRelayEventVisibility { .. }
            | ScenarioStep::ReconcileRelayHistories { .. } => {
                SubjectCapability::RetainedRelayControl
            }
            ScenarioStep::CrashProcess { .. } | ScenarioStep::RestartProcess { .. } => {
                SubjectCapability::ProcessLifecycle
            }
            ScenarioStep::InjectStorageFault { .. } | ScenarioStep::ClearStorageFault { .. } => {
                SubjectCapability::StorageFaultInjection
            }
            ScenarioStep::SetPartition { .. } | ScenarioStep::ClearPartition => {
                SubjectCapability::WhiteBoxTransportPartition
            }
            ScenarioStep::OmitMessage { .. }
            | ScenarioStep::DuplicateMessage { .. }
            | ScenarioStep::WithholdMessage { .. }
            | ScenarioStep::ReleaseWithheld { .. }
            | ScenarioStep::ReorderMessages { .. } => SubjectCapability::SemanticTransportFaults,
            ScenarioStep::RaceInviteProfile { .. } => unreachable!("handled above"),
            ScenarioStep::Barrier { .. } => unreachable!("handled above"),
            ScenarioStep::Assert { .. } => unreachable!("handled above"),
            ScenarioStep::AwaitQuiescence { .. } => unreachable!("handled above"),
            ScenarioStep::ExpectTickError { .. } => unreachable!("handled above"),
            ScenarioStep::SetAccountDevicesSupport { .. }
            | ScenarioStep::RequireAccountDevices { .. }
            | ScenarioStep::ExpectRequireAccountDevicesError { .. }
            | ScenarioStep::RemoveOwnAccountDevices { .. }
            | ScenarioStep::ConfigureClientCapabilities { .. }
            | ScenarioStep::ExchangeReinitOffers { .. }
            | ScenarioStep::PrepareReinitCommit { .. }
            | ScenarioStep::CompleteReinit { .. } => {
                unreachable!("handled above")
            }
            ScenarioStep::InGroup { .. } => unreachable!("handled above"),
        }]
    }
}

/// Current in-process OpenMLS/SQLite/Nostr-peeler subject.
pub struct EngineHarnessSubject {
    descriptor: SubjectDescriptor,
    bus: TransportBus,
    clients: BTreeMap<String, HarnessClient>,
    identity_seeds: BTreeMap<String, Vec<u8>>,
    authenticated_identity_by_client: BTreeMap<String, String>,
    active_scenario_group: Option<String>,
    scenario_groups: BTreeMap<String, GroupId>,
    pending_refs: HashMap<String, EngineSubjectPendingRef>,
    client_incarnations: BTreeMap<String, u64>,
    convergence_clock: ManualConvergenceClock,
    outbound_cursors: HashMap<String, u64>,
    outbound_records: BTreeMap<u64, EngineSubjectOutboundRecord>,
    replay_capture_target_tick: Option<usize>,
    observed_recipient_ticks: usize,
    last_byte_replay: Option<EngineByteReplayV1>,
}

fn sqlite_database_files(path: &std::path::Path) -> [std::path::PathBuf; 3] {
    let sidecar = |suffix: &str| {
        let mut value = path.as_os_str().to_os_string();
        value.push(suffix);
        std::path::PathBuf::from(value)
    };
    [path.to_path_buf(), sidecar("-wal"), sidecar("-shm")]
}

#[derive(Clone)]
struct EngineSubjectPendingRef {
    client: String,
    client_incarnation: u64,
    pending: PendingStateRef,
}

#[derive(Clone)]
struct EngineSubjectOutboundRecord {
    artifact: SubjectOutboundArtifact,
    client_incarnation: u64,
    pending: Option<PendingStateRef>,
    queued_intent: Option<(GroupId, MessageId)>,
    resolution: Option<SubjectOutboundOutcome>,
}

struct PendingByteReplay {
    client_label: String,
    identity_seed: Vec<u8>,
    protocol_profile: ProtocolProfile,
    group_id: Vec<u8>,
    sensitive_checkpoint: Vec<u8>,
    captured_deliveries: Vec<TransportMessage>,
    checkpoint_monotonic_ms: u64,
    checkpoint_wall_ms: u64,
    virtual_time_tick_enabled: bool,
}

impl EngineHarnessSubject {
    pub fn new(
        clients: &[String],
        protocol_profile: ProtocolProfile,
        storage_mode: HarnessStorageMode,
    ) -> Result<Self, SubjectError> {
        Self::new_with_topology(
            clients,
            &crate::ScenarioTopologyV2::default(),
            protocol_profile,
            storage_mode,
        )
    }

    /// Construct clients from the resolved account/device topology. Devices
    /// mapped to one account deliberately share the credential/account seed
    /// while retaining separate engine/storage instances and MLS leaf keys.
    pub fn new_with_topology(
        clients: &[String],
        topology: &crate::ScenarioTopologyV2,
        protocol_profile: ProtocolProfile,
        storage_mode: HarnessStorageMode,
    ) -> Result<Self, SubjectError> {
        Self::new_with_topology_and_witness_mode(
            clients,
            topology,
            protocol_profile,
            storage_mode,
            false,
            None,
            None,
        )
    }

    /// Build the same full engine harness while disabling only app-message
    /// witness admission. This is an A/B campaign seam, not a wire-policy mode.
    #[cfg(feature = "test-policy-overrides")]
    pub fn new_without_app_witnesses_for_tests(
        clients: &[String],
        topology: &crate::ScenarioTopologyV2,
        protocol_profile: ProtocolProfile,
        storage_mode: HarnessStorageMode,
    ) -> Result<Self, SubjectError> {
        Self::new_with_topology_and_witness_mode(
            clients,
            topology,
            protocol_profile,
            storage_mode,
            true,
            None,
            None,
        )
    }

    /// Build a resource-policy campaign subject with explicit deferred-peel
    /// row and byte budgets. This seam is absent from production builds.
    #[cfg(feature = "test-policy-overrides")]
    pub fn new_with_deferred_peel_limits_for_tests(
        clients: &[String],
        topology: &crate::ScenarioTopologyV2,
        protocol_profile: ProtocolProfile,
        storage_mode: HarnessStorageMode,
        rows_per_group: usize,
        bytes_per_group: usize,
        bytes_per_account: usize,
    ) -> Result<Self, SubjectError> {
        Self::new_with_topology_and_witness_mode(
            clients,
            topology,
            protocol_profile,
            storage_mode,
            false,
            Some((rows_per_group, bytes_per_group, bytes_per_account)),
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_with_welcome_wrap_refusal(
        clients: &[String],
        protocol_profile: ProtocolProfile,
        storage_mode: HarnessStorageMode,
        refuse_welcome_wrap: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<Self, SubjectError> {
        Self::new_with_topology_and_witness_mode(
            clients,
            &crate::ScenarioTopologyV2::default(),
            protocol_profile,
            storage_mode,
            false,
            None,
            Some(refuse_welcome_wrap),
        )
    }

    fn new_with_topology_and_witness_mode(
        clients: &[String],
        topology: &crate::ScenarioTopologyV2,
        protocol_profile: ProtocolProfile,
        storage_mode: HarnessStorageMode,
        disable_app_witnesses_for_tests: bool,
        deferred_peel_limits_override: Option<(usize, usize, usize)>,
        welcome_wrap_refusal: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<Self, SubjectError> {
        let bus = TransportBus::ordered();
        let convergence_clock = ManualConvergenceClock::new(0, 0);
        // Resolving an old client-only scenario makes its deployment topology
        // explicit in reports, but it must not change the scenario's existing
        // member identities. Only an explicitly authored account mapping opts
        // into account-scoped credentials (and therefore shared credentials
        // for multiple devices of one account).
        let explicit_account_topology = !topology.is_empty();
        let resolved = topology
            .resolve_for_clients(clients)
            .map_err(|error| SubjectError::new(error.kind, error.message))?;
        let account_by_device = resolved
            .devices
            .iter()
            .map(|device| (device.client.as_str(), device.account.as_str()))
            .collect::<HashMap<_, _>>();
        let mut attached = BTreeMap::new();
        let mut identity_seeds = BTreeMap::new();
        let mut authenticated_identity_by_client = BTreeMap::new();
        for label in clients {
            if attached.contains_key(label) {
                return Err(SubjectError::new(
                    "duplicate_client",
                    format!("duplicate client label {label}"),
                ));
            }
            let identity_label = if explicit_account_topology {
                account_by_device
                    .get(label.as_str())
                    .copied()
                    .unwrap_or(label.as_str())
            } else {
                label.as_str()
            };
            let identity_seed = pad32(identity_label.as_bytes());
            let builder = ClientBuilder::new(identity_seed.clone())
                .registry(engine_harness_feature_registry())
                .protocol_profile(protocol_profile)
                .storage_mode(storage_mode)
                .convergence_clock(Arc::new(convergence_clock.clone()));
            #[cfg(test)]
            let builder = if let Some(flag) = welcome_wrap_refusal.clone() {
                builder.welcome_wrap_refusal(flag)
            } else {
                builder
            };
            #[cfg(not(test))]
            let _ = &welcome_wrap_refusal;
            #[cfg(feature = "test-policy-overrides")]
            let builder = if disable_app_witnesses_for_tests {
                builder.without_app_witnesses_for_tests()
            } else {
                builder
            };
            #[cfg(feature = "test-policy-overrides")]
            let builder =
                if let Some((rows, group_bytes, account_bytes)) = deferred_peel_limits_override {
                    builder.deferred_peel_limits_for_tests(rows, group_bytes, account_bytes)
                } else {
                    builder
                };
            #[cfg(not(feature = "test-policy-overrides"))]
            let _ = (
                disable_app_witnesses_for_tests,
                deferred_peel_limits_override,
            );
            let client = builder.attach(&bus);
            attached.insert(label.clone(), client);
            identity_seeds.insert(label.clone(), identity_seed);
            authenticated_identity_by_client.insert(label.clone(), identity_label.to_owned());
        }
        let capabilities = BTreeSet::from([
            SubjectCapability::GroupMutation,
            SubjectCapability::ApplicationMessaging,
            SubjectCapability::TransportDelivery,
            SubjectCapability::ExpectedTransportErrorObservation,
            SubjectCapability::EventObservation,
            SubjectCapability::ExactConformanceObservation,
            SubjectCapability::ActiveDecryptabilityProbe,
            SubjectCapability::AdminPolicyObservation,
            SubjectCapability::CrashReopen,
            SubjectCapability::VirtualTime,
            SubjectCapability::OutboundPublication,
            SubjectCapability::StructuralProgress,
            SubjectCapability::WhiteBoxTransportPartition,
            SubjectCapability::SemanticTransportFaults,
            SubjectCapability::AssertionEvaluation,
            SubjectCapability::ClientStateAssertion,
            SubjectCapability::MultiGroup,
            SubjectCapability::AccountDevices,
            SubjectCapability::CiphersuiteConfiguration,
            SubjectCapability::GroupReinit,
        ]);
        Ok(Self {
            descriptor: SubjectDescriptor {
                adapter: if disable_app_witnesses_for_tests {
                    "mdk-engine-harness-witness-disabled".into()
                } else {
                    "mdk-engine-harness".into()
                },
                adapter_version: env!("CARGO_PKG_VERSION").into(),
                storage_backend: storage_mode.report_label().into(),
                capabilities,
            },
            bus,
            clients: attached,
            identity_seeds,
            authenticated_identity_by_client,
            active_scenario_group: None,
            scenario_groups: BTreeMap::new(),
            pending_refs: HashMap::new(),
            client_incarnations: clients.iter().map(|client| (client.clone(), 0)).collect(),
            convergence_clock,
            outbound_cursors: HashMap::new(),
            outbound_records: BTreeMap::new(),
            replay_capture_target_tick: None,
            observed_recipient_ticks: 0,
            last_byte_replay: None,
        })
    }

    fn client(&self, label: &str) -> Result<&HarnessClient, SubjectError> {
        self.clients
            .get(label)
            .ok_or_else(|| SubjectError::new("unknown_client", format!("unknown client {label}")))
    }

    /// Selects the recipient ledger entry authenticated as the expected probe
    /// sender, then normalizes that verified account identity to the scenario
    /// client label used by decryptability edges. Exact observations retain the
    /// ledger's source identity instead.
    fn attributed_probe_ledger(
        &self,
        expected_sender: &str,
        logical_id: &Option<String>,
        entries: &[ScenarioInputLedgerEntry],
    ) -> Option<ScenarioInputLedgerEntry> {
        let authenticated_identity = self.authenticated_identity_by_client.get(expected_sender)?;
        let mut entry = entries
            .iter()
            .find(|entry| {
                entry.logical_id.as_ref() == logical_id.as_ref()
                    && entry.sender == authenticated_identity.as_str()
            })?
            .clone();
        entry.sender = expected_sender.to_owned();
        Some(entry)
    }

    /// Bounded tail of exact transport artifacts emitted during this subject
    /// run, plus totals that make truncation explicit.
    pub fn captured_transport_window(&self) -> CapturedTransportWindowV1 {
        let capture = self.bus.captured_outbound_window();
        let labels_by_bus_id = self
            .clients
            .iter()
            .map(|(label, client)| (client.bus_id, label))
            .collect::<HashMap<_, _>>();
        let artifacts = capture
            .emissions
            .into_iter()
            .filter_map(|(sender, emission)| {
                Some(CapturedTransportArtifactV1 {
                    sequence: emission.sequence,
                    sender: labels_by_bus_id.get(&sender)?.to_string(),
                    message: emission.msg,
                })
            })
            .collect();
        CapturedTransportWindowV1 {
            artifacts,
            observed_objects: capture.observed_objects,
            observed_json_bytes: capture.observed_json_bytes,
        }
    }

    pub fn captured_transport_artifacts(&self) -> Vec<CapturedTransportArtifactV1> {
        self.captured_transport_window().artifacts
    }

    pub fn byte_replay_capture(&self) -> Option<EngineByteReplayV1> {
        self.last_byte_replay.clone()
    }

    pub(crate) fn discard_packet_bus_artifact(&self, message_id: MessageId) -> usize {
        self.bus.discard_queued_messages(&[message_id])
    }

    pub(crate) fn inject_transport_for_client(
        &self,
        client: &str,
        message: TransportMessage,
    ) -> Result<(), SubjectError> {
        self.bus.inject(self.client(client)?.bus_id, message);
        Ok(())
    }

    /// Capture one explicitly selected recipient tick. Campaign callers choose
    /// the final planned tick so checkpoint export is paid at most once rather
    /// than once per client on every tick step.
    pub fn capture_failure_replay_at_tick(&mut self, recipient_tick: usize) {
        self.replay_capture_target_tick = Some(recipient_tick);
    }

    fn prepare_byte_replay(&self, label: &str) -> Option<PendingByteReplay> {
        let client = self.clients.get(label)?;
        let group_id = client.replay_group_id()?.clone();
        let sensitive_checkpoint = client
            .export_conformance_replay_checkpoint(&group_id)
            .ok()?;
        if sensitive_checkpoint.len() > crate::MAX_CAPTURED_REPLAY_CHECKPOINT_BYTES {
            return None;
        }
        let captured_deliveries = self.bus.mailbox_snapshot(client.bus_id);
        let captured_delivery_bytes = captured_deliveries
            .iter()
            .map(|message| serde_json::to_vec(message).map_or(0, |bytes| bytes.len() as u64))
            .sum::<u64>();
        if captured_deliveries.len() > crate::MAX_CAPTURED_TRANSPORT_OBJECTS
            || captured_delivery_bytes > crate::MAX_CAPTURED_TRANSPORT_JSON_BYTES
        {
            return None;
        }
        let now = self.convergence_clock.now();
        Some(PendingByteReplay {
            client_label: label.to_owned(),
            identity_seed: self.identity_seeds.get(label)?.clone(),
            protocol_profile: client.replay_protocol_profile(),
            group_id: group_id.as_slice().to_vec(),
            sensitive_checkpoint,
            captured_deliveries,
            checkpoint_monotonic_ms: now.monotonic_ms,
            checkpoint_wall_ms: now.wall_ms,
            virtual_time_tick_enabled: client.replay_uses_virtual_time(),
        })
    }

    fn complete_byte_replay(
        &self,
        pending: PendingByteReplay,
        outcomes: &[Result<cgka_traits::ingest::IngestOutcome, EngineError>],
    ) -> Option<EngineByteReplayV1> {
        let client = self.clients.get(&pending.client_label)?;
        let canonical_state = client.try_canonical_state_snapshot().ok()?;
        let normalized_state_digest = crate::digest_json(&canonical_state).ok()?;
        let (classification, failure_kind) = outcomes
            .iter()
            .find_map(|outcome| outcome.as_ref().err())
            .map_or(
                (
                    crate::TerminalOutcomeClassification::Converged,
                    "campaign_tick_replay".to_string(),
                ),
                |error| {
                    let (category, code) = classify_engine_error(error);
                    (
                        crate::failure_capsule::terminal_classification(category),
                        format!("scenario_step_failed:{code}"),
                    )
                },
            );
        let expected_fingerprint = crate::build_fingerprint(
            classification,
            Some("campaign_tick".into()),
            failure_kind,
            normalized_state_digest,
        );
        Some(EngineByteReplayV1 {
            client_label: pending.client_label,
            identity_seed: pending.identity_seed,
            protocol_profile: pending.protocol_profile,
            group_id: pending.group_id,
            sensitive_checkpoint: pending.sensitive_checkpoint,
            captured_deliveries: pending.captured_deliveries,
            checkpoint_monotonic_ms: pending.checkpoint_monotonic_ms,
            checkpoint_wall_ms: pending.checkpoint_wall_ms,
            virtual_time_tick_enabled: pending.virtual_time_tick_enabled,
            expected_fingerprint,
        })
    }

    fn client_mut(&mut self, label: &str) -> Result<&mut HarnessClient, SubjectError> {
        self.clients
            .get_mut(label)
            .ok_or_else(|| SubjectError::new("unknown_client", format!("unknown client {label}")))
    }

    fn semantic_queue_index(
        &mut self,
        selector: &crate::ScenarioMessageSelectorV2,
    ) -> Result<usize, SubjectError> {
        if !selector.is_semantic() {
            return Err(SubjectError::new(
                "empty_message_selector",
                "message selector must constrain action, publication, sender, or class",
            ));
        }
        if selector.publication.is_some() {
            let clients = self.clients.keys().cloned().collect::<Vec<_>>();
            for client in clients {
                self.sync_client_outbound(&client)?;
            }
        }
        let sender = selector
            .sender
            .as_deref()
            .map(|sender| self.client(sender).map(|client| client.bus_id))
            .transpose()?;
        let publication_ids = selector.publication.as_ref().map(|publication| {
            self.outbound_records
                .values()
                .filter(|record| record.artifact.publication.as_ref() == Some(publication))
                .map(|record| record.artifact.message.id.clone())
                .collect::<HashSet<_>>()
        });
        if selector.publication.is_some() && publication_ids.as_ref().is_some_and(HashSet::is_empty)
        {
            return Err(SubjectError::new(
                "unknown_publication_selector",
                format!(
                    "no emitted transport artifacts match publication {:?}",
                    selector.publication
                ),
            ));
        }
        self.bus
            .semantic_queue_index(selector, sender, publication_ids.as_ref())
            .ok_or_else(|| {
                SubjectError::new(
                    "message_selector_no_match",
                    format!("no queued transport object matches {selector:?}"),
                )
            })
    }

    async fn fresh_key_packages_for_ciphersuite(
        &mut self,
        labels: &[String],
        ciphersuite: Ciphersuite,
    ) -> Result<Vec<KeyPackage>, SubjectError> {
        let mut key_packages = Vec::with_capacity(labels.len());
        for label in labels {
            key_packages.push(
                self.client_mut(label)?
                    .try_fresh_key_package_for_ciphersuite(ciphersuite)
                    .await
                    .map_err(subject_engine_error)?,
            );
        }
        Ok(key_packages)
    }

    pub(crate) fn send_reinit_request_for_client(
        &mut self,
        requester: &str,
        target_ciphersuite: u16,
    ) -> Result<(), SubjectError> {
        let suite = parse_ciphersuite_id(target_ciphersuite)?;
        self.client_mut(requester)?
            .try_send_reinit_key_package_request(suite)
            .map_err(subject_engine_error)
    }

    pub(crate) fn respond_to_reinit_requests_for_client(
        &mut self,
        client: &str,
    ) -> Result<usize, SubjectError> {
        self.client_mut(client)?
            .try_respond_to_reinit_requests()
            .map_err(subject_engine_error)
    }

    pub(crate) async fn complete_reinit_phase2_and_publish(
        &mut self,
        initiator: &str,
        inline_ratchet_tree: bool,
    ) -> Result<cgka_engine::reinit::ReInitPhase2Output, SubjectError> {
        let old_gid = self
            .client(initiator)?
            .replay_group_id()
            .cloned()
            .ok_or_else(|| {
                SubjectError::new("missing_group", "must create or join a group first")
            })?;
        let phase2 = self
            .client_mut(initiator)?
            .complete_reinit_phase2(&old_gid, inline_ratchet_tree)
            .map_err(subject_engine_error)?;
        self.client_mut(initiator)?
            .publish_reinit_welcomes(&phase2)
            .await
            .map_err(subject_engine_error)?;
        self.client_mut(initiator)?
            .select_default_group(phase2.new_group_id.clone());
        if let Some(group) = &self.active_scenario_group {
            self.scenario_groups
                .insert(group.clone(), phase2.new_group_id.clone());
        }
        Ok(phase2)
    }

    pub(crate) async fn tick_client_with_ratchet_tree(
        &mut self,
        client: &str,
        ratchet_tree: Option<&[u8]>,
    ) -> Result<(), SubjectError> {
        let outcomes = self
            .client_mut(client)?
            .tick_ingest_only_with_ratchet_tree(ratchet_tree)
            .await;
        ensure_tick_succeeded(outcomes)
    }

    fn member_ids(&self, labels: &[String]) -> Result<Vec<MemberId>, SubjectError> {
        labels
            .iter()
            .map(|label| self.client(label).map(HarnessClient::member_id))
            .collect()
    }

    fn insert_pending(
        &mut self,
        label: &str,
        client: &str,
        pending_ref: PendingStateRef,
    ) -> Result<(), SubjectError> {
        let client_incarnation = self.client_incarnation(client)?;
        if self
            .pending_refs
            .insert(
                label.to_string(),
                EngineSubjectPendingRef {
                    client: client.to_owned(),
                    client_incarnation,
                    pending: pending_ref,
                },
            )
            .is_some()
        {
            return Err(SubjectError::new(
                "duplicate_pending",
                format!("duplicate pending label {label}"),
            ));
        }
        Ok(())
    }

    fn client_incarnation(&self, client: &str) -> Result<u64, SubjectError> {
        self.client_incarnations
            .get(client)
            .copied()
            .ok_or_else(|| SubjectError::new("unknown_client", format!("unknown client {client}")))
    }

    fn publication_for_pending(
        &self,
        client: &str,
        client_incarnation: u64,
        pending: PendingStateRef,
    ) -> Option<String> {
        self.pending_refs.iter().find_map(|(label, candidate)| {
            (candidate.client == client
                && candidate.client_incarnation == client_incarnation
                && candidate.pending == pending)
                .then(|| label.clone())
        })
    }

    fn sync_client_outbound(&mut self, label: &str) -> Result<(), SubjectError> {
        let client_incarnation = self.client_incarnation(label)?;
        let client = self.client(label)?;
        let bus_id = client.bus_id;
        let after_sequence = self.outbound_cursors.get(label).copied();
        let emissions = self.bus.outbound_since(bus_id, after_sequence);
        if emissions.is_empty() {
            return Ok(());
        }

        for emission in emissions {
            let pending = self
                .client(label)?
                .pending_publication_for_message(&emission.msg.id);
            let publication = pending.and_then(|pending| {
                self.publication_for_pending(label, client_incarnation, pending)
            });
            let queued_intent = self
                .client(label)?
                .regenerated_queued_intent_for_message(&emission.msg.id);
            let state_confirmation_required = pending.is_some_and(|pending| {
                self.client(label)
                    .expect("validated client remains present")
                    .message_confirms_pending(pending, &emission.msg.id)
            });
            let kind = match &emission.msg.envelope {
                TransportEnvelope::GroupMessage { .. } => SubjectOutboundKind::GroupMessage,
                TransportEnvelope::Welcome { .. } => SubjectOutboundKind::Welcome,
            };
            let outbound_id = format!("outbound/{}", emission.sequence);
            self.outbound_records
                .entry(emission.sequence)
                .or_insert_with(|| EngineSubjectOutboundRecord {
                    artifact: SubjectOutboundArtifact {
                        outbound_id,
                        client: label.to_owned(),
                        publication,
                        kind,
                        message: emission.msg,
                        state_confirmation_required,
                        regenerated_queued_intent: queued_intent.is_some(),
                    },
                    client_incarnation,
                    pending,
                    queued_intent,
                    resolution: None,
                });
            self.outbound_cursors
                .insert(label.to_owned(), emission.sequence);
        }
        Ok(())
    }

    fn mark_pending_outbound(
        &mut self,
        client: &str,
        client_incarnation: u64,
        pending: PendingStateRef,
        outcome: SubjectOutboundOutcome,
    ) {
        for record in self.outbound_records.values_mut() {
            if record.artifact.client == client
                && record.client_incarnation == client_incarnation
                && record.pending == Some(pending)
                && record.resolution.is_none()
            {
                record.resolution = Some(outcome);
            }
        }
    }

    fn pending_confirmation_accepted(
        &self,
        client: &str,
        client_incarnation: u64,
        pending: PendingStateRef,
    ) -> bool {
        self.outbound_records.values().any(|candidate| {
            candidate.artifact.client == client
                && candidate.client_incarnation == client_incarnation
                && candidate.pending == Some(pending)
                && candidate.artifact.state_confirmation_required
                && candidate.resolution == Some(SubjectOutboundOutcome::Accepted)
        })
    }

    fn pending_non_confirmation_accepted(
        &self,
        client: &str,
        client_incarnation: u64,
        pending: PendingStateRef,
    ) -> bool {
        self.outbound_records.values().any(|candidate| {
            candidate.artifact.client == client
                && candidate.client_incarnation == client_incarnation
                && candidate.pending == Some(pending)
                && !candidate.artifact.state_confirmation_required
                && candidate.resolution == Some(SubjectOutboundOutcome::Accepted)
        })
    }

    pub(crate) async fn tick_observing_capacity_refusals(
        &mut self,
        clients: &[String],
        redelivery_available: bool,
    ) -> Result<BTreeMap<String, usize>, SubjectError> {
        let mut capacity_refused = BTreeMap::new();
        for label in clients {
            let recipient_tick = self.observed_recipient_ticks;
            self.observed_recipient_ticks = self.observed_recipient_ticks.saturating_add(1);
            let inbound = self.bus.mailbox_snapshot(self.client(label)?.bus_id);
            let pending_replay = (self.replay_capture_target_tick == Some(recipient_tick))
                .then(|| self.prepare_byte_replay(label))
                .flatten();
            let outcomes = self
                .client_mut(label)?
                .tick_with_transport_redelivery(redelivery_available)
                .await;
            let refused_count = inbound
                .iter()
                .zip(&outcomes)
                .filter(|(_, outcome)| {
                    matches!(
                        outcome,
                        Ok(cgka_traits::ingest::IngestOutcome::ResourceRefused {
                            resource:
                                cgka_traits::ingest::InboundResourceLimit::TransportDeferredCapacity,
                            ..
                        })
                    )
                })
                .count();
            if refused_count > 0 {
                capacity_refused.insert(label.clone(), refused_count);
            }
            if let Some(pending_replay) = pending_replay
                && let Some(replay) = self.complete_byte_replay(pending_replay, &outcomes)
            {
                self.last_byte_replay = Some(replay);
            }
            ensure_tick_succeeded(outcomes)?;
        }
        Ok(capacity_refused)
    }
}

#[async_trait]
impl ConvergenceSubject for EngineHarnessSubject {
    fn descriptor(&self) -> SubjectDescriptor {
        self.descriptor.clone()
    }

    fn database_bytes(&self) -> Option<u64> {
        let paths = self
            .clients
            .values()
            .filter_map(|client| client.database_path())
            .collect::<Vec<_>>();
        (!paths.is_empty()).then(|| {
            paths
                .into_iter()
                .flat_map(sqlite_database_files)
                .filter_map(|path| std::fs::metadata(path).ok())
                .fold(0_u64, |sum, metadata| sum.saturating_add(metadata.len()))
        })
    }

    fn replay_probe_count(&self) -> Option<u64> {
        Some(self.clients.values().fold(0_u64, |sum, client| {
            sum.saturating_add(client.replay_probe_count())
        }))
    }

    fn engine_metrics(&self) -> Option<EngineMetricsSnapshot> {
        let mut aggregate = EngineMetricsSnapshot::default();
        for client in self.clients.values() {
            crate::client::merge_engine_metrics(&mut aggregate, &client.engine_metrics());
        }
        Some(aggregate)
    }

    fn committed_roster_divergences(&self) -> Result<Vec<String>, SubjectError> {
        let mut divergences = Vec::new();
        for (label, client) in &self.clients {
            for divergence in client.committed_roster_divergences()? {
                divergences.push(format!("{label}: {divergence}"));
            }
        }
        Ok(divergences)
    }

    fn select_scenario_group(
        &mut self,
        group: &str,
        allow_create: bool,
    ) -> Result<(), SubjectError> {
        let Some(group_id) = self.scenario_groups.get(group).cloned() else {
            if allow_create {
                self.active_scenario_group = Some(group.to_owned());
                return Ok(());
            }
            return Err(SubjectError::new(
                "unknown_scenario_group",
                format!("scenario group {group} has not been created"),
            ));
        };
        self.active_scenario_group = Some(group.to_owned());
        for client in self.clients.values_mut() {
            client.select_default_group(group_id.clone());
        }
        Ok(())
    }

    async fn create_group(&mut self, action: SubjectCreateGroup<'_>) -> Result<(), SubjectError> {
        if let Some(group) = &self.active_scenario_group
            && self.scenario_groups.contains_key(group)
        {
            return Err(SubjectError::new(
                "duplicate_scenario_group",
                format!("scenario group {group} was created more than once"),
            ));
        }
        let initial_admins = self.member_ids(action.initial_admins)?;
        let creator_ciphersuite = self.client(action.creator)?.engine().ciphersuite();
        let key_packages = self
            .fresh_key_packages_for_ciphersuite(action.invitees, creator_ciphersuite)
            .await?;
        let required_features = required_features_from_names(action.required_features)?;
        let creator = self.client_mut(action.creator)?;
        creator.name_next_scenario_input(action.action_id);
        let (group_id, pending_ref) = creator
            .try_create_group_with_admins_maybe_pending(
                action.name,
                key_packages,
                required_features,
                initial_admins,
            )
            .await
            .map_err(subject_engine_error)?;
        if let Some(group) = &self.active_scenario_group {
            self.scenario_groups.insert(group.clone(), group_id.clone());
        }
        if let Some(pending_ref) = pending_ref {
            self.insert_pending(action.pending, action.creator, pending_ref)?;
            self.sync_client_outbound(action.creator)?;
            if self
                .client_mut(action.creator)?
                .confirm_empty_publication(pending_ref)
                .await
                .map_err(subject_engine_error)?
            {
                self.pending_refs.remove(action.pending);
            }
        }
        Ok(())
    }

    async fn invite_members(
        &mut self,
        action: SubjectInviteMembers<'_>,
    ) -> Result<(), SubjectError> {
        let group_ciphersuite = self
            .client(action.inviter)?
            .group_ciphersuite()
            .map_err(subject_engine_error)?;
        let key_packages = self
            .fresh_key_packages_for_ciphersuite(action.invitees, group_ciphersuite)
            .await?;
        let inviter = self.client_mut(action.inviter)?;
        inviter.name_next_scenario_input(action.action_id);
        let pending_ref = inviter
            .try_invite(key_packages)
            .await
            .map_err(subject_engine_error)?;
        self.insert_pending(action.pending, action.inviter, pending_ref)
    }

    async fn update_group_data(
        &mut self,
        action: SubjectUpdateGroupData<'_>,
    ) -> Result<(), SubjectError> {
        let client = self.client_mut(action.client)?;
        client.name_next_scenario_input(action.action_id);
        let pending_ref = client
            .try_update_group_profile(
                action.name.map(str::to_owned),
                action.description.map(str::to_owned),
            )
            .await
            .map_err(subject_engine_error)?;
        self.insert_pending(action.pending, action.client, pending_ref)
    }

    async fn remove_members(
        &mut self,
        action: SubjectRemoveMembers<'_>,
    ) -> Result<(), SubjectError> {
        let member_ids = self.member_ids(action.members)?;
        let remover = self.client_mut(action.remover)?;
        remover.name_next_scenario_input(action.action_id);
        let pending_ref = remover
            .try_remove_members(member_ids)
            .await
            .map_err(subject_engine_error)?;
        self.insert_pending(action.pending, action.remover, pending_ref)
    }

    async fn self_update(&mut self, action: SubjectSelfUpdate<'_>) -> Result<(), SubjectError> {
        let client = self.client_mut(action.client)?;
        client.name_next_scenario_input(action.action_id);
        let pending_ref = client
            .try_self_update()
            .await
            .map_err(subject_engine_error)?;
        self.insert_pending(action.pending, action.client, pending_ref)
    }

    async fn update_admin_policy(
        &mut self,
        action: SubjectUpdateAdminPolicy<'_>,
    ) -> Result<(), SubjectError> {
        let admin_ids = self.member_ids(action.admins)?;
        let client = self.client_mut(action.client)?;
        if let Some(action_id) = action.action_id {
            client.name_next_scenario_input(action_id);
        }
        let pending_ref = client
            .update_admin_policy(admin_ids)
            .await
            .map_err(subject_engine_error)?;
        if let Some(pending) = action.pending {
            self.insert_pending(pending, action.client, pending_ref)?;
        }
        Ok(())
    }

    fn set_account_devices_support(
        &mut self,
        client: &str,
        supported: bool,
    ) -> Result<(), SubjectError> {
        self.client_mut(client)?
            .set_account_devices_supported(supported);
        ConvergenceSubject::restart(self, client)
    }

    async fn require_account_devices(
        &mut self,
        action: SubjectRequireAccountDevices<'_>,
    ) -> Result<(), SubjectError> {
        let client = self.client_mut(action.client)?;
        if let Some(action_id) = action.action_id {
            client.name_next_scenario_input(action_id);
        }
        let pending_ref = client
            .try_require_account_devices()
            .await
            .map_err(subject_engine_error)?;
        if let Some(pending) = action.pending {
            self.insert_pending(pending, action.client, pending_ref)?;
        }
        Ok(())
    }

    async fn remove_own_account_devices(
        &mut self,
        action: SubjectRemoveOwnAccountDevices<'_>,
    ) -> Result<(), SubjectError> {
        let keys = action
            .devices
            .iter()
            .map(|device| {
                self.client(device)?
                    .own_leaf_signature_key()
                    .map_err(subject_engine_error)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let client = self.client_mut(action.client)?;
        client.name_next_scenario_input(action.action_id);
        let pending_ref = client
            .try_remove_own_account_devices(keys)
            .await
            .map_err(subject_engine_error)?;
        self.insert_pending(action.pending, action.client, pending_ref)
    }

    fn configure_client_capabilities(
        &mut self,
        action: SubjectConfigureClientCapabilities<'_>,
    ) -> Result<(), SubjectError> {
        let ciphersuite = action.ciphersuite.map(parse_ciphersuite_id).transpose()?;
        let supported_ciphersuites = action
            .supported_ciphersuites
            .map(|ids| {
                ids.iter()
                    .copied()
                    .map(parse_ciphersuite_id)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        self.client_mut(action.client)?.configure_pq_capabilities(
            ciphersuite,
            supported_ciphersuites,
            action.reinit_supported,
            action.welcome_wrap_key_supported,
            action.account_identity_proof_v3_supported,
        );
        ConvergenceSubject::restart(self, action.client)
    }

    async fn exchange_reinit_offers(
        &mut self,
        action: SubjectExchangeReinitOffers<'_>,
    ) -> Result<(), SubjectError> {
        self.send_reinit_request_for_client(action.requester, action.target_ciphersuite)?;
        self.bus.deliver_all();
        for peer in action.peers {
            let outcomes = self.client_mut(peer)?.tick().await;
            ensure_tick_succeeded(outcomes)?;
            self.respond_to_reinit_requests_for_client(peer)?;
        }
        self.bus.deliver_all();
        let outcomes = self.client_mut(action.requester)?.tick().await;
        ensure_tick_succeeded(outcomes)
    }

    async fn prepare_reinit_commit(
        &mut self,
        action: SubjectPrepareReinitCommit<'_>,
    ) -> Result<(), SubjectError> {
        let suite = parse_ciphersuite_id(action.target_ciphersuite)?;
        let client = self.client_mut(action.initiator)?;
        client.name_next_scenario_input(action.action_id);
        let pending_ref = client
            .try_prepare_reinit_commit(suite)
            .await
            .map_err(subject_engine_error)?;
        self.insert_pending(action.pending, action.initiator, pending_ref)
    }

    async fn complete_reinit(
        &mut self,
        action: SubjectCompleteReinit<'_>,
    ) -> Result<(), SubjectError> {
        let phase2 = self
            .complete_reinit_phase2_and_publish(action.initiator, action.inline_ratchet_tree)
            .await?;
        self.bus.deliver_all();
        let ext_tree = phase2.external_ratchet_tree.as_deref();
        for peer in action.peers {
            self.tick_client_with_ratchet_tree(peer, ext_tree).await?;
        }
        Ok(())
    }

    async fn send_application(
        &mut self,
        action: SubjectSendApplication<'_>,
    ) -> Result<(), SubjectError> {
        let sender = self.client_mut(action.sender)?;
        sender.name_next_scenario_input(action.action_id);
        sender
            .try_send_app(action.payload.as_bytes().to_vec())
            .await
            .map_err(subject_engine_error)?;
        Ok(())
    }

    async fn leave(&mut self, action_id: &str, client: &str) -> Result<(), SubjectError> {
        let client = self.client_mut(client)?;
        client.name_next_scenario_input(action_id);
        client.leave().await.map_err(subject_engine_error)?;
        Ok(())
    }

    fn deliver_all(&mut self) -> Result<(), SubjectError> {
        self.bus.deliver_all();
        Ok(())
    }

    async fn tick(&mut self, clients: &[String]) -> Result<(), SubjectError> {
        self.tick_observing_capacity_refusals(clients, false)
            .await
            .map(|_| ())
    }

    fn activate_virtual_time(&mut self) -> Result<(), SubjectError> {
        for client in self.clients.values_mut() {
            client.enable_virtual_time_tick();
        }
        Ok(())
    }

    async fn advance_time(&mut self, delta_ms: u64) -> Result<(), SubjectError> {
        self.convergence_clock.advance_ms(delta_ms);
        self.activate_virtual_time()
    }

    fn poll_outbound(
        &mut self,
        client: &str,
    ) -> Result<Vec<SubjectOutboundArtifact>, SubjectError> {
        self.sync_client_outbound(client)?;
        Ok(self
            .outbound_records
            .values()
            .filter(|record| record.artifact.client == client && record.resolution.is_none())
            .map(|record| record.artifact.clone())
            .collect())
    }

    async fn acknowledge_outbound(
        &mut self,
        client: &str,
        outbound_id: &str,
        outcome: SubjectOutboundOutcome,
    ) -> Result<(), SubjectError> {
        self.sync_client_outbound(client)?;
        let outbound_sequence = outbound_sequence(outbound_id)?;
        let record = self
            .outbound_records
            .get(&outbound_sequence)
            .filter(|record| record.artifact.outbound_id == outbound_id)
            .cloned()
            .ok_or_else(|| {
                SubjectError::new(
                    "unknown_outbound",
                    format!("unknown outbound artifact {outbound_id}"),
                )
            })?;
        if record.artifact.client != client {
            return Err(SubjectError::new(
                "outbound_client_mismatch",
                format!("outbound artifact {outbound_id} does not belong to {client}"),
            ));
        }
        if let Some(previous) = record.resolution {
            return if previous == outcome {
                Ok(())
            } else {
                Err(SubjectError::new(
                    "outbound_already_resolved",
                    format!("outbound artifact {outbound_id} was already resolved as {previous:?}"),
                ))
            };
        }

        let current_client_incarnation = self.client_incarnation(client)?;
        let pending_belongs_to_current_incarnation =
            record.client_incarnation == current_client_incarnation;
        let pending_already_confirmed = record.pending.is_some_and(|pending| {
            self.pending_confirmation_accepted(client, record.client_incarnation, pending)
        });

        match outcome {
            SubjectOutboundOutcome::Accepted => {
                if record.artifact.state_confirmation_required
                    && pending_belongs_to_current_incarnation
                    && !pending_already_confirmed
                    && let Some(pending) = record.pending
                {
                    self.client_mut(client)?
                        .try_confirm(pending)
                        .await
                        .map_err(subject_engine_error)?;
                    self.pending_refs.retain(|_, value| {
                        value.client != client
                            || value.client_incarnation != record.client_incarnation
                            || value.pending != pending
                    });
                }
                if let Some((_, intent_id)) = &record.queued_intent {
                    self.client_mut(client)?
                        .confirm_regenerated_queued_intent(intent_id)
                        .map_err(subject_engine_error)?;
                    self.client_mut(client)?
                        .forget_regenerated_queued_intent(&record.artifact.message.id);
                }
                self.outbound_records
                    .get_mut(&outbound_sequence)
                    .expect("validated outbound record remains present")
                    .resolution = Some(outcome);
            }
            SubjectOutboundOutcome::ReachedNoEndpoint => {
                if record
                    .pending
                    .filter(|_| record.artifact.state_confirmation_required)
                    .is_some_and(|pending| {
                        pending_belongs_to_current_incarnation
                            && !self.pending_confirmation_accepted(
                                client,
                                record.client_incarnation,
                                pending,
                            )
                            && self.pending_non_confirmation_accepted(
                                client,
                                record.client_incarnation,
                                pending,
                            )
                    })
                {
                    return Err(SubjectError::new(
                        "outbound_already_exposed",
                        format!(
                            "cannot report no-endpoint publication for {outbound_id} after a sibling artifact was accepted"
                        ),
                    ));
                }
                let should_roll_back_pending = record
                    .pending
                    .filter(|_| record.artifact.state_confirmation_required)
                    .is_some_and(|pending| {
                        if !pending_belongs_to_current_incarnation {
                            return false;
                        }
                        let another_confirmation_is_unresolved =
                            self.outbound_records
                                .iter()
                                .any(|(candidate_sequence, candidate)| {
                                    *candidate_sequence != outbound_sequence
                                        && candidate.artifact.client == client
                                        && candidate.client_incarnation == record.client_incarnation
                                        && candidate.pending == Some(pending)
                                        && candidate.artifact.state_confirmation_required
                                        && candidate.resolution.is_none()
                                });
                        let confirmation_was_accepted = self.pending_confirmation_accepted(
                            client,
                            record.client_incarnation,
                            pending,
                        );
                        !another_confirmation_is_unresolved && !confirmation_was_accepted
                    });

                if should_roll_back_pending {
                    let pending = record
                        .pending
                        .expect("rollback decision requires pending state");
                    // `try_fail` validates the complete commit/Welcome
                    // exposure set before retracting any artifact. Do not
                    // retract this one first: an exposed sibling must leave
                    // both the bus and pending state untouched.
                    self.client_mut(client)?
                        .try_fail_publication(pending)
                        .await
                        .map_err(subject_publication_error)?;
                    self.pending_refs.retain(|_, value| {
                        value.client != client
                            || value.client_incarnation != record.client_incarnation
                            || value.pending != pending
                    });
                    self.mark_pending_outbound(client, record.client_incarnation, pending, outcome);
                } else {
                    self.bus
                        .retract_undelivered_publication(
                            self.client(client)?.bus_id,
                            std::slice::from_ref(&record.artifact.message.id),
                        )
                        .map_err(|delivered| {
                            SubjectError::new(
                                "outbound_already_exposed",
                                format!(
                                    "cannot report no-endpoint publication after {delivered} recipient exposure(s)"
                                ),
                            )
                    })?;
                    self.outbound_records
                        .get_mut(&outbound_sequence)
                        .expect("validated outbound record remains present")
                        .resolution = Some(outcome);
                }

                if let Some((group_id, intent_id)) = &record.queued_intent {
                    self.client_mut(client)?
                        .retry_regenerated_queued_intent(group_id, intent_id);
                    self.client_mut(client)?
                        .forget_regenerated_queued_intent(&record.artifact.message.id);
                }
            }
        }
        Ok(())
    }

    fn structural_progress(&mut self) -> Result<SubjectProgressSnapshot, SubjectError> {
        let labels = self.clients.keys().cloned().collect::<Vec<_>>();
        for label in &labels {
            self.sync_client_outbound(label)?;
            // Refresh durable message dispositions before counting scenario
            // inputs that still lack a current or terminal outcome.
            let _ = self.client_mut(label)?.scenario_input_ledger();
        }

        let clients = labels
            .iter()
            .map(|label| {
                self.client(label)?
                    .structural_progress_observation(label.clone())
                    .map_err(|error| {
                        SubjectError::new("progress_snapshot_failed", observe_engine_error(&error))
                    })
            })
            .collect::<Result<Vec<_>, SubjectError>>()?;
        let bus = self.bus.structural_progress_snapshot();
        let current_monotonic_ms = self.convergence_clock.now().monotonic_ms;
        let outbound_awaiting_acknowledgement = self
            .outbound_records
            .values()
            .filter(|record| record.resolution.is_none())
            .count();
        let runnable_engine_work = clients
            .iter()
            .filter_map(|client| client.engine.as_ref())
            .map(|engine| engine.runnable_work)
            .sum::<usize>();
        let earliest_next_wake_monotonic_ms = clients
            .iter()
            .filter_map(|client| {
                client
                    .engine
                    .as_ref()
                    .and_then(|engine| engine.earliest_next_wake_monotonic_ms)
            })
            .min();
        let deferred_retry_work = clients
            .iter()
            .filter_map(|client| client.engine.as_ref())
            .map(|engine| {
                engine
                    .pending_work
                    .stored_retryable_messages
                    .saturating_add(engine.pending_work.stored_transport_deferred_messages)
            })
            .sum();
        let scenario_inputs_pending = clients
            .iter()
            .map(|client| client.scenario_inputs_pending)
            .sum();
        let terminal_blockers = clients
            .iter()
            .filter(|client| {
                client
                    .engine
                    .as_ref()
                    .is_some_and(|engine| engine.terminal_unrecoverable)
            })
            .map(|client| SubjectTerminalBlocker::EngineUnrecoverable {
                client: client.client.clone(),
            })
            .collect();

        let mut snapshot = SubjectProgressSnapshot {
            schema_version: "1".into(),
            structural_token: String::new(),
            current_monotonic_ms,
            runnable_engine_work,
            runnable_work: runnable_engine_work
                .saturating_add(bus.queued_messages)
                .saturating_add(bus.mailbox_messages),
            earliest_next_wake_monotonic_ms,
            deferred_retry_work,
            outbound_awaiting_acknowledgement,
            transport_queued_messages: bus.queued_messages,
            transport_delayed_messages: bus.delayed_messages,
            transport_mailbox_messages: bus.mailbox_messages,
            scenario_inputs_pending,
            terminal_blockers,
            clients,
        };
        let encoded = serde_json::to_vec(&snapshot).map_err(|error| {
            SubjectError::new(
                "progress_serialization_failed",
                format!("serialize structural progress: {error}"),
            )
        })?;
        snapshot.structural_token = hex::encode(Sha256::digest(encoded));
        Ok(snapshot)
    }

    fn observe(&mut self, clients: &[String]) -> Result<Vec<ClientObservation>, SubjectError> {
        clients
            .iter()
            .map(|label| {
                let client = self.client_mut(label)?;
                if !client.has_active_group() {
                    return Err(SubjectError::new(
                        "client_not_in_scenario_group",
                        format!("client {label} is not a member of the selected scenario group"),
                    ));
                }
                Ok(observe_client(label.clone(), client))
            })
            .collect()
    }

    fn observe_exact(
        &mut self,
        clients: &[String],
    ) -> Result<Vec<ClientObservation>, SubjectError> {
        clients
            .iter()
            .map(|label| {
                let client = self.client_mut(label)?;
                if !client.has_active_group() {
                    return Err(SubjectError::new(
                        "client_not_in_scenario_group",
                        format!("client {label} is not a member of the selected scenario group"),
                    ));
                }
                Ok(observe_client_exact(label.clone(), client))
            })
            .collect()
    }

    async fn probe_bidirectional_decryptability(
        &mut self,
        labels: &[String],
        step_index: usize,
    ) -> Result<BidirectionalDecryptabilityObservation, SubjectError> {
        let mut unique_labels = labels.to_vec();
        unique_labels.sort();
        unique_labels.dedup();
        if labels.len() < 2 || unique_labels.len() != labels.len() {
            return Err(SubjectError::new(
                "invalid_probe_clients",
                "bidirectional decryptability probe requires at least two unique clients",
            ));
        }
        for label in labels {
            self.client(label)?;
        }

        let mut sends = BTreeMap::new();
        for sender in labels {
            let payload = format!("cgka-decryptability-probe/v1/{step_index}/{sender}");
            let client = self.client_mut(sender)?;
            client.name_next_scenario_input(format!("probe/{step_index}/{sender}"));
            let status = match client.try_send_app(payload.clone().into_bytes()).await {
                Ok((status, logical_id)) => (status, Some(logical_id)),
                Err(error) => (
                    DecryptabilityProbeSendStatus::Failed {
                        error: observe_engine_error(&error),
                    },
                    None,
                ),
            };
            sends.insert(sender.clone(), (payload, status));
        }

        let all_clients = self.clients.keys().cloned().collect::<Vec<_>>();
        // A valid send may queue behind convergence and publish during tick.
        // Drain the resulting transport turns before observing recipients,
        // without advancing clocks or acknowledging held publications. The
        // finite bound remains a failed probe if delivery has not completed.
        const MAX_PROBE_DELIVERY_ROUNDS: usize = 8;
        let mut recipient_ledgers = BTreeMap::new();
        for _ in 0..MAX_PROBE_DELIVERY_ROUNDS {
            self.bus.deliver_all();
            self.tick(&all_clients).await?;
            for recipient in labels {
                recipient_ledgers.insert(
                    recipient.clone(),
                    self.client_mut(recipient)?.scenario_input_ledger(),
                );
            }
            // An empty bus is not completion: bounded maintenance can still
            // own a queued send or an already-ingested deferred probe. Stop
            // early only once every exact, authenticated probe has arrived.
            let complete = sends
                .iter()
                .all(|(sender, (payload, (status, logical_id)))| {
                    let published = matches!(status, DecryptabilityProbeSendStatus::Published)
                        || (matches!(status, DecryptabilityProbeSendStatus::Queued)
                            && self
                                .attributed_probe_ledger(
                                    sender,
                                    logical_id,
                                    &recipient_ledgers[sender],
                                )
                                .is_some_and(|entry| entry.published > 0));
                    published
                        && labels
                            .iter()
                            .filter(|recipient| *recipient != sender)
                            .all(|recipient| {
                                self.attributed_probe_ledger(
                                    sender,
                                    logical_id,
                                    &recipient_ledgers[recipient],
                                )
                                .is_some_and(|entry| {
                                    entry.payload == *payload && entry.delivered > 0
                                })
                            })
                });
            if complete && self.bus.queued_len() == 0 {
                break;
            }
        }

        for (sender, (_, (status, logical_id))) in &mut sends {
            if matches!(status, DecryptabilityProbeSendStatus::Queued)
                && self
                    .attributed_probe_ledger(sender, logical_id, &recipient_ledgers[sender])
                    .is_some_and(|entry| entry.published > 0)
            {
                *status = DecryptabilityProbeSendStatus::Published;
            }
        }

        let mut probes = Vec::with_capacity(labels.len() * (labels.len() - 1));
        for sender in labels {
            let (payload, (send_status, logical_id)) = sends
                .get(sender)
                .expect("probe send result exists for every validated sender");
            for recipient in labels {
                if recipient == sender {
                    continue;
                }
                let recipient_ledger =
                    self.attributed_probe_ledger(sender, logical_id, &recipient_ledgers[recipient]);
                probes.push(DirectionalDecryptabilityProbe {
                    sender: sender.clone(),
                    recipient: recipient.clone(),
                    payload: payload.clone(),
                    logical_id: logical_id.clone(),
                    send_status: send_status.clone(),
                    recipient_ledger,
                });
            }
        }

        Ok(BidirectionalDecryptabilityObservation {
            step_index,
            clients: labels.to_vec(),
            probes,
        })
    }

    fn observe_admin_policy(
        &self,
        clients: &[String],
    ) -> Result<Vec<ScenarioAdminPolicyObservation>, SubjectError> {
        clients
            .iter()
            .map(|label| {
                Ok(ScenarioAdminPolicyObservation {
                    client: label.clone(),
                    admins: self.client(label)?.admin_labels(),
                })
            })
            .collect()
    }

    fn observe_group_ciphersuite(
        &self,
        clients: &[String],
    ) -> Result<Vec<ScenarioGroupCiphersuiteObservation>, SubjectError> {
        clients
            .iter()
            .map(|label| {
                let client = self.client(label)?;
                let suite = client.group_ciphersuite().map_err(subject_engine_error)?;
                let snapshot = client.canonical_group_snapshot();
                let mut leaf_advertised = BTreeSet::new();
                if let Some((first, rest)) = snapshot.leaves.split_first() {
                    leaf_advertised.extend(first.capabilities.app_components.iter().copied());
                    for leaf in rest {
                        leaf_advertised.retain(|id| leaf.capabilities.app_components.contains(id));
                    }
                }
                Ok(ScenarioGroupCiphersuiteObservation {
                    client: label.clone(),
                    ciphersuite: u16::from(suite),
                    is_post_quantum: cgka_engine::provider::is_post_quantum_ciphersuite(suite),
                    required_app_components: snapshot.required_capabilities.app_components,
                    leaf_advertised_app_components: leaf_advertised.into_iter().collect(),
                })
            })
            .collect()
    }

    fn evaluate_predicate(
        &mut self,
        predicate: &crate::ScenarioPredicateV2,
    ) -> Result<crate::ScenarioPredicateObservationV2, SubjectError> {
        use crate::ScenarioPredicateV2;
        let (matched, actual) = match predicate {
            ScenarioPredicateV2::PublicGroupState { .. }
            | ScenarioPredicateV2::PublicPayloadMultiset { .. } => {
                return Err(SubjectError::unsupported(
                    SubjectCapability::PublicGroupStateObservation,
                ));
            }
            ScenarioPredicateV2::ClientState {
                client,
                epoch,
                member_count,
            } => {
                let client_state = self.client(client)?;
                let actual_epoch = client_state.epoch().0;
                let actual_member_count = client_state.members().len();
                (
                    epoch.is_none_or(|epoch| actual_epoch == epoch)
                        && member_count.is_none_or(|count| actual_member_count == count),
                    serde_json::json!({
                        "client": client,
                        "epoch": actual_epoch,
                        "member_count": actual_member_count,
                    }),
                )
            }
            ScenarioPredicateV2::PayloadCount {
                client,
                payload,
                count,
            } => {
                let actual_count = self.client_mut(client)?.pending_payload_count(payload);
                (
                    actual_count == *count,
                    serde_json::json!({"count": actual_count}),
                )
            }
            ScenarioPredicateV2::ClientsExactlyEquivalent { clients } => {
                let states = clients
                    .iter()
                    .map(|client| {
                        self.client(client)?
                            .try_canonical_state_snapshot()
                            .map_err(|error| {
                                SubjectError::new(
                                    "exact_observation_failed",
                                    observe_engine_error(&error),
                                )
                            })
                    })
                    .collect::<Result<Vec<_>, SubjectError>>()?;
                let matched = states
                    .first()
                    .is_some_and(|first| states.iter().all(|state| state == first));
                (matched, serde_json::json!(states))
            }
            ScenarioPredicateV2::NoPendingWork { clients } => {
                let observations = clients
                    .iter()
                    .map(|client| {
                        Ok((
                            client.clone(),
                            self.client(client)?.pending_work_observation(),
                        ))
                    })
                    .collect::<Result<BTreeMap<_, _>, SubjectError>>()?;
                let matched = observations
                    .values()
                    .all(crate::PendingWorkObservation::is_empty);
                (matched, serde_json::json!(observations))
            }
        };
        Ok(crate::ScenarioPredicateObservationV2 { matched, actual })
    }

    fn clear_events(&mut self, clients: &[String]) -> Result<(), SubjectError> {
        for label in clients {
            let client = self.client_mut(label)?;
            client.drain_events();
            client.clear_audit_capture();
        }
        Ok(())
    }

    fn restart(&mut self, client: &str) -> Result<(), SubjectError> {
        // Capture every artifact emitted by the old engine before replacing
        // it. `PendingStateRef` is process-local and may be reused by the new
        // engine, so records must retain the incarnation that issued it.
        self.sync_client_outbound(client)?;
        self.client_mut(client)?.restart();
        let incarnation = self
            .client_incarnation(client)?
            .checked_add(1)
            .ok_or_else(|| {
                SubjectError::new("restart_overflow", "client restart counter exhausted")
            })?;
        self.client_incarnations
            .insert(client.to_owned(), incarnation);
        self.pending_refs
            .retain(|_, pending| pending.client != client);
        Ok(())
    }

    fn fault_injection(&mut self) -> Option<&mut dyn ConvergenceFaultSubject> {
        Some(self)
    }
}

impl ConvergenceFaultSubject for EngineHarnessSubject {
    fn set_partition(&mut self, allow: &[String]) -> Result<(), SubjectError> {
        let allowed = allow
            .iter()
            .map(|label| self.client(label).map(|client| client.bus_id))
            .collect::<Result<Vec<_>, _>>()?;
        self.bus.set_partition(Some(allowed));
        Ok(())
    }

    fn clear_partition(&mut self) -> Result<(), SubjectError> {
        self.bus.set_partition(None);
        Ok(())
    }

    fn omit_message(
        &mut self,
        selector: &crate::ScenarioMessageSelectorV2,
    ) -> Result<(), SubjectError> {
        let index = self.semantic_queue_index(selector)?;
        if self.bus.drop_queued(index) {
            Ok(())
        } else {
            Err(SubjectError::new(
                "selected_message_disappeared",
                "selected message disappeared before omission",
            ))
        }
    }

    fn duplicate_message(
        &mut self,
        selector: &crate::ScenarioMessageSelectorV2,
    ) -> Result<(), SubjectError> {
        let index = self.semantic_queue_index(selector)?;
        if self.bus.duplicate_queued(index) {
            Ok(())
        } else {
            Err(SubjectError::new(
                "selected_message_disappeared",
                "selected message disappeared before duplication",
            ))
        }
    }

    fn withhold_message(
        &mut self,
        selector: &crate::ScenarioMessageSelectorV2,
        label: &str,
    ) -> Result<(), SubjectError> {
        let index = self.semantic_queue_index(selector)?;
        if self.bus.delay_queued(index, label.to_owned()) {
            Ok(())
        } else {
            Err(SubjectError::new(
                "selected_message_disappeared",
                "selected message disappeared before withholding",
            ))
        }
    }

    fn release_withheld(&mut self, label: &str) -> Result<(), SubjectError> {
        if self.bus.release_delayed(label) {
            Ok(())
        } else {
            Err(SubjectError::new(
                "unknown_withheld_messages",
                format!("withheld-message label {label} does not exist"),
            ))
        }
    }

    fn reorder_messages(
        &mut self,
        order: &[crate::ScenarioMessageSelectorV2],
    ) -> Result<(), SubjectError> {
        let indices = order
            .iter()
            .map(|selector| self.semantic_queue_index(selector))
            .collect::<Result<Vec<_>, _>>()?;
        if self.bus.reorder_queued(&indices) {
            Ok(())
        } else {
            Err(SubjectError::new(
                "invalid_semantic_queue_order",
                "semantic reorder must select every queued message exactly once",
            ))
        }
    }
}

fn required_features_from_names(names: &[String]) -> Result<Vec<Feature>, SubjectError> {
    names
        .iter()
        .map(|name| match name.as_str() {
            "self-remove" => Ok(Feature("self-remove")),
            _ => Err(SubjectError::new(
                "unknown_required_feature",
                format!("unknown required feature {name}"),
            )),
        })
        .collect()
}

/// Returns the feature registry used by the production-shaped engine harness.
///
/// Exact replay tests use this helper so their client capabilities cannot drift
/// from the clients constructed by [`EngineHarnessSubject`].
pub fn engine_harness_feature_registry() -> FeatureRegistry {
    let mut registry = FeatureRegistry::new();
    registry.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(10),
            level: RequirementLevel::Required,
            description: "MIP-03",
        },
    );
    registry
}

fn pad32(name: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    let n = name.len().min(32);
    out[..n].copy_from_slice(&name[..n]);
    out
}

fn outbound_sequence(outbound_id: &str) -> Result<u64, SubjectError> {
    outbound_id
        .strip_prefix("outbound/")
        .and_then(|sequence| sequence.parse().ok())
        .ok_or_else(|| {
            SubjectError::new(
                "unknown_outbound",
                format!("unknown outbound artifact {outbound_id}"),
            )
        })
}

pub(crate) fn classify_engine_error(error: &EngineError) -> (SubjectFailureCategory, String) {
    let category = match error {
        // A full outbound retention queue is a visible, fail-closed resource
        // bound (ledger E9), the same class of observation as a storage failure.
        EngineError::Backend(_)
        | EngineError::Storage(_)
        | EngineError::QueuedOutboundAtCapacity { .. } => SubjectFailureCategory::Resource,
        EngineError::WelcomeRatchetTreeUnavailable => SubjectFailureCategory::Environment,
        EngineError::InvalidTransition(_)
        | EngineError::Other(_)
        | EngineError::Peeler(_)
        | EngineError::ForkedEpoch { .. }
        | EngineError::UnknownPending
        | EngineError::Serialize(_) => SubjectFailureCategory::Protocol,
        EngineError::NotGroupAdmin { .. }
        | EngineError::AdminCannotSelfRemove { .. }
        | EngineError::AdminDepletion { .. }
        | EngineError::LeaveAlreadyRequested { .. }
        | EngineError::LeaveNotBlocked { .. }
        // A refused epoch-pinned application message is a typed policy answer
        // to caller input (the pinned epoch), not a protocol failure.
        | EngineError::AppMessageEpochMismatch { .. }
        | EngineError::AppMessageEpochUnsettled { .. }
        | EngineError::AppMessageNewMembers
        | EngineError::LinkDeviceUnsettled { .. }
        | EngineError::SiblingAddUnsettled { .. }
        | EngineError::DeviceEntryChanged { .. }
        | EngineError::AccountEntryChanged { .. }
        | EngineError::AccountEntryUnsettled { .. }
        | EngineError::UnexpectedDeviceGroupWelcome
        | EngineError::InvalidWelcome
        | EngineError::MissingWelcomeKeyPackage
        | EngineError::WelcomeNotAddressedToThisDevice
        | EngineError::WelcomeAuthorBlocked
        | EngineError::WelcomeAlreadyProcessed
        | EngineError::SiblingWelcomeHeld { .. }
        | EngineError::SiblingWelcomePredatesForget
        | EngineError::ReInitPredecessorMismatch
        | EngineError::ReInitLeafMismatch
        | EngineError::ReInitDeferred
        | EngineError::ReInitDeferredCapacity { .. }
        | EngineError::ReInitOfferLapsed
        | EngineError::ReInitAuthorizationFailed(_)
        | EngineError::UnknownGroup(_)
        | EngineError::GroupNotHydrated(_)
        | EngineError::UnknownMember { .. }
        | EngineError::NotAMember { .. }
        | EngineError::MissingRequiredCapabilities { .. }
        | EngineError::DisbandingUnsupportedMembers { .. }
        | EngineError::DisbandingNotEnabled { .. }
        | EngineError::AccountDevicesActivationRefused { .. }
        | EngineError::InvalidCredentialIdentity(_)
        | EngineError::InvalidAccountIdentityProof(_)
        | EngineError::InvalidKeyPackageLifetime { .. }
        | EngineError::InvalidKeyPackageCapabilities { .. }
        | EngineError::NoDataAppComponent { .. }
        | EngineError::UnsupportedCiphersuite { .. }
        | EngineError::InvalidAppMessagePayload(_)
        // A founding Welcome over its relays' known limits (mdk#2334).
        | EngineError::EventTooLarge { .. }
        // A halted group refusing new work is deliberate, not a protocol
        // violation: the state is durable and names its own repair path.
        | EngineError::GroupUnrecoverableRepairRequired { .. }
        | EngineError::GroupRecoveryUnsettled { .. }
        | EngineError::GroupRecoverySourceMismatch { .. } => {
            SubjectFailureCategory::ExpectedRefusal
        }
    };
    (category, observe_engine_error(error))
}

fn parse_ciphersuite_id(id: u16) -> Result<Ciphersuite, SubjectError> {
    Ciphersuite::try_from(id).map_err(|_| {
        SubjectError::classified(
            SubjectFailureCategory::ExpectedRefusal,
            "unsupported_ciphersuite",
            format!("unsupported MLS ciphersuite id 0x{id:04x}"),
        )
    })
}

fn subject_engine_error(error: EngineError) -> SubjectError {
    let (category, code) = classify_engine_error(&error);
    SubjectError::classified(
        category,
        code.clone(),
        format!("engine operation failed ({code})"),
    )
}

fn ensure_tick_succeeded(
    outcomes: Vec<Result<cgka_traits::ingest::IngestOutcome, EngineError>>,
) -> Result<(), SubjectError> {
    match outcomes.into_iter().find_map(Result::err) {
        Some(error) => Err(subject_engine_error(error)),
        None => Ok(()),
    }
}

fn subject_publication_error(error: HarnessPublicationError) -> SubjectError {
    match error {
        HarnessPublicationError::AlreadyExposed {
            recipient_exposures,
        } => SubjectError::new(
            "outbound_already_exposed",
            format!(
                "cannot report definite publication failure after {recipient_exposures} matching artifact(s) reached a recipient mailbox"
            ),
        ),
        HarnessPublicationError::Engine(error) => subject_engine_error(error),
    }
}

fn observe_engine_error(error: &EngineError) -> String {
    match error {
        EngineError::NotGroupAdmin { .. } => "not_group_admin",
        EngineError::AdminCannotSelfRemove { .. } | EngineError::AdminDepletion { .. } => {
            "admin_policy"
        }
        EngineError::LeaveAlreadyRequested { .. } => "leave_already_requested",
        EngineError::LeaveNotBlocked { .. } => "leave_not_blocked",
        EngineError::AppMessageEpochMismatch { .. } => "app_message_epoch_mismatch",
        EngineError::AppMessageEpochUnsettled { .. } => "app_message_epoch_unsettled",
        EngineError::AppMessageNewMembers => "app_message_new_members",
        EngineError::LinkDeviceUnsettled { .. } => "link_device_unsettled",
        EngineError::SiblingAddUnsettled { .. } => "sibling_add_unsettled",
        EngineError::DeviceEntryChanged { .. } => "device_entry_changed",
        EngineError::AccountEntryChanged { .. } => "account_entry_changed",
        EngineError::AccountEntryUnsettled { .. } => "account_entry_unsettled",
        EngineError::UnexpectedDeviceGroupWelcome => "unexpected_device_group_welcome",
        // Every decode failure the engine can reach, not an admin-policy
        // verdict: `audit_helpers::engine_error_kind` names it the same way.
        EngineError::Serialize(_) => "serialize",
        EngineError::InvalidWelcome => "invalid_welcome",
        EngineError::WelcomeRatchetTreeUnavailable => "welcome_ratchet_tree_unavailable",
        EngineError::MissingWelcomeKeyPackage => "missing_welcome_key_package",
        EngineError::WelcomeNotAddressedToThisDevice => "welcome_not_addressed_to_this_device",
        EngineError::WelcomeAuthorBlocked => "welcome_author_blocked",
        EngineError::WelcomeAlreadyProcessed => "welcome_already_processed",
        EngineError::SiblingWelcomeHeld { .. } => "sibling_welcome_held",
        EngineError::SiblingWelcomePredatesForget => "sibling_welcome_predates_forget",
        EngineError::ReInitPredecessorMismatch => "reinit_predecessor_mismatch",
        EngineError::ReInitLeafMismatch => "reinit_leaf_mismatch",
        EngineError::ReInitDeferred => "reinit_deferred",
        EngineError::ReInitDeferredCapacity { .. } => "reinit_deferred_capacity",
        EngineError::ReInitOfferLapsed => "reinit_offer_lapsed",
        EngineError::ReInitAuthorizationFailed(_) => "reinit_authorization_failed",
        EngineError::InvalidTransition(_) => "invalid_transition",
        EngineError::GroupRecoveryUnsettled { .. } => "group_recovery_unsettled",
        EngineError::GroupRecoverySourceMismatch { .. } => "group_recovery_source_mismatch",
        EngineError::GroupUnrecoverableRepairRequired { .. } => {
            "group_unrecoverable_repair_required"
        }
        EngineError::UnknownGroup(_) => "unknown_group",
        EngineError::GroupNotHydrated(_) => "group_not_hydrated",
        EngineError::UnknownMember { .. } => "unknown_member",
        EngineError::NotAMember { .. } => "not_a_member",
        EngineError::Other(message)
            if message.contains("an account holds more than") && message.contains("leaves") =>
        {
            "account_devices_leaf_limit_exceeded"
        }
        EngineError::Other(_) => "other",
        EngineError::Backend(_) => "backend",
        EngineError::Storage(_) => "storage",
        EngineError::Peeler(_) => "peeler",
        EngineError::ForkedEpoch { .. } => "forked_epoch",
        EngineError::MissingRequiredCapabilities { .. } => "missing_required_capabilities",
        EngineError::DisbandingUnsupportedMembers { .. } => "disbanding_unsupported_members",
        EngineError::DisbandingNotEnabled { .. } => "disbanding_not_enabled",
        EngineError::AccountDevicesActivationRefused { .. } => "account_devices_activation_refused",
        EngineError::InvalidCredentialIdentity(_) => "invalid_credential_identity",
        EngineError::InvalidAccountIdentityProof(_) => "invalid_account_identity_proof",
        EngineError::InvalidKeyPackageLifetime { .. } => "invalid_key_package_lifetime",
        EngineError::InvalidKeyPackageCapabilities { .. } => "invalid_key_package_capabilities",
        EngineError::NoDataAppComponent { .. } => "no_data_app_component",
        EngineError::UnsupportedCiphersuite { .. } => "unsupported_ciphersuite",
        EngineError::InvalidAppMessagePayload(_) => "invalid_app_message_payload",
        EngineError::UnknownPending => "unknown_pending",
        EngineError::QueuedOutboundAtCapacity { .. } => "queued_outbound_at_capacity",
        EngineError::EventTooLarge { .. } => "event_too_large",
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ConformanceCanonicalStateSnapshot, QuiescenceOutboundPolicy, QuiescencePolicy,
        QuiescenceStatus, drive_subject_to_quiescence,
    };

    #[tokio::test]
    async fn decryptability_probe_observes_queued_publication_and_delivery() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .unwrap();
        create_current_group_and_join(&mut subject, "alice", &labels[1..]).await;
        let pending = subject
            .client_mut("alice")
            .unwrap()
            .update_group_data("updated")
            .await;
        subject.client_mut("alice").unwrap().confirm(pending).await;
        subject.bus.deliver_all();
        assert!(
            subject
                .client_mut("bob")
                .unwrap()
                .tick_ingest_only()
                .await
                .iter()
                .all(Result::is_ok)
        );

        let probe = subject
            .probe_bidirectional_decryptability(&labels, 77)
            .await
            .unwrap();
        let ledger = subject.client_mut("bob").unwrap().scenario_input_ledger();
        let sent = ledger
            .iter()
            .find(|entry| entry.payload == "cgka-decryptability-probe/v1/77/bob")
            .unwrap();
        assert_eq!(
            sent.send_queued, 1,
            "the probe must exercise queued admission"
        );
        assert!(
            probe.succeeded(),
            "queued probe must publish and reach its peer: {probe:?}"
        );
    }

    #[tokio::test]
    async fn decryptability_probe_rejects_queued_but_unpublished_messages() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .unwrap();
        create_current_group_and_join(&mut subject, "alice", &labels[1..]).await;
        // Hold Alice's state-change acknowledgement: accepting a queued probe
        // must not be mistaken for publishing it while that change is pending.
        let _pending = subject
            .client_mut("alice")
            .unwrap()
            .update_group_data("unconfirmed")
            .await;
        let probe = subject
            .probe_bidirectional_decryptability(&labels, 78)
            .await
            .unwrap();
        let ledger = subject.client_mut("alice").unwrap().scenario_input_ledger();
        let sent = ledger
            .iter()
            .find(|entry| entry.payload == "cgka-decryptability-probe/v1/78/alice")
            .unwrap();
        assert_eq!(sent.send_queued, 1);
        assert_eq!(sent.published, 0);
        assert!(
            !probe.succeeded(),
            "unpublished probe cannot establish reachability"
        );
        assert!(
            probe
                .failed_edges()
                .iter()
                .any(|edge| edge.sender == "alice")
        );
    }

    fn account_topology(
        labels: &[String],
        account_for: impl Fn(&str) -> String,
    ) -> crate::ScenarioTopologyV2 {
        let accounts_by_client = labels
            .iter()
            .map(|client| (client.clone(), account_for(client)))
            .collect::<BTreeMap<_, _>>();
        crate::ScenarioTopologyV2 {
            accounts: accounts_by_client
                .values()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|id| crate::ScenarioAccountV2 {
                    id,
                    roles: vec!["member".into()],
                })
                .collect(),
            devices: labels
                .iter()
                .map(|client| crate::ScenarioDeviceV2 {
                    id: format!("device:{client}"),
                    account: accounts_by_client[client].clone(),
                    process: format!("process:{client}"),
                    client: client.clone(),
                })
                .collect(),
            processes: labels
                .iter()
                .map(|client| crate::ScenarioProcessV2 {
                    id: format!("process:{client}"),
                    binary_version: "mdk-test".into(),
                    policy_version: "marmot-convergence-v1".into(),
                    relays: vec![],
                })
                .collect(),
            groups: vec![],
            relays: vec![],
        }
    }

    #[test]
    fn sqlite_database_accounting_uses_real_sidecar_names() {
        assert_eq!(
            sqlite_database_files(std::path::Path::new("client.sqlite3")),
            [
                std::path::PathBuf::from("client.sqlite3"),
                std::path::PathBuf::from("client.sqlite3-wal"),
                std::path::PathBuf::from("client.sqlite3-shm"),
            ]
        );
    }
    async fn create_current_group_and_join(
        subject: &mut EngineHarnessSubject,
        creator: &str,
        invitees: &[String],
    ) {
        subject
            .create_group(SubjectCreateGroup {
                action_id: "create-outbound-contract",
                creator,
                name: "outbound-contract",
                invitees,
                required_features: &[],
                initial_admins: &[],
                pending: "unused-current-create",
            })
            .await
            .expect("current founding group is created");
        let welcomes = subject
            .poll_outbound(creator)
            .expect("founding welcomes are pollable");
        assert_eq!(welcomes.len(), invitees.len());
        for welcome in welcomes {
            assert_eq!(welcome.kind, SubjectOutboundKind::Welcome);
            assert!(!welcome.state_confirmation_required);
            subject
                .acknowledge_outbound(
                    creator,
                    &welcome.outbound_id,
                    SubjectOutboundOutcome::Accepted,
                )
                .await
                .expect("founding welcome publication is accepted");
        }
        subject.deliver_all().expect("deliver founding welcomes");
        subject
            .tick(invitees)
            .await
            .expect("invitees ingest founding welcomes");
    }

    #[test]
    fn engine_subject_tick_surfaces_engine_failures() {
        let error = ensure_tick_succeeded(vec![Err(EngineError::Backend(
            "converge buffered group: injected failure".into(),
        ))])
        .expect_err("tick must not discard the engine failure");
        assert_eq!(error.code, "backend");
        assert_eq!(error.category, SubjectFailureCategory::Resource);
        assert_eq!(error.message, "engine operation failed (backend)");
        assert!(!error.message.contains("converge buffered group"));
    }

    #[tokio::test]
    async fn admin_policy_naming_a_non_member_surfaces_unknown_member() {
        // The classification table cannot see the harness funnel, and vectors
        // carry no category. An admin key with no member leaf used to surface
        // as `Protocol`/`other` instead of `ExpectedRefusal`/`unknown_member`.
        let labels = vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        // carol stays out of the group.
        create_current_group_and_join(&mut subject, "alice", &labels[1..2]).await;

        let error = subject
            .update_admin_policy(SubjectUpdateAdminPolicy {
                action_id: None,
                client: "alice",
                admins: &[labels[0].clone(), labels[2].clone()],
                pending: None,
            })
            .await
            .expect_err("an admin policy naming a non-member must be refused");
        assert_eq!(error.category, SubjectFailureCategory::ExpectedRefusal);
        assert_eq!(error.code, "unknown_member");
    }

    #[test]
    fn implicit_topology_preserves_legacy_client_identity_seeds() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let subject = EngineHarnessSubject::new_with_topology(
            &labels,
            &crate::ScenarioTopologyV2::default(),
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");

        assert_eq!(subject.identity_seeds["alice"], pad32(b"alice"));
        assert_eq!(subject.identity_seeds["bob"], pad32(b"bob"));
    }

    #[test]
    fn explicit_topology_shares_account_identity_across_devices() {
        let labels = vec!["alice-phone".to_owned(), "alice-laptop".to_owned()];
        let topology = account_topology(&labels, |_| "account:alice".into());
        let subject = EngineHarnessSubject::new_with_topology(
            &labels,
            &topology,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");

        assert_eq!(
            subject.identity_seeds["alice-phone"],
            subject.identity_seeds["alice-laptop"]
        );
        assert_eq!(
            subject.identity_seeds["alice-phone"],
            pad32(b"account:alice")
        );
    }

    #[test]
    fn decryptability_probe_rejects_matching_logical_id_from_wrong_account() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let topology = account_topology(&labels, |client| format!("account:{client}"));
        let subject = EngineHarnessSubject::new_with_topology(
            &labels,
            &topology,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        let logical_id = Some("shared-logical-id".into());
        let matching = ScenarioInputLedgerEntry {
            logical_id: logical_id.clone(),
            sender: "account:alice".into(),
            ..Default::default()
        };
        let normalized = subject
            .attributed_probe_ledger("alice", &logical_id, std::slice::from_ref(&matching))
            .expect("authenticated account matches expected client");
        assert_eq!(normalized.sender, "alice");

        let wrong_account = ScenarioInputLedgerEntry {
            sender: "account:bob".into(),
            ..matching
        };
        assert!(
            subject
                .attributed_probe_ledger("alice", &logical_id, &[wrong_account])
                .is_none(),
            "a matching logical id cannot hide the wrong authenticated account"
        );
    }

    #[tokio::test]
    async fn outbound_poll_is_non_destructive_and_acknowledgement_is_idempotent() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        assert!(
            subject
                .descriptor()
                .supports(SubjectCapability::OutboundPublication)
        );
        create_current_group_and_join(&mut subject, "alice", &labels[1..]).await;

        subject
            .send_application(SubjectSendApplication {
                action_id: "app-1",
                sender: "alice",
                payload: "hello",
            })
            .await
            .expect("application send succeeds");
        let first = subject
            .poll_outbound("alice")
            .expect("application publication is pollable");
        let second = subject
            .poll_outbound("alice")
            .expect("polling is non-destructive");
        assert_eq!(first, second);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, SubjectOutboundKind::GroupMessage);
        assert!(!first[0].state_confirmation_required);

        subject
            .acknowledge_outbound(
                "alice",
                &first[0].outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("application publication is accepted");
        subject
            .acknowledge_outbound(
                "alice",
                &first[0].outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("same acknowledgement is idempotent");
        let contradiction = subject
            .acknowledge_outbound(
                "alice",
                &first[0].outbound_id,
                SubjectOutboundOutcome::ReachedNoEndpoint,
            )
            .await
            .expect_err("contradictory acknowledgement is rejected");
        assert_eq!(contradiction.code, "outbound_already_resolved");
        assert!(
            subject
                .poll_outbound("alice")
                .expect("resolved publication is absent")
                .is_empty()
        );

        subject.deliver_all().expect("deliver application message");
        subject
            .tick(&["bob".to_owned()])
            .await
            .expect("bob ingests application message");
        assert_eq!(
            subject
                .client_mut("bob")
                .expect("bob exists")
                .received_app_payloads(),
            vec![b"hello".to_vec()]
        );
    }

    #[tokio::test]
    async fn outbound_poll_preserves_emission_order_past_single_digit_handles() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &labels[1..]).await;

        for index in 0..12 {
            subject
                .send_application(SubjectSendApplication {
                    action_id: &format!("app-{index}"),
                    sender: "alice",
                    payload: &format!("payload-{index}"),
                })
                .await
                .expect("application send succeeds");
        }

        let outbound = subject
            .poll_outbound("alice")
            .expect("application publications are pollable");
        let sequences = outbound
            .iter()
            .map(|artifact| {
                outbound_sequence(&artifact.outbound_id)
                    .expect("polled artifact has a numeric adapter handle")
            })
            .collect::<Vec<_>>();
        assert_eq!(sequences, (1..=12).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn pending_publication_identity_is_scoped_by_client() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Legacy,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        for label in &labels {
            subject
                .create_group(SubjectCreateGroup {
                    action_id: "create-independent-group",
                    creator: label,
                    name: "independent-group",
                    invitees: &[],
                    required_features: &[],
                    initial_admins: &[],
                    pending: "unused-empty-create",
                })
                .await
                .expect("independent legacy group is created");
        }

        for (client, pending, name) in [
            ("alice", "alice-first", "alice-first-name"),
            ("bob", "bob-first", "bob-first-name"),
        ] {
            subject
                .update_group_data(SubjectUpdateGroupData {
                    action_id: pending,
                    client,
                    name: Some(name),
                    description: None,
                    pending,
                })
                .await
                .expect("group-data update produces pending publication");
        }
        assert_eq!(
            subject.pending_refs["alice-first"].pending, subject.pending_refs["bob-first"].pending,
            "the regression requires equal per-engine pending counters"
        );
        let alice_first = subject
            .poll_outbound("alice")
            .expect("alice publication is pollable")
            .pop()
            .expect("alice commit exists");
        let bob_first = subject
            .poll_outbound("bob")
            .expect("bob publication is pollable")
            .pop()
            .expect("bob commit exists");
        subject
            .acknowledge_outbound(
                "bob",
                &bob_first.outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("bob confirms only bob's staged state");
        subject
            .acknowledge_outbound(
                "alice",
                &alice_first.outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("bob's equal pending counter cannot suppress alice confirmation");
        assert_eq!(
            subject.client("alice").expect("alice exists").group_name(),
            "alice-first-name"
        );
        assert_eq!(
            subject.client("bob").expect("bob exists").group_name(),
            "bob-first-name"
        );

        for (client, pending, name) in [
            ("alice", "alice-second", "alice-rolled-back-name"),
            ("bob", "bob-second", "bob-second-name"),
        ] {
            subject
                .update_group_data(SubjectUpdateGroupData {
                    action_id: pending,
                    client,
                    name: Some(name),
                    description: None,
                    pending,
                })
                .await
                .expect("second group-data update produces pending publication");
        }
        assert_eq!(
            subject.pending_refs["alice-second"].pending,
            subject.pending_refs["bob-second"].pending,
            "the rollback regression also requires colliding pending counters"
        );
        let alice_second = subject
            .poll_outbound("alice")
            .expect("alice second publication is pollable")
            .pop()
            .expect("alice second commit exists");
        let bob_second = subject
            .poll_outbound("bob")
            .expect("bob second publication is pollable")
            .pop()
            .expect("bob second commit exists");
        subject
            .acknowledge_outbound(
                "alice",
                &alice_second.outbound_id,
                SubjectOutboundOutcome::ReachedNoEndpoint,
            )
            .await
            .expect("alice rolls back only alice's staged state");
        assert_eq!(
            subject
                .poll_outbound("bob")
                .expect("bob publication remains unresolved"),
            vec![bob_second.clone()]
        );
        subject
            .acknowledge_outbound(
                "bob",
                &bob_second.outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("bob publication remains acknowledgeable");
        assert_eq!(
            subject.client("alice").expect("alice exists").group_name(),
            "alice-first-name"
        );
        assert_eq!(
            subject.client("bob").expect("bob exists").group_name(),
            "bob-second-name"
        );
        assert!(subject.pending_refs.is_empty());
    }

    #[tokio::test]
    async fn accepted_publication_before_restart_cannot_confirm_reused_pending_ref() {
        let labels = vec!["alice".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::TempFileBackedSqlite,
        )
        .expect("file-backed engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &[]).await;

        async fn update_and_accept(subject: &mut EngineHarnessSubject, action_id: &str) {
            subject
                .update_group_data(SubjectUpdateGroupData {
                    action_id,
                    client: "alice",
                    name: Some(action_id),
                    description: None,
                    pending: action_id,
                })
                .await
                .expect("group-data update produces pending publication");
            let outbound = subject
                .poll_outbound("alice")
                .expect("group-data publication is pollable");
            assert_eq!(outbound.len(), 1);
            assert!(outbound[0].state_confirmation_required);
            subject
                .acknowledge_outbound(
                    "alice",
                    &outbound[0].outbound_id,
                    SubjectOutboundOutcome::Accepted,
                )
                .await
                .expect("accepted publication confirms staged state");
        }

        update_and_accept(&mut subject, "before-restart").await;
        subject
            .restart("alice")
            .expect("file-backed client restarts");

        // The fresh engine starts issuing process-local pending references
        // from the beginning. The second post-restart update therefore reuses
        // the reference held by the accepted pre-restart publication.
        update_and_accept(&mut subject, "after-restart-first").await;
        update_and_accept(&mut subject, "after-restart-reused-ref").await;

        assert_eq!(
            subject.client("alice").expect("alice exists").group_name(),
            "after-restart-reused-ref",
            "an accepted artifact must confirm its own engine incarnation"
        );
    }

    #[tokio::test]
    async fn evolution_commit_acknowledgement_and_welcome_outcome_are_independent() {
        let labels = vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &labels[1..2]).await;
        let prior_epoch = subject.client("alice").expect("alice exists").epoch().0;

        subject
            .invite_members(SubjectInviteMembers {
                action_id: "invite-carol",
                inviter: "alice",
                invitees: &labels[2..],
                pending: "invite-carol-pending",
            })
            .await
            .expect("invite produces outbound work");
        let outbound = subject
            .poll_outbound("alice")
            .expect("invite artifacts are pollable");
        assert_eq!(outbound.len(), 2);
        let commit = outbound
            .iter()
            .find(|artifact| artifact.state_confirmation_required)
            .expect("commit requires state confirmation");
        let welcome = outbound
            .iter()
            .find(|artifact| artifact.kind == SubjectOutboundKind::Welcome)
            .expect("welcome is an independent obligation");
        assert!(!welcome.state_confirmation_required);

        subject
            .acknowledge_outbound(
                "alice",
                &commit.outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("accepted commit confirms local state");
        assert_eq!(
            subject.client("alice").expect("alice exists").epoch().0,
            prior_epoch + 1
        );
        assert_eq!(
            subject
                .poll_outbound("alice")
                .expect("welcome remains independently pending"),
            vec![welcome.clone()]
        );

        subject
            .acknowledge_outbound(
                "alice",
                &welcome.outbound_id,
                SubjectOutboundOutcome::ReachedNoEndpoint,
            )
            .await
            .expect("failed welcome does not roll back an accepted commit");
        assert_eq!(
            subject.client("alice").expect("alice exists").epoch().0,
            prior_epoch + 1
        );
        assert!(
            subject
                .poll_outbound("alice")
                .expect("both obligations are resolved")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn accepted_welcome_blocks_later_definite_commit_failure() {
        let labels = vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &labels[1..2]).await;

        subject
            .invite_members(SubjectInviteMembers {
                action_id: "invite-carol",
                inviter: "alice",
                invitees: &labels[2..],
                pending: "invite-carol-pending",
            })
            .await
            .expect("invite produces outbound work");
        let outbound = subject
            .poll_outbound("alice")
            .expect("invite artifacts are pollable");
        let commit = outbound
            .iter()
            .find(|artifact| artifact.state_confirmation_required)
            .expect("commit requires state confirmation")
            .clone();
        let welcome = outbound
            .iter()
            .find(|artifact| artifact.kind == SubjectOutboundKind::Welcome)
            .expect("invite produces a Welcome")
            .clone();
        let pending_snapshot = subject
            .client("alice")
            .expect("alice exists")
            .canonical_state_snapshot();

        subject
            .acknowledge_outbound(
                "alice",
                &welcome.outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("Welcome publication is accepted independently");
        let failure = subject
            .acknowledge_outbound(
                "alice",
                &commit.outbound_id,
                SubjectOutboundOutcome::ReachedNoEndpoint,
            )
            .await
            .expect_err("accepted sibling prevents definite publication rollback");
        assert_eq!(failure.code, "outbound_already_exposed");
        assert_eq!(
            subject
                .poll_outbound("alice")
                .expect("commit remains unresolved"),
            vec![commit.clone()]
        );
        assert_eq!(
            subject
                .client("alice")
                .expect("alice exists")
                .canonical_state_snapshot(),
            pending_snapshot
        );
        subject
            .acknowledge_outbound(
                "alice",
                &commit.outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("commit remains acceptably acknowledgeable");
        subject
            .acknowledge_outbound(
                "alice",
                &welcome.outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("the accepted Welcome outcome remains idempotent");
    }

    #[tokio::test]
    async fn no_endpoint_commit_outcome_rolls_back_the_complete_unexposed_publication() {
        let labels = vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &labels[1..2]).await;
        let prior_epoch = subject.client("alice").expect("alice exists").epoch().0;

        subject
            .invite_members(SubjectInviteMembers {
                action_id: "invite-carol",
                inviter: "alice",
                invitees: &labels[2..],
                pending: "invite-carol-pending",
            })
            .await
            .expect("invite produces outbound work");
        let outbound = subject
            .poll_outbound("alice")
            .expect("invite artifacts are pollable");
        assert_eq!(subject.bus.queued_len(), 2);
        assert!(
            outbound
                .iter()
                .any(|artifact| artifact.kind == SubjectOutboundKind::Welcome)
        );
        let commit = outbound
            .iter()
            .find(|artifact| artifact.state_confirmation_required)
            .expect("commit requires state confirmation");

        subject
            .acknowledge_outbound(
                "alice",
                &commit.outbound_id,
                SubjectOutboundOutcome::ReachedNoEndpoint,
            )
            .await
            .expect("unexposed commit failure rolls back");
        assert_eq!(
            subject.client("alice").expect("alice exists").epoch().0,
            prior_epoch
        );
        assert!(
            subject
                .poll_outbound("alice")
                .expect("rollback resolves the complete publication")
                .is_empty()
        );

        assert_eq!(subject.bus.queued_len(), 0);
        subject
            .deliver_all()
            .expect("rolled-back artifacts are absent from the bus");
        subject
            .tick(&["bob".to_owned(), "carol".to_owned()])
            .await
            .expect("no rolled-back artifact is ingested");
        assert_eq!(subject.client("bob").unwrap().epoch().0, prior_epoch);
        assert!(!subject.client("carol").unwrap().has_active_group());
    }

    #[tokio::test]
    async fn exposed_welcome_prevents_partial_commit_retraction_and_rollback() {
        let labels = vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &labels[1..2]).await;
        subject
            .invite_members(SubjectInviteMembers {
                action_id: "invite-carol",
                inviter: "alice",
                invitees: &labels[2..],
                pending: "invite-carol-pending",
            })
            .await
            .expect("invite produces outbound work");
        let outbound = subject
            .poll_outbound("alice")
            .expect("invite artifacts are pollable");
        let commit = outbound
            .iter()
            .find(|artifact| artifact.state_confirmation_required)
            .expect("commit requires state confirmation");
        let pending_snapshot = subject
            .client("alice")
            .expect("alice exists")
            .canonical_state_snapshot();
        subject
            .withhold_message(
                &crate::ScenarioMessageSelectorV2 {
                    sender: Some("alice".into()),
                    class: Some(crate::ScenarioTransportClass::Commit),
                    ..Default::default()
                },
                "commit",
            )
            .unwrap();
        subject
            .deliver_all()
            .expect("only the welcome reaches carol");
        subject.tick(&labels[2..]).await.unwrap();
        assert!(subject.client("carol").unwrap().has_active_group());

        let error = subject
            .acknowledge_outbound(
                "alice",
                &commit.outbound_id,
                SubjectOutboundOutcome::ReachedNoEndpoint,
            )
            .await
            .expect_err("exposed sibling prevents definite rollback");
        assert_eq!(error.code, "outbound_already_exposed");
        assert_eq!(
            subject
                .poll_outbound("alice")
                .expect("failed rollback leaves every obligation pending"),
            outbound
        );
        assert_eq!(
            subject
                .client("alice")
                .expect("alice exists")
                .canonical_state_snapshot(),
            pending_snapshot
        );
        subject.release_withheld("commit").unwrap();
        subject.deliver_all().unwrap();
        subject.tick(&labels[1..2]).await.unwrap();
        assert_eq!(subject.client("bob").unwrap().members().len(), 3);
    }

    #[tokio::test]
    async fn no_endpoint_outcome_is_rejected_after_recipient_exposure() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        subject
            .create_group(SubjectCreateGroup {
                action_id: "create-exposed-welcome",
                creator: "alice",
                name: "exposed-welcome",
                invitees: &labels[1..],
                required_features: &[],
                initial_admins: &[],
                pending: "unused-current-create",
            })
            .await
            .expect("current founding group is created");
        let welcome = subject
            .poll_outbound("alice")
            .expect("welcome is pollable")
            .pop()
            .expect("welcome exists");
        subject.deliver_all().expect("expose welcome to bob");
        let error = subject
            .acknowledge_outbound(
                "alice",
                &welcome.outbound_id,
                SubjectOutboundOutcome::ReachedNoEndpoint,
            )
            .await
            .expect_err("exposed artifact cannot be declared unpublished");
        assert_eq!(error.code, "outbound_already_exposed");
        assert_eq!(
            subject
                .poll_outbound("alice")
                .expect("failed acknowledgement leaves work pending"),
            vec![welcome]
        );
    }

    #[tokio::test]
    async fn empty_creation_confirms_without_synthetic_outbound_work() {
        let labels = vec!["alice".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Legacy,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");

        subject
            .create_group(SubjectCreateGroup {
                action_id: "create-empty-group",
                creator: "alice",
                name: "empty-group",
                invitees: &[],
                required_features: &[],
                initial_admins: &[],
                pending: "no-publication-needed",
            })
            .await
            .expect("empty legacy group is created");

        assert!(
            subject
                .poll_outbound("alice")
                .expect("no synthetic artifact is invented")
                .is_empty()
        );
        assert!(
            subject
                .client("alice")
                .expect("alice exists")
                .pending_work_observation()
                .engine
                .is_empty(),
            "a no-op publication must not strand pending MLS state"
        );
    }

    #[tokio::test]
    async fn create_confirms_on_first_welcome_acceptance_and_keeps_other_welcomes_independent() {
        let labels = vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Legacy,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        subject
            .create_group(SubjectCreateGroup {
                action_id: "create-explicit",
                creator: "alice",
                name: "explicit-create",
                invitees: &labels[1..],
                required_features: &[],
                initial_admins: &[],
                pending: "create-pending",
            })
            .await
            .expect("create produces welcomes");
        let outbound = subject
            .poll_outbound("alice")
            .expect("welcomes are pollable");
        assert_eq!(outbound.len(), 2);
        assert!(
            outbound
                .iter()
                .all(|artifact| artifact.state_confirmation_required)
        );

        subject
            .acknowledge_outbound(
                "alice",
                &outbound[0].outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("first exposed legacy welcome confirms creation");
        assert_eq!(
            subject
                .poll_outbound("alice")
                .expect("second welcome remains pending"),
            vec![outbound[1].clone()]
        );
        subject
            .acknowledge_outbound(
                "alice",
                &outbound[1].outbound_id,
                SubjectOutboundOutcome::ReachedNoEndpoint,
            )
            .await
            .expect("later welcome failure cannot roll back confirmed creation");
        assert!(
            subject
                .poll_outbound("alice")
                .expect("legacy obligations are resolved")
                .is_empty()
        );
        assert_eq!(subject.client("alice").expect("alice exists").epoch().0, 1);
    }

    #[tokio::test]
    async fn scheduled_group_evolution_waits_for_public_outbound_acknowledgement() {
        let labels = vec!["alice".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &[]).await;
        let prior_epoch = subject.client("alice").expect("alice exists").epoch().0;

        let alice = subject.client_mut("alice").expect("alice exists");
        alice.request_disband().await.expect("request disband");
        alice
            .advance_convergence()
            .await
            .expect("scheduled convergence emits terminal commit");
        assert!(matches!(
            subject
                .client("alice")
                .expect("alice exists")
                .canonical_state_snapshot(),
            ConformanceCanonicalStateSnapshot::Live(_)
        ));

        let outbound = subject
            .poll_outbound("alice")
            .expect("scheduled commit is pollable");
        assert_eq!(outbound.len(), 1);
        assert!(outbound[0].state_confirmation_required);
        subject
            .acknowledge_outbound(
                "alice",
                &outbound[0].outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("scheduled commit acknowledgement applies the evolution");
        assert_eq!(
            subject.client("alice").expect("alice exists").epoch().0,
            prior_epoch + 1
        );
    }

    #[tokio::test]
    async fn regenerated_queued_intent_retries_then_retires_through_outbound_acknowledgement() {
        let labels = vec![
            "alice".to_owned(),
            "bob".to_owned(),
            "carol".to_owned(),
            "david".to_owned(),
        ];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &labels[1..3]).await;

        subject
            .invite_members(SubjectInviteMembers {
                action_id: "invite-david",
                inviter: "alice",
                invitees: &labels[3..],
                pending: "invite-david-pending",
            })
            .await
            .expect("invite produces outbound work");
        let invite_commit = subject
            .poll_outbound("alice")
            .expect("invite publication is pollable")
            .into_iter()
            .find(|artifact| artifact.state_confirmation_required)
            .expect("invite commit requires confirmation");
        subject
            .acknowledge_outbound(
                "alice",
                &invite_commit.outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("invite commit publication is accepted");
        subject.deliver_all().expect("deliver invite artifacts");
        let ingest = subject
            .client_mut("carol")
            .expect("carol exists")
            .tick_ingest_only()
            .await;
        assert!(
            ingest.iter().any(|outcome| matches!(
                outcome,
                Ok(cgka_traits::ingest::IngestOutcome::Buffered { .. })
            )),
            "carol must buffer the invite commit before attempting an app send: {ingest:?}"
        );
        subject
            .send_application(SubjectSendApplication {
                action_id: "queued-app",
                sender: "carol",
                payload: "queued while convergence is live",
            })
            .await
            .expect("application intent is queued");
        assert!(
            subject
                .poll_outbound("carol")
                .expect("queued application has not emitted yet")
                .is_empty()
        );
        subject
            .advance_time(1_000)
            .await
            .expect("advance through the pinned settlement window");

        subject
            .client_mut("carol")
            .expect("carol exists")
            .advance_convergence()
            .await
            .expect("carol settles and regenerates queued application");
        let first = subject
            .poll_outbound("carol")
            .expect("regenerated application is pollable");
        assert_eq!(first.len(), 1);
        assert!(first[0].regenerated_queued_intent);
        subject
            .acknowledge_outbound(
                "carol",
                &first[0].outbound_id,
                SubjectOutboundOutcome::ReachedNoEndpoint,
            )
            .await
            .expect("definite failure re-arms the queued intent");

        subject
            .client_mut("carol")
            .expect("carol exists")
            .advance_convergence()
            .await
            .expect("carol retries the queued application");
        let retry = subject
            .poll_outbound("carol")
            .expect("retried application is pollable");
        assert_eq!(retry.len(), 1);
        assert!(retry[0].regenerated_queued_intent);
        assert_ne!(retry[0].outbound_id, first[0].outbound_id);
        subject
            .acknowledge_outbound(
                "carol",
                &retry[0].outbound_id,
                SubjectOutboundOutcome::Accepted,
            )
            .await
            .expect("accepted retry retires the queued intent");
        subject
            .client_mut("carol")
            .expect("carol exists")
            .advance_convergence()
            .await
            .expect("no queued retry remains");
        assert!(
            subject
                .poll_outbound("carol")
                .expect("retired queued intent stays absent")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn engine_subject_virtual_time_is_shared_while_participant_wakes_are_selected() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        assert!(
            subject
                .descriptor()
                .supports(SubjectCapability::VirtualTime)
        );

        for label in &labels {
            subject
                .create_group(SubjectCreateGroup {
                    action_id: "create-virtual-time",
                    creator: label,
                    name: "virtual-time",
                    invitees: &[],
                    required_features: &[],
                    initial_admins: &[],
                    pending: "unused",
                })
                .await
                .expect("founding group is created");
            let client = subject.client_mut(label).expect("client exists");
            client.request_disband().await.expect("request disband");
            client
                .advance_convergence()
                .await
                .expect("prepare disband commit");
            let outbound = subject
                .poll_outbound(label)
                .expect("disband commit is pollable");
            assert!(!outbound.is_empty(), "disband emits outbound work");
            for artifact in outbound {
                subject
                    .acknowledge_outbound(
                        label,
                        &artifact.outbound_id,
                        SubjectOutboundOutcome::Accepted,
                    )
                    .await
                    .expect("accept disband publication");
            }
            subject
                .client_mut(label)
                .expect("client exists")
                .advance_convergence()
                .await
                .expect("open collecting pass");
        }

        subject
            .advance_time(999)
            .await
            .expect("advance before cutoff");
        subject
            .tick(&["alice".to_owned()])
            .await
            .expect("wake alice before cutoff");
        for label in &labels {
            assert!(matches!(
                subject
                    .client(label)
                    .expect("client exists")
                    .canonical_state_snapshot(),
                ConformanceCanonicalStateSnapshot::Live(_)
            ));
        }

        subject.advance_time(1).await.expect("advance to cutoff");
        subject
            .tick(&["alice".to_owned()])
            .await
            .expect("wake alice at cutoff");
        assert!(matches!(
            subject
                .client("alice")
                .expect("alice exists")
                .canonical_state_snapshot(),
            ConformanceCanonicalStateSnapshot::Disbanded(_)
        ));
        assert!(matches!(
            subject
                .client("bob")
                .expect("bob exists")
                .canonical_state_snapshot(),
            ConformanceCanonicalStateSnapshot::Live(_)
        ));

        subject
            .tick(&["bob".to_owned()])
            .await
            .expect("wake bob without advancing time again");
        assert!(matches!(
            subject
                .client("bob")
                .expect("bob exists")
                .canonical_state_snapshot(),
            ConformanceCanonicalStateSnapshot::Disbanded(_)
        ));
    }

    #[tokio::test]
    async fn structural_progress_is_stable_sanitized_and_names_publication_work() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &labels[1..]).await;

        let settled = subject.structural_progress().expect("progress snapshot");
        assert!(settled.is_quiescent(), "settled snapshot: {settled:#?}");
        assert_eq!(
            settled.structural_token,
            subject
                .structural_progress()
                .expect("repeat progress snapshot")
                .structural_token,
            "unchanged structure must have a stable token"
        );

        subject
            .send_application(SubjectSendApplication {
                action_id: "structural-app",
                sender: "alice",
                payload: "pending publication",
            })
            .await
            .expect("application emits outbound work");
        let pending = subject.structural_progress().expect("pending progress");
        assert_ne!(pending.structural_token, settled.structural_token);
        assert_eq!(pending.outbound_awaiting_acknowledgement, 1);
        assert_eq!(pending.transport_queued_messages, 1);

        let encoded = serde_json::to_string(&pending).expect("progress serializes");
        for forbidden in [
            "group_id",
            "message_id",
            "account_id",
            "payload",
            "ciphertext",
            "pubkey",
        ] {
            assert!(
                !encoded.contains(forbidden),
                "progress leaked forbidden field name {forbidden}: {encoded}"
            );
        }
    }

    #[tokio::test]
    async fn fixed_point_reports_manual_ack_blocker_then_settles() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &labels[1..]).await;
        subject
            .send_application(SubjectSendApplication {
                action_id: "manual-ack-app",
                sender: "alice",
                payload: "manual ack",
            })
            .await
            .expect("application emits outbound work");

        let blocked = drive_subject_to_quiescence(
            &mut subject,
            &labels,
            &QuiescencePolicy {
                outbound: QuiescenceOutboundPolicy::Manual,
                ..QuiescencePolicy::default()
            },
            7,
        )
        .await
        .expect("manual fixed point reports a terminal observation");
        assert!(matches!(blocked.status, QuiescenceStatus::Blocked { .. }));
        assert!(
            blocked
                .final_progress
                .blocking_subsystems()
                .contains(&"outbound_acknowledgement")
        );

        let settled =
            drive_subject_to_quiescence(&mut subject, &labels, &QuiescencePolicy::default(), 8)
                .await
                .expect("automatic publication and delivery settle");
        assert_eq!(settled.status, QuiescenceStatus::Quiescent);
        assert!(settled.final_progress.is_quiescent());
    }

    #[tokio::test]
    async fn fixed_point_advances_exactly_to_engine_wake() {
        let labels = vec!["alice".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &[]).await;
        let alice = subject.client_mut("alice").expect("alice exists");
        alice.request_disband().await.expect("request disband");
        alice
            .advance_convergence()
            .await
            .expect("prepare disband commit");
        for artifact in subject
            .poll_outbound("alice")
            .expect("disband publication is pollable")
        {
            subject
                .acknowledge_outbound(
                    "alice",
                    &artifact.outbound_id,
                    SubjectOutboundOutcome::Accepted,
                )
                .await
                .expect("accept disband publication");
        }
        subject
            .client_mut("alice")
            .expect("alice exists")
            .advance_convergence()
            .await
            .expect("open collecting pass");

        let before = subject.structural_progress().expect("scheduled progress");
        assert_eq!(before.earliest_next_wake_monotonic_ms, Some(1_000));
        let settled =
            drive_subject_to_quiescence(&mut subject, &labels, &QuiescencePolicy::default(), 9)
                .await
                .expect("fixed point settles disband");
        assert_eq!(settled.status, QuiescenceStatus::Quiescent);
        assert_eq!(
            settled.virtual_time_advanced_ms, 1_000,
            "before={before:#?}; settled={settled:#?}"
        );
        assert!(matches!(
            subject
                .client("alice")
                .expect("alice exists")
                .canonical_state_snapshot(),
            ConformanceCanonicalStateSnapshot::Disbanded(_)
        ));
    }

    #[tokio::test]
    async fn structural_wake_rebases_across_restart_without_granting_fresh_time() {
        let labels = vec!["alice".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::TempFileBackedSqlite,
        )
        .expect("file-backed engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &[]).await;
        let alice = subject.client_mut("alice").expect("alice exists");
        alice.request_disband().await.expect("request disband");
        alice
            .advance_convergence()
            .await
            .expect("prepare disband commit");
        for artifact in subject
            .poll_outbound("alice")
            .expect("disband publication is pollable")
        {
            subject
                .acknowledge_outbound(
                    "alice",
                    &artifact.outbound_id,
                    SubjectOutboundOutcome::Accepted,
                )
                .await
                .expect("accept disband publication");
        }
        subject
            .client_mut("alice")
            .expect("alice exists")
            .advance_convergence()
            .await
            .expect("open collecting pass");
        subject
            .advance_time(400)
            .await
            .expect("advance partway to cutoff");
        subject
            .restart("alice")
            .expect("restart file-backed client");

        let restarted = subject.structural_progress().expect("restarted progress");
        assert_eq!(restarted.current_monotonic_ms, 400);
        assert_eq!(restarted.earliest_next_wake_monotonic_ms, Some(1_000));
        let settled =
            drive_subject_to_quiescence(&mut subject, &labels, &QuiescencePolicy::default(), 10)
                .await
                .expect("restarted fixed point settles");
        assert_eq!(settled.status, QuiescenceStatus::Quiescent);
        assert_eq!(settled.virtual_time_advanced_ms, 600);
    }

    #[tokio::test]
    async fn fixed_point_names_withheld_transport_without_spinning() {
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .expect("engine subject constructs");
        create_current_group_and_join(&mut subject, "alice", &labels[1..]).await;
        subject
            .send_application(SubjectSendApplication {
                action_id: "withheld-app",
                sender: "alice",
                payload: "withheld",
            })
            .await
            .expect("application emits outbound work");
        for artifact in subject
            .poll_outbound("alice")
            .expect("application is pollable")
        {
            subject
                .acknowledge_outbound(
                    "alice",
                    &artifact.outbound_id,
                    SubjectOutboundOutcome::Accepted,
                )
                .await
                .expect("transport accepted the application");
        }
        subject
            .withhold_message(
                &crate::ScenarioMessageSelectorV2 {
                    action_id: Some("withheld-app".into()),
                    class: Some(crate::ScenarioTransportClass::Application),
                    ..Default::default()
                },
                "withheld",
            )
            .expect("withhold application");

        let blocked =
            drive_subject_to_quiescence(&mut subject, &labels, &QuiescencePolicy::default(), 10)
                .await
                .expect("withheld transport produces an observation");
        assert_eq!(blocked.iterations, 0);
        assert!(matches!(blocked.status, QuiescenceStatus::Blocked { .. }));
        assert!(
            blocked
                .final_progress
                .blocking_subsystems()
                .contains(&"transport_delayed")
        );
    }

    fn two_client_create_then_send(name: &str) -> crate::ScenarioSpec {
        crate::ScenarioSpec {
            name: name.to_owned(),
            spec_version: "2".to_owned(),
            topology: Default::default(),
            clients: vec!["alice".into(), "bob".into()],
            steps: vec![
                crate::ScenarioStep::CreateGroup {
                    creator: "alice".into(),
                    name: "room".into(),
                    invitees: vec!["bob".into()],
                    required_features: Vec::new(),
                    initial_admins: None,
                    pending: "create".into(),
                },
                crate::ScenarioStep::SendAppMessage {
                    sender: "alice".into(),
                    payload: "must-not-run".into(),
                },
            ],
        }
    }

    fn assert_no_welcome_marker(value: &impl serde::Serialize) {
        let encoded = serde_json::to_string(value).expect("value serializes");
        assert!(
            !encoded.contains(crate::client::WELCOME_WRAP_REFUSAL_MARKER),
            "serialized evidence leaked the synthetic Welcome marker"
        );
    }

    async fn refused_welcome_create_report(
        protocol_profile: ProtocolProfile,
        storage_mode: HarnessStorageMode,
    ) -> (
        EngineHarnessSubject,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        crate::ScenarioReport,
    ) {
        let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let mut subject = EngineHarnessSubject::new_with_welcome_wrap_refusal(
            &labels,
            protocol_profile,
            storage_mode,
            refuse.clone(),
        )
        .expect("subject constructs");
        let spec = two_client_create_then_send("refused-welcome-create/v1");
        let report = crate::run_scenario_report_with_subject(&spec, None, Vec::new(), &mut subject)
            .await
            .expect("refused create remains a serializable report");
        (subject, refuse, report)
    }

    fn assert_create_refused_without_marker(report: &crate::ScenarioReport) {
        assert_eq!(report.step_log.len(), 1);
        let crate::ScenarioStepStatus::Failed {
            kind,
            category,
            message,
        } = &report.step_log[0].status
        else {
            panic!("first step must fail");
        };
        assert_eq!(report.step_log[0].step_type, "create_group");
        assert_eq!(kind, "peeler");
        assert_eq!(*category, SubjectFailureCategory::Protocol);
        assert_eq!(message, "engine operation failed (peeler)");
        assert!(!message.contains(crate::client::WELCOME_WRAP_REFUSAL_MARKER));
        assert_no_welcome_marker(report);
    }

    #[tokio::test]
    async fn refused_welcome_create_is_reportable_for_both_protocol_profiles() {
        for protocol_profile in [ProtocolProfile::Legacy, ProtocolProfile::Current] {
            let (subject, _, report) =
                refused_welcome_create_report(protocol_profile, HarnessStorageMode::InMemorySqlite)
                    .await;
            assert_create_refused_without_marker(&report);
            assert!(subject.scenario_groups.is_empty());
            assert!(subject.pending_refs.is_empty());
            assert!(subject.outbound_records.is_empty());

            let capsule = crate::FailureCapsuleV1::from_report(
                report.clone(),
                crate::FailureCapsuleSensitivity::SyntheticShareable,
                Vec::new(),
                None,
            )
            .expect("portable capsule builds");
            assert_eq!(
                capsule.sensitivity,
                crate::FailureCapsuleSensitivity::SyntheticShareable
            );
            assert!(capsule.byte_replay.is_none());
            assert_eq!(capsule.failure.failure_kind, "scenario_step_failed:peeler");
            assert_eq!(
                capsule.failure.first_failing_action_id.as_deref(),
                Some("step-0:create_group")
            );
            assert_eq!(
                capsule.failure.classification,
                crate::TerminalOutcomeClassification::TerminalProtocolFailure
            );
            assert_no_welcome_marker(&capsule);
            let capsule_dir = tempfile::tempdir().expect("capsule dir");
            let capsule_path = capsule_dir.path().join("failure-capsule.v1.json");
            crate::write_failure_capsule(&capsule_path, &capsule).expect("capsule writes");
            let restored = crate::read_failure_capsule(&capsule_path).expect("capsule validates");
            assert!(restored.byte_replay.is_none());
            assert_no_welcome_marker(&restored);

            let spec = two_client_create_then_send("refused-welcome-create-trace/v1");
            let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
            let mut refused = EngineHarnessSubject::new_with_welcome_wrap_refusal(
                &["alice".into(), "bob".into()],
                protocol_profile,
                HarnessStorageMode::InMemorySqlite,
                refuse,
            )
            .expect("refused subject constructs");
            let error = crate::run_scenario_spec_with_subject(&spec, &mut refused)
                .await
                .expect_err("trace-only API maps the failed create");
            assert_eq!(error.kind, "peeler");
            assert_eq!(error.category, SubjectFailureCategory::Protocol);
            assert_eq!(error.message, "engine operation failed (peeler)");
            assert!(
                !error
                    .message
                    .contains(crate::client::WELCOME_WRAP_REFUSAL_MARKER)
            );
        }
    }

    #[tokio::test]
    async fn refused_welcome_create_reduction_preserves_original_failure_identity() {
        let (_, _, original) = refused_welcome_create_report(
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
        )
        .await;
        assert_create_refused_without_marker(&original);
        let original_fingerprint = crate::fingerprint_report_failure(&original)
            .expect("failed create report fingerprints before reduction");
        let original_identity = original_fingerprint.semantic_identity();
        assert_eq!(original_identity.failing_action_type, "create_group");
        assert_eq!(
            original_identity.failure_kind,
            "scenario_step_failed:peeler"
        );
        let original_capsule = crate::FailureCapsuleV1::from_report(
            original.clone(),
            crate::FailureCapsuleSensitivity::SyntheticShareable,
            Vec::new(),
            None,
        )
        .expect("original portable capsule builds before reduction");
        assert_no_welcome_marker(&original);
        assert_no_welcome_marker(&original_capsule);

        let reduced_spec = crate::ScenarioSpec {
            name: "refused-welcome-create-reduced/v1".to_owned(),
            spec_version: "2".to_owned(),
            topology: Default::default(),
            clients: vec!["alice".into(), "bob".into()],
            steps: vec![crate::ScenarioStep::CreateGroup {
                creator: "alice".into(),
                name: "room".into(),
                invitees: vec!["bob".into()],
                required_features: Vec::new(),
                initial_admins: None,
                pending: "create".into(),
            }],
        };
        let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut reduced_subject = EngineHarnessSubject::new_with_welcome_wrap_refusal(
            &["alice".into(), "bob".into()],
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
            refuse,
        )
        .expect("reduced subject constructs");
        let reduced = crate::run_scenario_report_with_subject(
            &reduced_spec,
            None,
            Vec::new(),
            &mut reduced_subject,
        )
        .await
        .expect("create-only reduction remains a serializable report");
        assert_create_refused_without_marker(&reduced);
        let reduced_identity = crate::fingerprint_report_failure(&reduced)
            .expect("reduced create report fingerprints")
            .semantic_identity();
        assert_eq!(reduced_identity, original_identity);
        assert_eq!(
            crate::fingerprint_report_failure(&original)
                .expect("original fingerprint remains computable")
                .semantic_identity(),
            original_identity
        );
        assert_no_welcome_marker(&original);
        assert_no_welcome_marker(&original_capsule);
    }

    #[tokio::test]
    async fn refused_create_releases_reservation_and_allows_a_later_named_create() {
        for storage_mode in [
            HarnessStorageMode::InMemorySqlite,
            HarnessStorageMode::TempFileBackedSqlite,
        ] {
            let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
            let labels = vec!["alice".to_owned(), "bob".to_owned()];
            let mut subject = EngineHarnessSubject::new_with_welcome_wrap_refusal(
                &labels,
                ProtocolProfile::Current,
                storage_mode,
                refuse.clone(),
            )
            .expect("subject constructs");
            let first = subject
                .create_group(SubjectCreateGroup {
                    action_id: "refused-create",
                    creator: "alice",
                    name: "first",
                    invitees: &labels[1..],
                    required_features: &[],
                    initial_admins: &[],
                    pending: "unused-first",
                })
                .await
                .expect_err("injected Welcome wrap must refuse create");
            assert_eq!(first.code, "peeler");
            assert!(subject.scenario_groups.is_empty());
            assert!(subject.pending_refs.is_empty());
            assert!(subject.outbound_records.is_empty());

            refuse.store(false, std::sync::atomic::Ordering::SeqCst);
            subject
                .create_group(SubjectCreateGroup {
                    action_id: "recovered-create",
                    creator: "alice",
                    name: "second",
                    invitees: &labels[1..],
                    required_features: &[],
                    initial_admins: &[],
                    pending: "unused-second",
                })
                .await
                .expect("later named create succeeds after the refusal is cleared");
            assert_eq!(subject.scenario_groups.len(), 0);
            assert!(subject.pending_refs.is_empty());
            let ledger = subject
                .client_mut("alice")
                .expect("creator")
                .scenario_input_ledger();
            assert!(
                ledger
                    .iter()
                    .all(|entry| entry.scenario_id != "refused-create"),
                "refused create must not leave a successful ledger row"
            );
        }
    }

    #[tokio::test]
    async fn profile_and_self_update_engine_refusals_recover_on_memory_and_file() {
        for storage_mode in [
            HarnessStorageMode::InMemorySqlite,
            HarnessStorageMode::TempFileBackedSqlite,
        ] {
            let labels = vec!["alice".to_owned(), "bob".to_owned()];
            let mut subject =
                EngineHarnessSubject::new(&labels, ProtocolProfile::Current, storage_mode)
                    .expect("subject constructs");

            let prejoin_profile = subject
                .update_group_data(SubjectUpdateGroupData {
                    action_id: "prejoin-profile",
                    client: "alice",
                    name: Some("too-early"),
                    description: None,
                    pending: "unused-prejoin-profile",
                })
                .await
                .expect_err("profile update before create is a typed engine refusal");
            assert_eq!(prejoin_profile.code, "other");
            assert_eq!(prejoin_profile.category, SubjectFailureCategory::Protocol);
            assert_eq!(prejoin_profile.message, "engine operation failed (other)");
            assert!(!prejoin_profile.message.contains("must create or join"));
            assert!(subject.pending_refs.is_empty());
            assert!(subject.outbound_records.is_empty());

            let prejoin_self_update = subject
                .self_update(SubjectSelfUpdate {
                    action_id: "prejoin-self-update",
                    client: "alice",
                    pending: "unused-prejoin-self-update",
                })
                .await
                .expect_err("self-update before create is a typed engine refusal");
            assert_eq!(prejoin_self_update.code, "other");
            assert_eq!(
                prejoin_self_update.category,
                SubjectFailureCategory::Protocol
            );
            assert_eq!(
                prejoin_self_update.message,
                "engine operation failed (other)"
            );
            assert!(!prejoin_self_update.message.contains("must create or join"));
            assert!(subject.pending_refs.is_empty());
            assert!(subject.outbound_records.is_empty());

            create_current_group_and_join(&mut subject, "alice", &labels[1..]).await;
            let outbound_after_join = subject.outbound_records.len();
            let pending_after_join = subject.pending_refs.len();

            let denied_profile = subject
                .update_group_data(SubjectUpdateGroupData {
                    action_id: "nonadmin-profile",
                    client: "bob",
                    name: Some("denied"),
                    description: None,
                    pending: "unused-nonadmin-profile",
                })
                .await
                .expect_err("non-admin profile update is a typed engine refusal");
            assert_eq!(denied_profile.code, "not_group_admin");
            assert_eq!(
                denied_profile.category,
                SubjectFailureCategory::ExpectedRefusal
            );
            assert_eq!(
                denied_profile.message,
                "engine operation failed (not_group_admin)"
            );
            assert!(!subject.pending_refs.contains_key("unused-nonadmin-profile"));
            assert_eq!(subject.outbound_records.len(), outbound_after_join);
            assert_eq!(subject.pending_refs.len(), pending_after_join);

            subject
                .update_group_data(SubjectUpdateGroupData {
                    action_id: "recovered-profile",
                    client: "alice",
                    name: Some("renamed"),
                    description: None,
                    pending: "recovered-profile",
                })
                .await
                .expect("admin profile update succeeds after sibling refusals");
            subject
                .self_update(SubjectSelfUpdate {
                    action_id: "recovered-self-update",
                    client: "bob",
                    pending: "recovered-self-update",
                })
                .await
                .expect("member self-update succeeds after sibling refusals");

            let alice_ids = subject
                .client_mut("alice")
                .expect("alice")
                .scenario_input_ledger()
                .into_iter()
                .map(|entry| entry.scenario_id)
                .collect::<Vec<_>>();
            let bob_ids = subject
                .client_mut("bob")
                .expect("bob")
                .scenario_input_ledger()
                .into_iter()
                .map(|entry| entry.scenario_id)
                .collect::<Vec<_>>();
            for refused in ["prejoin-profile", "prejoin-self-update"] {
                assert!(
                    !alice_ids.iter().any(|id| id == refused),
                    "refused {refused} must not leave a successful alice ledger row: {alice_ids:?}"
                );
            }
            assert!(
                alice_ids.iter().any(|id| id == "recovered-profile"),
                "later named profile must keep its action id: {alice_ids:?}"
            );
            assert!(
                !bob_ids.iter().any(|id| id == "nonadmin-profile"),
                "refused non-admin profile must not leave a successful bob ledger row: {bob_ids:?}"
            );
            assert!(
                bob_ids.iter().any(|id| id == "recovered-self-update"),
                "later named self-update must keep its action id: {bob_ids:?}"
            );
        }
    }

    #[tokio::test]
    async fn successful_create_forms_preserve_legacy_pending_and_current_empty_publication() {
        let current_bus = crate::TransportBus::ordered();
        let mut current = crate::ClientBuilder::new(pad32(b"alice"))
            .protocol_profile(ProtocolProfile::Current)
            .attach(&current_bus);
        let (_, current_pending) = current
            .try_create_group_with_admins_maybe_pending("empty-current", vec![], vec![], vec![])
            .await
            .expect("zero-invitee current create succeeds");
        assert!(
            current_pending.is_none(),
            "current founding create has no pending"
        );

        let legacy_bus = crate::TransportBus::ordered();
        let mut legacy = crate::ClientBuilder::new(pad32(b"alice-legacy"))
            .protocol_profile(ProtocolProfile::Legacy)
            .attach(&legacy_bus);
        let (_, legacy_pending) = legacy
            .try_create_group_with_admins_maybe_pending("empty-legacy", vec![], vec![], vec![])
            .await
            .expect("zero-invitee legacy create succeeds");
        let pending = legacy_pending.expect("legacy create still returns pending");
        assert!(
            legacy
                .confirm_empty_publication(pending)
                .await
                .expect("empty publication is confirmable")
        );
    }

    #[test]
    fn subject_engine_error_uses_fixed_text_for_nested_and_identifier_errors() {
        let cases = [
            (
                EngineError::Peeler(cgka_traits::error::PeelerError::WrapFailed(format!(
                    "{} nested free-form",
                    crate::client::WELCOME_WRAP_REFUSAL_MARKER
                ))),
                SubjectFailureCategory::Protocol,
                "peeler",
            ),
            (
                EngineError::Backend(format!(
                    "backend {} with identifier aabbccddeeff",
                    crate::client::WELCOME_WRAP_REFUSAL_MARKER
                )),
                SubjectFailureCategory::Resource,
                "backend",
            ),
            (
                EngineError::Storage(cgka_traits::storage::StorageError::Backend(format!(
                    "storage {} path=/tmp/secret.sqlite",
                    crate::client::WELCOME_WRAP_REFUSAL_MARKER
                ))),
                SubjectFailureCategory::Resource,
                "storage",
            ),
            (
                EngineError::Other(format!(
                    "other {} bytes=0xdeadbeef",
                    crate::client::WELCOME_WRAP_REFUSAL_MARKER
                )),
                SubjectFailureCategory::Protocol,
                "other",
            ),
            (
                EngineError::UnknownGroup(cgka_traits::GroupId::new(vec![0xAA; 16])),
                SubjectFailureCategory::ExpectedRefusal,
                "unknown_group",
            ),
            (
                EngineError::MissingWelcomeKeyPackage,
                SubjectFailureCategory::ExpectedRefusal,
                "missing_welcome_key_package",
            ),
            // A decode failure is a wire fault, not an admin-policy refusal.
            // Treating it as `invalid_admin_policy` inverted the mislabelling
            // #1523 fixed in the engine, where a policy refusal wore a wire
            // fault's label.
            (
                EngineError::Serialize("malformed internal state".into()),
                SubjectFailureCategory::Protocol,
                "serialize",
            ),
            (
                EngineError::InvalidKeyPackageCapabilities {
                    member: cgka_traits::MemberId::new(vec![0xBB; 32]),
                },
                SubjectFailureCategory::ExpectedRefusal,
                "invalid_key_package_capabilities",
            ),
            (
                EngineError::UnknownMember {
                    group_id: cgka_traits::GroupId::new(vec![0xA5; 32]),
                    member: cgka_traits::MemberId::new(vec![0x11; 32]),
                },
                SubjectFailureCategory::ExpectedRefusal,
                "unknown_member",
            ),
        ];
        for (error, category, code) in cases {
            let privacy_safe_kind = error.privacy_safe_kind();
            let mapped = subject_engine_error(error);
            assert_eq!(mapped.category, category);
            assert_eq!(mapped.code, code);
            assert_eq!(mapped.code, privacy_safe_kind);
            assert_eq!(mapped.message, format!("engine operation failed ({code})"));
            assert!(
                !mapped
                    .message
                    .contains(crate::client::WELCOME_WRAP_REFUSAL_MARKER)
            );
            assert!(!mapped.message.contains("aabbccddeeff"));
            assert!(!mapped.message.contains("0xdeadbeef"));
            assert!(!mapped.message.contains("/tmp/secret.sqlite"));
            let encoded = format!("{mapped:?}");
            assert!(!encoded.contains(crate::client::WELCOME_WRAP_REFUSAL_MARKER));
        }
    }

    #[tokio::test]
    async fn retained_relay_subject_inherits_engine_create_refusal() {
        let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let labels = vec!["alice".to_owned(), "bob".to_owned()];
        let engine = EngineHarnessSubject::new_with_welcome_wrap_refusal(
            &labels,
            ProtocolProfile::Current,
            HarnessStorageMode::InMemorySqlite,
            refuse,
        )
        .expect("engine subject constructs");
        let mut retained = crate::RetainedRelaySubject::from_engine_for_tests(engine, &labels)
            .expect("retained subject wraps the engine subject");
        let error = crate::run_scenario_spec_with_subject(
            &two_client_create_then_send("retained-refused-create/v1"),
            &mut retained,
        )
        .await
        .expect_err("retained relay must inherit the engine create refusal");
        assert_eq!(error.kind, "peeler");
        assert_eq!(error.message, "engine operation failed (peeler)");
        assert!(
            !error
                .message
                .contains(crate::client::WELCOME_WRAP_REFUSAL_MARKER)
        );
    }
}

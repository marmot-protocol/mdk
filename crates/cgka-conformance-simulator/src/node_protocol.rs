//! Versioned JSONL control protocol for one application-runtime participant.
//!
//! The wire surface is intentionally application-level. It carries scenario
//! labels, public account keys required to address peers, group ids required
//! to resume a scenario, projection commitments, and aggregate relay/runtime
//! progress. It never exposes engine state, storage queries, MLS secrets, raw
//! transport objects, or private identity material.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use cgka_traits::{GroupId, TransportEndpoint};
use marmot_account::AccountHome;
use marmot_app::{
    AccountSetupRequest, AppCreateGroupOptions, AppError, AppMessageQuery, MarmotApp,
    MarmotAppRuntime, MemberResolutionPolicy,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::sync::broadcast;

use crate::app_runtime::{
    HARNESS_RELAY_MAX_EVENT_BYTES, accept_group_invite_retrying_busy, harness_app_config,
    opaque_public_identity, public_protocol_projection,
};
use crate::{
    AppRuntimeApplicationProjectionV1, AppRuntimeProtocolProjectionV1, SubjectFailureCategory,
};

pub(crate) async fn setup_runtime_identity(
    runtime: &MarmotAppRuntime,
    endpoints: Vec<TransportEndpoint>,
    import_nsec: Option<String>,
) -> Result<String, AppError> {
    let mut request = AccountSetupRequest {
        default_relays: endpoints.clone(),
        bootstrap_relays: endpoints,
        publish_missing_relay_lists: true,
        publish_initial_key_package: true,
        ..AccountSetupRequest::default()
    };
    let setup = if let Some(nsec) = import_nsec {
        request.import_nsec = Some(nsec.into());
        runtime.create_or_import_account(request).await?
    } else {
        runtime.create_identity(request).await?
    };
    Ok(setup.account.account_id_hex)
}

pub const NODE_PROTOCOL_VERSION: &str = "marmot-convergence-node-v1";
pub const NODE_OBSERVATION_SCHEMA_VERSION: &str = "1";
pub const NODE_FAILURE_CAPSULE_SCHEMA_VERSION: &str = "1";
pub const MAX_NODE_JSONL_BYTES: usize = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRequestV1 {
    pub protocol: String,
    pub request_id: String,
    pub command: NodeCommandV1,
}

impl NodeRequestV1 {
    pub fn new(request_id: impl Into<String>, command: NodeCommandV1) -> Self {
        Self {
            protocol: NODE_PROTOCOL_VERSION.into(),
            request_id: request_id.into(),
            command,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkPromptV1 {
    pub prompt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id_hex: Option<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLinkSnapshotV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_device_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_device_code: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prompts: Vec<DeviceLinkPromptV1>,
}

fn device_link_end_reason_label(reason: marmot_app::DeviceLinkEndReason) -> &'static str {
    use marmot_app::DeviceLinkEndReason;
    match reason {
        DeviceLinkEndReason::Cancelled => "cancelled",
        DeviceLinkEndReason::CancelledElsewhere => "cancelled_elsewhere",
        DeviceLinkEndReason::CodesDiffer => "codes_differ",
        DeviceLinkEndReason::VerificationFailed => "verification_failed",
        DeviceLinkEndReason::TimedOut => "timed_out",
        DeviceLinkEndReason::AnsweredElsewhere => "answered_elsewhere",
        DeviceLinkEndReason::CannotLink => "cannot_link",
        DeviceLinkEndReason::UpdateOtherDevice => "update_other_device",
        DeviceLinkEndReason::Rejected => "rejected",
        DeviceLinkEndReason::LinkFailed => "link_failed",
    }
}

impl From<&marmot_app::DeviceLinkSnapshot> for DeviceLinkSnapshotV1 {
    fn from(snapshot: &marmot_app::DeviceLinkSnapshot) -> Self {
        use marmot_app::{DeviceLinkPromptState, NewDeviceLinkState};
        let (new_device_state, new_device_code) = match snapshot.new_device.as_ref() {
            None => (None, None),
            Some(NewDeviceLinkState::WaitingForAnswer) => (Some("waiting_for_answer".into()), None),
            Some(NewDeviceLinkState::Comparing { code }) => (
                Some("comparing".into()),
                Some(code.iter().map(|e| e.emoji.clone()).collect()),
            ),
            Some(NewDeviceLinkState::WaitingForOtherDevice) => {
                (Some("waiting_for_other_device".into()), None)
            }
            Some(NewDeviceLinkState::Joining) => (Some("joining".into()), None),
            Some(NewDeviceLinkState::Linked) => (Some("linked".into()), None),
            Some(NewDeviceLinkState::Ended { reason }) => (
                Some(format!("ended:{}", device_link_end_reason_label(*reason))),
                None,
            ),
        };
        let prompts = snapshot
            .prompts
            .iter()
            .map(|prompt| {
                let (state, code) = match &prompt.state {
                    DeviceLinkPromptState::Preparing => ("preparing".into(), None),
                    DeviceLinkPromptState::Comparing { code } => (
                        "comparing".into(),
                        Some(code.iter().map(|e| e.emoji.clone()).collect()),
                    ),
                    DeviceLinkPromptState::CompetingRequests => ("competing_requests".into(), None),
                    DeviceLinkPromptState::RateLimited { .. } => ("rate_limited".into(), None),
                    DeviceLinkPromptState::CannotLink { .. } => ("cannot_link".into(), None),
                    DeviceLinkPromptState::UpdateNewDevice => ("update_new_device".into(), None),
                    DeviceLinkPromptState::UpdateThisDevice => ("update_this_device".into(), None),
                    DeviceLinkPromptState::TooManyDevices => ("too_many_devices".into(), None),
                    DeviceLinkPromptState::Linking => ("linking".into(), None),
                    DeviceLinkPromptState::Linked => ("linked".into(), None),
                    DeviceLinkPromptState::AddedElsewhere { .. } => {
                        ("added_elsewhere".into(), None)
                    }
                    DeviceLinkPromptState::Ended { reason } => (
                        format!("ended:{}", device_link_end_reason_label(*reason)),
                        None,
                    ),
                };
                DeviceLinkPromptV1 {
                    prompt_id: prompt.prompt_id.clone(),
                    slot_id_hex: prompt.slot_id_hex.clone(),
                    state,
                    code,
                }
            })
            .collect();
        Self {
            new_device_state,
            new_device_code,
            prompts,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedDeviceV1 {
    pub slot_id_hex: String,
    pub is_this_device: bool,
    pub label: String,
    pub linked_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_by_slot_id_hex: Option<String>,
    pub status: String,
    pub add_to_all_chats: bool,
    pub bring_history: bool,
    pub removal_pending: bool,
}

impl From<&marmot_app::LinkedDevice> for LinkedDeviceV1 {
    fn from(device: &marmot_app::LinkedDevice) -> Self {
        use marmot_app::LinkedDeviceStatus;
        let status = match device.status {
            LinkedDeviceStatus::Active => "active",
            LinkedDeviceStatus::Inactive => "inactive",
            LinkedDeviceStatus::Leaving => "leaving",
            LinkedDeviceStatus::Moved => "moved",
        };
        Self {
            slot_id_hex: device.slot_id_hex.clone(),
            is_this_device: device.is_this_device,
            label: device.label.clone(),
            linked_at: device.linked_at,
            linked_by_slot_id_hex: device.linked_by_slot_id_hex.clone(),
            status: status.into(),
            add_to_all_chats: device.add_to_all_chats,
            bring_history: device.bring_history,
            removal_pending: device.removal_pending,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrecognizedSignInV1 {
    pub slot_id_hex: String,
    pub before_this_device: bool,
    pub signed_in: bool,
    pub state: String,
    pub other_pq_key: bool,
}

impl From<&marmot_app::UnrecognizedSignIn> for UnrecognizedSignInV1 {
    fn from(sign_in: &marmot_app::UnrecognizedSignIn) -> Self {
        use marmot_app::UnrecognizedSignInState;
        let state = match &sign_in.state {
            UnrecognizedSignInState::Prompt => "prompt",
            UnrecognizedSignInState::NotNow => "not_now",
            UnrecognizedSignInState::LinkedElsewhere { .. } => "linked_elsewhere",
            UnrecognizedSignInState::RejectedElsewhere => "rejected_elsewhere",
        };
        Self {
            slot_id_hex: sign_in.slot_id_hex.clone(),
            before_this_device: sign_in.before_this_device,
            signed_in: sign_in.signed_in,
            state: state.into(),
            other_pq_key: sign_in.other_pq_key,
        }
    }
}

/// Deterministically maps each public account id to a scenario-level label.
///
/// Single-device accounts keep their sole participant label (preserving all
/// single-device projections unchanged). Multi-device accounts map to their
/// sorted participant labels joined by `+` so every node and adapter produces
/// identical public protocol projections and state commitments.
pub(crate) fn canonical_account_labels(
    accounts_by_participant: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut participants_by_account: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (label, account) in accounts_by_participant {
        participants_by_account
            .entry(account.as_str())
            .or_default()
            .push(label.as_str());
    }
    participants_by_account
        .into_iter()
        .map(|(account, mut labels)| {
            labels.sort_unstable();
            (account.to_owned(), labels.join("+"))
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeCommandV1 {
    Initialize {
        participant: String,
        root: PathBuf,
        relay_urls: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        blossom_endpoints: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_max_event_bytes: Option<u64>,
        /// Optional Nostr secret key (`nsec1...` or hex) to sign this device
        /// into an account shared with sibling participant nodes. Ignored when
        /// `root` already holds a local identity (e.g. on process restart).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        import_nsec: Option<String>,
    },
    ConfigurePeers {
        accounts_by_participant: BTreeMap<String, String>,
    },
    SelectGroup {
        group: String,
        group_id_hex: String,
    },
    CreateGroup {
        action_id: String,
        group: String,
        name: String,
        member_accounts: Vec<String>,
        initial_admin_accounts: Vec<String>,
    },
    InviteMembers {
        action_id: String,
        member_accounts: Vec<String>,
    },
    RemoveMembers {
        action_id: String,
        member_accounts: Vec<String>,
    },
    UpdateGroupData {
        action_id: String,
        name: String,
    },
    UpdateGroupProfile {
        action_id: String,
        name: Option<String>,
        description: Option<String>,
    },
    UpdateAdminPolicy {
        action_id: String,
        admin_accounts: Vec<String>,
    },
    SelfUpdate {
        action_id: String,
    },
    SendApplication {
        action_id: String,
        payload: String,
    },
    Leave {
        action_id: String,
    },
    CatchUp {
        action_id: String,
        full_history: bool,
    },
    Observe {
        action_id: String,
    },
    ClearEvents {
        action_id: String,
    },
    PauseMaintenance {
        action_id: String,
    },
    ResumeMaintenance {
        action_id: String,
    },
    RunDueMaintenance {
        action_id: String,
    },
    StartDeviceLink {
        action_id: String,
    },
    DeviceLinkSnapshot {
        action_id: String,
    },
    LinkDevice {
        action_id: String,
        prompt_id: String,
        label: String,
        add_to_all_chats: bool,
        bring_history: bool,
    },
    ConfirmDeviceLinkMatch {
        action_id: String,
    },
    LinkedDevices {
        action_id: String,
    },
    RemoveLinkedDevice {
        action_id: String,
        slot_id_hex: String,
    },
    DeviceSecurityStatus {
        action_id: String,
    },
    Barrier {
        action_id: String,
        barrier: String,
    },
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeResponseV1 {
    pub protocol: String,
    pub request_id: String,
    pub participant: Option<String>,
    pub body: NodeResponseBodyV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeResponseBodyV1 {
    Initialized {
        /// Ephemeral orchestration datum. Failure capsules must replace this
        /// with the scenario participant label.
        account_id: String,
    },
    Ack {
        action_id: String,
        published: usize,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        message_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_id_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        welcome_count: Option<usize>,
    },
    Observation {
        action_id: String,
        observation: Box<NodeObservationV1>,
    },
    DeviceLink {
        action_id: String,
        snapshot: DeviceLinkSnapshotV1,
    },
    LinkedDevices {
        action_id: String,
        devices: Vec<LinkedDeviceV1>,
    },
    DeviceSecurityStatus {
        action_id: String,
        status: Box<marmot_app::DeviceSecurityStatus>,
    },
    BarrierReady {
        action_id: String,
        barrier: String,
    },
    Error(NodeErrorV1),
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeErrorV1 {
    pub code: String,
    pub category: SubjectFailureCategory,
    pub retryable: bool,
    /// Fixed or locally generated diagnostic text. Runtime error values are
    /// normalized before entering this field.
    pub message: String,
}

/// Shareable process-layer failure evidence. This intentionally contains no
/// account ids, group ids, relay URLs, payloads, database paths, or raw errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeFailureCapsuleV1 {
    pub schema_version: String,
    pub participant: String,
    pub action_id: String,
    pub layer: String,
    pub code: String,
    pub category: SubjectFailureCategory,
    pub retryable: bool,
    pub replay: NodeReplayInstructionsV1,
    pub sensitive_data_included: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReplayInstructionsV1 {
    pub protocol: String,
    pub canonical_scenario_required: bool,
    pub isolated_root_required: bool,
    pub steps: Vec<String>,
}

impl NodeFailureCapsuleV1 {
    pub fn from_error(participant: &str, action_id: &str, error: &NodeErrorV1) -> Self {
        Self {
            schema_version: NODE_FAILURE_CAPSULE_SCHEMA_VERSION.into(),
            participant: participant.into(),
            action_id: action_id.into(),
            layer: "app_process".into(),
            code: error.code.clone(),
            category: error.category,
            retryable: error.retryable,
            replay: NodeReplayInstructionsV1 {
                protocol: NODE_PROTOCOL_VERSION.into(),
                canonical_scenario_required: true,
                isolated_root_required: true,
                steps: vec![
                    "launch the convergence node with a fresh isolated root".into(),
                    "replay the saved canonical Scenario IR through the named action".into(),
                    "capture two stable public projection checkpoints".into(),
                ],
            },
            sensitive_data_included: false,
        }
    }

    pub fn write_private(&self, path: &std::path::Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        fs_private::write_private(path, &bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeObservationV1 {
    pub schema_version: String,
    pub participant: String,
    pub protocol: AppRuntimeProtocolProjectionV1,
    pub application: AppRuntimeApplicationProjectionV1,
    pub progress: NodeProgressV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProgressV1 {
    pub relay_inbound_events_seen: usize,
    pub relay_inbound_events_delivered: usize,
    pub relay_publish_attempts: usize,
    pub relay_publish_failures: usize,
    pub relay_directory_inflight_fetches: usize,
    pub relay_directory_completed_fetches: usize,
    pub retry_timer_armed: bool,
    /// Executed repairs whose exhaustive history coverage remains unproven.
    #[serde(default)]
    pub history_repairs_without_coverage: u64,
    pub projection_checkpoint_sha256: String,
    pub stable_checkpoint_observations: u32,
}

impl NodeProgressV1 {
    /// The node serves one command at a time, so quiescence is the combination
    /// of no observed relay/retry work and two identical public checkpoints.
    /// This projection deliberately makes no claim about an unexposed runtime
    /// outbox signal or exhaustive transport-history coverage.
    pub fn observably_quiescent(&self) -> bool {
        self.relay_directory_inflight_fetches == 0
            && !self.retry_timer_armed
            && self.stable_checkpoint_observations >= 2
    }
}

/// Process-startup configuration for [`NodeServer`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeConfig {
    pub default_blossom_endpoints: Vec<String>,
    /// Optional override of supported MLS ciphersuite ids (16-bit IANA values).
    /// `None` preserves [`marmot_app::MarmotAppConfig::default`].
    pub supported_ciphersuites: Option<Vec<u16>>,
    /// Zero maintenance quiet/jitter/ReInit windows while pinning the 1,000 ms
    /// production settlement window. Honored only in `test-policy-overrides`
    /// builds; fails closed otherwise.
    pub immediate_maintenance: bool,
}

impl NodeConfig {
    pub fn classical_only() -> Self {
        Self {
            supported_ciphersuites: Some(vec![cgka_traits::DEFAULT_CIPHERSUITE_ID]),
            ..Self::default()
        }
    }
}

/// Whether this build honors [`NodeConfig::immediate_maintenance`].
pub const fn honors_immediate_maintenance_override() -> bool {
    cfg!(feature = "test-policy-overrides")
}

/// Parse a comma-separated list of known MLS ciphersuite ids (`0x0001,0x0020`
/// or decimal `1,32`) for node CLI configuration.
pub fn parse_ciphersuites_csv(raw: &str) -> Result<Vec<u16>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("supported ciphersuites list must not be empty".into());
    }
    let mut suites = Vec::new();
    let mut seen = BTreeSet::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return Err("supported ciphersuites list contains an empty entry".into());
        }
        let id = if let Some(hex) = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
        {
            u16::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid hex ciphersuite id: {token}"))?
        } else {
            token
                .parse::<u16>()
                .map_err(|_| format!("invalid ciphersuite id: {token}"))?
        };
        if cgka_engine::Ciphersuite::try_from(id)
            .ok()
            .and_then(cgka_engine::provider::ciphersuite_security_rank)
            .is_none()
        {
            return Err(format!("unsupported MLS ciphersuite id: 0x{id:04x}"));
        }
        if !seen.insert(id) {
            return Err(format!("duplicate ciphersuite id: 0x{id:04x}"));
        }
        suites.push(id);
    }
    Ok(suites)
}

pub struct NodeServer {
    state: Option<NodeRuntimeState>,
    config: NodeConfig,
}

struct NodeRuntimeState {
    participant: String,
    app: MarmotApp,
    runtime: MarmotAppRuntime,
    account_id: String,
    accounts_by_participant: BTreeMap<String, String>,
    groups: BTreeMap<String, GroupId>,
    active_group: Option<String>,
    previous_checkpoint: Option<String>,
    stable_checkpoint_observations: u32,
    retry_timer_armed: bool,
    history_repairs_without_coverage: u64,
    events: broadcast::Receiver<marmot_app::MarmotAppEvent>,
    runtime_events_observed: usize,
}

impl Default for NodeServer {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeServer {
    pub fn new() -> Self {
        Self::with_config(NodeConfig::default())
    }

    pub fn with_blossom_endpoints(default_blossom_endpoints: Vec<String>) -> Self {
        Self::with_config(NodeConfig {
            default_blossom_endpoints,
            ..NodeConfig::default()
        })
    }

    pub fn with_config(config: NodeConfig) -> Self {
        Self {
            state: None,
            config,
        }
    }

    pub async fn handle(&mut self, request: NodeRequestV1) -> NodeResponseV1 {
        let request_id = request.request_id.clone();
        if request.protocol != NODE_PROTOCOL_VERSION {
            return self.error_response(
                request_id,
                NodeErrorV1 {
                    code: "wrong_protocol".into(),
                    category: SubjectFailureCategory::Environment,
                    retryable: false,
                    message: "unsupported node protocol version".into(),
                },
            );
        }
        let body = match self.execute(request.command).await {
            Ok(body) => body,
            Err(error) => NodeResponseBodyV1::Error(error),
        };
        NodeResponseV1 {
            protocol: NODE_PROTOCOL_VERSION.into(),
            request_id,
            participant: self.state.as_ref().map(|state| state.participant.clone()),
            body,
        }
    }

    pub async fn shutdown(&mut self) {
        if let Some(state) = self.state.take() {
            state.runtime.shutdown().await;
        }
    }

    async fn execute(&mut self, command: NodeCommandV1) -> Result<NodeResponseBodyV1, NodeErrorV1> {
        match command {
            NodeCommandV1::Initialize {
                participant,
                root,
                relay_urls,
                blossom_endpoints,
                relay_max_event_bytes,
                import_nsec,
            } => {
                self.initialize(
                    participant,
                    root,
                    relay_urls,
                    blossom_endpoints,
                    relay_max_event_bytes,
                    import_nsec,
                )
                .await
            }
            NodeCommandV1::Shutdown => {
                self.shutdown().await;
                Ok(NodeResponseBodyV1::Shutdown)
            }
            command => self.execute_initialized(command).await,
        }
    }

    async fn initialize(
        &mut self,
        participant: String,
        root: PathBuf,
        relay_urls: Vec<String>,
        blossom_endpoints: Vec<String>,
        relay_max_event_bytes: Option<u64>,
        import_nsec: Option<String>,
    ) -> Result<NodeResponseBodyV1, NodeErrorV1> {
        if self.state.is_some() {
            return Err(protocol_error(
                "already_initialized",
                "node is already initialized",
            ));
        }
        fs_private::create_dir_all_private(&root).map_err(environment_node_error)?;
        if relay_urls.is_empty() {
            return Err(protocol_error(
                "missing_relay",
                "node initialization requires at least one relay",
            ));
        }
        if self.config.immediate_maintenance && !honors_immediate_maintenance_override() {
            return Err(protocol_error(
                "maintenance_timing_override_unavailable",
                "immediate maintenance requires a test-policy-overrides build",
            ));
        }
        let effective_blossom = if blossom_endpoints.is_empty() {
            &self.config.default_blossom_endpoints
        } else {
            &blossom_endpoints
        };
        let mut config = harness_app_config(
            &relay_urls,
            relay_max_event_bytes.unwrap_or(HARNESS_RELAY_MAX_EVENT_BYTES),
            effective_blossom,
        );
        if let Some(suites) = &self.config.supported_ciphersuites {
            config = config.with_supported_ciphersuites(suites.iter().copied());
        }
        if self.config.immediate_maintenance {
            config = config
                .with_dev_settlement_quiescence_ms(1_000)
                .with_dev_maintenance_timing(marmot_app::MaintenanceTiming::immediate());
        }
        let home = AccountHome::open(&root);
        let app = MarmotApp::try_with_relays_and_account_home_and_config(
            &root,
            relay_urls.clone(),
            home,
            config,
        )
        .map_err(app_node_error)?;
        let runtime = MarmotAppRuntime::new(app.clone());
        runtime.start().await.map_err(app_node_error)?;
        let existing = runtime
            .accounts()
            .managed_accounts()
            .map_err(app_node_error)?
            .into_iter()
            .find(|account| account.local_signing && !account.signed_out);
        let account_id = if let Some(account) = existing {
            account.account_id_hex
        } else {
            let endpoints = relay_urls
                .iter()
                .cloned()
                .map(TransportEndpoint::from)
                .collect::<Vec<_>>();
            setup_runtime_identity(&runtime, endpoints, import_nsec)
                .await
                .map_err(app_node_error)?
        };
        let events = runtime.subscribe();
        self.state = Some(NodeRuntimeState {
            participant,
            app,
            runtime,
            account_id: account_id.clone(),
            accounts_by_participant: BTreeMap::new(),
            groups: BTreeMap::new(),
            active_group: None,
            previous_checkpoint: None,
            stable_checkpoint_observations: 0,
            retry_timer_armed: false,
            history_repairs_without_coverage: 0,
            events,
            runtime_events_observed: 0,
        });
        Ok(NodeResponseBodyV1::Initialized { account_id })
    }

    async fn execute_initialized(
        &mut self,
        command: NodeCommandV1,
    ) -> Result<NodeResponseBodyV1, NodeErrorV1> {
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| protocol_error("not_initialized", "node is not initialized"))?;
        match command {
            NodeCommandV1::Initialize { .. } | NodeCommandV1::Shutdown => unreachable!(),
            NodeCommandV1::ConfigurePeers {
                accounts_by_participant,
            } => {
                state.accounts_by_participant = accounts_by_participant;
                Ok(ack("configure_peers", 0, Vec::new()))
            }
            NodeCommandV1::SelectGroup {
                group,
                group_id_hex,
            } => {
                let group_id = parse_group_id(&group_id_hex)?;
                state.groups.insert(group.clone(), group_id);
                state.active_group = Some(group);
                Ok(ack("select_group", 0, Vec::new()))
            }
            NodeCommandV1::CreateGroup {
                action_id,
                group,
                name,
                member_accounts,
                initial_admin_accounts,
            } => {
                let group_id = state
                    .runtime
                    .create_group_with_options(
                        &state.account_id,
                        &name,
                        &member_accounts,
                        AppCreateGroupOptions {
                            member_resolution: MemberResolutionPolicy::Atomic,
                            ..Default::default()
                        },
                    )
                    .await
                    .and_then(crate::app_runtime::require_member_operation)
                    .map_err(app_node_error)?;
                state.groups.insert(group.clone(), group_id.clone());
                state.active_group = Some(group);
                let members = state
                    .runtime
                    .group_members(&state.account_id, &group_id)
                    .await
                    .map_err(app_node_error)?;
                let founding_welcome_count: usize = members
                    .iter()
                    .filter(|member| !member.local)
                    .map(|member| member.device_count as usize)
                    .sum();
                let message_ids = set_admins(state, &group_id, &initial_admin_accounts).await?;
                Ok(ack_with_create_group(
                    action_id,
                    message_ids,
                    hex::encode(group_id.as_slice()),
                    founding_welcome_count,
                ))
            }
            NodeCommandV1::InviteMembers {
                action_id,
                member_accounts,
            } => {
                let group_id = active_group(state)?;
                let summary = state
                    .runtime
                    .invite_members_with_initial_admins(
                        &state.account_id,
                        &group_id,
                        &member_accounts,
                        &[],
                        MemberResolutionPolicy::Atomic,
                    )
                    .await
                    .and_then(crate::app_runtime::require_member_operation)
                    .map_err(app_node_error)?;
                Ok(ack(action_id, summary.published, summary.message_ids))
            }
            NodeCommandV1::RemoveMembers {
                action_id,
                member_accounts,
            } => {
                let group_id = active_group(state)?;
                let summary = state
                    .runtime
                    .remove_members(&state.account_id, &group_id, &member_accounts)
                    .await
                    .map_err(app_node_error)?;
                Ok(ack(action_id, summary.published, summary.message_ids))
            }
            NodeCommandV1::UpdateGroupData { action_id, name } => {
                let group_id = active_group(state)?;
                let summary = state
                    .runtime
                    .update_group_profile(&state.account_id, &group_id, Some(name), None)
                    .await
                    .map_err(app_node_error)?;
                Ok(ack(action_id, summary.published, summary.message_ids))
            }
            NodeCommandV1::UpdateGroupProfile {
                action_id,
                name,
                description,
            } => {
                let group_id = active_group(state)?;
                let summary = state
                    .runtime
                    .update_group_profile(&state.account_id, &group_id, name, description)
                    .await
                    .map_err(app_node_error)?;
                Ok(ack(action_id, summary.published, summary.message_ids))
            }
            NodeCommandV1::UpdateAdminPolicy {
                action_id,
                admin_accounts,
            } => {
                let group_id = active_group(state)?;
                let message_ids = set_admins(state, &group_id, &admin_accounts).await?;
                Ok(ack(action_id, message_ids.len(), message_ids))
            }
            NodeCommandV1::SelfUpdate { action_id } => {
                let group_id = active_group(state)?;
                state
                    .runtime
                    .schedule_manual_self_update(&state.account_id, &group_id)
                    .await
                    .map_err(app_node_error)?;
                Ok(ack(action_id, 0, Vec::new()))
            }
            NodeCommandV1::SendApplication { action_id, payload } => {
                let group_id = active_group(state)?;
                let summary = state
                    .runtime
                    .send_message(&state.account_id, &group_id, payload.into_bytes())
                    .await
                    .map_err(app_node_error)?;
                // Resolve canonical application-event ids to the outer
                // transport event ids recorded by the relay, matching
                // AppRuntimeHarness::run_group_action.
                let group_hex = hex::encode(group_id.as_slice());
                let message_ids = resolve_application_transport_ids(
                    summary.published,
                    summary.message_ids,
                    |id| {
                        state
                            .runtime
                            .timeline_message(&state.account_id, &group_hex, id)
                            .map_err(app_node_error)
                            .map(|message| {
                                message.and_then(|message| message.source_message_id_hex)
                            })
                    },
                )?;
                Ok(ack(action_id, summary.published, message_ids))
            }
            NodeCommandV1::Leave { action_id } => {
                let group_id = active_group(state)?;
                let summary = state
                    .runtime
                    .leave_group(&state.account_id, &group_id)
                    .await
                    .map_err(app_node_error)?;
                Ok(ack(action_id, summary.published, summary.message_ids))
            }
            NodeCommandV1::CatchUp {
                action_id,
                full_history,
            } => {
                let result = if full_history {
                    crate::app_runtime::history_repair_outcome(
                        state.runtime.repair_full_history(&state.account_id).await,
                    )
                } else {
                    state
                        .runtime
                        .catch_up_accounts()
                        .await
                        .map(|()| crate::app_runtime::HistoryRepairOutcome::Complete)
                };
                match result {
                    Ok(outcome) => {
                        if outcome == crate::app_runtime::HistoryRepairOutcome::CoverageUnproven {
                            state.history_repairs_without_coverage =
                                state.history_repairs_without_coverage.saturating_add(1);
                        }
                        state.retry_timer_armed = false;
                        if state.active_group.is_some() {
                            accept_active_invite(state).await?;
                        }
                        Ok(ack(action_id, 0, Vec::new()))
                    }
                    Err(error) => {
                        state.retry_timer_armed = is_retryable_app_error(&error);
                        Err(app_node_error(error))
                    }
                }
            }
            NodeCommandV1::Observe { action_id } => {
                let observation = observe_node(state).await?;
                Ok(NodeResponseBodyV1::Observation {
                    action_id,
                    observation: Box::new(observation),
                })
            }
            NodeCommandV1::ClearEvents { action_id } => {
                while state.events.try_recv().is_ok() {}
                state.runtime_events_observed = 0;
                state.previous_checkpoint = None;
                state.stable_checkpoint_observations = 0;
                Ok(ack(action_id, 0, Vec::new()))
            }
            NodeCommandV1::PauseMaintenance { action_id } => {
                state
                    .runtime
                    .pause_maintenance(&state.account_id)
                    .await
                    .map_err(app_node_error)?;
                // Let any already-started background directory fetch (e.g.,
                // startup own-slot monitoring) finish before returning so
                // subsequent checkpoint observations do not race its counter.
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                while state
                    .app
                    .relay_telemetry()
                    .await
                    .health
                    .directory_inflight_fetches
                    > 0
                {
                    if tokio::time::Instant::now() >= deadline {
                        let _ = state.runtime.resume_maintenance(&state.account_id).await;
                        return Err(NodeErrorV1 {
                            code: "directory_fetch_drain_timed_out".into(),
                            category: SubjectFailureCategory::Environment,
                            retryable: true,
                            message:
                                "in-flight directory fetches did not drain after pausing maintenance"
                                    .into(),
                        });
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Ok(ack(action_id, 0, Vec::new()))
            }
            NodeCommandV1::ResumeMaintenance { action_id } => {
                state
                    .runtime
                    .resume_maintenance(&state.account_id)
                    .await
                    .map_err(app_node_error)?;
                Ok(ack(action_id, 0, Vec::new()))
            }
            NodeCommandV1::RunDueMaintenance { action_id } => {
                state
                    .runtime
                    .run_due_maintenance(&state.account_id)
                    .await
                    .map_err(app_node_error)?;
                Ok(ack(action_id, 0, Vec::new()))
            }
            NodeCommandV1::StartDeviceLink { action_id } => {
                let snapshot = state
                    .runtime
                    .start_device_link(&state.account_id)
                    .await
                    .map_err(app_node_error)?;
                Ok(NodeResponseBodyV1::DeviceLink {
                    action_id,
                    snapshot: DeviceLinkSnapshotV1::from(&snapshot),
                })
            }
            NodeCommandV1::DeviceLinkSnapshot { action_id } => {
                let snapshot = state
                    .runtime
                    .device_link_snapshot(&state.account_id)
                    .await
                    .map_err(app_node_error)?;
                Ok(NodeResponseBodyV1::DeviceLink {
                    action_id,
                    snapshot: DeviceLinkSnapshotV1::from(&snapshot),
                })
            }
            NodeCommandV1::LinkDevice {
                action_id,
                prompt_id,
                label,
                add_to_all_chats,
                bring_history,
            } => {
                let snapshot = state
                    .runtime
                    .link_device(
                        &state.account_id,
                        &prompt_id,
                        marmot_app::DeviceLinkChoices {
                            label,
                            add_to_all_chats,
                            bring_history,
                        },
                    )
                    .await
                    .map_err(app_node_error)?;
                Ok(NodeResponseBodyV1::DeviceLink {
                    action_id,
                    snapshot: DeviceLinkSnapshotV1::from(&snapshot),
                })
            }
            NodeCommandV1::ConfirmDeviceLinkMatch { action_id } => {
                let snapshot = state
                    .runtime
                    .confirm_device_link_match(&state.account_id)
                    .await
                    .map_err(app_node_error)?;
                Ok(NodeResponseBodyV1::DeviceLink {
                    action_id,
                    snapshot: DeviceLinkSnapshotV1::from(&snapshot),
                })
            }
            NodeCommandV1::LinkedDevices { action_id } => {
                let devices = state
                    .runtime
                    .linked_devices(&state.account_id)
                    .await
                    .map_err(app_node_error)?;
                Ok(NodeResponseBodyV1::LinkedDevices {
                    action_id,
                    devices: devices.iter().map(LinkedDeviceV1::from).collect(),
                })
            }
            NodeCommandV1::RemoveLinkedDevice {
                action_id,
                slot_id_hex,
            } => {
                state
                    .runtime
                    .remove_linked_device(&state.account_id, slot_id_hex)
                    .await
                    .map_err(app_node_error)?;
                Ok(ack(action_id, 0, Vec::new()))
            }
            NodeCommandV1::DeviceSecurityStatus { action_id } => {
                let status = state
                    .runtime
                    .device_security_status(&state.account_id)
                    .await
                    .map_err(app_node_error)?;
                Ok(NodeResponseBodyV1::DeviceSecurityStatus {
                    action_id,
                    status: Box::new(status),
                })
            }
            NodeCommandV1::Barrier { action_id, barrier } => {
                Ok(NodeResponseBodyV1::BarrierReady { action_id, barrier })
            }
        }
    }

    fn error_response(&self, request_id: String, error: NodeErrorV1) -> NodeResponseV1 {
        NodeResponseV1 {
            protocol: NODE_PROTOCOL_VERSION.into(),
            request_id,
            participant: self.state.as_ref().map(|state| state.participant.clone()),
            body: NodeResponseBodyV1::Error(error),
        }
    }
}

pub async fn run_node_jsonl<R, W>(reader: R, writer: W) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    run_node_jsonl_with_blossom(reader, writer, Vec::new()).await
}

pub async fn run_node_jsonl_with_blossom<R, W>(
    reader: R,
    writer: W,
    blossom_endpoints: Vec<String>,
) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    run_node_jsonl_with_config(
        reader,
        writer,
        NodeConfig {
            default_blossom_endpoints: blossom_endpoints,
            ..NodeConfig::default()
        },
    )
    .await
}

pub async fn run_node_jsonl_with_config<R, W>(
    reader: R,
    mut writer: W,
    config: NodeConfig,
) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = reader;
    let mut server = NodeServer::with_config(config);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = (&mut reader)
            .take((MAX_NODE_JSONL_BYTES + 1) as u64)
            .read_until(b'\n', &mut line)
            .await?;
        if read == 0 {
            break;
        }
        let response = if line.len() > MAX_NODE_JSONL_BYTES {
            if !line.ends_with(b"\n") {
                discard_through_newline(&mut reader).await?;
            }
            NodeResponseV1 {
                protocol: NODE_PROTOCOL_VERSION.into(),
                request_id: "oversized".into(),
                participant: None,
                body: NodeResponseBodyV1::Error(protocol_error(
                    "frame_too_large",
                    "node request exceeds the JSONL frame limit",
                )),
            }
        } else {
            match serde_json::from_slice::<NodeRequestV1>(&line) {
                Ok(request) => server.handle(request).await,
                Err(_) => NodeResponseV1 {
                    protocol: NODE_PROTOCOL_VERSION.into(),
                    request_id: "unparseable".into(),
                    participant: None,
                    body: NodeResponseBodyV1::Error(protocol_error(
                        "invalid_json",
                        "node request is not valid protocol JSON",
                    )),
                },
            }
        };
        let shutdown = matches!(response.body, NodeResponseBodyV1::Shutdown);
        writer.write_all(&serde_json::to_vec(&response)?).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
        if shutdown {
            return Ok(());
        }
    }
    server.shutdown().await;
    Ok(())
}

async fn discard_through_newline<R>(reader: &mut R) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
{
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(());
        }
        if let Some(newline) = available.iter().position(|byte| *byte == b'\n') {
            reader.consume(newline + 1);
            return Ok(());
        }
        let consumed = available.len();
        reader.consume(consumed);
    }
}

pub async fn run_node_stdio() -> std::io::Result<()> {
    run_node_stdio_with_blossom(Vec::new()).await
}

pub async fn run_node_stdio_with_blossom(blossom_endpoints: Vec<String>) -> std::io::Result<()> {
    run_node_stdio_with_config(NodeConfig {
        default_blossom_endpoints: blossom_endpoints,
        ..NodeConfig::default()
    })
    .await
}

pub async fn run_node_stdio_with_config(config: NodeConfig) -> std::io::Result<()> {
    run_node_jsonl_with_config(
        BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
        config,
    )
    .await
}

async fn accept_active_invite(state: &mut NodeRuntimeState) -> Result<(), NodeErrorV1> {
    let group_id = active_group(state)?;
    let group_id_hex = hex::encode(group_id.as_slice());
    if state
        .app
        .group(&state.account_id, &group_id_hex)
        .map_err(app_node_error)?
        .is_some_and(|group| group.pending_confirmation)
    {
        accept_group_invite_retrying_busy(&state.runtime, &state.account_id, &group_id)
            .await
            .map_err(app_node_error)?;
    }
    Ok(())
}

async fn observe_node(state: &mut NodeRuntimeState) -> Result<NodeObservationV1, NodeErrorV1> {
    while state.events.try_recv().is_ok() {
        state.runtime_events_observed = state.runtime_events_observed.saturating_add(1);
    }
    let group_id = active_group(state)?;
    let group_id_hex = hex::encode(group_id.as_slice());
    let group = state
        .app
        .group(&state.account_id, &group_id_hex)
        .map_err(app_node_error)?
        .ok_or_else(|| protocol_error("unknown_group", "group projection is unavailable"))?;
    let mls = state
        .runtime
        .group_mls_state(&state.account_id, &group_id)
        .await
        .map_err(app_node_error)?;
    let reverse = canonical_account_labels(&state.accounts_by_participant);
    let mut members = state
        .runtime
        .group_members(&state.account_id, &group_id)
        .await
        .map_err(app_node_error)?
        .into_iter()
        .map(|member| {
            reverse
                .get(member.member_id_hex.as_str())
                .cloned()
                .unwrap_or_else(|| opaque_public_identity(&member.member_id_hex))
        })
        .collect::<Vec<_>>();
    members.sort();
    let mut admins = group
        .admin_policy
        .admins
        .iter()
        .map(|account| {
            reverse
                .get(account.as_str())
                .cloned()
                .unwrap_or_else(|| opaque_public_identity(account))
        })
        .collect::<Vec<_>>();
    admins.sort();
    let protocol = public_protocol_projection(
        mls.epoch,
        mls.ciphersuite,
        mls.required_app_components,
        members,
        admins,
        group.profile.name.clone(),
        group.profile.description.clone(),
        mls.member_count,
        mls.leaf_count,
    );
    let messages = state
        .app
        .messages_with_query(
            &state.account_id,
            AppMessageQuery {
                group_id_hex: Some(group_id_hex),
                kinds: None,
                limit: None,
            },
        )
        .map_err(app_node_error)?;
    let mut visible = messages
        .iter()
        .filter(|message| !message.invalidated)
        .collect::<Vec<_>>();
    visible.sort_by(|left, right| left.message_id_hex.cmp(&right.message_id_hex));
    let mut invalidated_message_ids = messages
        .iter()
        .filter(|message| message.invalidated)
        .map(|message| message.message_id_hex.clone())
        .collect::<Vec<_>>();
    invalidated_message_ids.sort();
    let application = AppRuntimeApplicationProjectionV1 {
        visible_message_ids: visible
            .iter()
            .map(|message| message.message_id_hex.clone())
            .collect(),
        visible_plaintexts: visible
            .iter()
            .filter(|message| message.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT)
            .map(|message| message.plaintext.clone())
            .collect(),
        invalidated_message_ids,
        pending_confirmation: group.pending_confirmation,
        stored_member_count: group.member_count,
        runtime_events_observed: state.runtime_events_observed,
    };
    let checkpoint = projection_checkpoint(&protocol, &application);
    if state.previous_checkpoint.as_ref() == Some(&checkpoint) {
        state.stable_checkpoint_observations =
            state.stable_checkpoint_observations.saturating_add(1);
    } else {
        state.previous_checkpoint = Some(checkpoint.clone());
        state.stable_checkpoint_observations = 1;
    }
    let telemetry = state.app.relay_telemetry().await;
    Ok(NodeObservationV1 {
        schema_version: NODE_OBSERVATION_SCHEMA_VERSION.into(),
        participant: state.participant.clone(),
        protocol,
        application,
        progress: NodeProgressV1 {
            relay_inbound_events_seen: telemetry.metrics.inbound_events_seen,
            relay_inbound_events_delivered: telemetry.metrics.inbound_events_delivered,
            relay_publish_attempts: telemetry.metrics.publish_attempts,
            relay_publish_failures: telemetry.metrics.publish_failures,
            relay_directory_inflight_fetches: telemetry.health.directory_inflight_fetches,
            relay_directory_completed_fetches: telemetry.health.directory_completed_fetches,
            retry_timer_armed: state.retry_timer_armed,
            history_repairs_without_coverage: state.history_repairs_without_coverage,
            projection_checkpoint_sha256: checkpoint,
            stable_checkpoint_observations: state.stable_checkpoint_observations,
        },
    })
}

async fn set_admins(
    state: &NodeRuntimeState,
    group_id: &GroupId,
    targets: &[String],
) -> Result<Vec<String>, NodeErrorV1> {
    let group = state
        .app
        .group(&state.account_id, &hex::encode(group_id.as_slice()))
        .map_err(app_node_error)?
        .ok_or_else(|| protocol_error("unknown_group", "group projection is unavailable"))?;
    let targets = targets.iter().cloned().collect::<BTreeSet<_>>();
    let members = state
        .runtime
        .group_members(&state.account_id, group_id)
        .await
        .map_err(app_node_error)?
        .into_iter()
        .map(|member| member.member_id_hex)
        .collect::<BTreeSet<_>>();
    if targets.is_empty() || !targets.is_subset(&members) {
        return Err(protocol_error(
            "invalid_admin_set",
            "the requested admin set must contain group members",
        ));
    }
    let current = group
        .admin_policy
        .admins
        .into_iter()
        .collect::<BTreeSet<_>>();
    let mut applied = Vec::new();
    let mut message_ids = Vec::new();
    for account in targets.difference(&current) {
        let summary = match state
            .runtime
            .promote_admin(&state.account_id, group_id, account)
            .await
        {
            Ok(summary) => summary,
            Err(error) => {
                return Err(compensate_node_admin_changes(state, group_id, &applied, error).await);
            }
        };
        message_ids.extend(summary.message_ids);
        applied.push(NodeAdminChange::Promoted(account.clone()));
    }
    for account in current
        .difference(&targets)
        .filter(|account| *account != &state.account_id)
    {
        let summary = match state
            .runtime
            .demote_admin(&state.account_id, group_id, account)
            .await
        {
            Ok(summary) => summary,
            Err(error) => {
                return Err(compensate_node_admin_changes(state, group_id, &applied, error).await);
            }
        };
        message_ids.extend(summary.message_ids);
        applied.push(NodeAdminChange::Demoted(account.clone()));
    }
    if current.contains(&state.account_id) && !targets.contains(&state.account_id) {
        match state
            .runtime
            .self_demote_admin(&state.account_id, group_id)
            .await
        {
            Ok(summary) => message_ids.extend(summary.message_ids),
            Err(error) => {
                return Err(compensate_node_admin_changes(state, group_id, &applied, error).await);
            }
        }
    }
    Ok(message_ids)
}

enum NodeAdminChange {
    Promoted(String),
    Demoted(String),
}

async fn compensate_node_admin_changes(
    state: &NodeRuntimeState,
    group_id: &GroupId,
    applied: &[NodeAdminChange],
    original: AppError,
) -> NodeErrorV1 {
    for change in applied.iter().rev() {
        let result = match change {
            NodeAdminChange::Promoted(account) => {
                state
                    .runtime
                    .demote_admin(&state.account_id, group_id, account)
                    .await
            }
            NodeAdminChange::Demoted(account) => {
                state
                    .runtime
                    .promote_admin(&state.account_id, group_id, account)
                    .await
            }
        };
        if result.is_err() {
            return NodeErrorV1 {
                code: "admin_set_compensation_failed".into(),
                category: SubjectFailureCategory::Environment,
                retryable: false,
                message: "admin policy update failed and its applied changes could not be fully compensated".into(),
            };
        }
    }
    app_node_error(original)
}

fn active_group(state: &NodeRuntimeState) -> Result<GroupId, NodeErrorV1> {
    let label = state
        .active_group
        .as_ref()
        .ok_or_else(|| protocol_error("group_not_selected", "no scenario group is selected"))?;
    state
        .groups
        .get(label)
        .cloned()
        .ok_or_else(|| protocol_error("unknown_group", "selected scenario group is unknown"))
}

fn resolve_application_transport_ids<F>(
    published: usize,
    mut message_ids: Vec<String>,
    mut lookup_transport_id: F,
) -> Result<Vec<String>, NodeErrorV1>
where
    F: FnMut(&str) -> Result<Option<String>, NodeErrorV1>,
{
    if published == 0 {
        message_ids.clear();
        return Ok(message_ids);
    }
    for id in &mut message_ids {
        *id = lookup_transport_id(id)?.ok_or_else(|| {
            protocol_error(
                "published_message_transport_identity_missing",
                "a published chat message has no public transport identity",
            )
        })?;
    }
    Ok(message_ids)
}

fn parse_group_id(value: &str) -> Result<GroupId, NodeErrorV1> {
    let bytes = hex::decode(value)
        .map_err(|_| protocol_error("invalid_group_id", "group id must be hexadecimal"))?;
    if bytes.is_empty() {
        return Err(protocol_error(
            "invalid_group_id",
            "group id must not be empty",
        ));
    }
    Ok(GroupId::new(bytes))
}

fn projection_checkpoint(
    protocol: &AppRuntimeProtocolProjectionV1,
    application: &AppRuntimeApplicationProjectionV1,
) -> String {
    hex::encode(Sha256::digest(
        serde_json::to_vec(&(protocol, application))
            .expect("public node observation is serializable"),
    ))
}

fn ack(
    action_id: impl Into<String>,
    published: usize,
    message_ids: Vec<String>,
) -> NodeResponseBodyV1 {
    NodeResponseBodyV1::Ack {
        action_id: action_id.into(),
        published,
        message_ids,
        group_id_hex: None,
        welcome_count: None,
    }
}

fn ack_with_create_group(
    action_id: impl Into<String>,
    message_ids: Vec<String>,
    group_id_hex: String,
    welcome_count: usize,
) -> NodeResponseBodyV1 {
    NodeResponseBodyV1::Ack {
        action_id: action_id.into(),
        published: message_ids.len(),
        message_ids,
        group_id_hex: Some(group_id_hex),
        welcome_count: Some(welcome_count),
    }
}

fn protocol_error(code: &str, message: &str) -> NodeErrorV1 {
    NodeErrorV1 {
        code: code.into(),
        category: SubjectFailureCategory::Protocol,
        retryable: false,
        message: message.into(),
    }
}

fn environment_node_error(error: impl std::fmt::Display) -> NodeErrorV1 {
    NodeErrorV1 {
        code: "node_environment".into(),
        category: SubjectFailureCategory::Environment,
        retryable: false,
        message: error.to_string(),
    }
}

fn app_node_error(error: impl IntoAppNodeError) -> NodeErrorV1 {
    error.into_node_error()
}

trait IntoAppNodeError {
    fn into_node_error(self) -> NodeErrorV1;
}

impl IntoAppNodeError for AppError {
    fn into_node_error(self) -> NodeErrorV1 {
        let retryable = is_retryable_app_error(&self);
        let resource_failure =
            retryable || matches!(&self, AppError::AccountWorkerResponseTimedOut);
        let expected_refusal = matches!(
            &self,
            AppError::PeerPqKeyUnconfirmed | AppError::DeviceGroupRefused(_)
        );
        let code = match self {
            AppError::AccountSessionBusy => "account_session_busy",
            AppError::AccountWorkerBusy => "account_worker_busy",
            AppError::AccountWorkerResponseTimedOut => "account_worker_response_timed_out",
            AppError::RuntimeBusy => "runtime_busy",
            AppError::RuntimeStopping => "runtime_stopping",
            AppError::TransportClosed => "transport_closed",
            AppError::AccountCatchUp(_) => "account_catch_up",
            AppError::Publish(_) => "publish_failed",
            AppError::UnknownGroup(_) => "unknown_group",
            AppError::PeerPqKeyUnconfirmed => "peer_pq_key_unconfirmed",
            AppError::DeviceGroupRefused(_) => "device_group_refused",
            _ => "app_runtime_operation_failed",
        };
        let message = match &self {
            AppError::AccountCatchUp(failure) => {
                let classification = failure.classification();
                format!(
                    "application runtime operation failed ({}:{})",
                    classification.failure_stage.as_str(),
                    classification.error_class.as_str(),
                )
            }
            _ => "application runtime operation failed".into(),
        };
        NodeErrorV1 {
            code: code.into(),
            category: if resource_failure {
                SubjectFailureCategory::Resource
            } else if expected_refusal {
                SubjectFailureCategory::ExpectedRefusal
            } else {
                SubjectFailureCategory::Environment
            },
            retryable,
            message,
        }
    }
}

impl IntoAppNodeError for marmot_account::AccountHomeError {
    fn into_node_error(self) -> NodeErrorV1 {
        NodeErrorV1 {
            code: "account_home".into(),
            category: SubjectFailureCategory::Environment,
            retryable: false,
            message: "account home operation failed".into(),
        }
    }
}

fn is_retryable_app_error(error: &AppError) -> bool {
    matches!(
        error,
        AppError::AccountSessionBusy
            | AppError::AccountWorkerBusy
            | AppError::RuntimeBusy
            | AppError::RuntimeStopping
            | AppError::TransportClosed
            | AppError::AccountCatchUp(_)
            | AppError::DirectConversationIndexNotReady
            | AppError::ChatPresentationNotReady
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_round_trip_and_quiescence_contract_are_stable() {
        let request = NodeRequestV1::new(
            "request-1",
            NodeCommandV1::Barrier {
                action_id: "step-1:barrier".into(),
                barrier: "ready".into(),
            },
        );
        let wire = serde_json::json!({
            "protocol": "marmot-convergence-node-v1",
            "request_id": "request-1",
            "command": {"type": "barrier", "action_id": "step-1:barrier", "barrier": "ready"}
        });
        assert_eq!(serde_json::to_value(&request).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<NodeRequestV1>(wire).unwrap(),
            request
        );
        assert_eq!(
            serde_json::from_slice::<NodeRequestV1>(&serde_json::to_vec(&request).unwrap())
                .unwrap(),
            request
        );
        let mut progress = NodeProgressV1 {
            relay_inbound_events_seen: 1,
            relay_inbound_events_delivered: 1,
            relay_publish_attempts: 1,
            relay_publish_failures: 0,
            relay_directory_inflight_fetches: 0,
            relay_directory_completed_fetches: 1,
            retry_timer_armed: false,
            history_repairs_without_coverage: 0,
            projection_checkpoint_sha256: "checkpoint".into(),
            stable_checkpoint_observations: 1,
        };
        assert!(!progress.observably_quiescent());
        progress.stable_checkpoint_observations = 2;
        assert!(progress.observably_quiescent());
        progress.relay_directory_inflight_fetches = 1;
        assert!(!progress.observably_quiescent());
        progress.relay_directory_inflight_fetches = 0;
        progress.retry_timer_armed = true;
        assert!(!progress.observably_quiescent());

        let marker = "participant-a";
        let capsule = NodeFailureCapsuleV1::from_error(
            marker,
            "step-4:observe",
            &protocol_error("projection_timeout", "fixed message"),
        );
        let encoded = serde_json::to_string(&capsule).unwrap();
        assert!(encoded.contains(marker));
        assert!(!capsule.sensitive_data_included);
        assert_eq!(capsule.layer, "app_process");
    }

    #[tokio::test]
    async fn wrong_protocol_fails_closed_without_initializing() {
        let mut server = NodeServer::new();
        let response = server
            .handle(NodeRequestV1 {
                protocol: "future".into(),
                request_id: "wrong".into(),
                command: NodeCommandV1::Shutdown,
            })
            .await;
        assert!(matches!(
            response.body,
            NodeResponseBodyV1::Error(NodeErrorV1 { code, .. }) if code == "wrong_protocol"
        ));
    }

    #[test]
    fn account_catch_up_node_error_exposes_stage_and_error_class() {
        let error = AppError::AccountCatchUp(marmot_app::AccountCatchUpFailure::new(
            "account worker catch-up timed out".into(),
            marmot_app::SyncFailureClassification::new(
                marmot_app::SyncFailureStage::AccountWorker,
                marmot_app::SyncErrorClass::Timeout,
            ),
        ));
        let node_error = error.into_node_error();
        assert_eq!(node_error.code, "account_catch_up");
        assert!(
            node_error.message.contains("account_worker") && node_error.message.contains("timeout"),
            "expected privacy-safe stage and error class in message, got: {}",
            node_error.message
        );
    }

    #[test]
    fn parse_ciphersuites_csv_accepts_known_hex_and_decimal_and_rejects_invalid() {
        assert_eq!(parse_ciphersuites_csv("0x0001").unwrap(), vec![0x0001]);
        assert_eq!(
            parse_ciphersuites_csv("0x0001, 0x0020").unwrap(),
            vec![0x0001, 0x0020]
        );
        assert_eq!(
            parse_ciphersuites_csv("1,32").unwrap(),
            vec![0x0001, 0x0020]
        );
        assert!(parse_ciphersuites_csv("").is_err());
        assert!(parse_ciphersuites_csv("0x0001,").is_err());
        assert!(parse_ciphersuites_csv("0x0001,0x0001").is_err());
        assert!(parse_ciphersuites_csv("0x0002").is_err());
        assert!(parse_ciphersuites_csv("0x9999").is_err());
        assert!(parse_ciphersuites_csv("not-a-suite").is_err());
    }

    #[cfg(not(feature = "test-policy-overrides"))]
    #[tokio::test]
    async fn immediate_maintenance_fails_closed_without_test_policy_overrides() {
        let root = tempfile::tempdir().unwrap();
        let mut server = NodeServer::with_config(NodeConfig {
            immediate_maintenance: true,
            ..NodeConfig::default()
        });
        let response = server
            .handle(NodeRequestV1::new(
                "init",
                NodeCommandV1::Initialize {
                    participant: "alice".into(),
                    root: root.path().to_path_buf(),
                    relay_urls: vec!["ws://127.0.0.1:8080".into()],
                    blossom_endpoints: Vec::new(),
                    relay_max_event_bytes: None,
                    import_nsec: None,
                },
            ))
            .await;
        assert!(matches!(
            response.body,
            NodeResponseBodyV1::Error(NodeErrorV1 { code, .. })
                if code == "maintenance_timing_override_unavailable"
        ));
    }

    #[test]
    fn canonical_account_labels_preserve_single_device_and_sort_multi_device() {
        let single = BTreeMap::from([
            ("alice".into(), "acc_a".into()),
            ("bob".into(), "acc_b".into()),
        ]);
        assert_eq!(
            canonical_account_labels(&single),
            BTreeMap::from([
                ("acc_a".into(), "alice".into()),
                ("acc_b".into(), "bob".into()),
            ])
        );

        let multi = BTreeMap::from([
            ("alice:phone".into(), "acc_a".into()),
            ("alice:laptop".into(), "acc_a".into()),
            ("bob:phone".into(), "acc_b".into()),
        ]);
        assert_eq!(
            canonical_account_labels(&multi),
            BTreeMap::from([
                ("acc_a".into(), "alice:laptop+alice:phone".into()),
                ("acc_b".into(), "bob:phone".into()),
            ])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn send_application_returns_outer_transport_event_id_recorded_by_relay() {
        let control = crate::relay_control::RelayControl::new();
        let relay = control
            .relay_builder()
            .addr(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            .build();
        relay.run().await.unwrap();
        let relay_url = relay.url().await.to_string();
        let root = tempfile::tempdir().unwrap();
        let mut server = NodeServer::new();

        let account_id = match server
            .handle(NodeRequestV1::new(
                "init",
                NodeCommandV1::Initialize {
                    participant: "alice".into(),
                    root: root.path().to_path_buf(),
                    relay_urls: vec![relay_url],
                    blossom_endpoints: Vec::new(),
                    relay_max_event_bytes: None,
                    import_nsec: None,
                },
            ))
            .await
            .body
        {
            NodeResponseBodyV1::Initialized { account_id } => account_id,
            other => panic!("unexpected initialize response: {other:?}"),
        };

        assert!(matches!(
            server
                .handle(NodeRequestV1::new(
                    "peers",
                    NodeCommandV1::ConfigurePeers {
                        accounts_by_participant: BTreeMap::from([(
                            "alice".into(),
                            account_id.clone()
                        )]),
                    },
                ))
                .await
                .body,
            NodeResponseBodyV1::Ack { .. }
        ));
        assert!(matches!(
            server
                .handle(NodeRequestV1::new(
                    "create",
                    NodeCommandV1::CreateGroup {
                        action_id: "step-0:create_group@main".into(),
                        group: "main".into(),
                        name: "send-id-group".into(),
                        member_accounts: Vec::new(),
                        initial_admin_accounts: vec![account_id],
                    },
                ))
                .await
                .body,
            NodeResponseBodyV1::Ack {
                group_id_hex: Some(_),
                ..
            }
        ));

        let before = control.publication_cursor().await;
        let (published, message_ids) = match server
            .handle(NodeRequestV1::new(
                "send",
                NodeCommandV1::SendApplication {
                    action_id: "step-1:send_app_message@main".into(),
                    payload: "outer transport id check".into(),
                },
            ))
            .await
            .body
        {
            NodeResponseBodyV1::Ack {
                published,
                message_ids,
                ..
            } => (published, message_ids),
            other => panic!("unexpected send_application response: {other:?}"),
        };
        assert_eq!(published, 1);
        assert_eq!(
            message_ids.len(),
            1,
            "SendApplication must return the published message's outer transport event id"
        );
        let admitted = control.action_publication_ids(before, false).await.unwrap();
        assert!(
            admitted.contains(&message_ids[0]),
            "expected outer transport id {} in relay publications {:?}",
            message_ids[0],
            admitted
        );

        let observation = match server
            .handle(NodeRequestV1::new(
                "observe",
                NodeCommandV1::Observe {
                    action_id: "step-2:observe@main".into(),
                },
            ))
            .await
            .body
        {
            NodeResponseBodyV1::Observation { observation, .. } => observation,
            other => panic!("unexpected observe response: {other:?}"),
        };
        assert_eq!(observation.application.visible_message_ids.len(), 1);
        assert_ne!(
            message_ids[0], observation.application.visible_message_ids[0],
            "SendApplication ack must carry the outer relay event id, not the inner app event id"
        );

        server.shutdown().await;
    }

    #[test]
    fn resolve_application_transport_ids_clears_unpublished_ids_and_rejects_missing_published_id() {
        let mut lookup_called = false;
        let cleared = resolve_application_transport_ids(0, vec!["canonical-app-id".into()], |_| {
            lookup_called = true;
            Ok(Some("outer-id".into()))
        })
        .unwrap();
        assert!(cleared.is_empty());
        assert!(
            !lookup_called,
            "retained sends with published == 0 must clear app ids without timeline lookup"
        );

        let resolved =
            resolve_application_transport_ids(1, vec!["canonical-app-id".into()], |id| {
                assert_eq!(id, "canonical-app-id");
                Ok(Some("outer-transport-id".into()))
            })
            .unwrap();
        assert_eq!(resolved, vec!["outer-transport-id"]);

        let missing =
            resolve_application_transport_ids(1, vec!["canonical-app-id".into()], |_| Ok(None))
                .unwrap_err();
        assert_eq!(missing.code, "published_message_transport_identity_missing");
    }
}

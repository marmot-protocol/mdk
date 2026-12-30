//! Black-box application-runtime adapter for convergence scenarios.
//!
//! This adapter deliberately uses only the public [`marmot_app::MarmotAppRuntime`]
//! command and projection surfaces. It never opens the account session, engine
//! storage, or conformance-only engine snapshots. Each participant owns a
//! distinct restrictive root and one SQLCipher database.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use cgka_traits::engine::{SupersededIntentKind, SupersededIntentOutcome};
use cgka_traits::{GroupId, StorageError, TransportEndpoint};
use marmot_app::MaintenanceTiming;
use marmot_app::{
    AppError, AppGroupMlsState, AppMessageQuery, ChatListRow, MarmotApp, MarmotAppConfig,
    MarmotAppEvent, MarmotAppRuntime, Nip46Error, ReInitAutoUpgradeTiers,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::{broadcast, watch};

mod process_backend;
mod process_io;
pub(crate) mod process_relay;
mod process_server;
#[cfg(test)]
mod strfry_process_scale;
pub use crate::relay_fault_proxy::{
    ConnectionTrafficV1, HistoryRequestV1, LiveGroupReplyV1, PRODUCTION_RELAY_INFORMATION,
    RelayDeliveryPath, RelayEventDeliveryV1, RelayTrafficV1,
};
pub(crate) use process_backend::{
    HistoryRepairOutcome, history_repair_outcome, require_member_operation,
};
use process_backend::{ParticipantApp, ParticipantRuntime};
use process_relay::{ProxyBackend, RelayBackend};
pub use process_server::run as run_app_process_stdio;

use crate::node_protocol::{
    DeviceLinkSnapshotV1, LinkedDeviceV1, UnrecognizedSignInV1, canonical_account_labels,
};
use crate::relay_control::{
    RELAY_ACTION_PUBLICATION_TIMEOUT, RelayActionExpectation, RelayControlError,
};
use crate::{
    ClientEventCounts, ClientObservation, ConvergenceSubject, ScenarioAdminPolicyObservation,
    ScenarioInputLedgerEntry, ScenarioSpec, SubjectCapability, SubjectCreateGroup,
    SubjectDescriptor, SubjectError, SubjectFailureCategory, SubjectInviteMembers,
    SubjectOutboundArtifact, SubjectOutboundOutcome, SubjectRemoveMembers, SubjectSelfUpdate,
    SubjectSendApplication, SubjectUpdateAdminPolicy, SubjectUpdateGroupData,
};
use nostr::prelude::{Keys as NostrKeys, ToBech32 as _};

pub const APP_RUNTIME_OBSERVATION_SCHEMA_VERSION: &str = "1";

// Matches the fixed strict invite/rename journey's automatic re-invitation allowance.
const INVITEE_RECOVERY_TIMEOUT: Duration = Duration::from_secs(150);

fn owns_relay(relay: &str) -> bool {
    ["relay:shared", "relay:default"].contains(&relay)
}

fn tolerates_unknown_group(error: &SubjectError) -> bool {
    error.code == "unknown_group"
        || (error.category == SubjectFailureCategory::ExpectedRefusal
            && error.message.ends_with("unknown_group"))
}

/// Highest-ranked MLS ciphersuite that [`MarmotAppConfig::default`] negotiates
/// for a new group when every member runs the current build.
pub fn expected_default_app_ciphersuite_id() -> u16 {
    MarmotAppConfig::default()
        .supported_ciphersuites
        .into_iter()
        .filter_map(|id| {
            let suite = cgka_engine::Ciphersuite::try_from(id).ok()?;
            let rank = cgka_engine::provider::ciphersuite_security_rank(suite)?;
            Some((rank, id))
        })
        .max_by_key(|&(rank, _)| rank)
        .map_or(cgka_traits::DEFAULT_CIPHERSUITE_ID, |(_, id)| id)
}

/// Fail-closed oracle check for a default-config group projection: verifies
/// that the negotiated ciphersuite matches [`expected_default_app_ciphersuite_id`]
/// (preventing silent downgrade from post-quantum to classical `0x0001`),
/// carries `0x8011` (`ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID`) whenever a
/// post-quantum suite is negotiated, and reports a valid leaf count.
pub fn assert_default_protocol_projection_pq(projection: &AppRuntimeProtocolProjectionV1) {
    let expected = expected_default_app_ciphersuite_id();
    assert!(
        cgka_engine::provider::is_post_quantum_ciphersuite_id(expected),
        "MarmotAppConfig::default() must negotiate a post-quantum ciphersuite, got 0x{:04x}",
        expected
    );
    assert_eq!(
        projection.ciphersuite, expected,
        "default-config group ciphersuite silently downgraded or drifted (got 0x{:04x}, expected 0x{:04x})",
        projection.ciphersuite, expected
    );
    assert!(
        projection
            .required_app_components
            .contains(&cgka_traits::app_components::ACCOUNT_IDENTITY_PROOF_V3_COMPONENT_ID),
        "post-quantum group must require 0x8011 (account-identity-proof-v3): {:?}",
        projection.required_app_components
    );
    assert!(
        projection.leaf_count >= u32::try_from(projection.member_count).unwrap_or(u32::MAX),
        "leaf_count ({}) must be at least member_count ({})",
        projection.leaf_count,
        projection.member_count
    );
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRuntimeProtocolProjectionV1 {
    pub epoch: u64,
    #[serde(default)]
    pub ciphersuite: u16,
    #[serde(default)]
    pub required_app_components: Vec<u16>,
    pub member_identities: Vec<String>,
    pub admin_identities: Vec<String>,
    pub group_name: String,
    #[serde(default)]
    pub group_description: String,
    pub member_count: usize,
    #[serde(default)]
    pub leaf_count: u32,
    /// SHA-256 over the canonical JSON encoding of the stable v1 public facts
    /// (`epoch`, `member_identities`, `admin_identities`, `group_name`,
    /// `group_description`, `member_count`) so mixed-build campaigns comparing
    /// baseline and current nodes produce identical commitments for the same
    /// settled group. This is an opaque comparison value, not an MLS secret.
    pub state_commitment_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRuntimeApplicationProjectionV1 {
    pub visible_message_ids: Vec<String>,
    pub visible_plaintexts: Vec<String>,
    pub invalidated_message_ids: Vec<String>,
    pub pending_confirmation: bool,
    pub stored_member_count: Option<u64>,
    pub runtime_events_observed: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRuntimeLocalDiagnosticsV1 {
    pub online: bool,
    pub catch_up_attempts: u64,
    /// Repair passes that ran but could not certify exhaustive history.
    /// Scenario delivery/convergence assertions remain independent.
    #[serde(default)]
    pub history_repairs_without_coverage: u64,
    pub reopen_count: u64,
    pub retryable_failures: u64,
    pub terminal_failures: u64,
    pub database_exists: bool,
    pub database_encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_kind: Option<String>,
    /// Bounded public runtime errors; command success does not imply that
    /// independently scheduled account work also succeeded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub background_errors: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRuntimeObservationV1 {
    pub schema_version: String,
    pub participant: String,
    pub protocol: AppRuntimeProtocolProjectionV1,
    pub application: AppRuntimeApplicationProjectionV1,
    pub local: AppRuntimeLocalDiagnosticsV1,
}

/// One public group mutation issued at the same instant as its siblings by
/// [`AppRuntimeHarness::race_mutations`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConcurrentMutation<'a> {
    UpdateGroupProfile {
        client: &'a str,
        name: Option<&'a str>,
        description: Option<&'a str>,
    },
    InviteMembers {
        inviter: &'a str,
        invitees: &'a [String],
    },
}

impl ConcurrentMutation<'_> {
    pub fn client(&self) -> &str {
        match self {
            Self::UpdateGroupProfile { client, .. } => client,
            Self::InviteMembers { inviter, .. } => inviter,
        }
    }
}

/// Public result of one concurrently issued mutation. `accepted` means the
/// runtime reported the command as saved to its caller; a rejected command
/// carries only a privacy-safe error classification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcurrentMutationOutcome {
    pub client: String,
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<String>,
}

/// Everything [`AppRuntimeHarness::race_mutations`] learned at the command
/// boundary. Relay events admitted beyond the accepted commands' own
/// publications are counted, not rejected: they are how convergence recovery
/// or a rejected command's early publication become visible to a scenario.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcurrentMutationReport {
    pub outcomes: Vec<ConcurrentMutationOutcome>,
    /// Retained relay events the accepted commands reported publishing.
    pub expected_publications: usize,
    /// Retained relay events admitted after the race started, once every
    /// accepted publication had appeared.
    pub admitted_publications: usize,
}

/// One `GroupChangeSuperseded` notice a participant's runtime published
/// (mdk#1734): convergence superseded a group change the device had already
/// reported as saved, and `outcome` says what the runtime did with it. A
/// `Reissued` change publishes again on the author's next scheduled
/// convergence pass. Carries no identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupersededGroupChange {
    pub kind: SupersededIntentKind,
    pub outcome: SupersededIntentOutcome,
}

struct Execution {
    settlement_quiescence_ms: Option<u64>,
    maintenance_timing: Option<MaintenanceTiming>,
    relay_max_event_bytes: u64,
    enable_blossom: bool,
    relay_pair: bool,
    in_process: BTreeSet<String>,
}

impl Default for Execution {
    fn default() -> Self {
        Self {
            settlement_quiescence_ms: None,
            maintenance_timing: None,
            relay_max_event_bytes: HARNESS_RELAY_MAX_EVENT_BYTES,
            enable_blossom: true,
            relay_pair: false,
            in_process: BTreeSet::new(),
        }
    }
}

impl Execution {
    fn pinned() -> Self {
        Self {
            settlement_quiescence_ms: Some(1_000),
            ..Self::default()
        }
    }

    fn immediate() -> Self {
        Self {
            maintenance_timing: Some(MaintenanceTiming::immediate()),
            ..Self::pinned()
        }
    }
}

/// Queued intents a participant's engine refused at drain and retired
/// (`GroupEvent::QueuedIntentRefused`, mdk#2694). Its process counts them from
/// a subscription of its own, so no reader's pace drops one.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct QueuedIntentRefusals {
    /// By `intent_kind:reason`, both fixed labels.
    pub by_kind_and_reason: BTreeMap<String, usize>,
    /// App events the tally missed by falling behind the channel; when
    /// nonzero, the counts are a lower bound.
    pub lagged_events: u64,
}

/// Specification for one participant device in a multi-device [`AppRuntimeHarness`].
///
/// Multiple participants sharing the same logical `account` sign into the same
/// freshly generated Nostr account key while each owning an isolated OS
/// process, SQLCipher root, and device identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppParticipantSpec {
    pub label: String,
    pub account: String,
    pub classical: bool,
}

impl AppParticipantSpec {
    /// A participant running the build's shipped (post-quantum) suites.
    pub fn pq(label: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            account: account.into(),
            classical: false,
        }
    }

    /// A participant pinned to classical `0x0001` only until reopened with
    /// [`AppRuntimeHarness::reopen_post_quantum`].
    pub fn classical(label: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            account: account.into(),
            classical: true,
        }
    }
}

/// Public runtime commands and committed projection reads for one
/// participant, callable concurrently. It holds no private state.
#[derive(Clone)]
pub struct AppRuntimeProbe {
    app: ParticipantApp,
    runtime: ParticipantRuntime,
    account_id: String,
}

impl AppRuntimeProbe {
    /// Returns the number of relay publications the send reported.
    pub async fn send_message(
        &self,
        group: &GroupId,
        payload: &str,
    ) -> Result<usize, SubjectError> {
        Ok(self.send_message_receipt(group, payload).await?.0)
    }

    pub async fn group_recovery_status(
        &self,
        group: &GroupId,
    ) -> Result<marmot_app::GroupRecoveryStatus, SubjectError> {
        let status = self.runtime.group_recovery_status(&self.account_id, group);
        status.await.map_err(app_error)
    }

    /// The account's history recovery as its recovery runner reports it:
    /// groups and the inbox still catching up, and the current notices.
    pub async fn account_recovery_status(
        &self,
    ) -> Result<marmot_app::AccountRecoveryStatus, SubjectError> {
        let status = self.runtime.account_recovery_status(&self.account_id);
        status.await.map_err(app_error)
    }

    /// Wait until the account's worker has finished startup.
    pub async fn worker_startup_finished(&self) -> Result<(), SubjectError> {
        let finished = self.runtime.worker_startup_finished(&self.account_id);
        finished.await.map_err(app_error)
    }

    /// One command through the account's worker after startup: it answers
    /// once the worker has taken every command queued before it. Reads the
    /// published read state answers never reach the worker.
    pub async fn worker_round_trip(&self) -> Result<(), SubjectError> {
        let round_trip = self.runtime.worker_round_trip(&self.account_id);
        round_trip.await.map_err(app_error)
    }

    pub async fn epoch(&self, group: &GroupId) -> Result<u64, SubjectError> {
        Ok(self.group_mls_state(group).await?.epoch)
    }

    /// The group's public MLS state. A group a `ReInit` replaced reads as
    /// the successor that now holds its chat.
    pub async fn group_mls_state(&self, group: &GroupId) -> Result<AppGroupMlsState, SubjectError> {
        let state = self.runtime.group_mls_state(&self.account_id, group);
        state.await.map_err(app_error)
    }

    async fn read<T: Send + 'static>(
        &self,
        project: impl FnOnce(&ParticipantApp, &str) -> Result<T, AppError> + Send + 'static,
    ) -> Result<T, SubjectError> {
        let (app, account) = (self.app.clone(), self.account_id.clone());
        tokio::task::spawn_blocking(move || project(&app, &account))
            .await
            .map_err(environment_error)?
            .map_err(app_error)
    }

    async fn project_messages<T: Send + 'static>(
        &self,
        group: &GroupId,
        project: impl FnOnce(Vec<marmot_app::AppMessageRecord>) -> T + Send + 'static,
    ) -> Result<T, SubjectError> {
        let query = AppMessageQuery {
            group_id_hex: Some(hex::encode(group.as_slice())),
            kinds: None,
            limit: None,
        };
        self.read(move |app, account| app.messages_with_query(account, query).map(project))
            .await
    }

    /// The account's chat list as a host shows it, archived chats left out.
    pub async fn chat_list(&self) -> Result<Vec<ChatListRow>, SubjectError> {
        self.read(|app, account| app.chat_list(account, false))
            .await
    }

    /// The inner app-event kind of every stored message of the group's chat.
    pub async fn message_kinds(&self, group: &GroupId) -> Result<Vec<u64>, SubjectError> {
        self.project_messages(group, |messages| {
            messages.into_iter().map(|message| message.kind).collect()
        })
        .await
    }

    /// Phases of the group's own-leaf maintenance obligations that may still
    /// publish, as fixed labels; empty once maintenance has settled.
    pub async fn open_maintenance(&self, group: &GroupId) -> Result<Vec<String>, SubjectError> {
        use cgka_traits::maintenance::MaintenancePhase::{
            Complete, Failed, SupersededByConvergence,
        };
        let status = self.runtime.maintenance_status(&self.account_id, group);
        let obligations = status.await.map_err(app_error)?.obligations;
        let open = obligations.iter().filter(|obligation| {
            !matches!(
                obligation.phase,
                Complete | Failed | SupersededByConvergence
            )
        });
        Ok(open
            .map(|obligation| obligation.phase.as_str().to_owned())
            .collect())
    }

    /// Group profile name and visible chat plaintexts (newest `limit`, in
    /// timeline order), read from the committed projection.
    pub async fn chat_view(
        &self,
        group: &GroupId,
        limit: Option<usize>,
    ) -> Result<(Option<String>, Vec<String>), SubjectError> {
        let group_id_hex = hex::encode(group.as_slice());
        self.read(move |app, account| {
            let name = app.group(account, &group_id_hex)?.map(|g| g.profile.name);
            let query = AppMessageQuery {
                group_id_hex: Some(group_id_hex),
                kinds: None,
                limit,
            };
            let chat = app
                .messages_with_query(account, query)?
                .into_iter()
                .filter(|m| {
                    !m.invalidated && m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT
                })
                .map(|m| m.plaintext)
                .collect();
            Ok((name, chat))
        })
        .await
    }

    /// Send like [`Self::send_message`], returning the relay publications
    /// the send reported (none when the app queued it for a later drain) and
    /// the app message ids it names, which it names queued or not.
    pub async fn send_message_receipt(
        &self,
        group: &GroupId,
        payload: &str,
    ) -> Result<(usize, Vec<String>), SubjectError> {
        let bytes = payload.as_bytes().to_vec();
        let receipt = self
            .runtime
            .send_message(&self.account_id, group, bytes)
            .await;
        receipt
            .map(|receipt| (receipt.published, receipt.message_ids))
            .map_err(app_error)
    }

    /// The id of the event that carried each app message, from this
    /// member's timeline; `None` where it holds no such message or no source.
    pub async fn message_sources(
        &self,
        group: &GroupId,
        message_ids: Vec<String>,
    ) -> Result<Vec<Option<String>>, SubjectError> {
        let (runtime, account) = (self.runtime.clone(), self.account_id.clone());
        let group_id_hex = hex::encode(group.as_slice());
        let read = tokio::task::spawn_blocking(move || {
            let mut sources = Vec::with_capacity(message_ids.len());
            for message in &message_ids {
                let record = runtime.timeline_message(&account, &group_id_hex, message)?;
                sources.push(record.and_then(|record| record.source_message_id_hex));
            }
            Ok::<_, AppError>(sources)
        });
        read.await.map_err(environment_error)?.map_err(app_error)
    }

    /// Each chat message's plaintext and app message id.
    pub async fn chat_message_ids(
        &self,
        group: &GroupId,
    ) -> Result<Vec<(String, String)>, SubjectError> {
        self.project_messages(group, |messages| {
            messages
                .into_iter()
                .filter(|m| m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT)
                .map(|m| (m.plaintext, m.message_id_hex))
                .collect()
        })
        .await
    }

    /// Chat plaintexts that convergence keeps only as invalidated
    /// losing-branch tombstones, which [`Self::chat_view`] leaves out.
    pub async fn invalidated_chat(&self, group: &GroupId) -> Result<Vec<String>, SubjectError> {
        self.project_messages(group, |messages| {
            messages
                .into_iter()
                .filter(|m| {
                    m.invalidated && m.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT
                })
                .map(|m| m.plaintext)
                .collect()
        })
        .await
    }

    /// Turn on this participant's forensic audit log. Read it back with
    /// [`Self::finish_audit_log`].
    pub async fn start_audit_log(&self) -> Result<(), SubjectError> {
        self.runtime.set_audit_log(true).await.map_err(app_error)
    }

    /// Turn the forensic audit log off, which flushes and closes its files,
    /// and return every record in them as one JSON value per line.
    pub async fn finish_audit_log(&self) -> Result<Vec<serde_json::Value>, SubjectError> {
        self.runtime.set_audit_log(false).await.map_err(app_error)?;
        self.runtime.audit_records().await.map_err(app_error)
    }

    /// The queued intents this participant's engine refused at drain, as its
    /// process tallies them (participant processes only).
    pub async fn queued_intent_refusals(&self) -> Result<QueuedIntentRefusals, SubjectError> {
        self.runtime
            .queued_intent_refusals()
            .await
            .map_err(app_error)
    }

    /// The group's current Nostr routing id in lowercase hex, its `#h` on
    /// the wire; `None` for a group the account does not hold.
    pub async fn nostr_route(&self, group: &GroupId) -> Result<Option<String>, SubjectError> {
        let group_id_hex = hex::encode(group.as_slice());
        self.read(move |app, account| {
            let group = app.group(account, &group_id_hex)?;
            Ok(group.map(|group| group.nostr_routing.nostr_group_id_hex))
        })
        .await
    }

    /// Create a group directly through `MarmotAppRuntime` (bypassing single-device
    /// scenario relay-cursor Welcome count assumptions).
    pub async fn create_group(
        &self,
        name: &str,
        member_accounts: &[String],
    ) -> Result<GroupId, SubjectError> {
        self.runtime
            .create_group(&self.account_id, name, member_accounts, None)
            .await
            .map_err(app_error)
    }

    /// Invite member accounts directly into `group`.
    pub async fn invite_members(
        &self,
        group: &GroupId,
        member_accounts: &[String],
    ) -> Result<usize, SubjectError> {
        self.runtime
            .invite_members(&self.account_id, group, member_accounts)
            .await
            .map(|receipt| receipt.published)
            .map_err(app_error)
    }

    /// Update group profile directly on `group`.
    pub async fn update_group_profile(
        &self,
        group: &GroupId,
        name: Option<String>,
        description: Option<String>,
    ) -> Result<usize, SubjectError> {
        self.runtime
            .update_group_profile(&self.account_id, group, name, description)
            .await
            .map(|receipt| receipt.published)
            .map_err(app_error)
    }

    /// Promote `member_account` to admin in `group`.
    pub async fn promote_admin(
        &self,
        group: &GroupId,
        member_account: &str,
    ) -> Result<usize, SubjectError> {
        self.runtime
            .promote_admin(&self.account_id, group, member_account)
            .await
            .map(|receipt| receipt.published)
            .map_err(app_error)
    }

    /// Schedule a manual self-update on `group`.
    pub async fn schedule_manual_self_update(
        &self,
        group: &GroupId,
    ) -> Result<String, SubjectError> {
        self.runtime
            .schedule_manual_self_update(&self.account_id, group)
            .await
            .map_err(app_error)
    }

    /// Accept a pending group invite directly (single attempt, preserving
    /// refusal classifications such as `peer_pq_key_unconfirmed`).
    pub async fn accept_group_invite(&self, group: &GroupId) -> Result<(), SubjectError> {
        self.runtime
            .accept_group_invite(&self.account_id, group)
            .await
            .map_err(app_error)
    }

    /// Decline a pending group invite.
    pub async fn decline_group_invite(&self, group: &GroupId) -> Result<(), SubjectError> {
        self.runtime
            .decline_group_invite(&self.account_id, group)
            .await
            .map_err(app_error)
    }

    /// Run one due maintenance pass for this participant.
    pub async fn run_due_maintenance(&self) -> Result<(), SubjectError> {
        self.runtime
            .run_due_maintenance(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Pause background maintenance for this participant.
    pub async fn pause_maintenance(&self) -> Result<(), SubjectError> {
        self.runtime
            .pause_maintenance(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Resume background maintenance for this participant.
    pub async fn resume_maintenance(&self) -> Result<(), SubjectError> {
        self.runtime
            .resume_maintenance(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Start device pairing from this (new) device.
    pub async fn start_device_link(&self) -> Result<DeviceLinkSnapshotV1, SubjectError> {
        self.runtime
            .start_device_link(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Read this device's current device-pairing snapshot.
    pub async fn device_link_snapshot(&self) -> Result<DeviceLinkSnapshotV1, SubjectError> {
        self.runtime
            .device_link_snapshot(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Approve a pending pairing prompt on an existing device.
    pub async fn link_device(
        &self,
        prompt_id: &str,
        label: &str,
        add_to_all_chats: bool,
        bring_history: bool,
    ) -> Result<DeviceLinkSnapshotV1, SubjectError> {
        self.runtime
            .link_device(
                &self.account_id,
                prompt_id,
                label,
                add_to_all_chats,
                bring_history,
            )
            .await
            .map_err(app_error)
    }

    /// Confirm emoji match on the new device.
    pub async fn confirm_device_link_match(&self) -> Result<DeviceLinkSnapshotV1, SubjectError> {
        self.runtime
            .confirm_device_link_match(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Read this account's trusted linked devices.
    pub async fn linked_devices(&self) -> Result<Vec<LinkedDeviceV1>, SubjectError> {
        self.runtime
            .linked_devices(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Remove a linked sibling device by its primary slot id hex (`0x800d`).
    pub async fn remove_linked_device(&self, slot_id_hex: &str) -> Result<(), SubjectError> {
        self.runtime
            .remove_linked_device(&self.account_id, slot_id_hex)
            .await
            .map_err(app_error)
    }

    /// Read this device's security status (device group, PQ key hash, KeyPackage slots).
    pub async fn device_security_status(
        &self,
    ) -> Result<marmot_app::DeviceSecurityStatus, SubjectError> {
        self.runtime
            .device_security_status(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Actively check the account's KeyPackage slots for unrecognized sign-ins.
    pub async fn check_sign_ins(&self) -> Result<Vec<UnrecognizedSignInV1>, SubjectError> {
        self.runtime
            .check_sign_ins(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Read currently listed unrecognized sign-ins.
    pub async fn unrecognized_sign_ins(&self) -> Result<Vec<UnrecognizedSignInV1>, SubjectError> {
        self.runtime
            .unrecognized_sign_ins(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Read open peer post-quantum key pinning alerts on this device.
    pub async fn peer_pq_key_alerts(
        &self,
    ) -> Result<Vec<marmot_app::PeerPqKeyAlert>, SubjectError> {
        self.runtime
            .peer_pq_key_alerts(&self.account_id)
            .await
            .map_err(app_error)
    }

    /// Confirm an observed peer post-quantum key hash, adding it to the pin set.
    pub async fn confirm_peer_pq_key(
        &self,
        peer_account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), SubjectError> {
        self.runtime
            .confirm_peer_pq_key(
                &self.account_id,
                peer_account_id_hex,
                observed_pq_key_hash_hex,
            )
            .await
            .map_err(app_error)
    }

    /// Dismiss a peer post-quantum key alert without confirming the key.
    pub async fn dismiss_peer_pq_key_alert(
        &self,
        peer_account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), SubjectError> {
        self.runtime
            .dismiss_peer_pq_key_alert(
                &self.account_id,
                peer_account_id_hex,
                observed_pq_key_hash_hex,
            )
            .await
            .map_err(app_error)
    }

    /// Enable or disable native push notifications for this account.
    pub async fn set_native_push_enabled(&self, enabled: bool) -> Result<(), SubjectError> {
        self.runtime
            .set_native_push_enabled(&self.account_id, enabled)
            .await
            .map_err(app_error)
    }

    /// Register a native push token with a push server pubkey.
    pub async fn upsert_push_registration(
        &self,
        platform: marmot_app::PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        relay_hint: Option<String>,
    ) -> Result<(), SubjectError> {
        self.runtime
            .upsert_push_registration(
                &self.account_id,
                platform,
                raw_token,
                server_pubkey_hex,
                relay_hint,
            )
            .await
            .map_err(app_error)
    }

    /// Pin a push server's `marmot-push-v2` ML-KEM-768 public key.
    pub async fn set_push_server_kem_public_key(
        &self,
        server_pubkey_hex: &str,
        server_kem_pk: &[u8],
    ) -> Result<(), SubjectError> {
        self.runtime
            .set_push_server_kem_public_key(&self.account_id, server_pubkey_hex, server_kem_pk)
            .await
            .map_err(app_error)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CachedMlsProtocolState {
    epoch: u64,
    ciphersuite: u16,
    required_app_components: Vec<u16>,
    member_count: usize,
    leaf_count: u32,
}

struct Participant {
    app: ParticipantApp,
    runtime: Option<ParticipantRuntime>,
    events: Option<broadcast::Receiver<MarmotAppEvent>>,
    account_id: String,
    online: bool,
    catch_up_attempts: u64,
    history_repairs_without_coverage: u64,
    reopen_count: u64,
    retryable_failures: u64,
    terminal_failures: u64,
    last_error_kind: Option<String>,
    background_errors: Vec<String>,
    runtime_events_observed: usize,
    /// Every superseded-change notice drained so far, oldest first.
    superseded_group_changes: Vec<(GroupId, SupersededGroupChange)>,
    cached_members: BTreeMap<String, Vec<String>>,
    cached_mls: BTreeMap<String, CachedMlsProtocolState>,
    offline_observation: Option<AppRuntimeObservationV1>,
    /// The suites this client is configured for; kept across reopens.
    suites: ClientSuites,
    // Drop the child handles before removing its database directory.
    root: TempDir,
}

impl Participant {
    fn online(
        root: TempDir,
        app: ParticipantApp,
        runtime: ParticipantRuntime,
        events: Option<broadcast::Receiver<MarmotAppEvent>>,
        account_id: String,
        suites: ClientSuites,
    ) -> Self {
        Self {
            root,
            app,
            runtime: Some(runtime),
            events,
            account_id,
            online: true,
            catch_up_attempts: 0,
            history_repairs_without_coverage: 0,
            reopen_count: 0,
            retryable_failures: 0,
            terminal_failures: 0,
            last_error_kind: None,
            background_errors: Vec::new(),
            runtime_events_observed: 0,
            superseded_group_changes: Vec::new(),
            cached_members: BTreeMap::new(),
            cached_mls: BTreeMap::new(),
            offline_observation: None,
            suites,
        }
    }

    fn root(&self) -> &Path {
        self.root.path()
    }

    fn runtime(&self) -> Result<&ParticipantRuntime, SubjectError> {
        self.runtime.as_ref().ok_or_else(|| {
            SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "participant_offline",
                "participant runtime is offline",
            )
        })
    }
}

/// Public app harness: a separate process per participant and a separate real relay.
pub struct AppRuntimeHarness {
    relay_fault_proxy: ProxyBackend,
    blossom_server: Option<crate::blossom_server::LoopbackBlossomServer>,
    relay_max_event_bytes: u64,
    stimulus_observations: Vec<crate::ScenarioStimulusObservation>,
    relay_control: RelayBackend,
    relay_url: String,
    // Further endpoints of the same relay process, advertised to every participant.
    extra_relay_urls: Vec<String>,
    // Participants whose runtime lives in this process so probes can overlap.
    in_process: BTreeSet<String>,
    participants: BTreeMap<String, Participant>,
    /// Ephemeral in-memory `nsec` secrets keyed by public `account_id_hex` for
    /// multi-device accounts, allowing additional sibling devices to sign in
    /// mid-scenario. Never logged or persisted outside participant homes.
    account_nsecs: BTreeMap<String, String>,
    scenario_groups: BTreeMap<String, GroupId>,
    active_scenario_group: Option<String>,
    accepted_publications: BTreeMap<String, BTreeSet<String>>,
    attributed_relay_publications: BTreeSet<String>,
    settlement_quiescence_ms: Option<u64>,
    maintenance_timing: Option<MaintenanceTiming>,
    /// Participants whose maintenance stays paused; see [`Self::hold_maintenance`].
    maintenance_held: BTreeSet<String>,
    catch_up_parallelism: usize,
    finished_ticks: watch::Sender<u64>,
}

enum GroupAction<'a> {
    Invite(&'a [String]),
    Remove(&'a [String]),
    Profile(Option<&'a str>, Option<&'a str>),
    Admins(&'a [String]),
    Send(&'a str),
    Leave,
}

/// The most participants whose post-join self-updates run on their own
/// real-time deadlines during a generated scenario. Self-updates that come due
/// together fork the group, and every participant then replays each branch. Real
/// devices do that side by side; here one machine does all of it, so in a
/// 50-member scenario the outcome depended on how fast that machine was.
/// `large_group_self_updates` covers the forks themselves.
const MAX_SELF_UPDATING_PARTICIPANTS: usize = 20;

impl AppRuntimeHarness {
    pub async fn new(clients: &[String]) -> Result<Self, SubjectError> {
        Self::new_with_execution(clients, false, Execution::default()).await
    }

    /// The harness for one generated scenario. Above
    /// [`MAX_SELF_UPDATING_PARTICIPANTS`] it holds maintenance: the scenario's
    /// own steps are then the only source of commits.
    pub async fn new_for_scenario(scenario: &ScenarioSpec) -> Result<Self, SubjectError> {
        let mut harness = Self::new(&scenario.clients).await?;
        if scenario.clients.len() > MAX_SELF_UPDATING_PARTICIPANTS {
            harness.hold_maintenance().await?;
        }
        Ok(harness)
    }

    /// Build the retained-history regression harness with the protocol-pinned
    /// settlement window even when the workspace enables test-policy overrides.
    pub async fn new_with_pinned_settlement(clients: &[String]) -> Result<Self, SubjectError> {
        Self::new_with_execution(clients, false, Execution::pinned()).await
    }

    /// Build a harness whose participants run own-leaf maintenance with every
    /// scheduling window set to zero, so a manual or post-join self-update
    /// publishes within a few explicit [`Self::run_due_maintenance`] sweeps.
    /// The protocol-pinned settlement window is kept. The override is honored
    /// only when this crate is built with `test-policy-overrides`; in any other
    /// build the runtimes keep production maintenance windows and report the
    /// ignored knob through tracing.
    pub async fn new_with_immediate_maintenance(clients: &[String]) -> Result<Self, SubjectError> {
        Self::new_with_execution(clients, false, Execution::immediate()).await
    }

    /// [`Self::new_with_immediate_maintenance`] with every client on
    /// `0x0001` alone, as a build from before #3973 runs, until
    /// [`Self::reopen_post_quantum`] turns the post-quantum suite on.
    pub async fn new_classical_with_immediate_maintenance(
        clients: &[String],
    ) -> Result<Self, SubjectError> {
        Self::new_with_execution(clients, true, Execution::immediate()).await
    }

    /// Build a harness with an explicit relay event-size ceiling and optional
    /// loopback Blossom server (for testing external ratchet-tree Welcomes and
    /// Blossom fault injection completely offline).
    pub async fn new_with_relay_event_limit(
        clients: &[String],
        relay_max_event_bytes: u64,
        enable_blossom: bool,
    ) -> Result<Self, SubjectError> {
        let execution = Execution {
            relay_max_event_bytes,
            enable_blossom,
            ..Execution::pinned()
        };
        Self::new_with_execution(clients, false, execution).await
    }

    /// The harness-owned loopback Blossom server, when enabled.
    pub fn blossom_server(&self) -> Option<&crate::blossom_server::LoopbackBlossomServer> {
        self.blossom_server.as_ref()
    }

    /// Base HTTP URL of the harness-owned loopback Blossom server, when enabled.
    pub fn blossom_url(&self) -> Option<&str> {
        self.blossom_server
            .as_ref()
            .map(crate::blossom_server::LoopbackBlossomServer::url)
    }

    /// Whether this build can honor maintenance timing overrides at all.
    pub const fn honors_maintenance_timing_override() -> bool {
        cfg!(feature = "test-policy-overrides")
    }

    /// Production-policy measurement layout: every participant uses both
    /// endpoints of the relay process (one retained store, so each holds all
    /// history), and `in_process` participants run in this process so
    /// [`Self::probe`] calls can overlap. Everyone else keeps a process.
    pub async fn new_with_relay_pair(
        clients: &[String],
        in_process: &[String],
    ) -> Result<Self, SubjectError> {
        let execution = Execution {
            relay_pair: true,
            in_process: in_process.iter().cloned().collect(),
            ..Execution::default()
        };
        Self::new_with_execution(clients, false, execution).await
    }

    /// Build a multi-device harness where multiple participant processes can
    /// share the same Nostr account while each owning an isolated SQLCipher
    /// root and device identity, at production settlement timing.
    pub async fn new_multi_device(specs: &[AppParticipantSpec]) -> Result<Self, SubjectError> {
        Self::new_multi_device_with_execution(specs, Execution::pinned(), true).await
    }

    /// Build a multi-device harness with zeroed maintenance scheduling windows
    /// (honored under `test-policy-overrides`) and protocol-pinned 1,000 ms
    /// settlement.
    pub async fn new_multi_device_with_immediate_maintenance(
        specs: &[AppParticipantSpec],
    ) -> Result<Self, SubjectError> {
        Self::new_multi_device_with_execution(specs, Execution::immediate(), true).await
    }

    async fn new_with_execution(
        clients: &[String],
        classical: bool,
        execution: Execution,
    ) -> Result<Self, SubjectError> {
        let specs = clients
            .iter()
            .map(|client| AppParticipantSpec {
                label: client.clone(),
                account: client.clone(),
                classical,
            })
            .collect::<Vec<_>>();
        Self::new_multi_device_with_execution(&specs, execution, false).await
    }

    async fn new_multi_device_with_execution(
        specs: &[AppParticipantSpec],
        execution: Execution,
        retain_account_secrets: bool,
    ) -> Result<Self, SubjectError> {
        let Execution {
            settlement_quiescence_ms,
            maintenance_timing,
            relay_max_event_bytes,
            enable_blossom,
            relay_pair,
            in_process,
        } = execution;
        // Opt-in scheduling experiment; ordinary acceptance keeps its serial order.
        let catch_up_parallelism = match std::env::var("MDK_APP_CATCH_UP_PARALLELISM") {
            Ok(value) => value.parse::<usize>().ok().filter(|n| (1..=8).contains(n)),
            Err(std::env::VarError::NotPresent) => Some(1),
            Err(_) => None,
        }
        .ok_or_else(|| {
            SubjectError::new(
                "invalid_catch_up_parallelism",
                "expected an integer from 1 to 8",
            )
        })?;
        let blossom_server = if enable_blossom {
            Some(
                crate::blossom_server::LoopbackBlossomServer::start()
                    .await
                    .map_err(environment_error)?,
            )
        } else {
            None
        };
        let blossom_endpoints: Vec<String> = blossom_server
            .as_ref()
            .map(|server| server.url().to_owned())
            .into_iter()
            .collect();
        let (relay_control, relay_fault_proxy, relay_url) = RelayBackend::start().await?;
        let mut relay_urls = if relay_pair {
            relay_control.relay_urls().await?
        } else {
            vec![relay_url.clone()]
        };
        let mut accounts = BTreeSet::new();
        let has_multi_device =
            retain_account_secrets || specs.iter().any(|spec| !accounts.insert(&spec.account));
        let mut logical_nsecs = BTreeMap::new();
        if has_multi_device {
            for spec in specs {
                if logical_nsecs.contains_key(&spec.account) {
                    continue;
                }
                let nsec = NostrKeys::generate()
                    .secret_key()
                    .to_bech32()
                    .map_err(environment_error)?;
                logical_nsecs.insert(spec.account.clone(), nsec);
            }
        }
        let mut participants = BTreeMap::new();
        let mut account_nsecs = BTreeMap::new();
        for spec in specs {
            if participants.contains_key(&spec.label) {
                return Err(SubjectError::new(
                    "duplicate_participant",
                    format!("duplicate participant label {}", spec.label),
                ));
            }
            let root = participant_root()?;
            let seat = Seat::new(in_process.contains(&spec.label));
            let initial_suites = if spec.classical {
                ClientSuites::Classical
            } else {
                ClientSuites::Shipped
            };
            let import_nsec = logical_nsecs.get(&spec.account).cloned();
            let (app, runtime, events, account_id) = make_participant(
                root.path(),
                &relay_urls,
                relay_max_event_bytes,
                &blossom_endpoints,
                settlement_quiescence_ms,
                maintenance_timing,
                initial_suites,
                seat,
                true,
                import_nsec.clone(),
            )
            .await
            .map_err(app_error)?;
            if let Some(nsec) = import_nsec {
                account_nsecs.entry(account_id.clone()).or_insert(nsec);
            }
            participants.insert(
                spec.label.clone(),
                Participant::online(root, app, runtime, events, account_id, initial_suites),
            );
        }
        Ok(Self {
            relay_fault_proxy,
            blossom_server,
            relay_max_event_bytes,
            stimulus_observations: Vec::new(),
            relay_control,
            extra_relay_urls: relay_urls.split_off(1),
            relay_url,
            in_process,
            participants,
            account_nsecs,
            scenario_groups: BTreeMap::new(),
            active_scenario_group: None,
            accepted_publications: BTreeMap::new(),
            attributed_relay_publications: BTreeSet::new(),
            settlement_quiescence_ms,
            maintenance_timing,
            maintenance_held: BTreeSet::new(),
            catch_up_parallelism,
            finished_ticks: watch::Sender::new(0),
        })
    }

    /// Spawn a fresh sibling device process signed into the same Nostr account
    /// as `existing_participant` (requires a multi-device harness so the
    /// account's ephemeral test secret is retained in memory).
    pub async fn spawn_sibling_device(
        &mut self,
        label: &str,
        existing_participant: &str,
        classical: bool,
    ) -> Result<(), SubjectError> {
        if self.participants.contains_key(label) {
            return Err(SubjectError::new(
                "duplicate_participant",
                format!("duplicate participant label {label}"),
            ));
        }
        let account_id = self.participant(existing_participant)?.account_id.clone();
        let nsec = self
            .account_nsecs
            .get(&account_id)
            .cloned()
            .ok_or_else(|| {
                SubjectError::new(
                    "missing_account_secret",
                    "spawning a sibling device requires a multi-device harness",
                )
            })?;
        let relay_urls = self.relay_urls();
        let blossom_endpoints = self.blossom_endpoints();
        let root = participant_root()?;
        let in_process = self.in_process.contains(label);
        let suites = if classical {
            ClientSuites::Classical
        } else {
            ClientSuites::Shipped
        };
        let (app, runtime, events, imported_account_id) = make_participant(
            root.path(),
            &relay_urls,
            self.relay_max_event_bytes,
            &blossom_endpoints,
            self.settlement_quiescence_ms,
            self.maintenance_timing,
            suites,
            Seat::new(in_process),
            true,
            Some(nsec),
        )
        .await
        .map_err(app_error)?;
        if imported_account_id != account_id {
            return Err(environment_error(
                "sibling device imported a different account identity",
            ));
        }
        self.participants.insert(
            label.to_owned(),
            Participant::online(root, app, runtime, events, account_id, suites),
        );
        Ok(())
    }

    /// Register a group id created via [`AppRuntimeProbe::create_group`] under a
    /// scenario group label and select it as active.
    pub fn register_scenario_group(&mut self, label: &str, group_id: GroupId) {
        self.scenario_groups.insert(label.to_owned(), group_id);
        self.active_scenario_group = Some(label.to_owned());
    }

    /// All currently registered participant labels.
    pub fn participant_labels(&self) -> Vec<String> {
        self.participants.keys().cloned().collect()
    }

    /// Complete the real device-pairing code exchange between `existing` and
    /// `new_device`, asserting identical 7-emoji comparison codes and waiting
    /// until both devices list each other in their trusted `linked_devices`.
    pub async fn link_devices(
        &mut self,
        existing: &str,
        new_device: &str,
        label: &str,
        budget: Duration,
    ) -> Result<(), SubjectError> {
        let pair = vec![existing.to_owned(), new_device.to_owned()];
        let deadline = tokio::time::Instant::now() + budget;
        self.probe(new_device)?.start_device_link().await?;
        let (prompt_id, existing_code) = loop {
            self.catch_up(&pair).await?;
            let existing_snap = self.probe(existing)?.device_link_snapshot().await?;
            let new_snap = self.probe(new_device)?.device_link_snapshot().await?;
            let comparing_prompt = existing_snap
                .prompts
                .iter()
                .find(|prompt| prompt.state == "comparing" && prompt.code.is_some());
            if let (Some(prompt), Some(new_code)) =
                (comparing_prompt, new_snap.new_device_code.as_ref())
                && new_snap.new_device_state.as_deref() == Some("comparing")
            {
                let prompt_code = prompt.code.as_ref().expect("checked is_some");
                if prompt_code != new_code || prompt_code.len() != 7 {
                    return Err(SubjectError::new(
                        "device_link_code_mismatch",
                        "pairing comparison codes did not match across devices",
                    ));
                }
                break (prompt.prompt_id.clone(), prompt_code.clone());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SubjectError::new(
                    "device_link_compare_timeout",
                    "devices did not reach Comparing state before deadline",
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(existing_code.len(), 7);
        self.probe(existing)?
            .link_device(&prompt_id, label, true, true)
            .await?;
        self.probe(new_device)?.confirm_device_link_match().await?;

        let new_slot = self
            .probe(new_device)?
            .device_security_status()
            .await?
            .key_package_slots
            .first()
            .and_then(|slot| slot.slot_id_hex.clone())
            .ok_or_else(|| {
                SubjectError::new("missing_primary_slot", "new device has no primary slot")
            })?;
        let existing_slot = self
            .probe(existing)?
            .device_security_status()
            .await?
            .key_package_slots
            .first()
            .and_then(|slot| slot.slot_id_hex.clone())
            .ok_or_else(|| {
                SubjectError::new(
                    "missing_primary_slot",
                    "existing device has no primary slot",
                )
            })?;

        loop {
            self.catch_up(&pair).await?;
            self.run_due_maintenance(&pair).await?;
            self.catch_up(&pair).await?;
            let existing_devices = self.probe(existing)?.linked_devices().await?;
            let new_devices = self.probe(new_device)?.linked_devices().await?;
            let existing_has_new = existing_devices
                .iter()
                .any(|d| d.slot_id_hex == new_slot && d.status == "active");
            let new_has_existing = new_devices
                .iter()
                .any(|d| d.slot_id_hex == existing_slot && d.status == "active");
            let existing_prompt_linked = self
                .probe(existing)?
                .device_link_snapshot()
                .await?
                .prompts
                .iter()
                .any(|p| p.prompt_id == prompt_id && p.state == "linked");
            if existing_has_new && new_has_existing && existing_prompt_linked {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SubjectError::new(
                    "device_link_settle_timeout",
                    "linked devices did not settle in trusted device group before deadline",
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn relay_publication_cursor(&self) -> Result<usize, SubjectError> {
        self.relay_control.publication_cursor().await
    }

    /// Number of events the shared relay has admitted so far. A scenario can
    /// difference two readings to prove that a command reached the relay at
    /// all, independently of any participant's projection.
    pub async fn relay_admitted_events(&self) -> Result<usize, SubjectError> {
        self.relay_publication_cursor().await
    }

    /// Number of `Kind::MlsGroupMessage` (kind 445) events the shared relay has
    /// admitted so far, optionally filtered to a specific `#h` Nostr routing id.
    pub async fn relay_admitted_mls_messages(
        &self,
        nostr_group_id_hex: Option<&str>,
    ) -> Result<usize, SubjectError> {
        let events = self.relay_control.diagnostic_publications().await?;
        Ok(events
            .iter()
            .filter(|event| event.kind == nostr::prelude::Kind::MlsGroupMessage)
            .filter(|event| match nostr_group_id_hex {
                None => true,
                Some(route) => event.tags.iter().any(|tag| {
                    let slice = tag.as_slice();
                    slice.first().map(String::as_str) == Some("h")
                        && slice.get(1).map(String::as_str) == Some(route)
                }),
            })
            .count())
    }

    /// Pause every participant's maintenance until [`Self::release_maintenance`]
    /// names it, reopens included.
    pub async fn hold_maintenance(&mut self) -> Result<(), SubjectError> {
        self.set_all_maintenance_paused(true).await?;
        self.maintenance_held = self.participants.keys().cloned().collect();
        Ok(())
    }

    /// Let held participants run their maintenance again.
    pub async fn release_maintenance(&mut self, clients: &[String]) -> Result<(), SubjectError> {
        for client in clients {
            let participant = self.participant(client)?;
            let resumed = participant
                .runtime()?
                .resume_maintenance(&participant.account_id);
            resumed.await.map_err(app_error)?;
            self.maintenance_held.remove(client);
        }
        Ok(())
    }

    async fn set_all_maintenance_paused(&self, paused: bool) -> Result<(), SubjectError> {
        let online = self
            .participants
            .iter()
            .filter(|(label, p)| {
                p.online && p.runtime.is_some() && !self.maintenance_held.contains(*label)
            })
            .map(|(_, participant)| participant);
        let mut changed = Vec::new();
        let mut first_resume_error = None;
        for participant in online {
            let runtime = participant.runtime()?;
            let result = if paused {
                runtime.pause_maintenance(&participant.account_id).await
            } else {
                runtime.resume_maintenance(&participant.account_id).await
            };
            match result {
                Ok(()) => changed.push(participant),
                Err(error) if paused => {
                    for changed_participant in changed.iter().rev() {
                        let _ = changed_participant
                            .runtime()?
                            .resume_maintenance(&changed_participant.account_id)
                            .await;
                    }
                    return Err(app_error(error));
                }
                Err(error) => {
                    first_resume_error.get_or_insert_with(|| app_error(error));
                }
            }
        }
        first_resume_error.map_or(Ok(()), Err)
    }

    async fn record_relay_action_events(
        &mut self,
        action_id: &str,
        actor: &str,
        before: usize,
        include_welcomes: bool,
        expected_publications: usize,
        expected_event_ids: &[String],
    ) -> Result<(), SubjectError> {
        self.participant(actor)?;
        // Maintenance and queued work can publish alongside a serial scenario
        // command. Complete public transport identities distinguish that work
        // from the action without relying on ephemeral kind-445 outer authors.
        let expectation = RelayActionExpectation {
            include_welcomes,
            expected_publications,
            expected_event_ids,
            timeout: RELAY_ACTION_PUBLICATION_TIMEOUT,
        };
        if expected_event_ids.len() == expected_publications {
            self.relay_control
                .wait_for_exact_action_events(action_id, before, expectation)
                .await
        } else {
            self.relay_control
                .wait_for_action_events(action_id, before, expectation)
                .await
        }
    }

    async fn record_exact_ids_and_welcomes_action_events(
        &mut self,
        action_id: &str,
        before: usize,
        expected_welcomes: usize,
        expected_event_ids: &[String],
    ) -> Result<(), SubjectError> {
        let expected_ids = expected_event_ids.iter().cloned().collect::<BTreeSet<_>>();
        let deadline = tokio::time::Instant::now() + RELAY_ACTION_PUBLICATION_TIMEOUT;
        loop {
            // Snapshot `include_welcomes = true` before `false`: the relay
            // publication log is append-only, so any MlsGroupMessage present
            // in the first read is also present in the second, making the set
            // difference strictly GiftWrap Welcomes.
            let with_welcomes = self
                .relay_control
                .action_publication_ids(before, true)
                .await?;
            let without_welcomes = self
                .relay_control
                .action_publication_ids(before, false)
                .await?;
            let non_welcomes: BTreeSet<&str> =
                without_welcomes.iter().map(String::as_str).collect();
            let all_admitted: BTreeSet<String> = with_welcomes
                .iter()
                .chain(without_welcomes.iter())
                .filter(|id| !self.attributed_relay_publications.contains(*id))
                .cloned()
                .collect();
            let admitted_welcomes: BTreeSet<String> = with_welcomes
                .into_iter()
                .filter(|id| {
                    !non_welcomes.contains(id.as_str())
                        && !self.attributed_relay_publications.contains(id)
                })
                .collect();
            if admitted_welcomes.len() > expected_welcomes {
                return Err(SubjectError::classified(
                    SubjectFailureCategory::Environment,
                    "relay_action_publication_count_mismatch",
                    "the process action published more retained relay Welcomes than expected",
                ));
            }
            if admitted_welcomes.len() == expected_welcomes && expected_ids.is_subset(&all_admitted)
            {
                let mut attributed = expected_ids;
                attributed.extend(admitted_welcomes);
                self.relay_control
                    .record_action_publication_ids(action_id, before, true, &attributed)
                    .await?;
                self.attributed_relay_publications.extend(attributed);
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SubjectError::classified(
                    SubjectFailureCategory::Environment,
                    "relay_action_publication_timeout",
                    "the action's expected retained relay publications were not admitted before the deadline",
                ));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn set_shared_relay_event_presence(
        &mut self,
        relay: &str,
        selector: &crate::ScenarioMessageSelectorV2,
        clients: &[String],
        visible: bool,
    ) -> Result<(), SubjectError> {
        if !owns_relay(relay) {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "unknown_relay",
                "the app-runtime adapter owns relay:shared and its relay:default alias",
            ));
        }
        if clients
            .iter()
            .any(|client| !self.participants.contains_key(client))
        {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "unknown_relay_removal_client",
                "every named relay-removal client must belong to the harness",
            ));
        }
        if !visible
            && self
                .participants
                .values()
                .any(|participant| participant.online)
        {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "relay_removal_requires_all_participants_offline",
                "an event can be hidden from the shared relay only while every harness participant is offline",
            ));
        }
        self.relay_control
            .set_action_event_visibility(selector, visible)
            .await
    }

    pub fn participant_roots(&self) -> BTreeMap<String, PathBuf> {
        self.participants
            .iter()
            .map(|(label, participant)| (label.clone(), participant.root().to_path_buf()))
            .collect()
    }

    /// Public, aggregate runtime telemetry without querying a busy account worker.
    pub fn performance_snapshots(
        &self,
    ) -> Result<BTreeMap<String, marmot_app::AppPerformanceSnapshot>, SubjectError> {
        self.participants
            .iter()
            .filter_map(|(label, p)| {
                p.runtime.as_ref().map(|r| {
                    r.app_performance_snapshot()
                        .map(|s| (label.clone(), s))
                        .map_err(app_error)
                })
            })
            .collect()
    }

    /// Public test layout receipt. PIDs are local diagnostics, not protocol identities.
    pub fn process_layout(&self) -> serde_json::Value {
        let participants = self
            .participants
            .iter()
            .map(|(label, p)| {
                let pid = match &p.app {
                    ParticipantApp::Remote(c) => Some(c.pid()),
                    ParticipantApp::Local(_) => None,
                };
                (label.clone(), pid)
            })
            .collect::<BTreeMap<_, _>>();
        serde_json::json!({"schema_version":"1","execution":"participant_processes","coordinator_pid":std::process::id(),"relay_pid":self.relay_control.pid(),"participants":participants,"worker_threads_per_participant":Some(4),"catch_up_parallelism":self.catch_up_parallelism,"relay_endpoints":1 + self.extra_relay_urls.len(),"in_process_participants":self.in_process})
    }

    fn relay_urls(&self) -> Vec<String> {
        std::iter::once(self.relay_url.clone())
            .chain(self.extra_relay_urls.iter().cloned())
            .collect()
    }

    /// Cloneable public-API handle for timing one participant's commands
    /// alongside the scenario driver. Take a new probe after [`Self::reopen`].
    pub fn probe(&self, client: &str) -> Result<AppRuntimeProbe, SubjectError> {
        let participant = self.participant(client)?;
        Ok(AppRuntimeProbe {
            app: participant.app.clone(),
            runtime: participant.runtime()?.clone(),
            account_id: participant.account_id.clone(),
        })
    }

    pub fn scenario_group_id(&self, label: &str) -> Result<GroupId, SubjectError> {
        self.scenario_groups.get(label).cloned().ok_or_else(|| {
            SubjectError::new("unknown_scenario_group", "scenario group was not created")
        })
    }

    /// Per-endpoint wire traffic of connections from `since[i]` onward, with
    /// the next connection index and, when `events`, per-event deliveries.
    pub async fn relay_traffic(
        &self,
        since: &[u64],
        events: bool,
    ) -> Result<Vec<RelayTrafficV1>, SubjectError> {
        self.relay_control.traffic(since, events).await
    }

    fn client_inboxes(
        &self,
        client: &str,
    ) -> Result<impl Fn(&BTreeSet<String>) -> bool + '_, SubjectError> {
        let own = self.account_identity(client)?;
        let others = self
            .participants
            .iter()
            .filter(|(label, participant)| {
                label.as_str() != client && participant.account_id.as_str() != own
            })
            .map(|(_, participant)| participant.account_id.as_str())
            .collect::<BTreeSet<_>>();
        Ok(move |inboxes: &BTreeSet<String>| {
            inboxes.contains(own) && inboxes.iter().all(|inbox| !others.contains(inbox.as_str()))
        })
    }

    /// Each endpoint's history requests over `client`'s own connections, from
    /// connection `since[i]` on: those whose `REQ`s named `client`'s inbox
    /// and no other participant's.
    pub async fn client_history_requests(
        &self,
        client: &str,
        since: &[u64],
    ) -> Result<Vec<Vec<HistoryRequestV1>>, SubjectError> {
        let theirs = self.client_inboxes(client)?;
        let traffic = self.relay_traffic(since, true).await?;
        let owned = traffic.into_iter().map(|relay| {
            let connections = relay.connection_inboxes;
            let requests = relay.history_requests.into_iter();
            let owned = requests
                .filter(|request| connections.get(&request.connection).is_some_and(&theirs));
            owned.collect::<Vec<_>>()
        });
        Ok(owned.collect())
    }

    /// Each endpoint's wire cost over `client`'s own connections, from
    /// connection `since[i]` on, summed: those whose `REQ`s named `client`'s
    /// inbox and no other participant's, as in
    /// [`Self::client_history_requests`].
    pub async fn client_traffic(
        &self,
        client: &str,
        since: &[u64],
    ) -> Result<Vec<ConnectionTrafficV1>, SubjectError> {
        let theirs = self.client_inboxes(client)?;
        let traffic = self.relay_traffic(since, true).await?;
        let owned = traffic.into_iter().map(|relay| {
            let mut total = ConnectionTrafficV1::default();
            for (connection, traffic) in relay.connection_traffic {
                if !relay
                    .connection_inboxes
                    .get(&connection)
                    .is_some_and(&theirs)
                {
                    continue;
                }
                total.upstream_bytes += traffic.upstream_bytes;
                total.downstream_bytes += traffic.downstream_bytes;
                for (path, frames) in traffic.event_frames {
                    *total.event_frames.entry(path).or_default() += frames;
                }
                for (path, bytes) in traffic.event_bytes {
                    *total.event_bytes.entry(path).or_default() += bytes;
                }
            }
            total
        });
        Ok(owned.collect())
    }

    /// Withhold history requests (a `REQ` with an `until`, or a `NEG-OPEN`)
    /// from relay endpoint `endpoint`, or forward them again. Live
    /// subscriptions and publications keep flowing, so the endpoint looks
    /// connected and healthy but never answers history.
    pub async fn stall_relay_history(
        &self,
        endpoint: usize,
        stalled: bool,
    ) -> Result<(), SubjectError> {
        self.relay_fault_proxy
            .stall_history(endpoint, stalled)
            .await
    }

    /// Replace relay endpoint `endpoint`'s NIP-11 document, or serve none.
    /// Every endpoint starts with [`PRODUCTION_RELAY_INFORMATION`].
    pub async fn set_relay_information(
        &self,
        endpoint: usize,
        document: Option<&str>,
    ) -> Result<(), SubjectError> {
        self.relay_fault_proxy
            .set_information(endpoint, document.map(str::to_owned))
            .await
    }

    /// Admitted relay event ids and kinds, in admission order.
    pub async fn relay_publication_ids(&self) -> Result<Vec<(String, u16)>, SubjectError> {
        self.relay_control.publication_ids().await
    }

    pub async fn catch_up(&mut self, clients: &[String]) -> Result<(), SubjectError> {
        if self.catch_up_parallelism > 1 && clients.len() > 1 {
            return self.catch_up_parallel(clients).await;
        }
        let progress = std::env::var_os("MDK_SCENARIO_PROGRESS").is_some();
        for (index, label) in clients.iter().enumerate() {
            let participant = self.participant_mut(label)?;
            if !participant.online {
                continue;
            }
            participant.catch_up_attempts = participant.catch_up_attempts.saturating_add(1);
            let started = std::time::Instant::now();
            if progress {
                tracing::debug!(target: "cgka_conformance_simulator::progress", method = "catch_up", participant_index = index, "app catch-up started");
            }
            let result = participant.runtime()?.catch_up_accounts().await;
            if progress {
                tracing::debug!(
                    target: "cgka_conformance_simulator::progress",
                    method = "catch_up",
                    participant_index = index,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    success = result.is_ok(),
                    "app catch-up finished"
                );
            }
            if let Err(error) = result {
                record_failure(participant, &error);
                return Err(app_error(error));
            }
        }
        self.refresh_cached_members(clients, false).await
    }

    async fn catch_up_parallel(&mut self, clients: &[String]) -> Result<(), SubjectError> {
        let mut seen = BTreeSet::new();
        for label in clients {
            self.participant(label)?;
            if !seen.insert(label) {
                return Err(SubjectError::new(
                    "duplicate_catch_up_participant",
                    "parallel catch-up requires distinct participants",
                ));
            }
        }
        for batch in clients.chunks(self.catch_up_parallelism) {
            let mut tasks = tokio::task::JoinSet::new();
            for (index, label) in batch.iter().enumerate() {
                let participant = self.participant_mut(label)?;
                if participant.online {
                    let runtime = participant.runtime()?.clone();
                    participant.catch_up_attempts = participant.catch_up_attempts.saturating_add(1);
                    tasks.spawn(async move { (index, runtime.catch_up_accounts().await) });
                }
            }
            // Await every started call before returning an ordinary app failure.
            // Report the first failure in input order, regardless of completion order.
            let mut results = BTreeMap::new();
            while let Some(result) = tasks.join_next().await {
                let (index, result) = result.map_err(|_| {
                    SubjectError::new("catch_up_task_failed", "parallel catch-up task failed")
                })?;
                results.insert(index, result);
            }
            let mut first_failure = None;
            for (index, result) in results {
                if let Err(error) = result {
                    record_failure(self.participant_mut(&batch[index])?, &error);
                    first_failure.get_or_insert_with(|| app_error(error));
                }
            }
            if let Some(error) = first_failure {
                return Err(error);
            }
        }
        self.refresh_cached_members(clients, false).await
    }

    /// Execute repair and retain unproven coverage in local diagnostics. Success
    /// here means the scenario may evaluate its independent public-state oracle;
    /// it does not certify transport history. Other incomplete reasons fail.
    /// The repaired history then gets one settlement window before anything
    /// observes it; see [`full_history_settlement_window`].
    pub async fn repair_full_history(&mut self, clients: &[String]) -> Result<(), SubjectError> {
        let mut repaired = false;
        for label in clients {
            let participant = self.participant_mut(label)?;
            if !participant.online {
                continue;
            }
            repaired = true;
            participant.catch_up_attempts = participant.catch_up_attempts.saturating_add(1);
            let account_id = participant.account_id.clone();
            match participant
                .runtime()?
                .repair_full_history(&account_id)
                .await
            {
                Ok(process_backend::HistoryRepairOutcome::Complete) => {}
                Ok(process_backend::HistoryRepairOutcome::CoverageUnproven) => {
                    participant.history_repairs_without_coverage = participant
                        .history_repairs_without_coverage
                        .saturating_add(1);
                }
                Err(error) => {
                    record_failure(participant, &error);
                    return Err(app_error(error));
                }
            }
        }
        if repaired {
            tokio::time::sleep(full_history_settlement_window(
                self.settlement_quiescence_ms,
            ))
            .await;
        }
        self.refresh_cached_members(clients, false).await
    }

    pub async fn set_online(&mut self, client: &str, online: bool) -> Result<(), SubjectError> {
        if online {
            self.reopen(client).await
        } else {
            if !self.participant(client)?.online {
                return Ok(());
            }
            let mut offline_observation = if self.active_scenario_group.is_some() {
                match self.layered_observation(client) {
                    Ok(observation) => Some(observation),
                    Err(error) if error.code == "unknown_group" => None,
                    Err(error) => return Err(error),
                }
            } else {
                None
            };
            if let Some(observation) = offline_observation.as_mut() {
                observation.local.online = false;
            }
            let participant = self.participant_mut(client)?;
            if let Some(runtime) = participant.runtime.take() {
                runtime.shutdown_and_close().await.map_err(app_error)?;
            }
            participant.events = None;
            participant.online = false;
            participant.offline_observation = offline_observation;
            Ok(())
        }
    }

    /// Public account identity, for reproducible ordering of concurrent authors.
    pub fn account_identity(&self, client: &str) -> Result<&str, SubjectError> {
        Ok(&self.participant(client)?.account_id)
    }

    /// Superseded-change notices `client`'s runtime published for the active
    /// scenario group, oldest first, as of the latest observation or catch-up.
    pub fn superseded_group_changes(
        &self,
        client: &str,
    ) -> Result<Vec<SupersededGroupChange>, SubjectError> {
        let group_id = self.active_group()?;
        Ok(self
            .participant(client)?
            .superseded_group_changes
            .iter()
            .filter(|(group, _)| *group == group_id)
            .map(|(_, change)| *change)
            .collect())
    }

    /// Read the supported app recovery snapshot for the active scenario group.
    pub async fn group_recovery_status(
        &self,
        client: &str,
    ) -> Result<marmot_app::GroupRecoveryStatus, SubjectError> {
        let participant = self.participant(client)?;
        participant
            .runtime()?
            .group_recovery_status(&participant.account_id, &self.active_group()?)
            .await
            .map_err(app_error)
    }

    /// Models the recipient's explicit acceptance of one reviewed offer.
    pub async fn confirm_group_rejoin(
        &self,
        client: &str,
        offer: &marmot_app::GroupRejoinInvitation,
    ) -> Result<(), SubjectError> {
        let participant = self.participant(client)?;
        let id = cgka_traits::MessageId::new(
            hex::decode(&offer.welcome_id_hex).map_err(|error| app_error(error.into()))?,
        );
        let token =
            hex::decode(&offer.local_state_token).map_err(|error| app_error(error.into()))?;
        // A busy response guarantees the decision did not start. Reuse the
        // exact consent token; never refresh it silently after a branch change.
        for _ in 0..500 {
            match participant
                .runtime()?
                .confirm_group_rejoin(&participant.account_id, &id, &token)
                .await
            {
                Ok(_) => return Ok(()),
                Err(AppError::AccountWorkerBusy) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => return Err(app_error(error)),
            }
        }
        Err(app_error(AppError::AccountWorkerBusy))
    }

    /// Reopen `client` configured for the post-quantum suite `0x0020` beside
    /// `0x0001`, the #3973 rollout gate on, with the automatic `ReInit`
    /// upgrade on for `tiers` (mdk#3976). Later reopens keep both. A fresh
    /// runtime reads every group's upgrade readiness on its first
    /// maintenance pass.
    pub async fn reopen_post_quantum(
        &mut self,
        client: &str,
        tiers: ReInitAutoUpgradeTiers,
    ) -> Result<(), SubjectError> {
        self.participant_mut(client)?.suites = ClientSuites::PostQuantum(tiers);
        self.reopen(client).await
    }

    /// Like [`Self::run_due_maintenance`], with every named participant's
    /// pass released at the same instant, so work that comes due on several
    /// devices at once is sent by each before any reads the others'.
    pub async fn run_due_maintenance_together(
        &mut self,
        clients: &[String],
    ) -> Result<(), SubjectError> {
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(clients.len()));
        let mut passes = tokio::task::JoinSet::new();
        for label in clients {
            let participant = self.participant(label)?;
            let (runtime, account_id) = (
                participant.runtime()?.clone(),
                participant.account_id.clone(),
            );
            let (barrier, label) = (barrier.clone(), label.clone());
            passes.spawn(async move {
                barrier.wait().await;
                (label, runtime.run_due_maintenance(&account_id).await)
            });
        }
        let mut first_error = None;
        while let Some(joined) = passes.join_next().await {
            let (label, result) = joined.map_err(environment_error)?;
            if let Err(error) = result {
                record_failure(self.participant_mut(&label)?, &error);
                first_error.get_or_insert(app_error(error));
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        self.refresh_cached_members(clients, false).await
    }

    fn blossom_endpoints(&self) -> Vec<String> {
        self.blossom_url().map(str::to_owned).into_iter().collect()
    }

    pub async fn reopen(&mut self, client: &str) -> Result<(), SubjectError> {
        let relay_urls = self.relay_urls();
        let relay_max_event_bytes = self.relay_max_event_bytes;
        let blossom_endpoints = self.blossom_endpoints();
        let settlement_quiescence_ms = self.settlement_quiescence_ms;
        let maintenance_timing = self.maintenance_timing;
        let in_process = self.in_process.contains(client);
        let seat = Seat::new(in_process);
        let participant = self.participant_mut(client)?;
        if participant.online
            && let Some(runtime) = participant.runtime.take()
        {
            runtime.shutdown_and_close().await.map_err(app_error)?;
        }
        let (app, runtime, events, account_id) = make_participant(
            participant.root(),
            &relay_urls,
            relay_max_event_bytes,
            &blossom_endpoints,
            settlement_quiescence_ms,
            maintenance_timing,
            participant.suites,
            seat,
            false,
            None,
        )
        .await
        .map_err(app_error)?;
        if account_id != participant.account_id {
            return Err(environment_error(
                "participant identity changed after reopen",
            ));
        }
        participant.app = app;
        participant.events = events;
        participant.runtime = Some(runtime);
        participant.online = true;
        participant.reopen_count = participant.reopen_count.saturating_add(1);
        participant.offline_observation = None;
        if self.maintenance_held.contains(client) {
            let participant = self.participant(client)?;
            let paused = participant
                .runtime()?
                .pause_maintenance(&participant.account_id);
            paused.await.map_err(app_error)?;
        }
        Ok(())
    }

    pub async fn observations(
        &mut self,
        clients: &[String],
    ) -> Result<Vec<AppRuntimeObservationV1>, SubjectError> {
        self.refresh_cached_members(clients, true).await?;
        clients
            .iter()
            .map(|client| self.layered_observation(client))
            .collect()
    }

    /// Counts the ticks that finished without an error. A running wait borrows
    /// the harness, so a journey takes this first when it has to act between
    /// two of the wait's ticks.
    pub fn finished_ticks(&self) -> watch::Receiver<u64> {
        self.finished_ticks.subscribe()
    }

    /// Tick until every named participant is a member of the active group with
    /// no invite left to accept. The relay holding a Welcome does not mean its
    /// recipient has processed it, so a single [`ConvergenceSubject::tick`]
    /// can run before there is an invite to accept.
    pub async fn await_invites_accepted(
        &mut self,
        clients: &[String],
        max_wait: Duration,
    ) -> Result<(), SubjectError> {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            self.tick(clients).await?;
            let accepted = clients
                .iter()
                .map(|client| self.invite_accepted(client))
                .collect::<Result<Vec<_>, _>>()?;
            if accepted.into_iter().all(|accepted| accepted) {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SubjectError::classified(
                    SubjectFailureCategory::Resource,
                    "app_runtime_invite_timeout",
                    "a participant did not join the active group before the deadline",
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Drive public catch-up/timer work until all named participants expose
    /// one shared protocol commitment and no pending projection throughout
    /// the configured settlement window. This observes public stability, not
    /// engine-private quiescence; journeys must still assert their end state.
    pub async fn await_observable_settlement(
        &mut self,
        clients: &[String],
        max_wait: Duration,
    ) -> Result<Vec<AppRuntimeObservationV1>, SubjectError> {
        let deadline = tokio::time::Instant::now() + max_wait;
        let mut previous_commitments: Option<Vec<String>> = None;
        let mut stable_since = tokio::time::Instant::now();
        let quiet_window = Duration::from_millis(
            self.settlement_quiescence_ms
                .unwrap_or(cgka_engine::canonicalization::V1_SETTLEMENT_QUIESCENCE_MS),
        );
        loop {
            self.catch_up(clients).await?;
            let observations = self.observations(clients).await?;
            let commitments = observations
                .iter()
                .map(|observation| observation.protocol.state_commitment_sha256.clone())
                .collect::<Vec<_>>();
            let shared = commitments
                .first()
                .is_some_and(|first| commitments.iter().all(|item| item == first));
            let projections_settled = observations
                .iter()
                .all(|observation| !observation.application.pending_confirmation);
            // Fast catch-up can return twice before the protocol settlement
            // timer fires. Require unchanged public state for its full window.
            if !shared
                || !projections_settled
                || previous_commitments.as_ref() != Some(&commitments)
            {
                stable_since = tokio::time::Instant::now();
            } else if stable_since.elapsed() >= quiet_window {
                return Ok(observations);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SubjectError::classified(
                    SubjectFailureCategory::Resource,
                    "app_runtime_settlement_timeout",
                    "public app projections did not reach a stable shared commitment before the deadline",
                ));
            }
            previous_commitments = Some(commitments);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn shutdown(&mut self) -> Result<(), SubjectError> {
        let mut failures = Vec::new();
        let progress = std::env::var_os("MDK_SCENARIO_PROGRESS").is_some();
        for (index, participant) in self.participants.values_mut().enumerate() {
            if let Some(runtime) = participant.runtime.take() {
                let started = std::time::Instant::now();
                if progress {
                    tracing::debug!(target: "cgka_conformance_simulator::progress", method = "shutdown", participant_index = index, "app shutdown started");
                }
                if let Err(error) = runtime.shutdown_and_close().await {
                    failures.push(app_error(error));
                }
                if progress {
                    tracing::debug!(
                        target: "cgka_conformance_simulator::progress",
                        method = "shutdown",
                        participant_index = index,
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        "app shutdown finished"
                    );
                }
            }
            participant.online = false;
        }
        if let Err(error) = self.relay_control.shutdown().await {
            failures.push(error);
        }
        failures.into_iter().next().map_or(Ok(()), Err)
    }

    /// Preserve stopped synthetic fixtures for private diagnosis. Consumes the
    /// harness, closes remaining app handles, and disables TempDir deletion.
    /// The manifest and relay events are sensitive replay material, not a
    /// shareable scenario or an oracle. Call only after successful shutdown.
    pub async fn retain_stopped_diagnostic_fixture(
        self,
        destination: &Path,
    ) -> Result<(), SubjectError> {
        if self
            .participants
            .values()
            .any(|participant| participant.runtime.is_some())
        {
            return Err(environment_error("diagnostic fixture must be stopped"));
        }
        if destination.exists() {
            return Err(environment_error("diagnostic fixture already exists"));
        }
        fs_private::create_dir_all_private(destination).map_err(environment_error)?;
        let publications = self.relay_control.diagnostic_publications().await?;
        let mut roots = BTreeMap::new();
        for (label, participant) in self.participants {
            let Participant {
                root,
                app,
                runtime,
                events,
                ..
            } = participant;
            drop(events);
            drop(runtime);
            drop(app);
            roots.insert(label, root.keep());
        }
        let manifest = serde_json::json!({
            "schema_version": "1",
            "sensitive": true,
            "roots": roots,
            "relay_url": self.relay_url,
            "scenario_groups": self.scenario_groups,
            "active_scenario_group": self.active_scenario_group,
        });
        fs_private::write_private(
            &destination.join("manifest.json"),
            &serde_json::to_vec_pretty(&manifest).map_err(environment_error)?,
        )
        .map_err(environment_error)?;
        fs_private::write_private(
            &destination.join("relay-publications.json"),
            &serde_json::to_vec(&publications).map_err(environment_error)?,
        )
        .map_err(environment_error)?;
        Ok(())
    }

    /// Advance every named online participant's durable maintenance state once
    /// through the public runtime, publishing work whose safety windows have
    /// elapsed. Scenarios poll this instead of waiting for the worker's own
    /// fifteen-second timer; deadlines and jitter still run on real time.
    pub async fn run_due_maintenance(&mut self, clients: &[String]) -> Result<(), SubjectError> {
        for label in clients {
            let participant = self.participant_mut(label)?;
            if !participant.online {
                continue;
            }
            let account_id = participant.account_id.clone();
            if let Err(error) = participant
                .runtime()?
                .run_due_maintenance(&account_id)
                .await
            {
                record_failure(participant, &error);
                return Err(app_error(error));
            }
        }
        self.refresh_cached_members(clients, false).await
    }

    /// Issue several mutations from different participants at the same instant
    /// against the active scenario group, then wait until the shared relay has
    /// admitted every accepted publication. Each participant commits against
    /// its own current epoch, so accepted siblings may compete for one epoch;
    /// the caller asserts the public outcome. Convergence may publish recovery
    /// commits inside the window and a rejected command may have reached the
    /// relay before failing, so additional admitted events are reported rather
    /// than treated as a correlation failure.
    pub async fn race_mutations(
        &mut self,
        action_id: &str,
        mutations: &[ConcurrentMutation<'_>],
    ) -> Result<ConcurrentMutationReport, SubjectError> {
        if mutations.is_empty() {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "empty_concurrent_mutation_set",
                "a concurrent mutation set needs at least one mutation",
            ));
        }
        // Validate the entire batch before spawning any side effects.
        for mutation in mutations {
            self.participant(mutation.client())?.runtime()?;
            if let ConcurrentMutation::InviteMembers { invitees, .. } = mutation {
                self.account_ids(invitees)?;
            }
        }
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(mutations.len() + 1));
        let group_id = self.active_group()?;
        let before = self.relay_publication_cursor().await?;
        let include_welcomes = mutations
            .iter()
            .any(|mutation| matches!(mutation, ConcurrentMutation::InviteMembers { .. }));
        let mut tasks = tokio::task::JoinSet::new();
        for (index, mutation) in mutations.iter().enumerate() {
            let participant = self.participant(mutation.client())?;
            let runtime = participant.runtime()?.clone();
            let account_id = participant.account_id.clone();
            let group_id = group_id.clone();
            let barrier = barrier.clone();
            match mutation {
                ConcurrentMutation::UpdateGroupProfile {
                    name, description, ..
                } => {
                    let name = name.map(str::to_owned);
                    let description = description.map(str::to_owned);
                    tasks.spawn(async move {
                        barrier.wait().await;
                        let result = runtime
                            .update_group_profile(&account_id, &group_id, name, description)
                            .await;
                        (index, result)
                    });
                }
                ConcurrentMutation::InviteMembers { invitees, .. } => {
                    let invitees = self.account_ids(invitees)?;
                    tasks.spawn(async move {
                        barrier.wait().await;
                        let result = runtime
                            .invite_members(&account_id, &group_id, &invitees)
                            .await;
                        (index, result)
                    });
                }
            }
        }
        barrier.wait().await;
        let mut results = (0..mutations.len()).map(|_| None).collect::<Vec<_>>();
        while let Some(joined) = tasks.join_next().await {
            let (index, result) = joined.map_err(|_| {
                SubjectError::classified(
                    SubjectFailureCategory::Environment,
                    "concurrent_mutation_task_failed",
                    "a concurrently issued app-runtime mutation did not complete",
                )
            })?;
            results[index] = Some(result);
        }
        let mut outcomes = Vec::with_capacity(mutations.len());
        let mut expected_publications = 0;
        let mut expected_event_ids = Vec::new();
        for (mutation, result) in mutations.iter().zip(results) {
            let result = result.expect("every spawned mutation reports exactly once");
            let client = mutation.client().to_owned();
            outcomes.push(match result {
                Ok(summary) => {
                    expected_publications += summary.published;
                    expected_event_ids.extend(summary.message_ids);
                    ConcurrentMutationOutcome {
                        client,
                        accepted: true,
                        error_kind: None,
                    }
                }
                Err(error) => ConcurrentMutationOutcome {
                    client,
                    accepted: false,
                    error_kind: Some(app_error_kind(&error).into_owned()),
                },
            });
        }
        let admitted_publications = self
            .relay_control
            .wait_for_at_least_action_events(
                action_id,
                before,
                RelayActionExpectation {
                    include_welcomes,
                    expected_publications,
                    expected_event_ids: &expected_event_ids,
                    timeout: RELAY_ACTION_PUBLICATION_TIMEOUT,
                },
            )
            .await?;
        for outcome in outcomes.iter().filter(|outcome| outcome.accepted) {
            self.record_accepted_publication(&outcome.client, action_id);
        }
        Ok(ConcurrentMutationReport {
            outcomes,
            expected_publications,
            admitted_publications,
        })
    }

    fn active_group(&self) -> Result<GroupId, SubjectError> {
        let label = self.active_scenario_group.as_ref().ok_or_else(|| {
            SubjectError::new("scenario_group_missing", "no scenario group is selected")
        })?;
        self.scenario_groups.get(label).cloned().ok_or_else(|| {
            SubjectError::new(
                "scenario_group_missing",
                format!("scenario group {label} has not been created"),
            )
        })
    }

    fn participant(&self, label: &str) -> Result<&Participant, SubjectError> {
        self.participants.get(label).ok_or_else(|| {
            SubjectError::new(
                "unknown_participant",
                format!("unknown participant {label}"),
            )
        })
    }

    fn participant_mut(&mut self, label: &str) -> Result<&mut Participant, SubjectError> {
        self.participants.get_mut(label).ok_or_else(|| {
            SubjectError::new(
                "unknown_participant",
                format!("unknown participant {label}"),
            )
        })
    }

    fn account_ids(&self, labels: &[String]) -> Result<Vec<String>, SubjectError> {
        let mut seen = BTreeSet::new();
        let mut accounts = Vec::with_capacity(labels.len());
        for label in labels {
            let account = &self.participant(label)?.account_id;
            if seen.insert(account) {
                accounts.push(account.clone());
            }
        }
        Ok(accounts)
    }

    fn record_accepted_publication(&mut self, client: &str, publication: &str) {
        self.accepted_publications
            .entry(client.to_owned())
            .or_default()
            .insert(publication.to_owned());
    }

    async fn refresh_cached_members(
        &mut self,
        clients: &[String],
        strict: bool,
    ) -> Result<(), SubjectError> {
        let Some(group_label) = self.active_scenario_group.clone() else {
            return Ok(());
        };
        let Some(group_id) = self.scenario_groups.get(&group_label).cloned() else {
            return Ok(());
        };
        for label in clients {
            let participant = self.participant_mut(label)?;
            refresh_participant_cached_group(participant, &group_label, &group_id, strict).await?;
        }
        Ok(())
    }

    async fn accept_pending_invites(&self, clients: &[String]) -> Result<(), SubjectError> {
        let Some(group_label) = self.active_scenario_group.as_ref() else {
            return Ok(());
        };
        let Some(group_id) = self.scenario_groups.get(group_label) else {
            return Ok(());
        };
        let group_id_hex = hex::encode(group_id.as_slice());
        for label in clients {
            let participant = self.participant(label)?;
            if !participant.online {
                continue;
            }
            if participant
                .app
                .group(&participant.account_id, &group_id_hex)
                .map_err(app_error)?
                .is_some_and(|group| group.pending_confirmation)
            {
                participant
                    .runtime()?
                    .accept_group_invite_retrying_busy(&participant.account_id, group_id)
                    .await
                    .map_err(app_error)?;
            }
        }
        Ok(())
    }

    /// Reads the roster the last tick cached. The projection alone is not
    /// enough: a removed member keeps one, with nothing pending, until its next
    /// Welcome arrives. An offline participant cannot process an invite, and
    /// its roster is left over from before it closed.
    fn invite_accepted(&self, client: &str) -> Result<bool, SubjectError> {
        let group_id_hex = hex::encode(self.active_group()?.as_slice());
        let participant = self.participant(client)?;
        let is_member = self
            .active_scenario_group
            .as_ref()
            .and_then(|group_label| participant.cached_members.get(group_label))
            .is_some_and(|members| members.contains(&participant.account_id));
        Ok(participant.online
            && is_member
            && participant
                .app
                .group(&participant.account_id, &group_id_hex)
                .map_err(app_error)?
                .is_some_and(|group| !group.pending_confirmation))
    }

    fn layered_observation(
        &mut self,
        client: &str,
    ) -> Result<AppRuntimeObservationV1, SubjectError> {
        let participant = self.participant(client)?;
        if !participant.online {
            return participant.offline_observation.clone().ok_or_else(|| {
                SubjectError::new(
                    "offline_observation_unavailable",
                    "no public projection was captured before the participant went offline",
                )
            });
        }
        let group_label = self.active_scenario_group.clone().ok_or_else(|| {
            SubjectError::new("scenario_group_missing", "no scenario group is selected")
        })?;
        let group_id = self.active_group()?;
        let accounts_by_participant = self
            .participants
            .iter()
            .map(|(label, participant)| (label.clone(), participant.account_id.clone()))
            .collect::<BTreeMap<_, _>>();
        let participant_by_account = canonical_account_labels(&accounts_by_participant);
        let participant = self.participant_mut(client)?;
        build_layered_observation(
            client,
            participant,
            &group_label,
            &group_id,
            &participant_by_account,
        )
    }

    fn legacy_observations(
        &mut self,
        clients: &[String],
    ) -> Result<Vec<ClientObservation>, SubjectError> {
        clients
            .iter()
            .map(|client| {
                let layered = self.layered_observation(client)?;
                Ok(ClientObservation {
                    client: client.clone(),
                    epoch: layered.protocol.epoch,
                    member_count: layered.protocol.member_count,
                    group_name: layered.protocol.group_name,
                    group_description: layered.protocol.group_description,
                    canonical_state: None,
                    scenario_input_ledger: Vec::<ScenarioInputLedgerEntry>::new(),
                    pending_work: None,
                    event_counts: ClientEventCounts {
                        message_received: layered.application.visible_plaintexts.len(),
                        ..ClientEventCounts::default()
                    },
                    received_payloads: layered.application.visible_plaintexts,
                    added_members: Vec::new(),
                    withdrawn_added_members: Vec::new(),
                    removed_members: Vec::new(),
                    epoch_changes: Vec::new(),
                    app_invalidations: Vec::new(),
                    convergence_decisions: Vec::new(),
                })
            })
            .collect()
    }
}

#[async_trait]
impl ConvergenceSubject for AppRuntimeHarness {
    fn uses_wall_clock_assertions(&self) -> bool {
        true
    }

    fn execution_layout(&self) -> Option<serde_json::Value> {
        Some(self.process_layout())
    }
    fn descriptor(&self) -> SubjectDescriptor {
        SubjectDescriptor {
            adapter: "marmot_app_runtime".into(),
            adapter_version: "1".into(),
            storage_backend: "sqlcipher_per_participant".into(),
            capabilities: BTreeSet::from([
                SubjectCapability::GroupMutation,
                SubjectCapability::ApplicationMessaging,
                SubjectCapability::TransportDelivery,
                SubjectCapability::EventObservation,
                SubjectCapability::AssertionEvaluation,
                SubjectCapability::ClientStateAssertion,
                SubjectCapability::PublicGroupStateObservation,
                SubjectCapability::AdminPolicyObservation,
                SubjectCapability::CrashReopen,
                SubjectCapability::OutboundPublication,
                SubjectCapability::ParticipantConnectivity,
                SubjectCapability::RelayInterruption,
                SubjectCapability::ConcurrentGroupMutation,
                SubjectCapability::MultiGroup,
                SubjectCapability::RetainedRelayHistory,
                SubjectCapability::RetainedRelayControl,
            ]),
        }
    }

    fn database_bytes(&self) -> Option<u64> {
        Some(
            self.participants
                .values()
                .flat_map(|participant| walk_file_bytes(participant.root()))
                .fold(0_u64, u64::saturating_add),
        )
    }

    fn select_scenario_group(
        &mut self,
        group: &str,
        allow_create: bool,
    ) -> Result<(), SubjectError> {
        if !allow_create && !self.scenario_groups.contains_key(group) {
            return Err(SubjectError::new(
                "unknown_scenario_group",
                format!("scenario group {group} has not been created"),
            ));
        }
        self.active_scenario_group = Some(group.to_owned());
        Ok(())
    }

    async fn create_group(&mut self, action: SubjectCreateGroup<'_>) -> Result<(), SubjectError> {
        if !action.required_features.is_empty() {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "unsupported_required_feature",
                "app-runtime adapter does not synthesize feature-gated key packages",
            ));
        }
        self.set_all_maintenance_paused(true).await?;
        let result = async {
            let before = self.relay_publication_cursor().await?;
            let invitees = self.account_ids(action.invitees)?;
            let participant = self.participant(action.creator)?;
            let group_id = participant
                .runtime()?
                .create_group(&participant.account_id, action.name, &invitees, None)
                .await
                .map_err(app_error)?;
            let group_label = self
                .active_scenario_group
                .clone()
                .unwrap_or_else(|| "default".into());
            // Single-group IR omits InGroup. Keep the implicit group selected
            // for subsequent public reads and commands, just like explicit IR.
            self.active_scenario_group = Some(group_label.clone());
            self.scenario_groups.insert(group_label, group_id.clone());
            let participant = self.participant(action.creator)?;
            let members = participant
                .runtime()?
                .group_members(&participant.account_id, &group_id)
                .await
                .map_err(app_error)?;
            let founding_welcome_count: usize = members
                .iter()
                .filter(|member| !member.local)
                .map(|member| member.device_count as usize)
                .sum();
            let message_ids = self
                .apply_admin_set(action.creator, &group_id, action.initial_admins)
                .await?;
            // Match anonymous founding Welcomes strictly as GiftWrap events
            // alongside the exact admin-promotion commit ids, so background
            // MlsGroupMessage traffic (for example a kind-447 push announce on
            // an existing group or device-group upkeep) never trips a count
            // mismatch or gets attributed to `create_group`.
            self.record_exact_ids_and_welcomes_action_events(
                action.action_id,
                before,
                founding_welcome_count,
                &message_ids,
            )
            .await
        }
        .await;
        result.and(self.set_all_maintenance_paused(false).await)?;
        self.record_accepted_publication(action.creator, action.pending);
        self.refresh_cached_members(&[action.creator.to_owned()], true)
            .await?;
        Ok(())
    }

    async fn invite_members(
        &mut self,
        action: SubjectInviteMembers<'_>,
    ) -> Result<(), SubjectError> {
        self.publish_group_action(
            action.action_id,
            action.inviter,
            Some(action.pending),
            GroupAction::Invite(action.invitees),
        )
        .await
    }

    async fn update_group_data(
        &mut self,
        action: SubjectUpdateGroupData<'_>,
    ) -> Result<(), SubjectError> {
        self.publish_group_action(
            action.action_id,
            action.client,
            Some(action.pending),
            GroupAction::Profile(action.name, action.description),
        )
        .await
    }

    async fn remove_members(
        &mut self,
        action: SubjectRemoveMembers<'_>,
    ) -> Result<(), SubjectError> {
        self.publish_group_action(
            action.action_id,
            action.remover,
            Some(action.pending),
            GroupAction::Remove(action.members),
        )
        .await
    }

    async fn self_update(&mut self, action: SubjectSelfUpdate<'_>) -> Result<(), SubjectError> {
        let group_id = self.active_group()?;
        let participant = self.participant(action.client)?;
        participant
            .runtime()?
            .schedule_manual_self_update(&participant.account_id, &group_id)
            .await
            .map_err(app_error)?;
        self.record_accepted_publication(action.client, action.pending);
        Ok(())
    }

    async fn update_admin_policy(
        &mut self,
        action: SubjectUpdateAdminPolicy<'_>,
    ) -> Result<(), SubjectError> {
        let Some(action_id) = action.action_id else {
            return self.probe_admin_policy_refusal(action).await;
        };
        self.publish_group_action(
            action_id,
            action.client,
            action.pending,
            GroupAction::Admins(action.admins),
        )
        .await
    }

    fn scenario_publication_already_accepted(&self, client: &str, publication: &str) -> bool {
        self.accepted_publications
            .get(client)
            .is_some_and(|publications| publications.contains(publication))
    }

    fn poll_outbound(
        &mut self,
        _client: &str,
    ) -> Result<Vec<SubjectOutboundArtifact>, SubjectError> {
        // App commands publish before returning, so this adapter never has an
        // unresolved transport-ready artifact for the scenario runner.
        Ok(Vec::new())
    }

    async fn acknowledge_outbound(
        &mut self,
        client: &str,
        publication: &str,
        outcome: SubjectOutboundOutcome,
    ) -> Result<(), SubjectError> {
        if !self.scenario_publication_already_accepted(client, publication) {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "publication_not_found",
                "the app runtime has no accepted publication with that label",
            ));
        }
        if outcome != SubjectOutboundOutcome::Accepted {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "publication_rollback_rejected",
                "an app-runtime publication already accepted by transport cannot be rolled back",
            ));
        }
        Ok(())
    }

    async fn send_application(
        &mut self,
        action: SubjectSendApplication<'_>,
    ) -> Result<(), SubjectError> {
        self.publish_group_action(
            action.action_id,
            action.sender,
            None,
            GroupAction::Send(action.payload),
        )
        .await
    }

    async fn leave(&mut self, action_id: &str, client: &str) -> Result<(), SubjectError> {
        self.publish_group_action(action_id, client, None, GroupAction::Leave)
            .await
    }

    fn deliver_all(&mut self) -> Result<(), SubjectError> {
        block_on_subject(self.catch_up(&self.participants.keys().cloned().collect::<Vec<_>>()))
    }

    async fn tick(&mut self, clients: &[String]) -> Result<(), SubjectError> {
        self.catch_up(clients).await?;
        self.accept_pending_invites(clients).await?;
        self.refresh_cached_members(clients, false).await?;
        self.finished_ticks.send_modify(|ticks| *ticks += 1);
        Ok(())
    }

    fn observe(&mut self, clients: &[String]) -> Result<Vec<ClientObservation>, SubjectError> {
        block_on_subject(self.refresh_cached_members(clients, true))?;
        self.legacy_observations(clients)
    }

    async fn set_background_maintenance_paused(
        &mut self,
        paused: bool,
    ) -> Result<(), SubjectError> {
        self.set_all_maintenance_paused(paused).await?;
        if !paused {
            return Ok(());
        }
        // A self-update can finish between the last tick and the pause.
        // Refresh each group's projection so a stale epoch cannot satisfy
        // PublicGroupState and skip the catch-up tick before observation.
        for (label, group_id) in &self.scenario_groups {
            for participant in self.participants.values_mut() {
                if participant.online
                    && participant.runtime.is_some()
                    && let Err(error) =
                        refresh_participant_cached_group(participant, label, group_id, false).await
                {
                    let _ = self.set_all_maintenance_paused(false).await;
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn evaluate_predicate(
        &mut self,
        predicate: &crate::ScenarioPredicateV2,
    ) -> Result<crate::ScenarioPredicateObservationV2, SubjectError> {
        use crate::ScenarioPredicateV2;
        let (matched, actual) = match predicate {
            ScenarioPredicateV2::PublicGroupState {
                clients,
                members,
                admins,
                name,
                description,
                minimum_epoch,
            } => {
                let states = clients
                    .iter()
                    .map(|client| Ok((client.clone(), self.layered_observation(client)?.protocol)))
                    .collect::<Result<BTreeMap<_, _>, SubjectError>>()?;
                let matched = public_group_states_match(
                    &states.values().cloned().collect::<Vec<_>>(),
                    members,
                    admins,
                    name,
                    description,
                    *minimum_epoch,
                );
                (matched, serde_json::json!(states))
            }
            ScenarioPredicateV2::PublicPayloadMultiset { client, payloads } => {
                let mut actual = self
                    .layered_observation(client)?
                    .application
                    .visible_plaintexts;
                let mut expected = payloads.clone();
                actual.sort();
                expected.sort();
                (actual == expected, serde_json::json!({"payloads": actual}))
            }
            ScenarioPredicateV2::ClientState {
                client,
                epoch,
                member_count,
            } => {
                let observation = self.layered_observation(client)?;
                let state = observation.protocol;
                (
                    epoch.is_none_or(|expected| state.epoch == expected)
                        && member_count.is_none_or(|expected| state.member_count == expected),
                    serde_json::json!({
                        "client": client,
                        "epoch": state.epoch,
                        "member_count": state.member_count,
                    }),
                )
            }
            ScenarioPredicateV2::PayloadCount {
                client,
                payload,
                count,
            } => {
                let observation = self.layered_observation(client)?;
                let actual_count = observation
                    .application
                    .visible_plaintexts
                    .iter()
                    .filter(|value| *value == payload)
                    .count();
                (
                    actual_count == *count,
                    serde_json::json!({"count": actual_count}),
                )
            }
            ScenarioPredicateV2::ClientsExactlyEquivalent { .. }
            | ScenarioPredicateV2::NoPendingWork { .. } => {
                return Err(SubjectError::unsupported(
                    SubjectCapability::ExactConformanceObservation,
                ));
            }
        };
        Ok(crate::ScenarioPredicateObservationV2 { matched, actual })
    }

    fn observe_admin_policy(
        &self,
        clients: &[String],
    ) -> Result<Vec<ScenarioAdminPolicyObservation>, SubjectError> {
        let group_id = self.active_group()?;
        let group_id_hex = hex::encode(group_id.as_slice());
        clients
            .iter()
            .map(|client| {
                let participant = self.participant(client)?;
                let group = participant
                    .app
                    .group(&participant.account_id, &group_id_hex)
                    .map_err(app_error)?
                    .ok_or_else(|| {
                        SubjectError::new("unknown_group", "group projection is missing")
                    })?;
                let reverse = self
                    .participants
                    .iter()
                    .map(|(label, participant)| (participant.account_id.as_str(), label.as_str()))
                    .collect::<BTreeMap<_, _>>();
                let mut admins = group
                    .admin_policy
                    .admins
                    .iter()
                    .filter_map(|account| {
                        reverse
                            .get(account.as_str())
                            .map(|label| (*label).to_owned())
                    })
                    .collect::<Vec<_>>();
                admins.sort();
                Ok(ScenarioAdminPolicyObservation {
                    client: client.clone(),
                    admins,
                })
            })
            .collect()
    }

    fn clear_events(&mut self, clients: &[String]) -> Result<(), SubjectError> {
        for client in clients {
            let participant = self.participant_mut(client)?;
            drain_runtime_events(participant)?;
            participant.runtime_events_observed = 0;
        }
        Ok(())
    }

    async fn interrupt_relay(
        &mut self,
        action_id: &str,
        relay: &str,
        outage_ms: u64,
    ) -> Result<(), SubjectError> {
        if !owns_relay(relay) || !(1..=30_000).contains(&outage_ms) {
            return Err(SubjectError::new(
                "invalid_relay_interruption",
                "unknown local relay or invalid outage duration",
            ));
        }
        let runtimes_running = self
            .participants
            .values()
            .filter(|p| p.runtime.is_some())
            .count();
        let (closed_connections, rejected_connections) = self
            .relay_fault_proxy
            .interrupt(Duration::from_millis(outage_ms))
            .await
            .map_err(environment_error)?;
        self.stimulus_observations
            .push(crate::ScenarioStimulusObservation::RelayInterruption {
                action_id: action_id.into(),
                requested_outage_ms: outage_ms,
                closed_connections,
                rejected_connections,
                runtimes_running,
            });
        if closed_connections == 0 {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "relay_interruption_not_exercised",
                "no established relay connection was available to interrupt",
            ));
        }
        Ok(())
    }

    async fn race_invite_profile(
        &mut self,
        action_id: &str,
        actors: &[String],
        invitee: &str,
        name: &str,
        restart_at_offer: bool,
    ) -> Result<(), SubjectError> {
        // With equal-depth same-epoch branches, convergence's final tip_committer
        // tie-break favors the smaller identity. The higher-identity invite then
        // loses. Earlier selector criteria may break the tie (including after a
        // restart); only an actual rejoin offer below proves this race occurred.
        let (inviter, renamer) =
            if self.account_identity(&actors[0])? < self.account_identity(&actors[1])? {
                (&actors[1], &actors[0])
            } else {
                (&actors[0], &actors[1])
            };
        let invitees = vec![invitee.to_owned()];
        let report = self
            .race_mutations(
                action_id,
                &[
                    ConcurrentMutation::InviteMembers {
                        inviter,
                        invitees: &invitees,
                    },
                    ConcurrentMutation::UpdateGroupProfile {
                        client: renamer,
                        name: Some(name),
                        description: None,
                    },
                ],
            )
            .await?;
        let all_accepted = report.outcomes.iter().all(|o| o.accepted);
        let evidence_index = self.stimulus_observations.len();
        self.stimulus_observations.push(
            crate::ScenarioStimulusObservation::InviteProfileRecovery {
                action_id: action_id.into(),
                inviter: inviter.clone(),
                renamer: renamer.clone(),
                outcomes: report.outcomes,
                admitted_publications: report.admitted_publications,
                explicit_rejoin: false,
                offer_survived_restart: false,
                confirmation_survived_restart: false,
            },
        );
        if !all_accepted {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "invite_profile_race_not_exercised",
                "a competing command was refused; retained outcomes do not establish race recovery",
            ));
        }
        // A barrier alone proves simultaneous calls, not a losing branch. Only
        // a validated rejoin offer and explicit recovery satisfy this action.
        let deadline = tokio::time::Instant::now() + INVITEE_RECOVERY_TIMEOUT;
        loop {
            self.tick(actors).await?;
            match self.tick(&invitees).await {
                Ok(()) => (),
                Err(error) if tolerates_unknown_group(&error) => {}
                Err(error) => return Err(error),
            }
            let status = self.group_recovery_status(invitee).await;
            match status {
                Ok(status) => {
                    if let Some(offer) = status.rejoin_invitations.first() {
                        let offer = offer.clone();
                        if restart_at_offer {
                            self.reopen(invitee).await?;
                            if !self
                                .group_recovery_status(invitee)
                                .await?
                                .rejoin_invitations
                                .contains(&offer)
                            {
                                return Err(SubjectError::new(
                                    "rejoin_offer_lost",
                                    "validated offer did not survive reopen",
                                ));
                            }
                            if let crate::ScenarioStimulusObservation::InviteProfileRecovery {
                                offer_survived_restart,
                                ..
                            } = &mut self.stimulus_observations[evidence_index]
                            {
                                *offer_survived_restart = true;
                            }
                        }
                        self.confirm_group_rejoin(invitee, &offer).await?;
                        if let crate::ScenarioStimulusObservation::InviteProfileRecovery {
                            explicit_rejoin,
                            ..
                        } = &mut self.stimulus_observations[evidence_index]
                        {
                            *explicit_rejoin = true;
                        }
                        self.reopen(invitee).await?;
                        let view = self.observations(&invitees).await?;
                        if view[0].application.pending_confirmation {
                            return Err(SubjectError::new(
                                "rejoin_confirmation_lost",
                                "confirmed rejoin did not survive reopen",
                            ));
                        }
                        if let crate::ScenarioStimulusObservation::InviteProfileRecovery {
                            confirmation_survived_restart,
                            ..
                        } = &mut self.stimulus_observations[evidence_index]
                        {
                            *confirmation_survived_restart = true;
                        }
                        return Ok(());
                    }
                }
                Err(error) if tolerates_unknown_group(&error) => {}
                Err(error) => return Err(error),
            }
            if tokio::time::Instant::now() >= deadline {
                // Accepted mutations without an offer cannot distinguish an
                // unexercised selector tie from broken recovery. Keep this an
                // unresolved failure, not an expected refusal inferred from time.
                return Err(SubjectError::new(
                    "explicit_invitee_recovery_not_exercised",
                    "accepted concurrent calls did not produce a validated recipient recovery offer",
                ));
            }
            self.run_due_maintenance(actors).await?;
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn race_group_profiles(
        &mut self,
        action_id: &str,
        updates: &[crate::ScenarioProfileUpdate],
    ) -> Result<(), SubjectError> {
        let mutations = updates
            .iter()
            .map(|u| ConcurrentMutation::UpdateGroupProfile {
                client: &u.client,
                name: u.name.as_deref(),
                description: u.description.as_deref(),
            })
            .collect::<Vec<_>>();
        let report = self.race_mutations(action_id, &mutations).await?;
        let all_accepted = report.outcomes.iter().all(|outcome| outcome.accepted);
        self.stimulus_observations
            .push(crate::ScenarioStimulusObservation::ConcurrentProfiles {
                action_id: action_id.into(),
                callers_released: updates.len(),
                outcomes: report.outcomes,
                admitted_publications: report.admitted_publications,
            });
        if !all_accepted {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "concurrent_profiles_not_all_accepted",
                "the requested concurrent profile inputs were not all accepted; inspect stimulus evidence",
            ));
        }
        Ok(())
    }

    fn stimulus_observations(&self) -> Vec<crate::ScenarioStimulusObservation> {
        self.stimulus_observations.clone()
    }

    fn restart(&mut self, client: &str) -> Result<(), SubjectError> {
        block_on_subject(self.reopen(client))
    }

    fn set_client_online(&mut self, client: &str, online: bool) -> Result<(), SubjectError> {
        block_on_subject(async {
            self.set_online(client, online).await?;
            if online {
                // Match `process_orchestrator`: settle each reconnected
                // participant's startup hydration and initial live catch-up
                // before the next step opens another one, preventing
                // back-to-back `ReconnectClient` bursts from launching an
                // unbounded startup storm past `MDK_APP_CATCH_UP_PARALLELISM`.
                let clients = [client.to_owned()];
                self.catch_up(&clients).await?;
            }
            Ok(())
        })
    }

    fn sync_relay_history(
        &mut self,
        clients: &[String],
        mode: &crate::ScenarioRelaySyncModeV2,
    ) -> Result<(), SubjectError> {
        match mode {
            crate::ScenarioRelaySyncModeV2::FullHistory
            | crate::ScenarioRelaySyncModeV2::SetReconciliation => {
                block_on_subject(self.repair_full_history(clients))
            }
            crate::ScenarioRelaySyncModeV2::Incremental
            | crate::ScenarioRelaySyncModeV2::Since { .. } => {
                block_on_subject(self.catch_up(clients))
            }
        }
    }

    fn set_relay_event_visibility(
        &mut self,
        relay: &str,
        selector: &crate::ScenarioMessageSelectorV2,
        clients: &[String],
        visible: bool,
    ) -> Result<(), SubjectError> {
        block_on_subject(self.set_shared_relay_event_presence(relay, selector, clients, visible))
    }
}

impl AppRuntimeHarness {
    async fn publish_group_action(
        &mut self,
        action_id: &str,
        actor: &str,
        pending: Option<&str>,
        action: GroupAction<'_>,
    ) -> Result<(), SubjectError> {
        // Keep maintenance publications outside this action's relay cursor.
        self.set_all_maintenance_paused(true).await?;
        let result = async {
            let before = self.relay_publication_cursor().await?;
            let group = self.active_group()?;
            let include_welcomes = matches!(action, GroupAction::Invite(_));
            let receipt = self.run_group_action(actor, &group, action).await?;
            self.record_relay_action_events(
                action_id,
                actor,
                before,
                include_welcomes,
                receipt.published,
                &receipt.message_ids,
            )
            .await?;
            if let Some(pending) = pending {
                self.record_accepted_publication(actor, pending);
            }
            Ok(())
        }
        .await;
        result.and(self.set_all_maintenance_paused(false).await)
    }

    async fn run_group_action(
        &self,
        actor: &str,
        group: &GroupId,
        action: GroupAction<'_>,
    ) -> Result<process_backend::SendReceipt, SubjectError> {
        let participant = || -> Result<_, SubjectError> {
            let p = self.participant(actor)?;
            Ok((p.runtime()?, p.account_id.as_str()))
        };
        match action {
            GroupAction::Invite(labels) => {
                let members = self.account_ids(labels)?;
                let (runtime, account) = participant()?;
                runtime
                    .invite_members(account, group, &members)
                    .await
                    .map_err(app_error)
            }
            GroupAction::Remove(labels) => {
                let members = self.account_ids(labels)?;
                let (runtime, account) = participant()?;
                runtime
                    .remove_members(account, group, &members)
                    .await
                    .map_err(app_error)
            }
            GroupAction::Profile(name, description) => {
                let (runtime, account) = participant()?;
                runtime
                    .update_group_profile(
                        account,
                        group,
                        name.map(str::to_owned),
                        description.map(str::to_owned),
                    )
                    .await
                    .map_err(app_error)
            }
            GroupAction::Leave => {
                let (runtime, account) = participant()?;
                runtime.leave_group(account, group).await.map_err(app_error)
            }
            GroupAction::Admins(labels) => {
                let message_ids = self.apply_admin_set(actor, group, labels).await?;
                Ok(process_backend::SendReceipt {
                    published: message_ids.len(),
                    message_ids,
                })
            }
            GroupAction::Send(payload) => {
                let (runtime, account) = participant()?;
                let mut receipt = runtime
                    .send_message(account, group, payload.as_bytes().to_vec())
                    .await
                    .map_err(app_error)?;
                // The public timeline maps app event ids to transport ids. Queued
                // maintenance may increase the publication count beyond the chat ids.
                if receipt.published == 0 {
                    receipt.message_ids.clear();
                } else {
                    let group_hex = hex::encode(group.as_slice());
                    for id in &mut receipt.message_ids {
                        *id = runtime
                            .timeline_message(account, &group_hex, id)
                            .map_err(app_error)?
                            .and_then(|message| message.source_message_id_hex)
                            .ok_or_else(|| {
                                SubjectError::classified(
                                    SubjectFailureCategory::Protocol,
                                    "published_message_transport_identity_missing",
                                    "a published chat message has no public transport identity",
                                )
                            })?;
                    }
                }
                Ok(receipt)
            }
        }
    }

    // Expected-error steps must observe the real command's refusal, including
    // its side effects. Pause unrelated maintenance while comparing public
    // state and relay publications, and always resume before returning.
    async fn probe_admin_policy_refusal(
        &mut self,
        action: SubjectUpdateAdminPolicy<'_>,
    ) -> Result<(), SubjectError> {
        self.set_all_maintenance_paused(true).await?;
        let result = async {
            let clients = vec![action.client.to_owned()];
            self.refresh_cached_members(&clients, true).await?;
            let before = self.layered_observation(action.client)?.protocol;
            let publications = self.relay_publication_cursor().await?;
            let group_id = self.active_group()?;
            let result = self
                .apply_admin_set(action.client, &group_id, action.admins)
                .await;
            self.refresh_cached_members(&clients, true).await?;
            let after = self.layered_observation(action.client)?.protocol;
            if result.is_err()
                && (before != after || publications != self.relay_publication_cursor().await?)
            {
                return Err(SubjectError::new(
                    "admin_refusal_changed_state_or_published",
                    "expected admin refusal changed public state or published a relay event",
                ));
            }
            result.map(|_| ())
        }
        .await;
        self.set_all_maintenance_paused(false).await?;
        result
    }

    async fn apply_admin_set(
        &self,
        actor: &str,
        group_id: &GroupId,
        target_labels: &[String],
    ) -> Result<Vec<String>, SubjectError> {
        let actor_participant = self.participant(actor)?;
        let group_id_hex = hex::encode(group_id.as_slice());
        let group = actor_participant
            .app
            .group(&actor_participant.account_id, &group_id_hex)
            .map_err(app_error)?
            .ok_or_else(|| SubjectError::new("unknown_group", "group projection is missing"))?;
        let targets = self
            .account_ids(target_labels)?
            .into_iter()
            .collect::<BTreeSet<_>>();
        let members = actor_participant
            .runtime()?
            .group_members(&actor_participant.account_id, group_id)
            .await
            .map_err(app_error)?
            .into_iter()
            .map(|member| member.member_id_hex)
            .collect::<BTreeSet<_>>();
        if targets.is_empty() || !targets.is_subset(&members) {
            return Err(SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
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
        for account_id in targets.difference(&current) {
            let summary = match actor_participant
                .runtime()?
                .promote_admin(&actor_participant.account_id, group_id, account_id)
                .await
            {
                Ok(summary) => summary,
                Err(error) => {
                    return Err(compensate_admin_changes(
                        actor_participant,
                        group_id,
                        &applied,
                        error,
                    )
                    .await);
                }
            };
            message_ids.extend(summary.message_ids);
            applied.push(AdminChange::Promoted(account_id.clone()));
        }
        for account_id in current
            .difference(&targets)
            .filter(|account_id| *account_id != &actor_participant.account_id)
        {
            let summary = match actor_participant
                .runtime()?
                .demote_admin(&actor_participant.account_id, group_id, account_id)
                .await
            {
                Ok(summary) => summary,
                Err(error) => {
                    return Err(compensate_admin_changes(
                        actor_participant,
                        group_id,
                        &applied,
                        error,
                    )
                    .await);
                }
            };
            message_ids.extend(summary.message_ids);
            applied.push(AdminChange::Demoted(account_id.clone()));
        }
        if current.contains(&actor_participant.account_id)
            && !targets.contains(&actor_participant.account_id)
        {
            let summary = match actor_participant
                .runtime()?
                .self_demote_admin(&actor_participant.account_id, group_id)
                .await
            {
                Ok(summary) => summary,
                Err(error) => {
                    return Err(compensate_admin_changes(
                        actor_participant,
                        group_id,
                        &applied,
                        error,
                    )
                    .await);
                }
            };
            message_ids.extend(summary.message_ids);
        }
        Ok(message_ids)
    }
}

enum AdminChange {
    Promoted(String),
    Demoted(String),
}

async fn compensate_admin_changes(
    actor: &Participant,
    group_id: &GroupId,
    applied: &[AdminChange],
    original: AppError,
) -> SubjectError {
    let Ok(runtime) = actor.runtime() else {
        return SubjectError::classified(
            SubjectFailureCategory::Environment,
            "admin_set_compensation_failed",
            "admin policy update failed after the participant runtime became unavailable",
        );
    };
    for change in applied.iter().rev() {
        let result = match change {
            AdminChange::Promoted(account) => {
                runtime
                    .demote_admin(&actor.account_id, group_id, account)
                    .await
            }
            AdminChange::Demoted(account) => {
                runtime
                    .promote_admin(&actor.account_id, group_id, account)
                    .await
            }
        };
        if result.is_err() {
            return SubjectError::classified(
                SubjectFailureCategory::Environment,
                "admin_set_compensation_failed",
                "admin policy update failed and its applied changes could not be fully compensated",
            );
        }
    }
    app_error(original)
}

fn public_group_states_match(
    states: &[AppRuntimeProtocolProjectionV1],
    members: &[String],
    admins: &[String],
    name: &str,
    description: &str,
    minimum_epoch: u64,
) -> bool {
    let mut members = members.to_vec();
    let mut admins = admins.to_vec();
    members.sort();
    admins.sort();
    states.first().is_some_and(|first| {
        first.epoch >= minimum_epoch
            && states.iter().all(|state| {
                state.epoch == first.epoch
                    && state.ciphersuite == first.ciphersuite
                    && state.required_app_components == first.required_app_components
                    && state.member_count == members.len()
                    && state.leaf_count == first.leaf_count
                    && state.member_identities == members
                    && state.admin_identities == admins
                    && state.group_name == name
                    && state.group_description == description
            })
    })
}

/// Margin past the settlement quiescence window for an account worker's
/// convergence timer to fire and apply what settled.
const FULL_HISTORY_SETTLEMENT_MARGIN: Duration = Duration::from_millis(250);

/// Real time a full-history sync gives the protocol to settle what it admitted.
/// A repair compares history, admits what it fetched and returns; admitted
/// commits then converge on the settlement timer. The retained-engine subject
/// settles synchronously, so real-time adapters wait the window out before a
/// scenario observes the repaired state.
pub(crate) fn full_history_settlement_window(quiescence_ms: Option<u64>) -> Duration {
    Duration::from_millis(
        quiescence_ms.unwrap_or(cgka_engine::canonicalization::V1_SETTLEMENT_QUIESCENCE_MS),
    ) + FULL_HISTORY_SETTLEMENT_MARGIN
}

/// The event size the harness relays are known to take: the operated
/// relays' limit.
pub(crate) const HARNESS_RELAY_MAX_EVENT_BYTES: u64 = 2 * 1024 * 1024;

/// The ciphersuites a participant's app is configured for.
#[derive(Clone, Copy)]
enum ClientSuites {
    /// What `MarmotAppConfig::default()` ships with.
    Shipped,
    /// `0x0001` alone, as a build from before #3973 runs.
    Classical,
    /// `0x0001` and the build's operated post-quantum suite(s), upgrading
    /// these tiers by `ReInit`.
    PostQuantum(ReInitAutoUpgradeTiers),
}

/// Offline-only deployment for harness and node participants: never inherits
/// White Noise's live Blossom, discovery, operated relay, or Open Ranking
/// endpoints.
pub(crate) fn harness_deployment(
    relay_urls: &[String],
    relay_max_event_bytes: u64,
    blossom_endpoints: &[String],
) -> marmot_app::MarmotDeployment {
    let primary_blossom = blossom_endpoints.first().cloned();
    marmot_app::MarmotDeployment {
        new_group_media_endpoints: blossom_endpoints.to_vec(),
        group_image_endpoint: primary_blossom.clone(),
        profile_image_endpoint: primary_blossom,
        relay_event_limits: relay_urls
            .iter()
            .map(|relay| marmot_app::RelayEventLimit {
                relay: relay.clone(),
                max_event_bytes: relay_max_event_bytes,
            })
            .collect(),
        ..marmot_app::MarmotDeployment::neutral()
    }
}

/// Build an offline [`MarmotAppConfig`] for a simulator participant or node.
pub(crate) fn harness_app_config(
    relay_urls: &[String],
    relay_max_event_bytes: u64,
    blossom_endpoints: &[String],
) -> MarmotAppConfig {
    let deployment = harness_deployment(relay_urls, relay_max_event_bytes, blossom_endpoints);
    MarmotAppConfig::default()
        .with_deployment(deployment)
        .with_service_endpoints(marmot_app::MarmotServiceEndpoints::default())
        .with_allow_loopback_relay_endpoints(true)
        .with_loopback_only_relay_endpoints(true)
        .with_allow_loopback_blob_endpoints(!blossom_endpoints.is_empty())
}

fn app_for_root(
    root: &Path,
    relay_urls: &[String],
    relay_max_event_bytes: u64,
    blossom_endpoints: &[String],
    settlement_quiescence_ms: Option<u64>,
    maintenance_timing: Option<MaintenanceTiming>,
    suites: ClientSuites,
) -> MarmotApp {
    let mut config = harness_app_config(relay_urls, relay_max_event_bytes, blossom_endpoints);
    match suites {
        ClientSuites::Shipped => {}
        ClientSuites::Classical => {
            config = config.with_supported_ciphersuites([cgka_traits::DEFAULT_CIPHERSUITE_ID]);
        }
        ClientSuites::PostQuantum(tiers) => {
            let pq_suites = std::iter::once(cgka_traits::DEFAULT_CIPHERSUITE_ID).chain(
                cgka_engine::provider::known_secondary_ciphersuite_ids()
                    .filter(|&id| cgka_engine::provider::is_post_quantum_ciphersuite_id(id)),
            );
            config = config
                .with_supported_ciphersuites(pq_suites)
                .with_reinit_auto_upgrade_tiers(tiers);
        }
    }
    if let Some(ms) = settlement_quiescence_ms {
        config = config.with_dev_settlement_quiescence_ms(ms);
    }
    if let Some(timing) = maintenance_timing {
        config = config.with_dev_maintenance_timing(timing);
    }
    MarmotApp::with_relays_and_config(root, relay_urls.to_vec(), config)
}

#[expect(
    clippy::too_many_arguments,
    reason = "projection constructor captures the exact public protocol fields"
)]
pub(crate) fn public_protocol_projection(
    epoch: u64,
    ciphersuite: u16,
    mut required_app_components: Vec<u16>,
    member_identities: Vec<String>,
    admin_identities: Vec<String>,
    group_name: String,
    group_description: String,
    member_count: usize,
    leaf_count: u32,
) -> AppRuntimeProtocolProjectionV1 {
    required_app_components.sort_unstable();
    required_app_components.dedup();
    #[derive(Serialize)]
    struct Commitment<'a> {
        epoch: u64,
        member_identities: &'a [String],
        admin_identities: &'a [String],
        group_name: &'a str,
        group_description: &'a str,
        member_count: usize,
    }
    let encoded = serde_json::to_vec(&Commitment {
        epoch,
        member_identities: &member_identities,
        admin_identities: &admin_identities,
        group_name: &group_name,
        group_description: &group_description,
        member_count,
    })
    .expect("public convergence commitment is serializable");
    AppRuntimeProtocolProjectionV1 {
        epoch,
        ciphersuite,
        required_app_components,
        member_identities,
        admin_identities,
        group_name,
        group_description,
        member_count,
        leaf_count,
        state_commitment_sha256: hex::encode(Sha256::digest(encoded)),
    }
}

pub(crate) fn opaque_public_identity(account: &str) -> String {
    format!(
        "unknown:{}",
        &hex::encode(Sha256::digest(account.as_bytes()))[..16]
    )
}

/// The group and public outcome of a `GroupChangeSuperseded` event.
fn superseded_group_change(event: &MarmotAppEvent) -> Option<(GroupId, SupersededGroupChange)> {
    match event {
        MarmotAppEvent::GroupChangeSuperseded {
            group_id,
            kind,
            outcome,
            ..
        } => Some((
            group_id.clone(),
            SupersededGroupChange {
                kind: *kind,
                outcome: *outcome,
            },
        )),
        _ => None,
    }
}

fn drain_runtime_events(participant: &mut Participant) -> Result<(), SubjectError> {
    if let Some(ParticipantRuntime::Remote(_)) = participant.runtime.as_ref() {
        let summary = participant.runtime()?.drain_events().map_err(app_error)?;
        participant.runtime_events_observed = participant
            .runtime_events_observed
            .saturating_add(summary.count);
        participant.background_errors.extend(summary.errors);
        let excess = participant.background_errors.len().saturating_sub(8);
        participant.background_errors.drain(..excess);
        participant
            .superseded_group_changes
            .extend(summary.superseded_group_changes);
        return Ok(());
    }
    let Some(events) = participant.events.as_mut() else {
        return Ok(());
    };
    loop {
        let event = match events.try_recv() {
            Ok(event) => event,
            Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(_) => break,
        };
        participant
            .superseded_group_changes
            .extend(superseded_group_change(&event));
        if let MarmotAppEvent::AccountError(error) = event {
            if participant.background_errors.len() == 8 {
                participant.background_errors.remove(0);
            }
            participant.background_errors.push(error.message);
        }
        participant.runtime_events_observed = participant.runtime_events_observed.saturating_add(1);
    }
    Ok(())
}

pub(crate) async fn accept_group_invite_retrying_busy(
    runtime: &MarmotAppRuntime,
    account_ref: &str,
    group_id: &GroupId,
) -> Result<(), AppError> {
    const BUSY_RETRY_ATTEMPTS: usize = 500;
    const BUSY_RETRY_DELAY: Duration = Duration::from_millis(10);
    const ACCEPT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

    let mut last_retryable = AppError::AccountWorkerBusy;
    for attempt in 0..BUSY_RETRY_ATTEMPTS {
        match tokio::time::timeout(
            ACCEPT_ATTEMPT_TIMEOUT,
            runtime.accept_group_invite(account_ref, group_id),
        )
        .await
        {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(error @ (AppError::AccountWorkerBusy | AppError::UnknownGroup(_)))) => {
                last_retryable = error;
                if attempt + 1 < BUSY_RETRY_ATTEMPTS {
                    tokio::time::sleep(BUSY_RETRY_DELAY).await;
                }
            }
            Ok(Err(error)) => return Err(error),
            // This accept may have reached the worker, so its completion is
            // unknown. Never collapse that ambiguity into definitely-not-
            // started AccountWorkerBusy.
            Err(_) => return Err(AppError::AccountWorkerResponseTimedOut),
        }
    }

    // The fixed attempt budget was exhausted entirely by confirmed
    // definitely-not-started responses.
    Err(last_retryable)
}

fn remote_error(error: &AppError) -> Option<&process_io::WireError> {
    let AppError::Io(error) = error else {
        return None;
    };
    error.get_ref()?.downcast_ref()
}

/// Privacy-safe classification of a public runtime error: a fixed label per
/// variant family, never the variant's inner details.
fn app_error_kind(error: &AppError) -> std::borrow::Cow<'_, str> {
    if let Some(remote) = remote_error(error) {
        return std::borrow::Cow::Borrowed(&remote.kind);
    }
    if let AppError::AccountCatchUp(failure) = error {
        let classification = failure.classification();
        return std::borrow::Cow::Owned(format!(
            "account_catch_up({}:{})",
            classification.failure_stage.as_str(),
            classification.error_class.as_str(),
        ));
    }
    let label = match error {
        AppError::AccountSessionBusy => "account_session_busy",
        AppError::AccountWorkerBusy => "account_worker_busy",
        AppError::AccountWorkerResponseTimedOut => "account_worker_response_timed_out",
        AppError::ChatPresentationNotReady => "chat_presentation_not_ready",
        AppError::DirectConversationIndexNotReady => "direct_conversation_index_not_ready",
        AppError::RuntimeBusy => "runtime_busy",
        AppError::RuntimeStopping => "runtime_stopping",
        AppError::RelayCheckRunning => "relay_check_running",
        AppError::RelayWarningNotDismissible => "relay_warning_not_dismissible",
        AppError::StaleRelayRepairProposal => "stale_relay_repair_proposal",
        AppError::InvalidNetworkPolicy { .. } => "invalid_network_policy",
        AppError::NetworkPolicyUnavailable { .. } => "network_policy_unavailable",
        AppError::TransportClosed => "transport_closed",
        AppError::Publish(_) => "publish",
        AppError::Storage(error) => storage_error_kind(error),
        AppError::Sqlite(_) => "storage_sqlite",
        AppError::SqlcipherKeyDerivation(_) => "storage_key_derivation",
        AppError::UnknownGroup(_) => "unknown_group",
        AppError::GroupRemoved(_) => "group_removed",
        AppError::GroupDisbanding(_) => "group_disbanding",
        AppError::GroupCatchingUp(_) => "group_catching_up",
        AppError::GroupCommitUndelivered(_) => "group_commit_undelivered",
        AppError::GroupCommitPending(_) => "group_commit_pending",
        AppError::GroupInviteNotPending => "group_invite_not_pending",
        AppError::PeerPqKeyUnconfirmed => "peer_pq_key_unconfirmed",
        AppError::UserBlocked => "user_blocked",
        AppError::MessageDraftRevisionConflict => "message_draft_revision_conflict",
        AppError::MissingKeyPackage { .. } => "missing_key_package",
        AppError::IncompatibleKeyPackage(_) => "incompatible_key_package",
        AppError::MissingMemberInboxRoute(_) => "missing_member_inbox_route",
        AppError::DirectoryLookupIncomplete(_) => "directory_lookup_incomplete",
        AppError::InvalidSticker(_) => "invalid_sticker",
        AppError::StickerNotFound => "sticker_not_found",
        AppError::EventTooLarge { .. } => "event_too_large",
        AppError::NoUsableRelay => "no_usable_relay",
        AppError::RatchetTreeBlobUploadFailed => "ratchet_tree_blob_upload_failed",
        AppError::StickerRelay(_) => "sticker_relay",
        AppError::StickerImport(_) => "sticker_import",
        AppError::StickerExternalSignerImportUnsupported => {
            "sticker_external_signer_import_unsupported"
        }
        AppError::InvalidEmojiSet(_) => "invalid_emoji_set",
        AppError::EmojiSetNotFound => "emoji_set_not_found",
        AppError::EmojiSetNetwork(_) => "emoji_set_network",
        AppError::EmojiImageTooLarge(_) => "emoji_image_too_large",
        AppError::EmojiImageUnsupported(_) => "emoji_image_unsupported",
        AppError::EmojiSetLimit(_) => "emoji_set_limit",
        AppError::EmojiSetChanged { .. } => "emoji_set_changed",
        AppError::EmojiSetInstallCancelled => "emoji_set_install_cancelled",
        _ => "app_runtime_operation",
    };
    std::borrow::Cow::Borrowed(label)
}

/// Which storage failure it was decides where to look: a lock wait that ran out
/// is a scheduling problem, a corrupt or full database is not.
fn storage_error_kind(error: &StorageError) -> &'static str {
    match error {
        StorageError::Busy(_) => "storage_busy",
        StorageError::Corruption(_) => "storage_corruption",
        StorageError::Capacity(_) => "storage_capacity",
        StorageError::Closed(_) => "storage_closed",
        StorageError::NotFound => "storage_not_found",
        StorageError::Backend(_) => "storage_backend",
        _ => "storage",
    }
}

fn record_failure(participant: &mut Participant, error: &AppError) {
    participant.last_error_kind = Some(app_error_kind(error).into_owned());
    if app_error_retryable(error) {
        participant.retryable_failures = participant.retryable_failures.saturating_add(1);
    } else {
        participant.terminal_failures = participant.terminal_failures.saturating_add(1);
    }
}

fn app_error_retryable(error: &AppError) -> bool {
    if let Some(remote) = remote_error(error) {
        return remote.retryable;
    }
    matches!(
        error,
        AppError::AccountSessionBusy
            | AppError::AccountWorkerBusy
            | AppError::RuntimeBusy
            | AppError::TransportClosed
            | AppError::ChatPresentationNotReady
            | AppError::DirectConversationIndexNotReady
            | AppError::GroupCatchingUp(_)
            | AppError::GroupCommitUndelivered(_)
            | AppError::GroupCommitPending(_)
            | AppError::DirectoryLookupIncomplete(_)
    )
}
fn app_error(error: AppError) -> SubjectError {
    if let Some(remote) = remote_error(&error) {
        return remote.subject();
    }
    if matches!(
        error.as_engine_error(),
        Some(cgka_traits::error::EngineError::NotGroupAdmin { .. })
    ) {
        return SubjectError::classified(
            SubjectFailureCategory::ExpectedRefusal,
            "not_group_admin",
            "local identity is not a group administrator",
        );
    }
    let category = match error {
        AppError::Nip46(ref error) => match error {
            Nip46Error::Invalid => SubjectFailureCategory::Protocol,
            Nip46Error::ProxyConfig | Nip46Error::Storage => SubjectFailureCategory::Environment,
            Nip46Error::Unavailable
            | Nip46Error::RelayPublish
            | Nip46Error::Timeout
            | Nip46Error::Busy
            | Nip46Error::Disconnected => SubjectFailureCategory::Resource,
            Nip46Error::Rejected
            | Nip46Error::AccountBound
            | Nip46Error::ClientKeyInUse
            | Nip46Error::Mismatch
            | Nip46Error::Cancelled
            | Nip46Error::LoggedOut
            | Nip46Error::Unsupported
            | Nip46Error::PermissionApprovalRequired
            | Nip46Error::RequestNotFound => SubjectFailureCategory::ExpectedRefusal,
        },
        AppError::UserBlocked
        | AppError::HeldForBlockedAccount
        | AppError::MessageDraftRevisionConflict
        | AppError::AttachmentModeRequired
        | AppError::AttachmentAccountSignedOut
        | AppError::RelayWarningNotDismissible
        | AppError::StaleRelayRepairProposal => SubjectFailureCategory::ExpectedRefusal,
        AppError::RuntimeBusy
        | AppError::AccountSessionBusy
        | AppError::AccountWorkerBusy
        | AppError::AccountWorkerResponseTimedOut
        | AppError::ChatPresentationNotReady
        | AppError::DirectConversationIndexNotReady
        | AppError::RuntimeStopping
        | AppError::RelayCheckRunning
        | AppError::NetworkPolicyUnavailable { .. }
        | AppError::TransportClosed
        | AppError::AccountCatchUp(_)
        | AppError::GroupCatchingUp(_)
        | AppError::GroupCommitUndelivered(_)
        | AppError::GroupCommitPending(_)
        | AppError::FullHistoryRepairIncomplete { .. }
        | AppError::RelayDirectory(_)
        | AppError::DirectoryLookupIncomplete(_)
        | AppError::Publish(_)
        | AppError::EventTooLarge { .. }
        | AppError::BlobStore(_)
        | AppError::MediaUploadTimedOut
        | AppError::MediaDownloadFailed(_)
        | AppError::AuditLogUpload(_)
        | AppError::ExternalSignerUnavailable(_)
        | AppError::ExternalSignerUnanswered(_)
        | AppError::StickerRelay(_)
        | AppError::EmojiSetNetwork(_)
        | AppError::BlockingTask(_) => SubjectFailureCategory::Resource,
        AppError::ProductAnalytics(_)
        | AppError::Json(_)
        | AppError::Hex(_)
        | AppError::InvalidChatPin(_)
        | AppError::InvalidGroupMembershipPage(_)
        | AppError::InvalidCachedIdentityPage(_)
        | AppError::InvalidPublicEventReferences(_)
        | AppError::InvalidMessageDraft(_)
        | AppError::InvalidNetworkPolicy { .. }
        | AppError::InvalidPublicKey
        | AppError::UnexpectedPrivateKey
        | AppError::IdentityKeyMismatch
        | AppError::InvalidKeyPackageEvent(_)
        | AppError::InvalidDirectorySearch(_)
        | AppError::InvalidChatListQuery(_)
        | AppError::InvalidGroupProfile(_)
        | AppError::InvalidAppComponent(_)
        | AppError::InvalidNostrRouting(_)
        | AppError::InvalidGroupAvatarUrl(_)
        | AppError::InvalidEncryptedMedia(_)
        | AppError::MediaReferenceStaleEpoch { .. }
        | AppError::MediaReferenceEpochUnsettled { .. }
        | AppError::MediaAttachmentRejected(_)
        | AppError::MediaUnfetchable(_)
        | AppError::UnsafeMediaFetch(_)
        | AppError::InvalidAppMessagePayload(_)
        | AppError::InvalidSticker(_)
        | AppError::InvalidEmojiSet(_)
        | AppError::EmojiImageUnsupported(_)
        | AppError::InvalidPushToken(_)
        | AppError::InvalidPushServer(_)
        | AppError::InvalidPushGossip(_)
        | AppError::InvalidRelayTelemetrySettings(_)
        | AppError::InvalidAuditLogFile(_) => SubjectFailureCategory::Protocol,
        AppError::MissingKeyPackage { .. }
        | AppError::IncompatibleKeyPackage(_)
        | AppError::MissingMemberInboxRoute(_)
        | AppError::UnknownGroup(_)
        | AppError::GroupInviteNotPending
        | AppError::PeerPqKeyUnconfirmed
        | AppError::GroupCreateIncludesCreator
        | AppError::GroupCreateAdminNotMember
        | AppError::GroupInviteIncludesInviter
        | AppError::DeviceGroupRefused(_)
        | AppError::ExperimentalDeviceGroupsRequired
        | AppError::GroupDisbanding(_)
        | AppError::GroupRemoved(_)
        | AppError::MissingDefaultRelays
        | AppError::MissingRelayLists(_)
        | AppError::FollowListUnavailable
        | AppError::FollowListTooLarge
        | AppError::ExternalSignerMismatch
        | AppError::ExternalSignerRejected
        | AppError::MissingDirectoryEntry(_)
        | AppError::NotificationsDisabled
        | AppError::AccountSetupRecoveryRequired
        | AppError::AccountSetupRetryRequired
        | AppError::OnboardingActionUnavailable
        | AppError::OnboardingRequired
        | AppError::AccountSetupResetNotApplicable
        | AppError::AccountSetupKeyPackageRecoveryAvailable
        | AppError::ReactionNotFound
        | AppError::StickerNotFound
        | AppError::StickerImport(_)
        | AppError::StickerExternalSignerImportUnsupported
        | AppError::EmojiSetNotFound
        | AppError::EmojiImageTooLarge(_)
        | AppError::EmojiSetLimit(_)
        | AppError::EmojiSetChanged { .. }
        | AppError::EmojiSetInstallCancelled
        | AppError::InvalidReportedPublicKey
        | AppError::CannotReportSelf
        | AppError::ModerationReportRateLimited
        | AppError::InvalidEditTarget => SubjectFailureCategory::ExpectedRefusal,
        AppError::Account(_)
        | AppError::AccountHome(_)
        | AppError::Session(_)
        | AppError::Storage(_)
        | AppError::Transport(_)
        | AppError::Io(_)
        | AppError::Sqlite(_)
        | AppError::CreatedGroupProjectionUnavailable(_)
        | AppError::CreatedGroupMemberReportUnavailable(_)
        | AppError::SqlcipherKeyDerivation(_)
        | AppError::BlockListUnavailable
        | AppError::BlockPublicationUncertain
        | AppError::ModerationReportingNotConfigured
        | AppError::InvalidModerationReportConfig(_)
        | AppError::NoUsableRelay
        | AppError::RatchetTreeBlobUploadFailed => SubjectFailureCategory::Environment,
    };
    SubjectError::classified(
        category,
        "app_runtime_operation_failed",
        format!(
            "application runtime operation failed: {}",
            app_error_kind(&error)
        ),
    )
}

fn environment_error(error: impl std::fmt::Display) -> SubjectError {
    SubjectError::new("app_runtime_environment", error.to_string())
}

fn relay_control_error(error: RelayControlError) -> SubjectError {
    let category = match error.code {
        "relay_publication_cursor_invalid"
        | "relay_action_publication_timeout"
        | "relay_action_publication_count_mismatch"
        | "relay_action_publication_identity_mismatch"
        | "relay_action_publication_identity_count_mismatch" => SubjectFailureCategory::Environment,
        _ => SubjectFailureCategory::ExpectedRefusal,
    };
    SubjectError::classified(category, error.code, error.message)
}

fn block_on_subject<F>(future: F) -> Result<(), SubjectError>
where
    F: std::future::Future<Output = Result<(), SubjectError>>,
{
    let handle = tokio::runtime::Handle::try_current().map_err(|_| {
        SubjectError::classified(
            SubjectFailureCategory::Environment,
            "tokio_runtime_missing",
            "app-runtime adapter requires an active Tokio runtime",
        )
    })?;
    if handle.runtime_flavor() != tokio::runtime::RuntimeFlavor::MultiThread {
        return Err(SubjectError::classified(
            SubjectFailureCategory::ExpectedRefusal,
            "tokio_runtime_flavor_unsupported",
            "blocking app-runtime adapter operations require a multi-thread Tokio runtime",
        ));
    }
    tokio::task::block_in_place(|| handle.block_on(future))
}

fn walk_file_bytes(root: &Path) -> Vec<u64> {
    let mut files = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(walk_file_bytes(&path));
        } else if let Ok(metadata) = entry.metadata() {
            files.push(metadata.len());
        }
    }
    files
}

fn participant_root() -> Result<TempDir, SubjectError> {
    let root = tempfile::Builder::new()
        .prefix("marmot-app-conformance-")
        .tempdir()
        .map_err(environment_error)?;
    fs_private::create_dir_all_private(root.path()).map_err(environment_error)?;
    Ok(root)
}

async fn create_participant_identity(
    runtime: &MarmotAppRuntime,
    relay_urls: &[String],
    import_nsec: Option<String>,
) -> Result<String, AppError> {
    let endpoints = relay_urls
        .iter()
        .cloned()
        .map(TransportEndpoint::from)
        .collect::<Vec<_>>();
    crate::node_protocol::setup_runtime_identity(runtime, endpoints, import_nsec).await
}

/// Where one participant's runtime runs.
#[derive(Clone, Copy)]
enum Seat {
    /// Its own process, with today's recovery.
    Process,
    /// This process, so probes can overlap.
    InProcess,
}

impl Seat {
    fn new(in_process: bool) -> Self {
        if in_process {
            Self::InProcess
        } else {
            Self::Process
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal participant constructor forwards harness options"
)]
async fn make_participant(
    root: &Path,
    relay_urls: &[String],
    relay_max_event_bytes: u64,
    blossom_endpoints: &[String],
    settlement_ms: Option<u64>,
    maintenance: Option<MaintenanceTiming>,
    suites: ClientSuites,
    seat: Seat,
    create_identity: bool,
    import_nsec: Option<String>,
) -> Result<
    (
        ParticipantApp,
        ParticipantRuntime,
        Option<broadcast::Receiver<MarmotAppEvent>>,
        String,
    ),
    AppError,
> {
    match seat {
        Seat::InProcess => {}
        Seat::Process => {
            let (app, runtime, account) =
                process_backend::remote_participant(process_backend::Init {
                    root: root.to_path_buf(),
                    relay_url: relay_urls[0].clone(),
                    extra_relay_urls: relay_urls[1..].to_vec(),
                    blossom_endpoints: blossom_endpoints.to_vec(),
                    relay_max_event_bytes: Some(relay_max_event_bytes),
                    settlement_ms,
                    immediate_maintenance: maintenance.is_some(),
                    post_quantum: match suites {
                        ClientSuites::PostQuantum(tiers) => {
                            Some((tiers.direct_messages, tiers.multi_member_groups))
                        }
                        ClientSuites::Shipped | ClientSuites::Classical => None,
                    },
                    classical: matches!(suites, ClientSuites::Classical),
                    create_identity,
                    import_nsec,
                })
                .await?;
            return Ok((app, runtime, None, account));
        }
    }
    let app = app_for_root(
        root,
        relay_urls,
        relay_max_event_bytes,
        blossom_endpoints,
        settlement_ms,
        maintenance,
        suites,
    );
    let runtime = MarmotAppRuntime::new(app.clone());
    runtime.start().await?;
    let account = if create_identity {
        create_participant_identity(&runtime, relay_urls, import_nsec).await?
    } else {
        runtime
            .accounts()
            .managed_accounts()?
            .into_iter()
            .next()
            .ok_or_else(|| AppError::Io(std::io::Error::other("missing scenario identity")))?
            .account_id_hex
    };
    let events = runtime.subscribe();
    Ok((
        ParticipantApp::Local(Box::new(app)),
        ParticipantRuntime::Local(Box::new(runtime)),
        Some(events),
        account,
    ))
}

async fn refresh_participant_cached_group(
    participant: &mut Participant,
    group_label: &str,
    group_id: &GroupId,
    strict: bool,
) -> Result<(), SubjectError> {
    if !participant.online {
        return Ok(());
    }
    // A future invitee can repair its account before it has this
    // group's projection. Keep it on the real relay, but don't query
    // MLS state for a group it has never joined. Explicit observation
    // of that absent group still fails instead of inventing a state.
    if participant
        .app
        .group(&participant.account_id, &hex::encode(group_id.as_slice()))
        .map_err(app_error)?
        .is_none()
    {
        participant.cached_members.remove(group_label);
        participant.cached_mls.remove(group_label);
        drain_runtime_events(participant)?;
        return Ok(());
    }
    let members = match participant
        .runtime()?
        .group_members(&participant.account_id, group_id)
        .await
    {
        Ok(members) => members,
        // On background catch-up/tick paths (`!strict`), a pending
        // invite row or a group just removed/unlinked in the worker
        // can exist in `app.group(...)` while absent from active MLS
        // state. Clear cached state so explicit observations and
        // predicates (`strict` / `layered_observation`) still fail
        // closed with `unknown_group`.
        Err(AppError::UnknownGroup(_)) if !strict => {
            participant.cached_members.remove(group_label);
            participant.cached_mls.remove(group_label);
            drain_runtime_events(participant)?;
            return Ok(());
        }
        Err(error) => {
            record_failure(participant, &error);
            let mut error = app_error(error);
            error.message = format!("reading group members: {}", error.message);
            return Err(error);
        }
    };
    participant.cached_members.insert(
        group_label.to_owned(),
        members
            .into_iter()
            .map(|member| member.member_id_hex)
            .collect(),
    );
    let state = match participant
        .runtime()?
        .group_mls_state(&participant.account_id, group_id)
        .await
    {
        Ok(state) => state,
        Err(AppError::UnknownGroup(_)) if !strict => {
            participant.cached_members.remove(group_label);
            participant.cached_mls.remove(group_label);
            drain_runtime_events(participant)?;
            return Ok(());
        }
        Err(error) => {
            record_failure(participant, &error);
            let mut error = app_error(error);
            error.message = format!("reading group MLS state: {}", error.message);
            return Err(error);
        }
    };
    participant.cached_mls.insert(
        group_label.to_owned(),
        CachedMlsProtocolState {
            epoch: state.epoch,
            ciphersuite: state.ciphersuite,
            required_app_components: state.required_app_components,
            member_count: state.member_count as usize,
            leaf_count: state.leaf_count,
        },
    );
    drain_runtime_events(participant)?;
    Ok(())
}

fn build_layered_observation(
    client: &str,
    participant: &mut Participant,
    group_label: &str,
    group_id: &GroupId,
    participant_by_account: &BTreeMap<String, String>,
) -> Result<AppRuntimeObservationV1, SubjectError> {
    drain_runtime_events(participant)?;
    let group_id_hex = hex::encode(group_id.as_slice());
    let group = participant
        .app
        .group(&participant.account_id, &group_id_hex)
        .map_err(app_error)?
        .ok_or_else(|| SubjectError::new("unknown_group", "group projection is missing"))?;
    let Some(members) = participant.cached_members.get(group_label).cloned() else {
        return Err(SubjectError::classified(
            SubjectFailureCategory::ExpectedRefusal,
            "unknown_group",
            "group MLS member state is unavailable",
        ));
    };
    let mut members = members
        .into_iter()
        .map(|account| {
            participant_by_account
                .get(&account)
                .cloned()
                .unwrap_or_else(|| opaque_public_identity(&account))
        })
        .collect::<Vec<_>>();
    members.sort();
    let mut admins = group
        .admin_policy
        .admins
        .iter()
        .map(|account| {
            participant_by_account
                .get(account)
                .cloned()
                .unwrap_or_else(|| opaque_public_identity(account))
        })
        .collect::<Vec<_>>();
    admins.sort();
    let Some(cached) = participant.cached_mls.get(group_label) else {
        return Err(SubjectError::classified(
            SubjectFailureCategory::ExpectedRefusal,
            "unknown_group",
            "group MLS state is unavailable",
        ));
    };
    let epoch = cached.epoch;
    let ciphersuite = cached.ciphersuite;
    let required_app_components = cached.required_app_components.clone();
    let (member_count, leaf_count) = (cached.member_count, cached.leaf_count);
    let protocol = public_protocol_projection(
        epoch,
        ciphersuite,
        required_app_components,
        members,
        admins,
        group.profile.name.clone(),
        group.profile.description.clone(),
        member_count,
        leaf_count,
    );
    let messages = participant
        .app
        .messages_with_query(
            &participant.account_id,
            AppMessageQuery {
                group_id_hex: Some(group_id_hex),
                kinds: None,
                limit: None,
            },
        )
        .map_err(app_error)?;
    let mut visible = messages
        .iter()
        .filter(|message| !message.invalidated)
        .collect::<Vec<_>>();
    visible.sort_by(|left, right| left.message_id_hex.cmp(&right.message_id_hex));
    let mut invalidated = messages
        .iter()
        .filter(|message| message.invalidated)
        .map(|message| message.message_id_hex.clone())
        .collect::<Vec<_>>();
    invalidated.sort();
    let status = participant
        .app
        .status(&participant.account_id)
        .map_err(app_error)?;
    let database_bytes = std::fs::metadata(&status.projections.account.path)
        .ok()
        .map(|metadata| metadata.len());
    Ok(AppRuntimeObservationV1 {
        schema_version: APP_RUNTIME_OBSERVATION_SCHEMA_VERSION.into(),
        participant: client.into(),
        protocol,
        application: AppRuntimeApplicationProjectionV1 {
            visible_message_ids: visible
                .iter()
                .map(|message| message.message_id_hex.clone())
                .collect(),
            visible_plaintexts: visible
                .iter()
                .filter(|message| {
                    message.kind == cgka_traits::app_event::MARMOT_APP_EVENT_KIND_CHAT
                })
                .map(|message| message.plaintext.clone())
                .collect(),
            invalidated_message_ids: invalidated,
            pending_confirmation: group.pending_confirmation,
            stored_member_count: group.member_count,
            runtime_events_observed: participant.runtime_events_observed,
        },
        local: AppRuntimeLocalDiagnosticsV1 {
            online: participant.online,
            catch_up_attempts: participant.catch_up_attempts,
            history_repairs_without_coverage: participant.history_repairs_without_coverage,
            reopen_count: participant.reopen_count,
            retryable_failures: participant.retryable_failures,
            terminal_failures: participant.terminal_failures,
            database_exists: status.projections.account.exists,
            database_encrypted: status.projections.account.encrypted,
            database_bytes,
            last_error_kind: participant.last_error_kind.clone(),
            background_errors: participant.background_errors.clone(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_group_tolerance_preserves_refusal_boundary() {
        assert!(tolerates_unknown_group(&SubjectError::new(
            "unknown_group",
            "group unavailable"
        )));
        assert!(tolerates_unknown_group(&SubjectError::classified(
            SubjectFailureCategory::ExpectedRefusal,
            "wrapped_refusal",
            "public observation: unknown_group"
        )));
        for error in [
            SubjectError::new("wrapped_refusal", "public observation: unknown_group"),
            SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "wrapped_refusal",
                "public observation: permission_denied",
            ),
            SubjectError::classified(
                SubjectFailureCategory::ExpectedRefusal,
                "wrapped_refusal",
                "unknown_group: unexpected trailing detail",
            ),
        ] {
            assert!(!tolerates_unknown_group(&error), "{error}");
        }
    }

    #[test]
    fn public_group_checkpoint_allows_maintenance_epochs_but_rejects_semantic_drift() {
        let members = vec!["alice".into(), "bob".into()];
        let admins = vec!["alice".into()];
        let state = public_protocol_projection(
            7,
            cgka_traits::DEFAULT_CIPHERSUITE_ID,
            vec![0x8009, 0x8011],
            members.clone(),
            admins.clone(),
            "name".into(),
            "description".into(),
            2,
            2,
        );
        let states = vec![state.clone(), state];
        let matches = |states: &[AppRuntimeProtocolProjectionV1]| {
            public_group_states_match(states, &members, &admins, "name", "description", 3)
        };
        assert!(matches(&states)); // Additional epochs do not change the requested state.
        assert!(!matches(&[]));
        for mutation in 0..10 {
            let mut wrong = states.clone();
            match mutation {
                0 => wrong[1].member_identities[1] = "carol".into(), // Same count, wrong person.
                1 => wrong[1].admin_identities[0] = "bob".into(),
                2 => wrong[1].group_name.push_str("-stale"),
                3 => wrong[1].group_description.clear(),
                4 => wrong[1].member_count = 3,
                5 => wrong[1].epoch += 1, // Must agree at the same checkpoint.
                6 => wrong[1].ciphersuite = 0x0020,
                7 => wrong[1].required_app_components.push(0x8010),
                8 => wrong[1].leaf_count = 3,
                _ => wrong.iter_mut().for_each(|state| state.epoch = 2),
            }
            assert!(
                !matches(&wrong),
                "mutation {mutation} escaped the public oracle"
            );
        }
    }

    #[test]
    fn app_errors_are_classified_without_serializing_inner_details() {
        let marker = "private-storage-path";
        let incomplete = AppError::DirectoryLookupIncomplete(marker.into());
        assert!(app_error_retryable(&incomplete));
        assert_eq!(app_error_kind(&incomplete), "directory_lookup_incomplete");
        let incomplete = app_error(incomplete);
        assert_eq!(incomplete.category, SubjectFailureCategory::Resource);
        assert!(!incomplete.message.contains(marker));
        let environment = app_error(AppError::SqlcipherKeyDerivation(marker.into()));
        assert_eq!(environment.category, SubjectFailureCategory::Environment);
        assert!(!environment.message.contains(marker));

        let protocol = app_error(AppError::InvalidGroupProfile(marker.into()));
        assert_eq!(protocol.category, SubjectFailureCategory::Protocol);
        assert!(!protocol.message.contains(marker));

        let denied = app_error(AppError::Account(marmot_app::AccountError::Engine(
            cgka_traits::error::EngineError::NotGroupAdmin {
                group_id: GroupId::new(marker.as_bytes().to_vec()),
            },
        )));
        assert_eq!(denied.category, SubjectFailureCategory::ExpectedRefusal);
        assert_eq!(denied.code, "not_group_admin");
        assert!(!denied.message.contains(marker));
        for failure in [
            AppError::EventTooLarge {
                artifact: marmot_app::OversizedArtifact::Commit,
                size_class: marmot_app::EventSizeClass::Under64Kib,
            },
            AppError::RuntimeBusy,
            AppError::FullHistoryRepairIncomplete {
                reason: marmot_app::FullHistoryRepairIncompleteReason::CoverageUnproven,
                delivery_loss_pending: true,
            },
            AppError::AccountWorkerResponseTimedOut,
            AppError::ChatPresentationNotReady,
        ] {
            let resource = app_error(failure);
            assert_eq!(resource.category, SubjectFailureCategory::Resource);
            assert_ne!(resource.code, denied.code);
        }
        assert_ne!(environment.code, denied.code);

        // Sticker failures keep stable labels and never serialize their details.
        for (failure, kind, category) in [
            (
                AppError::InvalidSticker(marker.into()),
                "invalid_sticker",
                SubjectFailureCategory::Protocol,
            ),
            (
                AppError::StickerNotFound,
                "sticker_not_found",
                SubjectFailureCategory::ExpectedRefusal,
            ),
            (
                AppError::StickerRelay(marker.into()),
                "sticker_relay",
                SubjectFailureCategory::Resource,
            ),
            (
                AppError::StickerImport(marker.into()),
                "sticker_import",
                SubjectFailureCategory::ExpectedRefusal,
            ),
            (
                AppError::StickerExternalSignerImportUnsupported,
                "sticker_external_signer_import_unsupported",
                SubjectFailureCategory::ExpectedRefusal,
            ),
            (
                AppError::InvalidEmojiSet(marker.into()),
                "invalid_emoji_set",
                SubjectFailureCategory::Protocol,
            ),
            (
                AppError::EmojiSetNotFound,
                "emoji_set_not_found",
                SubjectFailureCategory::ExpectedRefusal,
            ),
            (
                AppError::EmojiSetNetwork(marker.into()),
                "emoji_set_network",
                SubjectFailureCategory::Resource,
            ),
            (
                AppError::EmojiImageTooLarge(marker.into()),
                "emoji_image_too_large",
                SubjectFailureCategory::ExpectedRefusal,
            ),
            (
                AppError::EmojiImageUnsupported(marker.into()),
                "emoji_image_unsupported",
                SubjectFailureCategory::Protocol,
            ),
            (
                AppError::EmojiSetLimit(marker.into()),
                "emoji_set_limit",
                SubjectFailureCategory::ExpectedRefusal,
            ),
            (
                AppError::EmojiSetChanged {
                    current_event_id_hex: marker.into(),
                },
                "emoji_set_changed",
                SubjectFailureCategory::ExpectedRefusal,
            ),
            (
                AppError::EmojiSetInstallCancelled,
                "emoji_set_install_cancelled",
                SubjectFailureCategory::ExpectedRefusal,
            ),
            (
                AppError::Storage(StorageError::Busy(marker.into())),
                "storage_busy",
                SubjectFailureCategory::Environment,
            ),
            (
                AppError::Storage(StorageError::Corruption(marker.into())),
                "storage_corruption",
                SubjectFailureCategory::Environment,
            ),
        ] {
            assert_eq!(app_error_kind(&failure), kind);
            let classified = app_error(failure);
            assert_eq!(classified.category, category, "{kind}");
            assert!(
                !classified.message.contains(marker),
                "{kind} leaked its details"
            );
        }

        assert_eq!(app_error_kind(&AppError::UserBlocked), "user_blocked");
        let blocked = app_error(AppError::UserBlocked);
        assert_eq!(blocked.category, SubjectFailureCategory::ExpectedRefusal);
        assert!(!blocked.message.contains("message_draft_revision_conflict"));

        let conflict = app_error(AppError::MessageDraftRevisionConflict);
        assert_eq!(conflict.category, SubjectFailureCategory::ExpectedRefusal);
        assert_eq!(conflict.code, "app_runtime_operation_failed");
        assert!(conflict.message.contains("message_draft_revision_conflict"));

        let refusal = app_error(AppError::GroupInviteNotPending);
        assert_eq!(refusal.category, SubjectFailureCategory::ExpectedRefusal);
        assert!(!refusal.message.contains(marker));
    }

    #[test]
    fn relay_publication_correlation_failures_are_environment_errors() {
        for code in [
            "relay_publication_cursor_invalid",
            "relay_action_publication_timeout",
            "relay_action_publication_count_mismatch",
            "relay_action_publication_identity_mismatch",
            "relay_action_publication_identity_count_mismatch",
        ] {
            let error = relay_control_error(RelayControlError {
                code,
                message: "normalized relay-control failure",
            });
            assert_eq!(error.code, code);
            assert_eq!(error.category, SubjectFailureCategory::Environment);
        }

        let expected_refusal = relay_control_error(RelayControlError {
            code: "unsupported_relay_selector",
            message: "normalized relay-control refusal",
        });
        assert_eq!(
            expected_refusal.category,
            SubjectFailureCategory::ExpectedRefusal
        );
    }

    #[test]
    fn harness_app_config_never_leaks_live_production_endpoints() {
        let relays = vec!["ws://127.0.0.1:41001/".to_owned()];

        let without_blossom = harness_app_config(&relays, HARNESS_RELAY_MAX_EVENT_BYTES, &[]);
        assert!(
            without_blossom
                .deployment
                .new_group_media_endpoints
                .is_empty()
        );
        assert_eq!(without_blossom.deployment.group_image_endpoint, None);
        assert_eq!(without_blossom.deployment.profile_image_endpoint, None);
        assert!(
            without_blossom
                .deployment
                .recovery_operated_relays
                .is_empty()
        );
        assert!(
            without_blossom
                .deployment
                .discovery_indexer_relays
                .is_empty()
        );
        assert_eq!(without_blossom.deployment.open_ranking, None);
        assert_eq!(
            without_blossom.service_endpoints,
            marmot_app::MarmotServiceEndpoints::default()
        );
        assert!(without_blossom.allow_loopback_relay_endpoints);
        assert!(without_blossom.loopback_only_relay_endpoints);
        assert!(!without_blossom.allow_loopback_blob_endpoints);
        assert_eq!(
            without_blossom.deployment.relay_event_limits,
            vec![marmot_app::RelayEventLimit {
                relay: relays[0].clone(),
                max_event_bytes: HARNESS_RELAY_MAX_EVENT_BYTES,
            }]
        );

        let blossom = vec!["http://127.0.0.1:42001".to_owned()];
        let with_blossom = harness_app_config(&relays, 32_768, &blossom);
        assert_eq!(with_blossom.deployment.new_group_media_endpoints, blossom);
        assert_eq!(
            with_blossom.deployment.group_image_endpoint.as_deref(),
            Some("http://127.0.0.1:42001")
        );
        assert_eq!(
            with_blossom.deployment.profile_image_endpoint.as_deref(),
            Some("http://127.0.0.1:42001")
        );
        assert!(with_blossom.deployment.recovery_operated_relays.is_empty());
        assert!(with_blossom.deployment.discovery_indexer_relays.is_empty());
        assert_eq!(with_blossom.deployment.open_ranking, None);
        assert!(with_blossom.allow_loopback_blob_endpoints);
        assert_eq!(
            with_blossom.deployment.relay_event_limits,
            vec![marmot_app::RelayEventLimit {
                relay: relays[0].clone(),
                max_event_bytes: 32_768,
            }]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn catch_up_tolerates_unknown_group_while_explicit_observations_stay_strict() {
        fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
            fs_private::create_dir_all_private(dst).unwrap();
            for entry in std::fs::read_dir(src).unwrap() {
                let entry = entry.unwrap();
                let target = dst.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy_dir_recursive(&entry.path(), &target);
                } else {
                    let bytes = std::fs::read(entry.path()).unwrap();
                    fs_private::write_private(&target, &bytes).unwrap();
                }
            }
        }

        let relay = nostr_sdk::local_relay::LocalRelay::builder().build();
        relay.run().await.unwrap();
        let relay_urls = vec![relay.url().await.to_string()];

        let root = tempfile::tempdir().unwrap();
        fs_private::create_dir_all_private(root.path()).unwrap();
        let (_init_app, init_runtime, _init_events, account_id) = make_participant(
            root.path(),
            &relay_urls,
            HARNESS_RELAY_MAX_EVENT_BYTES,
            &[],
            None,
            None,
            ClientSuites::Shipped,
            Seat::InProcess,
            true,
            None,
        )
        .await
        .unwrap();
        init_runtime.shutdown_and_close().await.unwrap();

        // Snapshot Alice's account home before group creation so we can open a
        // real runtime for the same account that lacks the group's MLS state.
        let stale_root = tempfile::tempdir().unwrap();
        copy_dir_recursive(root.path(), stale_root.path());

        let (app, runtime, events, reopened_account_id) = make_participant(
            root.path(),
            &relay_urls,
            HARNESS_RELAY_MAX_EVENT_BYTES,
            &[],
            None,
            None,
            ClientSuites::Shipped,
            Seat::InProcess,
            false,
            None,
        )
        .await
        .unwrap();
        assert_eq!(reopened_account_id, account_id);

        let group_id = runtime
            .create_group(&account_id, "orphan-projection", &[], None)
            .await
            .unwrap();
        let group_hex = hex::encode(group_id.as_slice());

        let mut participant = Participant {
            app,
            runtime: Some(runtime),
            events,
            account_id: account_id.clone(),
            online: true,
            catch_up_attempts: 0,
            history_repairs_without_coverage: 0,
            reopen_count: 0,
            retryable_failures: 0,
            terminal_failures: 0,
            last_error_kind: None,
            background_errors: Vec::new(),
            runtime_events_observed: 0,
            superseded_group_changes: Vec::new(),
            cached_members: BTreeMap::new(),
            cached_mls: BTreeMap::new(),
            offline_observation: None,
            suites: ClientSuites::Shipped,
            root,
        };
        let mut participant_by_account = BTreeMap::new();
        participant_by_account.insert(account_id.clone(), "alice".to_owned());

        refresh_participant_cached_group(&mut participant, "main", &group_id, true)
            .await
            .expect("strict refresh succeeds when MLS state exists");
        let ok_obs = build_layered_observation(
            "alice",
            &mut participant,
            "main",
            &group_id,
            &participant_by_account,
        )
        .expect("layered observation succeeds when cached MLS state is populated");
        assert_eq!(ok_obs.protocol.member_count, 1);

        // Swap only the runtime to the pre-group home so `app.group(...)` still
        // has the persisted projection while `runtime.group_members(...)`
        // returns `AppError::UnknownGroup`.
        let (_stale_app, stale_runtime, _stale_events, stale_account_id) = make_participant(
            stale_root.path(),
            &relay_urls,
            HARNESS_RELAY_MAX_EVENT_BYTES,
            &[],
            None,
            None,
            ClientSuites::Shipped,
            Seat::InProcess,
            false,
            None,
        )
        .await
        .unwrap();
        assert_eq!(stale_account_id, account_id);

        assert!(
            participant
                .app
                .group(&account_id, &group_hex)
                .unwrap()
                .is_some(),
            "group projection exists in app storage"
        );
        let original_runtime = participant.runtime.replace(stale_runtime);
        assert!(matches!(
            participant
                .runtime()
                .unwrap()
                .group_members(&account_id, &group_id)
                .await,
            Err(AppError::UnknownGroup(_))
        ));

        // Background catch-up (`strict = false`) tolerates UnknownGroup and
        // clears cached MLS state instead of aborting background catch-up.
        refresh_participant_cached_group(&mut participant, "main", &group_id, false)
            .await
            .expect("background refresh tolerates UnknownGroup when projection exists");
        assert!(!participant.cached_members.contains_key("main"));
        assert!(!participant.cached_mls.contains_key("main"));

        // Explicit observations and predicates must fail closed rather than
        // fabricating protocol state from the persisted projection alone.
        let layered_err = build_layered_observation(
            "alice",
            &mut participant,
            "main",
            &group_id,
            &participant_by_account,
        )
        .expect_err("layered_observation rejects missing MLS cache");
        assert_eq!(layered_err.code, "unknown_group", "{layered_err}");

        let strict_err =
            refresh_participant_cached_group(&mut participant, "main", &group_id, true)
                .await
                .expect_err("explicit strict refresh fails on UnknownGroup");
        assert!(tolerates_unknown_group(&strict_err), "{strict_err}");
        assert!(
            strict_err.message.contains("reading group members"),
            "{strict_err}"
        );

        let swapped = participant.runtime.take().unwrap();
        swapped.shutdown_and_close().await.unwrap();
        if let Some(orig) = original_runtime {
            orig.shutdown_and_close().await.unwrap();
        }
    }
}

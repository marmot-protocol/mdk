//! Public app API bridge; the scenario coordinator never opens child storage.
use super::process_io::{ProcessClient, WireError};
use crate::node_protocol::{DeviceLinkSnapshotV1, LinkedDeviceV1, UnrecognizedSignInV1};
use cgka_traits::engine::GroupEvent;
use cgka_traits::{GroupId, MessageId};
use marmot_app::{
    AppCreateGroupOptions, AppError, AppGroupMemberRecord, AppGroupMlsState, AppGroupRecord,
    AppMessageQuery, AppPerformanceSnapshot, AppStatus, DeviceLinkChoices, DeviceSecurityStatus,
    GroupRecoveryStatus, MarmotApp, MarmotAppRuntime, MemberResolutionPolicy, PeerPqKeyAlert,
    PushPlatform,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

pub(crate) fn require_member_operation<T>(
    result: marmot_app::GroupMemberResult<T>,
) -> Result<T, AppError> {
    result.operation.ok_or_else(|| {
        AppError::Io(std::io::Error::other(
            "scenario member operation unavailable",
        ))
    })
}

#[derive(Clone)]
pub(super) enum ParticipantApp {
    Local(Box<MarmotApp>),
    Remote(ProcessClient),
}
#[derive(Clone)]
pub(super) enum ParticipantRuntime {
    Local(Box<MarmotAppRuntime>),
    Remote(ProcessClient),
}

/// Only fields consumed by scenario commands, never private MLS state.
#[derive(Serialize, Deserialize)]
pub(super) struct SendReceipt {
    pub published: usize,
    pub message_ids: Vec<String>,
}
impl From<marmot_app::SendSummary> for SendReceipt {
    fn from(s: marmot_app::SendSummary) -> Self {
        Self {
            published: s.published,
            message_ids: s.message_ids,
        }
    }
}
/// An executed repair pass is distinct from a certificate of history coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum HistoryRepairOutcome {
    Complete,
    CoverageUnproven,
}

pub(crate) fn history_repair_outcome(
    result: Result<(), AppError>,
) -> Result<HistoryRepairOutcome, AppError> {
    match result {
        Ok(()) => Ok(HistoryRepairOutcome::Complete),
        Err(error)
            if matches!(
                error.full_history_repair_incomplete(),
                Some((
                    marmot_app::FullHistoryRepairIncompleteReason::CoverageUnproven
                        | marmot_app::FullHistoryRepairIncompleteReason::BelowRetentionWindow,
                    false,
                ))
            ) =>
        {
            Ok(HistoryRepairOutcome::CoverageUnproven)
        }
        Err(error) => Err(error),
    }
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct EventSummary {
    pub count: usize,
    pub errors: Vec<String>,
    #[serde(default)]
    pub superseded_group_changes: Vec<(GroupId, super::SupersededGroupChange)>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Init {
    pub root: std::path::PathBuf,
    pub relay_url: String,
    /// Further endpoints of the same relay process.
    #[serde(default)]
    pub extra_relay_urls: Vec<String>,
    #[serde(default)]
    pub blossom_endpoints: Vec<String>,
    #[serde(default)]
    pub relay_max_event_bytes: Option<u64>,
    pub settlement_ms: Option<u64>,
    pub immediate_maintenance: bool,
    /// Post-quantum suite configured, with the automatic `ReInit` upgrade on
    /// for (direct messages, multi-member groups).
    #[serde(default)]
    pub post_quantum: Option<(bool, bool)>,
    /// `0x0001` alone while no post-quantum suite is configured.
    #[serde(default)]
    pub classical: bool,
    pub create_identity: bool,
    /// Optional Nostr secret key (`nsec1...` or hex) to sign this device into
    /// a shared multi-device account on first launch.
    #[serde(default)]
    pub import_nsec: Option<String>,
}
/// Every record in the forensic audit files, one JSON value per line.
fn read_audit_records(files: &[marmot_app::AuditLogFile]) -> Result<Vec<Value>, AppError> {
    let mut records = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file.path)?;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            records.push(serde_json::from_str(line)?);
        }
    }
    Ok(records)
}

async fn audit_records(runtime: &MarmotAppRuntime) -> Result<Vec<Value>, AppError> {
    let files = runtime.audit_log_files()?;
    tokio::task::spawn_blocking(move || read_audit_records(&files))
        .await
        .map_err(|error| AppError::Io(std::io::Error::other(error)))?
}

/// Count the queued intents the engine refuses at drain, from `events`, until
/// the runtime closes.
fn tally_queued_intent_refusals(
    mut events: tokio::sync::broadcast::Receiver<marmot_app::MarmotAppEvent>,
    refusals: Arc<Mutex<super::QueuedIntentRefusals>>,
) {
    use tokio::sync::broadcast::error::RecvError;
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(marmot_app::MarmotAppEvent::GroupEvent(event)) => {
                    if let GroupEvent::QueuedIntentRefused {
                        intent_kind,
                        reason,
                        ..
                    } = event.event
                    {
                        let mut refusals = refusals.lock().expect("refusal tally lock");
                        let key = format!("{intent_kind}:{reason}");
                        *refusals.by_kind_and_reason.entry(key).or_default() += 1;
                    }
                }
                Ok(_) => {}
                Err(RecvError::Lagged(missed)) => {
                    refusals.lock().expect("refusal tally lock").lagged_events += missed;
                }
                Err(RecvError::Closed) => break,
            }
        }
    });
}

impl ParticipantRuntime {
    pub async fn set_audit_log(&self, enabled: bool) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r
                .set_audit_log_settings(marmot_app::AuditLogSettings { enabled })
                .await
                .map(drop),
            Self::Remote(p) => p
                .call_async("set_audit_log", json!([enabled]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn audit_records(&self) -> Result<Vec<Value>, AppError> {
        match self {
            Self::Local(r) => audit_records(r).await,
            Self::Remote(p) => p
                .call_async("audit_records", json!([]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn queued_intent_refusals(&self) -> Result<super::QueuedIntentRefusals, AppError> {
        match self {
            // The harness doesn't tally an in-process participant's events.
            Self::Local(_) => Err(AppError::Io(std::io::Error::other(
                "queued intent refusals are tallied in participant processes",
            ))),
            Self::Remote(p) => p
                .call_async("queued_intent_refusals", json!([]))
                .await
                .map_err(WireError::app),
        }
    }
    pub fn drain_events(&self) -> Result<EventSummary, AppError> {
        match self {
            Self::Local(_) => Ok(EventSummary::default()),
            Self::Remote(p) => p.call("events", json!([])).map_err(WireError::app),
        }
    }
    pub fn app_performance_snapshot(&self) -> Result<AppPerformanceSnapshot, AppError> {
        match self {
            Self::Local(r) => Ok(r.app_performance_snapshot()),
            Self::Remote(p) => p.call("performance", json!([])).map_err(WireError::app),
        }
    }
    pub async fn shutdown_and_close(&self) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r.shutdown_and_close().await,
            Self::Remote(p) => {
                let close = p.call_async::<()>("close", json!([])).await;
                let exit = p.reap();
                close.map_err(WireError::app)?;
                exit.map_err(WireError::app)
            }
        }
    }
    pub async fn accept_group_invite_retrying_busy(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<(), AppError> {
        match self {
            Self::Local(r) => super::accept_group_invite_retrying_busy(r, account, group).await,
            Self::Remote(p) => p
                .call_async("accept_group_invite_retrying_busy", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn catch_up_accounts(&self) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r.catch_up_accounts().await,
            Self::Remote(p) => p
                .call_async("catch_up_accounts", json!([]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn repair_full_history(
        &self,
        account: &str,
    ) -> Result<HistoryRepairOutcome, AppError> {
        match self {
            Self::Local(r) => history_repair_outcome(r.repair_full_history(account).await),
            Self::Remote(p) => p
                .call_async("repair_full_history", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn pause_maintenance(&self, account: &str) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r.pause_maintenance(account).await,
            Self::Remote(p) => p
                .call_async("pause_maintenance", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn resume_maintenance(&self, account: &str) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r.resume_maintenance(account).await,
            Self::Remote(p) => p
                .call_async("resume_maintenance", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn create_group(
        &self,
        account: &str,
        name: &str,
        members: &[String],
        description: Option<String>,
    ) -> Result<GroupId, AppError> {
        match self {
            Self::Local(r) => r
                .create_group_with_options(
                    account,
                    name,
                    members,
                    AppCreateGroupOptions {
                        description: description.unwrap_or_default(),
                        member_resolution: MemberResolutionPolicy::Atomic,
                        ..Default::default()
                    },
                )
                .await
                .and_then(require_member_operation),
            Self::Remote(p) => p
                .call_async("create_group", json!([account, name, members, description]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn group_members(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<Vec<AppGroupMemberRecord>, AppError> {
        match self {
            Self::Local(r) => r.group_members(account, group).await,
            Self::Remote(p) => p
                .call_async("group_members", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn group_mls_state(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<AppGroupMlsState, AppError> {
        match self {
            Self::Local(r) => r.group_mls_state(account, group).await,
            Self::Remote(p) => p
                .call_async("group_mls_state", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn group_recovery_status(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<GroupRecoveryStatus, AppError> {
        match self {
            Self::Local(r) => r.group_recovery_status(account, group).await,
            Self::Remote(p) => p
                .call_async("group_recovery_status", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn account_recovery_status(
        &self,
        account: &str,
    ) -> Result<marmot_app::AccountRecoveryStatus, AppError> {
        match self {
            Self::Local(r) => r.account_recovery_status(account).await,
            Self::Remote(p) => p
                .call_async("account_recovery_status", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    /// [`marmot_app::worker_fences::worker_startup_finished`].
    pub async fn worker_startup_finished(&self, account: &str) -> Result<(), AppError> {
        match self {
            Self::Local(r) => marmot_app::worker_fences::worker_startup_finished(r, account).await,
            Self::Remote(p) => p
                .call_async("worker_startup_finished", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    /// [`marmot_app::worker_fences::worker_round_trip`].
    pub async fn worker_round_trip(&self, account: &str) -> Result<(), AppError> {
        match self {
            Self::Local(r) => marmot_app::worker_fences::worker_round_trip(r, account).await,
            Self::Remote(p) => p
                .call_async("worker_round_trip", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn confirm_group_rejoin(
        &self,
        account: &str,
        welcome: &MessageId,
        token: &[u8],
    ) -> Result<GroupRecoveryStatus, AppError> {
        match self {
            Self::Local(r) => r.confirm_group_rejoin(account, welcome, token).await,
            Self::Remote(p) => p
                .call_async("confirm_group_rejoin", json!([account, welcome, token]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn schedule_manual_self_update(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<String, AppError> {
        match self {
            Self::Local(r) => r.schedule_manual_self_update(account, group).await,
            Self::Remote(p) => p
                .call_async("schedule_manual_self_update", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn maintenance_status(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<cgka_traits::GroupMaintenanceStatus, AppError> {
        match self {
            Self::Local(r) => r.maintenance_status(account, group).await,
            Self::Remote(p) => p
                .call_async("maintenance_status", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn run_due_maintenance(&self, account: &str) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r.run_due_maintenance(account).await.map(|_| ()),
            Self::Remote(p) => p
                .call_async("run_due_maintenance", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn invite_members(
        &self,
        account: &str,
        group: &GroupId,
        members: &[String],
    ) -> Result<SendReceipt, AppError> {
        match self {
            Self::Local(r) => r
                .invite_members_with_initial_admins(
                    account,
                    group,
                    members,
                    &[],
                    MemberResolutionPolicy::Atomic,
                )
                .await
                .and_then(require_member_operation)
                .map(Into::into),
            Self::Remote(p) => p
                .call_async("invite_members", json!([account, group, members]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn remove_members(
        &self,
        account: &str,
        group: &GroupId,
        members: &[String],
    ) -> Result<SendReceipt, AppError> {
        match self {
            Self::Local(r) => r
                .remove_members(account, group, members)
                .await
                .map(Into::into),
            Self::Remote(p) => p
                .call_async("remove_members", json!([account, group, members]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn promote_admin(
        &self,
        account: &str,
        group: &GroupId,
        member: &str,
    ) -> Result<SendReceipt, AppError> {
        match self {
            Self::Local(r) => r
                .promote_admin(account, group, member)
                .await
                .map(Into::into),
            Self::Remote(p) => p
                .call_async("promote_admin", json!([account, group, member]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn demote_admin(
        &self,
        account: &str,
        group: &GroupId,
        member: &str,
    ) -> Result<SendReceipt, AppError> {
        match self {
            Self::Local(r) => r.demote_admin(account, group, member).await.map(Into::into),
            Self::Remote(p) => p
                .call_async("demote_admin", json!([account, group, member]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn self_demote_admin(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<SendReceipt, AppError> {
        match self {
            Self::Local(r) => r.self_demote_admin(account, group).await.map(Into::into),
            Self::Remote(p) => p
                .call_async("self_demote_admin", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn leave_group(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<SendReceipt, AppError> {
        match self {
            Self::Local(r) => r.leave_group(account, group).await.map(Into::into),
            Self::Remote(p) => p
                .call_async("leave_group", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn update_group_profile(
        &self,
        account: &str,
        group: &GroupId,
        name: Option<String>,
        description: Option<String>,
    ) -> Result<SendReceipt, AppError> {
        match self {
            Self::Local(r) => r
                .update_group_profile(account, group, name, description)
                .await
                .map(Into::into),
            Self::Remote(p) => p
                .call_async(
                    "update_group_profile",
                    json!([account, group, name, description]),
                )
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn send_message(
        &self,
        account: &str,
        group: &GroupId,
        payload: Vec<u8>,
    ) -> Result<SendReceipt, AppError> {
        match self {
            Self::Local(r) => r
                .send_message(account, group, payload)
                .await
                .map(Into::into),
            Self::Remote(p) => p
                .call_async("send_message", json!([account, group, payload]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn accept_group_invite(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r.accept_group_invite(account, group).await.map(|_| ()),
            Self::Remote(p) => p
                .call_async("accept_group_invite", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn decline_group_invite(
        &self,
        account: &str,
        group: &GroupId,
    ) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r.decline_group_invite(account, group).await.map(|_| ()),
            Self::Remote(p) => p
                .call_async("decline_group_invite", json!([account, group]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn start_device_link(&self, account: &str) -> Result<DeviceLinkSnapshotV1, AppError> {
        match self {
            Self::Local(r) => r
                .start_device_link(account)
                .await
                .map(|snap| DeviceLinkSnapshotV1::from(&snap)),
            Self::Remote(p) => p
                .call_async("start_device_link", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn device_link_snapshot(
        &self,
        account: &str,
    ) -> Result<DeviceLinkSnapshotV1, AppError> {
        match self {
            Self::Local(r) => r
                .device_link_snapshot(account)
                .await
                .map(|snap| DeviceLinkSnapshotV1::from(&snap)),
            Self::Remote(p) => p
                .call_async("device_link_snapshot", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn link_device(
        &self,
        account: &str,
        prompt_id: &str,
        label: &str,
        add_to_all_chats: bool,
        bring_history: bool,
    ) -> Result<DeviceLinkSnapshotV1, AppError> {
        match self {
            Self::Local(r) => r
                .link_device(
                    account,
                    prompt_id,
                    DeviceLinkChoices {
                        label: label.to_owned(),
                        add_to_all_chats,
                        bring_history,
                    },
                )
                .await
                .map(|snap| DeviceLinkSnapshotV1::from(&snap)),
            Self::Remote(p) => p
                .call_async(
                    "link_device",
                    json!([account, prompt_id, label, add_to_all_chats, bring_history]),
                )
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn confirm_device_link_match(
        &self,
        account: &str,
    ) -> Result<DeviceLinkSnapshotV1, AppError> {
        match self {
            Self::Local(r) => r
                .confirm_device_link_match(account)
                .await
                .map(|snap| DeviceLinkSnapshotV1::from(&snap)),
            Self::Remote(p) => p
                .call_async("confirm_device_link_match", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn linked_devices(&self, account: &str) -> Result<Vec<LinkedDeviceV1>, AppError> {
        match self {
            Self::Local(r) => r
                .linked_devices(account)
                .await
                .map(|devices| devices.iter().map(LinkedDeviceV1::from).collect()),
            Self::Remote(p) => p
                .call_async("linked_devices", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn remove_linked_device(
        &self,
        account: &str,
        slot_id_hex: &str,
    ) -> Result<(), AppError> {
        match self {
            Self::Local(r) => {
                r.remove_linked_device(account, slot_id_hex.to_owned())
                    .await
            }
            Self::Remote(p) => p
                .call_async("remove_linked_device", json!([account, slot_id_hex]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn device_security_status(
        &self,
        account: &str,
    ) -> Result<DeviceSecurityStatus, AppError> {
        match self {
            Self::Local(r) => r.device_security_status(account).await,
            Self::Remote(p) => p
                .call_async("device_security_status", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn check_sign_ins(
        &self,
        account: &str,
    ) -> Result<Vec<UnrecognizedSignInV1>, AppError> {
        match self {
            Self::Local(r) => r
                .check_sign_ins(account)
                .await
                .map(|items| items.iter().map(UnrecognizedSignInV1::from).collect()),
            Self::Remote(p) => p
                .call_async("check_sign_ins", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn unrecognized_sign_ins(
        &self,
        account: &str,
    ) -> Result<Vec<UnrecognizedSignInV1>, AppError> {
        match self {
            Self::Local(r) => r
                .unrecognized_sign_ins(account)
                .await
                .map(|items| items.iter().map(UnrecognizedSignInV1::from).collect()),
            Self::Remote(p) => p
                .call_async("unrecognized_sign_ins", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn peer_pq_key_alerts(&self, account: &str) -> Result<Vec<PeerPqKeyAlert>, AppError> {
        match self {
            Self::Local(r) => r.peer_pq_key_alerts(account).await,
            Self::Remote(p) => p
                .call_async("peer_pq_key_alerts", json!([account]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn confirm_peer_pq_key(
        &self,
        account: &str,
        peer_account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), AppError> {
        match self {
            Self::Local(r) => {
                r.confirm_peer_pq_key(account, peer_account_id_hex, observed_pq_key_hash_hex)
                    .await
            }
            Self::Remote(p) => p
                .call_async(
                    "confirm_peer_pq_key",
                    json!([account, peer_account_id_hex, observed_pq_key_hash_hex]),
                )
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn dismiss_peer_pq_key_alert(
        &self,
        account: &str,
        peer_account_id_hex: &str,
        observed_pq_key_hash_hex: Option<&str>,
    ) -> Result<(), AppError> {
        match self {
            Self::Local(r) => {
                r.dismiss_peer_pq_key_alert(account, peer_account_id_hex, observed_pq_key_hash_hex)
                    .await
            }
            Self::Remote(p) => p
                .call_async(
                    "dismiss_peer_pq_key_alert",
                    json!([account, peer_account_id_hex, observed_pq_key_hash_hex]),
                )
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn set_native_push_enabled(
        &self,
        account: &str,
        enabled: bool,
    ) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r
                .set_native_push_enabled(account, enabled)
                .await
                .map(|_| ()),
            Self::Remote(p) => p
                .call_async("set_native_push_enabled", json!([account, enabled]))
                .await
                .map_err(WireError::app),
        }
    }
    pub async fn upsert_push_registration(
        &self,
        account: &str,
        platform: PushPlatform,
        raw_token: &str,
        server_pubkey_hex: &str,
        relay_hint: Option<String>,
    ) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r
                .upsert_push_registration(
                    account,
                    platform,
                    raw_token,
                    server_pubkey_hex,
                    relay_hint,
                )
                .await
                .map(|_| ()),
            Self::Remote(p) => {
                let platform_label = match platform {
                    PushPlatform::Apns => "apns",
                    PushPlatform::Fcm => "fcm",
                };
                p.call_async(
                    "upsert_push_registration",
                    json!([
                        account,
                        platform_label,
                        raw_token,
                        server_pubkey_hex,
                        relay_hint
                    ]),
                )
                .await
                .map_err(WireError::app)
            }
        }
    }
    pub async fn set_push_server_kem_public_key(
        &self,
        account: &str,
        server_pubkey_hex: &str,
        server_kem_pk: &[u8],
    ) -> Result<(), AppError> {
        match self {
            Self::Local(r) => r
                .set_push_server_kem_public_key(account, server_pubkey_hex, server_kem_pk)
                .await
                .map(|_| ()),
            Self::Remote(p) => p
                .call_async(
                    "set_push_server_kem_public_key",
                    json!([account, server_pubkey_hex, hex::encode(server_kem_pk)]),
                )
                .await
                .map_err(WireError::app),
        }
    }
    pub fn timeline_message(
        &self,
        account: &str,
        group: &str,
        message: &str,
    ) -> Result<Option<marmot_app::TimelineMessageRecord>, AppError> {
        match self {
            Self::Local(r) => r.timeline_message(account, group, message),
            Self::Remote(p) => p
                .call("timeline_message", json!([account, group, message]))
                .map_err(WireError::app),
        }
    }
}
impl ParticipantApp {
    pub fn group(&self, account: &str, group: &str) -> Result<Option<AppGroupRecord>, AppError> {
        match self {
            Self::Local(a) => a.group(account, group),
            Self::Remote(p) => p
                .call("group", json!([account, group]))
                .map_err(WireError::app),
        }
    }
    pub fn chat_list(
        &self,
        account: &str,
        include_archived: bool,
    ) -> Result<Vec<marmot_app::ChatListRow>, AppError> {
        match self {
            Self::Local(a) => a.chat_list(account, include_archived),
            Self::Remote(p) => p
                .call("chat_list", json!([account, include_archived]))
                .map_err(WireError::app),
        }
    }
    pub fn status(&self, account: &str) -> Result<AppStatus, AppError> {
        match self {
            Self::Local(a) => a.status(account),
            Self::Remote(p) => p.call("status", json!([account])).map_err(WireError::app),
        }
    }
    pub fn messages_with_query(
        &self,
        account: &str,
        query: AppMessageQuery,
    ) -> Result<Vec<marmot_app::AppMessageRecord>, AppError> {
        match self {
            Self::Local(a) => a.messages_with_query(account, query),
            Self::Remote(p) => p
                .call(
                    "messages",
                    json!([account, query.group_id_hex, query.kinds, query.limit]),
                )
                .map_err(WireError::app),
        }
    }
}

pub(super) async fn remote_participant(
    init: Init,
) -> Result<(ParticipantApp, ParticipantRuntime, String), AppError> {
    let p = ProcessClient::spawn("participant", &init.root).map_err(WireError::app)?;
    let account = p
        .call_async(
            "initialize",
            serde_json::to_value(&init).map_err(AppError::from)?,
        )
        .await
        .map_err(WireError::app)?;
    Ok((
        ParticipantApp::Remote(p.clone()),
        ParticipantRuntime::Remote(p),
        account,
    ))
}

pub(super) struct ParticipantServer {
    pub app: MarmotApp,
    pub runtime: MarmotAppRuntime,
    pub events: tokio::sync::broadcast::Receiver<marmot_app::MarmotAppEvent>,
    refusals: Arc<Mutex<super::QueuedIntentRefusals>>,
}
fn args<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, WireError> {
    serde_json::from_value(value)
        .map_err(|_| WireError::environment("app_process_invalid_arguments"))
}
fn value<T: Serialize>(value: T) -> Result<Value, WireError> {
    serde_json::to_value(value).map_err(|_| WireError::environment("app_process_result_encode"))
}
impl ParticipantServer {
    pub async fn initialize(init: Init) -> Result<(Self, String), WireError> {
        if !init.root.is_absolute() {
            return Err(WireError::environment("app_process_root_not_absolute"));
        }
        fs_private::create_dir_all_private(&init.root)
            .map_err(|_| WireError::environment("app_process_root_failed"))?;
        let relay_urls = std::iter::once(init.relay_url.clone())
            .chain(init.extra_relay_urls.iter().cloned())
            .collect::<Vec<_>>();
        let suites = match (init.post_quantum, init.classical) {
            (Some((direct_messages, multi_member_groups)), _) => {
                super::ClientSuites::PostQuantum(marmot_app::ReInitAutoUpgradeTiers {
                    direct_messages,
                    multi_member_groups,
                })
            }
            (None, true) => super::ClientSuites::Classical,
            (None, false) => super::ClientSuites::Shipped,
        };
        let app = super::app_for_root(
            &init.root,
            &relay_urls,
            init.relay_max_event_bytes
                .unwrap_or(super::HARNESS_RELAY_MAX_EVENT_BYTES),
            &init.blossom_endpoints,
            init.settlement_ms,
            init.immediate_maintenance
                .then(marmot_app::MaintenanceTiming::immediate),
            suites,
        );
        let runtime = MarmotAppRuntime::new(app.clone());
        let setup: Result<String, WireError> = async {
            runtime.start().await?;
            let account = if init.create_identity {
                let endpoints = super::relay_endpoints(&relay_urls);
                if let Some(nsec) = init.import_nsec.clone() {
                    runtime
                        .create_or_import_account(marmot_app::AccountSetupRequest {
                            import_nsec: Some(nsec.into()),
                            default_relays: endpoints.clone(),
                            bootstrap_relays: endpoints,
                            publish_missing_relay_lists: true,
                            publish_initial_key_package: true,
                            ..Default::default()
                        })
                        .await?
                        .account
                        .account_id_hex
                } else {
                    runtime
                        .create_identity(marmot_app::AccountSetupRequest {
                            default_relays: endpoints.clone(),
                            bootstrap_relays: endpoints,
                            publish_missing_relay_lists: true,
                            publish_initial_key_package: true,
                            ..Default::default()
                        })
                        .await?
                        .account
                        .account_id_hex
                }
            } else {
                let accounts = runtime.accounts().managed_accounts()?;
                if accounts.len() != 1 {
                    return Err(WireError::environment("app_process_identity_count"));
                }
                accounts[0].account_id_hex.clone()
            };
            Ok(account)
        }
        .await;
        let account = match setup {
            Ok(account) => account,
            Err(error) => {
                runtime.shutdown_and_close().await?;
                return Err(error);
            }
        };
        let events = runtime.subscribe();
        let refusals = Arc::default();
        tally_queued_intent_refusals(runtime.subscribe(), Arc::clone(&refusals));
        Ok((
            Self {
                app,
                runtime,
                events,
                refusals,
            },
            account,
        ))
    }
    pub async fn handle(&mut self, method: &str, arguments: Value) -> Result<Value, WireError> {
        let r = &self.runtime;
        match method {
            "catch_up_accounts" => {
                let _: [Value; 0] = args(arguments)?;
                value(r.catch_up_accounts().await?)
            }
            "repair_full_history" => {
                let (account,): (String,) = args(arguments)?;
                value(history_repair_outcome(
                    r.repair_full_history(&account).await,
                )?)
            }
            "pause_maintenance" => {
                let (account,): (String,) = args(arguments)?;
                value(r.pause_maintenance(&account).await?)
            }
            "resume_maintenance" => {
                let (account,): (String,) = args(arguments)?;
                value(r.resume_maintenance(&account).await?)
            }
            "create_group" => {
                let (account, name, members, description): (
                    String,
                    String,
                    Vec<String>,
                    Option<String>,
                ) = args(arguments)?;
                value(require_member_operation(
                    r.create_group_with_options(
                        &account,
                        &name,
                        &members,
                        AppCreateGroupOptions {
                            description: description.unwrap_or_default(),
                            member_resolution: MemberResolutionPolicy::Atomic,
                            ..Default::default()
                        },
                    )
                    .await?,
                )?)
            }
            "group_members" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                value(r.group_members(&account, &group).await?)
            }
            "group_mls_state" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                value(r.group_mls_state(&account, &group).await?)
            }
            "group_recovery_status" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                value(r.group_recovery_status(&account, &group).await?)
            }
            "account_recovery_status" => {
                let (account,): (String,) = args(arguments)?;
                value(r.account_recovery_status(&account).await?)
            }
            "worker_startup_finished" => {
                let (account,): (String,) = args(arguments)?;
                value(marmot_app::worker_fences::worker_startup_finished(r, &account).await?)
            }
            "worker_round_trip" => {
                let (account,): (String,) = args(arguments)?;
                value(marmot_app::worker_fences::worker_round_trip(r, &account).await?)
            }
            "set_audit_log" => {
                let (enabled,): (bool,) = args(arguments)?;
                r.set_audit_log_settings(marmot_app::AuditLogSettings { enabled })
                    .await?;
                value(())
            }
            "audit_records" => {
                let _: [Value; 0] = args(arguments)?;
                value(audit_records(r).await?)
            }
            "queued_intent_refusals" => {
                let _: [Value; 0] = args(arguments)?;
                value(self.refusals.lock().expect("refusal tally lock").clone())
            }
            "confirm_group_rejoin" => {
                let (account, welcome, token): (String, MessageId, Vec<u8>) = args(arguments)?;
                value(r.confirm_group_rejoin(&account, &welcome, &token).await?)
            }
            "schedule_manual_self_update" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                value(r.schedule_manual_self_update(&account, &group).await?)
            }
            "maintenance_status" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                value(r.maintenance_status(&account, &group).await?)
            }
            "run_due_maintenance" => {
                let (account,): (String,) = args(arguments)?;
                r.run_due_maintenance(&account).await?;
                value(())
            }
            "invite_members" => {
                let (account, group, members): (String, GroupId, Vec<String>) = args(arguments)?;
                value(SendReceipt::from(require_member_operation(
                    r.invite_members_with_initial_admins(
                        &account,
                        &group,
                        &members,
                        &[],
                        MemberResolutionPolicy::Atomic,
                    )
                    .await?,
                )?))
            }
            "remove_members" => {
                let (account, group, members): (String, GroupId, Vec<String>) = args(arguments)?;
                value(SendReceipt::from(
                    r.remove_members(&account, &group, &members).await?,
                ))
            }
            "promote_admin" => {
                let (account, group, member): (String, GroupId, String) = args(arguments)?;
                value(SendReceipt::from(
                    r.promote_admin(&account, &group, &member).await?,
                ))
            }
            "demote_admin" => {
                let (account, group, member): (String, GroupId, String) = args(arguments)?;
                value(SendReceipt::from(
                    r.demote_admin(&account, &group, &member).await?,
                ))
            }
            "self_demote_admin" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                value(SendReceipt::from(
                    r.self_demote_admin(&account, &group).await?,
                ))
            }
            "leave_group" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                value(SendReceipt::from(r.leave_group(&account, &group).await?))
            }
            "update_group_profile" => {
                let (account, group, name, description): (
                    String,
                    GroupId,
                    Option<String>,
                    Option<String>,
                ) = args(arguments)?;
                value(SendReceipt::from(
                    r.update_group_profile(&account, &group, name, description)
                        .await?,
                ))
            }
            "send_message" => {
                let (account, group, payload): (String, GroupId, Vec<u8>) = args(arguments)?;
                value(SendReceipt::from(
                    r.send_message(&account, &group, payload).await?,
                ))
            }
            "group" => {
                let (account, group): (String, String) = args(arguments)?;
                value(self.app.group(&account, &group)?)
            }
            "status" => {
                let (account,): (String,) = args(arguments)?;
                value(self.app.status(&account)?)
            }
            "chat_list" => {
                let (account, include_archived): (String, bool) = args(arguments)?;
                value(self.app.chat_list(&account, include_archived)?)
            }
            "messages" => {
                let (account, group_id_hex, kinds, limit): (
                    String,
                    Option<String>,
                    Option<Vec<u64>>,
                    Option<usize>,
                ) = args(arguments)?;
                value(self.app.messages_with_query(
                    &account,
                    AppMessageQuery {
                        group_id_hex,
                        kinds,
                        limit,
                    },
                )?)
            }
            "timeline_message" => {
                let (account, group, message): (String, String, String) = args(arguments)?;
                value(r.timeline_message(&account, &group, &message)?)
            }
            "performance" => value(r.app_performance_snapshot()),
            "accept_group_invite_retrying_busy" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                super::accept_group_invite_retrying_busy(r, &account, &group).await?;
                value(())
            }
            "accept_group_invite" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                r.accept_group_invite(&account, &group).await?;
                value(())
            }
            "decline_group_invite" => {
                let (account, group): (String, GroupId) = args(arguments)?;
                r.decline_group_invite(&account, &group).await?;
                value(())
            }
            "start_device_link" => {
                let (account,): (String,) = args(arguments)?;
                let snap = r.start_device_link(&account).await?;
                value(DeviceLinkSnapshotV1::from(&snap))
            }
            "device_link_snapshot" => {
                let (account,): (String,) = args(arguments)?;
                let snap = r.device_link_snapshot(&account).await?;
                value(DeviceLinkSnapshotV1::from(&snap))
            }
            "link_device" => {
                let (account, prompt_id, label, add_to_all_chats, bring_history): (
                    String,
                    String,
                    String,
                    bool,
                    bool,
                ) = args(arguments)?;
                let snap = r
                    .link_device(
                        &account,
                        &prompt_id,
                        DeviceLinkChoices {
                            label,
                            add_to_all_chats,
                            bring_history,
                        },
                    )
                    .await?;
                value(DeviceLinkSnapshotV1::from(&snap))
            }
            "confirm_device_link_match" => {
                let (account,): (String,) = args(arguments)?;
                let snap = r.confirm_device_link_match(&account).await?;
                value(DeviceLinkSnapshotV1::from(&snap))
            }
            "linked_devices" => {
                let (account,): (String,) = args(arguments)?;
                let devices = r.linked_devices(&account).await?;
                value(devices.iter().map(LinkedDeviceV1::from).collect::<Vec<_>>())
            }
            "remove_linked_device" => {
                let (account, slot_id_hex): (String, String) = args(arguments)?;
                r.remove_linked_device(&account, slot_id_hex).await?;
                value(())
            }
            "device_security_status" => {
                let (account,): (String,) = args(arguments)?;
                value(r.device_security_status(&account).await?)
            }
            "check_sign_ins" => {
                let (account,): (String,) = args(arguments)?;
                let items = r.check_sign_ins(&account).await?;
                value(
                    items
                        .iter()
                        .map(UnrecognizedSignInV1::from)
                        .collect::<Vec<_>>(),
                )
            }
            "unrecognized_sign_ins" => {
                let (account,): (String,) = args(arguments)?;
                let items = r.unrecognized_sign_ins(&account).await?;
                value(
                    items
                        .iter()
                        .map(UnrecognizedSignInV1::from)
                        .collect::<Vec<_>>(),
                )
            }
            "peer_pq_key_alerts" => {
                let (account,): (String,) = args(arguments)?;
                value(r.peer_pq_key_alerts(&account).await?)
            }
            "confirm_peer_pq_key" => {
                let (account, peer, observed): (String, String, Option<String>) = args(arguments)?;
                r.confirm_peer_pq_key(&account, &peer, observed.as_deref())
                    .await?;
                value(())
            }
            "dismiss_peer_pq_key_alert" => {
                let (account, peer, observed): (String, String, Option<String>) = args(arguments)?;
                r.dismiss_peer_pq_key_alert(&account, &peer, observed.as_deref())
                    .await?;
                value(())
            }
            "set_native_push_enabled" => {
                let (account, enabled): (String, bool) = args(arguments)?;
                r.set_native_push_enabled(&account, enabled).await?;
                value(())
            }
            "upsert_push_registration" => {
                let (account, platform_label, raw_token, server_pubkey_hex, relay_hint): (
                    String,
                    String,
                    String,
                    String,
                    Option<String>,
                ) = args(arguments)?;
                let platform = match platform_label.as_str() {
                    "apns" => PushPlatform::Apns,
                    "fcm" => PushPlatform::Fcm,
                    _ => return Err(WireError::environment("app_process_invalid_arguments")),
                };
                r.upsert_push_registration(
                    &account,
                    platform,
                    &raw_token,
                    &server_pubkey_hex,
                    relay_hint,
                )
                .await?;
                value(())
            }
            "set_push_server_kem_public_key" => {
                let (account, server_pubkey_hex, server_kem_pk_hex): (String, String, String) =
                    args(arguments)?;
                let server_kem_pk = hex::decode(server_kem_pk_hex)
                    .map_err(|_| WireError::environment("app_process_invalid_arguments"))?;
                r.set_push_server_kem_public_key(&account, &server_pubkey_hex, &server_kem_pk)
                    .await?;
                value(())
            }
            "events" => {
                let mut summary = EventSummary::default();
                loop {
                    match self.events.try_recv() {
                        Ok(event) => {
                            summary.count += 1;
                            summary
                                .superseded_group_changes
                                .extend(super::superseded_group_change(&event));
                            if let marmot_app::MarmotAppEvent::AccountError(e) = event {
                                summary.errors.push(e.message);
                                if summary.errors.len() > 8 {
                                    summary.errors.remove(0);
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
                value(summary)
            }
            "close" => {
                r.shutdown_and_close().await?;
                value(())
            }
            _ => Err(WireError::environment("app_process_unknown_method")),
        }
    }
}

#[cfg(test)]
mod repair_outcome_tests {
    use super::*;
    use marmot_app::FullHistoryRepairIncompleteReason as Reason;

    #[test]
    fn only_unproven_or_window_only_coverage_without_loss_can_continue_to_independent_oracles() {
        assert_eq!(
            history_repair_outcome(Ok(())).unwrap(),
            HistoryRepairOutcome::Complete
        );
        for reason in [
            Reason::CoverageUnproven,
            Reason::BelowRetentionWindow,
            Reason::Cancelled,
            Reason::Deadline,
            Reason::DeliveryLoss,
            Reason::EoseTimeout,
            Reason::NoRelayEose,
            Reason::NovelProgressYield,
            Reason::NoProgressYield,
            Reason::Unconfirmed,
        ] {
            for loss in [false, true] {
                let result = history_repair_outcome(Err(AppError::FullHistoryRepairIncomplete {
                    reason,
                    delivery_loss_pending: loss,
                }));
                if matches!(
                    reason,
                    Reason::CoverageUnproven | Reason::BelowRetentionWindow
                ) && !loss
                {
                    let outcome = result.unwrap();
                    assert_eq!(outcome, HistoryRepairOutcome::CoverageUnproven);
                    let wire = serde_json::to_value(outcome).unwrap();
                    assert_ne!(
                        wire,
                        serde_json::to_value(HistoryRepairOutcome::Complete).unwrap()
                    );
                    assert_eq!(
                        serde_json::from_value::<HistoryRepairOutcome>(wire).unwrap(),
                        outcome
                    );
                } else {
                    assert!(result.is_err(), "{reason:?}, loss={loss}");
                }
            }
        }
        assert!(history_repair_outcome(Err(AppError::AccountWorkerResponseTimedOut)).is_err());
        assert!(
            history_repair_outcome(Err(AppError::AccountCatchUp(
                marmot_app::AccountCatchUpFailure::new(
                    "full_history_coverage_unproven".into(),
                    marmot_app::SyncFailureClassification::UNKNOWN,
                )
            )))
            .is_err(),
            "text is not typed coverage evidence"
        );
    }
}

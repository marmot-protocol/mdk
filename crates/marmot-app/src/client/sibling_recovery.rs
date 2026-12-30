//! Trusted device-group sibling chat healing (`kind 479`, `marmot-protocol/mdk#5252`,
//! `marmot-protocol/marmot#572`).
//!
//! Coordinates the Phase 1 and Phase 2 protocol driver across requester and
//! coordinator devices inside the account's trusted device group:
//!
//! 1. **Manual trigger** ([`AppClient::request_sibling_chat_resync`]),
//!    **`Unrecoverable` fast-path**, and **Phase 2 automatic pull-on-`NeedsDeepRepair`**
//!    (after a durable randomized 30–180 s jitter delay and bounded by an A21
//!    finite durable episode budget `MAX_AUTOMATIC_EPISODES = 2` per
//!    `(group_id, stalled_epoch, local_state_token)`, disabled under
//!    `CursorPersistence::Frozen` / `MaintenancePasses::Frozen`) broadcast a
//!    read-only `Probe` containing the requester's local
//!    `(epoch, epoch_authenticator_hash, device_key_hash)` and up to 64 recent
//!    own sent message ids.
//! 2. **Coordinators** evaluate settled MLS state
//!    (`evaluate_sibling_recovery_probe`) AND local epoch-gap stall state
//!    (`epoch_gap_open_since`), compute their local history floor and missing
//!    own-message subset, and reply with `ProbeResponse` (`already_converged`
//!    with zero Commit/Welcome when already at canonical tip).
//! 3. **Requester settle window** waits 4 s after the first corroborated
//!    response (up to 20 s total if none yet, or closes immediately once every
//!    roster sibling has replied), ranks candidates by
//!    `(corroborated > uncorroborated, highest epoch, lowest DeviceSlotId)`,
//!    classifies fork-local own messages against the winner's history floor,
//!    durably persists ONE self-signed `Grant` before sending (preventing
//!    duplicate grants across crash/restart), and transmits it.
//! 4. **Coordinator staging** enforces BOTH a durable 600 s per-`(group, target)`
//!    Commit cooldown AND a durable rolling-window per-group Commit rate cap
//!    across all requesters, publishes one atomic `RecoverMembers` Commit via
//!    `stage_and_publish_sibling_recovery_grant` (Policy A Blossom ratchet-tree
//!    upload when oversized), delivers `RecoveryWelcome` pinned to the device
//!    group, and queues a scoped delta `KIND_HISTORY_DELIVERY` on confirmation.
//! 5. **Requester admission** validates `RecoveryWelcome` against the durable
//!    `Grant`, fetches external `SiblingWelcomeV4` ratchet trees off-worker
//!    when present, auto-installs only on `Unrecoverable` or corroborated clean
//!    forks with `authored_group_mutation == Some(false)` (otherwise landing
//!    in `rejoin_invitations` for explicit `confirm_group_rejoin`), and marks
//!    ONLY confirmed-missing covered fork-local own messages as
//!    `sibling_recovery_fork_undelivered` on install.

use std::collections::HashSet;

use cgka_traits::app_components::DeviceSlotId;
use cgka_traits::group_recovery::GroupRecoverySource;
use cgka_traits::message::MessageState;
use cgka_traits::transport::Timestamp;
use cgka_traits::{EngineError, EpochId, EpochState, GroupId, MessageId, StorageError};
use marmot_forensics::{
    AuditEventKind, SiblingRecoveryReason, SiblingRecoveryRole, SiblingRecoveryStage,
    SiblingRecoveryTrigger,
};
use marmot_session::{
    ExpectedSiblingRecoveryGrant, KIND_SIBLING_RECOVERY, MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES,
    SiblingRecoveryCommitStatus, SiblingRecoveryGrant, SiblingRecoveryIneligibleReason,
    SiblingRecoveryJoinOutcome, SiblingRecoveryMessage, SiblingRecoveryProbe,
    SiblingRecoveryProbeEvaluation, SiblingRecoveryProbeResponse, SiblingRecoveryPublishOutcome,
    SiblingRecoveryWelcome,
};
use rand::rngs::OsRng;
use rand::{Rng as _, RngCore as _};
use serde::{Deserialize, Serialize};
use storage_sqlite::{
    SIBLING_RECOVERY_FORK_UNDELIVERED_REASON, SiblingRecoveryAutoParkedReason,
    SiblingRecoveryAutoStateRecord, SiblingRecoveryCoordinatorRecord, SiblingRecoveryEpisodePhase,
    SiblingRecoveryEpisodeRecord, SiblingRecoveryOwnMessage, SiblingRecoveryTriggerKind,
    StashedSiblingRecoveryWelcome,
};

use super::AppClient;
use super::device_group::{Exchange, device_slot};
use super::ratchet_tree_receive::SiblingV4Disposition;
use crate::{
    AppError, GroupRecoveryStatus, SiblingChatRecoveryState, SiblingChatRecoveryStatus,
    SiblingChatRecoveryTrigger,
};

const TRACE_TARGET: &str = "marmot_app::client::sibling_recovery";

/// Settle window after the first corroborated `ProbeResponse` arrives (3–5 s
/// per spec; 4 s midpoint).
pub(crate) const SETTLE_WINDOW_MS: u64 = 4_000;

/// Maximum probe wait before closing the settle window when no corroborated
/// reply has arrived yet (20–30 s per spec; 20 s).
pub(crate) const PROBE_MAX_WAIT_SECS: u64 = 20;

/// Lifetime of a single-use self-signed `Grant` and any `AwaitingConfirmation`
/// stored sibling-recovery offer (seconds).
pub(crate) const GRANT_TTL_SECS: u64 = 600;

/// Durable per-`(group, target_slot)` coordinator Commit cooldown (seconds).
pub(crate) const COORDINATOR_COMMIT_COOLDOWN_SECS: u64 = 600;

/// Minimum randomized jitter delay after `NeedsDeepRepair` parks before Phase 2
/// automatic sibling recovery sends its first probe (seconds).
pub(crate) const AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MIN_SECS: u64 = 30;

/// Maximum randomized jitter delay after `NeedsDeepRepair` parks before Phase 2
/// automatic sibling recovery sends its first probe (seconds).
pub(crate) const AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS: u64 = 180;

/// Minimum backed-off jitter delay between Phase 2 automatic sibling-recovery
/// episodes for the same `(group_id, stalled_epoch, local_state_token)`
/// (seconds).
pub(crate) const AUTOMATIC_RETRY_BACKOFF_MIN_SECS: u64 = 120;

/// Maximum backed-off jitter delay between Phase 2 automatic sibling-recovery
/// episodes for the same `(group_id, stalled_epoch, local_state_token)`
/// (seconds).
pub(crate) const AUTOMATIC_RETRY_BACKOFF_MAX_SECS: u64 = 300;

/// A21 finite durable automatic episode budget per
/// `(group_id, stalled_epoch, local_state_token)` (matches
/// `formal/liveness/SiblingRecovery.tla` `MaxEpisodes = 2`).
pub(crate) const MAX_AUTOMATIC_EPISODES: u32 = 2;

/// Durable per-group coordinator Commit rate cap across all requesters within
/// [`COORDINATOR_GROUP_COMMIT_WINDOW_SECS`].
pub(crate) const COORDINATOR_GROUP_COMMIT_RATE_CAP: usize = 3;

/// Rolling window for the durable per-group coordinator Commit rate cap
/// (seconds).
pub(crate) const COORDINATOR_GROUP_COMMIT_WINDOW_SECS: u64 = 3_600;

/// Prior `sibling_recovery_auto_state` snapshot saved before declining a
/// sibling-recovery rejoin offer, so `decline_group_rejoin` can compensate if
/// engine removal fails.
pub(crate) struct SiblingRecoveryDeclineIntent {
    group_id_hex: String,
    prior_auto_state: Option<SiblingRecoveryAutoStateRecord>,
}

/// Queued outbound `ProbeResponse` built synchronously during
/// `observe_device_group_event` and transmitted in `drive_sibling_recovery`.
#[derive(Clone, Debug)]
pub(crate) struct PendingSiblingRecoveryProbeResponse {
    pub(crate) group_id: GroupId,
    pub(crate) request_id: [u8; 32],
    pub(crate) content_json: String,
    pub(crate) already_converged: bool,
    pub(crate) corroborated: bool,
    pub(crate) missing_own_count: u64,
    pub(crate) expires_at: u64,
}

/// One eligible `ProbeResponse` candidate retained in `episode.candidates_json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ProbeCandidateRecord {
    coordinator_slot: [u8; 32],
    source: GroupRecoverySource,
    corroborated_by_other_account: bool,
    local_history_floor_epoch: u64,
    local_history_floor_timestamp: u64,
    missing_own_message_ids_hex: Vec<String>,
}

/// Durable settle buffer stored in `sibling_recovery_episodes.candidates_json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct EpisodeSettleState {
    #[serde(default)]
    candidates: Vec<ProbeCandidateRecord>,
    #[serde(default)]
    replied_slots: Vec<String>,
}

impl EpisodeSettleState {
    fn decode(json: &str) -> Self {
        serde_json::from_str(json).unwrap_or_default()
    }

    fn encode(&self) -> Result<String, AppError> {
        serde_json::to_string(self)
            .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))
    }
}

/// Classification of the requester's recent own messages against the winning
/// coordinator's history floor and missing-message report.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ForkOwnMessageClassification {
    confirmed_missing_ids_hex: Vec<String>,
    delivery_unverified: bool,
    clean_fork: bool,
}

fn classify_fork_local_own_messages(
    probed: &[SiblingRecoveryOwnMessage],
    recent_own_truncated: bool,
    floor_epoch: u64,
    floor_timestamp: u64,
    missing_ids_hex: &[String],
) -> ForkOwnMessageClassification {
    let missing_set: HashSet<&str> = missing_ids_hex.iter().map(String::as_str).collect();
    let mut confirmed_missing_ids_hex = Vec::new();
    let mut delivery_unverified = recent_own_truncated;

    for msg in probed {
        let covered = msg.source_epoch > floor_epoch
            || (msg.source_epoch == floor_epoch
                && (floor_timestamp == 0 || msg.created_at >= floor_timestamp));
        if !covered {
            delivery_unverified = true;
            continue;
        }
        if missing_set.contains(msg.message_id_hex.as_str()) {
            confirmed_missing_ids_hex.push(msg.message_id_hex.clone());
        }
    }

    let clean_fork =
        !recent_own_truncated && !delivery_unverified && confirmed_missing_ids_hex.is_empty();
    ForkOwnMessageClassification {
        confirmed_missing_ids_hex,
        delivery_unverified,
        clean_fork,
    }
}

/// Rank eligible coordinator candidates by
/// `(corroborated > uncorroborated, highest epoch, lowest DeviceSlotId)`.
fn best_candidate(candidates: &[ProbeCandidateRecord]) -> Option<&ProbeCandidateRecord> {
    candidates.iter().max_by(|a, b| {
        a.corroborated_by_other_account
            .cmp(&b.corroborated_by_other_account)
            .then_with(|| a.source.epoch.0.cmp(&b.source.epoch.0))
            .then_with(|| b.coordinator_slot.cmp(&a.coordinator_slot))
    })
}

fn map_trigger_to_audit(trigger: SiblingRecoveryTriggerKind) -> SiblingRecoveryTrigger {
    match trigger {
        SiblingRecoveryTriggerKind::Manual => SiblingRecoveryTrigger::Manual,
        SiblingRecoveryTriggerKind::Unrecoverable => SiblingRecoveryTrigger::UnrecoverableFastPath,
        SiblingRecoveryTriggerKind::Automatic => SiblingRecoveryTrigger::Automatic,
    }
}

fn sample_inclusive_secs(min_secs: u64, max_secs: u64) -> u64 {
    OsRng.gen_range(min_secs..=max_secs)
}

fn coordinator_group_commit_rate_capped(
    storage: &storage_sqlite::SqliteAppStorage,
    group_id_hex: &str,
    now: u64,
) -> Result<bool, AppError> {
    Ok(storage.sibling_recovery_group_commit_count_in_window(
        group_id_hex,
        now,
        COORDINATOR_GROUP_COMMIT_WINDOW_SECS,
    )? >= COORDINATOR_GROUP_COMMIT_RATE_CAP)
}

fn map_ineligible_reason_to_audit(
    reason: SiblingRecoveryIneligibleReason,
) -> SiblingRecoveryReason {
    match reason {
        SiblingRecoveryIneligibleReason::DeviceGroupForbidden => {
            SiblingRecoveryReason::DeviceGroupForbidden
        }
        SiblingRecoveryIneligibleReason::GroupTerminal => SiblingRecoveryReason::GroupTerminal,
        SiblingRecoveryIneligibleReason::GroupUnrecoverable => {
            SiblingRecoveryReason::GroupUnrecoverable
        }
        SiblingRecoveryIneligibleReason::GroupUnsettled => SiblingRecoveryReason::GroupUnsettled,
        SiblingRecoveryIneligibleReason::LegacyProfile => SiblingRecoveryReason::LegacyProfile,
        SiblingRecoveryIneligibleReason::RequiresAdminAuthority => {
            SiblingRecoveryReason::RequiresAdminAuthority
        }
        SiblingRecoveryIneligibleReason::SelfRemovedSibling => {
            SiblingRecoveryReason::SelfRemovedSibling
        }
        SiblingRecoveryIneligibleReason::NotActiveLeaf => SiblingRecoveryReason::NotActiveLeaf,
        SiblingRecoveryIneligibleReason::NotMember => SiblingRecoveryReason::NotMember,
    }
}

fn episode_to_public_status(record: &SiblingRecoveryEpisodeRecord) -> SiblingChatRecoveryStatus {
    let state = match record.phase {
        SiblingRecoveryEpisodePhase::Probing => SiblingChatRecoveryState::Probing,
        SiblingRecoveryEpisodePhase::Granted => SiblingChatRecoveryState::Granted,
        SiblingRecoveryEpisodePhase::AwaitingConfirmation => {
            SiblingChatRecoveryState::AwaitingConfirmation
        }
        SiblingRecoveryEpisodePhase::Healed => SiblingChatRecoveryState::Healed,
        SiblingRecoveryEpisodePhase::AlreadyConverged => SiblingChatRecoveryState::AlreadyConverged,
        SiblingRecoveryEpisodePhase::RequiresAdminResync => {
            SiblingChatRecoveryState::RequiresAdminResync
        }
        SiblingRecoveryEpisodePhase::NoHealthySibling => SiblingChatRecoveryState::NoHealthySibling,
        SiblingRecoveryEpisodePhase::FallbackNip59 => SiblingChatRecoveryState::FallbackNip59,
        SiblingRecoveryEpisodePhase::Failed => SiblingChatRecoveryState::Failed,
    };
    let trigger = match record.trigger_kind {
        SiblingRecoveryTriggerKind::Manual => SiblingChatRecoveryTrigger::Manual,
        SiblingRecoveryTriggerKind::Unrecoverable => SiblingChatRecoveryTrigger::Unrecoverable,
        SiblingRecoveryTriggerKind::Automatic => SiblingChatRecoveryTrigger::Automatic,
    };
    let confirmed_missing_own_message_ids: Vec<String> =
        serde_json::from_str(&record.grant_confirmed_missing_json).unwrap_or_default();
    SiblingChatRecoveryStatus {
        state,
        trigger,
        started_at: record.started_at,
        updated_at: record.updated_at,
        confirmed_missing_own_message_ids,
        delivery_unverified: record.grant_delivery_unverified,
        requires_admin_resync: record.seen_requires_admin
            || record.phase == SiblingRecoveryEpisodePhase::RequiresAdminResync,
    }
}

pub(super) fn expected_grant_from_episode(
    group_id: &GroupId,
    episode: &SiblingRecoveryEpisodeRecord,
) -> Option<ExpectedSiblingRecoveryGrant> {
    if episode.phase != SiblingRecoveryEpisodePhase::Granted {
        return None;
    }
    Some(ExpectedSiblingRecoveryGrant {
        group_id: group_id.clone(),
        request_id: episode.request_id,
        local_state_token: episode.local_state_token,
        coordinator_slot: episode.grant_coordinator_slot?,
        key_package_ref: episode.grant_kp_ref.clone()?,
        expires_at: episode.grant_expires_at?,
        corroborated_by_other_account: episode.grant_corroborated,
        allow_auto_install: episode.grant_allow_auto_install,
    })
}

/// Whether an engine error from sibling-recovery Welcome inspection or join is
/// transient (such as an unsettled local commit) and should preserve the
/// stashed/held Welcome for retry until the grant expires.
pub(super) fn is_retryable_sibling_recovery_engine_error(error: &EngineError) -> bool {
    matches!(
        error,
        EngineError::GroupRecoveryUnsettled { .. }
            | EngineError::InvalidTransition(_)
            | EngineError::Storage(_)
    )
}

/// Whether an error from `join_sibling_recovery_welcome` is transient and
/// should preserve the stashed/held Welcome for retry until the grant expires.
pub(super) fn is_retryable_sibling_recovery_join_error(
    error: &marmot_session::AccountError,
) -> bool {
    matches!(
        error,
        marmot_session::AccountError::Session(marmot_session::SessionError::Engine(err))
            if is_retryable_sibling_recovery_engine_error(err)
    )
}

fn is_permanent_unrecoverable_probe_ineligibility(error: &AppError) -> bool {
    matches!(
        error.as_engine_error(),
        Some(
            EngineError::GroupRecoverySourceMismatch { .. }
                | EngineError::NotAMember { .. }
                | EngineError::UnknownGroup(_)
                | EngineError::InvalidTransition(_)
                | EngineError::UnsupportedCiphersuite { .. }
        )
    )
}

fn hex_ids_to_fixed_32(messages: &[SiblingRecoveryOwnMessage]) -> Vec<[u8; 32]> {
    messages
        .iter()
        .filter_map(|msg| {
            let bytes = hex::decode(&msg.message_id_hex).ok()?;
            <[u8; 32]>::try_from(bytes).ok()
        })
        .collect()
}

fn coordinator_history_floor(group: &cgka_traits::group::Group) -> (u64, u64) {
    let install_epoch = group.local_copy_install_epoch.0;
    let join_epoch = group.join_epoch.0;
    if install_epoch == 0 && join_epoch == 0 {
        return (0, 0);
    }
    let floor_epoch = if install_epoch > 0 {
        install_epoch
    } else {
        join_epoch
    };
    let floor_timestamp = group
        .local_copy_welcome_created_at
        .map(|ts| ts.0)
        .unwrap_or(0);
    (floor_epoch, floor_timestamp)
}

impl AppClient {
    /// Host-facing live sibling recovery status for `group_id`, read directly
    /// from durable `sibling_recovery_episodes`.
    pub(crate) fn sibling_recovery_status_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<SiblingChatRecoveryStatus>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        Ok(storage
            .sibling_recovery_episode(&group_id_hex)?
            .map(|record| episode_to_public_status(&record)))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "audit helper maps directly to AuditEventKind::SiblingRecoveryChanged fields"
    )]
    fn record_sibling_recovery_audit(
        &self,
        group_id: &GroupId,
        role: SiblingRecoveryRole,
        stage: SiblingRecoveryStage,
        trigger: Option<SiblingRecoveryTrigger>,
        request_id: Option<[u8; 32]>,
        corroborated: Option<bool>,
        clean_fork: Option<bool>,
        missing_own_count: Option<u64>,
        outcome_reason: Option<SiblingRecoveryReason>,
    ) {
        self.record_audit_event(
            Some(group_id),
            None,
            AuditEventKind::SiblingRecoveryChanged {
                role,
                stage,
                trigger,
                request_id: request_id.map(hex::encode),
                corroborated,
                clean_fork,
                missing_own_count,
                outcome_reason,
            },
        );
    }

    /// Explicitly request trusted device-group sibling chat healing (`kind 479`)
    /// for `group_id`. Broadcasts a read-only `Probe` inside the trusted device
    /// group and returns the updated [`GroupRecoveryStatus`].
    ///
    /// If an active unexpired `Probing`, `Granted`, or `AwaitingConfirmation`
    /// (with a live stored rejoin offer) episode is already in flight for
    /// `group_id`, this is idempotent and returns the current status without
    /// issuing a duplicate probe or grant.
    pub async fn request_sibling_chat_resync(
        &mut self,
        group_id: &GroupId,
    ) -> Result<GroupRecoveryStatus, AppError> {
        let group_id = self.resolve_group_id(group_id)?;
        if !self.app.device_groups_enabled() {
            return Err(AppError::DeviceGroupRefused("roster_unsupported"));
        }
        if self.is_device_group(&group_id)? {
            return Err(AppError::DeviceGroupRefused("device_group_forbidden"));
        }
        if !self.runtime.ensure_group_hydrated(&group_id)? {
            return Err(AppError::UnknownGroup(hex::encode(group_id.as_slice())));
        }
        self.start_sibling_recovery_episode(&group_id, SiblingRecoveryTriggerKind::Manual)
            .await?;
        self.group_recovery_status(&group_id)
    }

    fn has_active_sibling_recovery_episode(
        &self,
        account: &storage_sqlite::SqliteAccountStorage,
        episode: &SiblingRecoveryEpisodeRecord,
        now: u64,
    ) -> Result<bool, AppError> {
        if !matches!(
            episode.phase,
            SiblingRecoveryEpisodePhase::Probing
                | SiblingRecoveryEpisodePhase::Granted
                | SiblingRecoveryEpisodePhase::AwaitingConfirmation
        ) {
            return Ok(false);
        }
        let active_deadline = match episode.phase {
            SiblingRecoveryEpisodePhase::Granted
            | SiblingRecoveryEpisodePhase::AwaitingConfirmation => {
                episode.grant_expires_at.unwrap_or(episode.expires_at)
            }
            _ => episode.expires_at,
        };
        if now >= active_deadline {
            return Ok(false);
        }
        if episode.phase != SiblingRecoveryEpisodePhase::AwaitingConfirmation {
            return Ok(true);
        }
        let Some(expected) = episode
            .pending_offer_welcome_id_hex
            .as_deref()
            .and_then(|hex_id| hex::decode(hex_id).ok())
            .map(MessageId::new)
        else {
            return Ok(false);
        };
        Ok(cgka_traits::WelcomeStorage::list_welcomes(account)?
            .into_iter()
            .any(|offer| offer.message_id == expected && offer.rejoin.is_some()))
    }

    /// Return the live settled `(epoch, local_state_token)` pin if `group_id`
    /// is eligible for Phase 2 automatic pull-on-`NeedsDeepRepair` against a
    /// parked epoch gap at `gap_stalled_epoch`, or `None` otherwise.
    fn automatic_sibling_recovery_eligible_pin(
        &self,
        group_id: &GroupId,
        gap_stalled_epoch: u64,
    ) -> Result<Option<cgka_traits::EpochPin>, AppError> {
        if self.is_device_group(group_id)? || !self.host_may_see_group(group_id) {
            return Ok(None);
        }
        let Ok(group) = self.runtime.group_record(group_id) else {
            return Ok(None);
        };
        if group.unrecoverable || group.is_terminal() {
            return Ok(None);
        }
        if !matches!(
            self.runtime.epoch_state(group_id),
            Some(EpochState::Stable { .. })
        ) {
            return Ok(None);
        }
        if !self.runtime.is_sibling_recovery_probe_eligible(group_id) {
            return Ok(None);
        }
        let Ok(pin) = self.runtime.epoch_pin(group_id) else {
            return Ok(None);
        };
        if pin.epoch.0 > gap_stalled_epoch {
            return Ok(None);
        }
        Ok(Some(pin))
    }

    /// Earliest unix second when sibling recovery maintenance next needs to
    /// wake: active `Probing`/`Granted`/`AwaitingConfirmation` deadlines plus
    /// any Phase 2 automatic `NeedsDeepRepair` jitter/backoff schedules.
    ///
    /// Never schedules Phase 2 automatic probes under
    /// [`crate::CursorPersistence::Frozen`].
    pub(crate) fn sibling_recovery_next_due_secs(
        &self,
        storage: &storage_sqlite::SqliteAppStorage,
    ) -> Result<Option<u64>, AppError> {
        let mut next = storage.sibling_recovery_next_deadline_secs()?;
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen {
            return Ok(next);
        }
        let Some(dg) = self.trusted_device_group()? else {
            return Ok(next);
        };
        let Ok(own_slot) = self.own_slot() else {
            return Ok(next);
        };
        let Some(roster) = self
            .runtime
            .app_component(&dg, cgka_traits::app_components::DEVICE_ROSTER_COMPONENT_ID)
            .ok()
            .flatten()
            .and_then(|bytes| cgka_traits::app_components::decode_device_roster_v1(&bytes).ok())
        else {
            return Ok(next);
        };
        if !roster.devices.contains_key(&own_slot)
            || !roster.devices.keys().any(|slot| *slot != own_slot)
        {
            return Ok(next);
        }
        let Ok(dg_epoch) = self.runtime.group_record(&dg).map(|group| group.epoch) else {
            return Ok(next);
        };
        let Ok(own_leaf) = self.runtime.own_leaf_index(&dg) else {
            return Ok(next);
        };
        if self
            .runtime
            .member_device_tag_claim(&dg, dg_epoch, own_leaf, &roster)
            .ok()
            .flatten()
            != Some(cgka_traits::app_components::DeviceTagClaim::Device(
                own_slot,
            ))
        {
            return Ok(next);
        }
        let account = self.app.account_storage(&self.state.label)?;
        let now = self.wall_now_seconds();
        for gap in storage.recovery_epoch_gaps()? {
            if !gap.exhausted && gap.parked_at_ms.is_none() {
                continue;
            }
            let group_id = GroupId::new(gap.group_id);
            let Some(pin) =
                self.automatic_sibling_recovery_eligible_pin(&group_id, gap.stalled_epoch)?
            else {
                continue;
            };
            let group_id_hex = hex::encode(group_id.as_slice());
            if let Some(episode) = storage.sibling_recovery_episode(&group_id_hex)?
                && self.has_active_sibling_recovery_episode(&account, &episode, now)?
            {
                continue;
            }
            let candidate = match storage.sibling_recovery_auto_state(&group_id_hex)? {
                Some(state)
                    if state.stalled_epoch == pin.epoch.0
                        && state.local_state_token == pin.identity =>
                {
                    if state.parked_reason.is_some() {
                        continue;
                    }
                    if state.gap_revision != gap.ticket.revision {
                        // Gap was re-armed and re-parked: wake once to update
                        // `gap_revision` and sample fresh 30–180 s jitter (or
                        // park if the A21 budget is already exhausted).
                        0
                    } else {
                        match state.next_due_at {
                            Some(due)
                                if due > now.saturating_add(AUTOMATIC_RETRY_BACKOFF_MAX_SECS) =>
                            {
                                // Backward clock jump pushed `due` past the max window:
                                // wake once to rebase cleanly.
                                0
                            }
                            Some(due) => due,
                            None => 0,
                        }
                    }
                }
                _ => 0,
            };
            next = Some(next.map_or(candidate, |cur| cur.min(candidate)));
        }
        Ok(next)
    }

    async fn start_sibling_recovery_episode(
        &mut self,
        group_id: &GroupId,
        trigger_kind: SiblingRecoveryTriggerKind,
    ) -> Result<bool, AppError> {
        let mut request_id = [0u8; 32];
        OsRng.fill_bytes(&mut request_id);
        self.start_sibling_recovery_episode_with_request_id(group_id, trigger_kind, request_id)
            .await
    }

    async fn start_sibling_recovery_episode_with_request_id(
        &mut self,
        group_id: &GroupId,
        trigger_kind: SiblingRecoveryTriggerKind,
        request_id: [u8; 32],
    ) -> Result<bool, AppError> {
        self.reconcile_installed_sibling_recovery_episodes()?;
        self.retire_expired_sibling_recovery_offers()?;
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let now = self.wall_now_seconds();

        // Never start a duplicate episode while an unexpired `Probing`,
        // `Granted`, or `AwaitingConfirmation` (with a live stored rejoin
        // offer) episode is already active for this chat. This upholds
        // `SiblingRecovery.tla`'s `StartEpisode` precondition and preserves
        // confirmed-missing fork evidence until the user confirms or declines.
        if let Some(existing) = storage.sibling_recovery_episode(&group_id_hex)?
            && self.has_active_sibling_recovery_episode(&account, &existing, now)?
        {
            return Ok(false);
        }

        let Some(exchange) = self.device_group_exchange()? else {
            return Err(AppError::DeviceGroupRefused("not_trusted_device_group"));
        };
        if !exchange.tagged {
            return Err(AppError::DeviceGroupRefused("sender_not_tagged"));
        }

        let group = self.runtime.group_record(group_id)?;
        let prev_attempts = storage
            .sibling_recovery_episode(&group_id_hex)?
            .map_or(0, |ep| ep.attempts_used);

        // No linked siblings in the roster: surface a clear terminal state.
        if exchange.siblings().is_empty() {
            let phase = if trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable {
                SiblingRecoveryEpisodePhase::FallbackNip59
            } else {
                SiblingRecoveryEpisodePhase::NoHealthySibling
            };
            let episode = SiblingRecoveryEpisodeRecord {
                group_id_hex: group_id_hex.clone(),
                request_id,
                trigger_kind,
                phase,
                started_at: now,
                expires_at: now,
                settle_deadline_ms: None,
                local_epoch: group.epoch.0,
                local_state_token: [0u8; 32],
                recent_own_messages_json: "[]".into(),
                recent_own_truncated: false,
                unrecoverable: group.unrecoverable,
                attempts_used: prev_attempts.saturating_add(1),
                grant_coordinator_slot: None,
                grant_kp_ref: None,
                grant_expires_at: None,
                grant_corroborated: false,
                grant_allow_auto_install: false,
                grant_confirmed_missing_json: "[]".into(),
                grant_delivery_unverified: false,
                grant_sent: false,
                grant_payload_json: None,
                pending_offer_welcome_id_hex: None,
                candidates_json: EpisodeSettleState::default().encode()?,
                seen_already_converged: false,
                seen_requires_admin: false,
                updated_at: now,
            };
            storage.put_sibling_recovery_episode(&episode)?;
            self.mark_recovery_status_changed(group_id);
            self.record_sibling_recovery_audit(
                group_id,
                SiblingRecoveryRole::Requester,
                if phase == SiblingRecoveryEpisodePhase::FallbackNip59 {
                    SiblingRecoveryStage::FallbackToNip59
                } else {
                    SiblingRecoveryStage::NoHealthySibling
                },
                Some(map_trigger_to_audit(trigger_kind)),
                Some(request_id),
                None,
                None,
                None,
                Some(SiblingRecoveryReason::NoEligibleResponder),
            );
            return Ok(false);
        }

        let self_pubkey_hex = hex::encode(self.runtime.self_id().as_slice());
        let (recent_own, recent_own_truncated) = storage
            .recent_own_sent_messages_for_sibling_recovery(
                &group_id_hex,
                &self_pubkey_hex,
                MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES,
            )?;
        let recent_ids_fixed = hex_ids_to_fixed_32(&recent_own);
        let probe_expires_at = now.saturating_add(PROBE_MAX_WAIT_SECS);
        let (probe_msg, local_state_token) = self.runtime.build_sibling_recovery_probe(
            group_id,
            request_id,
            probe_expires_at,
            recent_ids_fixed,
            recent_own_truncated,
        )?;
        let probe_json = probe_msg
            .encode()
            .map_err(marmot_session::SessionError::from)?;
        let recent_own_messages_json = serde_json::to_string(&recent_own)
            .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;

        // Record durable episode BEFORE publishing the probe (torn-write-free).
        let mut episode = SiblingRecoveryEpisodeRecord {
            group_id_hex: group_id_hex.clone(),
            request_id,
            trigger_kind,
            phase: SiblingRecoveryEpisodePhase::Probing,
            started_at: now,
            expires_at: probe_expires_at,
            settle_deadline_ms: None,
            local_epoch: group.epoch.0,
            local_state_token,
            recent_own_messages_json,
            recent_own_truncated,
            unrecoverable: group.unrecoverable,
            attempts_used: prev_attempts.saturating_add(1),
            grant_coordinator_slot: None,
            grant_kp_ref: None,
            grant_expires_at: None,
            grant_corroborated: false,
            grant_allow_auto_install: false,
            grant_confirmed_missing_json: "[]".into(),
            grant_delivery_unverified: false,
            grant_sent: false,
            grant_payload_json: None,
            pending_offer_welcome_id_hex: None,
            candidates_json: EpisodeSettleState::default().encode()?,
            seen_already_converged: false,
            seen_requires_admin: false,
            updated_at: now,
        };
        storage.put_sibling_recovery_episode(&episode)?;
        self.sync_sibling_recovery_nip59_deferrals()?;

        let event = self.device_group_event(KIND_SIBLING_RECOVERY, probe_json)?;
        let send_result = self
            .send_device_group_event_at(&exchange.group_id, event, Some(exchange.pin))
            .await;

        match send_result {
            Ok(true) => {
                self.device_group_work_changed = true;
                self.mark_recovery_status_changed(group_id);
                self.record_sibling_recovery_audit(
                    group_id,
                    SiblingRecoveryRole::Requester,
                    SiblingRecoveryStage::ProbeSent,
                    Some(map_trigger_to_audit(trigger_kind)),
                    Some(request_id),
                    None,
                    None,
                    None,
                    None,
                );
                Ok(true)
            }
            Ok(false) => {
                episode.phase = if trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable {
                    SiblingRecoveryEpisodePhase::FallbackNip59
                } else {
                    SiblingRecoveryEpisodePhase::Failed
                };
                episode.updated_at = self.wall_now_seconds();
                storage.put_sibling_recovery_episode(&episode)?;
                self.sync_sibling_recovery_nip59_deferrals()?;
                self.mark_recovery_status_changed(group_id);
                self.record_sibling_recovery_audit(
                    group_id,
                    SiblingRecoveryRole::Requester,
                    SiblingRecoveryStage::Failed,
                    Some(map_trigger_to_audit(trigger_kind)),
                    Some(request_id),
                    None,
                    None,
                    None,
                    Some(SiblingRecoveryReason::PublishFailed),
                );
                Ok(false)
            }
            Err(error) => {
                // Epoch unsettled/mismatch before encryption: mark failed cleanly
                // so a retry or NIP-59 fallback isn't wedged by a probe never sent.
                episode.phase = if trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable {
                    SiblingRecoveryEpisodePhase::FallbackNip59
                } else {
                    SiblingRecoveryEpisodePhase::Failed
                };
                episode.updated_at = self.wall_now_seconds();
                let _ = storage.put_sibling_recovery_episode(&episode);
                let _ = self.sync_sibling_recovery_nip59_deferrals();
                self.mark_recovery_status_changed(group_id);
                Err(error)
            }
        }
    }

    /// Receive a `kind 479` sibling recovery message from the trusted device
    /// group (`observe_device_group_event`).
    pub(crate) fn receive_sibling_recovery_message(
        &mut self,
        device_group_id: &GroupId,
        message_id: &MessageId,
        sender: (EpochId, Option<u32>),
        created_at: u64,
        content: &str,
    ) -> Result<(), AppError> {
        let Some(exchange) = self.device_group_exchange()? else {
            return Err(AppError::DeviceGroupRefused("not_trusted_device_group"));
        };
        if exchange.group_id != *device_group_id {
            return Err(AppError::DeviceGroupRefused("not_trusted_device_group"));
        }
        let sender_slot = self.sending_device(device_group_id, &exchange.roster, sender)?;
        if !exchange.is_sibling(&sender_slot) {
            return Ok(());
        }
        let msg = SiblingRecoveryMessage::decode(content)
            .map_err(|_| AppError::DeviceGroupRefused("invalid_sibling_recovery_message"))?;

        match msg {
            SiblingRecoveryMessage::Probe(probe) => {
                self.handle_sibling_recovery_probe(&exchange, sender_slot, probe)
            }
            SiblingRecoveryMessage::ProbeResponse(response) => {
                self.handle_sibling_recovery_probe_response(&exchange, sender_slot, response)
            }
            SiblingRecoveryMessage::Grant(grant) => {
                self.handle_sibling_recovery_grant(&exchange, sender_slot, grant)
            }
            SiblingRecoveryMessage::RecoveryWelcome(rw) => self.handle_sibling_recovery_welcome(
                &exchange,
                message_id,
                sender_slot,
                created_at,
                content,
                rw,
            ),
        }
    }

    fn handle_sibling_recovery_probe(
        &mut self,
        exchange: &Exchange,
        requester_slot: DeviceSlotId,
        probe: SiblingRecoveryProbe,
    ) -> Result<(), AppError> {
        let now = self.wall_now_seconds();
        if probe.expires_at <= now || self.is_device_group(&probe.group_id)? {
            return Ok(());
        }
        if !self.runtime.ensure_group_hydrated(&probe.group_id)? {
            return Ok(());
        }
        self.record_sibling_recovery_audit(
            &probe.group_id,
            SiblingRecoveryRole::Coordinator,
            SiblingRecoveryStage::ProbeReceived,
            None,
            Some(probe.request_id),
            None,
            None,
            None,
            None,
        );

        let group = self.runtime.group_record(&probe.group_id)?;
        // Coordinator must be free of local epoch gaps / stalls in addition to
        // engine-level `Stable` checks.
        if self
            .epoch_gap_open_since(&probe.group_id, group.epoch)?
            .is_some()
        {
            self.record_sibling_recovery_audit(
                &probe.group_id,
                SiblingRecoveryRole::Coordinator,
                SiblingRecoveryStage::Refused,
                None,
                Some(probe.request_id),
                None,
                None,
                None,
                Some(SiblingRecoveryReason::LocalEpochGap),
            );
            return Ok(());
        }

        let eval = self.runtime.evaluate_sibling_recovery_probe(
            &probe.group_id,
            &exchange.roster,
            requester_slot,
            &probe,
        )?;
        let (source, already_converged, corroborated_by_other_account) = match eval {
            SiblingRecoveryProbeEvaluation::Eligible {
                source,
                already_converged,
                corroborated_by_other_account,
            } => (source, already_converged, corroborated_by_other_account),
            SiblingRecoveryProbeEvaluation::Ineligible { reason } => {
                self.record_sibling_recovery_audit(
                    &probe.group_id,
                    SiblingRecoveryRole::Coordinator,
                    SiblingRecoveryStage::Refused,
                    None,
                    Some(probe.request_id),
                    None,
                    None,
                    None,
                    Some(map_ineligible_reason_to_audit(reason)),
                );
                return Ok(());
            }
        };

        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(probe.group_id.as_slice());
        let requester_slot_hex = hex::encode(requester_slot);

        // Enforce durable 600 s per-`(group, target)` coordinator cooldown AND
        // durable rolling-window per-group Commit rate cap before advertising
        // eligibility to stage a new commit (still allow `already_converged`
        // so a converged requester immediately learns it is at tip).
        let existing_coord =
            storage.sibling_recovery_coordinator_state(&group_id_hex, &requester_slot_hex)?;
        if !already_converged {
            if existing_coord
                .as_ref()
                .and_then(|c| c.commit_started_at)
                .is_some_and(|ts| now < ts.saturating_add(COORDINATOR_COMMIT_COOLDOWN_SECS))
            {
                self.record_sibling_recovery_audit(
                    &probe.group_id,
                    SiblingRecoveryRole::Coordinator,
                    SiblingRecoveryStage::Refused,
                    None,
                    Some(probe.request_id),
                    Some(corroborated_by_other_account),
                    None,
                    None,
                    Some(SiblingRecoveryReason::CommitCooldown),
                );
                return Ok(());
            }
            if coordinator_group_commit_rate_capped(&storage, &group_id_hex, now)? {
                self.record_sibling_recovery_audit(
                    &probe.group_id,
                    SiblingRecoveryRole::Coordinator,
                    SiblingRecoveryStage::Refused,
                    None,
                    Some(probe.request_id),
                    Some(corroborated_by_other_account),
                    None,
                    None,
                    Some(SiblingRecoveryReason::GroupCommitRateCap),
                );
                return Ok(());
            }
        }

        let probed_ids_hex: Vec<String> = probe
            .recent_own_message_ids
            .iter()
            .map(hex::encode)
            .collect();
        let coverage = storage.sibling_recovery_history_coverage(&group_id_hex, &probed_ids_hex)?;
        let (floor_epoch, floor_timestamp) = coordinator_history_floor(&group);
        let missing_own_message_ids: Vec<[u8; 32]> = coverage
            .missing_message_ids_hex
            .iter()
            .filter_map(|id_hex| <[u8; 32]>::try_from(hex::decode(id_hex).ok()?).ok())
            .collect();
        let missing_own_count = missing_own_message_ids.len() as u64;

        // Persist the probed anchor so a subsequent `Grant` from this requester
        // binds to the exact `(probe_epoch, probe_authenticator_hash)` evaluated.
        let coord = SiblingRecoveryCoordinatorRecord {
            group_id_hex: group_id_hex.clone(),
            requester_slot_hex,
            last_request_id: Some(probe.request_id),
            last_probe_epoch: probe.epoch.0,
            last_probe_authenticator_hash: Some(probe.epoch_authenticator_hash),
            last_probe_min_own_timestamp: coverage.earliest_event.map(|(_, ts)| ts),
            commit_started_at: existing_coord.as_ref().and_then(|c| c.commit_started_at),
            commit_id: existing_coord.as_ref().and_then(|c| c.commit_id.clone()),
            commit_rate_cap_reservation_id: existing_coord
                .as_ref()
                .and_then(|c| c.commit_rate_cap_reservation_id),
            delta_history_queued: existing_coord
                .as_ref()
                .is_some_and(|c| c.delta_history_queued),
            pending_grant_json: existing_coord
                .as_ref()
                .and_then(|c| c.pending_grant_json.clone()),
            pending_grant_expires_at: existing_coord
                .as_ref()
                .and_then(|c| c.pending_grant_expires_at),
            updated_at: now,
        };
        storage.put_sibling_recovery_coordinator_state(&coord)?;

        let response = SiblingRecoveryMessage::ProbeResponse(SiblingRecoveryProbeResponse {
            group_id: probe.group_id.clone(),
            request_id: probe.request_id,
            expires_at: probe.expires_at,
            source,
            already_converged,
            corroborated_by_other_account,
            local_history_floor_epoch: EpochId(floor_epoch),
            local_history_floor_timestamp: floor_timestamp,
            missing_own_message_ids,
        });
        let content_json = response
            .encode()
            .map_err(marmot_session::SessionError::from)?;
        self.pending_sibling_recovery_probe_responses
            .push(PendingSiblingRecoveryProbeResponse {
                group_id: probe.group_id,
                request_id: probe.request_id,
                content_json,
                already_converged,
                corroborated: corroborated_by_other_account,
                missing_own_count,
                expires_at: probe.expires_at,
            });
        self.device_group_work_changed = true;
        Ok(())
    }

    fn handle_sibling_recovery_probe_response(
        &mut self,
        _exchange: &Exchange,
        coordinator_slot: DeviceSlotId,
        response: SiblingRecoveryProbeResponse,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(response.group_id.as_slice());
        let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            return Ok(());
        };
        if episode.phase != SiblingRecoveryEpisodePhase::Probing
            || episode.request_id != response.request_id
        {
            return Ok(());
        }
        let now = self.wall_now_seconds();
        let now_ms = u64::try_from(self.wall_now_ms()).unwrap_or(0);
        if now >= episode.expires_at || response.expires_at <= now {
            return Ok(());
        }

        let slot_hex = hex::encode(coordinator_slot);
        let mut settle = EpisodeSettleState::decode(&episode.candidates_json);
        if !settle.replied_slots.contains(&slot_hex) {
            settle.replied_slots.push(slot_hex);
        }

        if response.already_converged {
            episode.seen_already_converged = true;
        } else {
            let candidate = ProbeCandidateRecord {
                coordinator_slot,
                source: response.source,
                corroborated_by_other_account: response.corroborated_by_other_account,
                local_history_floor_epoch: response.local_history_floor_epoch.0,
                local_history_floor_timestamp: response.local_history_floor_timestamp,
                missing_own_message_ids_hex: response
                    .missing_own_message_ids
                    .iter()
                    .map(hex::encode)
                    .collect(),
            };
            if let Some(existing) = settle
                .candidates
                .iter_mut()
                .find(|c| c.coordinator_slot == coordinator_slot)
            {
                *existing = candidate;
            } else {
                settle.candidates.push(candidate);
            }
            // Start the 4 s settle window when the first corroborated reply
            // arrives so faster corroborated siblings still wait briefly for
            // higher-epoch corroborated siblings.
            if response.corroborated_by_other_account && episode.settle_deadline_ms.is_none() {
                episode.settle_deadline_ms = Some(now_ms.saturating_add(SETTLE_WINDOW_MS));
            }
        }

        episode.candidates_json = settle.encode()?;
        episode.updated_at = now;
        storage.put_sibling_recovery_episode(&episode)?;
        self.device_group_work_changed = true;
        self.record_sibling_recovery_audit(
            &response.group_id,
            SiblingRecoveryRole::Requester,
            SiblingRecoveryStage::ProbeResponseReceived,
            Some(map_trigger_to_audit(episode.trigger_kind)),
            Some(response.request_id),
            Some(response.corroborated_by_other_account),
            None,
            Some(response.missing_own_message_ids.len() as u64),
            None,
        );
        Ok(())
    }

    fn handle_sibling_recovery_grant(
        &mut self,
        exchange: &Exchange,
        requester_slot: DeviceSlotId,
        grant: SiblingRecoveryGrant,
    ) -> Result<(), AppError> {
        if grant.to != exchange.own_slot {
            return Ok(());
        }
        let now = self.wall_now_seconds();
        if grant.expires_at <= now || self.is_device_group(&grant.group_id)? {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(grant.group_id.as_slice());
        let requester_slot_hex = hex::encode(requester_slot);

        let Some(mut coord) =
            storage.sibling_recovery_coordinator_state(&group_id_hex, &requester_slot_hex)?
        else {
            self.record_sibling_recovery_audit(
                &grant.group_id,
                SiblingRecoveryRole::Coordinator,
                SiblingRecoveryStage::Refused,
                None,
                Some(grant.request_id),
                None,
                None,
                None,
                Some(SiblingRecoveryReason::SourceMismatch),
            );
            return Ok(());
        };
        if coord.last_request_id != Some(grant.request_id)
            || coord.last_probe_authenticator_hash.is_none()
        {
            self.record_sibling_recovery_audit(
                &grant.group_id,
                SiblingRecoveryRole::Coordinator,
                SiblingRecoveryStage::Refused,
                None,
                Some(grant.request_id),
                None,
                None,
                None,
                Some(SiblingRecoveryReason::SourceMismatch),
            );
            return Ok(());
        }
        if coord
            .commit_started_at
            .is_some_and(|ts| now < ts.saturating_add(COORDINATOR_COMMIT_COOLDOWN_SECS))
        {
            self.record_sibling_recovery_audit(
                &grant.group_id,
                SiblingRecoveryRole::Coordinator,
                SiblingRecoveryStage::Refused,
                None,
                Some(grant.request_id),
                None,
                None,
                None,
                Some(SiblingRecoveryReason::CommitCooldown),
            );
            return Ok(());
        }
        if coordinator_group_commit_rate_capped(&storage, &group_id_hex, now)? {
            self.record_sibling_recovery_audit(
                &grant.group_id,
                SiblingRecoveryRole::Coordinator,
                SiblingRecoveryStage::Refused,
                None,
                Some(grant.request_id),
                None,
                None,
                None,
                Some(SiblingRecoveryReason::GroupCommitRateCap),
            );
            return Ok(());
        }

        let grant_expires_at = grant.expires_at;
        let grant_request_id = grant.request_id;
        let grant_group_id = grant.group_id.clone();
        let grant_json = SiblingRecoveryMessage::Grant(grant)
            .encode()
            .map_err(marmot_session::SessionError::from)?;
        coord.pending_grant_json = Some(grant_json);
        coord.pending_grant_expires_at = Some(grant_expires_at);
        coord.updated_at = now;
        storage.put_sibling_recovery_coordinator_state(&coord)?;
        self.device_group_work_changed = true;
        self.record_sibling_recovery_audit(
            &grant_group_id,
            SiblingRecoveryRole::Coordinator,
            SiblingRecoveryStage::GrantReceived,
            None,
            Some(grant_request_id),
            None,
            None,
            None,
            None,
        );
        Ok(())
    }

    fn handle_sibling_recovery_welcome(
        &mut self,
        exchange: &Exchange,
        message_id: &MessageId,
        sender_slot: DeviceSlotId,
        created_at: u64,
        content: &str,
        rw: SiblingRecoveryWelcome,
    ) -> Result<(), AppError> {
        if rw.to != exchange.own_slot || rw.welcome.to != exchange.own_slot {
            return Ok(());
        }
        if rw.welcome.from != sender_slot {
            return Err(AppError::DeviceGroupRefused("sender_not_tagged"));
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(rw.group_id.as_slice());
        let Some(episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            return Ok(());
        };
        if episode.phase != SiblingRecoveryEpisodePhase::Granted
            || episode.request_id != rw.request_id
            || episode.grant_coordinator_slot != Some(sender_slot)
        {
            return Ok(());
        }
        let now = self.wall_now_seconds();
        storage.stash_sibling_recovery_welcome(&StashedSiblingRecoveryWelcome {
            message_id_hex: hex::encode(message_id.as_slice()),
            group_id_hex,
            request_id: rw.request_id,
            sender_slot_hex: hex::encode(sender_slot),
            content_json: content.to_owned(),
            created_at,
            received_at: now,
        })?;
        self.device_group_work_changed = true;
        self.record_sibling_recovery_audit(
            &rw.group_id,
            SiblingRecoveryRole::Requester,
            SiblingRecoveryStage::WelcomeReceived,
            Some(map_trigger_to_audit(episode.trigger_kind)),
            Some(rw.request_id),
            Some(episode.grant_corroborated),
            Some(episode.grant_allow_auto_install),
            None,
            None,
        );
        Ok(())
    }

    /// Reconcile durable sibling-recovery episodes against live MLS state:
    /// - Any `Granted` or `AwaitingConfirmation` episode whose
    ///   `RecoveryWelcome` was already durably installed by MLS settles
    ///   idempotently to `Healed` (marking confirmed-missing own messages).
    /// - Any `AwaitingConfirmation` episode whose stored sibling rejoin offer
    ///   was superseded (e.g., deleted by `record_join` when an unrelated
    ///   ordinary rejoin offer was confirmed) transitions cleanly to a
    ///   terminal state without applying sibling delivery evidence.
    /// - Any `FallbackNip59` episode whose group is no longer `Unrecoverable`
    ///   (healed via `#2672` NIP-59) clears `unrecoverable` so a future
    ///   `Unrecoverable` transition retries `kind 479` sibling-first recovery.
    pub(crate) fn reconcile_installed_sibling_recovery_episodes(&mut self) -> Result<(), AppError> {
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let now = self.wall_now_seconds();
        let mut any_reconciled = false;
        let mut stored_offers: Option<Vec<MessageId>> = None;
        for mut episode in storage.list_sibling_recovery_episodes()? {
            let Ok(group_bytes) = hex::decode(&episode.group_id_hex) else {
                continue;
            };
            let group_id = GroupId::new(group_bytes);
            if !self
                .runtime
                .ensure_group_hydrated(&group_id)
                .unwrap_or(false)
            {
                continue;
            }
            if episode.phase == SiblingRecoveryEpisodePhase::FallbackNip59 && episode.unrecoverable
            {
                if !matches!(
                    self.runtime.epoch_state(&group_id),
                    Some(EpochState::Unrecoverable { .. })
                ) {
                    episode.unrecoverable = false;
                    episode.updated_at = now;
                    storage.put_sibling_recovery_episode(&episode)?;
                    any_reconciled = true;
                }
                continue;
            }
            if !matches!(
                episode.phase,
                SiblingRecoveryEpisodePhase::Granted
                    | SiblingRecoveryEpisodePhase::AwaitingConfirmation
            ) {
                continue;
            }
            if !self
                .runtime
                .sibling_recovery_request_installed(&group_id, &episode.request_id)?
            {
                if episode.phase == SiblingRecoveryEpisodePhase::AwaitingConfirmation {
                    let offers = match stored_offers.as_ref() {
                        Some(offers) => offers,
                        None => {
                            let ids: Vec<MessageId> =
                                cgka_traits::WelcomeStorage::list_welcomes(&account)?
                                    .into_iter()
                                    .filter(|offer| offer.rejoin.is_some())
                                    .map(|offer| offer.message_id)
                                    .collect();
                            stored_offers.insert(ids)
                        }
                    };
                    let still_offered = episode
                        .pending_offer_welcome_id_hex
                        .as_deref()
                        .and_then(|hex_id| hex::decode(hex_id).ok())
                        .map(MessageId::new)
                        .is_some_and(|expected| offers.contains(&expected));
                    if !still_offered {
                        self.retire_superseded_awaiting_confirmation_episode(
                            &group_id,
                            &mut episode,
                            now,
                        )?;
                        any_reconciled = true;
                    }
                }
                continue;
            }
            if self.has_post_probe_own_messages(&group_id, &episode)? {
                episode.grant_delivery_unverified = true;
            }
            let marked = self.mark_confirmed_missing_fork_own_messages(&group_id, &episode)?;
            self.history_recovery.clear_recovered_group(&group_id);
            episode.phase = SiblingRecoveryEpisodePhase::Healed;
            episode.pending_offer_welcome_id_hex = None;
            episode.updated_at = now;
            storage.put_sibling_recovery_episode(&episode)?;
            let _ = storage.delete_sibling_recovery_auto_state(&episode.group_id_hex);
            for stashed in storage.list_stashed_sibling_recovery_welcomes()? {
                if stashed.group_id_hex == episode.group_id_hex
                    && stashed.request_id == episode.request_id
                {
                    let _ =
                        storage.delete_stashed_sibling_recovery_welcome(&stashed.message_id_hex);
                }
            }
            self.mark_recovery_status_changed(&group_id);
            self.record_sibling_recovery_audit(
                &group_id,
                SiblingRecoveryRole::Requester,
                SiblingRecoveryStage::WelcomeInstalled,
                Some(map_trigger_to_audit(episode.trigger_kind)),
                Some(episode.request_id),
                Some(episode.grant_corroborated),
                Some(episode.grant_allow_auto_install),
                Some(marked),
                None,
            );
            any_reconciled = true;
        }
        if any_reconciled {
            self.sync_sibling_recovery_nip59_deferrals()?;
        }
        Ok(())
    }

    fn retire_superseded_awaiting_confirmation_episode(
        &mut self,
        group_id: &GroupId,
        episode: &mut SiblingRecoveryEpisodeRecord,
        now: u64,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        if let Some(kp_ref) = episode.grant_kp_ref.as_deref() {
            let _ = self
                .runtime
                .abandon_sibling_recovery_key_package(group_id, kp_ref);
        }
        let still_unrecoverable = matches!(
            self.runtime.epoch_state(group_id),
            Some(EpochState::Unrecoverable { .. })
        );
        episode.phase = if still_unrecoverable {
            SiblingRecoveryEpisodePhase::FallbackNip59
        } else {
            SiblingRecoveryEpisodePhase::Failed
        };
        episode.unrecoverable = still_unrecoverable;
        episode.pending_offer_welcome_id_hex = None;
        episode.updated_at = now;
        storage.put_sibling_recovery_episode(episode)?;
        self.mark_recovery_status_changed(group_id);
        self.record_sibling_recovery_audit(
            group_id,
            SiblingRecoveryRole::Requester,
            SiblingRecoveryStage::Failed,
            Some(map_trigger_to_audit(episode.trigger_kind)),
            Some(episode.request_id),
            Some(episode.grant_corroborated),
            Some(episode.grant_allow_auto_install),
            None,
            Some(SiblingRecoveryReason::BranchMoved),
        );
        Ok(())
    }

    /// Whether the requester authored any new own message in `group_id` after
    /// the probe snapshot was captured (including any still-pending local send
    /// or crossing the 64-message truncation boundary since the probe).
    fn has_post_probe_own_messages(
        &self,
        group_id: &GroupId,
        episode: &SiblingRecoveryEpisodeRecord,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let self_pubkey_hex = hex::encode(self.runtime.self_id().as_slice());
        if storage
            .has_pending_own_sent_messages_for_sibling_recovery(&group_id_hex, &self_pubkey_hex)?
        {
            return Ok(true);
        }
        let (current_own, current_truncated) = storage
            .recent_own_sent_messages_for_sibling_recovery(
                &group_id_hex,
                &self_pubkey_hex,
                MAX_SIBLING_RECOVERY_RECENT_OWN_MESSAGES,
            )?;
        if current_truncated && !episode.recent_own_truncated {
            return Ok(true);
        }
        let probed_own: Vec<SiblingRecoveryOwnMessage> =
            serde_json::from_str(&episode.recent_own_messages_json).unwrap_or_default();
        let probed_ids: HashSet<&str> = probed_own
            .iter()
            .map(|msg| msg.message_id_hex.as_str())
            .collect();
        Ok(current_own
            .iter()
            .any(|msg| !probed_ids.contains(msg.message_id_hex.as_str())))
    }

    /// Re-check local own messages immediately before joining a
    /// `RecoveryWelcome` (both inline and after an off-worker Blossom fetch).
    /// Any own message sent after the probe lacks coordinator evidence: force
    /// explicit confirmation (`allow_auto_install = false`) and mark
    /// `delivery_unverified = true` without falsely marking the unchecked
    /// message undelivered.
    pub(super) fn recheck_post_probe_own_messages(
        &self,
        group_id: &GroupId,
        episode: &mut SiblingRecoveryEpisodeRecord,
        expected_grant: &mut ExpectedSiblingRecoveryGrant,
    ) -> Result<bool, AppError> {
        if !self.has_post_probe_own_messages(group_id, episode)? {
            return Ok(false);
        }
        let changed = episode.grant_allow_auto_install
            || !episode.grant_delivery_unverified
            || expected_grant.allow_auto_install;
        episode.grant_allow_auto_install = false;
        episode.grant_delivery_unverified = true;
        expected_grant.allow_auto_install = false;
        if changed {
            episode.updated_at = self.wall_now_seconds();
        }
        Ok(changed)
    }

    /// Retire any stored `AwaitingConfirmation` sibling-recovery rejoin offers
    /// whose grant deadline has expired (called both at startup/rehydration and
    /// on every maintenance pass so downtime expiry never wedges a group).
    pub(crate) fn retire_expired_sibling_recovery_offers(&mut self) -> Result<(), AppError> {
        let retired_groups = self.runtime.retire_expired_sibling_recovery_offers()?;
        if retired_groups.is_empty() {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let now = self.wall_now_seconds();
        for group_id in retired_groups {
            let group_id_hex = hex::encode(group_id.as_slice());
            if let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)?
                && episode.phase == SiblingRecoveryEpisodePhase::AwaitingConfirmation
            {
                if let Some(kp_ref) = episode.grant_kp_ref.as_deref() {
                    let _ = self
                        .runtime
                        .abandon_sibling_recovery_key_package(&group_id, kp_ref);
                }
                episode.phase = if episode.trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable
                {
                    SiblingRecoveryEpisodePhase::FallbackNip59
                } else {
                    SiblingRecoveryEpisodePhase::Failed
                };
                episode.pending_offer_welcome_id_hex = None;
                episode.updated_at = now;
                storage.put_sibling_recovery_episode(&episode)?;
                self.record_sibling_recovery_audit(
                    &group_id,
                    SiblingRecoveryRole::Requester,
                    SiblingRecoveryStage::Expired,
                    Some(map_trigger_to_audit(episode.trigger_kind)),
                    Some(episode.request_id),
                    Some(episode.grant_corroborated),
                    Some(episode.grant_allow_auto_install),
                    None,
                    Some(SiblingRecoveryReason::Expired),
                );
            }
            self.mark_recovery_status_changed(&group_id);
        }
        self.sync_sibling_recovery_nip59_deferrals()?;
        Ok(())
    }

    /// Synchronize the session runtime's `#2672` deferral set so `Unrecoverable`
    /// chats in a trusted device group try `kind 479` sibling healing FIRST and
    /// fall back to `#2672` NIP-59 (`kind 1159`) once sibling healing finishes
    /// without healing the group.
    pub(crate) fn sync_sibling_recovery_nip59_deferrals(&mut self) -> Result<(), AppError> {
        if !self.app.device_groups_enabled() {
            self.runtime
                .set_sibling_recovery_deferred_groups(HashSet::new());
            return Ok(());
        }
        let has_trusted_sibling = self
            .device_group_exchange()?
            .is_some_and(|exchange| exchange.tagged && !exchange.siblings().is_empty());
        if !has_trusted_sibling {
            self.runtime
                .set_sibling_recovery_deferred_groups(HashSet::new());
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let now = self.wall_now_seconds();
        let mut deferred = HashSet::new();
        for group_id in self.runtime.live_group_ids()? {
            if self.is_device_group(&group_id)? {
                continue;
            }
            if !matches!(
                self.runtime.epoch_state(&group_id),
                Some(EpochState::Unrecoverable { .. })
            ) {
                continue;
            }
            let group_id_hex = hex::encode(group_id.as_slice());
            match storage.sibling_recovery_episode(&group_id_hex)? {
                // Fast-path not yet started for this Unrecoverable copy (or a
                // prior episode already healed and the group became
                // Unrecoverable again): defer `#2672` only when this group is
                // actually probe-eligible so an unprobeable chat never wedges
                // `#2672`.
                None => {
                    if self.runtime.is_sibling_recovery_probe_eligible(&group_id) {
                        deferred.insert(group_id);
                    }
                }
                Some(ep)
                    if !ep.unrecoverable || ep.phase == SiblingRecoveryEpisodePhase::Healed =>
                {
                    if self.runtime.is_sibling_recovery_probe_eligible(&group_id) {
                        deferred.insert(group_id);
                    }
                }
                Some(ep)
                    if matches!(
                        ep.phase,
                        SiblingRecoveryEpisodePhase::Probing
                            | SiblingRecoveryEpisodePhase::Granted
                            | SiblingRecoveryEpisodePhase::AwaitingConfirmation
                    ) =>
                {
                    let deadline = match ep.phase {
                        SiblingRecoveryEpisodePhase::Granted
                        | SiblingRecoveryEpisodePhase::AwaitingConfirmation => {
                            ep.grant_expires_at.unwrap_or(ep.expires_at)
                        }
                        _ => ep.expires_at,
                    };
                    if now < deadline {
                        deferred.insert(group_id);
                    }
                }
                Some(_) => {}
            }
        }
        self.runtime.set_sibling_recovery_deferred_groups(deferred);
        Ok(())
    }

    /// Maintenance pass driving all requester-side and coordinator-side
    /// `kind 479` sibling recovery work.
    pub(crate) async fn drive_sibling_recovery(&mut self, held: &[GroupId]) {
        if let Err(error) = self.reconcile_installed_sibling_recovery_episodes() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "reconcile_installed_sibling_recovery_episodes",
                error_kind = error.privacy_safe_kind(),
                "failed reconciling installed sibling recovery episodes"
            );
        }
        if let Err(error) = self.retire_expired_sibling_recovery_offers() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "retire_expired_sibling_recovery_offers",
                error_kind = error.privacy_safe_kind(),
                "failed retiring expired sibling recovery offers"
            );
        }
        if !self.app.device_groups_enabled() || self.runtime.maintenance_is_paused() {
            let _ = self.sync_sibling_recovery_nip59_deferrals();
            return;
        }
        let exchange = match self.device_group_exchange() {
            Ok(Some(exchange)) if exchange.tagged => exchange,
            Ok(_) => {
                let _ = self.sync_sibling_recovery_nip59_deferrals();
                return;
            }
            Err(error) => {
                self.device_group_work_changed = true;
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "drive_sibling_recovery",
                    error_kind = error.privacy_safe_kind(),
                    "device group exchange unreadable for sibling recovery"
                );
                return;
            }
        };

        if let Err(error) = self
            .flush_pending_sibling_recovery_probe_responses(&exchange)
            .await
        {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "flush_pending_sibling_recovery_probe_responses",
                error_kind = error.privacy_safe_kind(),
                "sibling recovery probe responses deferred"
            );
        }
        if let Err(error) = self
            .drive_unrecoverable_sibling_recovery_fast_path(&exchange)
            .await
        {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "drive_unrecoverable_sibling_recovery_fast_path",
                error_kind = error.privacy_safe_kind(),
                "unrecoverable sibling recovery fast-path deferred"
            );
        }
        if let Err(error) = self.drive_requester_sibling_recovery(&exchange).await {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "drive_requester_sibling_recovery",
                error_kind = error.privacy_safe_kind(),
                "requester sibling recovery deferred"
            );
        }
        if let Err(error) = self
            .drive_automatic_needs_deep_repair_sibling_recovery(&exchange)
            .await
        {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "drive_automatic_needs_deep_repair_sibling_recovery",
                error_kind = error.privacy_safe_kind(),
                "automatic needs-deep-repair sibling recovery deferred"
            );
        }
        if let Err(error) = self.join_stashed_sibling_recovery_welcomes().await {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "join_stashed_sibling_recovery_welcomes",
                error_kind = error.privacy_safe_kind(),
                "stashed sibling recovery welcome join deferred"
            );
        }
        if let Err(error) = self
            .drive_coordinator_sibling_recovery(&exchange, held)
            .await
        {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "drive_coordinator_sibling_recovery",
                error_kind = error.privacy_safe_kind(),
                "coordinator sibling recovery deferred"
            );
        }
        let _ = self.sync_sibling_recovery_nip59_deferrals();
    }

    async fn flush_pending_sibling_recovery_probe_responses(
        &mut self,
        exchange: &Exchange,
    ) -> Result<(), AppError> {
        let pending = std::mem::take(&mut self.pending_sibling_recovery_probe_responses);
        let now = self.wall_now_seconds();
        for (index, item) in pending.iter().enumerate() {
            if item.expires_at <= now {
                continue;
            }
            let event =
                self.device_group_event(KIND_SIBLING_RECOVERY, item.content_json.clone())?;
            match self
                .send_device_group_event_at(&exchange.group_id, event, Some(exchange.pin))
                .await
            {
                Ok(true) => {
                    self.record_sibling_recovery_audit(
                        &item.group_id,
                        SiblingRecoveryRole::Coordinator,
                        if item.already_converged {
                            SiblingRecoveryStage::AlreadyConverged
                        } else {
                            SiblingRecoveryStage::ProbeResponseSent
                        },
                        None,
                        Some(item.request_id),
                        Some(item.corroborated),
                        None,
                        Some(item.missing_own_count),
                        None,
                    );
                }
                Ok(false) => {}
                Err(error)
                    if matches!(
                        error.as_engine_error(),
                        Some(
                            EngineError::AppMessageEpochUnsettled { .. }
                                | EngineError::AppMessageEpochMismatch { .. }
                        )
                    ) =>
                {
                    self.pending_sibling_recovery_probe_responses
                        .extend(pending[index..].iter().cloned());
                    self.device_group_work_changed = true;
                    return Ok(());
                }
                Err(error) => {
                    self.pending_sibling_recovery_probe_responses
                        .extend(pending[index..].iter().cloned());
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    async fn drive_unrecoverable_sibling_recovery_fast_path(
        &mut self,
        exchange: &Exchange,
    ) -> Result<(), AppError> {
        if exchange.siblings().is_empty() {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let live_groups = self.runtime.live_group_ids()?;
        for group_id in live_groups {
            if self.is_device_group(&group_id)? {
                continue;
            }
            if !matches!(
                self.runtime.epoch_state(&group_id),
                Some(EpochState::Unrecoverable { .. })
            ) {
                continue;
            }
            let group_id_hex = hex::encode(group_id.as_slice());
            let should_start = match storage.sibling_recovery_episode(&group_id_hex)? {
                None => true,
                // If an earlier manual episode ran before the group became
                // Unrecoverable, or a previously healed chat later became
                // Unrecoverable again, give the fast-path a fresh attempt.
                Some(ep) => !ep.unrecoverable || ep.phase == SiblingRecoveryEpisodePhase::Healed,
            };
            if should_start {
                match self
                    .start_sibling_recovery_episode(
                        &group_id,
                        SiblingRecoveryTriggerKind::Unrecoverable,
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(error) if is_permanent_unrecoverable_probe_ineligibility(&error) => {
                        let now = self.wall_now_seconds();
                        let prev_attempts = storage
                            .sibling_recovery_episode(&group_id_hex)?
                            .map_or(0, |ep| ep.attempts_used);
                        let local_epoch = self
                            .runtime
                            .group_record(&group_id)
                            .map_or(0, |group| group.epoch.0);
                        let mut request_id = [0u8; 32];
                        OsRng.fill_bytes(&mut request_id);
                        let fallback = SiblingRecoveryEpisodeRecord {
                            group_id_hex: group_id_hex.clone(),
                            request_id,
                            trigger_kind: SiblingRecoveryTriggerKind::Unrecoverable,
                            phase: SiblingRecoveryEpisodePhase::FallbackNip59,
                            started_at: now,
                            expires_at: now,
                            settle_deadline_ms: None,
                            local_epoch,
                            local_state_token: [0u8; 32],
                            recent_own_messages_json: "[]".into(),
                            recent_own_truncated: false,
                            unrecoverable: true,
                            attempts_used: prev_attempts.saturating_add(1),
                            grant_coordinator_slot: None,
                            grant_kp_ref: None,
                            grant_expires_at: None,
                            grant_corroborated: false,
                            grant_allow_auto_install: false,
                            grant_confirmed_missing_json: "[]".into(),
                            grant_delivery_unverified: false,
                            grant_sent: false,
                            grant_payload_json: None,
                            pending_offer_welcome_id_hex: None,
                            candidates_json: EpisodeSettleState::default().encode()?,
                            seen_already_converged: false,
                            seen_requires_admin: false,
                            updated_at: now,
                        };
                        storage.put_sibling_recovery_episode(&fallback)?;
                        self.mark_recovery_status_changed(&group_id);
                    }
                    Err(error) => {
                        // Isolate per-chat probe errors so one unsettled or
                        // unprobeable chat never blocks recovery for other
                        // `Unrecoverable` chats.
                        tracing::warn!(
                            target: TRACE_TARGET,
                            method = "drive_unrecoverable_sibling_recovery_fast_path",
                            error_kind = error.privacy_safe_kind(),
                            "skipped unrecoverable chat during sibling recovery fast-path"
                        );
                    }
                }
            }
        }
        self.sync_sibling_recovery_nip59_deferrals()?;
        Ok(())
    }

    fn settle_failed_automatic_launch(
        &self,
        storage: &storage_sqlite::SqliteAppStorage,
        group_id: &GroupId,
        auto_state: &mut SiblingRecoveryAutoStateRecord,
        request_id: Option<[u8; 32]>,
        now: u64,
    ) -> Result<(), AppError> {
        auto_state.active_request_id = None;
        if auto_state.attempts_used >= MAX_AUTOMATIC_EPISODES {
            auto_state.next_due_at = None;
            auto_state.parked_reason = Some(SiblingRecoveryAutoParkedReason::Exhausted);
            auto_state.updated_at = now;
            storage.put_sibling_recovery_auto_state(auto_state)?;
            self.record_sibling_recovery_audit(
                group_id,
                SiblingRecoveryRole::Requester,
                SiblingRecoveryStage::Refused,
                Some(SiblingRecoveryTrigger::Automatic),
                request_id,
                None,
                None,
                None,
                Some(SiblingRecoveryReason::AutomaticBudgetExhausted),
            );
        } else {
            let retry_delay = sample_inclusive_secs(
                AUTOMATIC_RETRY_BACKOFF_MIN_SECS,
                AUTOMATIC_RETRY_BACKOFF_MAX_SECS,
            );
            auto_state.next_due_at = Some(now.saturating_add(retry_delay));
            auto_state.updated_at = now;
            storage.put_sibling_recovery_auto_state(auto_state)?;
        }
        Ok(())
    }

    /// Phase 2 automatic pull-on-`NeedsDeepRepair` driver:
    /// - Arms a durable randomized 30–180 s jitter delay once a live, usable,
    ///   non-terminal, non-device-group chat's Gen-3 epoch gap parks as
    ///   `NeedsDeepRepair`.
    /// - Launches at most `MAX_AUTOMATIC_EPISODES` (2) automatic probes per
    ///   `(group_id, stalled_epoch, local_state_token)` with backed-off jitter
    ///   between attempts, durably parking on exhaustion, `AlreadyConverged`,
    ///   or `RequiresAdminResync` (zero restart rearm).
    /// - Disabled under `CursorPersistence::Frozen` / `MaintenancePasses::Frozen`.
    async fn drive_automatic_needs_deep_repair_sibling_recovery(
        &mut self,
        exchange: &Exchange,
    ) -> Result<(), AppError> {
        if self.app.cursor_persistence() == crate::CursorPersistence::Frozen
            || !exchange.tagged
            || exchange.siblings().is_empty()
        {
            return Ok(());
        }
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let now = self.wall_now_seconds();

        for gap in storage.recovery_epoch_gaps()? {
            if !gap.exhausted && gap.parked_at_ms.is_none() {
                continue;
            }
            let group_id = GroupId::new(gap.group_id);
            if self.is_device_group(&group_id)? {
                continue;
            }
            if !self
                .runtime
                .ensure_group_hydrated(&group_id)
                .unwrap_or(false)
            {
                continue;
            }
            let Some(pin) =
                self.automatic_sibling_recovery_eligible_pin(&group_id, gap.stalled_epoch)?
            else {
                continue;
            };
            let group_id_hex = hex::encode(group_id.as_slice());
            let existing_episode = storage.sibling_recovery_episode(&group_id_hex)?;
            if let Some(ep) = existing_episode.as_ref()
                && self.has_active_sibling_recovery_episode(&account, ep, now)?
            {
                continue;
            }

            let mut auto_state = match storage.sibling_recovery_auto_state(&group_id_hex)? {
                Some(state)
                    if state.stalled_epoch == pin.epoch.0
                        && state.local_state_token == pin.identity =>
                {
                    state
                }
                _ => {
                    let jitter = sample_inclusive_secs(
                        AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MIN_SECS,
                        AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS,
                    );
                    let fresh = SiblingRecoveryAutoStateRecord {
                        group_id_hex: group_id_hex.clone(),
                        stalled_epoch: pin.epoch.0,
                        local_state_token: pin.identity,
                        gap_revision: gap.ticket.revision,
                        attempts_used: 0,
                        next_due_at: Some(now.saturating_add(jitter)),
                        active_request_id: None,
                        parked_reason: None,
                        updated_at: now,
                    };
                    storage.put_sibling_recovery_auto_state(&fresh)?;
                    continue;
                }
            };

            if auto_state.parked_reason.is_some() {
                continue;
            }

            // Only bind `AlreadyConverged` / `RequiresAdminResync` outcomes to
            // the specific automatic episode that this `auto_state` launched —
            // never let an earlier manual `AlreadyConverged` at the same
            // `(epoch, local_state_token)` suppress a later genuine stall.
            if let Some(active_req_id) = auto_state.active_request_id.take()
                && let Some(ep) = existing_episode.as_ref().filter(|ep| {
                    ep.trigger_kind == SiblingRecoveryTriggerKind::Automatic
                        && ep.request_id == active_req_id
                })
            {
                match ep.phase {
                    SiblingRecoveryEpisodePhase::AlreadyConverged => {
                        auto_state.next_due_at = None;
                        auto_state.parked_reason =
                            Some(SiblingRecoveryAutoParkedReason::AlreadyConverged);
                        auto_state.updated_at = now;
                        storage.put_sibling_recovery_auto_state(&auto_state)?;
                        continue;
                    }
                    SiblingRecoveryEpisodePhase::RequiresAdminResync => {
                        auto_state.next_due_at = None;
                        auto_state.parked_reason =
                            Some(SiblingRecoveryAutoParkedReason::RequiresAdminResync);
                        auto_state.updated_at = now;
                        storage.put_sibling_recovery_auto_state(&auto_state)?;
                        continue;
                    }
                    _ => {}
                }
            }

            // If the epoch gap was re-armed (e.g., via `repair_full_history` /
            // `rearm_all_epoch_gaps_tx`) and later re-parked at the same
            // `(stalled_epoch, local_state_token)`, preserve `attempts_used`
            // (never rearm the A21 budget) while enforcing a fresh 30–180 s
            // jitter delay from the new park time.
            if auto_state.gap_revision != gap.ticket.revision {
                auto_state.gap_revision = gap.ticket.revision;
                if auto_state.attempts_used >= MAX_AUTOMATIC_EPISODES {
                    self.settle_failed_automatic_launch(
                        &storage,
                        &group_id,
                        &mut auto_state,
                        existing_episode.as_ref().map(|ep| ep.request_id),
                        now,
                    )?;
                } else {
                    let jitter = sample_inclusive_secs(
                        AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MIN_SECS,
                        AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS,
                    );
                    auto_state.next_due_at = Some(now.saturating_add(jitter));
                    auto_state.updated_at = now;
                    storage.put_sibling_recovery_auto_state(&auto_state)?;
                }
                continue;
            }

            match auto_state.next_due_at {
                None => {
                    self.settle_failed_automatic_launch(
                        &storage,
                        &group_id,
                        &mut auto_state,
                        existing_episode.as_ref().map(|ep| ep.request_id),
                        now,
                    )?;
                }
                Some(due_at) if due_at > now.saturating_add(AUTOMATIC_RETRY_BACKOFF_MAX_SECS) => {
                    let jitter = sample_inclusive_secs(
                        AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MIN_SECS,
                        AUTOMATIC_NEEDS_DEEP_REPAIR_JITTER_MAX_SECS,
                    );
                    auto_state.next_due_at = Some(now.saturating_add(jitter));
                    auto_state.updated_at = now;
                    storage.put_sibling_recovery_auto_state(&auto_state)?;
                }
                Some(due_at) if now < due_at => {}
                Some(_) => {
                    if auto_state.attempts_used >= MAX_AUTOMATIC_EPISODES {
                        self.settle_failed_automatic_launch(
                            &storage,
                            &group_id,
                            &mut auto_state,
                            existing_episode.as_ref().map(|ep| ep.request_id),
                            now,
                        )?;
                        continue;
                    }
                    // Persist attempt consumption and `active_request_id` BEFORE
                    // sending the probe so a crash or restart can never rearm
                    // the A21 episode budget or misbind the probe outcome.
                    let mut request_id = [0u8; 32];
                    OsRng.fill_bytes(&mut request_id);
                    auto_state.attempts_used = auto_state.attempts_used.saturating_add(1);
                    auto_state.next_due_at = None;
                    auto_state.active_request_id = Some(request_id);
                    auto_state.updated_at = now;
                    storage.put_sibling_recovery_auto_state(&auto_state)?;

                    match self
                        .start_sibling_recovery_episode_with_request_id(
                            &group_id,
                            SiblingRecoveryTriggerKind::Automatic,
                            request_id,
                        )
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            self.settle_failed_automatic_launch(
                                &storage,
                                &group_id,
                                &mut auto_state,
                                Some(request_id),
                                self.wall_now_seconds(),
                            )?;
                        }
                        Err(error) => {
                            let _ = self.settle_failed_automatic_launch(
                                &storage,
                                &group_id,
                                &mut auto_state,
                                Some(request_id),
                                self.wall_now_seconds(),
                            );
                            tracing::warn!(
                                target: TRACE_TARGET,
                                method = "drive_automatic_needs_deep_repair_sibling_recovery",
                                error_kind = error.privacy_safe_kind(),
                                "automatic sibling recovery probe failed for parked epoch gap"
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn drive_requester_sibling_recovery(
        &mut self,
        exchange: &Exchange,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let episodes = storage.list_sibling_recovery_episodes()?;
        let now = self.wall_now_seconds();
        let now_ms = u64::try_from(self.wall_now_ms()).unwrap_or(0);
        let total_siblings = exchange.siblings().len();

        for mut episode in episodes {
            let Ok(group_bytes) = hex::decode(&episode.group_id_hex) else {
                continue;
            };
            let group_id = GroupId::new(group_bytes);
            if !self
                .runtime
                .ensure_group_hydrated(&group_id)
                .unwrap_or(false)
            {
                continue;
            }

            match episode.phase {
                SiblingRecoveryEpisodePhase::Probing => {
                    let settle = EpisodeSettleState::decode(&episode.candidates_json);
                    let all_replied =
                        total_siblings > 0 && settle.replied_slots.len() >= total_siblings;
                    let settle_elapsed = episode
                        .settle_deadline_ms
                        .is_some_and(|deadline| now_ms >= deadline);
                    let probe_expired = now >= episode.expires_at;
                    if !all_replied && !settle_elapsed && !probe_expired {
                        continue;
                    }

                    // When a sibling has already confirmed `already_converged`
                    // (matching our settled epoch and authenticator hash), only
                    // a corroborated sibling strictly ahead of our probed epoch
                    // may supersede `AlreadyConverged`. Never grant a stale or
                    // uncorroborated sibling on an older/losing fork over a
                    // converged sibling. Since `best_candidate` already ranks
                    // corroborated candidates first and then by descending
                    // epoch, filtering its winner is equivalent without cloning
                    // every candidate.
                    let Some(winner) = best_candidate(&settle.candidates)
                        .filter(|candidate| {
                            !episode.seen_already_converged
                                || (candidate.corroborated_by_other_account
                                    && candidate.source.epoch.0 > episode.local_epoch)
                        })
                        .cloned()
                    else {
                        self.close_empty_probe_episode(&storage, &group_id, &mut episode, now)?;
                        continue;
                    };

                    // Classify fork-local own messages against the winning
                    // coordinator's history floor.
                    let probed_own: Vec<SiblingRecoveryOwnMessage> =
                        serde_json::from_str(&episode.recent_own_messages_json).unwrap_or_default();
                    let classification = classify_fork_local_own_messages(
                        &probed_own,
                        episode.recent_own_truncated,
                        winner.local_history_floor_epoch,
                        winner.local_history_floor_timestamp,
                        &winner.missing_own_message_ids_hex,
                    );
                    let post_probe_own = self.has_post_probe_own_messages(&group_id, &episode)?;
                    let allow_auto_install = winner.corroborated_by_other_account
                        && classification.clean_fork
                        && !post_probe_own;
                    let delivery_unverified = classification.delivery_unverified || post_probe_own;
                    let confirmed_missing_json =
                        serde_json::to_string(&classification.confirmed_missing_ids_hex)
                            .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;

                    let (kp, kp_ref) = match self
                        .runtime
                        .issue_sibling_recovery_key_package(&group_id, &winner.coordinator_slot)
                    {
                        Ok(pair) => pair,
                        Err(_) => {
                            episode.phase = if episode.trigger_kind
                                == SiblingRecoveryTriggerKind::Unrecoverable
                            {
                                SiblingRecoveryEpisodePhase::FallbackNip59
                            } else {
                                SiblingRecoveryEpisodePhase::Failed
                            };
                            episode.updated_at = now;
                            storage.put_sibling_recovery_episode(&episode)?;
                            self.mark_recovery_status_changed(&group_id);
                            continue;
                        }
                    };
                    let grant_expires_at = now.saturating_add(GRANT_TTL_SECS);
                    let grant_msg = match self.runtime.sign_sibling_recovery_grant(
                        &group_id,
                        winner.coordinator_slot,
                        episode.request_id,
                        grant_expires_at,
                        &episode.local_state_token,
                        &winner.source,
                        &kp,
                    ) {
                        Ok(msg) => msg,
                        Err(error) => {
                            let _ = self
                                .runtime
                                .abandon_sibling_recovery_key_package(&group_id, &kp_ref);
                            let reason = if matches!(
                                error.as_engine_error(),
                                Some(EngineError::GroupRecoverySourceMismatch { .. })
                            ) {
                                SiblingRecoveryReason::BranchMoved
                            } else {
                                SiblingRecoveryReason::SourceMismatch
                            };
                            episode.phase = if episode.trigger_kind
                                == SiblingRecoveryTriggerKind::Unrecoverable
                            {
                                SiblingRecoveryEpisodePhase::FallbackNip59
                            } else {
                                SiblingRecoveryEpisodePhase::Failed
                            };
                            episode.updated_at = now;
                            storage.put_sibling_recovery_episode(&episode)?;
                            self.mark_recovery_status_changed(&group_id);
                            self.record_sibling_recovery_audit(
                                &group_id,
                                SiblingRecoveryRole::Requester,
                                SiblingRecoveryStage::Failed,
                                Some(map_trigger_to_audit(episode.trigger_kind)),
                                Some(episode.request_id),
                                Some(winner.corroborated_by_other_account),
                                Some(classification.clean_fork),
                                Some(classification.confirmed_missing_ids_hex.len() as u64),
                                Some(reason),
                            );
                            continue;
                        }
                    };
                    let grant_json = grant_msg
                        .encode()
                        .map_err(marmot_session::SessionError::from)?;

                    // Persist the signed Grant BEFORE transmitting so a crash
                    // during send replays the exact same Grant and never mints
                    // a duplicate Grant or KeyPackage.
                    episode.phase = SiblingRecoveryEpisodePhase::Granted;
                    episode.grant_coordinator_slot = Some(winner.coordinator_slot);
                    episode.grant_kp_ref = Some(kp_ref);
                    episode.grant_expires_at = Some(grant_expires_at);
                    episode.grant_corroborated = winner.corroborated_by_other_account;
                    episode.grant_allow_auto_install = allow_auto_install;
                    episode.grant_confirmed_missing_json = confirmed_missing_json;
                    episode.grant_delivery_unverified = delivery_unverified;
                    episode.grant_sent = false;
                    episode.grant_payload_json = Some(grant_json.clone());
                    episode.updated_at = now;
                    storage.put_sibling_recovery_episode(&episode)?;
                    self.mark_recovery_status_changed(&group_id);

                    self.record_sibling_recovery_audit(
                        &group_id,
                        SiblingRecoveryRole::Requester,
                        SiblingRecoveryStage::SettleClosed,
                        Some(map_trigger_to_audit(episode.trigger_kind)),
                        Some(episode.request_id),
                        Some(winner.corroborated_by_other_account),
                        Some(allow_auto_install),
                        Some(classification.confirmed_missing_ids_hex.len() as u64),
                        None,
                    );
                    self.record_sibling_recovery_audit(
                        &group_id,
                        SiblingRecoveryRole::Requester,
                        SiblingRecoveryStage::GrantIssued,
                        Some(map_trigger_to_audit(episode.trigger_kind)),
                        Some(episode.request_id),
                        Some(winner.corroborated_by_other_account),
                        Some(allow_auto_install),
                        Some(classification.confirmed_missing_ids_hex.len() as u64),
                        None,
                    );

                    self.send_durable_grant(exchange, &storage, &mut episode, &grant_json)
                        .await?;
                }
                SiblingRecoveryEpisodePhase::Granted => {
                    let deadline = episode.grant_expires_at.unwrap_or(episode.expires_at);
                    if now >= deadline {
                        if let Some(kp_ref) = episode.grant_kp_ref.as_deref() {
                            let _ = self
                                .runtime
                                .abandon_sibling_recovery_key_package(&group_id, kp_ref);
                        }
                        episode.phase =
                            if episode.trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable {
                                SiblingRecoveryEpisodePhase::FallbackNip59
                            } else {
                                SiblingRecoveryEpisodePhase::Failed
                            };
                        episode.updated_at = now;
                        storage.put_sibling_recovery_episode(&episode)?;
                        self.mark_recovery_status_changed(&group_id);
                        self.record_sibling_recovery_audit(
                            &group_id,
                            SiblingRecoveryRole::Requester,
                            if episode.phase == SiblingRecoveryEpisodePhase::FallbackNip59 {
                                SiblingRecoveryStage::FallbackToNip59
                            } else {
                                SiblingRecoveryStage::Expired
                            },
                            Some(map_trigger_to_audit(episode.trigger_kind)),
                            Some(episode.request_id),
                            Some(episode.grant_corroborated),
                            Some(episode.grant_allow_auto_install),
                            None,
                            Some(SiblingRecoveryReason::Expired),
                        );
                        continue;
                    }
                    if !episode.grant_sent
                        && let Some(grant_json) = episode.grant_payload_json.clone()
                    {
                        self.send_durable_grant(exchange, &storage, &mut episode, &grant_json)
                            .await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn close_empty_probe_episode(
        &mut self,
        storage: &storage_sqlite::SqliteAppStorage,
        group_id: &GroupId,
        episode: &mut SiblingRecoveryEpisodeRecord,
        now: u64,
    ) -> Result<(), AppError> {
        if episode.seen_already_converged {
            episode.phase = SiblingRecoveryEpisodePhase::AlreadyConverged;
            episode.updated_at = now;
            storage.put_sibling_recovery_episode(episode)?;
            if episode.trigger_kind == SiblingRecoveryTriggerKind::Automatic
                && let Some(mut auto_state) =
                    storage.sibling_recovery_auto_state(&episode.group_id_hex)?
                && auto_state.active_request_id == Some(episode.request_id)
            {
                auto_state.active_request_id = None;
                auto_state.next_due_at = None;
                auto_state.parked_reason = Some(SiblingRecoveryAutoParkedReason::AlreadyConverged);
                auto_state.updated_at = now;
                storage.put_sibling_recovery_auto_state(&auto_state)?;
            }
            self.mark_recovery_status_changed(group_id);
            self.record_sibling_recovery_audit(
                group_id,
                SiblingRecoveryRole::Requester,
                SiblingRecoveryStage::AlreadyConverged,
                Some(map_trigger_to_audit(episode.trigger_kind)),
                Some(episode.request_id),
                None,
                None,
                None,
                None,
            );
            return Ok(());
        }

        let requires_account_devices = self
            .runtime
            .group_requires_account_devices(group_id)
            .unwrap_or(false);
        let is_local_admin = self
            .runtime
            .admin_pubkeys(group_id)
            .map(|admins| {
                admins
                    .iter()
                    .any(|admin| admin.as_slice() == self.runtime.self_id().as_slice())
            })
            .unwrap_or(false);
        let needs_admin =
            episode.seen_requires_admin || (!requires_account_devices && !is_local_admin);
        if needs_admin {
            episode.seen_requires_admin = true;
        }

        let (phase, stage, reason) =
            if episode.trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable {
                (
                    SiblingRecoveryEpisodePhase::FallbackNip59,
                    SiblingRecoveryStage::FallbackToNip59,
                    if needs_admin {
                        SiblingRecoveryReason::RequiresAdminAuthority
                    } else {
                        SiblingRecoveryReason::NoEligibleResponder
                    },
                )
            } else if needs_admin {
                (
                    SiblingRecoveryEpisodePhase::RequiresAdminResync,
                    SiblingRecoveryStage::RequiresAdminResync,
                    SiblingRecoveryReason::RequiresAdminAuthority,
                )
            } else {
                (
                    SiblingRecoveryEpisodePhase::NoHealthySibling,
                    SiblingRecoveryStage::NoHealthySibling,
                    SiblingRecoveryReason::NoEligibleResponder,
                )
            };

        episode.phase = phase;
        episode.updated_at = now;
        storage.put_sibling_recovery_episode(episode)?;
        if episode.trigger_kind == SiblingRecoveryTriggerKind::Automatic
            && phase == SiblingRecoveryEpisodePhase::RequiresAdminResync
            && let Some(mut auto_state) =
                storage.sibling_recovery_auto_state(&episode.group_id_hex)?
            && auto_state.active_request_id == Some(episode.request_id)
        {
            auto_state.active_request_id = None;
            auto_state.next_due_at = None;
            auto_state.parked_reason = Some(SiblingRecoveryAutoParkedReason::RequiresAdminResync);
            auto_state.updated_at = now;
            storage.put_sibling_recovery_auto_state(&auto_state)?;
        }
        self.mark_recovery_status_changed(group_id);
        self.record_sibling_recovery_audit(
            group_id,
            SiblingRecoveryRole::Requester,
            stage,
            Some(map_trigger_to_audit(episode.trigger_kind)),
            Some(episode.request_id),
            None,
            None,
            None,
            Some(reason),
        );
        Ok(())
    }

    async fn send_durable_grant(
        &mut self,
        exchange: &Exchange,
        storage: &storage_sqlite::SqliteAppStorage,
        episode: &mut SiblingRecoveryEpisodeRecord,
        grant_json: &str,
    ) -> Result<(), AppError> {
        let event = self.device_group_event(KIND_SIBLING_RECOVERY, grant_json.to_owned())?;
        match self
            .send_device_group_event_at(&exchange.group_id, event, Some(exchange.pin))
            .await
        {
            Ok(true) => {
                episode.grant_sent = true;
                episode.updated_at = self.wall_now_seconds();
                storage.put_sibling_recovery_episode(episode)?;
                Ok(())
            }
            Ok(false) => {
                self.device_group_work_changed = true;
                Ok(())
            }
            Err(error)
                if matches!(
                    error.as_engine_error(),
                    Some(
                        EngineError::AppMessageEpochUnsettled { .. }
                            | EngineError::AppMessageEpochMismatch { .. }
                    )
                ) =>
            {
                self.device_group_work_changed = true;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    async fn join_stashed_sibling_recovery_welcomes(&mut self) -> Result<(), AppError> {
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let stashed = storage.list_stashed_sibling_recovery_welcomes()?;
        if stashed.is_empty() {
            return Ok(());
        }
        let now = self.wall_now_seconds();

        for row in stashed {
            let Ok(carrier_bytes) = hex::decode(&row.message_id_hex) else {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            };
            let carrier_id = MessageId::new(carrier_bytes);
            match cgka_traits::MessageStorage::get_message(&account, &carrier_id) {
                Ok(carrier) if carrier.state == MessageState::Processed => {}
                Ok(_) | Err(StorageError::NotFound) => {
                    storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                    continue;
                }
                Err(error) => return Err(error.into()),
            }

            let Ok(envelope) = SiblingRecoveryMessage::decode(&row.content_json) else {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            };
            let SiblingRecoveryMessage::RecoveryWelcome(ref rw) = envelope else {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            };
            let group_id = rw.group_id.clone();
            let Some(mut episode) = storage.sibling_recovery_episode(&row.group_id_hex)? else {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            };
            let Some(mut expected_grant) = expected_grant_from_episode(&group_id, &episode) else {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            };
            if expected_grant.request_id != rw.request_id
                || expected_grant.coordinator_slot != rw.welcome.from
            {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            }

            let policy_lock = self.app.block_update_lock(&self.state.label).await;
            let _policy_guard = policy_lock.lock().await;

            // External ratchet-tree `SiblingWelcomeV4`: inspect, check cache,
            // or transfer to `held_ratchet_tree_welcomes` for off-worker fetch.
            if let Some(reference) = rw.welcome.ratchet_tree.clone() {
                let disposition = self
                    .handle_stashed_sibling_recovery_welcome_v4(
                        &row,
                        &carrier_id,
                        &envelope,
                        &expected_grant,
                        &reference,
                        &mut episode,
                        now,
                    )
                    .await?;
                if matches!(disposition, SiblingV4Disposition::Joined) {
                    self.post_join_wake_owed = true;
                }
                continue;
            }

            if self.recheck_post_probe_own_messages(&group_id, &mut episode, &mut expected_grant)? {
                storage.put_sibling_recovery_episode(&episode)?;
            }

            let offers_before = self.rejoin_offer_snapshot()?;
            let join_result = self
                .runtime
                .join_sibling_recovery_welcome(
                    &carrier_id,
                    &envelope,
                    &expected_grant,
                    None,
                    Some(Timestamp(row.created_at)),
                )
                .await;
            match join_result {
                Ok(outcome) => {
                    self.settle_sibling_recovery_join_outcome(
                        &group_id,
                        &mut episode,
                        outcome,
                        offers_before,
                    )
                    .await?;
                    storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                }
                Err(error) => {
                    self.reconcile_rejoin_offer_changes(offers_before)?;
                    if is_retryable_sibling_recovery_join_error(&error) {
                        self.device_group_work_changed = true;
                        let app_err = AppError::from(error);
                        tracing::debug!(
                            target: TRACE_TARGET,
                            method = "join_stashed_sibling_recovery_welcomes",
                            error_kind = app_err.privacy_safe_kind(),
                            "retained stashed sibling recovery welcome for retry while group is unsettled"
                        );
                    } else {
                        storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                        let app_err = AppError::from(error);
                        tracing::warn!(
                            target: TRACE_TARGET,
                            method = "join_stashed_sibling_recovery_welcomes",
                            error_kind = app_err.privacy_safe_kind(),
                            "rejected sibling recovery welcome during join"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Settle the outcome of `join_sibling_recovery_welcome` (called for both
    /// inline welcomes and completed external ratchet-tree Blossom fetches).
    pub(crate) async fn settle_sibling_recovery_join_outcome(
        &mut self,
        group_id: &GroupId,
        episode: &mut SiblingRecoveryEpisodeRecord,
        outcome: SiblingRecoveryJoinOutcome,
        offers_before: std::collections::HashMap<MessageId, GroupId>,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let now = self.wall_now_seconds();
        match outcome {
            SiblingRecoveryJoinOutcome::Installed { .. } => {
                self.post_join_wake_owed = true;
                let summary = self
                    .drain_pending_session_events_without_fanout_resume()
                    .await?;
                self.pending_applied_sync_summary.merge(summary);
                let marked = self.mark_confirmed_missing_fork_own_messages(group_id, episode)?;
                self.history_recovery.clear_recovered_group(group_id);
                episode.phase = SiblingRecoveryEpisodePhase::Healed;
                episode.pending_offer_welcome_id_hex = None;
                episode.updated_at = now;
                storage.put_sibling_recovery_episode(episode)?;
                let _ = storage.delete_sibling_recovery_auto_state(&episode.group_id_hex);
                self.reconcile_rejoin_offer_changes(offers_before)?;
                self.sync_sibling_recovery_nip59_deferrals()?;
                self.mark_recovery_status_changed(group_id);
                self.record_sibling_recovery_audit(
                    group_id,
                    SiblingRecoveryRole::Requester,
                    SiblingRecoveryStage::WelcomeInstalled,
                    Some(map_trigger_to_audit(episode.trigger_kind)),
                    Some(episode.request_id),
                    Some(episode.grant_corroborated),
                    Some(episode.grant_allow_auto_install),
                    Some(marked),
                    None,
                );
                Ok(true)
            }
            SiblingRecoveryJoinOutcome::AwaitingConfirmation { welcome_id, .. } => {
                episode.phase = SiblingRecoveryEpisodePhase::AwaitingConfirmation;
                episode.pending_offer_welcome_id_hex = Some(hex::encode(welcome_id.as_slice()));
                episode.updated_at = now;
                storage.put_sibling_recovery_episode(episode)?;
                self.reconcile_rejoin_offer_changes(offers_before)?;
                self.mark_recovery_status_changed(group_id);
                let confirmed_missing: Vec<String> =
                    serde_json::from_str(&episode.grant_confirmed_missing_json).unwrap_or_default();
                let reason = if !episode.grant_corroborated {
                    SiblingRecoveryReason::Uncorroborated
                } else if !confirmed_missing.is_empty() {
                    SiblingRecoveryReason::ForkLocalOwnMessages
                } else if episode.grant_delivery_unverified {
                    SiblingRecoveryReason::HistoryCoverageGap
                } else {
                    SiblingRecoveryReason::AuthoredGroupMutation
                };
                self.record_sibling_recovery_audit(
                    group_id,
                    SiblingRecoveryRole::Requester,
                    SiblingRecoveryStage::AwaitingConfirmation,
                    Some(map_trigger_to_audit(episode.trigger_kind)),
                    Some(episode.request_id),
                    Some(episode.grant_corroborated),
                    Some(episode.grant_allow_auto_install),
                    Some(confirmed_missing.len() as u64),
                    Some(reason),
                );
                Ok(false)
            }
        }
    }

    /// Complete a sibling-recovery episode after the user explicitly confirmed
    /// its exact stored rejoin offer via `confirm_group_rejoin`.
    pub(crate) fn finish_confirmed_sibling_recovery_episode(
        &mut self,
        group_id: &GroupId,
        welcome_id: &MessageId,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            return Ok(());
        };
        if episode.phase != SiblingRecoveryEpisodePhase::AwaitingConfirmation {
            return Ok(());
        }
        let welcome_id_hex = hex::encode(welcome_id.as_slice());
        if episode.pending_offer_welcome_id_hex.as_deref() != Some(welcome_id_hex.as_str()) {
            // Confirming an unrelated ordinary rejoin offer removes older
            // stored offers via `record_join`; if our sibling offer is gone,
            // retire the episode cleanly instead of stranding it in
            // `AwaitingConfirmation`, without applying sibling delivery
            // evidence.
            let account = self.app.account_storage(&self.state.label)?;
            let still_offered = if let Some(expected) = episode
                .pending_offer_welcome_id_hex
                .as_deref()
                .and_then(|hex_id| hex::decode(hex_id).ok())
                .map(MessageId::new)
            {
                cgka_traits::WelcomeStorage::list_welcomes(&account)?
                    .into_iter()
                    .any(|offer| offer.message_id == expected && offer.rejoin.is_some())
            } else {
                false
            };
            if !still_offered {
                let now = self.wall_now_seconds();
                self.retire_superseded_awaiting_confirmation_episode(group_id, &mut episode, now)?;
                self.sync_sibling_recovery_nip59_deferrals()?;
            }
            return Ok(());
        }
        if self.has_post_probe_own_messages(group_id, &episode)? {
            episode.grant_delivery_unverified = true;
        }
        let marked = self.mark_confirmed_missing_fork_own_messages(group_id, &episode)?;
        episode.phase = SiblingRecoveryEpisodePhase::Healed;
        episode.pending_offer_welcome_id_hex = None;
        episode.updated_at = self.wall_now_seconds();
        storage.put_sibling_recovery_episode(&episode)?;
        let _ = storage.delete_sibling_recovery_auto_state(&episode.group_id_hex);
        self.sync_sibling_recovery_nip59_deferrals()?;
        self.mark_recovery_status_changed(group_id);
        self.record_sibling_recovery_audit(
            group_id,
            SiblingRecoveryRole::Requester,
            SiblingRecoveryStage::WelcomeInstalled,
            Some(map_trigger_to_audit(episode.trigger_kind)),
            Some(episode.request_id),
            Some(episode.grant_corroborated),
            Some(episode.grant_allow_auto_install),
            Some(marked),
            None,
        );
        Ok(())
    }

    /// Durably park Phase 2 automatic probing BEFORE `runtime.decline_group_rejoin`
    /// removes a declined sibling-recovery offer (both `Automatic` and `Manual`),
    /// so a crash between offer removal and episode update can never re-trigger
    /// automatic probing for that declined `(epoch, local_state_token)`.
    pub(crate) fn record_sibling_recovery_decline_intent(
        &self,
        group_id: &GroupId,
        welcome_id: &MessageId,
    ) -> Result<Option<SiblingRecoveryDeclineIntent>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let Some(episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            return Ok(None);
        };
        if episode.phase != SiblingRecoveryEpisodePhase::AwaitingConfirmation
            || episode.trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable
        {
            return Ok(None);
        }
        let welcome_id_hex = hex::encode(welcome_id.as_slice());
        if episode.pending_offer_welcome_id_hex.as_deref() != Some(welcome_id_hex.as_str()) {
            return Ok(None);
        }
        let prior_auto_state = storage.park_sibling_recovery_auto_for_decline(
            &group_id_hex,
            episode.local_epoch,
            episode.local_state_token,
            MAX_AUTOMATIC_EPISODES,
            self.wall_now_seconds(),
        )?;
        Ok(Some(SiblingRecoveryDeclineIntent {
            group_id_hex,
            prior_auto_state,
        }))
    }

    /// Compensate a recorded decline-park intent if `runtime.decline_group_rejoin`
    /// returned an error before deleting the offer.
    pub(crate) fn compensate_sibling_recovery_decline_intent(
        &self,
        intent: Option<SiblingRecoveryDeclineIntent>,
    ) {
        let Some(intent) = intent else {
            return;
        };
        let Ok(account) = self.app.account_storage(&self.state.label) else {
            return;
        };
        let storage = account.app_storage();
        match intent.prior_auto_state {
            Some(prior) => {
                let _ = storage.put_sibling_recovery_auto_state(&prior);
            }
            None => {
                let _ = storage.delete_sibling_recovery_auto_state(&intent.group_id_hex);
            }
        }
    }

    /// Update any `AwaitingConfirmation` sibling-recovery episode when the user
    /// declines its exact rejoin invitation (leaving the episode untouched when
    /// an unrelated ordinary invitation for the same group is declined).
    pub(crate) fn decline_sibling_recovery_episode(
        &mut self,
        group_id: &GroupId,
        welcome_id: &MessageId,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            return Ok(());
        };
        if episode.phase != SiblingRecoveryEpisodePhase::AwaitingConfirmation {
            return Ok(());
        }
        let welcome_id_hex = hex::encode(welcome_id.as_slice());
        if episode.pending_offer_welcome_id_hex.as_deref() != Some(welcome_id_hex.as_str()) {
            return Ok(());
        }
        if let Some(kp_ref) = episode.grant_kp_ref.as_deref() {
            let _ = self
                .runtime
                .abandon_sibling_recovery_key_package(group_id, kp_ref);
        }
        episode.phase = if episode.trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable {
            SiblingRecoveryEpisodePhase::FallbackNip59
        } else {
            SiblingRecoveryEpisodePhase::Failed
        };
        episode.pending_offer_welcome_id_hex = None;
        episode.updated_at = self.wall_now_seconds();
        let park_auto = (episode.trigger_kind != SiblingRecoveryTriggerKind::Unrecoverable)
            .then_some(MAX_AUTOMATIC_EPISODES);
        storage.decline_sibling_recovery_episode_tx(&episode, park_auto)?;
        self.sync_sibling_recovery_nip59_deferrals()?;
        Ok(())
    }

    /// Preserve ONLY definitively confirmed-missing fork-local own messages in
    /// the local transcript, explicitly marked with
    /// [`SIBLING_RECOVERY_FORK_UNDELIVERED_REASON`] (never auto-resent,
    /// excluded from future history exports). Unverified messages are never
    /// marked undelivered.
    fn mark_confirmed_missing_fork_own_messages(
        &mut self,
        group_id: &GroupId,
        episode: &SiblingRecoveryEpisodeRecord,
    ) -> Result<u64, AppError> {
        let confirmed_missing: Vec<String> =
            serde_json::from_str(&episode.grant_confirmed_missing_json).unwrap_or_default();
        if confirmed_missing.is_empty() {
            return Ok(0);
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let mut marked = 0u64;
        for message_id_hex in &confirmed_missing {
            if let Some(update) = storage.invalidate_app_event_by_message_id(
                &group_id_hex,
                message_id_hex,
                SIBLING_RECOVERY_FORK_UNDELIVERED_REASON,
            )? {
                marked = marked.saturating_add(1);
                let _ = self.app.app_projection_update(&self.state.label, update)?;
            }
        }
        if marked > 0 {
            self.mark_group_projection_dirty(group_id);
        }
        Ok(marked)
    }

    async fn drive_coordinator_sibling_recovery(
        &mut self,
        exchange: &Exchange,
        held: &[GroupId],
    ) -> Result<(), AppError> {
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let now = self.wall_now_seconds();

        for mut coord in storage.list_sibling_recovery_coordinator_states()? {
            let Ok(group_bytes) = hex::decode(&coord.group_id_hex) else {
                continue;
            };
            let group_id = GroupId::new(group_bytes);
            if !self
                .runtime
                .ensure_group_hydrated(&group_id)
                .unwrap_or(false)
            {
                continue;
            }

            // 1. Stage any pending validated Grant for this `(group, requester)`.
            if let Some(grant_json) = coord.pending_grant_json.clone() {
                if coord.pending_grant_expires_at.is_some_and(|exp| now >= exp) {
                    coord.pending_grant_json = None;
                    coord.pending_grant_expires_at = None;
                    coord.updated_at = now;
                    storage.put_sibling_recovery_coordinator_state(&coord)?;
                } else if coord
                    .commit_started_at
                    .is_some_and(|ts| now < ts.saturating_add(COORDINATOR_COMMIT_COOLDOWN_SECS))
                {
                    coord.pending_grant_json = None;
                    coord.pending_grant_expires_at = None;
                    coord.updated_at = now;
                    storage.put_sibling_recovery_coordinator_state(&coord)?;
                    self.record_sibling_recovery_audit(
                        &group_id,
                        SiblingRecoveryRole::Coordinator,
                        SiblingRecoveryStage::Refused,
                        None,
                        coord.last_request_id,
                        None,
                        None,
                        None,
                        Some(SiblingRecoveryReason::CommitCooldown),
                    );
                } else if coordinator_group_commit_rate_capped(&storage, &coord.group_id_hex, now)?
                {
                    coord.pending_grant_json = None;
                    coord.pending_grant_expires_at = None;
                    coord.updated_at = now;
                    storage.put_sibling_recovery_coordinator_state(&coord)?;
                    self.record_sibling_recovery_audit(
                        &group_id,
                        SiblingRecoveryRole::Coordinator,
                        SiblingRecoveryStage::Refused,
                        None,
                        coord.last_request_id,
                        None,
                        None,
                        None,
                        Some(SiblingRecoveryReason::GroupCommitRateCap),
                    );
                } else {
                    let group = self.runtime.group_record(&group_id)?;
                    if held.contains(&group_id)
                        || self.epoch_gap_open_since(&group_id, group.epoch)?.is_some()
                    {
                        coord.pending_grant_json = None;
                        coord.pending_grant_expires_at = None;
                        coord.updated_at = now;
                        storage.put_sibling_recovery_coordinator_state(&coord)?;
                        self.record_sibling_recovery_audit(
                            &group_id,
                            SiblingRecoveryRole::Coordinator,
                            SiblingRecoveryStage::Refused,
                            None,
                            coord.last_request_id,
                            None,
                            None,
                            None,
                            Some(SiblingRecoveryReason::LocalEpochGap),
                        );
                    } else if let (
                        Ok(requester_slot),
                        Some(probe_auth_hash),
                        Ok(SiblingRecoveryMessage::Grant(grant)),
                    ) = (
                        device_slot(&coord.requester_slot_hex),
                        coord.last_probe_authenticator_hash,
                        SiblingRecoveryMessage::decode(&grant_json),
                    ) {
                        // Atomically reserve BOTH per-target cooldown AND a
                        // coordinator-minted per-group Commit rate-cap slot
                        // BEFORE publishing so a crash during publish cannot
                        // bypass either guard and requester-supplied `request_id`
                        // reuse can never alias or delete an earlier commit's slot.
                        let prev_commit_started_at = coord.commit_started_at;
                        let prev_commit_id = coord.commit_id.clone();
                        let prev_reservation_id = coord.commit_rate_cap_reservation_id;
                        let prev_delta_queued = coord.delta_history_queued;
                        let mut reservation_id = [0u8; 32];
                        OsRng.fill_bytes(&mut reservation_id);
                        coord.commit_started_at = Some(now);
                        coord.commit_id = None;
                        coord.commit_rate_cap_reservation_id = Some(reservation_id);
                        coord.delta_history_queued = false;
                        coord.updated_at = now;
                        if !storage.reserve_sibling_recovery_commit_tx(
                            &coord,
                            &reservation_id,
                            now,
                            COORDINATOR_GROUP_COMMIT_WINDOW_SECS,
                            COORDINATOR_GROUP_COMMIT_RATE_CAP,
                        )? {
                            coord.commit_started_at = prev_commit_started_at;
                            coord.commit_id = prev_commit_id;
                            coord.commit_rate_cap_reservation_id = prev_reservation_id;
                            coord.delta_history_queued = prev_delta_queued;
                            coord.pending_grant_json = None;
                            coord.pending_grant_expires_at = None;
                            coord.updated_at = now;
                            storage.put_sibling_recovery_coordinator_state(&coord)?;
                            self.record_sibling_recovery_audit(
                                &group_id,
                                SiblingRecoveryRole::Coordinator,
                                SiblingRecoveryStage::Refused,
                                None,
                                Some(grant.request_id),
                                None,
                                None,
                                None,
                                Some(SiblingRecoveryReason::GroupCommitRateCap),
                            );
                        } else {
                            let outcome = self
                                .runtime
                                .stage_and_publish_sibling_recovery_grant(
                                    &group_id,
                                    &exchange.roster,
                                    requester_slot,
                                    EpochId(coord.last_probe_epoch),
                                    probe_auth_hash,
                                    &grant,
                                    Some(&exchange.group_id),
                                )
                                .await;
                            match outcome {
                                Ok(SiblingRecoveryPublishOutcome::Published {
                                    commit_id,
                                    effects,
                                }) => {
                                    coord.commit_id = Some(commit_id.as_slice().to_vec());
                                    coord.pending_grant_json = None;
                                    coord.pending_grant_expires_at = None;
                                    coord.updated_at = self.wall_now_seconds();
                                    storage.put_sibling_recovery_coordinator_state(&coord)?;
                                    self.record_sibling_recovery_audit(
                                        &group_id,
                                        SiblingRecoveryRole::Coordinator,
                                        SiblingRecoveryStage::CommitStaged,
                                        None,
                                        Some(grant.request_id),
                                        None,
                                        None,
                                        None,
                                        None,
                                    );
                                    self.observe_drained_session_events(&effects).await?;
                                    self.device_group_work_changed = true;
                                }
                                Ok(SiblingRecoveryPublishOutcome::RolledBackUnexposed {
                                    effects,
                                }) => {
                                    coord.commit_started_at = prev_commit_started_at;
                                    coord.commit_id = prev_commit_id;
                                    coord.commit_rate_cap_reservation_id = prev_reservation_id;
                                    coord.delta_history_queued = prev_delta_queued;
                                    coord.pending_grant_json = None;
                                    coord.pending_grant_expires_at = None;
                                    coord.updated_at = self.wall_now_seconds();
                                    storage.compensate_sibling_recovery_commit_tx(
                                        &coord,
                                        Some(&reservation_id),
                                    )?;
                                    self.record_sibling_recovery_audit(
                                        &group_id,
                                        SiblingRecoveryRole::Coordinator,
                                        SiblingRecoveryStage::Failed,
                                        None,
                                        Some(grant.request_id),
                                        None,
                                        None,
                                        None,
                                        Some(SiblingRecoveryReason::PublishFailed),
                                    );
                                    self.observe_drained_session_events(&effects).await?;
                                }
                                Ok(SiblingRecoveryPublishOutcome::UncertainPostPublish {
                                    commit_id,
                                    effects,
                                }) => {
                                    // Retain the newly recorded cooldown and
                                    // per-group commit rate-cap reservation, keep
                                    // `delta_history_queued = false`, and persist
                                    // `commit_id` so step 2 reconciles once the
                                    // commit confirms or is withdrawn. Project any
                                    // already-drained effects returned by a
                                    // successful publish so `EpochChanged` and
                                    // sibling events are never discarded.
                                    coord.commit_id = Some(commit_id.as_slice().to_vec());
                                    coord.pending_grant_json = None;
                                    coord.pending_grant_expires_at = None;
                                    coord.updated_at = self.wall_now_seconds();
                                    storage.put_sibling_recovery_coordinator_state(&coord)?;
                                    self.device_group_work_changed = true;
                                    self.record_sibling_recovery_audit(
                                        &group_id,
                                        SiblingRecoveryRole::Coordinator,
                                        SiblingRecoveryStage::Failed,
                                        None,
                                        Some(grant.request_id),
                                        None,
                                        None,
                                        None,
                                        Some(SiblingRecoveryReason::PublishFailed),
                                    );
                                    if let Some(effects) = effects {
                                        self.observe_drained_session_events(&effects).await?;
                                    }
                                }
                                Ok(SiblingRecoveryPublishOutcome::AlreadyConverged) => {
                                    coord.commit_started_at = prev_commit_started_at;
                                    coord.commit_id = prev_commit_id;
                                    coord.commit_rate_cap_reservation_id = prev_reservation_id;
                                    coord.delta_history_queued = prev_delta_queued;
                                    coord.pending_grant_json = None;
                                    coord.pending_grant_expires_at = None;
                                    coord.updated_at = self.wall_now_seconds();
                                    storage.compensate_sibling_recovery_commit_tx(
                                        &coord,
                                        Some(&reservation_id),
                                    )?;
                                    self.record_sibling_recovery_audit(
                                        &group_id,
                                        SiblingRecoveryRole::Coordinator,
                                        SiblingRecoveryStage::AlreadyConverged,
                                        None,
                                        Some(grant.request_id),
                                        None,
                                        None,
                                        None,
                                        None,
                                    );
                                }
                                Ok(SiblingRecoveryPublishOutcome::Ineligible(reason)) => {
                                    coord.commit_started_at = prev_commit_started_at;
                                    coord.commit_id = prev_commit_id;
                                    coord.commit_rate_cap_reservation_id = prev_reservation_id;
                                    coord.delta_history_queued = prev_delta_queued;
                                    coord.pending_grant_json = None;
                                    coord.pending_grant_expires_at = None;
                                    coord.updated_at = self.wall_now_seconds();
                                    storage.compensate_sibling_recovery_commit_tx(
                                        &coord,
                                        Some(&reservation_id),
                                    )?;
                                    self.record_sibling_recovery_audit(
                                        &group_id,
                                        SiblingRecoveryRole::Coordinator,
                                        SiblingRecoveryStage::Refused,
                                        None,
                                        Some(grant.request_id),
                                        None,
                                        None,
                                        None,
                                        Some(map_ineligible_reason_to_audit(reason)),
                                    );
                                }
                                Err(error) => {
                                    let retryable = matches!(
                                        error,
                                        marmot_session::AccountError::RatchetTreeBlobUploadFailed
                                    );
                                    coord.commit_started_at = prev_commit_started_at;
                                    coord.commit_id = prev_commit_id;
                                    coord.commit_rate_cap_reservation_id = prev_reservation_id;
                                    coord.delta_history_queued = prev_delta_queued;
                                    if !retryable {
                                        coord.pending_grant_json = None;
                                        coord.pending_grant_expires_at = None;
                                    }
                                    coord.updated_at = self.wall_now_seconds();
                                    storage.compensate_sibling_recovery_commit_tx(
                                        &coord,
                                        Some(&reservation_id),
                                    )?;
                                    let reason = if retryable {
                                        SiblingRecoveryReason::RatchetTreeUploadFailed
                                    } else {
                                        SiblingRecoveryReason::PublishFailed
                                    };
                                    self.record_sibling_recovery_audit(
                                        &group_id,
                                        SiblingRecoveryRole::Coordinator,
                                        SiblingRecoveryStage::Failed,
                                        None,
                                        Some(grant.request_id),
                                        None,
                                        None,
                                        None,
                                        Some(reason),
                                    );
                                }
                            }
                        }
                    } else {
                        coord.pending_grant_json = None;
                        coord.pending_grant_expires_at = None;
                        coord.updated_at = now;
                        storage.put_sibling_recovery_coordinator_state(&coord)?;
                    }
                }
            }

            // 2. Authoritative post-confirm scoped delta `KIND_HISTORY_DELIVERY`
            //    handoff keyed by exact `commit_id`, plus cleanup of rolled-back,
            //    failed, withdrawn, or missing commits so maintenance never spins.
            if let Some(commit_bytes) = coord.commit_id.clone()
                && !coord.delta_history_queued
            {
                let commit_id = MessageId::new(commit_bytes);
                match self.runtime.sibling_recovery_commit_status(&commit_id)? {
                    SiblingRecoveryCommitStatus::Confirmed => {
                        let from_epoch = coord.last_probe_epoch.saturating_sub(1);
                        let from_timestamp = 0;
                        storage.owe_delta_history_delivery(
                            &coord.group_id_hex,
                            &coord.requester_slot_hex,
                            self.wall_now_seconds(),
                            from_epoch,
                            from_timestamp,
                        )?;
                        coord.commit_rate_cap_reservation_id = None;
                        coord.delta_history_queued = true;
                        coord.updated_at = self.wall_now_seconds();
                        storage.put_sibling_recovery_coordinator_state(&coord)?;
                        self.note_history_dispatch_changed();
                        self.device_group_work_changed = true;
                        self.record_sibling_recovery_audit(
                            &group_id,
                            SiblingRecoveryRole::Coordinator,
                            SiblingRecoveryStage::CommitConfirmed,
                            None,
                            coord.last_request_id,
                            None,
                            None,
                            None,
                            None,
                        );
                        self.record_sibling_recovery_audit(
                            &group_id,
                            SiblingRecoveryRole::Coordinator,
                            SiblingRecoveryStage::DeltaHistoryQueued,
                            None,
                            coord.last_request_id,
                            None,
                            None,
                            None,
                            None,
                        );
                    }
                    SiblingRecoveryCommitStatus::Pending => {}
                    SiblingRecoveryCommitStatus::RolledBackUnexposed => {
                        let reservation_id = coord.commit_rate_cap_reservation_id.take();
                        coord.commit_id = None;
                        coord.commit_started_at = None;
                        coord.delta_history_queued = false;
                        coord.updated_at = self.wall_now_seconds();
                        storage.compensate_sibling_recovery_commit_tx(
                            &coord,
                            reservation_id.as_ref(),
                        )?;
                    }
                    SiblingRecoveryCommitStatus::FailedOrWithdrawn => {
                        coord.commit_id = None;
                        coord.commit_rate_cap_reservation_id = None;
                        coord.delta_history_queued = false;
                        coord.updated_at = self.wall_now_seconds();
                        storage.put_sibling_recovery_coordinator_state(&coord)?;
                    }
                }
            }
        }

        // 3. Deliver every confirmed owed `RecoveryWelcome` pinned to the
        //    device group.
        self.send_owed_sibling_recovery_welcomes(exchange).await
    }

    async fn send_owed_sibling_recovery_welcomes(
        &mut self,
        exchange: &Exchange,
    ) -> Result<(), AppError> {
        let now = Timestamp(self.wall_now_seconds());
        let owed_list = self.runtime.owed_sibling_recovery_welcomes(now)?;
        for owed in owed_list {
            if let Some(carrier) = owed.carrier.as_deref()
                && (self.sibling_recovery_welcome_carriers.contains(carrier)
                    || !self
                        .runtime
                        .sibling_recovery_welcome_send_failed(&owed.id, carrier)?)
            {
                continue;
            }
            let Ok(content_str) = String::from_utf8(owed.content) else {
                continue;
            };
            let Ok(SiblingRecoveryMessage::RecoveryWelcome(rw)) =
                SiblingRecoveryMessage::decode(&content_str)
            else {
                continue;
            };
            if rw.welcome.from != exchange.own_slot
                || !exchange.is_sibling(&rw.to)
                || !exchange.link_made(&rw.to)
            {
                continue;
            }

            // Crash-recovery safeguard: if a `RecoverMembers` commit confirmed
            // before `coord.commit_id` could be written to SQLite, this owed
            // `RecoveryWelcome` proves confirmation for `rw.request_id` — queue
            // the scoped delta history once now.
            let storage = self.app.account_storage(&self.state.label)?.app_storage();
            let group_id_hex = hex::encode(rw.group_id.as_slice());
            let to_slot_hex = hex::encode(rw.to);
            if let Some(mut coord) =
                storage.sibling_recovery_coordinator_state(&group_id_hex, &to_slot_hex)?
                && coord.last_request_id == Some(rw.request_id)
                && !coord.delta_history_queued
            {
                let from_epoch = coord.last_probe_epoch.saturating_sub(1);
                storage.owe_delta_history_delivery(
                    &group_id_hex,
                    &to_slot_hex,
                    self.wall_now_seconds(),
                    from_epoch,
                    0,
                )?;
                coord.commit_rate_cap_reservation_id = None;
                coord.delta_history_queued = true;
                coord.updated_at = self.wall_now_seconds();
                storage.put_sibling_recovery_coordinator_state(&coord)?;
                self.note_history_dispatch_changed();
                self.device_group_work_changed = true;
            }

            let event = self.device_group_event(KIND_SIBLING_RECOVERY, content_str)?;
            let carrier = hex::decode(&event.id)?;
            if !self
                .runtime
                .carry_sibling_recovery_welcome(&owed.id, &carrier)?
            {
                continue;
            }
            self.sibling_recovery_welcome_carriers
                .insert(carrier.clone());

            let result = self
                .send_device_group_event_at(&exchange.group_id, event, Some(exchange.pin))
                .await;
            if matches!(result, Ok(true)) {
                self.record_sibling_recovery_audit(
                    &rw.group_id,
                    SiblingRecoveryRole::Coordinator,
                    SiblingRecoveryStage::WelcomeSent,
                    None,
                    Some(rw.request_id),
                    None,
                    None,
                    None,
                    None,
                );
                continue;
            }
            self.sibling_recovery_welcome_carriers.remove(&carrier);
            self.runtime
                .sibling_recovery_welcome_send_failed(&owed.id, &carrier)?;
            if let Err(error) = &result
                && matches!(
                    error.as_engine_error(),
                    Some(
                        EngineError::AppMessageEpochUnsettled { .. }
                            | EngineError::AppMessageEpochMismatch { .. }
                    )
                )
            {
                break;
            }
            result?;
        }
        Ok(())
    }

    /// Settle every `kind 479` `RecoveryWelcome` carrier reported published or
    /// failed in `effects`.
    pub(crate) fn settle_sibling_recovery_welcome_carriers(
        &mut self,
        effects: &marmot_session::AccountDeviceEffects,
    ) -> Result<(), AppError> {
        let Some(device_group) = self.runtime.device_tag_group() else {
            return Ok(());
        };
        let carrier = |group_id: &GroupId, app_event_id: &str| {
            (group_id == device_group)
                .then(|| hex::decode(app_event_id).ok())
                .flatten()
        };
        let published: Vec<Vec<u8>> = effects
            .published_app_messages
            .iter()
            .filter_map(|message| carrier(&message.group_id, &message.app_event_id))
            .collect();
        let failed: Vec<Vec<u8>> = effects
            .failed_app_messages
            .iter()
            .filter_map(|message| carrier(&message.group_id, &message.app_event_id))
            .collect();
        if published.is_empty() && failed.is_empty() {
            return Ok(());
        }
        for c in published.iter().chain(&failed) {
            self.sibling_recovery_welcome_carriers.remove(c);
        }
        let refs: Vec<&[u8]> = published.iter().chain(&failed).map(Vec::as_slice).collect();
        let carried = self
            .runtime
            .carried_sibling_recovery_welcomes_for_carriers(&refs)?;
        for (id, c) in carried {
            if published.contains(&c) {
                self.runtime.sibling_recovery_welcome_delivered(&id, &c)?;
            } else if failed.contains(&c) {
                self.runtime.sibling_recovery_welcome_send_failed(&id, &c)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn candidate(slot_byte: u8, epoch: u64, corroborated: bool) -> ProbeCandidateRecord {
        ProbeCandidateRecord {
            coordinator_slot: [slot_byte; 32],
            source: GroupRecoverySource {
                epoch: EpochId(epoch),
                epoch_authenticator_hash: [slot_byte; 32],
                leaf_index: 0,
                leaf_hash: [slot_byte; 32],
                device_key_hash: [slot_byte; 32],
                coordinator_key_hash: [slot_byte; 32],
            },
            corroborated_by_other_account: corroborated,
            local_history_floor_epoch: 0,
            local_history_floor_timestamp: 0,
            missing_own_message_ids_hex: Vec::new(),
        }
    }

    #[test]
    fn candidate_ranking_prefers_corroborated_then_highest_epoch_then_lowest_slot() {
        let low_corroborated = candidate(0x05, 4, true);
        let high_uncorroborated = candidate(0x01, 99, false);
        assert_eq!(
            best_candidate(&[high_uncorroborated.clone(), low_corroborated.clone()]),
            Some(&low_corroborated)
        );

        let higher_epoch = candidate(0x09, 7, true);
        assert_eq!(
            best_candidate(&[low_corroborated.clone(), higher_epoch.clone()]),
            Some(&higher_epoch)
        );

        let lower_slot_same_epoch = candidate(0x02, 7, true);
        assert_eq!(
            best_candidate(&[higher_epoch, lower_slot_same_epoch.clone()]),
            Some(&lower_slot_same_epoch)
        );
    }

    #[test]
    fn fork_own_message_classification_never_marks_uncovered_messages_undelivered() {
        let probed = vec![
            SiblingRecoveryOwnMessage {
                message_id_hex: "11".repeat(32),
                source_epoch: 2,
                created_at: 1000,
            },
            SiblingRecoveryOwnMessage {
                message_id_hex: "22".repeat(32),
                source_epoch: 5,
                created_at: 2000,
            },
            SiblingRecoveryOwnMessage {
                message_id_hex: "33".repeat(32),
                source_epoch: 6,
                created_at: 2500,
            },
        ];
        // Coordinator joined at epoch 5, timestamp 2100:
        // - msg 11 (epoch 2 < 5): uncovered -> delivery_unverified, NOT confirmed_missing
        // - msg 22 (epoch 5, ts 2000 < 2100): uncovered -> delivery_unverified, NOT confirmed_missing
        // - msg 33 (epoch 6 > 5): covered and missing -> confirmed_missing
        let classified = classify_fork_local_own_messages(
            &probed,
            false,
            5,
            2100,
            &["11".repeat(32), "22".repeat(32), "33".repeat(32)],
        );
        assert_eq!(classified.confirmed_missing_ids_hex, vec!["33".repeat(32)]);
        assert!(classified.delivery_unverified);
        assert!(!classified.clean_fork);

        // Truncated probe with zero missing messages still prevents auto-install
        // without falsely marking any message undelivered.
        let truncated = classify_fork_local_own_messages(&probed, true, 0, 0, &[]);
        assert!(truncated.confirmed_missing_ids_hex.is_empty());
        assert!(truncated.delivery_unverified);
        assert!(!truncated.clean_fork);

        // Covered floor with zero missing and not truncated -> clean fork.
        let clean = classify_fork_local_own_messages(&probed, false, 0, 0, &[]);
        assert!(clean.confirmed_missing_ids_hex.is_empty());
        assert!(!clean.delivery_unverified);
        assert!(clean.clean_fork);
    }
}

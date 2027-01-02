//! Trusted device-group sibling chat healing (`kind 479`, `marmot-protocol/mdk#5252`,
//! `marmot-protocol/marmot#574` wire v1).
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
//!    read-only `probe` (`"v": 1`) containing `old_device_key_hash` and
//!    `(epoch, epoch_authenticator_hash)` (or `null, null` for `Unrecoverable`).
//! 2. **Coordinators** evaluate settled MLS state
//!    (`evaluate_sibling_recovery_probe`), winning `decline` holds, and local
//!    epoch-gap stall state (`epoch_gap_open_since`), durably retain the probe
//!    and offer terms, and reply with `offer` (`already_converged` with zero
//!    Commit/Welcome when already at canonical tip).
//! 3. **Requester settle window** waits 4 s after the first corroborated
//!    offer (up to 20 s total if none yet, or closes immediately once every
//!    roster sibling has replied), ranks candidates by
//!    `(corroborated > uncorroborated, highest epoch, lowest DeviceSlotId)`,
//!    durably persists ONE self-signed `grant` (over canonical
//!    `SiblingRecoveryGrantTBS`) before sending, and transmits it.
//! 4. **Coordinator staging** enforces BOTH a durable 600 s per-`(group, target)`
//!    Commit cooldown AND a durable rolling-window per-group Commit rate cap
//!    across all requesters, resolves `old_device_key_hash` on the current
//!    settled epoch, publishes one atomic `RecoverMembers` Commit via
//!    `stage_and_publish_sibling_recovery_grant` (Policy A Blossom ratchet-tree
//!    upload when oversized), delivers `recovery_welcome` pinned to the device
//!    group, and queues an optional best-effort scoped delta
//!    `KIND_HISTORY_DELIVERY` on confirmation when history preconditions hold.
//! 5. **Requester admission** validates `recovery_welcome` against the durable
//!    `grant` and tentative Welcome checks, fetches external `ratchet_tree`
//!    references off-worker when present, and auto-installs only on
//!    `Unrecoverable` or corroborated clean forks with
//!    `authored_group_mutation == Some(false)` and no post-probe own sends.

use std::collections::HashSet;

use cgka_traits::app_components::DeviceSlotId;
use cgka_traits::message::MessageState;
use cgka_traits::transport::Timestamp;
use cgka_traits::{EngineError, EpochId, EpochState, GroupId, MessageId, StorageError};
use marmot_forensics::{
    AuditEventKind, SiblingRecoveryReason, SiblingRecoveryRole, SiblingRecoveryStage,
    SiblingRecoveryTrigger,
};
use marmot_session::{
    ExpectedSiblingRecoveryGrant, KIND_SIBLING_RECOVERY, SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS,
    SIBLING_RECOVERY_MAX_SEND_TTL_SECS, SiblingRecoveryCommitStatus, SiblingRecoveryGrant,
    SiblingRecoveryIneligibleReason, SiblingRecoveryJoinOutcome, SiblingRecoveryMessage,
    SiblingRecoveryOffer, SiblingRecoveryProbe, SiblingRecoveryProbeEvaluation,
    SiblingRecoveryProbeTip, SiblingRecoveryPublishOutcome, SiblingRecoveryWelcome,
};
use rand::rngs::SysRng;
use rand::{Rng as _, RngExt as _, rand_core::UnwrapErr};
use serde::{Deserialize, Serialize};
use storage_sqlite::{
    SiblingRecoveryAutoParkedReason, SiblingRecoveryAutoStateRecord,
    SiblingRecoveryCoordinatorRecord, SiblingRecoveryEpisodePhase, SiblingRecoveryEpisodeRecord,
    SiblingRecoveryTriggerKind, StashedSiblingRecoveryWelcome,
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

/// Local cap for snapshotting own sent messages at probe time for purely local
/// post-probe same-epoch send detection (never sent on the wire).
const LOCAL_PROBE_OWN_BASELINE_LIMIT: usize = 256;

/// Queued outbound `offer` built synchronously during
/// `observe_device_group_event` and transmitted in `drive_sibling_recovery`.
#[derive(Clone, Debug)]
pub(crate) struct PendingSiblingRecoveryOffer {
    pub(crate) group_id: GroupId,
    pub(crate) request_id: [u8; 32],
    pub(crate) content_json: String,
    pub(crate) already_converged: bool,
    pub(crate) corroborated: bool,
    pub(crate) expires_at: u64,
}

/// One eligible `offer` candidate retained in `episode.candidates_json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ProbeCandidateRecord {
    coordinator_slot: [u8; 32],
    coordinator_key_hash: [u8; 32],
    epoch: u64,
    epoch_authenticator_hash: [u8; 32],
    corroborated_by_other_account: bool,
    offer_expires_at: u64,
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

/// Bounded per-`(group_id, requester_slot)` unexpired offer table on the
/// coordinator so overlapping probes for distinct `request_id`s never
/// overwrite an unexpired offer before its `grant` arrives and replayed probes
/// for an already-answered `request_id` never emit a second offer.
const MAX_COORDINATOR_ACTIVE_OFFERS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CoordinatorOfferRecord {
    request_id: [u8; 32],
    probe_epoch: Option<u64>,
    probe_authenticator_hash: Option<[u8; 32]>,
    probe_expires_at: u64,
    probe_old_device_key_hash: [u8; 32],
    offer_expires_at: u64,
    offer_coordinator_key_hash: [u8; 32],
    already_converged: bool,
    corroborated: bool,
    staged: bool,
    refused: bool,
}

fn decode_active_offers(
    coord: Option<&SiblingRecoveryCoordinatorRecord>,
    now: u64,
) -> Vec<CoordinatorOfferRecord> {
    let mut offers: Vec<CoordinatorOfferRecord> = coord
        .and_then(|c| serde_json::from_str(&c.active_offers_json).ok())
        .unwrap_or_default();
    offers.retain(|o| now < o.probe_expires_at);
    offers
}

fn encode_active_offers(offers: &[CoordinatorOfferRecord]) -> Result<String, AppError> {
    serde_json::to_string(offers).map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))
}

fn mark_coordinator_offer_status(
    coord: &mut SiblingRecoveryCoordinatorRecord,
    request_id: Option<[u8; 32]>,
    staged: bool,
    refused: bool,
    now: u64,
) {
    if staged {
        coord.last_offer_staged = true;
    }
    if refused {
        coord.last_offer_refused = true;
    }
    let Some(req_id) = request_id else {
        return;
    };
    let mut offers = decode_active_offers(Some(coord), now);
    if let Some(entry) = offers.iter_mut().find(|o| o.request_id == req_id) {
        if staged {
            entry.staged = true;
        }
        if refused {
            entry.refused = true;
        }
    }
    if let Ok(encoded) = encode_active_offers(&offers) {
        coord.active_offers_json = encoded;
    }
}

/// Rank unexpired eligible coordinator candidates by
/// `(corroborated > uncorroborated, highest epoch, lowest DeviceSlotId)`.
fn best_candidate(candidates: &[ProbeCandidateRecord], now: u64) -> Option<&ProbeCandidateRecord> {
    candidates
        .iter()
        .filter(|c| c.offer_expires_at > now)
        .max_by(|a, b| {
            a.corroborated_by_other_account
                .cmp(&b.corroborated_by_other_account)
                .then_with(|| a.epoch.cmp(&b.epoch))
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
    UnwrapErr(SysRng).random_range(min_secs..=max_secs)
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

fn terminal_failure_phase(trigger_kind: SiblingRecoveryTriggerKind) -> SiblingRecoveryEpisodePhase {
    if trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable {
        SiblingRecoveryEpisodePhase::FallbackNip59
    } else {
        SiblingRecoveryEpisodePhase::Failed
    }
}

fn mark_episode_healed(
    storage: &storage_sqlite::SqliteAppStorage,
    episode: &mut SiblingRecoveryEpisodeRecord,
    now: u64,
) -> Result<(), AppError> {
    episode.phase = SiblingRecoveryEpisodePhase::Healed;
    episode.pending_offer_welcome_id_hex = None;
    episode.updated_at = now;
    storage.put_sibling_recovery_episode(episode)?;
    let _ = storage.delete_sibling_recovery_auto_state(&episode.group_id_hex);
    Ok(())
}

fn episode_to_public_status(record: &SiblingRecoveryEpisodeRecord) -> SiblingChatRecoveryStatus {
    let state = match record.phase {
        SiblingRecoveryEpisodePhase::Probing => SiblingChatRecoveryState::Probing,
        SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation => {
            SiblingChatRecoveryState::AwaitingGrantConfirmation
        }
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
        SiblingRecoveryEpisodePhase::Cancelled => SiblingChatRecoveryState::Cancelled,
        SiblingRecoveryEpisodePhase::Failed => SiblingChatRecoveryState::Failed,
    };
    let trigger = match record.trigger_kind {
        SiblingRecoveryTriggerKind::Manual => SiblingChatRecoveryTrigger::Manual,
        SiblingRecoveryTriggerKind::Unrecoverable => SiblingChatRecoveryTrigger::Unrecoverable,
        SiblingRecoveryTriggerKind::Automatic => SiblingChatRecoveryTrigger::Automatic,
    };
    SiblingChatRecoveryStatus {
        state,
        trigger,
        started_at: record.started_at,
        updated_at: record.updated_at,
        confirmed_missing_own_message_ids: Vec::new(),
        delivery_unverified: record.grant_delivery_unverified,
        requires_admin_resync: record.seen_requires_admin
            || record.phase == SiblingRecoveryEpisodePhase::RequiresAdminResync,
    }
}

fn coordinator_in_commit_cooldown(coord: &SiblingRecoveryCoordinatorRecord, now: u64) -> bool {
    coord
        .commit_started_at
        .is_some_and(|ts| now < ts.saturating_add(COORDINATOR_COMMIT_COOLDOWN_SECS))
}

fn clear_pending_grant(coord: &mut SiblingRecoveryCoordinatorRecord) {
    coord.pending_grant_json = None;
    coord.pending_grant_expires_at = None;
}

fn clear_and_persist_pending_grant(
    storage: &storage_sqlite::SqliteAppStorage,
    coord: &mut SiblingRecoveryCoordinatorRecord,
    updated_at: u64,
) -> Result<(), AppError> {
    clear_pending_grant(coord);
    coord.updated_at = updated_at;
    storage.put_sibling_recovery_coordinator_state(coord)?;
    Ok(())
}

/// Snapshot of coordinator commit-reservation fields captured before reserving
/// a per-group rate-cap slot so any rollback arm restores every field together.
struct CoordinatorCommitSnapshot {
    commit_started_at: Option<u64>,
    commit_id: Option<Vec<u8>>,
    commit_rate_cap_reservation_id: Option<[u8; 32]>,
    delta_history_queued: bool,
}

impl CoordinatorCommitSnapshot {
    fn capture(coord: &SiblingRecoveryCoordinatorRecord) -> Self {
        Self {
            commit_started_at: coord.commit_started_at,
            commit_id: coord.commit_id.clone(),
            commit_rate_cap_reservation_id: coord.commit_rate_cap_reservation_id,
            delta_history_queued: coord.delta_history_queued,
        }
    }

    fn restore(self, coord: &mut SiblingRecoveryCoordinatorRecord) {
        coord.commit_started_at = self.commit_started_at;
        coord.commit_id = self.commit_id;
        coord.commit_rate_cap_reservation_id = self.commit_rate_cap_reservation_id;
        coord.delta_history_queued = self.delta_history_queued;
    }

    fn compensate(
        self,
        storage: &storage_sqlite::SqliteAppStorage,
        coord: &mut SiblingRecoveryCoordinatorRecord,
        reservation_id: &[u8; 32],
        updated_at: u64,
    ) -> Result<(), AppError> {
        self.restore(coord);
        coord.updated_at = updated_at;
        storage.compensate_sibling_recovery_commit_tx(coord, Some(reservation_id))?;
        Ok(())
    }
}

struct NewEpisode {
    group_id_hex: String,
    request_id: [u8; 32],
    trigger_kind: SiblingRecoveryTriggerKind,
    phase: SiblingRecoveryEpisodePhase,
    local_epoch: u64,
    unrecoverable: bool,
    attempts_used: u32,
    now: u64,
}

impl NewEpisode {
    fn build(self) -> Result<SiblingRecoveryEpisodeRecord, AppError> {
        Ok(SiblingRecoveryEpisodeRecord {
            group_id_hex: self.group_id_hex,
            request_id: self.request_id,
            trigger_kind: self.trigger_kind,
            phase: self.phase,
            started_at: self.now,
            expires_at: self.now,
            settle_deadline_ms: None,
            local_epoch: self.local_epoch,
            local_state_token: [0u8; 32],
            old_device_key_hash: [0u8; 32],
            probe_sent_own_message_ids_json: "[]".into(),
            probe_baseline_intact: true,
            probe_own_send_count: 0,
            probe_has_local_changes: false,
            unrecoverable: self.unrecoverable,
            attempts_used: self.attempts_used,
            pending_grant_candidate_json: None,
            grant_coordinator_slot: None,
            grant_coordinator_key_hash: None,
            grant_kp_ref: None,
            grant_expires_at: None,
            grant_corroborated: false,
            grant_allow_auto_install: false,
            grant_delivery_unverified: false,
            grant_sent: false,
            grant_payload_json: None,
            pending_offer_welcome_id_hex: None,
            candidates_json: EpisodeSettleState::default().encode()?,
            seen_already_converged: false,
            seen_requires_admin: false,
            updated_at: self.now,
        })
    }
}

pub(super) fn expected_grant_from_episode(
    group_id: &GroupId,
    episode: &SiblingRecoveryEpisodeRecord,
    requester_slot: DeviceSlotId,
) -> Option<ExpectedSiblingRecoveryGrant> {
    if episode.phase != SiblingRecoveryEpisodePhase::Granted {
        return None;
    }
    Some(ExpectedSiblingRecoveryGrant {
        group_id: group_id.clone(),
        request_id: episode.request_id,
        requester_slot,
        local_state_token: episode.local_state_token,
        old_device_key_hash: episode.old_device_key_hash,
        coordinator_slot: episode.grant_coordinator_slot?,
        coordinator_key_hash: episode.grant_coordinator_key_hash?,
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

#[derive(Default)]
struct SiblingRecoveryAuditDetails {
    trigger: Option<SiblingRecoveryTrigger>,
    request_id: Option<[u8; 32]>,
    corroborated: Option<bool>,
    clean_fork: Option<bool>,
    missing_own_count: Option<u64>,
    outcome_reason: Option<SiblingRecoveryReason>,
}

#[derive(Clone, Copy)]
struct GrantSigningDecision<'a> {
    winner: &'a ProbeCandidateRecord,
    user_confirmed: bool,
    confirm_supersede_retained_signer: bool,
    baseline_intact: bool,
    delivery_unverified: bool,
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

    fn record_sibling_recovery_audit(
        &self,
        group_id: &GroupId,
        role: SiblingRecoveryRole,
        stage: SiblingRecoveryStage,
        details: SiblingRecoveryAuditDetails,
    ) {
        self.record_audit_event(
            Some(group_id),
            None,
            AuditEventKind::SiblingRecoveryChanged {
                role,
                stage,
                trigger: details.trigger,
                request_id: details.request_id.map(hex::encode),
                corroborated: details.corroborated,
                clean_fork: details.clean_fork,
                missing_own_count: details.missing_own_count,
                outcome_reason: details.outcome_reason,
            },
        );
    }

    fn record_coordinator_audit(
        &self,
        group_id: &GroupId,
        stage: SiblingRecoveryStage,
        request_id: Option<[u8; 32]>,
        outcome_reason: Option<SiblingRecoveryReason>,
    ) {
        self.record_sibling_recovery_audit(
            group_id,
            SiblingRecoveryRole::Coordinator,
            stage,
            SiblingRecoveryAuditDetails {
                request_id,
                outcome_reason,
                ..Default::default()
            },
        );
    }

    fn record_requester_grant_audit(
        &self,
        group_id: &GroupId,
        episode: &SiblingRecoveryEpisodeRecord,
        stage: SiblingRecoveryStage,
        missing_own_count: Option<u64>,
        outcome_reason: Option<SiblingRecoveryReason>,
    ) {
        self.record_sibling_recovery_audit(
            group_id,
            SiblingRecoveryRole::Requester,
            stage,
            SiblingRecoveryAuditDetails {
                trigger: Some(map_trigger_to_audit(episode.trigger_kind)),
                request_id: Some(episode.request_id),
                corroborated: Some(episode.grant_corroborated),
                clean_fork: Some(episode.grant_allow_auto_install),
                missing_own_count,
                outcome_reason,
            },
        );
    }

    fn abandon_episode_grant_key_package(
        &mut self,
        group_id: &GroupId,
        episode: &SiblingRecoveryEpisodeRecord,
    ) -> Result<(), AppError> {
        self.runtime.discard_sibling_recovery_grant(group_id)?;
        if let Some(kp_ref) = episode.grant_kp_ref.as_deref() {
            let _ = self
                .runtime
                .abandon_sibling_recovery_key_package(group_id, kp_ref);
        }
        Ok(())
    }

    /// Record that a local chat send (even at the same epoch) or local group
    /// mutation occurred on `group_id` after probing (`marmot#574`):
    /// - invalidates any durable engine `ActiveSiblingRecoveryGrant` baseline
    ///   without deleting private keys;
    /// - marks any active `sibling_recovery_episodes` baseline dirty
    ///   (`probe_baseline_intact = false`, `grant_allow_auto_install = false`,
    ///   and `grant_delivery_unverified = true` on local sends).
    pub(crate) fn note_local_sibling_recovery_baseline_mutated(
        &mut self,
        group_id: &GroupId,
        delivery_unverified: bool,
    ) -> Result<(), AppError> {
        let _ = self
            .runtime
            .invalidate_sibling_recovery_probe_baseline(group_id)?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            return Ok(());
        };
        if !matches!(
            episode.phase,
            SiblingRecoveryEpisodePhase::Probing
                | SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation
                | SiblingRecoveryEpisodePhase::Granted
                | SiblingRecoveryEpisodePhase::AwaitingConfirmation
        ) {
            return Ok(());
        }
        let mut changed = false;
        if episode.probe_baseline_intact {
            episode.probe_baseline_intact = false;
            changed = true;
        }
        if episode.grant_allow_auto_install {
            episode.grant_allow_auto_install = false;
            changed = true;
        }
        if delivery_unverified && !episode.grant_delivery_unverified {
            episode.grant_delivery_unverified = true;
            changed = true;
        }
        if changed {
            episode.updated_at = self.wall_now_seconds();
            storage.put_sibling_recovery_episode(&episode)?;
            self.mark_recovery_status_changed(group_id);
        }
        Ok(())
    }

    /// Reconcile `ActiveSiblingRecoveryGrant.matching_welcome_observed` after
    /// a terminal external ratchet-tree blob failure or withdrawn-carrier drop:
    /// clears `matching_welcome_observed` when no other viable stashed, held,
    /// or stored delivery survives for `(group_id, request_id)` so manual
    /// retry/supersession or NIP-59 fallback is not wedged until `kp_not_after`
    /// while keeping `active_grant` and its private KeyPackage intact for any
    /// valid resend.
    pub(super) fn reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
        &mut self,
        storage: &storage_sqlite::SqliteAppStorage,
        group_id: &GroupId,
        request_id: &[u8; 32],
    ) -> Result<(), AppError> {
        let group_id_hex = hex::encode(group_id.as_slice());
        let has_stashed = storage
            .list_stashed_sibling_recovery_welcomes()?
            .into_iter()
            .any(|row| row.group_id_hex == group_id_hex && &row.request_id == request_id);
        if has_stashed
            || self.has_held_sibling_recovery_welcome(storage, &group_id_hex, request_id)?
        {
            return Ok(());
        }
        if self
            .runtime
            .clear_sibling_recovery_matching_welcome_observed(group_id, request_id)?
        {
            self.sync_sibling_recovery_nip59_deferrals()?;
        }
        Ok(())
    }

    /// Verify a stored `AwaitingConfirmation` sibling-recovery rejoin offer is
    /// still live and backed by a `Processed` (non-withdrawn) device-group
    /// carrier via the engine's `rejoin_offers` validator.
    fn is_sibling_recovery_rejoin_offer_live(
        &self,
        account: &storage_sqlite::SqliteAccountStorage,
        expected_welcome_id: &MessageId,
    ) -> Result<bool, AppError> {
        let Some(candidate) = cgka_traits::WelcomeStorage::list_welcomes(account)?
            .into_iter()
            .find(|offer| &offer.message_id == expected_welcome_id && offer.rejoin.is_some())
        else {
            return Ok(false);
        };
        let checked = self.runtime.rejoin_offers(vec![candidate]);
        if !checked.every_offer_read {
            return Err(AppError::Storage(StorageError::Backend(
                "failed reading sibling recovery rejoin offer state".into(),
            )));
        }
        Ok(!checked.offers.is_empty())
    }

    /// Current `SHA-256` of our active chat leaf's `signature_key` (or `None`
    /// if the group is unavailable or ineligible).
    fn current_chat_leaf_key_hash(&self, group_id: &GroupId) -> Option<[u8; 32]> {
        let expires_at = self
            .wall_now_seconds()
            .saturating_add(SIBLING_RECOVERY_MAX_SEND_TTL_SECS);
        self.runtime
            .build_sibling_recovery_probe(group_id, [0u8; 32], expires_at)
            .ok()
            .map(|(_, _, key_hash)| key_hash)
    }

    /// Whether the probe-time durable baseline has changed since `episode` was
    /// created (`marmot#574` Probe baseline): checks durable dirty flag,
    /// lifecycle, local leaf signer, `(epoch, epoch_authenticator_hash)`, local
    /// gates, own send count across all epochs, pending own sends, and
    /// post-probe probed-epoch own messages.
    fn probe_baseline_changed(
        &self,
        group_id: &GroupId,
        episode: &SiblingRecoveryEpisodeRecord,
    ) -> Result<bool, AppError> {
        if !episode.probe_baseline_intact {
            return Ok(true);
        }
        let Ok(group) = self.runtime.group_record(group_id) else {
            return Ok(true);
        };
        if group.is_terminal() || group.unrecoverable != episode.unrecoverable {
            return Ok(true);
        }
        if !self.runtime.is_sibling_recovery_probe_eligible(group_id) {
            return Ok(true);
        }
        let Ok(pin) = self.runtime.epoch_pin(group_id) else {
            return Ok(true);
        };
        if pin.identity != episode.local_state_token
            || (!episode.unrecoverable && pin.epoch.0 != episode.local_epoch)
        {
            return Ok(true);
        }
        if self.current_chat_leaf_key_hash(group_id) != Some(episode.old_device_key_hash) {
            return Ok(true);
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let self_pubkey_hex = hex::encode(self.runtime.self_id().as_slice());
        let current_count =
            storage.own_sent_message_count_for_sibling_recovery(&group_id_hex, &self_pubkey_hex)?;
        if current_count != episode.probe_own_send_count {
            return Ok(true);
        }
        if self.has_post_probe_own_messages(group_id, episode)? {
            return Ok(true);
        }
        Ok(false)
    }

    /// Explicitly request trusted device-group sibling chat healing (`kind 479`)
    /// for `group_id`. Broadcasts a read-only `Probe` inside the trusted device
    /// group and returns the updated [`GroupRecoveryStatus`].
    ///
    /// If an active unexpired `Probing`, `AwaitingGrantConfirmation`, `Granted`,
    /// or `AwaitingConfirmation` (with a live non-withdrawn stored rejoin offer)
    /// episode is already in flight for `group_id`, this is idempotent and
    /// returns the current status without issuing a duplicate probe or grant.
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
        if !self.runtime.ensure_group_hydrated(&group_id)?
            || self.runtime.group_record(&group_id).is_err()
        {
            return Err(AppError::UnknownGroup(hex::encode(group_id.as_slice())));
        }
        self.start_sibling_recovery_episode(&group_id, SiblingRecoveryTriggerKind::Manual)
            .await?;
        self.group_recovery_status(&group_id)
    }

    /// Explicitly confirm a pending pre-grant sibling chat recovery offer
    /// (`AwaitingGrantConfirmation`, including superseding an expired grant
    /// that retained the signer) and sign/send its `grant` (`marmot#574`).
    pub async fn confirm_sibling_chat_resync(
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
        if !self.runtime.ensure_group_hydrated(&group_id)?
            || self.runtime.group_record(&group_id).is_err()
        {
            return Err(AppError::UnknownGroup(hex::encode(group_id.as_slice())));
        }
        self.reconcile_installed_sibling_recovery_episodes()?;
        self.retire_expired_sibling_recovery_offers()?;

        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let now = self.wall_now_seconds();
        let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            return Err(AppError::DeviceGroupRefused(
                "no_pending_sibling_recovery_grant",
            ));
        };
        if episode.phase != SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation {
            return Err(AppError::DeviceGroupRefused(
                "no_pending_sibling_recovery_grant",
            ));
        }
        let Some(exchange) = self.device_group_exchange()? else {
            return Err(AppError::DeviceGroupRefused("not_trusted_device_group"));
        };
        if !exchange.tagged {
            return Err(AppError::DeviceGroupRefused("sender_not_tagged"));
        }

        // Crash-recovery resumption: if a crash occurred between the engine's
        // active-grant transaction and the app's `AwaitingGrantConfirmation ->
        // Granted` write, resume the exact persisted grant without re-minting.
        if self
            .try_resume_existing_grant_for_episode(
                &exchange,
                &storage,
                &group_id,
                &mut episode,
                now,
            )
            .await?
        {
            return self.group_recovery_status(&group_id);
        }

        let Some(candidate) = episode
            .pending_grant_candidate_json
            .as_deref()
            .and_then(|json| serde_json::from_str::<ProbeCandidateRecord>(json).ok())
        else {
            episode.phase = terminal_failure_phase(episode.trigger_kind);
            episode.pending_grant_candidate_json = None;
            episode.updated_at = now;
            storage.put_sibling_recovery_episode(&episode)?;
            self.mark_recovery_status_changed(&group_id);
            return Err(AppError::DeviceGroupRefused(
                "no_pending_sibling_recovery_grant",
            ));
        };

        if now >= candidate.offer_expires_at || now >= episode.expires_at {
            episode.phase = terminal_failure_phase(episode.trigger_kind);
            episode.pending_grant_candidate_json = None;
            episode.updated_at = now;
            storage.put_sibling_recovery_episode(&episode)?;
            self.sync_sibling_recovery_nip59_deferrals()?;
            self.mark_recovery_status_changed(&group_id);
            self.record_requester_grant_audit(
                &group_id,
                &episode,
                SiblingRecoveryStage::Expired,
                None,
                Some(SiblingRecoveryReason::Expired),
            );
            return Err(AppError::DeviceGroupRefused(
                "sibling_recovery_offer_expired",
            ));
        }

        // Recheck initiation eligibility, lifecycle, and local leaf signer
        // before signing (`marmot#574` Pre-grant consent).
        let group = self.runtime.group_record(&group_id)?;
        if group.is_terminal()
            || group.unrecoverable != episode.unrecoverable
            || !self.runtime.is_sibling_recovery_probe_eligible(&group_id)
            || self.current_chat_leaf_key_hash(&group_id) != Some(episode.old_device_key_hash)
        {
            episode.phase = terminal_failure_phase(episode.trigger_kind);
            episode.pending_grant_candidate_json = None;
            episode.updated_at = now;
            storage.put_sibling_recovery_episode(&episode)?;
            self.sync_sibling_recovery_nip59_deferrals()?;
            self.mark_recovery_status_changed(&group_id);
            self.record_requester_grant_audit(
                &group_id,
                &episode,
                SiblingRecoveryStage::Refused,
                None,
                Some(SiblingRecoveryReason::BranchMoved),
            );
            return Err(AppError::DeviceGroupRefused(
                "sibling_recovery_baseline_ineligible",
            ));
        }

        // Evaluate probe-time baseline continuity WITHOUT resetting it on grant
        // signing (`marmot#574` Probe baseline).
        let baseline_intact = !self.probe_baseline_changed(&group_id, &episode)?;
        if !baseline_intact {
            episode.probe_baseline_intact = false;
            if self.has_post_probe_own_messages(&group_id, &episode)? {
                episode.grant_delivery_unverified = true;
            }
        }
        let delivery_unverified = episode.grant_delivery_unverified
            || (!episode.unrecoverable && self.has_post_probe_own_messages(&group_id, &episode)?);

        self.sign_and_send_grant_for_candidate(
            &exchange,
            &storage,
            &group_id,
            &mut episode,
            GrantSigningDecision {
                winner: &candidate,
                user_confirmed: true,
                confirm_supersede_retained_signer: true,
                baseline_intact,
                delivery_unverified,
            },
            now,
        )
        .await?;
        self.group_recovery_status(&group_id)
    }

    /// Cancel an active sibling chat recovery episode (`Probing`,
    /// `AwaitingGrantConfirmation`, `Granted`, or `AwaitingConfirmation`)
    /// without discarding the chat copy. For a live `Granted` episode, marks
    /// the durable grant cancelled while retaining its private
    /// KeyPackages/signers per `marmot#574` so any late `recovery_welcome`
    /// requires fresh explicit confirmation.
    pub async fn cancel_sibling_chat_resync(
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
        if !self.runtime.ensure_group_hydrated(&group_id)?
            || self.runtime.group_record(&group_id).is_err()
        {
            return Err(AppError::UnknownGroup(hex::encode(group_id.as_slice())));
        }
        self.reconcile_installed_sibling_recovery_episodes()?;
        self.retire_expired_sibling_recovery_offers()?;

        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let now = self.wall_now_seconds();

        let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            let _ = self.runtime.cancel_sibling_recovery_grant(&group_id)?;
            return self.group_recovery_status(&group_id);
        };

        match episode.phase {
            SiblingRecoveryEpisodePhase::Probing
            | SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation => {
                // If a crash occurred right after engine grant signing for this
                // request_id, cancel it while retaining its private keys.
                if self
                    .runtime
                    .active_sibling_recovery_grant(&group_id)?
                    .is_some_and(|grant| grant.request_id == episode.request_id)
                {
                    self.runtime.cancel_sibling_recovery_grant(&group_id)?;
                }
                self.settle_cancelled_sibling_recovery_episode(
                    &storage,
                    &group_id,
                    &mut episode,
                    now,
                )?;
            }
            SiblingRecoveryEpisodePhase::Granted
            | SiblingRecoveryEpisodePhase::AwaitingConfirmation => {
                self.runtime.cancel_sibling_recovery_grant(&group_id)?;
                self.settle_cancelled_sibling_recovery_episode(
                    &storage,
                    &group_id,
                    &mut episode,
                    now,
                )?;
            }
            _ => {
                let _ = self.runtime.cancel_sibling_recovery_grant(&group_id)?;
            }
        }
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
                | SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation
                | SiblingRecoveryEpisodePhase::Granted
                | SiblingRecoveryEpisodePhase::AwaitingConfirmation
                | SiblingRecoveryEpisodePhase::Cancelled
        ) {
            return Ok(false);
        }
        if episode.phase == SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation {
            let offer_deadline = episode
                .pending_grant_candidate_json
                .as_deref()
                .and_then(|json| serde_json::from_str::<ProbeCandidateRecord>(json).ok())
                .map(|c| c.offer_expires_at)
                .unwrap_or(episode.expires_at)
                .min(episode.expires_at);
            return Ok(now < offer_deadline);
        }
        if episode.phase == SiblingRecoveryEpisodePhase::AwaitingConfirmation {
            let Some(expected) = episode
                .pending_offer_welcome_id_hex
                .as_deref()
                .and_then(|hex_id| hex::decode(hex_id).ok())
                .map(MessageId::new)
            else {
                return Ok(false);
            };
            let offer_live = self.is_sibling_recovery_rejoin_offer_live(account, &expected)?;
            if !offer_live {
                return Ok(false);
            }
            if let Ok(group_bytes) = hex::decode(&episode.group_id_hex)
                && let Some(grant) = self
                    .runtime
                    .active_sibling_recovery_grant(&GroupId::new(group_bytes))?
            {
                return Ok(now < grant.kp_not_after);
            }
            return Ok(true);
        }
        if episode.phase == SiblingRecoveryEpisodePhase::Granted {
            let staging_deadline = episode.grant_expires_at.unwrap_or(episode.expires_at);
            if now < staging_deadline {
                return Ok(true);
            }
            if let Ok(group_bytes) = hex::decode(&episode.group_id_hex)
                && let Some(grant) = self
                    .runtime
                    .active_sibling_recovery_grant(&GroupId::new(group_bytes))?
            {
                return Ok(now < grant.kp_not_after
                    && (grant.covered_by_active_commit
                        || grant.covered_by_retained_pair
                        || grant.matching_welcome_observed));
            }
            return Ok(false);
        }
        if episode.phase == SiblingRecoveryEpisodePhase::Cancelled {
            if let Ok(group_bytes) = hex::decode(&episode.group_id_hex)
                && let Some(grant) = self
                    .runtime
                    .active_sibling_recovery_grant(&GroupId::new(group_bytes))?
            {
                // A cancelled grant still blocks a new grant before
                // `grant.expires_at` or once a matching Commit/Welcome was
                // observed; after `grant.expires_at` with no Commit/Welcome,
                // manual timeout supersession is permitted (`marmot#574`).
                return Ok(now < grant.grant_expires_at
                    || (now < grant.kp_not_after
                        && (grant.covered_by_active_commit
                            || grant.covered_by_retained_pair
                            || grant.matching_welcome_observed)));
            }
            return Ok(false);
        }
        Ok(now < episode.expires_at)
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

    /// If `group_id` currently has a live durable `retained_signer` grant
    /// (whose KeyPackage has not yet expired), return its `kp_not_after`
    /// deadline. Automatic and `Unrecoverable` triggers cannot supersede such
    /// a grant without explicit user confirmation (`marmot#574`).
    fn live_retained_signer_grant_kp_not_after(
        &self,
        group_id: &GroupId,
        now: u64,
    ) -> Result<Option<u64>, AppError> {
        Ok(self
            .runtime
            .active_sibling_recovery_grant(group_id)?
            .filter(|grant| now < grant.kp_not_after && grant.retained_signer)
            .map(|grant| grant.kp_not_after))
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
        let now = self.wall_now_seconds();
        let mut next: Option<u64> = None;
        for episode in storage.list_sibling_recovery_episodes()? {
            let candidate = match episode.phase {
                SiblingRecoveryEpisodePhase::Probing => {
                    if let Some(settle_ms) = episode.settle_deadline_ms {
                        Some(episode.expires_at.min(settle_ms.div_ceil(1_000)))
                    } else {
                        Some(episode.expires_at)
                    }
                }
                SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation => {
                    let offer_deadline = episode
                        .pending_grant_candidate_json
                        .as_deref()
                        .and_then(|json| serde_json::from_str::<ProbeCandidateRecord>(json).ok())
                        .map(|c| c.offer_expires_at)
                        .unwrap_or(episode.expires_at)
                        .min(episode.expires_at);
                    Some(offer_deadline)
                }
                SiblingRecoveryEpisodePhase::Granted => {
                    let staging_deadline = episode.grant_expires_at.unwrap_or(episode.expires_at);
                    let group_id = hex::decode(&episode.group_id_hex).ok().map(GroupId::new);
                    let active_grant = group_id.as_ref().and_then(|gid| {
                        self.runtime
                            .active_sibling_recovery_grant(gid)
                            .ok()
                            .flatten()
                    });
                    let unrecoverable_fallback_waits_for_staging =
                        group_id.as_ref().is_some_and(|gid| {
                            matches!(
                                self.runtime.epoch_state(gid),
                                Some(EpochState::Unrecoverable { .. })
                            )
                        }) && active_grant.as_ref().is_some_and(|grant| {
                            !(grant.covered_by_active_commit
                                || grant.covered_by_retained_pair
                                || grant.matching_welcome_observed)
                        });
                    match active_grant {
                        Some(grant)
                            if now < staging_deadline
                                && (!episode.grant_sent
                                    || unrecoverable_fallback_waits_for_staging) =>
                        {
                            Some(staging_deadline.min(grant.kp_not_after))
                        }
                        Some(grant) => Some(grant.kp_not_after),
                        // Orphaned `Granted` episode with no durable engine grant:
                        // schedule once immediately so maintenance cleans it up.
                        None => Some(now),
                    }
                }
                SiblingRecoveryEpisodePhase::AwaitingConfirmation => {
                    let active_grant = hex::decode(&episode.group_id_hex)
                        .ok()
                        .map(GroupId::new)
                        .and_then(|gid| {
                            self.runtime
                                .active_sibling_recovery_grant(&gid)
                                .ok()
                                .flatten()
                        });
                    match active_grant {
                        Some(grant) => Some(grant.kp_not_after),
                        None => Some(now),
                    }
                }
                SiblingRecoveryEpisodePhase::Cancelled => {
                    let active_grant = hex::decode(&episode.group_id_hex)
                        .ok()
                        .map(GroupId::new)
                        .and_then(|gid| {
                            self.runtime
                                .active_sibling_recovery_grant(&gid)
                                .ok()
                                .flatten()
                        });
                    active_grant.map(|grant| grant.kp_not_after)
                }
                _ => None,
            };
            if let Some(at) = candidate {
                next = Some(next.map_or(at, |prev| prev.min(at)));
            }
        }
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
            let auto_state = storage.sibling_recovery_auto_state(&group_id_hex)?;
            if let Some(state) = auto_state.as_ref()
                && state.stalled_epoch == pin.epoch.0
                && state.local_state_token == pin.identity
                && state.parked_reason.is_some()
            {
                continue;
            }
            if let Some(kp_not_after) =
                self.live_retained_signer_grant_kp_not_after(&group_id, now)?
            {
                next = Some(next.map_or(kp_not_after, |cur| cur.min(kp_not_after)));
                continue;
            }
            let candidate = match auto_state {
                Some(state)
                    if state.stalled_epoch == pin.epoch.0
                        && state.local_state_token == pin.identity =>
                {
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
        UnwrapErr(SysRng).fill_bytes(&mut request_id);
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
        // the pending confirmation offer until the user confirms or declines.
        let existing_episode = storage.sibling_recovery_episode(&group_id_hex)?;
        if let Some(existing) = existing_episode.as_ref()
            && self.has_active_sibling_recovery_episode(&account, existing, now)?
        {
            if trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable
                && existing.phase == SiblingRecoveryEpisodePhase::Granted
                && !existing.unrecoverable
            {
                let mut reconciled = existing.clone();
                reconciled.unrecoverable = true;
                reconciled.updated_at = now;
                storage.put_sibling_recovery_episode(&reconciled)?;
            }
            return Ok(false);
        }
        // Automatic / unrecoverable triggers MUST NOT replace a live
        // `retained_signer` grant (which requires explicit user confirmation
        // to supersede) or burn attempts against it.
        if trigger_kind != SiblingRecoveryTriggerKind::Manual
            && self
                .live_retained_signer_grant_kp_not_after(group_id, now)?
                .is_some()
        {
            if trigger_kind == SiblingRecoveryTriggerKind::Unrecoverable
                && let Some(mut existing) = existing_episode
                && !existing.unrecoverable
                && existing.phase != SiblingRecoveryEpisodePhase::Healed
            {
                existing.unrecoverable = true;
                existing.updated_at = now;
                storage.put_sibling_recovery_episode(&existing)?;
            }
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
            let episode = NewEpisode {
                group_id_hex: group_id_hex.clone(),
                request_id,
                trigger_kind,
                phase,
                local_epoch: group.epoch.0,
                unrecoverable: group.unrecoverable,
                attempts_used: prev_attempts.saturating_add(1),
                now,
            }
            .build()?;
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
                SiblingRecoveryAuditDetails {
                    trigger: Some(map_trigger_to_audit(trigger_kind)),
                    request_id: Some(request_id),
                    outcome_reason: Some(SiblingRecoveryReason::NoEligibleResponder),
                    ..Default::default()
                },
            );
            return Ok(false);
        }

        let self_pubkey_hex = hex::encode(self.runtime.self_id().as_slice());
        let (baseline_own, _) = storage.recent_own_sent_messages_for_sibling_recovery(
            &group_id_hex,
            &self_pubkey_hex,
            LOCAL_PROBE_OWN_BASELINE_LIMIT,
        )?;
        let baseline_own_ids: Vec<String> = baseline_own
            .into_iter()
            .filter(|msg| msg.source_epoch == group.epoch.0)
            .map(|msg| msg.message_id_hex)
            .collect();
        let probe_own_send_count =
            storage.own_sent_message_count_for_sibling_recovery(&group_id_hex, &self_pubkey_hex)?;
        let has_pending_own = storage
            .has_pending_own_sent_messages_for_sibling_recovery(&group_id_hex, &self_pubkey_hex)?;
        let usable_clean = if group.unrecoverable {
            true
        } else {
            self.runtime
                .sibling_recovery_usable_copy_is_clean(group_id)
                .unwrap_or(false)
        };
        let probe_has_local_changes = !group.unrecoverable
            && (!baseline_own_ids.is_empty() || has_pending_own || !usable_clean);
        let probe_sent_own_message_ids_json = serde_json::to_string(&baseline_own_ids)
            .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;

        // Per marmot#574, `offer.expires_at <= probe.expires_at` and
        // `grant.expires_at <= offer.expires_at` (all capped at <= now + 600),
        // so `probe.expires_at` carries the 600 s episode horizon while
        // `settle_deadline_ms` bounds the local 20 s / 4 s settle window.
        let now_ms = u64::try_from(self.wall_now_ms()).unwrap_or(0);
        let probe_expires_at = now.saturating_add(GRANT_TTL_SECS);
        let (probe_msg, local_state_token, old_device_key_hash) = self
            .runtime
            .build_sibling_recovery_probe(group_id, request_id, probe_expires_at)?;
        let probe_json = probe_msg
            .encode()
            .map_err(marmot_session::SessionError::from)?;

        // Record durable episode BEFORE publishing the probe (torn-write-free).
        let mut episode = NewEpisode {
            group_id_hex: group_id_hex.clone(),
            request_id,
            trigger_kind,
            phase: SiblingRecoveryEpisodePhase::Probing,
            local_epoch: group.epoch.0,
            unrecoverable: group.unrecoverable,
            attempts_used: prev_attempts.saturating_add(1),
            now,
        }
        .build()?;
        episode.expires_at = probe_expires_at;
        episode.settle_deadline_ms = Some(now_ms.saturating_add(PROBE_MAX_WAIT_SECS * 1_000));
        episode.local_state_token = local_state_token;
        episode.old_device_key_hash = old_device_key_hash;
        episode.probe_sent_own_message_ids_json = probe_sent_own_message_ids_json;
        episode.probe_baseline_intact = true;
        episode.probe_own_send_count = probe_own_send_count;
        episode.probe_has_local_changes = probe_has_local_changes;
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
                    SiblingRecoveryAuditDetails {
                        trigger: Some(map_trigger_to_audit(trigger_kind)),
                        request_id: Some(request_id),
                        ..Default::default()
                    },
                );
                Ok(true)
            }
            Ok(false) => {
                episode.phase = terminal_failure_phase(trigger_kind);
                episode.updated_at = self.wall_now_seconds();
                storage.put_sibling_recovery_episode(&episode)?;
                self.sync_sibling_recovery_nip59_deferrals()?;
                self.mark_recovery_status_changed(group_id);
                self.record_sibling_recovery_audit(
                    group_id,
                    SiblingRecoveryRole::Requester,
                    SiblingRecoveryStage::Failed,
                    SiblingRecoveryAuditDetails {
                        trigger: Some(map_trigger_to_audit(trigger_kind)),
                        request_id: Some(request_id),
                        outcome_reason: Some(SiblingRecoveryReason::PublishFailed),
                        ..Default::default()
                    },
                );
                Ok(false)
            }
            Err(error) => {
                // Epoch unsettled/mismatch before encryption: mark failed cleanly
                // so a retry or NIP-59 fallback isn't wedged by a probe never sent.
                episode.phase = terminal_failure_phase(trigger_kind);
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
            SiblingRecoveryMessage::Offer(offer) => {
                self.handle_sibling_recovery_offer(&exchange, sender_slot, offer)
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
        if probe.expires_at <= now
            || probe.expires_at > now.saturating_add(SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS)
            || self.is_device_group(&probe.group_id)?
        {
            return Ok(());
        }
        if !self.runtime.ensure_group_hydrated(&probe.group_id)? {
            return Ok(());
        }
        self.record_coordinator_audit(
            &probe.group_id,
            SiblingRecoveryStage::ProbeReceived,
            Some(probe.request_id),
            None,
        );

        if !self.invitation_allows_sibling_add(&probe.group_id)? {
            self.record_coordinator_audit(
                &probe.group_id,
                SiblingRecoveryStage::Refused,
                Some(probe.request_id),
                Some(SiblingRecoveryReason::GroupTerminal),
            );
            return Ok(());
        }

        let group = self.runtime.group_record(&probe.group_id)?;
        // Coordinator must be free of local epoch gaps / stalls in addition to
        // engine-level `Stable` checks.
        if self
            .epoch_gap_open_since(&probe.group_id, group.epoch)?
            .is_some()
        {
            self.record_coordinator_audit(
                &probe.group_id,
                SiblingRecoveryStage::Refused,
                Some(probe.request_id),
                Some(SiblingRecoveryReason::LocalEpochGap),
            );
            return Ok(());
        }

        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(probe.group_id.as_slice());
        let requester_slot_hex = hex::encode(requester_slot);
        let mut existing_coord =
            storage.sibling_recovery_coordinator_state(&group_id_hex, &requester_slot_hex)?;
        if let Some(coord) = existing_coord.as_mut() {
            let _ = self.reconcile_coordinator_commit_status(&storage, coord, now)?;
        }
        let mut active_offers = decode_active_offers(existing_coord.as_ref(), now);
        // At most one offer per `(sender_slot, group_id, request_id)` retained
        // through `probe.expires_at` (marmot#574), even if other probes arrived
        // in between. Also ignore overlapping probes while an unexpired
        // accepted `grant` for this `(group_id, requester_slot)` is queued for
        // staging, or when the bounded unexpired-offer table is full.
        if active_offers
            .iter()
            .any(|offer| offer.request_id == probe.request_id)
            || existing_coord.as_ref().is_some_and(|c| {
                c.pending_grant_json.is_some()
                    && c.pending_grant_expires_at.is_some_and(|exp| now < exp)
            })
            || active_offers.len() >= MAX_COORDINATOR_ACTIVE_OFFERS
        {
            return Ok(());
        }

        let eval = self.runtime.evaluate_sibling_recovery_probe(
            &probe.group_id,
            &exchange.roster,
            requester_slot,
            &probe,
        )?;
        let (
            epoch,
            epoch_authenticator_hash,
            coordinator_key_hash,
            already_converged,
            corroborated_by_other_account,
        ) = match eval {
            SiblingRecoveryProbeEvaluation::Eligible {
                epoch,
                epoch_authenticator_hash,
                coordinator_key_hash,
                already_converged,
                corroborated_by_other_account,
            } => (
                epoch,
                epoch_authenticator_hash,
                coordinator_key_hash,
                already_converged,
                corroborated_by_other_account,
            ),
            SiblingRecoveryProbeEvaluation::Ineligible { reason } => {
                self.record_coordinator_audit(
                    &probe.group_id,
                    SiblingRecoveryStage::Refused,
                    Some(probe.request_id),
                    Some(map_ineligible_reason_to_audit(reason)),
                );
                return Ok(());
            }
        };

        // Enforce durable 600 s per-`(group, target)` coordinator cooldown AND
        // durable rolling-window per-group Commit rate cap before advertising
        // eligibility to stage a new commit (still allow `already_converged`
        // so a converged requester immediately learns it is at tip).
        if !already_converged {
            if existing_coord
                .as_ref()
                .is_some_and(|c| coordinator_in_commit_cooldown(c, now))
            {
                self.record_sibling_recovery_audit(
                    &probe.group_id,
                    SiblingRecoveryRole::Coordinator,
                    SiblingRecoveryStage::Refused,
                    SiblingRecoveryAuditDetails {
                        request_id: Some(probe.request_id),
                        corroborated: Some(corroborated_by_other_account),
                        outcome_reason: Some(SiblingRecoveryReason::CommitCooldown),
                        ..Default::default()
                    },
                );
                return Ok(());
            }
            if coordinator_group_commit_rate_capped(&storage, &group_id_hex, now)? {
                self.record_sibling_recovery_audit(
                    &probe.group_id,
                    SiblingRecoveryRole::Coordinator,
                    SiblingRecoveryStage::Refused,
                    SiblingRecoveryAuditDetails {
                        request_id: Some(probe.request_id),
                        corroborated: Some(corroborated_by_other_account),
                        outcome_reason: Some(SiblingRecoveryReason::GroupCommitRateCap),
                        ..Default::default()
                    },
                );
                return Ok(());
            }
        }

        let offer_expires_at = probe
            .expires_at
            .min(now.saturating_add(SIBLING_RECOVERY_MAX_SEND_TTL_SECS));

        // Durably retain probe + offer terms BEFORE sending `offer` so a
        // duplicate probe cannot change terms across restart and overlapping
        // probes for distinct `request_id`s never clobber an earlier unexpired
        // offer before its grant arrives.
        active_offers.push(CoordinatorOfferRecord {
            request_id: probe.request_id,
            probe_epoch: probe.tip.map(|t| t.epoch.0),
            probe_authenticator_hash: probe.tip.map(|t| t.epoch_authenticator_hash),
            probe_expires_at: probe.expires_at,
            probe_old_device_key_hash: probe.old_device_key_hash,
            offer_expires_at,
            offer_coordinator_key_hash: coordinator_key_hash,
            already_converged,
            corroborated: corroborated_by_other_account,
            staged: false,
            refused: false,
        });
        let active_offers_json = encode_active_offers(&active_offers)?;
        let coord = match existing_coord {
            Some(mut prev) if prev.commit_id.is_some() => {
                // Keep in-flight commit's `last_request_id` and
                // `last_probe_epoch` intact for post-confirm delta history
                // while still persisting the new unexpired offer.
                prev.active_offers_json = active_offers_json;
                prev.updated_at = now;
                prev
            }
            existing => SiblingRecoveryCoordinatorRecord {
                group_id_hex: group_id_hex.clone(),
                requester_slot_hex,
                last_request_id: Some(probe.request_id),
                last_probe_epoch: probe.tip.map(|t| t.epoch.0),
                last_probe_authenticator_hash: probe.tip.map(|t| t.epoch_authenticator_hash),
                last_probe_old_device_key_hash: Some(probe.old_device_key_hash),
                last_offer_coordinator_key_hash: Some(coordinator_key_hash),
                last_offer_already_converged: already_converged,
                last_offer_corroborated: corroborated_by_other_account,
                last_offer_staged: false,
                last_offer_refused: false,
                commit_started_at: existing.as_ref().and_then(|c| c.commit_started_at),
                commit_id: existing.as_ref().and_then(|c| c.commit_id.clone()),
                commit_rate_cap_reservation_id: existing
                    .as_ref()
                    .and_then(|c| c.commit_rate_cap_reservation_id),
                delta_history_queued: existing.as_ref().is_some_and(|c| c.delta_history_queued),
                pending_grant_json: None,
                pending_grant_expires_at: None,
                active_offers_json,
                updated_at: now,
            },
        };
        storage.put_sibling_recovery_coordinator_state(&coord)?;

        let offer = SiblingRecoveryMessage::Offer(SiblingRecoveryOffer {
            group_id: probe.group_id.clone(),
            request_id: probe.request_id,
            to: requester_slot,
            expires_at: offer_expires_at,
            epoch,
            epoch_authenticator_hash,
            already_converged,
            corroborated_by_other_account,
            coordinator_key_hash,
        });
        let content_json = offer.encode().map_err(marmot_session::SessionError::from)?;
        self.pending_sibling_recovery_offers
            .push(PendingSiblingRecoveryOffer {
                group_id: probe.group_id,
                request_id: probe.request_id,
                content_json,
                already_converged,
                corroborated: corroborated_by_other_account,
                expires_at: offer_expires_at,
            });
        self.device_group_work_changed = true;
        Ok(())
    }

    fn handle_sibling_recovery_offer(
        &mut self,
        exchange: &Exchange,
        coordinator_slot: DeviceSlotId,
        offer: SiblingRecoveryOffer,
    ) -> Result<(), AppError> {
        if offer.to != exchange.own_slot {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(offer.group_id.as_slice());
        let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            return Ok(());
        };
        if episode.phase != SiblingRecoveryEpisodePhase::Probing
            || episode.request_id != offer.request_id
        {
            return Ok(());
        }
        let now = self.wall_now_seconds();
        let now_ms = u64::try_from(self.wall_now_ms()).unwrap_or(0);
        if now >= episode.expires_at
            || offer.expires_at <= now
            || offer.expires_at > now.saturating_add(SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS)
            || offer.expires_at > episode.expires_at
        {
            return Ok(());
        }

        let slot_hex = hex::encode(coordinator_slot);
        let mut settle = EpisodeSettleState::decode(&episode.candidates_json);
        if !settle.replied_slots.contains(&slot_hex) {
            settle.replied_slots.push(slot_hex);
        }

        if offer.already_converged {
            episode.seen_already_converged = true;
        } else {
            let candidate = ProbeCandidateRecord {
                coordinator_slot,
                coordinator_key_hash: offer.coordinator_key_hash,
                epoch: offer.epoch.0,
                epoch_authenticator_hash: offer.epoch_authenticator_hash,
                corroborated_by_other_account: offer.corroborated_by_other_account,
                offer_expires_at: offer.expires_at,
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
            // Shorten the settle window to 4 s after the first corroborated
            // offer arrives (without extending past the initial 20 s max wait).
            if offer.corroborated_by_other_account {
                let short_deadline = now_ms.saturating_add(SETTLE_WINDOW_MS);
                episode.settle_deadline_ms = Some(
                    episode
                        .settle_deadline_ms
                        .map_or(short_deadline, |cur| cur.min(short_deadline)),
                );
            }
        }

        episode.candidates_json = settle.encode()?;
        episode.updated_at = now;
        storage.put_sibling_recovery_episode(&episode)?;
        self.device_group_work_changed = true;
        self.record_sibling_recovery_audit(
            &offer.group_id,
            SiblingRecoveryRole::Requester,
            SiblingRecoveryStage::ProbeResponseReceived,
            SiblingRecoveryAuditDetails {
                trigger: Some(map_trigger_to_audit(episode.trigger_kind)),
                request_id: Some(offer.request_id),
                corroborated: Some(offer.corroborated_by_other_account),
                ..Default::default()
            },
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
        if grant.expires_at <= now
            || grant.expires_at > now.saturating_add(SIBLING_RECOVERY_MAX_RECEIVE_TTL_SECS)
            || self.is_device_group(&grant.group_id)?
        {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(grant.group_id.as_slice());
        let requester_slot_hex = hex::encode(requester_slot);

        let Some(mut coord) =
            storage.sibling_recovery_coordinator_state(&group_id_hex, &requester_slot_hex)?
        else {
            self.record_coordinator_audit(
                &grant.group_id,
                SiblingRecoveryStage::Refused,
                Some(grant.request_id),
                Some(SiblingRecoveryReason::SourceMismatch),
            );
            return Ok(());
        };
        let _ = self.reconcile_coordinator_commit_status(&storage, &mut coord, now)?;
        if coord.pending_grant_json.is_some()
            && coord.pending_grant_expires_at.is_some_and(|exp| now < exp)
        {
            return Ok(());
        }
        let active_offers = decode_active_offers(Some(&coord), now);
        let matched_offer = active_offers
            .iter()
            .find(|offer| offer.request_id == grant.request_id)
            .cloned();
        let Some(offer) = matched_offer.filter(|offer| {
            !offer.already_converged
                && !offer.staged
                && !offer.refused
                && offer.probe_old_device_key_hash == grant.old_device_key_hash
                && offer.offer_coordinator_key_hash == grant.coordinator_key_hash
                && now < offer.offer_expires_at
                && grant.expires_at <= offer.offer_expires_at
        }) else {
            self.record_coordinator_audit(
                &grant.group_id,
                SiblingRecoveryStage::Refused,
                Some(grant.request_id),
                Some(SiblingRecoveryReason::SourceMismatch),
            );
            return Ok(());
        };
        if coordinator_in_commit_cooldown(&coord, now) {
            self.record_coordinator_audit(
                &grant.group_id,
                SiblingRecoveryStage::Refused,
                Some(grant.request_id),
                Some(SiblingRecoveryReason::CommitCooldown),
            );
            return Ok(());
        }
        if coordinator_group_commit_rate_capped(&storage, &group_id_hex, now)? {
            self.record_coordinator_audit(
                &grant.group_id,
                SiblingRecoveryStage::Refused,
                Some(grant.request_id),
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
        coord.last_request_id = Some(offer.request_id);
        coord.last_probe_epoch = offer.probe_epoch;
        coord.last_probe_authenticator_hash = offer.probe_authenticator_hash;
        coord.last_probe_old_device_key_hash = Some(offer.probe_old_device_key_hash);
        coord.last_offer_coordinator_key_hash = Some(offer.offer_coordinator_key_hash);
        coord.last_offer_already_converged = offer.already_converged;
        coord.last_offer_corroborated = offer.corroborated;
        coord.last_offer_staged = false;
        coord.last_offer_refused = false;
        coord.active_offers_json = encode_active_offers(&active_offers)?;
        coord.pending_grant_json = Some(grant_json);
        coord.pending_grant_expires_at = Some(grant_expires_at);
        coord.updated_at = now;
        storage.put_sibling_recovery_coordinator_state(&coord)?;
        self.device_group_work_changed = true;
        self.record_coordinator_audit(
            &grant_group_id,
            SiblingRecoveryStage::GrantReceived,
            Some(grant_request_id),
            None,
        );
        Ok(())
    }

    pub(crate) fn expected_grant_for_recovery_welcome(
        &self,
        group_id: &GroupId,
        episode: &SiblingRecoveryEpisodeRecord,
        own_slot: DeviceSlotId,
        request_id: [u8; 32],
        sender_slot: DeviceSlotId,
        key_package_ref: &[u8],
    ) -> Result<Option<ExpectedSiblingRecoveryGrant>, AppError> {
        if let Some(expected) = expected_grant_from_episode(group_id, episode, own_slot)
            && expected.request_id == request_id
            && expected.coordinator_slot == sender_slot
            && expected.key_package_ref.as_slice() == key_package_ref
        {
            return Ok(Some(expected));
        }
        // Fallback to the engine's live durable `ActiveSiblingRecoveryGrant`
        // so a late `recovery_welcome` for a still-active grant is NOT lost
        // if a manual superseding probe is in flight or failed before signing
        // a replacement grant (`marmot#574`). Without the matching `Granted`
        // episode's delivery-verification evidence and own-message baseline,
        // never authorize automatic usable-copy installation (`Unrecoverable`
        // grants continue to auto-install via the engine's `probe_unrecoverable`
        // path).
        let Some(grant) = self.runtime.active_sibling_recovery_grant(group_id)? else {
            return Ok(None);
        };
        if grant.request_id != request_id
            || grant.requester_slot != own_slot
            || grant.coordinator_slot != sender_slot
            || grant.key_package_ref.as_slice() != key_package_ref
        {
            return Ok(None);
        }
        Ok(Some(ExpectedSiblingRecoveryGrant {
            group_id: group_id.clone(),
            request_id: grant.request_id,
            requester_slot: grant.requester_slot,
            local_state_token: grant.probe_local_state_token,
            old_device_key_hash: grant.old_device_key_hash,
            coordinator_slot: grant.coordinator_slot,
            coordinator_key_hash: grant.coordinator_key_hash,
            key_package_ref: grant.key_package_ref,
            expires_at: grant.grant_expires_at,
            corroborated_by_other_account: grant.offer_corroborated,
            allow_auto_install: false,
        }))
    }

    pub(crate) fn handle_withdrawn_sibling_recovery_welcome_carrier(
        &mut self,
        message_id: &MessageId,
    ) -> Result<(), AppError> {
        let message_id_hex = hex::encode(message_id.as_slice());
        let offer_welcome_id_hex =
            hex::encode(marmot_session::sibling_recovery_welcome_id(message_id).as_slice());
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        storage.delete_stashed_sibling_recovery_welcome(&message_id_hex)?;
        storage.delete_held_ratchet_tree_welcome(&message_id_hex)?;
        let now = self.wall_now_seconds();
        let mut any_reverted = false;
        let mut affected_grants: Vec<(GroupId, [u8; 32])> = Vec::new();
        for mut episode in storage.list_sibling_recovery_episodes()? {
            if let Ok(group_bytes) = hex::decode(&episode.group_id_hex) {
                let gid = GroupId::new(group_bytes);
                if matches!(
                    episode.phase,
                    SiblingRecoveryEpisodePhase::Granted
                        | SiblingRecoveryEpisodePhase::AwaitingConfirmation
                        | SiblingRecoveryEpisodePhase::Cancelled
                ) {
                    affected_grants.push((gid.clone(), episode.request_id));
                }
                if episode.phase == SiblingRecoveryEpisodePhase::AwaitingConfirmation
                    && episode.pending_offer_welcome_id_hex.as_deref()
                        == Some(offer_welcome_id_hex.as_str())
                {
                    let is_cancelled = self
                        .runtime
                        .active_sibling_recovery_grant(&gid)?
                        .is_some_and(|grant| {
                            grant.request_id == episode.request_id && grant.cancelled
                        });
                    episode.phase = if is_cancelled {
                        SiblingRecoveryEpisodePhase::Cancelled
                    } else {
                        SiblingRecoveryEpisodePhase::Granted
                    };
                    episode.pending_offer_welcome_id_hex = None;
                    episode.updated_at = now;
                    storage.put_sibling_recovery_episode(&episode)?;
                    self.mark_recovery_status_changed(&gid);
                    any_reverted = true;
                }
            }
        }
        self.runtime
            .discard_withdrawn_sibling_recovery_welcome_carrier(message_id)?;
        for (gid, req_id) in affected_grants {
            self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                &storage, &gid, &req_id,
            )?;
        }
        if any_reverted {
            self.sync_sibling_recovery_nip59_deferrals()?;
        }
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
        if rw.to != exchange.own_slot {
            return Ok(());
        }
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(rw.group_id.as_slice());
        let Some(episode) = storage.sibling_recovery_episode(&group_id_hex)? else {
            return Ok(());
        };
        let Some(expected_grant) = self.expected_grant_for_recovery_welcome(
            &rw.group_id,
            &episode,
            exchange.own_slot,
            rw.request_id,
            sender_slot,
            &rw.key_package_ref,
        )?
        else {
            return Ok(());
        };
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
            SiblingRecoveryAuditDetails {
                trigger: Some(map_trigger_to_audit(episode.trigger_kind)),
                request_id: Some(rw.request_id),
                corroborated: Some(expected_grant.corroborated_by_other_account),
                clean_fork: Some(expected_grant.allow_auto_install),
                ..Default::default()
            },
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
            if !matches!(
                episode.phase,
                SiblingRecoveryEpisodePhase::Probing
                    | SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation
                    | SiblingRecoveryEpisodePhase::Healed
            ) && episode.unrecoverable
                && !matches!(
                    self.runtime.epoch_state(&group_id),
                    Some(EpochState::Unrecoverable { .. })
                )
            {
                episode.unrecoverable = false;
                episode.updated_at = now;
                storage.put_sibling_recovery_episode(&episode)?;
                any_reconciled = true;
            }
            if !matches!(
                episode.phase,
                SiblingRecoveryEpisodePhase::Granted
                    | SiblingRecoveryEpisodePhase::AwaitingConfirmation
                    | SiblingRecoveryEpisodePhase::Cancelled
            ) {
                continue;
            }
            if !self
                .runtime
                .sibling_recovery_request_installed(&group_id, &episode.request_id)?
            {
                let live_matching_grant = self
                    .runtime
                    .active_sibling_recovery_grant(&group_id)?
                    .filter(|grant| grant.request_id == episode.request_id);
                if episode.phase == SiblingRecoveryEpisodePhase::Granted
                    && live_matching_grant
                        .as_ref()
                        .is_some_and(|grant| grant.cancelled)
                {
                    // Reconcile a crash between `runtime.cancel_sibling_recovery_grant`
                    // and `marmot-app`'s `Cancelled` episode write so an unsent
                    // cancelled grant is never transmitted on restart.
                    self.settle_cancelled_sibling_recovery_episode(
                        &storage,
                        &group_id,
                        &mut episode,
                        now,
                    )?;
                    any_reconciled = true;
                    continue;
                }
                if episode.phase == SiblingRecoveryEpisodePhase::AwaitingConfirmation {
                    let expected_id = episode
                        .pending_offer_welcome_id_hex
                        .as_deref()
                        .and_then(|hex_id| hex::decode(hex_id).ok())
                        .map(MessageId::new);
                    let still_offered = match expected_id.as_ref() {
                        Some(expected) => {
                            self.is_sibling_recovery_rejoin_offer_live(&account, expected)?
                        }
                        None => false,
                    };
                    if !still_offered {
                        if let Some(grant) = live_matching_grant
                            .as_ref()
                            .filter(|grant| now < grant.kp_not_after)
                        {
                            // Carrier withdrawn before app cleanup ran (e.g. across
                            // restart): retire only the withdrawn offer wrapper and
                            // revert back to `Granted` (or `Cancelled` if the grant
                            // was cancelled) while keeping `active_grant` and its
                            // private KeyPackage intact for a valid resend.
                            if let Some(expected) = expected_id.as_ref() {
                                let _ = self.runtime.reject_rejoin_offer_delivery_only(expected);
                            }
                            episode.phase = if grant.cancelled {
                                SiblingRecoveryEpisodePhase::Cancelled
                            } else {
                                SiblingRecoveryEpisodePhase::Granted
                            };
                            episode.pending_offer_welcome_id_hex = None;
                            episode.updated_at = now;
                            storage.put_sibling_recovery_episode(&episode)?;
                            self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                                &storage,
                                &group_id,
                                &episode.request_id,
                            )?;
                            self.mark_recovery_status_changed(&group_id);
                        } else {
                            self.retire_superseded_awaiting_confirmation_episode(
                                &group_id,
                                &mut episode,
                                now,
                            )?;
                        }
                        any_reconciled = true;
                    }
                }
                continue;
            }
            if self.has_post_probe_own_messages(&group_id, &episode)? {
                episode.grant_delivery_unverified = true;
            }
            self.history_recovery.clear_recovered_group(&group_id);
            mark_episode_healed(&storage, &mut episode, now)?;
            for stashed in storage.list_stashed_sibling_recovery_welcomes()? {
                if stashed.group_id_hex == episode.group_id_hex
                    && stashed.request_id == episode.request_id
                {
                    let _ =
                        storage.delete_stashed_sibling_recovery_welcome(&stashed.message_id_hex);
                }
            }
            self.mark_recovery_status_changed(&group_id);
            self.record_requester_grant_audit(
                &group_id,
                &episode,
                SiblingRecoveryStage::WelcomeInstalled,
                None,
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
        self.abandon_episode_grant_key_package(group_id, episode)?;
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
        self.record_requester_grant_audit(
            group_id,
            episode,
            SiblingRecoveryStage::Failed,
            None,
            Some(SiblingRecoveryReason::BranchMoved),
        );
        Ok(())
    }

    /// Whether the requester authored any new own message in `group_id` at the
    /// probed epoch after the probe snapshot was captured (including any
    /// still-pending local send).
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
        let (current_own, _) = storage.recent_own_sent_messages_for_sibling_recovery(
            &group_id_hex,
            &self_pubkey_hex,
            LOCAL_PROBE_OWN_BASELINE_LIMIT,
        )?;
        let baseline_ids_vec: Vec<String> =
            serde_json::from_str(&episode.probe_sent_own_message_ids_json).unwrap_or_default();
        let baseline_ids: HashSet<&str> = baseline_ids_vec.iter().map(String::as_str).collect();
        Ok(current_own.iter().any(|msg| {
            msg.source_epoch == episode.local_epoch
                && !baseline_ids.contains(msg.message_id_hex.as_str())
        }))
    }

    /// Re-check local own messages immediately before joining a
    /// `RecoveryWelcome` (both inline and after an off-worker Blossom fetch).
    /// Any own message sent after the probe lacks coordinator evidence: force
    /// explicit confirmation (`allow_auto_install = false`) and mark
    /// `delivery_unverified = true` without falsely marking the unchecked
    /// message undelivered.
    pub(super) fn recheck_post_probe_own_messages(
        &mut self,
        group_id: &GroupId,
        episode: &mut SiblingRecoveryEpisodeRecord,
        expected_grant: &mut ExpectedSiblingRecoveryGrant,
    ) -> Result<bool, AppError> {
        if episode.request_id != expected_grant.request_id {
            // Fallback grant matched a different `request_id` than the current
            // episode (e.g. Grant A's late Welcome while manual probe B is in
            // flight): `expected_grant.allow_auto_install` is already `false`,
            // and `episode` does not hold Grant A's own-message baseline.
            return Ok(false);
        }
        let post_probe_own = self.has_post_probe_own_messages(group_id, episode)?;
        if !post_probe_own && episode.probe_baseline_intact {
            return Ok(false);
        }
        if post_probe_own {
            let _ = self
                .runtime
                .invalidate_sibling_recovery_probe_baseline(group_id)?;
        }
        let changed = episode.probe_baseline_intact
            || episode.grant_allow_auto_install
            || (post_probe_own && !episode.grant_delivery_unverified)
            || expected_grant.allow_auto_install;
        episode.probe_baseline_intact = false;
        episode.grant_allow_auto_install = false;
        if post_probe_own {
            episode.grant_delivery_unverified = true;
        }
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
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
        let now = self.wall_now_seconds();
        for group_id in retired_groups {
            let group_id_hex = hex::encode(group_id.as_slice());
            if let Some(mut episode) = storage.sibling_recovery_episode(&group_id_hex)?
                && matches!(
                    episode.phase,
                    SiblingRecoveryEpisodePhase::AwaitingConfirmation
                        | SiblingRecoveryEpisodePhase::Cancelled
                )
            {
                let live_grant = self
                    .runtime
                    .active_sibling_recovery_grant(&group_id)?
                    .filter(|grant| {
                        grant.request_id == episode.request_id && now < grant.kp_not_after
                    });
                if let Some(grant) = live_grant {
                    // Withdrawn carrier retired by engine while active grant is
                    // still live: revert to `Granted` (or keep `Cancelled` if
                    // the grant was cancelled) and clear stale
                    // `matching_welcome_observed` when no other viable delivery
                    // survives so a valid resend heals without losing keys.
                    episode.phase = if grant.cancelled {
                        SiblingRecoveryEpisodePhase::Cancelled
                    } else {
                        SiblingRecoveryEpisodePhase::Granted
                    };
                    episode.pending_offer_welcome_id_hex = None;
                    episode.updated_at = now;
                    storage.put_sibling_recovery_episode(&episode)?;
                    self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                        &storage,
                        &group_id,
                        &episode.request_id,
                    )?;
                } else if episode.phase == SiblingRecoveryEpisodePhase::AwaitingConfirmation {
                    self.abandon_episode_grant_key_package(&group_id, &episode)?;
                    episode.phase = terminal_failure_phase(episode.trigger_kind);
                    episode.pending_offer_welcome_id_hex = None;
                    episode.updated_at = now;
                    storage.put_sibling_recovery_episode(&episode)?;
                    self.record_requester_grant_audit(
                        &group_id,
                        &episode,
                        SiblingRecoveryStage::Expired,
                        None,
                        Some(SiblingRecoveryReason::Expired),
                    );
                }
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
        let account = self.app.account_storage(&self.state.label)?;
        let storage = account.app_storage();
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
            let active_grant = self
                .runtime
                .active_sibling_recovery_grant(&group_id)
                .ok()
                .flatten();
            let grant_blocks_new_unrecoverable_probe = active_grant.as_ref().is_some_and(|grant| {
                now < grant.kp_not_after
                    && grant.retained_signer
                    && now >= grant.grant_expires_at
                    && !(grant.covered_by_active_commit
                        || grant.covered_by_retained_pair
                        || grant.matching_welcome_observed)
            });
            let can_start_unrecoverable_probe = !grant_blocks_new_unrecoverable_probe
                && self.runtime.is_sibling_recovery_probe_eligible(&group_id);
            match storage.sibling_recovery_episode(&group_id_hex)? {
                // Fast-path not yet started for this Unrecoverable copy: defer
                // `#2672` only when this group is probe-eligible and not
                // blocked from starting a fresh probe by an expired-staging
                // live `retained_signer` grant.
                None => {
                    if can_start_unrecoverable_probe {
                        deferred.insert(group_id);
                    }
                }
                Some(ep) if ep.phase == SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation => {
                    let offer_deadline = ep
                        .pending_grant_candidate_json
                        .as_deref()
                        .and_then(|json| serde_json::from_str::<ProbeCandidateRecord>(json).ok())
                        .map(|c| c.offer_expires_at)
                        .unwrap_or(ep.expires_at)
                        .min(ep.expires_at);
                    if now < offer_deadline || (!ep.unrecoverable && can_start_unrecoverable_probe)
                    {
                        deferred.insert(group_id);
                    }
                }
                Some(ep) if ep.phase == SiblingRecoveryEpisodePhase::AwaitingConfirmation => {
                    let offer_live = ep
                        .pending_offer_welcome_id_hex
                        .as_deref()
                        .and_then(|hex_id| hex::decode(hex_id).ok())
                        .map(MessageId::new)
                        .is_some_and(|expected| {
                            self.is_sibling_recovery_rejoin_offer_live(&account, &expected)
                                .unwrap_or(false)
                        });
                    if (offer_live
                        && active_grant
                            .as_ref()
                            .is_none_or(|grant| now < grant.kp_not_after))
                        || (!ep.unrecoverable && can_start_unrecoverable_probe)
                    {
                        deferred.insert(group_id);
                    }
                }
                Some(ep)
                    if matches!(
                        ep.phase,
                        SiblingRecoveryEpisodePhase::Probing | SiblingRecoveryEpisodePhase::Granted
                    ) =>
                {
                    let deadline = match ep.phase {
                        SiblingRecoveryEpisodePhase::Granted => {
                            ep.grant_expires_at.unwrap_or(ep.expires_at)
                        }
                        _ => ep.expires_at,
                    };
                    let covered_or_observed = ep.phase == SiblingRecoveryEpisodePhase::Granted
                        && active_grant.as_ref().is_some_and(|grant| {
                            now < grant.kp_not_after
                                && (grant.covered_by_active_commit
                                    || grant.covered_by_retained_pair
                                    || grant.matching_welcome_observed)
                        });
                    if now < deadline
                        || covered_or_observed
                        || (!ep.unrecoverable && can_start_unrecoverable_probe)
                    {
                        deferred.insert(group_id);
                    }
                }
                Some(ep)
                    if !ep.unrecoverable || ep.phase == SiblingRecoveryEpisodePhase::Healed =>
                {
                    if can_start_unrecoverable_probe {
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

        if let Err(error) = self.flush_pending_sibling_recovery_offers(&exchange).await {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "flush_pending_sibling_recovery_offers",
                error_kind = error.privacy_safe_kind(),
                "sibling recovery offers deferred"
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
        if let Err(error) = self.join_stashed_sibling_recovery_welcomes().await {
            self.device_group_work_changed = true;
            tracing::warn!(
                target: TRACE_TARGET,
                method = "join_stashed_sibling_recovery_welcomes",
                error_kind = error.privacy_safe_kind(),
                "stashed sibling recovery welcome join deferred"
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

    async fn flush_pending_sibling_recovery_offers(
        &mut self,
        exchange: &Exchange,
    ) -> Result<(), AppError> {
        let pending = std::mem::take(&mut self.pending_sibling_recovery_offers);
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
                        SiblingRecoveryAuditDetails {
                            request_id: Some(item.request_id),
                            corroborated: Some(item.corroborated),
                            ..Default::default()
                        },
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
                    self.pending_sibling_recovery_offers
                        .extend(pending[index..].iter().cloned());
                    self.device_group_work_changed = true;
                    return Ok(());
                }
                Err(error) => {
                    self.pending_sibling_recovery_offers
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
                        UnwrapErr(SysRng).fill_bytes(&mut request_id);
                        let fallback = NewEpisode {
                            group_id_hex: group_id_hex.clone(),
                            request_id,
                            trigger_kind: SiblingRecoveryTriggerKind::Unrecoverable,
                            phase: SiblingRecoveryEpisodePhase::FallbackNip59,
                            local_epoch,
                            unrecoverable: true,
                            attempts_used: prev_attempts.saturating_add(1),
                            now,
                        }
                        .build()?;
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
                SiblingRecoveryAuditDetails {
                    trigger: Some(SiblingRecoveryTrigger::Automatic),
                    request_id,
                    outcome_reason: Some(SiblingRecoveryReason::AutomaticBudgetExhausted),
                    ..Default::default()
                },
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
            // Do not charge or schedule automatic attempts while a live
            // `retained_signer` grant is still valid: automatic triggers cannot
            // supersede it without explicit user confirmation (`marmot#574`).
            if self
                .live_retained_signer_grant_kp_not_after(&group_id, now)?
                .is_some()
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
                    UnwrapErr(SysRng).fill_bytes(&mut request_id);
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

    /// Shared helper settling a cancelled episode consistently across live
    /// cancellation (`cancel_sibling_chat_resync`) and crash-reconciliation
    /// paths: marks `Cancelled`, clears unsent grant payload, parks automatic
    /// retries (unless `Unrecoverable`), updates NIP-59 deferrals, notifies
    /// observers, and emits `GrantCancelled`.
    fn settle_cancelled_sibling_recovery_episode(
        &mut self,
        storage: &storage_sqlite::SqliteAppStorage,
        group_id: &GroupId,
        episode: &mut SiblingRecoveryEpisodeRecord,
        now: u64,
    ) -> Result<(), AppError> {
        episode.phase = SiblingRecoveryEpisodePhase::Cancelled;
        episode.settle_deadline_ms = None;
        episode.pending_grant_candidate_json = None;
        episode.grant_allow_auto_install = false;
        episode.grant_sent = true;
        episode.grant_payload_json = None;
        episode.updated_at = now;
        let park_auto = (episode.trigger_kind != SiblingRecoveryTriggerKind::Unrecoverable)
            .then_some(MAX_AUTOMATIC_EPISODES);
        storage.decline_sibling_recovery_episode_tx(episode, park_auto)?;
        self.sync_sibling_recovery_nip59_deferrals()?;
        self.mark_recovery_status_changed(group_id);
        self.record_requester_grant_audit(
            group_id,
            episode,
            SiblingRecoveryStage::GrantCancelled,
            None,
            None,
        );
        Ok(())
    }

    /// If a crash occurred between `Engine::sign_sibling_recovery_grant` (which
    /// durably wrote `ActiveSiblingRecoveryGrant`) and `marmot-app`'s
    /// `Probing`/`AwaitingGrantConfirmation -> Granted` episode write, resume
    /// that exact grant for `episode.request_id` without minting a second
    /// KeyPackage or tripping `SiblingRecoveryGrantActive`.
    async fn try_resume_existing_grant_for_episode(
        &mut self,
        exchange: &Exchange,
        storage: &storage_sqlite::SqliteAppStorage,
        group_id: &GroupId,
        episode: &mut SiblingRecoveryEpisodeRecord,
        now: u64,
    ) -> Result<bool, AppError> {
        if let Some(active_grant) = self.runtime.active_sibling_recovery_grant(group_id)?
            && active_grant.request_id == episode.request_id
            && active_grant.cancelled
        {
            // Durable engine grant was already cancelled before crash: settle
            // the episode as `Cancelled` without transmitting the grant.
            self.settle_cancelled_sibling_recovery_episode(storage, group_id, episode, now)?;
            return Ok(true);
        }
        let Some((grant_msg, active_grant)) = self
            .runtime
            .resume_sibling_recovery_grant(group_id, &episode.request_id)?
        else {
            return Ok(false);
        };
        let grant_json = grant_msg
            .encode()
            .map_err(marmot_session::SessionError::from)?;
        let baseline_intact = active_grant.baseline_intact && episode.probe_baseline_intact;
        let allow_auto_install = baseline_intact
            && (active_grant.probe_unrecoverable
                || active_grant.user_confirmed
                || (active_grant.offer_corroborated && !episode.grant_delivery_unverified));
        episode.phase = SiblingRecoveryEpisodePhase::Granted;
        episode.pending_grant_candidate_json = None;
        episode.settle_deadline_ms = None;
        episode.probe_baseline_intact = baseline_intact;
        episode.grant_coordinator_slot = Some(active_grant.coordinator_slot);
        episode.grant_coordinator_key_hash = Some(active_grant.coordinator_key_hash);
        episode.grant_kp_ref = Some(active_grant.key_package_ref);
        episode.grant_expires_at = Some(active_grant.grant_expires_at);
        episode.grant_corroborated = active_grant.offer_corroborated;
        episode.grant_allow_auto_install = allow_auto_install;
        episode.grant_sent = false;
        episode.grant_payload_json = Some(grant_json.clone());
        episode.updated_at = now;
        storage.put_sibling_recovery_episode(episode)?;
        self.mark_recovery_status_changed(group_id);
        if now < active_grant.grant_expires_at {
            self.send_durable_grant(exchange, storage, episode, &grant_json)
                .await?;
        }
        Ok(true)
    }

    async fn sign_and_send_grant_for_candidate(
        &mut self,
        exchange: &Exchange,
        storage: &storage_sqlite::SqliteAppStorage,
        group_id: &GroupId,
        episode: &mut SiblingRecoveryEpisodeRecord,
        decision: GrantSigningDecision<'_>,
        now: u64,
    ) -> Result<(), AppError> {
        let winner = decision.winner;
        let was_superseding = self
            .runtime
            .active_sibling_recovery_grant(group_id)?
            .is_some_and(|existing| existing.request_id != episode.request_id);
        let allow_auto_install = decision.baseline_intact
            && (episode.unrecoverable
                || decision.user_confirmed
                || (winner.corroborated_by_other_account && !decision.delivery_unverified));

        let (kp, kp_ref) = match self.runtime.issue_sibling_recovery_key_package(
            group_id,
            &winner.coordinator_slot,
            true,
        ) {
            Ok(pair) => pair,
            Err(error) => {
                episode.phase = terminal_failure_phase(episode.trigger_kind);
                episode.pending_grant_candidate_json = None;
                episode.updated_at = now;
                storage.put_sibling_recovery_episode(episode)?;
                self.mark_recovery_status_changed(group_id);
                return Err(error.into());
            }
        };
        let grant_expires_at = winner
            .offer_expires_at
            .min(now.saturating_add(GRANT_TTL_SECS));
        let grant_msg = match self.runtime.sign_sibling_recovery_grant(
            group_id,
            winner.coordinator_slot,
            winner.coordinator_key_hash,
            episode.request_id,
            grant_expires_at,
            &episode.local_state_token,
            &kp,
            marmot_session::SiblingRecoveryGrantOptions {
                offer_corroborated: winner.corroborated_by_other_account,
                user_confirmed: decision.user_confirmed,
                confirm_supersede_retained_signer: decision.confirm_supersede_retained_signer,
                probe_baseline_broken: !decision.baseline_intact,
            },
        ) {
            Ok(msg) => msg,
            Err(error) => {
                let _ = self
                    .runtime
                    .abandon_sibling_recovery_key_package(group_id, &kp_ref);
                let reason = match error.as_engine_error() {
                    Some(EngineError::GroupRecoverySourceMismatch { .. }) => {
                        SiblingRecoveryReason::BranchMoved
                    }
                    Some(EngineError::SiblingRecoverySupersessionConfirmationRequired {
                        ..
                    }) => SiblingRecoveryReason::SupersessionConfirmationRequired,
                    _ => SiblingRecoveryReason::SourceMismatch,
                };
                episode.phase = terminal_failure_phase(episode.trigger_kind);
                episode.pending_grant_candidate_json = None;
                episode.updated_at = now;
                storage.put_sibling_recovery_episode(episode)?;
                self.mark_recovery_status_changed(group_id);
                self.record_sibling_recovery_audit(
                    group_id,
                    SiblingRecoveryRole::Requester,
                    SiblingRecoveryStage::Failed,
                    SiblingRecoveryAuditDetails {
                        trigger: Some(map_trigger_to_audit(episode.trigger_kind)),
                        request_id: Some(episode.request_id),
                        corroborated: Some(winner.corroborated_by_other_account),
                        clean_fork: Some(allow_auto_install),
                        outcome_reason: Some(reason),
                        ..Default::default()
                    },
                );
                return Err(error.into());
            }
        };
        let grant_json = grant_msg
            .encode()
            .map_err(marmot_session::SessionError::from)?;

        // Persist the signed Grant BEFORE transmitting so a crash during send
        // replays the exact same Grant and never mints a duplicate Grant or
        // KeyPackage. Preserve `probe_baseline_intact` unchanged (never reset
        // on grant signing).
        episode.phase = SiblingRecoveryEpisodePhase::Granted;
        episode.pending_grant_candidate_json = None;
        episode.settle_deadline_ms = None;
        episode.probe_baseline_intact = decision.baseline_intact;
        episode.grant_coordinator_slot = Some(winner.coordinator_slot);
        episode.grant_coordinator_key_hash = Some(winner.coordinator_key_hash);
        episode.grant_kp_ref = Some(kp_ref);
        episode.grant_expires_at = Some(grant_expires_at);
        episode.grant_corroborated = winner.corroborated_by_other_account;
        episode.grant_allow_auto_install = allow_auto_install;
        episode.grant_delivery_unverified = decision.delivery_unverified;
        episode.grant_sent = false;
        episode.grant_payload_json = Some(grant_json.clone());
        episode.updated_at = now;
        storage.put_sibling_recovery_episode(episode)?;
        self.mark_recovery_status_changed(group_id);

        if was_superseding {
            self.record_requester_grant_audit(
                group_id,
                episode,
                SiblingRecoveryStage::GrantSuperseded,
                None,
                None,
            );
        }
        self.record_requester_grant_audit(
            group_id,
            episode,
            SiblingRecoveryStage::GrantIssued,
            None,
            None,
        );

        self.send_durable_grant(exchange, storage, episode, &grant_json)
            .await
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
                    // Crash-recovery resumption: if a crash occurred between
                    // engine active-grant persistence and app episode write,
                    // resume the exact grant for this `request_id` (isolating
                    // per-episode errors so other episodes and deadlines run).
                    match self
                        .try_resume_existing_grant_for_episode(
                            exchange,
                            &storage,
                            &group_id,
                            &mut episode,
                            now,
                        )
                        .await
                    {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(error) => {
                            tracing::warn!(
                                target: TRACE_TARGET,
                                method = "drive_requester_sibling_recovery",
                                error_kind = error.privacy_safe_kind(),
                                "failed resuming crashed grant for probing episode"
                            );
                            if matches!(
                                episode.phase,
                                SiblingRecoveryEpisodePhase::Granted
                                    | SiblingRecoveryEpisodePhase::Cancelled
                            ) || self
                                .runtime
                                .active_sibling_recovery_grant(&group_id)
                                .ok()
                                .flatten()
                                .is_some_and(|grant| grant.request_id == episode.request_id)
                            {
                                self.device_group_work_changed = true;
                                continue;
                            }
                        }
                    }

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
                    let Some(winner) = best_candidate(&settle.candidates, now)
                        .filter(|candidate| {
                            !episode.seen_already_converged
                                || (candidate.corroborated_by_other_account
                                    && candidate.epoch > episode.local_epoch)
                        })
                        .cloned()
                    else {
                        self.close_empty_probe_episode(&storage, &group_id, &mut episode, now)?;
                        continue;
                    };

                    // Recheck initiation eligibility, lifecycle, and local leaf
                    // signer before deciding pre-grant consent (`marmot#574`).
                    let group = self.runtime.group_record(&group_id)?;
                    if group.is_terminal()
                        || group.unrecoverable != episode.unrecoverable
                        || !self.runtime.is_sibling_recovery_probe_eligible(&group_id)
                        || self.current_chat_leaf_key_hash(&group_id)
                            != Some(episode.old_device_key_hash)
                    {
                        episode.phase = terminal_failure_phase(episode.trigger_kind);
                        episode.updated_at = now;
                        storage.put_sibling_recovery_episode(&episode)?;
                        self.mark_recovery_status_changed(&group_id);
                        self.record_sibling_recovery_audit(
                            &group_id,
                            SiblingRecoveryRole::Requester,
                            SiblingRecoveryStage::Failed,
                            SiblingRecoveryAuditDetails {
                                trigger: Some(map_trigger_to_audit(episode.trigger_kind)),
                                request_id: Some(episode.request_id),
                                corroborated: Some(winner.corroborated_by_other_account),
                                clean_fork: Some(false),
                                outcome_reason: Some(SiblingRecoveryReason::BranchMoved),
                                ..Default::default()
                            },
                        );
                        continue;
                    }

                    // Check existing active grant for timeout supersession.
                    let existing_grant = self.runtime.active_sibling_recovery_grant(&group_id)?;
                    let needs_supersession_confirm = if let Some(old) = existing_grant.as_ref() {
                        if now < old.grant_expires_at
                            || old.covered_by_active_commit
                            || old.covered_by_retained_pair
                            || old.matching_welcome_observed
                        {
                            episode.phase = terminal_failure_phase(episode.trigger_kind);
                            episode.updated_at = now;
                            storage.put_sibling_recovery_episode(&episode)?;
                            self.mark_recovery_status_changed(&group_id);
                            continue;
                        }
                        old.retained_signer
                    } else {
                        false
                    };

                    let baseline_intact = !self.probe_baseline_changed(&group_id, &episode)?;
                    if !baseline_intact {
                        episode.probe_baseline_intact = false;
                    }
                    let baseline_own_present = !episode.unrecoverable
                        && !serde_json::from_str::<Vec<String>>(
                            &episode.probe_sent_own_message_ids_json,
                        )
                        .unwrap_or_default()
                        .is_empty();
                    let post_probe_own = !episode.unrecoverable
                        && self.has_post_probe_own_messages(&group_id, &episode)?;
                    let delivery_unverified = baseline_own_present || post_probe_own;
                    let usable_clean = if episode.unrecoverable {
                        true
                    } else {
                        !episode.probe_has_local_changes
                            && !delivery_unverified
                            && self
                                .runtime
                                .sibling_recovery_usable_copy_is_clean(&group_id)
                                .unwrap_or(false)
                    };

                    // Normative `marmot#574` pre-grant consent predicate:
                    // On a usable (`Stable`) copy, automatic authorization
                    // requires intact probe baseline, `offer.epoch > probe.epoch`,
                    // `offer.corroborated_by_other_account == true`, local
                    // assurance (`usable_clean`), and no retained-signer
                    // supersession. On an `Unrecoverable` copy, automatic
                    // authorization requires intact probe baseline and no
                    // retained-signer supersession.
                    let can_auto_grant = baseline_intact
                        && !needs_supersession_confirm
                        && if episode.unrecoverable {
                            true
                        } else {
                            winner.epoch > episode.local_epoch
                                && winner.corroborated_by_other_account
                                && usable_clean
                        };

                    self.record_sibling_recovery_audit(
                        &group_id,
                        SiblingRecoveryRole::Requester,
                        SiblingRecoveryStage::SettleClosed,
                        SiblingRecoveryAuditDetails {
                            trigger: Some(map_trigger_to_audit(episode.trigger_kind)),
                            request_id: Some(episode.request_id),
                            corroborated: Some(winner.corroborated_by_other_account),
                            clean_fork: Some(can_auto_grant),
                            ..Default::default()
                        },
                    );

                    if !can_auto_grant {
                        let candidate_json = serde_json::to_string(&winner)
                            .map_err(|err| AppError::InvalidAppMessagePayload(err.to_string()))?;
                        episode.phase = SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation;
                        episode.pending_grant_candidate_json = Some(candidate_json);
                        episode.settle_deadline_ms = None;
                        episode.grant_corroborated = winner.corroborated_by_other_account;
                        episode.grant_allow_auto_install = false;
                        episode.grant_delivery_unverified = delivery_unverified;
                        episode.grant_expires_at = Some(
                            winner
                                .offer_expires_at
                                .min(now.saturating_add(GRANT_TTL_SECS)),
                        );
                        episode.updated_at = now;
                        storage.put_sibling_recovery_episode(&episode)?;
                        self.mark_recovery_status_changed(&group_id);

                        let reason = if needs_supersession_confirm {
                            SiblingRecoveryReason::SupersessionConfirmationRequired
                        } else if !baseline_intact {
                            SiblingRecoveryReason::BaselineChanged
                        } else if winner.epoch <= episode.local_epoch {
                            SiblingRecoveryReason::OfferNotAhead
                        } else if !winner.corroborated_by_other_account {
                            SiblingRecoveryReason::Uncorroborated
                        } else if delivery_unverified {
                            SiblingRecoveryReason::ForkLocalOwnMessages
                        } else {
                            SiblingRecoveryReason::AuthoredGroupMutation
                        };
                        self.record_requester_grant_audit(
                            &group_id,
                            &episode,
                            SiblingRecoveryStage::AwaitingGrantConfirmation,
                            None,
                            Some(reason),
                        );
                        continue;
                    }

                    let _ = self
                        .sign_and_send_grant_for_candidate(
                            exchange,
                            &storage,
                            &group_id,
                            &mut episode,
                            GrantSigningDecision {
                                winner: &winner,
                                user_confirmed: false,
                                confirm_supersede_retained_signer: false,
                                baseline_intact: true,
                                delivery_unverified: false,
                            },
                            now,
                        )
                        .await;
                }
                SiblingRecoveryEpisodePhase::AwaitingGrantConfirmation => {
                    match self
                        .try_resume_existing_grant_for_episode(
                            exchange,
                            &storage,
                            &group_id,
                            &mut episode,
                            now,
                        )
                        .await
                    {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(error) => {
                            tracing::warn!(
                                target: TRACE_TARGET,
                                method = "drive_requester_sibling_recovery",
                                error_kind = error.privacy_safe_kind(),
                                "failed resuming crashed grant for awaiting_grant_confirmation episode"
                            );
                            if matches!(
                                episode.phase,
                                SiblingRecoveryEpisodePhase::Granted
                                    | SiblingRecoveryEpisodePhase::Cancelled
                            ) || self
                                .runtime
                                .active_sibling_recovery_grant(&group_id)
                                .ok()
                                .flatten()
                                .is_some_and(|grant| grant.request_id == episode.request_id)
                            {
                                self.device_group_work_changed = true;
                                continue;
                            }
                        }
                    }
                    let offer_deadline = episode
                        .pending_grant_candidate_json
                        .as_deref()
                        .and_then(|json| serde_json::from_str::<ProbeCandidateRecord>(json).ok())
                        .map(|c| c.offer_expires_at)
                        .unwrap_or(episode.expires_at)
                        .min(episode.expires_at);
                    if now >= offer_deadline {
                        episode.phase = terminal_failure_phase(episode.trigger_kind);
                        episode.pending_grant_candidate_json = None;
                        episode.updated_at = now;
                        storage.put_sibling_recovery_episode(&episode)?;
                        self.mark_recovery_status_changed(&group_id);
                        let stage = if episode.phase == SiblingRecoveryEpisodePhase::FallbackNip59 {
                            SiblingRecoveryStage::FallbackToNip59
                        } else {
                            SiblingRecoveryStage::Expired
                        };
                        self.record_requester_grant_audit(
                            &group_id,
                            &episode,
                            stage,
                            None,
                            Some(SiblingRecoveryReason::Expired),
                        );
                    }
                }
                SiblingRecoveryEpisodePhase::Granted => {
                    // `marmot#574`: `grant.expires_at` stops new grant
                    // transmissions and coordinator staging only. Even if a
                    // crash happened after relay acceptance before persisting
                    // `grant_sent = true`, a coordinator may already have
                    // staged on time — keep the durable grant and private
                    // KeyPackage intact until `Lifetime.not_after` (`kp_not_after`)
                    // so any valid late `recovery_welcome` still installs cleanly.
                    let staging_deadline = episode.grant_expires_at.unwrap_or(episode.expires_at);
                    let active_grant = self.runtime.active_sibling_recovery_grant(&group_id)?;
                    if active_grant.as_ref().is_some_and(|grant| {
                        grant.request_id == episode.request_id && grant.cancelled
                    }) {
                        self.settle_cancelled_sibling_recovery_episode(
                            &storage,
                            &group_id,
                            &mut episode,
                            now,
                        )?;
                        continue;
                    }
                    let kp_deadline = active_grant
                        .as_ref()
                        .map(|grant| grant.kp_not_after)
                        .unwrap_or(staging_deadline);
                    let kp_expired = active_grant.is_none() || now >= kp_deadline;
                    if kp_expired {
                        self.abandon_episode_grant_key_package(&group_id, &episode)?;
                        episode.phase = terminal_failure_phase(episode.trigger_kind);
                        episode.updated_at = now;
                        storage.put_sibling_recovery_episode(&episode)?;
                        self.mark_recovery_status_changed(&group_id);
                        let stage = if episode.phase == SiblingRecoveryEpisodePhase::FallbackNip59 {
                            SiblingRecoveryStage::FallbackToNip59
                        } else {
                            SiblingRecoveryStage::Expired
                        };
                        self.record_requester_grant_audit(
                            &group_id,
                            &episode,
                            stage,
                            None,
                            Some(SiblingRecoveryReason::Expired),
                        );
                        continue;
                    }
                    if now < staging_deadline
                        && !episode.grant_sent
                        && let Some(grant_json) = episode.grant_payload_json.clone()
                    {
                        self.send_durable_grant(exchange, &storage, &mut episode, &grant_json)
                            .await?;
                    }
                }
                SiblingRecoveryEpisodePhase::Cancelled => {
                    if let Some(active_grant) =
                        self.runtime.active_sibling_recovery_grant(&group_id)?
                        && now >= active_grant.kp_not_after
                    {
                        self.abandon_episode_grant_key_package(&group_id, &episode)?;
                        self.mark_recovery_status_changed(&group_id);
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
                SiblingRecoveryAuditDetails {
                    trigger: Some(map_trigger_to_audit(episode.trigger_kind)),
                    request_id: Some(episode.request_id),
                    ..Default::default()
                },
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
            SiblingRecoveryAuditDetails {
                trigger: Some(map_trigger_to_audit(episode.trigger_kind)),
                request_id: Some(episode.request_id),
                outcome_reason: Some(reason),
                ..Default::default()
            },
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
            let Ok(sender_slot) = device_slot(&row.sender_slot_hex) else {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            };
            let Ok(own_slot) = self.own_slot() else {
                continue;
            };
            let group_id = rw.group_id.clone();
            let Some(mut episode) = storage.sibling_recovery_episode(&row.group_id_hex)? else {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            };
            let Some(mut expected_grant) = self.expected_grant_for_recovery_welcome(
                &group_id,
                &episode,
                own_slot,
                rw.request_id,
                sender_slot,
                &rw.key_package_ref,
            )?
            else {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            };
            if expected_grant.request_id != rw.request_id
                || expected_grant.coordinator_slot != sender_slot
            {
                storage.delete_stashed_sibling_recovery_welcome(&row.message_id_hex)?;
                continue;
            }

            let policy_lock = self.app.block_update_lock(&self.state.label).await;
            let _policy_guard = policy_lock.lock().await;

            // External ratchet-tree reference: inspect, check cache,
            // or transfer to `held_ratchet_tree_welcomes` for off-worker fetch.
            if let Some(reference) = rw.ratchet_tree.clone() {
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
                    sender_slot,
                    &envelope,
                    &expected_grant,
                    None,
                    Some(Timestamp(row.created_at)),
                )
                .await;
            match join_result {
                Ok(SiblingRecoveryJoinOutcome::PendingSettlement { .. }) => {
                    self.reconcile_rejoin_offer_changes(offers_before)?;
                    self.device_group_work_changed = true;
                    tracing::debug!(
                        target: TRACE_TARGET,
                        method = "join_stashed_sibling_recovery_welcomes",
                        "retained stashed sibling recovery welcome while group is unsettled"
                    );
                }
                Ok(outcome) => {
                    self.settle_sibling_recovery_join_outcome(
                        &group_id,
                        &mut episode,
                        &expected_grant,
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
                        self.reconcile_sibling_recovery_welcome_observed_after_terminal_drop(
                            &storage,
                            &group_id,
                            &expected_grant.request_id,
                        )?;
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
        expected_grant: &ExpectedSiblingRecoveryGrant,
        outcome: SiblingRecoveryJoinOutcome,
        offers_before: std::collections::HashMap<MessageId, GroupId>,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let now = self.wall_now_seconds();
        let mismatched_episode = episode.request_id != expected_grant.request_id;
        match outcome {
            SiblingRecoveryJoinOutcome::Installed { .. } => {
                if mismatched_episode {
                    episode.request_id = expected_grant.request_id;
                    episode.grant_corroborated = expected_grant.corroborated_by_other_account;
                    episode.grant_allow_auto_install = expected_grant.allow_auto_install;
                }
                self.post_join_wake_owed = true;
                let summary = self
                    .drain_pending_session_events_without_fanout_resume()
                    .await?;
                self.pending_applied_sync_summary.merge(summary);
                self.history_recovery.clear_recovered_group(group_id);
                mark_episode_healed(&storage, episode, now)?;
                self.reconcile_rejoin_offer_changes(offers_before)?;
                self.sync_sibling_recovery_nip59_deferrals()?;
                self.mark_recovery_status_changed(group_id);
                self.record_requester_grant_audit(
                    group_id,
                    episode,
                    SiblingRecoveryStage::WelcomeInstalled,
                    None,
                    None,
                );
                Ok(true)
            }
            SiblingRecoveryJoinOutcome::PendingSettlement { .. } => Ok(false),
            SiblingRecoveryJoinOutcome::AwaitingConfirmation { welcome_id, .. } => {
                if mismatched_episode {
                    episode.request_id = expected_grant.request_id;
                    episode.grant_corroborated = expected_grant.corroborated_by_other_account;
                    episode.grant_allow_auto_install = false;
                    episode.grant_delivery_unverified = true;
                }
                episode.phase = SiblingRecoveryEpisodePhase::AwaitingConfirmation;
                episode.pending_offer_welcome_id_hex = Some(hex::encode(welcome_id.as_slice()));
                episode.updated_at = now;
                storage.put_sibling_recovery_episode(episode)?;
                self.reconcile_rejoin_offer_changes(offers_before)?;
                self.mark_recovery_status_changed(group_id);
                let reason = if !episode.grant_corroborated {
                    SiblingRecoveryReason::Uncorroborated
                } else if episode.grant_delivery_unverified {
                    SiblingRecoveryReason::HistoryCoverageGap
                } else {
                    SiblingRecoveryReason::AuthoredGroupMutation
                };
                self.record_requester_grant_audit(
                    group_id,
                    episode,
                    SiblingRecoveryStage::AwaitingConfirmation,
                    None,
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
        if !matches!(
            episode.phase,
            SiblingRecoveryEpisodePhase::AwaitingConfirmation
                | SiblingRecoveryEpisodePhase::Cancelled
        ) {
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
                self.is_sibling_recovery_rejoin_offer_live(&account, &expected)?
            } else {
                false
            };
            if !still_offered && episode.phase == SiblingRecoveryEpisodePhase::AwaitingConfirmation
            {
                let now = self.wall_now_seconds();
                self.retire_superseded_awaiting_confirmation_episode(group_id, &mut episode, now)?;
                self.sync_sibling_recovery_nip59_deferrals()?;
            }
            return Ok(());
        }
        if self.has_post_probe_own_messages(group_id, &episode)? {
            episode.grant_delivery_unverified = true;
        }
        let now = self.wall_now_seconds();
        mark_episode_healed(&storage, &mut episode, now)?;
        self.sync_sibling_recovery_nip59_deferrals()?;
        self.mark_recovery_status_changed(group_id);
        self.record_requester_grant_audit(
            group_id,
            &episode,
            SiblingRecoveryStage::WelcomeInstalled,
            None,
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
        self.abandon_episode_grant_key_package(group_id, &episode)?;
        episode.phase = terminal_failure_phase(episode.trigger_kind);
        episode.pending_offer_welcome_id_hex = None;
        episode.updated_at = self.wall_now_seconds();
        let park_auto = (episode.trigger_kind != SiblingRecoveryTriggerKind::Unrecoverable)
            .then_some(MAX_AUTOMATIC_EPISODES);
        storage.decline_sibling_recovery_episode_tx(&episode, park_auto)?;
        self.sync_sibling_recovery_nip59_deferrals()?;
        Ok(())
    }

    /// Whether optional best-effort scoped `kind 473` delta history delivery
    /// may be queued for `(group_id, requester_slot)` per `marmot#574`:
    /// requires `group_id` in `1..=256` bytes, tagged sender, local chat
    /// history readable, and requester roster entry with `bring_history == true`
    /// and a usable `history_key`.
    pub(crate) fn can_queue_sibling_recovery_delta_history(
        &self,
        exchange: &Exchange,
        group_id: &GroupId,
        requester_slot: &DeviceSlotId,
    ) -> Result<bool, AppError> {
        let len = group_id.as_slice().len();
        if len == 0 || len > 256 || !exchange.tagged {
            return Ok(false);
        }
        let Some(entry) = exchange.roster.devices.get(requester_slot) else {
            return Ok(false);
        };
        if !entry.settings.bring_history || entry.history_key.is_none() {
            return Ok(false);
        }
        match self.history_chat(group_id) {
            Ok(_) => Ok(true),
            Err(AppError::DeviceGroupRefused(_) | AppError::UnknownGroup(_)) => Ok(false),
            Err(err) => Err(err),
        }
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
                    clear_and_persist_pending_grant(&storage, &mut coord, now)?;
                } else if coordinator_in_commit_cooldown(&coord, now) {
                    clear_and_persist_pending_grant(&storage, &mut coord, now)?;
                    self.record_coordinator_audit(
                        &group_id,
                        SiblingRecoveryStage::Refused,
                        coord.last_request_id,
                        Some(SiblingRecoveryReason::CommitCooldown),
                    );
                } else if coordinator_group_commit_rate_capped(&storage, &coord.group_id_hex, now)?
                {
                    clear_and_persist_pending_grant(&storage, &mut coord, now)?;
                    self.record_coordinator_audit(
                        &group_id,
                        SiblingRecoveryStage::Refused,
                        coord.last_request_id,
                        Some(SiblingRecoveryReason::GroupCommitRateCap),
                    );
                } else {
                    let group = self.runtime.group_record(&group_id)?;
                    let req_id = coord.last_request_id;
                    if !self.invitation_allows_sibling_add(&group_id)? {
                        mark_coordinator_offer_status(&mut coord, req_id, false, true, now);
                        clear_and_persist_pending_grant(&storage, &mut coord, now)?;
                        self.record_coordinator_audit(
                            &group_id,
                            SiblingRecoveryStage::Refused,
                            coord.last_request_id,
                            Some(SiblingRecoveryReason::GroupTerminal),
                        );
                    } else if held.contains(&group_id)
                        || self.epoch_gap_open_since(&group_id, group.epoch)?.is_some()
                    {
                        mark_coordinator_offer_status(&mut coord, req_id, false, true, now);
                        clear_and_persist_pending_grant(&storage, &mut coord, now)?;
                        self.record_coordinator_audit(
                            &group_id,
                            SiblingRecoveryStage::Refused,
                            coord.last_request_id,
                            Some(SiblingRecoveryReason::LocalEpochGap),
                        );
                    } else if let (Ok(requester_slot), Ok(SiblingRecoveryMessage::Grant(grant))) = (
                        device_slot(&coord.requester_slot_hex),
                        SiblingRecoveryMessage::decode(&grant_json),
                    ) {
                        if coord.last_request_id != Some(grant.request_id)
                            || coord.last_probe_old_device_key_hash
                                != Some(grant.old_device_key_hash)
                            || coord.last_offer_coordinator_key_hash
                                != Some(grant.coordinator_key_hash)
                            || coord.last_offer_already_converged
                            || coord.last_offer_staged
                            || coord.last_offer_refused
                        {
                            clear_and_persist_pending_grant(&storage, &mut coord, now)?;
                            self.record_coordinator_audit(
                                &group_id,
                                SiblingRecoveryStage::Refused,
                                Some(grant.request_id),
                                Some(SiblingRecoveryReason::SourceMismatch),
                            );
                            continue;
                        }
                        let probe_tip = coord
                            .last_probe_epoch
                            .zip(coord.last_probe_authenticator_hash)
                            .map(
                                |(epoch, epoch_authenticator_hash)| SiblingRecoveryProbeTip {
                                    epoch: EpochId(epoch),
                                    epoch_authenticator_hash,
                                },
                            );
                        // Atomically reserve BOTH per-target cooldown AND a
                        // coordinator-minted per-group Commit rate-cap slot
                        // BEFORE publishing so a crash during publish cannot
                        // bypass either guard and requester-supplied `request_id`
                        // reuse can never alias or delete an earlier commit's slot.
                        let snapshot = CoordinatorCommitSnapshot::capture(&coord);
                        let mut reservation_id = [0u8; 32];
                        UnwrapErr(SysRng).fill_bytes(&mut reservation_id);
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
                            snapshot.restore(&mut coord);
                            clear_and_persist_pending_grant(&storage, &mut coord, now)?;
                            self.record_coordinator_audit(
                                &group_id,
                                SiblingRecoveryStage::Refused,
                                Some(grant.request_id),
                                Some(SiblingRecoveryReason::GroupCommitRateCap),
                            );
                        } else {
                            let outcome = self
                                .runtime
                                .stage_and_publish_sibling_recovery_grant(
                                    &group_id,
                                    &exchange.roster,
                                    requester_slot,
                                    probe_tip,
                                    coord.last_offer_corroborated,
                                    &grant,
                                    Some(&exchange.group_id),
                                )
                                .await;
                            match outcome {
                                Ok(SiblingRecoveryPublishOutcome::Published {
                                    commit_id,
                                    effects,
                                }) => {
                                    let now_after = self.wall_now_seconds();
                                    coord.commit_id = Some(commit_id.as_slice().to_vec());
                                    mark_coordinator_offer_status(
                                        &mut coord,
                                        Some(grant.request_id),
                                        true,
                                        false,
                                        now_after,
                                    );
                                    clear_and_persist_pending_grant(
                                        &storage, &mut coord, now_after,
                                    )?;
                                    self.record_coordinator_audit(
                                        &group_id,
                                        SiblingRecoveryStage::CommitStaged,
                                        Some(grant.request_id),
                                        None,
                                    );
                                    self.observe_drained_session_events(&effects).await?;
                                    self.device_group_work_changed = true;
                                }
                                Ok(SiblingRecoveryPublishOutcome::RolledBackUnexposed {
                                    effects,
                                }) => {
                                    clear_pending_grant(&mut coord);
                                    snapshot.compensate(
                                        &storage,
                                        &mut coord,
                                        &reservation_id,
                                        self.wall_now_seconds(),
                                    )?;
                                    self.record_coordinator_audit(
                                        &group_id,
                                        SiblingRecoveryStage::Failed,
                                        Some(grant.request_id),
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
                                    let now_after = self.wall_now_seconds();
                                    coord.commit_id = Some(commit_id.as_slice().to_vec());
                                    mark_coordinator_offer_status(
                                        &mut coord,
                                        Some(grant.request_id),
                                        true,
                                        false,
                                        now_after,
                                    );
                                    clear_and_persist_pending_grant(
                                        &storage, &mut coord, now_after,
                                    )?;
                                    self.device_group_work_changed = true;
                                    self.record_coordinator_audit(
                                        &group_id,
                                        SiblingRecoveryStage::Failed,
                                        Some(grant.request_id),
                                        Some(SiblingRecoveryReason::PublishFailed),
                                    );
                                    if let Some(effects) = effects {
                                        self.observe_drained_session_events(&effects).await?;
                                    }
                                }
                                Ok(SiblingRecoveryPublishOutcome::AlreadyConverged) => {
                                    let now_after = self.wall_now_seconds();
                                    mark_coordinator_offer_status(
                                        &mut coord,
                                        Some(grant.request_id),
                                        false,
                                        true,
                                        now_after,
                                    );
                                    clear_pending_grant(&mut coord);
                                    snapshot.compensate(
                                        &storage,
                                        &mut coord,
                                        &reservation_id,
                                        now_after,
                                    )?;
                                    self.record_coordinator_audit(
                                        &group_id,
                                        SiblingRecoveryStage::AlreadyConverged,
                                        Some(grant.request_id),
                                        None,
                                    );
                                }
                                Ok(SiblingRecoveryPublishOutcome::CorroborationLost) => {
                                    let now_after = self.wall_now_seconds();
                                    mark_coordinator_offer_status(
                                        &mut coord,
                                        Some(grant.request_id),
                                        false,
                                        true,
                                        now_after,
                                    );
                                    clear_pending_grant(&mut coord);
                                    snapshot.compensate(
                                        &storage,
                                        &mut coord,
                                        &reservation_id,
                                        now_after,
                                    )?;
                                    self.record_coordinator_audit(
                                        &group_id,
                                        SiblingRecoveryStage::Refused,
                                        Some(grant.request_id),
                                        Some(SiblingRecoveryReason::CorroborationLost),
                                    );
                                }
                                Ok(SiblingRecoveryPublishOutcome::Undeliverable) => {
                                    let now_after = self.wall_now_seconds();
                                    mark_coordinator_offer_status(
                                        &mut coord,
                                        Some(grant.request_id),
                                        false,
                                        true,
                                        now_after,
                                    );
                                    clear_pending_grant(&mut coord);
                                    snapshot.compensate(
                                        &storage,
                                        &mut coord,
                                        &reservation_id,
                                        now_after,
                                    )?;
                                    self.record_coordinator_audit(
                                        &group_id,
                                        SiblingRecoveryStage::Failed,
                                        Some(grant.request_id),
                                        Some(SiblingRecoveryReason::Undeliverable),
                                    );
                                }
                                Ok(SiblingRecoveryPublishOutcome::Ineligible(reason)) => {
                                    let now_after = self.wall_now_seconds();
                                    mark_coordinator_offer_status(
                                        &mut coord,
                                        Some(grant.request_id),
                                        false,
                                        true,
                                        now_after,
                                    );
                                    clear_pending_grant(&mut coord);
                                    snapshot.compensate(
                                        &storage,
                                        &mut coord,
                                        &reservation_id,
                                        now_after,
                                    )?;
                                    self.record_coordinator_audit(
                                        &group_id,
                                        SiblingRecoveryStage::Refused,
                                        Some(grant.request_id),
                                        Some(map_ineligible_reason_to_audit(reason)),
                                    );
                                }
                                Err(error) => {
                                    let now_after = self.wall_now_seconds();
                                    let retryable = matches!(
                                        error,
                                        marmot_session::AccountError::RatchetTreeBlobUploadFailed
                                    );
                                    if !retryable {
                                        mark_coordinator_offer_status(
                                            &mut coord,
                                            Some(grant.request_id),
                                            false,
                                            true,
                                            now_after,
                                        );
                                        clear_pending_grant(&mut coord);
                                    }
                                    snapshot.compensate(
                                        &storage,
                                        &mut coord,
                                        &reservation_id,
                                        now_after,
                                    )?;
                                    let reason = if retryable {
                                        SiblingRecoveryReason::RatchetTreeUploadFailed
                                    } else {
                                        SiblingRecoveryReason::PublishFailed
                                    };
                                    self.record_coordinator_audit(
                                        &group_id,
                                        SiblingRecoveryStage::Failed,
                                        Some(grant.request_id),
                                        Some(reason),
                                    );
                                }
                            }
                        }
                    } else {
                        clear_and_persist_pending_grant(&storage, &mut coord, now)?;
                    }
                }
            }

            // 2. Reconcile `commit_id` independently of `delta_history_queued`
            //    so post-confirmation terminal branch invalidation ALWAYS
            //    clears coordinator cooldown (`marmot#574`), while still
            //    queuing optional scoped delta `KIND_HISTORY_DELIVERY` once on
            //    first confirmation.
            if let Some(status) =
                self.reconcile_coordinator_commit_status(&storage, &mut coord, now)?
                && status == SiblingRecoveryCommitStatus::Confirmed
                && !coord.delta_history_queued
            {
                let queued = match device_slot(&coord.requester_slot_hex) {
                    Ok(slot) => {
                        self.can_queue_sibling_recovery_delta_history(exchange, &group_id, &slot)?
                    }
                    Err(_) => false,
                };
                if queued {
                    let from_epoch = coord.last_probe_epoch.unwrap_or(0).saturating_sub(1);
                    let from_timestamp = 0;
                    storage.owe_delta_history_delivery(
                        &coord.group_id_hex,
                        &coord.requester_slot_hex,
                        self.wall_now_seconds(),
                        from_epoch,
                        from_timestamp,
                    )?;
                    self.note_history_dispatch_changed();
                    self.device_group_work_changed = true;
                }
                coord.commit_rate_cap_reservation_id = None;
                coord.delta_history_queued = true;
                coord.updated_at = self.wall_now_seconds();
                storage.put_sibling_recovery_coordinator_state(&coord)?;
                self.record_coordinator_audit(
                    &group_id,
                    SiblingRecoveryStage::CommitConfirmed,
                    coord.last_request_id,
                    None,
                );
                if queued {
                    self.record_coordinator_audit(
                        &group_id,
                        SiblingRecoveryStage::DeltaHistoryQueued,
                        coord.last_request_id,
                        None,
                    );
                }
            }
        }

        // 3. Deliver every confirmed owed `RecoveryWelcome` pinned to the
        //    device group.
        self.send_owed_sibling_recovery_welcomes(exchange).await
    }

    /// Reconcile a coordinator's tracked `commit_id` against live durable MLS
    /// commit status independently of `delta_history_queued`, waiving cooldown
    /// on `TerminallyInvalidated` (even after confirmation!) and compensating
    /// rate-cap reservations on `RolledBackUnexposed`.
    fn reconcile_coordinator_commit_status(
        &self,
        storage: &storage_sqlite::SqliteAppStorage,
        coord: &mut SiblingRecoveryCoordinatorRecord,
        now: u64,
    ) -> Result<Option<SiblingRecoveryCommitStatus>, AppError> {
        let Some(commit_bytes) = coord.commit_id.clone() else {
            return Ok(None);
        };
        let commit_id = MessageId::new(commit_bytes);
        let status = self.runtime.sibling_recovery_commit_status(&commit_id)?;
        match status {
            SiblingRecoveryCommitStatus::RolledBackUnexposed => {
                let reservation_id = coord.commit_rate_cap_reservation_id.take();
                coord.commit_id = None;
                coord.commit_started_at = None;
                coord.delta_history_queued = false;
                coord.updated_at = now;
                storage.compensate_sibling_recovery_commit_tx(coord, reservation_id.as_ref())?;
            }
            SiblingRecoveryCommitStatus::TerminallyInvalidated => {
                coord.commit_id = None;
                coord.commit_started_at = None;
                coord.commit_rate_cap_reservation_id = None;
                coord.delta_history_queued = false;
                coord.updated_at = now;
                storage.put_sibling_recovery_coordinator_state(coord)?;
            }
            SiblingRecoveryCommitStatus::Confirmed => {
                if coord.delta_history_queued && !coordinator_in_commit_cooldown(coord, now) {
                    coord.commit_id = None;
                    coord.updated_at = now;
                    storage.put_sibling_recovery_coordinator_state(coord)?;
                }
            }
            SiblingRecoveryCommitStatus::Pending | SiblingRecoveryCommitStatus::Deferred => {}
        }
        Ok(Some(status))
    }

    async fn send_owed_sibling_recovery_welcomes(
        &mut self,
        exchange: &Exchange,
    ) -> Result<(), AppError> {
        let now = Timestamp(self.wall_now_seconds());
        let owed_list = self.runtime.owed_sibling_recovery_welcomes(now)?;
        self.wake_custody_for_ended_blobs();
        for owed in owed_list {
            if let Some(carrier) = owed.carrier.as_deref()
                && (self.sibling_recovery_welcome_carriers.contains(carrier)
                    || !self
                        .runtime
                        .sibling_recovery_welcome_send_failed(&owed.id, carrier)?)
            {
                continue;
            }
            let Ok(content_str) = std::str::from_utf8(&owed.content) else {
                continue;
            };
            let Ok(SiblingRecoveryMessage::RecoveryWelcome(rw)) =
                SiblingRecoveryMessage::decode(content_str)
            else {
                continue;
            };
            if !exchange.is_sibling(&rw.to) || !exchange.link_made(&rw.to) {
                continue;
            }

            // Crash-recovery safeguard: if a `RecoverMembers` commit confirmed
            // before `coord.commit_id` could be written to SQLite, this owed
            // `RecoveryWelcome` proves confirmation for `rw.request_id` — queue
            // the scoped delta history once now if history preconditions hold.
            let storage = self.app.account_storage(&self.state.label)?.app_storage();
            let group_id_hex = hex::encode(rw.group_id.as_slice());
            let to_slot_hex = hex::encode(rw.to);
            if let Some(mut coord) =
                storage.sibling_recovery_coordinator_state(&group_id_hex, &to_slot_hex)?
                && coord.last_request_id == Some(rw.request_id)
                && !coord.delta_history_queued
            {
                if self.can_queue_sibling_recovery_delta_history(exchange, &rw.group_id, &rw.to)? {
                    let from_epoch = coord.last_probe_epoch.unwrap_or(0).saturating_sub(1);
                    storage.owe_delta_history_delivery(
                        &group_id_hex,
                        &to_slot_hex,
                        self.wall_now_seconds(),
                        from_epoch,
                        0,
                    )?;
                    self.note_history_dispatch_changed();
                    self.device_group_work_changed = true;
                }
                coord.commit_rate_cap_reservation_id = None;
                coord.delta_history_queued = true;
                coord.updated_at = self.wall_now_seconds();
                storage.put_sibling_recovery_coordinator_state(&coord)?;
            }

            // Sending the ones before it took a while, and its ratchet tree's
            // period starts now.
            let now = Timestamp(self.wall_now_seconds());
            let Some(owed) = self.runtime.owed_sibling_delivery(&owed.id, now)? else {
                continue;
            };
            let Ok(content) = String::from_utf8(owed.content.clone()) else {
                continue;
            };
            let mut event = self.device_group_event(KIND_SIBLING_RECOVERY, content)?;
            if let Some((reserved, created_at)) =
                storage.sibling_welcome_carrier_reservation(owed.id.as_slice())?
            {
                event = cgka_traits::MarmotAppEvent::new(
                    event.pubkey,
                    created_at,
                    event.kind,
                    event.tags,
                    event.content,
                );
                if hex::decode(&event.id)?.as_slice() != reserved.as_slice() {
                    return Err(cgka_traits::StorageError::Backend(
                        "reserved sibling recovery Welcome carrier differs".into(),
                    )
                    .into());
                }
            }
            let carrier = hex::decode(&event.id)?;
            if !self.runtime.reserve_sibling_recovery_welcome_carrier(
                &owed,
                &exchange.group_id,
                &rw.to,
                &carrier,
                event.created_at,
            )? {
                continue;
            }
            self.note_ratchet_tree_custody_changed();
            self.sibling_recovery_welcome_carriers
                .insert(carrier.clone());

            let result = self
                .send_device_group_event_at(&exchange.group_id, event, Some(exchange.pin))
                .await;
            if matches!(result, Ok(true)) {
                self.record_coordinator_audit(
                    &rw.group_id,
                    SiblingRecoveryStage::WelcomeSent,
                    Some(rw.request_id),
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
        let Some(super::private_key_packages::DeviceGroupEffectCarriers { published, failed }) =
            self.device_group_effect_carriers(effects)
        else {
            return Ok(());
        };
        for c in published.iter().chain(&failed) {
            self.sibling_recovery_welcome_carriers.remove(c);
        }
        let refs: Vec<&[u8]> = published.iter().chain(&failed).map(Vec::as_slice).collect();
        let carried = self
            .runtime
            .carried_sibling_recovery_welcomes_for_carriers(&refs)?;
        for (id, c) in carried {
            if published.contains(&c) {
                if let Some(observation) = effects
                    .published_app_messages
                    .iter()
                    .find(|message| hex::decode(&message.app_event_id).ok().as_deref() == Some(&c))
                    .and_then(|message| message.publication_observation)
                {
                    self.app_storage()?.record_sibling_welcome_publication(
                        id.as_slice(),
                        &c,
                        observation,
                    )?;
                }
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
            coordinator_key_hash: [slot_byte; 32],
            epoch,
            epoch_authenticator_hash: [slot_byte; 32],
            corroborated_by_other_account: corroborated,
            offer_expires_at: 1_700_000_600,
        }
    }

    #[test]
    fn candidate_ranking_prefers_corroborated_then_highest_epoch_then_lowest_slot() {
        let now = 1_700_000_100;
        let low_corroborated = candidate(0x05, 4, true);
        let high_uncorroborated = candidate(0x01, 99, false);
        assert_eq!(
            best_candidate(
                &[high_uncorroborated.clone(), low_corroborated.clone()],
                now
            ),
            Some(&low_corroborated)
        );

        let higher_epoch = candidate(0x09, 7, true);
        assert_eq!(
            best_candidate(&[low_corroborated.clone(), higher_epoch.clone()], now),
            Some(&higher_epoch)
        );

        let lower_slot_same_epoch = candidate(0x02, 7, true);
        assert_eq!(
            best_candidate(&[higher_epoch, lower_slot_same_epoch.clone()], now),
            Some(&lower_slot_same_epoch)
        );
    }

    #[test]
    fn candidate_ranking_filters_expired_higher_ranked_offers() {
        let now = 1_700_000_500;
        let mut expired_corroborated = candidate(0x01, 10, true);
        expired_corroborated.offer_expires_at = now;
        let mut valid_uncorroborated = candidate(0x02, 6, false);
        valid_uncorroborated.offer_expires_at = now + 60;

        assert_eq!(
            best_candidate(
                &[expired_corroborated.clone(), valid_uncorroborated.clone()],
                now,
            ),
            Some(&valid_uncorroborated),
            "expired higher-ranked candidate must be ignored in favor of a valid alternative"
        );
        assert_eq!(
            best_candidate(&[expired_corroborated], now),
            None,
            "all-expired candidate list must yield None"
        );
    }
}

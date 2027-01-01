//! Durable app-side state for trusted device-group sibling chat healing
//! (`kind 479`, `marmot-protocol/mdk#5252`, migrations 0273, 0274, and 0277):
//!
//! - `sibling_recovery_episodes`: per-chat requester episode, settle buffer,
//!   durable single-use self-signed Grant (preventing duplicate grants across
//!   crash/restart), durable attempt counter (preventing budget rearm), and
//!   local probe-baseline own message ids for post-probe same-epoch tracking.
//! - `sibling_recovery_auto_state`: Phase 2 per-chat durable `NeedsDeepRepair`
//!   jitter schedule (`next_due_at`), A21 finite automatic episode budget
//!   keyed to `(stalled_epoch, local_state_token)`, and terminal park reason
//!   (surviving restart without rearming).
//! - `sibling_recovery_coordinator_state`: per-`(chat, requester_slot)` durable
//!   600 s Commit cooldown, probed state & offer snapshot (`#574`), pending
//!   Grant staging queue, and post-confirm delta `KIND_HISTORY_DELIVERY`
//!   handoff flag.
//! - `sibling_recovery_group_commits`: Phase 2 per-chat rolling-window
//!   coordinator Commit log enforcing a durable per-group Commit rate cap
//!   across all requesters and across coordinator restarts.
//! - `sibling_recovery_welcomes_stashed`: bounded stash for admitted `kind 479`
//!   `RecoveryWelcome` deliveries awaiting join/Blossom fetch (isolated from
//!   `kind 461`'s `sibling_welcomes_received`).

use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, i64_to_u64, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult};
use rusqlite::params;
use serde::{Deserialize, Serialize};

/// Maximum number of stashed `kind 479` `RecoveryWelcome` deliveries retained
/// per account; oldest rows are evicted first.
pub const MAX_STASHED_SIBLING_RECOVERY_WELCOMES: usize = 32;

/// What initiated a requester-side sibling recovery episode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingRecoveryTriggerKind {
    Manual,
    Unrecoverable,
    Automatic,
}

impl SiblingRecoveryTriggerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Unrecoverable => "unrecoverable",
            Self::Automatic => "automatic",
        }
    }

    fn parse(s: &str) -> StorageResult<Self> {
        match s {
            "manual" => Ok(Self::Manual),
            "unrecoverable" => Ok(Self::Unrecoverable),
            "automatic" => Ok(Self::Automatic),
            other => Err(StorageError::Backend(format!(
                "invalid sibling recovery trigger: {other}"
            ))),
        }
    }
}

/// Why Phase 2 automatic sibling recovery parked for a stalled
/// `(group_id, stalled_epoch, local_state_token)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingRecoveryAutoParkedReason {
    Exhausted,
    AlreadyConverged,
    RequiresAdminResync,
}

impl SiblingRecoveryAutoParkedReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exhausted => "exhausted",
            Self::AlreadyConverged => "already_converged",
            Self::RequiresAdminResync => "requires_admin_resync",
        }
    }

    fn parse(s: &str) -> StorageResult<Self> {
        match s {
            "exhausted" => Ok(Self::Exhausted),
            "already_converged" => Ok(Self::AlreadyConverged),
            "requires_admin_resync" => Ok(Self::RequiresAdminResync),
            other => Err(StorageError::Backend(format!(
                "invalid sibling recovery auto parked reason: {other}"
            ))),
        }
    }
}

/// Durable Phase 2 automatic `NeedsDeepRepair` jitter schedule and A21 finite
/// episode budget anchored to `(group_id_hex, stalled_epoch, local_state_token)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryAutoStateRecord {
    pub group_id_hex: String,
    pub stalled_epoch: u64,
    pub local_state_token: [u8; 32],
    pub gap_revision: u64,
    pub attempts_used: u32,
    pub next_due_at: Option<u64>,
    pub active_request_id: Option<[u8; 32]>,
    pub parked_reason: Option<SiblingRecoveryAutoParkedReason>,
    pub updated_at: u64,
}

/// Durable phase of a requester-side sibling recovery episode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiblingRecoveryEpisodePhase {
    Probing,
    AwaitingGrantConfirmation,
    Granted,
    AwaitingConfirmation,
    Healed,
    AlreadyConverged,
    RequiresAdminResync,
    NoHealthySibling,
    FallbackNip59,
    Cancelled,
    Failed,
}

impl SiblingRecoveryEpisodePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Probing => "probing",
            Self::AwaitingGrantConfirmation => "awaiting_grant_confirmation",
            Self::Granted => "granted",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Healed => "healed",
            Self::AlreadyConverged => "already_converged",
            Self::RequiresAdminResync => "requires_admin_resync",
            Self::NoHealthySibling => "no_healthy_sibling",
            Self::FallbackNip59 => "fallback_nip59",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }

    fn parse(s: &str) -> StorageResult<Self> {
        match s {
            "probing" => Ok(Self::Probing),
            "awaiting_grant_confirmation" => Ok(Self::AwaitingGrantConfirmation),
            "granted" => Ok(Self::Granted),
            "awaiting_confirmation" => Ok(Self::AwaitingConfirmation),
            "healed" => Ok(Self::Healed),
            "already_converged" => Ok(Self::AlreadyConverged),
            "requires_admin_resync" => Ok(Self::RequiresAdminResync),
            "no_healthy_sibling" => Ok(Self::NoHealthySibling),
            "fallback_nip59" => Ok(Self::FallbackNip59),
            "cancelled" => Ok(Self::Cancelled),
            "failed" => Ok(Self::Failed),
            other => Err(StorageError::Backend(format!(
                "invalid sibling recovery phase: {other}"
            ))),
        }
    }
}

/// Own sent application message checked during a sibling recovery probe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiblingRecoveryOwnMessage {
    pub message_id_hex: String,
    pub source_epoch: u64,
    pub created_at: u64,
}

/// Durable requester episode record for one chat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryEpisodeRecord {
    pub group_id_hex: String,
    pub request_id: [u8; 32],
    pub trigger_kind: SiblingRecoveryTriggerKind,
    pub phase: SiblingRecoveryEpisodePhase,
    pub started_at: u64,
    pub expires_at: u64,
    pub settle_deadline_ms: Option<u64>,
    pub local_epoch: u64,
    pub local_state_token: [u8; 32],
    pub old_device_key_hash: [u8; 32],
    pub probe_sent_own_message_ids_json: String,
    pub probe_baseline_intact: bool,
    pub probe_own_send_count: u64,
    pub probe_has_local_changes: bool,
    pub unrecoverable: bool,
    pub attempts_used: u32,
    pub pending_grant_candidate_json: Option<String>,
    pub grant_coordinator_slot: Option<[u8; 32]>,
    pub grant_coordinator_key_hash: Option<[u8; 32]>,
    pub grant_kp_ref: Option<Vec<u8>>,
    pub grant_expires_at: Option<u64>,
    pub grant_corroborated: bool,
    pub grant_allow_auto_install: bool,
    pub grant_delivery_unverified: bool,
    pub grant_sent: bool,
    pub grant_payload_json: Option<String>,
    pub pending_offer_welcome_id_hex: Option<String>,
    pub candidates_json: String,
    pub seen_already_converged: bool,
    pub seen_requires_admin: bool,
    pub updated_at: u64,
}

/// Durable coordinator state per `(group_id_hex, requester_slot_hex)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingRecoveryCoordinatorRecord {
    pub group_id_hex: String,
    pub requester_slot_hex: String,
    pub last_request_id: Option<[u8; 32]>,
    pub last_probe_epoch: Option<u64>,
    pub last_probe_authenticator_hash: Option<[u8; 32]>,
    pub last_probe_old_device_key_hash: Option<[u8; 32]>,
    pub last_offer_coordinator_key_hash: Option<[u8; 32]>,
    pub last_offer_already_converged: bool,
    pub last_offer_corroborated: bool,
    pub last_offer_staged: bool,
    pub last_offer_refused: bool,
    pub commit_started_at: Option<u64>,
    pub commit_id: Option<Vec<u8>>,
    pub commit_rate_cap_reservation_id: Option<[u8; 32]>,
    pub delta_history_queued: bool,
    pub pending_grant_json: Option<String>,
    pub pending_grant_expires_at: Option<u64>,
    pub active_offers_json: String,
    pub updated_at: u64,
}

/// Admitted `kind 479` `RecoveryWelcome` stashed for maintenance join/Blossom
/// fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StashedSiblingRecoveryWelcome {
    pub message_id_hex: String,
    pub group_id_hex: String,
    pub request_id: [u8; 32],
    pub sender_slot_hex: String,
    pub content_json: String,
    pub created_at: u64,
    pub received_at: u64,
}

const EPISODE_COLUMNS: &str = "group_id_hex, request_id, trigger_kind, phase, started_at, \
    expires_at, settle_deadline_ms, local_epoch, local_state_token, old_device_key_hash, \
    probe_sent_own_message_ids_json, probe_baseline_intact, probe_own_send_count, \
    probe_has_local_changes, unrecoverable, attempts_used, pending_grant_candidate_json, \
    grant_coordinator_slot, grant_coordinator_key_hash, grant_kp_ref, grant_expires_at, \
    grant_corroborated, grant_allow_auto_install, grant_delivery_unverified, grant_sent, \
    grant_payload_json, pending_offer_welcome_id_hex, candidates_json, seen_already_converged, \
    seen_requires_admin, updated_at";

const AUTO_STATE_COLUMNS: &str = "group_id_hex, stalled_epoch, local_state_token, \
    gap_revision, attempts_used, next_due_at, active_request_id, parked_reason, updated_at";

const COORDINATOR_COLUMNS: &str = "group_id_hex, requester_slot_hex, last_request_id, \
    last_probe_epoch, last_probe_authenticator_hash, last_probe_old_device_key_hash, \
    last_offer_coordinator_key_hash, last_offer_already_converged, last_offer_corroborated, \
    last_offer_staged, last_offer_refused, commit_started_at, commit_id, \
    commit_rate_cap_reservation_id, delta_history_queued, pending_grant_json, \
    pending_grant_expires_at, active_offers_json, updated_at";

const STASHED_COLUMNS: &str = "message_id_hex, group_id_hex, request_id, sender_slot_hex, \
    content_json, created_at, received_at";

fn blob_32(bytes: Vec<u8>, field: &str) -> StorageResult<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| StorageError::Backend(format!("sibling recovery {field} is not 32 bytes")))
}

fn decode_episode_row(row: &rusqlite::Row<'_>) -> StorageResult<SiblingRecoveryEpisodeRecord> {
    let request_id = blob_32(row.get::<_, Vec<u8>>(1).storage()?, "request_id")?;
    let trigger_str: String = row.get(2).storage()?;
    let phase_str: String = row.get(3).storage()?;
    let local_state_token = blob_32(row.get::<_, Vec<u8>>(8).storage()?, "local_state_token")?;
    let old_device_key_hash = blob_32(row.get::<_, Vec<u8>>(9).storage()?, "old_device_key_hash")?;
    let attempts_u64 = i64_to_u64(row.get::<_, i64>(15).storage()?)?;
    let grant_coordinator_slot = row
        .get::<_, Option<Vec<u8>>>(17)
        .storage()?
        .map(|b| blob_32(b, "grant_coordinator_slot"))
        .transpose()?;
    let grant_coordinator_key_hash = row
        .get::<_, Option<Vec<u8>>>(18)
        .storage()?
        .map(|b| blob_32(b, "grant_coordinator_key_hash"))
        .transpose()?;
    Ok(SiblingRecoveryEpisodeRecord {
        group_id_hex: row.get(0).storage()?,
        request_id,
        trigger_kind: SiblingRecoveryTriggerKind::parse(&trigger_str)?,
        phase: SiblingRecoveryEpisodePhase::parse(&phase_str)?,
        started_at: i64_to_u64(row.get::<_, i64>(4).storage()?)?,
        expires_at: i64_to_u64(row.get::<_, i64>(5).storage()?)?,
        settle_deadline_ms: row
            .get::<_, Option<i64>>(6)
            .storage()?
            .map(i64_to_u64)
            .transpose()?,
        local_epoch: i64_to_u64(row.get::<_, i64>(7).storage()?)?,
        local_state_token,
        old_device_key_hash,
        probe_sent_own_message_ids_json: row.get(10).storage()?,
        probe_baseline_intact: row.get::<_, i64>(11).storage()? != 0,
        probe_own_send_count: i64_to_u64(row.get::<_, i64>(12).storage()?)?,
        probe_has_local_changes: row.get::<_, i64>(13).storage()? != 0,
        unrecoverable: row.get::<_, i64>(14).storage()? != 0,
        attempts_used: u32::try_from(attempts_u64).unwrap_or(u32::MAX),
        pending_grant_candidate_json: row.get(16).storage()?,
        grant_coordinator_slot,
        grant_coordinator_key_hash,
        grant_kp_ref: row.get(19).storage()?,
        grant_expires_at: row
            .get::<_, Option<i64>>(20)
            .storage()?
            .map(i64_to_u64)
            .transpose()?,
        grant_corroborated: row.get::<_, i64>(21).storage()? != 0,
        grant_allow_auto_install: row.get::<_, i64>(22).storage()? != 0,
        grant_delivery_unverified: row.get::<_, i64>(23).storage()? != 0,
        grant_sent: row.get::<_, i64>(24).storage()? != 0,
        grant_payload_json: row.get(25).storage()?,
        pending_offer_welcome_id_hex: row.get(26).storage()?,
        candidates_json: row.get(27).storage()?,
        seen_already_converged: row.get::<_, i64>(28).storage()? != 0,
        seen_requires_admin: row.get::<_, i64>(29).storage()? != 0,
        updated_at: i64_to_u64(row.get::<_, i64>(30).storage()?)?,
    })
}

fn decode_auto_state_row(row: &rusqlite::Row<'_>) -> StorageResult<SiblingRecoveryAutoStateRecord> {
    let local_state_token = blob_32(row.get::<_, Vec<u8>>(2).storage()?, "local_state_token")?;
    let attempts_u64 = i64_to_u64(row.get::<_, i64>(4).storage()?)?;
    let active_request_id = row
        .get::<_, Option<Vec<u8>>>(6)
        .storage()?
        .map(|b| blob_32(b, "active_request_id"))
        .transpose()?;
    let parked_reason = row
        .get::<_, Option<String>>(7)
        .storage()?
        .as_deref()
        .map(SiblingRecoveryAutoParkedReason::parse)
        .transpose()?;
    Ok(SiblingRecoveryAutoStateRecord {
        group_id_hex: row.get(0).storage()?,
        stalled_epoch: i64_to_u64(row.get::<_, i64>(1).storage()?)?,
        local_state_token,
        gap_revision: i64_to_u64(row.get::<_, i64>(3).storage()?)?,
        attempts_used: u32::try_from(attempts_u64).unwrap_or(u32::MAX),
        next_due_at: row
            .get::<_, Option<i64>>(5)
            .storage()?
            .map(i64_to_u64)
            .transpose()?,
        active_request_id,
        parked_reason,
        updated_at: i64_to_u64(row.get::<_, i64>(8).storage()?)?,
    })
}

fn decode_coordinator_row(
    row: &rusqlite::Row<'_>,
) -> StorageResult<SiblingRecoveryCoordinatorRecord> {
    let last_request_id = row
        .get::<_, Option<Vec<u8>>>(2)
        .storage()?
        .map(|b| blob_32(b, "last_request_id"))
        .transpose()?;
    let last_probe_authenticator_hash = row
        .get::<_, Option<Vec<u8>>>(4)
        .storage()?
        .map(|b| blob_32(b, "last_probe_authenticator_hash"))
        .transpose()?;
    let last_probe_old_device_key_hash = row
        .get::<_, Option<Vec<u8>>>(5)
        .storage()?
        .map(|b| blob_32(b, "last_probe_old_device_key_hash"))
        .transpose()?;
    let last_offer_coordinator_key_hash = row
        .get::<_, Option<Vec<u8>>>(6)
        .storage()?
        .map(|b| blob_32(b, "last_offer_coordinator_key_hash"))
        .transpose()?;
    let commit_rate_cap_reservation_id = row
        .get::<_, Option<Vec<u8>>>(13)
        .storage()?
        .map(|b| blob_32(b, "commit_rate_cap_reservation_id"))
        .transpose()?;
    Ok(SiblingRecoveryCoordinatorRecord {
        group_id_hex: row.get(0).storage()?,
        requester_slot_hex: row.get(1).storage()?,
        last_request_id,
        last_probe_epoch: row
            .get::<_, Option<i64>>(3)
            .storage()?
            .map(i64_to_u64)
            .transpose()?,
        last_probe_authenticator_hash,
        last_probe_old_device_key_hash,
        last_offer_coordinator_key_hash,
        last_offer_already_converged: row.get::<_, i64>(7).storage()? != 0,
        last_offer_corroborated: row.get::<_, i64>(8).storage()? != 0,
        last_offer_staged: row.get::<_, i64>(9).storage()? != 0,
        last_offer_refused: row.get::<_, i64>(10).storage()? != 0,
        commit_started_at: row
            .get::<_, Option<i64>>(11)
            .storage()?
            .map(i64_to_u64)
            .transpose()?,
        commit_id: row.get(12).storage()?,
        commit_rate_cap_reservation_id,
        delta_history_queued: row.get::<_, i64>(14).storage()? != 0,
        pending_grant_json: row.get(15).storage()?,
        pending_grant_expires_at: row
            .get::<_, Option<i64>>(16)
            .storage()?
            .map(i64_to_u64)
            .transpose()?,
        active_offers_json: row.get(17).storage()?,
        updated_at: i64_to_u64(row.get::<_, i64>(18).storage()?)?,
    })
}

fn decode_stashed_row(row: &rusqlite::Row<'_>) -> StorageResult<StashedSiblingRecoveryWelcome> {
    let request_id = blob_32(row.get::<_, Vec<u8>>(2).storage()?, "request_id")?;
    Ok(StashedSiblingRecoveryWelcome {
        message_id_hex: row.get(0).storage()?,
        group_id_hex: row.get(1).storage()?,
        request_id,
        sender_slot_hex: row.get(3).storage()?,
        content_json: row.get(4).storage()?,
        created_at: i64_to_u64(row.get::<_, i64>(5).storage()?)?,
        received_at: i64_to_u64(row.get::<_, i64>(6).storage()?)?,
    })
}

fn put_sibling_recovery_episode_conn(
    conn: &rusqlite::Connection,
    record: &SiblingRecoveryEpisodeRecord,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(&record.group_id_hex);
    conn.execute_cached(
        &format!(
            "INSERT INTO sibling_recovery_episodes ({EPISODE_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                     ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27,
                     ?28, ?29, ?30, ?31)
             ON CONFLICT(group_id_hex) DO UPDATE SET
                 request_id = excluded.request_id,
                 trigger_kind = excluded.trigger_kind,
                 phase = excluded.phase,
                 started_at = excluded.started_at,
                 expires_at = excluded.expires_at,
                 settle_deadline_ms = excluded.settle_deadline_ms,
                 local_epoch = excluded.local_epoch,
                 local_state_token = excluded.local_state_token,
                 old_device_key_hash = excluded.old_device_key_hash,
                 probe_sent_own_message_ids_json = excluded.probe_sent_own_message_ids_json,
                 probe_baseline_intact = excluded.probe_baseline_intact,
                 probe_own_send_count = excluded.probe_own_send_count,
                 probe_has_local_changes = excluded.probe_has_local_changes,
                 unrecoverable = excluded.unrecoverable,
                 attempts_used = excluded.attempts_used,
                 pending_grant_candidate_json = excluded.pending_grant_candidate_json,
                 grant_coordinator_slot = excluded.grant_coordinator_slot,
                 grant_coordinator_key_hash = excluded.grant_coordinator_key_hash,
                 grant_kp_ref = excluded.grant_kp_ref,
                 grant_expires_at = excluded.grant_expires_at,
                 grant_corroborated = excluded.grant_corroborated,
                 grant_allow_auto_install = excluded.grant_allow_auto_install,
                 grant_delivery_unverified = excluded.grant_delivery_unverified,
                 grant_sent = excluded.grant_sent,
                 grant_payload_json = excluded.grant_payload_json,
                 pending_offer_welcome_id_hex = excluded.pending_offer_welcome_id_hex,
                 candidates_json = excluded.candidates_json,
                 seen_already_converged = excluded.seen_already_converged,
                 seen_requires_admin = excluded.seen_requires_admin,
                 updated_at = excluded.updated_at"
        ),
        params![
            group_id_hex.as_ref(),
            record.request_id.as_slice(),
            record.trigger_kind.as_str(),
            record.phase.as_str(),
            u64_to_i64(record.started_at)?,
            u64_to_i64(record.expires_at)?,
            record.settle_deadline_ms.map(u64_to_i64).transpose()?,
            u64_to_i64(record.local_epoch)?,
            record.local_state_token.as_slice(),
            record.old_device_key_hash.as_slice(),
            record.probe_sent_own_message_ids_json,
            i64::from(record.probe_baseline_intact),
            u64_to_i64(record.probe_own_send_count)?,
            i64::from(record.probe_has_local_changes),
            i64::from(record.unrecoverable),
            i64::from(record.attempts_used),
            record.pending_grant_candidate_json.as_deref(),
            record
                .grant_coordinator_slot
                .as_ref()
                .map(|slot| slot.as_slice()),
            record
                .grant_coordinator_key_hash
                .as_ref()
                .map(|h| h.as_slice()),
            record.grant_kp_ref.as_deref(),
            record.grant_expires_at.map(u64_to_i64).transpose()?,
            i64::from(record.grant_corroborated),
            i64::from(record.grant_allow_auto_install),
            i64::from(record.grant_delivery_unverified),
            i64::from(record.grant_sent),
            record.grant_payload_json.as_deref(),
            record.pending_offer_welcome_id_hex.as_deref(),
            record.candidates_json,
            i64::from(record.seen_already_converged),
            i64::from(record.seen_requires_admin),
            u64_to_i64(record.updated_at)?,
        ],
    )
    .storage()?;
    Ok(())
}

fn read_sibling_recovery_auto_state_conn(
    conn: &rusqlite::Connection,
    group_id_hex: &str,
) -> StorageResult<Option<SiblingRecoveryAutoStateRecord>> {
    let group_id_hex = canonical_group_id_hex(group_id_hex);
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {AUTO_STATE_COLUMNS} FROM sibling_recovery_auto_state
             WHERE group_id_hex = ?1"
        ))
        .storage()?;
    let mut rows = stmt.query(params![group_id_hex.as_ref()]).storage()?;
    match rows.next().storage()? {
        Some(row) => Ok(Some(decode_auto_state_row(row)?)),
        None => Ok(None),
    }
}

fn put_sibling_recovery_auto_state_conn(
    conn: &rusqlite::Connection,
    record: &SiblingRecoveryAutoStateRecord,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(&record.group_id_hex);
    conn.execute_cached(
        &format!(
            "INSERT INTO sibling_recovery_auto_state ({AUTO_STATE_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(group_id_hex) DO UPDATE SET
                 stalled_epoch = excluded.stalled_epoch,
                 local_state_token = excluded.local_state_token,
                 gap_revision = excluded.gap_revision,
                 attempts_used = excluded.attempts_used,
                 next_due_at = excluded.next_due_at,
                 active_request_id = excluded.active_request_id,
                 parked_reason = excluded.parked_reason,
                 updated_at = excluded.updated_at"
        ),
        params![
            group_id_hex.as_ref(),
            u64_to_i64(record.stalled_epoch)?,
            record.local_state_token.as_slice(),
            u64_to_i64(record.gap_revision)?,
            i64::from(record.attempts_used),
            record.next_due_at.map(u64_to_i64).transpose()?,
            record.active_request_id.as_ref().map(|id| id.as_slice()),
            record.parked_reason.map(|r| r.as_str()),
            u64_to_i64(record.updated_at)?,
        ],
    )
    .storage()?;
    Ok(())
}

fn put_sibling_recovery_coordinator_state_conn(
    conn: &rusqlite::Connection,
    record: &SiblingRecoveryCoordinatorRecord,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(&record.group_id_hex);
    conn.execute_cached(
        &format!(
            "INSERT INTO sibling_recovery_coordinator_state ({COORDINATOR_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                     ?14, ?15, ?16, ?17, ?18, ?19)
             ON CONFLICT(group_id_hex, requester_slot_hex) DO UPDATE SET
                 last_request_id = excluded.last_request_id,
                 last_probe_epoch = excluded.last_probe_epoch,
                 last_probe_authenticator_hash = excluded.last_probe_authenticator_hash,
                 last_probe_old_device_key_hash = excluded.last_probe_old_device_key_hash,
                 last_offer_coordinator_key_hash = excluded.last_offer_coordinator_key_hash,
                 last_offer_already_converged = excluded.last_offer_already_converged,
                 last_offer_corroborated = excluded.last_offer_corroborated,
                 last_offer_staged = excluded.last_offer_staged,
                 last_offer_refused = excluded.last_offer_refused,
                 commit_started_at = excluded.commit_started_at,
                 commit_id = excluded.commit_id,
                 commit_rate_cap_reservation_id = excluded.commit_rate_cap_reservation_id,
                 delta_history_queued = excluded.delta_history_queued,
                 pending_grant_json = excluded.pending_grant_json,
                 pending_grant_expires_at = excluded.pending_grant_expires_at,
                 active_offers_json = excluded.active_offers_json,
                 updated_at = excluded.updated_at"
        ),
        params![
            group_id_hex.as_ref(),
            record.requester_slot_hex,
            record.last_request_id.as_ref().map(|id| id.as_slice()),
            record.last_probe_epoch.map(u64_to_i64).transpose()?,
            record
                .last_probe_authenticator_hash
                .as_ref()
                .map(|h| h.as_slice()),
            record
                .last_probe_old_device_key_hash
                .as_ref()
                .map(|h| h.as_slice()),
            record
                .last_offer_coordinator_key_hash
                .as_ref()
                .map(|h| h.as_slice()),
            i64::from(record.last_offer_already_converged),
            i64::from(record.last_offer_corroborated),
            i64::from(record.last_offer_staged),
            i64::from(record.last_offer_refused),
            record.commit_started_at.map(u64_to_i64).transpose()?,
            record.commit_id.as_deref(),
            record
                .commit_rate_cap_reservation_id
                .as_ref()
                .map(|id| id.as_slice()),
            i64::from(record.delta_history_queued),
            record.pending_grant_json.as_deref(),
            record
                .pending_grant_expires_at
                .map(u64_to_i64)
                .transpose()?,
            record.active_offers_json,
            u64_to_i64(record.updated_at)?,
        ],
    )
    .storage()?;
    Ok(())
}

fn park_sibling_recovery_auto_conn(
    conn: &rusqlite::Connection,
    group_id_hex: &str,
    stalled_epoch: u64,
    local_state_token: [u8; 32],
    max_automatic_episodes: u32,
    now_secs: u64,
) -> StorageResult<Option<SiblingRecoveryAutoStateRecord>> {
    let prior = read_sibling_recovery_auto_state_conn(conn, group_id_hex)?;
    let (gap_revision, attempts_used) = match prior.as_ref() {
        Some(existing)
            if existing.stalled_epoch == stalled_epoch
                && existing.local_state_token == local_state_token =>
        {
            (
                existing.gap_revision,
                existing.attempts_used.max(max_automatic_episodes),
            )
        }
        _ => (0, max_automatic_episodes),
    };
    let parked = SiblingRecoveryAutoStateRecord {
        group_id_hex: canonical_group_id_hex(group_id_hex).into_owned(),
        stalled_epoch,
        local_state_token,
        gap_revision,
        attempts_used,
        next_due_at: None,
        active_request_id: None,
        parked_reason: Some(SiblingRecoveryAutoParkedReason::Exhausted),
        updated_at: now_secs,
    };
    put_sibling_recovery_auto_state_conn(conn, &parked)?;
    Ok(prior)
}

impl SqliteAppStorage {
    pub fn sibling_recovery_episode(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Option<SiblingRecoveryEpisodeRecord>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {EPISODE_COLUMNS} FROM sibling_recovery_episodes WHERE group_id_hex = ?1"
            ))
            .storage()?;
        let mut rows = stmt.query(params![group_id_hex.as_ref()]).storage()?;
        match rows.next().storage()? {
            Some(row) => Ok(Some(decode_episode_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn list_sibling_recovery_episodes(
        &self,
    ) -> StorageResult<Vec<SiblingRecoveryEpisodeRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {EPISODE_COLUMNS} FROM sibling_recovery_episodes
                 ORDER BY updated_at, group_id_hex"
            ))
            .storage()?;
        let mut rows = stmt.query([]).storage()?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().storage()? {
            out.push(decode_episode_row(row)?);
        }
        Ok(out)
    }

    pub fn put_sibling_recovery_episode(
        &self,
        record: &SiblingRecoveryEpisodeRecord,
    ) -> StorageResult<()> {
        let conn = self.lock()?;
        put_sibling_recovery_episode_conn(&conn, record)
    }

    pub fn delete_sibling_recovery_episode(&self, group_id_hex: &str) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .execute_cached(
                "DELETE FROM sibling_recovery_episodes WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
            )
            .storage()?;
        Ok(())
    }

    /// Earliest future settle or expiry deadline in unix seconds across active
    /// `Probing`, `Granted`, or `AwaitingConfirmation` episodes, so
    /// `device_group_due` wakes the worker on time without polling.
    pub fn sibling_recovery_next_deadline_secs(&self) -> StorageResult<Option<u64>> {
        let conn = self.lock()?;
        let next: Option<i64> = conn
            .query_row_cached(
                "SELECT MIN(
                     CASE
                         WHEN phase = 'probing' AND settle_deadline_ms IS NOT NULL
                             THEN MIN(expires_at, (settle_deadline_ms + 999) / 1000)
                         WHEN phase = 'probing'
                             THEN expires_at
                         WHEN phase IN ('awaiting_grant_confirmation', 'granted', 'awaiting_confirmation')
                              AND grant_expires_at IS NOT NULL
                             THEN grant_expires_at
                         ELSE expires_at
                     END
                 )
                 FROM sibling_recovery_episodes
                 WHERE phase IN ('probing', 'awaiting_grant_confirmation', 'granted', 'awaiting_confirmation')",
                [],
                |row| row.get(0),
            )
            .storage()?;
        next.map(i64_to_u64).transpose()
    }

    pub fn sibling_recovery_auto_state(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Option<SiblingRecoveryAutoStateRecord>> {
        let conn = self.lock()?;
        read_sibling_recovery_auto_state_conn(&conn, group_id_hex)
    }

    pub fn put_sibling_recovery_auto_state(
        &self,
        record: &SiblingRecoveryAutoStateRecord,
    ) -> StorageResult<()> {
        let conn = self.lock()?;
        put_sibling_recovery_auto_state_conn(&conn, record)
    }

    pub fn delete_sibling_recovery_auto_state(&self, group_id_hex: &str) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .execute_cached(
                "DELETE FROM sibling_recovery_auto_state WHERE group_id_hex = ?1",
                params![group_id_hex.as_ref()],
            )
            .storage()?;
        Ok(())
    }

    /// Durably park Phase 2 automatic probing for `(group_id_hex, stalled_epoch,
    /// local_state_token)` BEFORE removing a declined rejoin offer, returning
    /// any prior `sibling_recovery_auto_state` row so callers can compensate
    /// if the engine decline fails.
    pub fn park_sibling_recovery_auto_for_decline(
        &self,
        group_id_hex: &str,
        stalled_epoch: u64,
        local_state_token: [u8; 32],
        max_automatic_episodes: u32,
        now_secs: u64,
    ) -> StorageResult<Option<SiblingRecoveryAutoStateRecord>> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            park_sibling_recovery_auto_conn(
                &conn,
                group_id_hex,
                stalled_epoch,
                local_state_token,
                max_automatic_episodes,
                now_secs,
            )
        })
    }

    /// Atomically update a declined `sibling_recovery_episodes` row and
    /// optionally park `sibling_recovery_auto_state` for the episode's
    /// `(local_epoch, local_state_token)`.
    pub fn decline_sibling_recovery_episode_tx(
        &self,
        episode: &SiblingRecoveryEpisodeRecord,
        park_auto_max_episodes: Option<u32>,
    ) -> StorageResult<()> {
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            put_sibling_recovery_episode_conn(&conn, episode)?;
            if let Some(max_episodes) = park_auto_max_episodes {
                park_sibling_recovery_auto_conn(
                    &conn,
                    &episode.group_id_hex,
                    episode.local_epoch,
                    episode.local_state_token,
                    max_episodes,
                    episode.updated_at,
                )?;
            }
            Ok(())
        })
    }

    /// Number of coordinator sibling-recovery `RecoverMembers` commits started
    /// for `group_id_hex` within the rolling `window_secs` ending at `now_secs`
    /// (`commit_started_at + window_secs > now_secs`).
    pub fn sibling_recovery_group_commit_count_in_window(
        &self,
        group_id_hex: &str,
        now_secs: u64,
        window_secs: u64,
    ) -> StorageResult<usize> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let cutoff_exclusive: i64 = if now_secs < window_secs {
            -1
        } else {
            u64_to_i64(now_secs - window_secs)?
        };
        let count: i64 = self
            .lock()?
            .query_row_cached(
                "SELECT COUNT(*) FROM sibling_recovery_group_commits
                 WHERE group_id_hex = ?1 AND commit_started_at > ?2",
                params![group_id_hex.as_ref(), cutoff_exclusive],
                |row| row.get(0),
            )
            .storage()?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// Atomically enforce the rolling-window per-group Commit rate cap, prune
    /// expired entries, record a coordinator-minted `reservation_id` in
    /// `sibling_recovery_group_commits`, and persist `coord` (cooldown +
    /// reservation handle) BEFORE publishing. Returns `Ok(false)` without
    /// mutating either table if `max_commits` has already been reached.
    pub fn reserve_sibling_recovery_commit_tx(
        &self,
        coord: &SiblingRecoveryCoordinatorRecord,
        reservation_id: &[u8; 32],
        now_secs: u64,
        window_secs: u64,
        max_commits: usize,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(&coord.group_id_hex);
        let now_i64 = u64_to_i64(now_secs)?;
        let cutoff_exclusive: i64 = if now_secs < window_secs {
            -1
        } else {
            u64_to_i64(now_secs - window_secs)?
        };
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                "DELETE FROM sibling_recovery_group_commits
                 WHERE group_id_hex = ?1 AND commit_started_at <= ?2",
                params![group_id_hex.as_ref(), cutoff_exclusive],
            )
            .storage()?;
            let count: i64 = conn
                .query_row_cached(
                    "SELECT COUNT(*) FROM sibling_recovery_group_commits
                     WHERE group_id_hex = ?1 AND commit_started_at > ?2",
                    params![group_id_hex.as_ref(), cutoff_exclusive],
                    |row| row.get(0),
                )
                .storage()?;
            if usize::try_from(count).unwrap_or(0) >= max_commits {
                return Ok(false);
            }
            conn.execute_cached(
                "INSERT INTO sibling_recovery_group_commits (group_id_hex, reservation_id, commit_started_at)
                 VALUES (?1, ?2, ?3)",
                params![group_id_hex.as_ref(), reservation_id.as_slice(), now_i64],
            )
            .storage()?;
            put_sibling_recovery_coordinator_state_conn(&conn, coord)?;
            Ok(true)
        })
    }

    /// Atomically restore `coord` and remove a specific coordinator-minted
    /// `reservation_id` when staging rolled back unexposed or was refused prior
    /// to publication.
    pub fn compensate_sibling_recovery_commit_tx(
        &self,
        coord: &SiblingRecoveryCoordinatorRecord,
        reservation_id: Option<&[u8; 32]>,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&coord.group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            put_sibling_recovery_coordinator_state_conn(&conn, coord)?;
            if let Some(reservation_id) = reservation_id {
                conn.execute_cached(
                    "DELETE FROM sibling_recovery_group_commits
                     WHERE group_id_hex = ?1 AND reservation_id = ?2",
                    params![group_id_hex.as_ref(), reservation_id.as_slice()],
                )
                .storage()?;
            }
            Ok(())
        })
    }

    pub fn sibling_recovery_coordinator_state(
        &self,
        group_id_hex: &str,
        requester_slot_hex: &str,
    ) -> StorageResult<Option<SiblingRecoveryCoordinatorRecord>> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {COORDINATOR_COLUMNS} FROM sibling_recovery_coordinator_state
                 WHERE group_id_hex = ?1 AND requester_slot_hex = ?2"
            ))
            .storage()?;
        let mut rows = stmt
            .query(params![group_id_hex.as_ref(), requester_slot_hex])
            .storage()?;
        match rows.next().storage()? {
            Some(row) => Ok(Some(decode_coordinator_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn list_sibling_recovery_coordinator_states(
        &self,
    ) -> StorageResult<Vec<SiblingRecoveryCoordinatorRecord>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {COORDINATOR_COLUMNS} FROM sibling_recovery_coordinator_state
                 ORDER BY updated_at, group_id_hex, requester_slot_hex"
            ))
            .storage()?;
        let mut rows = stmt.query([]).storage()?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().storage()? {
            out.push(decode_coordinator_row(row)?);
        }
        Ok(out)
    }

    pub fn put_sibling_recovery_coordinator_state(
        &self,
        record: &SiblingRecoveryCoordinatorRecord,
    ) -> StorageResult<()> {
        let conn = self.lock()?;
        put_sibling_recovery_coordinator_state_conn(&conn, record)
    }

    pub fn delete_sibling_recovery_coordinator_state(
        &self,
        group_id_hex: &str,
        requester_slot_hex: &str,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .execute_cached(
                "DELETE FROM sibling_recovery_coordinator_state
                 WHERE group_id_hex = ?1 AND requester_slot_hex = ?2",
                params![group_id_hex.as_ref(), requester_slot_hex],
            )
            .storage()?;
        Ok(())
    }

    /// Stash an admitted `kind 479` `RecoveryWelcome`, evicting the oldest
    /// entries beyond [`MAX_STASHED_SIBLING_RECOVERY_WELCOMES`].
    pub fn stash_sibling_recovery_welcome(
        &self,
        record: &StashedSiblingRecoveryWelcome,
    ) -> StorageResult<()> {
        let group_id_hex = canonical_group_id_hex(&record.group_id_hex);
        self.connection.with_transaction(|| {
            let conn = self.lock()?;
            conn.execute_cached(
                &format!(
                    "INSERT OR IGNORE INTO sibling_recovery_welcomes_stashed ({STASHED_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
                ),
                params![
                    record.message_id_hex,
                    group_id_hex.as_ref(),
                    record.request_id.as_slice(),
                    record.sender_slot_hex,
                    record.content_json,
                    u64_to_i64(record.created_at)?,
                    u64_to_i64(record.received_at)?,
                ],
            )
            .storage()?;
            conn.execute_cached(
                "DELETE FROM sibling_recovery_welcomes_stashed
                 WHERE message_id_hex IN (
                     SELECT message_id_hex FROM sibling_recovery_welcomes_stashed
                     ORDER BY received_at DESC, message_id_hex DESC
                     LIMIT -1 OFFSET ?1
                 )",
                params![MAX_STASHED_SIBLING_RECOVERY_WELCOMES as i64],
            )
            .storage()?;
            Ok(())
        })
    }

    pub fn list_stashed_sibling_recovery_welcomes(
        &self,
    ) -> StorageResult<Vec<StashedSiblingRecoveryWelcome>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {STASHED_COLUMNS} FROM sibling_recovery_welcomes_stashed
                 ORDER BY received_at, message_id_hex"
            ))
            .storage()?;
        let mut rows = stmt.query([]).storage()?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().storage()? {
            out.push(decode_stashed_row(row)?);
        }
        Ok(out)
    }

    pub fn delete_stashed_sibling_recovery_welcome(
        &self,
        message_id_hex: &str,
    ) -> StorageResult<()> {
        self.lock()?
            .execute_cached(
                "DELETE FROM sibling_recovery_welcomes_stashed WHERE message_id_hex = ?1",
                params![message_id_hex],
            )
            .storage()?;
        Ok(())
    }

    /// Collect up to `limit` newest non-invalidated, non-deleted, non-system
    /// own sent messages in `group_id_hex` for a sibling recovery `Probe`, plus
    /// whether more than `limit` such messages exist (`truncated`).
    pub fn recent_own_sent_messages_for_sibling_recovery(
        &self,
        group_id_hex: &str,
        self_pubkey_hex: &str,
        limit: usize,
    ) -> StorageResult<(Vec<SiblingRecoveryOwnMessage>, bool)> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT event.message_id_hex, event.source_epoch, event.recorded_at
                 FROM app_events AS event
                 WHERE event.group_id_hex = ?1
                   AND event.direction = 'sent'
                   AND event.sender = ?2
                   AND event.source_epoch IS NOT NULL
                   AND event.source_message_id_hex IS NOT NULL
                   AND event.invalidated = 0
                   AND event.content_scrubbed = 0
                   AND event.kind != 1210
                   AND NOT EXISTS (
                       SELECT 1 FROM message_timeline AS msg
                       WHERE msg.group_id_hex = event.group_id_hex
                         AND msg.message_id_hex = event.message_id_hex
                         AND msg.deleted != 0
                   )
                 ORDER BY event.source_epoch DESC, event.recorded_at DESC, event.message_id_hex DESC
                 LIMIT ?3",
            )
            .storage()?;
        let fetch_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let mut rows = stmt
            .query(params![group_id_hex.as_ref(), self_pubkey_hex, fetch_limit])
            .storage()?;
        let mut messages = Vec::with_capacity(limit.min(64));
        let mut truncated = false;
        while let Some(row) = rows.next().storage()? {
            if messages.len() >= limit {
                truncated = true;
                break;
            }
            messages.push(SiblingRecoveryOwnMessage {
                message_id_hex: row.get(0).storage()?,
                source_epoch: i64_to_u64(row.get::<_, i64>(1).storage()?)?,
                created_at: i64_to_u64(row.get::<_, i64>(2).storage()?)?,
            });
        }
        Ok((messages, truncated))
    }

    /// Whether `group_id_hex` has any non-invalidated, non-deleted, non-system
    /// own sent message still pending publication (`source_epoch IS NULL` or
    /// `source_message_id_hex IS NULL`), which therefore has no coordinator
    /// history coverage.
    pub fn has_pending_own_sent_messages_for_sibling_recovery(
        &self,
        group_id_hex: &str,
        self_pubkey_hex: &str,
    ) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let exists: i64 = conn
            .query_row_cached(
                "SELECT EXISTS(
                     SELECT 1
                     FROM app_events AS event
                     WHERE event.group_id_hex = ?1
                       AND event.direction = 'sent'
                       AND event.sender = ?2
                       AND (event.source_epoch IS NULL OR event.source_message_id_hex IS NULL)
                       AND event.invalidated = 0
                       AND event.content_scrubbed = 0
                       AND event.kind != 1210
                       AND NOT EXISTS (
                           SELECT 1 FROM message_timeline AS msg
                           WHERE msg.group_id_hex = event.group_id_hex
                             AND msg.message_id_hex = event.message_id_hex
                             AND msg.deleted != 0
                       )
                 )",
                params![group_id_hex.as_ref(), self_pubkey_hex],
                |row| row.get(0),
            )
            .storage()?;
        Ok(exists != 0)
    }

    /// Total number of non-invalidated, non-deleted, non-system own sent
    /// messages in `group_id_hex` across all epochs (including pending sends),
    /// captured in the probe-time durable baseline so intervening local sends
    /// are detected even beyond the bounded ID list or across earlier epochs.
    pub fn own_sent_message_count_for_sibling_recovery(
        &self,
        group_id_hex: &str,
        self_pubkey_hex: &str,
    ) -> StorageResult<u64> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row_cached(
                "SELECT COUNT(*)
                 FROM app_events AS event
                 WHERE event.group_id_hex = ?1
                   AND event.direction = 'sent'
                   AND event.sender = ?2
                   AND event.invalidated = 0
                   AND event.content_scrubbed = 0
                   AND event.kind != 1210
                   AND NOT EXISTS (
                       SELECT 1 FROM message_timeline AS msg
                       WHERE msg.group_id_hex = event.group_id_hex
                         AND msg.message_id_hex = event.message_id_hex
                         AND msg.deleted != 0
                   )",
                params![group_id_hex.as_ref(), self_pubkey_hex],
                |row| row.get(0),
            )
            .storage()?;
        i64_to_u64(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    #[test]
    fn sibling_recovery_episode_and_coordinator_round_trip_and_stashed_cap() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();

        let episode = SiblingRecoveryEpisodeRecord {
            group_id_hex: "aa".repeat(16),
            request_id: [0x11; 32],
            trigger_kind: SiblingRecoveryTriggerKind::Manual,
            phase: SiblingRecoveryEpisodePhase::Probing,
            started_at: 1_700_000_000,
            expires_at: 1_700_000_600,
            settle_deadline_ms: Some(1_700_000_004_000),
            local_epoch: 5,
            local_state_token: [0x22; 32],
            old_device_key_hash: [0x77; 32],
            probe_sent_own_message_ids_json: "[]".into(),
            probe_baseline_intact: true,
            probe_own_send_count: 2,
            probe_has_local_changes: false,
            unrecoverable: false,
            attempts_used: 1,
            pending_grant_candidate_json: None,
            grant_coordinator_slot: Some([0x33; 32]),
            grant_coordinator_key_hash: Some([0x88; 32]),
            grant_kp_ref: Some(vec![0x44; 32]),
            grant_expires_at: Some(1_700_000_600),
            grant_corroborated: true,
            grant_allow_auto_install: true,
            grant_delivery_unverified: false,
            grant_sent: false,
            grant_payload_json: Some("{\"type\":\"grant\"}".into()),
            pending_offer_welcome_id_hex: Some("ee".repeat(32)),
            candidates_json: "[]".into(),
            seen_already_converged: false,
            seen_requires_admin: false,
            updated_at: 1_700_000_001,
        };
        app.put_sibling_recovery_episode(&episode).unwrap();
        assert_eq!(
            app.sibling_recovery_episode(&episode.group_id_hex)
                .unwrap()
                .as_ref(),
            Some(&episode)
        );
        assert_eq!(
            app.sibling_recovery_next_deadline_secs().unwrap(),
            Some(1_700_000_004)
        );
        let awaiting = SiblingRecoveryEpisodeRecord {
            phase: SiblingRecoveryEpisodePhase::AwaitingConfirmation,
            settle_deadline_ms: None,
            grant_expires_at: Some(1_700_000_600),
            ..episode.clone()
        };
        app.put_sibling_recovery_episode(&awaiting).unwrap();
        assert_eq!(
            app.sibling_recovery_next_deadline_secs().unwrap(),
            Some(1_700_000_600)
        );
        app.put_sibling_recovery_episode(&episode).unwrap();

        let coord = SiblingRecoveryCoordinatorRecord {
            group_id_hex: "aa".repeat(16),
            requester_slot_hex: "bb".repeat(32),
            last_request_id: Some([0x11; 32]),
            last_probe_epoch: Some(5),
            last_probe_authenticator_hash: Some([0x22; 32]),
            last_probe_old_device_key_hash: Some([0x77; 32]),
            last_offer_coordinator_key_hash: Some([0x88; 32]),
            last_offer_already_converged: false,
            last_offer_corroborated: true,
            last_offer_staged: false,
            last_offer_refused: false,
            commit_started_at: Some(1_700_000_010),
            commit_id: Some(vec![0x55; 32]),
            commit_rate_cap_reservation_id: Some([0x66; 32]),
            delta_history_queued: false,
            pending_grant_json: None,
            pending_grant_expires_at: None,
            active_offers_json: "[]".into(),
            updated_at: 1_700_000_010,
        };
        app.put_sibling_recovery_coordinator_state(&coord).unwrap();
        assert_eq!(
            app.sibling_recovery_coordinator_state(&coord.group_id_hex, &coord.requester_slot_hex)
                .unwrap()
                .as_ref(),
            Some(&coord)
        );

        for i in 0..(MAX_STASHED_SIBLING_RECOVERY_WELCOMES + 3) {
            app.stash_sibling_recovery_welcome(&StashedSiblingRecoveryWelcome {
                message_id_hex: format!("{i:064x}"),
                group_id_hex: "aa".repeat(16),
                request_id: [0x11; 32],
                sender_slot_hex: "cc".repeat(32),
                content_json: "{}".into(),
                created_at: 1_700_000_000 + i as u64,
                received_at: 1_700_000_000 + i as u64,
            })
            .unwrap();
        }
        assert_eq!(
            app.list_stashed_sibling_recovery_welcomes().unwrap().len(),
            MAX_STASHED_SIBLING_RECOVERY_WELCOMES
        );
    }

    #[test]
    fn sibling_recovery_phase2_auto_state_and_group_commit_rate_cap_round_trip() {
        let store = SqliteAccountStorage::in_memory().unwrap();
        let app = store.app_storage();
        let group = "aa".repeat(16);

        let auto_state = SiblingRecoveryAutoStateRecord {
            group_id_hex: group.clone(),
            stalled_epoch: 7,
            local_state_token: [0x42; 32],
            gap_revision: 3,
            attempts_used: 1,
            next_due_at: Some(1_700_000_120),
            active_request_id: Some([0x99; 32]),
            parked_reason: None,
            updated_at: 1_700_000_000,
        };
        app.put_sibling_recovery_auto_state(&auto_state).unwrap();
        assert_eq!(
            app.sibling_recovery_auto_state(&group).unwrap().as_ref(),
            Some(&auto_state)
        );

        let parked = SiblingRecoveryAutoStateRecord {
            attempts_used: 2,
            next_due_at: None,
            active_request_id: None,
            parked_reason: Some(SiblingRecoveryAutoParkedReason::Exhausted),
            updated_at: 1_700_000_300,
            ..auto_state
        };
        app.put_sibling_recovery_auto_state(&parked).unwrap();
        assert_eq!(
            app.sibling_recovery_auto_state(&group).unwrap().as_ref(),
            Some(&parked)
        );
        app.delete_sibling_recovery_auto_state(&group).unwrap();
        assert_eq!(app.sibling_recovery_auto_state(&group).unwrap(), None);

        // Rolling-window per-group commit rate cap, atomic reservation, and compensation.
        let res1 = [0x01; 32];
        let res2 = [0x02; 32];
        let res3 = [0x03; 32];
        let mut coord = SiblingRecoveryCoordinatorRecord {
            group_id_hex: group.clone(),
            requester_slot_hex: "bb".repeat(32),
            last_request_id: Some([0x11; 32]),
            last_probe_epoch: Some(7),
            last_probe_authenticator_hash: Some([0x22; 32]),
            last_probe_old_device_key_hash: Some([0x77; 32]),
            last_offer_coordinator_key_hash: Some([0x88; 32]),
            last_offer_already_converged: false,
            last_offer_corroborated: true,
            last_offer_staged: false,
            last_offer_refused: false,
            commit_started_at: Some(1_000),
            commit_id: None,
            commit_rate_cap_reservation_id: Some(res1),
            delta_history_queued: false,
            pending_grant_json: None,
            pending_grant_expires_at: None,
            active_offers_json: "[]".into(),
            updated_at: 1_000,
        };
        assert!(
            app.reserve_sibling_recovery_commit_tx(&coord, &res1, 1_000, 3_600, 2)
                .unwrap()
        );
        coord.commit_started_at = Some(1_500);
        coord.commit_rate_cap_reservation_id = Some(res2);
        coord.updated_at = 1_500;
        assert!(
            app.reserve_sibling_recovery_commit_tx(&coord, &res2, 1_500, 3_600, 2)
                .unwrap()
        );
        assert_eq!(
            app.sibling_recovery_group_commit_count_in_window(&group, 1_500, 3_600)
                .unwrap(),
            2
        );
        // At cap=2 within window, a 3rd reservation is atomically rejected without mutating coord.
        let mut blocked = coord.clone();
        blocked.commit_started_at = Some(1_600);
        blocked.commit_rate_cap_reservation_id = Some(res3);
        assert!(
            !app.reserve_sibling_recovery_commit_tx(&blocked, &res3, 1_600, 3_600, 2)
                .unwrap()
        );
        assert_eq!(
            app.sibling_recovery_coordinator_state(&group, &coord.requester_slot_hex)
                .unwrap()
                .unwrap()
                .commit_started_at,
            Some(1_500)
        );
        // Boundary: at t=4_599, res1 (1_000) is still inside 3_600s; at t=4_600, res1 expires.
        assert_eq!(
            app.sibling_recovery_group_commit_count_in_window(&group, 4_599, 3_600)
                .unwrap(),
            2
        );
        assert_eq!(
            app.sibling_recovery_group_commit_count_in_window(&group, 4_600, 3_600)
                .unwrap(),
            1
        );
        // Recording a third commit at 4_600 prunes expired res1 and leaves res2 + res3.
        coord.commit_started_at = Some(4_600);
        coord.commit_rate_cap_reservation_id = Some(res3);
        coord.updated_at = 4_600;
        assert!(
            app.reserve_sibling_recovery_commit_tx(&coord, &res3, 4_600, 3_600, 2)
                .unwrap()
        );
        assert_eq!(
            app.sibling_recovery_group_commit_count_in_window(&group, 4_600, 3_600)
                .unwrap(),
            2
        );
        // Compensation restores coord and removes rolled-back res3 cleanly.
        coord.commit_started_at = Some(1_500);
        coord.commit_rate_cap_reservation_id = None;
        app.compensate_sibling_recovery_commit_tx(&coord, Some(&res3))
            .unwrap();
        assert_eq!(
            app.sibling_recovery_group_commit_count_in_window(&group, 4_600, 3_600)
                .unwrap(),
            1
        );
    }
}

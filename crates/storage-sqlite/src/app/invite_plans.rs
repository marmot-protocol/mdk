//! Durable batched invite plan storage (`app_invite_plans`, `app_invite_plan_members`).

use crate::base::connection::{CachedSql, canonical_group_id_hex};
use crate::{SqliteAppStorage, SqliteResultExt, bool_i64, i64_to_u64, u64_to_i64};
use cgka_traits::storage::{StorageError, StorageResult};
use cgka_traits::{EventSizeClass, OversizedArtifact};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

/// Bounded cap on retained terminal invite plans per account database. Active
/// plans are never pruned.
const MAX_TERMINAL_INVITE_PLANS: usize = 256;

/// Where a durable invite plan originated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredInvitePlanSource {
    Invite,
    FoundingCreate,
}

impl StoredInvitePlanSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::FoundingCreate => "founding_create",
        }
    }

    fn from_db(value: &str) -> StorageResult<Self> {
        match value {
            "invite" => Ok(Self::Invite),
            "founding_create" => Ok(Self::FoundingCreate),
            other => Err(StorageError::Serialization(format!(
                "unknown invite plan source: {other}"
            ))),
        }
    }
}

/// How an invite batch or member delivers its ratchet tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredInviteTreeMode {
    Inline,
    Reference,
}

impl StoredInviteTreeMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Inline => "inline",
            Self::Reference => "reference",
        }
    }

    fn from_db(value: &str) -> StorageResult<Self> {
        match value {
            "inline" => Ok(Self::Inline),
            "reference" => Ok(Self::Reference),
            other => Err(StorageError::Serialization(format!(
                "unknown invite plan tree mode: {other}"
            ))),
        }
    }
}

/// Lifecycle state of one durable invite plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredInvitePlanStatus {
    Active,
    Completed,
    CompletedWithFailures,
    Failed,
}

impl StoredInvitePlanStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Completed => "completed",
            Self::CompletedWithFailures => "completed_with_failures",
            Self::Failed => "failed",
        }
    }

    fn from_db(value: &str) -> StorageResult<Self> {
        match value {
            "active" => Ok(Self::Active),
            "completed" => Ok(Self::Completed),
            "completed_with_failures" => Ok(Self::CompletedWithFailures),
            "failed" => Ok(Self::Failed),
            other => Err(StorageError::Serialization(format!(
                "unknown invite plan status: {other}"
            ))),
        }
    }
}

/// Admission-gate reason pausing an active invite plan when no batch is in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredInvitePlanHoldReason {
    GroupCommitUndelivered,
    GroupCatchingUp,
}

impl StoredInvitePlanHoldReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::GroupCommitUndelivered => "group_commit_undelivered",
            Self::GroupCatchingUp => "group_catching_up",
        }
    }

    fn from_db(value: &str) -> StorageResult<Self> {
        match value {
            "group_commit_undelivered" => Ok(Self::GroupCommitUndelivered),
            "group_catching_up" => Ok(Self::GroupCatchingUp),
            other => Err(StorageError::Serialization(format!(
                "unknown invite plan hold reason: {other}"
            ))),
        }
    }
}

/// Phase of a currently staged or publishing batch within a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredInvitePlanInFlightState {
    Staging,
    Publishing,
}

impl StoredInvitePlanInFlightState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Staging => "staging",
            Self::Publishing => "publishing",
        }
    }

    fn from_db(value: &str) -> StorageResult<Self> {
        match value {
            "staging" => Ok(Self::Staging),
            "publishing" => Ok(Self::Publishing),
            other => Err(StorageError::Serialization(format!(
                "unknown invite plan in-flight state: {other}"
            ))),
        }
    }
}

/// One queued batch of invitees in a durable invite plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredInvitePlanBatch {
    pub members: Vec<String>,
    pub tree_mode: StoredInviteTreeMode,
}

/// An in-flight batch between staging and confirmation/rollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredInvitePlanInFlight {
    pub batch_seq: u64,
    pub state: StoredInvitePlanInFlightState,
    pub tree_mode: StoredInviteTreeMode,
    pub commit_id_hex: Option<String>,
    pub members: Vec<String>,
    pub initial_admins: Vec<String>,
}

/// Typed per-invitee failure recorded on an invite plan member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredInvitePlanMemberFailure {
    MissingKeyPackage,
    ObsoleteKeyPackage,
    InvalidKeyPackage,
    IncompatibleKeyPackage,
    MissingRequiredCapabilities,
    MissingInboxRoute,
    DirectoryLookupIncomplete,
    EventTooLarge {
        artifact: OversizedArtifact,
        size_class: EventSizeClass,
    },
    BlobUploadFailed,
    NotGroupAdmin,
    GroupTerminal,
    GroupUnavailable,
    NoUsableRelay,
    StageFailed,
}

impl StoredInvitePlanMemberFailure {
    pub fn kind_str(self) -> &'static str {
        match self {
            Self::MissingKeyPackage => "missing_key_package",
            Self::ObsoleteKeyPackage => "obsolete_key_package",
            Self::InvalidKeyPackage => "invalid_key_package",
            Self::IncompatibleKeyPackage => "incompatible_key_package",
            Self::MissingRequiredCapabilities => "missing_required_capabilities",
            Self::MissingInboxRoute => "missing_inbox_route",
            Self::DirectoryLookupIncomplete => "directory_lookup_incomplete",
            Self::EventTooLarge { .. } => "event_too_large",
            Self::BlobUploadFailed => "blob_upload_failed",
            Self::NotGroupAdmin => "not_group_admin",
            Self::GroupTerminal => "group_terminal",
            Self::GroupUnavailable => "group_unavailable",
            Self::NoUsableRelay => "no_usable_relay",
            Self::StageFailed => "stage_failed",
        }
    }

    fn to_db_columns(self) -> (&'static str, Option<&'static str>, Option<&'static str>) {
        match self {
            Self::EventTooLarge {
                artifact,
                size_class,
            } => (
                self.kind_str(),
                Some(artifact.as_str()),
                Some(size_class.as_str()),
            ),
            other => (other.kind_str(), None, None),
        }
    }

    fn from_db_columns(
        kind: &str,
        artifact: Option<&str>,
        size_class: Option<&str>,
    ) -> StorageResult<Self> {
        match kind {
            "missing_key_package" => Ok(Self::MissingKeyPackage),
            "obsolete_key_package" => Ok(Self::ObsoleteKeyPackage),
            "invalid_key_package" => Ok(Self::InvalidKeyPackage),
            "incompatible_key_package" => Ok(Self::IncompatibleKeyPackage),
            "missing_required_capabilities" => Ok(Self::MissingRequiredCapabilities),
            "missing_inbox_route" => Ok(Self::MissingInboxRoute),
            "directory_lookup_incomplete" => Ok(Self::DirectoryLookupIncomplete),
            "blob_upload_failed" => Ok(Self::BlobUploadFailed),
            "event_too_large" => {
                let artifact = match artifact {
                    Some("commit") => OversizedArtifact::Commit,
                    Some("welcome") => OversizedArtifact::Welcome,
                    Some("application_message") => OversizedArtifact::ApplicationMessage,
                    Some("other") => OversizedArtifact::Other,
                    _ => {
                        return Err(StorageError::Serialization(
                            "missing or invalid artifact on event_too_large member failure"
                                .to_owned(),
                        ));
                    }
                };
                let size_class = match size_class {
                    Some("under_64_kib") => EventSizeClass::Under64Kib,
                    Some("from_64_to_128_kib") => EventSizeClass::From64To128Kib,
                    Some("from_128_to_256_kib") => EventSizeClass::From128To256Kib,
                    Some("from_256_to_512_kib") => EventSizeClass::From256To512Kib,
                    Some("from_512_kib_to_1_mib") => EventSizeClass::From512KibTo1Mib,
                    Some("from_1_to_2_mib") => EventSizeClass::From1To2Mib,
                    Some("from_2_to_4_mib") => EventSizeClass::From2To4Mib,
                    Some("over_4_mib") => EventSizeClass::Over4Mib,
                    _ => {
                        return Err(StorageError::Serialization(
                            "missing or invalid size_class on event_too_large member failure"
                                .to_owned(),
                        ));
                    }
                };
                Ok(Self::EventTooLarge {
                    artifact,
                    size_class,
                })
            }
            "not_group_admin" => Ok(Self::NotGroupAdmin),
            "group_terminal" => Ok(Self::GroupTerminal),
            "group_unavailable" => Ok(Self::GroupUnavailable),
            "no_usable_relay" => Ok(Self::NoUsableRelay),
            "stage_failed" => Ok(Self::StageFailed),
            other => Err(StorageError::Serialization(format!(
                "unknown invite plan member failure kind: {other}"
            ))),
        }
    }
}

/// Durable outcome/status of one requested invitee within a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredInvitePlanMemberStatus {
    Pending,
    InFlight,
    Confirmed { commit_id_hex: String },
    AlreadyMember,
    Failed(StoredInvitePlanMemberFailure),
}

impl StoredInvitePlanMemberStatus {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InFlight => "in_flight",
            Self::Confirmed { .. } => "confirmed",
            Self::AlreadyMember => "already_member",
            Self::Failed(_) => "failed",
        }
    }
}

/// One invitee's entry within [`StoredInvitePlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredInvitePlanMember {
    pub position: u32,
    pub account_id_hex: String,
    pub initial_admin: bool,
    pub tree_mode: StoredInviteTreeMode,
    pub status: StoredInvitePlanMemberStatus,
    pub updated_at_ms: u64,
}

/// Durable multi-batch invite plan persisted in SQLite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredInvitePlan {
    pub plan_id: String,
    pub group_id_hex: String,
    pub source: StoredInvitePlanSource,
    pub status: StoredInvitePlanStatus,
    pub held_reason: Option<StoredInvitePlanHoldReason>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub next_attempt_at_ms: u64,
    pub retry_attempts: u32,
    pub directory_incomplete_attempts: u32,
    pub next_batch_seq: u64,
    pub in_flight: Option<StoredInvitePlanInFlight>,
    pub pending_batches: Vec<StoredInvitePlanBatch>,
    pub terminal_failure_kind: Option<String>,
    pub members: Vec<StoredInvitePlanMember>,
}

/// Lightweight schedule projection of an active invite plan for `worker_due`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveInvitePlanSchedule {
    pub plan_id: String,
    pub group_id_hex: String,
    pub next_attempt_at_ms: u64,
    pub in_flight_commit_id_hex: Option<String>,
}

struct PlanRowFields {
    plan_id: String,
    group_id_hex: String,
    source: StoredInvitePlanSource,
    status: StoredInvitePlanStatus,
    held_reason: Option<StoredInvitePlanHoldReason>,
    created_at_ms: u64,
    updated_at_ms: u64,
    next_attempt_at_ms: u64,
    retry_attempts: u32,
    directory_incomplete_attempts: u32,
    next_batch_seq: u64,
    in_flight: Option<StoredInvitePlanInFlight>,
    pending_batches: Vec<StoredInvitePlanBatch>,
    terminal_failure_kind: Option<String>,
}

impl SqliteAppStorage {
    /// Persist a newly created durable invite plan and all of its member rows
    /// atomically before staging batch 1. Prunes oldest terminal plans past the
    /// bounded retention cap while leaving all `Active` plans untouched.
    pub fn create_invite_plan(&self, plan: &StoredInvitePlan) -> StorageResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().storage()?;
        insert_or_replace_plan_tx(&tx, plan, true)?;
        prune_terminal_invite_plans_tx(&tx)?;
        tx.commit().storage()?;
        Ok(())
    }

    /// Update an existing durable invite plan and its member rows atomically.
    /// Returns [`StorageError::NotFound`] if the plan was deleted concurrently.
    pub fn save_invite_plan(&self, plan: &StoredInvitePlan) -> StorageResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().storage()?;
        let exists: bool = tx
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM app_invite_plans WHERE plan_id = ?1)",
                params![&plan.plan_id],
                |row| row.get(0),
            )
            .storage()?;
        if !exists {
            return Err(StorageError::NotFound);
        }
        insert_or_replace_plan_tx(&tx, plan, false)?;
        if plan.status != StoredInvitePlanStatus::Active {
            prune_terminal_invite_plans_tx(&tx)?;
        }
        tx.commit().storage()?;
        Ok(())
    }

    /// Read one invite plan with its ordered member rows.
    pub fn get_invite_plan(&self, plan_id: &str) -> StorageResult<Option<StoredInvitePlan>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {PLAN_COLUMNS} FROM app_invite_plans WHERE plan_id = ?1"
            ))
            .storage()?;
        let Some(row) = stmt
            .query_row(params![plan_id], decode_plan_row)
            .optional()
            .storage()?
        else {
            return Ok(None);
        };
        let header = row?;
        let members = load_plan_members(&conn, &header.plan_id)?;
        Ok(Some(assemble_plan(header, members)))
    }

    /// List every invite plan recorded for the chat `group_id_hex` names, on
    /// any hop of its `ReInit` chain, oldest first.
    pub fn list_invite_plans_for_group(
        &self,
        group_id_hex: &str,
    ) -> StorageResult<Vec<StoredInvitePlan>> {
        let conn = self.lock()?;
        // A chat's plans include those created on earlier hops of its `ReInit` chain.
        let chain = crate::app::reinit_lineage::reinit_lineage_chain_hex_tx(&conn, group_id_hex)?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {PLAN_COLUMNS} FROM app_invite_plans
                 WHERE {}
                 ORDER BY created_at_ms ASC, plan_id ASC",
                crate::app::reinit_lineage::group_in_clause("group_id_hex", chain.len())
            ))
            .storage()?;
        let headers = stmt
            .query_map(rusqlite::params_from_iter(&chain), decode_plan_row)
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?
            .into_iter()
            .collect::<StorageResult<Vec<_>>>()?;
        headers
            .into_iter()
            .map(|header| {
                let members = load_plan_members(&conn, &header.plan_id)?;
                Ok(assemble_plan(header, members))
            })
            .collect()
    }

    /// List every active invite plan across all groups, oldest first.
    pub fn list_active_invite_plans(&self) -> StorageResult<Vec<StoredInvitePlan>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {PLAN_COLUMNS} FROM app_invite_plans
                 WHERE status = 'active'
                 ORDER BY next_attempt_at_ms ASC, created_at_ms ASC, plan_id ASC"
            ))
            .storage()?;
        let headers = stmt
            .query_map([], decode_plan_row)
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?
            .into_iter()
            .collect::<StorageResult<Vec<_>>>()?;
        headers
            .into_iter()
            .map(|header| {
                let members = load_plan_members(&conn, &header.plan_id)?;
                Ok(assemble_plan(header, members))
            })
            .collect()
    }

    /// Whether `group_id_hex` currently has an active durable invite plan.
    pub fn has_active_invite_plan_for_group(&self, group_id_hex: &str) -> StorageResult<bool> {
        let group_id_hex = canonical_group_id_hex(group_id_hex);
        self.lock()?
            .query_row_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM app_invite_plans
                    WHERE group_id_hex = ?1 AND status = 'active'
                 )",
                params![group_id_hex.as_ref()],
                |row| row.get(0),
            )
            .storage()
    }

    /// Lightweight schedule metadata for all active invite plans, read by
    /// `worker_due` without loading member rows or pending batch JSON.
    pub fn active_invite_plan_schedules(&self) -> StorageResult<Vec<ActiveInvitePlanSchedule>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT plan_id, group_id_hex, next_attempt_at_ms, in_flight_commit_id_hex
                 FROM app_invite_plans
                 WHERE status = 'active'
                 ORDER BY next_attempt_at_ms ASC, created_at_ms ASC, plan_id ASC",
            )
            .storage()?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })
            .storage()?
            .collect::<Result<Vec<_>, _>>()
            .storage()?;
        rows.into_iter()
            .map(
                |(plan_id, group_id_hex, next_attempt_at_ms, in_flight_commit_id_hex)| {
                    Ok(ActiveInvitePlanSchedule {
                        plan_id,
                        group_id_hex,
                        next_attempt_at_ms: i64_to_u64(next_attempt_at_ms)?,
                        in_flight_commit_id_hex,
                    })
                },
            )
            .collect()
    }

    /// Wake backed-off active invite plans on a connectivity-restored edge so
    /// maintenance runs promptly instead of waiting out failure backoff.
    pub fn wake_active_invite_plans(&self, now_ms: u64) -> StorageResult<usize> {
        let now_i64 = u64_to_i64(now_ms)?;
        self.lock()?
            .execute_cached(
                "UPDATE app_invite_plans
                 SET next_attempt_at_ms = ?1, updated_at_ms = MAX(updated_at_ms, ?1)
                 WHERE status = 'active'
                   AND next_attempt_at_ms > ?1",
                params![now_i64],
            )
            .storage()
    }

    /// Delete one invite plan and its member rows atomically.
    pub fn delete_invite_plan(&self, plan_id: &str) -> StorageResult<()> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().storage()?;
        tx.execute_cached(
            "DELETE FROM app_invite_plan_members WHERE plan_id = ?1",
            params![plan_id],
        )
        .storage()?;
        tx.execute_cached(
            "DELETE FROM app_invite_plans WHERE plan_id = ?1",
            params![plan_id],
        )
        .storage()?;
        tx.commit().storage()?;
        Ok(())
    }
}

const PLAN_COLUMNS: &str = "plan_id, group_id_hex, source, status, held_reason, created_at_ms, updated_at_ms, \
    next_attempt_at_ms, retry_attempts, directory_incomplete_attempts, next_batch_seq, \
    in_flight_batch_seq, in_flight_state, in_flight_tree_mode, in_flight_commit_id_hex, \
    in_flight_members_json, in_flight_initial_admins_json, pending_batches_json, \
    terminal_failure_kind";

fn serialize_json<T: Serialize>(value: &T) -> StorageResult<String> {
    serde_json::to_string(value).map_err(|e| StorageError::Serialization(e.to_string()))
}

fn deserialize_json<T: serde::de::DeserializeOwned>(raw: &str) -> StorageResult<T> {
    serde_json::from_str(raw).map_err(|e| StorageError::Serialization(e.to_string()))
}

fn insert_or_replace_plan_tx(
    tx: &Transaction<'_>,
    plan: &StoredInvitePlan,
    insert_only: bool,
) -> StorageResult<()> {
    let group_id_hex = canonical_group_id_hex(&plan.group_id_hex);
    let created_at_ms = u64_to_i64(plan.created_at_ms)?;
    let updated_at_ms = u64_to_i64(plan.updated_at_ms)?;
    let next_attempt_at_ms = u64_to_i64(plan.next_attempt_at_ms)?;
    let retry_attempts = i64::from(plan.retry_attempts);
    let directory_incomplete_attempts = i64::from(plan.directory_incomplete_attempts);
    let next_batch_seq = u64_to_i64(plan.next_batch_seq)?;
    let (
        in_flight_batch_seq,
        in_flight_state,
        in_flight_tree_mode,
        in_flight_commit_id_hex,
        in_flight_members_json,
        in_flight_initial_admins_json,
    ) = match &plan.in_flight {
        Some(in_flight) => {
            let members: Vec<String> = in_flight
                .members
                .iter()
                .map(|id| canonical_group_id_hex(id).into_owned())
                .collect();
            let admins: Vec<String> = in_flight
                .initial_admins
                .iter()
                .map(|id| canonical_group_id_hex(id).into_owned())
                .collect();
            (
                Some(u64_to_i64(in_flight.batch_seq)?),
                Some(in_flight.state.as_str()),
                Some(in_flight.tree_mode.as_str()),
                in_flight
                    .commit_id_hex
                    .as_deref()
                    .map(|id| canonical_group_id_hex(id).into_owned()),
                Some(serialize_json(&members)?),
                Some(serialize_json(&admins)?),
            )
        }
        None => (None, None, None, None, None, None),
    };
    let canonical_batches: Vec<StoredInvitePlanBatch> = plan
        .pending_batches
        .iter()
        .map(|batch| StoredInvitePlanBatch {
            members: batch
                .members
                .iter()
                .map(|id| canonical_group_id_hex(id).into_owned())
                .collect(),
            tree_mode: batch.tree_mode,
        })
        .collect();
    let pending_batches_json = serialize_json(&canonical_batches)?;

    let held_reason = plan.held_reason.map(StoredInvitePlanHoldReason::as_str);
    let sql = if insert_only {
        "INSERT INTO app_invite_plans (
            plan_id, group_id_hex, source, status, held_reason, created_at_ms, updated_at_ms,
            next_attempt_at_ms, retry_attempts, directory_incomplete_attempts, next_batch_seq,
            in_flight_batch_seq, in_flight_state, in_flight_tree_mode,
            in_flight_commit_id_hex, in_flight_members_json,
            in_flight_initial_admins_json, pending_batches_json, terminal_failure_kind
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
         )"
    } else {
        "UPDATE app_invite_plans SET
            group_id_hex = ?2,
            source = ?3,
            status = ?4,
            held_reason = ?5,
            created_at_ms = ?6,
            updated_at_ms = ?7,
            next_attempt_at_ms = ?8,
            retry_attempts = ?9,
            directory_incomplete_attempts = ?10,
            next_batch_seq = ?11,
            in_flight_batch_seq = ?12,
            in_flight_state = ?13,
            in_flight_tree_mode = ?14,
            in_flight_commit_id_hex = ?15,
            in_flight_members_json = ?16,
            in_flight_initial_admins_json = ?17,
            pending_batches_json = ?18,
            terminal_failure_kind = ?19
         WHERE plan_id = ?1"
    };
    tx.execute_cached(
        sql,
        params![
            &plan.plan_id,
            group_id_hex.as_ref(),
            plan.source.as_str(),
            plan.status.as_str(),
            held_reason,
            created_at_ms,
            updated_at_ms,
            next_attempt_at_ms,
            retry_attempts,
            directory_incomplete_attempts,
            next_batch_seq,
            in_flight_batch_seq,
            in_flight_state,
            in_flight_tree_mode,
            in_flight_commit_id_hex.as_deref(),
            in_flight_members_json.as_deref(),
            in_flight_initial_admins_json.as_deref(),
            &pending_batches_json,
            plan.terminal_failure_kind.as_deref(),
        ],
    )
    .storage()?;

    for member in &plan.members {
        let account_id_hex = canonical_group_id_hex(&member.account_id_hex);
        let member_updated_at_ms = u64_to_i64(member.updated_at_ms)?;
        let commit_id_hex = match &member.status {
            StoredInvitePlanMemberStatus::Confirmed { commit_id_hex } => {
                Some(canonical_group_id_hex(commit_id_hex).into_owned())
            }
            _ => None,
        };
        let (failure_kind, failure_artifact, failure_size_class) = match &member.status {
            StoredInvitePlanMemberStatus::Failed(failure) => {
                let (kind, artifact, size_class) = failure.to_db_columns();
                (Some(kind), artifact, size_class)
            }
            _ => (None, None, None),
        };
        tx.execute_cached(
            "INSERT INTO app_invite_plan_members (
                plan_id, position, account_id_hex, initial_admin, tree_mode,
                status, commit_id_hex, failure_kind, failure_artifact,
                failure_size_class, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(plan_id, account_id_hex) DO UPDATE SET
                position = excluded.position,
                initial_admin = excluded.initial_admin,
                tree_mode = excluded.tree_mode,
                status = excluded.status,
                commit_id_hex = excluded.commit_id_hex,
                failure_kind = excluded.failure_kind,
                failure_artifact = excluded.failure_artifact,
                failure_size_class = excluded.failure_size_class,
                updated_at_ms = excluded.updated_at_ms",
            params![
                &plan.plan_id,
                i64::from(member.position),
                account_id_hex.as_ref(),
                bool_i64(member.initial_admin),
                member.tree_mode.as_str(),
                member.status.as_str(),
                commit_id_hex.as_deref(),
                failure_kind,
                failure_artifact,
                failure_size_class,
                member_updated_at_ms,
            ],
        )
        .storage()?;
    }
    Ok(())
}

fn prune_terminal_invite_plans_tx(tx: &Transaction<'_>) -> StorageResult<()> {
    tx.execute_cached(
        "DELETE FROM app_invite_plans
         WHERE plan_id IN (
             SELECT plan_id FROM app_invite_plans
             WHERE status != 'active'
             ORDER BY created_at_ms DESC, plan_id DESC
             LIMIT -1 OFFSET ?1
         )",
        params![i64::try_from(MAX_TERMINAL_INVITE_PLANS).unwrap_or(i64::MAX)],
    )
    .storage()?;
    Ok(())
}

fn decode_plan_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StorageResult<PlanRowFields>> {
    let plan_id: String = row.get(0)?;
    let group_id_hex: String = row.get(1)?;
    let source_raw: String = row.get(2)?;
    let status_raw: String = row.get(3)?;
    let held_reason_raw: Option<String> = row.get(4)?;
    let created_at_ms: i64 = row.get(5)?;
    let updated_at_ms: i64 = row.get(6)?;
    let next_attempt_at_ms: i64 = row.get(7)?;
    let retry_attempts: i64 = row.get(8)?;
    let directory_incomplete_attempts: i64 = row.get(9)?;
    let next_batch_seq: i64 = row.get(10)?;
    let in_flight_batch_seq: Option<i64> = row.get(11)?;
    let in_flight_state: Option<String> = row.get(12)?;
    let in_flight_tree_mode: Option<String> = row.get(13)?;
    let in_flight_commit_id_hex: Option<String> = row.get(14)?;
    let in_flight_members_json: Option<String> = row.get(15)?;
    let in_flight_initial_admins_json: Option<String> = row.get(16)?;
    let pending_batches_json: String = row.get(17)?;
    let terminal_failure_kind: Option<String> = row.get(18)?;

    Ok((|| {
        let source = StoredInvitePlanSource::from_db(&source_raw)?;
        let status = StoredInvitePlanStatus::from_db(&status_raw)?;
        let held_reason = held_reason_raw
            .as_deref()
            .map(StoredInvitePlanHoldReason::from_db)
            .transpose()?;
        let created_at_ms = i64_to_u64(created_at_ms)?;
        let updated_at_ms = i64_to_u64(updated_at_ms)?;
        let next_attempt_at_ms = i64_to_u64(next_attempt_at_ms)?;
        let retry_attempts = u32::try_from(retry_attempts).map_err(|_| {
            StorageError::Serialization(format!("invalid retry_attempts: {retry_attempts}"))
        })?;
        let directory_incomplete_attempts =
            u32::try_from(directory_incomplete_attempts).map_err(|_| {
                StorageError::Serialization(format!(
                    "invalid directory_incomplete_attempts: {directory_incomplete_attempts}"
                ))
            })?;
        let next_batch_seq = i64_to_u64(next_batch_seq)?;
        let in_flight = match (
            in_flight_batch_seq,
            in_flight_state,
            in_flight_tree_mode,
            in_flight_members_json,
            in_flight_initial_admins_json,
        ) {
            (None, None, None, None, None) if in_flight_commit_id_hex.is_none() => None,
            (
                Some(batch_seq),
                Some(state_raw),
                Some(tree_mode_raw),
                Some(members_json),
                Some(admins_json),
            ) => Some(StoredInvitePlanInFlight {
                batch_seq: i64_to_u64(batch_seq)?,
                state: StoredInvitePlanInFlightState::from_db(&state_raw)?,
                tree_mode: StoredInviteTreeMode::from_db(&tree_mode_raw)?,
                commit_id_hex: in_flight_commit_id_hex,
                members: deserialize_json(&members_json)?,
                initial_admins: deserialize_json(&admins_json)?,
            }),
            _ => {
                return Err(StorageError::Serialization(
                    "partially populated in-flight invite plan columns".to_owned(),
                ));
            }
        };
        let pending_batches: Vec<StoredInvitePlanBatch> = deserialize_json(&pending_batches_json)?;
        Ok(PlanRowFields {
            plan_id,
            group_id_hex,
            source,
            status,
            held_reason,
            created_at_ms,
            updated_at_ms,
            next_attempt_at_ms,
            retry_attempts,
            directory_incomplete_attempts,
            next_batch_seq,
            in_flight,
            pending_batches,
            terminal_failure_kind,
        })
    })())
}

fn load_plan_members(
    conn: &rusqlite::Connection,
    plan_id: &str,
) -> StorageResult<Vec<StoredInvitePlanMember>> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT position, account_id_hex, initial_admin, tree_mode, status,
                    commit_id_hex, failure_kind, failure_artifact, failure_size_class,
                    updated_at_ms
             FROM app_invite_plan_members
             WHERE plan_id = ?1
             ORDER BY position ASC, account_id_hex ASC",
        )
        .storage()?;
    let rows = stmt
        .query_map(params![plan_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, bool>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, i64>(9)?,
            ))
        })
        .storage()?
        .collect::<Result<Vec<_>, _>>()
        .storage()?;
    rows.into_iter()
        .map(
            |(
                position,
                account_id_hex,
                initial_admin,
                tree_mode_raw,
                status_raw,
                commit_id_hex,
                failure_kind,
                failure_artifact,
                failure_size_class,
                updated_at_ms,
            )| {
                let position = u32::try_from(position).map_err(|_| {
                    StorageError::Serialization(format!("invalid member position: {position}"))
                })?;
                let tree_mode = StoredInviteTreeMode::from_db(&tree_mode_raw)?;
                let status = match status_raw.as_str() {
                    "pending" => StoredInvitePlanMemberStatus::Pending,
                    "in_flight" => StoredInvitePlanMemberStatus::InFlight,
                    "confirmed" => StoredInvitePlanMemberStatus::Confirmed {
                        commit_id_hex: commit_id_hex.ok_or_else(|| {
                            StorageError::Serialization(
                                "confirmed invite plan member missing commit_id_hex".to_owned(),
                            )
                        })?,
                    },
                    "already_member" => StoredInvitePlanMemberStatus::AlreadyMember,
                    "failed" => {
                        let kind = failure_kind.ok_or_else(|| {
                            StorageError::Serialization(
                                "failed invite plan member missing failure_kind".to_owned(),
                            )
                        })?;
                        StoredInvitePlanMemberStatus::Failed(
                            StoredInvitePlanMemberFailure::from_db_columns(
                                &kind,
                                failure_artifact.as_deref(),
                                failure_size_class.as_deref(),
                            )?,
                        )
                    }
                    other => {
                        return Err(StorageError::Serialization(format!(
                            "unknown invite plan member status: {other}"
                        )));
                    }
                };
                Ok(StoredInvitePlanMember {
                    position,
                    account_id_hex,
                    initial_admin,
                    tree_mode,
                    status,
                    updated_at_ms: i64_to_u64(updated_at_ms)?,
                })
            },
        )
        .collect()
}

fn assemble_plan(header: PlanRowFields, members: Vec<StoredInvitePlanMember>) -> StoredInvitePlan {
    StoredInvitePlan {
        plan_id: header.plan_id,
        group_id_hex: header.group_id_hex,
        source: header.source,
        status: header.status,
        held_reason: header.held_reason,
        created_at_ms: header.created_at_ms,
        updated_at_ms: header.updated_at_ms,
        next_attempt_at_ms: header.next_attempt_at_ms,
        retry_attempts: header.retry_attempts,
        directory_incomplete_attempts: header.directory_incomplete_attempts,
        next_batch_seq: header.next_batch_seq,
        in_flight: header.in_flight,
        pending_batches: header.pending_batches,
        terminal_failure_kind: header.terminal_failure_kind,
        members,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteAccountStorage;

    fn sample_plan(plan_id: &str, group_id_hex: &str, created_at_ms: u64) -> StoredInvitePlan {
        StoredInvitePlan {
            plan_id: plan_id.to_owned(),
            group_id_hex: group_id_hex.to_owned(),
            source: StoredInvitePlanSource::Invite,
            status: StoredInvitePlanStatus::Active,
            held_reason: Some(StoredInvitePlanHoldReason::GroupCommitUndelivered),
            created_at_ms,
            updated_at_ms: created_at_ms,
            next_attempt_at_ms: created_at_ms + 500,
            retry_attempts: 1,
            directory_incomplete_attempts: 2,
            next_batch_seq: 2,
            in_flight: Some(StoredInvitePlanInFlight {
                batch_seq: 1,
                state: StoredInvitePlanInFlightState::Publishing,
                tree_mode: StoredInviteTreeMode::Inline,
                commit_id_hex: Some("AA11".to_owned()),
                members: vec!["BB22".to_owned()],
                initial_admins: vec!["BB22".to_owned()],
            }),
            pending_batches: vec![StoredInvitePlanBatch {
                members: vec!["CC33".to_owned()],
                tree_mode: StoredInviteTreeMode::Inline,
            }],
            terminal_failure_kind: None,
            members: vec![
                StoredInvitePlanMember {
                    position: 0,
                    account_id_hex: "BB22".to_owned(),
                    initial_admin: true,
                    tree_mode: StoredInviteTreeMode::Inline,
                    status: StoredInvitePlanMemberStatus::InFlight,
                    updated_at_ms: created_at_ms,
                },
                StoredInvitePlanMember {
                    position: 1,
                    account_id_hex: "CC33".to_owned(),
                    initial_admin: false,
                    tree_mode: StoredInviteTreeMode::Inline,
                    status: StoredInvitePlanMemberStatus::Pending,
                    updated_at_ms: created_at_ms,
                },
                StoredInvitePlanMember {
                    position: 2,
                    account_id_hex: "DD44".to_owned(),
                    initial_admin: false,
                    tree_mode: StoredInviteTreeMode::Inline,
                    status: StoredInvitePlanMemberStatus::Failed(
                        StoredInvitePlanMemberFailure::EventTooLarge {
                            artifact: OversizedArtifact::Welcome,
                            size_class: EventSizeClass::From64To128Kib,
                        },
                    ),
                    updated_at_ms: created_at_ms,
                },
            ],
        }
    }

    /// mdk#4181: a chat's invite plans include those created before a `ReInit`
    /// stitch, whichever hop of the chat the query names.
    #[test]
    fn invite_plans_for_a_stitched_chat_cover_every_hop() {
        let account = SqliteAccountStorage::in_memory().unwrap();
        let store = account.app_storage();
        let (old, new) = ("a1".repeat(16), "b2".repeat(16));
        store
            .create_invite_plan(&sample_plan("before", &old, 1_000))
            .unwrap();
        account.stitch_reinit_chat_for_test(&old, &new);
        store
            .create_invite_plan(&sample_plan("after", &new, 2_000))
            .unwrap();

        for hop in [&old, &new] {
            let ids = store
                .list_invite_plans_for_group(hop)
                .unwrap()
                .into_iter()
                .map(|plan| plan.plan_id)
                .collect::<Vec<_>>();
            assert_eq!(ids, ["before", "after"]);
        }
    }

    #[test]
    fn round_trips_plan_across_encrypted_reopen_and_canonicalizes_hex() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invite-plans.sqlite3");
        let key = crate::SqlCipherKey::raw([0x42; 32]);
        let account = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let store = account.app_storage();

        let plan = sample_plan("plan-1", "AABB", 1_000);
        store.create_invite_plan(&plan).unwrap();
        assert!(store.has_active_invite_plan_for_group("aabb").unwrap());
        assert_eq!(
            store.active_invite_plan_schedules().unwrap(),
            vec![ActiveInvitePlanSchedule {
                plan_id: "plan-1".to_owned(),
                group_id_hex: "aabb".to_owned(),
                next_attempt_at_ms: 1_500,
                in_flight_commit_id_hex: Some("aa11".to_owned()),
            }]
        );
        account.close().unwrap();

        let reopened = SqliteAccountStorage::open_encrypted(&path, &key).unwrap();
        let store = reopened.app_storage();
        let loaded = store.get_invite_plan("plan-1").unwrap().unwrap();
        assert_eq!(loaded.group_id_hex, "aabb");
        assert_eq!(
            loaded.held_reason,
            Some(StoredInvitePlanHoldReason::GroupCommitUndelivered)
        );
        assert_eq!(loaded.retry_attempts, 1);
        assert_eq!(loaded.directory_incomplete_attempts, 2);
        assert_eq!(loaded.members[0].account_id_hex, "bb22");
        assert_eq!(
            loaded.members[2].status,
            StoredInvitePlanMemberStatus::Failed(StoredInvitePlanMemberFailure::EventTooLarge {
                artifact: OversizedArtifact::Welcome,
                size_class: EventSizeClass::From64To128Kib,
            })
        );
        assert_eq!(
            loaded.in_flight.as_ref().unwrap().commit_id_hex.as_deref(),
            Some("aa11")
        );

        let mut catching_up = loaded.clone();
        catching_up.held_reason = Some(StoredInvitePlanHoldReason::GroupCatchingUp);
        catching_up.members[1].status =
            StoredInvitePlanMemberStatus::Failed(StoredInvitePlanMemberFailure::StageFailed);
        store.save_invite_plan(&catching_up).unwrap();
        let loaded_catching_up = store.get_invite_plan("plan-1").unwrap().unwrap();
        assert_eq!(
            loaded_catching_up.held_reason,
            Some(StoredInvitePlanHoldReason::GroupCatchingUp)
        );
        assert_eq!(
            loaded_catching_up.members[1].status,
            StoredInvitePlanMemberStatus::Failed(StoredInvitePlanMemberFailure::StageFailed)
        );

        let mut updated = loaded_catching_up;
        updated.in_flight = None;
        updated.pending_batches.clear();
        updated.status = StoredInvitePlanStatus::CompletedWithFailures;
        updated.held_reason = None;
        updated.updated_at_ms = 2_000;
        updated.members[0].status = StoredInvitePlanMemberStatus::Confirmed {
            commit_id_hex: "EE55".to_owned(),
        };
        updated.members[1].status = StoredInvitePlanMemberStatus::AlreadyMember;
        store.save_invite_plan(&updated).unwrap();

        assert!(!store.has_active_invite_plan_for_group("aabb").unwrap());
        assert!(store.active_invite_plan_schedules().unwrap().is_empty());
        let listed = store.list_invite_plans_for_group("AABB").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].held_reason, None);
        assert_eq!(
            listed[0].members[0].status,
            StoredInvitePlanMemberStatus::Confirmed {
                commit_id_hex: "ee55".to_owned()
            }
        );
        assert_eq!(
            listed[0].members[1].status,
            StoredInvitePlanMemberStatus::AlreadyMember
        );
    }

    #[test]
    fn create_failure_rolls_back_atomically_and_save_missing_returns_not_found() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let mut invalid = sample_plan("plan-bad", "aa", 10);
        invalid.members[1].updated_at_ms = u64::MAX;
        store.create_invite_plan(&invalid).unwrap_err();
        assert!(store.get_invite_plan("plan-bad").unwrap().is_none());
        assert!(store.list_active_invite_plans().unwrap().is_empty());

        let missing = sample_plan("plan-missing", "aa", 10);
        assert!(matches!(
            store.save_invite_plan(&missing),
            Err(StorageError::NotFound)
        ));
    }

    #[test]
    fn wake_and_terminal_pruning_preserve_active_plans() {
        let store = SqliteAccountStorage::in_memory().unwrap().app_storage();
        let mut active = sample_plan("plan-active", "aa", 100);
        active.in_flight = None;
        active.next_attempt_at_ms = 10_000;
        store.create_invite_plan(&active).unwrap();

        let mut active_in_flight = sample_plan("plan-in-flight", "aa", 101);
        active_in_flight.next_attempt_at_ms = 10_000;
        store.create_invite_plan(&active_in_flight).unwrap();

        assert_eq!(store.wake_active_invite_plans(2_000).unwrap(), 2);
        assert_eq!(
            store
                .get_invite_plan("plan-active")
                .unwrap()
                .unwrap()
                .next_attempt_at_ms,
            2_000
        );
        assert_eq!(
            store
                .get_invite_plan("plan-in-flight")
                .unwrap()
                .unwrap()
                .next_attempt_at_ms,
            2_000
        );

        for i in 0..=MAX_TERMINAL_INVITE_PLANS {
            let mut done = sample_plan(&format!("done-{i:03}"), "aa", 1_000 + i as u64);
            done.status = StoredInvitePlanStatus::Completed;
            done.in_flight = None;
            done.pending_batches.clear();
            store.create_invite_plan(&done).unwrap();
        }
        assert!(store.get_invite_plan("plan-active").unwrap().is_some());
        assert!(store.get_invite_plan("plan-in-flight").unwrap().is_some());
        assert!(store.get_invite_plan("done-000").unwrap().is_none());
        assert!(
            store
                .get_invite_plan(&format!("done-{MAX_TERMINAL_INVITE_PLANS:03}"))
                .unwrap()
                .is_some()
        );

        // Transitioning an active plan to terminal via save_invite_plan also
        // enforces the bounded terminal cap without touching active plans.
        let mut transitioned = store.get_invite_plan("plan-in-flight").unwrap().unwrap();
        transitioned.status = StoredInvitePlanStatus::Completed;
        transitioned.in_flight = None;
        transitioned.pending_batches.clear();
        transitioned.created_at_ms = 500;
        store.save_invite_plan(&transitioned).unwrap();
        assert!(store.get_invite_plan("plan-active").unwrap().is_some());
        assert!(store.get_invite_plan("plan-in-flight").unwrap().is_none());

        store.delete_invite_plan("plan-active").unwrap();
        assert!(store.get_invite_plan("plan-active").unwrap().is_none());
        assert!(store.list_active_invite_plans().unwrap().is_empty());
    }
}

//! Durable size-driven batched invite planning and state machine (mdk#3516 PR 4).
//!
//! Normal invites whose single `Add` Commit and inline `Welcome`s fit their
//! relays' known limits take the direct single-Commit fast path without writing
//! a plan row. Invites that split into multiple sequential `Add` Commits, or
//! that need per-invitee size refusals alongside valid batches, persist the full
//! [`StoredInvitePlan`] in SQLite before staging batch 1 and advance strictly
//! one confirmed batch at a time across calls, maintenance ticks, reconnects,
//! and restarts.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use cgka_traits::engine::{KeyPackage, SendIntent};
use cgka_traits::storage::MessageStorage as _;
use cgka_traits::{
    EngineError, EventSizeClass, EventSizeLimits, FanoutMlsState, GroupId, MemberId, MessageId,
    MessageState, OversizedArtifact, SendAcceptDisposition, TransportAdapter as _,
    TransportEndpoint, TransportPublishTarget,
};
use marmot_forensics::AuditEventContext;
use marmot_observability::{AppPerformanceOperation, PerformanceRecorder};
use marmot_session::{
    AccountDeviceEffects, AccountError, PreparedSessionSend, PublishWork, SessionError,
    TransportRoutingPolicy,
};
use nostr_directory::{
    MemberResolutionOutcome, MemberResolutionPolicy, MemberResolutionPurpose,
    MemberResolutionStatus, ResolvedMemberKeyPackages,
};
use rand::{RngCore, rngs::OsRng};
use storage_sqlite::{
    ActiveInvitePlanSchedule, StoredInvitePlan, StoredInvitePlanBatch, StoredInvitePlanHoldReason,
    StoredInvitePlanInFlight, StoredInvitePlanInFlightState, StoredInvitePlanMember,
    StoredInvitePlanMemberFailure, StoredInvitePlanMemberStatus, StoredInvitePlanSource,
    StoredInvitePlanStatus, StoredInviteTreeMode,
};
use transport_nostr::COMMIT_SIZE_FLOOR_BYTES;
use transport_nostr_peeler::group_event_json_len_bound;

use crate::groups::{
    accept_disposition_from_effects, publish_failure_error, send_summary_from_effects,
};
use crate::notifications;
use crate::performance_timer::PerformanceTimer;
use crate::{AppError, AppInviteMembersOutcome, AppInvitePlan, GroupMemberResult, SendSummary};

use super::{
    AppClient, GROUP_ADMIN_POLICY_COMPONENT_ID, UnpublishedWelcomeDelivery, UnpublishedWelcomeKind,
    group_is_terminal, record_app_performance, recover_post_canonical_result,
};

/// NIP-59 kind-13 seal envelope JSON bytes matching `transport-nostr-peeler`.
const SEAL_JSON_OVERHEAD: usize = 343;
/// NIP-59 kind-1059 gift-wrap envelope JSON bytes matching `transport-nostr-peeler`.
const WRAP_JSON_OVERHEAD: usize = 417;

/// Maximum confirmed batches executed inline within a single `invite_members`
/// call before yielding remaining batches to background maintenance.
const MAX_BATCHES_PER_INVITE_CALL: usize = 8;

/// Maximum batch processing attempts (including skips, singleton refusals, and
/// reactive bisections) within a single `invite_members` call.
const MAX_BATCH_ATTEMPTS_PER_INVITE_CALL: usize = 16;

/// Maximum confirmed batches executed per maintenance pass so an account worker
/// remains responsive to other commands.
const MAX_BATCHES_PER_MAINTENANCE_PASS: usize = 4;

/// Maximum batch processing attempts (including skips, singleton refusals, and
/// reactive bisections) per maintenance pass.
const MAX_BATCH_ATTEMPTS_PER_MAINTENANCE_PASS: usize = 8;

/// Maximum consecutive transient `DirectoryLookupIncomplete` retries before
/// recording `DirectoryLookupIncomplete` on the stuck invitee(s).
const MAX_DIRECTORY_INCOMPLETE_RETRIES: u32 = 5;

/// Maximum consecutive transient non-typed stage, KeyPackage-lookup, or publish
/// failures on one batch before failing its pending members typed and advancing.
const MAX_STAGE_OR_PUBLISH_RETRIES: u32 = 5;

#[derive(Clone, Copy, Debug)]
struct BatchPassBudget {
    max_confirmed_batches: usize,
    max_batch_attempts: usize,
}

/// Hold / polling interval (ms) when a batch commit is still in flight or
/// yielding cleanly between maintenance passes.
const IN_FLIGHT_POLL_INTERVAL_MS: u64 = 1_000;

/// Hold interval (ms) while `ensure_group_change_admitted` gates further
/// batches behind an unresolved catch-up gap or unacknowledged commit refusal.
const ADMISSION_GATE_HOLD_MS: u64 = 15_000;

/// Retry backoff schedule (ms) after transient stage/publish failures.
const INITIAL_RETRY_BACKOFF_MS: u64 = 1_000;
const MAX_RETRY_BACKOFF_MS: u64 = 30_000;

/// Per-invitee sizing input for inline batch planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InviteeSizingInput {
    pub account_id_hex: String,
    pub kp_lens: Vec<usize>,
    pub initial_admin: bool,
    pub inbox_target_welcome_bytes: usize,
    pub inbox_known_max_welcome_bytes: Option<usize>,
}

/// Exact NIP-44 v2 payload string length for `plaintext_len` bytes, mirroring
/// `transport_nostr_peeler::inbox_sealer::nip44_payload_len`.
pub(crate) fn nip44_payload_len(plaintext_len: usize) -> usize {
    let prefix = if plaintext_len < 65_536 { 2 } else { 6 };
    let padded = if plaintext_len <= 32 {
        32
    } else {
        let next_power = plaintext_len.next_power_of_two();
        let chunk = if next_power <= 256 {
            32
        } else {
            next_power / 8
        };
        chunk * plaintext_len.div_ceil(chunk)
    };
    (1 + 32 + prefix + padded + 32).div_ceil(3) * 4
}

/// Conservative Nostr kind-445 event JSON byte bound for an MLS `Add` Commit
/// covering `batch_kp_lens` appended onto a tree with `existing_leaves` leaves.
pub(crate) fn estimate_add_commit_json_bytes(
    existing_leaves: usize,
    batch_kp_lens: &[usize],
    has_admin_extension_update: bool,
) -> usize {
    let total_leaves = existing_leaves.saturating_add(batch_kp_lens.len()).max(2);
    let tree_depth = (total_leaves.ilog2() as usize).saturating_add(1);
    let kp_bytes: usize = batch_kp_lens
        .iter()
        .map(|len| len.saturating_add(144))
        .sum();
    let update_path_bytes = tree_depth.saturating_mul(260);
    let extension_bytes = if has_admin_extension_update { 512 } else { 0 };
    let mls_bytes = 640_usize
        .saturating_add(kp_bytes)
        .saturating_add(update_path_bytes)
        .saturating_add(extension_bytes);
    group_event_json_len_bound(mls_bytes)
}

/// Conservative kind-1059 gift-wrap JSON byte estimate for an inline Welcome
/// accompanying a Commit that produces `existing_leaves + batch_kp_lens.len()`
/// total leaves, calibrated against `founding_welcome_sizes.json`.
pub(crate) fn estimate_inline_welcome_json_bytes(
    existing_leaves: usize,
    batch_kp_lens: &[usize],
) -> usize {
    let batch_kp_count = batch_kp_lens.len();
    let total_leaves = existing_leaves.saturating_add(batch_kp_count);
    let extra_kp: usize = batch_kp_lens
        .iter()
        .map(|len| len.saturating_sub(380))
        .sum();
    let mls_welcome_bytes = 750_usize
        .saturating_add(total_leaves.saturating_mul(280))
        .saturating_add(batch_kp_count.saturating_mul(120))
        .saturating_add(extra_kp);
    let rumor_len = 320_usize.saturating_add(mls_welcome_bytes.div_ceil(3).saturating_mul(4));
    let seal_len = SEAL_JSON_OVERHEAD.saturating_add(nip44_payload_len(rumor_len));
    WRAP_JSON_OVERHEAD.saturating_add(nip44_payload_len(seal_len))
}

/// Partition ordered selected invitees into sequential inline batches fitting
/// group and inbox relay limits. Any invitee whose estimated 1-member Commit
/// or Welcome exceeds its target upper bound is isolated into its own
/// singleton batch so actual runtime sizing decides whether it fits or is
/// refused as `EventTooLarge`, without blocking valid invitees.
pub(crate) fn plan_inline_invite_batches(
    existing_leaves: usize,
    group_target_commit_bytes: usize,
    group_known_max_commit_bytes: Option<usize>,
    invitees: &[InviteeSizingInput],
) -> Vec<Vec<String>> {
    let mut batches: Vec<Vec<String>> = Vec::new();
    let mut completed_leaves = existing_leaves;
    let mut current: Vec<&InviteeSizingInput> = Vec::new();
    let mut current_kps: Vec<usize> = Vec::new();
    let mut current_has_admin = false;
    let group_max = group_known_max_commit_bytes
        .unwrap_or(group_target_commit_bytes)
        .max(group_target_commit_bytes);

    for invitee in invitees {
        let mut tentative_kps = current_kps.clone();
        tentative_kps.extend_from_slice(&invitee.kp_lens);
        let tentative_has_admin = current_has_admin || invitee.initial_admin;
        let tentative_commit =
            estimate_add_commit_json_bytes(completed_leaves, &tentative_kps, tentative_has_admin);
        let tentative_welcome =
            estimate_inline_welcome_json_bytes(completed_leaves, &tentative_kps);

        let tentative_count = current.len() + 1;
        let fits_group = if tentative_count == 1 {
            tentative_commit <= group_max
        } else {
            tentative_commit <= group_target_commit_bytes
        };
        let fits_inboxes = if tentative_count == 1 {
            let max_allowed = invitee
                .inbox_known_max_welcome_bytes
                .unwrap_or(invitee.inbox_target_welcome_bytes)
                .max(invitee.inbox_target_welcome_bytes);
            tentative_welcome <= max_allowed
        } else {
            current
                .iter()
                .chain(std::iter::once(&invitee))
                .all(|member| tentative_welcome <= member.inbox_target_welcome_bytes)
        };

        if fits_group && fits_inboxes {
            current.push(invitee);
            current_kps = tentative_kps;
            current_has_admin = tentative_has_admin;
            continue;
        }

        if !current.is_empty() {
            completed_leaves = completed_leaves.saturating_add(current_kps.len());
            batches.push(
                current
                    .iter()
                    .map(|member| member.account_id_hex.clone())
                    .collect(),
            );
            current.clear();
            current_kps.clear();
            current_has_admin = false;
        }

        let single_commit = estimate_add_commit_json_bytes(
            completed_leaves,
            &invitee.kp_lens,
            invitee.initial_admin,
        );
        let single_welcome = estimate_inline_welcome_json_bytes(completed_leaves, &invitee.kp_lens);
        let inbox_max = invitee
            .inbox_known_max_welcome_bytes
            .unwrap_or(invitee.inbox_target_welcome_bytes)
            .max(invitee.inbox_target_welcome_bytes);
        if single_commit > group_max || single_welcome > inbox_max {
            completed_leaves = completed_leaves.saturating_add(invitee.kp_lens.len());
            batches.push(vec![invitee.account_id_hex.clone()]);
            continue;
        }

        current.push(invitee);
        current_kps.extend_from_slice(&invitee.kp_lens);
        current_has_admin = invitee.initial_admin;
    }

    if !current.is_empty() {
        batches.push(
            current
                .iter()
                .map(|member| member.account_id_hex.clone())
                .collect(),
        );
    }
    batches
}

#[derive(Clone, Copy, Debug)]
struct TargetLimitBounds {
    target_bytes: usize,
    known_max_bytes: Option<usize>,
}

fn limit_bounds_for_endpoints(
    limits: &dyn EventSizeLimits,
    endpoints: &[TransportEndpoint],
) -> TargetLimitBounds {
    if endpoints.is_empty() {
        return TargetLimitBounds {
            target_bytes: COMMIT_SIZE_FLOOR_BYTES,
            known_max_bytes: None,
        };
    }
    let mut min_target = usize::MAX;
    let mut max_known = 0_usize;
    let mut all_known = true;
    for endpoint in endpoints {
        match limits.max_event_bytes(endpoint) {
            Some(limit) => {
                min_target = min_target.min(limit);
                max_known = max_known.max(limit);
            }
            None => {
                all_known = false;
                min_target = min_target.min(COMMIT_SIZE_FLOOR_BYTES);
            }
        }
    }
    TargetLimitBounds {
        target_bytes: if min_target == usize::MAX {
            COMMIT_SIZE_FLOOR_BYTES
        } else {
            min_target
        },
        known_max_bytes: all_known.then_some(max_known),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn new_invite_plan_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn retry_backoff_ms(retry_attempts: u32) -> u64 {
    let shift = retry_attempts.saturating_sub(1).min(5);
    INITIAL_RETRY_BACKOFF_MS
        .saturating_mul(1_u64 << shift)
        .min(MAX_RETRY_BACKOFF_MS)
}

fn is_not_group_admin_error(error: &AppError) -> bool {
    match error {
        AppError::Account(account_error) => match account_error {
            AccountError::Engine(engine_error) => {
                matches!(engine_error, EngineError::NotGroupAdmin { .. })
            }
            AccountError::Session(session_error) => {
                matches!(
                    session_error.as_engine_error(),
                    EngineError::NotGroupAdmin { .. }
                )
            }
            _ => false,
        },
        AppError::Session(session_error) => {
            matches!(
                session_error.as_engine_error(),
                EngineError::NotGroupAdmin { .. }
            )
        }
        _ => false,
    }
}

fn is_group_unavailable_error(error: &AppError) -> bool {
    match error {
        AppError::UnknownGroup(_) => true,
        AppError::Account(account_error) => match account_error {
            AccountError::Engine(engine_error) => matches!(
                engine_error,
                EngineError::UnknownGroup(_) | EngineError::NotAMember { .. }
            ),
            AccountError::Session(session_error) => matches!(
                session_error.as_engine_error(),
                EngineError::UnknownGroup(_) | EngineError::NotAMember { .. }
            ),
            _ => false,
        },
        AppError::Session(session_error) => matches!(
            session_error.as_engine_error(),
            EngineError::UnknownGroup(_) | EngineError::NotAMember { .. }
        ),
        _ => false,
    }
}

fn member_failure_from_app_error(error: &AppError) -> Option<StoredInvitePlanMemberFailure> {
    match error {
        AppError::EventTooLarge {
            artifact,
            size_class,
        } => Some(StoredInvitePlanMemberFailure::EventTooLarge {
            artifact: *artifact,
            size_class: *size_class,
        }),
        AppError::NoUsableRelay => Some(StoredInvitePlanMemberFailure::NoUsableRelay),
        AppError::GroupDisbanding(_) | AppError::GroupRemoved(_) => {
            Some(StoredInvitePlanMemberFailure::GroupTerminal)
        }
        other if is_not_group_admin_error(other) => {
            Some(StoredInvitePlanMemberFailure::NotGroupAdmin)
        }
        other if is_group_unavailable_error(other) => {
            Some(StoredInvitePlanMemberFailure::GroupUnavailable)
        }
        _ => None,
    }
}

fn app_error_from_member_failure(
    group_id: &GroupId,
    account_id_hex: &str,
    failure: StoredInvitePlanMemberFailure,
) -> AppError {
    match failure {
        StoredInvitePlanMemberFailure::EventTooLarge {
            artifact,
            size_class,
        } => AppError::EventTooLarge {
            artifact,
            size_class,
        },
        StoredInvitePlanMemberFailure::NoUsableRelay => AppError::NoUsableRelay,
        StoredInvitePlanMemberFailure::NotGroupAdmin => {
            SessionError::from(EngineError::NotGroupAdmin {
                group_id: group_id.clone(),
            })
            .into()
        }
        StoredInvitePlanMemberFailure::GroupTerminal => {
            AppError::GroupDisbanding(hex::encode(group_id.as_slice()))
        }
        StoredInvitePlanMemberFailure::GroupUnavailable => {
            AppError::UnknownGroup(hex::encode(group_id.as_slice()))
        }
        StoredInvitePlanMemberFailure::MissingKeyPackage => AppError::MissingKeyPackage {
            account: account_id_hex.to_owned(),
            reason: crate::MissingKeyPackageReason::NotFound,
        },
        StoredInvitePlanMemberFailure::ObsoleteKeyPackage => AppError::MissingKeyPackage {
            account: account_id_hex.to_owned(),
            reason: crate::MissingKeyPackageReason::ObsoleteOnly,
        },
        StoredInvitePlanMemberFailure::InvalidKeyPackage
        | StoredInvitePlanMemberFailure::IncompatibleKeyPackage => SessionError::from(
            EngineError::Other("incompatible or invalid key package".into()),
        )
        .into(),
        StoredInvitePlanMemberFailure::MissingInboxRoute => {
            AppError::MissingMemberInboxRoute(account_id_hex.to_owned())
        }
        StoredInvitePlanMemberFailure::DirectoryLookupIncomplete => {
            AppError::DirectoryLookupIncomplete(account_id_hex.to_owned())
        }
        StoredInvitePlanMemberFailure::StageFailed => {
            AppError::Publish("durable invite batch failed after retries".into())
        }
    }
}

fn resolution_status_from_member_failure(
    failure: StoredInvitePlanMemberFailure,
) -> Option<MemberResolutionStatus> {
    match failure {
        StoredInvitePlanMemberFailure::MissingKeyPackage => {
            Some(MemberResolutionStatus::MissingKeyPackage)
        }
        StoredInvitePlanMemberFailure::ObsoleteKeyPackage => {
            Some(MemberResolutionStatus::ObsoleteKeyPackage)
        }
        StoredInvitePlanMemberFailure::InvalidKeyPackage => {
            Some(MemberResolutionStatus::InvalidKeyPackage)
        }
        StoredInvitePlanMemberFailure::IncompatibleKeyPackage => {
            Some(MemberResolutionStatus::IncompatibleKeyPackage)
        }
        StoredInvitePlanMemberFailure::MissingInboxRoute => {
            Some(MemberResolutionStatus::MissingInboxRoute)
        }
        StoredInvitePlanMemberFailure::DirectoryLookupIncomplete => {
            Some(MemberResolutionStatus::Incomplete)
        }
        StoredInvitePlanMemberFailure::EventTooLarge { .. }
        | StoredInvitePlanMemberFailure::NoUsableRelay
        | StoredInvitePlanMemberFailure::NotGroupAdmin
        | StoredInvitePlanMemberFailure::GroupTerminal
        | StoredInvitePlanMemberFailure::GroupUnavailable
        | StoredInvitePlanMemberFailure::StageFailed => None,
    }
}

fn member_failure_from_resolution_status(
    status: MemberResolutionStatus,
) -> Option<StoredInvitePlanMemberFailure> {
    match status {
        MemberResolutionStatus::Selected => None,
        MemberResolutionStatus::MissingKeyPackage => {
            Some(StoredInvitePlanMemberFailure::MissingKeyPackage)
        }
        MemberResolutionStatus::ObsoleteKeyPackage => {
            Some(StoredInvitePlanMemberFailure::ObsoleteKeyPackage)
        }
        MemberResolutionStatus::InvalidKeyPackage => {
            Some(StoredInvitePlanMemberFailure::InvalidKeyPackage)
        }
        MemberResolutionStatus::IncompatibleKeyPackage => {
            Some(StoredInvitePlanMemberFailure::IncompatibleKeyPackage)
        }
        MemberResolutionStatus::MissingInboxRoute => {
            Some(StoredInvitePlanMemberFailure::MissingInboxRoute)
        }
        MemberResolutionStatus::Incomplete => {
            Some(StoredInvitePlanMemberFailure::DirectoryLookupIncomplete)
        }
    }
}

fn recompute_plan_status(plan: &mut StoredInvitePlan) {
    if plan.in_flight.is_some() || !plan.pending_batches.is_empty() {
        plan.status = StoredInvitePlanStatus::Active;
        return;
    }
    plan.held_reason = None;
    let any_success = plan.members.iter().any(|member| {
        matches!(
            member.status,
            StoredInvitePlanMemberStatus::Confirmed { .. }
                | StoredInvitePlanMemberStatus::AlreadyMember
        )
    });
    let any_failure = plan
        .members
        .iter()
        .any(|member| matches!(member.status, StoredInvitePlanMemberStatus::Failed(_)));
    plan.status = match (any_success, any_failure) {
        (_, false) => StoredInvitePlanStatus::Completed,
        (true, true) => StoredInvitePlanStatus::CompletedWithFailures,
        (false, true) => StoredInvitePlanStatus::Failed,
    };
}

enum InFlightResolution {
    None,
    StillPending,
    Confirmed(String),
    Resolved,
}

#[derive(Default)]
struct DrivePlanOutcome {
    confirmed_batches: usize,
    reconciled_confirmed: bool,
    confirmed_commit_ids: Vec<String>,
    held_uncertain: bool,
    held_admission: bool,
    queued_pending: bool,
    last_maintenance_disposition: cgka_traits::SendMaintenanceDisposition,
}

/// Shared outcome of staging and publishing a single MLS `Add` Commit for
/// either the fast path or a durable invite plan batch.
pub(crate) enum StagedInviteCommitOutcome {
    Queued(SendSummary),
    Refused(AppError),
    PublishFailed {
        commit_id_hex: String,
        error: AppError,
    },
    HeldUnresolved {
        effects: AccountDeviceEffects,
        summary: SendSummary,
    },
    Published {
        effects: AccountDeviceEffects,
        commit_id_hex: String,
        summary: SendSummary,
    },
}

impl AppClient {
    /// Durable batched invite plans for `group_id`, or all active durable
    /// invite plans for this account when `group_id` is `None`.
    pub fn invite_plans(&self, group_id: Option<&GroupId>) -> Result<Vec<AppInvitePlan>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        match group_id {
            Some(group_id) => {
                if !self.host_may_see_group(group_id) {
                    return Ok(Vec::new());
                }
                let group_id_hex = hex::encode(group_id.as_slice());
                Ok(storage
                    .list_invite_plans_for_group(&group_id_hex)?
                    .into_iter()
                    .map(Into::into)
                    .collect())
            }
            None => Ok(storage
                .list_active_invite_plans()?
                .into_iter()
                .filter(|plan| self.host_may_see_group_hex(&plan.group_id_hex))
                .map(Into::into)
                .collect()),
        }
    }

    /// Read one durable invite plan by `plan_id`.
    pub fn invite_plan(&self, plan_id: &str) -> Result<Option<AppInvitePlan>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let Some(plan) = storage.get_invite_plan(plan_id)? else {
            return Ok(None);
        };
        if !self.host_may_see_group_hex(&plan.group_id_hex) {
            return Ok(None);
        }
        Ok(Some(plan.into()))
    }

    pub(crate) fn take_invite_plan_wake_due(&mut self) -> bool {
        std::mem::take(&mut self.invite_plan_wake_due)
    }

    /// Wake backed-off active invite plans on a connectivity-restored edge.
    pub(crate) fn wake_active_invite_plans_on_connectivity_restored(&mut self) -> usize {
        let Ok(account_storage) = self.app.account_storage(&self.state.label) else {
            return 0;
        };
        if account_storage.is_closed() {
            return 0;
        }
        let now = now_ms();
        match account_storage.app_storage().wake_active_invite_plans(now) {
            Ok(woken) => {
                if woken > 0 {
                    self.invite_plan_wake_due = true;
                    tracing::debug!(
                        target: "marmot_app::client",
                        method = "wake_active_invite_plans_on_connectivity_restored",
                        woken_plan_count = woken,
                        "woke active invite plans after connectivity restored"
                    );
                }
                woken
            }
            Err(error) => {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "wake_active_invite_plans_on_connectivity_restored",
                    error_kind = AppError::from(error).privacy_safe_kind(),
                    "failed to wake active invite plans on reconnect"
                );
                0
            }
        }
    }

    /// Active invite plan schedules read by `worker_due` without loading plan
    /// member rows or batch payloads.
    pub(crate) fn due_invite_plan_schedules(
        &self,
    ) -> Result<Vec<ActiveInvitePlanSchedule>, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        storage.active_invite_plan_schedules().map_err(Into::into)
    }

    /// Whether `commit_id_hex` for `group_id` is still pending confirmation in
    /// the session/engine. Used by `worker_due` to avoid busy-waiting while a
    /// staged commit is still publishing, while waking immediately once it
    /// confirms or rolls back.
    pub(crate) fn invite_plan_commit_is_still_pending(
        &self,
        group_id: &GroupId,
        commit_id_hex: &str,
    ) -> Result<bool, AppError> {
        let Ok(commit_bytes) = hex::decode(commit_id_hex) else {
            return Ok(false);
        };
        let commit_id = MessageId::new(commit_bytes);
        if self
            .runtime
            .pending_commit(group_id)?
            .is_some_and(|pending| pending.message_id == commit_id)
        {
            return Ok(true);
        }
        Ok(self
            .runtime
            .outbound_fanouts_for_group(group_id)?
            .into_iter()
            .any(|fanout| {
                (fanout.pending_origin_message_id() == Some(&commit_id)
                    || fanout.message_id() == &commit_id)
                    && matches!(fanout.mls_state(), FanoutMlsState::Pending(_))
            }))
    }

    /// Whether any active durable invite plan currently exists for `group_id`.
    pub(crate) fn has_active_invite_plan_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        Ok(storage.has_active_invite_plan_for_group(&group_id_hex)?)
    }

    /// Decide whether a validated `invite_members` call should create a durable
    /// batched invite plan or use the existing single-Commit fast path.
    pub(crate) async fn maybe_plan_durable_inline_invite(
        &mut self,
        group_id: &GroupId,
        initial_admins: &[MemberId],
        key_packages: &[KeyPackage],
        member_outcomes: &[MemberResolutionOutcome],
        has_active_plan: bool,
    ) -> Result<Option<(Vec<Vec<String>>, HashMap<String, Vec<KeyPackage>>)>, AppError> {
        let kps_by_account = self.group_key_packages_by_account(key_packages)?;
        if kps_by_account.len() <= 1 && !has_active_plan {
            return Ok(None);
        }

        self.warm_limits_for_group_and_accounts(
            group_id,
            kps_by_account.keys().map(String::as_str),
        )
        .await;
        let batches = self.build_inline_invite_batches(
            group_id,
            initial_admins,
            member_outcomes,
            &kps_by_account,
        )?;
        if batches.len() > 1 || has_active_plan {
            Ok(Some((batches, kps_by_account)))
        } else {
            Ok(None)
        }
    }

    /// Persist a durable batched invite plan from resolved member outcomes and
    /// drive as many ready batches synchronously as `MAX_BATCHES_PER_INVITE_CALL`
    /// and relay confirmations allow.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start_and_run_durable_invite_plan(
        &mut self,
        group_id: &GroupId,
        initial_admins: Vec<MemberId>,
        mut member_outcomes: Vec<MemberResolutionOutcome>,
        batches: Vec<Vec<String>>,
        initial_resolved_kps: HashMap<String, Vec<KeyPackage>>,
        has_active_plan: bool,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<AppInviteMembersOutcome, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let group_id_hex = hex::encode(group_id.as_slice());
        let created_ms = now_ms();
        let admin_set: HashSet<String> = initial_admins
            .iter()
            .map(|admin| hex::encode(admin.as_slice()))
            .collect();

        let mut members = Vec::with_capacity(member_outcomes.len());
        let mut seen_accounts = HashSet::with_capacity(member_outcomes.len());
        for outcome in &member_outcomes {
            let account_id_hex = outcome.account_id_hex.to_ascii_lowercase();
            if !seen_accounts.insert(account_id_hex.clone()) {
                continue;
            }
            let status = match member_failure_from_resolution_status(outcome.status) {
                Some(failure) => StoredInvitePlanMemberStatus::Failed(failure),
                None => StoredInvitePlanMemberStatus::Pending,
            };
            members.push(StoredInvitePlanMember {
                position: u32::try_from(members.len()).unwrap_or(u32::MAX),
                account_id_hex: account_id_hex.clone(),
                initial_admin: admin_set.contains(&account_id_hex),
                tree_mode: StoredInviteTreeMode::Inline,
                status,
                updated_at_ms: created_ms,
            });
        }

        let pending_batches: Vec<StoredInvitePlanBatch> = batches
            .into_iter()
            .map(|batch_members| StoredInvitePlanBatch {
                members: batch_members,
                tree_mode: StoredInviteTreeMode::Inline,
            })
            .collect();

        let mut plan = StoredInvitePlan {
            plan_id: new_invite_plan_id(),
            group_id_hex: group_id_hex.clone(),
            source: StoredInvitePlanSource::Invite,
            status: StoredInvitePlanStatus::Active,
            held_reason: None,
            created_at_ms: created_ms,
            updated_at_ms: created_ms,
            next_attempt_at_ms: created_ms,
            retry_attempts: 0,
            directory_incomplete_attempts: 0,
            next_batch_seq: 1,
            in_flight: None,
            pending_batches,
            terminal_failure_kind: None,
            members,
        };
        recompute_plan_status(&mut plan);
        storage.create_invite_plan(&plan)?;
        tracing::info!(
            target: "marmot_app::client",
            method = "start_and_run_durable_invite_plan",
            member_count = plan.members.len(),
            batch_count = plan.pending_batches.len(),
            "persisted durable invite plan"
        );

        if plan.status != StoredInvitePlanStatus::Active {
            if let Some(member) = plan
                .members
                .iter()
                .find(|member| matches!(member.status, StoredInvitePlanMemberStatus::Failed(_)))
                && let StoredInvitePlanMemberStatus::Failed(failure) = member.status
            {
                return Err(app_error_from_member_failure(
                    group_id,
                    &member.account_id_hex,
                    failure,
                ));
            }
            return Ok(AppInviteMembersOutcome {
                result: GroupMemberResult {
                    operation: None,
                    member_outcomes,
                },
                plan: Some(plan.into()),
            });
        }

        if has_active_plan {
            self.invite_plan_wake_due = true;
            return Ok(AppInviteMembersOutcome {
                result: GroupMemberResult {
                    operation: Some(SendSummary {
                        published: 0,
                        message_ids: Vec::new(),
                        accept_disposition: SendAcceptDisposition::AcceptedPending,
                        maintenance_disposition: cgka_traits::SendMaintenanceDisposition::Ready,
                    }),
                    member_outcomes,
                },
                plan: Some(plan.into()),
            });
        }

        let drive = self
            .drive_invite_plan(
                group_id,
                &mut plan,
                Some(initial_resolved_kps),
                BatchPassBudget {
                    max_confirmed_batches: MAX_BATCHES_PER_INVITE_CALL,
                    max_batch_attempts: MAX_BATCH_ATTEMPTS_PER_INVITE_CALL,
                },
                true,
                telemetry,
            )
            .await?;

        sync_member_outcomes_from_plan(&plan, &mut member_outcomes);

        if drive.confirmed_batches == 0 && plan.status == StoredInvitePlanStatus::Failed {
            let terminal = plan
                .members
                .iter()
                .find_map(|member| match member.status {
                    StoredInvitePlanMemberStatus::Failed(failure) => Some(
                        app_error_from_member_failure(group_id, &member.account_id_hex, failure),
                    ),
                    _ => None,
                })
                .unwrap_or_else(|| {
                    AppError::Publish("durable invite plan failed before staging".into())
                });
            return Err(terminal);
        }

        if drive.confirmed_batches == 0 && plan.status == StoredInvitePlanStatus::Completed {
            return Ok(AppInviteMembersOutcome {
                result: GroupMemberResult {
                    operation: None,
                    member_outcomes,
                },
                plan: Some(plan.into()),
            });
        }

        let accept_disposition = if plan.status != StoredInvitePlanStatus::Active {
            SendAcceptDisposition::Published
        } else if drive.held_uncertain {
            SendAcceptDisposition::CompletionUnknown
        } else {
            SendAcceptDisposition::AcceptedPending
        };

        Ok(AppInviteMembersOutcome {
            result: GroupMemberResult {
                operation: Some(SendSummary {
                    published: drive.confirmed_batches,
                    message_ids: drive.confirmed_commit_ids,
                    accept_disposition,
                    maintenance_disposition: drive.last_maintenance_disposition,
                }),
                member_outcomes,
            },
            plan: Some(plan.into()),
        })
    }

    /// Reconcile a single-Commit fast-path `EventTooLarge` refusal by splitting
    /// multi-member invites into a durable batched plan, or surface the error.
    pub(crate) async fn finish_or_bisect_fast_path_refusal(
        &mut self,
        group_id: &GroupId,
        error: AppError,
        fallback_inputs: Option<(Vec<KeyPackage>, Vec<MemberId>)>,
        member_outcomes: Vec<MemberResolutionOutcome>,
        has_active_plan: bool,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<AppInviteMembersOutcome, AppError> {
        if matches!(error, AppError::EventTooLarge { .. })
            && let Some((fallback_kps, fallback_admins)) = fallback_inputs
        {
            let mut selected_accounts = Vec::new();
            let mut seen_accounts = HashSet::new();
            for outcome in &member_outcomes {
                if outcome.status == MemberResolutionStatus::Selected {
                    let acct = outcome.account_id_hex.to_ascii_lowercase();
                    if seen_accounts.insert(acct.clone()) {
                        selected_accounts.push(acct);
                    }
                }
            }
            if selected_accounts.len() > 1 {
                let initial_kps = self.group_key_packages_by_account(&fallback_kps)?;
                let mid = selected_accounts.len() / 2;
                let (left, right) = selected_accounts.split_at(mid);
                return self
                    .start_and_run_durable_invite_plan(
                        group_id,
                        fallback_admins,
                        member_outcomes,
                        vec![left.to_vec(), right.to_vec()],
                        initial_kps,
                        has_active_plan,
                        telemetry,
                    )
                    .await;
            }
        }
        Err(error)
    }

    /// Reconcile any in-flight invite plan batches and advance due plans for
    /// this account. Called from recovery/maintenance seams.
    pub(crate) async fn advance_durable_invite_plans_best_effort(&mut self) {
        if let Err(error) = self.advance_durable_invite_plans().await {
            tracing::warn!(
                target: "marmot_app::client",
                method = "advance_durable_invite_plans_best_effort",
                error_kind = error.privacy_safe_kind(),
                "durable invite plan advancement deferred"
            );
        }
    }

    pub(crate) async fn advance_durable_invite_plans(&mut self) -> Result<usize, AppError> {
        if self.runtime.maintenance_is_paused()
            || self.maintenance_passes()? != super::MaintenancePasses::Run
        {
            return Ok(0);
        }
        self.app.ensure_storage_open("durable invite plans")?;
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let active_plans = storage.list_active_invite_plans()?;
        if active_plans.is_empty() {
            return Ok(0);
        }

        // Advance at most the oldest active plan per group so multiple calls
        // against the same group serialize cleanly and reuse roster rechecks.
        let mut seen_groups = HashSet::new();
        let mut ordered_for_groups: BTreeMap<String, Vec<StoredInvitePlan>> = BTreeMap::new();
        for plan in active_plans {
            ordered_for_groups
                .entry(plan.group_id_hex.clone())
                .or_default()
                .push(plan);
        }

        let mut total_confirmed = 0_usize;
        for (group_id_hex, mut group_plans) in ordered_for_groups {
            group_plans.sort_by(|a, b| {
                a.created_at_ms
                    .cmp(&b.created_at_ms)
                    .then_with(|| a.plan_id.cmp(&b.plan_id))
            });
            let Some(mut plan) = group_plans.into_iter().next() else {
                continue;
            };
            if !seen_groups.insert(group_id_hex.clone()) {
                continue;
            }
            let Ok(group_bytes) = hex::decode(&group_id_hex) else {
                continue;
            };
            let group_id = GroupId::new(group_bytes);
            if !self.host_may_see_group(&group_id) {
                continue;
            }

            let telemetry = self.runtime_telemetry.clone();
            match self
                .drive_invite_plan(
                    &group_id,
                    &mut plan,
                    None,
                    BatchPassBudget {
                        max_confirmed_batches: MAX_BATCHES_PER_MAINTENANCE_PASS,
                        max_batch_attempts: MAX_BATCH_ATTEMPTS_PER_MAINTENANCE_PASS,
                    },
                    false,
                    telemetry.as_ref(),
                )
                .await
            {
                Ok(outcome) => {
                    total_confirmed = total_confirmed.saturating_add(outcome.confirmed_batches);
                }
                Err(error) => {
                    tracing::warn!(
                        target: "marmot_app::client",
                        method = "advance_durable_invite_plans",
                        error_kind = error.privacy_safe_kind(),
                        "durable invite plan maintenance failed for one group; continuing"
                    );
                    continue;
                }
            }

            // If that group's oldest active plan finished and a queued follow-up
            // plan exists for the same group, wake maintenance immediately.
            if plan.status != StoredInvitePlanStatus::Active
                && storage
                    .has_active_invite_plan_for_group(&group_id_hex)
                    .unwrap_or(false)
            {
                self.invite_plan_wake_due = true;
            }
        }
        Ok(total_confirmed)
    }

    async fn drive_invite_plan(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        initial_resolved_kps: Option<HashMap<String, Vec<KeyPackage>>>,
        budget: BatchPassBudget,
        is_human_call: bool,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<DrivePlanOutcome, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let mut outcome = DrivePlanOutcome::default();

        if let Err(error) = self
            .drive_invite_plan_inner(
                group_id,
                plan,
                initial_resolved_kps,
                budget,
                is_human_call,
                telemetry,
                &mut outcome,
            )
            .await
        {
            if let Ok(Some(persisted)) = storage.get_invite_plan(&plan.plan_id) {
                *plan = persisted;
            }
            if outcome.confirmed_batches > 0
                || outcome.reconciled_confirmed
                || plan.in_flight.is_some()
                || !is_human_call
            {
                tracing::warn!(
                    target: "marmot_app::client",
                    method = "drive_invite_plan",
                    error_kind = error.privacy_safe_kind(),
                    confirmed_batches = outcome.confirmed_batches,
                    "durable invite plan stopped mid-plan; keeping plan active for retry"
                );
                if plan.status == StoredInvitePlanStatus::Active {
                    if plan.in_flight.is_some() {
                        plan.retry_attempts = plan.retry_attempts.saturating_add(1);
                        let ts = now_ms();
                        plan.next_attempt_at_ms =
                            ts.saturating_add(retry_backoff_ms(plan.retry_attempts));
                        plan.updated_at_ms = ts;
                        let _ = storage.save_invite_plan(plan);
                        outcome.held_uncertain = true;
                    } else if let Some(failure) = member_failure_from_app_error(&error)
                        && matches!(
                            failure,
                            StoredInvitePlanMemberFailure::NotGroupAdmin
                                | StoredInvitePlanMemberFailure::GroupTerminal
                                | StoredInvitePlanMemberFailure::GroupUnavailable
                        )
                    {
                        let _ = self.fail_remaining_pending_members(
                            plan,
                            failure,
                            Some(failure.kind_str()),
                        );
                    } else {
                        plan.retry_attempts = plan.retry_attempts.saturating_add(1);
                        let ts = now_ms();
                        if plan.retry_attempts >= MAX_STAGE_OR_PUBLISH_RETRIES {
                            let failure = member_failure_from_app_error(&error)
                                .unwrap_or(StoredInvitePlanMemberFailure::StageFailed);
                            if !plan.pending_batches.is_empty() {
                                let head_batch = plan.pending_batches.remove(0);
                                for acct in &head_batch.members {
                                    if matches!(
                                        plan.members
                                            .iter()
                                            .find(|m| m.account_id_hex == *acct)
                                            .map(|m| &m.status),
                                        Some(
                                            StoredInvitePlanMemberStatus::Pending
                                                | StoredInvitePlanMemberStatus::InFlight
                                        )
                                    ) {
                                        set_member_status(
                                            plan,
                                            acct,
                                            StoredInvitePlanMemberStatus::Failed(failure),
                                            ts,
                                        );
                                    }
                                }
                            } else {
                                for member in &mut plan.members {
                                    if matches!(
                                        member.status,
                                        StoredInvitePlanMemberStatus::Pending
                                            | StoredInvitePlanMemberStatus::InFlight
                                    ) {
                                        member.status =
                                            StoredInvitePlanMemberStatus::Failed(failure);
                                        member.updated_at_ms = ts;
                                    }
                                }
                            }
                            plan.retry_attempts = 0;
                            plan.held_reason = None;
                            plan.next_attempt_at_ms = ts;
                            if plan.pending_batches.is_empty() {
                                plan.terminal_failure_kind =
                                    Some(error.privacy_safe_kind().to_owned());
                            }
                            recompute_plan_status(plan);
                            plan.updated_at_ms = ts;
                            let _ = storage.save_invite_plan(plan);
                            if plan.status == StoredInvitePlanStatus::Active {
                                self.invite_plan_wake_due = true;
                            }
                        } else {
                            plan.next_attempt_at_ms =
                                ts.saturating_add(retry_backoff_ms(plan.retry_attempts));
                            plan.updated_at_ms = ts;
                            let _ = storage.save_invite_plan(plan);
                        }
                    }
                }
            } else {
                // Unstarted caller-turn plan failed before staging any batch:
                // mark it Failed rather than leaving an orphaned Active plan.
                let ts = now_ms();
                plan.held_reason = None;
                plan.pending_batches.clear();
                plan.terminal_failure_kind = Some(error.privacy_safe_kind().to_owned());
                if let Some(failure) = member_failure_from_app_error(&error) {
                    for member in &mut plan.members {
                        if matches!(
                            member.status,
                            StoredInvitePlanMemberStatus::Pending
                                | StoredInvitePlanMemberStatus::InFlight
                        ) {
                            member.status = StoredInvitePlanMemberStatus::Failed(failure);
                            member.updated_at_ms = ts;
                        }
                    }
                    recompute_plan_status(plan);
                } else {
                    plan.status = StoredInvitePlanStatus::Failed;
                }
                plan.updated_at_ms = ts;
                let _ = storage.save_invite_plan(plan);
                return Err(error);
            }
        }

        if outcome.confirmed_batches > 0 || outcome.reconciled_confirmed {
            self.emit_group_invite_notification_with_telemetry(group_id, telemetry)
                .await;
        }
        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    async fn drive_invite_plan_inner(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        mut initial_resolved_kps: Option<HashMap<String, Vec<KeyPackage>>>,
        budget: BatchPassBudget,
        is_human_call: bool,
        telemetry: Option<&PerformanceRecorder>,
        outcome: &mut DrivePlanOutcome,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();

        // Step A: Reconcile any persisted in-flight batch before inspecting or
        // staging pending batches.
        match self
            .reconcile_in_flight_batch(group_id, plan, telemetry)
            .await?
        {
            InFlightResolution::StillPending => {
                outcome.held_uncertain = true;
                return Ok(());
            }
            InFlightResolution::Confirmed(commit_id_hex) => {
                outcome.reconciled_confirmed = true;
                outcome.confirmed_commit_ids.push(commit_id_hex);
            }
            InFlightResolution::None | InFlightResolution::Resolved => {}
        }

        if plan.status != StoredInvitePlanStatus::Active {
            return Ok(());
        }

        // Respect retry / hold backoff unless we are inside the initial caller turn.
        let now = now_ms();
        if !is_human_call && plan.next_attempt_at_ms > now {
            return Ok(());
        }

        // Track reactive bisections and total batch attempts so neither
        // failing singletons nor repeated bisections can spin unboundedly in
        // a single pass.
        let mut remaining_bisect_budget = plan.members.len().max(2);
        let mut batch_attempts = 0_usize;

        loop {
            if plan.status != StoredInvitePlanStatus::Active || plan.pending_batches.is_empty() {
                break;
            }
            if outcome.confirmed_batches >= budget.max_confirmed_batches
                || batch_attempts >= budget.max_batch_attempts
            {
                self.hold_invite_plan_until(plan, 0)?;
                self.invite_plan_wake_due = true;
                break;
            }

            // Pre-batch check 1: group liveness / terminal / hydration.
            let _ = self.runtime.ensure_group_hydrated(group_id);
            let group_record = match self.runtime.group_record(group_id) {
                Ok(record) => record,
                Err(error) => {
                    let app_err = AppError::from(error);
                    if is_group_unavailable_error(&app_err) {
                        self.fail_remaining_pending_members(
                            plan,
                            StoredInvitePlanMemberFailure::GroupUnavailable,
                            Some("group_unavailable"),
                        )?;
                        break;
                    }
                    return Err(app_err);
                }
            };
            if group_is_terminal(&self.runtime, group_id)
                || group_record.is_terminal()
                || group_record.unrecoverable
            {
                self.fail_remaining_pending_members(
                    plan,
                    StoredInvitePlanMemberFailure::GroupTerminal,
                    Some("group_terminal"),
                )?;
                break;
            }

            // Pre-batch check 2: engine stability (no concurrent pending
            // commit, queued intent, or local publish resolution).
            let ts = now_ms();
            let group_busy = self.runtime.pending_commit(group_id)?.is_some()
                || self.runtime.has_queued_outbound_intents(group_id)?
                || self
                    .runtime
                    .epoch_state(group_id)
                    .is_some_and(|state| state.is_resolving_local_publish());
            if group_busy {
                self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                outcome.held_uncertain = true;
                break;
            }

            // Pre-batch check 3: caller still holds admin authority.
            let authority = self
                .runtime
                .group_authority_view()
                .with_group_authority_snapshot(group_id, |_, auth| Ok::<_, AppError>(auth))?;
            if !authority.facts.is_admin {
                self.fail_remaining_pending_members(
                    plan,
                    StoredInvitePlanMemberFailure::NotGroupAdmin,
                    Some("not_group_admin"),
                )?;
                tracing::info!(
                    target: "marmot_app::client",
                    method = "drive_invite_plan",
                    "invite plan stopped: local account lost group admin authority"
                );
                break;
            }

            // Pre-batch check 4: current roster — mark invitees who already
            // joined via another path as AlreadyMember without re-adding.
            let current_members: HashSet<String> = self
                .runtime
                .members(group_id)?
                .into_iter()
                .map(|member| hex::encode(member.id.as_slice()))
                .collect();

            let next_batch = plan.pending_batches.remove(0);
            batch_attempts = batch_attempts.saturating_add(1);
            let mut candidates = Vec::with_capacity(next_batch.members.len());
            for account_id_hex in next_batch.members {
                if current_members.contains(&account_id_hex) {
                    set_member_status(
                        plan,
                        &account_id_hex,
                        StoredInvitePlanMemberStatus::AlreadyMember,
                        ts,
                    );
                } else {
                    candidates.push(account_id_hex);
                }
            }
            if candidates.is_empty() {
                recompute_plan_status(plan);
                plan.updated_at_ms = ts;
                storage.save_invite_plan(plan)?;
                continue;
            }

            // Pre-batch check 5: admission gate for catch-up / undelivered commits
            // before staging batch 2+ or any background maintenance batch (batch 1 on
            // the synchronous caller path already cleared ensure_group_commit_admitted).
            if !is_human_call || outcome.confirmed_batches > 0 || outcome.reconciled_confirmed {
                match self.ensure_group_change_admitted(group_id) {
                    Ok(()) => {
                        plan.held_reason = None;
                    }
                    Err(
                        error
                        @ (AppError::GroupCommitUndelivered(_) | AppError::GroupCatchingUp(_)),
                    ) => {
                        plan.pending_batches.insert(
                            0,
                            StoredInvitePlanBatch {
                                members: candidates,
                                tree_mode: next_batch.tree_mode,
                            },
                        );
                        plan.held_reason = Some(match error {
                            AppError::GroupCommitUndelivered(_) => {
                                StoredInvitePlanHoldReason::GroupCommitUndelivered
                            }
                            _ => StoredInvitePlanHoldReason::GroupCatchingUp,
                        });
                        self.hold_invite_plan_until(plan, ADMISSION_GATE_HOLD_MS)?;
                        outcome.held_admission = true;
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }

            // Pre-batch check 6: KeyPackage resolution / refresh (reusing the
            // caller's fresh resolution on batch 1 only).
            let cached_for_batch =
                take_initial_kps_if_complete(&mut initial_resolved_kps, &candidates);
            let mut kps_by_account = if let Some(cached) = cached_for_batch {
                cached
            } else {
                match self.resolve_batch_key_packages(group_id, &candidates).await {
                    Ok(ResolvedMemberKeyPackages {
                        key_packages,
                        member_outcomes,
                        stats,
                    }) => {
                        self.record_key_package_read_coverage(stats.key_package_reads);
                        let mut grouped = self.group_key_packages_by_account(&key_packages)?;
                        let mut incomplete = Vec::new();
                        for res in &member_outcomes {
                            if res.status == MemberResolutionStatus::Selected {
                                continue;
                            }
                            let acct = res.account_id_hex.to_ascii_lowercase();
                            if res.status == MemberResolutionStatus::Incomplete {
                                incomplete.push(acct);
                                continue;
                            }
                            if let Some(failure) = member_failure_from_resolution_status(res.status)
                            {
                                grouped.remove(&acct);
                                set_member_status(
                                    plan,
                                    &acct,
                                    StoredInvitePlanMemberStatus::Failed(failure),
                                    now_ms(),
                                );
                            }
                        }
                        if !incomplete.is_empty() {
                            if plan.directory_incomplete_attempts
                                >= MAX_DIRECTORY_INCOMPLETE_RETRIES
                            {
                                for acct in &incomplete {
                                    set_member_status(
                                        plan,
                                        acct,
                                        StoredInvitePlanMemberStatus::Failed(
                                            StoredInvitePlanMemberFailure::DirectoryLookupIncomplete,
                                        ),
                                        now_ms(),
                                    );
                                }
                                plan.directory_incomplete_attempts = 0;
                            } else if !grouped.is_empty() {
                                // Keep incomplete members queued ahead of later
                                // batches while valid selected members advance now.
                                plan.pending_batches.insert(
                                    0,
                                    StoredInvitePlanBatch {
                                        members: incomplete,
                                        tree_mode: next_batch.tree_mode,
                                    },
                                );
                            } else {
                                candidates.retain(|acct| incomplete.contains(acct));
                                plan.pending_batches.insert(
                                    0,
                                    StoredInvitePlanBatch {
                                        members: candidates,
                                        tree_mode: next_batch.tree_mode,
                                    },
                                );
                                plan.directory_incomplete_attempts =
                                    plan.directory_incomplete_attempts.saturating_add(1);
                                let now = now_ms();
                                plan.next_attempt_at_ms = now.saturating_add(retry_backoff_ms(
                                    plan.directory_incomplete_attempts,
                                ));
                                plan.updated_at_ms = now;
                                recompute_plan_status(plan);
                                storage.save_invite_plan(plan)?;
                                break;
                            }
                        } else {
                            plan.directory_incomplete_attempts = 0;
                        }
                        grouped
                    }
                    Err(error) => {
                        if let Some(failure) = member_failure_from_app_error(&error)
                            && matches!(
                                failure,
                                StoredInvitePlanMemberFailure::NotGroupAdmin
                                    | StoredInvitePlanMemberFailure::GroupTerminal
                                    | StoredInvitePlanMemberFailure::GroupUnavailable
                            )
                        {
                            self.fail_remaining_pending_members(
                                plan,
                                failure,
                                Some(failure.kind_str()),
                            )?;
                            break;
                        }
                        plan.retry_attempts = plan.retry_attempts.saturating_add(1);
                        let now = now_ms();
                        if plan.retry_attempts >= MAX_STAGE_OR_PUBLISH_RETRIES {
                            let failure = member_failure_from_app_error(&error)
                                .unwrap_or(StoredInvitePlanMemberFailure::StageFailed);
                            for acct in &candidates {
                                set_member_status(
                                    plan,
                                    acct,
                                    StoredInvitePlanMemberStatus::Failed(failure),
                                    now,
                                );
                            }
                            plan.retry_attempts = 0;
                            plan.held_reason = None;
                            plan.next_attempt_at_ms = now;
                            if plan.pending_batches.is_empty() {
                                plan.terminal_failure_kind =
                                    Some(error.privacy_safe_kind().to_owned());
                            }
                            plan.updated_at_ms = now;
                            recompute_plan_status(plan);
                            storage.save_invite_plan(plan)?;
                            tracing::warn!(
                                target: "marmot_app::client",
                                method = "drive_invite_plan",
                                error_kind = error.privacy_safe_kind(),
                                "batch KeyPackage lookup exceeded retry cap; failing batch invitees"
                            );
                            if !plan.pending_batches.is_empty() {
                                continue;
                            }
                            break;
                        }
                        plan.pending_batches.insert(
                            0,
                            StoredInvitePlanBatch {
                                members: candidates,
                                tree_mode: next_batch.tree_mode,
                            },
                        );
                        plan.next_attempt_at_ms =
                            now.saturating_add(retry_backoff_ms(plan.retry_attempts));
                        plan.updated_at_ms = now;
                        storage.save_invite_plan(plan)?;
                        tracing::warn!(
                            target: "marmot_app::client",
                            method = "drive_invite_plan",
                            error_kind = error.privacy_safe_kind(),
                            "batch KeyPackage lookup failed; backing off invite plan"
                        );
                        break;
                    }
                }
            };

            let mut ready_accounts: Vec<String> = candidates
                .into_iter()
                .filter(|acct| kps_by_account.contains_key(acct))
                .collect();
            if ready_accounts.is_empty() {
                recompute_plan_status(plan);
                plan.updated_at_ms = now_ms();
                storage.save_invite_plan(plan)?;
                continue;
            }

            #[cfg(test)]
            if self.test_fail_invite_plan_pre_batch_once && outcome.confirmed_batches > 0 {
                self.test_fail_invite_plan_pre_batch_once = false;
                return Err(AppError::Publish(
                    "injected pre-batch failure after batch 1".into(),
                ));
            }

            // Refresh routing, warm limits, and recheck multi-member batches
            // against live tree leaf count (tree grew since earlier batches).
            // Singletons bypass pre-batch splitting so runtime measurement
            // decides actual EventTooLarge refusals.
            self.refresh_routing()?;
            let member_admin_map = plan_admin_map(plan);
            if ready_accounts.len() > 1 {
                self.warm_limits_for_group_and_accounts(
                    group_id,
                    ready_accounts.iter().map(String::as_str),
                )
                .await;

                let mut pseudo_outcomes = Vec::with_capacity(ready_accounts.len());
                let mut batch_admin_ids = Vec::new();
                for acct in &ready_accounts {
                    pseudo_outcomes.push(MemberResolutionOutcome {
                        account_id_hex: acct.clone(),
                        status: MemberResolutionStatus::Selected,
                        selected_device_count: u32::try_from(
                            kps_by_account.get(acct).map_or(0, Vec::len),
                        )
                        .unwrap_or(u32::MAX),
                    });
                    if member_admin_map.get(acct).copied().unwrap_or(false)
                        && let Ok(bytes) = hex::decode(acct)
                    {
                        batch_admin_ids.push(MemberId::new(bytes));
                    }
                }
                let rechecked_batches = self.build_inline_invite_batches(
                    group_id,
                    &batch_admin_ids,
                    &pseudo_outcomes,
                    &kps_by_account,
                )?;
                if rechecked_batches.len() > 1 {
                    let mut iter = rechecked_batches.into_iter();
                    ready_accounts = iter.next().unwrap_or_default();
                    let remaining_tail: Vec<StoredInvitePlanBatch> = iter
                        .map(|members| StoredInvitePlanBatch {
                            members,
                            tree_mode: next_batch.tree_mode,
                        })
                        .collect();
                    for tail_batch in remaining_tail.into_iter().rev() {
                        plan.pending_batches.insert(0, tail_batch);
                    }
                }
            }

            // Collect ordered KPs and co-located `initial_admins` for THIS batch.
            let mut batch_kps = Vec::new();
            let mut batch_admins = Vec::new();
            let mut batch_admin_hexes = Vec::new();
            for acct in &ready_accounts {
                if let Some(kps) = kps_by_account.remove(acct) {
                    batch_kps.extend(kps);
                }
                if member_admin_map.get(acct).copied().unwrap_or(false)
                    && let Ok(bytes) = hex::decode(acct)
                {
                    batch_admins.push(MemberId::new(bytes));
                    batch_admin_hexes.push(acct.clone());
                }
            }

            // Stage + publish strictly one batch at a time.
            let pre_send_sync_started_at = PerformanceTimer::start();
            let pre_send_sync = self.sync_runtime_group_for_send(Some(group_id)).await;
            record_app_performance(
                telemetry,
                AppPerformanceOperation::GroupInvitePreSendSync,
                pre_send_sync_started_at.elapsed(),
                pre_send_sync.is_ok(),
            );
            self.tolerate_pre_send_sync_failure("invite_members", pre_send_sync)?;

            let batch_seq = plan.next_batch_seq;
            plan.next_batch_seq = plan.next_batch_seq.saturating_add(1);
            let now = now_ms();
            plan.held_reason = None;
            plan.in_flight = Some(StoredInvitePlanInFlight {
                batch_seq,
                state: StoredInvitePlanInFlightState::Staging,
                tree_mode: next_batch.tree_mode,
                commit_id_hex: None,
                members: ready_accounts.clone(),
                initial_admins: batch_admin_hexes,
            });
            for acct in &ready_accounts {
                set_member_status(plan, acct, StoredInvitePlanMemberStatus::InFlight, now);
            }
            plan.updated_at_ms = now;
            storage.save_invite_plan(plan)?;

            let audit_context = if is_human_call {
                let mut affected_fields = vec!["members"];
                let mut affected_components = Vec::new();
                if !batch_admins.is_empty() {
                    affected_fields.push("admins");
                    affected_components.push(GROUP_ADMIN_POLICY_COMPONENT_ID);
                }
                Self::local_human_action_context(
                    "invite_members",
                    affected_fields,
                    affected_components,
                    Some(ready_accounts.len() as u64),
                )
            } else {
                AuditEventContext::default()
            };

            #[cfg(test)]
            let injected_stage_error: Option<AppError> = self
                .test_fail_invite_plan_stage_for_account_hex
                .as_deref()
                .filter(|target| ready_accounts.iter().any(|acct| acct == *target))
                .map(|_| {
                    AppError::Publish("injected repeating non-typed invite stage failure".into())
                });
            #[cfg(not(test))]
            let injected_stage_error: Option<AppError> = None;
            let stage_result = match injected_stage_error {
                Some(error) => Err(error),
                None => {
                    self.stage_and_publish_invite_commit(
                        group_id,
                        batch_kps,
                        batch_admins,
                        &audit_context,
                        telemetry,
                        |commit_id_hex| {
                            if let Some(in_flight) = plan.in_flight.as_mut() {
                                in_flight.state = StoredInvitePlanInFlightState::Publishing;
                                in_flight.commit_id_hex = Some(commit_id_hex.to_owned());
                            }
                            plan.updated_at_ms = now_ms();
                            storage.save_invite_plan(plan)?;
                            Ok(())
                        },
                    )
                    .await
                }
            };

            match stage_result {
                Ok(StagedInviteCommitOutcome::Queued(summary)) => {
                    outcome.last_maintenance_disposition = summary.maintenance_disposition;
                    self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                    self.invite_plan_wake_due = true;
                    outcome.queued_pending = true;
                    break;
                }
                Ok(StagedInviteCommitOutcome::Refused(refused_err)) => {
                    if let Some(StoredInvitePlanMemberFailure::EventTooLarge {
                        artifact,
                        size_class,
                    }) = member_failure_from_app_error(&refused_err)
                    {
                        let bisected = self.handle_reactive_size_refusal(
                            plan,
                            ready_accounts,
                            next_batch.tree_mode,
                            artifact,
                            size_class,
                            &mut remaining_bisect_budget,
                        )?;
                        if bisected {
                            continue;
                        }
                        break;
                    }
                    if self.handle_non_size_stage_or_publish_error(
                        plan,
                        ready_accounts,
                        next_batch.tree_mode,
                        &refused_err,
                    )? {
                        continue;
                    }
                    break;
                }
                Ok(StagedInviteCommitOutcome::PublishFailed {
                    commit_id_hex,
                    error,
                }) => {
                    if self.invite_plan_commit_is_still_pending(group_id, &commit_id_hex)? {
                        self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                        self.invite_plan_wake_due = true;
                        outcome.held_uncertain = true;
                        break;
                    }
                    if let Some(StoredInvitePlanMemberFailure::EventTooLarge {
                        artifact,
                        size_class,
                    }) = member_failure_from_app_error(&error)
                    {
                        let bisected = self.handle_reactive_size_refusal(
                            plan,
                            ready_accounts,
                            next_batch.tree_mode,
                            artifact,
                            size_class,
                            &mut remaining_bisect_budget,
                        )?;
                        if bisected {
                            continue;
                        }
                        break;
                    }
                    if self.handle_non_size_stage_or_publish_error(
                        plan,
                        ready_accounts,
                        next_batch.tree_mode,
                        &error,
                    )? {
                        continue;
                    }
                    break;
                }
                Ok(StagedInviteCommitOutcome::HeldUnresolved { effects, .. }) => {
                    outcome.last_maintenance_disposition = effects.maintenance_disposition;
                    self.remember_published_reports(&effects);
                    self.refresh_group(group_id);
                    self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                    self.invite_plan_wake_due = true;
                    outcome.held_uncertain = true;
                    break;
                }
                Ok(StagedInviteCommitOutcome::Published {
                    effects,
                    commit_id_hex,
                    summary,
                }) => {
                    outcome.last_maintenance_disposition = effects.maintenance_disposition;
                    self.finish_confirmed_invite_local_side_effects(
                        group_id,
                        &audit_context,
                        &effects,
                        telemetry,
                    );
                    let _ = self.deliver_stashed_batch_welcomes(telemetry).await;

                    let ts = now_ms();
                    for acct in &ready_accounts {
                        set_member_status(
                            plan,
                            acct,
                            StoredInvitePlanMemberStatus::Confirmed {
                                commit_id_hex: commit_id_hex.clone(),
                            },
                            ts,
                        );
                    }
                    plan.in_flight = None;
                    plan.held_reason = None;
                    plan.retry_attempts = 0;
                    plan.directory_incomplete_attempts = 0;
                    plan.updated_at_ms = ts;
                    recompute_plan_status(plan);
                    storage.save_invite_plan(plan)?;

                    outcome.confirmed_batches = outcome.confirmed_batches.saturating_add(1);
                    if let Some(id) = summary.message_ids.into_iter().next() {
                        outcome.confirmed_commit_ids.push(id);
                    } else {
                        outcome.confirmed_commit_ids.push(commit_id_hex);
                    }
                }
                Err(error) => {
                    if self.handle_non_size_stage_or_publish_error(
                        plan,
                        ready_accounts,
                        next_batch.tree_mode,
                        &error,
                    )? {
                        continue;
                    }
                    break;
                }
            }
        }

        Ok(())
    }

    /// Stage and publish a single inline `Add` Commit + staged Welcomes,
    /// invoking `on_staged(commit_id_hex)` after the commit is prepared and
    /// before any relay publish begins. Shared by the single-Commit fast path
    /// and durable batched invite plans.
    pub(crate) async fn stage_and_publish_invite_commit(
        &mut self,
        group_id: &GroupId,
        key_packages: Vec<KeyPackage>,
        initial_admins: Vec<MemberId>,
        audit_context: &AuditEventContext,
        telemetry: Option<&PerformanceRecorder>,
        on_staged: impl FnOnce(&str) -> Result<(), AppError>,
    ) -> Result<StagedInviteCommitOutcome, AppError> {
        let _ = self.runtime.ensure_group_hydrated(group_id);
        let mut push_snapshot = match self.runtime.epoch_state(group_id) {
            Some(state) => {
                let after_epoch = if state.is_resolving_local_publish() {
                    state.epoch().0.saturating_sub(1)
                } else {
                    state.epoch().0
                };
                Some(self.record_push_snapshot_owed(group_id, after_epoch)?)
            }
            None => None,
        };

        let engine_publish_started_at = PerformanceTimer::start();
        let commit_result = self
            .runtime
            .confirm_host_change_without_publish_with_audit_context(
                SendIntent::Invite {
                    group_id: group_id.clone(),
                    key_packages,
                    initial_admins,
                },
                audit_context.clone(),
            )
            .await
            .map_err(AppError::from);

        let adds_leaves = match &commit_result {
            Ok(PreparedSessionSend::Commit(prepared)) => !prepared.welcomes().is_empty(),
            Ok(PreparedSessionSend::Queued(_)) => true,
            Ok(PreparedSessionSend::Refused(_)) | Err(_) => false,
        };
        if !adds_leaves && let Some(snapshot) = push_snapshot.take() {
            self.restore_push_snapshot_owed(snapshot);
        }

        let prepared = match commit_result {
            Ok(PreparedSessionSend::Commit(prepared)) => prepared,
            Ok(PreparedSessionSend::Queued(session_effects)) => {
                let queued = self
                    .runtime
                    .publish_prepared_session_effects_with_audit_context(
                        session_effects,
                        audit_context.clone(),
                    )
                    .await
                    .map_err(AppError::from);
                record_app_performance(
                    telemetry,
                    AppPerformanceOperation::GroupInviteEnginePublish,
                    engine_publish_started_at.elapsed(),
                    queued.is_ok(),
                );
                return Ok(StagedInviteCommitOutcome::Queued(
                    send_summary_from_effects(&queued?),
                ));
            }
            Ok(PreparedSessionSend::Refused(effects)) => {
                let refused_err = match self
                    .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                    .await
                {
                    Err(err) => err,
                    Ok(()) => publish_failure_error(&effects.failures),
                };
                record_app_performance(
                    telemetry,
                    AppPerformanceOperation::GroupInviteEnginePublish,
                    engine_publish_started_at.elapsed(),
                    false,
                );
                return Ok(StagedInviteCommitOutcome::Refused(refused_err));
            }
            Err(error) => {
                record_app_performance(
                    telemetry,
                    AppPerformanceOperation::GroupInviteEnginePublish,
                    engine_publish_started_at.elapsed(),
                    false,
                );
                return Err(error);
            }
        };

        let source_epoch = match self.runtime.epoch_state(group_id) {
            Some(cgka_traits::EpochState::PendingPublish(pending)) => {
                pending.epoch().0.checked_sub(1)
            }
            _ => None,
        };
        let (session_effects, welcomes) = prepared.into_effects_and_welcomes();
        let commit_id = session_effects
            .publish
            .iter()
            .find_map(|work| match work {
                PublishWork::GroupEvolution { msg, .. } => Some(msg.id.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                AppError::from(SessionError::from(EngineError::Backend(
                    "staged invite commit missing GroupEvolution work".into(),
                )))
            })?;
        let commit_id_hex = hex::encode(commit_id.as_slice());

        if let Err(error) = on_staged(&commit_id_hex) {
            tracing::warn!(
                target: "marmot_app::client",
                method = "stage_and_publish_invite_commit",
                error_kind = error.privacy_safe_kind(),
                "failed to persist staged invite commit id before publish; continuing publish so prepared commit effects are not dropped"
            );
        }

        self.unpublished_welcome_delivery = Some(Box::new(UnpublishedWelcomeDelivery {
            group_id: group_id.clone(),
            audit_context: audit_context.clone(),
            kind: UnpublishedWelcomeKind::Invite {
                welcome_ids: welcomes.into_iter().map(|welcome| welcome.id).collect(),
            },
        }));

        let publish_res = match self
            .runtime
            .publish_prepared_session_effects_with_audit_context(
                session_effects,
                audit_context.clone(),
            )
            .await
            .map_err(AppError::from)
        {
            Ok(effects) => self
                .observe_recovery_evidence_then_fail_if_publish_failed(&effects)
                .await
                .map(|()| effects),
            Err(error) => Err(error),
        };
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupInviteEnginePublish,
            engine_publish_started_at.elapsed(),
            publish_res.is_ok(),
        );

        let effects = match publish_res {
            Ok(effects) => effects,
            Err(error) => {
                self.unpublished_welcome_delivery = None;
                if let Some(snapshot) = push_snapshot
                    && self.runtime.epoch_state(group_id).is_some_and(|state| {
                        !state.is_resolving_local_publish() && Some(state.epoch().0) == source_epoch
                    })
                {
                    self.restore_push_snapshot_owed(snapshot);
                }
                return Ok(StagedInviteCommitOutcome::PublishFailed {
                    commit_id_hex,
                    error,
                });
            }
        };

        self.push_registration_share_queued |= push_snapshot.is_some();
        let summary = send_summary_from_effects(&effects);
        if accept_disposition_from_effects(&effects) != SendAcceptDisposition::Published {
            self.unpublished_welcome_delivery = None;
            return Ok(StagedInviteCommitOutcome::HeldUnresolved { effects, summary });
        }
        Ok(StagedInviteCommitOutcome::Published {
            effects,
            commit_id_hex,
            summary,
        })
    }

    /// Record audit, telemetry, projection refresh, and retention pruning after
    /// a canonical or held invite Commit publish.
    pub(crate) fn finish_confirmed_invite_local_side_effects(
        &mut self,
        group_id: &GroupId,
        audit_context: &AuditEventContext,
        effects: &AccountDeviceEffects,
        telemetry: Option<&PerformanceRecorder>,
    ) {
        let local_refresh_started_at = PerformanceTimer::start();
        let local_refresh = (|| {
            if cfg!(feature = "test-policy-overrides")
                && self.app.inner.config.dev_fail_invite_local_refresh
            {
                return Err(AppError::Publish(
                    "injected invite local refresh failure".into(),
                ));
            }
            self.record_human_action_succeeded(group_id, audit_context, effects);
            self.remember_published_reports(effects);
            self.refresh_group(group_id);
            self.prune_plaintext_retention_for_group(group_id)?;
            self.save_state_with_pending_local_group_deletion_frontier_clears()?;
            Ok::<_, AppError>(())
        })();
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupInviteLocalRefresh,
            local_refresh_started_at.elapsed(),
            local_refresh.is_ok(),
        );
        recover_post_canonical_result("invite_members_local_refresh", local_refresh);
    }

    /// Emit one `GroupInvite` notification trigger with `GroupInviteNotificationTrigger`
    /// telemetry. Called once per invite action / plan pass rather than per batch.
    pub(crate) async fn emit_group_invite_notification_with_telemetry(
        &mut self,
        group_id: &GroupId,
        telemetry: Option<&PerformanceRecorder>,
    ) {
        let notification_started_at = PerformanceTimer::start();
        self.publish_notification_trigger_best_effort(
            group_id,
            notifications::NotificationTrigger::GroupInvite,
        )
        .await;
        record_app_performance(
            telemetry,
            AppPerformanceOperation::GroupInviteNotificationTrigger,
            notification_started_at.elapsed(),
            true,
        );
    }

    fn hold_invite_plan_until(
        &self,
        plan: &mut StoredInvitePlan,
        delay_ms: u64,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let ts = now_ms();
        plan.next_attempt_at_ms = ts.saturating_add(delay_ms);
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(())
    }

    async fn confirm_in_flight_batch(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        in_flight: &StoredInvitePlanInFlight,
        commit_id_hex: &str,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<InFlightResolution, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        self.push_registration_share_queued = true;
        self.deliver_confirmed_batch_welcomes_if_owed(group_id, telemetry)
            .await;
        self.refresh_group(group_id);
        let ts = now_ms();
        for acct in &in_flight.members {
            set_member_status(
                plan,
                acct,
                StoredInvitePlanMemberStatus::Confirmed {
                    commit_id_hex: commit_id_hex.to_owned(),
                },
                ts,
            );
        }
        plan.in_flight = None;
        plan.held_reason = None;
        plan.retry_attempts = 0;
        plan.directory_incomplete_attempts = 0;
        plan.next_attempt_at_ms = ts;
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(InFlightResolution::Confirmed(commit_id_hex.to_owned()))
    }

    async fn reconcile_in_flight_batch(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<InFlightResolution, AppError> {
        let Some(in_flight) = plan.in_flight.clone() else {
            return Ok(InFlightResolution::None);
        };
        let _ = self.runtime.ensure_group_hydrated(group_id);

        if in_flight.state == StoredInvitePlanInFlightState::Publishing
            && let Some(commit_id_hex) = in_flight.commit_id_hex.as_deref()
        {
            let commit_bytes = hex::decode(commit_id_hex)?;
            let commit_id = MessageId::new(commit_bytes);

            let fanout_state = self
                .runtime
                .outbound_fanouts_for_group(group_id)?
                .into_iter()
                .find(|fanout| {
                    fanout.pending_origin_message_id() == Some(&commit_id)
                        || fanout.message_id() == &commit_id
                })
                .map(|fanout| fanout.mls_state());
            let is_pending_commit = self
                .runtime
                .pending_commit(group_id)?
                .is_some_and(|pending| pending.message_id == commit_id);

            if matches!(fanout_state, Some(FanoutMlsState::Pending(_))) || is_pending_commit {
                self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
                return Ok(InFlightResolution::StillPending);
            }

            let stored_msg_state = match self.engine_storage.get_message(&commit_id) {
                Ok(msg) => Some(msg.state),
                Err(cgka_traits::storage::StorageError::NotFound) => None,
                Err(error) => return Err(AppError::from(error)),
            };
            let confirmed = matches!(fanout_state, Some(FanoutMlsState::Confirmed))
                || matches!(stored_msg_state, Some(MessageState::Processed));
            if confirmed {
                return self
                    .confirm_in_flight_batch(group_id, plan, &in_flight, commit_id_hex, telemetry)
                    .await;
            }

            // Not pending and not explicitly confirmed -> check not-delivered
            // reason or rolled-back/pruned disposition against live roster.
            let not_delivered_reason = self
                .runtime
                .group_changes_not_delivered(group_id)?
                .into_iter()
                .find(|record| record.commit_id == commit_id)
                .map(|record| record.reason);
            let is_size_refusal = not_delivered_reason.as_deref() == Some("event_too_large");

            return self
                .reconcile_in_flight_against_roster(
                    group_id,
                    plan,
                    &in_flight,
                    (!is_size_refusal).then_some(commit_id_hex),
                    is_size_refusal,
                    telemetry,
                )
                .await;
        }

        // Crash in Staging state (before commit_id_hex was persisted) or Queued.
        let engine_busy = self.runtime.pending_commit(group_id)?.is_some()
            || self.runtime.has_queued_outbound_intents(group_id)?
            || self
                .runtime
                .epoch_state(group_id)
                .is_some_and(|state| state.is_resolving_local_publish());
        if engine_busy {
            self.hold_invite_plan_until(plan, IN_FLIGHT_POLL_INTERVAL_MS)?;
            return Ok(InFlightResolution::StillPending);
        }

        self.reconcile_in_flight_against_roster(group_id, plan, &in_flight, None, false, telemetry)
            .await
    }

    async fn reconcile_in_flight_against_roster(
        &mut self,
        group_id: &GroupId,
        plan: &mut StoredInvitePlan,
        in_flight: &StoredInvitePlanInFlight,
        pruned_publish_commit_hex: Option<&str>,
        is_size_refusal: bool,
        telemetry: Option<&PerformanceRecorder>,
    ) -> Result<InFlightResolution, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let current_members: HashSet<String> = self
            .runtime
            .members(group_id)
            .unwrap_or_default()
            .into_iter()
            .map(|member| hex::encode(member.id.as_slice()))
            .collect();

        // If a Publishing commit's fanout/message rows were already pruned,
        // no not-delivered refusal exists, and every batch member is now on
        // the roster, treat the batch as confirmed so Welcomes and push
        // registration updates still finish.
        if let Some(commit_id_hex) = pruned_publish_commit_hex
            && !in_flight.members.is_empty()
            && in_flight
                .members
                .iter()
                .all(|acct| current_members.contains(acct))
        {
            return self
                .confirm_in_flight_batch(group_id, plan, in_flight, commit_id_hex, telemetry)
                .await;
        }

        let ts = now_ms();
        let mut to_requeue = Vec::new();
        for acct in &in_flight.members {
            if current_members.contains(acct) {
                set_member_status(plan, acct, StoredInvitePlanMemberStatus::AlreadyMember, ts);
            } else {
                set_member_status(plan, acct, StoredInvitePlanMemberStatus::Pending, ts);
                to_requeue.push(acct.clone());
            }
        }
        plan.in_flight = None;
        plan.held_reason = None;
        if !to_requeue.is_empty() {
            if is_size_refusal && to_requeue.len() > 1 {
                let mid = to_requeue.len() / 2;
                let (left, right) = to_requeue.split_at(mid);
                plan.pending_batches.insert(
                    0,
                    StoredInvitePlanBatch {
                        members: right.to_vec(),
                        tree_mode: in_flight.tree_mode,
                    },
                );
                plan.pending_batches.insert(
                    0,
                    StoredInvitePlanBatch {
                        members: left.to_vec(),
                        tree_mode: in_flight.tree_mode,
                    },
                );
            } else if is_size_refusal && to_requeue.len() == 1 {
                set_member_status(
                    plan,
                    &to_requeue[0],
                    StoredInvitePlanMemberStatus::Failed(
                        StoredInvitePlanMemberFailure::EventTooLarge {
                            artifact: OversizedArtifact::Commit,
                            size_class: EventSizeClass::Under64Kib,
                        },
                    ),
                    ts,
                );
            } else {
                plan.pending_batches.insert(
                    0,
                    StoredInvitePlanBatch {
                        members: to_requeue,
                        tree_mode: in_flight.tree_mode,
                    },
                );
            }
        }
        plan.next_attempt_at_ms = ts;
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(InFlightResolution::Resolved)
    }

    async fn deliver_confirmed_batch_welcomes_if_owed(
        &mut self,
        group_id: &GroupId,
        telemetry: Option<&PerformanceRecorder>,
    ) {
        if self.unpublished_welcome_delivery.is_none()
            && let Ok(owed) = self.runtime.outstanding_welcome_deliveries()
        {
            let welcome_ids: Vec<MessageId> = owed
                .into_iter()
                .filter_map(|(welcome_group_id, msg)| {
                    (welcome_group_id == *group_id).then_some(msg.id)
                })
                .collect();
            if !welcome_ids.is_empty() {
                self.unpublished_welcome_delivery = Some(Box::new(UnpublishedWelcomeDelivery {
                    group_id: group_id.clone(),
                    audit_context: AuditEventContext::default(),
                    kind: UnpublishedWelcomeKind::Invite { welcome_ids },
                }));
            }
        }
        let _ = self.deliver_stashed_batch_welcomes(telemetry).await;
    }

    async fn deliver_stashed_batch_welcomes(
        &mut self,
        telemetry: Option<&PerformanceRecorder>,
    ) -> bool {
        if self.unpublished_welcome_delivery.is_none() {
            return false;
        }
        if self.detached_welcome_waves {
            self.start_unpublished_welcome_delivery(telemetry).await
        } else {
            let _ = self.drive_unpublished_welcome_delivery(telemetry).await;
            true
        }
    }

    fn handle_reactive_size_refusal(
        &self,
        plan: &mut StoredInvitePlan,
        ready_accounts: Vec<String>,
        tree_mode: StoredInviteTreeMode,
        artifact: OversizedArtifact,
        size_class: EventSizeClass,
        remaining_bisect_budget: &mut usize,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let ts = now_ms();
        plan.in_flight = None;
        plan.held_reason = None;

        if ready_accounts.len() > 1 && *remaining_bisect_budget > 0 {
            *remaining_bisect_budget -= 1;
            let mid = ready_accounts.len() / 2;
            let (left, right) = ready_accounts.split_at(mid);
            for acct in &ready_accounts {
                set_member_status(plan, acct, StoredInvitePlanMemberStatus::Pending, ts);
            }
            plan.pending_batches.insert(
                0,
                StoredInvitePlanBatch {
                    members: right.to_vec(),
                    tree_mode,
                },
            );
            plan.pending_batches.insert(
                0,
                StoredInvitePlanBatch {
                    members: left.to_vec(),
                    tree_mode,
                },
            );
            plan.next_attempt_at_ms = ts;
            plan.updated_at_ms = ts;
            recompute_plan_status(plan);
            storage.save_invite_plan(plan)?;
            return Ok(true);
        }

        // Single member batch (or bisect budget exhausted): record typed refusal.
        for acct in &ready_accounts {
            set_member_status(
                plan,
                acct,
                StoredInvitePlanMemberStatus::Failed(
                    StoredInvitePlanMemberFailure::EventTooLarge {
                        artifact,
                        size_class,
                    },
                ),
                ts,
            );
        }
        plan.next_attempt_at_ms = ts;
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(!plan.pending_batches.is_empty())
    }

    fn handle_non_size_stage_or_publish_error(
        &self,
        plan: &mut StoredInvitePlan,
        ready_accounts: Vec<String>,
        tree_mode: StoredInviteTreeMode,
        error: &AppError,
    ) -> Result<bool, AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        plan.in_flight = None;
        plan.held_reason = None;
        if let Some(failure) = member_failure_from_app_error(error) {
            for acct in &ready_accounts {
                set_member_status(
                    plan,
                    acct,
                    StoredInvitePlanMemberStatus::Failed(failure),
                    now_ms(),
                );
            }
            if matches!(
                failure,
                StoredInvitePlanMemberFailure::NotGroupAdmin
                    | StoredInvitePlanMemberFailure::GroupTerminal
                    | StoredInvitePlanMemberFailure::GroupUnavailable
            ) {
                self.fail_remaining_pending_members(plan, failure, Some(failure.kind_str()))?;
                return Ok(false);
            }
            let ts = now_ms();
            plan.retry_attempts = 0;
            plan.next_attempt_at_ms = ts;
            plan.updated_at_ms = ts;
            recompute_plan_status(plan);
            storage.save_invite_plan(plan)?;
            return Ok(!plan.pending_batches.is_empty());
        }

        // Transient error: cap consecutive attempts so one stuck batch cannot
        // starve later batches or follow-up plans forever.
        let ts = now_ms();
        plan.retry_attempts = plan.retry_attempts.saturating_add(1);
        if plan.retry_attempts >= MAX_STAGE_OR_PUBLISH_RETRIES {
            for acct in &ready_accounts {
                set_member_status(
                    plan,
                    acct,
                    StoredInvitePlanMemberStatus::Failed(
                        StoredInvitePlanMemberFailure::StageFailed,
                    ),
                    ts,
                );
            }
            plan.retry_attempts = 0;
            plan.next_attempt_at_ms = ts;
            if plan.pending_batches.is_empty() {
                plan.terminal_failure_kind = Some(error.privacy_safe_kind().to_owned());
            }
            plan.updated_at_ms = ts;
            recompute_plan_status(plan);
            storage.save_invite_plan(plan)?;
            tracing::warn!(
                target: "marmot_app::client",
                method = "drive_invite_plan",
                error_kind = error.privacy_safe_kind(),
                "invite plan batch exceeded transient retry cap; failing batch invitees"
            );
            return Ok(!plan.pending_batches.is_empty());
        }

        for acct in &ready_accounts {
            set_member_status(plan, acct, StoredInvitePlanMemberStatus::Pending, ts);
        }
        plan.pending_batches.insert(
            0,
            StoredInvitePlanBatch {
                members: ready_accounts,
                tree_mode,
            },
        );
        plan.next_attempt_at_ms = ts.saturating_add(retry_backoff_ms(plan.retry_attempts));
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        tracing::warn!(
            target: "marmot_app::client",
            method = "drive_invite_plan",
            error_kind = error.privacy_safe_kind(),
            retry_attempts = plan.retry_attempts,
            "invite plan batch deferred; retrying with backoff"
        );
        Ok(false)
    }

    fn fail_remaining_pending_members(
        &self,
        plan: &mut StoredInvitePlan,
        failure: StoredInvitePlanMemberFailure,
        terminal_failure_kind: Option<&str>,
    ) -> Result<(), AppError> {
        let storage = self.app.account_storage(&self.state.label)?.app_storage();
        let ts = now_ms();
        plan.in_flight = None;
        plan.held_reason = None;
        plan.retry_attempts = 0;
        plan.pending_batches.clear();
        plan.terminal_failure_kind = terminal_failure_kind.map(str::to_owned);
        for member in &mut plan.members {
            if matches!(
                member.status,
                StoredInvitePlanMemberStatus::Pending | StoredInvitePlanMemberStatus::InFlight
            ) {
                member.status = StoredInvitePlanMemberStatus::Failed(failure);
                member.updated_at_ms = ts;
            }
        }
        plan.updated_at_ms = ts;
        recompute_plan_status(plan);
        storage.save_invite_plan(plan)?;
        Ok(())
    }

    pub(crate) fn group_key_packages_by_account(
        &self,
        key_packages: &[KeyPackage],
    ) -> Result<HashMap<String, Vec<KeyPackage>>, AppError> {
        let mut by_account: HashMap<String, Vec<KeyPackage>> = HashMap::new();
        for kp in key_packages {
            let meta = self
                .runtime
                .key_package_metadata(kp)
                .map_err(SessionError::from)?;
            by_account
                .entry(meta.credential_identity_hex.to_ascii_lowercase())
                .or_default()
                .push(kp.clone());
        }
        Ok(by_account)
    }

    async fn resolve_batch_key_packages(
        &self,
        group_id: &GroupId,
        accounts: &[String],
    ) -> Result<ResolvedMemberKeyPackages, AppError> {
        let requirements = self
            .runtime
            .invite_key_package_requirements(group_id)
            .map_err(SessionError::from)?;
        Ok(self
            .app
            .directory()
            .resolve_compatible_member_key_packages(
                accounts.to_vec(),
                &requirements,
                MemberResolutionPurpose::CommitFresh,
                MemberResolutionPolicy::Partial,
            )
            .await?)
    }

    async fn warm_limits_for_group_and_accounts<'a>(
        &self,
        group_id: &GroupId,
        accounts: impl IntoIterator<Item = &'a str>,
    ) {
        let mut endpoints: Vec<TransportEndpoint> = Vec::new();
        for route in self.routing.group_subscriptions() {
            if route.group_id == *group_id && route.retained_since.is_none() {
                for endpoint in route.endpoints {
                    if !endpoints.contains(&endpoint) {
                        endpoints.push(endpoint);
                    }
                }
            }
        }
        for account in accounts {
            if let Ok(bytes) = hex::decode(account)
                && let Ok(target) = self.routing.inbox_target(&MemberId::new(bytes))
            {
                for endpoint in target.endpoints() {
                    if !endpoints.contains(endpoint) {
                        endpoints.push(endpoint.clone());
                    }
                }
            }
        }
        if !endpoints.is_empty() {
            self.adapter.warm_event_limits(&endpoints).await;
        }
    }

    fn build_inline_invite_batches(
        &self,
        group_id: &GroupId,
        initial_admins: &[MemberId],
        member_outcomes: &[MemberResolutionOutcome],
        kps_by_account: &HashMap<String, Vec<KeyPackage>>,
    ) -> Result<Vec<Vec<String>>, AppError> {
        let limits = self.adapter.event_size_limits();
        let existing_leaves = self.runtime.members(group_id)?.len();
        let admin_set: HashSet<String> = initial_admins
            .iter()
            .map(|admin| hex::encode(admin.as_slice()))
            .collect();

        let group_route = self
            .routing
            .group_subscriptions()
            .into_iter()
            .find(|route| route.group_id == *group_id && route.retained_since.is_none());
        let group_endpoints: Vec<TransportEndpoint> = match group_route {
            Some(route) => {
                let target = TransportPublishTarget::Group {
                    group_id: route.group_id,
                    transport_group_id: route.transport_group_id,
                    endpoints: route.endpoints,
                };
                limits.publish_endpoints(&target)
            }
            None => Vec::new(),
        };
        let group_bounds = limit_bounds_for_endpoints(limits.as_ref(), &group_endpoints);

        let mut seen = BTreeSet::new();
        let mut sizing_inputs = Vec::new();
        for outcome in member_outcomes {
            if outcome.status != MemberResolutionStatus::Selected {
                continue;
            }
            let acct = outcome.account_id_hex.to_ascii_lowercase();
            if !seen.insert(acct.clone()) {
                continue;
            }
            let Some(kps) = kps_by_account.get(&acct) else {
                continue;
            };
            let kp_lens = kps.iter().map(|kp| kp.bytes.len()).collect::<Vec<_>>();
            let inbox_bounds = hex::decode(&acct)
                .ok()
                .and_then(|bytes| self.routing.inbox_target(&MemberId::new(bytes)).ok())
                .map(|target| {
                    let endpoints = limits.publish_endpoints(&target);
                    limit_bounds_for_endpoints(limits.as_ref(), &endpoints)
                })
                .unwrap_or(TargetLimitBounds {
                    target_bytes: COMMIT_SIZE_FLOOR_BYTES,
                    known_max_bytes: None,
                });
            sizing_inputs.push(InviteeSizingInput {
                account_id_hex: acct.clone(),
                kp_lens,
                initial_admin: admin_set.contains(&acct),
                inbox_target_welcome_bytes: inbox_bounds.target_bytes,
                inbox_known_max_welcome_bytes: inbox_bounds.known_max_bytes,
            });
        }

        Ok(plan_inline_invite_batches(
            existing_leaves,
            group_bounds.target_bytes,
            group_bounds.known_max_bytes,
            &sizing_inputs,
        ))
    }
}

fn sync_member_outcomes_from_plan(
    plan: &StoredInvitePlan,
    member_outcomes: &mut [MemberResolutionOutcome],
) {
    let failures: HashMap<&str, MemberResolutionStatus> = plan
        .members
        .iter()
        .filter_map(|member| match member.status {
            StoredInvitePlanMemberStatus::Failed(failure) => {
                resolution_status_from_member_failure(failure)
                    .map(|status| (member.account_id_hex.as_str(), status))
            }
            _ => None,
        })
        .collect();
    for outcome in member_outcomes {
        let acct = outcome.account_id_hex.to_ascii_lowercase();
        if let Some(&status) = failures.get(acct.as_str()) {
            outcome.status = status;
            outcome.selected_device_count = 0;
        }
    }
}

fn take_initial_kps_if_complete(
    initial: &mut Option<HashMap<String, Vec<KeyPackage>>>,
    accounts: &[String],
) -> Option<HashMap<String, Vec<KeyPackage>>> {
    let available = initial.take()?;
    if accounts.iter().all(|acct| available.contains_key(acct)) {
        Some(available)
    } else {
        None
    }
}

fn plan_admin_map(plan: &StoredInvitePlan) -> HashMap<String, bool> {
    plan.members
        .iter()
        .map(|member| (member.account_id_hex.clone(), member.initial_admin))
        .collect()
}

fn set_member_status(
    plan: &mut StoredInvitePlan,
    account_id_hex: &str,
    status: StoredInvitePlanMemberStatus,
    updated_at_ms: u64,
) {
    if let Some(member) = plan
        .members
        .iter_mut()
        .find(|member| member.account_id_hex == account_id_hex)
    {
        member.status = status;
        member.updated_at_ms = updated_at_ms;
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    fn sized_invitee(
        account_id_hex: &str,
        target_welcome: usize,
        max_welcome: Option<usize>,
    ) -> InviteeSizingInput {
        InviteeSizingInput {
            account_id_hex: account_id_hex.to_owned(),
            kp_lens: vec![380],
            initial_admin: false,
            inbox_target_welcome_bytes: target_welcome,
            inbox_known_max_welcome_bytes: max_welcome,
        }
    }

    #[test]
    fn estimate_inline_welcome_aligns_with_founding_welcome_boundary() {
        let two_members = estimate_inline_welcome_json_bytes(1, &[380]);
        assert!(
            two_members < 10_000,
            "unexpected 2-member estimate: {two_members}"
        );

        let fifty_kps = vec![380; 50];
        let fifty_one = estimate_inline_welcome_json_bytes(1, &fifty_kps);
        assert!(
            fifty_one <= COMMIT_SIZE_FLOOR_BYTES,
            "expected ~51 members to stay <= 64 KiB floor, got {fifty_one}"
        );

        let fifty_six_kps = vec![380; 56];
        let fifty_seven = estimate_inline_welcome_json_bytes(1, &fifty_six_kps);
        assert!(
            fifty_seven > COMMIT_SIZE_FLOOR_BYTES,
            "expected 57 members to exceed 64 KiB floor, got {fifty_seven}"
        );
    }

    #[test]
    fn small_invite_stays_single_batch_and_tight_limit_splits_preserving_order() {
        let small = vec![
            sized_invitee("aa", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("bb", COMMIT_SIZE_FLOOR_BYTES, None),
        ];
        let batches = plan_inline_invite_batches(1, COMMIT_SIZE_FLOOR_BYTES, None, &small);
        assert_eq!(batches, vec![vec!["aa".to_owned(), "bb".to_owned()]]);

        // Tighten group relay limit to force multi-batch splitting across 6 invitees.
        let six = vec![
            sized_invitee("01", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("02", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("03", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("04", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("05", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("06", COMMIT_SIZE_FLOOR_BYTES, None),
        ];
        let single_commit = estimate_add_commit_json_bytes(1, &[380], false);
        let split = plan_inline_invite_batches(
            1,
            single_commit.saturating_add(400),
            Some(single_commit.saturating_add(400)),
            &six,
        );
        assert!(split.len() >= 3, "expected multiple batches, got {split:?}");
        let flattened: Vec<String> = split.into_iter().flatten().collect();
        assert_eq!(flattened, vec!["01", "02", "03", "04", "05", "06"]);
    }

    #[test]
    fn tight_singleton_invitee_isolates_as_singleton_batch_without_blocking_neighbors() {
        let mut inputs = vec![
            sized_invitee("valid-1", COMMIT_SIZE_FLOOR_BYTES, None),
            sized_invitee("too-tiny-inbox", 2_000, Some(2_000)),
            sized_invitee("valid-2", COMMIT_SIZE_FLOOR_BYTES, None),
        ];
        inputs[2].initial_admin = true;
        let batches = plan_inline_invite_batches(1, COMMIT_SIZE_FLOOR_BYTES, None, &inputs);
        assert_eq!(
            batches,
            vec![
                vec!["valid-1".to_owned()],
                vec!["too-tiny-inbox".to_owned()],
                vec!["valid-2".to_owned()],
            ]
        );
    }
}

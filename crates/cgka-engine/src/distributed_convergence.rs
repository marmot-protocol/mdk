//! Engine entry point for stored-message distributed convergence.
//!
//! # Removed-marker lifecycle
//!
//! `Group.removed` realizes the local member's own removal
//! (member-departure.md, "Realizing removal"): it is set when an accepted
//! commit on the selected canonical branch removes our leaf — on the direct
//! seam, via `realize_self_eviction`, or in `emit_convergence_events` here —
//! and it clears in exactly two ways: an authenticated re-join
//! (`do_join_welcome`), or branch selection superseding the removal that set
//! it. A superseded removal was never canonically applied, so it "MUST NOT
//! remain visible to the application as a completed change" (convergence.md,
//! "Applying the selected branch"); member-departure.md's "terminal for that
//! group copy" rule presumes the removal stays canonical (clarification
//! tracked in marmot-protocol/marmot#220). A supersession reorg normally
//! restores the pre-removal record wholesale from the retained anchor (the
//! anchor predates the marker write); the explicit reconciliation in
//! `emit_convergence_events` is the state-derived inverse of
//! `realize_self_eviction` for markers no anchor restore can see, and it
//! clears only when the canonical roster AND the live MLS state both record
//! our active membership. Outbound intents purged at realization stay purged
//! — the app re-issues sends against the reopened send gate.

use std::collections::{BTreeMap, HashSet};

use crate::canonicalization::{
    CanonicalizationError, CanonicalizationPolicy, CanonicalizationResult, CanonicalizationState,
    ConvergenceStatus, InvalidatedAppMessageReason, MessageKind,
};
use crate::convergence_clock::ConvergenceTime;
use crate::convergence_input::{
    ClassifiedConvergenceInput, ConvergenceInputContext, role_for_content_kind,
    scan_selection_relevance,
};
use crate::engine::Engine;
use crate::openmls_projection::{
    AppliedGroupChanges, OpenMlsContentKind, OpenMlsProjectionError, OpenMlsReplayObservation,
    ReplayProfilePolicy, StoredCanonicalizationOptions,
    apply_openmls_canonicalization_result_with_profile_policy,
    canonicalize_stored_openmls_messages_with_profile_policy,
    ensure_group_epoch_snapshot_retained_at_epoch, openmls_canonicalization_dispositions,
    project_mls_message, retain_current_group_epoch_snapshot,
    retire_stale_convergence_deferred_commits,
};
use std::sync::atomic::{AtomicU64, Ordering};

use cgka_traits::convergence_pass::{
    ConvergenceCutoffCause, ConvergencePassMember, ConvergencePassMemberRole, ConvergencePassPhase,
    ConvergencePassRetry, ConvergencePassStep, DurableConvergencePass,
};
use cgka_traits::engine::{AppMessageInvalidationReason, GroupEvent, GroupStateInvalidationReason};
use cgka_traits::engine_state::EpochState;
use cgka_traits::error::EngineError;
use cgka_traits::message::{MessageRecord, MessageState, StoredMessagePayload};
use cgka_traits::storage::{OpenMlsContentFilter, StorageError, StorageProvider};
use cgka_traits::transport::TransportMessage;
use cgka_traits::types::{EpochId, GroupId, MemberId, MessageId};
use marmot_forensics::{AuditConvergenceContext, AuditEventContext, ConvergencePhase};
use sha2::{Digest, Sha256};

/// Process-wide monotonic counter making each convergence run id unique even
/// when two runs share a group and tip epoch.
static CONVERGENCE_RUN_SEQ: AtomicU64 = AtomicU64::new(0);

/// Opaque, stable-per-run convergence run id. Salted hash so it never embeds the
/// plaintext group id (mirrors the fork-recovery snapshot-name precedent).
fn convergence_run_id(group_id: &GroupId, current_tip_epoch: u64) -> String {
    let seq = CONVERGENCE_RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(b"cgka-engine-convergence-run/v1");
    hasher.update(group_id.as_slice());
    hasher.update(current_tip_epoch.to_be_bytes());
    hasher.update(seq.to_be_bytes());
    format!("conv-{}", hex::encode(&hasher.finalize()[..8]))
}

/// Build an audit context carrying the convergence run id and lifecycle phase.
fn convergence_run_context(run_id: &str, phase: ConvergencePhase) -> AuditEventContext {
    AuditEventContext {
        convergence: Some(AuditConvergenceContext {
            run_id: run_id.to_string(),
            phase: Some(phase),
            inferred: None,
        }),
        ..AuditEventContext::default()
    }
}

use crate::openmls_projection::engine_projection_error;

fn storage_projection_error(error: StorageError) -> OpenMlsProjectionError {
    OpenMlsProjectionError::Storage(format!("{error:?}"))
}

/// Delay before the second attempt at a frozen batch that failed (mdk#2684).
/// Each further failure doubles it, up to [`CONVERGENCE_PASS_RETRY_MAX_MS`].
pub const CONVERGENCE_PASS_RETRY_BASE_MS: u64 = 1_000;
/// Longest wait between two attempts at a failing frozen batch.
pub const CONVERGENCE_PASS_RETRY_MAX_MS: u64 = 300_000;
/// Consecutive failed attempts after which a frozen batch parks. A parked pass
/// waits for new selection input or an explicit retry.
pub const CONVERGENCE_PASS_PARK_AFTER_FAILURES: u32 = 12;

fn convergence_pass_retry_delay_ms(failed_attempts: u32) -> u64 {
    let doublings = failed_attempts.saturating_sub(1).min(31);
    CONVERGENCE_PASS_RETRY_BASE_MS
        .saturating_mul(1_u64 << doublings)
        .min(CONVERGENCE_PASS_RETRY_MAX_MS)
}

/// Low-cardinality class of a failed attempt's error, for audit records.
fn projection_error_kind(error: &OpenMlsProjectionError) -> &'static str {
    match error {
        OpenMlsProjectionError::Decode(_) => "decode",
        OpenMlsProjectionError::EmptyCandidatePath(_) => "empty_candidate_path",
        OpenMlsProjectionError::CandidatePathDidNotCommit(_) => "candidate_path_did_not_commit",
        OpenMlsProjectionError::UnsupportedMessageKind(_) => "unsupported_message_kind",
        OpenMlsProjectionError::MissingGroup => "missing_group",
        OpenMlsProjectionError::Snapshot(_) => "snapshot",
        OpenMlsProjectionError::Replay(_) => "replay",
        OpenMlsProjectionError::RejectedProposal { .. } => "rejected_proposal",
        OpenMlsProjectionError::UnauthorizedCommit { .. } => "unauthorized_commit",
        OpenMlsProjectionError::InvalidCommit { .. } => "invalid_commit",
        OpenMlsProjectionError::Serialize(_) => "serialize",
        OpenMlsProjectionError::Storage(_) => "storage",
        OpenMlsProjectionError::InvalidPolicy(_) => "invalid_policy",
        OpenMlsProjectionError::ReplayBudgetExceeded => "replay_budget_exceeded",
        OpenMlsProjectionError::MissingOwnCommitCheckpoint => "missing_own_commit_checkpoint",
        OpenMlsProjectionError::CheckpointStateMismatch => "checkpoint_state_mismatch",
    }
}

/// An attempt at a frozen batch that stopped before its apply committed.
struct ConvergencePassFailure {
    step: ConvergencePassStep,
    error: OpenMlsProjectionError,
}

impl ConvergencePassFailure {
    fn at(step: ConvergencePassStep) -> impl Fn(OpenMlsProjectionError) -> Self {
        move |error| Self { step, error }
    }
}

/// How an attempt at a frozen batch ended, short of a failure.
enum FrozenPassResolution {
    /// The search used up this slice's budget; the continuation is kept.
    Yielded,
    /// The pass halted or completed with nothing to apply.
    Finished(Box<CanonicalizationResult>),
    /// The selected result is durably applied; the caller announces it.
    Applied(Box<AppliedConvergencePass>),
}

/// What a committed apply leaves for the post-commit announcements.
struct AppliedConvergencePass {
    result: CanonicalizationResult,
    completed_pass: DurableConvergencePass,
    disposition_transitions: Vec<(
        crate::openmls_projection::OpenMlsCanonicalizationDisposition,
        MessageState,
    )>,
    pre_apply_commit_states: BTreeMap<String, (MessageState, EpochId)>,
    group_changes: Vec<AppliedGroupChanges>,
    application_events: Vec<GroupEvent>,
    membership_effects: Option<crate::membership_effects::CanonicalMembershipEffects>,
    indexed_route: Option<Vec<u8>>,
}

#[cfg(feature = "test-policy-overrides")]
fn apply_test_settlement_override(
    pass: &mut DurableConvergencePass,
    policy: &CanonicalizationPolicy,
) {
    if policy.settlement_quiescence_ms != 0 {
        return;
    }

    // Test harnesses intentionally mutate the otherwise pinned process policy
    // to make settlement immediate.
    pass.quiescence_deadline_monotonic_ms = pass
        .opened_monotonic_ms
        .saturating_add(policy.settlement_quiescence_ms);
    pass.absolute_deadline_monotonic_ms = pass
        .opened_monotonic_ms
        .saturating_add(policy.max_convergence_pass_ms);
    pass.quiescence_deadline_wall_ms = pass
        .opened_wall_ms
        .saturating_add(policy.settlement_quiescence_ms);
    pass.absolute_deadline_wall_ms = pass
        .opened_wall_ms
        .saturating_add(policy.max_convergence_pass_ms);
}

/// Apply the effective process policy and restart rebase used by convergence
/// scheduling to an already-loaded durable pass.
///
/// The policy-override rewrite does not independently request a storage write.
/// The returned flag names only a restart rebase that the production loader
/// must persist (including the whole normalized pass); read-only conformance
/// views consume the same normalized copy without writing it.
pub(crate) fn normalize_convergence_pass_for_runtime(
    pass: &mut DurableConvergencePass,
    policy: &CanonicalizationPolicy,
    now: ConvergenceTime,
    convergence_clock_instance_id: u64,
) -> bool {
    #[cfg(feature = "test-policy-overrides")]
    apply_test_settlement_override(pass, policy);
    #[cfg(not(feature = "test-policy-overrides"))]
    let _ = policy;

    if pass.clock_instance_id == convergence_clock_instance_id {
        return false;
    }
    if pass.phase != ConvergencePassPhase::Collecting {
        // A frozen batch keeps one process-local instant: the next attempt
        // after a failure. Rebase it from its wall twin, never waiting longer
        // than the delay that failure was granted, so a wall clock stepped
        // back cannot stretch the backoff.
        let Some(retry) = pass.retry.as_mut() else {
            return false;
        };
        let remaining = retry
            .next_attempt_wall_ms
            .saturating_sub(now.wall_ms)
            .min(convergence_pass_retry_delay_ms(retry.failed_attempts));
        retry.next_attempt_monotonic_ms = now.monotonic_ms.saturating_add(remaining);
        retry.next_attempt_wall_ms = now.wall_ms.saturating_add(remaining);
        pass.clock_instance_id = convergence_clock_instance_id;
        return true;
    }

    // A process-local monotonic deadline cannot survive restart. Rebase every
    // build from the durable millisecond wall deadlines. A backwards wall jump
    // fails closed by making the cutoff due immediately.
    let backwards = now.wall_ms < pass.opened_wall_ms;
    let quiescence_remaining = if backwards {
        0
    } else {
        pass.quiescence_deadline_wall_ms.saturating_sub(now.wall_ms)
    };
    let absolute_remaining = if backwards {
        0
    } else {
        pass.absolute_deadline_wall_ms.saturating_sub(now.wall_ms)
    };
    pass.clock_instance_id = convergence_clock_instance_id;
    pass.opened_monotonic_ms = now
        .monotonic_ms
        .saturating_sub(now.wall_ms.saturating_sub(pass.opened_wall_ms));
    pass.quiescence_deadline_monotonic_ms = now.monotonic_ms.saturating_add(quiescence_remaining);
    pass.absolute_deadline_monotonic_ms = now.monotonic_ms.saturating_add(absolute_remaining);
    true
}

enum FrozenPassVerificationError {
    Storage(StorageError),
    Integrity,
}

/// What a failed batch's check for new selection input decided.
enum FailedPassCheck {
    /// The batch stands as loaded.
    Kept,
    /// The batch reopened as this collecting pass, or was dropped because its
    /// reseed opens none.
    Reopened(Option<DurableConvergencePass>),
}

/// The source epoch of a stored commit or proposal row that a reseed would
/// weigh in branch selection, or `None` for any other row, one that does not
/// decode among them.
fn stored_selection_input_epoch(record: &MessageRecord) -> Option<u64> {
    let payload = StoredMessagePayload::decode(&record.payload).ok()?;
    let projection = project_mls_message(&payload.as_openmls_wire()?.payload).ok()?;
    let source_epoch = projection.source_epoch?;
    let input = ClassifiedConvergenceInput::from_projection(
        projection.kind,
        source_epoch,
        record.state,
        projection.message_digest,
    )?;
    matches!(
        input.role,
        ConvergencePassMemberRole::CommitEdge | ConvergencePassMemberRole::ProposalDependency
    )
    .then_some(source_epoch)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConvergenceAdmissionOutcome {
    Retained,
    Admitted,
    Frozen,
    FrozenIntegrityFailure,
}

struct ConvergencePassCandidate {
    member: ConvergencePassMember,
    input: ClassifiedConvergenceInput,
    /// A locally authored application, which replay never decrypts.
    own_application: bool,
}

impl From<StorageError> for FrozenPassVerificationError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl<S: StorageProvider> Engine<S> {
    /// Prepare a group's durable pass for runtime scheduling and return its
    /// remaining process-local cutoff delay.
    ///
    /// This is intentionally a command, not a diagnostic query: when eligible
    /// retained input exists it may open a pass, discard one left behind by an
    /// advanced tip, consume a dormant fairness slot, or persist restart deadline
    /// rebasing before returning the delay. Runnable canonical applications
    /// report `Some(0)` without opening a pass or gating outbound work.
    pub fn prepare_convergence_cutoff_delay_ms(
        &mut self,
        group_id: &GroupId,
    ) -> Result<Option<u64>, OpenMlsProjectionError> {
        // Convergence scheduling for a seeded-but-unhydrated group promotes
        // it first (mdk#1161); a hydration failure quarantines it and the
        // gate below reports no work.
        let _ = self.ensure_hydrated(group_id);
        if self.ensure_group_live(group_id).is_err() {
            return Ok(None);
        }
        // A host advance never converges a removed or disbanded copy, so a
        // pass opened here could never freeze and would read as due on every
        // read: a rival left unresolved when the removal was realized must
        // not keep the copy scheduled.
        if self
            .live_group_record(group_id)
            .is_ok_and(|group| group.is_terminal())
        {
            return Ok(None);
        }
        let tip = self.convergence_tip_epoch(group_id)?;
        let policy = self.convergence_policy_for_group(group_id)?;
        let now = self.convergence_now();
        let (pass, opened) = self.load_or_open_convergence_pass(group_id, tip, &policy, now)?;
        if opened {
            crate::test_crash_hooks::pause_if_requested("convergence-pass-collecting-durable");
        }
        Ok(match pass {
            Some(pass) if pass.phase == ConvergencePassPhase::Collecting => {
                Some(pass.cutoff_monotonic_ms().saturating_sub(now.monotonic_ms))
            }
            // A parked batch makes no attempt of its own; new selection input
            // or an explicit retry wakes it (mdk#2684). It still gates every
            // later arm, as any active pass does.
            Some(pass) if pass.is_parked() => None,
            Some(pass) if pass.is_active() => Some(pass.retry.as_ref().map_or(0, |retry| {
                retry
                    .next_attempt_monotonic_ms
                    .saturating_sub(now.monotonic_ms)
            })),
            // RawTransport applications do not open a convergence pass. A
            // failed lifecycle replay still needs a scheduler edge,
            // after existing pass deadlines and pending-publication gates.
            _ if self.pending_confirmation_replays.contains(group_id)
                && self
                    .epoch_manager
                    .state(group_id)
                    .is_none_or(|state| matches!(state, EpochState::Stable { .. }))
                && {
                    let group = self
                        .live_group_record(group_id)
                        .map_err(engine_projection_error)?;
                    !group.is_terminal() && !group.unrecoverable
                } =>
            {
                Some(0)
            }
            _ if self
                .has_pending_canonical_applications(group_id)
                .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))? =>
            {
                Some(0)
            }
            _ => None,
        })
    }

    /// Whether this group's active pass spent its failure budget and waits for
    /// new selection input or an explicit retry (mdk#2684). Hosts show it as
    /// the group's status and leave the group unscheduled while it holds.
    ///
    /// A group the engine has not validated, quarantined or not yet hydrated,
    /// reports no park and its pass is not read, as the other scheduling reads
    /// report no work for it; hydration happens at the next schedule read.
    pub fn convergence_pass_parked(&self, group_id: &GroupId) -> Result<bool, StorageError> {
        if self.ensure_group_live(group_id).is_err() {
            return Ok(false);
        }
        Ok(self
            .storage
            .convergence_pass(group_id)?
            .is_some_and(|pass| pass.is_parked()))
    }

    /// Let a frozen batch that failed run its next attempt now (mdk#2684).
    ///
    /// The host calls this for a user's explicit retry. It grants one attempt
    /// and keeps the failure count, so a parked batch that fails again parks
    /// again at once instead of starting a fresh budget. Returns whether a
    /// failed batch was due for it.
    ///
    /// A seeded-but-unhydrated group is promoted first. A group that is
    /// quarantined, or that fails that hydration and is quarantined by it,
    /// has no batch to retry and its stored pass is left as it was.
    pub fn retry_failed_convergence_pass(
        &mut self,
        group_id: &GroupId,
    ) -> Result<bool, StorageError> {
        let _ = self.ensure_hydrated(group_id);
        if self.ensure_group_live(group_id).is_err() {
            return Ok(false);
        }
        let Some(mut pass) = self.storage.convergence_pass(group_id)? else {
            return Ok(false);
        };
        if !pass.is_active() {
            return Ok(false);
        }
        let now = self.convergence_now();
        let Some(retry) = pass.retry.as_mut() else {
            return Ok(false);
        };
        let was_parked = retry.is_parked();
        retry.next_attempt_monotonic_ms = now.monotonic_ms;
        retry.next_attempt_wall_ms = now.wall_ms;
        retry.parked_at_wall_ms = None;
        let failed_attempts = retry.failed_attempts;
        pass.clock_instance_id = self.convergence_clock_instance_id;
        self.storage.put_convergence_pass(&pass)?;
        self.audit_group(
            group_id,
            marmot_forensics::AuditEventKind::ConvergenceRunState {
                phase: ConvergencePhase::Waiting,
                current_tip_epoch: Some(pass.base_epoch.0),
                retained_anchor_horizon: None,
                reason: Some("pass_retry_requested".to_string()),
                error_kind: None,
            },
        );
        tracing::info!(
            target: "cgka_engine::distributed_convergence",
            method = "retry_failed_convergence_pass",
            failed_attempts,
            was_parked,
            "explicit retry of a failed convergence pass"
        );
        self.schedule_pending_convergence_group(group_id);
        Ok(true)
    }

    /// Install the process-wide convergence policy.
    ///
    /// Normal builds accept only the pinned v1 baseline. Test harnesses built
    /// with `test-policy-overrides` may override it for instant settlement and
    /// rewind probes, but still require the witness-override bound and
    /// `app_message_past_epoch_limit == max_past_epochs`.
    pub fn set_convergence_policy(
        &mut self,
        policy: CanonicalizationPolicy,
    ) -> Result<(), OpenMlsProjectionError> {
        self.accept_convergence_policy(&policy)?;
        self.convergence_policy = policy;
        self.audit_engine_context();
        Ok(())
    }

    /// Persist a per-group convergence policy.
    ///
    /// Same acceptance rules as [`Self::set_convergence_policy`]. Under v1 the
    /// policy is not group-negotiated; normal builds reject any non-baseline
    /// value so a stored override cannot fork honest clients.
    pub fn set_group_convergence_policy(
        &mut self,
        group_id: &GroupId,
        policy: CanonicalizationPolicy,
    ) -> Result<(), OpenMlsProjectionError> {
        // Promote a seeded-but-unhydrated group first (mdk#1161) so the audit
        // context snapshot below reads validated state; a hydration failure
        // quarantines and the write proceeds as it does for quarantined
        // groups today (the policy is durable config, not group state).
        let _ = self.ensure_hydrated(group_id);
        // Unlike the other reasons, a failed rewind restore (mdk#3272) kept a
        // snapshot that carries the policy row, and the next open restores it,
        // so a write now would be silently undone.
        if self.quarantined_reason(group_id)
            == Some(cgka_traits::engine::GroupHydrationQuarantineReason::RewindRestoreFailed)
        {
            return Err(OpenMlsProjectionError::MissingGroup);
        }
        self.accept_convergence_policy(&policy)?;
        self.storage
            .put_convergence_policy(group_id, &encode_convergence_policy(&policy)?)
            .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?;
        self.invalidate_deferred_peel_candidate_cache(group_id);
        let mut context = self
            .audit_group_context_snapshot(group_id)
            .unwrap_or_default();
        context.convergence_max_rewind_commits = Some(policy.convergence.max_rewind_commits);
        self.audit_group(
            group_id,
            marmot_forensics::AuditEventKind::GroupContext {
                reason: "set_group_convergence_policy".to_string(),
                context,
            },
        );
        Ok(())
    }

    /// Fail closed before a policy can drive branch selection or be persisted.
    fn accept_convergence_policy(
        &self,
        policy: &CanonicalizationPolicy,
    ) -> Result<(), OpenMlsProjectionError> {
        policy
            .ensure_acceptable(self.max_past_epochs)
            .map_err(|e| OpenMlsProjectionError::InvalidPolicy(e.to_string()))
    }

    /// Hex ids of a pass's members that `seen_message_ids` holds, for the
    /// convergence `CanonicalizationState`.
    ///
    /// Canonicalization asks the seen set only about the inputs it loads, and
    /// those are the frozen members: graph seeding reads each member's record,
    /// and a stored row's inner message id is its record key. Encoding just
    /// the members keeps this O(members). Encoding the whole set (up to 100k
    /// ids, most of them delivered applications) cost every pass that followed
    /// an ingest a full re-encode (mdk#2330).
    fn seen_pass_members_hex(
        &self,
        members: &[MessageId],
    ) -> std::sync::Arc<std::collections::BTreeSet<String>> {
        std::sync::Arc::new(
            members
                .iter()
                .filter(|message_id| self.seen_message_ids.contains(message_id))
                .map(|message_id| hex::encode(message_id.as_slice()))
                .collect(),
        )
    }

    /// Load and accept the group's convergence policy without the live-group
    /// gate. Used by hydration while a group is still quarantined (it must
    /// inspect pending convergence work before clearing quarantine).
    pub(crate) fn convergence_policy_for_group_ungated(
        &self,
        group_id: &GroupId,
    ) -> Result<CanonicalizationPolicy, OpenMlsProjectionError> {
        self.convergence_policy_for_group_on_storage(&self.storage, group_id)
    }

    pub(crate) fn convergence_policy_for_group_on_storage(
        &self,
        storage: &S,
        group_id: &GroupId,
    ) -> Result<CanonicalizationPolicy, OpenMlsProjectionError> {
        let Some(policy_bytes) = storage
            .convergence_policy(group_id)
            .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?
        else {
            // Validate the in-memory default too, so a bad policy set via
            // `set_convergence_policy` fails closed at read rather than driving
            // branch selection.
            let policy = self.convergence_policy.clone();
            self.accept_convergence_policy(&policy)?;
            return Ok(policy);
        };
        let policy = decode_convergence_policy(&policy_bytes)?;
        self.accept_convergence_policy(&policy)?;
        Ok(policy)
    }

    pub(crate) fn retain_current_epoch_snapshot_on_storage(
        &self,
        storage: &S,
        group_id: &GroupId,
    ) -> Result<(), cgka_traits::error::EngineError> {
        let policy = self
            .convergence_policy_for_group_on_storage(storage, group_id)
            .map_err(|error| {
                cgka_traits::error::EngineError::Backend(format!(
                    "load convergence policy: {error}"
                ))
            })?;
        retain_current_group_epoch_snapshot(
            storage,
            group_id,
            policy.convergence.max_rewind_commits,
        )
        .map_err(cgka_traits::error::EngineError::Storage)
    }

    pub(crate) fn ensure_epoch_snapshot_retained_on_storage(
        &self,
        storage: &S,
        group_id: &GroupId,
        epoch: u64,
        force_refresh: bool,
    ) -> Result<(), cgka_traits::error::EngineError> {
        let policy = self
            .convergence_policy_for_group_on_storage(storage, group_id)
            .map_err(|error| {
                cgka_traits::error::EngineError::Backend(format!(
                    "load convergence policy: {error}"
                ))
            })?;
        ensure_group_epoch_snapshot_retained_at_epoch(
            storage,
            group_id,
            epoch,
            policy.convergence.max_rewind_commits,
            force_refresh,
        )
        .map_err(cgka_traits::error::EngineError::Storage)
    }

    pub(crate) fn convergence_policy_for_group(
        &self,
        group_id: &GroupId,
    ) -> Result<CanonicalizationPolicy, OpenMlsProjectionError> {
        // Quarantined groups are hidden from every live surface (mdk#364): do
        // not read or return a default/stored policy that could drive rewind
        // retention or branch selection.
        self.ensure_group_live(group_id).map_err(|e| match e {
            cgka_traits::error::EngineError::UnknownGroup(_) => {
                OpenMlsProjectionError::MissingGroup
            }
            other => OpenMlsProjectionError::Storage(format!("{other}")),
        })?;
        self.convergence_policy_for_group_ungated(group_id)
    }

    #[doc(hidden)]
    pub fn buffer_openmls_convergence_message_at(
        &mut self,
        group_id: &GroupId,
        message: TransportMessage,
        monotonic_ms: u64,
    ) -> Result<(), OpenMlsProjectionError> {
        // See `buffer_openmls_convergence_message` (mdk#1161).
        self.ensure_hydrated_for_convergence(group_id)?;
        self.buffer_openmls_convergence_message_with_time(
            group_id,
            message,
            ConvergenceTime {
                monotonic_ms,
                wall_ms: self.convergence_now().wall_ms,
            },
            None,
        )
    }

    /// Buffer convergence input using the installed dual clock.
    pub fn buffer_openmls_convergence_message(
        &mut self,
        group_id: &GroupId,
        message: TransportMessage,
    ) -> Result<(), OpenMlsProjectionError> {
        // Promote a seeded-but-unhydrated group before persisting convergence
        // input against it (mdk#1161): the group's interrupted probe/apply
        // recovery must run before any of its stored state is extended.
        self.ensure_hydrated_for_convergence(group_id)?;
        self.buffer_openmls_convergence_message_with_time(
            group_id,
            message,
            self.convergence_now(),
            None,
        )
    }

    /// Fail-closed hydration promotion for the public convergence-buffering
    /// entry points (mdk#1161): a failed promotion quarantines the group and
    /// retracts its provisional epoch state, so continuing would take the
    /// no-epoch-state admission branch and durably retain a convergence row
    /// for a group validation just rejected. Propagate instead — the caller
    /// observes the same missing-group view every quarantined group presents,
    /// and no durable state is extended.
    fn ensure_hydrated_for_convergence(
        &mut self,
        group_id: &GroupId,
    ) -> Result<(), OpenMlsProjectionError> {
        self.ensure_hydrated(group_id).map_err(|e| match e {
            cgka_traits::error::EngineError::UnknownGroup(_) => {
                OpenMlsProjectionError::MissingGroup
            }
            other => OpenMlsProjectionError::Storage(format!("{other}")),
        })
    }

    pub(crate) fn buffer_openmls_convergence_message_with_time(
        &mut self,
        group_id: &GroupId,
        message: TransportMessage,
        now: ConvergenceTime,
        processed_transport_id: Option<&MessageId>,
    ) -> Result<(), OpenMlsProjectionError> {
        // Admission reads stored group state and may write it back, and a
        // quarantined group's is not live (mdk#364, mdk#3272). Ingest retains
        // such input before it gets here.
        if self.quarantined_reason(group_id).is_some() {
            return Err(OpenMlsProjectionError::MissingGroup);
        }
        let transport_id = processed_transport_id.unwrap_or(&message.id).clone();
        // Key the convergence store on the content-derived dedup id (SHA-256 of
        // the recovered MLS bytes), not the outer transport id (#238). This
        // keeps the buffered-record identity consistent whether the message
        // arrived through `ingest_group_message` (which already rebinds to the
        // content id) or a direct caller, so a re-wrapped duplicate maps to the
        // same convergence row.
        let content_id = crate::message_processor::content_dedup_id(&message.payload);
        match self.storage.get_message(&content_id) {
            Ok(record) if record.state == MessageState::PeelDeferred => {}
            Ok(_) => {
                self.storage
                    .put_processed_transport_id(group_id, &transport_id)
                    .map_err(storage_projection_error)?;
                return Ok(());
            }
            Err(StorageError::NotFound) => {}
            Err(e) => return Err(OpenMlsProjectionError::Storage(format!("{e:?}"))),
        }

        let projection = project_mls_message(&message.payload)?;
        let Some(source_epoch) = projection.source_epoch else {
            return Ok(());
        };
        if !matches!(
            projection.kind,
            OpenMlsContentKind::Commit
                | OpenMlsContentKind::Proposal
                | OpenMlsContentKind::Application
        ) {
            return Ok(());
        }

        // Rebind the inner stored message id to the content id too: the
        // canonicalization layer reads the inner `TransportMessage.id` as the
        // symbolic message id and feeds it back into `update_message_state` /
        // `get_message`, so it MUST equal the record key.
        let message = TransportMessage {
            id: content_id.clone(),
            ..message
        };
        let record = MessageRecord {
            id: content_id.clone(),
            group_id: group_id.clone(),
            epoch: EpochId(source_epoch),
            state: MessageState::Created,
            payload: StoredMessagePayload::openmls_wire(message)
                .encode()
                .map_err(|e| OpenMlsProjectionError::Serialize(format!("{e:?}")))?,
            deferred_peel: None,
        };
        // Evaluate contestedness and the peel context against the incoming
        // record before committing `put_message` + admission atomically, so a
        // late rival commit arriving past cutoff cannot freeze a pre-contest
        // pass while deferred witnesses still need the new context. Cutoff
        // eligibility itself is checked post-normalization inside
        // `admit_stored_message_to_convergence_pass` (#4049).
        let incoming_commit_edge = (projection.kind == OpenMlsContentKind::Commit)
            .then_some((source_epoch, projection.message_digest));
        let defer_cutoff_freeze = self
            .has_unattempted_contested_deferred_peels_with_incoming(
                group_id,
                incoming_commit_edge,
                Some(&content_id),
            )
            .map_err(engine_projection_error)?;
        // The retained row and its pass membership are one durability
        // boundary. A crash may leave an unassigned row only when admission is
        // intentionally blocked by an unstable local mutation owner.
        let (admission, opened) = self.storage.with_transaction(|storage| {
            storage.put_message(&record)?;
            storage.put_processed_transport_id(group_id, &transport_id)?;
            let (admission, opened) = self.admit_stored_message_to_convergence_pass(
                group_id,
                &content_id,
                now,
                defer_cutoff_freeze,
            )?;
            if admission == ConvergenceAdmissionOutcome::FrozenIntegrityFailure {
                let mut group = self
                    .live_group_record_in(storage, group_id)
                    .map_err(engine_projection_error)?;
                group.unrecoverable = true;
                storage.put_group_keeping_roster(&group)?;
            }
            Ok::<(ConvergenceAdmissionOutcome, bool), OpenMlsProjectionError>((admission, opened))
        })?;
        if defer_cutoff_freeze {
            self.schedule_pending_convergence_group(group_id);
        }
        if opened {
            crate::test_crash_hooks::pause_if_requested("convergence-pass-collecting-durable");
        }
        if admission == ConvergenceAdmissionOutcome::FrozenIntegrityFailure {
            let epoch = self
                .live_group_record(group_id)
                .map_err(engine_projection_error)?
                .epoch;
            self.realize_group_unrecoverable_for_frozen_pass(group_id, epoch);
        }
        Ok(())
    }

    fn admit_stored_message_to_convergence_pass(
        &self,
        group_id: &GroupId,
        message_id: &MessageId,
        now: ConvergenceTime,
        defer_cutoff_freeze: bool,
    ) -> Result<(ConvergenceAdmissionOutcome, bool), OpenMlsProjectionError> {
        let epoch_state = self.epoch_manager.state(group_id);
        let admission_allowed = matches!(epoch_state, Some(EpochState::Stable { .. }))
            || cfg!(feature = "test-policy-overrides") && epoch_state.is_none();
        if !admission_allowed {
            // PendingPublish/Merging retain the row but do not admit it. The
            // first stable scheduler run opens a pass and seeds retained work.
            return Ok((ConvergenceAdmissionOutcome::Retained, false));
        }
        let tip = self.convergence_tip_epoch(group_id)?;
        let policy = self.convergence_policy_for_group(group_id)?;
        let (pass, opened) = self.load_or_open_convergence_pass(group_id, tip, &policy, now)?;
        let Some(mut pass) = pass else {
            return Ok((ConvergenceAdmissionOutcome::Retained, opened));
        };
        if pass.phase != ConvergencePassPhase::Collecting {
            return Ok((ConvergenceAdmissionOutcome::Retained, opened));
        }
        if pass
            .members
            .iter()
            .any(|member| &member.message_id == message_id)
        {
            return Ok((ConvergenceAdmissionOutcome::Retained, opened));
        }
        // An active DeferredPeelGeneration (mdk#1176) defers pass resolution
        // until every retained raw row finishes peeling, so admitting recovered
        // evidence under that barrier must not freeze the prefix early even if
        // the quiescence cutoff has already passed. Unattempted contested
        // PeelDeferred rows hold the same freeze barrier (#4049); because
        // `past_cutoff` covers `absolute_deadline_monotonic_ms`, liveness under
        // repeated rival commits is bounded by deferred-row residence expiry and
        // retry budget rather than the pass's absolute deadline.
        let past_cutoff = now.monotonic_ms >= pass.cutoff_monotonic_ms();
        if past_cutoff
            && !defer_cutoff_freeze
            && self
                .storage
                .deferred_peel_generation(group_id)
                .map_err(storage_projection_error)?
                .is_none()
        {
            self.freeze_collecting_convergence_pass(&mut pass, now)?;
            let outcome = match self.verify_frozen_pass_members(&pass) {
                Ok(()) => ConvergenceAdmissionOutcome::Frozen,
                Err(FrozenPassVerificationError::Integrity) => {
                    ConvergenceAdmissionOutcome::FrozenIntegrityFailure
                }
                Err(FrozenPassVerificationError::Storage(error)) => {
                    return Err(storage_projection_error(error));
                }
            };
            self.storage
                .put_convergence_pass(&pass)
                .map_err(storage_projection_error)?;
            return Ok((outcome, opened));
        }

        let Some(candidate) = self.convergence_pass_candidate(message_id)? else {
            return Ok((ConvergenceAdmissionOutcome::Retained, opened));
        };
        let floor = self.effective_convergence_floor(group_id, pass.base_epoch, &policy)?;
        let ceiling = pass
            .base_epoch
            .0
            .saturating_add(policy.convergence.max_rewind_commits);
        if candidate.input.source_epoch < floor || candidate.input.source_epoch > ceiling {
            // Retain out-of-horizon input for a later base epoch, but never let
            // it enter (or enlarge) the immutable batch for this pass.
            return Ok((ConvergenceAdmissionOutcome::Retained, opened));
        }
        let admitted_input = candidate.input;
        // One scan of the pre-push members, no commit-edge map: the full
        // `from_pass_members` context rebuild here was O(members) BTreeMap
        // work per admitted input. Pre-push is sufficient for the new input's
        // own verdict — a CommitEdge is relevant unconditionally, and a
        // Proposal/AppWitness member contributes no commit edge.
        let selection_relevant = scan_selection_relevance(&pass.members, admitted_input);
        let delivered = self.delivered_applications_admission_needs(
            &pass,
            floor,
            admitted_input,
            candidate.own_application,
        )?;
        pass.members.push(candidate.member);
        pass.members.extend(delivered);
        // Restart quiescence only for an input role that can change this
        // batch's deterministic resolution, and never push an already-elapsed
        // cutoff forward when recovered peel-generation inputs arrive past it.
        // Ordinary app delivery never reaches this path; a future app without
        // competing candidate edges is retained but does not move the pass
        // boundary.
        if selection_relevant && !past_cutoff {
            pass.quiescence_deadline_monotonic_ms = now
                .monotonic_ms
                .saturating_add(policy.settlement_quiescence_ms);
            pass.quiescence_deadline_wall_ms =
                now.wall_ms.saturating_add(policy.settlement_quiescence_ms);
        }
        self.storage
            .put_convergence_pass(&pass)
            .map_err(storage_projection_error)?;
        Ok((ConvergenceAdmissionOutcome::Admitted, opened))
    }

    fn freeze_collecting_convergence_pass(
        &self,
        pass: &mut DurableConvergencePass,
        now: ConvergenceTime,
    ) -> Result<(), OpenMlsProjectionError> {
        pass.phase = ConvergencePassPhase::Frozen;
        pass.frozen_at_wall_ms = Some(now.wall_ms);
        pass.cutoff_cause = Some(if now.wall_ms < pass.opened_wall_ms {
            ConvergenceCutoffCause::ClockDiscontinuity
        } else if pass.absolute_deadline_monotonic_ms <= pass.quiescence_deadline_monotonic_ms {
            ConvergenceCutoffCause::AbsoluteDeadline
        } else {
            ConvergenceCutoffCause::Quiescence
        });
        Ok(())
    }

    /// The epoch a convergence pass is scheduled against.
    ///
    /// One authority for the tip: the epoch manager owns it, and the durable
    /// group record is only the pre-hydration fallback. Reading the two stores at
    /// different call sites let a pass be stamped against an epoch the rest of
    /// convergence disagreed with.
    fn convergence_tip_epoch(&self, group_id: &GroupId) -> Result<EpochId, OpenMlsProjectionError> {
        match self.epoch_manager.epoch(group_id) {
            Some(epoch) => Ok(epoch),
            None => Ok(self
                .live_group_record(group_id)
                .map_err(engine_projection_error)?
                .epoch),
        }
    }

    /// Discard a pass whose base epoch disagrees with the current tip, so the
    /// caller reopens one at the tip.
    ///
    /// This is a repair path, not a steady-state transition. The tip does not
    /// move forward underneath an open pass: an active pass gates outbound work
    /// (every trigger that opens one admits at least one `CommitEdge` member, and
    /// a `CommitEdge` member gates unconditionally), and an inbound commit inside
    /// the rewind horizon re-enters convergence instead of applying directly.
    /// What this repairs is inherited scheduling state — before
    /// [`Self::convergence_tip_epoch`] there were two authorities for one epoch,
    /// because `base_epoch` was stamped from the durable group record while the
    /// halt compared the epoch manager, and those two stores can split across a
    /// restart. A base inherited from an older binary can therefore sit behind or
    /// ahead of the tip, so both directions are discarded.
    ///
    /// The stale batch is benign either way: a pass carries no canonical state of
    /// its own, and its members are retained stored messages that reseed into the
    /// next pass. Same rule as the discarded local copy in `do_join_welcome`.
    fn discard_stale_convergence_pass(
        &self,
        pass: &DurableConvergencePass,
        tip: EpochId,
    ) -> Result<(), OpenMlsProjectionError> {
        self.storage
            .delete_convergence_pass(&pass.group_id)
            .map_err(storage_projection_error)?;
        self.audit_group(
            &pass.group_id,
            marmot_forensics::AuditEventKind::ConvergencePassDiscarded {
                stale_base_epoch: pass.base_epoch.0,
                current_tip_epoch: tip.0,
                generation: pass.generation,
            },
        );
        Ok(())
    }

    fn load_or_open_convergence_pass(
        &self,
        group_id: &GroupId,
        base_epoch: EpochId,
        policy: &CanonicalizationPolicy,
        now: ConvergenceTime,
    ) -> Result<(Option<DurableConvergencePass>, bool), OpenMlsProjectionError> {
        let previous = self
            .storage
            .convergence_pass(group_id)
            .map_err(storage_projection_error)?;
        if let Some(pass) = previous.as_ref()
            && pass.phase == ConvergencePassPhase::Completed
            && pass.fairness_slot_available
        {
            // The one-attempt reservation (convergence.md, marmot#375) is
            // scoped to intents that need admin or same-account authority
            // (mdk#2628 D6). Only such an intent may hold the boundary open;
            // queued application messages must never park pass admission —
            // over-broad parking here is the settling regression fixed by the
            // convergence remediation plan.
            let queued = self
                .storage
                .list_queued_outbound_intents(group_id)
                .map_err(storage_projection_error)?;
            let account_devices_required = self
                .fair_scheduling_requires_account_devices(group_id, &queued)
                .map_err(|error| OpenMlsProjectionError::Storage(format!("{error:?}")))?;
            if queued.iter().any(|record| {
                crate::message_processor::is_fair_scheduled_intent(
                    &record.intent,
                    account_devices_required,
                )
            }) {
                return Ok((Some(pass.clone()), false));
            }
            let mut consumed = pass.clone();
            consumed.fairness_slot_available = false;
            self.storage
                .put_convergence_pass(&consumed)
                .map_err(storage_projection_error)?;
        }
        if let Some(stale) = previous.as_ref()
            && stale.is_active()
            && stale.base_epoch != base_epoch
        {
            // Reopen below, at the tip this call asks for.
            self.discard_stale_convergence_pass(stale, base_epoch)?;
        } else if let Some(mut pass) = previous.clone()
            && pass.is_active()
        {
            if normalize_convergence_pass_for_runtime(
                &mut pass,
                policy,
                now,
                self.convergence_clock_instance_id,
            ) {
                self.storage
                    .put_convergence_pass(&pass)
                    .map_err(storage_projection_error)?;
            }
            if let FailedPassCheck::Reopened(reopened) =
                self.reopen_failed_convergence_pass_on_new_input(&pass, policy, now)?
            {
                let opened = reopened.is_some();
                return Ok((reopened, opened));
            }
            return Ok((Some(pass), false));
        }

        let epoch_state = self.epoch_manager.state(group_id);
        let admission_allowed = matches!(epoch_state, Some(EpochState::Stable { .. }))
            || cfg!(feature = "test-policy-overrides") && epoch_state.is_none();
        if !admission_allowed {
            return Ok((None, false));
        }
        let (members, has_trigger) =
            self.seed_convergence_pass_members(group_id, base_epoch, policy)?;
        if members.is_empty() || !has_trigger {
            return Ok((None, false));
        }
        let generation = previous
            .as_ref()
            .map_or(0, |pass| pass.generation.saturating_add(1));
        let pass = self.new_collecting_convergence_pass(
            group_id, base_epoch, generation, members, policy, now,
        );
        self.storage
            .put_convergence_pass(&pass)
            .map_err(storage_projection_error)?;
        Ok((Some(pass), true))
    }

    fn new_collecting_convergence_pass(
        &self,
        group_id: &GroupId,
        base_epoch: EpochId,
        generation: u64,
        members: Vec<ConvergencePassMember>,
        policy: &CanonicalizationPolicy,
        now: ConvergenceTime,
    ) -> DurableConvergencePass {
        let opened_monotonic_ms = now.monotonic_ms;
        DurableConvergencePass {
            group_id: group_id.clone(),
            generation,
            phase: ConvergencePassPhase::Collecting,
            base_epoch,
            clock_instance_id: self.convergence_clock_instance_id,
            opened_monotonic_ms,
            quiescence_deadline_monotonic_ms: opened_monotonic_ms
                .saturating_add(policy.settlement_quiescence_ms),
            absolute_deadline_monotonic_ms: opened_monotonic_ms
                .saturating_add(policy.max_convergence_pass_ms),
            opened_wall_ms: now.wall_ms,
            quiescence_deadline_wall_ms: now
                .wall_ms
                .saturating_add(policy.settlement_quiescence_ms),
            absolute_deadline_wall_ms: now.wall_ms.saturating_add(policy.max_convergence_pass_ms),
            members,
            frozen_at_wall_ms: None,
            cutoff_cause: None,
            fairness_slot_available: false,
            retry: None,
        }
    }

    /// Reopen a failed batch once new selection input reaches its group
    /// (mdk#2684).
    ///
    /// Every runtime load of a pass passes through here, whether the schedule
    /// read, admission or the convergence gate loads it, so input counts
    /// however it was stored: a retained commit, a proposal ingested at the
    /// current epoch, or anything a later path adds. A failed batch is
    /// resolved from the same members on every attempt, so a deterministic
    /// failure repeats until the input changes. A commit or a proposal inside
    /// the pass's horizon that the batch lacks and its reseed holds is such a
    /// change; an application is not, or a busy group's traffic would keep a
    /// failing batch retrying, and neither is input the reseed leaves out,
    /// which would only rebuild the failed batch. Reopening is the stale-base
    /// discard's repair: the batch holds no canonical state, and its members
    /// reseed into a collecting pass with a fresh failure count.
    ///
    /// The check reads the horizon's commits and proposals as they are stored
    /// now, so a row rewritten in place counts as much as a new one, and a
    /// load reseeds only when one of them is missing from the batch.
    fn reopen_failed_convergence_pass_on_new_input(
        &self,
        pass: &DurableConvergencePass,
        policy: &CanonicalizationPolicy,
        now: ConvergenceTime,
    ) -> Result<FailedPassCheck, OpenMlsProjectionError> {
        if pass.retry.is_none() {
            return Ok(FailedPassCheck::Kept);
        }
        // Reseeding opens a pass, so it waits for the epoch state that may.
        let epoch_state = self.epoch_manager.state(&pass.group_id);
        if !(matches!(epoch_state, Some(EpochState::Stable { .. }))
            || cfg!(feature = "test-policy-overrides") && epoch_state.is_none())
        {
            return Ok(FailedPassCheck::Kept);
        }
        if !self.failed_convergence_pass_new_input(pass, policy)? {
            return Ok(FailedPassCheck::Kept);
        }
        let (members, has_trigger) =
            self.seed_convergence_pass_members(&pass.group_id, pass.base_epoch, policy)?;
        let held: HashSet<&MessageId> = pass
            .members
            .iter()
            .map(|member| &member.message_id)
            .collect();
        if members.iter().any(|member| {
            matches!(
                member.role,
                ConvergencePassMemberRole::CommitEdge
                    | ConvergencePassMemberRole::ProposalDependency
            ) && !held.contains(&member.message_id)
        }) {
            return self.reopen_failed_convergence_pass(pass, members, has_trigger, policy, now);
        }
        Ok(FailedPassCheck::Kept)
    }

    /// Whether a stored commit or proposal inside a failed batch's horizon is
    /// missing from the batch. Reads only, and only that horizon's commits and
    /// proposals, so the group's applications and older history cost nothing.
    pub(crate) fn failed_convergence_pass_new_input(
        &self,
        pass: &DurableConvergencePass,
        policy: &CanonicalizationPolicy,
    ) -> Result<bool, OpenMlsProjectionError> {
        if pass.retry.is_none() {
            return Ok(false);
        }
        let floor = self.effective_convergence_floor(&pass.group_id, pass.base_epoch, policy)?;
        let ceiling = pass
            .base_epoch
            .0
            .saturating_add(policy.convergence.max_rewind_commits);
        let rows = self
            .storage
            .list_openmls_messages_in_states(
                &pass.group_id,
                &crate::openmls_projection::OPENMLS_GRAPH_INPUT_STATES,
                EpochId(floor),
                OpenMlsContentFilter::CommitsAndProposalsBetween {
                    from: EpochId(floor),
                    through: EpochId(ceiling),
                },
            )
            .map_err(storage_projection_error)?;
        let held: HashSet<&MessageId> = pass
            .members
            .iter()
            .map(|member| &member.message_id)
            .collect();
        Ok(rows.iter().any(|record| {
            !held.contains(&record.id)
                && stored_selection_input_epoch(record)
                    .is_some_and(|source_epoch| (floor..=ceiling).contains(&source_epoch))
        }))
    }

    fn reopen_failed_convergence_pass(
        &self,
        pass: &DurableConvergencePass,
        members: Vec<ConvergencePassMember>,
        has_trigger: bool,
        policy: &CanonicalizationPolicy,
        now: ConvergenceTime,
    ) -> Result<FailedPassCheck, OpenMlsProjectionError> {
        let reopened = has_trigger.then(|| {
            self.new_collecting_convergence_pass(
                &pass.group_id,
                pass.base_epoch,
                pass.generation.saturating_add(1),
                members,
                policy,
                now,
            )
        });
        match reopened.as_ref() {
            Some(reopened) => self.storage.put_convergence_pass(reopened),
            None => self.storage.delete_convergence_pass(&pass.group_id),
        }
        .map_err(storage_projection_error)?;
        let retained_anchor_horizon =
            self.effective_convergence_floor(&pass.group_id, pass.base_epoch, policy)?;
        self.audit_group(
            &pass.group_id,
            marmot_forensics::AuditEventKind::ConvergenceRunState {
                phase: ConvergencePhase::Waiting,
                current_tip_epoch: Some(pass.base_epoch.0),
                retained_anchor_horizon: Some(retained_anchor_horizon),
                reason: Some("pass_reopened:new_input".to_string()),
                error_kind: None,
            },
        );
        tracing::info!(
            target: "cgka_engine::distributed_convergence",
            method = "reopen_failed_convergence_pass",
            failed_attempts = pass.retry.as_ref().map_or(0, |retry| retry.failed_attempts),
            "new selection input reopened a failed convergence pass"
        );
        Ok(FailedPassCheck::Reopened(reopened))
    }

    fn effective_convergence_floor(
        &self,
        group_id: &GroupId,
        base_epoch: EpochId,
        policy: &CanonicalizationPolicy,
    ) -> Result<u64, OpenMlsProjectionError> {
        let policy_floor = base_epoch
            .0
            .saturating_sub(policy.convergence.max_rewind_commits);
        match self.live_group_record(group_id) {
            Ok(group) => Ok(crate::openmls_projection::effective_retained_anchor_epoch(
                &group,
                policy_floor,
            )),
            Err(EngineError::Storage(StorageError::NotFound)) => Ok(policy_floor),
            Err(error) => Err(engine_projection_error(error)),
        }
    }

    fn seed_convergence_pass_members(
        &self,
        group_id: &GroupId,
        base_epoch: EpochId,
        policy: &CanonicalizationPolicy,
    ) -> Result<(Vec<ConvergencePassMember>, bool), OpenMlsProjectionError> {
        let floor = self.effective_convergence_floor(group_id, base_epoch, policy)?;
        let ceiling = base_epoch
            .0
            .saturating_add(policy.convergence.max_rewind_commits);
        for (message_id, source_epoch) in retire_stale_convergence_deferred_commits(
            self.storage.as_ref(),
            group_id,
            floor,
            self.wall_clock.now().0,
        )? {
            self.audit_group(
                group_id,
                crate::audit_helpers::message_state_transition_event(
                    hex::encode(message_id.as_slice()),
                    Some(MessageState::ConvergenceDeferred),
                    MessageState::EpochInvalidated,
                    Some(source_epoch),
                    "beyond_retained_anchor",
                ),
            );
        }
        // The caller discards the members unless a trigger opens a pass, and a
        // trigger needs either a row in a pass-opening state or a disband
        // candidate. Answer the common "nothing to open" case with two indexed
        // reads before projecting the window.
        let mut candidate_ids: HashSet<MessageId> = self
            .storage
            .list_disband_candidates(group_id)
            .map_err(storage_projection_error)?
            .into_iter()
            .flat_map(|candidate| [candidate.commit_id, candidate.content_commit_id])
            .collect();
        if let Some(maintenance) = self.storage.maintenance_storage()
            && let Some(state) = maintenance
                .group_maintenance(group_id)
                .map_err(storage_projection_error)?
        {
            for candidate in state.reinit_candidates {
                candidate_ids.insert(candidate.commit_id);
                candidate_ids.insert(candidate.content_commit_id);
            }
        }
        if candidate_ids.is_empty()
            && !self
                .storage
                .has_messages_in_states(
                    group_id,
                    &crate::convergence_input::PASS_OPENING_STATES,
                    EpochId(floor),
                )
                .map_err(storage_projection_error)?
        {
            return Ok((Vec::new(), false));
        }
        // Delivered applications at or below the witness floor can neither
        // weigh on branch selection nor be withdrawn by it, so the pass leaves
        // them out and storage need not read them (mdk#2330).
        let witness_floor = self.seeded_witness_floor(group_id, base_epoch, floor, ceiling)?;
        let projected = self
            .storage
            .list_openmls_messages_in_states(
                group_id,
                &crate::openmls_projection::OPENMLS_GRAPH_INPUT_STATES,
                EpochId(floor),
                OpenMlsContentFilter::WithoutProcessedApplicationsThrough(EpochId(witness_floor)),
            )
            .map_err(storage_projection_error)?
            .into_iter()
            .filter_map(|record| {
                let payload = match StoredMessagePayload::decode(&record.payload) {
                    Ok(payload) => payload,
                    Err(error) => {
                        return Some(Err(OpenMlsProjectionError::Serialize(format!("{error:?}"))));
                    }
                };
                let message = payload.as_openmls_wire()?;
                let projection = match project_mls_message(&message.payload) {
                    Ok(projection) => projection,
                    Err(error) => return Some(Err(error)),
                };
                let source_epoch = projection.source_epoch?;
                if source_epoch < floor || source_epoch > ceiling {
                    return None;
                }
                let input = ClassifiedConvergenceInput::from_projection(
                    projection.kind,
                    source_epoch,
                    record.state,
                    projection.message_digest,
                )?;
                if input.is_inert_delivered_witness(witness_floor) {
                    return None;
                }
                let own_application = payload.own_application_stamp().is_some();
                Some(Ok((
                    ConvergencePassMember {
                        message_id: record.id,
                        payload_digest: projection.message_digest,
                        role: input.role,
                        source_epoch,
                    },
                    input,
                    own_application,
                )))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let context =
            ConvergenceInputContext::from_inputs(projected.iter().map(|(_, input, _)| *input));
        let has_terminal_trigger = projected
            .iter()
            .any(|(member, _, _)| candidate_ids.contains(&member.message_id));
        let has_trigger = has_terminal_trigger
            || projected
                .iter()
                .any(|(_, input, _)| context.opens_pass(*input));
        // Delivered applications left out above still step their epoch's
        // receive ratchets for any pending application replayed after them.
        let ratchet_epochs: std::collections::BTreeSet<u64> = projected
            .iter()
            .filter(|(_, input, own_application)| {
                !own_application && input.replays_after_delivered_applications(witness_floor)
            })
            .map(|(_, input, _)| input.source_epoch)
            .collect();
        let mut members: Vec<ConvergencePassMember> =
            projected.into_iter().map(|(member, _, _)| member).collect();
        for epoch in ratchet_epochs {
            let delivered = self.delivered_applications(
                group_id,
                floor,
                &members,
                OpenMlsContentFilter::ApplicationsAt(EpochId(epoch)),
                |source_epoch| source_epoch == epoch,
            )?;
            members.extend(delivered);
        }
        Ok((members, has_trigger))
    }

    /// The witness floor of a pass about to be seeded over `[floor, ceiling]`:
    /// the lowest epoch its replay can start from.
    ///
    /// Resolution replays from the lowest source epoch among unresolved
    /// commits below the tip, or from the tip
    /// (`openmls_projection::historical_replay_start_epoch`), and every
    /// candidate forks there. Taking the minimum with both tip authorities
    /// keeps this at or below that start even if they disagree. A
    /// delivered application at or below it is inert
    /// ([`ClassifiedConvergenceInput::is_inert_delivered_witness`]).
    fn seeded_witness_floor(
        &self,
        group_id: &GroupId,
        base_epoch: EpochId,
        floor: u64,
        ceiling: u64,
    ) -> Result<u64, OpenMlsProjectionError> {
        let mut witness_floor = self.tip_witness_floor(group_id, base_epoch)?;
        for record in self
            .storage
            .list_openmls_messages_in_states(
                group_id,
                &crate::openmls_projection::OPENMLS_COMMIT_INPUT_STATES,
                EpochId(floor),
                OpenMlsContentFilter::Commits,
            )
            .map_err(storage_projection_error)?
        {
            if !crate::openmls_projection::unresolved_commit_state(record.state) {
                continue;
            }
            // An unreadable row fails the seeding listing that follows; it
            // cannot lower the floor here.
            let Some((_, projection)) =
                crate::openmls_projection::decode_openmls_wire_projection(&record.payload)
            else {
                continue;
            };
            if projection.kind != OpenMlsContentKind::Commit {
                continue;
            }
            if let Some(source_epoch) = projection
                .source_epoch
                .filter(|epoch| (floor..=ceiling).contains(epoch))
            {
                witness_floor = witness_floor.min(source_epoch);
            }
        }
        Ok(witness_floor)
    }

    /// The witness floor an open pass was seeded with: the lowest source
    /// epoch among its unresolved commit members, capped by the tip.
    fn pass_witness_floor(
        &self,
        pass: &DurableConvergencePass,
    ) -> Result<u64, OpenMlsProjectionError> {
        let mut witness_floor = self.tip_witness_floor(&pass.group_id, pass.base_epoch)?;
        for member in &pass.members {
            if member.role != ConvergencePassMemberRole::CommitEdge
                || member.source_epoch >= witness_floor
            {
                continue;
            }
            let state = match self.storage.get_message(&member.message_id) {
                Ok(record) => record.state,
                // The frozen-member check owns a vanished member's verdict.
                Err(StorageError::NotFound) => continue,
                Err(error) => return Err(storage_projection_error(error)),
            };
            if crate::openmls_projection::unresolved_commit_state(state) {
                witness_floor = member.source_epoch;
            }
        }
        Ok(witness_floor)
    }

    fn tip_witness_floor(
        &self,
        group_id: &GroupId,
        base_epoch: EpochId,
    ) -> Result<u64, OpenMlsProjectionError> {
        match self.live_group_record(group_id) {
            Ok(group) => Ok(base_epoch.0.min(group.epoch.0)),
            Err(EngineError::Storage(StorageError::NotFound)) => Ok(base_epoch.0),
            Err(error) => Err(engine_projection_error(error)),
        }
    }

    /// The delivered applications a collecting pass must take in when it
    /// admits `admitted`, which seeding left out as inert.
    ///
    /// - An unresolved commit forking below the witness floor moves the replay
    ///   start down, and the delivered applications between its source epoch
    ///   and the old floor become witnesses (or `LosingBranch` withdrawals).
    /// - An unresolved application at or below the floor, unless it is a
    ///   locally authored one, is replayed after its epoch's delivered
    ///   applications, which step its sender's receive ratchet.
    ///
    /// They are read as of this admission, so one delivered after the pass
    /// opened is included too.
    fn delivered_applications_admission_needs(
        &self,
        pass: &DurableConvergencePass,
        floor: u64,
        admitted: ClassifiedConvergenceInput,
        own_application: bool,
    ) -> Result<Vec<ConvergencePassMember>, OpenMlsProjectionError> {
        let commit = admitted.role == ConvergencePassMemberRole::CommitEdge
            && crate::openmls_projection::unresolved_commit_state(admitted.state);
        let application = !own_application
            && admitted.role == ConvergencePassMemberRole::AppWitnessCandidate
            && admitted.state != MessageState::Processed;
        if !commit && !application {
            return Ok(Vec::new());
        }
        let witness_floor = self.pass_witness_floor(pass)?;
        let source_epoch = admitted.source_epoch;
        if commit && source_epoch < witness_floor {
            return self.delivered_applications(
                &pass.group_id,
                floor,
                &pass.members,
                OpenMlsContentFilter::WithoutProcessedApplicationsThrough(EpochId(source_epoch)),
                |epoch| epoch > source_epoch && epoch <= witness_floor,
            );
        }
        if application && admitted.replays_after_delivered_applications(witness_floor) {
            return self.delivered_applications(
                &pass.group_id,
                floor,
                &pass.members,
                OpenMlsContentFilter::ApplicationsAt(EpochId(source_epoch)),
                |epoch| epoch == source_epoch,
            );
        }
        Ok(Vec::new())
    }

    /// `Processed` applications of `group_id` at or after `floor` whose MLS
    /// epoch passes `keep`, as pass members, skipping those already `held`.
    /// `filter` only narrows what storage reads; `keep` decides.
    fn delivered_applications(
        &self,
        group_id: &GroupId,
        floor: u64,
        held: &[ConvergencePassMember],
        filter: OpenMlsContentFilter,
        keep: impl Fn(u64) -> bool,
    ) -> Result<Vec<ConvergencePassMember>, OpenMlsProjectionError> {
        let held: HashSet<&MessageId> = held.iter().map(|member| &member.message_id).collect();
        let mut delivered = Vec::new();
        for record in self
            .storage
            .list_openmls_messages_in_states(
                group_id,
                &[MessageState::Processed],
                EpochId(floor),
                filter,
            )
            .map_err(storage_projection_error)?
        {
            if held.contains(&record.id) {
                continue;
            }
            let payload = StoredMessagePayload::decode(&record.payload)
                .map_err(|error| OpenMlsProjectionError::Serialize(format!("{error:?}")))?;
            let Some(message) = payload.as_openmls_wire() else {
                continue;
            };
            let projection = project_mls_message(&message.payload)?;
            let Some(source_epoch) = projection.source_epoch else {
                continue;
            };
            if projection.kind != OpenMlsContentKind::Application
                || source_epoch < floor
                || !keep(source_epoch)
            {
                continue;
            }
            delivered.push(ConvergencePassMember {
                message_id: record.id,
                payload_digest: projection.message_digest,
                role: ConvergencePassMemberRole::AppWitnessCandidate,
                source_epoch,
            });
        }
        Ok(delivered)
    }

    fn convergence_pass_candidate(
        &self,
        message_id: &MessageId,
    ) -> Result<Option<ConvergencePassCandidate>, OpenMlsProjectionError> {
        let record = self
            .storage
            .get_message(message_id)
            .map_err(storage_projection_error)?;
        let payload = StoredMessagePayload::decode(&record.payload)
            .map_err(|error| OpenMlsProjectionError::Serialize(format!("{error:?}")))?;
        let Some(message) = payload.as_openmls_wire() else {
            return Ok(None);
        };
        let projection = project_mls_message(&message.payload)?;
        let Some(source_epoch) = projection.source_epoch else {
            return Ok(None);
        };
        let Some(input) = ClassifiedConvergenceInput::from_projection(
            projection.kind,
            source_epoch,
            record.state,
            projection.message_digest,
        ) else {
            return Ok(None);
        };
        Ok(Some(ConvergencePassCandidate {
            member: ConvergencePassMember {
                message_id: message_id.clone(),
                payload_digest: projection.message_digest,
                role: input.role,
                source_epoch,
            },
            input,
            own_application: payload.own_application_stamp().is_some(),
        }))
    }

    pub(crate) fn convergence_pass_gates_outbound(&self, pass: &DurableConvergencePass) -> bool {
        let context = ConvergenceInputContext::from_pass_members(&pass.members);
        pass.members
            .iter()
            .any(|member| context.active_pass_member_gates_outbound(member))
    }

    fn verify_frozen_pass_members(
        &self,
        pass: &DurableConvergencePass,
    ) -> Result<(), FrozenPassVerificationError> {
        Self::verify_frozen_pass_members_in(&self.storage, pass)
    }

    fn verify_frozen_pass_members_in(
        storage: &S,
        pass: &DurableConvergencePass,
    ) -> Result<(), FrozenPassVerificationError> {
        for member in &pass.members {
            let record = storage
                .get_message(&member.message_id)
                .map_err(|error| match error {
                    StorageError::NotFound => FrozenPassVerificationError::Integrity,
                    other => FrozenPassVerificationError::Storage(other),
                })?;
            let payload = StoredMessagePayload::decode(&record.payload)
                .map_err(|_| FrozenPassVerificationError::Integrity)?;
            let message = payload
                .as_openmls_wire()
                .ok_or(FrozenPassVerificationError::Integrity)?;
            let actual: [u8; 32] = Sha256::digest(&message.payload).into();
            if actual != member.payload_digest {
                return Err(FrozenPassVerificationError::Integrity);
            }
            let projection = project_mls_message(&message.payload)
                .map_err(|_| FrozenPassVerificationError::Integrity)?;
            let role = role_for_content_kind(projection.kind)
                .ok_or(FrozenPassVerificationError::Integrity)?;
            if role != member.role || projection.source_epoch != Some(member.source_epoch) {
                return Err(FrozenPassVerificationError::Integrity);
            }
        }
        Ok(())
    }

    fn mark_group_unrecoverable_for_frozen_pass(
        &mut self,
        group_id: &GroupId,
        epoch: EpochId,
    ) -> Result<(), OpenMlsProjectionError> {
        let mut group = self
            .live_group_record(group_id)
            .map_err(engine_projection_error)?;
        if !group.unrecoverable {
            group.unrecoverable = true;
            self.storage
                .put_group_keeping_roster(&group)
                .map_err(storage_projection_error)?;
        }
        self.realize_group_unrecoverable_for_frozen_pass(group_id, epoch);
        Ok(())
    }

    /// A frozen pass member that no longer matches the record it was admitted
    /// from is a real integrity failure: the batch this group already committed
    /// to resolving cannot be reconstructed, so the group halts.
    fn realize_group_unrecoverable_for_frozen_pass(&mut self, group_id: &GroupId, epoch: EpochId) {
        self.epoch_manager.mark_unrecoverable(group_id);
        self.events_buf.push_back(GroupEvent::GroupUnrecoverable {
            group_id: group_id.clone(),
        });
        self.audit_group(
            group_id,
            marmot_forensics::AuditEventKind::ConvergenceRunState {
                phase: ConvergencePhase::Unrecoverable,
                current_tip_epoch: Some(epoch.0),
                retained_anchor_horizon: None,
                reason: Some("frozen_pass_integrity_failure".to_string()),
                error_kind: Some("frozen_member_integrity".to_string()),
            },
        );
    }

    /// Canonicalize retained stored OpenMLS messages and, once the caller's
    /// quiescence window has elapsed, apply the selected branch to storage.
    #[doc(hidden)]
    pub fn converge_stored_openmls_messages_at(
        &mut self,
        group_id: &GroupId,
        monotonic_ms: u64,
    ) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
        self.converge_stored_openmls_messages_with_time(
            group_id,
            ConvergenceTime {
                monotonic_ms,
                wall_ms: self.convergence_now().wall_ms,
            },
        )
    }

    /// Converge stored input using the installed dual clock.
    pub fn converge_stored_openmls_messages(
        &mut self,
        group_id: &GroupId,
    ) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
        self.converge_stored_openmls_messages_with_deadline(
            group_id,
            self.convergence_now(),
            Some(self.background_slice_deadline()),
        )
    }

    pub(crate) fn converge_stored_openmls_messages_with_time(
        &mut self,
        group_id: &GroupId,
        now: ConvergenceTime,
    ) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
        self.converge_stored_openmls_messages_with_deadline(group_id, now, None)
    }

    /// `deadline` is a reading of the engine's monotonic clock; `None` runs
    /// the pass without yielding on time.
    pub(crate) fn converge_stored_openmls_messages_with_deadline(
        &mut self,
        group_id: &GroupId,
        now: ConvergenceTime,
        deadline: Option<std::time::Duration>,
    ) -> Result<CanonicalizationResult, OpenMlsProjectionError> {
        let now_ms = now.monotonic_ms;
        // A convergence pass over a seeded-but-unhydrated group promotes it
        // first (mdk#1161); a hydration failure quarantines it and the gate
        // below reports the blocked run.
        let _ = self.ensure_hydrated(group_id);
        // A hydration-quarantined group is frozen until explicit repair: no
        // canonicalization pass may read or mutate its state, and no
        // set_stable may re-activate it out of band (mdk#364). Check this
        // before syncing a durable Unrecoverable halt into memory so the
        // quarantine path cannot mutate `epoch_manager`. Report a blocked run
        // and leave everything untouched; retained inputs replay once repair
        // clears the quarantine (hydration then restores any durable halt).
        if self.quarantined_reason(group_id).is_some() {
            let epoch = self
                .epoch_manager
                .epoch(group_id)
                .map(|e| e.0)
                .unwrap_or_default();
            self.audit_group(
                group_id,
                marmot_forensics::AuditEventKind::ConvergenceRunState {
                    phase: ConvergencePhase::Blocked,
                    current_tip_epoch: Some(epoch),
                    retained_anchor_horizon: None,
                    reason: Some("group_quarantined".to_string()),
                    error_kind: None,
                },
            );
            return Ok(quarantined_result(epoch));
        }

        // A group that has already entered `Unrecoverable` MUST stop applying
        // group-state changes until a verified repair path
        // (spec/protocol-core/group-state.md:50-51,65). Report the halt and
        // leave canonical state untouched. Sync from the durable marker so a
        // restart (or a path that skipped hydration) cannot skip the halt
        // (mdk#971). Only reached for non-quarantined groups.
        if self
            .sync_unrecoverable_halt_from_storage(group_id)
            .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?
        {
            let epoch = self
                .epoch_manager
                .epoch(group_id)
                .map(|e| e.0)
                .unwrap_or_default();
            self.audit_group(
                group_id,
                marmot_forensics::AuditEventKind::ConvergenceRunState {
                    phase: ConvergencePhase::Unrecoverable,
                    current_tip_epoch: Some(epoch),
                    retained_anchor_horizon: None,
                    reason: Some("already_unrecoverable".to_string()),
                    error_kind: None,
                },
            );
            return Ok(unrecoverable_result(epoch));
        }
        self.resume_unfinished_staging_cleanup(group_id)
            .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?;

        // A deferred-peel generation buffers recovered evidence
        // durably but must not adjudicate a prefix. The sweep clears this
        // barrier only after every retained raw row has a definitive result
        // under the final context fingerprint (mdk#1176). Uncontested catch-up
        // needs the same barrier so commit replay cannot prune epoch material
        // before the raw application backlog has been peeled, and unattempted
        // contested PeelDeferred rows hold the same barrier (#4049) so direct
        // convergence or live ingest does not adjudicate a blind prefix before
        // rival-branch witnesses are swept.
        let peel_barrier_active = self
            .storage
            .deferred_peel_generation(group_id)
            .map_err(|error| OpenMlsProjectionError::Storage(format!("{error:?}")))?
            .is_some()
            || self
                .has_unattempted_contested_deferred_peels(group_id)
                .map_err(engine_projection_error)?;
        if peel_barrier_active {
            self.schedule_pending_convergence_group(group_id);
            let epoch = self
                .epoch_manager
                .epoch(group_id)
                .map(|epoch| epoch.0)
                .unwrap_or_default();
            return Ok(waiting_result(epoch));
        }

        let previous_tip = self.convergence_tip_epoch(group_id)?;
        let policy = self.convergence_policy_for_group(group_id)?;
        let (pass, opened) =
            self.load_or_open_convergence_pass(group_id, previous_tip, &policy, now)?;
        if opened {
            crate::test_crash_hooks::pause_if_requested("convergence-pass-collecting-durable");
        }
        let Some(mut pass) = pass else {
            // Preserve the observable no-op convergence run used by diagnostics
            // and manual repair tooling. With no eligible input there is no
            // mutable candidate set to freeze.
            let retained_anchor_epoch =
                self.effective_convergence_floor(group_id, previous_tip, &policy)?;
            let run_id = convergence_run_id(group_id, previous_tip.0);
            self.audit_group_with_context(
                group_id,
                convergence_run_context(&run_id, ConvergencePhase::Started),
                marmot_forensics::AuditEventKind::ConvergenceRunState {
                    phase: ConvergencePhase::Started,
                    current_tip_epoch: Some(previous_tip.0),
                    retained_anchor_horizon: Some(retained_anchor_epoch),
                    reason: Some("no_eligible_input".to_string()),
                    error_kind: None,
                },
            );
            self.audit_group_with_context(
                group_id,
                convergence_run_context(&run_id, ConvergencePhase::Evaluating),
                crate::audit_helpers::convergence_decision_event(
                    previous_tip.0,
                    policy.convergence.max_rewind_commits,
                    None,
                    Vec::new(),
                ),
            );
            return Ok(settled_empty_result(previous_tip.0));
        };
        let mut just_frozen = false;
        if pass.phase == ConvergencePassPhase::Collecting {
            let cutoff = pass.cutoff_monotonic_ms();
            if now_ms < cutoff {
                return Ok(waiting_result(previous_tip.0));
            }
            self.freeze_collecting_convergence_pass(&mut pass, now)?;
            // Diagnostic only: scheduler lag between the cutoff elapsing and
            // this freeze actually running (remediation-plan telemetry).
            self.engine_metrics
                .note_pass_frozen_overdue(now_ms.saturating_sub(cutoff));
            let freeze_result = self.storage.with_transaction(|storage| {
                Self::verify_frozen_pass_members_in(storage, &pass)?;
                storage.put_convergence_pass(&pass)?;
                Ok::<(), FrozenPassVerificationError>(())
            });
            match freeze_result {
                Ok(()) => {}
                Err(FrozenPassVerificationError::Storage(error)) => {
                    return Err(storage_projection_error(error));
                }
                Err(FrozenPassVerificationError::Integrity) => {
                    self.mark_group_unrecoverable_for_frozen_pass(group_id, previous_tip)?;
                    return Ok(unrecoverable_result(previous_tip.0));
                }
            }
            crate::test_crash_hooks::pause_if_requested("convergence-pass-frozen-durable");
            just_frozen = true;
        }
        if !just_frozen
            && matches!(
                pass.phase,
                ConvergencePassPhase::Frozen | ConvergencePassPhase::Resolving
            )
        {
            match self.verify_frozen_pass_members(&pass) {
                Ok(()) => {}
                Err(FrozenPassVerificationError::Storage(error)) => {
                    return Err(storage_projection_error(error));
                }
                Err(FrozenPassVerificationError::Integrity) => {
                    self.mark_group_unrecoverable_for_frozen_pass(group_id, previous_tip)?;
                    return Ok(unrecoverable_result(previous_tip.0));
                }
            }
        }
        if pass.phase == ConvergencePassPhase::Frozen {
            pass.phase = ConvergencePassPhase::Resolving;
            self.storage
                .put_convergence_pass(&pass)
                .map_err(storage_projection_error)?;
            crate::test_crash_hooks::pause_if_requested("convergence-pass-resolving-durable");
        }
        if pass.phase == ConvergencePassPhase::Completed {
            return Ok(settled_empty_result(previous_tip.0));
        }
        // A failed batch waits out its backoff, and a parked one waits for new
        // selection input or an explicit retry (mdk#2684). This gates new
        // attempts only: a running attempt's later slices are already due.
        if pass
            .retry
            .as_ref()
            .is_some_and(|retry| retry.is_parked() || now_ms < retry.next_attempt_monotonic_ms)
        {
            return Ok(waiting_result(previous_tip.0));
        }
        let retained_anchor_epoch =
            self.effective_convergence_floor(group_id, previous_tip, &policy)?;
        let run_id = convergence_run_id(group_id, previous_tip.0);
        let resolution = self.resolve_frozen_convergence_pass(
            group_id,
            &pass,
            previous_tip,
            policy,
            now,
            deadline,
            retained_anchor_epoch,
            &run_id,
        );
        // A replay whose restore failed quarantines the group now (mdk#3272).
        self.quarantine_failed_rewinds();
        let AppliedConvergencePass {
            result,
            completed_pass,
            disposition_transitions,
            pre_apply_commit_states,
            group_changes,
            application_events,
            membership_effects,
            indexed_route,
        } = match resolution {
            Ok(FrozenPassResolution::Yielded) => return Ok(waiting_result(previous_tip.0)),
            Ok(FrozenPassResolution::Finished(result)) => return Ok(*result),
            Ok(FrozenPassResolution::Applied(applied)) => *applied,
            Err(ConvergencePassFailure { step, error }) => {
                self.record_convergence_pass_failure(
                    &pass,
                    step,
                    &error,
                    now,
                    previous_tip,
                    retained_anchor_epoch,
                    &run_id,
                );
                return Err(error);
            }
        };
        // mdk#1472: completing the pass opens the gate that held queued
        // outbound intents. A drain that ran before the settle consumed the
        // one-shot schedule edge without releasing them, so completion must
        // re-arm it — otherwise an edge-driven host never comes back for the
        // durable queue.
        self.schedule_drain_for_retained_outbound_intents(group_id);
        // The reported epoch is the device's pre-apply tip, never the row's.
        // A commit row carries the epoch it forks from, and audit analysis
        // reads `MessageStateChanged.epoch` as where the engine was — a rival's
        // source epoch there reads as a rollback.
        for (disposition, previous_state) in disposition_transitions {
            if previous_state == disposition.state {
                continue;
            }
            self.audit_group(
                group_id,
                crate::audit_helpers::message_state_transition_event(
                    hex::encode(disposition.message_id.as_slice()),
                    Some(previous_state),
                    disposition.state,
                    Some(previous_tip),
                    disposition.reason,
                ),
            );
        }
        crate::test_crash_hooks::pause_if_requested("convergence-pass-completed-durable");
        // Diagnostic only: settling-latency telemetry for the remediation
        // plan — pass open → apply, and the gap since the previous completed
        // generation. Never feeds convergence or branch selection.
        self.engine_metrics
            .note_pass_applied(group_id, completed_pass.opened_monotonic_ms, now_ms);
        // #740 rotation: mirror the transport route committed in the apply
        // transaction into the in-memory fast-path map.
        if let Some(route) = indexed_route {
            self.transport_group_id_index
                .insert(route, group_id.clone());
        }
        let origin_commit_id = single_accepted_commit_id(&result);

        let terminalized = if let Some(selected_tip) = result.selected_tip {
            let selected_tip = EpochId(selected_tip);
            self.invalidate_deferred_peel_candidate_cache(group_id);
            self.epoch_manager
                .set_stable(group_id.clone(), selected_tip);
            // Diagnostic only: classify this applied selection as a forward
            // advance or a post-settle reorg for quiescence tuning. This MUST
            // NOT influence convergence or branch selection — it only observes
            // the branch the engine has already committed to. See
            // relay-delivery-telemetry.md §"Validation: post-settle reorg rate".
            if let (Some(selected_fork_epoch), Some(selected_branch_id)) = (
                result.selected_fork_epoch,
                result.selected_branch_id.as_deref(),
            ) {
                self.engine_metrics.note_applied_selection(
                    group_id,
                    result.convergence_status,
                    selected_fork_epoch,
                    selected_tip.0,
                    selected_branch_id,
                    now_ms,
                );
            }
            // The canonical transaction already committed these non-disband
            // effects. Publish them before unrelated, fallible candidate cleanup
            // can return: a removed copy cannot reconstruct its old membership.
            if let Some(membership_effects) = membership_effects {
                self.emit_convergence_events(
                    group_id,
                    membership_effects,
                    previous_tip,
                    selected_tip,
                    &group_changes,
                )?;
            } else {
                // These earlier commits are already canonical even if the
                // closing disband's tombstone cleanup fails. Their deltas are
                // local to this apply and cannot be reconstructed on retry.
                self.emit_applied_group_changes(
                    group_id,
                    group_changes
                        .iter()
                        .filter(|commit| commit.resulting_epoch < selected_tip),
                );
            }
            let disband_settled = self
                .settle_disband_after_convergence(
                    group_id,
                    &result.accepted_commits,
                    origin_commit_id.as_ref(),
                )
                .map_err(|error| OpenMlsProjectionError::Storage(error.to_string()))?;
            let reinit_settled = if disband_settled {
                false
            } else {
                self.settle_reinit_after_convergence(
                    group_id,
                    &result.accepted_commits,
                    origin_commit_id.as_ref(),
                )
                .map_err(|error| OpenMlsProjectionError::Storage(error.to_string()))?
            };
            disband_settled || reinit_settled
        } else {
            let disband_settled = self
                .settle_disband_after_convergence(
                    group_id,
                    &result.accepted_commits,
                    origin_commit_id.as_ref(),
                )
                .map_err(|error| OpenMlsProjectionError::Storage(error.to_string()))?;
            let reinit_settled = if disband_settled {
                false
            } else {
                self.settle_reinit_after_convergence(
                    group_id,
                    &result.accepted_commits,
                    origin_commit_id.as_ref(),
                )
                .map_err(|error| OpenMlsProjectionError::Storage(error.to_string()))?
            };
            disband_settled || reinit_settled
        };
        self.events_buf.extend(application_events);
        self.emit_invalidated_app_events(group_id, &result)?;
        self.emit_rejected_proposal_convergence_audits(group_id, &result);
        self.emit_rolled_back_commits(group_id, &result, &pre_apply_commit_states)?;
        self.emit_superseded_processed_commits(group_id, &result)?;
        // Last, so the revival lands on rows the re-adopted commit's own
        // `GroupStateChanged` re-record has already restored — the ordering
        // `clear_local_publish_failure` needs for the same reason.
        self.emit_revalidated_commits(group_id, &result, &pre_apply_commit_states)?;

        // A selected branch reached the canonical state (Settled): the run is
        // applied/stable. With no selected branch the pass simply settled with
        // nothing to apply.
        let applied_phase = if terminalized || result.selected_tip.is_some() {
            ConvergencePhase::Applied
        } else {
            ConvergencePhase::Stable
        };
        self.audit_group_with_context(
            group_id,
            convergence_run_context(&run_id, applied_phase),
            marmot_forensics::AuditEventKind::ConvergenceRunState {
                phase: applied_phase,
                current_tip_epoch: result.selected_tip.or(Some(previous_tip.0)),
                retained_anchor_horizon: Some(retained_anchor_epoch),
                reason: None,
                error_kind: None,
            },
        );

        // A successful settled pass has acted on the proposal-arrival edge.
        // Keeping the one-bit per-group signal after this point can only
        // request redundant scheduling; any later proposal ingress recreates
        // it normally.
        self.valid_proposal_groups.remove(group_id);
        self.remember_canonicalization_result_messages(&result);
        // A selected context can unlock raw ciphertext, not just applications
        // already unwrapped by the pass. Preserve its ordinary retry wake.
        let peel_ready = result.selected_tip.is_some()
            && self
                .deferred_peel_cutoff_delay_ms(group_id)
                .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?
                == Some(0);
        if peel_ready
            || self
                .has_pending_canonical_applications(group_id)
                .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?
        {
            self.schedule_pending_convergence_group(group_id);
        }
        Ok(result)
    }

    /// Select a branch for an active frozen batch and apply it atomically.
    ///
    /// Every error before the apply commits leaves the pass unresolved, so the
    /// caller records it against the batch's failure budget; the step it names
    /// is aggregate diagnostics (mdk#2684). The announcements after the commit
    /// stay with the caller: by then the pass is complete and a later error
    /// there cannot replay it.
    #[expect(
        clippy::too_many_arguments,
        reason = "each input is a distinct piece of the frozen pass's resolution context"
    )]
    fn resolve_frozen_convergence_pass(
        &mut self,
        group_id: &GroupId,
        pass: &DurableConvergencePass,
        previous_tip: EpochId,
        policy: CanonicalizationPolicy,
        now: ConvergenceTime,
        deadline: Option<std::time::Duration>,
        retained_anchor_epoch: u64,
        run_id: &str,
    ) -> Result<FrozenPassResolution, ConvergencePassFailure> {
        let now_ms = now.monotonic_ms;
        let max_retained_anchor_rewind = policy.convergence.max_rewind_commits;
        let state = CanonicalizationState {
            current_tip_epoch: previous_tip.0,
            retained_anchor_epoch,
            // The pass has already crossed its immutable cutoff. Keep the
            // canonicalization model's legacy status calculation settled;
            // membership, not a live re-enumeration, now controls the batch.
            last_convergence_relevant_input_ms: now_ms
                .saturating_sub(policy.settlement_quiescence_ms),
            seen_message_ids: std::collections::BTreeSet::new(),
        };

        let max_rewind_commits = policy.convergence.max_rewind_commits;
        self.audit_group_with_context(
            group_id,
            convergence_run_context(run_id, ConvergencePhase::Started),
            marmot_forensics::AuditEventKind::ConvergenceRunState {
                phase: ConvergencePhase::Started,
                current_tip_epoch: Some(previous_tip.0),
                retained_anchor_horizon: Some(retained_anchor_epoch),
                reason: None,
                error_kind: None,
            },
        );
        let replay_profile_policy = ReplayProfilePolicy {
            reject_legacy_group_additions: self.new_protocol_profile
                == cgka_traits::group::ProtocolProfile::Current,
        };
        let admitted_message_ids: Vec<MessageId> = pass
            .members
            .iter()
            .map(|member| member.message_id.clone())
            .collect();
        let shared_seen_message_ids = self.seen_pass_members_hex(&admitted_message_ids);
        let options = StoredCanonicalizationOptions {
            replay_profile: replay_profile_policy,
            admitted_message_ids: Some(&admitted_message_ids),
            shared_seen_message_ids: Some(shared_seen_message_ids),
            admit_app_witnesses: {
                #[cfg(feature = "test-policy-overrides")]
                {
                    self.admit_app_witnesses
                }
                #[cfg(not(feature = "test-policy-overrides"))]
                {
                    true
                }
            },
            replay_probe_budget_override: {
                #[cfg(feature = "test-policy-overrides")]
                {
                    self.replay_probe_budget_override
                }
                #[cfg(not(feature = "test-policy-overrides"))]
                {
                    None
                }
            },
        };
        let result = if let Some(deadline) = deadline {
            let mut continuation = self.canonical_replays.remove(group_id);
            let result = crate::openmls_projection::canonicalize_stored_slice(
                self.storage.as_ref(),
                &self.rewinds,
                group_id,
                state,
                vec![],
                policy,
                now_ms,
                options,
                pass.generation,
                &mut continuation,
                &mut crate::openmls_projection::ReplaySlice::new(
                    self.monotonic.as_ref(),
                    deadline,
                    self.replay_slice_probe_limit,
                ),
            )
            .map_err(ConvergencePassFailure::at(ConvergencePassStep::Select))?;
            if let Some(continuation) = continuation {
                self.canonical_replays
                    .insert(group_id.clone(), continuation);
            }
            let Some(result) = result else {
                self.schedule_pending_convergence_group(group_id);
                return Ok(FrozenPassResolution::Yielded);
            };
            result
        } else {
            self.canonical_replays.remove(group_id);
            canonicalize_stored_openmls_messages_with_profile_policy(
                self.storage.as_ref(),
                &self.rewinds,
                group_id,
                state,
                vec![],
                policy,
                now_ms,
                options,
            )
            .map_err(ConvergencePassFailure::at(ConvergencePassStep::Select))?
        };
        let mut result = result;
        #[cfg(feature = "test-conformance-snapshot")]
        {
            self.conformance_replay_probe_count = self
                .conformance_replay_probe_count
                .saturating_add(result.replay_probe_count);
        }
        let evaluated_status = result.convergence_status;
        // Missing dependencies stay retained for the next generation. Once a
        // pass is frozen, later arrivals cannot extend or alter this batch.
        if matches!(
            result.convergence_status,
            ConvergenceStatus::Syncing | ConvergenceStatus::Resolving
        ) {
            result.convergence_status = ConvergenceStatus::Settled;
        }
        let error_kinds: Vec<String> = result
            .errors
            .iter()
            .map(|error| canonicalization_error_tag(*error).to_string())
            .collect();
        self.audit_group_with_context(
            group_id,
            convergence_run_context(run_id, ConvergencePhase::Evaluating),
            crate::audit_helpers::convergence_decision_event(
                previous_tip.0,
                max_rewind_commits,
                result.selection_trace.as_ref(),
                error_kinds.clone(),
            ),
        );
        if matches!(
            evaluated_status,
            ConvergenceStatus::Syncing | ConvergenceStatus::Resolving
        ) {
            self.audit_group_with_context(
                group_id,
                convergence_run_context(run_id, ConvergencePhase::Waiting),
                marmot_forensics::AuditEventKind::ConvergenceRunState {
                    phase: ConvergencePhase::Waiting,
                    current_tip_epoch: Some(previous_tip.0),
                    retained_anchor_horizon: Some(retained_anchor_epoch),
                    reason: Some(
                        match evaluated_status {
                            ConvergenceStatus::Resolving => "resolving",
                            _ => "syncing",
                        }
                        .to_string(),
                    ),
                    error_kind: None,
                },
            );
        }

        // Missing branch state inside the rollback horizon must leave
        // canonical state unchanged and move the group to `Unrecoverable`.
        // This includes an epoch anchor and the exact checkpoint required to
        // realize a locally authored pre-upgrade commit.
        let missing_retained_state = result.errors.iter().copied().find(|error| {
            matches!(
                error,
                CanonicalizationError::MissingRetainedAnchor
                    | CanonicalizationError::MissingOwnCommitCheckpoint
            )
        });
        if let Some(missing_retained_state) = missing_retained_state {
            let error_kind = canonicalization_error_tag(missing_retained_state);
            let halt = ConvergencePassFailure::at(ConvergencePassStep::Halt);
            let mut group = self
                .live_group_record(group_id)
                .map_err(|e| halt(engine_projection_error(e)))?;
            if !group.unrecoverable {
                group.unrecoverable = true;
                self.storage
                    .put_group_keeping_roster(&group)
                    .map_err(|e| halt(OpenMlsProjectionError::Storage(format!("{e:?}"))))?;
            }
            let previous_state = self
                .epoch_manager
                .state(group_id)
                .map(|state| crate::audit_helpers::epoch_state_name_str(state.name()).to_string());
            self.epoch_manager.mark_unrecoverable(group_id);
            let epoch = self.epoch_manager.epoch(group_id).unwrap_or(previous_tip);
            self.audit_group(
                group_id,
                marmot_forensics::AuditEventKind::EpochStateChanged {
                    previous_state,
                    new_state: "unrecoverable".to_string(),
                    epoch: epoch.0,
                    reason: error_kind.to_string(),
                    pending_ref: None,
                    pending_kind: None,
                },
            );
            self.events_buf.push_back(GroupEvent::GroupUnrecoverable {
                group_id: group_id.clone(),
            });
            self.audit_group_with_context(
                group_id,
                convergence_run_context(run_id, ConvergencePhase::Unrecoverable),
                marmot_forensics::AuditEventKind::ConvergenceRunState {
                    phase: ConvergencePhase::Unrecoverable,
                    current_tip_epoch: Some(previous_tip.0),
                    retained_anchor_horizon: Some(retained_anchor_epoch),
                    reason: None,
                    error_kind: Some(error_kind.to_string()),
                },
            );
            return Ok(FrozenPassResolution::Finished(Box::new(result)));
        }
        if result.convergence_status == ConvergenceStatus::Blocked {
            self.audit_group_with_context(
                group_id,
                convergence_run_context(run_id, ConvergencePhase::Blocked),
                marmot_forensics::AuditEventKind::ConvergenceRunState {
                    phase: ConvergencePhase::Blocked,
                    current_tip_epoch: Some(previous_tip.0),
                    retained_anchor_horizon: Some(retained_anchor_epoch),
                    reason: Some("blocked".to_string()),
                    error_kind: None,
                },
            );
            let mut blocked_pass = pass.clone();
            blocked_pass.phase = ConvergencePassPhase::Completed;
            blocked_pass.fairness_slot_available = false;
            blocked_pass.retry = None;
            self.storage
                .put_convergence_pass(&blocked_pass)
                .map_err(storage_projection_error)
                .map_err(ConvergencePassFailure::at(
                    ConvergencePassStep::CompleteBlocked,
                ))?;
            self.schedule_drain_for_retained_outbound_intents(group_id);
            return Ok(FrozenPassResolution::Finished(Box::new(result)));
        }

        let mut completed_pass = pass.clone();
        completed_pass.phase = ConvergencePassPhase::Completed;
        completed_pass.fairness_slot_available = true;
        completed_pass.retry = None;
        // The disposition writes are part of the atomic convergence apply.
        // Snapshot their prior values first, then emit forensic transitions
        // only after that transaction commits so the audit receiver never
        // observes a state change that rolled back.
        let disposition_transitions = if self.recorder.is_enabled() {
            openmls_canonicalization_dispositions(&result)
                .map_err(ConvergencePassFailure::at(
                    ConvergencePassStep::PrepareApply,
                ))?
                .into_iter()
                .map(|disposition| {
                    let record = self
                        .storage
                        .get_message(&disposition.message_id)
                        .map_err(storage_projection_error)?;
                    Ok((disposition, record.state))
                })
                .collect::<Result<Vec<_>, OpenMlsProjectionError>>()
                .map_err(ConvergencePassFailure::at(
                    ConvergencePassStep::PrepareApply,
                ))?
        } else {
            Vec::new()
        };
        let pre_apply_commit_states =
            self.pre_apply_commit_states(&result)
                .map_err(ConvergencePassFailure::at(
                    ConvergencePassStep::PrepareApply,
                ))?;
        // Capture the actual source tree only after selection finishes. Yielded,
        // rejected and app-only passes must not pay for a membership snapshot.
        let previous_membership = if result.selected_tip.is_some() {
            Some(
                self.canonical_membership_snapshot(group_id)
                    .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))
                    .map_err(ConvergencePassFailure::at(
                        ConvergencePassStep::PrepareApply,
                    ))?,
            )
        } else {
            None
        };
        let sibling_context = if result.selected_tip.is_some() {
            self.sibling_self_removal_context(group_id)
                .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))
                .map_err(ConvergencePassFailure::at(
                    ConvergencePassStep::PrepareApply,
                ))?
        } else {
            None
        };
        let (group_changes, application_events, membership_effects, indexed_route) = self
            .storage
            .with_transaction(|storage| {
                let output = apply_openmls_canonicalization_result_with_profile_policy(
                    storage,
                    &self.rewinds,
                    group_id,
                    &result,
                    crate::openmls_projection::AnchorRetention {
                        max_rewind: max_retained_anchor_rewind,
                        applied_at: self.wall_clock.now(),
                    },
                    replay_profile_policy,
                    sibling_context.as_ref(),
                )?;
                // Membership cleanup belongs to canonical apply: a failed queue or
                // leave-request write must roll back MLS and the completed pass too.
                let mut loaded_mls_group = None;
                let membership_effects = if let Some(before) = previous_membership.as_ref() {
                    let group = self
                        .load_mls_group_in(storage.mls_storage(), group_id)
                        .map_err(|error| OpenMlsProjectionError::Storage(format!("{error:?}")))?
                        .ok_or_else(|| {
                            OpenMlsProjectionError::Replay("selected group missing".into())
                        })?;
                    let effects =
                        // Disband owns its terminal cleanup and must not announce an
                        // intermediate local restoration from its replayed source tree.
                        if crate::app_components::lifecycle_of_group(&group)
                            .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?
                            == Some(cgka_traits::app_components::GroupLifecycleV1::Disbanded)
                        {
                            None
                        } else {
                            let after = crate::membership_effects::MembershipSnapshot::capture(
                                &group,
                                self.identity.self_id(),
                                self.live_group_record_in(storage, group_id)
                                    .map_err(engine_projection_error)?
                                    .removed,
                            );
                            Some(
                                self.prepare_canonical_membership_effects_on_storage(
                                    storage, group_id, before, &after,
                                )
                                .map_err(|error| {
                                    OpenMlsProjectionError::Storage(error.to_string())
                                })?,
                            )
                        };
                    loaded_mls_group = Some(group);
                    effects
                } else {
                    None
                };
                let indexed_route = match loaded_mls_group.as_ref() {
                    Some(group) => self.persist_transport_group_route_in(storage, group_id, group),
                    None => self
                        .load_mls_group_in(storage.mls_storage(), group_id)
                        .ok()
                        .flatten()
                        .and_then(|group| {
                            self.persist_transport_group_route_in(storage, group_id, &group)
                        }),
                };
                storage.put_convergence_pass(&completed_pass)?;
                crate::roster_tag_keys::record_tag_keys(
                    storage,
                    group_id,
                    &output.roster_tag_keys,
                    self.wall_clock.now(),
                )?;
                let application_events =
                    Self::application_replay_events(group_id, &output.observations)?;
                let now_unix = self.wall_clock.now().0;
                for event in &application_events {
                    storage
                        .put_pending_application_event(event)
                        .map_err(storage_projection_error)?;
                    if let GroupEvent::MessageReceived {
                        sender,
                        sender_leaf_index: Some(leaf),
                        epoch,
                        ..
                    } = event
                    {
                        crate::ratchet_tree_custody::record_canonical_leaf_application_completion(
                            storage, group_id, *leaf, sender, *epoch, now_unix,
                        )
                        .map_err(|e| {
                            OpenMlsProjectionError::Storage(format!(
                                "ratchet_tree app completion: {e:?}"
                            ))
                        })?;
                    }
                }
                Ok::<_, OpenMlsProjectionError>((
                    output.group_changes,
                    application_events,
                    membership_effects,
                    indexed_route,
                ))
            })
            .map_err(ConvergencePassFailure::at(ConvergencePassStep::Apply))?;
        Ok(FrozenPassResolution::Applied(Box::new(
            AppliedConvergencePass {
                result,
                completed_pass,
                disposition_transitions,
                pre_apply_commit_states,
                group_changes,
                application_events,
                membership_effects,
                indexed_route,
            },
        )))
    }

    /// Charge a failed attempt to its frozen batch and schedule the next one.
    ///
    /// The apply rolled back, so the stored pass is still `pass`. The caller
    /// returns the attempt's error either way; a record that cannot be written
    /// leaves the batch as it was, and the host's own error backoff covers it.
    #[expect(
        clippy::too_many_arguments,
        reason = "each input is a distinct field of the failure record it writes"
    )]
    fn record_convergence_pass_failure(
        &mut self,
        pass: &DurableConvergencePass,
        step: ConvergencePassStep,
        error: &OpenMlsProjectionError,
        now: ConvergenceTime,
        previous_tip: EpochId,
        retained_anchor_epoch: u64,
        run_id: &str,
    ) {
        let group_id = &pass.group_id;
        let failed_attempts = pass
            .retry
            .as_ref()
            .map_or(0, |retry| retry.failed_attempts)
            .saturating_add(1);
        let parked = failed_attempts >= CONVERGENCE_PASS_PARK_AFTER_FAILURES;
        let retry_after_ms = convergence_pass_retry_delay_ms(failed_attempts);
        let mut failed = pass.clone();
        failed.clock_instance_id = self.convergence_clock_instance_id;
        failed.retry = Some(ConvergencePassRetry {
            failed_attempts,
            failed_step: step,
            next_attempt_monotonic_ms: now.monotonic_ms.saturating_add(retry_after_ms),
            next_attempt_wall_ms: now.wall_ms.saturating_add(retry_after_ms),
            parked_at_wall_ms: parked.then_some(now.wall_ms),
        });
        if self.storage.put_convergence_pass(&failed).is_err() {
            tracing::warn!(
                target: "cgka_engine::distributed_convergence",
                method = "record_convergence_pass_failure",
                step = step.as_str(),
                error_kind = projection_error_kind(error),
                "convergence pass attempt failed and its failure could not be recorded"
            );
            return;
        }
        tracing::warn!(
            target: "cgka_engine::distributed_convergence",
            method = "record_convergence_pass_failure",
            step = step.as_str(),
            error_kind = projection_error_kind(error),
            failed_attempts,
            parked,
            retry_after_ms,
            "convergence pass attempt failed"
        );
        let phase = if parked {
            ConvergencePhase::Blocked
        } else {
            ConvergencePhase::Failed
        };
        self.audit_group_with_context(
            group_id,
            convergence_run_context(run_id, phase),
            marmot_forensics::AuditEventKind::ConvergenceRunState {
                phase,
                current_tip_epoch: Some(previous_tip.0),
                retained_anchor_horizon: Some(retained_anchor_epoch),
                reason: Some(if parked {
                    format!("pass_parked:{}", step.as_str())
                } else {
                    format!("pass_failed:{}", step.as_str())
                }),
                error_kind: Some(projection_error_kind(error).to_string()),
            },
        );
        // The host re-reads the schedule and arms the next attempt; a parked
        // pass reports none.
        self.schedule_pending_convergence_group(group_id);
    }

    /// Emit immutable commit deltas without reading live MLS state, including
    /// earlier commits in a pass whose closing commit deleted that state.
    pub(super) fn emit_applied_group_changes<'a>(
        &mut self,
        group_id: &GroupId,
        group_changes: impl IntoIterator<Item = &'a AppliedGroupChanges>,
    ) {
        // Each accepted replayed commit retains its own source-state delta.
        // A net previous-tip -> final-tip diff loses intermediate changes and
        // cannot supply either a shared target id or a fork-withdrawal link.
        for commit in group_changes {
            for (actor, change) in &commit.changes {
                self.push_group_state_change(
                    group_id,
                    commit.resulting_epoch,
                    Some(actor.clone()),
                    change.clone(),
                    Some(commit.commit_id.clone()),
                );
            }
        }
    }

    /// Emit authenticated per-commit activity and reconcile local removal state.
    /// Roster repairs change membership/send eligibility without fabricating invitations.
    fn emit_convergence_events(
        &mut self,
        group_id: &GroupId,
        membership_effects: crate::membership_effects::CanonicalMembershipEffects,
        previous_tip: EpochId,
        selected_tip: EpochId,
        group_changes: &[AppliedGroupChanges],
    ) -> Result<(), OpenMlsProjectionError> {
        if previous_tip != selected_tip {
            self.events_buf.push_back(GroupEvent::EpochChanged {
                group_id: group_id.clone(),
                from: previous_tip,
                to: selected_tip,
            });
        }

        self.emit_applied_group_changes(group_id, group_changes);
        self.finish_canonical_membership_effects(group_id, membership_effects);
        if self
            .with_mls_group(group_id, |group| {
                Ok(crate::identity::local_leaf_is_active(
                    group,
                    self.identity.self_id(),
                ))
            })
            .map_err(|error| OpenMlsProjectionError::Replay(error.to_string()))?
        {
            if self
                .load_leave_request_state(group_id)
                .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?
                .is_some()
            {
                // The selected branch advanced without consuming our
                // SelfRemove. The proposal is epoch-bound, but the durable
                // leave request is not; keep the send gate so the async
                // convergence wrapper can publish a fresh proposal. A pass
                // can also apply from ingest, where no wrapper runs, so
                // schedule the group: the branch may have undone the
                // step-down or blocked the leave, and only the re-drive in
                // the next advance stages or records either.
                self.leaving_groups.insert(group_id.clone());
                self.schedule_pending_convergence_group(group_id);
            } else if self.leaving_groups.contains(group_id) {
                // Compatibility cleanup for a pre-durable in-memory gate.
                self.leaving_groups.remove(group_id);
            }
        }

        Ok(())
    }

    pub(crate) fn application_replay_events(
        group_id: &GroupId,
        observations: &[OpenMlsReplayObservation],
    ) -> Result<Vec<GroupEvent>, OpenMlsProjectionError> {
        let mut events = Vec::new();
        for observation in observations {
            let OpenMlsReplayObservation::ApplicationProcessed {
                message_id,
                source_epoch,
                sender,
                sender_leaf_index,
                payload,
                retention,
                authority,
                encrypted_media_secret,
                ..
            } = observation
            else {
                continue;
            };
            if sender.is_empty() {
                // Backstop for the mirror-on-all-seams contract (#383): the
                // replay arm never produces an empty-sender observation, but
                // an unattributable application message must not surface as
                // MessageReceived from any seam.
                tracing::warn!(
                    target: "cgka_engine::distributed_convergence",
                    method = "application_replay_events",
                    "skipping replayed application message with unattributable sender"
                );
                continue;
            }
            events.push(GroupEvent::MessageReceived {
                group_id: group_id.clone(),
                message_id: message_id_from_hex(message_id)?,
                epoch: cgka_traits::EpochId(*source_epoch),
                sender: MemberId::new(sender.clone()),
                sender_leaf_index: *sender_leaf_index,
                payload: payload.clone(),
                retention: *retention,
                authority: *authority,
                encrypted_media_secret: encrypted_media_secret.clone(),
            });
        }
        Ok(events)
    }

    fn emit_invalidated_app_events(
        &mut self,
        group_id: &GroupId,
        result: &CanonicalizationResult,
    ) -> Result<(), OpenMlsProjectionError> {
        for invalidated in &result.invalidated_app_messages {
            // A future-epoch decrypt miss is retryable and must not be
            // announced as permanently gone. The same reason at or below the
            // resulting tip is terminal, however, and must reach the app.
            if invalidated_app_is_retryable(result, invalidated) {
                continue;
            }
            self.events_buf
                .push_back(GroupEvent::AppMessageInvalidated {
                    group_id: group_id.clone(),
                    message_id: message_id_from_hex(&invalidated.message_id)?,
                    epoch: EpochId(invalidated.epoch),
                    reason: app_invalidation_reason(invalidated.reason),
                    decrypted_payload_ref: invalidated.decrypted_payload_ref.clone(),
                });
        }
        Ok(())
    }

    fn emit_rejected_proposal_convergence_audits(
        &mut self,
        group_id: &GroupId,
        result: &CanonicalizationResult,
    ) {
        for dropped in &result.dropped_messages {
            let Some(category) = dropped.rejection_category else {
                continue;
            };
            self.audit_group(
                group_id,
                marmot_forensics::AuditEventKind::Rejection {
                    msg_id: dropped.message_id.clone(),
                    reason: crate::app_components::proposal_rejection_category_tag(category)
                        .to_string(),
                },
            );
        }
    }

    /// Stored `(state, epoch)` of every commit this pass is about to re-state,
    /// read BEFORE the apply transaction overwrites it.
    ///
    /// `ConvergenceDeferred` has exactly one writer — a pass's own disposition
    /// persistence — so it is the durable record of "a pass already parked this
    /// commit". But that persistence runs inside the apply transaction, ahead
    /// of every event emission, so by the time the withdrawal seam reads the
    /// row it can no longer tell a commit this pass parked from one an earlier
    /// pass parked and already announced. The pre-apply snapshot is where that
    /// answer lives, and being durable state it survives the restart a
    /// re-adoption days later depends on.
    ///
    /// Scoped to commits: proposals and application messages have their own
    /// disposition seams and never carry a state-notification withdrawal.
    fn pre_apply_commit_states(
        &self,
        result: &CanonicalizationResult,
    ) -> Result<BTreeMap<String, (MessageState, EpochId)>, OpenMlsProjectionError> {
        let deferred_commits = result
            .deferred_messages
            .iter()
            .filter(|deferred| deferred.kind == MessageKind::Commit)
            .map(|deferred| deferred.message_id.as_str());
        let mut states = BTreeMap::new();
        for message_id_hex in result
            .accepted_commits
            .iter()
            .map(String::as_str)
            .chain(deferred_commits)
        {
            let message_id = message_id_from_hex(message_id_hex)?;
            match self.storage.get_message(&message_id) {
                Ok(record) => {
                    states.insert(message_id_hex.to_owned(), (record.state, record.epoch));
                }
                // No stored row: nothing was ever applied or parked under this
                // id, so there is neither a withdrawal to suppress nor one to
                // take back. Any other storage failure propagates — masking a
                // locked or corrupt backend here would silently re-announce.
                Err(StorageError::NotFound) => {}
                Err(e) => return Err(OpenMlsProjectionError::Storage(format!("{e:?}"))),
            }
        }
        Ok(states)
    }

    /// Emit a [`GroupEvent::CommitRolledBack`] for every commit that this
    /// convergence pass deferred because its still-eligible branch lost
    /// selection: a commit that was previously applied through stored
    /// convergence (and so synthesized kind-1210 group system rows stamped
    /// with its `origin_commit_id`) can later lose a same-epoch fork during a
    /// reorg. The app uses `invalidated_commit_id` to tombstone those
    /// origin-linked rows so a losing branch's "Alice added Bob"-style
    /// history does not survive.
    ///
    /// Each rolled-back commit also gets a [`GroupEvent::GroupStateInvalidated`]:
    /// the spec-required explicit withdrawal of every state notification
    /// attributed to the superseded commit (convergence.md "Applying the
    /// selected branch"). This covers the client's own published-and-confirmed
    /// commit when it loses branch selection.
    ///
    /// Announced at most once per parking. A parked commit stays a
    /// canonicalization input, so every later pass re-states it until it is
    /// adopted or retired; re-announcing an unchanged withdrawal costs the app
    /// a storage round trip per pass and makes announcement history unusable as
    /// evidence of what was actually withdrawn. `pre_apply_states` says which
    /// side of that line a commit is on — see
    /// [`Self::emit_revalidated_commits`] for the other end of the lifecycle.
    fn emit_rolled_back_commits(
        &mut self,
        group_id: &GroupId,
        result: &CanonicalizationResult,
        pre_apply_states: &BTreeMap<String, (MessageState, EpochId)>,
    ) -> Result<(), OpenMlsProjectionError> {
        for deferred in &result.deferred_messages {
            if deferred.kind != MessageKind::Commit {
                continue;
            }
            let pre_apply = pre_apply_states.get(&deferred.message_id).copied();
            // An earlier pass parked this commit and announced its withdrawal
            // then. Nothing about that withdrawal changed by parking again.
            if matches!(pre_apply, Some((MessageState::ConvergenceDeferred, _))) {
                continue;
            }
            // `NonSelectedEligibleBranch` is the only deferral that means
            // "branch selection put this commit on the losing side", which is
            // the one thing a withdrawal is entitled to say. On the production
            // path a stored commit reaches it through
            // `classify_losing_materialized_candidate_commits`, which early
            // returns unless a branch was actually selected.
            //
            // The other commit deferral, `MissingCandidateParent`, cannot mean
            // that, and the reason is a state invariant rather than a judgement
            // call. Production emits it from
            // `append_missing_parent_deferred_commits`, over the stored commits
            // the candidate-path BFS could not materialize; that set is filtered
            // by `unresolved_commit_state`, which admits `Created`, `Retryable`,
            // and `ConvergenceDeferred` and excludes `Processed`.
            // So a `MissingCandidateParent` deferral can never name a commit
            // this device previously applied — the commit has no applied
            // notifications to withdraw, and widening this filter to it would
            // reach nothing but rows that were never live.
            //
            // That invariant is what the branch's two state-derived reconcilers
            // rest on. The only route from `Processed` to `ConvergenceDeferred`
            // is losing to a *selected* branch, so a parked commit that was once
            // applied is always a genuine branch-selection withdrawal whatever
            // the pass recorded as its reason. Reason-agnostic repair is
            // therefore sound, and it is how the residue is covered:
            // `SqliteAppStorage::diverged_branch_selection_withdrawals`
            // reconciles any parked commit whose rows are still live at the next
            // account open, and `mark_evolution_superseded`'s state-derived
            // caller does the same for the maintenance record behind it. Neither
            // needs a speculative arm here.
            if deferred.reason
                != crate::canonicalization::DeferredMessageReason::NonSelectedEligibleBranch
            {
                continue;
            }
            // Deliberately NOT gated on the commit having been applied locally.
            // `pre_apply` reads `Created` for a rival this device buffered, the
            // pass materialized, and branch selection put on the losing side —
            // and that announces too. Narrowing to `Processed` would be the
            // wrong trade in both directions. The wide signal is inert where it
            // has nothing to retract: `origin_commit_id` is stamped only on rows
            // synthesized from an applied commit's `GroupStateChanged`, so every
            // consumer keyed on that id (the timeline withdrawal, the
            // last-verdict filter in the app's `project_group_system_rows`,
            // `mark_evolution_superseded`) matches nothing for a commit that was
            // never applied. And the pair is the only portable statement that a
            // NAMED commit lost selection, which is what a peer holding no branch
            // of its own records as its share of the fleet's agreement about a
            // fork's outcome.
            let invalidated_commit_id = message_id_from_hex(&deferred.message_id)?;
            // The stored record's epoch is the commit's source epoch (the fork
            // it lost). A missing record falls back to the selected branch's
            // fork epoch — the id-matched withdrawal is what conformance
            // requires; the epoch is presentation metadata.
            let epoch = pre_apply.map_or_else(
                || EpochId(result.selected_fork_epoch.unwrap_or(result.previous_tip)),
                |(_, epoch)| epoch,
            );
            self.events_buf.push_back(GroupEvent::CommitRolledBack {
                group_id: group_id.clone(),
                invalidated_commit_id: invalidated_commit_id.clone(),
            });
            self.events_buf
                .push_back(GroupEvent::GroupStateInvalidated {
                    group_id: group_id.clone(),
                    epoch,
                    invalidated_commit_id,
                    reason: GroupStateInvalidationReason::SupersededByBranchSelection,
                });
        }
        Ok(())
    }

    /// Take back the withdrawal announced for a commit branch selection has
    /// since RE-ADOPTED.
    ///
    /// A branch-selection withdrawal is provisional on the engine's side: the
    /// pass parks the loser `ConvergenceDeferred`, still a canonicalization
    /// input, precisely so a later pass holding deeper evidence can put it back
    /// on the selected branch. On the app's side it is terminal — since #1608
    /// the `app_events` upsert never revives a tombstone, because re-recording
    /// the same row is not evidence that the withdrawal was reversed. So the
    /// reversal has to arrive as its own explicit signal, or the re-adopted
    /// commit's system rows stay dead under a branch decision that no longer
    /// holds.
    ///
    /// An accepted commit whose pre-apply state was `ConvergenceDeferred` is
    /// exactly that reversal. The signal is deliberately not narrowed further
    /// to commits a withdrawal was actually announced for: revalidating a
    /// commit that never had one is a scoped no-op on the app side (nothing
    /// carries its `origin_commit_id` as a branch-selection tombstone), and
    /// that is cheaper than a second durable mark that would have to agree with
    /// this state for the life of the row.
    fn emit_revalidated_commits(
        &mut self,
        group_id: &GroupId,
        result: &CanonicalizationResult,
        pre_apply_states: &BTreeMap<String, (MessageState, EpochId)>,
    ) -> Result<(), OpenMlsProjectionError> {
        for accepted in &result.accepted_commits {
            let Some((MessageState::ConvergenceDeferred, epoch)) =
                pre_apply_states.get(accepted).copied()
            else {
                continue;
            };
            self.events_buf
                .push_back(GroupEvent::GroupStateRevalidated {
                    group_id: group_id.clone(),
                    epoch,
                    revalidated_commit_id: message_id_from_hex(accepted)?,
                });
        }
        Ok(())
    }

    /// Withdraw every commit this device PREVIOUSLY APPLIED (stored state
    /// `Processed`) that a convergence apply left off the selected branch.
    ///
    /// The canonicalization drop set only covers commits the candidate BFS
    /// could materialize. A device's OWN published-and-confirmed commit is not
    /// replayable through `process_message` (MLS cannot process own messages),
    /// so when a reorg supersedes it — a same-epoch sibling adjudicated
    /// through stored convergence — the own commit gets no disposition at all: no
    /// `CommitRolledBack`, no withdrawal, and the confirm-time
    /// `GroupStateChanged` rows survive as the issue #363 lie.
    ///
    /// Spec (convergence.md "Applying the selected branch"): branch selection
    /// superseding "a commit the client previously applied — including the
    /// client's own published and confirmed commit" MUST withdraw the state
    /// notifications attributed to it. `Processed` is exactly "previously
    /// applied"; not on the accepted path at or above the selected fork epoch
    /// is exactly "superseded". Commits the drop set already covered are
    /// skipped so each supersession is reported once.
    fn emit_superseded_processed_commits(
        &mut self,
        group_id: &GroupId,
        result: &CanonicalizationResult,
    ) -> Result<(), OpenMlsProjectionError> {
        if result.selected_tip.is_none() {
            return Ok(());
        }
        let Some(fork_epoch) = result.selected_fork_epoch else {
            return Ok(());
        };
        let accepted: std::collections::BTreeSet<&str> =
            result.accepted_commits.iter().map(String::as_str).collect();
        // Scope the scan to `fork_epoch` onward (mdk#745): rows below the fork
        // epoch are skipped anyway, so listing from `EpochId(0)` re-decoded and
        // re-projected the group's entire retained history on every apply. The
        // storage query filters `at_or_after_epoch`, yielding an identical set.
        // Only processed commits matter, so storage need not hand back the
        // applications delivered since the fork either (mdk#2330).
        let records = self
            .storage
            .list_openmls_messages_in_states(
                group_id,
                &[MessageState::Processed],
                EpochId(fork_epoch),
                OpenMlsContentFilter::Commits,
            )
            .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?;
        for record in records {
            if record.state != MessageState::Processed || record.epoch.0 < fork_epoch {
                continue;
            }
            let payload = StoredMessagePayload::decode(&record.payload)
                .map_err(|e| OpenMlsProjectionError::Serialize(format!("{e:?}")))?;
            let Some(message) = payload.as_openmls_wire() else {
                continue;
            };
            if project_mls_message(&message.payload)?.kind != OpenMlsContentKind::Commit {
                continue;
            }
            let record_id_hex = hex::encode(record.id.as_slice());
            // The same MLS bytes can be keyed by the wrap-time transport id
            // (own sent commits) or the content dedup id (inbound commits), so
            // acceptance is checked under both aliases before declaring the
            // record superseded.
            let content_id_hex = hex::encode(
                crate::message_processor::content_dedup_id(&message.payload).as_slice(),
            );
            if accepted.contains(record_id_hex.as_str())
                || accepted.contains(content_id_hex.as_str())
            {
                continue;
            }
            if result
                .deferred_messages
                .iter()
                .any(|deferred| deferred.message_id == record_id_hex)
                || result
                    .dropped_messages
                    .iter()
                    .any(|dropped| dropped.message_id == record_id_hex)
            {
                continue;
            }
            self.storage
                .update_message_state(&record.id, MessageState::EpochInvalidated)
                .map_err(|e| OpenMlsProjectionError::Storage(format!("{e:?}")))?;
            crate::ratchet_tree_custody::condemn_blob_for_commit(
                self.storage.as_ref(),
                group_id,
                &record.id,
                "epoch_invalidated",
                true,
                self.wall_clock.now().0,
            )
            .map_err(|e| {
                OpenMlsProjectionError::Storage(format!("condemn invalidated commit blob: {e:?}"))
            })?;
            self.audit_group(
                group_id,
                crate::audit_helpers::message_state_changed_event(
                    record_id_hex,
                    MessageState::EpochInvalidated,
                    "superseded_processed_commit",
                ),
            );
            self.events_buf.push_back(GroupEvent::CommitRolledBack {
                group_id: group_id.clone(),
                invalidated_commit_id: record.id.clone(),
            });
            self.events_buf
                .push_back(GroupEvent::GroupStateInvalidated {
                    group_id: group_id.clone(),
                    epoch: record.epoch,
                    invalidated_commit_id: record.id,
                    reason: GroupStateInvalidationReason::SupersededByBranchSelection,
                });
        }
        Ok(())
    }

    fn remember_canonicalization_result_messages(&mut self, result: &CanonicalizationResult) {
        for message_id in result
            .accepted_commits
            .iter()
            .chain(&result.accepted_proposals)
            .chain(&result.accepted_app_messages)
        {
            if let Ok(bytes) = hex::decode(message_id) {
                self.seen_message_ids
                    .insert(cgka_traits::types::MessageId::new(bytes));
            }
        }
        for dropped in &result.dropped_messages {
            if dropped.reason == crate::canonicalization::DroppedMessageReason::Malformed {
                continue;
            }
            if let Ok(bytes) = hex::decode(&dropped.message_id) {
                self.seen_message_ids
                    .insert(cgka_traits::types::MessageId::new(bytes));
            }
        }
        for invalidated in &result.invalidated_app_messages {
            // A future-epoch app message must stay eligible for a later pass.
            // Terminal at-or-below-tip decrypt misses are remembered normally.
            if invalidated_app_is_retryable(result, invalidated) {
                continue;
            }
            if let Ok(bytes) = hex::decode(&invalidated.message_id) {
                self.seen_message_ids
                    .insert(cgka_traits::types::MessageId::new(bytes));
            }
        }
    }
}

fn invalidated_app_is_retryable(
    result: &CanonicalizationResult,
    invalidated: &crate::canonicalization::InvalidatedAppMessage,
) -> bool {
    invalidated.reason == InvalidatedAppMessageReason::UndecryptableInCanonicalState
        && invalidated.epoch > result.selected_tip.unwrap_or(result.previous_tip)
}

/// The single commit id this convergence pass applied, hex-decoded to a
/// [`MessageId`], or `None` when the pass applied zero or several commits.
/// A terminal disband may use the sole accepted commit as its origin.
/// Ordinary activity rows instead retain their per-commit replay provenance.
fn single_accepted_commit_id(result: &CanonicalizationResult) -> Option<MessageId> {
    let [only_commit] = result.accepted_commits.as_slice() else {
        return None;
    };
    hex::decode(only_commit).ok().map(MessageId::new)
}

/// Result returned for a group already in `Unrecoverable`: no canonical
/// mutation, `MissingRetainedAnchor` reported, current tip preserved.
fn unrecoverable_result(current_tip: u64) -> CanonicalizationResult {
    CanonicalizationResult {
        previous_tip: current_tip,
        selected_tip: None,
        selected_fork_epoch: None,
        selected_branch_id: None,
        candidate_count: 0,
        eligible_count: 0,
        convergence_status: ConvergenceStatus::Blocked,
        accepted_commits: Vec::new(),
        accepted_proposals: Vec::new(),
        accepted_app_messages: Vec::new(),
        deferred_messages: Vec::new(),
        invalidated_app_messages: Vec::new(),
        dropped_messages: Vec::new(),
        already_seen: Vec::new(),
        queued_outbound_intents: Vec::new(),
        publishable_outbound_messages: Vec::new(),
        errors: vec![CanonicalizationError::MissingRetainedAnchor],
        #[cfg(feature = "test-conformance-snapshot")]
        replay_probe_count: 0,
        selection_trace: None,
    }
}

/// Collecting-pass no-op result. The caller must schedule the group's durable
/// cutoff rather than interpreting this as a canonicalization failure.
fn waiting_result(current_tip: u64) -> CanonicalizationResult {
    CanonicalizationResult {
        previous_tip: current_tip,
        selected_tip: None,
        selected_fork_epoch: None,
        selected_branch_id: None,
        candidate_count: 0,
        eligible_count: 0,
        convergence_status: ConvergenceStatus::Syncing,
        accepted_commits: Vec::new(),
        accepted_proposals: Vec::new(),
        accepted_app_messages: Vec::new(),
        deferred_messages: Vec::new(),
        invalidated_app_messages: Vec::new(),
        dropped_messages: Vec::new(),
        already_seen: Vec::new(),
        queued_outbound_intents: Vec::new(),
        publishable_outbound_messages: Vec::new(),
        errors: Vec::new(),
        #[cfg(feature = "test-conformance-snapshot")]
        replay_probe_count: 0,
        selection_trace: None,
    }
}

fn settled_empty_result(current_tip: u64) -> CanonicalizationResult {
    let mut result = waiting_result(current_tip);
    result.convergence_status = ConvergenceStatus::Settled;
    result
}

/// Blocked no-op result for a hydration-quarantined group: convergence ran
/// against nothing, selected nothing, and reports no errors — the group is
/// deliberately frozen, not failing.
fn quarantined_result(current_tip: u64) -> CanonicalizationResult {
    CanonicalizationResult {
        previous_tip: current_tip,
        selected_tip: None,
        selected_fork_epoch: None,
        selected_branch_id: None,
        candidate_count: 0,
        eligible_count: 0,
        convergence_status: ConvergenceStatus::Blocked,
        accepted_commits: Vec::new(),
        accepted_proposals: Vec::new(),
        accepted_app_messages: Vec::new(),
        deferred_messages: Vec::new(),
        invalidated_app_messages: Vec::new(),
        dropped_messages: Vec::new(),
        already_seen: Vec::new(),
        queued_outbound_intents: Vec::new(),
        publishable_outbound_messages: Vec::new(),
        errors: Vec::new(),
        #[cfg(feature = "test-conformance-snapshot")]
        replay_probe_count: 0,
        selection_trace: None,
    }
}

fn message_id_from_hex(encoded: &str) -> Result<MessageId, OpenMlsProjectionError> {
    hex::decode(encoded)
        .map(MessageId::new)
        .map_err(|e| OpenMlsProjectionError::Decode(format!("invalid message id hex: {e:?}")))
}

fn app_invalidation_reason(reason: InvalidatedAppMessageReason) -> AppMessageInvalidationReason {
    match reason {
        InvalidatedAppMessageReason::LosingBranch => AppMessageInvalidationReason::LosingBranch,
        InvalidatedAppMessageReason::BeyondAnchor => AppMessageInvalidationReason::BeyondAnchor,
        InvalidatedAppMessageReason::BeyondAppRetention => {
            AppMessageInvalidationReason::BeyondAppRetention
        }
        InvalidatedAppMessageReason::UndecryptableInCanonicalState => {
            AppMessageInvalidationReason::UndecryptableInCanonicalState
        }
    }
}

fn canonicalization_error_tag(error: CanonicalizationError) -> &'static str {
    match error {
        CanonicalizationError::UnsupportedPolicy => "unsupported_policy",
        CanonicalizationError::MissingRetainedAnchor => "missing_retained_anchor",
        CanonicalizationError::MissingOwnCommitCheckpoint => "missing_own_commit_checkpoint",
        CanonicalizationError::CandidateStateUnavailable => "candidate_state_unavailable",
        CanonicalizationError::MlsValidationFailed => "mls_validation_failed",
        CanonicalizationError::OutboundIntentStale => "outbound_intent_stale",
        CanonicalizationError::StorageUnavailable => "storage_unavailable",
    }
}

fn encode_convergence_policy(
    policy: &CanonicalizationPolicy,
) -> Result<Vec<u8>, OpenMlsProjectionError> {
    serde_json::to_vec(policy).map_err(|e| OpenMlsProjectionError::Serialize(format!("{e:?}")))
}

fn decode_convergence_policy(
    bytes: &[u8],
) -> Result<CanonicalizationPolicy, OpenMlsProjectionError> {
    let policy: CanonicalizationPolicy = serde_json::from_slice(bytes)
        .map_err(|e| OpenMlsProjectionError::Serialize(format!("{e:?}")))?;
    // A stored policy that violates the witness-override bound must not drive branch
    // selection; reject it at read time.
    policy
        .validate()
        .map_err(|e| OpenMlsProjectionError::InvalidPolicy(e.to_string()))?;
    Ok(policy)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use cgka_traits::error::PeelerError;
    use cgka_traits::group_context::GroupContextSnapshot;
    use cgka_traits::ingest::{PeeledContent, PeeledMessage};
    use cgka_traits::peeler::TransportPeeler;
    use cgka_traits::transport::{
        EncryptedPayload, Timestamp, TransportEnvelope, TransportMessage, TransportSource,
    };
    use cgka_traits::types::MessageId;
    use sha2::{Digest, Sha256};

    struct PassthroughPeeler;

    fn hash_id(bytes: &[u8]) -> MessageId {
        MessageId::new(Sha256::digest(bytes).to_vec())
    }

    impl TransportPeeler for PassthroughPeeler {
        fn peel_group_message(
            &self,
            msg: &cgka_traits::peeler::PreparedGroupMessage<'_>,
            _ctx: &GroupContextSnapshot,
        ) -> Result<PeeledMessage, PeelerError> {
            Ok(PeeledMessage {
                id: msg.message.id.clone(),
                group_id: None,
                sender: None,
                content: PeeledContent::MlsMessage {
                    bytes: msg.message.payload.clone(),
                },
                origin: msg.message.clone(),
            })
        }
        fn wrap_group_message(
            &self,
            payload: &EncryptedPayload,
            _ctx: &GroupContextSnapshot,
        ) -> Result<TransportMessage, PeelerError> {
            Ok(TransportMessage {
                id: hash_id(&payload.ciphertext),
                payload: payload.ciphertext.clone(),
                timestamp: Timestamp(0),
                causal_deps: vec![],
                source: TransportSource("test".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![],
                },
            })
        }
    }

    struct TestProofSigner(k256::schnorr::SigningKey);

    impl crate::account_identity_proof::AccountIdentityProofSigner for TestProofSigner {
        fn sign_account_identity_proof(
            &self,
            request: &crate::account_identity_proof::AccountIdentityProofRequest,
        ) -> Result<[u8; 64], String> {
            use k256::schnorr::signature::hazmat::PrehashSigner;
            let signature = self
                .0
                .sign_prehash(&request.proof_event_id()?)
                .map_err(|e| e.to_string())?;
            Ok(signature.to_bytes())
        }
    }

    /// Deterministic, spec-valid x-only secp256k1 signing key.
    fn signing_key() -> k256::schnorr::SigningKey {
        let mut counter = 0u64;
        loop {
            let mut material = [0u8; 32];
            let mut hasher = Sha256::new();
            hasher.update(b"cgka-engine-seen-id-unit-test");
            hasher.update(counter.to_be_bytes());
            material.copy_from_slice(&hasher.finalize());
            if let Ok(sk) = k256::schnorr::SigningKey::from_slice(&material) {
                return sk;
            }
            counter += 1;
        }
    }

    pub(crate) fn test_engine() -> crate::Engine<storage_sqlite::SqliteAccountStorage> {
        test_engine_with_storage(
            storage_sqlite::SqliteAccountStorage::in_memory_for_test().unwrap(),
        )
    }

    pub(crate) fn test_engine_with_storage(
        storage: storage_sqlite::SqliteAccountStorage,
    ) -> crate::Engine<storage_sqlite::SqliteAccountStorage> {
        let key = signing_key();
        let identity = key.verifying_key().to_bytes().to_vec();
        crate::EngineBuilder::new(storage)
            .legacy_compatibility_profile()
            .identity(identity)
            .account_identity_proof_signer(Arc::new(TestProofSigner(key)))
            .peeler(Box::new(PassthroughPeeler))
            .build()
            .unwrap()
    }

    #[test]
    fn seen_id_snapshot_holds_only_seen_pass_members() {
        let mut engine = test_engine();
        let member = |byte| MessageId::new(vec![byte; 32]);
        for seen in [0x11, 0x33, 0x44] {
            engine.seen_message_ids.insert(member(seen));
        }

        let snapshot = engine.seen_pass_members_hex(&[member(0x11), member(0x22), member(0x33)]);
        let expected: std::collections::BTreeSet<String> = [
            hex::encode(member(0x11).as_slice()),
            hex::encode(member(0x33).as_slice()),
        ]
        .into();
        assert_eq!(
            *snapshot, expected,
            "a seen id outside the pass is never asked about"
        );
    }
}

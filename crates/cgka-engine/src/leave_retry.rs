//! When a pending leave that no relay took is sent again.
//!
//! A leave sends a SelfRemove proposal, and first, for an admin, the Commit
//! that steps it down. When every relay refuses one of them nobody holds it,
//! so no peer will finish the leave. The leave re-drive then stages it again,
//! after a wait that doubles with each refusal at the same epoch. The count is
//! part of the durable request, so a restart neither drops the wait nor resets
//! it.

use crate::engine::Engine;
use cgka_traits::error::EngineError;
use cgka_traits::storage::{LeaveRequest, LeaveRetry, StorageError, StorageProvider};
use cgka_traits::types::{EpochId, GroupId, MessageId};

/// Wait after the first refusal at an epoch: the first wait of a publication
/// whose relays gave no answer.
const LEAVE_RETRY_BASE_MS: u64 = 30 * 1_000;
/// Longest wait between two attempts.
const LEAVE_RETRY_MAX_MS: u64 = 60 * 60 * 1_000;

/// Wait after `failed_attempts` consecutive failures: `base_ms` after the
/// first, doubled by each further one up to `max_ms`.
pub(crate) fn exponential_retry_delay_ms(base_ms: u64, max_ms: u64, failed_attempts: u32) -> u64 {
    let doublings = failed_attempts.saturating_sub(1).min(31);
    base_ms.saturating_mul(1_u64 << doublings).min(max_ms)
}

impl<S: StorageProvider> Engine<S> {
    /// Milliseconds until a leave refused at `epoch` may be sent again; zero
    /// when nothing was refused there. A wall clock set back ends the wait
    /// early, since nothing tells how much of it has passed.
    pub(crate) fn leave_retry_delay_ms(&self, request: &LeaveRequest, epoch: EpochId) -> u64 {
        request
            .retry
            .as_ref()
            .filter(|retry| retry.epoch == epoch)
            .and_then(|retry| {
                let waited_ms = self
                    .convergence_now()
                    .wall_ms
                    .checked_sub(retry.failed_at_wall_ms)?;
                Some(
                    exponential_retry_delay_ms(
                        LEAVE_RETRY_BASE_MS,
                        LEAVE_RETRY_MAX_MS,
                        retry.failed_attempts,
                    )
                    .saturating_sub(waited_ms),
                )
            })
            .unwrap_or(0)
    }

    /// Count a refusal at `epoch` and make the request owe its step again.
    fn note_leave_refusal(&self, request: &mut LeaveRequest, epoch: EpochId) {
        let failed_before = request
            .retry
            .as_ref()
            .filter(|retry| retry.epoch == epoch)
            .map_or(0, |retry| retry.failed_attempts);
        request.last_proposed_epoch = None;
        request.last_proposal = None;
        request.retry = Some(LeaveRetry {
            epoch,
            failed_attempts: failed_before.saturating_add(1),
            failed_at_wall_ms: self.convergence_now().wall_ms,
        });
    }

    /// Tell a pending leave that its SelfRemove proposal `message_id` reached
    /// no relay and never will, so the leave re-drive sends a fresh one after
    /// its wait. Returns the group to wake, or `None` when `message_id` is not
    /// the proposal the leave waits on, as on a repeated call.
    pub fn leave_proposal_refused(
        &mut self,
        message_id: &MessageId,
    ) -> Result<Option<GroupId>, EngineError> {
        let record = match self.storage.get_message(message_id) {
            Ok(record) => record,
            Err(StorageError::NotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let Some(mut request) = self.load_leave_request_state(&record.group_id)? else {
            return Ok(None);
        };
        if request.last_proposal.as_ref() != Some(message_id) {
            return Ok(None);
        }
        self.note_leave_refusal(&mut request, record.epoch);
        self.put_leave_request_state(&request)?;
        Ok(Some(record.group_id))
    }

    /// The request to store with the rollback of a Commit no relay took, when
    /// that Commit was the step-down of a pending leave.
    pub(crate) fn leave_request_after_refused_step_down(
        &mut self,
        group_id: &GroupId,
        commit_id: Option<&MessageId>,
        epoch: EpochId,
    ) -> Result<Option<LeaveRequest>, EngineError> {
        let Some(commit_id) = commit_id else {
            return Ok(None);
        };
        let Some(mut request) = self.load_leave_request_state(group_id)? else {
            return Ok(None);
        };
        let Some(intent) = self.storage.own_commit_intent(commit_id)? else {
            return Ok(None);
        };
        if !self.is_own_step_down(&intent)? {
            return Ok(None);
        }
        self.note_leave_refusal(&mut request, epoch);
        Ok(Some(request))
    }
}

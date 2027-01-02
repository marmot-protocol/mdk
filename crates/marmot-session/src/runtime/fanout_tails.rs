//! Detached background completion for quorum-met `OutboundFanout` secondary relays.
//!
//! When a multi-relay group commit or application message meets its
//! acknowledgement quorum on a fast relay, the foreground send resolves MLS
//! and returns immediately without waiting on slower secondary relays. Instead
//! of dropping those in-flight secondary relay futures (which tears down their
//! publish relay lease/socket and marks them `PossiblyExposed` for a 30-second
//! retry), the runtime moves their `'static` in-flight futures into a
//! [`PreparedOutboundFanoutTail`] for the host to finish beside the writer.
//!
//! While a detached tail owns target indices for a `message_id`:
//! - Their durable SQLite status remains `FanoutTargetStatus::Attempting`
//!   (written before network I/O began).
//! - Foreground retry passes and `outbound_fanout_retry_delay_ms` skip those
//!   reserved indices so no concurrent retry races the in-flight send.
//! - On completion, [`AccountDeviceRuntime::finish_outbound_fanout_tail`]
//!   reconciles each late receipt/failure onto the stored fanout without
//!   counting a new attempt and retires the fanout once settled.
//! - On cancellation or crash, [`AccountDeviceRuntime::abandon_outbound_fanout_tail`]
//!   (or process restart) releases the in-memory reservation, leaving the
//!   durable `Attempting` status in SQLite so the next pass retries the exact
//!   frozen event with exposure preserved (`formal/liveness/OutboundFanout.tla`).

use super::*;
use cgka_traits::storage::OutboundFanoutStorage;
use cgka_traits::transport_adapter::HeldAttemptToken;
use futures::future::BoxFuture;
use std::task::Poll;

pub(super) type DetachedPublishFuture =
    BoxFuture<'static, Result<TransportPublishReport, TransportAdapterError>>;

/// Keep a send running from the moment quorum detaches it.
///
/// A detached send goes into a [`PreparedOutboundFanoutTail`] that the host
/// adopts only after its current worker unit. As a plain future it would go
/// unpolled until then while still queued for whatever the adapter was
/// waiting on. A fair lock handed to it on release would then stay taken, and
/// every later publish, including the rest of that unit, would wait behind it
/// for good (mdk#3234). A task is always polled, so it takes and releases
/// what it is handed. The send was polled by its owner until now, so it
/// started under the owner's scope; the rest runs as a host tail would.
/// Dropping the returned future still cancels the send.
pub(super) fn spawn_detached_publish(
    send: impl Future<Output = Result<TransportPublishReport, TransportAdapterError>> + Send + 'static,
) -> DetachedPublishFuture {
    struct AbortOnDrop(
        tokio::task::JoinHandle<Result<TransportPublishReport, TransportAdapterError>>,
    );
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let mut task = AbortOnDrop(tokio::spawn(send));
    async move {
        match (&mut task.0).await {
            Ok(result) => result,
            // Fail the poller as an inline send's panic would.
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(_) => Err(TransportAdapterError::Publish(
                "detached relay send ended without a result".to_owned(),
            )),
        }
    }
    .boxed()
}

pub(super) type SizeCheckFuture<'a> = BoxFuture<'a, Option<TransportEndpointFailure>>;

pub(super) enum OutboundPublishFuture<'a> {
    Detached(DetachedPublishFuture),
    Borrowed(BoxFuture<'a, Result<TransportPublishReport, TransportAdapterError>>),
}

impl OutboundPublishFuture<'_> {
    fn poll_unpin(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<TransportPublishReport, TransportAdapterError>> {
        match self {
            Self::Detached(future) => future.poll_unpin(cx),
            Self::Borrowed(future) => future.poll_unpin(cx),
        }
    }

    pub(super) fn into_detached(self) -> Option<DetachedPublishFuture> {
        match self {
            Self::Detached(future) => Some(future),
            Self::Borrowed(_) => None,
        }
    }
}

pub(super) struct DetachedFanoutTarget {
    pub(super) index: usize,
    pub(super) endpoint: TransportEndpoint,
    pub(super) held_attempt: Option<HeldAttemptToken>,
    pub(super) future: DetachedPublishFuture,
}

struct CompletedFanoutTarget {
    index: usize,
    endpoint: TransportEndpoint,
    held_attempt: Option<HeldAttemptToken>,
    result: Result<TransportPublishReport, TransportAdapterError>,
}

/// In-flight secondary relay sends detached once quorum was met or foreground
/// pressure yielded a confirmed secondary retry pass.
///
/// Owns no engine or SQLite state and is safe to poll beside the account worker.
#[doc(hidden)]
pub struct PreparedOutboundFanoutTail {
    message_id: cgka_traits::MessageId,
    group_id: Option<GroupId>,
    target_indexes: Vec<usize>,
    context: Option<AuditEventContext>,
    // Wrapped in a `Mutex` so `PreparedOutboundFanoutTail` (and
    // `AccountDeviceRuntime` holding it) stays `Sync` across `.await` points.
    in_flight: std::sync::Mutex<Vec<DetachedFanoutTarget>>,
}

/// Relay results returned by [`PreparedOutboundFanoutTail::run`].
#[doc(hidden)]
pub struct CompletedOutboundFanoutTail {
    message_id: cgka_traits::MessageId,
    group_id: Option<GroupId>,
    target_indexes: Vec<usize>,
    context: Option<AuditEventContext>,
    results: Vec<CompletedFanoutTarget>,
}

impl PreparedOutboundFanoutTail {
    pub(super) fn new(
        message_id: cgka_traits::MessageId,
        group_id: Option<GroupId>,
        context: Option<AuditEventContext>,
        in_flight: Vec<DetachedFanoutTarget>,
    ) -> Self {
        let target_indexes = in_flight.iter().map(|target| target.index).collect();
        Self {
            message_id,
            group_id,
            target_indexes,
            context,
            in_flight: std::sync::Mutex::new(in_flight),
        }
    }

    pub fn message_id(&self) -> &cgka_traits::MessageId {
        &self.message_id
    }

    pub fn group_id(&self) -> Option<&GroupId> {
        self.group_id.as_ref()
    }

    pub fn target_indexes(&self) -> &[usize] {
        &self.target_indexes
    }

    /// Poll all remaining secondary relay sends concurrently to completion.
    pub async fn run(self) -> CompletedOutboundFanoutTail {
        let PreparedOutboundFanoutTail {
            message_id,
            group_id,
            target_indexes,
            context,
            in_flight,
        } = self;
        let in_flight = in_flight
            .into_inner()
            .unwrap_or_else(|error| error.into_inner());
        let mut unordered = in_flight
            .into_iter()
            .map(|target| async move {
                CompletedFanoutTarget {
                    index: target.index,
                    endpoint: target.endpoint,
                    held_attempt: target.held_attempt,
                    result: target.future.await,
                }
            })
            .collect::<FuturesUnordered<_>>();
        let mut results = Vec::new();
        while let Some(item) = unordered.next().await {
            results.push(item);
        }
        // Keep target index order deterministic for storage writes & audit logs.
        results.sort_by_key(|target| target.index);
        CompletedOutboundFanoutTail {
            message_id,
            group_id,
            target_indexes,
            context,
            results,
        }
    }
}

impl CompletedOutboundFanoutTail {
    pub fn message_id(&self) -> &cgka_traits::MessageId {
        &self.message_id
    }

    pub fn group_id(&self) -> Option<&GroupId> {
        self.group_id.as_ref()
    }

    pub fn target_indexes(&self) -> &[usize] {
        &self.target_indexes
    }
}

/// One step of a frozen fanout pass for one target (mdk#2332): a commit's
/// size check, then the send.
pub(super) enum FanoutStep {
    /// The commit's size check, with the target's refusal if it has one.
    Checked {
        index: usize,
        refusal: Option<TransportEndpointFailure>,
    },
    Sent {
        index: usize,
        result: Result<TransportPublishReport, TransportAdapterError>,
    },
}

/// Poll all pending size checks and relay sends once per wake so every send
/// starts concurrently; collects every ready completion into `ready`.
pub(super) async fn poll_fanout_steps<'a>(
    checking: &mut Vec<(usize, SizeCheckFuture<'a>)>,
    sending: &mut Vec<(usize, OutboundPublishFuture<'a>)>,
    ready: &mut VecDeque<FanoutStep>,
) {
    if !ready.is_empty() || (checking.is_empty() && sending.is_empty()) {
        return;
    }
    futures::future::poll_fn(|cx| {
        let mut i = 0;
        while i < sending.len() {
            match sending[i].1.poll_unpin(cx) {
                Poll::Ready(result) => {
                    let (index, _) = sending.swap_remove(i);
                    ready.push_back(FanoutStep::Sent { index, result });
                }
                Poll::Pending => i += 1,
            }
        }
        let mut j = 0;
        while j < checking.len() {
            match checking[j].1.poll_unpin(cx) {
                Poll::Ready(refusal) => {
                    let (index, _) = checking.swap_remove(j);
                    ready.push_back(FanoutStep::Checked { index, refusal });
                }
                Poll::Pending => j += 1,
            }
        }
        if !ready.is_empty() || (checking.is_empty() && sending.is_empty()) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// Non-blocking drain of any already-ready `sending` completions once quorum
/// has been met or foreground pressure yielded, leaving pending sends
/// untouched for detached completion or cancellation.
pub(super) fn drain_ready_sending_now<'a>(
    sending: &mut Vec<(usize, OutboundPublishFuture<'a>)>,
    ready: &mut VecDeque<FanoutStep>,
) {
    let waker = futures::task::noop_waker_ref();
    let mut cx = std::task::Context::from_waker(waker);
    let mut i = 0;
    while i < sending.len() {
        match sending[i].1.poll_unpin(&mut cx) {
            Poll::Ready(result) => {
                let (index, _) = sending.swap_remove(i);
                ready.push_back(FanoutStep::Sent { index, result });
            }
            Poll::Pending => i += 1,
        }
    }
}

/// Apply one relay publish result to `fanout` at `index`.
///
/// Returns `(newly_accepted, failure_for_audit)`. Shared by both inline
/// `drive_outbound_fanout` and detached `finish_outbound_fanout_tail`.
pub(super) fn apply_outbound_fanout_target_result(
    fanout: &mut OutboundFanout,
    index: usize,
    endpoint: TransportEndpoint,
    result: Result<TransportPublishReport, TransportAdapterError>,
    failed_at_ms: u64,
) -> AccountResult<(bool, Option<PublishRelayFailure>)> {
    let failure = match result {
        Ok(report) => {
            fanout.record_published_message_id(report.message_id)?;
            if report
                .accepted
                .iter()
                .any(|receipt| receipt.endpoint == endpoint)
            {
                let newly_accepted = fanout.mark_target_accepted(index)?;
                return Ok((newly_accepted, None));
            }
            report
                .failed
                .iter()
                .find(|failure| failure.endpoint == endpoint)
                .cloned()
                .unwrap_or_else(|| ambiguous_endpoint_failure(endpoint))
        }
        Err(error) => {
            if let Some(message_id) = error.publish_message_id() {
                fanout.record_published_message_id(message_id.clone())?;
            }
            error
                .publish_endpoint_failures()
                .iter()
                .find(|failure| failure.endpoint == endpoint)
                .cloned()
                .unwrap_or_else(|| ambiguous_endpoint_failure(endpoint))
        }
    };
    let relay_failure = PublishRelayFailure {
        relay_url: failure.endpoint.0.clone(),
        reason: failure.reason.clone(),
    };
    fanout.record_target_failure_at(index, failure, failed_at_ms)?;
    Ok((false, Some(relay_failure)))
}

impl<A, R, K> AccountDeviceRuntime<A, R, K>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
    K: KeyPackagePublisher,
{
    /// Enable or disable detached background completion for quorum-met
    /// secondary relays on frozen `OutboundFanout` passes.
    ///
    /// A host that turns this on must take every prepared tail via
    /// [`Self::take_prepared_outbound_fanout_tails`] and pass each completion
    /// to [`Self::finish_outbound_fanout_tail`] or release it on cancellation
    /// via [`Self::abandon_outbound_fanout_tail`].
    #[doc(hidden)]
    pub fn set_detached_outbound_fanout_tails(&mut self, detached: bool)
    where
        A: Clone + 'static,
    {
        self.detached_fanout_tails_adapter =
            detached.then(|| Arc::new(self.adapter.clone()) as Arc<dyn TransportAdapter>);
    }

    /// Whether any secondary-relay fanout tails are queued waiting for the host
    /// to take and spawn via [`Self::take_prepared_outbound_fanout_tails`].
    #[doc(hidden)]
    pub fn has_prepared_outbound_fanout_tails(&self) -> bool {
        !self.prepared_outbound_fanout_tails.is_empty()
    }

    /// Take the secondary-relay fanout tails detached since the last call.
    #[doc(hidden)]
    pub fn take_prepared_outbound_fanout_tails(&mut self) -> Vec<PreparedOutboundFanoutTail> {
        std::mem::take(&mut self.prepared_outbound_fanout_tails)
    }

    /// Whether `index` on `message_id`'s frozen fanout is currently owned by
    /// an in-flight detached secondary tail.
    pub(super) fn outbound_fanout_target_detached(
        &self,
        message_id: &cgka_traits::MessageId,
        index: usize,
    ) -> bool {
        self.detached_outbound_fanout_tails
            .get(message_id)
            .is_some_and(|indices| indices.contains(&index))
    }

    /// Reserve `indices` for `message_id` and queue its detached tail task.
    pub(super) fn queue_detached_outbound_fanout_tail(&mut self, tail: PreparedOutboundFanoutTail) {
        let indices = tail.target_indexes.clone();
        self.detached_outbound_fanout_tails
            .entry(tail.message_id.clone())
            .or_default()
            .extend(indices);
        self.prepared_outbound_fanout_tails.push(tail);
    }

    /// Release the in-memory reservation for a detached secondary tail that
    /// was cancelled or panicked. Durable `Attempting` targets remain in
    /// SQLite so the next pass retries the exact frozen event.
    #[doc(hidden)]
    pub fn abandon_outbound_fanout_tail(
        &mut self,
        message_id: &cgka_traits::MessageId,
        target_indexes: &[usize],
    ) {
        if let Some(reserved) = self.detached_outbound_fanout_tails.get_mut(message_id) {
            reserved.retain(|index| !target_indexes.contains(index));
            if reserved.is_empty() {
                self.detached_outbound_fanout_tails.remove(message_id);
            }
        }
    }

    /// Reconcile late secondary-relay receipts from a completed detached tail
    /// onto its durable `OutboundFanout` without counting a new attempt, and
    /// retire the fanout once every target is terminal.
    #[doc(hidden)]
    pub fn finish_outbound_fanout_tail(
        &mut self,
        completed: CompletedOutboundFanoutTail,
    ) -> AccountResult<AccountDeviceEffects> {
        let CompletedOutboundFanoutTail {
            message_id,
            group_id: _,
            target_indexes,
            context,
            results,
        } = completed;
        self.abandon_outbound_fanout_tail(&message_id, &target_indexes);
        let Some(mut fanout) = self
            .session
            .storage
            .outbound_fanout(&message_id)
            .map_err(SessionError::from)?
        else {
            return Ok(AccountDeviceEffects::default());
        };
        let mut pass_accepted = Vec::new();
        let mut pass_failed = Vec::new();
        let now_ms = self.wall_clock.now_ms();
        let mut updated = false;
        for CompletedFanoutTarget {
            index,
            endpoint,
            held_attempt,
            result,
        } in results
        {
            if fanout.target_status(index) != Some(cgka_traits::FanoutTargetStatus::Attempting) {
                continue;
            }
            if let Some(token) = held_attempt {
                fanout.reattach_held_attempt(token);
            }
            let relay_url = endpoint.0.clone();
            let (_, failure) =
                apply_outbound_fanout_target_result(&mut fanout, index, endpoint, result, now_ms)?;
            updated = true;
            match failure {
                Some(failure) => pass_failed.push(failure),
                None => pass_accepted.push(relay_url),
            }
        }
        let mut expired_secondary = false;
        if is_secondary_retention_expired(&fanout, now_ms) {
            let expirable = fanout
                .outstanding_target_indexes()
                .into_iter()
                .filter(|&index| !self.outbound_fanout_target_detached(fanout.message_id(), index))
                .collect::<Vec<_>>();
            if !expirable.is_empty() && fanout.abandon_secondary_targets(&expirable)? > 0 {
                expired_secondary = true;
            }
        }
        let mut output = AccountDeviceEffects::default();
        if updated {
            self.session
                .put_observed_outbound_fanout(&mut fanout, now_ms)?;
            let report = frozen_fanout_report(&fanout);
            self.record_audit_event(
                fanout.group_id(),
                context,
                AuditEventKind::PublishOutcome {
                    msg_id: hex::encode(report.message_id.as_slice()),
                    artifact_kind: None,
                    target_kind: "frozen_group_fanout_tail".into(),
                    relay_url: None,
                    accepted_relay_urls: pass_accepted,
                    failed_relays: pass_failed,
                    required_acks: report.required_acks as u64,
                    met_required_acks: report.met_required_acks(),
                    transport: Some(publish_wire_metadata(&fanout.request().message)),
                    event_age_secs: publish_event_age_secs(
                        &fanout.request().message,
                        self.wall_clock.now(),
                    ),
                },
            );
        } else if expired_secondary {
            self.session.put_outbound_fanout(&fanout)?;
        }
        let fanout_outcome = fanout.outcome();
        if fanout_outcome.accepted_targets > 0 {
            self.record_published_application_fanout(&fanout, &mut output);
        }
        let has_unreserved_outstanding = fanout
            .outstanding_target_indexes()
            .into_iter()
            .any(|index| !self.outbound_fanout_target_detached(fanout.message_id(), index));
        if has_unreserved_outstanding
            && let Some(group_id) = fanout.group_id()
            && !output.pending_convergence.contains(group_id)
        {
            output.pending_convergence.push(group_id.clone());
        }
        self.retire_outbound_fanout_if_settled(&fanout, &fanout_outcome, &mut output);
        Ok(output)
    }

    /// Retire a settled `OutboundFanout` (merging any commit refusal atomically)
    /// once its queued intent has retired, MLS is no longer pending, and—for
    /// application messages—final projection acknowledgement is not still owed.
    /// A SelfRemove no relay took is first handed back to its leave, which
    /// sends a fresh one later.
    ///
    /// The publish has its result by now, and the caller must get it. So a
    /// failure here is only logged: the fanout stays stored, and a later pass
    /// retires it.
    pub(super) fn retire_outbound_fanout_if_settled(
        &mut self,
        fanout: &OutboundFanout,
        fanout_outcome: &OutboundFanoutOutcome,
        output: &mut AccountDeviceEffects,
    ) {
        let refusal = commit_refusal_of(fanout);
        let refused_proposal = fanout_outcome.accepted_targets == 0
            && fanout_outcome.outstanding_targets == 0
            && fanout.mls_state() == FanoutMlsState::NotApplicable
            && fanout.application_message().is_none()
            && matches!(
                fanout.request().message.envelope,
                TransportEnvelope::GroupMessage { .. }
            );
        let leave_noted = !refused_proposal || self.note_refused_leave(fanout.message_id(), output);
        let intent_retired = leave_noted && self.retire_drained_queued_intent(fanout);
        let cleanup = if intent_retired
            && matches!(
                fanout_retirement(fanout, fanout_outcome),
                FanoutRetirement::Retire
            ) {
            self.session
                .retire_outbound_fanout(fanout, refusal.as_ref())
        } else if let Some(refusal) = refusal {
            self.session.merge_commit_refusal(&refusal)
        } else {
            Ok(())
        };
        if cleanup.is_err() {
            tracing::warn!(
                target: TRACE_TARGET,
                method = "retire_outbound_fanout_if_settled",
                error_kind = "outbound_fanout_cleanup",
                "resolved publish could not clear its stored fanout; retrying on a later pass"
            );
        }
    }

    /// Hand a proposal that reached no relay back to the leave that sent it,
    /// and wake its group so the next attempt is scheduled. False when that
    /// could not be stored.
    pub(super) fn note_refused_leave(
        &mut self,
        message_id: &cgka_traits::MessageId,
        output: &mut AccountDeviceEffects,
    ) -> bool {
        match self.session.leave_proposal_refused(message_id) {
            Ok(group_id) => {
                output.pending_convergence.extend(
                    group_id.filter(|group_id| !output.pending_convergence.contains(group_id)),
                );
                true
            }
            Err(_) => {
                tracing::warn!(
                    target: TRACE_TARGET,
                    method = "note_refused_leave",
                    error_kind = "leave_retry",
                    "could not store a leave's next attempt"
                );
                false
            }
        }
    }
}

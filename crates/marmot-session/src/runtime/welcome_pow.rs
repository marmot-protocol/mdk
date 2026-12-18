//! NIP-13 proof-of-work selection and reactive retry for outbound Welcomes.
//!
//! Two complementary mechanisms cover both relays that advertise
//! `limitation.min_pow_difficulty` in NIP-11 and relays that only report a
//! `pow:` refusal when an event is published:
//!
//! 1. **Pre-check before sealing** ([`target_welcome_pow_difficulty`]): reads
//!    cached per-relay PoW requirements (from NIP-11 warm-up or earlier `pow:`
//!    refusals) across the recipient's inbox relays and picks the highest
//!    requirement within [`MAX_WELCOME_POW_DIFFICULTY`].
//! 2. **Reactive retry on `pow:` refusal** ([`publish_welcome_with_pow_retry`]):
//!    when a relay refuses a Welcome with [`TransportEndpointRejectionCategory::Pow`],
//!    notes the learned difficulty on the adapter, asks the [`InboxSealer`] to
//!    re-wrap the Welcome's persisted kind-13 seal at the required difficulty
//!    (or the next step on [`POW_ESCALATION_LADDER`] if the relay did not name
//!    a number), re-checks expiry, withdrawal holds, and native selection
//!    before starting each retry publish, and caches the mined wrap across
//!    endpoints and onto the durable fanout. If the relay demands more than
//!    [`MAX_WELCOME_POW_DIFFICULTY`] or still refuses after reaching the cap,
//!    the `Pow` failure is returned untouched so delivery outcomes report
//!    `WelcomeDeliveryProblem::ProofOfWorkRequired`.

use std::collections::HashMap;
use std::sync::Arc;

use cgka_traits::peeler::InboxSealer;
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::{
    MemberId, MessageId, Timestamp, TransportAdapter, TransportAdapterError, TransportEndpoint,
    TransportEndpointFailure, TransportEndpointRejectionCategory, TransportPublishFailure,
    TransportPublishReport, TransportPublishRequest, WallClock,
};
use futures::FutureExt as _;

use super::{DetachedWelcomeHolds, publish_target_with_endpoints};
use crate::routing::TransportRoutingPolicy;

/// Maximum proof-of-work difficulty MDK will mine for an outbound Welcome.
/// Matches `transport_nostr_peeler::MAX_GIFT_WRAP_POW_DIFFICULTY`.
pub(crate) const MAX_WELCOME_POW_DIFFICULTY: u8 = 22;

/// Bounded difficulty ladder used when a relay returns `pow:` without naming
/// its required bit count.
const POW_ESCALATION_LADDER: &[u8] = &[16, 20, MAX_WELCOME_POW_DIFFICULTY];

/// Upper bound on reactive PoW escalation attempts within one publish pass.
const MAX_POW_ESCALATIONS_PER_PASS: usize = POW_ESCALATION_LADDER.len();

/// One reactive PoW retry dispatched to the transport adapter, recorded so v5
/// Welcome audit emits the actual mined outer event id and relay outcome under
/// the canonical Welcome's `op_id`.
#[derive(Clone, Debug)]
pub(super) struct PowRetryAuditAttempt {
    pub(super) published_id: MessageId,
    pub(super) endpoints: Vec<TransportEndpoint>,
    pub(super) report: Option<TransportPublishReport>,
}

/// Per-pass reactive PoW audit delta drained once when a publish pass records
/// its v5 `WelcomePublishFinished` row.
#[derive(Default)]
pub(super) struct PowAuditDelta {
    /// Attempt 1's original endpoint failure for each endpoint that later
    /// dispatched a reactive PoW retry.
    pub(super) initial_failures: HashMap<TransportEndpoint, TransportEndpointFailure>,
    /// Reactive PoW retry attempts dispatched for the pass's owned endpoints,
    /// in dispatch order.
    pub(super) retry_attempts: Vec<PowRetryAuditAttempt>,
}

impl PowAuditDelta {
    pub(super) fn is_empty(&self) -> bool {
        self.initial_failures.is_empty() && self.retry_attempts.is_empty()
    }
}

#[derive(Default)]
struct PowWrapState {
    wraps: HashMap<u8, TransportMessage>,
    initial_failures: HashMap<TransportEndpoint, TransportEndpointFailure>,
    retry_attempts: Vec<PowRetryAuditAttempt>,
}

/// Shared per-Welcome cache of mined PoW wrappers across concurrent endpoint
/// tasks in one publish pass, so multiple relays requesting the same
/// difficulty share one mined event and the highest-PoW wrap can be persisted
/// onto `DurableTransportFanout::pow_message`.
///
/// Serializes CPU mining with an async mutex while keeping state lookups and
/// audit-delta bookkeeping behind a brief sync mutex so [`Self::highest_wrap`]
/// never skips persistence while another endpoint is mining.
#[derive(Default)]
pub(super) struct PowWrapCache {
    mining: tokio::sync::Mutex<()>,
    state: std::sync::Mutex<PowWrapState>,
}

impl PowWrapCache {
    /// Return a previously mined wrap meeting `target_difficulty`, or mine one
    /// via `sealer` while holding the per-Welcome mining lock so concurrent
    /// endpoints on the same Welcome share one mining run.
    async fn get_or_mine(
        &self,
        sealer: &dyn InboxSealer,
        base_message: &TransportMessage,
        rewrap_material: Option<&[u8]>,
        target_difficulty: u8,
    ) -> Option<TransportMessage> {
        let _mining = self.mining.lock().await;
        if let Some(existing) = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state
                .wraps
                .iter()
                .filter(|(diff, _)| **diff >= target_difficulty)
                .min_by_key(|(diff, _)| **diff)
                .map(|(_, msg)| msg.clone())
        } {
            return Some(existing);
        }
        let mined = match sealer
            .rewrap_welcome_with_pow(base_message, rewrap_material, target_difficulty)
            .await
        {
            Ok(Some(message)) => message,
            Ok(None) | Err(_) => return None,
        };
        let achieved = sealer.message_pow_difficulty(&mined).max(target_difficulty);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.wraps.insert(achieved, mined.clone());
        Some(mined)
    }

    /// Highest-PoW wrap mined during this pass, if any.
    pub(super) fn highest_wrap(&self) -> Option<(u8, TransportMessage)> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .wraps
            .iter()
            .max_by_key(|(diff, _)| **diff)
            .map(|(diff, msg)| (*diff, msg.clone()))
    }

    /// Record a dispatched reactive PoW retry along with Attempt 1's original
    /// failures for the endpoints it retried.
    fn record_retry_attempt(
        &self,
        initial_failures: &[TransportEndpointFailure],
        attempt: PowRetryAuditAttempt,
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for failure in initial_failures {
            state
                .initial_failures
                .entry(failure.endpoint.clone())
                .or_insert_with(|| failure.clone());
        }
        state.retry_attempts.push(attempt);
    }

    /// Drain reactive PoW audit deltas for `endpoints` owned by a finishing
    /// pass (leaving any other endpoints' deltas intact for a detached
    /// `RemainingPass`).
    pub(super) fn take_audit_delta_for(&self, endpoints: &[TransportEndpoint]) -> PowAuditDelta {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut initial_failures = HashMap::new();
        for endpoint in endpoints {
            if let Some(failure) = state.initial_failures.remove(endpoint) {
                initial_failures.insert(endpoint.clone(), failure);
            }
        }
        let mut owned_attempts = Vec::new();
        let mut remaining_attempts = Vec::with_capacity(state.retry_attempts.len());
        for attempt in state.retry_attempts.drain(..) {
            if attempt
                .endpoints
                .iter()
                .any(|endpoint| endpoints.contains(endpoint))
            {
                owned_attempts.push(attempt);
            } else {
                remaining_attempts.push(attempt);
            }
        }
        state.retry_attempts = remaining_attempts;
        PowAuditDelta {
            initial_failures,
            retry_attempts: owned_attempts,
        }
    }
}

/// Admission context re-checked before each reactive PoW mining step and
/// atomically before each reactive PoW relay publish.
#[derive(Clone)]
pub(super) struct PowRetryArgs {
    /// Canonical Welcome id used by durable fanout, holds, and delivery ledger
    /// (may differ from `request.message.id` when retrying a previously mined
    /// `fanout.pow_message`).
    pub(super) canonical_message_id: MessageId,
    /// Persisted opaque re-wrap material (for Nostr, the signed kind-13 seal).
    pub(super) rewrap_material: Option<Arc<[u8]>>,
    /// Per-Welcome cache sharing mined wraps across concurrent relay sends.
    pub(super) wrap_cache: Arc<PowWrapCache>,
    /// Delivery deadline for the Welcome; retries stop once `now >= deliver_until`.
    pub(super) deliver_until: Option<Timestamp>,
    /// Live hold map updated on withdrawal / commit invalidation / supersession.
    pub(super) holds: Option<DetachedWelcomeHolds>,
    /// Native selection permit serialized with engine hold mutations.
    pub(super) selection: Option<Arc<futures::lock::Mutex<()>>>,
}

impl PowRetryArgs {
    async fn lock_selection(&self) -> Option<futures::lock::MutexGuard<'_, ()>> {
        Some(self.selection.as_ref()?.lock().await)
    }

    async fn is_blocked(&self, wall_clock: &dyn WallClock) -> bool {
        let _selection = self.lock_selection().await;
        if self
            .deliver_until
            .is_some_and(|deliver_until| wall_clock.now() >= deliver_until)
        {
            return true;
        }
        self.holds.as_ref().is_some_and(|holds| {
            holds
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .get(&self.canonical_message_id)
                .copied()
                .flatten()
                .is_some()
        })
    }

    /// Publish `retry_request` only if the Welcome is still unheld and before
    /// its deadline, keeping `selection` locked across the check and the
    /// adapter's first poll just like `PreparedWelcomePublish::publish`.
    /// Returns `None` if blocked without starting the adapter publish.
    async fn publish_gated<A: TransportAdapter + ?Sized>(
        &self,
        adapter: &A,
        wall_clock: &dyn WallClock,
        retry_request: TransportPublishRequest,
    ) -> Option<Result<TransportPublishReport, TransportAdapterError>> {
        let mut selection = self.lock_selection().await;
        let mut request = Some(retry_request);
        let mut publishing: Option<
            futures::future::BoxFuture<'_, Result<TransportPublishReport, TransportAdapterError>>,
        > = None;
        futures::future::poll_fn(|cx| {
            if let Some(publishing) = publishing.as_mut() {
                return publishing.poll_unpin(cx).map(Some);
            }
            // Hold the lock across the check and first poll so native
            // selection cannot withdraw or expire between check and start.
            let holds_guard = self
                .holds
                .as_ref()
                .map(|holds| holds.lock().unwrap_or_else(|error| error.into_inner()));
            let blocked = self
                .deliver_until
                .is_some_and(|deliver_until| wall_clock.now() >= deliver_until)
                || holds_guard.as_ref().is_some_and(|holds| {
                    holds
                        .get(&self.canonical_message_id)
                        .copied()
                        .flatten()
                        .is_some()
                });
            if blocked {
                return std::task::Poll::Ready(None);
            }
            let req = request.take().expect("request taken once");
            let mut future = adapter.publish(req);
            let poll = future.poll_unpin(cx).map(Some);
            publishing = Some(future);
            drop(holds_guard);
            drop(selection.take());
            poll
        })
        .await
    }
}

/// Target proof-of-work difficulty for a newly sealed Welcome to `recipient`,
/// chosen from cached NIP-11 and learned requirements across their inbox
/// relays. Requirements above [`MAX_WELCOME_POW_DIFFICULTY`] are ignored so
/// one excessive relay neither hangs mining nor blocks delivery to others.
pub(super) fn target_welcome_pow_difficulty<A, R>(
    adapter: &A,
    routing: &R,
    recipient: &MemberId,
) -> u8
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
{
    let Ok(target) = routing.inbox_target(recipient) else {
        return 0;
    };
    target
        .endpoints()
        .iter()
        .filter_map(|endpoint| adapter.cached_relay_pow_difficulty(endpoint))
        .filter(|difficulty| *difficulty > 0 && *difficulty <= MAX_WELCOME_POW_DIFFICULTY)
        .max()
        .unwrap_or(0)
}

/// Pre-compute [`target_welcome_pow_difficulty`] for every unique recipient in
/// `recipients`, so sealing paths outside `AccountDeviceRuntime` need no
/// reference to the adapter or routing policy.
pub(super) fn welcome_pow_targets_for<A, R>(
    adapter: &A,
    routing: &R,
    recipients: &[MemberId],
) -> HashMap<MemberId, u8>
where
    A: TransportAdapter,
    R: TransportRoutingPolicy,
{
    let mut targets = HashMap::new();
    for recipient in recipients {
        targets
            .entry(recipient.clone())
            .or_insert_with(|| target_welcome_pow_difficulty(adapter, routing, recipient));
    }
    targets
}

/// Publish `request` through `adapter`, automatically escalating NIP-13 PoW
/// via `sealer` when one or more relays refuse a Welcome with `pow:`.
///
/// Non-Welcome requests pass directly to `adapter.publish`. When a PoW retry
/// succeeds (or when retrying a previously persisted `fanout.pow_message`),
/// the returned report's `message_id` is normalized to
/// `args.canonical_message_id` so fanout and delivery-ledger bookkeeping stay
/// keyed by the canonical Welcome id.
pub(super) async fn publish_welcome_with_pow_retry<A: TransportAdapter + ?Sized>(
    adapter: &A,
    sealer: &dyn InboxSealer,
    wall_clock: &dyn WallClock,
    args: &PowRetryArgs,
    request: TransportPublishRequest,
) -> Result<TransportPublishReport, TransportAdapterError> {
    if !matches!(request.message.envelope, TransportEnvelope::Welcome { .. }) {
        return adapter.publish(request).await;
    }

    let original_message = request.message.clone();
    let canonical_id = args.canonical_message_id.clone();
    let mut current_pow = sealer.message_pow_difficulty(&original_message);
    let mut result = adapter.publish(request.clone()).await;

    for _ in 0..MAX_POW_ESCALATIONS_PER_PASS {
        if let Ok(report) = &result
            && report.met_required_acks()
        {
            break;
        }
        let failures = match &result {
            Ok(report) => report.failed.as_slice(),
            Err(TransportAdapterError::PublishEndpoints(failure)) => {
                failure.endpoint_failures.as_slice()
            }
            Err(_) => break,
        };

        let mut eligible: Vec<(TransportEndpoint, u8)> = Vec::new();
        for failure in failures {
            if failure.rejection_category != Some(TransportEndpointRejectionCategory::Pow) {
                continue;
            }
            if let Some(required) = failure.required_pow_difficulty {
                adapter.note_relay_pow_difficulty(&failure.endpoint, required);
                if required > MAX_WELCOME_POW_DIFFICULTY {
                    continue;
                } else if required > current_pow {
                    eligible.push((failure.endpoint.clone(), required));
                } else if let Some(next_step) = next_pow_ladder_step(current_pow) {
                    // Relay still rejected with `pow:` naming a difficulty not
                    // above what we already sent; escalate on the ladder rather
                    // than stalling.
                    eligible.push((failure.endpoint.clone(), next_step));
                }
            } else if let Some(cached) = adapter.cached_relay_pow_difficulty(&failure.endpoint) {
                if cached > MAX_WELCOME_POW_DIFFICULTY {
                    // Already proven to demand more PoW than MDK's safety cap.
                    continue;
                } else if cached > current_pow {
                    eligible.push((failure.endpoint.clone(), cached));
                } else if let Some(next_step) = next_pow_ladder_step(current_pow) {
                    eligible.push((failure.endpoint.clone(), next_step));
                }
            } else if let Some(next_step) = next_pow_ladder_step(current_pow) {
                eligible.push((failure.endpoint.clone(), next_step));
            }
        }
        if eligible.is_empty() {
            break;
        }
        // Yield once before touching `holds` or `selection`: if Attempt 1
        // resolved synchronously on `PreparedWelcomePublish::publish`'s first
        // poll, its caller still holds those locks until the first poll yields.
        tokio::task::yield_now().await;
        if args.is_blocked(wall_clock).await {
            break;
        }

        let next_diff = eligible
            .iter()
            .map(|(_, diff)| *diff)
            .max()
            .expect("eligible is non-empty");
        let retry_endpoints: Vec<TransportEndpoint> =
            eligible.into_iter().map(|(endpoint, _)| endpoint).collect();
        let retry_initial_failures: Vec<TransportEndpointFailure> = failures
            .iter()
            .filter(|failure| retry_endpoints.contains(&failure.endpoint))
            .cloned()
            .collect();

        let Some(pow_message) = args
            .wrap_cache
            .get_or_mine(
                sealer,
                &original_message,
                args.rewrap_material.as_deref(),
                next_diff,
            )
            .await
        else {
            break;
        };
        current_pow = sealer.message_pow_difficulty(&pow_message).max(next_diff);
        let published_id = pow_message.id.clone();

        let accepted_so_far = match &result {
            Ok(report) => report.accepted.len(),
            Err(_) => 0,
        };
        let remaining_acks = request
            .required_acks
            .max(1)
            .saturating_sub(accepted_so_far)
            .max(1)
            .min(retry_endpoints.len());
        let retry_request = TransportPublishRequest {
            account_id: request.account_id.clone(),
            message: pow_message,
            target: publish_target_with_endpoints(&request.target, retry_endpoints.clone()),
            required_acks: remaining_acks,
        };
        let Some(retry_result) = args.publish_gated(adapter, wall_clock, retry_request).await
        else {
            // Welcome expired, was withdrawn, or became held while mining.
            break;
        };
        let retry_audit_report = match &retry_result {
            Ok(report) => Some(report.clone()),
            Err(error) if !error.publish_endpoint_failures().is_empty() => {
                Some(TransportPublishReport {
                    message_id: published_id.clone(),
                    accepted: Vec::new(),
                    failed: error.publish_endpoint_failures().to_vec(),
                    required_acks: remaining_acks,
                })
            }
            Err(_) => None,
        };
        args.wrap_cache.record_retry_attempt(
            &retry_initial_failures,
            PowRetryAuditAttempt {
                published_id,
                endpoints: retry_endpoints.clone(),
                report: retry_audit_report,
            },
        );
        if let Ok(retry_report) = &retry_result {
            for receipt in &retry_report.accepted {
                adapter.note_relay_pow_difficulty(&receipt.endpoint, next_diff);
            }
        }
        if next_diff >= MAX_WELCOME_POW_DIFFICULTY {
            let retry_failures = match &retry_result {
                Ok(report) => report.failed.as_slice(),
                Err(TransportAdapterError::PublishEndpoints(failure)) => {
                    failure.endpoint_failures.as_slice()
                }
                Err(_) => &[],
            };
            for failure in retry_failures {
                if failure.rejection_category == Some(TransportEndpointRejectionCategory::Pow)
                    && failure.required_pow_difficulty.is_none()
                {
                    adapter.note_relay_pow_difficulty(
                        &failure.endpoint,
                        MAX_WELCOME_POW_DIFFICULTY.saturating_add(1),
                    );
                }
            }
        }
        result = merge_pow_retry_result(
            result,
            retry_result,
            &retry_endpoints,
            &canonical_id,
            request.required_acks,
        );
    }

    if let Ok(report) = &mut result {
        report.message_id = canonical_id;
    }
    result
}

fn next_pow_ladder_step(current_pow: u8) -> Option<u8> {
    POW_ESCALATION_LADDER
        .iter()
        .copied()
        .find(|&step| step > current_pow)
}

fn merge_pow_retry_result(
    prior: Result<TransportPublishReport, TransportAdapterError>,
    retry: Result<TransportPublishReport, TransportAdapterError>,
    retried_endpoints: &[TransportEndpoint],
    original_id: &MessageId,
    required_acks: usize,
) -> Result<TransportPublishReport, TransportAdapterError> {
    match (prior, retry) {
        (Ok(mut base), Ok(retry_report)) => {
            base.failed
                .retain(|failure| !retried_endpoints.contains(&failure.endpoint));
            for receipt in retry_report.accepted {
                if !base
                    .accepted
                    .iter()
                    .any(|existing| existing.endpoint == receipt.endpoint)
                {
                    base.accepted.push(receipt);
                }
            }
            base.failed.extend(retry_report.failed);
            base.message_id = original_id.clone();
            base.required_acks = required_acks;
            Ok(base)
        }
        (Ok(mut base), Err(TransportAdapterError::PublishEndpoints(retry_failure))) => {
            base.failed
                .retain(|failure| !retried_endpoints.contains(&failure.endpoint));
            base.failed.extend(retry_failure.endpoint_failures);
            base.message_id = original_id.clone();
            base.required_acks = required_acks;
            Ok(base)
        }
        (Ok(base), Err(other)) => {
            if base.accepted.is_empty() && retried_endpoints.len() == base.failed.len() {
                Err(other)
            } else {
                Ok(base)
            }
        }
        (Err(TransportAdapterError::PublishEndpoints(mut base_failure)), Ok(mut retry_report)) => {
            base_failure
                .endpoint_failures
                .retain(|failure| !retried_endpoints.contains(&failure.endpoint));
            let mut failed: Vec<TransportEndpointFailure> = base_failure.endpoint_failures;
            failed.extend(retry_report.failed);
            retry_report.message_id = original_id.clone();
            retry_report.failed = failed;
            retry_report.required_acks = required_acks;
            Ok(retry_report)
        }
        (
            Err(TransportAdapterError::PublishEndpoints(mut base_failure)),
            Err(TransportAdapterError::PublishEndpoints(retry_failure)),
        ) => {
            base_failure
                .endpoint_failures
                .retain(|failure| !retried_endpoints.contains(&failure.endpoint));
            base_failure
                .endpoint_failures
                .extend(retry_failure.endpoint_failures);
            Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure {
                    summary: retry_failure.summary,
                    message_id: Some(original_id.clone()),
                    endpoint_failures: base_failure.endpoint_failures,
                    event_size_class: retry_failure.event_size_class,
                },
            ))
        }
        (Err(_), Err(retry_error)) => Err(retry_error),
        (Err(_), Ok(mut retry_report)) => {
            retry_report.message_id = original_id.clone();
            retry_report.required_acks = required_acks;
            Ok(retry_report)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::{TransportEndpointFailureKind, TransportEndpointReceipt};

    fn ep(url: &str) -> TransportEndpoint {
        TransportEndpoint(url.into())
    }

    fn receipt(url: &str) -> TransportEndpointReceipt {
        TransportEndpointReceipt {
            endpoint: ep(url),
            accepted_at: None,
            ack_kind: None,
        }
    }

    fn pow_fail(url: &str) -> TransportEndpointFailure {
        TransportEndpointFailure {
            pre_send: false,
            size_class: None,
            required_pow_difficulty: Some(16),
            endpoint: ep(url),
            reason: "relay rejected event (pow)".into(),
            kind: TransportEndpointFailureKind::TerminalRejected,
            rejection_category: Some(TransportEndpointRejectionCategory::Pow),
        }
    }

    fn blocked_fail(url: &str) -> TransportEndpointFailure {
        TransportEndpointFailure {
            pre_send: false,
            size_class: None,
            required_pow_difficulty: None,
            endpoint: ep(url),
            reason: "relay rejected event (blocked)".into(),
            kind: TransportEndpointFailureKind::TerminalRejected,
            rejection_category: Some(TransportEndpointRejectionCategory::Blocked),
        }
    }

    #[test]
    fn pow_ladder_steps_monotonically_to_cap() {
        assert_eq!(next_pow_ladder_step(0), Some(16));
        assert_eq!(next_pow_ladder_step(15), Some(16));
        assert_eq!(next_pow_ladder_step(16), Some(20));
        assert_eq!(next_pow_ladder_step(20), Some(22));
        assert_eq!(next_pow_ladder_step(22), None);
        assert_eq!(next_pow_ladder_step(30), None);
    }

    #[test]
    fn merge_pow_retry_result_covers_report_and_error_combinations() {
        let orig_id = MessageId::new(vec![0xAA; 32]);
        let retry_id = MessageId::new(vec![0xBB; 32]);

        // 1. Ok + Ok replaces retried failure with acceptance and normalizes id.
        let merged = merge_pow_retry_result(
            Ok(TransportPublishReport {
                message_id: orig_id.clone(),
                accepted: vec![],
                failed: vec![pow_fail("wss://a.example"), blocked_fail("wss://b.example")],
                required_acks: 1,
            }),
            Ok(TransportPublishReport {
                message_id: retry_id.clone(),
                accepted: vec![receipt("wss://a.example")],
                failed: vec![],
                required_acks: 1,
            }),
            &[ep("wss://a.example")],
            &orig_id,
            1,
        )
        .unwrap();
        assert_eq!(merged.message_id, orig_id);
        assert_eq!(merged.accepted.len(), 1);
        assert_eq!(merged.failed.len(), 1);
        assert_eq!(merged.failed[0].endpoint, ep("wss://b.example"));

        // 2. Ok + Err(PublishEndpoints) replaces retried endpoint failure in Ok report.
        let merged = merge_pow_retry_result(
            Ok(TransportPublishReport {
                message_id: orig_id.clone(),
                accepted: vec![receipt("wss://ok.example")],
                failed: vec![pow_fail("wss://a.example")],
                required_acks: 2,
            }),
            Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure {
                    summary: "retry failed".into(),
                    message_id: Some(retry_id.clone()),
                    endpoint_failures: vec![blocked_fail("wss://a.example")],
                    event_size_class: None,
                },
            )),
            &[ep("wss://a.example")],
            &orig_id,
            2,
        )
        .unwrap();
        assert_eq!(merged.accepted.len(), 1);
        assert_eq!(
            merged.failed[0].rejection_category,
            Some(TransportEndpointRejectionCategory::Blocked)
        );

        // 3. Ok + Err(other) preserves partial Ok report when other endpoints exist,
        //    and returns Err(other) when all failed endpoints were retried with no accepts.
        let preserved = merge_pow_retry_result(
            Ok(TransportPublishReport {
                message_id: orig_id.clone(),
                accepted: vec![receipt("wss://ok.example")],
                failed: vec![pow_fail("wss://a.example")],
                required_acks: 2,
            }),
            Err(TransportAdapterError::Publish("disconnected".into())),
            &[ep("wss://a.example")],
            &orig_id,
            2,
        )
        .unwrap();
        assert_eq!(preserved.accepted.len(), 1);
        let propagated = merge_pow_retry_result(
            Ok(TransportPublishReport {
                message_id: orig_id.clone(),
                accepted: vec![],
                failed: vec![pow_fail("wss://a.example")],
                required_acks: 1,
            }),
            Err(TransportAdapterError::Publish("disconnected".into())),
            &[ep("wss://a.example")],
            &orig_id,
            1,
        );
        assert!(matches!(propagated, Err(TransportAdapterError::Publish(_))));

        // 4. Err(PublishEndpoints) + Ok promotes to Ok report while retaining non-retried failures.
        let merged = merge_pow_retry_result(
            Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure {
                    summary: "all failed".into(),
                    message_id: Some(orig_id.clone()),
                    endpoint_failures: vec![
                        pow_fail("wss://a.example"),
                        blocked_fail("wss://b.example"),
                    ],
                    event_size_class: None,
                },
            )),
            Ok(TransportPublishReport {
                message_id: retry_id.clone(),
                accepted: vec![receipt("wss://a.example")],
                failed: vec![],
                required_acks: 1,
            }),
            &[ep("wss://a.example")],
            &orig_id,
            1,
        )
        .unwrap();
        assert_eq!(merged.message_id, orig_id);
        assert_eq!(merged.accepted.len(), 1);
        assert_eq!(merged.failed.len(), 1);
        assert_eq!(merged.failed[0].endpoint, ep("wss://b.example"));

        // 5. Err(PublishEndpoints) + Err(PublishEndpoints) merges endpoint failures and keeps orig_id.
        let err = merge_pow_retry_result(
            Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure {
                    summary: "all failed".into(),
                    message_id: Some(orig_id.clone()),
                    endpoint_failures: vec![
                        pow_fail("wss://a.example"),
                        blocked_fail("wss://b.example"),
                    ],
                    event_size_class: None,
                },
            )),
            Err(TransportAdapterError::PublishEndpoints(
                TransportPublishFailure {
                    summary: "still pow".into(),
                    message_id: Some(retry_id),
                    endpoint_failures: vec![pow_fail("wss://a.example")],
                    event_size_class: None,
                },
            )),
            &[ep("wss://a.example")],
            &orig_id,
            1,
        )
        .unwrap_err();
        let TransportAdapterError::PublishEndpoints(failure) = err else {
            panic!("expected PublishEndpoints");
        };
        assert_eq!(failure.message_id.as_ref(), Some(&orig_id));
        assert_eq!(failure.endpoint_failures.len(), 2);
    }
}

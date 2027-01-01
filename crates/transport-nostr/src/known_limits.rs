//! Known relay event limits (mdk#2334): no account publish sends an event to
//! a relay over that relay's known limit.
//!
//! [`refuse_over_known_limits`] decides which relays are refused. The account
//! adapter applies it to the group events and Welcomes it publishes, and
//! [`KnownLimitPublishClient`] to everything else an account signs and
//! publishes: profiles, follow and relay lists, KeyPackages and their
//! deletions, the block list, stickers, the backup pointer.
//!
//! A commit also meets [`COMMIT_SIZE_FLOOR_BYTES`] at a relay whose limit is
//! unknown (mdk#2332): [`admit_commit`].

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use cgka_traits::{
    EventSizeClass, EventSizeLimits, MemberId, MessageId, TransportAdapterError, TransportEndpoint,
    TransportEndpointFailure, TransportEndpointFailureKind, TransportEndpointRejectionCategory,
    TransportPublishFailure, TransportPublishTarget,
};
use transport_nostr_adapter::{
    NostrEventPublishRequest, NostrPublishBatch, NostrPublishOutcome, NostrRelayClient,
    NostrRelayNotificationSource, NostrSubscribeReport, NostrSubscription, RelayConnection,
};
use transport_nostr_peeler::NostrTransportEvent;

/// The largest event each relay is known to accept (mdk#2334). No account
/// publish sends an event over an endpoint's known limit.
#[async_trait]
pub trait RelayEventLimits: Send + Sync {
    /// The endpoint's limit in serialized event JSON bytes, or `None` when
    /// unknown. `event_bytes` is the event about to be sent, so a source can
    /// skip a lookup no known limit could change.
    async fn max_event_bytes(
        &self,
        endpoint: &TransportEndpoint,
        event_bytes: usize,
    ) -> Option<usize>;

    /// The endpoint's limit as [`Self::max_event_bytes`] last found it, read
    /// without I/O (mdk#3499); `None` when unknown, or not looked up yet.
    fn cached_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize>;

    /// The endpoint's NIP-11 `limitation.max_content_length` limit in bytes of
    /// `event.content`, or `None` when unknown or unadvertised.
    async fn max_content_bytes(
        &self,
        _endpoint: &TransportEndpoint,
        _content_bytes: usize,
    ) -> Option<usize> {
        None
    }

    /// The endpoint's cached NIP-11 `limitation.max_content_length` limit, read
    /// without I/O; `None` when unknown or unadvertised.
    fn cached_max_content_bytes(&self, _endpoint: &TransportEndpoint) -> Option<usize> {
        None
    }

    /// The endpoint's minimum NIP-13 proof-of-work difficulty as cached from
    /// its NIP-11 document or learned from a prior `pow:` refusal, read without
    /// I/O. `None` when unknown or zero.
    fn cached_min_pow_difficulty(&self, _endpoint: &TransportEndpoint) -> Option<u8> {
        None
    }

    /// Remember a minimum NIP-13 proof-of-work difficulty learned from a
    /// relay's `pow:` refusal.
    fn note_min_pow_difficulty(&self, _endpoint: &TransportEndpoint, _difficulty: u8) {}

    /// Cached runtime-learned serialized event byte upper bound from a prior
    /// `TooLarge` refusal, read without I/O; `None` when none is fresh.
    ///
    /// Unlike [`Self::max_event_bytes`], a learned bound only proves that a
    /// larger event was rejected — never that smaller events fit — so callers
    /// apply it only to tighten admission and never to relax unknown-limit
    /// safeguards such as [`COMMIT_SIZE_FLOOR_BYTES`].
    fn cached_learned_max_event_bytes(&self, _endpoint: &TransportEndpoint) -> Option<usize> {
        None
    }

    /// Runtime-learned serialized event byte upper bound applicable to an
    /// event of `event_bytes`, read without I/O. Defaults to
    /// [`Self::cached_learned_max_event_bytes`]; implementations may skip
    /// learned bounds for small events so transient refusals do not lock out
    /// small retryable publishes.
    fn learned_max_event_bytes(
        &self,
        endpoint: &TransportEndpoint,
        _event_bytes: usize,
    ) -> Option<usize> {
        self.cached_learned_max_event_bytes(endpoint)
    }

    /// Remember a serialized event byte upper bound learned from a relay's
    /// runtime `TooLarge` refusal (strictly smaller than the rejected event).
    fn note_max_event_bytes(&self, _endpoint: &TransportEndpoint, _max_event_bytes: usize) {}

    /// Deployment-configured serialized event size limit for `endpoint`, read
    /// without I/O; `None` when no deployment override exists.
    ///
    /// Unlike [`Self::cached_max_event_bytes`], this excludes unverified
    /// NIP-11 `limitation.max_message_length` (the WebSocket frame cap, e.g.
    /// 1 MB on `strfry` relays that enforce a 64 KiB `events.maxEventSize`).
    fn cached_configured_max_event_bytes(&self, _endpoint: &TransportEndpoint) -> Option<usize> {
        None
    }

    /// Whether `endpoint`'s cached NIP-11 document advertises `auth_required`,
    /// which rejects unauthenticated Welcome publishes. Read without I/O.
    fn cached_welcome_auth_required(&self, _endpoint: &TransportEndpoint) -> bool {
        false
    }
}

/// Floor for runtime-learned `TooLarge` admission bounds (`64 KiB`, strfry's
/// default `events.maxEventSize`). Both publish admission and cached preflight
/// admission keep `<= 64 KiB` events governed by configured / advertised limits
/// so a transient small-event `TooLarge` refusal cannot retire small direct or
/// queued invites unsent or lock out retries.
pub const LEARNED_EVENT_SIZE_FLOOR_BYTES: usize = 64 * 1024;

/// An account adapter's cached limits, judged on the endpoints its publish
/// reaches (mdk#3499).
pub(crate) struct CachedEventLimits {
    pub(crate) limits: Option<Arc<dyn RelayEventLimits>>,
    pub(crate) relay_safety: crate::RelaySafetyPolicy,
}

impl EventSizeLimits for CachedEventLimits {
    fn max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        self.limits.as_deref()?.cached_max_event_bytes(endpoint)
    }

    fn verified_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        let limits = self.limits.as_deref()?;
        let effective = limits.cached_max_event_bytes(endpoint);
        match (
            limits.cached_configured_max_event_bytes(endpoint),
            effective,
        ) {
            (Some(configured), Some(effective)) => Some(configured.min(effective)),
            (Some(configured), None) => Some(configured),
            // Without a deployment override, NIP-11 `max_message_length` only
            // bounds WebSocket frames and cannot prove event-size admission
            // above `LEARNED_EVENT_SIZE_FLOOR_BYTES` (64 KiB, mdk#5184).
            (None, Some(advertised)) => Some(advertised.min(LEARNED_EVENT_SIZE_FLOOR_BYTES)),
            (None, None) => None,
        }
    }

    fn learned_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        // Floor learned rejection bounds at `LEARNED_EVENT_SIZE_FLOOR_BYTES`
        // so cached preflight (including queued-invite checks) matches publish
        // admission's small-event exemption. Kept separate from
        // `max_event_bytes` so > 128 KiB learned bounds still reject oversized
        // Welcomes and Commits preflight without lifting unknown-relay floor
        // checks that read `max_event_bytes`.
        self.limits
            .as_deref()?
            .cached_learned_max_event_bytes(endpoint)
            .map(|bound| bound.max(LEARNED_EVENT_SIZE_FLOOR_BYTES))
    }

    fn max_content_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        self.limits.as_deref()?.cached_max_content_bytes(endpoint)
    }

    fn publish_endpoints(&self, target: &TransportPublishTarget) -> Vec<TransportEndpoint> {
        self.relay_safety.reachable_publish_endpoints(target)
    }

    fn welcome_ineligible(&self, endpoint: &TransportEndpoint) -> bool {
        self.limits
            .as_deref()
            .is_some_and(|limits| limits.cached_welcome_auth_required(endpoint))
    }
}

/// The largest commit sent to a relay whose event limit is unknown
/// (mdk#2332). A frame over a relay's limit closes the socket mid-send, which
/// leaves the commit possibly seen and so pending for good; refused before
/// sending, it rolls back instead. strfry's default `events.maxEventSize` is
/// 64 KiB, but relays in practice accept at least 128 KiB, and a relay that
/// advertises a smaller limit has it looked up and honored for any event over
/// 64 KiB.
pub const COMMIT_SIZE_FLOOR_BYTES: usize = 128 * 1024;

/// `,"sig":"` and a 64-byte hex signature with its closing quote: what
/// signing adds to an unsigned event's JSON.
const SIGNATURE_FIELD_BYTES: usize = 137;

/// An event's size as a relay receives it: its serialized JSON, signed. This
/// is the measure relay size refusals are classed by.
pub(crate) fn event_json_bytes(event: &NostrTransportEvent) -> usize {
    let unsigned_extra = if event.sig.is_some() {
        0
    } else {
        SIGNATURE_FIELD_BYTES
    };
    serde_json::to_vec(event).map_or(0, |json| json.len() + unsigned_extra)
}

/// Splits `endpoints` into those the event may fit and a refusal for each
/// whose known limit it exceeds. An unknown limit may fit, and so does every
/// endpoint when no limits are known. Limits are looked up concurrently,
/// since a lookup may fetch a relay document.
pub(crate) async fn refuse_over_known_limits(
    limits: Option<&dyn RelayEventLimits>,
    endpoints: &[TransportEndpoint],
    event_bytes: usize,
    content_bytes: usize,
) -> (Vec<TransportEndpoint>, Vec<TransportEndpointFailure>) {
    let Some(limits) = limits else {
        return (endpoints.to_vec(), Vec::new());
    };
    let known = futures::future::join_all(endpoints.iter().map(|endpoint| async move {
        let event_limit = limits.max_event_bytes(endpoint, event_bytes).await;
        let content_limit = limits.max_content_bytes(endpoint, content_bytes).await;
        let learned_limit = limits.learned_max_event_bytes(endpoint, event_bytes);
        (event_limit, content_limit, learned_limit)
    }))
    .await;
    let mut sendable = Vec::with_capacity(endpoints.len());
    let mut refused = Vec::new();
    for (endpoint, (event_limit, content_limit, learned_limit)) in endpoints.iter().zip(known) {
        if event_limit.is_some_and(|limit| event_bytes > limit)
            || learned_limit.is_some_and(|limit| event_bytes > limit)
            || content_limit.is_some_and(|limit| content_bytes > limit)
        {
            refused.push(TransportEndpointFailure::over_known_limit(
                endpoint.clone(),
                event_bytes,
            ));
        } else {
            sendable.push(endpoint.clone());
        }
    }
    if !refused.is_empty() {
        tracing::debug!(
            target: "marmot_app::relay_plane",
            method = "refuse_over_known_limits",
            refused_endpoint_count = refused.len(),
            sendable_endpoint_count = sendable.len(),
            "event exceeds known relay limits; not sent there"
        );
    }
    (sendable, refused)
}

/// Where a commit of `event_bytes` may go: the endpoints it is sent to, a
/// refusal for each whose limit it exceeds, and a hold for each it cannot be
/// judged at yet (mdk#2332).
///
/// A known limit judges as for any event. An unknown limit allows
/// [`COMMIT_SIZE_FLOOR_BYTES`], if the relay can be reached: whether a relay
/// is offline is judged by connecting to it, not by its relay document. One
/// that cannot be connected to is held, a failure that proves nothing was
/// sent, so an offline device or a down relay never makes a commit look too
/// large. With no limits source the adapter enforces no limit, the floor
/// included.
pub(crate) async fn admit_commit(
    limits: Option<&dyn RelayEventLimits>,
    connections: &dyn NostrRelayClient,
    endpoints: &[TransportEndpoint],
    event_bytes: usize,
    content_bytes: usize,
) -> CommitAdmission {
    let mut admission = CommitAdmission::default();
    let Some(limits) = limits else {
        admission.sendable = endpoints.to_vec();
        return admission;
    };
    let verdicts = futures::future::join_all(endpoints.iter().map(|endpoint| {
        commit_size_verdict(limits, connections, endpoint, event_bytes, content_bytes)
    }))
    .await;
    for (endpoint, verdict) in endpoints.iter().zip(verdicts) {
        match verdict {
            CommitSizeVerdict::Send => admission.sendable.push(endpoint.clone()),
            CommitSizeVerdict::Refuse => {
                admission
                    .refused
                    .push(TransportEndpointFailure::over_known_limit(
                        endpoint.clone(),
                        event_bytes,
                    ))
            }
            CommitSizeVerdict::Hold(failure) => admission.held.push(failure),
        }
    }
    if !admission.refused.is_empty() || !admission.held.is_empty() {
        tracing::debug!(
            target: "marmot_app::relay_plane",
            method = "admit_commit",
            refused_endpoint_count = admission.refused.len(),
            held_endpoint_count = admission.held.len(),
            sendable_endpoint_count = admission.sendable.len(),
            "commit not sent to relays it may exceed"
        );
    }
    admission
}

/// [`admit_commit`]'s split of a commit's endpoints.
#[derive(Default)]
pub(crate) struct CommitAdmission {
    pub(crate) sendable: Vec<TransportEndpoint>,
    pub(crate) refused: Vec<TransportEndpointFailure>,
    pub(crate) held: Vec<TransportEndpointFailure>,
}

/// How a commit's size stands at one relay.
pub(crate) enum CommitSizeVerdict {
    Send,
    Refuse,
    /// No connection to the relay, so its unknown limit cannot be judged.
    Hold(TransportEndpointFailure),
}

/// [`admit_commit`]'s rule for one endpoint.
pub(crate) async fn commit_size_verdict(
    limits: &dyn RelayEventLimits,
    connections: &dyn NostrRelayClient,
    endpoint: &TransportEndpoint,
    event_bytes: usize,
    content_bytes: usize,
) -> CommitSizeVerdict {
    let event_limit = limits.max_event_bytes(endpoint, event_bytes).await;
    let content_limit = limits.max_content_bytes(endpoint, content_bytes).await;
    let learned_limit = limits.learned_max_event_bytes(endpoint, event_bytes);
    if content_limit.is_some_and(|limit| content_bytes > limit)
        || learned_limit.is_some_and(|limit| event_bytes > limit)
    {
        return CommitSizeVerdict::Refuse;
    }
    match event_limit {
        Some(limit) if event_bytes > limit => CommitSizeVerdict::Refuse,
        Some(_) => CommitSizeVerdict::Send,
        None if event_bytes <= COMMIT_SIZE_FLOOR_BYTES => CommitSizeVerdict::Send,
        None => match connections.connect_for_publish(endpoint).await {
            Ok(()) => CommitSizeVerdict::Refuse,
            // A connect sends no event, so whatever the client reports, the
            // hold proves nothing was sent.
            Err(failure) => CommitSizeVerdict::Hold(TransportEndpointFailure {
                endpoint: endpoint.clone(),
                reason: failure.reason,
                kind: TransportEndpointFailureKind::RetryableUnavailable,
                rejection_category: None,
                size_class: None,
                required_pow_difficulty: None,
                pre_send: true,
            }),
        },
    }
}

/// The failure of a commit sent nowhere: refused or held at every endpoint,
/// with at least one held. A hold proves no size, so neither does the
/// failure.
pub(crate) fn held_everywhere(
    failures: Vec<TransportEndpointFailure>,
    event: &NostrTransportEvent,
) -> TransportAdapterError {
    let mut failure =
        TransportPublishFailure::with_endpoint_failures(COMMIT_HELD_REASON.to_owned(), failures);
    failure.message_id = hex::decode(&event.id).ok().map(MessageId::new);
    TransportAdapterError::PublishEndpoints(failure)
}

const COMMIT_HELD_REASON: &str = "commit held until its relays can be reached";

/// The failure of an event refused on every endpoint of `targets`. It was
/// sent nowhere, and it proves its size as relays' own refusals would.
pub(crate) fn refused_everywhere(
    targets: &[TransportEndpoint],
    refused: Vec<TransportEndpointFailure>,
    event: &NostrTransportEvent,
) -> TransportAdapterError {
    let mut failure = TransportPublishFailure::with_endpoint_failures(
        TransportEndpointFailure::OVER_KNOWN_LIMIT_REASON.to_owned(),
        refused,
    );
    failure.event_size_class =
        EventSizeClass::from_rejected_targets(targets, &failure.endpoint_failures);
    failure.message_id = hex::decode(&event.id).ok().map(MessageId::new);
    TransportAdapterError::PublishEndpoints(failure)
}

/// A publish that failed on the relays it was sent to, joined by the relays
/// refused unsent. Their size proof extends to all of `targets` only with
/// every refusal.
pub(crate) fn join_refusals(
    error: TransportAdapterError,
    targets: &[TransportEndpoint],
    refused: Vec<TransportEndpointFailure>,
    welcome_limits: Option<&dyn EventSizeLimits>,
) -> TransportAdapterError {
    match error {
        TransportAdapterError::PublishEndpoints(mut failure) => {
            if !refused.is_empty() {
                failure.endpoint_failures.extend(refused);
            }
            if !targets.is_empty()
                && (failure.event_size_class.is_some()
                    || failure
                        .endpoint_failures
                        .iter()
                        .any(|entry| entry.size_class.is_some()))
            {
                failure.event_size_class = match welcome_limits {
                    Some(limits) => EventSizeClass::from_rejected_welcome_targets(
                        targets,
                        &failure.endpoint_failures,
                        limits,
                    ),
                    None => {
                        EventSizeClass::from_rejected_targets(targets, &failure.endpoint_failures)
                    }
                };
            }
            TransportAdapterError::PublishEndpoints(failure)
        }
        error => error,
    }
}

/// Record runtime-learned serialized event byte upper bounds for every relay
/// that rejected an actually-sent event as an explicit serialized event-size
/// `TooLarge` refusal (`pre_send == false`, `size_class.is_some()`).
/// Content-only `TooLarge` rejections carry `size_class: None` so they never
/// poison the cached whole-event bound (mdk#5184).
pub(crate) fn observe_too_large_failures(
    limits: Option<&dyn RelayEventLimits>,
    failures: &[TransportEndpointFailure],
    event_bytes: usize,
) {
    let Some(limits) = limits else {
        return;
    };
    let Some(upper_bound) = event_bytes.checked_sub(1).filter(|&bytes| bytes > 0) else {
        return;
    };
    for failure in failures {
        if !failure.pre_send
            && failure.rejection_category == Some(TransportEndpointRejectionCategory::TooLarge)
            && failure.size_class.is_some()
        {
            limits.note_max_event_bytes(&failure.endpoint, upper_bound);
        }
    }
}

/// Record runtime-learned `TooLarge` upper bounds from a publish result.
pub(crate) fn observe_too_large_result(
    limits: Option<&dyn RelayEventLimits>,
    result: &Result<NostrPublishOutcome, TransportAdapterError>,
    event_bytes: usize,
) {
    let failures = match result {
        Ok(outcome) => outcome.failed.as_slice(),
        Err(error) => error.publish_endpoint_failures(),
    };
    observe_too_large_failures(limits, failures, event_bytes);
}

/// An account publish client that sends no event to a relay over its known
/// limit (mdk#2334). A refused relay joins the publish's result as a relay
/// that refused the event, and counts against its required acknowledgements
/// like one; an event every relay refuses is sent nowhere and fails as too
/// large. Every account publisher `marmot-app` builds wraps its client in
/// one.
pub struct KnownLimitPublishClient {
    inner: Arc<dyn NostrRelayClient>,
    limits: Arc<dyn RelayEventLimits>,
}

/// One request of a batch: refused everywhere, or sent with these refusals.
enum BatchSlot {
    Refused(TransportAdapterError),
    Sent {
        refused: Vec<TransportEndpointFailure>,
        event_bytes: usize,
    },
}

impl KnownLimitPublishClient {
    pub fn new(inner: Arc<dyn NostrRelayClient>, limits: Arc<dyn RelayEventLimits>) -> Self {
        Self { inner, limits }
    }

    async fn split(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
    ) -> (usize, Vec<TransportEndpoint>, Vec<TransportEndpointFailure>) {
        let event_bytes = event_json_bytes(event);
        let (sendable, refused) = refuse_over_known_limits(
            Some(self.limits.as_ref()),
            endpoints,
            event_bytes,
            event.content.chars().count(),
        )
        .await;
        (event_bytes, sendable, refused)
    }

    /// Send one event with `send` to the endpoints it may fit, and join the
    /// refusals of the rest to the result.
    async fn publish_one<F, Fut>(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        send: F,
    ) -> Result<NostrPublishOutcome, TransportAdapterError>
    where
        F: FnOnce(Vec<TransportEndpoint>) -> Fut,
        Fut: Future<Output = Result<NostrPublishOutcome, TransportAdapterError>>,
    {
        let (event_bytes, sendable, refused) = self.split(endpoints, event).await;
        if refused.is_empty() {
            let result = send(sendable).await;
            observe_too_large_result(Some(self.limits.as_ref()), &result, event_bytes);
            return result;
        }
        if sendable.is_empty() {
            return Err(refused_everywhere(endpoints, refused, event));
        }
        let result = send(sendable).await;
        observe_too_large_result(Some(self.limits.as_ref()), &result, event_bytes);
        join_outcome(result, endpoints, refused)
    }

    /// Send a batch with `send`, each request to the endpoints its event may
    /// fit. A request refused everywhere is answered unsent, with no
    /// duration; the rest go out together, in order.
    async fn publish_batch<F, Fut>(
        &self,
        requests: &[NostrEventPublishRequest],
        send: F,
    ) -> NostrPublishBatch
    where
        F: FnOnce(Vec<NostrEventPublishRequest>) -> Fut,
        Fut: Future<Output = NostrPublishBatch>,
    {
        let splits = futures::future::join_all(
            requests
                .iter()
                .map(|request| self.split(&request.endpoints, &request.event)),
        )
        .await;
        let mut slots = Vec::with_capacity(requests.len());
        let mut sent = Vec::with_capacity(requests.len());
        for (request, (event_bytes, sendable, refused)) in requests.iter().zip(splits) {
            if sendable.is_empty() && !refused.is_empty() {
                slots.push(BatchSlot::Refused(refused_everywhere(
                    &request.endpoints,
                    refused,
                    &request.event,
                )));
                continue;
            }
            slots.push(BatchSlot::Sent {
                refused,
                event_bytes,
            });
            sent.push(NostrEventPublishRequest {
                endpoints: sendable,
                event: request.event.clone(),
                required_acks: request.required_acks,
            });
        }
        let batch = if sent.is_empty() {
            NostrPublishBatch {
                outcomes: Vec::new(),
                request_durations: Vec::new(),
            }
        } else {
            send(sent).await
        };
        let mut outcomes = batch.outcomes.into_iter();
        let mut durations = batch.request_durations.into_iter();
        let mut joined = NostrPublishBatch {
            outcomes: Vec::with_capacity(requests.len()),
            request_durations: Vec::with_capacity(requests.len()),
        };
        for (request, slot) in requests.iter().zip(slots) {
            let (outcome, duration) = match slot {
                BatchSlot::Refused(error) => (Err(error), Duration::ZERO),
                BatchSlot::Sent {
                    refused,
                    event_bytes,
                } => {
                    let outcome = outcomes.next().unwrap_or_else(|| {
                        Err(TransportAdapterError::Publish(
                            "publish batch returned no outcome".to_owned(),
                        ))
                    });
                    observe_too_large_result(Some(self.limits.as_ref()), &outcome, event_bytes);
                    let duration = durations.next().unwrap_or_default();
                    if refused.is_empty() {
                        (outcome, duration)
                    } else {
                        (join_outcome(outcome, &request.endpoints, refused), duration)
                    }
                }
            };
            joined.outcomes.push(outcome);
            joined.request_durations.push(duration);
        }
        joined
    }
}

/// A publish's result on the relays it was sent to, joined by the relays
/// refused unsent.
fn join_outcome(
    result: Result<NostrPublishOutcome, TransportAdapterError>,
    targets: &[TransportEndpoint],
    refused: Vec<TransportEndpointFailure>,
) -> Result<NostrPublishOutcome, TransportAdapterError> {
    match result {
        Ok(mut outcome) => {
            outcome.failed.extend(refused);
            Ok(outcome)
        }
        Err(error) => Err(join_refusals(error, targets, refused, None)),
    }
}

/// Only publishes change; everything else is the inner client's.
macro_rules! impl_publish_client {
    ($client:ty, $($publish:tt)*) => {
        #[async_trait]
        impl NostrRelayClient for $client {
            async fn connect_for_publish(
                &self,
                endpoint: &TransportEndpoint,
            ) -> Result<(), TransportEndpointFailure> {
                self.inner.connect_for_publish(endpoint).await
            }

            fn relay_notification_source(&self) -> Option<Arc<dyn NostrRelayNotificationSource>> {
                self.inner.relay_notification_source()
            }

            fn relay_connection(
                &self,
                account: &MemberId,
                endpoint: &TransportEndpoint,
            ) -> Option<RelayConnection> {
                self.inner.relay_connection(account, endpoint)
            }

            async fn reply_sent_nothing(
                &self,
                account: Option<&MemberId>,
                endpoint: &TransportEndpoint,
                subscription_id: &str,
            ) -> bool {
                self.inner
                    .reply_sent_nothing(account, endpoint, subscription_id)
                    .await
            }

            async fn subscribe(
                &self,
                subscription: NostrSubscription,
            ) -> Result<(), TransportAdapterError> {
                self.inner.subscribe(subscription).await
            }

            async fn subscribe_reporting(
                &self,
                subscription: NostrSubscription,
            ) -> Result<NostrSubscribeReport, TransportAdapterError> {
                self.inner.subscribe_reporting(subscription).await
            }

            async fn unsubscribe(
                &self,
                subscription: NostrSubscription,
            ) -> Result<(), TransportAdapterError> {
                self.inner.unsubscribe(subscription).await
            }

            async fn unsubscribe_account(
                &self,
                account_id: &MemberId,
                replacements: &[NostrSubscription],
            ) -> Result<(), TransportAdapterError> {
                self.inner
                    .unsubscribe_account(account_id, replacements)
                    .await
            }

            $($publish)*
        }
    };
}
pub(super) use impl_publish_client;

impl_publish_client! {
    KnownLimitPublishClient,
    async fn publish_event(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        self.publish_one(endpoints, event, |sendable| async move {
            self.inner
                .publish_event(&sendable, event, required_acks)
                .await
        })
        .await
    }

    async fn publish_event_for_account(
        &self,
        account_id: &MemberId,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        self.publish_one(endpoints, event, |sendable| async move {
            self.inner
                .publish_event_for_account(account_id, &sendable, event, required_acks)
                .await
        })
        .await
    }

    async fn publish_events_for_account(
        &self,
        account_id: &MemberId,
        requests: &[NostrEventPublishRequest],
    ) -> Vec<Result<NostrPublishOutcome, TransportAdapterError>> {
        self.publish_batch(requests, |sent| async move {
            let outcomes = self
                .inner
                .publish_events_for_account(account_id, &sent)
                .await;
            NostrPublishBatch {
                request_durations: vec![Duration::ZERO; outcomes.len()],
                outcomes,
            }
        })
        .await
        .outcomes
    }

    async fn publish_events_for_account_with_timings(
        &self,
        account_id: &MemberId,
        requests: &[NostrEventPublishRequest],
    ) -> NostrPublishBatch {
        self.publish_batch(requests, |sent| async move {
            self.inner
                .publish_events_for_account_with_timings(account_id, &sent)
                .await
        })
        .await
    }

    async fn publish_events(
        &self,
        requests: &[NostrEventPublishRequest],
    ) -> Vec<Result<NostrPublishOutcome, TransportAdapterError>> {
        self.publish_batch(requests, |sent| async move {
            let outcomes = self.inner.publish_events(&sent).await;
            NostrPublishBatch {
                request_durations: vec![Duration::ZERO; outcomes.len()],
                outcomes,
            }
        })
        .await
        .outcomes
    }

    async fn publish_events_with_timings(
        &self,
        requests: &[NostrEventPublishRequest],
    ) -> NostrPublishBatch {
        self.publish_batch(requests, |sent| async move {
            self.inner.publish_events_with_timings(&sent).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RelaySafetyPolicy;

    struct StubLimits;

    #[async_trait]
    impl RelayEventLimits for StubLimits {
        async fn max_event_bytes(
            &self,
            endpoint: &TransportEndpoint,
            _event_bytes: usize,
        ) -> Option<usize> {
            self.cached_max_event_bytes(endpoint)
        }

        fn cached_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
            match endpoint.as_str() {
                "wss://strfry.example/" => Some(999_990),
                "wss://small-nip11.example/" => Some(32_758),
                "wss://configured.example/" => Some(2 * 1024 * 1024),
                _ => None,
            }
        }

        fn cached_configured_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
            match endpoint.as_str() {
                "wss://configured.example/" => Some(2 * 1024 * 1024),
                _ => None,
            }
        }
    }

    #[test]
    fn cached_event_limits_caps_unverified_nip11_admission_at_64kib() {
        let cached = CachedEventLimits {
            limits: Some(Arc::new(StubLimits)),
            relay_safety: RelaySafetyPolicy::default(),
        };
        let limits: &dyn EventSizeLimits = &cached;
        let ep = |url: &str| TransportEndpoint(url.to_owned());
        let inbox = |url: &str| TransportPublishTarget::Inbox {
            recipient: MemberId::new(vec![1; 32]),
            endpoints: vec![ep(url)],
        };

        assert_eq!(
            limits.max_event_bytes(&ep("wss://strfry.example/")),
            Some(999_990)
        );
        assert_eq!(
            limits.verified_max_event_bytes(&ep("wss://strfry.example/")),
            Some(LEARNED_EVENT_SIZE_FLOOR_BYTES)
        );
        assert!(!limits.welcome_inline_explicitly_admitted(
            77 * 1024,
            76 * 1024,
            &inbox("wss://strfry.example/"),
        ));
        assert!(limits.welcome_inline_explicitly_admitted(
            LEARNED_EVENT_SIZE_FLOOR_BYTES,
            60 * 1024,
            &inbox("wss://strfry.example/"),
        ));

        assert_eq!(
            limits.verified_max_event_bytes(&ep("wss://small-nip11.example/")),
            Some(32_758)
        );
        assert_eq!(
            limits.verified_max_event_bytes(&ep("wss://configured.example/")),
            Some(2 * 1024 * 1024)
        );
        assert!(limits.welcome_inline_explicitly_admitted(
            77 * 1024,
            76 * 1024,
            &inbox("wss://configured.example/"),
        ));
        assert_eq!(
            limits.verified_max_event_bytes(&ep("wss://unknown.example/")),
            None
        );
    }

    #[test]
    fn observe_too_large_failures_learns_only_from_event_size_rejections() {
        use std::sync::Mutex;

        #[derive(Default)]
        struct RecordingLimits(Mutex<Vec<(String, usize)>>);

        #[async_trait]
        impl RelayEventLimits for RecordingLimits {
            async fn max_event_bytes(
                &self,
                _endpoint: &TransportEndpoint,
                _event_bytes: usize,
            ) -> Option<usize> {
                None
            }

            fn cached_max_event_bytes(&self, _endpoint: &TransportEndpoint) -> Option<usize> {
                None
            }

            fn note_max_event_bytes(&self, endpoint: &TransportEndpoint, max_event_bytes: usize) {
                self.0
                    .lock()
                    .unwrap()
                    .push((endpoint.as_str().to_owned(), max_event_bytes));
            }
        }

        let limits = RecordingLimits::default();
        let failures = [
            // Content-only TooLarge (size_class: None) must NOT learn a whole-event bound.
            TransportEndpointFailure {
                pre_send: false,
                endpoint: TransportEndpoint("wss://content-only.example/".into()),
                reason: "relay rejected event (too-large)".into(),
                kind: TransportEndpointFailureKind::TerminalRejected,
                rejection_category: Some(TransportEndpointRejectionCategory::TooLarge),
                size_class: None,
                required_pow_difficulty: None,
            },
            // Explicit serialized event-size TooLarge (size_class: Some) learns event_bytes - 1.
            TransportEndpointFailure {
                pre_send: false,
                endpoint: TransportEndpoint("wss://event-size.example/".into()),
                reason: "relay rejected event (too-large)".into(),
                kind: TransportEndpointFailureKind::TerminalRejected,
                rejection_category: Some(TransportEndpointRejectionCategory::TooLarge),
                size_class: Some(EventSizeClass::of_bytes(80_000)),
                required_pow_difficulty: None,
            },
        ];

        observe_too_large_failures(Some(&limits), &failures, 80_000);
        assert_eq!(
            *limits.0.lock().unwrap(),
            vec![("wss://event-size.example/".to_owned(), 79_999)]
        );
    }
}

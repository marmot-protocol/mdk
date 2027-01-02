//! Concrete Nostr transport adapter core.
//!
//! This crate implements the shared [`cgka_traits::TransportAdapter`] boundary
//! for Nostr-shaped Marmot messages. It owns account-aware subscription state,
//! endpoint routing, publish target validation, and conversion between
//! [`transport_nostr_peeler::NostrTransportEvent`] and
//! [`cgka_traits::TransportMessage`].
//!
//! Real relay sockets are deliberately behind [`NostrRelayClient`]. That keeps
//! the adapter testable while preserving the production boundary where a
//! `nostr-sdk` client can plug in.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use cgka_traits::MessageId;
use cgka_traits::transport::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
use cgka_traits::{
    GroupId, MemberId, TransportAccountActivation, TransportAdapter, TransportAdapterError,
    TransportDelivery, TransportDeliveryPlane, TransportDeliverySource, TransportEndpoint,
    TransportEndpointFailure, TransportEndpointReceipt, TransportEndpointRejectionCategory,
    TransportGroupSubscription, TransportGroupSync, TransportPublishReport,
    TransportPublishRequest, TransportWireMetadata,
};
use nostr::prelude::RelayUrl;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard, RwLock, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use transport_nostr_peeler::{
    KIND_MARMOT_GROUP_MESSAGE, KIND_NIP59_GIFT_WRAP, NOSTR_SOURCE, NostrPeelerError,
    NostrTransportEvent,
};

fn map_inbound_event_error(error: NostrPeelerError) -> TransportAdapterError {
    match error {
        NostrPeelerError::InvalidSignature => TransportAdapterError::InvalidInboundSignature,
        NostrPeelerError::Malformed(_)
        | NostrPeelerError::UnsupportedKind(_)
        | NostrPeelerError::MissingTag(_) => TransportAdapterError::InvalidInboundEncoding,
    }
}

/// Build forensic wire metadata for an inbound relay event. The
/// `transport_group_id` is read from the peeler-mapped envelope (the canonical
/// `h`-tag extraction) rather than re-parsing tags here.
fn inbound_wire_metadata(
    event: &NostrTransportEvent,
    envelope: &TransportEnvelope,
) -> TransportWireMetadata {
    let transport_group_id = match envelope {
        TransportEnvelope::GroupMessage { transport_group_id } => {
            Some(hex::encode(transport_group_id))
        }
        TransportEnvelope::Welcome { .. } => None,
    };
    let is_gift_wrap = event.kind == KIND_NIP59_GIFT_WRAP;
    TransportWireMetadata {
        wire_id: Some(event.id.clone()),
        wire_kind: Some(event.kind),
        wire_pubkey_hex: Some(event.pubkey.clone()),
        transport_group_id,
        // For a NIP-59 gift wrap the carrying event id is the gift-wrap id; the
        // interior rumor (welcome) id is only known after peeling, so it is not
        // surfaced on this inbound carrier.
        gift_wrap_event_id: is_gift_wrap.then(|| event.id.clone()),
    }
}

#[cfg(test)]
macro_rules! passive_subscriptions {
    ($client:ty, $($methods:tt)*) => {
        #[async_trait]
        impl NostrRelayClient for $client {
            async fn subscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
                Ok(())
            }

            async fn unsubscribe(&self, _: NostrSubscription) -> Result<(), TransportAdapterError> {
                Ok(())
            }

            async fn unsubscribe_account(
                &self,
                _: &MemberId,
                _: &[NostrSubscription],
            ) -> Result<(), TransportAdapterError> {
                Ok(())
            }

            $($methods)*
        }
    };
}

pub mod compare;
#[cfg(feature = "sdk")]
mod finite_req;
#[cfg(feature = "sdk")]
mod lock_order;
mod notification_loss;
/// Finite history requests whose replies never reach nostr-sdk's reader, for
/// SDK clients the relay plane builds itself.
#[cfg(feature = "sdk")]
#[doc(hidden)]
pub use finite_req::{
    AUTH_CHALLENGE_WAIT, AuthWatch, FiniteEnd, FiniteLimits, FiniteReply, FiniteRequests,
    FiniteSharedBudget,
};
mod key_package;
#[cfg(feature = "sdk")]
#[doc(hidden)]
pub mod network_proxy;
pub mod pairing;
mod publish_accounting;
mod relay_list;
mod replay_admission;
mod replay_fence;
mod replay_ingress;
#[cfg(feature = "sdk")]
mod sdk_client;
pub mod sweep;
mod telemetry;
#[cfg(feature = "sdk")]
#[doc(hidden)]
pub mod tls;

pub use key_package::{
    CLIENT_NAME_MAX_BYTES, CLIENT_TAG, KIND_MARMOT_KEY_PACKAGE, NostrKeyPackagePublication,
    NostrKeyPackagePublisher, is_valid_client_name, key_package_client_name,
    key_package_event_deletion_event, key_package_slot_deletion_event,
};
pub use notification_loss::{
    DeliveryRoute, MAX_DELIVERY_LOSS_ROUTES, NostrNotificationLossBounds,
    NostrNotificationLossFloor,
};
pub use relay_list::{
    KIND_MARMOT_INBOX_RELAY_LIST, KIND_NIP65_RELAY_LIST, NostrAccountRelayListKind,
    NostrAccountRelayListPublication, NostrNip65RelayListPublication, NostrNip65RelaySet,
    parse_nip65_relay_set,
};
#[cfg(feature = "sdk")]
pub use sdk_client::{
    NostrSdkNotification, NostrSdkRelayClient, NostrSdkRelayHealth, NostrSdkSubscriptionPlan,
    RelayLiveness, RelayLivenessStatus, RelayRegistrationOutcome, dispatch_sdk_replay,
    sdk_subscription_refusal, sign_transport_event_for_publish,
};
pub use telemetry::{
    DurationHistogramSnapshot, HistogramBucket, RelayDeliverySpread, RelayDeliveryStats,
    RelayDeliveryTelemetry, RelayExportConsent, RelayIndex, RelayIndexRegistry,
    RelayLabelResolution, RelayLatencyStats, RelayRecoveryFailure, RelayRecoveryStats,
    RelayRecoveryTelemetry, RelayRefusalStats, RelaySyncSnapshot, RelaySyncTelemetry,
};

const DELIVERY_BUFFER: usize = 1024;

pub use replay_admission::{
    HeldFrames, RelayConnection, ReplayEndedCount, ReplayEndpointView, ReplayFence,
    ReplayFencePlan, ReplayFenceTicket, ReplayLiveCount, ReplayRequestView, ReplaySourceGeneration,
};
pub use replay_ingress::{ReplayBatch, ReplayBatchTake, ReplayIngress};

/// How long a subscription-lifecycle operation waits for subscribe tasks a
/// dropped caller left running (see `NostrTransportAdapter::subscribe_tasks`).
/// Subscribe calls only queue REQs, so a healthy client finishes in far less.
const SUBSCRIBE_STRAGGLER_WAIT: Duration = Duration::from_secs(2);

/// The most stored events a relay may return for one live REQ before EOSE.
/// strfry (and NIP-01 relays generally) silently clamp a REQ that carries no
/// `limit` to a default page, 500 on strfry, and then send EOSE as if the
/// stored history were exhausted. A replay that delivers this many events
/// before EOSE may therefore have been cut short: its EOSE delegates the
/// rest to the recovery runner instead of counting as coverage.
// Convergence ledger A17: page, admission and deadline bounds are one acquisition policy.
pub const RELAY_REPLAY_PAGE_LIMIT: usize = 500;

// Hold ciphertext, not MLS state, until ordered admission releases it.
// A budget exit withholds admission and coverage rather than losing old keys.
const REPLAY_BUFFER_MAX_ITEMS: usize = 64 * RELAY_REPLAY_PAGE_LIMIT;
const REPLAY_BUFFER_MAX_BYTES: usize = 32 * 1024 * 1024;

/// The most group routes one live REQ carries, as `#h` values of a single
/// filter (#2266). One REQ per route reached a relay's per-connection REQ
/// limit (200 on strfry) at about 200 groups and then refused the rest and
/// recovery's own fetches. Batched, a 1,000-route account sharing one relay
/// and floor holds 21 REQs there; the limit comes back only near 10,000
/// routes, sooner where routes differ in relays or floor. A refused batch
/// leaves every route it carries without that relay, and its routes share
/// each 500-event replay reply; a full one delegates to the recovery runner.
pub const GROUP_BATCH_ROUTES: usize = 50;

/// Extra partial batches allowed per `(endpoints, since)` family so joining
/// routes do not force established batches to be replaced and re-download
/// already-acknowledged history (#5271).
const MAX_SPARE_PARTIAL_BATCHES_PER_FAMILY: usize = 1;

/// Total extra partial batches allowed across all families sharing any one
/// canonical relay before compaction folds smaller partial batches instead of
/// opening another REQ on that relay (#5271).
///
/// Production relays typically cap concurrent live REQs per connection at
/// 20–200 (200 on strfry), while tight budget tests use `SMALL_REQ_LIMIT = 5`
/// (1 inbox + 4 batches). Capping spare partials at 4 per canonical relay keeps
/// overhead negligible (~2% of a 200-REQ cap) and preserves headroom for inbox,
/// full batches, and one-shot recovery fetches while allowing up to 4 distinct
/// endpoint/floor families on a shared relay to absorb a join without replacing
/// their established batches.
const MAX_SPARE_PARTIAL_BATCHES_PER_RELAY: usize = 4;

/// Maximum extra transient add-before-close REQs per canonical relay per sync
/// allowed by multi-victim compaction of settled partial batches (#5271).
///
/// Multi-victim compaction (e.g., folding two settled 26-route partials with a
/// 26-route join into `[50, 28]`) reduces steady-state REQs by 1 while briefly
/// opening 1 extra REQ before the old batches close. Bounding that per-sync
/// transient surge to 3 per canonical relay keeps simultaneous multi-family
/// syncs safely within tight 20-REQ relay limits while preventing unbounded
/// mid-size partial accumulation.
const MAX_MULTI_VICTIM_EXTRA_REQS_PER_RELAY: usize = 3;

/// How long a source may wait for its stored reply before expiry releases
/// its peers without it. Delivery draining does not spend that allowance.
const REPLAY_WAIT_LIMIT: Duration = Duration::from_secs(30);

fn unix_now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Shared wall-clock source for replay and relay-client timestamps.
/// Compiles to a zero-sized system-clock reader outside `test`/`test-support`.
#[derive(Clone, Default)]
pub(crate) struct WallClockSource {
    #[cfg(any(test, feature = "test-support"))]
    clock: Arc<std::sync::RwLock<Option<Arc<dyn cgka_traits::WallClock>>>>,
}

impl WallClockSource {
    pub(crate) fn now_secs(&self) -> u64 {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(secs) = self.override_secs() {
            return secs;
        }
        unix_now_seconds()
    }

    #[cfg(feature = "sdk")]
    pub(crate) fn override_secs(&self) -> Option<u64> {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.clock
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map(|clock| clock.now().0)
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            None
        }
    }

    #[cfg(all(any(test, feature = "test-support"), not(feature = "sdk")))]
    fn override_secs(&self) -> Option<u64> {
        self.clock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|clock| clock.now().0)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn set(&self, clock: Arc<dyn cgka_traits::WallClock>) {
        *self
            .clock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(clock);
    }
}

/// Which account-activation attempt issued a subscription.
///
/// A relay reports end-of-stored-events by subscription id and nothing else
/// (`RelayMessage::EndOfStoredEvents` carries only the id), so the id is the
/// only identity an EOSE can carry back. Without an attempt in it, a report
/// answering a REQ that has already been torn down is indistinguishable from a
/// report answering the REQ that replaced it — and lands on the replacement's
/// freshly reset replay coverage. Stamping the attempt into the id makes the
/// superseded report simply not match.
///
/// [`Self::INITIAL`] marks a subscription that no account activation owns —
/// one-shot reconciliation REQs and post-join maintenance. Activations count
/// from one.
///
/// Deliberately not [`Default`]: a silently zero-valued attempt on an account's
/// routes is the exact shape of the bug this type exists to prevent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubscriptionAttempt(u64);

impl SubscriptionAttempt {
    /// Not scoped to an account activation.
    pub const INITIAL: Self = Self(0);

    /// The attempt an account's next activation issues under.
    ///
    /// Saturating: monotonicity would silently stop at `u64::MAX`. Unreachable
    /// in practice — that is one activation per nanosecond for ~584 years on a
    /// single in-process adapter — and saturating beats wrapping back onto ids
    /// a live attempt may still be using.
    fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    fn to_be_bytes(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }
}

/// One group route a [`NostrSubscription::GroupBatch`] carries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GroupBatchRoute {
    pub group_id: GroupId,
    pub transport_group_id: Vec<u8>,
}

/// Low-level relay subscription request emitted by [`NostrTransportAdapter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NostrSubscription {
    AccountInbox {
        account_id: MemberId,
        endpoints: Vec<TransportEndpoint>,
        since: Option<Timestamp>,
        /// Activation attempt that issued this REQ; see [`SubscriptionAttempt`].
        attempt: SubscriptionAttempt,
    },
    Group {
        account_id: MemberId,
        group_id: GroupId,
        transport_group_id: Vec<u8>,
        endpoints: Vec<TransportEndpoint>,
        since: Option<Timestamp>,
        /// Activation attempt that issued this REQ; see [`SubscriptionAttempt`].
        attempt: SubscriptionAttempt,
    },
    /// The live REQ for up to [`GROUP_BATCH_ROUTES`] group routes that share
    /// endpoints and `since`: one filter whose `#h` values are their routing
    /// ids. Activation packs every group route into batches, and a group
    /// sync that changes the routes repacks the families it touches and
    /// closes the batches it replaced. `batch` numbers the account's batches
    /// within its activation attempt, never reused, so an id names one
    /// batch's REQ for good.
    GroupBatch {
        account_id: MemberId,
        routes: Vec<GroupBatchRoute>,
        endpoints: Vec<TransportEndpoint>,
        since: Option<Timestamp>,
        /// Activation attempt that issued this REQ; see [`SubscriptionAttempt`].
        attempt: SubscriptionAttempt,
        batch: u32,
    },
}

impl NostrSubscription {
    pub fn subscription_id(&self) -> String {
        match self {
            Self::AccountInbox {
                account_id,
                endpoints,
                attempt,
                ..
            } => compact_subscription_id(
                "inbox",
                &[
                    account_id.as_slice(),
                    endpoint_set_digest(endpoints).as_bytes(),
                    &attempt.to_be_bytes(),
                ],
            ),
            Self::Group {
                account_id,
                group_id,
                transport_group_id,
                endpoints,
                attempt,
                ..
            } => {
                let h_tag = hex::encode(transport_group_id);
                compact_subscription_id(
                    "group",
                    &[
                        account_id.as_slice(),
                        group_id.as_slice(),
                        h_tag.as_bytes(),
                        endpoint_set_digest(endpoints).as_bytes(),
                        &attempt.to_be_bytes(),
                    ],
                )
            }
            Self::GroupBatch {
                account_id,
                endpoints,
                attempt,
                batch,
                ..
            } => compact_subscription_id(
                "group-batch",
                &[
                    account_id.as_slice(),
                    endpoint_set_digest(endpoints).as_bytes(),
                    &batch.to_be_bytes(),
                    &attempt.to_be_bytes(),
                ],
            ),
        }
    }

    /// Relay endpoints this subscription was issued to.
    pub fn endpoints(&self) -> &[TransportEndpoint] {
        match self {
            Self::AccountInbox { endpoints, .. }
            | Self::Group { endpoints, .. }
            | Self::GroupBatch { endpoints, .. } => endpoints,
        }
    }

    /// Activation attempt this subscription was issued under. See
    /// [`SubscriptionAttempt`].
    pub fn attempt(&self) -> SubscriptionAttempt {
        match self {
            Self::AccountInbox { attempt, .. }
            | Self::Group { attempt, .. }
            | Self::GroupBatch { attempt, .. } => *attempt,
        }
    }

    /// The plane whose session carries this REQ.
    pub fn plane(&self) -> TransportDeliveryPlane {
        match self {
            Self::AccountInbox { .. } => TransportDeliveryPlane::AccountInbox,
            Self::Group { .. } | Self::GroupBatch { .. } => TransportDeliveryPlane::Group,
        }
    }

    /// Whether this is a live group-route REQ: one route, or a batch of them.
    pub fn is_group_route(&self) -> bool {
        matches!(self, Self::Group { .. } | Self::GroupBatch { .. })
    }

    /// Whether this REQ asks for group `group_id`'s events: its own route
    /// REQ, or a batch carrying one of its routes.
    pub fn carries_group(&self, group_id: &GroupId) -> bool {
        self.group_routes().any(|(own, _)| own == group_id)
    }

    fn group_routes(&self) -> impl Iterator<Item = (&GroupId, &[u8])> {
        let (single, batch): (_, &[GroupBatchRoute]) = match self {
            Self::AccountInbox { .. } => (None, &[]),
            Self::Group {
                group_id,
                transport_group_id,
                ..
            } => (Some((group_id, transport_group_id.as_slice())), &[]),
            Self::GroupBatch { routes, .. } => (None, routes),
        };
        single.into_iter().chain(
            batch
                .iter()
                .map(|route| (&route.group_id, route.transport_group_id.as_slice())),
        )
    }

    /// The routes this REQ's filter selects, or `None` when one of them is
    /// not a 32-byte transport route that recovery keys.
    pub fn delivery_routes(&self) -> Option<Vec<DeliveryRoute>> {
        if matches!(self, Self::AccountInbox { .. }) {
            return Some(vec![DeliveryRoute::Inbox]);
        }
        self.group_routes()
            .map(|(_, route)| route.try_into().ok().map(DeliveryRoute::Group))
            .collect()
    }

    /// Account this subscription belongs to.
    pub fn account_id(&self) -> &MemberId {
        match self {
            Self::AccountInbox { account_id, .. }
            | Self::Group { account_id, .. }
            | Self::GroupBatch { account_id, .. } => account_id,
        }
    }

    fn route_key(&self) -> NostrSubscriptionRouteKey {
        match self {
            Self::AccountInbox {
                account_id,
                endpoints,
                ..
            } => NostrSubscriptionRouteKey::AccountInbox {
                account_id: account_id.clone(),
                endpoints: normalized_endpoints(endpoints),
            },
            Self::Group {
                account_id,
                group_id,
                transport_group_id,
                endpoints,
                ..
            } => NostrSubscriptionRouteKey::Group {
                account_id: account_id.clone(),
                group_id: group_id.clone(),
                transport_group_id: transport_group_id.clone(),
                endpoints: normalized_endpoints(endpoints),
            },
            Self::GroupBatch {
                account_id,
                attempt,
                batch,
                ..
            } => NostrSubscriptionRouteKey::GroupBatch {
                account_id: account_id.clone(),
                attempt: *attempt,
                batch: *batch,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum NostrSubscriptionRouteKey {
    AccountInbox {
        account_id: MemberId,
        endpoints: Vec<TransportEndpoint>,
    },
    Group {
        account_id: MemberId,
        group_id: GroupId,
        transport_group_id: Vec<u8>,
        endpoints: Vec<TransportEndpoint>,
    },
    /// Never live again once closed: batch numbers are not reused within an
    /// attempt, and attempts are not reused at all.
    GroupBatch {
        account_id: MemberId,
        attempt: SubscriptionAttempt,
        batch: u32,
    },
}

/// Snapshot of adapter-local lifecycle counters.
///
/// These counters are diagnostic. They must not feed convergence or branch
/// selection.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NostrAdapterMetrics {
    pub active_accounts: usize,
    pub active_group_subscriptions: usize,
    pub subscriptions_created: usize,
    pub subscriptions_removed: usize,
    /// Gauge: unconfirmed relay teardowns queued until an unsubscribe succeeds
    /// or the route becomes live again. Routing state already reflects the removals.
    #[serde(default)]
    pub unsubscribe_retries_pending: usize,
    pub inbound_events_seen: usize,
    pub inbound_events_delivered: usize,
    pub inbound_events_dropped: usize,
    /// `TransportAdapter` publish calls that entered a relay client. One call
    /// is one attempt however many endpoints it targets. Once every started
    /// call has resolved or been dropped, attempts equal successes + failures
    /// + cancellations.
    pub publish_attempts: usize,
    /// Calls whose accepted-endpoint count met `required_acks.max(1)`.
    pub publish_successes: usize,
    /// Client errors and outcomes below that threshold, including empty
    /// acceptance.
    pub publish_failures: usize,
    /// Started calls whose caller dropped them before the client returned,
    /// such as outstanding endpoints abandoned once a fanout reaches quorum.
    /// These are not relay failures and may still have reached a relay.
    #[serde(default)]
    pub publish_cancellations: usize,
    /// Retained for snapshot schema stability after the legacy
    /// `reconcile_subscription` stack was retired (#2897 / #3789); remains
    /// zero under the unified recovery runner (#2660).
    #[serde(default)]
    pub reconciliation_attempts: usize,
    /// Retained for snapshot schema stability after `#3789`; remains zero.
    #[serde(default)]
    pub reconciliation_relays_succeeded: usize,
    /// Retained for snapshot schema stability after `#3789`; remains zero.
    #[serde(default)]
    pub reconciliation_relays_failed: usize,
    /// Retained for snapshot schema stability after `#3789`; remains zero.
    #[serde(default)]
    pub reconciliation_remote_items: usize,
    /// Retained for snapshot schema stability after `#3789`; remains zero.
    #[serde(default)]
    pub reconciliation_received_items: usize,
    /// Retained for snapshot schema stability after `#3789`; remains zero.
    #[serde(default)]
    pub reconciliation_order_unproven_passes: usize,
    /// Account activations whose every REQ reached every relay.
    #[serde(default)]
    pub activations_full: usize,
    /// Account activations that succeeded while some relay owed or refused a
    /// REQ ([`NostrSubscribeReport::is_degraded`]).
    #[serde(default)]
    pub activations_degraded: usize,
    /// Account activations that failed and rolled back.
    #[serde(default)]
    pub activations_failed: usize,
    /// Group syncs that issued REQs, each of which reached every relay.
    #[serde(default)]
    pub group_syncs_full: usize,
    /// Group syncs that issued REQs and succeeded while some relay owed or
    /// refused one.
    #[serde(default)]
    pub group_syncs_degraded: usize,
    /// Group syncs whose REQs failed, leaving the committed routes in place.
    #[serde(default)]
    pub group_syncs_failed: usize,
    /// Read-back REQs sent for a pending commit, one per relay asked
    /// (mdk#2332).
    #[serde(default)]
    pub read_back_requests: usize,
    /// Relays that returned the exact event to a read-back.
    #[serde(default)]
    pub read_back_found: usize,
}

/// Successful/failed endpoint-level result from a relay client publish.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NostrPublishOutcome {
    pub message_id: Option<MessageId>,
    pub accepted: Vec<TransportEndpointReceipt>,
    pub failed: Vec<TransportEndpointFailure>,
}

impl NostrPublishOutcome {
    pub fn accepted(endpoints: impl IntoIterator<Item = TransportEndpoint>) -> Self {
        Self {
            message_id: None,
            accepted: endpoints
                .into_iter()
                .map(|endpoint| TransportEndpointReceipt {
                    endpoint,
                    accepted_at: None,
                    ack_kind: None,
                })
                .collect(),
            failed: Vec::new(),
        }
    }
}

/// One event in an ordered relay publish batch.
///
/// Batch-capable relay clients may retain and connect the union of these
/// endpoints for the duration of [`NostrRelayClient::publish_events`]. Results
/// remain ordered one-for-one with requests so callers can preserve per-event
/// partial-success reporting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NostrEventPublishRequest {
    pub endpoints: Vec<TransportEndpoint>,
    pub event: NostrTransportEvent,
    pub required_acks: usize,
}

/// Ordered outcomes and per-request completion latencies for one publish
/// batch. Durations are local monotonic values measured from the start of the
/// shared batch, so callers can compare fixed publication phases without
/// adding relay-, account-, event-, or caller-defined labels.
#[derive(Debug)]
pub struct NostrPublishBatch {
    pub outcomes: Vec<Result<NostrPublishOutcome, TransportAdapterError>>,
    pub request_durations: Vec<Duration>,
}

/// Relay event as observed by the Nostr relay client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NostrRelayEvent {
    pub endpoint: TransportEndpoint,
    pub subscription_id: Option<String>,
    pub event: NostrTransportEvent,
}

/// Readiness of the current replies, including clamped input delegated to the
/// recovery owner. These facts never certify the complete original query.
#[doc(hidden)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountSubscriptionInput {
    /// Every issued endpoint's current reply ended and passed native placement.
    pub complete: bool,
    /// Every endpoint answered or was refused; waiting brings no more input.
    /// For a whole account, a reply that lost part of its history counts too:
    /// the recovery runner owes that window. For one group it does not.
    pub settled: bool,
    /// At least one current reply ended and passed native placement.
    pub any: bool,
}

/// End-of-stored-events progress across one account's live inbox and batch REQs,
/// from [`NostrTransportAdapter::account_subscription_eose`].
///
/// The logical-subscription counts preserve the coarse progress used for
/// diagnostics. Completion is deliberately stricter: every endpoint-scoped
/// subscription attempt in the activation snapshot must finish stored history
/// and pass current admission and router placement. A fast,
/// empty relay is not evidence that another relay holding missing history has
/// served it, and an unavailable relay leaves recovery incomplete and
/// retryable rather than converting availability pressure into success.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountSubscriptionEose {
    /// The account's live subscriptions in the snapshot: its inbox plus one
    /// per group batch. Temporary post-join maintenance subscriptions are not
    /// among them — they are installed and removed on their own gate.
    pub subscriptions: usize,
    /// Of those, how many have at least one relay with admitted and placed
    /// stored history.
    pub with_eose: usize,
    /// Endpoint-scoped attempts across the activation snapshot. A two-relay
    /// inbox and two-relay group subscription contribute four attempts.
    pub relay_subscription_attempts: usize,
    /// Endpoint-scoped attempts whose stored history ended and passed current
    /// admission and placement, not merely raw wire EOSE receipt.
    pub relay_subscription_attempts_with_eose: usize,
    /// Endpoint-scoped attempts a relay ended with a dropped refusal before
    /// reporting EOSE (see [`SubscriptionRefusalDisposition::Dropped`]). They
    /// will never report EOSE. A pending refusal is not counted: the relay
    /// client re-sends that REQ, so it still awaits EOSE.
    pub relay_subscription_attempts_refused: usize,
    /// Subscriptions whose every relay ended them with a dropped refusal
    /// before reporting EOSE: no relay is serving them at all. An inbox here
    /// means the account receives no invitations.
    pub subscriptions_refused: usize,
}

impl AccountSubscriptionEose {
    /// Whether every issued endpoint's stored history is admitted and placed.
    ///
    /// An account holding no subscriptions is not complete: nothing was
    /// subscribed, so nothing can have served its stored history.
    pub fn complete(&self) -> bool {
        self.subscriptions > 0
            && self.with_eose == self.subscriptions
            && self.relay_subscription_attempts > 0
            && self.relay_subscription_attempts_with_eose == self.relay_subscription_attempts
    }

    /// Whether every endpoint-scoped attempt has answered, with EOSE or with a
    /// dropped refusal, so waiting longer brings no more stored history.
    ///
    /// Weaker than [`Self::complete`] on purpose: a refusal is not evidence
    /// that the refused relay's history was served. Use this only to stop
    /// waiting; never gate live cursor promotion or activation reuse on it.
    pub fn settled(&self) -> bool {
        self.relay_subscription_attempts > 0
            && self.relay_subscription_attempts_with_eose + self.relay_subscription_attempts_refused
                == self.relay_subscription_attempts
    }

    /// Whether any relay reported end-of-stored-events at all. `false` after a
    /// wait is the shape of an account whose relays accepted the subscription
    /// registration but never served it.
    pub fn any(&self) -> bool {
        self.relay_subscription_attempts_with_eose > 0
    }
}

/// Ciphertext admission is distinct from every relay's EOSE certificate.
pub struct ReplayAdmissionStatus<'a> {
    /// Ciphertext is still staged or being released to the delivery queue.
    pub pending: bool,
    /// Set by the relay plane while its spill placement is protected.
    pub spill_pending: bool,
    /// Discarded replay must enter the consumer's loss fence before a save.
    pub loss: Option<NostrNotificationLossFloor>,
    account_id: &'a MemberId,
    _guard: tokio::sync::RwLockReadGuard<'a, AdapterState>,
}

/// Why an ordered SDK source starts a new replay generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayRestart {
    /// The relay is about to restore its existing subscriptions.
    Connection,
    /// The receiver lost input; restored history needs an owned refetch.
    ReceiverLoss,
}

#[derive(Default)]
struct ReplayLosses {
    pending: std::sync::Mutex<HashMap<MemberId, NostrNotificationLossFloor>>,
    changed: Notify,
}

impl ReplayLosses {
    fn record(&self, account: &MemberId, since: u64) {
        let floor = if since == 0 {
            NostrNotificationLossFloor::Unbounded
        } else {
            NostrNotificationLossFloor::Since(since)
        };
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending
            .entry(account.clone())
            .and_modify(|old| {
                *old = match (*old, floor) {
                    (
                        NostrNotificationLossFloor::Since(a),
                        NostrNotificationLossFloor::Since(b),
                    ) => NostrNotificationLossFloor::Since(a.min(b)),
                    _ => NostrNotificationLossFloor::Unbounded,
                };
            })
            .or_insert(floor);
        self.changed.notify_one();
    }
}

/// Which of an account's live subscriptions a relay refused.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionRouteKind {
    /// The account inbox (gift-wrapped Welcomes).
    Inbox,
    /// A group route, current or retained.
    Group,
    /// A post-join or recovery maintenance subscription.
    Maintenance,
}

impl SubscriptionRouteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Group => "group",
            Self::Maintenance => "maintenance",
        }
    }
}

/// What the relay client does with a REQ that a relay closed.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionRefusalDisposition {
    /// The client keeps the REQ and sends it again after authenticating or
    /// reconnecting, as `nostr-sdk` does for `auth-required:` with an
    /// authenticator and for `rate-limited:`.
    Pending,
    /// The client dropped the REQ. Reconnecting does not restore it.
    Dropped,
}

impl SubscriptionRefusalDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Dropped => "dropped",
        }
    }
}

/// A relay's `CLOSED` for a live subscription, classified by the relay
/// client. The relay's reason text is discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SubscriptionRefusal {
    /// The reason's machine-readable prefix, or `None` when it had no prefix
    /// or an unknown one.
    pub category: Option<TransportEndpointRejectionCategory>,
    pub disposition: SubscriptionRefusalDisposition,
}

/// Distinct refusals [`NostrTransportAdapter::take_subscription_refusals`]
/// holds per account between drains. Repeats of one refusal coalesce into one
/// entry, so this bounds distinct relay/route/category combinations, not
/// closes.
pub const SUBSCRIPTION_REFUSAL_REPORT_LIMIT: usize = 32;

/// Repeated refusals of one route kind on one relay, for the forensic audit.
///
/// Carries the relay endpoint, which the consented audit channel records the
/// same way it records subscription and publish relays. Never log it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionRefusalReport {
    pub route_kind: SubscriptionRouteKind,
    pub endpoint: TransportEndpoint,
    pub category: Option<TransportEndpointRejectionCategory>,
    pub disposition: SubscriptionRefusalDisposition,
    /// How many times the relay sent this refusal since the last drain.
    pub count: u64,
}

/// One drain of an account's subscription refusals, from
/// [`NostrTransportAdapter::take_subscription_refusals`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionRefusalReports {
    /// Distinct refusals in arrival order.
    pub reports: Vec<SubscriptionRefusalReport>,
    /// Refusals shed because [`SUBSCRIPTION_REFUSAL_REPORT_LIMIT`] distinct
    /// entries were already held.
    pub dropped: u64,
}

/// Relays that could not take one subscription's REQ when it was issued.
///
/// Aggregate counts only, for degraded-activation telemetry (#1951). A
/// subscription is still live when this is degraded: an owed relay gets the
/// REQ on its next connection, and every other relay took it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NostrSubscribeReport {
    /// Relays that refused the REQ because they were unreachable. The relay
    /// client re-sends it, with the same id and filter, on each one's next
    /// connection.
    pub owed_relays: usize,
    /// Connected relays that refused the REQ while another relay took it.
    pub refused_relays: usize,
}

impl NostrSubscribeReport {
    /// Whether any relay did not take the REQ when it was issued.
    pub fn is_degraded(&self) -> bool {
        self.owed_relays > 0 || self.refused_relays > 0
    }

    fn add(&mut self, other: Self) {
        self.owed_relays += other.owed_relays;
        self.refused_relays += other.refused_relays;
    }
}

/// A notification, or a gap: the receiver skipped `skipped` of them.
#[cfg(feature = "sdk")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotificationUpdate<T> {
    Notification(T),
    Lagged { skipped: u64 },
}

/// `stream`, reporting the notifications its receiver skips.
#[cfg(feature = "sdk")]
pub fn with_gaps<T>(
    stream: nostr_sdk::prelude::NotificationStream<T>,
) -> impl futures::Stream<Item = NotificationUpdate<T>> + Send + Unpin
where
    T: Clone + Send + Unpin + 'static,
{
    use futures::StreamExt;
    stream.with_gaps().map(|item| match item {
        Ok(notification) => NotificationUpdate::Notification(notification),
        Err(gap) => NotificationUpdate::Lagged {
            skipped: gap.skipped,
        },
    })
}

/// One receiver of a relay client's [`NostrSdkNotification`]s.
#[cfg(feature = "sdk")]
pub type NostrSdkNotificationStream =
    std::pin::Pin<Box<dyn futures::Stream<Item = NotificationUpdate<NostrSdkNotification>> + Send>>;

/// The messages an injected [`NostrRelayClient`]'s relays send it: EVENT,
/// EOSE and `CLOSED` frames with their connection boundaries, which a relay
/// plane dispatches through [`dispatch_sdk_replay`] as it does the SDK pool's.
///
/// That dispatch trusts its payloads as the SDK pool's: a source yields only
/// events whose signatures it verified, and each relay's frames in the order
/// that relay sent them.
#[cfg(feature = "sdk")]
pub trait NostrRelayNotificationSource: Send + Sync {
    /// A new receiver of every notification from now on. A relay plane asks
    /// again for a consumer that replaces a failed one, so a receiver ends
    /// only when the client is gone or yields `Shutdown`: an ended stream is
    /// the consumer's unexpected exit.
    fn notifications(&self) -> NostrSdkNotificationStream;
}

/// One session of a relay client: whose traffic it carries, and on which plane.
/// An account context reads its inbox and its groups over two sessions, whose
/// connections to one relay open, drop and reconnect apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelaySession<'a> {
    /// `None` when it carries every account's.
    pub account: Option<&'a MemberId>,
    /// `None` when it carries every plane's.
    pub plane: Option<TransportDeliveryPlane>,
}

impl<'a> From<Option<&'a MemberId>> for RelaySession<'a> {
    fn from(account: Option<&'a MemberId>) -> Self {
        Self {
            account,
            plane: None,
        }
    }
}

impl RelaySession<'_> {
    fn carries(&self, plane: TransportDeliveryPlane) -> bool {
        self.plane.is_none_or(|own| own == plane)
    }

    /// The planes of this adapter's REQs that it carries.
    fn planes(self) -> impl Iterator<Item = TransportDeliveryPlane> {
        [
            TransportDeliveryPlane::AccountInbox,
            TransportDeliveryPlane::Group,
        ]
        .into_iter()
        .filter(move |plane| self.carries(*plane))
    }

    fn watermark_key(&self, relay: RelayIndex) -> ReplayWatermarkKey {
        (self.account.cloned(), self.plane, relay)
    }
}

/// A session's account and plane, and the relay.
type ReplayWatermarkKey = (Option<MemberId>, Option<TransportDeliveryPlane>, RelayIndex);

/// Boundary between this adapter and the actual Nostr relay implementation.
///
/// Any new method with a default implementation that `NostrSdkRelayClient`
/// overrides must also be forwarded by `ManagedSdkPublishClient` in
/// `transport-nostr`.
#[async_trait]
pub trait NostrRelayClient: Send + Sync {
    /// Where the messages this client's relays send come from, for a relay
    /// plane built on this client to dispatch. None for a client whose relay
    /// messages reach the adapter another way: the plane reads the SDK
    /// client's own notifications.
    #[cfg(feature = "sdk")]
    fn relay_notification_source(&self) -> Option<Arc<dyn NostrRelayNotificationSource>> {
        None
    }

    /// The connection `account`'s `plane` REQs to `endpoint` are open on now, read
    /// from the client's own state, not its notifications: none when the
    /// relay is not connected, the account has no context here, or the client
    /// has shut down. A live count's provisional tail stands only while this
    /// names the connection its serial started on, so an implementation must
    /// err toward none, and never name a connection that is not open now.
    fn relay_connection(
        &self,
        _account: &MemberId,
        _endpoint: &TransportEndpoint,
        _plane: TransportDeliveryPlane,
    ) -> Option<RelayConnection> {
        None
    }

    /// Whether `endpoint` sent no EVENT frame at all, valid or not, for the
    /// REQ `subscription_id` before that REQ's EOSE, as read off the wire of
    /// `account`'s pool. Asked once for each EOSE the client dispatches, in
    /// the order it dispatches them, and each answer is about that EOSE alone:
    /// by the time it is dispatched the id may have gone out again and been
    /// answered anew. A live count that delivered nothing proves its window
    /// only on this answer, so an implementation must err toward false: when
    /// it cannot read the wire, cannot tell the REQ from another with its id,
    /// cannot tie the ask to one EOSE it read, or has no context for the
    /// account.
    async fn reply_sent_nothing(
        &self,
        _account: Option<&MemberId>,
        _endpoint: &TransportEndpoint,
        _subscription_id: &str,
    ) -> bool {
        false
    }

    async fn subscribe(&self, subscription: NostrSubscription)
    -> Result<(), TransportAdapterError>;

    /// `subscribe`, reporting the relays that did not take the REQ yet.
    ///
    /// An unreachable relay must not fail the subscription: the client keeps
    /// that relay's REQ owed and sends it on reconnect, under the same
    /// tracking `unsubscribe` and `unsubscribe_account` close. Fail only when
    /// no relay took the REQ or owes it. Clients without that distinction
    /// report every successful subscribe as full.
    async fn subscribe_reporting(
        &self,
        subscription: NostrSubscription,
    ) -> Result<NostrSubscribeReport, TransportAdapterError> {
        self.subscribe(subscription)
            .await
            .map(|()| NostrSubscribeReport::default())
    }

    async fn unsubscribe(
        &self,
        subscription: NostrSubscription,
    ) -> Result<(), TransportAdapterError>;

    /// Tear down every subscription this client holds for an account.
    ///
    /// `replacements` are the exact subscriptions the caller will issue next.
    /// Track their planned socket ownership before closing the old REQs so
    /// replacement activation preserves sockets still needed by the account.
    /// An empty slice requests final teardown without retaining socket ownership.
    /// This does not issue the replacement REQs; the caller subscribes afterward.
    ///
    /// Must return `Ok` when the account has no existing subscriptions, while
    /// still allowing nonempty `replacements` to register planned ownership.
    /// With empty replacements, teardown of an unknown account is a no-op.
    /// `activate_account` calls this unconditionally, including before the first
    /// activation, and propagates errors, so rejecting an unknown account would
    /// make every first activation fail.
    async fn unsubscribe_account(
        &self,
        account_id: &MemberId,
        replacements: &[NostrSubscription],
    ) -> Result<(), TransportAdapterError>;

    async fn publish_event(
        &self,
        endpoints: &[TransportEndpoint],
        event: &NostrTransportEvent,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError>;
    /// Open, or reuse, the connection [`Self::publish_event`] would send to
    /// `endpoint` on, and send nothing (mdk#2332). A relay that cannot be
    /// reached fails as a publish does before sending: a retryable failure
    /// that proves nothing was sent
    /// ([`TransportEndpointFailure::proves_nothing_sent`]). The default
    /// reports a connection: a client that cannot tell must not hold
    /// publishes back as unreachable.
    async fn connect_for_publish(
        &self,
        _endpoint: &TransportEndpoint,
    ) -> Result<(), TransportEndpointFailure> {
        Ok(())
    }

    /// Publish using the immutable authentication context selected by the
    /// operation's account identity. An implementation without account
    /// contexts must reject this call explicitly; it must never infer the
    /// context from the event's author (kind-445 authors are ephemeral).
    async fn publish_event_for_account(
        &self,
        _account_id: &MemberId,
        _endpoints: &[TransportEndpoint],
        _event: &NostrTransportEvent,
        _required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        Err(TransportAdapterError::Publish(
            "account-scoped publication unsupported".to_owned(),
        ))
    }

    /// Ordered account-scoped batch; the default remains fail-closed for
    /// clients that do not implement the account-aware single-event method.
    async fn publish_events_for_account(
        &self,
        account_id: &MemberId,
        requests: &[NostrEventPublishRequest],
    ) -> Vec<Result<NostrPublishOutcome, TransportAdapterError>> {
        let mut outcomes = Vec::with_capacity(requests.len());
        for request in requests {
            outcomes.push(
                self.publish_event_for_account(
                    account_id,
                    &request.endpoints,
                    &request.event,
                    request.required_acks,
                )
                .await,
            );
        }
        outcomes
    }

    async fn publish_events_for_account_with_timings(
        &self,
        account_id: &MemberId,
        requests: &[NostrEventPublishRequest],
    ) -> NostrPublishBatch {
        let started_at = Instant::now();
        let outcomes = self.publish_events_for_account(account_id, requests).await;
        let elapsed = started_at.elapsed();
        NostrPublishBatch {
            request_durations: vec![elapsed; outcomes.len()],
            outcomes,
        }
    }

    /// Publish an ordered batch through one client lifecycle.
    ///
    /// The default preserves compatibility for injected relay clients. Socket
    /// implementations should override this when they can safely retain scoped
    /// write-only connections across the batch.
    async fn publish_events(
        &self,
        requests: &[NostrEventPublishRequest],
    ) -> Vec<Result<NostrPublishOutcome, TransportAdapterError>> {
        let mut outcomes = Vec::with_capacity(requests.len());
        for request in requests {
            outcomes.push(
                self.publish_event(&request.endpoints, &request.event, request.required_acks)
                    .await,
            );
        }
        outcomes
    }

    /// Publish an ordered batch and expose bounded per-request completion
    /// timings. Injected clients inherit a conservative whole-batch duration;
    /// socket implementations may override this with precise request timings.
    async fn publish_events_with_timings(
        &self,
        requests: &[NostrEventPublishRequest],
    ) -> NostrPublishBatch {
        let started_at = Instant::now();
        let outcomes = self.publish_events(requests).await;
        let elapsed = started_at.elapsed();
        NostrPublishBatch {
            request_durations: vec![elapsed; outcomes.len()],
            outcomes,
        }
    }
}

/// Wait, bounded by [`SUBSCRIBE_STRAGGLER_WAIT`], for every subscribe task
/// holding the current barrier (see `NostrTransportAdapter::subscribe_tasks`).
/// On timeout, retire that barrier so stragglers fence themselves, rather than
/// letting a hung relay client wedge the adapter.
async fn settle_subscribe_tasks(barriers: &std::sync::Mutex<Arc<RwLock<()>>>) {
    let in_flight = barriers
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if tokio::time::timeout(SUBSCRIBE_STRAGGLER_WAIT, in_flight.write())
        .await
        .is_err()
    {
        *barriers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(RwLock::new(()));
        tracing::warn!(
            target: "transport_nostr_adapter::adapter",
            method = "settle_subscribe_tasks",
            "abandoned relay subscribe tasks still running after the straggler wait"
        );
    }
}

/// Close the REQs a failed or cancelled group sync installed, once its
/// subscribe tasks have settled. Only ids the committed routes no longer want
/// are closed: a group sync reuses its activation's ids, so an id that is
/// still live belongs to a route that needs that REQ. A failed close is queued
/// for the next group sync's drain.
async fn close_abandoned_sync_batch(
    relay_client: &Arc<dyn NostrRelayClient>,
    state: &RwLock<AdapterState>,
    barriers: &std::sync::Mutex<Arc<RwLock<()>>>,
    batch: Vec<NostrSubscription>,
) {
    settle_subscribe_tasks(barriers).await;
    let abandoned = {
        let state = state.read().await;
        batch
            .into_iter()
            .filter(|subscription| {
                state
                    .live_subscription_route(&subscription.subscription_id())
                    .is_none()
            })
            .collect::<Vec<_>>()
    };
    let mut failed = Vec::new();
    for subscription in abandoned {
        if relay_client
            .unsubscribe(subscription.clone())
            .await
            .is_err()
        {
            failed.push(subscription);
        }
    }
    if !failed.is_empty() {
        state.write().await.queue_pending_unsubscribes(failed);
    }
}

/// A `JoinSet` that detaches its tasks when dropped instead of aborting them.
/// See `NostrTransportAdapter::subscribe_tasks` for why subscribe tasks must
/// run to completion.
struct DetachOnDrop<T: 'static>(JoinSet<T>);

impl<T: 'static> Drop for DetachOnDrop<T> {
    fn drop(&mut self) {
        self.0.detach_all();
    }
}

/// Nostr implementation of the shared transport adapter boundary.
#[derive(Clone)]
pub struct NostrTransportAdapter {
    relay_client: Arc<dyn NostrRelayClient>,
    state: Arc<RwLock<AdapterState>>,
    replay_losses: Arc<ReplayLosses>,
    wall_clock: WallClockSource,
    delivery_tx: mpsc::Sender<TransportDelivery>,
    delivery_rx: Arc<Mutex<mpsc::Receiver<TransportDelivery>>>,
    /// Serializes the subscription-lifecycle operations (activate / deactivate /
    /// group sync) so their relay-side subscribe/unsubscribe network calls —
    /// which run OUTSIDE the `state` `RwLock` — cannot interleave. Without it a
    /// concurrent sync could re-add a group (minting the same deterministic
    /// subscription id) in the window between another sync's live-route filter
    /// and its stale `unsubscribe`, tearing the fresh subscription back down.
    /// The `RwLock` still guards the fast delivery/routing path independently.
    subscription_lock: Arc<Mutex<()>>,
    /// Held shared by every relay subscribe task `subscribe_all` spawns, for
    /// the task's whole life. A caller dropped mid-activation detaches those
    /// tasks rather than aborting them: an abort lands only at the task's next
    /// await, so a task already running could still register its REQ after the
    /// next activation's `unsubscribe_account` swept the account, leaving a live
    /// REQ nothing tracks. `lock_subscriptions` takes the current lock
    /// exclusively, so every lifecycle operation starts only after the
    /// stragglers have registered and can be swept. A straggler still running
    /// after [`SUBSCRIBE_STRAGGLER_WAIT`] is abandoned to a retired lock, so a
    /// relay client whose subscribe never returns cannot wedge the adapter.
    subscribe_tasks: Arc<std::sync::Mutex<Arc<RwLock<()>>>>,
    /// Handle of the active or most recently cancelled
    /// [`Self::sync_account_groups_scoped`] rollback guard, serialized by
    /// [`Self::subscription_lock`]. Joined on normal sync return and reaped in
    /// [`Self::lock_subscriptions`] after a cancelled sync releases the lock;
    /// never aborted on drop so an in-flight rollback still closes abandoned
    /// REQs on a retained relay client.
    sync_rollback_task: Arc<std::sync::Mutex<Option<JoinHandle<()>>>>,
    /// Local monotonic origin for delivery telemetry. Never `created_at`.
    monotonic_start: std::time::Instant,
    /// Shared by [`Clone`] and by every account adapter on this relay plane.
    publish_accounting: Arc<publish_accounting::PublishAccounting>,
    /// Refusals of each account's live subscriptions awaiting the next
    /// forensic drain. A plain mutex, never held across an await, so the
    /// account worker drains it from a synchronous seam. Bounded per account
    /// by [`SUBSCRIPTION_REFUSAL_REPORT_LIMIT`].
    subscription_refusals: Arc<std::sync::Mutex<HashMap<MemberId, PendingSubscriptionRefusals>>>,
    #[cfg(all(test, feature = "sdk"))]
    sdk_dto_builds: Arc<std::sync::atomic::AtomicUsize>,
}

impl NostrTransportAdapter {
    pub fn new(relay_client: Arc<dyn NostrRelayClient>) -> Self {
        let (delivery_tx, delivery_rx) = mpsc::channel(DELIVERY_BUFFER);
        let wall_clock = WallClockSource::default();
        let state = AdapterState {
            relay_client: Some(relay_client.clone()),
            wall_clock: wall_clock.clone(),
            ..AdapterState::default()
        };
        let replay_losses = state.replay_losses.clone();
        Self {
            relay_client,
            state: Arc::new(RwLock::new(state)),
            replay_losses,
            wall_clock,
            delivery_tx,
            delivery_rx: Arc::new(Mutex::new(delivery_rx)),
            subscription_lock: Arc::new(Mutex::new(())),
            subscribe_tasks: Arc::new(std::sync::Mutex::new(Arc::new(RwLock::new(())))),
            sync_rollback_task: Arc::new(std::sync::Mutex::new(None)),
            monotonic_start: std::time::Instant::now(),
            publish_accounting: publish_accounting::PublishAccounting::new(),
            subscription_refusals: Arc::default(),
            #[cfg(all(test, feature = "sdk"))]
            sdk_dto_builds: Arc::default(),
        }
    }

    pub async fn metrics(&self) -> NostrAdapterMetrics {
        tracing::trace!(
            target: "transport_nostr_adapter::adapter",
            method = "metrics",
            "snapshotting adapter metrics"
        );
        let mut metrics = {
            let state = self.state.read().await;
            let mut metrics = state.metrics.clone();
            metrics.active_accounts = state.accounts.len();
            metrics.active_group_subscriptions = state
                .accounts
                .values()
                .map(|account| account.groups.len())
                .sum();
            metrics.unsubscribe_retries_pending = state.pending_unsubscribes.len();
            metrics
        };
        let publish = self.publish_accounting.snapshot();
        metrics.publish_attempts = publish.attempts;
        metrics.publish_successes = publish.successes;
        metrics.publish_failures = publish.failures;
        metrics.publish_cancellations = publish.cancellations;
        metrics
    }

    /// Execute one already-validated logical publication and record it on this
    /// adapter's shared counters, including any endpoint or authentication retries.
    ///
    /// Callers keep account, endpoint-safety, and envelope checks. This method
    /// does not revalidate, build a request, or fan out locally. Success
    /// follows [`cgka_traits::TransportPublishReport::met_required_acks`]:
    /// `accepted >= required_acks.max(1)`. Any other `Ok` outcome and any
    /// `Err` count as one failure. Dropping this future after it has started
    /// counts as one cancellation; dropping it before it is polled counts
    /// nothing. The publication's outcome or error is returned unchanged.
    pub async fn publish_event_with_client(
        &self,
        publication: impl Future<Output = Result<NostrPublishOutcome, TransportAdapterError>>,
        required_acks: usize,
    ) -> Result<NostrPublishOutcome, TransportAdapterError> {
        let mut attempt = self.publish_accounting.begin();
        let outcome = publication.await;
        match &outcome {
            Ok(result)
                if publish_accounting::outcome_met_required_acks(
                    result.accepted.len(),
                    required_acks,
                ) =>
            {
                attempt.succeed();
                tracing::debug!(
                    target: "transport_nostr_adapter::adapter",
                    method = "publish_event_with_client",
                    accepted_count = result.accepted.len(),
                    failed_count = result.failed.len(),
                    "transport publish completed"
                );
            }
            Ok(result) => {
                attempt.fail();
                tracing::debug!(
                    target: "transport_nostr_adapter::adapter",
                    method = "publish_event_with_client",
                    accepted_count = result.accepted.len(),
                    failed_count = result.failed.len(),
                    "transport publish fell below the acceptance threshold"
                );
            }
            Err(_) => {
                attempt.fail();
                tracing::warn!(
                    target: "transport_nostr_adapter::adapter",
                    method = "publish_event_with_client",
                    "transport publish failed"
                );
            }
        }
        outcome
    }

    /// Record one read-back: the REQs it sent and the relays that returned
    /// the exact event (mdk#2332). Diagnostic only, like every counter here.
    pub async fn record_read_back(&self, requests: usize, found: usize) {
        let mut state = self.state.write().await;
        state.metrics.read_back_requests += requests;
        state.metrics.read_back_found += found;
    }

    /// Take the subscription-lifecycle lock (see `subscription_lock`), then
    /// wait for any subscribe task a dropped caller left running (see
    /// `subscribe_tasks`). No new task can start meanwhile: only holders of this
    /// lock spawn them.
    async fn lock_subscriptions(&self) -> OwnedMutexGuard<()> {
        let guard = self.subscription_lock.clone().lock_owned().await;
        self.reap_sync_rollback().await;
        settle_subscribe_tasks(&self.subscribe_tasks).await;
        guard
    }

    fn take_sync_rollback_task(&self) -> Option<JoinHandle<()>> {
        self.sync_rollback_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    async fn reap_sync_rollback(&self) {
        if let Some(handle) = self.take_sync_rollback_task() {
            let _ = handle.await;
        }
    }

    async fn finish_sync_rollback(&self, staging_complete: oneshot::Sender<()>) {
        // Take the handle while `_subscription_guard` is still held by the
        // rollback task so no later lifecycle operation can replace it before
        // we signal completion.
        let handle = self.take_sync_rollback_task();
        let _ = staging_complete.send(());
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }

    fn current_subscribe_tasks(&self) -> Arc<RwLock<()>> {
        self.subscribe_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    async fn subscribe_all(
        &self,
        caller: &'static str,
        subscriptions: &[NostrSubscription],
    ) -> Result<NostrSubscribeReport, TransportAdapterError> {
        let mut report = NostrSubscribeReport::default();
        for issued in self.subscribe_each(caller, subscriptions).await {
            report.add(issued?);
        }
        Ok(report)
    }

    /// Issue every subscription concurrently and return each one's outcome,
    /// in `subscriptions` order, once all of them have settled.
    async fn subscribe_each(
        &self,
        caller: &'static str,
        subscriptions: &[NostrSubscription],
    ) -> Vec<Result<NostrSubscribeReport, TransportAdapterError>> {
        let mut tasks = DetachOnDrop(JoinSet::new());
        for (sub_index, subscription) in subscriptions.iter().cloned().enumerate() {
            let relay_client = self.relay_client.clone();
            let state = self.state.clone();
            let lifecycle = self.subscription_lock.clone();
            let barriers = self.subscribe_tasks.clone();
            let barrier = self.current_subscribe_tasks();
            let in_flight = barrier.clone().read_owned().await;
            tasks.0.spawn(async move {
                let result = relay_client.subscribe_reporting(subscription.clone()).await;
                // A lifecycle operation that gave up waiting for this task
                // retired its barrier and may already have swept the account,
                // so a REQ registered now could be live with nothing tracking
                // it. Close it, unless the current routes want that id: a
                // group sync reuses its activation's ids, and then this REQ is
                // the one the live route needs.
                let retired = !Arc::ptr_eq(
                    &barrier,
                    &barriers
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()),
                );
                // Release the barrier before taking the lifecycle lock: its
                // holder may be waiting on the current barrier. A retired task
                // never has a caller waiting on it, because only the lock's
                // holder retires barriers.
                drop(in_flight);
                if retired && result.is_ok() {
                    // Check and close under the lifecycle lock, so neither can
                    // interleave with an activation that has swept but not yet
                    // installed its routes, or with a retry re-registering the
                    // same id. A failed close is queued for the next drain.
                    let _lifecycle = lifecycle.lock().await;
                    let wanted = state
                        .read()
                        .await
                        .live_subscription_route(&subscription.subscription_id())
                        .is_some();
                    if !wanted
                        && relay_client
                            .unsubscribe(subscription.clone())
                            .await
                            .is_err()
                    {
                        state
                            .write()
                            .await
                            .queue_pending_unsubscribes(vec![subscription]);
                    }
                }
                (sub_index, result)
            });
        }
        let tasks = &mut tasks.0;

        // Let every sibling finish after a failure instead of aborting it. An
        // aborted task can stop between handing its REQ to the relay client and
        // returning, and the caller's rollback `unsubscribe_account` would then
        // race that REQ. Subscribe calls queue REQs without waiting for relay
        // replies, so draining the rest is short.
        let mut outcomes = subscriptions.iter().map(|_| None).collect::<Vec<_>>();
        let mut task_failure = None;
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok((sub_index, issued)) => {
                    if issued.is_err() {
                        tracing::warn!(
                            target: "transport_nostr_adapter::adapter",
                            method = caller,
                            sub_index,
                            issued_count = subscriptions.len(),
                            "transport subscription failed"
                        );
                    }
                    outcomes[sub_index] = Some(issued);
                }
                Err(err) => {
                    task_failure.get_or_insert_with(|| format!("subscription task failed: {err}"));
                }
            }
        }

        // A task that panicked returned no index; every subscription without
        // an outcome is one of those.
        outcomes
            .into_iter()
            .map(|outcome| {
                outcome.unwrap_or_else(|| {
                    Err(TransportAdapterError::Subscription(
                        task_failure
                            .clone()
                            .unwrap_or_else(|| "subscription task failed".to_owned()),
                    ))
                })
            })
            .collect()
    }

    /// Drain relay unsubscribes queued in `pending_unsubscribes`. A local
    /// snapshot is iterated once; the authoritative queue is updated only on
    /// confirmed relay teardown so cancellation cannot lose unresolved
    /// cleanups. When `only_ids` is `Some`, only matching entries in
    /// `pending_unsubscribes` are drained and unrelated pending or scoped
    /// unsubscribes remain queued for a later full sync.
    async fn drain_pending_unsubscribes(
        &self,
        only_ids: Option<&HashSet<String>>,
    ) -> (usize, usize) {
        let drain_snapshot = {
            let mut state = self.state.write().await;
            state.prune_live_pending_unsubscribes();
            match only_ids {
                Some(ids) => state
                    .pending_unsubscribes
                    .iter()
                    .filter(|subscription| ids.contains(&subscription.subscription_id()))
                    .cloned()
                    .collect(),
                None => state.pending_unsubscribes.clone(),
            }
        };

        let mut confirmed = 0_usize;
        let mut failed_count = 0_usize;
        for subscription in drain_snapshot {
            let subscription_id = subscription.subscription_id();
            match self.relay_client.unsubscribe(subscription).await {
                Ok(()) => {
                    let mut state = self.state.write().await;
                    if state.remove_pending_unsubscribe_by_id(&subscription_id) {
                        state.record_confirmed_unsubscribes(1);
                        confirmed += 1;
                    }
                }
                Err(_) => {
                    failed_count += 1;
                }
            }
        }
        (confirmed, failed_count)
    }

    /// Aggregate cross-relay arrival-spread snapshot for diagnostics and
    /// quiescence tuning. Privacy-safe: counts and millisecond buckets only.
    pub async fn delivery_spread(&self) -> RelayDeliverySpread {
        tracing::trace!(
            target: "transport_nostr_adapter::adapter",
            method = "delivery_spread",
            "snapshotting delivery spread"
        );
        self.state.read().await.telemetry.snapshot()
    }

    /// Aggregate subscription sync-timing snapshot (first-event and EOSE
    /// latencies, initial-sync completion counts). Privacy-safe.
    pub async fn relay_sync(&self) -> RelaySyncSnapshot {
        tracing::trace!(
            target: "transport_nostr_adapter::adapter",
            method = "relay_sync",
            "snapshotting relay sync timing"
        );
        self.state.read().await.sync.snapshot()
    }

    /// Record one required-relay history recovery failure under `endpoint`'s
    /// opaque [`RelayIndex`].
    pub async fn record_recovery_failure(
        &self,
        endpoint: &TransportEndpoint,
        failure: RelayRecoveryFailure,
    ) {
        let mut state = self.state.write().await;
        let relay = state.relay_index.index_for(endpoint);
        state.recovery.record_failure(relay, failure);
    }

    /// Aggregate per-relay history recovery failure snapshot, ascending by
    /// opaque [`RelayIndex`]. Privacy-safe: no relay URLs.
    pub async fn relay_recovery(&self) -> Vec<RelayRecoveryStats> {
        tracing::trace!(
            target: "transport_nostr_adapter::adapter",
            method = "relay_recovery",
            "snapshotting relay recovery telemetry"
        );
        self.state.read().await.recovery.snapshot()
    }

    /// Initial-sync gate: whether every endpoint of `subscription_id` has
    /// reached EOSE. `None` for an unknown subscription.
    pub async fn subscription_synced(&self, subscription_id: &str) -> Option<bool> {
        let state = self.state.read().await;
        for coverage in state.account_replay_coverage.values() {
            if let Some(relays) = coverage.subscriptions.get(subscription_id) {
                return Some(
                    !relays.is_empty()
                        && relays.values().all(|replay| *replay == RelayReplay::Eose)
                        && coverage.request_admitted(subscription_id, None),
                );
            }
        }
        state.sync.subscription_synced(subscription_id)
    }

    /// Session-bound EOSE for one caller-supplied endpoint. Unknown or retired
    /// subscription membership returns None. This is a protocol boundary only,
    /// never exhaustive historical coverage or durable admission. No reverse
    /// relay-index mapping or diagnostic identity export is performed.
    pub async fn subscription_endpoint_eose(
        &self,
        subscription_id: &str,
        endpoint: &TransportEndpoint,
    ) -> Option<bool> {
        let state = self.state.read().await;
        let relay = state.relay_index.existing_index_for(endpoint)?;
        for coverage in state.account_replay_coverage.values() {
            if let Some(relays) = coverage.subscriptions.get(subscription_id) {
                return relays.get(&relay).map(|replay| {
                    *replay == RelayReplay::Eose
                        && coverage.request_admitted(subscription_id, Some(relay))
                });
            }
        }
        state
            .sync
            .subscription_endpoint_eose(subscription_id, relay)
    }

    /// End-of-stored-events progress across the account's live inbox and group
    /// batch REQs, with every endpoint retained as an independent proof
    /// obligation.
    ///
    /// A group sync that changes the routes replaces the batch entries of the
    /// families it repacks, staged before their REQs go out; a route it still wants
    /// is never owed from a later floor, and only a removed route stops being
    /// owed. This lets a caller draining an unfloored
    /// re-activation avoid mistaking a quiet or fast-empty relay for a finished
    /// history replay. It reports counts only: no ids, endpoints, or routes
    /// cross the boundary.
    pub async fn account_subscription_eose(
        &self,
        account_id: &MemberId,
    ) -> AccountSubscriptionEose {
        self.state
            .read()
            .await
            .account_subscription_eose(account_id)
    }

    /// Current-reply readiness, separately from complete-query coverage. This
    /// read neither consumes loss nor grants cursor or history certificates.
    #[doc(hidden)]
    pub async fn account_subscription_input(
        &self,
        account_id: &MemberId,
    ) -> AccountSubscriptionInput {
        self.state
            .read()
            .await
            .account_subscription_input(account_id)
    }

    /// Whether every issued subscription for `account_id` is still intact on
    /// the connection that opened it (no refusal, gap, post-EOSE `CLOSED` drop
    /// or recount-in-progress, or connection replacement). When
    /// `require_complete` is true, also requires
    /// [`AccountSubscriptionInput::complete`].
    ///
    /// Use only for subscription-reuse decisions; never for cursor or coverage
    /// qualification.
    #[doc(hidden)]
    pub async fn account_subscriptions_reusable(
        &self,
        account_id: &MemberId,
        require_complete: bool,
    ) -> bool {
        self.state
            .read()
            .await
            .account_subscriptions_reusable(account_id, require_complete)
    }

    /// Per-group current-reply readiness so one group's unresponsive relay does
    /// not block another group's push gossip catch-up. This read neither
    /// consumes loss nor grants cursor or history certificates.
    #[doc(hidden)]
    pub async fn account_group_subscription_inputs(
        &self,
        account_id: &MemberId,
    ) -> HashMap<GroupId, AccountSubscriptionInput> {
        self.state
            .read()
            .await
            .account_group_subscription_inputs(account_id)
    }

    /// Drain replay loss into the caller's cursor/recovery fence. Import a
    /// returned loss synchronously before awaiting again, then drop the status.
    /// Its read guard keeps replay admission stable through a synchronous seal.
    /// Evidence survives replacement and coalesced wakeups until taken.
    pub async fn take_replay_status<'a>(
        &'a self,
        account_id: &'a MemberId,
    ) -> ReplayAdmissionStatus<'a> {
        let state = self.state.read().await;
        let pending = state
            .account_replay_coverage
            .get(account_id)
            .is_some_and(AccountReplayCoverage::admission_pending)
            || state
                .replay_ingresses
                .get(account_id)
                .is_some_and(|ingress| ingress.held().0 != 0);
        let loss = self
            .replay_losses
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(account_id);
        ReplayAdmissionStatus {
            pending,
            spill_pending: false,
            loss,
            account_id,
            _guard: state,
        }
    }

    /// Test hook: change `account_id`'s replay sources, as a new or retired
    /// REQ would, so its wire generation advances.
    #[cfg(feature = "test-support")]
    pub async fn change_replay_sources_for_test(&self, account_id: &MemberId) {
        if let Some(coverage) = self
            .state
            .write()
            .await
            .account_replay_coverage
            .get_mut(account_id)
        {
            coverage.change_sources();
        }
    }

    /// Observe source changes and same-generation admission progress.
    pub async fn replay_changes(
        &self,
        account_id: &MemberId,
    ) -> Option<tokio::sync::watch::Receiver<u64>> {
        self.state
            .read()
            .await
            .account_replay_coverage
            .get(account_id)
            .map(|coverage| coverage.changes.tx.subscribe())
    }

    /// [`Self::replay_changes`] without the live messages that only wait, for
    /// a fence or for a relay still replaying: a drain can admit none of them,
    /// and whatever lets one go is a change of its own (mdk#4967).
    #[doc(hidden)]
    pub async fn replay_input_changes(
        &self,
        account_id: &MemberId,
    ) -> Option<tokio::sync::watch::Receiver<u64>> {
        self.state
            .read()
            .await
            .account_replay_coverage
            .get(account_id)
            .map(|coverage| coverage.changes.input.subscribe())
    }

    /// Release the adapter's admission pin only after the delivery router has
    /// placed the event in its pinned queue/spill or recorded delivery loss.
    pub async fn ack_replay_delivery(&self, account_id: &MemberId, id: &MessageId) {
        if let Some(coverage) = self
            .state
            .write()
            .await
            .account_replay_coverage
            .get_mut(account_id)
        {
            coverage.ack_placement(id);
        }
    }

    /// Wake the delivery router when replay has been discarded. The account
    /// evidence remains available through [`Self::take_replay_status`].
    pub async fn replay_loss_notified(&self) {
        self.replay_losses.changed.notified().await;
    }

    /// Fence queued SDK input before dispatch. Epochs are captured in the
    /// relay's ordered stream, not polled from its already-advanced SDK state.
    pub async fn observe_replay_epoch<'a>(
        &self,
        session: impl Into<RelaySession<'a>>,
        endpoint: &TransportEndpoint,
        epoch: [u64; 2],
        reason: ReplayRestart,
    ) -> bool {
        self.observe_replay_boundary(session, endpoint, epoch, reason, None)
            .await
    }

    /// [`Self::observe_replay_epoch`] for a connection boundary that carries
    /// `connected_at`: a wall-clock second no later than any REQ sent on that
    /// connection, which every REQ the boundary restarts takes.
    pub async fn observe_replay_boundary<'a>(
        &self,
        session: impl Into<RelaySession<'a>>,
        endpoint: &TransportEndpoint,
        epoch: [u64; 2],
        reason: ReplayRestart,
        connected_at: Option<u64>,
    ) -> bool {
        let session = session.into();
        let account = session.account;
        {
            let mut state = self.state.write().await;
            let relay = state.relay_index.index_for(endpoint);
            let key = session.watermark_key(relay);
            let has_active_coverage =
                account.is_none_or(|id| state.account_replay_coverage.contains_key(id));
            let previous = state.replay_epochs.get(&key).copied();
            if let Some(previous) = previous {
                if epoch < previous.epoch {
                    return false;
                }
                if epoch == previous.epoch {
                    if previous.state == ReplayEpochState::PreActivation && has_active_coverage {
                        state.replay_epochs.insert(
                            key,
                            ReplayEpochWatermark {
                                state: ReplayEpochState::Active,
                                ..previous
                            },
                        );
                    }
                    return true;
                }
            }
            let session_active = previous
                .is_some_and(|previous| previous.state == ReplayEpochState::Active)
                || account.is_some_and(|id| {
                    state
                        .account_replay_coverage
                        .get(id)
                        .is_some_and(|coverage| {
                            coverage.subscriptions.iter().any(|(id, relays)| {
                                session.carries(coverage.plane(id))
                                    && relays
                                        .get(&relay)
                                        .is_some_and(|replay| replay.input_ended())
                            })
                        })
                });
            let fresh_session =
                previous.is_none_or(|previous| !session_active && previous.epoch[0] != epoch[0]);
            state.replay_epochs.insert(
                key,
                ReplayEpochWatermark {
                    epoch,
                    state: if has_active_coverage {
                        ReplayEpochState::Active
                    } else {
                        ReplayEpochState::PreActivation
                    },
                    auth_refused: false,
                },
            );
            let restart = if reason == ReplayRestart::ReceiverLoss
                || previous.is_some_and(|previous| session_active && previous.epoch[0] != epoch[0])
            {
                ReplayRestart::ReceiverLoss
            } else {
                ReplayRestart::Connection
            };
            let connections = state
                .account_replay_coverage
                .keys()
                .filter(|account_id| account.is_none_or(|account| account == *account_id))
                .map(|account_id| {
                    // One session has one connection, whatever it carries.
                    let plane = session.plane.unwrap_or(TransportDeliveryPlane::Group);
                    let connection = self
                        .relay_client
                        .relay_connection(account_id, endpoint, plane);
                    (account_id.clone(), connection)
                })
                .collect::<HashMap<_, _>>();
            for (account_id, connection) in connections {
                let Some(coverage) = state.account_replay_coverage.get_mut(&account_id) else {
                    continue;
                };
                for plane in session.planes() {
                    coverage.restart_relay(
                        relay,
                        plane,
                        restart,
                        if fresh_session {
                            ReplayOrigin::Initial
                        } else {
                            ReplayOrigin::Changed
                        },
                        connected_at,
                        connection,
                    );
                }
            }
        }
        true
    }

    /// The relay's connection `epoch` dropped: no live REQ on it streams
    /// until the next connection, so every live count there ends. A
    /// disconnect of a connection already replaced changes nothing.
    pub async fn observe_replay_disconnect<'a>(
        &self,
        session: impl Into<RelaySession<'a>>,
        endpoint: &TransportEndpoint,
        epoch: [u64; 2],
    ) {
        let session = session.into();
        let mut state = self.state.write().await;
        let relay = state.relay_index.index_for(endpoint);
        if state
            .replay_epochs
            .get(&session.watermark_key(relay))
            .is_some_and(|current| current.epoch > epoch)
        {
            return;
        }
        for (account_id, coverage) in &mut state.account_replay_coverage {
            if session.account.is_none_or(|account| account == account_id) {
                for plane in session.planes() {
                    coverage.end_relay_live_counts(relay, plane);
                }
            }
        }
    }

    /// The relay refused the AUTH of `session`'s connection `epoch`. A group
    /// session signs with a key no relay knows, and a relay that wants a
    /// known one keeps refusing, so the group REQs it closed as
    /// `auth-required:` stop holding back what their other relays delivered.
    /// The account key's AUTH may still succeed on a later challenge, once a
    /// remote signer answers, so the inbox keeps its full wait.
    pub async fn observe_replay_auth_refusal<'a>(
        &self,
        session: impl Into<RelaySession<'a>>,
        endpoint: &TransportEndpoint,
        epoch: [u64; 2],
    ) {
        let session = session.into();
        let (Some(account), Some(TransportDeliveryPlane::Group)) = (session.account, session.plane)
        else {
            return;
        };
        let mut state = self.state.write().await;
        let relay = state.relay_index.index_for(endpoint);
        if let Some(watermark) = state
            .replay_epochs
            .get_mut(&session.watermark_key(relay))
            .filter(|watermark| watermark.epoch == epoch)
        {
            watermark.auth_refused = true;
            state.release_auth_refused(account, relay);
        }
    }

    /// The id of the live batch REQ carrying the account's group route
    /// `transport_group_id`, or `None` when no live batch carries it.
    pub async fn group_route_subscription_id(
        &self,
        account_id: &MemberId,
        transport_group_id: &[u8],
    ) -> Option<String> {
        let state = self.state.read().await;
        let routes = state.accounts.get(account_id)?;
        routes
            .batches
            .iter()
            .rev()
            .find(|batch| {
                matches!(batch, NostrSubscription::GroupBatch { routes, .. }
                    if routes.iter().any(|route| route.transport_group_id == transport_group_id))
            })
            .map(NostrSubscription::subscription_id)
    }

    /// The activation attempt an account's live subscriptions were issued
    /// under, or `None` when the account is not active.
    ///
    /// Subscription ids are attempt-scoped (see [`SubscriptionAttempt`]), so a
    /// caller that rebuilds the id of a live subscription from route state —
    /// rather than reading it off the [`NostrSubscription`] the adapter issued —
    /// must stamp the same attempt. `None` keeps "unknown account" distinct from
    /// [`SubscriptionAttempt::INITIAL`], which means "not activation-owned". It
    /// reports an ordinal only: no ids, endpoints, or routes cross the boundary.
    pub async fn account_subscription_attempt(
        &self,
        account_id: &MemberId,
    ) -> Option<SubscriptionAttempt> {
        self.state.read().await.activation_attempt(account_id)
    }

    /// Force the next [`TransportAdapter::sync_account_groups`] call to
    /// re-issue the live batches carrying `transport_group_ids` (compacting
    /// other partial batches only as needed to stay within the subscription
    /// budget), leaving the inbox, untouched full batches, and unrelated
    /// batches untouched.
    pub async fn mark_group_routes_for_reissue(
        &self,
        account_id: &MemberId,
        transport_group_ids: &[[u8; 32]],
    ) {
        if transport_group_ids.is_empty() {
            return;
        }
        let mut state = self.state.write().await;
        if let Some(routes) = state.accounts.get_mut(account_id) {
            routes
                .reissue_routes
                .extend(transport_group_ids.iter().copied());
        }
    }

    /// Ensure `target_group`'s routes are subscribed for an active account
    /// without retrying unrelated groups' failed repacks, reissue requests, or
    /// pending unsubscribes (mdk#4012).
    ///
    /// When `target_group` is `None`, only checks that `sync.account_id` is
    /// active on the adapter. When `target_group` is `Some(group_id)`, routes
    /// in `sync.group_subscriptions` for other groups are ignored; if
    /// `group_id`'s live routes already match and need no widening or reissue,
    /// this returns immediately without network I/O. Unrelated dirty state
    /// (`retry_repacks`, other groups' `reissue_routes`, and unrelated pending
    /// unsubscribes) stays armed for the next full [`TransportAdapter::sync_account_groups`].
    pub async fn ensure_account_group_subscribed(
        &self,
        sync: TransportGroupSync,
        target_group: Option<&GroupId>,
    ) -> Result<(), TransportAdapterError> {
        let scope = match target_group {
            Some(group_id) => GroupSyncScope::TargetGroup(group_id),
            None => GroupSyncScope::ActiveOnly,
        };
        self.sync_account_groups_scoped(sync, scope).await
    }

    async fn sync_account_groups_scoped(
        &self,
        mut sync: TransportGroupSync,
        scope: GroupSyncScope<'_>,
    ) -> Result<(), TransportAdapterError> {
        let sync_method = match scope {
            GroupSyncScope::All => "sync_account_groups",
            GroupSyncScope::ActiveOnly | GroupSyncScope::TargetGroup(_) => {
                "ensure_account_group_subscribed"
            }
        };
        let desired_group_subscription_count = sync.group_subscriptions.len();
        // Fast read-only check before taking the adapter-wide subscription
        // lifecycle lock: if this account's activation has committed (and is
        // not deactivating) and the target group's routes already match with no
        // reissue needed, return without waiting behind another account's or a
        // background refresh's stalled relay I/O. Uncommitted activations,
        // deactivations, inactive accounts, and target-group mutations fall
        // through to serialize under `lock_subscriptions()`.
        if !matches!(scope, GroupSyncScope::All) {
            if let GroupSyncScope::TargetGroup(target) = scope {
                sync.group_subscriptions
                    .retain(|group| &group.group_id == target);
            }
            let state = self.state.read().await;
            if let Some(routes) = state.accounts.get(&sync.account_id)
                && routes.activation_committed
            {
                match scope {
                    GroupSyncScope::ActiveOnly => return Ok(()),
                    GroupSyncScope::TargetGroup(target)
                        if routes.target_diff(&sync, target).is_none() =>
                    {
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        // Serialize against other subscription-lifecycle operations so the
        // drain's live-route filter and its relay unsubscribes cannot race a
        // concurrent re-add of the same deterministic subscription id.
        let subscription_guard = self.lock_subscriptions().await;
        tracing::debug!(
            target: "transport_nostr_adapter::adapter",
            method = sync_method,
            desired_group_subscription_count,
            "syncing transport group subscriptions"
        );
        let (to_add, repacks) = {
            let state = self.state.read().await;
            let routes = state
                .accounts
                .get(&sync.account_id)
                .ok_or_else(|| TransportAdapterError::AccountNotActive(sync.account_id.clone()))?;
            let (to_add, to_remove, target) = match scope {
                GroupSyncScope::All => {
                    // Sends repeat this sync. Keep the committed routes and telemetry
                    // intact when nothing changed; failed relay teardown and failed
                    // family repacks still retry.
                    if routes.groups == sync.group_subscriptions
                        && !routes.retry_repacks
                        && routes.reissue_routes.is_empty()
                        && state.pending_unsubscribes.is_empty()
                    {
                        return Ok(());
                    }
                    // A sync amends the live activation's route set; it does not open a
                    // new attempt, so both sides of the diff carry the activation's own
                    // attempt and the ids stay stable across it.
                    let (to_add, to_remove) = routes.diff_group_subscriptions(&sync, None);
                    (to_add, to_remove, None)
                }
                GroupSyncScope::TargetGroup(target) => {
                    let Some((to_add, to_remove)) = routes.target_diff(&sync, target) else {
                        return Ok(());
                    };
                    sync.group_subscriptions = routes
                        .groups
                        .iter()
                        .filter(|group| &group.group_id != target)
                        .cloned()
                        .chain(sync.group_subscriptions)
                        .collect();
                    (to_add, to_remove, Some(target))
                }
                GroupSyncScope::ActiveOnly => return Ok(()),
            };
            let unchanged = to_add.is_empty() && to_remove.is_empty();
            let repacks = if unchanged && routes.reissue_routes.is_empty() {
                // Nothing to repack: only the teardown retries below run.
                None
            } else {
                // Preserve untouched full batches and (within the spare-partial
                // budget) established partial batches on joins (#5271), while
                // keeping prompt leaves, floor widening, reissue_routes, safe
                // compaction, and replay coverage intact (#2266, #2583).
                let hints = state.repack_plan_hints(&sync.account_id, routes);
                let repacks =
                    plan_family_repacks(&sync, routes, &to_add, &to_remove, &hints, target);
                (!unchanged || !repacks.is_empty()).then_some(repacks)
            };
            (to_add, repacks)
        };
        let Some(repacks) = repacks else {
            if matches!(scope, GroupSyncScope::All) {
                // The same routes, perhaps reordered: keep the order the caller
                // sent so its repeats return early above.
                if let Some(routes) = self.state.write().await.accounts.get_mut(&sync.account_id) {
                    routes.groups = sync.group_subscriptions;
                    routes.retry_repacks = false;
                    routes.reissue_routes.clear();
                }
                self.drain_pending_unsubscribes(None).await;
            }
            drop(subscription_guard);
            return Ok(());
        };
        let batches = repacks
            .iter()
            .flat_map(|repack| repack.batches.iter().cloned())
            .collect::<Vec<_>>();

        // Stage new route coverage and a telemetry overlay BEFORE the relay REQs
        // go out. Existing routes and committed telemetry remain live until the
        // whole batch succeeds, while synchronous callbacks update the overlay.
        let now_ms = self.now_ms();
        {
            let mut state = self.state.write().await;
            state.stage_subscription_starts(&batches, now_ms);
            state.stage_replay_batches(&sync.account_id, &batches);
            state.stage_group_routes(&to_add);
            // Spend the batch numbers whether or not this sync commits: a
            // failed sync's batch may still be closing under its id, which a
            // later batch must never reuse.
            if let Some(routes) = state.accounts.get_mut(&sync.account_id) {
                routes.next_batch = routes
                    .next_batch
                    .saturating_add(u32::try_from(batches.len()).unwrap_or(u32::MAX));
            }
        }
        // Keep the lifecycle lock in an owned cleanup guard. If this future
        // is cancelled at any later await, dropping the sender wakes the guard,
        // which rolls back staged state before another lifecycle call can run.
        // A cancelled batch's subscribe tasks keep running detached; the guard
        // closes whatever REQs settle within the straggler wait, and later
        // stragglers close their own. The handle is joined on normal sync
        // return or reaped on the next `lock_subscriptions` after cancellation,
        // and intentionally not aborted on adapter drop so a retained relay
        // client still receives CLOSE for abandoned REQs.
        let (staging_complete, staging_abandoned) = oneshot::channel();
        let cleanup_state = Arc::clone(&self.state);
        let cleanup_client = Arc::clone(&self.relay_client);
        let cleanup_barriers = Arc::clone(&self.subscribe_tasks);
        let cleanup_batch = batches.clone();
        let cleanup_account = sync.account_id.clone();

        let rollback = tokio::spawn(async move {
            let _subscription_guard = subscription_guard;
            if staging_abandoned.await.is_err() {
                {
                    let mut state = cleanup_state.write().await;
                    state.rollback_staged_subscription_starts();
                    state.retire_unlive_replay_batches(&cleanup_account, &cleanup_batch);
                    state.rebuild_transport_group_index();
                }
                close_abandoned_sync_batch(
                    &cleanup_client,
                    &cleanup_state,
                    &cleanup_barriers,
                    cleanup_batch,
                )
                .await;
            }
        });
        let previous = self
            .sync_rollback_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replace(rollback);
        debug_assert!(
            previous.is_none(),
            "lock_subscriptions must have reaped any prior sync rollback guard"
        );

        // The new batches go out before the ones they replace close, so no
        // route is ever without a live REQ.
        let mut outcomes = self.subscribe_each(sync_method, &batches).await.into_iter();
        // A family commits once all of its batches went out; one whose batch
        // failed keeps its live batches and retries on the next sync.
        let mut report = NostrSubscribeReport::default();
        let mut first_error = None;
        let mut committed = Vec::with_capacity(repacks.len());
        for repack in &repacks {
            let mut family_report = NostrSubscribeReport::default();
            let mut sent = true;
            for outcome in outcomes.by_ref().take(repack.batches.len()) {
                match outcome {
                    Ok(issued) => family_report.add(issued),
                    Err(error) => {
                        sent = false;
                        first_error.get_or_insert(error);
                    }
                }
            }
            if sent {
                report.add(family_report);
            }
            committed.push(sent);
        }
        let abandoned = repacks
            .iter()
            .zip(&committed)
            .filter(|(_, committed)| !**committed)
            .flat_map(|(repack, _)| repack.batches.iter().cloned())
            .collect::<Vec<_>>();
        let committed_ids = repacks
            .iter()
            .zip(&committed)
            .filter(|(_, committed)| **committed)
            .flat_map(|(repack, _)| {
                repack
                    .batches
                    .iter()
                    .map(NostrSubscription::subscription_id)
            })
            .collect::<HashSet<_>>();
        let families_failed = committed.iter().filter(|committed| !**committed).count();

        // Commit routing intent BEFORE relay teardown: a failed unsubscribe
        // must never leave the routing index serving the old group set.
        // Removals are queued and drained below (plus any left over from
        // earlier syncs); failures there are absorbed and retried, never
        // surfaced as an error. A failed family's own batches leave replay
        // coverage, and the routing index rebuilt from the committed routes
        // drops the routes it would have added.
        let preserve_retry_repacks = !matches!(scope, GroupSyncScope::All);
        let replaced_ids = {
            let mut state = self.state.write().await;
            state.settle_staged_subscription_starts(|id| committed_ids.contains(id));
            let account_id = sync.account_id.clone();
            let replaced =
                state.commit_group_sync(sync, &repacks, &committed, preserve_retry_repacks);
            let replaced_ids = replaced
                .iter()
                .map(NostrSubscription::subscription_id)
                .collect::<HashSet<_>>();
            state.retire_replay_batches(&account_id, &replaced);
            state.forget_subscription_starts(&replaced);
            state.queue_pending_unsubscribes(replaced);
            state.retire_replay_batches(&account_id, &abandoned);
            if first_error.is_some() {
                state.metrics.group_syncs_failed += 1;
            } else if report.is_degraded() {
                state.metrics.group_syncs_degraded += 1;
            } else {
                state.metrics.group_syncs_full += 1;
            }
            replaced_ids
        };
        if !abandoned.is_empty() {
            // Close the REQs a failed family's successful siblings installed.
            close_abandoned_sync_batch(
                &self.relay_client,
                &self.state,
                &self.subscribe_tasks,
                abandoned,
            )
            .await;
        }
        if let Some(error) = first_error.take_if(|_| families_failed == repacks.len()) {
            // Nothing committed, so nothing was replaced.
            self.finish_sync_rollback(staging_complete).await;
            return Err(error);
        }

        let (confirmed, failed_unsubscribe_count) = match scope {
            GroupSyncScope::All => self.drain_pending_unsubscribes(None).await,
            GroupSyncScope::TargetGroup(_) if !replaced_ids.is_empty() => {
                self.drain_pending_unsubscribes(Some(&replaced_ids)).await
            }
            GroupSyncScope::TargetGroup(_) | GroupSyncScope::ActiveOnly => (0, 0),
        };

        tracing::debug!(
            target: "transport_nostr_adapter::adapter",
            method = sync_method,
            subscriptions_created = committed_ids.len(),
            families_committed = committed.len() - families_failed,
            families_failed,
            owed_relay_count = report.owed_relays,
            refused_relay_count = report.refused_relays,
            unsubscribes_confirmed = confirmed,
            "applied transport group subscription diff"
        );
        if failed_unsubscribe_count > 0 {
            let pending_retry_total = self.state.read().await.pending_unsubscribes.len();
            tracing::warn!(
                target: "transport_nostr_adapter::adapter",
                method = sync_method,
                failed_unsubscribe_count,
                pending_retry_total,
                "deferred relay unsubscribes; will retry on next group sync"
            );
        }
        self.finish_sync_rollback(staging_complete).await;
        first_error.map_or(Ok(()), Err)
    }

    /// Fence the account's groups' live frames from now on (mdk#2660): a live
    /// count that leaves part of its REQ's range unproven holds the groups its
    /// REQ routes until the owner's [`Self::fence_replay`] answers it; a hold
    /// lasts until the owner releases the backlog. Call it before activating
    /// the account, so its first counts are held too. It lasts the adapter's
    /// life.
    pub async fn enable_replay_fencing(&self, account_id: &MemberId) {
        let mut state = self.state.write().await;
        state.replay_fencing.insert(account_id.clone());
        if let Some(coverage) = state.account_replay_coverage.get_mut(account_id) {
            coverage.fencing = true;
        }
    }

    /// Apply the account owner's fences: each group `plan` names releases its
    /// held live frames sent before the plan's point and keeps the rest, the
    /// counts its ticket covers are answered, and a group neither fences nor
    /// an unanswered count holds goes free. A hold releases only by this plan,
    /// independently of network request deadlines. Enables fencing
    /// ([`Self::enable_replay_fencing`]).
    pub async fn fence_replay(&self, account_id: &MemberId, plan: &ReplayFencePlan) {
        let mut state = self.state.write().await;
        state.replay_fencing.insert(account_id.clone());
        if let Some(coverage) = state.account_replay_coverage.get_mut(account_id) {
            coverage.expire_replay(tokio::time::Instant::now());
            coverage.apply_fence_plan(plan);
        }
    }

    /// Resolve opaque relay indices to relay endpoints for the opt-in export
    /// label boundary.
    ///
    /// This is the ONLY path that turns a device-local [`RelayIndex`] into a
    /// relay URL. It requires a [`RelayExportConsent`], which must be minted
    /// only where the user has opted in to relay telemetry export. Privacy
    /// contract: `docs/marmot-architecture/relay-observability.md`.
    pub async fn resolve_relay_labels(&self, _consent: RelayExportConsent) -> RelayLabelResolution {
        let state = self.state.read().await;
        RelayLabelResolution::from_pairs(state.relay_index.resolutions())
    }

    /// Local monotonic timestamp in milliseconds for delivery telemetry. Never
    /// the publisher-controlled `created_at`.
    fn now_ms(&self) -> u64 {
        self.monotonic_start.elapsed().as_millis() as u64
    }

    /// Convert a relay event into zero or more account-scoped deliveries.
    ///
    /// Invalid Nostr DTOs fail closed before the engine sees them. Valid but
    /// unsubscribed messages are dropped with `Ok(0)`.
    pub async fn handle_relay_event(
        &self,
        relay_event: NostrRelayEvent,
    ) -> Result<usize, TransportAdapterError> {
        self.handle_relay_event_scoped(relay_event, None, RelayCopy::Deduplicated)
            .await
    }

    /// Route a verified raw group copy to its issuing account, including
    /// SDK-seen replay. Retired ids cannot deliver abandoned partial history.
    pub async fn handle_group_relay_copy(
        &self,
        relay_event: NostrRelayEvent,
        account_id: Option<&MemberId>,
    ) -> Result<usize, TransportAdapterError> {
        if relay_event.event.kind != KIND_MARMOT_GROUP_MESSAGE {
            return Ok(0);
        }
        let Some(subscription_id) = relay_event.subscription_id.as_deref() else {
            return Ok(0);
        };
        let Some(account) = self.group_copy_account(subscription_id, account_id).await else {
            return Ok(0);
        };
        self.handle_relay_event_scoped(relay_event, Some(&account), RelayCopy::RawGroup)
            .await
    }

    async fn group_copy_account(
        &self,
        id: &str,
        account_id: Option<&MemberId>,
    ) -> Option<MemberId> {
        let state = self.state.read().await;
        let owns = |coverage: &AccountReplayCoverage| {
            coverage
                .windows
                .get(id)
                .is_some_and(|window| matches!(window.scope, ReplayScope::Groups(_)))
        };
        match account_id {
            Some(account) => state
                .account_replay_coverage
                .get(account)
                .filter(|coverage| owns(coverage))
                .map(|_| account.clone()),
            // Shared SDK delivery still has a concrete issuing REQ. Another
            // account receives its own raw copy, including SDK-seen events.
            None => state
                .account_replay_coverage
                .iter()
                .find_map(|(account, coverage)| owns(coverage).then(|| account.clone())),
        }
    }

    /// Existing buffered bodies own their authenticated routing metadata;
    /// another SDK-verified relay copy adds only its independent source claim.
    #[cfg(feature = "sdk")]
    async fn handle_sdk_group_copy(
        &self,
        event: &nostr::prelude::Event,
        endpoint: TransportEndpoint,
        subscription_id: String,
        account_id: Option<&MemberId>,
    ) -> Result<usize, TransportAdapterError> {
        let Some(account) = self.group_copy_account(&subscription_id, account_id).await else {
            if !event.verify_id() {
                return Err(TransportAdapterError::InvalidInboundSignature);
            }
            self.observe_relay_event(
                event.id.as_bytes(),
                &endpoint,
                Some(&subscription_id),
                event.created_at.as_secs(),
            )
            .await;
            return Ok(0);
        };
        let id = event.id.to_bytes();
        let mut route = [0; 32];
        let route = event
            .tags
            .iter()
            .find_map(|tag| {
                let [name, value] = tag.as_slice() else {
                    return None;
                };
                (name == "h").then_some(value)
            })
            .filter(|value| hex::decode_to_slice(value, &mut route).is_ok())
            .map(|_| route);
        let parsed_endpoint = RelayUrl::parse(endpoint.as_str()).ok();
        {
            let mut state = self.state.write().await;
            let created_at = route.as_ref().and_then(|route| {
                let coverage = state.account_replay_coverage.get(&account)?;
                state
                    .by_transport_group
                    .get(route.as_slice())?
                    .iter()
                    .find_map(|entry| {
                        coverage
                            .groups
                            .get(&entry.group_id)?
                            .events
                            .get(&id)
                            .map(|held| held.delivery.message.timestamp.0)
                    })
            });
            let relay = state.relay_index.existing_index_for(&endpoint);
            let AdapterState {
                by_transport_group,
                account_replay_coverage,
                ..
            } = &mut *state;
            if let (Some(relay), Some(route), Some(coverage)) =
                (relay, route, account_replay_coverage.get_mut(&account))
            {
                coverage.expire_replay(tokio::time::Instant::now());
                let entries = by_transport_group
                    .get(route.as_slice())
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let matching = entries.iter().filter(|entry| {
                    entry.account_id == account
                        && entry
                            .endpoints
                            .iter()
                            .any(|candidate| candidate.matches(&endpoint, parsed_endpoint.as_ref()))
                });
                let released_live = !coverage.copy_is_historical(&subscription_id, relay)
                    && coverage.released.contains(&id);
                if released_live
                    || (created_at.is_some()
                        && matching.clone().all(|entry| {
                            coverage
                                .groups
                                .get(&entry.group_id)
                                .and_then(|group| group.events.get(&id))
                                .is_some_and(|held| {
                                    matches!(&held.delivery.message.envelope,
                            TransportEnvelope::GroupMessage { transport_group_id }
                                if transport_group_id.as_slice() == route.as_slice())
                                })
                        }))
                {
                    let mut delivered = 0;
                    for entry in matching {
                        if !released_live {
                            coverage.claim_buffered_copy(
                                &entry.group_id,
                                id,
                                &subscription_id,
                                relay,
                            );
                        }
                        delivered += 1;
                    }
                    let now_ms = self.now_ms();
                    if let Some(created_at) = created_at {
                        state.observe_relay_id(
                            &id,
                            &endpoint,
                            Some(&subscription_id),
                            created_at,
                            now_ms,
                        );
                    } else {
                        // Released live duplicates have no stored-page slot.
                        state.record_delivery_timing(&id, &endpoint, now_ms);
                        state.record_subscription_first_event(&subscription_id, &endpoint, now_ms);
                    }
                    state.record_inbound_event(delivered);
                    return Ok(delivered);
                }
            }
        }
        #[cfg(test)]
        self.sdk_dto_builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let relay_event = NostrRelayEvent {
            endpoint,
            subscription_id: Some(subscription_id),
            event: NostrTransportEvent::from_nostr_event(event).map_err(map_inbound_event_error)?,
        };
        let message = match relay_event.event.to_transport_message() {
            Ok(message) => message,
            Err(error) => {
                if event.verify_id()
                    && let Some(subscription_id) = relay_event.subscription_id
                {
                    self.observe_unconvertible_relay_event(
                        relay_event.endpoint,
                        subscription_id,
                        event.created_at.as_secs(),
                    )
                    .await;
                }
                return Err(map_inbound_event_error(error));
            }
        };
        // Bind uncached metadata to the authenticated id before replay accounting.
        self.observe_relay_event(
            &id,
            &relay_event.endpoint,
            relay_event.subscription_id.as_deref(),
            message.timestamp.0,
        )
        .await;
        self.admit_relay_message(&relay_event, message, Some(&account), RelayCopy::RawGroup)
            .await
    }

    /// Admit one raw kind-1059 inbox copy from `RelayMessage::Event` after
    /// verifying its supplied wire bytes.
    #[cfg(feature = "sdk")]
    async fn handle_sdk_inbox_copy(
        &self,
        event: &nostr::prelude::Event,
        endpoint: TransportEndpoint,
        subscription_id: String,
        account_id: Option<&MemberId>,
    ) -> Result<usize, TransportAdapterError> {
        if event.verify().is_err() {
            // A kind-1059 copy whose supplied bytes fail signature/id
            // verification cannot be trusted for observation or admission.
            return Err(TransportAdapterError::InvalidInboundSignature);
        }
        let (relay_event, message) =
            match NostrTransportEvent::from_nostr_event(event).and_then(|transport_event| {
                let message = transport_event.to_transport_message()?;
                Ok((transport_event, message))
            }) {
                Ok((transport_event, message)) => (
                    NostrRelayEvent {
                        endpoint,
                        subscription_id: Some(subscription_id),
                        event: transport_event,
                    },
                    message,
                ),
                Err(error) => {
                    self.observe_unconvertible_relay_event(
                        endpoint,
                        subscription_id,
                        event.created_at.as_secs(),
                    )
                    .await;
                    return Err(map_inbound_event_error(error));
                }
            };
        tracing::trace!(
            target: "transport_nostr_adapter::sdk_client",
            method = "handle_sdk_inbox_copy",
            "forwarding SDK relay inbox event"
        );
        self.observe_relay_event(
            event.id.as_bytes(),
            &relay_event.endpoint,
            relay_event.subscription_id.as_deref(),
            message.timestamp.0,
        )
        .await;
        self.admit_relay_message(&relay_event, message, account_id, RelayCopy::RawInbox)
            .await
    }

    /// Route a comparison result to one account without the delivery queue.
    /// The caller admits each delivery itself, a few per worker turn.
    pub async fn reconciled_deliveries(
        &self,
        account_id: &MemberId,
        relay_event: NostrRelayEvent,
    ) -> Result<Vec<TransportDelivery>, TransportAdapterError> {
        let message = relay_event
            .event
            .to_transport_message()
            .map_err(map_inbound_event_error)?;
        relay_event
            .event
            .to_verified_nostr_event()
            .map_err(map_inbound_event_error)?;
        let mut state = self.state.write().await;
        let deliveries = state.deliveries_for(&relay_event, message, Some(account_id));
        state.record_inbound_event(deliveries.len());
        Ok(deliveries)
    }

    async fn handle_relay_event_scoped(
        &self,
        relay_event: NostrRelayEvent,
        account_id: Option<&MemberId>,
        copy: RelayCopy,
    ) -> Result<usize, TransportAdapterError> {
        let message = relay_event
            .event
            .to_transport_message()
            .map_err(map_inbound_event_error)?;
        relay_event
            .event
            .to_verified_nostr_event()
            .map_err(map_inbound_event_error)?;
        self.admit_relay_message(&relay_event, message, account_id, copy)
            .await
    }

    async fn admit_relay_message(
        &self,
        relay_event: &NostrRelayEvent,
        message: TransportMessage,
        account_id: Option<&MemberId>,
        copy: RelayCopy,
    ) -> Result<usize, TransportAdapterError> {
        let mut state = self.state.write().await;
        let deliveries = state.deliveries_for(relay_event, message, account_id);
        let delivered = state.admit_deliveries(deliveries, copy, &self.delivery_tx)?;
        tracing::debug!(
            target: "transport_nostr_adapter::adapter",
            method = "handle_relay_event", delivered,
            "handled relay event"
        );
        Ok(delivered)
    }

    /// Record telemetry for one relay's copy of an event, taken from the raw
    /// per-relay stream.
    ///
    /// Unlike [`Self::handle_relay_event`], this performs no delivery. It exists
    /// to observe every relay copy — including duplicates the delivery path
    /// deduplicates away — so cross-relay arrival spread and per-relay
    /// first-event timing can be measured. Timing uses the adapter's monotonic
    /// clock, never the publisher-controlled `created_at`. The caller supplies
    /// an authenticated event id; this path does not inspect or serialize a body.
    ///
    /// It also counts each relay's stored events for an activation REQ before
    /// that relay's EOSE, so [`Self::handle_relay_eose`] can tell a replay the
    /// relay may have clamped (see [`RELAY_REPLAY_PAGE_LIMIT`]). Callers must
    /// pass a relay's copies in order with its EOSE.
    pub async fn observe_relay_event(
        &self,
        id: &[u8],
        endpoint: &TransportEndpoint,
        subscription_id: Option<&str>,
        created_at: u64,
    ) {
        let now_ms = self.now_ms();
        self.state.write().await.observe_relay_id(
            id,
            endpoint,
            subscription_id,
            created_at,
            now_ms,
        );
    }

    /// Count one relay's copy of a stored event that could not be converted
    /// to a [`NostrTransportEvent`] at all. The relay still spent a slot of
    /// its replay page on it (see [`RELAY_REPLAY_PAGE_LIMIT`]), so notification
    /// consumers report it here, in order with the relay's EOSE, instead of
    /// dropping it.
    pub async fn observe_unconvertible_relay_event(
        &self,
        endpoint: TransportEndpoint,
        subscription_id: String,
        created_at: u64,
    ) {
        self.state.write().await.record_stored_replay_event(
            &subscription_id,
            &endpoint,
            created_at,
        );
    }

    /// Record a relay's `CLOSED` for a subscription on one relay endpoint.
    ///
    /// For a live inbox, group or maintenance REQ, a dropped refusal settles
    /// that relay's replay coverage (see [`AccountSubscriptionEose::settled`])
    /// without completing it, and every refusal is counted in
    /// [`Self::relay_sync`] and queued for [`Self::take_subscription_refusals`].
    /// A close for any other id, such as a superseded attempt or a one-shot
    /// fetch, is ignored. This produces no delivery and sends nothing.
    pub async fn handle_relay_closed(
        &self,
        endpoint: TransportEndpoint,
        subscription_id: String,
        refusal: SubscriptionRefusal,
    ) {
        let live = self.state.write().await.record_subscription_refusal(
            &subscription_id,
            &endpoint,
            refusal,
        );
        if let Some((account_id, route_kind)) = &live {
            self.subscription_refusals
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .entry(account_id.clone())
                .or_default()
                .record(*route_kind, &endpoint, refusal);
        }

        let route_kind = live.map(|(_, route_kind)| route_kind);
        tracing::debug!(
            target: "transport_nostr_adapter::adapter",
            method = "handle_relay_closed",
            live = route_kind.is_some(),
            route_kind = route_kind.map(SubscriptionRouteKind::as_str),
            category = refusal.category.map(TransportEndpointRejectionCategory::as_str),
            disposition = refusal.disposition.as_str(),
            "handled relay closed"
        );
    }

    /// Drain the subscription refusals recorded for `account_id` since the
    /// last drain, for the forensic audit. Carries relay endpoints: record
    /// them only on the consented audit channel, never in logs. Reports
    /// outlive deactivation, bounded per account, until drained.
    pub fn take_subscription_refusals(&self, account_id: &MemberId) -> SubscriptionRefusalReports {
        let pending = self
            .subscription_refusals
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(account_id)
            .unwrap_or_default();
        SubscriptionRefusalReports {
            reports: pending.reports,
            dropped: pending.dropped,
        }
    }

    /// Record an end-of-stored-events signal for a subscription on one relay
    /// endpoint. This advances the initial-sync gate; it produces no delivery.
    ///
    /// When the relay sent a full page of stored events for an activation REQ
    /// first, it may have clamped the replay (see [`RELAY_REPLAY_PAGE_LIMIT`]).
    /// That relay's input then ends delegated: what it sent may be admitted,
    /// but the recovery runner owes the older history and the reply never
    /// counts as complete coverage.
    pub async fn handle_relay_eose(&self, endpoint: TransportEndpoint, subscription_id: String) {
        self.handle_relay_eose_reply(endpoint, subscription_id, EoseReply::default())
            .await;
    }

    /// [`Self::handle_relay_eose`], with what the wire and the EOSE frame
    /// showed of the reply.
    pub(crate) async fn handle_relay_eose_reply(
        &self,
        endpoint: TransportEndpoint,
        subscription_id: String,
        reply: EoseReply,
    ) {
        let now_ms = self.now_ms();
        self.state.write().await.record_subscription_eose(
            &subscription_id,
            &endpoint,
            now_ms,
            reply,
        );

        tracing::debug!(
            target: "transport_nostr_adapter::adapter",
            method = "handle_relay_eose",
            "handled relay eose"
        );
    }
}

/// What one relay's EOSE for a live REQ showed of its reply, besides the
/// events the SDK delivered before it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct EoseReply {
    /// The wire showed no EVENT frame for the REQ before it
    /// ([`NostrRelayClient::reply_sent_nothing`]).
    pub(crate) sent_nothing: bool,
    /// It carried NIP-67 `more`: the relay cut its reply.
    pub(crate) more: bool,
    /// It carried NIP-67 `auth`: the relay may hold events back until the
    /// client authenticates.
    pub(crate) auth: bool,
}

/// Owns work across frontend replacement without retaining the delivery receiver.
struct ReplaySupervisor {
    state: std::sync::Weak<RwLock<AdapterState>>,
    delivery_tx: mpsc::Sender<TransportDelivery>,
    account_id: MemberId,
    cancellation: CancellationToken,
    wake: Arc<Notify>,
}

impl ReplaySupervisor {
    async fn run(self: Arc<Self>) {
        let mut tasks = JoinSet::new();
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let deadline = {
                let Some(state) = self.state.upgrade() else {
                    return;
                };
                let mut guard = state.write().await;
                if self.cancellation.is_cancelled() {
                    return;
                }
                let Some(coverage) = guard.account_replay_coverage.get_mut(&self.account_id) else {
                    return;
                };
                coverage.admit_retained();
                coverage.publish_native_progress();
                coverage.expire_replay(tokio::time::Instant::now());
                coverage.refresh_boundaries();
                coverage.prune_fence_armings();
                let mut deadline = coverage.deadlines.first_key_value().map(|(at, _)| *at);
                for endpoint in coverage
                    .endpoint_deadlines
                    .values_mut()
                    .flat_map(HashMap::values_mut)
                {
                    if let Some(next) = endpoint.deadline {
                        deadline = Some(deadline.map_or(next, |at| at.min(next)));
                    }
                }
                if !coverage.flushing && coverage.has_ready_deliveries() {
                    coverage.flushing = true;
                    let owner = self.clone();
                    tasks.spawn(async move { owner.drain_deliveries().await });
                }
                deadline
            };
            tokio::select! {
                biased;
                _ = self.cancellation.cancelled() => return,
                result = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error)) = result {
                        {
                            let Some(state) = self.state.upgrade() else {
                                return;
                            };
                            let mut guard = state.write().await;
                            if self.cancellation.is_cancelled() {
                                return;
                            }
                            if let Some(coverage) = guard.account_replay_coverage.get_mut(&self.account_id) {
                                coverage.fail_execution();
                            }
                        }
                        // Fence lost bodies before cancelling the remaining work.
                        tasks.shutdown().await;
                        tracing::error!(target: "transport_nostr_adapter::adapter",
                            method = "replay_supervisor", panicked = error.is_panic(),
                            "stopped replay work after executor failure");
                    }
                },
                _ = &mut notified => {},
                _ = async { match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }} => {},
            }
        }
    }

    async fn drain_deliveries(&self) {
        loop {
            let deliveries = {
                let Some(state) = self.state.upgrade() else {
                    return;
                };
                let mut guard = state.write().await;
                if self.cancellation.is_cancelled() {
                    return;
                }
                let Some(coverage) = guard.account_replay_coverage.get_mut(&self.account_id) else {
                    return;
                };
                let deliveries = coverage.take_ready_deliveries();
                if deliveries.is_empty() {
                    coverage.flushing = false;
                    coverage.refresh_boundaries();
                    coverage.wake_replay();
                    return;
                }
                deliveries
            };
            for delivery in deliveries {
                let permit = tokio::select! {
                    biased;
                    _ = self.cancellation.cancelled() => return,
                    permit = self.delivery_tx.reserve() => permit,
                };
                let Some(state) = self.state.upgrade() else {
                    return;
                };
                let mut guard = state.write().await;
                if self.cancellation.is_cancelled() {
                    return;
                }
                let Some(coverage) = guard.account_replay_coverage.get_mut(&self.account_id) else {
                    return;
                };
                let Ok(permit) = permit else {
                    coverage.fail_execution();
                    return;
                };
                if coverage.releasing_items == 0 {
                    // A failed sibling already discarded this cached range
                    // and recorded its loss before aborting the drain task.
                    return;
                }
                coverage.releasing_items -= 1;
                coverage.releasing_bytes -= delivery.message.payload.len();
                permit.send(delivery);
            }
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl TransportAdapter for NostrTransportAdapter {
    async fn activate_account(
        &self,
        activation: TransportAccountActivation,
    ) -> Result<(), TransportAdapterError> {
        // Serialize with sync/deactivate so this account's re-subscribe cannot
        // interleave a concurrent sync's unsubscribe drain (see the field doc).
        let _subscription_guard = self.lock_subscriptions().await;
        let account_id = activation.account_id.clone();
        tracing::debug!(
            target: "transport_nostr_adapter::adapter",
            method = "activate_account",
            inbox_endpoint_count = activation.inbox_endpoints.len(),
            group_subscription_count = activation.group_subscriptions.len(),
            "activating transport account"
        );
        // Read the replaced route count and the attempt this activation issues
        // under together, under the subscription lock that serializes every
        // activate/sync/deactivate. Stamping the attempt into the re-issued ids
        // is what keeps a superseded attempt's in-flight EOSE from landing on
        // the coverage this activation is about to reset.
        let (replaced_count, attempt, was_committed) = {
            let mut state = self.state.write().await;
            let attempt = state.next_activation_attempt(&account_id);
            let (replaced, committed) = if let Some(routes) = state.accounts.get_mut(&account_id) {
                (
                    1 + routes.batches.len(),
                    std::mem::replace(&mut routes.activation_committed, false),
                )
            } else {
                (0, false)
            };
            (replaced, attempt, committed)
        };
        let prior_route_keys = prior_group_route_keys(&account_id, &activation.group_subscriptions);
        let routes = activation
            .group_subscriptions
            .iter()
            .map(|group| {
                let prior = !prior_route_keys.is_empty()
                    && group.retained_since.is_none()
                    && prior_route_keys.contains(&group_route_key(&account_id, group));
                let (_, since) = group_route_since(group, prior, activation.since);
                group_subscription(&account_id, group, since, attempt)
            })
            .collect::<Vec<_>>();
        // Every group route goes out in a batch REQ (#2266).
        let batches = pack_group_batches(&account_id, &routes, attempt, 0);
        let mut issued = Vec::with_capacity(1 + batches.len());
        issued.push(account_inbox_subscription(
            &account_id,
            activation.inbox_endpoints.clone(),
            inbox_since(activation.since),
            attempt,
        ));
        issued.extend(batches.iter().cloned());
        // Unconditional, not gated on live local routes. Attempt-scoped ids mean
        // a re-issued REQ no longer replaces its predecessor relay-side, and a
        // rolled-back activation can leave `accounts` empty while the relay
        // client still holds this account's subscriptions. An orphaned REQ
        // double-delivers, because routing is content-keyed rather than
        // subscription-keyed. Transfer planned ownership before closing old
        // REQs so sockets needed by the replacement stay open.
        if let Err(error) = self
            .relay_client
            .unsubscribe_account(&account_id, &issued)
            .await
        {
            let mut state = self.state.write().await;
            if was_committed && let Some(routes) = state.accounts.get_mut(&account_id) {
                routes.activation_committed = true;
            }
            state.metrics.activations_failed += 1;
            return Err(error);
        }

        // Register routing/telemetry state BEFORE the relay REQs go out: a
        // relay may stream stored events the moment it sees a subscription,
        // and an event arriving before the routes exist is dropped as
        // unroutable — stored catch-up history would be lost with nothing to
        // re-request it.
        {
            let now_ms = self.now_ms();
            let mut state = self.state.write().await;
            // Reactivation replaces the account's routes; evict telemetry for
            // the old subscription ids first (before recording the new starts,
            // since unchanged endpoint sets reuse the same ids).
            state.forget_account_subscription_starts(&account_id);
            // The blanket `unsubscribe_account` above supersedes any queued
            // per-subscription unsubscribes for this account.
            state.clear_pending_unsubscribes_for_account(&account_id);
            state.record_subscription_starts(&issued, now_ms);
            state.record_account_replay_start(&account_id, &issued);
            state.activate(activation, replaced_count, attempt, &routes, &batches);
            let coverage = state
                .account_replay_coverage
                .get_mut(&account_id)
                .expect("record_account_replay_start just inserted account_replay_coverage");
            let owner = Arc::new(ReplaySupervisor {
                state: Arc::downgrade(&self.state),
                delivery_tx: self.delivery_tx.clone(),
                account_id: account_id.clone(),
                cancellation: coverage.cancellation.clone(),
                wake: coverage.wake.clone(),
            });
            coverage.supervisor = Some(AbortOnDropHandle::new(tokio::spawn(owner.run())));
        }

        let report = match self.subscribe_all("activate_account", &issued).await {
            Ok(report) => report,
            Err(error) => {
                // Some concurrent REQs may already have succeeded. Tear those
                // down best-effort, then always remove the pre-registered local
                // routes so callers never observe a half-active account.
                //
                // `state.activate` above already ran, so this activation's attempt
                // is in the high-water map before `subscribe_all` was even tried.
                // The retry depends on that ordering: `deactivate` below drops the
                // routes but not the high-water mark, so the retry issues a fresh
                // attempt rather than reusing the ids of REQs that did reach a
                // relay and are still streaming.
                let relay_cleanup_failed = self
                    .relay_client
                    .unsubscribe_account(&account_id, &[])
                    .await
                    .is_err();
                let mut state = self.state.write().await;
                state.forget_account_subscription_starts(&account_id);
                state.clear_pending_unsubscribes_for_account(&account_id);
                state.deactivate(&account_id, issued.len());
                state.metrics.activations_failed += 1;
                tracing::warn!(
                    target: "transport_nostr_adapter::adapter",
                    method = "activate_account",
                    relay_cleanup_failed,
                    "rolled back transport account after subscription failure"
                );
                return Err(error);
            }
        };
        {
            let mut state = self.state.write().await;
            if let Some(routes) = state.accounts.get_mut(&account_id) {
                routes.activation_committed = true;
            }
            if report.is_degraded() {
                state.metrics.activations_degraded += 1;
            } else {
                state.metrics.activations_full += 1;
            }
        }
        tracing::debug!(
            target: "transport_nostr_adapter::adapter",
            method = "activate_account",
            issued_count = issued.len(),
            owed_relay_count = report.owed_relays,
            refused_relay_count = report.refused_relays,
            "all transport subscriptions issued"
        );
        Ok(())
    }

    async fn sync_account_groups(
        &self,
        sync: TransportGroupSync,
    ) -> Result<(), TransportAdapterError> {
        self.sync_account_groups_scoped(sync, GroupSyncScope::All)
            .await
    }

    async fn deactivate_account(&self, account_id: &MemberId) -> Result<(), TransportAdapterError> {
        // Serialize with sync/activate so the blanket unsubscribe cannot
        // interleave a concurrent sync's unsubscribe drain (see the field doc).
        let _subscription_guard = self.lock_subscriptions().await;
        let (removed_count, was_committed) = {
            let mut state = self.state.write().await;
            if let Some(routes) = state.accounts.get_mut(account_id) {
                let count = 1 + routes.batches.len();
                let committed = std::mem::replace(&mut routes.activation_committed, false);
                (count, committed)
            } else {
                (0, false)
            }
        };
        tracing::debug!(
            target: "transport_nostr_adapter::adapter",
            method = "deactivate_account",
            subscriptions_removed = removed_count,
            "deactivating transport account"
        );
        if let Err(error) = self.relay_client.unsubscribe_account(account_id, &[]).await {
            if was_committed
                && let Some(routes) = self.state.write().await.accounts.get_mut(account_id)
            {
                routes.activation_committed = true;
            }
            return Err(error);
        }
        let mut state = self.state.write().await;
        state.forget_account_subscription_starts(account_id);
        // The blanket `unsubscribe_account` above supersedes any queued
        // per-subscription unsubscribes for this account.
        state.clear_pending_unsubscribes_for_account(account_id);
        state.deactivate(account_id, removed_count);
        Ok(())
    }

    async fn publish(
        &self,
        request: TransportPublishRequest,
    ) -> Result<TransportPublishReport, TransportAdapterError> {
        tracing::debug!(
            target: "transport_nostr_adapter::adapter",
            method = "publish",
            endpoint_count = request.target.endpoints().len(),
            required_acks = request.required_acks,
            "publishing transport message"
        );
        request.validate_envelope_matches_target()?;
        {
            let state = self.state.read().await;
            if !state.accounts.contains_key(&request.account_id) {
                return Err(TransportAdapterError::AccountNotActive(
                    request.account_id.clone(),
                ));
            }
        }

        let event = NostrTransportEvent::from_transport_message(&request.message)
            .map_err(|e| TransportAdapterError::Publish(format!("Nostr payload: {e}")))?;
        let outcome = self
            .publish_event_with_client(
                self.relay_client.publish_event_for_account(
                    &request.account_id,
                    request.target.endpoints(),
                    &event,
                    request.required_acks,
                ),
                request.required_acks,
            )
            .await?;

        Ok(TransportPublishReport {
            message_id: outcome.message_id.unwrap_or(request.message.id),
            accepted: outcome.accepted,
            failed: outcome.failed,
            required_acks: request.required_acks,
        })
    }

    /// The next inbox message of any account. Group messages leave through
    /// their account's [`ReplayIngress`].
    async fn receive(&self) -> Result<Option<TransportDelivery>, TransportAdapterError> {
        Ok(self.delivery_rx.lock().await.recv().await)
    }
}

impl NostrTransportAdapter {
    /// Inject a test-only wall clock used for replay `requested_at`,
    /// `live_from`, and delivery `received_at` timestamps.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_wall_clock_for_test(&self, clock: Arc<dyn cgka_traits::WallClock>) {
        self.wall_clock.set(clock);
    }

    pub async fn deliver_local_publish(
        &self,
        message: &TransportMessage,
        endpoints: &[TransportEndpoint],
    ) -> Result<usize, TransportAdapterError> {
        let mut delivered = 0;
        let mut seen_routes = HashSet::new();
        let received_at = Timestamp(self.wall_clock.now_secs());
        for endpoint in endpoints {
            let routes = {
                let state = self.state.read().await;
                state.routes_for(message, endpoint)
            };
            for route in routes {
                let key = (
                    route.account_id.clone(),
                    route.group_id_hint.clone(),
                    route.plane,
                );
                if !seen_routes.insert(key) {
                    continue;
                }
                let delivery = TransportDelivery {
                    account_id: route.account_id,
                    group_id_hint: route.group_id_hint,
                    message: message.clone(),
                    received_at,
                    source: TransportDeliverySource {
                        transport: TransportSource(NOSTR_SOURCE.into()),
                        plane: route.plane,
                        endpoint: Some(endpoint.clone()),
                        subscription_id: Some("local-publish".to_owned()),
                        // Local echo of our own publish: no inbound relay
                        // wire event to attribute.
                        wire: None,
                    },
                };
                if matches!(
                    &delivery.message.envelope,
                    TransportEnvelope::GroupMessage { .. }
                ) {
                    let mut state = self.state.write().await;
                    let relay = state.relay_index.existing_index_for(endpoint);
                    let Some(coverage) =
                        state.account_replay_coverage.get_mut(&delivery.account_id)
                    else {
                        // Deactivated since its routes were read.
                        continue;
                    };
                    // Local publication is not a relay history boundary. The
                    // group consumer still owns its order relative to every
                    // pending current replay source.
                    coverage.stage_delivery(
                        delivery,
                        relay,
                        ReplayInput::Untracked,
                        &self.delivery_tx,
                    )?;
                } else {
                    self.delivery_tx
                        .send(delivery)
                        .await
                        .map_err(|_| TransportAdapterError::Closed)?;
                }
                delivered += 1;
            }
        }
        Ok(delivered)
    }
}

#[derive(Clone)]
struct DeliveryTarget {
    account_id: MemberId,
    group_id_hint: Option<GroupId>,
    plane: TransportDeliveryPlane,
}

#[derive(Clone, Copy)]
enum GroupSyncScope<'a> {
    All,
    ActiveOnly,
    TargetGroup(&'a GroupId),
}

#[derive(Clone)]
struct AccountRoutes {
    /// Pre-canonicalized so the Welcome/inbox arm of `routes_for` never re-parses
    /// the same stored inbox endpoint per event (#698/#752), mirroring the group
    /// arm's `by_transport_group` entries.
    inbox_endpoints: Vec<CanonicalEndpoint>,
    groups: Vec<TransportGroupSubscription>,
    /// The `since` each live group route was issued with, by route. A group
    /// sync adds a live retained route again only when that widens it; its
    /// repack then issues the route at the wider floor, in a batch with a new
    /// id, so a narrower filter never cuts off history the live one is still
    /// returning. Ids never carry `since`.
    group_since: HashMap<NostrSubscriptionRouteKey, Option<Timestamp>>,
    /// Attempt the live subscriptions for this account were issued under. Held
    /// here so `account_subscription_ids` can rebuild exactly the ids that went
    /// on the wire, and so a group sync reuses the activation's attempt rather
    /// than minting a new one.
    attempt: SubscriptionAttempt,
    /// The live batch REQs carrying exactly the group routes in `groups`.
    batches: Vec<NostrSubscription>,
    /// The number the next batch a group sync adds takes within `attempt`.
    /// Spent when a sync stages its batches, so numbers are never reused.
    next_batch: u32,
    /// Whether the last group sync left a family repack uncommitted. A sync
    /// that matches `groups` still diffs them while this is set, so the
    /// failed families are tried again even when no route changed shape: a
    /// route re-added to widen its floor can be equal to the one it replaces.
    retry_repacks: bool,
    /// Group `transport_group_id`s whose live batches must be re-issued into
    /// fresh generations on the next group sync (compacting other partial
    /// batches only as needed to stay within the subscription budget), e.g.,
    /// after a rejoin replaced a copy on an already-subscribed route, without
    /// forcing an account-wide activation teardown.
    reissue_routes: HashSet<[u8; 32]>,
    /// True only once `activate_account`'s `subscribe_all` has committed and
    /// while neither a reactivation nor `deactivate_account` is tearing the
    /// account down. Guards the lock-free read-only fast path in
    /// `ensure_account_group_subscribed`.
    activation_committed: bool,
}

/// Per-account log of standing live tails that ended (on disconnect, post-EOSE
/// `CLOSED`, subscription retirement/repack, boundary drop, deactivation, or
/// replacement). Retained on [`AdapterState`] across deactivation, failed
/// activation rollback, and retry so `generation` is strictly monotonic for the
/// lifetime of the adapter and never resets to a value the app already saw.
#[derive(Default)]
struct LiveTailEndedLog {
    generation: u64,
    evicted_before: u64,
    log: VecDeque<(u64, Option<[u8; 32]>, RelayIndex)>,
}

impl LiveTailEndedLog {
    fn record(&mut self, windows: &HashMap<String, ReplayWindow>, ended: &[(String, RelayIndex)]) {
        if ended.is_empty() {
            return;
        }
        let next_gen = self.generation.wrapping_add(1);
        self.generation = next_gen;
        for (id, relay) in ended {
            match windows.get(id).map(|window| &window.scope) {
                Some(ReplayScope::Inbox) => {
                    self.push_entry(next_gen, None, *relay);
                }
                Some(ReplayScope::Groups(routes)) => {
                    for &route in routes {
                        self.push_entry(next_gen, Some(route), *relay);
                    }
                }
                None => {
                    self.evicted_before = next_gen;
                }
            }
        }
    }

    fn push_entry(&mut self, generation: u64, route: Option<[u8; 32]>, relay: RelayIndex) {
        if self.log.len() >= LIVE_TAIL_ENDED_LOG_CAP
            && let Some((evicted_gen, _, _)) = self.log.pop_front()
        {
            self.evicted_before = self.evicted_before.max(evicted_gen);
        }
        self.log.push_back((generation, route, relay));
    }
}

/// Endpoint coverage for the account's live inbox and group batch REQs, as
/// the most recent activation issued them and later group syncs repacked
/// them.
///
/// Kept apart from the live routing table: a sync stages its batches here
/// before their REQs go out and only then retires the ones they replace, so
/// a route still wanted is always owed from no later a floor than before,
/// and only a route the sync removed stops being owed.
#[derive(Default)]
struct AccountReplayCoverage {
    wire_generation: u64,
    changes: ReplayChanges,
    subscriptions: HashMap<String, HashMap<RelayIndex, RelayReplay>>,
    /// The stored-history window each issued REQ asked for: its floor bounds
    /// what the adapter retains, and its scope tells group input from inbox.
    windows: HashMap<String, ReplayWindow>,
    /// Stored events each relay sent for each REQ before its EOSE.
    stored: HashMap<String, HashMap<RelayIndex, StoredReply>>,
    groups: HashMap<GroupId, GroupReplay>,
    /// Issued membership keeps certification and restart scans request-local.
    request_groups: HashMap<String, HashSet<GroupId>>,
    buffered_bytes: usize,
    buffered_items: usize,
    releasing_bytes: usize,
    releasing_items: usize,
    /// Inbox messages waiting for room in the shared queue. Group messages
    /// leave through `ingress`.
    outbox: VecDeque<TransportDelivery>,
    inbox_placements: usize,
    /// Covers retired windows and wider reconciliation bodies until scope exit.
    retained_since: Option<u64>,
    released: HashSet<[u8; 32]>,
    release_order: VecDeque<[u8; 32]>,
    unplaced: HashMap<[u8; 32], HashSet<GroupId>>,
    native_ids: HashMap<[u8; 32], ReplayFrameOrigin>,
    ingress: Arc<replay_ingress::ReplayIngressState>,
    scope: Arc<std::sync::atomic::AtomicBool>,
    deadlines: std::collections::BTreeMap<tokio::time::Instant, Vec<(GroupId, ReplayOwner)>>,
    endpoint_deadlines: HashMap<String, HashMap<RelayIndex, ReplayEndpoint>>,
    source_serial: u64,
    /// Monotonic arrival sequence for live/untracked group frames so same-second
    /// live deliveries preserve arrival order instead of sorting by event id.
    live_seq: u64,
    wake: Arc<tokio::sync::Notify>,
    flushing: bool,
    cancellation: CancellationToken,
    loss: Option<(MemberId, Arc<ReplayLosses>)>,
    /// The account owner fences groups' live frames (see `replay_fence`);
    /// until it does, no count arms a fence.
    fencing: bool,
    /// The last ticket at which a count that armed a fence became a fact.
    fence_ticket: u64,
    /// The ticket of the last owner plan applied: an older plan is stale.
    fence_plan_ticket: u64,
    /// Monotonic counter bumped whenever a buffered live frame becomes held
    /// behind an armed or owner fence, so a wake-collection runner
    /// (`CursorPersistence::Frozen`) wakes even if the fence ticket itself did
    /// not move.
    fence_held_generation: u64,
    /// Shared per-account ended live-tail log owned by [`AdapterState`] so its
    /// watermark and bounded unit log survive deactivation, failed-activation
    /// rollback, and route replacement.
    ended_live_tails: Arc<std::sync::Mutex<LiveTailEndedLog>>,
    /// History copies a replaced coverage dropped because this one's REQs
    /// ask for them again, owed until they come (see `replay_fence`).
    replayed: HashMap<[u8; 32], replay_fence::ReplayedCopy>,
    /// Owned [`ReplaySupervisor`] task for this coverage generation; aborted
    /// automatically when this coverage is deactivated, replaced, or dropped.
    supervisor: Option<AbortOnDropHandle<()>>,
    wall_clock: WallClockSource,
}

impl Drop for AccountReplayCoverage {
    fn drop(&mut self) {
        self.cancellation.cancel();
        let discarded = !self.outbox.is_empty()
            || self.groups.values().any(|group| {
                group
                    .events
                    .iter()
                    .any(|(id, event)| !event.retained && !self.native_ids.contains_key(id))
            })
            || self
                .unplaced
                .keys()
                .any(|id| self.native_ids.get(id) != Some(&ReplayFrameOrigin::Retained));
        self.retain_native_scope();
        if discarded {
            self.record_loss(self.retained_since.unwrap_or(0));
        }
        // A copy still owed never came again.
        if let Some(floor) = self.replayed_floor() {
            self.record_loss(floor);
        }
    }
}

struct ReplayChanges {
    /// Every change, for the account's owner.
    tx: tokio::sync::watch::Sender<u64>,
    /// Every change but a live message that only waits, for its drains.
    input: tokio::sync::watch::Sender<u64>,
    clock: Arc<std::sync::atomic::AtomicU64>,
}

impl Default for ReplayChanges {
    fn default() -> Self {
        Self {
            tx: tokio::sync::watch::channel(0).0,
            input: tokio::sync::watch::channel(0).0,
            clock: Arc::default(),
        }
    }
}

impl ReplayChanges {
    fn send(&self, generation: u64) {
        self.input.send_replace(generation);
        self.tx.send_replace(generation);
    }
}

#[derive(Default)]
struct GroupReplay {
    routes: HashMap<String, Vec<[u8; 32]>>,
    // Adjacent request/route peers make readiness a single allocation-free pass.
    streams: std::collections::BTreeMap<ReplayOwner, HistoryReplay>,
    events: HashMap<[u8; 32], BufferedReplay>,
    live: HashSet<[u8; 32]>,
    ready_history: HashSet<[u8; 32]>,
    /// The fence on its live frames, from the count or plan that began it
    /// until it is spent (see `replay_fence`).
    fence: Option<replay_fence::GroupFence>,
}

impl GroupReplay {
    fn buffer_copy(
        &mut self,
        id: [u8; 32],
        delivery: TransportDelivery,
        claimed: bool,
        origin: ReplayFrameOrigin,
        live_seq: Option<u64>,
    ) -> bool {
        let retained = origin == ReplayFrameOrigin::Retained;
        match self.events.entry(id) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let event = entry.get_mut();
                event.owners += usize::from(claimed);
                event.retained |= retained;
                false
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(BufferedReplay {
                    delivery,
                    owners: 1,
                    retained,
                    live_seq,
                });
                true
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReplayOwner {
    request: Arc<str>,
    route: [u8; 32],
    relay: RelayIndex,
}

struct HistoryReplay {
    phase: ReplayAdmission,
    claims: HashSet<[u8; 32]>,
    observed: bool,
    deadline: tokio::time::Instant,
    serial: u64,
    since: u64,
}

struct ReplayEndpoint {
    /// When this serial's initial waiting allowance ends, until it does.
    deadline: Option<tokio::time::Instant>,
    serial: u64,
    /// Complete original-range admission in this source's current wire epoch.
    boundary_admitted: bool,
    /// A local wall-clock second no later than any query the relay can run
    /// for this REQ in the current serial (see
    /// [`ReplayLiveCount::requested_at`]).
    requested_at: u64,
    /// What this serial's physical EOSE counted, until the serial ends or the
    /// relay closes the REQ.
    live_count: Option<ReplayLiveCount>,
    /// Moves whenever a live count is installed or ends, so a fence arming
    /// knows whether the count that made it is still this endpoint's.
    count_id: u64,
    reply_source: ReplayReplySource,
    /// The relay closed the REQ as `auth-required:` in this serial.
    wants_auth: bool,
    /// The connection the relay client reported open when the adapter issued
    /// the REQ or saw the connection that restarted it; none when it reported
    /// none. The REQ streams only while the client still reports this one
    /// ([`ReplayEndpointView::streaming`]). Receiver loss keeps it: a
    /// reconnect it hid shows as a different connection.
    connection: Option<RelayConnection>,
    /// The last count that ended while its boundary was admitted, until the
    /// next one does.
    ended_count: Option<ReplayEndedCount>,
}

enum ReplayReplySource {
    Issued,
    Resent,
    Recounting(ReplayTally),
    Stopped,
}

impl ReplayEndpoint {
    /// The relay closed the REQ or the connection dropped: this serial's
    /// count stops streaming. A count whose boundary was admitted is kept as
    /// ended; nothing it counted carries into the next serial. Returns whether
    /// an active live count ended.
    fn end_live_count(&mut self) -> bool {
        self.reply_source = ReplayReplySource::Stopped;
        self.take_live_count()
    }

    /// The relay closed the REQ, but the SDK keeps it and sends it again:
    /// the count stops as [`Self::end_live_count`] stops it, and the restored
    /// reply's EOSE counts afresh in this serial. While the relay still
    /// awaits its EOSE, its own counting does that; past it, `after_eose`
    /// starts a recount. Returns whether an active live count ended.
    fn hold_live_count(&mut self, after_eose: bool) -> bool {
        let ended = self.take_live_count();
        if !matches!(self.reply_source, ReplayReplySource::Stopped) {
            self.reply_source = if after_eose {
                ReplayReplySource::Recounting(ReplayTally::default())
            } else {
                ReplayReplySource::Resent
            };
        }
        ended
    }

    fn recount_mut(&mut self) -> Option<&mut ReplayTally> {
        match &mut self.reply_source {
            ReplayReplySource::Recounting(tally) => Some(tally),
            _ => None,
        }
    }

    fn finish_recount(&mut self, reply: EoseReply, now: u64) -> bool {
        let ReplayReplySource::Recounting(tally) = self.reply_source else {
            return false;
        };
        self.reply_source = ReplayReplySource::Resent;
        self.install_live_count(self.eose_count(tally, reply, now));
        true
    }

    /// What this serial's EOSE counted in `stored`, as a live count, with
    /// what the wire and the EOSE frame showed of the reply.
    fn eose_count(&self, stored: ReplayTally, reply: EoseReply, now: u64) -> ReplayLiveCount {
        ReplayLiveCount {
            sent_nothing: reply.sent_nothing && stored.events == 0,
            withheld: reply.auth || (reply.more && stored.events == 0),
            events: stored.events,
            oldest: stored.oldest,
            requested_at: self.requested_at,
            live_from: if !matches!(self.reply_source, ReplayReplySource::Issued) {
                self.requested_at.max(now)
            } else {
                self.requested_at
            },
        }
    }

    fn install_live_count(&mut self, count: ReplayLiveCount) {
        self.count_id += 1;
        self.live_count = Some(count);
    }

    /// Whether this endpoint currently holds an admitted, connected, standing
    /// (non-withheld) live tail that `LiveCoverage::tails` trusts. Unadmitted
    /// boundaries, unknown-connection requests (`streaming() == false`), and
    /// withheld counts (NIP-67 `auth` or empty `more`) never establish a live
    /// tail and must not trigger ended-tail window renewals on teardown.
    fn has_standing_live_tail(&self) -> bool {
        self.boundary_admitted
            && self.connection.is_some()
            && self
                .live_count
                .as_ref()
                .is_some_and(|count| !count.withheld)
    }

    fn take_live_count(&mut self) -> bool {
        self.count_id += 1;
        let had_standing_tail = self.has_standing_live_tail();
        if let Some(count) = self.live_count.take()
            && self.boundary_admitted
        {
            self.ended_count = Some(ReplayEndedCount {
                generation: ReplaySourceGeneration(self.serial),
                count,
            });
        }
        had_standing_tail
    }

    /// The source leaves its admitted boundary through loss or a restart:
    /// its count proves nothing past here. A reconnect
    /// whose disconnect the transport reported has already ended the count;
    /// one it did not report keeps none. Returns whether a standing
    /// (non-withheld) live tail was dropped.
    fn drop_boundary(&mut self) -> bool {
        self.count_id += 1;
        let had_standing_tail = self.has_standing_live_tail();
        self.live_count = None;
        self.boundary_admitted = false;
        had_standing_tail
    }
}

const LIVE_TAIL_ENDED_LOG_CAP: usize = 512;

impl AccountReplayCoverage {
    fn record_live_tail_ended_units(&mut self, ended: &[(String, RelayIndex)], wake: bool) {
        if ended.is_empty() {
            return;
        }
        self.ended_live_tails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(&self.windows, ended);
        if wake {
            self.wake_replay();
        }
    }

    fn record_all_standing_live_tails_ended(&mut self) {
        let ended: Vec<(String, RelayIndex)> = self
            .endpoint_deadlines
            .iter()
            .flat_map(|(id, relays)| {
                relays
                    .iter()
                    .filter(|(_, endpoint)| endpoint.has_standing_live_tail())
                    .map(|(&relay, _)| (id.clone(), relay))
            })
            .collect();
        self.record_live_tail_ended_units(&ended, false);
    }

    /// The plane whose session carries the REQ `id`.
    fn plane(&self, id: &str) -> TransportDeliveryPlane {
        request_plane(&self.windows, id)
    }

    /// `relay`'s connection dropped under every live `plane` REQ issued there.
    fn end_relay_live_counts(&mut self, relay: RelayIndex, plane: TransportDeliveryPlane) {
        let mut ended = Vec::new();
        for (id, relays) in &mut self.endpoint_deadlines {
            if request_plane(&self.windows, id) == plane
                && let Some(endpoint) = relays.get_mut(&relay)
                && endpoint.end_live_count()
            {
                ended.push((id.clone(), relay));
            }
        }
        self.prune_fence_armings();
        self.record_live_tail_ended_units(&ended, true);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplayAdmission {
    Waiting,
    /// Waiting expired without observing or discarding any history.
    Dormant,
    Complete,
    Abandoned,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplayAbandon {
    Unfinished,
    Interrupted,
    Lost,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplayOrigin {
    Initial,
    Changed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplayStart {
    Connection,
    /// Receiver loss: the source stops counting until the runner fetches its
    /// window again.
    Gap,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplayFrameOrigin {
    Remote,
    Retained,
}

struct BufferedReplay {
    delivery: TransportDelivery,
    owners: usize,
    retained: bool,
    /// Arrival sequence for live/untracked frames (`None` for historical or
    /// retained frames). Ordering by `(timestamp, live_seq, id)` keeps
    /// same-second history deterministic by id ahead of live arrivals (`None <
    /// Some`) while preserving live arrival order.
    live_seq: Option<u64>,
}

impl BufferedReplay {
    fn order_key(&self) -> (Timestamp, Option<u64>, &[u8]) {
        (
            self.delivery.message.timestamp,
            self.live_seq,
            self.delivery.message.id.as_slice(),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayCopy {
    Deduplicated,
    RawGroup,
    RawInbox,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplayInput {
    History,
    Live,
    /// Routed input with no tracked historical REQ attribution.
    Untracked,
}

/// The stored-history window of one activation REQ.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReplayWindow {
    scope: ReplayScope,
    /// The REQ's `since`, or 0 when it asked for full history.
    since: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReplayScope {
    Inbox,
    /// The routing ids of the group routes the REQ carries.
    Groups(Vec<[u8; 32]>),
}

/// The plane whose session carries the REQ `id`. Every inbox REQ has a window;
/// a group REQ whose routing id is malformed has none.
fn request_plane(windows: &HashMap<String, ReplayWindow>, id: &str) -> TransportDeliveryPlane {
    match windows.get(id).map(|window| &window.scope) {
        Some(ReplayScope::Inbox) => TransportDeliveryPlane::AccountInbox,
        Some(ReplayScope::Groups(_)) | None => TransportDeliveryPlane::Group,
    }
}

// A17 keeps the full window open within signed relay timestamp parsers.
const REPLAY_OPEN_UNTIL: u64 = i64::MAX as u64;

impl ReplayWindow {
    fn for_subscription(subscription: &NostrSubscription) -> Option<Self> {
        let (scope, since) = match subscription {
            NostrSubscription::AccountInbox { since, .. } => (ReplayScope::Inbox, since),
            NostrSubscription::Group {
                transport_group_id,
                since,
                ..
            } => (
                ReplayScope::Groups(vec![transport_group_id.as_slice().try_into().ok()?]),
                since,
            ),
            NostrSubscription::GroupBatch { routes, since, .. } => {
                let mut ids = routes
                    .iter()
                    .map(|route| route.transport_group_id.as_slice().try_into().ok())
                    .collect::<Option<Vec<[u8; 32]>>>()?;
                ids.sort_unstable();
                ids.dedup();
                (ReplayScope::Groups(ids), since)
            }
        };
        Some(Self {
            scope,
            since: since.map_or(0, |since| since.0),
        })
    }
}

#[derive(Clone, Copy, Default)]
struct ReplayTally {
    events: usize,
    oldest: Option<u64>,
}

impl ReplayTally {
    fn record(&mut self, created_at: u64) {
        self.events += 1;
        self.oldest = Some(
            self.oldest
                .map_or(created_at, |oldest| oldest.min(created_at)),
        );
    }

    fn original_window(self, reply: EoseReply) -> RelayReplay {
        if self.events >= RELAY_REPLAY_PAGE_LIMIT || reply.more || reply.auth {
            RelayReplay::Delegated
        } else {
            RelayReplay::Eose
        }
    }
}

/// Physical EOSE is independent of the original window's verdict.
#[derive(Clone, Copy)]
enum StoredReply {
    Receiving(ReplayTally),
    WireEnded(ReplayTally),
}

impl Default for StoredReply {
    fn default() -> Self {
        Self::Receiving(ReplayTally::default())
    }
}

impl StoredReply {
    fn tally(self) -> ReplayTally {
        match self {
            Self::Receiving(tally) | Self::WireEnded(tally) => tally,
        }
    }

    fn wire_ended(&self) -> bool {
        matches!(self, Self::WireEnded(_))
    }

    fn end_on_wire(&mut self) -> ReplayTally {
        let tally = self.tally();
        *self = Self::WireEnded(tally);
        tally
    }
}

/// One relay's answer to one REQ of an activation's replay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RelayReplay {
    /// No answer yet, or a pending refusal whose REQ the relay client will
    /// re-send.
    #[default]
    Awaiting,
    /// The relay reported end-of-stored-events. Final: a later `CLOSED` ends
    /// the live REQ but cannot take back history already served.
    Eose,
    /// A full live reply ended, or one whose EOSE carried NIP-67 `more` or
    /// `auth`, and the account's ledger-driven owner owes the rest. Its received input may be admitted, but this is not complete
    /// original-query coverage and never upgrades the EOSE coverage gate.
    Delegated,
    /// The relay ended the REQ with a dropped refusal before EOSE.
    Refused,
    /// Input ended without proving coverage: receiver loss, or EOSE after
    /// the adapter discarded part of the reply. The recovery runner owes the
    /// window. Only actually discarded bodies enter the loss fence; later
    /// live input must not remain stuck.
    Incomplete,
}

impl RelayReplay {
    /// Physical input ended; unlike complete-query coverage this includes a
    /// full reply whose missing history is delegated to the recovery runner.
    fn input_ended(self) -> bool {
        matches!(self, Self::Eose | Self::Delegated)
    }
}

impl AccountReplayCoverage {
    fn new(
        account: MemberId,
        losses: Arc<ReplayLosses>,
        clock: Arc<std::sync::atomic::AtomicU64>,
        ingress: Arc<replay_ingress::ReplayIngressState>,
    ) -> Self {
        let mut coverage = Self::default();
        coverage.scope = Arc::new(std::sync::atomic::AtomicBool::new(true));
        coverage.attach_ingress(ingress);
        coverage.loss = Some((account, losses));
        coverage.changes.clock = clock;
        coverage.change_sources();
        coverage
    }

    fn next_live_seq(&mut self) -> u64 {
        self.live_seq = self
            .live_seq
            .checked_add(1)
            .expect("live arrival sequence exhausted");
        self.live_seq
    }

    fn remember_delivery(&mut self, id: [u8; 32]) {
        if !self.released.insert(id) {
            return;
        }
        self.release_order.push_back(id);
        if self.release_order.len() > REPLAY_BUFFER_MAX_ITEMS
            && let Some(old) = self.release_order.pop_front()
        {
            self.released.remove(&old);
        }
    }

    fn record_loss(&self, since: u64) {
        if let Some((account, losses)) = &self.loss {
            losses.record(account, since);
        }
    }

    fn change_sources(&mut self) {
        self.wire_generation = self
            .changes
            .clock
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .checked_add(1)
            .expect("wire generation exhausted");
        self.wake_replay();
    }

    fn wake_replay(&self) {
        self.changes.send(self.wire_generation);
        self.wake.notify_waiters();
    }

    /// Tell the owner of staged input. A drain hears of it too, unless it only
    /// `waits` in its group.
    fn wake_staged(&self, waits: bool) {
        if waits {
            self.changes.tx.send_replace(self.wire_generation);
            self.wake.notify_waiters();
        } else {
            self.wake_replay();
        }
    }

    fn refresh_boundaries(&mut self) {
        // Readiness consults request/group bodies, not the endpoint leases.
        // Temporarily split those fields rather than allocate on every ACK.
        let mut endpoints = std::mem::take(&mut self.endpoint_deadlines);
        let mut admitted = Vec::new();
        for (id, relays) in &mut endpoints {
            for (relay, endpoint) in relays {
                if !endpoint.boundary_admitted
                    && self
                        .subscriptions
                        .get(id)
                        .and_then(|relays| relays.get(relay))
                        .is_some_and(|replay| replay.input_ended())
                    && self.request_admitted(id, Some(*relay))
                {
                    endpoint.boundary_admitted = true;
                    if self.fencing && endpoint.live_count.is_some() {
                        admitted.push((id.clone(), *relay, endpoint.serial, endpoint.count_id));
                    }
                }
            }
        }
        self.endpoint_deadlines = endpoints;
        self.admit_fence_armings(&admitted);
    }

    fn streams_ready<'a>(
        &self,
        streams: impl Iterator<Item = (&'a ReplayOwner, &'a HistoryReplay)>,
    ) -> bool {
        streams
            .into_iter()
            .all(|(_, stream)| stream.phase != ReplayAdmission::Waiting)
    }

    // Empty input may qualify limited native admission from one ready peer.
    // This is not permission to release ciphertext past a still-serving peer.
    fn empty_streams_admitted<'a>(
        &self,
        streams: impl Iterator<Item = (&'a ReplayOwner, &'a HistoryReplay)>,
    ) -> bool {
        let mut route = None;
        let mut waiting = false;
        let mut complete = false;
        let mut observed = false;
        for (owner, stream) in streams {
            let next = (owner.request.as_ref(), &owner.route);
            if route.is_some_and(|route| route != next) {
                if waiting && (!complete || observed) {
                    return false;
                }
                waiting = false;
                complete = false;
                observed = false;
            }
            route = Some(next);
            match stream.phase {
                ReplayAdmission::Waiting => {
                    waiting = true;
                    observed |= stream.observed
                        || self
                            .stored
                            .get(owner.request.as_ref())
                            .and_then(|relays| relays.get(&owner.relay))
                            .is_some_and(|stored| stored.tally().events > 0);
                }
                ReplayAdmission::Complete => complete = true,
                ReplayAdmission::Dormant | ReplayAdmission::Abandoned => {}
            }
        }
        !waiting || (complete && !observed)
    }

    fn request_ready(&self, group: &GroupReplay, id: &str) -> bool {
        group.routes.contains_key(id)
            && self.empty_streams_admitted(
                group
                    .streams
                    .iter()
                    .filter(|(owner, _)| owner.request.as_ref() == id),
            )
    }

    fn group_ready(&self, group: &GroupReplay) -> bool {
        self.streams_ready(group.streams.iter())
    }

    fn has_ready_deliveries(&self) -> bool {
        !self.outbox.is_empty()
            || self
                .groups
                .iter()
                .any(|(id, group)| self.owner_flushable(id, group))
    }

    fn admission_pending(&self) -> bool {
        self.flushing
            || !self.replayed.is_empty()
            || self.buffered_items != self.fence_held_items()
            || self.ingress.held().0 != 0
            || !self.unplaced.is_empty()
            || self.groups.values().any(|group| {
                group
                    .streams
                    .values()
                    .any(|stream| stream.phase == ReplayAdmission::Waiting)
            })
    }

    fn group_request_admitted(
        &self,
        id: &str,
        group_id: &GroupId,
        relay: Option<RelayIndex>,
    ) -> bool {
        let Some(group) = self.groups.get(group_id) else {
            return false;
        };
        if !self.request_ready(group, id) {
            return false;
        }
        let Some(expected_routes) = group.routes.get(id) else {
            return false;
        };
        let mut route = None;
        let mut routes = 0;
        let mut complete = false;
        for (owner, stream) in group
            .streams
            .iter()
            .filter(|(owner, _)| owner.request.as_ref() == id)
        {
            if route != Some(&owner.route) {
                if route.is_some() && !complete {
                    return false;
                }
                route = Some(&owner.route);
                routes += 1;
                complete = false;
            }
            // A fence holds its frames back for order, not because the
            // relay's range is incomplete.
            if stream.claims.iter().any(|claim| !group.holds_id(claim)) {
                return false;
            }
            complete |= relay.is_none_or(|relay| relay == owner.relay)
                && stream.phase == ReplayAdmission::Complete;
        }
        complete && routes == expected_routes.len()
    }

    fn request_admitted(&self, id: &str, relay: Option<RelayIndex>) -> bool {
        if !self.subscriptions.contains_key(id) {
            return false;
        }
        let mut grouped = false;
        for group_id in self.request_groups.get(id).into_iter().flatten() {
            grouped = true;
            if !self.group_request_admitted(id, group_id, relay) {
                return false;
            }
        }
        grouped
            || (self.outbox.is_empty()
                && self.inbox_placements == 0
                && self
                    .subscriptions
                    .get(id)
                    .is_some_and(|relays| match relay {
                        Some(relay) => relays
                            .get(&relay)
                            .is_some_and(|replay| replay.input_ended()),
                        None => relays.values().any(|replay| replay.input_ended()),
                    }))
    }

    fn pin_delivery(&mut self, id: [u8; 32], group_id: Option<&GroupId>) {
        let groups = match self.unplaced.entry(id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                self.inbox_placements += usize::from(group_id.is_none());
                entry.insert(HashSet::new())
            }
        };
        if let Some(group_id) = group_id {
            groups.insert(group_id.clone());
        }
    }

    fn ack_placement(&mut self, id: &MessageId) {
        let Ok(id) = <[u8; 32]>::try_from(id.as_slice()) else {
            return;
        };
        self.native_ids.remove(&id);
        if let Some(groups) = self.unplaced.remove(&id) {
            self.inbox_placements -= usize::from(groups.is_empty());
            for group_id in groups {
                if let Some(group) = self.groups.get_mut(&group_id) {
                    for stream in group.streams.values_mut() {
                        stream.claims.remove(&id);
                    }
                }
            }
        }
        self.refresh_boundaries();
        self.wake_replay();
    }

    fn add_group_route(&mut self, id: &str, group_id: &GroupId, route: &[u8]) {
        let Ok(route) = <[u8; 32]>::try_from(route) else {
            return;
        };
        self.request_groups
            .get_mut(id)
            .expect("registered request membership")
            .insert(group_id.clone());
        let group = self.groups.entry(group_id.clone()).or_default();
        let routes = group.routes.entry(id.to_owned()).or_default();
        if !routes.contains(&route) {
            routes.push(route);
        }
    }

    /// `connections` holds the connection the relay client reports open to
    /// each relay now, before the REQ goes out.
    fn add_subscription(
        &mut self,
        id: String,
        subscription: &NostrSubscription,
        relays: HashMap<RelayIndex, RelayReplay>,
        connections: &HashMap<RelayIndex, RelayConnection>,
    ) {
        // Registration is idempotent; a real retry has a fresh REQ id.
        if self.subscriptions.contains_key(&id) {
            return;
        }
        self.request_groups.insert(id.clone(), HashSet::new());
        for (group_id, route) in subscription.group_routes() {
            self.add_group_route(&id, group_id, route);
        }
        let window = ReplayWindow::for_subscription(subscription);
        let since = window.as_ref().map_or(0, |window| window.since);
        self.retained_since = Some(self.retained_since.map_or(since, |held| held.min(since)));
        if let Some(window) = window {
            self.windows.insert(id.clone(), window);
        }
        let deadline = tokio::time::Instant::now() + REPLAY_WAIT_LIMIT;
        // Coverage is added before the REQ goes out, so any query that
        // answers it runs after this.
        let requested_at = self.wall_clock.now_secs();
        self.source_serial += 1;
        let serial = self.source_serial;
        let request: Arc<str> = Arc::from(id.as_str());
        for (group_id, group) in &mut self.groups {
            let Some(routes) = group.routes.get(&id) else {
                continue;
            };
            for route in routes {
                for (relay, replay) in &relays {
                    let owner = ReplayOwner {
                        request: request.clone(),
                        relay: *relay,
                        route: *route,
                    };
                    let phase = match replay {
                        RelayReplay::Eose | RelayReplay::Delegated => ReplayAdmission::Complete,
                        RelayReplay::Refused | RelayReplay::Incomplete => {
                            ReplayAdmission::Abandoned
                        }
                        RelayReplay::Awaiting => ReplayAdmission::Waiting,
                    };
                    group.streams.insert(
                        owner.clone(),
                        HistoryReplay {
                            phase,
                            claims: HashSet::new(),
                            observed: false,
                            deadline,
                            serial,
                            since,
                        },
                    );
                    if phase == ReplayAdmission::Waiting {
                        self.ingress.invalidate_group(group_id);
                        self.deadlines
                            .entry(deadline)
                            .or_default()
                            .push((group_id.clone(), owner));
                    }
                }
            }
        }
        self.endpoint_deadlines.insert(
            id.clone(),
            relays
                .keys()
                .map(|relay| {
                    (
                        *relay,
                        ReplayEndpoint {
                            deadline: Some(deadline),
                            serial,
                            boundary_admitted: false,
                            requested_at,
                            live_count: None,
                            count_id: 0,
                            reply_source: ReplayReplySource::Issued,
                            wants_auth: false,
                            connection: connections.get(relay).copied(),
                            ended_count: None,
                        },
                    )
                })
                .collect(),
        );
        self.stored.entry(id.clone()).or_default();
        self.subscriptions.insert(id, relays);
        self.change_sources();
    }

    fn delivery_owner(
        &self,
        group: &GroupReplay,
        source: Option<&str>,
        relay: Option<RelayIndex>,
        route: [u8; 32],
    ) -> Option<ReplayOwner> {
        let tracked = source.is_some_and(|id| self.subscriptions.contains_key(id));
        group
            .streams
            .iter()
            .filter(|(owner, _)| {
                owner.route == route
                    && relay.is_none_or(|relay| relay == owner.relay)
                    && (!tracked || source == Some(owner.request.as_ref()))
            })
            .max_by_key(|(owner, stream)| (stream.serial, owner.relay.0))
            .map(|(owner, _)| owner.clone())
    }

    fn drop_claims(&mut self, group_id: &GroupId, claims: HashSet<[u8; 32]>) -> bool {
        let Some(group) = self.groups.get_mut(group_id) else {
            return false;
        };
        let mut discarded = false;
        for id in claims {
            let Some(event) = group.events.get_mut(&id) else {
                continue;
            };
            event.owners -= 1;
            if event.owners == 0
                && let Some(event) = group.events.remove(&id)
            {
                self.buffered_items -= 1;
                self.buffered_bytes -= event.delivery.message.payload.len();
                discarded = true;
            }
        }
        discarded
    }

    fn abandon_stream(&mut self, group_id: &GroupId, owner: &ReplayOwner, reason: ReplayAbandon) {
        let force = reason == ReplayAbandon::Lost;
        let Some(group) = self.groups.get(group_id) else {
            return;
        };
        let Some(stream) = group.streams.get(owner) else {
            return;
        };
        if stream.phase == ReplayAdmission::Abandoned
            || (reason == ReplayAbandon::Unfinished && stream.phase == ReplayAdmission::Complete)
        {
            return;
        }
        let observed = stream.observed
            || self
                .stored
                .get(owner.request.as_ref())
                .and_then(|relays| relays.get(&owner.relay))
                .is_some_and(|stored| stored.tally().events > 0);
        let since = stream.since;
        let dormant = !force
            && !observed
            && matches!(
                stream.phase,
                ReplayAdmission::Waiting | ReplayAdmission::Dormant
            );
        let stream = self
            .groups
            .get_mut(group_id)
            .and_then(|group| group.streams.get_mut(owner))
            .expect("owned replay still exists");
        stream.phase = if dormant {
            ReplayAdmission::Dormant
        } else {
            ReplayAdmission::Abandoned
        };
        let claims = std::mem::take(&mut stream.claims);
        if self.drop_claims(group_id, claims) || force {
            self.record_loss(since);
        }
        self.wake_replay();
    }

    fn stage_ready(
        &mut self,
        delivery: TransportDelivery,
        id: [u8; 32],
        delivery_tx: &mpsc::Sender<TransportDelivery>,
    ) -> Result<(), TransportAdapterError> {
        if !self.flushing && self.outbox.is_empty() {
            match delivery_tx.try_reserve() {
                Ok(permit) => {
                    self.pin_delivery(id, None);
                    permit.send(delivery);
                    return Ok(());
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.record_loss(self.retained_since.unwrap_or(0));
                    return Err(TransportAdapterError::Closed);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }
        let bytes = delivery.message.payload.len();
        let (items_available, bytes_available) = self.buffer_available();
        if items_available == 0 || bytes > bytes_available {
            self.record_loss(self.retained_since.unwrap_or(0));
            return Ok(());
        }
        self.buffered_items += 1;
        self.buffered_bytes += bytes;
        self.outbox.push_back(delivery);
        self.wake_replay();
        Ok(())
    }

    fn copy_is_historical(&self, request: &str, relay: RelayIndex) -> bool {
        self.subscriptions
            .get(request)
            .and_then(|relays| relays.get(&relay))
            .is_some_and(|replay| *replay != RelayReplay::Eose)
            && !self
                .stored
                .get(request)
                .and_then(|relays| relays.get(&relay))
                .is_some_and(StoredReply::wire_ended)
    }

    fn claim_buffered_copy(
        &mut self,
        group_id: &GroupId,
        id: [u8; 32],
        request: &str,
        relay: RelayIndex,
    ) {
        let group = &self.groups[group_id];
        let message = &group.events[&id].delivery.message;
        let since = message.timestamp.0;
        self.retained_since = Some(self.retained_since.map_or(since, |held| held.min(since)));
        let TransportEnvelope::GroupMessage { transport_group_id } = &message.envelope else {
            return;
        };
        let route = transport_group_id
            .as_slice()
            .try_into()
            .expect("validated group route");
        let owner = self.delivery_owner(group, Some(request), Some(relay), route);
        let historical = self.copy_is_historical(request, relay);
        let waits = !historical && (group.holds_id(&id) || !self.group_ready(group));
        if historical {
            let Some(owner) = owner.as_ref() else { return };
            let stream = &group.streams[owner];
            if stream.phase == ReplayAdmission::Dormant {
                self.abandon_stream(group_id, owner, ReplayAbandon::Lost);
                return;
            }
            if stream.phase == ReplayAdmission::Abandoned {
                self.record_loss(stream.since);
                return;
            }
            if stream.claims.contains(&id) {
                return;
            }
        } else if self.released.contains(&id) || group.live.contains(&id) {
            return;
        }
        let native = historical && self.native_owned(group_id, &id);
        if historical && !native {
            self.ingress.invalidate_group(group_id);
        }
        let group = self.groups.get_mut(group_id).expect("buffered group");
        let claimed = if historical {
            let stream = group
                .streams
                .get_mut(owner.as_ref().expect("historical owner"))
                .expect("tracked source");
            stream.observed = true;
            stream.claims.insert(id)
        } else {
            group.live.insert(id)
        };
        if claimed && !native {
            group.events.get_mut(&id).expect("buffered body").owners += 1;
        }
        self.wake_staged(waits);
    }

    fn stage_delivery(
        &mut self,
        delivery: TransportDelivery,
        relay: Option<RelayIndex>,
        input: ReplayInput,
        delivery_tx: &mpsc::Sender<TransportDelivery>,
    ) -> Result<(), TransportAdapterError> {
        let id = <[u8; 32]>::try_from(delivery.message.id.as_slice()).ok();
        let staged = self.stage_input(delivery, relay, input, delivery_tx);
        if let Some(id) = id {
            self.discharge_replayed(&id);
        }
        self.settle_replayed();
        staged
    }

    fn stage_input(
        &mut self,
        delivery: TransportDelivery,
        relay: Option<RelayIndex>,
        input: ReplayInput,
        delivery_tx: &mpsc::Sender<TransportDelivery>,
    ) -> Result<(), TransportAdapterError> {
        self.expire_replay(tokio::time::Instant::now());
        let Ok(id) = <[u8; 32]>::try_from(delivery.message.id.as_slice()) else {
            return Ok(());
        };
        if matches!(input, ReplayInput::History | ReplayInput::Live)
            && let (Some(group_id), Some(request), Some(relay)) = (
                delivery.group_id_hint.as_ref(),
                delivery.source.subscription_id.as_deref(),
                relay,
            )
            && self.subscriptions.contains_key(request)
            && self
                .groups
                .get(group_id)
                .is_some_and(|group| group.events.contains_key(&id))
        {
            self.claim_buffered_copy(group_id, id, request, relay);
            return Ok(());
        }
        let since = delivery.message.timestamp.0;
        self.retained_since = Some(self.retained_since.map_or(since, |held| held.min(since)));
        let Some(group_id) = delivery.group_id_hint.as_ref() else {
            return self.stage_ready(delivery, id, delivery_tx);
        };
        let Some(group) = self.groups.get(group_id) else {
            self.record_loss(self.retained_since.unwrap_or(0));
            return Ok(());
        };
        // A fence holds what it does not release, however it arrives.
        let fenced = group
            .held_from()
            .is_some_and(|from| delivery.message.timestamp.0 >= from);
        let route = match &delivery.message.envelope {
            TransportEnvelope::GroupMessage { transport_group_id } => {
                let Ok(route) = <[u8; 32]>::try_from(transport_group_id.as_slice()) else {
                    return Ok(());
                };
                route
            }
            _ => return Ok(()),
        };
        let historical = input == ReplayInput::History;
        // What frees a live message from either wait sends a wake of its own.
        let waits = !historical && (fenced || !self.group_ready(group));
        let owner = self.delivery_owner(
            group,
            delivery.source.subscription_id.as_deref(),
            relay,
            route,
        );
        if historical {
            let Some(owner) = owner.as_ref() else {
                return Ok(());
            };
            let stream = &group.streams[owner];
            if stream.phase == ReplayAdmission::Dormant {
                // Expiry released a healthy peer, not this late stored range.
                self.abandon_stream(group_id, owner, ReplayAbandon::Lost);
                return Ok(());
            }
            if stream.phase == ReplayAdmission::Abandoned {
                self.record_loss(stream.since);
                return Ok(());
            }
            if stream.claims.contains(&id) {
                return Ok(());
            }
        } else if self.released.contains(&id) || group.live.contains(&id) {
            return Ok(());
        }
        if historical && self.native_owned(group_id, &id) {
            let owner = owner.as_ref().expect("validated historical owner");
            let stream = self
                .groups
                .get_mut(group_id)
                .expect("native group")
                .streams
                .get_mut(owner)
                .expect("native source");
            stream.observed = true;
            stream.claims.insert(id);
            self.wake_replay();
            return Ok(());
        }
        // Newly recovered history can precede a borrowed suffix. Revoke that
        // loan until the complete range can merge; already-owned aliases do not.
        if historical {
            self.ingress.invalidate_group(group_id);
        }
        let fresh = !group.events.contains_key(&id);
        let bytes = delivery.message.payload.len();
        let (items_available, bytes_available) = self.buffer_available();
        if fresh && (items_available == 0 || bytes > bytes_available) {
            if historical {
                if let Some(owner) = owner.as_ref() {
                    self.abandon_stream(group_id, owner, ReplayAbandon::Lost);
                }
            } else {
                let since = owner
                    .as_ref()
                    .map_or(0, |owner| self.groups[group_id].streams[owner].since);
                self.record_loss(since.min(delivery.message.timestamp.0));
            }
            return Ok(());
        }
        let live_seq = (!historical && fresh).then(|| self.next_live_seq());
        let group = self
            .groups
            .get_mut(group_id)
            .expect("destination group exists");
        let claimed = if historical {
            let Some(owner) = owner.as_ref() else {
                return Ok(());
            };
            let stream = group.streams.get_mut(owner).expect("history owner exists");
            stream.observed = true;
            stream.claims.insert(id)
        } else {
            group.live.insert(id)
        };
        if claimed && group.buffer_copy(id, delivery, true, ReplayFrameOrigin::Remote, live_seq) {
            self.buffered_items += 1;
            self.buffered_bytes += bytes;
            if fenced {
                self.fence_held_generation = self.fence_held_generation.wrapping_add(1);
            }
        }
        self.wake_staged(waits);
        Ok(())
    }

    fn buffer_available(&self) -> (usize, usize) {
        let (native_items, native_bytes) = self.ingress.held();
        let items = self.buffered_items + native_items;
        let bytes = self.buffered_bytes + native_bytes;
        // One pool for everything that waits, whatever the consumer holds
        // included, and as much again for inbox messages being handed out.
        (
            REPLAY_BUFFER_MAX_ITEMS
                .saturating_sub(items)
                .min((2 * REPLAY_BUFFER_MAX_ITEMS).saturating_sub(items + self.releasing_items)),
            REPLAY_BUFFER_MAX_BYTES
                .saturating_sub(bytes)
                .min((2 * REPLAY_BUFFER_MAX_BYTES).saturating_sub(bytes + self.releasing_bytes)),
        )
    }

    /// Queue every ready group range for the account's consumer, and take the
    /// staged inbox messages.
    fn take_ready_deliveries(&mut self) -> Vec<TransportDelivery> {
        self.admit_retained();
        self.queue_owner_batches();
        let deliveries = Vec::from(std::mem::take(&mut self.outbox));
        let bytes = deliveries
            .iter()
            .map(|delivery| delivery.message.payload.len())
            .sum::<usize>();
        self.buffered_items -= deliveries.len();
        self.buffered_bytes -= bytes;
        for delivery in &deliveries {
            let id = delivery
                .message
                .id
                .as_slice()
                .try_into()
                .expect("validated Nostr event id");
            self.pin_delivery(id, None);
        }
        self.releasing_items += deliveries.len();
        self.releasing_bytes += bytes;
        self.wake_replay();
        deliveries
    }

    fn remove_subscription(&mut self, id: &str) {
        let owners = self
            .groups
            .iter()
            .flat_map(|(group_id, group)| {
                group
                    .streams
                    .keys()
                    .filter(|owner| owner.request.as_ref() == id)
                    .map(|owner| (group_id.clone(), owner.clone()))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        // Owe any buffered history copy that only this retiring subscription's
        // unfinished streams claim when a replacement stream already asks for
        // it again, before abandoning those streams.
        self.owe_retired_subscription_history(id);
        // Decide every unavailable peer while all completed peers still exist.
        // Hash iteration order must not invent loss for an entirely silent peer.
        for (group_id, owner) in &owners {
            self.abandon_stream(group_id, owner, ReplayAbandon::Unfinished);
        }
        for (group_id, owner) in owners {
            let group = self
                .groups
                .get_mut(&group_id)
                .expect("retiring owner exists");
            if let Some(stream) = group.streams.remove(&owner) {
                // A fulfilled predecessor keeps its entire held range. Moving
                // a claim changes ownership, not the ciphertext body.
                let mut redundant = HashSet::new();
                for event in stream.claims {
                    if !group.ready_history.insert(event) {
                        redundant.insert(event);
                    }
                }
                self.drop_claims(&group_id, redundant);
            }
        }
        for group in self.groups.values_mut() {
            group.routes.remove(id);
        }
        let ended_live_tails: Vec<(String, RelayIndex)> = self
            .endpoint_deadlines
            .get(id)
            .into_iter()
            .flat_map(|relays| relays.iter())
            .filter(|(_, endpoint)| endpoint.has_standing_live_tail())
            .map(|(&relay, _)| (id.to_owned(), relay))
            .collect();
        self.record_live_tail_ended_units(&ended_live_tails, false);
        let native = self.subscriptions.remove(id).is_some();
        self.windows.remove(id);
        self.stored.remove(id);
        self.endpoint_deadlines.remove(id);
        self.request_groups.remove(id);
        self.groups
            .retain(|_, group| !group.routes.is_empty() || !group.events.is_empty());
        self.settle_replayed();
        if native {
            self.change_sources();
        } else {
            self.wake_replay();
        }
    }

    /// Restart `plane`'s REQs there; the other plane's may be on a connection
    /// of their own. `connection` is the one the relay client reports open now:
    /// every REQ a connection boundary restarts streams only while it stays open.
    fn restart_relay(
        &mut self,
        relay: RelayIndex,
        plane: TransportDeliveryPlane,
        restart: ReplayRestart,
        origin: ReplayOrigin,
        connected_at: Option<u64>,
        connection: Option<RelayConnection>,
    ) {
        let requests = self
            .subscriptions
            .iter()
            .filter(|(id, relays)| {
                self.plane(id) == plane
                    && relays
                        .get(&relay)
                        .is_some_and(|replay| *replay != RelayReplay::Refused)
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        let native = !requests.is_empty();
        for request in requests {
            match restart {
                ReplayRestart::ReceiverLoss => {
                    // A missing ordered payload invalidates this source; the
                    // recovery runner owns fetching that window again.
                    self.restart_request(&request, relay, ReplayStart::Gap);
                }
                ReplayRestart::Connection => {
                    // An initial boundary starts the waiting allowance, but
                    // must not undo a completed source.
                    let complete = self
                        .subscriptions
                        .get(&request)
                        .and_then(|relays| relays.get(&relay))
                        .is_some_and(|replay| replay.input_ended());
                    if (origin == ReplayOrigin::Changed || !complete)
                        && self
                            .restart_request(&request, relay, ReplayStart::Connection)
                            .is_some()
                        && let Some(endpoint) = self
                            .endpoint_deadlines
                            .get_mut(&request)
                            .and_then(|relays| relays.get_mut(&relay))
                    {
                        if let Some(connected_at) = connected_at {
                            // Both bound every query on this connection from below.
                            endpoint.requested_at = endpoint.requested_at.max(connected_at);
                        }
                        endpoint.connection = connection;
                    }
                }
            }
        }
        if native {
            self.change_sources();
        }
    }

    fn fail_execution(&mut self) {
        if !self.outbox.is_empty()
            || self.groups.values().any(|group| {
                group
                    .events
                    .iter()
                    .any(|(id, event)| !event.retained && !self.native_ids.contains_key(id))
            })
            || self
                .unplaced
                .keys()
                .any(|id| !self.native_ids.contains_key(id))
        {
            self.record_loss(self.retained_since.unwrap_or(0));
        }
        self.retain_supplements();
        self.unplaced
            .retain(|id, _| self.native_ids.contains_key(id));
        let mut ended_live_tails = Vec::new();
        for (id, relays) in &mut self.endpoint_deadlines {
            for (&relay, endpoint) in relays {
                if endpoint.drop_boundary() {
                    ended_live_tails.push((id.clone(), relay));
                }
                endpoint.deadline = None;
            }
        }
        self.record_live_tail_ended_units(&ended_live_tails, false);
        for replay in self
            .subscriptions
            .values_mut()
            .flat_map(HashMap::values_mut)
        {
            if *replay != RelayReplay::Refused {
                *replay = RelayReplay::Incomplete;
            }
        }
        for group in self.groups.values_mut() {
            for stream in group.streams.values_mut() {
                stream.phase = ReplayAdmission::Abandoned;
                stream.claims.clear();
            }
            group.events.clear();
            group.live.clear();
            group.ready_history.clear();
        }
        self.outbox.clear();
        self.deadlines.clear();
        self.buffered_items = 0;
        self.buffered_bytes = 0;
        self.releasing_items = 0;
        self.releasing_bytes = 0;
        self.inbox_placements = 0;
        self.flushing = false;
        self.settle_replayed();
        self.wake_replay();
    }

    /// Start a new serial for one relay's source of an activation REQ. `None`
    /// when the relay refused the REQ or the adapter does not track it.
    fn restart_request(&mut self, id: &str, relay: RelayIndex, restart: ReplayStart) -> Option<()> {
        if self.subscriptions.get(id)?.get(&relay)? == &RelayReplay::Refused {
            return None;
        }
        self.windows.get(id)?;
        self.source_serial += 1;
        let serial = self.source_serial;
        let deadline = tokio::time::Instant::now() + REPLAY_WAIT_LIMIT;
        let owners = self
            .request_groups
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|group_id| self.groups.get(group_id).map(|group| (group_id, group)))
            .flat_map(|(group_id, group)| {
                let complete = group
                    .streams
                    .iter()
                    .filter(|(owner, _)| owner.request.as_ref() == id && owner.relay == relay)
                    .all(|(_, stream)| stream.phase == ReplayAdmission::Complete);
                group
                    .streams
                    .keys()
                    .filter(|owner| owner.request.as_ref() == id && owner.relay == relay)
                    .map(|owner| (group_id.clone(), owner.clone(), complete))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        for (group_id, owner, complete) in owners {
            let observed = self
                .groups
                .get(&group_id)
                .and_then(|group| group.streams.get(&owner))
                .is_some_and(|stream| stream.observed || !stream.claims.is_empty())
                || self
                    .stored
                    .get(id)
                    .and_then(|relays| relays.get(&relay))
                    .is_some_and(|stored| stored.tally().events > 0);
            if observed || restart == ReplayStart::Gap {
                self.abandon_stream(
                    &group_id,
                    &owner,
                    if complete {
                        ReplayAbandon::Unfinished
                    } else {
                        ReplayAbandon::Interrupted
                    },
                );
            }
            let group = self
                .groups
                .get_mut(&group_id)
                .expect("restarting source exists");
            let stream = group
                .streams
                .get_mut(&owner)
                .expect("restarting history exists");
            let mut redundant = HashSet::new();
            for event in std::mem::take(&mut stream.claims) {
                if !group.ready_history.insert(event) {
                    redundant.insert(event);
                }
            }
            stream.observed = false;
            stream.phase = match restart {
                ReplayStart::Connection => ReplayAdmission::Waiting,
                // Nothing on this source is admitted until the runner
                // fetches the window again.
                ReplayStart::Gap => ReplayAdmission::Abandoned,
            };
            stream.deadline = deadline;
            stream.serial = serial;
            self.ingress.invalidate_group(&group_id);
            self.drop_claims(&group_id, redundant);
            if restart == ReplayStart::Connection {
                self.deadlines
                    .entry(deadline)
                    .or_default()
                    .push((group_id, owner));
            }
        }
        let ended = restart == ReplayStart::Gap
            && (self
                .subscriptions
                .get(id)
                .and_then(|relays| relays.get(&relay))
                == Some(&RelayReplay::Eose)
                || self
                    .stored
                    .get(id)
                    .and_then(|relays| relays.get(&relay))
                    .is_some_and(StoredReply::wire_ended));
        let mut stored = StoredReply::default();
        if ended {
            stored.end_on_wire();
        }
        self.stored.get_mut(id)?.insert(relay, stored);
        let endpoint = self.endpoint_deadlines.get_mut(id)?.get_mut(&relay)?;
        let dropped_live = endpoint.drop_boundary();
        endpoint.reply_source = ReplayReplySource::Resent;
        endpoint.wants_auth = false;
        endpoint.deadline = (restart == ReplayStart::Connection).then_some(deadline);
        endpoint.serial = serial;
        *self.replay_mut(id, relay)? = match restart {
            ReplayStart::Connection => RelayReplay::Awaiting,
            ReplayStart::Gap => RelayReplay::Incomplete,
        };
        if dropped_live {
            self.record_live_tail_ended_units(&[(id.to_owned(), relay)], false);
        }
        self.settle_replayed();
        self.wake_replay();
        Some(())
    }

    fn snapshot(&self) -> AccountSubscriptionEose {
        self.snapshot_with(|replay| replay == RelayReplay::Eose)
    }

    fn input_snapshot(&self) -> AccountSubscriptionInput {
        let progress = self.snapshot_with(RelayReplay::input_ended);
        // An incomplete reply stays so until its relay reconnects, and only the
        // recovery runner fetches its window again: a drain that waited for it
        // would wait in full every time (mdk#4967).
        let incomplete = if self.outbox.is_empty() && self.inbox_placements == 0 {
            self.subscriptions
                .values()
                .flat_map(HashMap::values)
                .filter(|replay| **replay == RelayReplay::Incomplete)
                .count()
        } else {
            0
        };
        AccountSubscriptionInput {
            complete: progress.complete(),
            settled: AccountSubscriptionEose {
                relay_subscription_attempts_refused: progress.relay_subscription_attempts_refused
                    + incomplete,
                ..progress
            }
            .settled(),
            any: progress.any(),
        }
    }

    fn subscriptions_reusable(
        &self,
        state: &AdapterState,
        account_id: &MemberId,
        require_complete: bool,
    ) -> bool {
        if self.subscriptions.is_empty() {
            return false;
        }
        if require_complete && !self.input_snapshot().complete {
            return false;
        }
        self.subscriptions.iter().all(|(id, relays)| {
            !relays.is_empty()
                && relays.iter().all(|(relay, replay)| {
                    if matches!(replay, RelayReplay::Refused | RelayReplay::Incomplete) {
                        return false;
                    }
                    let Some(endpoint) = self
                        .endpoint_deadlines
                        .get(id)
                        .and_then(|endpoints| endpoints.get(relay))
                    else {
                        return false;
                    };
                    let req_intact = if replay.input_ended() {
                        // A post-EOSE `CLOSED` (dropped or pending recount) clears
                        // `live_count`, and a NIP-67 `auth` (or empty `more`) hint
                        // marks `withheld`, while historical `input_ended()` stays true.
                        endpoint.live_count.is_some_and(|count| !count.withheld)
                    } else {
                        !matches!(endpoint.reply_source, ReplayReplySource::Stopped)
                    };
                    // Require a recorded, still-matching connection (matching
                    // `ReplayEndpointView::streaming()`): an unknown original
                    // connection cannot prove the REQ is still live.
                    req_intact
                        && endpoint.connection.is_some_and(|connection| {
                            state.relay_connection(account_id, *relay, self.plane(id))
                                == Some(connection)
                        })
                })
        })
    }

    /// Whether `id` finished stored replay cleanly on every relay, admitted
    /// every stored event at adapter ingress, and still has a live non-withheld
    /// subscription on the same connection (when the relay client tracks it).
    ///
    /// Note that `request_admitted` treats fence-held claims
    /// (`group.holds_id(claim)`) as range-complete even before `ack_placement`.
    /// That is safe for compaction because `remove_subscription` transfers
    /// `stream.claims` into `group.ready_history` and `transport-nostr` caps
    /// `sync.since` at `fence_held_since`, so compaction neither drops held
    /// frames nor advances past them.
    fn batch_settled(&self, state: &AdapterState, account_id: &MemberId, id: &str) -> bool {
        let Some(relays) = self.subscriptions.get(id) else {
            return false;
        };
        if relays.is_empty() {
            return false;
        }
        if self.request_groups.get(id).is_some_and(|req_groups| {
            self.unplaced
                .values()
                .any(|groups| groups.iter().any(|group_id| req_groups.contains(group_id)))
        }) {
            return false;
        }
        relays.iter().all(|(relay, replay)| {
            if *replay != RelayReplay::Eose || !self.request_admitted(id, Some(*relay)) {
                return false;
            }
            let Some(endpoint) = self
                .endpoint_deadlines
                .get(id)
                .and_then(|endpoints| endpoints.get(relay))
            else {
                return false;
            };
            endpoint.boundary_admitted
                && endpoint.live_count.is_some_and(|count| !count.withheld)
                && endpoint.connection.is_none_or(|connection| {
                    state.relay_connection(account_id, *relay) == Some(connection)
                })
        })
    }

    /// Whether `id` is still awaiting its first stored event or EOSE on every
    /// relay (so folding it into a replacement batch re-downloads zero stored
    /// events).
    fn batch_empty_awaiting(&self, id: &str) -> bool {
        let Some(relays) = self.subscriptions.get(id) else {
            return false;
        };
        if relays.is_empty() {
            return false;
        }
        relays.iter().all(|(relay, replay)| {
            if *replay != RelayReplay::Awaiting {
                return false;
            }
            let no_stored = self
                .stored
                .get(id)
                .and_then(|stored| stored.get(relay))
                .is_none_or(|stored| stored.tally().events == 0);
            let no_live_count = self
                .endpoint_deadlines
                .get(id)
                .and_then(|endpoints| endpoints.get(relay))
                .is_none_or(|endpoint| endpoint.live_count.is_none());
            no_stored && no_live_count
        })
    }

    fn group_input_snapshots(&self) -> HashMap<GroupId, AccountSubscriptionInput> {
        let mut snapshots = HashMap::with_capacity(self.groups.len());
        for (group_id, group) in &self.groups {
            let mut progress = AccountSubscriptionEose::default();
            for id in group.routes.keys() {
                let Some(relays) = self.subscriptions.get(id) else {
                    continue;
                };
                progress.subscriptions += 1;
                let eose = relays
                    .iter()
                    .filter(|(relay, replay)| {
                        replay.input_ended()
                            && self.group_request_admitted(id, group_id, Some(**relay))
                    })
                    .count();
                let refused = relays
                    .values()
                    .filter(|replay| **replay == RelayReplay::Refused)
                    .count();
                progress.relay_subscription_attempts += relays.len();
                progress.relay_subscription_attempts_with_eose += eose;
                progress.relay_subscription_attempts_refused += refused;
                progress.with_eose += usize::from(eose > 0);
                progress.subscriptions_refused +=
                    usize::from(!relays.is_empty() && refused == relays.len());
            }
            if progress.subscriptions > 0 {
                snapshots.insert(
                    group_id.clone(),
                    AccountSubscriptionInput {
                        complete: progress.complete(),
                        settled: progress.settled(),
                        any: progress.any(),
                    },
                );
            }
        }
        snapshots
    }

    fn snapshot_with(&self, ended: impl Fn(RelayReplay) -> bool) -> AccountSubscriptionEose {
        let mut progress = AccountSubscriptionEose {
            subscriptions: self.subscriptions.len(),
            ..AccountSubscriptionEose::default()
        };
        for (id, relays) in &self.subscriptions {
            let eose = relays
                .iter()
                .filter(|(relay, replay)| {
                    ended(**replay) && self.request_admitted(id, Some(**relay))
                })
                .count();
            let refused = relays
                .values()
                .filter(|replay| **replay == RelayReplay::Refused)
                .count();
            progress.relay_subscription_attempts += relays.len();
            progress.relay_subscription_attempts_with_eose += eose;
            progress.relay_subscription_attempts_refused += refused;
            progress.with_eose += usize::from(eose > 0);
            progress.subscriptions_refused +=
                usize::from(!relays.is_empty() && refused == relays.len());
        }
        progress
    }

    fn record_stored_event(&mut self, id: &str, relay: RelayIndex, created_at: u64) {
        self.expire_replay(tokio::time::Instant::now());
        let stored = if self
            .subscriptions
            .get(id)
            .and_then(|relays| relays.get(&relay))
            == Some(&RelayReplay::Awaiting)
        {
            let StoredReply::Receiving(tally) = self
                .stored
                .entry(id.to_owned())
                .or_default()
                .entry(relay)
                .or_default()
            else {
                return;
            };
            tally
        } else if let Some(recount) = self
            .endpoint_deadlines
            .get_mut(id)
            .and_then(|relays| relays.get_mut(&relay))
            .and_then(ReplayEndpoint::recount_mut)
        {
            recount
        } else {
            return;
        };
        stored.record(created_at);
    }

    #[cfg(test)]
    fn record_eose(&mut self, id: &str, relay: RelayIndex) {
        self.record_eose_reply(id, relay, EoseReply::default());
    }

    /// Record `relay`'s EOSE for `id`, with what the wire and the EOSE frame
    /// showed of the reply.
    fn record_eose_reply(&mut self, id: &str, relay: RelayIndex, reply: EoseReply) {
        if !self
            .subscriptions
            .get(id)
            .is_some_and(|relays| relays.contains_key(&relay))
        {
            return;
        }
        let stored = self
            .stored
            .entry(id.to_owned())
            .or_default()
            .entry(relay)
            .or_default()
            .end_on_wire();
        let discarded = self.groups.values().any(|group| {
            group.streams.iter().any(|(owner, stream)| {
                owner.request.as_ref() == id
                    && owner.relay == relay
                    && stream.phase == ReplayAdmission::Abandoned
            })
        });
        if discarded {
            if let Some(replay) = self.replay_mut(id, relay)
                && *replay != RelayReplay::Refused
            {
                *replay = RelayReplay::Incomplete;
            }
            // A copy owed here that this reply did not bring is lost, though
            // its peers still wait.
            self.settle_replayed();
            return;
        }
        let now = self.wall_clock.now_secs();
        let Some(replay) = self.replay_mut(id, relay) else {
            return;
        };
        if *replay != RelayReplay::Awaiting {
            // A REQ the SDK sent again after a kept `CLOSED` counts afresh.
            if self
                .endpoint_deadlines
                .get_mut(id)
                .and_then(|relays| relays.get_mut(&relay))
                .is_some_and(|endpoint| endpoint.finish_recount(reply, now))
            {
                self.arm_fence(id, relay);
            }
            return;
        }
        if let Some(endpoint) = self
            .endpoint_deadlines
            .get_mut(id)
            .and_then(|relays| relays.get_mut(&relay))
            .filter(|endpoint| !matches!(endpoint.reply_source, ReplayReplySource::Stopped))
        {
            endpoint.install_live_count(endpoint.eose_count(stored, reply, now));
            self.arm_fence(id, relay);
        }
        let Some(replay) = self.replay_mut(id, relay) else {
            return;
        };
        *replay = stored.original_window(reply);
        for group in self.groups.values_mut() {
            for (owner, stream) in &mut group.streams {
                if owner.request.as_ref() != id
                    || owner.relay != relay
                    || !matches!(
                        stream.phase,
                        ReplayAdmission::Waiting | ReplayAdmission::Dormant
                    )
                {
                    continue;
                }
                stream.phase = ReplayAdmission::Complete;
            }
        }
        // A copy owed here that this reply did not bring is lost.
        self.settle_replayed();
        if let Some(endpoint) = self
            .endpoint_deadlines
            .get_mut(id)
            .and_then(|relays| relays.get_mut(&relay))
        {
            endpoint.deadline = None;
        }
        self.refresh_boundaries();
        // Apply this ordered EOF before peers at the same deadline expire.
        self.expire_replay(tokio::time::Instant::now());
        self.wake_replay();
    }

    fn record_refusal(
        &mut self,
        id: &str,
        relay: RelayIndex,
        disposition: SubscriptionRefusalDisposition,
    ) {
        // Past `Awaiting`, the restored reply's stored events no longer count
        // through `stored`.
        let after_eose = self
            .subscriptions
            .get(id)
            .and_then(|relays| relays.get(&relay))
            .is_some_and(|replay| *replay != RelayReplay::Awaiting);
        // The REQ no longer streams live on this relay, even after EOSE,
        // until the SDK sends a kept one again.
        let mut ended_live_count = false;
        if let Some(endpoint) = self
            .endpoint_deadlines
            .get_mut(id)
            .and_then(|relays| relays.get_mut(&relay))
        {
            ended_live_count = if disposition == SubscriptionRefusalDisposition::Pending {
                endpoint.hold_live_count(after_eose)
            } else {
                endpoint.end_live_count()
            };
        }
        self.prune_fence_armings();
        if ended_live_count {
            self.record_live_tail_ended_units(&[(id.to_owned(), relay)], true);
        }
        // The restored reply counts alone: what the closed one sent says
        // nothing of the time it was closed.
        if disposition == SubscriptionRefusalDisposition::Pending
            && !after_eose
            && let Some(stored) = self
                .stored
                .get_mut(id)
                .and_then(|relays| relays.get_mut(&relay))
        {
            *stored = StoredReply::default();
        }
        let Some(replay) = self.replay_mut(id, relay) else {
            return;
        };
        if matches!(
            *replay,
            RelayReplay::Eose | RelayReplay::Delegated | RelayReplay::Refused
        ) {
            return;
        }
        if disposition == SubscriptionRefusalDisposition::Pending {
            return;
        }
        *replay = RelayReplay::Refused;
        if let Some(endpoint) = self
            .endpoint_deadlines
            .get_mut(id)
            .and_then(|relays| relays.get_mut(&relay))
        {
            endpoint.deadline = None;
        }
        let owners = self
            .groups
            .iter()
            .flat_map(|(group_id, group)| {
                group
                    .streams
                    .keys()
                    .filter(|owner| owner.request.as_ref() == id && owner.relay == relay)
                    .map(|owner| (group_id.clone(), owner.clone()))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        for (group_id, owner) in owners {
            self.abandon_stream(&group_id, &owner, ReplayAbandon::Interrupted);
        }
        self.settle_replayed();
        self.change_sources();
    }

    fn note_wants_auth(&mut self, id: &str, relay: RelayIndex) {
        if let Some(endpoint) = self
            .endpoint_deadlines
            .get_mut(id)
            .and_then(|relays| relays.get_mut(&relay))
        {
            endpoint.wants_auth = true;
        }
    }

    /// `relay` serves none of the group REQs it closed for want of AUTH on
    /// this connection: their reply stays incomplete until it reconnects.
    fn stop_awaiting_auth(&mut self, relay: RelayIndex) {
        let mut closed = HashSet::new();
        for (id, relays) in &mut self.endpoint_deadlines {
            let Some(endpoint) = relays.get_mut(&relay) else {
                continue;
            };
            let Some(replay) = self
                .subscriptions
                .get_mut(id)
                .and_then(|relays| relays.get_mut(&relay))
            else {
                continue;
            };
            if endpoint.wants_auth
                && *replay == RelayReplay::Awaiting
                && request_plane(&self.windows, id) == TransportDeliveryPlane::Group
            {
                *replay = RelayReplay::Incomplete;
                endpoint.deadline = None;
                closed.insert(id.clone());
            }
        }
        if closed.is_empty() {
            return;
        }
        let owners = self
            .groups
            .iter()
            .flat_map(|(group_id, group)| {
                group
                    .streams
                    .keys()
                    .filter(|owner| owner.relay == relay && closed.contains(owner.request.as_ref()))
                    .map(|owner| (group_id.clone(), owner.clone()))
            })
            .collect::<Vec<_>>();
        for (group_id, owner) in owners {
            self.abandon_stream(&group_id, &owner, ReplayAbandon::Unfinished);
        }
        self.settle_replayed();
        self.change_sources();
    }

    fn replay_mut(&mut self, id: &str, relay: RelayIndex) -> Option<&mut RelayReplay> {
        self.subscriptions
            .get_mut(id)
            .and_then(|relays| relays.get_mut(&relay))
    }

    fn expire_replay(&mut self, now: tokio::time::Instant) {
        while self
            .deadlines
            .first_key_value()
            .is_some_and(|(deadline, _)| *deadline <= now)
        {
            let Some((deadline, owners)) = self.deadlines.pop_first() else {
                break;
            };
            for (group_id, owner) in owners {
                let expired = self
                    .groups
                    .get(&group_id)
                    .and_then(|group| group.streams.get(&owner))
                    .is_some_and(|stream| {
                        stream.deadline == deadline && stream.phase == ReplayAdmission::Waiting
                    });
                if expired {
                    self.abandon_stream(&group_id, &owner, ReplayAbandon::Unfinished);
                }
            }
        }
        for relays in self.endpoint_deadlines.values_mut() {
            for endpoint in relays.values_mut() {
                if endpoint.deadline.is_none_or(|deadline| deadline > now) {
                    continue;
                }
                endpoint.deadline = None;
            }
        }
        self.settle_replayed();
    }
}

/// An account's subscription refusals awaiting the next forensic drain,
/// coalesced and bounded by [`SUBSCRIPTION_REFUSAL_REPORT_LIMIT`].
#[derive(Default)]
struct PendingSubscriptionRefusals {
    reports: Vec<SubscriptionRefusalReport>,
    dropped: u64,
}

impl PendingSubscriptionRefusals {
    fn record(
        &mut self,
        route_kind: SubscriptionRouteKind,
        endpoint: &TransportEndpoint,
        refusal: SubscriptionRefusal,
    ) {
        if let Some(report) = self.reports.iter_mut().find(|report| {
            report.route_kind == route_kind
                && report.endpoint == *endpoint
                && report.category == refusal.category
                && report.disposition == refusal.disposition
        }) {
            report.count = report.count.saturating_add(1);
        } else if self.reports.len() < SUBSCRIPTION_REFUSAL_REPORT_LIMIT {
            self.reports.push(SubscriptionRefusalReport {
                route_kind,
                endpoint: endpoint.clone(),
                category: refusal.category,
                disposition: refusal.disposition,
                count: 1,
            });
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

/// A stored routing endpoint paired with its parsed/canonical `RelayUrl`, cached
/// once when the route index is built so `routes_for` never re-parses the same
/// verbatim signed endpoint on every inbound event (#698/#752). The verbatim
/// string is preserved untouched (the signed-routing invariant); `parsed` is a
/// read-side accelerator (`None` for a non-relay endpoint that fails to parse).
#[derive(Clone)]
struct CanonicalEndpoint {
    verbatim: TransportEndpoint,
    parsed: Option<RelayUrl>,
}

impl CanonicalEndpoint {
    fn new(endpoint: &TransportEndpoint) -> Self {
        Self {
            parsed: RelayUrl::parse(endpoint.as_str()).ok(),
            verbatim: endpoint.clone(),
        }
    }

    /// Compare this stored route endpoint against the endpoint an inbound event
    /// arrived on, normalization-safe and without re-parsing either side.
    ///
    /// Routing must not depend on callers pre-canonicalizing relay URLs. Inbound
    /// endpoints are built from a parsed nostr `RelayUrl` (`sdk_client`), while
    /// stored group/inbox endpoints carry the verbatim signed routing strings
    /// (`marmot.transport.nostr.routing.v1`), which are intentionally never
    /// rewritten. A raw `==` therefore drops events whenever the two differ only
    /// by a `url`-canonicalizable detail (trailing slash, host case, default
    /// port, percent-encoding) — see mdk#482.
    ///
    /// Fast path is byte equality against the verbatim string. Otherwise both
    /// sides are compared by their cached/parsed `RelayUrl` value, folding those
    /// canonicalization differences together. If either side has no parse (e.g. a
    /// non-Nostr transport endpoint), fall back to byte inequality so behavior is
    /// never looser than exact match. Read-side only; the verbatim stored string
    /// is left untouched, preserving the signed-routing invariant.
    fn matches(&self, endpoint: &TransportEndpoint, parsed_endpoint: Option<&RelayUrl>) -> bool {
        if self.verbatim == *endpoint {
            return true;
        }
        match (self.parsed.as_ref(), parsed_endpoint) {
            (Some(stored), Some(inbound)) => stored == inbound,
            _ => false,
        }
    }
}

/// A group-delivery route resolved by `transport_group_id`, with its endpoints
/// pre-canonicalized. Entries in the [`AdapterState::by_transport_group`] index.
#[derive(Clone)]
struct GroupRouteEntry {
    account_id: MemberId,
    group_id: GroupId,
    endpoints: Vec<CanonicalEndpoint>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplayEpochState {
    /// Observed before `account_replay_coverage` existed for this account.
    /// An equal-epoch notification once coverage is installed promotes it to
    /// `Active`.
    PreActivation,
    /// Bound to the account's live replay coverage.
    Active,
    /// Preserved across `deactivate_account` so stale queued frames from the
    /// deactivated reader (`epoch < previous.epoch`) are still rejected, while
    /// an equal-epoch queued frame cannot prematurely re-activate the old
    /// reader before the new SDK reader emits its initial `Connected` boundary.
    Deactivated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReplayEpochWatermark {
    epoch: [u64; 2],
    state: ReplayEpochState,
    /// The relay refused the group session's AUTH on this connection.
    auth_refused: bool,
}

#[derive(Default)]
struct AdapterState {
    /// Read for each live REQ's current connection (see
    /// [`NostrRelayClient::relay_connection`]); none only in a bare state.
    relay_client: Option<Arc<dyn NostrRelayClient>>,
    accounts: HashMap<MemberId, AccountRoutes>,
    /// Endpoint-level EOSE proof for the route snapshot issued by the most
    /// recent activation of each account. This is intentionally independent of
    /// `accounts`, whose live group routes may change during the drain.
    account_replay_coverage: HashMap<MemberId, AccountReplayCoverage>,
    replay_ingresses: HashMap<MemberId, Arc<replay_ingress::ReplayIngressState>>,
    replay_losses: Arc<ReplayLosses>,
    /// Retained across account activation so queued old SDK generations fail closed.
    /// Each session to a relay has its own.
    replay_epochs: HashMap<ReplayWatermarkKey, ReplayEpochWatermark>,
    /// Highest activation attempt ever issued for each account in this process.
    ///
    /// Deliberately never cleared — not by `deactivate`, not by the failed
    /// activation rollback. Both drop the account's routes while the relay
    /// sockets stay open and the superseded attempt's REQs keep streaming, so
    /// recovering the ordinal from the routes would hand the next activation
    /// the ids its predecessor is still using. Bounded by the number of distinct
    /// accounts activated in this process.
    activation_attempt_high_water: HashMap<MemberId, SubscriptionAttempt>,
    /// Per-account ended live-tail watermark and bounded unit log.
    /// Deliberately retained across `deactivate`, failed-activation rollback,
    /// and route replacement so `live_tail_ended_generation` never resets to a
    /// generation the owner already observed.
    ended_live_tails: HashMap<MemberId, Arc<std::sync::Mutex<LiveTailEndedLog>>>,
    /// Accounts whose owner fences their groups' live frames. Survives
    /// account replacement, so an activation's first counts arm fences.
    replay_fencing: HashSet<MemberId>,
    source_clock: Arc<std::sync::atomic::AtomicU64>,
    /// Derived accelerator for `routes_for` group delivery (#698/#752): maps a
    /// `transport_group_id` to its candidate routes, so an inbound group event is
    /// resolved in O(matching groups) instead of scanning O(accounts × groups)
    /// every event (attacker-floodable). Rebuilt wholesale from `accounts` (the
    /// authoritative signed-routing state) at every committed mutation. Group
    /// sync may append only missing pre-REQ routes while a subscribe batch is in
    /// flight; both success and failure rebuild the index before returning.
    by_transport_group: HashMap<Vec<u8>, Vec<GroupRouteEntry>>,
    /// Owning account of each group REQ a sync has sent but not yet committed
    /// to `accounts`, so a relay's `CLOSED` inside the subscribe window still
    /// finds a live REQ. Cleared on commit and rollback.
    staged_group_subscriptions: HashMap<String, MemberId>,
    /// Unconfirmed relay unsubscribes retained until teardown succeeds.
    /// Routing state (`accounts`/`by_transport_group`) already reflects the
    /// removal; these are relay-side cleanups only, drained on later
    /// `sync_account_groups` calls (never a reason to fail a sync).
    pending_unsubscribes: Vec<NostrSubscription>,
    metrics: NostrAdapterMetrics,
    relay_index: RelayIndexRegistry,
    telemetry: RelayDeliveryTelemetry,
    sync: RelaySyncTelemetry,
    recovery: RelayRecoveryTelemetry,
    wall_clock: WallClockSource,
}

impl AdapterState {
    /// The connection `account`'s `plane` REQs to `relay` are open on now.
    fn relay_connection(
        &self,
        account: &MemberId,
        relay: RelayIndex,
        plane: TransportDeliveryPlane,
    ) -> Option<RelayConnection> {
        let client = self.relay_client.as_ref()?;
        client.relay_connection(account, self.relay_index.resolve(relay)?, plane)
    }

    /// Rebuild the derived `by_transport_group` index from the authoritative
    /// `accounts` routing state. Called after every mutation so the index cannot
    /// drift from signed ordinary and temporary maintenance routes (#698/#752).
    fn rebuild_transport_group_index(&mut self) {
        let mut index: HashMap<Vec<u8>, Vec<GroupRouteEntry>> = HashMap::new();
        for (account_id, routes) in &self.accounts {
            for group in &routes.groups {
                index
                    .entry(group.transport_group_id.clone())
                    .or_default()
                    .push(GroupRouteEntry {
                        account_id: account_id.clone(),
                        group_id: group.group_id.clone(),
                        endpoints: group.endpoints.iter().map(CanonicalEndpoint::new).collect(),
                    });
            }
        }
        self.by_transport_group = index;
    }

    /// Add the endpoint coverage needed by new group REQs without replacing
    /// any live route. Existing coverage is skipped (including canonical URL
    /// matches), preventing duplicate account deliveries during the staging
    /// window. A later index rebuild commits or discards these entries.
    fn stage_group_routes(&mut self, subscriptions: &[NostrSubscription]) {
        for subscription in subscriptions {
            let NostrSubscription::Group {
                account_id,
                group_id,
                transport_group_id,
                endpoints,
                ..
            } = subscription
            else {
                continue;
            };
            let entries = self
                .by_transport_group
                .entry(transport_group_id.clone())
                .or_default();
            let staged_endpoints = endpoints
                .iter()
                .filter(|endpoint| {
                    let parsed_endpoint = RelayUrl::parse(endpoint.as_str()).ok();
                    !entries.iter().any(|entry| {
                        &entry.account_id == account_id
                            && &entry.group_id == group_id
                            && entry.endpoints.iter().any(|candidate| {
                                candidate.matches(endpoint, parsed_endpoint.as_ref())
                            })
                    })
                })
                .map(CanonicalEndpoint::new)
                .collect::<Vec<_>>();
            if !staged_endpoints.is_empty() {
                entries.push(GroupRouteEntry {
                    account_id: account_id.clone(),
                    group_id: group_id.clone(),
                    endpoints: staged_endpoints,
                });
            }
        }
    }

    fn activate(
        &mut self,
        activation: TransportAccountActivation,
        replaced: usize,
        attempt: SubscriptionAttempt,
        routes: &[NostrSubscription],
        batches: &[NostrSubscription],
    ) {
        self.metrics.subscriptions_created += 1 + batches.len();
        self.metrics.subscriptions_removed += replaced;
        // Raise the high-water mark before the routes take a copy of it: the
        // routes are the reconstruction source for `account_subscription_ids`,
        // the high-water map is what survives their removal.
        self.activation_attempt_high_water
            .insert(activation.account_id.clone(), attempt);
        self.accounts.insert(
            activation.account_id,
            AccountRoutes {
                inbox_endpoints: activation
                    .inbox_endpoints
                    .iter()
                    .map(CanonicalEndpoint::new)
                    .collect(),
                groups: activation.group_subscriptions,
                group_since: issued_group_since(routes).collect(),
                attempt,
                batches: batches.to_vec(),
                next_batch: u32::try_from(batches.len()).unwrap_or(u32::MAX),
                retry_repacks: false,
                reissue_routes: HashSet::new(),
                activation_committed: false,
            },
        );
        self.rebuild_transport_group_index();
    }

    /// Commit the family repacks of a group sync whose batches all went out
    /// (`committed`, in `repacks` order): their routes, the floor each was
    /// issued at, and the batches that now carry them. A repack that did not
    /// commit leaves its families as they were: their live batches keep
    /// carrying their routes at their floors, a route it removed among them,
    /// and a route it would have added stays out. The account is then marked
    /// for the next sync to try those repacks again. Returns the batches the
    /// committed repacks replace, for the caller to close.
    fn commit_group_sync(
        &mut self,
        sync: TransportGroupSync,
        repacks: &[FamilyRepack],
        committed: &[bool],
        preserve_retry_repacks: bool,
    ) -> Vec<NostrSubscription> {
        let Some(account) = self.accounts.get_mut(&sync.account_id) else {
            return Vec::new();
        };
        let account_id = &sync.account_id;
        let mut replaced = Vec::new();
        let mut created = 0;
        let mut not_added = HashSet::new();
        let mut not_removed = HashSet::new();
        for (repack, committed) in repacks.iter().zip(committed) {
            if !committed {
                not_added.extend(repack.added.iter().cloned());
                not_removed.extend(repack.removed.iter().cloned());
                continue;
            }
            let replaced_ids = repack
                .replaced
                .iter()
                .map(NostrSubscription::subscription_id)
                .collect::<HashSet<_>>();
            account
                .batches
                .retain(|batch| !replaced_ids.contains(&batch.subscription_id()));
            account.batches.extend(repack.batches.iter().cloned());
            account
                .group_since
                .extend(issued_group_since(&repack.routes));
            for route in &repack.routes {
                if let NostrSubscription::Group {
                    transport_group_id, ..
                } = route
                    && let Ok(id) = <[u8; 32]>::try_from(transport_group_id.as_slice())
                {
                    account.reissue_routes.remove(&id);
                }
            }
            replaced.extend(repack.replaced.iter().cloned());
            created += repack.batches.len();
        }
        let mut groups = sync
            .group_subscriptions
            .into_iter()
            .filter(|group| !not_added.contains(&group_route_key(account_id, group)))
            .collect::<Vec<_>>();
        groups.extend(
            account
                .groups
                .iter()
                .filter(|group| not_removed.contains(&group_route_key(account_id, group)))
                .cloned(),
        );
        let live = groups
            .iter()
            .map(|group| group_route_key(account_id, group))
            .collect::<HashSet<_>>();
        let live_route_ids = groups
            .iter()
            .filter_map(|group| <[u8; 32]>::try_from(group.transport_group_id.as_slice()).ok())
            .collect::<HashSet<_>>();
        account.group_since.retain(|route, _| live.contains(route));
        account
            .reissue_routes
            .retain(|route_id| live_route_ids.contains(route_id));
        account.groups = groups;
        account.retry_repacks = if preserve_retry_repacks {
            account.retry_repacks || committed.contains(&false)
        } else {
            committed.contains(&false)
        };
        self.metrics.subscriptions_created += created;
        self.rebuild_transport_group_index();
        replaced
    }

    /// Add a repack's batches to the account's replay coverage before their
    /// REQs go out, as activation does, so a relay's stored events, EOSE or
    /// refusal for them count however soon they arrive. Until the sync
    /// commits, the batches they replace stay in coverage too, which only
    /// asks more of it.
    fn stage_replay_batches(&mut self, account_id: &MemberId, batches: &[NostrSubscription]) {
        for batch in batches {
            self.stage_replay_subscription(account_id, batch, batch.subscription_id());
        }
    }

    fn stage_replay_subscription(
        &mut self,
        account_id: &MemberId,
        subscription: &NostrSubscription,
        id: String,
    ) {
        let relays = subscription
            .endpoints()
            .iter()
            .map(|endpoint| (self.relay_index.index_for(endpoint), RelayReplay::Awaiting))
            .collect::<HashMap<_, _>>();
        let connections = relays
            .keys()
            .filter_map(|relay| {
                let connection = self.relay_connection(account_id, *relay, subscription.plane())?;
                Some((*relay, connection))
            })
            .collect();
        if let Some(coverage) = self.account_replay_coverage.get_mut(account_id) {
            coverage.add_subscription(id, subscription, relays, &connections);
        }
    }

    /// Drop a repack's staged batches from replay coverage when its sync
    /// failed or was cancelled before committing them. A sync cancelled after
    /// its commit keeps them: they are live.
    fn retire_unlive_replay_batches(
        &mut self,
        account_id: &MemberId,
        batches: &[NostrSubscription],
    ) {
        let abandoned = batches
            .iter()
            .filter(|batch| {
                self.live_subscription_route(&batch.subscription_id())
                    .is_none()
            })
            .cloned()
            .collect::<Vec<_>>();
        self.retire_replay_batches(account_id, &abandoned);
    }

    /// Drop batches from the account's replay coverage: those a committed
    /// repack replaced, whose routes its own batches now carry from no later
    /// a floor, or a failed repack's own. A route the sync removed is no
    /// longer owed.
    fn retire_replay_batches(&mut self, account_id: &MemberId, batches: &[NostrSubscription]) {
        let Some(coverage) = self.account_replay_coverage.get_mut(account_id) else {
            return;
        };
        for batch in batches {
            let id = batch.subscription_id();
            coverage.remove_subscription(&id);
        }
    }

    /// Queue relay unsubscribes whose relay-side teardown has not been
    /// confirmed yet, deduplicated by subscription id (ids are deterministic
    /// content hashes, so a retried removal re-queues the same id).
    fn queue_pending_unsubscribes(&mut self, subscriptions: Vec<NostrSubscription>) {
        for subscription in subscriptions {
            let id = subscription.subscription_id();
            if self
                .pending_unsubscribes
                .iter()
                .any(|pending| pending.subscription_id() == id)
            {
                continue;
            }
            self.pending_unsubscribes.push(subscription);
        }
    }

    /// Drop queued unsubscribes whose route key is live again so a stale relay
    /// teardown cannot tear down a just-re-established subscription.
    fn prune_live_pending_unsubscribes(&mut self) {
        let live_route_keys = self.live_group_route_keys();
        self.pending_unsubscribes
            .retain(|subscription| !live_route_keys.contains(&subscription.route_key()));
    }

    fn remove_pending_unsubscribe_by_id(&mut self, subscription_id: &str) -> bool {
        let index = self
            .pending_unsubscribes
            .iter()
            .position(|subscription| subscription.subscription_id() == subscription_id);
        match index {
            Some(index) => {
                self.pending_unsubscribes.remove(index);
                true
            }
            None => false,
        }
    }

    fn live_group_route_keys(&self) -> HashSet<NostrSubscriptionRouteKey> {
        self.accounts
            .iter()
            .flat_map(|(account_id, routes)| {
                routes
                    .groups
                    .iter()
                    .map(|group| group_route_key(account_id, group))
            })
            .collect()
    }

    /// Drop queued per-subscription unsubscribes for an account whose relay
    /// state is being torn down wholesale via `unsubscribe_account`.
    fn clear_pending_unsubscribes_for_account(&mut self, account_id: &MemberId) {
        self.pending_unsubscribes
            .retain(|subscription| subscription.account_id() != account_id);
    }

    fn record_confirmed_unsubscribes(&mut self, count: usize) {
        self.metrics.subscriptions_removed += count;
    }

    /// Attempt ordinal the account's next activation issues under.
    ///
    /// Read from the high-water map rather than from the account's routes:
    /// deactivation and the failed-activation rollback both remove the routes,
    /// and neither closes the relay sockets the superseded attempt's REQs are
    /// still streaming on. Strictly increasing per account for the lifetime of
    /// this adapter, so a re-issued subscription never reuses a superseded
    /// attempt's id.
    fn next_activation_attempt(&self, account_id: &MemberId) -> SubscriptionAttempt {
        self.activation_attempt_high_water
            .get(account_id)
            .copied()
            .unwrap_or(SubscriptionAttempt::INITIAL)
            .next()
    }

    /// Attempt the account's live subscriptions were issued under, or `None`
    /// when the account is not active.
    fn activation_attempt(&self, account_id: &MemberId) -> Option<SubscriptionAttempt> {
        self.accounts.get(account_id).map(|routes| routes.attempt)
    }

    fn ended_live_tails_for(
        &mut self,
        account_id: &MemberId,
    ) -> Arc<std::sync::Mutex<LiveTailEndedLog>> {
        self.ended_live_tails
            .entry(account_id.clone())
            .or_default()
            .clone()
    }

    fn deactivate(&mut self, account_id: &MemberId, removed_count: usize) {
        self.accounts.remove(account_id);
        if let Some(mut removed) = self.account_replay_coverage.remove(account_id) {
            removed.record_all_standing_live_tails_ended();
        }
        for ((account, _, _), watermark) in &mut self.replay_epochs {
            if account.as_ref() == Some(account_id) {
                watermark.state = ReplayEpochState::Deactivated;
            }
        }
        self.metrics.subscriptions_removed += removed_count;
        self.rebuild_transport_group_index();
    }

    fn record_inbound_event(&mut self, delivered: usize) {
        self.metrics.inbound_events_seen += 1;
        self.metrics.inbound_events_delivered += delivered;
        if delivered == 0 {
            self.metrics.inbound_events_dropped += 1;
        }
    }

    fn observe_relay_id(
        &mut self,
        id: &[u8],
        endpoint: &TransportEndpoint,
        subscription_id: Option<&str>,
        created_at: u64,
        now_ms: u64,
    ) {
        if let Some(subscription_id) = subscription_id {
            self.record_stored_replay_event(subscription_id, endpoint, created_at);
        }
        let Ok(id) = id.try_into() else { return };
        self.record_delivery_timing(id, endpoint, now_ms);
        if let Some(subscription_id) = subscription_id {
            self.record_subscription_first_event(subscription_id, endpoint, now_ms);
        }
    }

    fn record_delivery_timing(
        &mut self,
        message_id: &[u8; 32],
        endpoint: &TransportEndpoint,
        now_ms: u64,
    ) {
        let relay = self.relay_index.index_for(endpoint);
        self.telemetry.record_sighting(message_id, relay, now_ms);
    }

    fn record_subscription_starts(&mut self, subscriptions: &[NostrSubscription], now_ms: u64) {
        for subscription in subscriptions {
            let relays = subscription
                .endpoints()
                .iter()
                .map(|endpoint| self.relay_index.index_for(endpoint))
                .collect::<Vec<_>>();
            self.sync
                .record_subscription_start(&subscription.subscription_id(), &relays, now_ms);
        }
    }

    fn record_account_replay_start(
        &mut self,
        account_id: &MemberId,
        subscriptions: &[NostrSubscription],
    ) {
        // Buffered live frames have no other copy: they move to the new
        // coverage, those a fence holds still held, rather than being lost
        // with the old one. A history copy a fresh REQ asks for again is
        // owed by the new coverage instead, lost only if it does not come.
        let fresh = self.fresh_replay_starts(subscriptions);
        let ended_live_tails = self.ended_live_tails_for(account_id);
        let (carried, replayed) = self
            .account_replay_coverage
            .get_mut(account_id)
            .map(|replaced| {
                replaced.record_all_standing_live_tails_ended();
                let carried = replaced.take_carried_live();
                (carried, replaced.take_replayed_history(&fresh))
            })
            .unwrap_or_default();
        let mut coverage = AccountReplayCoverage::new(
            account_id.clone(),
            self.replay_losses.clone(),
            self.source_clock.clone(),
            self.replay_ingresses
                .entry(account_id.clone())
                .or_default()
                .clone(),
        );
        coverage.ended_live_tails = ended_live_tails;
        coverage.fencing = self.replay_fencing.contains(account_id);
        coverage.wall_clock = self.wall_clock.clone();
        self.account_replay_coverage
            .insert(account_id.clone(), coverage);
        self.stage_replay_batches(account_id, subscriptions);
        if let Some(coverage) = self.account_replay_coverage.get_mut(account_id) {
            coverage.admit_retained();
            coverage.restore_carried_live(carried);
            coverage.owe_replayed_history(replayed);
        }
    }

    /// Each group route and relay the REQs replay history on, with the REQ's
    /// `since`, as their staged streams will have them.
    fn fresh_replay_starts(
        &mut self,
        subscriptions: &[NostrSubscription],
    ) -> Vec<replay_fence::FreshReplay> {
        let mut starts = Vec::new();
        for subscription in subscriptions {
            let since =
                ReplayWindow::for_subscription(subscription).map_or(0, |window| window.since);
            for endpoint in subscription.endpoints() {
                let relay = self.relay_index.index_for(endpoint);
                for (group, route) in subscription.group_routes() {
                    if let Ok(route) = <[u8; 32]>::try_from(route) {
                        starts.push(replay_fence::FreshReplay {
                            group: group.clone(),
                            route,
                            relay,
                            since,
                        });
                    }
                }
            }
        }
        starts
    }

    fn stage_subscription_starts(&mut self, subscriptions: &[NostrSubscription], now_ms: u64) {
        self.sync.begin_staged_subscription_starts();
        self.staged_group_subscriptions.clear();
        for subscription in subscriptions {
            let relays: Vec<RelayIndex> = subscription
                .endpoints()
                .iter()
                .map(|endpoint| self.relay_index.index_for(endpoint))
                .collect();
            let id = subscription.subscription_id();
            self.sync.stage_subscription_start(&id, &relays, now_ms);
            if subscription.is_group_route() {
                self.staged_group_subscriptions
                    .insert(id, subscription.account_id().clone());
            }
        }
    }

    fn rollback_staged_subscription_starts(&mut self) {
        self.sync.rollback_staged_subscription_starts();
        self.staged_group_subscriptions.clear();
    }

    /// Commit the staged subscriptions `committed` accepts and roll back the
    /// rest, as one settled sync whose families committed independently.
    fn settle_staged_subscription_starts(&mut self, committed: impl Fn(&str) -> bool) {
        self.sync.settle_staged_subscription_starts(committed);
        self.staged_group_subscriptions.clear();
    }

    /// Evict sync-telemetry progress for subscriptions being removed, so the
    /// telemetry map tracks live subscriptions rather than historical churn.
    fn forget_subscription_starts(&mut self, subscriptions: &[NostrSubscription]) {
        for subscription in subscriptions {
            self.sync
                .forget_subscription(&subscription.subscription_id());
        }
    }

    /// Subscription ids implied by an account's stored routes: its inbox plus
    /// one per live group batch.
    ///
    /// The inbox id is rebuilt from its endpoints and the activation attempt
    /// stored with the routes (never `since`, which is not stored), so it is
    /// byte-identical to the one sent. Batch ids are read from the stored
    /// batches, never rebuilt from the routes: batch numbers come from a
    /// counter a failed sync also spends, so they are not a function of the
    /// route set. Empty for an account with no stored routes.
    fn account_subscription_ids(&self, account_id: &MemberId) -> Vec<String> {
        let Some(routes) = self.accounts.get(account_id) else {
            return Vec::new();
        };
        let mut ids = Vec::with_capacity(1 + routes.batches.len());
        ids.push(
            account_inbox_subscription(
                account_id,
                routes
                    .inbox_endpoints
                    .iter()
                    .map(|endpoint| endpoint.verbatim.clone())
                    .collect(),
                None,
                routes.attempt,
            )
            .subscription_id(),
        );
        ids.extend(
            routes
                .batches
                .iter()
                .map(NostrSubscription::subscription_id),
        );
        ids
    }

    /// Evict sync-telemetry progress for every subscription implied by an
    /// account's stored routes. Called before the routes are replaced
    /// (reactivate) or removed (deactivate).
    fn forget_account_subscription_starts(&mut self, account_id: &MemberId) {
        for id in self.account_subscription_ids(account_id) {
            self.sync.forget_subscription(&id);
        }
    }

    /// End-of-stored-events progress across the account activation's immutable
    /// route snapshot.
    fn account_subscription_eose(&self, account_id: &MemberId) -> AccountSubscriptionEose {
        self.account_replay_coverage
            .get(account_id)
            .map(AccountReplayCoverage::snapshot)
            .unwrap_or_default()
    }

    fn account_subscription_input(&self, account_id: &MemberId) -> AccountSubscriptionInput {
        self.account_replay_coverage
            .get(account_id)
            .map(AccountReplayCoverage::input_snapshot)
            .unwrap_or_default()
    }

    fn account_subscriptions_reusable(
        &self,
        account_id: &MemberId,
        require_complete: bool,
    ) -> bool {
        self.account_replay_coverage
            .get(account_id)
            .is_some_and(|coverage| {
                coverage.subscriptions_reusable(self, account_id, require_complete)
            })
    }

    fn repack_plan_hints(&self, account_id: &MemberId, routes: &AccountRoutes) -> RepackPlanHints {
        let Some(coverage) = self.account_replay_coverage.get(account_id) else {
            return RepackPlanHints::default();
        };
        let mut hints = RepackPlanHints::default();
        for batch in &routes.batches {
            let id = batch.subscription_id();
            if coverage.batch_settled(self, account_id, &id) {
                hints.settled_batches.insert(id);
            } else if coverage.batch_empty_awaiting(&id) {
                hints.empty_awaiting_batches.insert(id);
            }
        }
        hints
    }

    fn account_group_subscription_inputs(
        &self,
        account_id: &MemberId,
    ) -> HashMap<GroupId, AccountSubscriptionInput> {
        self.account_replay_coverage
            .get(account_id)
            .map(AccountReplayCoverage::group_input_snapshots)
            .unwrap_or_default()
    }

    fn record_subscription_first_event(
        &mut self,
        subscription_id: &str,
        endpoint: &TransportEndpoint,
        now_ms: u64,
    ) {
        let relay = self.relay_index.index_for(endpoint);
        self.sync.record_first_event(subscription_id, relay, now_ms);
    }

    /// Record wire EOSE in one critical section.
    fn record_subscription_eose(
        &mut self,
        subscription_id: &str,
        endpoint: &TransportEndpoint,
        now_ms: u64,
        reply: EoseReply,
    ) {
        let relay = self.relay_index.index_for(endpoint);
        self.sync.record_eose(subscription_id, relay, now_ms);
        for coverage in self.account_replay_coverage.values_mut() {
            coverage.record_eose_reply(subscription_id, relay, reply);
        }
    }

    /// Count one relay's copy of a stored event for an activation REQ that has
    /// not reported EOSE on that relay yet.
    fn record_stored_replay_event(
        &mut self,
        subscription_id: &str,
        endpoint: &TransportEndpoint,
        created_at: u64,
    ) {
        let Some(relay) = self.relay_index.existing_index_for(endpoint) else {
            return;
        };
        for coverage in self.account_replay_coverage.values_mut() {
            coverage.record_stored_event(subscription_id, relay, created_at);
        }
    }

    /// The account and route kind of a live subscription id: an account's
    /// inbox, one of its group routes (committed, or staged by a group sync
    /// whose REQs are going out), or post-join maintenance. `None` for a
    /// superseded attempt's id, a one-shot fetch, or anything else not live.
    fn live_subscription_route(
        &self,
        subscription_id: &str,
    ) -> Option<(MemberId, SubscriptionRouteKind)> {
        if let Some(account_id) = self.staged_group_subscriptions.get(subscription_id) {
            return Some((account_id.clone(), SubscriptionRouteKind::Group));
        }
        self.accounts.keys().find_map(|account_id| {
            // `account_subscription_ids` lists the inbox first.
            self.account_subscription_ids(account_id)
                .iter()
                .position(|id| id == subscription_id)
                .map(|position| {
                    let route_kind = if position == 0 {
                        SubscriptionRouteKind::Inbox
                    } else {
                        SubscriptionRouteKind::Group
                    };
                    (account_id.clone(), route_kind)
                })
        })
    }

    /// Release the group REQs `relay` closed for want of AUTH once it has
    /// refused the group session's. Either can come first.
    fn release_auth_refused(&mut self, account_id: &MemberId, relay: RelayIndex) {
        let session = RelaySession {
            account: Some(account_id),
            plane: Some(TransportDeliveryPlane::Group),
        };
        let refused = self
            .replay_epochs
            .get(&session.watermark_key(relay))
            .is_some_and(|watermark| watermark.auth_refused);
        if refused && let Some(coverage) = self.account_replay_coverage.get_mut(account_id) {
            coverage.stop_awaiting_auth(relay);
        }
    }

    /// Record a relay's refusal of a live subscription in replay coverage and
    /// telemetry. Returns the owning account and route kind, or `None` when
    /// the id is not live and nothing was recorded.
    fn record_subscription_refusal(
        &mut self,
        subscription_id: &str,
        endpoint: &TransportEndpoint,
        refusal: SubscriptionRefusal,
    ) -> Option<(MemberId, SubscriptionRouteKind)> {
        let (account_id, route_kind) = self.live_subscription_route(subscription_id)?;
        let relay = self.relay_index.index_for(endpoint);
        if let Some(coverage) = self.account_replay_coverage.get_mut(&account_id) {
            coverage.record_refusal(subscription_id, relay, refusal.disposition);
            if refusal.category == Some(TransportEndpointRejectionCategory::AuthRequired) {
                coverage.note_wants_auth(subscription_id, relay);
            }
        }
        self.release_auth_refused(&account_id, relay);
        self.sync.record_refusal(relay, route_kind, refusal);
        Some((account_id, route_kind))
    }

    fn deliveries_for(
        &self,
        relay_event: &NostrRelayEvent,
        message: TransportMessage,
        account_id: Option<&MemberId>,
    ) -> Vec<TransportDelivery> {
        let received_at = Timestamp(self.wall_clock.now_secs());
        let mut routes = self.routes_for(&message, &relay_event.endpoint);
        if let Some(account_id) = account_id {
            routes.retain(|route| &route.account_id == account_id);
        }
        let mut routes = routes.into_iter();
        let Some(last_route) = routes.next_back() else {
            return Vec::new();
        };
        let wire = inbound_wire_metadata(&relay_event.event, &message.envelope);
        let delivery_for = |route: DeliveryTarget, message| TransportDelivery {
            account_id: route.account_id,
            group_id_hint: route.group_id_hint,
            message,
            received_at,
            source: TransportDeliverySource {
                transport: TransportSource(NOSTR_SOURCE.into()),
                plane: route.plane,
                endpoint: Some(relay_event.endpoint.clone()),
                subscription_id: relay_event.subscription_id.clone(),
                wire: Some(wire.clone()),
            },
        };
        let mut deliveries = Vec::with_capacity(routes.len() + 1);
        deliveries.extend(routes.map(|route| delivery_for(route, message.clone())));
        deliveries.push(delivery_for(last_route, message));
        deliveries
    }

    fn admit_deliveries(
        &mut self,
        deliveries: Vec<TransportDelivery>,
        copy: RelayCopy,
        delivery_tx: &mpsc::Sender<TransportDelivery>,
    ) -> Result<usize, TransportAdapterError> {
        let mut delivered = 0;
        for delivery in deliveries {
            let relay = delivery
                .source
                .endpoint
                .as_ref()
                .and_then(|endpoint| self.relay_index.existing_index_for(endpoint));
            // Classify by the issuing REQ, not an unrelated destination route.
            let source = delivery.source.subscription_id.as_ref().and_then(|id| {
                self.account_replay_coverage.values().find_map(|coverage| {
                    let window = coverage.windows.get(id)?;
                    let replay =
                        relay.and_then(|relay| coverage.subscriptions.get(id)?.get(&relay));
                    let ended = relay
                        .and_then(|relay| coverage.stored.get(id)?.get(&relay))
                        .is_some_and(StoredReply::wire_ended);
                    Some((
                        matches!(window.scope, ReplayScope::Groups(_)),
                        replay.copied(),
                        ended,
                    ))
                })
            });
            if copy != RelayCopy::Deduplicated && source.is_none() {
                continue;
            }
            if copy == RelayCopy::RawGroup && !source.is_some_and(|source| source.0) {
                continue;
            }
            if copy == RelayCopy::RawInbox && source.is_some_and(|source| source.0) {
                continue;
            }
            let input = match source {
                None => ReplayInput::Untracked,
                Some((_, replay, ended))
                    if replay.is_some() && replay != Some(RelayReplay::Eose) && !ended =>
                {
                    ReplayInput::History
                }
                Some(_) => ReplayInput::Live,
            };
            if let Some(coverage) = self.account_replay_coverage.get_mut(&delivery.account_id) {
                delivered += 1;
                coverage.stage_delivery(delivery, relay, input, delivery_tx)?;
            }
        }
        self.record_inbound_event(delivered);
        Ok(delivered)
    }

    fn routes_for(
        &self,
        message: &TransportMessage,
        endpoint: &TransportEndpoint,
    ) -> Vec<DeliveryTarget> {
        match &message.envelope {
            TransportEnvelope::GroupMessage { transport_group_id } => {
                // #698/#752: O(1) index lookup by transport_group_id, then match
                // over ONLY that group's candidate routes — instead of scanning
                // every account × group per event. A miss (unknown/attacker id)
                // returns empty after a single hash probe. The inbound endpoint is
                // parsed once here; stored endpoints are pre-parsed in the index.
                let Some(entries) = self.by_transport_group.get(transport_group_id) else {
                    return Vec::new();
                };
                let parsed_endpoint = RelayUrl::parse(endpoint.as_str()).ok();
                entries
                    .iter()
                    .filter(|entry| {
                        entry
                            .endpoints
                            .iter()
                            .any(|candidate| candidate.matches(endpoint, parsed_endpoint.as_ref()))
                    })
                    .map(|entry| DeliveryTarget {
                        account_id: entry.account_id.clone(),
                        group_id_hint: Some(entry.group_id.clone()),
                        plane: TransportDeliveryPlane::Group,
                    })
                    .collect()
            }
            TransportEnvelope::Welcome { recipient } => {
                // #698/#752: parse the inbound endpoint once (not per candidate,
                // not per account) and match against pre-canonicalized inbox
                // endpoints, mirroring the group arm above.
                let parsed_endpoint = RelayUrl::parse(endpoint.as_str()).ok();
                self.accounts
                    .iter()
                    .filter(|(account_id, routes)| {
                        *account_id == recipient
                            && routes.inbox_endpoints.iter().any(|candidate| {
                                candidate.matches(endpoint, parsed_endpoint.as_ref())
                            })
                    })
                    .map(|(account_id, _)| DeliveryTarget {
                        account_id: account_id.clone(),
                        group_id_hint: None,
                        plane: TransportDeliveryPlane::AccountInbox,
                    })
                    .collect()
            }
        }
    }
}

/// NIP-59 gift wraps (welcomes) randomize the wrapper's `created_at` up to two
/// days into the past to resist timing analysis. A catch-up `since` derived
/// from the last-seen transport timestamp would therefore permanently skip any
/// welcome published while this device was offline whose tweak landed before
/// the cursor. Widen the inbox window by the full tweak range; re-delivered
/// wraps are deduplicated by seen-event ids downstream. Private recovery
/// control shares this account inbox and the same widened replay window.
pub const NIP59_TIMESTAMP_TWEAK_SECS: u64 = 172_800;

fn inbox_since(since: Option<Timestamp>) -> Option<Timestamp> {
    since.map(|since| Timestamp(since.0.saturating_sub(NIP59_TIMESTAMP_TWEAK_SECS)))
}

/// Single construction point for the account-inbox subscription, shared by
/// activation issuance and telemetry-eviction id reconstruction so the two
/// can never derive different subscription ids.
fn account_inbox_subscription(
    account_id: &MemberId,
    endpoints: Vec<TransportEndpoint>,
    since: Option<Timestamp>,
    attempt: SubscriptionAttempt,
) -> NostrSubscription {
    NostrSubscription::AccountInbox {
        account_id: account_id.clone(),
        endpoints,
        since,
        attempt,
    }
}

fn group_subscription(
    account_id: &MemberId,
    group: &TransportGroupSubscription,
    since: Option<Timestamp>,
    attempt: SubscriptionAttempt,
) -> NostrSubscription {
    NostrSubscription::Group {
        account_id: account_id.clone(),
        group_id: group.group_id.clone(),
        transport_group_id: group.transport_group_id.clone(),
        endpoints: group.endpoints.clone(),
        since,
        attempt,
    }
}

/// The relay set and floor a group route's batch shares: normalized
/// endpoints and `since`. Routes pack into batches only within a family.
type BatchFamily = (Vec<TransportEndpoint>, Option<Timestamp>);

/// The share of a group sync that commits on its own: one or more batch
/// families that change together, the live batches they replace and the
/// batches that replace them. A repack commits once all of its batches went
/// out; one whose batch failed leaves its families' live batches as they
/// were, and the next sync tries it again.
#[derive(Debug, Default)]
struct FamilyRepack {
    /// Live batches the repack replaces.
    replaced: Vec<NostrSubscription>,
    /// Every route the repack issues, at the floor its batch asks from.
    routes: Vec<NostrSubscription>,
    /// The batches carrying `routes`, numbered from the account's next batch.
    batches: Vec<NostrSubscription>,
    /// Routes the repack makes live that no live batch carried.
    added: HashSet<NostrSubscriptionRouteKey>,
    /// Routes the repack drops from the batches it replaces.
    removed: HashSet<NostrSubscriptionRouteKey>,
}

/// The family a group route's REQ packs into.
fn batch_family(route: &NostrSubscription) -> Option<BatchFamily> {
    match route {
        NostrSubscription::Group {
            endpoints, since, ..
        } => Some((normalized_endpoints(endpoints), *since)),
        _ => None,
    }
}

/// Per-account replay state consulted by [`plan_family_repacks`] to decide
/// which untouched partial batches can stay live and which can safely fold or
/// advance their floor on compaction.
#[derive(Debug, Default)]
struct RepackPlanHints {
    /// Live batch ids whose stored replay finished with `RelayReplay::Eose`,
    /// was range-admitted at adapter ingress (`request_admitted`, including
    /// fence-held claims whose floor `transport-nostr` caps via
    /// `fence_held_since` and whose claims transfer into `ready_history` on
    /// retirement), and is still live and non-withheld on a matching
    /// connection.
    settled_batches: HashSet<String>,
    /// Live batch ids still awaiting their first stored event or EOSE on every
    /// relay (so folding them re-downloads zero stored events).
    empty_awaiting_batches: HashSet<String>,
}

/// Canonical per-relay budget keys (matching [`RelayUrl`] identity) for a
/// batch's endpoints, deduplicated so equivalent URL spellings (`wss://r`,
/// `wss://r/`, `wss://R:443`) share one spare-partial budget without mutating
/// the original signed route endpoints.
fn canonical_relay_keys(endpoints: &[TransportEndpoint]) -> Vec<TransportEndpoint> {
    let mut keys = endpoints
        .iter()
        .map(telemetry::relay_index_key)
        .collect::<Vec<_>>();
    keys.sort();
    keys.dedup();
    keys
}

/// The wider (earlier) of two subscription floors; `None` is unfloored and
/// therefore widest.
fn min_floor(a: Option<Timestamp>, b: Option<Timestamp>) -> Option<Timestamp> {
    a.zip(b).map(|(a, b)| a.min(b))
}

/// Number of `GROUP_BATCH_ROUTES`-sized REQs required to carry `routes`.
fn batches_needed(routes: usize) -> usize {
    routes.div_ceil(GROUP_BATCH_ROUTES)
}

struct PlanLiveBatch {
    subscription: NostrSubscription,
    family: BatchFamily,
    member_keys: Vec<NostrSubscriptionRouteKey>,
    is_full: bool,
    settled: bool,
    empty_awaiting: bool,
}

struct PlanWantedRoute {
    key: NostrSubscriptionRouteKey,
    carrier: Option<usize>,
    issue: NostrSubscription,
    target: BatchFamily,
    fresh_family: BatchFamily,
    always: bool,
}

/// Pre-commit spare partial batch budget across effective families and
/// canonical relays (#5271).
///
/// Reservations are derived from committed pre-sync routing state
/// (`routes.groups`, including routes that a pending removal would restore on
/// rollback) and never decremented during planning, so an uncommitted
/// compaction or removal in one [`FamilyRepack`] can never lend spare relay
/// capacity to an unrelated independent [`FamilyRepack`].
struct SpareBudgetReservation {
    batch_acct_family: Vec<BatchFamily>,
    reserved_spares_by_family: HashMap<BatchFamily, usize>,
    planned_wire_targets_by_family: HashMap<BatchFamily, HashSet<BatchFamily>>,
    relay_spare_partials: HashMap<TransportEndpoint, usize>,
    multi_victim_surge_by_relay: HashMap<TransportEndpoint, usize>,
}

impl SpareBudgetReservation {
    fn from_live_batches(
        account_id: &MemberId,
        sync_since: Option<Timestamp>,
        committed_groups: &[TransportGroupSubscription],
        live_batches: &[PlanLiveBatch],
        wanted: &[PlanWantedRoute],
        wanted_idx_by_key: &HashMap<NostrSubscriptionRouteKey, usize>,
    ) -> Self {
        let committed_prior = prior_group_route_keys(account_id, committed_groups);
        let committed_fresh_by_key = committed_groups
            .iter()
            .map(|group| {
                let key = group_route_key(account_id, group);
                let (_, fresh) =
                    group_route_since(group, committed_prior.contains(&key), sync_since);
                (key, (normalized_endpoints(&group.endpoints), fresh))
            })
            .collect::<HashMap<_, _>>();

        fn effective_family<'a>(
            batch: &PlanLiveBatch,
            lookup: impl Fn(&NostrSubscriptionRouteKey) -> Option<&'a BatchFamily>,
        ) -> BatchFamily {
            if batch.member_keys.is_empty() {
                return batch.family.clone();
            }
            let mut uniform: Option<&'a BatchFamily> = None;
            for key in &batch.member_keys {
                let Some(fresh) = lookup(key) else {
                    return batch.family.clone();
                };
                match uniform {
                    None => uniform = Some(fresh),
                    Some(prev) if prev == fresh => {}
                    Some(_) => return batch.family.clone(),
                }
            }
            uniform.cloned().unwrap_or_else(|| batch.family.clone())
        }

        let count_relay_spares = |families: &[BatchFamily]| {
            let mut partials_by_family = HashMap::<BatchFamily, usize>::new();
            for (b_idx, batch) in live_batches.iter().enumerate() {
                if !batch.is_full && !batch.member_keys.is_empty() {
                    *partials_by_family
                        .entry(families[b_idx].clone())
                        .or_default() += 1;
                }
            }
            let mut relay_spares = HashMap::<TransportEndpoint, usize>::new();
            for (family, &count) in &partials_by_family {
                let spare = count.saturating_sub(1);
                if spare > 0 {
                    for relay_key in canonical_relay_keys(&family.0) {
                        *relay_spares.entry(relay_key).or_default() += spare;
                    }
                }
            }
            (partials_by_family, relay_spares)
        };

        // Purely committed pre-sync accounting (immune to pending removals,
        // additions, or role shifts that a failed repack would restore).
        let committed_acct_family = live_batches
            .iter()
            .map(|batch| effective_family(batch, |key| committed_fresh_by_key.get(key)))
            .collect::<Vec<_>>();
        let (_, committed_relay_spares) = count_relay_spares(&committed_acct_family);

        // Sync-aware accounting that preserves removed members' committed fresh
        // families so pending removals cannot re-bucket a dirty batch into a
        // newer family and release relay capacity before commit.
        let batch_acct_family = live_batches
            .iter()
            .map(|batch| {
                effective_family(batch, |key| {
                    wanted_idx_by_key
                        .get(key)
                        .map(|&idx| &wanted[idx].fresh_family)
                        .or_else(|| committed_fresh_by_key.get(key))
                })
            })
            .collect::<Vec<_>>();
        let (initial_partials_by_family, post_sync_relay_spares) =
            count_relay_spares(&batch_acct_family);

        let reserved_spares_by_family = initial_partials_by_family
            .into_iter()
            .filter_map(|(family, count)| {
                let spares = count.saturating_sub(1);
                (spares > 0).then_some((family, spares))
            })
            .collect();

        let mut relay_spare_partials = committed_relay_spares;
        for (relay_key, post_sync_spares) in post_sync_relay_spares {
            let entry = relay_spare_partials.entry(relay_key).or_default();
            *entry = (*entry).max(post_sync_spares);
        }

        Self {
            batch_acct_family,
            reserved_spares_by_family,
            planned_wire_targets_by_family: HashMap::new(),
            relay_spare_partials,
            multi_victim_surge_by_relay: HashMap::new(),
        }
    }

    fn batch_family(&self, b_idx: usize) -> &BatchFamily {
        &self.batch_acct_family[b_idx]
    }

    fn family_reserved_spares(&self, family: &BatchFamily) -> usize {
        self.reserved_spares_by_family
            .get(family)
            .copied()
            .unwrap_or(0)
    }

    fn planned_wire_targets(&self, family: &BatchFamily) -> Option<&HashSet<BatchFamily>> {
        self.planned_wire_targets_by_family.get(family)
    }

    fn remove_planned_wire_target(&mut self, family: &BatchFamily, wire_target: &BatchFamily) {
        if let Some(targets) = self.planned_wire_targets_by_family.get_mut(family) {
            targets.remove(wire_target);
        }
    }

    fn relay_exceeds_cap(
        &self,
        relay_keys: &[TransportEndpoint],
        additional_spares: usize,
    ) -> bool {
        additional_spares > 0
            && relay_keys.iter().any(|relay_key| {
                self.relay_spare_partials
                    .get(relay_key)
                    .copied()
                    .unwrap_or(0)
                    + additional_spares
                    > MAX_SPARE_PARTIAL_BATCHES_PER_RELAY
            })
    }

    fn can_absorb_multi_victim_surge(
        &self,
        relay_keys: &[TransportEndpoint],
        surge: usize,
    ) -> bool {
        surge == 0
            || relay_keys.iter().all(|relay_key| {
                self.multi_victim_surge_by_relay
                    .get(relay_key)
                    .copied()
                    .unwrap_or(0)
                    + surge
                    <= MAX_MULTI_VICTIM_EXTRA_REQS_PER_RELAY
            })
    }

    fn record_multi_victim_surge(&mut self, relay_keys: &[TransportEndpoint], surge: usize) {
        if surge > 0 {
            for relay_key in relay_keys {
                *self
                    .multi_victim_surge_by_relay
                    .entry(relay_key.clone())
                    .or_default() += surge;
            }
        }
    }

    fn record_planned_partial(
        &mut self,
        family: &BatchFamily,
        final_wire_target: BatchFamily,
        relay_keys: &[TransportEndpoint],
        projected_spares: usize,
    ) {
        let prev = self.family_reserved_spares(family);
        let additional_spares = projected_spares.saturating_sub(prev);
        if additional_spares > 0 {
            self.reserved_spares_by_family
                .insert(family.clone(), projected_spares);
            for relay_key in relay_keys {
                *self
                    .relay_spare_partials
                    .entry(relay_key.clone())
                    .or_default() += additional_spares;
            }
        }
        self.planned_wire_targets_by_family
            .entry(family.clone())
            .or_default()
            .insert(final_wire_target);
    }
}

/// Plan the minimal set of batch replacements and additions for a changed
/// group sync (#2266, #2583, #5271).
///
/// Only live batches that directly carry a removed route, a widened route, or
/// a route marked in `reissue_routes` are forced dirty. Untouched full
/// (`GROUP_BATCH_ROUTES`) batches are never replaced. Untouched partial
/// batches are preserved when spare REQ capacity allows (up to
/// [`MAX_SPARE_PARTIAL_BATCHES_PER_FAMILY`] extra partial per effective family
/// and [`MAX_SPARE_PARTIAL_BATCHES_PER_RELAY`] across all families sharing any
/// canonical relay), avoiding redundant historical replays of established
/// groups on joins.
///
/// Every live partial batch is reserved from committed pre-sync routing state
/// (`SpareBudgetReservation`) — including routes that a pending removal would
/// restore on rollback — and reservations are never decremented during
/// planning, so uncommitted dirtying, removals, or compaction on one family
/// never release spare capacity for an unrelated independent [`FamilyRepack`].
///
/// When a partial batch is still awaiting its first event/EOSE on every relay
/// (`empty_awaiting_batches`), it folds at zero replay cost. When adding a new
/// partial batch would exceed the per-family or per-relay spare cap, compaction
/// matches live partial batches in the incoming batch's effective accounting
/// family (counting each already-dirty/planned replacement once by final wire
/// target), first merges into any fitting already-dirty/planned same-family
/// replacement so untouched batches stay live, then prefers uniform settled
/// partials (Tier 0, smallest-first) and mixed-target partials absorbable at
/// `target`'s floor (Tier 1), and falls back to debt-preserving compaction of
/// unsettled/delegated partials (Tier 2) at the widest existing required floor
/// (never advancing an unsettled batch's floor). Single victims are folded only
/// when accounting for coexisting routes at the final wire floor still saves a
/// REQ without raising peak add-before-close REQs; if caps remain exceeded and
/// no single victim fits, bounded multi-victim compaction folds the smallest
/// subset of settled (Tier 0/1) victims that strictly reduces total REQs within
/// [`MAX_MULTI_VICTIM_EXTRA_REQS_PER_RELAY`]. A compacted uniform batch
/// advances its floor to `sync.since` only when that batch itself is settled
/// (`batch_settled`, which relies on `request_admitted`, fence-claim transfer
/// into `ready_history`, and the caller's fence-capped `sync.since`);
/// untouched batches always retain their original lower floors on the wire.
///
/// Connected dirty batches and target families form independent
/// [`FamilyRepack`] units that commit or roll back atomically.
fn plan_family_repacks(
    sync: &TransportGroupSync,
    routes: &AccountRoutes,
    added: &[NostrSubscription],
    removed: &[NostrSubscription],
    hints: &RepackPlanHints,
    target_group: Option<&GroupId>,
) -> Vec<FamilyRepack> {
    let account_id = &sync.account_id;
    let mut live_batches = Vec::new();
    let mut carried_by = HashMap::<NostrSubscriptionRouteKey, usize>::new();
    for batch in &routes.batches {
        let NostrSubscription::GroupBatch {
            routes: members,
            endpoints,
            since,
            ..
        } = batch
        else {
            continue;
        };
        let b_idx = live_batches.len();
        let family = (normalized_endpoints(endpoints), *since);
        let id = batch.subscription_id();
        let mut member_keys = Vec::with_capacity(members.len());
        for member in members {
            let key = NostrSubscriptionRouteKey::Group {
                account_id: account_id.clone(),
                group_id: member.group_id.clone(),
                transport_group_id: member.transport_group_id.clone(),
                endpoints: family.0.clone(),
            };
            carried_by.insert(key.clone(), b_idx);
            member_keys.push(key);
        }
        live_batches.push(PlanLiveBatch {
            subscription: batch.clone(),
            family,
            member_keys,
            is_full: members.len() >= GROUP_BATCH_ROUTES,
            settled: hints.settled_batches.contains(&id),
            empty_awaiting: hints.empty_awaiting_batches.contains(&id),
        });
    }

    let added = added
        .iter()
        .map(|route| (route.route_key(), route.clone()))
        .collect::<HashMap<_, _>>();
    let prior_route_keys = prior_group_route_keys(account_id, &sync.group_subscriptions);
    let mut wanted = sync
        .group_subscriptions
        .iter()
        .map(|group| {
            let key = group_route_key(account_id, group);
            let carrier = carried_by.get(&key).copied();
            let (_, fresh) = group_route_since(group, prior_route_keys.contains(&key), sync.since);
            let issue = added.get(&key).cloned().unwrap_or_else(|| {
                let since = match carrier {
                    Some(b_idx) if !live_batches[b_idx].settled => {
                        min_floor(live_batches[b_idx].family.1, fresh)
                    }
                    _ => fresh,
                };
                group_subscription(account_id, group, since, routes.attempt)
            });
            let target = batch_family(&issue).expect("a group route has a family");
            let fresh_family = (target.0.clone(), fresh);
            let always = added.contains_key(&key) || carrier.is_none();
            PlanWantedRoute {
                key,
                carrier,
                issue,
                target,
                fresh_family,
                always,
            }
        })
        .collect::<Vec<_>>();

    // Index each wanted route by key for O(1) batch-member lookups.
    let wanted_idx_by_key = wanted
        .iter()
        .enumerate()
        .map(|(idx, route)| (route.key.clone(), idx))
        .collect::<HashMap<_, _>>();

    // 1. Mark batches forced dirty by removed routes, widened routes, or
    //    explicit `reissue_routes`.
    let mut dirty_batches = removed
        .iter()
        .chain(added.values())
        .filter_map(|route| carried_by.get(&route.route_key()).copied())
        .collect::<HashSet<_>>();
    for route in &wanted {
        if let NostrSubscriptionRouteKey::Group {
            group_id,
            transport_group_id,
            ..
        } = &route.key
            && target_group.is_none_or(|target| target == group_id)
            && <[u8; 32]>::try_from(transport_group_id.as_slice())
                .ok()
                .is_some_and(|id| routes.reissue_routes.contains(&id))
            && let Some(b_idx) = route.carrier
        {
            dirty_batches.insert(b_idx);
        }
    }

    let route_issued = |dirty: &HashSet<usize>, route: &PlanWantedRoute| {
        route.always || route.carrier.is_some_and(|b_idx| dirty.contains(&b_idx))
    };

    // 2. Cheaply fold untouched partial batches in touched families that are
    //    still awaiting their first stored event / EOSE (zero re-download cost).
    let initial_targets = wanted
        .iter()
        .filter(|route| route_issued(&dirty_batches, route))
        .map(|route| route.target.clone())
        .collect::<HashSet<_>>();
    for (b_idx, batch) in live_batches.iter().enumerate() {
        if !dirty_batches.contains(&b_idx)
            && !batch.is_full
            && batch.empty_awaiting
            && !batch.member_keys.is_empty()
            && batch.member_keys.iter().all(|key| {
                wanted_idx_by_key
                    .get(key)
                    .is_some_and(|&idx| wanted[idx].target == batch.family)
            })
            && initial_targets.contains(&batch.family)
        {
            dirty_batches.insert(b_idx);
        }
    }

    // 3. Enforce per-family and per-canonical-relay spare partial batch budgets
    //    using pre-commit reservations from committed routing state.
    let mut budget = SpareBudgetReservation::from_live_batches(
        account_id,
        sync.since,
        &routes.groups,
        &live_batches,
        &wanted,
        &wanted_idx_by_key,
    );

    let mut target_order = Vec::<BatchFamily>::new();
    let mut seen_targets = HashSet::<BatchFamily>::new();
    for route in &wanted {
        if route_issued(&dirty_batches, route) && seen_targets.insert(route.target.clone()) {
            target_order.push(route.target.clone());
        }
    }

    let pin_routes_to = |wanted: &mut [PlanWantedRoute],
                         indices: &[usize],
                         endpoints: &[TransportEndpoint],
                         floor: Option<Timestamp>| {
        let compacted_target = (endpoints.to_vec(), floor);
        for &idx in indices {
            if let NostrSubscription::Group { since, .. } = &mut wanted[idx].issue {
                *since = floor;
            }
            wanted[idx].target = compacted_target.clone();
        }
    };

    for target in target_order {
        let mut pinned_indices = Vec::<usize>::new();
        let mut pinned_set = HashSet::<usize>::new();
        for (idx, route) in wanted.iter().enumerate() {
            if route.target == target && route_issued(&dirty_batches, route) {
                pinned_set.insert(idx);
                pinned_indices.push(idx);
            }
        }
        let mut issued_count = pinned_indices.len();
        let mut incoming_partials = usize::from(!issued_count.is_multiple_of(GROUP_BATCH_ROUTES));
        if incoming_partials == 0 {
            continue;
        }

        // Effective accounting family that the incoming partial batch will
        // occupy after commit: its uniform `fresh_family` (matching how
        // `SpareBudgetReservation` buckets live partials even when an unsettled
        // batch reissues survivors at an older wire floor), falling back to
        // `target` when the issued routes carry mixed `fresh_family`s.
        let acct_family = {
            let mut uniform: Option<&BatchFamily> = None;
            let mut mixed = false;
            for &idx in &pinned_indices {
                let fresh = &wanted[idx].fresh_family;
                match uniform {
                    None => uniform = Some(fresh),
                    Some(prev) if prev == fresh => {}
                    Some(_) => {
                        mixed = true;
                        break;
                    }
                }
            }
            if mixed {
                target.clone()
            } else {
                uniform.cloned().unwrap_or_else(|| target.clone())
            }
        };

        let initial_spares = budget.family_reserved_spares(&acct_family);
        let target_relay_keys = canonical_relay_keys(&target.0);

        // Families whose dirty batches carry surviving routes (or are targeted
        // by issued routes) can fail and roll back; a 0-surviving-route dirty
        // batch whose wire family is isolated has an empty `repack.batches` and
        // commits unconditionally in `commit_group_sync`.
        let mut rollbackable_dirty_families = wanted
            .iter()
            .filter(|route| route_issued(&dirty_batches, route))
            .map(|route| route.target.clone())
            .collect::<HashSet<_>>();
        for &b_idx in &dirty_batches {
            if live_batches[b_idx]
                .member_keys
                .iter()
                .any(|key| wanted_idx_by_key.contains_key(key))
            {
                rollbackable_dirty_families.insert(live_batches[b_idx].family.clone());
            }
        }

        // Classify every live partial batch and already-planned partial wire
        // target occupying `acct_family`, counting each dirty-batch / planned
        // replacement component ONCE by its final wire target:
        // - Dirty batches already owned by `target` replace atomically with it.
        // - Other dirty batches and earlier planned wire targets in
        //   `acct_family` are grouped by wire target (`other_groups`), with
        //   worst-case count `dirty_batches.len().max(1)` so a dirty batch and
        //   its own planned replacement are never double-counted.
        // - Untouched partial batches in `acct_family` split into three tiers:
        //     tier 0 (uniform): all surviving members already target `target`;
        //     tier 1 (mixed/wire): absorbable at `target.1` without widening
        //       past live floor or narrowing any surviving member's floor;
        //     tier 2 (debt-preserving): unsettled/delegated/older-floor batches
        //       compacted at the widest required floor (`min_floor`) so replay
        //       debt is never narrowed and caps are never bypassed.
        struct OtherIssuedGroup {
            wire_target: BatchFamily,
            dirty_batches: Vec<usize>,
            count: usize,
        }
        let mut other_groups_map = HashMap::<BatchFamily, Vec<usize>>::new();
        let mut other_groups_order = Vec::<BatchFamily>::new();
        let mut dirty_rollbackable_empty = Vec::<usize>::new();
        let mut victims = Vec::<(u8, usize, usize)>::new(); // (tier, route_count, b_idx)
        for (b_idx, batch) in live_batches.iter().enumerate() {
            if batch.is_full
                || batch.member_keys.is_empty()
                || budget.batch_family(b_idx) != &acct_family
            {
                continue;
            }
            if dirty_batches.contains(&b_idx) {
                let mut any_surviving = false;
                let mut owned_by_target = false;
                let mut uniform_surviving_target: Option<&BatchFamily> = None;
                let mut mixed_surviving_target = false;
                for key in &batch.member_keys {
                    if let Some(&idx) = wanted_idx_by_key.get(key) {
                        any_surviving = true;
                        let member_target = &wanted[idx].target;
                        if member_target == &target {
                            owned_by_target = true;
                        }
                        match uniform_surviving_target {
                            None => uniform_surviving_target = Some(member_target),
                            Some(prev) if prev == member_target => {}
                            Some(_) => mixed_surviving_target = true,
                        }
                    }
                }
                if !owned_by_target {
                    if any_surviving {
                        let wire_target = if mixed_surviving_target {
                            batch.family.clone()
                        } else {
                            uniform_surviving_target
                                .cloned()
                                .unwrap_or_else(|| batch.family.clone())
                        };
                        if !other_groups_map.contains_key(&wire_target) {
                            other_groups_order.push(wire_target.clone());
                        }
                        other_groups_map.entry(wire_target).or_default().push(b_idx);
                    } else if batch.family != target
                        && rollbackable_dirty_families.contains(&batch.family)
                    {
                        dirty_rollbackable_empty.push(b_idx);
                    }
                }
                continue;
            }

            let all_uniform = batch.member_keys.iter().all(|key| {
                wanted_idx_by_key
                    .get(key)
                    .is_some_and(|&idx| wanted[idx].target == target)
            });
            if all_uniform {
                victims.push((0, batch.member_keys.len(), b_idx));
                continue;
            }

            let can_absorb_at_target = batch.family.0 == target.0
                && !floor_widens(target.1, batch.family.1)
                && batch.member_keys.iter().all(|key| {
                    wanted_idx_by_key.get(key).is_some_and(|&idx| {
                        let member_since = wanted[idx].target.1;
                        !floor_widens(member_since, target.1)
                    })
                });
            if can_absorb_at_target {
                victims.push((1, batch.member_keys.len(), b_idx));
            } else {
                victims.push((2, batch.member_keys.len(), b_idx));
            }
        }
        if let Some(planned_targets) = budget.planned_wire_targets(&acct_family) {
            let mut planned_sorted = planned_targets.iter().cloned().collect::<Vec<_>>();
            planned_sorted.sort();
            for planned_wire_target in planned_sorted {
                if planned_wire_target != target
                    && !other_groups_map.contains_key(&planned_wire_target)
                {
                    other_groups_order.push(planned_wire_target.clone());
                    other_groups_map.insert(planned_wire_target, Vec::new());
                }
            }
        }
        let mut other_groups = other_groups_order
            .into_iter()
            .filter_map(|wire_target| {
                let dirty = other_groups_map.remove(&wire_target)?;
                let count = dirty.len().max(1);
                Some(OtherIssuedGroup {
                    wire_target,
                    dirty_batches: dirty,
                    count,
                })
            })
            .collect::<Vec<_>>();
        let mut non_compactable_kept =
            other_groups.iter().map(|g| g.count).sum::<usize>() + dirty_rollbackable_empty.len();

        victims.sort_unstable_by_key(|&(tier, route_count, b_idx)| {
            (tier, route_count, std::cmp::Reverse(b_idx))
        });

        let exceeds_cap =
            |remaining_kept: usize, incoming_partials: usize, budget: &SpareBudgetReservation| {
                let projected_spares = (remaining_kept + incoming_partials).saturating_sub(1);
                let family_over = projected_spares > MAX_SPARE_PARTIAL_BATCHES_PER_FAMILY;
                let additional_spares = projected_spares.saturating_sub(initial_spares);
                let relay_over = budget.relay_exceeds_cap(&target_relay_keys, additional_spares);
                family_over || relay_over
            };

        let mut compacted_floor = target.1;

        // Step 3A: Before touching any untouched live batch, try merging into
        // an already-dirty or already-planned same-`acct_family` replacement
        // group whenever doing so saves a REQ (e.g., fitting a newly joined
        // route into a dirty unsettled batch's 44 survivors at floor 100 while
        // keeping untouched partial batches live and peak REQs within cap).
        let mut merged_other_targets = HashSet::<BatchFamily>::new();
        for group_idx in 0..other_groups.len() {
            if incoming_partials != 1 {
                break;
            }
            if merged_other_targets.contains(&other_groups[group_idx].wire_target) {
                continue;
            }
            let remaining_kept = non_compactable_kept + victims.len();
            if !exceeds_cap(remaining_kept, incoming_partials, &budget) {
                break;
            }
            let group_wire_target = other_groups[group_idx].wire_target.clone();
            if group_wire_target.0 != target.0 {
                continue;
            }
            let mut new_indices = Vec::new();
            let mut seen_new = HashSet::new();
            let mut candidate_floor = min_floor(compacted_floor, group_wire_target.1);
            for (idx, route) in wanted.iter().enumerate() {
                if route.target == group_wire_target
                    && route_issued(&dirty_batches, route)
                    && !pinned_set.contains(&idx)
                    && seen_new.insert(idx)
                {
                    candidate_floor = min_floor(candidate_floor, route.target.1);
                    new_indices.push(idx);
                }
            }
            for &dirty_idx in &other_groups[group_idx].dirty_batches {
                candidate_floor = min_floor(candidate_floor, live_batches[dirty_idx].family.1);
                for key in &live_batches[dirty_idx].member_keys {
                    if let Some(&idx) = wanted_idx_by_key.get(key)
                        && !pinned_set.contains(&idx)
                        && seen_new.insert(idx)
                    {
                        candidate_floor = min_floor(candidate_floor, wanted[idx].target.1);
                        new_indices.push(idx);
                    }
                }
            }
            if new_indices.is_empty() {
                continue;
            }
            let candidate_wire_target = (target.0.clone(), candidate_floor);
            let extra_coexisting_indices = wanted
                .iter()
                .enumerate()
                .filter(|(idx, route)| {
                    !pinned_set.contains(idx)
                        && !seen_new.contains(idx)
                        && route_issued(&dirty_batches, route)
                        && route.target == candidate_wire_target
                })
                .map(|(idx, _)| idx)
                .collect::<Vec<_>>();
            let extra_coexisting = extra_coexisting_indices.len();
            let new_before = batches_needed(extra_coexisting)
                + batches_needed(issued_count)
                + batches_needed(new_indices.len());
            let new_after = batches_needed(extra_coexisting + issued_count + new_indices.len());
            if new_after >= new_before {
                continue;
            }
            compacted_floor = candidate_floor;
            let mut added_routes = 0usize;
            for idx in new_indices.into_iter().chain(extra_coexisting_indices) {
                if pinned_set.insert(idx) {
                    pinned_indices.push(idx);
                    added_routes += 1;
                }
            }
            pin_routes_to(&mut wanted, &pinned_indices, &target.0, compacted_floor);
            non_compactable_kept =
                non_compactable_kept.saturating_sub(other_groups[group_idx].count);
            merged_other_targets.insert(group_wire_target.clone());
            budget.remove_planned_wire_target(&acct_family, &group_wire_target);
            if extra_coexisting > 0 && candidate_wire_target != group_wire_target {
                for other in &other_groups {
                    if other.wire_target == candidate_wire_target
                        && merged_other_targets.insert(other.wire_target.clone())
                    {
                        non_compactable_kept = non_compactable_kept.saturating_sub(other.count);
                        budget.remove_planned_wire_target(&acct_family, &other.wire_target);
                    }
                }
            }
            issued_count += added_routes;
            incoming_partials = usize::from(!issued_count.is_multiple_of(GROUP_BATCH_ROUTES));
        }
        other_groups.retain(|group| !merged_other_targets.contains(&group.wire_target));

        // Step 3B: Single-victim untouched compaction (Tiers 0, 1, 2). Fold a
        // victim only when accounting for coexisting routes already issued at
        // the resulting wire floor strictly saves a REQ without raising peak
        // add-before-close REQs.
        let mut skipped_victims = Vec::<(u8, usize, usize)>::new();
        let mut next_victim = 0usize;
        while incoming_partials == 1 && next_victim < victims.len() {
            let remaining_kept =
                non_compactable_kept + skipped_victims.len() + (victims.len() - next_victim);
            if !exceeds_cap(remaining_kept, incoming_partials, &budget) {
                break;
            }
            let (tier, victim_routes, victim_idx) = victims[next_victim];
            next_victim += 1;

            let mut candidate_floor = compacted_floor;
            if tier == 2 {
                for key in &live_batches[victim_idx].member_keys {
                    if let Some(&idx) = wanted_idx_by_key.get(key) {
                        candidate_floor = min_floor(candidate_floor, wanted[idx].target.1);
                    }
                }
                candidate_floor = min_floor(candidate_floor, live_batches[victim_idx].family.1);
            }
            let candidate_wire_target = (target.0.clone(), candidate_floor);
            let coexisting_indices = wanted
                .iter()
                .enumerate()
                .filter(|(idx, route)| {
                    !pinned_set.contains(idx)
                        && route_issued(&dirty_batches, route)
                        && route.target == candidate_wire_target
                })
                .map(|(idx, _)| idx)
                .collect::<Vec<_>>();
            let coexisting_count = coexisting_indices.len();
            let new_before = batches_needed(coexisting_count) + batches_needed(issued_count);
            let reqs_before = new_before + 1;
            let new_after = batches_needed(coexisting_count + issued_count + victim_routes);
            if new_after > new_before || new_after >= reqs_before {
                skipped_victims.push((tier, victim_routes, victim_idx));
                continue;
            }

            dirty_batches.insert(victim_idx);
            let mut added_routes = 0usize;
            for idx in coexisting_indices {
                if pinned_set.insert(idx) {
                    pinned_indices.push(idx);
                    added_routes += 1;
                }
            }
            if coexisting_count > 0 {
                let mut absorbed_count = 0usize;
                other_groups.retain(|group| {
                    if group.wire_target == candidate_wire_target {
                        absorbed_count += group.count;
                        false
                    } else {
                        true
                    }
                });
                non_compactable_kept = non_compactable_kept.saturating_sub(absorbed_count);
                budget.remove_planned_wire_target(&acct_family, &candidate_wire_target);
            }
            for key in &live_batches[victim_idx].member_keys {
                if let Some(&idx) = wanted_idx_by_key.get(key)
                    && pinned_set.insert(idx)
                {
                    pinned_indices.push(idx);
                    added_routes += 1;
                }
            }
            compacted_floor = candidate_floor;
            if tier >= 1 || compacted_floor != target.1 {
                pin_routes_to(&mut wanted, &pinned_indices, &target.0, compacted_floor);
            }
            issued_count += added_routes;
            incoming_partials = usize::from(!issued_count.is_multiple_of(GROUP_BATCH_ROUTES));
        }

        // Step 3C: Bounded multi-victim compaction for settled (Tier 0/1)
        // skipped victims when no single victim fit (e.g., repeated 26-route
        // joins: `26 + 26 + 26 = 78 -> [50, 28]`). Unsettled Tier 2 victims
        // are excluded so multi-victim expansion never replays unsettled
        // history or surges peak REQs on tight unsettled relays.
        let mut skipped_unsettled = Vec::<(u8, usize, usize)>::new();
        let mut skipped_settled = Vec::<(u8, usize, usize)>::new();
        for victim in skipped_victims {
            if victim.0 <= 1 {
                skipped_settled.push(victim);
            } else {
                skipped_unsettled.push(victim);
            }
        }
        while incoming_partials == 1 && !skipped_settled.is_empty() {
            let remaining_kept = non_compactable_kept
                + skipped_unsettled.len()
                + skipped_settled.len()
                + (victims.len() - next_victim);
            if !exceeds_cap(remaining_kept, incoming_partials, &budget) {
                break;
            }
            let candidate_wire_target = (target.0.clone(), compacted_floor);
            let coexisting_indices = wanted
                .iter()
                .enumerate()
                .filter(|(idx, route)| {
                    !pinned_set.contains(idx)
                        && route_issued(&dirty_batches, route)
                        && route.target == candidate_wire_target
                })
                .map(|(idx, _)| idx)
                .collect::<Vec<_>>();
            let coexisting_count = coexisting_indices.len();
            let new_before = batches_needed(coexisting_count) + batches_needed(issued_count);

            let mut sum_routes = 0usize;
            let mut chosen_k = None;
            let mut chosen_surge = 0usize;
            for (pos, &(_, victim_routes, _)) in skipped_settled.iter().enumerate() {
                sum_routes += victim_routes;
                let k = pos + 1;
                let reqs_before = new_before + k;
                let new_after = batches_needed(coexisting_count + issued_count + sum_routes);
                if new_after < reqs_before {
                    let surge = new_after.saturating_sub(new_before);
                    if budget.can_absorb_multi_victim_surge(&target_relay_keys, surge) {
                        chosen_k = Some(k);
                        chosen_surge = surge;
                    }
                    break;
                }
            }
            let Some(k) = chosen_k else {
                break;
            };
            budget.record_multi_victim_surge(&target_relay_keys, chosen_surge);
            let mut added_routes = 0usize;
            for idx in coexisting_indices {
                if pinned_set.insert(idx) {
                    pinned_indices.push(idx);
                    added_routes += 1;
                }
            }
            if coexisting_count > 0 {
                let mut absorbed_count = 0usize;
                other_groups.retain(|group| {
                    if group.wire_target == candidate_wire_target {
                        absorbed_count += group.count;
                        false
                    } else {
                        true
                    }
                });
                non_compactable_kept = non_compactable_kept.saturating_sub(absorbed_count);
                budget.remove_planned_wire_target(&acct_family, &candidate_wire_target);
            }
            let mut any_tier_1 = false;
            for (tier, _, victim_idx) in skipped_settled.drain(..k) {
                any_tier_1 |= tier >= 1;
                dirty_batches.insert(victim_idx);
                for key in &live_batches[victim_idx].member_keys {
                    if let Some(&idx) = wanted_idx_by_key.get(key)
                        && pinned_set.insert(idx)
                    {
                        pinned_indices.push(idx);
                        added_routes += 1;
                    }
                }
            }
            if any_tier_1 || compacted_floor != target.1 {
                pin_routes_to(&mut wanted, &pinned_indices, &target.0, compacted_floor);
            }
            issued_count += added_routes;
            incoming_partials = usize::from(!issued_count.is_multiple_of(GROUP_BATCH_ROUTES));
        }

        let remaining_skipped = skipped_unsettled.len() + skipped_settled.len();

        // Step 3D: Fallback for rollbackable 0-surviving-route dirty batches
        // sharing a wire family with other dirty routes.
        for dirty_idx in dirty_rollbackable_empty {
            if incoming_partials != 1 {
                break;
            }
            let remaining_kept =
                non_compactable_kept + remaining_skipped + (victims.len() - next_victim);
            if !exceeds_cap(remaining_kept, incoming_partials, &budget) {
                break;
            }
            let dirty_family = live_batches[dirty_idx].family.clone();
            let mut new_indices = Vec::new();
            let mut seen_new = HashSet::new();
            for &other_idx in &dirty_batches {
                if live_batches[other_idx].family == dirty_family {
                    for key in &live_batches[other_idx].member_keys {
                        if let Some(&idx) = wanted_idx_by_key.get(key)
                            && !pinned_set.contains(&idx)
                            && seen_new.insert(idx)
                        {
                            new_indices.push(idx);
                        }
                    }
                }
            }
            let tail = issued_count % GROUP_BATCH_ROUTES;
            if tail + new_indices.len() > GROUP_BATCH_ROUTES {
                continue;
            }
            compacted_floor = min_floor(compacted_floor, dirty_family.1);
            for &idx in &new_indices {
                compacted_floor = min_floor(compacted_floor, wanted[idx].target.1);
                pinned_set.insert(idx);
                pinned_indices.push(idx);
            }
            pin_routes_to(&mut wanted, &pinned_indices, &target.0, compacted_floor);
            non_compactable_kept -= 1;
            issued_count += new_indices.len();
            incoming_partials = usize::from(!issued_count.is_multiple_of(GROUP_BATCH_ROUTES));
        }

        if incoming_partials == 1 {
            let remaining_kept =
                non_compactable_kept + remaining_skipped + (victims.len() - next_victim);
            let projected_spares = (remaining_kept + incoming_partials).saturating_sub(1);
            let final_wire_target = (target.0.clone(), compacted_floor);
            budget.record_planned_partial(
                &acct_family,
                final_wire_target,
                &target_relay_keys,
                projected_spares,
            );
        }
    }

    // 4. Group dirty batches and issued target families into connected
    //    `FamilyRepack` units so unrelated families commit or roll back apart.
    let mut parent = dirty_batches
        .iter()
        .map(|&b_idx| {
            let family = live_batches[b_idx].family.clone();
            (family.clone(), family)
        })
        .collect::<HashMap<_, _>>();
    fn root(parent: &HashMap<BatchFamily, BatchFamily>, family: &BatchFamily) -> BatchFamily {
        let mut family = family;
        while let Some(up) = parent.get(family).filter(|up| *up != family) {
            family = up;
        }
        family.clone()
    }
    for route in &wanted {
        if !route_issued(&dirty_batches, route) {
            continue;
        }
        parent
            .entry(route.target.clone())
            .or_insert_with(|| route.target.clone());
        if let Some(b_idx) = route.carrier {
            let carrier_family = &live_batches[b_idx].family;
            parent
                .entry(carrier_family.clone())
                .or_insert_with(|| carrier_family.clone());
            let (from, to) = (root(&parent, carrier_family), root(&parent, &route.target));
            if from != to {
                parent.insert(from, to);
            }
        }
    }

    let mut repacks = Vec::<FamilyRepack>::new();
    let mut slots = HashMap::new();
    let mut slot = |root: BatchFamily, repacks: &mut Vec<FamilyRepack>| {
        *slots.entry(root).or_insert_with(|| {
            repacks.push(FamilyRepack::default());
            repacks.len() - 1
        })
    };
    for route in &wanted {
        if !route_issued(&dirty_batches, route) {
            continue;
        }
        let index = slot(root(&parent, &route.target), &mut repacks);
        repacks[index].routes.push(route.issue.clone());
        if route.carrier.is_none() {
            repacks[index].added.insert(route.key.clone());
        }
    }
    for (b_idx, batch) in live_batches.iter().enumerate() {
        if dirty_batches.contains(&b_idx) {
            let index = slot(root(&parent, &batch.family), &mut repacks);
            repacks[index].replaced.push(batch.subscription.clone());
        }
    }
    for route in removed {
        let key = route.route_key();
        if let Some(&b_idx) = carried_by.get(&key) {
            let index = slot(root(&parent, &live_batches[b_idx].family), &mut repacks);
            repacks[index].removed.insert(key);
        }
    }

    let mut next_batch = routes.next_batch;
    for repack in &mut repacks {
        repack.batches = pack_group_batches(account_id, &repack.routes, routes.attempt, next_batch);
        next_batch =
            next_batch.saturating_add(u32::try_from(repack.batches.len()).unwrap_or(u32::MAX));
    }
    repacks
}

/// Pack per-route group REQs into batches of at most [`GROUP_BATCH_ROUTES`]
/// routes that share endpoints and `since`, keeping the routes' order, and
/// number them from `first_batch`. Only routes with one floor share a batch,
/// so a deep retained or newly joined route never drags the others' replay
/// back with it.
fn pack_group_batches(
    account_id: &MemberId,
    routes: &[NostrSubscription],
    attempt: SubscriptionAttempt,
    first_batch: u32,
) -> Vec<NostrSubscription> {
    let mut families: Vec<(BatchFamily, Vec<TransportEndpoint>, Vec<GroupBatchRoute>)> = Vec::new();
    for route in routes {
        let NostrSubscription::Group {
            group_id,
            transport_group_id,
            endpoints,
            since,
            ..
        } = route
        else {
            continue;
        };
        let key = (normalized_endpoints(endpoints), *since);
        let member = GroupBatchRoute {
            group_id: group_id.clone(),
            transport_group_id: transport_group_id.clone(),
        };
        match families.iter_mut().find(|(family, ..)| *family == key) {
            Some((_, _, members)) => members.push(member),
            None => families.push((key, endpoints.clone(), vec![member])),
        }
    }
    let mut batch = first_batch;
    let mut batches = Vec::new();
    for ((_, since), endpoints, members) in families {
        for chunk in members.chunks(GROUP_BATCH_ROUTES) {
            batches.push(NostrSubscription::GroupBatch {
                account_id: account_id.clone(),
                routes: chunk.to_vec(),
                endpoints: endpoints.clone(),
                since,
                attempt,
                batch,
            });
            batch = batch.saturating_add(1);
        }
    }
    batches
}

/// Route identity of a group subscription, independent of both the `since`
/// floor and the issuing attempt. Route comparison spans activations, so it
/// must not see either.
fn group_route_key(
    account_id: &MemberId,
    group: &TransportGroupSubscription,
) -> NostrSubscriptionRouteKey {
    NostrSubscriptionRouteKey::Group {
        account_id: account_id.clone(),
        group_id: group.group_id.clone(),
        transport_group_id: group.transport_group_id.clone(),
        endpoints: normalized_endpoints(&group.endpoints),
    }
}

/// Whether a route is retained and the `since` its REQ is issued with.
///
/// A group's current route resumes from the account's `since`. A retained
/// route resumes from its own floor, and never from later than the account's
/// `since`: members that have not applied the route change still send to the
/// old address, with timestamps the account cursor, which the current route
/// drives, may already have passed. A retained route without a floor is
/// backfilled in full.
fn group_route_since(
    group: &TransportGroupSubscription,
    prior: bool,
    since: Option<Timestamp>,
) -> (bool, Option<Timestamp>) {
    if !prior && group.retained_since.is_none() {
        return (false, since);
    }
    let floor = group
        .retained_since
        .zip(since)
        .map(|(floor, since)| floor.min(since));
    (true, floor)
}

/// Whether a REQ issued with `desired` reaches further back than one issued
/// with `issued`. `None` is unfloored, the widest of all.
fn floor_widens(desired: Option<Timestamp>, issued: Option<Timestamp>) -> bool {
    match (desired, issued) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(desired), Some(issued)) => desired < issued,
    }
}

/// The `since` of each group REQ in `subscriptions`, by route.
fn issued_group_since(
    subscriptions: &[NostrSubscription],
) -> impl Iterator<Item = (NostrSubscriptionRouteKey, Option<Timestamp>)> + '_ {
    subscriptions
        .iter()
        .filter_map(|subscription| match subscription {
            NostrSubscription::Group { since, .. } => Some((subscription.route_key(), *since)),
            _ => None,
        })
}

impl AccountRoutes {
    fn target_diff(
        &self,
        sync: &TransportGroupSync,
        target: &GroupId,
    ) -> Option<(Vec<NostrSubscription>, Vec<NostrSubscription>)> {
        let (added, removed) = self.diff_group_subscriptions(sync, Some(target));
        let reissue = sync.group_subscriptions.iter().any(|group| {
            <[u8; 32]>::try_from(group.transport_group_id.as_slice())
                .ok()
                .is_some_and(|id| self.reissue_routes.contains(&id))
        });
        (!added.is_empty() || !removed.is_empty() || reissue).then_some((added, removed))
    }

    fn diff_group_subscriptions(
        &self,
        sync: &TransportGroupSync,
        target: Option<&GroupId>,
    ) -> (Vec<NostrSubscription>, Vec<NostrSubscription>) {
        let account = &sync.account_id;
        let current = self
            .groups
            .iter()
            .filter(|group| target.is_none_or(|id| &group.group_id == id));
        let current_keys = current
            .clone()
            .map(|group| group_route_key(account, group))
            .collect::<HashSet<_>>();
        let prior = prior_group_route_keys(account, &sync.group_subscriptions);
        let mut desired_keys = HashSet::with_capacity(sync.group_subscriptions.len());
        let mut added = Vec::new();
        for group in &sync.group_subscriptions {
            let key = group_route_key(account, group);
            let (retained, since) = group_route_since(group, prior.contains(&key), sync.since);
            // Reissue a live route only to widen a retained route's floor.
            // A narrower floor could cut off history its batch is still returning.
            if !current_keys.contains(&key)
                || (retained
                    && self
                        .group_since
                        .get(&key)
                        .is_some_and(|issued| floor_widens(since, *issued)))
            {
                added.push(group_subscription(account, group, since, self.attempt));
            }
            desired_keys.insert(key);
        }
        let removed = current
            .filter(|group| !desired_keys.contains(&group_route_key(account, group)))
            .map(|group| group_subscription(account, group, None, self.attempt))
            .collect();
        (added, removed)
    }
}

/// Return route keys for retained prior addresses that carry no floor. App
/// routing orders each group's current signed route first and its retained
/// historical routes immediately afterward. A floored retained route is
/// recognized by its floor even if the relay-safety filter dropped the current
/// route. Among floorless routes, the first keeps the account cursor, and a
/// later distinct one is a retained route whose switch time the caller does
/// not know.
fn prior_group_route_keys(
    account_id: &MemberId,
    groups: &[TransportGroupSubscription],
) -> HashSet<NostrSubscriptionRouteKey> {
    let mut current_routes = HashMap::new();
    let mut prior_route_keys = HashSet::new();
    for group in groups.iter().filter(|group| group.retained_since.is_none()) {
        let route_key = group_route_key(account_id, group);
        let current = current_routes
            .entry(group.group_id.clone())
            .or_insert_with(|| route_key.clone());
        if *current != route_key {
            prior_route_keys.insert(route_key);
        }
    }
    prior_route_keys
}

fn normalized_endpoints(endpoints: &[TransportEndpoint]) -> Vec<TransportEndpoint> {
    let mut endpoints = endpoints.to_vec();
    endpoints.sort();
    endpoints.dedup();
    endpoints
}

fn endpoint_set_digest(endpoints: &[TransportEndpoint]) -> String {
    let mut values = endpoints
        .iter()
        .map(TransportEndpoint::as_str)
        .collect::<Vec<_>>();
    values.sort_unstable();
    values.dedup();

    let mut hasher = Sha256::new();
    for value in values {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn compact_subscription_id(kind: &str, components: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    hash_component(&mut hasher, kind.as_bytes());
    for component in components {
        hash_component(&mut hasher, component);
    }
    let digest = hex::encode(hasher.finalize());
    format!("marmot:{kind}:{}", &digest[..32])
}

fn hash_component(hasher: &mut Sha256, component: &[u8]) {
    hasher.update((component.len() as u64).to_be_bytes());
    hasher.update(component);
}

#[cfg(test)]
impl AccountReplayCoverage {
    fn reconnect(&mut self, relay: RelayIndex, connected_at: Option<u64>) {
        for plane in RelaySession::from(None).planes() {
            self.restart_relay(
                relay,
                plane,
                ReplayRestart::Connection,
                ReplayOrigin::Changed,
                connected_at,
                None,
            );
        }
    }

    fn stage_history(
        &mut self,
        relay: RelayIndex,
        delivery: TransportDelivery,
        tx: &mpsc::Sender<TransportDelivery>,
    ) {
        let id = delivery.source.subscription_id.as_deref().unwrap();
        self.record_stored_event(id, relay, delivery.message.timestamp.0);
        self.stage_delivery(delivery, Some(relay), ReplayInput::History, tx)
            .unwrap();
    }

    fn add_replay_batch(
        &mut self,
        batch: &NostrSubscription,
        connections: &HashMap<RelayIndex, RelayConnection>,
    ) -> String {
        let id = batch.subscription_id();
        self.add_subscription(
            id.clone(),
            batch,
            HashMap::from([
                (RelayIndex(1), RelayReplay::Awaiting),
                (RelayIndex(2), RelayReplay::Awaiting),
            ]),
            connections,
        );
        id
    }
}

#[cfg(all(test, feature = "sdk"))]
#[path = "../tests/support/group_receive.rs"]
mod group_receive;

#[cfg(test)]
mod batch_tests {
    use super::*;

    /// A full reply's EOSE ends that relay's input delegated in every
    /// activation: what it sent is admitted, but the query is never
    /// certified complete, because the recovery runner owes the rest.
    #[tokio::test]
    async fn a_full_reply_ends_delegated_across_reactivation() {
        let adapter = NostrTransportAdapter::new(Arc::new(ConnectionRelayClient::default()));
        let account = MemberId::new(vec![0xA1; 32]);
        for _ in 0..2 {
            adapter
                .activate_account(TransportAccountActivation {
                    account_id: account.clone(),
                    inbox_endpoints: vec![TransportEndpoint("wss://a.example".into())],
                    group_subscriptions: Vec::new(),
                    since: Some(Timestamp(100)),
                })
                .await
                .unwrap();
            let request = {
                let status = adapter.take_replay_status(&account).await;
                status.sources().next().unwrap().id().to_owned()
            };
            let endpoint = TransportEndpoint("wss://a.example".into());
            for index in 0..RELAY_REPLAY_PAGE_LIMIT as u64 {
                let mut id = [0_u8; 32];
                id[..8].copy_from_slice(&index.to_be_bytes());
                adapter
                    .observe_relay_event(&id, &endpoint, Some(&request), 100 + index)
                    .await;
            }
            let input = adapter.account_subscription_input(&account).await;
            assert!(
                !input.complete && !input.settled && !input.any,
                "a full count without physical EOSE is still waiting"
            );
            adapter.handle_relay_eose(endpoint, request).await;
            {
                let status = adapter.take_replay_status(&account).await;
                let source = status.sources().next().unwrap();
                let endpoint = source.endpoints().next().unwrap();
                assert!(endpoint.admitted(), "received input needs no native fetch");
                assert_eq!(
                    endpoint.live_count().unwrap().events,
                    RELAY_REPLAY_PAGE_LIMIT
                );
            }
            assert_eq!(
                adapter
                    .account_subscription_eose(&account)
                    .await
                    .relay_subscription_attempts_with_eose,
                0,
                "a full reply never certifies the whole query",
            );
            let input = adapter.account_subscription_input(&account).await;
            assert!(
                input.complete && input.settled && input.any,
                "current input ended even though the original query remains unproved"
            );
        }
    }

    #[tokio::test]
    async fn group_input_snapshots_isolate_healthy_groups_from_unresponsive_relays() {
        let adapter = NostrTransportAdapter::new(Arc::new(ConnectionRelayClient::default()));
        let account = MemberId::new(vec![0xA2; 32]);
        let good = TransportEndpoint("wss://good.example/".into());
        let dead = TransportEndpoint("wss://dead.example/".into());
        let refused = TransportEndpoint("wss://refused.example/".into());

        let healthy_group = GroupId::new(vec![0x11; 16]);
        let mixed_group = GroupId::new(vec![0x22; 16]);
        let dead_only_group = GroupId::new(vec![0x33; 16]);
        let refused_mixed_group = GroupId::new(vec![0x44; 16]);

        adapter
            .activate_account(TransportAccountActivation {
                account_id: account.clone(),
                inbox_endpoints: vec![dead.clone()],
                group_subscriptions: vec![
                    TransportGroupSubscription {
                        group_id: healthy_group.clone(),
                        transport_group_id: vec![0x11; 32],
                        endpoints: vec![good.clone()],
                        retained_since: Some(Timestamp(100)),
                    },
                    TransportGroupSubscription {
                        group_id: mixed_group.clone(),
                        transport_group_id: vec![0x22; 32],
                        endpoints: vec![good.clone(), dead.clone()],
                        retained_since: Some(Timestamp(100)),
                    },
                    TransportGroupSubscription {
                        group_id: dead_only_group.clone(),
                        transport_group_id: vec![0x33; 32],
                        endpoints: vec![dead.clone()],
                        retained_since: Some(Timestamp(100)),
                    },
                    TransportGroupSubscription {
                        group_id: refused_mixed_group.clone(),
                        transport_group_id: vec![0x44; 32],
                        endpoints: vec![good.clone(), refused.clone()],
                        retained_since: Some(Timestamp(100)),
                    },
                ],
                since: Some(Timestamp(100)),
            })
            .await
            .unwrap();

        let sources: Vec<(String, Vec<TransportEndpoint>)> = {
            let status = adapter.take_replay_status(&account).await;
            status
                .sources()
                .map(|source| {
                    (
                        source.id().to_owned(),
                        source
                            .endpoints()
                            .map(|endpoint| endpoint.endpoint().clone())
                            .collect(),
                    )
                })
                .collect()
        };

        for (request_id, endpoints) in sources {
            if endpoints.contains(&good) {
                adapter
                    .handle_relay_eose(good.clone(), request_id.clone())
                    .await;
            }
            if endpoints.contains(&refused) {
                adapter
                    .handle_relay_closed(
                        refused.clone(),
                        request_id,
                        SubscriptionRefusal {
                            category: None,
                            disposition: SubscriptionRefusalDisposition::Dropped,
                        },
                    )
                    .await;
            }
        }

        let account_input = adapter.account_subscription_input(&account).await;
        let per_group = adapter.account_group_subscription_inputs(&account).await;
        assert!(
            !account_input.complete && !account_input.settled && account_input.any,
            "account-wide input remains incomplete while dead relay subscriptions stay awaiting: account_input={account_input:?}, per_group={per_group:?}"
        );
        let healthy = per_group[&healthy_group];
        assert!(
            healthy.complete && healthy.settled && healthy.any,
            "healthy group must be complete despite dead inbox and sibling group relays: {healthy:?}"
        );
        let mixed = per_group[&mixed_group];
        assert!(
            !mixed.complete && !mixed.settled && mixed.any,
            "group with one EOSE relay and one silent relay must report any=true, complete=false: {mixed:?}"
        );
        let dead_only = per_group[&dead_only_group];
        assert!(
            !dead_only.complete && !dead_only.settled && !dead_only.any,
            "group with only silent relays must report any=false: {dead_only:?}"
        );
        let refused_mixed = per_group[&refused_mixed_group];
        assert!(
            !refused_mixed.complete && refused_mixed.settled && refused_mixed.any,
            "group with one EOSE relay and one dropped refusal must report settled=true, any=true: {refused_mixed:?}"
        );
    }

    fn route(index: u8, endpoint: &str, since: Option<u64>) -> NostrSubscription {
        NostrSubscription::Group {
            account_id: MemberId::new(vec![0xA1; 32]),
            group_id: GroupId::new(vec![index; 16]),
            transport_group_id: vec![index; 32],
            endpoints: vec![TransportEndpoint(endpoint.to_owned())],
            since: since.map(Timestamp),
            attempt: SubscriptionAttempt::INITIAL,
        }
    }

    fn batch_shape(batch: &NostrSubscription) -> (u32, usize, Option<Timestamp>) {
        let NostrSubscription::GroupBatch {
            routes,
            since,
            batch,
            ..
        } = batch
        else {
            panic!("a group batch");
        };
        (*batch, routes.len(), *since)
    }

    /// Routes share a batch only with routes on the same relays at the same
    /// floor, in their order, at most `GROUP_BATCH_ROUTES` to a batch, and the
    /// batches are numbered from the first number given.
    #[test]
    fn routes_pack_by_relays_and_floor_in_whole_batches() {
        let mut routes = (0..GROUP_BATCH_ROUTES as u8 + 3)
            .map(|index| route(index, "wss://a.example", Some(100)))
            .collect::<Vec<_>>();
        routes.push(route(200, "wss://a.example", Some(50)));
        routes.push(route(201, "wss://b.example", Some(100)));
        let account = MemberId::new(vec![0xA1; 32]);
        let batches = pack_group_batches(&account, &routes, SubscriptionAttempt::INITIAL, 7);
        assert_eq!(
            batches.iter().map(batch_shape).collect::<Vec<_>>(),
            vec![
                (7, GROUP_BATCH_ROUTES, Some(Timestamp(100))),
                (8, 3, Some(Timestamp(100))),
                (9, 1, Some(Timestamp(50))),
                (10, 1, Some(Timestamp(100))),
            ]
        );
        let ids = batches
            .iter()
            .map(NostrSubscription::subscription_id)
            .collect::<HashSet<_>>();
        assert_eq!(ids.len(), batches.len(), "every batch has its own id");
        assert!(batches[0].carries_group(&GroupId::new(vec![0; 16])));
        assert!(!batches[0].carries_group(&GroupId::new(vec![200; 16])));
    }

    fn replay_coverage(routes: usize) -> (AccountReplayCoverage, String, Arc<ReplayLosses>) {
        replay_coverage_on(routes, &HashMap::new())
    }

    /// [`replay_coverage`] issued while the relay client reported
    /// `connections` open.
    fn replay_coverage_on(
        routes: usize,
        connections: &HashMap<RelayIndex, RelayConnection>,
    ) -> (AccountReplayCoverage, String, Arc<ReplayLosses>) {
        let account = MemberId::new(vec![0xA1; 32]);
        let routes = (0..routes as u8)
            .map(|index| route(index, "wss://a.example", Some(100)))
            .collect::<Vec<_>>();
        let batch =
            pack_group_batches(&account, &routes, SubscriptionAttempt::INITIAL, 0).remove(0);
        let losses = Arc::new(ReplayLosses::default());
        let mut coverage =
            AccountReplayCoverage::new(account, losses.clone(), Arc::default(), Arc::default());
        let id = coverage.add_replay_batch(&batch, connections);
        (coverage, id, losses)
    }

    #[tokio::test(start_paused = true)]
    async fn repack_keeps_peer_fence() {
        let (mut coverage, old, losses) = replay_coverage(1);
        coverage.record_eose(&old, RelayIndex(1));
        let mut previous = old;
        for serial in 1..=2 {
            let account = MemberId::new(vec![0xA1; 32]);
            let source = pack_group_batches(
                &account,
                &[route(0, "wss://a.example", Some(100))],
                SubscriptionAttempt::INITIAL,
                serial,
            )
            .remove(0);
            let id = coverage.add_replay_batch(&source, &HashMap::new());
            coverage.remove_subscription(&previous);
            let group = coverage.groups.values().next().unwrap();
            assert!(
                !coverage.group_ready(group),
                "every replacement peer must establish its own history boundary"
            );
            previous = id;
        }
        assert!(losses.pending.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn empty_admission_holds_payload() {
        let (mut coverage, id, losses) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        let group = coverage.groups.values().next().unwrap();
        assert!(
            !coverage.group_ready(group),
            "a current peer still owes older input"
        );
        assert!(
            coverage.request_admitted(&id, Some(RelayIndex(1))),
            "empty input keeps limited one-peer native admission"
        );
        assert!(
            coverage.admission_pending(),
            "an in-deadline group peer still fences the cursor's original range"
        );
        assert!(
            !coverage.snapshot().complete(),
            "limited admission is not all-peer history certification"
        );
        tokio::time::advance(REPLAY_WAIT_LIMIT).await;
        coverage.expire_replay(tokio::time::Instant::now());
        assert!(coverage.group_ready(coverage.groups.values().next().unwrap()));
        assert!(
            !coverage.admission_pending(),
            "finite empty expiry releases placement without inventing EOSE or loss"
        );
        assert!(!coverage.snapshot().complete());
        assert!(losses.pending.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn dormant_metadata_is_not_loss() {
        let (mut coverage, id, losses) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        tokio::time::advance(REPLAY_WAIT_LIMIT).await;
        coverage.expire_replay(tokio::time::Instant::now());
        assert!(
            losses.pending.lock().unwrap().is_empty(),
            "an empty peer does not discard history"
        );
        coverage.record_stored_event(&id, RelayIndex(2), 150);
        assert!(losses.pending.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn dormant_empty_stream_can_end() {
        let (mut coverage, id, losses) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        tokio::time::advance(REPLAY_WAIT_LIMIT).await;
        coverage.expire_replay(tokio::time::Instant::now());
        coverage.record_eose(&id, RelayIndex(2));
        assert!(coverage.snapshot().complete());
        assert!(losses.pending.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn eose_wins_its_deadline() {
        let (mut coverage, id, losses) = replay_coverage(1);
        coverage.record_stored_event(&id, RelayIndex(1), 150);
        tokio::time::advance(REPLAY_WAIT_LIMIT).await;
        coverage.record_eose(&id, RelayIndex(1));
        assert!(coverage.request_admitted(&id, Some(RelayIndex(1))));
        assert!(coverage.endpoint_deadlines[&id][&RelayIndex(1)].boundary_admitted);
        assert!(losses.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn boundary_survives_live_pin() {
        let (mut coverage, id, _) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        let group = GroupId::new(vec![0; 16]);
        coverage.pin_delivery([7; 32], Some(&group));
        assert!(coverage.admission_pending());
        assert!(coverage.endpoint_deadlines[&id][&RelayIndex(1)].boundary_admitted);
        coverage.ack_placement(&MessageId::new(vec![7; 32]));
        coverage.restart_request(&id, RelayIndex(1), ReplayStart::Gap);
        assert!(!coverage.endpoint_deadlines[&id][&RelayIndex(1)].boundary_admitted);
    }
    fn backdate_request(coverage: &mut AccountReplayCoverage, id: &str) -> u64 {
        let endpoint = coverage
            .endpoint_deadlines
            .get_mut(id)
            .unwrap()
            .get_mut(&RelayIndex(1))
            .unwrap();
        endpoint.requested_at -= 600;
        endpoint.requested_at
    }

    /// A physical EOSE keeps what its relay counted for the whole filter,
    /// with the stamp taken before the REQ went out. The connection dropping
    /// ends that count; receiver loss ends a count with nothing kept, and so
    /// does a reconnect with no disconnect seen. The REQ the SDK sends again
    /// on reconnecting streams only from its own EOSE.
    #[tokio::test]
    async fn live_count_lasts_one_generation() {
        let before = unix_now_seconds();
        let (mut coverage, id, _) = replay_coverage(2);
        let requested_at = coverage.endpoint_deadlines[&id][&RelayIndex(1)].requested_at;
        assert!((before..=unix_now_seconds()).contains(&requested_at));
        let requested_at = backdate_request(&mut coverage, &id);
        for created_at in [150, 120, 130] {
            coverage.record_stored_event(&id, RelayIndex(1), created_at);
        }
        coverage.record_eose(&id, RelayIndex(1));
        let count = ReplayLiveCount {
            events: 3,
            oldest: Some(120),
            requested_at,
            live_from: requested_at,
            sent_nothing: false,
            withheld: false,
        };
        let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
        assert!(endpoint.boundary_admitted);
        assert_eq!(endpoint.live_count, Some(count));
        let first = ReplaySourceGeneration(endpoint.serial);
        assert!(
            coverage.endpoint_deadlines[&id][&RelayIndex(2)]
                .live_count
                .is_none(),
            "a relay counts only once its own EOSE arrives"
        );

        coverage.end_relay_live_counts(RelayIndex(1), TransportDeliveryPlane::Group);
        coverage.restart_request(&id, RelayIndex(1), ReplayStart::Connection);
        let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
        assert!(endpoint.live_count.is_none());
        let ended = endpoint.ended_count.expect("the admitted count ended");
        assert!(ended.generation == first);
        assert_eq!(ended.count, count);
        assert!(ReplaySourceGeneration(endpoint.serial) != first);

        // The reconnect's own EOSE counts afresh; receiver loss then ends it
        // without keeping it, and the earlier ended count stays.
        let eose = unix_now_seconds();
        coverage.record_eose(&id, RelayIndex(1));
        let resent = coverage.endpoint_deadlines[&id][&RelayIndex(1)]
            .live_count
            .expect("the resent REQ's EOSE counts");
        assert_eq!(
            (resent.events, resent.oldest, resent.requested_at),
            (0, None, requested_at)
        );
        assert!((eose..=unix_now_seconds()).contains(&resent.live_from));
        coverage.restart_request(&id, RelayIndex(1), ReplayStart::Gap);
        let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
        assert!(endpoint.live_count.is_none());
        assert!(endpoint.ended_count.expect("kept").generation == first);

        // A reconnect the transport reported no disconnect for keeps no
        // count from the old connection.
        coverage.record_eose(&id, RelayIndex(1));
        coverage.restart_request(&id, RelayIndex(1), ReplayStart::Connection);
        let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
        assert!(endpoint.live_count.is_none());
        assert!(endpoint.ended_count.expect("kept").generation == first);
    }

    /// A connection boundary's stamp bounds every REQ the boundary restarts
    /// from below, so their next counts carry it; one without a stamp keeps
    /// the earlier one, which bounds every later send too, and a stamp older
    /// than the one held never moves it back. Whatever the stamp, a REQ the
    /// SDK sent again streams only from its EOSE: a stale or missing stamp
    /// never lets its tail cover the time the REQ was down.
    #[tokio::test]
    async fn a_reconnect_carries_its_connection_stamp() {
        let (mut coverage, id, _) = replay_coverage(1);
        let issued = coverage.endpoint_deadlines[&id][&RelayIndex(1)].requested_at;
        let requested_at = |coverage: &AccountReplayCoverage| {
            coverage.endpoint_deadlines[&id][&RelayIndex(1)].requested_at
        };
        coverage.reconnect(RelayIndex(1), Some(issued + 600));
        assert_eq!(requested_at(&coverage), issued + 600);
        coverage.record_eose(&id, RelayIndex(1));
        assert_eq!(
            coverage.endpoint_deadlines[&id][&RelayIndex(1)]
                .live_count
                .map(|count| count.requested_at),
            Some(issued + 600)
        );
        for stamp in [None, Some(issued)] {
            coverage.reconnect(RelayIndex(1), stamp);
            assert_eq!(requested_at(&coverage), issued + 600);
        }

        // The pool can report the previous connection's time, or none, for
        // a resend: the count keeps the stale stamp as its proof's end, but
        // its tail starts at this EOSE.
        let (mut coverage, id, _) = replay_coverage(1);
        let issued = backdate_request(&mut coverage, &id);
        coverage.record_eose(&id, RelayIndex(1));
        coverage.end_relay_live_counts(RelayIndex(1), TransportDeliveryPlane::Group);
        coverage.reconnect(RelayIndex(1), Some(issued - 600));
        let eose = unix_now_seconds();
        coverage.record_eose(&id, RelayIndex(1));
        let count = coverage.endpoint_deadlines[&id][&RelayIndex(1)]
            .live_count
            .expect("the resend counts");
        assert_eq!(count.requested_at, issued);
        assert!((eose..=unix_now_seconds()).contains(&count.live_from));
    }

    /// A count streams only while the relay client reports, when asked, the
    /// connection its serial started on. Another connection, or none, ends
    /// that with no notification at all; the next serial a reconnect starts
    /// streams on the connection open then. A relay the client reported no
    /// connection to when the REQ was issued never streams in that serial.
    #[tokio::test]
    async fn a_count_streams_only_on_the_connection_its_serial_started_on() {
        let relay = TransportEndpoint("wss://a.example".to_owned());
        let first = RelayConnection::new(7, 1);
        let client = Arc::new(ConnectionRelayClient::default());
        client.reports(Some(first));
        let adapter = NostrTransportAdapter::new(client.clone());
        let account = MemberId::new(vec![0xA1; 32]);
        let (mut coverage, id, _) = replay_coverage_on(1, &HashMap::from([(RelayIndex(1), first)]));
        coverage.record_eose(&id, RelayIndex(1));
        coverage.record_eose(&id, RelayIndex(2));
        {
            let mut state = adapter.state.write().await;
            for (index, url) in
                (0..).zip(["wss://other.example", "wss://a.example", "wss://b.example"])
            {
                let endpoint = TransportEndpoint(url.to_owned());
                assert_eq!(state.relay_index.index_for(&endpoint), RelayIndex(index));
            }
            state
                .account_replay_coverage
                .insert(account.clone(), coverage);
        }
        // Per relay, a then b: whether it holds a live count, and whether it
        // streams. `endpoints()` comes in no fixed order, so sort by relay.
        let streams = || async {
            let status = adapter.take_replay_status(&account).await;
            let source = status.sources().next().expect("one live REQ");
            source
                .endpoints()
                .map(|endpoint| {
                    (
                        endpoint.endpoint().clone(),
                        (endpoint.live_count().is_some(), endpoint.streaming()),
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_values()
                .collect::<Vec<_>>()
        };
        assert_eq!(streams().await, [(true, true), (true, false)]);

        client.reports(Some(RelayConnection::new(7, 2)));
        assert_eq!(
            streams().await,
            [(true, false), (true, false)],
            "a reconnect the adapter has not seen"
        );

        for epoch in [[1, 1], [1, 2]] {
            assert!(
                adapter
                    .observe_replay_epoch(Some(&account), &relay, epoch, ReplayRestart::Connection)
                    .await
            );
        }
        adapter
            .state
            .write()
            .await
            .account_replay_coverage
            .get_mut(&account)
            .expect("installed")
            .record_eose(&id, RelayIndex(1));
        assert_eq!(streams().await, [(true, true), (true, false)]);

        client.reports(None);
        assert_eq!(streams().await, [(true, false), (true, false)]);
    }

    /// A disconnect ends the relay's live counts, and a disconnect of a
    /// connection already replaced, or of the other session's, changes nothing.
    #[tokio::test]
    async fn a_disconnect_ends_the_live_count() {
        let relay = TransportEndpoint("wss://a.example".to_owned());
        let adapter =
            ConnectionRelayClient::owing(TransportEndpoint("wss://elsewhere.example".to_owned()));
        let account = MemberId::new(vec![0xA1; 32]);
        let connections = HashMap::from([(RelayIndex(1), RelayConnection::new(1, 2))]);
        let (mut coverage, id, _) = replay_coverage_on(1, &connections);
        coverage.record_eose(&id, RelayIndex(1));
        let first = ReplaySourceGeneration(coverage.endpoint_deadlines[&id][&RelayIndex(1)].serial);
        {
            let mut state = adapter.state.write().await;
            let other = TransportEndpoint("wss://other.example".to_owned());
            assert_eq!(state.relay_index.index_for(&other), RelayIndex(0));
            assert_eq!(state.relay_index.index_for(&relay), RelayIndex(1));
            state
                .account_replay_coverage
                .insert(account.clone(), coverage);
        }
        let endpoint = || async {
            let state = adapter.state.read().await;
            let endpoint =
                &state.account_replay_coverage[&account].endpoint_deadlines[&id][&RelayIndex(1)];
            (endpoint.live_count, endpoint.ended_count)
        };
        assert!(
            adapter
                .observe_replay_epoch(Some(&account), &relay, [1, 2], ReplayRestart::Connection)
                .await
        );

        let inbox = RelaySession {
            account: Some(&account),
            plane: Some(TransportDeliveryPlane::AccountInbox),
        };
        for epoch in [[9, 1], [9, 2]] {
            assert!(
                adapter
                    .observe_replay_epoch(inbox, &relay, epoch, ReplayRestart::Connection)
                    .await
            );
            adapter
                .observe_replay_disconnect(inbox, &relay, epoch)
                .await;
        }
        assert!(
            endpoint().await.0.is_some(),
            "the inbox session's connection carries no group REQ"
        );

        let mut changes = adapter.replay_changes(&account).await.unwrap();
        let _ = changes.borrow_and_update();
        let tail_gen_before = adapter
            .take_replay_status(&account)
            .await
            .live_tail_ended_generation();

        adapter
            .observe_replay_disconnect(Some(&account), &relay, [1, 1])
            .await;
        let (live, ended) = endpoint().await;
        assert!(live.is_some() && ended.is_none(), "a replaced connection");
        assert!(
            !changes.has_changed().unwrap(),
            "stale disconnect must not notify replay_changes"
        );
        assert_eq!(
            adapter
                .take_replay_status(&account)
                .await
                .live_tail_ended_generation(),
            tail_gen_before
        );

        adapter
            .observe_replay_disconnect(Some(&account), &relay, [1, 2])
            .await;
        let (live, ended) = endpoint().await;
        assert!(live.is_none());
        assert!(ended.expect("the admitted count ended").generation == first);
        assert!(
            changes.has_changed().unwrap(),
            "ending a standing live count on disconnect must notify replay_changes"
        );
        let _ = changes.borrow_and_update();
        let status = adapter.take_replay_status(&account).await;
        let tail_gen_after = status.live_tail_ended_generation();
        assert_eq!(tail_gen_after, tail_gen_before + 1);
        let expected_endpoint = TransportEndpoint("wss://a.example/".to_owned());
        assert_eq!(
            status.live_tail_ended_units_since(tail_gen_before),
            Some(vec![(Some([0; 32]), &expected_endpoint)])
        );
        assert_eq!(
            status.live_tail_ended_units_since(tail_gen_after),
            Some(Vec::new())
        );
        drop(status);

        // A second disconnect with no active live count must not spuriously
        // wake replay_changes again.
        adapter
            .observe_replay_disconnect(Some(&account), &relay, [1, 2])
            .await;
        assert!(
            !changes.has_changed().unwrap(),
            "disconnect with no active live count must not notify replay_changes"
        );
        assert_eq!(
            adapter
                .take_replay_status(&account)
                .await
                .live_tail_ended_generation(),
            tail_gen_after
        );
    }

    /// An EOSE already in flight when the connection dropped belongs to no
    /// live stream, so it installs no count; the next serial's EOSE does.
    #[tokio::test]
    async fn an_eose_after_the_disconnect_counts_nothing_live() {
        let (mut coverage, id, _) = replay_coverage(1);
        coverage.end_relay_live_counts(RelayIndex(1), TransportDeliveryPlane::Group);
        coverage.record_eose(&id, RelayIndex(1));
        let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
        assert!(endpoint.live_count.is_none() && endpoint.ended_count.is_none());

        assert!(
            coverage
                .restart_request(&id, RelayIndex(1), ReplayStart::Connection)
                .is_some()
        );
        coverage.record_eose(&id, RelayIndex(1));
        assert!(
            coverage.endpoint_deadlines[&id][&RelayIndex(1)]
                .live_count
                .is_some()
        );
    }

    /// A relay's `CLOSED` after EOSE ends the REQ's live stream there, so its
    /// count ends, though the history it served stays admitted.
    #[tokio::test]
    async fn closed_after_eose_ends_the_live_count() {
        let connections = HashMap::from([(RelayIndex(1), RelayConnection::new(1, 1))]);
        let (mut coverage, id, _) = replay_coverage_on(1, &connections);
        coverage.record_eose(&id, RelayIndex(1));
        let mut changes = coverage.changes.tx.subscribe();
        let _ = changes.borrow_and_update();
        let tail_gen_before = coverage.ended_live_tails.lock().unwrap().generation;
        coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Dropped);
        let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
        assert!(endpoint.boundary_admitted, "EOSE is final");
        assert!(endpoint.live_count.is_none());
        assert!(endpoint.ended_count.is_some());
        {
            let log = coverage.ended_live_tails.lock().unwrap();
            assert_eq!(log.generation, tail_gen_before + 1);
            assert_eq!(
                log.log.back().copied(),
                Some((tail_gen_before + 1, Some([0; 32]), RelayIndex(1)))
            );
        }
        assert!(
            changes.has_changed().unwrap(),
            "post-EOSE CLOSED ending a live count must notify replay_changes"
        );
    }

    /// An EOSE on an endpoint with no recorded connection (`connection == None`)
    /// can never stream under `ReplayEndpointView::streaming()`, so tearing it
    /// down must NOT record an ended live tail or renew settled windows.
    #[tokio::test]
    async fn unknown_connection_eose_teardown_does_not_record_ended_live_tail() {
        // 1. Post-EOSE CLOSED (Dropped)
        let (mut coverage, id, _) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        assert!(coverage.endpoint_deadlines[&id][&RelayIndex(1)].boundary_admitted);
        assert!(
            coverage.endpoint_deadlines[&id][&RelayIndex(1)]
                .connection
                .is_none()
        );
        let gen_before = coverage.ended_live_tails.lock().unwrap().generation;
        coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Dropped);
        assert_eq!(
            coverage.ended_live_tails.lock().unwrap().generation,
            gen_before,
            "CLOSED on an unknown-connection EOSE must not record an ended live tail"
        );

        // 2. Post-EOSE CLOSED (Pending recount)
        let (mut coverage, id, _) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        let gen_before = coverage.ended_live_tails.lock().unwrap().generation;
        coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Pending);
        assert_eq!(
            coverage.ended_live_tails.lock().unwrap().generation,
            gen_before,
            "pending recount CLOSED on an unknown-connection EOSE must not record an ended live tail"
        );

        // 3. Subscription retirement (`remove_subscription`)
        let (mut coverage, id, _) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        let gen_before = coverage.ended_live_tails.lock().unwrap().generation;
        coverage.remove_subscription(&id);
        assert_eq!(
            coverage.ended_live_tails.lock().unwrap().generation,
            gen_before,
            "retiring an unknown-connection subscription must not record an ended live tail"
        );

        // 4. Whole-coverage teardown (`record_all_standing_live_tails_ended`)
        let (mut coverage, id, _) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        let gen_before = coverage.ended_live_tails.lock().unwrap().generation;
        coverage.record_all_standing_live_tails_ended();
        assert_eq!(
            coverage.ended_live_tails.lock().unwrap().generation,
            gen_before,
            "tearing down coverage with unknown connections must not record an ended live tail"
        );

        // 5. Boundary drop (`drop_boundary`)
        let (mut coverage, id, _) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        let endpoint = coverage
            .endpoint_deadlines
            .get_mut(&id)
            .unwrap()
            .get_mut(&RelayIndex(1))
            .unwrap();
        assert!(
            !endpoint.drop_boundary(),
            "drop_boundary on an unknown-connection EOSE must report no standing live tail"
        );
    }

    /// Retiring a subscription whose endpoint holds a standing live count (e.g.
    /// a batch repack whose replacement REQ is still awaiting EOSE) records the
    /// affected `(route, relay)` unit in `ended_live_tails` before dropping
    /// the endpoint.
    #[tokio::test]
    async fn retiring_subscription_with_standing_live_count_records_ended_tail_unit() {
        let connections = HashMap::from([(RelayIndex(1), RelayConnection::new(1, 1))]);
        let (mut coverage, id, _) = replay_coverage_on(1, &connections);
        coverage.record_eose(&id, RelayIndex(1));
        let gen_before = coverage.ended_live_tails.lock().unwrap().generation;

        coverage.remove_subscription(&id);
        {
            let log = coverage.ended_live_tails.lock().unwrap();
            assert_eq!(log.generation, gen_before + 1);
            assert_eq!(
                log.log.back().copied(),
                Some((gen_before + 1, Some([0; 32]), RelayIndex(1)))
            );
        }

        // Retiring a subscription with no active live count does not bump the
        // ended-tail log.
        let (mut coverage_no_eose, id_no_eose, _) = replay_coverage_on(1, &connections);
        let gen_no_eose = coverage_no_eose.ended_live_tails.lock().unwrap().generation;
        coverage_no_eose.remove_subscription(&id_no_eose);
        let log = coverage_no_eose.ended_live_tails.lock().unwrap();
        assert_eq!(log.generation, gen_no_eose);
        assert!(log.log.is_empty());
    }

    /// A NIP-67 `auth` reply or empty `more` reply installs a `withheld = true`
    /// count that `LiveCoverage::tails` excludes from standing live tails.
    /// Closing, dropping boundary, retiring, or tearing down such an endpoint
    /// must NOT record an ended live tail.
    #[tokio::test]
    async fn withheld_eose_teardown_does_not_record_ended_live_tail() {
        let connections = HashMap::from([(RelayIndex(1), RelayConnection::new(1, 1))]);
        let withheld_replies = [
            EoseReply {
                sent_nothing: true,
                more: true,
                auth: false,
            },
            EoseReply {
                sent_nothing: true,
                more: false,
                auth: true,
            },
        ];
        for reply in withheld_replies {
            // 1. Post-EOSE CLOSED (Dropped)
            let (mut coverage, id, _) = replay_coverage_on(1, &connections);
            coverage.record_eose_reply(&id, RelayIndex(1), reply);
            assert!(
                coverage.endpoint_deadlines[&id][&RelayIndex(1)]
                    .live_count
                    .expect("withheld count installed")
                    .withheld
            );
            let gen_before = coverage.ended_live_tails.lock().unwrap().generation;
            coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Dropped);
            assert_eq!(
                coverage.ended_live_tails.lock().unwrap().generation,
                gen_before,
                "CLOSED after withheld EOSE must not record an ended live tail"
            );

            // 2. Post-EOSE CLOSED (Pending recount)
            let (mut coverage, id, _) = replay_coverage_on(1, &connections);
            coverage.record_eose_reply(&id, RelayIndex(1), reply);
            let gen_before = coverage.ended_live_tails.lock().unwrap().generation;
            coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Pending);
            assert_eq!(
                coverage.ended_live_tails.lock().unwrap().generation,
                gen_before,
                "pending recount CLOSED after withheld EOSE must not record an ended live tail"
            );

            // 3. Subscription retirement (`remove_subscription`)
            let (mut coverage, id, _) = replay_coverage_on(1, &connections);
            coverage.record_eose_reply(&id, RelayIndex(1), reply);
            let gen_before = coverage.ended_live_tails.lock().unwrap().generation;
            coverage.remove_subscription(&id);
            assert_eq!(
                coverage.ended_live_tails.lock().unwrap().generation,
                gen_before,
                "retiring a subscription with only a withheld count must not record an ended live tail"
            );

            // 4. Whole-coverage teardown (`record_all_standing_live_tails_ended`)
            let (mut coverage, id, _) = replay_coverage_on(1, &connections);
            coverage.record_eose_reply(&id, RelayIndex(1), reply);
            let gen_before = coverage.ended_live_tails.lock().unwrap().generation;
            coverage.record_all_standing_live_tails_ended();
            assert_eq!(
                coverage.ended_live_tails.lock().unwrap().generation,
                gen_before,
                "tearing down coverage with only a withheld count must not record an ended live tail"
            );

            // 5. Boundary drop (`drop_boundary`)
            let (mut coverage, id, _) = replay_coverage_on(1, &connections);
            coverage.record_eose_reply(&id, RelayIndex(1), reply);
            let endpoint = coverage
                .endpoint_deadlines
                .get_mut(&id)
                .unwrap()
                .get_mut(&RelayIndex(1))
                .unwrap();
            assert!(
                !endpoint.drop_boundary(),
                "drop_boundary on a withheld count must report no standing live tail"
            );
        }
    }

    /// A failed reactivation rollback drops the replacement coverage, and a
    /// subsequent retry installs a new coverage. Both pre-existing standing
    /// counts replaced at reactivation start and standing counts established on
    /// a replacement subscription before a sibling subscription fails must be
    /// recorded durably on `AdapterState` and survive rollback and retry
    /// without resetting to `0`.
    #[tokio::test]
    async fn failed_activation_rollback_and_retry_preserves_ended_live_tail_log() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct PartialFailRelayClient {
            arm_partial_failure: AtomicBool,
            route_a_group: GroupId,
            route_b_group: GroupId,
            route_a_sub_tx: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<String>>>,
            release_fail_rx: tokio::sync::watch::Receiver<bool>,
        }

        #[async_trait]
        impl NostrRelayClient for PartialFailRelayClient {
            async fn subscribe(
                &self,
                subscription: NostrSubscription,
            ) -> Result<(), TransportAdapterError> {
                if self.arm_partial_failure.load(Ordering::SeqCst) {
                    if subscription.carries_group(&self.route_a_group) {
                        if let Some(tx) = self.route_a_sub_tx.lock().unwrap().take() {
                            let _ = tx.send(subscription.subscription_id());
                        }
                        return Ok(());
                    }
                    if subscription.carries_group(&self.route_b_group) {
                        let mut rx = self.release_fail_rx.clone();
                        let _ = rx.wait_for(|&released| released).await;
                        return Err(TransportAdapterError::Other(
                            "simulated subscribe failure".into(),
                        ));
                    }
                }
                Ok(())
            }

            async fn unsubscribe(
                &self,
                _subscription: NostrSubscription,
            ) -> Result<(), TransportAdapterError> {
                Ok(())
            }

            async fn unsubscribe_account(
                &self,
                _account_id: &MemberId,
                _replacements: &[NostrSubscription],
            ) -> Result<(), TransportAdapterError> {
                Ok(())
            }

            fn relay_connection(
                &self,
                _account: &MemberId,
                _endpoint: &TransportEndpoint,
                _plane: TransportDeliveryPlane,
            ) -> Option<RelayConnection> {
                Some(RelayConnection::new(1, 1))
            }

            async fn publish_event(
                &self,
                _endpoints: &[TransportEndpoint],
                _event: &NostrTransportEvent,
                _required_acks: usize,
            ) -> Result<NostrPublishOutcome, TransportAdapterError> {
                unreachable!("activation rollback test does not publish")
            }
        }

        let account = MemberId::new(vec![0xA1; 32]);
        let relay_a = TransportEndpoint("wss://a.example/".to_owned());
        let relay_b = TransportEndpoint("wss://b.example/".to_owned());
        let group_a = GroupId::new(vec![0x42; 16]);
        let group_b = GroupId::new(vec![0x43; 16]);
        let route_a = [0x77u8; 32];
        let route_b = [0x88u8; 32];
        let (route_a_sub_tx, route_a_sub_rx) = tokio::sync::oneshot::channel();
        let (release_fail_tx, release_fail_rx) = tokio::sync::watch::channel(false);

        let relay_client = Arc::new(PartialFailRelayClient {
            arm_partial_failure: AtomicBool::new(false),
            route_a_group: group_a.clone(),
            route_b_group: group_b.clone(),
            route_a_sub_tx: std::sync::Mutex::new(Some(route_a_sub_tx)),
            release_fail_rx,
        });
        let adapter = Arc::new(NostrTransportAdapter::new(relay_client.clone()));
        let activation = || TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![relay_a.clone()],
            since: Some(Timestamp(100)),
            group_subscriptions: vec![
                TransportGroupSubscription {
                    group_id: group_a.clone(),
                    transport_group_id: route_a.to_vec(),
                    endpoints: vec![relay_a.clone()],
                    retained_since: None,
                },
                TransportGroupSubscription {
                    group_id: group_b.clone(),
                    transport_group_id: route_b.to_vec(),
                    endpoints: vec![relay_b.clone()],
                    retained_since: None,
                },
            ],
        };

        // 1. Initial activation succeeds and `route_a`'s batch reaches EOSE,
        //    installing a standing `live_count` while `ended_live_tails` is
        //    still at generation `0`.
        adapter.activate_account(activation()).await.unwrap();
        let initial_sub_a = {
            let status = adapter.take_replay_status(&account).await;
            assert_eq!(status.live_tail_ended_generation(), 0);
            status
                .sources()
                .find(|s| s.group_routes().any(|r| *r == route_a))
                .expect("initial route_a batch active")
                .id()
                .to_owned()
        };
        adapter
            .handle_relay_eose(relay_a.clone(), initial_sub_a)
            .await;

        // 2. Reactivation replaces initial coverage (recording initial
        //    `route_a`), succeeds for replacement `route_a`, establishes a
        //    standing `live_count` on replacement `route_a` via EOSE while
        //    replacement `route_b` is held, and then fails `route_b` so
        //    `deactivate` rolls back the replacement coverage.
        relay_client
            .arm_partial_failure
            .store(true, Ordering::SeqCst);
        let adapter_for_task = Arc::clone(&adapter);
        let second_activation = activation();
        let reactivate_task =
            tokio::spawn(async move { adapter_for_task.activate_account(second_activation).await });

        let replacement_sub_a = route_a_sub_rx
            .await
            .expect("replacement route_a subscribed before route_b failed");
        let gen_after_replace = {
            let status = adapter.take_replay_status(&account).await;
            let gen_now = status.live_tail_ended_generation();
            assert!(
                gen_now > 0,
                "replacing initial coverage must record the initial standing live tail"
            );
            assert!(
                status
                    .live_tail_ended_units_since(0)
                    .expect("ended units intact after replacement")
                    .contains(&(Some(route_a), &relay_a)),
                "initial ended unit must be recorded before rollback"
            );
            gen_now
        };

        // Establish a standing `live_count` on the replacement `route_a` batch
        // itself, then fail sibling `route_b` to trigger rollback deactivation.
        adapter
            .handle_relay_eose(relay_a.clone(), replacement_sub_a)
            .await;
        assert_eq!(
            adapter
                .take_replay_status(&account)
                .await
                .live_tail_ended_generation(),
            gen_after_replace,
            "EOSE on replacement batch must not advance ended live-tail generation"
        );
        release_fail_tx.send_replace(true);
        assert!(reactivate_task.await.unwrap().is_err());

        let gen_after_rollback = {
            let status = adapter.take_replay_status(&account).await;
            let gen_now = status.live_tail_ended_generation();
            assert!(
                gen_now > gen_after_replace,
                "rollback deactivation must advance ended live-tail generation for the replacement batch's standing live count"
            );
            assert!(
                status
                    .live_tail_ended_units_since(gen_after_replace)
                    .expect("ended units intact after rollback")
                    .contains(&(Some(route_a), &relay_a)),
                "rollback deactivation must record the replacement batch's ended (route, relay) unit"
            );
            gen_now
        };

        // 3. A successful retry installs fresh coverage without resetting
        //    generation or losing the replacement-rollback unit.
        relay_client
            .arm_partial_failure
            .store(false, Ordering::SeqCst);
        adapter.activate_account(activation()).await.unwrap();
        let status = adapter.take_replay_status(&account).await;
        assert_eq!(
            status.live_tail_ended_generation(),
            gen_after_rollback,
            "retry activation must preserve the post-rollback ended live-tail generation"
        );
        assert!(
            status
                .live_tail_ended_units_since(gen_after_replace)
                .expect("ended units intact after retry")
                .contains(&(Some(route_a), &relay_a)),
            "retry activation must still report the replacement-rollback ended (route, relay) unit"
        );
    }

    /// The wire's word that a relay sent no EVENT frame rides on the live
    /// count of the EOSE it came with, and only when the SDK counted nothing
    /// either. A reply the SDK restores after a kept `CLOSED` takes its own
    /// EOSE's word.
    #[tokio::test]
    async fn a_live_count_carries_what_the_wire_showed() {
        let (mut coverage, id, _) = replay_coverage(2);
        let sent_nothing = |coverage: &AccountReplayCoverage, relay| {
            coverage.endpoint_deadlines[&id][&RelayIndex(relay)]
                .live_count
                .map(|count| count.sent_nothing)
        };
        let wire = |sent_nothing| EoseReply {
            sent_nothing,
            ..EoseReply::default()
        };
        coverage.record_eose_reply(&id, RelayIndex(1), wire(true));
        assert_eq!(sent_nothing(&coverage, 1), Some(true));
        coverage.record_stored_event(&id, RelayIndex(2), 150);
        coverage.record_eose_reply(&id, RelayIndex(2), wire(true));
        assert_eq!(
            sent_nothing(&coverage, 2),
            Some(false),
            "the SDK counted an event"
        );

        for shown in [false, true] {
            coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Pending);
            coverage.record_eose_reply(&id, RelayIndex(1), wire(shown));
            assert_eq!(sent_nothing(&coverage, 1), Some(shown), "restored");
        }
    }

    /// A relay whose EOSE carried NIP-67 `more` or `auth` said it held events
    /// back (mdk#3689): its input settles, but its reply is delegated, never
    /// complete original-query coverage. `auth` withholds the count's proof
    /// whatever it sent; `more` only when it sent nothing, since a cut
    /// reply's events still prove what is newer than the oldest of them.
    #[tokio::test]
    async fn a_hinted_eose_delegates_its_reply() {
        for (more, auth, events, replay, withheld) in [
            (false, false, 0, RelayReplay::Eose, false),
            (true, false, 0, RelayReplay::Delegated, true),
            (true, false, 1, RelayReplay::Delegated, false),
            (false, true, 0, RelayReplay::Delegated, true),
            (false, true, 1, RelayReplay::Delegated, true),
        ] {
            let case = format!("more {more}, auth {auth}, events {events}");
            let (mut coverage, id, _) = replay_coverage(1);
            if events > 0 {
                coverage.record_stored_event(&id, RelayIndex(1), 150);
            }
            coverage.record_eose_reply(
                &id,
                RelayIndex(1),
                EoseReply {
                    sent_nothing: events == 0,
                    more,
                    auth,
                },
            );
            assert_eq!(
                coverage.subscriptions[&id][&RelayIndex(1)],
                replay,
                "{case}"
            );
            let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
            assert!(endpoint.boundary_admitted, "{case}: its input settles");
            let count = endpoint.live_count.expect("counted");
            assert_eq!(count.withheld, withheld, "{case}");
        }
    }

    /// A `CLOSED` the SDK keeps (AUTH, a rate limit) stops the count until the
    /// REQ it sends again reaches EOSE; that reply counts afresh, before or
    /// after the serial's first EOSE, and streams from that EOSE. A dropped
    /// one stays stopped.
    #[tokio::test]
    async fn a_kept_close_counts_the_restored_reply() {
        let (mut coverage, id, _) = replay_coverage(1);
        let requested_at = backdate_request(&mut coverage, &id);
        let counted = |coverage: &AccountReplayCoverage, eose: u64| {
            let count = coverage.endpoint_deadlines[&id][&RelayIndex(1)].live_count?;
            assert_eq!(count.requested_at, requested_at);
            assert!((eose..=unix_now_seconds()).contains(&count.live_from));
            Some((count.events, count.oldest))
        };
        coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Pending);
        coverage.record_stored_event(&id, RelayIndex(1), 400);
        let eose = unix_now_seconds();
        coverage.record_eose(&id, RelayIndex(1));
        assert_eq!(
            counted(&coverage, eose),
            Some((1, Some(400))),
            "a close before EOSE"
        );

        coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Pending);
        let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
        assert!(endpoint.live_count.is_none());
        assert!(endpoint.ended_count.is_some());
        coverage.record_stored_event(&id, RelayIndex(1), 600);
        coverage.record_stored_event(&id, RelayIndex(1), 500);
        let eose = unix_now_seconds();
        coverage.record_eose(&id, RelayIndex(1));
        assert_eq!(
            counted(&coverage, eose),
            Some((2, Some(500))),
            "a close after EOSE"
        );

        coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Dropped);
        coverage.record_stored_event(&id, RelayIndex(1), 700);
        coverage.record_eose(&id, RelayIndex(1));
        assert!(
            coverage.endpoint_deadlines[&id][&RelayIndex(1)]
                .live_count
                .is_none()
        );
    }

    /// A restored REQ's query ran an unknown time after the request stamp,
    /// while the REQ was closed: it counts only its own reply, before or after
    /// the serial's first EOSE, and an empty one still streams from its EOSE.
    #[tokio::test]
    async fn a_restored_reply_counts_only_its_own_events() {
        let (mut coverage, id, _) = replay_coverage(1);
        let requested_at = backdate_request(&mut coverage, &id);
        coverage.record_stored_event(&id, RelayIndex(1), 300);
        coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Pending);
        let eose = unix_now_seconds();
        coverage.record_eose(&id, RelayIndex(1));
        let count = coverage.endpoint_deadlines[&id][&RelayIndex(1)]
            .live_count
            .expect("an empty restored reply counts");
        assert_eq!(
            (count.events, count.oldest),
            (0, None),
            "the closed reply's event does not count for the restored one"
        );
        assert_eq!(count.requested_at, requested_at);
        assert!((eose..=unix_now_seconds()).contains(&count.live_from));

        let (mut coverage, id, _) = replay_coverage(1);
        let requested_at = backdate_request(&mut coverage, &id);
        coverage.record_stored_event(&id, RelayIndex(1), 1_000);
        coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Pending);
        coverage.record_stored_event(&id, RelayIndex(1), 1_200);
        let eose = unix_now_seconds();
        coverage.record_eose(&id, RelayIndex(1));
        assert_eq!(
            coverage.endpoint_deadlines[&id][&RelayIndex(1)]
                .live_count
                .map(|count| (count.events, count.oldest)),
            Some((1, Some(1_200))),
            "only the restored reply's oldest counts"
        );
        let count = coverage.endpoint_deadlines[&id][&RelayIndex(1)]
            .live_count
            .unwrap();
        assert_eq!(count.requested_at, requested_at);
        assert!((eose..=unix_now_seconds()).contains(&count.live_from));

        let (mut coverage, id, _) = replay_coverage(1);
        let requested_at = backdate_request(&mut coverage, &id);
        coverage.record_stored_event(&id, RelayIndex(1), 400);
        coverage.record_eose(&id, RelayIndex(1));
        coverage.record_refusal(&id, RelayIndex(1), SubscriptionRefusalDisposition::Pending);
        let eose = unix_now_seconds();
        coverage.record_eose(&id, RelayIndex(1));
        let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
        let count = endpoint.live_count.expect("an empty recount");
        assert_eq!((count.events, count.oldest), (0, None));
        assert_eq!(count.requested_at, requested_at);
        assert!((eose..=unix_now_seconds()).contains(&count.live_from));
        assert!(endpoint.ended_count.is_some());
    }

    /// A count at the replay page limit ends delegated: the count is kept and
    /// its boundary admitted, while the relay's reply stays uncertified.
    #[tokio::test]
    async fn a_full_reply_keeps_its_live_count() {
        let (mut coverage, id, _) = replay_coverage(1);
        for created_at in 0..RELAY_REPLAY_PAGE_LIMIT as u64 {
            coverage.record_stored_event(&id, RelayIndex(1), 1_000 + created_at);
        }
        coverage.record_eose(&id, RelayIndex(1));
        assert_eq!(
            coverage.subscriptions[&id][&RelayIndex(1)],
            RelayReplay::Delegated
        );
        let endpoint = &coverage.endpoint_deadlines[&id][&RelayIndex(1)];
        assert!(endpoint.boundary_admitted);
        assert_eq!(
            endpoint.live_count,
            Some(ReplayLiveCount {
                events: RELAY_REPLAY_PAGE_LIMIT,
                oldest: Some(1_000),
                requested_at: endpoint.requested_at,
                live_from: endpoint.requested_at,
                sent_nothing: false,
                withheld: false,
            })
        );
    }

    #[tokio::test]
    async fn generations_survive_reopen() {
        let account = MemberId::new(vec![0xA1; 32]);
        let clock = Arc::default();
        let losses = Arc::new(ReplayLosses::default());
        let mut first = AccountReplayCoverage::new(
            account.clone(),
            losses.clone(),
            Arc::clone(&clock),
            Arc::default(),
        );
        let generation = first.wire_generation;
        first.pin_delivery([7; 32], None);
        assert!(first.admission_pending());
        let mut changes = first.changes.tx.subscribe();
        changes.borrow_and_update();
        first.ack_placement(&MessageId::new(vec![7; 32]));
        assert!(!first.admission_pending());
        assert_eq!(first.wire_generation, generation);
        assert!(
            changes.has_changed().unwrap(),
            "placement announces same-generation progress"
        );
        drop(first);
        let next = AccountReplayCoverage::new(account, losses, clock, Arc::default());
        assert!(next.wire_generation > generation);
    }

    #[test]
    fn repack_keeps_requested_floor() {
        let account = MemberId::new(vec![0xA1; 32]);
        let retained = |byte: u8| TransportGroupSubscription {
            group_id: GroupId::new(vec![byte; 16]),
            transport_group_id: vec![byte; 32],
            endpoints: vec![TransportEndpoint("wss://a.example".into())],
            retained_since: Some(Timestamp(900)),
        };
        let (kept, left) = (retained(0), retained(1));
        let live = [&kept, &left].map(|group| {
            group_subscription(
                &account,
                group,
                Some(Timestamp(900)),
                SubscriptionAttempt::INITIAL,
            )
        });
        let routes = AccountRoutes {
            inbox_endpoints: Vec::new(),
            groups: vec![kept.clone(), left.clone()],
            group_since: issued_group_since(&live).collect(),
            attempt: SubscriptionAttempt::INITIAL,
            batches: pack_group_batches(&account, &live, SubscriptionAttempt::INITIAL, 0),
            next_batch: 1,
            retry_repacks: false,
            reissue_routes: HashSet::new(),
            activation_committed: true,
        };
        // Leaving one route repacks its family; the route it keeps is issued
        // no later than the floor the sync asks for, replay complete or not.
        for complete in [false, true] {
            for floor in [None, Some(Timestamp(100))] {
                let sync = TransportGroupSync {
                    account_id: account.clone(),
                    group_subscriptions: vec![kept.clone()],
                    since: floor,
                };
                let hints = RepackPlanHints {
                    settled_batches: if complete {
                        routes
                            .batches
                            .iter()
                            .map(NostrSubscription::subscription_id)
                            .collect()
                    } else {
                        HashSet::new()
                    },
                    empty_awaiting_batches: HashSet::new(),
                };
                let repacks =
                    plan_family_repacks(&sync, &routes, &[], &[live[1].clone()], &hints, None);
                assert_eq!(repacks.len(), 1);
                assert!(
                    matches!(&repacks[0].routes[..], [NostrSubscription::Group { since, .. }] if *since == floor)
                );
                assert_eq!(repacks[0].replaced, routes.batches);
            }
        }
    }

    fn relay_group(index: u8, endpoint: &str) -> TransportGroupSubscription {
        TransportGroupSubscription {
            group_id: GroupId::new(vec![index; 16]),
            transport_group_id: vec![index; 32],
            endpoints: vec![TransportEndpoint(endpoint.to_owned())],
            retained_since: None,
        }
    }

    /// The routes of an account whose live batches carry each family of
    /// current routes at its floor, numbered from 0.
    fn live_families(families: &[(&[TransportGroupSubscription], u64)]) -> AccountRoutes {
        let account = MemberId::new(vec![0xA1; 32]);
        let issued = families
            .iter()
            .flat_map(|(groups, since)| {
                groups.iter().map(|group| {
                    group_subscription(
                        &account,
                        group,
                        Some(Timestamp(*since)),
                        SubscriptionAttempt::INITIAL,
                    )
                })
            })
            .collect::<Vec<_>>();
        let batches = pack_group_batches(&account, &issued, SubscriptionAttempt::INITIAL, 0);
        AccountRoutes {
            inbox_endpoints: Vec::new(),
            groups: families
                .iter()
                .flat_map(|(groups, _)| groups.iter().cloned())
                .collect(),
            group_since: issued_group_since(&issued).collect(),
            attempt: SubscriptionAttempt::INITIAL,
            next_batch: u32::try_from(batches.len()).unwrap(),
            batches,
            retry_repacks: false,
            reissue_routes: HashSet::new(),
            activation_committed: true,
        }
    }

    fn plan(
        routes: &AccountRoutes,
        desired: Vec<TransportGroupSubscription>,
        since: u64,
        replay_complete: bool,
    ) -> Vec<FamilyRepack> {
        let account = MemberId::new(vec![0xA1; 32]);
        let sync = TransportGroupSync {
            account_id: account,
            group_subscriptions: desired,
            since: Some(Timestamp(since)),
        };
        let (added, removed) = routes.diff_group_subscriptions(&sync, None);
        let hints = RepackPlanHints {
            settled_batches: if replay_complete {
                routes
                    .batches
                    .iter()
                    .map(NostrSubscription::subscription_id)
                    .collect()
            } else {
                HashSet::new()
            },
            empty_awaiting_batches: HashSet::new(),
        };
        plan_family_repacks(&sync, routes, &added, &removed, &hints, None)
    }

    /// `(route id byte, since)` of each route a repack issues.
    fn issued_floors(repack: &FamilyRepack) -> Vec<(u8, Option<u64>)> {
        repack
            .routes
            .iter()
            .map(|route| match route {
                NostrSubscription::Group {
                    transport_group_id,
                    since,
                    ..
                } => (transport_group_id[0], since.map(|since| since.0)),
                _ => panic!("a repack issues group routes"),
            })
            .collect()
    }

    /// A completed replay alone changes no family. Joining a group on B when
    /// spare REQ capacity allows preserves B's established batch at its
    /// original lower floor and issues only the joining route, leaving A's
    /// family untouched either way (#5271).
    #[test]
    fn a_repack_reaches_only_families_its_routes_land_in() {
        let (a, b) = ("wss://a.example", "wss://b.example");
        let routes = live_families(&[
            (&[relay_group(1, a), relay_group(2, a)], 100),
            (&[relay_group(3, b)], 100),
        ]);
        let joined = vec![
            relay_group(1, a),
            relay_group(2, a),
            relay_group(3, b),
            relay_group(4, b),
        ];

        for replay_complete in [true, false] {
            let repacks = plan(&routes, joined.clone(), 200, replay_complete);
            assert_eq!(repacks.len(), 1);
            assert_eq!(issued_floors(&repacks[0]), vec![(4, Some(200))]);
            assert!(
                repacks[0].replaced.is_empty(),
                "B's established batch stays live at its original floor"
            );
            assert_eq!(
                repacks[0]
                    .batches
                    .iter()
                    .map(batch_shape)
                    .collect::<Vec<_>>(),
                [(2, 1, Some(Timestamp(200)))]
            );
        }
    }

    /// Once a family already holds its spare partial batch budget and replay
    /// is complete, a further join compacts the smallest settled partial batch
    /// at the sync's floor while preserving the larger established batch and
    /// unrelated relays untouched (#5271).
    #[test]
    fn a_repack_merges_the_families_it_lands_in() {
        let (a, b) = ("wss://a.example", "wss://b.example");
        let routes = live_families(&[
            (&[relay_group(1, a), relay_group(2, a)], 100),
            (&[relay_group(5, a)], 150),
            (&[relay_group(3, b)], 100),
        ]);
        let repacks = plan(
            &routes,
            vec![
                relay_group(1, a),
                relay_group(2, a),
                relay_group(5, a),
                relay_group(3, b),
                relay_group(6, a),
            ],
            200,
            true,
        );
        assert_eq!(repacks.len(), 1);
        assert_eq!(
            issued_floors(&repacks[0]),
            vec![(5, Some(200)), (6, Some(200))]
        );
        assert_eq!(
            repacks[0].replaced,
            routes.batches[1..2],
            "only the smaller partial batch compacts; A's larger established batch and B stay live"
        );
        assert_eq!(repacks[0].batches.len(), 1);
        assert_eq!(
            repacks[0].added,
            HashSet::from([group_route_key(
                &MemberId::new(vec![0xA1; 32]),
                &relay_group(6, a)
            )])
        );
    }

    /// Changes to unrelated families are separate repacks, each committing
    /// on its own, numbered in the order the sync lists their routes from the
    /// account's next batch: leaving a group on A repacks A's family without
    /// it, and joining one on B starts a family beside B's.
    #[test]
    fn unrelated_family_changes_repack_apart() {
        let (a, b) = ("wss://a.example", "wss://b.example");
        let account = MemberId::new(vec![0xA1; 32]);
        let routes = live_families(&[
            (&[relay_group(1, a), relay_group(2, a)], 100),
            (&[relay_group(3, b)], 100),
        ]);
        let repacks = plan(
            &routes,
            vec![relay_group(1, a), relay_group(3, b), relay_group(4, b)],
            200,
            false,
        );
        assert_eq!(repacks.len(), 2);
        assert_eq!(issued_floors(&repacks[0]), vec![(1, Some(100))]);
        assert_eq!(repacks[0].replaced, routes.batches[..1]);
        assert_eq!(
            repacks[0].removed,
            HashSet::from([group_route_key(&account, &relay_group(2, a))])
        );
        assert!(repacks[0].added.is_empty());
        assert_eq!(issued_floors(&repacks[1]), vec![(4, Some(200))]);
        assert!(repacks[1].replaced.is_empty());
        assert_eq!(
            repacks
                .iter()
                .flat_map(|repack| repack.batches.iter().map(batch_shape))
                .collect::<Vec<_>>(),
            [(2, 1, Some(Timestamp(100))), (3, 1, Some(Timestamp(200)))]
        );
    }

    /// Untouched full (`GROUP_BATCH_ROUTES`) batches are never replaced by a
    /// join or by compaction when the spare partial budget is exceeded (#5271).
    #[test]
    fn full_batches_are_never_replaced_on_joins_or_compaction() {
        let relay = "wss://a.example";
        let full_and_partial: Vec<TransportGroupSubscription> = (0..(2 * GROUP_BATCH_ROUTES + 48))
            .map(|i| {
                let mut id = [0u8; 16];
                id[..4].copy_from_slice(&(i as u32).to_be_bytes());
                let mut route = [0x42u8; 32];
                route[..4].copy_from_slice(&(i as u32).to_be_bytes());
                TransportGroupSubscription {
                    group_id: GroupId::new(id.to_vec()),
                    transport_group_id: route.to_vec(),
                    endpoints: vec![TransportEndpoint(relay.to_owned())],
                    retained_since: None,
                }
            })
            .collect();
        let routes = live_families(&[(&full_and_partial, 100)]);
        assert_eq!(routes.batches.len(), 3);

        // First join (148 -> 149): preserves both full batches AND the 48-route tail.
        let mut with_149 = full_and_partial.clone();
        with_149.push(relay_group(200, relay));
        let repacks = plan(&routes, with_149.clone(), 100, true);
        assert_eq!(repacks.len(), 1);
        assert!(repacks[0].replaced.is_empty());
        assert_eq!(repacks[0].batches.len(), 1);
        assert_eq!(repacks[0].routes.len(), 1);

        // Apply that join to AccountRoutes, then join 150: compacts ONLY the
        // 1-route tail [149] with 150; both full batches AND the 48-route batch stay live.
        let mut after_149 = routes.clone();
        after_149.batches.extend(repacks[0].batches.iter().cloned());
        after_149.next_batch += repacks[0].batches.len() as u32;
        after_149
            .group_since
            .extend(issued_group_since(&repacks[0].routes));
        after_149.groups = with_149.clone();

        let mut with_150 = with_149;
        with_150.push(relay_group(201, relay));
        let repacks = plan(&after_149, with_150, 100, true);
        assert_eq!(repacks.len(), 1);
        assert_eq!(
            repacks[0].replaced,
            after_149.batches[3..4],
            "only the 1-route tail compacts; both 50-route batches and the 48-route batch stay live"
        );
        assert_eq!(repacks[0].routes.len(), 2);
        assert_eq!(repacks[0].batches.len(), 1);
    }

    /// Across distinct families sharing one relay, the per-relay spare partial
    /// budget (`MAX_SPARE_PARTIAL_BATCHES_PER_RELAY`) bounds fragmentation by
    /// compacting once the relay already holds its cap of spare partials (#5271).
    #[test]
    fn per_relay_spare_partial_cap_triggers_compaction() {
        let relay = "wss://shared.example";
        let account = MemberId::new(vec![0xA1; 32]);
        let family_count = MAX_SPARE_PARTIAL_BATCHES_PER_RELAY + 2;
        let mut initial_groups = Vec::new();
        let mut initial_subs = Vec::new();
        for f in 0..family_count {
            let floor = Some(Timestamp(100 + f as u64 * 10));
            let group = TransportGroupSubscription {
                group_id: GroupId::new(vec![(f + 1) as u8; 16]),
                transport_group_id: vec![(f + 1) as u8; 32],
                endpoints: vec![TransportEndpoint(relay.to_owned())],
                retained_since: floor,
            };
            initial_subs.push(group_subscription(
                &account,
                &group,
                floor,
                SubscriptionAttempt::INITIAL,
            ));
            initial_groups.push(group);
        }
        let batches = pack_group_batches(&account, &initial_subs, SubscriptionAttempt::INITIAL, 0);
        let routes = AccountRoutes {
            inbox_endpoints: Vec::new(),
            groups: initial_groups.clone(),
            group_since: issued_group_since(&initial_subs).collect(),
            attempt: SubscriptionAttempt::INITIAL,
            next_batch: u32::try_from(batches.len()).unwrap(),
            batches,
            retry_repacks: false,
            reissue_routes: HashSet::new(),
            activation_committed: true,
        };
        // Join one new route into every family in one sync.
        let mut desired = initial_groups;
        for f in 0..family_count {
            let floor = Some(Timestamp(100 + f as u64 * 10));
            desired.push(TransportGroupSubscription {
                group_id: GroupId::new(vec![(100 + f) as u8; 16]),
                transport_group_id: vec![(100 + f) as u8; 32],
                endpoints: vec![TransportEndpoint(relay.to_owned())],
                retained_since: floor,
            });
        }
        let sync = TransportGroupSync {
            account_id: account,
            group_subscriptions: desired,
            since: Some(Timestamp(1_000)),
        };
        let (added, removed) = routes.diff_group_subscriptions(&sync, None);
        let hints = RepackPlanHints {
            settled_batches: routes
                .batches
                .iter()
                .map(NostrSubscription::subscription_id)
                .collect(),
            empty_awaiting_batches: HashSet::new(),
        };
        let repacks = plan_family_repacks(&sync, &routes, &added, &removed, &hints, None);
        let spare_created = repacks.iter().filter(|r| r.replaced.is_empty()).count();
        let compacted = repacks.iter().filter(|r| !r.replaced.is_empty()).count();
        assert_eq!(spare_created, MAX_SPARE_PARTIAL_BATCHES_PER_RELAY);
        assert_eq!(
            compacted,
            family_count - MAX_SPARE_PARTIAL_BATCHES_PER_RELAY
        );
    }

    /// Wire EOSE alone (before stored events are acknowledged at adapter
    /// ingress) never marks a batch settled, and a forced repack of an
    /// unadmitted batch preserves its original lower floor (#5271).
    #[tokio::test(start_paused = true)]
    async fn wire_eose_without_ingress_ack_is_not_settled_and_keeps_original_floor() {
        let (mut coverage, id, _) = replay_coverage(1);
        let account = MemberId::new(vec![0xA1; 32]);
        let group = GroupId::new(vec![0; 16]);
        let route_id = vec![0; 32];
        let event_id = [0x33; 32];
        let (tx, _rx) = mpsc::channel(8);
        let delivery = TransportDelivery {
            account_id: account.clone(),
            group_id_hint: Some(group),
            received_at: Timestamp(150),
            source: TransportDeliverySource {
                transport: TransportSource(NOSTR_SOURCE.into()),
                plane: TransportDeliveryPlane::Group,
                endpoint: Some(TransportEndpoint("wss://a.example".into())),
                subscription_id: Some(id.clone()),
                wire: None,
            },
            message: cgka_traits::TransportMessage {
                id: MessageId::new(event_id.to_vec()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: route_id,
                },
                payload: vec![1, 2, 3],
                timestamp: Timestamp(150),
                causal_deps: Vec::new(),
                source: TransportSource(NOSTR_SOURCE.into()),
            },
        };
        coverage.record_stored_event(&id, RelayIndex(1), 150);
        coverage
            .stage_delivery(delivery, Some(RelayIndex(1)), ReplayInput::History, &tx)
            .unwrap();
        coverage.record_eose(&id, RelayIndex(1));
        coverage.record_eose(&id, RelayIndex(2));
        let state = AdapterState::default();
        assert!(
            !coverage.batch_settled(&state, &account, &id),
            "wire EOSE alone must not mark a batch settled before ingress acknowledges its events"
        );
        assert!(
            !coverage.batch_empty_awaiting(&id),
            "a batch that already received stored events is never cheaply folded"
        );
        let _ = coverage.take_ready_deliveries();
        assert!(
            !coverage.batch_settled(&state, &account, &id),
            "taking a batch without acknowledging still does not settle it"
        );
        coverage.ack_placement(&MessageId::new(event_id.to_vec()));
        assert!(
            coverage.batch_settled(&state, &account, &id),
            "ingress acknowledgment settles the batch once every relay finished cleanly"
        );

        // Even if a forced repack happens while a batch is unadmitted (not in
        // `settled_batches`), its surviving route keeps its original lower floor
        // (100) rather than narrowing to `sync.since` (200).
        let routes = live_families(&[(
            &[
                relay_group(1, "wss://a.example"),
                relay_group(2, "wss://a.example"),
            ],
            100,
        )]);
        let sync = TransportGroupSync {
            account_id: account,
            group_subscriptions: vec![relay_group(1, "wss://a.example")],
            since: Some(Timestamp(200)),
        };
        let (added, removed) = routes.diff_group_subscriptions(&sync, None);
        let unadmitted_hints = RepackPlanHints::default();
        let repacks =
            plan_family_repacks(&sync, &routes, &added, &removed, &unadmitted_hints, None);
        assert_eq!(repacks.len(), 1);
        assert_eq!(
            issued_floors(&repacks[0]),
            vec![(1, Some(100))],
            "unadmitted batch must keep its original lower floor on repack"
        );
    }

    fn multi_relay_group(
        index: u32,
        endpoints: &[&str],
        retained_since: Option<u64>,
    ) -> TransportGroupSubscription {
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&index.to_be_bytes());
        let mut route = [0x42u8; 32];
        route[..4].copy_from_slice(&index.to_be_bytes());
        TransportGroupSubscription {
            group_id: GroupId::new(id.to_vec()),
            transport_group_id: route.to_vec(),
            endpoints: endpoints
                .iter()
                .map(|ep| TransportEndpoint((*ep).to_owned()))
                .collect(),
            retained_since: retained_since.map(Timestamp),
        }
    }

    fn apply_all_repacks(
        routes: &mut AccountRoutes,
        desired: Vec<TransportGroupSubscription>,
        repacks: &[FamilyRepack],
    ) {
        let replaced_ids = repacks
            .iter()
            .flat_map(|repack| {
                repack
                    .replaced
                    .iter()
                    .map(NostrSubscription::subscription_id)
            })
            .collect::<HashSet<_>>();
        routes
            .batches
            .retain(|batch| !replaced_ids.contains(&batch.subscription_id()));
        for repack in repacks {
            routes.batches.extend(repack.batches.iter().cloned());
            routes.next_batch += repack.batches.len() as u32;
            routes
                .group_since
                .extend(issued_group_since(&repack.routes));
        }
        routes.groups = desired;
        routes.reissue_routes.clear();
    }

    /// Sequential joins across advancing `sync.since` values must not reset
    /// `MAX_SPARE_PARTIAL_BATCHES_PER_RELAY` or `MAX_SPARE_PARTIAL_BATCHES_PER_FAMILY`
    /// (#5271 review finding).
    #[test]
    fn sequential_joins_with_advancing_since_respect_per_relay_spare_cap() {
        let r = "wss://shared.example";
        let sets: [&[&str]; 5] = [
            &[r, "wss://a1.example"],
            &[r, "wss://a2.example"],
            &[r, "wss://a3.example"],
            &[r, "wss://a4.example"],
            &[r, "wss://a5.example"],
        ];
        let mut desired = (0..5)
            .map(|i| multi_relay_group(i as u32 + 1, sets[i], None))
            .collect::<Vec<_>>();
        let mut routes = live_families(&[
            (&desired[0..1], 100),
            (&desired[1..2], 100),
            (&desired[2..3], 100),
            (&desired[3..4], 100),
            (&desired[4..5], 100),
        ]);

        // Sync 1 at since = 101: join 1 route on S_1..S_4 -> 4 spare partials on R.
        for (i, ep_set) in sets.iter().enumerate().take(4) {
            desired.push(multi_relay_group(100 + i as u32, ep_set, None));
        }
        let repacks_1 = plan(&routes, desired.clone(), 101, true);
        assert_eq!(repacks_1.len(), 4);
        assert!(
            repacks_1.iter().all(|repack| repack.replaced.is_empty()),
            "first 4 spares across S_1..S_4 fit within the per-relay spare cap"
        );
        apply_all_repacks(&mut routes, desired.clone(), &repacks_1);
        assert_eq!(routes.batches.len(), 9);

        // Sync 2 at since = 102: join 1 route on S_5 -> R already holds 4 spares
        // across S_1..S_4 even though their wire floors are 100 & 101, so S_5
        // must compact its existing partial instead of opening a 5th spare.
        desired.push(multi_relay_group(200, sets[4], None));
        let repacks_2 = plan(&routes, desired.clone(), 102, true);
        assert_eq!(repacks_2.len(), 1);
        assert_eq!(
            repacks_2[0].replaced.len(),
            1,
            "S_5 must compact rather than bypass MAX_SPARE_PARTIAL_BATCHES_PER_RELAY"
        );
        assert_eq!(repacks_2[0].batches.len(), 1);
        apply_all_repacks(&mut routes, desired.clone(), &repacks_2);
        assert_eq!(routes.batches.len(), 9);

        // Sync 3 at since = 103: join 1 route on S_1 (already has 2 partials at
        // 100 and 101) -> must compact S_1's smaller/newer partial, keeping S_1
        // at 2 partials and total batches at 9.
        desired.push(multi_relay_group(300, sets[0], None));
        let repacks_3 = plan(&routes, desired.clone(), 103, true);
        assert_eq!(repacks_3.len(), 1);
        assert_eq!(
            repacks_3[0].replaced.len(),
            1,
            "S_1 must compact rather than add a 3rd partial on advancing since"
        );
        assert_eq!(repacks_3[0].batches.len(), 1);
        apply_all_repacks(&mut routes, desired, &repacks_3);
        assert_eq!(routes.batches.len(), 9);
    }

    /// A kept settled batch mixing routes with different target floors (e.g.,
    /// a current route and a retained route) still occupies its family and
    /// relay subscription slots and must never let joins exceed either spare cap.
    #[test]
    fn mixed_target_kept_partial_batch_counts_toward_family_and_relay_caps() {
        let s = "wss://mixed.example";
        let account = MemberId::new(vec![0xA1; 32]);

        // Case A: Family cap — mixed batch [current, retained@100] at wire 100,
        // then two sequential retained@100 joins at sync.since = 200.
        {
            let g_curr = multi_relay_group(1, &[s], None);
            let g_ret = multi_relay_group(2, &[s], Some(100));
            let mut desired = vec![g_curr.clone(), g_ret.clone()];
            let mut routes = live_families(&[(&desired, 100)]);
            assert_eq!(routes.batches.len(), 1);

            // Join 1: retained@100 -> allowed as the 1 spare in (s, 100).
            desired.push(multi_relay_group(3, &[s], Some(100)));
            let r1 = plan(&routes, desired.clone(), 200, true);
            assert_eq!(r1.len(), 1);
            assert!(r1[0].replaced.is_empty());
            apply_all_repacks(&mut routes, desired.clone(), &r1);
            assert_eq!(routes.batches.len(), 2);

            // Join 2: retained@100 -> family already has 2 partials ([2], [1]),
            // so uniform [1] must compact with Join 2 to stay at 2 partials ([2, 2]).
            desired.push(multi_relay_group(4, &[s], Some(100)));
            let r2 = plan(&routes, desired.clone(), 200, true);
            assert_eq!(r2.len(), 1);
            assert_eq!(
                r2[0].replaced.len(),
                1,
                "mixed-target batch must count toward family cap and trigger compaction"
            );
            apply_all_repacks(&mut routes, desired, &r2);
            let mut sizes = routes
                .batches
                .iter()
                .map(|batch| batch_shape(batch).1)
                .collect::<Vec<_>>();
            sizes.sort_unstable();
            assert_eq!(sizes, vec![2, 2]);
        }

        // Case B: Relay cap — 4 spares already exist on shared relay R; S has
        // one mixed-target batch [current->200, retained->150] at wire 100;
        // joining retained@100 at sync.since = 200 must compact the mixed batch
        // into (S, 100) rather than opening a 5th spare on R.
        {
            let r = "wss://shared.example";
            let other_sets: [&[&str]; 4] = [
                &[r, "wss://o1.example"],
                &[r, "wss://o2.example"],
                &[r, "wss://o3.example"],
                &[r, "wss://o4.example"],
            ];
            let s_set: &[&str] = &[r, "wss://s.example"];
            let mut desired = Vec::new();
            let mut init_subs = Vec::new();
            // 4 other endpoint sets, each with 2 partial batches -> 4 spares on R.
            for (i, ep_set) in other_sets.iter().enumerate() {
                let g1 = multi_relay_group(10 + i as u32 * 2, ep_set, None);
                let g2 = multi_relay_group(11 + i as u32 * 2, ep_set, None);
                init_subs.push(group_subscription(
                    &account,
                    &g1,
                    Some(Timestamp(100)),
                    SubscriptionAttempt::INITIAL,
                ));
                init_subs.push(group_subscription(
                    &account,
                    &g2,
                    Some(Timestamp(101)),
                    SubscriptionAttempt::INITIAL,
                ));
                desired.push(g1);
                desired.push(g2);
            }
            // Mixed-target batch on s_set at wire 100: current + retained@150.
            let m_curr = multi_relay_group(50, s_set, None);
            let m_ret = multi_relay_group(51, s_set, Some(150));
            init_subs.push(group_subscription(
                &account,
                &m_curr,
                Some(Timestamp(100)),
                SubscriptionAttempt::INITIAL,
            ));
            init_subs.push(group_subscription(
                &account,
                &m_ret,
                Some(Timestamp(100)),
                SubscriptionAttempt::INITIAL,
            ));
            desired.push(m_curr);
            desired.push(m_ret);

            let batches = pack_group_batches(&account, &init_subs, SubscriptionAttempt::INITIAL, 0);
            assert_eq!(batches.len(), 9);
            let mut routes = AccountRoutes {
                inbox_endpoints: Vec::new(),
                groups: desired.clone(),
                group_since: issued_group_since(&init_subs).collect(),
                attempt: SubscriptionAttempt::INITIAL,
                next_batch: batches.len() as u32,
                batches,
                retry_repacks: false,
                reissue_routes: HashSet::new(),
                activation_committed: true,
            };

            desired.push(multi_relay_group(52, s_set, Some(100)));
            let repacks = plan(&routes, desired.clone(), 200, true);
            assert_eq!(repacks.len(), 1);
            assert_eq!(
                repacks[0].replaced.len(),
                1,
                "mixed-target batch must compact at wire floor 100 when relay spare cap is full"
            );
            assert_eq!(repacks[0].batches.len(), 1);
            assert_eq!(batch_shape(&repacks[0].batches[0]).1, 3);
            assert_eq!(batch_shape(&repacks[0].batches[0]).2, Some(Timestamp(100)));
            apply_all_repacks(&mut routes, desired, &repacks);
            assert_eq!(routes.batches.len(), 9);
        }
    }

    /// An uncommitted dirty/compacting repack on one family must not release
    /// relay spare capacity for an unrelated independent `FamilyRepack` in the
    /// same sync: if the first repack fails and rolls back while the second
    /// commits, relay spare partials must still stay within the cap.
    #[test]
    fn uncommitted_compaction_does_not_release_relay_spare_capacity_for_independent_repack() {
        let account = MemberId::new(vec![0xA1; 32]);
        let r = "wss://shared.example";
        let x_set: &[&str] = &[r, "wss://x.example"];
        let y_set: &[&str] = &[r, "wss://y.example"];
        let other_sets: [&[&str]; 3] = [
            &[r, "wss://o1.example"],
            &[r, "wss://o2.example"],
            &[r, "wss://o3.example"],
        ];

        let mut desired = Vec::new();
        let mut batches = Vec::new();
        let mut group_since = HashMap::new();
        let mut next_batch = 0u32;

        // 3 other families on R with 2 partial batches each -> 3 spares on R.
        for (i, ep_set) in other_sets.iter().enumerate() {
            for part in 0..2u32 {
                let g = multi_relay_group(10 + i as u32 * 2 + part, ep_set, None);
                let sub = group_subscription(
                    &account,
                    &g,
                    Some(Timestamp(100 + u64::from(part))),
                    SubscriptionAttempt::INITIAL,
                );
                group_since.extend(issued_group_since(std::slice::from_ref(&sub)));
                batches.extend(pack_group_batches(
                    &account,
                    &[sub],
                    SubscriptionAttempt::INITIAL,
                    next_batch,
                ));
                next_batch += 1;
                desired.push(g);
            }
        }

        // Family X on [R, X]: two 25-route partial batches (1 spare on R -> total 4 spares).
        // Marking route 100 and route 125 for reissue folds them into one 50-route batch
        // IF Family X commits.
        let mut reissue_routes = HashSet::new();
        for batch_i in 0..2u32 {
            let mut batch_subs = Vec::new();
            for j in 0..25u32 {
                let idx = 100 + batch_i * 25 + j;
                let g = multi_relay_group(idx, x_set, None);
                if j == 0 {
                    reissue_routes
                        .insert(<[u8; 32]>::try_from(g.transport_group_id.as_slice()).unwrap());
                }
                let sub = group_subscription(
                    &account,
                    &g,
                    Some(Timestamp(100)),
                    SubscriptionAttempt::INITIAL,
                );
                group_since.extend(issued_group_since(std::slice::from_ref(&sub)));
                batch_subs.push(sub);
                desired.push(g);
            }
            batches.extend(pack_group_batches(
                &account,
                &batch_subs,
                SubscriptionAttempt::INITIAL,
                next_batch,
            ));
            next_batch += 1;
        }

        // Family Y on [R, Y]: 1 settled partial batch (0 spares).
        let y1 = multi_relay_group(200, y_set, None);
        let y1_sub = group_subscription(
            &account,
            &y1,
            Some(Timestamp(100)),
            SubscriptionAttempt::INITIAL,
        );
        group_since.extend(issued_group_since(std::slice::from_ref(&y1_sub)));
        batches.extend(pack_group_batches(
            &account,
            &[y1_sub],
            SubscriptionAttempt::INITIAL,
            next_batch,
        ));
        next_batch += 1;
        desired.push(y1);

        let routes = AccountRoutes {
            inbox_endpoints: Vec::new(),
            groups: desired.clone(),
            group_since,
            attempt: SubscriptionAttempt::INITIAL,
            batches,
            next_batch,
            retry_repacks: false,
            reissue_routes,
            activation_committed: true,
        };

        // Join y2 on Family Y in the same sync where Family X folds 25+25 -> 50.
        desired.push(multi_relay_group(201, y_set, None));
        let sync = TransportGroupSync {
            account_id: account,
            group_subscriptions: desired,
            since: Some(Timestamp(100)),
        };
        let (added, removed) = routes.diff_group_subscriptions(&sync, None);
        let hints = RepackPlanHints {
            settled_batches: routes
                .batches
                .iter()
                .map(NostrSubscription::subscription_id)
                .collect(),
            empty_awaiting_batches: HashSet::new(),
        };
        let repacks = plan_family_repacks(&sync, &routes, &added, &removed, &hints, None);
        assert_eq!(repacks.len(), 2, "X and Y remain independent FamilyRepacks");
        let y_repack = repacks
            .iter()
            .find(|repack| {
                repack.batches.iter().any(|b| {
                    b.endpoints()
                        .iter()
                        .any(|ep| ep.as_str() == "wss://y.example")
                })
            })
            .expect("Y repack present");
        assert_eq!(
            y_repack.replaced.len(),
            1,
            "Y must compact its own partial rather than spend X's uncommitted spare release"
        );
        assert_eq!(y_repack.batches.len(), 1);
        assert_eq!(batch_shape(&y_repack.batches[0]).1, 2);
    }

    /// Equivalent relay URL spellings (`wss://r.example`, `wss://r.example/`,
    /// `wss://R.EXAMPLE:443`) must share one canonical relay spare budget while
    /// preserving original route endpoints verbatim.
    #[test]
    fn equivalent_relay_url_spellings_share_one_spare_partial_budget() {
        let account = MemberId::new(vec![0xA1; 32]);
        let r_plain = "wss://r.example";
        let r_slash = "wss://r.example/";
        let r_upper_port = "wss://R.EXAMPLE:443";

        let mut desired = Vec::new();
        let mut init_subs = Vec::new();
        // 4 families on `wss://r.example`, each with 2 partials -> 4 spares on canonical R.
        for i in 0..4u32 {
            let floor = 100 + u64::from(i) * 10;
            let g1 = multi_relay_group(10 + i * 2, &[r_plain], Some(floor));
            let g2 = multi_relay_group(11 + i * 2, &[r_plain], Some(floor));
            init_subs.push(group_subscription(
                &account,
                &g1,
                Some(Timestamp(floor)),
                SubscriptionAttempt::INITIAL,
            ));
            init_subs.push(group_subscription(
                &account,
                &g2,
                Some(Timestamp(floor)),
                SubscriptionAttempt::INITIAL,
            ));
            desired.push(g1);
            desired.push(g2);
        }
        // Build 2 separate batches per floor by packing individually.
        let mut batches = Vec::new();
        let mut next_batch = 0u32;
        for sub in &init_subs {
            batches.extend(pack_group_batches(
                &account,
                std::slice::from_ref(sub),
                SubscriptionAttempt::INITIAL,
                next_batch,
            ));
            next_batch += 1;
        }
        // Add 1 settled partial batch each on equivalent spellings `r_slash` and `r_upper_port`.
        let g_slash = multi_relay_group(50, &[r_slash], Some(200));
        let g_upper = multi_relay_group(60, &[r_upper_port], Some(210));
        for g in [&g_slash, &g_upper] {
            let sub =
                group_subscription(&account, g, g.retained_since, SubscriptionAttempt::INITIAL);
            batches.extend(pack_group_batches(
                &account,
                std::slice::from_ref(&sub),
                SubscriptionAttempt::INITIAL,
                next_batch,
            ));
            next_batch += 1;
            init_subs.push(sub);
            desired.push(g.clone());
        }

        let routes = AccountRoutes {
            inbox_endpoints: Vec::new(),
            groups: desired.clone(),
            group_since: issued_group_since(&init_subs).collect(),
            attempt: SubscriptionAttempt::INITIAL,
            batches,
            next_batch,
            retry_repacks: false,
            reissue_routes: HashSet::new(),
            activation_committed: true,
        };

        // Joining routes on `r_slash` and `r_upper_port` must see all 4 spares
        // from `r_plain` and compact both instead of opening 5th/6th spares.
        desired.push(multi_relay_group(51, &[r_slash], Some(200)));
        desired.push(multi_relay_group(61, &[r_upper_port], Some(210)));
        let repacks = plan(&routes, desired, 300, true);
        assert_eq!(repacks.len(), 2);
        for repack in &repacks {
            assert_eq!(
                repack.replaced.len(),
                1,
                "equivalent relay URL spellings must share the 4-spare cap and compact"
            );
            assert_eq!(repack.batches.len(), 1);
            assert_eq!(batch_shape(&repack.batches[0]).1, 2);
        }
        // Original signed route endpoints remain verbatim on the wire.
        let emitted_endpoints = repacks
            .iter()
            .flat_map(|repack| repack.batches.iter())
            .map(|batch| batch.endpoints()[0].as_str().to_owned())
            .collect::<HashSet<_>>();
        assert_eq!(
            emitted_endpoints,
            HashSet::from([r_slash.to_owned(), r_upper_port.to_owned()])
        );
    }

    /// Unsettled partial batches (e.g., mid-replay after a stored event,
    /// post-reconnect, or `RelayReplay::Delegated`) must never bypass
    /// `MAX_SPARE_PARTIAL_BATCHES_PER_FAMILY` across advancing `sync.since`
    /// values, and compaction must preserve their older recovery floor rather
    /// than advancing it (#5271 review blocker 1).
    #[test]
    fn unsettled_partial_batches_preserve_floor_and_respect_family_cap_across_advancing_since() {
        let relay = "wss://unsettled.example";
        let mut desired = vec![multi_relay_group(1, &[relay], None)];
        let mut routes = live_families(&[(&desired, 100)]);
        assert_eq!(routes.batches.len(), 1);

        // Join B at floor 100 while A is unsettled (`settled = false`, not
        // `empty_awaiting`): allowed as the 1 spare partial -> 2 live partials.
        desired.push(multi_relay_group(2, &[relay], None));
        let r1 = plan(&routes, desired.clone(), 100, false);
        assert_eq!(r1.len(), 1);
        assert!(r1[0].replaced.is_empty());
        apply_all_repacks(&mut routes, desired.clone(), &r1);
        assert_eq!(routes.batches.len(), 2);

        // Sequential joins C..F at advancing floors 200..203 while all batches
        // remain unsettled: must compact at existing floor 100, never exceeding
        // 2 partial batches (1 spare) and never advancing any unsettled batch's
        // floor to 200..203.
        for (offset, since) in [200u64, 201, 202, 203].into_iter().enumerate() {
            desired.push(multi_relay_group(3 + offset as u32, &[relay], None));
            let repacks = plan(&routes, desired.clone(), since, false);
            assert_eq!(repacks.len(), 1);
            assert_eq!(
                repacks[0].replaced.len(),
                1,
                "join at since={since} must compact an unsettled partial instead of bypassing family cap"
            );
            assert_eq!(repacks[0].batches.len(), 1);
            assert_eq!(
                batch_shape(&repacks[0].batches[0]).2,
                Some(Timestamp(100)),
                "compaction of an unsettled batch at since={since} must preserve floor 100"
            );
            apply_all_repacks(&mut routes, desired.clone(), &repacks);
            assert_eq!(
                routes.batches.len(),
                1 + MAX_SPARE_PARTIAL_BATCHES_PER_FAMILY,
                "live partial count must stay bounded at 2 after join at since={since}"
            );
            assert!(
                routes
                    .batches
                    .iter()
                    .all(|batch| batch_shape(batch).2 == Some(Timestamp(100))),
                "no unsettled batch may advance past floor 100"
            );
        }
    }

    /// When a shared relay already holds `MAX_SPARE_PARTIAL_BATCHES_PER_RELAY`
    /// spares, joining onto a family whose existing partial batch is unsettled
    /// (e.g., `RelayReplay::Delegated`) or already dirty with a removal keeping
    /// its older floor must still enforce the relay cap by compacting at the
    /// older floor rather than opening a 5th spare (#5271 review blocker 1).
    #[test]
    fn unsettled_batch_compacts_at_older_floor_when_relay_spare_cap_is_full() {
        let account = MemberId::new(vec![0xA1; 32]);
        let r = "wss://shared.example";
        let other_sets: [&[&str]; 4] = [
            &[r, "wss://o1.example"],
            &[r, "wss://o2.example"],
            &[r, "wss://o3.example"],
            &[r, "wss://o4.example"],
        ];
        let x_set: &[&str] = &[r, "wss://x.example"];

        let build_routes = |x_routes: &[TransportGroupSubscription]| {
            let mut desired = Vec::new();
            let mut batches = Vec::new();
            let mut group_since = HashMap::new();
            let mut next_batch = 0u32;
            for (i, ep_set) in other_sets.iter().enumerate() {
                for part in 0..2u32 {
                    let g = multi_relay_group(10 + i as u32 * 2 + part, ep_set, None);
                    let sub = group_subscription(
                        &account,
                        &g,
                        Some(Timestamp(100 + u64::from(part))),
                        SubscriptionAttempt::INITIAL,
                    );
                    group_since.extend(issued_group_since(std::slice::from_ref(&sub)));
                    batches.extend(pack_group_batches(
                        &account,
                        &[sub],
                        SubscriptionAttempt::INITIAL,
                        next_batch,
                    ));
                    next_batch += 1;
                    desired.push(g);
                }
            }
            let x_subs = x_routes
                .iter()
                .map(|g| {
                    group_subscription(
                        &account,
                        g,
                        Some(Timestamp(100)),
                        SubscriptionAttempt::INITIAL,
                    )
                })
                .collect::<Vec<_>>();
            group_since.extend(issued_group_since(&x_subs));
            batches.extend(pack_group_batches(
                &account,
                &x_subs,
                SubscriptionAttempt::INITIAL,
                next_batch,
            ));
            next_batch += 1;
            desired.extend(x_routes.iter().cloned());
            let routes = AccountRoutes {
                inbox_endpoints: Vec::new(),
                groups: desired.clone(),
                group_since,
                attempt: SubscriptionAttempt::INITIAL,
                batches,
                next_batch,
                retry_repacks: false,
                reissue_routes: HashSet::new(),
                activation_committed: true,
            };
            (routes, desired)
        };

        // Case A: Untouched unsettled batch `[x1]` at wire floor 100 on a relay
        // with 4 spares elsewhere; joining `x2` at `since = 200` must compact
        // `[x1, x2]` at floor 100 rather than opening a 5th spare.
        {
            let x1 = multi_relay_group(50, x_set, None);
            let (mut routes, mut desired) = build_routes(std::slice::from_ref(&x1));
            assert_eq!(routes.batches.len(), 9);
            desired.push(multi_relay_group(51, x_set, None));
            let repacks = plan(&routes, desired.clone(), 200, false);
            assert_eq!(repacks.len(), 1);
            assert_eq!(
                repacks[0].replaced.len(),
                1,
                "unsettled batch must compact at floor 100 when relay spare cap is full"
            );
            assert_eq!(repacks[0].batches.len(), 1);
            assert_eq!(batch_shape(&repacks[0].batches[0]).1, 2);
            assert_eq!(batch_shape(&repacks[0].batches[0]).2, Some(Timestamp(100)));
            apply_all_repacks(&mut routes, desired, &repacks);
            assert_eq!(routes.batches.len(), 9);
        }

        // Case B: No untouched victims remain — `[x1, x_rem]` is unsettled at
        // wire floor 100 and dirty because `x_rem` is removed in the same sync
        // that joins `x2` at `since = 200`. Must merge `[x1, x2]` into one
        // atomic repack at floor 100 rather than issuing a separate 5th spare.
        {
            let x1 = multi_relay_group(60, x_set, None);
            let x_rem = multi_relay_group(61, x_set, None);
            let (routes, mut desired) = build_routes(&[x1.clone(), x_rem.clone()]);
            desired.retain(|g| g.group_id != x_rem.group_id);
            desired.push(multi_relay_group(62, x_set, None));
            let repacks = plan(&routes, desired, 200, false);
            assert_eq!(
                repacks.len(),
                1,
                "dirty unsettled batch and join must merge into one atomic repack at floor 100"
            );
            assert_eq!(repacks[0].replaced.len(), 1);
            assert_eq!(repacks[0].batches.len(), 1);
            assert_eq!(batch_shape(&repacks[0].batches[0]).1, 2);
            assert_eq!(batch_shape(&repacks[0].batches[0]).2, Some(Timestamp(100)));
        }
    }

    /// Removing a retained route from a mixed-target partial batch must not
    /// re-bucket that batch and release relay spare capacity before commit;
    /// capacity becomes available to independent families only after the
    /// removal repack actually commits (#5271 review blocker 2).
    #[test]
    fn pending_removal_from_mixed_target_batch_keeps_relay_spare_reserved_until_commit() {
        let account = MemberId::new(vec![0xA1; 32]);
        let r = "wss://shared.example";
        let x_set: &[&str] = &[r, "wss://x.example"];
        let y_set: &[&str] = &[r, "wss://y.example"];
        let other_sets: [&[&str]; 3] = [
            &[r, "wss://o1.example"],
            &[r, "wss://o2.example"],
            &[r, "wss://o3.example"],
        ];

        let mut desired = Vec::new();
        let mut batches = Vec::new();
        let mut group_since = HashMap::new();
        let mut next_batch = 0u32;

        // 3 other families on R with 2 partial batches each -> 3 spares on R.
        for (i, ep_set) in other_sets.iter().enumerate() {
            for part in 0..2u32 {
                let g = multi_relay_group(10 + i as u32 * 2 + part, ep_set, None);
                let sub = group_subscription(
                    &account,
                    &g,
                    Some(Timestamp(100 + u64::from(part))),
                    SubscriptionAttempt::INITIAL,
                );
                group_since.extend(issued_group_since(std::slice::from_ref(&sub)));
                batches.extend(pack_group_batches(
                    &account,
                    &[sub],
                    SubscriptionAttempt::INITIAL,
                    next_batch,
                ));
                next_batch += 1;
                desired.push(g);
            }
        }

        // Family X on [R, X]: two mixed-target partial batches B1 & B2 at wire
        // floor 100, each carrying [current, retained@100] -> 1 spare on R
        // (total 4 spares on R).
        let x_curr_1 = multi_relay_group(100, x_set, None);
        let x_ret_1 = multi_relay_group(101, x_set, Some(100));
        let x_curr_2 = multi_relay_group(102, x_set, None);
        let x_ret_2 = multi_relay_group(103, x_set, Some(100));
        for pair in [[&x_curr_1, &x_ret_1], [&x_curr_2, &x_ret_2]] {
            let subs = pair
                .iter()
                .map(|g| {
                    group_subscription(
                        &account,
                        g,
                        Some(Timestamp(100)),
                        SubscriptionAttempt::INITIAL,
                    )
                })
                .collect::<Vec<_>>();
            group_since.extend(issued_group_since(&subs));
            batches.extend(pack_group_batches(
                &account,
                &subs,
                SubscriptionAttempt::INITIAL,
                next_batch,
            ));
            next_batch += 1;
            desired.extend(pair.into_iter().cloned());
        }

        // Family Y on [R, Y]: 1 settled partial batch (0 spares).
        let y1 = multi_relay_group(200, y_set, None);
        let y1_sub = group_subscription(
            &account,
            &y1,
            Some(Timestamp(100)),
            SubscriptionAttempt::INITIAL,
        );
        group_since.extend(issued_group_since(std::slice::from_ref(&y1_sub)));
        batches.extend(pack_group_batches(
            &account,
            &[y1_sub],
            SubscriptionAttempt::INITIAL,
            next_batch,
        ));
        next_batch += 1;
        desired.push(y1);

        let mut routes = AccountRoutes {
            inbox_endpoints: Vec::new(),
            groups: desired.clone(),
            group_since,
            attempt: SubscriptionAttempt::INITIAL,
            batches,
            next_batch,
            retry_repacks: false,
            reissue_routes: HashSet::new(),
            activation_committed: true,
        };

        // Sync 1 at since = 200: remove x_ret_1 from B1 AND join y2 on Y.
        // X's pending removal must NOT release R's 4th spare to Y before commit.
        desired.retain(|g| g.group_id != x_ret_1.group_id);
        desired.push(multi_relay_group(201, y_set, None));
        let repacks = plan(&routes, desired.clone(), 200, true);
        assert_eq!(repacks.len(), 2, "X and Y remain independent FamilyRepacks");
        let y_repack = repacks
            .iter()
            .find(|repack| {
                repack.batches.iter().any(|b| {
                    b.endpoints()
                        .iter()
                        .any(|ep| ep.as_str() == "wss://y.example")
                })
            })
            .expect("Y repack present");
        assert_eq!(
            y_repack.replaced.len(),
            1,
            "Y must compact [y1, y2] rather than spend X's uncommitted removal capacity"
        );
        assert_eq!(y_repack.batches.len(), 1);
        assert_eq!(batch_shape(&y_repack.batches[0]).1, 2);

        // Once both repacks commit (B1 is now [x_curr_1]@200, B2 is alone in
        // ([R, X], 100), so R has only 3 spares), a subsequent join y3 on Y
        // DOES see the freed capacity and preserves [y1, y2] untouched.
        apply_all_repacks(&mut routes, desired.clone(), &repacks);
        desired.push(multi_relay_group(202, y_set, None));
        let after_commit = plan(&routes, desired, 201, true);
        assert_eq!(after_commit.len(), 1);
        assert!(
            after_commit[0].replaced.is_empty(),
            "after X's removal commits, R's freed spare is available to preserve [y1, y2]"
        );
        assert_eq!(after_commit[0].batches.len(), 1);
        assert_eq!(batch_shape(&after_commit[0].batches[0]).1, 1);
    }

    /// Compaction must skip victims whose routes would not fit in the
    /// remaining capacity of the last issued batch (`tail + victim_routes <=
    /// GROUP_BATCH_ROUTES`): folding them emits the same total number of REQs
    /// while needlessly replaying established groups and raising peak REQs by 1
    /// (#5271 review findings: 50/40/30 leave and 49/49 + 2 joins).
    #[test]
    fn compaction_skips_victims_that_would_not_reduce_subscriptions() {
        let account = MemberId::new(vec![0xA1; 32]);
        let relay = "wss://fit.example";

        let build_batches = |sizes: &[usize], floor: u64| {
            let mut desired = Vec::new();
            let mut batches = Vec::new();
            let mut group_since = HashMap::new();
            let mut next_batch = 0u32;
            let mut route_idx = 1u32;
            for &size in sizes {
                let mut subs = Vec::with_capacity(size);
                for _ in 0..size {
                    let g = multi_relay_group(route_idx, &[relay], None);
                    route_idx += 1;
                    let sub = group_subscription(
                        &account,
                        &g,
                        Some(Timestamp(floor)),
                        SubscriptionAttempt::INITIAL,
                    );
                    group_since.extend(issued_group_since(std::slice::from_ref(&sub)));
                    subs.push(sub);
                    desired.push(g);
                }
                batches.extend(pack_group_batches(
                    &account,
                    &subs,
                    SubscriptionAttempt::INITIAL,
                    next_batch,
                ));
                next_batch += 1;
            }
            let routes = AccountRoutes {
                inbox_endpoints: Vec::new(),
                groups: desired.clone(),
                group_since,
                attempt: SubscriptionAttempt::INITIAL,
                batches,
                next_batch,
                retry_repacks: false,
                reissue_routes: HashSet::new(),
                activation_committed: true,
            };
            (routes, desired, route_idx)
        };

        // Case A: 50/40/30 settled batches; leave 1 route from the 50-route
        // batch -> 49 survivors. Neither 30 nor 40 fits in the 1 free slot
        // (49 + 30 = 79 > 50), so both partials stay untouched with their
        // original subscription IDs and only 1 replacement REQ is emitted.
        {
            let (mut routes, mut desired, next_idx) = build_batches(&[50, 40, 30], 100);
            let batch_40_id = routes.batches[1].subscription_id();
            let batch_30_id = routes.batches[2].subscription_id();
            desired.remove(0);
            let repacks = plan(&routes, desired.clone(), 100, true);
            assert_eq!(repacks.len(), 1);
            assert_eq!(
                repacks[0].replaced.len(),
                1,
                "only the dirty 50-route batch is replaced; 40 and 30 must not be folded"
            );
            assert_eq!(repacks[0].batches.len(), 1);
            assert_eq!(batch_shape(&repacks[0].batches[0]).1, 49);
            apply_all_repacks(&mut routes, desired.clone(), &repacks);
            assert_eq!(routes.batches.len(), 3);
            let live_ids = routes
                .batches
                .iter()
                .map(NostrSubscription::subscription_id)
                .collect::<HashSet<_>>();
            assert!(live_ids.contains(&batch_40_id));
            assert!(live_ids.contains(&batch_30_id));

            // Follow-up join of 1 route DOES fit into the 30-route batch
            // (1 + 30 = 31 <= 50), proving compaction still runs when it saves a REQ.
            desired.push(multi_relay_group(next_idx, &[relay], None));
            let after_join = plan(&routes, desired, 100, true);
            assert_eq!(after_join.len(), 1);
            assert_eq!(after_join[0].replaced.len(), 1);
            assert_eq!(after_join[0].replaced[0].subscription_id(), batch_30_id);
            assert_eq!(after_join[0].batches.len(), 1);
            assert_eq!(batch_shape(&after_join[0].batches[0]).1, 31);
        }

        // Case B: 49/49 unsettled batches at floor 100; join 2 new routes at
        // floor 200 -> 2 + 49 = 51 > 50, so neither 49-route batch is folded
        // and only 1 new REQ ([2]@200) is emitted instead of 2 ([50]+[1]).
        {
            let (mut routes, mut desired, next_idx) = build_batches(&[49, 49], 100);
            let b0_id = routes.batches[0].subscription_id();
            let b1_id = routes.batches[1].subscription_id();
            desired.push(multi_relay_group(next_idx, &[relay], None));
            desired.push(multi_relay_group(next_idx + 1, &[relay], None));
            let repacks = plan(&routes, desired.clone(), 200, false);
            assert_eq!(repacks.len(), 1);
            assert!(
                repacks[0].replaced.is_empty(),
                "49+2=51 cannot fit in one batch; neither 49-route batch should be replayed"
            );
            assert_eq!(repacks[0].batches.len(), 1);
            assert_eq!(batch_shape(&repacks[0].batches[0]).1, 2);
            assert_eq!(batch_shape(&repacks[0].batches[0]).2, Some(Timestamp(200)));
            apply_all_repacks(&mut routes, desired.clone(), &repacks);
            assert_eq!(routes.batches.len(), 3);
            assert_eq!(routes.batches[0].subscription_id(), b0_id);
            assert_eq!(routes.batches[1].subscription_id(), b1_id);

            // Follow-up join of 1 route DOES fold into the 2-route batch
            // (1 + 2 = 3 <= 50), keeping total batches at 3 without touching 49/49.
            desired.push(multi_relay_group(next_idx + 2, &[relay], None));
            let after_third = plan(&routes, desired, 201, false);
            assert_eq!(after_third.len(), 1);
            assert_eq!(after_third[0].replaced.len(), 1);
            assert_eq!(
                after_third[0].replaced[0].subscription_id(),
                routes.batches[2].subscription_id()
            );
            assert_eq!(after_third[0].batches.len(), 1);
            assert_eq!(batch_shape(&after_third[0].batches[0]).1, 3);
        }
    }

    /// With unsettled batches of 50, 48, and 1 routes at floor 100, removing 1
    /// route from the full batch in a sync at advancing floor 200 must account
    /// for the untouched 48- and 1-route partials alongside the 49 survivors
    /// (all in the same effective family) and fold the 1-route partial into
    /// `[50]@100` instead of committing 3 partial batches at floor 100
    /// (#5271 review finding r5115936259).
    #[test]
    fn unsettled_50_48_1_leave_at_advancing_since_folds_1_route_partial_at_floor_100() {
        let account = MemberId::new(vec![0xA1; 32]);
        let relay = "wss://adv-leave.example";
        let mut desired = Vec::new();
        let mut batches = Vec::new();
        let mut group_since = HashMap::new();
        let mut next_batch = 0u32;
        let mut route_idx = 1u32;
        for &size in &[50usize, 48, 1] {
            let mut subs = Vec::with_capacity(size);
            for _ in 0..size {
                let g = multi_relay_group(route_idx, &[relay], None);
                route_idx += 1;
                let sub = group_subscription(
                    &account,
                    &g,
                    Some(Timestamp(100)),
                    SubscriptionAttempt::INITIAL,
                );
                group_since.extend(issued_group_since(std::slice::from_ref(&sub)));
                subs.push(sub);
                desired.push(g);
            }
            batches.extend(pack_group_batches(
                &account,
                &subs,
                SubscriptionAttempt::INITIAL,
                next_batch,
            ));
            next_batch += 1;
        }
        let mut routes = AccountRoutes {
            inbox_endpoints: Vec::new(),
            groups: desired.clone(),
            group_since,
            attempt: SubscriptionAttempt::INITIAL,
            batches,
            next_batch,
            retry_repacks: false,
            reissue_routes: HashSet::new(),
            activation_committed: true,
        };
        let batch_48_id = routes.batches[1].subscription_id();
        let batch_1_id = routes.batches[2].subscription_id();

        // Remove 1 route from the full 50-route batch at advancing sync.since = 200.
        desired.remove(0);
        let repacks = plan(&routes, desired.clone(), 200, false);
        assert_eq!(repacks.len(), 1);
        assert_eq!(
            repacks[0].replaced.len(),
            2,
            "the 49 survivors must fold the 1-route partial instead of committing 3 partials"
        );
        assert!(
            repacks[0]
                .replaced
                .iter()
                .any(|b| b.subscription_id() == batch_1_id)
        );
        assert_eq!(repacks[0].batches.len(), 1);
        assert_eq!(batch_shape(&repacks[0].batches[0]).1, 50);
        assert_eq!(batch_shape(&repacks[0].batches[0]).2, Some(Timestamp(100)));

        apply_all_repacks(&mut routes, desired, &repacks);
        assert_eq!(routes.batches.len(), 2);
        assert!(
            routes
                .batches
                .iter()
                .any(|b| b.subscription_id() == batch_48_id),
            "the 48-route partial stays live untouched"
        );
        let mut shapes = routes
            .batches
            .iter()
            .map(|b| (batch_shape(b).1, batch_shape(b).2))
            .collect::<Vec<_>>();
        shapes.sort_unstable();
        assert_eq!(
            shapes,
            vec![(48, Some(Timestamp(100))), (50, Some(Timestamp(100)))]
        );
    }

    /// With unsettled 45-route and 10-route batches at floor 100, a mixed sync
    /// at advancing floor 200 that removes 1 route from the 45-route batch and
    /// adds 1 new route must count the 44-survivor replacement once (not twice)
    /// and fit the new route into the already-dirty 44 survivors (`[45]@100`),
    /// leaving the untouched 10-route batch live and emitting only 1 REQ in
    /// either route ordering (#5271 Datawav review 6588050087).
    #[test]
    fn mixed_unsettled_leave_and_join_merges_into_dirty_batch_without_touching_partial() {
        let account = MemberId::new(vec![0xA1; 32]);
        let relay = "wss://mixed-leave-join.example";

        for join_first in [false, true] {
            let mut desired = Vec::new();
            let mut batches = Vec::new();
            let mut group_since = HashMap::new();
            let mut next_batch = 0u32;
            let mut route_idx = 1u32;
            for &size in &[45usize, 10] {
                let mut subs = Vec::with_capacity(size);
                for _ in 0..size {
                    let g = multi_relay_group(route_idx, &[relay], None);
                    route_idx += 1;
                    let sub = group_subscription(
                        &account,
                        &g,
                        Some(Timestamp(100)),
                        SubscriptionAttempt::INITIAL,
                    );
                    group_since.extend(issued_group_since(std::slice::from_ref(&sub)));
                    subs.push(sub);
                    desired.push(g);
                }
                batches.extend(pack_group_batches(
                    &account,
                    &subs,
                    SubscriptionAttempt::INITIAL,
                    next_batch,
                ));
                next_batch += 1;
            }
            let batch_10_id = batches[1].subscription_id();
            let mut routes = AccountRoutes {
                inbox_endpoints: Vec::new(),
                groups: desired.clone(),
                group_since,
                attempt: SubscriptionAttempt::INITIAL,
                batches,
                next_batch,
                retry_repacks: false,
                reissue_routes: HashSet::new(),
                activation_committed: true,
            };

            // Remove 1 route from the 45-route batch and join 1 new route at since = 200.
            desired.remove(0);
            let joined = multi_relay_group(route_idx, &[relay], None);
            if join_first {
                desired.insert(0, joined);
            } else {
                desired.push(joined);
            }

            let repacks = plan(&routes, desired.clone(), 200, false);
            let total_new_batches: usize = repacks.iter().map(|r| r.batches.len()).sum();
            assert_eq!(
                total_new_batches, 1,
                "join_first={join_first}: must emit only 1 replacement REQ ([45]@100) so a cap-4 relay never peaks at 5"
            );
            assert_eq!(repacks.len(), 1);
            assert_eq!(
                repacks[0].replaced.len(),
                1,
                "join_first={join_first}: untouched 10-route batch must not be folded"
            );
            assert_eq!(batch_shape(&repacks[0].batches[0]).1, 45);
            assert_eq!(batch_shape(&repacks[0].batches[0]).2, Some(Timestamp(100)));

            apply_all_repacks(&mut routes, desired, &repacks);
            assert_eq!(routes.batches.len(), 2);
            assert!(
                routes
                    .batches
                    .iter()
                    .any(|b| b.subscription_id() == batch_10_id),
                "join_first={join_first}: untouched 10-route batch retains its subscription ID"
            );
        }
    }

    /// Repeated 26-route joins cannot fit a single victim into the remaining
    /// space (`26 + 26 = 52 > 50`), so bounded multi-victim compaction folds
    /// two settled victims (`26 + 26 + 26 = 78 -> [50, 28]`) when doing so
    /// saves a subscription, keeping both single-family joins and 5 retained
    /// floor families across 4 rounds within a 20-REQ limit
    /// (#5271 CodeRabbit r5120621325).
    #[test]
    fn repeated_26_route_joins_use_multi_victim_compaction_within_20_req_cap() {
        let relay = "wss://mid26.example";

        // Case A: Single family 26 + 26 + 26 -> 2 batches ([50], [28]), not 3.
        {
            let mut desired: Vec<_> = (1..=26)
                .map(|i| multi_relay_group(i, &[relay], None))
                .collect();
            let mut routes = live_families(&[(&desired, 100)]);
            assert_eq!(routes.batches.len(), 1);

            desired.extend((27..=52).map(|i| multi_relay_group(i, &[relay], None)));
            let r2 = plan(&routes, desired.clone(), 100, true);
            assert_eq!(r2.len(), 1);
            assert!(r2[0].replaced.is_empty());
            apply_all_repacks(&mut routes, desired.clone(), &r2);
            assert_eq!(routes.batches.len(), 2);

            desired.extend((53..=78).map(|i| multi_relay_group(i, &[relay], None)));
            let r3 = plan(&routes, desired.clone(), 100, true);
            assert_eq!(r3.len(), 1);
            assert_eq!(
                r3[0].replaced.len(),
                2,
                "26 + 26 + 26 = 78 must fold both settled 26-route partials into [50, 28]"
            );
            assert_eq!(r3[0].batches.len(), 2);
            apply_all_repacks(&mut routes, desired, &r3);
            assert_eq!(routes.batches.len(), 2);
            let mut sizes: Vec<_> = routes.batches.iter().map(|b| batch_shape(b).1).collect();
            sizes.sort_unstable();
            assert_eq!(sizes, vec![28, 50]);
        }

        // Case B: 5 retained-floor families on one relay, 4 rounds of +26 routes
        // per family (520 routes total), testing both sequential per-family syncs
        // and simultaneous all-5-families syncs under a 20-REQ limit (including 1 inbox).
        for simultaneous in [false, true] {
            let mut desired = Vec::new();
            let mut init_families_storage: Vec<Vec<TransportGroupSubscription>> = Vec::new();
            let mut next_id = 1u32;
            for f in 0..5u64 {
                let floor = 100 + f * 10;
                let group_set: Vec<_> = (0..26)
                    .map(|_| {
                        let g = multi_relay_group(next_id, &[relay], Some(floor));
                        next_id += 1;
                        g
                    })
                    .collect();
                desired.extend(group_set.iter().cloned());
                init_families_storage.push(group_set);
            }
            let init_refs: Vec<(&[TransportGroupSubscription], u64)> = init_families_storage
                .iter()
                .enumerate()
                .map(|(f, set)| (set.as_slice(), 100 + f as u64 * 10))
                .collect();
            let mut routes = live_families(&init_refs);
            assert_eq!(routes.batches.len(), 5);

            for round in 2..=4usize {
                if simultaneous {
                    for f in 0..5u64 {
                        let floor = 100 + f * 10;
                        for _ in 0..26 {
                            desired.push(multi_relay_group(next_id, &[relay], Some(floor)));
                            next_id += 1;
                        }
                    }
                    let repacks = plan(&routes, desired.clone(), 200 + round as u64, true);
                    let new_reqs: usize = repacks.iter().map(|r| r.batches.len()).sum();
                    let peak_with_inbox = 1 + routes.batches.len() + new_reqs;
                    assert!(
                        peak_with_inbox <= 20,
                        "simultaneous round {round}: peak {peak_with_inbox} exceeded 20-REQ cap"
                    );
                    apply_all_repacks(&mut routes, desired.clone(), &repacks);
                } else {
                    for f in 0..5u64 {
                        let floor = 100 + f * 10;
                        for _ in 0..26 {
                            desired.push(multi_relay_group(next_id, &[relay], Some(floor)));
                            next_id += 1;
                        }
                        let repacks = plan(&routes, desired.clone(), 200 + round as u64, true);
                        let new_reqs: usize = repacks.iter().map(|r| r.batches.len()).sum();
                        let peak_with_inbox = 1 + routes.batches.len() + new_reqs;
                        assert!(
                            peak_with_inbox <= 20,
                            "sequential round {round} fam {f}: peak {peak_with_inbox} exceeded 20-REQ cap"
                        );
                        apply_all_repacks(&mut routes, desired.clone(), &repacks);
                    }
                }
            }
            assert_eq!(
                1 + routes.batches.len(),
                16,
                "simultaneous={simultaneous}: 5 families × 104 routes must commit at 15 group REQs + 1 inbox = 16"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn first_connection_reopens_wait() {
        let (mut coverage, id, losses) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        tokio::time::advance(REPLAY_WAIT_LIMIT).await;
        coverage.expire_replay(tokio::time::Instant::now());
        coverage.restart_relay(
            RelayIndex(2),
            TransportDeliveryPlane::Group,
            ReplayRestart::Connection,
            ReplayOrigin::Initial,
            None,
            None,
        );
        tokio::time::advance(Duration::from_secs(20)).await;
        coverage.record_stored_event(&id, RelayIndex(2), 150);
        coverage.record_eose(&id, RelayIndex(2));
        assert!(
            coverage.snapshot().complete(),
            "initial ownership restarts at the actual connection boundary"
        );
        assert!(losses.pending.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn refusal_keeps_terminal_owner() {
        let (mut coverage, id, _) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        coverage.record_refusal(&id, RelayIndex(2), SubscriptionRefusalDisposition::Dropped);
        coverage.reconnect(RelayIndex(2), None);
        coverage.restart_relay(
            RelayIndex(2),
            TransportDeliveryPlane::Group,
            ReplayRestart::ReceiverLoss,
            ReplayOrigin::Changed,
            None,
            None,
        );
        assert!(
            coverage
                .restart_request(&id, RelayIndex(2), ReplayStart::Gap)
                .is_none()
        );
        coverage.record_eose(&id, RelayIndex(2));
        assert_eq!(
            coverage.subscriptions[&id][&RelayIndex(2)],
            RelayReplay::Refused
        );
        assert!(coverage.snapshot().settled());
        assert!(
            !coverage.snapshot().complete(),
            "receiver loss does not restore a removed live REQ"
        );
    }

    /// Reports one scripted connection for every relay.
    #[derive(Default)]
    struct ConnectionRelayClient {
        connection: std::sync::Mutex<Option<RelayConnection>>,
        /// Reports every REQ on `owing` as owed by that unreachable relay.
        owing: Option<TransportEndpoint>,
    }

    impl ConnectionRelayClient {
        fn owing(endpoint: TransportEndpoint) -> NostrTransportAdapter {
            NostrTransportAdapter::new(Arc::new(Self {
                owing: Some(endpoint),
                ..Self::default()
            }))
        }

        fn reports(&self, connection: Option<RelayConnection>) {
            *self.connection.lock().unwrap() = connection;
        }
    }

    passive_subscriptions! {
        ConnectionRelayClient,
        fn relay_connection(
            &self,
            _: &MemberId,
            _: &TransportEndpoint,
            _: TransportDeliveryPlane,
        ) -> Option<RelayConnection> {
            *self.connection.lock().unwrap()
        }

        async fn subscribe_reporting(
            &self,
            subscription: NostrSubscription,
        ) -> Result<NostrSubscribeReport, TransportAdapterError> {
            Ok(NostrSubscribeReport {
                owed_relays: usize::from(
                    self.owing
                        .as_ref()
                        .is_some_and(|relay| subscription.endpoints().contains(relay)),
                ),
                refused_relays: 0,
            })
        }

        async fn publish_event(
            &self,
            _: &[TransportEndpoint],
            _: &NostrTransportEvent,
            _: usize,
        ) -> Result<NostrPublishOutcome, TransportAdapterError> {
            unreachable!("replay coverage does not publish")
        }
    }

    /// A relay that owes a REQ (#1951) replays exactly like one that queued it
    /// while disconnected: `Awaiting` until its endpoint deadline, dormant
    /// after it, waiting again from its first connection, then complete at
    /// its EOSE. Owing adds no replay-coverage state.
    #[tokio::test(start_paused = true)]
    async fn owed_relay_replays_like_a_queued_one() {
        let owed = TransportEndpoint("wss://owed.example".to_owned());
        let queued = TransportEndpoint("wss://queued.example".to_owned());
        let inbox = TransportEndpoint("wss://inbox.example".to_owned());
        let adapter = ConnectionRelayClient::owing(owed.clone());
        let account = MemberId::new(vec![0xA1; 32]);
        let group = |index: u8, endpoint: &TransportEndpoint| TransportGroupSubscription {
            group_id: GroupId::new(vec![index; 16]),
            transport_group_id: vec![index; 32],
            endpoints: vec![endpoint.clone()],
            retained_since: None,
        };
        adapter
            .activate_account(TransportAccountActivation {
                account_id: account.clone(),
                inbox_endpoints: vec![inbox.clone()],
                group_subscriptions: vec![group(1, &owed), group(2, &queued)],
                since: Some(Timestamp(100)),
            })
            .await
            .unwrap();
        let metrics = adapter.metrics().await;
        assert_eq!(
            (metrics.activations_degraded, metrics.activations_full),
            (1, 0)
        );
        let batch_on = |endpoint: &TransportEndpoint| {
            let adapter = adapter.clone();
            let endpoint = endpoint.clone();
            let account = account.clone();
            async move {
                adapter.state.read().await.accounts[&account]
                    .batches
                    .iter()
                    .find(|batch| batch.endpoints() == [endpoint.clone()])
                    .map(NostrSubscription::subscription_id)
                    .expect("one batch per relay")
            }
        };
        let sources = [
            (batch_on(&owed).await, owed.clone()),
            (batch_on(&queued).await, queued.clone()),
        ];
        let views = || async {
            let state = adapter.state.read().await;
            let coverage = &state.account_replay_coverage[&account];
            sources
                .iter()
                .map(|(id, endpoint)| {
                    let relay = state.relay_index.existing_index_for(endpoint).unwrap();
                    let phases = coverage
                        .groups
                        .values()
                        .flat_map(|group| &group.streams)
                        .filter(|(owner, _)| *owner.request == **id && owner.relay == relay)
                        .map(|(_, stream)| stream.phase)
                        .collect::<Vec<_>>();
                    (
                        coverage.subscriptions[id][&relay],
                        coverage.endpoint_deadlines[id][&relay].deadline,
                        phases,
                    )
                })
                .collect::<Vec<_>>()
        };
        let assert_alike =
            |views: Vec<(RelayReplay, Option<tokio::time::Instant>, Vec<_>)>,
             expected: (RelayReplay, Option<tokio::time::Instant>, Vec<_>)| {
                assert_eq!(
                    views[0], views[1],
                    "an owed relay replays like a queued one"
                );
                assert_eq!(views[0], expected);
            };

        let staged = tokio::time::Instant::now();
        assert_alike(
            views().await,
            (
                RelayReplay::Awaiting,
                Some(staged + REPLAY_WAIT_LIMIT),
                vec![ReplayAdmission::Waiting],
            ),
        );

        tokio::time::advance(REPLAY_WAIT_LIMIT).await;
        adapter
            .state
            .write()
            .await
            .account_replay_coverage
            .get_mut(&account)
            .unwrap()
            .expire_replay(tokio::time::Instant::now());
        assert_alike(
            views().await,
            (RelayReplay::Awaiting, None, vec![ReplayAdmission::Dormant]),
        );

        let connected = tokio::time::Instant::now();
        for (_, endpoint) in &sources {
            assert!(
                adapter
                    .observe_replay_epoch(
                        Some(&account),
                        endpoint,
                        [1, 1],
                        ReplayRestart::Connection
                    )
                    .await
            );
        }
        assert_alike(
            views().await,
            (
                RelayReplay::Awaiting,
                Some(connected + REPLAY_WAIT_LIMIT),
                vec![ReplayAdmission::Waiting],
            ),
        );

        let inbox_id = adapter
            .state
            .read()
            .await
            .account_subscription_ids(&account)[0]
            .clone();
        adapter.handle_relay_eose(inbox, inbox_id).await;
        for (id, endpoint) in &sources {
            adapter
                .handle_relay_eose(endpoint.clone(), id.clone())
                .await;
        }
        let views = views().await;
        assert_eq!(
            views[0], views[1],
            "an owed relay replays like a queued one"
        );
        assert_eq!(views[0].0, RelayReplay::Eose);
        assert!(adapter.account_subscription_eose(&account).await.complete());
    }

    struct Reader {
        adapter: NostrTransportAdapter,
        relay: TransportEndpoint,
        account: MemberId,
        group: TransportGroupSubscription,
    }

    impl Reader {
        fn new(account: u8, group: u8, route: u8) -> Self {
            let relay = TransportEndpoint("wss://a.example".to_owned());
            Self {
                adapter: ConnectionRelayClient::owing(TransportEndpoint(
                    "wss://unused.example".to_owned(),
                )),
                account: MemberId::new(vec![account; 32]),
                group: TransportGroupSubscription {
                    group_id: GroupId::new(vec![group; 16]),
                    transport_group_id: vec![route; 32],
                    endpoints: vec![relay.clone()],
                    retained_since: None,
                },
                relay,
            }
        }

        async fn activate(&self, since: u64) {
            self.adapter
                .activate_account(TransportAccountActivation {
                    account_id: self.account.clone(),
                    inbox_endpoints: vec![self.relay.clone()],
                    group_subscriptions: vec![self.group.clone()],
                    since: Some(Timestamp(since)),
                })
                .await
                .unwrap();
        }

        async fn boundary(&self, epoch: [u64; 2], at: u64) -> bool {
            self.adapter
                .observe_replay_boundary(
                    Some(&self.account),
                    &self.relay,
                    epoch,
                    ReplayRestart::Connection,
                    Some(at),
                )
                .await
        }

        async fn ids(&self) -> Vec<String> {
            self.adapter
                .state
                .read()
                .await
                .account_subscription_ids(&self.account)
        }

        async fn eose(&self, ids: &[String]) {
            for id in ids {
                self.adapter
                    .handle_relay_eose(self.relay.clone(), id.clone())
                    .await;
            }
        }

        async fn progress(&self) -> AccountSubscriptionEose {
            self.adapter.account_subscription_eose(&self.account).await
        }

        async fn assert_replay(&self, ids: &[String], expected: RelayReplay, reason: &str) {
            let state = self.adapter.state.read().await;
            let relay = state.relay_index.existing_index_for(&self.relay).unwrap();
            let coverage = &state.account_replay_coverage[&self.account];
            for id in ids {
                assert_eq!(coverage.subscriptions[id][&relay], expected, "{reason}");
            }
        }
    }

    /// Losing input leaves a reply incomplete for the rest of its connection.
    /// It proves no history, but a drain has nothing to wait for: the recovery
    /// runner owes the window (mdk#4967).
    #[tokio::test]
    async fn an_incomplete_reply_settles_input_without_completing_it() {
        for eose_before_loss in [false, true] {
            let reader = Reader::new(0xA5, 0x14, 0x36);
            reader.activate(100).await;
            assert!(reader.boundary([1, 1], 100).await);
            let ids = reader.ids().await;
            if eose_before_loss {
                reader.eose(&ids).await;
            }
            let input = async || {
                reader
                    .adapter
                    .account_subscription_input(&reader.account)
                    .await
            };
            assert_eq!(input().await.settled, eose_before_loss);
            assert!(
                reader
                    .adapter
                    .observe_replay_boundary(
                        Some(&reader.account),
                        &reader.relay,
                        [1, 2],
                        ReplayRestart::ReceiverLoss,
                        Some(100),
                    )
                    .await
            );
            reader
                .assert_replay(&ids, RelayReplay::Incomplete, "the reader lost input")
                .await;
            let lost = input().await;
            assert!(lost.settled && !lost.complete && !lost.any);
            assert!(!reader.progress().await.settled(), "no answer is claimed");

            assert!(reader.boundary([1, 3], 101).await);
            assert!(!input().await.settled, "a new connection answers again");
            reader.eose(&ids).await;
            assert!(input().await.complete);
        }
    }

    /// A relay whose EOSE comes after its waiting limit had its history
    /// dropped: that reply too ends the wait and stays incomplete (mdk#4967).
    #[tokio::test(start_paused = true)]
    async fn an_eose_past_the_waiting_limit_settles_input() {
        let (mut coverage, id, _) = replay_coverage(1);
        coverage.record_eose(&id, RelayIndex(1));
        coverage.record_stored_event(&id, RelayIndex(2), 150);
        tokio::time::advance(REPLAY_WAIT_LIMIT).await;
        coverage.expire_replay(tokio::time::Instant::now());
        assert!(!coverage.input_snapshot().settled, "the reply still runs");
        coverage.record_eose(&id, RelayIndex(2));
        assert_eq!(
            coverage.subscriptions[&id][&RelayIndex(2)],
            RelayReplay::Incomplete
        );
        let input = coverage.input_snapshot();
        assert!(input.settled && !input.complete);
        assert!(!coverage.snapshot().complete());
    }

    /// Re-activating an account after `deactivate_account` creates a fresh
    /// relay reader generation (`epoch[0]`). The retained watermark must still
    /// reject stale frames from the deactivated reader, while treating the new
    /// session's first `Connection` boundary as `Initial` (not `ReceiverLoss`)
    /// so Inbox and GroupBatch can settle to `Eose`. A subsequent reader jump
    /// while the session is active still classifies as `ReceiverLoss`.
    #[tokio::test]
    async fn deactivate_and_reactivate_does_not_mark_fresh_reader_as_receiver_loss() {
        let reader = Reader::new(0xA2, 0x11, 0x33);
        reader.activate(100).await;
        assert!(reader.boundary([1, 1], 100).await);
        let first_ids = reader.ids().await;
        assert_eq!(first_ids.len(), 2);
        reader.eose(&first_ids).await;
        assert!(reader.progress().await.complete());

        reader
            .adapter
            .deactivate_account(&reader.account)
            .await
            .unwrap();
        reader.activate(200).await;
        assert!(
            !reader.boundary([1, 0], 99).await,
            "stale frame from deactivated reader must still be rejected"
        );
        assert!(
            reader.boundary([1, 1], 100).await,
            "queued frame at exact deactivated epoch must not re-activate old reader"
        );
        assert!(
            reader.boundary([2, 2], 200).await,
            "fresh reader's first Connection boundary after reactivation must succeed"
        );

        let second_ids = reader.ids().await;
        assert_eq!(second_ids.len(), 2);
        reader.eose(&first_ids).await;
        assert!(
            !reader.progress().await.any(),
            "the old REQs cannot complete either replacement REQ"
        );
        assert!(!reader.boundary([1, 2], 150).await);
        reader
            .assert_replay(
                &second_ids,
                RelayReplay::Awaiting,
                "reactivation must keep Inbox and GroupBatch Awaiting, not Incomplete",
            )
            .await;
        reader.eose(&second_ids).await;
        assert!(
            reader.progress().await.complete(),
            "reactivated account must settle after EOSE"
        );

        assert!(reader.boundary([3, 2], 300).await);
        reader
            .assert_replay(
                &second_ids,
                RelayReplay::Incomplete,
                "mid-session reader jump must still classify as ReceiverLoss",
            )
            .await;
    }

    /// A connection boundary observed *before* `activate_account` (when no
    /// account coverage exists yet) must still treat a subsequent reconnect
    /// after EOSE as `ReplayOrigin::Changed` (restarting completed sources to
    /// `Awaiting`), whether or not the same epoch was observed again after
    /// activation; and a reader jump after EOSE must still classify as
    /// `ReceiverLoss`.
    #[tokio::test]
    async fn pre_activation_boundary_preserves_post_eose_reconnect_and_loss() {
        for (repeat_same_epoch, epoch, expected) in [
            (false, [1, 2], RelayReplay::Awaiting),
            (true, [1, 2], RelayReplay::Awaiting),
            (false, [2, 2], RelayReplay::Incomplete),
            (true, [2, 2], RelayReplay::Incomplete),
        ] {
            let reader = Reader::new(0xA3, 0x12, 0x34);

            // Boundary arrives before account coverage exists.
            assert!(reader.boundary([1, 1], 100).await);
            reader.activate(100).await;
            if repeat_same_epoch {
                assert!(reader.boundary([1, 1], 100).await);
            }

            let ids = reader.ids().await;
            assert_eq!(ids.len(), 2);
            reader.eose(&ids).await;
            assert!(reader.progress().await.complete());
            assert!(reader.boundary(epoch, 200).await);
            let reason = format!("post-EOSE epoch {epoch:?} (repeat={repeat_same_epoch})");
            reader.assert_replay(&ids, expected, &reason).await;
        }
    }

    /// Reactivating an account on the same reader/connection must re-arm the
    /// active watermark so subsequent reconnects restart completed sources and
    /// subsequent reader jumps classify as `ReceiverLoss`.
    #[tokio::test]
    async fn reactivation_on_same_reader_keeps_reconnect_and_loss_detection() {
        let reader = Reader::new(0xA4, 0x13, 0x35);
        reader.activate(100).await;
        assert!(reader.boundary([1, 1], 100).await);
        reader
            .adapter
            .deactivate_account(&reader.account)
            .await
            .unwrap();

        // Reactivate preserving the same reader/connection `[1, 1]`.
        reader.activate(150).await;
        assert!(reader.boundary([1, 1], 150).await);
        let ids = reader.ids().await;
        reader.eose(&ids).await;
        assert!(reader.progress().await.complete());

        assert!(reader.boundary([1, 2], 200).await);
        reader
            .assert_replay(
                &ids,
                RelayReplay::Awaiting,
                "same-reader reactivation must still restart completed sources on reconnect",
            )
            .await;
        reader.eose(&ids).await;

        assert!(reader.boundary([2, 2], 300).await);
        reader
            .assert_replay(
                &ids,
                RelayReplay::Incomplete,
                "reader jump after same-reader reactivation must classify as ReceiverLoss",
            )
            .await;
    }

    #[tokio::test]
    async fn account_subscriptions_reusable_rejects_dropped_recounting_and_disconnected_reqs() {
        let relay = TransportEndpoint("wss://relay.example".to_owned());
        let account = MemberId::new(vec![0xA1; 32]);
        let client = Arc::new(ConnectionRelayClient::default());
        client.reports(Some(RelayConnection::new(1, 1)));
        let adapter = NostrTransportAdapter::new(client.clone());

        assert!(
            !adapter
                .account_subscriptions_reusable(&account, false)
                .await,
            "unactivated account has no reusable subscriptions"
        );

        adapter
            .activate_account(TransportAccountActivation {
                account_id: account.clone(),
                inbox_endpoints: vec![relay.clone()],
                group_subscriptions: Vec::new(),
                since: Some(Timestamp(100)),
            })
            .await
            .unwrap();
        let inbox_id = adapter
            .state
            .read()
            .await
            .account_subscription_ids(&account)
            .into_iter()
            .next()
            .expect("inbox subscription id");

        assert!(
            !adapter.account_subscriptions_reusable(&account, true).await,
            "awaiting subscription is not complete"
        );
        assert!(
            adapter
                .account_subscriptions_reusable(&account, false)
                .await,
            "awaiting subscription on an open connection remains intact for post-join drain"
        );

        // Pre-EOSE dropped refusal settles input, never completes, and is not reusable.
        adapter
            .handle_relay_closed(
                relay.clone(),
                inbox_id.clone(),
                SubscriptionRefusal {
                    category: Some(TransportEndpointRejectionCategory::Restricted),
                    disposition: SubscriptionRefusalDisposition::Dropped,
                },
            )
            .await;
        let input = adapter.account_subscription_input(&account).await;
        assert!(input.settled && !input.complete);
        assert!(!adapter.account_subscriptions_reusable(&account, true).await);
        assert!(
            !adapter
                .account_subscriptions_reusable(&account, false)
                .await
        );

        // Fresh activation reaches EOSE cleanly.
        adapter
            .activate_account(TransportAccountActivation {
                account_id: account.clone(),
                inbox_endpoints: vec![relay.clone()],
                group_subscriptions: Vec::new(),
                since: Some(Timestamp(100)),
            })
            .await
            .unwrap();
        let inbox_id = adapter
            .state
            .read()
            .await
            .account_subscription_ids(&account)
            .into_iter()
            .next()
            .expect("fresh inbox subscription id");
        adapter
            .handle_relay_eose(relay.clone(), inbox_id.clone())
            .await;
        assert!(adapter.account_subscriptions_reusable(&account, true).await);

        // Post-EOSE Pending CLOSED clears live_count while recounting, then restores after EOSE.
        adapter
            .handle_relay_closed(
                relay.clone(),
                inbox_id.clone(),
                SubscriptionRefusal {
                    category: Some(TransportEndpointRejectionCategory::RateLimited),
                    disposition: SubscriptionRefusalDisposition::Pending,
                },
            )
            .await;
        assert!(adapter.account_subscription_input(&account).await.complete);
        assert!(
            !adapter.account_subscriptions_reusable(&account, true).await,
            "pending post-EOSE CLOSED must disable reuse until restored EOSE arrives"
        );
        adapter
            .handle_relay_eose(relay.clone(), inbox_id.clone())
            .await;
        assert!(adapter.account_subscriptions_reusable(&account, true).await);

        // Silent connection replacement immediately invalidates reuse even before notification.
        client.reports(Some(RelayConnection::new(1, 2)));
        assert!(!adapter.account_subscriptions_reusable(&account, true).await);
        assert!(
            !adapter
                .account_subscriptions_reusable(&account, false)
                .await
        );
        client.reports(Some(RelayConnection::new(1, 1)));
        assert!(adapter.account_subscriptions_reusable(&account, true).await);

        // Post-EOSE Dropped CLOSED preserves historical `complete` but permanently ends reuse.
        adapter
            .handle_relay_closed(
                relay.clone(),
                inbox_id,
                SubscriptionRefusal {
                    category: Some(TransportEndpointRejectionCategory::Error),
                    disposition: SubscriptionRefusalDisposition::Dropped,
                },
            )
            .await;
        assert!(adapter.account_subscription_input(&account).await.complete);
        assert!(!adapter.account_subscriptions_reusable(&account, true).await);
        assert!(
            !adapter
                .account_subscriptions_reusable(&account, false)
                .await
        );

        // NIP-67 `auth` (and empty `more`) EOSE hints settle input with
        // `withheld = true`; reuse must be rejected so wake #1 reissues after auth.
        for reply in [
            EoseReply {
                sent_nothing: true,
                more: false,
                auth: true,
            },
            EoseReply {
                sent_nothing: true,
                more: true,
                auth: false,
            },
        ] {
            adapter
                .activate_account(TransportAccountActivation {
                    account_id: account.clone(),
                    inbox_endpoints: vec![relay.clone()],
                    group_subscriptions: Vec::new(),
                    since: Some(Timestamp(100)),
                })
                .await
                .unwrap();
            let inbox_id = adapter
                .state
                .read()
                .await
                .account_subscription_ids(&account)
                .into_iter()
                .next()
                .expect("withheld inbox subscription id");
            adapter
                .handle_relay_eose_reply(relay.clone(), inbox_id, reply)
                .await;
            assert!(adapter.account_subscription_input(&account).await.complete);
            assert!(
                !adapter.account_subscriptions_reusable(&account, true).await,
                "withheld EOSE reply must not be treated as reusable"
            );
            assert!(
                !adapter
                    .account_subscriptions_reusable(&account, false)
                    .await,
                "withheld EOSE reply must fail reuse even when require_complete is false"
            );
        }

        // An endpoint that reaches EOSE without a recorded connection cannot
        // prove the REQ is still live, so reuse fails closed.
        client.reports(None);
        adapter
            .activate_account(TransportAccountActivation {
                account_id: account.clone(),
                inbox_endpoints: vec![relay.clone()],
                group_subscriptions: Vec::new(),
                since: Some(Timestamp(100)),
            })
            .await
            .unwrap();
        let inbox_id = adapter
            .state
            .read()
            .await
            .account_subscription_ids(&account)
            .into_iter()
            .next()
            .expect("connectionless inbox subscription id");
        adapter.handle_relay_eose(relay.clone(), inbox_id).await;
        assert!(adapter.account_subscription_input(&account).await.complete);
        assert!(
            !adapter.account_subscriptions_reusable(&account, true).await,
            "EOSE without a recorded connection must fail reuse"
        );
        assert!(
            !adapter
                .account_subscriptions_reusable(&account, false)
                .await,
            "unrecorded connection must fail reuse even when require_complete is false"
        );
    }

    #[tokio::test]
    async fn replay_supervisor_task_is_owned_and_aborted_on_deactivate_and_drop() {
        let relay = TransportEndpoint("wss://relay.example".to_owned());
        let account = MemberId::new(vec![0xA2; 32]);
        let client = Arc::new(ConnectionRelayClient::default());
        let adapter = NostrTransportAdapter::new(client);

        let activate = || TransportAccountActivation {
            account_id: account.clone(),
            inbox_endpoints: vec![relay.clone()],
            group_subscriptions: Vec::new(),
            since: Some(Timestamp(100)),
        };

        adapter.activate_account(activate()).await.unwrap();
        let supervisor = {
            let mut state = adapter.state.write().await;
            let coverage = state
                .account_replay_coverage
                .get_mut(&account)
                .expect("coverage inserted");
            // Replace the coverage's token so `Drop` never cancels the
            // supervisor's clone; only the owned `AbortOnDropHandle` can end it.
            coverage.cancellation = CancellationToken::new();
            coverage
                .supervisor
                .as_ref()
                .expect("activate_account must own ReplaySupervisor")
                .abort_handle()
        };
        assert!(!supervisor.is_finished());

        adapter.deactivate_account(&account).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !supervisor.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("deactivating account must abort owned ReplaySupervisor");

        adapter.activate_account(activate()).await.unwrap();
        let supervisor_on_drop = {
            let mut state = adapter.state.write().await;
            let coverage = state
                .account_replay_coverage
                .get_mut(&account)
                .expect("coverage inserted on reactivation");
            coverage.cancellation = CancellationToken::new();
            coverage
                .supervisor
                .as_ref()
                .expect("reactivation must own ReplaySupervisor")
                .abort_handle()
        };
        assert!(!supervisor_on_drop.is_finished());

        drop(adapter);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !supervisor_on_drop.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropping adapter must abort owned ReplaySupervisor");
    }

    #[tokio::test]
    async fn sync_account_groups_joins_and_reaps_rollback_guard_handle() {
        let relay = TransportEndpoint("wss://relay.example".to_owned());
        let account = MemberId::new(vec![0xA3; 32]);
        let client = Arc::new(ConnectionRelayClient::default());
        let adapter = NostrTransportAdapter::new(client);

        adapter
            .activate_account(TransportAccountActivation {
                account_id: account.clone(),
                inbox_endpoints: vec![relay.clone()],
                group_subscriptions: Vec::new(),
                since: Some(Timestamp(100)),
            })
            .await
            .unwrap();

        adapter
            .sync_account_groups(TransportGroupSync {
                account_id: account.clone(),
                group_subscriptions: vec![TransportGroupSubscription {
                    group_id: GroupId::new(vec![0x11; 16]),
                    transport_group_id: vec![0x11; 32],
                    endpoints: vec![relay],
                    retained_since: None,
                }],
                since: Some(Timestamp(100)),
            })
            .await
            .unwrap();

        assert!(
            adapter.sync_rollback_task.lock().unwrap().is_none(),
            "normal sync completion must join and clear the rollback guard handle"
        );

        // A stale handle left by a cancelled sync is reaped on the next
        // serialized subscription lifecycle operation.
        let (tx, rx) = oneshot::channel::<()>();
        let stale = tokio::spawn(async move {
            let _ = rx.await;
        });
        let stale_abort = stale.abort_handle();
        adapter.sync_rollback_task.lock().unwrap().replace(stale);
        let _ = tx.send(());
        adapter.deactivate_account(&account).await.unwrap();
        assert!(stale_abort.is_finished());
        assert!(
            adapter.sync_rollback_task.lock().unwrap().is_none(),
            "lock_subscriptions must reap any pending rollback guard handle"
        );
    }
}

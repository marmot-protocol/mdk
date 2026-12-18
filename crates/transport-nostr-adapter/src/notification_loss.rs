//! Receiver-scoped notification-loss and delivery-route types.

use std::collections::BTreeMap;
use std::fmt;

use cgka_traits::{MemberId, TransportDelivery};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NostrNotificationLossError {
    /// The relay client does not expose receiver-scoped notification loss.
    Unsupported,
    /// The requested account context is unknown or does not match this client.
    InvalidRequest,
}

impl fmt::Display for NostrNotificationLossError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => write!(f, "notification loss observation unsupported"),
            Self::InvalidRequest => write!(f, "invalid notification loss account context"),
        }
    }
}

impl std::error::Error for NostrNotificationLossError {}

/// Loss scope is the SDK receiver, never an inferred group. The shared 0.44
/// client can report only shared-receiver loss. Account scope becomes valid
/// only when the backend owns a separate receiver for that account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NostrNotificationLossScope {
    SharedReceiver,
    AccountReceiver { account_id: MemberId },
}

/// Latest cumulative loss watermark for one relay-client lifetime. The scope
/// stays fixed and the count never resets, even when a replacement receiver
/// advances `receiver_generation`. Thus coalesced watch updates cannot erase
/// a gap from a prior receiver. The generation is transport evidence, distinct
/// from the caller-held durable attempt and account activation attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NostrNotificationLoss {
    pub scope: NostrNotificationLossScope,
    pub receiver_generation: u64,
    pub cumulative_skipped: u64,
}

/// Lower bound on the wire `created_at` of the events whose notifications a
/// receiver lost in one gap.
///
/// A relay answers a REQ only with events at or after its `since`, so a lost
/// event is no older than the lowest `since` among the REQs that could still
/// deliver to that receiver. [`Self::Unbounded`] means no bound is known: one
/// of those REQs had no `since`, or the receiver has no floor evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NostrNotificationLossFloor {
    Unbounded,
    /// Unix seconds.
    Since(u64),
}

impl NostrNotificationLossFloor {
    /// A REQ filter's `since`; `None` is an unfloored REQ.
    pub fn from_since(since: Option<u64>) -> Self {
        since.map_or(Self::Unbounded, Self::Since)
    }

    /// The lower of two floors, and unbounded when either is.
    #[must_use]
    pub fn lowest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Since(left), Self::Since(right)) => Self::Since(left.min(right)),
            _ => Self::Unbounded,
        }
    }

    /// The bound in Unix seconds, or `None` when it is unknown.
    pub fn since_seconds(self) -> Option<u64> {
        match self {
            Self::Unbounded => None,
            Self::Since(seconds) => Some(seconds),
        }
    }
}

/// The most routes one loss generation lists. A generation that loses
/// deliveries on more loses its routes, and recovery treats it as loss on
/// every route.
pub const MAX_DELIVERY_LOSS_ROUTES: usize = 256;

/// The route a delivery arrived on, as recovery keys its coverage: a Welcome
/// to the account arrives on its inbox, and a group message whose MLS group
/// the plane knows arrives on that group's 32-byte transport route. A REQ
/// selects the routes its filter names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryRoute {
    Inbox,
    Group([u8; 32]),
}

impl DeliveryRoute {
    /// The delivery's route, or `None` when recovery cannot place it: a
    /// Welcome addressed to someone else, or a group message without a known
    /// group.
    pub fn of(delivery: &TransportDelivery) -> Option<Self> {
        match &delivery.message.envelope {
            cgka_traits::TransportEnvelope::Welcome { recipient }
                if *recipient == delivery.account_id =>
            {
                Some(Self::Inbox)
            }
            cgka_traits::TransportEnvelope::GroupMessage { transport_group_id }
                if delivery.group_id_hint.is_some() =>
            {
                <[u8; 32]>::try_from(transport_group_id.as_slice())
                    .ok()
                    .map(Self::Group)
            }
            _ => None,
        }
    }
}

/// What one receiver gap is known to have lost: the lowest floor, and each
/// route's own floor when every REQ that could still deliver to the receiver
/// names its routes.
///
/// A gap can falsify only coverage that relied on a notification arriving: a
/// live boundary, which proves a route only from the `since` of a REQ that
/// selects it. So a route's lowest such `since` bounds what the gap took from
/// that route's coverage. That holds even when a relay sends an event under
/// another REQ's id, which the SDK does not check: no proof on the event's
/// route relies on that delivery, and losing it leaves the route as a relay
/// that kept to the filter would. Comparisons and sweeps collect their own
/// replies, so a gap on this receiver takes nothing they proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NostrNotificationLossBounds {
    pub floor: NostrNotificationLossFloor,
    /// Each route those REQs select, with the lowest `since` among the ones
    /// that select it. `None` when the floor is unbounded, a REQ's routes are
    /// unknown, or they pass [`MAX_DELIVERY_LOSS_ROUTES`]: recovery then
    /// treats the gap as loss on every route from the floor.
    pub routes: Option<BTreeMap<DeliveryRoute, u64>>,
}

impl NostrNotificationLossBounds {
    /// Loss bounded only by `floor`, on every route.
    pub fn account_wide(floor: NostrNotificationLossFloor) -> Self {
        Self {
            floor,
            routes: None,
        }
    }
}

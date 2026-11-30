//! The live-tail and owed-bound seam.
//!
//! While a live REQ stays open in one healthy generation, its relay sends it
//! everything stored from the REQ's tail start on, so those seconds are not
//! owed while the generation lasts. The ledger never holds a tail: storage's
//! debt reads stay durable-only (goal − covered − parked − retired), and the
//! runner subtracts the tail in memory through [`OwedBound`]. A tail can lapse
//! with no event, as soon as its relay is no longer connected on the
//! generation's own connection, so it is a query: every debt read asks again,
//! and no answer outlives the worker turn that read it. A healthy tail is never
//! fencing and never charged; once its generation breaks, its seconds are owed
//! until a later EOSE or a fetch proves them.

use std::collections::BTreeMap;

use storage_sqlite::{SqliteAppStorage, TransportReconciliationRoute};

use crate::client::AppClient;
use crate::client::history_recovery::recovery_coverage::{LiveCountRead, LiveTails};

/// One worker turn's read of the live tails.
pub(crate) trait LiveTailRead: Send + Sync {
    /// Last second owed before a standing tail or the end of a bounded
    /// collection. Without either, the history goal grows with the clock.
    fn history_end(&self, route: &TransportReconciliationRoute, relay: &str) -> Option<u64>;

    fn owed_until(&self, route: &TransportReconciliationRoute, relay: &str, now: u64) -> u64 {
        self.history_end(route, relay)
            .map_or(now, |end| end.min(now))
    }

    /// Whether `route`'s joined copy is still collecting its post-join
    /// history, for the audit.
    fn collecting(&self, _route: &TransportReconciliationRoute) -> bool {
        false
    }
}

/// Single overlay governing the upper history second owed on a debt turn:
///
/// - [`OwedBound::Live`]: normal live-tail authority, except a newly joined
///   copy's finite post-join collection pins its route through its activation
///   time until collected.
/// - [`OwedBound::Repair`]: an explicit full-history repair checks through its
///   request time even inside a healthy live tail (since a relay may restore
///   stored events without redelivering them on the open live REQ).
pub(crate) enum OwedBound {
    Live {
        live: LiveTails,
        post_join: BTreeMap<TransportReconciliationRoute, u64>,
    },
    Repair(u64),
}

impl LiveTailRead for OwedBound {
    fn history_end(&self, route: &TransportReconciliationRoute, relay: &str) -> Option<u64> {
        match self {
            Self::Live { live, post_join } => post_join
                .get(route)
                .copied()
                .or_else(|| live.history_end(route, relay)),
            Self::Repair(until) => Some(*until),
        }
    }

    fn collecting(&self, route: &TransportReconciliationRoute) -> bool {
        match self {
            Self::Live { post_join, .. } => post_join.contains_key(route),
            Self::Repair(_) => false,
        }
    }
}

impl AppClient {
    /// The live tails a runner's debt turn subtracts, read now: it
    /// re-observes the adapter and asks the relay client whether each
    /// generation's relay is still connected
    /// ([`AppClient::live_tails`](crate::client::AppClient)). The worker calls
    /// this at the start of every debt turn and drops the answer with the
    /// turn; the account worker's runner host calls it from PR 5 (mdk#2660).
    pub(crate) async fn recovery_runner_live_tails(
        &self,
        app: &SqliteAppStorage,
        now: u64,
    ) -> Box<dyn LiveTailRead> {
        let live = self.live_tails(app, now).await;
        self.owed_bound(live)
    }

    /// Update live coverage for a debt turn and return its live tails together
    /// with the live-count fence snapshot from the recorder's last adapter
    /// observation.
    pub(crate) async fn recovery_runner_live_state(
        &self,
        app: &SqliteAppStorage,
        now: u64,
    ) -> (Box<dyn LiveTailRead>, LiveCountRead) {
        let (live, counts) = self.live_state(app, now).await;
        (self.owed_bound(live), counts)
    }

    fn owed_bound(&self, live: LiveTails) -> Box<dyn LiveTailRead> {
        Box::new(OwedBound::Live {
            live,
            post_join: self
                .history_recovery
                .state
                .runner_post_join
                .values()
                .filter(|collection| collection.active && collection.collecting)
                .map(|collection| (collection.route.clone(), collection.until))
                .collect(),
        })
    }
}

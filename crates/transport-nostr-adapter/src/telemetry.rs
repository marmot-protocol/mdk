//! Relay delivery telemetry: cross-relay arrival spread and subscription sync
//! timing, with per-relay attribution behind opaque local indices.
//!
//! Implements phases 1 and 2 of the measurement model in
//! `docs/marmot-architecture/relay-delivery-telemetry.md`, plus the per-relay
//! attribution that `docs/marmot-architecture/relay-observability.md` needs:
//!
//! - [`RelayDeliveryTelemetry`] records, per logical message seen on more than
//!   one relay, the local-time delta between the first copy and each later
//!   distinct-relay copy (cross-relay arrival spread), and per relay how often
//!   it delivered a copy first vs. later (first-deliverer rate).
//! - [`RelaySyncTelemetry`] records, per subscription, when each relay
//!   delivered its first event and its EOSE relative to subscribe time, whether
//!   every subscribed relay has reached EOSE (the initial-sync gate), and the
//!   first-event / EOSE latency histograms both in aggregate and per relay.
//!
//! Relays are identified inside this module only by an opaque [`RelayIndex`].
//! The endpoint-to-index mapping ([`RelayIndexRegistry`]) is held by the adapter
//! and stays device-local, so per-relay telemetry never puts a relay URL in a
//! snapshot. Resolving an index back to a relay is the export layer's job.
//!
//! Privacy: all timing uses a local monotonic clock, never Nostr `created_at`
//! (which is identical across copies of an event and publisher-controlled).
//! Snapshots expose only opaque relay indices, aggregate histogram buckets, and
//! counts.

use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;

use cgka_traits::TransportEndpoint;
use cgka_traits::TransportEndpointRejectionCategory;
use nostr::prelude::{RelayUrl, Url};
use serde::{Deserialize, Serialize};

use crate::{SubscriptionRefusal, SubscriptionRefusalDisposition, SubscriptionRouteKind};

/// Upper bounds, in milliseconds, of the duration histogram buckets shared by
/// spread and sync-timing measurements.
///
/// A delta is counted in the first bucket whose bound it does not exceed.
/// Deltas above the last bound fall in a dedicated overflow bucket.
///
/// Deliberately fine-grained: the collected data is only as precise as the
/// bucket edges, and we want high-resolution percentiles for both relay ranking
/// and quiescence tuning, with the densest resolution across the 10ms-2s
/// delivery-jitter range that matters most. Memory is a handful of `u64`
/// counters per histogram, so finer buckets are cheap.
const BUCKET_BOUNDS_MS: [u64; 24] = [
    1, 2, 5, 10, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 1500, 2000, 3000, 5000, 7500,
    10000, 15000, 20000, 30000,
];

/// Default retention window for the per-message first-sighting table.
///
/// A message first seen longer ago than this is pruned. If it was only ever
/// seen on one relay it is counted as single-source. The window should be
/// comfortably larger than the largest histogram bucket so that genuine laggard
/// copies are still corroborated rather than pruned.
const DEFAULT_TRACKING_WINDOW_MS: u64 = 60_000;

/// Opaque, device-local relay identifier, stable within a process.
///
/// Never a relay URL. The endpoint-to-index mapping lives in
/// [`RelayIndexRegistry`] and stays on the device, so per-relay telemetry can
/// exist without exporting relay URLs.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub struct RelayIndex(pub u32);

/// Device-local assignment of stable opaque indices to relay endpoints.
#[derive(Clone, Debug, Default)]
pub struct RelayIndexRegistry {
    indices: HashMap<Arc<TransportEndpoint>, RelayIndex>,
    endpoints: Vec<Arc<TransportEndpoint>>,
    next: u32,
}

impl RelayIndexRegistry {
    /// Stable index for `endpoint`, assigning a new one on first sighting.
    ///
    /// Valid relay URLs are keyed by their parsed URL identity so a verbatim
    /// signed route and the normalized endpoint emitted by nostr-sdk resolve to
    /// the same device-local relay. Invalid/non-relay endpoints stay byte-exact;
    /// this registry never rewrites authoritative routing state.
    pub fn index_for(&mut self, endpoint: &TransportEndpoint) -> RelayIndex {
        let key = relay_index_key(endpoint);
        if let Some(index) = self.indices.get(&key) {
            return *index;
        }
        let index = RelayIndex(self.next);
        self.next += 1;
        let key = Arc::new(key);
        self.endpoints.push(Arc::clone(&key));
        self.indices.insert(key, index);
        index
    }

    pub(crate) fn existing_index_for(&self, endpoint: &TransportEndpoint) -> Option<RelayIndex> {
        self.indices.get(&relay_index_key(endpoint)).copied()
    }

    /// Resolve an opaque index back to its relay endpoint, if one is assigned.
    ///
    /// Account-bound recovery borrows this mapping locally. Diagnostic export
    /// still requires [`RelayExportConsent`] at the adapter's export boundary.
    pub fn resolve(&self, index: RelayIndex) -> Option<&TransportEndpoint> {
        self.endpoints.get(index.0 as usize).map(Arc::as_ref)
    }

    /// Every assigned `(index, endpoint)` pair, ascending by index.
    pub fn resolutions(&self) -> Vec<(RelayIndex, TransportEndpoint)> {
        self.endpoints
            .iter()
            .enumerate()
            .map(|(index, endpoint)| (RelayIndex(index as u32), endpoint.as_ref().clone()))
            .collect()
    }
}

/// Device-local identity key shared by subscription attempts, EOSE callbacks,
/// delivery timing, and frozen replay coverage.
///
/// Serializing the inner [`Url`] discards [`RelayUrl`]'s presentation-only
/// `has_trailing_slash` flag while preserving real path distinctions such as
/// `/foo` versus `/foo/`, matching [`RelayUrl`]'s `Eq`/`Hash` identity.
pub(crate) fn relay_index_key(endpoint: &TransportEndpoint) -> TransportEndpoint {
    RelayUrl::parse(endpoint.as_str())
        .map(|relay_url| TransportEndpoint(Url::from(relay_url).to_string()))
        .unwrap_or_else(|_| endpoint.clone())
}

/// Capability that authorizes resolving opaque [`RelayIndex`] values back to
/// relay endpoints for the opt-in telemetry export boundary.
///
/// Relay identity is the sole identifier permitted to leave the device, and
/// only as the subject being measured (see
/// `docs/marmot-architecture/relay-observability.md`). Turning a device-local
/// index into a relay URL therefore requires one of these tokens, and a token
/// MUST be minted only where the user has explicitly opted in to export. There
/// is deliberately no other path from an index to a relay URL.
#[derive(Clone, Copy, Debug)]
pub struct RelayExportConsent {
    _seal: (),
}

impl RelayExportConsent {
    /// Affirm the relay-telemetry export opt-in.
    ///
    /// Call ONLY from the opt-in export boundary, after confirming the user has
    /// enabled export. Minting a consent token anywhere else violates the
    /// privacy contract in `relay-observability.md`.
    pub fn affirm() -> Self {
        Self { _seal: () }
    }
}

/// Resolved relay-identity labels for the export boundary.
///
/// Maps opaque device-local [`RelayIndex`] values to their relay endpoints.
/// Produced only behind [`RelayExportConsent`]; this is the one place a relay
/// URL is attached to telemetry, and only for first-party export.
#[derive(Clone, Debug, Default)]
pub struct RelayLabelResolution {
    labels: HashMap<RelayIndex, TransportEndpoint>,
}

impl RelayLabelResolution {
    /// Build a resolution from `(index, endpoint)` pairs.
    pub fn from_pairs(pairs: impl IntoIterator<Item = (RelayIndex, TransportEndpoint)>) -> Self {
        Self {
            labels: pairs.into_iter().collect(),
        }
    }

    /// Relay endpoint label for an index, if known.
    pub fn label_for(&self, index: RelayIndex) -> Option<&TransportEndpoint> {
        self.labels.get(&index)
    }

    /// Number of resolved relay labels.
    pub fn len(&self) -> usize {
        self.labels.len()
    }

    /// Whether no relay labels are resolved.
    pub fn is_empty(&self) -> bool {
        self.labels.is_empty()
    }
}

/// Internal fixed-bucket duration histogram in milliseconds.
#[derive(Clone, Debug, Default)]
struct DurationHistogram {
    buckets: [u64; BUCKET_BOUNDS_MS.len()],
    overflow: u64,
    sum_ms: u64,
}

impl DurationHistogram {
    fn record(&mut self, delta_ms: u64) {
        self.sum_ms = self.sum_ms.saturating_add(delta_ms);
        for (idx, bound) in BUCKET_BOUNDS_MS.iter().enumerate() {
            if delta_ms <= *bound {
                self.buckets[idx] += 1;
                return;
            }
        }
        self.overflow += 1;
    }

    fn snapshot(&self) -> DurationHistogramSnapshot {
        let buckets = BUCKET_BOUNDS_MS
            .iter()
            .zip(self.buckets.iter())
            .map(|(bound, count)| HistogramBucket {
                upper_bound_ms: *bound,
                count: *count,
            })
            .collect();
        DurationHistogramSnapshot {
            buckets,
            overflow_count: self.overflow,
            sum_ms: self.sum_ms,
        }
    }
}

/// Sum a set of histograms into one aggregate snapshot.
fn aggregate_histograms<'a>(
    histograms: impl Iterator<Item = &'a DurationHistogram>,
) -> DurationHistogramSnapshot {
    let mut buckets = [0u64; BUCKET_BOUNDS_MS.len()];
    let mut overflow = 0;
    let mut sum_ms = 0u64;
    for histogram in histograms {
        for (idx, count) in histogram.buckets.iter().enumerate() {
            buckets[idx] += count;
        }
        overflow += histogram.overflow;
        sum_ms = sum_ms.saturating_add(histogram.sum_ms);
    }
    DurationHistogramSnapshot {
        buckets: BUCKET_BOUNDS_MS
            .iter()
            .zip(buckets.iter())
            .map(|(bound, count)| HistogramBucket {
                upper_bound_ms: *bound,
                count: *count,
            })
            .collect(),
        overflow_count: overflow,
        sum_ms,
    }
}

/// One histogram bucket of a duration distribution.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistogramBucket {
    /// Inclusive upper bound of the bucket, in milliseconds.
    pub upper_bound_ms: u64,
    /// Number of samples whose duration fell in this bucket.
    pub count: u64,
}

/// Aggregate duration histogram snapshot.
///
/// Contains only counts, a duration sum, and millisecond bucket bounds: no
/// message ids, relay endpoints, subscription ids, or payload-derived values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurationHistogramSnapshot {
    /// Histogram by ascending upper bound.
    pub buckets: Vec<HistogramBucket>,
    /// Samples whose duration exceeded the largest bucket bound.
    pub overflow_count: u64,
    /// Saturating sum of all observed durations, in milliseconds.
    #[serde(default)]
    pub sum_ms: u64,
}

impl DurationHistogramSnapshot {
    /// Total number of samples across all buckets and the overflow.
    pub fn sample_count(&self) -> u64 {
        self.buckets.iter().map(|bucket| bucket.count).sum::<u64>() + self.overflow_count
    }

    /// Approximate `percentile` (0.0..=1.0), returned as the upper bound of the
    /// bucket the percentile falls in. Returns `None` when there are no samples,
    /// and `None` for the overflow region (the value is only known to exceed the
    /// largest bound), so callers treat an overflow-dominated distribution as
    /// "wider than the histogram measures."
    ///
    /// This is the primary input to a quiescence value: take a high percentile
    /// and add margin.
    pub fn approx_percentile_ms(&self, percentile: f64) -> Option<u64> {
        let total = self.sample_count();
        if total == 0 {
            return None;
        }
        let target = ((percentile.clamp(0.0, 1.0) * total as f64).ceil() as u64).max(1);
        let mut cumulative = 0;
        for bucket in &self.buckets {
            cumulative += bucket.count;
            if cumulative >= target {
                return Some(bucket.upper_bound_ms);
            }
        }
        // Remaining samples are in the overflow region: wider than measured.
        None
    }
}

/// First local-time sighting of a logical message and the relays that have
/// delivered it so far.
#[derive(Clone, Debug)]
struct FirstSighting {
    first_seen_ms: u64,
    relays: HashSet<RelayIndex>,
}

/// Per-relay delivery tallies for the first-deliverer rate.
#[derive(Clone, Debug, Default)]
struct DeliveryTally {
    delivered_first: u64,
    delivered_later: u64,
}

/// Local, aggregate cross-relay arrival-spread recorder.
///
/// Diagnostic only. Like [`crate::NostrAdapterMetrics`], it must never feed
/// convergence or branch selection.
#[derive(Clone, Debug)]
pub struct RelayDeliveryTelemetry {
    tracking_window_ms: u64,
    pending: HashMap<[u8; 32], FirstSighting>,
    spread: DurationHistogram,
    per_relay: HashMap<RelayIndex, DeliveryTally>,
    observed: u64,
    corroborated: u64,
    single_source: u64,
}

impl Default for RelayDeliveryTelemetry {
    fn default() -> Self {
        Self::with_window(DEFAULT_TRACKING_WINDOW_MS)
    }
}

impl RelayDeliveryTelemetry {
    pub fn with_window(tracking_window_ms: u64) -> Self {
        Self {
            tracking_window_ms,
            pending: HashMap::new(),
            spread: DurationHistogram::default(),
            per_relay: HashMap::new(),
            observed: 0,
            corroborated: 0,
            single_source: 0,
        }
    }

    /// Record one local-time sighting of `message_id` from `relay`.
    ///
    /// `now_ms` is a local monotonic timestamp in milliseconds. The same relay
    /// re-delivering a message is ignored; only the first sighting from each
    /// distinct relay contributes a spread sample. Pruning of the tracking
    /// window happens here so the table stays bounded without a timer.
    pub fn record_sighting(&mut self, message_id: &[u8; 32], relay: RelayIndex, now_ms: u64) {
        self.prune(now_ms);

        match self.pending.get_mut(message_id) {
            None => {
                self.observed += 1;
                self.per_relay.entry(relay).or_default().delivered_first += 1;
                let mut relays = HashSet::new();
                relays.insert(relay);
                self.pending.insert(
                    *message_id,
                    FirstSighting {
                        first_seen_ms: now_ms,
                        relays,
                    },
                );
            }
            Some(sighting) => {
                if sighting.relays.insert(relay) {
                    // First time this distinct relay corroborates the message.
                    if sighting.relays.len() == 2 {
                        self.corroborated += 1;
                    }
                    self.per_relay.entry(relay).or_default().delivered_later += 1;
                    let delta = now_ms.saturating_sub(sighting.first_seen_ms);
                    self.spread.record(delta);
                }
            }
        }
    }

    /// Drop first-sighting entries older than the tracking window, counting any
    /// that never reached a second relay as single-source.
    fn prune(&mut self, now_ms: u64) {
        let window = self.tracking_window_ms;
        let mut newly_single = 0;
        self.pending.retain(|_, sighting| {
            let expired = now_ms.saturating_sub(sighting.first_seen_ms) > window;
            if expired && sighting.relays.len() == 1 {
                newly_single += 1;
            }
            !expired
        });
        self.single_source += newly_single;
    }

    /// Aggregate, privacy-safe snapshot for diagnostics and quiescence tuning.
    pub fn snapshot(&self) -> RelayDeliverySpread {
        let mut per_relay: Vec<RelayDeliveryStats> = self
            .per_relay
            .iter()
            .map(|(relay, tally)| RelayDeliveryStats {
                relay_index: relay.0,
                delivered_first: tally.delivered_first,
                delivered_later: tally.delivered_later,
            })
            .collect();
        per_relay.sort_by_key(|stats| stats.relay_index);
        RelayDeliverySpread {
            observed: self.observed,
            corroborated: self.corroborated,
            single_source: self.single_source,
            spread: self.spread.snapshot(),
            per_relay,
        }
    }
}

/// Per-relay delivery attribution for one relay.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDeliveryStats {
    /// Opaque device-local relay index.
    pub relay_index: u32,
    /// Times this relay was the first to surface a message.
    pub delivered_first: u64,
    /// Times this relay corroborated a message another relay surfaced first.
    pub delivered_later: u64,
}

impl RelayDeliveryStats {
    /// Fraction of this relay's copies that arrived first, in `0.0..=1.0`.
    /// `None` when the relay has delivered nothing.
    pub fn first_deliverer_rate(&self) -> Option<f64> {
        let total = self.delivered_first + self.delivered_later;
        (total > 0).then(|| self.delivered_first as f64 / total as f64)
    }
}

/// Aggregate cross-relay arrival-spread snapshot.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RelayDeliverySpread {
    /// Distinct logical messages observed within the tracking window.
    pub observed: u64,
    /// Messages corroborated by at least a second distinct relay.
    pub corroborated: u64,
    /// Messages pruned having been seen on exactly one relay.
    pub single_source: u64,
    /// Histogram of first-to-later-relay spread, in local-time milliseconds.
    pub spread: DurationHistogramSnapshot,
    /// Per-relay first-deliverer attribution, ascending by index.
    pub per_relay: Vec<RelayDeliveryStats>,
}

/// Per-relay subscription progress relative to subscribe time.
#[derive(Clone, Debug)]
struct RelayProgress {
    started_ms: u64,
    first_event_seen: bool,
    eose_seen: bool,
}

/// Progress of one subscription across the relays it was issued to.
#[derive(Clone, Debug, Default)]
struct SubscriptionProgress {
    relays: HashMap<RelayIndex, RelayProgress>,
}

/// Subscription progress and aggregate samples buffered for one in-flight
/// subscription batch. Keeping this separate from committed telemetry lets a
/// failed batch roll back without erasing live-ID progress or unrelated relay
/// callbacks that arrived concurrently.
#[derive(Clone, Debug, Default)]
struct StagedSubscriptionProgress {
    subscriptions: HashMap<String, SubscriptionProgress>,
    first_event: Vec<(String, RelayIndex, u64)>,
    eose: Vec<(String, RelayIndex, u64)>,
    rollback_first_event: HashMap<(String, RelayIndex), u64>,
    rollback_eose: HashMap<(String, RelayIndex), u64>,
}

/// Local recorder for subscription sync timing and the initial-sync gate.
///
/// Diagnostic only; must never feed convergence or branch selection.
#[derive(Clone, Debug, Default)]
pub struct RelaySyncTelemetry {
    subscriptions: HashMap<String, SubscriptionProgress>,
    first_event: HashMap<RelayIndex, DurationHistogram>,
    eose: HashMap<RelayIndex, DurationHistogram>,
    staged: StagedSubscriptionProgress,
    refusals: HashMap<RefusalKey, u64>,
}

type RefusalKey = (
    RelayIndex,
    SubscriptionRouteKind,
    Option<TransportEndpointRejectionCategory>,
    SubscriptionRefusalDisposition,
);

impl RelaySyncTelemetry {
    /// Record that `subscription_id` was (re)issued to `relays` at `now_ms`.
    ///
    /// Resets per-relay progress so a resubscribe is measured from its new
    /// start. Relays dropped from the subscription stop being tracked.
    pub fn record_subscription_start(
        &mut self,
        subscription_id: &str,
        relays: &[RelayIndex],
        now_ms: u64,
    ) {
        self.subscriptions.insert(
            subscription_id.to_string(),
            subscription_progress(relays, now_ms),
        );
    }

    /// Begin one serialized subscription batch whose callbacks must be visible
    /// immediately but whose progress is not committed until every REQ succeeds.
    pub fn begin_staged_subscription_starts(&mut self) {
        debug_assert!(self.staged.subscriptions.is_empty());
        debug_assert!(self.staged.first_event.is_empty());
        debug_assert!(self.staged.eose.is_empty());
        debug_assert!(self.staged.rollback_first_event.is_empty());
        debug_assert!(self.staged.rollback_eose.is_empty());
        self.staged = StagedSubscriptionProgress::default();
    }

    /// Register one subscription attempt in the current staged batch.
    pub fn stage_subscription_start(
        &mut self,
        subscription_id: &str,
        relays: &[RelayIndex],
        now_ms: u64,
    ) {
        self.staged.subscriptions.insert(
            subscription_id.to_string(),
            subscription_progress(relays, now_ms),
        );
    }

    /// Atomically promote staged progress and its aggregate samples after the
    /// relay subscription batch succeeds.
    pub fn commit_staged_subscription_starts(&mut self) {
        self.settle_staged_subscription_starts(|_| true);
    }

    /// Discard progress from a failed subscription batch. Callbacks for an ID
    /// that was both staged and already committed are applied to the retained
    /// committed progress, because they may have come from its still-live REQ.
    pub fn rollback_staged_subscription_starts(&mut self) {
        self.settle_staged_subscription_starts(|_| false);
    }

    /// Commit the staged progress of the ids `committed` accepts, as
    /// [`Self::commit_staged_subscription_starts`] does, and roll back every
    /// other staged id, as [`Self::rollback_staged_subscription_starts`] does.
    pub fn settle_staged_subscription_starts(&mut self, committed: impl Fn(&str) -> bool) {
        let staged = std::mem::take(&mut self.staged);
        self.subscriptions.extend(
            staged
                .subscriptions
                .into_iter()
                .filter(|(subscription_id, _)| committed(subscription_id)),
        );
        for (samples, histograms) in [
            (staged.first_event, &mut self.first_event),
            (staged.eose, &mut self.eose),
        ] {
            for (subscription_id, relay, elapsed_ms) in samples {
                if committed(&subscription_id) {
                    histograms.entry(relay).or_default().record(elapsed_ms);
                }
            }
        }
        for ((subscription_id, relay), now_ms) in staged.rollback_first_event {
            if !committed(&subscription_id) {
                self.record_first_event(&subscription_id, relay, now_ms);
            }
        }
        for ((subscription_id, relay), now_ms) in staged.rollback_eose {
            if !committed(&subscription_id) {
                self.record_eose(&subscription_id, relay, now_ms);
            }
        }
    }

    /// Record the first event from `relay` for `subscription_id`. Later events
    /// and unknown subscription/relay pairs are ignored.
    pub fn record_first_event(&mut self, subscription_id: &str, relay: RelayIndex, now_ms: u64) {
        if self.staged.subscriptions.contains_key(subscription_id) {
            if callback_pending(&self.subscriptions, subscription_id, relay, |progress| {
                progress.first_event_seen
            }) {
                self.staged
                    .rollback_first_event
                    .entry((subscription_id.to_string(), relay))
                    .or_insert(now_ms);
            }
            if let Some(elapsed_ms) = mark_first_event(
                &mut self.staged.subscriptions,
                subscription_id,
                relay,
                now_ms,
            ) {
                self.staged
                    .first_event
                    .push((subscription_id.to_string(), relay, elapsed_ms));
            }
            return;
        }
        if let Some(elapsed_ms) =
            mark_first_event(&mut self.subscriptions, subscription_id, relay, now_ms)
        {
            self.first_event
                .entry(relay)
                .or_default()
                .record(elapsed_ms);
        }
    }

    /// Record EOSE from `relay` for `subscription_id`. Repeat EOSE and unknown
    /// subscription/relay pairs are ignored.
    pub fn record_eose(&mut self, subscription_id: &str, relay: RelayIndex, now_ms: u64) {
        if self.staged.subscriptions.contains_key(subscription_id) {
            if callback_pending(&self.subscriptions, subscription_id, relay, |progress| {
                progress.eose_seen
            }) {
                self.staged
                    .rollback_eose
                    .entry((subscription_id.to_string(), relay))
                    .or_insert(now_ms);
            }
            if let Some(elapsed_ms) = mark_eose(
                &mut self.staged.subscriptions,
                subscription_id,
                relay,
                now_ms,
            ) {
                self.staged
                    .eose
                    .push((subscription_id.to_string(), relay, elapsed_ms));
            }
            return;
        }
        if let Some(elapsed_ms) = mark_eose(&mut self.subscriptions, subscription_id, relay, now_ms)
        {
            self.eose.entry(relay).or_default().record(elapsed_ms);
        }
    }

    /// Count one relay refusal of a live subscription. Cumulative, like the
    /// latency histograms, and bounded by relays times the closed route,
    /// category and disposition vocabularies.
    pub fn record_refusal(
        &mut self,
        relay: RelayIndex,
        route_kind: SubscriptionRouteKind,
        refusal: SubscriptionRefusal,
    ) {
        let count = self
            .refusals
            .entry((relay, route_kind, refusal.category, refusal.disposition))
            .or_default();
        *count = count.saturating_add(1);
    }

    /// Forget the progress entry for `subscription_id`.
    ///
    /// Called when the subscription is unsubscribed, replaced by a rotation
    /// (which mints a new id), or its account deactivates, so the map tracks
    /// only live subscriptions instead of growing with historical churn. The
    /// per-relay first-event/EOSE histograms are aggregates bounded by the
    /// relay count and are intentionally retained.
    pub fn forget_subscription(&mut self, subscription_id: &str) {
        self.subscriptions.remove(subscription_id);
        self.staged.subscriptions.remove(subscription_id);
    }

    fn progress(&self, subscription_id: &str) -> Option<&SubscriptionProgress> {
        self.subscriptions
            .get(subscription_id)
            .or_else(|| self.staged.subscriptions.get(subscription_id))
    }

    /// Whether every relay of `subscription_id` has reached EOSE.
    ///
    /// Returns `None` for an unknown subscription, `Some(false)` while any
    /// relay is still draining, `Some(true)` once all have completed. This is
    /// the initial-sync gate signal.
    pub fn subscription_synced(&self, subscription_id: &str) -> Option<bool> {
        self.progress(subscription_id).map(subscription_is_synced)
    }

    pub(crate) fn subscription_endpoint_eose(
        &self,
        subscription_id: &str,
        relay: RelayIndex,
    ) -> Option<bool> {
        self.progress(subscription_id)
            .and_then(|subscription| subscription.relays.get(&relay))
            .map(|progress| progress.eose_seen)
    }

    /// Aggregate, privacy-safe snapshot of subscription sync timing.
    pub fn snapshot(&self) -> RelaySyncSnapshot {
        let mut tracked = self.subscriptions.len();
        let mut synced = self
            .subscriptions
            .values()
            .filter(|sub| subscription_is_synced(sub))
            .count();
        for (id, progress) in &self.staged.subscriptions {
            if !self.subscriptions.contains_key(id) {
                tracked += 1;
                synced += usize::from(subscription_is_synced(progress));
            }
        }

        let mut first_event = self.first_event.clone();
        for (_, relay, elapsed_ms) in &self.staged.first_event {
            first_event.entry(*relay).or_default().record(*elapsed_ms);
        }
        let mut eose = self.eose.clone();
        for (_, relay, elapsed_ms) in &self.staged.eose {
            eose.entry(*relay).or_default().record(*elapsed_ms);
        }
        let mut relays: Vec<RelayIndex> = first_event.keys().chain(eose.keys()).copied().collect();
        relays.sort_unstable();
        relays.dedup();
        let per_relay = relays
            .into_iter()
            .map(|relay| RelayLatencyStats {
                relay_index: relay.0,
                first_event: first_event
                    .get(&relay)
                    .map(DurationHistogram::snapshot)
                    .unwrap_or_default(),
                eose: eose
                    .get(&relay)
                    .map(DurationHistogram::snapshot)
                    .unwrap_or_default(),
            })
            .collect();

        let mut refusals: Vec<RelayRefusalStats> = self
            .refusals
            .iter()
            .map(
                |(&(relay, route_kind, category, disposition), &count)| RelayRefusalStats {
                    relay_index: relay.0,
                    route_kind,
                    category,
                    disposition,
                    count,
                },
            )
            .collect();
        refusals.sort_unstable_by_key(|stats| {
            (
                stats.relay_index,
                stats.route_kind,
                stats
                    .category
                    .map(TransportEndpointRejectionCategory::as_str),
                stats.disposition,
            )
        });

        RelaySyncSnapshot {
            tracked_subscriptions: tracked as u64,
            synced_subscriptions: synced as u64,
            first_event: aggregate_histograms(first_event.values()),
            eose: aggregate_histograms(eose.values()),
            per_relay,
            refusals,
        }
    }
}

fn subscription_progress(relays: &[RelayIndex], now_ms: u64) -> SubscriptionProgress {
    SubscriptionProgress {
        relays: relays
            .iter()
            .map(|relay| {
                (
                    *relay,
                    RelayProgress {
                        started_ms: now_ms,
                        first_event_seen: false,
                        eose_seen: false,
                    },
                )
            })
            .collect(),
    }
}

fn mark_first_event(
    subscriptions: &mut HashMap<String, SubscriptionProgress>,
    subscription_id: &str,
    relay: RelayIndex,
    now_ms: u64,
) -> Option<u64> {
    let progress = subscriptions
        .get_mut(subscription_id)?
        .relays
        .get_mut(&relay)?;
    if progress.first_event_seen {
        return None;
    }
    progress.first_event_seen = true;
    Some(now_ms.saturating_sub(progress.started_ms))
}

fn mark_eose(
    subscriptions: &mut HashMap<String, SubscriptionProgress>,
    subscription_id: &str,
    relay: RelayIndex,
    now_ms: u64,
) -> Option<u64> {
    let progress = subscriptions
        .get_mut(subscription_id)?
        .relays
        .get_mut(&relay)?;
    if progress.eose_seen {
        return None;
    }
    progress.eose_seen = true;
    Some(now_ms.saturating_sub(progress.started_ms))
}

fn callback_pending(
    subscriptions: &HashMap<String, SubscriptionProgress>,
    subscription_id: &str,
    relay: RelayIndex,
    seen: impl FnOnce(&RelayProgress) -> bool,
) -> bool {
    subscriptions
        .get(subscription_id)
        .and_then(|subscription| subscription.relays.get(&relay))
        .is_some_and(|progress| !seen(progress))
}

fn subscription_is_synced(sub: &SubscriptionProgress) -> bool {
    !sub.relays.is_empty() && sub.relays.values().all(|relay| relay.eose_seen)
}

/// Per-relay first-event and EOSE latency for one relay.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLatencyStats {
    /// Opaque device-local relay index.
    pub relay_index: u32,
    /// First-event latency from subscribe time, in local-time milliseconds.
    pub first_event: DurationHistogramSnapshot,
    /// EOSE latency from subscribe time, in local-time milliseconds.
    pub eose: DurationHistogramSnapshot,
}

/// Aggregate subscription sync-timing snapshot.
///
/// Counts, opaque relay indices, and millisecond histograms only: no
/// subscription ids or relay endpoints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaySyncSnapshot {
    /// Subscriptions currently tracked.
    pub tracked_subscriptions: u64,
    /// Tracked subscriptions whose every relay has reached EOSE.
    pub synced_subscriptions: u64,
    /// Aggregate first-event latency across all relays.
    pub first_event: DurationHistogramSnapshot,
    /// Aggregate EOSE latency across all relays.
    pub eose: DurationHistogramSnapshot,
    /// Per-relay first-event / EOSE latency, ascending by index.
    pub per_relay: Vec<RelayLatencyStats>,
    /// Cumulative relay refusals (`CLOSED`) of live subscriptions, ascending
    /// by index. Absent from older serialized snapshots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refusals: Vec<RelayRefusalStats>,
}

/// How often one relay refused one kind of live subscription for one reason.
///
/// Opaque relay index and closed vocabularies only: no subscription ids,
/// relay endpoints or reason text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRefusalStats {
    /// Opaque device-local relay index.
    pub relay_index: u32,
    pub route_kind: SubscriptionRouteKind,
    /// The reason's machine-readable prefix; `None` when it had none or an
    /// unknown one.
    pub category: Option<TransportEndpointRejectionCategory>,
    pub disposition: SubscriptionRefusalDisposition,
    pub count: u64,
}

/// One relay-attributed history recovery failure event recorded against a
/// relay's opaque [`RelayIndex`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayRecoveryFailure {
    /// Whether this failure entered or stepped up persistent relay cooldown.
    pub cooldown_escalated: bool,
    /// Whether this failure transitioned a `(route, relay)` unit into `Broken`.
    pub unit_broken: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct RecoveryTally {
    failures: u64,
    cooldown_escalations: u64,
    unit_breaks: u64,
}

/// Local, aggregate per-relay history recovery failure recorder.
///
/// Keyed by opaque [`RelayIndex`] so device-local snapshots never carry relay
/// URLs. Diagnostic only; must never feed convergence or scheduling decisions.
#[derive(Clone, Debug, Default)]
pub struct RelayRecoveryTelemetry {
    per_relay: HashMap<RelayIndex, RecoveryTally>,
}

impl RelayRecoveryTelemetry {
    /// Record one required-relay history recovery failure and any cooldown
    /// escalation or unit break that settled with it.
    pub fn record_failure(&mut self, relay: RelayIndex, failure: RelayRecoveryFailure) {
        let tally = self.per_relay.entry(relay).or_default();
        tally.failures = tally.failures.saturating_add(1);
        if failure.cooldown_escalated {
            tally.cooldown_escalations = tally.cooldown_escalations.saturating_add(1);
        }
        if failure.unit_broken {
            tally.unit_breaks = tally.unit_breaks.saturating_add(1);
        }
    }

    /// Aggregate, privacy-safe snapshot ascending by opaque relay index.
    pub fn snapshot(&self) -> Vec<RelayRecoveryStats> {
        let mut per_relay: Vec<RelayRecoveryStats> = self
            .per_relay
            .iter()
            .map(|(relay, tally)| RelayRecoveryStats {
                relay_index: relay.0,
                failures: tally.failures,
                cooldown_escalations: tally.cooldown_escalations,
                unit_breaks: tally.unit_breaks,
            })
            .collect();
        per_relay.sort_unstable_by_key(|stats| stats.relay_index);
        per_relay
    }
}

/// Per-relay history recovery failure and escalation counts for one relay.
///
/// Opaque device-local relay index and aggregate counts only: no relay URLs,
/// account ids, group ids, or route ids.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRecoveryStats {
    /// Opaque device-local relay index.
    pub relay_index: u32,
    /// Required-relay history recovery quanta that failed on this relay.
    pub failures: u64,
    /// Transitions where this relay entered or stepped up persistent recovery
    /// cooldown.
    pub cooldown_escalations: u64,
    /// Transitions where a `(route, relay)` recovery unit broke.
    pub unit_breaks: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    const A: RelayIndex = RelayIndex(0);
    const B: RelayIndex = RelayIndex(1);
    const C: RelayIndex = RelayIndex(2);

    #[test]
    fn registry_assigns_stable_indices() {
        let mut registry = RelayIndexRegistry::default();
        let a = TransportEndpoint("wss://a".into());
        let b = TransportEndpoint("wss://b".into());
        let first = registry.index_for(&a);
        assert_eq!(registry.index_for(&b), RelayIndex(1));
        assert_eq!(registry.index_for(&a), first, "stable across calls");
    }

    // Freeze the v5 contract's endpoint inputs against the real owner parser.
    // The test adds no emission path, reference export or dependency.
    #[test]
    fn audit_v5_endpoint_vectors_match_owner_normalization() {
        let vectors: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../marmot-forensics/tests/fixtures/v5/endpoints.json"
        ))
        .unwrap();
        for vector in vectors {
            let raw = vector["raw"].as_str().unwrap();
            // Unlike the general registry fallback, audit references require a valid URL.
            assert!(RelayUrl::parse(raw).is_ok());
            assert_eq!(
                relay_index_key(&TransportEndpoint(raw.into())).as_str(),
                vector["normalized"].as_str().unwrap()
            );
        }
    }

    #[test]
    fn registry_folds_verbatim_and_normalized_relay_spellings() {
        let mut registry = RelayIndexRegistry::default();
        let verbatim = TransportEndpoint("wss://Relay.Example:443".into());
        let normalized = TransportEndpoint(
            RelayUrl::parse(verbatim.as_str())
                .expect("relay URL parses")
                .to_string(),
        );
        let canonical = TransportEndpoint(
            Url::from(RelayUrl::parse(verbatim.as_str()).expect("relay URL parses")).to_string(),
        );
        assert_ne!(verbatim, normalized);

        let index = registry.index_for(&verbatim);
        assert_eq!(registry.index_for(&normalized), index);
        assert_eq!(registry.resolutions(), vec![(index, canonical)]);
    }

    #[test]
    fn registry_folds_origin_slashes_but_preserves_path_slashes() {
        let mut registry = RelayIndexRegistry::default();
        let origin = TransportEndpoint("wss://relay.example.com".into());
        let origin_slash = TransportEndpoint("wss://relay.example.com/".into());
        let path = TransportEndpoint("wss://relay.example.com/foo".into());
        let path_slash = TransportEndpoint("wss://relay.example.com/foo/".into());

        let origin_index = registry.index_for(&origin);
        assert_eq!(registry.index_for(&origin_slash), origin_index);
        assert_ne!(registry.index_for(&path), registry.index_for(&path_slash));
    }

    #[test]
    fn registry_resolves_indices_back_to_endpoints() {
        let mut registry = RelayIndexRegistry::default();
        let a = TransportEndpoint("wss://a".into());
        let b = TransportEndpoint("wss://b".into());
        let ia = registry.index_for(&a);
        let ib = registry.index_for(&b);
        let canonical_a = relay_index_key(&a);
        let canonical_b = relay_index_key(&b);

        assert_eq!(registry.resolve(ia), Some(&canonical_a));
        assert_eq!(registry.resolve(ib), Some(&canonical_b));
        assert_eq!(registry.resolve(RelayIndex(99)), None);
        assert_eq!(
            registry.resolutions(),
            vec![(ia, canonical_a), (ib, canonical_b)]
        );
    }

    #[test]
    fn single_relay_sighting_records_no_spread() {
        let mut telem = RelayDeliveryTelemetry::default();
        telem.record_sighting(&msg(1), A, 0);

        let snap = telem.snapshot();
        assert_eq!(snap.observed, 1);
        assert_eq!(snap.corroborated, 0);
        assert_eq!(snap.spread.sample_count(), 0);
        // The first (and only) deliverer is relay A.
        assert_eq!(snap.per_relay.len(), 1);
        assert_eq!(snap.per_relay[0].relay_index, 0);
        assert_eq!(snap.per_relay[0].delivered_first, 1);
        assert_eq!(snap.per_relay[0].first_deliverer_rate(), Some(1.0));
    }

    #[test]
    fn second_distinct_relay_records_spread_in_local_time() {
        let mut telem = RelayDeliveryTelemetry::default();
        telem.record_sighting(&msg(1), A, 100);
        // Same message, later, from a different relay: 40ms spread.
        telem.record_sighting(&msg(1), B, 140);

        let snap = telem.snapshot();
        assert_eq!(snap.observed, 1);
        assert_eq!(snap.corroborated, 1);
        assert_eq!(snap.spread.sample_count(), 1);
        let bucket = snap
            .spread
            .buckets
            .iter()
            .find(|b| b.upper_bound_ms == 50)
            .expect("50ms bucket");
        assert_eq!(bucket.count, 1);
        // A delivered first, B delivered later.
        let a = &snap.per_relay[0];
        let b = &snap.per_relay[1];
        assert_eq!((a.delivered_first, a.delivered_later), (1, 0));
        assert_eq!((b.delivered_first, b.delivered_later), (0, 1));
        assert_eq!(b.first_deliverer_rate(), Some(0.0));
    }

    #[test]
    fn same_relay_redelivery_is_ignored() {
        let mut telem = RelayDeliveryTelemetry::default();
        telem.record_sighting(&msg(1), A, 0);
        telem.record_sighting(&msg(1), A, 500);

        let snap = telem.snapshot();
        assert_eq!(snap.corroborated, 0);
        assert_eq!(snap.spread.sample_count(), 0);
        assert_eq!(snap.per_relay[0].delivered_later, 0);
    }

    #[test]
    fn third_relay_adds_a_second_sample_but_not_a_second_corroboration() {
        let mut telem = RelayDeliveryTelemetry::default();
        telem.record_sighting(&msg(1), A, 0);
        telem.record_sighting(&msg(1), B, 20);
        telem.record_sighting(&msg(1), C, 300);

        let snap = telem.snapshot();
        assert_eq!(snap.corroborated, 1);
        assert_eq!(snap.spread.sample_count(), 2);
        assert_eq!(snap.spread.sum_ms, 320);
    }

    #[test]
    fn first_deliverer_rate_reflects_mixed_races() {
        let mut telem = RelayDeliveryTelemetry::default();
        // msg 1: A first, B later. msg 2: B first, A later.
        telem.record_sighting(&msg(1), A, 0);
        telem.record_sighting(&msg(1), B, 10);
        telem.record_sighting(&msg(2), B, 0);
        telem.record_sighting(&msg(2), A, 10);

        let snap = telem.snapshot();
        assert_eq!(snap.per_relay[0].first_deliverer_rate(), Some(0.5));
        assert_eq!(snap.per_relay[1].first_deliverer_rate(), Some(0.5));
    }

    #[test]
    fn expired_single_source_message_is_counted_on_prune() {
        let mut telem = RelayDeliveryTelemetry::with_window(1_000);
        telem.record_sighting(&msg(1), A, 0);
        telem.record_sighting(&msg(2), A, 2_000);

        let snap = telem.snapshot();
        assert_eq!(snap.single_source, 1);
    }

    #[test]
    fn percentile_reads_the_bucket_the_target_falls_in() {
        let mut telem = RelayDeliveryTelemetry::default();
        for byte in 0..9u8 {
            telem.record_sighting(&msg(byte), A, 0);
            telem.record_sighting(&msg(byte), B, 5);
        }
        telem.record_sighting(&msg(200), A, 0);
        telem.record_sighting(&msg(200), B, 2_000);

        let snap = telem.snapshot();
        assert_eq!(snap.spread.sample_count(), 10);
        // p50 sits among the fast 5ms samples; p100 reaches the 2000ms laggard.
        assert_eq!(snap.spread.approx_percentile_ms(0.5), Some(5));
        assert_eq!(snap.spread.approx_percentile_ms(0.95), Some(2000));
        assert_eq!(snap.spread.approx_percentile_ms(1.0), Some(2000));
    }

    #[test]
    fn percentile_is_none_without_samples() {
        let telem = RelayDeliveryTelemetry::default();
        assert_eq!(telem.snapshot().spread.approx_percentile_ms(0.99), None);
    }

    #[test]
    fn spread_beyond_largest_bucket_counts_as_overflow() {
        let mut telem = RelayDeliveryTelemetry::default();
        telem.record_sighting(&msg(1), A, 0);
        telem.record_sighting(&msg(1), B, 40_000);

        let snap = telem.snapshot();
        assert_eq!(snap.spread.overflow_count, 1);
        assert_eq!(snap.spread.sample_count(), 1);
        assert_eq!(snap.spread.sum_ms, 40_000);
        assert_eq!(snap.spread.approx_percentile_ms(1.0), None);
    }

    #[test]
    fn unknown_subscription_has_no_sync_state() {
        let telem = RelaySyncTelemetry::default();
        assert_eq!(telem.subscription_synced("sub"), None);
    }

    #[test]
    fn subscription_is_synced_only_when_all_relays_eose() {
        let mut telem = RelaySyncTelemetry::default();
        telem.record_subscription_start("sub", &[A, B], 0);
        assert_eq!(telem.subscription_synced("sub"), Some(false));

        telem.record_eose("sub", A, 30);
        assert_eq!(telem.subscription_synced("sub"), Some(false));

        telem.record_eose("sub", B, 70);
        assert_eq!(telem.subscription_synced("sub"), Some(true));

        let snap = telem.snapshot();
        assert_eq!(snap.tracked_subscriptions, 1);
        assert_eq!(snap.synced_subscriptions, 1);
        assert_eq!(snap.eose.sample_count(), 2);
        assert_eq!(snap.eose.sum_ms, 100);
        // Per-relay EOSE latency is attributed to both relays.
        assert_eq!(snap.per_relay.len(), 2);
        assert_eq!(snap.per_relay[0].eose.sample_count(), 1);
        assert_eq!(snap.per_relay[1].eose.sample_count(), 1);
        assert_eq!(snap.per_relay[0].eose.sum_ms, 30);
        assert_eq!(snap.per_relay[1].eose.sum_ms, 70);
    }

    #[test]
    fn first_event_latency_recorded_once_per_relay() {
        let mut telem = RelaySyncTelemetry::default();
        telem.record_subscription_start("sub", &[A], 100);
        telem.record_first_event("sub", A, 140);
        telem.record_first_event("sub", A, 900);

        let snap = telem.snapshot();
        assert_eq!(snap.first_event.sample_count(), 1);
        assert_eq!(snap.first_event.sum_ms, 40);
        assert_eq!(snap.per_relay[0].relay_index, 0);
        assert_eq!(snap.per_relay[0].first_event.sample_count(), 1);
        assert_eq!(snap.per_relay[0].first_event.sum_ms, 40);
        let bucket = snap
            .first_event
            .buckets
            .iter()
            .find(|b| b.upper_bound_ms == 50)
            .expect("50ms bucket");
        assert_eq!(bucket.count, 1);
    }

    #[test]
    fn events_for_untracked_subscription_are_ignored() {
        let mut telem = RelaySyncTelemetry::default();
        telem.record_first_event("ghost", A, 10);
        telem.record_eose("ghost", A, 20);

        let snap = telem.snapshot();
        assert_eq!(snap.tracked_subscriptions, 0);
        assert_eq!(snap.first_event.sample_count(), 0);
        assert_eq!(snap.eose.sample_count(), 0);
        assert!(snap.per_relay.is_empty());
    }

    #[test]
    fn resubscribe_resets_relay_progress() {
        let mut telem = RelaySyncTelemetry::default();
        telem.record_subscription_start("sub", &[A], 0);
        telem.record_eose("sub", A, 10);
        assert_eq!(telem.subscription_synced("sub"), Some(true));

        // Reissued: the prior EOSE no longer counts.
        telem.record_subscription_start("sub", &[A], 100);
        assert_eq!(telem.subscription_synced("sub"), Some(false));
    }

    #[test]
    fn committed_staged_reissue_keeps_synchronous_callback_progress() {
        let mut telem = RelaySyncTelemetry::default();
        telem.record_subscription_start("sub", &[A], 0);
        telem.record_eose("sub", A, 10);

        telem.begin_staged_subscription_starts();
        telem.stage_subscription_start("sub", &[A], 100);
        telem.record_first_event("sub", A, 115);
        telem.record_eose("sub", A, 125);
        telem.commit_staged_subscription_starts();

        assert_eq!(telem.subscription_synced("sub"), Some(true));
        let snapshot = telem.snapshot();
        assert_eq!(snapshot.tracked_subscriptions, 1);
        assert_eq!(snapshot.synced_subscriptions, 1);
        assert_eq!(snapshot.first_event.sample_count(), 1);
        assert_eq!(snapshot.first_event.sum_ms, 15);
        assert_eq!(snapshot.eose.sample_count(), 2);
        assert_eq!(snapshot.eose.sum_ms, 35);
    }

    #[test]
    fn staged_reissue_preserves_committed_gate_until_commit() {
        let mut telem = RelaySyncTelemetry::default();
        telem.record_subscription_start("sub", &[A], 0);
        telem.record_eose("sub", A, 10);

        telem.begin_staged_subscription_starts();
        telem.stage_subscription_start("sub", &[A], 100);

        assert_eq!(telem.subscription_synced("sub"), Some(true));
        assert_eq!(telem.snapshot().synced_subscriptions, 1);
    }

    #[test]
    fn rolled_back_reissue_applies_callbacks_to_unsynced_committed_progress() {
        let mut telem = RelaySyncTelemetry::default();
        telem.record_subscription_start("sub", &[A], 0);

        telem.begin_staged_subscription_starts();
        telem.stage_subscription_start("sub", &[A], 100);
        telem.record_first_event("sub", A, 110);
        telem.record_eose("sub", A, 120);

        assert_eq!(telem.subscription_synced("sub"), Some(false));
        telem.rollback_staged_subscription_starts();

        assert_eq!(telem.subscription_synced("sub"), Some(true));
        let snapshot = telem.snapshot();
        assert_eq!(snapshot.first_event.sample_count(), 1);
        assert_eq!(snapshot.first_event.sum_ms, 110);
        assert_eq!(snapshot.eose.sample_count(), 1);
        assert_eq!(snapshot.eose.sum_ms, 120);
    }

    #[test]
    fn settled_staged_starts_commit_and_roll_back_per_subscription() {
        let mut telem = RelaySyncTelemetry::default();
        telem.begin_staged_subscription_starts();
        telem.stage_subscription_start("kept", &[A], 100);
        telem.stage_subscription_start("dropped", &[B], 100);
        telem.record_first_event("kept", A, 110);
        telem.record_eose("kept", A, 120);
        telem.record_first_event("dropped", B, 130);
        telem.record_eose("dropped", B, 140);
        telem.settle_staged_subscription_starts(|id| id == "kept");

        let snapshot = telem.snapshot();
        assert_eq!(snapshot.tracked_subscriptions, 1);
        assert_eq!(snapshot.synced_subscriptions, 1);
        assert_sync_histogram(&snapshot.first_event, 10, &[(10, 1)]);
        assert_sync_histogram(&snapshot.eose, 20, &[(20, 1)]);
        assert_eq!(snapshot.per_relay.len(), 1);
        assert_eq!(snapshot.per_relay[0].relay_index, A.0);
        assert_sync_histogram(&snapshot.per_relay[0].first_event, 10, &[(10, 1)]);
        assert_sync_histogram(&snapshot.per_relay[0].eose, 20, &[(20, 1)]);
        assert!(snapshot.refusals.is_empty());
        assert_eq!(telem.subscription_synced("kept"), Some(true));
        assert_eq!(telem.subscription_synced("dropped"), None);
    }

    #[test]
    fn rolled_back_staged_callbacks_preserve_prior_and_unrelated_progress() {
        let mut telem = RelaySyncTelemetry::default();
        telem.record_subscription_start("reissued", &[A], 0);
        telem.record_eose("reissued", A, 10);
        telem.record_subscription_start("unrelated", &[B], 0);
        telem.begin_staged_subscription_starts();
        telem.stage_subscription_start("reissued", &[A], 100);
        telem.stage_subscription_start("new", &[C], 100);
        telem.record_first_event("reissued", A, 110);
        telem.record_eose("reissued", A, 120);
        telem.record_first_event("new", C, 130);
        telem.record_eose("new", C, 140);
        telem.record_first_event("unrelated", B, 30);
        telem.record_eose("unrelated", B, 40);
        telem.rollback_staged_subscription_starts();

        let snapshot = telem.snapshot();
        assert_eq!(snapshot.tracked_subscriptions, 2);
        assert_eq!(snapshot.synced_subscriptions, 2);
        assert_sync_histogram(&snapshot.first_event, 140, &[(30, 1), (150, 1)]);
        assert_sync_histogram(&snapshot.eose, 50, &[(10, 1), (50, 1)]);
        assert_eq!(snapshot.per_relay.len(), 2);
        assert_eq!(snapshot.per_relay[0].relay_index, A.0);
        assert_sync_histogram(&snapshot.per_relay[0].first_event, 110, &[(150, 1)]);
        assert_sync_histogram(&snapshot.per_relay[0].eose, 10, &[(10, 1)]);
        assert_eq!(snapshot.per_relay[1].relay_index, B.0);
        assert_sync_histogram(&snapshot.per_relay[1].first_event, 30, &[(30, 1)]);
        assert_sync_histogram(&snapshot.per_relay[1].eose, 40, &[(50, 1)]);
        assert!(snapshot.refusals.is_empty());
        assert_eq!(telem.subscription_synced("reissued"), Some(true));
        assert_eq!(telem.subscription_synced("unrelated"), Some(true));
        assert_eq!(telem.subscription_synced("new"), None);
    }

    #[test]
    fn recovery_telemetry_aggregates_failures_escalations_and_breaks_per_opaque_index() {
        let mut telem = RelayRecoveryTelemetry::default();
        telem.record_failure(B, RelayRecoveryFailure::default());
        telem.record_failure(
            B,
            RelayRecoveryFailure {
                cooldown_escalated: true,
                unit_broken: false,
            },
        );
        telem.record_failure(
            A,
            RelayRecoveryFailure {
                cooldown_escalated: false,
                unit_broken: true,
            },
        );
        telem.record_failure(
            B,
            RelayRecoveryFailure {
                cooldown_escalated: true,
                unit_broken: true,
            },
        );

        assert_eq!(
            telem.snapshot(),
            vec![
                RelayRecoveryStats {
                    relay_index: A.0,
                    failures: 1,
                    cooldown_escalations: 0,
                    unit_breaks: 1,
                },
                RelayRecoveryStats {
                    relay_index: B.0,
                    failures: 3,
                    cooldown_escalations: 2,
                    unit_breaks: 1,
                },
            ]
        );
    }

    /// Literal occupied buckets and sums, independent of the recorder under
    /// test. Every remaining bucket must be empty, including a dropped relay's.
    fn assert_sync_histogram(
        histogram: &DurationHistogramSnapshot,
        sum_ms: u64,
        occupied: &[(u64, u64)],
    ) {
        assert_eq!(histogram.sum_ms, sum_ms);
        assert_eq!(histogram.overflow_count, 0);
        assert_eq!(
            histogram.sample_count(),
            occupied.iter().map(|(_, count)| count).sum::<u64>()
        );
        assert_eq!(
            histogram
                .buckets
                .iter()
                .filter(|bucket| bucket.count != 0)
                .map(|bucket| (bucket.upper_bound_ms, bucket.count))
                .collect::<Vec<_>>(),
            occupied
        );
    }
}

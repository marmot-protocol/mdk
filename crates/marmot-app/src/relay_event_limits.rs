//! The relay event limits the publish path enforces (mdk#2334, mdk#4637):
//! - **Known limits** (`max_event_bytes` / `cached_max_event_bytes`): exact
//!   limits the deployment configures and the WebSocket message limit a relay
//!   advertises in its NIP-11 document less the `["EVENT",…]` framing.
//! - **Learned rejection bounds** (`learned_max_event_bytes` /
//!   `cached_learned_max_event_bytes`): serialized event byte upper bounds
//!   learned from prior runtime `TooLarge` refusals. These only tighten
//!   admission and never relax unknown-limit safeguards such as
//!   `COMMIT_SIZE_FLOOR_BYTES`.
//! - **Content limits** (`max_content_bytes` / `cached_max_content_bytes`):
//!   NIP-11 `limitation.max_content_length`, compared separately against
//!   `event.content.chars().count()`.
//!
//! Uncached NIP-11 fetches are only triggered at publish time for events over
//! 64 KiB so ordinary small traffic never blocks on a document fetch, and
//! `max_event_bytes` / `learned_max_event_bytes` leave `<= 64 KiB` publishes
//! governed by configured overrides alone so transient small-event refusals do
//! not lock out retries. All synchronous `cached_*` callbacks on
//! `RelayEventLimits` are strictly memory-only and perform zero network or
//! SQLite I/O; persisted NIP-11 state is hydrated asynchronously by warming or
//! `> 64 KiB` lookups.

use std::collections::HashMap;

use async_trait::async_trait;
use cgka_traits::TransportEndpoint;
use nostr::prelude::RelayUrl;
use transport_nostr::RelayEventLimits;

use crate::RelayEventLimit;
use crate::relay_caps::{EVENT_MESSAGE_FRAMING_BYTES, RelayCapsCache};

/// strfry's default `events.maxEventSize`. Uncached publish-time NIP-11
/// lookups and runtime-learned `TooLarge` send refusals are skipped up to this
/// threshold so small traffic does not block on HTTP fetches or get locked out
/// by transient small-event refusals; already-cached `max_content_length` caps
/// still apply.
const ADVERTISED_LIMIT_CHECK_ABOVE_BYTES: usize = transport_nostr::LEARNED_EVENT_SIZE_FLOOR_BYTES;
// A commit over the floor at a relay of unknown limit is refused, so every
// such commit must have had its relay's advertised limit looked up.
const _: () =
    assert!(ADVERTISED_LIMIT_CHECK_ABOVE_BYTES <= transport_nostr::COMMIT_SIZE_FLOOR_BYTES);

fn parse_relay_url(endpoint: &str) -> Option<RelayUrl> {
    RelayUrl::parse(endpoint.trim()).ok()
}

/// Lookup the minimum configured deployment override for `endpoint`, matching
/// any valid spelling of the same relay URL.
pub(crate) fn configured_limit_for(limits: &[RelayEventLimit], endpoint: &str) -> Option<u64> {
    let target = parse_relay_url(endpoint)?;
    limits
        .iter()
        .filter_map(|limit| {
            let parsed = parse_relay_url(&limit.relay)?;
            (parsed == target).then_some(limit.max_event_bytes)
        })
        .min()
}

pub(crate) struct AppRelayEventLimits {
    configured: HashMap<RelayUrl, usize>,
    caps: RelayCapsCache,
    relay_safety: transport_nostr::RelaySafetyPolicy,
}

impl AppRelayEventLimits {
    pub(crate) fn new(
        limits: &[RelayEventLimit],
        caps: RelayCapsCache,
        relay_safety: transport_nostr::RelaySafetyPolicy,
    ) -> Self {
        let mut configured = HashMap::new();
        for limit in limits {
            let Some(relay) = parse_relay_url(&limit.relay) else {
                continue;
            };
            let bytes = usize::try_from(limit.max_event_bytes).unwrap_or(usize::MAX);
            configured
                .entry(relay)
                .and_modify(|known: &mut usize| *known = (*known).min(bytes))
                .or_insert(bytes);
        }
        Self {
            configured,
            caps,
            relay_safety,
        }
    }

    fn configured_limit(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        parse_relay_url(endpoint.as_str()).and_then(|relay| self.configured.get(&relay).copied())
    }
}

#[async_trait]
impl RelayEventLimits for AppRelayEventLimits {
    async fn max_event_bytes(
        &self,
        endpoint: &TransportEndpoint,
        event_bytes: usize,
    ) -> Option<usize> {
        let configured = self.configured_limit(endpoint);
        if event_bytes <= ADVERTISED_LIMIT_CHECK_ABOVE_BYTES {
            return configured;
        }
        // The lookup a publish or a size check's warm-up on the account
        // worker waits for, which a later step-3 PR moves to a lane.
        let lookup = crate::runtime::observe_on_account_worker(
            crate::RuntimePerformanceOperation::RelayLimitLookup,
        );
        let (max_message_length, _) = self
            .caps
            .advertised_event_limits_with_policy(endpoint.as_str(), &self.relay_safety)
            .await;
        if let Some(lookup) = lookup {
            lookup.finish(marmot_observability::Outcome::Success);
        }
        effective_limit(configured, max_message_length)
    }

    fn cached_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        let (max_message_length, _) = self
            .caps
            .cached_advertised_event_limits_with_policy(endpoint.as_str(), &self.relay_safety);
        effective_limit(self.configured_limit(endpoint), max_message_length)
    }

    fn cached_configured_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        self.configured_limit(endpoint)
    }

    async fn max_content_bytes(
        &self,
        endpoint: &TransportEndpoint,
        content_bytes: usize,
    ) -> Option<usize> {
        if content_bytes <= ADVERTISED_LIMIT_CHECK_ABOVE_BYTES {
            return self.cached_max_content_bytes(endpoint);
        }
        let (_, max_content_length) = self
            .caps
            .advertised_event_limits_with_policy(endpoint.as_str(), &self.relay_safety)
            .await;
        max_content_length
    }

    fn cached_max_content_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        self.caps
            .cached_advertised_event_limits_with_policy(endpoint.as_str(), &self.relay_safety)
            .1
    }

    fn cached_min_pow_difficulty(&self, endpoint: &TransportEndpoint) -> Option<u8> {
        self.caps
            .cached_min_pow_difficulty_with_policy(endpoint.as_str(), &self.relay_safety)
    }

    fn note_min_pow_difficulty(&self, endpoint: &TransportEndpoint, difficulty: u8) {
        self.caps.note_min_pow_difficulty_with_policy(
            endpoint.as_str(),
            &self.relay_safety,
            difficulty,
        );
    }

    fn cached_learned_max_event_bytes(&self, endpoint: &TransportEndpoint) -> Option<usize> {
        self.caps
            .cached_learned_max_event_bytes_with_policy(endpoint.as_str(), &self.relay_safety)
    }

    fn learned_max_event_bytes(
        &self,
        endpoint: &TransportEndpoint,
        event_bytes: usize,
    ) -> Option<usize> {
        if event_bytes <= ADVERTISED_LIMIT_CHECK_ABOVE_BYTES {
            return None;
        }
        self.cached_learned_max_event_bytes(endpoint)
    }

    fn note_max_event_bytes(&self, endpoint: &TransportEndpoint, max_event_bytes: usize) {
        self.caps.note_max_event_bytes_with_policy(
            endpoint.as_str(),
            &self.relay_safety,
            u64::try_from(max_event_bytes).unwrap_or(u64::MAX),
        );
    }

    fn cached_welcome_auth_required(&self, endpoint: &TransportEndpoint) -> bool {
        self.caps
            .cached_auth_required_with_policy(endpoint.as_str(), &self.relay_safety)
    }
}

/// The smallest of a configured event limit and the serialized event room an
/// advertised `max_message_length` leaves. Runtime-learned `TooLarge` upper
/// bounds are tracked separately via `cached_learned_max_event_bytes` so they
/// only tighten admission and never relax unknown-limit safeguards. NIP-11
/// `max_content_length` is tracked separately via `max_content_bytes` and
/// compared against `event.content.chars().count()`.
fn effective_limit(configured: Option<usize>, max_message_length: Option<usize>) -> Option<usize> {
    let framing = usize::try_from(EVENT_MESSAGE_FRAMING_BYTES).unwrap_or(usize::MAX);
    let message_limit = max_message_length.map(|length| length.saturating_sub(framing));
    [configured, message_limit].into_iter().flatten().min()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(configured: &[(&str, u64)]) -> AppRelayEventLimits {
        AppRelayEventLimits::new(
            &configured
                .iter()
                .map(|(relay, max_event_bytes)| RelayEventLimit {
                    relay: (*relay).to_owned(),
                    max_event_bytes: *max_event_bytes,
                })
                .collect::<Vec<_>>(),
            RelayCapsCache::default(),
            transport_nostr::RelaySafetyPolicy::default(),
        )
    }

    fn endpoint(relay: &str) -> TransportEndpoint {
        TransportEndpoint(relay.to_owned())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_configured_limit_matches_any_spelling_of_its_relay() {
        let limits = limits(&[
            ("wss://relay.example", 2_000),
            ("wss://relay.example/", 1_500),
        ]);
        for spelling in [
            "wss://relay.example",
            "wss://RELAY.example/",
            " wss://relay.example ",
        ] {
            assert_eq!(
                limits.max_event_bytes(&endpoint(spelling), 100).await,
                Some(1_500),
                "{spelling}"
            );
        }
        assert_eq!(
            limits
                .max_event_bytes(&endpoint("wss://other.example"), 100)
                .await,
            None
        );
    }

    /// A large event reads the relay's document; a plaintext public relay's
    /// is refused before any I/O, so it reads as unknown and the configured
    /// limit stands.
    #[tokio::test]
    async fn an_unavailable_document_keeps_the_configured_limit() {
        let limits = limits(&[("ws://relay.example", 1_000_000)]);
        for event_bytes in [64 * 1024, 64 * 1024 + 1] {
            assert_eq!(
                limits
                    .max_event_bytes(&endpoint("ws://relay.example"), event_bytes)
                    .await,
                Some(1_000_000),
                "{event_bytes} bytes"
            );
        }
    }

    #[test]
    fn the_smaller_known_limit_wins() {
        assert_eq!(effective_limit(None, None), None);
        assert_eq!(effective_limit(Some(2_000_000), None), Some(2_000_000));
        // nos.lol advertises strfry's default 128 KiB message limit.
        assert_eq!(effective_limit(None, Some(131_072)), Some(131_062));
        assert_eq!(effective_limit(Some(65_536), Some(131_072)), Some(65_536));
        assert_eq!(
            effective_limit(Some(2_097_152), Some(1_000_000)),
            Some(999_990)
        );
        assert_eq!(effective_limit(None, Some(4)), Some(0));
    }

    #[test]
    fn cached_configured_max_event_bytes_tracks_deployment_overrides_only() {
        let limits = limits(&[("wss://configured.example", 2 * 1024 * 1024)]);
        assert_eq!(
            limits.cached_configured_max_event_bytes(&endpoint("wss://configured.example/")),
            Some(2 * 1024 * 1024)
        );
        assert_eq!(
            limits.cached_configured_max_event_bytes(&endpoint("wss://strfry.example/")),
            None
        );
    }
}

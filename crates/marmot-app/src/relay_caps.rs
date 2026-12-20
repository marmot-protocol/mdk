//! Relay caps for the time-sliced history sweep (#2660), read from each
//! relay's NIP-11 document and cached per relay.
//!
//! A fetch first clears the relay dial gate (`RelaySafetyPolicy`): retired,
//! invalid and unsafe relays, and loopback ones without the dev flag, are
//! refused before any DNS. It then resolves once, validates and pins every
//! address through the collector helper (`marmot_observability::pin_with`),
//! and sends one GET with `Accept: application/nostr+json` to the relay's own
//! URL over HTTPS (HTTP only for a loopback `ws://` relay the dev flag admits).
//! TLS verifies against the bundled roots for the configured host name, never
//! a resolved address. Redirects are refused.
//!
//! A missing, malformed, oversized or unreachable document reads as unknown
//! caps (`None`), kept apart from a document that advertises nothing, so an
//! unknown read is never mistaken for a change. The sweep then infers the cap
//! from full replies. Unknown caps are retried sooner than a document is
//! refreshed.
//!
//! The same document's `limitation.max_message_length` bounds the events MDK
//! sends the relay (mdk#2334); see [`RelayCapsCache::max_message_length`].

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cgka_traits::app_components::is_loopback_host;
use reqwest::header::{ACCEPT, CONTENT_LENGTH};
use tokio::time::Instant;
use transport_nostr::{RelayEndpointPolicy, RelaySafetyPolicy};
use transport_nostr_adapter::sweep::RelayCaps;
use url::Url;

use marmot_observability::{pin_with, system_resolve};

/// Relay connects use 5 s (`dial-safety.md`); the document fetch matches.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole request, from connect to the last body byte.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// A NIP-11 document is a few KiB; anything past this is not one.
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
/// How long a fetched document's caps hold. A relay that lowers its cap is
/// trusted at the old one for at most this long.
const DOCUMENT_FRESH_FOR: Duration = Duration::from_secs(60 * 60);
/// How long unknown caps hold before the document is asked for again.
const UNKNOWN_FRESH_FOR: Duration = Duration::from_secs(5 * 60);
/// Relays the cache holds at once. Past it, the entry due soonest goes.
const MAX_CACHED_RELAYS: usize = 256;

type ResolveFuture = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;
type Resolver = Arc<dyn Fn(String, u16) -> ResolveFuture + Send + Sync>;

/// Why a relay's caps are unknown. Labels only; never the relay or the reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nip11Failure {
    /// The dial gate refused the relay or one of its resolved addresses.
    Refused,
    /// The relay did not answer within the request limits.
    TimedOut,
    /// No connection, or the reply was cut off.
    Unreachable,
    /// A reply other than 2xx, including a redirect.
    Missing,
    /// Not JSON, or larger than [`MAX_DOCUMENT_BYTES`].
    Malformed,
}

impl Nip11Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::TimedOut => "timed_out",
            Self::Unreachable => "unreachable",
            Self::Missing => "missing",
            Self::Malformed => "malformed",
        }
    }
}

/// How one NIP-11 document is fetched. Tests replace the resolver and limits.
#[derive(Clone)]
struct Nip11Fetch {
    resolver: Resolver,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl Default for Nip11Fetch {
    fn default() -> Self {
        Self {
            resolver: Arc::new(|host, port| Box::pin(system_resolve(host, port))),
            connect_timeout: CONNECT_TIMEOUT,
            request_timeout: REQUEST_TIMEOUT,
        }
    }
}

/// What MDK reads from one relay information document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Nip11Document {
    caps: RelayCaps,
    /// `limitation.max_message_length`: the largest WebSocket message the
    /// relay accepts, in bytes.
    max_message_length: Option<usize>,
    /// `limitation.max_content_length`: the largest `event.content` string
    /// the relay accepts, in bytes/characters.
    max_content_length: Option<usize>,
    /// `limitation.auth_required`: whether the relay requires NIP-42 AUTH.
    auth_required: bool,
    /// `limitation.min_pow_difficulty`: minimum NIP-13 leading zero bits the
    /// relay advertises.
    min_pow_difficulty: Option<u8>,
}

impl Nip11Document {
    fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        let document = serde_json::from_str::<serde_json::Value>(json)?;
        let limitation = document.get("limitation");
        let max_message_length = limitation
            .and_then(|limitation| limitation.get("max_message_length"))
            .and_then(serde_json::Value::as_u64)
            .filter(|length| *length > 0)
            .map(|length| usize::try_from(length).unwrap_or(usize::MAX));
        let max_content_length = limitation
            .and_then(|limitation| limitation.get("max_content_length"))
            .and_then(serde_json::Value::as_u64)
            .filter(|length| *length > 0)
            .map(|length| usize::try_from(length).unwrap_or(usize::MAX));
        let auth_required = limitation
            .and_then(|limitation| limitation.get("auth_required"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let min_pow_difficulty = limitation
            .and_then(|limitation| limitation.get("min_pow_difficulty"))
            .and_then(serde_json::Value::as_u64)
            .filter(|difficulty| *difficulty > 0)
            .map(|difficulty| u8::try_from(difficulty).unwrap_or(u8::MAX));
        Ok(Self {
            caps: RelayCaps::from_nip11(&document),
            max_message_length,
            max_content_length,
            auth_required,
            min_pow_difficulty,
        })
    }
}

impl Nip11Fetch {
    /// `url` comes from [`document_url`], which already cleared the dial gate.
    #[cfg(test)]
    async fn caps(&self, url: Url, allow_loopback: bool) -> Result<RelayCaps, Nip11Failure> {
        self.document(url, allow_loopback)
            .await
            .map(|document| document.caps)
    }

    /// `url` comes from [`document_url`], which already cleared the dial gate.
    async fn document(
        &self,
        url: Url,
        allow_loopback: bool,
    ) -> Result<Nip11Document, Nip11Failure> {
        let loopback = allow_loopback && url.host().is_some_and(is_loopback_host);
        let resolver = self.resolver.clone();
        let pin = pin_with(url, loopback, self.connect_timeout, |host, port| {
            resolver(host, port)
        })
        .await
        .map_err(|_| Nip11Failure::Refused)?;
        let client = pin
            .build_client_with_timeouts(self.connect_timeout, self.request_timeout)
            .map_err(|_| Nip11Failure::Refused)?;
        let mut response = client
            .get(pin.url().clone())
            .header(ACCEPT, "application/nostr+json")
            .send()
            .await
            .map_err(request_failure)?;
        if !response.status().is_success() {
            return Err(Nip11Failure::Missing);
        }
        let declared = response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|length| length.to_str().ok()?.parse::<usize>().ok());
        if declared.is_some_and(|length| length > MAX_DOCUMENT_BYTES) {
            return Err(Nip11Failure::Malformed);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(request_failure)? {
            if body.len() + chunk.len() > MAX_DOCUMENT_BYTES {
                return Err(Nip11Failure::Malformed);
            }
            body.extend_from_slice(&chunk);
        }
        let json = std::str::from_utf8(&body).map_err(|_| Nip11Failure::Malformed)?;
        Nip11Document::from_json(json).map_err(|_| Nip11Failure::Malformed)
    }
}

fn request_failure(error: reqwest::Error) -> Nip11Failure {
    if error.is_timeout() {
        Nip11Failure::TimedOut
    } else {
        Nip11Failure::Unreachable
    }
}

/// The relay's own URL with its HTTP scheme, once the dial gate admits it.
fn document_url(
    endpoint: &str,
    policy: &transport_nostr::RelaySafetyPolicy,
) -> Result<Url, Nip11Failure> {
    let classification = policy
        .classify_endpoints(vec![endpoint.to_owned()])
        .pop()
        .ok_or(Nip11Failure::Refused)?;
    if classification.policy != RelayEndpointPolicy::Allowed {
        return Err(Nip11Failure::Refused);
    }
    let mut url = classification
        .normalized_endpoint
        .and_then(|normalized| Url::parse(&normalized).ok())
        .ok_or(Nip11Failure::Refused)?;
    // The gate admits `ws://` only for a loopback relay under the dev flag.
    let scheme = match url.scheme() {
        "wss" => "https",
        "ws" => "http",
        _ => return Err(Nip11Failure::Refused),
    };
    url.set_scheme(scheme).map_err(|()| Nip11Failure::Refused)?;
    Ok(url)
}

struct CachedCaps {
    /// `None` when unknown.
    document: Option<Nip11Document>,
    fresh_until: Instant,
}

type Slot = Arc<tokio::sync::Mutex<Option<CachedCaps>>>;

/// Each relay's NIP-11 caps, fetched at most once per freshness window.
/// Concurrent callers for one relay share one fetch.
#[derive(Clone, Default)]
pub(crate) struct RelayCapsCache {
    slots: Arc<Mutex<HashMap<String, Slot>>>,
    learned_pow: Arc<Mutex<HashMap<String, (u8, Instant)>>>,
    fetch: Nip11Fetch,
    #[cfg(feature = "test-support")]
    offline_disabled: bool,
}

impl RelayCapsCache {
    /// Offline test cache that always returns unknown (`None`) with zero DNS
    /// lookups and zero HTTP/TCP sockets.
    #[cfg(feature = "test-support")]
    pub(crate) fn disabled_for_test() -> Self {
        Self {
            offline_disabled: true,
            ..Self::default()
        }
    }

    /// The relay's caps, from cache or a fresh fetch under `policy`.
    /// `None` (unknown) when the document is missing, malformed, unreachable or refused.
    pub(crate) async fn caps_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> Option<RelayCaps> {
        self.document(endpoint, policy)
            .await
            .map(|document| document.caps)
    }

    /// The largest WebSocket message the relay advertises under `policy`, from
    /// the same cached document as [`Self::caps_with_policy`]. `None` when it
    /// advertises none or the document is unknown.
    #[cfg(test)]
    pub(crate) async fn max_message_length_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> Option<usize> {
        self.document(endpoint, policy)
            .await
            .and_then(|document| document.max_message_length)
    }

    /// `(max_message_length, max_content_length)` advertised in `endpoint`'s
    /// NIP-11 document under `policy`, fetching if needed.
    pub(crate) async fn advertised_event_limits_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> (Option<usize>, Option<usize>) {
        self.document(endpoint, policy)
            .await
            .map_or((None, None), |document| {
                (document.max_message_length, document.max_content_length)
            })
    }

    fn cached_document_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> Option<Nip11Document> {
        let url = document_url(endpoint, policy).ok()?;
        let slot = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(url.as_str())?
            .clone();
        let cached = slot.try_lock().ok()?;
        let entry = cached
            .as_ref()
            .filter(|entry| Instant::now() < entry.fresh_until)?;
        entry.document
    }

    /// Cached `(max_message_length, max_content_length)` from a fresh NIP-11
    /// document, read without I/O (mdk#3499).
    pub(crate) fn cached_advertised_event_limits_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> (Option<usize>, Option<usize>) {
        self.cached_document_with_policy(endpoint, policy)
            .map_or((None, None), |document| {
                (document.max_message_length, document.max_content_length)
            })
    }

    /// Whether a fresh cached NIP-11 document for `endpoint` advertises
    /// `limitation.auth_required: true`. Read without I/O.
    pub(crate) fn cached_auth_required_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> bool {
        self.cached_document_with_policy(endpoint, policy)
            .is_some_and(|document| document.auth_required)
    }

    /// Cached minimum NIP-13 proof-of-work difficulty for `endpoint`, taking
    /// the maximum of its fresh NIP-11 `limitation.min_pow_difficulty` and any
    /// fresh difficulty learned from a `pow:` refusal. Read without I/O.
    pub(crate) fn cached_min_pow_difficulty_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> Option<u8> {
        let url = document_url(endpoint, policy).ok()?;
        let now = Instant::now();
        let advertised = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(url.as_str())
            .cloned()
            .and_then(|slot| {
                let cached = slot.try_lock().ok()?;
                let entry = cached.as_ref().filter(|entry| now < entry.fresh_until)?;
                entry.document?.min_pow_difficulty
            });
        let learned = self
            .learned_pow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(url.as_str())
            .filter(|(_, fresh_until)| now < *fresh_until)
            .map(|(difficulty, _)| *difficulty);
        match (advertised, learned) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    /// Record a NIP-13 proof-of-work difficulty learned from a relay's `pow:`
    /// refusal, keeping the highest fresh difficulty seen for `endpoint`.
    pub(crate) fn note_min_pow_difficulty_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
        difficulty: u8,
    ) {
        if difficulty == 0 {
            return;
        }
        let Ok(url) = document_url(endpoint, policy) else {
            return;
        };
        let now = Instant::now();
        let fresh_until = now + DOCUMENT_FRESH_FOR;
        let mut learned = self
            .learned_pow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = url.as_str().to_owned();
        if let Some((existing, existing_until)) = learned.get_mut(&key) {
            if now < *existing_until {
                *existing = (*existing).max(difficulty);
            } else {
                *existing = difficulty;
            }
            *existing_until = fresh_until;
            return;
        }
        if learned.len() >= MAX_CACHED_RELAYS
            && let Some(victim) = learned
                .iter()
                .min_by_key(|(_, (_, until))| *until)
                .map(|(k, _)| k.clone())
        {
            learned.remove(&victim);
        }
        learned.insert(key, (difficulty, fresh_until));
    }

    async fn document(&self, endpoint: &str, policy: &RelaySafetyPolicy) -> Option<Nip11Document> {
        #[cfg(feature = "test-support")]
        if self.offline_disabled {
            return None;
        }
        // Refused relays cost no I/O, so they take no cache entry.
        let url = match document_url(endpoint, policy) {
            Ok(url) => url,
            Err(failure) => {
                log_unknown(failure);
                return None;
            }
        };
        let slot = self.slot(url.as_str());
        let mut cached = slot.lock().await;
        if let Some(entry) = cached.as_ref()
            && Instant::now() < entry.fresh_until
        {
            return entry.document;
        }
        let (document, fresh_for) = match self.fetch.document(url, policy.allow_loopback()).await {
            Ok(document) => (Some(document), DOCUMENT_FRESH_FOR),
            Err(failure) => {
                log_unknown(failure);
                (None, UNKNOWN_FRESH_FOR)
            }
        };
        *cached = Some(CachedCaps {
            document,
            fresh_until: Instant::now() + fresh_for,
        });
        document
    }

    /// The slot for one relay, keyed by its normalized document URL.
    fn slot(&self, key: &str) -> Slot {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get(key) {
            return slot.clone();
        }
        while slots.len() >= MAX_CACHED_RELAYS && evict_one(&mut slots) {}
        slots.entry(key.to_owned()).or_default().clone()
    }
}

fn log_unknown(failure: Nip11Failure) {
    tracing::debug!(
        target: "marmot_app::relay_caps",
        method = "caps",
        outcome = failure.label(),
        "relay information document unavailable; its caps and limits are unknown"
    );
}

/// Drops the idle entry due soonest, or an idle empty one, and says whether
/// it dropped one. An entry is idle when the map holds its only reference:
/// slots are handed out only under the map lock, so no caller can be about
/// to use it. When every entry is held the map grows past the bound, and the
/// next insert after those callers finish shrinks it back.
fn evict_one(slots: &mut HashMap<String, Slot>) -> bool {
    let victim = slots
        .iter()
        .filter(|(_, slot)| Arc::strong_count(slot) == 1)
        .filter_map(|(endpoint, slot)| {
            let cached = slot.try_lock().ok()?;
            Some((cached.as_ref().map(|entry| entry.fresh_until), endpoint))
        })
        .min_by_key(|(fresh_until, _)| *fresh_until)
        .map(|(_, endpoint)| endpoint.clone());
    victim.is_some_and(|endpoint| slots.remove(&endpoint).is_some())
}

#[cfg(test)]
mod tests;

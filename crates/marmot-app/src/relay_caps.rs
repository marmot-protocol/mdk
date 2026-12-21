//! Relay caps and capability metadata, read from each relay's NIP-11 document,
//! cached per relay in memory and persisted in `shared.sqlite3`
//! (`relay_nip11_cache`, mdk#4637).
//!
//! A fetch first clears the relay dial gate (`RelaySafetyPolicy`): retired,
//! invalid and unsafe relays, and loopback ones without the dev flag, are
//! refused before any DNS or disk I/O. It then resolves once, validates and
//! pins every address through the collector helper
//! (`marmot_observability::pin_with`), and sends one GET with
//! `Accept: application/nostr+json` to the relay's own URL over HTTPS (HTTP
//! only for a loopback `ws://` relay the dev flag admits). TLS verifies
//! against the bundled roots for the configured host name, never a resolved
//! address. Redirects are refused.
//!
//! Fetch outcomes distinguish [`Nip11FetchStatus::Available`],
//! [`Nip11FetchStatus::Unavailable`], [`Nip11FetchStatus::Malformed`], and
//! [`Nip11FetchStatus::Unknown`] so a missing, unreachable, malformed, or
//! unfetched document is never mistaken for a document advertising no limits.
//! Negative outcomes (`Unavailable` / `Malformed`) are cached with a shorter
//! TTL than valid documents.
//!
//! Runtime-learned `TooLarge` and `pow:` bounds are persisted alongside the
//! NIP-11 cache via `SqliteSharedStorage::note_learned_relay_limits` without
//! clobbering cached NIP-11 documents.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cgka_traits::app_components::is_loopback_host;
use futures::stream::{self, StreamExt as _};
use marmot_observability::{pin_with, system_resolve};
use reqwest::header::{ACCEPT, CONTENT_LENGTH};
use storage_sqlite::{
    CachedRelayNip11, CachedRelayNip11Document, LearnedRelayLimits, LearnedRelayMaxEventBytes,
    LearnedRelayMinPowDifficulty, RELAY_NIP11_MAX_NAME_BYTES, RELAY_NIP11_MAX_SOFTWARE_BYTES,
    RELAY_NIP11_MAX_SUPPORTED_NIPS, RELAY_NIP11_MAX_VERSION_BYTES, RelayNip11Status,
    SqliteSharedStorage,
};
use tokio::time::Instant;
use transport_nostr::{RelayEndpointPolicy, RelaySafetyPolicy, canonical_relay};
use transport_nostr_adapter::sweep::RelayCaps;
use url::Url;

/// `["EVENT",` and `]` around the event in a client's publish message.
pub(crate) const EVENT_MESSAGE_FRAMING_BYTES: u64 = 10;
/// Relay connects use 5 s (`dial-safety.md`); the document fetch matches.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole request, from connect to the last body byte.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// A NIP-11 document is a few KiB; anything past this is not one.
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
/// How long a fetched document's caps and runtime-learned limits hold. A relay
/// that lowers its cap is trusted at the old one for at most this long.
pub(crate) const DOCUMENT_FRESH_FOR: Duration = Duration::from_secs(60 * 60);
/// Lead window before [`DOCUMENT_FRESH_FOR`] expiry during which background
/// capability refresh proactively re-fetches positive (`Available`) NIP-11
/// documents so an idle account never loses known restrictions across expiry.
pub(crate) const DOCUMENT_REFRESH_LEAD: Duration = Duration::from_secs(10 * 60);
/// Floor on dynamic proactive refresh scheduling so a near-expiring hydrated
/// document never triggers a tight refresh loop.
const MIN_PROACTIVE_REFRESH_DELAY: Duration = Duration::from_secs(60);
/// How long negative fetch outcomes (`Unavailable` / `Malformed`) hold before
/// the document is asked for again.
const UNKNOWN_FRESH_FOR: Duration = Duration::from_secs(5 * 60);
/// Relays the in-memory cache holds at once. Past it, the entry due soonest goes.
const MAX_CACHED_RELAYS: usize = 256;
/// Maximum allowed unique relays warmed in a single proactive warming pass.
pub(crate) const MAX_WARM_RELAYS: usize = 24;
/// Maximum concurrent NIP-11 HTTP fetches during proactive warming.
const WARM_CONCURRENCY: usize = 4;

type ResolveFuture = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;
type Resolver = Arc<dyn Fn(String, u16) -> ResolveFuture + Send + Sync>;
type SharedStorageOpener = Arc<dyn Fn() -> Option<SqliteSharedStorage> + Send + Sync>;

/// Outcome of the most recent NIP-11 fetch for a relay.
///
/// Only [`Self::Available`] carries parsed NIP-11 capabilities, so a missing,
/// unreachable, malformed, or unfetched relay is never mistaken for a document
/// that advertises no limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Nip11FetchStatus {
    /// No fresh NIP-11 fetch outcome is cached (never fetched, expired, or refused).
    #[default]
    Unknown,
    /// A valid NIP-11 document was fetched and parsed.
    Available,
    /// The relay was unreachable, timed out, or returned a non-2xx reply.
    Unavailable,
    /// The relay returned an oversized, non-UTF-8, or invalid JSON reply.
    Malformed,
}

/// Effective cached relay limits read without dialing the network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CachedEffectiveLimits {
    /// Effective serialized event byte limit: minimum of deployment override,
    /// `max_message_length - 10`, and fresh learned `TooLarge` upper bound.
    /// Does not fold `max_content_length` (which counts `event.content` chars).
    #[cfg(test)]
    pub(crate) max_serialized_event_bytes: Option<u64>,
    /// Effective overall event limit for health advisories: minimum of
    /// deployment override, `max_message_length - 10`, `max_content_length`,
    /// and fresh learned `TooLarge` upper bound.
    pub(crate) max_event_bytes: Option<u64>,
    /// Raw NIP-11 `limitation.max_message_length`, when advertised.
    #[cfg(test)]
    pub(crate) max_message_length: Option<u64>,
    /// Raw NIP-11 `limitation.max_content_length`, when advertised.
    pub(crate) max_content_length: Option<u64>,
    /// Fresh runtime-learned `TooLarge` upper bound, if any.
    #[cfg(test)]
    pub(crate) learned_max_event_bytes: Option<u64>,
    /// Effective NIP-13 PoW difficulty: maximum of NIP-11 `min_pow_difficulty`
    /// and any fresh runtime-learned `pow:` refusal.
    pub(crate) min_pow_difficulty: Option<u8>,
}

/// Non-dialing cached capability snapshot for one relay, ready to project into
/// `AccountRelayHealth`.
///
/// Untrusted display metadata (`name`, `software`, `version`) is sanitized and
/// redacted in [`fmt::Debug`].
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct CachedRelayInfo {
    pub(crate) status: Nip11FetchStatus,
    pub(crate) max_event_bytes: Option<u64>,
    pub(crate) max_content_length: Option<u64>,
    pub(crate) min_pow_difficulty: Option<u8>,
    pub(crate) auth_required: bool,
    pub(crate) payment_required: bool,
    pub(crate) restricted_writes: bool,
    pub(crate) supports_negentropy: bool,
    #[cfg(test)]
    pub(crate) max_limit: Option<u32>,
    #[cfg(test)]
    pub(crate) max_event_tags: Option<u32>,
    #[cfg(test)]
    pub(crate) created_at_lower_limit: Option<u64>,
    #[cfg(test)]
    pub(crate) supported_nips: Vec<u16>,
    pub(crate) name: Option<String>,
    pub(crate) software: Option<String>,
    pub(crate) version: Option<String>,
    #[cfg(test)]
    pub(crate) fetched_at_unix: Option<u64>,
}

impl fmt::Debug for CachedRelayInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("CachedRelayInfo");
        s.field("status", &self.status)
            .field("max_event_bytes", &self.max_event_bytes)
            .field("max_content_length", &self.max_content_length)
            .field("min_pow_difficulty", &self.min_pow_difficulty)
            .field("auth_required", &self.auth_required)
            .field("payment_required", &self.payment_required)
            .field("restricted_writes", &self.restricted_writes)
            .field("supports_negentropy", &self.supports_negentropy);
        #[cfg(test)]
        s.field("max_limit", &self.max_limit)
            .field("max_event_tags", &self.max_event_tags)
            .field("created_at_lower_limit", &self.created_at_lower_limit)
            .field("supported_nips", &self.supported_nips);
        s.field("has_name", &self.name.is_some())
            .field("has_software", &self.software.is_some())
            .field("has_version", &self.version.is_some());
        #[cfg(test)]
        s.field("fetched_at_unix", &self.fetched_at_unix);
        s.finish()
    }
}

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

    fn fetch_status(self) -> Nip11FetchStatus {
        match self {
            Self::Malformed => Nip11FetchStatus::Malformed,
            Self::Refused | Self::TimedOut | Self::Unreachable | Self::Missing => {
                Nip11FetchStatus::Unavailable
            }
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
///
/// Display metadata (`name`, `software`, `version`) is sanitized on parse and
/// redacted in [`fmt::Debug`]. `icon`, `banner`, and `contact` are omitted.
#[derive(Clone, Default, PartialEq, Eq)]
struct Nip11Document {
    caps: RelayCaps,
    /// `limitation.max_message_length`: the largest WebSocket message the
    /// relay accepts, in bytes.
    max_message_length: Option<u64>,
    /// `limitation.max_content_length`: the largest `event.content` string
    /// the relay accepts, in Unicode characters (bytes for ASCII ciphertexts).
    max_content_length: Option<u64>,
    /// `limitation.min_pow_difficulty`: minimum NIP-13 leading zero bits the
    /// relay advertises.
    min_pow_difficulty: Option<u8>,
    /// `limitation.auth_required`: whether the relay requires NIP-42 AUTH.
    auth_required: bool,
    /// `limitation.payment_required`: whether the relay requires payment.
    payment_required: bool,
    /// `limitation.restricted_writes`: whether the relay restricts writes.
    restricted_writes: bool,
    /// `limitation.max_event_tags`: maximum tags accepted on an event.
    max_event_tags: Option<u32>,
    /// `limitation.created_at_lower_limit`: lower-limit bound advertised in
    /// `limitation`.
    created_at_lower_limit: Option<u64>,
    /// Sorted, deduplicated, bounded `supported_nips`.
    supported_nips: Vec<u16>,
    /// Sanitized display name, bounded to [`RELAY_NIP11_MAX_NAME_BYTES`].
    name: Option<String>,
    /// Sanitized software string, bounded to [`RELAY_NIP11_MAX_SOFTWARE_BYTES`].
    software: Option<String>,
    /// Sanitized version string, bounded to [`RELAY_NIP11_MAX_VERSION_BYTES`].
    version: Option<String>,
}

impl fmt::Debug for Nip11Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Nip11Document")
            .field("caps", &self.caps)
            .field("max_message_length", &self.max_message_length)
            .field("max_content_length", &self.max_content_length)
            .field("min_pow_difficulty", &self.min_pow_difficulty)
            .field("auth_required", &self.auth_required)
            .field("payment_required", &self.payment_required)
            .field("restricted_writes", &self.restricted_writes)
            .field("max_event_tags", &self.max_event_tags)
            .field("created_at_lower_limit", &self.created_at_lower_limit)
            .field("supported_nips", &self.supported_nips)
            .field("has_name", &self.name.is_some())
            .field("has_software", &self.software.is_some())
            .field("has_version", &self.version.is_some())
            .finish()
    }
}

impl Nip11Document {
    fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        let document = serde_json::from_str::<serde_json::Value>(json)?;
        let limitation = document.get("limitation");
        let max_message_length = limitation
            .and_then(|limitation| limitation.get("max_message_length"))
            .and_then(serde_json::Value::as_u64)
            .filter(|length| *length > 0);
        let max_content_length = limitation
            .and_then(|limitation| limitation.get("max_content_length"))
            .and_then(serde_json::Value::as_u64)
            .filter(|length| *length > 0);
        let min_pow_difficulty = limitation
            .and_then(|limitation| limitation.get("min_pow_difficulty"))
            .and_then(serde_json::Value::as_u64)
            .filter(|difficulty| *difficulty > 0)
            .map(|difficulty| u8::try_from(difficulty).unwrap_or(u8::MAX));
        let auth_required = limitation
            .and_then(|limitation| limitation.get("auth_required"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let payment_required = limitation
            .and_then(|limitation| limitation.get("payment_required"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let restricted_writes = limitation
            .and_then(|limitation| limitation.get("restricted_writes"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let max_event_tags = limitation
            .and_then(|limitation| limitation.get("max_event_tags"))
            .and_then(serde_json::Value::as_u64)
            .filter(|tags| *tags > 0)
            .map(|tags| u32::try_from(tags).unwrap_or(u32::MAX));
        let created_at_lower_limit = limitation
            .and_then(|limitation| limitation.get("created_at_lower_limit"))
            .and_then(serde_json::Value::as_u64)
            .filter(|limit| *limit > 0);
        let supported_nips = document
            .get("supported_nips")
            .and_then(serde_json::Value::as_array)
            .map(|nips| {
                let mut parsed = nips
                    .iter()
                    .filter_map(serde_json::Value::as_u64)
                    .filter_map(|nip| u16::try_from(nip).ok())
                    .collect::<Vec<_>>();
                parsed.sort_unstable();
                parsed.dedup();
                parsed.truncate(RELAY_NIP11_MAX_SUPPORTED_NIPS);
                parsed
            })
            .unwrap_or_default();
        let name = sanitize_nip11_display_field(
            document.get("name").and_then(serde_json::Value::as_str),
            RELAY_NIP11_MAX_NAME_BYTES,
        );
        let software = sanitize_nip11_display_field(
            document.get("software").and_then(serde_json::Value::as_str),
            RELAY_NIP11_MAX_SOFTWARE_BYTES,
        );
        let version = sanitize_nip11_display_field(
            document.get("version").and_then(serde_json::Value::as_str),
            RELAY_NIP11_MAX_VERSION_BYTES,
        );
        Ok(Self {
            caps: RelayCaps::from_nip11(&document),
            max_message_length,
            max_content_length,
            min_pow_difficulty,
            auth_required,
            payment_required,
            restricted_writes,
            max_event_tags,
            created_at_lower_limit,
            supported_nips,
            name,
            software,
            version,
        })
    }

    fn to_storage(&self) -> CachedRelayNip11Document {
        CachedRelayNip11Document {
            max_limit: self.caps.max_limit,
            negentropy: self.caps.negentropy,
            max_message_length: self.max_message_length,
            max_content_length: self.max_content_length,
            min_pow_difficulty: self.min_pow_difficulty,
            auth_required: self.auth_required,
            payment_required: self.payment_required,
            restricted_writes: self.restricted_writes,
            max_event_tags: self.max_event_tags,
            created_at_lower_limit: self.created_at_lower_limit,
            supported_nips: self.supported_nips.clone(),
            name: self.name.clone(),
            software: self.software.clone(),
            version: self.version.clone(),
        }
    }

    fn from_storage(doc: CachedRelayNip11Document) -> Self {
        let mut supported_nips = doc.supported_nips;
        supported_nips.sort_unstable();
        supported_nips.dedup();
        supported_nips.truncate(RELAY_NIP11_MAX_SUPPORTED_NIPS);
        let negentropy = doc.negentropy || supported_nips.contains(&77);
        Self {
            caps: RelayCaps {
                max_limit: doc.max_limit.filter(|limit| *limit > 0),
                negentropy,
            },
            max_message_length: doc.max_message_length.filter(|length| *length > 0),
            max_content_length: doc.max_content_length.filter(|length| *length > 0),
            min_pow_difficulty: doc.min_pow_difficulty.filter(|difficulty| *difficulty > 0),
            auth_required: doc.auth_required,
            payment_required: doc.payment_required,
            restricted_writes: doc.restricted_writes,
            max_event_tags: doc.max_event_tags.filter(|tags| *tags > 0),
            created_at_lower_limit: doc.created_at_lower_limit.filter(|limit| *limit > 0),
            supported_nips,
            name: sanitize_nip11_display_field(doc.name.as_deref(), RELAY_NIP11_MAX_NAME_BYTES),
            software: sanitize_nip11_display_field(
                doc.software.as_deref(),
                RELAY_NIP11_MAX_SOFTWARE_BYTES,
            ),
            version: sanitize_nip11_display_field(
                doc.version.as_deref(),
                RELAY_NIP11_MAX_VERSION_BYTES,
            ),
        }
    }
}

/// Sanitize untrusted NIP-11 display metadata (`name`, `software`, `version`)
/// per `docs/marmot-architecture/account-relay-health.md` §4 and R8:
/// strips non-whitespace control characters, invisible formatting characters,
/// and Unicode bidirectional overrides/isolates; collapses whitespace runs
/// (including newlines and tabs) to a single ASCII space; trims edges; and
/// truncates on a UTF-8 char boundary to at most `max_bytes`.
pub(crate) fn sanitize_nip11_display_field(raw: Option<&str>, max_bytes: usize) -> Option<String> {
    let raw = raw?;
    if max_bytes == 0 {
        return None;
    }
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut pending_space = false;
    for c in raw.chars() {
        if is_stripped_nip11_char(c) {
            continue;
        }
        if c.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            if out.len() + 1 + c.len_utf8() > max_bytes {
                break;
            }
            out.push(' ');
            pending_space = false;
        } else if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Non-whitespace control characters, Unicode `Default_Ignorable_Code_Point`
/// (including every bidirectional override/isolate, zero-width spaces/joiners,
/// and variation selectors), and interlinear annotation characters.
fn is_stripped_nip11_char(c: char) -> bool {
    (c.is_control() && !c.is_whitespace())
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

impl Nip11Fetch {
    /// `url` comes from [`resolve_relay_target`], which already cleared the dial gate.
    #[cfg(test)]
    async fn caps(&self, url: Url, allow_loopback: bool) -> Result<RelayCaps, Nip11Failure> {
        self.document(url, allow_loopback)
            .await
            .map(|document| document.caps)
    }

    /// `url` comes from [`resolve_relay_target`], which already cleared the dial gate.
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

/// Validated canonical relay key + HTTP(S) NIP-11 URL, produced only once the
/// dial gate admits the endpoint.
struct RelayTarget {
    /// Canonical relay URL matching `transport_nostr::canonical_relay` and
    /// `relay_nip11_cache.relay_url`.
    canonical_relay: String,
    /// HTTP(S) URL for the NIP-11 GET request.
    document_url: Url,
    /// Whether this URL is strictly public and safe to persist in
    /// installation-wide plaintext `shared.sqlite3` (`relay_nip11_cache`).
    /// False for URLs carrying userinfo credentials, query strings, fragments,
    /// or non-root paths (which may embed access tokens per
    /// `nostr-directory`'s `shareable_relay`); those stay in memory under
    /// their exact distinct URL key.
    persistable_in_shared_store: bool,
}

fn resolve_relay_target(
    endpoint: &str,
    policy: &RelaySafetyPolicy,
) -> Result<RelayTarget, Nip11Failure> {
    let classification = policy
        .classify_endpoints(vec![endpoint.to_owned()])
        .pop()
        .ok_or(Nip11Failure::Refused)?;
    if classification.policy != RelayEndpointPolicy::Allowed {
        return Err(Nip11Failure::Refused);
    }
    let normalized = classification
        .normalized_endpoint
        .ok_or(Nip11Failure::Refused)?;
    let mut document_url = Url::parse(&normalized).map_err(|_| Nip11Failure::Refused)?;
    let persistable_in_shared_store = document_url.username().is_empty()
        && document_url.password().is_none()
        && document_url.query().is_none()
        && document_url.fragment().is_none()
        && document_url.path() == "/";
    // The gate admits `ws://` only for a loopback relay under the dev flag.
    let scheme = match document_url.scheme() {
        "wss" => "https",
        "ws" => "http",
        _ => return Err(Nip11Failure::Refused),
    };
    document_url
        .set_scheme(scheme)
        .map_err(|()| Nip11Failure::Refused)?;
    Ok(RelayTarget {
        canonical_relay: canonical_relay(&normalized),
        document_url,
        persistable_in_shared_store,
    })
}

#[cfg(test)]
fn document_url(endpoint: &str, policy: &RelaySafetyPolicy) -> Result<Url, Nip11Failure> {
    resolve_relay_target(endpoint, policy).map(|target| target.document_url)
}

#[derive(Clone)]
struct CachedNip11Slot {
    status: Nip11FetchStatus,
    /// `Some` iff `status == Nip11FetchStatus::Available`.
    document: Option<Nip11Document>,
    fetched_at_unix: u64,
    fresh_until: Instant,
    fresh_until_unix: u64,
}

#[derive(Clone, Copy)]
struct TimedBound<T> {
    value: T,
    fresh_until: Instant,
    fresh_until_unix: u64,
}

#[derive(Default)]
struct CacheEntry {
    nip11: Option<CachedNip11Slot>,
    learned_max_event_bytes: Option<TimedBound<u64>>,
    learned_min_pow_difficulty: Option<TimedBound<u8>>,
    /// Whether `SharedStore` has already been queried for this relay since
    /// startup, avoiding repeated SQLite misses on synchronous reads.
    storage_checked: bool,
}

impl CacheEntry {
    fn eviction_deadline(&self) -> Option<Instant> {
        [
            self.nip11.as_ref().map(|slot| slot.fresh_until),
            self.learned_max_event_bytes.map(|bound| bound.fresh_until),
            self.learned_min_pow_difficulty
                .map(|bound| bound.fresh_until),
        ]
        .into_iter()
        .flatten()
        .max()
    }
}

type InFlightMap = Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>;

/// Removes an idle per-relay single-flight lock from `map` when dropped,
/// keeping cancellation and normal completion leak-free.
struct InFlightGuard {
    map: InFlightMap,
    key: String,
    lock: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl InFlightGuard {
    fn lock(&self) -> &tokio::sync::Mutex<()> {
        self.lock
            .as_deref()
            .expect("InFlightGuard lock is held until drop")
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut map = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(lock) = self.lock.take() else {
            return;
        };
        let matches = map
            .get(&self.key)
            .is_some_and(|existing| Arc::ptr_eq(existing, &lock));
        // Release this guard's Arc *while holding the map lock* so two
        // concurrent drops cannot both observe strong_count > 1 and leak.
        drop(lock);
        if matches
            && map
                .get(&self.key)
                .is_some_and(|existing| Arc::strong_count(existing) == 1)
        {
            map.remove(&self.key);
        }
    }
}

/// Each relay's NIP-11 caps, capabilities, and runtime-learned limits, cached
/// in memory and optionally backed by `shared.sqlite3` (`relay_nip11_cache`).
/// Concurrent callers for one relay share one fetch.
#[derive(Clone)]
pub(crate) struct RelayCapsCache {
    entries: Arc<Mutex<HashMap<String, CacheEntry>>>,
    in_flight: InFlightMap,
    storage: Option<SharedStorageOpener>,
    fetch: Nip11Fetch,
    learned_limit_changes: Arc<tokio::sync::watch::Sender<u64>>,
    #[cfg(feature = "test-support")]
    offline_disabled: bool,
}

impl Default for RelayCapsCache {
    fn default() -> Self {
        let (learned_limit_changes, _) = tokio::sync::watch::channel(0u64);
        Self {
            entries: Arc::default(),
            in_flight: InFlightMap::default(),
            storage: None,
            fetch: Nip11Fetch::default(),
            learned_limit_changes: Arc::new(learned_limit_changes),
            #[cfg(feature = "test-support")]
            offline_disabled: false,
        }
    }
}

impl RelayCapsCache {
    /// Construct a cache backed by a lazy `SqliteSharedStorage` opener that
    /// respects the app's terminal storage-close lifecycle.
    pub(crate) fn with_storage_opener(
        opener: impl Fn() -> Option<SqliteSharedStorage> + Send + Sync + 'static,
    ) -> Self {
        Self {
            storage: Some(Arc::new(opener)),
            ..Self::default()
        }
    }

    /// Construct a cache backed directly by an already-open
    /// `SqliteSharedStorage` (used in persistence unit tests).
    #[cfg(test)]
    pub(crate) fn with_shared_storage(storage: SqliteSharedStorage) -> Self {
        Self::with_storage_opener(move || Some(storage.clone()))
    }

    /// Offline test cache that always returns unknown (`None`) with zero DNS
    /// lookups, zero HTTP/TCP sockets, and zero SQLite I/O.
    #[cfg(feature = "test-support")]
    pub(crate) fn disabled_for_test() -> Self {
        Self {
            offline_disabled: true,
            ..Self::default()
        }
    }

    pub(crate) fn is_offline_disabled(&self) -> bool {
        #[cfg(feature = "test-support")]
        {
            self.offline_disabled
        }
        #[cfg(not(feature = "test-support"))]
        {
            false
        }
    }

    /// Subscribe to notifications fired whenever a runtime-learned `TooLarge`
    /// or `pow:` refusal changes an endpoint's effective cached limits so
    /// active account workers can re-evaluate and announce `RelayHealthChanged`.
    pub(crate) fn subscribe_learned_limit_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.learned_limit_changes.subscribe()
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
            .map(u64_to_usize_saturating)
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
                (
                    document.max_message_length.map(u64_to_usize_saturating),
                    document.max_content_length.map(u64_to_usize_saturating),
                )
            })
    }

    /// Cached `(max_message_length, max_content_length)` from a fresh in-memory
    /// NIP-11 document, read with zero network or disk I/O (mdk#3499).
    pub(crate) fn cached_advertised_event_limits_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> (Option<usize>, Option<usize>) {
        self.cached_document_in_memory_with_policy(endpoint, policy)
            .map_or((None, None), |document| {
                (
                    document.max_message_length.map(u64_to_usize_saturating),
                    document.max_content_length.map(u64_to_usize_saturating),
                )
            })
    }

    /// Whether a fresh in-memory NIP-11 document for `endpoint` advertises
    /// `limitation.auth_required: true`. Read with zero network or disk I/O.
    pub(crate) fn cached_auth_required_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> bool {
        self.cached_document_in_memory_with_policy(endpoint, policy)
            .is_some_and(|document| document.auth_required)
    }

    /// Cached runtime-learned serialized event byte upper bound from a prior
    /// `TooLarge` refusal, read strictly from memory with zero I/O.
    pub(crate) fn cached_learned_max_event_bytes_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> Option<usize> {
        if self.is_offline_disabled() {
            return None;
        }
        let target = resolve_relay_target(endpoint, policy).ok()?;
        let now = Instant::now();
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries
            .get(&target.canonical_relay)?
            .learned_max_event_bytes
            .filter(|bound| now < bound.fresh_until)
            .map(|bound| u64_to_usize_saturating(bound.value))
    }

    /// Cached minimum NIP-13 proof-of-work difficulty for `endpoint`, taking
    /// the maximum of its fresh in-memory NIP-11 `limitation.min_pow_difficulty`
    /// and any fresh difficulty learned from a `pow:` refusal. Read strictly
    /// from memory with zero network or disk I/O.
    pub(crate) fn cached_min_pow_difficulty_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> Option<u8> {
        if self.is_offline_disabled() {
            return None;
        }
        let target = resolve_relay_target(endpoint, policy).ok()?;
        let now = Instant::now();
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        effective_limits_from_entry(entries.get(&target.canonical_relay), now, None)
            .min_pow_difficulty
    }

    /// Record a NIP-13 proof-of-work difficulty learned from a relay's `pow:`
    /// refusal, keeping the highest fresh difficulty seen for `endpoint` and
    /// persisting public relay URLs to `SharedStore` without clobbering any
    /// cached NIP-11 document.
    pub(crate) fn note_min_pow_difficulty_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
        difficulty: u8,
    ) {
        if difficulty == 0 || self.is_offline_disabled() {
            return;
        }
        let Ok(target) = resolve_relay_target(endpoint, policy) else {
            return;
        };
        let now_instant = Instant::now();
        let now_unix = now_unix_secs();
        let fresh_until = now_instant + DOCUMENT_FRESH_FOR;
        let fresh_until_unix = now_unix.saturating_add(DOCUMENT_FRESH_FOR.as_secs());
        let changed = {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = effective_limits_from_entry(
                entries.get(&target.canonical_relay),
                now_instant,
                None,
            )
            .min_pow_difficulty;
            let entry = entry_for_insert(&mut entries, &target.canonical_relay);
            match &mut entry.learned_min_pow_difficulty {
                Some(existing) if now_instant < existing.fresh_until => {
                    existing.value = existing.value.max(difficulty);
                    existing.fresh_until = existing.fresh_until.max(fresh_until);
                    existing.fresh_until_unix = existing.fresh_until_unix.max(fresh_until_unix);
                }
                slot => {
                    *slot = Some(TimedBound {
                        value: difficulty,
                        fresh_until,
                        fresh_until_unix,
                    });
                }
            }
            let after =
                effective_limits_from_entry(Some(entry), now_instant, None).min_pow_difficulty;
            after != before
        };
        if target.persistable_in_shared_store {
            self.persist_learned_limits(
                &target.canonical_relay,
                now_unix,
                &LearnedRelayLimits {
                    max_event_bytes: None,
                    min_pow_difficulty: Some(LearnedRelayMinPowDifficulty {
                        min_pow_difficulty: difficulty,
                        fresh_until_unix,
                    }),
                },
            );
        }
        if changed {
            self.learned_limit_changes
                .send_modify(|generation| *generation = generation.wrapping_add(1));
        }
    }

    /// Record a serialized event byte upper bound learned from a relay's
    /// `TooLarge` refusal, tightening to the smaller fresh bound and
    /// persisting public relay URLs to `SharedStore` without clobbering any
    /// cached NIP-11 document.
    pub(crate) fn note_max_event_bytes_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
        max_event_bytes: u64,
    ) {
        if max_event_bytes == 0 || self.is_offline_disabled() {
            return;
        }
        let Ok(target) = resolve_relay_target(endpoint, policy) else {
            return;
        };
        let now_instant = Instant::now();
        let now_unix = now_unix_secs();
        let fresh_until = now_instant + DOCUMENT_FRESH_FOR;
        let fresh_until_unix = now_unix.saturating_add(DOCUMENT_FRESH_FOR.as_secs());
        let changed = {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = effective_limits_from_entry(
                entries.get(&target.canonical_relay),
                now_instant,
                None,
            )
            .max_event_bytes;
            let entry = entry_for_insert(&mut entries, &target.canonical_relay);
            match &mut entry.learned_max_event_bytes {
                Some(existing) if now_instant < existing.fresh_until => {
                    existing.value = existing.value.min(max_event_bytes);
                    existing.fresh_until = existing.fresh_until.max(fresh_until);
                    existing.fresh_until_unix = existing.fresh_until_unix.max(fresh_until_unix);
                }
                slot => {
                    *slot = Some(TimedBound {
                        value: max_event_bytes,
                        fresh_until,
                        fresh_until_unix,
                    });
                }
            }
            let after = effective_limits_from_entry(Some(entry), now_instant, None).max_event_bytes;
            after != before
        };
        if target.persistable_in_shared_store {
            self.persist_learned_limits(
                &target.canonical_relay,
                now_unix,
                &LearnedRelayLimits {
                    max_event_bytes: Some(LearnedRelayMaxEventBytes {
                        max_event_bytes,
                        fresh_until_unix,
                    }),
                    min_pow_difficulty: None,
                },
            );
        }
        if changed {
            self.learned_limit_changes
                .send_modify(|generation| *generation = generation.wrapping_add(1));
        }
    }

    /// Non-dialing read of the effective cached limits for `endpoint`,
    /// hydrating from `SharedStore` on cold start for public relay URLs and
    /// combining any deployment override, fresh NIP-11 document, and fresh
    /// runtime-learned `TooLarge` / `pow:` bounds.
    #[cfg(test)]
    pub(crate) fn cached_effective_limits_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
        deployment_max_event_bytes: Option<u64>,
    ) -> CachedEffectiveLimits {
        if self.is_offline_disabled() {
            return CachedEffectiveLimits {
                max_serialized_event_bytes: deployment_max_event_bytes,
                max_event_bytes: deployment_max_event_bytes,
                ..CachedEffectiveLimits::default()
            };
        }
        let Ok(target) = resolve_relay_target(endpoint, policy) else {
            return CachedEffectiveLimits {
                max_serialized_event_bytes: deployment_max_event_bytes,
                max_event_bytes: deployment_max_event_bytes,
                ..CachedEffectiveLimits::default()
            };
        };
        if target.persistable_in_shared_store {
            self.hydrate_from_storage_sync(&target.canonical_relay);
        }
        let now = Instant::now();
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = entries.get(&target.canonical_relay);
        effective_limits_from_entry(entry, now, deployment_max_event_bytes)
    }

    /// Non-dialing read of the full cached capability snapshot for `endpoint`,
    /// ready for `AccountRelayHealth` projection.
    pub(crate) fn cached_relay_info_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
        deployment_max_event_bytes: Option<u64>,
    ) -> CachedRelayInfo {
        if self.is_offline_disabled() {
            return CachedRelayInfo {
                max_event_bytes: deployment_max_event_bytes,
                ..CachedRelayInfo::default()
            };
        }
        let Ok(target) = resolve_relay_target(endpoint, policy) else {
            return CachedRelayInfo {
                max_event_bytes: deployment_max_event_bytes,
                ..CachedRelayInfo::default()
            };
        };
        if target.persistable_in_shared_store {
            self.hydrate_from_storage_sync(&target.canonical_relay);
        }
        let now = Instant::now();
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = entries.get(&target.canonical_relay);
        let limits = effective_limits_from_entry(entry, now, deployment_max_event_bytes);
        let fresh_slot = entry
            .and_then(|entry| entry.nip11.as_ref())
            .filter(|slot| now < slot.fresh_until);
        #[cfg(test)]
        let (status, fetched_at_unix, doc) = match fresh_slot {
            Some(slot) => (
                slot.status,
                Some(slot.fetched_at_unix),
                slot.document.as_ref(),
            ),
            None => (Nip11FetchStatus::Unknown, None, None),
        };
        #[cfg(not(test))]
        let (status, doc) = match fresh_slot {
            Some(slot) => (slot.status, slot.document.as_ref()),
            None => (Nip11FetchStatus::Unknown, None),
        };
        CachedRelayInfo {
            status,
            max_event_bytes: limits.max_event_bytes,
            max_content_length: limits.max_content_length,
            min_pow_difficulty: limits.min_pow_difficulty,
            auth_required: doc.is_some_and(|doc| doc.auth_required),
            payment_required: doc.is_some_and(|doc| doc.payment_required),
            restricted_writes: doc.is_some_and(|doc| doc.restricted_writes),
            supports_negentropy: doc.is_some_and(|doc| doc.caps.negentropy),
            #[cfg(test)]
            max_limit: doc.and_then(|doc| doc.caps.max_limit),
            #[cfg(test)]
            max_event_tags: doc.and_then(|doc| doc.max_event_tags),
            #[cfg(test)]
            created_at_lower_limit: doc.and_then(|doc| doc.created_at_lower_limit),
            #[cfg(test)]
            supported_nips: doc
                .map(|doc| doc.supported_nips.clone())
                .unwrap_or_default(),
            name: doc.and_then(|doc| doc.name.clone()),
            software: doc.and_then(|doc| doc.software.clone()),
            version: doc.and_then(|doc| doc.version.clone()),
            #[cfg(test)]
            fetched_at_unix,
        }
    }

    /// Proactively warm NIP-11 documents for up to [`MAX_WARM_RELAYS`] unique
    /// policy-allowed relays at bounded concurrency ([`WARM_CONCURRENCY`]).
    ///
    /// Skips refused relays, offline test caches, and relays that already have
    /// fresh cached entries in memory or `SharedStore`. Cancel-safe: dropping
    /// the returned future aborts in-flight HTTP fetches and cleans up
    /// single-flight locks without corrupting completed entries.
    pub(crate) async fn warm_relays_with_policy(
        &self,
        endpoints: impl IntoIterator<Item = impl AsRef<str>>,
        policy: &RelaySafetyPolicy,
    ) {
        self.warm_relays_with_refresh_lead_and_policy(endpoints, policy, Duration::ZERO)
            .await;
    }

    /// Like [`Self::warm_relays_with_policy`], but also refreshes positive
    /// (`Available`) cached NIP-11 documents whose remaining freshness is at or
    /// below `refresh_lead` so background workers renew documents before
    /// [`DOCUMENT_FRESH_FOR`] expires. Negative outcomes (`Unavailable` /
    /// `Malformed`) continue to honor their [`UNKNOWN_FRESH_FOR`] backoff.
    pub(crate) async fn warm_relays_with_refresh_lead_and_policy(
        &self,
        endpoints: impl IntoIterator<Item = impl AsRef<str>>,
        policy: &RelaySafetyPolicy,
        refresh_lead: Duration,
    ) {
        if self.is_offline_disabled() {
            return;
        }
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        for endpoint in endpoints {
            if targets.len() >= MAX_WARM_RELAYS {
                break;
            }
            let Ok(target) = resolve_relay_target(endpoint.as_ref(), policy) else {
                continue;
            };
            if seen.insert(target.canonical_relay.clone()) {
                targets.push(target);
            }
        }
        if targets.is_empty() {
            return;
        }

        // Partition against in-memory state first so already-fresh relays cost
        // neither SQLite nor HTTP I/O.
        let now = Instant::now();
        let mut unchecked_keys = Vec::new();
        let mut candidates = Vec::new();
        {
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for target in targets {
                match entries.get(&target.canonical_relay) {
                    Some(entry)
                        if entry
                            .nip11
                            .as_ref()
                            .is_some_and(|slot| slot_fresh_for_lead(slot, now, refresh_lead)) =>
                    {
                        continue;
                    }
                    Some(entry) if entry.storage_checked => {
                        candidates.push(target);
                    }
                    _ => {
                        if target.persistable_in_shared_store {
                            unchecked_keys.push(target.canonical_relay.clone());
                        }
                        candidates.push(target);
                    }
                }
            }
        }
        if candidates.is_empty() {
            return;
        }

        // Hydrate any unchecked relays in one batched SharedStore read off the
        // Tokio worker thread.
        if !unchecked_keys.is_empty()
            && let Some(opener) = self.storage.clone()
        {
            let keys_for_db = unchecked_keys.clone();
            let loaded = tokio::task::spawn_blocking(move || {
                let storage = opener()?;
                storage.get_relay_nip11_many(&keys_for_db).ok()
            })
            .await
            .ok()
            .flatten();
            if let Some(rows) = loaded {
                let now_instant = Instant::now();
                let now_unix = now_unix_secs();
                let mut entries = self
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut hydrated_keys = HashSet::with_capacity(rows.len());
                for row in rows {
                    let key = row.relay_url.clone();
                    let entry = entry_for_insert_excluding(&mut entries, &key, &hydrated_keys);
                    hydrate_row_into_entry(entry, row, now_instant, now_unix);
                    hydrated_keys.insert(key);
                }
                for key in unchecked_keys {
                    if hydrated_keys.contains(&key) {
                        continue;
                    }
                    if entries.len() < MAX_CACHED_RELAYS
                        || entries.contains_key(&key)
                        || evict_one_excluding(&mut entries, &hydrated_keys)
                    {
                        entries.entry(key).or_default().storage_checked = true;
                    }
                }
            }
        }

        // Keep only relays still missing a fresh-enough NIP-11 slot after hydration.
        let now = Instant::now();
        let to_fetch: Vec<RelayTarget> = {
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            candidates
                .into_iter()
                .filter(|target| {
                    !entries
                        .get(&target.canonical_relay)
                        .and_then(|entry| entry.nip11.as_ref())
                        .is_some_and(|slot| slot_fresh_for_lead(slot, now, refresh_lead))
                })
                .collect()
        };
        if to_fetch.is_empty() {
            return;
        }

        let allow_loopback = policy.allow_loopback();
        stream::iter(to_fetch)
            .for_each_concurrent(WARM_CONCURRENCY, |target| async move {
                let _ = self
                    .fetch_target(target, allow_loopback, refresh_lead)
                    .await;
            })
            .await;
    }

    /// Earliest proactive refresh delay for in-memory `Available` NIP-11
    /// documents among `endpoints`, targeting [`DOCUMENT_REFRESH_LEAD`] before
    /// expiry (clamped to [`MIN_PROACTIVE_REFRESH_DELAY`]). Returns `None` when
    /// no fresh `Available` documents are currently cached for `endpoints`.
    pub(crate) fn next_nip11_refresh_delay_with_policy(
        &self,
        endpoints: &[String],
        policy: &RelaySafetyPolicy,
        now: Instant,
    ) -> Option<Duration> {
        if self.is_offline_disabled() {
            return None;
        }
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let earliest_remaining = endpoints
            .iter()
            .filter_map(|endpoint| resolve_relay_target(endpoint, policy).ok())
            .filter_map(|target| entries.get(&target.canonical_relay))
            .filter_map(|entry| entry.nip11.as_ref())
            .filter(|slot| slot.status == Nip11FetchStatus::Available && now < slot.fresh_until)
            .map(|slot| slot.fresh_until.saturating_duration_since(now))
            .min()?;
        Some(
            earliest_remaining
                .saturating_sub(DOCUMENT_REFRESH_LEAD)
                .max(MIN_PROACTIVE_REFRESH_DELAY),
        )
    }

    fn cached_document_in_memory_with_policy(
        &self,
        endpoint: &str,
        policy: &RelaySafetyPolicy,
    ) -> Option<Nip11Document> {
        if self.is_offline_disabled() {
            return None;
        }
        let target = resolve_relay_target(endpoint, policy).ok()?;
        let now = Instant::now();
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = entries
            .get(&target.canonical_relay)?
            .nip11
            .as_ref()
            .filter(|slot| now < slot.fresh_until)?;
        slot.document.clone()
    }

    async fn document(&self, endpoint: &str, policy: &RelaySafetyPolicy) -> Option<Nip11Document> {
        if self.is_offline_disabled() {
            return None;
        }
        // Refused relays cost no I/O, so they take no cache entry.
        let target = match resolve_relay_target(endpoint, policy) {
            Ok(target) => target,
            Err(failure) => {
                log_unknown(failure);
                return None;
            }
        };
        self.fetch_target(target, policy.allow_loopback(), Duration::ZERO)
            .await
    }

    async fn fetch_target(
        &self,
        target: RelayTarget,
        allow_loopback: bool,
        refresh_lead: Duration,
    ) -> Option<Nip11Document> {
        // Fast path: fresh in memory.
        {
            let now = Instant::now();
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(slot) = entries
                .get(&target.canonical_relay)
                .and_then(|entry| entry.nip11.as_ref())
                .filter(|slot| slot_fresh_for_lead(slot, now, refresh_lead))
            {
                return slot.document.clone();
            }
        }

        let guard = self.acquire_in_flight(&target.canonical_relay);
        let _permit = guard.lock().lock().await;

        // Re-check after acquiring the per-relay single-flight lock.
        let needs_storage_check = {
            let now = Instant::now();
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match entries.get(&target.canonical_relay) {
                Some(entry)
                    if entry
                        .nip11
                        .as_ref()
                        .is_some_and(|slot| slot_fresh_for_lead(slot, now, refresh_lead)) =>
                {
                    return entry.nip11.as_ref().and_then(|slot| slot.document.clone());
                }
                Some(entry) => !entry.storage_checked,
                None => true,
            }
        };

        // Hydrate public relays from SharedStore off the Tokio worker thread before dialing.
        if needs_storage_check
            && target.persistable_in_shared_store
            && let Some(opener) = self.storage.clone()
        {
            let key = target.canonical_relay.clone();
            let loaded = tokio::task::spawn_blocking(move || {
                let storage = opener()?;
                storage.get_relay_nip11(&key).ok()
            })
            .await
            .ok()
            .flatten();
            if let Some(maybe_row) = loaded {
                let now_instant = Instant::now();
                let now_unix = now_unix_secs();
                let mut entries = self
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entry = entry_for_insert(&mut entries, &target.canonical_relay);
                if let Some(row) = maybe_row {
                    hydrate_row_into_entry(entry, row, now_instant, now_unix);
                } else {
                    entry.storage_checked = true;
                }
                if let Some(slot) = entry
                    .nip11
                    .as_ref()
                    .filter(|slot| slot_fresh_for_lead(slot, now_instant, refresh_lead))
                {
                    return slot.document.clone();
                }
            }
        }

        let (status, document, fresh_for) = match self
            .fetch
            .document(target.document_url, allow_loopback)
            .await
        {
            Ok(document) => (
                Nip11FetchStatus::Available,
                Some(document),
                DOCUMENT_FRESH_FOR,
            ),
            Err(failure) => {
                log_unknown(failure);
                (failure.fetch_status(), None, UNKNOWN_FRESH_FOR)
            }
        };

        let now_instant = Instant::now();
        let now_unix = now_unix_secs();
        let fresh_until = now_instant + fresh_for;
        let fresh_until_unix = now_unix.saturating_add(fresh_for.as_secs());

        {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = entry_for_insert(&mut entries, &target.canonical_relay);
            if !target.persistable_in_shared_store || self.storage.is_none() {
                entry.storage_checked = true;
            }
            entry.nip11 = Some(CachedNip11Slot {
                status,
                document: document.clone(),
                fetched_at_unix: now_unix,
                fresh_until,
                fresh_until_unix,
            });
        }

        if target.persistable_in_shared_store
            && let Some(opener) = self.storage.clone()
        {
            let storage_status = match (status, document.as_ref()) {
                (Nip11FetchStatus::Available, Some(doc)) => {
                    RelayNip11Status::Available(doc.to_storage())
                }
                (Nip11FetchStatus::Malformed, _) => RelayNip11Status::Malformed,
                _ => RelayNip11Status::Unavailable,
            };
            let record = CachedRelayNip11 {
                relay_url: target.canonical_relay,
                status: storage_status,
                fetched_at_unix: now_unix,
                fresh_until_unix,
                // Leaving learned_limits empty tells upsert_relay_nip11 to
                // preserve any persisted runtime-learned limits.
                learned_limits: LearnedRelayLimits::default(),
            };
            let _ = tokio::task::spawn_blocking(move || {
                let Some(storage) = opener() else {
                    return;
                };
                if storage.upsert_relay_nip11(&record).is_err() {
                    tracing::debug!(
                        target: "marmot_app::relay_caps",
                        method = "fetch_target",
                        "failed to persist relay nip11 cache record"
                    );
                }
            })
            .await;
        }

        document
    }

    fn acquire_in_flight(&self, key: &str) -> InFlightGuard {
        let mut map = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lock = map.entry(key.to_owned()).or_default().clone();
        InFlightGuard {
            map: Arc::clone(&self.in_flight),
            key: key.to_owned(),
            lock: Some(lock),
        }
    }

    /// Synchronously hydrate one relay's persisted NIP-11 and learned limits
    /// from `SharedStore` on its first lookup after startup.
    fn hydrate_from_storage_sync(&self, canonical_relay: &str) {
        if self.is_offline_disabled() {
            return;
        }
        let Some(opener) = self.storage.as_ref() else {
            return;
        };
        {
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if entries
                .get(canonical_relay)
                .is_some_and(|entry| entry.storage_checked)
            {
                return;
            }
        }
        let Some(storage) = opener() else {
            return;
        };
        let Ok(maybe_row) = storage.get_relay_nip11(canonical_relay) else {
            tracing::debug!(
                target: "marmot_app::relay_caps",
                method = "hydrate_from_storage_sync",
                "failed to read relay nip11 cache record"
            );
            return;
        };
        let now_instant = Instant::now();
        let now_unix = now_unix_secs();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = entry_for_insert(&mut entries, canonical_relay);
        if let Some(row) = maybe_row {
            hydrate_row_into_entry(entry, row, now_instant, now_unix);
        } else {
            entry.storage_checked = true;
        }
    }

    fn persist_learned_limits(
        &self,
        canonical_relay: &str,
        now_unix: u64,
        limits: &LearnedRelayLimits,
    ) {
        let Some(opener) = self.storage.as_ref() else {
            return;
        };
        let Some(storage) = opener() else {
            return;
        };
        if storage
            .note_learned_relay_limits(canonical_relay, now_unix, limits)
            .is_err()
        {
            tracing::debug!(
                target: "marmot_app::relay_caps",
                method = "persist_learned_limits",
                "failed to persist runtime-learned relay limits"
            );
        }
    }
}

fn slot_fresh_for_lead(slot: &CachedNip11Slot, now: Instant, refresh_lead: Duration) -> bool {
    if slot.status == Nip11FetchStatus::Available && !refresh_lead.is_zero() {
        now.checked_add(refresh_lead)
            .is_some_and(|cutoff| cutoff < slot.fresh_until)
    } else {
        now < slot.fresh_until
    }
}

fn effective_limits_from_entry(
    entry: Option<&CacheEntry>,
    now: Instant,
    deployment_max_event_bytes: Option<u64>,
) -> CachedEffectiveLimits {
    let doc = entry
        .and_then(|entry| entry.nip11.as_ref())
        .filter(|slot| now < slot.fresh_until)
        .and_then(|slot| slot.document.as_ref());
    let max_message_length = doc.and_then(|doc| doc.max_message_length);
    let max_content_length = doc.and_then(|doc| doc.max_content_length);
    let message_event_limit =
        max_message_length.map(|length| length.saturating_sub(EVENT_MESSAGE_FRAMING_BYTES));
    let learned_max_event_bytes = entry
        .and_then(|entry| entry.learned_max_event_bytes)
        .filter(|bound| now < bound.fresh_until)
        .map(|bound| bound.value);
    #[cfg(test)]
    let max_serialized_event_bytes = [
        deployment_max_event_bytes,
        message_event_limit,
        learned_max_event_bytes,
    ]
    .into_iter()
    .flatten()
    .min();
    let max_event_bytes = [
        deployment_max_event_bytes,
        message_event_limit,
        max_content_length,
        learned_max_event_bytes,
    ]
    .into_iter()
    .flatten()
    .min();
    let advertised_pow = doc.and_then(|doc| doc.min_pow_difficulty);
    let learned_pow = entry
        .and_then(|entry| entry.learned_min_pow_difficulty)
        .filter(|bound| now < bound.fresh_until)
        .map(|bound| bound.value);
    let min_pow_difficulty = match (advertised_pow, learned_pow) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    CachedEffectiveLimits {
        #[cfg(test)]
        max_serialized_event_bytes,
        max_event_bytes,
        #[cfg(test)]
        max_message_length,
        max_content_length,
        #[cfg(test)]
        learned_max_event_bytes,
        min_pow_difficulty,
    }
}

fn hydrate_row_into_entry(
    entry: &mut CacheEntry,
    row: CachedRelayNip11,
    now_instant: Instant,
    now_unix: u64,
) {
    entry.storage_checked = true;

    if let Some(learned) = row.learned_limits.max_event_bytes
        && learned.max_event_bytes > 0
        && now_unix < learned.fresh_until_unix
    {
        let remaining =
            Duration::from_secs(learned.fresh_until_unix - now_unix).min(DOCUMENT_FRESH_FOR);
        let hydrated = TimedBound {
            value: learned.max_event_bytes,
            fresh_until: now_instant + remaining,
            fresh_until_unix: learned.fresh_until_unix,
        };
        match &mut entry.learned_max_event_bytes {
            Some(existing) if now_instant < existing.fresh_until => {
                existing.value = existing.value.min(hydrated.value);
                existing.fresh_until = existing.fresh_until.max(hydrated.fresh_until);
                existing.fresh_until_unix =
                    existing.fresh_until_unix.max(hydrated.fresh_until_unix);
            }
            slot => *slot = Some(hydrated),
        }
    }

    if let Some(learned) = row.learned_limits.min_pow_difficulty
        && learned.min_pow_difficulty > 0
        && now_unix < learned.fresh_until_unix
    {
        let remaining =
            Duration::from_secs(learned.fresh_until_unix - now_unix).min(DOCUMENT_FRESH_FOR);
        let hydrated = TimedBound {
            value: learned.min_pow_difficulty,
            fresh_until: now_instant + remaining,
            fresh_until_unix: learned.fresh_until_unix,
        };
        match &mut entry.learned_min_pow_difficulty {
            Some(existing) if now_instant < existing.fresh_until => {
                existing.value = existing.value.max(hydrated.value);
                existing.fresh_until = existing.fresh_until.max(hydrated.fresh_until);
                existing.fresh_until_unix =
                    existing.fresh_until_unix.max(hydrated.fresh_until_unix);
            }
            slot => *slot = Some(hydrated),
        }
    }

    if matches!(row.status, RelayNip11Status::Unfetched) || now_unix >= row.fresh_until_unix {
        return;
    }

    let should_apply_nip11 = match entry.nip11.as_ref() {
        Some(existing) if now_instant < existing.fresh_until => {
            row.fetched_at_unix > existing.fetched_at_unix
        }
        Some(existing) => {
            row.fetched_at_unix > existing.fetched_at_unix
                || row.fresh_until_unix > existing.fresh_until_unix
        }
        None => true,
    };
    if !should_apply_nip11 {
        return;
    }

    let (status, document, max_ttl) = match row.status {
        RelayNip11Status::Available(doc) => (
            Nip11FetchStatus::Available,
            Some(Nip11Document::from_storage(doc)),
            DOCUMENT_FRESH_FOR,
        ),
        RelayNip11Status::Unavailable => (Nip11FetchStatus::Unavailable, None, UNKNOWN_FRESH_FOR),
        RelayNip11Status::Malformed => (Nip11FetchStatus::Malformed, None, UNKNOWN_FRESH_FOR),
        RelayNip11Status::Unfetched => return,
    };
    let remaining = Duration::from_secs(row.fresh_until_unix - now_unix).min(max_ttl);
    entry.nip11 = Some(CachedNip11Slot {
        status,
        document,
        fetched_at_unix: row.fetched_at_unix,
        fresh_until: now_instant + remaining,
        fresh_until_unix: row.fresh_until_unix,
    });
}

fn entry_for_insert<'a>(
    entries: &'a mut HashMap<String, CacheEntry>,
    key: &str,
) -> &'a mut CacheEntry {
    if !entries.contains_key(key) {
        while entries.len() >= MAX_CACHED_RELAYS && evict_one(entries) {}
    }
    entries.entry(key.to_owned()).or_default()
}

fn entry_for_insert_excluding<'a>(
    entries: &'a mut HashMap<String, CacheEntry>,
    key: &str,
    protected: &HashSet<String>,
) -> &'a mut CacheEntry {
    if !entries.contains_key(key) {
        while entries.len() >= MAX_CACHED_RELAYS && evict_one_excluding(entries, protected) {}
    }
    entries.entry(key.to_owned()).or_default()
}

/// Drops the entry due soonest (or one with no fresh deadline) and reports
/// whether an entry was dropped.
fn evict_one(entries: &mut HashMap<String, CacheEntry>) -> bool {
    evict_one_excluding(entries, &HashSet::new())
}

/// Drops the entry due soonest (or one with no fresh deadline), skipping any
/// `protected` keys from the current batch, and reports whether an entry was
/// dropped.
fn evict_one_excluding(
    entries: &mut HashMap<String, CacheEntry>,
    protected: &HashSet<String>,
) -> bool {
    let victim = entries
        .iter()
        .filter(|(endpoint, _)| !protected.contains(endpoint.as_str()))
        .min_by_key(|(_, entry)| entry.eviction_deadline())
        .map(|(endpoint, _)| endpoint.clone());
    victim.is_some_and(|endpoint| entries.remove(&endpoint).is_some())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn u64_to_usize_saturating(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

fn log_unknown(failure: Nip11Failure) {
    tracing::debug!(
        target: "marmot_app::relay_caps",
        method = "caps",
        outcome = failure.label(),
        "relay information document unavailable; its caps and limits are unknown"
    );
}

#[cfg(test)]
mod tests;

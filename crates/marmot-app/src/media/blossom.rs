use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD;
use bytes::Bytes;
use futures::future::BoxFuture;
use nostr::prelude::{
    EventBuilder, FinalizeUnsignedEvent, Keys, Kind, SecretKey, Tag, Timestamp as NostrTimestamp,
};
use serde::Deserialize;
use transport_nostr_peeler::MarmotNostrSigner;
use url::{Host, Url};

use super::AttachmentDownloadFailure;
use super::attachment_resume::BODY_IDLE_TIMEOUT;
use super::attachment_resume::NetworkPollError;
use super::audit::{
    DownloadObservationHandle, classify_download_error, classify_download_failure,
    classify_http_status_failure, clear_download_attempt_outcome, record_download_endpoint,
    record_download_failure_category, record_download_http_status,
};
use super::host_safety::{
    is_loopback_host, parse_profile_image_fetch_url, parse_profile_image_redirect_url,
    reject_non_public_ip, validate_blossom_fetch_url, validate_blossom_fetch_url_with_max_len,
    validate_ratchet_tree_fetch_url,
};
use super::upload_retry::UploadFailure;
use crate::performance_timer::PerformanceTimer;
use crate::{AppError, unix_now_seconds};
use marmot_forensics::AttachmentFailureCategory;
use marmot_observability::AppPerformanceOperation;
use marmot_observability::PerformanceRecorder;

use cgka_traits::RATCHET_TREE_MAX_LOCATOR_VALUE_LEN;
use cgka_traits::app_components::{BLOSSOM_LOCATOR_KIND_V1, ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN};

const BLOSSOM_UPLOAD_AUTH_TTL: Duration = Duration::from_secs(10 * 60);
/// How long Blossom authorization waits for the account's signer before it
/// gives up: a backstop for a signer that never answers, which would otherwise
/// hold the transfer, its media permit and its staging open forever
/// (mdk#4141). It outlasts the approval windows signers give the user
/// (Amber's 120 s, a NIP-46 request's 90 s), so a slow approval still counts.
pub(crate) const BLOSSOM_AUTH_SIGN_WAIT: Duration = Duration::from_secs(180);
/// How long one Blossom delete may take.
const BLOSSOM_DELETE_TIMEOUT: Duration = Duration::from_secs(60);
const BLOSSOM_UPLOAD_CONTENT_TYPE: &str = "application/octet-stream";
const MAX_BLOSSOM_ERROR_BODY_BYTES: u64 = 1024;
pub(crate) const MAX_BLOSSOM_DESCRIPTOR_BYTES: u64 = 16 * 1024;
const MEDIA_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const MEDIA_HTTP_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MEDIA_HTTP_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
const MEDIA_BLOB_TRANSFER_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const FILE_UPLOAD_MIN_BYTES_PER_SECOND: u64 = 256 * 1024;

pub(super) fn file_upload_timeout(body_len: u64) -> Duration {
    MEDIA_BLOB_TRANSFER_TIMEOUT.max(Duration::from_secs(
        body_len.div_ceil(FILE_UPLOAD_MIN_BYTES_PER_SECOND),
    ))
}

/// Aggregate time budget for all best-effort deployment media mirrors across
/// one upload batch, so stalled deployment mirror servers cannot stall a group
/// send that waits for them or push byte uploads past
/// `APP_RUNTIME_WORKER_RESPONSE_WAIT`, nor keep a background copy running.
pub(super) const BEST_EFFORT_MIRROR_BATCH_BUDGET: Duration = Duration::from_secs(30);
/// How many batches one transport copies in the background at a time.
const BACKGROUND_MIRROR_BATCHES: usize = 2;
const BEST_EFFORT_MIRROR_ATTEMPT_FLOOR: Duration = Duration::from_secs(10);

/// Per-attempt cap for a best-effort deployment media mirror PUT, before
/// clamping to the batch's remaining mirror budget and fair-share split.
pub(super) fn best_effort_mirror_attempt_timeout(body_len: u64) -> Duration {
    BEST_EFFORT_MIRROR_ATTEMPT_FLOOR
        .saturating_add(Duration::from_secs(
            body_len.div_ceil(FILE_UPLOAD_MIN_BYTES_PER_SECOND),
        ))
        .min(BEST_EFFORT_MIRROR_BATCH_BUDGET)
}

const RATCHET_TREE_UPLOAD_TIMEOUT_FLOOR: Duration = Duration::from_secs(60);
const RATCHET_TREE_UPLOAD_MIN_BYTES_PER_SECOND: u64 = 64 * 1024;

/// How long one ratchet-tree upload may take: a minute, plus a second per
/// 64 KiB. Every caller (a founding create, an invite, a sibling add, a
/// `ReInit`'s Phase 2 from maintenance) holds its account's worker for the
/// upload and tries up to two endpoints, so a stalled endpoint must not hold
/// the worker for the 15-minute floor a media file gets (mdk#4199).
pub(super) fn ratchet_tree_upload_timeout(body_len: u64) -> Duration {
    RATCHET_TREE_UPLOAD_TIMEOUT_FLOOR.saturating_add(Duration::from_secs(
        body_len.div_ceil(RATCHET_TREE_UPLOAD_MIN_BYTES_PER_SECOND),
    ))
}

/// The default limit to which Linux grows the send buffer of a connection.
const UPLOAD_SEND_BUFFER_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// How long an upload that handed over `sent` bytes may wait for the next
/// chunk to leave or for the answer. A chunk handed over is not sent yet: the
/// last ones wait in the send buffer, so a slow uplink gets the time to drain
/// it at the rate a ratchet-tree upload is allowed.
fn upload_idle_timeout(sent: u64) -> Duration {
    ratchet_tree_upload_timeout(sent.min(UPLOAD_SEND_BUFFER_MAX_BYTES))
}

/// Resolves once the body stops moving. `progress` carries the bytes handed
/// over so far.
pub(super) async fn upload_stalled(mut progress: tokio::sync::watch::Receiver<u64>) -> AppError {
    // Connection/setup remains bounded by the request deadline. Start the
    // body-idle clock only after the first non-empty chunk is consumed.
    if progress.changed().await.is_err() {
        return AppError::MediaUploadTimedOut;
    }
    loop {
        let idle = upload_idle_timeout(*progress.borrow_and_update());
        match tokio::time::timeout(idle, progress.changed()).await {
            Ok(Ok(())) => {}
            _ => return AppError::MediaUploadTimedOut,
        }
    }
}

/// A candidate that cannot resolve, connect, return headers, and yield its first
/// body bytes within this bound gives the next ordered locator a chance. The
/// candidate transfer deadline and read-idle timeout govern an active body.
pub(super) const BLOSSOM_CANDIDATE_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Preserve a bounded tail for another locator without returning to equal
/// division, which can terminate a healthy progressing large transfer.
const BLOSSOM_FALLBACK_RESERVE_MAX: Duration = Duration::from_secs(30);
/// Reusing a pinned client inside this lease amortizes DNS and TLS setup without
/// turning one resolution result into a process-lifetime routing decision.
const BLOSSOM_ADDRESS_LEASE: Duration = Duration::from_secs(60);
const BLOSSOM_RETRY_BACKOFF: Duration = Duration::from_millis(500);
const BLOSSOM_ORIGIN_CACHE_LIMIT: usize = 32;
const BLOSSOM_REDIRECT_LIMIT: usize = 5;
/// Bounded dedicated OS-thread pools for system DNS lookups, kept separate from
/// Tokio's blocking pool so stalled `getaddrinfo` calls cannot starve staging
/// cleanup or SQLite writes, and split between Blossom transfers and
/// profile-image fetches so untrusted avatar hosts cannot starve Blossom
/// uploads or downloads (`mdk#4148`).
const BLOSSOM_DNS_POOL_LIMIT: usize = 8;
const PROFILE_DNS_POOL_LIMIT: usize = 8;
/// Largest encrypted media blob this implementation will upload or download.
///
/// The encrypted-media wire format has no 64 MiB protocol limit. Keep this
/// implementation bound finite for resource safety while allowing release APKs
/// and other substantial application artifacts.
pub const MAX_ENCRYPTED_MEDIA_BLOB_BYTES: u64 = 512 * 1024 * 1024;

pub(super) type DnsResolver =
    Arc<dyn Fn(String, u16) -> BoxFuture<'static, Result<Vec<SocketAddr>, AppError>> + Send + Sync>;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
enum MediaHttpKind {
    Download,
    Upload,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct MediaOrigin {
    scheme: String,
    host: String,
    port: u16,
    kind: MediaHttpKind,
}

impl MediaOrigin {
    fn from_url(url: &Url, kind: MediaHttpKind) -> Result<Self, AppError> {
        let host = url
            .host_str()
            .ok_or_else(|| AppError::BlobStore("Blossom URL is missing a host".into()))?
            .to_ascii_lowercase();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| AppError::BlobStore("Blossom URL is missing a fetch port".into()))?;
        Ok(Self {
            scheme: url.scheme().to_owned(),
            host,
            port,
            kind,
        })
    }
}

/// One origin's vetted address set and how long it holds. The connection
/// pool is the transport's shared client, which reaches these addresses
/// through its [`VettedMediaResolver`].
struct CachedMediaClient {
    client: reqwest::Client,
    pin: Option<(String, Vec<SocketAddr>)>,
    expires_at: Instant,
}

/// The address sets a transport vetted, by lowercase domain, which its
/// shared clients' resolver serves (mdk#3805).
type VettedPins = Arc<StdMutex<HashMap<String, Vec<SocketAddr>>>>;

/// The dial-safety resolver behind every shared media client (mdk#3805):
/// it answers a name with the address set the transport vetted for it, or
/// resolves the name itself when none is held, and vets every address it
/// returns under its own loopback policy before reqwest may dial it, so the
/// connection goes only to a vetted address (no rebind window). Loopback is
/// admitted only for a loopback name (`localhost` or a loopback literal) on a
/// client built for the explicit dev flag. It never answers with an empty
/// set: under a SOCKS proxy that would fall back to proxy-side DNS. Literal
/// IP hosts skip DNS on a direct connection, so the transport vets them
/// before it hands a client out.
struct VettedMediaResolver {
    pins: VettedPins,
    allow_loopback: bool,
    /// Resolves a name no pin holds: the transport's own resolver, so an
    /// injected one answers every lookup its clients make.
    resolver: DnsResolver,
}

#[derive(Debug)]
struct UnsafeMediaAddress(String);

impl std::fmt::Display for UnsafeMediaAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unsafe media host address: {}", self.0)
    }
}

impl std::error::Error for UnsafeMediaAddress {}

impl reqwest::dns::Resolve for VettedMediaResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        // A SOCKS connection resolves IP literals here too, bracketed for IPv6.
        let literal = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(&host)
            .parse::<IpAddr>()
            .ok();
        let loopback_name = match literal {
            Some(ip) => ip.is_loopback(),
            None => is_loopback_host(Host::Domain(&host)),
        };
        let allow_loopback = self.allow_loopback && loopback_name;
        let pinned = self
            .pins
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&host)
            .cloned();
        let resolver = self.resolver.clone();
        Box::pin(async move {
            let addrs = match (pinned, literal) {
                (Some(addrs), _) => addrs,
                (None, Some(ip)) => vec![SocketAddr::new(ip, 0)],
                (None, None) => resolver(host, 0)
                    .await
                    .map_err(|error| error.to_string())?
                    .into_iter()
                    .map(|addr| SocketAddr::new(addr.ip(), 0))
                    .collect(),
            };
            if addrs.is_empty() {
                return Err("media host DNS lookup returned no addresses".into());
            }
            for addr in &addrs {
                reject_non_public_ip(addr.ip(), allow_loopback)
                    .map_err(|err| UnsafeMediaAddress(err.to_string()))?;
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// How a set of shared media clients holds connections.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MediaPooling {
    /// One account transport's pools: keep-alive connections and TLS
    /// sessions are reused within the transport, never across transports.
    Transport,
    /// No account owns the fetch: nothing outlives a request, neither an
    /// idle connection nor a TLS session ticket, so two callers' fetches
    /// can never be linked by a shared connection.
    Unpooled,
}

fn dedup_addrs_preserving_order(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    addrs
        .into_iter()
        .filter(|addr| seen.insert(*addr))
        .collect()
}

/// The shared media clients of one transport (or of the account-less
/// profile-image fetch): one client per timeout profile and loopback policy,
/// built once, each dialing only through a [`VettedMediaResolver`] over the
/// same vetted address sets (mdk#3805). Rebuilding a client per request or
/// redirect re-parsed the TLS roots and dropped every pooled connection.
struct SharedMediaClients {
    pins: VettedPins,
    clients: StdMutex<HashMap<(Option<Duration>, bool), reqwest::Client>>,
    resolver: DnsResolver,
    pooling: MediaPooling,
    /// The clients built, and so connection pools, for tests.
    #[cfg(test)]
    built: std::sync::atomic::AtomicUsize,
}

impl SharedMediaClients {
    fn new(resolver: DnsResolver, pooling: MediaPooling) -> Self {
        Self {
            pins: VettedPins::default(),
            clients: StdMutex::new(HashMap::new()),
            resolver,
            pooling,
            #[cfg(test)]
            built: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Hold `pin` as the vetted address set its domain's connections use.
    /// Ports are dropped: a pin names addresses, and the request's URL names
    /// the port, so a set vetted for one port never sends another URL of the
    /// same host to it.
    fn pin(&self, pin: Option<&(String, Vec<SocketAddr>)>) {
        let Some((domain, addrs)) = pin else {
            return;
        };
        let addrs =
            dedup_addrs_preserving_order(addrs.iter().map(|addr| SocketAddr::new(addr.ip(), 0)));
        let mut pins = self
            .pins
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !pins.contains_key(domain)
            && pins.len() >= BLOSSOM_ORIGIN_CACHE_LIMIT
            && let Some(evicted) = pins.keys().next().cloned()
        {
            // An evicted domain is pinned again by its next client handout,
            // and resolved and vetted by the resolver meanwhile.
            pins.remove(&evicted);
        }
        pins.insert(domain.clone(), addrs);
    }

    /// The shared client for `read_timeout` and `allow_loopback`, and
    /// whether this call built it.
    fn client(
        &self,
        read_timeout: Option<Duration>,
        allow_loopback: bool,
    ) -> Result<(reqwest::Client, bool), AppError> {
        let mut clients = self
            .clients
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(client) = clients.get(&(read_timeout, allow_loopback)) {
            return Ok((client.clone(), false));
        }
        let client = build_shared_media_http_client(
            VettedMediaResolver {
                pins: self.pins.clone(),
                allow_loopback,
                resolver: self.resolver.clone(),
            },
            read_timeout,
            self.pooling,
        )?;
        clients.insert((read_timeout, allow_loopback), client.clone());
        #[cfg(test)]
        self.built.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok((client, true))
    }
}

struct MediaOriginSlot {
    generation: Arc<tokio::sync::Mutex<Option<CachedMediaClient>>>,
    last_used: Instant,
}

struct BlossomHttpTransportInner {
    origins: StdMutex<HashMap<MediaOrigin, MediaOriginSlot>>,
    resolver: DnsResolver,
    /// This transport's Blossom connection pools: never shared with another
    /// transport, so one account's transfers never share another's
    /// connections.
    clients: SharedMediaClients,
    /// Separate connection pools, pin cache, and fallback DNS resolver for
    /// profile-image fetches so evicted avatar pins never fall back onto the
    /// Blossom DNS pool (`mdk#4148`).
    profile_clients: SharedMediaClients,
    background_mirrors: Arc<tokio::sync::Semaphore>,
}

/// Per-account HTTP setup shared by compatible Blossom transfers.
///
/// Every origin holds one vetted address set. Expiry repeats DNS resolution
/// and vetting; the transport's shared client then dials the newly vetted
/// set, keeping its connection pool (mdk#3805).
#[derive(Clone)]
pub(crate) struct BlossomHttpTransport {
    inner: Arc<BlossomHttpTransportInner>,
    pub(super) allow_loopback_http: bool,
    address_lease: Duration,
    candidate_startup_timeout: Duration,
    transfer_timeout: Duration,
    pub(super) read_timeout: Duration,
    kind: MediaHttpKind,
    download_limit: u64,
    pub(super) resume: Option<Arc<super::attachment_resume::AttachmentResume>>,
}

impl BlossomHttpTransport {
    pub(crate) fn with_resume(
        mut self,
        resume: Arc<super::attachment_resume::AttachmentResume>,
    ) -> Self {
        if resume.automatic {
            self.transfer_timeout = self
                .transfer_timeout
                .min(super::attachment_resume::AUTOMATIC_TRANSFER_TIMEOUT);
        }
        self.resume = Some(resume);
        self
    }
    pub(crate) fn with_download_limit(mut self, limit: u64) -> Self {
        self.download_limit = limit.min(MAX_ENCRYPTED_MEDIA_BLOB_BYTES);
        self
    }

    /// A slot for one batch to be copied in the background; `None` while all
    /// are taken.
    pub(super) fn background_mirror_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.inner
            .background_mirrors
            .clone()
            .try_acquire_owned()
            .ok()
    }

    pub(super) fn with_file_download_timeout(mut self, timeout: Duration) -> Self {
        self.transfer_timeout = self.transfer_timeout.min(timeout);
        self
    }

    /// Create the production transport policy with bounded startup, transfer,
    /// cache lifetime, and origin count.
    pub(crate) fn new(allow_loopback_http: bool) -> Self {
        Self::with_policy(
            allow_loopback_http,
            BLOSSOM_ADDRESS_LEASE,
            BLOSSOM_CANDIDATE_STARTUP_TIMEOUT,
            MEDIA_BLOB_TRANSFER_TIMEOUT,
            system_dns_resolver(),
            profile_dns_resolver(),
        )
    }

    /// Build one transport from an explicit policy while preserving the same
    /// origin-isolation and address-vetting path used in production.
    fn with_policy(
        allow_loopback_http: bool,
        address_lease: Duration,
        candidate_startup_timeout: Duration,
        transfer_timeout: Duration,
        resolver: DnsResolver,
        profile_resolver: DnsResolver,
    ) -> Self {
        Self {
            inner: Arc::new(BlossomHttpTransportInner {
                origins: StdMutex::new(HashMap::new()),
                clients: SharedMediaClients::new(resolver.clone(), MediaPooling::Transport),
                profile_clients: SharedMediaClients::new(profile_resolver, MediaPooling::Transport),
                resolver,
                background_mirrors: Arc::new(tokio::sync::Semaphore::new(
                    BACKGROUND_MIRROR_BATCHES,
                )),
            }),
            allow_loopback_http,
            address_lease,
            candidate_startup_timeout,
            transfer_timeout,
            read_timeout: BODY_IDLE_TIMEOUT,
            kind: MediaHttpKind::Download,
            download_limit: MAX_ENCRYPTED_MEDIA_BLOB_BYTES,
            resume: None,
        }
    }

    #[cfg(test)]
    /// Override cache and startup bounds while retaining the production
    /// transfer deadline and resolver.
    pub(super) fn for_test(
        allow_loopback_http: bool,
        address_lease: Duration,
        candidate_startup_timeout: Duration,
    ) -> Self {
        Self::with_policy(
            allow_loopback_http,
            address_lease,
            candidate_startup_timeout,
            MEDIA_BLOB_TRANSFER_TIMEOUT,
            system_dns_resolver(),
            profile_dns_resolver(),
        )
    }

    #[cfg(test)]
    /// Override all timing bounds for deterministic deadline regression tests.
    pub(super) fn for_test_with_transfer_timeout(
        allow_loopback_http: bool,
        address_lease: Duration,
        candidate_startup_timeout: Duration,
        transfer_timeout: Duration,
    ) -> Self {
        Self::with_policy(
            allow_loopback_http,
            address_lease,
            candidate_startup_timeout,
            transfer_timeout,
            system_dns_resolver(),
            profile_dns_resolver(),
        )
    }

    #[cfg(test)]
    /// Scale the download client's idle bound without changing the production policy.
    pub(super) fn with_read_timeout_for_test(mut self, read_timeout: Duration) -> Self {
        self.read_timeout = read_timeout;
        self
    }

    #[cfg(feature = "media-benchmarks")]
    /// Scale production deadlines for repeatable wall-clock regression benchmarks.
    pub(super) fn for_benchmark(
        candidate_startup_timeout: Duration,
        transfer_timeout: Duration,
    ) -> Self {
        Self::with_policy(
            true,
            BLOSSOM_ADDRESS_LEASE,
            candidate_startup_timeout,
            transfer_timeout,
            system_dns_resolver(),
            profile_dns_resolver(),
        )
    }

    #[cfg(test)]
    /// Inject a resolver so tests can prove that expired origin leases are
    /// resolved and vetted again.
    pub(crate) fn for_test_with_resolver(
        allow_loopback_http: bool,
        address_lease: Duration,
        candidate_startup_timeout: Duration,
        resolver: DnsResolver,
    ) -> Self {
        Self::for_test_with_resolvers(
            allow_loopback_http,
            address_lease,
            candidate_startup_timeout,
            resolver.clone(),
            resolver,
        )
    }

    #[cfg(test)]
    /// Inject separate Blossom and profile-image resolvers for pool-isolation tests.
    pub(crate) fn for_test_with_resolvers(
        allow_loopback_http: bool,
        address_lease: Duration,
        candidate_startup_timeout: Duration,
        resolver: DnsResolver,
        profile_resolver: DnsResolver,
    ) -> Self {
        Self::with_policy(
            allow_loopback_http,
            address_lease,
            candidate_startup_timeout,
            MEDIA_BLOB_TRANSFER_TIMEOUT,
            resolver,
            profile_resolver,
        )
    }

    /// Return a client pinned to a currently vetted address set for the URL's
    /// exact origin, refreshing it when the bounded lease expires.
    pub(super) async fn client_for_url(&self, url: &Url) -> Result<reqwest::Client, AppError> {
        self.client_for_url_with_max_len(url, ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN)
            .await
    }

    pub(super) async fn client_for_url_with_max_len(
        &self,
        url: &Url,
        max_len: usize,
    ) -> Result<reqwest::Client, AppError> {
        validate_blossom_fetch_url_with_max_len(url, self.allow_loopback_http, max_len)
            .map_err(|err| AppError::UnsafeMediaFetch(format!("unsafe Blossom URL: {err}")))?;
        let origin = MediaOrigin::from_url(url, self.kind)?;
        let generation = {
            let now = Instant::now();
            let mut origins = self
                .inner
                .origins
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !origins.contains_key(&origin)
                && origins.len() >= BLOSSOM_ORIGIN_CACHE_LIMIT
                && let Some(oldest) = origins
                    .iter()
                    .min_by_key(|(_, slot)| slot.last_used)
                    .map(|(origin, _)| origin.clone())
            {
                origins.remove(&oldest);
            }
            let slot = origins.entry(origin).or_insert_with(|| MediaOriginSlot {
                generation: Arc::new(tokio::sync::Mutex::new(None)),
                last_used: now,
            });
            slot.last_used = now;
            slot.generation.clone()
        };

        let lookup_deadline = tokio::time::Instant::now() + self.candidate_startup_timeout;
        let mut generation = tokio::time::timeout_at(lookup_deadline, generation.lock())
            .await
            .map_err(|_| AppError::BlobStore("media host DNS lookup failed".into()))?;
        let now = Instant::now();
        if let Some(cached) = generation.as_ref()
            && cached.expires_at > now
        {
            // The pin table is bounded apart from the origins: put back a
            // pin evicted since, so the client dials this vetted set.
            self.inner.clients.pin(cached.pin.as_ref());
            return Ok(cached.client.clone());
        }
        if tokio::time::Instant::now() >= lookup_deadline {
            return Err(AppError::BlobStore("media host DNS lookup failed".into()));
        }

        let allow_loopback = url.scheme() == "http"
            && self.allow_loopback_http
            && url.host().map(is_loopback_host).unwrap_or(false);
        let mut pin = tokio::time::timeout_at(
            lookup_deadline,
            resolve_media_host_with(url, allow_loopback, &self.inner.resolver),
        )
        .await
        .map_err(|_| AppError::BlobStore("media host DNS lookup failed".into()))??;
        if let Some((_, addresses)) = &mut pin {
            *addresses = dedup_addrs_preserving_order(std::mem::take(addresses));
        }
        let expires_at = Instant::now() + self.address_lease;
        if let Some(cached) = generation.as_mut()
            && cached.pin == pin
        {
            cached.expires_at = expires_at;
            self.inner.clients.pin(cached.pin.as_ref());
            return Ok(cached.client.clone());
        }
        let read_timeout = match self.kind {
            MediaHttpKind::Download => Some(self.read_timeout),
            MediaHttpKind::Upload => None,
        };
        // Vetted before the client is handed out, so the pooled client dials
        // only this set for the domain from here on.
        self.inner.clients.pin(pin.as_ref());
        let (client, _built) = self.inner.clients.client(read_timeout, allow_loopback)?;
        *generation = Some(CachedMediaClient {
            client: client.clone(),
            pin,
            expires_at,
        });
        Ok(client)
    }

    #[cfg(test)]
    /// Count the shared clients, and so connection pools, this transport built.
    ///
    /// hyper hands a finished HTTP/1 connection back to its pool from a spawned
    /// task, so a request sent right after a response can dial a second socket
    /// through the same pool. Accepted-socket counts cannot prove pool reuse.
    pub(super) fn pools_built(&self) -> usize {
        self.inner
            .clients
            .built
            .load(std::sync::atomic::Ordering::SeqCst)
            + self
                .inner
                .profile_clients
                .built
                .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Reuse the same safe origin cache through a view that rejects loopback
    /// HTTP before consulting any cached generation.
    pub(super) fn with_loopback_disabled(&self) -> Self {
        // The stricter view may share the pool because client_for_url validates
        // its own loopback policy before consulting a cached generation.
        Self {
            allow_loopback_http: false,
            ..self.clone()
        }
    }

    /// Return the single deadline shared by every locator in one download.
    pub(super) fn transfer_timeout(&self) -> Duration {
        self.transfer_timeout
    }

    /// Reserve at most one quarter of a short acquisition, capped at 30 seconds.
    ///
    /// Startup and body-idle bounds still evict non-progressing candidates much
    /// earlier. This reserve matters only when a body keeps making progress near
    /// the global deadline and another authenticated locator remains untried.
    pub(super) fn fallback_reserve(&self) -> Duration {
        BLOSSOM_FALLBACK_RESERVE_MAX.min(self.transfer_timeout / 4)
    }
}

pub(crate) type BlockingDnsLookup =
    Arc<dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;

/// Bounded OS-thread pool for blocking system DNS lookups, separate from
/// Tokio's blocking pool (`mdk#4148`). Each running lookup holds its permit
/// until the OS call exits, and queued waiters whose deadline passes never
/// start a thread.
#[derive(Clone)]
pub(crate) struct BoundedDnsLookupPool {
    permits: Arc<tokio::sync::Semaphore>,
    thread_name: &'static str,
    lookup: BlockingDnsLookup,
}

impl BoundedDnsLookupPool {
    fn blossom() -> &'static Self {
        static POOL: OnceLock<BoundedDnsLookupPool> = OnceLock::new();
        POOL.get_or_init(|| Self::system_with_limit(BLOSSOM_DNS_POOL_LIMIT, "marmot-blossom-dns"))
    }

    fn profile() -> &'static Self {
        static POOL: OnceLock<BoundedDnsLookupPool> = OnceLock::new();
        POOL.get_or_init(|| Self::system_with_limit(PROFILE_DNS_POOL_LIMIT, "marmot-profile-dns"))
    }

    #[cfg(test)]
    pub(super) fn blossom_and_profile_pools_are_distinct() -> bool {
        !Arc::ptr_eq(&Self::blossom().permits, &Self::profile().permits)
    }

    fn system_with_limit(limit: usize, thread_name: &'static str) -> Self {
        Self::new_with_named_lookup(
            limit,
            thread_name,
            Arc::new(|domain, port| {
                (domain, port)
                    .to_socket_addrs()
                    .map(|addrs| addrs.collect())
            }),
        )
    }

    #[cfg(test)]
    pub(crate) fn new_with_lookup(limit: usize, lookup: BlockingDnsLookup) -> Self {
        Self::new_with_named_lookup(limit, "marmot-blossom-dns", lookup)
    }

    fn new_with_named_lookup(
        limit: usize,
        thread_name: &'static str,
        lookup: BlockingDnsLookup,
    ) -> Self {
        Self {
            permits: Arc::new(tokio::sync::Semaphore::new(limit.max(1))),
            thread_name,
            lookup,
        }
    }

    /// Build a [`DnsResolver`] bounded by `timeout`. Blossom callers also wrap
    /// lock wait and resolution in an outer startup deadline; this inner bound
    /// protects direct callers without one (such as profile-image fetches).
    pub(crate) fn resolver(&self, timeout: Duration) -> DnsResolver {
        let pool = self.clone();
        Arc::new(move |domain, port| {
            let pool = pool.clone();
            Box::pin(async move {
                let deadline = tokio::time::Instant::now() + timeout;
                pool.lookup(domain, port, deadline).await
            })
        })
    }

    pub(crate) async fn lookup(
        &self,
        domain: String,
        port: u16,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<SocketAddr>, AppError> {
        let dns_err = || AppError::BlobStore("media host DNS lookup failed".into());
        let permit = tokio::time::timeout_at(deadline, self.permits.clone().acquire_owned())
            .await
            .map_err(|_| dns_err())?
            .map_err(|_| dns_err())?;
        if tokio::time::Instant::now() >= deadline {
            return Err(dns_err());
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let lookup = Arc::clone(&self.lookup);
        let std_deadline = std::time::Instant::now()
            + deadline.saturating_duration_since(tokio::time::Instant::now());
        let spawn_result = std::thread::Builder::new()
            .name(self.thread_name.into())
            .spawn(move || {
                // Keep the permit until the OS lookup exits so a timed-out
                // lookup still counts against the pool bound.
                let _permit = permit;
                if tx.is_closed() || std::time::Instant::now() >= std_deadline {
                    return;
                }
                let result = lookup(domain.as_str(), port);
                let _ = tx.send(result);
            });
        if spawn_result.is_err() {
            return Err(dns_err());
        }
        tokio::time::timeout_at(deadline, rx)
            .await
            .map_err(|_| dns_err())?
            .map_err(|_| dns_err())?
            .map_err(|_| dns_err())
    }
}

/// Resolve the full address set so every answer can be vetted before a client
/// is pinned to that generation. Bounded at [`BLOSSOM_CANDIDATE_STARTUP_TIMEOUT`]
/// on a dedicated bounded OS-thread pool so a stalled system resolver cannot
/// hold an upload, media permit, or Tokio blocking thread indefinitely
/// (`mdk#4148`).
fn system_dns_resolver() -> DnsResolver {
    policy_dns_resolver(BoundedDnsLookupPool::blossom())
}

/// Separate bounded OS-thread DNS pool for profile-image fetches so slow or
/// hostile avatar hosts cannot exhaust Blossom transfer DNS capacity (`mdk#4148`).
fn profile_dns_resolver() -> DnsResolver {
    policy_dns_resolver(BoundedDnsLookupPool::profile())
}

/// Follow the installed network policy. Explicit Tor egress resolves through
/// Tor RESOLVE, so the media host never reaches a local resolver; otherwise
/// the bounded system pool answers. An unreadable policy resolves nothing.
fn policy_dns_resolver(pool: &'static BoundedDnsLookupPool) -> DnsResolver {
    let local = pool.resolver(BLOSSOM_CANDIDATE_STARTUP_TIMEOUT);
    Arc::new(move |domain, port| {
        let local = Arc::clone(&local);
        Box::pin(async move {
            let dns_err = || AppError::BlobStore("media host DNS lookup failed".into());
            match transport_nostr_adapter::network_proxy::socks5_proxy() {
                Ok(Some(proxy)) if proxy.tor_egress => tokio::time::timeout(
                    BLOSSOM_CANDIDATE_STARTUP_TIMEOUT,
                    transport_nostr_adapter::network_proxy::resolve_policy_host(&domain, port),
                )
                .await
                .map_err(|_| dns_err())?
                .map_err(tor_resolve_error)
                .map(|ips| {
                    ips.into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect()
                }),
                Ok(_) => local(domain, port).await,
                Err(_) => Err(dns_err()),
            }
        })
    })
}

/// Tor RESOLVE answering a non-public address refuses the destination, as a
/// local lookup answering one does: it is not a transient DNS failure to
/// retry. Every other failure stays one.
fn tor_resolve_error(error: std::io::Error) -> AppError {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        AppError::UnsafeMediaFetch("media host resolved to a non-public address".into())
    } else {
        AppError::BlobStore("media host DNS lookup failed".into())
    }
}

#[derive(Debug, Deserialize)]
struct BlossomBlobDescriptor {
    url: Option<String>,
    sha256: Option<String>,
    size: Option<u64>,
}

pub(crate) struct BlossomUploadSuccess {
    pub(crate) url: String,
    pub(crate) status: u16,
}

/// One attempt to upload an in-memory attachment. It streams the body in
/// chunks, so a server that stops taking it fails over like a staged upload's.
pub(super) async fn upload_blossom_attachment(
    server: &str,
    blob: Bytes,
    digest: [u8; 32],
    signer: &dyn MarmotNostrSigner,
    transport: &BlossomHttpTransport,
    control: std::sync::Arc<super::file_transfer::MediaFileTransferControl>,
) -> Result<BlossomUploadSuccess, UploadFailure> {
    let step = control.begin(
        super::file_transfer::MediaFileTransferPhase::Uploading,
        blob.len() as u64,
        1,
    );
    upload_blossom_file(
        server,
        &FileUploadBody::from_bytes(blob, digest),
        signer,
        transport,
        control,
        step,
        UploadRules::Bytes,
    )
    .await
}

pub(crate) async fn upload_blossom_blob(
    server: &str,
    blob: Bytes,
    blob_hash_hex: &str,
    signer: &dyn MarmotNostrSigner,
    transport: &BlossomHttpTransport,
) -> Result<String, AppError> {
    upload_blossom_blob_with_content_type(
        server,
        blob,
        blob_hash_hex,
        signer,
        transport,
        BLOSSOM_UPLOAD_CONTENT_TYPE,
        None,
    )
    .await
}

pub(crate) async fn upload_blossom_blob_with_content_type(
    server: &str,
    blob: Bytes,
    blob_hash_hex: &str,
    signer: &dyn MarmotNostrSigner,
    transport: &BlossomHttpTransport,
    content_type: &str,
    fallback_extension: Option<&str>,
) -> Result<String, AppError> {
    let len = blob.len() as u64;
    upload_blossom_body(
        server,
        reqwest::Body::from(blob),
        len,
        blob_hash_hex,
        signer,
        transport,
        content_type,
        fallback_extension,
        false,
        MEDIA_BLOB_TRANSFER_TIMEOUT,
        ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN,
    )
    .await
    .map(|ok| ok.url)
    .map_err(AppError::from)
}

/// One stream of a file-backed upload body.
pub(crate) type FileUploadStream = futures::stream::BoxStream<'static, std::io::Result<Vec<u8>>>;

/// A file-backed upload body: its length and SHA-256, known before the PUT,
/// and a fresh stream of it from its first byte for each server attempt.
pub(crate) struct FileUploadBody {
    pub(crate) len: u64,
    pub(crate) digest: [u8; 32],
    pub(crate) open: Box<dyn Fn() -> Result<FileUploadStream, AppError> + Send + Sync>,
}

impl FileUploadBody {
    /// An in-memory body, streamed in chunks.
    pub(super) fn from_bytes(blob: Bytes, digest: [u8; 32]) -> Self {
        use futures::StreamExt;
        Self {
            len: blob.len() as u64,
            digest,
            open: Box::new(move || {
                let mut rest = blob.clone();
                let chunks = std::iter::from_fn(move || {
                    let len = rest
                        .len()
                        .min(super::file_transfer::FILE_TRANSFER_BUFFER_BYTES);
                    (len > 0).then(|| Ok(rest.split_to(len).to_vec()))
                });
                Ok(futures::stream::iter(chunks).boxed())
            }),
        }
    }
}

/// What a streamed upload asks of the server and its timing, by the kind of
/// payload the host handed over. A re-upload after an epoch change keeps its
/// first upload's rules, so a server that took the first one takes it too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UploadRules {
    /// File-backed: the descriptor must carry `sha256` and `size`, the
    /// deadline grows with the body, and a body that stops moving fails.
    File,
    /// Host bytes: a descriptor may omit `sha256` and `size`, under the fixed
    /// transfer deadline. A body that stops moving fails here too.
    Bytes,
}

#[derive(Clone, Copy)]
struct FileUploadOptions {
    rules: UploadRules,
    deadline: Duration,
    step: super::file_transfer::TransferStep,
}

/// Streams one staged body to `server` under `rules`. Reports the bytes sent
/// as the progress of `step`.
pub(crate) async fn upload_blossom_file(
    server: &str,
    file: &FileUploadBody,
    signer: &dyn MarmotNostrSigner,
    transport: &BlossomHttpTransport,
    control: std::sync::Arc<super::file_transfer::MediaFileTransferControl>,
    step: super::file_transfer::TransferStep,
    rules: UploadRules,
) -> Result<BlossomUploadSuccess, UploadFailure> {
    let deadline = if rules == UploadRules::File {
        file_upload_timeout(file.len)
    } else {
        MEDIA_BLOB_TRANSFER_TIMEOUT
    };
    upload_blossom_file_inner(
        server,
        file,
        signer,
        transport,
        control,
        FileUploadOptions {
            rules,
            deadline,
            step,
        },
    )
    .await
}

/// Best-effort bounded mirror PUT of an already-uploaded staged body to a
/// deployment trusted Blossom server. Preserves host cancellation, reports the
/// bytes sent as the progress of `step`, and bounds DNS, connect, and transfer
/// under `deadline`.
#[expect(
    clippy::too_many_arguments,
    reason = "each upload input is a distinct request parameter"
)]
pub(crate) async fn upload_blossom_file_mirror(
    server: &str,
    file: &FileUploadBody,
    signer: &dyn MarmotNostrSigner,
    transport: &BlossomHttpTransport,
    control: std::sync::Arc<super::file_transfer::MediaFileTransferControl>,
    step: super::file_transfer::TransferStep,
    rules: UploadRules,
    deadline: Duration,
) -> Result<BlossomUploadSuccess, UploadFailure> {
    match tokio::time::timeout(
        deadline,
        upload_blossom_file_inner(
            server,
            file,
            signer,
            transport,
            control.clone(),
            FileUploadOptions {
                rules,
                deadline,
                step,
            },
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            if let Err(err) = control.check() {
                return Err(UploadFailure::http(
                    err,
                    false,
                    None,
                    AttachmentFailureCategory::Cancelled,
                ));
            }
            Err(UploadFailure::http(
                AppError::MediaUploadTimedOut,
                false,
                None,
                AttachmentFailureCategory::Timeout,
            ))
        }
    }
}

async fn upload_blossom_file_inner(
    server: &str,
    file: &FileUploadBody,
    signer: &dyn MarmotNostrSigner,
    transport: &BlossomHttpTransport,
    control: std::sync::Arc<super::file_transfer::MediaFileTransferControl>,
    options: FileUploadOptions,
) -> Result<BlossomUploadSuccess, UploadFailure> {
    use futures::TryStreamExt;
    control.check()?;
    let mut sent = 0u64;
    let progress = control.clone();
    let (upload_progress, upload_observer) = tokio::sync::watch::channel(0u64);
    let stream_progress = upload_progress.clone();
    let local_read_error = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stream_local_read_error = local_read_error.clone();
    let stream = (file.open)()?
        .map_err(move |err| {
            stream_local_read_error.store(true, std::sync::atomic::Ordering::Release);
            err
        })
        .and_then(move |chunk| {
            sent = sent.saturating_add(chunk.len() as u64);
            let result = if progress.is_cancelled() {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "media transfer cancelled",
                ))
            } else {
                progress.advance_step(options.step, sent);
                if !chunk.is_empty() {
                    stream_progress.send_replace(sent);
                }
                Ok(chunk)
            };
            futures::future::ready(result)
        });
    let body = reqwest::Body::wrap_stream(stream);
    let hash = hex::encode(file.digest);
    let file_rules = options.rules == UploadRules::File;
    let result = tokio::select! {
        error = upload_stalled(upload_observer) => Err(UploadFailure::http(
            error,
            false,
            None,
            AttachmentFailureCategory::Timeout,
        )),
        result = upload_blossom_body(server, body, file.len, &hash, signer, transport,
            BLOSSOM_UPLOAD_CONTENT_TYPE, None, file_rules, options.deadline,
            ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN) => result,
        () = control.cancelled() => {
            return Err(UploadFailure::http(
                AppError::InvalidEncryptedMedia("media transfer cancelled".into()),
                false,
                None,
                AttachmentFailureCategory::Cancelled,
            ));
        }
    };
    drop(upload_progress);
    control.check()?;
    result.map_err(|failure| {
        if local_read_error.load(std::sync::atomic::Ordering::Acquire) {
            UploadFailure::http(
                failure.error,
                false,
                None,
                AttachmentFailureCategory::LocalIo,
            )
        } else {
            failure
        }
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "each upload input is a distinct request parameter"
)]
async fn upload_blossom_body(
    server: &str,
    body: reqwest::Body,
    body_len: u64,
    blob_hash_hex: &str,
    signer: &dyn MarmotNostrSigner,
    transport: &BlossomHttpTransport,
    content_type: &str,
    fallback_extension: Option<&str>,
    // File-backed uploads require the BUD-02 `sha256` and `size` fields so a
    // server that cannot prove it stored this exact body fails over.
    require_descriptor_digest_and_size: bool,
    // The whole request's deadline, response headers included.
    deadline: Duration,
    // Maximum allowed descriptor URL length (2,048 for media; 2,176 for ratchet trees).
    max_descriptor_url_len: usize,
) -> Result<BlossomUploadSuccess, UploadFailure> {
    let (upload_url, server_host) = blossom_endpoint(server, "upload")
        .map_err(|err| UploadFailure::auth(err, false, AttachmentFailureCategory::PolicyBlocked))?;
    let upload_transport = BlossomHttpTransport {
        kind: MediaHttpKind::Upload,
        ..transport.clone()
    };
    let lookup_started = tokio::time::Instant::now();
    let client = upload_transport
        .client_for_url_with_max_len(&upload_url, max_descriptor_url_len)
        .await
        .map_err(|error| match error {
            // No answer for the host name yet, as right after a signal loss.
            // An unsafe host is final, and so is a lookup that used all its time.
            AppError::BlobStore(_)
                if lookup_started.elapsed() < upload_transport.candidate_startup_timeout =>
            {
                UploadFailure::auth(error, true, AttachmentFailureCategory::Dns)
            }
            AppError::UnsafeMediaFetch(_) => {
                UploadFailure::auth(error, false, AttachmentFailureCategory::PolicyBlocked)
            }
            error => UploadFailure::auth(error, false, AttachmentFailureCategory::Dns),
        })?;
    let authorization =
        blossom_authorization_header(signer, &server_host, blob_hash_hex, "upload", "Upload Blob")
            .await
            .map_err(|err| {
                let category = if matches!(err, AppError::MediaUploadTimedOut) {
                    AttachmentFailureCategory::Timeout
                } else {
                    AttachmentFailureCategory::AuthSigning
                };
                UploadFailure::auth(err, false, category)
            })?;
    let started = tokio::time::Instant::now();
    let response = client
        .put(upload_url.clone())
        .timeout(deadline)
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header(reqwest::header::CONTENT_TYPE, content_type)
        .header(reqwest::header::CONTENT_LENGTH, body_len)
        .header("X-SHA-256", blob_hash_hex)
        .body(body)
        .send()
        .await
        .map_err(|error| {
            let category = if error.is_timeout() {
                AttachmentFailureCategory::Timeout
            } else {
                AttachmentFailureCategory::Connect
            };
            let app_err = reqwest_upload_error(error);
            let transient = !matches!(app_err, AppError::MediaUploadTimedOut);
            UploadFailure::http(app_err, transient, None, category)
        })?;
    let status = response.status();
    if !status.is_success() {
        let error = blossom_upload_status_error(response).await;
        return Err(UploadFailure::from_status(status, error));
    }
    let status_code = status.as_u16();
    let descriptor_body = tokio::time::timeout(
        MEDIA_HTTP_READ_TIMEOUT,
        read_limited_blossom_body_until(response, MAX_BLOSSOM_DESCRIPTOR_BYTES, None, None, None),
    )
    .await
    .map_err(|_| {
        UploadFailure::http(
            AppError::MediaUploadTimedOut,
            false,
            Some(status_code),
            AttachmentFailureCategory::Timeout,
        )
    })?
    .map_err(|failure| match failure {
        // The request's own deadline ran out during the answer.
        AttachmentDownloadFailure::Retry(_) if started.elapsed() >= deadline => {
            UploadFailure::http(
                AppError::MediaUploadTimedOut,
                false,
                Some(status_code),
                AttachmentFailureCategory::Timeout,
            )
        }
        // The server took the body and the connection broke during the answer.
        AttachmentDownloadFailure::Retry(error) => UploadFailure::http(
            error,
            true,
            Some(status_code),
            AttachmentFailureCategory::Connect,
        ),
        _ => UploadFailure::http(
            AppError::BlobStore("upload descriptor exceeds size limit".into()),
            false,
            Some(status_code),
            AttachmentFailureCategory::InvalidResponse,
        ),
    })?;
    let descriptor =
        serde_json::from_slice::<BlossomBlobDescriptor>(&descriptor_body).map_err(|_| {
            UploadFailure::verify(
                AppError::BlobStore("upload returned an invalid descriptor".into()),
                Some(status_code),
                AttachmentFailureCategory::InvalidResponse,
            )
        })?;
    if require_descriptor_digest_and_size
        && (descriptor.size.is_none() || descriptor.sha256.is_none())
    {
        return Err(UploadFailure::verify(
            AppError::BlobStore("upload descriptor omitted size or hash".into()),
            Some(status_code),
            AttachmentFailureCategory::InvalidResponse,
        ));
    }
    if descriptor.size.is_some_and(|size| size != body_len) {
        return Err(UploadFailure::verify(
            AppError::BlobStore("upload descriptor size did not match blob".into()),
            Some(status_code),
            AttachmentFailureCategory::IntegrityMismatch,
        ));
    }
    if let Some(sha256) = descriptor.sha256.as_deref()
        && sha256.to_ascii_lowercase() != blob_hash_hex
    {
        return Err(UploadFailure::verify(
            AppError::BlobStore("upload descriptor hash did not match blob".into()),
            Some(status_code),
            AttachmentFailureCategory::IntegrityMismatch,
        ));
    }
    let url = descriptor
        .url
        .filter(|url| !url.trim().is_empty())
        .unwrap_or_else(|| {
            blossom_blob_url_with_extension(server, blob_hash_hex, fallback_extension)
        });
    if url.len() > max_descriptor_url_len {
        return Err(UploadFailure::verify(
            AppError::BlobStore(format!(
                "unsafe upload descriptor URL: URL exceeds {max_descriptor_url_len} bytes"
            )),
            Some(status_code),
            AttachmentFailureCategory::PolicyBlocked,
        ));
    }
    let parsed_url = Url::parse(&url).map_err(|_| {
        UploadFailure::verify(
            AppError::BlobStore("upload descriptor URL is invalid".into()),
            Some(status_code),
            AttachmentFailureCategory::InvalidResponse,
        )
    })?;
    validate_blossom_redirect_host(&upload_url, &parsed_url).map_err(|err| {
        UploadFailure::verify(
            AppError::BlobStore(format!("unsafe upload descriptor host: {err}")),
            Some(status_code),
            AttachmentFailureCategory::PolicyBlocked,
        )
    })?;
    validate_blossom_fetch_url_with_max_len(
        &parsed_url,
        transport.allow_loopback_http,
        max_descriptor_url_len,
    )
    .map_err(|err| {
        UploadFailure::verify(
            AppError::BlobStore(format!("unsafe upload descriptor URL: {err}")),
            Some(status_code),
            AttachmentFailureCategory::PolicyBlocked,
        )
    })?;
    let content_hash = blossom_content_hash_from_url(&url).ok_or_else(|| {
        UploadFailure::verify(
            AppError::BlobStore("upload descriptor URL did not include blob hash".into()),
            Some(status_code),
            AttachmentFailureCategory::InvalidResponse,
        )
    })?;
    if content_hash != blob_hash_hex {
        return Err(UploadFailure::verify(
            AppError::BlobStore("upload descriptor URL hash did not match blob".into()),
            Some(status_code),
            AttachmentFailureCategory::IntegrityMismatch,
        ));
    }
    Ok(BlossomUploadSuccess {
        url,
        status: status_code,
    })
}

/// Deletes the blob `blob_hash_hex` from `server` (BUD-02 `DELETE
/// /<sha256>`), authorized as the signer's account, through the dial-safe
/// transport. A server that no longer holds it has deleted it.
pub(crate) async fn delete_blossom_blob(
    server: &str,
    blob_hash_hex: &str,
    signer: &dyn MarmotNostrSigner,
    transport: &BlossomHttpTransport,
) -> Result<(), AppError> {
    let (url, server_host) = blossom_endpoint(server, blob_hash_hex)?;
    let transport = BlossomHttpTransport {
        kind: MediaHttpKind::Upload,
        ..transport.clone()
    };
    let client = transport.client_for_url(&url).await?;
    let authorization =
        blossom_authorization_header(signer, &server_host, blob_hash_hex, "delete", "Delete Blob")
            .await?;
    let response = client
        .delete(url)
        .timeout(BLOSSOM_DELETE_TIMEOUT)
        .header(reqwest::header::AUTHORIZATION, authorization)
        .send()
        .await
        .map_err(reqwest_blob_error)?;
    let status = response.status();
    if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
        return Ok(());
    }
    Err(AppError::BlobStore(format!(
        "delete returned HTTP {}",
        status.as_u16()
    )))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RatchetTreeHeadStatus {
    Present,
    Missing,
    TransientError,
}

pub(crate) fn ephemeral_blossom_keys(secret: &[u8; 32]) -> Result<Keys, AppError> {
    let secret_bytes = zeroize::Zeroizing::new(*secret);
    let secret_key = SecretKey::from_slice(secret_bytes.as_slice())
        .map_err(|err| AppError::BlobStore(format!("invalid ephemeral Blossom key: {err}")))?;
    Ok(Keys::new(secret_key))
}

pub(crate) async fn head_ratchet_tree_blob(
    locator: &cgka_traits::RatchetTreeLocator,
    expected_size: u64,
    transport: &BlossomHttpTransport,
) -> RatchetTreeHeadStatus {
    let Ok(url) = Url::parse(&locator.value) else {
        return RatchetTreeHeadStatus::TransientError;
    };
    if validate_ratchet_tree_fetch_url(&url, transport.allow_loopback_http).is_err() {
        return RatchetTreeHeadStatus::TransientError;
    }
    let head_transport = BlossomHttpTransport {
        kind: MediaHttpKind::Download,
        ..transport.clone()
    };
    let Ok(client) = head_transport
        .client_for_url_with_max_len(&url, RATCHET_TREE_MAX_LOCATOR_VALUE_LEN)
        .await
    else {
        return RatchetTreeHeadStatus::TransientError;
    };
    let Ok(response) = client
        .head(url)
        .timeout(MEDIA_HTTP_TOTAL_TIMEOUT)
        .send()
        .await
    else {
        return RatchetTreeHeadStatus::TransientError;
    };
    let status = response.status();
    if status.is_success() {
        let len_matches = response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .is_none_or(|len| len == expected_size);
        if len_matches {
            RatchetTreeHeadStatus::Present
        } else {
            RatchetTreeHeadStatus::Missing
        }
    } else if matches!(
        status,
        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::GONE
    ) {
        RatchetTreeHeadStatus::Missing
    } else {
        RatchetTreeHeadStatus::TransientError
    }
}

pub(crate) async fn upload_ratchet_tree_blob(
    server: &str,
    ciphertext: Bytes,
    blob_sha256: &[u8; 32],
    upload_secret_key: &[u8; 32],
    transport: &BlossomHttpTransport,
) -> Result<cgka_traits::RatchetTreeLocator, AppError> {
    let keys = ephemeral_blossom_keys(upload_secret_key)?;
    let len = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
    let blob_hash_hex = hex::encode(blob_sha256);
    let descriptor_url = upload_blossom_body(
        server,
        reqwest::Body::from(ciphertext),
        len,
        &blob_hash_hex,
        &keys,
        transport,
        BLOSSOM_UPLOAD_CONTENT_TYPE,
        None,
        true,
        ratchet_tree_upload_timeout(len),
        RATCHET_TREE_MAX_LOCATOR_VALUE_LEN,
    )
    .await?
    .url;
    let locator = cgka_traits::RatchetTreeLocator::canonical_blossom_v1(server, blob_sha256)
        .map_err(|err| AppError::BlobStore(err.to_owned()))?;
    if descriptor_url != locator.value
        && !matches!(
            head_ratchet_tree_blob(&locator, len, transport).await,
            RatchetTreeHeadStatus::Present
        )
    {
        return Err(AppError::BlobStore(
            "Blossom server does not serve canonical extensionless ratchet_tree URL".into(),
        ));
    }
    Ok(locator)
}

pub(crate) async fn delete_ratchet_tree_blob(
    locator: &cgka_traits::RatchetTreeLocator,
    blob_sha256: &[u8; 32],
    upload_secret_key: &[u8; 32],
    transport: &BlossomHttpTransport,
) -> Result<(), AppError> {
    let url = Url::parse(&locator.value)
        .map_err(|_| AppError::BlobStore("invalid ratchet_tree locator URL".into()))?;
    validate_ratchet_tree_fetch_url(&url, transport.allow_loopback_http)
        .map_err(AppError::BlobStore)?;
    let server_host = url
        .host_str()
        .ok_or_else(|| AppError::BlobStore("ratchet_tree locator URL is missing a host".into()))?
        .to_ascii_lowercase();
    let delete_transport = BlossomHttpTransport {
        kind: MediaHttpKind::Upload,
        ..transport.clone()
    };
    let client = delete_transport
        .client_for_url_with_max_len(&url, RATCHET_TREE_MAX_LOCATOR_VALUE_LEN)
        .await?;
    let keys = ephemeral_blossom_keys(upload_secret_key)?;
    let blob_hash_hex = hex::encode(blob_sha256);
    let authorization =
        blossom_authorization_header(&keys, &server_host, &blob_hash_hex, "delete", "Delete Blob")
            .await?;
    let response = client
        .delete(url)
        .timeout(BLOSSOM_DELETE_TIMEOUT)
        .header(reqwest::header::AUTHORIZATION, authorization)
        .send()
        .await
        .map_err(reqwest_blob_error)?;
    let status = response.status();
    if status.is_success()
        || matches!(
            status,
            reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::GONE
        )
    {
        return Ok(());
    }
    Err(AppError::BlobStore(format!(
        "delete returned HTTP {}",
        status.as_u16()
    )))
}

async fn blossom_upload_status_error(response: reqwest::Response) -> AppError {
    let status = response.status().as_u16();
    let header_reason = response
        .headers()
        .get("X-Reason")
        .and_then(|value| value.to_str().ok())
        .and_then(privacy_safe_server_reason);
    let body = read_limited_blossom_upload_body(response, MAX_BLOSSOM_ERROR_BODY_BYTES)
        .await
        .ok();
    let body_reason = body
        .as_deref()
        .and_then(blossom_error_body_reason)
        .and_then(|reason| privacy_safe_server_reason(&reason));
    match header_reason.or(body_reason) {
        Some(reason) => AppError::BlobStore(format!("upload returned HTTP {status}: {reason}")),
        None => AppError::BlobStore(format!("upload returned HTTP {status}")),
    }
}

fn blossom_error_body_reason(body: &[u8]) -> Option<String> {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
        return ["reason", "message", "error"]
            .into_iter()
            .find_map(|key| value.get(key).and_then(|value| value.as_str()))
            .map(str::to_owned);
    }
    std::str::from_utf8(body).ok().map(str::to_owned)
}

/// Keep server-provided diagnostics useful without allowing an untrusted
/// response to inject blob hashes, pubkeys, URLs, or unbounded text into app
/// errors that may later be logged.
fn privacy_safe_server_reason(reason: &str) -> Option<String> {
    let reason = reason.split_whitespace().collect::<Vec<_>>().join(" ");
    if reason.is_empty()
        || reason.len() > 256
        || !reason
            .chars()
            .all(|character| character.is_ascii() && !character.is_ascii_control())
    {
        return None;
    }
    let lowercase = reason.to_ascii_lowercase();
    if ["://", "nostr:", "npub1", "nsec1"]
        .iter()
        .any(|needle| lowercase.contains(needle))
    {
        return None;
    }
    if reason.split_ascii_whitespace().any(|token| {
        // Collapse punctuation so hyphenated hashes and UUIDs still register
        // as one long identifier.
        let token: String = token.chars().filter(char::is_ascii_alphanumeric).collect();
        token.len() >= 48
            || (token.len() >= 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
    }) {
        return None;
    }
    Some(reason)
}

#[cfg(test)]
pub(crate) async fn fetch_blossom_blob(
    url: &str,
    allow_loopback_http: bool,
) -> Result<Vec<u8>, AppError> {
    let transport = BlossomHttpTransport::new(allow_loopback_http);
    fetch_blossom_blob_with_transport(url, &transport).await
}

/// Hardened bounded Blossom fetch shared by encrypted media and smaller public
/// assets such as stickers. Callers choose a domain-specific byte ceiling;
/// URL, redirect, DNS/IP pinning, timeout, proxy, and content-encoding policy
/// remain identical to [`fetch_blossom_blob`].
pub(crate) async fn fetch_blossom_blob_limited(
    url: &str,
    max_bytes: u64,
    allow_loopback_http: bool,
) -> Result<Vec<u8>, AppError> {
    let transport = BlossomHttpTransport::new(allow_loopback_http).with_download_limit(max_bytes);
    fetch_blossom_blob_limited_with_transport(url, &transport).await
}

/// Bounded fetch of a public image named by someone else (a custom emoji in a
/// NIP-51 set): the same URL, DNS-pinning, redirect, proxy and timeout policy
/// as [`fetch_blossom_blob_limited`], returning the response's `Content-Type`
/// so the caller can check it against the bytes' magic numbers.
pub(crate) async fn fetch_public_image_limited(
    url: &str,
    max_bytes: u64,
    allow_loopback_http: bool,
) -> Result<(Vec<u8>, Option<String>), PublicImageFetchError> {
    let transport = BlossomHttpTransport::new(allow_loopback_http).with_download_limit(max_bytes);
    fetch_blossom_blob_classified_until_with_origins(
        url,
        &transport,
        None,
        tokio::time::Instant::now() + transport.transfer_timeout,
        None,
    )
    .await
    .map(|blob| (blob.bytes, blob.content_type))
    .map_err(|failure| match failure {
        AttachmentDownloadFailure::SizeLimit(..) => PublicImageFetchError::TooLarge,
        failure => match failure.into_error() {
            // The in-memory body reader reports a declared or streamed
            // overrun as a stopped `BlobStore` failure with this wording.
            AppError::BlobStore(detail) if detail.starts_with("download exceeds ") => {
                PublicImageFetchError::TooLarge
            }
            AppError::UnsafeMediaFetch(_) => PublicImageFetchError::Refused,
            _ => PublicImageFetchError::Failed,
        },
    })
}

/// Why [`fetch_public_image_limited`] returned no bytes. Details stay out:
/// they can name the host the set author chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublicImageFetchError {
    /// The body exceeded the caller's ceiling (declared or streamed).
    TooLarge,
    /// The URL failed the destination policy before anything was dialed.
    Refused,
    /// Anything else: DNS, connect, TLS, HTTP status, redirect, timeout.
    Failed,
}

/// The response's media type without parameters, lowercased, when it is a
/// short printable header value.
fn response_content_type(response: &reqwest::Response) -> Option<String> {
    let value = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)?
        .to_str()
        .ok()?;
    let media_type = value.split(';').next()?.trim();
    (!media_type.is_empty() && media_type.len() <= 128).then(|| media_type.to_ascii_lowercase())
}

/// The overall deadline is the transport's transfer bound, like every other
/// download; candidate startup keeps its own shorter bound inside the fetch.
/// The byte ceiling is the transport's clamped limit, never a caller value
/// above the encrypted-media maximum.
pub(super) async fn fetch_blossom_blob_limited_with_transport(
    url: &str,
    transport: &BlossomHttpTransport,
) -> Result<Vec<u8>, AppError> {
    fetch_blossom_blob_bounded(
        url,
        transport,
        None,
        tokio::time::Instant::now() + transport.transfer_timeout,
        transport.download_limit,
    )
    .await
}

/// Fetch a bounded blob through a caller-owned transport without collecting
/// telemetry, primarily for internal callers and deterministic tests.
#[cfg(any(test, feature = "media-benchmarks"))]
pub(crate) async fn fetch_blossom_blob_with_transport(
    url: &str,
    transport: &BlossomHttpTransport,
) -> Result<Vec<u8>, AppError> {
    fetch_blossom_blob_with_observer(url, transport, None).await
}

/// File sink for large explicit acquisitions. DNS pinning and redirect
/// validation use the same transport as bounded in-memory downloads.
/// Streams a file body without assembling it in memory. A representation
/// with a strong validator checkpoints straight into the job's `.wire` file,
/// which is all the disk it takes; one without a validator stages into one
/// private file. Either way the ciphertext is returned once its digest
/// matches, for verification and publication to read in place (mdk#2314).
#[cfg(test)]
pub(crate) async fn fetch_blossom_file_with_transport(
    url: &str,
    transport: &BlossomHttpTransport,
    directory: &std::path::Path,
    expected_hash: [u8; 32],
    max_bytes: u64,
    control: Arc<super::file_transfer::MediaFileTransferControl>,
    observation: Arc<super::attachment_resume::AttachmentResume>,
) -> Result<super::file_transfer::DownloadedCiphertext, AttachmentDownloadFailure> {
    fetch_blossom_file_with_transport_and_origins(
        url,
        transport,
        directory,
        expected_hash,
        max_bytes,
        control,
        observation,
        None,
    )
    .await
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "file-backed resumable Blossom download carries transport, sink, hash, limits, control, resume, and optional trusted-origin redirect constraint"
)]
pub(crate) async fn fetch_blossom_file_with_transport_and_origins(
    url: &str,
    transport: &BlossomHttpTransport,
    directory: &std::path::Path,
    expected_hash: [u8; 32],
    max_bytes: u64,
    control: Arc<super::file_transfer::MediaFileTransferControl>,
    observation: Arc<super::attachment_resume::AttachmentResume>,
    trusted_origins: Option<&[String]>,
) -> Result<super::file_transfer::DownloadedCiphertext, AttachmentDownloadFailure> {
    fetch_blossom_file_with_transport_and_origins_and_observation(
        url,
        transport,
        directory,
        expected_hash,
        max_bytes,
        control,
        observation,
        trusted_origins,
        None,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "file-backed resumable Blossom download carries transport, sink, hash, limits, control, resume, optional trusted-origin redirect constraint, and optional audit observation"
)]
pub(crate) async fn fetch_blossom_file_with_transport_and_origins_and_observation(
    url: &str,
    transport: &BlossomHttpTransport,
    directory: &std::path::Path,
    expected_hash: [u8; 32],
    max_bytes: u64,
    control: Arc<super::file_transfer::MediaFileTransferControl>,
    observation: Arc<super::attachment_resume::AttachmentResume>,
    trusted_origins: Option<&[String]>,
    audit_observation: Option<&DownloadObservationHandle>,
) -> Result<super::file_transfer::DownloadedCiphertext, AttachmentDownloadFailure> {
    use super::file_transfer::{CiphertextSource, DownloadedCiphertext, PrivateMediaFile};
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    const CHECKPOINT: usize = storage_sqlite::ATTACHMENT_CHECKPOINT_BYTES;
    let mut current = Url::parse(url).map_err(|_| {
        record_download_failure_category(audit_observation, AttachmentFailureCategory::Validation);
        AppError::InvalidEncryptedMedia("media URL is invalid".into())
    })?;
    record_download_endpoint(audit_observation, current.as_str());
    validate_blossom_fetch_url(&current, transport.allow_loopback_http).map_err(|_| {
        record_download_failure_category(
            audit_observation,
            AttachmentFailureCategory::PolicyBlocked,
        );
        AppError::UnsafeMediaFetch("unsafe Blossom file URL".into())
    })?;
    let deadline = tokio::time::Instant::now() + transport.transfer_timeout;
    let mut restarted_range = false;
    let mut redirects = 0;
    loop {
        control.check()?;
        let prefix = observation
            .load_wire(&current, max_bytes, control.clone())
            .await?;
        let prefix_length = prefix.as_ref().map_or(0, |part| part.received);
        // A crash may leave a complete authenticated ciphertext checkpoint.
        // Reuse it after verifying the full digest; never request bytes=total-
        // (which legitimately receives 416 from a Range-capable server).
        if let Some(part) = prefix
            .as_ref()
            .filter(|part| part.received == part.identity.total)
        {
            let digest: [u8; 32] = part.hash.clone().finalize().into();
            if digest == expected_hash {
                let wire = observation.completed_wire(&current, prefix_length).await?;
                return Ok(DownloadedCiphertext {
                    source: CiphertextSource::Wire(wire),
                    len: prefix_length,
                    digest,
                });
            }
            observation.clear(Some(&current)).await?;
            continue;
        }
        observation.before_network().await?;
        let startup_deadline =
            deadline.min(tokio::time::Instant::now() + transport.candidate_startup_timeout);
        let client = tokio::select! {
            result = tokio::time::timeout_at(startup_deadline, transport.client_for_url(&current)) => {
                match result {
                    Ok(Ok(client)) => client,
                    Ok(Err(err)) => {
                        let cat = if matches!(err, AppError::UnsafeMediaFetch(_)) {
                            AttachmentFailureCategory::PolicyBlocked
                        } else {
                            AttachmentFailureCategory::Dns
                        };
                        record_download_failure_category(audit_observation, cat);
                        return Err(err.into());
                    }
                    Err(_) => {
                        record_download_failure_category(audit_observation, AttachmentFailureCategory::Timeout);
                        return Err(AppError::BlobStore("file download startup timed out".into()).into());
                    }
                }
            }
            () = control.cancelled() => {
                record_download_failure_category(audit_observation, AttachmentFailureCategory::Cancelled);
                return Err(AttachmentDownloadFailure::Stop(AppError::InvalidEncryptedMedia("media transfer cancelled".into())));
            }
        };
        let mut request = client
            .get(current.clone())
            .timeout(transport.transfer_timeout)
            .header(reqwest::header::ACCEPT_ENCODING, "identity");
        if let Some(part) = &prefix {
            request = request
                .header(reqwest::header::RANGE, format!("bytes={prefix_length}-"))
                .header(reqwest::header::IF_RANGE, &part.identity.etag);
        }
        let response = tokio::select! {
            result = tokio::time::timeout_at(startup_deadline,
                request.send()) => {
                match result {
                    Ok(Ok(resp)) => resp,
                    Ok(Err(err)) => {
                        let cat = if err.is_timeout() {
                            AttachmentFailureCategory::Timeout
                        } else {
                            AttachmentFailureCategory::Connect
                        };
                        record_download_failure_category(audit_observation, cat);
                        return Err(reqwest_blob_error(err).into());
                    }
                    Err(_) => {
                        record_download_failure_category(audit_observation, AttachmentFailureCategory::Timeout);
                        return Err(AppError::BlobStore("file download timed out".into()).into());
                    }
                }
            }
            () = control.cancelled() => {
                record_download_failure_category(audit_observation, AttachmentFailureCategory::Cancelled);
                return Err(AttachmentDownloadFailure::Stop(AppError::InvalidEncryptedMedia("media transfer cancelled".into())));
            }
        };
        record_download_http_status(audit_observation, response.status().as_u16());
        if response.status().is_redirection() {
            if redirects >= BLOSSOM_REDIRECT_LIMIT {
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::Redirect,
                );
                return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                    "file redirect limit exceeded".into(),
                )));
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| {
                    record_download_failure_category(
                        audit_observation,
                        AttachmentFailureCategory::Redirect,
                    );
                    AppError::BlobStore("file redirect Location unavailable".into())
                })?;
            let next = current.join(location).map_err(|_| {
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::Redirect,
                );
                AppError::BlobStore("invalid file redirect".into())
            })?;
            validate_blossom_redirect_target(&current, &next, transport.allow_loopback_http)
                .inspect_err(|err| {
                    record_download_failure_category(
                        audit_observation,
                        classify_download_error(err),
                    );
                })?;
            if let Some(origins) = trusted_origins
                && !storage_sqlite::url_matches_trusted_origins(next.as_str(), origins)
            {
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::PolicyBlocked,
                );
                return Err(AttachmentDownloadFailure::Stop(AppError::UnsafeMediaFetch(
                    "attachment redirect target is outside trusted deployment origins".into(),
                )));
            }
            redirects += 1;
            current = next;
            clear_download_attempt_outcome(audit_observation);
            continue;
        }
        let partial_response = response.status() == reqwest::StatusCode::PARTIAL_CONTENT;
        if response
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .is_some_and(|value| value.as_bytes() != b"identity")
        {
            record_download_failure_category(
                audit_observation,
                AttachmentFailureCategory::InvalidResponse,
            );
            return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                "encoded file response cannot be resumed".into(),
            )));
        }
        if response.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE
            && prefix.is_some()
            && !restarted_range
        {
            clear_download_attempt_outcome(audit_observation);
            observation.clear(Some(&current)).await?;
            restarted_range = true;
            continue;
        }
        if response.status() != reqwest::StatusCode::OK && !partial_response {
            let status = response.status();
            record_download_failure_category(
                audit_observation,
                classify_http_status_failure(status.as_u16()),
            );
            let error =
                AppError::BlobStore(format!("file download returned HTTP {}", status.as_u16()));
            return Err(if status == reqwest::StatusCode::NOT_FOUND {
                AttachmentDownloadFailure::MissingBlob(error)
            } else if status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429) {
                AttachmentDownloadFailure::Retry(error)
            } else {
                AttachmentDownloadFailure::Stop(error)
            });
        }
        let limit = max_bytes.min(super::file_transfer::MAX_FILE_MEDIA_CIPHERTEXT_BYTES);
        let etag = super::attachment_resume::strong_etag(response.headers());
        if partial_response {
            let Some(identity) = prefix.as_ref().map(|part| &part.identity) else {
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::InvalidResponse,
                );
                return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                    "unexpected file partial response".into(),
                )));
            };
            if !super::attachment_resume::valid_range(&response, prefix_length, identity.total)
                || etag != Some(identity.etag.as_str())
            {
                if !restarted_range {
                    clear_download_attempt_outcome(audit_observation);
                    observation.clear(Some(&current)).await?;
                    restarted_range = true;
                    continue;
                }
                observation
                    .clear(Some(&current))
                    .await
                    .inspect_err(|_| clear_download_attempt_outcome(audit_observation))?;
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::InvalidResponse,
                );
                return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                    "invalid file partial response".into(),
                )));
            }
        }
        let too_large = || {
            record_download_failure_category(
                audit_observation,
                AttachmentFailureCategory::PolicyBlocked,
            );
            AttachmentDownloadFailure::SizeLimit(
                AppError::BlobStore("file download exceeds transfer bound".into()),
                limit,
            )
        };
        let length = response.content_length();
        let total = if partial_response {
            prefix.as_ref().map(|part| part.identity.total)
        } else {
            length
        };
        if length.is_some_and(|n| n > limit) || total.is_some_and(|n| n > limit) {
            return Err(too_large());
        }
        let identity =
            etag.zip(total)
                .map(|(etag, total)| storage_sqlite::AttachmentPartialIdentity {
                    ciphertext_digest: expected_hash,
                    locator_digest: Sha256::digest(current.as_str().as_bytes()).into(),
                    etag: etag.to_owned(),
                    total,
                });
        // The ciphertext and the store file, less the checkpoint already on
        // disk; nothing is held yet.
        observation
            .publication_capacity(
                total.unwrap_or(0),
                if partial_response { prefix_length } else { 0 },
                0,
            )
            .await?;
        let mut response = response;
        let (mut hash, mut len) = match prefix {
            Some(part) if partial_response => (part.hash, part.received),
            _ => {
                observation
                    .clear(Some(&current))
                    .await
                    .inspect_err(|_| clear_download_attempt_outcome(audit_observation))?;
                (Sha256::new(), 0)
            }
        };
        // Without a validator nothing can checkpoint, so the body stages in
        // one private file instead of the wire file.
        let mut staged = match identity {
            Some(_) => None,
            None => {
                let file = PrivateMediaFile::create(directory)?;
                let writer = tokio::fs::File::from_std(file.writer()?);
                Some((file, writer))
            }
        };
        observation.progress(len, total, true).await?;
        // Received bytes not yet recorded in the wire checkpoint: under one
        // checkpoint unit plus a network chunk.
        let mut pending = Vec::new();
        let mut saved = len;
        let mut capacity_checked = len;
        let mut reported = tokio::time::Instant::now();
        let mut body_started = false;
        // Hashing a large local prefix must not consume the first
        // network-byte allowance; DNS and response headers were already bounded.
        let first_body_deadline =
            deadline.min(tokio::time::Instant::now() + transport.candidate_startup_timeout);
        loop {
            control.check()?;
            let read_deadline = deadline.min(tokio::time::Instant::now() + transport.read_timeout);
            let read_deadline = if body_started {
                read_deadline
            } else {
                read_deadline.min(first_body_deadline)
            };
            let chunk = tokio::select! {
                result = tokio::time::timeout_at(read_deadline, response.chunk()) => {
                    match result {
                        Ok(Ok(chunk)) => Ok(chunk),
                        Ok(Err(error)) => {
                            record_download_failure_category(
                                audit_observation,
                                super::audit::classify_reqwest_error(&error),
                            );
                            Err(AttachmentDownloadFailure::from(reqwest_blob_error(error)))
                        }
                        Err(_) => {
                            record_download_failure_category(
                                audit_observation,
                                AttachmentFailureCategory::Timeout,
                            );
                            Err(AppError::BlobStore("file download stalled".into()).into())
                        }
                    }
                }
                () = control.cancelled() => {
                    record_download_failure_category(
                        audit_observation,
                        AttachmentFailureCategory::Cancelled,
                    );
                    return Err(AttachmentDownloadFailure::Stop(AppError::InvalidEncryptedMedia("media transfer cancelled".into())));
                }
            };
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => {
                    if let Some(identity) = &identity
                        && !pending.is_empty()
                    {
                        observation
                            .save(identity.clone(), saved as usize, pending)
                            .await
                            .inspect_err(|save_err| {
                                clear_download_attempt_outcome(audit_observation);
                                record_download_failure_category(
                                    audit_observation,
                                    classify_download_failure(save_err, None),
                                );
                            })?;
                    }
                    return Err(error);
                }
            };
            let Some(chunk) = chunk else {
                break;
            };
            body_started |= !chunk.is_empty();
            len = len
                .checked_add(chunk.len() as u64)
                .filter(|length| *length <= limit)
                .ok_or_else(too_large)?;
            if total.is_some_and(|total| len > total) {
                observation
                    .clear(Some(&current))
                    .await
                    .inspect_err(|_| clear_download_attempt_outcome(audit_observation))?;
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::InvalidResponse,
                );
                return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                    "file response exceeds size bound".into(),
                )));
            }
            // An unknown total projects the body received so far. Staged
            // bytes are on disk and held by this attempt; checkpointed bytes
            // are on disk and stay.
            if len - capacity_checked >= CHECKPOINT as u64 {
                let projected = total.unwrap_or(len);
                let (on_disk, held) = if staged.is_some() {
                    (len, len)
                } else {
                    (saved, 0)
                };
                observation
                    .publication_capacity(projected, on_disk, held)
                    .await?;
                capacity_checked = len;
            }
            hash.update(&chunk);
            if let Some((_, writer)) = staged.as_mut() {
                for part in chunk.chunks(super::file_transfer::FILE_TRANSFER_BUFFER_BYTES) {
                    control.check()?;
                    writer.write_all(part).await.map_err(|err| {
                        let cat = if err.kind() == std::io::ErrorKind::StorageFull {
                            AttachmentFailureCategory::StorageFull
                        } else {
                            AttachmentFailureCategory::LocalIo
                        };
                        record_download_failure_category(audit_observation, cat);
                        AppError::Io(err)
                    })?;
                }
            }
            if let Some(identity) = &identity {
                pending.extend_from_slice(&chunk);
                while pending.len() >= CHECKPOINT {
                    let remainder = pending.split_off(CHECKPOINT);
                    let checkpoint = std::mem::replace(&mut pending, remainder);
                    observation
                        .save(identity.clone(), saved as usize, checkpoint)
                        .await
                        .inspect_err(|_| clear_download_attempt_outcome(audit_observation))?;
                    saved += CHECKPOINT as u64;
                }
            }
            control.advance(len);
            if reported.elapsed() >= Duration::from_millis(250) {
                observation.progress(len, total, false).await?;
                reported = tokio::time::Instant::now();
            }
        }
        control.check()?;
        if total.is_some_and(|expected| expected != len) {
            if let Some(identity) = &identity
                && !pending.is_empty()
            {
                observation
                    .save(identity.clone(), saved as usize, pending)
                    .await
                    .inspect_err(|_| clear_download_attempt_outcome(audit_observation))?;
            }
            record_download_failure_category(
                audit_observation,
                AttachmentFailureCategory::InvalidResponse,
            );
            return Err(AppError::BlobStore("file response truncated".into()).into());
        }
        let digest: [u8; 32] = hash.finalize().into();
        if digest != expected_hash {
            observation
                .clear(Some(&current))
                .await
                .inspect_err(|_| clear_download_attempt_outcome(audit_observation))?;
            record_download_failure_category(
                audit_observation,
                AttachmentFailureCategory::IntegrityMismatch,
            );
            let error = AppError::MediaDownloadFailed("media ciphertext hash mismatch".into());
            // A saved prefix can be stale despite valid Range headers. Clear it
            // and permit a fresh durable retry, as the in-memory sink does.
            return Err(if partial_response {
                AttachmentDownloadFailure::Retry(error)
            } else {
                AttachmentDownloadFailure::Stop(error)
            });
        }
        let source = match (staged, identity) {
            (Some((mut file, mut writer)), _) => {
                writer.flush().await.map_err(|err| {
                    let cat = if err.kind() == std::io::ErrorKind::StorageFull {
                        AttachmentFailureCategory::StorageFull
                    } else {
                        AttachmentFailureCategory::LocalIo
                    };
                    record_download_failure_category(audit_observation, cat);
                    AppError::Io(err)
                })?;
                drop(writer);
                file.len = len;
                file.digest = digest;
                CiphertextSource::Staged(file)
            }
            (None, Some(identity)) => {
                // The tail completes the checkpoint, so verification and
                // publication read every byte from the wire file.
                if !pending.is_empty() {
                    observation
                        .save(identity, saved as usize, pending)
                        .await
                        .inspect_err(|_| clear_download_attempt_outcome(audit_observation))?;
                }
                CiphertextSource::Wire(
                    observation
                        .completed_wire(&current, len)
                        .await
                        .inspect_err(|_| clear_download_attempt_outcome(audit_observation))?,
                )
            }
            (None, None) => unreachable!("a body without a validator always stages"),
        };
        return Ok(DownloadedCiphertext {
            source,
            len,
            digest,
        });
    }
}

/// Fetch a bounded blob while recording privacy-safe transport phase totals.
#[cfg(any(test, feature = "media-benchmarks"))]
pub(super) async fn fetch_blossom_blob_with_observer(
    url: &str,
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
) -> Result<Vec<u8>, AppError> {
    fetch_blossom_blob_bounded(
        url,
        transport,
        telemetry,
        tokio::time::Instant::now() + transport.transfer_timeout,
        MAX_ENCRYPTED_MEDIA_BLOB_BYTES,
    )
    .await
}

/// Shared dial/redirect discipline with a caller-specific streaming ceiling.
pub(super) async fn fetch_blossom_blob_bounded(
    url: &str,
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    deadline: tokio::time::Instant,
    max_bytes: u64,
) -> Result<Vec<u8>, AppError> {
    fetch_blossom_blob_bounded_classified_with_origins(
        url, transport, telemetry, deadline, max_bytes, None,
    )
    .await
    .map(|blob| blob.bytes)
    .map_err(AttachmentDownloadFailure::into_error)
}

/// Final validated locator is kept with the bytes so a hash failure only
/// invalidates that locator's checkpoint, including after redirects.
pub(super) struct FetchedBlob {
    pub bytes: Vec<u8>,
    pub response_url: Url,
    /// The body contains saved checkpoint bytes and may need one clean retry.
    pub resumed: bool,
    /// The final response's `Content-Type`, when it sent a readable one. A
    /// body completed from a saved checkpoint has none.
    pub content_type: Option<String>,
}

pub(super) async fn fetch_blossom_blob_classified_until_with_origins(
    url: &str,
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    deadline: tokio::time::Instant,
    trusted_origins: Option<Vec<String>>,
) -> Result<FetchedBlob, AttachmentDownloadFailure> {
    fetch_blossom_blob_classified_until_with_origins_and_observation(
        url,
        transport,
        telemetry,
        deadline,
        trusted_origins,
        None,
    )
    .await
}

pub(super) async fn fetch_blossom_blob_classified_until_with_origins_and_observation(
    url: &str,
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    deadline: tokio::time::Instant,
    trusted_origins: Option<Vec<String>>,
    audit_observation: Option<&DownloadObservationHandle>,
) -> Result<FetchedBlob, AttachmentDownloadFailure> {
    fetch_blossom_blob_bounded_classified_with_origins_and_observation(
        url,
        transport,
        telemetry,
        deadline,
        transport.download_limit,
        trusted_origins,
        audit_observation,
    )
    .await
}

pub(super) async fn fetch_blossom_blob_bounded_classified_with_origins(
    url: &str,
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    deadline: tokio::time::Instant,
    max_bytes: u64,
    trusted_origins: Option<Vec<String>>,
) -> Result<FetchedBlob, AttachmentDownloadFailure> {
    fetch_blossom_blob_bounded_classified_with_origins_and_observation(
        url,
        transport,
        telemetry,
        deadline,
        max_bytes,
        trusted_origins,
        None,
    )
    .await
}

pub(super) async fn fetch_blossom_blob_bounded_classified_with_origins_and_observation(
    url: &str,
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    deadline: tokio::time::Instant,
    max_bytes: u64,
    trusted_origins: Option<Vec<String>>,
    audit_observation: Option<&DownloadObservationHandle>,
) -> Result<FetchedBlob, AttachmentDownloadFailure> {
    let current = Url::parse(url).map_err(|_| {
        record_download_failure_category(audit_observation, AttachmentFailureCategory::Validation);
        AppError::InvalidEncryptedMedia("media URL is invalid".into())
    })?;
    record_download_endpoint(audit_observation, current.as_str());
    validate_blossom_fetch_url(&current, transport.allow_loopback_http).map_err(|err| {
        record_download_failure_category(
            audit_observation,
            AttachmentFailureCategory::PolicyBlocked,
        );
        AppError::UnsafeMediaFetch(format!("unsafe Blossom URL: {err}"))
    })?;
    if let Some(origins) = trusted_origins.as_deref()
        && !storage_sqlite::url_matches_trusted_origins(current.as_str(), origins)
    {
        record_download_failure_category(
            audit_observation,
            AttachmentFailureCategory::PolicyBlocked,
        );
        return Err(AttachmentDownloadFailure::Stop(AppError::UnsafeMediaFetch(
            "attachment URL is outside trusted deployment origins".into(),
        )));
    }
    fetch_http_resumable(
        current,
        max_bytes,
        deadline,
        Some(transport.candidate_startup_timeout),
        telemetry,
        transport.resume.as_ref(),
        audit_observation,
        move |url| {
            let transport = transport.clone();
            async move { transport.client_for_url(&url).await }
        },
        move |current, location| {
            let next = current.join(location).map_err(|_| {
                AppError::BlobStore("redirect Location header is not a valid URL".into())
            })?;
            validate_blossom_redirect_target(current, &next, transport.allow_loopback_http)?;
            if let Some(origins) = trusted_origins.as_deref()
                && !storage_sqlite::url_matches_trusted_origins(next.as_str(), origins)
            {
                return Err(AppError::UnsafeMediaFetch(
                    "attachment redirect target is outside trusted deployment origins".into(),
                ));
            }
            Ok(next)
        },
    )
    .await
}

/// Fetch a profile picture for no account: through clients that keep no
/// connection or TLS session between fetches (mdk#3805).
pub(crate) async fn fetch_profile_image(url: &str, max_bytes: u64) -> Result<Vec<u8>, AppError> {
    profile_operation_timeout(fetch_profile_image_impl(
        url,
        max_bytes,
        &UNPOOLED_PROFILE_MEDIA_HTTP,
        None,
    ))
    .await
}

/// Fetch an account's profile picture through that account's transport, so
/// its connections and TLS sessions are never another account's (mdk#3805).
/// When `trusted_origins` is `Some`, `url` must be on one of them (mdk#4225,
/// Decision 3A) and redirects follow
/// [`validate_profile_image_redirect_with_origins`].
pub(crate) async fn fetch_profile_image_with_transport_and_origins(
    url: &str,
    max_bytes: u64,
    transport: &BlossomHttpTransport,
    trusted_origins: Option<Vec<String>>,
) -> Result<Vec<u8>, AppError> {
    profile_operation_timeout(fetch_profile_image_impl(
        url,
        max_bytes,
        &transport.inner.profile_clients,
        trusted_origins,
    ))
    .await
}

#[cfg(test)]
pub(crate) async fn fetch_profile_image_with_loopback(
    url: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, AppError> {
    let raw = url.trim();
    if raw.len() > ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN {
        return Err(AppError::UnsafeMediaFetch(format!(
            "profile image URL exceeds {ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN} bytes"
        )));
    }
    let current = Url::parse(raw).map_err(|err| {
        AppError::UnsafeMediaFetch(format!("profile image URL is invalid: {err}"))
    })?;
    validate_blossom_fetch_url(&current, true).map_err(AppError::UnsafeMediaFetch)?;
    profile_operation_timeout(fetch_http_with_bounded_redirects(
        current,
        max_bytes,
        tokio::time::Instant::now() + MEDIA_HTTP_TOTAL_TIMEOUT,
        None,
        None,
        move |url| async move { media_http_client_for_url(&url, true).await },
        move |current, location| {
            let raw_location = location.trim();
            if raw_location.len() > ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN {
                return Err(AppError::UnsafeMediaFetch(format!(
                    "profile image redirect URL exceeds {ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN} bytes"
                )));
            }
            let next = current.join(raw_location).map_err(|err| {
                AppError::UnsafeMediaFetch(format!(
                    "profile image redirect URL is invalid: {err}"
                ))
            })?;
            validate_blossom_fetch_url(&next, true).map_err(AppError::UnsafeMediaFetch)?;
            Ok(next)
        },
    ))
    .await
}

async fn profile_operation_timeout<T>(
    operation: impl std::future::Future<Output = Result<T, AppError>>,
) -> Result<T, AppError> {
    tokio::time::timeout(MEDIA_HTTP_TOTAL_TIMEOUT, operation)
        .await
        .map_err(|_| AppError::BlobStore("request timed out".into()))?
}

/// For an origin-restricted picture, each redirect must reach a trusted
/// origin or keep the current registrable domain, scheme and port.
pub(crate) fn validate_profile_image_redirect_with_origins(
    current: &Url,
    location: &str,
    trusted_origins: Option<&[String]>,
) -> Result<Url, AppError> {
    let next =
        parse_profile_image_redirect_url(current, location).map_err(AppError::UnsafeMediaFetch)?;
    if let Some(origins) = trusted_origins
        && !storage_sqlite::url_matches_trusted_origins(next.as_str(), origins)
        && !redirect_preserves_domain_scheme_and_port(current, &next)
    {
        return Err(AppError::UnsafeMediaFetch(
            "avatar redirect target is outside trusted deployment origins".into(),
        ));
    }
    Ok(next)
}

async fn fetch_profile_image_impl(
    url: &str,
    max_bytes: u64,
    clients: &SharedMediaClients,
    trusted_origins: Option<Vec<String>>,
) -> Result<Vec<u8>, AppError> {
    let current = parse_profile_image_fetch_url(url).map_err(AppError::UnsafeMediaFetch)?;
    if let Some(origins) = trusted_origins.as_deref()
        && !storage_sqlite::url_matches_trusted_origins(current.as_str(), origins)
    {
        return Err(AppError::UnsafeMediaFetch(
            "avatar URL is outside trusted deployment origins".into(),
        ));
    }
    fetch_http_with_bounded_redirects(
        current,
        max_bytes,
        tokio::time::Instant::now() + MEDIA_HTTP_TOTAL_TIMEOUT,
        None,
        None,
        move |url| async move { media_http_client_for_profile(&url, clients).await },
        move |current, location| {
            validate_profile_image_redirect_with_origins(
                current,
                location,
                trusted_origins.as_deref(),
            )
        },
    )
    .await
}

/// Vet every DNS answer before pinning a profile-image fetch.
pub(crate) fn vet_profile_fetch_resolved_addresses(addrs: &[SocketAddr]) -> Result<(), AppError> {
    for addr in addrs {
        reject_non_public_ip(addr.ip(), false).map_err(|err| {
            AppError::UnsafeMediaFetch(format!("unsafe profile image host address: {err}"))
        })?;
    }
    Ok(())
}

/// Shared manual redirect loop for Blossom blob and profile-image fetches.
/// Keep policy differences in the caller-supplied client and redirect validators.
/// Follow up to `MAX_BLOSSOM_REDIRECTS` redirects under one deadline.
///
/// A destination-policy refusal (`UnsafeMediaFetch`) from `client_for_url` is
/// preserved only for the first hop, where it means nothing was dialed. On a
/// redirect hop the origin server was already contacted and answered, so the
/// same refusal for the redirect target is reported as a `BlobStore` transfer
/// failure: the attachment is unavailable right now (the server may redirect
/// elsewhere or serve the blob on retry), not unfetchable by policy.
pub(super) async fn fetch_http_with_bounded_redirects<C, CFut, R>(
    current: Url,
    max_body_bytes: u64,
    deadline: tokio::time::Instant,
    startup_timeout: Option<Duration>,
    telemetry: Option<&PerformanceRecorder>,
    client_for_url: C,
    redirect_target: R,
) -> Result<Vec<u8>, AppError>
where
    C: FnMut(Url) -> CFut,
    CFut: std::future::Future<Output = Result<reqwest::Client, AppError>>,
    R: FnMut(&Url, &str) -> Result<Url, AppError>,
{
    fetch_http_resumable(
        current,
        max_body_bytes,
        deadline,
        startup_timeout,
        telemetry,
        None,
        None,
        client_for_url,
        redirect_target,
    )
    .await
    .map(|blob| blob.bytes)
    .map_err(AttachmentDownloadFailure::into_error)
}

fn download_phase_result<T, E>(
    result: Result<Result<T, NetworkPollError<E>>, tokio::time::error::Elapsed>,
    telemetry: Option<&PerformanceRecorder>,
    operation: AppPerformanceOperation,
    started: PerformanceTimer,
    audit_observation: Option<&DownloadObservationHandle>,
) -> Result<Result<T, E>, AttachmentDownloadFailure> {
    let result = match result {
        Ok(Err(NetworkPollError::Revoked(error))) => {
            record_download_failure_category(
                audit_observation,
                classify_download_failure(&error, None),
            );
            return Err(error);
        }
        Ok(Err(NetworkPollError::Operation(error))) => Ok(Err(error)),
        Ok(Ok(value)) => Ok(Ok(value)),
        Err(_) => {
            record_download_failure_category(audit_observation, AttachmentFailureCategory::Timeout);
            Err(AppError::BlobStore("request timed out".into()).into())
        }
    };
    record_download_phase(telemetry, operation, started, matches!(result, Ok(Ok(_))));
    result
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared resumable fetch loop takes URL, bounds, timing, telemetry, resume handle, audit observation, client factory, and redirect validator"
)]
async fn fetch_http_resumable<C, CFut, R>(
    mut current: Url,
    max_body_bytes: u64,
    deadline: tokio::time::Instant,
    startup_timeout: Option<Duration>,
    telemetry: Option<&PerformanceRecorder>,
    resume: Option<&Arc<super::attachment_resume::AttachmentResume>>,
    audit_observation: Option<&DownloadObservationHandle>,
    mut client_for_url: C,
    mut redirect_target: R,
) -> Result<FetchedBlob, AttachmentDownloadFailure>
where
    C: FnMut(Url) -> CFut,
    CFut: std::future::Future<Output = Result<reqwest::Client, AppError>>,
    R: FnMut(&Url, &str) -> Result<Url, AppError>,
{
    let mut redirects = 0_usize;
    let mut retried = false;
    let mut restarted_range = false;
    let startup_deadline = startup_timeout.map(|timeout| tokio::time::Instant::now() + timeout);
    let retry_deadline = startup_deadline.unwrap_or(deadline).min(deadline);
    let time_left = || -> Result<_, AppError> {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let startup_remaining = startup_deadline
            .map(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()))
            .unwrap_or(remaining);
        let operation = remaining.min(startup_remaining);
        if operation.is_zero() {
            return Err(AppError::BlobStore("request timed out".into()));
        }
        Ok((remaining, operation))
    };

    loop {
        let (_, operation_remaining) = time_left()?;
        let partial = match resume {
            Some(resume) => {
                // Select the file sink from fenced metadata before the array
                // loader can read a prefix or clear its durable checkpoint.
                if !resume.automatic
                    && resume
                        .checkpoint_total(&current)
                        .await?
                        .is_some_and(|total| total > resume.memory_sink_limit())
                {
                    return Err(AttachmentDownloadFailure::FileRequired);
                }
                resume.load(&current, max_body_bytes).await?
            }
            None => None,
        };
        if let Some((part, _)) = &partial
            && part.received == part.identity.total
        {
            if let Some(resume) = resume {
                resume
                    .progress(part.identity.total, Some(part.identity.total), true)
                    .await?;
            }
            return Ok(FetchedBlob {
                bytes: partial.expect("checked").1,
                response_url: current,
                resumed: true,
                content_type: None,
            });
        }
        // DNS/host setup is network work too: failed resolution must consume
        // the same durable budget as HTTP, redirects and locator fallback.
        if let Some(resume) = resume {
            resume.before_network().await?;
        }
        let host_setup_started = PerformanceTimer::start();
        let setup = async {
            match resume {
                Some(resume) => {
                    resume
                        .with_permission(client_for_url(current.clone()))
                        .await
                }
                None => client_for_url(current.clone())
                    .await
                    .map_err(NetworkPollError::Operation),
            }
        };
        let client = download_phase_result(
            tokio::time::timeout(operation_remaining, setup).await,
            telemetry,
            AppPerformanceOperation::MediaDownloadHostSetup,
            host_setup_started,
            audit_observation,
        )?
        .map_err(|error| {
            let cat = if matches!(error, AppError::UnsafeMediaFetch(_)) {
                AttachmentFailureCategory::PolicyBlocked
            } else {
                AttachmentFailureCategory::Dns
            };
            record_download_failure_category(audit_observation, cat);
            match error {
                AppError::UnsafeMediaFetch(detail) if redirects > 0 => AppError::BlobStore(format!(
                    "redirect target refused by destination policy after a permitted request: {detail}"
                )),
                other => other,
            }
        })?;
        let (remaining, operation_remaining) = time_left()?;
        let mut request = client.get(current.clone()).timeout(remaining);
        if resume.is_some() {
            request = request.header(reqwest::header::ACCEPT_ENCODING, "identity");
        }
        if let Some((part, _)) = &partial {
            request = request
                .header(reqwest::header::RANGE, format!("bytes={}-", part.received))
                .header(reqwest::header::IF_RANGE, &part.identity.etag);
        }
        let response_headers_started = PerformanceTimer::start();
        let send = async {
            match resume {
                Some(resume) => resume.with_permission(request.send()).await,
                None => request.send().await.map_err(NetworkPollError::Operation),
            }
        };
        let response = match download_phase_result(
            tokio::time::timeout(operation_remaining, send).await,
            telemetry,
            AppPerformanceOperation::MediaDownloadResponseHeaders,
            response_headers_started,
            audit_observation,
        )? {
            Ok(response) => response,
            Err(error) => {
                if error.is_connect() && !retried {
                    retried = true;
                    clear_download_attempt_outcome(audit_observation);
                    tokio::time::sleep_until(
                        (tokio::time::Instant::now() + BLOSSOM_RETRY_BACKOFF).min(retry_deadline),
                    )
                    .await;
                    continue;
                }
                let cat = if error.is_timeout() {
                    AttachmentFailureCategory::Timeout
                } else {
                    AttachmentFailureCategory::Connect
                };
                record_download_failure_category(audit_observation, cat);
                return Err(reqwest_blob_error(error).into());
            }
        };
        let status = response.status();
        record_download_http_status(audit_observation, status.as_u16());
        let content_type = response_content_type(&response);
        if status.is_server_error() && !retried {
            retried = true;
            clear_download_attempt_outcome(audit_observation);
            drop(response);
            tokio::time::sleep_until(
                (tokio::time::Instant::now() + BLOSSOM_RETRY_BACKOFF).min(retry_deadline),
            )
            .await;
            continue;
        }
        if let Some(context) = resume {
            let changed = partial.as_ref().is_some_and(|(part, _)| {
                super::attachment_resume::strong_etag(response.headers())
                    != Some(part.identity.etag.as_str())
            });
            if partial.is_some()
                && (status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE
                    || (status == reqwest::StatusCode::PARTIAL_CONTENT && changed))
                && !restarted_range
            {
                clear_download_attempt_outcome(audit_observation);
                context.clear(Some(&current)).await?;
                restarted_range = true;
                continue;
            }
            if status == reqwest::StatusCode::PARTIAL_CONTENT
                && !partial.as_ref().is_some_and(|(part, _)| {
                    super::attachment_resume::valid_range(
                        &response,
                        part.received,
                        part.identity.total,
                    )
                })
            {
                if partial.is_some() && !restarted_range {
                    clear_download_attempt_outcome(audit_observation);
                    context.clear(Some(&current)).await?;
                    restarted_range = true;
                    continue;
                }
                let _ = context.clear(Some(&current)).await;
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::InvalidResponse,
                );
                return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                    "invalid partial response".into(),
                )));
            }
            if status.is_success() {
                if status != reqwest::StatusCode::OK
                    && status != reqwest::StatusCode::PARTIAL_CONTENT
                {
                    let _ = context.clear(Some(&current)).await;
                    record_download_failure_category(
                        audit_observation,
                        AttachmentFailureCategory::InvalidResponse,
                    );
                    return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                        "unexpected media response".into(),
                    )));
                }
                let prefix = if status == reqwest::StatusCode::PARTIAL_CONTENT {
                    partial
                } else {
                    None
                };
                let resumed = prefix.is_some();
                if !context.automatic
                    && prefix.is_none()
                    && response
                        .content_length()
                        .is_none_or(|length| length > context.memory_sink_limit())
                {
                    return Err(AttachmentDownloadFailure::FileRequired);
                }
                let result = super::attachment_resume::read_body(
                    response,
                    &current,
                    max_body_bytes,
                    retry_deadline,
                    context,
                    prefix,
                    audit_observation,
                )
                .await;
                if let Err(ref error) = result {
                    super::audit::record_download_failure_category_if_unset(
                        audit_observation,
                        classify_download_failure(error, None),
                    );
                }
                if matches!(
                    result,
                    Err(AttachmentDownloadFailure::Stop(_)
                        | AttachmentDownloadFailure::SizeLimit(_, _))
                ) {
                    let _ = context.clear(Some(&current)).await;
                }
                return result.map(|bytes| FetchedBlob {
                    bytes,
                    response_url: current,
                    resumed,
                    content_type,
                });
            }
        }
        if status.is_success() {
            let result = read_limited_blossom_body_until(
                response,
                max_body_bytes,
                Some(retry_deadline),
                telemetry,
                audit_observation,
            )
            .await;
            if let Err(ref error) = result {
                super::audit::record_download_failure_category_if_unset(
                    audit_observation,
                    classify_download_failure(error, None),
                );
            }
            return result.map(|bytes| FetchedBlob {
                bytes,
                response_url: current,
                resumed: false,
                content_type,
            });
        }
        if !status.is_redirection() {
            record_download_failure_category(
                audit_observation,
                classify_http_status_failure(status.as_u16()),
            );
            let error = AppError::BlobStore(format!("download returned HTTP {}", status.as_u16()));
            // A content-addressed blob the server reports absent or gone will
            // not reappear at this locator; other statuses may be transient.
            return Err(match status {
                reqwest::StatusCode::NOT_FOUND => AttachmentDownloadFailure::MissingBlob(error),
                reqwest::StatusCode::GONE => AttachmentDownloadFailure::Stop(error),
                _ => error.into(),
            });
        }

        if redirects >= BLOSSOM_REDIRECT_LIMIT {
            record_download_failure_category(
                audit_observation,
                AttachmentFailureCategory::Redirect,
            );
            return Err(AppError::BlobStore(format!(
                "media redirect chain exceeded {BLOSSOM_REDIRECT_LIMIT} hops"
            ))
            .into());
        }
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .ok_or_else(|| {
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::Redirect,
                );
                AppError::BlobStore("redirect response did not include Location".into())
            })?
            .to_str()
            .map_err(|_| {
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::Redirect,
                );
                AppError::BlobStore("redirect Location header is invalid".into())
            })?;
        // A retryable redirect failure does not invalidate the saved representation.
        current = redirect_target(&current, location).inspect_err(|err| {
            record_download_failure_category(audit_observation, classify_download_error(err));
        })?;
        clear_download_attempt_outcome(audit_observation);
        redirects += 1;
    }
}

fn validated_media_domain_pin(
    domain: &str,
    addrs: &[SocketAddr],
    allow_loopback: bool,
) -> Result<(String, Vec<SocketAddr>), AppError> {
    if addrs.is_empty() {
        return Err(AppError::BlobStore(
            "media host DNS lookup returned no addresses".into(),
        ));
    }
    for addr in addrs {
        reject_non_public_ip(addr.ip(), allow_loopback).map_err(|err| {
            AppError::UnsafeMediaFetch(format!("unsafe media host address: {err}"))
        })?;
    }
    Ok((domain.to_ascii_lowercase(), addrs.to_vec()))
}

/// The account-less profile-image fetch's clients: built once (the TLS
/// roots are parsed once), but they pool no connection and resume no TLS
/// session, so nothing links one caller's fetch to another's (mdk#3805).
static UNPOOLED_PROFILE_MEDIA_HTTP: std::sync::LazyLock<SharedMediaClients> =
    std::sync::LazyLock::new(|| {
        SharedMediaClients::new(profile_dns_resolver(), MediaPooling::Unpooled)
    });

/// A client for one profile-image hop out of `clients`, `url`'s host vetted
/// (public addresses only) and pinned first.
async fn media_http_client_for_profile(
    url: &Url,
    clients: &SharedMediaClients,
) -> Result<reqwest::Client, AppError> {
    let pin = resolve_media_host_for_profile(url, &clients.resolver).await?;
    clients.pin(pin.as_ref());
    Ok(clients.client(Some(MEDIA_HTTP_READ_TIMEOUT), false)?.0)
}

async fn resolve_media_host_for_profile(
    url: &Url,
    resolver: &DnsResolver,
) -> Result<Option<(String, Vec<SocketAddr>)>, AppError> {
    match url
        .host()
        .ok_or_else(|| AppError::UnsafeMediaFetch("profile image URL is missing a host".into()))?
    {
        Host::Domain(domain) => {
            let port = url.port_or_known_default().ok_or_else(|| {
                AppError::UnsafeMediaFetch("profile image URL is missing a fetch port".into())
            })?;
            let addrs = resolver(domain.to_owned(), port).await?;
            if addrs.is_empty() {
                return Err(AppError::BlobStore(
                    "media host DNS lookup returned no addresses".into(),
                ));
            }
            vet_profile_fetch_resolved_addresses(&addrs)?;
            Ok(Some((domain.to_ascii_lowercase(), addrs)))
        }
        Host::Ipv4(addr) => {
            reject_non_public_ip(IpAddr::V4(addr), false).map_err(|err| {
                AppError::UnsafeMediaFetch(format!("unsafe profile image host address: {err}"))
            })?;
            Ok(None)
        }
        Host::Ipv6(addr) => {
            reject_non_public_ip(IpAddr::V6(addr), false).map_err(|err| {
                AppError::UnsafeMediaFetch(format!("unsafe profile image host address: {err}"))
            })?;
            Ok(None)
        }
    }
}

pub(super) fn validate_blossom_redirect_target(
    current: &Url,
    next: &Url,
    allow_loopback_http: bool,
) -> Result<(), AppError> {
    validate_blossom_fetch_url_with_max_len(
        next,
        allow_loopback_http,
        ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN,
    )
    .map_err(|err| AppError::BlobStore(format!("unsafe Blossom redirect URL: {err}")))?;
    validate_blossom_redirect_host(current, next)
        .map_err(|err| AppError::BlobStore(format!("unsafe Blossom redirect host: {err}")))
}

pub(super) fn validate_ratchet_tree_redirect_target(
    current: &Url,
    next: &Url,
    allow_loopback_http: bool,
) -> Result<(), AppError> {
    validate_ratchet_tree_fetch_url(next, allow_loopback_http)
        .map_err(|err| AppError::BlobStore(format!("unsafe Blossom redirect URL: {err}")))?;
    validate_blossom_redirect_host(current, next)
        .map_err(|err| AppError::BlobStore(format!("unsafe Blossom redirect host: {err}")))
}

/// Outcome of bounded Blossom retrieval for an external ratchet-tree blob.
#[derive(Debug)]
pub(crate) enum RatchetTreeBlobFetchResult {
    /// Bytes matched exact declared length and SHA-256.
    Fetched {
        bytes: Vec<u8>,
        downloaded_bytes: u64,
    },
    /// Candidate URLs were unavailable, returned mismatched/oversized bytes, or
    /// timed out; hold & retry under Rule R4.
    Unavailable { downloaded_bytes: u64 },
}

/// Dial-safe bounded HTTP fetch for one external ratchet-tree blob across its
/// ordered usable `blossom-v1` candidate URLs. Never reads more than
/// `expected_size` bytes from the response stream and verifies exact length and
/// SHA-256 before returning `Fetched`.
pub(crate) async fn fetch_ratchet_tree_blob(
    transport: &BlossomHttpTransport,
    urls: &[Url],
    expected_sha256: [u8; 32],
    expected_size: u32,
    max_total_bytes: u64,
) -> RatchetTreeBlobFetchResult {
    use sha2::{Digest, Sha256};

    let deadline = tokio::time::Instant::now() + transport.transfer_timeout;
    let mut downloaded_bytes = 0u64;
    let expected_size_u64 = u64::from(expected_size);
    let expected_size_usize = expected_size as usize;

    'candidates: for initial in urls {
        if downloaded_bytes.saturating_add(expected_size_u64) > max_total_bytes {
            break 'candidates;
        }
        let mut current = initial.clone();
        if validate_ratchet_tree_fetch_url(&current, transport.allow_loopback_http).is_err() {
            continue;
        }
        let mut redirects = 0usize;
        let response = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break 'candidates;
            }
            let startup_remaining = remaining.min(transport.candidate_startup_timeout);
            let client = match tokio::time::timeout(
                startup_remaining,
                transport.client_for_url_with_max_len(&current, RATCHET_TREE_MAX_LOCATOR_VALUE_LEN),
            )
            .await
            {
                Ok(Ok(client)) => client,
                _ => continue 'candidates,
            };
            let request = client
                .get(current.clone())
                .timeout(remaining)
                .header(reqwest::header::ACCEPT_ENCODING, "identity");
            let response = match tokio::time::timeout(startup_remaining, request.send()).await {
                Ok(Ok(response)) => response,
                _ => continue 'candidates,
            };
            if response.status().is_redirection() {
                if redirects >= BLOSSOM_REDIRECT_LIMIT {
                    continue 'candidates;
                }
                let Some(raw_location) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                else {
                    continue 'candidates;
                };
                if raw_location.len() > RATCHET_TREE_MAX_LOCATOR_VALUE_LEN {
                    continue 'candidates;
                }
                let Ok(next) = current.join(raw_location.trim()) else {
                    continue 'candidates;
                };
                if validate_ratchet_tree_redirect_target(
                    &current,
                    &next,
                    transport.allow_loopback_http,
                )
                .is_err()
                {
                    continue 'candidates;
                }
                redirects += 1;
                current = next;
                continue;
            }
            break response;
        };

        if response.status() != reqwest::StatusCode::OK {
            continue;
        }
        if response
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .is_some_and(|value| value.as_bytes() != b"identity")
        {
            continue;
        }
        if response
            .content_length()
            .is_some_and(|len| len != expected_size_u64)
        {
            continue;
        }

        let mut response = response;
        let mut buf = Vec::with_capacity(expected_size_usize.min(64 * 1024));
        let mut mismatched = false;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break 'candidates;
            }
            let step_timeout = remaining.min(BODY_IDLE_TIMEOUT);
            let chunk = match tokio::time::timeout(step_timeout, response.chunk()).await {
                Ok(Ok(Some(chunk))) => chunk,
                Ok(Ok(None)) => break,
                _ => {
                    mismatched = true;
                    break;
                }
            };
            downloaded_bytes = downloaded_bytes.saturating_add(chunk.len() as u64);
            if downloaded_bytes > max_total_bytes {
                break 'candidates;
            }
            let Some(next_len) = buf.len().checked_add(chunk.len()) else {
                mismatched = true;
                break;
            };
            if next_len > expected_size_usize {
                mismatched = true;
                break;
            }
            buf.extend_from_slice(&chunk);
        }
        if !mismatched
            && buf.len() == expected_size_usize
            && <[u8; 32]>::from(Sha256::digest(&buf)) == expected_sha256
        {
            return RatchetTreeBlobFetchResult::Fetched {
                bytes: buf,
                downloaded_bytes,
            };
        }
    }

    RatchetTreeBlobFetchResult::Unavailable { downloaded_bytes }
}

fn validate_blossom_redirect_host(current: &Url, next: &Url) -> Result<(), String> {
    let current_host = current
        .host()
        .ok_or("redirect source URL must include a host")?;
    let next_host = next
        .host()
        .ok_or("redirect target URL must include a host")?;
    if url_hosts_match(&current_host, &next_host) {
        return Ok(());
    }
    match (current_host, next_host) {
        (Host::Domain(current_domain), Host::Domain(next_domain))
            if same_registrable_domain(current_domain, next_domain) =>
        {
            Ok(())
        }
        _ => Err("redirect host must stay on the same host or registrable domain".into()),
    }
}

/// Allows the storage redirect from `blossom.primal.net` to `r2a.primal.net`
/// (mdk#5254). A shared registrable domain does not prove common ownership.
fn redirect_preserves_domain_scheme_and_port(current: &Url, next: &Url) -> bool {
    current.scheme() == next.scheme()
        && current.port_or_known_default() == next.port_or_known_default()
        && validate_blossom_redirect_host(current, next).is_ok()
}

fn url_hosts_match(left: &Host<&str>, right: &Host<&str>) -> bool {
    match (left, right) {
        (Host::Domain(left), Host::Domain(right)) => left.eq_ignore_ascii_case(right),
        (Host::Ipv4(left), Host::Ipv4(right)) => left == right,
        (Host::Ipv6(left), Host::Ipv6(right)) => left == right,
        _ => false,
    }
}

fn same_registrable_domain(left: &str, right: &str) -> bool {
    let left = left.trim_end_matches('.').to_ascii_lowercase();
    let right = right.trim_end_matches('.').to_ascii_lowercase();
    match (psl::domain_str(&left), psl::domain_str(&right)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

#[cfg(test)]
async fn media_http_client_for_url(
    url: &Url,
    allow_loopback_http: bool,
) -> Result<reqwest::Client, AppError> {
    static TEST_MEDIA_HTTP: std::sync::LazyLock<SharedMediaClients> =
        std::sync::LazyLock::new(|| {
            SharedMediaClients::new(system_dns_resolver(), MediaPooling::Unpooled)
        });
    let pin = resolve_pinned_media_host_for_url(url, allow_loopback_http).await?;
    let allow_loopback = url.scheme() == "http"
        && allow_loopback_http
        && url.host().map(is_loopback_host).unwrap_or(false);
    TEST_MEDIA_HTTP.pin(pin.as_ref());
    Ok(TEST_MEDIA_HTTP
        .client(Some(MEDIA_HTTP_READ_TIMEOUT), allow_loopback)?
        .0)
}

#[cfg(test)]
async fn resolve_pinned_media_host_for_url(
    url: &Url,
    allow_loopback_http: bool,
) -> Result<Option<(String, Vec<SocketAddr>)>, AppError> {
    validate_blossom_fetch_url(url, allow_loopback_http)
        .map_err(|err| AppError::UnsafeMediaFetch(format!("unsafe Blossom URL: {err}")))?;
    let allow_loopback = url.scheme() == "http"
        && allow_loopback_http
        && url.host().map(is_loopback_host).unwrap_or(false);
    resolve_media_host_with(url, allow_loopback, &system_dns_resolver()).await
}

fn build_shared_media_http_client(
    resolver: VettedMediaResolver,
    read_timeout: Option<Duration>,
    pooling: MediaPooling,
) -> Result<reqwest::Client, AppError> {
    let mut builder = media_http_builder(read_timeout)?.dns_resolver(Arc::new(resolver));
    if pooling == MediaPooling::Unpooled {
        builder = builder
            .pool_max_idle_per_host(0)
            .use_preconfigured_tls(transport_nostr_adapter::tls::http1_unresumed_client_config());
    }
    builder
        .build()
        .map_err(|_| AppError::BlobStore("failed to build HTTP client".into()))
}

/// Every media client's policy: the process proxy, no redirects (each hop
/// is validated and dialed by the caller), connect and total timeouts, the
/// read timeout of its profile, and no transparent decompression.
fn media_http_builder(read_timeout: Option<Duration>) -> Result<reqwest::ClientBuilder, AppError> {
    let mut builder = crate::network_proxy::http_builder()
        .map_err(crate::network_proxy::config_error)?
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(MEDIA_HTTP_CONNECT_TIMEOUT)
        .timeout(MEDIA_HTTP_TOTAL_TIMEOUT)
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate();
    if let Some(read_timeout) = read_timeout {
        builder = builder.read_timeout(read_timeout);
    }
    Ok(builder)
}

#[cfg(test)]
pub(super) fn build_pinned_media_http_client_for_test(
    pin: Option<(String, Vec<SocketAddr>)>,
) -> Result<reqwest::Client, AppError> {
    let mut pins_map = HashMap::new();
    if let Some((domain, addrs)) = pin {
        pins_map.insert(
            domain.to_ascii_lowercase(),
            dedup_addrs_preserving_order(
                addrs.into_iter().map(|addr| SocketAddr::new(addr.ip(), 0)),
            ),
        );
    }
    let resolver = VettedMediaResolver {
        pins: Arc::new(StdMutex::new(pins_map)),
        allow_loopback: true,
        resolver: Arc::new(|_, _| {
            Box::pin(async {
                Err(AppError::BlobStore(
                    "unexpected fallback DNS lookup in pinned media test".into(),
                ))
            })
        }),
    };
    build_shared_media_http_client(
        resolver,
        Some(MEDIA_HTTP_READ_TIMEOUT),
        MediaPooling::Transport,
    )
}

async fn resolve_media_host_with(
    url: &Url,
    allow_loopback: bool,
    resolver: &DnsResolver,
) -> Result<Option<(String, Vec<SocketAddr>)>, AppError> {
    match url
        .host()
        .ok_or_else(|| AppError::BlobStore("Blossom URL is missing a host".into()))?
    {
        Host::Domain(domain) => {
            let port = url
                .port_or_known_default()
                .ok_or_else(|| AppError::BlobStore("Blossom URL is missing a fetch port".into()))?;
            let addrs = resolver(domain.to_owned(), port).await?;
            validated_media_domain_pin(domain, &addrs, allow_loopback).map(Some)
        }
        Host::Ipv4(addr) => {
            reject_non_public_ip(IpAddr::V4(addr), allow_loopback).map_err(|err| {
                AppError::UnsafeMediaFetch(format!("unsafe media host address: {err}"))
            })?;
            Ok(None)
        }
        Host::Ipv6(addr) => {
            reject_non_public_ip(IpAddr::V6(addr), allow_loopback).map_err(|err| {
                AppError::UnsafeMediaFetch(format!("unsafe media host address: {err}"))
            })?;
            Ok(None)
        }
    }
}

pub(crate) async fn read_limited_blossom_body(
    response: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, AppError> {
    read_limited_blossom_body_until(response, max_bytes, None, None, None)
        .await
        .map_err(AttachmentDownloadFailure::into_error)
}

async fn read_limited_blossom_upload_body(
    response: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, AppError> {
    tokio::time::timeout(
        MEDIA_HTTP_READ_TIMEOUT,
        read_limited_blossom_body(response, max_bytes),
    )
    .await
    .map_err(|_| AppError::MediaUploadTimedOut)?
}

/// Stream a response under size and first-byte bounds while recording only
/// aggregate first-byte and body-transfer outcomes.
async fn read_limited_blossom_body_until(
    response: reqwest::Response,
    max_bytes: u64,
    first_byte_deadline: Option<tokio::time::Instant>,
    telemetry: Option<&PerformanceRecorder>,
    audit_observation: Option<&DownloadObservationHandle>,
) -> Result<Vec<u8>, AttachmentDownloadFailure> {
    if let Some(content_length) = response.content_length()
        && content_length > max_bytes
    {
        record_download_failure_category(
            audit_observation,
            AttachmentFailureCategory::PolicyBlocked,
        );
        return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
            format!("download exceeds {max_bytes} bytes"),
        )));
    }
    let mut body = Vec::new();
    let mut response = response;
    let first_byte_started = PerformanceTimer::start();
    let mut body_started = None;
    loop {
        let next_result = if body.is_empty()
            && let Some(deadline) = first_byte_deadline
        {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadFirstByte,
                    first_byte_started,
                    false,
                );
                record_download_failure_category(
                    audit_observation,
                    AttachmentFailureCategory::Timeout,
                );
                return Err(AppError::BlobStore("request timed out".into()).into());
            }
            tokio::time::timeout(remaining, response.chunk())
                .await
                .map_err(|_| {
                    record_download_failure_category(
                        audit_observation,
                        AttachmentFailureCategory::Timeout,
                    );
                    AppError::BlobStore("request timed out".into())
                })
                .and_then(|result| {
                    result.map_err(|err| {
                        record_download_failure_category(
                            audit_observation,
                            super::audit::classify_reqwest_error(&err),
                        );
                        reqwest_blob_error(err)
                    })
                })
        } else {
            response.chunk().await.map_err(|err| {
                record_download_failure_category(
                    audit_observation,
                    super::audit::classify_reqwest_error(&err),
                );
                reqwest_blob_error(err)
            })
        };
        let next = match next_result {
            Ok(next) => next,
            Err(error) => {
                let (operation, started_at) = match body_started {
                    Some(started_at) => (
                        AppPerformanceOperation::MediaDownloadBodyTransfer,
                        started_at,
                    ),
                    None => (
                        AppPerformanceOperation::MediaDownloadFirstByte,
                        first_byte_started,
                    ),
                };
                record_download_phase(telemetry, operation, started_at, false);
                return Err(error.into());
            }
        };
        let Some(chunk) = next else {
            match body_started {
                Some(started_at) => record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadBodyTransfer,
                    started_at,
                    true,
                ),
                None => record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadFirstByte,
                    first_byte_started,
                    false,
                ),
            }
            break;
        };
        if body_started.is_none() {
            record_download_phase(
                telemetry,
                AppPerformanceOperation::MediaDownloadFirstByte,
                first_byte_started,
                true,
            );
            body_started = Some(PerformanceTimer::start());
        }
        let next_len = body
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| AppError::BlobStore(format!("download exceeds {max_bytes} bytes")));
        let next_len = match next_len {
            Ok(next_len) => next_len,
            Err(error) => {
                record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadBodyTransfer,
                    body_started.unwrap_or_else(PerformanceTimer::start),
                    false,
                );
                return Err(error.into());
            }
        };
        if next_len as u64 > max_bytes {
            record_download_phase(
                telemetry,
                AppPerformanceOperation::MediaDownloadBodyTransfer,
                body_started.unwrap_or_else(PerformanceTimer::start),
                false,
            );
            return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                format!("download exceeds {max_bytes} bytes"),
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Record one fixed phase without accepting caller-controlled labels.
fn record_download_phase(
    telemetry: Option<&PerformanceRecorder>,
    operation: AppPerformanceOperation,
    started_at: PerformanceTimer,
    success: bool,
) {
    if let Some(telemetry) = telemetry {
        telemetry.record(operation, started_at.elapsed(), success);
    }
}

/// Canonical Blossom upload URL (`<base>/upload`) when `server` is a valid V2
/// encrypted-media endpoint base (rejecting queries, fragments, credentials,
/// and overlong bases BEFORE deriving request paths) and both `<base>/upload`
/// and extensionless `<base>/<sha256>` pass host-safety and length validation
/// under `allow_loopback_http`, else `None`.
pub(crate) fn canonical_deployment_blossom_upload_url(
    server: &str,
    allow_loopback_http: bool,
) -> Option<String> {
    canonical_blossom_upload_url_inner(server, allow_loopback_http, true)
}

/// Canonical Blossom upload URL (`<base>/upload`) for a group-policy endpoint
/// (which may be V1 or V2; V2 component decode already rejects queries, while
/// legacy V1 component state may carry a query). Rejects raw credentials,
/// fragments, and overlong bases before deriving `/upload` and extensionless
/// `/<sha256>`, and validates host safety and length under `allow_loopback_http`.
pub(crate) fn canonical_group_blossom_upload_url(
    server: &str,
    allow_loopback_http: bool,
) -> Option<String> {
    canonical_blossom_upload_url_inner(server, allow_loopback_http, false)
}

fn canonical_blossom_upload_url_inner(
    server: &str,
    allow_loopback_http: bool,
    enforce_v2_base_rules: bool,
) -> Option<String> {
    let base = if enforce_v2_base_rules {
        cgka_traits::app_components::validate_and_normalize_blob_endpoint_url_v2(server).ok()?
    } else {
        let trimmed = server.trim();
        if trimmed.is_empty() || trimmed.len() > ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN {
            return None;
        }
        let parsed = Url::parse(trimmed).ok()?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return None;
        }
        trimmed.to_owned()
    };
    let (upload_url, _) = blossom_endpoint(&base, "upload").ok()?;
    validate_blossom_fetch_url(&upload_url, allow_loopback_http).ok()?;
    let (blob_url, _) = blossom_endpoint(&base, &"0".repeat(64)).ok()?;
    validate_blossom_fetch_url(&blob_url, allow_loopback_http).ok()?;
    Some(upload_url.into())
}

/// Apply the real transport's static contact and V2 base-URL policy to an
/// upload/fetch Blossom endpoint. DNS resolution and connection failures remain
/// the transfer's responsibility.
pub(crate) fn blossom_upload_endpoint_allowed(server: &str, allow_loopback_http: bool) -> bool {
    canonical_deployment_blossom_upload_url(server, allow_loopback_http).is_some()
}

/// Apply the real transport's static contact and V2 base-URL policy to a
/// ratchet-tree Blossom upload endpoint, preserving the 2,176-byte
/// `RATCHET_TREE_MAX_LOCATOR_VALUE_LEN` bound used by `validate_ratchet_tree_fetch_url`.
pub(crate) fn ratchet_tree_upload_endpoint_allowed(
    server: &str,
    allow_loopback_http: bool,
) -> bool {
    let Ok(base) = cgka_traits::app_components::validate_and_normalize_blob_endpoint_url_v2(server)
    else {
        return false;
    };
    let Ok((upload_url, _)) = blossom_endpoint(&base, "upload") else {
        return false;
    };
    if validate_ratchet_tree_fetch_url(&upload_url, allow_loopback_http).is_err() {
        return false;
    }
    let Ok((blob_url, _)) = blossom_endpoint(&base, &"0".repeat(64)) else {
        return false;
    };
    validate_ratchet_tree_fetch_url(&blob_url, allow_loopback_http).is_ok()
}

/// Canonical Blossom upload URL (`<base>/upload`) when `server` is a valid V2
/// deployment media endpoint whose receiver `.bin` fetch URL
/// (`<base>/<64-hex>.bin`) and `<base>/upload` both pass host-safety and
/// 2,048-byte length validation under `allow_loopback_http`.
///
/// Using this stricter receiver-compatible check for deployment mirroring
/// ensures MDK never stops mirroring after uploading to a boundary-length
/// deployment server whose `.bin` URL same-deployment receivers would skip.
pub(crate) fn canonical_deployment_blossom_mirror_upload_url(
    server: &str,
    allow_loopback_http: bool,
) -> Option<String> {
    let base = canonical_deployment_blossom_fetch_base_url(server, allow_loopback_http)?;
    let (upload_url, _) = blossom_endpoint(&base, "upload").ok()?;
    validate_blossom_fetch_url(&upload_url, allow_loopback_http).ok()?;
    Some(upload_url.into())
}

/// V2-normalized base URL for a deployment media endpoint that receivers can
/// actually fetch at `<base>/<64-hex>.bin` under `allow_loopback_http` and the
/// 2,048-byte media URL limit (rejecting queries, fragments, credentials, and
/// bases whose `.bin` URL would exceed `ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN`).
pub(crate) fn canonical_deployment_blossom_fetch_base_url(
    server: &str,
    allow_loopback_http: bool,
) -> Option<String> {
    let base =
        cgka_traits::app_components::validate_and_normalize_blob_endpoint_url_v2(server).ok()?;
    let (bin_url, _) = blossom_endpoint(&base, &format!("{}.bin", "0".repeat(64))).ok()?;
    validate_blossom_fetch_url(&bin_url, allow_loopback_http).ok()?;
    Some(base)
}

/// Normalized, deduplicated deployment `blossom-v1` endpoints whose `.bin`
/// fetch URL passes V2 base-URL, host-safety, and 2,048-byte length rules.
pub(crate) fn usable_deployment_fetch_endpoints(
    endpoints: &[String],
    allow_loopback_http: bool,
) -> Vec<crate::AppBlobEndpoint> {
    let mut seen = HashSet::new();
    let mut usable = Vec::new();
    for endpoint in endpoints {
        if let Some(base_url) =
            canonical_deployment_blossom_fetch_base_url(endpoint, allow_loopback_http)
            && seen.insert(base_url.clone())
        {
            usable.push(crate::AppBlobEndpoint {
                locator_kind: BLOSSOM_LOCATOR_KIND_V1.to_owned(),
                base_url,
            });
        }
    }
    usable
}

fn blossom_endpoint(server: &str, leaf: &str) -> Result<(Url, String), AppError> {
    let mut url = Url::parse(server.trim())
        .map_err(|_| AppError::BlobStore("invalid Blossom server URL".into()))?;
    match url.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(AppError::BlobStore(
                "Blossom server URL must be http or https".into(),
            ));
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| AppError::BlobStore("Blossom server URL is missing a host".into()))?
        .to_ascii_lowercase();
    set_blossom_path(&mut url, leaf);
    Ok((url, host))
}

fn set_blossom_path(url: &mut Url, leaf: &str) {
    let path = format!("{}/{}", url.path().trim_end_matches('/'), leaf);
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
}

pub(crate) fn blossom_blob_url(server: &str, encrypted_hash_hex: &str) -> String {
    blossom_blob_url_with_extension(server, encrypted_hash_hex, Some(".bin"))
}

pub(super) fn blossom_blob_url_with_extension(
    server: &str,
    hash_hex: &str,
    extension: Option<&str>,
) -> String {
    let suffix = extension.unwrap_or_default();
    match Url::parse(server.trim()) {
        Ok(mut url) => {
            set_blossom_path(&mut url, &format!("{hash_hex}{suffix}"));
            url.to_string()
        }
        Err(_) => format!("{}/{}{}", server.trim_end_matches('/'), hash_hex, suffix),
    }
}

pub(crate) fn blossom_content_hash_from_url(url: &str) -> Option<String> {
    let url = Url::parse(url).ok()?;
    let path = url.path();
    let bytes = path.as_bytes();
    bytes.windows(64).rev().find_map(|window| {
        let candidate = std::str::from_utf8(window).ok()?;
        (candidate.len() == 64 && hex::decode(candidate).is_ok())
            .then(|| candidate.to_ascii_lowercase())
    })
}

/// A kind 24242 authorization for the BUD-01 `verb` on `encrypted_hash_hex`
/// at `server_host`, with `content` as its human-readable description.
async fn blossom_authorization_header(
    signer: &dyn MarmotNostrSigner,
    server_host: &str,
    encrypted_hash_hex: &str,
    verb: &str,
    content: &str,
) -> Result<String, AppError> {
    let now = unix_now_seconds();
    let expiration = now + BLOSSOM_UPLOAD_AUTH_TTL.as_secs();
    let tags = [
        Tag::parse(["t", verb]),
        Tag::parse(["expiration", &expiration.to_string()]),
        Tag::parse(["x", encrypted_hash_hex]),
        Tag::parse(["server", server_host]),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>()
    .map_err(|err| AppError::BlobStore(format!("failed to build Blossom auth tag: {err}")))?;
    let public_key = signer
        .get_public_key()
        .await
        .map_err(|err| crate::external_signer_error(err, "Blossom auth public key"))?;
    let mut unsigned = EventBuilder::new(Kind::Custom(24242), content)
        .tags(tags)
        .custom_created_at(NostrTimestamp::from(now))
        .finalize_unsigned(public_key);
    unsigned.ensure_id();
    // A host-registered signer answers the public key from its pinned key, so
    // only the signature can wait on the host or the user. A signer that gave
    // up on its own (a NIP-46 timeout) or a host adapter that refused the call
    // counts as unanswered too, so the upload does not ask it again for the
    // next server.
    let unanswered = || AppError::ExternalSignerUnanswered(public_key.to_hex());
    let event = tokio::time::timeout(BLOSSOM_AUTH_SIGN_WAIT, signer.sign_event(unsigned))
        .await
        .map_err(|_| unanswered())?
        .map_err(|err| {
            if err.to_string().contains(crate::EXTERNAL_SIGNER_UNANSWERED) {
                unanswered()
            } else {
                crate::external_signer_error(err, "Blossom auth")
            }
        })?;
    Ok(format!(
        "Nostr {}",
        BASE64_URL_SAFE_NO_PAD.encode(event.as_json())
    ))
}

fn reqwest_blob_error(err: reqwest::Error) -> AppError {
    if let Some(status) = err.status() {
        AppError::BlobStore(format!("HTTP {}", status.as_u16()))
    } else if err.is_timeout() {
        AppError::BlobStore("request timed out".into())
    } else if err.is_connect() {
        AppError::BlobStore("connection failed".into())
    } else if err.is_decode() {
        AppError::BlobStore("invalid response body".into())
    } else {
        AppError::BlobStore("request failed".into())
    }
}

fn reqwest_upload_error(err: reqwest::Error) -> AppError {
    if err.is_timeout() {
        AppError::MediaUploadTimedOut
    } else {
        reqwest_blob_error(err)
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[test]
    fn blossom_operation_urls_preserve_the_server_base_path() {
        let hash = "ab".repeat(32);
        for (server, root) in [
            ("https://media.example", "https://media.example"),
            ("https://media.example/", "https://media.example"),
            ("https://media.example/media", "https://media.example/media"),
            (
                "https://media.example/media/?q=1#part",
                "https://media.example/media",
            ),
            (
                "  https://MEDIA.EXAMPLE:443/nested/%2Ffiles///?q=1#part  ",
                "https://media.example/nested/%2Ffiles",
            ),
            (
                "http://127.0.0.1:8080/media/",
                "http://127.0.0.1:8080/media",
            ),
        ] {
            let (upload, _) = blossom_endpoint(server, "upload").unwrap();
            let (delete, _) = blossom_endpoint(server, &hash).unwrap();
            assert_eq!(
                (
                    upload.to_string(),
                    blossom_blob_url_with_extension(server, &hash, None),
                    blossom_blob_url(server, &hash),
                    delete.to_string(),
                ),
                (
                    format!("{root}/upload"),
                    format!("{root}/{hash}"),
                    format!("{root}/{hash}.bin"),
                    format!("{root}/{hash}"),
                ),
                "upload, synthesized fetch and deletion must stay under the configured server base",
            );
        }
    }
}

#[cfg(test)]
mod tor_resolve_error_tests {
    use super::*;

    /// A Tor RESOLVE answer outside the public range is the adapter's
    /// destination refusal. It must stay `UnsafeMediaFetch`, which callers
    /// treat as final, rather than a transient DNS failure they retry.
    #[test]
    fn a_rejected_address_refuses_while_a_timeout_stays_transient() {
        let refused = tor_resolve_error(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "non-public address",
        ));
        assert!(matches!(refused, AppError::UnsafeMediaFetch(_)));
        assert!(!crate::media::avatar::retryable(&refused));

        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::Other,
        ] {
            let transient = tor_resolve_error(std::io::Error::new(kind, "resolve failed"));
            assert!(matches!(transient, AppError::BlobStore(_)), "{kind:?}");
        }
    }
}

#[cfg(test)]
mod resolver_tests {
    use super::*;
    use reqwest::dns::Resolve as _;

    async fn resolve(
        resolver: &VettedMediaResolver,
        name: &str,
    ) -> Result<Vec<SocketAddr>, String> {
        let name = name.parse::<reqwest::dns::Name>().unwrap();
        resolver
            .resolve(name)
            .await
            .map(Iterator::collect)
            .map_err(|error| error.to_string())
    }

    fn unreachable_resolver() -> DnsResolver {
        Arc::new(|_, _| Box::pin(async { panic!("every name here is pinned or a literal") }))
    }

    /// A resolver answering `ip` for any name at the asked port, counting
    /// its lookups.
    fn counting_resolver(
        ip: &'static str,
        lookups: Arc<std::sync::atomic::AtomicUsize>,
    ) -> DnsResolver {
        Arc::new(move |_, port| {
            lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { Ok(vec![format!("{ip}:{port}").parse().unwrap()]) })
        })
    }

    fn transport(resolver: DnsResolver) -> BlossomHttpTransport {
        BlossomHttpTransport::for_test_with_resolver(
            false,
            Duration::from_secs(60),
            Duration::from_secs(1),
            resolver,
        )
    }

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    /// A pin holds addresses, not ports: preparing a host on 443 and on
    /// 8443 leaves one port-free set, so a default-port request is never
    /// sent to 8443. A name with no pin goes to the transport's own resolver
    /// and comes back port-free too.
    #[tokio::test]
    async fn a_pin_holds_no_port_and_a_miss_asks_the_transport_resolver() {
        let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let transport = transport(counting_resolver("1.1.1.1", lookups.clone()));
        let hash = "ab".repeat(32);
        transport
            .client_for_url(&url(&format!("https://media.example/{hash}")))
            .await
            .unwrap();
        transport
            .client_for_url(&url(&format!("https://media.example:8443/{hash}")))
            .await
            .unwrap();
        let resolver = VettedMediaResolver {
            pins: transport.inner.clients.pins.clone(),
            allow_loopback: false,
            resolver: transport.inner.resolver.clone(),
        };
        let unpinned: SocketAddr = "1.1.1.1:0".parse().unwrap();
        assert_eq!(
            resolve(&resolver, "media.example").await,
            Ok(vec![unpinned])
        );
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            resolve(&resolver, "other.example").await,
            Ok(vec![unpinned])
        );
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    /// The pin table is bounded apart from the origins, so a pin can go
    /// while its origin's client is still leased: handing that client out
    /// again puts the pin back, without a new lookup.
    #[tokio::test]
    async fn a_leased_client_restores_its_evicted_pin() {
        let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let transport = transport(counting_resolver("1.1.1.1", lookups.clone()));
        let media = url(&format!("https://media.example/{}", "ab".repeat(32)));
        transport.client_for_url(&media).await.unwrap();
        for index in 0..BLOSSOM_ORIGIN_CACHE_LIMIT {
            transport.inner.clients.pin(Some(&(
                format!("filler-{index}.example"),
                vec!["1.1.1.1:443".parse().unwrap()],
            )));
        }
        transport
            .inner
            .clients
            .pins
            .lock()
            .unwrap()
            .remove("media.example");
        transport.client_for_url(&media).await.unwrap();
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            transport
                .inner
                .clients
                .pins
                .lock()
                .unwrap()
                .get("media.example"),
            Some(&vec!["1.1.1.1:0".parse().unwrap()])
        );
        assert!(transport.inner.clients.pins.lock().unwrap().len() <= BLOSSOM_ORIGIN_CACHE_LIMIT);
    }

    /// An account's avatar picture loads through that account's transport:
    /// its resolver answers, its pool serves, and another account's
    /// transport is never touched, so two accounts share no connection or
    /// TLS session.
    #[tokio::test]
    async fn two_accounts_avatar_fetches_use_their_own_transports() {
        let (alice_lookups, bob_lookups) = (
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let alice = transport(counting_resolver("1.1.1.1", alice_lookups.clone()));
        let bob = transport(counting_resolver("1.1.1.1", bob_lookups.clone()));
        let picture = url("https://pictures.example/avatar.png");
        for _ in 0..2 {
            media_http_client_for_profile(&picture, &alice.inner.profile_clients)
                .await
                .unwrap();
        }
        assert_eq!(alice.pools_built(), 1);
        assert_eq!(bob.pools_built(), 0);
        media_http_client_for_profile(&picture, &bob.inner.profile_clients)
            .await
            .unwrap();
        assert_eq!(bob.pools_built(), 1);
        assert_eq!(alice_lookups.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(bob_lookups.load(std::sync::atomic::Ordering::SeqCst), 1);

        // The avatar path itself asks the account's transport: a picture
        // host its resolver puts on a private address is refused by policy,
        // with no other transport consulted.
        let private_lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let private = transport(counting_resolver("10.0.0.5", private_lookups.clone()));
        let selected = storage_sqlite::SelectedAvatar::RemoteImage {
            url: "https://pictures.example/avatar.png".into(),
            cache_key: "test".into(),
        };
        let error = crate::media::avatar::fetch(&selected, None, &private)
            .await
            .unwrap_err();
        assert!(matches!(error, AppError::UnsafeMediaFetch(_)), "{error:?}");
        assert_eq!(private_lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(alice_lookups.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Evicting an avatar host's pin between client handout and reqwest
    /// connection resolution must fall back through the profile DNS resolver,
    /// never the Blossom DNS resolver (`mdk#4148`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn profile_client_evicted_pin_fallback_uses_profile_resolver_not_blossom() {
        let blossom_lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let profile_lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let profile_calls = profile_lookups.clone();
        // First lookup passes public-IP vetting so the client is handed out;
        // fallback lookup returns a private IP so reqwest fails immediately
        // inside `VettedMediaResolver` without dialing any socket.
        let profile_resolver: DnsResolver = Arc::new(move |_domain, port| {
            let call = profile_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let ip: IpAddr = if call == 0 {
                "1.1.1.1".parse().unwrap()
            } else {
                "10.0.0.5".parse().unwrap()
            };
            Box::pin(async move { Ok(vec![SocketAddr::new(ip, port)]) })
        });
        let transport = BlossomHttpTransport::for_test_with_resolvers(
            false,
            Duration::from_secs(60),
            Duration::from_secs(5),
            counting_resolver("1.1.1.1", blossom_lookups.clone()),
            profile_resolver,
        );
        let picture = url("https://pictures.example/avatar.png");
        let client = media_http_client_for_profile(&picture, &transport.inner.profile_clients)
            .await
            .unwrap();
        assert_eq!(profile_lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(blossom_lookups.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Evict the avatar pin before the handed-out client resolves the host.
        transport
            .inner
            .profile_clients
            .pins
            .lock()
            .unwrap()
            .remove("pictures.example");
        let err = client
            .get(picture)
            .send()
            .await
            .expect_err("private fallback address must be rejected before dialing");
        assert!(err.is_connect(), "{err:?}");
        assert_eq!(
            profile_lookups.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "evicted avatar pin must fall back to the profile resolver"
        );
        assert_eq!(
            blossom_lookups.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "evicted avatar pin must never borrow the Blossom DNS resolver"
        );
    }

    /// The shared clients' resolver dials only vetted addresses (mdk#3805):
    /// a pinned set is vetted again under the client's own policy, loopback
    /// passes only for a loopback name on a client built for the dev flag, and
    /// a bracketed IPv6 literal (as a SOCKS connection names it) is vetted
    /// rather than looked up.
    #[tokio::test]
    async fn the_media_resolver_vets_every_address_it_answers() {
        let pins = VettedPins::default();
        let strict = VettedMediaResolver {
            pins: pins.clone(),
            allow_loopback: false,
            resolver: unreachable_resolver(),
        };
        let dev = VettedMediaResolver {
            pins: pins.clone(),
            allow_loopback: true,
            resolver: unreachable_resolver(),
        };
        let public: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let private: SocketAddr = "10.0.0.5:443".parse().unwrap();
        {
            let mut pins = pins.lock().unwrap();
            pins.insert("media.example".into(), vec![public]);
            pins.insert("private.example".into(), vec![public, private]);
            pins.insert("rebound.example".into(), vec![loopback]);
            pins.insert("localhost".into(), vec![loopback]);
        }

        assert_eq!(resolve(&strict, "media.example").await, Ok(vec![public]));
        assert_eq!(resolve(&strict, "MEDIA.example").await, Ok(vec![public]));
        assert!(resolve(&strict, "private.example").await.is_err());
        assert!(resolve(&dev, "private.example").await.is_err());
        assert!(resolve(&dev, "rebound.example").await.is_err());
        assert!(resolve(&strict, "localhost").await.is_err());
        assert_eq!(resolve(&dev, "localhost").await, Ok(vec![loopback]));
        assert!(resolve(&strict, "[::1]").await.is_err());
        assert_eq!(
            resolve(&dev, "[::1]").await,
            Ok(vec!["[::1]:0".parse().unwrap()])
        );
        assert!(resolve(&dev, "10.1.2.3").await.is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test builds a raw client against a local SOCKS5 proxy"
    )]
    async fn vetted_media_resolver_sends_vetted_ip_through_socks5_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut greeting = [0u8; 2];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting[0], 5);
            let mut methods = vec![0u8; greeting[1] as usize];
            stream.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0));
            stream.write_all(&[5, 0]).await.unwrap();

            let mut header = [0u8; 4];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..3], &[5, 1, 0]);
            assert_eq!(
                header[3], 1,
                "SOCKS5 must receive the vetted IPv4 address, not a hostname"
            );
            let mut ipv4 = [0u8; 4];
            stream.read_exact(&mut ipv4).await.unwrap();
            assert_eq!(ipv4, [1, 1, 1, 1]);
            assert_eq!(stream.read_u16().await.unwrap(), 8080);
            stream
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            let mut bytes = Vec::new();
            loop {
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let headers = String::from_utf8(bytes).unwrap().to_lowercase();
            assert!(headers.contains("host: media.example:8080\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            stream.flush().await.unwrap();
        });

        let mut pins_map = HashMap::new();
        pins_map.insert(
            "media.example".to_owned(),
            vec!["1.1.1.1:0".parse().unwrap()],
        );
        let resolver = VettedMediaResolver {
            pins: Arc::new(StdMutex::new(pins_map)),
            allow_loopback: false,
            resolver: unreachable_resolver(),
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::all(format!("socks5://{proxy_addr}")).unwrap())
            .dns_resolver(Arc::new(resolver))
            .build()
            .unwrap();
        let response = client
            .get("http://media.example:8080/blob")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(response.text().await.unwrap(), "ok");
        server.await.unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use transport_nostr_adapter::tls::test_support::{
        parse_client_hello_groups, read_client_hello_handshake,
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blossom_pooled_and_unpooled_clients_offer_x25519mlkem768_first() {
        for pooling in [MediaPooling::Transport, MediaPooling::Unpooled] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut pins = HashMap::new();
            pins.insert("localhost".to_owned(), vec!["127.0.0.1:0".parse().unwrap()]);
            let resolver = VettedMediaResolver {
                pins: Arc::new(StdMutex::new(pins)),
                allow_loopback: true,
                resolver: Arc::new(|_, _| {
                    Box::pin(async { panic!("localhost is pinned for this test") })
                }),
            };
            let client =
                build_shared_media_http_client(resolver, Some(MEDIA_HTTP_READ_TIMEOUT), pooling)
                    .unwrap();

            let accept = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let handshake = read_client_hello_handshake(&mut stream).await;
                drop(stream);
                handshake
            };

            let url = format!("https://localhost:{port}/blob");
            let (handshake, result) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(accept, client.get(url).send())
            })
            .await
            .unwrap();
            assert!(result.is_err());

            let (key_share_groups, supported_groups) = parse_client_hello_groups(&handshake);
            assert_eq!(key_share_groups, vec![0x11EC, 0x001D]);
            assert_eq!(supported_groups.first().copied(), Some(0x11EC));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_deadline_that_ends_during_the_answer_is_a_time_limit() {
        use crate::media::tests::{read_headers, read_upload_body};
        use sha2::{Digest, Sha256};
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        let half_an_answer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = tokio::io::BufReader::new(&mut socket);
            let headers = read_headers(&mut reader).await;
            read_upload_body(&mut reader, &headers).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n{")
                .await
                .unwrap();
            socket
        });
        let body = Bytes::from_static(b"ciphertext");
        let failure = upload_blossom_body(
            &server,
            reqwest::Body::from(body.clone()),
            body.len() as u64,
            &hex::encode(Sha256::digest(&body)),
            &nostr::prelude::Keys::generate(),
            &BlossomHttpTransport::new(true),
            BLOSSOM_UPLOAD_CONTENT_TYPE,
            None,
            false,
            Duration::from_secs(2),
            ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN,
        )
        .await
        .err()
        .expect("upload should time out");
        assert!(
            half_an_answer.is_finished(),
            "the deadline must end while the answer is read"
        );
        let error = AppError::from(failure);
        assert!(matches!(error, AppError::MediaUploadTimedOut), "{error}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn broken_mid_upload_send_is_connect_and_stream_read_error_is_local_io() {
        use crate::media::tests::read_headers;
        use futures::StreamExt;
        use sha2::{Digest, Sha256};
        use tokio::io::AsyncReadExt;

        // 1. Server accepts PUT, reads headers + a small prefix of the body,
        //    and closes the socket before the body finishes.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        let drop_mid_body = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = tokio::io::BufReader::new(&mut socket);
            let _headers = read_headers(&mut reader).await;
            let mut prefix = [0u8; 16];
            let _ = reader.read(&mut prefix).await;
            drop(socket);
        });

        let payload = vec![0x5au8; 512 * 1024];
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let control =
            std::sync::Arc::<crate::media::file_transfer::MediaFileTransferControl>::default();
        let step = control.begin(
            crate::media::file_transfer::MediaFileTransferPhase::Uploading,
            payload.len() as u64,
            1,
        );
        let failure = upload_blossom_file(
            &server,
            &FileUploadBody::from_bytes(Bytes::from(payload), digest),
            &nostr::prelude::Keys::generate(),
            &BlossomHttpTransport::new(true),
            control,
            step,
            UploadRules::Bytes,
        )
        .await
        .err()
        .expect("mid-body socket drop must fail upload");
        drop_mid_body.await.unwrap();
        assert_eq!(
            failure.category,
            AttachmentFailureCategory::Connect,
            "broken mid-upload send must classify as connect"
        );

        // 2. Body stream yields an I/O error mid-upload -> LocalIo (non-transient).
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server2 = format!("http://{}", listener2.local_addr().unwrap());
        let drain_server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener2.accept().await {
                let mut buf = [0u8; 1024];
                while let Ok(n) = socket.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            }
        });
        let failing_body = FileUploadBody {
            len: 64 * 1024,
            digest: [0x11u8; 32],
            open: Box::new(|| {
                let chunks: Vec<std::io::Result<Vec<u8>>> = vec![
                    Ok(vec![0xabu8; 4096]),
                    Err(std::io::Error::other("simulated staged read failure")),
                ];
                Ok(futures::stream::iter(chunks).boxed())
            }),
        };
        let control2 =
            std::sync::Arc::<crate::media::file_transfer::MediaFileTransferControl>::default();
        let step2 = control2.begin(
            crate::media::file_transfer::MediaFileTransferPhase::Uploading,
            failing_body.len,
            1,
        );
        let io_failure = upload_blossom_file(
            &server2,
            &failing_body,
            &nostr::prelude::Keys::generate(),
            &BlossomHttpTransport::new(true),
            control2,
            step2,
            UploadRules::File,
        )
        .await
        .err()
        .expect("body stream I/O error must fail upload");
        drain_server.abort();
        assert_eq!(
            io_failure.category,
            AttachmentFailureCategory::LocalIo,
            "staged file stream read error must classify as local_io"
        );
        assert!(
            !io_failure.transient,
            "staged file stream read error must be non-transient"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn broken_download_send_before_headers_is_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/{}",
            listener.local_addr().unwrap(),
            "aa".repeat(32)
        );
        let drop_server = tokio::spawn(async move {
            // Serve up to 2 attempts (initial + connect retry) by immediately
            // closing the accepted socket before sending response headers.
            for _ in 0..2 {
                if let Ok((socket, _)) = listener.accept().await {
                    drop(socket);
                }
            }
        });
        let obs = std::sync::Arc::new(std::sync::Mutex::new(
            crate::media::audit::AttachmentEndpointOutcome::default(),
        ));
        let transport = BlossomHttpTransport::new(true);
        let parsed = Url::parse(&url).unwrap();
        let res = fetch_http_resumable(
            parsed,
            1024,
            tokio::time::Instant::now() + Duration::from_secs(5),
            Some(Duration::from_secs(5)),
            None,
            None,
            Some(&obs),
            |target| {
                let transport = transport.clone();
                async move { transport.client_for_url(&target).await }
            },
            |_, _| Err(AppError::BlobStore("unexpected redirect".into())),
        )
        .await;
        drop_server.abort();
        assert!(res.is_err());
        let snap = crate::media::audit::snapshot_download_observation(Some(&obs));
        assert_eq!(
            snap.failure_category,
            Some(AttachmentFailureCategory::Connect),
            "broken download send before headers must classify as connect"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn broken_mid_body_download_reset_is_connect() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/{}",
            listener.local_addr().unwrap(),
            "bb".repeat(32)
        );
        let reset_server = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = socket.read(&mut req).await;
                // Send 200 OK claiming 65536 bytes, send only 64 bytes, then
                // force a TCP RST (`SO_LINGER = 0`) so the client hits a real
                // mid-body socket error inside `response.chunk()`.
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = socket.write_all(&[0x5au8; 64]).await;
                let _ = socket.flush().await;
                let _ = socket.set_zero_linger();
                drop(socket);
            }
        });
        let obs = std::sync::Arc::new(std::sync::Mutex::new(
            crate::media::audit::AttachmentEndpointOutcome::default(),
        ));
        let transport = BlossomHttpTransport::new(true);
        let parsed = Url::parse(&url).unwrap();
        let res = fetch_http_resumable(
            parsed,
            128 * 1024,
            tokio::time::Instant::now() + Duration::from_secs(5),
            Some(Duration::from_secs(5)),
            None,
            None,
            Some(&obs),
            |target| {
                let transport = transport.clone();
                async move { transport.client_for_url(&target).await }
            },
            |_, _| Err(AppError::BlobStore("unexpected redirect".into())),
        )
        .await;
        reset_server.await.unwrap();
        assert!(res.is_err());
        let snap = crate::media::audit::snapshot_download_observation(Some(&obs));
        assert_eq!(
            snap.failure_category,
            Some(AttachmentFailureCategory::Connect),
            "mid-body TCP reset on interactive download must classify as connect: {snap:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn checkpoint_cleanup_failure_after_416_clears_stale_http_status() {
        use crate::media::attachment_resume::{AttachmentResume, write_checkpoint};
        use sha2::{Digest as _, Sha256};
        use storage_sqlite::{
            AttachmentPartialIdentity, StoredAccountGroup, StoredAccountState, StoredAppEvent,
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        marmot_account::AccountHome::open(dir.path())
            .create_account("alice")
            .unwrap();
        let app = crate::MarmotApp::with_relay(dir.path(), "wss://relay.example");
        let storage = app.account_storage("alice").unwrap();
        let media = app.account_media_store("alice", &storage).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let digest = "cc".repeat(32);
        let url = format!("http://{}/{digest}", listener.local_addr().unwrap());
        let group_hex = "aa".repeat(32);
        let msg_hex = "11".repeat(32);
        let src_hex = "22".repeat(32);
        let app_storage = storage.app_storage();
        app_storage
            .save_account_projection_state(
                &StoredAccountState {
                    label: "alice".into(),
                    groups: vec![StoredAccountGroup {
                        group_id_hex: group_hex.clone(),
                        endpoint: String::new(),
                        profile_name: String::new(),
                        profile_description: String::new(),
                        image_hash_hex: String::new(),
                        image_key_hex: String::new(),
                        image_nonce_hex: String::new(),
                        image_upload_key_hex: String::new(),
                        image_media_type: None,
                        admin_keys_hex: String::new(),
                        archived: false,
                        pending_confirmation: false,
                        member_count: None,
                        direct_member_ids_hex: None,
                        presentation_member_ids_hex: None,
                        welcomer_account_id_hex: None,
                        via_welcome_message_id_hex: None,
                        nostr_routing_last_epoch: 0,
                        prior_nostr_routes: vec![],
                        self_membership: Default::default(),
                        reinitialized: false,
                        components: vec![],
                    }],
                    ..Default::default()
                },
                100,
                300,
            )
            .unwrap();
        app_storage
            .record_app_event(&StoredAppEvent {
                group_id_hex: group_hex.clone(),
                message_id_hex: msg_hex.clone(),
                source_message_id_hex: Some(src_hex.clone()),
                source_epoch: Some(1),
                direction: "received".into(),
                sender: "33".repeat(32),
                plaintext: String::new(),
                kind: 9,
                tags: vec![vec![
                    "imeta".into(),
                    "v 2".into(),
                    format!("locator blossom-v1 {url}"),
                    format!("x {digest}"),
                    format!("ox {}", "dd".repeat(32)),
                    format!("n {}", "44".repeat(12)),
                    "m application/octet-stream".into(),
                    "filename clip.bin".into(),
                    "size 1024".into(),
                ]],
                recorded_at: 10,
                received_at: 10,
                origin_commit_id: None,
                moderation_grant: false,
            })
            .unwrap();
        let entry = app_storage
            .attachment_history_page(&group_hex, 10, None)
            .unwrap()
            .entries
            .remove(0);
        let now = crate::unix_now_seconds();
        let storage_sqlite::AttachmentDemand::Requested(asset) = app_storage
            .request_attachment_acquisition(&group_hex, &entry, [0; 32], now)
            .unwrap()
        else {
            panic!("expected attachment demand");
        };
        let job = app_storage
            .claim_attachment_acquisition(&asset, now, now + 1200)
            .unwrap()
            .expect("claim attachment job");

        let ciphertext_digest = [0x22u8; 32];
        let identity = AttachmentPartialIdentity {
            ciphertext_digest,
            locator_digest: Sha256::digest(url.as_bytes()).into(),
            etag: "\"v1\"".into(),
            total: 1024,
        };
        assert!(write_checkpoint(&app_storage, &media, &job, &identity, 0, &[0x11u8; 64]).unwrap());

        let media_for_server = media.clone();
        let server_task = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = socket.read(&mut req).await;
                // Close the media store after `load_prefix` already sent the
                // Range request so `resume.clear()` after HTTP 416 fails.
                media_for_server.close();
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = socket.shutdown().await;
            }
        });
        let obs = std::sync::Arc::new(std::sync::Mutex::new(
            crate::media::audit::AttachmentEndpointOutcome::default(),
        ));
        let transport = BlossomHttpTransport::new(true);
        let parsed = Url::parse(&url).unwrap();
        let resume = std::sync::Arc::new(AttachmentResume {
            storage: storage.clone(),
            job,
            ciphertext_digest,
            media,
            directory: dir.path().to_path_buf(),
            policy: crate::runtime::attachment_controls::default_policy(
                &crate::MarmotAppConfig::white_noise(),
            ),
            automatic: false,
            explicit_permission: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            permission: None,
            finishing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            updates: None,
            tasks: crate::runtime::account_worker::WorkerTaskScope::default(),
        });
        let Err(err) = fetch_http_resumable(
            parsed,
            2048,
            tokio::time::Instant::now() + Duration::from_secs(5),
            Some(Duration::from_secs(5)),
            None,
            Some(&resume),
            Some(&obs),
            |target| {
                let transport = transport.clone();
                async move { transport.client_for_url(&target).await }
            },
            |_, _| Err(AppError::BlobStore("unexpected redirect".into())),
        )
        .await
        else {
            panic!("failing 416 checkpoint cleanup must fail");
        };
        server_task.await.unwrap();
        let snap = crate::media::audit::snapshot_download_observation(Some(&obs));
        assert_eq!(
            snap.http_status, None,
            "checkpoint cleanup failure after 416 must clear stale 416 http_status: {snap:?}"
        );
        assert_eq!(
            crate::media::audit::classify_download_failure(&err, snap.effective_failure_category()),
            AttachmentFailureCategory::LocalIo,
            "checkpoint cleanup failure after 416 must classify as local_io"
        );
    }
}

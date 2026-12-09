use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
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
use super::host_safety::{
    is_loopback_host, parse_profile_image_fetch_url, parse_profile_image_redirect_url,
    reject_non_public_ip, validate_blossom_fetch_url, validate_blossom_fetch_url_with_max_len,
    validate_ratchet_tree_fetch_url,
};
use crate::performance_timer::PerformanceTimer;
use crate::{AppError, unix_now_seconds};
use marmot_observability::AppPerformanceOperation;
use marmot_observability::PerformanceRecorder;

use cgka_traits::RATCHET_TREE_MAX_LOCATOR_VALUE_LEN;
use cgka_traits::app_components::ENCRYPTED_MEDIA_ENDPOINT_URL_MAX_LEN;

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

pub(super) async fn file_upload_idle_timeout(
    mut progress: tokio::sync::watch::Receiver<()>,
) -> AppError {
    // Connection/setup remains bounded by the request deadline. Start the
    // body-idle clock only after the first non-empty chunk is consumed.
    if progress.changed().await.is_err() {
        return AppError::MediaUploadTimedOut;
    }
    loop {
        match tokio::time::timeout(BODY_IDLE_TIMEOUT, progress.changed()).await {
            Ok(Ok(())) => {}
            _ => return AppError::MediaUploadTimedOut,
        }
    }
}

/// A candidate that cannot resolve, connect, return headers, and yield its first
/// body bytes within this bound gives the next ordered locator a chance. The
/// candidate transfer deadline and read-idle timeout govern an active body.
const BLOSSOM_CANDIDATE_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Preserve a bounded tail for another locator without returning to equal
/// division, which can terminate a healthy progressing large transfer.
const BLOSSOM_FALLBACK_RESERVE_MAX: Duration = Duration::from_secs(30);
/// Reusing a pinned client inside this lease amortizes DNS and TLS setup without
/// turning one resolution result into a process-lifetime routing decision.
const BLOSSOM_ADDRESS_LEASE: Duration = Duration::from_secs(60);
const BLOSSOM_RETRY_BACKOFF: Duration = Duration::from_millis(500);
const BLOSSOM_ORIGIN_CACHE_LIMIT: usize = 32;
const BLOSSOM_REDIRECT_LIMIT: usize = 5;
/// Largest encrypted media blob this implementation will upload or download.
///
/// The encrypted-media wire format has no 64 MiB protocol limit. Keep this
/// implementation bound finite for resource safety while allowing release APKs
/// and other substantial application artifacts.
pub const MAX_ENCRYPTED_MEDIA_BLOB_BYTES: u64 = 512 * 1024 * 1024;

pub(crate) type DnsResolver =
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
    /// The download origins' vetted address sets, at most
    /// [`BLOSSOM_ORIGIN_CACHE_LIMIT`] of them.
    origins: StdMutex<HashMap<MediaOrigin, MediaOriginSlot>>,
    /// The upload origins' own, so the hosts downloads name never evict an
    /// upload server's lease.
    upload_origins: StdMutex<HashMap<MediaOrigin, MediaOriginSlot>>,
    /// This transport's connection pools for downloads, from hosts any group
    /// member can name in a message: attachments, ratchet trees and group
    /// images. Their
    /// lookups, and those of any name these clients dial without a pin, such
    /// as a redirect's, are in the download class. Never shared with another
    /// transport, so one account's transfers never share another's
    /// connections.
    clients: SharedMediaClients,
    /// This transport's connection pools for uploads and deletes:
    /// attachments, ratchet trees and history bundles to the group's servers,
    /// backups, profile pictures and group images, and the checks that a tree
    /// this account uploaded is still there. Their lookups, at hand-out
    /// and at dial time, are in the upload class, and their pins are their
    /// own, so a download never evicts an upload's vetted addresses.
    upload_clients: SharedMediaClients,
    /// This transport's profile-image fetches: their own connection pools,
    /// and lookups in the profile class, since profiles name their hosts.
    profile_clients: SharedMediaClients,
}

/// One caller's share of a lookup class: the slots it may hold at once, and
/// a lane per host, so a host whose lookup stalls holds one of them however
/// often it is asked for.
#[derive(Clone)]
struct DnsShare {
    slots: Arc<tokio::sync::Semaphore>,
    lanes: Arc<HostLanes>,
}

impl DnsShare {
    /// A share of `slots` slots, with no host in a lane yet.
    fn new(slots: usize) -> Self {
        Self {
            slots: Arc::new(tokio::sync::Semaphore::new(slots)),
            lanes: Arc::default(),
        }
    }
}

/// One account's shares of the lookup classes. Every client of the account
/// uses the same shares ([`ACCOUNT_DNS_SHARES`]), so a client opened again
/// while the lookups of the one before it still hold their slots, stalled,
/// gets no fresh share on top of them.
#[derive(Clone)]
struct BlossomDnsShares {
    upload: DnsShare,
    download: DnsShare,
    profile: DnsShare,
}

impl Default for BlossomDnsShares {
    /// A fresh share of each class, at an account client's size.
    fn default() -> Self {
        Self {
            upload: DnsShare::new(TRANSPORT_UPLOAD_DNS_LOOKUP_SLOTS),
            download: DnsShare::new(TRANSPORT_DOWNLOAD_DNS_LOOKUP_SLOTS),
            profile: DnsShare::new(TRANSPORT_PROFILE_DNS_LOOKUP_SLOTS),
        }
    }
}

/// Every account's lookup shares in this process, by account id. They belong
/// to the process, as the lookup runtime and its classes do, and not to an
/// app or a client: a client opened again, or opened by an app a host builds
/// anew on resume, finds the shares its account's stalled lookups still hold.
/// An entry stays for as long as the process, one per account opened in it.
static ACCOUNT_DNS_SHARES: std::sync::LazyLock<StdMutex<HashMap<String, BlossomDnsShares>>> =
    std::sync::LazyLock::new(Default::default);

/// The lookup shares of the account `account_id_hex`.
fn account_dns_shares(account_id_hex: &str) -> BlossomDnsShares {
    ACCOUNT_DNS_SHARES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(account_id_hex.to_owned())
        .or_default()
        .clone()
}

/// A transport's host lookups, one resolver per class, each already bounded.
struct TransportLookups {
    upload: DnsResolver,
    download: DnsResolver,
    profile: DnsResolver,
}

impl TransportLookups {
    /// `lookup` in each class, through `shares` and then each class's
    /// process-wide slots, bounded by `bound`.
    fn admitted(lookup: BlockingLookup, bound: Duration, shares: &BlossomDnsShares) -> Self {
        let class =
            |share: &DnsShare, slots| class_lookups(lookup.clone(), share.clone(), slots, bound);
        Self {
            upload: class(&shares.upload, upload_dns_slots()),
            download: class(&shares.download, download_dns_slots()),
            profile: class(&shares.profile, profile_dns_slots()),
        }
    }

    /// One already-bounded resolver for every class.
    fn shared(resolver: DnsResolver) -> Self {
        Self {
            upload: resolver.clone(),
            download: resolver.clone(),
            profile: resolver,
        }
    }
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

    pub(super) fn with_file_download_timeout(mut self, timeout: Duration) -> Self {
        self.transfer_timeout = self.transfer_timeout.min(timeout);
        self
    }

    /// Create the production transport policy with bounded startup, transfer,
    /// cache lifetime, and origin count.
    /// Its lookup shares are its own, so only tests and benchmarks build it:
    /// production transports belong to an account client
    /// ([`Self::for_account`]) or are account-less ([`Self::account_less`]).
    #[cfg(any(test, feature = "media-benchmarks"))]
    pub(crate) fn new(allow_loopback_http: bool) -> Self {
        Self::with_shares(allow_loopback_http, &BlossomDnsShares::default())
    }

    /// The production transport for one of the account `account_id_hex`'s
    /// clients, its lookups under that account's shares.
    pub(crate) fn for_account(allow_loopback_http: bool, account_id_hex: &str) -> Self {
        Self::with_shares(allow_loopback_http, &account_dns_shares(account_id_hex))
    }

    /// The production policy, its lookups under `shares`.
    fn with_shares(allow_loopback_http: bool, shares: &BlossomDnsShares) -> Self {
        Self::with_policy(
            allow_loopback_http,
            BLOSSOM_ADDRESS_LEASE,
            BLOSSOM_CANDIDATE_STARTUP_TIMEOUT,
            MEDIA_BLOB_TRANSFER_TIMEOUT,
            TransportLookups::admitted(system_lookup(), BLOSSOM_CANDIDATE_STARTUP_TIMEOUT, shares),
        )
    }

    /// A transport for one fetch no account makes, of a URL someone else
    /// named, such as a custom emoji's or a sticker's: its own connection
    /// pools, and every lookup under the account-less share of the profile
    /// class, so such fetches never take an account's lookup slots.
    fn account_less(allow_loopback_http: bool) -> Self {
        Self::with_policy(
            allow_loopback_http,
            BLOSSOM_ADDRESS_LEASE,
            BLOSSOM_CANDIDATE_STARTUP_TIMEOUT,
            MEDIA_BLOB_TRANSFER_TIMEOUT,
            TransportLookups::shared(ACCOUNT_LESS_DNS_RESOLVER.clone()),
        )
    }

    /// Build one transport from an explicit policy while preserving the same
    /// origin-isolation and address-vetting path used in production, with
    /// `lookups` for its uploads, downloads and profile images.
    fn with_policy(
        allow_loopback_http: bool,
        address_lease: Duration,
        candidate_startup_timeout: Duration,
        transfer_timeout: Duration,
        lookups: TransportLookups,
    ) -> Self {
        Self {
            inner: Arc::new(BlossomHttpTransportInner {
                origins: StdMutex::new(HashMap::new()),
                upload_origins: StdMutex::new(HashMap::new()),
                clients: SharedMediaClients::new(lookups.download, MediaPooling::Transport),
                upload_clients: SharedMediaClients::new(lookups.upload, MediaPooling::Transport),
                profile_clients: SharedMediaClients::new(lookups.profile, MediaPooling::Transport),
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
            TransportLookups::admitted(
                system_lookup(),
                candidate_startup_timeout,
                &BlossomDnsShares::default(),
            ),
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
            TransportLookups::admitted(
                system_lookup(),
                candidate_startup_timeout,
                &BlossomDnsShares::default(),
            ),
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
            TransportLookups::admitted(
                system_lookup(),
                candidate_startup_timeout,
                &BlossomDnsShares::default(),
            ),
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
        Self::with_policy(
            allow_loopback_http,
            address_lease,
            candidate_startup_timeout,
            MEDIA_BLOB_TRANSFER_TIMEOUT,
            TransportLookups::shared(bounded_dns_resolver(resolver, candidate_startup_timeout)),
        )
    }

    /// A transport whose lookups run `lookup` through `shares`, production's
    /// class slots and lookup runtime, with `candidate_startup_timeout` as
    /// their bound.
    #[cfg(test)]
    fn for_test_with_blocking_lookup(
        candidate_startup_timeout: Duration,
        lookup: BlockingLookup,
        shares: &BlossomDnsShares,
    ) -> Self {
        Self::with_policy(
            true,
            BLOSSOM_ADDRESS_LEASE,
            candidate_startup_timeout,
            MEDIA_BLOB_TRANSFER_TIMEOUT,
            TransportLookups::admitted(lookup, candidate_startup_timeout, shares),
        )
    }

    /// Return a client pinned to a currently vetted address set for the URL's
    /// exact origin, refreshing it when the bounded lease expires. Fails like
    /// a lookup that found nothing once the transport's startup bound passes,
    /// counting any wait for another transfer's lookup of the same origin.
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
        let (origins, clients) = match self.kind {
            MediaHttpKind::Upload => (&self.inner.upload_origins, &self.inner.upload_clients),
            MediaHttpKind::Download => (&self.inner.origins, &self.inner.clients),
        };
        let generation = {
            let now = Instant::now();
            let mut origins = origins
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
        // One bound for the wait on the origin's lock and the lookup behind
        // it: transfers to one origin queue on its lock while the first
        // resolves it, and each fails over at its own bound, not after the
        // lookups queued ahead of it. A caller past its bound has given up
        // its place in the queue, so it never looks the host up: the bound
        // is checked first, so no poll that finds it passed starts a lookup.
        let bound = tokio::time::sleep(self.candidate_startup_timeout);
        tokio::select! {
            biased;
            () = bound => Err(dns_lookup_failed()),
            client = self.vetted_client(url, &generation, clients) => client,
        }
    }

    /// The client for `url` from its origin's `generation` while its lease
    /// holds, and otherwise one pinned to a set `clients` looked up and
    /// vetted again, holding the origin's lock throughout.
    async fn vetted_client(
        &self,
        url: &Url,
        generation: &tokio::sync::Mutex<Option<CachedMediaClient>>,
        clients: &SharedMediaClients,
    ) -> Result<reqwest::Client, AppError> {
        let mut generation = generation.lock().await;
        let now = Instant::now();
        if let Some(cached) = generation.as_ref()
            && cached.expires_at > now
        {
            // The pin table is bounded apart from the origins: put back a
            // pin evicted since, so the client dials this vetted set.
            clients.pin(cached.pin.as_ref());
            return Ok(cached.client.clone());
        }

        let allow_loopback = url.scheme() == "http"
            && self.allow_loopback_http
            && url.host().map(is_loopback_host).unwrap_or(false);
        let mut pin = resolve_media_host_with(url, allow_loopback, &clients.resolver).await?;
        if let Some((_, addresses)) = &mut pin {
            *addresses = dedup_addrs_preserving_order(std::mem::take(addresses));
        }
        let expires_at = Instant::now() + self.address_lease;
        if let Some(cached) = generation.as_mut()
            && cached.pin == pin
        {
            cached.expires_at = expires_at;
            clients.pin(cached.pin.as_ref());
            return Ok(cached.client.clone());
        }
        let read_timeout = match self.kind {
            MediaHttpKind::Download => Some(self.read_timeout),
            MediaHttpKind::Upload => None,
        };
        // Vetted before the client is handed out, so the pooled client dials
        // only this set for the domain from here on.
        clients.pin(pin.as_ref());
        let (client, _built) = clients.client(read_timeout, allow_loopback)?;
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
        [&self.inner.clients, &self.inner.upload_clients]
            .iter()
            .map(|clients| clients.built.load(std::sync::atomic::Ordering::SeqCst))
            .sum()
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

/// Blocking threads the Blossom lookup runtime may hold in the system resolver
/// at once. A thread parked in the resolver costs little, and enough of them
/// keep one stalled host from costing any other caller its lookup.
const BLOSSOM_DNS_LOOKUP_THREADS: usize = 64;

/// Of [`BLOSSOM_DNS_LOOKUP_THREADS`], the lookups for uploads and deletes may
/// hold at once: to a group's servers, which its admins set, and to the
/// account's backup, profile-picture and group-image servers. A host a
/// member names in a message, stalled, never takes these slots.
const UPLOAD_DNS_LOOKUP_SLOTS: usize = 16;
/// Of [`BLOSSOM_DNS_LOOKUP_THREADS`], the lookups for downloads may hold at
/// once: from hosts any group member can name, for attachments, ratchet
/// trees and group images.
const DOWNLOAD_DNS_LOOKUP_SLOTS: usize = 32;
/// Of [`BLOSSOM_DNS_LOOKUP_THREADS`], the lookups profile-image fetches and
/// account-less fetches of public images may hold at once. Any profile,
/// posted link or emoji set can name their hosts. The three classes together
/// match the runtime's threads, so an admitted lookup never queues on it.
const PROFILE_DNS_LOOKUP_SLOTS: usize = 16;
/// The upload slots one account may hold at once, across its clients.
const TRANSPORT_UPLOAD_DNS_LOOKUP_SLOTS: usize = 4;
/// The download slots one account may hold at once, across its clients, so
/// the stalled hosts one account's chats name take at most this many of the
/// slots other accounts need.
const TRANSPORT_DOWNLOAD_DNS_LOOKUP_SLOTS: usize = 8;
/// The profile-class slots one account's profile-image fetches may hold.
const TRANSPORT_PROFILE_DNS_LOOKUP_SLOTS: usize = 4;
/// The profile-class slots every account-less fetch shares: profile images
/// fetched for no account, custom emoji and stickers.
const ACCOUNT_LESS_DNS_LOOKUP_SLOTS: usize = 8;
const _: () = assert!(
    UPLOAD_DNS_LOOKUP_SLOTS + DOWNLOAD_DNS_LOOKUP_SLOTS + PROFILE_DNS_LOOKUP_SLOTS
        == BLOSSOM_DNS_LOOKUP_THREADS
);
const _: () = assert!(TRANSPORT_UPLOAD_DNS_LOOKUP_SLOTS < UPLOAD_DNS_LOOKUP_SLOTS);
const _: () = assert!(TRANSPORT_DOWNLOAD_DNS_LOOKUP_SLOTS < DOWNLOAD_DNS_LOOKUP_SLOTS);
const _: () = assert!(TRANSPORT_PROFILE_DNS_LOOKUP_SLOTS < PROFILE_DNS_LOOKUP_SLOTS);
const _: () = assert!(ACCOUNT_LESS_DNS_LOOKUP_SLOTS < PROFILE_DNS_LOOKUP_SLOTS);

/// The runtime Blossom host lookups run on, apart from the caller's. A
/// deadline stops waiting for a lookup but cannot stop the system resolver,
/// whose blocking thread runs until it returns; on the caller's blocking pool
/// that thread could be the one a failed upload needs to release its staging
/// and media permit (mdk#4148). `None` while its build returns an error: the
/// next lookup tries again, and until one succeeds lookups fail rather than
/// run on the caller's pool.
fn blossom_dns_runtime() -> Option<&'static tokio::runtime::Runtime> {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    runtime_in(&RUNTIME, || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(BLOSSOM_DNS_LOOKUP_THREADS)
            .thread_name("marmot-blossom-dns")
            .enable_all()
            .build()
    })
}

/// The runtime held in `cell`, built with `build` when there is none yet. A
/// build that returns an error is not kept, so a later call tries again; a
/// failure tokio raises as a panic instead, such as one spawning a thread,
/// is not caught here. Of two builds that race, the first kept wins and the
/// other shuts down without blocking.
fn runtime_in(
    cell: &'static std::sync::OnceLock<tokio::runtime::Runtime>,
    build: impl FnOnce() -> std::io::Result<tokio::runtime::Runtime>,
) -> Option<&'static tokio::runtime::Runtime> {
    if let Some(runtime) = cell.get() {
        return Some(runtime);
    }
    let built = build().ok()?;
    if let Err(lost) = cell.set(built) {
        lost.shutdown_background();
    }
    cell.get()
}

/// Aborts a spawned lookup's task when its caller stops waiting.
#[cfg(test)]
struct AbortLookupOnDrop(tokio::task::AbortHandle);

#[cfg(test)]
impl Drop for AbortLookupOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn dns_lookup_failed() -> AppError {
    AppError::BlobStore("media host DNS lookup failed".into())
}

/// A test's own `resolver`, each lookup run on [`blossom_dns_runtime`] and
/// bounded by `deadline` as an admitted lookup is
/// ([`admitted_blocking_resolver`]); past it, or with no lookup runtime, it
/// fails like one that found nothing.
#[cfg(test)]
fn bounded_dns_resolver(resolver: DnsResolver, deadline: Duration) -> DnsResolver {
    Arc::new(move |domain, port| {
        let Some(runtime) = blossom_dns_runtime() else {
            return Box::pin(async { Err(dns_lookup_failed()) });
        };
        let task = runtime.spawn(resolver(domain, port));
        let abort = AbortLookupOnDrop(task.abort_handle());
        Box::pin(async move {
            let _abort = abort;
            let lookup = async move {
                match task.await {
                    Ok(addresses) => addresses,
                    Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                    Err(_) => Err(dns_lookup_failed()),
                }
            };
            tokio::time::timeout(deadline, lookup)
                .await
                .unwrap_or_else(|_| Err(dns_lookup_failed()))
        })
    })
}

/// A blocking host lookup: a name and port to every address the system
/// resolver returns for them.
type BlockingLookup = Arc<dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;

/// The process-wide slots admitting one class's blocking lookups, shared by
/// every account: `count` of them, held in `cell`.
fn class_slots(
    cell: &'static std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
    count: usize,
) -> Arc<tokio::sync::Semaphore> {
    cell.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(count)))
        .clone()
}

/// The upload class's process-wide slots.
fn upload_dns_slots() -> Arc<tokio::sync::Semaphore> {
    static SLOTS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    class_slots(&SLOTS, UPLOAD_DNS_LOOKUP_SLOTS)
}

/// The download class's process-wide slots.
fn download_dns_slots() -> Arc<tokio::sync::Semaphore> {
    static SLOTS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    class_slots(&SLOTS, DOWNLOAD_DNS_LOOKUP_SLOTS)
}

/// The profile class's process-wide slots.
fn profile_dns_slots() -> Arc<tokio::sync::Semaphore> {
    static SLOTS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    class_slots(&SLOTS, PROFILE_DNS_LOOKUP_SLOTS)
}

/// Lanes for the hosts one share looks up: one lookup of a host at a time.
/// While a host's lookup is stalled, a later lookup of it waits in its lane,
/// holding no slot, until that one returns or its own bound ends.
#[derive(Default)]
struct HostLanes(StdMutex<HashMap<String, Arc<tokio::sync::Semaphore>>>);

impl HostLanes {
    /// `domain`'s lane, one for every spelling of the name: case and a
    /// trailing dot do not change the host, so they do not get it a second
    /// slot. Lanes no lookup holds or waits on are forgotten first: only
    /// this map holds them, and only this call hands one out.
    fn lane(&self, domain: &str) -> Arc<tokio::sync::Semaphore> {
        let mut lanes = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lanes.retain(|_, lane| Arc::strong_count(lane) > 1);
        lanes
            .entry(domain.trim_end_matches('.').to_ascii_lowercase())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(1)))
            .clone()
    }
}

/// `lookup` on a blocking thread of the runtime `runtime` names once it holds
/// its host's lane in `lanes` and then a slot of each of `slots`, taken in
/// order and each in arrival order, whatever runtime awaits it, failing like a
/// lookup that found nothing after `bound`, counting the wait for the lane and
/// slots. An upload resolves its host before the request's own timeout
/// starts, so without the bound a resolver that never answers would hold the
/// upload, its staging and its media permit (mdk#4148). The lane and slots
/// move into the blocking call and free only when the system resolver
/// returns, so a stalled lookup keeps them after its caller gave up, and its
/// host holds no other slot meanwhile. A caller that gives up while waiting
/// leaves the queue having submitted nothing, and a blocking call that starts
/// once its caller has given up, or past `bound`, as when a slot came free in
/// the very poll its caller gave up in, returns without asking the resolver:
/// no expired lookup runs ahead of a live one. With no runtime the lookup
/// fails at once and never runs.
fn admitted_blocking_resolver(
    lookup: BlockingLookup,
    lanes: Arc<HostLanes>,
    slots: Vec<Arc<tokio::sync::Semaphore>>,
    runtime: fn() -> Option<&'static tokio::runtime::Runtime>,
    bound: Duration,
) -> DnsResolver {
    Arc::new(move |domain, port| {
        let (lookup, lanes, slots) = (lookup.clone(), lanes.clone(), slots.clone());
        let deadline = tokio::time::Instant::now() + bound;
        Box::pin(async move {
            let runtime = runtime().ok_or_else(dns_lookup_failed)?;
            // Cancelled once this lookup's caller stops waiting for it, at the
            // bound below or by dropping it.
            let gave_up = tokio_util::sync::CancellationToken::new();
            let _waiting = gave_up.clone().drop_guard();
            let admitted = async move {
                let lane = lanes
                    .lane(&domain)
                    .acquire_owned()
                    .await
                    .map_err(|_| dns_lookup_failed())?;
                let mut held = Vec::with_capacity(slots.len());
                for slot in slots {
                    held.push(
                        slot.acquire_owned()
                            .await
                            .map_err(|_| dns_lookup_failed())?,
                    );
                }
                let expires = deadline.into_std();
                runtime
                    .spawn_blocking(move || {
                        let _held = (held, lane);
                        if gave_up.is_cancelled() || std::time::Instant::now() >= expires {
                            return Err(std::io::ErrorKind::TimedOut.into());
                        }
                        lookup(&domain, port)
                    })
                    .await
                    .map_err(|_| dns_lookup_failed())?
                    .map_err(|_| dns_lookup_failed())
            };
            // The bound first, so a lookup is never admitted in a poll that
            // finds its caller's time already up.
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => Err(dns_lookup_failed()),
                resolved = admitted => resolved,
            }
        })
    })
}

/// The system resolver's blocking lookup, every address for a name.
fn system_lookup() -> BlockingLookup {
    Arc::new(|domain: &str, port| {
        std::net::ToSocketAddrs::to_socket_addrs(&(domain, port)).map(Iterator::collect)
    })
}

/// One caller's lookups in one class: `lookup` admitted through its `share`,
/// its lane and slots, and then the class's process-wide `slots`, on the
/// lookup runtime, each bounded by `bound`. Each answer's full address set is
/// vetted before a client is pinned to it.
fn class_lookups(
    lookup: BlockingLookup,
    share: DnsShare,
    slots: Arc<tokio::sync::Semaphore>,
    bound: Duration,
) -> DnsResolver {
    admitted_blocking_resolver(
        lookup,
        share.lanes,
        vec![share.slots, slots],
        blossom_dns_runtime,
        bound,
    )
}

/// `lookup` as every account-less fetch's: one share of the profile class
/// for all of them, with an account transport's bound.
fn account_less_resolver(lookup: BlockingLookup) -> DnsResolver {
    class_lookups(
        lookup,
        DnsShare::new(ACCOUNT_LESS_DNS_LOOKUP_SLOTS),
        profile_dns_slots(),
        BLOSSOM_CANDIDATE_STARTUP_TIMEOUT,
    )
}

/// The resolver every account-less fetch shares: profile images fetched for
/// no account, custom emoji and stickers.
static ACCOUNT_LESS_DNS_RESOLVER: std::sync::LazyLock<DnsResolver> =
    std::sync::LazyLock::new(|| account_less_resolver(system_lookup()));

/// The system resolver in the download class, for test helpers.
#[cfg(test)]
fn system_dns_resolver() -> DnsResolver {
    class_lookups(
        system_lookup(),
        DnsShare::new(TRANSPORT_DOWNLOAD_DNS_LOOKUP_SLOTS),
        download_dns_slots(),
        BLOSSOM_CANDIDATE_STARTUP_TIMEOUT,
    )
}

#[derive(Debug, Deserialize)]
struct BlossomBlobDescriptor {
    url: Option<String>,
    sha256: Option<String>,
    size: Option<u64>,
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
    )
    .await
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

/// What a streamed upload asks of the server and its timing, by the kind of
/// payload the host handed over. A re-upload after an epoch change keeps its
/// first upload's rules, so a server that took the first one takes it too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UploadRules {
    /// File-backed: the descriptor must carry `sha256` and `size`, the
    /// deadline grows with the body, and a body that stops moving fails.
    File,
    /// Host bytes, as [`upload_blossom_blob`] sends them: a descriptor may omit
    /// `sha256` and `size`, under the fixed transfer deadline alone.
    Bytes,
}

/// Streams one staged body to `server` under `rules`. Reports progress as
/// twice the body length plus the bytes sent, after the stage and hash passes.
pub(crate) async fn upload_blossom_file(
    server: &str,
    file: &FileUploadBody,
    signer: &dyn MarmotNostrSigner,
    transport: &BlossomHttpTransport,
    control: std::sync::Arc<super::file_transfer::MediaFileTransferControl>,
    rules: UploadRules,
) -> Result<String, AppError> {
    use futures::TryStreamExt;
    control.check()?;
    let mut sent = 0u64;
    let total = file.len;
    let progress = control.clone();
    let (upload_progress, upload_observer) = tokio::sync::watch::channel(());
    let stream_progress = upload_progress.clone();
    let stream = (file.open)()?.and_then(move |chunk| {
        sent = sent.saturating_add(chunk.len() as u64);
        let result = if progress.is_cancelled() {
            Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "media transfer cancelled",
            ))
        } else {
            progress.advance(total.saturating_mul(2).saturating_add(sent));
            if !chunk.is_empty() {
                stream_progress.send_replace(());
            }
            Ok(chunk)
        };
        futures::future::ready(result)
    });
    let body = reqwest::Body::wrap_stream(stream);
    let hash = hex::encode(file.digest);
    let file_rules = rules == UploadRules::File;
    // A byte upload's re-upload keeps a byte upload's deadline, as its rules.
    let deadline = if file_rules {
        file_upload_timeout(file.len)
    } else {
        MEDIA_BLOB_TRANSFER_TIMEOUT
    };
    let result = tokio::select! {
        error = file_upload_idle_timeout(upload_observer), if file_rules => Err(error),
        result = upload_blossom_body(server, body, file.len, &hash, signer, transport,
            BLOSSOM_UPLOAD_CONTENT_TYPE, None, file_rules, deadline) => result,
        () = control.cancelled() => {
            return Err(AppError::InvalidEncryptedMedia("media transfer cancelled".into()));
        }
    };
    drop(upload_progress);
    control.check()?;
    result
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
) -> Result<String, AppError> {
    let (upload_url, server_host) = blossom_endpoint(server, "upload")?;
    let upload_transport = BlossomHttpTransport {
        kind: MediaHttpKind::Upload,
        ..transport.clone()
    };
    let client = upload_transport.client_for_url(&upload_url).await?;
    let authorization =
        blossom_authorization_header(signer, &server_host, blob_hash_hex, "upload", "Upload Blob")
            .await?;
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
        .map_err(reqwest_upload_error)?;
    if !response.status().is_success() {
        return Err(blossom_upload_status_error(response).await);
    }
    let descriptor_body =
        match read_limited_blossom_upload_body(response, MAX_BLOSSOM_DESCRIPTOR_BYTES).await {
            Ok(body) => body,
            Err(AppError::MediaUploadTimedOut) => return Err(AppError::MediaUploadTimedOut),
            Err(_) => {
                return Err(AppError::BlobStore(
                    "upload descriptor exceeds size limit".into(),
                ));
            }
        };
    let descriptor = serde_json::from_slice::<BlossomBlobDescriptor>(&descriptor_body)
        .map_err(|_| AppError::BlobStore("upload returned an invalid descriptor".into()))?;
    if require_descriptor_digest_and_size
        && (descriptor.size.is_none() || descriptor.sha256.is_none())
    {
        return Err(AppError::BlobStore(
            "upload descriptor omitted size or hash".into(),
        ));
    }
    if descriptor.size.is_some_and(|size| size != body_len) {
        return Err(AppError::BlobStore(
            "upload descriptor size did not match blob".into(),
        ));
    }
    if let Some(sha256) = descriptor.sha256.as_deref()
        && sha256.to_ascii_lowercase() != blob_hash_hex
    {
        return Err(AppError::BlobStore(
            "upload descriptor hash did not match blob".into(),
        ));
    }
    let url = descriptor
        .url
        .filter(|url| !url.trim().is_empty())
        .unwrap_or_else(|| {
            blossom_blob_url_with_extension(server, blob_hash_hex, fallback_extension)
        });
    let parsed_url = Url::parse(&url)
        .map_err(|_| AppError::BlobStore("upload descriptor URL is invalid".into()))?;
    validate_blossom_redirect_host(&upload_url, &parsed_url)
        .map_err(|err| AppError::BlobStore(format!("unsafe upload descriptor host: {err}")))?;
    let content_hash = blossom_content_hash_from_url(&url).ok_or_else(|| {
        AppError::BlobStore("upload descriptor URL did not include blob hash".into())
    })?;
    if content_hash != blob_hash_hex {
        return Err(AppError::BlobStore(
            "upload descriptor URL hash did not match blob".into(),
        ));
    }
    Ok(url)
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

/// Whether a ratchet tree this account uploaded is still served at
/// `locator`, with `expected_size` bytes. Its callers check their own
/// uploads, right after the PUT or for custody, so the HEAD is in the upload
/// class and reuses the lease the upload took: hosts a member names in a
/// message, holding download lookups, never fail it.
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
        kind: MediaHttpKind::Upload,
        ..transport.clone()
    };
    let Ok(client) = head_transport.client_for_url(&url).await else {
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
    )
    .await?;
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
    let client = delete_transport.client_for_url(&url).await?;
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
/// remain identical to [`fetch_blossom_blob`]. A sticker's URL is someone
/// else's, so its lookup takes no account's slots
/// ([`BlossomHttpTransport::account_less`]).
pub(crate) async fn fetch_blossom_blob_limited(
    url: &str,
    max_bytes: u64,
    allow_loopback_http: bool,
) -> Result<Vec<u8>, AppError> {
    let transport =
        BlossomHttpTransport::account_less(allow_loopback_http).with_download_limit(max_bytes);
    fetch_blossom_blob_limited_with_transport(url, &transport).await
}

/// Bounded fetch of a public image named by someone else (a custom emoji in a
/// NIP-51 set): the same URL, DNS-pinning, redirect, proxy and timeout policy
/// as [`fetch_blossom_blob_limited`], returning the response's `Content-Type`
/// so the caller can check it against the bytes' magic numbers. Its lookup
/// takes no account's slots ([`BlossomHttpTransport::account_less`]).
pub(crate) async fn fetch_public_image_limited(
    url: &str,
    max_bytes: u64,
    allow_loopback_http: bool,
) -> Result<(Vec<u8>, Option<String>), PublicImageFetchError> {
    let transport =
        BlossomHttpTransport::account_less(allow_loopback_http).with_download_limit(max_bytes);
    fetch_blossom_blob_bounded_classified(
        url,
        &transport,
        None,
        tokio::time::Instant::now() + transport.transfer_timeout,
        transport.download_limit,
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
pub(crate) async fn fetch_blossom_file_with_transport(
    url: &str,
    transport: &BlossomHttpTransport,
    directory: &std::path::Path,
    expected_hash: [u8; 32],
    max_bytes: u64,
    control: Arc<super::file_transfer::MediaFileTransferControl>,
    observation: Arc<super::attachment_resume::AttachmentResume>,
) -> Result<super::file_transfer::DownloadedCiphertext, AttachmentDownloadFailure> {
    use super::file_transfer::{CiphertextSource, DownloadedCiphertext, PrivateMediaFile};
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    const CHECKPOINT: usize = storage_sqlite::ATTACHMENT_CHECKPOINT_BYTES;
    let mut current = Url::parse(url)
        .map_err(|_| AppError::InvalidEncryptedMedia("media URL is invalid".into()))?;
    validate_blossom_fetch_url(&current, transport.allow_loopback_http)
        .map_err(|_| AppError::UnsafeMediaFetch("unsafe Blossom file URL".into()))?;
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
            result = tokio::time::timeout_at(startup_deadline, transport.client_for_url(&current)) =>
                result.map_err(|_| AppError::BlobStore("file download startup timed out".into()))??,
            () = control.cancelled() => return Err(AttachmentDownloadFailure::Stop(AppError::InvalidEncryptedMedia("media transfer cancelled".into()))),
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
                result.map_err(|_| AppError::BlobStore("file download timed out".into()))?
                    .map_err(reqwest_blob_error)?
            }
            () = control.cancelled() => return Err(AttachmentDownloadFailure::Stop(AppError::InvalidEncryptedMedia("media transfer cancelled".into()))),
        };
        if response.status().is_redirection() {
            if redirects >= BLOSSOM_REDIRECT_LIMIT {
                return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                    "file redirect limit exceeded".into(),
                )));
            }
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| AppError::BlobStore("file redirect Location unavailable".into()))?;
            let next = current
                .join(location)
                .map_err(|_| AppError::BlobStore("invalid file redirect".into()))?;
            validate_blossom_redirect_target(&current, &next, transport.allow_loopback_http)?;
            redirects += 1;
            current = next;
            continue;
        }
        let partial_response = response.status() == reqwest::StatusCode::PARTIAL_CONTENT;
        if response
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .is_some_and(|value| value.as_bytes() != b"identity")
        {
            return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                "encoded file response cannot be resumed".into(),
            )));
        }
        if response.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE
            && prefix.is_some()
            && !restarted_range
        {
            observation.clear(Some(&current)).await?;
            restarted_range = true;
            continue;
        }
        if response.status() != reqwest::StatusCode::OK && !partial_response {
            let status = response.status();
            let error =
                AppError::BlobStore(format!("file download returned HTTP {}", status.as_u16()));
            return Err(
                if status.is_server_error() || matches!(status.as_u16(), 408 | 425 | 429) {
                    AttachmentDownloadFailure::Retry(error)
                } else {
                    AttachmentDownloadFailure::Stop(error)
                },
            );
        }
        let limit = max_bytes.min(super::file_transfer::MAX_FILE_MEDIA_CIPHERTEXT_BYTES);
        let etag = super::attachment_resume::strong_etag(response.headers());
        if partial_response {
            let Some(identity) = prefix.as_ref().map(|part| &part.identity) else {
                return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                    "unexpected file partial response".into(),
                )));
            };
            let wanted = format!(
                "bytes {prefix_length}-{}/{}",
                identity.total - 1,
                identity.total
            );
            let mut ranges = response
                .headers()
                .get_all(reqwest::header::CONTENT_RANGE)
                .iter();
            let range = ranges.next().and_then(|v| v.to_str().ok());
            if range != Some(wanted.as_str())
                || ranges.next().is_some()
                || etag.as_deref() != Some(identity.etag.as_str())
                || response
                    .content_length()
                    .is_some_and(|len| len != identity.total - prefix_length)
            {
                observation.clear(Some(&current)).await?;
                if !restarted_range {
                    restarted_range = true;
                    continue;
                }
                return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                    "invalid file partial response".into(),
                )));
            }
        }
        if response
            .content_length()
            .is_some_and(|length| length > limit)
        {
            return Err(AttachmentDownloadFailure::SizeLimit(
                AppError::BlobStore("file download exceeds transfer bound".into()),
                response.content_length().unwrap_or(limit + 1),
            ));
        }
        let total = if partial_response {
            prefix.as_ref().map(|part| part.identity.total)
        } else {
            response.content_length()
        };
        if total.is_some_and(|len| len > limit) {
            return Err(AttachmentDownloadFailure::SizeLimit(
                AppError::BlobStore("file download exceeds transfer bound".into()),
                total.unwrap_or(limit + 1),
            ));
        }
        let identity =
            etag.zip(total)
                .map(|(etag, total)| storage_sqlite::AttachmentPartialIdentity {
                    ciphertext_digest: expected_hash,
                    locator_digest: Sha256::digest(current.as_str().as_bytes()).into(),
                    etag,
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
                observation.clear(Some(&current)).await?;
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
                        Ok(result) => result.map_err(|error| AttachmentDownloadFailure::from(reqwest_blob_error(error))),
                        Err(_) => Err(AppError::BlobStore("file download stalled".into()).into()),
                    }
                }
                () = control.cancelled() => return Err(AttachmentDownloadFailure::Stop(AppError::InvalidEncryptedMedia("media transfer cancelled".into()))),
            };
            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(error) => {
                    if let Some(identity) = &identity
                        && !pending.is_empty()
                    {
                        observation
                            .save(identity.clone(), saved as usize, pending)
                            .await?;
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
                .ok_or_else(|| {
                    AttachmentDownloadFailure::SizeLimit(
                        AppError::BlobStore("file download exceeds transfer bound".into()),
                        limit + 1,
                    )
                })?;
            if total.is_some_and(|total| len > total) {
                observation.clear(Some(&current)).await?;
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
                    writer
                        .write_all(part)
                        .await
                        .map_err(|_| AppError::BlobStore("file download staging failed".into()))?;
                }
            }
            if let Some(identity) = &identity {
                pending.extend_from_slice(&chunk);
                while pending.len() >= CHECKPOINT {
                    let remainder = pending.split_off(CHECKPOINT);
                    let checkpoint = std::mem::replace(&mut pending, remainder);
                    observation
                        .save(identity.clone(), saved as usize, checkpoint)
                        .await?;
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
                    .await?;
            }
            return Err(AppError::BlobStore("file response truncated".into()).into());
        }
        let digest: [u8; 32] = hash.finalize().into();
        if digest != expected_hash {
            observation.clear(Some(&current)).await?;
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
                writer
                    .flush()
                    .await
                    .map_err(|_| AppError::BlobStore("file download staging failed".into()))?;
                drop(writer);
                file.len = len;
                file.digest = digest;
                CiphertextSource::Staged(file)
            }
            (None, Some(identity)) => {
                // The tail completes the checkpoint, so verification and
                // publication read every byte from the wire file.
                if !pending.is_empty() {
                    observation.save(identity, saved as usize, pending).await?;
                }
                CiphertextSource::Wire(observation.completed_wire(&current, len).await?)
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
    fetch_blossom_blob_with_observer_until(
        url,
        transport,
        telemetry,
        tokio::time::Instant::now() + transport.transfer_timeout,
    )
    .await
}

/// Fetch a bounded blob while enforcing a caller-owned absolute deadline so
/// timeout failures remain observable across locator failover.
#[cfg(any(test, feature = "media-benchmarks"))]
pub(super) async fn fetch_blossom_blob_with_observer_until(
    url: &str,
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, AppError> {
    fetch_blossom_blob_bounded(
        url,
        transport,
        telemetry,
        deadline,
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
    fetch_blossom_blob_bounded_classified(url, transport, telemetry, deadline, max_bytes)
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

pub(super) async fn fetch_blossom_blob_classified_until(
    url: &str,
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    deadline: tokio::time::Instant,
) -> Result<FetchedBlob, AttachmentDownloadFailure> {
    fetch_blossom_blob_bounded_classified(
        url,
        transport,
        telemetry,
        deadline,
        transport.download_limit,
    )
    .await
}

pub(super) async fn fetch_blossom_blob_bounded_classified(
    url: &str,
    transport: &BlossomHttpTransport,
    telemetry: Option<&PerformanceRecorder>,
    deadline: tokio::time::Instant,
    max_bytes: u64,
) -> Result<FetchedBlob, AttachmentDownloadFailure> {
    let current = Url::parse(url)
        .map_err(|_| AppError::InvalidEncryptedMedia("media URL is invalid".into()))?;
    validate_blossom_fetch_url(&current, transport.allow_loopback_http)
        .map_err(|err| AppError::UnsafeMediaFetch(format!("unsafe Blossom URL: {err}")))?;
    fetch_http_resumable(
        current,
        max_bytes,
        deadline,
        Some(transport.candidate_startup_timeout),
        telemetry,
        transport.resume.as_ref(),
        move |url| {
            let transport = transport.clone();
            async move { transport.client_for_url(&url).await }
        },
        move |current, location| {
            let next = current.join(location).map_err(|_| {
                AppError::BlobStore("redirect Location header is not a valid URL".into())
            })?;
            validate_blossom_redirect_target(current, &next, transport.allow_loopback_http)?;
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
    ))
    .await
}

/// Fetch an account's profile picture through that account's transport, so
/// its connections and TLS sessions are never another account's (mdk#3805).
pub(crate) async fn fetch_profile_image_with_transport(
    url: &str,
    max_bytes: u64,
    transport: &BlossomHttpTransport,
) -> Result<Vec<u8>, AppError> {
    profile_operation_timeout(fetch_profile_image_impl(
        url,
        max_bytes,
        &transport.inner.profile_clients,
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

async fn fetch_profile_image_impl(
    url: &str,
    max_bytes: u64,
    clients: &SharedMediaClients,
) -> Result<Vec<u8>, AppError> {
    let current = parse_profile_image_fetch_url(url).map_err(AppError::UnsafeMediaFetch)?;
    fetch_http_with_bounded_redirects(
        current,
        max_bytes,
        tokio::time::Instant::now() + MEDIA_HTTP_TOTAL_TIMEOUT,
        None,
        None,
        move |url| async move { media_http_client_for_profile(&url, clients).await },
        move |current, location| {
            parse_profile_image_redirect_url(current, location).map_err(AppError::UnsafeMediaFetch)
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
    fetch_http_classified(
        current,
        max_body_bytes,
        deadline,
        startup_timeout,
        telemetry,
        client_for_url,
        redirect_target,
    )
    .await
    .map_err(AttachmentDownloadFailure::into_error)
}

pub(super) async fn fetch_http_classified<C, CFut, R>(
    current: Url,
    max_body_bytes: u64,
    deadline: tokio::time::Instant,
    startup_timeout: Option<Duration>,
    telemetry: Option<&PerformanceRecorder>,
    client_for_url: C,
    redirect_target: R,
) -> Result<Vec<u8>, AttachmentDownloadFailure>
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
        client_for_url,
        redirect_target,
    )
    .await
    .map(|blob| blob.bytes)
}

#[expect(
    clippy::too_many_arguments,
    reason = "redirect state, limits, deadline and client factory are separate loop inputs"
)]
async fn fetch_http_resumable<C, CFut, R>(
    mut current: Url,
    max_body_bytes: u64,
    deadline: tokio::time::Instant,
    startup_timeout: Option<Duration>,
    telemetry: Option<&PerformanceRecorder>,
    resume: Option<&Arc<super::attachment_resume::AttachmentResume>>,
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

    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(AppError::BlobStore("request timed out".into()).into());
        }
        let startup_remaining = startup_deadline
            .map(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()))
            .unwrap_or(remaining);
        let operation_remaining = remaining.min(startup_remaining);
        if operation_remaining.is_zero() {
            return Err(AppError::BlobStore("request timed out".into()).into());
        }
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
        let client = match tokio::time::timeout(operation_remaining, setup).await {
            Ok(Ok(client)) => {
                record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadHostSetup,
                    host_setup_started,
                    true,
                );
                client
            }
            Ok(Err(NetworkPollError::Revoked(error))) => return Err(error),
            Ok(Err(NetworkPollError::Operation(error))) => {
                record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadHostSetup,
                    host_setup_started,
                    false,
                );
                return Err(match error {
                    AppError::UnsafeMediaFetch(detail) if redirects > 0 => {
                        AppError::BlobStore(format!(
                            "redirect target refused by destination policy after a permitted request: {detail}"
                        ))
                    }
                    other => other,
                }.into());
            }
            Err(_) => {
                record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadHostSetup,
                    host_setup_started,
                    false,
                );
                return Err(AppError::BlobStore("request timed out".into()).into());
            }
        };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(AppError::BlobStore("request timed out".into()).into());
        }
        let startup_remaining = startup_deadline
            .map(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()))
            .unwrap_or(remaining);
        let operation_remaining = remaining.min(startup_remaining);
        if operation_remaining.is_zero() {
            return Err(AppError::BlobStore("request timed out".into()).into());
        }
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
        let response = match tokio::time::timeout(operation_remaining, send).await {
            Ok(Ok(response)) => {
                record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadResponseHeaders,
                    response_headers_started,
                    true,
                );
                response
            }
            Ok(Err(NetworkPollError::Revoked(error))) => return Err(error),
            Ok(Err(NetworkPollError::Operation(error))) => {
                record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadResponseHeaders,
                    response_headers_started,
                    false,
                );
                if error.is_connect() && !retried {
                    retried = true;
                    tokio::time::sleep_until(
                        (tokio::time::Instant::now() + BLOSSOM_RETRY_BACKOFF).min(retry_deadline),
                    )
                    .await;
                    continue;
                }
                return Err(reqwest_blob_error(error).into());
            }
            Err(_) => {
                record_download_phase(
                    telemetry,
                    AppPerformanceOperation::MediaDownloadResponseHeaders,
                    response_headers_started,
                    false,
                );
                return Err(AppError::BlobStore("request timed out".into()).into());
            }
        };
        let status = response.status();
        let content_type = response_content_type(&response);
        if status.is_server_error() && !retried {
            retried = true;
            drop(response);
            tokio::time::sleep_until(
                (tokio::time::Instant::now() + BLOSSOM_RETRY_BACKOFF).min(retry_deadline),
            )
            .await;
            continue;
        }
        if let Some(context) = resume {
            let changed = partial.as_ref().is_some_and(|(part, _)| {
                super::attachment_resume::strong_etag(response.headers()).as_ref()
                    != Some(&part.identity.etag)
            });
            if partial.is_some()
                && (status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE
                    || (status == reqwest::StatusCode::PARTIAL_CONTENT && changed))
                && !restarted_range
            {
                context.clear(Some(&current)).await?;
                restarted_range = true;
                continue;
            }
            if status == reqwest::StatusCode::PARTIAL_CONTENT
                && !partial
                    .as_ref()
                    .is_some_and(|(part, _)| super::attachment_resume::valid_range(&response, part))
            {
                if partial.is_some() && !restarted_range {
                    context.clear(Some(&current)).await?;
                    restarted_range = true;
                    continue;
                }
                let _ = context.clear(Some(&current)).await;
                return Err(AttachmentDownloadFailure::Stop(AppError::BlobStore(
                    "invalid partial response".into(),
                )));
            }
            if status.is_success() {
                if status != reqwest::StatusCode::OK
                    && status != reqwest::StatusCode::PARTIAL_CONTENT
                {
                    let _ = context.clear(Some(&current)).await;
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
                    startup_deadline.unwrap_or(deadline).min(deadline),
                    context,
                    prefix,
                )
                .await;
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
            let first_byte_deadline = startup_deadline
                .map(|startup_deadline| startup_deadline.min(deadline))
                .unwrap_or(deadline);
            return read_limited_blossom_body_until(
                response,
                max_body_bytes,
                Some(first_byte_deadline),
                telemetry,
            )
            .await
            .map(|bytes| FetchedBlob {
                bytes,
                response_url: current,
                resumed: false,
                content_type,
            });
        }
        if !status.is_redirection() {
            let error = AppError::BlobStore(format!("download returned HTTP {}", status.as_u16()));
            // A content-addressed blob the server reports absent or gone will
            // not reappear at this locator; other statuses may be transient.
            return Err(
                if matches!(
                    status,
                    reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::GONE
                ) {
                    AttachmentDownloadFailure::Stop(error)
                } else {
                    error.into()
                },
            );
        }

        if redirects >= BLOSSOM_REDIRECT_LIMIT {
            return Err(AppError::BlobStore(format!(
                "media redirect chain exceeded {BLOSSOM_REDIRECT_LIMIT} hops"
            ))
            .into());
        }
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .ok_or_else(|| {
                AppError::BlobStore("redirect response did not include Location".into())
            })?
            .to_str()
            .map_err(|_| AppError::BlobStore("redirect Location header is invalid".into()))?;
        // A retryable redirect failure does not invalidate the saved representation.
        current = redirect_target(&current, location)?;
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
/// Their lookups are every account-less fetch's
/// ([`ACCOUNT_LESS_DNS_RESOLVER`]).
static UNPOOLED_PROFILE_MEDIA_HTTP: std::sync::LazyLock<SharedMediaClients> =
    std::sync::LazyLock::new(|| {
        SharedMediaClients::new(ACCOUNT_LESS_DNS_RESOLVER.clone(), MediaPooling::Unpooled)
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

#[expect(
    clippy::disallowed_methods,
    reason = "`media_http_builder` applies the process proxy policy and PQ-capable HTTP/1.1 TLS"
)]
fn build_shared_media_http_client(
    resolver: VettedMediaResolver,
    read_timeout: Option<Duration>,
    pooling: MediaPooling,
) -> Result<reqwest::Client, AppError> {
    let mut builder = media_http_builder(reqwest::Client::builder(), read_timeout)?
        .dns_resolver(Arc::new(resolver));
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
fn media_http_builder(
    builder: reqwest::ClientBuilder,
    read_timeout: Option<Duration>,
) -> Result<reqwest::ClientBuilder, AppError> {
    let mut builder = crate::network_proxy::http_builder(builder)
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
#[expect(
    clippy::disallowed_methods,
    reason = "test client that sets an explicit proxy instead of the process policy"
)]
pub(super) fn build_pinned_media_http_client_with_proxy_for_test(
    pin: Option<(String, Vec<SocketAddr>)>,
    proxy_url: &str,
) -> Result<reqwest::Client, AppError> {
    let proxy = reqwest::Proxy::all(proxy_url)
        .map_err(|_| AppError::BlobStore("failed to configure test HTTP proxy".into()))?;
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
    media_http_builder(
        reqwest::Client::builder().proxy(proxy),
        Some(MEDIA_HTTP_READ_TIMEOUT),
    )?
    .dns_resolver(Arc::new(resolver))
    .build()
    .map_err(|_| AppError::BlobStore("failed to build HTTP client".into()))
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
    read_limited_blossom_body_until(response, max_bytes, None, None)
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
) -> Result<Vec<u8>, AttachmentDownloadFailure> {
    if let Some(content_length) = response.content_length()
        && content_length > max_bytes
    {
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
                return Err(AppError::BlobStore("request timed out".into()).into());
            }
            tokio::time::timeout(remaining, response.chunk())
                .await
                .map_err(|_| AppError::BlobStore("request timed out".into()))
                .and_then(|result| result.map_err(reqwest_blob_error))
        } else {
            response.chunk().await.map_err(reqwest_blob_error)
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

/// Apply the real transport's static contact policy to the actual upload URL.
/// DNS resolution and connection failures remain the transfer's responsibility.
pub(crate) fn blossom_upload_endpoint_allowed(server: &str, allow_loopback_http: bool) -> bool {
    blossom_endpoint(server, "upload")
        .is_ok_and(|(url, _)| validate_blossom_fetch_url(&url, allow_loopback_http).is_ok())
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

    /// A lookup that answers at once, for the address it is asked about.
    fn instant_lookup() -> BlockingLookup {
        Arc::new(|_: &str, port| Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))]))
    }

    /// An admitted lookup runs on the lookup runtime whatever runtime awaits
    /// it: with the caller's only blocking thread held, it still answers
    /// instead of queueing behind that thread.
    #[test]
    fn an_admitted_lookup_runs_on_the_lookup_runtime_while_the_callers_pool_is_full() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (running, is_running) = std::sync::mpsc::channel::<()>();
        runtime.block_on(async {
            let holding = tokio::task::spawn_blocking(move || {
                running.send(()).unwrap();
                let _ = held.recv();
            });
            is_running.recv().unwrap();
            let resolver = admitted_blocking_resolver(
                instant_lookup(),
                Arc::default(),
                vec![Arc::new(tokio::sync::Semaphore::new(1))],
                blossom_dns_runtime,
                Duration::from_secs(30),
            );
            let resolved = tokio::time::timeout(
                Duration::from_secs(30),
                resolver("busy.example".into(), 443),
            )
            .await
            .expect("the lookup is not queued behind the caller's held thread");
            assert_eq!(
                resolved.unwrap(),
                vec![SocketAddr::from(([192, 0, 2, 1], 443))]
            );
            release.send(()).unwrap();
            holding.await.unwrap();
        });
        runtime.shutdown_timeout(Duration::from_secs(1));
    }

    /// An account-less profile-image lookup that never answers fails at the
    /// account transports' bound, holding nothing of its caller's. The clock
    /// pauses only once the lookup is running on the lookup runtime, so the
    /// bound is measured from just before the lookup was asked for.
    #[tokio::test]
    async fn an_account_less_lookup_that_never_answers_fails_at_its_bound() {
        let _serial = CLASS_SLOTS.lock().await;
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (running, is_running) = std::sync::mpsc::channel::<()>();
        let (held, running) = (Arc::new(StdMutex::new(held)), StdMutex::new(running));
        let stalled: BlockingLookup = Arc::new(move |_: &str, _| {
            let _ = running.lock().unwrap().send(());
            let _ = held.lock().unwrap().recv();
            Ok(Vec::new())
        });
        let started = tokio::time::Instant::now();
        let lookup = tokio::spawn(account_less_resolver(stalled)(
            "stalled.example".into(),
            443,
        ));
        tokio::time::timeout(Duration::from_secs(30), async {
            while is_running.try_recv().is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the lookup starts");
        tokio::time::pause();
        let error = lookup.await.unwrap().unwrap_err();
        // Real time ran until the pause; the paused clock rounds a timer up
        // to its next millisecond.
        let elapsed = started.elapsed();
        assert!(
            (BLOSSOM_CANDIDATE_STARTUP_TIMEOUT
                ..BLOSSOM_CANDIDATE_STARTUP_TIMEOUT + Duration::from_secs(5))
                .contains(&elapsed),
            "{elapsed:?}"
        );
        assert_eq!(error.to_string(), dns_lookup_failed().to_string());
        let _ = release.send(());
    }

    /// Tests that hold or fill the process-wide class slots take this first,
    /// so in a single-process test run one never waits on another's slots.
    static CLASS_SLOTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Holds every upload and download slot of the process, as stalled
    /// hosts would, until the returned permits drop.
    async fn hold_account_slots() -> (
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    ) {
        let all = |count: usize| u32::try_from(count).unwrap();
        (
            upload_dns_slots()
                .acquire_many_owned(all(UPLOAD_DNS_LOOKUP_SLOTS))
                .await
                .unwrap(),
            download_dns_slots()
                .acquire_many_owned(all(DOWNLOAD_DNS_LOOKUP_SLOTS))
                .await
                .unwrap(),
        )
    }

    /// A lookup that stalls for names starting with `stalled`, in any case,
    /// until the returned sender drops, counting the stalled lookups that
    /// started, and answers any other name at once with a public address.
    fn stalling_lookup() -> (
        BlockingLookup,
        std::sync::mpsc::Sender<()>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = Arc::new(StdMutex::new(held));
        let stalled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let started = stalled.clone();
        let lookup: BlockingLookup = Arc::new(move |domain: &str, port| {
            if domain.to_ascii_lowercase().starts_with("stalled") {
                started.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = held.lock().unwrap().recv();
            }
            Ok(vec![SocketAddr::from(([1, 1, 1, 1], port))])
        });
        (lookup, release, stalled)
    }

    /// Waits, bounded, until `count` stalled lookups have started.
    async fn stalled_lookups_started(stalled: &std::sync::atomic::AtomicUsize, count: usize) {
        tokio::time::timeout(Duration::from_secs(30), async {
            while stalled.load(std::sync::atomic::Ordering::SeqCst) < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the stalled lookups start");
    }

    /// A client opened for an account takes its lookups from that account's
    /// shares, which outlive any one client or app: while the account's
    /// share of the download class is held, as an earlier client's stalled
    /// lookups would hold it, a client of the account that an app built anew
    /// opens, as on a host's resume, waits for the share, and another
    /// account's client answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reopened_client_keeps_its_accounts_lookup_shares() {
        let _serial = CLASS_SLOTS.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let home = marmot_account::AccountHome::open(dir.path());
        let alice = home.create_account("alice").unwrap();
        home.create_account("bob").unwrap();
        let app = || {
            crate::MarmotApp::with_relay(dir.path(), "wss://relay.example")
                .with_test_relay_client(Arc::new(crate::tests::ScriptedPushRelayClient::default()))
        };
        drop(Box::pin(app().client("alice")).await.unwrap());
        let _held = account_dns_shares(&alice.account_id_hex)
            .download
            .slots
            .acquire_many_owned(u32::try_from(TRANSPORT_DOWNLOAD_DNS_LOOKUP_SLOTS).unwrap())
            .await
            .unwrap();
        let resumed = app();
        let lookup = |client: &crate::AppClient| {
            (client.blossom_http_transport.inner.clients.resolver)("localhost".into(), 443)
        };
        let reopened = Box::pin(resumed.client("alice")).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), lookup(&reopened))
                .await
                .is_err(),
            "a client opened again waits for its account's share"
        );
        let bob = Box::pin(resumed.client("bob")).await.unwrap();
        assert!(
            lookup(&bob).await.is_ok(),
            "another account's lookup answers"
        );
    }

    /// A host whose lookup stalls holds one slot of a share however often it
    /// is asked for, and however its name is spelled: once its first lookup
    /// has started, further lookups of it, in another case or with a
    /// trailing dot, wait in its lane and fail at their bound, and the
    /// share's other slots stay free for other hosts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stalled_host_holds_one_slot_of_a_share() {
        let _serial = CLASS_SLOTS.lock().await;
        let (lookup, release, stalled) = stalling_lookup();
        let shares = BlossomDnsShares::default();
        let transport = |bound| {
            BlossomHttpTransport::for_test_with_blocking_lookup(bound, lookup.clone(), &shares)
        };
        let (patient, impatient) = (
            transport(Duration::from_secs(10)),
            transport(Duration::from_millis(200)),
        );
        let first = tokio::spawn((patient.inner.upload_clients.resolver)(
            "stalled.example".into(),
            443,
        ));
        stalled_lookups_started(&stalled, 1).await;
        let spellings = [
            "stalled.example",
            "STALLED.EXAMPLE",
            "stalled.example.",
            "Stalled.Example.",
        ];
        let retries = spellings
            .into_iter()
            .cycle()
            .take(TRANSPORT_UPLOAD_DNS_LOOKUP_SLOTS)
            .map(|name| (impatient.inner.upload_clients.resolver)(name.into(), 443))
            .collect::<Vec<_>>();
        for result in futures::future::join_all(retries).await {
            assert_eq!(
                result.unwrap_err().to_string(),
                dns_lookup_failed().to_string()
            );
        }
        assert_eq!(
            stalled.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "only the first lookup of the stalled host started"
        );
        assert_eq!(
            shares.upload.slots.available_permits(),
            TRANSPORT_UPLOAD_DNS_LOOKUP_SLOTS - 1,
            "the stalled host holds one slot of the share"
        );
        assert_eq!(
            (patient.inner.upload_clients.resolver)("fresh.example".into(), 443)
                .await
                .unwrap(),
            vec![SocketAddr::from(([1, 1, 1, 1], 443))],
            "another host's lookup answers at once"
        );
        drop(release);
        // Let go, the first lookup answers within its bound.
        let _ = first.await.unwrap();
    }

    /// Hosts a group member names in a message never hold up uploads:
    /// with every download slot of the account held by stalled download
    /// lookups, an upload's client is still handed out at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_accounts_stalled_downloads_never_delay_its_uploads() {
        let _serial = CLASS_SLOTS.lock().await;
        let (lookup, release, stalled) = stalling_lookup();
        let transport = BlossomHttpTransport::for_test_with_blocking_lookup(
            Duration::from_secs(2),
            lookup,
            &BlossomDnsShares::default(),
        );
        let downloads = (0..TRANSPORT_DOWNLOAD_DNS_LOOKUP_SLOTS)
            .map(|index| {
                let transport = transport.clone();
                tokio::spawn(async move {
                    let url = Url::parse(&format!("https://stalled{index}.example/blob")).unwrap();
                    transport.client_for_url(&url).await.map(drop)
                })
            })
            .collect::<Vec<_>>();
        stalled_lookups_started(&stalled, TRANSPORT_DOWNLOAD_DNS_LOOKUP_SLOTS).await;
        let upload = BlossomHttpTransport {
            kind: MediaHttpKind::Upload,
            ..transport.clone()
        };
        let own = Url::parse("https://own.example/upload").unwrap();
        tokio::time::timeout(Duration::from_secs(30), upload.client_for_url(&own))
            .await
            .expect("the upload's lookup settles")
            .expect("the upload's lookup does not wait for the stalled downloads' slots");
        drop(release);
        for download in downloads {
            // Let go, each stalled lookup answers or reaches its bound.
            let _ = download.await.unwrap();
        }
    }

    /// An upload dials through the upload class even once its vetted pin is
    /// gone: with the pin evicted between hand-out and connection, as other
    /// hosts' pins can evict it while the upload waits for its signature, and
    /// every download slot of the account held, the upload still connects.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_upload_whose_pin_was_evicted_dials_through_the_upload_class() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let _serial = CLASS_SLOTS.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buffer = [0_u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).await.unwrap();
                assert_ne!(read, 0, "the request head arrives");
                head.extend_from_slice(&buffer[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let loopback: BlockingLookup =
            Arc::new(|_: &str, port| Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]));
        let shares = BlossomDnsShares::default();
        let upload = BlossomHttpTransport {
            kind: MediaHttpKind::Upload,
            ..BlossomHttpTransport::for_test_with_blocking_lookup(
                Duration::from_secs(2),
                loopback,
                &shares,
            )
        };
        let url = Url::parse(&format!("http://localhost:{port}/upload")).unwrap();
        let client = upload.client_for_url(&url).await.unwrap();
        for clients in [&upload.inner.clients, &upload.inner.upload_clients] {
            clients.pins.lock().unwrap().remove("localhost");
        }
        let _held = shares
            .download
            .slots
            .clone()
            .acquire_many_owned(u32::try_from(TRANSPORT_DOWNLOAD_DNS_LOOKUP_SLOTS).unwrap())
            .await
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(30), client.put(url).send())
            .await
            .expect("the upload's dial settles")
            .expect("the upload dials without a download slot");
        assert!(response.status().is_success());
        server.await.unwrap();
    }

    /// A ratchet tree uploaded to a server whose descriptor names another URL
    /// is checked with a HEAD in the upload class, on the lease the PUT took:
    /// with every download slot of the account held and no download origin
    /// cached, the upload still succeeds, looking its host up once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ratchet_tree_upload_checks_its_canonical_url_in_the_upload_class() {
        use sha2::Digest as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let _serial = CLASS_SLOTS.lock().await;
        let ciphertext = Bytes::from_static(b"ratchet tree ciphertext");
        let blob_sha256: [u8; 32] = sha2::Sha256::digest(&ciphertext).into();
        let hash = hex::encode(blob_sha256);
        let len = ciphertext.len();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = format!("http://localhost:{port}");
        let descriptor = serde_json::json!({
            "url": format!("{origin}/{hash}.bin"),
            "sha256": hash,
            "size": len,
        })
        .to_string();
        let canonical_head = format!("HEAD /{hash} ");
        let server = tokio::spawn(async move {
            // The PUT, then the HEAD of the canonical URL, one connection each.
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let read = stream.read(&mut buffer).await.unwrap();
                    assert_ne!(read, 0, "the request head arrives");
                    request.extend_from_slice(&buffer[..read]);
                }
                let response = if request.starts_with(b"PUT ") {
                    let head_len = request
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                        .unwrap()
                        + 4;
                    let mut body = request.len() - head_len;
                    while body < len {
                        body += stream.read(&mut buffer).await.unwrap();
                    }
                    format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{descriptor}",
                        descriptor.len()
                    )
                } else {
                    assert!(request.starts_with(canonical_head.as_bytes()));
                    format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {len}\r\n\r\n")
                };
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let loopback: BlockingLookup = Arc::new({
            let lookups = lookups.clone();
            move |_: &str, port| {
                lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
            }
        });
        let shares = BlossomDnsShares::default();
        let transport = BlossomHttpTransport::for_test_with_blocking_lookup(
            Duration::from_secs(2),
            loopback,
            &shares,
        );
        let _held = shares
            .download
            .slots
            .clone()
            .acquire_many_owned(u32::try_from(TRANSPORT_DOWNLOAD_DNS_LOOKUP_SLOTS).unwrap())
            .await
            .unwrap();
        let locator =
            upload_ratchet_tree_blob(&origin, ciphertext, &blob_sha256, &[7; 32], &transport)
                .await
                .expect("the canonical URL is checked without a download slot");
        assert_eq!(locator.value, format!("{origin}/{hash}"));
        assert_eq!(
            lookups.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the HEAD reuses the lease the PUT took"
        );
        server.await.unwrap();
    }

    /// An account's profile-image fetches look hosts up in the profile class:
    /// with every upload and download slot held, a fetch through the
    /// account's transport gets its lookup at once instead of waiting until
    /// its bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_accounts_profile_fetch_never_waits_for_account_slots() {
        let _serial = CLASS_SLOTS.lock().await;
        let held = hold_account_slots().await;
        let looked_up = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lookup: BlockingLookup = Arc::new({
            let looked_up = looked_up.clone();
            move |_: &str, port| {
                looked_up.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))])
            }
        });
        let transport = BlossomHttpTransport::for_test_with_blocking_lookup(
            Duration::from_secs(2),
            lookup,
            &BlossomDnsShares::default(),
        );
        let error = fetch_profile_image_with_transport(
            "https://avatar.example/picture.png",
            1024,
            &transport,
        )
        .await
        .unwrap_err();
        assert_eq!(
            looked_up.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the lookup ran without an account slot: {error}"
        );
        assert_ne!(error.to_string(), dns_lookup_failed().to_string());
        drop(held);
    }

    /// The account-less profile-image fetch looks hosts up in the profile
    /// class too: with every upload and download slot held, its lookup
    /// answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_account_less_profile_fetch_never_waits_for_account_slots() {
        let _serial = CLASS_SLOTS.lock().await;
        let held = hold_account_slots().await;
        let resolved = tokio::time::timeout(
            Duration::from_secs(30),
            (UNPOOLED_PROFILE_MEDIA_HTTP.resolver)("localhost".into(), 80),
        )
        .await
        .expect("the lookup settles");
        assert!(!resolved.unwrap().is_empty());
        drop(held);
    }

    /// Fetches of images someone else names with no account behind them, a
    /// custom emoji's or a sticker's, never take an account's slots: with
    /// every upload and download slot held, each fetch of a closed local
    /// port fails at the connection, long before a lookup waiting for an
    /// account slot would reach its bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn public_image_fetches_never_wait_for_account_slots() {
        let _serial = CLASS_SLOTS.lock().await;
        let held = hold_account_slots().await;
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let url = format!("http://localhost:{port}/image.png");
        let within = Duration::from_secs(BLOSSOM_CANDIDATE_STARTUP_TIMEOUT.as_secs() / 2);
        let emoji = tokio::time::timeout(within, fetch_public_image_limited(&url, 1024, true))
            .await
            .expect("the emoji fetch never waits for an account slot");
        assert_eq!(emoji.unwrap_err(), PublicImageFetchError::Failed);
        let sticker = tokio::time::timeout(within, fetch_blossom_blob_limited(&url, 1024, true))
            .await
            .expect("the sticker fetch never waits for an account slot");
        assert_ne!(
            sticker.unwrap_err().to_string(),
            dns_lookup_failed().to_string()
        );
        drop(held);
    }

    /// Account transports never wait for the account-less fetch's slots: with
    /// every profile-image slot held, as stalled hosts from profiles or posted
    /// links would hold them, an account's lookup still answers.
    #[tokio::test]
    async fn account_lookups_never_wait_for_profile_lookup_slots() {
        let _serial = CLASS_SLOTS.lock().await;
        let held = profile_dns_slots()
            .acquire_many_owned(u32::try_from(PROFILE_DNS_LOOKUP_SLOTS).unwrap())
            .await
            .unwrap();
        let resolved = tokio::time::timeout(
            Duration::from_secs(30),
            system_dns_resolver()("localhost".into(), 80),
        )
        .await
        .expect("the account lookup does not wait for a profile slot");
        assert!(!resolved.unwrap().is_empty());
        drop(held);
    }

    /// A lookup runtime that fails to build is not remembered as missing: a
    /// later lookup builds it, and once built it is kept.
    #[test]
    fn a_lookup_runtime_that_fails_to_build_is_built_by_a_later_lookup() {
        static CELL: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        assert!(runtime_in(&CELL, || Err(std::io::Error::other("no threads"))).is_none());
        let built = runtime_in(&CELL, || {
            tokio::runtime::Builder::new_current_thread().build()
        })
        .unwrap();
        let kept = runtime_in(&CELL, || panic!("a kept runtime is not built again")).unwrap();
        assert!(std::ptr::eq(built, kept));
    }

    /// With no lookup runtime a lookup fails at once and never runs, rather
    /// than taking a thread of the caller's blocking pool.
    #[tokio::test]
    async fn a_lookup_with_no_runtime_fails_without_running() {
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lookup: BlockingLookup = Arc::new({
            let runs = runs.clone();
            move |_: &str, port| {
                runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))])
            }
        });
        let resolver = admitted_blocking_resolver(
            lookup,
            Arc::default(),
            vec![Arc::new(tokio::sync::Semaphore::new(1))],
            || None,
            Duration::from_secs(30),
        );
        let error = resolver("unbuilt.example".into(), 443).await.unwrap_err();
        assert_eq!(error.to_string(), dns_lookup_failed().to_string());
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A lookup that waits for a DNS slot and whose caller gives up never
    /// reaches the blocking pool, and the slot it waited for goes to the next
    /// live lookup: once the held lookup returns, a fresh one starts and the
    /// expired one never does. A slot is held until the blocking lookup
    /// returns, not until its caller stops waiting.
    #[tokio::test]
    async fn a_lookup_that_expires_waiting_for_a_slot_never_starts() {
        let started = Arc::new(StdMutex::new(Vec::<String>::new()));
        let (release, held) = std::sync::mpsc::channel::<()>();
        let held = Arc::new(StdMutex::new(held));
        let lookup: BlockingLookup = Arc::new({
            let started = started.clone();
            move |domain: &str, port| {
                started.lock().unwrap().push(domain.to_owned());
                if domain == "held.example" {
                    let _ = held.lock().unwrap().recv();
                }
                Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))])
            }
        });
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let resolver = admitted_blocking_resolver(
            lookup,
            Arc::default(),
            vec![slots.clone()],
            blossom_dns_runtime,
            Duration::from_secs(30),
        );
        let holding = tokio::spawn(resolver("held.example".into(), 443));
        tokio::time::timeout(Duration::from_secs(30), async {
            while started.lock().unwrap().is_empty() {
                assert!(
                    !holding.is_finished(),
                    "the held lookup ended before it started"
                );
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the held lookup starts");
        assert_eq!(
            slots.available_permits(),
            0,
            "the held lookup keeps its slot"
        );
        // On this single-threaded runtime one yield runs the waiting lookup up
        // to its slot; then its caller gives up, as a deadline does.
        let expired = tokio::spawn(resolver("expired.example".into(), 443));
        tokio::task::yield_now().await;
        assert!(!expired.is_finished(), "the lookup waits for the slot");
        expired.abort();
        assert!(expired.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        let held = tokio::time::timeout(Duration::from_secs(30), holding)
            .await
            .expect("the held lookup returns");
        assert!(held.unwrap().is_ok());
        let fresh = tokio::time::timeout(
            Duration::from_secs(30),
            resolver("fresh.example".into(), 443),
        )
        .await
        .expect("the fresh lookup returns")
        .unwrap();
        assert_eq!(fresh, vec![SocketAddr::from(([192, 0, 2, 1], 443))]);
        assert_eq!(
            *started.lock().unwrap(),
            vec!["held.example".to_owned(), "fresh.example".to_owned()],
            "the expired lookup never started"
        );
        assert_eq!(slots.available_permits(), 1);
    }

    /// A lookup runtime with one blocking thread, which a test holds to keep
    /// a submitted lookup from starting.
    fn one_thread_lookup_runtime() -> Option<&'static tokio::runtime::Runtime> {
        static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        runtime_in(&RUNTIME, || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .max_blocking_threads(1)
                .enable_all()
                .build()
        })
    }

    /// A lookup already handed to the blocking pool asks the resolver only
    /// if its caller still waits and its bound has not passed, as when a slot
    /// comes free in the very poll its caller gives up in: with the lookup
    /// runtime's only thread held, one lookup, whose bound is far off, is
    /// submitted and its caller drops it, and another is submitted and its
    /// bound passes before it starts. Once the thread is let go, neither asks
    /// the resolver, both free their slots, and the second's caller fails.
    #[tokio::test]
    async fn a_lookup_whose_caller_gave_up_before_it_started_never_runs() {
        const BOUND: Duration = Duration::from_millis(300);
        let runtime = one_thread_lookup_runtime().unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (running, is_running) = tokio::sync::oneshot::channel();
        runtime.spawn_blocking(move || {
            let _ = running.send(());
            let _ = held.recv();
        });
        is_running.await.unwrap();
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lookup: BlockingLookup = Arc::new({
            let runs = runs.clone();
            move |_: &str, port| {
                runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(vec![SocketAddr::from(([192, 0, 2, 1], port))])
            }
        });
        let slots = Arc::new(tokio::sync::Semaphore::new(2));
        let resolver = |bound| {
            admitted_blocking_resolver(
                lookup.clone(),
                Arc::default(),
                vec![slots.clone()],
                one_thread_lookup_runtime,
                bound,
            )
        };
        let mut dropped = resolver(Duration::from_secs(60))("dropped.example".into(), 443);
        assert!(futures::poll!(&mut dropped).is_pending());
        drop(dropped);
        let mut expired = resolver(BOUND)("expired.example".into(), 443);
        let asked = std::time::Instant::now();
        assert!(futures::poll!(&mut expired).is_pending());
        assert_eq!(slots.available_permits(), 0, "both lookups were submitted");
        tokio::time::timeout(Duration::from_secs(30), async {
            while asked.elapsed() <= BOUND {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the bound passes");
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            while slots.available_permits() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both submitted lookups end and free their slots");
        assert_eq!(
            runs.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "neither lookup asked the resolver"
        );
        assert_eq!(
            expired.await.unwrap_err().to_string(),
            dns_lookup_failed().to_string()
        );
    }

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
            resolver: transport.inner.clients.resolver.clone(),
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

    /// Transfers to one origin whose lookup never answers each fail at the
    /// transport's startup bound, counting their wait for the lookup ahead of
    /// them on the origin's lock, never at a multiple of it, and none looks
    /// the host up once it has failed.
    #[tokio::test(start_paused = true)]
    async fn transfers_queued_on_a_stalled_origin_each_fail_at_the_bound() {
        const BOUND: Duration = Duration::from_secs(10);
        let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = lookups.clone();
        let stalled: DnsResolver = Arc::new(move |_, _| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending())
        });
        let transport = BlossomHttpTransport {
            kind: MediaHttpKind::Upload,
            ..BlossomHttpTransport::for_test_with_resolver(
                false,
                Duration::from_secs(60),
                BOUND,
                stalled,
            )
        };
        let started = tokio::time::Instant::now();
        let transfers = (0..crate::runtime::account_worker::MEDIA_HTTP_IN_FLIGHT_LIMIT)
            .map(|_| {
                let transport = transport.clone();
                tokio::spawn(async move {
                    let client = transport
                        .client_for_url(&url("https://stalled.example/upload"))
                        .await;
                    (client.map(drop), started.elapsed())
                })
            })
            .collect::<Vec<_>>();
        for transfer in transfers {
            let (client, elapsed) = transfer.await.unwrap();
            assert_eq!(
                client.unwrap_err().to_string(),
                dns_lookup_failed().to_string()
            );
            // The paused clock rounds a timer up to its next millisecond.
            assert!(
                (BOUND..=BOUND + Duration::from_millis(1)).contains(&elapsed),
                "{elapsed:?}"
            );
        }
        let failed = lookups.load(std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(BOUND * 10).await;
        assert_eq!(
            lookups.load(std::sync::atomic::Ordering::SeqCst),
            failed,
            "no transfer looks the host up after it failed"
        );
    }

    /// Download origins never evict an upload server's lease: after an
    /// upload, as many download origins as the cache holds are looked up,
    /// and the upload's next client still comes from its lease.
    #[tokio::test]
    async fn download_origins_never_evict_an_uploads_lease() {
        let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let downloads = transport(counting_resolver("1.1.1.1", lookups.clone()));
        let uploads = BlossomHttpTransport {
            kind: MediaHttpKind::Upload,
            ..downloads.clone()
        };
        let own = url("https://own.example/upload");
        uploads.client_for_url(&own).await.unwrap();
        for index in 0..BLOSSOM_ORIGIN_CACHE_LIMIT {
            let blob = url(&format!("https://host{index}.example/{}", "ab".repeat(32)));
            downloads.client_for_url(&blob).await.unwrap();
        }
        let looked_up = lookups.load(std::sync::atomic::Ordering::SeqCst);
        uploads.client_for_url(&own).await.unwrap();
        assert_eq!(
            lookups.load(std::sync::atomic::Ordering::SeqCst),
            looked_up,
            "the upload server's lease still holds"
        );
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
            media_http_client_for_profile(&picture, &alice.inner.clients)
                .await
                .unwrap();
        }
        assert_eq!(alice.pools_built(), 1);
        assert_eq!(bob.pools_built(), 0);
        media_http_client_for_profile(&picture, &bob.inner.clients)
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

    #[tokio::test]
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
}

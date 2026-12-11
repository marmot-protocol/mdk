//! The directory's settings. The host chooses them through its deployment and
//! app configuration.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use cgka_traits::TransportEndpoint;

/// Builds an HTTP client that honours the host's network proxy.
pub type HttpClientBuilder =
    fn(reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder, &'static str>;

/// The directory's settings, as the app configured them.
#[derive(Clone, Debug)]
pub struct DirectoryConfig {
    /// Relays the host chose for directory reads. Empty means
    /// [`Self::default_relays`].
    pub directory_relays: Vec<TransportEndpoint>,
    /// The app's default relays.
    pub default_relays: Vec<TransportEndpoint>,
    /// The deployment's public discovery indexers. Member resolution also
    /// reads a member's relay lists there when the directory relays leave it
    /// without an inbox route.
    pub discovery_indexers: Vec<TransportEndpoint>,
    /// How far past now an event's `created_at` may be and still count.
    pub max_future_skew: Duration,
    /// The Open Ranking discovery tier for search, when the deployment has one.
    pub open_ranking: Option<OpenRankingProvider>,
    /// Accounts search starts from when the searcher's own web of trust is
    /// empty.
    pub fallback_seeds: Vec<String>,
    /// How Open Ranking builds its HTTP client.
    pub http_builder: HttpClientBuilder,
    /// Replaces the wall clock for freshness checks. Tests set it; the app
    /// passes `None`.
    pub test_clock: Option<Arc<AtomicU64>>,
}

/// An Open Ranking pubkey-search endpoint and the relays that hydrate its
/// results into signed kind-0 profiles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenRankingProvider {
    pub search_endpoint: String,
    pub profile_relays: Vec<String>,
}

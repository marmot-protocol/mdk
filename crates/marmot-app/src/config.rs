use std::time::Duration;

use marmot_session::{MaintenanceTiming, ReInitAutoUpgradeTiers};

use crate::deployment::{MarmotDeployment, OpenRankingProvider};
use marmot_observability::{
    DEFAULT_EXPORT_INTERVAL, RelayTelemetryExportConfig, RelayTelemetryRuntimeConfig, trim_optional,
};
use serde::{Deserialize, Serialize};

const DEFAULT_DIRECTORY_MAX_FUTURE_SKEW: Duration = Duration::from_secs(5 * 60);
const COMPILED_RELAY_TELEMETRY_OTLP_ENDPOINT: Option<&str> =
    option_env!("MARMOT_RELAY_TELEMETRY_OTLP_ENDPOINT");

/// Policy for advancing the account's durable transport cursor
/// (`last_transport_timestamp`) from ingested deliveries.
///
/// A runtime-construction policy, not a per-call switch: it is fixed on
/// [`MarmotAppConfig`] and applies to every account client the resulting
/// `MarmotApp`/`MarmotAppRuntime` opens for that construction's lifetime.
///
/// * [`Advance`](Self::Advance) — the default, normal posture: every ingested
///   kind-445 advances the in-memory cursor (clamp-then-monotonic-max, see
///   `client/sync.rs`). A completed transport drain promotes that candidate to
///   the durable floor; isolated live-delivery projection saves retain the last
///   drain checkpoint so a later bounded-queue overflow cannot strand an older
///   delivery below an already-persisted newest-first cursor.
/// * [`Frozen`](Self::Frozen) — the wake-collection posture (iOS NSE,
///   notification reply/mark-read actions: full runtimes with a sub-second
///   drain budget on cold sockets). A `Frozen` pass still ingests, decrypts,
///   and projects everything; it only cannot move the durable floor. The
///   in-memory cursor never advances, so every `save_state` writes back the
///   loaded value, and the save-time clamp-then-max merge in
///   `storage_sqlite::save_account_projection_state` guarantees that write can
///   never lower a cursor a concurrent `Advance` runtime has moved. The cursor
///   is still *loaded* and still derives the subscription `since` floor —
///   `Frozen` means "never advance", not "no cursor". Worst case is bounded
///   redelivery on the next `Advance` catch-up, absorbed by seen-id dedup.
///
/// `Frozen` severs the cursor ratchet at the wake-collection trigger:
/// a wake pass that drains for a fraction of a second on cold sockets must
/// not persist a floor above events it never had time to receive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CursorPersistence {
    /// Ingested deliveries advance the durable cursor (default).
    #[default]
    Advance,
    /// The durable cursor never advances; the pass still ingests and projects.
    Frozen,
}

/// Chooses who supplies automatic attachment demand. Fixed before workers start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AttachmentAcquisitionMode {
    #[default]
    NativeAutomatic,
    /// Host demand and runtime-only permission are both required. Starts denied.
    HostManaged,
}

/// Automatic attachment policy. Downloaded bodies are retained in the
/// account's encrypted media store with no byte quota: free disk above
/// `minimum_free_disk_bytes` is the only gate (mdk#2314).
/// Sent bodies are kept there too, under the same free-disk gate.
/// `retained_bytes_per_account` only bounds the promotion of legacy database
/// copies of sent attachments staged by earlier releases. No automatic
/// eviction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentAcquisitionPolicy {
    pub retained_bytes_per_account: u64,
    pub minimum_free_disk_bytes: u64,
    pub maximum_transfer_bytes: u64,
}
impl Default for AttachmentAcquisitionPolicy {
    fn default() -> Self {
        Self {
            retained_bytes_per_account: 2 * 1024 * 1024 * 1024,
            minimum_free_disk_bytes: 256 * 1024 * 1024,
            maximum_transfer_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarmotAppConfig {
    /// Destination for private moderation reports to the deployment's moderation team.
    /// `None` leaves reporting unconfigured. An invalid value is rejected whole at first use
    /// and also leaves reporting unconfigured; see `MarmotApp::set_moderation_report_config`.
    pub moderation_report_config: Option<crate::ModerationReportConfig>,
    /// Optional public client label for newly prepared KeyPackage events, published
    /// trimmed as the only value of one `client` tag. None, or a label that is blank
    /// or longer than 64 bytes once trimmed, leaves publications untagged; signed
    /// retries retain their original tags.
    pub key_package_client_name: Option<String>,
    /// Optional short name of the platform this device runs on, such as
    /// `iOS`, which it writes with `key_package_client_name` into its own
    /// entry in its device group's roster (mdk#2628 3.6). None, or a name
    /// blank or longer than 64 bytes once trimmed, writes none.
    pub device_platform: Option<String>,
    /// Automatic acquisition defaults on with bounded resource limits.
    /// None disables automatic acquisition; frozen runtimes always disable it.
    /// Per-account native policy overrides are durable.
    pub attachment_acquisition: Option<AttachmentAcquisitionPolicy>,
    /// Demand and permission ownership, fixed before runtime workers start.
    pub attachment_acquisition_mode: AttachmentAcquisitionMode,
    pub acquire_public_avatars: bool,
    /// Disable exporters for short-lived command processes. Frozen cursors always disable them.
    pub usage_diagnostics_silent: bool,
    pub directory_max_future_skew: Duration,
    /// Host-configured WebSocket relays used for Nostr directory reads such as
    /// relay-list and KeyPackage discovery.
    ///
    /// These are deliberately separate from the app's operational relay URLs,
    /// allowing a host to use different relay sets for discovery and message
    /// delivery. Empty preserves the historical behavior of falling back to
    /// the operational relay set.
    pub directory_relay_urls: Vec<String>,
    /// The services this deployment's users rely on: recovery relays,
    /// discovery indexers, media and image servers, Open Ranking, the
    /// KeyPackage client preference, the moderation label namespace and the
    /// keychain service. The default is [`MarmotDeployment::neutral`]; White
    /// Noise hosts use [`MarmotAppConfig::white_noise`].
    pub deployment: MarmotDeployment,
    pub service_endpoints: MarmotServiceEndpoints,
    /// Durable transport-cursor persistence policy. Defaults to
    /// [`CursorPersistence::Advance`]; wake-collection runtimes (NSE,
    /// notification actions) opt in to [`CursorPersistence::Frozen`] at
    /// construction. See the enum docs for the full semantics.
    pub cursor_persistence: CursorPersistence,
    /// Dev/test gate for loopback-HTTP blob endpoints. A loopback-HTTP endpoint
    /// (e.g. `http://127.0.0.1:PORT`) is VALID component state for everyone, but
    /// local destination policy forbids contacting it unless explicitly
    /// configured for dev/test. Defaults to `false` so production builds treat
    /// such endpoints as unusable rather than issuing requests to the local
    /// host. This does not affect V2 component validity; frozen V1 reference
    /// validation retains its own legacy unsafe-host rule.
    pub allow_loopback_blob_endpoints: bool,
    /// Dev/test gate for loopback relay endpoints (e.g. `ws://127.0.0.1:PORT`,
    /// an in-process `MockRelay`). A loopback relay URL is VALID
    /// routing/relay-list state, but production MUST NOT open a socket to one;
    /// the relay-safety chokepoint rejects non-public relay hosts before they
    /// reach the pool. Public relays always require `wss://`; this gate admits
    /// `ws://` only for loopback — private/link-local/CGNAT and public plaintext
    /// relay hosts stay rejected even when it is set. Defaults to `false`; test
    /// harnesses set `true`. Mirrors `allow_loopback_blob_endpoints`; does not
    /// affect routing-component validity (decode still accepts `ws://`).
    pub allow_loopback_relay_endpoints: bool,
    /// When set, reject every non-loopback relay endpoint across transport
    /// activation, group sync, discovery, publish, and NIP-11 lookups.
    pub loopback_only_relay_endpoints: bool,
    /// Dev/test override for the convergence settlement quiescence window, in
    /// milliseconds. `None` (the default) uses the protocol-pinned value
    /// (`settlement_quiescence_ms = 1000`). Honored only when the explicit
    /// `test-policy-overrides` feature is enabled; normal debug and release
    /// builds ignore it so hosts cannot fork the pinned v1 baseline (mdk#970).
    pub dev_settlement_quiescence_ms: Option<u64>,
    /// Dev/test-only delay added after the engine-reported convergence cutoff
    /// before the account worker runs scheduled convergence. `None` (the
    /// default) adds no delay. Honored only with `test-policy-overrides`; this
    /// lets integration tests hold the precise post-cutoff/pre-scheduler state
    /// without changing protocol timing in normal builds.
    pub dev_scheduled_convergence_delay_ms: Option<u64>,
    /// Dev/test override for own-leaf maintenance scheduling: the quiet window,
    /// post-join and manual contention jitter, end-of-stored-events timeout,
    /// and post-EOSE grace. `None` (the default) keeps the production windows.
    /// Honored only with `test-policy-overrides`; normal debug and release
    /// builds ignore it so hosts cannot shorten the anti-contention delays.
    pub dev_maintenance_timing: Option<MaintenanceTiming>,
    /// Dev/test-only delay applied before each startup hydration-pipeline
    /// batch (mdk#1161). `None` (the default) adds no delay. Honored only
    /// with `test-policy-overrides`; this lets integration tests hold groups
    /// in the seeded not-yet-hydrated state while asserting the persisted
    /// chat projection and per-group read behavior, without changing startup
    /// timing in normal builds. Commands are still served during the delay.
    pub dev_startup_hydration_batch_delay_ms: Option<u64>,
    /// Dev/test-only override that fails the app projection transaction after
    /// a founding group is already canonical. Honored only with
    /// `test-policy-overrides`; restart tests use it to exercise the sole
    /// remaining post-canonical write boundary.
    pub dev_fail_create_local_projection: bool,
    /// Whether this device advertises the device roster
    /// (`marmot.account.device-roster.v1`), so it can create and join its
    /// account's device group (mdk#2628 item 3.1) and link other devices of
    /// the account. On by default; a host turns it off here.
    pub device_groups: bool,
    /// Dev/test-only override that fails invite local projection refresh.
    /// Honored only with `test-policy-overrides`; this proves a canonical
    /// invite still returns success and attempts Welcome fanout.
    pub dev_fail_invite_local_refresh: bool,
    /// Dev/test-only override for how long a group wedged at one stalled epoch
    /// must wait between paced re-arms
    /// ([`crate::client::history_recovery::epoch_stall::EPOCH_STALL_WEDGE_REARM_INTERVAL_MS`]).
    /// Honored only with `test-policy-overrides`; the production interval is an
    /// hour, so this is the only way a test can reach the second and third
    /// re-arm of a frozen device without sleeping through them.
    pub dev_epoch_stall_wedge_rearm_interval_ms: Option<u64>,
    /// Dev/test-only fault injected before the next delivery after this many
    /// completed catch-up deliveries. Honored only with
    /// `test-policy-overrides`; this exercises truthful partial-progress
    /// reporting when delivery N+1 fails before ingest.
    pub dev_fail_sync_before_delivery: Option<u64>,
    /// Dev/test-only fault injected before checkpointing an accumulated sync
    /// prefix after more than this many deliveries completed. Honored only with
    /// `test-policy-overrides`; this verifies that an uncommitted batch is
    /// excluded from the completed prefix and replayed from the engine outbox.
    pub dev_fail_sync_before_boundary_save: Option<u64>,
    /// Dev/test-only fault injected after staging an application-event
    /// acknowledgement during inbound delivery projection. Honored only with
    /// `test-policy-overrides`; this exercises retention of the already-applied
    /// event summary when a later step in the same delivery fails.
    pub dev_fail_ingest_after_application_event_ack: bool,
    /// Dev/test-only fault injected at the no-inbound engine-event drain
    /// (`drain_pending_session_events`). Honored only with
    /// `test-policy-overrides`. The production failures of that step —
    /// a resumed outbound fanout whose publish never lands, a storage read
    /// behind its projection loop — all originate below the app boundary and
    /// have no external driver, so this stands in for them when a caller's
    /// handling of that error is what is under test.
    pub dev_fail_pending_session_event_drain: bool,
    /// Dev/test-only one-shot fault injected after published
    /// application-message source retention is finalized but before its
    /// durable fanout is acknowledged.
    /// Honored only with `test-policy-overrides`; this exercises the recovery
    /// boundary where projection is committed but fanout cleanup must retry.
    pub dev_fail_published_app_message_acknowledgement: bool,
    /// Accounts to search outward from when the searcher's own web of trust is
    /// empty, as pubkey hex.
    ///
    /// A brand-new account follows nobody and shares no group, so a
    /// personalized search over it can only ever answer "nothing". Seeding a
    /// well-connected account gives the traversal somewhere to start. Those
    /// people are not close to the searcher in any measurable sense, so their
    /// matches are reported at `OFF_GRAPH_SEARCH_RADIUS` rather than presented
    /// as follows -- see that constant for why the distinction is load-bearing.
    ///
    /// Empty by default: whose network to fall back to is a deployment
    /// decision, not protocol behaviour, and it is only consulted when the
    /// searcher has no graph of their own.
    pub directory_search_fallback_seeds: Vec<String>,
    /// MLS ciphersuite ids configured for KeyPackage publication and leaf
    /// capability advertisement (`0x0001` primary plus any derived secondary
    /// suites). Defaults to every suite this build operates: `0x0001` and the
    /// post-quantum `0x0020` (#3973). `[0x0001]` keeps a device classical-only;
    /// empty means the same.
    pub supported_ciphersuites: Vec<u16>,
    /// Which groups this device upgrades with an automatic `ReInit` to the
    /// strongest suite in `supported_ciphersuites`, in the groups it
    /// administers (mdk#3976). Those suites are the post-quantum rollout gate
    /// (#3973): a device configured only for `0x0001` upgrades nothing, and
    /// advertises no `0x8010`, whatever this says. Both tiers are on by
    /// default: a multi-member group's Phase 2 Welcome carries the ratchet
    /// tree by reference through Blossom when inline would pass 64 KiB or a
    /// relay's limit, as a founding create's does (mdk#4191), and an
    /// automatic upgrade commits Phase 1 only once its Phase 2 can reach
    /// every member that way or inline (mdk#4199).
    pub reinit_auto_upgrade_tiers: ReInitAutoUpgradeTiers,
    /// Policy governing legacy `kind 444` Welcome rumors on receive.
    /// Defaults to [`cgka_traits::peeler::WelcomeReceivePolicy::Transitional`]
    /// (accept both `kind 442` and `kind 444`).
    pub welcome_receive_policy: cgka_traits::peeler::WelcomeReceivePolicy,
    /// Post-quantum / v2 push policy: fail closed against `marmot-push-v1`
    /// fallback and reject inbound `marmot-push-v1` gossip in all groups.
    /// Groups requiring `0x8011` or using a PQ ciphersuite already enforce
    /// this policy unconditionally.
    pub require_push_v2_only: bool,
    /// Test-only override for the account worker's 6-hour periodic relay
    /// reachability check interval.
    #[cfg(test)]
    pub(crate) periodic_relay_check_interval: Option<std::time::Duration>,
    /// Test-only override for the account worker's proactive NIP-11 capability
    /// refresh interval (production ties this to `DOCUMENT_FRESH_FOR`).
    #[cfg(test)]
    pub(crate) caps_refresh_interval: Option<std::time::Duration>,
}

/// Compiled or app-level default collector URLs for product analytics and
/// production telemetry export. Deployment services such as media servers
/// and Open Ranking live on [`MarmotDeployment`]. Audit delivery has no
/// default destination; hosts configure it at runtime.
///
/// Defaults are intentionally separate from bearer tokens. Host apps supply
/// credentials at runtime, while the MDK/Marmot build owns stable
/// first-party URLs. `MarmotAppConfig::default()` reads these from
/// `MARMOT_PRODUCT_ANALYTICS_EVENTS_ENDPOINT` and
/// `MARMOT_RELAY_TELEMETRY_OTLP_ENDPOINT` at compile time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MarmotServiceEndpoints {
    pub product_analytics_events_endpoint: Option<String>,
    pub relay_telemetry_otlp_endpoint: Option<String>,
}

impl Default for MarmotAppConfig {
    fn default() -> Self {
        Self {
            key_package_client_name: None,
            device_platform: None,
            attachment_acquisition: Some(AttachmentAcquisitionPolicy::default()),
            attachment_acquisition_mode: AttachmentAcquisitionMode::default(),
            acquire_public_avatars: true,
            moderation_report_config: None,
            usage_diagnostics_silent: false,
            directory_max_future_skew: DEFAULT_DIRECTORY_MAX_FUTURE_SKEW,
            directory_relay_urls: Vec::new(),
            deployment: MarmotDeployment::neutral(),
            service_endpoints: MarmotServiceEndpoints::compiled(),
            cursor_persistence: CursorPersistence::Advance,
            allow_loopback_blob_endpoints: false,
            allow_loopback_relay_endpoints: false,
            loopback_only_relay_endpoints: false,
            dev_settlement_quiescence_ms: None,
            dev_scheduled_convergence_delay_ms: None,
            dev_maintenance_timing: None,
            dev_startup_hydration_batch_delay_ms: None,
            dev_fail_create_local_projection: false,
            device_groups: true,
            dev_fail_invite_local_refresh: false,
            dev_epoch_stall_wedge_rearm_interval_ms: None,
            dev_fail_sync_before_delivery: None,
            dev_fail_sync_before_boundary_save: None,
            dev_fail_ingest_after_application_event_ack: false,
            dev_fail_pending_session_event_drain: false,
            dev_fail_published_app_message_acknowledgement: false,
            directory_search_fallback_seeds: Vec::new(),
            supported_ciphersuites: operated_ciphersuites(),
            reinit_auto_upgrade_tiers: ReInitAutoUpgradeTiers::all(),
            welcome_receive_policy: cgka_traits::peeler::WelcomeReceivePolicy::Transitional,
            require_push_v2_only: false,
            #[cfg(test)]
            periodic_relay_check_interval: None,
            #[cfg(test)]
            caps_refresh_interval: None,
        }
    }
}

/// Every ciphersuite this build operates, `0x0001` first: the default
/// [`MarmotAppConfig::supported_ciphersuites`].
fn operated_ciphersuites() -> Vec<u16> {
    std::iter::once(cgka_traits::DEFAULT_CIPHERSUITE_ID)
        .chain(
            marmot_session::known_secondary_ciphersuite_ids()
                .filter(|&id| marmot_session::is_post_quantum_ciphersuite_id(id)),
        )
        .collect()
}

impl MarmotAppConfig {
    /// The default configuration with White Noise's deployment
    /// ([`MarmotDeployment::white_noise`]). [`Default`] is neutral: it
    /// configures no deployment service.
    pub fn white_noise() -> Self {
        Self {
            deployment: MarmotDeployment::white_noise(),
            ..Self::default()
        }
    }

    /// Select native or host-managed demand before constructing a runtime.
    pub fn with_attachment_acquisition_mode(mut self, mode: AttachmentAcquisitionMode) -> Self {
        self.attachment_acquisition_mode = mode;
        self
    }

    pub fn with_public_avatar_acquisition(mut self, enabled: bool) -> Self {
        self.acquire_public_avatars = enabled;
        self
    }

    pub fn with_key_package_client_name(mut self, name: Option<String>) -> Self {
        self.key_package_client_name = name;
        self
    }

    /// Configure supported MLS ciphersuite ids (16-bit IANA values).
    pub fn with_supported_ciphersuites(mut self, suites: impl IntoIterator<Item = u16>) -> Self {
        self.supported_ciphersuites = suites.into_iter().collect();
        self
    }

    /// Choose which groups this device upgrades with an automatic `ReInit`;
    /// see [`Self::reinit_auto_upgrade_tiers`].
    pub fn with_reinit_auto_upgrade_tiers(mut self, tiers: ReInitAutoUpgradeTiers) -> Self {
        self.reinit_auto_upgrade_tiers = tiers;
        self
    }

    /// Configure the policy for receiving legacy classical `kind 444` Welcomes.
    pub fn with_welcome_receive_policy(
        mut self,
        policy: cgka_traits::peeler::WelcomeReceivePolicy,
    ) -> Self {
        self.welcome_receive_policy = policy;
        self
    }

    pub fn with_device_platform(mut self, platform: Option<String>) -> Self {
        self.device_platform = platform;
        self
    }

    pub fn with_directory_max_future_skew(mut self, skew: Duration) -> Self {
        self.directory_max_future_skew = skew;
        self
    }

    /// Configure relays used only for Nostr directory and KeyPackage reads.
    pub fn with_directory_relay_urls(mut self, relay_urls: Vec<String>) -> Self {
        self.directory_relay_urls = relay_urls;
        self
    }

    /// Use `deployment` for every deployment service; see [`MarmotDeployment`].
    pub fn with_deployment(mut self, deployment: MarmotDeployment) -> Self {
        self.deployment = deployment.normalize();
        self
    }

    pub fn with_recovery_operated_relays(mut self, relay_urls: Vec<String>) -> Self {
        self.deployment.recovery_operated_relays = relay_urls;
        self.deployment = self.deployment.normalize();
        self
    }

    pub fn with_service_endpoints(mut self, endpoints: MarmotServiceEndpoints) -> Self {
        self.service_endpoints = endpoints.normalize();
        self
    }

    /// Set the durable transport-cursor persistence policy. Defaults to
    /// [`CursorPersistence::Advance`]; wake-collection runtimes (NSE,
    /// notification actions) construct with [`CursorPersistence::Frozen`] so a
    /// sub-second drain can never ratchet the durable `since` floor past
    /// events it did not receive.
    pub fn with_cursor_persistence(mut self, policy: CursorPersistence) -> Self {
        self.cursor_persistence = policy;
        self
    }

    /// Enable acting on loopback-HTTP blob endpoints for dev/test. Off by
    /// default; production builds must leave this unset.
    pub fn with_allow_loopback_blob_endpoints(mut self, allow: bool) -> Self {
        self.allow_loopback_blob_endpoints = allow;
        self
    }

    /// Enable opening relay connections to loopback endpoints for dev/test
    /// (e.g. an in-process `MockRelay`). Admits loopback only; private/
    /// link-local/CGNAT hosts stay rejected. Off by default; production builds
    /// must leave this unset.
    pub fn with_allow_loopback_relay_endpoints(mut self, allow: bool) -> Self {
        self.allow_loopback_relay_endpoints = allow;
        self
    }

    /// Reject every non-loopback relay endpoint across transport activation,
    /// directory discovery, group sync, publish, and NIP-11 lookups. Used by
    /// dev/debug and test modes so only local loopback (or no) relays can be
    /// contacted.
    pub fn with_loopback_only_relay_endpoints(mut self, loopback_only: bool) -> Self {
        self.loopback_only_relay_endpoints = loopback_only;
        self
    }

    pub(crate) fn relay_safety_policy(&self) -> transport_nostr::RelaySafetyPolicy {
        transport_nostr::RelaySafetyPolicy::with_allow_loopback(self.allow_loopback_relay_endpoints)
            .with_loopback_only(self.loopback_only_relay_endpoints)
    }

    /// Configure the private moderation-report destination (per build flavor).
    pub fn with_moderation_report_config(
        mut self,
        config: Option<crate::ModerationReportConfig>,
    ) -> Self {
        self.moderation_report_config = config;
        self
    }

    /// Set the accounts to fall back to when a searcher's own graph is empty.
    /// See [`Self::directory_search_fallback_seeds`].
    pub fn with_directory_search_fallback_seeds(mut self, seeds: Vec<String>) -> Self {
        self.directory_search_fallback_seeds = seeds;
        self
    }

    /// Configure or disable the optional Open Ranking discovery tier.
    ///
    /// Passing `None` or an empty relay list disables the tier. This is a
    /// construction-time privacy/availability choice; personal graph search
    /// remains available either way.
    pub fn with_open_ranking_provider(
        mut self,
        search_endpoint: Option<String>,
        profile_relays: Vec<String>,
    ) -> Self {
        self.deployment.open_ranking = search_endpoint.map(|search_endpoint| OpenRankingProvider {
            search_endpoint,
            profile_relays,
        });
        self.deployment = self.deployment.normalize();
        self
    }

    /// Dev/test override for the convergence settlement quiescence window (ms).
    /// Off by default (the protocol-pinned `1000` ms is used). Normal builds
    /// ignore this field; explicit test harnesses set `0` for instant settlement.
    pub fn with_dev_settlement_quiescence_ms(mut self, ms: u64) -> Self {
        self.dev_settlement_quiescence_ms = Some(ms);
        self
    }

    /// Add a test-only delay between the engine cutoff and the account
    /// worker's scheduled convergence pass. Normal builds ignore this field.
    pub fn with_dev_scheduled_convergence_delay_ms(mut self, ms: u64) -> Self {
        self.dev_scheduled_convergence_delay_ms = Some(ms);
        self
    }

    /// Test-only override for own-leaf maintenance scheduling windows, for
    /// harnesses that drive maintenance sweeps explicitly. Normal builds
    /// ignore this field and keep the production quiet window and jitter.
    pub fn with_dev_maintenance_timing(mut self, timing: MaintenanceTiming) -> Self {
        self.dev_maintenance_timing = Some(timing);
        self
    }

    /// Add a test-only delay before each startup hydration-pipeline batch
    /// (mdk#1161). Normal builds ignore this field.
    pub fn with_dev_startup_hydration_batch_delay_ms(mut self, ms: u64) -> Self {
        self.dev_startup_hydration_batch_delay_ms = Some(ms);
        self
    }

    pub fn with_dev_fail_create_local_projection(mut self, enabled: bool) -> Self {
        self.dev_fail_create_local_projection = enabled;
        self
    }

    /// Turn multi-device (device roster, device linking, device groups, and
    /// automatic account-devices activation in the groups this account
    /// administers) on or off for this device. On by default.
    pub fn with_device_groups(mut self, enabled: bool) -> Self {
        self.device_groups = enabled;
        self
    }

    /// Fail invite local projection refresh in test-policy builds.
    /// Normal builds ignore this field.
    pub fn with_dev_fail_invite_local_refresh(mut self, enabled: bool) -> Self {
        self.dev_fail_invite_local_refresh = enabled;
        self
    }

    /// Pace a wedged group's same-epoch backfill re-arms `ms` apart in
    /// test-policy builds. Normal builds ignore this field.
    pub fn with_dev_epoch_stall_wedge_rearm_interval_ms(mut self, ms: u64) -> Self {
        self.dev_epoch_stall_wedge_rearm_interval_ms = Some(ms);
        self
    }

    /// Fail before the next catch-up delivery after `deliveries` completed in
    /// test-policy builds. Normal builds ignore this field.
    pub fn with_dev_fail_sync_before_delivery(mut self, deliveries: u64) -> Self {
        self.dev_fail_sync_before_delivery = Some(deliveries);
        self
    }

    /// Fail before checkpointing a sync prefix after more than
    /// `completed_deliveries` were accumulated in test-policy builds. Normal
    /// builds ignore this field.
    pub fn with_dev_fail_sync_before_boundary_save(mut self, completed_deliveries: u64) -> Self {
        self.dev_fail_sync_before_boundary_save = Some(completed_deliveries);
        self
    }

    /// Fail after staging an inbound application-event acknowledgement in
    /// test-policy builds. Normal builds ignore this field.
    pub fn with_dev_fail_ingest_after_application_event_ack(mut self) -> Self {
        self.dev_fail_ingest_after_application_event_ack = true;
        self
    }

    /// Fail the no-inbound engine-event drain in test-policy builds. Normal
    /// builds ignore this field.
    pub fn with_dev_fail_pending_session_event_drain(mut self) -> Self {
        self.dev_fail_pending_session_event_drain = true;
        self
    }

    /// Fail the next published application-message acknowledgement in
    /// test-policy builds. Normal builds ignore this field.
    pub fn with_dev_fail_published_app_message_acknowledgement(mut self) -> Self {
        self.dev_fail_published_app_message_acknowledgement = true;
        self
    }

    /// Reject `marmot-push-v1` fallback and inbound `marmot-push-v1` gossip
    /// across every group opened under this configuration.
    pub fn with_require_push_v2_only(mut self, enabled: bool) -> Self {
        self.require_push_v2_only = enabled;
        self
    }
}

impl MarmotServiceEndpoints {
    pub fn compiled() -> Self {
        Self {
            product_analytics_events_endpoint: option_env!(
                "MARMOT_PRODUCT_ANALYTICS_EVENTS_ENDPOINT"
            )
            .map(str::to_owned),
            relay_telemetry_otlp_endpoint: COMPILED_RELAY_TELEMETRY_OTLP_ENDPOINT
                .map(str::to_owned),
        }
        .normalize()
    }

    pub fn normalize(mut self) -> Self {
        self.product_analytics_events_endpoint =
            trim_optional(self.product_analytics_events_endpoint);
        self.relay_telemetry_otlp_endpoint = trim_optional(self.relay_telemetry_otlp_endpoint);
        self
    }
}

const MIN_EXPORT_INTERVAL: Duration = Duration::from_secs(10);
const MAX_EXPORT_INTERVAL: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTelemetrySettings {
    pub export_enabled: bool,
    pub export_interval_seconds: u64,
}

impl Default for RelayTelemetrySettings {
    fn default() -> Self {
        Self {
            export_enabled: false,
            export_interval_seconds: DEFAULT_EXPORT_INTERVAL.as_secs(),
        }
    }
}

impl RelayTelemetrySettings {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let interval = Duration::from_secs(self.export_interval_seconds);
        if interval < MIN_EXPORT_INTERVAL || interval > MAX_EXPORT_INTERVAL {
            return Err(format!(
                "relay telemetry export interval must be between {} and {} seconds",
                MIN_EXPORT_INTERVAL.as_secs(),
                MAX_EXPORT_INTERVAL.as_secs()
            ));
        }
        Ok(())
    }

    pub fn export_config(&self) -> RelayTelemetryExportConfig {
        self.export_config_with_runtime(RelayTelemetryRuntimeConfig::default())
    }

    pub fn export_config_with_runtime(
        &self,
        runtime: RelayTelemetryRuntimeConfig,
    ) -> RelayTelemetryExportConfig {
        self.export_config_with_runtime_and_endpoints(runtime, &MarmotServiceEndpoints::default())
    }

    pub fn export_config_with_runtime_and_endpoints(
        &self,
        runtime: RelayTelemetryRuntimeConfig,
        endpoints: &MarmotServiceEndpoints,
    ) -> RelayTelemetryExportConfig {
        RelayTelemetryExportConfig {
            enabled: self.export_enabled,
            endpoint: trim_optional(endpoints.relay_telemetry_otlp_endpoint.clone()),
            interval: Duration::from_secs(self.export_interval_seconds),
            authorization_bearer_token: None,
            resource: None,
        }
        .with_runtime_config(runtime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use marmot_observability::RelayTelemetryResource;

    #[test]
    fn cursor_persistence_defaults_to_advance_and_is_opt_in() {
        // Only wake-collection runtimes (NSE, notification actions) may opt in
        // to the frozen posture; every other construction must keep advancing
        // the durable cursor or catch-up floors would stop tracking delivery.
        assert_eq!(
            MarmotAppConfig::default().cursor_persistence,
            CursorPersistence::Advance
        );
        assert_eq!(
            MarmotAppConfig::default()
                .with_cursor_persistence(CursorPersistence::Frozen)
                .cursor_persistence,
            CursorPersistence::Frozen
        );
    }

    #[test]
    fn allow_loopback_blob_endpoints_defaults_off_and_is_opt_in() {
        // Production builds must not act on loopback-HTTP blob endpoints unless a
        // host app explicitly opts in for dev/test.
        assert!(!MarmotAppConfig::default().allow_loopback_blob_endpoints);
        assert!(
            MarmotAppConfig::default()
                .with_allow_loopback_blob_endpoints(true)
                .allow_loopback_blob_endpoints
        );
    }

    #[test]
    fn open_ranking_provider_is_configurable_and_can_be_disabled() {
        assert_eq!(MarmotAppConfig::default().deployment.open_ranking, None);
        let default = MarmotAppConfig::white_noise();
        assert_eq!(
            default.deployment.open_ranking,
            MarmotDeployment::white_noise().open_ranking
        );

        let custom = default.clone().with_open_ranking_provider(
            Some(" https://rank.example/search ".into()),
            vec![
                " wss://one.example ".into(),
                " ".into(),
                "wss://two.example".into(),
            ],
        );
        assert_eq!(
            custom.deployment.open_ranking,
            Some(OpenRankingProvider {
                search_endpoint: "https://rank.example/search".into(),
                profile_relays: vec!["wss://one.example".into(), "wss://two.example".into()],
            })
        );
        let disabled = custom.with_open_ranking_provider(None, vec!["wss://one.example".into()]);
        assert_eq!(disabled.deployment.open_ranking, None);
        let no_relays =
            default.with_open_ranking_provider(Some("https://rank.example".to_owned()), Vec::new());
        assert_eq!(no_relays.deployment.open_ranking, None);
    }

    #[test]
    fn telemetry_settings_default_to_opted_out_export_config() {
        let settings = RelayTelemetrySettings::default();

        assert!(!settings.export_enabled);
        assert_eq!(settings.export_interval_seconds, 60);
        assert_eq!(
            settings.export_config(),
            RelayTelemetryExportConfig::disabled()
        );
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn telemetry_settings_reject_out_of_range_intervals() {
        for seconds in [0, 9, 3_601] {
            let settings = RelayTelemetrySettings {
                export_interval_seconds: seconds,
                ..Default::default()
            };
            assert_eq!(
                settings.validate().unwrap_err(),
                "relay telemetry export interval must be between 10 and 3600 seconds",
                "interval: {seconds}"
            );
        }
        for seconds in [10, 3_600] {
            RelayTelemetrySettings {
                export_interval_seconds: seconds,
                ..Default::default()
            }
            .validate()
            .unwrap_or_else(|error| panic!("interval {seconds}: {error}"));
        }
    }

    #[test]
    fn runtime_config_builders_normalize_export_inputs() {
        let runtime = RelayTelemetryRuntimeConfig {
            otlp_endpoint: Some(" https://otlp.example.org/v1/metrics ".to_owned()),
            authorization_bearer_token: Some(" token ".to_owned()),
            resource: Some(RelayTelemetryResource {
                service_version: " 1.4.2 ".to_owned(),
                service_instance_id: " 8e1ca50b-05a2-4c31-a31c-1e69c75a9366 ".to_owned(),
                deployment_environment: " staging ".to_owned(),
                tenant: " mdk-ios ".to_owned(),
                os_type: " ios ".to_owned(),
                os_version: " 17.5 ".to_owned(),
                device_model_identifier: Some(" iPhone15,2 ".to_owned()),
            }),
        };

        let config = RelayTelemetrySettings {
            export_enabled: true,
            export_interval_seconds: 60,
        }
        .export_config_with_runtime(runtime.clone());

        assert_eq!(
            config.endpoint.as_deref(),
            Some("https://otlp.example.org/v1/metrics")
        );
        assert_eq!(config.authorization_bearer_token.as_deref(), Some("token"));
        let resource = config.resource.as_ref().unwrap();
        assert_eq!(resource.tenant, "mdk-ios");
        assert_eq!(resource.os_type, "ios");
        assert_eq!(
            resource.device_model_identifier.as_deref(),
            Some("iPhone15,2")
        );

        let config = RelayTelemetryExportConfig::enabled("https://fallback.example/v1/metrics")
            .with_runtime_config(runtime);
        assert_eq!(
            config.endpoint.as_deref(),
            Some("https://otlp.example.org/v1/metrics")
        );
        assert_eq!(config.authorization_bearer_token.as_deref(), Some("token"));
    }
}

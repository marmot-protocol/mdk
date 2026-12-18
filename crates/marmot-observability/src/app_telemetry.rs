//! Aggregate app-performance telemetry for the opt-in export path.
//!
//! This module intentionally mirrors the relay telemetry privacy model: samples
//! are cumulative counters and fixed-bucket millisecond histograms only. There
//! are no fields for account, group, message, relay, URL, pubkey, payload, or
//! key material.

/// Exact app/runtime duration totals carried only inside the collector/exporter boundary.
#[cfg(any(test, feature = "app-performance-telemetry", feature = "otlp-export"))]
pub(crate) type DurationSums = BTreeMap<&'static str, u64>;

pub(crate) mod runtime;
pub use runtime::{RuntimePerformanceOperation, RuntimePerformanceSnapshot};

#[cfg(any(test, feature = "app-performance-telemetry", feature = "otlp-export"))]
use std::collections::BTreeMap;
#[cfg(feature = "app-performance-telemetry")]
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
#[cfg(feature = "app-performance-telemetry")]
use std::time::Instant;

use serde::{Deserialize, Serialize};
use transport_nostr_adapter::DurationHistogramSnapshot;
#[cfg(feature = "app-performance-telemetry")]
use transport_nostr_adapter::HistogramBucket;

#[cfg(feature = "app-performance-telemetry")]
const APP_DURATION_BUCKET_BOUNDS_MS: [u64; 27] = [
    1, 2, 5, 10, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 1500, 2000, 3000, 5000, 7500,
    10000, 15000, 20000, 30000, 60000, 120000, 300000,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppPerformanceOperation {
    AppStart,
    DirectorySubscriptionSync,
    AccountReconcile,
    AccountOpen,
    AccountWorkerReadiness,
    AccountSessionOpen,
    AccountGroupHydration,
    AccountProfileLoad,
    AccountTransportActivation,
    AccountSubscriptionRegistration,
    AccountCatchUp,
    AccountSync,
    AccountSetupAdvisoryStep,
    AccountBootstrapRelayAndFollowPublish,
    AccountDefaultProfilePublish,
    AccountInitialKeyPackagePublish,
    /// Time during which the initial KeyPackage publication and initial sync
    /// overlap. The setup-priority path deliberately serializes them, so its
    /// successful sample is zero; a non-zero sample would mean a future path
    /// allowed both network phases to run concurrently.
    AccountInitialSyncOverlap,
    AccountSetupIdentityLocal,
    AccountSetupStorageLocal,
    AccountSetupProfileLocal,
    AccountSetupKeyPackageLocal,
    AccountSetupLocalReadyHandoff,
    AccountSetupNetworkReady,
    InboundDeliveryProjection,
    OutboundMessageSend,
    OutboundMessageQueueWait,
    OutboundMessageLocalProjection,
    OutboundMessageLocalAccept,
    OutboundMessagePublish,
    OutboundMessageResponse,
    HostOutboundMessageVisible,
    HostInboundMessageVisible,

    GroupCreateQueueWait,
    GroupCreateKeyPackageLookup,
    GroupMemberKeyPackagePrewarm,
    GroupCreateKeyPackageNetworkResolution,
    GroupCreateImagePreprocess,
    GroupCreateImageUpload,
    GroupCreateMlsPreparePersist,
    GroupCreatePendingWelcomeIndex,
    GroupCreateWelcomePublish,
    GroupCreateLocalProjectionSave,
    GroupCreateResponseHandoff,
    GroupCreateSubscriptionRefresh,
    GroupCreatePostMutationCatchUp,
    GroupCreateTotalCallerLatency,
    GroupInviteMembers,
    GroupInviteKeyPackageLookup,
    GroupInviteRoutingRefresh,
    GroupInvitePreSendSync,
    GroupInviteEnginePublish,
    GroupInviteLocalRefresh,
    GroupInviteNotificationTrigger,
    GroupInviteWelcomePublish,
    GroupInvitePostMutationCatchUp,
    GroupPromoteAdmin,
    GroupDetailsRead,
    GroupConversationSnapshotRead,
    ChatListRowRead,
    ExistingDirectConversationRead,
    GroupMlsStateRead,
    GroupRosterRead,
    GroupAcceptInvite,
    MediaUpload,
    MediaDownload,
    MediaDownloadQueueWait,
    MediaDownloadPreparation,
    MediaDownloadHostSetup,
    MediaDownloadResponseHeaders,
    MediaDownloadFirstByte,
    MediaDownloadBodyTransfer,
    MediaDownloadLocatorFailover,
    MediaDownloadCiphertextVerify,
    MediaDownloadDecrypt,
    MediaDownloadPlaintextVerify,
    HostSplashReady,
    HostForegroundLocalReady,
}

/// Host-app milestones accepted by [`AppPerformanceTelemetry::record_host_performance`].
///
/// This is deliberately a closed enum rather than a caller-supplied metric or
/// label name. Adding an operation therefore requires an MDK review and cannot
/// silently create unbounded Prometheus cardinality.
///
/// Record only boundaries the host can observe. Nested stages overlap and must
/// not be summed. Report the actual outcome, including early/error returns.
/// Shared and Linux-specific stages use the same runtime registry and bindings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostPerformanceOperation {
    SplashReady,
    ForegroundLocalReady,
    /// From the user send action until the first local bubble is rendered.
    OutboundMessageVisible,
    /// From the host receiving a message update until it is rendered.
    InboundMessageVisible,
    ConversationLocalVisible,
    ConversationComposerReady,
    /// From host startup entry to entering the vault gate; excludes unlock input and vault work.
    LinuxStartupBeforeVault,
    /// From post-unlock runtime setup to the first main-loop presentation return; excludes the vault gate.
    LinuxStartupAfterVault,
    /// Initialize the host window or root UI surface.
    WindowInit,
    /// Load and prepare the font resources needed by the host.
    FontsInit,
    /// Construct and start the MDK runtime from the host.
    RuntimeInit,
    /// Load account state into the host model.
    AccountLoad,
    /// Switch the active account and initialize its host state.
    AccountSwitch,
    /// Process input and update host state for one frame.
    FrameUpdate,
    /// Compute the layout for one frame.
    FrameLayout,
    /// Generate or submit draw work for one frame.
    FrameDraw,
    /// Execute the host presentation call, including any wait it performs.
    FramePresent,
    /// Process post-presentation frame work; excludes the presentation call and idle wait.
    LinuxFramePostPresent,
    /// From main-loop frame start through presentation return; includes update, layout, draw and present.
    LinuxFrameUntilPresent,
    /// Wait for an event or idle-refresh deadline after frame work; excludes waits inside presentation.
    LinuxFrameIdleWait,
    /// Read and prepare the active chat list in the host.
    ChatListLoad,
    /// Read and prepare the contact list in the host.
    ContactsLoad,
    /// Read and prepare the archived chat list in the host.
    ArchivedChatListLoad,
    /// Assemble the profile screen model, including auxiliary profile data.
    ProfileLoad,
    /// Read one locally cached profile and convert it to host data.
    ProfileRead,
    /// Open a timeline subscription and obtain its initial snapshot.
    TimelineOpen,
    /// Request and obtain one additional timeline page.
    TimelinePage,
    /// Wait from a prepared timeline update until the UI begins consuming it.
    TimelineHandoff,
    /// Apply a timeline snapshot or update to the host UI model.
    TimelineApply,
    /// Execute a host send task, including attachments; exclude queue wait.
    MessageSend,
    /// Execute a search that returns matching messages across conversations.
    MessageSearch,
    /// Execute a search that returns conversations containing matching messages.
    ConversationSearch,
    /// Wait from media task enqueue until processing begins.
    MediaQueueWait,
    /// Load and decode media for display; exclude queue wait and UI application.
    MediaPrepare,
    /// Obtain plaintext media bytes from cache or download and decryption.
    MediaLoad,
    /// Read usable plaintext media bytes from a successful cache lookup.
    MediaCacheRead,
    /// Decode plaintext media bytes into display-ready host resources.
    MediaDecode,
    /// Install prepared media in the UI, including GPU resource creation.
    MediaApply,
    /// Derive the vault encryption key with Argon2id; excludes vault file I/O.
    LinuxVaultDeriveKey,
    /// Open an existing vault through decrypted state installation; includes file I/O and any key derivation.
    LinuxVaultOpen,
    /// Create an unlocked vault through initial persistence; includes lock wait, key derivation and writing.
    LinuxVaultCreate,
    /// Serialize and encrypt vault state through atomic file replacement and any dev-cache update.
    LinuxVaultPersist,
    /// Serialize and persist host preferences.
    SettingsSave,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostPerformanceOutcome {
    Success,
    Failure,
    Cancelled,
    Timeout,
    Unavailable,
}

/// Fixed sync/catch-up boundary at which an attempt stopped.
///
/// These values are exported verbatim as the `failure_stage` attribute. Keep
/// this enum closed: accepting caller-provided strings would make metric
/// cardinality and privacy impossible to review.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncFailureStage {
    TransportActivation,
    GroupSubscriptionSync,
    RelayReceive,
    CgkaIngest,
    StatePersist,
    AccountWorker,
    Unknown,
}

impl SyncFailureStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TransportActivation => "transport_activation",
            Self::GroupSubscriptionSync => "group_subscription_sync",
            Self::RelayReceive => "relay_receive",
            Self::CgkaIngest => "cgka_ingest",
            Self::StatePersist => "state_persist",
            Self::AccountWorker => "account_worker",
            Self::Unknown => "unknown",
        }
    }
}

/// Fixed broad cause for a sync/catch-up failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncErrorClass {
    Timeout,
    TransportClosed,
    RelayDirectory,
    Protocol,
    Crypto,
    Storage,
    StorageBusy,
    StorageCorruption,
    StorageCapacity,
    Cancelled,
    Unknown,
}

impl SyncErrorClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::TransportClosed => "transport_closed",
            Self::RelayDirectory => "relay_directory",
            Self::Protocol => "protocol",
            Self::Crypto => "crypto",
            Self::Storage => "storage",
            Self::StorageBusy => "storage_busy",
            Self::StorageCorruption => "storage_corruption",
            Self::StorageCapacity => "storage_capacity",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }
}

/// Privacy-safe, bounded classification attached only to failed account sync
/// and catch-up counter samples.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SyncFailureClassification {
    pub failure_stage: SyncFailureStage,
    pub error_class: SyncErrorClass,
}

impl SyncFailureClassification {
    pub const UNKNOWN: Self = Self {
        failure_stage: SyncFailureStage::Unknown,
        error_class: SyncErrorClass::Unknown,
    };

    pub const fn new(failure_stage: SyncFailureStage, error_class: SyncErrorClass) -> Self {
        Self {
            failure_stage,
            error_class,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFailureCount {
    pub classification: SyncFailureClassification,
    pub count: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPerformanceOperationSnapshot {
    /// Operation attempts since process start.
    pub attempts: u64,
    /// Successful operations since process start.
    pub successes: u64,
    /// Failed operations since process start.
    pub failures: u64,
    /// Bounded failure breakdown. Empty for operations other than account sync
    /// and catch-up and for snapshots written by older MDK versions.
    #[serde(default)]
    pub failure_classifications: Vec<SyncFailureCount>,
    /// Operation duration histogram in local monotonic milliseconds.
    pub duration_ms: DurationHistogramSnapshot,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPerformanceSnapshot {
    #[serde(default)]
    pub runtime_operations: Vec<RuntimePerformanceSnapshot>,
    pub app_start: AppPerformanceOperationSnapshot,
    pub directory_subscription_sync: AppPerformanceOperationSnapshot,
    pub account_reconcile: AppPerformanceOperationSnapshot,
    pub account_open: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_worker_readiness: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_session_open: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_group_hydration: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_profile_load: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_transport_activation: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_subscription_registration: AppPerformanceOperationSnapshot,
    pub account_catch_up: AppPerformanceOperationSnapshot,
    pub account_sync: AppPerformanceOperationSnapshot,
    pub account_setup_advisory_step: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_bootstrap_relay_and_follow_publish: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_default_profile_publish: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_initial_key_package_publish: AppPerformanceOperationSnapshot,
    /// Overlap between initial KeyPackage publication and initial sync. A
    /// successful zero-duration sample is the intentional setup-priority
    /// sentinel: KeyPackage publication completed before sync began.
    #[serde(default)]
    pub account_initial_sync_overlap: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_setup_identity_local: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_setup_storage_local: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_setup_profile_local: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_setup_key_package_local: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_setup_local_ready_handoff: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub account_setup_network_ready: AppPerformanceOperationSnapshot,
    /// Interrupted-migration recovery probes executed since process start. Each
    /// probe is a raw-key SQLCipher open; the
    /// healthy steady state skips it via the cached v2-open verdict (mdk#1439).
    /// Process-wide aggregate: no account, path, or key information.
    #[serde(default)]
    pub sqlcipher_migration_probe_runs: u64,
    /// Existing-database opens that skipped the recovery probe via a cached
    /// v2-open verdict since process start. Each skip avoided one extra
    /// raw-key database open (mdk#1439).
    #[serde(default)]
    pub sqlcipher_migration_probe_skips: u64,
    #[serde(default)]
    pub inbound_delivery_projection: AppPerformanceOperationSnapshot,
    pub outbound_message_send: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub outbound_message_queue_wait: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub outbound_message_local_projection: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub outbound_message_local_accept: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub outbound_message_publish: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub outbound_message_response: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub host_outbound_message_visible: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub host_inbound_message_visible: AppPerformanceOperationSnapshot,

    #[serde(default)]
    pub group_create_queue_wait: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_key_package_lookup: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_member_key_package_prewarm: AppPerformanceOperationSnapshot,
    /// Retired counter retained for export/API compatibility; no new samples.
    #[serde(default)]
    pub group_create_key_package_cache_reuse: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_key_package_network_resolution: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_image_preprocess: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_image_upload: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_mls_prepare_persist: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_pending_welcome_index: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_welcome_publish: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_local_projection_save: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_response_handoff: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_subscription_refresh: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_post_mutation_catch_up: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_create_total_caller_latency: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_invite_members: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_invite_key_package_lookup: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_invite_routing_refresh: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_invite_pre_send_sync: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_invite_engine_publish: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_invite_local_refresh: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_invite_notification_trigger: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_invite_welcome_publish: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_invite_post_mutation_catch_up: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_promote_admin: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_details_read: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_conversation_snapshot_read: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub chat_list_row_read: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub existing_direct_conversation_read: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_mls_state_read: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_roster_read: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub group_accept_invite: AppPerformanceOperationSnapshot,
    pub media_upload: AppPerformanceOperationSnapshot,
    pub media_download: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_queue_wait: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_preparation: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_host_setup: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_response_headers: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_first_byte: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_body_transfer: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_locator_failover: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_ciphertext_verify: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_decrypt: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub media_download_plaintext_verify: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub host_splash_ready: AppPerformanceOperationSnapshot,
    #[serde(default)]
    pub host_foreground_local_ready: AppPerformanceOperationSnapshot,
}

/// Reads the process-wide SQLCipher migration probe `(runs, skips)` that every snapshot carries.
/// `marmot-app` hands it in before it counts the first probe, so a snapshot taken before then
/// reports the zero the counters still hold.
#[cfg(feature = "app-performance-telemetry")]
static SQLCIPHER_PROBE_COUNTERS: OnceLock<fn() -> (u64, u64)> = OnceLock::new();

/// Register the SQLCipher migration probe reader. Only the first call takes
/// effect when app performance telemetry is enabled.
#[inline]
pub fn hand_in_sqlcipher_probe_counters(read: fn() -> (u64, u64)) {
    #[cfg(feature = "app-performance-telemetry")]
    let _ = SQLCIPHER_PROBE_COUNTERS.set(read);
    #[cfg(not(feature = "app-performance-telemetry"))]
    let _ = read;
}

#[derive(Clone, Debug, Default)]
pub struct AppPerformanceTelemetry {
    #[cfg(feature = "app-performance-telemetry")]
    runtime: runtime::RuntimeTelemetry,
    product: Option<crate::ProductAnalytics>,
    #[cfg(feature = "app-performance-telemetry")]
    inner: Arc<Mutex<AppPerformanceTelemetryInner>>,
}

#[cfg(feature = "app-performance-telemetry")]
#[derive(Clone, Debug, Default)]
struct AppPerformanceTelemetryInner {
    app_start: AppPerformanceOperationTelemetry,
    directory_subscription_sync: AppPerformanceOperationTelemetry,
    account_reconcile: AppPerformanceOperationTelemetry,
    account_open: AppPerformanceOperationTelemetry,
    account_worker_readiness: AppPerformanceOperationTelemetry,
    account_session_open: AppPerformanceOperationTelemetry,
    account_group_hydration: AppPerformanceOperationTelemetry,
    account_profile_load: AppPerformanceOperationTelemetry,
    account_transport_activation: AppPerformanceOperationTelemetry,
    account_subscription_registration: AppPerformanceOperationTelemetry,
    account_catch_up: AppPerformanceOperationTelemetry,
    account_sync: AppPerformanceOperationTelemetry,
    account_setup_advisory_step: AppPerformanceOperationTelemetry,
    account_bootstrap_relay_and_follow_publish: AppPerformanceOperationTelemetry,
    account_default_profile_publish: AppPerformanceOperationTelemetry,
    account_initial_key_package_publish: AppPerformanceOperationTelemetry,
    account_initial_sync_overlap: AppPerformanceOperationTelemetry,
    account_setup_identity_local: AppPerformanceOperationTelemetry,
    account_setup_storage_local: AppPerformanceOperationTelemetry,
    account_setup_profile_local: AppPerformanceOperationTelemetry,
    account_setup_key_package_local: AppPerformanceOperationTelemetry,
    account_setup_local_ready_handoff: AppPerformanceOperationTelemetry,
    account_setup_network_ready: AppPerformanceOperationTelemetry,
    inbound_delivery_projection: AppPerformanceOperationTelemetry,
    outbound_message_send: AppPerformanceOperationTelemetry,
    outbound_message_queue_wait: AppPerformanceOperationTelemetry,
    outbound_message_local_projection: AppPerformanceOperationTelemetry,
    outbound_message_local_accept: AppPerformanceOperationTelemetry,
    outbound_message_publish: AppPerformanceOperationTelemetry,
    outbound_message_response: AppPerformanceOperationTelemetry,
    host_outbound_message_visible: AppPerformanceOperationTelemetry,
    host_inbound_message_visible: AppPerformanceOperationTelemetry,

    group_create_queue_wait: AppPerformanceOperationTelemetry,
    group_create_key_package_lookup: AppPerformanceOperationTelemetry,
    group_member_key_package_prewarm: AppPerformanceOperationTelemetry,
    group_create_key_package_cache_reuse: AppPerformanceOperationTelemetry,
    group_create_key_package_network_resolution: AppPerformanceOperationTelemetry,
    group_create_image_preprocess: AppPerformanceOperationTelemetry,
    group_create_image_upload: AppPerformanceOperationTelemetry,
    group_create_mls_prepare_persist: AppPerformanceOperationTelemetry,
    group_create_pending_welcome_index: AppPerformanceOperationTelemetry,
    group_create_welcome_publish: AppPerformanceOperationTelemetry,
    group_create_local_projection_save: AppPerformanceOperationTelemetry,
    group_create_response_handoff: AppPerformanceOperationTelemetry,
    group_create_subscription_refresh: AppPerformanceOperationTelemetry,
    group_create_post_mutation_catch_up: AppPerformanceOperationTelemetry,
    group_create_total_caller_latency: AppPerformanceOperationTelemetry,
    group_invite_members: AppPerformanceOperationTelemetry,
    group_invite_key_package_lookup: AppPerformanceOperationTelemetry,
    group_invite_routing_refresh: AppPerformanceOperationTelemetry,
    group_invite_pre_send_sync: AppPerformanceOperationTelemetry,
    group_invite_engine_publish: AppPerformanceOperationTelemetry,
    group_invite_local_refresh: AppPerformanceOperationTelemetry,
    group_invite_notification_trigger: AppPerformanceOperationTelemetry,
    group_invite_welcome_publish: AppPerformanceOperationTelemetry,
    group_invite_post_mutation_catch_up: AppPerformanceOperationTelemetry,
    group_promote_admin: AppPerformanceOperationTelemetry,
    group_details_read: AppPerformanceOperationTelemetry,
    group_conversation_snapshot_read: AppPerformanceOperationTelemetry,
    chat_list_row_read: AppPerformanceOperationTelemetry,
    existing_direct_conversation_read: AppPerformanceOperationTelemetry,
    group_mls_state_read: AppPerformanceOperationTelemetry,
    group_roster_read: AppPerformanceOperationTelemetry,
    group_accept_invite: AppPerformanceOperationTelemetry,
    media_upload: AppPerformanceOperationTelemetry,
    media_download: AppPerformanceOperationTelemetry,
    media_download_queue_wait: AppPerformanceOperationTelemetry,
    media_download_preparation: AppPerformanceOperationTelemetry,
    media_download_host_setup: AppPerformanceOperationTelemetry,
    media_download_response_headers: AppPerformanceOperationTelemetry,
    media_download_first_byte: AppPerformanceOperationTelemetry,
    media_download_body_transfer: AppPerformanceOperationTelemetry,
    media_download_locator_failover: AppPerformanceOperationTelemetry,
    media_download_ciphertext_verify: AppPerformanceOperationTelemetry,
    media_download_decrypt: AppPerformanceOperationTelemetry,
    media_download_plaintext_verify: AppPerformanceOperationTelemetry,
    host_splash_ready: AppPerformanceOperationTelemetry,
    host_foreground_local_ready: AppPerformanceOperationTelemetry,
}

#[cfg(feature = "app-performance-telemetry")]
#[derive(Clone, Debug, Default)]
struct AppPerformanceOperationTelemetry {
    attempts: u64,
    successes: u64,
    failures: u64,
    failure_classifications: BTreeMap<SyncFailureClassification, u64>,
    duration_ms: DurationHistogram,
}

#[cfg(feature = "app-performance-telemetry")]
#[derive(Clone, Debug)]
struct DurationHistogram {
    buckets: [u64; APP_DURATION_BUCKET_BOUNDS_MS.len()],
    overflow: u64,
    sum_us: u64,
}

#[cfg(feature = "app-performance-telemetry")]
impl Default for DurationHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; APP_DURATION_BUCKET_BOUNDS_MS.len()],
            overflow: 0,
            sum_us: 0,
        }
    }
}

#[cfg(feature = "app-performance-telemetry")]
fn duration_micros(duration: Duration) -> u64 {
    duration.as_micros().min(u64::MAX as u128) as u64
}

#[cfg(feature = "app-performance-telemetry")]
fn duration_bucket_index(duration: Duration) -> Option<usize> {
    APP_DURATION_BUCKET_BOUNDS_MS
        .iter()
        .position(|bound| duration <= Duration::from_millis(*bound))
}

#[cfg(feature = "app-performance-telemetry")]
impl DurationHistogram {
    fn record(&mut self, duration: Duration) {
        self.sum_us = self.sum_us.saturating_add(duration_micros(duration));
        match duration_bucket_index(duration) {
            Some(idx) => self.buckets[idx] += 1,
            None => self.overflow += 1,
        }
    }

    fn snapshot(&self) -> DurationHistogramSnapshot {
        DurationHistogramSnapshot {
            buckets: APP_DURATION_BUCKET_BOUNDS_MS
                .iter()
                .zip(self.buckets.iter())
                .map(|(bound, count)| HistogramBucket {
                    upper_bound_ms: *bound,
                    count: *count,
                })
                .collect(),
            overflow_count: self.overflow,
            sum_ms: self.sum_us / 1_000,
        }
    }
}

#[cfg(feature = "app-performance-telemetry")]
impl AppPerformanceOperationTelemetry {
    fn record(&mut self, duration: Duration, success: bool) {
        self.attempts += 1;
        if success {
            self.successes += 1;
        } else {
            self.failures += 1;
        }
        self.duration_ms.record(duration);
    }

    fn record_with_failure(
        &mut self,
        duration: Duration,
        success: bool,
        failure: Option<SyncFailureClassification>,
    ) {
        self.record(duration, success);
        if !success {
            let classification = failure.unwrap_or(SyncFailureClassification::UNKNOWN);
            *self
                .failure_classifications
                .entry(classification)
                .or_default() += 1;
        }
    }

    fn snapshot(&self) -> AppPerformanceOperationSnapshot {
        AppPerformanceOperationSnapshot {
            attempts: self.attempts,
            successes: self.successes,
            failures: self.failures,
            failure_classifications: self
                .failure_classifications
                .iter()
                .map(|(classification, count)| SyncFailureCount {
                    classification: *classification,
                    count: *count,
                })
                .collect(),
            duration_ms: self.duration_ms.snapshot(),
        }
    }
}

impl AppPerformanceTelemetry {
    pub(crate) fn with_product_analytics(product: crate::ProductAnalytics) -> Self {
        Self {
            product: Some(product),
            #[cfg(feature = "app-performance-telemetry")]
            runtime: Default::default(),
            #[cfg(feature = "app-performance-telemetry")]
            inner: Default::default(),
        }
    }
    fn record_product(
        &self,
        operation: AppPerformanceOperation,
        duration: Duration,
        success: bool,
    ) {
        use crate::{ProductFamily as F, ProductUnit as U};
        use AppPerformanceOperation::*;
        if !cfg!(feature = "product-analytics-export") {
            return;
        }
        let Some(product) = &self.product else {
            return;
        };
        let (family, op) = match operation {
            AppStart => (F::Runtime, "startup"),
            AccountOpen => (F::Storage, "open"),
            // The complete local-ready phase owns product reporting; this is only its handoff.
            AccountSetupNetworkReady => (F::Account, "network_ready"),
            AccountSetupKeyPackageLocal => (F::KeyPackage, "generate"),
            AccountDefaultProfilePublish => (F::Account, "profile_update"),
            AccountSync => (F::Sync, "background"),
            AccountCatchUp => (F::Sync, "foreground"),
            // The canonical member resolver owns lookup observations.
            GroupCreateTotalCallerLatency => (F::Group, "create"),
            GroupInviteMembers => (F::Group, "invite"),
            GroupAcceptInvite => (F::Group, "accept_invite"),
            GroupPromoteAdmin => (F::Group, "promote_admin"),
            MediaUpload => (F::Media, "upload"),
            MediaDownload => (F::Media, "download"),
            GroupCreateImageUpload => (F::Media, "group_image"),
            AccountWorkerReadiness | HostForegroundLocalReady => (F::Runtime, "readiness"),
            AccountTransportActivation => (F::Connectivity, "connect"),
            AccountGroupHydration => (F::Recovery, "hydration"),
            GroupCreateWelcomePublish | GroupInviteWelcomePublish => (F::Welcome, "publish"),
            MediaDownloadLocatorFailover => (F::Media, "failover"),
            MediaDownloadCiphertextVerify | MediaDownloadPlaintextVerify if !success => {
                (F::Media, "integrity")
            }
            MediaDownloadDecrypt if !success => (F::Media, "decrypt"),
            _ => return,
        };
        product.observe(
            family,
            op,
            if success { "success" } else { "failure" },
            U::Attempt,
            Some(duration),
        );
    }

    /// Record one closed, reviewed operation as a process-wide count and
    /// fixed-bucket duration sample without accepting dynamic attributes.
    pub(crate) fn record(
        &self,
        operation: AppPerformanceOperation,
        duration: Duration,
        success: bool,
    ) {
        self.record_product(operation, duration, success);
        #[cfg(feature = "app-performance-telemetry")]
        self.record_without_product(operation, duration, success);
    }

    pub(crate) fn record_media(
        &self,
        operation: AppPerformanceOperation,
        duration: Duration,
        success: bool,
        media_type: &str,
    ) {
        if cfg!(feature = "product-analytics-export")
            && let Some(product) = &self.product
        {
            let name = match operation {
                AppPerformanceOperation::MediaUpload => Some("upload"),
                AppPerformanceOperation::MediaDownload => Some("download"),
                AppPerformanceOperation::GroupCreateImageUpload => Some("group_image"),
                _ => None,
            };
            if let Some(name) = name {
                product.observe_media(name, duration, success, media_type);
            }
        }
        #[cfg(feature = "app-performance-telemetry")]
        self.record_without_product(operation, duration, success);
    }

    #[cfg(feature = "app-performance-telemetry")]
    fn record_without_product(
        &self,
        operation: AppPerformanceOperation,
        duration: Duration,
        success: bool,
    ) {
        if matches!(
            operation,
            AppPerformanceOperation::AccountSync
                | AppPerformanceOperation::AccountCatchUp
                | AppPerformanceOperation::GroupAcceptInvite
        ) {
            debug_assert!(
                false,
                "classified operations must use record_classified_result with a bounded failure classification"
            );
            return;
        }
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match operation {
            AppPerformanceOperation::AppStart => inner.app_start.record(duration, success),
            AppPerformanceOperation::DirectorySubscriptionSync => {
                inner.directory_subscription_sync.record(duration, success)
            }
            AppPerformanceOperation::AccountReconcile => {
                inner.account_reconcile.record(duration, success);
            }
            AppPerformanceOperation::AccountOpen => inner.account_open.record(duration, success),
            AppPerformanceOperation::AccountWorkerReadiness => {
                inner.account_worker_readiness.record(duration, success);
            }
            AppPerformanceOperation::AccountSessionOpen => {
                inner.account_session_open.record(duration, success);
            }
            AppPerformanceOperation::AccountGroupHydration => {
                inner.account_group_hydration.record(duration, success);
            }
            AppPerformanceOperation::AccountProfileLoad => {
                inner.account_profile_load.record(duration, success);
            }
            AppPerformanceOperation::AccountTransportActivation => {
                inner.account_transport_activation.record(duration, success);
            }
            AppPerformanceOperation::AccountSubscriptionRegistration => {
                inner
                    .account_subscription_registration
                    .record(duration, success);
            }
            AppPerformanceOperation::AccountCatchUp | AppPerformanceOperation::AccountSync => {}
            AppPerformanceOperation::AccountSetupAdvisoryStep => {
                inner.account_setup_advisory_step.record(duration, success)
            }
            AppPerformanceOperation::AccountBootstrapRelayAndFollowPublish => inner
                .account_bootstrap_relay_and_follow_publish
                .record(duration, success),
            AppPerformanceOperation::AccountDefaultProfilePublish => inner
                .account_default_profile_publish
                .record(duration, success),
            AppPerformanceOperation::AccountInitialKeyPackagePublish => inner
                .account_initial_key_package_publish
                .record(duration, success),
            AppPerformanceOperation::AccountInitialSyncOverlap => {
                inner.account_initial_sync_overlap.record(duration, success)
            }
            AppPerformanceOperation::AccountSetupIdentityLocal => {
                inner.account_setup_identity_local.record(duration, success)
            }
            AppPerformanceOperation::AccountSetupStorageLocal => {
                inner.account_setup_storage_local.record(duration, success)
            }
            AppPerformanceOperation::AccountSetupProfileLocal => {
                inner.account_setup_profile_local.record(duration, success)
            }
            AppPerformanceOperation::AccountSetupKeyPackageLocal => inner
                .account_setup_key_package_local
                .record(duration, success),
            AppPerformanceOperation::AccountSetupLocalReadyHandoff => inner
                .account_setup_local_ready_handoff
                .record(duration, success),
            AppPerformanceOperation::AccountSetupNetworkReady => {
                inner.account_setup_network_ready.record(duration, success)
            }
            AppPerformanceOperation::OutboundMessageQueueWait => {
                inner.outbound_message_queue_wait.record(duration, success);
            }
            AppPerformanceOperation::OutboundMessageLocalProjection => {
                inner
                    .outbound_message_local_projection
                    .record(duration, success);
            }
            AppPerformanceOperation::OutboundMessageLocalAccept => {
                inner
                    .outbound_message_local_accept
                    .record(duration, success);
            }
            AppPerformanceOperation::OutboundMessagePublish => {
                inner.outbound_message_publish.record(duration, success);
            }
            AppPerformanceOperation::OutboundMessageResponse => {
                inner.outbound_message_response.record(duration, success);
            }
            AppPerformanceOperation::HostOutboundMessageVisible => {
                inner
                    .host_outbound_message_visible
                    .record(duration, success);
            }
            AppPerformanceOperation::HostInboundMessageVisible => {
                inner.host_inbound_message_visible.record(duration, success);
            }
            AppPerformanceOperation::InboundDeliveryProjection => {
                inner.inbound_delivery_projection.record(duration, success);
            }
            AppPerformanceOperation::OutboundMessageSend => {
                inner.outbound_message_send.record(duration, success);
            }
            AppPerformanceOperation::GroupCreateQueueWait => {
                inner.group_create_queue_wait.record(duration, success);
            }
            AppPerformanceOperation::GroupCreateKeyPackageLookup => {
                inner
                    .group_create_key_package_lookup
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupMemberKeyPackagePrewarm => {
                inner
                    .group_member_key_package_prewarm
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupCreateKeyPackageNetworkResolution => {
                inner
                    .group_create_key_package_network_resolution
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupCreateImagePreprocess => {
                inner
                    .group_create_image_preprocess
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupCreateImageUpload => {
                inner.group_create_image_upload.record(duration, success);
            }
            AppPerformanceOperation::GroupCreateMlsPreparePersist => {
                inner
                    .group_create_mls_prepare_persist
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupCreatePendingWelcomeIndex => {
                inner
                    .group_create_pending_welcome_index
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupCreateWelcomePublish => {
                inner.group_create_welcome_publish.record(duration, success);
            }
            AppPerformanceOperation::GroupCreateLocalProjectionSave => {
                inner
                    .group_create_local_projection_save
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupCreateResponseHandoff => {
                inner
                    .group_create_response_handoff
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupCreateSubscriptionRefresh => {
                inner
                    .group_create_subscription_refresh
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupCreatePostMutationCatchUp => {
                inner
                    .group_create_post_mutation_catch_up
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupCreateTotalCallerLatency => {
                inner
                    .group_create_total_caller_latency
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupInviteMembers => {
                inner.group_invite_members.record(duration, success);
            }
            AppPerformanceOperation::GroupInviteKeyPackageLookup => {
                inner
                    .group_invite_key_package_lookup
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupInviteRoutingRefresh => {
                inner.group_invite_routing_refresh.record(duration, success);
            }
            AppPerformanceOperation::GroupInvitePreSendSync => {
                inner.group_invite_pre_send_sync.record(duration, success);
            }
            AppPerformanceOperation::GroupInviteEnginePublish => {
                inner.group_invite_engine_publish.record(duration, success);
            }
            AppPerformanceOperation::GroupInviteLocalRefresh => {
                inner.group_invite_local_refresh.record(duration, success);
            }
            AppPerformanceOperation::GroupInviteNotificationTrigger => {
                inner
                    .group_invite_notification_trigger
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupInviteWelcomePublish => {
                inner.group_invite_welcome_publish.record(duration, success);
            }
            AppPerformanceOperation::GroupInvitePostMutationCatchUp => {
                inner
                    .group_invite_post_mutation_catch_up
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupPromoteAdmin => {
                inner.group_promote_admin.record(duration, success);
            }
            AppPerformanceOperation::GroupDetailsRead => {
                inner.group_details_read.record(duration, success);
            }
            AppPerformanceOperation::GroupConversationSnapshotRead => {
                inner
                    .group_conversation_snapshot_read
                    .record(duration, success);
            }
            AppPerformanceOperation::ChatListRowRead => {
                inner.chat_list_row_read.record(duration, success);
            }
            AppPerformanceOperation::ExistingDirectConversationRead => {
                inner
                    .existing_direct_conversation_read
                    .record(duration, success);
            }
            AppPerformanceOperation::GroupMlsStateRead => {
                inner.group_mls_state_read.record(duration, success);
            }
            AppPerformanceOperation::GroupRosterRead => {
                inner.group_roster_read.record(duration, success);
            }
            AppPerformanceOperation::GroupAcceptInvite => {
                inner.group_accept_invite.record(duration, success);
            }
            AppPerformanceOperation::MediaUpload => inner.media_upload.record(duration, success),
            AppPerformanceOperation::MediaDownload => {
                inner.media_download.record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadQueueWait => {
                inner.media_download_queue_wait.record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadPreparation => {
                inner.media_download_preparation.record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadHostSetup => {
                inner.media_download_host_setup.record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadResponseHeaders => {
                inner
                    .media_download_response_headers
                    .record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadFirstByte => {
                inner.media_download_first_byte.record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadBodyTransfer => {
                inner.media_download_body_transfer.record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadLocatorFailover => {
                inner
                    .media_download_locator_failover
                    .record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadCiphertextVerify => {
                inner
                    .media_download_ciphertext_verify
                    .record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadDecrypt => {
                inner.media_download_decrypt.record(duration, success);
            }
            AppPerformanceOperation::MediaDownloadPlaintextVerify => {
                inner
                    .media_download_plaintext_verify
                    .record(duration, success);
            }
            AppPerformanceOperation::HostSplashReady => {
                inner.host_splash_ready.record(duration, success);
            }
            AppPerformanceOperation::HostForegroundLocalReady => {
                inner.host_foreground_local_ready.record(duration, success);
            }
        }
    }

    /// Record a terminal account-open, sync or invite acceptance result with its bounded failure
    /// classification. Successful samples carry no failure attributes.
    pub(crate) fn record_classified_result(
        &self,
        operation: AppPerformanceOperation,
        duration: Duration,
        failure: Option<SyncFailureClassification>,
    ) {
        if matches!(
            operation,
            AppPerformanceOperation::GroupAcceptInvite | AppPerformanceOperation::AccountOpen
        ) {
            self.record_product(operation, duration, failure.is_none());
        } else if cfg!(feature = "product-analytics-export")
            && let Some(product) = &self.product
        {
            product.observe_sync(
                if operation == AppPerformanceOperation::AccountCatchUp {
                    "foreground"
                } else {
                    "background"
                },
                duration,
                failure,
            );
        }
        #[cfg(feature = "app-performance-telemetry")]
        self.record_classified(operation, duration, failure);
    }

    #[cfg(feature = "app-performance-telemetry")]
    fn record_classified(
        &self,
        operation: AppPerformanceOperation,
        duration: Duration,
        failure: Option<SyncFailureClassification>,
    ) {
        debug_assert!(matches!(
            operation,
            AppPerformanceOperation::AccountOpen
                | AppPerformanceOperation::AccountSync
                | AppPerformanceOperation::AccountCatchUp
                | AppPerformanceOperation::GroupAcceptInvite
        ));
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let target = match operation {
            AppPerformanceOperation::AccountOpen => &mut inner.account_open,
            AppPerformanceOperation::AccountSync => &mut inner.account_sync,
            AppPerformanceOperation::AccountCatchUp => &mut inner.account_catch_up,
            AppPerformanceOperation::GroupAcceptInvite => &mut inner.group_accept_invite,
            _ => return,
        };
        target.record_with_failure(duration, failure.is_none(), failure);
    }

    /// Record one approved host-app milestone without accepting arbitrary
    /// metric names, label names, or label values.
    pub fn record_host_performance(
        &self,
        operation: HostPerformanceOperation,
        duration: Duration,
        outcome: HostPerformanceOutcome,
    ) {
        use HostPerformanceOperation as Host;
        use RuntimePerformanceOperation as Runtime;

        let runtime_outcome = match outcome {
            HostPerformanceOutcome::Success => runtime::Outcome::Success,
            HostPerformanceOutcome::Failure => runtime::Outcome::Failure,
            HostPerformanceOutcome::Cancelled => runtime::Outcome::Cancelled,
            HostPerformanceOutcome::Timeout => runtime::Outcome::Timeout,
            HostPerformanceOutcome::Unavailable => runtime::Outcome::NotReady,
        };
        let success = matches!(outcome, HostPerformanceOutcome::Success);
        let runtime_operation = match operation {
            Host::ConversationLocalVisible => Runtime::HostConversationLocalVisible,
            Host::ConversationComposerReady => Runtime::HostConversationComposerReady,
            Host::OutboundMessageVisible => {
                self.record(
                    AppPerformanceOperation::HostOutboundMessageVisible,
                    duration,
                    success,
                );
                return;
            }
            Host::InboundMessageVisible => {
                self.record(
                    AppPerformanceOperation::HostInboundMessageVisible,
                    duration,
                    success,
                );
                return;
            }
            Host::SplashReady => {
                self.record(AppPerformanceOperation::HostSplashReady, duration, success);
                return;
            }
            Host::ForegroundLocalReady => {
                self.record(
                    AppPerformanceOperation::HostForegroundLocalReady,
                    duration,
                    success,
                );
                return;
            }
            Host::LinuxStartupBeforeVault => Runtime::HostLinuxStartupBeforeVault,
            Host::LinuxStartupAfterVault => Runtime::HostLinuxStartupAfterVault,
            Host::WindowInit => Runtime::HostWindowInit,
            Host::FontsInit => Runtime::HostFontsInit,
            Host::RuntimeInit => Runtime::HostRuntimeInit,
            Host::AccountLoad => Runtime::HostAccountLoad,
            Host::AccountSwitch => Runtime::HostAccountSwitch,
            Host::FrameUpdate => Runtime::HostFrameUpdate,
            Host::FrameLayout => Runtime::HostFrameLayout,
            Host::FrameDraw => Runtime::HostFrameDraw,
            Host::FramePresent => Runtime::HostFramePresent,
            Host::LinuxFramePostPresent => Runtime::HostLinuxFramePostPresent,
            Host::LinuxFrameUntilPresent => Runtime::HostLinuxFrameUntilPresent,
            Host::LinuxFrameIdleWait => Runtime::HostLinuxFrameIdleWait,
            Host::ChatListLoad => Runtime::HostChatListLoad,
            Host::ContactsLoad => Runtime::HostContactsLoad,
            Host::ArchivedChatListLoad => Runtime::HostArchivedChatListLoad,
            Host::ProfileLoad => Runtime::HostProfileLoad,
            Host::ProfileRead => Runtime::HostProfileRead,
            Host::TimelineOpen => Runtime::HostTimelineOpen,
            Host::TimelinePage => Runtime::HostTimelinePage,
            Host::TimelineHandoff => Runtime::HostTimelineHandoff,
            Host::TimelineApply => Runtime::HostTimelineApply,
            Host::MessageSend => Runtime::HostMessageSend,
            Host::MessageSearch => Runtime::HostMessageSearch,
            Host::ConversationSearch => Runtime::HostConversationSearch,
            Host::MediaQueueWait => Runtime::HostMediaQueueWait,
            Host::MediaPrepare => Runtime::HostMediaPrepare,
            Host::MediaLoad => Runtime::HostMediaLoad,
            Host::MediaCacheRead => Runtime::HostMediaCacheRead,
            Host::MediaDecode => Runtime::HostMediaDecode,
            Host::MediaApply => Runtime::HostMediaApply,
            Host::LinuxVaultDeriveKey => Runtime::HostLinuxVaultDeriveKey,
            Host::LinuxVaultOpen => Runtime::HostLinuxVaultOpen,
            Host::LinuxVaultCreate => Runtime::HostLinuxVaultCreate,
            Host::LinuxVaultPersist => Runtime::HostLinuxVaultPersist,
            Host::SettingsSave => Runtime::HostSettingsSave,
        };
        self.record_runtime(runtime_operation, duration, runtime_outcome);
    }

    /// Return cumulative aggregates for the host and the opt-in exporter.
    #[cfg(feature = "app-performance-telemetry")]
    pub fn snapshot(&self) -> AppPerformanceSnapshot {
        self.snapshot_with_sums(None)
    }

    /// Capture precise sums with the same reads as their public counts and buckets.
    #[cfg(all(
        feature = "app-performance-telemetry",
        any(test, feature = "otlp-export")
    ))]
    pub(crate) fn snapshot_for_export(&self) -> (AppPerformanceSnapshot, DurationSums) {
        let mut sums = DurationSums::new();
        let snapshot = self.snapshot_with_sums(Some(&mut sums));
        (snapshot, sums)
    }

    #[cfg(feature = "app-performance-telemetry")]
    fn snapshot_with_sums(&self, mut sums: Option<&mut DurationSums>) -> AppPerformanceSnapshot {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (sqlcipher_migration_probe_runs, sqlcipher_migration_probe_skips) =
            SQLCIPHER_PROBE_COUNTERS.get().map_or((0, 0), |read| read());
        let runtime_operations = self.runtime.snapshot_with_sums(sums.as_deref_mut());
        // Keep each public operation and its precise export sum in the same capture.
        macro_rules! snapshot {
            ($($field:ident => $metric:ident),* $(,)?) => {
                AppPerformanceSnapshot {
                    runtime_operations,
                    sqlcipher_migration_probe_runs,
                    sqlcipher_migration_probe_skips,
                    $($field: {
                        if let Some(sums) = sums.as_deref_mut() {
                            sums.insert(crate::metric_names::$metric, inner.$field.duration_ms.sum_us);
                        }
                        inner.$field.snapshot()
                    },)*
                }
            };
        }
        snapshot! {
            app_start => APP_START_DURATION,
            directory_subscription_sync => APP_DIRECTORY_SUBSCRIPTION_SYNC_DURATION,
            account_reconcile => APP_ACCOUNT_RECONCILE_DURATION,
            account_open => APP_ACCOUNT_OPEN_DURATION,
            account_worker_readiness => APP_ACCOUNT_WORKER_READINESS_DURATION,
            account_session_open => APP_ACCOUNT_SESSION_OPEN_DURATION,
            account_group_hydration => APP_ACCOUNT_GROUP_HYDRATION_DURATION,
            account_profile_load => APP_ACCOUNT_PROFILE_LOAD_DURATION,
            account_transport_activation => APP_ACCOUNT_TRANSPORT_ACTIVATION_DURATION,
            account_subscription_registration => APP_ACCOUNT_SUBSCRIPTION_REGISTRATION_DURATION,
            account_catch_up => APP_ACCOUNT_CATCH_UP_DURATION,
            account_sync => APP_ACCOUNT_SYNC_DURATION,
            account_setup_advisory_step => APP_ACCOUNT_SETUP_ADVISORY_STEP_DURATION,
            account_bootstrap_relay_and_follow_publish => APP_ACCOUNT_BOOTSTRAP_RELAY_AND_FOLLOW_PUBLISH_DURATION,
            account_default_profile_publish => APP_ACCOUNT_DEFAULT_PROFILE_PUBLISH_DURATION,
            account_initial_key_package_publish => APP_ACCOUNT_INITIAL_KEY_PACKAGE_PUBLISH_DURATION,
            account_initial_sync_overlap => APP_ACCOUNT_INITIAL_SYNC_OVERLAP_DURATION,
            account_setup_identity_local => APP_ACCOUNT_SETUP_IDENTITY_LOCAL_DURATION,
            account_setup_storage_local => APP_ACCOUNT_SETUP_STORAGE_LOCAL_DURATION,
            account_setup_profile_local => APP_ACCOUNT_SETUP_PROFILE_LOCAL_DURATION,
            account_setup_key_package_local => APP_ACCOUNT_SETUP_KEY_PACKAGE_LOCAL_DURATION,
            account_setup_local_ready_handoff => APP_ACCOUNT_SETUP_LOCAL_READY_HANDOFF_DURATION,
            account_setup_network_ready => APP_ACCOUNT_SETUP_NETWORK_READY_DURATION,
            inbound_delivery_projection => APP_INBOUND_DELIVERY_PROJECTION_DURATION,
            outbound_message_send => APP_OUTBOUND_MESSAGE_SEND_DURATION,
            outbound_message_queue_wait => APP_OUTBOUND_MESSAGE_QUEUE_WAIT_DURATION,
            outbound_message_local_projection => APP_OUTBOUND_MESSAGE_LOCAL_PROJECTION_DURATION,
            outbound_message_local_accept => APP_OUTBOUND_MESSAGE_LOCAL_ACCEPT_DURATION,
            outbound_message_publish => APP_OUTBOUND_MESSAGE_PUBLISH_DURATION,
            outbound_message_response => APP_OUTBOUND_MESSAGE_RESPONSE_DURATION,
            host_outbound_message_visible => APP_HOST_OUTBOUND_MESSAGE_VISIBLE_DURATION,
            host_inbound_message_visible => APP_HOST_INBOUND_MESSAGE_VISIBLE_DURATION,
            group_create_queue_wait => APP_GROUP_CREATE_QUEUE_WAIT_DURATION,
            group_create_key_package_lookup => APP_GROUP_CREATE_KEY_PACKAGE_LOOKUP_DURATION,
            group_member_key_package_prewarm => APP_GROUP_MEMBER_KEY_PACKAGE_PREWARM_DURATION,
            group_create_key_package_cache_reuse => APP_GROUP_CREATE_KEY_PACKAGE_CACHE_REUSE_DURATION,
            group_create_key_package_network_resolution => APP_GROUP_CREATE_KEY_PACKAGE_NETWORK_RESOLUTION_DURATION,
            group_create_image_preprocess => APP_GROUP_CREATE_IMAGE_PREPROCESS_DURATION,
            group_create_image_upload => APP_GROUP_CREATE_IMAGE_UPLOAD_DURATION,
            group_create_mls_prepare_persist => APP_GROUP_CREATE_MLS_PREPARE_PERSIST_DURATION,
            group_create_pending_welcome_index => APP_GROUP_CREATE_PENDING_WELCOME_INDEX_DURATION,
            group_create_welcome_publish => APP_GROUP_CREATE_WELCOME_PUBLISH_DURATION,
            group_create_local_projection_save => APP_GROUP_CREATE_LOCAL_PROJECTION_SAVE_DURATION,
            group_create_response_handoff => APP_GROUP_CREATE_RESPONSE_HANDOFF_DURATION,
            group_create_subscription_refresh => APP_GROUP_CREATE_SUBSCRIPTION_REFRESH_DURATION,
            group_create_post_mutation_catch_up => APP_GROUP_CREATE_POST_MUTATION_CATCH_UP_DURATION,
            group_create_total_caller_latency => APP_GROUP_CREATE_TOTAL_CALLER_LATENCY_DURATION,
            group_invite_members => APP_GROUP_INVITE_MEMBERS_DURATION,
            group_invite_key_package_lookup => APP_GROUP_INVITE_KEY_PACKAGE_LOOKUP_DURATION,
            group_invite_routing_refresh => APP_GROUP_INVITE_ROUTING_REFRESH_DURATION,
            group_invite_pre_send_sync => APP_GROUP_INVITE_PRE_SEND_SYNC_DURATION,
            group_invite_engine_publish => APP_GROUP_INVITE_ENGINE_PUBLISH_DURATION,
            group_invite_local_refresh => APP_GROUP_INVITE_LOCAL_REFRESH_DURATION,
            group_invite_notification_trigger => APP_GROUP_INVITE_NOTIFICATION_TRIGGER_DURATION,
            group_invite_welcome_publish => APP_GROUP_INVITE_WELCOME_PUBLISH_DURATION,
            group_invite_post_mutation_catch_up => APP_GROUP_INVITE_POST_MUTATION_CATCH_UP_DURATION,
            group_promote_admin => APP_GROUP_PROMOTE_ADMIN_DURATION,
            group_details_read => APP_GROUP_DETAILS_READ_DURATION,
            group_conversation_snapshot_read => APP_GROUP_CONVERSATION_SNAPSHOT_READ_DURATION,
            chat_list_row_read => APP_CHAT_LIST_ROW_READ_DURATION,
            existing_direct_conversation_read => APP_EXISTING_DIRECT_CONVERSATION_READ_DURATION,
            group_mls_state_read => APP_GROUP_MLS_STATE_READ_DURATION,
            group_roster_read => APP_GROUP_ROSTER_READ_DURATION,
            group_accept_invite => APP_GROUP_ACCEPT_INVITE_DURATION,
            media_upload => APP_MEDIA_UPLOAD_DURATION,
            media_download => APP_MEDIA_DOWNLOAD_DURATION,
            media_download_queue_wait => APP_MEDIA_DOWNLOAD_QUEUE_WAIT_DURATION,
            media_download_preparation => APP_MEDIA_DOWNLOAD_PREPARATION_DURATION,
            media_download_host_setup => APP_MEDIA_DOWNLOAD_HOST_SETUP_DURATION,
            media_download_response_headers => APP_MEDIA_DOWNLOAD_RESPONSE_HEADERS_DURATION,
            media_download_first_byte => APP_MEDIA_DOWNLOAD_FIRST_BYTE_DURATION,
            media_download_body_transfer => APP_MEDIA_DOWNLOAD_BODY_TRANSFER_DURATION,
            media_download_locator_failover => APP_MEDIA_DOWNLOAD_LOCATOR_FAILOVER_DURATION,
            media_download_ciphertext_verify => APP_MEDIA_DOWNLOAD_CIPHERTEXT_VERIFY_DURATION,
            media_download_decrypt => APP_MEDIA_DOWNLOAD_DECRYPT_DURATION,
            media_download_plaintext_verify => APP_MEDIA_DOWNLOAD_PLAINTEXT_VERIFY_DURATION,
            host_splash_ready => APP_HOST_SPLASH_READY_DURATION,
            host_foreground_local_ready => APP_HOST_FOREGROUND_LOCAL_READY_DURATION,
        }
    }

    /// Return an empty snapshot. This build does not collect app performance metrics.
    #[cfg(not(feature = "app-performance-telemetry"))]
    pub fn snapshot(&self) -> AppPerformanceSnapshot {
        AppPerformanceSnapshot::default()
    }
}

/// Run a best-effort account-setup step under a hard time cap. A capped step
/// behaves exactly like its error path — the caller proceeds without it — and
/// the cap firing is traced and recorded as a failed
/// [`AppPerformanceOperation::AccountSetupAdvisoryStep`] sample, so the cap
/// value can be validated against the fleet rather than the one device it was
/// tuned on.
pub async fn bounded_advisory_step<F: Future>(
    telemetry: &AppPerformanceTelemetry,
    cap: Duration,
    step: &'static str,
    future: F,
) -> Option<F::Output> {
    #[cfg(not(feature = "app-performance-telemetry"))]
    let _ = telemetry;
    #[cfg(feature = "app-performance-telemetry")]
    let started = Instant::now();
    match tokio::time::timeout(cap, future).await {
        Ok(value) => {
            #[cfg(feature = "app-performance-telemetry")]
            telemetry.record(
                AppPerformanceOperation::AccountSetupAdvisoryStep,
                started.elapsed(),
                true,
            );
            Some(value)
        }
        Err(_) => {
            tracing::debug!(
                target: "marmot_observability::app_telemetry",
                method = "bounded_advisory_step",
                step,
                cap_ms = cap.as_millis() as u64,
                "advisory account-setup step hit its time cap"
            );
            #[cfg(feature = "app-performance-telemetry")]
            telemetry.record(
                AppPerformanceOperation::AccountSetupAdvisoryStep,
                started.elapsed(),
                false,
            );
            None
        }
    }
}

#[cfg(all(test, not(feature = "app-performance-telemetry")))]
#[test]
fn uninstrumented_build_reports_no_samples() {
    let observer = crate::Observer::default();
    let perf = observer.performance();
    let duration = Duration::from_millis(40);
    perf.record(AppPerformanceOperation::AppStart, duration, true);
    perf.record_host_performance(
        HostPerformanceOperation::SplashReady,
        duration,
        HostPerformanceOutcome::Success,
    );
    let operation = RuntimePerformanceOperation::WorkerMaintenance;
    let span = perf.observe(operation);
    assert!(perf.snapshot().runtime_operations.is_empty());
    drop(span);
    perf.record_runtime(operation, duration, runtime::Outcome::Success);
    assert_eq!(perf.snapshot(), AppPerformanceSnapshot::default());
}

#[cfg(all(test, feature = "app-performance-telemetry"))]
mod tests {
    use super::*;

    #[test]
    fn generic_record_rejects_classified_sync_operations() {
        for operation in [
            AppPerformanceOperation::AccountSync,
            AppPerformanceOperation::AccountCatchUp,
            AppPerformanceOperation::GroupAcceptInvite,
        ] {
            let panic = std::panic::catch_unwind(|| {
                AppPerformanceTelemetry::default().record(
                    operation,
                    Duration::from_millis(1),
                    false,
                );
            })
            .expect_err("generic recording must reject a classified operation");
            let message = panic
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panic.downcast_ref::<String>().map(String::as_str));
            assert_eq!(
                message,
                Some(
                    "classified operations must use record_classified_result with a bounded failure classification"
                ),
                "wrong rejection for {operation:?}",
            );
        }
    }

    #[test]
    fn records_success_failure_counts_and_duration_buckets() {
        let telemetry = AppPerformanceTelemetry::default();

        telemetry.record(
            AppPerformanceOperation::AppStart,
            Duration::from_millis(50),
            true,
        );
        telemetry.record(
            AppPerformanceOperation::AppStart,
            Duration::from_millis(400_000),
            false,
        );
        telemetry.record(
            AppPerformanceOperation::GroupInviteMembers,
            Duration::from_millis(750),
            true,
        );
        telemetry.record(
            AppPerformanceOperation::AccountTransportActivation,
            Duration::from_millis(5_000),
            false,
        );
        telemetry.record(
            AppPerformanceOperation::AccountSubscriptionRegistration,
            Duration::from_millis(250),
            true,
        );

        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.app_start.attempts, 2);
        assert_eq!(snapshot.app_start.successes, 1);
        assert_eq!(snapshot.app_start.failures, 1);
        assert_eq!(snapshot.app_start.duration_ms.sample_count(), 2);
        assert_eq!(snapshot.app_start.duration_ms.sum_ms, 400_050);
        assert_eq!(snapshot.group_invite_members.attempts, 1);
        assert_eq!(snapshot.group_invite_members.successes, 1);
        assert_eq!(snapshot.group_invite_members.failures, 0);
        assert_eq!(snapshot.group_invite_members.duration_ms.sample_count(), 1);
        assert_eq!(snapshot.group_invite_members.duration_ms.sum_ms, 750);
        assert_eq!(snapshot.account_transport_activation.failures, 1);
        assert_eq!(
            snapshot.account_transport_activation.duration_ms.sum_ms,
            5_000
        );
        assert_eq!(snapshot.account_subscription_registration.successes, 1);
        assert_eq!(
            snapshot
                .account_subscription_registration
                .duration_ms
                .sum_ms,
            250
        );
        assert!(
            snapshot
                .app_start
                .duration_ms
                .buckets
                .iter()
                .any(|bucket| bucket.upper_bound_ms == 50 && bucket.count == 1)
        );
        assert_eq!(snapshot.app_start.duration_ms.overflow_count, 1);

        // These operations have no separate stage table below. Give each a distinct
        // duration so switching two recorder or snapshot destinations cannot pass.
        macro_rules! check_operations {
            ($($operation:ident => $field:ident),+ $(,)?) => {{
                let mut duration_ms = 1;
                $(
                    let telemetry = AppPerformanceTelemetry::default();
                    telemetry.record(
                        AppPerformanceOperation::$operation,
                        Duration::from_millis(duration_ms),
                        false,
                    );
                    let operation = telemetry.snapshot().$field;
                    assert_eq!((operation.attempts, operation.successes, operation.failures), (1, 0, 1));
                    assert_eq!(operation.duration_ms.sample_count(), 1);
                    assert_eq!(operation.duration_ms.sum_ms, duration_ms, stringify!($operation));
                    duration_ms += 1;
                )+
                let _ = duration_ms;
            }};
        }
        check_operations! {
            DirectorySubscriptionSync => directory_subscription_sync,
            AccountReconcile => account_reconcile,
            AccountOpen => account_open,
            InboundDeliveryProjection => inbound_delivery_projection,
            OutboundMessageSend => outbound_message_send,
            OutboundMessageQueueWait => outbound_message_queue_wait,
            OutboundMessageLocalProjection => outbound_message_local_projection,
            OutboundMessageLocalAccept => outbound_message_local_accept,
            OutboundMessagePublish => outbound_message_publish,
            OutboundMessageResponse => outbound_message_response,
            HostOutboundMessageVisible => host_outbound_message_visible,
            HostInboundMessageVisible => host_inbound_message_visible,
            GroupInviteKeyPackageLookup => group_invite_key_package_lookup,
            GroupInviteRoutingRefresh => group_invite_routing_refresh,
            GroupInvitePreSendSync => group_invite_pre_send_sync,
            GroupInviteEnginePublish => group_invite_engine_publish,
            GroupInviteLocalRefresh => group_invite_local_refresh,
            GroupInviteNotificationTrigger => group_invite_notification_trigger,
            GroupInviteWelcomePublish => group_invite_welcome_publish,
            GroupInvitePostMutationCatchUp => group_invite_post_mutation_catch_up,
            GroupPromoteAdmin => group_promote_admin,
            GroupDetailsRead => group_details_read,
            GroupConversationSnapshotRead => group_conversation_snapshot_read,
            ChatListRowRead => chat_list_row_read,
            ExistingDirectConversationRead => existing_direct_conversation_read,
            GroupMlsStateRead => group_mls_state_read,
            GroupRosterRead => group_roster_read,
            MediaUpload => media_upload,
            MediaDownload => media_download,
        }

        // Hosts can supply durations larger than the counter representation.
        telemetry.record(AppPerformanceOperation::AppStart, Duration::MAX, true);
        telemetry.record(
            AppPerformanceOperation::AppStart,
            Duration::from_millis(1),
            true,
        );
        let saturated = telemetry.snapshot().app_start;
        assert_eq!(saturated.duration_ms.sum_ms, u64::MAX / 1_000);
        assert_eq!(saturated.duration_ms.overflow_count, 2);
        assert_eq!(saturated.duration_ms.sample_count(), 4);
    }

    #[test]
    fn sub_millisecond_samples_preserve_microsecond_sum_and_full_duration_buckets() {
        let telemetry = AppPerformanceTelemetry::default();
        for _ in 0..1_000 {
            telemetry.record(
                AppPerformanceOperation::AppStart,
                Duration::from_micros(500),
                true,
            );
        }
        for _ in 0..4 {
            telemetry.record(
                AppPerformanceOperation::AccountOpen,
                Duration::from_micros(1_500),
                true,
            );
        }

        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.app_start.duration_ms.sample_count(), 1_000);
        assert_eq!(snapshot.app_start.duration_ms.sum_ms, 500);
        assert_eq!(snapshot.app_start.duration_ms.buckets[0].upper_bound_ms, 1);
        assert_eq!(snapshot.app_start.duration_ms.buckets[0].count, 1_000);

        assert_eq!(snapshot.account_open.duration_ms.sample_count(), 4);
        assert_eq!(snapshot.account_open.duration_ms.sum_ms, 6);
        assert_eq!(snapshot.account_open.duration_ms.buckets[0].count, 0);
        assert_eq!(
            snapshot.account_open.duration_ms.buckets[1].upper_bound_ms,
            2
        );
        assert_eq!(snapshot.account_open.duration_ms.buckets[1].count, 4);
    }

    #[test]
    fn snapshot_reads_latest_process_probe_counters() {
        use std::sync::atomic::{AtomicU64, Ordering};

        // Register the real process-wide reader in an isolated test process so
        // neither earlier registrations nor later snapshots can interfere.
        const CHILD: &str = "MDK_SQLCIPHER_PROBE_COUNTER_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "app_telemetry::tests::snapshot_reads_latest_process_probe_counters",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed"),
                "the isolated snapshot test must actually execute"
            );
            return;
        }

        static RUNS: AtomicU64 = AtomicU64::new(7);
        static SKIPS: AtomicU64 = AtomicU64::new(11);
        fn process_counters() -> (u64, u64) {
            (RUNS.load(Ordering::SeqCst), SKIPS.load(Ordering::SeqCst))
        }
        hand_in_sqlcipher_probe_counters(process_counters);
        let telemetry = AppPerformanceTelemetry::default();
        let first = telemetry.snapshot();
        assert_eq!(
            (
                first.sqlcipher_migration_probe_runs,
                first.sqlcipher_migration_probe_skips
            ),
            (7, 11)
        );

        RUNS.store(13, Ordering::SeqCst);
        SKIPS.store(29, Ordering::SeqCst);
        for recorder in [telemetry.clone(), AppPerformanceTelemetry::default()] {
            let latest = recorder.snapshot();
            assert_eq!(
                (
                    latest.sqlcipher_migration_probe_runs,
                    latest.sqlcipher_migration_probe_skips
                ),
                (13, 29)
            );
        }
        // Snapshots are values; fetching the latest counts does not rewrite a prior sample.
        assert_eq!(
            (
                first.sqlcipher_migration_probe_runs,
                first.sqlcipher_migration_probe_skips
            ),
            (7, 11)
        );
    }

    #[test]
    fn records_account_open_stage_operations() {
        let telemetry = AppPerformanceTelemetry::default();
        for (operation, duration_ms) in [
            (AppPerformanceOperation::AccountWorkerReadiness, 10),
            (AppPerformanceOperation::AccountSessionOpen, 120),
            (AppPerformanceOperation::AccountGroupHydration, 80),
            (AppPerformanceOperation::AccountProfileLoad, 15),
            (
                AppPerformanceOperation::AccountBootstrapRelayAndFollowPublish,
                55,
            ),
            (AppPerformanceOperation::AccountDefaultProfilePublish, 35),
            (AppPerformanceOperation::AccountInitialKeyPackagePublish, 25),
            (AppPerformanceOperation::AccountInitialSyncOverlap, 0),
            (AppPerformanceOperation::AccountSetupIdentityLocal, 1),
            (AppPerformanceOperation::AccountSetupStorageLocal, 2),
            (AppPerformanceOperation::AccountSetupProfileLocal, 3),
            (AppPerformanceOperation::AccountSetupKeyPackageLocal, 4),
            (AppPerformanceOperation::AccountSetupLocalReadyHandoff, 5),
            (AppPerformanceOperation::AccountSetupNetworkReady, 6),
        ] {
            telemetry.record(operation, Duration::from_millis(duration_ms), true);
        }

        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.account_worker_readiness.duration_ms.sum_ms, 10);
        assert_eq!(snapshot.account_session_open.successes, 1);
        assert_eq!(snapshot.account_session_open.duration_ms.sum_ms, 120);
        assert_eq!(snapshot.account_group_hydration.successes, 1);
        assert_eq!(snapshot.account_group_hydration.duration_ms.sum_ms, 80);
        assert_eq!(snapshot.account_profile_load.successes, 1);
        assert_eq!(snapshot.account_profile_load.duration_ms.sum_ms, 15);
        assert_eq!(
            snapshot
                .account_bootstrap_relay_and_follow_publish
                .duration_ms
                .sum_ms,
            55
        );
        assert_eq!(
            snapshot.account_default_profile_publish.duration_ms.sum_ms,
            35
        );
        assert_eq!(
            snapshot
                .account_initial_key_package_publish
                .duration_ms
                .sum_ms,
            25
        );
        assert_eq!(snapshot.account_initial_sync_overlap.successes, 1);
        assert_eq!(snapshot.account_initial_sync_overlap.duration_ms.sum_ms, 0);
        assert_eq!(snapshot.account_setup_identity_local.duration_ms.sum_ms, 1);
        assert_eq!(snapshot.account_setup_storage_local.duration_ms.sum_ms, 2);
        assert_eq!(snapshot.account_setup_profile_local.duration_ms.sum_ms, 3);
        assert_eq!(
            snapshot.account_setup_key_package_local.duration_ms.sum_ms,
            4
        );
        assert_eq!(
            snapshot
                .account_setup_local_ready_handoff
                .duration_ms
                .sum_ms,
            5
        );
        assert_eq!(snapshot.account_setup_network_ready.duration_ms.sum_ms, 6);
    }

    #[test]
    fn records_each_group_create_stage() {
        let telemetry = AppPerformanceTelemetry::default();
        let operations = [
            AppPerformanceOperation::GroupCreateQueueWait,
            AppPerformanceOperation::GroupCreateKeyPackageLookup,
            AppPerformanceOperation::GroupMemberKeyPackagePrewarm,
            AppPerformanceOperation::GroupCreateKeyPackageNetworkResolution,
            AppPerformanceOperation::GroupCreateImagePreprocess,
            AppPerformanceOperation::GroupCreateImageUpload,
            AppPerformanceOperation::GroupCreateMlsPreparePersist,
            AppPerformanceOperation::GroupCreatePendingWelcomeIndex,
            AppPerformanceOperation::GroupCreateWelcomePublish,
            AppPerformanceOperation::GroupCreateLocalProjectionSave,
            AppPerformanceOperation::GroupCreateResponseHandoff,
            AppPerformanceOperation::GroupCreateSubscriptionRefresh,
            AppPerformanceOperation::GroupCreatePostMutationCatchUp,
            AppPerformanceOperation::GroupCreateTotalCallerLatency,
        ];
        for (index, operation) in operations.into_iter().enumerate() {
            telemetry.record(operation, Duration::from_millis(index as u64 + 1), true);
        }

        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.group_create_key_package_cache_reuse.attempts, 0);
        for (index, stage) in [
            snapshot.group_create_queue_wait,
            snapshot.group_create_key_package_lookup,
            snapshot.group_member_key_package_prewarm,
            snapshot.group_create_key_package_network_resolution,
            snapshot.group_create_image_preprocess,
            snapshot.group_create_image_upload,
            snapshot.group_create_mls_prepare_persist,
            snapshot.group_create_pending_welcome_index,
            snapshot.group_create_welcome_publish,
            snapshot.group_create_local_projection_save,
            snapshot.group_create_response_handoff,
            snapshot.group_create_subscription_refresh,
            snapshot.group_create_post_mutation_catch_up,
            snapshot.group_create_total_caller_latency,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(stage.attempts, 1);
            assert_eq!(stage.successes, 1);
            assert_eq!(stage.duration_ms.sample_count(), 1);
            assert_eq!(stage.duration_ms.sum_ms, index as u64 + 1);
        }
    }

    #[test]
    fn records_group_accept_invite_operation() {
        let failure = SyncFailureClassification::new(
            SyncFailureStage::AccountWorker,
            SyncErrorClass::Timeout,
        );
        macro_rules! check_classified {
            ($($operation:ident => $field:ident),+ $(,)?) => {$(
                let telemetry = AppPerformanceTelemetry::default();
                telemetry.record_classified_result(
                    AppPerformanceOperation::$operation,
                    Duration::from_millis(30),
                    None,
                );
                telemetry.record_classified_result(
                    AppPerformanceOperation::$operation,
                    Duration::from_millis(70),
                    Some(failure),
                );
                let operation = telemetry.snapshot().$field;
                assert_eq!((operation.attempts, operation.successes, operation.failures), (2, 1, 1));
                assert_eq!(operation.failure_classifications, vec![SyncFailureCount { classification: failure, count: 1 }]);
                assert_eq!(operation.duration_ms.sample_count(), 2);
                assert_eq!(operation.duration_ms.sum_ms, 100);
            )+};
        }
        check_classified! {
            GroupAcceptInvite => group_accept_invite,
            AccountOpen => account_open,
            AccountSync => account_sync,
            AccountCatchUp => account_catch_up,
        }
    }

    /// Every media phase is retained as an aggregate operation with no dynamic
    /// classification surface.
    #[test]
    fn records_each_media_download_phase_without_dynamic_labels() {
        let telemetry = AppPerformanceTelemetry::default();
        for (operation, duration_ms) in [
            (AppPerformanceOperation::MediaDownloadQueueWait, 1),
            (AppPerformanceOperation::MediaDownloadPreparation, 2),
            (AppPerformanceOperation::MediaDownloadHostSetup, 3),
            (AppPerformanceOperation::MediaDownloadResponseHeaders, 4),
            (AppPerformanceOperation::MediaDownloadFirstByte, 5),
            (AppPerformanceOperation::MediaDownloadBodyTransfer, 6),
            (AppPerformanceOperation::MediaDownloadLocatorFailover, 7),
            (AppPerformanceOperation::MediaDownloadCiphertextVerify, 8),
            (AppPerformanceOperation::MediaDownloadDecrypt, 9),
            (AppPerformanceOperation::MediaDownloadPlaintextVerify, 10),
        ] {
            telemetry.record(operation, Duration::from_millis(duration_ms), true);
        }

        let snapshot = telemetry.snapshot();
        for (index, phase) in [
            snapshot.media_download_queue_wait,
            snapshot.media_download_preparation,
            snapshot.media_download_host_setup,
            snapshot.media_download_response_headers,
            snapshot.media_download_first_byte,
            snapshot.media_download_body_transfer,
            snapshot.media_download_locator_failover,
            snapshot.media_download_ciphertext_verify,
            snapshot.media_download_decrypt,
            snapshot.media_download_plaintext_verify,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(phase.attempts, 1);
            assert_eq!(phase.successes, 1);
            assert_eq!(phase.failures, 0);
            assert_eq!(phase.duration_ms.sample_count(), 1);
            assert_eq!(phase.duration_ms.sum_ms, index as u64 + 1);
        }
    }

    #[test]
    fn records_each_closed_host_performance_operation() {
        let telemetry = AppPerformanceTelemetry::default();
        for (operation, duration_ms, outcome) in [
            (
                HostPerformanceOperation::SplashReady,
                100,
                HostPerformanceOutcome::Success,
            ),
            (
                HostPerformanceOperation::ForegroundLocalReady,
                200,
                HostPerformanceOutcome::Success,
            ),
        ] {
            telemetry.record_host_performance(
                operation,
                Duration::from_millis(duration_ms),
                outcome,
            );
        }

        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.host_splash_ready.successes, 1);
        assert_eq!(snapshot.host_splash_ready.duration_ms.sum_ms, 100);
        assert_eq!(snapshot.host_foreground_local_ready.successes, 1);
        assert_eq!(snapshot.host_foreground_local_ready.duration_ms.sum_ms, 200);
    }

    #[cfg(feature = "product-analytics-export")]
    #[test]
    fn performance_recording_forwards_only_reviewed_product_operations() {
        use crate::product_analytics::fixtures::{configured, grant};
        use AppPerformanceOperation as Op;

        for (operation, event, name) in [
            (Op::AppStart, "mdk_runtime_summary", "startup"),
            (Op::AccountOpen, "mdk_storage_summary", "open"),
            (
                Op::AccountSetupNetworkReady,
                "mdk_account_summary",
                "network_ready",
            ),
            (
                Op::AccountSetupKeyPackageLocal,
                "mdk_key_package_summary",
                "generate",
            ),
            (
                Op::AccountDefaultProfilePublish,
                "mdk_account_summary",
                "profile_update",
            ),
            (
                Op::GroupCreateTotalCallerLatency,
                "mdk_group_summary",
                "create",
            ),
            (Op::GroupInviteMembers, "mdk_group_summary", "invite"),
            (Op::GroupAcceptInvite, "mdk_group_summary", "accept_invite"),
            (Op::GroupPromoteAdmin, "mdk_group_summary", "promote_admin"),
            (Op::MediaUpload, "mdk_media_summary", "upload"),
            (Op::MediaDownload, "mdk_media_summary", "download"),
            (
                Op::GroupCreateImageUpload,
                "mdk_media_summary",
                "group_image",
            ),
            (
                Op::AccountWorkerReadiness,
                "mdk_runtime_summary",
                "readiness",
            ),
            (
                Op::HostForegroundLocalReady,
                "mdk_runtime_summary",
                "readiness",
            ),
            (
                Op::AccountTransportActivation,
                "mdk_connectivity_summary",
                "connect",
            ),
            (
                Op::AccountGroupHydration,
                "mdk_recovery_summary",
                "hydration",
            ),
            (
                Op::GroupCreateWelcomePublish,
                "mdk_welcome_summary",
                "publish",
            ),
            (
                Op::GroupInviteWelcomePublish,
                "mdk_welcome_summary",
                "publish",
            ),
            (
                Op::MediaDownloadLocatorFailover,
                "mdk_media_summary",
                "failover",
            ),
            (
                Op::MediaDownloadCiphertextVerify,
                "mdk_media_summary",
                "integrity",
            ),
            (
                Op::MediaDownloadPlaintextVerify,
                "mdk_media_summary",
                "integrity",
            ),
            (Op::MediaDownloadDecrypt, "mdk_media_summary", "decrypt"),
            // An internal substage must not duplicate the canonical product operation.
            (Op::AccountSetupLocalReadyHandoff, "", ""),
        ] {
            for success in [true, false] {
                let (collector, clock) = configured();
                grant(&collector);
                clock
                    .mono
                    .store(1_000, std::sync::atomic::Ordering::Relaxed);
                let telemetry = AppPerformanceTelemetry::with_product_analytics(collector.clone());
                let recorder = crate::PerformanceRecorder::from(&telemetry);
                if matches!(operation, Op::AccountOpen | Op::GroupAcceptInvite) {
                    recorder.record_classified_result(
                        operation,
                        Duration::from_millis(50),
                        (!success).then_some(SyncFailureClassification::UNKNOWN),
                    );
                } else {
                    recorder.record(operation, Duration::from_millis(50), success);
                }
                let payloads: Vec<_> = collector
                    .test_payloads()
                    .into_iter()
                    .filter(|row| row["props"]["unit"] == "attempt")
                    .collect();
                let suppressed = name.is_empty()
                    || (success
                        && matches!(
                            operation,
                            Op::MediaDownloadCiphertextVerify
                                | Op::MediaDownloadPlaintextVerify
                                | Op::MediaDownloadDecrypt
                        ));
                if suppressed {
                    assert!(
                        payloads.is_empty(),
                        "{operation:?}: only the canonical operation reports product activity"
                    );
                } else {
                    assert_eq!(payloads.len(), 1, "{operation:?}");
                    let row = &payloads[0];
                    assert_eq!(row["eventName"], event, "{operation:?}");
                    assert_eq!(row["props"]["operation"], name, "{operation:?}");
                    assert_eq!(
                        row["props"]["outcome"],
                        if success { "success" } else { "failure" }
                    );
                    assert_eq!(row["props"]["duration_bucket"], "le_50ms");
                    assert_eq!(row["props"]["count_bucket"], "1");
                    assert!(row["props"].get("media_kind").is_none());
                }
            }
        }
    }

    #[cfg(feature = "product-analytics-export")]
    #[test]
    fn media_recording_forwards_closed_kinds_without_raw_mime_values() {
        use crate::product_analytics::fixtures::{configured, grant};
        use AppPerformanceOperation as Op;

        for (operation, name) in [
            (Op::MediaUpload, "upload"),
            (Op::MediaDownload, "download"),
            (Op::GroupCreateImageUpload, "group_image"),
        ] {
            for (mime, kind) in [
                ("image/private-format;name=secret", "image"),
                ("video/private-format;name=secret", "video"),
                ("audio/private-format;name=secret", "audio"),
                ("application/pdf", "document"),
                ("text/private-format;name=secret", "document"),
                ("application/private-format;name=secret", "other"),
            ] {
                let (collector, clock) = configured();
                grant(&collector);
                clock
                    .mono
                    .store(1_000, std::sync::atomic::Ordering::Relaxed);
                let telemetry = AppPerformanceTelemetry::with_product_analytics(collector.clone());
                let recorder = crate::PerformanceRecorder::from(&telemetry);
                for success in [true, false] {
                    recorder.record_media(operation, Duration::from_millis(25), success, mime);
                }
                let payloads: Vec<_> = collector
                    .test_payloads()
                    .into_iter()
                    .filter(|row| row["props"]["unit"] == "attempt")
                    .collect();
                assert_eq!(payloads.len(), 2, "{operation:?}: {mime}");
                let mut outcomes = Vec::new();
                for row in &payloads {
                    assert_eq!(row["eventName"], "mdk_media_summary");
                    assert_eq!(row["props"]["operation"], name);
                    assert_eq!(row["props"]["media_kind"], kind);
                    assert_eq!(row["props"]["duration_bucket"], "le_25ms");
                    assert_eq!(row["props"]["count_bucket"], "1");
                    assert!(!row.to_string().contains("private-format"));
                    assert!(!row.to_string().contains("secret"));
                    outcomes.push(row["props"]["outcome"].as_str().unwrap());
                }
                outcomes.sort_unstable();
                assert_eq!(outcomes, ["failure", "success"]);
                let snapshot = telemetry.snapshot();
                let expected = match operation {
                    Op::MediaUpload => [2, 0, 0],
                    Op::MediaDownload => [0, 2, 0],
                    Op::GroupCreateImageUpload => [0, 0, 2],
                    _ => unreachable!(),
                };
                assert_eq!(
                    [
                        snapshot.media_upload.attempts,
                        snapshot.media_download.attempts,
                        snapshot.group_create_image_upload.attempts,
                    ],
                    expected,
                    "product reporting must preserve each operation's counters"
                );
            }
        }
    }

    #[cfg(feature = "product-analytics-export")]
    #[test]
    fn classified_sync_recording_forwards_bounded_failure_attributes() {
        use crate::product_analytics::fixtures::{configured, grant};
        use SyncErrorClass as Class;
        use SyncFailureStage as Stage;

        // These are emitted values, not enum getter witnesses: each pair passes
        // through the recorder, collector admission and serialized payload.
        for (stage, class, stage_name, class_name) in [
            (
                Stage::TransportActivation,
                Class::Timeout,
                "transport_activation",
                "timeout",
            ),
            (
                Stage::GroupSubscriptionSync,
                Class::TransportClosed,
                "group_subscription_sync",
                "transport_closed",
            ),
            (
                Stage::RelayReceive,
                Class::RelayDirectory,
                "relay_receive",
                "relay_directory",
            ),
            (
                Stage::CgkaIngest,
                Class::Protocol,
                "cgka_ingest",
                "protocol",
            ),
            (
                Stage::StatePersist,
                Class::Crypto,
                "state_persist",
                "crypto",
            ),
            (
                Stage::AccountWorker,
                Class::Storage,
                "account_worker",
                "storage",
            ),
            (
                Stage::Unknown,
                Class::StorageBusy,
                "unknown",
                "storage_busy",
            ),
            (
                Stage::StatePersist,
                Class::StorageCorruption,
                "state_persist",
                "storage_corruption",
            ),
            (
                Stage::StatePersist,
                Class::StorageCapacity,
                "state_persist",
                "storage_capacity",
            ),
            (
                Stage::AccountWorker,
                Class::Cancelled,
                "account_worker",
                "cancelled",
            ),
            (Stage::Unknown, Class::Unknown, "unknown", "unknown"),
        ] {
            for (operation, name) in [
                (AppPerformanceOperation::AccountSync, "background"),
                (AppPerformanceOperation::AccountCatchUp, "foreground"),
            ] {
                let (collector, clock) = configured();
                grant(&collector);
                clock
                    .mono
                    .store(1_000, std::sync::atomic::Ordering::Relaxed);
                let telemetry = AppPerformanceTelemetry::with_product_analytics(collector.clone());
                let recorder = crate::PerformanceRecorder::from(&telemetry);
                recorder.record_classified_result(operation, Duration::from_millis(50), None);
                recorder.record_classified_result(
                    operation,
                    Duration::from_millis(50),
                    Some(SyncFailureClassification::new(stage, class)),
                );
                let payloads: Vec<_> = collector
                    .test_payloads()
                    .into_iter()
                    .filter(|row| row["eventName"] == "mdk_sync_summary")
                    .collect();
                assert_eq!(payloads.len(), 2);
                let failure = payloads
                    .iter()
                    .find(|row| row["props"]["outcome"] == "failure")
                    .unwrap();
                assert_eq!(failure["props"]["operation"], name);
                assert_eq!(failure["props"]["failure_stage"], stage_name);
                assert_eq!(failure["props"]["error_class"], class_name);
                assert_eq!(failure["props"]["duration_bucket"], "le_50ms");
                assert_eq!(failure["props"]["count_bucket"], "1");
                let success = payloads
                    .iter()
                    .find(|row| row["props"]["outcome"] == "success")
                    .unwrap();
                assert_eq!(success["props"]["operation"], name);
                assert!(success["props"].get("failure_stage").is_none());
                assert!(success["props"].get("error_class").is_none());
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bounded_advisory_step_returns_the_value_and_records_success() {
        let telemetry = AppPerformanceTelemetry::default();
        let value =
            bounded_advisory_step(&telemetry, Duration::from_secs(5), "test_step", async { 7 })
                .await;
        assert_eq!(value, Some(7));
        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.account_setup_advisory_step.attempts, 1);
        assert_eq!(snapshot.account_setup_advisory_step.successes, 1);
        assert_eq!(snapshot.account_setup_advisory_step.failures, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_advisory_step_caps_a_stalled_future_and_records_the_cap() {
        use std::future::Future;
        use std::task::Poll;

        let telemetry = AppPerformanceTelemetry::default();
        let step = bounded_advisory_step(
            &telemetry,
            Duration::from_millis(50),
            "test_step",
            std::future::pending::<()>(),
        );
        tokio::pin!(step);
        // Poll first so the timeout starts before the paused clock advances.
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(step.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        tokio::time::advance(Duration::from_millis(49)).await;
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(step.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert_eq!(telemetry.snapshot().account_setup_advisory_step.attempts, 0);
        tokio::time::advance(Duration::from_millis(1)).await;
        let Poll::Ready(value) =
            std::future::poll_fn(|cx| Poll::Ready(step.as_mut().poll(cx))).await
        else {
            panic!("the selected 50ms cap must complete the pending step");
        };
        assert_eq!(value, None);
        let snapshot = telemetry.snapshot();
        assert_eq!(snapshot.account_setup_advisory_step.attempts, 1);
        assert_eq!(snapshot.account_setup_advisory_step.successes, 0);
        assert_eq!(snapshot.account_setup_advisory_step.failures, 1);
    }
}

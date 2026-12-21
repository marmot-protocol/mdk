//! Opt-in relay-telemetry exporter.
//!
//! This is the final stage of the export pipeline in
//! `docs/marmot-architecture/relay-observability.md`: only when the user has
//! opted in, it polls the relay-plane [`RelayTelemetryRollup`], resolves opaque
//! relay indices to relay-URL labels at the export boundary, maps the result to
//! a privacy-safe OTLP metric batch, and pushes it to a first-party
//! Marmot-operated collector over TLS.
//!
//! ## Privacy contract, enforced structurally here
//!
//! - **Opt-in, off by default (req. 1).** [`RelayTelemetryExporter::new`]
//!   is the single construction gate: it returns `None` unless export is
//!   enabled and a full metrics URL, bearer token, and resource metadata are
//!   configured. No exporter, no resolution, no push.
//! - **Labels are structurally bounded.** The export batch is a flat list of
//!   [`ExportMetricPoint`]s. Relay points can carry only `relay`; account
//!   sync/catch-up and invite-acceptance failures carry only closed `failure_stage`
//!   and `error_class` enums. There is deliberately no field for an
//!   account, member, device, group, subscription, pubkey, message, event, or
//!   IP value, so a forbidden label cannot be attached.
//! - **Aggregate only (req. 4).** Point values are monotonic counters, gauges,
//!   or fixed-bucket cumulative histograms — never per-event or per-timestamp
//!   rows.
//!
//! `otlp-export` enables OTLP wire encoding and HTTP push. The privacy mapping
//! ([`build_export_batch`]) and opt-in gate stay in the default build.

use transport_nostr_adapter::{DurationHistogramSnapshot, RelayIndex, RelayLabelResolution};

#[cfg(feature = "app-performance-telemetry")]
use crate::app_telemetry::AppPerformanceOperationSnapshot;
use crate::app_telemetry::{AppPerformanceSnapshot, SyncFailureClassification};
use crate::export_config::RelayTelemetryExportConfig;
use transport_nostr::{EngineReorgMetrics, MarmotRelayPlane, RelayTelemetryRollup};

#[cfg(feature = "otlp-export")]
use crate::app_telemetry::AppPerformanceTelemetry;
#[cfg(feature = "otlp-export")]
use rand::{RngCore, rngs::OsRng};
#[cfg(feature = "otlp-export")]
use std::time::{Duration, Instant};

#[cfg(feature = "otlp-export")]
const EXPORT_MAX_ATTEMPTS: usize = 4;
#[cfg(feature = "otlp-export")]
const EXPORT_MAX_RETRY_BASE_DELAY_MS: u128 = 1_000;
#[cfg(feature = "otlp-export")]
const EXPORT_MIN_RETRY_BASE_DELAY_MS: u128 = 50;
#[cfg(feature = "otlp-export")]
const EXPORT_JITTER_MAX_MS: u128 = 10_000;

/// Metric names, matching the catalogue in `relay-observability.md`.
pub mod metric_names {
    /// Per-relay first-event latency histogram.
    pub const FIRST_EVENT_LATENCY: &str = "relay_first_event_latency_ms";
    /// Per-relay EOSE latency histogram.
    pub const EOSE_LATENCY: &str = "relay_eose_latency_ms";
    /// Per-relay total delivered copies (monotonic).
    pub const DELIVERY_COUNT: &str = "relay_delivery_count";
    /// Per-relay corroborating (non-first) copies (monotonic).
    pub const REDUNDANT_COUNT: &str = "relay_redundant_count";
    /// Per-relay fraction of copies that arrived first (gauge).
    pub const FIRST_DELIVERER_RATE: &str = "relay_first_deliverer_rate";
    /// Population-level cross-relay arrival spread histogram (no relay label).
    pub const CROSS_RELAY_SPREAD: &str = "cross_relay_spread_ms";
    /// Device-wide relay connection attempts (monotonic).
    pub const CONNECTION_ATTEMPTS: &str = "relay_connection_attempts";
    /// Device-wide successful relay connections (monotonic).
    pub const CONNECTION_SUCCESSES: &str = "relay_connection_successes";
    /// Device-wide publish attempts (monotonic).
    pub const PUBLISH_ATTEMPTS: &str = "relay_publish_attempts";
    /// Device-wide accepted publishes (monotonic).
    pub const PUBLISH_SUCCESSES: &str = "relay_publish_successes";
    /// Device-wide failed publishes (monotonic).
    pub const PUBLISH_FAILURES: &str = "relay_publish_failures";
    /// Device-wide publishes dropped by their caller in flight (monotonic).
    pub const PUBLISH_CANCELLATIONS: &str = "relay_publish_cancellations";
    /// Device-wide NIP-77 reconciliation passes, inbox and group (monotonic).
    pub const RECONCILIATION_ATTEMPTS: &str = "relay_reconciliation_attempts";
    /// Device-wide group reconciliation passes that returned nothing because
    /// no time order covered the missing history (monotonic).
    pub const RECONCILIATION_ORDER_UNPROVEN_PASSES: &str =
        "relay_reconciliation_order_unproven_passes";
    /// Device-wide account activations whose every REQ reached every relay
    /// (monotonic).
    pub const ACCOUNT_ACTIVATIONS_FULL: &str = "relay_account_activations_full";
    /// Device-wide account activations that succeeded while some relay owed
    /// or refused a REQ (monotonic).
    pub const ACCOUNT_ACTIVATIONS_DEGRADED: &str = "relay_account_activations_degraded";
    /// Device-wide account activations that failed and rolled back (monotonic).
    pub const ACCOUNT_ACTIVATIONS_FAILED: &str = "relay_account_activations_failed";
    /// Device-wide group syncs whose REQs all reached every relay (monotonic).
    pub const GROUP_SYNCS_FULL: &str = "relay_group_syncs_full";
    /// Device-wide group syncs that succeeded while some relay owed or refused
    /// a REQ (monotonic).
    pub const GROUP_SYNCS_DEGRADED: &str = "relay_group_syncs_degraded";
    /// Device-wide group syncs whose REQs failed (monotonic).
    pub const GROUP_SYNCS_FAILED: &str = "relay_group_syncs_failed";
    /// Device-wide read-back REQs sent for a pending commit, one per relay
    /// asked (monotonic).
    pub const READ_BACK_REQUESTS: &str = "relay_read_back_requests";
    /// Device-wide relays that returned a pending commit's exact event to a
    /// read-back (monotonic).
    pub const READ_BACK_FOUND: &str = "relay_read_back_found";
    /// Engine settle episodes (monotonic).
    pub const SETTLES: &str = "relay_settles";
    /// Engine post-settle reorgs (monotonic).
    pub const POST_SETTLE_REORGS: &str = "relay_post_settle_reorgs";
    /// Engine derived reorg rate (gauge).
    pub const OBSERVED_REORG_RATE: &str = "relay_observed_reorg_rate";
    /// Engine reorg-lateness histogram (ms).
    pub const REORG_LATENESS: &str = "relay_reorg_lateness_ms";
    /// Population-level distinct messages observed.
    pub const MESSAGE_OBSERVED: &str = "message_observed";
    /// Population-level messages corroborated by at least two relays.
    pub const MESSAGE_CORROBORATED: &str = "message_corroborated";
    /// Population-level messages seen on exactly one relay.
    pub const MESSAGE_SINGLE_SOURCE: &str = "message_single_source";

    // Keep each public name next to the snapshot field it exports, in wire order.
    macro_rules! app_metrics {
        ($(
            $field:ident => $prefix:literal,
                $(#[$duration_doc:meta])* $duration:ident,
                $(#[$attempts_doc:meta])* $attempts:ident,
                $(#[$successes_doc:meta])* $successes:ident,
                $(#[$failures_doc:meta])* $failures:ident;
        )+) => {
            $(
                $(#[$duration_doc])*
                pub const $duration: &str = concat!($prefix, "_duration_ms");
                $(#[$attempts_doc])*
                pub const $attempts: &str = concat!($prefix, "_attempts");
                $(#[$successes_doc])*
                pub const $successes: &str = concat!($prefix, "_successes");
                $(#[$failures_doc])*
                pub const $failures: &str = concat!($prefix, "_failures");
            )+

            #[cfg(feature = "app-performance-telemetry")]
            pub(super) fn append_operations(
                points: &mut Vec<super::ExportMetricPoint>,
                snapshot: &super::AppPerformanceSnapshot,
            ) {
                $(
                    super::append_app_operation_points(
                        points,
                        &snapshot.$field,
                        [$duration, $attempts, $successes, $failures],
                    );
                )+
            }
        };
    }

    app_metrics! {
        app_start => "app_start",
            /// App startup duration histogram.
            APP_START_DURATION,
            /// App startup attempts.
            APP_START_ATTEMPTS,
            /// Successful app startups.
            APP_START_SUCCESSES,
            /// Failed app startups.
            APP_START_FAILURES;
        directory_subscription_sync => "app_directory_subscription_sync",
            /// Directory subscription sync duration histogram.
            APP_DIRECTORY_SUBSCRIPTION_SYNC_DURATION,
            /// Directory subscription sync attempts.
            APP_DIRECTORY_SUBSCRIPTION_SYNC_ATTEMPTS,
            /// Successful directory subscription syncs.
            APP_DIRECTORY_SUBSCRIPTION_SYNC_SUCCESSES,
            /// Failed directory subscription syncs.
            APP_DIRECTORY_SUBSCRIPTION_SYNC_FAILURES;
        account_reconcile => "app_account_reconcile",
            /// Account reconcile duration histogram.
            APP_ACCOUNT_RECONCILE_DURATION,
            /// Account reconcile attempts.
            APP_ACCOUNT_RECONCILE_ATTEMPTS,
            /// Successful account reconciles.
            APP_ACCOUNT_RECONCILE_SUCCESSES,
            /// Failed account reconciles.
            APP_ACCOUNT_RECONCILE_FAILURES;
        account_open => "app_account_open",
            /// Per-account open duration histogram.
            APP_ACCOUNT_OPEN_DURATION,
            /// Per-account open attempts.
            APP_ACCOUNT_OPEN_ATTEMPTS,
            /// Successful account opens.
            APP_ACCOUNT_OPEN_SUCCESSES,
            /// Failed account opens.
            APP_ACCOUNT_OPEN_FAILURES;
        account_worker_readiness => "app_account_worker_readiness",
                    APP_ACCOUNT_WORKER_READINESS_DURATION,
                    APP_ACCOUNT_WORKER_READINESS_ATTEMPTS,
                    APP_ACCOUNT_WORKER_READINESS_SUCCESSES,
                    APP_ACCOUNT_WORKER_READINESS_FAILURES;
        account_session_open => "app_account_session_open",
            /// Engine session open (storage + engine build + hydration) duration histogram.
            APP_ACCOUNT_SESSION_OPEN_DURATION,
                    APP_ACCOUNT_SESSION_OPEN_ATTEMPTS,
                    APP_ACCOUNT_SESSION_OPEN_SUCCESSES,
                    APP_ACCOUNT_SESSION_OPEN_FAILURES;
        account_group_hydration => "app_account_group_hydration",
            /// Stored-group hydration duration histogram (inside session open).
            APP_ACCOUNT_GROUP_HYDRATION_DURATION,
                    APP_ACCOUNT_GROUP_HYDRATION_ATTEMPTS,
                    APP_ACCOUNT_GROUP_HYDRATION_SUCCESSES,
                    APP_ACCOUNT_GROUP_HYDRATION_FAILURES;
        account_profile_load => "app_account_profile_load",
            /// Shared startup profile load duration histogram.
            APP_ACCOUNT_PROFILE_LOAD_DURATION,
                    APP_ACCOUNT_PROFILE_LOAD_ATTEMPTS,
                    APP_ACCOUNT_PROFILE_LOAD_SUCCESSES,
                    APP_ACCOUNT_PROFILE_LOAD_FAILURES;
        account_transport_activation => "app_account_transport_activation",
                    APP_ACCOUNT_TRANSPORT_ACTIVATION_DURATION,
                    APP_ACCOUNT_TRANSPORT_ACTIVATION_ATTEMPTS,
                    APP_ACCOUNT_TRANSPORT_ACTIVATION_SUCCESSES,
                    APP_ACCOUNT_TRANSPORT_ACTIVATION_FAILURES;
        account_subscription_registration => "app_account_subscription_registration",
                    APP_ACCOUNT_SUBSCRIPTION_REGISTRATION_DURATION,
                    APP_ACCOUNT_SUBSCRIPTION_REGISTRATION_ATTEMPTS,
                    APP_ACCOUNT_SUBSCRIPTION_REGISTRATION_SUCCESSES,
                    APP_ACCOUNT_SUBSCRIPTION_REGISTRATION_FAILURES;
        account_catch_up => "app_account_catch_up",
            /// Multi-account catch-up duration histogram.
            APP_ACCOUNT_CATCH_UP_DURATION,
            /// Multi-account catch-up attempts.
            APP_ACCOUNT_CATCH_UP_ATTEMPTS,
            /// Successful multi-account catch-ups.
            APP_ACCOUNT_CATCH_UP_SUCCESSES,
            /// Failed multi-account catch-ups.
            APP_ACCOUNT_CATCH_UP_FAILURES;
        account_sync => "app_account_sync",
            /// Per-account sync duration histogram.
            APP_ACCOUNT_SYNC_DURATION,
            /// Per-account sync attempts.
            APP_ACCOUNT_SYNC_ATTEMPTS,
            /// Successful per-account syncs.
            APP_ACCOUNT_SYNC_SUCCESSES,
            /// Failed per-account syncs.
            APP_ACCOUNT_SYNC_FAILURES;
        account_setup_advisory_step => "app_account_setup_advisory_step",
                    APP_ACCOUNT_SETUP_ADVISORY_STEP_DURATION,
                    APP_ACCOUNT_SETUP_ADVISORY_STEP_ATTEMPTS,
                    APP_ACCOUNT_SETUP_ADVISORY_STEP_SUCCESSES,
                    APP_ACCOUNT_SETUP_ADVISORY_STEP_FAILURES;
        account_bootstrap_relay_and_follow_publish => "app_account_bootstrap_relay_and_follow_publish",
                    APP_ACCOUNT_BOOTSTRAP_RELAY_AND_FOLLOW_PUBLISH_DURATION,
                    APP_ACCOUNT_BOOTSTRAP_RELAY_AND_FOLLOW_PUBLISH_ATTEMPTS,
                    APP_ACCOUNT_BOOTSTRAP_RELAY_AND_FOLLOW_PUBLISH_SUCCESSES,
                    APP_ACCOUNT_BOOTSTRAP_RELAY_AND_FOLLOW_PUBLISH_FAILURES;
        account_default_profile_publish => "app_account_default_profile_publish",
                    APP_ACCOUNT_DEFAULT_PROFILE_PUBLISH_DURATION,
                    APP_ACCOUNT_DEFAULT_PROFILE_PUBLISH_ATTEMPTS,
                    APP_ACCOUNT_DEFAULT_PROFILE_PUBLISH_SUCCESSES,
                    APP_ACCOUNT_DEFAULT_PROFILE_PUBLISH_FAILURES;
        account_initial_key_package_publish => "app_account_initial_key_package_publish",
                    APP_ACCOUNT_INITIAL_KEY_PACKAGE_PUBLISH_DURATION,
                    APP_ACCOUNT_INITIAL_KEY_PACKAGE_PUBLISH_ATTEMPTS,
                    APP_ACCOUNT_INITIAL_KEY_PACKAGE_PUBLISH_SUCCESSES,
                    APP_ACCOUNT_INITIAL_KEY_PACKAGE_PUBLISH_FAILURES;
        account_initial_sync_overlap => "app_account_initial_sync_overlap",
            /// Overlap between initial KeyPackage publication and initial sync. The
            /// setup-priority path emits a successful zero-duration sample to state
            /// that publication completed before sync began.
            APP_ACCOUNT_INITIAL_SYNC_OVERLAP_DURATION,
                    APP_ACCOUNT_INITIAL_SYNC_OVERLAP_ATTEMPTS,
                    APP_ACCOUNT_INITIAL_SYNC_OVERLAP_SUCCESSES,
                    APP_ACCOUNT_INITIAL_SYNC_OVERLAP_FAILURES;
        account_setup_identity_local => "app_account_setup_identity_local",
                    APP_ACCOUNT_SETUP_IDENTITY_LOCAL_DURATION,
                    APP_ACCOUNT_SETUP_IDENTITY_LOCAL_ATTEMPTS,
                    APP_ACCOUNT_SETUP_IDENTITY_LOCAL_SUCCESSES,
                    APP_ACCOUNT_SETUP_IDENTITY_LOCAL_FAILURES;
        account_setup_storage_local => "app_account_setup_storage_local",
                    APP_ACCOUNT_SETUP_STORAGE_LOCAL_DURATION,
                    APP_ACCOUNT_SETUP_STORAGE_LOCAL_ATTEMPTS,
                    APP_ACCOUNT_SETUP_STORAGE_LOCAL_SUCCESSES,
                    APP_ACCOUNT_SETUP_STORAGE_LOCAL_FAILURES;
        account_setup_profile_local => "app_account_setup_profile_local",
                    APP_ACCOUNT_SETUP_PROFILE_LOCAL_DURATION,
                    APP_ACCOUNT_SETUP_PROFILE_LOCAL_ATTEMPTS,
                    APP_ACCOUNT_SETUP_PROFILE_LOCAL_SUCCESSES,
                    APP_ACCOUNT_SETUP_PROFILE_LOCAL_FAILURES;
        account_setup_key_package_local => "app_account_setup_key_package_local",
                    APP_ACCOUNT_SETUP_KEY_PACKAGE_LOCAL_DURATION,
                    APP_ACCOUNT_SETUP_KEY_PACKAGE_LOCAL_ATTEMPTS,
                    APP_ACCOUNT_SETUP_KEY_PACKAGE_LOCAL_SUCCESSES,
                    APP_ACCOUNT_SETUP_KEY_PACKAGE_LOCAL_FAILURES;
        account_setup_local_ready_handoff => "app_account_setup_local_ready_handoff",
                    APP_ACCOUNT_SETUP_LOCAL_READY_HANDOFF_DURATION,
                    APP_ACCOUNT_SETUP_LOCAL_READY_HANDOFF_ATTEMPTS,
                    APP_ACCOUNT_SETUP_LOCAL_READY_HANDOFF_SUCCESSES,
                    APP_ACCOUNT_SETUP_LOCAL_READY_HANDOFF_FAILURES;
        account_setup_network_ready => "app_account_setup_network_ready",
                    APP_ACCOUNT_SETUP_NETWORK_READY_DURATION,
                    APP_ACCOUNT_SETUP_NETWORK_READY_ATTEMPTS,
                    APP_ACCOUNT_SETUP_NETWORK_READY_SUCCESSES,
                    APP_ACCOUNT_SETUP_NETWORK_READY_FAILURES;
        outbound_message_queue_wait => "app_outbound_message_queue_wait",
            /// Send command admission and worker queue wait.
            APP_OUTBOUND_MESSAGE_QUEUE_WAIT_DURATION,
                    APP_OUTBOUND_MESSAGE_QUEUE_WAIT_ATTEMPTS,
                    APP_OUTBOUND_MESSAGE_QUEUE_WAIT_SUCCESSES,
                    APP_OUTBOUND_MESSAGE_QUEUE_WAIT_FAILURES;
        outbound_message_local_projection => "app_outbound_message_local_projection",
                    APP_OUTBOUND_MESSAGE_LOCAL_PROJECTION_DURATION,
                    APP_OUTBOUND_MESSAGE_LOCAL_PROJECTION_ATTEMPTS,
                    APP_OUTBOUND_MESSAGE_LOCAL_PROJECTION_SUCCESSES,
                    APP_OUTBOUND_MESSAGE_LOCAL_PROJECTION_FAILURES;
        outbound_message_local_accept => "app_outbound_message_local_accept",
                    APP_OUTBOUND_MESSAGE_LOCAL_ACCEPT_DURATION,
                    APP_OUTBOUND_MESSAGE_LOCAL_ACCEPT_ATTEMPTS,
                    APP_OUTBOUND_MESSAGE_LOCAL_ACCEPT_SUCCESSES,
                    APP_OUTBOUND_MESSAGE_LOCAL_ACCEPT_FAILURES;
        outbound_message_publish => "app_outbound_message_publish",
                    APP_OUTBOUND_MESSAGE_PUBLISH_DURATION,
                    APP_OUTBOUND_MESSAGE_PUBLISH_ATTEMPTS,
                    APP_OUTBOUND_MESSAGE_PUBLISH_SUCCESSES,
                    APP_OUTBOUND_MESSAGE_PUBLISH_FAILURES;
        outbound_message_response => "app_outbound_message_response",
                    APP_OUTBOUND_MESSAGE_RESPONSE_DURATION,
                    APP_OUTBOUND_MESSAGE_RESPONSE_ATTEMPTS,
                    APP_OUTBOUND_MESSAGE_RESPONSE_SUCCESSES,
                    APP_OUTBOUND_MESSAGE_RESPONSE_FAILURES;
        host_outbound_message_visible => "app_host_outbound_message_visible",
                    APP_HOST_OUTBOUND_MESSAGE_VISIBLE_DURATION,
                    APP_HOST_OUTBOUND_MESSAGE_VISIBLE_ATTEMPTS,
                    APP_HOST_OUTBOUND_MESSAGE_VISIBLE_SUCCESSES,
                    APP_HOST_OUTBOUND_MESSAGE_VISIBLE_FAILURES;
        host_inbound_message_visible => "app_host_inbound_message_visible",
                    APP_HOST_INBOUND_MESSAGE_VISIBLE_DURATION,
                    APP_HOST_INBOUND_MESSAGE_VISIBLE_ATTEMPTS,
                    APP_HOST_INBOUND_MESSAGE_VISIBLE_SUCCESSES,
                    APP_HOST_INBOUND_MESSAGE_VISIBLE_FAILURES;
        inbound_delivery_projection => "app_inbound_delivery_projection",
                    APP_INBOUND_DELIVERY_PROJECTION_DURATION,
                    APP_INBOUND_DELIVERY_PROJECTION_ATTEMPTS,
                    APP_INBOUND_DELIVERY_PROJECTION_SUCCESSES,
                    APP_INBOUND_DELIVERY_PROJECTION_FAILURES;
        outbound_message_send => "app_outbound_message_send",
            /// One-sided outbound message send duration histogram.
            APP_OUTBOUND_MESSAGE_SEND_DURATION,
            /// One-sided outbound message send attempts.
            APP_OUTBOUND_MESSAGE_SEND_ATTEMPTS,
            /// Successful one-sided outbound message sends.
            APP_OUTBOUND_MESSAGE_SEND_SUCCESSES,
            /// Failed one-sided outbound message sends.
            APP_OUTBOUND_MESSAGE_SEND_FAILURES;
        group_create_queue_wait => "app_group_create_queue_wait",
            /// Group-create queue wait metrics.
            APP_GROUP_CREATE_QUEUE_WAIT_DURATION,
                    APP_GROUP_CREATE_QUEUE_WAIT_ATTEMPTS,
                    APP_GROUP_CREATE_QUEUE_WAIT_SUCCESSES,
                    APP_GROUP_CREATE_QUEUE_WAIT_FAILURES;
        group_create_key_package_lookup => "app_group_create_key_package_lookup",
            /// Group-create KeyPackage lookup metrics.
            APP_GROUP_CREATE_KEY_PACKAGE_LOOKUP_DURATION,
                    APP_GROUP_CREATE_KEY_PACKAGE_LOOKUP_ATTEMPTS,
                    APP_GROUP_CREATE_KEY_PACKAGE_LOOKUP_SUCCESSES,
                    APP_GROUP_CREATE_KEY_PACKAGE_LOOKUP_FAILURES;
        group_member_key_package_prewarm => "app_group_member_key_package_prewarm",
            /// Composition-time member KeyPackage prewarm metrics.
            APP_GROUP_MEMBER_KEY_PACKAGE_PREWARM_DURATION,
                    APP_GROUP_MEMBER_KEY_PACKAGE_PREWARM_ATTEMPTS,
                    APP_GROUP_MEMBER_KEY_PACKAGE_PREWARM_SUCCESSES,
                    APP_GROUP_MEMBER_KEY_PACKAGE_PREWARM_FAILURES;
        group_create_key_package_cache_reuse => "app_group_create_key_package_cache_reuse",
            /// Cache-only create-time KeyPackage validation/reuse metrics.
            APP_GROUP_CREATE_KEY_PACKAGE_CACHE_REUSE_DURATION,
                    APP_GROUP_CREATE_KEY_PACKAGE_CACHE_REUSE_ATTEMPTS,
                    APP_GROUP_CREATE_KEY_PACKAGE_CACHE_REUSE_SUCCESSES,
                    APP_GROUP_CREATE_KEY_PACKAGE_CACHE_REUSE_FAILURES;
        group_create_key_package_network_resolution => "app_group_create_key_package_network_resolution",
            /// Create-time KeyPackage resolution that required relay work.
            APP_GROUP_CREATE_KEY_PACKAGE_NETWORK_RESOLUTION_DURATION,
                    APP_GROUP_CREATE_KEY_PACKAGE_NETWORK_RESOLUTION_ATTEMPTS,
                    APP_GROUP_CREATE_KEY_PACKAGE_NETWORK_RESOLUTION_SUCCESSES,
                    APP_GROUP_CREATE_KEY_PACKAGE_NETWORK_RESOLUTION_FAILURES;
        group_create_image_preprocess => "app_group_create_image_preprocess",
            /// Group-create image validation/encryption/staging metrics.
            APP_GROUP_CREATE_IMAGE_PREPROCESS_DURATION,
                    APP_GROUP_CREATE_IMAGE_PREPROCESS_ATTEMPTS,
                    APP_GROUP_CREATE_IMAGE_PREPROCESS_SUCCESSES,
                    APP_GROUP_CREATE_IMAGE_PREPROCESS_FAILURES;
        group_create_image_upload => "app_group_create_image_upload",
            /// Group-create image upload metrics.
            APP_GROUP_CREATE_IMAGE_UPLOAD_DURATION,
                    APP_GROUP_CREATE_IMAGE_UPLOAD_ATTEMPTS,
                    APP_GROUP_CREATE_IMAGE_UPLOAD_SUCCESSES,
                    APP_GROUP_CREATE_IMAGE_UPLOAD_FAILURES;
        group_create_mls_prepare_persist => "app_group_create_mls_prepare_persist",
            /// Group-create MLS prepare/persist metrics.
            APP_GROUP_CREATE_MLS_PREPARE_PERSIST_DURATION,
                    APP_GROUP_CREATE_MLS_PREPARE_PERSIST_ATTEMPTS,
                    APP_GROUP_CREATE_MLS_PREPARE_PERSIST_SUCCESSES,
                    APP_GROUP_CREATE_MLS_PREPARE_PERSIST_FAILURES;
        group_create_pending_welcome_index => "app_group_create_pending_welcome_index",
            /// Group-create derived pending-Welcome index preparation metrics.
            APP_GROUP_CREATE_PENDING_WELCOME_INDEX_DURATION,
                    APP_GROUP_CREATE_PENDING_WELCOME_INDEX_ATTEMPTS,
                    APP_GROUP_CREATE_PENDING_WELCOME_INDEX_SUCCESSES,
                    APP_GROUP_CREATE_PENDING_WELCOME_INDEX_FAILURES;
        group_create_welcome_publish => "app_group_create_welcome_publish",
            /// Group-create Welcome publish metrics.
            APP_GROUP_CREATE_WELCOME_PUBLISH_DURATION,
                    APP_GROUP_CREATE_WELCOME_PUBLISH_ATTEMPTS,
                    APP_GROUP_CREATE_WELCOME_PUBLISH_SUCCESSES,
                    APP_GROUP_CREATE_WELCOME_PUBLISH_FAILURES;
        group_create_local_projection_save => "app_group_create_local_projection_save",
            /// Group-create local projection save metrics.
            APP_GROUP_CREATE_LOCAL_PROJECTION_SAVE_DURATION,
                    APP_GROUP_CREATE_LOCAL_PROJECTION_SAVE_ATTEMPTS,
                    APP_GROUP_CREATE_LOCAL_PROJECTION_SAVE_SUCCESSES,
                    APP_GROUP_CREATE_LOCAL_PROJECTION_SAVE_FAILURES;
        group_create_response_handoff => "app_group_create_response_handoff",
            /// Group-create worker response conversion/event handoff metrics.
            APP_GROUP_CREATE_RESPONSE_HANDOFF_DURATION,
                    APP_GROUP_CREATE_RESPONSE_HANDOFF_ATTEMPTS,
                    APP_GROUP_CREATE_RESPONSE_HANDOFF_SUCCESSES,
                    APP_GROUP_CREATE_RESPONSE_HANDOFF_FAILURES;
        group_create_subscription_refresh => "app_group_create_subscription_refresh",
            /// Group-create subscription refresh metrics.
            APP_GROUP_CREATE_SUBSCRIPTION_REFRESH_DURATION,
                    APP_GROUP_CREATE_SUBSCRIPTION_REFRESH_ATTEMPTS,
                    APP_GROUP_CREATE_SUBSCRIPTION_REFRESH_SUCCESSES,
                    APP_GROUP_CREATE_SUBSCRIPTION_REFRESH_FAILURES;
        group_create_post_mutation_catch_up => "app_group_create_post_mutation_catch_up",
            /// Group-create post-mutation catch-up metrics.
            APP_GROUP_CREATE_POST_MUTATION_CATCH_UP_DURATION,
                    APP_GROUP_CREATE_POST_MUTATION_CATCH_UP_ATTEMPTS,
                    APP_GROUP_CREATE_POST_MUTATION_CATCH_UP_SUCCESSES,
                    APP_GROUP_CREATE_POST_MUTATION_CATCH_UP_FAILURES;
        group_create_total_caller_latency => "app_group_create_total_caller_latency",
            /// End-to-end group-create caller latency metrics.
            APP_GROUP_CREATE_TOTAL_CALLER_LATENCY_DURATION,
                    APP_GROUP_CREATE_TOTAL_CALLER_LATENCY_ATTEMPTS,
                    APP_GROUP_CREATE_TOTAL_CALLER_LATENCY_SUCCESSES,
                    APP_GROUP_CREATE_TOTAL_CALLER_LATENCY_FAILURES;
        group_invite_members => "app_group_invite_members",
            /// Group invite-member runtime duration histogram.
            APP_GROUP_INVITE_MEMBERS_DURATION,
            /// Group invite-member attempts.
            APP_GROUP_INVITE_MEMBERS_ATTEMPTS,
            /// Successful group invite-member operations.
            APP_GROUP_INVITE_MEMBERS_SUCCESSES,
            /// Failed group invite-member operations.
            APP_GROUP_INVITE_MEMBERS_FAILURES;
        group_invite_key_package_lookup => "app_group_invite_key_package_lookup",
            /// Group invite KeyPackage lookup duration histogram.
            APP_GROUP_INVITE_KEY_PACKAGE_LOOKUP_DURATION,
            /// Group invite KeyPackage lookup attempts.
            APP_GROUP_INVITE_KEY_PACKAGE_LOOKUP_ATTEMPTS,
            /// Successful group invite KeyPackage lookups.
            APP_GROUP_INVITE_KEY_PACKAGE_LOOKUP_SUCCESSES,
            /// Failed group invite KeyPackage lookups.
            APP_GROUP_INVITE_KEY_PACKAGE_LOOKUP_FAILURES;
        group_invite_routing_refresh => "app_group_invite_routing_refresh",
            /// Group invite routing refresh duration histogram.
            APP_GROUP_INVITE_ROUTING_REFRESH_DURATION,
            /// Group invite routing refresh attempts.
            APP_GROUP_INVITE_ROUTING_REFRESH_ATTEMPTS,
            /// Successful group invite routing refreshes.
            APP_GROUP_INVITE_ROUTING_REFRESH_SUCCESSES,
            /// Failed group invite routing refreshes.
            APP_GROUP_INVITE_ROUTING_REFRESH_FAILURES;
        group_invite_pre_send_sync => "app_group_invite_pre_send_sync",
            /// Group invite pre-send sync duration histogram.
            APP_GROUP_INVITE_PRE_SEND_SYNC_DURATION,
            /// Group invite pre-send sync attempts.
            APP_GROUP_INVITE_PRE_SEND_SYNC_ATTEMPTS,
            /// Successful group invite pre-send syncs.
            APP_GROUP_INVITE_PRE_SEND_SYNC_SUCCESSES,
            /// Failed group invite pre-send syncs.
            APP_GROUP_INVITE_PRE_SEND_SYNC_FAILURES;
        group_invite_engine_publish => "app_group_invite_engine_publish",
            /// Group invite engine send/publish duration histogram.
            APP_GROUP_INVITE_ENGINE_PUBLISH_DURATION,
            /// Group invite engine send/publish attempts.
            APP_GROUP_INVITE_ENGINE_PUBLISH_ATTEMPTS,
            /// Successful group invite engine send/publish operations.
            APP_GROUP_INVITE_ENGINE_PUBLISH_SUCCESSES,
            /// Failed group invite engine send/publish operations.
            APP_GROUP_INVITE_ENGINE_PUBLISH_FAILURES;
        group_invite_local_refresh => "app_group_invite_local_refresh",
            /// Group invite local refresh duration histogram.
            APP_GROUP_INVITE_LOCAL_REFRESH_DURATION,
            /// Group invite local refresh attempts.
            APP_GROUP_INVITE_LOCAL_REFRESH_ATTEMPTS,
            /// Successful group invite local refreshes.
            APP_GROUP_INVITE_LOCAL_REFRESH_SUCCESSES,
            /// Failed group invite local refreshes.
            APP_GROUP_INVITE_LOCAL_REFRESH_FAILURES;
        group_invite_notification_trigger => "app_group_invite_notification_trigger",
            /// Group invite notification trigger duration histogram.
            APP_GROUP_INVITE_NOTIFICATION_TRIGGER_DURATION,
            /// Group invite notification trigger attempts.
            APP_GROUP_INVITE_NOTIFICATION_TRIGGER_ATTEMPTS,
            /// Successful group invite notification triggers.
            APP_GROUP_INVITE_NOTIFICATION_TRIGGER_SUCCESSES,
            /// Failed group invite notification triggers.
            APP_GROUP_INVITE_NOTIFICATION_TRIGGER_FAILURES;
        group_invite_welcome_publish => "app_group_invite_welcome_publish",
            /// Group invite Welcome fanout duration histogram.
            APP_GROUP_INVITE_WELCOME_PUBLISH_DURATION,
            /// Group invite Welcome fanout attempts.
            APP_GROUP_INVITE_WELCOME_PUBLISH_ATTEMPTS,
            /// Successful group invite Welcome fanouts.
            APP_GROUP_INVITE_WELCOME_PUBLISH_SUCCESSES,
            /// Failed group invite Welcome fanouts.
            APP_GROUP_INVITE_WELCOME_PUBLISH_FAILURES;
        group_invite_post_mutation_catch_up => "app_group_invite_post_mutation_catch_up",
            /// Group invite post-mutation catch-up duration histogram.
            APP_GROUP_INVITE_POST_MUTATION_CATCH_UP_DURATION,
            /// Group invite post-mutation catch-up attempts.
            APP_GROUP_INVITE_POST_MUTATION_CATCH_UP_ATTEMPTS,
            /// Successful group invite post-mutation catch-ups.
            APP_GROUP_INVITE_POST_MUTATION_CATCH_UP_SUCCESSES,
            /// Failed group invite post-mutation catch-ups.
            APP_GROUP_INVITE_POST_MUTATION_CATCH_UP_FAILURES;
        group_promote_admin => "app_group_promote_admin",
            /// Group promote-admin runtime duration histogram.
            APP_GROUP_PROMOTE_ADMIN_DURATION,
            /// Group promote-admin attempts.
            APP_GROUP_PROMOTE_ADMIN_ATTEMPTS,
            /// Successful group promote-admin operations.
            APP_GROUP_PROMOTE_ADMIN_SUCCESSES,
            /// Failed group promote-admin operations.
            APP_GROUP_PROMOTE_ADMIN_FAILURES;
        group_details_read => "app_group_details_read",
            /// Group details read duration histogram.
            APP_GROUP_DETAILS_READ_DURATION,
            /// Group details read attempts.
            APP_GROUP_DETAILS_READ_ATTEMPTS,
            /// Successful group details reads.
            APP_GROUP_DETAILS_READ_SUCCESSES,
            /// Failed group details reads.
            APP_GROUP_DETAILS_READ_FAILURES;
        group_conversation_snapshot_read => "app_group_conversation_snapshot_read",
            /// Combined conversation snapshot read duration histogram.
            APP_GROUP_CONVERSATION_SNAPSHOT_READ_DURATION,
            /// Combined conversation snapshot read attempts.
            APP_GROUP_CONVERSATION_SNAPSHOT_READ_ATTEMPTS,
            /// Successful combined conversation snapshot reads.
            APP_GROUP_CONVERSATION_SNAPSHOT_READ_SUCCESSES,
            /// Failed combined conversation snapshot reads.
            APP_GROUP_CONVERSATION_SNAPSHOT_READ_FAILURES;
        chat_list_row_read => "app_chat_list_row_read",
            /// Single chat-list row read duration histogram.
            APP_CHAT_LIST_ROW_READ_DURATION,
            /// Single chat-list row read attempts.
            APP_CHAT_LIST_ROW_READ_ATTEMPTS,
            /// Successful single chat-list row reads.
            APP_CHAT_LIST_ROW_READ_SUCCESSES,
            /// Failed single chat-list row reads.
            APP_CHAT_LIST_ROW_READ_FAILURES;
        existing_direct_conversation_read => "app_existing_direct_conversation_read",
            /// Existing direct-conversation lookup duration histogram.
            APP_EXISTING_DIRECT_CONVERSATION_READ_DURATION,
            /// Existing direct-conversation lookup attempts.
            APP_EXISTING_DIRECT_CONVERSATION_READ_ATTEMPTS,
            /// Successful existing direct-conversation lookups.
            APP_EXISTING_DIRECT_CONVERSATION_READ_SUCCESSES,
            /// Failed existing direct-conversation lookups.
            APP_EXISTING_DIRECT_CONVERSATION_READ_FAILURES;
        group_mls_state_read => "app_group_mls_state_read",
            /// Group MLS state read duration histogram.
            APP_GROUP_MLS_STATE_READ_DURATION,
            /// Group MLS state read attempts.
            APP_GROUP_MLS_STATE_READ_ATTEMPTS,
            /// Successful group MLS state reads.
            APP_GROUP_MLS_STATE_READ_SUCCESSES,
            /// Failed group MLS state reads.
            APP_GROUP_MLS_STATE_READ_FAILURES;
        group_roster_read => "app_group_roster_read",
            /// Group roster read duration histogram.
            APP_GROUP_ROSTER_READ_DURATION,
            /// Group roster read attempts.
            APP_GROUP_ROSTER_READ_ATTEMPTS,
            /// Successful group roster reads.
            APP_GROUP_ROSTER_READ_SUCCESSES,
            /// Failed group roster reads.
            APP_GROUP_ROSTER_READ_FAILURES;
        group_accept_invite => "app_group_accept_invite",
            /// Group invite accept duration histogram (caller-visible accept latency).
            APP_GROUP_ACCEPT_INVITE_DURATION,
            /// Group invite accept attempts.
            APP_GROUP_ACCEPT_INVITE_ATTEMPTS,
            /// Successful group invite accepts.
            APP_GROUP_ACCEPT_INVITE_SUCCESSES,
            /// Failed group invite accepts.
            APP_GROUP_ACCEPT_INVITE_FAILURES;
        media_upload => "app_media_upload",
            /// Media upload duration histogram.
            APP_MEDIA_UPLOAD_DURATION,
            /// Media upload attempts.
            APP_MEDIA_UPLOAD_ATTEMPTS,
            /// Successful media uploads.
            APP_MEDIA_UPLOAD_SUCCESSES,
            /// Failed media uploads.
            APP_MEDIA_UPLOAD_FAILURES;
        media_download => "app_media_download",
            /// Media download duration histogram.
            APP_MEDIA_DOWNLOAD_DURATION,
            /// Media download attempts.
            APP_MEDIA_DOWNLOAD_ATTEMPTS,
            /// Successful media downloads.
            APP_MEDIA_DOWNLOAD_SUCCESSES,
            /// Failed media downloads.
            APP_MEDIA_DOWNLOAD_FAILURES;
        media_download_queue_wait => "app_media_download_queue_wait",
                    APP_MEDIA_DOWNLOAD_QUEUE_WAIT_DURATION,
                    APP_MEDIA_DOWNLOAD_QUEUE_WAIT_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_QUEUE_WAIT_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_QUEUE_WAIT_FAILURES;
        media_download_preparation => "app_media_download_preparation",
                    APP_MEDIA_DOWNLOAD_PREPARATION_DURATION,
                    APP_MEDIA_DOWNLOAD_PREPARATION_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_PREPARATION_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_PREPARATION_FAILURES;
        media_download_host_setup => "app_media_download_host_setup",
                    APP_MEDIA_DOWNLOAD_HOST_SETUP_DURATION,
                    APP_MEDIA_DOWNLOAD_HOST_SETUP_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_HOST_SETUP_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_HOST_SETUP_FAILURES;
        media_download_response_headers => "app_media_download_response_headers",
                    APP_MEDIA_DOWNLOAD_RESPONSE_HEADERS_DURATION,
                    APP_MEDIA_DOWNLOAD_RESPONSE_HEADERS_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_RESPONSE_HEADERS_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_RESPONSE_HEADERS_FAILURES;
        media_download_first_byte => "app_media_download_first_byte",
                    APP_MEDIA_DOWNLOAD_FIRST_BYTE_DURATION,
                    APP_MEDIA_DOWNLOAD_FIRST_BYTE_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_FIRST_BYTE_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_FIRST_BYTE_FAILURES;
        media_download_body_transfer => "app_media_download_body_transfer",
                    APP_MEDIA_DOWNLOAD_BODY_TRANSFER_DURATION,
                    APP_MEDIA_DOWNLOAD_BODY_TRANSFER_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_BODY_TRANSFER_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_BODY_TRANSFER_FAILURES;
        media_download_locator_failover => "app_media_download_locator_failover",
                    APP_MEDIA_DOWNLOAD_LOCATOR_FAILOVER_DURATION,
                    APP_MEDIA_DOWNLOAD_LOCATOR_FAILOVER_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_LOCATOR_FAILOVER_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_LOCATOR_FAILOVER_FAILURES;
        media_download_ciphertext_verify => "app_media_download_ciphertext_verify",
                    APP_MEDIA_DOWNLOAD_CIPHERTEXT_VERIFY_DURATION,
                    APP_MEDIA_DOWNLOAD_CIPHERTEXT_VERIFY_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_CIPHERTEXT_VERIFY_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_CIPHERTEXT_VERIFY_FAILURES;
        media_download_decrypt => "app_media_download_decrypt",
                    APP_MEDIA_DOWNLOAD_DECRYPT_DURATION,
                    APP_MEDIA_DOWNLOAD_DECRYPT_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_DECRYPT_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_DECRYPT_FAILURES;
        media_download_plaintext_verify => "app_media_download_plaintext_verify",
                    APP_MEDIA_DOWNLOAD_PLAINTEXT_VERIFY_DURATION,
                    APP_MEDIA_DOWNLOAD_PLAINTEXT_VERIFY_ATTEMPTS,
                    APP_MEDIA_DOWNLOAD_PLAINTEXT_VERIFY_SUCCESSES,
                    APP_MEDIA_DOWNLOAD_PLAINTEXT_VERIFY_FAILURES;
        host_splash_ready => "app_host_splash_ready",
                    APP_HOST_SPLASH_READY_DURATION,
                    APP_HOST_SPLASH_READY_ATTEMPTS,
                    APP_HOST_SPLASH_READY_SUCCESSES,
                    APP_HOST_SPLASH_READY_FAILURES;
        host_foreground_local_ready => "app_host_foreground_local_ready",
                    APP_HOST_FOREGROUND_LOCAL_READY_DURATION,
                    APP_HOST_FOREGROUND_LOCAL_READY_ATTEMPTS,
                    APP_HOST_FOREGROUND_LOCAL_READY_SUCCESSES,
                    APP_HOST_FOREGROUND_LOCAL_READY_FAILURES;
    }

    /// Interrupted-migration recovery probes executed (each is one full keyed
    /// raw-key SQLCipher open, mdk#1439).
    pub const APP_SQLCIPHER_MIGRATION_PROBE_RUNS: &str = "app_sqlcipher_migration_probe_runs";
    /// Existing-database opens that skipped the recovery probe via a cached
    /// v2-open verdict (each avoided one extra raw-key open, mdk#1439).
    pub const APP_SQLCIPHER_MIGRATION_PROBE_SKIPS: &str = "app_sqlcipher_migration_probe_skips";
}

/// A fixed-bucket cumulative histogram in the export batch.
///
/// Mirrors the device-local [`DurationHistogramSnapshot`] bucket edges, which
/// the exporter forwards unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportHistogram {
    /// Inclusive upper bounds of each bucket, ascending (milliseconds).
    pub bounds_ms: Vec<u64>,
    /// Count per bucket; same length as `bounds_ms`.
    pub bucket_counts: Vec<u64>,
    /// Samples above the largest bound.
    pub overflow_count: u64,
    /// Saturating sum of all observed durations, in milliseconds.
    pub sum_ms: u64,
}

impl ExportHistogram {
    fn from_snapshot(snapshot: &DurationHistogramSnapshot) -> Self {
        Self {
            bounds_ms: snapshot
                .buckets
                .iter()
                .map(|bucket| bucket.upper_bound_ms)
                .collect(),
            bucket_counts: snapshot.buckets.iter().map(|bucket| bucket.count).collect(),
            overflow_count: snapshot.overflow_count,
            sum_ms: snapshot.sum_ms,
        }
    }

    /// Total samples across all buckets and the overflow.
    pub fn total(&self) -> u64 {
        self.bucket_counts.iter().sum::<u64>() + self.overflow_count
    }
}

/// The value of one export metric point.
#[derive(Clone, Debug, PartialEq)]
pub enum ExportMetricValue {
    /// Monotonic, cumulative-since-process-start counter.
    Counter(u64),
    /// Point-in-time ratio or rate.
    Gauge(f64),
    /// Cumulative fixed-bucket histogram.
    Histogram(ExportHistogram),
}

/// One exported metric point.
///
/// The `relay` field is the **only** label any export point may carry. There is
/// deliberately no field for any client-, account-, group-, or
/// subscription-derived value, so the "relay identity is the sole label" rule of
/// the privacy contract is structural, not conventional.
#[derive(Clone, Debug, PartialEq)]
pub struct ExportMetricPoint {
    /// Metric name from [`metric_names`].
    pub name: &'static str,
    /// Relay-identity label (a relay URL), or `None` for population-level and
    /// classified app failure metrics.
    pub relay: Option<String>,
    /// Closed sync/catch-up failure attributes, or `None` for every other
    /// metric point.
    pub failure: Option<SyncFailureClassification>,
    /// The aggregate value.
    pub value: ExportMetricValue,
}

impl ExportMetricPoint {
    #[cfg(any(test, feature = "otlp-export"))]
    fn same_series(&self, other: &Self) -> bool {
        self.name == other.name && self.relay == other.relay && self.failure == other.failure
    }

    fn population(name: &'static str, value: ExportMetricValue) -> Self {
        Self {
            name,
            relay: None,
            failure: None,
            value,
        }
    }
}

/// A privacy-safe batch of export metric points, ready for OTLP encoding.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RelayTelemetryExportBatch {
    /// Flat list of metric points.
    pub points: Vec<ExportMetricPoint>,
}

impl RelayTelemetryExportBatch {
    /// Number of metric points in the batch.
    pub fn len(&self) -> usize {
        self.points.len()
    }

    /// Whether the batch carries no points.
    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    /// Distinct relay labels present in the batch (for inspection and tests).
    pub fn relay_labels(&self) -> Vec<&str> {
        let mut labels: Vec<&str> = self
            .points
            .iter()
            .filter_map(|point| point.relay.as_deref())
            .collect();
        labels.sort_unstable();
        labels.dedup();
        labels
    }
}

#[cfg(feature = "otlp-export")]
fn duration_from_millis_u128(millis: u128) -> Duration {
    Duration::from_millis(millis.min(u64::MAX as u128) as u64)
}

#[cfg(feature = "otlp-export")]
fn retry_delay(interval: Duration, retry_index: usize) -> Duration {
    let base_ms = (interval.as_millis() / 10).clamp(
        EXPORT_MIN_RETRY_BASE_DELAY_MS,
        EXPORT_MAX_RETRY_BASE_DELAY_MS,
    );
    duration_from_millis_u128(base_ms.saturating_mul(1_u128 << retry_index.min(10)))
}

#[cfg(feature = "otlp-export")]
fn jittered_export_interval(interval: Duration) -> Duration {
    let interval_ms = interval.as_millis();
    let max_jitter_ms = (interval_ms / 2).min(EXPORT_JITTER_MAX_MS);
    if max_jitter_ms == 0 {
        return interval;
    }
    let offset_ms = (OsRng.next_u64() as u128) % (max_jitter_ms * 2 + 1);
    if offset_ms <= max_jitter_ms {
        duration_from_millis_u128(interval_ms.saturating_sub(max_jitter_ms - offset_ms))
    } else {
        duration_from_millis_u128(interval_ms.saturating_add(offset_ms - max_jitter_ms))
    }
}

/// Map a rollup plus resolved relay labels into the privacy-safe export batch.
///
/// Per-relay points are emitted only for relays whose opaque index resolves to
/// a relay URL; an unresolved index is skipped rather than exported with an
/// opaque or empty label, so nothing but a real relay identity ever appears.
/// Population-level points carry no label.
pub fn build_export_batch(
    rollup: &RelayTelemetryRollup,
    resolution: &RelayLabelResolution,
) -> RelayTelemetryExportBatch {
    use ExportMetricValue::{Counter, Gauge, Histogram};
    use metric_names::*;

    let mut points = Vec::new();
    for entry in &rollup.relays {
        let Some(label) = resolution.label_for(RelayIndex(entry.relay_index)) else {
            continue;
        };
        let mut push = |name, value| {
            points.push(ExportMetricPoint {
                name,
                relay: Some(label.as_str().to_owned()),
                failure: None,
                value,
            });
        };
        push(
            FIRST_EVENT_LATENCY,
            Histogram(ExportHistogram::from_snapshot(&entry.first_event_latency)),
        );
        push(
            EOSE_LATENCY,
            Histogram(ExportHistogram::from_snapshot(&entry.eose_latency)),
        );
        push(DELIVERY_COUNT, Counter(entry.delivery_count()));
        push(REDUNDANT_COUNT, Counter(entry.redundant_count()));
        if let Some(rate) = entry.first_deliverer_rate() {
            push(FIRST_DELIVERER_RATE, Gauge(rate));
        }
    }

    // Population-level points carry no relay label.
    let mut push = |name, value| points.push(ExportMetricPoint::population(name, value));
    push(
        CROSS_RELAY_SPREAD,
        Histogram(ExportHistogram::from_snapshot(&rollup.cross_relay_spread)),
    );
    for (name, value) in [
        (CONNECTION_ATTEMPTS, rollup.connection_attempts),
        (CONNECTION_SUCCESSES, rollup.connection_successes),
        (PUBLISH_ATTEMPTS, rollup.publish_attempts),
        (PUBLISH_SUCCESSES, rollup.publish_successes),
        (PUBLISH_FAILURES, rollup.publish_failures),
        (PUBLISH_CANCELLATIONS, rollup.publish_cancellations),
        (RECONCILIATION_ATTEMPTS, rollup.reconciliation_attempts),
        (
            RECONCILIATION_ORDER_UNPROVEN_PASSES,
            rollup.reconciliation_order_unproven_passes,
        ),
        (ACCOUNT_ACTIVATIONS_FULL, rollup.activations_full),
        (ACCOUNT_ACTIVATIONS_DEGRADED, rollup.activations_degraded),
        (ACCOUNT_ACTIVATIONS_FAILED, rollup.activations_failed),
        (GROUP_SYNCS_FULL, rollup.group_syncs_full),
        (GROUP_SYNCS_DEGRADED, rollup.group_syncs_degraded),
        (GROUP_SYNCS_FAILED, rollup.group_syncs_failed),
        (READ_BACK_REQUESTS, rollup.read_back_requests),
        (READ_BACK_FOUND, rollup.read_back_found),
        (MESSAGE_OBSERVED, rollup.messages_observed),
        (MESSAGE_CORROBORATED, rollup.messages_corroborated),
        (MESSAGE_SINGLE_SOURCE, rollup.messages_single_source),
    ] {
        push(name, Counter(value));
    }

    if let Some(engine) = &rollup.engine {
        push(SETTLES, Counter(engine.settles));
        push(POST_SETTLE_REORGS, Counter(engine.post_settle_reorgs));
        if let Some(rate) = rollup.observed_reorg_rate() {
            push(OBSERVED_REORG_RATE, Gauge(rate));
        }
        push(
            REORG_LATENESS,
            Histogram(ExportHistogram::from_snapshot(&engine.reorg_lateness_ms)),
        );
    }

    RelayTelemetryExportBatch { points }
}

/// Map relay and app-performance rollups into one privacy-safe export batch.
///
/// App-performance points require `app-performance-telemetry` and carry no
/// relay label or account, group, message, URL, or payload-derived label.
pub fn build_export_batch_with_app_performance(
    rollup: &RelayTelemetryRollup,
    resolution: &RelayLabelResolution,
    app_performance: Option<&AppPerformanceSnapshot>,
) -> RelayTelemetryExportBatch {
    let batch = build_export_batch(rollup, resolution);
    #[cfg(not(feature = "app-performance-telemetry"))]
    let _ = app_performance;
    #[cfg(feature = "app-performance-telemetry")]
    if let Some(app_performance) = app_performance {
        let mut batch = batch;
        append_app_performance_points(&mut batch.points, app_performance);
        return batch;
    }
    batch
}

/// Append the fixed app-performance schema as unlabeled aggregate points.
#[cfg(feature = "app-performance-telemetry")]
fn append_app_performance_points(
    points: &mut Vec<ExportMetricPoint>,
    app_performance: &AppPerformanceSnapshot,
) {
    metric_names::append_operations(points, app_performance);
    for operation in &app_performance.runtime_operations {
        let names = operation.operation.metric_names();
        for (name, value) in names[..7].iter().zip([
            operation.started,
            operation.completed,
            operation.successes,
            operation.failures,
            operation.cancelled,
            operation.timeouts,
            operation.not_ready,
        ]) {
            points.push(ExportMetricPoint::population(
                name,
                ExportMetricValue::Counter(value),
            ));
        }
        points.push(ExportMetricPoint::population(
            names[7],
            ExportMetricValue::Histogram(ExportHistogram::from_snapshot(&operation.duration_ms)),
        ));
        for (name, value) in names[8..].iter().zip([
            operation.in_flight,
            operation.oldest_tracked_in_flight_ms,
            operation.untracked_in_flight,
        ]) {
            points.push(ExportMetricPoint::population(
                name,
                ExportMetricValue::Gauge(value as f64),
            ));
        }
    }
    // Process-wide SQLCipher probe counters (mdk#1439): raw-key recovery opens
    // and opens avoided via cached verdicts. Population-level only, no labels.
    for (name, value) in [
        (
            metric_names::APP_SQLCIPHER_MIGRATION_PROBE_RUNS,
            app_performance.sqlcipher_migration_probe_runs,
        ),
        (
            metric_names::APP_SQLCIPHER_MIGRATION_PROBE_SKIPS,
            app_performance.sqlcipher_migration_probe_skips,
        ),
    ] {
        points.push(ExportMetricPoint::population(
            name,
            ExportMetricValue::Counter(value),
        ));
    }
}

/// Encode one aggregate operation without allowing the caller to supply any
/// label name or value.
#[cfg(feature = "app-performance-telemetry")]
fn append_app_operation_points(
    points: &mut Vec<ExportMetricPoint>,
    operation: &AppPerformanceOperationSnapshot,
    [duration_name, attempts_name, successes_name, failures_name]: [&'static str; 4],
) {
    points.push(ExportMetricPoint::population(
        duration_name,
        ExportMetricValue::Histogram(ExportHistogram::from_snapshot(&operation.duration_ms)),
    ));
    for (name, value) in [
        (attempts_name, operation.attempts),
        (successes_name, operation.successes),
    ] {
        points.push(ExportMetricPoint::population(
            name,
            ExportMetricValue::Counter(value),
        ));
    }
    if operation.failure_classifications.is_empty() {
        points.push(ExportMetricPoint::population(
            failures_name,
            ExportMetricValue::Counter(operation.failures),
        ));
        return;
    }
    let classified_failures = operation
        .failure_classifications
        .iter()
        .map(|entry| entry.count)
        .sum::<u64>();
    for entry in &operation.failure_classifications {
        points.push(ExportMetricPoint {
            name: failures_name,
            relay: None,
            failure: Some(entry.classification),
            value: ExportMetricValue::Counter(entry.count),
        });
    }
    // Preserve any count not represented by the supplied classification
    // entries as the bounded fallback instead of dropping it.
    if classified_failures < operation.failures {
        points.push(ExportMetricPoint {
            name: failures_name,
            relay: None,
            failure: Some(SyncFailureClassification::UNKNOWN),
            value: ExportMetricValue::Counter(operation.failures - classified_failures),
        });
    }
}

/// Error surfaced by the opt-in OTLP exporter.
///
/// Messages are deliberately free of the endpoint URL and any relay identity so
/// they remain safe to log.
#[derive(Debug, thiserror::Error)]
pub enum RelayExportError {
    /// Export is enabled but no endpoint is configured.
    #[error("relay telemetry export endpoint is not configured")]
    MissingEndpoint,
    /// Export is enabled but runtime resource attributes are missing.
    #[cfg(feature = "otlp-export")]
    #[error("relay telemetry export resource is not configured")]
    MissingResource,
    /// Export is enabled but the bearer token is missing.
    #[cfg(feature = "otlp-export")]
    #[error("relay telemetry export authorization token is not configured")]
    MissingAuthorizationToken,
    /// The collector request could not be sent.
    #[cfg(any(feature = "otlp-export", feature = "product-analytics-export"))]
    #[error("relay telemetry export request failed to send")]
    Request,
    /// The collector returned a non-success status.
    #[cfg(feature = "otlp-export")]
    #[error("relay telemetry export endpoint returned status {0}")]
    Status(u16),
}

impl RelayTelemetryExporter {
    /// Build an opt-in relay-telemetry exporter over `relay_plane` — the
    /// single construction gate.
    ///
    /// Returns `None` unless [`RelayTelemetryExportConfig::export_allowed`]
    /// holds — opted in, an endpoint is configured, and that endpoint is TLS
    /// (`https`, or loopback `http` for local testing), and runtime auth/resource
    /// metadata is present. Off-by-default opt-in is structurally enforced: with
    /// no exporter there is no resolution and no push, and relay identities are
    /// never sent over a non-TLS transport.
    pub fn new(
        relay_plane: &MarmotRelayPlane,
        mut config: RelayTelemetryExportConfig,
        permit: crate::DiagnosticsPermit,
    ) -> Option<Self> {
        if let Some(resource) = &mut config.resource {
            resource.service_instance_id = permit.diagnostic_id.clone();
        }
        if !permit.valid() {
            return None;
        }
        if !config.export_allowed() {
            if config.enabled {
                // Opted in but the URL/auth/resource gate is incomplete: fail
                // closed rather than push relay identities without the collector
                // contract.
                tracing::warn!(
                    target: "marmot_observability::relay_telemetry_export",
                    method = "new",
                    "relay telemetry export disabled: url, authorization, or resource metadata missing",
                );
            }
            return None;
        }
        Some(RelayTelemetryExporter {
            relay_plane: relay_plane.clone(),
            config,
            permit,
            #[cfg(any(test, feature = "otlp-export"))]
            baseline: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }
}

#[cfg(feature = "otlp-export")]
type ExportPerformanceSnapshot = (AppPerformanceSnapshot, crate::app_telemetry::DurationSums);

/// Capture the app/runtime histograms and their precise sums together.
#[cfg(all(feature = "otlp-export", feature = "app-performance-telemetry"))]
fn export_performance_snapshot(
    app_performance: Option<&AppPerformanceTelemetry>,
) -> Option<ExportPerformanceSnapshot> {
    app_performance.map(AppPerformanceTelemetry::snapshot_for_export)
}

/// Without `app-performance-telemetry`, no app or runtime histogram is recorded.
#[cfg(all(feature = "otlp-export", not(feature = "app-performance-telemetry")))]
fn export_performance_snapshot(
    _app_performance: Option<&AppPerformanceTelemetry>,
) -> Option<ExportPerformanceSnapshot> {
    None
}

#[cfg(any(test, feature = "otlp-export"))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct ExportBatchMeta {
    started: std::time::SystemTime,
    // Exact microsecond sums for this export. The OTLP encoder converts these
    // to fractional milliseconds so a 1.5 ms sample is not reported as 1 ms.
    precise_sums_us: crate::app_telemetry::DurationSums,
    // Rounded app snapshots cannot supply an exact collection-period sum.
    omitted_sums: std::collections::BTreeSet<&'static str>,
}

#[cfg(any(test, feature = "otlp-export"))]
impl ExportBatchMeta {
    fn new(started: std::time::SystemTime) -> Self {
        Self {
            started,
            precise_sums_us: Default::default(),
            omitted_sums: Default::default(),
        }
    }
}

#[cfg(any(test, feature = "otlp-export"))]
#[derive(Clone)]
struct ExportCollectionPeriod {
    started: std::time::SystemTime,
    baseline: RelayTelemetryExportBatch,
    previous: RelayTelemetryExportBatch,
    baseline_sums_us: crate::app_telemetry::DurationSums,
    previous_sums_us: crate::app_telemetry::DurationSums,
}

/// Opt-in exporter that pushes relay telemetry to a first-party OTLP collector.
///
/// Only constructed by [`RelayTelemetryExporter::new`] when opted in.
#[derive(Clone)]
pub struct RelayTelemetryExporter {
    permit: crate::DiagnosticsPermit,
    #[cfg(any(test, feature = "otlp-export"))]
    baseline: std::sync::Arc<std::sync::Mutex<Option<ExportCollectionPeriod>>>,
    relay_plane: MarmotRelayPlane,
    config: RelayTelemetryExportConfig,
}

impl RelayTelemetryExporter {
    /// The configured poll/push interval.
    pub fn interval(&self) -> std::time::Duration {
        self.config.interval
    }

    /// Build the privacy-safe export batch from the current rollup and the
    /// opt-in-resolved relay labels.
    ///
    /// `engine` folds in the optional engine reorg metrics once that workstream
    /// lands; pass `None` until then.
    pub async fn build_batch(
        &self,
        engine: Option<EngineReorgMetrics>,
    ) -> RelayTelemetryExportBatch {
        self.build_batch_with_app_performance(engine, None).await
    }

    /// Build a privacy-safe batch including optional app-performance rollups.
    pub async fn build_batch_with_app_performance(
        &self,
        engine: Option<EngineReorgMetrics>,
        app_performance: Option<AppPerformanceSnapshot>,
    ) -> RelayTelemetryExportBatch {
        if !self.permit.valid() {
            return RelayTelemetryExportBatch::default();
        }
        let rollup = self.relay_plane.telemetry_rollup(engine).await;
        // The exporter only exists when opted in, so resolution is always
        // available here; default to an empty resolution defensively.
        let resolution = self
            .relay_plane
            .resolve_relay_labels(&self.config)
            .await
            .unwrap_or_default();
        build_export_batch_with_app_performance(&rollup, &resolution, app_performance.as_ref())
    }
}

#[cfg(feature = "otlp-export")]
use crate::collector_host_safety as host_safety;

#[cfg(feature = "otlp-export")]
mod otlp {
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::export_config::RelayTelemetryResource;

    use super::host_safety::{self, REQUEST_TIMEOUT};
    use super::{ExportMetricValue, RelayExportError, RelayTelemetryExportBatch};

    const SCOPE_NAME: &str = "marmot.relay_telemetry";

    fn unix_nano(time: SystemTime) -> u64 {
        time.duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos() as u64)
            .unwrap_or_default()
    }

    // OTLP metrics v1 uses only single-byte field keys for the fields below.
    // The low three bits select varint (0), fixed64 (1) or length-delimited (2).
    struct Proto(Vec<u8>);

    impl Proto {
        fn fixed64(&mut self, field: u8, bits: u64) {
            debug_assert!((1..16).contains(&field));
            self.0.push(field << 3 | 1);
            self.0.extend_from_slice(&bits.to_le_bytes());
        }

        fn string(&mut self, field: u8, value: &str) {
            self.message(field, |out| out.0.extend_from_slice(value.as_bytes()));
        }

        fn message(&mut self, field: u8, write: impl FnOnce(&mut Self)) {
            debug_assert!((1..16).contains(&field));
            self.0.push(field << 3 | 2);
            // Reserve one length byte. Only messages of 128 bytes or more
            // need to move their payload to make room for a longer varint.
            let pos = self.0.len();
            self.0.push(0);
            write(self);
            let end = self.0.len();
            let mut len = end - pos - 1;
            if len < 128 {
                self.0[pos] = len as u8;
                return;
            }
            let extra = len.ilog2() as usize / 7;
            self.0.resize(end + extra, 0);
            self.0.copy_within(pos + 1..end, pos + 1 + extra);
            for byte in &mut self.0[pos..pos + extra] {
                *byte = len as u8 | 0x80;
                len >>= 7;
            }
            self.0[pos + extra] = len as u8;
        }

        fn attribute(&mut self, field: u8, key: &str, value: &str) {
            self.message(field, |kv| {
                kv.string(1, key);
                kv.message(2, |any| any.string(1, value));
            });
        }

        fn resource(&mut self, resource: &RelayTelemetryResource) {
            self.attribute(1, "service.name", "mdk");
            self.attribute(1, "service.namespace", "marmot");
            self.attribute(1, "service.version", &resource.service_version);
            self.attribute(1, "service.instance.id", &resource.service_instance_id);
            self.attribute(
                1,
                "deployment.environment.name",
                &resource.deployment_environment,
            );
            self.attribute(1, "tenant", &resource.tenant);
            self.attribute(1, "os.type", &resource.os_type);
            self.attribute(1, "os.version", &resource.os_version);
            if let Some(model) = &resource.device_model_identifier {
                self.attribute(1, "device.model.identifier", model);
            }
        }

        fn metric(
            &mut self,
            point: &super::ExportMetricPoint,
            meta: &super::ExportBatchMeta,
            start_ns: u64,
            now_ns: u64,
        ) {
            // Metric.data tag, data point attributes tag, unit (metrics.proto).
            let (data_field, attributes, unit) = match point.value {
                ExportMetricValue::Gauge(_) => (5, 7, "1"),
                ExportMetricValue::Counter(_) => (7, 7, "1"),
                ExportMetricValue::Histogram(_) => (9, 9, "ms"),
            };
            self.string(1, point.name);
            self.string(3, unit);
            self.message(data_field, |data| {
                data.message(1, |sample| {
                    sample.fixed64(2, start_ns);
                    sample.fixed64(3, now_ns);
                    match &point.value {
                        ExportMetricValue::Counter(value) => sample.fixed64(6, *value),
                        ExportMetricValue::Gauge(value) => sample.fixed64(4, value.to_bits()),
                        ExportMetricValue::Histogram(histogram) => {
                            let count = histogram.bucket_counts.iter().sum::<u64>()
                                + histogram.overflow_count;
                            sample.fixed64(4, count);
                            if !meta.omitted_sums.contains(point.name) {
                                let sum = match meta.precise_sums_us.get(point.name) {
                                    Some(us) => *us as f64 / 1_000.0,
                                    None => histogram.sum_ms as f64,
                                };
                                sample.fixed64(5, sum.to_bits());
                            }
                            sample.message(6, |counts| {
                                for count in &histogram.bucket_counts {
                                    counts.0.extend_from_slice(&count.to_le_bytes());
                                }
                                counts
                                    .0
                                    .extend_from_slice(&histogram.overflow_count.to_le_bytes());
                            });
                            sample.message(7, |bounds| {
                                for bound in &histogram.bounds_ms {
                                    bounds.0.extend_from_slice(&(*bound as f64).to_le_bytes());
                                }
                            });
                        }
                    }
                    if let Some(relay) = &point.relay {
                        sample.attribute(attributes, "relay", relay);
                    } else if let Some(failure) = point.failure {
                        sample.attribute(
                            attributes,
                            "failure_stage",
                            failure.failure_stage.as_str(),
                        );
                        sample.attribute(attributes, "error_class", failure.error_class.as_str());
                    }
                });
                if !matches!(point.value, ExportMetricValue::Gauge(_)) {
                    data.0.extend_from_slice(&[2 << 3, 2]); // aggregation_temporality: CUMULATIVE
                }
                if matches!(point.value, ExportMetricValue::Counter(_)) {
                    data.0.extend_from_slice(&[3 << 3, 1]); // is_monotonic: true
                }
            });
        }
    }

    /// Encode one OTLP/HTTP `ExportMetricsServiceRequest`.
    pub(super) fn encode(
        batch: &RelayTelemetryExportBatch,
        resource: &RelayTelemetryResource,
        meta: &super::ExportBatchMeta,
        now_ns: u64,
    ) -> Vec<u8> {
        let start_ns = unix_nano(meta.started);
        let mut request = Proto(Vec::new());
        request.message(1, |resources| {
            resources.message(1, |out| out.resource(resource));
            resources.message(2, |scope| {
                scope.message(1, |instrumentation| instrumentation.string(1, SCOPE_NAME));
                for point in &batch.points {
                    scope.message(2, |metric| metric.metric(point, meta, start_ns, now_ns));
                }
            });
        });
        request.0
    }

    /// POST an OTLP metrics request to the configured full OTLP metrics URL.
    pub(super) async fn push(
        batch: &RelayTelemetryExportBatch,
        metrics_url: &str,
        resource: &RelayTelemetryResource,
        authorization_bearer_token: &str,
        meta: &super::ExportBatchMeta,
        permit: &crate::DiagnosticsPermit,
    ) -> Result<(), RelayExportError> {
        push_with_resolver(
            batch,
            metrics_url,
            resource,
            authorization_bearer_token,
            meta,
            host_safety::system_resolve,
            permit,
        )
        .await
    }

    async fn push_with_resolver<F, Fut>(
        batch: &RelayTelemetryExportBatch,
        metrics_url: &str,
        resource: &RelayTelemetryResource,
        authorization_bearer_token: &str,
        meta: &super::ExportBatchMeta,
        resolver: F,
        permit: &crate::DiagnosticsPermit,
    ) -> Result<(), RelayExportError>
    where
        F: FnOnce(String, u16) -> Fut,
        Fut: std::future::Future<Output = std::io::Result<Vec<std::net::IpAddr>>>,
    {
        // Include our explicit DNS lookup in the overall attempt deadline.
        tokio::time::timeout(REQUEST_TIMEOUT, async {
            if !permit.valid() {
                return Err(RelayExportError::Request);
            }
            let pin = tokio::select! {
                biased;
                _ = permit.cancelled() => return Err(RelayExportError::Request),
                result = host_safety::resolve_with(metrics_url, resolver) => {
                    result.map_err(|_| RelayExportError::Request)?
                }
            };
            if !permit.valid() {
                return Err(RelayExportError::Request);
            }
            let client = pin.build_client().map_err(|_| RelayExportError::Request)?;
            let body = encode(batch, resource, meta, unix_nano(SystemTime::now()));
            let request = client
                .post(pin.url)
                .header("content-type", "application/x-protobuf")
                .bearer_auth(authorization_bearer_token)
                .body(body);
            if !permit.valid() {
                return Err(RelayExportError::Request);
            }
            let response = tokio::select! {
                biased;
                _ = permit.cancelled() => return Err(RelayExportError::Request),
                result = request.send() => result,
            }
            .map_err(|_| RelayExportError::Request)?;
            if !response.status().is_success() {
                return Err(RelayExportError::Status(response.status().as_u16()));
            }
            Ok(())
        })
        .await
        .map_err(|_| RelayExportError::Request)?
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::app_telemetry::{SyncErrorClass, SyncFailureClassification, SyncFailureStage};
        use crate::export_config::RelayTelemetryResource;
        use crate::relay_telemetry_export::{
            ExportHistogram, ExportMetricPoint, ExportMetricValue, RelayTelemetryExportBatch,
            metric_names,
        };
        use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
        use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
        use opentelemetry_proto::tonic::metrics::v1::{
            AggregationTemporality, metric, number_data_point,
        };
        use prost::Message;

        fn string_key_value(key: &str, value: impl Into<String>) -> KeyValue {
            KeyValue {
                key: key.to_owned(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::StringValue(value.into())),
                }),
                ..Default::default()
            }
        }

        fn test_resource() -> RelayTelemetryResource {
            RelayTelemetryResource {
                service_version: "1.0".into(),
                service_instance_id: "test-instance".into(),
                deployment_environment: "test".into(),
                tenant: "test-tenant".into(),
                os_type: "test-os".into(),
                os_version: "1.0".into(),
                device_model_identifier: None,
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn relay_telemetry_host_safety_rejects_before_any_connection() {
            host_safety::hand_in_direct_http_builder();
            let permit = crate::product_analytics::test_permit();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            for endpoint in [
                format!(
                    "https://public.example:{}/private?secret=query",
                    addr.port()
                ),
                format!("http://public.example:{}/private?secret=query", addr.port()),
                format!("http://user:password@localhost:{}/", addr.port()),
                format!("http://localhost:{}/#fragment", addr.port()),
            ] {
                let result = push_with_resolver(
                    &RelayTelemetryExportBatch::default(),
                    &endpoint,
                    &test_resource(),
                    "bearer-secret",
                    &super::super::ExportBatchMeta::new(SystemTime::now()),
                    |_, _| async { Ok(vec![addr.ip()]) },
                    &permit,
                )
                .await;
                let error = result.unwrap_err();
                assert_eq!(format!("{error:?}"), "Request");
                assert_eq!(
                    error.to_string(),
                    "relay telemetry export request failed to send"
                );
            }
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
                    .await
                    .is_err(),
                "unsafe or malformed destination received a connection"
            );
        }

        async fn receive_metrics(
            stream: &mut tokio::net::TcpStream,
        ) -> Option<ExportMetricsServiceRequest> {
            use tokio::io::AsyncReadExt;
            let mut bytes = Vec::new();
            let end = loop {
                if stream.read_buf(&mut bytes).await.ok()? == 0 {
                    return None;
                }
                if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                    break end + 4;
                }
            };
            let length: usize = std::str::from_utf8(&bytes[..end])
                .unwrap()
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|length| length.trim().parse().unwrap())
                })
                .unwrap();
            while bytes.len() < end + length {
                if stream.read_buf(&mut bytes).await.ok()? == 0 {
                    return None;
                }
            }
            Some(ExportMetricsServiceRequest::decode(&bytes[end..end + length]).unwrap())
        }

        async fn collector(
            statuses: &[u16],
        ) -> (
            String,
            tokio::sync::mpsc::UnboundedReceiver<ExportMetricsServiceRequest>,
            tokio::task::JoinHandle<()>,
        ) {
            use tokio::io::AsyncWriteExt;
            host_safety::hand_in_direct_http_builder();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/metrics", listener.local_addr().unwrap());
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            let statuses = statuses.to_vec();
            let task = tokio::spawn(async move {
                let mut index = 0;
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    // An export deadline can cancel after connect but before
                    // the complete request arrives. Keep accepting later ticks.
                    let Some(request) = receive_metrics(&mut stream).await else {
                        continue;
                    };
                    let status = statuses[index.min(statuses.len() - 1)];
                    index += 1;
                    if tx.send(request).is_err() {
                        break;
                    }
                    // Cancellation can also close a fully received request before its reply.
                    let _ = stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await;
                }
            });
            (endpoint, rx, task)
        }

        fn exporter(
            endpoint: String,
            permit: crate::DiagnosticsPermit,
        ) -> crate::RelayTelemetryExporter {
            exporter_for(
                &transport_nostr::MarmotRelayPlane::full_history(),
                endpoint,
                permit,
            )
        }

        fn exporter_for(
            plane: &transport_nostr::MarmotRelayPlane,
            endpoint: String,
            permit: crate::DiagnosticsPermit,
        ) -> crate::RelayTelemetryExporter {
            crate::RelayTelemetryExporter::new(
                plane,
                crate::RelayTelemetryExportConfig::enabled(endpoint).with_runtime_config(
                    crate::RelayTelemetryRuntimeConfig {
                        authorization_bearer_token: Some("collector-token".into()),
                        resource: Some(test_resource()),
                        ..Default::default()
                    },
                ),
                permit,
            )
            .unwrap()
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn collector_statuses_bound_retries_and_suspend_only_rejected_telemetry() {
            use std::sync::atomic::Ordering;
            use tokio::sync::mpsc::error::TryRecvError;
            for (statuses, expected_attempts, rejected) in [
                (vec![400], 1, true),
                (vec![401], 1, true),
                (vec![403], 1, true),
                (vec![404], 1, true),
                (vec![422], 1, true),
                (vec![500, 500, 200], 3, false),
                (vec![500], 4, false),
            ] {
                let (endpoint, mut requests, server) = collector(&statuses).await;
                let product = crate::ProductAnalytics::default();
                crate::grant(&product);
                let permit = product.permit().unwrap();
                let mut exporter = exporter(endpoint, permit.clone());
                // This proves the attempt budget independently of the collection
                // deadline (covered by the app's stalled-window test). Backoff
                // caps at one second: the two transient rows take about 3s+7s.
                exporter.config.interval = std::time::Duration::from_secs(3600);
                let result = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    exporter.export_once_with_retries(None),
                )
                .await
                .unwrap();
                if statuses.last() == Some(&200) {
                    assert!(result.unwrap() > 0);
                } else {
                    assert!(
                        matches!(result, Err(RelayExportError::Status(status)) if status == statuses[0])
                    );
                }
                for _ in 0..expected_attempts {
                    requests
                        .try_recv()
                        .expect("collector completed every attempt before exporter returned");
                }
                assert!(matches!(requests.try_recv(), Err(TryRecvError::Empty)));
                assert_eq!(permit.telemetry_rejected.load(Ordering::Acquire), rejected);
                assert!(
                    permit.valid(),
                    "OTLP rejection must preserve the product grant"
                );
                assert!(product.permit().is_some());
                if rejected {
                    assert!(matches!(
                        exporter.export_once(None).await,
                        Err(RelayExportError::Request)
                    ));
                    assert!(
                        matches!(requests.try_recv(), Err(TryRecvError::Empty)),
                        "rejected credentials were sent again"
                    );
                }
                server.abort();
            }
        }

        #[cfg(feature = "app-performance-telemetry")]
        fn app_start_attempts(request: &ExportMetricsServiceRequest) -> i64 {
            let point = request.resource_metrics[0].scope_metrics[0]
                .metrics
                .iter()
                .find(|metric| metric.name == metric_names::APP_START_ATTEMPTS)
                .unwrap();
            let Some(metric::Data::Sum(sum)) = &point.data else {
                panic!("expected cumulative counter");
            };
            let Some(number_data_point::Value::AsInt(attempts)) = sum.data_points[0].value else {
                panic!("expected integer counter");
            };
            attempts
        }

        // Preserve the public Some(snapshot) call and its consent boundary while
        // switching to/from the precise recorder API. Recorder-only tests cannot
        // catch rounding pre-consent work into the exported period's sum.
        #[cfg(feature = "app-performance-telemetry")]
        #[tokio::test]
        async fn snapshot_and_recorder_exports_preserve_the_collection_period() {
            use std::time::Duration;

            use crate::app_telemetry::runtime::Outcome;
            use crate::{
                AppPerformanceOperation, AppPerformanceTelemetry, RuntimePerformanceOperation,
            };

            for (precise_baseline, prior_us) in [(false, 0), (false, 800), (true, 800)] {
                let (endpoint, mut requests, server) = collector(&[200]).await;
                let exporter = exporter(endpoint, crate::product_analytics::test_permit());
                let performance = AppPerformanceTelemetry::default();
                let record = |us| {
                    performance.record(
                        AppPerformanceOperation::AppStart,
                        Duration::from_micros(us),
                        true,
                    );
                    performance.record_runtime(
                        RuntimePerformanceOperation::ConversationOpen,
                        Duration::from_micros(us),
                        Outcome::Success,
                    );
                };
                if prior_us != 0 {
                    record(prior_us);
                }
                let mut start = None;
                for (step, (precise, sample_us, exact_sum)) in [
                    (precise_baseline, 0, 0.0),
                    (false, 300, 0.3),
                    (true, 1_200, 1.5),
                    (false, 300, 1.8),
                    (true, 1_200, 3.0),
                ]
                .into_iter()
                .enumerate()
                {
                    if sample_us != 0 {
                        record(sample_us);
                    }
                    if precise {
                        exporter
                            .export_once_with_app_performance_recorder(None, Some(&performance))
                            .await
                            .unwrap();
                    } else {
                        exporter
                            .export_once_with_app_performance(None, Some(performance.snapshot()))
                            .await
                            .unwrap();
                    }
                    let request = requests.try_recv().unwrap();
                    let expected_sum =
                        (precise && (precise_baseline || prior_us == 0)).then_some(exact_sum);
                    for name in [
                        metric_names::APP_START_DURATION,
                        RuntimePerformanceOperation::ConversationOpen.metric_names()[7],
                    ] {
                        let metric = request.resource_metrics[0].scope_metrics[0]
                            .metrics
                            .iter()
                            .find(|metric| metric.name == name)
                            .unwrap();
                        let Some(metric::Data::Histogram(histogram)) = &metric.data else {
                            panic!("expected app/runtime histogram");
                        };
                        let point = &histogram.data_points[0];
                        assert_eq!(
                            point.start_time_unix_nano,
                            *start.get_or_insert(point.start_time_unix_nano)
                        );
                        assert_eq!(point.count, step as u64, "{name}");
                        assert_eq!(
                            point.bucket_counts.iter().sum::<u64>(),
                            step as u64,
                            "{name}"
                        );
                        assert_eq!(
                            point.sum, expected_sum,
                            "{name}, precise baseline {precise_baseline}, prior {prior_us}, step {step}"
                        );
                    }
                }
                server.abort();
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn wire_collection_omits_history_and_uses_the_permit_identity() {
            use cgka_traits::TransportAdapter;

            let fixture = transport_nostr::test_support::AccountPublishFixture::activate().await;
            let inbox_endpoints = fixture
                .plane
                .sanitize_relay_endpoints(vec![fixture.endpoint.clone()], "telemetry fixture")
                .unwrap();
            let (endpoint, mut requests, server) = collector(&[200]).await;
            let product = crate::ProductAnalytics::default();
            crate::grant(&product);
            let permit = product.permit().unwrap();
            let diagnostic_id = permit.diagnostic_id.clone();
            let exporter = exporter_for(&fixture.plane, endpoint, permit);
            let performance = crate::AppPerformanceTelemetry::default();
            for _ in 0..3 {
                performance.record(
                    crate::AppPerformanceOperation::AppStart,
                    std::time::Duration::from_millis(40),
                    true,
                );
            }
            // The fixture's relay answered its activation's REQs.
            fixture.client.messages.handled().await;
            let answered = fixture.plane.telemetry_rollup(None).await.relays[0]
                .eose_latency
                .sample_count();
            let mut relay_baseline = None;
            for expected in [0_u64, 1, 2] {
                // Full-history activation reissues an ordinary inbox REQ with
                // a new attempt, which the relay answers. Its real EOSE
                // tracking computes the timing.
                fixture
                    .adapter
                    .activate_account(cgka_traits::TransportAccountActivation {
                        account_id: fixture.account_id.clone(),
                        inbox_endpoints: inbox_endpoints.clone(),
                        group_subscriptions: Vec::new(),
                        since: None,
                    })
                    .await
                    .unwrap();
                fixture.client.messages.handled().await;
                let rollup = fixture.plane.telemetry_rollup(None).await;
                assert_eq!(
                    rollup.relays.len(),
                    1,
                    "the wire fixture must have real relay telemetry"
                );
                let source = &rollup.relays[0].eose_latency;
                assert_eq!(source.sample_count(), answered + expected + 1);
                let baseline = relay_baseline.get_or_insert_with(|| source.clone());
                if expected != 0 {
                    performance.record(
                        crate::AppPerformanceOperation::AppStart,
                        std::time::Duration::from_millis(40),
                        true,
                    );
                }
                if expected == 1 {
                    exporter
                        .export_once_with_app_performance(None, Some(performance.snapshot()))
                        .await
                        .unwrap();
                } else {
                    exporter
                        .export_once_with_app_performance_recorder(None, Some(&performance))
                        .await
                        .unwrap();
                }
                let request = requests.try_recv().unwrap();
                let resource = request.resource_metrics[0].resource.as_ref().unwrap();
                assert_eq!(
                    resource
                        .attributes
                        .iter()
                        .find(|attr| attr.key == "service.instance.id")
                        .unwrap(),
                    &string_key_value("service.instance.id", &diagnostic_id)
                );
                let metrics = &request.resource_metrics[0].scope_metrics[0].metrics;
                #[cfg(feature = "app-performance-telemetry")]
                assert_eq!(app_start_attempts(&request), expected as i64);
                #[cfg(not(feature = "app-performance-telemetry"))]
                assert!(
                    metrics
                        .iter()
                        .all(|metric| !metric.name.starts_with("app_"))
                );
                let relay_names = [
                    metric_names::FIRST_EVENT_LATENCY,
                    metric_names::EOSE_LATENCY,
                    metric_names::DELIVERY_COUNT,
                    metric_names::REDUNDANT_COUNT,
                ];
                for metric in metrics {
                    let attributes: Vec<_> = match metric.data.as_ref().unwrap() {
                        metric::Data::Histogram(value) => value
                            .data_points
                            .iter()
                            .map(|point| &point.attributes)
                            .collect(),
                        metric::Data::Sum(value) => value
                            .data_points
                            .iter()
                            .map(|point| &point.attributes)
                            .collect(),
                        metric::Data::Gauge(value) => value
                            .data_points
                            .iter()
                            .map(|point| &point.attributes)
                            .collect(),
                        other => panic!("unexpected metric data: {other:?}"),
                    };
                    for attributes in attributes {
                        if relay_names.contains(&metric.name.as_str()) {
                            assert_eq!(
                                attributes,
                                &vec![string_key_value("relay", "wss://relay.example/")]
                            );
                        } else {
                            assert!(
                                attributes.is_empty(),
                                "population metrics carry no identity"
                            );
                        }
                    }
                }
                for name in relay_names {
                    assert_eq!(
                        metrics.iter().filter(|metric| metric.name == name).count(),
                        1,
                        "exactly one resolved relay series for {name}"
                    );
                }
                let eose = metrics
                    .iter()
                    .find(|metric| metric.name == metric_names::EOSE_LATENCY)
                    .unwrap();
                let Some(metric::Data::Histogram(histogram)) = &eose.data else {
                    panic!("EOSE is a histogram on the actual wire");
                };
                assert_eq!(histogram.data_points.len(), 1);
                let point = &histogram.data_points[0];
                assert_eq!(
                    point.count, expected,
                    "exclude history and retain later observations"
                );
                let mut expected_counts: Vec<_> = source
                    .buckets
                    .iter()
                    .zip(&baseline.buckets)
                    .map(|(current, base)| current.count - base.count)
                    .collect();
                expected_counts.push(source.overflow_count - baseline.overflow_count);
                assert_eq!(point.bucket_counts, expected_counts);
                assert_eq!(point.sum, Some((source.sum_ms - baseline.sum_ms) as f64));
            }
            server.abort();
            let _ = server.await;
            fixture.plane.shutdown().await;
        }

        #[tokio::test(start_paused = true)]
        async fn revocation_cancels_a_resolution_that_has_started() {
            let product = crate::ProductAnalytics::default();
            crate::grant(&product);
            let permit = product.permit().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel();
            let send = tokio::spawn(async move {
                push_with_resolver(
                    &RelayTelemetryExportBatch::default(),
                    "https://collector.example/metrics",
                    &test_resource(),
                    "token",
                    &super::super::ExportBatchMeta::new(SystemTime::now()),
                    |_, _| async move {
                        tx.send(()).unwrap();
                        std::future::pending::<std::io::Result<Vec<std::net::IpAddr>>>().await
                    },
                    &permit,
                )
                .await
            });
            let ready = tokio::time::timeout(std::time::Duration::from_secs(5), rx).await;
            if !matches!(ready, Ok(Ok(()))) {
                send.abort();
            }
            ready
                .expect("the resolver must start before revocation")
                .unwrap();
            product.revoke_memory();
            let result = tokio::time::timeout(std::time::Duration::from_secs(1), send)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(result, Err(RelayExportError::Request)));

            crate::grant(&product);
            let stale = product.permit().unwrap();
            product.revoke_memory();
            let result = push_with_resolver(
                &RelayTelemetryExportBatch::default(),
                "https://collector.example/metrics",
                &test_resource(),
                "token",
                &super::super::ExportBatchMeta::new(SystemTime::now()),
                |_, _| -> std::future::Ready<std::io::Result<Vec<std::net::IpAddr>>> {
                    panic!("a stale grant reached DNS")
                },
                &stale,
            )
            .await;
            assert!(matches!(result, Err(RelayExportError::Request)));
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn revocation_cancels_a_request_after_the_collector_accepts_it() {
            host_safety::hand_in_direct_http_builder();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/metrics", listener.local_addr().unwrap());
            let (tx, rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                receive_metrics(&mut stream)
                    .await
                    .expect("complete metrics request before revocation");
                tx.send(()).unwrap();
                std::future::pending::<()>().await;
                drop(stream);
            });
            let product = crate::ProductAnalytics::default();
            crate::grant(&product);
            let exporter = exporter(endpoint, product.permit().unwrap());
            let send = tokio::spawn(async move { exporter.export_once(None).await });
            let ready = tokio::time::timeout(std::time::Duration::from_secs(5), rx).await;
            if !matches!(ready, Ok(Ok(()))) {
                send.abort();
                server.abort();
            }
            ready
                .expect("the collector must accept the request before revocation")
                .unwrap();
            product.revoke_memory();
            let result = tokio::time::timeout(std::time::Duration::from_secs(10), send)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(result, Err(RelayExportError::Request)));
            server.abort();
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn initial_shutdown_finishes_before_connecting() {
            host_safety::hand_in_direct_http_builder();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/metrics", listener.local_addr().unwrap());
            let product = crate::ProductAnalytics::default();
            crate::grant(&product);
            let mut exporter = exporter(endpoint, product.permit().unwrap());
            exporter.config.interval = std::time::Duration::from_millis(500);
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(true);

            let stopped_without_connection =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::select! {
                        biased;
                        accepted = listener.accept() => {
                            drop(accepted.expect("the collector accept must succeed"));
                            false
                        }
                        () = exporter.run(shutdown_rx) => true,
                    }
                })
                .await
                .expect("an exporter with initial shutdown set must finish");

            assert!(
                stopped_without_connection,
                "an exporter with initial shutdown set connected to the collector"
            );
            drop(shutdown_tx);
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn periodic_export_stops_after_shutdown_channel_close_or_consent_revocation() {
            for stop in ["shutdown", "closed", "revoked", "plain"] {
                let (endpoint, mut requests, server) = collector(&[200]).await;
                let product = crate::ProductAnalytics::default();
                crate::grant(&product);
                let collector_url = reqwest::Url::parse(&endpoint).unwrap();
                let mut exporter = exporter(endpoint, product.permit().unwrap());
                // This also bounds each HTTP attempt; leave room for scheduling
                // and socket I/O instead of cancelling healthy requests at 25ms.
                exporter.config.interval = std::time::Duration::from_millis(500);
                if stop == "shutdown" {
                    use tokio::io::AsyncWriteExt;
                    // Deterministically exercise abandoned attempts before any
                    // headers, within headers, and within a declared body.
                    for prefix in [
                        b"".as_slice(),
                        b"POST /metrics HTTP/1.1\r\n",
                        b"POST /metrics HTTP/1.1\r\nContent-Length: 12\r\n\r\n",
                    ] {
                        let mut stream = tokio::net::TcpStream::connect((
                            collector_url.host_str().unwrap(),
                            collector_url.port().unwrap(),
                        ))
                        .await
                        .unwrap();
                        stream.write_all(prefix).await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                }
                let (tx, rx) = tokio::sync::watch::channel(false);
                if stop == "shutdown" {
                    // Leave an unseen false update ready before the worker
                    // enters its periodic select, so its continuation does not
                    // depend on racing a timer or a completed HTTP request.
                    tx.send(false).unwrap();
                }
                let performance = crate::AppPerformanceTelemetry::default();
                let worker = if stop == "plain" {
                    tokio::spawn(exporter.run(rx))
                } else {
                    tokio::spawn(exporter.run_with_app_performance(rx, performance.clone()))
                };
                #[cfg(feature = "app-performance-telemetry")]
                let mut worker = worker;
                let first =
                    tokio::time::timeout(std::time::Duration::from_secs(10), requests.recv())
                        .await
                        .unwrap()
                        .unwrap();
                if stop == "plain" || !cfg!(feature = "app-performance-telemetry") {
                    assert!(
                        first.resource_metrics[0].scope_metrics[0]
                            .metrics
                            .iter()
                            .all(|metric| !metric.name.starts_with("app_")),
                        "relay-only export adds no app-performance source"
                    );
                }
                #[cfg(feature = "app-performance-telemetry")]
                if stop != "plain" {
                    assert_eq!(app_start_attempts(&first), 0);
                    performance.record(
                        crate::AppPerformanceOperation::AppStart,
                        std::time::Duration::from_millis(1),
                        true,
                    );
                    // Initial-window retries reuse its original performance snapshot.
                    // Only a new periodic collection can include the added sample.
                    tokio::time::timeout(std::time::Duration::from_secs(10), async {
                        loop {
                            let request = tokio::select! {
                                request = requests.recv() => request.expect("collector stopped"),
                                result = &mut worker => panic!("worker stopped before resampling: {result:?}"),
                            };
                            match app_start_attempts(&request) {
                                0 => continue,
                                1 => break,
                                other => panic!("unexpected attempts: {other}"),
                            }
                        }
                    })
                    .await
                    .expect("a periodic collection must sample updated performance after a false shutdown update");
                }
                match stop {
                    "shutdown" | "plain" => {
                        tx.send(true).unwrap();
                    }
                    "closed" => drop(tx),
                    _ => product.revoke_memory(),
                }
                tokio::time::timeout(std::time::Duration::from_secs(10), worker)
                    .await
                    .unwrap()
                    .unwrap();
                server.abort();
                let _ = server.await;
            }
        }

        #[test]
        fn zero_values_survive_encoding_and_omitted_sums_stay_absent() {
            let mut meta = super::super::ExportBatchMeta::new(UNIX_EPOCH);
            meta.omitted_sums.insert(metric_names::APP_START_DURATION);
            let histogram = || {
                ExportMetricValue::Histogram(ExportHistogram {
                    bounds_ms: vec![10],
                    bucket_counts: vec![0],
                    overflow_count: 0,
                    sum_ms: 0,
                })
            };
            let point = |name, value| ExportMetricPoint {
                name,
                relay: None,
                failure: None,
                value,
            };
            let batch = RelayTelemetryExportBatch {
                points: vec![
                    point(metric_names::DELIVERY_COUNT, ExportMetricValue::Counter(0)),
                    point(
                        metric_names::FIRST_DELIVERER_RATE,
                        ExportMetricValue::Gauge(0.0),
                    ),
                    point(metric_names::CROSS_RELAY_SPREAD, histogram()),
                    point(metric_names::APP_START_DURATION, histogram()),
                ],
            };
            let bytes = encode(&batch, &test_resource(), &meta, 200);
            let request = ExportMetricsServiceRequest::decode(bytes.as_slice()).unwrap();
            let metrics = &request.resource_metrics[0].scope_metrics[0].metrics;
            let Some(metric::Data::Sum(sum)) = &metrics[0].data else {
                panic!("expected sum");
            };
            assert!(sum.is_monotonic);
            assert_eq!(
                sum.aggregation_temporality(),
                AggregationTemporality::Cumulative
            );
            assert_eq!(
                sum.data_points[0].value,
                Some(number_data_point::Value::AsInt(0))
            );
            let Some(metric::Data::Gauge(gauge)) = &metrics[1].data else {
                panic!("expected gauge");
            };
            assert_eq!(
                gauge.data_points[0].value,
                Some(number_data_point::Value::AsDouble(0.0))
            );
            for (metric, expected) in [(&metrics[2], Some(0.0)), (&metrics[3], None)] {
                let Some(metric::Data::Histogram(histogram)) = &metric.data else {
                    panic!("expected histogram");
                };
                assert_eq!(histogram.data_points[0].sum, expected, "{}", metric.name);
                assert_eq!(histogram.data_points[0].bucket_counts, [0, 0]);
            }
        }

        #[test]
        fn encode_maps_points_to_otlp_metrics() {
            let batch = RelayTelemetryExportBatch {
                points: vec![
                    ExportMetricPoint {
                        name: metric_names::DELIVERY_COUNT,
                        relay: Some("wss://a.example".into()),
                        failure: None,
                        value: ExportMetricValue::Counter(7),
                    },
                    ExportMetricPoint {
                        name: metric_names::FIRST_DELIVERER_RATE,
                        relay: Some("wss://a.example".into()),
                        failure: None,
                        value: ExportMetricValue::Gauge(0.5),
                    },
                    ExportMetricPoint {
                        name: metric_names::CROSS_RELAY_SPREAD,
                        relay: None,
                        failure: None,
                        value: ExportMetricValue::Histogram(ExportHistogram {
                            bounds_ms: vec![10, 50],
                            bucket_counts: vec![1, 2],
                            overflow_count: 3,
                            sum_ms: 123,
                        }),
                    },
                    ExportMetricPoint {
                        name: metric_names::APP_ACCOUNT_SYNC_FAILURES,
                        relay: None,
                        failure: Some(SyncFailureClassification::new(
                            SyncFailureStage::CgkaIngest,
                            SyncErrorClass::Protocol,
                        )),
                        value: ExportMetricValue::Counter(2),
                    },
                ],
            };

            let bytes = encode(
                &batch,
                &RelayTelemetryResource {
                    service_version: "1.4.2".to_owned(),
                    service_instance_id: "8e1ca50b-05a2-4c31-a31c-1e69c75a9366".to_owned(),
                    deployment_environment: "staging".to_owned(),
                    tenant: "mdk-ios".to_owned(),
                    os_type: "ios".to_owned(),
                    os_version: "17.5".to_owned(),
                    device_model_identifier: Some("iPhone15,3".to_owned()),
                },
                &super::super::ExportBatchMeta::new(
                    SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(100),
                ),
                200,
            );
            let request = ExportMetricsServiceRequest::decode(bytes.as_slice()).unwrap();
            let resource = request.resource_metrics[0].resource.as_ref().unwrap();
            fn string_attr<'a>(attributes: &'a [KeyValue], key: &str) -> Option<&'a str> {
                let attr = attributes.iter().find(|attr| attr.key == key)?;
                match attr.value.as_ref()?.value.as_ref()? {
                    any_value::Value::StringValue(value) => Some(value),
                    other => panic!("expected string attribute, got {other:?}"),
                }
            }
            let resource_attr = |key| string_attr(&resource.attributes, key);

            assert_eq!(resource_attr("service.name"), Some("mdk"));
            assert_eq!(resource_attr("service.namespace"), Some("marmot"));
            assert_eq!(resource_attr("service.version"), Some("1.4.2"));
            assert_eq!(
                resource_attr("service.instance.id"),
                Some("8e1ca50b-05a2-4c31-a31c-1e69c75a9366")
            );
            assert_eq!(
                resource_attr("deployment.environment.name"),
                Some("staging")
            );
            assert_eq!(resource_attr("deployment.environment"), None);
            assert_eq!(resource_attr("tenant"), Some("mdk-ios"));
            assert_eq!(resource_attr("os.type"), Some("ios"));
            assert_eq!(resource_attr("os.version"), Some("17.5"));
            assert_eq!(resource_attr("device.model.identifier"), Some("iPhone15,3"));

            let scope_metrics = &request.resource_metrics[0].scope_metrics[0];
            assert_eq!(
                scope_metrics.scope.as_ref().unwrap().name,
                "marmot.relay_telemetry"
            );
            assert_eq!(scope_metrics.metrics.len(), 4);
            assert_eq!(scope_metrics.metrics[0].unit, "1");
            assert_eq!(scope_metrics.metrics[1].unit, "1");
            assert_eq!(scope_metrics.metrics[2].name, "cross_relay_spread_ms");
            assert_eq!(scope_metrics.metrics[2].unit, "ms");
            let classified = match &scope_metrics.metrics[3].data {
                Some(metric::Data::Sum(sum)) => &sum.data_points[0],
                other => panic!("expected classified failure sum, got {other:?}"),
            };
            let attribute = |key| string_attr(&classified.attributes, key);
            assert_eq!(attribute("failure_stage"), Some("cgka_ingest"));
            assert_eq!(attribute("error_class"), Some("protocol"));
            assert_eq!(classified.attributes.len(), 2);

            // Counter -> monotonic cumulative Sum, carrying the relay label.
            let sum = match &scope_metrics.metrics[0].data {
                Some(metric::Data::Sum(sum)) => sum,
                other => panic!("expected sum, got {other:?}"),
            };
            assert!(sum.is_monotonic);
            assert_eq!(
                sum.aggregation_temporality,
                AggregationTemporality::Cumulative as i32
            );
            let point = &sum.data_points[0];
            assert_eq!(point.value, Some(number_data_point::Value::AsInt(7)));
            assert_eq!(point.start_time_unix_nano, 100);
            assert_eq!(point.time_unix_nano, 200);
            assert_eq!(point.attributes[0].key, "relay");

            // Gauges preserve their live value instead of becoming cumulative sums.
            let gauge = match &scope_metrics.metrics[1].data {
                Some(metric::Data::Gauge(gauge)) => gauge,
                other => panic!("expected gauge, got {other:?}"),
            };
            assert_eq!(gauge.data_points.len(), 1);
            let point = &gauge.data_points[0];
            assert_eq!(point.value, Some(number_data_point::Value::AsDouble(0.5)));
            assert_eq!(
                (point.start_time_unix_nano, point.time_unix_nano),
                (100, 200)
            );
            assert_eq!(point.attributes.len(), 1);
            assert_eq!(
                point.attributes[0],
                string_key_value("relay", "wss://a.example")
            );

            // Histogram -> bucket_counts = per-bucket + overflow, same bounds and sum, no label.
            let histogram = match &scope_metrics.metrics[2].data {
                Some(metric::Data::Histogram(histogram)) => histogram,
                other => panic!("expected histogram, got {other:?}"),
            };
            assert_eq!(
                histogram.aggregation_temporality,
                AggregationTemporality::Cumulative as i32
            );
            assert_eq!(histogram.data_points.len(), 1);
            let point = &histogram.data_points[0];
            assert_eq!(
                (point.start_time_unix_nano, point.time_unix_nano),
                (100, 200)
            );
            assert!(
                point.attributes.is_empty(),
                "population metric carries no label"
            );
            assert_eq!(point.bucket_counts, vec![1, 2, 3]);
            assert_eq!(point.explicit_bounds, vec![10.0, 50.0]);
            assert_eq!(point.count, 6);
            assert_eq!(point.sum, Some(123.0));
        }
    }
}

#[cfg(feature = "otlp-export")]
impl RelayTelemetryExporter {
    /// Build the batch and push it once to the configured collector.
    ///
    /// Returns the number of metric points pushed.
    pub async fn export_once(
        &self,
        engine: Option<EngineReorgMetrics>,
    ) -> Result<usize, RelayExportError> {
        self.export_once_with_app_performance(engine, None).await
    }

    /// Build the batch with optional app-performance rollups and push it once.
    ///
    /// This snapshot-taking entry point preserves the existing host API. App/runtime
    /// histogram sums are omitted on the wire because snapshots contain only rounded
    /// sums; counts and buckets still accumulate from the collection baseline.
    /// Use [`Self::export_once_with_app_performance_recorder`] for precise sums.
    pub async fn export_once_with_app_performance(
        &self,
        engine: Option<EngineReorgMetrics>,
        app_performance: Option<AppPerformanceSnapshot>,
    ) -> Result<usize, RelayExportError> {
        self.export_once_with_precise_app_performance(
            engine,
            app_performance.map(|snapshot| (snapshot, Default::default())),
        )
        .await
    }

    /// Capture optional app-performance rollups with precise sums and push once.
    ///
    /// A nonempty snapshot-only baseline has no exact sum, so its app/runtime sums
    /// remain omitted for that collection period even when using this method.
    pub async fn export_once_with_app_performance_recorder(
        &self,
        engine: Option<EngineReorgMetrics>,
        app_performance: Option<&AppPerformanceTelemetry>,
    ) -> Result<usize, RelayExportError> {
        self.export_once_with_precise_app_performance(
            engine,
            export_performance_snapshot(app_performance),
        )
        .await
    }

    async fn export_once_with_precise_app_performance(
        &self,
        engine: Option<EngineReorgMetrics>,
        app_performance: Option<ExportPerformanceSnapshot>,
    ) -> Result<usize, RelayExportError> {
        if !self.permit.valid()
            || self
                .permit
                .telemetry_rejected
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(RelayExportError::Request);
        }
        let endpoint = self
            .config
            .endpoint
            .clone()
            .ok_or(RelayExportError::MissingEndpoint)?;
        let resource = self
            .config
            .resource
            .as_ref()
            .ok_or(RelayExportError::MissingResource)?;
        let authorization_bearer_token = self
            .config
            .authorization_bearer_token
            .as_deref()
            .ok_or(RelayExportError::MissingAuthorizationToken)?;
        // Baseline every source series before resolving export labels. A relay whose
        // label becomes available later must not expose its pre-consent history.
        let rollup = self.relay_plane.telemetry_rollup(engine).await;
        let internal_labels = RelayLabelResolution::from_pairs(rollup.relays.iter().map(|relay| {
            (
                RelayIndex(relay.relay_index),
                cgka_traits::TransportEndpoint(relay.relay_index.to_string()),
            )
        }));
        let raw_batch = build_export_batch(&rollup, &internal_labels);
        let app_start = raw_batch.points.len();
        #[cfg(feature = "app-performance-telemetry")]
        let raw_batch = {
            let mut batch = raw_batch;
            if let Some((snapshot, _)) = &app_performance {
                append_app_performance_points(&mut batch.points, snapshot);
            }
            batch
        };
        // Track the schema's app histograms directly, including runtime operations;
        // unlabeled relay histograms must keep their existing sum handling.
        let app_histograms: std::collections::BTreeSet<_> = raw_batch.points[app_start..]
            .iter()
            .filter(|point| matches!(point.value, ExportMetricValue::Histogram(_)))
            .map(|point| point.name)
            .collect();
        let sums_us = app_performance.map(|(_, sums)| sums).unwrap_or_default();
        let (mut batch, meta) = self.since_baseline(raw_batch, &sums_us, &app_histograms);
        if !self.permit.valid() {
            return Err(RelayExportError::Request);
        }
        let resolution = self
            .relay_plane
            .resolve_relay_labels(&self.config)
            .await
            .unwrap_or_default();
        batch.points.retain_mut(|point| {
            let Some(index) = point.relay.as_deref() else {
                return true;
            };
            let Some(endpoint) = index
                .parse()
                .ok()
                .and_then(|index| resolution.label_for(RelayIndex(index)))
            else {
                return false;
            };
            point.relay = Some(endpoint.0.clone());
            true
        });
        if !self.permit.valid() {
            return Err(RelayExportError::Request);
        }
        let count = batch.len();
        otlp::push(
            &batch,
            &endpoint,
            resource,
            authorization_bearer_token,
            &meta,
            &self.permit,
        )
        .await
        .inspect_err(|error| {
            if matches!(error, RelayExportError::Status(400 | 401 | 403 | 404 | 422)) {
                self.permit.reject_telemetry();
            }
        })?;
        tracing::debug!(
            target: "marmot_observability::relay_telemetry_export",
            method = "export_once",
            point_count = count,
            "pushed relay telemetry export batch"
        );
        Ok(count)
    }

    /// Build and push once, retrying transient failures within one export window.
    ///
    /// Performs the initial attempt plus up to three retries with exponential
    /// backoff. Attempts are deadline-bound by the configured interval, so a
    /// failed collector never creates a disk queue or spills into the next
    /// scheduled window.
    pub async fn export_once_with_retries(
        &self,
        engine: Option<EngineReorgMetrics>,
    ) -> Result<usize, RelayExportError> {
        self.export_once_with_retries_and_app_performance(engine, None)
            .await
    }

    async fn export_once_with_retries_and_app_performance(
        &self,
        engine: Option<EngineReorgMetrics>,
        app_performance: Option<ExportPerformanceSnapshot>,
    ) -> Result<usize, RelayExportError> {
        let deadline = Instant::now() + self.config.interval;
        let mut last_error = None;
        for attempt in 0..EXPORT_MAX_ATTEMPTS {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            match tokio::time::timeout(
                remaining,
                self.export_once_with_precise_app_performance(
                    engine.clone(),
                    app_performance.clone(),
                ),
            )
            .await
            {
                Ok(Ok(count)) => return Ok(count),
                Ok(Err(err @ RelayExportError::Status(400 | 401 | 403 | 404 | 422))) => {
                    return Err(err);
                }
                Ok(Err(err)) => last_error = Some(err),
                Err(_) => last_error = Some(RelayExportError::Request),
            }
            if attempt + 1 >= EXPORT_MAX_ATTEMPTS {
                break;
            }
            let delay = retry_delay(self.config.interval, attempt);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            tokio::time::sleep(delay.min(remaining)).await;
        }
        Err(last_error.unwrap_or(RelayExportError::Request))
    }

    /// Poll-and-push on the configured interval until `shutdown` flips to `true`.
    ///
    /// Engine reorg metrics are not yet folded into the periodic loop; it
    /// reports adapter and relay-plane metrics until the engine snapshot is
    /// wired in at this seam.
    pub async fn run(self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        self.run_loop(&mut shutdown, None).await;
    }

    /// Poll-and-push until `shutdown` flips to `true`. App performance joins
    /// the relay series only with `app-performance-telemetry`.
    pub async fn run_with_app_performance(
        self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
        app_performance: AppPerformanceTelemetry,
    ) {
        #[cfg(feature = "app-performance-telemetry")]
        let source = Some(app_performance);
        #[cfg(not(feature = "app-performance-telemetry"))]
        let source = {
            let _ = app_performance;
            None
        };
        self.run_loop(&mut shutdown, source).await;
    }

    async fn run_loop(
        self,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
        app_performance: Option<AppPerformanceTelemetry>,
    ) {
        if *shutdown.borrow() {
            return;
        }
        if self
            .export_once_with_retries_and_app_performance(
                None,
                export_performance_snapshot(app_performance.as_ref()),
            )
            .await
            .is_err()
        {
            tracing::warn!(
                target: "marmot_observability::relay_telemetry_export",
                method = "run",
                "relay telemetry export push failed"
            );
        }
        loop {
            if !self.permit.valid()
                || self
                    .permit
                    .telemetry_rejected
                    .load(std::sync::atomic::Ordering::Acquire)
            {
                break;
            }
            let delay = jittered_export_interval(self.config.interval);
            tokio::select! {
                _ = self.permit.cancelled()=>break,
                _ = tokio::time::sleep(delay) => {
                    if self
                        .export_once_with_retries_and_app_performance(
                            None,
                            export_performance_snapshot(app_performance.as_ref()),
                        )
                        .await
                        .is_err()
                    {
                        tracing::warn!(
                            target: "marmot_observability::relay_telemetry_export",
                            method = "run",
                            "relay telemetry export push failed"
                        );
                    }
                }
                result = shutdown.changed() => {
                    // `changed()` errors when the sender is dropped; treat that
                    // as a shutdown too, otherwise the branch would resolve
                    // immediately every iteration and spin the loop.
                    if result.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

impl RelayTelemetryExporter {
    /// Subtract the collection-period baseline. App/runtime histograms carry
    /// precise microsecond sums (`sums_us`); relay histograms subtract in
    /// whole milliseconds. A decrease in any counter, bucket, or precise sum
    /// starts a new collection period.
    #[cfg(any(test, feature = "otlp-export"))]
    fn since_baseline(
        &self,
        current: RelayTelemetryExportBatch,
        sums_us: &crate::app_telemetry::DurationSums,
        app_histograms: &std::collections::BTreeSet<&'static str>,
    ) -> (RelayTelemetryExportBatch, ExportBatchMeta) {
        let mut state = self.baseline.lock().unwrap_or_else(|e| e.into_inner());
        let reset = state.as_ref().is_some_and(|period| {
            current.points.iter().any(|point| {
                let sum_reset = matches!(
                    (sums_us.get(point.name), period.previous_sums_us.get(point.name)),
                    (Some(sum), Some(previous)) if sum < previous
                );
                sum_reset
                    || period
                        .previous
                        .points
                        .iter()
                        .find(|old| old.same_series(point))
                        .is_some_and(|old| metric_reset(&point.value, &old.value))
            })
        });
        if state.is_none() || reset {
            *state = Some(ExportCollectionPeriod {
                started: std::time::SystemTime::now(),
                baseline: current.clone(),
                previous: current.clone(),
                baseline_sums_us: sums_us.clone(),
                previous_sums_us: sums_us.clone(),
            });
        }
        let period = state.as_mut().expect("initialized export baseline");
        for point in &current.points {
            if let Some(old) = period
                .previous
                .points
                .iter_mut()
                .find(|old| old.same_series(point))
            {
                *old = point.clone();
            } else {
                period.previous.points.push(point.clone());
            }
        }
        for (name, sum) in sums_us {
            period.previous_sums_us.insert(*name, *sum);
        }
        let mut meta = ExportBatchMeta::new(period.started);
        let baseline = &mut period.baseline;
        let mut output = current;
        for point in &mut output.points {
            let existing = baseline
                .points
                .iter()
                .position(|old| old.same_series(point));
            let is_new = existing.is_none();
            // Optional sources may already contain pre-consent history when first
            // supplied. Establish their baseline before exporting any cumulative data.
            let index = existing.unwrap_or_else(|| {
                baseline.points.push(point.clone());
                baseline.points.len() - 1
            });
            let old = &baseline.points[index];
            match (&mut point.value, &old.value) {
                (ExportMetricValue::Counter(value), ExportMetricValue::Counter(base)) => {
                    *value -= base
                }
                (ExportMetricValue::Histogram(value), ExportMetricValue::Histogram(base)) => {
                    for (count, base) in value.bucket_counts.iter_mut().zip(&base.bucket_counts) {
                        *count -= base;
                    }
                    value.overflow_count -= base.overflow_count;
                    let precise = sums_us.get(point.name).copied();
                    let precise_baseline = period.baseline_sums_us.get(point.name).copied();
                    if let Some(sum) = precise {
                        match precise_baseline {
                            Some(base_sum) => {
                                // Keep the exact microsecond delta for the OTLP
                                // encoder so fractional milliseconds survive.
                                let delta_us = sum.saturating_sub(base_sum);
                                value.sum_ms = delta_us / 1_000;
                                meta.precise_sums_us.insert(point.name, delta_us);
                            }
                            None if is_new => {
                                // A new precise series starts at zero, so its
                                // exact current sum becomes the baseline.
                                value.sum_ms = 0;
                                period.baseline_sums_us.insert(point.name, sum);
                                meta.precise_sums_us.insert(point.name, 0);
                            }
                            None if base.overflow_count == 0
                                && base.sum_ms == 0
                                && base.bucket_counts.iter().all(|count| *count == 0) =>
                            {
                                // An empty rounded baseline is exactly zero. A
                                // nonempty one can hide sub-millisecond history.
                                value.sum_ms = sum / 1_000;
                                period.baseline_sums_us.insert(point.name, 0);
                                meta.precise_sums_us.insert(point.name, sum);
                            }
                            None => {
                                value.sum_ms = value.sum_ms.saturating_sub(base.sum_ms);
                                meta.omitted_sums.insert(point.name);
                            }
                        }
                    } else {
                        value.sum_ms = value.sum_ms.saturating_sub(base.sum_ms);
                        if app_histograms.contains(&point.name) {
                            meta.omitted_sums.insert(point.name);
                        }
                    }
                }
                _ => {}
            }
        }
        for index in 0..output.points.len() {
            let point = &output.points[index];
            let count = |name| {
                output
                    .points
                    .iter()
                    .find_map(|p| match p.value {
                        ExportMetricValue::Counter(v)
                            if p.name == name
                                && (point.name == metric_names::OBSERVED_REORG_RATE
                                    || p.relay == point.relay) =>
                        {
                            Some(v)
                        }
                        _ => None,
                    })
                    .unwrap_or(0)
            };
            let (numerator, total) = match point.name {
                metric_names::OBSERVED_REORG_RATE => {
                    let settles = count(metric_names::SETTLES);
                    (count(metric_names::POST_SETTLE_REORGS), settles)
                }
                metric_names::FIRST_DELIVERER_RATE => {
                    let total = count(metric_names::DELIVERY_COUNT);
                    (
                        total.saturating_sub(count(metric_names::REDUNDANT_COUNT)),
                        total,
                    )
                }
                _ => continue,
            };
            output.points[index].value = ExportMetricValue::Gauge(if total == 0 {
                0.0
            } else {
                numerator as f64 / total as f64
            });
        }
        (output, meta)
    }
}

#[cfg(any(test, feature = "otlp-export"))]
fn metric_reset(value: &ExportMetricValue, baseline: &ExportMetricValue) -> bool {
    match (value, baseline) {
        (ExportMetricValue::Counter(value), ExportMetricValue::Counter(base)) => value < base,
        (ExportMetricValue::Histogram(value), ExportMetricValue::Histogram(base)) => {
            value.bounds_ms != base.bounds_ms
                || value.bucket_counts.len() != base.bucket_counts.len()
                || value.sum_ms < base.sum_ms
                || value.overflow_count < base.overflow_count
                || value
                    .bucket_counts
                    .iter()
                    .zip(&base.bucket_counts)
                    .any(|(v, b)| v < b)
        }
        (ExportMetricValue::Gauge(_), ExportMetricValue::Gauge(_)) => false,
        _ => true,
    }
}

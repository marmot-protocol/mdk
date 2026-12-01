//! Host-app performance telemetry value types.

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum HostPerformanceOperationFfi {
    SplashReady,
    ForegroundLocalReady,
    OutboundMessageVisible,
    InboundMessageVisible,
    ConversationLocalVisible,
    ConversationComposerReady,
    LinuxStartupBeforeVault,
    LinuxStartupAfterVault,
    WindowInit,
    FontsInit,
    RuntimeInit,
    AccountLoad,
    AccountSwitch,
    FrameUpdate,
    FrameLayout,
    FrameDraw,
    FramePresent,
    LinuxFramePostPresent,
    LinuxFrameUntilPresent,
    LinuxFrameIdleWait,
    ChatListLoad,
    ContactsLoad,
    ArchivedChatListLoad,
    ProfileLoad,
    ProfileRead,
    TimelineOpen,
    TimelinePage,
    TimelineHandoff,
    TimelineApply,
    MessageSend,
    MessageSearch,
    ConversationSearch,
    MediaQueueWait,
    MediaPrepare,
    MediaLoad,
    MediaCacheRead,
    MediaDecode,
    MediaApply,
    LinuxVaultDeriveKey,
    LinuxVaultOpen,
    LinuxVaultCreate,
    LinuxVaultPersist,
    SettingsSave,
}

/// Bounded runtime diagnostics. Operation names are defined by MDK, never callers.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RuntimePerformanceSnapshotFfi {
    pub operation: String,
    pub started: u64,
    pub completed: u64,
    pub successes: u64,
    pub failures: u64,
    pub cancelled: u64,
    pub timeouts: u64,
    pub not_ready: u64,
    pub in_flight: u64,
    pub oldest_tracked_in_flight_ms: u64,
    pub untracked_in_flight: u64,
    pub duration_ms: DurationHistogramSnapshotFfi,
}
impl From<marmot_app::RuntimePerformanceSnapshot> for RuntimePerformanceSnapshotFfi {
    fn from(v: marmot_app::RuntimePerformanceSnapshot) -> Self {
        let marmot_app::RuntimePerformanceSnapshot {
            operation,
            started,
            completed,
            successes,
            failures,
            cancelled,
            timeouts,
            not_ready,
            in_flight,
            oldest_tracked_in_flight_ms,
            untracked_in_flight,
            duration_ms,
        } = v;
        Self {
            operation: operation.as_str().into(),
            started,
            completed,
            successes,
            failures,
            cancelled,
            timeouts,
            not_ready,
            in_flight,
            oldest_tracked_in_flight_ms,
            untracked_in_flight,
            duration_ms: DurationHistogramSnapshotFfi {
                buckets: duration_ms
                    .buckets
                    .into_iter()
                    .map(|b| DurationHistogramBucketFfi {
                        upper_bound_ms: b.upper_bound_ms,
                        count: b.count,
                    })
                    .collect(),
                overflow_count: duration_ms.overflow_count,
                sum_ms: duration_ms.sum_ms,
            },
        }
    }
}

/// One fixed-bucket duration histogram bucket.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DurationHistogramBucketFfi {
    /// Inclusive upper bound of the bucket, in milliseconds.
    pub upper_bound_ms: u64,
    /// Samples whose duration fell in this bucket.
    pub count: u64,
}

/// Aggregate duration histogram: counts, bounds, and a saturating
/// millisecond sum only.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DurationHistogramSnapshotFfi {
    /// Buckets ordered by ascending upper bound.
    pub buckets: Vec<DurationHistogramBucketFfi>,
    /// Samples whose duration exceeded the largest bucket bound.
    pub overflow_count: u64,
    /// Saturating sum of all observed durations, in milliseconds.
    pub sum_ms: u64,
}

/// Cumulative counters and duration histogram for one reviewed operation.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AppPerformanceOperationSnapshotFfi {
    /// Operation attempts since process start.
    pub attempts: u64,
    /// Successful operations since process start.
    pub successes: u64,
    /// Failed operations since process start.
    pub failures: u64,
    /// Duration histogram in local monotonic milliseconds.
    pub duration_ms: DurationHistogramSnapshotFfi,
}

impl From<marmot_app::AppPerformanceOperationSnapshot> for AppPerformanceOperationSnapshotFfi {
    fn from(value: marmot_app::AppPerformanceOperationSnapshot) -> Self {
        Self {
            attempts: value.attempts,
            successes: value.successes,
            failures: value.failures,
            duration_ms: DurationHistogramSnapshotFfi {
                buckets: value
                    .duration_ms
                    .buckets
                    .iter()
                    .map(|bucket| DurationHistogramBucketFfi {
                        upper_bound_ms: bucket.upper_bound_ms,
                        count: bucket.count,
                    })
                    .collect(),
                overflow_count: value.duration_ms.overflow_count,
                sum_ms: value.duration_ms.sum_ms,
            },
        }
    }
}

/// Process-wide app-performance snapshot for host debug/diagnostics surfaces.
///
/// Aggregate counters and fixed-bucket histograms per reviewed operation only:
/// no account, group, message, relay, URL, pubkey, payload, or key material.
///
/// The field-per-operation layout is deliberate: it mirrors
/// `marmot_app::AppPerformanceSnapshot` exactly, so adding a phase to the app
/// telemetry fails this conversion's exhaustive struct literal until the FFI
/// surface is reviewed and updated in lockstep.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AppPerformanceSnapshotFfi {
    pub runtime_operations: Vec<RuntimePerformanceSnapshotFfi>,
    pub app_start: AppPerformanceOperationSnapshotFfi,
    pub directory_subscription_sync: AppPerformanceOperationSnapshotFfi,
    pub account_reconcile: AppPerformanceOperationSnapshotFfi,
    pub account_open: AppPerformanceOperationSnapshotFfi,
    pub account_worker_readiness: AppPerformanceOperationSnapshotFfi,
    pub account_session_open: AppPerformanceOperationSnapshotFfi,
    pub account_group_hydration: AppPerformanceOperationSnapshotFfi,
    pub account_profile_load: AppPerformanceOperationSnapshotFfi,
    pub account_transport_activation: AppPerformanceOperationSnapshotFfi,
    pub account_subscription_registration: AppPerformanceOperationSnapshotFfi,
    pub account_catch_up: AppPerformanceOperationSnapshotFfi,
    pub account_sync: AppPerformanceOperationSnapshotFfi,
    pub account_setup_advisory_step: AppPerformanceOperationSnapshotFfi,
    pub account_bootstrap_relay_and_follow_publish: AppPerformanceOperationSnapshotFfi,
    pub account_default_profile_publish: AppPerformanceOperationSnapshotFfi,
    pub account_initial_key_package_publish: AppPerformanceOperationSnapshotFfi,
    /// Overlap between initial KeyPackage publication and initial sync. A
    /// successful zero-duration sample means publication completed before
    /// sync began; it is not a missing duration sample.
    pub account_initial_sync_overlap: AppPerformanceOperationSnapshotFfi,
    pub account_setup_identity_local: AppPerformanceOperationSnapshotFfi,
    pub account_setup_storage_local: AppPerformanceOperationSnapshotFfi,
    pub account_setup_profile_local: AppPerformanceOperationSnapshotFfi,
    pub account_setup_key_package_local: AppPerformanceOperationSnapshotFfi,
    pub account_setup_local_ready_handoff: AppPerformanceOperationSnapshotFfi,
    pub account_setup_network_ready: AppPerformanceOperationSnapshotFfi,
    /// Interrupted-migration recovery probes executed since process start.
    /// Process-wide aggregate: no account, path, or key information.
    pub sqlcipher_migration_probe_runs: u64,
    /// Existing-database opens that skipped the recovery probe via a cached
    /// verdict since process start.
    pub sqlcipher_migration_probe_skips: u64,
    pub inbound_delivery_projection: AppPerformanceOperationSnapshotFfi,
    pub outbound_message_send: AppPerformanceOperationSnapshotFfi,
    pub outbound_message_queue_wait: AppPerformanceOperationSnapshotFfi,
    pub outbound_message_local_projection: AppPerformanceOperationSnapshotFfi,
    pub outbound_message_local_accept: AppPerformanceOperationSnapshotFfi,
    pub outbound_message_publish: AppPerformanceOperationSnapshotFfi,
    pub outbound_message_response: AppPerformanceOperationSnapshotFfi,
    pub host_outbound_message_visible: AppPerformanceOperationSnapshotFfi,
    pub host_inbound_message_visible: AppPerformanceOperationSnapshotFfi,

    pub group_create_queue_wait: AppPerformanceOperationSnapshotFfi,
    pub group_create_key_package_lookup: AppPerformanceOperationSnapshotFfi,
    pub group_member_key_package_prewarm: AppPerformanceOperationSnapshotFfi,
    pub group_create_key_package_cache_reuse: AppPerformanceOperationSnapshotFfi,
    pub group_create_key_package_network_resolution: AppPerformanceOperationSnapshotFfi,
    pub group_create_image_preprocess: AppPerformanceOperationSnapshotFfi,
    pub group_create_image_upload: AppPerformanceOperationSnapshotFfi,
    pub group_create_mls_prepare_persist: AppPerformanceOperationSnapshotFfi,
    pub group_create_pending_welcome_index: AppPerformanceOperationSnapshotFfi,
    pub group_create_welcome_publish: AppPerformanceOperationSnapshotFfi,
    pub group_create_local_projection_save: AppPerformanceOperationSnapshotFfi,
    pub group_create_response_handoff: AppPerformanceOperationSnapshotFfi,
    pub group_create_subscription_refresh: AppPerformanceOperationSnapshotFfi,
    pub group_create_post_mutation_catch_up: AppPerformanceOperationSnapshotFfi,
    pub group_create_total_caller_latency: AppPerformanceOperationSnapshotFfi,
    pub group_invite_members: AppPerformanceOperationSnapshotFfi,
    pub group_invite_key_package_lookup: AppPerformanceOperationSnapshotFfi,
    pub group_invite_routing_refresh: AppPerformanceOperationSnapshotFfi,
    pub group_invite_pre_send_sync: AppPerformanceOperationSnapshotFfi,
    pub group_invite_engine_publish: AppPerformanceOperationSnapshotFfi,
    pub group_invite_local_refresh: AppPerformanceOperationSnapshotFfi,
    pub group_invite_notification_trigger: AppPerformanceOperationSnapshotFfi,
    pub group_invite_welcome_publish: AppPerformanceOperationSnapshotFfi,
    pub group_invite_post_mutation_catch_up: AppPerformanceOperationSnapshotFfi,
    pub group_promote_admin: AppPerformanceOperationSnapshotFfi,
    pub group_details_read: AppPerformanceOperationSnapshotFfi,
    pub group_conversation_snapshot_read: AppPerformanceOperationSnapshotFfi,
    pub chat_list_row_read: AppPerformanceOperationSnapshotFfi,
    pub existing_direct_conversation_read: AppPerformanceOperationSnapshotFfi,
    pub group_mls_state_read: AppPerformanceOperationSnapshotFfi,
    pub group_roster_read: AppPerformanceOperationSnapshotFfi,
    pub group_accept_invite: AppPerformanceOperationSnapshotFfi,
    pub media_upload: AppPerformanceOperationSnapshotFfi,
    pub media_download: AppPerformanceOperationSnapshotFfi,
    pub media_download_queue_wait: AppPerformanceOperationSnapshotFfi,
    pub media_download_preparation: AppPerformanceOperationSnapshotFfi,
    pub media_download_host_setup: AppPerformanceOperationSnapshotFfi,
    pub media_download_response_headers: AppPerformanceOperationSnapshotFfi,
    pub media_download_first_byte: AppPerformanceOperationSnapshotFfi,
    pub media_download_body_transfer: AppPerformanceOperationSnapshotFfi,
    pub media_download_locator_failover: AppPerformanceOperationSnapshotFfi,
    pub media_download_ciphertext_verify: AppPerformanceOperationSnapshotFfi,
    pub media_download_decrypt: AppPerformanceOperationSnapshotFfi,
    pub media_download_plaintext_verify: AppPerformanceOperationSnapshotFfi,
    pub host_splash_ready: AppPerformanceOperationSnapshotFfi,
    pub host_foreground_local_ready: AppPerformanceOperationSnapshotFfi,
}

impl From<marmot_app::AppPerformanceSnapshot> for AppPerformanceSnapshotFfi {
    fn from(value: marmot_app::AppPerformanceSnapshot) -> Self {
        // Destructure the source with no `..` so a new
        // `AppPerformanceSnapshot` field fails compilation here — not just
        // when the destination record is edited — until the FFI surface is
        // reviewed and grows the same field in lockstep.
        let marmot_app::AppPerformanceSnapshot {
            runtime_operations,
            app_start,
            directory_subscription_sync,
            account_reconcile,
            account_open,
            account_worker_readiness,
            account_session_open,
            account_group_hydration,
            account_profile_load,
            account_transport_activation,
            account_subscription_registration,
            account_catch_up,
            account_sync,
            account_setup_advisory_step,
            account_bootstrap_relay_and_follow_publish,
            account_default_profile_publish,
            account_initial_key_package_publish,
            account_initial_sync_overlap,
            account_setup_identity_local,
            account_setup_storage_local,
            account_setup_profile_local,
            account_setup_key_package_local,
            account_setup_local_ready_handoff,
            account_setup_network_ready,
            sqlcipher_migration_probe_runs,
            sqlcipher_migration_probe_skips,
            inbound_delivery_projection,
            outbound_message_send,
            outbound_message_queue_wait,
            outbound_message_local_projection,
            outbound_message_local_accept,
            outbound_message_publish,
            outbound_message_response,
            host_outbound_message_visible,
            host_inbound_message_visible,

            group_create_queue_wait,
            group_create_key_package_lookup,
            group_member_key_package_prewarm,
            group_create_key_package_cache_reuse,
            group_create_key_package_network_resolution,
            group_create_image_preprocess,
            group_create_image_upload,
            group_create_mls_prepare_persist,
            group_create_pending_welcome_index,
            group_create_welcome_publish,
            group_create_local_projection_save,
            group_create_response_handoff,
            group_create_subscription_refresh,
            group_create_post_mutation_catch_up,
            group_create_total_caller_latency,
            group_invite_members,
            group_invite_key_package_lookup,
            group_invite_routing_refresh,
            group_invite_pre_send_sync,
            group_invite_engine_publish,
            group_invite_local_refresh,
            group_invite_notification_trigger,
            group_invite_welcome_publish,
            group_invite_post_mutation_catch_up,
            group_promote_admin,
            group_details_read,
            group_conversation_snapshot_read,
            chat_list_row_read,
            existing_direct_conversation_read,
            group_mls_state_read,
            group_roster_read,
            group_accept_invite,
            media_upload,
            media_download,
            media_download_queue_wait,
            media_download_preparation,
            media_download_host_setup,
            media_download_response_headers,
            media_download_first_byte,
            media_download_body_transfer,
            media_download_locator_failover,
            media_download_ciphertext_verify,
            media_download_decrypt,
            media_download_plaintext_verify,
            host_splash_ready,
            host_foreground_local_ready,
        } = value;
        Self {
            runtime_operations: runtime_operations.into_iter().map(Into::into).collect(),
            app_start: app_start.into(),
            directory_subscription_sync: directory_subscription_sync.into(),
            account_reconcile: account_reconcile.into(),
            account_open: account_open.into(),
            account_worker_readiness: account_worker_readiness.into(),
            account_session_open: account_session_open.into(),
            account_group_hydration: account_group_hydration.into(),
            account_profile_load: account_profile_load.into(),
            account_transport_activation: account_transport_activation.into(),
            account_subscription_registration: account_subscription_registration.into(),
            account_catch_up: account_catch_up.into(),
            account_sync: account_sync.into(),
            account_setup_advisory_step: account_setup_advisory_step.into(),
            account_bootstrap_relay_and_follow_publish: account_bootstrap_relay_and_follow_publish
                .into(),
            account_default_profile_publish: account_default_profile_publish.into(),
            account_initial_key_package_publish: account_initial_key_package_publish.into(),
            account_initial_sync_overlap: account_initial_sync_overlap.into(),
            account_setup_identity_local: account_setup_identity_local.into(),
            account_setup_storage_local: account_setup_storage_local.into(),
            account_setup_profile_local: account_setup_profile_local.into(),
            account_setup_key_package_local: account_setup_key_package_local.into(),
            account_setup_local_ready_handoff: account_setup_local_ready_handoff.into(),
            account_setup_network_ready: account_setup_network_ready.into(),
            sqlcipher_migration_probe_runs,
            sqlcipher_migration_probe_skips,
            inbound_delivery_projection: inbound_delivery_projection.into(),
            outbound_message_send: outbound_message_send.into(),
            outbound_message_queue_wait: outbound_message_queue_wait.into(),
            outbound_message_local_projection: outbound_message_local_projection.into(),
            outbound_message_local_accept: outbound_message_local_accept.into(),
            outbound_message_publish: outbound_message_publish.into(),
            outbound_message_response: outbound_message_response.into(),
            host_outbound_message_visible: host_outbound_message_visible.into(),
            host_inbound_message_visible: host_inbound_message_visible.into(),

            group_create_queue_wait: group_create_queue_wait.into(),
            group_create_key_package_lookup: group_create_key_package_lookup.into(),
            group_member_key_package_prewarm: group_member_key_package_prewarm.into(),
            group_create_key_package_cache_reuse: group_create_key_package_cache_reuse.into(),
            group_create_key_package_network_resolution:
                group_create_key_package_network_resolution.into(),
            group_create_image_preprocess: group_create_image_preprocess.into(),
            group_create_image_upload: group_create_image_upload.into(),
            group_create_mls_prepare_persist: group_create_mls_prepare_persist.into(),
            group_create_pending_welcome_index: group_create_pending_welcome_index.into(),
            group_create_welcome_publish: group_create_welcome_publish.into(),
            group_create_local_projection_save: group_create_local_projection_save.into(),
            group_create_response_handoff: group_create_response_handoff.into(),
            group_create_subscription_refresh: group_create_subscription_refresh.into(),
            group_create_post_mutation_catch_up: group_create_post_mutation_catch_up.into(),
            group_create_total_caller_latency: group_create_total_caller_latency.into(),
            group_invite_members: group_invite_members.into(),
            group_invite_key_package_lookup: group_invite_key_package_lookup.into(),
            group_invite_routing_refresh: group_invite_routing_refresh.into(),
            group_invite_pre_send_sync: group_invite_pre_send_sync.into(),
            group_invite_engine_publish: group_invite_engine_publish.into(),
            group_invite_local_refresh: group_invite_local_refresh.into(),
            group_invite_notification_trigger: group_invite_notification_trigger.into(),
            group_invite_welcome_publish: group_invite_welcome_publish.into(),
            group_invite_post_mutation_catch_up: group_invite_post_mutation_catch_up.into(),
            group_promote_admin: group_promote_admin.into(),
            group_details_read: group_details_read.into(),
            group_conversation_snapshot_read: group_conversation_snapshot_read.into(),
            chat_list_row_read: chat_list_row_read.into(),
            existing_direct_conversation_read: existing_direct_conversation_read.into(),
            group_mls_state_read: group_mls_state_read.into(),
            group_roster_read: group_roster_read.into(),
            group_accept_invite: group_accept_invite.into(),
            media_upload: media_upload.into(),
            media_download: media_download.into(),
            media_download_queue_wait: media_download_queue_wait.into(),
            media_download_preparation: media_download_preparation.into(),
            media_download_host_setup: media_download_host_setup.into(),
            media_download_response_headers: media_download_response_headers.into(),
            media_download_first_byte: media_download_first_byte.into(),
            media_download_body_transfer: media_download_body_transfer.into(),
            media_download_locator_failover: media_download_locator_failover.into(),
            media_download_ciphertext_verify: media_download_ciphertext_verify.into(),
            media_download_decrypt: media_download_decrypt.into(),
            media_download_plaintext_verify: media_download_plaintext_verify.into(),
            host_splash_ready: host_splash_ready.into(),
            host_foreground_local_ready: host_foreground_local_ready.into(),
        }
    }
}

impl From<HostPerformanceOperationFfi> for marmot_app::HostPerformanceOperation {
    fn from(value: HostPerformanceOperationFfi) -> Self {
        match value {
            HostPerformanceOperationFfi::OutboundMessageVisible => Self::OutboundMessageVisible,
            HostPerformanceOperationFfi::InboundMessageVisible => Self::InboundMessageVisible,
            HostPerformanceOperationFfi::SplashReady => Self::SplashReady,
            HostPerformanceOperationFfi::ConversationComposerReady => {
                Self::ConversationComposerReady
            }
            HostPerformanceOperationFfi::ConversationLocalVisible => Self::ConversationLocalVisible,
            HostPerformanceOperationFfi::ForegroundLocalReady => Self::ForegroundLocalReady,
            HostPerformanceOperationFfi::LinuxStartupBeforeVault => Self::LinuxStartupBeforeVault,
            HostPerformanceOperationFfi::LinuxStartupAfterVault => Self::LinuxStartupAfterVault,
            HostPerformanceOperationFfi::WindowInit => Self::WindowInit,
            HostPerformanceOperationFfi::FontsInit => Self::FontsInit,
            HostPerformanceOperationFfi::RuntimeInit => Self::RuntimeInit,
            HostPerformanceOperationFfi::AccountLoad => Self::AccountLoad,
            HostPerformanceOperationFfi::AccountSwitch => Self::AccountSwitch,
            HostPerformanceOperationFfi::FrameUpdate => Self::FrameUpdate,
            HostPerformanceOperationFfi::FrameLayout => Self::FrameLayout,
            HostPerformanceOperationFfi::FrameDraw => Self::FrameDraw,
            HostPerformanceOperationFfi::FramePresent => Self::FramePresent,
            HostPerformanceOperationFfi::LinuxFramePostPresent => Self::LinuxFramePostPresent,
            HostPerformanceOperationFfi::LinuxFrameUntilPresent => Self::LinuxFrameUntilPresent,
            HostPerformanceOperationFfi::LinuxFrameIdleWait => Self::LinuxFrameIdleWait,
            HostPerformanceOperationFfi::ChatListLoad => Self::ChatListLoad,
            HostPerformanceOperationFfi::ContactsLoad => Self::ContactsLoad,
            HostPerformanceOperationFfi::ArchivedChatListLoad => Self::ArchivedChatListLoad,
            HostPerformanceOperationFfi::ProfileLoad => Self::ProfileLoad,
            HostPerformanceOperationFfi::ProfileRead => Self::ProfileRead,
            HostPerformanceOperationFfi::TimelineOpen => Self::TimelineOpen,
            HostPerformanceOperationFfi::TimelinePage => Self::TimelinePage,
            HostPerformanceOperationFfi::TimelineHandoff => Self::TimelineHandoff,
            HostPerformanceOperationFfi::TimelineApply => Self::TimelineApply,
            HostPerformanceOperationFfi::MessageSend => Self::MessageSend,
            HostPerformanceOperationFfi::MessageSearch => Self::MessageSearch,
            HostPerformanceOperationFfi::ConversationSearch => Self::ConversationSearch,
            HostPerformanceOperationFfi::MediaQueueWait => Self::MediaQueueWait,
            HostPerformanceOperationFfi::MediaPrepare => Self::MediaPrepare,
            HostPerformanceOperationFfi::MediaLoad => Self::MediaLoad,
            HostPerformanceOperationFfi::MediaCacheRead => Self::MediaCacheRead,
            HostPerformanceOperationFfi::MediaDecode => Self::MediaDecode,
            HostPerformanceOperationFfi::MediaApply => Self::MediaApply,
            HostPerformanceOperationFfi::LinuxVaultDeriveKey => Self::LinuxVaultDeriveKey,
            HostPerformanceOperationFfi::LinuxVaultOpen => Self::LinuxVaultOpen,
            HostPerformanceOperationFfi::LinuxVaultCreate => Self::LinuxVaultCreate,
            HostPerformanceOperationFfi::LinuxVaultPersist => Self::LinuxVaultPersist,
            HostPerformanceOperationFfi::SettingsSave => Self::SettingsSave,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum HostPerformanceOutcomeFfi {
    Success,
    Failure,
    Cancelled,
    Timeout,
    Unavailable,
}

impl From<HostPerformanceOutcomeFfi> for marmot_app::HostPerformanceOutcome {
    fn from(value: HostPerformanceOutcomeFfi) -> Self {
        match value {
            HostPerformanceOutcomeFfi::Success => Self::Success,
            HostPerformanceOutcomeFfi::Failure => Self::Failure,
            HostPerformanceOutcomeFfi::Unavailable => Self::Unavailable,
            HostPerformanceOutcomeFfi::Timeout => Self::Timeout,
            HostPerformanceOutcomeFfi::Cancelled => Self::Cancelled,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "app-performance-telemetry")]
    use std::time::Duration;

    use super::*;

    #[cfg(feature = "app-performance-telemetry")]
    #[test]
    fn conversation_host_outcomes_and_runtime_snapshots_cross_bindings() {
        let telemetry = marmot_app::AppPerformanceTelemetry::default();
        for (outcome, count) in [
            (HostPerformanceOutcomeFfi::Success, 1),
            (HostPerformanceOutcomeFfi::Failure, 2),
            (HostPerformanceOutcomeFfi::Cancelled, 3),
            (HostPerformanceOutcomeFfi::Timeout, 4),
            (HostPerformanceOutcomeFfi::Unavailable, 5),
        ] {
            for _ in 0..count {
                telemetry.record_host_performance(
                    HostPerformanceOperationFfi::ConversationComposerReady.into(),
                    Duration::from_millis(100),
                    outcome.into(),
                );
            }
        }
        let snapshot: AppPerformanceSnapshotFfi = telemetry.snapshot().into();
        assert_eq!(
            snapshot.runtime_operations.len(),
            marmot_app::RuntimePerformanceOperation::ALL.len()
        );
        assert!(
            snapshot
                .runtime_operations
                .iter()
                .any(|s| { s.operation == "account_startup_retry_suppressed" && s.started == 0 })
        );
        let s = snapshot
            .runtime_operations
            .iter()
            .find(|s| s.operation == "host_conversation_composer_ready")
            .unwrap();
        assert_eq!((s.started, s.completed, s.in_flight), (15, 15, 0));
        assert_eq!(
            (
                s.successes,
                s.failures,
                s.cancelled,
                s.timeouts,
                s.not_ready
            ),
            (1, 2, 3, 4, 5)
        );
        assert_eq!(s.duration_ms.sum_ms, 1_500);
    }

    #[test]
    fn host_stages_cross_bindings() {
        use HostPerformanceOperationFfi as Host;
        use marmot_app::HostPerformanceOperation as Native;

        // The command/snapshot and message-journey owners cover SplashReady,
        // ForegroundLocalReady, ComposerReady, and both message-visible arms.
        // The real recorder checks below retain MediaApply and LinuxVaultOpen.
        for (host, expected) in [
            (
                Host::ConversationLocalVisible,
                Native::ConversationLocalVisible,
            ),
            (
                Host::LinuxStartupBeforeVault,
                Native::LinuxStartupBeforeVault,
            ),
            (Host::LinuxStartupAfterVault, Native::LinuxStartupAfterVault),
            (Host::WindowInit, Native::WindowInit),
            (Host::FontsInit, Native::FontsInit),
            (Host::RuntimeInit, Native::RuntimeInit),
            (Host::AccountLoad, Native::AccountLoad),
            (Host::AccountSwitch, Native::AccountSwitch),
            (Host::FrameUpdate, Native::FrameUpdate),
            (Host::FrameLayout, Native::FrameLayout),
            (Host::FrameDraw, Native::FrameDraw),
            (Host::FramePresent, Native::FramePresent),
            (Host::LinuxFramePostPresent, Native::LinuxFramePostPresent),
            (Host::LinuxFrameUntilPresent, Native::LinuxFrameUntilPresent),
            (Host::LinuxFrameIdleWait, Native::LinuxFrameIdleWait),
            (Host::ChatListLoad, Native::ChatListLoad),
            (Host::ContactsLoad, Native::ContactsLoad),
            (Host::ArchivedChatListLoad, Native::ArchivedChatListLoad),
            (Host::ProfileLoad, Native::ProfileLoad),
            (Host::ProfileRead, Native::ProfileRead),
            (Host::TimelineOpen, Native::TimelineOpen),
            (Host::TimelinePage, Native::TimelinePage),
            (Host::TimelineHandoff, Native::TimelineHandoff),
            (Host::TimelineApply, Native::TimelineApply),
            (Host::MessageSend, Native::MessageSend),
            (Host::MessageSearch, Native::MessageSearch),
            (Host::ConversationSearch, Native::ConversationSearch),
            (Host::MediaQueueWait, Native::MediaQueueWait),
            (Host::MediaPrepare, Native::MediaPrepare),
            (Host::MediaLoad, Native::MediaLoad),
            (Host::MediaCacheRead, Native::MediaCacheRead),
            (Host::MediaDecode, Native::MediaDecode),
            (Host::LinuxVaultDeriveKey, Native::LinuxVaultDeriveKey),
            (Host::LinuxVaultCreate, Native::LinuxVaultCreate),
            (Host::LinuxVaultPersist, Native::LinuxVaultPersist),
            (Host::SettingsSave, Native::SettingsSave),
        ] {
            assert_eq!(Native::from(host), expected);
        }
        #[cfg(feature = "app-performance-telemetry")]
        {
            let telemetry = marmot_app::AppPerformanceTelemetry::default();
            let stages = [
                (HostPerformanceOperationFfi::MediaApply, "host_media_apply"),
                (
                    HostPerformanceOperationFfi::LinuxVaultOpen,
                    "host_linux_vault_open",
                ),
            ];
            for (index, (operation, _)) in stages.into_iter().enumerate() {
                telemetry.record_host_performance(
                    operation.into(),
                    Duration::from_millis(index as u64 + 1),
                    marmot_app::HostPerformanceOutcome::Failure,
                );
            }
            let snapshot: AppPerformanceSnapshotFfi = telemetry.snapshot().into();
            for (index, (_, name)) in stages.into_iter().enumerate() {
                let stage = snapshot
                    .runtime_operations
                    .iter()
                    .find(|s| s.operation == name)
                    .unwrap();
                assert_eq!((stage.started, stage.completed, stage.failures), (1, 1, 1));
                assert_eq!(stage.duration_ms.sum_ms, index as u64 + 1);
            }
        }
    }

    #[cfg(feature = "app-performance-telemetry")]
    #[test]
    fn message_journey_host_metrics() {
        let telemetry = marmot_app::AppPerformanceTelemetry::default();
        for operation in [
            HostPerformanceOperationFfi::OutboundMessageVisible,
            HostPerformanceOperationFfi::InboundMessageVisible,
        ] {
            telemetry.record_host_performance(
                operation.into(),
                Duration::from_millis(75),
                marmot_app::HostPerformanceOutcome::Success,
            );
        }
        telemetry.record_host_performance(
            HostPerformanceOperationFfi::InboundMessageVisible.into(),
            Duration::from_millis(150),
            marmot_app::HostPerformanceOutcome::Failure,
        );
        let snapshot: AppPerformanceSnapshotFfi = telemetry.snapshot().into();
        assert_eq!(
            snapshot.host_outbound_message_visible.duration_ms.sum_ms,
            75
        );
        assert_eq!(snapshot.host_inbound_message_visible.successes, 1);
        assert_eq!(snapshot.host_inbound_message_visible.attempts, 2);
        assert_eq!(snapshot.host_inbound_message_visible.failures, 1);
        assert_eq!(
            snapshot.host_inbound_message_visible.duration_ms.sum_ms,
            225
        );
        assert_eq!(snapshot.host_outbound_message_visible.attempts, 1);
        assert_eq!(snapshot.host_outbound_message_visible.successes, 1);
        assert_eq!(snapshot.host_outbound_message_visible.failures, 0);
    }

    #[cfg(feature = "app-performance-telemetry")]
    #[test]
    fn app_performance_snapshot_ffi_mirrors_counts_and_histogram_buckets() {
        let telemetry = marmot_app::AppPerformanceTelemetry::default();
        telemetry.record_host_performance(
            marmot_app::HostPerformanceOperation::SplashReady,
            Duration::from_millis(100),
            marmot_app::HostPerformanceOutcome::Success,
        );
        telemetry.record_host_performance(
            HostPerformanceOperationFfi::ForegroundLocalReady.into(),
            Duration::from_millis(7_500),
            marmot_app::HostPerformanceOutcome::Failure,
        );
        let snapshot = telemetry.snapshot();

        let ffi = AppPerformanceSnapshotFfi::from(snapshot.clone());

        assert_eq!(ffi.host_splash_ready.attempts, 1);
        assert_eq!(ffi.host_splash_ready.successes, 1);
        assert_eq!(ffi.host_splash_ready.failures, 0);
        assert_eq!(ffi.host_splash_ready.duration_ms.sum_ms, 100);
        assert!(
            ffi.host_splash_ready
                .duration_ms
                .buckets
                .iter()
                .any(|bucket| bucket.upper_bound_ms == 100 && bucket.count == 1)
        );
        assert_eq!(ffi.host_foreground_local_ready.attempts, 1);
        assert_eq!(ffi.host_foreground_local_ready.failures, 1);
        assert_eq!(ffi.host_foreground_local_ready.duration_ms.sum_ms, 7_500);
        // Untouched operations cross the boundary as zeros, not omissions.
        assert_eq!(ffi.group_accept_invite.attempts, 0);
        assert_eq!(ffi.group_create_total_caller_latency.attempts, 0);
        assert_eq!(ffi.group_roster_read.attempts, 0);
        assert_eq!(ffi.account_worker_readiness.attempts, 0);
        assert_eq!(ffi.account_bootstrap_relay_and_follow_publish.attempts, 0);
        assert_eq!(ffi.account_default_profile_publish.attempts, 0);
        assert_eq!(ffi.account_initial_key_package_publish.attempts, 0);
        assert_eq!(ffi.account_initial_sync_overlap.attempts, 0);
        // Process-wide counters mirror the source snapshot exactly.
        assert_eq!(
            ffi.sqlcipher_migration_probe_runs,
            snapshot.sqlcipher_migration_probe_runs
        );
        assert_eq!(
            ffi.sqlcipher_migration_probe_skips,
            snapshot.sqlcipher_migration_probe_skips
        );
    }
}
